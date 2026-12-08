package gateway

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
	"github.com/plat5dev/operator/internal/signing"
)

type forward struct {
	res           *routes.Resolution
	operatorID    string
	chain         []identity.Node
	member        string
	peerTrusted   bool
	contentDigest string
	bodyDL        *readDeadlineBody
	startedAt     time.Time
}

type forwardKey struct{}

var errUpgradeNotAllowed = errors.New("upstream protocol upgrade is not permitted")

// untrustedForwardedHeaders are stripped before proxying when the direct TCP peer
// is not in TRUSTED_PROXIES so untrusted callers cannot spoof forwarded metadata.
var untrustedForwardedHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Proto",
	"X-Forwarded-Host",
	"X-Forwarded-Port",
	"Forwarded",
}

// upgradeAndTrailerHeaders are hop-by-hop protocol upgrade and trailer negotiation
// headers that httputil.ReverseProxy may re-add after removeHopByHopHeaders.
var upgradeAndTrailerHeaders = []string{
	"Connection",
	"Upgrade",
	"HTTP2-Settings",
	"Te",
	"Trailer",
}

func (g *Gateway) normalizeTimeoutPair(connect, read time.Duration) routes.TimeoutPair {
	if connect <= 0 {
		connect = 5 * time.Second
	}
	if read <= 0 {
		read = g.defaultTimeout
	}
	return routes.TimeoutPair{Connect: connect, Read: read}
}

func (g *Gateway) transportFor(connect, read time.Duration) http.RoundTripper {
	key := g.normalizeTimeoutPair(connect, read)
	g.transportMu.RLock()
	tr, ok := g.transports[key]
	g.transportMu.RUnlock()
	if ok {
		return tr
	}
	g.transportMu.Lock()
	defer g.transportMu.Unlock()
	if tr, ok := g.transports[key]; ok {
		return tr
	}
	tr = httpx.NewTransportWithTimeouts(key.Connect, key.Read)
	g.transports[key] = tr
	return tr
}

// PruneTransports closes idle connections and evicts transports whose timeout
// pairs are no longer referenced by any configured or discovered service.
func (g *Gateway) PruneTransports(active []routes.TimeoutPair) {
	keep := map[routes.TimeoutPair]bool{
		g.normalizeTimeoutPair(0, g.defaultTimeout): true,
	}
	for _, p := range active {
		keep[g.normalizeTimeoutPair(p.Connect, p.Read)] = true
	}
	g.transportMu.Lock()
	var evicted []*http.Transport
	for k, tr := range g.transports {
		if !keep[k] {
			delete(g.transports, k)
			evicted = append(evicted, tr)
		}
	}
	g.transportMu.Unlock()
	for _, tr := range evicted {
		tr.CloseIdleConnections()
	}
}

type perServiceTransport struct {
	g *Gateway
}

func (t perServiceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var connect, read time.Duration
	if f, ok := req.Context().Value(forwardKey{}).(*forward); ok && f != nil && f.res != nil {
		connect = f.res.ConnectTimeout
		read = f.res.Timeout
	}
	return t.g.transportFor(connect, read).RoundTrip(req)
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

// stripTrailerBody ensures that even unannounced upstream HTTP/1.1 chunked
// response trailers populated by net/http at EOF/Close are discarded before
// httputil.ReverseProxy forwards them to the client.
type stripTrailerBody struct {
	io.ReadCloser
	res *http.Response
}

func (b *stripTrailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && b.res != nil {
		b.res.Trailer = nil
	}
	return n, err
}

func (b *stripTrailerBody) Close() error {
	err := b.ReadCloser.Close()
	if b.res != nil {
		b.res.Trailer = nil
	}
	return err
}

type readDeadlineSetter interface {
	SetReadDeadline(time.Time) error
}

// readDeadlineBody applies a bounded per-read idle/progress TCP read deadline on
// an unbuffered request body, capped at maxTotal from the first Read so active
// streaming uploads succeed up to the upstream timeout while stalled or slowloris
// clients abort cleanly. The deadline is cleared (time.Time{}) as soon as the body
// hits EOF/error or closes so streaming responses are never cut short.
type readDeadlineBody struct {
	io.ReadCloser
	rc          readDeadlineSetter
	idleTimeout time.Duration
	maxTotal    time.Duration
	now         func() time.Time

	timedOut atomic.Bool

	mu           sync.Mutex
	started      bool
	cleared      bool
	maxDeadline  time.Time
	lastDeadline time.Time
}

func newReadDeadlineBody(body io.ReadCloser, rc readDeadlineSetter, idleTimeout, maxTotal time.Duration) *readDeadlineBody {
	if maxTotal <= 0 {
		maxTotal = defaultUpstreamTimeout
	}
	if idleTimeout <= 0 || idleTimeout > maxTotal {
		idleTimeout = maxTotal
	}
	return &readDeadlineBody{
		ReadCloser:  body,
		rc:          rc,
		idleTimeout: idleTimeout,
		maxTotal:    maxTotal,
		now:         time.Now,
	}
}

func (b *readDeadlineBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if !b.cleared {
		now := b.now()
		if !b.started {
			b.started = true
			b.maxDeadline = now.Add(b.maxTotal)
			next := now.Add(b.idleTimeout)
			if next.After(b.maxDeadline) {
				next = b.maxDeadline
			}
			b.lastDeadline = next
			_ = b.rc.SetReadDeadline(next)
		} else if b.lastDeadline.Before(b.maxDeadline) {
			next := now.Add(b.idleTimeout)
			if next.After(b.maxDeadline) {
				next = b.maxDeadline
			}
			if next.Sub(b.lastDeadline) >= b.idleTimeout/4 || next.Equal(b.maxDeadline) {
				b.lastDeadline = next
				_ = b.rc.SetReadDeadline(next)
			}
		}
	}
	b.mu.Unlock()

	n, err := b.ReadCloser.Read(p)
	if err != nil {
		if isReadTimeout(err) {
			b.timedOut.Store(true)
		}
		b.Clear()
	}
	return n, err
}

func (b *readDeadlineBody) TimedOut() bool {
	return b.timedOut.Load()
}

func (b *readDeadlineBody) Close() error {
	b.Clear()
	return b.ReadCloser.Close()
}

func (b *readDeadlineBody) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cleared {
		b.cleared = true
		if b.started {
			_ = b.rc.SetReadDeadline(time.Time{})
		}
	}
}

func isReadTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// prepareBodyDigest buffers non-streaming bodies up to signing.MaxDigestBodySize (64 KiB)
// and computes the RFC 9530 SHA-256 Content-Digest bound into X-Plat5-Signature v2.
// Empty bodies return the SHA-256 digest of 0 bytes so empty-body signatures cannot be
// replayed with an injected >64 KiB body. Only bodies exceeding 64 KiB are reassembled
// into a streaming ReadCloser with an empty digest.
// buffered reports whether the entire request body has been consumed into memory (or was empty).
func prepareBodyDigest(r *http.Request) (digest string, buffered bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		r.TransferEncoding = nil
		r.Trailer = nil
		return signing.ContentDigest(nil), true, nil
	}
	if r.ContentLength > signing.MaxDigestBodySize {
		return "", false, nil
	}
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, signing.MaxDigestBodySize+1))
	if err != nil {
		return "", false, err
	}
	if len(buf) > signing.MaxDigestBodySize {
		r.Body = multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(buf), orig),
			Closer: orig,
		}
		return "", false, nil
	}
	_ = orig.Close()
	r.TransferEncoding = nil
	r.Trailer = nil
	if len(buf) == 0 {
		r.Body = http.NoBody
		r.ContentLength = 0
		return signing.ContentDigest(nil), true, nil
	}
	r.Body = io.NopCloser(bytes.NewReader(buf))
	r.ContentLength = int64(len(buf))
	return signing.ContentDigest(buf), true, nil
}

func (g *Gateway) newProxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: perServiceTransport{g: g},
		Rewrite: func(pr *httputil.ProxyRequest) {
			f := pr.In.Context().Value(forwardKey{}).(*forward)
			pr.SetURL(f.res.Target)
			// Strip /services/{service} and forward the canonicalized upstream path
			// while preserving the original query string.
			if u, err := url.ParseRequestURI(f.res.UpstreamPath); err == nil {
				pr.Out.URL.Path = u.Path
				pr.Out.URL.RawPath = u.RawPath
			}
			// Strip protocol upgrade and trailer negotiation headers that ReverseProxy may re-add,
			// and clear outbound trailers so client chunked trailers can never reach upstream.
			pr.Out.Trailer = nil
			h := pr.Out.Header
			for _, k := range upgradeAndTrailerHeaders {
				h.Del(k)
			}
			for _, k := range stripped {
				h.Del(k)
			}
			if !f.peerTrusted {
				for _, k := range untrustedForwardedHeaders {
					h.Del(k)
				}
			}
			// A client can't name a node, a member, a reason, an operator, or a content digest.
			h.Del(ContentDigestHeader)
			for k := range h {
				if hasPrefixFold(k, plat5Prefix) {
					h.Del(k)
				}
			}
			reqID := apierr.RequestID(pr.In.Context())
			h.Set("X-Request-ID", reqID)
			// Always clear raw client trace headers before injecting the gateway's active trace context.
			// Untrusted peers never had their trace headers extracted (B-3), so clearing prevents leakage.
			h.Del("Traceparent")
			h.Del("Tracestate")
			h.Del("Baggage")
			otel.GetTextMapPropagator().Inject(pr.In.Context(), propagation.HeaderCarrier(h))
			h.Set(operatorHeader, f.operatorID)
			for _, n := range f.chain {
				h.Set(kindHeader(n.Kind), n.ID)
			}
			if f.member != "" {
				h.Set(memberHeader, f.member)
			}
			if f.contentDigest != "" {
				h.Set(ContentDigestHeader, f.contentDigest)
			}
			if g.signer != nil {
				authority := f.res.Target.Host
				h.Set(SignatureHeader, g.signer.SignNow(authority, pr.Out.Method, pr.Out.URL.RequestURI(), reqID, f.contentDigest, h))
			}
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errUpgradeNotAllowed
			}
			res.Trailer = nil
			if res.Body != nil && res.Body != http.NoBody {
				res.Body = &stripTrailerBody{ReadCloser: res.Body, res: res}
			}

			f := res.Request.Context().Value(forwardKey{}).(*forward)
			g.upstreamRequests.Inc(f.res.Service, strconv.Itoa(res.StatusCode))
			g.upstreamDuration.Observe(time.Since(f.startedAt).Seconds(), f.res.Service)

			res.Header.Del("X-Request-ID")
			for k := range securityHeaders {
				res.Header.Del(k)
			}
			res.Header.Del("Cache-Control")
			res.Header.Del("Strict-Transport-Security")
			details := res.Header.Values(audit.DetailsHeader)
			created := res.Header.Values(audit.CreatedHeader)
			for k := range res.Header {
				if hasPrefixFold(k, "Access-Control-") || hasPrefixFold(k, audit.HeaderPrefix) {
					res.Header.Del(k)
				}
			}
			if st := audit.StateFrom(res.Request.Context()); st != nil {
				st.UpstreamStatus = res.StatusCode
				id := apierr.RequestID(res.Request.Context())
				if len(details) > 0 {
					var ok bool
					if st.Details, ok = audit.ParseDetails(details); !ok {
						g.log.WarnContext(res.Request.Context(), "ignoring audit details that are not one ASCII JSON object within 4096 bytes",
							"request_id", id, "service", f.res.Service)
					}
				}
				if len(created) > 0 {
					var ok bool
					if st.CreatedID, ok = audit.ParseCreated(created); !ok {
						g.log.WarnContext(res.Request.Context(), "ignoring an audit created id that is not one path segment of ASCII within 128 bytes",
							"request_id", id, "service", f.res.Service)
					}
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			f := r.Context().Value(forwardKey{}).(*forward)
			g.upstreamDuration.Observe(time.Since(f.startedAt).Seconds(), f.res.Service)
			if f.bodyDL != nil && f.bodyDL.TimedOut() {
				g.upstreamRequests.Inc(f.res.Service, "400")
				apierr.InvalidRequestMessage(w, r, "Failed to read request body.", nil)
				return
			}
			if r.Context().Err() != nil {
				g.upstreamRequests.Inc(f.res.Service, "client_canceled")
				if st := audit.StateFrom(r.Context()); st != nil {
					st.ClientGone = true
				}
				return
			}
			g.upstreamRequests.Inc(f.res.Service, "502")
			g.log.WarnContext(r.Context(), "upstream failed", "request_id", apierr.RequestID(r.Context()), "service", f.res.Service, "err", err)
			apierr.BadGateway(w, r)
		},
	}
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func kindHeader(kind string) string {
	return http.CanonicalHeaderKey(plat5Prefix + strings.ReplaceAll(kind, "_", "-") + "-Id")
}
