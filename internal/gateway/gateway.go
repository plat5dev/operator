// Package gateway is the operator front door: authenticate, route /services/{service}/{path},
// resolve node chains, audit intent, authorize via AuthZEN, strip headers, forward, log.
// Contract: docs/concepts/requests.md, docs/concepts/audit.md, docs/reference/gateway.md.
package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/routes"
)

// Authenticator turns an Authorization header into an operator. Errors are the auth package's.
type Authenticator interface {
	Verify(ctx context.Context, header string) (*auth.Operator, error)
}

// Identity is Plat5 identity: a node's chain, and a member in a tree. *identity.Client is
// the real one. Errors are the identity package's.
type Identity interface {
	Chain(ctx context.Context, nodeID, requestID string) ([]identity.Node, error)
	Member(ctx context.Context, rootID, memberID, requestID string) (memberType string, err error)
}

// Authorizer decides whether an operator may perform an action. *authorizer.Client is
// the real one. Nil means authorizer.mode is disabled.
type Authorizer interface {
	Evaluate(ctx context.Context, req authorizer.Request) (authorizer.Result, error)
	EvaluateBatch(ctx context.Context, subject authorizer.Subject, reqCtx map[string]any, items []authorizer.BatchItem) ([]authorizer.Result, error)
}

// AuditWriter records the operator audit log. *audit.Writer is the real one.
type AuditWriter interface {
	WriteIntent(ctx context.Context, in *audit.Intent) error
	SendOutcome(ctx context.Context, requestID string, out audit.Outcome)
}

type Config struct {
	Registry *routes.Registry
	Auth     Authenticator
	// Identity is Plat5 identity's client (may be nil if no service/route resolves nodes).
	Identity Identity
	// Authorizer is nil when authorizer.mode is disabled.
	Authorizer      Authorizer
	AllowedOrigins  []string
	TrustedProxies  []netip.Prefix
	UpstreamTimeout time.Duration
	// Audit is nil when audit is off.
	Audit   AuditWriter
	Signer  *Signer
	Metrics *metrics.Registry
	Log     *slog.Logger
}

type authzHolder struct {
	authz Authorizer
}

type identityHolder struct {
	identity Identity
}

type Gateway struct {
	registry            *routes.Registry
	proxy               *httputil.ReverseProxy
	defaultTimeout      time.Duration
	bodyReadTimeout     time.Duration
	accessRoutesTimeout time.Duration
	transportMu         sync.RWMutex
	transports          map[routes.TimeoutPair]*http.Transport
	auth                Authenticator
	identity            atomic.Pointer[identityHolder]
	authorizer          atomic.Pointer[authzHolder]
	audit               AuditWriter
	signer              *Signer
	origins             map[string]bool
	trustedProxies      []netip.Prefix
	unauthenticated     *metrics.Counter
	httpRequests        *metrics.Counter
	httpDuration        *metrics.Histogram
	upstreamRequests    *metrics.Counter
	upstreamDuration    *metrics.Histogram
	log                 *slog.Logger
}

const (
	plat5Prefix            = "X-Plat5-"
	asMemberHeader         = "X-Plat5-As-Member"
	reasonHeader           = "X-Plat5-Operator-Reason"
	operatorHeader         = "X-Plat5-Operator-Id"
	memberHeader           = "X-Plat5-Member-Id"
	preflightMethods       = "GET, HEAD, POST, PUT, PATCH, DELETE"
	preflightHeaders       = "Authorization, Content-Type, X-Plat5-As-Member, X-Plat5-Operator-Reason, X-Request-ID, traceparent"
	maxMemberIDLen         = 256
	defaultUpstreamTimeout = 30 * time.Second
	defaultBodyIdleTimeout = 15 * time.Second
)

var (
	errBadAsMember    = errors.New("invalid X-Plat5-As-Member header")
	errAsMemberNoNode = errors.New("X-Plat5-As-Member requires a route that resolves a node")
	errBadReason      = errors.New("invalid X-Plat5-Operator-Reason header")
)

// Credentials the upstream never sees. Every incoming X-Plat5-* header goes too.
var stripped = []string{"Authorization", "Cookie", "X-API-Key"}

// Set on every API response, as Plat5's gateway sets them.
var securityHeaders = map[string]string{
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "DENY",
	"Referrer-Policy":         "strict-origin-when-cross-origin",
	"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}

func New(cfg Config) *Gateway {
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	timeout := cfg.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}
	g := &Gateway{
		registry:            cfg.Registry,
		defaultTimeout:      timeout,
		accessRoutesTimeout: accessRoutesTimeout,
		transports:          map[routes.TimeoutPair]*http.Transport{},
		auth:                cfg.Auth,
		audit:               cfg.Audit,
		signer:              cfg.Signer,
		origins:             map[string]bool{},
		trustedProxies:      cfg.TrustedProxies,
		unauthenticated: reg.Counter("operator_unauthenticated_total",
			"Requests answered 401, by reason. They are not audit events.", "reason"),
		httpRequests: reg.Counter("http_requests_total",
			"Total HTTP requests served by the operator gateway.", "method", "route", "status"),
		httpDuration: reg.Histogram("http_request_duration_seconds",
			"HTTP request latency on the operator gateway.", metrics.HTTPBuckets, "method", "route"),
		upstreamRequests: reg.Counter("upstream_requests_total",
			"Upstream proxy requests by service and HTTP status.", "service", "status"),
		upstreamDuration: reg.Histogram("upstream_request_duration_seconds",
			"Latency of proxied upstream requests by service.", metrics.HTTPBuckets, "service"),
		log: cfg.Log,
	}
	g.SetIdentity(cfg.Identity)
	g.SetAuthorizer(cfg.Authorizer)
	defKey := g.normalizeTimeoutPair(0, timeout)
	g.transports[defKey] = httpx.NewTransportWithTimeouts(defKey.Connect, defKey.Read)
	g.proxy = g.newProxy()
	for _, reason := range []string{"missing", "expired", "invalid"} {
		g.unauthenticated.Add(0, reason)
	}
	for _, o := range cfg.AllowedOrigins {
		g.origins[strings.ToLower(o)] = true
	}
	return g
}

// SetAuthorizer atomically swaps the active authorizer (nil = disabled).
func (g *Gateway) SetAuthorizer(a Authorizer) {
	g.authorizer.Store(&authzHolder{authz: a})
}

func (g *Gateway) currentAuthorizer() Authorizer {
	if h := g.authorizer.Load(); h != nil {
		return h.authz
	}
	return nil
}

// SetIdentity atomically swaps the active Plat5 identity client (nil = unconfigured).
func (g *Gateway) SetIdentity(id Identity) {
	g.identity.Store(&identityHolder{identity: id})
}

func (g *Gateway) currentIdentity() Identity {
	if h := g.identity.Load(); h != nil {
		return h.identity
	}
	return nil
}

type resolved struct {
	chain      []identity.Node
	memberType string
	err        error
}

func (r resolved) found() []identity.Node {
	if errors.Is(r.err, identity.ErrUnavailable) {
		return nil
	}
	return r.chain
}

func (g *Gateway) resolve(ctx context.Context, id string, res *routes.Resolution, member string) resolved {
	var out resolved
	if res == nil || res.NodeID == "" {
		return out
	}
	ident := g.currentIdentity()
	if ident == nil {
		out.err = identity.ErrUnavailable
		return out
	}
	out.chain, out.err = ident.Chain(ctx, res.NodeID, id)
	if out.err != nil || member == "" {
		return out
	}
	out.memberType, out.err = ident.Member(ctx, out.chain[0].ID, member, id)
	return out
}

func parseAsMember(h http.Header) (string, error) {
	vals := h.Values(asMemberHeader)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", errBadAsMember
	}
	v := strings.TrimSpace(vals[0])
	if !httpx.ValidSegmentID(v, maxMemberIDLen) {
		return "", errBadAsMember
	}
	return v, nil
}

func parseReason(h http.Header) (string, error) {
	vals := h.Values(reasonHeader)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", errBadReason
	}
	v := strings.TrimSpace(vals[0])
	if !validReason(v) {
		return "", errBadReason
	}
	return v, nil
}

func validReason(v string) bool {
	if v == "" || !utf8.ValidString(v) || utf8.RuneCountInString(v) > audit.MaxReasonChars {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Always generate a fresh server-side request ID; never trust client-chosen
	// X-Request-ID (prevents 24h audit deduplication bypass; docs/concepts/model.md).
	id := httpx.NewRequestID()

	peerTrusted := isTrustedPeer(r, g.trustedProxies)
	parentCtx := r.Context()
	// Extract inbound W3C traceparent ONLY from TRUSTED_PROXIES (B-3).
	if peerTrusted {
		parentCtx = otel.GetTextMapPropagator().Extract(parentCtx, propagation.HeaderCarrier(r.Header))
	}
	ctx, span := otel.Tracer("operator").Start(parentCtx, r.Method,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attribute.String("http.request.method", r.Method)),
	)
	r = r.WithContext(apierr.WithRequestID(ctx, id))
	rec := &httpx.Recorder{ResponseWriter: w}
	w = rec

	h := w.Header()
	h.Set("X-Request-ID", id)
	h.Set("Cache-Control", "no-store")
	for k, v := range securityHeaders {
		h.Set(k, v)
	}
	if urlScheme(r, g.trustedProxies) == "https" {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if len(g.origins) > 0 {
		h.Add("Vary", "Origin")
	}
	origin := r.Header.Get("Origin")
	allowedOrigin := origin != "" && g.origins[strings.ToLower(origin)]
	if allowedOrigin {
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Expose-Headers", "X-Request-ID")
	}

	var (
		op       *auth.Operator
		match    *routes.Resolution
		asMember string
		reason   string
		res      resolved
		state    *audit.State
	)
	defer func() {
		rv := recover()
		if rv != nil && rv != http.ErrAbortHandler {
			g.log.ErrorContext(r.Context(), "panic", "request_id", id, "panic", rv)
			if rec.Status == 0 {
				apierr.Internal(w, r)
			}
		}
		if state != nil {
			g.audit.SendOutcome(r.Context(), id, audit.OutcomeFor(state, rec.Status, rec.Bytes))
		}
		var matchedRoute string
		if r.URL.EscapedPath() == "/access/routes" {
			matchedRoute = "/access/routes"
		} else if match != nil && match.Route != "" {
			matchedRoute = "/services/" + match.Service + match.Route
		}
		routeLabel := matchedRoute
		if routeLabel == "" {
			routeLabel = "unmatched"
		}
		dur := time.Since(start)
		method := httpx.NormalizeMethod(r.Method)
		g.httpRequests.Inc(method, routeLabel, strconv.Itoa(rec.Status))
		g.httpDuration.Observe(dur.Seconds(), method, routeLabel)
		if matchedRoute != "" {
			span.SetName(r.Method + " " + matchedRoute)
			span.SetAttributes(attribute.String("http.route", matchedRoute))
		} else {
			span.SetName(r.Method)
		}
		if rec.Status != 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", rec.Status))
		}
		if rv != nil && rv != http.ErrAbortHandler {
			span.SetStatus(codes.Error, "panic")
		} else if rec.Status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(rec.Status))
		}
		span.End()
		g.logRequest(r, id, op, match, asMember, reason, res, rec.Status, dur)
		if rv == http.ErrAbortHandler {
			panic(rv)
		}
	}()

	if r.URL.EscapedPath() == "" {
		apierr.InvalidRequestMessage(w, r, "Request path is empty or malformed.", nil)
		return
	}
	// Reject invalid/oversized HTTP methods before writing an audit intent so
	// operator-audit does not 422 -> 503 on malformed verbs.
	if !httpx.ValidHTTPMethod(r.Method) {
		apierr.InvalidRequestMessage(w, r, "Invalid HTTP method.", nil)
		return
	}

	// 1. Preflight from an allowed origin is answered here, never forwarded.
	if r.Method == http.MethodOptions && allowedOrigin && r.Header.Get("Access-Control-Request-Method") != "" {
		h.Set("Access-Control-Allow-Methods", preflightMethods)
		h.Set("Access-Control-Allow-Headers", preflightHeaders)
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// 2. Authenticate before anything about the service list is revealed.
	op, err := g.auth.Verify(r.Context(), r.Header.Get("Authorization"))
	switch {
	case errors.Is(err, auth.ErrNoKeys):
		apierr.Unavailable(w, r)
		return
	case errors.Is(err, auth.ErrMissing):
		g.unauthorized(w, r, "missing")
		return
	case errors.Is(err, auth.ErrExpired):
		g.unauthorized(w, r, "expired")
		return
	case err != nil:
		g.unauthorized(w, r, "invalid")
		return
	}

	ip := clientIP(r, g.trustedProxies)

	// 3. Advisory UI batch route checks (not audited, never forwards).
	if r.URL.EscapedPath() == "/access/routes" {
		if r.Method != http.MethodPost {
			apierr.NotFound(w, r)
			return
		}
		g.handleAccessRoutes(w, r, id, ip, op)
		return
	}

	// 4. Parse /services/{service}/{path...}, match template (optional), and read headers.
	var pathErr error
	match, pathErr = g.registry.Resolve(r.Method, r.URL.EscapedPath())
	var asMemberErr, reasonErr error
	asMember, asMemberErr = parseAsMember(r.Header)
	reason, reasonErr = parseReason(r.Header)
	if match != nil && asMemberErr == nil && asMember != "" && match.NodeID == "" {
		// Acting as a member requires a route node so membership can be verified in its tree.
		asMemberErr = errAsMemberNoNode
	}

	// 5. Resolve node chain and acting-as member.
	resolveMember := ""
	if asMemberErr == nil {
		resolveMember = asMember
	}
	res = g.resolve(r.Context(), id, match, resolveMember)

	// 6-7. Immediate pre-forward rejections write a single finalized audit event
	// synchronously (no pending -> PATCH round trip). Requests that proceed to
	// AuthZEN and upstream forwarding write a pending intent first and PATCH outcome after.
	var rejectStatus int
	var rejectWrite func()
	switch {
	case errors.Is(pathErr, routes.ErrControlPlaneNotReady):
		rejectStatus = http.StatusServiceUnavailable
		rejectWrite = func() { apierr.Unavailable(w, r) }
	case pathErr != nil:
		rejectStatus = http.StatusBadRequest
		rejectWrite = func() {
			apierr.InvalidRequestMessage(w, r, "Malformed request path.", map[string]string{"reason": "bad_path"})
		}
	case match == nil || match.Unlisted:
		rejectStatus = http.StatusNotFound
		rejectWrite = func() { apierr.NotFound(w, r) }
	case errors.Is(asMemberErr, errAsMemberNoNode):
		rejectStatus = http.StatusBadRequest
		rejectWrite = func() {
			apierr.InvalidRequestMessage(w, r, "X-Plat5-As-Member requires a route that resolves a node.",
				map[string]string{"header": asMemberHeader, "reason": "node_required"})
		}
	case asMemberErr != nil:
		rejectStatus = http.StatusBadRequest
		rejectWrite = func() {
			apierr.InvalidRequestMessage(w, r, "Invalid X-Plat5-As-Member header.",
				map[string]string{"header": asMemberHeader, "reason": "invalid_header"})
		}
	case reasonErr != nil:
		rejectStatus = http.StatusBadRequest
		rejectWrite = func() {
			apierr.InvalidRequestMessage(w, r, "Invalid X-Plat5-Operator-Reason header.",
				map[string]string{"header": reasonHeader, "reason": "invalid_header"})
		}
	case errors.Is(res.err, identity.ErrNotFound):
		rejectStatus = http.StatusNotFound
		rejectWrite = func() { apierr.NotFoundResource(w, r, "node", match.NodeID) }
	case errors.Is(res.err, identity.ErrNotActive):
		rejectStatus = http.StatusBadRequest
		rejectWrite = func() {
			apierr.InvalidRequestMessage(w, r, "Member is not active in the target node tree.",
				map[string]string{"header": asMemberHeader, "reason": "member_not_active"})
		}
	case res.err != nil:
		rejectStatus = http.StatusServiceUnavailable
		rejectWrite = func() {
			g.log.ErrorContext(r.Context(), "identity unavailable", "request_id", id, "err", res.err)
			apierr.Unavailable(w, r)
		}
	}
	if rejectWrite != nil {
		if g.audit != nil {
			in := intent(r, id, start, ip, op, match, asMember, reason, res)
			in.Outcome = audit.Rejected
			in.Status = &rejectStatus
			zero := int64(0)
			in.ResponseBytes = &zero
			if err := g.audit.WriteIntent(r.Context(), in); err != nil {
				apierr.Unavailable(w, r)
				return
			}
		}
		rejectWrite()
		return
	}

	// 7. Buffer small non-streaming bodies for Content-Digest v2 signing (S-2) BEFORE
	// writing a pending audit intent, with a bounded read deadline cleared immediately
	// afterward so slow-trickle clients cannot hold pending audit rows open past
	// AUDIT_PENDING_TIMEOUT and streaming responses are not affected.
	var (
		contentDigest string
		bodyBuffered  bool
	)
	if g.signer != nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(g.bodyReadTimeoutFor(match)))
		var bodyErr error
		contentDigest, bodyBuffered, bodyErr = prepareBodyDigest(r)
		_ = rc.SetReadDeadline(time.Time{})
		if bodyErr != nil {
			timedOut := isReadTimeout(bodyErr)
			if g.audit != nil {
				in := intent(r, id, start, ip, op, match, asMember, reason, res)
				in.Outcome = audit.Rejected
				zero := int64(0)
				in.ResponseBytes = &zero
				if timedOut || r.Context().Err() == nil {
					status := http.StatusBadRequest
					in.Status = &status
				}
				if err := g.audit.WriteIntent(context.WithoutCancel(r.Context()), in); err != nil {
					if timedOut || r.Context().Err() == nil {
						apierr.Unavailable(w, r)
					}
					return
				}
			}
			if !timedOut && r.Context().Err() != nil {
				return
			}
			apierr.InvalidRequestMessage(w, r, "Failed to read request body.", nil)
			return
		}
	}

	// Nothing past authentication forwards until the audit intent is written.
	if g.audit != nil {
		in := intent(r, id, start, ip, op, match, asMember, reason, res)
		state = &audit.State{OccurredAt: in.OccurredAt}
		r = r.WithContext(audit.WithState(r.Context(), state))
		if err := g.audit.WriteIntent(r.Context(), in); err != nil {
			apierr.Unavailable(w, r)
			return
		}
	}

	// 8. Authorize live via AuthZEN (fail closed, no cache).
	if authz := g.currentAuthorizer(); authz != nil {
		authzReq := buildAuthZENRequest(op, match, r.Method, res, asMember, reason, ip, id)
		decision, err := authz.Evaluate(r.Context(), authzReq)
		if err != nil {
			g.log.ErrorContext(r.Context(), "authorizer unavailable", "request_id", id, "service", match.Service, "err", err)
			apierr.Unavailable(w, r)
			return
		}
		if !decision.Allowed {
			if state != nil && decision.Reason != "" {
				state.Details = marshalPolicyReasonDetails(decision.Reason)
			}
			apierr.Forbidden(w, r, decision.Reason)
			return
		}
	}

	// 9. Bound client request-body reads on unbuffered requests (e.g. normal mutating
	// requests when signing is off, or >64 KiB streaming uploads) so slow-trickle
	// clients cannot hold pending audit rows open past AUDIT_PENDING_TIMEOUT.
	// The read deadline is cleared as soon as the body finishes reading so streaming
	// responses are unaffected.
	var bodyDL *readDeadlineBody
	if !bodyBuffered && r.Body != nil && r.Body != http.NoBody {
		maxTotal := g.bodyReadTimeoutFor(match)
		idle := min(defaultBodyIdleTimeout, maxTotal)
		bodyDL = newReadDeadlineBody(r.Body, http.NewResponseController(w), idle, maxTotal)
		defer bodyDL.Clear()
		r.Body = bodyDL
	}

	f := &forward{
		res:           match,
		operatorID:    op.ID,
		chain:         res.chain,
		peerTrusted:   peerTrusted,
		contentDigest: contentDigest,
		bodyDL:        bodyDL,
		startedAt:     time.Now(),
	}
	if asMember != "" {
		f.member = asMember
	}
	r = r.WithContext(context.WithValue(r.Context(), forwardKey{}, f))
	if state != nil {
		state.Forwarded = true
	}
	g.proxy.ServeHTTP(w, r)
}

func (g *Gateway) bodyReadTimeoutFor(match *routes.Resolution) time.Duration {
	if g.bodyReadTimeout > 0 {
		return g.bodyReadTimeout
	}
	if match != nil && match.Timeout > 0 {
		return match.Timeout
	}
	if g.defaultTimeout > 0 {
		return g.defaultTimeout
	}
	return defaultUpstreamTimeout
}

func (g *Gateway) unauthorized(w http.ResponseWriter, r *http.Request, reason string) {
	g.unauthenticated.Inc(reason)
	apierr.Unauthorized(w, r, reason)
}
