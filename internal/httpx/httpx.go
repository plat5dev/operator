// Package httpx holds small HTTP and identifier helpers shared by the operator gateway
// and operator-audit binaries.
package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"
)

var (
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// RFC 9110 token up to 32 bytes.
	httpMethodRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$")
)

// NewTransport returns a pooled HTTP transport with sane dial, TLS, and idle timeouts.
func NewTransport(responseHeaderTimeout time.Duration) *http.Transport {
	return NewTransportWithTimeouts(5*time.Second, responseHeaderTimeout)
}

// NewTransportWithTimeouts returns a pooled HTTP transport with explicit connect
// (dial) and response-header (read) timeouts.
func NewTransportWithTimeouts(connectTimeout, responseHeaderTimeout time.Duration) *http.Transport {
	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
	}
}

// NoRedirectClient wraps tr in an *http.Client that never follows HTTP redirects.
func NoRedirectClient(tr http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Healthcheck probes http://127.0.0.1:<port>/health/ready with a short timeout.
// Used by distroless container HEALTHCHECK probes (S-5).
func Healthcheck(port int) error {
	return HealthcheckPath(port, "/health/ready")
}

// HealthcheckLive probes http://127.0.0.1:<port>/health/live with a short timeout.
func HealthcheckLive(port int) error {
	return HealthcheckPath(port, "/health/live")
}

// HealthcheckPath probes http://127.0.0.1:<port><path> with a short timeout.
func HealthcheckPath(port int, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := NoRedirectClient(&http.Transport{DisableKeepAlives: true})
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("healthcheck %s returned status %d", url, res.StatusCode)
	}
	return nil
}

// ParseHealthcheckArgs parses arguments to the "healthcheck" subcommand,
// supporting an optional --live flag (default probes /health/ready).
func ParseHealthcheckArgs(args []string) (bool, error) {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	live := fs.Bool("live", false, "probe /health/live instead of /health/ready")
	if err := fs.Parse(args); err != nil {
		return false, err
	}
	if fs.NArg() > 0 {
		return false, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return *live, nil
}

// NewRequestID generates a random 32-hex-character request correlation id.
func NewRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ValidRequestID reports whether s is a valid X-Request-ID value.
func ValidRequestID(s string) bool {
	return requestIDRe.MatchString(s)
}

// ValidHTTPMethod reports whether method is a valid RFC 9110 token within 32 bytes.
func ValidHTTPMethod(method string) bool {
	return httpMethodRe.MatchString(method)
}

// ValidSegmentID reports whether s is a single visible-ASCII path segment within maxLen bytes:
// non-empty, not "." or "..", and free of whitespace, control chars, '/', '\', '?', and '#'.
func ValidSegmentID(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] > 0x7e || s[i] == '/' || s[i] == '\\' || s[i] == '?' || s[i] == '#' {
			return false
		}
	}
	return true
}

// WriteStatus writes a small JSON health/status response.
func WriteStatus(w http.ResponseWriter, code int, status string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
}

// WriteHealth writes a JSON health/readiness response with structured checks.
func WriteHealth(w http.ResponseWriter, code int, status string, checks map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"checks": checks,
	})
}

// Recorder wraps an http.ResponseWriter to capture the final status code and body bytes written.
// Unwrap preserves http.ResponseController / Flusher support for streaming proxies.
type Recorder struct {
	http.ResponseWriter
	Status int
	Bytes  int64
}

func (r *Recorder) WriteHeader(code int) {
	// A 1xx informational response is not the final status.
	if r.Status == 0 && code >= 200 {
		r.Status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *Recorder) Write(b []byte) (int, error) {
	if r.Status == 0 {
		r.Status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.Bytes += int64(n)
	return n, err
}

func (r *Recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// NormalizeMethod returns method if it is a standard HTTP method, or "OTHER".
// Used for low-cardinality metric labels.
func NormalizeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}
