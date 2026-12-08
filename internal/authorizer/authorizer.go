// Package authorizer calls an external OpenID AuthZEN 1.0 policy decision point.
// Contract: docs/reference/gateway.md#authorizer-openid-authzen-10.
package authorizer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/metrics"
)

const (
	DefaultTimeout    = 2 * time.Second
	DefaultAuthScheme = "Bearer"
	maxAuthSchemeLen  = 64
	maxRespBytes      = 1 << 20
	maxReasonChars    = 512
	// maxBatchChunk caps each AuthZEN /access/v1/evaluations request so large
	// batches cannot exceed PDP body limits or stall a single RPC.
	maxBatchChunk = 50
	maxBatchItems = 500
	authorizerLbl = "operator"
)

// ValidAuthScheme reports whether s is a valid RFC 7235 / RFC 9110 auth-scheme
// token (1*tchar, bounded to 64 bytes).
func ValidAuthScheme(s string) bool {
	if len(s) == 0 || len(s) > maxAuthSchemeLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTchar(s[i]) {
			return false
		}
	}
	return true
}

func isTchar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

// ErrUnavailable means the PDP could not be reached or answered something invalid.
// The gateway fails closed with 503.
var ErrUnavailable = errors.New("authorizer unavailable")

type Subject struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Resource struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Request struct {
	Subject  Subject        `json:"subject"`
	Action   Action         `json:"action"`
	Resource Resource       `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

type BatchItem struct {
	Action   Action         `json:"action"`
	Resource Resource       `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

type Result struct {
	Allowed bool
	Reason  string
}

type Config struct {
	URL        string
	Timeout    time.Duration
	Token      string
	AuthScheme string
	Metrics    *metrics.Registry
	// HTTPClient is optional (mainly for tests). Redirects are never followed.
	HTTPClient *http.Client
}

type Client struct {
	baseURL    string
	timeout    time.Duration
	token      string
	authScheme string
	client     *http.Client
	requests   *metrics.Counter
	duration   *metrics.Histogram
}

// AuthScheme returns the HTTP Authorization scheme sent when Token is non-empty.
func (c *Client) AuthScheme() string {
	return c.authScheme
}

func New(cfg Config) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	authScheme := cfg.AuthScheme
	if authScheme == "" {
		authScheme = DefaultAuthScheme
	} else if !strings.ContainsAny(authScheme, "\r\n") {
		if trimmed := strings.TrimSpace(authScheme); trimmed == "" {
			authScheme = DefaultAuthScheme
		} else {
			authScheme = trimmed
		}
	}
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = httpx.NoRedirectClient(httpx.NewTransport(timeout))
	} else if httpClient.CheckRedirect == nil {
		cp := *httpClient
		cp.CheckRedirect = refuseRedirect
		httpClient = &cp
	}
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	c := &Client{
		baseURL:    strings.TrimRight(cfg.URL, "/"),
		timeout:    timeout,
		token:      cfg.Token,
		authScheme: authScheme,
		client:     httpClient,
		requests: reg.Counter("authorizer_requests_total",
			"Outbound AuthZEN PDP requests by authorizer, operation and result.",
			"authorizer", "operation", "result"),
		duration: reg.Histogram("authorizer_duration_seconds",
			"Outbound AuthZEN PDP request latency in seconds.",
			[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
			"authorizer", "operation"),
	}
	for _, r := range []string{"allow", "deny", "error"} {
		c.requests.Add(0, authorizerLbl, "evaluation", r)
	}
	for _, r := range []string{"ok", "error"} {
		c.requests.Add(0, authorizerLbl, "evaluations", r)
	}
	return c
}

// Evaluate calls POST {url}/access/v1/evaluation live (no caching).
func (c *Client) Evaluate(ctx context.Context, req Request) (Result, error) {
	start := time.Now()
	body, err := json.Marshal(req)
	if err != nil {
		c.observe("evaluation", "error", start)
		return Result{}, fmt.Errorf("%w: marshal: %v", ErrUnavailable, err)
	}
	raw, err := c.post(ctx, "/access/v1/evaluation", reqIDFromContext(req.Context), body)
	if err != nil {
		c.observe("evaluation", "error", start)
		return Result{}, err
	}
	var resp evalResponse
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Decision == nil {
		c.observe("evaluation", "error", start)
		return Result{}, fmt.Errorf("%w: invalid evaluation response", ErrUnavailable)
	}
	res := Result{Allowed: *resp.Decision, Reason: extractReason(resp.Context)}
	if res.Allowed {
		c.observe("evaluation", "allow", start)
	} else {
		c.observe("evaluation", "deny", start)
	}
	return res, nil
}

// EvaluateBatch calls POST {url}/access/v1/evaluations with execute_all semantics,
// chunking large slices into bounded RPCs of maxBatchChunk items.
func (c *Client) EvaluateBatch(ctx context.Context, subject Subject, reqCtx map[string]any, items []BatchItem) ([]Result, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) > maxBatchItems {
		return nil, fmt.Errorf("%w: batch size %d exceeds maximum %d", ErrUnavailable, len(items), maxBatchItems)
	}
	out := make([]Result, 0, len(items))
	for startIdx := 0; startIdx < len(items); startIdx += maxBatchChunk {
		endIdx := min(startIdx+maxBatchChunk, len(items))
		chunk, err := c.evaluateBatchChunk(ctx, subject, reqCtx, items[startIdx:endIdx])
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
	return out, nil
}

func (c *Client) evaluateBatchChunk(ctx context.Context, subject Subject, reqCtx map[string]any, items []BatchItem) ([]Result, error) {
	start := time.Now()
	payload := struct {
		Subject     Subject        `json:"subject"`
		Context     map[string]any `json:"context,omitempty"`
		Options     map[string]any `json:"options"`
		Evaluations []BatchItem    `json:"evaluations"`
	}{
		Subject:     subject,
		Context:     reqCtx,
		Options:     map[string]any{"evaluations_semantic": "execute_all"},
		Evaluations: items,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		c.observe("evaluations", "error", start)
		return nil, fmt.Errorf("%w: marshal batch: %v", ErrUnavailable, err)
	}
	raw, err := c.post(ctx, "/access/v1/evaluations", reqIDFromContext(reqCtx), body)
	if err != nil {
		c.observe("evaluations", "error", start)
		return nil, err
	}
	var resp struct {
		Evaluations []evalResponse `json:"evaluations"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Evaluations) != len(items) {
		c.observe("evaluations", "error", start)
		return nil, fmt.Errorf("%w: invalid batch evaluation response", ErrUnavailable)
	}
	out := make([]Result, len(items))
	for i, ev := range resp.Evaluations {
		if ev.Decision == nil {
			c.observe("evaluations", "error", start)
			return nil, fmt.Errorf("%w: missing decision at index %d", ErrUnavailable, i)
		}
		out[i] = Result{Allowed: *ev.Decision, Reason: extractReason(ev.Context)}
	}
	c.observe("evaluations", "ok", start)
	return out, nil
}

type evalResponse struct {
	Decision *bool          `json:"decision"`
	Context  map[string]any `json:"context"`
}

func (c *Client) post(ctx context.Context, path, requestID string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if requestID != "" {
		req.Header.Set("X-Request-ID", requestID)
	}
	if c.token != "" {
		if !ValidAuthScheme(c.authScheme) {
			return nil, fmt.Errorf("%w: invalid auth scheme %q", ErrUnavailable, c.authScheme)
		}
		req.Header.Set("Authorization", c.authScheme+" "+c.token)
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("%w: status %d", ErrUnavailable, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxRespBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrUnavailable, err)
	}
	if len(raw) > maxRespBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrUnavailable, maxRespBytes)
	}
	return raw, nil
}

func (c *Client) observe(operation, result string, start time.Time) {
	c.requests.Inc(authorizerLbl, operation, result)
	c.duration.Observe(time.Since(start).Seconds(), authorizerLbl, operation)
}

func reqIDFromContext(m map[string]any) string {
	if m == nil {
		return ""
	}
	s, _ := m["request_id"].(string)
	return s
}

func extractReason(ctx map[string]any) string {
	if ctx == nil {
		return ""
	}
	raw, ok := ctx["reason"].(string)
	if !ok {
		return ""
	}
	s := strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(raw, ""), "\x00", ""))
	if utf8.RuneCountInString(s) > maxReasonChars {
		s = string([]rune(s)[:maxReasonChars])
	}
	return s
}
