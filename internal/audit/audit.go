// Package audit writes the operator audit log from the gateway. Contract: docs/concepts/audit.md.
// The intent is written before the gateway answers or forwards, and the client waits on it.
// The outcome follows in the background. Audit is on or off for the whole deployment.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/metrics"
)

// Headers a service sets on its response for the audit log, as Plat5 defines them. The
// gateway strips every X-Plat5-Audit-* header from responses, on every route.
const (
	HeaderPrefix       = "X-Plat5-Audit-"
	DetailsHeader      = "X-Plat5-Audit-Details"
	CreatedHeader      = "X-Plat5-Audit-Created"
	MaxCreatedLen      = 128
	MaxDetailsBytes    = 4096
	MaxActorBytes      = 1024
	MaxIDLen           = 256
	MaxNodes           = 32
	MaxServiceLen      = 128
	MaxRouteLen        = 2048
	MaxParams          = 32
	MaxParamNameLen    = 64
	MaxParamValueBytes = 4096
	MaxIPLen           = 256
	MaxUserAgentChars  = 512
	MaxPathChars       = 2048
	MaxReasonChars     = 256

	intentAttempts       = 3
	intentAttemptTimeout = 500 * time.Millisecond
	// The client waits on the intent, so every attempt fits in this.
	intentBudget = time.Second

	outcomeQueue          = 10_000
	outcomeInFlight       = 64
	outcomeAttemptTimeout = 2 * time.Second
)

// Wait before each outcome retry. About five minutes in all, then the event stays pending.
var outcomeBackoff = []time.Duration{
	200 * time.Millisecond,
	time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
	time.Minute,
	time.Minute,
	time.Minute,
	time.Minute,
}

// ErrIntentNotWritten means the gateway did not see the intent written. The caller answers
// 503 and does not forward.
var ErrIntentNotWritten = errors.New("audit intent not written")

type Actor struct {
	Issuer     string  `json:"issuer"`
	OperatorID string  `json:"operator_id"`
	Email      *string `json:"email"`
	ClientID   *string `json:"client_id"`
}

// ActingAs is the member an X-Plat5-As-Member request acted as, once the member passed the check.
type ActingAs struct {
	MemberID string `json:"member_id"`
	Type     string `json:"type"`
}

// Node is one node of the route node's chain.
type Node struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Intent is everything the gateway knows before it answers or forwards. RequestID is in the URL.
// When Outcome is set (e.g. an immediate pre-forward rejection), operator-audit stores the
// finalized event in a single write and no follow-up PATCH is needed.
type Intent struct {
	RequestID     string            `json:"-"`
	OccurredAt    string            `json:"occurred_at"`
	Actor         Actor             `json:"actor"`
	ActingAs      *ActingAs         `json:"acting_as"`
	Reason        *string           `json:"reason"`
	RootID        *string           `json:"root_id"`
	Nodes         []Node            `json:"nodes"`
	Service       *string           `json:"service"`
	Method        string            `json:"method"`
	Route         *string           `json:"route"`
	Params        map[string]string `json:"params"`
	Path          *string           `json:"path"`
	IP            string            `json:"ip"`
	UserAgent     *string           `json:"user_agent"`
	Outcome       OutcomeKind       `json:"outcome,omitempty"`
	Status        *int              `json:"status,omitempty"`
	ResponseBytes *int64            `json:"response_bytes,omitempty"`
	Details       json.RawMessage   `json:"details,omitempty"`
	CreatedID     *string           `json:"created_id,omitempty"`
}

type OutcomeKind string

const (
	// Rejected means the gateway answered without calling the service.
	Rejected OutcomeKind = "rejected"
	// Responded means the service answered.
	Responded OutcomeKind = "responded"
	// NoResponse means the gateway called the service and got no answer.
	NoResponse OutcomeKind = "no_response"
)

type Outcome struct {
	// OccurredAt echoes the intent's occurred_at so operator-audit can prune to one partition.
	OccurredAt string      `json:"occurred_at,omitempty"`
	Outcome    OutcomeKind `json:"outcome"`
	// Status is what the gateway answered with. Nil when the client was gone first.
	Status        *int            `json:"status"`
	ResponseBytes int64           `json:"response_bytes"`
	Details       json.RawMessage `json:"details"`
	CreatedID     *string         `json:"created_id"`
}

// State is what the gateway learns about a request between its intent and its outcome.
type State struct {
	// OccurredAt is the intent's occurred_at timestamp, echoed on the outcome for partition pruning.
	OccurredAt string
	// Forwarded means the gateway handed the request to the upstream.
	Forwarded bool
	// UpstreamStatus is set when the upstream answers.
	UpstreamStatus int
	Details        json.RawMessage
	CreatedID      *string
	// ClientGone means the client left before the gateway could answer.
	ClientGone bool
}

type stateKey struct{}

// WithState carries s to the proxy hooks, which see only the request.
func WithState(ctx context.Context, s *State) context.Context {
	return context.WithValue(ctx, stateKey{}, s)
}

// StateFrom is the request's State, or nil when audit is off.
func StateFrom(ctx context.Context) *State {
	s, _ := ctx.Value(stateKey{}).(*State)
	return s
}

// OutcomeFor is how the request ended. written is the status the gateway wrote, 0 for none.
func OutcomeFor(s *State, written int, responseBytes int64) Outcome {
	out := Outcome{OccurredAt: s.OccurredAt, ResponseBytes: responseBytes}
	status := func(code int) *int {
		if code == 0 {
			return nil
		}
		return &code
	}
	switch {
	case s.UpstreamStatus != 0:
		out.Outcome = Responded
		out.Status = status(s.UpstreamStatus)
		out.Details = s.Details
		out.CreatedID = s.CreatedID
	case s.Forwarded:
		out.Outcome = NoResponse
		if !s.ClientGone {
			out.Status = status(written)
		}
	default:
		out.Outcome = Rejected
		out.Status = status(written)
		out.Details = s.Details
	}
	return out
}

// ParseDetails is the details header as one JSON object of visible ASCII within the cap.
// ok is false when the header is there but unusable; the event then records null.
func ParseDetails(values []string) (details json.RawMessage, ok bool) {
	if len(values) != 1 {
		return nil, false
	}
	v := values[0]
	if len(v) > MaxDetailsBytes {
		return nil, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return nil, false
		}
	}
	v = strings.TrimSpace(v)
	// Postgres cannot store a NUL in jsonb. An event with it would never get its outcome.
	if !strings.HasPrefix(v, "{") || strings.Contains(v, `\u0000`) || !json.Valid([]byte(v)) {
		return nil, false
	}
	return json.RawMessage(v), true
}

// ParseCreated is the created header as one id: visible ASCII, one path segment, within
// the cap. ok is false when the header is there but unusable; the event then records null.
func ParseCreated(values []string) (id *string, ok bool) {
	if len(values) != 1 {
		return nil, false
	}
	v := values[0]
	if !httpx.ValidSegmentID(v, MaxCreatedLen) {
		return nil, false
	}
	return &v, true
}

// Text makes s storable: invalid UTF-8 and NUL become U+FFFD.
func Text(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.ReplaceAll(s, "\x00", "�")
}

// TruncateBytes makes s storable with Text and caps it at maxBytes UTF-8 bytes
// without splitting a multi-byte rune.
func TruncateBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	s = Text(s)
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// UserAgent is the header cut to MaxUserAgentChars characters, or nil when absent.
func UserAgent(s string) *string {
	if s == "" {
		return nil
	}
	s = Text(s)
	if utf8.RuneCountInString(s) > MaxUserAgentChars {
		s = string([]rune(s)[:MaxUserAgentChars])
	}
	return &s
}

// Path is an unmatched request's raw path, cut to MaxPathChars.
func Path(escaped string) string {
	s := Text(escaped)
	if utf8.RuneCountInString(s) > MaxPathChars {
		s = string([]rune(s)[:MaxPathChars])
	}
	return s
}

// Timestamp is RFC 3339, UTC, milliseconds: 2026-10-09T18:30:00.123Z.
func Timestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

type Config struct {
	// URL is operator-audit's internal base URL.
	URL     string
	Log     *slog.Logger
	Metrics *metrics.Registry
	// Client is for tests. Default is a plain client; each write sets its own deadline.
	Client *http.Client
}

// Writer sends intents and outcomes to operator-audit.
type Writer struct {
	url    string
	client *http.Client
	log    *slog.Logger

	queue   chan queued
	waiting atomic.Int64
	mu      sync.RWMutex
	closed  bool
	// ctx ends when shutdown runs out of time. It aborts outcome retries.
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	backoff []time.Duration

	writes   *metrics.Counter
	duration *metrics.Histogram
}

type queued struct {
	requestID string
	outcome   Outcome
	spanCtx   trace.SpanContext
}

// New starts the outcome sender. Call Close on shutdown.
func New(cfg Config) *Writer {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client := cfg.Client
	if client == nil {
		client = httpx.NoRedirectClient(httpx.NewTransport(0))
	} else if client.CheckRedirect == nil {
		cp := *client
		cp.CheckRedirect = refuseRedirect
		client = &cp
	}
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &Writer{
		url:     strings.TrimRight(cfg.URL, "/"),
		client:  client,
		log:     cfg.Log,
		queue:   make(chan queued, outcomeQueue),
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		backoff: outcomeBackoff,
		writes: reg.Counter("audit_writes_total",
			"Audit writes to operator-audit, by write and result.", "write", "result"),
		duration: reg.Histogram("audit_intent_duration_seconds",
			"Time the client waited on the audit intent, by result.",
			[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5}, "result"),
	}
	for _, r := range []string{"ok", "failed"} {
		w.writes.Add(0, "intent", r)
	}
	for _, r := range []string{"ok", "failed", "dropped", "not_found"} {
		w.writes.Add(0, "outcome", r)
	}
	reg.GaugeFunc("audit_queue_depth", "Queued background audit outcomes waiting to be sent to operator-audit.",
		func() float64 { return float64(w.waiting.Load()) })
	go w.run()
	return w
}

func (w *Writer) eventURL(requestID string) string {
	return w.url + "/internal/events/" + url.PathEscape(requestID)
}

// WriteIntent writes the intent, retrying within the budget. A client that leaves does
// not cancel it. Err means the gateway did not see it written.
func (w *Writer) WriteIntent(ctx context.Context, in *Intent) error {
	ctx = context.WithoutCancel(ctx)
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntentNotWritten, err)
	}
	start := time.Now()
	deadline := start.Add(intentBudget)
	var last string
	for range intentAttempts {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		status, err := w.send(ctx, http.MethodPut, in.RequestID, body, min(left, intentAttemptTimeout))
		if err == nil && (status == http.StatusOK || status == http.StatusCreated) {
			w.writes.Inc("intent", "ok")
			w.duration.Observe(time.Since(start).Seconds(), "ok")
			return nil
		}
		if err != nil {
			last = err.Error()
			continue
		}
		last = fmt.Sprintf("operator-audit returned status %d", status)
		// A 4xx is the same on every try: a bug.
		if status >= 400 && status < 500 {
			break
		}
	}
	w.log.ErrorContext(ctx, "audit intent not written; not forwarding", "request_id", in.RequestID, "err", last)
	w.writes.Inc("intent", "failed")
	w.duration.Observe(time.Since(start).Seconds(), "failed")
	return ErrIntentNotWritten
}

// SendOutcome queues the outcome, capturing the caller's span context for trace
// correlation. It never waits. A full queue drops it and the event stays pending.
func (w *Writer) SendOutcome(ctx context.Context, requestID string, out Outcome) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.log.WarnContext(ctx, "audit outcome after shutdown; event stays pending", "request_id", requestID)
		w.writes.Inc("outcome", "dropped")
		return
	}
	var spanCtx trace.SpanContext
	if ctx != nil {
		spanCtx = trace.SpanContextFromContext(ctx)
	}
	w.waiting.Add(1)
	select {
	case w.queue <- queued{requestID: requestID, outcome: out, spanCtx: spanCtx}:
	default:
		w.waiting.Add(-1)
		w.log.WarnContext(ctx, "audit outcome queue full; event stays pending", "request_id", requestID)
		w.writes.Inc("outcome", "dropped")
	}
}

// Close stops taking outcomes and sends what is queued until ctx ends. What is left
// then stays pending.
func (w *Writer) Close(ctx context.Context) error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
	}
	left := w.waiting.Load()
	w.cancel()
	<-w.done
	return fmt.Errorf("%d audit outcomes not sent at shutdown; their events stay pending", left)
}

func (w *Writer) run() {
	defer close(w.done)
	slots := make(chan struct{}, outcomeInFlight)
	var wg sync.WaitGroup
	var droppedOnShutdown int64
	for q := range w.queue {
		if w.ctx.Err() != nil {
			// Shutdown timed out: short-circuit instead of spawning thousands of cancelled goroutines.
			droppedOnShutdown++
			w.waiting.Add(-1)
			w.writes.Inc("outcome", "dropped")
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-w.ctx.Done():
			droppedOnShutdown++
			w.waiting.Add(-1)
			w.writes.Inc("outcome", "dropped")
			continue
		}
		wg.Add(1)
		go func(q queued) {
			defer wg.Done()
			w.writeOutcome(q)
			w.waiting.Add(-1)
			<-slots
		}(q)
	}
	wg.Wait()
	if droppedOnShutdown > 0 {
		w.log.Error("audit outcomes dropped after shutdown timeout; events stay pending", "count", droppedOnShutdown)
	}
	w.cancel()
}

// writeOutcome PATCHes until operator-audit takes it, says there is no intent, or the
// backoff runs out. An outcome applies once, so a retry after a lost reply is harmless.
func (w *Writer) writeOutcome(q queued) {
	sendCtx := w.ctx
	if q.spanCtx.IsValid() {
		sendCtx = trace.ContextWithSpanContext(sendCtx, q.spanCtx)
	}
	body, err := json.Marshal(q.outcome)
	if err != nil {
		w.log.ErrorContext(sendCtx, "audit outcome not encoded; event stays pending", "request_id", q.requestID, "err", err)
		w.writes.Inc("outcome", "failed")
		return
	}
	waits := w.backoff
	for {
		status, err := w.send(sendCtx, http.MethodPatch, q.requestID, body, outcomeAttemptTimeout)
		switch {
		case err == nil && status >= 200 && status < 300:
			w.writes.Inc("outcome", "ok")
			return
		case err == nil && status == http.StatusNotFound:
			// The intent never landed (the 503 path). Nothing to finish.
			w.writes.Inc("outcome", "not_found")
			return
		case err == nil && status >= 400 && status < 500:
			w.log.ErrorContext(sendCtx, "operator-audit refused the outcome; event stays pending", "request_id", q.requestID, "status", status)
			w.writes.Inc("outcome", "failed")
			return
		}
		if w.ctx.Err() != nil {
			w.log.ErrorContext(sendCtx, "audit outcome not sent before shutdown; event stays pending", "request_id", q.requestID)
			w.writes.Inc("outcome", "dropped")
			return
		}
		if len(waits) == 0 {
			w.log.ErrorContext(sendCtx, "audit outcome not written; event stays pending", "request_id", q.requestID, "status", status, "err", err)
			w.writes.Inc("outcome", "failed")
			return
		}
		t := time.NewTimer(waits[0])
		select {
		case <-t.C:
		case <-w.ctx.Done():
			t.Stop()
		}
		waits = waits[1:]
	}
}

func (w *Writer) send(ctx context.Context, method, requestID string, body []byte, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, w.eventURL(requestID), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-ID", requestID)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
	res, err := w.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	_ = res.Body.Close()
	return res.StatusCode, nil
}
