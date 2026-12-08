package events

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/plat5dev/operator/internal/apierr"
)

// faultStore is a thin error-injection wrapper strictly for testing 503 vs 500
// error mapping; all functional handler tests run against real Postgres (Q-2).
type faultStore struct {
	err error
}

func (f *faultStore) CreateIntent(context.Context, *Intent) (bool, error) { return false, f.err }
func (f *faultStore) ApplyOutcome(context.Context, string, *Outcome) (bool, error) {
	return false, f.err
}
func (f *faultStore) List(context.Context, Filter) ([]*Event, bool, error) { return nil, false, f.err }
func (f *faultStore) ExportHead(context.Context) (Cursor, error)           { return Cursor{}, f.err }
func (f *faultStore) ExportPage(context.Context, Cursor, int) (ExportPageResult, error) {
	return ExportPageResult{}, f.err
}

func newHandlerMux(s store, fixedNow time.Time) (*Handler, http.Handler) {
	h := NewHandler(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.wait = 40 * time.Millisecond
	if !fixedNow.IsZero() {
		h.now = func() time.Time { return fixedNow }
	}
	m := http.NewServeMux()
	h.MountInternal(m)
	h.MountPublic(m)
	srv := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.ServeHTTP(w, r.WithContext(apierr.WithRequestID(r.Context(), "req")))
	})
	return h, srv
}

func call(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func errEnvelope(t *testing.T, w *httptest.ResponseRecorder) (string, map[string]any) {
	t.Helper()
	var e struct {
		Error struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("body %q: %v", w.Body, err)
	}
	return e.Error.Code, e.Error.Details
}

func code(t *testing.T, w *httptest.ResponseRecorder) string {
	c, _ := errEnvelope(t, w)
	return c
}

func liveIntentJSON(t *testing.T, at time.Time, over map[string]any) string {
	t.Helper()
	if over == nil {
		over = map[string]any{}
	}
	cp := map[string]any{
		"occurred_at": at.UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	for k, v := range over {
		cp[k] = v
	}
	return string(intentJSON(t, cp))
}

func TestIntentThenOutcomeAndPayloadLimit(t *testing.T) {
	s := writerStore(t)
	at := time.Now().UTC().Truncate(time.Millisecond)
	_, h := newHandlerMux(s, at)
	body := liveIntentJSON(t, at, nil)

	if w := call(h, "PUT", "/internal/events/r1", body); w.Code != 201 {
		t.Fatalf("intent %d %s", w.Code, w.Body)
	}
	if w := call(h, "PUT", "/internal/events/r1", body); w.Code != 200 {
		t.Fatalf("retried intent %d", w.Code)
	}
	if w := call(h, "PUT", "/internal/events/r2", `{"method":"GET"}`); w.Code != 422 || code(t, w) != "VALIDATION_ERROR" {
		t.Fatalf("bad intent %d %s", w.Code, w.Body)
	}
	// Oversized body (> 64 KiB) returns 413 PAYLOAD_TOO_LARGE with max_size_bytes.
	oversized := `{"pad":"` + strings.Repeat("a", maxBodyBytes+100) + `"}`
	wBig := call(h, "PUT", "/internal/events/r-big", oversized)
	cBig, detBig := errEnvelope(t, wBig)
	if wBig.Code != 413 || cBig != "PAYLOAD_TOO_LARGE" || detBig["max_size_bytes"] != float64(maxBodyBytes) {
		t.Fatalf("oversized body: status=%d code=%s details=%+v", wBig.Code, cBig, detBig)
	}

	outcome := `{"outcome":"responded","status":200,"response_bytes":3,"details":{"a":1},"created_id":null}`
	if w := call(h, "PATCH", "/internal/events/r1", outcome); w.Code != 204 {
		t.Fatalf("outcome %d %s", w.Code, w.Body)
	}
	if w := call(h, "PATCH", "/internal/events/r1", `{"outcome":"rejected","status":503,"response_bytes":0}`); w.Code != 204 {
		t.Fatalf("second outcome %d", w.Code)
	}
	stored, _, err := s.List(context.Background(), Filter{Limit: 10, RequestID: "r1"})
	if err != nil || len(stored) != 1 || stored[0].Outcome != OutcomeResponded {
		t.Fatalf("a final event changed: %+v %v", stored, err)
	}
	if w := call(h, "PATCH", "/internal/events/r9", outcome); w.Code != 404 {
		t.Fatalf("no intent %d", w.Code)
	}
	if w := call(h, "PATCH", "/internal/events/r1", `{"outcome":"pending"}`); w.Code != 422 {
		t.Fatalf("pending outcome %d", w.Code)
	}
}

func TestList(t *testing.T) {
	s := writerStore(t)
	at := time.Now().UTC().Truncate(time.Millisecond)
	_, h := newHandlerMux(s, at)
	if w := call(h, "PUT", "/internal/events/r1", liveIntentJSON(t, at, nil)); w.Code != 201 {
		t.Fatalf("put %d %s", w.Code, w.Body)
	}

	w := call(h, "GET", "/operator-audit-events?operator_id=op_1&limit=10", "")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got struct {
		AuditEvents []map[string]any `json:"audit_events"`
		HasMore     *bool            `json:"has_more"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.AuditEvents) != 1 || got.HasMore == nil {
		t.Fatalf("%s", w.Body)
	}
	e := got.AuditEvents[0]
	if e["occurred_at"] != at.Format("2006-01-02T15:04:05.000Z") || e["outcome"] != "pending" {
		t.Fatalf("%v", e)
	}
	for _, k := range []string{"status", "response_bytes", "details", "created_id", "path"} {
		if v, ok := e[k]; !ok || v != nil {
			t.Errorf("%s = %v, want null", k, v)
		}
	}
	if e["service"] != "identity" || e["root_id"] != "01jbx9q3t5vk8m2n4p6r7s8t9w" || len(e["nodes"].([]any)) != 2 {
		t.Fatalf("%v", e)
	}
	if a := e["acting_as"].(map[string]any); a["member_id"] != "01jbyb0d1e2f3g4h5j6k7m8n9p" || a["type"] != "user" {
		t.Fatalf("acting_as %v", a)
	}
	if _, ok := e["decision"]; ok {
		t.Error("decision is not a field")
	}
	if actor := e["actor"].(map[string]any); actor["email"] != nil || actor["client_id"] != "console" {
		t.Fatalf("actor %v", actor)
	}

	if w := call(h, "GET", "/operator-audit-events?organization_id=x", ""); w.Code != 422 {
		t.Fatalf("unknown filter %d", w.Code)
	}
}

func TestStoreErrorMapping(t *testing.T) {
	intentBody := string(intentJSON(t, nil))
	outcomeBody := `{"outcome":"responded","status":200,"response_bytes":0}`

	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode string
	}{
		{"deadline exceeded", context.DeadlineExceeded, 503, "SERVICE_UNAVAILABLE"},
		{"canceled", context.Canceled, 503, "SERVICE_UNAVAILABLE"},
		{"bad conn", driver.ErrBadConn, 503, "SERVICE_UNAVAILABLE"},
		{"pg connect error", &pgconn.ConnectError{}, 503, "SERVICE_UNAVAILABLE"},
		{"pg sqlstate 08", &pgconn.PgError{Code: "08006"}, 503, "SERVICE_UNAVAILABLE"},
		{"pg sqlstate 53", &pgconn.PgError{Code: "53300"}, 503, "SERVICE_UNAVAILABLE"},
		{"pg sqlstate 57", &pgconn.PgError{Code: "57P03"}, 503, "SERVICE_UNAVAILABLE"},
		{"unexpected error", errors.New("unexpected"), 500, "INTERNAL_ERROR"},
		{"pg data error", &pgconn.PgError{Code: "22P02"}, 500, "INTERNAL_ERROR"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, h := newHandlerMux(&faultStore{err: c.err}, now)
			for _, req := range []struct {
				method, target, body string
			}{
				{"PUT", "/internal/events/r1", intentBody},
				{"PATCH", "/internal/events/r1", outcomeBody},
				{"GET", "/internal/events", ""},
				{"GET", "/operator-audit-events", ""},
			} {
				w := call(h, req.method, req.target, req.body)
				if w.Code != c.wantHTTP || code(t, w) != c.wantCode {
					t.Errorf("%s %s: status=%d code=%s, want %d %s", req.method, req.target, w.Code, code(t, w), c.wantHTTP, c.wantCode)
				}
			}
		})
	}
}

func TestExportAndCursors(t *testing.T) {
	owner, writer := requirePostgres(t)
	s := NewStore(writer)
	at := time.Now().UTC().Truncate(time.Millisecond)
	_, h := newHandlerMux(s, at)

	// Write two single-write finalized events.
	for _, reqID := range []string{"exp1", "exp2"} {
		body := liveIntentJSON(t, at, map[string]any{
			"outcome":        "rejected",
			"status":         403,
			"response_bytes": 0,
		})
		if w := call(h, "PUT", "/internal/events/"+reqID, body); w.Code != 201 {
			t.Fatalf("put %s: %d %s", reqID, w.Code, w.Body)
		}
	}

	// Wait briefly until Postgres cluster-wide pg_snapshot_xmin advances past both
	// commits (matters when parallel package tests run DDL against the same cluster).
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, err := s.ExportStatus(context.Background())
		if err == nil && st.Head.Seq >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for xmin visibility of 2 events: st=%+v err=%v", st, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// First page of 1 event returns opaque <timeline>:<xid8>:<seq> cursor and has_more=true.
	w := call(h, "GET", "/internal/events?limit=1", "")
	if w.Code != 200 {
		t.Fatalf("export page 1: %d %s", w.Code, w.Body)
	}
	var resp struct {
		AuditEvents []map[string]any `json:"audit_events"`
		HasMore     bool             `json:"has_more"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.HasMore || len(resp.AuditEvents) != 1 || resp.AuditEvents[0]["request_id"] != "exp1" {
		t.Fatalf("page 1 = %s", w.Body)
	}
	c1Str, _ := resp.AuditEvents[0]["seq"].(string)
	if _, err := ParseCursor(c1Str); err != nil {
		t.Fatalf("parse cursor %q: %v", c1Str, err)
	}

	// Second page starting after c1 returns exp2 and has_more=false.
	w2 := call(h, "GET", "/internal/events?after="+url.QueryEscape(c1Str)+"&limit=5000", "")
	if w2.Code != 200 {
		t.Fatalf("export page 2: %d %s", w2.Code, w2.Body)
	}
	resp.AuditEvents = nil
	if err := json.Unmarshal(w2.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.HasMore || len(resp.AuditEvents) != 1 || resp.AuditEvents[0]["request_id"] != "exp2" {
		t.Fatalf("page 2 = %s", w2.Body)
	}
	c2Str := resp.AuditEvents[0]["seq"].(string)
	c2, _ := ParseCursor(c2Str)

	// Caught up at c2 -> long-polls and returns 204.
	if w := call(h, "GET", "/internal/events?after="+url.QueryEscape(c2Str), ""); w.Code != 204 {
		t.Fatalf("caught up: want 204, got %d %s", w.Code, w.Body)
	}

	// Cursor ahead on same timeline -> 409 CURSOR_AHEAD reason=ahead.
	ahead := Cursor{Timeline: c2.Timeline, Xid: c2.Xid + 1000, Seq: c2.Seq + 1}.String()
	wAhead := call(h, "GET", "/internal/events?after="+url.QueryEscape(ahead), "")
	cAhead, detAhead := errEnvelope(t, wAhead)
	if wAhead.Code != 409 || cAhead != "CURSOR_AHEAD" || detAhead["reason"] != "ahead" {
		t.Fatalf("ahead: %d %s %+v", wAhead.Code, cAhead, detAhead)
	}

	// Different timeline (PITR fork) -> 409 CURSOR_AHEAD reason=timeline_mismatch.
	forked := Cursor{Timeline: "different_timeline_id", Xid: 1, Seq: 1}.String()
	wFork := call(h, "GET", "/internal/events?after="+url.QueryEscape(forked), "")
	cFork, detFork := errEnvelope(t, wFork)
	if wFork.Code != 409 || cFork != "CURSOR_AHEAD" || detFork["reason"] != "timeline_mismatch" {
		t.Fatalf("timeline_mismatch: %d %s %+v", wFork.Code, cFork, detFork)
	}

	// Pruned cursor behind pruned watermark -> 409 CURSOR_AHEAD reason=pruned with pruned_through.
	prunedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := owner.Exec(context.Background(), `
		UPDATE audit.audit_export_state
		SET pruned_through = $1, pruned_xid = $2::xid8, pruned_seq = $3
		WHERE id = true
	`, prunedAt, c2.Xid, c2.Seq); err != nil {
		t.Fatal(err)
	}
	wPruned := call(h, "GET", "/internal/events?after="+url.QueryEscape(c1Str), "")
	cPruned, detPruned := errEnvelope(t, wPruned)
	if wPruned.Code != 409 || cPruned != "CURSOR_AHEAD" || detPruned["reason"] != "pruned" || detPruned["pruned_through"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("pruned: %d %s %+v", wPruned.Code, cPruned, detPruned)
	}

	for name, q := range map[string]string{
		"bare int":      "?after=123",
		"empty after":   "?after=",
		"negative seq":  "?after=tl:1:-1",
		"non-int after": "?after=abc",
		"zero limit":    "?limit=0",
		"unknown":       "?foo=bar",
		"repeated":      "?limit=10&limit=20",
	} {
		t.Run(name, func(t *testing.T) {
			if w := call(h, "GET", "/internal/events"+q, ""); w.Code != 422 {
				t.Fatalf("want 422, got %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestSingleWriteFinalizedIntentWakesFollowWaiter(t *testing.T) {
	s := writerStore(t)
	at := time.Now().UTC().Truncate(time.Millisecond)
	handler, srv := newHandlerMux(s, at)
	handler.wait = time.Second

	followCtx, cancelFollow := context.WithCancel(context.Background())
	followDone := make(chan struct{})
	go func() {
		defer close(followDone)
		handler.Head().Follow(followCtx, s.ExportHead, 50*time.Millisecond, nil)
	}()
	t.Cleanup(func() {
		cancelFollow()
		<-followDone
	})

	// Pending intent with outcome fields is rejected with 422.
	badBody := liveIntentJSON(t, at, map[string]any{"status": 404})
	if w := call(srv, "PUT", "/internal/events/bad1", badBody); w.Code != 422 {
		t.Fatalf("pending with status: got %d, want 422", w.Code)
	}

	woke := make(chan bool, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		woke <- handler.Head().WaitPast(ctx, Cursor{})
	}()

	finalBody := liveIntentJSON(t, at, map[string]any{
		"outcome":        "rejected",
		"status":         404,
		"response_bytes": 0,
	})
	if w := call(srv, "PUT", "/internal/events/fin1", finalBody); w.Code != 201 {
		t.Fatalf("single-write put: got %d %s", w.Code, w.Body)
	}
	if !<-woke {
		t.Fatal("single-write finalized PUT did not wake Follow waiter")
	}
	// Retry is idempotent (200).
	if w := call(srv, "PUT", "/internal/events/fin1", finalBody); w.Code != 200 {
		t.Fatalf("retry single-write put: got %d", w.Code)
	}
}

func TestRoutesManifest(t *testing.T) {
	_, srv := newHandlerMux(&faultStore{}, now)
	w := call(srv, "GET", "/internal/routes", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /internal/routes status=%d body=%s", w.Code, w.Body.String())
	}
	var m routeManifest
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if m.Service != "operator-audit" || len(m.Routes) != 1 || m.Routes[0].Path != "/operator-audit-events" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

type stubExportPageStore struct {
	faultStore
	calls int
	res   ExportPageResult
}

func (s *stubExportPageStore) ExportPage(_ context.Context, _ Cursor, _ int) (ExportPageResult, error) {
	s.calls++
	return s.res, nil
}

func TestExportSingleAtomicPageCall(t *testing.T) {
	prunedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &stubExportPageStore{
		res: ExportPageResult{
			Status: ExportStatus{
				Head:          Cursor{Timeline: "tl1", Xid: 100, Seq: 5},
				PrunedCursor:  Cursor{Timeline: "tl1", Xid: 50, Seq: 2},
				PrunedThrough: &prunedAt,
			},
			// Even if events were present, status check from the same snapshot must fail closed with 409.
			Events: []*Event{{
				ID:           "e3",
				ExportCursor: Cursor{Timeline: "tl1", Xid: 60, Seq: 3},
				Intent:       Intent{RequestID: "r3", OccurredAt: now, Method: "GET", IP: "10.0.0.1", Outcome: OutcomeResponded},
			}},
		},
	}
	_, srv := newHandlerMux(st, now)

	// Cursor behind pruned watermark -> 409 CURSOR_AHEAD reason=pruned in 1 atomic store call.
	w := call(srv, "GET", "/internal/events?after="+url.QueryEscape("tl1:40:1"), "")
	c, det := errEnvelope(t, w)
	if w.Code != http.StatusConflict || c != "CURSOR_AHEAD" || det["reason"] != "pruned" || det["pruned_through"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("pruned: status=%d code=%s details=%+v", w.Code, c, det)
	}
	if st.calls != 1 {
		t.Fatalf("expected 1 atomic ExportPage call, got %d", st.calls)
	}

	// Cursor at pruned watermark -> returns events from the same single ExportPage call.
	st.calls = 0
	w2 := call(srv, "GET", "/internal/events?after="+url.QueryEscape("tl1:50:2"), "")
	if w2.Code != http.StatusOK {
		t.Fatalf("at pruned watermark: status=%d body=%s", w2.Code, w2.Body)
	}
	if st.calls != 1 {
		t.Fatalf("expected 1 atomic ExportPage call, got %d", st.calls)
	}
}
