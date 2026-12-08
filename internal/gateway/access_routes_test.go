package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
)

type blockingIdentity struct {
	chainCalls  atomic.Int64
	memberCalls atomic.Int64
	chainFn     func(ctx context.Context, nodeID, requestID string) ([]identity.Node, error)
	memberFn    func(ctx context.Context, rootID, memberID, requestID string) (string, error)
}

func (b *blockingIdentity) Chain(ctx context.Context, nodeID, requestID string) ([]identity.Node, error) {
	b.chainCalls.Add(1)
	if b.chainFn != nil {
		return b.chainFn(ctx, nodeID, requestID)
	}
	return []identity.Node{{Kind: "organization", ID: orgID}, {Kind: "project", ID: nodeID}}, nil
}

func (b *blockingIdentity) Member(ctx context.Context, rootID, memberID, requestID string) (string, error) {
	b.memberCalls.Add(1)
	if b.memberFn != nil {
		return b.memberFn(ctx, rootID, memberID, requestID)
	}
	return "user", nil
}

func newAccessRoutesTestGateway(t *testing.T, id Identity, authz Authorizer, cpURL string) (*Gateway, *routes.Registry) {
	t.Helper()
	cfg, err := routes.Parse([]byte(`
services:
  app:
    url: http://app.internal:3000
    routes:
      - path: /nodes/{node_id}/items/{item_id}
        node: node_id
        methods: [GET, POST, DELETE]
authorizer:
  mode: disabled
`), routes.Overrides{ControlPlaneURL: cpURL})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.NewRegistry(cfg)
	gw := New(Config{
		Registry:        reg,
		Auth:            fakeAuth{},
		Identity:        id,
		Authorizer:      authz,
		UpstreamTimeout: 5 * time.Second,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return gw, reg
}

func TestAccessRoutesDistinctIdentityLookupCap(t *testing.T) {
	t.Run("rejects >20 distinct nodes before issuing any identity calls", func(t *testing.T) {
		ident := &blockingIdentity{}
		gw, _ := newAccessRoutesTestGateway(t, ident, nil, "")

		var checks []string
		for i := 0; i < maxAccessRoutesIdentityLookups+1; i++ {
			checks = append(checks, fmt.Sprintf(`{"method":"GET","path":"/services/app/nodes/node_%02d/items/1"}`, i))
		}
		body := `{"checks":[` + strings.Join(checks, ",") + `]}`
		r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body = %s", w.Code, w.Body.String())
		}
		env := decode(t, w)
		if env.Error.Code != "VALIDATION_ERROR" {
			t.Fatalf("code = %q, want VALIDATION_ERROR", env.Error.Code)
		}
		if ident.chainCalls.Load() != 0 || ident.memberCalls.Load() != 0 {
			t.Fatalf("expected 0 identity calls when unique nodes exceed cap, got chain=%d member=%d",
				ident.chainCalls.Load(), ident.memberCalls.Load())
		}
	})

	t.Run("rejects >20 combined Chain+Member distinct lookups", func(t *testing.T) {
		ident := &blockingIdentity{}
		gw, _ := newAccessRoutesTestGateway(t, ident, nil, "")

		// 1 distinct node + 20 distinct as_member values = 21 distinct lookups > 20.
		var checks []string
		for i := 0; i < maxAccessRoutesIdentityLookups; i++ {
			checks = append(checks, fmt.Sprintf(`{"method":"POST","path":"/services/app/nodes/%s/items/1","as_member":"mem_%02d"}`, projectID, i))
		}
		body := `{"checks":[` + strings.Join(checks, ",") + `]}`
		r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body = %s", w.Code, w.Body.String())
		}
		env := decode(t, w)
		if env.Error.Code != "VALIDATION_ERROR" {
			t.Fatalf("code = %q, want VALIDATION_ERROR", env.Error.Code)
		}
		if ident.chainCalls.Load() != 0 || ident.memberCalls.Load() != 0 {
			t.Fatalf("expected 0 identity calls before pre-network cap rejection, got chain=%d member=%d",
				ident.chainCalls.Load(), ident.memberCalls.Load())
		}
	})

	t.Run("nonexistent node with 20 distinct as_member returns 422 with zero identity calls (no 200 vs 422 oracle)", func(t *testing.T) {
		ident := &blockingIdentity{
			chainFn: func(context.Context, string, string) ([]identity.Node, error) {
				return nil, identity.ErrNotFound
			},
		}
		gw, _ := newAccessRoutesTestGateway(t, ident, nil, "")

		// 1 nonexistent node + 20 distinct as_member values = 21 distinct lookups > 20.
		// Must answer 422 identical to an existing node, issuing 0 identity RPCs.
		var checks []string
		for i := 0; i < maxAccessRoutesIdentityLookups; i++ {
			checks = append(checks, fmt.Sprintf(`{"method":"POST","path":"/services/app/nodes/%s/items/1","as_member":"mem_%02d"}`, missingNodeID, i))
		}
		body := `{"checks":[` + strings.Join(checks, ",") + `]}`
		r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body = %s", w.Code, w.Body.String())
		}
		env := decode(t, w)
		if env.Error.Code != "VALIDATION_ERROR" {
			t.Fatalf("code = %q, want VALIDATION_ERROR", env.Error.Code)
		}
		if ident.chainCalls.Load() != 0 || ident.memberCalls.Load() != 0 {
			t.Fatalf("expected 0 identity calls for nonexistent node >cap batch, got chain=%d member=%d",
				ident.chainCalls.Load(), ident.memberCalls.Load())
		}
	})

	t.Run("allows 100 checks within 20 distinct identity lookups via dedup", func(t *testing.T) {
		ident := &blockingIdentity{}
		gw, _ := newAccessRoutesTestGateway(t, ident, nil, "")

		// 100 checks reusing 2 distinct nodes and 2 distinct members = 4 distinct lookups.
		var checks []string
		nodes := []string{orgID, projectID}
		members := []string{danaID, ciID}
		for i := 0; i < maxAccessRoutesChecks; i++ {
			checks = append(checks, fmt.Sprintf(`{"method":"GET","path":"/services/app/nodes/%s/items/item_%d","as_member":"%s"}`,
				nodes[i%2], i, members[(i/2)%2]))
		}
		body := `{"checks":[` + strings.Join(checks, ",") + `]}`
		r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
		}
		if ident.chainCalls.Load() != 2 || ident.memberCalls.Load() != 2 {
			t.Fatalf("expected 2 chain + 2 member calls, got chain=%d member=%d",
				ident.chainCalls.Load(), ident.memberCalls.Load())
		}
	})
}

func TestAccessRoutesOverallTimeout(t *testing.T) {
	t.Run("times out hanging identity lookup", func(t *testing.T) {
		ident := &blockingIdentity{
			chainFn: func(ctx context.Context, _, _ string) ([]identity.Node, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		gw, _ := newAccessRoutesTestGateway(t, ident, nil, "")
		gw.accessRoutesTimeout = 50 * time.Millisecond

		start := time.Now()
		r := httptest.NewRequest(http.MethodPost, "/access/routes",
			strings.NewReader(`{"checks":[{"method":"GET","path":"/services/app/nodes/`+projectID+`/items/1"}]}`))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("handler took %v, expected prompt timeout", elapsed)
		}
	})

	t.Run("times out hanging authorizer batch", func(t *testing.T) {
		ident := &blockingIdentity{}
		az := &ctxAwareAuthorizer{
			batchFn: func(ctx context.Context, _ []authorizer.BatchItem) ([]authorizer.Result, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		gw, _ := newAccessRoutesTestGateway(t, ident, az, "")
		gw.accessRoutesTimeout = 50 * time.Millisecond

		start := time.Now()
		r := httptest.NewRequest(http.MethodPost, "/access/routes",
			strings.NewReader(`{"checks":[{"method":"GET","path":"/services/app/nodes/`+projectID+`/items/1"}]}`))
		r.Header.Set("Authorization", "Bearer good")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)

		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("handler took %v, expected prompt timeout", elapsed)
		}
	})
}

type ctxAwareAuthorizer struct {
	batchFn func(ctx context.Context, items []authorizer.BatchItem) ([]authorizer.Result, error)
}

func (a *ctxAwareAuthorizer) Evaluate(_ context.Context, _ authorizer.Request) (authorizer.Result, error) {
	return authorizer.Result{Allowed: true}, nil
}

func (a *ctxAwareAuthorizer) EvaluateBatch(ctx context.Context, _ authorizer.Subject, _ map[string]any, items []authorizer.BatchItem) ([]authorizer.Result, error) {
	return a.batchFn(ctx, items)
}

func TestAccessRoutesSlowBodyReadDeadline(t *testing.T) {
	gw, _ := newAccessRoutesTestGateway(t, &blockingIdentity{}, nil, "")
	gw.accessRoutesTimeout = 100 * time.Millisecond

	srv := httptest.NewServer(gw)
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send headers claiming 200 bytes of body, then trickle only 10 bytes and stall.
	_, err = fmt.Fprintf(conn, "POST /access/routes HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer good\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{\"checks\":", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 on slow body timeout", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("slow body took %v, expected bounded read deadline", elapsed)
	}
}

func TestAccessRoutesExistenceOracleNormalized(t *testing.T) {
	az := &fakeAuthorizer{
		batch: func(items []authorizer.BatchItem) ([]authorizer.Result, error) {
			out := make([]authorizer.Result, len(items))
			for i := range items {
				out[i] = authorizer.Result{Allowed: false, Reason: "policy denied"}
			}
			return out, nil
		},
	}
	gw, _ := newAccessRoutesTestGateway(t, fakeIdentity{}, az, "")

	body := fmt.Sprintf(`{"checks":[
		{"method":"DELETE","path":"/services/app/nodes/%s/items/1"},
		{"method":"DELETE","path":"/services/app/nodes/%s/items/1"},
		{"method":"POST","path":"/services/app/nodes/%s/items/1","as_member":"%s"},
		{"method":"GET","path":"/services/app/unlisted"}
	]}`, projectID, missingNodeID, projectID, goneMemberID)
	r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var raw struct {
		Checks []map[string]any `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.Checks) != 4 {
		t.Fatalf("len(checks) = %d, want 4", len(raw.Checks))
	}
	for i, c := range raw.Checks {
		if c["allowed"] != false {
			t.Errorf("checks[%d].allowed = %v, want false", i, c["allowed"])
		}
		if _, hasReason := c["reason"]; hasReason {
			t.Errorf("checks[%d] leaked reason field %v (existence oracle)", i, c["reason"])
		}
	}
}

func TestAccessRoutesControlPlaneCold503(t *testing.T) {
	gw, reg := newAccessRoutesTestGateway(t, fakeIdentity{}, nil, "http://control-plane:5003")

	body := `{"checks":[{"method":"GET","path":"/services/discovered/items/1"}]}`
	r := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold CP status = %d, want 503; body = %s", w.Code, w.Body.String())
	}

	// Once CP snapshot is loaded, unknown service answers 200 with allowed:false.
	snap, err := routes.ParseServicesFeed([]byte(`{"revision":1,"services":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	reg.SetControlPlane(snap)
	r2 := httptest.NewRequest(http.MethodPost, "/access/routes", strings.NewReader(body))
	r2.Header.Set("Authorization", "Bearer good")
	w2 := httptest.NewRecorder()
	gw.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("warm CP status = %d, want 200; body = %s", w2.Code, w2.Body.String())
	}
}
