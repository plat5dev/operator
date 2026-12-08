package authorizer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateAllowAndDeny(t *testing.T) {
	var gotAuth, gotReqID string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/access/v1/evaluation" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotReqID = r.Header.Get("X-Request-ID")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		act := gotBody["action"].(map[string]any)
		if act["name"] == "delete" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"decision": false,
				"context":  map[string]any{"reason": "ticket required"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": true})
	}))
	defer srv.Close()

	c := New(Config{URL: srv.URL, Token: "pdp-secret", Timeout: 2 * time.Second})
	res, err := c.Evaluate(context.Background(), Request{
		Subject:  Subject{Type: "operator", ID: "op_1"},
		Action:   Action{Name: "get"},
		Resource: Resource{Type: "service", ID: "identity"},
		Context:  map[string]any{"request_id": "req-1"},
	})
	if err != nil || !res.Allowed || res.Reason != "" {
		t.Fatalf("allow: %+v %v", res, err)
	}
	if gotAuth != "Bearer pdp-secret" || gotReqID != "req-1" {
		t.Fatalf("auth=%q reqID=%q", gotAuth, gotReqID)
	}

	res, err = c.Evaluate(context.Background(), Request{
		Subject:  Subject{Type: "operator", ID: "op_1"},
		Action:   Action{Name: "delete"},
		Resource: Resource{Type: "project", ID: "01jbx"},
		Context:  map[string]any{"request_id": "req-2"},
	})
	if err != nil || res.Allowed || res.Reason != "ticket required" {
		t.Fatalf("deny: %+v %v", res, err)
	}
}

func TestEvaluateFailClosed(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
	}{
		{"500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) }},
		{"bad json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{`)) }},
		{"missing decision", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.h)
			defer srv.Close()
			c := New(Config{URL: srv.URL})
			_, err := c.Evaluate(context.Background(), Request{
				Subject:  Subject{Type: "operator", ID: "op_1"},
				Action:   Action{Name: "get"},
				Resource: Resource{Type: "service", ID: "api"},
			})
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
		})
	}
}

func TestEvaluateBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/access/v1/evaluations" {
			w.WriteHeader(404)
			return
		}
		var req struct {
			Options     map[string]any `json:"options"`
			Evaluations []BatchItem    `json:"evaluations"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Options["evaluations_semantic"] != "execute_all" {
			t.Errorf("semantic = %v", req.Options["evaluations_semantic"])
		}
		out := make([]map[string]any, len(req.Evaluations))
		for i, item := range req.Evaluations {
			if item.Action.Name == "get" {
				out[i] = map[string]any{"decision": true}
			} else {
				out[i] = map[string]any{"decision": false, "context": map[string]any{"reason": "read-only"}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"evaluations": out})
	}))
	defer srv.Close()

	c := New(Config{URL: srv.URL})
	res, err := c.EvaluateBatch(context.Background(),
		Subject{Type: "operator", ID: "op_1"},
		map[string]any{"request_id": "r1"},
		[]BatchItem{
			{Action: Action{Name: "get"}, Resource: Resource{Type: "service", ID: "identity"}},
			{Action: Action{Name: "post"}, Resource: Resource{Type: "service", ID: "identity"}},
		},
	)
	if err != nil || len(res) != 2 || !res[0].Allowed || res[1].Allowed || res[1].Reason != "read-only" {
		t.Fatalf("batch = %+v, %v", res, err)
	}

	// Large batches (> maxBatchChunk) are chunked transparently while preserving order.
	var rpcCalls int
	chunkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rpcCalls++
		var req struct {
			Evaluations []BatchItem `json:"evaluations"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Evaluations) > maxBatchChunk {
			t.Errorf("chunk size %d > %d", len(req.Evaluations), maxBatchChunk)
		}
		out := make([]map[string]any, len(req.Evaluations))
		for i, item := range req.Evaluations {
			out[i] = map[string]any{"decision": item.Action.Name == "get"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"evaluations": out})
	}))
	defer chunkSrv.Close()

	large := make([]BatchItem, 120)
	for i := range large {
		verb := "post"
		if i%2 == 0 {
			verb = "get"
		}
		large[i] = BatchItem{Action: Action{Name: verb}, Resource: Resource{Type: "service", ID: "identity"}}
	}
	c2 := New(Config{URL: chunkSrv.URL})
	got, err := c2.EvaluateBatch(context.Background(), Subject{Type: "operator", ID: "op_1"}, nil, large)
	if err != nil || len(got) != 120 || rpcCalls != 3 {
		t.Fatalf("chunked batch: len=%d calls=%d err=%v", len(got), rpcCalls, err)
	}
	for i, r := range got {
		if r.Allowed != (i%2 == 0) {
			t.Fatalf("index %d: allowed=%v, want %v", i, r.Allowed, i%2 == 0)
		}
	}
}

func TestValidAuthScheme(t *testing.T) {
	valid := []string{"Bearer", "basic", "Basic", "ApiKey", "AWS4-HMAC-SHA256", "X-Custom_1.0!#$%&'*+^`|~"}
	for _, s := range valid {
		if !ValidAuthScheme(s) {
			t.Errorf("ValidAuthScheme(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		" ",
		"Bearer token",
		"Bearer\t",
		"Bearer\r\nX-Injected: 1",
		"basic:",
		"a/b",
		"a=b",
		"a,b",
		`"Bearer"`,
		"bëarer",
		string(make([]byte, maxAuthSchemeLen+1)),
	}
	for _, s := range invalid {
		if ValidAuthScheme(s) {
			t.Errorf("ValidAuthScheme(%q) = true, want false", s)
		}
	}
}

func TestEvaluateAuthSchemes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		scheme     string
		token      string
		wantHeader string
	}{
		{name: "default Bearer", scheme: "", token: "cerbos-key", wantHeader: "Bearer cerbos-key"},
		{name: "topaz basic", scheme: "basic", token: "topaz-api-key", wantHeader: "basic topaz-api-key"},
		{name: "custom RFC 7235 token", scheme: "ApiKey", token: "k-123", wantHeader: "ApiKey k-123"},
		{name: "empty token omits header", scheme: "basic", token: "", wantHeader: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotEvalAuth, gotBatchAuth string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/access/v1/evaluation":
					gotEvalAuth = r.Header.Get("Authorization")
					_ = json.NewEncoder(w).Encode(map[string]any{"decision": true})
				case "/access/v1/evaluations":
					gotBatchAuth = r.Header.Get("Authorization")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"evaluations": []map[string]any{{"decision": true}},
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			c := New(Config{URL: srv.URL, Token: tc.token, AuthScheme: tc.scheme, Timeout: 2 * time.Second})
			res, err := c.Evaluate(context.Background(), Request{
				Subject:  Subject{Type: "operator", ID: "op_1"},
				Action:   Action{Name: "get"},
				Resource: Resource{Type: "service", ID: "identity"},
			})
			if err != nil || !res.Allowed {
				t.Fatalf("Evaluate: res=%+v err=%v", res, err)
			}
			if gotEvalAuth != tc.wantHeader {
				t.Fatalf("Evaluate Authorization = %q, want %q", gotEvalAuth, tc.wantHeader)
			}

			batch, err := c.EvaluateBatch(context.Background(), Subject{Type: "operator", ID: "op_1"}, nil, []BatchItem{
				{Action: Action{Name: "get"}, Resource: Resource{Type: "service", ID: "identity"}},
			})
			if err != nil || len(batch) != 1 || !batch[0].Allowed {
				t.Fatalf("EvaluateBatch: res=%+v err=%v", batch, err)
			}
			if gotBatchAuth != tc.wantHeader {
				t.Fatalf("EvaluateBatch Authorization = %q, want %q", gotBatchAuth, tc.wantHeader)
			}
		})
	}

	// Defense-in-depth: invalid AuthScheme passed directly to New fails closed.
	for _, bad := range []string{"Bearer extra", "Bearer\r\nX-Injected: 1", "basic:"} {
		called := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": true})
		}))
		c := New(Config{URL: srv.URL, Token: "secret", AuthScheme: bad})
		_, err := c.Evaluate(context.Background(), Request{
			Subject:  Subject{Type: "operator", ID: "op_1"},
			Action:   Action{Name: "get"},
			Resource: Resource{Type: "service", ID: "identity"},
		})
		srv.Close()
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("bad scheme %q: err = %v, want ErrUnavailable", bad, err)
		}
		if called {
			t.Fatalf("bad scheme %q: request must not be dispatched", bad)
		}
	}
}
