package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/routes"
)

// Ids as Plat5 has them: lowercase ULIDs.
const (
	orgID          = "01jbx9q3t5vk8m2n4p6r7s8t9w"
	projectID      = "01jbx9r2c4dk6m8n0p2q4r6s8t"
	costCenterID   = "01jbx9s5e7fg9h1j3k5m7n9p1q"
	downNodeID     = "01jbx9t0w2x4y6z8a0b2c4d6e8"
	missingNodeID  = "01jbx9v3f5g7h9j1k3m5n7p9q1"
	forgedNodeID   = "01jbx9w6r8s0t2v4w6x8y0z2a4"
	someNodeID     = "01jbxa5m7n9p1q3r5s7t9v1w3x"
	someMemberID   = "01jbyb7g8h9j0k1m2n3p4q5r6s"
	danaID         = "01jbyb0d1e2f3g4h5j6k7m8n9p"
	ciID           = "01jbyb1q2r3s4t5v6w7x8y9z0a"
	goneMemberID   = "01jbyb2a3b4c5d6e7f8g9h0j1k"
	downMemberID   = "01jbyb3m4n5p6q7r8s9t0v1w2x"
	nobodyID       = "01jbyb4y5z6a7b8c9d0e1f2g3h"
	forgedMemberID = "01jbyb5j6k7m8n9p0q1r2s3t4v"
	userID         = "01jbzc0r1s2t3v4w5x6y7z8a9b"
	newNodeID      = "01jbx9x9b1c3d5e7f9g1h3j5k7"
)

type fakeAuth struct{ err error }

func (f fakeAuth) Verify(_ context.Context, header string) (*auth.Operator, error) {
	if f.err != nil {
		return nil, f.err
	}
	switch header {
	case "":
		return nil, auth.ErrMissing
	case "Bearer good":
		return &auth.Operator{
			ID:       "op_1",
			Email:    "a@x.test",
			Issuer:   "https://idp.test",
			ClientID: "operator-console",
			Claims:   map[string]any{"groups": []string{"sre"}},
		}, nil
	case "Bearer old":
		return nil, auth.ErrExpired
	}
	return nil, auth.ErrInvalid
}

type fakeIdentity struct{}

var tree = map[string]identity.Node{
	orgID:        {Kind: "organization", ID: orgID},
	projectID:    {Kind: "project", ID: projectID},
	costCenterID: {Kind: "cost_center", ID: costCenterID},
}

var parents = map[string]string{projectID: orgID, costCenterID: projectID}

func (fakeIdentity) Chain(_ context.Context, nodeID, requestID string) ([]identity.Node, error) {
	if !httpx.ValidRequestID(requestID) {
		return nil, errors.New("no request id")
	}
	if nodeID == downNodeID {
		return nil, identity.ErrUnavailable
	}
	n, ok := tree[nodeID]
	if !ok {
		return nil, identity.ErrNotFound
	}
	chain := []identity.Node{n}
	for p := parents[nodeID]; p != ""; p = parents[p] {
		chain = append([]identity.Node{tree[p]}, chain...)
	}
	return chain, nil
}

func (fakeIdentity) Member(_ context.Context, rootID, memberID, _ string) (string, error) {
	if rootID != orgID {
		return "", identity.ErrNotActive
	}
	switch memberID {
	case danaID:
		return "user", nil
	case ciID:
		return "service_account", nil
	case downMemberID:
		return "", identity.ErrUnavailable
	}
	return "", identity.ErrNotActive
}

type seen struct {
	Path   string
	Query  string
	Header http.Header
	Body   string
}

type upstream struct {
	mu   sync.Mutex
	last *seen
	srv  *httptest.Server
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.last = &seen{Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(b)}
		u.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("X-Request-ID", "upstream-id")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) seen() *seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

func setup(t *testing.T, upstreamURL string, a Authenticator, timeout time.Duration) (http.Handler, *bytes.Buffer) {
	t.Helper()
	return setupWith(t, upstreamURL, a, timeout, nil, nil)
}

func setupWith(t *testing.T, upstreamURL string, a Authenticator, timeout time.Duration, aw AuditWriter, reg *metrics.Registry) (http.Handler, *bytes.Buffer) {
	t.Helper()
	return setupFull(t, upstreamURL, a, nil, timeout, aw, reg)
}

func setupFull(t *testing.T, upstreamURL string, a Authenticator, authz Authorizer, timeout time.Duration, aw AuditWriter, reg *metrics.Registry) (*Gateway, *bytes.Buffer) {
	t.Helper()
	cfg, err := routes.Parse([]byte(`
services:
  identity:
    url: `+upstreamURL+`
authorizer:
  mode: disabled
`), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate identity's GET /internal/routes manifest (Contract 6).
	_, manifestRoutes, err := routes.ParseRouteManifest([]byte(`{
		"service": "identity",
		"routes": [
			{"path": "/nodes", "methods": ["GET"]},
			{"path": "/nodes/{node_id}", "methods": ["GET", "PATCH", "DELETE"], "node_param": "node_id"},
			{"path": "/nodes/{node_id}/children/{kind}", "methods": ["GET", "POST"], "node_param": "node_id"},
			{"path": "/nodes/{root_id}/members", "methods": ["GET", "POST"], "node_param": "root_id"},
			{"path": "/nodes/{root_id}/members/{member_id}", "methods": ["GET", "DELETE"], "node_param": "root_id"},
			{"path": "/users/{user_id}", "methods": ["GET", "PATCH", "DELETE"]},
			{"path": "/users/{user_id}/nodes", "methods": ["GET"]},
			{"path": "/members/{member_id}/user", "methods": ["GET"]}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	routeReg := routes.NewRegistry(cfg)
	routeReg.SetServiceManifest("identity", manifestRoutes)
	var logs bytes.Buffer
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	g := New(Config{
		Registry:        routeReg,
		Auth:            a,
		Identity:        fakeIdentity{},
		Authorizer:      authz,
		AllowedOrigins:  []string{"https://console.test"},
		UpstreamTimeout: timeout,
		Audit:           aw,
		Metrics:         reg,
		Log:             slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	return g, &logs
}

func do(h http.Handler, method, target string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(`{"a":1}`))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type envelope struct {
	Error struct {
		Type      string         `json:"type"`
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Details   map[string]any `json:"details"`
	} `json:"error"`
}

func decode(t *testing.T, w *httptest.ResponseRecorder) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	if e.Error.RequestID == "" || e.Error.RequestID != w.Header().Get("X-Request-ID") {
		t.Fatalf("request_id %q, header %q", e.Error.RequestID, w.Header().Get("X-Request-ID"))
	}
	return e
}

func TestRejections(t *testing.T) {
	up := newUpstream(t, nil)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 0)
	good := map[string]string{"Authorization": "Bearer good"}

	cases := []struct {
		name, method, path string
		header             map[string]string
		status             int
		code, reason       string
	}{
		{"missing token", "GET", "/services/identity/nodes", nil, 401, "UNAUTHORIZED", "missing"},
		{"bad token", "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer bad"}, 401, "UNAUTHORIZED", "invalid"},
		{"expired", "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer old"}, 401, "UNAUTHORIZED", "expired"},
		{"401 before 404", "GET", "/nope", nil, 401, "UNAUTHORIZED", "missing"},
		{"401 before 400", "GET", "/a/../nodes", nil, 401, "UNAUTHORIZED", "missing"},
		{"401 before node lookup", "GET", "/services/identity/nodes/" + missingNodeID, nil, 401, "UNAUTHORIZED", "missing"},
		{"dot segment", "GET", "/services/identity/nodes/x/../" + orgID + "/members", good, 400, "INVALID_REQUEST", ""},
		{"encoded slash", "GET", "/services/identity/nodes/a%2Fb/members", good, 400, "INVALID_REQUEST", ""},
		{"double slash", "GET", "//services/identity/nodes", good, 400, "INVALID_REQUEST", ""},
		{"trailing slash", "GET", "/services/identity/nodes/", good, 400, "INVALID_REQUEST", ""},
		{"flat path 404", "GET", "/nodes", good, 404, "NOT_FOUND", ""},
		{"unknown service 404", "GET", "/services/unknown/ping", good, 404, "NOT_FOUND", ""},
		{"root 404", "GET", "/", good, 404, "NOT_FOUND", ""},
		{"service without subpath 404", "GET", "/services/identity", good, 404, "NOT_FOUND", ""},
		{"as header on unscoped route", "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good", asMemberHeader: danaID}, 400, "INVALID_REQUEST", ""},
		{"as header empty", "POST", "/services/identity/nodes/" + orgID + "/children/project", map[string]string{"Authorization": "Bearer good", asMemberHeader: "  "}, 400, "INVALID_REQUEST", ""},
		{"as header malformed slash", "POST", "/services/identity/nodes/" + orgID + "/children/project", map[string]string{"Authorization": "Bearer good", asMemberHeader: "a/b"}, 400, "INVALID_REQUEST", ""},
		{"reason empty", "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good", reasonHeader: "   "}, 400, "INVALID_REQUEST", ""},
		{"reason control char", "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good", reasonHeader: "ZD\x07-1"}, 400, "INVALID_REQUEST", ""},
		{"as header on unknown service is 404", "GET", "/nope", map[string]string{"Authorization": "Bearer good", asMemberHeader: danaID}, 404, "NOT_FOUND", ""},
		{"node not found", "GET", "/services/identity/nodes/" + missingNodeID, good, 404, "NOT_FOUND", ""},
		{"member removed", "POST", "/services/identity/nodes/" + orgID + "/children/project", map[string]string{"Authorization": "Bearer good", asMemberHeader: goneMemberID}, 400, "INVALID_REQUEST", ""},
		{"member of no tree", "POST", "/services/identity/nodes/" + projectID + "/children/env", map[string]string{"Authorization": "Bearer good", asMemberHeader: nobodyID}, 400, "INVALID_REQUEST", ""},
		{"identity down for the node", "GET", "/services/identity/nodes/" + downNodeID, good, 503, "SERVICE_UNAVAILABLE", ""},
		{"identity down for the member", "GET", "/services/identity/nodes/" + orgID + "/children/project", map[string]string{"Authorization": "Bearer good", asMemberHeader: downMemberID}, 503, "SERVICE_UNAVAILABLE", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := do(h, c.method, c.path, c.header)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, c.status, w.Body)
			}
			e := decode(t, w)
			if e.Error.Code != c.code {
				t.Fatalf("code = %s", e.Error.Code)
			}
			if c.name == "node not found" &&
				(e.Error.Details["resource"] != "node" || e.Error.Details["id"] != missingNodeID) {
				t.Fatalf("details = %v", e.Error.Details)
			}
			if c.status == 401 {
				if w.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Fatal("missing WWW-Authenticate")
				}
				if e.Error.Details["reason"] != c.reason {
					t.Fatalf("reason = %v", e.Error.Details["reason"])
				}
			}
		})
	}
	if up.seen() != nil {
		t.Fatal("a rejected request reached the upstream")
	}
}

func TestNoKeysIs503(t *testing.T) {
	h, _ := setup(t, "http://127.0.0.1:1", fakeAuth{err: auth.ErrNoKeys}, 0)
	w := do(h, "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good"})
	if w.Code != 503 || decode(t, w).Error.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestForward(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", "upstream-id")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set(audit.CreatedHeader, "x_1")
		w.Header().Set("X-Plat5-Audit-Nodes", orgID)
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	h, logs := setup(t, up.srv.URL, fakeAuth{}, 0)
	w := do(h, "PATCH", "/services/identity/nodes/%30"+projectID[1:]+"?limit=5&x=%2F", map[string]string{
		"Authorization":       "Bearer good",
		"Cookie":              "session=abc",
		"X-API-Key":           "key",
		"X-Request-ID":        "client-id.1",
		"X-Plat5-Member-Id":   forgedMemberID,
		"X-Plat5-Principal":   "person",
		"X-Plat5-Operator-Id": "op_forged",
		"X-Plat5-Project-Id":  forgedNodeID,
		"X-Plat5-Anything":    "x",
		reasonHeader:          "INC-412",
		"traceparent":         "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	})

	if w.Code != http.StatusTeapot || w.Body.String() != `{"ok":true}` {
		t.Fatalf("status %d body %q", w.Code, w.Body)
	}
	id := w.Header().Get("X-Request-ID")
	if got := w.Header().Values("X-Request-ID"); len(got) != 1 || id == "client-id.1" || !generatedID.MatchString(id) {
		t.Fatalf("response X-Request-ID = %v, want 1 fresh generated id (not client-id.1)", got)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("upstream CORS header leaked")
	}
	if w.Header().Get("X-Upstream") != "yes" {
		t.Fatal("upstream header dropped")
	}
	for k := range w.Header() {
		if strings.HasPrefix(k, "X-Plat5-Audit-") {
			t.Fatalf("%s reached the client", k)
		}
	}
	for k, v := range securityHeaders {
		if got := w.Header().Values(k); len(got) != 1 || got[0] != v {
			t.Fatalf("%s = %v", k, got)
		}
	}

	s := up.seen()
	if s.Path != "/nodes/"+projectID {
		t.Fatalf("upstream path = %q, want /nodes/%s", s.Path, projectID)
	}
	if s.Query != "limit=5&x=%2F" {
		t.Fatalf("upstream query = %q", s.Query)
	}
	if s.Body != `{"a":1}` {
		t.Fatalf("upstream body = %q", s.Body)
	}
	for _, hdr := range []string{"Authorization", "Cookie", "X-API-Key", reasonHeader} {
		if s.Header.Get(hdr) != "" {
			t.Fatalf("%s reached the upstream", hdr)
		}
	}
	if s.Header.Get("X-Request-ID") != id {
		t.Fatalf("upstream X-Request-ID = %q", s.Header.Get("X-Request-ID"))
	}
	// Peer is NOT in TRUSTED_PROXIES, so client traceparent must NOT be trusted/propagated (B-3).
	if s.Header.Get("traceparent") == "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01" {
		t.Fatal("untrusted client traceparent was propagated upstream")
	}
	wantPlat5 := map[string]string{
		"X-Plat5-Organization-Id": orgID,
		"X-Plat5-Project-Id":      projectID,
		"X-Plat5-Operator-Id":     "op_1",
	}
	checkPlat5(t, s.Header, wantPlat5)

	line := lastLog(t, logs)
	want := map[string]any{
		"msg": "request", "request_id": id, "method": "PATCH", "status": float64(418),
		"operator_id": "op_1", "service": "identity", "route": "/nodes/{node_id}",
		"root_id": orgID, "node_id": projectID, "reason": "INC-412",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("log %s = %v, want %v", k, line[k], v)
		}
	}
	// Stdout logs must not leak operator_email or params PII (B-5).
	if _, leaked := line["operator_email"]; leaked {
		t.Errorf("operator_email leaked into stdout log: %+v", line)
	}
	if _, leaked := line["params"]; leaked {
		t.Errorf("params leaked into stdout log: %+v", line)
	}
}

func checkPlat5(t *testing.T, h http.Header, want map[string]string) {
	t.Helper()
	for k, v := range h {
		if !strings.HasPrefix(k, "X-Plat5-") {
			continue
		}
		if len(v) != 1 || v[0] != want[k] {
			t.Errorf("upstream %s = %v, want %q", k, v, want[k])
		}
	}
	for k, v := range want {
		if h.Get(k) != v {
			t.Errorf("upstream %s = %q, want %q", k, h.Get(k), v)
		}
	}
}

func TestActingAsMember(t *testing.T) {
	cases := []struct {
		name, path, wantPath, member string
		want                         map[string]string
	}{
		{"user", "/nodes/" + orgID + "/children/project", "/nodes/" + orgID + "/children/project", danaID,
			map[string]string{"X-Plat5-Organization-Id": orgID, "X-Plat5-Member-Id": danaID}},
		{"service account, escaped path", "/nodes/%30" + costCenterID[1:] + "/children/x%20y", "/nodes/" + costCenterID + "/children/x%20y", ciID,
			map[string]string{"X-Plat5-Organization-Id": orgID, "X-Plat5-Project-Id": projectID, "X-Plat5-Cost-Center-Id": costCenterID,
				"X-Plat5-Member-Id": ciID}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := newUpstream(t, nil)
			h, logs := setup(t, up.srv.URL, fakeAuth{}, 0)
			w := do(h, "POST", "/services/identity"+c.path+"?q=1", map[string]string{
				"Authorization":     "Bearer good",
				asMemberHeader:      c.member,
				"X-Plat5-Member-Id": forgedMemberID,
			})
			if w.Code != http.StatusTeapot {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			s := up.seen()
			if s.Path != c.wantPath || s.Query != "q=1" {
				t.Fatalf("upstream %s?%s, want %s?q=1", s.Path, s.Query, c.wantPath)
			}
			c.want["X-Plat5-Operator-Id"] = "op_1"
			checkPlat5(t, s.Header, c.want)
			line := lastLog(t, logs)
			if line["member_id"] != c.member || line["route"] != "/nodes/{node_id}/children/{kind}" {
				t.Fatalf("log = %v", line)
			}
		})
	}

	up := newUpstream(t, nil)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 0)
	r := httptest.NewRequest("POST", "/services/identity/nodes/"+orgID+"/children/project", nil)
	r.Header.Set("Authorization", "Bearer good")
	r.Header.Add(asMemberHeader, danaID)
	r.Header.Add(asMemberHeader, ciID)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || decode(t, w).Error.Code != "INVALID_REQUEST" || up.seen() != nil {
		t.Fatalf("repeated header: status %d, body %s, seen %v", w.Code, w.Body, up.seen())
	}

	do(h, "GET", "/services/identity/nodes/"+orgID+"/children/project", map[string]string{"Authorization": "Bearer good"})
	checkPlat5(t, up.seen().Header, map[string]string{"X-Plat5-Organization-Id": orgID, "X-Plat5-Operator-Id": "op_1"})
}

func TestUnlistedServicePathDefaultClosedAndOptIn(t *testing.T) {
	up := newUpstream(t, nil)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 0)
	// Default-closed: unlisted path on known service returns 404 without hitting upstream.
	w := do(h, "GET", "/services/identity/custom/debug", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("default-closed status = %d, want 404: %s", w.Code, w.Body)
	}
	if up.seen() != nil {
		t.Fatal("default-closed unlisted path reached upstream")
	}

	// Explicit opt-in: allow_unlisted_routes: true forwards unscoped.
	cfg, err := routes.Parse([]byte(`
services:
  legacy:
    url: `+up.srv.URL+`
    allow_unlisted_routes: true
authorizer:
  mode: disabled
`), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	gw := New(Config{
		Registry:        routes.NewRegistry(cfg),
		Auth:            fakeAuth{},
		Identity:        fakeIdentity{},
		UpstreamTimeout: 5 * time.Second,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	w = do(gw, "GET", "/services/legacy/custom/debug", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusTeapot {
		t.Fatalf("opt-in status = %d, body = %s", w.Code, w.Body)
	}
	if up.seen().Path != "/custom/debug" {
		t.Fatalf("upstream path = %q", up.seen().Path)
	}
	checkPlat5(t, up.seen().Header, map[string]string{"X-Plat5-Operator-Id": "op_1"})
}

func TestNoNodeNoChain(t *testing.T) {
	up := newUpstream(t, nil)
	h, logs := setup(t, up.srv.URL, fakeAuth{}, 0)
	do(h, "GET", "/services/identity/users/"+userID, map[string]string{"Authorization": "Bearer good"})
	checkPlat5(t, up.seen().Header, map[string]string{"X-Plat5-Operator-Id": "op_1"})
	if line := lastLog(t, logs); line["root_id"] != nil || line["node_id"] != nil {
		t.Fatalf("log = %v", line)
	}
}

func TestParseAsMember(t *testing.T) {
	if got, err := parseAsMember(http.Header{}); err != nil || got != "" {
		t.Fatalf("absent = %q, %v", got, err)
	}
	if got, err := parseAsMember(http.Header{asMemberHeader: {" " + someMemberID + " "}}); err != nil || got != someMemberID {
		t.Fatalf("valid = %q, %v", got, err)
	}
	for _, bad := range [][]string{
		{""}, {"   "}, {"."}, {".."}, {"a/b"}, {`a\b`}, {"a?b"}, {"a#b"}, {"a b"}, {"a\nb"},
		{strings.Repeat("a", maxMemberIDLen+1)}, {someMemberID, danaID},
	} {
		if got, err := parseAsMember(http.Header{asMemberHeader: bad}); err == nil {
			t.Errorf("parseAsMember(%q) = %q, want error", bad, got)
		}
	}
}

func TestKindHeader(t *testing.T) {
	for kind, want := range map[string]string{
		"organization": "X-Plat5-Organization-Id",
		"project":      "X-Plat5-Project-Id",
		"cost_center":  "X-Plat5-Cost-Center-Id",
		"v2_env":       "X-Plat5-V2-Env-Id",
	} {
		if got := kindHeader(kind); got != want {
			t.Errorf("kindHeader(%q) = %q, want %q", kind, got, want)
		}
	}
}

var generatedID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestRequestIDAlwaysGenerated(t *testing.T) {
	up := newUpstream(t, nil)
	rec := &recordingAudit{}
	h, _ := setupWith(t, up.srv.URL, fakeAuth{}, 0, rec, nil)
	// Client-chosen X-Request-ID (valid, repeated, empty, or invalid) is always
	// ignored in favor of a fresh server-generated 32-hex ID.
	seen := map[string]bool{}
	for _, client := range []string{"client-id.1", "client-id.1", "", "bad id\n", strings.Repeat("x", 129)} {
		w := do(h, "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good", "X-Request-ID": client})
		id := w.Header().Get("X-Request-ID")
		if id == "client-id.1" || !generatedID.MatchString(id) || seen[id] || up.seen().Header.Get("X-Request-ID") != id {
			t.Fatalf("client %q: id = %q, upstream %q", client, id, up.seen().Header.Get("X-Request-ID"))
		}
		seen[id] = true
	}
	if rec.count() != 5 {
		t.Fatalf("expected 5 distinct audited intents despite repeated client X-Request-ID, got %d", rec.count())
	}
}

func TestUpstreamDown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	h, _ := setup(t, "http://"+addr, fakeAuth{}, 0)
	w := do(h, "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good"})
	if w.Code != 502 || decode(t, w).Error.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestUpstreamTimeout(t *testing.T) {
	release := make(chan struct{})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 50*time.Millisecond)
	w := do(h, "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good"})
	if w.Code != 502 {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestCORS(t *testing.T) {
	up := newUpstream(t, nil)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 0)

	w := do(h, "OPTIONS", "/services/identity/nodes", map[string]string{
		"Origin":                        "https://console.test",
		"Access-Control-Request-Method": "GET",
	})
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "https://console.test" ||
		!strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Authorization") ||
		!strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), asMemberHeader) ||
		!strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), reasonHeader) {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("credentials mode allowed")
	}
	if up.seen() != nil {
		t.Fatal("preflight forwarded")
	}

	w = do(h, "OPTIONS", "/services/identity/nodes", map[string]string{
		"Origin":                        "https://evil.test",
		"Access-Control-Request-Method": "GET",
	})
	if w.Code != 401 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed preflight: %d %v", w.Code, w.Header())
	}

	w = do(h, "GET", "/services/identity/nodes", map[string]string{"Origin": "https://console.test"})
	if w.Code != 401 || w.Header().Get("Access-Control-Allow-Origin") != "https://console.test" ||
		w.Header().Get("Access-Control-Expose-Headers") != "X-Request-ID" {
		t.Fatalf("401 must be readable by the allowed origin: %v", w.Header())
	}

	w = do(h, "GET", "/services/identity/nodes", map[string]string{"Origin": "https://console.test", "Authorization": "Bearer good"})
	if got := w.Header().Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != "https://console.test" {
		t.Fatalf("forwarded ACAO = %v", got)
	}
	if w.Header().Get("Vary") != "Origin" {
		t.Fatalf("Vary = %q", w.Header().Get("Vary"))
	}
}

func TestUnauthenticatedIsLogged(t *testing.T) {
	h, logs := setup(t, "http://127.0.0.1:1", fakeAuth{}, 0)
	do(h, "GET", "/services/identity/nodes", nil)
	line := lastLog(t, logs)
	if line["status"] != float64(401) || line["operator_id"] != nil || line["route"] != nil {
		t.Fatalf("log = %v", line)
	}
}

func TestEmptyPathReturns400(t *testing.T) {
	up := newUpstream(t, nil)
	h, _ := setup(t, up.srv.URL, fakeAuth{}, 0)
	r := httptest.NewRequest("OPTIONS", "http://example.com", nil)
	r.URL.Path = ""
	r.URL.RawPath = ""
	r.RequestURI = "*"
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || decode(t, w).Error.Code != "INVALID_REQUEST" {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if up.seen() != nil {
		t.Fatal("empty path reached upstream")
	}
}

func TestClientDisconnectWritesNoBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	h, logs := setup(t, up.srv.URL, fakeAuth{}, 0)
	r := httptest.NewRequest("GET", "/services/identity/nodes", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		t.Fatalf("expected no response body on client disconnect, got %q", w.Body.String())
	}
	if strings.Contains(logs.String(), "upstream failed") {
		t.Fatalf("unexpected upstream failed log on client disconnect: %s", logs.String())
	}
	if line := lastLog(t, logs); line["status"] != float64(0) {
		t.Fatalf("log status = %v, want 0", line["status"])
	}
}

func TestGatewayMetricsNormalizeMethodAndRoute(t *testing.T) {
	reg := metrics.NewRegistry()
	up := newUpstream(t, nil)
	h, _ := setupWith(t, up.srv.URL, fakeAuth{}, 0, nil, reg)

	do(h, "PROPFIND", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good"})
	do(h, "GET", "/unknown/high-cardinality/12345", map[string]string{"Authorization": "Bearer good"})

	m := httptest.NewRecorder()
	reg.ServeHTTP(m, httptest.NewRequest("GET", "/metrics", nil))
	body := m.Body.String()
	for _, want := range []string{
		`http_requests_total{method="OTHER",route="unmatched",status="404"} 1`,
		`http_requests_total{method="GET",route="unmatched",status="404"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"PROPFIND", "/unknown/high-cardinality/12345"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics leaked %q in:\n%s", forbidden, body)
		}
	}
}

func lastLog(t *testing.T, logs *bytes.Buffer) map[string]any {
	t.Helper()
	var last map[string]any
	sc := bufio.NewScanner(bytes.NewReader(logs.Bytes()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if m["msg"] == "request" {
			last = m
		}
	}
	if last == nil {
		t.Fatal("no request log")
	}
	return last
}
