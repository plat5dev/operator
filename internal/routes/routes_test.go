package routes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	plat5cfg "github.com/plat5dev/plat5/pkg/config"
	"gopkg.in/yaml.v3"

	"github.com/plat5dev/operator/internal/metrics"
)

const (
	nodeID   = "01jbxa5m7n9p1q3r5s7t9v1w3x"
	memberID = "01jbyb7g8h9j0k1m2n3p4q5r6s"
	userID   = "01jbzc0r1s2t3v4w5x6y7z8a9b"
)

const validConfig = `
services:
  identity:
    url: http://identity:3000
    internal_url: http://identity:3001
  audit:
    url: http://audit:3002
    internal_url: http://audit:3003
  operator-audit:
    url: http://operator-audit:5005
    internal_url: http://operator-audit:8005
  billing:
    url: https://billing.internal
    timeout: 15s
    routes:
      - path: /nodes/{node_id}/invoices
        node: node_id
        methods: [GET, POST]
  passthrough:
    url: https://legacy.internal
    allow_unlisted_routes: true

authorizer:
  mode: authzen

policy_claims: [groups, amr, "https://app.example.com/roles", "cognito:groups"]
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validConfig), Overrides{
		ControlPlaneURL:   "http://control-plane:5003/",
		AuthorizerURL:     "http://topaz:8383/",
		AuthorizerTimeout: 3 * time.Second,
		AuthorizerToken:   "secret-tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ControlPlaneURL != "http://control-plane:5003" || cfg.IdentityURL() != "http://identity:3000" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.Authorizer.Mode != AuthorizerModeAuthZEN || cfg.Authorizer.URL != "http://topaz:8383" ||
		cfg.Authorizer.Timeout != 3*time.Second || cfg.Authorizer.Token != "secret-tok" {
		t.Fatalf("authorizer = %+v", cfg.Authorizer)
	}
	if len(cfg.PolicyClaims) != 4 || cfg.PolicyClaims[2] != "https://app.example.com/roles" || cfg.PolicyClaims[3] != "cognito:groups" {
		t.Fatalf("policy_claims = %v", cfg.PolicyClaims)
	}
	if len(cfg.Services) != 5 {
		t.Fatalf("services = %d", len(cfg.Services))
	}
	manifests := cfg.ManifestURLs()
	if manifests["identity"] != "http://identity:3001" || manifests["audit"] != "http://audit:3003" || manifests["operator-audit"] != "http://operator-audit:8005" {
		t.Fatalf("manifests = %+v", manifests)
	}
}

func TestParseOverrides(t *testing.T) {
	raw := `
services:
  identity:
    url: http://identity:3000
authorizer:
  mode: authzen
`
	cfg, err := Parse([]byte(raw), Overrides{
		ControlPlaneURL: "http://cp:5003/",
		AuthorizerMode:  "disabled",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ControlPlaneURL != "http://cp:5003" || cfg.Authorizer.Mode != AuthorizerModeDisabled {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"empty":                       `{}`,
		"legacy control_plane blk":    "control_plane:\n  url: http://cp:5003\nservices:\n  x: { url: http://x }\nauthorizer: { mode: disabled }\n",
		"legacy authorizer url":       "services:\n  x: { url: http://x }\nauthorizer: { mode: authzen, url: http://pdp }\n",
		"legacy token_env":            "services:\n  x: { url: http://x }\nauthorizer: { mode: disabled, token_env: TOK }\n",
		"authzen missing env url":     "services:\n  x: { url: http://x }\n",
		"bad authz mode":              "services:\n  x: { url: http://x }\nauthorizer: { mode: magic }\n",
		"bad service name":            "services:\n  Identity: { url: http://x }\nauthorizer: { mode: disabled }\n",
		"service name > 64 chars":     "services:\n  " + strings.Repeat("a", 65) + ": { url: http://x }\nauthorizer: { mode: disabled }\n",
		"no url without cp":           "services:\n  x: {}\nauthorizer: { mode: disabled }\n",
		"url path":                    "services:\n  x: { url: http://x/v1 }\nauthorizer: { mode: disabled }\n",
		"bad timeout":                 "services:\n  x: { url: http://x, timeout: -1s }\nauthorizer: { mode: disabled }\n",
		"unknown field":               "unknown: 1\nservices:\n  x: { url: http://x }\nauthorizer: { mode: disabled }\n",
		"bad policy claim space":      "services:\n  x: { url: http://x }\nauthorizer: { mode: disabled }\npolicy_claims: ['bad claim']\n",
		"node not a param":            "services:\n  x:\n    url: http://x\n    routes:\n      - path: /a/{id}\n        node: other\n        methods: [GET]\nauthorizer: { mode: disabled }\n",
		"dotted param":                "services:\n  x:\n    url: http://x\n    routes:\n      - path: /projects/{project.id}\n        methods: [GET]\nauthorizer: { mode: disabled }\n",
		"ambiguous same-mask overlap": "services:\n  x:\n    url: http://x\n    routes:\n      - path: /a/{id}\n        methods: [GET]\n      - path: /a/{other}\n        methods: [GET]\nauthorizer: { mode: disabled }\n",
		"ambiguous crossed overlap":   "services:\n  x:\n    url: http://x\n    routes:\n      - path: /a/{x}/b\n        methods: [GET]\n      - path: /a/foo/{y}\n        methods: [GET]\nauthorizer: { mode: disabled }\n",
		"multi-document yaml":         "services:\n  x: { url: http://x }\nauthorizer: { mode: disabled }\n---\nservices:\n  y: { url: http://y }\n",
		"options method":              "services:\n  x:\n    url: http://x\n    routes:\n      - path: /a\n        methods: [OPTIONS]\nauthorizer: { mode: disabled }\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in), Overrides{}); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestRouteLiteralBeforeParamSpecificity(t *testing.T) {
	// Param route declared BEFORE literal route must still match literal first
	// across operator.yml, /internal/routes manifests, and /internal/services feeds.
	raw := `
services:
  identity:
    url: http://identity:3000
    routes:
      - path: /nodes/{node_id}/members/{member_id}
        node: node_id
        methods: [GET]
      - path: /nodes/{node_id}/members/lookup
        node: node_id
        methods: [GET]
authorizer:
  mode: disabled
`
	cfg, err := Parse([]byte(raw), Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry(cfg)
	m, err := reg.Resolve("GET", "/services/identity/nodes/"+nodeID+"/members/lookup")
	if err != nil || m == nil || m.Route != "/nodes/{node_id}/members/lookup" {
		t.Fatalf("literal must win over param: %+v %v", m, err)
	}
	m, err = reg.Resolve("GET", "/services/identity/nodes/"+nodeID+"/members/"+memberID)
	if err != nil || m == nil || m.Route != "/nodes/{node_id}/members/{member_id}" || m.Params["member_id"] != memberID {
		t.Fatalf("param route failed: %+v %v", m, err)
	}

	// Same in ParseRouteManifest:
	_, mRoutes, err := ParseRouteManifest([]byte(`{
		"service": "identity",
		"routes": [
			{"path": "/nodes/{node_id}/members/{member_id}", "methods": ["GET"], "node_param": "node_id"},
			{"path": "/nodes/{node_id}/members/lookup", "methods": ["GET"], "node_param": "node_id"}
		]
	}`))
	if err != nil || len(mRoutes) != 2 || mRoutes[0].Path != "/nodes/{node_id}/members/lookup" {
		t.Fatalf("manifest specificity sort: %+v %v", mRoutes, err)
	}
	// Ambiguous manifest overlap rejected:
	if _, _, err := ParseRouteManifest([]byte(`{
		"service": "identity",
		"routes": [
			{"path": "/nodes/{a}/foo", "methods": ["GET"]},
			{"path": "/nodes/{b}/foo", "methods": ["GET"]}
		]
	}`)); err == nil {
		t.Fatal("expected ambiguous manifest overlap to fail")
	}
}

func TestShippedFiles(t *testing.T) {
	shippedRaw, err := os.ReadFile("../../operator.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Shipped portable operator.yml has no hardcoded service URLs (D-2) and defaults to mode: authzen.
	if _, err := Parse(shippedRaw, Overrides{}); err == nil {
		t.Fatal("shipped operator.yml must fail closed without AUTHORIZER_URL")
	}
	if _, err := Parse(shippedRaw, Overrides{AuthorizerURL: "http://topaz:8383"}); err == nil {
		t.Fatal("portable operator.yml with no service URLs or CONTROL_PLANE_URL must require env wiring")
	}
	cfg, err := Parse(shippedRaw, Overrides{
		AuthorizerURL:         "http://topaz:8383",
		IdentityURL:           "http://identity:3000",
		IdentityInternalURL:   "http://identity:3001",
		Plat5AuditURL:         "http://audit:3002",
		Plat5AuditInternalURL: "http://audit:3003",
		OperatorAuditURL:      "http://operator-audit:5005",
		AuditInternalURL:      "http://operator-audit:8005",
	})
	if err != nil {
		t.Fatalf("shipped operator.yml with env wiring: %v", err)
	}
	if manifests := cfg.ManifestURLs(); manifests["identity"] == "" || manifests["audit"] == "" || manifests["operator-audit"] == "" {
		t.Fatalf("env-wired shipped operator.yml missing internal_url manifests: %+v", manifests)
	}

	devRaw, err := os.ReadFile("../../compose/operator.yml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(devRaw, Overrides{}); err != nil {
		t.Fatalf("compose/operator.yml: %v", err)
	}
}

func TestRegistryDefaultClosedManifestAndServicesFeed(t *testing.T) {
	cfg, err := Parse([]byte(validConfig), Overrides{
		ControlPlaneURL: "http://control-plane:5003",
		AuthorizerURL:   "http://topaz:8383",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry(cfg)
	if reg.ControlPlaneReady() {
		t.Fatal("ControlPlaneReady should be false before first snapshot")
	}
	if reg.ManifestsReady() {
		t.Fatal("ManifestsReady should be false before configured internal_url manifests load")
	}

	// Load identity's self-description manifest (GET /internal/routes).
	manifestJSON := `{
		"service": "identity",
		"routes": [
			{"path": "/nodes/{node_id}/children/{kind}", "methods": ["GET", "POST"], "node_param": "node_id"},
			{"path": "/users/{user_id}/idp-links", "methods": ["GET", "POST"]}
		]
	}`
	svcName, manifestRoutes, err := ParseRouteManifest([]byte(manifestJSON))
	if err != nil || svcName != "identity" {
		t.Fatalf("ParseRouteManifest: %v %q", err, svcName)
	}
	reg.SetServiceManifest(svcName, manifestRoutes)
	if reg.ManifestsReady() {
		t.Fatal("ManifestsReady should remain false while audit and operator-audit manifests are unloaded")
	}
	reg.SetServiceManifest("audit", nil)
	reg.SetServiceManifest("operator-audit", nil)
	if !reg.ManifestsReady() {
		t.Fatal("ManifestsReady should be true once all internal_url manifests have loaded")
	}

	m, err := reg.Resolve("POST", "/services/identity/nodes/"+nodeID+"/children/project")
	if err != nil || m == nil || m.Unlisted || m.Service != "identity" ||
		m.Route != "/nodes/{node_id}/children/{kind}" || m.NodeID != nodeID || m.Params["kind"] != "project" {
		t.Fatalf("identity manifest resolve: %+v %v", m, err)
	}

	// Default-closed: unlisted path on billing marks Unlisted=true (404 at gateway).
	m, err = reg.Resolve("GET", "/services/billing/internal/debug/"+nodeID)
	if err != nil || m == nil || !m.Unlisted || m.Route != "" {
		t.Fatalf("expected default-closed Unlisted=true on billing, got %+v %v", m, err)
	}

	// Explicit opt-in: allow_unlisted_routes=true forwards unlisted path unscoped.
	m, err = reg.Resolve("GET", "/services/passthrough/internal/debug/"+nodeID)
	if err != nil || m == nil || m.Unlisted || m.Service != "passthrough" || m.Route != "" {
		t.Fatalf("expected opt-in passthrough, got %+v %v", m, err)
	}

	// Non-/services path returns nil (404), while non-static service returns ErrControlPlaneNotReady (503) before first CP snapshot.
	if m, err := reg.Resolve("GET", "/nodes/"+nodeID); err != nil || m != nil {
		t.Fatalf("flat path: %+v %v", m, err)
	}
	if m, err := reg.Resolve("GET", "/services/unknown/ping"); !errors.Is(err, ErrControlPlaneNotReady) || m != nil {
		t.Fatalf("unknown service before CP ready: m=%+v err=%v, want ErrControlPlaneNotReady", m, err)
	}

	// Feed a control-plane GET /internal/services snapshot with canonical connect/read timeouts.
	feed := `{
		"revision": 7,
		"services": {
			"api": {
				"url": "http://api:3000",
				"timeouts": { "connect": "3s", "read": "12s" },
				"builtin": false,
				"routes": [
					{
						"method": "POST",
						"scope": "project",
						"upstream": "/projects/{project.id}/tasks/{task_id}",
						"node_param": "project.id",
						"permissions": ["task:write"]
					},
					{
						"method": "GET",
						"scope": "user",
						"upstream": "/users/{user.id}/prefs",
						"permissions": null
					}
				]
			}
		}
	}`
	snap, err := ParseServicesFeed([]byte(feed))
	if err != nil {
		t.Fatal(err)
	}
	reg.SetControlPlane(snap)
	if !reg.ControlPlaneReady() {
		t.Fatal("ControlPlaneReady should be true after SetControlPlane")
	}

	m, err = reg.Resolve("POST", "/services/api/projects/"+nodeID+"/tasks/t_1")
	if err != nil || m == nil || m.Unlisted || m.Service != "api" || m.Target.String() != "http://api:3000" ||
		m.ConnectTimeout != 3*time.Second || m.Timeout != 12*time.Second ||
		m.Route != "/projects/{project_id}/tasks/{task_id}" || m.NodeID != nodeID ||
		m.Params["task_id"] != "t_1" || len(m.Permissions) != 1 || m.Permissions[0] != "task:write" {
		t.Fatalf("api resolve: %+v %v", m, err)
	}
	m, err = reg.Resolve("GET", "/services/api/users/"+userID+"/prefs")
	if err != nil || m == nil || m.Unlisted || m.Route != "/users/{user_id}/prefs" || m.NodeID != "" {
		t.Fatalf("user scope resolve: %+v %v", m, err)
	}
	// Unlisted route on discovered service is also default-closed (Unlisted=true).
	m, err = reg.Resolve("DELETE", "/services/api/secret/debug")
	if err != nil || m == nil || !m.Unlisted {
		t.Fatalf("expected default-closed on discovered service unlisted route, got %+v %v", m, err)
	}
	// After CP snapshot is loaded, truly unknown service returns (nil, nil) -> 404.
	if m, err := reg.Resolve("GET", "/services/unknown/ping"); err != nil || m != nil {
		t.Fatalf("unknown service after CP ready: %+v %v", m, err)
	}

	// SetConfig prunes manifests for services removed from operator.yml.
	cfg2, err := Parse([]byte(`
services:
  billing:
    url: https://billing.internal
authorizer:
  mode: disabled
`), Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg.SetConfig(cfg2)
	if len(reg.manifests) != 0 {
		t.Fatalf("removed services still cached in manifests: %+v", reg.manifests)
	}
}

func TestParseRealPlat5ServicesFeedContract(t *testing.T) {
	// Generate a live GET /internal/services feed using plat5/pkg/config.ServedOf
	// so any contract drift between control-plane and operator fails PR CI immediately (Q-3).
	rawPlat5 := `
tenancy:
  kinds:
    organization:
      path: /orgs/{organization}
      list_permission: organization:read
    project:
      parent: organization
      path: /projects/{project}
      list_permission: project:read
  roles:
    admin:
      bindable_at: [organization, project]
      permissions: ["*"]
  creator_role: admin
services:
  billing:
    url: http://billing:4000
    timeouts:
      connect: 4s
      read: 22s
    scopes:
      project:
        upstream_prefix: /projects/{project.id}
        routes:
          - path: /invoices/{invoice_id}
            methods:
              GET:
                permissions: billing:read
          - path: /invoices/summary
            methods:
              GET:
                permissions: billing:read
`
	var doc any
	if err := yaml.Unmarshal([]byte(rawPlat5), &doc); err != nil {
		t.Fatal(err)
	}
	checked, fieldErrs, err := plat5cfg.ParseAndCheck(doc)
	if err != nil || len(fieldErrs) > 0 {
		t.Fatalf("plat5cfg.ParseAndCheck: err=%v fieldErrs=%v", err, fieldErrs)
	}
	served, err := plat5cfg.ServedOf(checked)
	if err != nil {
		t.Fatalf("plat5cfg.ServedOf: %v", err)
	}
	body, err := json.Marshal(plat5cfg.FeedBody(11, served.Services))
	if err != nil {
		t.Fatal(err)
	}

	snap, err := ParseServicesFeed(body)
	if err != nil {
		t.Fatalf("ParseServicesFeed(real plat5 feed): %v\nfeed=%s", err, string(body))
	}
	if snap.Revision != 11 {
		t.Fatalf("revision = %d, want 11", snap.Revision)
	}
	billing := snap.Services["billing"]
	if billing == nil || billing.ConnectTimeout != 4*time.Second || billing.Timeout != 22*time.Second {
		t.Fatalf("billing service timeouts not parsed: %+v", billing)
	}
	if len(billing.Routes) != 2 || billing.Routes[0].Path != "/projects/{project_id}/invoices/summary" ||
		len(billing.Routes[0].Permissions) != 1 || billing.Routes[0].Permissions[0] != "billing:read" {
		t.Fatalf("literal route and permissions mismatch: %+v", billing.Routes)
	}

	// Snapshot requiring an unknown enforcement feature must be deterministically refused (B-1).
	futureFeed := `{"revision":12,"required_features":["future_policy_v9"],"services":{}}`
	if _, err := ParseServicesFeed([]byte(futureFeed)); err == nil || !strings.Contains(err.Error(), "future_policy_v9") {
		t.Fatalf("expected unsupported required_features refusal, got %v", err)
	}
}

func TestSegments(t *testing.T) {
	bad := []string{
		"", "organizations", "//", "/a//b", "/a/", "/a/./b", "/a/../b",
		"/a/%2e%2e/b", "/a/%2E", "/a%2Fb", "/a%2fb", "/a%5Cb", `/a\b`, "/a/%zz",
		"/a/%00/b", "/a/%0a/b", "/a/%1f/b", "/a/%7f/b",
		"/a/%3f/b", "/a/%23/b", "/a/%3b/b", "/a/%252f/b",
		"/a/b?c", "/a/b#c", "/a/b;c", "/a/\x01/b",
	}
	for _, p := range bad {
		if _, err := Segments(p); err == nil {
			t.Errorf("%q: want ErrBadPath", p)
		}
	}
	segs, err := Segments("/services/identity/members/m%201/nodes")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(segs, "|") != "services|identity|members|m 1|nodes" {
		t.Fatalf("segs = %v", segs)
	}
}

func TestParseServicesFeedMergesMultiKindSharedUpstreamRoutes(t *testing.T) {
	raw := []byte(`{
		"revision": 2,
		"services": {
			"audit": {
				"url": "http://audit:3002",
				"builtin": true,
				"routes": [
					{
						"method": "GET",
						"upstream": "/nodes/{organization.id}/audit-events",
						"scope": "organization",
						"node_param": "organization.id",
						"permissions": ["organization:audit:read"]
					},
					{
						"method": "GET",
						"upstream": "/nodes/{project.id}/audit-events",
						"scope": "project",
						"node_param": "project.id",
						"permissions": ["project:audit:read"]
					}
				]
			}
		}
	}`)
	snap, err := ParseServicesFeed(raw)
	if err != nil {
		t.Fatalf("ParseServicesFeed failed on multi-kind shared upstream routes: %v", err)
	}
	auditSvc := snap.Services["audit"]
	if auditSvc == nil || len(auditSvc.Routes) != 1 {
		t.Fatalf("expected 1 merged route for audit, got %+v", auditSvc)
	}
	r := auditSvc.Routes[0]
	if r.Path != "/nodes/{node_id}/audit-events" || r.Node != "node_id" {
		t.Fatalf("got merged route path=%q node=%q, want /nodes/{node_id}/audit-events node_id", r.Path, r.Node)
	}
	if len(r.Permissions) != 2 || r.Permissions[0] != "organization:audit:read" || r.Permissions[1] != "project:audit:read" {
		t.Fatalf("got merged permissions=%v", r.Permissions)
	}
}

func TestCanonicalUpstreamPath(t *testing.T) {
	if got := CanonicalPath(nil); got != "/" {
		t.Fatalf("CanonicalPath(nil) = %q, want /", got)
	}
	cfg, err := Parse([]byte(`
services:
  billing:
    url: https://billing.internal
    routes:
      - path: /admin/secrets
        methods: [GET]
  passthrough:
    url: https://legacy.internal
    allow_unlisted_routes: true
authorizer:
  mode: disabled
`), Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry(cfg)

	m, err := reg.Resolve("GET", "/services/billing/%61dmin/secrets")
	if err != nil || m == nil || m.Unlisted {
		t.Fatalf("resolve billing: m=%+v err=%v", m, err)
	}
	if m.UpstreamPath != "/admin/secrets" {
		t.Fatalf("billing UpstreamPath = %q, want /admin/secrets", m.UpstreamPath)
	}
	if m.Route != "/admin/secrets" {
		t.Fatalf("billing Route = %q, want /admin/secrets", m.Route)
	}

	m2, err := reg.Resolve("GET", "/services/passthrough/%61dmin/secret%20file")
	if err != nil || m2 == nil || m2.Unlisted {
		t.Fatalf("resolve passthrough: m=%+v err=%v", m2, err)
	}
	if m2.UpstreamPath != "/admin/secret%20file" {
		t.Fatalf("passthrough UpstreamPath = %q, want /admin/secret%%20file", m2.UpstreamPath)
	}
}

func TestControlPlanePollerAdvancesCursorOnRefusedSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		mu          sync.Mutex
		seenAfters  []string
		rev5Replies int
		after5Hits  int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		mu.Lock()
		seenAfters = append(seenAfters, after)
		switch after {
		case "":
			rev5Replies++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"revision":5,"required_features":["future_policy_v9"],"services":{}}`)
		case "5":
			after5Hits++
			hit := after5Hits
			mu.Unlock()
			if hit == 1 {
				// First long-poll after advancing past refused rev 5 returns 204 (waiting for rev 6).
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"revision":6,"services":{"billing":{"url":"http://billing:4000","routes":[{"method":"GET","upstream":"/invoices"}]}}}`)
		case "6":
			mu.Unlock()
			cancel()
			w.WriteHeader(http.StatusNoContent)
		default:
			mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	reg := metrics.NewRegistry()
	var (
		snapMu    sync.Mutex
		snapshots []*ControlPlaneSnapshot
	)
	poller := NewControlPlanePollerWithMetrics(srv.URL, srv.Client(), reg, slog.New(slog.NewTextHandler(io.Discard, nil)), func(s *ControlPlaneSnapshot) {
		snapMu.Lock()
		snapshots = append(snapshots, s)
		snapMu.Unlock()
	})
	poller.Run(ctx)

	mu.Lock()
	gotAfters := append([]string(nil), seenAfters...)
	gotRev5 := rev5Replies
	mu.Unlock()

	if gotRev5 != 1 {
		t.Fatalf("refused rev 5 fetched %d times, want 1 (afters=%v)", gotRev5, gotAfters)
	}
	if len(gotAfters) < 3 || gotAfters[0] != "" || gotAfters[1] != "5" || gotAfters[2] != "5" {
		t.Fatalf("expected cursor to advance to after=5 after refusal, got afters=%v", gotAfters)
	}
	snapMu.Lock()
	if len(snapshots) != 1 || snapshots[0].Revision != 6 {
		snapMu.Unlock()
		t.Fatalf("expected only revision 6 snapshot delivered, got %+v", snapshots)
	}
	snapMu.Unlock()

	rec := httptest.NewRecorder()
	reg.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "operator_config_refused_total 1") {
		t.Fatalf("expected operator_config_refused_total 1 in metrics:\n%s", body)
	}
	if !strings.Contains(body, "operator_config_revision 6") {
		t.Fatalf("expected operator_config_revision 6 in metrics:\n%s", body)
	}
}
