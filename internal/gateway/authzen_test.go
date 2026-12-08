package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/routes"
)

type fakeAuthorizer struct {
	lastReq authorizer.Request
	res     authorizer.Result
	err     error
	batch   func(items []authorizer.BatchItem) ([]authorizer.Result, error)
}

func (f *fakeAuthorizer) Evaluate(_ context.Context, req authorizer.Request) (authorizer.Result, error) {
	f.lastReq = req
	return f.res, f.err
}

func (f *fakeAuthorizer) EvaluateBatch(_ context.Context, _ authorizer.Subject, _ map[string]any, items []authorizer.BatchItem) ([]authorizer.Result, error) {
	if f.batch != nil {
		return f.batch(items)
	}
	out := make([]authorizer.Result, len(items))
	for i := range items {
		out[i] = f.res
	}
	return out, f.err
}

func TestAuthZENAllowDenyAndUnavailable(t *testing.T) {
	t.Run("allow forwards full payload", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		az := &fakeAuthorizer{res: authorizer.Result{Allowed: true}}
		gw, _ := setupFull(t, up.srv.URL, fakeAuth{}, az, 0, rec, nil)
		w := do(gw, "POST", "/services/identity/nodes/"+projectID+"/children/env", map[string]string{
			"Authorization": "Bearer good",
			asMemberHeader:  danaID,
			reasonHeader:    "ZD-123",
		})
		if w.Code != http.StatusTeapot {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body)
		}
		if az.lastReq.Subject.Type != "operator" || az.lastReq.Subject.ID != "op_1" {
			t.Fatalf("subject = %+v", az.lastReq.Subject)
		}
		if az.lastReq.Action.Name != "post" || az.lastReq.Action.Properties["method"] != "POST" ||
			az.lastReq.Action.Properties["reason"] != "ZD-123" ||
			az.lastReq.Action.Properties["acting_as"] != danaID || az.lastReq.Action.Properties["service"] != "identity" ||
			az.lastReq.Action.Properties["route"] != "/nodes/{node_id}/children/{kind}" {
			t.Fatalf("action = %+v", az.lastReq.Action)
		}
		if az.lastReq.Resource.Type != "project" || az.lastReq.Resource.ID != projectID ||
			az.lastReq.Resource.Properties["root_id"] != orgID {
			t.Fatalf("resource = %+v", az.lastReq.Resource)
		}
	})

	t.Run("deny returns 403 and records policy_reason in audit", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		az := &fakeAuthorizer{res: authorizer.Result{Allowed: false, Reason: "ticket required"}}
		gw, _ := setupFull(t, up.srv.URL, fakeAuth{}, az, 0, rec, nil)
		w := do(gw, "PATCH", "/services/identity/nodes/"+projectID, map[string]string{"Authorization": "Bearer good"})
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body)
		}
		if up.seen() != nil {
			t.Fatal("denied request reached upstream")
		}
		env := decode(t, w)
		if env.Error.Code != "FORBIDDEN" || env.Error.Details["reason"] != "ticket required" {
			t.Fatalf("envelope = %+v", env)
		}
		_, out := rec.only(t, w)
		if out.Outcome != audit.Rejected || *out.Status != 403 || string(out.Details) != `{"policy_reason":"ticket required"}` {
			t.Fatalf("outcome = %+v, details = %s", out, out.Details)
		}
	})

	t.Run("authorizer unavailable fails closed 503", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		az := &fakeAuthorizer{err: authorizer.ErrUnavailable}
		gw, _ := setupFull(t, up.srv.URL, fakeAuth{}, az, 0, rec, nil)
		w := do(gw, "GET", "/services/identity/nodes", map[string]string{"Authorization": "Bearer good"})
		if w.Code != http.StatusServiceUnavailable || up.seen() != nil {
			t.Fatalf("status = %d, seen = %v", w.Code, up.seen())
		}
		_, out := rec.only(t, w)
		if out.Outcome != audit.Rejected || *out.Status != 503 {
			t.Fatalf("outcome = %+v", out)
		}
	})
}

func TestAccessRoutesBatch(t *testing.T) {
	up := newUpstream(t, nil)
	rec := &recordingAudit{}
	az := &fakeAuthorizer{
		batch: func(items []authorizer.BatchItem) ([]authorizer.Result, error) {
			out := make([]authorizer.Result, len(items))
			for i, it := range items {
				if it.Action.Name == "get" && it.Action.Properties["method"] == "GET" {
					out[i] = authorizer.Result{Allowed: true}
				} else if it.Action.Name == "delete" && it.Action.Properties["method"] == "DELETE" {
					out[i] = authorizer.Result{Allowed: false, Reason: "read-only"}
				} else {
					t.Errorf("unexpected batch action: %+v", it.Action)
				}
			}
			return out, nil
		},
	}
	gw, _ := setupFull(t, up.srv.URL, fakeAuth{}, az, 0, rec, nil)

	body := `{
		"checks": [
			{"method": "GET", "path": "/services/identity/nodes/` + projectID + `"},
			{"method": "DELETE", "path": "/services/identity/nodes/` + projectID + `"},
			{"method": "GET", "path": "/services/unknown/foo"},
			{"method": "GET", "path": "/services/identity/nodes/` + missingNodeID + `"}
		]
	}`
	r := httptest.NewRequest("POST", "/access/routes", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer good")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)

	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if rec.count() != 0 {
		t.Fatalf("/access/routes must not be audited, got %d intents", rec.count())
	}
	var resp struct {
		Checks []accessRouteResult `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Checks) != 4 || !resp.Checks[0].Allowed || resp.Checks[1].Allowed ||
		resp.Checks[2].Allowed || resp.Checks[3].Allowed {
		t.Fatalf("checks = %+v", resp.Checks)
	}
	if strings.Contains(w.Body.String(), `"reason"`) {
		t.Fatalf("/access/routes response must omit reason field: %s", w.Body.String())
	}
}

func TestTrustedProxiesClientIP(t *testing.T) {
	prefixes, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/services/identity/nodes", nil)
	r.RemoteAddr = "10.1.2.3:54321"
	r.Header.Set("X-Forwarded-For", "198.51.100.9, 203.0.113.7, 192.0.2.1")
	if got := clientIP(r, prefixes); got != "203.0.113.7" {
		t.Fatalf("clientIP = %q, want 203.0.113.7", got)
	}
	// Untrusted peer ignores X-Forwarded-For.
	r.RemoteAddr = "203.0.113.55:1234"
	if got := clientIP(r, prefixes); got != "203.0.113.55" {
		t.Fatalf("untrusted peer clientIP = %q", got)
	}
}

func TestCanonicalUpstreamPathEndToEnd(t *testing.T) {
	t.Run("unlisted passthrough service canonicalizes AuthZEN, audit intent, and upstream path", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		az := &fakeAuthorizer{res: authorizer.Result{Allowed: true}}
		cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  billing:
    url: %s
    allow_unlisted_routes: true
authorizer:
  mode: disabled
`, up.srv.URL)), routes.Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		gw := New(Config{
			Registry:        routes.NewRegistry(cfg),
			Auth:            fakeAuth{},
			Identity:        fakeIdentity{},
			Authorizer:      az,
			UpstreamTimeout: 5 * time.Second,
			Audit:           rec,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		})

		w := do(gw, "GET", "/services/billing/%61dmin/secrets?view=full", map[string]string{
			"Authorization": "Bearer good",
		})
		if w.Code != http.StatusTeapot {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		if got := az.lastReq.Action.Properties["path"]; got != "/admin/secrets" {
			t.Fatalf("AuthZEN action.properties.path = %q, want /admin/secrets", got)
		}
		in, _ := rec.only(t, w)
		if in.Path == nil || *in.Path != "/admin/secrets" {
			t.Fatalf("audit intent path = %v, want /admin/secrets", in.Path)
		}
		if s := up.seen(); s == nil || s.Path != "/admin/secrets" || s.Query != "view=full" {
			t.Fatalf("forwarded upstream = %+v, want path=/admin/secrets query=view=full", s)
		}
	})

	t.Run("listed route canonicalizes AuthZEN, upstream path, and /access/routes", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		var batchPath any
		az := &fakeAuthorizer{
			res: authorizer.Result{Allowed: true},
			batch: func(items []authorizer.BatchItem) ([]authorizer.Result, error) {
				if len(items) == 1 {
					batchPath = items[0].Action.Properties["path"]
				}
				return []authorizer.Result{{Allowed: true}}, nil
			},
		}
		cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  billing:
    url: %s
    routes:
      - path: /admin/secrets
        methods: [GET]
authorizer:
  mode: disabled
`, up.srv.URL)), routes.Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		gw := New(Config{
			Registry:        routes.NewRegistry(cfg),
			Auth:            fakeAuth{},
			Identity:        fakeIdentity{},
			Authorizer:      az,
			UpstreamTimeout: 5 * time.Second,
			Audit:           rec,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		})

		w := do(gw, "GET", "/services/billing/%61dmin/secrets", map[string]string{
			"Authorization": "Bearer good",
		})
		if w.Code != http.StatusTeapot {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		if got := az.lastReq.Action.Properties["path"]; got != "/admin/secrets" {
			t.Fatalf("AuthZEN action.properties.path = %q, want /admin/secrets", got)
		}
		in, _ := rec.only(t, w)
		if in.Route == nil || *in.Route != "/admin/secrets" {
			t.Fatalf("audit intent route = %v, want /admin/secrets", in.Route)
		}
		if s := up.seen(); s == nil || s.Path != "/admin/secrets" {
			t.Fatalf("forwarded upstream = %+v, want /admin/secrets", s)
		}

		// /access/routes also sends canonical path to AuthZEN batch.
		r := httptest.NewRequest(http.MethodPost, "/access/routes",
			strings.NewReader(`{"checks":[{"method":"GET","path":"/services/billing/%61dmin/secrets"}]}`))
		r.Header.Set("Authorization", "Bearer good")
		wb := httptest.NewRecorder()
		gw.ServeHTTP(wb, r)
		if wb.Code != http.StatusOK || batchPath != "/admin/secrets" {
			t.Fatalf("/access/routes status=%d batchPath=%v", wb.Code, batchPath)
		}
	})
}

func TestControlPlaneCold503(t *testing.T) {
	up := newUpstream(t, nil)
	cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  static:
    url: %s
    routes:
      - path: /ping
        methods: [GET]
authorizer:
  mode: disabled
`, up.srv.URL)), routes.Overrides{ControlPlaneURL: "http://control-plane:5003"})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.NewRegistry(cfg)
	rec := &recordingAudit{}
	gw := New(Config{
		Registry:        reg,
		Auth:            fakeAuth{},
		Identity:        fakeIdentity{},
		UpstreamTimeout: 5 * time.Second,
		Audit:           rec,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	// Before initial CP snapshot:
	// - Static service still works.
	w := do(gw, "GET", "/services/static/ping", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusTeapot {
		t.Fatalf("static service while CP cold = %d, want 418", w.Code)
	}
	// - Non-static service returns 503 SERVICE_UNAVAILABLE (not 404).
	w = do(gw, "GET", "/services/billing/invoices", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusServiceUnavailable || decode(t, w).Error.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("non-static service while CP cold = %d, body = %s", w.Code, w.Body.String())
	}
	// - Non-/services path still returns 404 NOT_FOUND.
	w = do(gw, "GET", "/nope", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("non-services path while CP cold = %d, want 404", w.Code)
	}

	// After initial CP snapshot loads:
	snap, err := routes.ParseServicesFeed([]byte(fmt.Sprintf(`{
		"revision": 1,
		"services": {
			"billing": {
				"url": %q,
				"routes": [{"method": "GET", "upstream": "/invoices"}]
			}
		}
	}`, up.srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	reg.SetControlPlane(snap)

	w = do(gw, "GET", "/services/billing/invoices", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusTeapot {
		t.Fatalf("discovered service after CP warm = %d, want 418", w.Code)
	}
	w = do(gw, "GET", "/services/nonexistent/foo", map[string]string{"Authorization": "Bearer good"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown service after CP warm = %d, want 404", w.Code)
	}
}
