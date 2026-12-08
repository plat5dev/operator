package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/signing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigServe(t *testing.T) {
	c, err := loadConfig("serve", env(map[string]string{"DATABASE_URL": "postgres://w@db/operator"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != "5005" || c.InternalPort != "8005" {
		t.Fatalf("%+v", c)
	}
	c, err = loadConfig("serve", env(map[string]string{
		"DATABASE_URL":                 "postgres://w@db/operator",
		"PORT":                         "05005",
		"INTERNAL_PORT":                "+8005",
		"UPSTREAM_SIGNING_AUTHORITIES": "Operator-Audit:5005, localhost:5005 , ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != "5005" || c.InternalPort != "8005" {
		t.Fatalf("canonical ports = %q / %q", c.Port, c.InternalPort)
	}
	if strings.Join(c.UpstreamSigningAuthorities, "|") != "operator-audit:5005|localhost:5005" {
		t.Fatalf("authorities = %v", c.UpstreamSigningAuthorities)
	}
}

func TestConfigMigrateAndPrune(t *testing.T) {
	c, err := loadConfig("migrate", env(map[string]string{"DATABASE_URL": "postgres://o@db/operator", "WRITER_ROLE": "audit_writer"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.WriterRole != "audit_writer" {
		t.Fatalf("%+v", c)
	}
	if _, err := loadConfig("prune", env(map[string]string{"DATABASE_URL": "postgres://o@db/operator"})); err != nil {
		t.Fatalf("prune: %v", err)
	}
	if c, err := loadConfig("healthcheck", env(map[string]string{"INTERNAL_PORT": "9005"})); err != nil || c.InternalPort != "9005" {
		t.Fatalf("healthcheck: %+v %v", c, err)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := map[string]struct {
		cmd string
		env map[string]string
	}{
		"no command":              {"", map[string]string{"DATABASE_URL": "x"}},
		"unknown command":         {"run", map[string]string{"DATABASE_URL": "x"}},
		"serve no db":             {"serve", map[string]string{}},
		"serve bad port":          {"serve", map[string]string{"DATABASE_URL": "x", "INTERNAL_PORT": "http"}},
		"serve same port":         {"serve", map[string]string{"DATABASE_URL": "x", "PORT": "5005", "INTERNAL_PORT": "5005"}},
		"serve port zero":         {"serve", map[string]string{"DATABASE_URL": "x", "PORT": "0"}},
		"serve port too high":     {"serve", map[string]string{"DATABASE_URL": "x", "PORT": "65536"}},
		"serve port negative":     {"serve", map[string]string{"DATABASE_URL": "x", "INTERNAL_PORT": "-1"}},
		"serve bad pending":       {"serve", map[string]string{"DATABASE_URL": "x", "AUDIT_PENDING_TIMEOUT": "100ms"}},
		"serve req sig without k": {"serve", map[string]string{"DATABASE_URL": "x", "REQUIRE_UPSTREAM_SIGNATURE": "true"}},
		"serve bad pub key":       {"serve", map[string]string{"DATABASE_URL": "x", "OPERATOR_SIGNING_PUBLIC_KEYS": "not-base64!!!"}},
		"serve bad authority":     {"serve", map[string]string{"DATABASE_URL": "x", "UPSTREAM_SIGNING_AUTHORITIES": "http://operator-audit:5005"}},
		"migrate no role":         {"migrate", map[string]string{"DATABASE_URL": "x"}},
		"migrate no db":           {"migrate", map[string]string{"WRITER_ROLE": "w"}},
		"healthcheck bad port":    {"healthcheck", map[string]string{"INTERNAL_PORT": "bad"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadConfig(c.cmd, env(c.env)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestWithRequestAbortHandler(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	h := withRequest(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}), log, nil, nil)

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/operator-audit-events", nil))
	}()
	if recovered != http.ErrAbortHandler {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", recovered)
	}
	if strings.Contains(logs.String(), `"msg":"panic"`) {
		t.Fatalf("ErrAbortHandler logged as panic: %s", logs.String())
	}
}

func TestWithRequestBoundedMetricsCardinality(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	reg := metrics.NewRegistry()
	httpRequests := reg.Counter("http_requests_total", "Total HTTP requests.", "method", "route", "status")
	httpDuration := reg.Histogram("http_request_duration_seconds", "Latency.", metrics.HTTPBuckets, "method", "route")

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /internal/events/{request_id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/", apierr.NotFound)

	h := withRequest(mux, log, httpRequests, httpDuration)

	// Matched route strips method prefix.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/internal/events/req-1", nil))
	// Unmatched routes collapse to "unmatched" regardless of arbitrary URL path.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/random/path/one", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/random/path/two", nil))
	// Non-standard HTTP method normalizes to "OTHER".
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PROPFIND", "/random/path/three", nil))

	m := httptest.NewRecorder()
	reg.ServeHTTP(m, httptest.NewRequest("GET", "/metrics", nil))
	body := m.Body.String()
	for _, want := range []string{
		`http_requests_total{method="PUT",route="/internal/events/{request_id}",status="201"} 1`,
		`http_requests_total{method="GET",route="unmatched",status="404"} 2`,
		`http_requests_total{method="OTHER",route="unmatched",status="404"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"/random/path/one", "/random/path/two", "PROPFIND", `route="PUT `} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics leaked high-cardinality label %q in:\n%s", forbidden, body)
		}
	}
}

func TestWithUpstreamSignatureRolloutAndStrictMode(t *testing.T) {
	seed := bytes.Repeat([]byte{21}, ed25519.SeedSize)
	signer, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(seed), "op-k1")
	if err != nil {
		t.Fatal(err)
	}
	const ts = int64(1700000000)
	verifier := signing.NewVerifier(signing.VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-k1": signer.PublicKey()},
		ExpectedAuthorities: []string{"operator-audit:5005"},
		RequireBodyDigest:   true,
		Now:                 func() time.Time { return time.Unix(ts, 0).UTC() },
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	signedReq := func(host string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/operator-audit-events", nil)
		r.Host = host
		r.Header.Set("X-Request-ID", "req-1")
		r.Header.Set("X-Plat5-Operator-Id", "op-1")
		r.Header.Set(signing.ContentDigestHeader, signing.EmptyBodyDigest)
		r.Header.Set(signing.HeaderName, signer.Sign(ts, host, http.MethodGet, r.URL.RequestURI(), "req-1", signing.EmptyBodyDigest, r.Header))
		return r
	}

	t.Run("staged rollout (require=false): allows unsigned, verifies present", func(t *testing.T) {
		h := withUpstreamSignature(okHandler, verifier, false, log)

		// Unsigned request allowed during staged rollout.
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://operator-audit:5005/operator-audit-events", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("unsigned in rollout mode: status = %d, want 200", w.Code)
		}

		// Valid signed request allowed.
		w = httptest.NewRecorder()
		h.ServeHTTP(w, signedReq("operator-audit:5005"))
		if w.Code != http.StatusOK {
			t.Fatalf("valid signed in rollout mode: status = %d, want 200", w.Code)
		}

		// Present but invalid signature rejected with 401.
		badSig := httptest.NewRequest(http.MethodGet, "http://operator-audit:5005/operator-audit-events", nil)
		badSig.Header.Set(signing.HeaderName, "v2,plane=operator,kid=op-k1,t=1700000000,sig=bad")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, badSig)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("invalid signed in rollout mode: status = %d, want 401", w.Code)
		}

		// Present empty X-Plat5-Signature header rejected with 401.
		emptySig := httptest.NewRequest(http.MethodGet, "http://operator-audit:5005/operator-audit-events", nil)
		emptySig.Header.Set(signing.HeaderName, "")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, emptySig)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("empty signature header in rollout mode: status = %d, want 401", w.Code)
		}

		// Signed for wrong authority rejected with 401.
		w = httptest.NewRecorder()
		h.ServeHTTP(w, signedReq("wrong-host:5005"))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong authority in rollout mode: status = %d, want 401", w.Code)
		}
	})

	t.Run("strict mode (require=true): rejects unsigned and wrong authority", func(t *testing.T) {
		h := withUpstreamSignature(okHandler, verifier, true, log)

		// Unsigned request rejected with 401.
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://operator-audit:5005/operator-audit-events", nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unsigned in strict mode: status = %d, want 401", w.Code)
		}

		// Valid signed request for expected authority allowed.
		w = httptest.NewRecorder()
		h.ServeHTTP(w, signedReq("operator-audit:5005"))
		if w.Code != http.StatusOK {
			t.Fatalf("valid signed in strict mode: status = %d, want 200", w.Code)
		}

		// Validly signed for unexpected authority rejected with 401.
		w = httptest.NewRecorder()
		h.ServeHTTP(w, signedReq("evil-host:5005"))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong authority in strict mode: status = %d, want 401", w.Code)
		}

		// Empty-body signed request missing Content-Digest is rejected with 401.
		noDigest := httptest.NewRequest(http.MethodGet, "http://operator-audit:5005/operator-audit-events", nil)
		noDigest.Host = "operator-audit:5005"
		noDigest.Header.Set("X-Request-ID", "req-1")
		noDigest.Header.Set("X-Plat5-Operator-Id", "op-1")
		noDigest.Header.Set(signing.HeaderName, signer.Sign(ts, "operator-audit:5005", http.MethodGet, noDigest.URL.RequestURI(), "req-1", "", noDigest.Header))
		w = httptest.NewRecorder()
		h.ServeHTTP(w, noDigest)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("empty-body missing Content-Digest in strict mode: status = %d, want 401", w.Code)
		}
	})
}
