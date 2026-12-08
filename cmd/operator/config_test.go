package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/routes"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func base() map[string]string {
	return map[string]string{
		"AUTH_ISSUER":            "http://localhost:5556/dex",
		"AUTH_JWKS_URI":          "http://dex:5556/dex/keys",
		"AUTH_ALLOWED_AUDIENCES": "operator-cli, operator-console",
		"AUDIT_URL":              "http://operator-audit:8005/",
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != "5004" || c.InternalPort != "8004" || c.ConfigFile != "operator.yml" ||
		len(c.Issuers) != 1 || c.Issuers[0].SubjectClaim != "sub" ||
		c.UpstreamTimeout != 30*time.Second || c.AuthorizerTimeout != 2*time.Second ||
		c.JWKSMaxStaleTTL != auth.DefaultMaxStaleTTL ||
		c.AuthorizerAuthScheme != authorizer.DefaultAuthScheme ||
		len(c.AllowedOrigins) != 0 || len(c.TrustedProxies) != 0 {
		t.Fatalf("%+v", c)
	}
	if strings.Join(c.Issuers[0].Audiences, "|") != "operator-cli|operator-console" {
		t.Fatalf("audiences = %v", c.Issuers[0].Audiences)
	}
	if c.AuditURL != "http://operator-audit:8005" {
		t.Fatalf("audit = %q", c.AuditURL)
	}
	if c.IdentityURL != "" {
		t.Fatalf("identity = %q", c.IdentityURL)
	}
	m := base()
	m["IDENTITY_URL"] = "http://identity:3000/"
	m["IDENTITY_INTERNAL_URL"] = "http://identity:3001/"
	m["CONTROL_PLANE_URL"] = "http://control-plane:5003/"
	m["AUTHORIZER_MODE"] = "disabled"
	m["AUTHORIZER_TIMEOUT"] = "4s"
	m["AUTHORIZER_TOKEN"] = "tok-123"
	m["AUTHORIZER_AUTH_SCHEME"] = "basic"
	m["TRUSTED_PROXIES"] = "10.0.0.0/8, 127.0.0.1"
	m["JWKS_MAX_STALE_TTL"] = "12h"
	c, err = loadConfig(env(m))
	if err != nil || c.IdentityURL != "http://identity:3000" || c.IdentityInternalURL != "http://identity:3001" ||
		c.ControlPlaneURL != "http://control-plane:5003" || c.AuthorizerMode != "disabled" ||
		c.AuthorizerTimeout != 4*time.Second || c.AuthorizerToken != "tok-123" ||
		c.AuthorizerAuthScheme != "basic" || len(c.TrustedProxies) != 2 ||
		c.JWKSMaxStaleTTL != 12*time.Hour {
		t.Fatalf("overrides = %+v, %v", c, err)
	}
}

func TestConfigMultiIssuerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "idp.yml")
	if err := os.WriteFile(path, []byte(`
issuers:
  - name: idp-a
    issuer: https://a.example.com
    audiences: [op-a]
    policy_claims:
      groups: https://a.example.com/groups
  - name: idp-b
    issuer: https://b.example.com
    audiences: [op-b]
`), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := loadConfig(env(map[string]string{
		"IDP_CONFIG_FILE": path,
		"AUDIT_MODE":      "off",
	}))
	if err != nil {
		t.Fatalf("loadConfig IDP_CONFIG_FILE: %v", err)
	}
	if len(c.Issuers) != 2 {
		t.Fatalf("got %d issuers, want 2", len(c.Issuers))
	}

	// Mutually exclusive with single-issuer AUTH_* vars.
	if _, err := loadConfig(env(map[string]string{
		"IDP_CONFIG_FILE": path,
		"AUTH_ISSUER":     "https://a.example.com",
		"AUDIT_MODE":      "off",
	})); err == nil {
		t.Fatal("expected error combining IDP_CONFIG_FILE and AUTH_ISSUER")
	}
}

func TestConfigAuditModeOff(t *testing.T) {
	m := base()
	m["AUDIT_MODE"] = "off"
	m["AUDIT_URL"] = ""
	c, err := loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.AuditURL != "" {
		t.Fatalf("audit off kept the URL %q", c.AuditURL)
	}
	m["AUDIT_URL"] = "http://operator-audit:8005"
	if c, _ := loadConfig(env(m)); c.AuditURL != "" {
		t.Fatal("audit off must ignore AUDIT_URL")
	}
}

func TestConfigOrigins(t *testing.T) {
	m := base()
	m["CORS_ALLOWED_ORIGINS"] = "https://Console.Example.com, http://localhost:5173/"
	c, err := loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.AllowedOrigins, "|") != "https://console.example.com|http://localhost:5173" {
		t.Fatalf("origins = %v", c.AllowedOrigins)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"no issuer":                       {"AUTH_ISSUER": ""},
		"non-url issuer without jwks":     {"AUTH_ISSUER": "not-a-url", "AUTH_JWKS_URI": ""},
		"issuer with query":               {"AUTH_ISSUER": "https://idp.test?foo=bar", "AUTH_JWKS_URI": ""},
		"issuer with trailing ?":          {"AUTH_ISSUER": "https://idp.test?", "AUTH_JWKS_URI": ""},
		"issuer with trailing ? and jwks": {"AUTH_ISSUER": "https://idp.test?"},
		"issuer with fragment":            {"AUTH_ISSUER": "https://idp.test#frag", "AUTH_JWKS_URI": ""},
		"issuer with trailing #":          {"AUTH_ISSUER": "https://idp.test#", "AUTH_JWKS_URI": ""},
		"issuer with trailing # and jwks": {"AUTH_ISSUER": "https://idp.test#"},
		"issuer with userinfo":            {"AUTH_ISSUER": "https://user:pass@idp.test", "AUTH_JWKS_URI": ""},
		"issuer with query and jwks":      {"AUTH_ISSUER": "https://idp.test?foo=bar"},
		"bad jwks":                        {"AUTH_JWKS_URI": "dex/keys"},
		"jwks with fragment":              {"AUTH_JWKS_URI": "https://idp.test/keys#frag"},
		"jwks with trailing #":            {"AUTH_JWKS_URI": "https://idp.test/keys#"},
		"no audience":                     {"AUTH_ALLOWED_AUDIENCES": " , "},
		"wildcard audience":               {"AUTH_ALLOWED_AUDIENCES": "*"},
		"wildcard origin":                 {"CORS_ALLOWED_ORIGINS": "*"},
		"origin path":                     {"CORS_ALLOWED_ORIGINS": "https://a.test/app"},
		"bad trusted proxies":             {"TRUSTED_PROXIES": "not-an-ip"},
		"bad port":                        {"INTERNAL_PORT": "http"},
		"same ports":                      {"PORT": "5004", "INTERNAL_PORT": "5004"},
		"port zero":                       {"PORT": "0"},
		"port too high":                   {"PORT": "65536"},
		"internal port negative":          {"INTERNAL_PORT": "-1"},
		"bad timeout":                     {"UPSTREAM_TIMEOUT": "0s"},
		"bad jwks max stale zero":         {"JWKS_MAX_STALE_TTL": "0s"},
		"bad jwks max stale negative":     {"JWKS_MAX_STALE_TTL": "-1h"},
		"bad jwks max stale text":         {"JWKS_MAX_STALE_TTL": "forever"},
		"bad authz timeout":               {"AUTHORIZER_TIMEOUT": "0s"},
		"bad authz scheme space":          {"AUTHORIZER_AUTH_SCHEME": "Bearer token"},
		"bad authz scheme colon":          {"AUTHORIZER_AUTH_SCHEME": "basic:"},
		"bad authz scheme slash":          {"AUTHORIZER_AUTH_SCHEME": "a/b"},
		"bad authz scheme crlf":           {"AUTHORIZER_AUTH_SCHEME": "Bearer\r\nX-Injected: 1"},
		"bad authz scheme trailing lf":    {"AUTHORIZER_AUTH_SCHEME": "Bearer\n"},
		"bad authz scheme non-ascii":      {"AUTHORIZER_AUTH_SCHEME": "bëarer"},
		"bad authz scheme too long":       {"AUTHORIZER_AUTH_SCHEME": strings.Repeat("a", 65)},
		"bad identity url":                {"IDENTITY_URL": "identity:3000"},
		"bad operator audit url":          {"OPERATOR_AUDIT_URL": "operator-audit:5005"},
		"no audit url":                    {"AUDIT_URL": ""},
		"bad audit url":                   {"AUDIT_URL": "operator-audit:8005"},
		"bad audit mode":                  {"AUDIT_MODE": "async"},
		"bad trust email claim":           {"AUTH_OPERATOR_TRUST_EMAIL_CLAIM": "maybe"},
		"orphan kid":                      {"OPERATOR_UPSTREAM_SIGNING_KEY_ID": "k-1"},
		"bad signing key":                 {"OPERATOR_UPSTREAM_SIGNING_KEY": "not-valid"},
		"bad signing kid": {
			"OPERATOR_UPSTREAM_SIGNING_KEY":    base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
			"OPERATOR_UPSTREAM_SIGNING_KEY_ID": "bad kid",
		},
	}
	for name, over := range cases {
		t.Run(name, func(t *testing.T) {
			m := base()
			for k, v := range over {
				m[k] = v
			}
			if _, err := loadConfig(env(m)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestConfigSigningAndEmailOffAndAllowedTyp(t *testing.T) {
	m := base()
	m["OPERATOR_UPSTREAM_SIGNING_KEY"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	m["AUTH_OPERATOR_EMAIL_CLAIM"] = "OFF"
	m["AUTH_OPERATOR_ALLOWED_TYP"] = "at+jwt, application/at+jwt"
	// Duplicate normalized typ must be rejected.
	if _, err := loadConfig(env(m)); err == nil {
		t.Fatal("expected duplicate allowed_typ error")
	}
	m["AUTH_OPERATOR_ALLOWED_TYP"] = "at+jwt"
	m["AUTH_OPERATOR_TRUST_EMAIL_CLAIM"] = "true"
	c, err := loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Signer == nil || len(c.Signer.KID()) != 16 {
		t.Fatalf("unexpected signer: %+v", c.Signer)
	}
	if c.Issuers[0].EffectiveEmailClaim() != "" {
		t.Fatalf("email claim = %q, want empty for off sentinel", c.Issuers[0].EffectiveEmailClaim())
	}
	if !c.Issuers[0].TrustEmailClaim || len(c.Issuers[0].AllowedTyp) != 1 || c.Issuers[0].AllowedTyp[0] != "at+jwt" {
		t.Fatalf("issuer = %+v", c.Issuers[0])
	}
	m["OPERATOR_UPSTREAM_SIGNING_KEY_ID"] = "op-2026"
	c, err = loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Signer == nil || c.Signer.KID() != "op-2026" {
		t.Fatalf("unexpected kid: %+v", c.Signer)
	}
}

func TestConfigPortCanonicalization(t *testing.T) {
	m := base()
	m["PORT"] = "05004"
	m["INTERNAL_PORT"] = "+8004"
	c, err := loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != "5004" || c.InternalPort != "8004" {
		t.Fatalf("ports = %q / %q, want 5004 / 8004", c.Port, c.InternalPort)
	}
}

func TestConfigAuthorizerAuthSchemes(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", "Bearer"},
		{"   ", "Bearer"},
		{"Bearer", "Bearer"},
		{"basic", "basic"},
		{"Basic", "Basic"},
		{"ApiKey", "ApiKey"},
		{"  X-Custom_Scheme.v1!  ", "X-Custom_Scheme.v1!"},
	} {
		m := base()
		m["AUTHORIZER_AUTH_SCHEME"] = tc.raw
		c, err := loadConfig(env(m))
		if err != nil {
			t.Fatalf("raw=%q: unexpected err: %v", tc.raw, err)
		}
		if c.AuthorizerAuthScheme != tc.want {
			t.Fatalf("raw=%q: got %q, want %q", tc.raw, c.AuthorizerAuthScheme, tc.want)
		}
	}
}

func TestConfigAuthorizerTimeoutParity(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"":       routes.DefaultAuthzTimeout,
		"   ":    routes.DefaultAuthzTimeout,
		"500ms":  500 * time.Millisecond,
		"1ms":    time.Millisecond,
		"2s":     2 * time.Second,
		"1m":     time.Minute,
		"1h":     time.Hour,
		"1d":     24 * time.Hour,
		"36500d": 36_500 * 24 * time.Hour,
	} {
		m := base()
		m["AUTHORIZER_TIMEOUT"] = raw
		c, err := loadConfig(env(m))
		if err != nil {
			t.Fatalf("AUTHORIZER_TIMEOUT=%q: unexpected err: %v", raw, err)
		}
		if c.AuthorizerTimeout != want {
			t.Fatalf("AUTHORIZER_TIMEOUT=%q: got %v, want %v", raw, c.AuthorizerTimeout, want)
		}
	}

	for _, bad := range []string{
		"0ms", "0s", "0m", "0h", "0d", "05s",
		"-500ms", "-1s", "+2s", "1.5s", "500 ms", "1m30s",
		"100us", "100ns", "1w", "10", "ms", "nope",
		"36501d", "3153600000001ms", "99999999999999999999s",
	} {
		m := base()
		m["AUTHORIZER_TIMEOUT"] = bad
		if _, err := loadConfig(env(m)); err == nil || !strings.Contains(err.Error(), "AUTHORIZER_TIMEOUT") {
			t.Fatalf("AUTHORIZER_TIMEOUT=%q: expected error, got %v", bad, err)
		}
	}
}

func TestBuildAuthorizerReloadReusesMetrics(t *testing.T) {
	reg := metrics.NewRegistry()
	cfg := routes.AuthorizerConfig{
		Mode:    routes.AuthorizerModeAuthZEN,
		URL:     "http://pdp.internal:8080",
		Timeout: time.Second,
		Token:   "secret",
	}
	a1, err := buildAuthorizer(cfg, authorizer.DefaultAuthScheme, reg)
	if err != nil || a1 == nil {
		t.Fatalf("first buildAuthorizer: %v, %v", a1, err)
	}
	if cl, ok := a1.(*authorizer.Client); !ok || cl.AuthScheme() != "Bearer" {
		t.Fatalf("first authorizer authScheme = %#v, want Bearer", a1)
	}
	a2, err := buildAuthorizer(cfg, "basic", reg)
	if err != nil || a2 == nil {
		t.Fatalf("second buildAuthorizer: %v, %v", a2, err)
	}
	if cl, ok := a2.(*authorizer.Client); !ok || cl.AuthScheme() != "basic" {
		t.Fatalf("second authorizer authScheme = %#v, want basic", a2)
	}
}

func TestInternalHealthReadyChecks(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pub := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
	}))
	defer jwksSrv.Close()

	verifier := auth.New(auth.Config{
		Issuer:    "https://idp.test",
		JWKSURI:   jwksSrv.URL,
		Audiences: []string{"operator"},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := verifier.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	cfg, err := routes.Parse([]byte(`
services:
  identity:
    url: http://identity:3000
    internal_url: http://identity:3001
authorizer:
  mode: disabled
`), routes.Overrides{ControlPlaneURL: "http://control-plane:5003"})
	if err != nil {
		t.Fatal(err)
	}
	routeReg := routes.NewRegistry(cfg)
	reg := metrics.NewRegistry()
	var draining atomic.Bool
	h := internalRoutes(verifier, routeReg, reg, &draining, func() (int, error) { return 1, nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	readHealth := func(path string) (int, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s decode: %v (raw=%s)", path, err, w.Body.String())
		}
		return w.Code, body
	}

	// /health/live is always 200 even before CP & manifests are ready.
	if code, _ := readHealth("/health/live"); code != http.StatusOK {
		t.Fatalf("/health/live = %d, want 200", code)
	}

	// Before CP snapshot & manifests load: 503 with control_plane_ready=false and manifests_ready=false.
	code, body := readHealth("/health/ready")
	checks := body["checks"].(map[string]any)
	if code != http.StatusServiceUnavailable || checks["jwks_ready"] != true ||
		checks["control_plane_ready"] != false || checks["manifests_ready"] != false || checks["draining"] != false {
		t.Fatalf("cold ready = %d %+v", code, body)
	}

	// Load CP snapshot only -> still 503 because configured identity manifest has not loaded yet.
	snap, err := routes.ParseServicesFeed([]byte(`{"revision":1,"services":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	routeReg.SetControlPlane(snap)
	code, body = readHealth("/health/ready")
	checks = body["checks"].(map[string]any)
	if code != http.StatusServiceUnavailable || checks["control_plane_ready"] != true || checks["manifests_ready"] != false {
		t.Fatalf("cp-only ready = %d %+v", code, body)
	}

	// Load identity manifest -> now 200 healthy with manifests_ready=true.
	routeReg.SetServiceManifest("identity", nil)
	code, body = readHealth("/health/ready")
	checks = body["checks"].(map[string]any)
	if code != http.StatusOK || checks["jwks_ready"] != true ||
		checks["control_plane_ready"] != true || checks["manifests_ready"] != true || checks["draining"] != false {
		t.Fatalf("warm ready = %d %+v", code, body)
	}

	// Flip draining -> 503.
	draining.Store(true)
	code, body = readHealth("/health/ready")
	checks = body["checks"].(map[string]any)
	if code != http.StatusServiceUnavailable || checks["draining"] != true {
		t.Fatalf("draining ready = %d %+v", code, body)
	}
}
