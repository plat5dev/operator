package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	m["TRUSTED_PROXIES"] = "10.0.0.0/8, 127.0.0.1"
	c, err = loadConfig(env(m))
	if err != nil || c.IdentityURL != "http://identity:3000" || c.IdentityInternalURL != "http://identity:3001" ||
		c.ControlPlaneURL != "http://control-plane:5003" || c.AuthorizerMode != "disabled" ||
		c.AuthorizerTimeout != 4*time.Second || c.AuthorizerToken != "tok-123" || len(c.TrustedProxies) != 2 {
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
		"bad authz timeout":               {"AUTHORIZER_TIMEOUT": "0s"},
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

func TestBuildAuthorizerReloadReusesMetrics(t *testing.T) {
	reg := metrics.NewRegistry()
	cfg := routes.AuthorizerConfig{
		Mode:    routes.AuthorizerModeAuthZEN,
		URL:     "http://pdp.internal:8080",
		Timeout: time.Second,
		Token:   "secret",
	}
	a1, err := buildAuthorizer(cfg, reg)
	if err != nil || a1 == nil {
		t.Fatalf("first buildAuthorizer: %v, %v", a1, err)
	}
	a2, err := buildAuthorizer(cfg, reg)
	if err != nil || a2 == nil {
		t.Fatalf("second buildAuthorizer: %v, %v", a2, err)
	}
}
