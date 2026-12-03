package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestParseIDPConfigValidation(t *testing.T) {
	raw := `
issuers:
  - name: idp-a
    issuer: https://idp-a.example.com
    jwks_uri: https://idp-a.example.com/.well-known/jwks.json
    audiences: [operator-console]
    allowed_typ: [at+jwt]
    policy_claims:
      groups: https://idp-a.example.com/groups
  - name: idp-b
    issuer: https://idp-b.example.com
    audiences: [operator-cli]
    subject_claim: sub
    email_claim: ""
    policy_claims:
      groups: cognito:groups
`
	issuers, err := ParseIDPConfig([]byte(raw))
	if err != nil {
		t.Fatalf("ParseIDPConfig valid: %v", err)
	}
	if len(issuers) != 2 {
		t.Fatalf("got %d issuers, want 2", len(issuers))
	}
	if issuers[0].PolicyClaims["groups"] != "https://idp-a.example.com/groups" {
		t.Fatalf("unexpected mapping: %+v", issuers[0].PolicyClaims)
	}
	if issuers[1].EffectiveEmailClaim() != "" {
		t.Fatalf("expected empty email claim, got %q", issuers[1].EffectiveEmailClaim())
	}

	// Wildcard audience forbidden (Level 3.3).
	badWildcard := `
issuers:
  - name: bad
    issuer: https://idp.example.com
    audiences: ["*"]
`
	if _, err := ParseIDPConfig([]byte(badWildcard)); err == nil {
		t.Fatal("expected wildcard audience to fail")
	}

	// Duplicate issuer forbidden.
	badDup := `
issuers:
  - name: first
    issuer: https://idp.example.com
    audiences: [a]
  - name: second
    issuer: https://idp.example.com
    audiences: [b]
`
	if _, err := ParseIDPConfig([]byte(badDup)); err == nil {
		t.Fatal("expected duplicate issuer to fail")
	}
}

func TestClaimLookupExactKeyFirst(t *testing.T) {
	claims := map[string]any{
		"https://app.example.com/groups": []string{"sre", "admin"},
		"cognito:groups":                 []string{"ops"},
		"nested": map[string]any{
			"role": "lead",
		},
	}
	v, ok := ClaimLookup(claims, "https://app.example.com/groups")
	if !ok || !reflect.DeepEqual(v, []string{"sre", "admin"}) {
		t.Fatalf("URI claim lookup failed: %v %v", v, ok)
	}
	v, ok = ClaimLookup(claims, "cognito:groups")
	if !ok || !reflect.DeepEqual(v, []string{"ops"}) {
		t.Fatalf("Cognito claim lookup failed: %v %v", v, ok)
	}
	v, ok = ClaimLookup(claims, "nested.role")
	if !ok || v != "lead" {
		t.Fatalf("dotted lookup failed: %v %v", v, ok)
	}
}

func TestMultiIssuerVerifyAndPolicyClaimMapping(t *testing.T) {
	kA := ecKey(t, "kA")
	kB := rsaKey(t, "kB")
	idpA := newIDP(t, kA)
	idpB := newIDP(t, kB)

	issuers := []IssuerConfig{
		{
			Issuer:       "https://a.test",
			JWKSURI:      idpA.srv.URL,
			Audiences:    []string{"op-a"},
			SubjectClaim: "sub",
			PolicyClaims: map[string]string{
				"groups": "https://a.test/groups",
			},
		},
		{
			Issuer:       "https://b.test",
			JWKSURI:      idpB.srv.URL,
			Audiences:    []string{"op-b"},
			SubjectClaim: "sub",
			PolicyClaims: map[string]string{
				"groups": "cognito:groups",
			},
		},
	}
	v := NewMulti(issuers, []string{"groups"}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !v.Ready() {
		t.Fatal("expected Ready() after both issuers refreshed")
	}

	now := time.Now()
	tokA := sign(t, kA, jose.ES256, jwt.Claims{
		Issuer:   "https://a.test",
		Subject:  "op_a",
		Audience: jwt.Audience{"op-a"},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
	}, map[string]any{
		"email":                 "a@test",
		"email_verified":        true,
		"https://a.test/groups": []string{"sre"},
	})
	opA, err := v.Verify(context.Background(), "Bearer "+tokA)
	if err != nil {
		t.Fatalf("verify tokA: %v", err)
	}
	if opA.ID != "op_a" || opA.Email != "a@test" || opA.Issuer != "https://a.test" {
		t.Fatalf("unexpected opA: %+v", opA)
	}
	if !reflect.DeepEqual(opA.Claims["groups"], []any{"sre"}) {
		t.Fatalf("unexpected opA claims: %+v", opA.Claims)
	}

	tokB := sign(t, kB, jose.RS256, jwt.Claims{
		Issuer:   "https://b.test",
		Subject:  "op_b",
		Audience: jwt.Audience{"op-b"},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
	}, map[string]any{
		"email":          "b@test",
		"email_verified": true,
		"cognito:groups": []string{"support"},
	})
	opB, err := v.Verify(context.Background(), "Bearer "+tokB)
	if err != nil {
		t.Fatalf("verify tokB: %v", err)
	}
	if opB.ID != "op_b" || opB.Email != "b@test" || !reflect.DeepEqual(opB.Claims["groups"], []any{"support"}) {
		t.Fatalf("unexpected opB: %+v", opB)
	}

	// Token signed by A's key claiming issuer B must fail.
	forged := sign(t, kA, jose.ES256, jwt.Claims{
		Issuer:   "https://b.test",
		Subject:  "op_b",
		Audience: jwt.Audience{"op-b"},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
	})
	if _, err := v.Verify(context.Background(), "Bearer "+forged); err == nil {
		t.Fatal("expected cross-issuer key confusion to fail")
	}
}

func TestPerIssuerJWKSReadinessIsolation(t *testing.T) {
	kA := ecKey(t, "kA")
	kB := rsaKey(t, "kB")
	idpA := newIDP(t, kA)
	idpB := newIDP(t, kB)
	idpB.status = http.StatusInternalServerError

	v := NewMulti([]IssuerConfig{
		{Name: "a", Issuer: "https://a.test", JWKSURI: idpA.srv.URL, Audiences: []string{"op-a"}},
		{Name: "b", Issuer: "https://b.test", JWKSURI: idpB.srv.URL, Audiences: []string{"op-b"}},
	}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_ = v.Refresh(context.Background())

	// Overall Ready() is false because B failed, yet tokens from ready issuer A verify cleanly.
	if v.Ready() {
		t.Fatal("expected Ready() false while issuer B is down")
	}
	now := time.Now()
	tokA := sign(t, kA, jose.ES256, jwt.Claims{
		Issuer: "https://a.test", Subject: "op_a", Audience: jwt.Audience{"op-a"}, Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	})
	if op, err := v.Verify(context.Background(), "Bearer "+tokA); err != nil || op.ID != "op_a" {
		t.Fatalf("issuer A should verify while issuer B is unready: op=%+v err=%v", op, err)
	}
	tokB := sign(t, kB, jose.RS256, jwt.Claims{
		Issuer: "https://b.test", Subject: "op_b", Audience: jwt.Audience{"op-b"}, Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	})
	if _, err := v.Verify(context.Background(), "Bearer "+tokB); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("unready issuer B token: got %v, want ErrNoKeys", err)
	}
}
