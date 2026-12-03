package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/signing"
)

func testSeedB64() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

func TestCanonicalPayloadSortsAndFilters(t *testing.T) {
	h := http.Header{
		"X-Plat5-Project-Id":      {"01jbx"},
		"X-Plat5-Signature":       {"ignored"},
		"X-Plat5-Organization-Id": {"01jbw"},
		"X-Plat5-Operator-Id":     {"op-1"},
		"X-Plat5-Member-Id":       {"01jby"},
		"X-Other":                 {"ignored"},
	}
	digest := ContentDigest([]byte(`{"hello":"world"}`))
	got := CanonicalPayload("k-2026-11", 1700000000, "API.Internal:3000", "post", "/projects/01jbx/plans?limit=10", "req-1", digest, h)
	want := "v2\n" +
		"operator\n" +
		"k-2026-11\n" +
		"1700000000\n" +
		"api.internal:3000\n" +
		"POST\n" +
		"/projects/01jbx/plans?limit=10\n" +
		"req-1\n" +
		digest + "\n" +
		"x-plat5-member-id:01jby\n" +
		"x-plat5-operator-id:op-1\n" +
		"x-plat5-organization-id:01jbw\n" +
		"x-plat5-project-id:01jbx\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSignerRoundTripAndVerifier(t *testing.T) {
	signer, err := NewSignerFromSeed(testSeedB64(), "k-1")
	if err != nil {
		t.Fatal(err)
	}
	if signer.Plane() != signing.PlaneOperator {
		t.Fatalf("plane = %q, want operator", signer.Plane())
	}
	body := []byte(`{"status":"ok"}`)
	digest := ContentDigest(body)
	h := http.Header{}
	h.Set("X-Plat5-Operator-Id", "op-1")
	h.Set("X-Plat5-Project-Id", "01jbx")
	h.Set("X-Request-ID", "req-123")
	h.Set("Content-Digest", digest)
	header := signer.Sign(1700000042, "identity:3000", "POST", "/projects/01jbx/items?active=true", "req-123", digest, h)
	parts := strings.Split(header, ",")
	if len(parts) != 5 || parts[0] != "v2" || parts[1] != "plane=operator" || parts[2] != "kid=k-1" || parts[3] != "t=1700000042" {
		t.Fatalf("unexpected header: %q", header)
	}
	sigB64, ok := strings.CutPrefix(parts[4], "sig=")
	if !ok || len(sigB64) != 86 {
		t.Fatalf("unexpected sig part: %q", parts[4])
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	payload := CanonicalPayload("k-1", 1700000042, "identity:3000", "POST", "/projects/01jbx/items?active=true", "req-123", digest, h)
	if !ed25519.Verify(pub, []byte(payload), sig) {
		t.Fatal("signature did not verify")
	}

	// Verify with signing.Verifier (plane isolation + digest check + authority check).
	req := httptest.NewRequest("POST", "http://identity:3000/projects/01jbx/items?active=true", bytes.NewReader(body))
	req.Host = "identity:3000"
	req.Header = h.Clone()
	req.Header.Set(SignatureHeader, header)

	v := signing.NewVerifier(signing.VerifierConfig{
		OperatorKeys:      map[string]ed25519.PublicKey{"k-1": pub},
		RequireBodyDigest: true,
		Now:               func() time.Time { return time.Unix(1700000050, 0).UTC() },
	})
	verified, err := v.VerifyHTTP(req, body)
	if err != nil || verified.Plane != signing.PlaneOperator || verified.KID != "k-1" {
		t.Fatalf("VerifyHTTP = %+v, %v", verified, err)
	}
	// Customer key ring must NOT accept an operator-plane signature.
	vCustomerOnly := signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys: map[string]ed25519.PublicKey{"k-1": pub},
		Now:          func() time.Time { return time.Unix(1700000050, 0).UTC() },
	})
	if _, err := vCustomerOnly.VerifyHTTP(req, body); err != signing.ErrUnknownKey {
		t.Fatalf("cross-plane verify = %v, want ErrUnknownKey", err)
	}
	// Body tampering must fail Content-Digest verification.
	if _, err := v.VerifyHTTP(req, []byte(`{"status":"tampered"}`)); err != signing.ErrDigestMismatch {
		t.Fatalf("tampered body = %v, want ErrDigestMismatch", err)
	}
}

func TestSignerDefaultKIDAndValidation(t *testing.T) {
	s1, err := NewSignerFromSeed(testSeedB64(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(s1.KID()) != 16 {
		t.Fatalf("kid = %q, want 16 hex chars", s1.KID())
	}
	s2, err := NewSignerFromSeed(testSeedB64(), "")
	if err != nil {
		t.Fatal(err)
	}
	if s1.KID() != s2.KID() {
		t.Fatalf("default kid not deterministic: %q vs %q", s1.KID(), s2.KID())
	}

	if _, err := NewSignerFromSeed("not-base64!!!", ""); err == nil {
		t.Fatal("want error for invalid base64")
	}
	short := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	if _, err := NewSignerFromSeed(short, ""); err == nil {
		t.Fatal("want error for short seed")
	}
	if _, err := NewSignerFromSeed(testSeedB64(), "bad kid"); err == nil {
		t.Fatal("want error for invalid kid")
	}
	if _, err := NewSignerFromSeed(testSeedB64(), strings.Repeat("a", 65)); err == nil {
		t.Fatal("want error for overlong kid")
	}
}
