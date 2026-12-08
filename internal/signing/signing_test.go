package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testSigner(t *testing.T, plane, kid string) *Signer {
	t.Helper()
	seed := bytes.Repeat([]byte{13}, ed25519.SeedSize)
	s, err := NewSignerFromSeed(plane, base64.RawURLEncoding.EncodeToString(seed), kid)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func makeSignedRequest(s *Signer, ts int64, host, method, target, reqID string, body []byte, includeDigest bool) *http.Request {
	req := httptest.NewRequest(method, "http://"+host+target, bytes.NewReader(body))
	req.Host = host
	if reqID != "" {
		req.Header.Set("X-Request-ID", reqID)
	}
	var digest string
	if includeDigest {
		digest = ContentDigest(body)
		req.Header.Set(ContentDigestHeader, digest)
	}
	req.Header.Set("X-Plat5-Operator-Id", "op-1")
	req.Header.Set(HeaderName, s.Sign(ts, host, method, req.URL.RequestURI(), reqID, digest, req.Header))
	return req
}

func TestVerifyHTTPRejectsDuplicateHeaders(t *testing.T) {
	const ts = int64(1700000000)
	s := testSigner(t, PlaneOperator, "op-k1")
	v := NewVerifier(VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-k1": s.PublicKey()},
		ExpectedAuthorities: []string{"operator-audit:5005"},
		RequireBodyDigest:   true,
		Now:                 func() time.Time { return time.Unix(ts, 0).UTC() },
	})
	body := []byte(`{"a":1}`)

	// Sanity check: single headers verify.
	baseReq := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/operator-audit-events", "req-1", body, true)
	if _, err := v.VerifyHTTP(baseReq, body); err != nil {
		t.Fatalf("baseline VerifyHTTP failed: %v", err)
	}

	t.Run("duplicate X-Plat5-Signature", func(t *testing.T) {
		req := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/operator-audit-events", "req-1", body, true)
		req.Header.Add(HeaderName, req.Header.Get(HeaderName))
		if _, err := v.VerifyHTTP(req, body); err != ErrInvalidSignature {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("duplicate Content-Digest", func(t *testing.T) {
		req := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/operator-audit-events", "req-1", body, true)
		req.Header.Add(ContentDigestHeader, ContentDigest(body))
		if _, err := v.VerifyHTTP(req, body); err != ErrInvalidSignature {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("duplicate X-Request-ID", func(t *testing.T) {
		req := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/operator-audit-events", "req-1", body, true)
		req.Header.Add("X-Request-ID", "req-2")
		if _, err := v.VerifyHTTP(req, body); err != ErrInvalidSignature {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})
}

func TestVerifyHTTPBodyDigestThresholdAndAuthorities(t *testing.T) {
	const ts = int64(1700000000)
	s := testSigner(t, PlaneOperator, "op-k1")
	v := NewVerifier(VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-k1": s.PublicKey()},
		ExpectedAuthorities: []string{"operator-audit:5005"},
		RequireBodyDigest:   true,
		Now:                 func() time.Time { return time.Unix(ts, 0).UTC() },
	})

	t.Run("empty body requires digest", func(t *testing.T) {
		reqMissing := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodGet, "/operator-audit-events", "req-0", nil, false)
		if _, err := v.VerifyHTTP(reqMissing, nil); err != ErrMissingDigest {
			t.Fatalf("missing digest on empty body: got %v, want ErrMissingDigest", err)
		}
		reqWith := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodGet, "/operator-audit-events", "req-0", nil, true)
		if reqWith.Header.Get(ContentDigestHeader) != EmptyBodyDigest {
			t.Fatalf("empty Content-Digest = %q, want %q", reqWith.Header.Get(ContentDigestHeader), EmptyBodyDigest)
		}
		if _, err := v.VerifyHTTP(reqWith, nil); err != nil {
			t.Fatalf("with digest on empty body: got %v, want nil", err)
		}
		// Injecting a >64KiB body onto an empty-body signature must fail with ErrDigestMismatch.
		injected := bytes.Repeat([]byte("b"), MaxDigestBodySize+1)
		if _, err := v.VerifyHTTP(reqWith, injected); err != ErrDigestMismatch {
			t.Fatalf("injected >64KiB body on empty-body sig: got %v, want ErrDigestMismatch", err)
		}
	})

	t.Run("1 byte body requires digest", func(t *testing.T) {
		body := []byte("x")
		req := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/items", "req-1", body, false)
		if _, err := v.VerifyHTTP(req, body); err != ErrMissingDigest {
			t.Fatalf("got %v, want ErrMissingDigest", err)
		}
	})

	t.Run("exact 64KiB body requires digest", func(t *testing.T) {
		body := bytes.Repeat([]byte("a"), MaxDigestBodySize)
		reqMissing := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/items", "req-64k", body, false)
		if _, err := v.VerifyHTTP(reqMissing, body); err != ErrMissingDigest {
			t.Fatalf("missing digest at 64KiB: got %v, want ErrMissingDigest", err)
		}
		reqWith := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/items", "req-64k", body, true)
		if _, err := v.VerifyHTTP(reqWith, body); err != nil {
			t.Fatalf("with digest at 64KiB: got %v, want nil", err)
		}
	})

	t.Run("streaming body over 64KiB allows missing digest", func(t *testing.T) {
		body := bytes.Repeat([]byte("b"), MaxDigestBodySize+1)
		req := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/items", "req-big", body, false)
		if _, err := v.VerifyHTTP(req, body); err != nil {
			t.Fatalf("streaming >64KiB without digest: got %v, want nil", err)
		}
		// If a digest header IS supplied on >64KiB body, it must still match.
		reqBadDigest := makeSignedRequest(s, ts, "operator-audit:5005", http.MethodPost, "/items", "req-big-bad", []byte("wrong"), true)
		if _, err := v.VerifyHTTP(reqBadDigest, body); err != ErrDigestMismatch {
			t.Fatalf("streaming >64KiB with mismatched digest: got %v, want ErrDigestMismatch", err)
		}
	})

	t.Run("expected authority enforced case-insensitively", func(t *testing.T) {
		reqOK := makeSignedRequest(s, ts, "OPERATOR-AUDIT:5005", http.MethodGet, "/operator-audit-events", "req-a", nil, true)
		if _, err := v.VerifyHTTP(reqOK, nil); err != nil {
			t.Fatalf("matching authority case-insensitive: %v", err)
		}
		reqWrong := makeSignedRequest(s, ts, "other-service:5005", http.MethodGet, "/operator-audit-events", "req-b", nil, true)
		if _, err := v.VerifyHTTP(reqWrong, nil); err != ErrAuthorityMismatch {
			t.Fatalf("wrong authority: got %v, want ErrAuthorityMismatch", err)
		}
	})
}

func TestSignerSignRequest(t *testing.T) {
	s := testSigner(t, PlaneOperator, "op-k1")
	v := NewVerifier(VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-k1": s.PublicKey()},
		ExpectedAuthorities: []string{"identity.internal:3000"},
		RequireBodyDigest:   true,
	})

	t.Run("empty body emits EmptyBodyDigest", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://identity.internal:3000/nodes/01a", nil)
		req.Header.Set("X-Request-ID", "req-empty")
		s.SignRequest(req, "req-empty", nil)
		if got := req.Header.Get(ContentDigestHeader); got != EmptyBodyDigest {
			t.Fatalf("Content-Digest = %q, want %q", got, EmptyBodyDigest)
		}
		if _, err := v.VerifyHTTP(req, nil); err != nil {
			t.Fatalf("VerifyHTTP empty body: %v", err)
		}
	})

	t.Run("small body emits Content-Digest", func(t *testing.T) {
		body := []byte(`{"ok":true}`)
		req := httptest.NewRequest(http.MethodPost, "http://identity.internal:3000/items", bytes.NewReader(body))
		req.Header.Set("X-Request-ID", "req-small")
		s.SignRequest(req, "req-small", body)
		if got := req.Header.Get(ContentDigestHeader); got != ContentDigest(body) {
			t.Fatalf("Content-Digest = %q, want %q", got, ContentDigest(body))
		}
		if _, err := v.VerifyHTTP(req, body); err != nil {
			t.Fatalf("VerifyHTTP small body: %v", err)
		}
	})

	t.Run("over 64KiB body omits Content-Digest", func(t *testing.T) {
		body := bytes.Repeat([]byte("z"), MaxDigestBodySize+1)
		req := httptest.NewRequest(http.MethodPut, "http://identity.internal:3000/blobs/1", bytes.NewReader(body))
		req.Header.Set("X-Request-ID", "req-large")
		req.Header.Set(ContentDigestHeader, "sha-256=:stale:")
		s.SignRequest(req, "req-large", body)
		if got := req.Header.Get(ContentDigestHeader); got != "" {
			t.Fatalf("Content-Digest = %q, want empty", got)
		}
		if _, err := v.VerifyHTTP(req, body); err != nil {
			t.Fatalf("VerifyHTTP >64KiB body: %v", err)
		}
	})
}

func TestParseSignatureHeaderStrictValidation(t *testing.T) {
	s := testSigner(t, PlaneOperator, "op-k1")
	const ts = int64(1700000000)
	validSig := s.Sign(ts, "operator-audit:5005", http.MethodGet, "/items", "req-1", EmptyBodyDigest, nil)
	sigIdx := len("v2,plane=operator,kid=op-k1,t=1700000000,sig=")
	rawSig := validSig[sigIdx:]

	// Flip the unused trailing padding bit in the 86th base64url char of a 64-byte signature.
	const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastCh := rawSig[len(rawSig)-1]
	var flipped byte
	for i := 0; i < len(b64Alphabet); i++ {
		if b64Alphabet[i] == lastCh {
			flipped = b64Alphabet[i^1]
			break
		}
	}
	nonCanonicalSig := rawSig[:len(rawSig)-1] + string(flipped)

	cases := []struct {
		name   string
		header string
	}{
		{"v1 downgrade", "v1,plane=operator,kid=op-k1,t=1700000000,sig=" + rawSig},
		{"timestamp leading plus", "v2,plane=operator,kid=op-k1,t=+1700000000,sig=" + rawSig},
		{"timestamp leading zero", "v2,plane=operator,kid=op-k1,t=01700000000,sig=" + rawSig},
		{"timestamp zero", "v2,plane=operator,kid=op-k1,t=0,sig=" + rawSig},
		{"timestamp negative", "v2,plane=operator,kid=op-k1,t=-1700000000,sig=" + rawSig},
		{"timestamp whitespace", "v2,plane=operator,kid=op-k1,t= 1700000000,sig=" + rawSig},
		{"sig non-canonical padding bits", "v2,plane=operator,kid=op-k1,t=1700000000,sig=" + nonCanonicalSig},
		{"sig embedded LF", "v2,plane=operator,kid=op-k1,t=1700000000,sig=" + rawSig[:10] + "\n" + rawSig[10:]},
		{"sig embedded CR", "v2,plane=operator,kid=op-k1,t=1700000000,sig=" + rawSig[:10] + "\r" + rawSig[10:]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, _, err := parseSignatureHeader(tc.header); err != ErrInvalidSignature {
				t.Fatalf("parseSignatureHeader(%q) err = %v, want ErrInvalidSignature", tc.header, err)
			}
		})
	}
}
