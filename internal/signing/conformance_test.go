package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type conformanceKeySpec struct {
	Plane           string `json:"plane"`
	SeedB64URL      string `json:"seed_b64url"`
	PublicKeyB64URL string `json:"public_key_b64url"`
	KID             string `json:"kid"`
	DefaultKID      string `json:"default_kid"`
}

type conformanceBodyRepeat struct {
	Byte  string `json:"byte"`
	Count int    `json:"count"`
}

func resolveConformanceBody(utf8 string, rep *conformanceBodyRepeat) []byte {
	if rep != nil {
		return bytes.Repeat([]byte(rep.Byte), rep.Count)
	}
	return []byte(utf8)
}

type conformanceHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type conformanceSigningFixture struct {
	Keys           map[string]conformanceKeySpec `json:"keys"`
	ContentDigests []struct {
		Name       string                 `json:"name"`
		BodyUTF8   string                 `json:"body_utf8"`
		BodyRepeat *conformanceBodyRepeat `json:"body_repeat"`
		Expected   string                 `json:"expected"`
	} `json:"content_digests"`
	ValidCases []struct {
		Name                     string                 `json:"name"`
		Key                      string                 `json:"key"`
		UseDefaultKID            bool                   `json:"use_default_kid"`
		Plane                    string                 `json:"plane"`
		Timestamp                int64                  `json:"timestamp"`
		Now                      int64                  `json:"now"`
		MaxSkewSeconds           int64                  `json:"max_skew_seconds"`
		ExpectedAuthorities      []string               `json:"expected_authorities"`
		RequireBodyDigest        bool                   `json:"require_body_digest"`
		Authority                string                 `json:"authority"`
		Method                   string                 `json:"method"`
		PathAndQuery             string                 `json:"path_and_query"`
		RequestID                string                 `json:"request_id"`
		BodyUTF8                 string                 `json:"body_utf8"`
		BodyRepeat               *conformanceBodyRepeat `json:"body_repeat"`
		IncludeContentDigest     bool                   `json:"include_content_digest"`
		Headers                  []conformanceHeader    `json:"headers"`
		IgnoredCanonicalHeaders  []conformanceHeader    `json:"ignored_canonical_headers"`
		ExpectedContentDigest    string                 `json:"expected_content_digest"`
		ExpectedCanonicalPayload string                 `json:"expected_canonical_payload"`
		ExpectedSignature        string                 `json:"expected_signature"`
	} `json:"valid_cases"`
	InvalidCases []struct {
		Name                 string                 `json:"name"`
		ExpectedError        string                 `json:"expected_error"`
		CustomerKeys         []string               `json:"customer_keys"`
		OperatorKeys         []string               `json:"operator_keys"`
		ExpectedAuthorities  []string               `json:"expected_authorities"`
		MaxSkewSeconds       int64                  `json:"max_skew_seconds"`
		RequireBodyDigest    bool                   `json:"require_body_digest"`
		Now                  int64                  `json:"now"`
		Authority            string                 `json:"authority"`
		Method               string                 `json:"method"`
		PathAndQuery         string                 `json:"path_and_query"`
		RequestID            string                 `json:"request_id"`
		BodyUTF8             string                 `json:"body_utf8"`
		BodyRepeat           *conformanceBodyRepeat `json:"body_repeat"`
		SignatureHeaders     []string               `json:"signature_headers"`
		ContentDigestHeaders []string               `json:"content_digest_headers"`
		RequestIDHeaders     []string               `json:"request_id_headers"`
		Headers              []conformanceHeader    `json:"headers"`
	} `json:"invalid_cases"`
}

func loadSiblingFixture(t *testing.T, name string) []byte {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "plat5", "testdata", "conformance")
	if _, err := os.Stat(dir); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("sibling conformance directory %s missing with CI=true: %v", dir, err)
		}
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("sibling conformance directory %s not present in standalone checkout", dir)
		}
		t.Fatalf("stat %s: %v", dir, err)
	}
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

func decodePubKey(t *testing.T, b64 string) ed25519.PublicKey {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode pubkey %q: %v", b64, err)
	}
	return ed25519.PublicKey(raw)
}

func expectedOperatorSigningErr(t *testing.T, code string) error {
	t.Helper()
	switch code {
	case "MISSING_SIGNATURE":
		return ErrMissingSignature
	case "INVALID_SIGNATURE", "DUPLICATE_HEADER":
		return ErrInvalidSignature
	case "UNKNOWN_KEY":
		return ErrUnknownKey
	case "EXPIRED_SIGNATURE":
		return ErrExpiredSignature
	case "AUTHORITY_MISMATCH":
		return ErrAuthorityMismatch
	case "DIGEST_MISMATCH":
		return ErrDigestMismatch
	case "MISSING_DIGEST":
		return ErrMissingDigest
	default:
		t.Fatalf("unknown expected_error code %q", code)
		return nil
	}
}

func TestConformanceSigningV2(t *testing.T) {
	raw := loadSiblingFixture(t, "signing_v2.json")
	var fx conformanceSigningFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse signing_v2.json: %v", err)
	}

	t.Run("keys_and_default_kid", func(t *testing.T) {
		for name, ks := range fx.Keys {
			t.Run(name, func(t *testing.T) {
				s, err := NewSignerFromSeed(ks.Plane, ks.SeedB64URL, "")
				if err != nil {
					t.Fatalf("NewSignerFromSeed: %v", err)
				}
				if s.KID() != ks.DefaultKID {
					t.Fatalf("default kid = %q, want %q", s.KID(), ks.DefaultKID)
				}
				if gotPub := base64.RawURLEncoding.EncodeToString(s.PublicKey()); gotPub != ks.PublicKeyB64URL {
					t.Fatalf("public key = %q, want %q", gotPub, ks.PublicKeyB64URL)
				}
				parsed, err := ParsePublicKeys(ks.KID + "=" + ks.PublicKeyB64URL)
				if err != nil {
					t.Fatalf("ParsePublicKeys: %v", err)
				}
				if !bytes.Equal(parsed[ks.KID], decodePubKey(t, ks.PublicKeyB64URL)) {
					t.Fatalf("parsed public key mismatch for %q", ks.KID)
				}
			})
		}
	})

	t.Run("content_digests", func(t *testing.T) {
		for _, tc := range fx.ContentDigests {
			t.Run(tc.Name, func(t *testing.T) {
				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				if got := ContentDigest(body); got != tc.Expected {
					t.Fatalf("ContentDigest = %q, want %q", got, tc.Expected)
				}
			})
		}
	})

	t.Run("valid_cases", func(t *testing.T) {
		for _, tc := range fx.ValidCases {
			t.Run(tc.Name, func(t *testing.T) {
				ks := fx.Keys[tc.Key]
				kidArg := ks.KID
				if tc.UseDefaultKID {
					kidArg = ""
				}
				signer, err := NewSignerFromSeed(tc.Plane, ks.SeedB64URL, kidArg)
				if err != nil {
					t.Fatalf("NewSignerFromSeed: %v", err)
				}
				if signer.KID() != ks.KID {
					t.Fatalf("signer.KID() = %q, want %q", signer.KID(), ks.KID)
				}

				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				var digest string
				if tc.IncludeContentDigest {
					digest = ContentDigest(body)
				}
				if digest != tc.ExpectedContentDigest {
					t.Fatalf("digest = %q, want %q", digest, tc.ExpectedContentDigest)
				}

				canonHdrs := make(http.Header)
				for _, h := range tc.Headers {
					canonHdrs.Add(h.Name, h.Value)
				}
				for _, h := range tc.IgnoredCanonicalHeaders {
					canonHdrs.Add(h.Name, h.Value)
				}

				gotPayload := CanonicalPayload(
					tc.Plane, signer.KID(), tc.Timestamp,
					tc.Authority, tc.Method, tc.PathAndQuery, tc.RequestID, digest, canonHdrs,
				)
				if gotPayload != tc.ExpectedCanonicalPayload {
					t.Fatalf("CanonicalPayload mismatch:\ngot:  %q\nwant: %q", gotPayload, tc.ExpectedCanonicalPayload)
				}

				gotSig := signer.Sign(
					tc.Timestamp, tc.Authority, tc.Method, tc.PathAndQuery, tc.RequestID, digest, canonHdrs,
				)
				if gotSig != tc.ExpectedSignature {
					t.Fatalf("Sign mismatch:\ngot:  %q\nwant: %q", gotSig, tc.ExpectedSignature)
				}

				cfg := VerifierConfig{
					ExpectedAuthorities: tc.ExpectedAuthorities,
					MaxSkew:             time.Duration(tc.MaxSkewSeconds) * time.Second,
					RequireBodyDigest:   tc.RequireBodyDigest,
					Now:                 func() time.Time { return time.Unix(tc.Now, 0).UTC() },
				}
				if tc.Plane == PlaneCustomer {
					cfg.CustomerKeys = map[string]ed25519.PublicKey{ks.KID: decodePubKey(t, ks.PublicKeyB64URL)}
				} else {
					cfg.OperatorKeys = map[string]ed25519.PublicKey{ks.KID: decodePubKey(t, ks.PublicKeyB64URL)}
				}
				v := NewVerifier(cfg)

				req := httptest.NewRequest(tc.Method, "http://"+tc.Authority+tc.PathAndQuery, bytes.NewReader(body))
				req.Host = tc.Authority
				if tc.RequestID != "" {
					req.Header.Add("X-Request-ID", tc.RequestID)
				}
				if digest != "" {
					req.Header.Add(ContentDigestHeader, digest)
				}
				for _, h := range tc.Headers {
					req.Header.Add(h.Name, h.Value)
				}
				req.Header.Add(HeaderName, tc.ExpectedSignature)

				verified, err := v.VerifyHTTP(req, body)
				if err != nil {
					t.Fatalf("VerifyHTTP failed: %v", err)
				}
				if verified.Plane != tc.Plane || verified.KID != ks.KID || verified.Timestamp != tc.Timestamp {
					t.Fatalf("VerifyHTTP result = %+v", verified)
				}
			})
		}
	})

	t.Run("invalid_cases", func(t *testing.T) {
		for _, tc := range fx.InvalidCases {
			t.Run(tc.Name, func(t *testing.T) {
				custRing := make(map[string]ed25519.PublicKey, len(tc.CustomerKeys))
				for _, name := range tc.CustomerKeys {
					ks := fx.Keys[name]
					custRing[ks.KID] = decodePubKey(t, ks.PublicKeyB64URL)
				}
				opRing := make(map[string]ed25519.PublicKey, len(tc.OperatorKeys))
				for _, name := range tc.OperatorKeys {
					ks := fx.Keys[name]
					opRing[ks.KID] = decodePubKey(t, ks.PublicKeyB64URL)
				}
				v := NewVerifier(VerifierConfig{
					CustomerKeys:        custRing,
					OperatorKeys:        opRing,
					ExpectedAuthorities: tc.ExpectedAuthorities,
					MaxSkew:             time.Duration(tc.MaxSkewSeconds) * time.Second,
					RequireBodyDigest:   tc.RequireBodyDigest,
					Now:                 func() time.Time { return time.Unix(tc.Now, 0).UTC() },
				})
				body := resolveConformanceBody(tc.BodyUTF8, tc.BodyRepeat)
				req := httptest.NewRequest(tc.Method, "http://"+tc.Authority+tc.PathAndQuery, bytes.NewReader(body))
				req.Host = tc.Authority
				for _, h := range tc.Headers {
					req.Header.Add(h.Name, h.Value)
				}
				for _, sig := range tc.SignatureHeaders {
					req.Header.Add(HeaderName, sig)
				}
				for _, dig := range tc.ContentDigestHeaders {
					req.Header.Add(ContentDigestHeader, dig)
				}
				for _, rid := range tc.RequestIDHeaders {
					req.Header.Add("X-Request-ID", rid)
				}

				wantErr := expectedOperatorSigningErr(t, tc.ExpectedError)
				if _, err := v.VerifyHTTP(req, body); !errors.Is(err, wantErr) {
					t.Fatalf("VerifyHTTP err = %v, want %v", err, wantErr)
				}
			})
		}
	})
}
