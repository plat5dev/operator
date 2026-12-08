package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/routes"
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

func TestPrepareBodyDigest(t *testing.T) {
	t.Run("nil body emits EmptyBodyDigest", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "http://app.internal/items", nil)
		r.Body = nil
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || !buffered || digest != signing.EmptyBodyDigest {
			t.Fatalf("prepareBodyDigest(nil) = (%q, %v, %v), want (%q, true, nil)", digest, buffered, err, signing.EmptyBodyDigest)
		}
	})

	t.Run("http.NoBody emits EmptyBodyDigest", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "http://app.internal/items", http.NoBody)
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || !buffered || digest != signing.EmptyBodyDigest {
			t.Fatalf("prepareBodyDigest(NoBody) = (%q, %v, %v), want (%q, true, nil)", digest, buffered, err, signing.EmptyBodyDigest)
		}
	})

	t.Run("empty reader emits EmptyBodyDigest", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "http://app.internal/items", strings.NewReader(""))
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || !buffered || digest != signing.EmptyBodyDigest || r.ContentLength != 0 || r.Body != http.NoBody {
			t.Fatalf("prepareBodyDigest(empty) = (%q, %v, %v) cl=%d", digest, buffered, err, r.ContentLength)
		}
	})

	t.Run("exact 64KiB body buffered with digest", func(t *testing.T) {
		body := bytes.Repeat([]byte("a"), signing.MaxDigestBodySize)
		r := httptest.NewRequest(http.MethodPut, "http://app.internal/blobs", bytes.NewReader(body))
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || !buffered || digest != signing.ContentDigest(body) {
			t.Fatalf("prepareBodyDigest(64KiB) = (%q, %v, %v)", digest, buffered, err)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("replayed body mismatch: len=%d err=%v", len(got), err)
		}
	})

	t.Run("over 64KiB streamed with empty digest", func(t *testing.T) {
		body := bytes.Repeat([]byte("b"), signing.MaxDigestBodySize+1)
		r := httptest.NewRequest(http.MethodPut, "http://app.internal/blobs", io.NopCloser(bytes.NewReader(body)))
		r.ContentLength = -1 // unknown/chunked length forces peek
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || buffered || digest != "" {
			t.Fatalf("prepareBodyDigest(>64KiB chunked) = (%q, %v, %v), want (\"\", false, nil)", digest, buffered, err)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("streamed body mismatch: len=%d err=%v", len(got), err)
		}
	})

	t.Run("declared ContentLength > 64KiB streams without buffering", func(t *testing.T) {
		body := bytes.Repeat([]byte("c"), signing.MaxDigestBodySize+1)
		r := httptest.NewRequest(http.MethodPut, "http://app.internal/blobs", bytes.NewReader(body))
		digest, buffered, err := prepareBodyDigest(r)
		if err != nil || buffered || digest != "" {
			t.Fatalf("prepareBodyDigest(>64KiB known) = (%q, %v, %v), want (\"\", false, nil)", digest, buffered, err)
		}
	})
}

type fakeDeadlineSetter struct {
	deadlines []time.Time
}

func (f *fakeDeadlineSetter) SetReadDeadline(t time.Time) error {
	f.deadlines = append(f.deadlines, t)
	return nil
}

type scriptedReader struct {
	steps []func([]byte) (int, error)
	idx   int
}

func (s *scriptedReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.steps) {
		return 0, io.EOF
	}
	fn := s.steps[s.idx]
	s.idx++
	return fn(p)
}

func (s *scriptedReader) Close() error { return nil }

func TestBodyReadTimeoutDerivationAndSlidingDeadline(t *testing.T) {
	cfg, err := routes.Parse([]byte(`
services:
  app:
    url: http://app.internal:3000
    routes:
      - path: /upload
        methods: [POST]
authorizer:
  mode: disabled
`), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.NewRegistry(cfg)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Default UPSTREAM_TIMEOUT (30s) drives body read timeout instead of hardcoded 15s.
	gwDefault := New(Config{Registry: reg, Auth: fakeAuth{}, Log: log})
	if got := gwDefault.bodyReadTimeoutFor(nil); got != 30*time.Second {
		t.Fatalf("default bodyReadTimeoutFor = %v, want 30s", got)
	}

	// Custom UPSTREAM_TIMEOUT (45s) and per-service match.Timeout (2m) are respected.
	gwCustom := New(Config{Registry: reg, Auth: fakeAuth{}, UpstreamTimeout: 45 * time.Second, Log: log})
	if got := gwCustom.bodyReadTimeoutFor(nil); got != 45*time.Second {
		t.Fatalf("custom UPSTREAM_TIMEOUT bodyReadTimeoutFor = %v, want 45s", got)
	}
	if got := gwCustom.bodyReadTimeoutFor(&routes.Resolution{Timeout: 2 * time.Minute}); got != 2*time.Minute {
		t.Fatalf("per-service timeout bodyReadTimeoutFor = %v, want 2m", got)
	}

	// Active streaming upload advances per-read idle deadline past 15s up to 30s cap and clears at EOF.
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	setter := &fakeDeadlineSetter{}
	reader := &scriptedReader{
		steps: []func([]byte) (int, error){
			func(p []byte) (int, error) { return copy(p, "chunk1"), nil },
			func(p []byte) (int, error) { return copy(p, "chunk2"), nil },
			func(p []byte) (int, error) { return copy(p, "chunk3"), nil },
			func(p []byte) (int, error) { return copy(p, "chunk4"), nil },
			func([]byte) (int, error) { return 0, io.EOF },
		},
	}
	dl := newReadDeadlineBody(reader, setter, 15*time.Second, 30*time.Second)
	dl.now = func() time.Time { return now }

	buf := make([]byte, 16)
	readTimes := []time.Duration{0, 6 * time.Second, 14 * time.Second, 22 * time.Second, 28 * time.Second}
	var out bytes.Buffer
	for _, offset := range readTimes {
		now = t0.Add(offset)
		n, rerr := dl.Read(buf)
		out.Write(buf[:n])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			t.Fatalf("unexpected read err at +%v: %v", offset, rerr)
		}
	}
	if out.String() != "chunk1chunk2chunk3chunk4" {
		t.Fatalf("streamed body = %q", out.String())
	}
	if dl.TimedOut() {
		t.Fatal("active upload unexpectedly marked timedOut")
	}
	wantDeadlines := []time.Time{
		t0.Add(15 * time.Second), // initial idle deadline at t=0
		t0.Add(21 * time.Second), // refreshed at t=6s
		t0.Add(29 * time.Second), // refreshed at t=14s
		t0.Add(30 * time.Second), // capped at maxTotal (30s) at t=22s
		{},                       // cleared at EOF
	}
	if len(setter.deadlines) != len(wantDeadlines) {
		t.Fatalf("deadlines = %v, want %v", setter.deadlines, wantDeadlines)
	}
	for i := range wantDeadlines {
		if !setter.deadlines[i].Equal(wantDeadlines[i]) {
			t.Errorf("deadline[%d] = %v, want %v", i, setter.deadlines[i], wantDeadlines[i])
		}
	}

	// Read timeout marks TimedOut() and clears the deadline.
	setter2 := &fakeDeadlineSetter{}
	stalled := &scriptedReader{
		steps: []func([]byte) (int, error){
			func([]byte) (int, error) { return 0, os.ErrDeadlineExceeded },
		},
	}
	dl2 := newReadDeadlineBody(stalled, setter2, 15*time.Second, 30*time.Second)
	dl2.now = func() time.Time { return t0 }
	if _, rerr := dl2.Read(buf); !isReadTimeout(rerr) {
		t.Fatalf("stalled Read err = %v, want timeout", rerr)
	}
	if !dl2.TimedOut() {
		t.Fatal("expected TimedOut() == true after deadline exceeded")
	}
	if len(setter2.deadlines) != 2 || !setter2.deadlines[1].IsZero() {
		t.Fatalf("expected deadline set then cleared, got %v", setter2.deadlines)
	}
}
