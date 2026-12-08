package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	issuer   = "https://idp.test"
	audience = "operator"
)

type idp struct {
	mu     sync.Mutex
	keys   []jose.JSONWebKey
	status int
	hits   int
	srv    *httptest.Server
}

func newIDP(t *testing.T, keys ...jose.JSONWebKey) *idp {
	t.Helper()
	p := &idp{keys: keys, status: http.StatusOK}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.hits++
		w.WriteHeader(p.status)
		var pubs []jose.JSONWebKey
		for _, k := range p.keys {
			pubs = append(pubs, k.Public())
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: pubs})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) set(keys ...jose.JSONWebKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = keys
}

func (p *idp) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

func rsaKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: k, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}
}

func ecKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: k, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}
}

func sign(t *testing.T, key jose.JSONWebKey, alg jose.SignatureAlgorithm, claims ...any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if key.KeyID != "" {
		opts = opts.WithHeader("kid", key.KeyID)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key.Key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	b := jwt.Signed(signer)
	for _, c := range claims {
		b = b.Claims(c)
	}
	raw, err := b.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func std(now time.Time) jwt.Claims {
	return jwt.Claims{
		Issuer:   issuer,
		Subject:  "op_1",
		Audience: jwt.Audience{audience},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(now),
	}
}

func newVerifier(t *testing.T, p *idp, mut ...func(*Config)) *Verifier {
	t.Helper()
	cfg := Config{Issuer: issuer, JWKSURI: p.srv.URL, Audiences: []string{"other", audience}}
	for _, m := range mut {
		m(&cfg)
	}
	v := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerify(t *testing.T) {
	key := rsaKey(t, "k1")
	ec := ecKey(t, "k2")
	stranger := rsaKey(t, "k1")
	p := newIDP(t, key, ec)
	v := newVerifier(t, p)
	now := time.Now()

	expired := std(now)
	expired.Expiry = jwt.NewNumericDate(now.Add(-2 * time.Minute))
	withinLeeway := std(now)
	withinLeeway.Expiry = jwt.NewNumericDate(now.Add(-30 * time.Second))
	noExp := std(now)
	noExp.Expiry = nil
	future := std(now)
	future.NotBefore = jwt.NewNumericDate(now.Add(5 * time.Minute))
	wrongIss := std(now)
	wrongIss.Issuer = "https://customer.test"
	wrongAud := std(now)
	wrongAud.Audience = jwt.Audience{"another-app"}
	noAud := std(now)
	noAud.Audience = nil
	noSub := std(now)
	noSub.Subject = ""
	noKid := key
	noKid.KeyID = ""
	hmac := jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "k1"}

	cases := []struct {
		name   string
		header string
		want   error
	}{
		{"valid rsa", "Bearer " + sign(t, key, jose.RS256, std(now), map[string]any{"email": "a@x.test", "email_verified": true}), nil},
		{"valid ec", "Bearer " + sign(t, ec, jose.ES256, std(now)), nil},
		{"scheme case", "bearer " + sign(t, key, jose.RS256, std(now)), nil},
		{"within leeway", "Bearer " + sign(t, key, jose.RS256, withinLeeway), nil},
		{"missing", "", ErrMissing},
		{"basic", "Basic abc", ErrInvalid},
		{"no token", "Bearer ", ErrInvalid},
		{"garbage", "Bearer abc.def.ghi", ErrInvalid},
		{"expired", "Bearer " + sign(t, key, jose.RS256, expired), ErrExpired},
		{"no exp", "Bearer " + sign(t, key, jose.RS256, noExp), ErrInvalid},
		{"nbf future", "Bearer " + sign(t, key, jose.RS256, future), ErrInvalid},
		{"wrong issuer", "Bearer " + sign(t, key, jose.RS256, wrongIss), ErrInvalid},
		{"wrong audience", "Bearer " + sign(t, key, jose.RS256, wrongAud), ErrInvalid},
		{"no audience", "Bearer " + sign(t, key, jose.RS256, noAud), ErrInvalid},
		{"no sub", "Bearer " + sign(t, key, jose.RS256, noSub), ErrInvalid},
		{"no kid", "Bearer " + sign(t, noKid, jose.RS256, std(now)), ErrInvalid},
		{"wrong key same kid", "Bearer " + sign(t, stranger, jose.RS256, std(now)), ErrInvalid},
		{"hmac", "Bearer " + sign(t, hmac, jose.HS256, std(now)), ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			op, err := v.Verify(context.Background(), c.header)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if c.want == nil && op.ID != "op_1" {
				t.Fatalf("id = %q", op.ID)
			}
		})
	}

	op, _ := v.Verify(context.Background(), cases[0].header)
	if op.Email != "a@x.test" || op.Issuer != issuer || op.ClientID != "" {
		t.Fatalf("email = %q, issuer = %q, client = %q", op.Email, op.Issuer, op.ClientID)
	}
}

func TestClientID(t *testing.T) {
	key := rsaKey(t, "k1")
	v := newVerifier(t, newIDP(t, key))
	now := time.Now()
	cases := []struct {
		extra map[string]any
		want  string
	}{
		{map[string]any{"azp": "operator-console", "client_id": "other"}, "operator-console"},
		{map[string]any{"client_id": "automation"}, "automation"},
		{map[string]any{"azp": 7}, ""},
	}
	for _, c := range cases {
		op, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, std(now), c.extra))
		if err != nil {
			t.Fatal(err)
		}
		if op.ClientID != c.want {
			t.Fatalf("%v: client = %q", c.extra, op.ClientID)
		}
	}
}

func TestAlgNone(t *testing.T) {
	p := newIDP(t, rsaKey(t, "k1"))
	v := newVerifier(t, p)
	// {"alg":"none","kid":"k1"} . {"sub":"op_1",...} . (empty)
	none := "eyJhbGciOiJub25lIiwia2lkIjoiazEifQ.eyJzdWIiOiJvcF8xIiwiaXNzIjoiaHR0cHM6Ly9pZHAudGVzdCIsImF1ZCI6Im9wZXJhdG9yIiwiZXhwIjo5OTk5OTk5OTk5fQ."
	if _, err := v.Verify(context.Background(), "Bearer "+none); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestNestedClaim(t *testing.T) {
	key := rsaKey(t, "k1")
	p := newIDP(t, key)
	v := newVerifier(t, p, func(c *Config) { c.IDClaim = "properties.operator_id" })
	now := time.Now()
	tok := sign(t, key, jose.RS256, std(now), map[string]any{"properties": map[string]any{"operator_id": "nested_1"}})
	op, err := v.Verify(context.Background(), "Bearer "+tok)
	if err != nil {
		t.Fatal(err)
	}
	if op.ID != "nested_1" {
		t.Fatalf("id = %q", op.ID)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, std(now))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing nested claim: err = %v", err)
	}
}

func TestEmailClaim(t *testing.T) {
	key := rsaKey(t, "k1")
	p := newIDP(t, key)
	now := time.Now()

	// Fail-closed email_verified matrix: email is ONLY accepted when email_verified === true
	// unless trust_email_claim: true is explicitly configured.
	matrix := []struct {
		name      string
		trust     bool
		disable   bool
		claimKey  string
		claims    map[string]any
		wantEmail string
	}{
		{"verified true", false, false, "", map[string]any{"email": "a@example.com", "email_verified": true}, "a@example.com"},
		{"missing email_verified fails closed", false, false, "", map[string]any{"email": "a@example.com"}, ""},
		{"email_verified false fails closed", false, false, "", map[string]any{"email": "a@example.com", "email_verified": false}, ""},
		{"email_verified string true fails closed", false, false, "", map[string]any{"email": "a@example.com", "email_verified": "true"}, ""},
		{"email_verified int 1 fails closed", false, false, "", map[string]any{"email": "a@example.com", "email_verified": 1}, ""},
		{"trust_email_claim accepts missing verified", true, false, "", map[string]any{"email": "a@example.com"}, "a@example.com"},
		{"trust_email_claim accepts false verified", true, false, "", map[string]any{"email": "a@example.com", "email_verified": false}, "a@example.com"},
		{"disabled email claim omits even when verified", false, true, "", map[string]any{"email": "a@example.com", "email_verified": true}, ""},
		{"nested email claim with verified true", false, false, "properties.email", map[string]any{"properties": map[string]any{"email": "b@example.com"}, "email_verified": true}, "b@example.com"},
		{"absent email is optional", false, false, "properties.email", map[string]any{}, ""},
	}
	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, p, func(c *Config) {
				c.TrustEmailClaim = tc.trust
				c.DisableEmail = tc.disable
				c.EmailClaim = tc.claimKey
			})
			op, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, std(now), tc.claims))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if op.Email != tc.wantEmail {
				t.Fatalf("email = %q, want %q", op.Email, tc.wantEmail)
			}
		})
	}
}

func TestIDTokenAndTypAndSubjectHardening(t *testing.T) {
	key := rsaKey(t, "k1")
	p := newIDP(t, key)
	now := time.Now()

	signWithTyp := func(typ string, claims ...any) string {
		opts := &jose.SignerOptions{}
		if typ != "" {
			opts = opts.WithType(jose.ContentType(typ))
		}
		opts = opts.WithHeader("kid", key.KeyID)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key.Key}, opts)
		if err != nil {
			t.Fatal(err)
		}
		b := jwt.Signed(signer)
		for _, c := range claims {
			b = b.Claims(c)
		}
		raw, err := b.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	v := newVerifier(t, p)

	// OIDC ID token carrying nonce with typ=JWT or empty typ is rejected (S-1).
	if _, err := v.Verify(context.Background(), "Bearer "+signWithTyp("JWT", std(now), map[string]any{"nonce": "n1"})); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nonce with typ=JWT: got %v, want ErrInvalid", err)
	}
	// Explicit non-access typ headers are always rejected.
	for _, badTyp := range []string{"id_token", "secevent+jwt", "logout+jwt", "application/logout+jwt"} {
		if _, err := v.Verify(context.Background(), "Bearer "+signWithTyp(badTyp, std(now))); !errors.Is(err, ErrInvalid) {
			t.Fatalf("typ=%q: got %v, want ErrInvalid", badTyp, err)
		}
	}
	// RFC 9068 at+jwt (and application/at+jwt) accepted.
	if _, err := v.Verify(context.Background(), "Bearer "+signWithTyp("at+jwt", std(now), map[string]any{"nonce": "n1"})); err != nil {
		t.Fatalf("at+jwt rejected: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+signWithTyp("application/at+jwt", std(now))); err != nil {
		t.Fatalf("application/at+jwt rejected: %v", err)
	}

	// Explicit AllowedTyp allowlist rejects JWT when only at+jwt is allowed.
	vStrict := newVerifier(t, p, func(c *Config) { c.AllowedTyp = []string{"at+jwt"} })
	if _, err := vStrict.Verify(context.Background(), "Bearer "+signWithTyp("JWT", std(now))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("JWT with allowed_typ=[at+jwt]: got %v, want ErrInvalid", err)
	}
	if _, err := vStrict.Verify(context.Background(), "Bearer "+signWithTyp("at+jwt", std(now))); err != nil {
		t.Fatalf("at+jwt with allowed_typ=[at+jwt]: %v", err)
	}

	// Subject trimming, control-char rejection, and 256-byte cap.
	trimmed := std(now)
	trimmed.Subject = "  op_trimmed  "
	op, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, trimmed))
	if err != nil || op.ID != "op_trimmed" {
		t.Fatalf("trimmed sub: op=%+v err=%v", op, err)
	}
	tooLong := std(now)
	tooLong.Subject = strings.Repeat("a", maxSubjectLen+1)
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, tooLong)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("overlong sub: got %v, want ErrInvalid", err)
	}
	ctrlSub := std(now)
	ctrlSub.Subject = "op\x00bad"
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, ctrlSub)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ctrl char sub: got %v, want ErrInvalid", err)
	}
}

func TestNotReady(t *testing.T) {
	key := rsaKey(t, "k1")
	p := newIDP(t, key)
	p.status = http.StatusInternalServerError
	v := New(Config{Issuer: issuer, JWKSURI: p.srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err == nil {
		t.Fatal("want fetch error")
	}
	if v.Ready() {
		t.Fatal("ready after failed fetch")
	}
	// Syntactically valid token for the configured (unready) issuer gets ErrNoKeys.
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, std(time.Now()))); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("err = %v, want ErrNoKeys", err)
	}
	// Malformed garbage or unknown issuer gets ErrInvalid rather than leaking ErrNoKeys.
	if _, err := v.Verify(context.Background(), "Bearer x.y.z"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("garbage err = %v, want ErrInvalid", err)
	}
	if _, err := v.Verify(context.Background(), ""); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing header before ready: err = %v", err)
	}
}

func TestOversizedJWKSRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"keys":[`))
		_, _ = w.Write([]byte(strings.Repeat(" ", maxJWKSBytes+10)))
		_, _ = w.Write([]byte(`]}`))
	}))
	defer srv.Close()

	v := New(Config{Issuer: issuer, JWKSURI: srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized JWKS error, got %v", err)
	}
}

func TestUnknownKidRefetch(t *testing.T) {
	old := rsaKey(t, "old")
	rotated := rsaKey(t, "new")
	p := newIDP(t, old)
	v := newVerifier(t, p)
	clock := time.Now()
	v.now = func() time.Time { return clock }
	tok := "Bearer " + sign(t, rotated, jose.RS256, std(clock))

	// Within the refetch interval of the boot fetch: no refetch.
	p.set(old, rotated)
	if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if p.count() != 1 {
		t.Fatalf("hits = %d", p.count())
	}

	clock = clock.Add(refetchInterval)
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("after refetch: %v", err)
	}
	if p.count() != 2 {
		t.Fatalf("hits = %d", p.count())
	}

	// A failed refetch keeps cached keys.
	p.status = http.StatusInternalServerError
	clock = clock.Add(refetchInterval)
	unknown := "Bearer " + sign(t, rsaKey(t, "other"), jose.RS256, std(clock))
	if _, err := v.Verify(context.Background(), unknown); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("cached key lost: %v", err)
	}
}

func TestJWKUseAndAlgorithm(t *testing.T) {
	sigKey := rsaKey(t, "sig")
	emptyUse := rsaKey(t, "empty-use")
	emptyUse.Use = ""
	encKey := rsaKey(t, "enc")
	encKey.Use = "enc"
	otherUse := rsaKey(t, "other-use")
	otherUse.Use = "wrap"
	noAlg := rsaKey(t, "no-alg")
	noAlg.Algorithm = ""

	p := newIDP(t, sigKey, emptyUse, encKey, otherUse, noAlg)
	v := newVerifier(t, p)
	now := time.Now()

	cases := []struct {
		name string
		key  jose.JSONWebKey
		alg  jose.SignatureAlgorithm
		want error
	}{
		{"use sig", sigKey, jose.RS256, nil},
		{"use empty", emptyUse, jose.RS256, nil},
		{"use enc rejected", encKey, jose.RS256, ErrInvalid},
		{"use other rejected", otherUse, jose.RS256, ErrInvalid},
		{"alg mismatch RS384 on RS256 key", sigKey, jose.RS384, ErrInvalid},
		{"alg mismatch PS256 on RS256 key", sigKey, jose.PS256, ErrInvalid},
		{"key without alg accepts RS384", noAlg, jose.RS384, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tok := "Bearer " + sign(t, c.key, c.alg, std(now))
			_, err := v.Verify(context.Background(), tok)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestUnknownKidRefetchIgnoresRequestCancel(t *testing.T) {
	old := rsaKey(t, "old")
	rotated := rsaKey(t, "new")
	p := newIDP(t, old)
	v := newVerifier(t, p)
	clock := time.Now().Add(refetchInterval)
	v.now = func() time.Time { return clock }

	p.set(old, rotated)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	tok := "Bearer " + sign(t, rotated, jose.RS256, std(clock))
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatalf("refetch failed under canceled request ctx: %v", err)
	}
	if p.count() != 2 {
		t.Fatalf("hits = %d, want 2", p.count())
	}
}

func TestDiscoverOIDCAndCaching(t *testing.T) {
	key := rsaKey(t, "k1")
	var discHits, jwksHits, jwksV2Hits atomic.Int64
	var useV2 atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discHits.Add(1)
			jwksPath := "/keys"
			if useV2.Load() {
				jwksPath = "/keys-v2"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   srv.URL,
				"jwks_uri": srv.URL + jwksPath,
			})
		case "/keys":
			jwksHits.Add(1)
			if useV2.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
		case "/keys-v2":
			jwksV2Hits.Add(1)
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v := New(Config{Issuer: srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("initial discovery refresh: %v", err)
	}
	if discHits.Load() != 1 || jwksHits.Load() != 1 {
		t.Fatalf("initial hits: disc=%d jwks=%d", discHits.Load(), jwksHits.Load())
	}

	// Second refresh uses cached jwks_uri without re-discovering.
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("cached refresh: %v", err)
	}
	if discHits.Load() != 1 || jwksHits.Load() != 2 {
		t.Fatalf("cached hits: disc=%d jwks=%d", discHits.Load(), jwksHits.Load())
	}

	// If cached jwks_uri fails, verifier re-discovers and fetches the new jwks_uri.
	useV2.Store(true)
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("rediscovery refresh: %v", err)
	}
	if discHits.Load() != 2 || jwksV2Hits.Load() != 1 {
		t.Fatalf("rediscovery hits: disc=%d jwks_v2=%d", discHits.Load(), jwksV2Hits.Load())
	}

	now := time.Now()
	claims := std(now)
	claims.Issuer = srv.URL
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, claims)); err != nil {
		t.Fatalf("verify after discovery: %v", err)
	}
}

func TestDiscoverRFC8414PathBasedFallback(t *testing.T) {
	key := rsaKey(t, "k1")
	var oidcHit, rfc8414Hit atomic.Int64
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tenants/acme/.well-known/openid-configuration":
			oidcHit.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case "/.well-known/oauth-authorization-server/tenants/acme":
			rfc8414Hit.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   srv.URL + "/tenants/acme",
				"jwks_uri": srv.URL + "/tenants/acme/jwks",
			})
		case "/tenants/acme/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	iss := srv.URL + "/tenants/acme"
	v := New(Config{Issuer: iss, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("rfc8414 discovery: %v", err)
	}
	if oidcHit.Load() != 1 || rfc8414Hit.Load() != 1 {
		t.Fatalf("hits: oidc=%d rfc8414=%d, want 1 each", oidcHit.Load(), rfc8414Hit.Load())
	}
	claims := std(time.Now())
	claims.Issuer = iss
	if _, err := v.Verify(context.Background(), "Bearer "+sign(t, key, jose.RS256, claims)); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestDiscoverIssuerMismatchRejected(t *testing.T) {
	key := rsaKey(t, "k1")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   "https://other.issuer.test",
				"jwks_uri": srv.URL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v := New(Config{Issuer: srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	err := v.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("err = %v, want issuer mismatch", err)
	}
	if v.Ready() {
		t.Fatal("verifier should not be ready after issuer mismatch")
	}
}

func TestDiscoverHTTPSDowngradeAndUserinfoRejected(t *testing.T) {
	cases := []struct {
		name    string
		jwksURI func(httpsURL string) string
		wantErr string
	}{
		{
			name:    "https to http downgrade",
			jwksURI: func(httpsURL string) string { return strings.Replace(httpsURL, "https://", "http://", 1) + "/keys" },
			wantErr: "must use https",
		},
		{
			name: "userinfo in jwks_uri",
			jwksURI: func(httpsURL string) string {
				return strings.Replace(httpsURL, "https://", "https://user:pass@", 1) + "/keys"
			},
			wantErr: "invalid jwks_uri",
		},
		{
			name:    "fragment in jwks_uri",
			jwksURI: func(httpsURL string) string { return httpsURL + "/keys#frag" },
			wantErr: "invalid jwks_uri",
		},
		{
			name:    "trailing # in jwks_uri",
			jwksURI: func(httpsURL string) string { return httpsURL + "/keys#" },
			wantErr: "invalid jwks_uri",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/.well-known/openid-configuration" {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":   srv.URL,
						"jwks_uri": tc.jwksURI(srv.URL),
					})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer srv.Close()

			v := New(Config{
				Issuer:    srv.URL,
				Audiences: []string{audience},
				Client:    srv.Client(),
			}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			err := v.Refresh(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestDiscoverAndJWKSRedirectBlocked(t *testing.T) {
	key := rsaKey(t, "k1")
	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	}))
	defer target.Close()

	t.Run("discovery redirect blocked", func(t *testing.T) {
		targetHits.Store(0)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer srv.Close()

		v := New(Config{Issuer: srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err := v.Refresh(context.Background()); err == nil {
			t.Fatal("want error on discovery redirect")
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target was hit %d times", targetHits.Load())
		}
	})

	t.Run("jwks redirect blocked", func(t *testing.T) {
		targetHits.Store(0)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer srv.Close()

		v := New(Config{Issuer: issuer, JWKSURI: srv.URL, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err := v.Refresh(context.Background()); err == nil {
			t.Fatal("want error on jwks redirect")
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target was hit %d times", targetHits.Load())
		}
	})
}

func TestDiscoverRejectsInvalidIssuerTrailingQueryAndFragment(t *testing.T) {
	for _, badIssuer := range []string{
		"https://idp.test?",
		"https://idp.test#",
		"https://idp.test#frag",
		"https://idp.test?foo=bar",
	} {
		t.Run(badIssuer, func(t *testing.T) {
			v := New(Config{Issuer: badIssuer, Audiences: []string{audience}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			err := v.Refresh(context.Background())
			if err == nil || !strings.Contains(err.Error(), "invalid issuer URL") {
				t.Fatalf("err = %v, want invalid issuer URL", err)
			}
		})
	}
}

func TestJWKSMaxStaleTTLFailsClosedAndRecovers(t *testing.T) {
	kA := rsaKey(t, "kA")
	kB := ecKey(t, "kB")
	idpA := newIDP(t, kA)
	idpB := newIDP(t, kB)

	clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	v := NewMulti([]IssuerConfig{
		{Name: "a", Issuer: "https://a.test", JWKSURI: idpA.srv.URL, Audiences: []string{"op-a"}},
		{Name: "b", Issuer: "https://b.test", JWKSURI: idpB.srv.URL, Audiences: []string{"op-b"}},
	}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	v.now = func() time.Time { return clock }
	v.SetMaxStaleTTL(time.Hour)

	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if !v.Ready() {
		t.Fatal("expected Ready() after initial refresh")
	}

	makeTok := func(iss, aud string, key jose.JSONWebKey, alg jose.SignatureAlgorithm) string {
		return "Bearer " + sign(t, key, alg, jwt.Claims{
			Issuer:   iss,
			Subject:  "op_1",
			Audience: jwt.Audience{aud},
			Expiry:   jwt.NewNumericDate(clock.Add(2 * time.Hour)),
			IssuedAt: jwt.NewNumericDate(clock),
		})
	}

	// Make issuer B unreachable while issuer A stays healthy.
	idpB.status = http.StatusInternalServerError

	// Advance 59m (within 1h TTL) and refresh: A refreshes, B keeps cached keys (still fresh).
	clock = clock.Add(59 * time.Minute)
	if err := v.Refresh(context.Background()); err == nil {
		t.Fatal("expected refresh error for down issuer B")
	}
	if !v.Ready() {
		t.Fatal("expected Ready() true while B is still within max-stale TTL")
	}
	if _, err := v.Verify(context.Background(), makeTok("https://b.test", "op-b", kB, jose.ES256)); err != nil {
		t.Fatalf("issuer B within stale TTL: %v", err)
	}

	// Advance another 2m (61m since B's last refresh -> past 1h TTL; 2m since A's refresh -> fresh).
	clock = clock.Add(2 * time.Minute)
	if v.Ready() {
		t.Fatal("expected Ready() false once issuer B exceeds max-stale TTL")
	}
	// Stale issuer B must fail closed with ErrNoKeys.
	if _, err := v.Verify(context.Background(), makeTok("https://b.test", "op-b", kB, jose.ES256)); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("stale issuer B err = %v, want ErrNoKeys", err)
	}
	// Fresh issuer A continues verifying normally (per-issuer isolation).
	if _, err := v.Verify(context.Background(), makeTok("https://a.test", "op-a", kA, jose.RS256)); err != nil {
		t.Fatalf("fresh issuer A err = %v", err)
	}

	// Recovery: bring issuer B back up and refresh -> Ready() and Verify() succeed again.
	idpB.status = http.StatusOK
	if err := v.Refresh(context.Background()); err != nil {
		t.Fatalf("recovery refresh: %v", err)
	}
	if !v.Ready() {
		t.Fatal("expected Ready() true after recovery refresh")
	}
	if _, err := v.Verify(context.Background(), makeTok("https://b.test", "op-b", kB, jose.ES256)); err != nil {
		t.Fatalf("recovered issuer B err = %v", err)
	}
}

type authRoundTripFunc func(*http.Request) (*http.Response, error)

func (f authRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestJWKSRefreshIntervalClampingAndFailureBackoff(t *testing.T) {
	k := rsaKey(t, "k1")
	jwksBody, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.Public()}})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("nextRefreshWait clamps healthy wait to min(15m, max(ttl/2, 30s))", func(t *testing.T) {
		clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		client := &http.Client{
			Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				_, _ = rec.Write(jwksBody)
				return rec.Result(), nil
			}),
		}
		v := New(Config{
			Issuer:    issuer,
			JWKSURI:   "https://idp.test/jwks",
			Audiences: []string{audience},
			Client:    client,
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		v.now = func() time.Time { return clock }
		if err := v.Refresh(context.Background()); err != nil {
			t.Fatalf("initial refresh: %v", err)
		}
		st := v.issuers[0]

		cases := []struct {
			ttl        time.Duration
			lastFailed bool
			want       time.Duration
		}{
			{24 * time.Hour, false, 15 * time.Minute},
			{30 * time.Minute, false, 15 * time.Minute},
			{15 * time.Minute, false, 7*time.Minute + 30*time.Second},
			{10 * time.Minute, false, 5 * time.Minute},
			{5 * time.Minute, false, 2*time.Minute + 30*time.Second},
			{time.Minute, false, 30 * time.Second},
			{20 * time.Second, false, 30 * time.Second},
			{24 * time.Hour, true, 30 * time.Second},
			{10 * time.Minute, true, 30 * time.Second},
		}
		for _, tc := range cases {
			v.SetMaxStaleTTL(tc.ttl)
			if got := st.nextRefreshWait(tc.lastFailed); got != tc.want {
				t.Errorf("ttl=%v lastFailed=%v: nextRefreshWait = %v, want %v", tc.ttl, tc.lastFailed, got, tc.want)
			}
		}

		// When cached keys exceed maxStaleTTL (!isFresh()), wait is refetchInterval even if lastFailed is false.
		v.SetMaxStaleTTL(5 * time.Minute)
		clock = clock.Add(6 * time.Minute)
		if got := st.nextRefreshWait(false); got != refetchInterval {
			t.Errorf("stale nextRefreshWait = %v, want %v", got, refetchInterval)
		}
	})

	t.Run("run loop uses clamped healthy interval and short backoff on failure while fresh", func(t *testing.T) {
		var status atomic.Int32
		status.Store(http.StatusOK)
		client := &http.Client{
			Transport: authRoundTripFunc(func(*http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				code := int(status.Load())
				rec.WriteHeader(code)
				if code == http.StatusOK {
					_, _ = rec.Write(jwksBody)
				}
				return rec.Result(), nil
			}),
		}

		for _, tc := range []struct {
			name        string
			ttl         time.Duration
			wantHealthy time.Duration
		}{
			{"10m ttl clamps to 5m", 10 * time.Minute, 5 * time.Minute},
			{"5m ttl clamps to 2m30s", 5 * time.Minute, 2*time.Minute + 30*time.Second},
		} {
			t.Run(tc.name, func(t *testing.T) {
				status.Store(http.StatusOK)
				v := New(Config{
					Issuer:      issuer,
					JWKSURI:     "https://idp.test/jwks",
					Audiences:   []string{audience},
					MaxStaleTTL: tc.ttl,
					Client:      client,
				}, slog.New(slog.NewTextHandler(io.Discard, nil)))
				st := v.issuers[0]

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				var waits []time.Duration
				st.sleepFn = func(_ context.Context, d time.Duration) bool {
					waits = append(waits, d)
					switch len(waits) {
					case 1:
						// First healthy wait done; make the next background refresh fail while keys are still fresh.
						status.Store(http.StatusInternalServerError)
						return true
					case 2:
						// Short failure-backoff wait done; restore IdP health so the retry succeeds.
						status.Store(http.StatusOK)
						return true
					default:
						// Observed wait after recovery; stop the loop.
						cancel()
						return false
					}
				}

				st.run(ctx)

				want := []time.Duration{tc.wantHealthy, refetchInterval, tc.wantHealthy}
				if len(waits) != len(want) {
					t.Fatalf("waits = %v, want %v", waits, want)
				}
				for i := range want {
					if waits[i] != want[i] {
						t.Errorf("waits[%d] = %v, want %v", i, waits[i], want[i])
					}
				}
			})
		}
	})
}
