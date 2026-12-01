// Package auth validates operator JWTs. Contract: docs/reference/idp.md.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/plat5dev/operator/internal/httpx"
)

var (
	ErrMissing = errors.New("missing")
	ErrInvalid = errors.New("invalid")
	ErrExpired = errors.New("expired")
	// ErrNoKeys means JWKS has never been fetched. The token cannot be judged.
	ErrNoKeys = errors.New("no keys")
)

const (
	leeway          = 60 * time.Second
	refetchInterval = 30 * time.Second
	refreshInterval = 15 * time.Minute
	discoveryTTL    = time.Hour
	refreshTimeout  = 10 * time.Second
	maxJWKSBytes    = 1 << 20
)

var algorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

type Config struct {
	Issuer    string
	JWKSURI   string
	Audiences []string
	// IDClaim is a dotted path into the claims. Default "sub".
	IDClaim string
	// EmailClaim is a dotted path to the operator's email. Default "email". Optional
	// in the token: absent, the operator has no email.
	EmailClaim string
	// PolicyClaims are dotted JWT claim paths extracted onto Operator.Claims for AuthZEN.
	PolicyClaims []string
	Client       *http.Client
}

type Operator struct {
	ID     string
	Email  string
	Issuer string
	// ClientID is the client the token was issued to: azp, else client_id. Empty when neither.
	ClientID string
	// Claims are the configured policy_claims present in the token.
	Claims map[string]any
}

type Verifier struct {
	cfg          Config
	log          *slog.Logger
	now          func() time.Time
	policyClaims atomic.Pointer[[]string]

	ready atomic.Bool

	keysMu sync.RWMutex
	keys   map[string]jose.JSONWebKey

	fetchMu           sync.Mutex
	lastAttempt       time.Time
	discoveredJWKSURI string
	discoveredAt      time.Time
}

func New(cfg Config, log *slog.Logger) *Verifier {
	if cfg.IDClaim == "" {
		cfg.IDClaim = "sub"
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{
			Transport:     httpx.NewTransport(0),
			Timeout:       10 * time.Second,
			CheckRedirect: refuseRedirect,
		}
	} else if cfg.Client.CheckRedirect == nil {
		c := *cfg.Client
		c.CheckRedirect = refuseRedirect
		cfg.Client = &c
	}
	v := &Verifier{cfg: cfg, log: log, now: time.Now}
	v.SetPolicyClaims(cfg.PolicyClaims)
	return v
}

// SetPolicyClaims atomically replaces the JWT claim paths forwarded to AuthZEN.
func (v *Verifier) SetPolicyClaims(paths []string) {
	cp := append([]string(nil), paths...)
	v.policyClaims.Store(&cp)
}

// Ready reports whether JWKS has been fetched at least once.
func (v *Verifier) Ready() bool { return v.ready.Load() }

// Run fetches JWKS until the first success, then refreshes it periodically. It returns when ctx ends.
func (v *Verifier) Run(ctx context.Context) {
	backoff := time.Second
	for !v.Ready() {
		if err := v.Refresh(ctx); err != nil {
			v.log.Warn("jwks fetch failed", "err", err, "retry_in", backoff.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}
	t := time.NewTicker(refreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := v.Refresh(ctx); err != nil {
				v.log.Warn("jwks refresh failed; keeping cached keys", "err", err)
			}
		}
	}
}

// Refresh fetches JWKS now. A failure keeps the cached keys.
func (v *Verifier) Refresh(ctx context.Context) error {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	return v.refresh(ctx)
}

func (v *Verifier) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	v.lastAttempt = v.now()
	keys, err := v.fetch(ctx)
	if err != nil {
		return err
	}
	v.keysMu.Lock()
	v.keys = keys
	v.keysMu.Unlock()
	v.ready.Store(true)
	return nil
}

func (v *Verifier) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	if v.cfg.JWKSURI != "" {
		return v.fetchJWKS(ctx, v.cfg.JWKSURI)
	}
	if v.discoveredJWKSURI != "" && v.now().Sub(v.discoveredAt) < discoveryTTL {
		keys, err := v.fetchJWKS(ctx, v.discoveredJWKSURI)
		if err == nil {
			return keys, nil
		}
		v.discoveredJWKSURI = ""
	}
	jwksURI, err := v.discoverJWKSURI(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := v.fetchJWKS(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	v.discoveredJWKSURI = jwksURI
	v.discoveredAt = v.now()
	return keys, nil
}

func (v *Verifier) fetchJWKS(ctx context.Context, jwksURI string) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("jwks: status %d", res.StatusCode)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]jose.JSONWebKey{}
	for _, raw := range set.Keys {
		// One key this library cannot read must not drop the rest.
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			continue
		}
		if k.KeyID == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub := k.Public()
		if !pub.Valid() {
			continue
		}
		keys[k.KeyID] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable signing keys")
	}
	return keys, nil
}

// discoverJWKSURI resolves jwks_uri via OIDC Discovery, falling back to RFC 8414
// OAuth Authorization Server Metadata (matching Plat5 gateway).
func (v *Verifier) discoverJWKSURI(ctx context.Context) (string, error) {
	issuerURL, err := url.Parse(v.cfg.Issuer)
	if err != nil || (issuerURL.Scheme != "http" && issuerURL.Scheme != "https") ||
		issuerURL.Host == "" || issuerURL.RawQuery != "" || issuerURL.ForceQuery ||
		issuerURL.Fragment != "" || strings.Contains(v.cfg.Issuer, "#") || issuerURL.User != nil {
		return "", errors.New("jwks discovery failed: invalid issuer URL")
	}
	origin := issuerURL.Scheme + "://" + issuerURL.Host
	path := strings.TrimRight(issuerURL.EscapedPath(), "/")
	endpoints := []string{
		origin + path + "/.well-known/openid-configuration",
		origin + "/.well-known/oauth-authorization-server" + path,
	}
	var errs []error
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		res, err := v.cfg.Client.Do(req)
		if err != nil {
			errs = append(errs, fmt.Errorf("discover %s: %w", ep, err))
			continue
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		status := res.StatusCode
		if status == http.StatusOK {
			err = json.NewDecoder(io.LimitReader(res.Body, maxJWKSBytes)).Decode(&doc)
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			err = fmt.Errorf("status %d", status)
		}
		_ = res.Body.Close()
		if err != nil {
			errs = append(errs, fmt.Errorf("discover %s: %w", ep, err))
			continue
		}
		if doc.Issuer != v.cfg.Issuer {
			return "", fmt.Errorf("jwks discovery failed: discover %s: issuer mismatch %q", ep, doc.Issuer)
		}
		jwksURI := strings.TrimSpace(doc.JWKSURI)
		if err := validateJWKSURI(jwksURI, issuerURL.Scheme); err != nil {
			return "", fmt.Errorf("jwks discovery failed: discover %s: %w", ep, err)
		}
		return jwksURI, nil
	}
	return "", fmt.Errorf("jwks discovery failed: %w", errors.Join(errs...))
}

func validateJWKSURI(raw, issuerScheme string) error {
	if raw == "" {
		return errors.New("missing jwks_uri")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("invalid jwks_uri")
	}
	if issuerScheme == "https" && u.Scheme != "https" {
		return errors.New("jwks_uri must use https when issuer is https")
	}
	return nil
}

func (v *Verifier) lookup(kid string) (jose.JSONWebKey, bool) {
	v.keysMu.RLock()
	defer v.keysMu.RUnlock()
	k, ok := v.keys[kid]
	return k, ok
}

// key returns the key for kid. An unknown kid refetches JWKS, at most once per refetchInterval.
func (v *Verifier) key(ctx context.Context, kid string) (jose.JSONWebKey, bool) {
	if k, ok := v.lookup(kid); ok {
		return k, true
	}
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if k, ok := v.lookup(kid); ok {
		return k, true
	}
	if v.now().Sub(v.lastAttempt) < refetchInterval {
		return jose.JSONWebKey{}, false
	}
	if err := v.refresh(context.WithoutCancel(ctx)); err != nil {
		v.log.WarnContext(ctx, "jwks refetch for unknown kid failed", "err", err)
	}
	return v.lookup(kid)
}

// Verify checks an Authorization header value and returns the operator it names.
func (v *Verifier) Verify(ctx context.Context, header string) (*Operator, error) {
	if header == "" {
		return nil, ErrMissing
	}
	scheme, raw, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" || strings.ContainsAny(raw, " \t") {
		return nil, ErrInvalid
	}
	if !v.Ready() {
		return nil, ErrNoKeys
	}
	tok, err := jwt.ParseSigned(raw, algorithms)
	if err != nil || len(tok.Headers) != 1 || tok.Headers[0].KeyID == "" {
		return nil, ErrInvalid
	}
	key, ok := v.key(ctx, tok.Headers[0].KeyID)
	if !ok {
		return nil, ErrInvalid
	}
	if key.Algorithm != "" && key.Algorithm != tok.Headers[0].Algorithm {
		return nil, ErrInvalid
	}
	var reg jwt.Claims
	var all map[string]any
	if err := tok.Claims(key.Key, &reg, &all); err != nil {
		return nil, ErrInvalid
	}
	if reg.Expiry == nil {
		return nil, ErrInvalid
	}
	err = reg.ValidateWithLeeway(jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: v.cfg.Audiences,
		Time:        v.now(),
	}, leeway)
	if errors.Is(err, jwt.ErrExpired) {
		return nil, ErrExpired
	}
	if err != nil {
		return nil, ErrInvalid
	}
	id, _ := claim(all, v.cfg.IDClaim).(string)
	if id == "" {
		return nil, ErrInvalid
	}
	email, _ := claim(all, v.cfg.EmailClaim).(string)
	client, _ := all["azp"].(string)
	if client == "" {
		client, _ = all["client_id"].(string)
	}
	return &Operator{ID: id, Email: email, Issuer: reg.Issuer, ClientID: client, Claims: extractPolicyClaims(all, v.policyClaims.Load())}, nil
}

func extractPolicyClaims(all map[string]any, paths *[]string) map[string]any {
	if paths == nil || len(*paths) == 0 {
		return nil
	}
	var out map[string]any
	for _, path := range *paths {
		if val, ok := claimOK(all, path); ok {
			if out == nil {
				out = make(map[string]any, len(*paths))
			}
			out[path] = val
		}
	}
	return out
}

func claimOK(claims map[string]any, path string) (any, bool) {
	var cur any = claims
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := m[part]
		if !ok {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func claim(claims map[string]any, path string) any {
	var cur any = claims
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}
