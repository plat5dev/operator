// Package auth validates operator JWTs across 1..N trusted issuers. Contract: docs/reference/idp.md.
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
	// ErrNoKeys means JWKS has never been fetched for all configured issuers.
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

// Config is the single-issuer configuration shorthand.
type Config struct {
	Issuer       string
	JWKSURI      string
	Audiences    []string
	IDClaim      string
	EmailClaim   string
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

type issuerState struct {
	cfg    IssuerConfig
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	ready atomic.Bool

	keysMu sync.RWMutex
	keys   map[string]jose.JSONWebKey

	fetchMu           sync.Mutex
	lastAttempt       time.Time
	discoveredJWKSURI string
	discoveredAt      time.Time
}

// Verifier validates operator JWTs against 1..N trusted issuers.
type Verifier struct {
	issuers      []*issuerState
	byIssuer     map[string]*issuerState
	log          *slog.Logger
	now          func() time.Time
	policyClaims atomic.Pointer[[]string]
}

// New constructs a single-issuer Verifier.
func New(cfg Config, log *slog.Logger) *Verifier {
	idClaim := cfg.IDClaim
	if idClaim == "" {
		idClaim = "sub"
	}
	emailClaim := cfg.EmailClaim
	if emailClaim == "" {
		emailClaim = "email"
	}
	ic := IssuerConfig{
		Issuer:       cfg.Issuer,
		JWKSURI:      cfg.JWKSURI,
		Audiences:    append([]string(nil), cfg.Audiences...),
		SubjectClaim: idClaim,
		EmailClaim:   &emailClaim,
	}
	return NewMulti([]IssuerConfig{ic}, cfg.PolicyClaims, cfg.Client, log)
}

// NewMulti constructs a Verifier trusting 1..N issuers (Contract 2).
func NewMulti(issuers []IssuerConfig, policyClaims []string, client *http.Client, log *slog.Logger) *Verifier {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if client == nil {
		client = &http.Client{
			Transport:     httpx.NewTransport(0),
			Timeout:       10 * time.Second,
			CheckRedirect: refuseRedirect,
		}
	} else if client.CheckRedirect == nil {
		c := *client
		c.CheckRedirect = refuseRedirect
		client = &c
	}
	v := &Verifier{
		issuers:  make([]*issuerState, 0, len(issuers)),
		byIssuer: make(map[string]*issuerState, len(issuers)),
		log:      log,
		now:      time.Now,
	}
	v.SetPolicyClaims(policyClaims)
	for _, ic := range issuers {
		if ic.SubjectClaim == "" {
			ic.SubjectClaim = "sub"
		}
		st := &issuerState{
			cfg:    ic,
			client: client,
			log:    log,
			now:    func() time.Time { return v.now() },
		}
		v.issuers = append(v.issuers, st)
		v.byIssuer[ic.Issuer] = st
	}
	return v
}

// SetPolicyClaims atomically replaces the logical JWT claim keys forwarded to AuthZEN.
func (v *Verifier) SetPolicyClaims(paths []string) {
	cp := append([]string(nil), paths...)
	v.policyClaims.Store(&cp)
}

// Ready reports whether JWKS has been fetched at least once for every configured issuer.
func (v *Verifier) Ready() bool {
	if len(v.issuers) == 0 {
		return false
	}
	for _, st := range v.issuers {
		if !st.ready.Load() {
			return false
		}
	}
	return true
}

// Run fetches JWKS for all issuers until each succeeds, then refreshes them periodically.
func (v *Verifier) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, st := range v.issuers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st.run(ctx)
		}()
	}
	wg.Wait()
}

// Refresh fetches JWKS for all configured issuers now. A failure keeps cached keys.
func (v *Verifier) Refresh(ctx context.Context) error {
	var errs []error
	for _, st := range v.issuers {
		if err := st.Refresh(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (st *issuerState) run(ctx context.Context) {
	backoff := time.Second
	for !st.ready.Load() {
		if err := st.Refresh(ctx); err != nil {
			st.log.Warn("jwks fetch failed", "issuer", st.cfg.Issuer, "err", err, "retry_in", backoff.String())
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
			if err := st.Refresh(ctx); err != nil {
				st.log.Warn("jwks refresh failed; keeping cached keys", "issuer", st.cfg.Issuer, "err", err)
			}
		}
	}
}

func (st *issuerState) Refresh(ctx context.Context) error {
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()
	return st.refresh(ctx)
}

func (st *issuerState) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	st.lastAttempt = st.now()
	keys, err := st.fetch(ctx)
	if err != nil {
		return err
	}
	st.keysMu.Lock()
	st.keys = keys
	st.keysMu.Unlock()
	st.ready.Store(true)
	return nil
}

func (st *issuerState) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	if st.cfg.JWKSURI != "" {
		return st.fetchJWKS(ctx, st.cfg.JWKSURI)
	}
	if st.discoveredJWKSURI != "" && st.now().Sub(st.discoveredAt) < discoveryTTL {
		keys, err := st.fetchJWKS(ctx, st.discoveredJWKSURI)
		if err == nil {
			return keys, nil
		}
		st.discoveredJWKSURI = ""
	}
	jwksURI, err := st.discoverJWKSURI(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := st.fetchJWKS(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	st.discoveredJWKSURI = jwksURI
	st.discoveredAt = st.now()
	return keys, nil
}

func (st *issuerState) fetchJWKS(ctx context.Context, jwksURI string) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	res, err := st.client.Do(req)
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

func (st *issuerState) discoverJWKSURI(ctx context.Context) (string, error) {
	issuerURL, err := url.Parse(st.cfg.Issuer)
	if err != nil || (issuerURL.Scheme != "http" && issuerURL.Scheme != "https") ||
		issuerURL.Host == "" || issuerURL.RawQuery != "" || issuerURL.ForceQuery ||
		issuerURL.Fragment != "" || strings.Contains(st.cfg.Issuer, "#") || issuerURL.User != nil {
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
		res, err := st.client.Do(req)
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
		if doc.Issuer != st.cfg.Issuer {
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

func (st *issuerState) lookup(kid string) (jose.JSONWebKey, bool) {
	st.keysMu.RLock()
	defer st.keysMu.RUnlock()
	k, ok := st.keys[kid]
	return k, ok
}

func (st *issuerState) key(ctx context.Context, kid string) (jose.JSONWebKey, bool) {
	if k, ok := st.lookup(kid); ok {
		return k, true
	}
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()
	if k, ok := st.lookup(kid); ok {
		return k, true
	}
	if st.now().Sub(st.lastAttempt) < refetchInterval {
		return jose.JSONWebKey{}, false
	}
	if err := st.refresh(context.WithoutCancel(ctx)); err != nil {
		st.log.WarnContext(ctx, "jwks refetch for unknown kid failed", "issuer", st.cfg.Issuer, "err", err)
	}
	return st.lookup(kid)
}

// Verify checks an Authorization header value across all trusted issuers and returns the operator.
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
	var unverified jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil || unverified.Issuer == "" {
		return nil, ErrInvalid
	}
	st, ok := v.byIssuer[unverified.Issuer]
	if !ok {
		return nil, ErrInvalid
	}

	key, ok := st.key(ctx, tok.Headers[0].KeyID)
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
		Issuer:      st.cfg.Issuer,
		AnyAudience: st.cfg.Audiences,
		Time:        v.now(),
	}, leeway)
	if errors.Is(err, jwt.ErrExpired) {
		return nil, ErrExpired
	}
	if err != nil {
		return nil, ErrInvalid
	}
	id, _ := ClaimLookup(all, st.cfg.SubjectClaim)
	idStr, _ := id.(string)
	if idStr == "" {
		return nil, ErrInvalid
	}
	email := extractEmail(all, st.cfg)
	client, _ := all["azp"].(string)
	if client == "" {
		client, _ = all["client_id"].(string)
	}
	return &Operator{
		ID:       idStr,
		Email:    email,
		Issuer:   reg.Issuer,
		ClientID: client,
		Claims:   extractPolicyClaims(all, v.policyClaims.Load(), st.cfg.PolicyClaims),
	}, nil
}

func extractEmail(all map[string]any, cfg IssuerConfig) string {
	emailKey := cfg.EffectiveEmailClaim()
	if emailKey == "" {
		return ""
	}
	val, ok := ClaimLookup(all, emailKey)
	if !ok {
		return ""
	}
	email, ok := val.(string)
	if !ok || strings.TrimSpace(email) == "" {
		return ""
	}
	if !cfg.TrustEmailClaim {
		if verKey := cfg.EffectiveEmailVerifiedClaim(); verKey != "" {
			if vv, exists := ClaimLookup(all, verKey); exists {
				if verified, isBool := vv.(bool); isBool && !verified {
					return ""
				}
			}
		}
	}
	return email
}

func extractPolicyClaims(all map[string]any, logicalPaths *[]string, issuerMap map[string]string) map[string]any {
	if logicalPaths == nil || len(*logicalPaths) == 0 {
		return nil
	}
	var out map[string]any
	for _, logical := range *logicalPaths {
		jwtKey := logical
		if mapped, ok := issuerMap[logical]; ok && mapped != "" {
			jwtKey = mapped
		}
		if val, ok := ClaimLookup(all, jwtKey); ok {
			if out == nil {
				out = make(map[string]any, len(*logicalPaths))
			}
			out[logical] = val
		}
	}
	return out
}

// ClaimLookup checks exact top-level claim key first (supporting Auth0 URI claims like
// "https://example.com/groups" and Cognito "cognito:groups"), falling back to dot-traversal
// for nested JSON objects (Level 3.1).
func ClaimLookup(claims map[string]any, path string) (any, bool) {
	if path == "" || claims == nil {
		return nil, false
	}
	if v, ok := claims[path]; ok {
		return v, true
	}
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
