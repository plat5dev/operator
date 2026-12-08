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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/metrics"
)

var (
	ErrMissing = errors.New("missing")
	ErrInvalid = errors.New("invalid")
	ErrExpired = errors.New("expired")
	// ErrNoKeys means JWKS has not yet been loaded for the token's matched issuer.
	ErrNoKeys = errors.New("no keys")
)

const (
	// DefaultMaxStaleTTL is the maximum age of cached JWKS before an unreachable
	// issuer fails closed with ErrNoKeys.
	DefaultMaxStaleTTL = 24 * time.Hour

	leeway          = 60 * time.Second
	refetchInterval = 30 * time.Second
	refreshInterval = 15 * time.Minute
	discoveryTTL    = time.Hour
	refreshTimeout  = 10 * time.Second
	maxJWKSBytes    = 1 << 20
	maxSubjectLen   = 256
)

var algorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

// Explicit non-access token JWT typ headers always rejected on operator gateway (S-1).
var forbiddenTyps = []string{
	"id_token",
	"secevent+jwt",
	"logout+jwt",
	"refresh+jwt",
}

// Config is the single-issuer configuration shorthand.
type Config struct {
	Issuer             string
	JWKSURI            string
	Audiences          []string
	IDClaim            string
	EmailClaim         string
	DisableEmail       bool
	EmailVerifiedClaim string
	TrustEmailClaim    bool
	AllowedTyp         []string
	PolicyClaims       []string
	MaxStaleTTL        time.Duration
	Client             *http.Client
	Metrics            *metrics.Registry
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
	cfg         IssuerConfig
	label       string
	client      *http.Client
	log         *slog.Logger
	now         func() time.Time
	maxStaleTTL func() time.Duration
	sleepFn     func(context.Context, time.Duration) bool

	refreshCount *metrics.Counter
	refreshDur   *metrics.Histogram

	ready atomic.Bool

	keysMu        sync.RWMutex
	keys          map[string]jose.JSONWebKey
	lastRefreshed time.Time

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
	maxStaleTTL  atomic.Int64
	policyClaims atomic.Pointer[[]string]
}

// New constructs a single-issuer Verifier.
func New(cfg Config, log *slog.Logger) *Verifier {
	idClaim := cfg.IDClaim
	if idClaim == "" {
		idClaim = "sub"
	}
	var emailClaimPtr *string
	if cfg.DisableEmail {
		empty := ""
		emailClaimPtr = &empty
	} else if cfg.EmailClaim != "" {
		ec := cfg.EmailClaim
		emailClaimPtr = &ec
	}
	ic := IssuerConfig{
		Issuer:             cfg.Issuer,
		JWKSURI:            cfg.JWKSURI,
		Audiences:          append([]string(nil), cfg.Audiences...),
		SubjectClaim:       idClaim,
		EmailClaim:         emailClaimPtr,
		EmailVerifiedClaim: cfg.EmailVerifiedClaim,
		TrustEmailClaim:    cfg.TrustEmailClaim,
		AllowedTyp:         append([]string(nil), cfg.AllowedTyp...),
	}
	v := NewMultiWithMetrics([]IssuerConfig{ic}, cfg.PolicyClaims, cfg.Client, cfg.Metrics, log)
	if cfg.MaxStaleTTL > 0 {
		v.SetMaxStaleTTL(cfg.MaxStaleTTL)
	}
	return v
}

// NewMulti constructs a Verifier trusting 1..N issuers (Contract 2).
func NewMulti(issuers []IssuerConfig, policyClaims []string, client *http.Client, log *slog.Logger) *Verifier {
	return NewMultiWithMetrics(issuers, policyClaims, client, nil, log)
}

// NewMultiWithMetrics constructs a Verifier trusting 1..N issuers and records
// JWKS refresh metrics on reg (when non-nil).
func NewMultiWithMetrics(issuers []IssuerConfig, policyClaims []string, client *http.Client, reg *metrics.Registry, log *slog.Logger) *Verifier {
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
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	refreshCount := reg.Counter("jwks_refresh_total",
		"JWKS refresh attempts by issuer, trigger (startup, background, unknown_kid), and result.",
		"issuer", "trigger", "result")
	refreshDur := reg.Histogram("jwks_refresh_duration_seconds",
		"Latency of JWKS discovery and fetch operations.",
		[]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}, "issuer")

	v := &Verifier{
		issuers:  make([]*issuerState, 0, len(issuers)),
		byIssuer: make(map[string]*issuerState, len(issuers)),
		log:      log,
		now:      time.Now,
	}
	v.maxStaleTTL.Store(int64(DefaultMaxStaleTTL))
	v.SetPolicyClaims(policyClaims)
	for _, ic := range issuers {
		if ic.SubjectClaim == "" {
			ic.SubjectClaim = "sub"
		}
		// Normalize AllowedTyp defensively in case caller constructed IssuerConfig directly.
		if len(ic.AllowedTyp) > 0 {
			normTyps := make([]string, 0, len(ic.AllowedTyp))
			for _, t := range ic.AllowedTyp {
				if nt := normalizeTyp(t); nt != "" {
					normTyps = append(normTyps, nt)
				}
			}
			ic.AllowedTyp = normTyps
		}
		label := ic.Name
		if label == "" {
			label = ic.Issuer
		}
		st := &issuerState{
			cfg:          ic,
			label:        label,
			client:       client,
			log:          log,
			now:          func() time.Time { return v.now() },
			maxStaleTTL:  func() time.Duration { return time.Duration(v.maxStaleTTL.Load()) },
			refreshCount: refreshCount,
			refreshDur:   refreshDur,
		}
		v.issuers = append(v.issuers, st)
		v.byIssuer[ic.Issuer] = st
	}
	return v
}

// SetMaxStaleTTL configures how long cached JWKS keys may continue to be used
// when an issuer's JWKS endpoint becomes unreachable before failing closed with
// ErrNoKeys. Non-positive durations reset to DefaultMaxStaleTTL (24h).
func (v *Verifier) SetMaxStaleTTL(d time.Duration) {
	if d <= 0 {
		d = DefaultMaxStaleTTL
	}
	v.maxStaleTTL.Store(int64(d))
}

// SetPolicyClaims atomically replaces the logical JWT claim keys forwarded to AuthZEN.
func (v *Verifier) SetPolicyClaims(paths []string) {
	cp := append([]string(nil), paths...)
	v.policyClaims.Store(&cp)
}

// Ready reports whether JWKS has been fetched and is within the max-stale TTL
// for every configured issuer.
func (v *Verifier) Ready() bool {
	if len(v.issuers) == 0 {
		return false
	}
	for _, st := range v.issuers {
		if !st.ready.Load() || !st.isFresh() {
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
		if err := st.RefreshWithTrigger(ctx, "startup"); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (st *issuerState) run(ctx context.Context) {
	backoff := time.Second
	for !st.ready.Load() {
		if err := st.RefreshWithTrigger(ctx, "startup"); err != nil {
			if ctx.Err() != nil {
				return
			}
			st.log.Warn("jwks fetch failed", "issuer", st.cfg.Issuer, "err", err, "retry_in", backoff.String())
			if !st.sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}
	lastFailed := false
	for {
		wait := st.nextRefreshWait(lastFailed)
		if !st.sleep(ctx, wait) {
			return
		}
		if err := st.RefreshWithTrigger(ctx, "background"); err != nil {
			lastFailed = true
			if ctx.Err() == nil {
				if !st.isFresh() {
					st.log.Warn("jwks refresh failed; cached keys exceeded max stale ttl, failing closed", "issuer", st.cfg.Issuer, "err", err)
				} else {
					st.log.Warn("jwks refresh failed; keeping cached keys", "issuer", st.cfg.Issuer, "err", err)
				}
			}
		} else {
			lastFailed = false
		}
	}
}

func (st *issuerState) sleep(ctx context.Context, d time.Duration) bool {
	if st.sleepFn != nil {
		return st.sleepFn(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (st *issuerState) effectiveMaxStaleTTL() time.Duration {
	if st.maxStaleTTL != nil {
		if configured := st.maxStaleTTL(); configured > 0 {
			return configured
		}
	}
	return DefaultMaxStaleTTL
}

// nextRefreshWait returns the delay before the next background JWKS refresh.
// Healthy refreshes run at min(refreshInterval, max(ttl/2, refetchInterval)) so
// short JWKS_MAX_STALE_TTL values (<= 15m) refresh before cached keys expire.
// Failed or stale refreshes retry on refetchInterval backoff.
func (st *issuerState) nextRefreshWait(lastFailed bool) time.Duration {
	if lastFailed || !st.isFresh() {
		return refetchInterval
	}
	ttl := st.effectiveMaxStaleTTL()
	return min(refreshInterval, max(ttl/2, refetchInterval))
}

func (st *issuerState) isFresh() bool {
	st.keysMu.RLock()
	refreshed := st.lastRefreshed
	st.keysMu.RUnlock()
	if refreshed.IsZero() {
		return false
	}
	return st.now().Sub(refreshed) <= st.effectiveMaxStaleTTL()
}

func (st *issuerState) Refresh(ctx context.Context) error {
	return st.RefreshWithTrigger(ctx, "background")
}

func (st *issuerState) RefreshWithTrigger(ctx context.Context, trigger string) error {
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()
	return st.refresh(ctx, trigger)
}

func (st *issuerState) refresh(ctx context.Context, trigger string) error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	st.lastAttempt = st.now()
	keys, err := st.fetch(ctx)
	dur := time.Since(start).Seconds()
	if st.refreshDur != nil {
		st.refreshDur.Observe(dur, st.label)
	}
	if err != nil {
		if st.refreshCount != nil {
			st.refreshCount.Inc(st.label, trigger, "error")
		}
		return err
	}
	if st.refreshCount != nil {
		st.refreshCount.Inc(st.label, trigger, "ok")
	}
	st.keysMu.Lock()
	st.keys = keys
	st.lastRefreshed = st.now()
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

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return raw, nil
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
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("jwks: status %d", res.StatusCode)
	}
	rawBody, err := readBounded(res.Body, maxJWKSBytes)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(rawBody, &set); err != nil {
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
			var rawBody []byte
			rawBody, err = readBounded(res.Body, maxJWKSBytes)
			if err == nil {
				err = json.Unmarshal(rawBody, &doc)
			}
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
	if err := st.refresh(context.WithoutCancel(ctx), "unknown_kid"); err != nil {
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
	// Check JWKS readiness and max-stale TTL per-issuer: one unready or stale secondary IdP
	// must not break token verification for an already-ready primary IdP, while a stale
	// issuer fails closed with ErrNoKeys.
	if !st.ready.Load() || !st.isFresh() {
		return nil, ErrNoKeys
	}

	// Enforce JWT typ header rules before cryptographic verification (S-1).
	typRaw, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	typ := normalizeTyp(typRaw)
	if slices.Contains(forbiddenTyps, typ) {
		return nil, ErrInvalid
	}
	if len(st.cfg.AllowedTyp) > 0 && !slices.Contains(st.cfg.AllowedTyp, typ) {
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
	// Reject OIDC ID tokens carrying a nonce unless explicitly typed as RFC 9068 at+jwt (S-1).
	if _, hasNonce := all["nonce"]; hasNonce && typ != "at+jwt" {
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
	id, _ := ClaimLookup(all, st.cfg.EffectiveSubjectClaim())
	idStr, ok := id.(string)
	if !ok {
		return nil, ErrInvalid
	}
	idStr = strings.TrimSpace(idStr)
	if !validSubject(idStr) {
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

func normalizeTyp(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "application/")
	return s
}

func validSubject(s string) bool {
	if s == "" || len(s) > maxSubjectLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// extractEmail reads the configured email claim and fails CLOSED unless
// email_verified === true (or trust_email_claim is explicitly enabled).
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
	if !ok {
		return ""
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return ""
	}
	if !cfg.TrustEmailClaim {
		verKey := cfg.EffectiveEmailVerifiedClaim()
		vv, exists := ClaimLookup(all, verKey)
		if !exists {
			return ""
		}
		verified, isBool := vv.(bool)
		if !isBool || !verified {
			return ""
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
// for nested JSON objects.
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
