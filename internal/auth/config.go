package auth

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	plat5cfg "github.com/plat5dev/plat5/pkg/config"
	plat5auth "github.com/plat5dev/plat5/pkg/config/auth"
)

// ClaimKeyRe matches valid JWT claim keys (supports Auth0 URI claims and Cognito keys).
var ClaimKeyRe = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

// IssuerConfig is the canonical multi-issuer OIDC/JWT issuer configuration
// from github.com/plat5dev/plat5/pkg/config/auth (matching idp_auth.json).
type IssuerConfig = plat5auth.IDPIssuer

// LoadIDPConfigFile reads, parses, and validates a multi-issuer YAML or JSON
// IDP_CONFIG_FILE using the canonical Plat5 config/auth contract parser.
func LoadIDPConfigFile(path string) ([]IssuerConfig, error) {
	cfg, err := plat5auth.LoadIDPConfigFile(path)
	if err != nil {
		return nil, fmt.Errorf("IDP_CONFIG_FILE: %w", err)
	}
	return normalizeIssuers(cfg.Issuers)
}

// ParseIDPConfig parses and validates a YAML/JSON multi-issuer document matching idp_auth.json.
func ParseIDPConfig(raw []byte) ([]IssuerConfig, error) {
	cfg, errs, err := plat5auth.ParseIDPConfig(raw)
	if err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return nil, errors.New(plat5cfg.JoinFieldErrors(errs))
	}
	return normalizeIssuers(cfg.Issuers)
}

func normalizeIssuers(in []IssuerConfig) ([]IssuerConfig, error) {
	out := make([]IssuerConfig, 0, len(in))
	for i, ic := range in {
		norm, err := ValidateIssuerConfig(ic, fmt.Sprintf("issuers[%d]", i))
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return out, nil
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateStrictHTTPURL(raw string, allowQuery bool) error {
	var rest string
	switch {
	case strings.HasPrefix(raw, "https://"):
		rest = raw[len("https://"):]
	case strings.HasPrefix(raw, "http://"):
		rest = raw[len("http://"):]
	default:
		return errors.New("must be an http:// or https:// URL")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("must not contain whitespace or control characters")
		}
	}
	if rest == "" || rest[0] == '/' || rest[0] == '?' || rest[0] == '#' {
		return errors.New("must include a non-empty host")
	}
	if strings.ContainsRune(raw, '\\') {
		return errors.New("must not contain backslashes")
	}
	if strings.ContainsRune(raw, '#') {
		return errors.New("must not contain a fragment")
	}
	if !allowQuery && strings.ContainsRune(raw, '?') {
		return errors.New("must not contain a query string")
	}
	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authority = rest[:idx]
	}
	if strings.ContainsRune(authority, '@') {
		return errors.New("must not contain userinfo")
	}
	if strings.HasSuffix(authority, ":") {
		return errors.New("must not contain an empty port")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Hostname() == "" {
		return errors.New("must be an http:// or https:// URL with a non-empty host")
	}
	if u.User != nil {
		return errors.New("must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("must not contain a fragment")
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return errors.New("must not contain a query string")
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", portStr)
		}
	}
	return nil
}

// ValidateIssuerConfig validates and normalizes a single IssuerConfig
// (used both for single-issuer AUTH_* env shorthand and post-parse normalization).
func ValidateIssuerConfig(ic IssuerConfig, ctx string) (IssuerConfig, error) {
	ic.Name = strings.TrimSpace(ic.Name)
	ic.Issuer = strings.TrimSpace(ic.Issuer)
	ic.JWKSURI = strings.TrimSpace(ic.JWKSURI)
	if ic.Issuer == "" {
		return ic, fmt.Errorf("%s.issuer is required", ctx)
	}
	if ic.JWKSURI == "" || strings.Contains(ic.Issuer, "://") {
		if err := validateStrictHTTPURL(ic.Issuer, false); err != nil {
			return ic, fmt.Errorf("%s.issuer: %w", ctx, err)
		}
	} else {
		for _, r := range ic.Issuer {
			if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
				return ic, fmt.Errorf("%s.issuer must not contain whitespace or control characters", ctx)
			}
		}
		if strings.ContainsAny(ic.Issuer, "?#") {
			return ic, fmt.Errorf("%s.issuer must not contain query or fragment", ctx)
		}
		if u, err := url.Parse(ic.Issuer); err == nil && (u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil) {
			return ic, fmt.Errorf("%s.issuer must not contain query, fragment, or userinfo", ctx)
		}
	}
	if ic.JWKSURI != "" {
		if err := validateStrictHTTPURL(ic.JWKSURI, true); err != nil {
			return ic, fmt.Errorf("%s.jwks_uri: %w", ctx, err)
		}
	}
	if len(ic.Audiences) == 0 || len(ic.Audiences) > 16 {
		return ic, fmt.Errorf("%s.audiences must contain between 1 and 16 entries", ctx)
	}
	seenAud := make(map[string]bool, len(ic.Audiences))
	auds := make([]string, 0, len(ic.Audiences))
	for j, rawAud := range ic.Audiences {
		a := strings.TrimSpace(rawAud)
		if a == "" || len(rawAud) > 256 {
			return ic, fmt.Errorf("%s.audiences[%d] must be 1..256 non-whitespace characters", ctx, j)
		}
		if a == "*" {
			return ic, fmt.Errorf(`%s.audiences[%d]: wildcard audience "*" is forbidden`, ctx, j)
		}
		if seenAud[a] {
			return ic, fmt.Errorf("%s.audiences[%d]: duplicate audience %q", ctx, j, a)
		}
		seenAud[a] = true
		auds = append(auds, a)
	}
	ic.Audiences = auds

	ic.SubjectClaim = strings.TrimSpace(ic.SubjectClaim)
	if ic.SubjectClaim == "" {
		ic.SubjectClaim = "sub"
	}
	if !ClaimKeyRe.MatchString(ic.SubjectClaim) {
		return ic, fmt.Errorf("%s.subject_claim: invalid claim key %q", ctx, ic.SubjectClaim)
	}
	if len(ic.NameClaims) > 16 {
		return ic, fmt.Errorf("%s.name_claims allows at most 16 entries", ctx)
	}
	if len(ic.NameClaims) > 0 {
		seenName := make(map[string]bool, len(ic.NameClaims))
		normNames := make([]string, 0, len(ic.NameClaims))
		for j, rawName := range ic.NameClaims {
			nc := strings.TrimSpace(rawName)
			if !ClaimKeyRe.MatchString(nc) {
				return ic, fmt.Errorf("%s.name_claims[%d]: invalid claim key %q", ctx, j, rawName)
			}
			if seenName[nc] {
				return ic, fmt.Errorf("%s.name_claims[%d]: duplicate claim key %q", ctx, j, nc)
			}
			seenName[nc] = true
			normNames = append(normNames, nc)
		}
		ic.NameClaims = normNames
	}
	if ic.EmailClaim != nil {
		v := strings.TrimSpace(*ic.EmailClaim)
		if v != "" && !ClaimKeyRe.MatchString(v) {
			return ic, fmt.Errorf("%s.email_claim: invalid claim key %q", ctx, v)
		}
		ic.EmailClaim = &v
	}
	ic.EmailVerifiedClaim = strings.TrimSpace(ic.EmailVerifiedClaim)
	if ic.EmailVerifiedClaim != "" && !ClaimKeyRe.MatchString(ic.EmailVerifiedClaim) {
		return ic, fmt.Errorf("%s.email_verified_claim: invalid claim key %q", ctx, ic.EmailVerifiedClaim)
	}
	ic.ScopeClaim = strings.TrimSpace(ic.ScopeClaim)
	if ic.ScopeClaim != "" && !ClaimKeyRe.MatchString(ic.ScopeClaim) {
		return ic, fmt.Errorf("%s.scope_claim: invalid claim key %q", ctx, ic.ScopeClaim)
	}
	if ic.AllowedTyp != nil {
		if len(ic.AllowedTyp) == 0 || len(ic.AllowedTyp) > 16 {
			return ic, fmt.Errorf("%s.allowed_typ must contain between 1 and 16 entries", ctx)
		}
		seen := make(map[string]bool, len(ic.AllowedTyp))
		typs := make([]string, 0, len(ic.AllowedTyp))
		for j, rawTyp := range ic.AllowedTyp {
			trimmed := strings.TrimSpace(rawTyp)
			if len(rawTyp) > 64 || trimmed == "" || !isPrintableASCII(trimmed) {
				return ic, fmt.Errorf("%s.allowed_typ[%d] must be 1..64 visible printable ASCII characters", ctx, j)
			}
			norm := normalizeTyp(trimmed)
			if norm == "" {
				return ic, fmt.Errorf("%s.allowed_typ[%d] must not be empty after stripping application/ prefix", ctx, j)
			}
			if seen[norm] {
				return ic, fmt.Errorf("%s.allowed_typ[%d]: duplicate token type %q", ctx, j, rawTyp)
			}
			seen[norm] = true
			typs = append(typs, norm)
		}
		ic.AllowedTyp = typs
	}
	if len(ic.PolicyClaims) > 32 {
		return ic, fmt.Errorf("%s.policy_claims allows at most 32 mappings", ctx)
	}
	if len(ic.PolicyClaims) > 0 {
		normMap := make(map[string]string, len(ic.PolicyClaims))
		for logical, jwtKey := range ic.PolicyClaims {
			logical = strings.TrimSpace(logical)
			jwtKey = strings.TrimSpace(jwtKey)
			if !ClaimKeyRe.MatchString(logical) || !ClaimKeyRe.MatchString(jwtKey) {
				return ic, fmt.Errorf("%s.policy_claims: invalid claim mapping %q -> %q", ctx, logical, jwtKey)
			}
			normMap[logical] = jwtKey
		}
		ic.PolicyClaims = normMap
	}
	return ic, nil
}
