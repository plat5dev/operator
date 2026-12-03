package auth

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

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

// ValidateIssuerConfig validates and normalizes a single IssuerConfig
// (used both for single-issuer AUTH_* env shorthand and post-parse normalization).
func ValidateIssuerConfig(ic IssuerConfig, ctx string) (IssuerConfig, error) {
	ic.Name = strings.TrimSpace(ic.Name)
	ic.Issuer = strings.TrimSpace(ic.Issuer)
	ic.JWKSURI = strings.TrimSpace(ic.JWKSURI)
	if ic.Issuer == "" {
		return ic, fmt.Errorf("%s.issuer is required", ctx)
	}
	u, err := url.Parse(ic.Issuer)
	hasForbidden := u != nil && (u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(ic.Issuer, "#") || u.User != nil)
	if ic.JWKSURI == "" {
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || hasForbidden {
			return ic, fmt.Errorf("%s.issuer must be an http or https URL with no query, fragment, or userinfo when jwks_uri is unset", ctx)
		}
	} else if err == nil && hasForbidden {
		return ic, fmt.Errorf("%s.issuer must not contain query, fragment, or userinfo", ctx)
	}
	if ic.JWKSURI != "" {
		if ju, err := url.Parse(ic.JWKSURI); err != nil || (ju.Scheme != "http" && ju.Scheme != "https") || ju.Host == "" ||
			ju.Fragment != "" || strings.Contains(ic.JWKSURI, "#") || ju.User != nil {
			return ic, fmt.Errorf("%s.jwks_uri must be an http or https URL", ctx)
		}
	}
	if len(ic.Audiences) == 0 {
		return ic, fmt.Errorf("%s.audiences must be a non-empty list", ctx)
	}
	auds := make([]string, 0, len(ic.Audiences))
	for j, a := range ic.Audiences {
		a = strings.TrimSpace(a)
		if a == "" {
			return ic, fmt.Errorf("%s.audiences[%d] must be non-empty", ctx, j)
		}
		if a == "*" {
			return ic, fmt.Errorf(`%s.audiences[%d]: wildcard audience "*" is forbidden`, ctx, j)
		}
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
	if len(ic.AllowedTyp) > 0 {
		seen := make(map[string]bool, len(ic.AllowedTyp))
		typs := make([]string, 0, len(ic.AllowedTyp))
		for j, rawTyp := range ic.AllowedTyp {
			norm := normalizeTyp(rawTyp)
			if norm == "" {
				return ic, fmt.Errorf("%s.allowed_typ[%d] must be non-empty", ctx, j)
			}
			if seen[norm] {
				return ic, fmt.Errorf("%s.allowed_typ[%d]: duplicate token type %q", ctx, j, rawTyp)
			}
			seen[norm] = true
			typs = append(typs, norm)
		}
		ic.AllowedTyp = typs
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
