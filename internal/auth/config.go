package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ClaimKeyRe matches valid JWT claim keys (Level 3.1: supports Auth0 URI claims and Cognito keys).
var ClaimKeyRe = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

// IssuerConfig configures one trusted OIDC / JWT issuer (matches plat5/schema/idp_auth.json).
type IssuerConfig struct {
	Name               string            `yaml:"name" json:"name"`
	Issuer             string            `yaml:"issuer" json:"issuer"`
	JWKSURI            string            `yaml:"jwks_uri" json:"jwks_uri"`
	Audiences          []string          `yaml:"audiences" json:"audiences"`
	SubjectClaim       string            `yaml:"subject_claim" json:"subject_claim"`
	NameClaims         []string          `yaml:"name_claims" json:"name_claims"`
	EmailClaim         *string           `yaml:"email_claim" json:"email_claim"`
	EmailVerifiedClaim *string           `yaml:"email_verified_claim" json:"email_verified_claim"`
	TrustEmailClaim    bool              `yaml:"trust_email_claim" json:"trust_email_claim"`
	ScopeClaim         string            `yaml:"scope_claim" json:"scope_claim"`
	PolicyClaims       map[string]string `yaml:"policy_claims" json:"policy_claims"`
}

// EffectiveEmailClaim returns the configured email claim key ("email" when omitted, "" when disabled).
func (c IssuerConfig) EffectiveEmailClaim() string {
	if c.EmailClaim == nil {
		return "email"
	}
	return *c.EmailClaim
}

// EffectiveEmailVerifiedClaim returns the configured email_verified claim key ("email_verified" when omitted).
func (c IssuerConfig) EffectiveEmailVerifiedClaim() string {
	if c.EmailVerifiedClaim == nil {
		return "email_verified"
	}
	return *c.EmailVerifiedClaim
}

type rawIDPFile struct {
	Issuers []IssuerConfig `yaml:"issuers" json:"issuers"`
}

// LoadIDPConfigFile reads and validates a multi-issuer YAML or JSON file (IDP_CONFIG_FILE).
func LoadIDPConfigFile(path string) ([]IssuerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("IDP_CONFIG_FILE: %w", err)
	}
	issuers, err := ParseIDPConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("IDP_CONFIG_FILE (%s): %w", path, err)
	}
	return issuers, nil
}

// ParseIDPConfig parses and validates a YAML/JSON multi-issuer document matching idp_auth.json.
func ParseIDPConfig(raw []byte) ([]IssuerConfig, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("file is empty; issuers list is required")
	}
	var doc rawIDPFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(doc.Issuers) == 0 {
		return nil, errors.New("issuers must be a non-empty list")
	}
	seen := make(map[string]bool, len(doc.Issuers))
	out := make([]IssuerConfig, 0, len(doc.Issuers))
	for i, ic := range doc.Issuers {
		norm, err := ValidateIssuerConfig(ic, fmt.Sprintf("issuers[%d]", i))
		if err != nil {
			return nil, err
		}
		if seen[norm.Issuer] {
			return nil, fmt.Errorf("issuers[%d].issuer: duplicate issuer %q", i, norm.Issuer)
		}
		seen[norm.Issuer] = true
		out = append(out, norm)
	}
	return out, nil
}

// ValidateIssuerConfig validates and normalizes a single IssuerConfig.
func ValidateIssuerConfig(ic IssuerConfig, ctx string) (IssuerConfig, error) {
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
	if ic.EmailVerifiedClaim != nil {
		v := strings.TrimSpace(*ic.EmailVerifiedClaim)
		if v != "" && !ClaimKeyRe.MatchString(v) {
			return ic, fmt.Errorf("%s.email_verified_claim: invalid claim key %q", ctx, v)
		}
		ic.EmailVerifiedClaim = &v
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
