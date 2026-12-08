package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/gateway"
	"github.com/plat5dev/operator/internal/routes"
)

// config is the gateway's environment. Contract: docs/reference/env.md.
type config struct {
	Port                  string
	InternalPort          string
	ConfigFile            string
	ControlPlaneURL       string
	AuthorizerMode        string
	AuthorizerURL         string
	AuthorizerTimeout     time.Duration
	AuthorizerToken       string
	AuthorizerAuthScheme  string
	IdentityURL           string
	IdentityInternalURL   string
	OperatorAuditURL      string
	Plat5AuditURL         string
	Plat5AuditInternalURL string
	Issuers               []auth.IssuerConfig
	AllowedOrigins        []string
	TrustedProxies        []netip.Prefix
	UpstreamTimeout       time.Duration
	JWKSMaxStaleTTL       time.Duration
	// AuditURL is operator-audit's internal base URL. Empty when AUDIT_MODE=off.
	AuditURL string
	// Signer signs outgoing upstream requests when OPERATOR_UPSTREAM_SIGNING_KEY is set.
	Signer *gateway.Signer
}

func (c config) overrides() routes.Overrides {
	return routes.Overrides{
		ControlPlaneURL:       c.ControlPlaneURL,
		AuthorizerMode:        c.AuthorizerMode,
		AuthorizerURL:         c.AuthorizerURL,
		AuthorizerTimeout:     c.AuthorizerTimeout,
		AuthorizerToken:       c.AuthorizerToken,
		IdentityURL:           c.IdentityURL,
		IdentityInternalURL:   c.IdentityInternalURL,
		OperatorAuditURL:      c.OperatorAuditURL,
		AuditInternalURL:      c.AuditURL,
		Plat5AuditURL:         c.Plat5AuditURL,
		Plat5AuditInternalURL: c.Plat5AuditInternalURL,
	}
}

var singleIssuerEnvVars = []string{
	"AUTH_ISSUER",
	"AUTH_JWKS_URI",
	"AUTH_ALLOWED_AUDIENCES",
	"AUTH_OPERATOR_ID_CLAIM",
	"AUTH_OPERATOR_EMAIL_CLAIM",
	"AUTH_OPERATOR_TRUST_EMAIL_CLAIM",
	"AUTH_OPERATOR_ALLOWED_TYP",
}

func loadConfig(getenv func(string) string) (config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := config{
		Port:                  get("PORT", "5004"),
		InternalPort:          get("INTERNAL_PORT", "8004"),
		ConfigFile:            get("CONFIG_FILE", "operator.yml"),
		ControlPlaneURL:       strings.TrimRight(get("CONTROL_PLANE_URL", ""), "/"),
		AuthorizerMode:        get("AUTHORIZER_MODE", ""),
		AuthorizerURL:         strings.TrimRight(get("AUTHORIZER_URL", ""), "/"),
		AuthorizerToken:       strings.TrimSpace(getenv("AUTHORIZER_TOKEN")),
		IdentityURL:           strings.TrimRight(get("IDENTITY_URL", ""), "/"),
		IdentityInternalURL:   strings.TrimRight(get("IDENTITY_INTERNAL_URL", ""), "/"),
		OperatorAuditURL:      strings.TrimRight(get("OPERATOR_AUDIT_URL", ""), "/"),
		Plat5AuditURL:         strings.TrimRight(get("PLAT5_AUDIT_URL", ""), "/"),
		Plat5AuditInternalURL: strings.TrimRight(get("PLAT5_AUDIT_INTERNAL_URL", ""), "/"),
	}
	var errs []error

	// Multi-issuer IDP_CONFIG_FILE (Contract 2) vs single-issuer AUTH_* env shorthand.
	idpFile := strings.TrimSpace(getenv("IDP_CONFIG_FILE"))
	if idpFile != "" {
		var conflicts []string
		for _, k := range singleIssuerEnvVars {
			if strings.TrimSpace(getenv(k)) != "" {
				conflicts = append(conflicts, k)
			}
		}
		if len(conflicts) > 0 {
			errs = append(errs, fmt.Errorf("IDP_CONFIG_FILE cannot be combined with %s", strings.Join(conflicts, ", ")))
		} else {
			issuers, err := auth.LoadIDPConfigFile(idpFile)
			if err != nil {
				errs = append(errs, err)
			} else {
				c.Issuers = issuers
			}
		}
	} else {
		issuer := get("AUTH_ISSUER", "")
		jwksURI := get("AUTH_JWKS_URI", "")
		audiences := list(getenv("AUTH_ALLOWED_AUDIENCES"))
		idClaim := get("AUTH_OPERATOR_ID_CLAIM", "sub")
		rawEmailClaim := strings.TrimSpace(getenv("AUTH_OPERATOR_EMAIL_CLAIM"))
		var emailClaim string
		switch strings.ToLower(rawEmailClaim) {
		case "":
			emailClaim = "email"
		case "off":
			emailClaim = ""
		default:
			emailClaim = rawEmailClaim
		}
		var trustEmail bool
		if rawTrust := strings.ToLower(strings.TrimSpace(getenv("AUTH_OPERATOR_TRUST_EMAIL_CLAIM"))); rawTrust != "" {
			switch rawTrust {
			case "true", "1":
				trustEmail = true
			case "false", "0":
				trustEmail = false
			default:
				errs = append(errs, fmt.Errorf("AUTH_OPERATOR_TRUST_EMAIL_CLAIM=%q: want true or false", rawTrust))
			}
		}
		allowedTyp := list(getenv("AUTH_OPERATOR_ALLOWED_TYP"))
		if issuer == "" {
			errs = append(errs, errors.New("AUTH_ISSUER (or IDP_CONFIG_FILE) is required"))
		} else {
			ic := auth.IssuerConfig{
				Issuer:          issuer,
				JWKSURI:         jwksURI,
				Audiences:       audiences,
				SubjectClaim:    idClaim,
				EmailClaim:      &emailClaim,
				TrustEmailClaim: trustEmail,
				AllowedTyp:      allowedTyp,
			}
			norm, err := auth.ValidateIssuerConfig(ic, "AUTH")
			if err != nil {
				errs = append(errs, err)
			} else {
				c.Issuers = []auth.IssuerConfig{norm}
			}
		}
	}

	pPub, errPub := strconv.Atoi(c.Port)
	if errPub != nil || pPub < 1 || pPub > 65535 {
		errs = append(errs, errors.New("PORT must be a port number"))
	} else {
		c.Port = strconv.Itoa(pPub)
	}
	pInt, errInt := strconv.Atoi(c.InternalPort)
	if errInt != nil || pInt < 1 || pInt > 65535 {
		errs = append(errs, errors.New("INTERNAL_PORT must be a port number"))
	} else {
		c.InternalPort = strconv.Itoa(pInt)
	}
	if errPub == nil && errInt == nil && pPub == pInt {
		errs = append(errs, fmt.Errorf("PORT (%d) and INTERNAL_PORT (%d) must differ", pPub, pInt))
	}

	authzTimeout := routes.DefaultAuthzTimeout
	if rawAuthzTimeout := strings.TrimSpace(getenv("AUTHORIZER_TIMEOUT")); rawAuthzTimeout != "" {
		d, err := parseAuthorizerTimeout(rawAuthzTimeout)
		if err != nil {
			errs = append(errs, fmt.Errorf("AUTHORIZER_TIMEOUT: %w", err))
		} else {
			authzTimeout = d
		}
	}
	c.AuthorizerTimeout = authzTimeout

	rawAuthScheme := getenv("AUTHORIZER_AUTH_SCHEME")
	if strings.ContainsAny(rawAuthScheme, "\r\n") {
		errs = append(errs, errors.New("AUTHORIZER_AUTH_SCHEME must not contain CR or LF characters"))
	} else if trimmed := strings.TrimSpace(rawAuthScheme); trimmed == "" {
		c.AuthorizerAuthScheme = authorizer.DefaultAuthScheme
	} else if !authorizer.ValidAuthScheme(trimmed) {
		errs = append(errs, fmt.Errorf("AUTHORIZER_AUTH_SCHEME=%q must be a valid RFC 7235 auth-scheme token (e.g. Bearer or basic)", trimmed))
	} else {
		c.AuthorizerAuthScheme = trimmed
	}

	timeout, err := time.ParseDuration(get("UPSTREAM_TIMEOUT", "30s"))
	if err != nil || timeout <= 0 {
		errs = append(errs, errors.New("UPSTREAM_TIMEOUT must be a positive duration such as 30s"))
	}
	c.UpstreamTimeout = timeout

	jwksMaxStale, err := time.ParseDuration(get("JWKS_MAX_STALE_TTL", auth.DefaultMaxStaleTTL.String()))
	if err != nil || jwksMaxStale <= 0 {
		errs = append(errs, errors.New("JWKS_MAX_STALE_TTL must be a positive duration such as 24h"))
	}
	c.JWKSMaxStaleTTL = jwksMaxStale

	for _, o := range list(getenv("CORS_ALLOWED_ORIGINS")) {
		origin, err := parseOrigin(o)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.AllowedOrigins = append(c.AllowedOrigins, origin)
	}
	trusted, err := gateway.ParseTrustedProxies(getenv("TRUSTED_PROXIES"))
	if err != nil {
		errs = append(errs, err)
	} else {
		c.TrustedProxies = trusted
	}

	for name, raw := range map[string]string{
		"IDENTITY_URL":             c.IdentityURL,
		"IDENTITY_INTERNAL_URL":    c.IdentityInternalURL,
		"OPERATOR_AUDIT_URL":       c.OperatorAuditURL,
		"PLAT5_AUDIT_URL":          c.Plat5AuditURL,
		"PLAT5_AUDIT_INTERNAL_URL": c.Plat5AuditInternalURL,
	} {
		if raw != "" {
			if u, err := url.Parse(raw); err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
				u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
				errs = append(errs, fmt.Errorf("%s must be an http or https URL", name))
			}
		}
	}

	// Contract 3: AUDIT_MODE (sync | off, default sync).
	switch get("AUDIT_MODE", "sync") {
	case "sync":
		c.AuditURL = strings.TrimRight(get("AUDIT_URL", ""), "/")
		if u, err := url.Parse(c.AuditURL); c.AuditURL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
			u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			errs = append(errs, errors.New("AUDIT_URL must be an http or https URL unless AUDIT_MODE=off"))
		}
	case "off":
		c.AuditURL = ""
	default:
		errs = append(errs, errors.New(`AUDIT_MODE must be "sync" or "off"`))
	}

	// Plane-separated operator signing key (S-2).
	signingKey := get("OPERATOR_UPSTREAM_SIGNING_KEY", "")
	signingKID := get("OPERATOR_UPSTREAM_SIGNING_KEY_ID", "")
	switch {
	case signingKey != "":
		s, err := gateway.NewSignerFromSeed(signingKey, signingKID)
		if err != nil {
			errs = append(errs, err)
		} else {
			c.Signer = s
		}
	case signingKID != "":
		errs = append(errs, errors.New("OPERATOR_UPSTREAM_SIGNING_KEY_ID cannot be set without OPERATOR_UPSTREAM_SIGNING_KEY"))
	}
	return c, errors.Join(errs...)
}

func loadHealthcheckPort(getenv func(string) string) (int, error) {
	raw := strings.TrimSpace(getenv("INTERNAL_PORT"))
	if raw == "" {
		raw = "8004"
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("INTERNAL_PORT %q must be a port number", raw)
	}
	return p, nil
}

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const maxTimeoutDurationMs = int64(36_500) * 86_400 * 1000 // 36500d, safely inside int64 ns

// parseAuthorizerTimeout parses a positive duration with unit ms, s, m, h, or d
// (e.g. 500ms, 2s, 1m, 1h, 1d), rejecting zero, negative, leading zeros, invalid
// units, and values exceeding 36500d (matching gateway and identity).
func parseAuthorizerTimeout(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	var numPart string
	var multMs int64
	switch {
	case strings.HasSuffix(s, "ms"):
		numPart = s[:len(s)-2]
		multMs = 1
	case strings.HasSuffix(s, "s"):
		numPart = s[:len(s)-1]
		multMs = 1_000
	case strings.HasSuffix(s, "m"):
		numPart = s[:len(s)-1]
		multMs = 60_000
	case strings.HasSuffix(s, "h"):
		numPart = s[:len(s)-1]
		multMs = 3_600_000
	case strings.HasSuffix(s, "d"):
		numPart = s[:len(s)-1]
		multMs = 86_400_000
	default:
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	if len(numPart) == 0 || numPart[0] < '1' || numPart[0] > '9' {
		return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
	}
	for i := 1; i < len(numPart); i++ {
		if numPart[i] < '0' || numPart[i] > '9' {
			return 0, fmt.Errorf("%q is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d", raw)
		}
	}
	n, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || n <= 0 || n > maxTimeoutDurationMs/multMs {
		return 0, fmt.Errorf("%q exceeds maximum duration (36500d)", raw)
	}
	return time.Duration(n*multMs) * time.Millisecond, nil
}

// parseOrigin accepts scheme://host[:port] only. No wildcard.
func parseOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.Contains(u.Host, "*") {
		return "", fmt.Errorf("CORS_ALLOWED_ORIGINS: %q is not scheme://host[:port]", s)
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}
