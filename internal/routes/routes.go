// Package routes loads portable operator.yml, merges Plat5 control-plane service/route
// discovery (GET /internal/services) with service self-description manifests (GET /internal/routes),
// and enforces default-closed routing for /services/{service}/{path...} requests.
// Contract: docs/reference/config.md.
package routes

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	AuthorizerModeAuthZEN  = "authzen"
	AuthorizerModeDisabled = "disabled"
	DefaultAuthzTimeout    = 2 * time.Second
	maxPolicyClaims        = 32
	maxConfigFileBytes     = 1 << 20 // 1 MiB
)

// Overrides supplies deployment/env wiring layered onto portable operator.yml (Contract 3).
type Overrides struct {
	ControlPlaneURL       string
	AuthorizerMode        string
	AuthorizerURL         string
	AuthorizerTimeout     time.Duration
	AuthorizerToken       string
	IdentityURL           string
	IdentityInternalURL   string
	OperatorAuditURL      string
	AuditInternalURL      string
	Plat5AuditURL         string
	Plat5AuditInternalURL string
}

// Config is the validated portable operator.yml + deployment env overrides.
type Config struct {
	ControlPlaneURL string
	Services        map[string]*Service
	Authorizer      AuthorizerConfig
	PolicyClaims    []string
}

// AuthorizerConfig is the resolved authorizer configuration.
// Portable operator.yml declares Mode; URL/Timeout/Token come strictly from env.
type AuthorizerConfig struct {
	Mode    string
	URL     string
	Timeout time.Duration
	Token   string
}

// Service is one explicit service entry in operator.yml or synthesized from core-service env overrides.
type Service struct {
	Name                string
	Target              *url.URL
	InternalURL         *url.URL
	ConnectTimeout      time.Duration
	Timeout             time.Duration
	AllowUnlistedRoutes bool
	Routes              []*Route
}

var (
	// Unified service_name: ^[a-z][a-z0-9-]{0,63}$
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	// Unified permissive claim key regex: supports Auth0 URI claims & Cognito keys.
	claimRe = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)
)

type rawFile struct {
	Services     map[string]*rawService `yaml:"services"`
	Authorizer   *rawAuthorizer         `yaml:"authorizer"`
	PolicyClaims []string               `yaml:"policy_claims"`
}

type rawService struct {
	URL                 string   `yaml:"url"`
	InternalURL         string   `yaml:"internal_url"`
	Timeout             string   `yaml:"timeout"`
	AllowUnlistedRoutes bool     `yaml:"allow_unlisted_routes"`
	Routes              []*Route `yaml:"routes"`
}

type rawAuthorizer struct {
	Mode string `yaml:"mode"`
}

// Load reads path (bounded to 1 MiB) and parses it with overrides.
func Load(path string, ov Overrides) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("%s: exceeds maximum size of %d bytes", path, maxConfigFileBytes)
	}
	cfg, err := Parse(data, ov)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes a single-document YAML operator.yml and applies deployment overrides.
func Parse(data []byte, ov Overrides) (*Config, error) {
	var file rawFile
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		// Reject multi-document YAML (--- ... ---) which could silently drop trailing sections.
		var extra any
		if err := dec.Decode(&extra); err == nil {
			return nil, errors.New("multi-document YAML is not supported")
		} else if !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	authzTimeout := ov.AuthorizerTimeout
	if authzTimeout <= 0 {
		authzTimeout = DefaultAuthzTimeout
	}

	cfg := &Config{
		Services: map[string]*Service{},
		Authorizer: AuthorizerConfig{
			Mode:    AuthorizerModeAuthZEN,
			URL:     strings.TrimSpace(ov.AuthorizerURL),
			Timeout: authzTimeout,
			Token:   ov.AuthorizerToken,
		},
	}

	if ov.ControlPlaneURL != "" {
		u, err := parseBaseURL(strings.TrimSpace(ov.ControlPlaneURL))
		if err != nil {
			return nil, fmt.Errorf("CONTROL_PLANE_URL: %w", err)
		}
		cfg.ControlPlaneURL = strings.TrimRight(u.String(), "/")
	}

	if file.Authorizer != nil {
		if m := strings.TrimSpace(file.Authorizer.Mode); m != "" {
			cfg.Authorizer.Mode = m
		}
	}
	if ov.AuthorizerMode != "" {
		cfg.Authorizer.Mode = strings.TrimSpace(ov.AuthorizerMode)
	}
	switch cfg.Authorizer.Mode {
	case AuthorizerModeAuthZEN:
		if cfg.Authorizer.URL == "" {
			return nil, errors.New("AUTHORIZER_URL is required when authorizer.mode is authzen")
		}
		u, err := parseBaseURL(cfg.Authorizer.URL)
		if err != nil {
			return nil, fmt.Errorf("AUTHORIZER_URL: %w", err)
		}
		cfg.Authorizer.URL = strings.TrimRight(u.String(), "/")
	case AuthorizerModeDisabled:
		if cfg.Authorizer.URL != "" {
			if _, err := parseBaseURL(cfg.Authorizer.URL); err != nil {
				return nil, fmt.Errorf("AUTHORIZER_URL: %w", err)
			}
		}
	default:
		return nil, fmt.Errorf("authorizer.mode: must be %q or %q", AuthorizerModeAuthZEN, AuthorizerModeDisabled)
	}

	if len(file.PolicyClaims) > maxPolicyClaims {
		return nil, fmt.Errorf("policy_claims: at most %d claims", maxPolicyClaims)
	}
	seenClaim := map[string]bool{}
	for _, c := range file.PolicyClaims {
		c = strings.TrimSpace(c)
		if !claimRe.MatchString(c) {
			return nil, fmt.Errorf("policy_claims: invalid claim key %q", c)
		}
		if !seenClaim[c] {
			seenClaim[c] = true
			cfg.PolicyClaims = append(cfg.PolicyClaims, c)
		}
	}

	names := make([]string, 0, len(file.Services))
	for name := range file.Services {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		raw := file.Services[name]
		if !nameRe.MatchString(name) {
			return nil, fmt.Errorf("services.%s: name must match %s", name, nameRe)
		}
		if raw == nil {
			raw = &rawService{}
		}
		svc := &Service{
			Name:                name,
			AllowUnlistedRoutes: raw.AllowUnlistedRoutes,
		}
		if uStr := strings.TrimSpace(raw.URL); uStr != "" {
			u, err := parseURL(uStr)
			if err != nil {
				return nil, fmt.Errorf("services.%s.url: %w", name, err)
			}
			svc.Target = u
		}
		if iuStr := strings.TrimSpace(raw.InternalURL); iuStr != "" {
			u, err := parseBaseURL(iuStr)
			if err != nil {
				return nil, fmt.Errorf("services.%s.internal_url: %w", name, err)
			}
			svc.InternalURL = u
		}
		if raw.Timeout != "" {
			d, err := time.ParseDuration(raw.Timeout)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("services.%s.timeout: must be a positive duration", name)
			}
			svc.Timeout = d
		}
		for i, r := range raw.Routes {
			if r == nil {
				return nil, fmt.Errorf("services.%s.routes[%d]: empty", name, i)
			}
			if err := r.compile(); err != nil {
				return nil, fmt.Errorf("services.%s.routes[%d] %s: %w", name, i, r.Path, err)
			}
			svc.Routes = append(svc.Routes, r)
		}
		if err := validateAndSortRoutes(svc.Routes); err != nil {
			return nil, fmt.Errorf("services.%s: %w", name, err)
		}
		cfg.Services[name] = svc
	}

	// Apply environment URL overrides for core services so operator.yml stays portable (D-2).
	if err := applyEnvServiceURL(cfg, "identity", ov.IdentityURL, ov.IdentityInternalURL); err != nil {
		return nil, err
	}
	if err := applyEnvServiceURL(cfg, "audit", ov.Plat5AuditURL, ov.Plat5AuditInternalURL); err != nil {
		return nil, err
	}
	if err := applyEnvServiceURL(cfg, "operator-audit", ov.OperatorAuditURL, ov.AuditInternalURL); err != nil {
		return nil, err
	}

	for name, svc := range cfg.Services {
		if svc.Target == nil && cfg.ControlPlaneURL == "" {
			return nil, fmt.Errorf("services.%s.url: required when CONTROL_PLANE_URL is not configured", name)
		}
	}

	if len(cfg.Services) == 0 && cfg.ControlPlaneURL == "" {
		return nil, errors.New("at least one service or CONTROL_PLANE_URL is required")
	}

	return cfg, nil
}

func applyEnvServiceURL(cfg *Config, service, publicURL, internalURL string) error {
	svc, exists := cfg.Services[service]
	if publicURL != "" {
		u, err := parseURL(strings.TrimRight(publicURL, "/"))
		if err != nil {
			return fmt.Errorf("%s URL override: %w", service, err)
		}
		if !exists {
			svc = &Service{Name: service}
			cfg.Services[service] = svc
			exists = true
		}
		svc.Target = u
	}
	if internalURL != "" && exists {
		u, err := parseBaseURL(strings.TrimRight(internalURL, "/"))
		if err != nil {
			return fmt.Errorf("%s internal URL override: %w", service, err)
		}
		svc.InternalURL = u
	}
	return nil
}

// IdentityURL returns services.identity.url if configured, else "".
func (c *Config) IdentityURL() string {
	if s, ok := c.Services["identity"]; ok && s.Target != nil {
		return s.Target.String()
	}
	return ""
}

// ManifestURLs returns serviceName -> internal base URL for every service configured for
// GET /internal/routes self-discovery.
func (c *Config) ManifestURLs() map[string]string {
	out := make(map[string]string)
	for name, svc := range c.Services {
		if svc.InternalURL != nil {
			out[name] = strings.TrimRight(svc.InternalURL.String(), "/")
		}
	}
	return out
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("must be scheme://host[:port] with no path")
	}
	return u, nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("must be an http or https URL with no query or credentials")
	}
	return u, nil
}
