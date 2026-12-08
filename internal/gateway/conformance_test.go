package gateway

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
)

func loadGatewayConformanceFixture(t *testing.T, name string) []byte {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "plat5", "testdata", "conformance")
	if _, err := os.Stat(dir); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("sibling conformance directory %s missing with CI=true: %v", dir, err)
		}
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("sibling conformance directory %s not present in standalone checkout", dir)
		}
		t.Fatalf("stat %s: %v", dir, err)
	}
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

type clientIPObsTextFixture struct {
	ClientIPCases []struct {
		Name           string   `json:"name"`
		TrustedProxies string   `json:"trusted_proxies"`
		Peer           string   `json:"peer"`
		HeadersB64     []string `json:"headers_b64"`
		ExpectedIP     string   `json:"expected_ip"`
	} `json:"client_ip_cases"`
	URLSchemeCases []struct {
		Name           string   `json:"name"`
		TrustedProxies string   `json:"trusted_proxies"`
		Peer           string   `json:"peer"`
		TLS            bool     `json:"tls"`
		HeadersB64     []string `json:"headers_b64"`
		ExpectedScheme string   `json:"expected_scheme"`
	} `json:"url_scheme_cases"`
}

func formatRemoteAddr(peer string) string {
	for i := 0; i < len(peer); i++ {
		if peer[i] == ':' {
			return "[" + peer + "]:44321"
		}
	}
	return peer + ":44321"
}

func TestConformanceClientIPAndURLSchemeObsText(t *testing.T) {
	raw := loadGatewayConformanceFixture(t, "client_ip_obs_text.json")
	var fx clientIPObsTextFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse client_ip_obs_text.json: %v", err)
	}

	t.Run("client_ip_cases", func(t *testing.T) {
		for _, tc := range fx.ClientIPCases {
			t.Run(tc.Name, func(t *testing.T) {
				trusted, err := ParseTrustedProxies(tc.TrustedProxies)
				if err != nil {
					t.Fatalf("ParseTrustedProxies(%q): %v", tc.TrustedProxies, err)
				}
				req := httptest.NewRequest(http.MethodGet, "http://operator.internal/test", nil)
				req.RemoteAddr = formatRemoteAddr(tc.Peer)
				for _, b64 := range tc.HeadersB64 {
					rawBytes, err := base64.StdEncoding.DecodeString(b64)
					if err != nil {
						t.Fatalf("decode base64 %q: %v", b64, err)
					}
					req.Header.Add("X-Forwarded-For", string(rawBytes))
				}
				if got := clientIP(req, trusted); got != tc.ExpectedIP {
					t.Fatalf("clientIP = %q, want %q", got, tc.ExpectedIP)
				}
			})
		}
	})

	t.Run("url_scheme_and_hsts_cases", func(t *testing.T) {
		cfg, err := routes.Parse([]byte(`
services:
  billing:
    url: http://billing.internal
authorizer:
  mode: disabled
`), routes.Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		reg := routes.NewRegistry(cfg)

		for _, tc := range fx.URLSchemeCases {
			t.Run(tc.Name, func(t *testing.T) {
				trusted, err := ParseTrustedProxies(tc.TrustedProxies)
				if err != nil {
					t.Fatalf("ParseTrustedProxies(%q): %v", tc.TrustedProxies, err)
				}
				req := httptest.NewRequest(http.MethodGet, "http://operator.internal/services/billing/ping", nil)
				req.RemoteAddr = formatRemoteAddr(tc.Peer)
				if tc.TLS {
					req.TLS = &tls.ConnectionState{}
				}
				for _, b64 := range tc.HeadersB64 {
					rawBytes, err := base64.StdEncoding.DecodeString(b64)
					if err != nil {
						t.Fatalf("decode base64 %q: %v", b64, err)
					}
					req.Header.Add("X-Forwarded-Proto", string(rawBytes))
				}

				if got := urlScheme(req, trusted); got != tc.ExpectedScheme {
					t.Fatalf("urlScheme = %q, want %q", got, tc.ExpectedScheme)
				}

				// End-to-end check on Gateway.ServeHTTP HSTS response header.
				gw := New(Config{
					Registry:       reg,
					Auth:           staticFailAuth{},
					TrustedProxies: trusted,
					Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
				})
				rec := httptest.NewRecorder()
				gw.ServeHTTP(rec, req)
				gotHSTS := rec.Header().Get("Strict-Transport-Security")
				wantHSTS := tc.ExpectedScheme == "https"
				if wantHSTS && gotHSTS == "" {
					t.Fatalf("expected Strict-Transport-Security header for scheme %q", tc.ExpectedScheme)
				}
				if !wantHSTS && gotHSTS != "" {
					t.Fatalf("unexpected Strict-Transport-Security=%q for scheme %q", gotHSTS, tc.ExpectedScheme)
				}
			})
		}
	})
}

type staticFailAuth struct{}

func (staticFailAuth) Verify(_ context.Context, _ string) (*auth.Operator, error) {
	return nil, auth.ErrMissing
}

type operatorAuthZENFixture struct {
	OperatorBuilder struct {
		Operator struct {
			ID       string         `json:"id"`
			Issuer   string         `json:"issuer"`
			Email    string         `json:"email"`
			ClientID string         `json:"client_id"`
			Claims   map[string]any `json:"claims"`
		} `json:"operator"`
		Method       string            `json:"method"`
		Service      string            `json:"service"`
		UpstreamPath string            `json:"upstream_path"`
		Route        string            `json:"route"`
		Params       map[string]string `json:"params"`
		Permissions  []string          `json:"permissions"`
		Chain        []identity.Node   `json:"chain"`
		ActingAs     string            `json:"acting_as"`
		ActingAsType string            `json:"acting_as_type"`
		Reason       string            `json:"reason"`
		ClientIP     string            `json:"client_ip"`
		RequestID    string            `json:"request_id"`
		ExpectedJSON json.RawMessage   `json:"expected_json"`
	} `json:"operator_builder"`
}

func TestConformanceOperatorAuthZENBuilder(t *testing.T) {
	raw := loadGatewayConformanceFixture(t, "authzen_payloads.json")
	var fx operatorAuthZENFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse authzen_payloads.json: %v", err)
	}
	ob := fx.OperatorBuilder

	op := &auth.Operator{
		ID:       ob.Operator.ID,
		Issuer:   ob.Operator.Issuer,
		Email:    ob.Operator.Email,
		ClientID: ob.Operator.ClientID,
		Claims:   ob.Operator.Claims,
	}
	resMatch := &routes.Resolution{
		Service:      ob.Service,
		UpstreamPath: ob.UpstreamPath,
		Route:        ob.Route,
		Params:       ob.Params,
		Permissions:  ob.Permissions,
	}
	req := buildAuthZENRequest(
		op,
		resMatch,
		ob.Method,
		resolved{chain: ob.Chain, memberType: ob.ActingAsType},
		ob.ActingAs,
		ob.Reason,
		ob.ClientIP,
		ob.RequestID,
	)

	gotBytes, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal authzen request: %v", err)
	}
	var gotAny, wantAny any
	if err := json.Unmarshal(gotBytes, &gotAny); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(ob.ExpectedJSON, &wantAny); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotAny, wantAny) {
		t.Fatalf("operator AuthZEN request mismatch:\ngot:  %s\nwant: %s", string(gotBytes), string(ob.ExpectedJSON))
	}
}
