package authorizer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type conformanceRoundTripFunc func(*http.Request) (*http.Response, error)

func (f conformanceRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type authzenConformanceFixture struct {
	AuthSchemes []struct {
		Name                  string  `json:"name"`
		AuthScheme            string  `json:"auth_scheme"`
		Token                 string  `json:"token"`
		ExpectedAuthorization *string `json:"expected_authorization"`
	} `json:"auth_schemes"`
	WireEvaluations []struct {
		Name         string          `json:"name"`
		Subject      Subject         `json:"subject"`
		Action       Action          `json:"action"`
		Resource     Resource        `json:"resource"`
		Context      map[string]any  `json:"context"`
		ExpectedJSON json.RawMessage `json:"expected_json"`
	} `json:"wire_evaluations"`
}

func decodeCanonicalJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal JSON %s: %v", string(raw), err)
	}
	return v
}

func TestConformanceAuthZENClient(t *testing.T) {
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
	path := filepath.Join(dir, "authzen_payloads.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx authzenConformanceFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	t.Run("auth_schemes", func(t *testing.T) {
		for _, tc := range fx.AuthSchemes {
			t.Run(tc.Name, func(t *testing.T) {
				var seenPath, seenAuth string
				var hasAuth bool
				client := New(Config{
					URL:        "http://pdp.internal:8383",
					Timeout:    time.Second,
					Token:      tc.Token,
					AuthScheme: tc.AuthScheme,
					HTTPClient: &http.Client{
						Transport: conformanceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
							seenPath = r.URL.Path
							vals := r.Header.Values("Authorization")
							hasAuth = len(vals) > 0
							if hasAuth {
								seenAuth = vals[0]
							}
							rec := httptest.NewRecorder()
							rec.WriteHeader(http.StatusOK)
							_, _ = rec.WriteString(`{"decision":true}`)
							return rec.Result(), nil
						}),
					},
				})
				res, err := client.Evaluate(context.Background(), Request{
					Subject:  Subject{Type: "member", ID: "01m_1"},
					Action:   Action{Name: "project:read"},
					Resource: Resource{Type: "project", ID: "01p_1"},
				})
				if err != nil || !res.Allowed {
					t.Fatalf("Evaluate = (%+v, %v)", res, err)
				}
				if seenPath != "/access/v1/evaluation" {
					t.Fatalf("path = %q, want /access/v1/evaluation", seenPath)
				}
				if tc.ExpectedAuthorization == nil {
					if hasAuth {
						t.Fatalf("expected no Authorization header, got %q", seenAuth)
					}
				} else if !hasAuth || seenAuth != *tc.ExpectedAuthorization {
					t.Fatalf("Authorization = %q (present=%v), want %q", seenAuth, hasAuth, *tc.ExpectedAuthorization)
				}
			})
		}
	})

	t.Run("wire_evaluations", func(t *testing.T) {
		for _, tc := range fx.WireEvaluations {
			t.Run(tc.Name, func(t *testing.T) {
				var seenBody []byte
				var seenContentType string
				client := New(Config{
					URL:     "http://pdp.internal:8383",
					Timeout: time.Second,
					HTTPClient: &http.Client{
						Transport: conformanceRoundTripFunc(func(r *http.Request) (*http.Response, error) {
							seenContentType = r.Header.Get("Content-Type")
							var readErr error
							seenBody, readErr = io.ReadAll(r.Body)
							if readErr != nil {
								t.Errorf("read request body: %v", readErr)
							}
							rec := httptest.NewRecorder()
							rec.WriteHeader(http.StatusOK)
							_, _ = rec.WriteString(`{"decision":true}`)
							return rec.Result(), nil
						}),
					},
				})
				res, err := client.Evaluate(context.Background(), Request{
					Subject:  tc.Subject,
					Action:   tc.Action,
					Resource: tc.Resource,
					Context:  tc.Context,
				})
				if err != nil || !res.Allowed {
					t.Fatalf("Evaluate = (%+v, %v)", res, err)
				}
				if !strings.HasPrefix(seenContentType, "application/json") {
					t.Fatalf("Content-Type = %q, want application/json", seenContentType)
				}
				if !reflect.DeepEqual(decodeCanonicalJSON(t, seenBody), decodeCanonicalJSON(t, tc.ExpectedJSON)) {
					t.Fatalf("wire JSON mismatch:\ngot:  %s\nwant: %s", string(seenBody), string(tc.ExpectedJSON))
				}
			})
		}
	})
}
