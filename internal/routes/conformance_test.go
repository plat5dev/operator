package routes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type pathHygieneConformanceFixture struct {
	RejectedByBoth []struct {
		Name string `json:"name"`
		Path string `json:"path"`
	} `json:"rejected_by_both"`
	InvalidUTF8Cases []struct {
		Name                        string `json:"name"`
		Path                        string `json:"path"`
		OperatorGatewayUpstreamPath string `json:"operator_gateway_upstream_path"`
	} `json:"invalid_utf8_cases"`
	CanonicalValid []struct {
		Name            string   `json:"name"`
		Path            string   `json:"path"`
		DecodedSegments []string `json:"decoded_segments"`
		UpstreamPath    string   `json:"upstream_path"`
	} `json:"canonical_valid"`
	SemicolonCases []struct {
		Name                    string `json:"name"`
		Segment                 string `json:"segment"`
		Path                    string `json:"path"`
		OperatorGatewayRejected bool   `json:"operator_gateway_rejected"`
	} `json:"semicolon_cases"`
	EmptySegmentCases []struct {
		Name                    string `json:"name"`
		Path                    string `json:"path"`
		OperatorGatewayRejected bool   `json:"operator_gateway_rejected"`
	} `json:"empty_segment_cases"`
}

func TestConformancePathHygiene(t *testing.T) {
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
	path := filepath.Join(dir, "path_hygiene.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx pathHygieneConformanceFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	t.Run("rejected_by_both", func(t *testing.T) {
		for _, tc := range fx.RejectedByBoth {
			t.Run(tc.Name, func(t *testing.T) {
				segs, err := Segments(tc.Path)
				if !errors.Is(err, ErrBadPath) {
					t.Fatalf("Segments(%q) = (%v, %v), want ErrBadPath", tc.Path, segs, err)
				}
			})
		}
	})

	t.Run("invalid_utf8_cases", func(t *testing.T) {
		for _, tc := range fx.InvalidUTF8Cases {
			t.Run(tc.Name, func(t *testing.T) {
				segs, err := Segments(tc.Path)
				if err != nil {
					t.Fatalf("Segments(%q) unexpected err: %v", tc.Path, err)
				}
				if got := CanonicalPath(segs); got != tc.OperatorGatewayUpstreamPath {
					t.Fatalf("CanonicalPath(%q) = %q, want %q", tc.Path, got, tc.OperatorGatewayUpstreamPath)
				}
			})
		}
	})

	t.Run("canonical_valid", func(t *testing.T) {
		cfg, err := Parse([]byte(`
services:
  passthrough:
    url: http://svc:3000
    allow_unlisted_routes: true
authorizer:
  mode: disabled
`), Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		reg := NewRegistry(cfg)

		for _, tc := range fx.CanonicalValid {
			t.Run(tc.Name, func(t *testing.T) {
				segs, err := Segments(tc.Path)
				if err != nil {
					t.Fatalf("Segments(%q) failed: %v", tc.Path, err)
				}
				if !reflect.DeepEqual(segs, tc.DecodedSegments) {
					t.Fatalf("Segments(%q) = %#v, want %#v", tc.Path, segs, tc.DecodedSegments)
				}
				if got := CanonicalPath(segs); got != tc.UpstreamPath {
					t.Fatalf("CanonicalPath(%#v) = %q, want %q", segs, got, tc.UpstreamPath)
				}
				res, err := reg.Resolve("GET", "/services/passthrough"+tc.Path)
				if err != nil || res == nil {
					t.Fatalf("Resolve(/services/passthrough%s) = (%+v, %v)", tc.Path, res, err)
				}
				if res.UpstreamPath != tc.UpstreamPath {
					t.Fatalf("Resolve UpstreamPath = %q, want %q", res.UpstreamPath, tc.UpstreamPath)
				}
			})
		}
	})

	t.Run("semicolon_cases", func(t *testing.T) {
		for _, tc := range fx.SemicolonCases {
			t.Run(tc.Name, func(t *testing.T) {
				segs, err := Segments(tc.Path)
				if tc.OperatorGatewayRejected {
					if !errors.Is(err, ErrBadPath) {
						t.Fatalf("Segments(%q) = (%v, %v), want ErrBadPath", tc.Path, segs, err)
					}
				} else if err != nil {
					t.Fatalf("Segments(%q) unexpected err: %v", tc.Path, err)
				}
			})
		}
	})

	t.Run("empty_segment_cases", func(t *testing.T) {
		for _, tc := range fx.EmptySegmentCases {
			t.Run(tc.Name, func(t *testing.T) {
				segs, err := Segments(tc.Path)
				if tc.OperatorGatewayRejected {
					if !errors.Is(err, ErrBadPath) {
						t.Fatalf("Segments(%q) = (%v, %v), want ErrBadPath", tc.Path, segs, err)
					}
				} else if err != nil {
					t.Fatalf("Segments(%q) unexpected err: %v", tc.Path, err)
				}
			})
		}
	})
}
