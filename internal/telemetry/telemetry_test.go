package telemetry

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
)

func TestSamplerRatio(t *testing.T) {
	valid := []struct {
		raw  string
		want float64
	}{
		{"", 1},
		{"0", 0},
		{"0.25", 0.25},
		{"1", 1},
		{" 0.5 ", 0.5},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.raw, func(t *testing.T) {
			t.Setenv("OTEL_TRACES_SAMPLER_RATIO", tc.raw)
			got, err := samplerRatio()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	invalid := []string{"NaN", "nan", "-NaN", "Inf", "+Inf", "-Inf", "-0.1", "1.1", "abc"}
	for _, raw := range invalid {
		t.Run("invalid_"+raw, func(t *testing.T) {
			t.Setenv("OTEL_TRACES_SAMPLER_RATIO", raw)
			if _, err := samplerRatio(); err == nil {
				t.Fatalf("expected error for OTEL_TRACES_SAMPLER_RATIO=%q", raw)
			}
		})
	}
}

func TestParseSettingsRejectsNaNSamplerRatio(t *testing.T) {
	t.Setenv("OTEL_TRACES_SAMPLER_RATIO", "NaN")
	if _, err := parseSettings(); err == nil {
		t.Fatal("parseSettings accepted OTEL_TRACES_SAMPLER_RATIO=NaN")
	}
}

func TestBuildResourceOmitsOwnerAndCommandArgs(t *testing.T) {
	t.Setenv("USER", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")

	res, err := buildResource(context.Background(), "operator")
	if err != nil {
		t.Fatalf("buildResource failed: %v", err)
	}
	set := res.Set()
	if v, ok := set.Value(semconv.ServiceNameKey); !ok || v.AsString() != "operator" {
		t.Fatalf("service.name = %v (ok=%v), want operator", v, ok)
	}
	if _, ok := set.Value(semconv.ProcessPIDKey); !ok {
		t.Fatal("missing process.pid")
	}
	if _, ok := set.Value(semconv.ProcessRuntimeNameKey); !ok {
		t.Fatal("missing process.runtime.name")
	}
	for _, key := range []attribute.Key{
		semconv.ProcessOwnerKey,
		semconv.ProcessCommandArgsKey,
		semconv.ProcessExecutablePathKey,
	} {
		if v, ok := set.Value(key); ok {
			t.Fatalf("unexpected %s=%v", key, v)
		}
	}
}
