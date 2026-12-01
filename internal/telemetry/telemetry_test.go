package telemetry

import (
	"testing"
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
