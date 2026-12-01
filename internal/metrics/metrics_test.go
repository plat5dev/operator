package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("writes_total", "Writes by result.", "write", "result")
	c.Add(0, "intent", "failed")
	c.Inc("intent", "ok")
	c.Inc("intent", "ok")
	c.Inc("outcome", `a"b\c`)
	r.GaugeFunc("queue", "Waiting.", func() float64 { return 3 })
	g := r.Gauge("stale", "Stale.")
	g.Set(1.5)
	h := r.Histogram("duration_seconds", "Duration.", []float64{0.1, 1}, "result")
	h.Observe(0.0625, "ok")
	h.Observe(0.5, "ok")
	h.Observe(4, "ok")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", w.Header().Get("Content-Type"))
	}
	want := `# HELP duration_seconds Duration.
# TYPE duration_seconds histogram
duration_seconds_bucket{result="ok",le="0.1"} 1
duration_seconds_bucket{result="ok",le="1"} 2
duration_seconds_bucket{result="ok",le="+Inf"} 3
duration_seconds_sum{result="ok"} 4.5625
duration_seconds_count{result="ok"} 3
# HELP queue Waiting.
# TYPE queue gauge
queue 3
# HELP stale Stale.
# TYPE stale gauge
stale 1.5
# HELP writes_total Writes by result.
# TYPE writes_total counter
writes_total{result="a\"b\\c",write="outcome"} 1
writes_total{result="failed",write="intent"} 0
writes_total{result="ok",write="intent"} 2
`
	if got := w.Body.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if c.Value("intent", "ok") != 2 || c.Value("nope", "x") != 0 {
		t.Fatal("Value")
	}
}

func TestLabelCountMismatchPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("want panic")
		}
	}()
	NewRegistry().Counter("c", "c", "a").Inc()
}

func TestDuplicateRegistrationReusesCollector(t *testing.T) {
	r := NewRegistry()

	c1 := r.Counter("reloaded_total", "Reloaded counter.", "decision")
	c1.Inc("allow")
	c2 := r.Counter("reloaded_total", "Reloaded counter.", "decision")
	c2.Inc("allow")

	if got := c1.Value("allow"); got != 2 {
		t.Fatalf("c1 value = %v, want 2", got)
	}
	if got := c2.Value("allow"); got != 2 {
		t.Fatalf("c2 value = %v, want 2", got)
	}

	h1 := r.Histogram("reloaded_duration_seconds", "Reloaded histogram.", []float64{0.1, 1}, "decision")
	h1.Observe(0.05, "allow")
	h2 := r.Histogram("reloaded_duration_seconds", "Reloaded histogram.", []float64{0.1, 1}, "decision")
	h2.Observe(0.5, "allow")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		`reloaded_total{decision="allow"} 2`,
		`reloaded_duration_seconds_count{decision="allow"} 2`,
		`reloaded_duration_seconds_sum{decision="allow"} 0.55`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
}
