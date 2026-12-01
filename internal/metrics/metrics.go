// Package metrics serves Prometheus metrics on /metrics and bridges them to OpenTelemetry OTLP.
package metrics

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

// Registry is the set of Prometheus metrics one process serves on /metrics.
type Registry struct {
	prom    *prometheus.Registry
	handler http.Handler
}

// NewRegistry builds an isolated Prometheus registry.
func NewRegistry() *Registry {
	p := prometheus.NewRegistry()
	return &Registry{
		prom:    p,
		handler: promhttp.HandlerFor(p, promhttp.HandlerOpts{}),
	}
}

// RegisterProcessCollectors registers standard Go runtime and process metrics.
func (r *Registry) RegisterProcessCollectors() {
	r.prom.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
}

// Gatherer exposes the underlying Prometheus gatherer for OTLP metric bridging.
func (r *Registry) Gatherer() prometheus.Gatherer { return r.prom }

// ServeHTTP serves Prometheus text exposition format.
func (r *Registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.handler.ServeHTTP(w, req)
}

// Counter is a monotonically increasing value per label set.
type Counter struct {
	name   string
	labels []string
	vec    *prometheus.CounterVec
}

// Counter registers a counter with these label names. If an identical counter is already
// registered, the existing collector is reused so values remain monotonic across reloads.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	vec := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: name,
		Help: help,
	}, labels)
	if err := r.prom.Register(vec); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.CounterVec); ok {
				vec = existing
			} else {
				panic(err)
			}
		} else {
			panic(err)
		}
	}
	return &Counter{name: name, labels: labels, vec: vec}
}

func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds v. Adding 0 makes a label set visible before it first happens.
func (c *Counter) Add(v float64, values ...string) {
	if len(values) != len(c.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", c.name, len(c.labels), len(values)))
	}
	c.vec.WithLabelValues(values...).Add(v)
}

// Value is the current value for a label set. For tests.
func (c *Counter) Value(values ...string) float64 {
	if len(values) != len(c.labels) {
		return 0
	}
	var m dto.Metric
	if err := c.vec.WithLabelValues(values...).Write(&m); err != nil || m.Counter == nil {
		return 0
	}
	return m.Counter.GetValue()
}

// Gauge is a value that goes up and down.
type Gauge struct {
	g prometheus.Gauge
}

// Gauge registers a gauge set with Set.
func (r *Registry) Gauge(name, help string) *Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: name, Help: help})
	r.prom.MustRegister(g)
	return &Gauge{g: g}
}

// GaugeFunc registers a gauge read from f at each scrape.
func (r *Registry) GaugeFunc(name, help string, f func() float64) {
	r.prom.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, f))
}

func (g *Gauge) Set(v float64) { g.g.Set(v) }

// Histogram counts observations into cumulative buckets per label set.
type Histogram struct {
	name   string
	labels []string
	vec    *prometheus.HistogramVec
}

// Histogram registers a histogram. buckets are upper bounds in increasing order; +Inf is implied.
// If an identical histogram is already registered, the existing collector is reused.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Histogram {
	vec := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    name,
		Help:    help,
		Buckets: buckets,
	}, labels)
	if err := r.prom.Register(vec); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.HistogramVec); ok {
				vec = existing
			} else {
				panic(err)
			}
		} else {
			panic(err)
		}
	}
	return &Histogram{name: name, labels: labels, vec: vec}
}

func (h *Histogram) Observe(v float64, values ...string) {
	if len(values) != len(h.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", h.name, len(h.labels), len(values)))
	}
	h.vec.WithLabelValues(values...).Observe(v)
}

// HTTPBuckets are the standard Plat5 HTTP request duration histogram buckets.
var HTTPBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
