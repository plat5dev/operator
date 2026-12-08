// Command operator-audit stores the operator audit log and serves it back through the gateway.
// Contract: docs/reference/api/operator-audit.md.
//
//	operator-audit migrate      as the schema owner: migrations, then the writer's grants
//	operator-audit serve        as the writer: the internal write/export API and the read route
//	operator-audit prune                 as the schema owner: detach/drop monthly partitions older than cutoff
//	operator-audit healthcheck [--live]  probe http://127.0.0.1:$INTERNAL_PORT/health/ready (or /health/live with --live)
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/db"
	"github.com/plat5dev/operator/internal/events"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/signing"
	"github.com/plat5dev/operator/internal/telemetry"
)

const (
	// Partitions run months ahead, so this only has to happen well inside a month.
	partitionInterval = time.Hour
	maxPublicBodySize = 64 << 10
)

func main() {
	log := telemetry.NewLogger(os.Stdout)
	cmd := ""
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}
	if err := run(cmd, args, log); err != nil {
		log.Error("exit", "cmd", cmd, "err", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string, log *slog.Logger) error {
	cfg, err := loadConfig(cmd, os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "healthcheck":
		live, err := httpx.ParseHealthcheckArgs(args)
		if err != nil {
			return err
		}
		port, err := strconv.Atoi(cfg.InternalPort)
		if err != nil {
			return fmt.Errorf("invalid INTERNAL_PORT %q: %w", cfg.InternalPort, err)
		}
		if live {
			return httpx.HealthcheckLive(port)
		}
		return httpx.Healthcheck(port)

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		strict := fs.Bool("strict", false, "fail if database schema is newer than this binary")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		pool, err := db.ConnectForMigration(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		if err := db.MigrateWithOptions(ctx, pool, cfg.WriterRole, *strict, log); err != nil {
			return err
		}
		log.Info("migrated", "version", db.LatestVersion(), "writer_role", cfg.WriterRole)
		return nil

	case "prune":
		fs := flag.NewFlagSet("prune", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		before := fs.String("before", "", "drop monthly partitions strictly older than YYYY-MM (UTC)")
		olderThan := fs.String("older-than", "", "drop monthly partitions strictly older than <N>m (e.g. 12m)")
		dryRun := fs.Bool("dry-run", false, "list partitions that would be dropped without dropping them")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		cutoff, err := db.ParsePruneCutoff(*before, *olderThan, time.Now())
		if err != nil {
			return err
		}
		pool, err := db.ConnectForMigration(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		dropped, err := db.Prune(ctx, pool, cutoff, *dryRun)
		if err != nil {
			return err
		}
		log.Info("pruned", "cutoff", cutoff.Format("2006-01"), "dry_run", *dryRun, "count", len(dropped), "partitions", dropped)
		return nil

	default:
		if len(args) > 0 {
			return fmt.Errorf("unexpected arguments: %v", args)
		}
		pool, err := db.Connect(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		return serve(ctx, stop, cfg, pool)
	}
}

func serve(ctx context.Context, stop context.CancelFunc, cfg config, pool *pgxpool.Pool) error {
	// The role that serves can change no history (docs/internals/audit-storage.md#roles).
	if err := db.CheckWriter(ctx, pool); err != nil {
		return err
	}

	reg := metrics.NewRegistry()
	reg.RegisterProcessCollectors()
	db.RegisterPoolMetrics(reg, pool, "operator-audit")

	telem, err := telemetry.Init(ctx, "operator-audit", reg.Gatherer())
	if err != nil {
		return err
	}
	log := telem.Logger()

	store := events.NewStoreWithMetrics(pool, reg)
	if err := store.EnsureAround(ctx, time.Now()); err != nil {
		return err
	}

	httpRequests := reg.Counter("http_requests_total",
		"Total HTTP requests served by operator-audit.", "method", "route", "status")
	httpDuration := reg.Histogram("http_request_duration_seconds",
		"HTTP request latency on operator-audit.", metrics.HTTPBuckets, "method", "route")
	partMaintErrors := reg.Counter("audit_partition_maintenance_errors_total",
		"Total background partition maintenance errors.")

	handler := events.NewHandlerWithMetrics(store, reg, log)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		store.MaintainPartitions(ctx, partitionInterval, func(err error) {
			if ctx.Err() == nil {
				partMaintErrors.Inc()
				log.Error("audit partition maintenance failed", "err", err)
			}
		})
	}()
	go func() {
		defer wg.Done()
		store.RunPendingSweeper(ctx, cfg.PendingTimeout, log)
	}()
	go func() {
		defer wg.Done()
		handler.Head().Follow(ctx, store.ExportHead, events.PollInterval, log)
	}()

	var verifier *signing.Verifier
	if len(cfg.OperatorSigningKeys) > 0 {
		verifier = signing.NewVerifier(signing.VerifierConfig{
			OperatorKeys:        cfg.OperatorSigningKeys,
			ExpectedAuthorities: cfg.UpstreamSigningAuthorities,
			RequireBodyDigest:   true,
		})
	}

	public := http.NewServeMux()
	handler.MountPublic(public)
	public.HandleFunc("/", apierr.NotFound)

	var publicHandler http.Handler = public
	if verifier != nil && verifier.Enabled() {
		publicHandler = withUpstreamSignature(publicHandler, verifier, cfg.RequireUpstreamSignature, log)
	}

	var draining atomic.Bool
	internal := http.NewServeMux()
	internal.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteStatus(w, http.StatusOK, "healthy")
	})
	internal.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		isDraining := draining.Load()
		ping, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		pgReady := store.Ping(ping) == nil
		checks := map[string]any{
			"postgres_ready": pgReady,
			"draining":       isDraining,
		}
		if isDraining || !pgReady {
			httpx.WriteHealth(w, http.StatusServiceUnavailable, "unhealthy", checks)
			return
		}
		httpx.WriteHealth(w, http.StatusOK, "healthy", checks)
	})
	internal.Handle("GET /metrics", reg)
	handler.MountInternal(internal)
	internal.HandleFunc("/", apierr.NotFound)

	servers := []*http.Server{
		{
			Addr:              net.JoinHostPort("", cfg.Port),
			Handler:           withRequest(publicHandler, log, httpRequests, httpDuration),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		{
			Addr:              net.JoinHostPort("", cfg.InternalPort),
			Handler:           withRequest(internal, log, httpRequests, httpDuration),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second, // GET /internal/events long-polls up to 25s
			IdleTimeout:       60 * time.Second,
		},
	}
	log.Info("starting",
		"port", cfg.Port,
		"internal_port", cfg.InternalPort,
		"version", db.LatestVersion(),
		"pending_timeout", cfg.PendingTimeout.String(),
		"upstream_signature_verification", verifier != nil && verifier.Enabled(),
		"require_upstream_signature", cfg.RequireUpstreamSignature,
	)

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(s *http.Server) {
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(srv)
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}

	// Graceful shutdown: flip readiness to 503, release long-pollers, shut down
	// both HTTP servers concurrently, stop background tasks, then flush telemetry.
	draining.Store(true)
	handler.Close()
	stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var sdWG sync.WaitGroup
	for _, srv := range servers {
		sdWG.Add(1)
		go func(s *http.Server) {
			defer sdWG.Done()
			_ = s.Shutdown(shutdownCtx)
		}(srv)
	}
	sdWG.Wait()
	wg.Wait()
	if telemErr := telem.Shutdown(context.Background()); telemErr != nil {
		log.Error("telemetry shutdown", "err", telemErr)
	}
	return err
}

// withUpstreamSignature enforces X-Plat5-Signature v2 verification (plane=operator)
// on public :5005 routes when OPERATOR_SIGNING_PUBLIC_KEYS is configured (S-2).
// When require is false (staged rollout), unsigned requests are allowed while any
// present X-Plat5-Signature header is still strictly verified.
func withUpstreamSignature(next http.Handler, verifier *signing.Verifier, require bool, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !require && len(r.Header.Values(signing.HeaderName)) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			var err error
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxPublicBodySize))
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					apierr.PayloadTooLarge(w, r, maxPublicBodySize)
					return
				}
				apierr.InvalidRequest(w, r)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		if _, err := verifier.VerifyHTTP(r, body); err != nil {
			log.WarnContext(r.Context(), "rejected unsigned or invalidly signed operator request",
				"request_id", apierr.RequestID(r.Context()), "err", err)
			apierr.Unauthorized(w, r, "invalid")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withRequest carries the gateway's request id, traces/records HTTP RED metrics, and logs one line
// per request (health, metrics, and normal long-poll export reads aside).
func withRequest(next http.Handler, log *slog.Logger, httpRequests *metrics.Counter, httpDuration *metrics.Histogram) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := r.Header.Get("X-Request-ID")
		if !httpx.ValidRequestID(id) {
			id = httpx.NewRequestID()
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		isQuietPath := r.URL.Path == "/health/live" || r.URL.Path == "/health/ready" || r.URL.Path == "/metrics" ||
			(r.Method == http.MethodGet && r.URL.Path == "/internal/events")
		var span trace.Span
		ctx := apierr.WithRequestID(r.Context(), id)
		if !isQuietPath {
			parentCtx := otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(r.Header))
			ctx, span = otel.Tracer("operator-audit").Start(parentCtx, r.Method,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(attribute.String("http.request.method", r.Method)),
			)
		}
		r = r.WithContext(ctx)
		rec := &httpx.Recorder{ResponseWriter: w}
		defer func() {
			rv := recover()
			if rv != nil && rv != http.ErrAbortHandler {
				log.ErrorContext(r.Context(), "panic", "request_id", id, "panic", rv)
				if rec.Status == 0 {
					apierr.Internal(rec, r)
				}
			}
			var matchedRoute string
			if r.Pattern != "" && r.Pattern != "/" {
				if _, p, ok := strings.Cut(r.Pattern, " "); ok {
					matchedRoute = p
				} else {
					matchedRoute = r.Pattern
				}
			}
			metricRoute := matchedRoute
			if metricRoute == "" {
				metricRoute = "unmatched"
			}
			logRoute := r.Pattern
			if logRoute == "" || logRoute == "/" {
				logRoute = r.Method + " " + r.URL.EscapedPath()
			}
			dur := time.Since(start)
			if span != nil {
				if matchedRoute != "" {
					span.SetName(r.Method + " " + matchedRoute)
					span.SetAttributes(attribute.String("http.route", matchedRoute))
				} else {
					span.SetName(r.Method)
				}
				if rec.Status != 0 {
					span.SetAttributes(attribute.Int("http.response.status_code", rec.Status))
				}
				if rv != nil && rv != http.ErrAbortHandler {
					span.SetStatus(codes.Error, "panic")
				} else if rec.Status >= 500 {
					span.SetStatus(codes.Error, http.StatusText(rec.Status))
				}
				span.End()
			}
			// Always record HTTP RED metrics (including GET /internal/events and quiet-path 5xx).
			if r.URL.Path != "/health/live" && r.URL.Path != "/health/ready" && r.URL.Path != "/metrics" || rec.Status >= 500 {
				method := httpx.NormalizeMethod(r.Method)
				if httpRequests != nil {
					httpRequests.Inc(method, metricRoute, strconv.Itoa(rec.Status))
				}
				if httpDuration != nil {
					httpDuration.Observe(dur.Seconds(), method, metricRoute)
				}
			}
			quiet := isQuietPath && rec.Status < 500
			if !quiet {
				log.InfoContext(r.Context(), "request", "request_id", id, "route", logRoute, "status", rec.Status,
					"duration_ms", dur.Milliseconds())
			}
			if rv == http.ErrAbortHandler {
				panic(rv)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}
