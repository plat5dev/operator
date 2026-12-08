// Command operator is the headless operator gateway. Contract: docs/.
//
//	operator                      run the operator gateway
//	operator healthcheck [--live] probe http://127.0.0.1:$INTERNAL_PORT/health/ready (or /health/live with --live)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/gateway"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/metrics"
	"github.com/plat5dev/operator/internal/routes"
	"github.com/plat5dev/operator/internal/telemetry"
)

const initialManifestSyncTimeout = 2 * time.Second

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] == "healthcheck" {
			live, err := httpx.ParseHealthcheckArgs(os.Args[2:])
			if err != nil {
				fmt.Fprintf(os.Stderr, "operator healthcheck: %v\n", err)
				os.Exit(1)
			}
			port, err := loadHealthcheckPort(os.Getenv)
			if err != nil {
				fmt.Fprintf(os.Stderr, "operator healthcheck: %v\n", err)
				os.Exit(1)
			}
			if live {
				err = httpx.HealthcheckLive(port)
			} else {
				err = httpx.Healthcheck(port)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "operator healthcheck: %v\n", err)
				os.Exit(1)
			}
			return
		}
		fmt.Fprintf(os.Stderr, "usage: operator [healthcheck [--live]]\n")
		os.Exit(1)
	}
	fallbackLog := telemetry.NewLogger(os.Stdout)
	if err := run(); err != nil {
		fallbackLog.Error("exit", "err", err)
		os.Exit(1)
	}
}

func buildAuthorizer(cfg routes.AuthorizerConfig, authScheme string, reg *metrics.Registry) (gateway.Authorizer, error) {
	if cfg.Mode == routes.AuthorizerModeDisabled {
		return nil, nil
	}
	return authorizer.New(authorizer.Config{
		URL:        cfg.URL,
		Timeout:    cfg.Timeout,
		Token:      cfg.Token,
		AuthScheme: authScheme,
		Metrics:    reg,
	}), nil
}

func run() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	fileCfg, err := routes.Load(cfg.ConfigFile, cfg.overrides())
	if err != nil {
		return err
	}

	reg := metrics.NewRegistry()
	reg.RegisterProcessCollectors()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	telem, err := telemetry.Init(ctx, "operator", reg.Gatherer())
	if err != nil {
		return err
	}
	log := telem.Logger()

	authzClient, err := buildAuthorizer(fileCfg.Authorizer, cfg.AuthorizerAuthScheme, reg)
	if err != nil {
		return err
	}

	resolveIdentityURL := func(fc *routes.Config) string {
		if cfg.IdentityURL != "" {
			return cfg.IdentityURL
		}
		return fc.IdentityURL()
	}
	identityURL := resolveIdentityURL(fileCfg)

	var bgWG sync.WaitGroup
	verifier := auth.NewMultiWithMetrics(cfg.Issuers, fileCfg.PolicyClaims, nil, reg, log)
	verifier.SetMaxStaleTTL(cfg.JWKSMaxStaleTTL)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		verifier.Run(ctx)
	}()

	registry := routes.NewRegistry(fileCfg)

	// Control-plane GET /internal/services poller.
	var (
		reloadMu     sync.Mutex
		pollerURL    string
		pollerCancel context.CancelFunc
		pollerDone   chan struct{}
		pollerGen    atomic.Uint64
	)
	stopPoller := func() {
		pollerGen.Add(1)
		if pollerCancel != nil {
			pollerCancel()
			pollerCancel = nil
		}
		if pollerDone != nil {
			<-pollerDone
			pollerDone = nil
		}
	}
	startPoller := func(cpURL string, onSnap func()) {
		stopPoller()
		pollerURL = cpURL
		if cpURL == "" {
			registry.SetControlPlane(nil)
			return
		}
		// Keep any prior control-plane snapshot active until the new poller delivers
		// its first snapshot so reloads never cause transient 404s.
		gen := pollerGen.Add(1)
		pCtx, pCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		pollerCancel = pCancel
		pollerDone = done
		poller := routes.NewControlPlanePollerWithMetrics(cpURL, nil, reg, log, func(snap *routes.ControlPlaneSnapshot) {
			if pollerGen.Load() == gen {
				registry.SetControlPlane(snap)
				if onSnap != nil {
					onSnap()
				}
			}
		})
		go func() {
			defer close(done)
			poller.Run(pCtx)
		}()
	}

	// Service self-description GET /internal/routes manifest poller (Contract 6).
	var (
		manifestCancel context.CancelFunc
		manifestDone   chan struct{}
		manifestGen    atomic.Uint64
	)
	stopManifestPoller := func() {
		manifestGen.Add(1)
		if manifestCancel != nil {
			manifestCancel()
			manifestCancel = nil
		}
		if manifestDone != nil {
			<-manifestDone
			manifestDone = nil
		}
	}
	startManifestPoller := func(targets map[string]string, initialSync bool) {
		stopManifestPoller()
		if len(targets) == 0 {
			return
		}
		gen := manifestGen.Add(1)
		mCtx, mCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		manifestCancel = mCancel
		manifestDone = done
		mp := routes.NewManifestPollerWithMetrics(targets, nil, reg, log, func(service string, list []*routes.Route) {
			if manifestGen.Load() == gen {
				registry.SetServiceManifest(service, list)
			}
		})
		if initialSync {
			// Fast bounded initial manifest sync before opening the public listener (O4-2).
			syncCtx, syncCancel := context.WithTimeout(ctx, initialManifestSyncTimeout)
			mp.FetchAllOnce(syncCtx)
			syncCancel()
		}
		go func() {
			defer close(done)
			mp.Run(mCtx)
		}()
	}

	gwCfg := gateway.Config{
		Registry:        registry,
		Auth:            verifier,
		Authorizer:      authzClient,
		AllowedOrigins:  cfg.AllowedOrigins,
		TrustedProxies:  cfg.TrustedProxies,
		UpstreamTimeout: cfg.UpstreamTimeout,
		Signer:          cfg.Signer,
		Metrics:         reg,
		Log:             log,
	}
	var auditWriter *audit.Writer
	if identityURL != "" {
		gwCfg.Identity = identity.New(identityURL, nil, cfg.Signer)
	}
	if cfg.AuditURL != "" {
		auditWriter = audit.New(audit.Config{URL: cfg.AuditURL, Log: log, Metrics: reg})
		gwCfg.Audit = auditWriter
	}
	gw := gateway.New(gwCfg)

	pruneTransports := func() {
		gw.PruneTransports(registry.ActiveTimeouts())
	}
	startPoller(fileCfg.ControlPlaneURL, pruneTransports)
	startManifestPoller(fileCfg.ManifestURLs(), true)

	currentIdentityURL := identityURL
	reload := func() (int, error) {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		next, err := routes.Load(cfg.ConfigFile, cfg.overrides())
		if err != nil {
			return 0, err
		}
		nextAuthz, err := buildAuthorizer(next.Authorizer, cfg.AuthorizerAuthScheme, reg)
		if err != nil {
			return 0, err
		}
		verifier.SetPolicyClaims(next.PolicyClaims)
		gw.SetAuthorizer(nextAuthz)
		if nextIdentURL := resolveIdentityURL(next); nextIdentURL != currentIdentityURL {
			currentIdentityURL = nextIdentURL
			if nextIdentURL != "" {
				gw.SetIdentity(identity.New(nextIdentURL, nil, cfg.Signer))
			} else {
				gw.SetIdentity(nil)
			}
		}
		registry.SetConfig(next)
		if next.ControlPlaneURL != pollerURL {
			startPoller(next.ControlPlaneURL, pruneTransports)
		}
		startManifestPoller(next.ManifestURLs(), false)
		pruneTransports()
		return registry.ServiceCount(), nil
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				n, err := reload()
				if err != nil {
					log.Error("config reload failed; keeping previous config", "file", cfg.ConfigFile, "err", err)
				} else {
					log.Info("config reloaded", "file", cfg.ConfigFile, "services", n)
				}
			}
		}
	}()

	var draining atomic.Bool
	api := &http.Server{
		Addr:              net.JoinHostPort("", cfg.Port),
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	internal := &http.Server{
		Addr:              net.JoinHostPort("", cfg.InternalPort),
		Handler:           internalRoutes(verifier, registry, reg, &draining, reload, log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	issuerNames := make([]string, 0, len(cfg.Issuers))
	for _, ic := range cfg.Issuers {
		issuerNames = append(issuerNames, ic.Issuer)
	}
	log.Info("starting", "port", cfg.Port, "internal_port", cfg.InternalPort, "services", registry.ServiceCount(),
		"issuers", issuerNames, "identity", identityURL, "control_plane", fileCfg.ControlPlaneURL)
	if authzClient != nil {
		log.Info("authorizer: authzen", "url", fileCfg.Authorizer.URL)
	} else {
		log.Warn("authorizer: disabled")
	}
	if cfg.Signer != nil {
		log.Info("upstream request signing: on", "plane", cfg.Signer.Plane(), "kid", cfg.Signer.KID())
	}
	if auditWriter != nil {
		log.Info("audit: sync", "url", cfg.AuditURL)
	} else {
		log.Warn("audit: off")
	}

	errc := make(chan error, 2)
	for _, srv := range []*http.Server{api, internal} {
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

	// Graceful shutdown: flip readiness to 503, drain both HTTP servers concurrently,
	// stop background pollers/goroutines, flush queued audit outcomes, then flush OTel.
	draining.Store(true)
	stop()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	var sdWG sync.WaitGroup
	sdWG.Add(2)
	go func() {
		defer sdWG.Done()
		_ = api.Shutdown(shutdownCtx)
	}()
	go func() {
		defer sdWG.Done()
		_ = internal.Shutdown(shutdownCtx)
	}()
	sdWG.Wait()

	reloadMu.Lock()
	stopPoller()
	stopManifestPoller()
	reloadMu.Unlock()
	bgWG.Wait()

	if auditWriter != nil {
		drain, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer drainCancel()
		if closeErr := auditWriter.Close(drain); closeErr != nil {
			log.Error("audit outcomes lost at shutdown", "err", closeErr)
		}
	}
	if telemErr := telem.Shutdown(context.Background()); telemErr != nil {
		log.Error("telemetry shutdown", "err", telemErr)
	}
	return err
}

func internalRoutes(v *auth.Verifier, registry *routes.Registry, reg *metrics.Registry, draining *atomic.Bool, reload func() (int, error), log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg)
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteStatus(w, http.StatusOK, "healthy")
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) {
		isDraining := draining != nil && draining.Load()
		jwksReady := v.Ready()
		cpReady := true
		manifestsReady := true
		if registry != nil {
			if registry.Config().ControlPlaneURL != "" {
				cpReady = registry.ControlPlaneReady()
			}
			manifestsReady = registry.ManifestsReady()
		}
		checks := map[string]any{
			"jwks_ready":          jwksReady,
			"control_plane_ready": cpReady,
			"manifests_ready":     manifestsReady,
			"draining":            isDraining,
		}
		if isDraining || !jwksReady || !cpReady || !manifestsReady {
			httpx.WriteHealth(w, http.StatusServiceUnavailable, "unhealthy", checks)
			return
		}
		httpx.WriteHealth(w, http.StatusOK, "healthy", checks)
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-ID")
		if !httpx.ValidRequestID(reqID) {
			reqID = httpx.NewRequestID()
		}
		w.Header().Set("X-Request-ID", reqID)
		r = r.WithContext(apierr.WithRequestID(r.Context(), reqID))
		n, err := reload()
		if err != nil {
			// Log full internal error (which may contain filesystem paths) server-side only.
			log.ErrorContext(r.Context(), "config reload failed; keeping previous config", "request_id", reqID, "err", err)
			apierr.ValidationMessage(w, r, "Configuration reload failed; keeping previous configuration.")
			return
		}
		log.InfoContext(r.Context(), "config reloaded", "request_id", reqID, "services", n)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "reloaded", "services": n})
	})
	return mux
}
