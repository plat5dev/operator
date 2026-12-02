// Command operator is the headless operator gateway. Contract: docs/.
package main

import (
	"context"
	"encoding/json"
	"errors"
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

func main() {
	fallbackLog := telemetry.NewLogger(os.Stdout)
	if err := run(); err != nil {
		fallbackLog.Error("exit", "err", err)
		os.Exit(1)
	}
}

func buildAuthorizer(cfg routes.AuthorizerConfig, reg *metrics.Registry) (gateway.Authorizer, error) {
	if cfg.Mode == routes.AuthorizerModeDisabled {
		return nil, nil
	}
	return authorizer.New(authorizer.Config{
		URL:     cfg.URL,
		Timeout: cfg.Timeout,
		Token:   cfg.Token,
		Metrics: reg,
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

	authzClient, err := buildAuthorizer(fileCfg.Authorizer, reg)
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

	verifier := auth.NewMulti(cfg.Issuers, fileCfg.PolicyClaims, nil, log)
	go verifier.Run(ctx)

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
	startPoller := func(cpURL string) {
		stopPoller()
		pollerURL = cpURL
		registry.SetControlPlane(nil)
		if cpURL == "" {
			return
		}
		gen := pollerGen.Add(1)
		pCtx, pCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		pollerCancel = pCancel
		pollerDone = done
		poller := routes.NewControlPlanePoller(cpURL, nil, log, func(snap *routes.ControlPlaneSnapshot) {
			if pollerGen.Load() == gen {
				registry.SetControlPlane(snap)
			}
		})
		go func() {
			defer close(done)
			poller.Run(pCtx)
		}()
	}
	startPoller(fileCfg.ControlPlaneURL)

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
	startManifestPoller := func(targets map[string]string) {
		stopManifestPoller()
		if len(targets) == 0 {
			return
		}
		gen := manifestGen.Add(1)
		mCtx, mCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		manifestCancel = mCancel
		manifestDone = done
		mp := routes.NewManifestPoller(targets, nil, log, func(service string, list []*routes.Route) {
			if manifestGen.Load() == gen {
				registry.SetServiceManifest(service, list)
			}
		})
		go func() {
			defer close(done)
			mp.Run(mCtx)
		}()
	}
	startManifestPoller(fileCfg.ManifestURLs())

	defer func() {
		reloadMu.Lock()
		stopPoller()
		stopManifestPoller()
		reloadMu.Unlock()
	}()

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
		gwCfg.Identity = identity.New(identityURL, nil)
	}
	if cfg.AuditURL != "" {
		auditWriter = audit.New(audit.Config{URL: cfg.AuditURL, Log: log, Metrics: reg})
		gwCfg.Audit = auditWriter
	}
	gw := gateway.New(gwCfg)

	currentIdentityURL := identityURL
	reload := func() (int, error) {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		next, err := routes.Load(cfg.ConfigFile, cfg.overrides())
		if err != nil {
			return 0, err
		}
		nextAuthz, err := buildAuthorizer(next.Authorizer, reg)
		if err != nil {
			return 0, err
		}
		verifier.SetPolicyClaims(next.PolicyClaims)
		gw.SetAuthorizer(nextAuthz)
		if nextIdentURL := resolveIdentityURL(next); nextIdentURL != currentIdentityURL {
			currentIdentityURL = nextIdentURL
			if nextIdentURL != "" {
				gw.SetIdentity(identity.New(nextIdentURL, nil))
			} else {
				gw.SetIdentity(nil)
			}
		}
		registry.SetConfig(next)
		if next.ControlPlaneURL != pollerURL {
			startPoller(next.ControlPlaneURL)
		}
		startManifestPoller(next.ManifestURLs())
		return registry.ServiceCount(), nil
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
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

	api := &http.Server{
		Addr:              net.JoinHostPort("", cfg.Port),
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	internal := &http.Server{
		Addr:              net.JoinHostPort("", cfg.InternalPort),
		Handler:           internalRoutes(verifier, registry, reg, reload, log),
		ReadHeaderTimeout: 5 * time.Second,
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
		log.Info("upstream request signing: on", "kid", cfg.Signer.KID())
	}
	if auditWriter != nil {
		log.Info("audit: sync", "url", cfg.AuditURL)
	} else {
		log.Warn("audit: off")
	}

	errc := make(chan error, 2)
	for _, srv := range []*http.Server{api, internal} {
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdown)
	if auditWriter != nil {
		drain, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := auditWriter.Close(drain); err != nil {
			log.Error("audit outcomes lost at shutdown", "err", err)
		}
	}
	internalShutdown, internalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer internalCancel()
	_ = internal.Shutdown(internalShutdown)
	if telemErr := telem.Shutdown(context.Background()); telemErr != nil {
		log.Error("telemetry shutdown", "err", telemErr)
	}
	return err
}

func internalRoutes(v *auth.Verifier, registry *routes.Registry, reg *metrics.Registry, reload func() (int, error), log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg)
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteStatus(w, http.StatusOK, "healthy")
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !v.Ready() {
			httpx.WriteStatus(w, http.StatusServiceUnavailable, "unhealthy")
			return
		}
		if registry != nil && registry.Config().ControlPlaneURL != "" && !registry.ControlPlaneReady() {
			httpx.WriteStatus(w, http.StatusServiceUnavailable, "unhealthy")
			return
		}
		httpx.WriteStatus(w, http.StatusOK, "healthy")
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
			log.ErrorContext(r.Context(), "config reload failed; keeping previous config", "request_id", reqID, "err", err)
			apierr.ValidationMessage(w, r, err.Error())
			return
		}
		log.InfoContext(r.Context(), "config reloaded", "request_id", reqID, "services", n)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "reloaded", "services": n})
	})
	return mux
}
