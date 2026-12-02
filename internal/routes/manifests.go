package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/plat5dev/operator/internal/httpx"
)

const (
	manifestRefreshInterval = 60 * time.Second
	manifestFetchTimeout    = 5 * time.Second
	maxManifestBytes        = 2 << 20
)

// RouteManifest is the JSON payload returned by GET /internal/routes on a service's
// INTERNAL_PORT (Contract 6: identity, audit, operator-audit, and optional internal user services).
type RouteManifest struct {
	Service string               `json:"service"`
	Routes  []RouteManifestEntry `json:"routes"`
}

// RouteManifestEntry describes one route exposed on the service's public PORT.
type RouteManifestEntry struct {
	Path      string   `json:"path"`
	Methods   []string `json:"methods"`
	NodeParam string   `json:"node_param,omitempty"`
}

// ParseRouteManifest decodes and compiles a GET /internal/routes manifest into Route templates.
func ParseRouteManifest(raw []byte) (string, []*Route, error) {
	var m RouteManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", nil, fmt.Errorf("decode route manifest: %w", err)
	}
	var out []*Route
	for i, entry := range m.Routes {
		rt := &Route{
			Path:    entry.Path,
			Methods: entry.Methods,
			Node:    entry.NodeParam,
		}
		if err := rt.compile(); err != nil {
			return "", nil, fmt.Errorf("route manifest[%d] %s: %w", i, entry.Path, err)
		}
		out = append(out, rt)
	}
	return m.Service, out, nil
}

// ManifestPoller fetches GET {internal_url}/internal/routes for each configured internal service
// at startup (with exponential backoff until initial load) and refreshes periodically.
type ManifestPoller struct {
	targets    map[string]string // serviceName -> internal base URL
	client     *http.Client
	log        *slog.Logger
	onManifest func(service string, routes []*Route)
}

func NewManifestPoller(targets map[string]string, client *http.Client, log *slog.Logger, onManifest func(service string, routes []*Route)) *ManifestPoller {
	if client == nil {
		client = &http.Client{Transport: httpx.NewTransport(0), Timeout: manifestFetchTimeout}
	}
	cp := make(map[string]string, len(targets))
	for k, v := range targets {
		cp[k] = strings.TrimRight(v, "/")
	}
	return &ManifestPoller{
		targets:    cp,
		client:     client,
		log:        log,
		onManifest: onManifest,
	}
}

// FetchAllOnce synchronously attempts one fetch for each target (best-effort at boot).
func (p *ManifestPoller) FetchAllOnce(ctx context.Context) {
	var wg sync.WaitGroup
	for service, baseURL := range p.targets {
		wg.Add(1)
		go func(svc, base string) {
			defer wg.Done()
			if routes, err := p.fetchOne(ctx, base); err == nil {
				p.onManifest(svc, routes)
				p.log.Info("service route manifest loaded", "service", svc, "routes", len(routes))
			} else if ctx.Err() == nil {
				p.log.Warn("initial service route manifest fetch failed; will retry", "service", svc, "url", base+"/internal/routes", "err", err)
			}
		}(service, baseURL)
	}
	wg.Wait()
}

// Run polls each service's GET /internal/routes until ctx is cancelled.
func (p *ManifestPoller) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for service, baseURL := range p.targets {
		wg.Add(1)
		go func(svc, base string) {
			defer wg.Done()
			p.runService(ctx, svc, base)
		}(service, baseURL)
	}
	wg.Wait()
}

func (p *ManifestPoller) runService(ctx context.Context, service, baseURL string) {
	backoff := 500 * time.Millisecond
	loaded := false
	for {
		if ctx.Err() != nil {
			return
		}
		routes, err := p.fetchOne(ctx, baseURL)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.log.Warn("service route manifest fetch failed", "service", service, "err", err, "retry_in", backoff.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}
		p.onManifest(service, routes)
		if !loaded {
			p.log.Info("service route manifest loaded", "service", service, "routes", len(routes))
			loaded = true
		}
		backoff = time.Second
		select {
		case <-ctx.Done():
			return
		case <-time.After(manifestRefreshInterval):
		}
	}
}

func (p *ManifestPoller) fetchOne(ctx context.Context, baseURL string) ([]*Route, error) {
	fCtx, cancel := context.WithTimeout(ctx, manifestFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fCtx, http.MethodGet, baseURL+"/internal/routes", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxManifestBytes))
	if err != nil {
		return nil, err
	}
	_, routes, err := ParseRouteManifest(raw)
	if err != nil {
		return nil, err
	}
	return routes, nil
}
