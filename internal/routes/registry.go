package routes

import (
	"net/url"
	"strings"
	"sync"
	"time"
)

// Resolution is the resolved target and matched route metadata for a
// /services/{service}/{upstream_path...} request.
type Resolution struct {
	Service        string
	Target         *url.URL
	ConnectTimeout time.Duration
	Timeout        time.Duration
	UpstreamPath   string
	// Route is the matched template (e.g. "/projects/{project_id}/tasks"), or "" for an unlisted path.
	Route string
	// Unlisted is true when no route template matched and the service did not opt into allow_unlisted_routes.
	// The gateway answers 404 Not Found (default-closed) while still recording the service in the rejected audit event.
	Unlisted    bool
	Params      map[string]string
	NodeID      string
	Permissions []string
}

// Registry merges explicit operator.yml services, service self-description manifests
// (GET /internal/routes), and control-plane service discovery (GET /internal/services).
// Safe for concurrent reads and atomic updates.
type Registry struct {
	mu        sync.RWMutex
	cfg       *Config
	snap      *ControlPlaneSnapshot
	manifests map[string][]*Route
}

func NewRegistry(cfg *Config) *Registry {
	return &Registry{
		cfg:       cfg,
		manifests: map[string][]*Route{},
	}
}

// SetConfig replaces the active config and prunes cached manifests for any services
// that no longer declare an internal_url.
func (r *Registry) SetConfig(cfg *Config) {
	r.mu.Lock()
	r.cfg = cfg
	activeManifests := cfg.ManifestURLs()
	for svc := range r.manifests {
		if _, keep := activeManifests[svc]; !keep {
			delete(r.manifests, svc)
		}
	}
	r.mu.Unlock()
}

func (r *Registry) SetControlPlane(snap *ControlPlaneSnapshot) {
	r.mu.Lock()
	r.snap = snap
	r.mu.Unlock()
}

// ControlPlaneReady reports whether at least one control-plane snapshot has been received.
func (r *Registry) ControlPlaneReady() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snap != nil
}

// SetServiceManifest atomically replaces the discovered GET /internal/routes manifest for service.
func (r *Registry) SetServiceManifest(service string, routes []*Route) {
	r.mu.Lock()
	if len(routes) == 0 {
		delete(r.manifests, service)
	} else {
		r.manifests[service] = routes
	}
	r.mu.Unlock()
}

func (r *Registry) Config() *Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

// TimeoutPair represents one (connect, read) upstream timeout configuration.
type TimeoutPair struct {
	Connect time.Duration
	Read    time.Duration
}

// ActiveTimeouts returns the set of distinct non-zero timeout pairs configured across
// static services and the current control-plane snapshot, allowing the gateway to evict
// idle transports after reloads.
func (r *Registry) ActiveTimeouts() []TimeoutPair {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := map[TimeoutPair]bool{}
	var out []TimeoutPair
	add := func(connect, read time.Duration) {
		p := TimeoutPair{Connect: connect, Read: read}
		if (p.Connect > 0 || p.Read > 0) && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if r.cfg != nil {
		for _, s := range r.cfg.Services {
			add(s.ConnectTimeout, s.Timeout)
		}
	}
	if r.snap != nil {
		for _, s := range r.snap.Services {
			add(s.ConnectTimeout, s.Timeout)
		}
	}
	return out
}

func (r *Registry) ServiceCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := map[string]bool{}
	for name, s := range r.cfg.Services {
		if s.Target != nil {
			seen[name] = true
		}
	}
	if r.snap != nil {
		for name, s := range r.snap.Services {
			if s.Target != nil {
				seen[name] = true
			}
		}
	}
	return len(seen)
}

// Resolve parses /services/{service}/{upstream_path...} and resolves the target service
// and route template. Returns (nil, nil) when the path does not address a known service.
// When the service is known but no route template matches, Resolution.Unlisted is true
// unless the service explicitly enabled allow_unlisted_routes: true (default-closed).
func (r *Registry) Resolve(method, escapedPath string) (*Resolution, error) {
	segs, err := Segments(escapedPath)
	if err != nil {
		return nil, err
	}
	if len(segs) < 3 || segs[0] != "services" {
		return nil, nil
	}
	service := segs[1]
	if !nameRe.MatchString(service) {
		return nil, nil
	}
	prefix := "/services/" + service
	if !strings.HasPrefix(escapedPath, prefix+"/") {
		return nil, nil
	}
	upstreamPath := escapedPath[len(prefix):]
	upstreamSegs := segs[2:]

	r.mu.RLock()
	staticSvc := r.cfg.Services[service]
	manifestRoutes := r.manifests[service]
	var cpSvc *DiscoveredService
	if r.snap != nil {
		cpSvc = r.snap.Services[service]
	}
	r.mu.RUnlock()

	var target *url.URL
	var connectTimeout, timeout time.Duration
	if staticSvc != nil && staticSvc.Target != nil {
		target = staticSvc.Target
	} else if cpSvc != nil && cpSvc.Target != nil {
		target = cpSvc.Target
	}
	if target == nil {
		return nil, nil
	}
	if staticSvc != nil && staticSvc.ConnectTimeout > 0 {
		connectTimeout = staticSvc.ConnectTimeout
	} else if cpSvc != nil && cpSvc.ConnectTimeout > 0 {
		connectTimeout = cpSvc.ConnectTimeout
	}
	if staticSvc != nil && staticSvc.Timeout > 0 {
		timeout = staticSvc.Timeout
	} else if cpSvc != nil && cpSvc.Timeout > 0 {
		timeout = cpSvc.Timeout
	}

	res := &Resolution{
		Service:        service,
		Target:         target,
		ConnectTimeout: connectTimeout,
		Timeout:        timeout,
		UpstreamPath:   upstreamPath,
		Params:         map[string]string{},
	}

	// Match route templates in priority order:
	//   1. Explicit operator.yml routes (override escape hatch)
	//   2. Service self-description manifest (GET /internal/routes)
	//   3. Control-plane structured catalog (GET /internal/services)
	var groups [][]*Route
	if staticSvc != nil && len(staticSvc.Routes) > 0 {
		groups = append(groups, staticSvc.Routes)
	}
	if len(manifestRoutes) > 0 {
		groups = append(groups, manifestRoutes)
	}
	if cpSvc != nil && len(cpSvc.Routes) > 0 {
		groups = append(groups, cpSvc.Routes)
	}
	for _, list := range groups {
		for _, rt := range list {
			if params, ok := rt.match(method, upstreamSegs); ok {
				res.Route = rt.Path
				res.Params = params
				if rt.Node != "" {
					res.NodeID = params[rt.Node]
				}
				res.Permissions = rt.Permissions
				return res, nil
			}
		}
	}

	// Default-closed: reject unlisted paths unless explicitly opted in.
	if staticSvc == nil || !staticSvc.AllowUnlistedRoutes {
		res.Unlisted = true
	}
	return res, nil
}
