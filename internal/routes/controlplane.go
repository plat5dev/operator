package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	plat5cfg "github.com/plat5dev/plat5/pkg/config"

	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/metrics"
)

const maxServicesFeedBytes = 8 << 20

// refusedSnapshotError wraps deterministic snapshot validation refusals carrying
// the refused revision so ControlPlanePoller can advance its cursor past that
// revision and wait for rev+1 instead of repeatedly polling the same bad snapshot.
type refusedSnapshotError struct {
	revision int64
	err      error
}

func (e *refusedSnapshotError) Error() string { return e.err.Error() }
func (e *refusedSnapshotError) Unwrap() error { return e.err }

// SupportedControlPlaneFeatures lists the control-plane snapshot enforcement features
// this operator build understands (B-1). Unknown features in required_features cause
// the snapshot to be deterministically refused.
var SupportedControlPlaneFeatures = []string{
	plat5cfg.FeatureAuthorizerRequireRoles,
}

// ControlPlaneSnapshot is the latest structured service catalog pulled from
// Plat5 control plane's GET /internal/services feed (Contract 6).
type ControlPlaneSnapshot struct {
	Revision int64
	Services map[string]*DiscoveredService
}

// DiscoveredService is one service from Plat5 control plane.
type DiscoveredService struct {
	Target         *url.URL
	ConnectTimeout time.Duration
	Timeout        time.Duration
	Builtin        bool
	Routes         []*Route
}

// ControlPlanePoller long-polls GET {url}/internal/services and pushes snapshots into onSnapshot.
type ControlPlanePoller struct {
	baseURL    string
	client     *http.Client
	log        *slog.Logger
	onSnapshot func(*ControlPlaneSnapshot)

	revision *metrics.Gauge
	refused  *metrics.Counter
}

func NewControlPlanePoller(baseURL string, client *http.Client, log *slog.Logger, onSnapshot func(*ControlPlaneSnapshot)) *ControlPlanePoller {
	return NewControlPlanePollerWithMetrics(baseURL, client, nil, log, onSnapshot)
}

func NewControlPlanePollerWithMetrics(baseURL string, client *http.Client, reg *metrics.Registry, log *slog.Logger, onSnapshot func(*ControlPlaneSnapshot)) *ControlPlanePoller {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if client == nil {
		// Long poll waits up to 25s on the server; allow 35s client timeout.
		client = &http.Client{
			Transport:     httpx.NewTransport(0),
			Timeout:       35 * time.Second,
			CheckRedirect: refuseRedirect,
		}
	} else if client.CheckRedirect == nil {
		cp := *client
		cp.CheckRedirect = refuseRedirect
		client = &cp
	}
	var revGauge *metrics.Gauge
	var refCounter *metrics.Counter
	if reg != nil {
		revGauge = reg.Gauge("operator_config_revision",
			"Control-plane revision served by this operator gateway replica.")
		refCounter = reg.Counter("operator_config_refused_total",
			"Control-plane service catalog snapshots refused by this operator replica.")
	}
	return &ControlPlanePoller{
		baseURL:    strings.TrimRight(baseURL, "/"),
		client:     client,
		log:        log,
		onSnapshot: onSnapshot,
		revision:   revGauge,
		refused:    refCounter,
	}
}

// Run polls until ctx is cancelled.
func (p *ControlPlanePoller) Run(ctx context.Context) {
	var after int64
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		snap, status, err := p.pollOnce(ctx, after)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			var refused *refusedSnapshotError
			if errors.As(err, &refused) && refused.revision > after {
				after = refused.revision
				backoff = time.Second
				if p.log != nil {
					p.log.Warn("control-plane services snapshot refused; waiting for newer revision",
						"revision", refused.revision, "err", err)
				}
				continue
			}
			if p.log != nil {
				p.log.Warn("control-plane services feed poll failed", "err", err, "retry_in", backoff.String())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 15*time.Second)
		case status == http.StatusNotModified || status == http.StatusNoContent:
			backoff = time.Second
		case status == http.StatusNotFound:
			// Control plane has no applied revision yet.
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		case snap != nil:
			backoff = time.Second
			after = snap.Revision
			if ctx.Err() != nil {
				return
			}
			if p.revision != nil {
				p.revision.Set(float64(snap.Revision))
			}
			p.onSnapshot(snap)
			if p.log != nil {
				p.log.Info("control-plane services snapshot loaded", "revision", snap.Revision, "services", len(snap.Services))
			}
		}
	}
}

func (p *ControlPlanePoller) pollOnce(ctx context.Context, after int64) (*ControlPlaneSnapshot, int, error) {
	endpoint := p.baseURL + "/internal/services"
	if after > 0 {
		endpoint += "?after=" + strconv.FormatInt(after, 10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotModified || res.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, res.StatusCode, nil
	}
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, res.StatusCode, fmt.Errorf("status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxServicesFeedBytes+1))
	if err != nil {
		return nil, res.StatusCode, err
	}
	if len(raw) > maxServicesFeedBytes {
		if p.refused != nil {
			p.refused.Inc()
		}
		return nil, res.StatusCode, fmt.Errorf("services feed exceeds %d bytes", maxServicesFeedBytes)
	}
	snap, err := ParseServicesFeedWithLogger(raw, p.log)
	if err != nil {
		if p.refused != nil {
			p.refused.Inc()
		}
		return nil, res.StatusCode, err
	}
	return snap, res.StatusCode, nil
}

var dottedIDRe = regexp.MustCompile(`^\{([a-z][a-z0-9_]*)\.id\}$`)

// ParseServicesFeed decodes a Plat5 control-plane GET /internal/services JSON body
// into a ControlPlaneSnapshot using the canonical plat5/pkg/config contract parser.
func ParseServicesFeed(raw []byte) (*ControlPlaneSnapshot, error) {
	return ParseServicesFeedWithLogger(raw, nil)
}

// ParseServicesFeedWithLogger decodes a GET /internal/services body, enforces
// required_features (B-1), parses timeouts.connect and timeouts.read, sorts routes
// by literal-before-param specificity, and logs warnings for any skipped routes.
func ParseServicesFeedWithLogger(raw []byte, log *slog.Logger) (*ControlPlaneSnapshot, error) {
	feed, err := plat5cfg.ParseServicesFeed(raw)
	if err != nil {
		var hdr struct {
			Revision int64 `json:"revision"`
		}
		if json.Unmarshal(raw, &hdr) == nil && hdr.Revision > 0 {
			return nil, &refusedSnapshotError{
				revision: hdr.Revision,
				err:      fmt.Errorf("parse services feed: %w", err),
			}
		}
		return nil, fmt.Errorf("parse services feed: %w", err)
	}
	if missing := plat5cfg.CheckRequiredFeatures(feed.RequiredFeatures, SupportedControlPlaneFeatures); len(missing) > 0 {
		return nil, &refusedSnapshotError{
			revision: feed.Revision,
			err: fmt.Errorf("services feed revision %d requires unsupported features: %s",
				feed.Revision, strings.Join(missing, ", ")),
		}
	}

	snap := &ControlPlaneSnapshot{
		Revision: feed.Revision,
		Services: make(map[string]*DiscoveredService, len(feed.Services)),
	}

	serviceNames := make([]string, 0, len(feed.Services))
	for name := range feed.Services {
		serviceNames = append(serviceNames, name)
	}
	sort.Strings(serviceNames)

	for _, name := range serviceNames {
		svc := feed.Services[name]
		if !nameRe.MatchString(name) {
			if log != nil {
				log.Warn("skipping control-plane service with invalid name", "service", name)
			}
			continue
		}
		target, err := parseURL(svc.URL)
		if err != nil {
			if log != nil {
				log.Warn("skipping control-plane service with invalid url", "service", name, "url", svc.URL, "err", err)
			}
			continue
		}
		var connectTimeout, readTimeout time.Duration
		if svc.Timeouts.Connect != "" {
			if secs, ok := plat5cfg.ParseDurationSecs(svc.Timeouts.Connect); ok && secs > 0 {
				connectTimeout = time.Duration(secs) * time.Second
			} else if d, err := time.ParseDuration(svc.Timeouts.Connect); err == nil && d > 0 {
				connectTimeout = d
			} else if log != nil {
				log.Warn("ignoring invalid control-plane connect timeout", "service", name, "connect", svc.Timeouts.Connect)
			}
		}
		if svc.Timeouts.Read != "" {
			if secs, ok := plat5cfg.ParseDurationSecs(svc.Timeouts.Read); ok && secs > 0 {
				readTimeout = time.Duration(secs) * time.Second
			} else if d, err := time.ParseDuration(svc.Timeouts.Read); err == nil && d > 0 {
				readTimeout = d
			} else if log != nil {
				log.Warn("ignoring invalid control-plane read timeout", "service", name, "read", svc.Timeouts.Read)
			}
		}

		ds := &DiscoveredService{
			Target:         target,
			ConnectTimeout: connectTimeout,
			Timeout:        readTimeout,
			Builtin:        svc.Builtin,
		}
		type key struct {
			method string
			mask   string
		}
		byKey := map[key]*Route{}
		var keys []key
		for _, sr := range svc.Routes {
			if !allowed[sr.Method] {
				if log != nil {
					log.Warn("skipping control-plane route with unsupported method", "service", name, "method", sr.Method, "upstream", sr.Upstream)
				}
				continue
			}
			tpl, nodeParam, ok := normalizeServiceRoute(sr.Upstream, sr.NodeParam, sr.Scope)
			if !ok {
				if log != nil {
					log.Warn("skipping control-plane route with invalid upstream template", "service", name, "method", sr.Method, "upstream", sr.Upstream)
				}
				continue
			}
			perms := extractCatalogPermissions(sr.Permissions)
			r := &Route{
				Path:        tpl,
				Methods:     []string{sr.Method},
				Node:        nodeParam,
				Permissions: perms,
			}
			if err := r.compile(); err != nil {
				if log != nil {
					log.Warn("skipping control-plane route that failed compile", "service", name, "method", sr.Method, "path", tpl, "err", err)
				}
				continue
			}
			k := key{method: sr.Method, mask: routeStructuralMask(r)}
			if existing, exists := byKey[k]; exists {
				mergeCatalogRoute(existing, r)
				continue
			}
			byKey[k] = r
			keys = append(keys, k)
		}
		for _, k := range keys {
			ds.Routes = append(ds.Routes, byKey[k])
		}
		if err := validateAndSortRoutes(ds.Routes); err != nil {
			return nil, &refusedSnapshotError{
				revision: feed.Revision,
				err:      fmt.Errorf("services feed service %q: %w", name, err),
			}
		}
		snap.Services[name] = ds
	}
	return snap, nil
}

// normalizeServiceRoute converts a structured control-plane route's upstream template
// (e.g. "/projects/{project.id}/plans/{plan_id}" with node_param "project.id") into an
// operator route template "/projects/{project_id}/plans/{plan_id}" with bare node param "project_id".
func normalizeServiceRoute(upstream, rawNodeParam, scope string) (template string, nodeParam string, ok bool) {
	if !strings.HasPrefix(upstream, "/") || upstream == "/" {
		return "", "", false
	}
	// Normalize declared node_param ("project.id" -> "project_id", bare "node_id" stays "node_id").
	if rawNodeParam != "" {
		if base, isDot := strings.CutSuffix(rawNodeParam, ".id"); isDot {
			nodeParam = base + "_id"
		} else {
			nodeParam = rawNodeParam
		}
	}
	parts := strings.Split(upstream[1:], "/")
	out := make([]string, len(parts))
	for i, seg := range parts {
		if m := dottedIDRe.FindStringSubmatch(seg); m != nil {
			kind := m[1]
			param := kind + "_id"
			out[i] = "{" + param + "}"
			if nodeParam == "" && scope != "" && scope != "user" && scope != "public" && kind == scope {
				nodeParam = param
			}
			continue
		}
		out[i] = seg
	}
	return "/" + strings.Join(out, "/"), nodeParam, true
}

func routeStructuralMask(r *Route) string {
	var b strings.Builder
	for _, seg := range r.segments {
		b.WriteByte('/')
		if seg.param != "" {
			b.WriteString("{}")
		} else {
			b.WriteString(seg.literal)
		}
	}
	return b.String()
}

// mergeCatalogRoute folds two control-plane routes that map to the exact same
// upstream path shape (for example, /nodes/{organization_id}/audit-events and
// /nodes/{project_id}/audit-events on a multi-kind hierarchy) into a single
// canonical route template, unifying differing node parameter names to "node_id".
func mergeCatalogRoute(dst, src *Route) {
	dst.Permissions = mergeStrings(dst.Permissions, src.Permissions)
	changed := false
	for i := range dst.segments {
		if dst.segments[i].param == "" || src.segments[i].param == "" {
			continue
		}
		if dst.segments[i].param == src.segments[i].param {
			if dst.Node == "" && src.Node == src.segments[i].param {
				dst.Node = dst.segments[i].param
			}
			continue
		}
		if dst.Node == dst.segments[i].param || src.Node == src.segments[i].param {
			targetName := "node_id"
			for j, other := range dst.segments {
				if j != i && other.param == targetName {
					targetName = dst.segments[i].param
					break
				}
			}
			dst.segments[i].param = targetName
			dst.Node = targetName
			changed = true
		}
	}
	if changed {
		var b strings.Builder
		for _, seg := range dst.segments {
			b.WriteByte('/')
			if seg.param != "" {
				b.WriteByte('{')
				b.WriteString(seg.param)
				b.WriteByte('}')
			} else {
				b.WriteString(seg.literal)
			}
		}
		dst.Path = b.String()
	}
}

func extractCatalogPermissions(req *plat5cfg.Required) []string {
	if req == nil || req.AnyMember || len(req.Permissions) == 0 {
		return nil
	}
	cp := make([]string, len(req.Permissions))
	copy(cp, req.Permissions)
	return cp
}

func mergeStrings(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
