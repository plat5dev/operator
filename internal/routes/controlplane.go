package routes

import (
	"context"
	"encoding/json"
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

	"github.com/plat5dev/operator/internal/httpx"
)

// ControlPlaneSnapshot is the latest structured service catalog pulled from
// Plat5 control plane's GET /internal/services feed (Contract 6).
type ControlPlaneSnapshot struct {
	Revision int64
	Services map[string]*DiscoveredService
}

// DiscoveredService is one service from Plat5 control plane.
type DiscoveredService struct {
	Target  *url.URL
	Timeout time.Duration
	Builtin bool
	Routes  []*Route
}

// ControlPlanePoller long-polls GET {url}/internal/services and pushes snapshots into onSnapshot.
type ControlPlanePoller struct {
	baseURL    string
	client     *http.Client
	log        *slog.Logger
	onSnapshot func(*ControlPlaneSnapshot)
}

func NewControlPlanePoller(baseURL string, client *http.Client, log *slog.Logger, onSnapshot func(*ControlPlaneSnapshot)) *ControlPlanePoller {
	if client == nil {
		// Long poll waits up to 25s on the server; allow 35s client timeout.
		client = &http.Client{Transport: httpx.NewTransport(0), Timeout: 35 * time.Second}
	}
	return &ControlPlanePoller{
		baseURL:    strings.TrimRight(baseURL, "/"),
		client:     client,
		log:        log,
		onSnapshot: onSnapshot,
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
			p.log.Warn("control-plane services feed poll failed", "err", err, "retry_in", backoff.String())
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
			p.onSnapshot(snap)
			p.log.Info("control-plane services snapshot loaded", "revision", snap.Revision, "services", len(snap.Services))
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
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotModified || res.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, res.StatusCode, nil
	}
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, res.StatusCode, fmt.Errorf("status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, res.StatusCode, err
	}
	snap, err := ParseServicesFeed(raw)
	if err != nil {
		return nil, res.StatusCode, err
	}
	return snap, res.StatusCode, nil
}

type servicesFeed struct {
	Revision int64                           `json:"revision"`
	Services map[string]*servicesFeedService `json:"services"`
}

type servicesFeedService struct {
	URL      string               `json:"url"`
	Timeouts *servicesFeedTimeout `json:"timeouts"`
	Builtin  bool                 `json:"builtin"`
	Routes   []servicesFeedRoute  `json:"routes"`
}

type servicesFeedTimeout struct {
	Response string `json:"response"`
}

type servicesFeedRoute struct {
	Method      string          `json:"method"`
	Upstream    string          `json:"upstream"`
	Scope       string          `json:"scope"`
	NodeParam   string          `json:"node_param"`
	Permissions json.RawMessage `json:"permissions"`
}

var dottedIDRe = regexp.MustCompile(`^\{([a-z][a-z0-9_]*)\.id\}$`)

// ParseServicesFeed decodes a Plat5 control-plane GET /internal/services JSON body
// into a ControlPlaneSnapshot (Contract 6).
func ParseServicesFeed(raw []byte) (*ControlPlaneSnapshot, error) {
	var feed servicesFeed
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, fmt.Errorf("parse services feed: %w", err)
	}
	snap := &ControlPlaneSnapshot{
		Revision: feed.Revision,
		Services: make(map[string]*DiscoveredService, len(feed.Services)),
	}
	for name, svc := range feed.Services {
		if svc == nil || !nameRe.MatchString(name) {
			continue
		}
		target, err := parseURL(svc.URL)
		if err != nil {
			continue
		}
		var timeout time.Duration
		if svc.Timeouts != nil && svc.Timeouts.Response != "" {
			if d, err := time.ParseDuration(svc.Timeouts.Response); err == nil && d > 0 {
				timeout = d
			}
		}
		ds := &DiscoveredService{Target: target, Timeout: timeout, Builtin: svc.Builtin}
		type key struct {
			method string
			path   string
		}
		byKey := map[key]*Route{}
		var keys []key
		for _, sr := range svc.Routes {
			if !allowed[sr.Method] {
				continue
			}
			tpl, nodeParam, ok := normalizeServiceRoute(sr.Upstream, sr.NodeParam, sr.Scope)
			if !ok {
				continue
			}
			perms := parsePermissions(sr.Permissions)
			k := key{method: sr.Method, path: tpl}
			if existing, exists := byKey[k]; exists {
				if existing.Node == "" && nodeParam != "" {
					existing.Node = nodeParam
				}
				existing.Permissions = mergeStrings(existing.Permissions, perms)
				continue
			}
			r := &Route{
				Path:        tpl,
				Methods:     []string{sr.Method},
				Node:        nodeParam,
				Permissions: perms,
			}
			if err := r.compile(); err != nil {
				continue
			}
			byKey[k] = r
			keys = append(keys, k)
		}
		for _, k := range keys {
			ds.Routes = append(ds.Routes, byKey[k])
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

func parsePermissions(raw json.RawMessage) []string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal([]byte(trimmed), &single); err == nil && single != "" && single != "any_member" {
		return []string{single}
	}
	return nil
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
