package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/plat5dev/operator/internal/apierr"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
)

const (
	maxAccessRoutesBodyBytes       = 256 << 10
	maxAccessRoutesChecks          = 100
	maxAccessRoutesIdentityLookups = 20
	maxCheckPathLen                = 2048
	accessRoutesTimeout            = 5 * time.Second
)

var errTooManyIdentityLookups = errors.New("too many distinct identity lookups")

var allowedCheckMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true,
}

type accessRoutesRequest struct {
	Checks []accessRouteCheck `json:"checks"`
}

type accessRouteCheck struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	AsMember string `json:"as_member,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type accessRouteResult struct {
	Allowed bool `json:"allowed"`
}

func (g *Gateway) handleAccessRoutes(w http.ResponseWriter, r *http.Request, reqID, ip string, op *auth.Operator) {
	timeout := g.accessRoutesTimeout
	if timeout <= 0 {
		timeout = accessRoutesTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	r = r.WithContext(ctx)

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(timeout))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAccessRoutesBodyBytes+1))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		apierr.InvalidRequest(w, r)
		return
	}
	if len(body) > maxAccessRoutesBodyBytes {
		apierr.PayloadTooLarge(w, r, maxAccessRoutesBodyBytes)
		return
	}
	var req accessRoutesRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.ValidationFields(w, r, "Request body must be valid JSON.", apierr.Field{
			Path:    "body",
			Message: "Request body must be valid JSON.",
		})
		return
	}
	if len(req.Checks) < 1 || len(req.Checks) > maxAccessRoutesChecks {
		apierr.ValidationFields(w, r, "", apierr.Field{
			Path:    "checks",
			Message: fmt.Sprintf("checks must contain between 1 and %d items.", maxAccessRoutesChecks),
		})
		return
	}

	var fieldErrs []apierr.Field
	for i, c := range req.Checks {
		prefix := fmt.Sprintf("checks[%d].", i)
		if !allowedCheckMethods[c.Method] {
			fieldErrs = append(fieldErrs, apierr.Field{
				Path:    prefix + "method",
				Message: "method must be one of GET, HEAD, POST, PUT, PATCH, DELETE.",
			})
		}
		if !validCheckPath(c.Path) {
			fieldErrs = append(fieldErrs, apierr.Field{
				Path:    prefix + "path",
				Message: "path must start with '/' and contain only visible ASCII without query or fragment.",
			})
		}
		if c.AsMember != "" && !httpx.ValidSegmentID(strings.TrimSpace(c.AsMember), maxMemberIDLen) {
			fieldErrs = append(fieldErrs, apierr.Field{
				Path:    prefix + "as_member",
				Message: "as_member must be a valid member identifier.",
			})
		}
		if c.Reason != "" && !validReason(strings.TrimSpace(c.Reason)) {
			fieldErrs = append(fieldErrs, apierr.Field{
				Path:    prefix + "reason",
				Message: "reason must be valid UTF-8 without control characters within 256 characters.",
			})
		}
	}
	if len(fieldErrs) > 0 {
		apierr.ValidationFields(w, r, "", fieldErrs...)
		return
	}

	// Resolve routes purely in memory first so we can fail closed (503) if
	// control-plane discovery is still cold, and reject batches whose worst-case
	// distinct node + (node, as_member) lookups exceed maxAccessRoutesIdentityLookups
	// BEFORE issuing any network calls to identity (prevents 200 vs 422 node
	// existence oracle when a nonexistent node short-circuits member lookups).
	type parsedCheck struct {
		res      *routes.Resolution
		asMember string
		reason   string
		skip     bool
	}
	type nodeMemberKey struct {
		nodeID, memberID string
	}
	parsed := make([]parsedCheck, len(req.Checks))
	uniqueNodes := make(map[string]struct{}, len(req.Checks))
	uniqueNodeMembers := make(map[nodeMemberKey]struct{})
	for i, c := range req.Checks {
		m, pathErr := g.registry.Resolve(c.Method, c.Path)
		if errors.Is(pathErr, routes.ErrControlPlaneNotReady) {
			apierr.Unavailable(w, r)
			return
		}
		if pathErr != nil || m == nil || m.Unlisted {
			parsed[i].skip = true
			continue
		}
		asMember := strings.TrimSpace(c.AsMember)
		reason := strings.TrimSpace(c.Reason)
		if asMember != "" && m.NodeID == "" {
			parsed[i].skip = true
			continue
		}
		parsed[i] = parsedCheck{
			res:      m,
			asMember: asMember,
			reason:   reason,
		}
		if m.NodeID != "" {
			uniqueNodes[m.NodeID] = struct{}{}
			if asMember != "" {
				uniqueNodeMembers[nodeMemberKey{nodeID: m.NodeID, memberID: asMember}] = struct{}{}
			}
		}
	}
	if len(uniqueNodes)+len(uniqueNodeMembers) > maxAccessRoutesIdentityLookups {
		apierr.ValidationFields(w, r, "", apierr.Field{
			Path:    "checks",
			Message: fmt.Sprintf("checks require more than %d distinct identity lookups.", maxAccessRoutesIdentityLookups),
		})
		return
	}

	// Per-request deduplication and hard lookup cap for identity calls (no cross-request cache).
	type chainResult struct {
		chain []identity.Node
		err   error
	}
	type memberKey struct {
		rootID, memberID string
	}
	type memberResult struct {
		memberType string
		err        error
	}
	chainCache := make(map[string]chainResult, len(uniqueNodes))
	memberCache := make(map[memberKey]memberResult)
	ident := g.currentIdentity()
	identityLookups := 0

	resolveDedup := func(nodeID, asMember string) resolved {
		var out resolved
		if nodeID == "" {
			return out
		}
		if ident == nil {
			out.err = identity.ErrUnavailable
			return out
		}
		cr, ok := chainCache[nodeID]
		if !ok {
			if identityLookups >= maxAccessRoutesIdentityLookups {
				out.err = errTooManyIdentityLookups
				return out
			}
			identityLookups++
			cr.chain, cr.err = ident.Chain(ctx, nodeID, reqID)
			chainCache[nodeID] = cr
		}
		out.chain, out.err = cr.chain, cr.err
		if out.err != nil || asMember == "" {
			return out
		}
		mk := memberKey{rootID: out.chain[0].ID, memberID: asMember}
		mr, ok := memberCache[mk]
		if !ok {
			if identityLookups >= maxAccessRoutesIdentityLookups {
				out.err = errTooManyIdentityLookups
				return out
			}
			identityLookups++
			mr.memberType, mr.err = ident.Member(ctx, mk.rootID, mk.memberID, reqID)
			memberCache[mk] = mr
		}
		out.memberType, out.err = mr.memberType, mr.err
		return out
	}

	results := make([]accessRouteResult, len(req.Checks))
	var batchIndices []int
	var batchItems []authorizer.BatchItem

	for i, c := range req.Checks {
		pc := parsed[i]
		if pc.skip {
			results[i] = accessRouteResult{Allowed: false}
			continue
		}
		m := pc.res
		res := resolveDedup(m.NodeID, pc.asMember)
		if res.err != nil {
			if errors.Is(res.err, errTooManyIdentityLookups) {
				apierr.ValidationFields(w, r, "", apierr.Field{
					Path:    "checks",
					Message: fmt.Sprintf("checks require more than %d distinct identity lookups.", maxAccessRoutesIdentityLookups),
				})
				return
			}
			if errors.Is(res.err, identity.ErrNotFound) || errors.Is(res.err, identity.ErrNotActive) {
				results[i] = accessRouteResult{Allowed: false}
				continue
			}
			g.log.ErrorContext(ctx, "identity unavailable during /access/routes", "request_id", reqID, "err", res.err)
			apierr.Unavailable(w, r)
			return
		}
		item := authorizer.BatchItem{
			Action:   buildAuthZENAction(c.Method, m, pc.asMember, res.memberType, pc.reason),
			Resource: buildAuthZENResource(m, res.found()),
		}
		if len(m.Params) > 0 {
			item.Context = map[string]any{"params": m.Params}
		}
		batchIndices = append(batchIndices, i)
		batchItems = append(batchItems, item)
	}

	if len(batchItems) > 0 {
		if authz := g.currentAuthorizer(); authz == nil {
			for _, idx := range batchIndices {
				results[idx] = accessRouteResult{Allowed: true}
			}
		} else {
			evals, err := authz.EvaluateBatch(ctx, buildAuthZENSubject(op), map[string]any{
				"client_ip":  ip,
				"request_id": reqID,
			}, batchItems)
			if err != nil {
				g.log.ErrorContext(ctx, "authorizer unavailable during /access/routes", "request_id", reqID, "err", err)
				apierr.Unavailable(w, r)
				return
			}
			for j, idx := range batchIndices {
				// Omit policy denial reason on allowed:false so /access/routes cannot
				// act as an unaudited cross-tenant node/member existence oracle
				// distinguishing pre-AuthZEN ErrNotFound/ErrNotActive from AuthZEN denials.
				results[idx] = accessRouteResult{
					Allowed: evals[j].Allowed,
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"checks": results})
}

func validCheckPath(p string) bool {
	if len(p) == 0 || len(p) > maxCheckPathLen || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e || p[i] == '?' || p[i] == '#' {
			return false
		}
	}
	return true
}
