package gateway

import (
	"net/http"
	"time"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/routes"
)

func intent(r *http.Request, id string, at time.Time, ip string, op *auth.Operator, m *routes.Resolution, member, reason string, res resolved) *audit.Intent {
	in := &audit.Intent{
		RequestID:  id,
		OccurredAt: audit.Timestamp(at),
		Actor: audit.Actor{
			Issuer:     audit.TruncateBytes(op.Issuer, audit.MaxActorBytes),
			OperatorID: audit.TruncateBytes(op.ID, audit.MaxActorBytes),
			Email:      optional(op.Email, audit.MaxActorBytes),
			ClientID:   optional(op.ClientID, audit.MaxActorBytes),
		},
		Nodes:     []audit.Node{},
		Method:    r.Method,
		Params:    map[string]string{},
		IP:        audit.TruncateBytes(ip, audit.MaxIPLen),
		UserAgent: audit.UserAgent(r.UserAgent()),
	}
	if reason != "" {
		rVal := reason
		in.Reason = &rVal
	}
	if m == nil {
		path := audit.Path(r.URL.EscapedPath())
		in.Path = &path
		return in
	}
	service := m.Service
	in.Service = &service
	if m.Route == "" {
		// Known service, unlisted path.
		path := audit.Path(m.UpstreamPath)
		in.Path = &path
		return in
	}
	template := m.Route
	in.Route = &template
	for k, v := range m.Params {
		in.Params[k] = audit.TruncateBytes(v, audit.MaxParamValueBytes)
	}
	if chain := res.found(); len(chain) > 0 {
		for _, n := range chain {
			in.Nodes = append(in.Nodes, audit.Node{Kind: n.Kind, ID: n.ID})
		}
		root := chain[0].ID
		in.RootID = &root
	}
	if res.memberType != "" {
		in.ActingAs = &audit.ActingAs{MemberID: member, Type: res.memberType}
	}
	return in
}

func optional(s string, maxBytes int) *string {
	if s == "" {
		return nil
	}
	s = audit.TruncateBytes(s, maxBytes)
	return &s
}

// logRequest logs structured request telemetry to stdout without PII:
// operator_email and raw route params stay exclusively in operator-audit (B-5).
func (g *Gateway) logRequest(r *http.Request, id string, op *auth.Operator, m *routes.Resolution, member, reason string, res resolved, status int, d time.Duration) {
	attrs := []any{
		"request_id", id,
		"method", r.Method,
		"status", status,
		"duration_ms", d.Milliseconds(),
	}
	if op != nil {
		attrs = append(attrs, "operator_id", op.ID)
	}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	if m != nil {
		attrs = append(attrs, "service", m.Service)
		if m.Route != "" {
			attrs = append(attrs, "route", m.Route)
		} else {
			attrs = append(attrs, "path", m.UpstreamPath)
		}
		if chain := res.found(); len(chain) > 0 {
			attrs = append(attrs, "root_id", chain[0].ID, "node_id", chain[len(chain)-1].ID)
		}
		if res.memberType != "" {
			attrs = append(attrs, "member_id", member)
		}
	}
	g.log.InfoContext(r.Context(), "request", attrs...)
}
