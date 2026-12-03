package gateway

import (
	"encoding/json"
	"strings"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/auth"
	"github.com/plat5dev/operator/internal/authorizer"
	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
)

func buildAuthZENSubject(op *auth.Operator) authorizer.Subject {
	props := map[string]any{"issuer": op.Issuer}
	if op.Email != "" {
		props["email"] = op.Email
	}
	if op.ClientID != "" {
		props["client_id"] = op.ClientID
	}
	if len(op.Claims) > 0 {
		props["claims"] = op.Claims
	}
	return authorizer.Subject{
		Type:       "operator",
		ID:         op.ID,
		Properties: props,
	}
}

func buildAuthZENAction(method string, m *routes.Resolution, asMember, memberType, reason string) authorizer.Action {
	props := map[string]any{
		"service": m.Service,
		"method":  method,
		"path":    m.UpstreamPath,
	}
	if m.Route != "" {
		props["route"] = m.Route
	}
	if asMember != "" {
		props["acting_as"] = asMember
		if memberType != "" {
			props["acting_as_type"] = memberType
		}
	}
	if reason != "" {
		props["reason"] = reason
	}
	return authorizer.Action{Name: strings.ToLower(method), Properties: props}
}

func buildAuthZENResource(m *routes.Resolution, chain []identity.Node) authorizer.Resource {
	if len(chain) > 0 {
		leaf := chain[len(chain)-1]
		nodes := make([]map[string]string, len(chain))
		props := map[string]any{
			"root_id": chain[0].ID,
		}
		for i, n := range chain {
			nodes[i] = map[string]string{"kind": n.Kind, "id": n.ID}
			props[n.Kind+"_id"] = n.ID
		}
		props["nodes"] = nodes
		if len(m.Permissions) > 0 {
			props["plat5_permissions"] = m.Permissions
		}
		return authorizer.Resource{Type: leaf.Kind, ID: leaf.ID, Properties: props}
	}
	var props map[string]any
	if len(m.Permissions) > 0 {
		props = map[string]any{
			"plat5_permissions": m.Permissions,
		}
	}
	return authorizer.Resource{Type: "service", ID: m.Service, Properties: props}
}

func buildAuthZENRequest(op *auth.Operator, m *routes.Resolution, method string, res resolved, asMember, reason, ip, reqID string) authorizer.Request {
	reqCtx := map[string]any{
		"client_ip":  ip,
		"request_id": reqID,
	}
	if len(m.Params) > 0 {
		reqCtx["params"] = m.Params
	}
	return authorizer.Request{
		Subject:  buildAuthZENSubject(op),
		Action:   buildAuthZENAction(method, m, asMember, res.memberType, reason),
		Resource: buildAuthZENResource(m, res.found()),
		Context:  reqCtx,
	}
}

// marshalPolicyReasonDetails sanitizes decision.Reason via audit.Text (stripping NULs
// and invalid UTF-8) and fits the resulting JSON object within audit.MaxDetailsBytes.
func marshalPolicyReasonDetails(reason string) json.RawMessage {
	clean := strings.TrimSpace(audit.Text(reason))
	if clean == "" {
		return nil
	}
	for len(clean) > 0 {
		raw, err := json.Marshal(map[string]string{"policy_reason": clean})
		if err == nil && len(raw) <= audit.MaxDetailsBytes {
			return raw
		}
		// Trim by half the excess bytes on rune boundary until JSON fits.
		maxBytes := len(clean) - max(1, (len(raw)-audit.MaxDetailsBytes)/2)
		if maxBytes <= 0 {
			return nil
		}
		clean = audit.TruncateBytes(clean, maxBytes)
	}
	return nil
}
