// Package identity is the gateway's client of Plat5 identity's public service API: a
// node's chain, and a member in a tree. Contract: docs/reference/gateway.md#identity.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/plat5dev/operator/internal/httpx"
	"github.com/plat5dev/operator/internal/signing"
)

var (
	// ErrNotFound is a route node identity doesn't have.
	ErrNotFound = errors.New("node not found")
	// ErrNotActive is a member that isn't active in the tree, or isn't a member at all.
	ErrNotActive = errors.New("member not active in the tree")
	// ErrUnavailable is identity failing: unreachable, slow, or an answer that can't be.
	ErrUnavailable = errors.New("identity unavailable")
)

const (
	callTimeout = 2 * time.Second
	// Deeper than any tree of kinds; a longer walk is a loop.
	maxDepth = 32
	maxBody  = 64 << 10
)

// A kind name becomes a header name (X-Plat5-<Kind>-Id), so nothing else is accepted.
var kindRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// reservedKinds would collide with gateway-injected X-Plat5-Operator-Id,
// X-Plat5-Member-Id, or X-Plat5-Signature headers if ever returned by identity.
var reservedKinds = map[string]bool{
	"operator":  true,
	"member":    true,
	"signature": true,
}

func validKind(kind string) bool {
	return kindRe.MatchString(kind) && !reservedKinds[kind]
}

// Node is one node of a chain.
type Node struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Client queries Plat5 identity live on every request (no unbounded cross-request
// node cache so deleted nodes are never routed after deletion — O4-3).
type Client struct {
	base   string
	http   *http.Client
	signer *signing.Signer
}

// New is a client of identity's public base URL. httpClient is for tests; nil is a plain one.
// When signer is non-nil, outbound GET lookups carry an X-Plat5-Signature v2 header (plane=operator).
// Redirects are always disabled.
func New(baseURL string, httpClient *http.Client, signer *signing.Signer) *Client {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if httpClient == nil {
		httpClient = httpx.NoRedirectClient(httpx.NewTransport(0))
	} else if httpClient.CheckRedirect == nil {
		c := *httpClient
		c.CheckRedirect = refuseRedirect
		httpClient = &c
	}
	return &Client{base: strings.TrimRight(baseURL, "/"), http: httpClient, signer: signer}
}

// Chain returns the node and its ancestors, root first, live from GET /nodes/{id}.
// ErrNotFound means the node does not exist.
func (c *Client) Chain(ctx context.Context, nodeID, requestID string) ([]Node, error) {
	var node struct {
		ID        string  `json:"id"`
		Kind      string  `json:"kind"`
		ParentID  *string `json:"parent_id"`
		Ancestors []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"ancestors"`
	}
	status, err := c.get(ctx, "/nodes/"+url.PathEscape(nodeID), requestID, &node)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusNotFound:
		return nil, ErrNotFound
	case status != http.StatusOK:
		return nil, fmt.Errorf("%w: GET /nodes/%s answered %d", ErrUnavailable, nodeID, status)
	case node.ID != nodeID || !validKind(node.Kind):
		return nil, fmt.Errorf("%w: GET /nodes/%s answered a node that can't be", ErrUnavailable, nodeID)
	case node.ParentID == nil && len(node.Ancestors) != 0:
		return nil, fmt.Errorf("%w: GET /nodes/%s root node has ancestors", ErrUnavailable, nodeID)
	case node.ParentID != nil && (*node.ParentID == "" || len(node.Ancestors) == 0 || node.Ancestors[len(node.Ancestors)-1].ID != *node.ParentID):
		return nil, fmt.Errorf("%w: GET /nodes/%s answered inconsistent ancestors", ErrUnavailable, nodeID)
	case len(node.Ancestors)+1 > maxDepth:
		return nil, fmt.Errorf("%w: chain of %s deeper than %d", ErrUnavailable, nodeID, maxDepth)
	}

	chain := make([]Node, 0, len(node.Ancestors)+1)
	seen := make(map[string]struct{}, len(node.Ancestors)+1)
	for _, a := range node.Ancestors {
		if a.ID == "" || !validKind(a.Kind) {
			return nil, fmt.Errorf("%w: GET /nodes/%s answered an ancestor that can't be", ErrUnavailable, nodeID)
		}
		if _, dup := seen[a.ID]; dup {
			return nil, fmt.Errorf("%w: GET /nodes/%s answered duplicate ancestor %s", ErrUnavailable, nodeID, a.ID)
		}
		seen[a.ID] = struct{}{}
		chain = append(chain, Node{Kind: a.Kind, ID: a.ID})
	}
	if _, dup := seen[node.ID]; dup {
		return nil, fmt.Errorf("%w: GET /nodes/%s lists itself as an ancestor", ErrUnavailable, nodeID)
	}
	chain = append(chain, Node{Kind: node.Kind, ID: node.ID})
	return chain, nil
}

// Member is the type of a member active in the tree rooted at rootID: user or
// service_account. Always fetched live so removed/suspended members are refused immediately.
func (c *Client) Member(ctx context.Context, rootID, memberID, requestID string) (string, error) {
	var m struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status string `json:"status"`
	}
	status, err := c.get(ctx, "/nodes/"+url.PathEscape(rootID)+"/members/"+url.PathEscape(memberID), requestID, &m)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusNotFound:
		return "", ErrNotActive
	case status != http.StatusOK:
		return "", fmt.Errorf("%w: member lookup answered %d", ErrUnavailable, status)
	case m.ID != memberID || (m.Type != "user" && m.Type != "service_account"):
		return "", fmt.Errorf("%w: member lookup answered a member that can't be", ErrUnavailable)
	case m.Status != "active":
		return "", ErrNotActive
	}
	return m.Type, nil
}

// get decodes a 200 body into dst and returns the status. Err is identity unreachable.
func (c *Client) get(ctx context.Context, path, requestID string, dst any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-ID", requestID)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
	if c.signer != nil {
		c.signer.SignRequest(req, requestID, nil)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxBody))
		return res.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(dst); err != nil {
		return 0, fmt.Errorf("%w: GET %s: %v", ErrUnavailable, path, err)
	}
	return res.StatusCode, nil
}
