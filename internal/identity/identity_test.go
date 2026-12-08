package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/operator/internal/signing"
)

// Ids as Plat5 has them: lowercase ULIDs.
const (
	orgID       = "01jbx9q3t5vk8m2n4p6r7s8t9w"
	projectID   = "01jbx9r2c4dk6m8n0p2q4r6s8t"
	envID       = "01jbx9y2m4n6p8q0r2s4t6v8w0"
	badAncID    = "01jbx9z5x7y9z1a3b5c7d9e1f3"
	mismatchID  = "01jbxa0g2h4j6k8m0n2p4q6r8s"
	liarID      = "01jbxa1t3v5w7x9y1z3a5b7c9d"
	otherID     = "01jbxa2e4f6g8h0j2k4m6n8p0q"
	missingID   = "01jbx9v3f5g7h9j1k3m5n7p9q1"
	selfLoopID  = "01jbxa3q5r7s9t1v3w5x7y9z1a"
	rootWithAnc = "01jbxa4b3c5d7e9f1g3h5j7k9m"
	danaID      = "01jbyb0d1e2f3g4h5j6k7m8n9p"
	ciID        = "01jbyb1q2r3s4t5v6w7x8y9z0a"
	goneID      = "01jbyb2a3b4c5d6e7f8g9h0j1k"
	suspendedID = "01jbyb3m4n5p6q7r8s9t0v1w2x"
	nobodyID    = "01jbyb4y5z6a7b8c9d0e1f2g3h"
	strangeID   = "01jbyb6w7x8y9z0a1b2c3d4e5f"
)

// fake serves GET /nodes/{id} and GET /nodes/{root}/members/{member} from maps.
type fake struct {
	nodes   map[string]map[string]any
	members map[string]map[string]any // root/member → member
	calls   atomic.Int64
	status  int // when set, every answer
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if r.Header.Get("X-Request-ID") != "req-1" {
		http.Error(w, "no request id", http.StatusTeapot)
		return
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/nodes/"), "/")
	var v map[string]any
	switch len(parts) {
	case 1:
		v = f.nodes[parts[0]]
	case 3:
		v = f.members[parts[0]+"/"+parts[2]]
	}
	if v == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func anc(id, kind string) map[string]any {
	return map[string]any{"id": id, "kind": kind, "slug": kind, "display_name": kind}
}

func node(id, kind string, parent any, ancestors ...map[string]any) map[string]any {
	if ancestors == nil {
		ancestors = []map[string]any{}
	}
	return map[string]any{
		"id": id, "kind": kind, "parent_id": parent, "root_id": orgID,
		"status": "active", "ancestors": ancestors,
	}
}

func newFake() *fake {
	return &fake{
		nodes: map[string]map[string]any{
			orgID:       node(orgID, "organization", nil),
			projectID:   node(projectID, "project", orgID, anc(orgID, "organization")),
			envID:       node(envID, "environment", projectID, anc(orgID, "organization"), anc(projectID, "project")),
			badAncID:    node(badAncID, "project", orgID), // parent_id set but ancestors empty
			mismatchID:  node(mismatchID, "project", projectID, anc(orgID, "organization")),
			rootWithAnc: node(rootWithAnc, "organization", nil, anc(orgID, "organization")),
			selfLoopID:  node(selfLoopID, "folder", selfLoopID, anc(selfLoopID, "folder")),
			liarID:      node(otherID, "project", nil),
		},
		members: map[string]map[string]any{
			orgID + "/" + danaID:      {"id": danaID, "type": "user", "status": "active"},
			orgID + "/" + ciID:        {"id": ciID, "type": "service_account", "status": "active"},
			orgID + "/" + goneID:      {"id": goneID, "type": "user", "status": "removed"},
			orgID + "/" + suspendedID: {"id": suspendedID, "type": "user", "status": "suspended"},
			orgID + "/" + strangeID:   {"id": strangeID, "type": "operator", "status": "active"},
		},
	}
}

func TestChain(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New(srv.URL+"/", nil, nil)
	ctx := context.Background()

	chain, err := c.Chain(ctx, envID, "req-1")
	if err != nil {
		t.Fatal(err)
	}
	want := []Node{{"organization", orgID}, {"project", projectID}, {"environment", envID}}
	if len(chain) != len(want) {
		t.Fatalf("chain = %v", chain)
	}
	for i := range want {
		if chain[i] != want[i] {
			t.Fatalf("chain = %v, want %v", chain, want)
		}
	}
	// One HTTP call resolves the full chain via ancestors.
	if f.calls.Load() != 1 {
		t.Fatalf("cold 3-level chain made %d calls, want 1", f.calls.Load())
	}

	// O4-3: No cross-request cache — deleting a node is observed immediately.
	delete(f.nodes, envID)
	if _, err := c.Chain(ctx, envID, "req-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted node must not be served from stale cache: got %v, want ErrNotFound", err)
	}

	// Reserved node kinds (operator, member, signature) are rejected to prevent X-Plat5-* header collisions.
	for _, reserved := range []string{"operator", "member", "signature"} {
		badID := "01jbxa99999999999999999999"
		f.nodes[badID] = node(badID, reserved, nil)
		if _, err := c.Chain(ctx, badID, "req-1"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("reserved kind %q: got %v, want ErrUnavailable", reserved, err)
		}
	}

	if _, err := c.Chain(ctx, missingID, "req-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing node: %v", err)
	}
	for name, id := range map[string]string{
		"empty ancestors with parent": badAncID,
		"parent mismatch":             mismatchID,
		"root with ancestors":         rootWithAnc,
		"self loop":                   selfLoopID,
		"answer for another node":     liarID,
	} {
		if _, err := c.Chain(ctx, id, "req-1"); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: got %v, want ErrUnavailable", name, err)
		}
	}
	// Not-found isn't cached.
	f.nodes[missingID] = node(missingID, "organization", nil)
	if _, err := c.Chain(ctx, missingID, "req-1"); err != nil {
		t.Fatalf("created after a miss: %v", err)
	}
}

func TestMember(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New(srv.URL, nil, nil)
	ctx := context.Background()

	for member, want := range map[string]string{danaID: "user", ciID: "service_account"} {
		got, err := c.Member(ctx, orgID, member, "req-1")
		if err != nil || got != want {
			t.Fatalf("%s: %q, %v", member, got, err)
		}
	}
	for _, member := range []string{goneID, suspendedID, nobodyID} {
		if _, err := c.Member(ctx, orgID, member, "req-1"); !errors.Is(err, ErrNotActive) {
			t.Fatalf("%s: %v", member, err)
		}
	}
	if _, err := c.Member(ctx, orgID, strangeID, "req-1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown member type: %v", err)
	}
	// Not cached: removal is seen at once.
	f.members[orgID+"/"+danaID]["status"] = "removed"
	if _, err := c.Member(ctx, orgID, danaID, "req-1"); !errors.Is(err, ErrNotActive) {
		t.Fatalf("removed: %v", err)
	}
}

// Any answer but 200 or 404 is identity failing: its 503 when its Postgres is down, and a
// 400 or 422, which no lookup's contract has.
func TestUnavailable(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	c := New(srv.URL, nil, nil)
	ctx := context.Background()
	for _, status := range []int{http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		f.status = status
		if _, err := c.Chain(ctx, orgID, "req-1"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%d: %v", status, err)
		}
		if _, err := c.Member(ctx, orgID, danaID, "req-1"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%d: %v", status, err)
		}
	}
	srv.Close()
	if _, err := c.Chain(ctx, orgID, "req-1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("down: %v", err)
	}
}

func TestTraceContextPropagation(t *testing.T) {
	prev := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(prev) })

	var gotTraceparent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("traceparent")
		_ = json.NewEncoder(w).Encode(node(orgID, "organization", nil))
	}))
	defer srv.Close()

	tid, _ := trace.TraceIDFromHex("0af7651916cd43dd8448eb211c80319c")
	sid, _ := trace.SpanIDFromHex("b7ad6b7169203331")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
	}))

	c := New(srv.URL, nil, nil)
	if _, err := c.Chain(ctx, orgID, "req-1"); err != nil {
		t.Fatal(err)
	}
	want := "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	if gotTraceparent != want {
		t.Fatalf("traceparent = %q, want %q", gotTraceparent, want)
	}
}

func TestSignedRequestsVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	signer, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(seed), "op-id-k1")
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey()

	f := newFake()
	var verifier *signing.Verifier
	var customerOnly *signing.Verifier
	var verifiedCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(signing.ContentDigestHeader); got != signing.EmptyBodyDigest {
			t.Errorf("Content-Digest = %q, want %q", got, signing.EmptyBodyDigest)
		}
		v, err := verifier.VerifyHTTP(r, nil)
		if err != nil {
			t.Errorf("VerifyHTTP(%s %s): %v", r.Method, r.URL.RequestURI(), err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if v.Plane != signing.PlaneOperator || v.KID != "op-id-k1" {
			t.Errorf("unexpected verified metadata: %+v", v)
		}
		if _, err := customerOnly.VerifyHTTP(r, nil); err != signing.ErrUnknownKey {
			t.Errorf("customer key ring accepted operator signature: %v", err)
		}
		verifiedCalls.Add(1)
		f.ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	verifier = signing.NewVerifier(signing.VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-id-k1": pub},
		ExpectedAuthorities: []string{u.Host},
		RequireBodyDigest:   true,
	})
	customerOnly = signing.NewVerifier(signing.VerifierConfig{
		CustomerKeys:        map[string]ed25519.PublicKey{"op-id-k1": pub},
		ExpectedAuthorities: []string{u.Host},
	})

	c := New(srv.URL, nil, signer)
	ctx := context.Background()

	chain, err := c.Chain(ctx, envID, "req-1")
	if err != nil || len(chain) != 3 {
		t.Fatalf("Chain: %v, %v", chain, err)
	}
	memberType, err := c.Member(ctx, orgID, danaID, "req-1")
	if err != nil || memberType != "user" {
		t.Fatalf("Member: %q, %v", memberType, err)
	}
	if verifiedCalls.Load() != 2 {
		t.Fatalf("verifiedCalls = %d, want 2", verifiedCalls.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSignedRequestsEmitEmptyBodyDigestInMemory(t *testing.T) {
	seed := bytes.Repeat([]byte{15}, ed25519.SeedSize)
	signer, err := signing.NewSignerFromSeed(signing.PlaneOperator, base64.RawURLEncoding.EncodeToString(seed), "op-id-mem")
	if err != nil {
		t.Fatal(err)
	}
	verifier := signing.NewVerifier(signing.VerifierConfig{
		OperatorKeys:        map[string]ed25519.PublicKey{"op-id-mem": signer.PublicKey()},
		ExpectedAuthorities: []string{"identity.internal:3000"},
		RequireBodyDigest:   true,
	})
	f := newFake()
	var verifiedCalls atomic.Int64
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if got := r.Header.Get(signing.ContentDigestHeader); got != signing.EmptyBodyDigest {
				t.Errorf("Content-Digest = %q, want %q", got, signing.EmptyBodyDigest)
			}
			if _, err := verifier.VerifyHTTP(r, nil); err != nil {
				t.Errorf("VerifyHTTP(%s %s): %v", r.Method, r.URL.RequestURI(), err)
			}
			verifiedCalls.Add(1)
			rec := httptest.NewRecorder()
			f.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
	c := New("http://identity.internal:3000", client, signer)
	if chain, err := c.Chain(context.Background(), envID, "req-1"); err != nil || len(chain) != 3 {
		t.Fatalf("Chain = (%v, %v)", chain, err)
	}
	if mtype, err := c.Member(context.Background(), orgID, danaID, "req-1"); err != nil || mtype != "user" {
		t.Fatalf("Member = (%q, %v)", mtype, err)
	}
	if verifiedCalls.Load() != 2 {
		t.Fatalf("verifiedCalls = %d, want 2", verifiedCalls.Load())
	}
}
