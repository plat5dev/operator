package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/identity"
	"github.com/plat5dev/operator/internal/routes"
	"github.com/plat5dev/operator/internal/signing"
)

func TestUpstreamSigningEndToEnd(t *testing.T) {
	var gotMethod, gotHost, gotURI, gotReqID, gotSig, gotDigest string
	var gotHeaders http.Header
	var gotBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHost = r.Host
		gotURI = r.URL.RequestURI()
		gotReqID = r.Header.Get("X-Request-ID")
		gotSig = r.Header.Get(SignatureHeader)
		gotDigest = r.Header.Get(ContentDigestHeader)
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app:
    url: %s
    routes:
      - path: /projects/{project}/items
        methods: [GET, POST]
        node: project
authorizer:
  mode: disabled
`, upstream.URL)), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}

	seed := bytes.Repeat([]byte{11}, ed25519.SeedSize)
	signer, err := NewSignerFromSeed(base64.RawURLEncoding.EncodeToString(seed), "op-k1")
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	gw := New(Config{
		Registry:        routes.NewRegistry(cfg),
		Auth:            fakeAuth{},
		Identity:        fakeIdentity{},
		UpstreamTimeout: 5 * time.Second,
		Signer:          signer,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	reqBody := `{"item":"widget"}`
	req := httptest.NewRequest("POST", "/services/app/projects/"+projectID+"/items?dry_run=1", strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set(asMemberHeader, danaID)
	req.Header.Set("X-Plat5-Signature", "v1,kid=forged,t=1,sig=forged")
	req.Header.Set("Content-Digest", "sha-256=:forged:")
	res := httptest.NewRecorder()
	gw.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", res.Code, res.Body.String())
	}
	if gotHeaders.Get(asMemberHeader) != "" {
		t.Fatalf("%s reached upstream", asMemberHeader)
	}
	if string(gotBody) != reqBody {
		t.Fatalf("upstream body = %q, want %q", gotBody, reqBody)
	}
	wantDigest := ContentDigest([]byte(reqBody))
	if gotDigest != wantDigest {
		t.Fatalf("Content-Digest = %q, want %q", gotDigest, wantDigest)
	}

	parts := strings.Split(gotSig, ",")
	if len(parts) != 5 || parts[0] != "v2" || parts[1] != "plane=operator" || parts[2] != "kid=op-k1" {
		t.Fatalf("unexpected signature header: %q", gotSig)
	}
	tsStr, ok := strings.CutPrefix(parts[3], "t=")
	if !ok {
		t.Fatalf("missing t= in %q", gotSig)
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	sigB64, ok := strings.CutPrefix(parts[4], "sig=")
	if !ok {
		t.Fatalf("missing sig= in %q", gotSig)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatal(err)
	}

	// Upstream receives the stripped path (without /services/app).
	if gotURI != "/projects/"+projectID+"/items?dry_run=1" {
		t.Fatalf("gotURI = %q", gotURI)
	}
	payload := CanonicalPayload("op-k1", ts, gotHost, gotMethod, gotURI, gotReqID, gotDigest, gotHeaders)
	if !ed25519.Verify(pub, []byte(payload), sigBytes) {
		t.Fatalf("signature did not verify for payload:\n%s", payload)
	}

	// Also verify end-to-end with signing.Verifier (matching operator-audit :5005).
	v := signing.NewVerifier(signing.VerifierConfig{
		OperatorKeys:      map[string]ed25519.PublicKey{"op-k1": pub},
		RequireBodyDigest: true,
	})
	verifyReq := httptest.NewRequest(gotMethod, "http://"+gotHost+gotURI, bytes.NewReader(gotBody))
	verifyReq.Host = gotHost
	verifyReq.Header = gotHeaders
	if verified, err := v.VerifyHTTP(verifyReq, gotBody); err != nil || verified.Plane != signing.PlaneOperator {
		t.Fatalf("Verifier.VerifyHTTP failed: %+v %v", verified, err)
	}

	// Empty-body GET request must also emit RFC 9530 Content-Digest of 0 bytes and verify.
	getReq := httptest.NewRequest("GET", "/services/app/projects/"+projectID+"/items", nil)
	getReq.Header.Set("Authorization", "Bearer good")
	getRes := httptest.NewRecorder()
	gw.ServeHTTP(getRes, getReq)
	if getRes.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", getRes.Code, getRes.Body.String())
	}
	if gotDigest != signing.EmptyBodyDigest {
		t.Fatalf("empty GET Content-Digest = %q, want %q", gotDigest, signing.EmptyBodyDigest)
	}
	verifyGet := httptest.NewRequest(gotMethod, "http://"+gotHost+gotURI, nil)
	verifyGet.Host = gotHost
	verifyGet.Header = gotHeaders
	if verified, err := v.VerifyHTTP(verifyGet, nil); err != nil || verified.Plane != signing.PlaneOperator {
		t.Fatalf("Verifier.VerifyHTTP empty GET failed: %+v %v", verified, err)
	}
}

type countingIdentity struct {
	chainCalls  atomic.Int64
	memberCalls atomic.Int64
}

func (c *countingIdentity) Chain(ctx context.Context, nodeID, requestID string) ([]identity.Node, error) {
	c.chainCalls.Add(1)
	return fakeIdentity{}.Chain(ctx, nodeID, requestID)
}

func (c *countingIdentity) Member(ctx context.Context, rootID, memberID, requestID string) (string, error) {
	c.memberCalls.Add(1)
	return fakeIdentity{}.Member(ctx, rootID, memberID, requestID)
}

func TestHardeningInvariants(t *testing.T) {
	// 1. ParseTrustedProxies unmaps IPv4-mapped IPv6 CIDRs (::ffff:10.0.0.0/104 -> 10.0.0.0/8).
	prefixes, err := ParseTrustedProxies("::ffff:10.0.0.0/104")
	if err != nil || len(prefixes) != 1 {
		t.Fatalf("ParseTrustedProxies 4-in-6: %v %v", prefixes, err)
	}
	req := httptest.NewRequest("GET", "/ping", nil)
	req.RemoteAddr = "10.1.2.3:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := clientIP(req, prefixes); got != "203.0.113.9" {
		t.Fatalf("clientIP with 4-in-6 CIDR = %q, want 203.0.113.9", got)
	}

	// 2. Stdout request logs strip operator_email and route params PII (B-5),
	//    and client-chosen X-Request-ID is replaced with a fresh server-generated ID.
	var logBuf bytes.Buffer
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app:
    url: %s
    routes:
      - path: /projects/{project}/items/{secret_param}
        methods: [GET]
        node: project
authorizer:
  mode: disabled
`, up.URL)), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	ci := &countingIdentity{}
	gw := New(Config{
		Registry:       routes.NewRegistry(cfg),
		Auth:           fakeAuth{},
		Identity:       ci,
		TrustedProxies: prefixes,
		Log:            slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	r := httptest.NewRequest("GET", "/services/app/projects/"+projectID+"/items/pii-secret-val", nil)
	r.Header.Set("Authorization", "Bearer good")
	r.Header.Set("X-Request-ID", "client-req-42")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, r)
	gotReqID := w.Header().Get("X-Request-ID")
	if w.Code != http.StatusOK || gotReqID == "client-req-42" || !generatedID.MatchString(gotReqID) {
		t.Fatalf("status=%d req_id=%q (want fresh generated id, not client-req-42)", w.Code, gotReqID)
	}
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("missing security headers: %v", w.Header())
	}
	logs := logBuf.String()
	if strings.Contains(logs, "a@x.test") || strings.Contains(logs, "operator_email") || strings.Contains(logs, "pii-secret-val") {
		t.Fatalf("stdout log leaked PII: %s", logs)
	}

	// 3. /access/routes deduplicates repeated nodeID and (rootID, as_member) lookups per request,
	//    and returns indexed checks[i].<field> validation errors.
	ci.chainCalls.Store(0)
	ci.memberCalls.Store(0)
	batchBody := fmt.Sprintf(`{"checks":[
		{"method":"GET","path":"/services/app/projects/%s/items/a","as_member":"%s"},
		{"method":"GET","path":"/services/app/projects/%s/items/b","as_member":"%s"},
		{"method":"GET","path":"/services/app/projects/%s/items/c","as_member":"%s"}
	]}`, projectID, danaID, projectID, danaID, projectID, danaID)
	rb := httptest.NewRequest("POST", "/access/routes", strings.NewReader(batchBody))
	rb.Header.Set("Authorization", "Bearer good")
	wb := httptest.NewRecorder()
	gw.ServeHTTP(wb, rb)
	if wb.Code != http.StatusOK {
		t.Fatalf("/access/routes status=%d body=%s", wb.Code, wb.Body.String())
	}
	if ci.chainCalls.Load() != 1 || ci.memberCalls.Load() != 1 {
		t.Fatalf("expected per-request dedupe (1 chain, 1 member), got chain=%d member=%d",
			ci.chainCalls.Load(), ci.memberCalls.Load())
	}

	rBad := httptest.NewRequest("POST", "/access/routes", strings.NewReader(`{"checks":[{"method":"GET","path":"/services/app/a"},{"method":"BREW","path":"no-slash"}]}`))
	rBad.Header.Set("Authorization", "Bearer good")
	wBad := httptest.NewRecorder()
	gw.ServeHTTP(wBad, rBad)
	if wBad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad checks status=%d body=%s", wBad.Code, wBad.Body.String())
	}
	var errResp map[string]any
	_ = json.Unmarshal(wBad.Body.Bytes(), &errResp)
	bodyStr := wBad.Body.String()
	if !strings.Contains(bodyStr, "checks[1].method") || !strings.Contains(bodyStr, "checks[1].path") {
		t.Fatalf("expected indexed checks[1].* paths in %s", bodyStr)
	}

	// 4. decision.Reason sanitization strips NUL bytes and fits within MaxDetailsBytes.
	rawDet := marshalPolicyReasonDetails("bad\x00reason " + strings.Repeat("é", 3000))
	if len(rawDet) == 0 || len(rawDet) > 4096 || bytes.Contains(rawDet, []byte(`\u0000`)) || !json.Valid(rawDet) {
		t.Fatalf("sanitized policy_reason invalid: len=%d valid=%v", len(rawDet), json.Valid(rawDet))
	}
}

func TestReloadSwapsServices(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	initial, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app1:
    url: %s
    routes:
      - path: /ping
        methods: [GET]
authorizer:
  mode: disabled
`, upstream.URL)), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.NewRegistry(initial)
	gw := New(Config{
		Registry:        reg,
		Auth:            fakeAuth{},
		UpstreamTimeout: 5 * time.Second,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	call := func(path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer good")
		res := httptest.NewRecorder()
		gw.ServeHTTP(res, req)
		return res.Code
	}

	if code := call("/services/app1/ping"); code != http.StatusOK {
		t.Fatalf("app1 = %d, want 200", code)
	}
	if code := call("/services/app1/unlisted"); code != http.StatusNotFound {
		t.Fatalf("app1 unlisted = %d, want 404 (default-closed)", code)
	}
	if code := call("/services/app2/ping"); code != http.StatusNotFound {
		t.Fatalf("app2 before reload = %d, want 404", code)
	}

	updated, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app2:
    url: %s
    allow_unlisted_routes: true
authorizer:
  mode: disabled
`, upstream.URL)), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	reg.SetConfig(updated)
	if code := call("/services/app1/ping"); code != http.StatusNotFound {
		t.Fatalf("app1 after reload = %d, want 404", code)
	}
	if code := call("/services/app2/ping"); code != http.StatusOK {
		t.Fatalf("app2 after reload = %d, want 200", code)
	}
}
