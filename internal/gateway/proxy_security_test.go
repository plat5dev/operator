package gateway

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plat5dev/operator/internal/audit"
	"github.com/plat5dev/operator/internal/routes"
	"github.com/plat5dev/operator/internal/signing"
)

func newSecurityGateway(t *testing.T, upstreamURL string, signer *Signer) *Gateway {
	t.Helper()
	cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app:
    url: %s
    routes:
      - path: /items
        methods: [GET, POST]
authorizer:
  mode: disabled
`, upstreamURL)), routes.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{
		Registry:        routes.NewRegistry(cfg),
		Auth:            fakeAuth{},
		Identity:        fakeIdentity{},
		UpstreamTimeout: 5 * time.Second,
		Signer:          signer,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestTrailerSmugglingStripped(t *testing.T) {
	signer, err := NewSignerFromSeed(testSeedB64(), "k-trailer")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		signer *Signer
		body   []byte
	}{
		{name: "signed buffered body", signer: signer, body: []byte(`{"ok":true}`)},
		{name: "signed empty chunked body", signer: signer, body: nil},
		{name: "signed streaming body over 64KiB", signer: signer, body: bytes.Repeat([]byte("a"), signing.MaxDigestBodySize+1024)},
		{name: "unsigned chunked body", signer: nil, body: []byte(`{"ok":true}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				gotHeader      http.Header
				gotTrailer     http.Header
				gotBody        []byte
				gotTransferEnc []string
			)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("upstream read body: %v", err)
				}
				mu.Lock()
				gotHeader = r.Header.Clone()
				gotTrailer = r.Trailer.Clone()
				gotBody = b
				gotTransferEnc = append([]string(nil), r.TransferEncoding...)
				mu.Unlock()

				// Also attempt to send response trailers back to the client.
				w.Header().Set("Trailer", "X-Plat5-Audit-Details, X-Leak-Trailer")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"done":true}`)
				w.Header().Set("X-Plat5-Audit-Details", `{"secret":"leak"}`)
				w.Header().Set("X-Leak-Trailer", "should-not-leak")
			}))
			defer up.Close()

			gw := newSecurityGateway(t, up.URL, tc.signer)
			gwSrv := httptest.NewServer(gw)
			defer gwSrv.Close()

			// Send a raw HTTP/1.1 chunked request with forged trailers and TE: trailers.
			conn, err := net.DialTimeout("tcp", gwSrv.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var raw bytes.Buffer
			fmt.Fprintf(&raw, "POST /services/app/items HTTP/1.1\r\n")
			fmt.Fprintf(&raw, "Host: %s\r\n", gwSrv.Listener.Addr().String())
			fmt.Fprintf(&raw, "Authorization: Bearer good\r\n")
			fmt.Fprintf(&raw, "Transfer-Encoding: chunked\r\n")
			fmt.Fprintf(&raw, "TE: trailers\r\n")
			fmt.Fprintf(&raw, "Trailer: X-Plat5-Operator-Id, Authorization\r\n")
			fmt.Fprintf(&raw, "Connection: close\r\n\r\n")
			if len(tc.body) > 0 {
				fmt.Fprintf(&raw, "%x\r\n", len(tc.body))
				raw.Write(tc.body)
				raw.WriteString("\r\n")
			}
			raw.WriteString("0\r\n")
			raw.WriteString("X-Plat5-Operator-Id: op_forged\r\n")
			raw.WriteString("Authorization: Bearer stolen\r\n")
			raw.WriteString("\r\n")

			if _, err := conn.Write(raw.Bytes()); err != nil {
				t.Fatal(err)
			}

			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatal(err)
			}
			respBody, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, body = %s", resp.StatusCode, string(respBody))
			}

			mu.Lock()
			defer mu.Unlock()

			if !bytes.Equal(gotBody, tc.body) {
				t.Fatalf("upstream body len = %d, want %d", len(gotBody), len(tc.body))
			}
			if len(gotTrailer) != 0 {
				t.Fatalf("request trailers leaked to upstream: %v", gotTrailer)
			}
			if gotHeader.Get("Trailer") != "" {
				t.Fatalf("Trailer header reached upstream: %q", gotHeader.Get("Trailer"))
			}
			if gotHeader.Get("Te") != "" {
				t.Fatalf("Te header reached upstream: %q", gotHeader.Get("Te"))
			}
			if gotHeader.Get("Authorization") != "" {
				t.Fatalf("Authorization leaked to upstream: %q", gotHeader.Get("Authorization"))
			}
			if vals := gotHeader.Values(operatorHeader); len(vals) != 1 || vals[0] != "op_1" {
				t.Fatalf("upstream %s = %v, want [op_1]", operatorHeader, vals)
			}
			if tc.signer != nil && len(tc.body) <= signing.MaxDigestBodySize && len(gotTransferEnc) != 0 {
				t.Fatalf("buffered signed request retained TransferEncoding: %v", gotTransferEnc)
			}
			if tc.signer != nil && len(tc.body) <= signing.MaxDigestBodySize {
				if want := signing.ContentDigest(tc.body); gotHeader.Get(ContentDigestHeader) != want {
					t.Fatalf("Content-Digest = %q, want %q", gotHeader.Get(ContentDigestHeader), want)
				}
			}
			if len(resp.Trailer) != 0 {
				t.Fatalf("upstream response trailers leaked to client: %v", resp.Trailer)
			}
			if resp.Header.Get("Trailer") != "" {
				t.Fatalf("upstream Trailer header leaked to client: %q", resp.Header.Get("Trailer"))
			}
		})
	}
}

func TestUpgradeHeadersStrippedAnd101Rejected(t *testing.T) {
	t.Run("strips Connection, Upgrade, and HTTP2-Settings before forwarding", func(t *testing.T) {
		for _, proto := range []string{"h2c", "websocket"} {
			t.Run(proto, func(t *testing.T) {
				var (
					mu        sync.Mutex
					gotHeader http.Header
				)
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					gotHeader = r.Header.Clone()
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"ok":true}`)
				}))
				defer up.Close()

				gw := newSecurityGateway(t, up.URL, nil)
				gwSrv := httptest.NewServer(gw)
				defer gwSrv.Close()

				req, err := http.NewRequest(http.MethodGet, gwSrv.URL+"/services/app/items", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer good")
				req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
				req.Header.Set("Upgrade", proto)
				req.Header.Set("HTTP2-Settings", "AAMAAABkAARAAAAAAAIAAAAA")

				resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}

				mu.Lock()
				defer mu.Unlock()
				for _, hdr := range []string{"Connection", "Upgrade", "HTTP2-Settings"} {
					if v := gotHeader.Get(hdr); v != "" {
						t.Errorf("upstream received stripped header %s: %q", hdr, v)
					}
				}
			})
		}
	})

	t.Run("rejects upstream 101 Switching Protocols with 502", func(t *testing.T) {
		for _, proto := range []string{"websocket", "h2c"} {
			t.Run(proto, func(t *testing.T) {
				// Raw TCP upstream unconditionally returns 101 Switching Protocols.
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = ln.Close() }()

				go func() {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					defer func() { _ = conn.Close() }()
					_, _ = http.ReadRequest(bufio.NewReader(conn))
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", proto)
				}()

				gw := newSecurityGateway(t, "http://"+ln.Addr().String(), nil)
				gwSrv := httptest.NewServer(gw)
				defer gwSrv.Close()

				req, err := http.NewRequest(http.MethodGet, gwSrv.URL+"/services/app/items", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer good")
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", proto)

				resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502 Bad Gateway; body = %s", resp.StatusCode, string(body))
				}
				if !strings.Contains(string(body), "SERVICE_UNAVAILABLE") {
					t.Fatalf("unexpected error body: %s", string(body))
				}
			})
		}
	})
}

func TestSlowBodyBeforeAuditIntentAndReadDeadline(t *testing.T) {
	signer, err := NewSignerFromSeed(testSeedB64(), "k-slow")
	if err != nil {
		t.Fatal(err)
	}

	newGW := func(t *testing.T, upURL string, s *Signer, aw AuditWriter, bodyTimeout time.Duration) *Gateway {
		t.Helper()
		cfg, err := routes.Parse([]byte(fmt.Sprintf(`
services:
  app:
    url: %s
    routes:
      - path: /items
        methods: [POST]
authorizer:
  mode: disabled
`, upURL)), routes.Overrides{})
		if err != nil {
			t.Fatal(err)
		}
		gw := New(Config{
			Registry:        routes.NewRegistry(cfg),
			Auth:            fakeAuth{},
			Identity:        fakeIdentity{},
			UpstreamTimeout: 5 * time.Second,
			Audit:           aw,
			Signer:          s,
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		gw.bodyReadTimeout = bodyTimeout
		return gw
	}

	t.Run("signed slow-trickle body times out BEFORE opening a pending audit row", func(t *testing.T) {
		up := newUpstream(t, nil)
		rec := &recordingAudit{}
		gw := newGW(t, up.srv.URL, signer, rec, 150*time.Millisecond)
		gwSrv := httptest.NewServer(gw)
		defer gwSrv.Close()

		conn, err := net.DialTimeout("tcp", gwSrv.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		_, err = fmt.Fprintf(conn, "POST /services/app/items HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer good\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"a\":", gwSrv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		// While the client is stalled mid-body, NO pending audit intent must exist yet.
		time.Sleep(50 * time.Millisecond)
		if got := rec.count(); got != 0 {
			t.Fatalf("audit WriteIntent was called before body read finished (got %d intents)", got)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		if up.seen() != nil {
			t.Fatal("timed-out slow body reached upstream")
		}
		if rec.count() != 1 || len(rec.outcomes) != 0 {
			t.Fatalf("expected 1 single-write finalized rejected intent and 0 PATCH outcomes, got intents=%d outcomes=%d",
				rec.count(), len(rec.outcomes))
		}
		in := rec.intents[0]
		if in.Outcome != audit.Rejected || in.Status == nil || *in.Status != http.StatusBadRequest {
			t.Fatalf("expected finalized rejected 400 intent, got outcome=%q status=%v", in.Outcome, in.Status)
		}
	})

	t.Run("unsigned slow-trickle mutating body is cut off by read deadline and finalizes audit outcome", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}))
		defer up.Close()

		rec := &recordingAudit{}
		gw := newGW(t, up.URL, nil, rec, 120*time.Millisecond)
		gwSrv := httptest.NewServer(gw)
		defer gwSrv.Close()

		conn, err := net.DialTimeout("tcp", gwSrv.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		start := time.Now()
		_, err = fmt.Fprintf(conn, "POST /services/app/items HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer good\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"a\":", gwSrv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("unsigned slow body took %v, expected bounded read deadline", elapsed)
		}
		if rec.count() != 1 || len(rec.outcomes) != 1 {
			t.Fatalf("expected 1 intent and 1 finalized outcome, got intents=%d outcomes=%d", rec.count(), len(rec.outcomes))
		}
		for _, out := range rec.outcomes {
			if out.Outcome != audit.NoResponse || out.Status == nil || *out.Status != http.StatusBadRequest {
				t.Fatalf("outcome = %+v, want no_response with status 400", out)
			}
		}
	})

	t.Run("cleared read deadline does not cut off slow streaming upstream responses", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			signer *Signer
		}{
			{"signed", signer},
			{"unsigned", nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.ReadAll(r.Body)
					// Sleep longer than gw.bodyReadTimeout before sending response.
					time.Sleep(180 * time.Millisecond)
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"streamed":true}`)
				}))
				defer up.Close()

				gw := newGW(t, up.URL, tc.signer, nil, 70*time.Millisecond)
				gwSrv := httptest.NewServer(gw)
				defer gwSrv.Close()

				req, err := http.NewRequest(http.MethodPost, gwSrv.URL+"/services/app/items", strings.NewReader(`{"fast":true}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer good")
				resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || string(b) != `{"streamed":true}` {
					t.Fatalf("status=%d body=%q", resp.StatusCode, string(b))
				}
			})
		}
	})
}
