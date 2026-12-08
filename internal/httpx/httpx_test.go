package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

func TestParseHealthcheckArgs(t *testing.T) {
	live, err := ParseHealthcheckArgs(nil)
	if err != nil || live {
		t.Fatalf("empty args: live=%v err=%v", live, err)
	}
	live, err = ParseHealthcheckArgs([]string{"--live"})
	if err != nil || !live {
		t.Fatalf("--live: live=%v err=%v", live, err)
	}
	live, err = ParseHealthcheckArgs([]string{"--live=false"})
	if err != nil || live {
		t.Fatalf("--live=false: live=%v err=%v", live, err)
	}
	if _, err := ParseHealthcheckArgs([]string{"--unknown"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if _, err := ParseHealthcheckArgs([]string{"extra"}); err == nil {
		t.Fatal("expected error for positional argument")
	}
}

func TestHealthcheckAndLivePaths(t *testing.T) {
	var (
		mu        sync.Mutex
		seenPaths []string
		readyCode = http.StatusServiceUnavailable
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.URL.Path)
		rc := readyCode
		mu.Unlock()
		switch r.URL.Path {
		case "/health/live":
			WriteStatus(w, http.StatusOK, "healthy")
		case "/health/ready":
			WriteStatus(w, rc, "status")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	// Default Healthcheck hits /health/ready and fails when 503.
	if err := Healthcheck(port); err == nil {
		t.Fatal("expected Healthcheck error when /health/ready returns 503")
	}
	// HealthcheckLive hits /health/live and succeeds while /health/ready is 503.
	if err := HealthcheckLive(port); err != nil {
		t.Fatalf("HealthcheckLive: %v", err)
	}
	// Once /health/ready is 200, Healthcheck succeeds.
	mu.Lock()
	readyCode = http.StatusOK
	mu.Unlock()
	if err := Healthcheck(port); err != nil {
		t.Fatalf("Healthcheck when ready: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenPaths) != 3 || seenPaths[0] != "/health/ready" || seenPaths[1] != "/health/live" || seenPaths[2] != "/health/ready" {
		t.Fatalf("seenPaths = %v, want [/health/ready /health/live /health/ready]", seenPaths)
	}
}
