package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigServe(t *testing.T) {
	c, err := loadConfig("serve", env(map[string]string{"DATABASE_URL": "postgres://w@db/operator"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != "5005" || c.InternalPort != "8005" {
		t.Fatalf("%+v", c)
	}
}

func TestConfigMigrateAndPrune(t *testing.T) {
	c, err := loadConfig("migrate", env(map[string]string{"DATABASE_URL": "postgres://o@db/operator", "WRITER_ROLE": "audit_writer"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.WriterRole != "audit_writer" {
		t.Fatalf("%+v", c)
	}
	if _, err := loadConfig("prune", env(map[string]string{"DATABASE_URL": "postgres://o@db/operator"})); err != nil {
		t.Fatalf("prune: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := map[string]struct {
		cmd string
		env map[string]string
	}{
		"no command":      {"", map[string]string{"DATABASE_URL": "x"}},
		"unknown command": {"run", map[string]string{"DATABASE_URL": "x"}},
		"serve no db":     {"serve", map[string]string{}},
		"serve bad port":  {"serve", map[string]string{"DATABASE_URL": "x", "INTERNAL_PORT": "http"}},
		"migrate no role": {"migrate", map[string]string{"DATABASE_URL": "x"}},
		"migrate no db":   {"migrate", map[string]string{"WRITER_ROLE": "w"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadConfig(c.cmd, env(c.env)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestWithRequestAbortHandler(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	h := withRequest(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}), log, nil, nil)

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/operator-audit-events", nil))
	}()
	if recovered != http.ErrAbortHandler {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", recovered)
	}
	if strings.Contains(logs.String(), `"msg":"panic"`) {
		t.Fatalf("ErrAbortHandler logged as panic: %s", logs.String())
	}
}
