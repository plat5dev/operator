// Package dbtest gives tests isolated Postgres databases with owner and writer roles.
// Accepts OPERATOR_AUDIT_TEST_DATABASE_URL or falls back to TEST_DATABASE_URL (D-5).
// When CI=true, missing database configuration fails fast instead of skipping (Q-3).
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	EnvVar         = "OPERATOR_AUDIT_TEST_DATABASE_URL"
	FallbackEnvVar = "TEST_DATABASE_URL"
)

// AdminURL returns the configured Postgres admin connection string, checking
// OPERATOR_AUDIT_TEST_DATABASE_URL first and falling back to TEST_DATABASE_URL.
func AdminURL() string {
	if v := strings.TrimSpace(os.Getenv(EnvVar)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(FallbackEnvVar))
}

// IsCI reports whether CI=true is set in the environment.
func IsCI() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("CI")), "true")
}

// DB is one test's database. The roles and the database are dropped when Cleanup runs.
type DB struct {
	OwnerURL   string
	WriterURL  string
	WriterRole string

	adminURL  string
	dbName    string
	ownerRole string
}

// New creates an isolated database and owner/writer roles tied to t.Cleanup.
func New(t *testing.T) DB {
	t.Helper()
	admin := AdminURL()
	if admin == "" {
		msg := EnvVar + " (or " + FallbackEnvVar + ") is not set"
		if IsCI() {
			t.Fatal(msg + " with CI=true")
		}
		t.Skip(msg)
	}
	d, err := Create(admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Drop(); err != nil {
			t.Error(err)
		}
	})
	return d
}

// Create provisions a fresh isolated database with owner and writer roles for
// package-level TestMain sharing (Q-2). Call Drop when TestMain exits.
func Create(adminURL string) (DB, error) {
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return DB{}, err
	}
	defer func() { _ = conn.Close(ctx) }()

	var b [6]byte
	_, _ = rand.Read(b[:])
	suffix := hex.EncodeToString(b[:])
	name, owner, writer := "audit_test_"+suffix, "audit_owner_"+suffix, "audit_writer_"+suffix
	for _, stmt := range []string{
		"CREATE ROLE " + owner + " LOGIN PASSWORD 'owner'",
		"CREATE ROLE " + writer + " LOGIN PASSWORD 'writer'",
		"CREATE DATABASE " + name + " OWNER " + owner,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return DB{}, fmt.Errorf("%s: %w", stmt, err)
		}
	}

	u, err := url.Parse(adminURL)
	if err != nil {
		return DB{}, err
	}
	as := func(user, password string) string {
		c := *u
		c.User = url.UserPassword(user, password)
		c.Path = "/" + name
		return c.String()
	}
	return DB{
		OwnerURL:   as(owner, "owner"),
		WriterURL:  as(writer, "writer"),
		WriterRole: writer,
		adminURL:   adminURL,
		dbName:     name,
		ownerRole:  owner,
	}, nil
}

// Drop terminates connections and drops the database and roles created by Create.
func (d DB) Drop() error {
	if d.adminURL == "" || d.dbName == "" {
		return nil
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, d.adminURL)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	var firstErr error
	for _, stmt := range []string{
		"DROP DATABASE IF EXISTS " + d.dbName + " WITH (FORCE)",
		"DROP ROLE IF EXISTS " + d.WriterRole,
		"DROP ROLE IF EXISTS " + d.ownerRole,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return firstErr
}

// TruncateAudit clears all audit events and export state using an owner pool so
// tests sharing a single TestMain database start from a clean slate (Q-2).
func TruncateAudit(ctx context.Context, ownerPool *pgxpool.Pool) error {
	_, err := ownerPool.Exec(ctx, `
		TRUNCATE TABLE audit.audit_events, audit.audit_export_index RESTART IDENTITY CASCADE;
		ALTER SEQUENCE audit.export_seq RESTART WITH 1;
		UPDATE audit.audit_export_state
		SET pruned_through = NULL,
		    pruned_xid = NULL,
		    pruned_seq = NULL
		WHERE id = true;
	`)
	return err
}
