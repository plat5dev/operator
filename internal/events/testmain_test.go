package events

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/operator/internal/db"
	"github.com/plat5dev/operator/internal/db/dbtest"
)

var (
	sharedDB     dbtest.DB
	sharedOwner  *pgxpool.Pool
	sharedWriter *pgxpool.Pool
)

// TestMain provisions one isolated migrated Postgres database for the entire
// events package and truncates between tests (Q-2), failing fast when CI=true (Q-3).
func TestMain(m *testing.M) {
	admin := dbtest.AdminURL()
	if admin != "" {
		d, err := dbtest.Create(admin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "events TestMain: create db: %v\n", err)
			os.Exit(1)
		}
		ctx := context.Background()
		owner, err := db.ConnectForMigration(ctx, d.OwnerURL)
		if err != nil {
			_ = d.Drop()
			fmt.Fprintf(os.Stderr, "events TestMain: connect owner: %v\n", err)
			os.Exit(1)
		}
		if err := db.Migrate(ctx, owner, d.WriterRole); err != nil {
			owner.Close()
			_ = d.Drop()
			fmt.Fprintf(os.Stderr, "events TestMain: migrate: %v\n", err)
			os.Exit(1)
		}
		writer, err := db.Connect(ctx, d.WriterURL)
		if err != nil {
			owner.Close()
			_ = d.Drop()
			fmt.Fprintf(os.Stderr, "events TestMain: connect writer: %v\n", err)
			os.Exit(1)
		}
		sharedDB = d
		sharedOwner = owner
		sharedWriter = writer
	}

	code := m.Run()

	if sharedWriter != nil {
		sharedWriter.Close()
	}
	if sharedOwner != nil {
		sharedOwner.Close()
	}
	if sharedDB.OwnerURL != "" {
		_ = sharedDB.Drop()
	}
	os.Exit(code)
}

func requirePostgres(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	if sharedWriter == nil || sharedOwner == nil {
		msg := dbtest.EnvVar + " (or " + dbtest.FallbackEnvVar + ") is not set"
		if dbtest.IsCI() {
			t.Fatal(msg + " with CI=true")
		}
		t.Skip(msg)
	}
	if err := dbtest.TruncateAudit(context.Background(), sharedOwner); err != nil {
		t.Fatalf("truncate audit: %v", err)
	}
	return sharedOwner, sharedWriter
}

func writerStore(t *testing.T) *Store {
	t.Helper()
	_, writer := requirePostgres(t)
	return NewStore(writer)
}
