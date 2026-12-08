package db_test

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/operator/internal/db"
	"github.com/plat5dev/operator/internal/db/dbtest"
)

func connect(t *testing.T, url string) *pgxpool.Pool {
	t.Helper()
	p, err := db.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestMigrateAndRoles(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	owner, writer := connect(t, d.OwnerURL), connect(t, d.WriterURL)

	if err := db.CheckWriter(ctx, writer); err == nil || !strings.Contains(err.Error(), "migrate first") {
		t.Fatalf("before migrate: %v", err)
	}

	// As in compose: the schema is made for the owner, who has no CREATE on the database.
	if _, err := owner.Exec(ctx, `CREATE SCHEMA audit`); err != nil {
		t.Fatal(err)
	}
	var dbName string
	_ = owner.QueryRow(ctx, "SELECT current_database()").Scan(&dbName)
	if _, err := owner.Exec(ctx, `REVOKE CREATE ON DATABASE `+dbName+` FROM PUBLIC, current_user`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, owner, "audit_owner_nope"); err == nil {
		t.Fatal("a writer role that does not exist must fail")
	}
	if err := db.Migrate(ctx, owner, "Bad-Role"); err == nil {
		t.Fatal("a role name that needs quoting must fail")
	}
	for range 2 {
		if err := db.Migrate(ctx, owner, d.WriterRole); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CheckWriter(ctx, writer); err != nil {
		t.Fatalf("writer: %v", err)
	}
	if err := db.CheckWriter(ctx, owner); !errors.Is(err, db.ErrNotWriter) {
		t.Fatalf("owner must be refused: %v", err)
	}

	// Verify 004_hardening: LatestVersion, dead audit_events_finalized_seq removed,
	// and audit_export_index_occurred_at covers (occurred_at, finalized_xid DESC, finalized_seq DESC).
	if got := db.LatestVersion(); got != "004_hardening" {
		t.Fatalf("LatestVersion() = %q, want 004_hardening", got)
	}
	var deadIdxExists bool
	if err := owner.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'audit' AND indexname = 'audit_events_finalized_seq')
	`).Scan(&deadIdxExists); err != nil {
		t.Fatal(err)
	}
	if deadIdxExists {
		t.Fatal("dead index audit_events_finalized_seq must be dropped by 004_hardening")
	}
	var exportIdxDef string
	if err := owner.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname = 'audit' AND tablename = 'audit_export_index' AND indexname = 'audit_export_index_occurred_at'
	`).Scan(&exportIdxDef); err != nil {
		t.Fatalf("audit_export_index_occurred_at missing: %v", err)
	}
	for _, want := range []string{"occurred_at", "finalized_xid desc", "finalized_seq desc"} {
		if !strings.Contains(strings.ToLower(exportIdxDef), want) {
			t.Errorf("audit_export_index_occurred_at definition %q missing %q", exportIdxDef, want)
		}
	}

	var me string
	_ = owner.QueryRow(ctx, "SELECT current_user").Scan(&me)
	if err := db.Migrate(ctx, owner, me); err == nil {
		t.Fatal("WRITER_ROLE equal to the migrating role must fail")
	}

	// One event to try to rewrite.
	at := time.Now()
	if _, err := writer.Exec(ctx, `SELECT ensure_partition($1)`, at); err != nil {
		t.Fatal(err)
	}
	// Newly created partition must not inherit dropped audit_events_finalized_seq,
	// and outcome CHECK constraint must reject unknown outcome values.
	partName := fmt.Sprintf("audit_events_y%04dm%02d", at.UTC().Year(), at.UTC().Month())
	var partDeadIdx bool
	if err := owner.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE schemaname = 'audit' AND tablename = $1 AND indexdef LIKE '%finalized_seq%'
		)
	`, partName).Scan(&partDeadIdx); err != nil {
		t.Fatal(err)
	}
	if partDeadIdx {
		t.Fatalf("new partition %s unexpectedly inherited dead finalized_seq index", partName)
	}
	_, badOutcomeErr := writer.Exec(ctx, `INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer,
		actor_operator_id, service, method, route, ip, outcome) VALUES ('01ja2z6q3y8d5v2k9n4r7t1w0z', $1, 'r-bad-outcome', 'i', 'o',
		'identity', 'GET', '/nodes', '10.0.0.1', 'bogus')`, at)
	var badOutcomePgErr *pgconn.PgError
	if !errors.As(badOutcomeErr, &badOutcomePgErr) || badOutcomePgErr.Code != "23514" {
		t.Fatalf("invalid outcome must fail CHECK with SQLSTATE 23514, got %v", badOutcomeErr)
	}
	if _, err := writer.Exec(ctx, `INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer,
		actor_operator_id, service, method, route, ip) VALUES ('01ja2z6q3y8d5v2k9n4r7t1w0x', $1, 'r1', 'i', 'o',
		'identity', 'GET', '/nodes', '10.0.0.1')`, at); err != nil {
		t.Fatal(err)
	}

	// The writer's grants stop every tamper/DDL/forgery attempt.
	for _, stmt := range []string{
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`UPDATE audit_events SET actor_operator_id = 'someone_else'`,
		`UPDATE audit_events SET finalized_seq = 999999`,
		`UPDATE audit_events SET finalized_xid = '999999'::xid8`,
		`SELECT nextval('export_seq')`,
		`INSERT INTO audit_export_index (finalized_xid, finalized_seq, event_id, occurred_at) VALUES ('1'::xid8, 1, 'e', now())`,
		`UPDATE audit_export_state SET timeline_id = 'forged'`,
		`ALTER TABLE audit_events DISABLE TRIGGER audit_events_guard`,
		`DROP TABLE audit_events`,
		`CREATE TABLE audit.other (id int)`,
		`DELETE FROM schema_migrations`,
	} {
		if _, err := writer.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "permission denied") &&
			!strings.Contains(err.Error(), "must be owner") {
			t.Errorf("writer %s: %v", stmt, err)
		}
	}
	// Adversarial forgery via INSERT with explicit finalized_seq / finalized_xid is blocked by trigger.
	if _, err := writer.Exec(ctx, `INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer,
		actor_operator_id, service, method, route, ip, outcome, status, response_bytes, finalized_seq)
		VALUES ('01ja2z6q3y8d5v2k9n4r7t1w0y', $1, 'r-forge', 'i', 'o',
		'identity', 'GET', '/nodes', '10.0.0.1', 'rejected', 403, 0, 999999)`, at); err == nil ||
		!strings.Contains(err.Error(), "trigger-assigned") {
		t.Errorf("forged finalized_seq on INSERT must fail: %v", err)
	}
	// The trigger stops anyone who does not drop it, including the owner.
	if _, err := owner.Exec(ctx, `DELETE FROM audit_events`); err == nil || !strings.Contains(err.Error(), "not deleted") {
		t.Errorf("owner delete: %v", err)
	}
	// Legitimate pending -> final transition lets the trigger populate finalized_xid, finalized_seq, and audit_export_index.
	if _, err := writer.Exec(ctx, `UPDATE audit_events SET outcome = 'responded', status = 200, response_bytes = 1`); err != nil {
		t.Fatalf("pending -> final: %v", err)
	}
	var idxCount int
	if err := writer.QueryRow(ctx, `SELECT count(*) FROM audit_export_index`).Scan(&idxCount); err != nil || idxCount != 1 {
		t.Fatalf("audit_export_index count = %d, err = %v", idxCount, err)
	}
	if _, err := writer.Exec(ctx, `UPDATE audit_events SET outcome = 'rejected'`); err == nil || !strings.Contains(err.Error(), "already has an outcome") {
		t.Errorf("final -> other: %v", err)
	}
	// CheckWriter rejects a role with column-level UPDATE on actor_operator_id or finalized_seq.
	if _, err := owner.Exec(ctx, `GRANT UPDATE (actor_operator_id) ON audit.audit_events TO `+d.WriterRole); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckWriter(ctx, writer); !errors.Is(err, db.ErrNotWriter) {
		t.Fatalf("CheckWriter must reject UPDATE on actor_operator_id: %v", err)
	}
	if err := db.Migrate(ctx, owner, d.WriterRole); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `GRANT UPDATE (finalized_seq) ON audit.audit_events TO `+d.WriterRole); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckWriter(ctx, writer); !errors.Is(err, db.ErrNotWriter) {
		t.Fatalf("CheckWriter must reject UPDATE on finalized_seq: %v", err)
	}
	if err := db.Migrate(ctx, owner, d.WriterRole); err != nil {
		t.Fatal(err)
	}

	// Rollback-safe migrate (B-1): when DB is ahead of binary, non-strict warns and succeeds without touching grants; --strict fails.
	if _, err := owner.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ('999_future_test')`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateWithOptions(ctx, owner, d.WriterRole, true, nil); err == nil {
		t.Fatal("strict migrate must fail on unknown future migration")
	}
	if err := db.MigrateWithOptions(ctx, owner, d.WriterRole, false, nil); err != nil {
		t.Fatalf("rollback-safe migrate must succeed when schema is ahead: %v", err)
	}
	if _, err := owner.Exec(ctx, `DELETE FROM schema_migrations WHERE version = '999_future_test'`); err != nil {
		t.Fatal(err)
	}
	// Divergent history (unknown version <= latest) must fail closed even when strict=false.
	if _, err := owner.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ('000_divergent_test')`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateWithOptions(ctx, owner, d.WriterRole, false, nil); err == nil {
		t.Fatal("divergent migration older than binary latest must fail closed")
	}
	if _, err := owner.Exec(ctx, `DELETE FROM schema_migrations WHERE version = '000_divergent_test'`); err != nil {
		t.Fatal(err)
	}

	// Prune must be refused for the writer role, and work for the owner role (recording pruned_through watermark).
	if _, err := db.Prune(ctx, writer, time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), true); err == nil {
		t.Fatal("writer must not be allowed to prune")
	}
	if _, err := writer.Exec(ctx, `SELECT ensure_partition($1)`, time.Date(2025, 10, 15, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	dry, err := db.Prune(ctx, owner, time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), true)
	if err != nil || len(dry) != 1 || dry[0] != "audit_events_y2025m10" {
		t.Fatalf("dry prune: %v %v", dry, err)
	}
	dropped, err := db.Prune(ctx, owner, time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC), false)
	if err != nil || len(dropped) != 1 || dropped[0] != "audit_events_y2025m10" {
		t.Fatalf("prune: %v %v", dropped, err)
	}
	var prunedThrough *time.Time
	if err := writer.QueryRow(ctx, `SELECT pruned_through FROM audit_export_state WHERE id = true`).Scan(&prunedThrough); err != nil ||
		prunedThrough == nil || !prunedThrough.UTC().Equal(time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("pruned_through = %v, err = %v", prunedThrough, err)
	}

	// Pruned partitions must not be resurrected by ensure_partition (SQLSTATE 22008).
	_, err = writer.Exec(ctx, `SELECT ensure_partition($1)`, time.Date(2025, 10, 15, 0, 0, 0, 0, time.UTC))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "22008" {
		t.Fatalf("ensure_partition on pruned month = %v, want SQLSTATE 22008", err)
	}
	var resurrected *string
	if err := owner.QueryRow(ctx, `SELECT to_regclass('audit.audit_events_y2025m10')::text`).Scan(&resurrected); err != nil || resurrected != nil {
		t.Fatalf("pruned partition resurrected: %v, err=%v", resurrected, err)
	}
	// Months at or after pruned_through remain creatable.
	if _, err := writer.Exec(ctx, `SELECT ensure_partition($1)`, time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("ensure_partition at pruned_through: %v", err)
	}

	// Re-entrancy: a partition left in inhdetachpending from a canceled DETACH CONCURRENTLY
	// is completed cleanly via DETACH PARTITION ... FINALIZE on the next Prune call.
	blockerTx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := blockerTx.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&cnt); err != nil {
		_ = blockerTx.Rollback(ctx)
		t.Fatal(err)
	}
	// Use server-side statement_timeout so Postgres deterministically cancels
	// DETACH CONCURRENTLY in Phase 2 before blockerTx rolls back, leaving
	// inhdetachpending=true with no dangling backend racing Prune.
	detachConn, err := owner.Acquire(ctx)
	if err != nil {
		_ = blockerTx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := detachConn.Exec(ctx, `SET statement_timeout = '100ms'`); err != nil {
		detachConn.Release()
		_ = blockerTx.Rollback(ctx)
		t.Fatal(err)
	}
	_, _ = detachConn.Exec(ctx, `ALTER TABLE audit.audit_events DETACH PARTITION audit.audit_events_y2025m11 CONCURRENTLY`)
	_, _ = detachConn.Exec(ctx, `RESET statement_timeout`)
	detachConn.Release()
	_ = blockerTx.Rollback(ctx)

	var detachPending bool
	if err := owner.QueryRow(ctx, `
		SELECT i.inhdetachpending
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'audit' AND c.relname = 'audit_events_y2025m11'
	`).Scan(&detachPending); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("check inhdetachpending: %v", err)
	}
	if !detachPending {
		t.Fatalf("expected audit_events_y2025m11 to be in inhdetachpending state")
	}
	dropped, err = db.Prune(ctx, owner, time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), false)
	if err != nil || len(dropped) != 1 || dropped[0] != "audit_events_y2025m11" {
		t.Fatalf("prune inhdetachpending/detached recovery: dropped=%v err=%v", dropped, err)
	}
}

func TestUnavailable(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"generic", errors.New("boom"), false},
		{"pg unique violation", &pgconn.PgError{Code: "23505"}, false},
		{"pg invalid syntax", &pgconn.PgError{Code: "22P02"}, false},
		{"deadline exceeded", fmt.Errorf("wrap: %w", context.DeadlineExceeded), true},
		{"canceled", context.Canceled, true},
		{"bad conn", fmt.Errorf("wrap: %w", driver.ErrBadConn), true},
		{"eof", io.EOF, true},
		{"unexpected eof", io.ErrUnexpectedEOF, true},
		{"net closed", net.ErrClosed, true},
		{"net error", &net.DNSError{IsTimeout: true}, true},
		{"connect error", &pgconn.ConnectError{}, true},
		{"sqlstate 08", &pgconn.PgError{Code: "08006"}, true},
		{"sqlstate 53", &pgconn.PgError{Code: "53300"}, true},
		{"sqlstate 57", &pgconn.PgError{Code: "57P03"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := db.Unavailable(c.err); got != c.want {
				t.Fatalf("Unavailable(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}

func TestCheckVersionHistoryRollbackAndDivergence(t *testing.T) {
	known := []string{"001_init", "002_export", "003_lockfree_worm"}

	// Same state -> ok, not ahead.
	ahead, err := db.CheckVersionHistory([]string{"001_init", "002_export", "003_lockfree_worm"}, known, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("same state: ahead=%v err=%v", ahead, err)
	}

	// Partial known migrations applied (upgrade pending) -> ok, not ahead.
	ahead, err = db.CheckVersionHistory([]string{"001_init"}, known, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("partial known: ahead=%v err=%v", ahead, err)
	}

	// Cleanly ahead (N+1 -> N rollback) -> returns ahead versions, nil error.
	ahead, err = db.CheckVersionHistory([]string{"001_init", "002_export", "003_lockfree_worm", "004_future"}, known, false)
	if err != nil || len(ahead) != 1 || ahead[0] != "004_future" {
		t.Fatalf("rollback N+1->N: ahead=%v err=%v", ahead, err)
	}

	// Strict mode rejects unknown future versions.
	if _, err := db.CheckVersionHistory([]string{"001_init", "002_export", "003_lockfree_worm", "004_future"}, known, true); err == nil {
		t.Fatal("expected strict mode error when DB is ahead")
	}

	// Divergent unknown version older than binary latest -> fails closed even when strict=false.
	if _, err := db.CheckVersionHistory([]string{"001_init", "001b_branch", "002_export", "003_lockfree_worm"}, known, false); err == nil {
		t.Fatal("expected error for divergent migration older than latest")
	}

	// Divergent unknown version older than latest without all known applied -> fails closed.
	if _, err := db.CheckVersionHistory([]string{"001_init", "002_other"}, known, false); err == nil {
		t.Fatal("expected error for divergent migration")
	}

	// Missing known migration while carrying ahead migration -> fails closed.
	if _, err := db.CheckVersionHistory([]string{"001_init", "002_export", "004_future"}, known, false); err == nil {
		t.Fatal("expected error when known migration is missing alongside ahead version")
	}
}

func TestIsNoTransaction(t *testing.T) {
	if !db.IsNoTransaction("-- no-transaction\nCREATE INDEX CONCURRENTLY idx ON t(a);") {
		t.Fatal("expected -- no-transaction on first line to be detected")
	}
	if !db.IsNoTransaction("\n\r\n   \n  -- NO-TRANSACTION  \nCREATE INDEX CONCURRENTLY idx ON t(a);") {
		t.Fatal("expected leading blank lines and case-insensitive directive to be detected")
	}
	if db.IsNoTransaction("-- some other comment\n-- no-transaction\nCREATE INDEX CONCURRENTLY idx ON t(a);") {
		t.Fatal("directive after non-blank comment must not trigger no-transaction")
	}
	if db.IsNoTransaction("CREATE TABLE t (id int);\n-- no-transaction") {
		t.Fatal("directive after SQL statement must not trigger no-transaction")
	}
	if db.IsNoTransaction("\n  \n") {
		t.Fatal("blank SQL must not trigger no-transaction")
	}
}

func TestMigration004BuildsIndexBeforeDrops(t *testing.T) {
	raw, err := os.ReadFile("migrations/004_hardening.sql")
	if err != nil {
		t.Fatalf("read 004_hardening.sql: %v", err)
	}
	// Strip SQL line comments so assertions inspect executable statements only.
	var stmts []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		stmts = append(stmts, trimmed)
	}
	sqlText := strings.ToUpper(strings.Join(stmts, "\n"))
	createPos := strings.Index(sqlText, "CREATE INDEX")
	dropPos := strings.Index(sqlText, "DROP INDEX")
	renamePos := strings.Index(sqlText, "RENAME TO AUDIT_EXPORT_INDEX_OCCURRED_AT")
	if createPos < 0 || dropPos < 0 || renamePos < 0 {
		t.Fatalf("004_hardening.sql missing expected DDL statements:\n%s", sqlText)
	}
	if createPos > dropPos {
		t.Fatalf("004_hardening.sql must CREATE covering index before any DROP INDEX to avoid holding ACCESS EXCLUSIVE across the index build:\n%s", sqlText)
	}
	if renamePos < dropPos {
		t.Fatalf("004_hardening.sql must DROP old index before RENAME TO audit_export_index_occurred_at:\n%s", sqlText)
	}
}
