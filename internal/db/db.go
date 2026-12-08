// Package db is operator-audit's Postgres: connecting, migrating as the owner, and
// checking that serve runs as the writer. Contract: docs/internals/audit-storage.md.
package db

import (
	"context"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/plat5dev/operator/internal/metrics"
)

// Schema holds the operator audit log. Other operator-plane concerns get their own.
const Schema = "audit"

// migrateLockSpace namespaces the session advisory lock that serializes concurrent migrations.
const migrateLockSpace int32 = 0x6f706d67 // "opmg"

// partitionLockSpace matches ensure_partition's 2-arg advisory lock namespace.
const partitionLockSpace int32 = 1869638768 // 0x6f707070 "oppp"

// pruneLockSpace serializes concurrent prune invocations without blocking ensure_partition.
const pruneLockSpace int32 = 0x6f707072 // "oppr"

//go:embed migrations/*.sql
var migrationFS embed.FS

var roleRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Connect opens a runtime pool whose connections use the audit schema with
// bounded statement_timeout (15s) and idle_in_transaction_session_timeout (5s).
// Preserves pool_max_conns / pool_min_conns when explicitly supplied in databaseURL.
func Connect(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return connect(ctx, databaseURL, true)
}

// ConnectForMigration opens a pool without statement_timeout for DDL migrations and pruning (B-1).
func ConnectForMigration(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	return connect(ctx, databaseURL, false)
}

func connect(ctx context.Context, databaseURL string, applyTimeouts bool) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	hasMax, hasMin := hasPoolQueryParams(databaseURL)
	if !hasMax {
		cfg.MaxConns = 10
	}
	if !hasMin {
		cfg.MinConns = 1
	}
	cfg.MaxConnLifetime = time.Hour
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, "SET search_path TO "+pgx.Identifier{Schema}.Sanitize()); err != nil {
			return err
		}
		if applyTimeouts {
			if _, err := conn.Exec(ctx, "SET statement_timeout = '15s'"); err != nil {
				return err
			}
			if _, err := conn.Exec(ctx, "SET idle_in_transaction_session_timeout = '5s'"); err != nil {
				return err
			}
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	ping, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(ping); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

func hasPoolQueryParams(databaseURL string) (hasMax, hasMin bool) {
	if u, err := url.Parse(databaseURL); err == nil {
		q := u.Query()
		hasMax = q.Has("pool_max_conns")
		hasMin = q.Has("pool_min_conns")
	}
	return hasMax, hasMin
}

type migration struct {
	version       string
	sql           string
	noTransaction bool
}

func migrations() ([]migration, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		sqlText := string(b)
		out = append(out, migration{
			version:       strings.TrimSuffix(e.Name(), ".sql"),
			sql:           sqlText,
			noTransaction: isNoTransaction(sqlText),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

func isNoTransaction(sql string) bool {
	for _, line := range strings.Split(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		return strings.EqualFold(trimmed, "-- no-transaction")
	}
	return false
}

// LatestVersion is the newest migration this binary carries.
func LatestVersion() string {
	ms, err := migrations()
	if err != nil || len(ms) == 0 {
		return ""
	}
	return ms[len(ms)-1].version
}

// Migrate applies migrations as the schema owner (rollback-safe by default),
// then grants writerRole exactly the writer's least-privilege rights.
func Migrate(ctx context.Context, pool *pgxpool.Pool, writerRole string) error {
	return MigrateWithOptions(ctx, pool, writerRole, false, nil)
}

// MigrateWithOptions runs migrations with explicit strictness and optional logger (B-1).
// When schema_migrations contains unknown future versions and strict is false, it logs
// a warning and returns nil without clobbering newer role grants (rollback-safe).
func MigrateWithOptions(ctx context.Context, pool *pgxpool.Pool, writerRole string, strict bool, logger *slog.Logger) error {
	if !roleRe.MatchString(writerRole) {
		return fmt.Errorf("WRITER_ROLE %q is not a plain lowercase role name", writerRole)
	}
	var me string
	var writerExists bool
	if err := pool.QueryRow(ctx, `SELECT current_user, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`,
		writerRole).Scan(&me, &writerExists); err != nil {
		return err
	}
	if me == writerRole {
		return errors.New("WRITER_ROLE must not be the role migrate runs as")
	}
	if !writerExists {
		return fmt.Errorf("role %q does not exist; the deployment creates the writer role", writerRole)
	}

	ms, err := migrations()
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext('audit.migrate'))`, migrateLockSpace); err != nil {
		return err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext('audit.migrate'))`, migrateLockSpace); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	var schemaExists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`,
		Schema).Scan(&schemaExists); err != nil {
		return err
	}
	if !schemaExists {
		if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{Schema}.Sanitize()); err != nil {
			return fmt.Errorf("create schema: %w", err)
		}
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	applied, err := readAppliedVersions(ctx, conn)
	if err != nil {
		return err
	}
	knownVersions := make([]string, len(ms))
	for i, m := range ms {
		knownVersions[i] = m.version
	}
	ahead, err := checkVersionHistory(applied, knownVersions, strict)
	if err != nil {
		return err
	}
	if len(ahead) > 0 {
		if logger != nil {
			logger.Warn("database schema is ahead of this binary; skipping migrations and grant changes for rollback safety",
				"ahead_versions", ahead, "binary_latest", LatestVersion())
		}
		return nil
	}

	for _, m := range ms {
		var done bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`,
			m.version).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		if m.noTransaction {
			if _, err := conn.Exec(ctx, m.sql); err != nil {
				return fmt.Errorf("migration %s: %w", m.version, err)
			}
			if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, m.version); err != nil {
				return fmt.Errorf("migration %s record: %w", m.version, err)
			}
			continue
		}
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, m.sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, m.version)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", m.version, err)
		}
	}

	// Note: finalized_xid and finalized_seq are NEVER granted for UPDATE and
	// audit_export_index / export_seq are populated exclusively by the owner's
	// SECURITY DEFINER triggers (O4-1 / P4-1).
	writer := pgx.Identifier{writerRole}.Sanitize()
	grants := []string{
		"REVOKE ALL ON SCHEMA audit FROM " + writer,
		"REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM " + writer,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA audit FROM " + writer,
		"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM " + writer,
		"GRANT USAGE ON SCHEMA audit TO " + writer,
		"GRANT SELECT ON audit.schema_migrations TO " + writer,
		"GRANT SELECT ON audit.audit_export_state TO " + writer,
		"GRANT SELECT ON audit.audit_export_index TO " + writer,
		"GRANT SELECT, INSERT ON audit.audit_events TO " + writer,
		"GRANT UPDATE (outcome, status, response_bytes, details, created_id) ON audit.audit_events TO " + writer,
		"GRANT EXECUTE ON FUNCTION audit.ensure_partition(timestamptz) TO " + writer,
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, g := range grants {
			if _, err := tx.Exec(ctx, g); err != nil {
				return fmt.Errorf("%s: %w", g, err)
			}
		}
		return nil
	})
}

func readAppliedVersions(ctx context.Context, conn *pgxpool.Conn) ([]string, error) {
	rows, err := conn.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

// checkVersionHistory inspects applied migration versions against the sorted
// knownVersions carried by this binary. Returns strictly-ahead versions when
// the database is cleanly ahead (!strict, all unknown versions > latest, and
// all known versions already applied), or an error on strict mode / divergent history.
func checkVersionHistory(applied, knownVersions []string, strict bool) ([]string, error) {
	known := make(map[string]bool, len(knownVersions))
	for _, v := range knownVersions {
		known[v] = true
	}
	latest := ""
	if len(knownVersions) > 0 {
		latest = knownVersions[len(knownVersions)-1]
	}

	var ahead []string
	for _, v := range applied {
		if known[v] {
			continue
		}
		if strict {
			return nil, fmt.Errorf("schema has migration %q that this build doesn't know; refusing in --strict mode", v)
		}
		if latest != "" && v <= latest {
			return nil, fmt.Errorf("schema has divergent migration %q older than binary latest %q; manual intervention required", v, latest)
		}
		ahead = append(ahead, v)
	}
	if len(ahead) > 0 {
		appliedSet := make(map[string]bool, len(applied))
		for _, v := range applied {
			appliedSet[v] = true
		}
		for _, v := range knownVersions {
			if !appliedSet[v] {
				return nil, fmt.Errorf("schema is missing known migration %q while also carrying ahead migration %q; divergent history", v, ahead[0])
			}
		}
	}
	return ahead, nil
}

// ErrNotWriter means serve's role could change or delete history, or cannot write.
var ErrNotWriter = errors.New("not the writer role")

// CheckWriter refuses a role that is a superuser, owns schema audit, holds DDL
// privileges, can delete/truncate history, can mutate finalized_seq/finalized_xid
// or immutable columns (such as actor_operator_id), can write audit_export_index
// or audit_export_state directly, or lacks required writer grants.
func CheckWriter(ctx context.Context, pool *pgxpool.Pool) error {
	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit.audit_events')::text`).Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("audit.audit_events does not exist; run operator-audit migrate first")
	}
	var applied bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.schema_migrations WHERE version = $1)`,
		LatestVersion()).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read audit.schema_migrations; run operator-audit migrate with WRITER_ROLE set to this role: %v", ErrNotWriter, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run operator-audit migrate first", LatestVersion())
	}

	var me string
	var isSuper, owns, canCreateSchema bool
	var canTamperEvents, canTamperIndex, canTamperState bool
	var canWriteEvents, canReadExport, canPartition bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('audit', 'CREATE'),
			(has_table_privilege('audit.audit_events', 'DELETE')
				OR has_table_privilege('audit.audit_events', 'TRUNCATE')
				OR has_column_privilege('audit.audit_events', 'actor_operator_id', 'UPDATE')
				OR has_column_privilege('audit.audit_events', 'finalized_seq', 'UPDATE')
				OR has_column_privilege('audit.audit_events', 'finalized_xid', 'UPDATE')),
			(has_table_privilege('audit.audit_export_index', 'INSERT')
				OR has_table_privilege('audit.audit_export_index', 'UPDATE')
				OR has_table_privilege('audit.audit_export_index', 'DELETE')
				OR has_table_privilege('audit.audit_export_index', 'TRUNCATE')),
			(has_table_privilege('audit.audit_export_state', 'INSERT')
				OR has_table_privilege('audit.audit_export_state', 'UPDATE')
				OR has_table_privilege('audit.audit_export_state', 'DELETE')),
			(has_table_privilege('audit.audit_events', 'SELECT')
				AND has_table_privilege('audit.audit_events', 'INSERT')
				AND has_column_privilege('audit.audit_events', 'outcome', 'UPDATE')),
			(has_table_privilege('audit.audit_export_index', 'SELECT')
				AND has_table_privilege('audit.audit_export_state', 'SELECT')),
			has_function_privilege('audit.ensure_partition(timestamptz)', 'EXECUTE')
		FROM pg_namespace n
		JOIN pg_roles r ON r.rolname = current_user
		WHERE n.nspname = 'audit'
	`).Scan(&me, &isSuper, &owns, &canCreateSchema,
		&canTamperEvents, &canTamperIndex, &canTamperState,
		&canWriteEvents, &canReadExport, &canPartition); err != nil {
		return err
	}
	if isSuper || owns || canCreateSchema || canTamperEvents || canTamperIndex || canTamperState {
		return fmt.Errorf("%w: role %q holds elevated or tamper privileges on audit history; run serve as the least-privilege writer role (docs/internals/audit-storage.md#roles)", ErrNotWriter, me)
	}
	if !canWriteEvents || !canReadExport || !canPartition {
		return fmt.Errorf("%w: role %q cannot write audit events; run operator-audit migrate with WRITER_ROLE=%s", ErrNotWriter, me, me)
	}
	return nil
}

// Unavailable reports whether err means Postgres couldn't be reached or didn't answer in time:
// a failed connect, a closed connection, a network error, cancellation or timeout, or Postgres
// refusing connections or out of resources (SQLSTATE classes 08, 53, 57).
func Unavailable(err error) bool {
	if err == nil {
		return false
	}
	var connectErr *pgconn.ConnectError
	var netErr net.Error
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &connectErr), errors.As(err, &netErr):
		return true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), pgconn.Timeout(err):
		return true
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		return true
	case errors.As(err, &pgErr) && len(pgErr.Code) >= 2:
		switch pgErr.Code[:2] {
		case "08", "53", "57":
			return true
		}
	}
	return false
}

// RegisterPoolMetrics exports pgxpool connection saturation metrics matching plat5's
// db_pool_* schema onto reg.
func RegisterPoolMetrics(reg *metrics.Registry, pool *pgxpool.Pool, poolName string) {
	if reg == nil || pool == nil {
		return
	}
	reg.RegisterCollector(newPGXPoolCollector(pool, poolName))
}

type pgxPoolCollector struct {
	pool            *pgxpool.Pool
	acquired        *prometheus.Desc
	idle            *prometheus.Desc
	total           *prometheus.Desc
	maxConns        *prometheus.Desc
	emptyAcquires   *prometheus.Desc
	acquireDuration *prometheus.Desc
}

func newPGXPoolCollector(pool *pgxpool.Pool, poolName string) *pgxPoolCollector {
	labels := prometheus.Labels{"pool": poolName}
	return &pgxPoolCollector{
		pool: pool,
		acquired: prometheus.NewDesc(
			"db_pool_acquired_connections",
			"Number of currently acquired connections in the PostgreSQL pool",
			nil, labels,
		),
		idle: prometheus.NewDesc(
			"db_pool_idle_connections",
			"Number of currently idle connections in the PostgreSQL pool",
			nil, labels,
		),
		total: prometheus.NewDesc(
			"db_pool_total_connections",
			"Total number of connections currently in the PostgreSQL pool",
			nil, labels,
		),
		maxConns: prometheus.NewDesc(
			"db_pool_max_connections",
			"Maximum configured connections for the PostgreSQL pool",
			nil, labels,
		),
		emptyAcquires: prometheus.NewDesc(
			"db_pool_empty_acquire_total",
			"Cumulative count of connection acquires that waited because the pool was exhausted",
			nil, labels,
		),
		acquireDuration: prometheus.NewDesc(
			"db_pool_acquire_duration_seconds_total",
			"Cumulative seconds spent acquiring connections from the PostgreSQL pool",
			nil, labels,
		),
	}
}

func (c *pgxPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.acquired
	ch <- c.idle
	ch <- c.total
	ch <- c.maxConns
	ch <- c.emptyAcquires
	ch <- c.acquireDuration
}

func (c *pgxPoolCollector) Collect(ch chan<- prometheus.Metric) {
	if c.pool == nil {
		return
	}
	st := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(c.acquired, prometheus.GaugeValue, float64(st.AcquiredConns()))
	ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, float64(st.IdleConns()))
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, float64(st.TotalConns()))
	ch <- prometheus.MustNewConstMetric(c.maxConns, prometheus.GaugeValue, float64(st.MaxConns()))
	ch <- prometheus.MustNewConstMetric(c.emptyAcquires, prometheus.CounterValue, float64(st.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(c.acquireDuration, prometheus.CounterValue, st.AcquireDuration().Seconds())
}
