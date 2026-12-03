package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/operator/internal/metrics"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrCursorAhead = errors.New("cursor ahead")
)

const (
	queryTimeout          = 5 * time.Second
	partitionTimeout      = 30 * time.Second
	sweeperLockSpace      = int32(0x6f706173) // "opas"
	defaultSweepBatchSize = 500
	maxSweepBatchesPerRun = 10

	dbSystemName = "postgresql"
	dbNamespace  = "audit"
)

// Store is the audit_events table, used as the least-privilege writer role
// (docs/internals/audit-storage.md#roles).
type Store struct {
	pool           *pgxpool.Pool
	exportNotifier func()

	dbOpsTotal     *metrics.Counter
	dbOpsErrors    *metrics.Counter
	dbOpsDuration  *metrics.Histogram
	stalePending   *metrics.Gauge
	staleFinalized *metrics.Counter
}

func NewStore(pool *pgxpool.Pool) *Store {
	return NewStoreWithMetrics(pool, nil)
}

func NewStoreWithMetrics(pool *pgxpool.Pool, reg *metrics.Registry) *Store {
	s := &Store{pool: pool}
	if reg != nil {
		dbLabels := []string{"db_system_name", "db_operation_name", "db_namespace"}
		s.dbOpsTotal = reg.Counter("db_operations_total", "Total database operations.", dbLabels...)
		s.dbOpsErrors = reg.Counter("db_operation_errors_total", "Total failed database operations.", dbLabels...)
		s.dbOpsDuration = reg.Histogram("db_operation_duration_seconds", "Database operation duration in seconds.",
			[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}, dbLabels...)
		s.stalePending = reg.Gauge("audit_stale_pending",
			"Current number of pending audit intents older than AUDIT_PENDING_TIMEOUT.")
		s.staleFinalized = reg.Counter("audit_stale_pending_finalized_total",
			"Total abandoned pending audit intents finalized to no_response by the sweeper.")
	}
	return s
}

// WithExportNotifier registers a callback invoked after a finalized event commits
// to coalesce an immediate export-head poll.
func (s *Store) WithExportNotifier(fn func()) {
	s.exportNotifier = fn
}

func (s *Store) observeDB(op string, start time.Time, err error) {
	if s.dbOpsTotal != nil {
		s.dbOpsTotal.Inc(dbSystemName, op, dbNamespace)
	}
	if s.dbOpsDuration != nil {
		s.dbOpsDuration.Observe(time.Since(start).Seconds(), dbSystemName, op, dbNamespace)
	}
	if err != nil && !errors.Is(err, ErrNotFound) && s.dbOpsErrors != nil {
		s.dbOpsErrors.Inc(dbSystemName, op, dbNamespace)
	}
}

const eventColumns = `e.id, e.occurred_at, e.request_id, e.actor_issuer, e.actor_operator_id, e.actor_email,
	e.actor_client_id, e.acting_as_member_id, e.acting_as_type, e.reason, e.root_id, e.nodes, e.service, e.method, e.route,
	e.params, e.path, e.ip, e.user_agent, e.outcome, e.status, e.response_bytes, e.details, e.created_id`

// CreateIntent writes an event unless one exists for the request id. created is
// false for a retry, which leaves the existing event as it is.
// When in carries a final outcome, finalized_xid and finalized_seq are assigned
// automatically by the SECURITY DEFINER BEFORE INSERT trigger with zero global locks (O4-1).
func (s *Store) CreateIntent(parentCtx context.Context, in *Intent) (created bool, err error) {
	start := time.Now()
	defer func() { s.observeDB("create_intent", start, err) }()

	ctx, cancel := context.WithTimeout(parentCtx, queryTimeout)
	defer cancel()
	params, err := json.Marshal(in.Params)
	if err != nil {
		return false, err
	}
	nodes, err := json.Marshal(in.Nodes)
	if err != nil {
		return false, err
	}
	nodeIDs := make([]string, len(in.Nodes))
	for i, n := range in.Nodes {
		nodeIDs[i] = n.ID
	}
	var actingAs, memberType *string
	if in.ActingAs != nil {
		actingAs, memberType = &in.ActingAs.MemberID, &in.ActingAs.Type
	}
	isFinal := in.Outcome != "" && in.Outcome != OutcomePending
	outcome := OutcomePending
	var status *int
	var respBytes *int64
	var details any
	var createdID *string
	if isFinal {
		outcome = in.Outcome
		status = in.Status
		respBytes = in.ResponseBytes
		if in.Details != nil {
			details = string(in.Details)
		}
		createdID = in.CreatedID
	}

	insert := func(runCtx context.Context) (pgconn.CommandTag, error) {
		return s.pool.Exec(runCtx, `
			INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer, actor_operator_id,
				actor_email, actor_client_id, acting_as_member_id, acting_as_type, reason, root_id, nodes,
				node_ids, service, method, route, params, path, ip, user_agent,
				outcome, status, response_bytes, details, created_id)
			SELECT $1::text, $2::timestamptz, $3::text, $4::text, $5::text, $6::text, $7::text,
				$8::text, $9::text, $10::text, $11::text, $12::jsonb, $13::text[], $14::text, $15::text, $16::text,
				$17::jsonb, $18::text, $19::text, $20::text,
				$21::text, $22::int, $23::bigint, $24::jsonb, $25::text
			WHERE NOT EXISTS (
				SELECT 1 FROM audit_events
				WHERE request_id = $3::text
				  AND occurred_at >= $2::timestamptz - interval '1 day'
				  AND occurred_at <= $2::timestamptz + interval '1 day'
			)
			ON CONFLICT DO NOTHING
		`, newID(in.OccurredAt), in.OccurredAt, in.RequestID, in.Actor.Issuer, in.Actor.OperatorID,
			in.Actor.Email, in.Actor.ClientID, actingAs, memberType, in.Reason, in.RootID, string(nodes), nodeIDs,
			in.Service, in.Method, in.Route, string(params), in.Path, in.IP, in.UserAgent,
			outcome, status, respBytes, details, createdID)
	}

	tag, err := insert(ctx)
	if isNoPartition(err) {
		// Detach ensurePartition from the expiring 5s query ctx, then retry with a fresh query timeout (B-2).
		if pErr := s.ensurePartition(context.WithoutCancel(parentCtx), in.OccurredAt); pErr != nil {
			return false, pErr
		}
		retryCtx, retryCancel := context.WithTimeout(parentCtx, queryTimeout)
		defer retryCancel()
		tag, err = insert(retryCtx)
	}
	if err != nil {
		return false, fmt.Errorf("create intent: %w", err)
	}
	created = tag.RowsAffected() == 1
	if created && isFinal && s.exportNotifier != nil {
		s.exportNotifier()
	}
	return created, nil
}

// ApplyOutcome moves a pending event to its outcome. applied is false when the event
// was already final; it is left unchanged. ErrNotFound means there is no event.
// finalized_xid and finalized_seq are trigger-assigned with zero global locks (O4-1).
func (s *Store) ApplyOutcome(ctx context.Context, requestID string, out *Outcome) (applied bool, err error) {
	start := time.Now()
	defer func() { s.observeDB("apply_outcome", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var details any
	if out.Details != nil {
		details = string(out.Details)
	}
	updateArgs := []any{requestID, out.Outcome, out.Status, out.ResponseBytes, details, out.CreatedID}
	occurredCond := ""
	if out.OccurredAt != nil {
		occurredCond = " AND occurred_at = $7"
		updateArgs = append(updateArgs, *out.OccurredAt)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("apply outcome: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE audit_events
		SET outcome = $2, status = $3, response_bytes = $4, details = $5::jsonb, created_id = $6
		WHERE request_id = $1`+occurredCond+` AND outcome = 'pending'
	`, updateArgs...)
	if err != nil {
		return false, fmt.Errorf("apply outcome: %w", err)
	}
	if tag.RowsAffected() > 0 {
		if err := tx.Commit(ctx); err != nil {
			return false, fmt.Errorf("apply outcome: %w", err)
		}
		if s.exportNotifier != nil {
			s.exportNotifier()
		}
		return true, nil
	}

	var exists bool
	existsArgs := []any{requestID}
	existsCond := ""
	if out.OccurredAt != nil {
		existsCond = " AND occurred_at = $2"
		existsArgs = append(existsArgs, *out.OccurredAt)
	}
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM audit_events WHERE request_id = $1`+existsCond+`)`, existsArgs...,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("apply outcome: %w", err)
	}
	if !exists {
		return false, ErrNotFound
	}
	return false, nil
}

// SweepStalePending finalizes abandoned pending intents older than olderThan to
// outcome='no_response', status=NULL, response_bytes=0 so WORM/SIEM export never
// misses crashed gateway requests (O4-1, P4-2). Uses a non-blocking session
// advisory lock so only one replica sweeps at a time.
func (s *Store) SweepStalePending(ctx context.Context, olderThan time.Duration, batchSize int) (total int64, err error) {
	if olderThan <= 0 {
		return 0, nil
	}
	if batchSize <= 0 {
		batchSize = defaultSweepBatchSize
	}
	start := time.Now()
	defer func() { s.observeDB("sweep_stale_pending", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, partitionTimeout)
	defer cancel()

	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace).Scan(&locked); err != nil {
		return 0, err
	}
	if !locked {
		return 0, nil
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	cutoff := time.Now().UTC().Add(-olderThan)
	for range maxSweepBatchesPerRun {
		tag, execErr := conn.Exec(ctx, `
			WITH doomed AS (
				SELECT id, occurred_at
				FROM audit_events
				WHERE outcome = 'pending'
				  AND occurred_at < $1
				ORDER BY occurred_at ASC
				LIMIT $2
				FOR UPDATE SKIP LOCKED
			)
			UPDATE audit_events e
			SET outcome = 'no_response',
				status = NULL,
				response_bytes = 0
			FROM doomed d
			WHERE e.id = d.id AND e.occurred_at = d.occurred_at
		`, cutoff, batchSize)
		if execErr != nil {
			return total, execErr
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(batchSize) {
			break
		}
	}

	var remaining int64
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE outcome = 'pending' AND occurred_at < $1`, cutoff).Scan(&remaining); err != nil {
		return total, err
	}
	if s.stalePending != nil {
		s.stalePending.Set(float64(remaining))
	}
	if total > 0 && s.staleFinalized != nil {
		s.staleFinalized.Add(float64(total))
	}
	if total > 0 && s.exportNotifier != nil {
		s.exportNotifier()
	}
	return total, nil
}

// RunPendingSweeper periodically finalizes abandoned pending intents until ctx ends.
func (s *Store) RunPendingSweeper(ctx context.Context, timeout time.Duration, logger *slog.Logger) {
	if timeout <= 0 {
		return
	}
	interval := min(timeout/4, time.Minute)
	if interval < 15*time.Second {
		interval = max(timeout/2, time.Second)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	sweepOnce := func() {
		n, err := s.SweepStalePending(ctx, timeout, defaultSweepBatchSize)
		if err != nil && ctx.Err() == nil && logger != nil {
			logger.Error("stale pending audit sweep failed", "err", err)
			return
		}
		if n > 0 && logger != nil {
			logger.Warn("finalized stale pending audit intents", "count", n, "timeout", timeout.String())
		}
	}

	sweepOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepOnce()
		}
	}
}

// List returns one page of events, newest first, and whether more follow.
func (s *Store) List(ctx context.Context, f Filter) (out []*Event, hasMore bool, err error) {
	start := time.Now()
	defer func() { s.observeDB("list_events", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if f.StartingAfter != "" {
		add("e.id < ?", f.StartingAfter)
		// The id's time is occurred_at to the millisecond. Saying so lets Postgres
		// skip newer partitions.
		add("e.occurred_at < ?", idTime(f.StartingAfter).Add(time.Millisecond))
	}
	if f.OperatorID != "" {
		add("e.actor_operator_id = ?", f.OperatorID)
	}
	if f.ActingAsMember != "" {
		add("e.acting_as_member_id = ?", f.ActingAsMember)
	}
	if f.Reason != "" {
		add("e.reason = ?", f.Reason)
	}
	if f.NodeID != "" {
		add("(e.node_ids @> ARRAY[?::text] OR e.created_id = ?)", f.NodeID)
	}
	if f.Service != "" {
		add("e.service = ?", f.Service)
	}
	if f.CreatedID != "" {
		add("e.created_id = ?", f.CreatedID)
	}
	if f.Method != "" {
		add("e.method = ?", f.Method)
	}
	if f.Route != "" {
		add("e.route = ?", f.Route)
	}
	if f.Outcome != "" {
		add("e.outcome = ?", f.Outcome)
	}
	if f.Status != nil {
		add("e.status = ?", *f.Status)
	}
	if f.RequestID != "" {
		add("e.request_id = ?", f.RequestID)
	}
	if len(f.Params) > 0 {
		p, mErr := json.Marshal(f.Params)
		if mErr != nil {
			return nil, false, mErr
		}
		add("e.params @> ?::jsonb", string(p))
	}
	if f.OccurredAfter != nil {
		add("e.occurred_at >= ?", *f.OccurredAfter)
	}
	if f.OccurredBefore != nil {
		add("e.occurred_at < ?", *f.OccurredBefore)
	}
	cond := "TRUE"
	if len(where) > 0 {
		cond = strings.Join(where, " AND ")
	}
	args = append(args, f.Limit+1)

	rows, err := s.pool.Query(ctx, `SELECT `+eventColumns+` FROM audit_events e
		WHERE `+cond+`
		ORDER BY e.id DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		e, scanErr := scanEventRow(rows, false)
		if scanErr != nil {
			return nil, false, fmt.Errorf("list events: %w", scanErr)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	hasMore = len(out) > f.Limit
	if hasMore {
		out = out[:f.Limit]
	}
	return out, hasMore, nil
}

// ExportStatus returns the current universally visible export head and pruning
// watermark in one consistent Postgres snapshot (O4-1, P4-1, B-2).
func (s *Store) ExportStatus(ctx context.Context) (st ExportStatus, err error) {
	start := time.Now()
	defer func() { s.observeDB("export_status", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var timeline string
	var headXidStr, prunedXidStr string
	var headSeq, prunedSeq int64
	var prunedThrough *time.Time
	err = s.pool.QueryRow(ctx, `
		SELECT
			s.timeline_id,
			COALESCE(head.finalized_xid::text, '0'),
			COALESCE(head.finalized_seq, 0),
			s.pruned_through,
			COALESCE(s.pruned_xid::text, '0'),
			COALESCE(s.pruned_seq, 0)
		FROM audit_export_state s
		LEFT JOIN LATERAL (
			SELECT idx.finalized_xid, idx.finalized_seq
			FROM audit_export_index idx
			WHERE idx.finalized_xid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY idx.finalized_xid DESC, idx.finalized_seq DESC
			LIMIT 1
		) head ON true
		WHERE s.id = true
	`).Scan(&timeline, &headXidStr, &headSeq, &prunedThrough, &prunedXidStr, &prunedSeq)
	if err != nil {
		return ExportStatus{}, fmt.Errorf("export status: %w", err)
	}
	headXid, err := strconv.ParseUint(headXidStr, 10, 64)
	if err != nil {
		return ExportStatus{}, fmt.Errorf("parse head finalized_xid %q: %w", headXidStr, err)
	}
	prunedXid, err := strconv.ParseUint(prunedXidStr, 10, 64)
	if err != nil {
		return ExportStatus{}, fmt.Errorf("parse pruned_xid %q: %w", prunedXidStr, err)
	}
	st = ExportStatus{
		Head:          Cursor{Timeline: timeline, Xid: headXid, Seq: headSeq},
		PrunedThrough: prunedThrough,
	}
	if prunedXid > 0 || prunedSeq > 0 {
		st.PrunedCursor = Cursor{Timeline: timeline, Xid: prunedXid, Seq: prunedSeq}
		if st.PrunedCursor.Compare(st.Head) > 0 {
			st.Head = st.PrunedCursor
		}
	}
	return st, nil
}

// ExportHead returns the newest committed and universally visible export cursor.
func (s *Store) ExportHead(ctx context.Context) (Cursor, error) {
	st, err := s.ExportStatus(ctx)
	if err != nil {
		return Cursor{}, err
	}
	return st.Head, nil
}

// Export returns one page of universally visible finalized events past after,
// ascending by (finalized_xid, finalized_seq), for deployment-wide SIEM / WORM
// archival (GET /internal/events — O4-1, P4-1).
func (s *Store) Export(ctx context.Context, after Cursor, limit int) (out []*Event, hasMore bool, err error) {
	start := time.Now()
	defer func() { s.observeDB("export_events", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var rows pgx.Rows
	if after.IsZero() {
		rows, err = s.pool.Query(ctx, `
			SELECT s.timeline_id, idx.finalized_xid::text, idx.finalized_seq, `+eventColumns+`
			FROM audit_export_state s
			JOIN audit_export_index idx ON true
			JOIN audit_events e ON e.id = idx.event_id AND e.occurred_at = idx.occurred_at
			WHERE s.id = true
			  AND idx.finalized_xid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY idx.finalized_xid ASC, idx.finalized_seq ASC
			LIMIT $1
		`, limit+1)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT s.timeline_id, idx.finalized_xid::text, idx.finalized_seq, `+eventColumns+`
			FROM audit_export_state s
			JOIN audit_export_index idx ON true
			JOIN audit_events e ON e.id = idx.event_id AND e.occurred_at = idx.occurred_at
			WHERE s.id = true
			  AND idx.finalized_xid < pg_snapshot_xmin(pg_current_snapshot())
			  AND (idx.finalized_xid, idx.finalized_seq) > ($1::xid8, $2::bigint)
			ORDER BY idx.finalized_xid ASC, idx.finalized_seq ASC
			LIMIT $3
		`, strconv.FormatUint(after.Xid, 10), after.Seq, limit+1)
	}
	if err != nil {
		return nil, false, fmt.Errorf("export events: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		e, scanErr := scanEventRow(rows, true)
		if scanErr != nil {
			return nil, false, fmt.Errorf("export events: %w", scanErr)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("export events: %w", err)
	}
	hasMore = len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func scanEventRow(row pgx.Row, withExportCursor bool) (*Event, error) {
	var e Event
	var timeline, xidStr string
	var seq int64
	var params, nodes, details []byte
	var actingAs, memberType *string

	dest := make([]any, 0, 27)
	if withExportCursor {
		dest = append(dest, &timeline, &xidStr, &seq)
	}
	dest = append(dest,
		&e.ID, &e.OccurredAt, &e.RequestID, &e.Actor.Issuer, &e.Actor.OperatorID,
		&e.Actor.Email, &e.Actor.ClientID, &actingAs, &memberType, &e.Reason, &e.RootID, &nodes, &e.Service, &e.Method,
		&e.Route, &params, &e.Path, &e.IP, &e.UserAgent, &e.Outcome, &e.Status, &e.ResponseBytes, &details,
		&e.CreatedID,
	)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	if withExportCursor {
		xid, err := strconv.ParseUint(xidStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("finalized_xid %q: %w", xidStr, err)
		}
		e.ExportCursor = Cursor{Timeline: timeline, Xid: xid, Seq: seq}
	}
	e.OccurredAt = e.OccurredAt.UTC()
	if err := json.Unmarshal(params, &e.Params); err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	if err := json.Unmarshal(nodes, &e.Nodes); err != nil {
		return nil, fmt.Errorf("nodes: %w", err)
	}
	if actingAs != nil && memberType != nil {
		e.ActingAs = &ActingAs{MemberID: *actingAs, Type: *memberType}
	}
	if details != nil {
		e.Details = json.RawMessage(details)
	}
	return &e, nil
}

// StalePending counts events from the last 24 hours still pending after 10 minutes.
func (s *Store) StalePending(ctx context.Context, now time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var n int64
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE outcome = 'pending' AND occurred_at >= $1 AND occurred_at < $2
	`, now.Add(-24*time.Hour), now.Add(-10*time.Minute)).Scan(&n)
	return n, err
}

// EnsureAround creates partitions from the current month through two months ahead.
// Intentionally omits prior months (m - 1) so pruned partitions stay dropped (O4-1).
func (s *Store) EnsureAround(ctx context.Context, now time.Time) error {
	m := monthStart(now)
	for i := 0; i <= 2; i++ {
		if err := s.ensurePartition(ctx, m.AddDate(0, i, 0)); err != nil {
			return err
		}
	}
	return nil
}

// MaintainPartitions runs EnsureAround every interval until ctx ends.
func (s *Store) MaintainPartitions(ctx context.Context, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.EnsureAround(ctx, time.Now()); err != nil && ctx.Err() == nil {
				onErr(err)
			}
		}
	}
}

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// ensurePartition runs as the owner through a SECURITY DEFINER function, so the writer
// needs no DDL rights.
func (s *Store) ensurePartition(ctx context.Context, at time.Time) (err error) {
	start := time.Now()
	defer func() { s.observeDB("ensure_partition", start, err) }()

	ctx, cancel := context.WithTimeout(ctx, partitionTimeout)
	defer cancel()
	if _, err = s.pool.Exec(ctx, `SELECT ensure_partition($1)`, at); err != nil {
		return fmt.Errorf("ensure partition for %s: %w", at.UTC().Format("2006-01"), err)
	}
	return nil
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// isNoPartition reports Postgres refusing a row no partition covers
// (SQLSTATE 23514 check_violation without a named constraint).
func isNoPartition(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "" {
		return false
	}
	return pgErr.TableName == "" || pgErr.TableName == "audit_events"
}
