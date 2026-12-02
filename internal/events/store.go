package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrCursorAhead = errors.New("cursor ahead")
)

const (
	queryTimeout     = 5 * time.Second
	partitionTimeout = 30 * time.Second
)

// Store is the audit_events table, used as the writer role (docs/internals/audit-storage.md#roles).
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const eventColumns = `id, occurred_at, request_id, actor_issuer, actor_operator_id, actor_email,
	actor_client_id, acting_as_member_id, acting_as_type, reason, root_id, nodes, service, method, route,
	params, path, ip, user_agent, outcome, status, response_bytes, details, created_id`

// CreateIntent writes an event unless one exists for the request id. created is
// false for a retry, which leaves the existing event as it is. When in carries a final
// outcome, seq is the assigned finalized_seq (0 for pending events or retries).
func (s *Store) CreateIntent(ctx context.Context, in *Intent) (created bool, seq int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	params, err := json.Marshal(in.Params)
	if err != nil {
		return false, 0, err
	}
	nodes, err := json.Marshal(in.Nodes)
	if err != nil {
		return false, 0, err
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
	if isFinal {
		return s.createFinal(ctx, in, params, nodes, nodeIDs, actingAs, memberType)
	}
	insert := func() (pgconn.CommandTag, error) {
		// request_id alone is the dedupe. The unique index has occurred_at too (the
		// partition key), so check request_id within a 1-day window (pruning to 1-2
		// monthly partitions) and let the index catch two identical intents racing.
		return s.pool.Exec(ctx, `
			INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer, actor_operator_id,
				actor_email, actor_client_id, acting_as_member_id, acting_as_type, reason, root_id, nodes,
				node_ids, service, method, route, params, path, ip, user_agent)
			SELECT $1::text, $2::timestamptz, $3::text, $4::text, $5::text, $6::text, $7::text,
				$8::text, $9::text, $10::text, $11::text, $12::jsonb, $13::text[], $14::text, $15::text, $16::text,
				$17::jsonb, $18::text, $19::text, $20::text
			WHERE NOT EXISTS (
				SELECT 1 FROM audit_events
				WHERE request_id = $3::text
				  AND occurred_at >= $2::timestamptz - interval '1 day'
				  AND occurred_at <= $2::timestamptz + interval '1 day'
			)
			ON CONFLICT DO NOTHING
		`, newID(in.OccurredAt), in.OccurredAt, in.RequestID, in.Actor.Issuer, in.Actor.OperatorID,
			in.Actor.Email, in.Actor.ClientID, actingAs, memberType, in.Reason, in.RootID, string(nodes), nodeIDs,
			in.Service, in.Method, in.Route, string(params), in.Path, in.IP, in.UserAgent)
	}
	tag, err := insert()
	if isNoPartition(err) {
		// Maintenance runs ahead of the clock; this is a boot or skew race.
		if err := s.ensurePartition(ctx, in.OccurredAt); err != nil {
			return false, 0, err
		}
		tag, err = insert()
	}
	if err != nil {
		return false, 0, fmt.Errorf("create intent: %w", err)
	}
	return tag.RowsAffected() == 1, 0, nil
}

func (s *Store) createFinal(ctx context.Context, in *Intent, params, nodes []byte, nodeIDs []string, actingAs, memberType *string) (bool, int64, error) {
	var details any
	if in.Details != nil {
		details = string(in.Details)
	}
	execTx := func() (bool, int64, error) {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return false, 0, err
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('audit.export_seq'))`); err != nil {
			return false, 0, err
		}
		var seq int64
		err = tx.QueryRow(ctx, `
			INSERT INTO audit_events (id, occurred_at, request_id, actor_issuer, actor_operator_id,
				actor_email, actor_client_id, acting_as_member_id, acting_as_type, reason, root_id, nodes,
				node_ids, service, method, route, params, path, ip, user_agent,
				outcome, status, response_bytes, details, created_id, finalized_seq)
			SELECT $1::text, $2::timestamptz, $3::text, $4::text, $5::text, $6::text, $7::text,
				$8::text, $9::text, $10::text, $11::text, $12::jsonb, $13::text[], $14::text, $15::text, $16::text,
				$17::jsonb, $18::text, $19::text, $20::text,
				$21::text, $22::int, $23::bigint, $24::jsonb, $25::text, nextval('export_seq')
			WHERE NOT EXISTS (
				SELECT 1 FROM audit_events
				WHERE request_id = $3::text
				  AND occurred_at >= $2::timestamptz - interval '1 day'
				  AND occurred_at <= $2::timestamptz + interval '1 day'
			)
			ON CONFLICT DO NOTHING
			RETURNING finalized_seq
		`, newID(in.OccurredAt), in.OccurredAt, in.RequestID, in.Actor.Issuer, in.Actor.OperatorID,
			in.Actor.Email, in.Actor.ClientID, actingAs, memberType, in.Reason, in.RootID, string(nodes), nodeIDs,
			in.Service, in.Method, in.Route, string(params), in.Path, in.IP, in.UserAgent,
			in.Outcome, in.Status, in.ResponseBytes, details, in.CreatedID).Scan(&seq)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, 0, nil
		}
		if err != nil {
			return false, 0, err
		}
		if err := tx.Commit(ctx); err != nil {
			return false, 0, err
		}
		return true, seq, nil
	}
	created, seq, err := execTx()
	if isNoPartition(err) {
		if err := s.ensurePartition(ctx, in.OccurredAt); err != nil {
			return false, 0, err
		}
		created, seq, err = execTx()
	}
	if err != nil {
		return false, 0, fmt.Errorf("create intent: %w", err)
	}
	return created, seq, nil
}

// ApplyOutcome moves a pending event to its outcome. applied is false when the event
// was already final; it is left unchanged. ErrNotFound means there is no event.
// When applied is true, seq is the assigned finalized_seq.
func (s *Store) ApplyOutcome(ctx context.Context, requestID string, out *Outcome) (applied bool, seq int64, err error) {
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
		return false, 0, fmt.Errorf("apply outcome: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('audit.export_seq'))`); err != nil {
		return false, 0, fmt.Errorf("apply outcome: %w", err)
	}
	err = tx.QueryRow(ctx, `
		UPDATE audit_events
		SET outcome = $2, status = $3, response_bytes = $4, details = $5::jsonb, created_id = $6,
			finalized_seq = nextval('export_seq')
		WHERE request_id = $1`+occurredCond+` AND outcome = 'pending'
		RETURNING finalized_seq
	`, updateArgs...).Scan(&seq)
	if err == nil {
		if err := tx.Commit(ctx); err != nil {
			return false, 0, fmt.Errorf("apply outcome: %w", err)
		}
		return true, seq, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, 0, fmt.Errorf("apply outcome: %w", err)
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
		return false, 0, fmt.Errorf("apply outcome: %w", err)
	}
	if !exists {
		return false, 0, ErrNotFound
	}
	return false, 0, nil
}

// List returns one page of events, newest first, and whether more follow.
func (s *Store) List(ctx context.Context, f Filter) ([]*Event, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	if f.StartingAfter != "" {
		add("id < ?", f.StartingAfter)
		// The id's time is occurred_at to the millisecond. Saying so lets Postgres
		// skip newer partitions.
		add("occurred_at < ?", idTime(f.StartingAfter).Add(time.Millisecond))
	}
	if f.OperatorID != "" {
		add("actor_operator_id = ?", f.OperatorID)
	}
	if f.ActingAsMember != "" {
		add("acting_as_member_id = ?", f.ActingAsMember)
	}
	if f.Reason != "" {
		add("reason = ?", f.Reason)
	}
	if f.NodeID != "" {
		add("(node_ids @> ARRAY[?::text] OR created_id = ?)", f.NodeID)
	}
	if f.Service != "" {
		add("service = ?", f.Service)
	}
	if f.CreatedID != "" {
		add("created_id = ?", f.CreatedID)
	}
	if f.Method != "" {
		add("method = ?", f.Method)
	}
	if f.Route != "" {
		add("route = ?", f.Route)
	}
	if f.Outcome != "" {
		add("outcome = ?", f.Outcome)
	}
	if f.Status != nil {
		add("status = ?", *f.Status)
	}
	if f.RequestID != "" {
		add("request_id = ?", f.RequestID)
	}
	if len(f.Params) > 0 {
		p, err := json.Marshal(f.Params)
		if err != nil {
			return nil, false, err
		}
		add("params @> ?::jsonb", string(p))
	}
	if f.OccurredAfter != nil {
		add("occurred_at >= ?", *f.OccurredAfter)
	}
	if f.OccurredBefore != nil {
		add("occurred_at < ?", *f.OccurredBefore)
	}
	cond := "TRUE"
	if len(where) > 0 {
		cond = strings.Join(where, " AND ")
	}
	args = append(args, f.Limit+1)

	rows, err := s.pool.Query(ctx, `SELECT `+eventColumns+` FROM audit_events
		WHERE `+cond+`
		ORDER BY id DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, false, fmt.Errorf("list events: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list events: %w", err)
	}
	hasMore := len(out) > f.Limit
	if hasMore {
		out = out[:f.Limit]
	}
	return out, hasMore, nil
}

// ExportHead returns the current export_seq head (0 before any event has finalized).
// It acquires the shared advisory lock for export_seq inside a read transaction so
// uncommitted sequence advances are never observed.
func (s *Store) ExportHead(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, fmt.Errorf("export head: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext('audit.export_seq'))`); err != nil {
		return 0, fmt.Errorf("export head: %w", err)
	}
	var head int64
	if err := tx.QueryRow(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM export_seq`).Scan(&head); err != nil {
		return 0, fmt.Errorf("export head: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("export head: %w", err)
	}
	return head, nil
}

// Export returns one page of finalized events past after, ascending by
// finalized_seq, for deployment-wide SIEM / WORM export (GET /internal/events).
func (s *Store) Export(ctx context.Context, after int64, limit int) ([]*Event, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	rows, err := s.pool.Query(ctx, `SELECT finalized_seq, `+eventColumns+` FROM audit_events
		WHERE finalized_seq > $1
		ORDER BY finalized_seq ASC
		LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("export events: %w", err)
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		e, err := scanExportEvent(rows)
		if err != nil {
			return nil, false, fmt.Errorf("export events: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("export events: %w", err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func scanExportEvent(row pgx.Row) (*Event, error) {
	var e Event
	var seq int64
	var params, nodes, details []byte
	var actingAs, memberType *string
	if err := row.Scan(&seq, &e.ID, &e.OccurredAt, &e.RequestID, &e.Actor.Issuer, &e.Actor.OperatorID,
		&e.Actor.Email, &e.Actor.ClientID, &actingAs, &memberType, &e.Reason, &e.RootID, &nodes, &e.Service, &e.Method,
		&e.Route, &params, &e.Path, &e.IP, &e.UserAgent, &e.Outcome, &e.Status, &e.ResponseBytes, &details,
		&e.CreatedID); err != nil {
		return nil, err
	}
	e.FinalizedSeq = &seq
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

func scanEvent(row pgx.Row) (*Event, error) {
	var e Event
	var params, nodes, details []byte
	var actingAs, memberType *string
	if err := row.Scan(&e.ID, &e.OccurredAt, &e.RequestID, &e.Actor.Issuer, &e.Actor.OperatorID,
		&e.Actor.Email, &e.Actor.ClientID, &actingAs, &memberType, &e.Reason, &e.RootID, &nodes, &e.Service, &e.Method,
		&e.Route, &params, &e.Path, &e.IP, &e.UserAgent, &e.Outcome, &e.Status, &e.ResponseBytes, &details,
		&e.CreatedID); err != nil {
		return nil, err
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
// Outcome retries end after about five, so these will not get one.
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

// EnsureAround creates partitions from the month before now to two months after.
func (s *Store) EnsureAround(ctx context.Context, now time.Time) error {
	m := monthStart(now)
	for i := -1; i <= 2; i++ {
		if err := s.ensurePartition(ctx, m.AddDate(0, i, 0)); err != nil {
			return err
		}
	}
	return nil
}

// MaintainPartitions runs EnsureAround every interval until ctx ends. Intents are
// within a day of now, so this always runs ahead of them.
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
func (s *Store) ensurePartition(ctx context.Context, at time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, partitionTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, `SELECT ensure_partition($1)`, at); err != nil {
		return fmt.Errorf("ensure partition for %s: %w", at.UTC().Format("2006-01"), err)
	}
	return nil
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// isNoPartition is Postgres refusing a row no partition covers.
func isNoPartition(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23514" && strings.Contains(pgErr.Message, "no partition")
}
