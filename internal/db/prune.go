package db

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	beforeRe    = regexp.MustCompile(`^(\d{4})-(0[1-9]|1[0-2])$`)
	olderThanRe = regexp.MustCompile(`^([1-9][0-9]*)m$`)
	partNameRe  = regexp.MustCompile(`^audit_events_y(\d{4})m(0[1-9]|1[0-2])$`)
)

// ParsePruneCutoff parses --before YYYY-MM or --older-than <N>m into a UTC
// month-start cutoff. Partitions strictly older than cutoff are pruned.
// Refuses cutoffs past the current UTC month so live or future partitions
// cannot be dropped.
func ParsePruneCutoff(before, olderThan string, now time.Time) (time.Time, error) {
	before = strings.TrimSpace(before)
	olderThan = strings.TrimSpace(olderThan)
	if (before == "") == (olderThan == "") {
		return time.Time{}, errors.New("specify exactly one of --before YYYY-MM or --older-than <N>m")
	}
	cur := monthStartUTC(now)
	var cutoff time.Time
	if before != "" {
		m := beforeRe.FindStringSubmatch(before)
		if m == nil {
			return time.Time{}, fmt.Errorf("invalid --before %q (want YYYY-MM)", before)
		}
		year, _ := strconv.Atoi(m[1])
		month, _ := strconv.Atoi(m[2])
		cutoff = time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
	} else {
		m := olderThanRe.FindStringSubmatch(olderThan)
		if m == nil {
			return time.Time{}, fmt.Errorf("invalid --older-than %q (want positive integer months, e.g. 12m)", olderThan)
		}
		months, err := strconv.Atoi(m[1])
		if err != nil || months < 1 || months > 1200 {
			return time.Time{}, fmt.Errorf("invalid --older-than %q (must be between 1m and 1200m)", olderThan)
		}
		cutoff = cur.AddDate(0, -months, 0)
	}
	if cutoff.After(cur) {
		return time.Time{}, fmt.Errorf("cutoff %s is after the current month %s; refusing to prune live or future partitions",
			cutoff.Format("2006-01"), cur.Format("2006-01"))
	}
	return cutoff, nil
}

// Prune records pruned_through/pruned_xid/pruned_seq in audit_export_state,
// prunes matching audit_export_index rows, detaches monthly partitions of
// audit.audit_events CONCURRENTLY, and drops them. Must run as schema owner (O4-1, B-2).
func Prune(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time, dryRun bool) ([]string, error) {
	cutoff = monthStartUTC(cutoff)

	var me string
	var owns bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user, pg_has_role(current_user, n.nspowner, 'MEMBER')
		FROM pg_namespace n WHERE n.nspname = $1
	`, Schema).Scan(&me, &owns); err != nil {
		return nil, fmt.Errorf("check schema owner for %s: %w", Schema, err)
	}
	if !owns {
		return nil, fmt.Errorf("role %q does not own schema %s; prune must run as the owner role", me, Schema)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext($2 || '.partitions'))`, partitionLockSpace, Schema); err != nil {
		return nil, fmt.Errorf("lock audit partitions: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext($2 || '.partitions'))`, partitionLockSpace, Schema); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	rows, err := conn.Query(ctx, `
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class p ON p.oid = i.inhparent
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_namespace n ON n.oid = p.relnamespace
		WHERE n.nspname = $1
		  AND p.relname = 'audit_events'
	`, Schema)
	if err != nil {
		return nil, fmt.Errorf("list partitions: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list partitions: %w", err)
	}

	type candidate struct {
		name  string
		month time.Time
	}
	var targets []candidate
	for _, name := range names {
		m := partNameRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		year, _ := strconv.Atoi(m[1])
		month, _ := strconv.Atoi(m[2])
		partMonth := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
		if partMonth.Before(cutoff) {
			targets = append(targets, candidate{name: name, month: partMonth})
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].month.Before(targets[j].month)
	})

	dropped := make([]string, 0, len(targets))
	if dryRun || len(targets) == 0 {
		for _, t := range targets {
			dropped = append(dropped, t.name)
		}
		return dropped, nil
	}

	// Record pruned_through watermark and remove matching audit_export_index rows
	// BEFORE detaching/dropping partitions so export readers detect pruned gaps (B-2).
	if err := recordPrunedWatermark(ctx, conn, cutoff); err != nil {
		return nil, err
	}

	// Bound lock waits so DETACH CONCURRENTLY / DROP never queues indefinitely.
	if _, err := conn.Exec(ctx, `SET lock_timeout = '5s'`); err != nil {
		return nil, fmt.Errorf("set lock_timeout: %w", err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(resetCtx, `RESET lock_timeout`)
	}()

	for _, t := range targets {
		partIdent := "audit." + pgx.Identifier{t.name}.Sanitize()
		if _, err := conn.Exec(ctx, "ALTER TABLE audit.audit_events DETACH PARTITION "+partIdent+" CONCURRENTLY"); err != nil {
			return dropped, fmt.Errorf("detach %s: %w", partIdent, err)
		}
		if _, err := conn.Exec(ctx, "DROP TABLE IF EXISTS "+partIdent); err != nil {
			return dropped, fmt.Errorf("drop %s: %w", partIdent, err)
		}
		dropped = append(dropped, t.name)
	}
	return dropped, nil
}

func recordPrunedWatermark(ctx context.Context, conn *pgxpool.Conn, cutoff time.Time) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		var maxXid *string
		var maxSeq *int64
		if err := tx.QueryRow(ctx, `
			SELECT finalized_xid::text, finalized_seq
			FROM audit.audit_export_index
			WHERE occurred_at < $1
			ORDER BY finalized_xid DESC, finalized_seq DESC
			LIMIT 1
		`, cutoff).Scan(&maxXid, &maxSeq); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read max pruned export cursor: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE audit.audit_export_state
			SET pruned_through = GREATEST(COALESCE(pruned_through, '-infinity'::timestamptz), $1::timestamptz),
			    pruned_xid = CASE
			        WHEN $2::xid8 IS NULL THEN pruned_xid
			        WHEN pruned_xid IS NULL OR ($2::xid8, $3::bigint) > (pruned_xid, COALESCE(pruned_seq, 0)) THEN $2::xid8
			        ELSE pruned_xid
			    END,
			    pruned_seq = CASE
			        WHEN $2::xid8 IS NULL THEN pruned_seq
			        WHEN pruned_xid IS NULL OR ($2::xid8, $3::bigint) > (pruned_xid, COALESCE(pruned_seq, 0)) THEN $3::bigint
			        ELSE pruned_seq
			    END
			WHERE id = true
		`, cutoff, maxXid, maxSeq); err != nil {
			return fmt.Errorf("update pruned_through watermark: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM audit.audit_export_index WHERE occurred_at < $1`, cutoff); err != nil {
			return fmt.Errorf("prune audit_export_index: %w", err)
		}
		return nil
	})
}

func monthStartUTC(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}
