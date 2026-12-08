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

	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
)

const partitionLockSpace int32 = 1886151024 // matches ensure_partitions 2-arg advisory lock

var (
	beforeRe    = regexp.MustCompile(`^(\d{4})-(0[1-9]|1[0-2])$`)
	olderThanRe = regexp.MustCompile(`^([1-9][0-9]*)m$`)
	partNameRe  = regexp.MustCompile(`^(audit_(?:events|log_keys))_y(\d{4})m(0[1-9]|1[0-2])$`)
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

type pruneCandidate struct {
	name          string
	table         string
	month         time.Time
	attached      bool
	detachPending bool
}

func detachPartitionSQL(quotedSchema string, t pruneCandidate) string {
	parentIdent := quotedSchema + "." + pgx.Identifier{t.table}.Sanitize()
	partIdent := quotedSchema + "." + pgx.Identifier{t.name}.Sanitize()
	if t.detachPending {
		return "ALTER TABLE " + parentIdent + " DETACH PARTITION " + partIdent + " FINALIZE"
	}
	return "ALTER TABLE " + parentIdent + " DETACH PARTITION " + partIdent + " CONCURRENTLY"
}

func withPartitionLock(ctx context.Context, conn *pgxpool.Conn, schema string, fn func() error) error {
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext($2 || '.partitions'))`, partitionLockSpace, schema); err != nil {
		return fmt.Errorf("lock audit partitions: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext($2 || '.partitions'))`, partitionLockSpace, schema); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()
	return fn()
}

// Prune detaches (CONCURRENTLY, or FINALIZE if already pending detach) and
// drops monthly partitions of audit_log_keys and audit_events strictly older
// than cutoff in schema audit. Must run as schema owner.
func Prune(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time, dryRun bool) ([]string, error) {
	return PruneSchema(ctx, pool, Schema, cutoff, dryRun)
}

// PruneSchema detaches and drops monthly partitions strictly older than cutoff
// in schema.
//
// Consistency & re-entrancy ordering per month M (with monthEnd = M + 1 month):
//  1. Under a SHORT partition advisory lock (never held across DETACH):
//     advance pruned_through >= monthEnd so ensure_partitions refuses to
//     resurrect month M, and advance pruned_xid/pruned_seq monotonically to
//     cover existing export index entries < monthEnd WITHOUT deleting
//     audit_export_index rows yet.
//  2. Release the partition advisory lock, then detach (FINALIZE if
//     inhdetachpending, else CONCURRENTLY) and drop audit_log_keys and
//     audit_events for month M (also dropping any unattached orphan partition
//     tables from an earlier interrupted run).
//  3. Once month M's partitions are detached and dropped (so no further writes
//     can land in month M), run one atomic transaction to capture any final
//     max (finalized_xid, finalized_seq) < monthEnd, advance pruned_xid /
//     pruned_seq monotonically, and DELETE matching audit_export_index rows.
func PruneSchema(ctx context.Context, pool *pgxpool.Pool, schema string, cutoff time.Time, dryRun bool) ([]string, error) {
	if !dbmigrate.SchemaNameRe.MatchString(schema) {
		return nil, fmt.Errorf("invalid schema name %q", schema)
	}
	cutoff = monthStartUTC(cutoff)

	var me string
	var owns bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user, pg_has_role(current_user, n.nspowner, 'MEMBER')
		FROM pg_namespace n WHERE n.nspname = $1
	`, schema).Scan(&me, &owns); err != nil {
		return nil, fmt.Errorf("check schema owner for %s: %w", schema, err)
	}
	if !owns {
		return nil, fmt.Errorf("role %q does not own schema %s; prune must run as the owner role", me, schema)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	var targets []pruneCandidate
	if err := withPartitionLock(ctx, conn, schema, func() error {
		var listErr error
		targets, listErr = listPruneCandidates(ctx, conn, schema, cutoff)
		return listErr
	}); err != nil {
		return nil, err
	}

	quotedSchema := pgx.Identifier{schema}.Sanitize()
	dropped := make([]string, 0, len(targets))
	if dryRun {
		for _, t := range targets {
			dropped = append(dropped, t.name)
		}
		return dropped, nil
	}
	if len(targets) == 0 {
		// Re-entrancy: if a prior run crashed after dropping partitions but
		// before cleaning up audit_export_index, finish the index cleanup now.
		if err := cleanupLeftoverIndex(ctx, conn, quotedSchema, cutoff); err != nil {
			return nil, err
		}
		return dropped, nil
	}

	// Bound lock wait so DETACH / DROP never queues indefinitely behind
	// long-running queries.
	if _, err := conn.Exec(ctx, `SET lock_timeout = '5s'`); err != nil {
		return nil, fmt.Errorf("set lock_timeout: %w", err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(resetCtx, `RESET lock_timeout`)
	}()

	// Group sorted targets by month (oldest month first).
	for i := 0; i < len(targets); {
		m := targets[i].month
		j := i + 1
		for j < len(targets) && targets[j].month.Equal(m) {
			j++
		}
		monthTargets := targets[i:j]
		monthEnd := m.AddDate(0, 1, 0)

		// Phase 1: short advisory lock to advance pruned_through (blocking
		// ensure_partitions resurrection) and watermark existing export rows,
		// then immediately release the lock BEFORE DETACH CONCURRENTLY.
		if err := withPartitionLock(ctx, conn, schema, func() error {
			return advancePrunedWatermark(ctx, conn, quotedSchema, monthEnd, false)
		}); err != nil {
			return dropped, err
		}

		// Phase 2: detach (FINALIZE if pending, else CONCURRENTLY) and drop
		// partitions with NO partition advisory lock held.
		for _, t := range monthTargets {
			partIdent := quotedSchema + "." + pgx.Identifier{t.name}.Sanitize()
			if t.attached {
				if _, err := conn.Exec(ctx, detachPartitionSQL(quotedSchema, t)); err != nil {
					return dropped, fmt.Errorf("detach %s.%s: %w", schema, t.name, err)
				}
			}
			if _, err := conn.Exec(ctx, "DROP TABLE IF EXISTS "+partIdent); err != nil {
				return dropped, fmt.Errorf("drop %s.%s: %w", schema, t.name, err)
			}
			dropped = append(dropped, t.name)
		}

		// Phase 3: partitions for month m are gone (no new rows can enter m).
		// Capture any final cursor in m, advance watermark, and delete index rows.
		if err := advancePrunedWatermark(ctx, conn, quotedSchema, monthEnd, true); err != nil {
			return dropped, err
		}
		i = j
	}

	// Ensure pruned_through covers the full requested cutoff even if there were
	// empty months between the newest dropped partition and cutoff.
	if lastMonthEnd := targets[len(targets)-1].month.AddDate(0, 1, 0); lastMonthEnd.Before(cutoff) {
		if err := withPartitionLock(ctx, conn, schema, func() error {
			return advancePrunedWatermark(ctx, conn, quotedSchema, cutoff, true)
		}); err != nil {
			return dropped, err
		}
	}
	return dropped, nil
}

func listPruneCandidates(ctx context.Context, conn *pgxpool.Conn, schema string, cutoff time.Time) ([]pruneCandidate, error) {
	seen := map[string]bool{}
	var targets []pruneCandidate

	addCandidate := func(name string, attached, detachPending bool) {
		if seen[name] {
			return
		}
		m := partNameRe.FindStringSubmatch(name)
		if m == nil {
			return
		}
		year, _ := strconv.Atoi(m[2])
		month, _ := strconv.Atoi(m[3])
		partMonth := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
		if partMonth.Before(cutoff) {
			seen[name] = true
			targets = append(targets, pruneCandidate{
				name:          name,
				table:         m[1],
				month:         partMonth,
				attached:      attached,
				detachPending: detachPending,
			})
		}
	}

	// 1. Attached partitions (including those left in inhdetachpending=true by an interrupted run).
	rows, err := conn.Query(ctx, `
		SELECT c.relname, i.inhdetachpending
		FROM pg_inherits i
		JOIN pg_class p ON p.oid = i.inhparent
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_namespace n ON n.oid = p.relnamespace
		WHERE n.nspname = $1
		  AND p.relname IN ('audit_events', 'audit_log_keys')
	`, schema)
	if err != nil {
		return nil, fmt.Errorf("list partitions: %w", err)
	}
	var relname string
	var detachPending bool
	if _, err := pgx.ForEachRow(rows, []any{&relname, &detachPending}, func() error {
		addCandidate(relname, true, detachPending)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("list partitions: %w", err)
	}

	// 2. Orphaned unattached partition tables left if a prior run crashed between DETACH and DROP.
	orphanRows, err := conn.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1
		  AND c.relkind = 'r'
		  AND NOT EXISTS (
			  SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid
		  )
	`, schema)
	if err != nil {
		return nil, fmt.Errorf("list orphaned partitions: %w", err)
	}
	orphans, err := pgx.CollectRows(orphanRows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list orphaned partitions: %w", err)
	}
	for _, name := range orphans {
		addCandidate(name, false, false)
	}

	// Oldest month first; within a month drop audit_log_keys before audit_events.
	sort.Slice(targets, func(i, j int) bool {
		if !targets[i].month.Equal(targets[j].month) {
			return targets[i].month.Before(targets[j].month)
		}
		if targets[i].table != targets[j].table {
			return targets[i].table == "audit_log_keys"
		}
		return targets[i].name < targets[j].name
	})
	return targets, nil
}

func cleanupLeftoverIndexQuery(quotedSchema string) string {
	return `
		SELECT LEAST(s.pruned_through, $1::timestamptz)
		FROM ` + quotedSchema + `.audit_export_state s
		WHERE s.id = true
		  AND s.pruned_through IS NOT NULL
		  AND EXISTS (
		      SELECT 1 FROM ` + quotedSchema + `.audit_export_index
		      WHERE occurred_at < LEAST(s.pruned_through, $1::timestamptz)
		  )
	`
}

func cleanupLeftoverIndex(ctx context.Context, conn *pgxpool.Conn, quotedSchema string, cutoff time.Time) error {
	var cleanUpTo time.Time
	err := conn.QueryRow(ctx, cleanupLeftoverIndexQuery(quotedSchema), cutoff).Scan(&cleanUpTo)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check leftover export index rows: %w", err)
	}
	return advancePrunedWatermark(ctx, conn, quotedSchema, cleanUpTo, true)
}

func advancePrunedWatermark(ctx context.Context, conn *pgxpool.Conn, quotedSchema string, cutoff time.Time, deleteIndex bool) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		var maxXid *string
		var maxSeq *int64
		if err := tx.QueryRow(ctx, `
			SELECT finalized_xid::text, finalized_seq
			FROM `+quotedSchema+`.audit_export_index
			WHERE occurred_at < $1
			ORDER BY finalized_xid DESC, finalized_seq DESC
			LIMIT 1
		`, cutoff).Scan(&maxXid, &maxSeq); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read max pruned export cursor: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE `+quotedSchema+`.audit_export_state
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
		if deleteIndex {
			if _, err := tx.Exec(ctx, `DELETE FROM `+quotedSchema+`.audit_export_index WHERE occurred_at < $1`, cutoff); err != nil {
				return fmt.Errorf("prune audit_export_index: %w", err)
			}
		}
		return nil
	})
}

func monthStartUTC(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}
