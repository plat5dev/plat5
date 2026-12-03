package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/audit/internal/dbx"
	"github.com/plat5dev/plat5/audit/internal/id"
	"github.com/plat5dev/plat5/audit/metrics"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

const (
	partitionTimeout      = 30 * time.Second
	sweeperLockSpace      = int32(0x706c6173) // "plas"
	defaultSweepBatchSize = 500
	maxSweepBatchesPerRun = 10
)

var ErrNotFound = stderrors.New("not found")

type Store struct {
	pool           *pgxpool.Pool
	tracer         trace.Tracer
	exportNotifier func()
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{
		pool:   pool,
		tracer: otel.Tracer("audit.store"),
	}
}

// WithExportNotifier registers a callback invoked after a finalized event commits
// to coalesce an immediate export-head poll.
func (s *Store) WithExportNotifier(fn func()) {
	s.exportNotifier = fn
}

const eventColumns = `e.id, e.occurred_at, e.source, e.request_id, e.idempotency_key, e.action,
	e.root_id, e.nodes, e.actor_type, e.actor_member_id, e.actor_user_id,
	e.actor_auth_type, e.actor_key_id, e.actor_ref, e.service, e.method, e.route, e.params, e.ip,
	e.user_agent, e.outcome, e.status, e.details, e.created_id, e.named_node_ids, e.named_member_id`

// CreateIntent writes a gateway event unless one exists for the request id:
// pending, or final with a gateway refusal's or async-mode outcome. It joins
// the chain's logs and, on a user route, the person's. created is false for a
// retry.
func (s *Store) CreateIntent(parentCtx context.Context, in *Intent, final *Outcome) (created bool, err error) {
	reqID := ""
	if in.RequestID != nil {
		reqID = *in.RequestID
	}
	ctx, cancel, op := dbx.BeginTimeout(parentCtx, s.tracer, "create_intent", dbx.DefaultTimeout,
		attribute.String("request_id", reqID),
	)
	defer cancel()
	defer op.End()

	params, err := json.Marshal(in.Params)
	if err != nil {
		return false, op.Fail(err)
	}
	nodes, err := json.Marshal(in.Nodes)
	if err != nil {
		return false, op.Fail(err)
	}
	actorType := in.Actor.Type
	if actorType == "" {
		switch {
		case in.Actor.MemberID != nil:
			actorType = ActorMember
		case in.Actor.UserID != nil:
			actorType = ActorUser
		default:
			actorType = ActorSystem
		}
	}
	outcome, status := OutcomePending, (*int)(nil)
	var details any
	var createdID *string
	namedNodes := []string{}
	var namedMemberID *string
	if final != nil {
		outcome, status = final.Outcome, final.Status
		if final.Details != nil {
			details = string(final.Details)
		}
		createdID = final.CreatedID
		// Only a user route's event (root_id IS NULL) carries named nodes/member.
		if in.RootID == nil {
			if final.NamedNodeIDs != nil {
				namedNodes = final.NamedNodeIDs
			}
			namedMemberID = final.NamedMemberID
		}
	}
	logs := make([]string, 0, len(in.Nodes)+len(namedNodes)+2)
	for _, n := range in.Nodes {
		logs = append(logs, n.ID)
	}
	if in.Actor.UserID != nil {
		logs = append(logs, UserLog(*in.Actor.UserID))
	}
	if final != nil {
		logs = append(logs, namedNodes...)
		if createdID != nil {
			logs = append(logs, *createdID)
		}
	}
	eventID := id.NewAt(in.OccurredAt)

	insert := func(insertCtx context.Context) (bool, error) {
		tx, err := s.pool.Begin(insertCtx)
		if err != nil {
			return false, err
		}
		defer func() { _ = tx.Rollback(insertCtx) }()

		// finalized_xid and finalized_seq are assigned automatically inside the
		// SECURITY DEFINER BEFORE INSERT trigger when outcome <> 'pending', with
		// zero global advisory locks (P4-1).
		var insertedID string
		err = tx.QueryRow(insertCtx, `
			INSERT INTO audit_events (id, occurred_at, source, request_id, idempotency_key, action,
				root_id, nodes, actor_type, actor_member_id, actor_user_id,
				actor_auth_type, actor_key_id, actor_ref, service, method, route, params, ip, user_agent,
				outcome, status, details, created_id, named_node_ids, named_member_id)
			SELECT $1::text, $2::timestamptz, 'gateway', $3::text, NULL, $4::text,
				$5::text, $6::jsonb, $7::text, $8::text, $9::text,
				$10::text, $11::text, $12::text, $13::text, $14::text, $15::text, $16::jsonb, $17::text, $18::text,
				$19::text, $20::integer, $21::jsonb, $22::text, $23::text[], $24::text
			WHERE NOT EXISTS (
				SELECT 1 FROM audit_events
				WHERE source = 'gateway'
				  AND request_id = $3::text
				  AND occurred_at >= $2::timestamptz - interval '1 day'
				  AND occurred_at <= $2::timestamptz + interval '1 day'
			)
			ON CONFLICT DO NOTHING
			RETURNING id
		`, eventID, in.OccurredAt, reqID, in.Action,
			in.RootID, string(nodes), actorType, in.Actor.MemberID, in.Actor.UserID,
			in.Actor.AuthType, in.Actor.KeyID, in.Actor.Ref, in.Service, in.Method, in.Route, string(params), in.IP, in.UserAgent,
			outcome, status, details, createdID, namedNodes, namedMemberID).Scan(&insertedID)
		if dbx.IsNoRows(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if err := addLogs(insertCtx, tx, logs, eventID, in.OccurredAt); err != nil {
			return false, err
		}
		if err := tx.Commit(insertCtx); err != nil {
			return false, err
		}
		return true, nil
	}

	created, err = insert(ctx)
	if isNoPartition(err) {
		if err := s.EnsurePartitions(context.WithoutCancel(ctx), in.OccurredAt, in.OccurredAt); err != nil {
			return false, op.Fail(err)
		}
		retryCtx, retryCancel := context.WithTimeout(parentCtx, dbx.DefaultTimeout)
		defer retryCancel()
		created, err = insert(retryCtx)
	}
	if err != nil {
		return false, op.Fail(err)
	}
	if created && final != nil && s.exportNotifier != nil {
		s.exportNotifier()
	}
	op.OK("")
	return created, nil
}

// RecordServiceEvent writes a finalized service/outbox audit event unless one
// already exists for idempotency_key within a ±1 day window. Returns the stored
// event ID and whether it was newly created.
func (s *Store) RecordServiceEvent(parentCtx context.Context, in *Intent, out *Outcome) (eventID string, created bool, err error) {
	idemKey := ""
	if in.IdempotencyKey != nil {
		idemKey = *in.IdempotencyKey
	}
	ctx, cancel, op := dbx.BeginTimeout(parentCtx, s.tracer, "record_service_event", dbx.DefaultTimeout,
		attribute.String("idempotency_key", idemKey),
	)
	defer cancel()
	defer op.End()

	params, err := json.Marshal(in.Params)
	if err != nil {
		return "", false, op.Fail(err)
	}
	nodes, err := json.Marshal(in.Nodes)
	if err != nil {
		return "", false, op.Fail(err)
	}
	var details any
	if out.Details != nil {
		details = string(out.Details)
	}
	namedNodes := []string{}
	var namedMemberID *string
	if in.RootID == nil {
		if out.NamedNodeIDs != nil {
			namedNodes = out.NamedNodeIDs
		}
		namedMemberID = out.NamedMemberID
	}
	logs := make([]string, 0, len(in.Nodes)+len(namedNodes)+2)
	for _, n := range in.Nodes {
		logs = append(logs, n.ID)
	}
	if in.Actor.UserID != nil {
		logs = append(logs, UserLog(*in.Actor.UserID))
	}
	logs = append(logs, namedNodes...)
	if out.CreatedID != nil {
		logs = append(logs, *out.CreatedID)
	}
	newID := id.NewAt(in.OccurredAt)

	lookupExisting := func(qCtx context.Context, q interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	}) (string, error) {
		var existingID string
		err := q.QueryRow(qCtx, `
			SELECT id FROM audit_events
			WHERE source = 'service'
			  AND idempotency_key = $1::text
			  AND occurred_at >= $2::timestamptz - interval '1 day'
			  AND occurred_at <= $2::timestamptz + interval '1 day'
			LIMIT 1
		`, idemKey, in.OccurredAt).Scan(&existingID)
		return existingID, err
	}

	insert := func(insertCtx context.Context) (string, bool, error) {
		tx, err := s.pool.Begin(insertCtx)
		if err != nil {
			return "", false, err
		}
		defer func() { _ = tx.Rollback(insertCtx) }()

		var insertedID string
		err = tx.QueryRow(insertCtx, `
			INSERT INTO audit_events (id, occurred_at, source, request_id, idempotency_key, action,
				root_id, nodes, actor_type, actor_member_id, actor_user_id,
				actor_auth_type, actor_key_id, actor_ref, service, method, route, params, ip, user_agent,
				outcome, status, details, created_id, named_node_ids, named_member_id)
			SELECT $1::text, $2::timestamptz, 'service', $3::text, $4::text, $5::text,
				$6::text, $7::jsonb, $8::text, $9::text, $10::text,
				$11::text, $12::text, $13::text, $14::text, $15::text, $16::text, $17::jsonb, $18::text, $19::text,
				$20::text, NULL, $21::jsonb, $22::text, $23::text[], $24::text
			WHERE NOT EXISTS (
				SELECT 1 FROM audit_events
				WHERE source = 'service'
				  AND idempotency_key = $4::text
				  AND occurred_at >= $2::timestamptz - interval '1 day'
				  AND occurred_at <= $2::timestamptz + interval '1 day'
			)
			ON CONFLICT DO NOTHING
			RETURNING id
		`, newID, in.OccurredAt, in.RequestID, idemKey, in.Action,
			in.RootID, string(nodes), in.Actor.Type, in.Actor.MemberID, in.Actor.UserID,
			in.Actor.AuthType, in.Actor.KeyID, in.Actor.Ref, in.Service, in.Method, in.Route, string(params), in.IP, in.UserAgent,
			out.Outcome, details, out.CreatedID, namedNodes, namedMemberID).Scan(&insertedID)
		if dbx.IsNoRows(err) {
			existingID, lookupErr := lookupExisting(insertCtx, tx)
			if lookupErr == nil && existingID != "" {
				return existingID, false, nil
			}
			if lookupErr != nil && !dbx.IsNoRows(lookupErr) {
				return "", false, lookupErr
			}
			// A concurrent transaction conflicted and either committed after our
			// snapshot or rolled back. Roll back this tx and re-check on a fresh snapshot.
			_ = tx.Rollback(insertCtx)
			existingID, lookupErr = lookupExisting(insertCtx, s.pool)
			if lookupErr == nil && existingID != "" {
				return existingID, false, nil
			}
			if lookupErr != nil && !dbx.IsNoRows(lookupErr) {
				return "", false, lookupErr
			}
			return "", false, errRaceUnresolved
		}
		if err != nil {
			return "", false, err
		}
		if err := addLogs(insertCtx, tx, logs, newID, in.OccurredAt); err != nil {
			return "", false, err
		}
		if err := tx.Commit(insertCtx); err != nil {
			return "", false, err
		}
		return newID, true, nil
	}

	attempt := func(runCtx context.Context) (string, bool, error) {
		idOut, isNew, runErr := insert(runCtx)
		if stderrors.Is(runErr, errRaceUnresolved) {
			// Concurrent racer rolled back; retry the insert once.
			idOut, isNew, runErr = insert(runCtx)
		}
		return idOut, isNew, runErr
	}

	eventID, created, err = attempt(ctx)
	if isNoPartition(err) {
		if err := s.EnsurePartitions(context.WithoutCancel(ctx), in.OccurredAt, in.OccurredAt); err != nil {
			return "", false, op.Fail(err)
		}
		retryCtx, retryCancel := context.WithTimeout(parentCtx, dbx.DefaultTimeout)
		defer retryCancel()
		eventID, created, err = attempt(retryCtx)
	}
	if err != nil {
		return "", false, op.Fail(err)
	}
	if eventID == "" {
		return "", false, op.Fail(fmt.Errorf("service event idempotency_key %q resolved to empty id", idemKey))
	}
	if created && s.exportNotifier != nil {
		s.exportNotifier()
	}
	op.OK("")
	return eventID, created, nil
}

var errRaceUnresolved = stderrors.New("concurrent service event conflict unresolved")

// addLogs puts the event in each log. Empty keys are ignored; a log it's
// already in is kept.
func addLogs(ctx context.Context, tx pgx.Tx, logs []string, eventID string, at time.Time) error {
	if len(logs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO audit_log_keys (log, event_id, occurred_at)
		SELECT DISTINCT x, $2::text, $3::timestamptz
		FROM unnest($1::text[]) AS x
		WHERE x <> ''
		ON CONFLICT DO NOTHING
	`, logs, eventID, at)
	return err
}

// ApplyOutcome moves a pending gateway event to its outcome, and adds it to
// the logs of the nodes the outcome names and the node it created. It returns
// metrics.OutcomeApplied, metrics.OutcomeFinal (left unchanged), or ErrNotFound.
func (s *Store) ApplyOutcome(ctx context.Context, requestID string, out *Outcome) (string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "apply_outcome", dbx.DefaultTimeout,
		attribute.String("request_id", requestID),
		attribute.String("audit.outcome", out.Outcome),
	)
	defer cancel()
	defer op.End()

	var details any
	if out.Details != nil {
		details = string(out.Details)
	}
	named := out.NamedNodeIDs
	if named == nil {
		named = []string{}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Only a user route's event names nodes. A tree route's event is in its
	// chain's logs, and named nodes sent for it are ignored. When the caller
	// sends occurred_at, include it so Postgres prunes to a single partition.
	// finalized_xid and finalized_seq are trigger-assigned (no global lock).
	var eventID string
	var at time.Time
	var stored []string
	updateArgs := []any{requestID, out.Outcome, out.Status, details, out.CreatedID, named, out.NamedMemberID}
	occurredCond := ""
	if out.EventOccurredAt != nil {
		occurredCond = " AND occurred_at = $8"
		updateArgs = append(updateArgs, *out.EventOccurredAt)
	}
	err = tx.QueryRow(ctx, `
		UPDATE audit_events
		SET outcome = $2, status = $3, details = $4::jsonb, created_id = $5,
			named_node_ids = CASE WHEN root_id IS NULL THEN $6::text[] ELSE '{}' END,
			named_member_id = CASE WHEN root_id IS NULL THEN $7::text END
		WHERE source = 'gateway' AND request_id = $1`+occurredCond+` AND outcome = 'pending'
		RETURNING id, occurred_at, named_node_ids
	`, updateArgs...).Scan(&eventID, &at, &stored)
	if dbx.IsNoRows(err) {
		var exists bool
		existsArgs := []any{requestID}
		existsCond := ""
		if out.EventOccurredAt != nil {
			existsCond = " AND occurred_at = $2"
			existsArgs = append(existsArgs, *out.EventOccurredAt)
		}
		err = tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM audit_events WHERE source = 'gateway' AND request_id = $1`+existsCond+`)`,
			existsArgs...,
		).Scan(&exists)
		if err != nil {
			return "", op.Fail(err)
		}
		if !exists {
			return "", op.Expected("not found", ErrNotFound)
		}
		op.OK("already final")
		return metrics.OutcomeFinal, nil
	}
	if err != nil {
		return "", op.Fail(err)
	}

	logs := stored
	if out.CreatedID != nil {
		logs = append(logs, *out.CreatedID)
	}
	if err := addLogs(ctx, tx, logs, eventID, at); err != nil {
		return "", op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", op.Fail(err)
	}
	if s.exportNotifier != nil {
		s.exportNotifier()
	}
	op.OK("")
	return metrics.OutcomeApplied, nil
}

// SweepStalePending finalizes abandoned pending gateway intents older than
// olderThan to outcome='no_response' so WORM/SIEM export never misses crashed
// gateway requests (P4-2). Uses a non-blocking per-schema session advisory lock
// so only one replica sweeps at a time.
func (s *Store) SweepStalePending(ctx context.Context, olderThan time.Duration, batchSize int) (int64, error) {
	if olderThan <= 0 {
		return 0, nil
	}
	if batchSize <= 0 {
		batchSize = defaultSweepBatchSize
	}
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "sweep_stale_pending", partitionTimeout)
	defer cancel()
	defer op.End()

	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, op.Fail(err)
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext(current_schema() || '.sweeper'))`, sweeperLockSpace).Scan(&locked); err != nil {
		return 0, op.Fail(err)
	}
	if !locked {
		op.OK("skipped")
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
	var total int64
	for range maxSweepBatchesPerRun {
		tag, err := conn.Exec(ctx, `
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
				status = NULL
			FROM doomed d
			WHERE e.id = d.id AND e.occurred_at = d.occurred_at
		`, cutoff, batchSize)
		if err != nil {
			return total, op.Fail(err)
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(batchSize) {
			break
		}
	}

	var remaining int64
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE outcome = 'pending' AND occurred_at < $1`, cutoff).Scan(&remaining); err != nil {
		return total, op.Fail(err)
	}
	metrics.SetStalePending(remaining)
	metrics.AddStalePendingFinalized(total)
	if total > 0 && s.exportNotifier != nil {
		s.exportNotifier()
	}
	op.OK("")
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
			logger.Error("stale pending audit sweep failed", "error_message", err.Error())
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

// List returns one page of a log, newest first. In a node's log a user
// route's event shows the member the service named as its actor, and no user
// id: a user id never leaves the person's own log.
func (s *Store) List(ctx context.Context, f Filter) ([]*Event, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_events", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}
	add("k.log = ?", f.Log)
	actor := "e.actor_member_id"
	if f.NodeRead {
		actor = "COALESCE(CASE WHEN e.root_id IS NULL THEN e.named_member_id END, e.actor_member_id)"
	}
	if f.StartingAfter != "" {
		add("k.event_id < ?", f.StartingAfter)
		// The id's time is occurred_at to the millisecond. Saying so lets
		// Postgres skip newer partitions.
		add("k.occurred_at < ?", id.Time(f.StartingAfter).Add(time.Millisecond))
	}
	if f.Source != "" {
		add("e.source = ?", f.Source)
	}
	if f.Action != "" {
		add("e.action = ?", f.Action)
	}
	if f.ActorMemberID != "" {
		add(actor+" = ?", f.ActorMemberID)
	}
	if f.Service != "" {
		add("e.service = ?", f.Service)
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
	if f.CreatedID != "" {
		add("e.created_id = ?", f.CreatedID)
	}
	if len(f.Params) > 0 {
		p, err := json.Marshal(f.Params)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		add("e.params @> ?::jsonb", string(p))
	}
	if f.OccurredAfter != nil {
		add("k.occurred_at >= ?", *f.OccurredAfter)
	}
	if f.OccurredBefore != nil {
		add("k.occurred_at < ?", *f.OccurredBefore)
	}
	args = append(args, f.Limit+1)

	rows, err := s.pool.Query(ctx, `SELECT `+eventColumns+`
		FROM audit_log_keys k
		JOIN audit_events e ON e.id = k.event_id AND e.occurred_at = k.occurred_at
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY k.event_id DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		e, err := scanEventRow(rows, false)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		if f.NodeRead {
			if e.RootID == nil && e.NamedMemberID != nil {
				e.Actor.Type = ActorMember
				e.Actor.MemberID = e.NamedMemberID
			}
			e.Actor.UserID = nil
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, op.Fail(err)
	}
	hasMore := len(out) > f.Limit
	if hasMore {
		out = out[:f.Limit]
	}
	op.OK("")
	return out, hasMore, nil
}

// ExportStatus returns the current visible export head and pruning watermark in
// one consistent Postgres snapshot (P4-1, B-2).
func (s *Store) ExportStatus(ctx context.Context) (ExportStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	defer cancel()

	var timeline string
	var headXidStr, prunedXidStr string
	var headSeq, prunedSeq int64
	var prunedThrough *time.Time
	err := s.pool.QueryRow(ctx, `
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
		return ExportStatus{}, err
	}
	headXid, err := strconv.ParseUint(headXidStr, 10, 64)
	if err != nil {
		return ExportStatus{}, fmt.Errorf("parse head finalized_xid %q: %w", headXidStr, err)
	}
	prunedXid, err := strconv.ParseUint(prunedXidStr, 10, 64)
	if err != nil {
		return ExportStatus{}, fmt.Errorf("parse pruned_xid %q: %w", prunedXidStr, err)
	}
	st := ExportStatus{
		Head:          feedhead.Cursor{Timeline: timeline, Xid: headXid, Seq: headSeq},
		PrunedThrough: prunedThrough,
	}
	if prunedXid > 0 || prunedSeq > 0 {
		st.PrunedCursor = feedhead.Cursor{Timeline: timeline, Xid: prunedXid, Seq: prunedSeq}
		if st.PrunedCursor.Compare(st.Head) > 0 {
			st.Head = st.PrunedCursor
		}
	}
	return st, nil
}

// ExportHead returns the newest committed and universally visible export cursor.
func (s *Store) ExportHead(ctx context.Context) (feedhead.Cursor, error) {
	st, err := s.ExportStatus(ctx)
	if err != nil {
		return feedhead.Cursor{}, err
	}
	return st.Head, nil
}

// Export returns one page of universally visible finalized events past after,
// ascending by (finalized_xid, finalized_seq), for deployment-wide SIEM / WORM
// archival (GET /internal/events).
func (s *Store) Export(ctx context.Context, after feedhead.Cursor, limit int) ([]*Event, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "export_events", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	var (
		rows pgx.Rows
		err  error
	)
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
		return nil, false, op.Fail(err)
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		e, err := scanEventRow(rows, true)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, op.Fail(err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	op.OK("")
	return out, hasMore, nil
}

func scanEventRow(row dbx.Scannable, withExportCursor bool) (*Event, error) {
	var e Event
	var timeline, xidStr string
	var seq int64
	var nodes, params, details []byte

	dest := make([]any, 0, 29)
	if withExportCursor {
		dest = append(dest, &timeline, &xidStr, &seq)
	}
	dest = append(dest,
		&e.ID, &e.OccurredAt, &e.Source, &e.RequestID, &e.IdempotencyKey, &e.Action,
		&e.RootID, &nodes, &e.Actor.Type, &e.Actor.MemberID, &e.Actor.UserID,
		&e.Actor.AuthType, &e.Actor.KeyID, &e.Actor.Ref, &e.Service, &e.Method, &e.Route, &params, &e.IP,
		&e.UserAgent, &e.Outcome.Outcome, &e.Status, &details, &e.CreatedID, &e.NamedNodeIDs, &e.NamedMemberID,
	)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	if withExportCursor {
		xid, err := strconv.ParseUint(xidStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("finalized_xid %q: %w", xidStr, err)
		}
		e.ExportCursor = feedhead.Cursor{Timeline: timeline, Xid: xid, Seq: seq}
	}
	e.OccurredAt = e.OccurredAt.UTC()
	if err := json.Unmarshal(nodes, &e.Nodes); err != nil {
		return nil, fmt.Errorf("nodes: %w", err)
	}
	if err := json.Unmarshal(params, &e.Params); err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	if details != nil {
		e.Details = json.RawMessage(details)
	}
	return &e, nil
}

// EnsurePartitions creates the monthly partitions of audit_events and
// audit_log_keys covering from..to (inclusive months) via the SECURITY DEFINER
// ensure_partitions function, so the writer role needs no DDL rights.
func (s *Store) EnsurePartitions(ctx context.Context, from, to time.Time) error {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "ensure_partitions", partitionTimeout)
	defer cancel()
	defer op.End()

	for m := monthStart(from); !m.After(monthStart(to)); m = m.AddDate(0, 1, 0) {
		if _, err := s.pool.Exec(ctx, `SELECT ensure_partitions($1)`, m); err != nil {
			return op.Fail(fmt.Errorf("ensure partitions for %s: %w", m.Format("2006-01"), err))
		}
	}
	op.OK("")
	return nil
}

// MaintainPartitions keeps the current month through two months ahead in place,
// every interval, until ctx ends.
func (s *Store) MaintainPartitions(ctx context.Context, interval time.Duration, onErr func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.EnsureAround(ctx, time.Now()); err != nil && ctx.Err() == nil {
				onErr(err)
			}
		}
	}
}

// EnsureAround creates partitions from the current month through two months
// ahead. It intentionally omits prior months so pruned partitions stay dropped.
func (s *Store) EnsureAround(ctx context.Context, now time.Time) error {
	m := monthStart(now)
	return s.EnsurePartitions(ctx, m, m.AddDate(0, 2, 0))
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// isNoPartition reports Postgres refusing a row no partition covers
// (SQLSTATE 23514 check_violation without a named constraint).
func isNoPartition(err error) bool {
	var pgErr *pgconn.PgError
	if !stderrors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "" {
		return false
	}
	return pgErr.TableName == "" || pgErr.TableName == "audit_events" || pgErr.TableName == "audit_log_keys"
}
