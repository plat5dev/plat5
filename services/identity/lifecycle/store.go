// Package lifecycle is identity's lock-free Postgres 17 commit-visibility log
// of tenancy/user lifecycle events and admit cache invalidations (P4-1, B-2).
package lifecycle

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/metrics"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// PollInterval is how often each identity process polls the log head for
// cross-replica writes.
const PollInterval = feedhead.DefaultPollInterval

// Postgres LISTEN/NOTIFY channels for cross-replica feed wakeups.
const (
	EventsNotifyChannel        = "plat5_identity_events"
	InvalidationsNotifyChannel = "plat5_identity_invalidations"
)

// The event types: a fixed set, whatever kinds the deployment declares.
const (
	TypeNodeCreated       = "node.created"
	TypeNodeDeleted       = "node.deleted"
	TypeNodeRestored      = "node.restored"
	TypeNodePurged        = "node.purged"
	TypeMemberCreated     = "member.created"
	TypeMemberSuspended   = "member.suspended"
	TypeMemberReactivated = "member.reactivated"
	TypeMemberRemoved     = "member.removed"
	TypeUserCreated       = "user.created"
	TypeUserSuspended     = "user.suspended"
	TypeUserReactivated   = "user.reactivated"
	TypeUserDeleted       = "user.deleted"
)

// Types is every event type, in the docs' order.
var Types = []string{
	TypeNodeCreated, TypeNodeDeleted, TypeNodeRestored, TypeNodePurged,
	TypeMemberCreated, TypeMemberSuspended, TypeMemberReactivated, TypeMemberRemoved,
	TypeUserCreated, TypeUserSuspended, TypeUserReactivated, TypeUserDeleted,
}

// Event is one event in the lifecycle log.
type Event struct {
	ID              int64
	Cursor          feedhead.Cursor
	Type            string
	Kind            *string
	NodeID          *string
	ParentID        *string
	CreatorMemberID *string
	MemberID        *string
	MemberType      *string
	RootID          *string
	UserID          *string
	RequestID       *string
	OccurredAt      time.Time
}

func NodeEvent(typ, kind, nodeID, rootID string, parentID *string) Event {
	var p *string
	if parentID != nil {
		v := *parentID
		p = &v
	}
	return Event{Type: typ, Kind: &kind, NodeID: &nodeID, ParentID: p, RootID: &rootID}
}

func NodeCreatedEvent(kind, nodeID, rootID string, parentID *string, creatorMemberID string) Event {
	e := NodeEvent(TypeNodeCreated, kind, nodeID, rootID, parentID)
	if creatorMemberID != "" {
		v := creatorMemberID
		e.CreatorMemberID = &v
	}
	return e
}

func MemberEvent(typ, memberID, memberType, rootID string) Event {
	return Event{Type: typ, MemberID: &memberID, MemberType: &memberType, RootID: &rootID}
}

func UserCreated(userID string) Event     { return Event{Type: TypeUserCreated, UserID: &userID} }
func UserSuspended(userID string) Event   { return Event{Type: TypeUserSuspended, UserID: &userID} }
func UserReactivated(userID string) Event { return Event{Type: TypeUserReactivated, UserID: &userID} }
func UserDeleted(userID string) Event     { return Event{Type: TypeUserDeleted, UserID: &userID} }

// CommitResult reports which logs received rows inside RecordCommit.
type CommitResult struct {
	WroteEvents        bool
	WroteInvalidations bool
}

// Record writes e in tx without taking any global advisory lock (P4-1).
func Record(ctx context.Context, tx pgx.Tx, e Event) error {
	return RecordBatch(ctx, tx, []Event{e})
}

// RecordBatch writes events in order inside tx without any global lock.
func RecordBatch(ctx context.Context, tx pgx.Tx, events []Event) error {
	_, err := RecordCommit(ctx, tx, events, nil)
	return err
}

// NotifyCommit sends best-effort Postgres NOTIFY wakeups for any logs written
// in res so peer identity replicas wake long-pollers in milliseconds.
func NotifyCommit(ctx context.Context, pool *pgxpool.Pool, res CommitResult) {
	if pool == nil {
		return
	}
	if res.WroteEvents {
		_ = feedhead.PGNotify(ctx, pool, EventsNotifyChannel, "")
	}
	if res.WroteInvalidations {
		_ = feedhead.PGNotify(ctx, pool, InvalidationsNotifyChannel, "")
	}
}

func resolveEventRequestID(explicit *string, ctxReqID string) *string {
	if explicit != nil && *explicit != "" {
		return explicit
	}
	if ctxReqID != "" {
		v := ctxReqID
		return &v
	}
	return nil
}

// RecordCommit writes lifecycle events and admit invalidations in one
// lock-free pipelined batch. Postgres 17 assigns txid = pg_current_xact_id()
// via column default, and readers gate visibility on txid < pg_snapshot_xmin(),
// guaranteeing zero skipped concurrent transactions with zero global serialization.
func RecordCommit(ctx context.Context, tx pgx.Tx, events []Event, invalidations []Invalidation) (CommitResult, error) {
	if len(events) == 0 && len(invalidations) == 0 {
		return CommitResult{}, nil
	}
	ctxReqID := httpx.RequestID(ctx)
	batch := &pgx.Batch{}
	execs := 0
	if len(events) == 1 {
		execs++
		e := events[0]
		reqID := resolveEventRequestID(e.RequestID, ctxReqID)
		batch.Queue(`
			INSERT INTO events (type, kind, node_id, parent_id, creator_member_id, member_id, member_type, root_id, user_id, request_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		`, e.Type, e.Kind, e.NodeID, e.ParentID, e.CreatorMemberID, e.MemberID, e.MemberType, e.RootID, e.UserID, reqID)
	} else if len(events) > 1 {
		execs++
		n := len(events)
		types := make([]string, n)
		kinds := make([]*string, n)
		nodeIDs := make([]*string, n)
		parentIDs := make([]*string, n)
		creatorMemberIDs := make([]*string, n)
		memberIDs := make([]*string, n)
		memberTypes := make([]*string, n)
		rootIDs := make([]*string, n)
		userIDs := make([]*string, n)
		requestIDs := make([]*string, n)
		for i, e := range events {
			types[i] = e.Type
			kinds[i] = e.Kind
			nodeIDs[i] = e.NodeID
			parentIDs[i] = e.ParentID
			creatorMemberIDs[i] = e.CreatorMemberID
			memberIDs[i] = e.MemberID
			memberTypes[i] = e.MemberType
			rootIDs[i] = e.RootID
			userIDs[i] = e.UserID
			requestIDs[i] = resolveEventRequestID(e.RequestID, ctxReqID)
		}
		batch.Queue(`
			INSERT INTO events (type, kind, node_id, parent_id, creator_member_id, member_id, member_type, root_id, user_id, request_id)
			SELECT u.type, u.kind, u.node_id, u.parent_id, u.creator_member_id, u.member_id, u.member_type, u.root_id, u.user_id, u.request_id
			FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])
				WITH ORDINALITY AS u (type, kind, node_id, parent_id, creator_member_id, member_id, member_type, root_id, user_id, request_id, ord)
			ORDER BY u.ord
		`, types, kinds, nodeIDs, parentIDs, creatorMemberIDs, memberIDs, memberTypes, rootIDs, userIDs, requestIDs)
	}
	hasInvs := queueInvalidations(batch, invalidations)
	if hasInvs {
		execs++
	}
	br := tx.SendBatch(ctx, batch)
	for range execs {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return CommitResult{}, err
		}
	}
	if err := br.Close(); err != nil {
		return CommitResult{}, err
	}
	return CommitResult{
		WroteEvents:        len(events) > 0,
		WroteInvalidations: hasInvs,
	}, nil
}

// Store reads the lifecycle events log.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Pool returns the underlying Postgres pool (may be nil in unit tests).
func (s *Store) Pool() *pgxpool.Pool {
	if s == nil {
		return nil
	}
	return s.pool
}

// Head returns the newest universally visible event cursor (Xid=0, Seq=0 on the
// current DB timeline when empty) and observes Postgres's xid xmin visibility lag.
func (s *Store) Head(ctx context.Context) (feedhead.Cursor, error) {
	ctx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	defer cancel()
	var timeline, xidStr string
	var seq int64
	var xminLag float64
	err := s.pool.QueryRow(ctx, `
		WITH snap AS (SELECT pg_current_snapshot() AS sn)
		SELECT
			st.timeline_id,
			COALESCE(h.txid::text, '0'),
			COALESCE(h.id, 0),
			(pg_snapshot_xmax(snap.sn)::text::numeric - pg_snapshot_xmin(snap.sn)::text::numeric)::double precision
		FROM snap
		CROSS JOIN log_state st
		LEFT JOIN LATERAL (
			SELECT txid, id
			FROM events
			WHERE txid < pg_snapshot_xmin(snap.sn)
			ORDER BY txid DESC, id DESC
			LIMIT 1
		) h ON true
		WHERE st.id = true
	`).Scan(&timeline, &xidStr, &seq, &xminLag)
	if err != nil {
		return feedhead.Cursor{}, err
	}
	metrics.SetXidXminLag(xminLag)
	xid, err := strconv.ParseUint(xidStr, 10, 64)
	if err != nil {
		return feedhead.Cursor{}, fmt.Errorf("parse events head txid %q: %w", xidStr, err)
	}
	return feedhead.Cursor{Timeline: timeline, Xid: xid, Seq: seq}, nil
}

// List returns up to limit universally visible events after `after` (zero = from
// the first event), ascending by (txid, id), filtered by types (nil = all).
func (s *Store) List(ctx context.Context, after feedhead.Cursor, limit int, types []string) ([]*Event, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	defer cancel()

	var (
		rows pgx.Rows
		err  error
	)
	if after.IsZero() {
		rows, err = s.pool.Query(ctx, `
			SELECT st.timeline_id, e.txid::text, e.id, e.type, e.kind, e.node_id, e.parent_id, e.creator_member_id,
			       e.member_id, e.member_type, e.root_id, e.user_id, e.request_id, e.occurred_at
			FROM log_state st
			JOIN events e ON true
			WHERE st.id = true
			  AND e.txid < pg_snapshot_xmin(pg_current_snapshot())
			  AND ($1::text[] IS NULL OR e.type = ANY($1))
			ORDER BY e.txid ASC, e.id ASC
			LIMIT $2
		`, types, limit+1)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT st.timeline_id, e.txid::text, e.id, e.type, e.kind, e.node_id, e.parent_id, e.creator_member_id,
			       e.member_id, e.member_type, e.root_id, e.user_id, e.request_id, e.occurred_at
			FROM log_state st
			JOIN events e ON true
			WHERE st.id = true
			  AND e.txid < pg_snapshot_xmin(pg_current_snapshot())
			  AND (e.txid, e.id) > ($1::xid8, $2::bigint)
			  AND ($3::text[] IS NULL OR e.type = ANY($3))
			ORDER BY e.txid ASC, e.id ASC
			LIMIT $4
		`, strconv.FormatUint(after.Xid, 10), after.Seq, types, limit+1)
	}
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Event, error) {
		var e Event
		var timeline, xidStr string
		if err := r.Scan(&timeline, &xidStr, &e.ID, &e.Type, &e.Kind, &e.NodeID, &e.ParentID, &e.CreatorMemberID,
			&e.MemberID, &e.MemberType, &e.RootID, &e.UserID, &e.RequestID, &e.OccurredAt); err != nil {
			return nil, err
		}
		xid, err := strconv.ParseUint(xidStr, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse event txid %q: %w", xidStr, err)
		}
		e.Cursor = feedhead.Cursor{Timeline: timeline, Xid: xid, Seq: e.ID}
		return &e, nil
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}
