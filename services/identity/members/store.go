// Package members is Layer A tenancy and identity: users and their IdP links,
// root tree members, service accounts, API keys, root invites, and per-root
// security policies (docs/concepts/model.md, docs/concepts/lifecycle.md,
// docs/internals/identity-schema.md).
package members

import (
	"context"
	stderrors "errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

const (
	MemberTypeUser           = "user"
	MemberTypeServiceAccount = "service_account"

	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRemoved   = "removed"

	storeTracerName = "identity.members.store"
	// userLockSpace keys the lock on one IdP subject while its user is
	// created. Taken after any tree lock.
	userLockSpace int32 = 0x706c6170 // "plap"
)

var (
	ErrNotFound = stderrors.New("not found")
	// ErrBadCaller is a caller header (X-Plat5-Member-Id or X-Plat5-User-Id)
	// naming no active member of the tree, or no active user: a malformed
	// request.
	ErrBadCaller = stderrors.New("the caller header names no active member or user")
	// ErrForbidden is returned when credential root restrictions
	// (X-Plat5-Allowed-Roots / allow_tree_scope=false) forbid the operation.
	ErrForbidden = stderrors.New("forbidden")
	// errPrincipalGone is a member insert whose principal was deleted while
	// the insert waited on it: an account deletion committed first.
	errPrincipalGone = stderrors.New("the principal was deleted")
)

// Store writes Layer A tenancy and identity state. Writes that touch a tree's
// members hold that tree's lock (nodes.LockTrees). Every config-dependent
// method accepts *feed.Snapshot explicitly.
type Store struct {
	pool         *pgxpool.Pool
	nodes        *nodes.Store
	brand        string
	pdp          access.PDP
	tracer       trace.Tracer
	now          func() time.Time
	customClock  bool
	onInvalidate func()
	onEvent      func()
}

// NewStore needs SECRET_BRAND for the keys and invite tokens it mints and reads.
func NewStore(pool *pgxpool.Pool, nodeStore *nodes.Store, brand string) *Store {
	return &Store{
		pool:   pool,
		nodes:  nodeStore,
		brand:  brand,
		pdp:    access.NewHTTPPDP(),
		tracer: otel.Tracer(storeTracerName),
		now:    time.Now,
	}
}

// WithPDP returns a copy of the store using a custom AuthZEN PDP client.
func (s *Store) WithPDP(pdp access.PDP) *Store {
	c := *s
	c.pdp = pdp
	return &c
}

// WithInvalidationNotifier registers a callback invoked after a transaction
// commits admit invalidations so local long-pollers wake immediately.
func (s *Store) WithInvalidationNotifier(fn func()) {
	s.onInvalidate = fn
}

// WithEventNotifier registers a callback invoked after a transaction commits
// lifecycle events so local long-pollers wake immediately.
func (s *Store) WithEventNotifier(fn func()) {
	s.onEvent = fn
}

// WithClock is the store with a fixed notion of now, for tests of expiry. The
// node store it creates nodes with gets the same clock.
func (s *Store) WithClock(now func() time.Time) *Store {
	c := *s
	c.now = now
	c.customClock = true
	c.nodes = s.nodes.WithClock(now)
	return &c
}

// write is one transaction whose lifecycle events and admit invalidations are
// recorded before commit and announced to local and peer long-pollers after commit.
type write struct {
	pool          *pgxpool.Pool
	tx            pgx.Tx
	events        []lifecycle.Event
	invalidations []lifecycle.Invalidation
	onInvalidate  func()
	onEvent       func()
}

func (s *Store) begin(ctx context.Context) (*write, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &write{pool: s.pool, tx: tx, onInvalidate: s.onInvalidate, onEvent: s.onEvent}, nil
}

func (w *write) event(e lifecycle.Event) {
	w.events = append(w.events, e)
}

func (w *write) invalidate(invs ...lifecycle.Invalidation) {
	w.invalidations = append(w.invalidations, invs...)
}

func (w *write) commit(ctx context.Context) error {
	res, err := lifecycle.RecordCommit(ctx, w.tx, w.events, w.invalidations)
	if err != nil {
		return err
	}
	if err := w.tx.Commit(ctx); err != nil {
		return err
	}
	if w.onEvent != nil && res.WroteEvents {
		w.onEvent()
	}
	if w.onInvalidate != nil && res.WroteInvalidations {
		w.onInvalidate()
	}
	lifecycle.NotifyCommit(ctx, w.pool, res)
	return nil
}

func (w *write) rollback(ctx context.Context) {
	_ = w.tx.Rollback(ctx)
}

// --- members inside a write ---

// memberRow is a member as writes see it.
type memberRow struct {
	id          string
	rootID      string
	principalID *string
	memberType  string
	suspended   bool
	removed     bool
}

func (s *Store) lockedMember(ctx context.Context, w *write, memberID string) (*memberRow, error) {
	if !id.Valid(memberID) {
		return nil, ErrNotFound
	}
	var m memberRow
	var suspendedAt, removedAt *time.Time
	err := w.tx.QueryRow(ctx, `
		SELECT id, root_id, principal_id, member_type, suspended_at, removed_at FROM members WHERE id = $1 FOR UPDATE
	`, memberID).Scan(&m.id, &m.rootID, &m.principalID, &m.memberType, &suspendedAt, &removedAt)
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.suspended = suspendedAt != nil
	m.removed = removedAt != nil
	return &m, nil
}

// activeMemberID is the principal's active member in root, or "".
func activeMemberID(ctx context.Context, q dbx.Querier, principalID, rootID string) (string, error) {
	var memberID string
	err := q.QueryRow(ctx, `
		SELECT id FROM members WHERE principal_id = $1 AND root_id = $2 AND removed_at IS NULL
	`, principalID, rootID).Scan(&memberID)
	if dbx.IsNoRows(err) {
		return "", nil
	}
	return memberID, err
}

func (s *Store) insertMember(ctx context.Context, w *write, principalID, memberType, rootID string) (string, error) {
	memberID := id.New()
	if _, err := w.tx.Exec(ctx, `
		INSERT INTO members (id, principal_id, member_type, root_id, created_at) VALUES ($1, $2, $3, $4, $5)
	`, memberID, principalID, memberType, rootID, s.now().UTC()); err != nil {
		// The tree is locked, so the foreign key that can fail is the
		// principal's: DeleteAccount held it and deleted it.
		if dbx.IsForeignKeyViolation(err) {
			return "", errPrincipalGone
		}
		return "", err
	}
	w.event(lifecycle.MemberEvent(lifecycle.TypeMemberCreated, memberID, memberType, rootID))
	return memberID, nil
}

// removeMember removes an active member: its direct bindings, group
// memberships, and API keys go, removed_at is set, and member.removed
// is written. For a service account member, its principal is also deleted.
// Final.
func (s *Store) removeMember(ctx context.Context, w *write, m *memberRow, snapshotName bool) error {
	if _, err := w.tx.Exec(ctx, `DELETE FROM bindings WHERE member_id = $1`, m.id); err != nil {
		return err
	}
	if _, err := w.tx.Exec(ctx, `DELETE FROM group_members WHERE member_id = $1`, m.id); err != nil {
		return err
	}
	keyTable := "member_api_keys"
	if m.memberType == MemberTypeServiceAccount {
		keyTable = "service_account_api_keys"
	}
	keyRows, err := w.tx.Query(ctx, `SELECT id FROM `+keyTable+` WHERE member_id = $1 AND revoked_at IS NULL`, m.id)
	if err != nil {
		return err
	}
	keyIDs, err := pgx.CollectRows(keyRows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, kid := range keyIDs {
		w.invalidate(lifecycle.InvalidateKey(kid))
	}
	if _, err := w.tx.Exec(ctx, `DELETE FROM `+keyTable+` WHERE member_id = $1`, m.id); err != nil {
		return err
	}
	if snapshotName {
		if _, err := w.tx.Exec(ctx, `
			UPDATE members
			SET removed_at = $2,
			    suspended_at = NULL,
			    removed_name = (SELECT p.name FROM principals p WHERE p.id = members.principal_id)
			WHERE id = $1
		`, m.id, s.now().UTC()); err != nil {
			return err
		}
	} else {
		if _, err := w.tx.Exec(ctx, `
			UPDATE members SET removed_at = $2, suspended_at = NULL, removed_name = NULL WHERE id = $1
		`, m.id, s.now().UTC()); err != nil {
			return err
		}
	}
	if m.memberType == MemberTypeServiceAccount && m.principalID != nil {
		if _, err := w.tx.Exec(ctx, `DELETE FROM principals WHERE id = $1`, *m.principalID); err != nil {
			return err
		}
	}
	w.event(lifecycle.MemberEvent(lifecycle.TypeMemberRemoved, m.id, m.memberType, m.rootID))
	w.invalidate(lifecycle.InvalidateMember(m.id))
	return nil
}
