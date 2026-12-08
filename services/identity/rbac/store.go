// Package rbac implements Plat5's built-in Layer B authorization: bindings,
// groups, predefined & custom roles, permission catalog, and membership views
// (docs/concepts/access.md, docs/reference/api/identity.md).
package rbac

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRemoved   = "removed"

	storeTracerName = "identity.rbac.store"
)

var (
	ErrNotFound = stderrors.New("not found")
	// ErrDisabled is returned when a built-in RBAC route is called while an
	// external authorizer is configured. Handlers map it to 404 NOT_FOUND.
	ErrDisabled = stderrors.New("built-in RBAC is disabled")
)

// Store manages built-in RBAC state (bindings, groups, custom roles,
// permission catalog, and per-node membership views). Every config-dependent
// method accepts *feed.Snapshot explicitly.
type Store struct {
	pool         *pgxpool.Pool
	nodes        *nodes.Store
	tracer       trace.Tracer
	now          func() time.Time
	onInvalidate func()
}

func NewStore(pool *pgxpool.Pool, nodeStore *nodes.Store) *Store {
	return &Store{
		pool:   pool,
		nodes:  nodeStore,
		tracer: otel.Tracer(storeTracerName),
		now:    time.Now,
	}
}

// WithInvalidationNotifier registers a callback invoked after a transaction
// commits admit invalidations so local long-pollers wake immediately.
func (s *Store) WithInvalidationNotifier(fn func()) {
	s.onInvalidate = fn
}

// WithClock returns a copy of the store using a fixed clock, for tests.
func (s *Store) WithClock(now func() time.Time) *Store {
	c := *s
	c.now = now
	if s.nodes != nil {
		c.nodes = s.nodes.WithClock(now)
	}
	return &c
}

// write is one transaction whose admit invalidations are recorded last.
type write struct {
	pool          *pgxpool.Pool
	tx            pgx.Tx
	invalidations []lifecycle.Invalidation
	onInvalidate  func()
}

func (s *Store) begin(ctx context.Context) (*write, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &write{pool: s.pool, tx: tx, onInvalidate: s.onInvalidate}, nil
}

func (w *write) invalidate(invs ...lifecycle.Invalidation) {
	w.invalidations = append(w.invalidations, invs...)
}

func (w *write) commit(ctx context.Context) error {
	res, err := lifecycle.RecordCommit(ctx, w.tx, nil, w.invalidations)
	if err != nil {
		return err
	}
	if err := w.tx.Commit(ctx); err != nil {
		return err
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

// MemberView is the minimal member shape returned by group membership lists
// and read by Membership.
type MemberView struct {
	ID        string
	RootID    string
	Type      string
	Name      *string
	Email     *string
	Suspended bool
	Removed   bool
	CreatedAt time.Time
}

func (m *MemberView) Status() string {
	if m.Removed {
		return StatusRemoved
	}
	if m.Suspended {
		return StatusSuspended
	}
	return StatusActive
}

const memberViewSelect = `
	SELECT m.id, m.root_id, m.member_type,
	       CASE WHEN m.removed_at IS NOT NULL THEN m.removed_name ELSE p.name END,
	       CASE WHEN m.removed_at IS NOT NULL THEN NULL ELSE p.email END,
	       m.suspended_at IS NOT NULL, m.removed_at IS NOT NULL, m.created_at
	FROM members m LEFT JOIN principals p ON p.id = m.principal_id
	WHERE `

func scanMemberView(row dbx.Scannable) (*MemberView, error) {
	var m MemberView
	if err := row.Scan(&m.ID, &m.RootID, &m.Type, &m.Name, &m.Email, &m.Suspended, &m.Removed, &m.CreatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}

func getMemberView(ctx context.Context, q dbx.Querier, memberID string) (*MemberView, error) {
	if !id.Valid(memberID) {
		return nil, ErrNotFound
	}
	m, err := scanMemberView(q.QueryRow(ctx, memberViewSelect+`m.id = $1`, memberID))
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return m, err
}

func (s *Store) lockedRoot(ctx context.Context, w *write, rootID string) (*nodes.Node, error) {
	n, err := s.nodes.LockedNode(ctx, w.tx, rootID)
	if err != nil {
		return nil, err
	}
	if n.ParentID != nil {
		return nil, nodes.ErrNotFound
	}
	return n, nil
}

func (s *Store) getRoot(ctx context.Context, rootID string) (*nodes.Node, error) {
	n, err := s.nodes.Get(ctx, rootID)
	if err != nil {
		return nil, err
	}
	if n.ParentID != nil {
		return nil, nodes.ErrNotFound
	}
	return n, nil
}

func (s *Store) checkRoot(ctx context.Context, rootID string) error {
	_, err := s.getRoot(ctx, rootID)
	return err
}

// checkActiveMember refuses a binding or group membership for anyone who is
// not an active, unsuspended member of n's tree.
func checkActiveMember(ctx context.Context, tx pgx.Tx, n *nodes.Node, memberID string) error {
	if !id.Valid(memberID) {
		return memberNotInTreeErr(ctx, tx, n.RootID)
	}
	var rootID string
	var suspendedAt, removedAt *time.Time
	err := tx.QueryRow(ctx, `
		SELECT root_id, suspended_at, removed_at FROM members WHERE id = $1 FOR UPDATE
	`, memberID).Scan(&rootID, &suspendedAt, &removedAt)
	if dbx.IsNoRows(err) || (err == nil && (removedAt != nil || rootID != n.RootID)) {
		return memberNotInTreeErr(ctx, tx, n.RootID)
	}
	if err != nil {
		return err
	}
	if suspendedAt != nil {
		return errors.FieldError("member_id", "This member is suspended.")
	}
	return nil
}

func memberNotInTreeErr(ctx context.Context, tx pgx.Tx, rootID string) error {
	var rootKind string
	if err := tx.QueryRow(ctx, `SELECT kind FROM nodes WHERE id = $1`, rootID).Scan(&rootKind); err != nil {
		return err
	}
	return errors.FieldError("member_id", fmt.Sprintf("Add this user to the %s first, or invite them.", rootKind))
}

func normalizeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.FieldError("name", "Name is required.")
	}
	if utf8.RuneCountInString(name) > secret.MaxNameLen {
		return "", errors.FieldError("name", "Name is too long.")
	}
	return name, nil
}

// CheckRoleTx is the rule for any binding a write makes: a role is given, is
// either a predefined role in snap or a custom role of rootID, and is bindable
// at kind (docs/concepts/access.md#assigning). field names the role in errors.
func CheckRoleTx(ctx context.Context, q dbx.Querier, snap *feed.Snapshot, rootID, roleRef, kind, field string) error {
	if roleRef == "" {
		return errors.FieldError(field, "Choose a role.")
	}
	if role, ok := snap.Role(roleRef); ok {
		if !role.BindableAtKind(kind) {
			return errors.FieldError(field, fmt.Sprintf("That role can't be given on this %s.", kind))
		}
		return nil
	}
	if snap.CustomRoles && id.Valid(roleRef) && q != nil && rootID != "" {
		var bindableAt []string
		err := q.QueryRow(ctx, `SELECT bindable_at FROM custom_roles WHERE id = $1 AND root_id = $2`, roleRef, rootID).Scan(&bindableAt)
		if err == nil {
			for _, k := range bindableAt {
				if k == kind {
					return nil
				}
			}
			return errors.FieldError(field, fmt.Sprintf("That role can't be given on this %s.", kind))
		}
		if !dbx.IsNoRows(err) {
			return err
		}
	}
	return errors.FieldError(field, "That role doesn't exist.")
}
