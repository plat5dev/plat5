package rbac

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

// Binding is a role for a member or group on one node of its tree, as listed
// at a node: Inherited when it sits on an ancestor of that node.
type Binding struct {
	ID        string
	MemberID  *string
	GroupID   *string
	NodeID    string
	Role      string
	Inherited bool
	ExpiresAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// BindingPatch is what PATCH /nodes/{node_id}/bindings/{binding_id} changes.
type BindingPatch struct {
	Role         *string
	ExpiresAtSet bool
	ExpiresAt    *time.Time
}

// bindingSelect reads Bindings as listed at node $1; where uses $2 on.
func bindingSelect(where string) string {
	return `
		SELECT b.id, b.member_id, b.group_id, b.node_id, b.role, b.node_id <> $1,
		       b.expires_at, b.created_at, b.updated_at
		FROM bindings b
		WHERE b.node_id IN (SELECT ancestor_id FROM node_ancestors WHERE node_id = $1) AND ` + where
}

func scanBinding(row dbx.Scannable) (*Binding, error) {
	var b Binding
	if err := row.Scan(&b.ID, &b.MemberID, &b.GroupID, &b.NodeID, &b.Role, &b.Inherited,
		&b.ExpiresAt, &b.CreatedAt, &b.UpdatedAt); err != nil {
		return nil, err
	}
	return &b, nil
}

func collectBindings(rows pgx.Rows) ([]*Binding, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Binding, error) { return scanBinding(r) })
}

// InsertMemberBindingTx inserts a direct member binding inside tx, replacing
// any expired binding for the same (member, node, role). Callers are
// responsible for recording the member admit invalidation before commit.
func InsertMemberBindingTx(ctx context.Context, tx pgx.Tx, memberID, nodeID, role string, expiresAt *time.Time, now time.Time) (*Binding, error) {
	return insertSubjectBindingTx(ctx, tx, "member_id", memberID, nodeID, role, expiresAt, now, "This member already has that role here.")
}

// BindIfNotHeldTx binds role for memberID on nodeID unless the member already
// holds an unexpired binding for the same (member, node, role), in which case
// it returns (nil, nil). Any expired binding for that triple is replaced.
func BindIfNotHeldTx(ctx context.Context, tx pgx.Tx, memberID, nodeID, role string, now time.Time) (*Binding, error) {
	var held bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM bindings
			WHERE member_id = $1 AND node_id = $2 AND role = $3
			  AND (expires_at IS NULL OR expires_at > $4)
		)
	`, memberID, nodeID, role, now).Scan(&held); err != nil {
		return nil, err
	}
	if held {
		return nil, nil
	}
	return InsertMemberBindingTx(ctx, tx, memberID, nodeID, role, nil, now)
}

func insertSubjectBindingTx(ctx context.Context, tx pgx.Tx, col, subject, nodeID, role string, expiresAt *time.Time, now time.Time, conflictMsg string) (*Binding, error) {
	bindingID := id.New()
	if _, err := tx.Exec(ctx, `
		DELETE FROM bindings WHERE `+col+` = $1 AND node_id = $2 AND role = $3 AND expires_at IS NOT NULL AND expires_at <= $4
	`, subject, nodeID, role, now); err != nil {
		return nil, err
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO bindings (id, `+col+`, node_id, role, expires_at, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $6)
	`, bindingID, subject, nodeID, role, expiresAt, now)
	if dbx.IsUniqueViolation(err) {
		return nil, errors.ConflictError(conflictMsg, "role", role)
	}
	if err != nil {
		return nil, err
	}
	return scanBinding(tx.QueryRow(ctx, bindingSelect(`b.id = $2`), nodeID, bindingID))
}

func (s *Store) createBinding(
	ctx context.Context,
	opName string,
	snap *feed.Snapshot,
	nodeID, role string,
	expiresAt *time.Time,
	insert func(ctx context.Context, w *write, n *nodes.Node) (*Binding, error),
) (*Binding, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, opName, dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !snap.ManagesRoles() {
		return nil, op.Expected("disabled", ErrDisabled)
	}
	if expiresAt != nil && !expiresAt.After(s.now().UTC()) {
		return nil, op.Expected("invalid", errors.FieldError("expires_at", "Expiry must be in the future."))
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	n, err := s.nodes.LockedWritable(ctx, w.tx, nodeID)
	if err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	if err := CheckRoleTx(ctx, w.tx, snap, n.RootID, role, n.Kind, "role"); err != nil {
		return nil, op.Expected("invalid", err)
	}
	if err := access.CheckRoleCeilingTx(ctx, w.tx, snap, n.RootID, n.ID, role, access.CallerFromContext(ctx), s.now().UTC()); err != nil {
		return nil, op.Expected("forbidden", err)
	}
	b, err := insert(ctx, w, n)
	if err != nil {
		return nil, op.Reject(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("created")
	return b, nil
}

// CreateGroupBinding binds role for a group belonging to the node's tree.
func (s *Store) CreateGroupBinding(ctx context.Context, snap *feed.Snapshot, nodeID, groupID, role string, expiresAt *time.Time) (*Binding, error) {
	return s.createBinding(ctx, "create_group_binding", snap, nodeID, role, expiresAt, func(ctx context.Context, w *write, n *nodes.Node) (*Binding, error) {
		if err := s.checkGroupInTree(ctx, w, n, groupID); err != nil {
			return nil, err
		}
		b, err := insertSubjectBindingTx(ctx, w.tx, "group_id", groupID, n.ID, role, expiresAt, s.now().UTC(), "This group already has that role here.")
		if err != nil {
			return nil, err
		}
		w.invalidate(lifecycle.InvalidateRoot(n.RootID))
		return b, nil
	})
}

// CreateBinding binds role for an active, unsuspended member in the node's tree.
func (s *Store) CreateBinding(ctx context.Context, snap *feed.Snapshot, nodeID, memberID, role string, expiresAt *time.Time) (*Binding, error) {
	return s.createBinding(ctx, "create_binding", snap, nodeID, role, expiresAt, func(ctx context.Context, w *write, n *nodes.Node) (*Binding, error) {
		if err := checkActiveMember(ctx, w.tx, n, memberID); err != nil {
			return nil, err
		}
		b, err := InsertMemberBindingTx(ctx, w.tx, memberID, n.ID, role, expiresAt, s.now().UTC())
		if err != nil {
			return nil, err
		}
		w.invalidate(lifecycle.InvalidateMember(memberID))
		return b, nil
	})
}

// BindingsFilter narrows ListBindings by subject (at most one of MemberID or GroupID).
type BindingsFilter struct {
	Inherited bool
	MemberID  string
	GroupID   string
}

// ListBindings is the access list: every unexpired binding that counts at a
// node, on it and on each ancestor, or with inherited false only its own.
// Optional MemberID or GroupID narrows the list to direct bindings of one subject.
func (s *Store) ListBindings(ctx context.Context, snap *feed.Snapshot, nodeID string, filter BindingsFilter, limit int, startingAfter string) ([]*Binding, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_bindings", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if !snap.ManagesRoles() {
		return nil, false, op.Expected("disabled", ErrDisabled)
	}
	if filter.MemberID != "" && filter.GroupID != "" {
		return nil, false, op.Expected("invalid", errors.FieldError("group_id", "Send either member_id or group_id, not both."))
	}
	if filter.MemberID != "" && !id.Valid(filter.MemberID) {
		return nil, false, op.Expected("invalid", errors.FieldError("member_id", "member_id must be a valid ULID."))
	}
	if filter.GroupID != "" && !id.Valid(filter.GroupID) {
		return nil, false, op.Expected("invalid", errors.FieldError("group_id", "group_id must be a valid ULID."))
	}
	if _, err := s.nodes.Get(ctx, nodeID); err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, bindingSelect(`
		($2 OR b.node_id = $1)
		AND ($6 = '' OR b.member_id = $6)
		AND ($7 = '' OR b.group_id = $7)
		AND (b.expires_at IS NULL OR b.expires_at > $5)
		AND b.id > $3
		ORDER BY b.id LIMIT $4`),
		nodeID, filter.Inherited, startingAfter, limit+1, s.now().UTC(), filter.MemberID, filter.GroupID)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := collectBindings(rows)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, hasMore := dbx.Page(out, limit)
	op.OK("ok")
	return out, hasMore, nil
}

// PatchBinding changes a binding's role and/or expires_at. It returns the
// binding before and after.
func (s *Store) PatchBinding(ctx context.Context, snap *feed.Snapshot, nodeID, bindingID string, patch BindingPatch) (*Binding, *Binding, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "patch_binding", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !snap.ManagesRoles() {
		return nil, nil, op.Expected("disabled", ErrDisabled)
	}
	if patch.Role == nil && !patch.ExpiresAtSet {
		return nil, nil, op.Expected("invalid", errors.FieldError("", "Nothing to update."))
	}
	if patch.ExpiresAtSet && patch.ExpiresAt != nil && !patch.ExpiresAt.After(s.now().UTC()) {
		return nil, nil, op.Expected("invalid", errors.FieldError("expires_at", "Expiry must be in the future."))
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	n, err := s.nodes.LockedWritable(ctx, w.tx, nodeID)
	if err != nil {
		return nil, nil, op.Reject(err, nodes.ErrNotFound)
	}
	before, err := s.lockedBinding(ctx, w, n.ID, bindingID)
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	role := before.Role
	if patch.Role != nil {
		if err := CheckRoleTx(ctx, w.tx, snap, n.RootID, *patch.Role, n.Kind, "role"); err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		role = *patch.Role
	}
	expiresAt := before.ExpiresAt
	if patch.ExpiresAtSet {
		expiresAt = patch.ExpiresAt
	}
	now := s.now().UTC()
	if err := access.CheckRoleCeilingTx(ctx, w.tx, snap, n.RootID, n.ID, role, access.CallerFromContext(ctx), now); err != nil {
		return nil, nil, op.Expected("forbidden", err)
	}
	changed := before.Role != role || !timesEqual(before.ExpiresAt, expiresAt)
	if before.Role != role {
		var col, subject string
		if before.MemberID != nil {
			col, subject = "member_id", *before.MemberID
		} else if before.GroupID != nil {
			col, subject = "group_id", *before.GroupID
		}
		if col != "" {
			if _, err := w.tx.Exec(ctx, `
				DELETE FROM bindings
				WHERE `+col+` = $1 AND node_id = $2 AND role = $3 AND id <> $4
				  AND expires_at IS NOT NULL AND expires_at <= $5
			`, subject, n.ID, role, before.ID, now); err != nil {
				return nil, nil, op.Fail(err)
			}
		}
	}
	if _, err := w.tx.Exec(ctx, `
		UPDATE bindings SET role = $2, expires_at = $3, updated_at = CASE WHEN $4 THEN $5 ELSE updated_at END WHERE id = $1
	`, before.ID, role, expiresAt, changed, now); err != nil {
		if dbx.IsUniqueViolation(err) {
			msg := "This member already has that role here."
			if before.GroupID != nil {
				msg = "This group already has that role here."
			}
			return nil, nil, op.Expected("conflict", errors.ConflictError(msg, "role", role))
		}
		return nil, nil, op.Fail(err)
	}
	after, err := scanBinding(w.tx.QueryRow(ctx, bindingSelect(`b.id = $2`), n.ID, before.ID))
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if changed {
		if before.MemberID != nil {
			w.invalidate(lifecycle.InvalidateMember(*before.MemberID))
		} else if before.GroupID != nil {
			w.invalidate(lifecycle.InvalidateRoot(n.RootID))
		}
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return before, after, nil
}

func timesEqual(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(*b)
}

func (s *Store) lockedBinding(ctx context.Context, w *write, nodeID, bindingID string) (*Binding, error) {
	if !id.Valid(bindingID) {
		return nil, ErrNotFound
	}
	b, err := scanBinding(w.tx.QueryRow(ctx, bindingSelect(`b.id = $2 AND b.node_id = $1 FOR UPDATE OF b`), nodeID, bindingID))
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return b, err
}

// DeleteBinding removes a binding without removing the member. A binding
// already gone returns (nil, nil).
func (s *Store) DeleteBinding(ctx context.Context, snap *feed.Snapshot, nodeID, bindingID string) (*Binding, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "delete_binding", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !snap.ManagesRoles() {
		return nil, op.Expected("disabled", ErrDisabled)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	n, err := s.nodes.LockedNode(ctx, w.tx, nodeID)
	if err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	b, err := s.lockedBinding(ctx, w, n.ID, bindingID)
	if err == ErrNotFound {
		op.OK("unchanged")
		return nil, nil
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if _, err := w.tx.Exec(ctx, `DELETE FROM bindings WHERE id = $1`, b.ID); err != nil {
		return nil, op.Fail(err)
	}
	if b.MemberID != nil {
		w.invalidate(lifecycle.InvalidateMember(*b.MemberID))
	} else if b.GroupID != nil {
		w.invalidate(lifecycle.InvalidateRoot(n.RootID))
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("deleted")
	return b, nil
}

// Membership is what one member holds at a node: its status, the unexpired
// bindings that count for it there, and the permissions they grant (nil when
// an external authorizer owns Layer C decisions).
type Membership struct {
	MemberID    string
	Status      string
	Bindings    []*Binding
	Permissions *[]string
}

// Membership is GET /nodes/{node_id}/memberships/{member_id}. The member must
// be in the node's tree; a removed or suspended member, or a node with a
// deleted/purged chain, holds nothing.
func (s *Store) Membership(ctx context.Context, snap *feed.Snapshot, nodeID, memberID string) (*Membership, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_membership", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !snap.ManagesRoles() {
		return nil, op.Expected("disabled", ErrDisabled)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	n, err := s.nodes.GetTx(ctx, tx, nodeID)
	if err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	m, err := getMemberView(ctx, tx, memberID)
	if err == nil && m.RootID != n.RootID {
		err = ErrNotFound
	}
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}

	now := s.now().UTC()
	rows, err := tx.Query(ctx, `
		WITH anc AS (
			SELECT ancestor_id FROM node_ancestors WHERE node_id = $1
		),
		matched AS (
			SELECT b.id, b.member_id, b.group_id, b.node_id, b.role, b.expires_at, b.created_at, b.updated_at
			FROM bindings b
			JOIN anc ON anc.ancestor_id = b.node_id
			WHERE b.member_id = $2 AND (b.expires_at IS NULL OR b.expires_at > $3)
			UNION ALL
			SELECT b.id, b.member_id, b.group_id, b.node_id, b.role, b.expires_at, b.created_at, b.updated_at
			FROM group_members gm
			JOIN bindings b ON b.group_id = gm.group_id
			JOIN anc ON anc.ancestor_id = b.node_id
			WHERE gm.member_id = $2 AND (b.expires_at IS NULL OR b.expires_at > $3)
		)
		SELECT id, member_id, group_id, node_id, role, node_id <> $1, expires_at, created_at, updated_at
		FROM matched
		ORDER BY id
	`, n.ID, m.ID, now)
	if err != nil {
		return nil, op.Fail(err)
	}
	bindings, err := collectBindings(rows)
	if err != nil {
		return nil, op.Fail(err)
	}

	var permsPtr *[]string
	if !snap.ExternalAuthz() {
		perms := []string{}
		if !m.Removed && !m.Suspended {
			var chainLive, principalActive bool
			err := tx.QueryRow(ctx, `
				SELECT
					NOT EXISTS (
						SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
						WHERE a.node_id = $1 AND an.status <> 'active'
					),
					COALESCE((
						SELECT p.status = 'active' AND (sn.id IS NULL OR sn.status = 'active')
						FROM members m
						JOIN principals p ON p.id = m.principal_id
						LEFT JOIN nodes sn ON sn.id = p.node_id
						WHERE m.id = $2
					), false)
			`, n.ID, m.ID).Scan(&chainLive, &principalActive)
			if err != nil {
				return nil, op.Fail(err)
			}
			if chainLive && principalActive {
				held, heldCustom, err := access.HeldOnTargets(ctx, tx, snap, []access.MemberTarget{{MemberID: m.ID, NodeID: n.ID}}, false, now)
				if err != nil {
					return nil, op.Fail(err)
				}
				perms = access.ResolveWithCustom(snap, held[0], heldCustom[0]).List()
				if perms == nil {
					perms = []string{}
				}
			}
		}
		permsPtr = &perms
	}
	op.OK("ok")
	return &Membership{MemberID: m.ID, Status: m.Status(), Bindings: bindings, Permissions: permsPtr}, nil
}
