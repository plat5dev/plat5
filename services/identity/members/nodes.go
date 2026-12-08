package members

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
	"github.com/plat5dev/plat5/identity/metrics"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
)

// CreateChild creates a node under parentID. The caller's member, if any,
// must be active in the parent's tree; in built-in RBAC mode it gets
// creator_role on the new node when the kind binds its creator.
func (s *Store) CreateChild(ctx context.Context, snap *feed.Snapshot, parentID string, in nodes.CreateInput, callerID string) (*nodes.Node, *rbac.Binding, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_child_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	in.ParentID = parentID
	n, err := s.nodes.CreateTx(ctx, w.tx, snap, in)
	if err != nil {
		return nil, nil, op.Reject(err, nodes.ErrNotFound)
	}

	var (
		b               *rbac.Binding
		creatorMemberID string
	)
	if callerID != "" {
		m, err := s.lockedMember(ctx, w, callerID)
		if err == ErrNotFound || (err == nil && (m.removed || m.suspended || m.rootID != n.RootID)) {
			return nil, nil, op.Expected("bad caller", ErrBadCaller)
		}
		if err != nil {
			return nil, nil, op.Fail(err)
		}
		creatorMemberID = m.id
		if k, _ := snap.Kind(n.Kind); k.BindCreator && snap.ManagesRoles() {
			if creatorRole := snap.CreatorRoleFor(n.Kind); creatorRole != "" {
				if b, err = rbac.InsertMemberBindingTx(ctx, w.tx, m.id, n.ID, creatorRole, nil, s.now().UTC()); err != nil {
					return nil, nil, op.Fail(err)
				}
				w.invalidate(lifecycle.InvalidateMember(m.id))
			}
		}
	}
	w.event(lifecycle.NodeCreatedEvent(n.Kind, n.ID, n.RootID, n.ParentID, creatorMemberID))
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	metrics.RecordNodeOps("created", 1)
	op.OK("created")
	return n, b, nil
}

// CreateRoot creates a root. When userID is provided, it must name an active
// user (locked FOR SHARE inside the transaction to close any suspend/delete
// TOCTOU race), who always gets a member in the new root (Layer A tenancy). In
// built-in RBAC mode, when the kind's bind_creator is on, that member also
// gets creator_role at the new root (Layer B). Returns that member's id, or "".
func (s *Store) CreateRoot(ctx context.Context, snap *feed.Snapshot, in nodes.CreateInput, userID string) (*nodes.Node, string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_root_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if access.CredentialScopeFromContext(ctx).RootsRestricted {
		return nil, "", op.Expected("forbidden", ErrForbidden)
	}
	if userID != "" && !id.Valid(userID) {
		return nil, "", op.Expected("bad caller", ErrBadCaller)
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, "", op.Fail(err)
	}
	defer w.rollback(ctx)

	// Lock order: tree/slug locks in CreateTx before principals row lock.
	in.ParentID = ""
	n, err := s.nodes.CreateTx(ctx, w.tx, snap, in)
	if err != nil {
		return nil, "", op.Reject(err, nodes.ErrNotFound)
	}
	nodeEventIdx := len(w.events)
	w.event(lifecycle.NodeCreatedEvent(n.Kind, n.ID, n.RootID, n.ParentID, ""))

	var memberID string
	if userID != "" {
		u, err := scanUser(w.tx.QueryRow(ctx, userSelect+`user_id = $1 FOR SHARE`, userID))
		if dbx.IsNoRows(err) || (err == nil && u.Status != StatusActive) {
			return nil, "", op.Expected("bad caller", ErrBadCaller)
		}
		if err != nil {
			return nil, "", op.Fail(err)
		}
		memberID, err = s.insertMember(ctx, w, u.principalID, MemberTypeUser, n.ID)
		if err == errPrincipalGone {
			return nil, "", op.Expected("bad caller", ErrBadCaller)
		}
		if err != nil {
			return nil, "", op.Fail(err)
		}
		creatorCopy := memberID
		w.events[nodeEventIdx].CreatorMemberID = &creatorCopy
		if k, _ := snap.Kind(n.Kind); k.BindCreator && snap.ManagesRoles() {
			if creatorRole := snap.CreatorRoleFor(n.Kind); creatorRole != "" {
				if _, err := rbac.InsertMemberBindingTx(ctx, w.tx, memberID, n.ID, creatorRole, nil, s.now().UTC()); err != nil {
					return nil, "", op.Fail(err)
				}
				w.invalidate(lifecycle.InvalidateMember(memberID))
			}
		}
		w.invalidate(lifecycle.InvalidateUser(u.ID))
	}
	if err := w.commit(ctx); err != nil {
		return nil, "", op.Fail(err)
	}
	metrics.RecordNodeOps("created", 1)
	op.OK("created")
	return n, memberID, nil
}

// --- lists (docs/concepts/access.md#lists) ---

// listed is a candidate for an external-authorizer filtered list, with the
// member whose PDP policies decide it.
type listed struct {
	*nodes.Node
	memberID   string
	memberType string
}

// ListChildren is the children of kind under parentID, live or, with
// deleted, deleted ones. A kind whose parent isn't the parent's kind is a 422,
// as on create. With a caller, only those the caller's member can see; the
// caller must be an active, unsuspended member of the parent's tree whose
// principal admit accepts. Without one, the full list.
func (s *Store) ListChildren(ctx context.Context, snap *feed.Snapshot, parentID, kind, callerID string, deleted bool, limit int, startingAfter string) ([]*nodes.Node, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_children", access.ExternalAuthzTimeout(snap))
	defer cancel()
	defer op.End()

	caller := access.CallerFromContext(ctx)
	if caller.FailClosed {
		return nil, false, op.Expected("forbidden", errors.ForbiddenError("member_identity_required", "node", parentID))
	}

	parent, err := s.nodes.Get(ctx, parentID)
	if err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	k, ok := snap.Kind(kind)
	if !ok || k.Parent != parent.Kind {
		return nil, false, op.Expected("invalid", nodes.KindNotHere(kind))
	}
	var callerType string
	if callerID != "" {
		var callerOK bool
		if id.Valid(callerID) {
			err := s.pool.QueryRow(ctx, `
				SELECT p.kind
				FROM members m
				JOIN principals p ON p.id = m.principal_id
				LEFT JOIN nodes sn ON sn.id = p.node_id
				WHERE m.id = $1 AND m.root_id = $2
				  AND m.removed_at IS NULL AND m.suspended_at IS NULL
				  AND p.status = 'active'
				  AND (sn.id IS NULL OR sn.status = 'active')
			`, callerID, parent.RootID).Scan(&callerType)
			if err == nil {
				callerOK = true
			} else if !dbx.IsNoRows(err) {
				return nil, false, op.Fail(err)
			}
		}
		if !callerOK {
			return nil, false, op.Expected("bad caller", ErrBadCaller)
		}
	}

	status := statusOf(deleted)
	if callerID == "" {
		out, hasMore, err := s.listChildrenPlain(ctx, s.pool, parent.ID, kind, status, limit, startingAfter)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		op.OK("ok")
		return out, hasMore, nil
	}

	if caller.HasCredentialPerms && !caller.HasCredentialPerm(k.ListPermission) {
		op.OK("ok")
		return []*nodes.Node{}, false, nil
	}

	if !snap.ExternalAuthz() {
		out, hasMore, err := s.listChildrenRBACSQL(ctx, snap, parent, k, callerID, status, limit, startingAfter)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		op.OK("ok")
		return out, hasMore, nil
	}

	now := s.now().UTC()
	fetch := func(after string, n int) ([]*listed, error) {
		query, args := listChildrenAuthorizerQuery(snap, parent.ID, kind, status, after, n, callerID, callerType, now)
		rows, err := s.pool.Query(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		return collectListed(rows)
	}
	out, hasMore, err := s.filterPage(ctx, snap, true, limit, startingAfter, fetch)
	if err != nil {
		return nil, false, op.Reject(err)
	}
	op.OK("ok")
	return out, hasMore, nil
}

// listChildrenAuthorizerQuery builds the candidate query for ListChildren in
// external-authorizer mode. When authorizer + roles + require_roles is enabled,
// candidates are anchored on unexpired counting bindings (direct or group) on
// parent/ancestors or directly on the child, mirroring access/search.go.
func listChildrenAuthorizerQuery(
	snap *feed.Snapshot,
	parentID, kind, status, after string,
	limit int,
	callerID, callerType string,
	now time.Time,
) (string, []any) {
	if snap.ExternalAuthz() && snap.ManagesRoles() && snap.RequireRoles() {
		kinds, roles := snap.BindablePairs()
		return `
			WITH caller_bindings AS (
				SELECT node_id, role FROM bindings WHERE member_id = $6 AND (expires_at IS NULL OR expires_at > $10)
				UNION ALL
				SELECT b.node_id, b.role
				FROM group_members gm
				JOIN bindings b ON b.group_id = gm.group_id
				WHERE gm.member_id = $6 AND (b.expires_at IS NULL OR b.expires_at > $10)
			),
			bound_nodes AS (
				SELECT DISTINCT
					CASE
						WHEN sa.ancestor_id IS NOT NULL THEN $1
						ELSE b.node_id
					END AS anchor_id,
					bn.status AS bind_status
				FROM caller_bindings b
				JOIN nodes bn ON bn.id = b.node_id
				LEFT JOIN node_ancestors sa ON sa.node_id = $1 AND sa.ancestor_id = bn.id
				WHERE (
					(sa.ancestor_id IS NOT NULL AND bn.status = 'active')
					OR (bn.parent_id = $1 AND bn.kind = $2 AND bn.status = $3)
				)
				  AND (bn.kind, b.role) IN (SELECT * FROM unnest($8::text[], $9::text[]))
			),
			visible_ids AS (
				SELECT DISTINCT n.id
				FROM bound_nodes g
				JOIN nodes n ON (g.anchor_id = $1 AND n.parent_id = $1) OR n.id = g.anchor_id
				WHERE n.parent_id = $1 AND n.kind = $2 AND n.status = $3 AND n.id > $4
				  AND (g.bind_status = 'active' OR g.anchor_id = n.id)
				  AND NOT EXISTS (
				      SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
				      WHERE a.node_id = n.id AND a.depth > 0 AND an.status <> 'active')
			)
			SELECT ` + nodes.Columns("n") + `, $6::text, $7::text
			FROM visible_ids v
			JOIN nodes n ON n.id = v.id
			ORDER BY n.id ASC
			LIMIT $5
		`, []any{parentID, kind, status, after, limit, callerID, callerType, kinds, roles, now}
	}
	return `
		SELECT ` + nodes.Columns("n") + `, $6::text, $7::text
		FROM nodes n
		WHERE n.parent_id = $1 AND n.kind = $2 AND n.status = $3 AND n.id > $4
		  AND NOT EXISTS (
		      SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
		      WHERE a.node_id = n.id AND a.depth > 0 AND an.status <> 'active')
		ORDER BY n.id LIMIT $5
	`, []any{parentID, kind, status, after, limit, callerID, callerType}
}

func (s *Store) listChildrenPlain(ctx context.Context, q dbx.Querier, parentID, kind, status string, limit int, startingAfter string) ([]*nodes.Node, bool, error) {
	rows, err := q.Query(ctx, `
		SELECT `+nodes.Columns("n")+`
		FROM nodes n
		WHERE n.parent_id = $1 AND n.kind = $2 AND n.status = $3 AND n.id > $4
		  AND NOT EXISTS (
		      SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
		      WHERE a.node_id = n.id AND a.depth > 0 AND an.status <> 'active')
		ORDER BY n.id ASC
		LIMIT $5
	`, parentID, kind, status, startingAfter, limit+1)
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*nodes.Node, error) { return nodes.ScanNode(r) })
	if err != nil {
		return nil, false, err
	}
	out, hasMore := dbx.Page(out, limit)
	return out, hasMore, nil
}

func (s *Store) listChildrenRBACSQL(
	ctx context.Context,
	snap *feed.Snapshot,
	parent *nodes.Node,
	k feed.Kind,
	callerID, status string,
	limit int,
	startingAfter string,
) ([]*nodes.Node, bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Children are only visible when parent and all of parent's ancestors are active.
	var parentChainLive bool
	if err := tx.QueryRow(ctx, `
		SELECT NOT EXISTS (
			SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
			WHERE a.node_id = $1 AND an.status <> 'active'
		)
	`, parent.ID).Scan(&parentChainLive); err != nil {
		return nil, false, err
	}
	if !parentChainLive {
		return []*nodes.Node{}, false, nil
	}

	now := s.now().UTC()
	// Short-circuit: if caller already holds k.ListPermission at parent or an
	// ancestor, every child of parent inherits that permission.
	held, heldCustom, err := access.HeldOnTargets(ctx, tx, snap, []access.MemberTarget{{MemberID: callerID, NodeID: parent.ID}}, false, now)
	if err != nil {
		return nil, false, err
	}
	if access.ResolveWithCustom(snap, held[0], heldCustom[0]).Has(k.ListPermission) {
		return s.listChildrenPlain(ctx, tx, parent.ID, k.Name, status, limit, startingAfter)
	}

	// Sparse case: push child-level RBAC check into Postgres using UNION ALL
	// across direct and group bindings directly on children of parent.
	bindKinds, bindRoles := snap.GrantingPairs(k.ListPermission)
	rows, err := tx.Query(ctx, `
		WITH child_grants AS (
			SELECT DISTINCT b.node_id
			FROM (
				SELECT b.node_id, b.role
				FROM bindings b
				WHERE b.member_id = $6 AND (b.expires_at IS NULL OR b.expires_at > $9)
				UNION ALL
				SELECT b.node_id, b.role
				FROM group_members gm
				JOIN bindings b ON b.group_id = gm.group_id
				WHERE gm.member_id = $6 AND (b.expires_at IS NULL OR b.expires_at > $9)
			) b
			JOIN nodes n ON n.id = b.node_id
			WHERE n.parent_id = $1 AND n.kind = $2 AND n.status = $3 AND n.id > $4
			  AND (
				(n.kind, b.role) IN (SELECT * FROM unnest($7::text[], $8::text[]))
				OR ($11 AND EXISTS (
					SELECT 1 FROM custom_roles cr
					WHERE cr.id = b.role AND cr.root_id = n.root_id
					  AND n.kind = ANY(cr.bindable_at)
					  AND $10 <> '*' AND $10 = ANY(cr.permissions)
				))
			  )
		)
		SELECT `+nodes.Columns("n")+`
		FROM child_grants g
		JOIN nodes n ON n.id = g.node_id
		ORDER BY n.id ASC
		LIMIT $5
	`, parent.ID, k.Name, status, startingAfter, limit+1, callerID, bindKinds, bindRoles, now, k.ListPermission, snap.CustomRoles)
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*nodes.Node, error) { return nodes.ScanNode(r) })
	if err != nil {
		return nil, false, err
	}
	out, hasMore := dbx.Page(out, limit)
	return out, hasMore, nil
}

// ListUserNodes is /users/{user_id}/nodes: nodes of kind (every kind when
// empty) across every tree the user is in, filtered to what they can see.
func (s *Store) ListUserNodes(ctx context.Context, snap *feed.Snapshot, userID, kind string, deleted bool, limit int, startingAfter string) ([]*nodes.Node, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_user_nodes", access.ExternalAuthzTimeout(snap))
	defer cancel()
	defer op.End()

	u, err := s.user(ctx, s.pool, userID)
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	if u.Status != StatusActive {
		op.OK("suspended")
		return []*nodes.Node{}, false, nil
	}

	credScope := access.CredentialScopeFromContext(ctx)
	if credScope.RootsRestricted && len(credScope.AllowedRoots) == 0 {
		op.OK("ok")
		return []*nodes.Node{}, false, nil
	}
	if credScope.Narrowed && snap != nil {
		anyAllowed := false
		for name, k := range snap.Kinds {
			if kind != "" && name != kind {
				continue
			}
			if credScope.Allows(k.ListPermission) {
				anyAllowed = true
				break
			}
		}
		if !anyAllowed {
			op.OK("ok")
			return []*nodes.Node{}, false, nil
		}
	}

	status := statusOf(deleted)
	if !snap.ExternalAuthz() {
		out, hasMore, err := s.listUserNodesRBACSQL(ctx, snap, u.principalID, kind, status, limit, startingAfter)
		if err != nil {
			return nil, false, op.Fail(err)
		}
		op.OK("ok")
		return out, hasMore, nil
	}

	allowedRoots := credScope.AllowedRoots
	if allowedRoots == nil {
		allowedRoots = []string{}
	}
	now := s.now().UTC()
	fetch := func(after string, n int) ([]*listed, error) {
		query, args := listUserNodesAuthorizerQuery(snap, u.principalID, kind, status, after, n, now, credScope.RootsRestricted, allowedRoots)
		rows, err := s.pool.Query(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		return collectListed(rows)
	}
	out, hasMore, err := s.filterPage(ctx, snap, true, limit, startingAfter, fetch)
	if err != nil {
		return nil, false, op.Reject(err)
	}
	op.OK("ok")
	return out, hasMore, nil
}

// listUserNodesAuthorizerQuery builds the candidate query for ListUserNodes in
// external-authorizer mode. When authorizer + roles + require_roles is enabled,
// candidates are anchored on unexpired counting bindings across the user's
// active memberships, mirroring access/search.go.
func listUserNodesAuthorizerQuery(
	snap *feed.Snapshot,
	principalID, kind, status, after string,
	limit int,
	now time.Time,
	rootsRestricted bool,
	allowedRoots []string,
) (string, []any) {
	if snap.ExternalAuthz() && snap.ManagesRoles() && snap.RequireRoles() {
		kinds, roles := snap.BindablePairs()
		return `
			WITH user_members AS (
				SELECT m.id, m.root_id
				FROM members m
				WHERE m.principal_id = $1 AND m.removed_at IS NULL AND m.suspended_at IS NULL
				  AND (NOT $9 OR m.root_id = ANY($10::text[]))
			),
			user_bindings AS (
				SELECT m.id AS member_id, m.root_id, b.node_id, b.role
				FROM user_members m
				JOIN bindings b ON b.member_id = m.id
				WHERE b.expires_at IS NULL OR b.expires_at > $8
				UNION ALL
				SELECT m.id AS member_id, m.root_id, b.node_id, b.role
				FROM user_members m
				JOIN group_members gm ON gm.member_id = m.id
				JOIN bindings b ON b.group_id = gm.group_id
				WHERE b.expires_at IS NULL OR b.expires_at > $8
			),
			bound_nodes AS (
				SELECT DISTINCT b.member_id, b.root_id, b.node_id, bn.status AS bind_status
				FROM user_bindings b
				JOIN nodes bn ON bn.id = b.node_id
				WHERE (bn.kind, b.role) IN (SELECT * FROM unnest($6::text[], $7::text[]))
			),
			visible_ids AS (
				SELECT DISTINCT n.id, bn.member_id
				FROM bound_nodes bn
				JOIN node_ancestors a ON a.ancestor_id = bn.node_id
				JOIN nodes n ON n.id = a.node_id
				WHERE n.root_id = bn.root_id
				  AND ($2 = '' OR n.kind = $2)
				  AND n.status = $3
				  AND n.id > $4
				  AND (bn.bind_status = 'active' OR bn.node_id = n.id)
				  AND NOT EXISTS (
				      SELECT 1 FROM node_ancestors da JOIN nodes dn ON dn.id = da.ancestor_id
				      WHERE da.node_id = n.id AND da.depth > 0 AND dn.status <> 'active')
			)
			SELECT ` + nodes.Columns("n") + `, v.member_id, 'user'::text
			FROM visible_ids v
			JOIN nodes n ON n.id = v.id
			ORDER BY n.id ASC
			LIMIT $5
		`, []any{principalID, kind, status, after, limit, kinds, roles, now, rootsRestricted, allowedRoots}
	}
	return `
		SELECT ` + nodes.Columns("n") + `, m.id, 'user'::text
		FROM nodes n
		JOIN members m ON m.root_id = n.root_id AND m.principal_id = $1 AND m.removed_at IS NULL AND m.suspended_at IS NULL
		WHERE ($2 = '' OR n.kind = $2) AND n.status = $3 AND n.id > $4
		  AND (NOT $6 OR m.root_id = ANY($7::text[]))
		  AND NOT EXISTS (
		      SELECT 1 FROM node_ancestors a JOIN nodes an ON an.id = a.ancestor_id
		      WHERE a.node_id = n.id AND a.depth > 0 AND an.status <> 'active')
		ORDER BY n.id LIMIT $5
	`, []any{principalID, kind, status, after, limit, rootsRestricted, allowedRoots}
}

func (s *Store) listUserNodesRBACSQL(
	ctx context.Context,
	snap *feed.Snapshot,
	principalID, kindFilter, status string,
	limit int,
	startingAfter string,
) ([]*nodes.Node, bool, error) {
	if snap == nil {
		return []*nodes.Node{}, false, nil
	}
	credScope := access.CredentialScopeFromContext(ctx)
	var targetKinds, targetPerms []string
	var grantTargetKinds, grantBindKinds, grantBindRoles []string
	for name, k := range snap.Kinds {
		if kindFilter != "" && name != kindFilter {
			continue
		}
		if !credScope.Allows(k.ListPermission) {
			continue
		}
		targetKinds = append(targetKinds, name)
		targetPerms = append(targetPerms, k.ListPermission)
		bKinds, bRoles := snap.GrantingPairs(k.ListPermission)
		for i := range bKinds {
			grantTargetKinds = append(grantTargetKinds, name)
			grantBindKinds = append(grantBindKinds, bKinds[i])
			grantBindRoles = append(grantBindRoles, bRoles[i])
		}
	}
	if len(targetKinds) == 0 {
		return []*nodes.Node{}, false, nil
	}

	allowedRoots := credScope.AllowedRoots
	if allowedRoots == nil {
		allowedRoots = []string{}
	}
	now := s.now().UTC()
	rows, err := s.pool.Query(ctx, `
		WITH user_members AS (
			SELECT m.id, m.root_id
			FROM members m
			WHERE m.principal_id = $1 AND m.removed_at IS NULL AND m.suspended_at IS NULL
			  AND (NOT $12 OR m.root_id = ANY($13::text[]))
		),
		user_bindings AS (
			SELECT m.root_id, b.node_id, b.role
			FROM user_members m
			JOIN bindings b ON b.member_id = m.id
			WHERE b.expires_at IS NULL OR b.expires_at > $5
			UNION ALL
			SELECT m.root_id, b.node_id, b.role
			FROM user_members m
			JOIN group_members gm ON gm.member_id = m.id
			JOIN bindings b ON b.group_id = gm.group_id
			WHERE b.expires_at IS NULL OR b.expires_at > $5
		),
		bound_nodes AS (
			SELECT b.root_id, b.node_id, b.role, bn.kind AS bind_kind, bn.status AS bind_status,
			       cr.permissions AS custom_perms
			FROM user_bindings b
			JOIN nodes bn ON bn.id = b.node_id
			LEFT JOIN custom_roles cr
			  ON $11 AND cr.id = b.role AND cr.root_id = bn.root_id AND bn.kind = ANY(cr.bindable_at)
		),
		visible_ids AS (
			SELECT DISTINCT n.id
			FROM bound_nodes bn
			JOIN node_ancestors a ON a.ancestor_id = bn.node_id
			JOIN nodes n ON n.id = a.node_id
			JOIN unnest($6::text[], $7::text[]) AS tk(kind, list_perm) ON tk.kind = n.kind
			WHERE n.root_id = bn.root_id
			  AND n.status = $2
			  AND n.id > $3
			  AND (bn.bind_status = 'active' OR bn.node_id = n.id)
			  AND (
				(n.kind, bn.bind_kind, bn.role) IN (SELECT * FROM unnest($8::text[], $9::text[], $10::text[]))
				OR ($11 AND bn.custom_perms IS NOT NULL AND tk.list_perm <> '*' AND tk.list_perm = ANY(bn.custom_perms))
			  )
			  AND NOT EXISTS (
				SELECT 1 FROM node_ancestors da JOIN nodes dn ON dn.id = da.ancestor_id
				WHERE da.node_id = n.id AND da.depth > 0 AND dn.status <> 'active'
			  )
		)
		SELECT `+nodes.Columns("n")+`
		FROM visible_ids v
		JOIN nodes n ON n.id = v.id
		ORDER BY n.id ASC
		LIMIT $4
	`, principalID, status, startingAfter, limit+1, now,
		targetKinds, targetPerms,
		grantTargetKinds, grantBindKinds, grantBindRoles,
		snap.CustomRoles, credScope.RootsRestricted, allowedRoots)
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*nodes.Node, error) { return nodes.ScanNode(r) })
	if err != nil {
		return nil, false, err
	}
	out, hasMore := dbx.Page(out, limit)
	return out, hasMore, nil
}

func statusOf(deleted bool) string {
	if deleted {
		return nodes.StatusDeleted
	}
	return nodes.StatusActive
}

func collectListed(rows pgx.Rows) ([]*listed, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*listed, error) {
		l := &listed{}
		n, err := nodes.ScanNode(r, &l.memberID, &l.memberType)
		l.Node = n
		return l, err
	})
}

func (s *Store) filterPage(ctx context.Context, snap *feed.Snapshot, filter bool, limit int, after string, fetch func(after string, n int) ([]*listed, error)) ([]*nodes.Node, bool, error) {
	batch := max(limit+1, 100)
	if filter && snap.ExternalAuthz() {
		// Cap at MaxPDPBatch (100) so limit=100 doesn't split into a 100+1 double PDP round-trip.
		batch = access.MaxPDPBatch
	}
	var out []*nodes.Node
	for {
		cands, err := fetch(after, batch)
		if err != nil {
			return nil, false, err
		}
		ok := map[string]bool{}
		if filter {
			if ok, err = s.visible(ctx, snap, cands); err != nil {
				return nil, false, err
			}
		}
		for _, c := range cands {
			if filter && !ok[c.ID] {
				continue
			}
			out = append(out, c.Node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if len(cands) < batch {
			return out, false, nil
		}
		after = cands[len(cands)-1].ID
	}
}

func (s *Store) visible(ctx context.Context, snap *feed.Snapshot, cands []*listed) (map[string]bool, error) {
	out := make(map[string]bool, len(cands))
	if len(cands) == 0 {
		return out, nil
	}

	credScope := access.CredentialScopeFromContext(ctx)
	var extIDs []string
	var extCands []*listed
	var actions []string
	for _, c := range cands {
		k, ok := snap.Kind(c.Kind)
		if !ok || !credScope.Allows(k.ListPermission) {
			continue
		}
		extIDs = append(extIDs, c.ID)
		extCands = append(extCands, c)
		actions = append(actions, k.ListPermission)
	}
	if len(extIDs) == 0 {
		return out, nil
	}
	ancestors, err := s.nodes.Ancestors(ctx, extIDs)
	if err != nil {
		return nil, err
	}
	managesRoles := snap.ManagesRoles()
	var held [][]string
	if managesRoles {
		targets := make([]access.MemberTarget, len(extCands))
		for i, c := range extCands {
			targets[i] = access.MemberTarget{MemberID: c.memberID, NodeID: c.ID}
		}
		held, _, err = access.HeldOnTargets(ctx, s.pool, snap, targets, true, s.now().UTC())
		if err != nil {
			return nil, err
		}
	}
	pdpCands := make([]*listed, 0, len(extCands))
	reqs := make([]access.AuthzenRequest, 0, len(extCands))
	for i, c := range extCands {
		var roles []string
		rolesProp := ""
		if managesRoles {
			roles = access.ResolveRoles(snap, held[i])
			if len(roles) == 0 && snap.RequireRoles() {
				continue
			}
			rolesProp = snap.Authorizer.RolesProperty
		}
		anc := ancestors[c.ID]
		chain := make([]access.ChainNode, 0, len(anc)+1)
		for _, a := range anc {
			chain = append(chain, access.ChainNode{Kind: a.Kind, ID: a.ID})
		}
		chain = append(chain, access.ChainNode{Kind: c.Kind, ID: c.ID})
		req := access.BuildNodeAuthzenRequest(c.memberID, c.RootID, actions[i], c.Kind, c.ID, chain)
		req = access.WithSubjectContext(req, c.memberType, rolesProp, roles)
		pdpCands = append(pdpCands, c)
		reqs = append(reqs, req)
	}
	if len(reqs) == 0 {
		return out, nil
	}
	decisions, err := access.EvaluateAuthorizerBatch(ctx, snap, s.pdp, reqs)
	if err != nil {
		return nil, err
	}
	for i, c := range pdpCands {
		out[c.ID] = decisions[i]
	}
	return out, nil
}
