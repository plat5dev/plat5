package nodes

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/metrics"
)

// changedNode is one node a cascade changed, for its event.
type changedNode struct {
	id, kind, rootID string
	parentID         *string
	depth            int
}

// Delete soft-deletes a live node and its live descendants, parents before
// children, under one deletion_id, with purge_after fixed from the grace now.
// It revokes nothing: bindings, service accounts, keys and invites are kept,
// and refused while the node is deleted. A node already deleted or purged is
// left as it is: changed is false.
func (s *Store) Delete(ctx context.Context, snap *feed.Snapshot, nodeID string) (changed bool, err error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "delete_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !id.Valid(nodeID) {
		return false, op.Expected("not found", ErrNotFound)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := s.LockedNode(ctx, tx, nodeID)
	if err != nil {
		return false, op.Reject(err, ErrNotFound)
	}
	if n.Status != StatusActive {
		op.OK("unchanged")
		return false, nil
	}

	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return false, op.Fail(err)
	}
	rows, err := tx.Query(ctx, `
		UPDATE nodes n
		SET status = 'deleted', deleted_at = $2, purge_after = $3, deletion_id = $4, updated_at = $2
		WHERE n.status = 'active'
		  AND n.id IN (SELECT node_id FROM node_ancestors WHERE ancestor_id = $1)
		RETURNING n.id, n.kind, n.parent_id, n.root_id, (SELECT count(*) - 1 FROM node_ancestors WHERE node_id = n.id)
	`, n.ID, now, now.Add(snap.DeletionGrace), id.New())
	if err != nil {
		return false, op.Fail(err)
	}
	deleted, err := collectChanged(rows)
	if err != nil {
		return false, op.Fail(err)
	}
	invs, err := nodeInvalidations(ctx, tx, n.RootID, deleted)
	if err != nil {
		return false, op.Fail(err)
	}
	commitRes, err := recordNodeCommit(ctx, tx, lifecycle.TypeNodeDeleted, deleted, invs)
	if err != nil {
		return false, op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, op.Fail(err)
	}
	s.notify(ctx, commitRes)
	metrics.RecordNodeOps("deleted", len(deleted))
	op.OK("deleted")
	return true, nil
}

// Restore brings back a deleted node and the descendants its delete cascaded
// to, within the grace: everything that hung off them works again. A live
// node is left as it is: changed is false.
func (s *Store) Restore(ctx context.Context, nodeID string) (*Node, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "restore_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !id.Valid(nodeID) {
		return nil, false, op.Expected("not found", ErrNotFound)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := s.LockedNode(ctx, tx, nodeID)
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	if n.Status == StatusActive {
		op.OK("unchanged")
		return n, false, nil
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	if n.Status == StatusPurged || !now.Before(*n.PurgeAfter) {
		return nil, false, op.Expected("past grace", errors.GraceExpiredError())
	}
	// Refuse partial restoration if a chunked purge already purged any
	// descendant from this same deletion_id.
	if n.DeletionID != nil {
		var partialPurge bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM node_ancestors na
				JOIN nodes d ON d.id = na.node_id
				WHERE na.ancestor_id = $1
				  AND d.status = 'purged'
				  AND d.deletion_id = $2
			)
		`, n.ID, *n.DeletionID).Scan(&partialPurge); err != nil {
			return nil, false, op.Fail(err)
		}
		if partialPurge {
			return nil, false, op.Expected("descendant already purged", errors.GraceExpiredError())
		}
	}
	var parentStatus, parentKind string
	if n.ParentID != nil {
		if err := tx.QueryRow(ctx, `SELECT status, kind FROM nodes WHERE id = $1`, *n.ParentID).Scan(&parentStatus, &parentKind); err != nil {
			return nil, false, op.Fail(err)
		}
	}
	if n.ParentID != nil && parentStatus != StatusActive {
		return nil, false, op.Expected("parent deleted", errors.ParentDeletedError(parentKind, *n.ParentID))
	}

	rows, err := tx.Query(ctx, `
		SELECT n.id, n.kind, n.root_id, n.parent_id,
		       (SELECT count(*) - 1 FROM node_ancestors WHERE node_id = n.id) AS depth
		FROM nodes n
		WHERE n.status = 'deleted' AND n.deletion_id = $2
		  AND n.id IN (SELECT node_id FROM node_ancestors WHERE ancestor_id = $1)
		ORDER BY depth, n.id
	`, n.ID, *n.DeletionID)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	restored, err := s.restoreTopDown(ctx, tx, rows, n.ParentID, now)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := scanNode(tx.QueryRow(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = $1`, n.ID))
	if err != nil {
		return nil, false, op.Fail(err)
	}
	invs, err := nodeInvalidations(ctx, tx, n.RootID, restored)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	commitRes, err := recordNodeCommit(ctx, tx, lifecycle.TypeNodeRestored, restored, invs)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, op.Fail(err)
	}
	s.notify(ctx, commitRes)
	metrics.RecordNodeOps("restored", len(restored))
	op.OK("restored")
	return out, true, nil
}

// restoreTopDown restores candidates (rows of id, kind, root_id, parent_id,
// depth, shallowest first). A node comes back only if its parent is live or
// coming back with it, so nothing live ever sits under a deleted node.
// topParent is the restored node's parent, live, or nil for a root.
func (s *Store) restoreTopDown(ctx context.Context, tx pgx.Tx, rows pgx.Rows, topParent *string, now time.Time) ([]changedNode, error) {
	cands, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (changedNode, error) {
		var c changedNode
		err := r.Scan(&c.id, &c.kind, &c.rootID, &c.parentID, &c.depth)
		return c, err
	})
	if err != nil {
		return nil, err
	}
	live := map[string]bool{}
	if topParent != nil {
		live[*topParent] = true
	}
	var restored []changedNode
	var ids []string
	for _, c := range cands {
		if c.parentID != nil && !live[*c.parentID] {
			continue
		}
		live[c.id] = true
		restored = append(restored, c)
		ids = append(ids, c.id)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE nodes SET status = 'active', deleted_at = NULL, purge_after = NULL, deletion_id = NULL, updated_at = $2
		WHERE id = ANY($1)
	`, ids, now); err != nil {
		return nil, err
	}
	return restored, nil
}

// ReleaseSlug frees a purged root's slug for a new root. It returns the slug
// it freed, or nil when there was none left to free.
func (s *Store) ReleaseSlug(ctx context.Context, nodeID string) (*string, *Node, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "release_node_slug", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := s.LockedNode(ctx, tx, nodeID)
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if n.Status != StatusPurged || n.ParentID != nil {
		return nil, nil, op.Expected("not a purged root", errors.SlugNotReleasableError())
	}
	freed := n.Slug
	if freed != nil {
		now, err := s.dbNow(ctx, tx)
		if err != nil {
			return nil, nil, op.Fail(err)
		}
		n, err = scanNode(tx.QueryRow(ctx, `
			UPDATE nodes SET slug = NULL, updated_at = $2 WHERE id = $1 RETURNING `+nodeColumns,
			n.ID, now))
		if err != nil {
			return nil, nil, op.Fail(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return freed, n, nil
}

// PurgeDue purges every deleted node whose purge_after has passed, with the
// deleted nodes under it, one tree at a time in bounded transactions.
// It returns how many nodes it purged.
func (s *Store) PurgeDue(ctx context.Context) (int, error) {
	total := 0
	for {
		n, err := s.purgeBatch(ctx)
		total += n
		if err != nil || n == 0 {
			return total, err
		}
	}
}

func (s *Store) purgeBatch(ctx context.Context) (int, error) {
	listCtx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	now, err := s.dbNow(listCtx, s.pool)
	if err != nil {
		cancel()
		return 0, err
	}
	// Select trees with either a due deleted node or an unfinished chunked purge
	// (a deleted child sitting under an already-purged parent).
	rows, err := s.pool.Query(listCtx, `
		SELECT DISTINCT root_id FROM (
			(
				SELECT root_id FROM nodes
				WHERE status = 'deleted' AND purge_after <= $1
				ORDER BY purge_after LIMIT $2
			)
			UNION ALL
			(
				SELECT n.root_id FROM nodes n
				JOIN nodes p ON p.id = n.parent_id
				WHERE n.status = 'deleted' AND p.status = 'purged'
				LIMIT $2
			)
		) due
	`, now, purgeBatch)
	if err != nil {
		cancel()
		return 0, err
	}
	roots, err := pgx.CollectRows(rows, pgx.RowTo[string])
	cancel()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, root := range roots {
		n, err := s.purgeTree(ctx, root, now)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// purgeTree purges one tree's due nodes in bounded transactions of at most
// purgeChunkSize nodes (parents before children so `node.purged` events stay
// top-down across chunks and root/parent immediately flips to `purged`).
func (s *Store) purgeTree(ctx context.Context, rootID string, now time.Time) (int, error) {
	total := 0
	for {
		n, err := s.purgeTreeChunk(ctx, rootID, now, purgeChunkSize)
		total += n
		if err != nil || n < purgeChunkSize {
			return total, err
		}
	}
}

// purgeTreeChunk purges up to chunkSize due nodes (and deleted descendants,
// including descendants under an ancestor already purged by an earlier chunk)
// in one tree inside a single transaction.
func (s *Store) purgeTreeChunk(ctx context.Context, rootID string, now time.Time, chunkSize int) (int, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "purge_due_nodes", 4*dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := LockTrees(ctx, tx, []string{rootID}); err != nil {
		return 0, op.Fail(err)
	}

	// Pick shallowest nodes first (depth ASC) so:
	//  1. `node.purged` events are strictly parents-before-children across chunks.
	//  2. The root/parent flips to `purged` in chunk 1, eliminating any restore race.
	//  3. Remaining deleted descendants stay eligible via `due.status = 'purged'`.
	rows, err := tx.Query(ctx, `
		WITH candidates AS (
			SELECT DISTINCT a.node_id,
			       (SELECT count(*) - 1 FROM node_ancestors WHERE node_id = a.node_id) AS depth
			FROM node_ancestors a
			JOIN nodes due ON due.id = a.ancestor_id
			JOIN nodes target ON target.id = a.node_id
			WHERE due.root_id = $1
			  AND (
			      (due.status = 'deleted' AND due.purge_after <= $2)
			      OR due.status = 'purged'
			  )
			  AND target.status = 'deleted'
		),
		chunk AS (
			SELECT node_id, depth
			FROM candidates
			ORDER BY depth ASC, node_id ASC
			LIMIT $4
		)
		UPDATE nodes n
		SET status = 'purged', updated_at = $3,
		    slug = CASE WHEN n.parent_id IS NULL THEN n.slug END
		FROM chunk c
		WHERE n.id = c.node_id AND n.status = 'deleted'
		RETURNING n.id, n.kind, n.parent_id, n.root_id, c.depth
	`, rootID, now, now, chunkSize)
	if err != nil {
		return 0, op.Fail(err)
	}
	purged, err := collectChanged(rows)
	if err != nil {
		return 0, op.Fail(err)
	}
	if len(purged) == 0 {
		if err := tx.Commit(ctx); err != nil {
			return 0, op.Fail(err)
		}
		op.OK("empty")
		return 0, nil
	}
	ids := make([]string, len(purged))
	for i, p := range purged {
		ids[i] = p.id
	}

	// Defer root-wide member/group/invite/policy teardown until the final chunk
	// (when the root and every node in its tree are `purged`) so child service
	// accounts are always removed alongside their owning child node's purge.
	var rootDone bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM nodes WHERE id = $1 AND status = 'purged')
		   AND NOT EXISTS (SELECT 1 FROM nodes WHERE root_id = $1 AND status <> 'purged')
	`, rootID).Scan(&rootDone); err != nil {
		return 0, op.Fail(err)
	}

	invs, err := nodeInvalidations(ctx, tx, rootID, purged)
	if err != nil {
		return 0, op.Fail(err)
	}

	type removedMember struct {
		id         string
		memberType string
	}
	var removed []removedMember
	removeMembers := func(sql string, args ...any) error {
		r, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		got, err := pgx.CollectRows(r, func(row pgx.CollectableRow) (removedMember, error) {
			var rm removedMember
			err := row.Scan(&rm.id, &rm.memberType)
			return rm, err
		})
		if err != nil {
			return err
		}
		removed = append(removed, got...)
		return nil
	}

	// Service accounts that belong to a purged node go with it.
	if err := removeMembers(`
		UPDATE members m SET removed_at = $2, suspended_at = NULL, removed_name = p.name
		FROM principals p
		WHERE p.id = m.principal_id AND p.node_id = ANY($1) AND m.removed_at IS NULL
		RETURNING m.id, m.member_type
	`, ids, now); err != nil {
		return 0, op.Fail(err)
	}
	if rootDone {
		if err := removeMembers(`
			UPDATE members m
			SET removed_at = $2,
			    suspended_at = NULL,
			    removed_name = (SELECT p.name FROM principals p WHERE p.id = m.principal_id)
			WHERE m.root_id = $1 AND m.removed_at IS NULL
			RETURNING m.id, m.member_type
		`, rootID, now); err != nil {
			return 0, op.Fail(err)
		}
	}
	removedIDs := make([]string, len(removed))
	for i, rm := range removed {
		removedIDs[i] = rm.id
	}
	if len(removedIDs) > 0 {
		mkRows, err := tx.Query(ctx, `
			SELECT id FROM member_api_keys WHERE member_id = ANY($1) AND revoked_at IS NULL
			UNION ALL
			SELECT id FROM service_account_api_keys WHERE member_id = ANY($1) AND revoked_at IS NULL
		`, removedIDs)
		if err != nil {
			return 0, op.Fail(err)
		}
		mkIDs, err := pgx.CollectRows(mkRows, pgx.RowTo[string])
		if err != nil {
			return 0, op.Fail(err)
		}
		invs = appendUniqueKeyInvalidations(invs, mkIDs)
		if _, err := tx.Exec(ctx, `DELETE FROM member_api_keys WHERE member_id = ANY($1)`, removedIDs); err != nil {
			return 0, op.Fail(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM service_account_api_keys WHERE member_id = ANY($1)`, removedIDs); err != nil {
			return 0, op.Fail(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE member_id = ANY($1)`, removedIDs); err != nil {
			return 0, op.Fail(err)
		}
	}
	if rootDone {
		if _, err := tx.Exec(ctx, `DELETE FROM groups WHERE root_id = $1`, rootID); err != nil {
			return 0, op.Fail(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM custom_roles WHERE root_id = $1`, rootID); err != nil {
			return 0, op.Fail(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM root_security_policies WHERE root_id = $1`, rootID); err != nil {
			return 0, op.Fail(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM invites WHERE root_id = $1`, rootID); err != nil {
			return 0, op.Fail(err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM bindings WHERE node_id = ANY($1) OR member_id = ANY($2)`, ids, removedIDs); err != nil {
		return 0, op.Fail(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM principals WHERE kind = 'service_account' AND node_id = ANY($1)`, ids); err != nil {
		return 0, op.Fail(err)
	}

	sort.Slice(removed, func(i, j int) bool { return removed[i].id < removed[j].id })
	events := make([]lifecycle.Event, 0, len(purged)+len(removed))
	for _, n := range purged {
		events = append(events, lifecycle.NodeEvent(lifecycle.TypeNodePurged, n.kind, n.id, n.rootID, n.parentID))
	}
	for _, rm := range removed {
		events = append(events, lifecycle.MemberEvent(lifecycle.TypeMemberRemoved, rm.id, rm.memberType, rootID))
	}
	commitRes, err := lifecycle.RecordCommit(ctx, tx, events, invs)
	if err != nil {
		return 0, op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, op.Fail(err)
	}
	s.notify(ctx, commitRes)
	metrics.RecordNodeOps("purged", len(purged))
	op.OK("purged")
	return len(purged), nil
}

func collectChanged(rows pgx.Rows) ([]changedNode, error) {
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (changedNode, error) {
		var c changedNode
		err := r.Scan(&c.id, &c.kind, &c.parentID, &c.rootID, &c.depth)
		return c, err
	})
	sortChanged(out)
	return out, err
}

// sortChanged orders a cascade parents before children.
func sortChanged(c []changedNode) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].depth != c[j].depth {
			return c[i].depth < c[j].depth
		}
		return c[i].id < c[j].id
	})
}

func nodeInvalidations(ctx context.Context, tx pgx.Tx, rootID string, changed []changedNode) ([]lifecycle.Invalidation, error) {
	nodeIDs := make([]string, len(changed))
	for i, c := range changed {
		nodeIDs[i] = c.id
	}
	rows, err := tx.Query(ctx, `
		SELECT k.id FROM service_account_api_keys k
		JOIN members m ON m.id = k.member_id
		JOIN principals p ON p.id = m.principal_id
		WHERE p.kind = 'service_account' AND p.node_id = ANY($1) AND k.revoked_at IS NULL
	`, nodeIDs)
	if err != nil {
		return nil, err
	}
	saKeyIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	invs := make([]lifecycle.Invalidation, 0, 1+len(saKeyIDs))
	invs = append(invs, lifecycle.InvalidateRoot(rootID))
	for _, kid := range saKeyIDs {
		invs = append(invs, lifecycle.InvalidateKey(kid))
	}
	return invs, nil
}

func appendUniqueKeyInvalidations(invs []lifecycle.Invalidation, keyIDs []string) []lifecycle.Invalidation {
	seen := make(map[string]struct{}, len(invs)+len(keyIDs))
	for _, inv := range invs {
		if inv.Scope == lifecycle.ScopeKey {
			seen[inv.Target] = struct{}{}
		}
	}
	for _, kid := range keyIDs {
		if _, ok := seen[kid]; ok {
			continue
		}
		seen[kid] = struct{}{}
		invs = append(invs, lifecycle.InvalidateKey(kid))
	}
	return invs
}

func recordNodeCommit(ctx context.Context, tx pgx.Tx, typ string, nodes []changedNode, invs []lifecycle.Invalidation) (lifecycle.CommitResult, error) {
	events := make([]lifecycle.Event, len(nodes))
	for i, n := range nodes {
		events[i] = lifecycle.NodeEvent(typ, n.kind, n.id, n.rootID, n.parentID)
	}
	return lifecycle.RecordCommit(ctx, tx, events, invs)
}
