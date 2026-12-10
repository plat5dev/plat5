package members

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

// User is a person by their user id: the id user routes carry. The principal
// id behind it never leaves identity.
type User struct {
	ID     string
	Name   *string
	Email  *string
	Status string
	// principalID is the person's principal.
	principalID string
}

const userSelect = `SELECT user_id, name, email, status, id FROM principals WHERE kind = 'user' AND `

func scanUser(row dbx.Scannable) (*User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.principalID); err != nil {
		return nil, err
	}
	return &u, nil
}

// user reads a person by user id, or ErrNotFound.
func (s *Store) user(ctx context.Context, q dbx.Querier, userID string) (*User, error) {
	if !id.Valid(userID) {
		return nil, ErrNotFound
	}
	u, err := scanUser(q.QueryRow(ctx, userSelect+`user_id = $1`, userID))
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return u, err
}

// GetUser is GET /users/{user_id}.
func (s *Store) GetUser(ctx context.Context, userID string) (*User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_user", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	u, err := s.user(ctx, s.pool, userID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	op.OK("ok")
	return u, nil
}

// LookupUser is the person linked to an IdP subject, or nil.
func (s *Store) LookupUser(ctx context.Context, issuer, subject string) (*User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "lookup_user", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	u, err := scanUser(s.pool.QueryRow(ctx, `
		SELECT p.user_id, p.name, p.email, p.status, p.id
		FROM idp_links l JOIN principals p ON p.id = l.principal_id
		WHERE l.issuer = $1 AND l.subject = $2
	`, issuer, subject))
	if dbx.IsNoRows(err) {
		op.OK("none")
		return nil, nil
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return u, nil
}

const maxLookupUserIDs = 100

// LookupUsers returns users whose IDs appear in userIDs (1..100 valid ULIDs,
// deduplicated). Unknown or deleted user IDs are omitted.
func (s *Store) LookupUsers(ctx context.Context, userIDs []string) ([]*User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "lookup_users", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if len(userIDs) == 0 || len(userIDs) > maxLookupUserIDs {
		return nil, op.Expected("invalid", errors.FieldError("user_ids", "Provide between 1 and 100 user IDs."))
	}
	seen := make(map[string]struct{}, len(userIDs))
	unique := make([]string, 0, len(userIDs))
	for _, raw := range userIDs {
		if !id.Valid(raw) {
			return nil, op.Expected("invalid", errors.FieldError("user_ids", "Every user ID must be a valid ULID."))
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		seen[raw] = struct{}{}
		unique = append(unique, raw)
	}
	rows, err := s.pool.Query(ctx, userSelect+`user_id = ANY($1) ORDER BY user_id`, unique)
	if err != nil {
		return nil, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*User, error) { return scanUser(r) })
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return out, nil
}

// MemberUser is the user behind a person's member, removed members included.
// A service account's member, or one whose account was deleted, has none.
func (s *Store) MemberUser(ctx context.Context, memberID string) (*User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_member_user", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if !id.Valid(memberID) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	u, err := scanUser(s.pool.QueryRow(ctx, `
		SELECT p.user_id, p.name, p.email, p.status, p.id
		FROM members m JOIN principals p ON p.id = m.principal_id
		WHERE m.id = $1 AND p.kind = 'user'
	`, memberID))
	if dbx.IsNoRows(err) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return u, nil
}

// SetStatus suspends or reactivates a person. It returns the status before.
func (s *Store) SetStatus(ctx context.Context, userID, status string) (string, *User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "set_user_status", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if status != StatusActive && status != StatusSuspended {
		return "", nil, op.Expected("invalid", errors.FieldError("status", "status must be active or suspended."))
	}
	if !id.Valid(userID) {
		return "", nil, op.Expected("not found", ErrNotFound)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return "", nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	var u User
	var before string
	err = w.tx.QueryRow(ctx, `
		UPDATE principals p SET status = $2, updated_at = CASE WHEN old.status = $2 THEN p.updated_at ELSE $3 END
		FROM (SELECT id, status FROM principals WHERE user_id = $1 AND kind = 'user' FOR UPDATE) old
		WHERE p.id = old.id
		RETURNING p.user_id, p.name, p.email, p.status, p.id, old.status
	`, userID, status, s.now().UTC()).Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.principalID, &before)
	if dbx.IsNoRows(err) {
		return "", nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return "", nil, op.Fail(err)
	}
	if before != status {
		if status == StatusSuspended {
			w.event(lifecycle.UserSuspended(u.ID))
		} else {
			w.event(lifecycle.UserReactivated(u.ID))
		}
		w.invalidate(lifecycle.InvalidateUser(u.ID))
		mRows, err := w.tx.Query(ctx, `SELECT id FROM members WHERE principal_id = $1 AND removed_at IS NULL`, u.principalID)
		if err != nil {
			return "", nil, op.Fail(err)
		}
		memberIDs, err := pgx.CollectRows(mRows, pgx.RowTo[string])
		if err != nil {
			return "", nil, op.Fail(err)
		}
		for _, mid := range memberIDs {
			w.invalidate(lifecycle.InvalidateMember(mid))
		}
		kRows, err := w.tx.Query(ctx, `SELECT id FROM user_api_keys WHERE user_id = $1 AND revoked_at IS NULL`, u.ID)
		if err != nil {
			return "", nil, op.Fail(err)
		}
		keyIDs, err := pgx.CollectRows(kRows, pgx.RowTo[string])
		if err != nil {
			return "", nil, op.Fail(err)
		}
		for _, kid := range keyIDs {
			w.invalidate(lifecycle.InvalidateKey(kid))
		}
		if len(memberIDs) > 0 {
			mkRows, err := w.tx.Query(ctx, `SELECT id FROM member_api_keys WHERE member_id = ANY($1) AND revoked_at IS NULL`, memberIDs)
			if err != nil {
				return "", nil, op.Fail(err)
			}
			mKeyIDs, err := pgx.CollectRows(mkRows, pgx.RowTo[string])
			if err != nil {
				return "", nil, op.Fail(err)
			}
			for _, kid := range mKeyIDs {
				w.invalidate(lifecycle.InvalidateKey(kid))
			}
		}
	}
	if err := w.commit(ctx); err != nil {
		return "", nil, op.Fail(err)
	}
	op.OK("ok")
	return before, &u, nil
}

// SetName sets a person's name, or clears it when name is nil
// (docs/reference/idp.md#a-persons-name). It returns the name before.
func (s *Store) SetName(ctx context.Context, userID string, name *string) (*string, *User, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "set_user_name", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if !id.Valid(userID) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	u, err := scanUser(w.tx.QueryRow(ctx, userSelect+`user_id = $1 FOR UPDATE`, userID))
	switch {
	case dbx.IsNoRows(err):
		return nil, nil, op.Expected("not found", ErrNotFound)
	case err != nil:
		return nil, nil, op.Fail(err)
	}
	if name != nil {
		n, err := normalizeName(*name)
		if err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		name = &n
	}
	before := u.Name
	if _, err := w.tx.Exec(ctx, `
		UPDATE principals SET name = $2, updated_at = CASE WHEN name IS NOT DISTINCT FROM $2 THEN updated_at ELSE $3 END
		WHERE id = $1
	`, u.principalID, name, s.now().UTC()); err != nil {
		return nil, nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	u.Name = name
	op.OK("ok")
	return before, u, nil
}

// removeMembers removes each active member of memberIDs, whose trees the
// caller has locked.
func (s *Store) removeMembers(ctx context.Context, w *write, memberIDs []string) error {
	for _, mid := range memberIDs {
		row, err := s.lockedMember(ctx, w, mid)
		if err != nil {
			return err
		}
		if row.removed {
			continue
		}
		if err := s.removeMember(ctx, w, row, false); err != nil {
			return err
		}
	}
	return nil
}

// DeleteAccount deletes a person (docs/concepts/lifecycle.md#deleting-an-account):
// every member they have is removed, with member.removed per tree, and the
// principal goes with its IdP links and personal keys, with user.deleted.
// Removed member rows stay, with no name. An account already deleted is left
// as it is: changed is false. Returns the account's prior status when changed.
func (s *Store) DeleteAccount(ctx context.Context, userID string) (string, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "delete_account", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		prior, changed, err := s.deleteAccountOnce(ctx, userID)
		if err == nil {
			if changed {
				op.OK("deleted")
			} else {
				op.OK("unchanged")
			}
			return prior, changed, nil
		}
		if dbx.IsDeadlock(err) && attempt+1 < maxAttempts && ctx.Err() == nil {
			continue
		}
		return "", false, op.Fail(err)
	}
	return "", false, nil
}

func (s *Store) deleteAccountOnce(ctx context.Context, userID string) (string, bool, error) {
	w, err := s.begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer w.rollback(ctx)
	u, err := s.user(ctx, w.tx, userID)
	if err == ErrNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	rows, err := w.tx.Query(ctx, `SELECT DISTINCT root_id FROM members WHERE principal_id = $1 AND removed_at IS NULL`, u.principalID)
	if err != nil {
		return "", false, err
	}
	roots, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", false, err
	}
	if err := nodes.LockTrees(ctx, w.tx, roots); err != nil {
		return "", false, err
	}
	rows, err = w.tx.Query(ctx, `
		SELECT id FROM members WHERE principal_id = $1 AND removed_at IS NULL ORDER BY id
	`, u.principalID)
	if err != nil {
		return "", false, err
	}
	memberIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", false, err
	}
	if err := s.removeMembers(ctx, w, memberIDs); err != nil {
		return "", false, err
	}
	// A join into a tree not locked above can still insert a member. Locking
	// the principal waits for any join that already inserted one (its foreign
	// key holds the row), and makes any later join wait and then fail the
	// foreign key once this commits. Members that appeared meanwhile are
	// removed too, with their trees locked.
	var priorStatus string
	if err := w.tx.QueryRow(ctx, `SELECT status FROM principals WHERE id = $1 FOR UPDATE`, u.principalID).Scan(&priorStatus); err != nil {
		if dbx.IsNoRows(err) {
			return "", false, nil
		}
		return "", false, err
	}
	rows, err = w.tx.Query(ctx, `
		SELECT root_id, id FROM members WHERE principal_id = $1 AND removed_at IS NULL ORDER BY id
	`, u.principalID)
	if err != nil {
		return "", false, err
	}
	late, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]string, error) {
		var out [2]string
		err := r.Scan(&out[0], &out[1])
		return out, err
	})
	if err != nil {
		return "", false, err
	}
	if len(late) > 0 {
		lateRoots := make([]string, len(late))
		lateIDs := make([]string, len(late))
		for i, m := range late {
			lateRoots[i], lateIDs[i] = m[0], m[1]
		}
		if err := nodes.LockTrees(ctx, w.tx, lateRoots); err != nil {
			return "", false, err
		}
		if err := s.removeMembers(ctx, w, lateIDs); err != nil {
			return "", false, err
		}
	}
	keyRows, err := w.tx.Query(ctx, `SELECT id FROM user_api_keys WHERE user_id = $1 AND revoked_at IS NULL`, u.ID)
	if err != nil {
		return "", false, err
	}
	keyIDs, err := pgx.CollectRows(keyRows, pgx.RowTo[string])
	if err != nil {
		return "", false, err
	}
	// Clear any frozen display_name on previously-removed member rows before
	// deleting the principal (GDPR erasure: removed member rows stay, with no name).
	if _, err := w.tx.Exec(ctx, `UPDATE members SET removed_name = NULL WHERE principal_id = $1 AND removed_name IS NOT NULL`, u.principalID); err != nil {
		return "", false, err
	}
	tag, err := w.tx.Exec(ctx, `DELETE FROM principals WHERE id = $1`, u.principalID)
	if err != nil {
		return "", false, err
	}
	if tag.RowsAffected() == 0 {
		// A concurrent delete got there first and wrote the events.
		return "", false, nil
	}
	w.event(lifecycle.UserDeleted(u.ID))
	w.invalidate(lifecycle.InvalidateUser(u.ID))
	for _, kid := range keyIDs {
		w.invalidate(lifecycle.InvalidateKey(kid))
	}
	if err := w.commit(ctx); err != nil {
		return "", false, err
	}
	return priorStatus, true, nil
}

// GetUserRateLimitTier returns a user's opaque rate_limit_tier, or nil when unset.
func (s *Store) GetUserRateLimitTier(ctx context.Context, userID string) (*string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_user_rate_limit_tier", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if !id.Valid(userID) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	var tier *string
	err := s.pool.QueryRow(ctx, `SELECT rate_limit_tier FROM principals WHERE kind = 'user' AND user_id = $1`, userID).Scan(&tier)
	if dbx.IsNoRows(err) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return tier, nil
}

// SetUserRateLimitTier sets or clears a user's rate_limit_tier, validating
// non-nil values against the deployment's configured rate-limit tiers.
// Changing the tier invalidates the user and their active personal keys.
func (s *Store) SetUserRateLimitTier(ctx context.Context, snap *feed.Snapshot, userID string, tier *string) (*string, *string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "set_user_rate_limit_tier", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	normalized, err := nodes.ValidateRateLimitTier(snap, tier)
	if err != nil {
		return nil, nil, op.Expected("invalid", err)
	}
	if !id.Valid(userID) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	var principalID string
	var before *string
	err = w.tx.QueryRow(ctx, `SELECT id, rate_limit_tier FROM principals WHERE kind = 'user' AND user_id = $1 FOR UPDATE`, userID).Scan(&principalID, &before)
	if dbx.IsNoRows(err) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if _, err := w.tx.Exec(ctx, `
		UPDATE principals
		SET rate_limit_tier = $2,
		    updated_at = CASE WHEN rate_limit_tier IS NOT DISTINCT FROM $2 THEN updated_at ELSE $3 END
		WHERE id = $1
	`, principalID, normalized, s.now().UTC()); err != nil {
		return nil, nil, op.Fail(err)
	}
	changed := (before == nil) != (normalized == nil) || (before != nil && normalized != nil && *before != *normalized)
	if changed {
		w.invalidate(lifecycle.InvalidateUser(userID))
		kRows, err := w.tx.Query(ctx, `SELECT id FROM user_api_keys WHERE user_id = $1 AND revoked_at IS NULL`, userID)
		if err != nil {
			return nil, nil, op.Fail(err)
		}
		keyIDs, err := pgx.CollectRows(kRows, pgx.RowTo[string])
		if err != nil {
			return nil, nil, op.Fail(err)
		}
		for _, kid := range keyIDs {
			w.invalidate(lifecycle.InvalidateKey(kid))
		}
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return before, normalized, nil
}

// UserMembershipFilter narrows GET /users/{user_id}/memberships.
// Empty Kind matches all root kinds; empty Status matches active and suspended
// memberships; empty RootStatus defaults to active roots.
type UserMembershipFilter struct {
	Kind       string
	Status     string
	RootStatus string
}

// UserMembershipRoot is the root summary returned inside ListUserMemberships.
type UserMembershipRoot struct {
	ID          string
	Kind        string
	Slug        *string
	DisplayName string
	Status      string
}

// UserMembership is one active or suspended tree membership returned by
// GET /users/{user_id}/memberships (Layer A, independent of Layer B permissions).
type UserMembership struct {
	MemberID string
	Status   string
	Root     UserMembershipRoot
}

// ListUserMemberships returns active and/or suspended memberships of userID
// across active (or deleted when filter.RootStatus == "deleted") roots,
// optionally filtered by root kind, membership status, and X-Plat5-Allowed-Roots.
// Paginated by member_id ascending (independent of Layer B permissions).
func (s *Store) ListUserMemberships(ctx context.Context, snap *feed.Snapshot, userID string, filter UserMembershipFilter, limit int, startingAfter string) ([]UserMembership, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_user_memberships", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if filter.Kind != "" && snap != nil {
		k, ok := snap.Kind(filter.Kind)
		if !ok || k.Parent != "" {
			return nil, false, op.Expected("invalid", errors.FieldError("kind", fmt.Sprintf("Unknown root kind %q.", filter.Kind)))
		}
	}
	switch filter.Status {
	case "", StatusActive, StatusSuspended:
	default:
		return nil, false, op.Expected("invalid", errors.FieldError("status", "status must be active or suspended."))
	}
	rootStatus := filter.RootStatus
	if rootStatus == "" {
		rootStatus = nodes.StatusActive
	}
	if rootStatus != nodes.StatusActive && rootStatus != nodes.StatusDeleted {
		return nil, false, op.Expected("invalid", errors.FieldError("root_status", "root_status must be active or deleted."))
	}

	u, err := s.user(ctx, s.pool, userID)
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	credScope := access.CredentialScopeFromContext(ctx)
	if credScope.RootsRestricted && len(credScope.AllowedRoots) == 0 {
		op.OK("ok")
		return []UserMembership{}, false, nil
	}
	allowedRoots := credScope.AllowedRoots
	if allowedRoots == nil {
		allowedRoots = []string{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT m.id,
		       CASE WHEN m.suspended_at IS NOT NULL THEN 'suspended' ELSE 'active' END,
		       n.id, n.kind, n.slug, n.display_name, n.status
		FROM members m
		JOIN nodes n ON n.id = m.root_id
		WHERE m.principal_id = $1
		  AND m.removed_at IS NULL
		  AND n.status = $4
		  AND ($5 = '' OR n.kind = $5)
		  AND ($6 = '' OR ($6 = 'active' AND m.suspended_at IS NULL) OR ($6 = 'suspended' AND m.suspended_at IS NOT NULL))
		  AND (NOT $7 OR m.root_id = ANY($8::text[]))
		  AND m.id > $2
		ORDER BY m.id ASC
		LIMIT $3
	`, u.principalID, startingAfter, limit+1, rootStatus, filter.Kind, filter.Status, credScope.RootsRestricted, allowedRoots)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (UserMembership, error) {
		var item UserMembership
		if err := r.Scan(
			&item.MemberID, &item.Status,
			&item.Root.ID, &item.Root.Kind, &item.Root.Slug, &item.Root.DisplayName, &item.Root.Status,
		); err != nil {
			return UserMembership{}, err
		}
		return item, nil
	})
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, hasMore := dbx.Page(out, limit)
	op.OK("ok")
	return out, hasMore, nil
}
