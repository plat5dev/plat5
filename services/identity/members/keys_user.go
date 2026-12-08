package members

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/lifecycle"
)

// ListUserKeys returns a user's personal keys, revoked ones included, id ascending.
func (s *Store) ListUserKeys(ctx context.Context, userID string, limit int, startingAfter string) ([]*UserKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_user_keys", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if _, err := s.user(ctx, s.pool, userID); err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+userKeyColumns+` FROM user_api_keys WHERE user_id = $1 AND id > $2 ORDER BY id LIMIT $3
	`, userID, startingAfter, limit+1)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*UserKey, error) { return scanUserKey(r) })
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, hasMore := dbx.Page(out, limit)
	op.OK("ok")
	return out, hasMore, nil
}

// CreateUserKey mints a personal key for a user. The secret is returned once
// and stored only as its hash.
func (s *Store) CreateUserKey(ctx context.Context, userID string, in UserKeyCreate) (*UserKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_user_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	name, err := normalizeKeyCreateName(in.Name)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	cidrs, err := normalizeAllowedCIDRs(in.AllowedCIDRs)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	perms, err := normalizeAllowedPermissions(in.AllowedPermissions)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	allowedRoots, err := normalizeAllowedRoots(in.AllowedRoots)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	allowUserScope := true
	if in.AllowUserScope != nil {
		allowUserScope = *in.AllowUserScope
	}
	allowTreeScope := true
	if in.AllowTreeScope != nil {
		allowTreeScope = *in.AllowTreeScope
	}
	if err := validateUserKeyScopes(allowUserScope, allowTreeScope, allowedRoots); err != nil {
		return nil, op.Expected("invalid", err)
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(s.now().UTC()) {
		return nil, op.Expected("invalid", errors.FieldError("expires_at", "Expiry must be in the future."))
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.user(ctx, w.tx, userID); err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	prefix := secret.UserKeyPrefix(s.brand)
	key, err := secret.Generate(prefix)
	if err != nil {
		return nil, op.Fail(err)
	}
	k, err := scanUserKey(w.tx.QueryRow(ctx, `
		INSERT INTO user_api_keys (id, user_id, name, key_prefix, key_hash, allowed_cidrs, allowed_permissions, allowed_roots, allow_user_scope, allow_tree_scope, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING `+userKeyColumns,
		id.New(), userID, name, secret.DisplayPrefix(key, prefix), secret.Hash(key),
		cidrs, perms, allowedRoots, allowUserScope, allowTreeScope, in.ExpiresAt, s.now().UTC()))
	if dbx.IsForeignKeyViolation(err) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	k.Secret = key
	op.OK("created")
	return k, nil
}

// UpdateUserKey changes a live personal key's name, IP allowlist, allowed
// permissions, allowed roots, and/or expiry. Editing a revoked key returns 409 KEY_REVOKED.
func (s *Store) UpdateUserKey(ctx context.Context, userID, keyID string, patch UserKeyPatch) (*UserKey, *UserKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "update_user_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if patch.Name == nil && patch.AllowedCIDRs == nil && patch.AllowedPermissions == nil && patch.AllowedRoots == nil && patch.AllowUserScope == nil && patch.AllowTreeScope == nil && !patch.ExpiresAtSet {
		return nil, nil, op.Expected("invalid", errors.FieldError("", "Nothing to update."))
	}
	var newName *string
	if patch.Name != nil {
		n, err := normalizeName(*patch.Name)
		if err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		newName = &n
	}
	var newCIDRs []string
	if patch.AllowedCIDRs != nil {
		cidrs, err := normalizeAllowedCIDRs(*patch.AllowedCIDRs)
		if err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		newCIDRs = cidrs
	}
	var newPerms []string
	if patch.AllowedPermissions != nil {
		perms, err := normalizeAllowedPermissions(*patch.AllowedPermissions)
		if err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		newPerms = perms
	}
	var newAllowedRoots []string
	if patch.AllowedRoots != nil {
		roots, err := normalizeAllowedRoots(*patch.AllowedRoots)
		if err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		newAllowedRoots = roots
	}
	if patch.ExpiresAtSet && patch.ExpiresAt != nil && !patch.ExpiresAt.After(s.now().UTC()) {
		return nil, nil, op.Expected("invalid", errors.FieldError("expires_at", "Expiry must be in the future."))
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.user(ctx, w.tx, userID); err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if !id.Valid(keyID) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	before, err := scanUserKey(w.tx.QueryRow(ctx, `
		SELECT `+userKeyColumns+` FROM user_api_keys WHERE id = $1 AND user_id = $2 FOR UPDATE
	`, keyID, userID))
	if dbx.IsNoRows(err) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if before.RevokedAt != nil {
		return nil, nil, op.Expected("revoked", errors.KeyRevokedError())
	}
	name := before.Name
	if newName != nil {
		name = *newName
	}
	cidrs := before.AllowedCIDRs
	if patch.AllowedCIDRs != nil {
		cidrs = newCIDRs
	}
	perms := before.AllowedPermissions
	if patch.AllowedPermissions != nil {
		perms = newPerms
	}
	allowedRoots := before.AllowedRoots
	if patch.AllowedRoots != nil {
		allowedRoots = newAllowedRoots
	}
	allowUserScope := before.AllowUserScope
	if patch.AllowUserScope != nil {
		allowUserScope = *patch.AllowUserScope
	}
	allowTreeScope := before.AllowTreeScope
	if patch.AllowTreeScope != nil {
		allowTreeScope = *patch.AllowTreeScope
	}
	if err := validateUserKeyScopes(allowUserScope, allowTreeScope, allowedRoots); err != nil {
		return nil, nil, op.Expected("invalid", err)
	}
	expiresAt := before.ExpiresAt
	if patch.ExpiresAtSet {
		expiresAt = patch.ExpiresAt
	}
	after, err := scanUserKey(w.tx.QueryRow(ctx, `
		UPDATE user_api_keys SET name = $3, allowed_cidrs = $4, allowed_permissions = $5, allowed_roots = $6, allow_user_scope = $7, allow_tree_scope = $8, expires_at = $9
		WHERE id = $1 AND user_id = $2
		RETURNING `+userKeyColumns, keyID, userID, name, cidrs, perms, allowedRoots, allowUserScope, allowTreeScope, expiresAt))
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if patch.AllowedCIDRs != nil || patch.AllowedPermissions != nil || patch.AllowedRoots != nil || patch.AllowUserScope != nil || patch.AllowTreeScope != nil || patch.ExpiresAtSet {
		w.invalidate(lifecycle.InvalidateKey(keyID))
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return before, after, nil
}

// RevokeUserKey revokes one of a user's personal keys. Revoking a revoked key
// changes nothing: changed is false.
func (s *Store) RevokeUserKey(ctx context.Context, userID, keyID string) (*UserKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "revoke_user_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	w, err := s.begin(ctx)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.user(ctx, w.tx, userID); err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	if !id.Valid(keyID) {
		return nil, false, op.Expected("not found", ErrNotFound)
	}
	var k UserKey
	var changed bool
	err = w.tx.QueryRow(ctx, `
		UPDATE user_api_keys k SET revoked_at = COALESCE(k.revoked_at, $3)
		FROM (SELECT id, revoked_at FROM user_api_keys WHERE id = $1 AND user_id = $2 FOR UPDATE) old
		WHERE k.id = old.id
		RETURNING k.id, k.name, k.key_prefix, k.allowed_cidrs, k.allowed_permissions, k.allowed_roots, k.allow_user_scope, k.allow_tree_scope, k.expires_at, k.created_at, k.revoked_at, old.revoked_at IS NULL
	`, keyID, userID, s.now().UTC()).Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.AllowedRoots, &k.AllowUserScope, &k.AllowTreeScope, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt, &changed,
	)
	if dbx.IsNoRows(err) {
		return nil, false, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, false, op.Fail(err)
	}
	normalizeUserKeySlices(&k)
	if changed {
		w.invalidate(lifecycle.InvalidateKey(k.ID))
	}
	if err := w.commit(ctx); err != nil {
		return nil, false, op.Fail(err)
	}
	op.OK("ok")
	return &k, changed, nil
}
