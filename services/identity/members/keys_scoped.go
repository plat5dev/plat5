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
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

func (s *Store) listScopedKeys(ctx context.Context, table, memberID string, limit int, startingAfter string) ([]*MemberKey, bool, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+memberKeyColumns+` FROM `+table+` WHERE member_id = $1 AND id > $2 ORDER BY id LIMIT $3
	`, memberID, startingAfter, limit+1)
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*MemberKey, error) { return scanMemberKey(r) })
	if err != nil {
		return nil, false, err
	}
	out, hasMore := dbx.Page(out, limit)
	return out, hasMore, nil
}

func (s *Store) insertScopedKey(ctx context.Context, w *write, table, prefix, memberID, name string, cidrs, perms []string, expiresAt *time.Time) (*MemberKey, error) {
	key, err := secret.Generate(prefix)
	if err != nil {
		return nil, err
	}
	k, err := scanMemberKey(w.tx.QueryRow(ctx, `
		INSERT INTO `+table+` (id, member_id, name, key_prefix, key_hash, allowed_cidrs, allowed_permissions, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING `+memberKeyColumns,
		id.New(), memberID, name, secret.DisplayPrefix(key, prefix), secret.Hash(key),
		cidrs, perms, expiresAt, s.now().UTC()))
	if dbx.IsForeignKeyViolation(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.Secret = key
	return k, nil
}

func (s *Store) applyScopedKeyPatch(
	ctx context.Context,
	w *write,
	table, memberID, keyID string,
	v *validatedMemberKeyPatch,
	beforeCheck func(before *MemberKey, nextPerms []string) error,
) (*MemberKey, *MemberKey, error) {
	if !id.Valid(keyID) {
		return nil, nil, ErrNotFound
	}
	before, err := scanMemberKey(w.tx.QueryRow(ctx, `
		SELECT `+memberKeyColumns+` FROM `+table+` WHERE id = $1 AND member_id = $2 FOR UPDATE
	`, keyID, memberID))
	if dbx.IsNoRows(err) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if before.RevokedAt != nil {
		return nil, nil, errors.KeyRevokedError()
	}
	name := before.Name
	if v.name != nil {
		name = *v.name
	}
	cidrs := before.AllowedCIDRs
	if v.patch.AllowedCIDRs != nil {
		cidrs = v.cidrs
	}
	perms := before.AllowedPermissions
	if v.patch.AllowedPermissions != nil {
		perms = v.perms
	}
	expiresAt := before.ExpiresAt
	if v.patch.ExpiresAtSet {
		expiresAt = v.patch.ExpiresAt
	}
	if beforeCheck != nil {
		if err := beforeCheck(before, perms); err != nil {
			return nil, nil, err
		}
	}
	after, err := scanMemberKey(w.tx.QueryRow(ctx, `
		UPDATE `+table+` SET name = $3, allowed_cidrs = $4, allowed_permissions = $5, expires_at = $6
		WHERE id = $1 AND member_id = $2
		RETURNING `+memberKeyColumns, keyID, memberID, name, cidrs, perms, expiresAt))
	if err != nil {
		return nil, nil, err
	}
	if v.patch.AllowedCIDRs != nil || v.patch.AllowedPermissions != nil || v.patch.ExpiresAtSet {
		w.invalidate(lifecycle.InvalidateKey(keyID))
	}
	return before, after, nil
}

func (s *Store) applyScopedKeyRevoke(ctx context.Context, w *write, table, memberID, keyID string) (*MemberKey, bool, error) {
	if !id.Valid(keyID) {
		return nil, false, ErrNotFound
	}
	var k MemberKey
	var changed bool
	err := w.tx.QueryRow(ctx, `
		UPDATE `+table+` k SET revoked_at = COALESCE(k.revoked_at, $3)
		FROM (SELECT id, revoked_at FROM `+table+` WHERE id = $1 AND member_id = $2 FOR UPDATE) old
		WHERE k.id = old.id
		RETURNING k.id, k.name, k.key_prefix, k.allowed_cidrs, k.allowed_permissions, k.expires_at, k.created_at, k.revoked_at, old.revoked_at IS NULL
	`, keyID, memberID, s.now().UTC()).Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt, &changed,
	)
	if dbx.IsNoRows(err) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	normalizeMemberKeySlices(&k)
	if changed {
		w.invalidate(lifecycle.InvalidateKey(k.ID))
	}
	return &k, changed, nil
}

// --- Human member keys (member_api_keys, strictly user members) ---

// ListMemberKeys returns the keys of a non-removed user member (active or
// suspended) in rootID, revoked ones included, id ascending.
func (s *Store) ListMemberKeys(ctx context.Context, rootID, memberID string, limit int, startingAfter string) ([]*MemberKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_member_keys", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if err := s.checkRoot(ctx, rootID); err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	m, err := s.getMember(ctx, s.pool, memberID)
	if err == nil && (m.RootID != rootID || m.Removed || m.Type != MemberTypeUser) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	out, hasMore, err := s.listScopedKeys(ctx, "member_api_keys", memberID, limit, startingAfter)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	op.OK("ok")
	return out, hasMore, nil
}

// CreateMemberKey mints an org-scoped key ({brand}-mk-1-) for an active,
// unsuspended user member in rootID, enforcing the caller's Layer B ceiling.
func (s *Store) CreateMemberKey(ctx context.Context, snap *feed.Snapshot, rootID, memberID string, in MemberKeyCreate) (*MemberKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_member_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	name, cidrs, perms, err := s.validateMemberKeyCreate(in)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	if err := nodes.Writable(root); err != nil {
		return nil, op.Reject(err)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && (m.rootID != root.ID || m.removed || m.memberType != MemberTypeUser) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if m.suspended {
		return nil, op.Expected("suspended", errors.FieldError("member_id", "A suspended member's keys can't be created."))
	}
	if err := access.CheckMemberBindingsCeilingTx(ctx, w.tx, snap, root.ID, m.id, perms, access.CallerFromContext(ctx), s.now().UTC()); err != nil {
		return nil, op.Expected("forbidden", err)
	}
	k, err := s.insertScopedKey(ctx, w, "member_api_keys", secret.MemberKeyPrefix(s.brand), m.id, name, cidrs, perms, in.ExpiresAt)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("created")
	return k, nil
}

// UpdateMemberKey changes a live member key's name, IP allowlist, allowed
// permissions, and/or expiry for an active, unsuspended user member in rootID.
func (s *Store) UpdateMemberKey(ctx context.Context, snap *feed.Snapshot, rootID, memberID, keyID string, patch MemberKeyPatch) (*MemberKey, *MemberKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "update_member_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	v, err := s.validateMemberKeyPatch(patch)
	if err != nil {
		return nil, nil, op.Expected("invalid", err)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return nil, nil, op.Reject(err, nodes.ErrNotFound)
	}
	if err := nodes.Writable(root); err != nil {
		return nil, nil, op.Reject(err)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && (m.rootID != root.ID || m.removed || m.memberType != MemberTypeUser) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if m.suspended {
		return nil, nil, op.Expected("suspended", errors.FieldError("member_id", "A suspended member's keys can't be updated."))
	}
	caller := access.CallerFromContext(ctx)
	before, after, err := s.applyScopedKeyPatch(ctx, w, "member_api_keys", m.id, keyID, v, func(_ *MemberKey, nextPerms []string) error {
		return access.CheckMemberBindingsCeilingTx(ctx, w.tx, snap, root.ID, m.id, nextPerms, caller, s.now().UTC())
	})
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return before, after, nil
}

// RevokeMemberKey revokes a key belonging to a non-removed user member (active
// or suspended) in rootID.
func (s *Store) RevokeMemberKey(ctx context.Context, rootID, memberID, keyID string) (*MemberKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "revoke_member_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	w, err := s.begin(ctx)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	if err := nodes.Writable(root); err != nil {
		return nil, false, op.Reject(err)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && (m.rootID != root.ID || m.removed || m.memberType != MemberTypeUser) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	k, changed, err := s.applyScopedKeyRevoke(ctx, w, "member_api_keys", m.id, keyID)
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, false, op.Fail(err)
	}
	op.OK("ok")
	return k, changed, nil
}

// --- Service account keys (service_account_api_keys, node-scoped) ---

// ListServiceAccountKeys returns a service account's keys, revoked ones
// included, id ascending.
func (s *Store) ListServiceAccountKeys(ctx context.Context, nodeID, memberID string, limit int, startingAfter string) ([]*MemberKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_service_account_keys", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if _, _, err := s.serviceAccount(ctx, s.pool, nodeID, memberID); err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	out, hasMore, err := s.listScopedKeys(ctx, "service_account_api_keys", memberID, limit, startingAfter)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	op.OK("ok")
	return out, hasMore, nil
}

// CreateServiceAccountKey mints a key ({brand}-sa-1-) for an active,
// unsuspended service account that belongs to nodeID, enforcing the caller's
// Layer B permission ceiling (S-3).
func (s *Store) CreateServiceAccountKey(ctx context.Context, snap *feed.Snapshot, nodeID, memberID string, in MemberKeyCreate) (*MemberKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_service_account_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	name, cidrs, perms, err := s.validateMemberKeyCreate(in)
	if err != nil {
		return nil, op.Expected("invalid", err)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.nodes.LockedWritable(ctx, w.tx, nodeID); err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	if _, _, err := s.serviceAccount(ctx, w.tx, nodeID, memberID); err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && m.removed {
		err = ErrNotFound
	}
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if m.suspended {
		return nil, op.Expected("suspended", errors.FieldError("member_id", "A suspended member's keys can't be created."))
	}
	if err := access.CheckMemberBindingsCeilingTx(ctx, w.tx, snap, nodeID, memberID, perms, access.CallerFromContext(ctx), s.now().UTC()); err != nil {
		return nil, op.Expected("forbidden", err)
	}
	k, err := s.insertScopedKey(ctx, w, "service_account_api_keys", secret.ServiceAccountKeyPrefix(s.brand), memberID, name, cidrs, perms, in.ExpiresAt)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("created")
	return k, nil
}

// UpdateServiceAccountKey changes a live service account key's name, IP
// allowlist, allowed permissions, and/or expiry for an active, unsuspended
// service account, enforcing the caller's Layer B permission ceiling (S-3).
func (s *Store) UpdateServiceAccountKey(ctx context.Context, snap *feed.Snapshot, nodeID, memberID, keyID string, patch MemberKeyPatch) (*MemberKey, *MemberKey, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "update_service_account_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	v, err := s.validateMemberKeyPatch(patch)
	if err != nil {
		return nil, nil, op.Expected("invalid", err)
	}
	w, err := s.begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.nodes.LockedWritable(ctx, w.tx, nodeID); err != nil {
		return nil, nil, op.Reject(err, nodes.ErrNotFound)
	}
	if _, _, err := s.serviceAccount(ctx, w.tx, nodeID, memberID); err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && m.removed {
		err = ErrNotFound
	}
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if m.suspended {
		return nil, nil, op.Expected("suspended", errors.FieldError("member_id", "A suspended member's keys can't be updated."))
	}
	caller := access.CallerFromContext(ctx)
	before, after, err := s.applyScopedKeyPatch(ctx, w, "service_account_api_keys", memberID, keyID, v, func(_ *MemberKey, nextPerms []string) error {
		return access.CheckMemberBindingsCeilingTx(ctx, w.tx, snap, nodeID, memberID, nextPerms, caller, s.now().UTC())
	})
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("ok")
	return before, after, nil
}

// RevokeServiceAccountKey revokes one of a service account's keys.
func (s *Store) RevokeServiceAccountKey(ctx context.Context, nodeID, memberID, keyID string) (*MemberKey, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "revoke_service_account_key", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	w, err := s.begin(ctx)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	defer w.rollback(ctx)
	if _, err := s.nodes.LockedWritable(ctx, w.tx, nodeID); err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	if _, _, err := s.serviceAccount(ctx, w.tx, nodeID, memberID); err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	k, changed, err := s.applyScopedKeyRevoke(ctx, w, "service_account_api_keys", memberID, keyID)
	if err != nil {
		return nil, false, op.Reject(err, ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return nil, false, op.Fail(err)
	}
	op.OK("ok")
	return k, changed, nil
}
