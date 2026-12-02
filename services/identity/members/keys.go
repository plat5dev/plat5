package members

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
)

const (
	// MaxAllowedCIDRs is the most entries an API key's IP allowlist may hold.
	MaxAllowedCIDRs = 50
	// MaxAllowedPermissions is the most permissions an API key may narrow to.
	MaxAllowedPermissions = 64
	// MaxAllowedRoots is the most root node IDs a personal user API key may allow.
	MaxAllowedRoots = 50
)

var keyPermRe = regexp.MustCompile(`^[a-z0-9:._-]{1,64}$`)

// UserKey is a personal API key belonging to a user across trees (user_api_keys).
type UserKey struct {
	ID                 string
	Name               string
	KeyPrefix          string
	AllowedCIDRs       []string
	AllowedPermissions []string
	AllowedRoots       []string
	ExpiresAt          *time.Time
	CreatedAt          time.Time
	RevokedAt          *time.Time
	// Secret is set once, on create.
	Secret string
}

// UserKeyCreate is what POST /users/{user_id}/keys accepts.
type UserKeyCreate struct {
	Name               string
	AllowedCIDRs       []string
	AllowedPermissions []string
	AllowedRoots       []string
	ExpiresAt          *time.Time
}

// UserKeyPatch is what PATCH /users/{user_id}/keys/{key_id} changes. A nil field is left alone.
type UserKeyPatch struct {
	Name               *string
	AllowedCIDRs       *[]string
	AllowedPermissions *[]string
	AllowedRoots       *[]string
	ExpiresAtSet       bool
	ExpiresAt          *time.Time
}

// MemberKey is an org-scoped API key belonging to a single member (either a
// human user member in member_api_keys or a service account in
// service_account_api_keys).
type MemberKey struct {
	ID                 string
	Name               string
	KeyPrefix          string
	AllowedCIDRs       []string
	AllowedPermissions []string
	ExpiresAt          *time.Time
	CreatedAt          time.Time
	RevokedAt          *time.Time
	// Secret is set once, on create.
	Secret string
}

// MemberKeyCreate is what POST .../members/{member_id}/keys and
// POST .../service-accounts/{id}/keys accept.
type MemberKeyCreate struct {
	Name               string
	AllowedCIDRs       []string
	AllowedPermissions []string
	ExpiresAt          *time.Time
}

// MemberKeyPatch is what PATCH .../keys/{key_id} changes on a member or
// service account key. A nil field is left alone.
type MemberKeyPatch struct {
	Name               *string
	AllowedCIDRs       *[]string
	AllowedPermissions *[]string
	ExpiresAtSet       bool
	ExpiresAt          *time.Time
}

const (
	userKeyColumns   = `id, name, key_prefix, allowed_cidrs, allowed_permissions, allowed_roots, expires_at, created_at, revoked_at`
	memberKeyColumns = `id, name, key_prefix, allowed_cidrs, allowed_permissions, expires_at, created_at, revoked_at`
)

func scanUserKey(row dbx.Scannable) (*UserKey, error) {
	var k UserKey
	if err := row.Scan(&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.AllowedRoots, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt); err != nil {
		return nil, err
	}
	normalizeUserKeySlices(&k)
	return &k, nil
}

func normalizeUserKeySlices(k *UserKey) {
	if k.AllowedCIDRs == nil {
		k.AllowedCIDRs = []string{}
	}
	if k.AllowedPermissions == nil {
		k.AllowedPermissions = []string{}
	}
	if k.AllowedRoots == nil {
		k.AllowedRoots = []string{}
	}
}

func scanMemberKey(row dbx.Scannable) (*MemberKey, error) {
	var k MemberKey
	if err := row.Scan(&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt); err != nil {
		return nil, err
	}
	normalizeMemberKeySlices(&k)
	return &k, nil
}

func normalizeMemberKeySlices(k *MemberKey) {
	if k.AllowedCIDRs == nil {
		k.AllowedCIDRs = []string{}
	}
	if k.AllowedPermissions == nil {
		k.AllowedPermissions = []string{}
	}
}

func normalizeKeyCreateName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return secret.DefaultName, nil
	}
	if utf8.RuneCountInString(name) > secret.MaxNameLen {
		return "", errors.FieldError("name", "Name is too long.")
	}
	return name, nil
}

// normalizeAllowedPermissions validates, deduplicates, and sorts a key's
// allowed permissions. Empty means unrestricted; "*" is rejected so callers
// omit allowed_permissions instead.
func normalizeAllowedPermissions(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > MaxAllowedPermissions {
		return nil, errors.FieldError("allowed_permissions", fmt.Sprintf("At most %d permissions are allowed.", MaxAllowedPermissions))
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "*" {
			return nil, errors.FieldError(fmt.Sprintf("allowed_permissions[%d]", i), "Omit allowed_permissions or send [] for unrestricted access.")
		}
		if !keyPermRe.MatchString(s) {
			return nil, errors.FieldError(fmt.Sprintf("allowed_permissions[%d]", i), "Must be a valid permission name.")
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out, nil
}

// normalizeAllowedRoots validates, deduplicates, and sorts a personal user
// key's root node ID allowlist.
func normalizeAllowedRoots(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > MaxAllowedRoots {
		return nil, errors.FieldError("allowed_roots", fmt.Sprintf("At most %d roots are allowed.", MaxAllowedRoots))
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, entry := range raw {
		s := strings.TrimSpace(entry)
		if !id.Valid(s) {
			return nil, errors.FieldError(fmt.Sprintf("allowed_roots[%d]", i), "Must be a valid node id.")
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out, nil
}

// normalizeAllowedCIDRs parses, canonicalizes, deduplicates, and sorts an
// IP/CIDR allowlist. An empty list means unrestricted.
func normalizeAllowedCIDRs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > MaxAllowedCIDRs {
		return nil, errors.FieldError("allowed_cidrs", fmt.Sprintf("At most %d entries are allowed.", MaxAllowedCIDRs))
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for i, entry := range raw {
		s := strings.TrimSpace(entry)
		var prefix netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || p.Addr().Zone() != "" {
				return nil, errors.FieldError(fmt.Sprintf("allowed_cidrs[%d]", i), "Must be a valid IP address or CIDR block.")
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				prefix = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			} else {
				prefix = p.Masked()
			}
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil || addr.Zone() != "" {
				return nil, errors.FieldError(fmt.Sprintf("allowed_cidrs[%d]", i), "Must be a valid IP address or CIDR block.")
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		canon := prefix.String()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	slices.Sort(out)
	return out, nil
}

// --- Personal user keys (user_api_keys) ---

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
		INSERT INTO user_api_keys (id, user_id, name, key_prefix, key_hash, allowed_cidrs, allowed_permissions, allowed_roots, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING `+userKeyColumns,
		id.New(), userID, name, secret.DisplayPrefix(key, prefix), secret.Hash(key),
		cidrs, perms, allowedRoots, in.ExpiresAt, s.now().UTC()))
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
	if patch.Name == nil && patch.AllowedCIDRs == nil && patch.AllowedPermissions == nil && patch.AllowedRoots == nil && !patch.ExpiresAtSet {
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
	expiresAt := before.ExpiresAt
	if patch.ExpiresAtSet {
		expiresAt = patch.ExpiresAt
	}
	after, err := scanUserKey(w.tx.QueryRow(ctx, `
		UPDATE user_api_keys SET name = $3, allowed_cidrs = $4, allowed_permissions = $5, allowed_roots = $6, expires_at = $7
		WHERE id = $1 AND user_id = $2
		RETURNING `+userKeyColumns, keyID, userID, name, cidrs, perms, allowedRoots, expiresAt))
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if patch.AllowedCIDRs != nil || patch.AllowedPermissions != nil || patch.AllowedRoots != nil || patch.ExpiresAtSet {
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
		RETURNING k.id, k.name, k.key_prefix, k.allowed_cidrs, k.allowed_permissions, k.allowed_roots, k.expires_at, k.created_at, k.revoked_at, old.revoked_at IS NULL
	`, keyID, userID, s.now().UTC()).Scan(
		&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.AllowedRoots, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt, &changed,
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

// --- Scoped key helpers (member_api_keys and service_account_api_keys) ---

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

func (s *Store) validateMemberKeyCreate(in MemberKeyCreate) (string, []string, []string, error) {
	name, err := normalizeKeyCreateName(in.Name)
	if err != nil {
		return "", nil, nil, err
	}
	cidrs, err := normalizeAllowedCIDRs(in.AllowedCIDRs)
	if err != nil {
		return "", nil, nil, err
	}
	perms, err := normalizeAllowedPermissions(in.AllowedPermissions)
	if err != nil {
		return "", nil, nil, err
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(s.now().UTC()) {
		return "", nil, nil, errors.FieldError("expires_at", "Expiry must be in the future.")
	}
	return name, cidrs, perms, nil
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

type validatedMemberKeyPatch struct {
	name  *string
	cidrs []string
	perms []string
	patch MemberKeyPatch
}

func (s *Store) validateMemberKeyPatch(patch MemberKeyPatch) (*validatedMemberKeyPatch, error) {
	if patch.Name == nil && patch.AllowedCIDRs == nil && patch.AllowedPermissions == nil && !patch.ExpiresAtSet {
		return nil, errors.FieldError("", "Nothing to update.")
	}
	v := &validatedMemberKeyPatch{patch: patch}
	if patch.Name != nil {
		n, err := normalizeName(*patch.Name)
		if err != nil {
			return nil, err
		}
		v.name = &n
	}
	if patch.AllowedCIDRs != nil {
		cidrs, err := normalizeAllowedCIDRs(*patch.AllowedCIDRs)
		if err != nil {
			return nil, err
		}
		v.cidrs = cidrs
	}
	if patch.AllowedPermissions != nil {
		perms, err := normalizeAllowedPermissions(*patch.AllowedPermissions)
		if err != nil {
			return nil, err
		}
		v.perms = perms
	}
	if patch.ExpiresAtSet && patch.ExpiresAt != nil && !patch.ExpiresAt.After(s.now().UTC()) {
		return nil, errors.FieldError("expires_at", "Expiry must be in the future.")
	}
	return v, nil
}

func (s *Store) applyScopedKeyPatch(ctx context.Context, w *write, table, memberID, keyID string, v *validatedMemberKeyPatch) (*MemberKey, *MemberKey, error) {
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
// suspended) in rootID, revoked ones included, id ascending. Service accounts
// manage their keys under /service-accounts/{id}/keys and return ErrNotFound here.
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
// unsuspended user member in rootID. Service accounts manage keys under their
// owning node.
func (s *Store) CreateMemberKey(ctx context.Context, rootID, memberID string, in MemberKeyCreate) (*MemberKey, error) {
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
func (s *Store) UpdateMemberKey(ctx context.Context, rootID, memberID, keyID string, patch MemberKeyPatch) (*MemberKey, *MemberKey, error) {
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
	before, after, err := s.applyScopedKeyPatch(ctx, w, "member_api_keys", m.id, keyID, v)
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
// or suspended) in rootID. Service account keys must be revoked under
// /service-accounts/{id}/keys.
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
// unsuspended service account that belongs to nodeID.
func (s *Store) CreateServiceAccountKey(ctx context.Context, nodeID, memberID string, in MemberKeyCreate) (*MemberKey, error) {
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
// service account.
func (s *Store) UpdateServiceAccountKey(ctx context.Context, nodeID, memberID, keyID string, patch MemberKeyPatch) (*MemberKey, *MemberKey, error) {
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
	before, after, err := s.applyScopedKeyPatch(ctx, w, "service_account_api_keys", memberID, keyID, v)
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
