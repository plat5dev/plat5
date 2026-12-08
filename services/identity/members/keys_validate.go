package members

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/internal/secret"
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
	AllowUserScope     bool
	AllowTreeScope     bool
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
	AllowUserScope     *bool
	AllowTreeScope     *bool
	ExpiresAt          *time.Time
}

// UserKeyPatch is what PATCH /users/{user_id}/keys/{key_id} changes. A nil field is left alone.
type UserKeyPatch struct {
	Name               *string
	AllowedCIDRs       *[]string
	AllowedPermissions *[]string
	AllowedRoots       *[]string
	AllowUserScope     *bool
	AllowTreeScope     *bool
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
	userKeyColumns   = `id, name, key_prefix, allowed_cidrs, allowed_permissions, allowed_roots, allow_user_scope, allow_tree_scope, expires_at, created_at, revoked_at`
	memberKeyColumns = `id, name, key_prefix, allowed_cidrs, allowed_permissions, expires_at, created_at, revoked_at`
)

func scanUserKey(row dbx.Scannable) (*UserKey, error) {
	var k UserKey
	if err := row.Scan(&k.ID, &k.Name, &k.KeyPrefix, &k.AllowedCIDRs, &k.AllowedPermissions, &k.AllowedRoots, &k.AllowUserScope, &k.AllowTreeScope, &k.ExpiresAt, &k.CreatedAt, &k.RevokedAt); err != nil {
		return nil, err
	}
	normalizeUserKeySlices(&k)
	return &k, nil
}

func validateUserKeyScopes(allowUserScope, allowTreeScope bool, allowedRoots []string) error {
	if !allowUserScope && !allowTreeScope {
		return errors.FieldError("allow_user_scope", "At least one of allow_user_scope or allow_tree_scope must be true.")
	}
	if !allowTreeScope && len(allowedRoots) > 0 {
		return errors.FieldError("allowed_roots", "allowed_roots cannot be set when allow_tree_scope is false.")
	}
	return nil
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
