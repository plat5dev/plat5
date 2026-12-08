package members

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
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
	"github.com/plat5dev/plat5/identity/rbac"
)

const (
	InviteActive   = "active"
	InviteRedeemed = "redeemed"
	InviteRevoked  = "revoked"
	InviteExpired  = "expired"

	minInviteExpiry = 60 * time.Second
	maxInviteExpiry = 30 * 24 * time.Hour
	// Aligned with gateway MAX_NAMED_NODES (32): [root.ID, grants...] <= 32.
	maxInviteGrants = 31
)

// DefaultInviteExpiry is how long a token works when expires_in is omitted.
const DefaultInviteExpiry = 7 * 24 * time.Hour

// Grant is a binding below the root that an invite makes on redeem.
type Grant struct {
	NodeID string `json:"node_id"`
	Role   string `json:"role"`
}

// Invite is a root-level join token.
type Invite struct {
	ID          string
	RootID      string
	Email       *string
	Role        *string
	Grants      []Grant
	MaxUses     *int // nil: unlimited
	UseCount    int
	Status      string
	ExpiresAt   time.Time
	TokenPrefix string
	CreatedAt   time.Time
	// Token is set once, on create.
	Token string
}

const inviteColumns = `id, root_id, email, role, grants, max_uses, use_count, status, expires_at, token_prefix, created_at`

// scanInvite reads an invite, with an active one past its expiry read as
// expired: the sweeper writes that later.
func (s *Store) scanInvite(row dbx.Scannable) (*Invite, error) {
	var inv Invite
	var grants []byte
	if err := row.Scan(&inv.ID, &inv.RootID, &inv.Email, &inv.Role, &grants, &inv.MaxUses, &inv.UseCount,
		&inv.Status, &inv.ExpiresAt, &inv.TokenPrefix, &inv.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(grants, &inv.Grants); err != nil {
		return nil, err
	}
	if inv.Grants == nil {
		inv.Grants = []Grant{}
	}
	if inv.Status == InviteActive && !inv.ExpiresAt.After(s.now()) {
		inv.Status = InviteExpired
	}
	return &inv, nil
}

// InviteInput is POST /nodes/{root_id}/invites, read.
type InviteInput struct {
	Email     *string
	Role      string
	Grants    []Grant
	MaxUses   *int // nil: unlimited
	ExpiresIn time.Duration
}

func normalizeInviteEmail(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	s := strings.ToLower(strings.TrimSpace(*raw))
	if s == "" || len(s) > 254 {
		return nil, errors.FieldError("email", "Must be a valid email address.")
	}
	at := strings.IndexByte(s, '@')
	if at <= 0 || at == len(s)-1 || strings.LastIndexByte(s, '@') != at {
		return nil, errors.FieldError("email", "Must be a valid email address.")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return nil, errors.FieldError("email", "Must be a valid email address.")
		}
	}
	return &s, nil
}

// CreateInvite makes a root-level invite. Non-root nodes return nodes.ErrNotFound.
// Role and grants are optional in role-managed modes (omitting both creates a
// Layer A membership-only invite) and forbidden when Plat5 does not manage roles.
func (s *Store) CreateInvite(ctx context.Context, snap *feed.Snapshot, rootID string, in InviteInput) (*Invite, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_invite", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if in.ExpiresIn < minInviteExpiry || in.ExpiresIn > maxInviteExpiry {
		return nil, op.Expected("invalid", ExpiresInError())
	}
	if in.MaxUses != nil && *in.MaxUses < 1 {
		return nil, op.Expected("invalid", MaxUsesError())
	}
	email, err := normalizeInviteEmail(in.Email)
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

	roleStr := strings.TrimSpace(in.Role)
	var role *string
	var grants []Grant
	if !snap.ManagesRoles() {
		if roleStr != "" {
			return nil, op.Expected("invalid", errors.FieldError("role", "Roles are managed by the external authorizer."))
		}
		if len(in.Grants) > 0 {
			return nil, op.Expected("invalid", errors.FieldError("grants", "Grants are managed by the external authorizer."))
		}
		grants = []Grant{}
	} else {
		if roleStr != "" {
			if err := rbac.CheckRoleTx(ctx, w.tx, snap, root.ID, roleStr, root.Kind, "role"); err != nil {
				return nil, op.Expected("invalid", err)
			}
			role = &roleStr
		}
		grants, err = s.checkGrants(ctx, w, snap, root, in.Grants)
		if err != nil {
			return nil, op.Reject(err)
		}
		if caller := access.CallerFromContext(ctx); caller.Active() && !snap.ExternalAuthz() {
			perNode := map[string][]string{}
			if role != nil {
				perms, err := access.RolePermissionsTx(ctx, w.tx, snap, root.ID, *role)
				if err != nil {
					return nil, op.Fail(err)
				}
				perNode[root.ID] = append(perNode[root.ID], perms...)
			}
			for _, g := range grants {
				perms, err := access.RolePermissionsTx(ctx, w.tx, snap, root.ID, g.Role)
				if err != nil {
					return nil, op.Fail(err)
				}
				perNode[g.NodeID] = append(perNode[g.NodeID], perms...)
			}
			if err := access.CheckNodePermissionMapTx(ctx, w.tx, snap, perNode, caller, s.now().UTC()); err != nil {
				return nil, op.Expected("forbidden", err)
			}
		}
	}
	grantsJSON, err := json.Marshal(grants)
	if err != nil {
		return nil, op.Fail(err)
	}

	prefix := secret.InvitePrefix(s.brand)
	token, err := secret.Generate(prefix)
	if err != nil {
		return nil, op.Fail(err)
	}
	now := s.now().UTC()
	inv, err := s.scanInvite(w.tx.QueryRow(ctx, `
		INSERT INTO invites (id, root_id, email, role, grants, token_hash, token_prefix, status, max_uses, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, $10)
		RETURNING `+inviteColumns,
		id.New(), root.ID, email, role, grantsJSON, secret.Hash(token),
		secret.DisplayPrefix(token, prefix), in.MaxUses, now.Add(in.ExpiresIn), now))
	if err != nil {
		return nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	inv.Token = token
	op.OK("created")
	return inv, nil
}

// ExpiresInError is the 422 for an expires_in out of range or unreadable.
func ExpiresInError() error {
	return errors.FieldError("expires_in", "Expiry must be between 60 seconds and 30 days.")
}

// MaxUsesError is the 422 for a max_uses that's neither a positive whole
// number nor null.
func MaxUsesError() error {
	return errors.FieldError("max_uses", "Max uses must be a number of at least 1, or null for unlimited.")
}

// checkGrants checks an invite's grants: at most maxInviteGrants, each on a
// distinct live node below root, with a role bindable there.
func (s *Store) checkGrants(ctx context.Context, w *write, snap *feed.Snapshot, root *nodes.Node, in []Grant) ([]Grant, error) {
	out := []Grant{}
	if len(in) == 0 {
		return out, nil
	}
	if len(in) > maxInviteGrants {
		return nil, errors.FieldError("grants", fmt.Sprintf("At most %d grants are allowed.", maxInviteGrants))
	}
	seen := map[string]bool{}
	for i, g := range in {
		field := fmt.Sprintf("grants[%d]", i)
		if !id.Valid(g.NodeID) {
			return nil, errors.FieldError(field+".node_id", "Must be a valid node id.")
		}
		if seen[g.NodeID] {
			return nil, errors.FieldError(field+".node_id", "Duplicate node_id in grants.")
		}
		var kind string
		err := w.tx.QueryRow(ctx, `
			SELECT kind FROM nodes WHERE id = $1 AND root_id = $2 AND id <> $2 AND status = 'active'
		`, g.NodeID, root.ID).Scan(&kind)
		if dbx.IsNoRows(err) {
			return nil, errors.FieldError(field+".node_id", "Must name an active node below this root.")
		}
		if err != nil {
			return nil, err
		}
		seen[g.NodeID] = true
		if err := rbac.CheckRoleTx(ctx, w.tx, snap, root.ID, g.Role, kind, field+".role"); err != nil {
			return nil, err
		}
		out = append(out, Grant{NodeID: g.NodeID, Role: g.Role})
	}
	return out, nil
}

// ListInvites is the invites on a root, id ascending. Non-roots return nodes.ErrNotFound.
func (s *Store) ListInvites(ctx context.Context, rootID string, limit int, startingAfter string) ([]*Invite, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_invites", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if err := s.checkRoot(ctx, rootID); err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+inviteColumns+` FROM invites WHERE root_id = $1 AND id > $2 ORDER BY id LIMIT $3
	`, rootID, startingAfter, limit+1)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Invite, error) { return s.scanInvite(r) })
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, hasMore := dbx.Page(out, limit)
	op.OK("ok")
	return out, hasMore, nil
}

// RevokeInvite revokes an active root invite. Any other is left as it is:
// changed is false. Non-roots return nodes.ErrNotFound.
func (s *Store) RevokeInvite(ctx context.Context, rootID, inviteID string) (bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "revoke_invite", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	w, err := s.begin(ctx)
	if err != nil {
		return false, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return false, op.Reject(err, nodes.ErrNotFound)
	}
	if err := nodes.Writable(root); err != nil {
		return false, op.Reject(err)
	}
	if !id.Valid(inviteID) {
		return false, op.Expected("not found", ErrNotFound)
	}
	var exists, changed bool
	err = w.tx.QueryRow(ctx, `
		WITH target AS (SELECT id FROM invites WHERE id = $1 AND root_id = $2),
		     revoked AS (
		         UPDATE invites SET status = 'revoked'
		         WHERE id IN (SELECT id FROM target) AND status = 'active' AND expires_at > $3
		         RETURNING id)
		SELECT EXISTS (SELECT 1 FROM target), EXISTS (SELECT 1 FROM revoked)
	`, inviteID, root.ID, s.now().UTC()).Scan(&exists, &changed)
	if err != nil {
		return false, op.Fail(err)
	}
	if !exists {
		return false, op.Expected("not found", ErrNotFound)
	}
	if err := w.commit(ctx); err != nil {
		return false, op.Fail(err)
	}
	op.OK("ok")
	return changed, nil
}

// ExpireInvites marks active invites past their expiry expired. Reads already
// show them so; this writes it down. It returns how many it marked.
func (s *Store) ExpireInvites(ctx context.Context) (int, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "expire_invites", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	var (
		rowsAffected int64
		err          error
	)
	if s.customClock {
		tag, execErr := s.pool.Exec(ctx, `UPDATE invites SET status = 'expired' WHERE status = 'active' AND expires_at <= $1`, s.now().UTC())
		rowsAffected, err = tag.RowsAffected(), execErr
	} else {
		tag, execErr := s.pool.Exec(ctx, `UPDATE invites SET status = 'expired' WHERE status = 'active' AND expires_at <= now()`)
		rowsAffected, err = tag.RowsAffected(), execErr
	}
	if err != nil {
		return 0, op.Fail(err)
	}
	op.OK("ok")
	return int(rowsAffected), nil
}

// Redeemed is what a redeem did: the member in the invite's tree, and the
// root node it was for. Binding is the binding made at the root, nil when none
// was made.
type Redeemed struct {
	MemberID      string
	Node          *nodes.Node
	MemberCreated bool
	Binding       *rbac.Binding
	GrantBindings []*rbac.Binding
}

// Redeem uses a root invite for a user. Creates the member if not present in
// the tree, and in built-in RBAC mode binds the invite's root role (if set)
// and each grant on a live child node where the member does not yet hold an
// unexpired binding for that (node, role). A redeem that creates a member or
// binds anything is a use; one that changes nothing does not consume a use.
func (s *Store) Redeem(ctx context.Context, snap *feed.Snapshot, userID, token string) (*Redeemed, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "redeem_invite", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	credScope := access.CredentialScopeFromContext(ctx)
	if credScope.RootsRestricted && len(credScope.AllowedRoots) == 0 {
		return nil, op.Expected("forbidden", ErrForbidden)
	}

	u, err := s.user(ctx, s.pool, userID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if u.Status != StatusActive {
		return nil, op.Expected("suspended user", errors.InviteNotRedeemableError("This account is suspended.", "user_suspended"))
	}
	if !secret.Parse(secret.InvitePrefix(s.brand), token) {
		return nil, op.Expected("unknown token", errors.NotFoundError("invite", nil))
	}
	hash := secret.Hash(token)
	var rootID string
	err = s.pool.QueryRow(ctx, `SELECT root_id FROM invites WHERE token_hash = $1`, hash).Scan(&rootID)
	if dbx.IsNoRows(err) {
		return nil, op.Expected("unknown token", errors.NotFoundError("invite", nil))
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if !credScope.AllowsRoot(rootID) {
		return nil, op.Expected("forbidden", ErrForbidden)
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.nodes.LockedNode(ctx, w.tx, rootID)
	if err != nil {
		return nil, op.Fail(err)
	}
	inv, err := s.scanInvite(w.tx.QueryRow(ctx, `SELECT `+inviteColumns+` FROM invites WHERE token_hash = $1 FOR UPDATE`, hash))
	if dbx.IsNoRows(err) {
		return nil, op.Expected("unknown token", errors.NotFoundError("invite", nil)) // purged meanwhile
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if inv.Status != InviteActive {
		return nil, op.Expected("unusable", inviteUnusable(inv.Status))
	}
	if root.Status != nodes.StatusActive {
		return nil, op.Expected("node deleted", errors.InviteNotRedeemableError(
			fmt.Sprintf("This invite's %s was deleted.", root.Kind), "node_deleted"))
	}

	// Re-check principal status and verified email inside the transaction to
	// prevent TOCTOU if the user was suspended, updated, or deleted concurrently.
	var principalStatus string
	var principalEmail *string
	err = w.tx.QueryRow(ctx, `SELECT status, email FROM principals WHERE id = $1 FOR SHARE`, u.principalID).Scan(&principalStatus, &principalEmail)
	if dbx.IsNoRows(err) {
		return nil, op.Expected("account deleted", ErrNotFound)
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if principalStatus != StatusActive {
		return nil, op.Expected("suspended user", errors.InviteNotRedeemableError("This account is suspended.", "user_suspended"))
	}
	if inv.Email != nil {
		if principalEmail == nil || !strings.EqualFold(*principalEmail, *inv.Email) {
			return nil, op.Expected("email mismatch", errors.InviteEmailMismatchError())
		}
	}

	// Re-validate invite role and live grant roles against current config and
	// custom_roles before mutating membership so stale/removed roles fail cleanly.
	var liveGrants []Grant
	if snap.ManagesRoles() {
		if inv.Role != nil && *inv.Role != "" {
			if err := rbac.CheckRoleTx(ctx, w.tx, snap, root.ID, *inv.Role, root.Kind, "role"); err != nil {
				if _, isAPI := err.(*errors.ApiError); isAPI {
					return nil, op.Expected("role invalid", errors.InviteNotRedeemableError(
						"This invite references a role that is no longer valid.", "role_invalid"))
				}
				return nil, op.Fail(err)
			}
		}
		for _, g := range inv.Grants {
			var childKind string
			err := w.tx.QueryRow(ctx, `
				SELECT kind FROM nodes WHERE id = $1 AND root_id = $2 AND status = 'active'
			`, g.NodeID, root.ID).Scan(&childKind)
			if dbx.IsNoRows(err) {
				continue
			}
			if err != nil {
				return nil, op.Fail(err)
			}
			if err := rbac.CheckRoleTx(ctx, w.tx, snap, root.ID, g.Role, childKind, "role"); err != nil {
				if _, isAPI := err.(*errors.ApiError); isAPI {
					return nil, op.Expected("role invalid", errors.InviteNotRedeemableError(
						"This invite references a role that is no longer valid.", "role_invalid"))
				}
				return nil, op.Fail(err)
			}
			liveGrants = append(liveGrants, g)
		}
		if (inv.Role == nil || *inv.Role == "") && len(inv.Grants) > 0 && len(liveGrants) == 0 {
			return nil, op.Expected("targets deleted", errors.InviteNotRedeemableError(
				"All target nodes for this invite have been deleted.", "targets_deleted"))
		}
	}

	out := &Redeemed{Node: root}
	var memberSuspended bool
	err = w.tx.QueryRow(ctx, `
		SELECT id, suspended_at IS NOT NULL FROM members WHERE principal_id = $1 AND root_id = $2 AND removed_at IS NULL
	`, u.principalID, root.ID).Scan(&out.MemberID, &memberSuspended)
	if err != nil && !dbx.IsNoRows(err) {
		return nil, op.Fail(err)
	}
	if memberSuspended {
		return nil, op.Expected("suspended member", errors.InviteNotRedeemableError("This member is suspended.", "member_suspended"))
	}
	if out.MemberID == "" {
		out.MemberID, err = s.insertMember(ctx, w, u.principalID, MemberTypeUser, root.ID)
		if err == errPrincipalGone {
			return nil, op.Expected("account deleted", ErrNotFound)
		}
		if err != nil {
			return nil, op.Fail(err)
		}
		out.MemberCreated = true
		w.invalidate(lifecycle.InvalidateUser(u.ID))
	}

	var granted bool
	if snap.ManagesRoles() {
		now := s.now().UTC()
		if inv.Role != nil && *inv.Role != "" {
			if out.Binding, err = rbac.BindIfNotHeldTx(ctx, w.tx, out.MemberID, root.ID, *inv.Role, now); err != nil {
				return nil, op.Fail(err)
			}
			if out.Binding != nil {
				w.invalidate(lifecycle.InvalidateMember(out.MemberID))
			}
		}
		for _, g := range liveGrants {
			b, err := rbac.BindIfNotHeldTx(ctx, w.tx, out.MemberID, g.NodeID, g.Role, now)
			if err != nil {
				return nil, op.Fail(err)
			}
			if b != nil {
				granted = true
				out.GrantBindings = append(out.GrantBindings, b)
			}
		}
		if granted {
			w.invalidate(lifecycle.InvalidateMember(out.MemberID))
		}
	}
	if !out.MemberCreated && out.Binding == nil && !granted {
		if err := w.commit(ctx); err != nil {
			return nil, op.Fail(err)
		}
		op.OK("unchanged")
		return out, nil
	}
	if _, err := w.tx.Exec(ctx, `
		UPDATE invites SET use_count = use_count + 1,
		       status = CASE WHEN max_uses IS NOT NULL AND use_count + 1 >= max_uses THEN 'redeemed' ELSE status END
		WHERE id = $1
	`, inv.ID); err != nil {
		return nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("redeemed")
	return out, nil
}

func inviteUnusable(status string) error {
	msg := map[string]string{
		InviteRedeemed: "This invite has already been used.",
		InviteRevoked:  "This invite is no longer valid.",
		InviteExpired:  "This invite has expired.",
	}[status]
	return errors.InviteNotRedeemableError(msg, status)
}
