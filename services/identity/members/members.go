package members

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// Member is one user's or service account's presence in one root tree.
type Member struct {
	ID        string
	RootID    string
	Type      string // "user" or "service_account"
	Name      *string
	Email     *string
	Suspended bool
	Removed   bool
	CreatedAt time.Time
}

// Status is the member's status on the wire: active, suspended, or removed.
func (m *Member) Status() string {
	if m.Removed {
		return StatusRemoved
	}
	if m.Suspended {
		return StatusSuspended
	}
	return StatusActive
}

func memberSelect(where string) string {
	return `
		SELECT m.id, m.root_id, m.member_type,
		       CASE WHEN m.removed_at IS NOT NULL THEN m.removed_name ELSE p.name END,
		       CASE WHEN m.removed_at IS NOT NULL THEN NULL ELSE p.email END,
		       m.suspended_at IS NOT NULL, m.removed_at IS NOT NULL, m.created_at
		FROM members m LEFT JOIN principals p ON p.id = m.principal_id
		WHERE ` + where
}

func scanMember(row dbx.Scannable) (*Member, error) {
	var m Member
	if err := row.Scan(&m.ID, &m.RootID, &m.Type, &m.Name, &m.Email, &m.Suspended, &m.Removed, &m.CreatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) getMember(ctx context.Context, q dbx.Querier, memberID string) (*Member, error) {
	if !id.Valid(memberID) {
		return nil, ErrNotFound
	}
	m, err := scanMember(q.QueryRow(ctx, memberSelect(`m.id = $1`), memberID))
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return m, err
}

// ensureUser finds the user behind an IdP subject, or creates them with
// a user id and user.created. It holds that subject's lock, so two first
// sign-ins make one user.
func (s *Store) ensureUser(ctx context.Context, w *write, issuer, subject string) (principalID, userID string, err error) {
	if _, err := w.tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2 || ' ' || $3))`, userLockSpace, issuer, subject); err != nil {
		return "", "", err
	}
	err = w.tx.QueryRow(ctx, `
		SELECT p.id, p.user_id FROM idp_links l JOIN principals p ON p.id = l.principal_id
		WHERE l.issuer = $1 AND l.subject = $2
	`, issuer, subject).Scan(&principalID, &userID)
	if err == nil {
		return principalID, userID, nil
	}
	if !dbx.IsNoRows(err) {
		return "", "", err
	}
	now := s.now().UTC()
	principalID, userID = id.New(), id.New()
	if _, err := w.tx.Exec(ctx, `
		INSERT INTO principals (id, kind, user_id, created_at, updated_at) VALUES ($1, 'user', $2, $3, $3)
	`, principalID, userID, now); err != nil {
		return "", "", err
	}
	if _, err := w.tx.Exec(ctx, `
		INSERT INTO idp_links (id, issuer, subject, principal_id, created_at) VALUES ($1, $2, $3, $4, $5)
	`, id.New(), issuer, subject, principalID, now); err != nil {
		return "", "", err
	}
	w.event(lifecycle.UserCreated(userID))
	return principalID, userID, nil
}

// FirstSignIn creates the user behind a new IdP subject, seeding their name
// from the claim if present and not already set, and recording a verified IdP
// email if supplied. Returns the visible invalidation cursor from the same
// transaction so admit needs no extra round-trip. Implements access.UserRegistrar.
func (s *Store) FirstSignIn(ctx context.Context, issuer, subject, name, email string) (principalID, userID, status string, invCursor feedhead.Cursor, err error) {
	w, err := s.begin(ctx)
	if err != nil {
		return "", "", "", feedhead.Cursor{}, err
	}
	defer w.rollback(ctx)
	principalID, _, err = s.ensureUser(ctx, w, issuer, subject)
	if err != nil {
		return "", "", "", feedhead.Cursor{}, err
	}
	normEmail := strings.ToLower(strings.TrimSpace(email))
	var invRaw string
	if err := w.tx.QueryRow(ctx, `
		UPDATE principals
		SET name = CASE
				WHEN $2 = '' THEN name
				ELSE COALESCE(name, $2)
			END,
			email = CASE
				WHEN $3 = '' THEN email
				ELSE $3
			END,
			updated_at = CASE
				WHEN ($2 = '' OR name IS NOT NULL) AND ($3 = '' OR email IS NOT DISTINCT FROM $3) THEN updated_at
				ELSE $4
			END
		WHERE id = $1
		RETURNING user_id, status, `+lifecycle.InvalidationHeadExpr,
		principalID, name, normEmail, s.now().UTC()).Scan(&userID, &status, &invRaw); err != nil {
		return "", "", "", feedhead.Cursor{}, err
	}
	invCursor, err = lifecycle.ParseInvalidationCursor(invRaw)
	if err != nil {
		return "", "", "", feedhead.Cursor{}, err
	}
	if err := w.commit(ctx); err != nil {
		return "", "", "", feedhead.Cursor{}, err
	}
	return principalID, userID, status, invCursor, nil
}

// lockedRoot locks a root's tree and checks it's a root: the only nodes with
// a members, invites, or security-policy API.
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

func (s *Store) checkRoot(ctx context.Context, rootID string) error {
	n, err := s.nodes.Get(ctx, rootID)
	if err != nil {
		return err
	}
	if n.ParentID != nil {
		return nodes.ErrNotFound
	}
	return nil
}

// AddMemberInput is POST /nodes/{root_id}/members.
type AddMemberInput struct {
	Issuer, Subject string
	Role            string
}

// AddMember makes the user behind an IdP subject a member of a root, and in
// built-in RBAC mode binds role at the root. The user is created if the
// subject is new.
func (s *Store) AddMember(ctx context.Context, snap *feed.Snapshot, rootID string, in AddMemberInput) (*Member, *rbac.Binding, error) {
	m, b, err := s.addMember(ctx, snap, rootID, in)
	if err == errPrincipalGone {
		// The user's account was deleted while this add waited on it, and
		// its IdP link went with it: the subject is new again.
		m, b, err = s.addMember(ctx, snap, rootID, in)
	}
	return m, b, err
}

func (s *Store) addMember(ctx context.Context, snap *feed.Snapshot, rootID string, in AddMemberInput) (*Member, *rbac.Binding, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "add_member", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	issuer, subject := strings.TrimSpace(in.Issuer), strings.TrimSpace(in.Subject)
	if issuer == "" || subject == "" {
		return nil, nil, op.Expected("invalid", errors.FieldError("idp", "Choose someone to add."))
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
	role := strings.TrimSpace(in.Role)
	if !snap.ManagesRoles() {
		if role != "" {
			return nil, nil, op.Expected("invalid", errors.FieldError("role", "Roles are managed by the external authorizer."))
		}
	} else if role != "" {
		if err := rbac.CheckRoleTx(ctx, w.tx, snap, root.ID, role, root.Kind, "role"); err != nil {
			return nil, nil, op.Expected("invalid", err)
		}
		if err := access.CheckRoleCeilingTx(ctx, w.tx, snap, root.ID, root.ID, role, access.CallerFromContext(ctx), s.now().UTC()); err != nil {
			return nil, nil, op.Expected("forbidden", err)
		}
	}
	principalID, userID, err := s.ensureUser(ctx, w, issuer, subject)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	existing, err := activeMemberID(ctx, w.tx, principalID, root.ID)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if existing != "" {
		return nil, nil, op.Expected("exists", errors.ConflictError("This user is already a member.", "member_id", existing))
	}
	memberID, err := s.insertMember(ctx, w, principalID, MemberTypeUser, root.ID)
	if err == errPrincipalGone {
		return nil, nil, op.Expected("account deleted", err)
	}
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	var b *rbac.Binding
	if snap.ManagesRoles() && role != "" {
		b, err = rbac.InsertMemberBindingTx(ctx, w.tx, memberID, root.ID, role, nil, s.now().UTC())
		if err != nil {
			return nil, nil, op.Reject(err)
		}
		w.invalidate(lifecycle.InvalidateMember(memberID))
	}
	w.invalidate(lifecycle.InvalidateUser(userID))
	m, err := s.getMember(ctx, w.tx, memberID)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	op.OK("added")
	return m, b, nil
}

// ListMembers is a root's active members (optionally filtered by memberType),
// id ascending.
func (s *Store) ListMembers(ctx context.Context, rootID, memberType string, limit int, startingAfter string) ([]*Member, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_members", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	switch memberType {
	case "", MemberTypeUser, MemberTypeServiceAccount:
	default:
		return nil, false, op.Expected("invalid", errors.FieldError("type", "type must be user or service_account."))
	}
	if err := s.checkRoot(ctx, rootID); err != nil {
		return nil, false, op.Reject(err, nodes.ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, memberSelect(`m.root_id = $1 AND m.removed_at IS NULL AND ($4 = '' OR m.member_type = $4) AND m.id > $2 ORDER BY m.id LIMIT $3`),
		rootID, startingAfter, limit+1, memberType)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Member, error) { return scanMember(r) })
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, hasMore := dbx.Page(out, limit)
	op.OK("ok")
	return out, hasMore, nil
}

// GetMember is a member of a root's tree, removed ones included.
func (s *Store) GetMember(ctx context.Context, rootID, memberID string) (*Member, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_member", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if err := s.checkRoot(ctx, rootID); err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	m, err := s.getMember(ctx, s.pool, memberID)
	if err == nil && m.RootID != rootID {
		err = ErrNotFound
	}
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	op.OK("ok")
	return m, nil
}

const maxLookupMemberIDs = 100

// LookupMembers returns members of rootID whose IDs appear in memberIDs
// (1..100 valid ULIDs, deduplicated). Removed members are included, while
// unknown IDs or IDs from other roots are omitted for closed-world isolation.
func (s *Store) LookupMembers(ctx context.Context, rootID string, memberIDs []string) ([]*Member, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "lookup_members", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	if len(memberIDs) == 0 || len(memberIDs) > maxLookupMemberIDs {
		return nil, op.Expected("invalid", errors.FieldError("member_ids", "Provide between 1 and 100 member IDs."))
	}
	seen := make(map[string]struct{}, len(memberIDs))
	unique := make([]string, 0, len(memberIDs))
	for _, raw := range memberIDs {
		if !id.Valid(raw) {
			return nil, op.Expected("invalid", errors.FieldError("member_ids", "Every member ID must be a valid ULID."))
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		seen[raw] = struct{}{}
		unique = append(unique, raw)
	}
	if err := s.checkRoot(ctx, rootID); err != nil {
		return nil, op.Reject(err, nodes.ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, memberSelect(`m.root_id = $1 AND m.id = ANY($2) ORDER BY m.id`), rootID, unique)
	if err != nil {
		return nil, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Member, error) { return scanMember(r) })
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return out, nil
}

// RemoveMember removes a member (user or service account) from a root's tree:
// bindings and group memberships deleted, member.removed written. For a
// service account member, its principal and API keys are deleted as well.
// Final. A member already removed is left as it is: changed is false.
func (s *Store) RemoveMember(ctx context.Context, rootID, memberID string) (string, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "remove_member", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	w, err := s.begin(ctx)
	if err != nil {
		return "", false, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return "", false, op.Reject(err, nodes.ErrNotFound)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && m.rootID != root.ID {
		err = ErrNotFound
	}
	if err != nil {
		return "", false, op.Reject(err, ErrNotFound)
	}
	if m.removed {
		op.OK("unchanged")
		return StatusRemoved, false, nil
	}
	prior := StatusActive
	if m.suspended {
		prior = StatusSuspended
	}
	if err := s.removeMember(ctx, w, m, true); err != nil {
		return "", false, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return "", false, op.Fail(err)
	}
	op.OK("removed")
	return prior, true, nil
}

// SetMemberStatus reversibly suspends or reactivates a member within one tree
// without deleting its bindings or rotating its member id. Returns the status
// before and the updated member.
func (s *Store) SetMemberStatus(ctx context.Context, rootID, memberID, status string) (string, *Member, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "set_member_status", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if status != StatusActive && status != StatusSuspended {
		return "", nil, op.Expected("invalid", errors.FieldError("status", "status must be active or suspended."))
	}
	w, err := s.begin(ctx)
	if err != nil {
		return "", nil, op.Fail(err)
	}
	defer w.rollback(ctx)
	root, err := s.lockedRoot(ctx, w, rootID)
	if err != nil {
		return "", nil, op.Reject(err, nodes.ErrNotFound)
	}
	if err := nodes.Writable(root); err != nil {
		return "", nil, op.Reject(err)
	}
	m, err := s.lockedMember(ctx, w, memberID)
	if err == nil && m.rootID != root.ID {
		err = ErrNotFound
	}
	if err != nil {
		return "", nil, op.Reject(err, ErrNotFound)
	}
	if m.removed {
		return "", nil, op.Expected("removed", errors.FieldError("status", "A removed member's status can't be changed."))
	}
	before := StatusActive
	if m.suspended {
		before = StatusSuspended
	}
	if before != status {
		var suspendedAt *time.Time
		if status == StatusSuspended {
			now := s.now().UTC()
			suspendedAt = &now
			w.event(lifecycle.MemberEvent(lifecycle.TypeMemberSuspended, m.id, m.memberType, m.rootID))
		} else {
			w.event(lifecycle.MemberEvent(lifecycle.TypeMemberReactivated, m.id, m.memberType, m.rootID))
		}
		if _, err := w.tx.Exec(ctx, `UPDATE members SET suspended_at = $2 WHERE id = $1`, m.id, suspendedAt); err != nil {
			return "", nil, op.Fail(err)
		}
		w.invalidate(lifecycle.InvalidateMember(m.id))
		if m.memberType == MemberTypeUser && m.principalID != nil {
			var userID string
			if err := w.tx.QueryRow(ctx, `SELECT user_id FROM principals WHERE id = $1`, *m.principalID).Scan(&userID); err != nil {
				return "", nil, op.Fail(err)
			}
			if userID != "" {
				w.invalidate(lifecycle.InvalidateUser(userID))
			}
		}
		keyTable := "member_api_keys"
		if m.memberType == MemberTypeServiceAccount {
			keyTable = "service_account_api_keys"
		}
		rows, err := w.tx.Query(ctx, `SELECT id FROM `+keyTable+` WHERE member_id = $1 AND revoked_at IS NULL`, m.id)
		if err != nil {
			return "", nil, op.Fail(err)
		}
		keyIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", nil, op.Fail(err)
		}
		for _, kid := range keyIDs {
			w.invalidate(lifecycle.InvalidateKey(kid))
		}
	}
	after, err := s.getMember(ctx, w.tx, m.id)
	if err != nil {
		return "", nil, op.Fail(err)
	}
	if err := w.commit(ctx); err != nil {
		return "", nil, op.Fail(err)
	}
	op.OK("ok")
	return before, after, nil
}
