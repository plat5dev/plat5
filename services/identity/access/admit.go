package access

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// AdmitInput is POST /internal/admit (docs/reference/api/internal.md#admit):
// a credential or the IdP's issuer and subject, plus the route's node chain.
// An empty chain is a user route. AllowScopedUser opts into returning user_id
// (and allowed_roots) for permission-narrowed or root-restricted personal keys
// (including allow_tree_scope=false and allowed_roots) and scoped JWTs so
// gateways that enforce user-route permissions and forward X-Plat5-Allowed-Roots
// can check them locally while older gateways stay fail-closed during rolling
// upgrades.
type AdmitInput struct {
	Credential      *string
	IdP             *IdPClaims
	Chain           []ChainRef
	AllowDeleted    bool
	AllowScopedUser bool
}

// IdPClaims is what the gateway read from a verified JWT. Name is the first
// non-empty claim of name_claims. Email is a verified email address (only sent
// when verified by the IdP or explicitly trusted). When EmailSynced is true
// and Email is omitted or empty, any stored principal email is cleared so
// removed or unverified emails do not linger (P4-4). When HasScopes is true,
// effective permissions on kind routes are intersected with Scopes.
// PolicyClaims carries the claims configured via control-plane `policy_claims`
// for per-root policy enforcement.
type IdPClaims struct {
	Issuer, Subject string
	Name            *string
	Email           *string
	EmailSynced     bool
	HasScopes       bool
	Scopes          []string
	PolicyClaims    map[string][]string
}

// ChainRef is one chain param from the path: an id when it starts with a
// digit, else a slug.
type ChainRef struct {
	Kind, Ref string
}

// ChainNode is a resolved chain node.
type ChainNode struct {
	Kind, ID string
}

const (
	KeyTypeUser           = "user_key"
	KeyTypeMember         = "member_key"
	KeyTypeServiceAccount = "service_account_key"
)

// Admitted is admit's answer. Empty strings are nulls on the wire.
type Admitted struct {
	Valid                 bool
	KeyID                 string
	KeyType               string
	JWTAuthenticated      bool
	AllowedCIDRs          []string
	RootAllowedCIDRs      []string
	Nodes                 []ChainNode
	MemberID              string
	MemberType            string
	UserID                string
	Permissions           []string
	Roles                 []string
	CredentialPermissions *[]string
	AllowedRoots          *[]string
	RateLimitTier         *string
	ExpiresAt             *time.Time
	InvalidationCursor    feedhead.Cursor
	ConfigRevision        int64
}

type rootSecurityPolicy struct {
	allowPersonalKeys       bool
	allowMemberKeys         bool
	allowServiceAccountKeys bool
	allowedCIDRs            []string
	requiredIdPClaims       map[string][]string
}

func matchesRequiredClaims(have, required map[string][]string) bool {
	for claim, wantVals := range required {
		if len(wantVals) == 0 {
			continue
		}
		gotVals := have[claim]
		matched := false
		for _, g := range gotVals {
			if slices.Contains(wantVals, g) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// admitPrincipal is the principal behind a credential.
type admitPrincipal struct {
	id, kind, userID, keyID, keyType, memberID string
	allowedCIDRs                               []string
	allowedPermissions                         []string
	allowedRoots                               []string
	allowUserScope                             bool
	allowTreeScope                             bool
	rateLimitTier                              *string
	expiresAt                                  *time.Time
	invalidationCursor                         feedhead.Cursor
}

func isUserRouteCredential(p *admitPrincipal, idp *IdPClaims, allowScoped bool) bool {
	if p.kind != principalUser || p.memberID != "" || !p.allowUserScope {
		return false
	}
	if allowScoped {
		return true
	}
	return p.allowTreeScope && len(p.allowedRoots) == 0 && len(p.allowedPermissions) == 0 && (idp == nil || !idp.HasScopes)
}

func earliestTime(a, b *time.Time) *time.Time {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case b.Before(*a):
		return b
	default:
		return a
	}
}

// Admit turns a credential and a node chain into the member and permissions
// for one request, in the steps of the contract. It writes only for a new IdP
// subject (the person) or a name seeded on first sign-in.
func (s *Store) Admit(ctx context.Context, snap *feed.Snapshot, in AdmitInput) (*Admitted, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "admit", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if err := checkAdmit(in); err != nil {
		return nil, op.Expected("invalid", err)
	}
	var configRev int64
	if snap != nil {
		configRev = snap.Revision
	}

	userRoute := len(in.Chain) == 0

	// 1. Principal.
	p, cur, err := s.admitPrincipal(ctx, in)
	if err != nil {
		return nil, op.Fail(err)
	}
	if p == nil {
		op.OK("invalid")
		return &Admitted{InvalidationCursor: cur, ConfigRevision: configRev}, nil
	}
	var credPerms *[]string
	if len(p.allowedPermissions) > 0 {
		cp := append([]string(nil), p.allowedPermissions...)
		credPerms = &cp
	} else if in.IdP != nil && in.IdP.HasScopes {
		cp := append([]string(nil), in.IdP.Scopes...)
		if cp == nil {
			cp = []string{}
		}
		credPerms = &cp
	}

	out := &Admitted{
		Valid:                 true,
		KeyID:                 p.keyID,
		KeyType:               p.keyType,
		JWTAuthenticated:      in.IdP != nil,
		AllowedCIDRs:          p.allowedCIDRs,
		CredentialPermissions: credPerms,
		ExpiresAt:             p.expiresAt,
		InvalidationCursor:    p.invalidationCursor,
		ConfigRevision:        configRev,
	}
	if userRoute {
		// A user's user id. Service accounts, member keys, and personal keys with
		// allow_user_scope=false never get a user_id on user routes (403).
		// Narrowed or root-restricted personal keys and scoped JWTs receive user_id
		// only when AllowScopedUser is set, so older gateways that do not enforce
		// user-route permissions or forward X-Plat5-Allowed-Roots remain fail-closed
		// during rolling upgrades.
		if isUserRouteCredential(p, in.IdP, in.AllowScopedUser) {
			out.UserID = p.userID
			out.RateLimitTier = p.rateLimitTier
			if !p.allowTreeScope {
				empty := []string{}
				out.AllowedRoots = &empty
			} else if len(p.allowedRoots) > 0 {
				cp := append([]string(nil), p.allowedRoots...)
				out.AllowedRoots = &cp
			}
		}
		op.OK("admitted")
		return out, nil
	}

	if !p.allowTreeScope {
		op.OK("tree scope disallowed")
		return out, nil
	}

	// 2–4. Resolve the node chain, the principal's active unsuspended member in
	// its root, the root's rate_limit_tier and security policy, and (in RBAC
	// mode) the unexpired counting roles along the chain in one query.
	chain, memberID, roles, customPerms, rootTier, minBindingExp, policy, chainCur, hasChainCur, err := s.resolveAdmitChain(
		ctx, snap, p.id, p.memberID, in.Chain, in.AllowDeleted,
	)
	if err != nil {
		return nil, op.Fail(err)
	}
	// Use the earlier cursor of the two queries so a mutation between step 1
	// and step 2 can never be hidden behind a newer invalidation cursor.
	// If timelines differ (mid-request DB reset/PITR), clear cursor so the
	// caller does not cache a cross-timeline response.
	if hasChainCur && !chainCur.IsZero() {
		if out.InvalidationCursor.IsZero() {
			out.InvalidationCursor = chainCur
		} else if chainCur.Timeline != out.InvalidationCursor.Timeline {
			out.InvalidationCursor = feedhead.Cursor{}
		} else if chainCur.Compare(out.InvalidationCursor) < 0 {
			out.InvalidationCursor = chainCur
		}
	}
	if chain == nil {
		op.OK("not found")
		return out, nil
	}
	out.RootAllowedCIDRs = policy.allowedCIDRs

	if len(p.allowedRoots) > 0 && !slices.Contains(p.allowedRoots, chain[0].ID) {
		op.OK("root disallowed")
		return out, nil
	}
	// Enforce per-root auth & security policies.
	if p.keyType == KeyTypeUser && !policy.allowPersonalKeys {
		op.OK("personal keys disallowed")
		return out, nil
	}
	if p.keyType == KeyTypeMember && !policy.allowMemberKeys {
		op.OK("member keys disallowed")
		return out, nil
	}
	if p.keyType == KeyTypeServiceAccount && !policy.allowServiceAccountKeys {
		op.OK("service account keys disallowed")
		return out, nil
	}
	if in.IdP != nil && len(policy.requiredIdPClaims) > 0 && !matchesRequiredClaims(in.IdP.PolicyClaims, policy.requiredIdPClaims) {
		op.OK("idp policy denied")
		return out, nil
	}
	if memberID == "" {
		op.OK("no member")
		return out, nil
	}

	var perms []string
	var resolvedRoles []string
	if snap.ManagesRoles() {
		resolvedRoles = ResolveRoles(snap, roles)
	}
	if !snap.ExternalAuthz() {
		perms = ResolveWithCustom(snap, roles, customPerms).List()
	}

	out.Nodes, out.MemberID, out.MemberType, out.RateLimitTier = chain, memberID, p.kind, rootTier
	out.ExpiresAt = earliestTime(p.expiresAt, minBindingExp)
	out.Permissions = perms
	out.Roles = resolvedRoles
	op.OK("admitted")
	return out, nil
}

// checkAdmit refuses a body identity can't read (422). The chain's kinds are
// matched by name only, never against the config: a gateway on another
// revision gets member_id null, not an error.
func checkAdmit(in AdmitInput) error {
	if (in.Credential == nil) == (in.IdP == nil) {
		return errors.FieldError("credential", "Send either credential or idp.")
	}
	if in.IdP != nil && (strings.TrimSpace(in.IdP.Issuer) == "" || strings.TrimSpace(in.IdP.Subject) == "") {
		return errors.FieldError("idp", "Both idp.issuer and idp.subject are required.")
	}
	return nil
}

// admitPrincipal finds the principal, or nil when the credential is invalid:
// a key identity can't read, an unknown or revoked key, a suspended person,
// or a service account whose node is deleted. A new IdP subject becomes
// a person.
func (s *Store) admitPrincipal(ctx context.Context, in AdmitInput) (*admitPrincipal, feedhead.Cursor, error) {
	if in.Credential != nil {
		return s.keyPrincipalFor(ctx, *in.Credential)
	}
	return s.idpPrincipal(ctx, *in.IdP)
}

func (s *Store) keyPrincipalFor(ctx context.Context, key string) (*admitPrincipal, feedhead.Cursor, error) {
	switch {
	case secret.Parse(secret.UserKeyPrefix(s.brand), key):
		return s.userKeyPrincipalFor(ctx, key)
	case secret.Parse(secret.MemberKeyPrefix(s.brand), key):
		return s.scopedKeyPrincipalFor(ctx, key, "member_api_keys", KeyTypeMember, "user")
	case secret.Parse(secret.ServiceAccountKeyPrefix(s.brand), key):
		return s.scopedKeyPrincipalFor(ctx, key, "service_account_api_keys", KeyTypeServiceAccount, "service_account")
	default:
		return nil, feedhead.Cursor{}, nil
	}
}

func (s *Store) userKeyPrincipalFor(ctx context.Context, key string) (*admitPrincipal, feedhead.Cursor, error) {
	var p admitPrincipal
	var status, invRaw string
	var revoked bool
	err := s.pool.QueryRow(ctx, `
		SELECT p.id, p.kind, p.user_id, p.rate_limit_tier, k.id, k.allowed_cidrs, k.allowed_permissions, k.allowed_roots,
		       k.allow_user_scope, k.allow_tree_scope, k.expires_at,
		       p.status, k.revoked_at IS NOT NULL,
		       `+lifecycle.InvalidationHeadExpr+`
		FROM user_api_keys k
		JOIN principals p ON p.user_id = k.user_id
		WHERE k.key_hash = $1
	`, secret.Hash(key)).Scan(
		&p.id, &p.kind, &p.userID, &p.rateLimitTier, &p.keyID, &p.allowedCIDRs, &p.allowedPermissions, &p.allowedRoots,
		&p.allowUserScope, &p.allowTreeScope, &p.expiresAt,
		&status, &revoked, &invRaw,
	)
	if dbx.IsNoRows(err) {
		return nil, feedhead.Cursor{}, nil
	}
	if err != nil {
		return nil, feedhead.Cursor{}, err
	}
	cur, err := lifecycle.ParseInvalidationCursor(invRaw)
	if err != nil {
		return nil, feedhead.Cursor{}, err
	}
	p.invalidationCursor = cur
	if revoked || (p.expiresAt != nil && !p.expiresAt.After(s.now().UTC())) || !admissible(status, nil) {
		return nil, p.invalidationCursor, nil
	}
	p.keyType = KeyTypeUser
	return &p, p.invalidationCursor, nil
}

func (s *Store) scopedKeyPrincipalFor(ctx context.Context, key, table, keyType, expectedMemberType string) (*admitPrincipal, feedhead.Cursor, error) {
	var p admitPrincipal
	var status, memberType, invRaw string
	var revoked, removed bool
	var nodeStatus *string
	err := s.pool.QueryRow(ctx, `
		SELECT p.id, p.kind, m.id, m.member_type, k.id, k.allowed_cidrs, k.allowed_permissions, k.expires_at,
		       p.status, k.revoked_at IS NOT NULL, m.removed_at IS NOT NULL, bn.status,
		       `+lifecycle.InvalidationHeadExpr+`
		FROM `+table+` k
		JOIN members m ON m.id = k.member_id
		JOIN principals p ON p.id = m.principal_id
		LEFT JOIN nodes bn ON bn.id = p.node_id
		WHERE k.key_hash = $1
	`, secret.Hash(key)).Scan(
		&p.id, &p.kind, &p.memberID, &memberType, &p.keyID, &p.allowedCIDRs, &p.allowedPermissions, &p.expiresAt,
		&status, &revoked, &removed, &nodeStatus, &invRaw,
	)
	if dbx.IsNoRows(err) {
		return nil, feedhead.Cursor{}, nil
	}
	if err != nil {
		return nil, feedhead.Cursor{}, err
	}
	cur, err := lifecycle.ParseInvalidationCursor(invRaw)
	if err != nil {
		return nil, feedhead.Cursor{}, err
	}
	p.invalidationCursor = cur
	if revoked || removed || memberType != expectedMemberType || (p.expiresAt != nil && !p.expiresAt.After(s.now().UTC())) || !admissible(status, nodeStatus) {
		return nil, p.invalidationCursor, nil
	}
	p.keyType = keyType
	p.allowTreeScope = true
	return &p, p.invalidationCursor, nil
}

func (s *Store) idpPrincipal(ctx context.Context, c IdPClaims) (*admitPrincipal, feedhead.Cursor, error) {
	issuer, subject := strings.TrimSpace(c.Issuer), strings.TrimSpace(c.Subject)
	var name string
	if c.Name != nil {
		name = claimName(*c.Name)
	}
	var email string
	if c.Email != nil {
		email = claimEmail(*c.Email)
	}
	var principalID, userID, status, invRaw string
	var currentName, currentEmail, rateLimitTier *string
	var hasOtherLinks bool
	var cur feedhead.Cursor
	err := s.pool.QueryRow(ctx, `
		SELECT p.id, p.user_id, p.status, p.name, p.email, p.rate_limit_tier,
		       EXISTS (SELECT 1 FROM idp_links l2 WHERE l2.principal_id = p.id AND l2.id <> l.id),
		       `+lifecycle.InvalidationHeadExpr+`
		FROM idp_links l JOIN principals p ON p.id = l.principal_id
		WHERE l.issuer = $1 AND l.subject = $2
	`, issuer, subject).Scan(&principalID, &userID, &status, &currentName, &currentEmail, &rateLimitTier, &hasOtherLinks, &invRaw)
	switch {
	case dbx.IsNoRows(err):
		if s.registrar == nil {
			return nil, feedhead.Cursor{}, errNoRegistrar
		}
		if principalID, userID, status, cur, err = s.registrar.FirstSignIn(ctx, issuer, subject, name, email); err != nil {
			return nil, feedhead.Cursor{}, err
		}
		if !admissible(status, nil) {
			return nil, cur, nil
		}
	case err != nil:
		return nil, feedhead.Cursor{}, err
	default:
		cur, err = lifecycle.ParseInvalidationCursor(invRaw)
		if err != nil {
			return nil, feedhead.Cursor{}, err
		}
		// Never mutate a suspended/deleted principal on a rejected sign-in.
		if !admissible(status, nil) {
			return nil, cur, nil
		}
		needName := name != "" && currentName == nil
		needSetEmail := email != "" && (currentEmail == nil || *currentEmail != email)
		// Guard against clearing a verified primary email when the user has
		// multiple linked IdPs and signs in via a secondary IdP without an email claim.
		needClearEmail := c.EmailSynced && email == "" && currentEmail != nil && !hasOtherLinks
		if needName || needSetEmail || needClearEmail {
			// Seed name only when empty (preserving user edits); sync verified
			// IdP email when present, or clear it when email_synced is true,
			// no verified email is present, and this is the principal's only IdP link.
			if _, err := s.pool.Exec(ctx, `
				UPDATE principals
				SET name = CASE WHEN $2 = '' THEN name ELSE COALESCE(name, $2) END,
				    email = CASE
				        WHEN $3 <> '' THEN $3
				        WHEN $4 AND (SELECT count(*) FROM idp_links WHERE principal_id = $1) <= 1 THEN NULL
				        ELSE email
				    END,
				    updated_at = $5
				WHERE id = $1
			`, principalID, name, email, needClearEmail, s.now().UTC()); err != nil {
				return nil, feedhead.Cursor{}, err
			}
		}
	}
	return &admitPrincipal{
		id:                 principalID,
		kind:               principalUser,
		userID:             userID,
		allowUserScope:     true,
		allowTreeScope:     true,
		rateLimitTier:      rateLimitTier,
		invalidationCursor: cur,
	}, cur, nil
}

// claimEmail normalizes a verified email claim from an IdP JWT.
func claimEmail(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 254 {
		return ""
	}
	return s
}

// claimName is a name claim as a person's name: trimmed, and cut to the
// longest name there is. Empty is no name.
func claimName(raw string) string {
	name := strings.TrimSpace(raw)
	if utf8.RuneCountInString(name) > secret.MaxNameLen {
		name = strings.TrimSpace(string([]rune(name)[:secret.MaxNameLen]))
	}
	return name
}

// admissible is whether admit accepts a principal, whatever its credential: a
// person who isn't suspended, or a service account whose node (saNodeStatus,
// nil for a person) is live.
func admissible(status string, saNodeStatus *string) bool {
	return status == statusActive && (saNodeStatus == nil || *saNodeStatus == nodes.StatusActive)
}

// resolveAdmitChain resolves the node chain, the principal's active unsuspended
// member in the chain's root, the root's security policy and rate_limit_tier,
// and (in built-in RBAC mode) the roles of that member's counting bindings
// along the chain, in a single Postgres round-trip.
func (s *Store) resolveAdmitChain(
	ctx context.Context,
	snap *feed.Snapshot,
	principalID string,
	boundMemberID string,
	refs []ChainRef,
	allowDeleted bool,
) ([]ChainNode, string, []string, []string, *string, *time.Time, rootSecurityPolicy, feedhead.Cursor, bool, error) {
	defaultPolicy := rootSecurityPolicy{allowPersonalKeys: true, allowMemberKeys: true, allowServiceAccountKeys: true}
	n := len(refs)
	pos := make([]int32, n)
	kinds := make([]string, n)
	refVals := make([]string, n)
	isIDs := make([]bool, n)
	for i, c := range refs {
		isID := id.IsID(c.Ref)
		if isID && !id.Valid(c.Ref) {
			return nil, "", nil, nil, nil, nil, defaultPolicy, feedhead.Cursor{}, false, nil
		}
		pos[i] = int32(i + 1)
		kinds[i] = c.Kind
		refVals[i] = c.Ref
		isIDs[i] = isID
	}
	bindKinds, bindRoles := snap.BindablePairs()
	customRolesOn := snap != nil && snap.CustomRoles
	skipRoles := !snap.ManagesRoles()
	now := s.now().UTC()

	var nodeIDs []string
	var memberID *string
	var roles []string
	var customPerms []string
	var rootTier *string
	var minExpiresAt *time.Time
	var allowPersonalKeys *bool
	var allowMemberKeys *bool
	var allowServiceAccountKeys *bool
	var rootAllowedCIDRs []string
	var requiredClaimsRaw []byte
	var invRaw string
	err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE
			reqs (pos, kind, ref, is_id) AS (
				SELECT * FROM unnest($1::int[], $2::text[], $3::text[], $4::bool[])
			),
			chain (pos, kind, id) AS (
				SELECT r.pos, n.kind, n.id
				FROM reqs r
				CROSS JOIN LATERAL (
					SELECT n.kind, n.id
					FROM nodes n
					WHERE r.is_id
					  AND n.id = r.ref
					  AND n.parent_id IS NULL
					  AND n.kind = r.kind
					  AND (n.status = 'active' OR (r.pos = $5 AND $6 AND n.status = 'deleted'))
					UNION ALL
					SELECT n.kind, n.id
					FROM nodes n
					WHERE NOT r.is_id
					  AND COALESCE(n.parent_id, '') = ''
					  AND n.kind = r.kind
					  AND n.slug = r.ref
					  AND n.slug IS NOT NULL
					  AND (n.status = 'active' OR (r.pos = $5 AND $6 AND n.status = 'deleted'))
				) n
				WHERE r.pos = 1
				UNION ALL
				SELECT r.pos, n.kind, n.id
				FROM chain c
				JOIN reqs r ON r.pos = c.pos + 1
				CROSS JOIN LATERAL (
					SELECT n.kind, n.id
					FROM nodes n
					WHERE r.is_id
					  AND n.id = r.ref
					  AND n.parent_id = c.id
					  AND n.kind = r.kind
					  AND (n.status = 'active' OR (r.pos = $5 AND $6 AND n.status = 'deleted'))
					UNION ALL
					SELECT n.kind, n.id
					FROM nodes n
					WHERE NOT r.is_id
					  AND COALESCE(n.parent_id, '') = c.id
					  AND n.kind = r.kind
					  AND n.slug = r.ref
					  AND n.slug IS NOT NULL
					  AND (n.status = 'active' OR (r.pos = $5 AND $6 AND n.status = 'deleted'))
				) n
			),
			resolved AS (
				SELECT c.pos, c.kind, c.id, (SELECT id FROM chain WHERE pos = 1) AS root_id
				FROM chain c
				WHERE (SELECT count(*) FROM chain) = $5
			),
			member_row AS (
				SELECT m.id
				FROM members m
				JOIN resolved r ON r.pos = 1 AND m.root_id = r.id
				WHERE m.principal_id = $7
				  AND ($13 = '' OR m.id = $13)
				  AND m.removed_at IS NULL
				  AND m.suspended_at IS NULL
			),
			policy AS (
				SELECT rsp.allow_personal_keys, rsp.allow_member_keys, rsp.allow_service_account_keys, rsp.allowed_cidrs, rsp.required_idp_claims
				FROM resolved r
				JOIN root_security_policies rsp ON rsp.root_id = r.id
				WHERE r.pos = 1
			),
			member_bindings AS (
				SELECT b.node_id, b.role, b.expires_at
				FROM bindings b
				WHERE NOT $12
				  AND b.member_id = (SELECT id FROM member_row)
				  AND (b.expires_at IS NULL OR b.expires_at > $10)
				UNION ALL
				SELECT b.node_id, b.role, b.expires_at
				FROM group_members gm
				JOIN bindings b ON b.group_id = gm.group_id
				WHERE NOT $12
				  AND gm.member_id = (SELECT id FROM member_row)
				  AND (b.expires_at IS NULL OR b.expires_at > $10)
			),
			roles AS (
				SELECT b.role, b.expires_at, cr.permissions AS custom_perms
				FROM resolved bn
				JOIN member_bindings b ON b.node_id = bn.id
				LEFT JOIN custom_roles cr
				  ON $11 AND cr.id = b.role AND cr.root_id = bn.root_id AND bn.kind = ANY(cr.bindable_at)
				WHERE `+CountsWithCustomSQL("$8", "$9", "cr")+`
			)
		SELECT
			(SELECT array_agg(id ORDER BY pos) FROM resolved),
			(SELECT id FROM member_row),
			(SELECT array_agg(DISTINCT role) FROM roles),
			(SELECT array_agg(DISTINCT p) FROM roles, unnest(COALESCE(custom_perms, '{}')) AS p),
			(SELECT n.rate_limit_tier FROM resolved r JOIN nodes n ON n.id = r.id WHERE r.pos = 1),
			(SELECT MIN(expires_at) FROM roles WHERE expires_at IS NOT NULL),
			(SELECT allow_personal_keys FROM policy),
			(SELECT allow_member_keys FROM policy),
			(SELECT allow_service_account_keys FROM policy),
			(SELECT allowed_cidrs FROM policy),
			(SELECT required_idp_claims FROM policy),
			`+lifecycle.InvalidationHeadExpr+`
	`, pos, kinds, refVals, isIDs, n, allowDeleted, principalID, bindKinds, bindRoles, now, customRolesOn, skipRoles, boundMemberID).Scan(
		&nodeIDs, &memberID, &roles, &customPerms, &rootTier, &minExpiresAt,
		&allowPersonalKeys, &allowMemberKeys, &allowServiceAccountKeys, &rootAllowedCIDRs, &requiredClaimsRaw, &invRaw,
	)
	if err != nil {
		return nil, "", nil, nil, nil, nil, defaultPolicy, feedhead.Cursor{}, false, err
	}
	invCur, err := lifecycle.ParseInvalidationCursor(invRaw)
	if err != nil {
		return nil, "", nil, nil, nil, nil, defaultPolicy, feedhead.Cursor{}, false, err
	}
	if len(nodeIDs) != n {
		return nil, "", nil, nil, nil, nil, defaultPolicy, invCur, true, nil
	}
	out := make([]ChainNode, n)
	for i, nodeID := range nodeIDs {
		out[i] = ChainNode{Kind: refs[i].Kind, ID: nodeID}
	}
	policy := defaultPolicy
	if allowPersonalKeys != nil {
		policy.allowPersonalKeys = *allowPersonalKeys
	}
	if allowMemberKeys != nil {
		policy.allowMemberKeys = *allowMemberKeys
	}
	if allowServiceAccountKeys != nil {
		policy.allowServiceAccountKeys = *allowServiceAccountKeys
	}
	if len(rootAllowedCIDRs) > 0 {
		policy.allowedCIDRs = rootAllowedCIDRs
	}
	if len(requiredClaimsRaw) > 0 {
		var req map[string][]string
		if err := json.Unmarshal(requiredClaimsRaw, &req); err != nil {
			return nil, "", nil, nil, nil, nil, defaultPolicy, feedhead.Cursor{}, false, err
		}
		if len(req) > 0 {
			policy.requiredIdPClaims = req
		}
	}
	mID := ""
	if memberID != nil {
		mID = *memberID
	}
	return out, mID, roles, customPerms, rootTier, minExpiresAt, policy, invCur, true, nil
}
