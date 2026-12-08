package access

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/signing/fibersig"
)

// HeaderCredentialPermissions and HeaderAllowedRoots are internal
// gateway-to-identity headers carrying a narrowed credential's permission
// allowlist and/or root allowlist (comma-separated, or empty when narrowed to
// zero entries) so identity enforces Layer B permission ceilings and filters
// user/child discovery lists without exposing permissions to domain services.
const (
	HeaderMemberID              = "X-Plat5-Member-Id"
	HeaderCredentialPermissions = "X-Plat5-Credential-Permissions"
	HeaderAllowedRoots          = "X-Plat5-Allowed-Roots"
	HeaderOperatorID            = "X-Plat5-Operator-Id"
)

// CallerCeiling carries the customer-plane caller identity and optional
// credential permission narrowing forwarded by the gateway. When MemberID is
// empty and FailClosed is false (operator/system calls), Layer B permission
// ceiling is bypassed. When FailClosed is true (a verified customer-plane
// request arrived without X-Plat5-Member-Id), ceiling checks fail closed with
// 403 FORBIDDEN.
type CallerCeiling struct {
	MemberID           string
	HasCredentialPerms bool
	CredentialPerms    []string
	FailClosed         bool
}

// Active reports whether Layer B customer permission-ceiling enforcement
// applies to this call.
func (c CallerCeiling) Active() bool {
	return c.MemberID != "" || c.FailClosed
}

// CredentialScope carries optional credential narrowing forwarded by the
// gateway to identity on X-Plat5-Credential-Permissions and
// X-Plat5-Allowed-Roots (used on user-scoped discovery routes such as
// GET /users/{user_id}/nodes and GET /users/{user_id}/memberships).
type CredentialScope struct {
	Narrowed        bool
	Perms           []string
	RootsRestricted bool
	AllowedRoots    []string
}

// Allows reports whether a credential scope permits perm (exact match; "*" is
// never treated as a wildcard). Unrestricted credentials (Narrowed == false)
// return true.
func (cs CredentialScope) Allows(perm string) bool {
	if !cs.Narrowed {
		return true
	}
	if perm == "" || perm == "*" {
		return false
	}
	for _, p := range cs.Perms {
		if p == perm {
			return true
		}
	}
	return false
}

// AllowsRoot reports whether a credential scope permits access to rootID.
// Unrestricted credentials (RootsRestricted == false) return true.
func (cs CredentialScope) AllowsRoot(rootID string) bool {
	if !cs.RootsRestricted {
		return true
	}
	if rootID == "" {
		return false
	}
	for _, r := range cs.AllowedRoots {
		if r == rootID {
			return true
		}
	}
	return false
}

// HasCredentialPerm reports whether a narrowed credential explicitly permits
// perm (exact match; "*" is never treated as a wildcard). Unrestricted
// credentials (HasCredentialPerms == false) return true.
func (c CallerCeiling) HasCredentialPerm(perm string) bool {
	return CredentialScope{Narrowed: c.HasCredentialPerms, Perms: c.CredentialPerms}.Allows(perm)
}

// IsOperatorCall reports whether the request arrived on the operator plane:
// either verified via an operator-plane X-Plat5-Signature, or (when no
// signature was verified on the request) carrying a non-empty
// X-Plat5-Operator-Id. A verified customer-plane signature NEVER counts as an
// operator call.
func IsOperatorCall(c fiber.Ctx) bool {
	verified, _ := c.Locals(fibersig.VerifiedKey).(*signing.Verified)
	if verified != nil {
		return verified.Plane == signing.PlaneOperator
	}
	return strings.TrimSpace(strings.Clone(c.Get(HeaderOperatorID))) != ""
}

type (
	callerCeilingKey   struct{}
	credentialScopeKey struct{}
)

// WithCredentialScope attaches a customer-plane CredentialScope to ctx for
// credential-narrowed list filtering on user routes.
func WithCredentialScope(ctx context.Context, scope CredentialScope) context.Context {
	if !scope.Narrowed && !scope.RootsRestricted {
		return ctx
	}
	return context.WithValue(ctx, credentialScopeKey{}, scope)
}

// CredentialScopeFromContext retrieves the CredentialScope attached to ctx, or
// an unrestricted zero value when absent.
func CredentialScopeFromContext(ctx context.Context) CredentialScope {
	if cs, ok := ctx.Value(credentialScopeKey{}).(CredentialScope); ok {
		return cs
	}
	return CredentialScope{}
}

// CredentialScopeFromFiber reads X-Plat5-Credential-Permissions and
// X-Plat5-Allowed-Roots for customer-plane requests (bypassed on operator-plane calls).
func CredentialScopeFromFiber(c fiber.Ctx) CredentialScope {
	if IsOperatorCall(c) {
		return CredentialScope{}
	}
	return parseCredentialScopeHeader(c)
}

func parseCredentialScopeHeader(c fiber.Ctx) CredentialScope {
	var cs CredentialScope
	if raw := c.Request().Header.Peek(HeaderCredentialPermissions); raw != nil {
		cs.Narrowed = true
		for _, part := range strings.Split(strings.Clone(string(raw)), ",") {
			if p := strings.TrimSpace(part); p != "" {
				cs.Perms = append(cs.Perms, p)
			}
		}
	}
	if raw := c.Request().Header.Peek(HeaderAllowedRoots); raw != nil {
		cs.RootsRestricted = true
		for _, part := range strings.Split(strings.Clone(string(raw)), ",") {
			if r := strings.TrimSpace(part); r != "" {
				cs.AllowedRoots = append(cs.AllowedRoots, r)
			}
		}
	}
	return cs
}

// WithCaller attaches a customer-plane CallerCeiling to ctx for Layer B
// permission-ceiling checks inside mutating store operations.
func WithCaller(ctx context.Context, caller CallerCeiling) context.Context {
	if !caller.Active() {
		return ctx
	}
	return context.WithValue(ctx, callerCeilingKey{}, caller)
}

// CallerFromContext retrieves the CallerCeiling attached to ctx, or the zero
// value (bypassed for operator/system calls) when absent.
func CallerFromContext(ctx context.Context) CallerCeiling {
	if c, ok := ctx.Value(callerCeilingKey{}).(CallerCeiling); ok {
		return c
	}
	return CallerCeiling{}
}

// WithFiberCaller returns c.Context() enriched with any gateway-injected
// CallerCeiling headers present on the request.
func WithFiberCaller(c fiber.Ctx) context.Context {
	return WithCaller(c.Context(), CallerFromFiber(c))
}

// FiberCallerContext returns c.Context() enriched with the caller's Layer B
// ceiling, or a 403 FORBIDDEN error when a verified customer-plane call omits
// X-Plat5-Member-Id on a kind-scoped route.
func FiberCallerContext(c fiber.Ctx, nodeID string) (context.Context, error) {
	caller := CallerFromFiber(c)
	if caller.FailClosed {
		return nil, errors.ForbiddenError("member_identity_required", "node", nodeID)
	}
	return WithCaller(c.Context(), caller), nil
}

// CallerFromFiber extracts CallerCeiling from the request's verified signing
// plane and gateway-injected headers.
//
// Operator-plane calls bypass Layer B CallerCeiling even when X-Plat5-As-Member
// / X-Plat5-Member-Id is sent. Verified customer-plane calls missing
// X-Plat5-Member-Id return FailClosed=true so kind-scoped writes and lists fail
// closed with 403 FORBIDDEN rather than silently disabling enforcement.
func CallerFromFiber(c fiber.Ctx) CallerCeiling {
	if IsOperatorCall(c) {
		return CallerCeiling{}
	}
	memberID := strings.TrimSpace(strings.Clone(c.Get(HeaderMemberID)))
	if memberID == "" {
		verified, _ := c.Locals(fibersig.VerifiedKey).(*signing.Verified)
		if verified != nil && verified.Plane == signing.PlaneCustomer {
			return CallerCeiling{FailClosed: true}
		}
		return CallerCeiling{}
	}
	cs := parseCredentialScopeHeader(c)
	if !cs.Narrowed {
		return CallerCeiling{MemberID: memberID}
	}
	return CallerCeiling{
		MemberID:           memberID,
		HasCredentialPerms: true,
		CredentialPerms:    cs.Perms,
	}
}

// Intersect narrows p by a credential's allowed permissions / JWT scopes.
// "*" in credPerms is never treated as a wildcard: a narrowed credential can
// only retain explicitly named permissions.
func (p Permissions) Intersect(credPerms []string) Permissions {
	out := Permissions{Set: map[string]bool{}}
	credSet := make(map[string]bool, len(credPerms))
	for _, cp := range credPerms {
		cp = strings.TrimSpace(cp)
		if cp == "" || cp == "*" {
			continue
		}
		credSet[cp] = true
	}
	if p.All {
		for cp := range credSet {
			out.Set[cp] = true
		}
		return out
	}
	for perm := range p.Set {
		if credSet[perm] {
			out.Set[perm] = true
		}
	}
	return out
}

// CallerPermissionsAt resolves caller's effective built-in RBAC permissions at
// nodeID, intersected with caller.CredentialPerms when narrowed.
func CallerPermissionsAt(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	nodeID string,
	caller CallerCeiling,
	now time.Time,
) (Permissions, error) {
	if caller.FailClosed {
		return Permissions{}, errors.ForbiddenError("member_identity_required", "node", nodeID)
	}
	held, heldCustom, err := HeldOnTargets(ctx, q, snap, []MemberTarget{{MemberID: caller.MemberID, NodeID: nodeID}}, false, now)
	if err != nil {
		return Permissions{}, err
	}
	perms := ResolveWithCustom(snap, held[0], heldCustom[0])
	if caller.HasCredentialPerms {
		perms = perms.Intersect(caller.CredentialPerms)
	}
	return perms, nil
}

// RolePermissionsTx returns the permissions granted by roleRef (predefined slug
// or custom role ULID in rootID).
func RolePermissionsTx(ctx context.Context, q dbx.Querier, snap *feed.Snapshot, rootID, roleRef string) ([]string, error) {
	if snap == nil || roleRef == "" {
		return nil, nil
	}
	if role, ok := snap.Role(roleRef); ok {
		return role.Permissions, nil
	}
	if !snap.CustomRoles {
		return nil, nil
	}
	var perms []string
	err := q.QueryRow(ctx, `SELECT permissions FROM custom_roles WHERE id = $1 AND root_id = $2`, roleRef, rootID).Scan(&perms)
	if dbx.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return perms, nil
}

// CheckPermissionCeiling verifies callerPerms covers every permission in
// targetPerms (including "*" requiring callerPerms.All). Returns a deterministic
// 403 FORBIDDEN naming the first missing permission.
func CheckPermissionCeiling(callerPerms Permissions, targetPerms []string, resource, resourceID string) error {
	if len(targetPerms) == 0 {
		return nil
	}
	var missing []string
	for _, perm := range targetPerms {
		if perm == "" {
			continue
		}
		if !callerPerms.Has(perm) {
			missing = append(missing, perm)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return errors.ForbiddenError(missing[0], resource, resourceID)
}

// CheckPermsCeilingTx enforces Layer B permission-ceiling checks at nodeID for
// targetPerms when built-in RBAC is active and caller is a customer member.
func CheckPermsCeilingTx(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	nodeID string,
	targetPerms []string,
	caller CallerCeiling,
	now time.Time,
) error {
	if caller.FailClosed {
		return errors.ForbiddenError("member_identity_required", "node", nodeID)
	}
	if snap == nil || snap.ExternalAuthz() || !caller.Active() || len(targetPerms) == 0 {
		return nil
	}
	callerPerms, err := CallerPermissionsAt(ctx, q, snap, nodeID, caller, now)
	if err != nil {
		return err
	}
	return CheckPermissionCeiling(callerPerms, targetPerms, "node", nodeID)
}

// CheckRoleCeilingTx enforces Layer B permission-ceiling checks for assigning
// roleRef at nodeID (in rootID).
func CheckRoleCeilingTx(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	rootID, nodeID, roleRef string,
	caller CallerCeiling,
	now time.Time,
) error {
	if caller.FailClosed {
		return errors.ForbiddenError("member_identity_required", "node", nodeID)
	}
	if snap == nil || snap.ExternalAuthz() || !caller.Active() || roleRef == "" {
		return nil
	}
	targetPerms, err := RolePermissionsTx(ctx, q, snap, rootID, roleRef)
	if err != nil {
		return err
	}
	return CheckPermsCeilingTx(ctx, q, snap, nodeID, targetPerms, caller, now)
}

// CheckNodePermissionMapTx checks caller's ceiling across a map of
// nodeID -> target permissions in a single batched HeldOnTargets query.
// allowDeletedSelf is enabled so legitimate owners holding bindings directly on
// a soft-deleted node satisfy the ceiling while non-owners still fail closed.
func CheckNodePermissionMapTx(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	perNode map[string][]string,
	caller CallerCeiling,
	now time.Time,
) error {
	if caller.FailClosed {
		return errors.ForbiddenError("member_identity_required", "node", "")
	}
	if snap == nil || snap.ExternalAuthz() || !caller.Active() || len(perNode) == 0 {
		return nil
	}
	nodeIDs := make([]string, 0, len(perNode))
	for nid, perms := range perNode {
		if len(perms) > 0 {
			nodeIDs = append(nodeIDs, nid)
		}
	}
	if len(nodeIDs) == 0 {
		return nil
	}
	sort.Strings(nodeIDs)
	targets := make([]MemberTarget, len(nodeIDs))
	for i, nid := range nodeIDs {
		targets[i] = MemberTarget{MemberID: caller.MemberID, NodeID: nid}
	}
	held, heldCustom, err := HeldOnTargets(ctx, q, snap, targets, true, now)
	if err != nil {
		return err
	}
	for i, nid := range nodeIDs {
		callerPerms := ResolveWithCustom(snap, held[i], heldCustom[i])
		if caller.HasCredentialPerms {
			callerPerms = callerPerms.Intersect(caller.CredentialPerms)
		}
		if err := CheckPermissionCeiling(callerPerms, perNode[nid], "node", nid); err != nil {
			return err
		}
	}
	return nil
}

// CheckMemberBindingsCeilingTx verifies that caller holds every effective
// permission held by targetMemberID across all non-purged nodes in the tree,
// optionally intersected with keyAllowedPerms (when creating/updating a
// narrowed member or SA key). Because allowed_permissions can only narrow
// existing bindings and never grants permissions where the member has no
// binding, the ceiling checks only the key's actual effective permissions at
// each bound node.
func CheckMemberBindingsCeilingTx(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	homeNodeID string,
	targetMemberID string,
	keyAllowedPerms []string,
	caller CallerCeiling,
	now time.Time,
) error {
	if caller.FailClosed {
		return errors.ForbiddenError("member_identity_required", "node", homeNodeID)
	}
	if snap == nil || snap.ExternalAuthz() || !caller.Active() {
		return nil
	}
	perNode := map[string][]string{}

	kinds, roles := snap.BindablePairs()
	rows, err := q.Query(ctx, `
		WITH target_bindings AS (
			SELECT b.node_id, b.role
			FROM bindings b
			WHERE b.member_id = $1 AND (b.expires_at IS NULL OR b.expires_at > $4)
			UNION ALL
			SELECT b.node_id, b.role
			FROM group_members gm
			JOIN bindings b ON b.group_id = gm.group_id
			WHERE gm.member_id = $1 AND (b.expires_at IS NULL OR b.expires_at > $4)
		)
		SELECT b.node_id, b.role, COALESCE(cr.permissions, '{}')
		FROM target_bindings b
		JOIN nodes bn ON bn.id = b.node_id
		LEFT JOIN custom_roles cr
		  ON $5 AND cr.id = b.role AND cr.root_id = bn.root_id AND bn.kind = ANY(cr.bindable_at)
		WHERE bn.status <> 'purged'
		  AND `+CountsWithCustomSQL("$2", "$3", "cr"),
		targetMemberID, kinds, roles, now, snap.CustomRoles)
	if err != nil {
		return err
	}
	rolesByNode := map[string][]string{}
	customByNode := map[string][]string{}
	var nid, role string
	var cperms []string
	if _, err := pgx.ForEachRow(rows, []any{&nid, &role, &cperms}, func() error {
		rolesByNode[nid] = append(rolesByNode[nid], role)
		if len(cperms) > 0 {
			customByNode[nid] = append(customByNode[nid], cperms...)
		}
		return nil
	}); err != nil {
		return err
	}
	for bnID, rs := range rolesByNode {
		granted := ResolveWithCustom(snap, rs, customByNode[bnID])
		if len(keyAllowedPerms) > 0 {
			granted = granted.Intersect(keyAllowedPerms)
		}
		if list := granted.List(); len(list) > 0 {
			perNode[bnID] = append(perNode[bnID], list...)
		}
	}
	return CheckNodePermissionMapTx(ctx, q, snap, perNode, caller, now)
}
