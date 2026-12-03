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
)

// HeaderCredentialPermissions is the gateway-forwarded header carrying a
// narrowed credential's allowed_permissions / JWT scopes (comma-separated, or
// empty when narrowed to zero permissions) so identity's Layer B ceiling
// check intersects against the active credential ceiling (S-3).
const (
	HeaderMemberID              = "X-Plat5-Member-Id"
	HeaderCredentialPermissions = "X-Plat5-Credential-Permissions"
)

// CallerCeiling carries the customer-plane caller identity and optional
// credential permission narrowing forwarded by the gateway. When MemberID is
// empty (operator/system calls), Layer B permission ceiling is bypassed.
type CallerCeiling struct {
	MemberID           string
	HasCredentialPerms bool
	CredentialPerms    []string
}

// Active reports whether Layer B customer permission-ceiling enforcement
// applies to this call.
func (c CallerCeiling) Active() bool {
	return c.MemberID != ""
}

type callerCeilingKey struct{}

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

// CallerFromFiber extracts CallerCeiling from the gateway-injected headers.
func CallerFromFiber(c fiber.Ctx) CallerCeiling {
	memberID := strings.TrimSpace(strings.Clone(c.Get(HeaderMemberID)))
	if memberID == "" {
		return CallerCeiling{}
	}
	raw := c.Request().Header.Peek(HeaderCredentialPermissions)
	if raw == nil {
		return CallerCeiling{MemberID: memberID}
	}
	var perms []string
	for _, part := range strings.Split(strings.Clone(string(raw)), ",") {
		if p := strings.TrimSpace(part); p != "" {
			perms = append(perms, p)
		}
	}
	return CallerCeiling{
		MemberID:           memberID,
		HasCredentialPerms: true,
		CredentialPerms:    perms,
	}
}

// Intersect narrows p by a credential's allowed permissions / JWT scopes.
func (p Permissions) Intersect(credPerms []string) Permissions {
	out := Permissions{Set: map[string]bool{}}
	credAll := false
	credSet := make(map[string]bool, len(credPerms))
	for _, cp := range credPerms {
		cp = strings.TrimSpace(cp)
		if cp == "" {
			continue
		}
		if cp == "*" {
			credAll = true
		}
		credSet[cp] = true
	}
	if p.All && credAll {
		out.All = true
		out.Set["*"] = true
		return out
	}
	if p.All {
		for cp := range credSet {
			out.Set[cp] = true
		}
		return out
	}
	if credAll {
		for perm := range p.Set {
			out.Set[perm] = true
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
func CheckNodePermissionMapTx(
	ctx context.Context,
	q dbx.Querier,
	snap *feed.Snapshot,
	perNode map[string][]string,
	caller CallerCeiling,
	now time.Time,
) error {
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
	held, heldCustom, err := HeldOnTargets(ctx, q, snap, targets, false, now)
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
// permission held by targetMemberID across the entire tree, optionally
// intersected with keyAllowedPerms (when creating/updating a narrowed SA key).
// When keyAllowedPerms is non-empty, caller must also hold keyAllowedPerms at
// homeNodeID so a caller cannot mint a key carrying permissions they lack.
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
	if snap == nil || snap.ExternalAuthz() || !caller.Active() {
		return nil
	}
	perNode := map[string][]string{}
	if len(keyAllowedPerms) > 0 {
		perNode[homeNodeID] = append(perNode[homeNodeID], keyAllowedPerms...)
	}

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
		WHERE bn.status = 'active'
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
