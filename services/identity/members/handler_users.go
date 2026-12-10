package members

import (
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/nodes"
)

// --- users ---

func (h *Handler) LookupUser(c fiber.Ctx) error {
	issuer, subject := strings.TrimSpace(c.Query("issuer")), strings.TrimSpace(c.Query("subject"))
	if issuer == "" {
		return errors.FieldError("issuer", "issuer is required.")
	}
	if subject == "" {
		return errors.FieldError("subject", "subject is required.")
	}
	u, err := h.store.LookupUser(c.Context(), issuer, subject)
	if err != nil {
		return mapErr(c, err, "failed to look up user", "user", "")
	}
	out := []UserResponse{}
	if u != nil {
		out = append(out, userResponse(u))
	}
	return c.JSON(fiber.Map{"users": out, "has_more": false})
}

func (h *Handler) LookupUsersInternal(c fiber.Ctx) error {
	var req struct {
		UserIDs []string `json:"user_ids"`
	}
	if err := httpx.InternalBody(c, &req); err != nil {
		return err
	}
	list, err := h.store.LookupUsers(c.Context(), req.UserIDs)
	if err != nil {
		return mapErr(c, err, "failed to look up users", "user", "")
	}
	out := make([]UserResponse, 0, len(list))
	for _, u := range list {
		out = append(out, userResponse(u))
	}
	return c.JSON(fiber.Map{"users": out})
}

func (h *Handler) GetUser(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	u, err := h.store.GetUser(c.Context(), userID)
	if err != nil {
		return mapErr(c, err, "failed to get user", "user", userID)
	}
	return c.JSON(userResponse(u))
}

// SetName is PATCH /users/{user_id} { name }: a string sets the user's
// name, null clears it. It reads no caller header.
func (h *Handler) SetName(c fiber.Ctx) error {
	var req struct {
		Name httpx.PatchField `json:"name"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	if !req.Name.Set {
		return errors.FieldError("name", "Nothing to update.")
	}
	name, err := httpx.DecodePatch[string](req.Name, "name")
	if err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	before, u, err := h.store.SetName(c.Context(), userID, name)
	if err != nil {
		return mapErr(c, err, "failed to set name", "user", userID)
	}
	d := auditx.Details{}
	d.ChangedPtr("name", before, u.Name)
	auditx.Set(c, d)
	return c.JSON(userResponse(u))
}

func (h *Handler) DeleteAccount(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	priorStatus, changed, err := h.store.DeleteAccount(c.Context(), userID)
	if err != nil {
		return mapErr(c, err, "failed to delete account", "user", userID)
	}
	if changed {
		d := auditx.Details{}
		d.Changed("status", priorStatus, StatusRemoved)
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) SetStatus(c fiber.Ctx) error {
	var req struct {
		Status string `json:"status"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	before, u, err := h.store.SetStatus(c.Context(), userID, req.Status)
	if err != nil {
		return mapErr(c, err, "failed to set status", "user", userID)
	}
	d := auditx.Details{}
	d.Changed("status", before, u.Status)
	auditx.Set(c, d)
	return c.JSON(userResponse(u))
}

func (h *Handler) GetUserRateLimitTier(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	tier, err := h.store.GetUserRateLimitTier(c.Context(), userID)
	if err != nil {
		return mapErr(c, err, "failed to get user rate limit tier", "user", userID)
	}
	return c.JSON(nodes.RateLimitTierResponse{RateLimitTier: tier})
}

func (h *Handler) SetUserRateLimitTier(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	var req struct {
		RateLimitTier httpx.PatchField `json:"rate_limit_tier"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	if !req.RateLimitTier.Set {
		return errors.FieldError("rate_limit_tier", "Nothing to update.")
	}
	tier, err := httpx.DecodePatch[string](req.RateLimitTier, "rate_limit_tier")
	if err != nil {
		return err
	}
	before, after, err := h.store.SetUserRateLimitTier(c.Context(), h.src.Current(), userID, tier)
	if err != nil {
		return mapErr(c, err, "failed to set user rate limit tier", "user", userID)
	}
	d := auditx.Details{}
	d.ChangedPtr("rate_limit_tier", before, after)
	auditx.Set(c, d)
	return c.JSON(nodes.RateLimitTierResponse{RateLimitTier: after})
}

func (h *Handler) UserNodes(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	deleted, err := listStatus(c)
	if err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	ctx := access.WithCredentialScope(c.Context(), access.CredentialScopeFromFiber(c))
	list, hasMore, err := h.store.ListUserNodes(ctx, h.src.Current(), userID, c.Query("kind"), deleted, limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list nodes", "user", userID)
	}
	return nodes.RespondList(c, h.store.nodes, list, hasMore)
}

func (h *Handler) UserMemberships(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	filter := UserMembershipFilter{
		Kind:       strings.TrimSpace(c.Query("kind")),
		Status:     strings.TrimSpace(c.Query("status")),
		RootStatus: strings.TrimSpace(c.Query("root_status")),
	}
	ctx := access.WithCredentialScope(c.Context(), access.CredentialScopeFromFiber(c))
	list, hasMore, err := h.store.ListUserMemberships(ctx, h.src.Current(), userID, filter, limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list memberships", "user", userID)
	}
	out := make([]UserMembershipResponse, 0, len(list))
	for _, m := range list {
		out = append(out, UserMembershipResponse{
			MemberID: m.MemberID,
			Status:   m.Status,
			Root: UserMembershipRootResponse{
				ID:          m.Root.ID,
				Kind:        m.Root.Kind,
				Slug:        m.Root.Slug,
				DisplayName: m.Root.DisplayName,
				Status:      m.Root.Status,
			},
		})
	}
	return c.JSON(fiber.Map{"memberships": out, "has_more": hasMore})
}

// --- IdP links (/users/{user_id}/idp-links) ---

func (h *Handler) ListIdPLinks(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	list, err := h.store.ListIdPLinks(c.Context(), userID)
	if err != nil {
		return mapErr(c, err, "failed to list IdP links", "user", userID)
	}
	out := make([]IdPLinkResponse, 0, len(list))
	for _, l := range list {
		out = append(out, idpLinkResponse(l))
	}
	return c.JSON(fiber.Map{"idp_links": out})
}

func (h *Handler) AddIdPLink(c fiber.Ctx) error {
	var req struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	link, err := h.store.AddIdPLink(c.Context(), userID, req.Issuer, req.Subject)
	if err != nil {
		return mapErr(c, err, "failed to add IdP link", "user", userID)
	}
	auditx.Set(c, auditx.Details{"idp_link_id": link.ID, "issuer": link.Issuer, "subject": link.Subject})
	auditx.SetCreated(c, link.ID)
	return c.Status(fiber.StatusCreated).JSON(idpLinkResponse(link))
}

func (h *Handler) DeleteIdPLink(c fiber.Ctx) error {
	userID := httpx.PathParam(c, "user_id")
	linkID := httpx.PathParam(c, "link_id")
	removed, err := h.store.DeleteIdPLink(c.Context(), userID, linkID)
	if err != nil {
		return mapErr(c, err, "failed to delete IdP link", "user", userID)
	}
	if removed != nil {
		auditx.Set(c, auditx.Details{"idp_link_id": removed.ID, "issuer": removed.Issuer, "subject": removed.Subject})
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// --- service accounts ---

type CreateServiceAccountRequest struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

func (h *Handler) ListServiceAccounts(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListServiceAccounts(c.Context(), httpx.PathParam(c, "node_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list service accounts", "service_account", "")
	}
	out := make([]ServiceAccountResponse, 0, len(list))
	for _, sa := range list {
		out = append(out, serviceAccountResponse(sa))
	}
	return c.JSON(fiber.Map{"service_accounts": out, "has_more": hasMore})
}

func (h *Handler) CreateServiceAccount(c fiber.Ctx) error {
	var req CreateServiceAccountRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	sa, b, err := h.store.CreateServiceAccount(ctx, h.src.Current(), nodeID, req.Name, req.Role)
	if err != nil {
		return mapErr(c, err, "failed to create service account", "service_account", "")
	}
	d := auditx.Details{"member_id": sa.ID}
	if b != nil {
		d["binding_id"] = b.ID
	}
	auditx.Set(c, d)
	auditx.SetCreated(c, sa.ID)
	return c.Status(fiber.StatusCreated).JSON(serviceAccountResponse(sa))
}

func (h *Handler) GetServiceAccount(c fiber.Ctx) error {
	saID := httpx.PathParam(c, "service_account_id")
	sa, err := h.store.GetServiceAccount(c.Context(), httpx.PathParam(c, "node_id"), saID)
	if err != nil {
		return mapErr(c, err, "failed to get service account", "service_account", saID)
	}
	return c.JSON(serviceAccountResponse(sa))
}

func (h *Handler) RenameServiceAccount(c fiber.Ctx) error {
	var req struct {
		Name *string `json:"name"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	if req.Name == nil {
		return errors.FieldError("name", "Nothing to update.")
	}
	saID := httpx.PathParam(c, "service_account_id")
	before, sa, err := h.store.RenameServiceAccount(c.Context(), httpx.PathParam(c, "node_id"), saID, *req.Name)
	if err != nil {
		return mapErr(c, err, "failed to rename service account", "service_account", saID)
	}
	d := auditx.Details{}
	d.Changed("name", before, sa.Name)
	auditx.Set(c, d)
	return c.JSON(serviceAccountResponse(sa))
}

func (h *Handler) DeleteServiceAccount(c fiber.Ctx) error {
	saID := httpx.PathParam(c, "service_account_id")
	priorStatus, changed, err := h.store.DeleteServiceAccount(c.Context(), httpx.PathParam(c, "node_id"), saID)
	if err != nil {
		return mapErr(c, err, "failed to delete service account", "service_account", saID)
	}
	if changed {
		d := auditx.Details{"member_id": saID}
		d.Changed("status", priorStatus, StatusRemoved)
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// --- personal user keys (/users/{user_id}/keys) ---

func (h *Handler) ListUserKeys(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListUserKeys(c.Context(), httpx.PathParam(c, "user_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list keys", "key", "")
	}
	out := make([]UserKeyResponse, 0, len(list))
	for _, k := range list {
		out = append(out, userKeyResponse(k))
	}
	return c.JSON(fiber.Map{"keys": out, "has_more": hasMore})
}

func (h *Handler) CreateUserKey(c fiber.Ctx) error {
	var req struct {
		Name               string           `json:"name"`
		AllowedCIDRs       []string         `json:"allowed_cidrs"`
		AllowedPermissions []string         `json:"allowed_permissions"`
		AllowedRoots       []string         `json:"allowed_roots"`
		AllowUserScope     *bool            `json:"allow_user_scope"`
		AllowTreeScope     *bool            `json:"allow_tree_scope"`
		ExpiresAt          httpx.PatchField `json:"expires_at"`
		ExpiresIn          httpx.PatchField `json:"expires_in"`
	}
	if err := httpx.OptionalBody(c, &req); err != nil {
		return err
	}
	_, expiresAt, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return err
	}
	k, err := h.store.CreateUserKey(c.Context(), httpx.PathParam(c, "user_id"), UserKeyCreate{
		Name:               req.Name,
		AllowedCIDRs:       req.AllowedCIDRs,
		AllowedPermissions: req.AllowedPermissions,
		AllowedRoots:       req.AllowedRoots,
		AllowUserScope:     req.AllowUserScope,
		AllowTreeScope:     req.AllowTreeScope,
		ExpiresAt:          expiresAt,
	})
	if err != nil {
		return mapErr(c, err, "failed to create key", "key", "")
	}
	auditx.Set(c, auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix})
	auditx.SetCreated(c, k.ID)
	return c.Status(fiber.StatusCreated).JSON(userKeyResponse(k))
}

func decodeSlicePatch(f httpx.PatchField, field string) (*[]string, error) {
	v, err := httpx.DecodePatch[[]string](f, field)
	if err != nil {
		return nil, err
	}
	if v == nil {
		empty := []string{}
		return &empty, nil
	}
	return v, nil
}

func (h *Handler) PatchUserKey(c fiber.Ctx) error {
	var req struct {
		Name               httpx.PatchField `json:"name"`
		AllowedCIDRs       httpx.PatchField `json:"allowed_cidrs"`
		AllowedPermissions httpx.PatchField `json:"allowed_permissions"`
		AllowedRoots       httpx.PatchField `json:"allowed_roots"`
		AllowUserScope     httpx.PatchField `json:"allow_user_scope"`
		AllowTreeScope     httpx.PatchField `json:"allow_tree_scope"`
		ExpiresAt          httpx.PatchField `json:"expires_at"`
		ExpiresIn          httpx.PatchField `json:"expires_in"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	if !req.Name.Set && !req.AllowedCIDRs.Set && !req.AllowedPermissions.Set && !req.AllowedRoots.Set && !req.AllowUserScope.Set && !req.AllowTreeScope.Set && !req.ExpiresAt.Set && !req.ExpiresIn.Set {
		return errors.FieldError("", "Nothing to update.")
	}
	var patch UserKeyPatch
	if req.Name.Set {
		name, err := httpx.DecodeRequiredPatch[string](req.Name, "name")
		if err != nil {
			return err
		}
		patch.Name = &name
	}
	if req.AllowedCIDRs.Set {
		cidrs, err := decodeSlicePatch(req.AllowedCIDRs, "allowed_cidrs")
		if err != nil {
			return err
		}
		patch.AllowedCIDRs = cidrs
	}
	if req.AllowedPermissions.Set {
		perms, err := decodeSlicePatch(req.AllowedPermissions, "allowed_permissions")
		if err != nil {
			return err
		}
		patch.AllowedPermissions = perms
	}
	if req.AllowedRoots.Set {
		roots, err := decodeSlicePatch(req.AllowedRoots, "allowed_roots")
		if err != nil {
			return err
		}
		patch.AllowedRoots = roots
	}
	if req.AllowUserScope.Set {
		v, err := httpx.DecodeRequiredPatch[bool](req.AllowUserScope, "allow_user_scope")
		if err != nil {
			return err
		}
		patch.AllowUserScope = &v
	}
	if req.AllowTreeScope.Set {
		v, err := httpx.DecodeRequiredPatch[bool](req.AllowTreeScope, "allow_tree_scope")
		if err != nil {
			return err
		}
		patch.AllowTreeScope = &v
	}
	expSet, expVal, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return err
	}
	patch.ExpiresAtSet = expSet
	patch.ExpiresAt = expVal

	keyID := httpx.PathParam(c, "key_id")
	before, after, err := h.store.UpdateUserKey(c.Context(), httpx.PathParam(c, "user_id"), keyID, patch)
	if err != nil {
		return mapErr(c, err, "failed to update key", "key", keyID)
	}
	d := auditx.Details{}
	d.Changed("name", before.Name, after.Name)
	if !slices.Equal(before.AllowedCIDRs, after.AllowedCIDRs) {
		d["allowed_cidrs"] = auditx.Change{From: before.AllowedCIDRs, To: after.AllowedCIDRs}
	}
	if !slices.Equal(before.AllowedPermissions, after.AllowedPermissions) {
		d["allowed_permissions"] = auditx.Change{From: before.AllowedPermissions, To: after.AllowedPermissions}
	}
	if !slices.Equal(before.AllowedRoots, after.AllowedRoots) {
		d["allowed_roots"] = auditx.Change{From: before.AllowedRoots, To: after.AllowedRoots}
	}
	if before.AllowUserScope != after.AllowUserScope {
		d["allow_user_scope"] = auditx.Change{From: before.AllowUserScope, To: after.AllowUserScope}
	}
	if before.AllowTreeScope != after.AllowTreeScope {
		d["allow_tree_scope"] = auditx.Change{From: before.AllowTreeScope, To: after.AllowTreeScope}
	}
	d.ChangedPtr("expires_at", httpx.FormatTimePtr(before.ExpiresAt), httpx.FormatTimePtr(after.ExpiresAt))
	auditx.Set(c, d)
	return c.JSON(userKeyResponse(after))
}

func (h *Handler) RevokeUserKey(c fiber.Ctx) error {
	keyID := httpx.PathParam(c, "key_id")
	k, changed, err := h.store.RevokeUserKey(c.Context(), httpx.PathParam(c, "user_id"), keyID)
	if err != nil {
		return mapErr(c, err, "failed to revoke key", "key", keyID)
	}
	if changed {
		d := auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix}
		d.ChangedPtr("revoked_at", nil, httpx.FormatTimePtr(k.RevokedAt))
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// --- member & service account keys (member_api_keys / service_account_api_keys) ---

func (h *Handler) parseMemberKeyCreate(c fiber.Ctx) (MemberKeyCreate, error) {
	var req struct {
		Name               string           `json:"name"`
		AllowedCIDRs       []string         `json:"allowed_cidrs"`
		AllowedPermissions []string         `json:"allowed_permissions"`
		AllowedRoots       httpx.PatchField `json:"allowed_roots"`
		ExpiresAt          httpx.PatchField `json:"expires_at"`
		ExpiresIn          httpx.PatchField `json:"expires_in"`
	}
	if err := httpx.OptionalBody(c, &req); err != nil {
		return MemberKeyCreate{}, err
	}
	if req.AllowedRoots.Set {
		return MemberKeyCreate{}, errors.FieldError("allowed_roots", "Member keys are scoped to a single root and cannot set allowed_roots.")
	}
	_, expiresAt, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return MemberKeyCreate{}, err
	}
	return MemberKeyCreate{
		Name:               req.Name,
		AllowedCIDRs:       req.AllowedCIDRs,
		AllowedPermissions: req.AllowedPermissions,
		ExpiresAt:          expiresAt,
	}, nil
}

func (h *Handler) parseMemberKeyPatch(c fiber.Ctx) (MemberKeyPatch, error) {
	var req struct {
		Name               httpx.PatchField `json:"name"`
		AllowedCIDRs       httpx.PatchField `json:"allowed_cidrs"`
		AllowedPermissions httpx.PatchField `json:"allowed_permissions"`
		AllowedRoots       httpx.PatchField `json:"allowed_roots"`
		ExpiresAt          httpx.PatchField `json:"expires_at"`
		ExpiresIn          httpx.PatchField `json:"expires_in"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return MemberKeyPatch{}, err
	}
	if req.AllowedRoots.Set {
		return MemberKeyPatch{}, errors.FieldError("allowed_roots", "Member keys are scoped to a single root and cannot set allowed_roots.")
	}
	if !req.Name.Set && !req.AllowedCIDRs.Set && !req.AllowedPermissions.Set && !req.ExpiresAt.Set && !req.ExpiresIn.Set {
		return MemberKeyPatch{}, errors.FieldError("", "Nothing to update.")
	}
	var patch MemberKeyPatch
	if req.Name.Set {
		name, err := httpx.DecodeRequiredPatch[string](req.Name, "name")
		if err != nil {
			return MemberKeyPatch{}, err
		}
		patch.Name = &name
	}
	if req.AllowedCIDRs.Set {
		cidrs, err := decodeSlicePatch(req.AllowedCIDRs, "allowed_cidrs")
		if err != nil {
			return MemberKeyPatch{}, err
		}
		patch.AllowedCIDRs = cidrs
	}
	if req.AllowedPermissions.Set {
		perms, err := decodeSlicePatch(req.AllowedPermissions, "allowed_permissions")
		if err != nil {
			return MemberKeyPatch{}, err
		}
		patch.AllowedPermissions = perms
	}
	expSet, expVal, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return MemberKeyPatch{}, err
	}
	patch.ExpiresAtSet = expSet
	patch.ExpiresAt = expVal
	return patch, nil
}

func respondMemberKeyList(c fiber.Ctx, list []*MemberKey, hasMore bool) error {
	out := make([]MemberKeyResponse, 0, len(list))
	for _, k := range list {
		out = append(out, memberKeyResponse(k))
	}
	return c.JSON(fiber.Map{"keys": out, "has_more": hasMore})
}

func setMemberKeyPatchAudit(c fiber.Ctx, before, after *MemberKey) {
	d := auditx.Details{}
	d.Changed("name", before.Name, after.Name)
	if !slices.Equal(before.AllowedCIDRs, after.AllowedCIDRs) {
		d["allowed_cidrs"] = auditx.Change{From: before.AllowedCIDRs, To: after.AllowedCIDRs}
	}
	if !slices.Equal(before.AllowedPermissions, after.AllowedPermissions) {
		d["allowed_permissions"] = auditx.Change{From: before.AllowedPermissions, To: after.AllowedPermissions}
	}
	d.ChangedPtr("expires_at", httpx.FormatTimePtr(before.ExpiresAt), httpx.FormatTimePtr(after.ExpiresAt))
	auditx.Set(c, d)
}

func (h *Handler) ListMemberKeys(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListMemberKeys(c.Context(), httpx.PathParam(c, "node_id"), httpx.PathParam(c, "member_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list keys", "key", "")
	}
	return respondMemberKeyList(c, list, hasMore)
}

func (h *Handler) CreateMemberKey(c fiber.Ctx) error {
	in, err := h.parseMemberKeyCreate(c)
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	k, err := h.store.CreateMemberKey(ctx, h.src.Current(), nodeID, httpx.PathParam(c, "member_id"), in)
	if err != nil {
		return mapErr(c, err, "failed to create key", "key", "")
	}
	auditx.Set(c, auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix})
	auditx.SetCreated(c, k.ID)
	return c.Status(fiber.StatusCreated).JSON(memberKeyResponse(k))
}

func (h *Handler) PatchMemberKey(c fiber.Ctx) error {
	patch, err := h.parseMemberKeyPatch(c)
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	keyID := httpx.PathParam(c, "key_id")
	before, after, err := h.store.UpdateMemberKey(ctx, h.src.Current(), nodeID, httpx.PathParam(c, "member_id"), keyID, patch)
	if err != nil {
		return mapErr(c, err, "failed to update key", "key", keyID)
	}
	setMemberKeyPatchAudit(c, before, after)
	return c.JSON(memberKeyResponse(after))
}

func (h *Handler) RevokeMemberKey(c fiber.Ctx) error {
	keyID := httpx.PathParam(c, "key_id")
	k, changed, err := h.store.RevokeMemberKey(c.Context(), httpx.PathParam(c, "node_id"), httpx.PathParam(c, "member_id"), keyID)
	if err != nil {
		return mapErr(c, err, "failed to revoke key", "key", keyID)
	}
	if changed {
		d := auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix}
		d.ChangedPtr("revoked_at", nil, httpx.FormatTimePtr(k.RevokedAt))
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) ListServiceAccountKeys(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListServiceAccountKeys(c.Context(), httpx.PathParam(c, "node_id"), httpx.PathParam(c, "service_account_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list keys", "key", "")
	}
	return respondMemberKeyList(c, list, hasMore)
}

func (h *Handler) CreateServiceAccountKey(c fiber.Ctx) error {
	in, err := h.parseMemberKeyCreate(c)
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	k, err := h.store.CreateServiceAccountKey(ctx, h.src.Current(), nodeID, httpx.PathParam(c, "service_account_id"), in)
	if err != nil {
		return mapErr(c, err, "failed to create key", "key", "")
	}
	auditx.Set(c, auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix})
	auditx.SetCreated(c, k.ID)
	return c.Status(fiber.StatusCreated).JSON(memberKeyResponse(k))
}

func (h *Handler) PatchServiceAccountKey(c fiber.Ctx) error {
	patch, err := h.parseMemberKeyPatch(c)
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	keyID := httpx.PathParam(c, "key_id")
	before, after, err := h.store.UpdateServiceAccountKey(ctx, h.src.Current(), nodeID, httpx.PathParam(c, "service_account_id"), keyID, patch)
	if err != nil {
		return mapErr(c, err, "failed to update key", "key", keyID)
	}
	setMemberKeyPatchAudit(c, before, after)
	return c.JSON(memberKeyResponse(after))
}

func (h *Handler) RevokeServiceAccountKey(c fiber.Ctx) error {
	keyID := httpx.PathParam(c, "key_id")
	k, changed, err := h.store.RevokeServiceAccountKey(c.Context(), httpx.PathParam(c, "node_id"), httpx.PathParam(c, "service_account_id"), keyID)
	if err != nil {
		return mapErr(c, err, "failed to revoke key", "key", keyID)
	}
	if changed {
		d := auditx.Details{"key_id": k.ID, "key_prefix": k.KeyPrefix}
		d.ChangedPtr("revoked_at", nil, httpx.FormatTimePtr(k.RevokedAt))
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
