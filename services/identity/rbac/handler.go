package rbac

import (
	stderrors "errors"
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

// Handler serves Plat5's built-in RBAC routes (roles, permissions, bindings,
// groups) plus GET /nodes/:node_id/memberships/:member_id.
type Handler struct {
	store *Store
	src   *feed.Source
}

func NewHandler(store *Store, src *feed.Source) *Handler {
	return &Handler{store: store, src: src}
}

func (h *Handler) Mount(r fiber.Router) {
	r.Get("/nodes/:node_id/roles", h.Roles)
	r.Post("/nodes/:node_id/roles", h.CreateRole)
	r.Get("/nodes/:node_id/roles/:role_id", h.GetRole)
	r.Patch("/nodes/:node_id/roles/:role_id", h.PatchRole)
	r.Delete("/nodes/:node_id/roles/:role_id", h.DeleteRole)
	r.Get("/nodes/:node_id/permissions", h.ListPermissions)

	r.Get("/nodes/:node_id/bindings", h.ListBindings)
	r.Post("/nodes/:node_id/bindings", h.CreateBinding)
	r.Patch("/nodes/:node_id/bindings/:binding_id", h.PatchBinding)
	r.Delete("/nodes/:node_id/bindings/:binding_id", h.DeleteBinding)
	r.Get("/nodes/:node_id/memberships/:member_id", h.Membership)

	r.Get("/nodes/:node_id/groups", h.ListGroups)
	r.Post("/nodes/:node_id/groups", h.CreateGroup)
	r.Get("/nodes/:node_id/groups/:group_id", h.GetGroup)
	r.Patch("/nodes/:node_id/groups/:group_id", h.RenameGroup)
	r.Delete("/nodes/:node_id/groups/:group_id", h.DeleteGroup)
	r.Get("/nodes/:node_id/groups/:group_id/members", h.ListGroupMembers)
	r.Post("/nodes/:node_id/groups/:group_id/members", h.AddGroupMember)
	r.Delete("/nodes/:node_id/groups/:group_id/members/:member_id", h.RemoveGroupMember)
}

// --- response shapes ---

type BindingResponse struct {
	ID        string  `json:"id"`
	MemberID  *string `json:"member_id"`
	GroupID   *string `json:"group_id"`
	NodeID    string  `json:"node_id"`
	Role      string  `json:"role"`
	Inherited bool    `json:"inherited"`
	ExpiresAt *string `json:"expires_at"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type GroupResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RootID    string `json:"root_id"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type MemberResponse struct {
	ID     string  `json:"id"`
	Type   string  `json:"type"`
	Name   *string `json:"name"`
	Email  *string `json:"email"`
	Status string  `json:"status"`
}

type MembershipResponse struct {
	MemberID    string            `json:"member_id"`
	Status      string            `json:"status"`
	Bindings    []BindingResponse `json:"bindings"`
	Permissions *[]string         `json:"permissions,omitempty"`
}

type RoleResponse struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description,omitempty"`
	Source      string    `json:"source"`
	Permissions *[]string `json:"permissions,omitempty"`
	BindableAt  []string  `json:"bindable_at"`
	CreatedAt   *string   `json:"created_at,omitempty"`
	UpdatedAt   *string   `json:"updated_at,omitempty"`
}

type RolesResponse struct {
	Roles       []RoleResponse `json:"roles"`
	CreatorRole string         `json:"creator_role"`
}

func bindingResponse(b *Binding) BindingResponse {
	return BindingResponse{
		ID:        b.ID,
		MemberID:  b.MemberID,
		GroupID:   b.GroupID,
		NodeID:    b.NodeID,
		Role:      b.Role,
		Inherited: b.Inherited,
		ExpiresAt: httpx.FormatTimePtr(b.ExpiresAt),
		CreatedAt: httpx.FormatTime(b.CreatedAt),
		UpdatedAt: httpx.FormatTime(b.UpdatedAt),
	}
}

func bindingResponses(list []*Binding) []BindingResponse {
	out := make([]BindingResponse, 0, len(list))
	for _, b := range list {
		out = append(out, bindingResponse(b))
	}
	return out
}

func groupResponse(g *Group) GroupResponse {
	return GroupResponse{
		ID:        g.ID,
		Name:      g.Name,
		RootID:    g.RootID,
		CreatedAt: httpx.FormatTime(g.CreatedAt),
		UpdatedAt: httpx.FormatTime(g.UpdatedAt),
	}
}

func memberResponse(m *MemberView) MemberResponse {
	return MemberResponse{
		ID:     m.ID,
		Type:   m.Type,
		Name:   m.Name,
		Email:  m.Email,
		Status: m.Status(),
	}
}

func roleResponse(r RoleView, externalAuthz bool) RoleResponse {
	var permsPtr *[]string
	if !externalAuthz {
		p := r.Permissions
		if p == nil {
			p = []string{}
		}
		permsPtr = &p
	}
	return RoleResponse{
		ID:          r.ID,
		DisplayName: r.DisplayName,
		Description: r.Description,
		Source:      r.Source,
		Permissions: permsPtr,
		BindableAt:  r.BindableAt,
		CreatedAt:   httpx.FormatTimePtr(r.CreatedAt),
		UpdatedAt:   httpx.FormatTimePtr(r.UpdatedAt),
	}
}

func mapErr(c fiber.Ctx, err error, msg, resource, resourceID string) error {
	var resID any
	if resourceID != "" {
		resID = resourceID
	}
	if stderrors.Is(err, ErrDisabled) {
		return errors.NotFoundError("rbac", nil)
	}
	if stderrors.Is(err, nodes.ErrNotFound) {
		return errors.NotFoundError("node", httpx.PathParam(c, "node_id"))
	}
	return httpx.MapDB(c.Context(), err, msg, httpx.DBErr{NotFound: ErrNotFound, Resource: resource, ResourceID: resID})
}

// --- bindings ---

type CreateBindingRequest struct {
	MemberID  string           `json:"member_id"`
	GroupID   string           `json:"group_id"`
	Role      string           `json:"role"`
	ExpiresAt httpx.PatchField `json:"expires_at"`
	ExpiresIn httpx.PatchField `json:"expires_in"`
}

type PatchBindingRequest struct {
	Role      httpx.PatchField `json:"role"`
	ExpiresAt httpx.PatchField `json:"expires_at"`
	ExpiresIn httpx.PatchField `json:"expires_in"`
}

func (h *Handler) ListBindings(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("binding", nil)
	}
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	inherited := true
	switch c.Query("inherited") {
	case "", "true":
	case "false":
		inherited = false
	default:
		return errors.FieldError("inherited", "inherited must be true or false.")
	}
	filter := BindingsFilter{
		Inherited: inherited,
		MemberID:  strings.TrimSpace(c.Query("member_id")),
		GroupID:   strings.TrimSpace(c.Query("group_id")),
	}
	list, hasMore, err := h.store.ListBindings(c.Context(), snap, httpx.PathParam(c, "node_id"), filter, limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list bindings", "binding", "")
	}
	return c.JSON(fiber.Map{"bindings": bindingResponses(list), "has_more": hasMore})
}

func (h *Handler) CreateBinding(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("binding", nil)
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	var req CreateBindingRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	memberID := strings.TrimSpace(req.MemberID)
	groupID := strings.TrimSpace(req.GroupID)
	if (memberID == "") == (groupID == "") {
		if memberID == "" {
			return errors.FieldError("member_id", "Choose a member or a group.")
		}
		return errors.FieldError("group_id", "Send either member_id or group_id, not both.")
	}
	_, expiresAt, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return err
	}
	var b *Binding
	if groupID != "" {
		b, err = h.store.CreateGroupBinding(ctx, snap, nodeID, groupID, req.Role, expiresAt)
	} else {
		b, err = h.store.CreateBinding(ctx, snap, nodeID, memberID, req.Role, expiresAt)
	}
	if err != nil {
		return mapErr(c, err, "failed to create binding", "binding", "")
	}
	auditx.Set(c, auditx.Details{"binding_id": b.ID})
	auditx.SetCreated(c, b.ID)
	return c.Status(fiber.StatusCreated).JSON(bindingResponse(b))
}

func (h *Handler) PatchBinding(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("binding", nil)
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	var req PatchBindingRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	var patch BindingPatch
	if req.Role.Set {
		role, err := httpx.DecodeRequiredPatch[string](req.Role, "role")
		if err != nil {
			return err
		}
		patch.Role = &role
	}
	expSet, expVal, err := httpx.ParseExpiry(req.ExpiresAt, req.ExpiresIn, h.store.now().UTC(), feed.ParseDuration)
	if err != nil {
		return err
	}
	patch.ExpiresAtSet = expSet
	patch.ExpiresAt = expVal
	bindingID := httpx.PathParam(c, "binding_id")
	before, after, err := h.store.PatchBinding(ctx, snap, nodeID, bindingID, patch)
	if err != nil {
		return mapErr(c, err, "failed to update binding", "binding", bindingID)
	}
	d := auditx.Details{}
	d.Changed("role", before.Role, after.Role)
	d.ChangedPtr("expires_at", httpx.FormatTimePtr(before.ExpiresAt), httpx.FormatTimePtr(after.ExpiresAt))
	auditx.Set(c, d)
	return c.JSON(bindingResponse(after))
}

func (h *Handler) DeleteBinding(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("binding", nil)
	}
	bindingID := httpx.PathParam(c, "binding_id")
	b, err := h.store.DeleteBinding(c.Context(), snap, httpx.PathParam(c, "node_id"), bindingID)
	if err != nil {
		return mapErr(c, err, "failed to delete binding", "binding", bindingID)
	}
	if b != nil {
		d := auditx.Details{"binding_id": b.ID, "role": auditx.Change{From: b.Role, To: nil}}
		if b.MemberID != nil {
			d["member_id"] = *b.MemberID
		} else if b.GroupID != nil {
			d["group_id"] = *b.GroupID
		}
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) Membership(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("rbac", nil)
	}
	memberID := httpx.PathParam(c, "member_id")
	m, err := h.store.Membership(c.Context(), snap, httpx.PathParam(c, "node_id"), memberID)
	if err != nil {
		return mapErr(c, err, "failed to read membership", "member", memberID)
	}
	return c.JSON(MembershipResponse{
		MemberID:    m.MemberID,
		Status:      m.Status,
		Bindings:    bindingResponses(m.Bindings),
		Permissions: m.Permissions,
	})
}

// --- groups ---

type GroupNameRequest struct {
	Name string `json:"name"`
}

type AddGroupMemberRequest struct {
	MemberID string `json:"member_id"`
}

func (h *Handler) ListGroups(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListGroups(c.Context(), snap, httpx.PathParam(c, "node_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list groups", "group", "")
	}
	out := make([]GroupResponse, 0, len(list))
	for _, g := range list {
		out = append(out, groupResponse(g))
	}
	return c.JSON(fiber.Map{"groups": out, "has_more": hasMore})
}

func (h *Handler) CreateGroup(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	var req GroupNameRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	g, err := h.store.CreateGroup(c.Context(), snap, httpx.PathParam(c, "node_id"), req.Name)
	if err != nil {
		return mapErr(c, err, "failed to create group", "group", "")
	}
	auditx.Set(c, auditx.Details{"group_id": g.ID})
	auditx.SetCreated(c, g.ID)
	return c.Status(fiber.StatusCreated).JSON(groupResponse(g))
}

func (h *Handler) GetGroup(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	groupID := httpx.PathParam(c, "group_id")
	g, err := h.store.GetGroup(c.Context(), snap, httpx.PathParam(c, "node_id"), groupID)
	if err != nil {
		return mapErr(c, err, "failed to get group", "group", groupID)
	}
	return c.JSON(groupResponse(g))
}

func (h *Handler) RenameGroup(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	var req GroupNameRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	groupID := httpx.PathParam(c, "group_id")
	before, after, err := h.store.RenameGroup(c.Context(), snap, httpx.PathParam(c, "node_id"), groupID, req.Name)
	if err != nil {
		return mapErr(c, err, "failed to rename group", "group", groupID)
	}
	d := auditx.Details{}
	d.Changed("name", before, after.Name)
	auditx.Set(c, d)
	return c.JSON(groupResponse(after))
}

func (h *Handler) DeleteGroup(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	groupID := httpx.PathParam(c, "group_id")
	g, err := h.store.DeleteGroup(c.Context(), snap, httpx.PathParam(c, "node_id"), groupID)
	if err != nil {
		return mapErr(c, err, "failed to delete group", "group", groupID)
	}
	if g != nil {
		auditx.Set(c, auditx.Details{"group_id": g.ID, "name": auditx.Change{From: g.Name, To: nil}})
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) ListGroupMembers(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	groupID := httpx.PathParam(c, "group_id")
	list, hasMore, err := h.store.ListGroupMembers(c.Context(), snap, httpx.PathParam(c, "node_id"), groupID, limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list group members", "group", groupID)
	}
	out := make([]MemberResponse, 0, len(list))
	for _, m := range list {
		out = append(out, memberResponse(m))
	}
	return c.JSON(fiber.Map{"members": out, "has_more": hasMore})
}

func (h *Handler) AddGroupMember(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	var req AddGroupMemberRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	groupID := httpx.PathParam(c, "group_id")
	memberID := strings.TrimSpace(req.MemberID)
	m, err := h.store.AddGroupMember(ctx, snap, nodeID, groupID, memberID)
	if err != nil {
		return mapErr(c, err, "failed to add group member", "group", groupID)
	}
	auditx.Set(c, auditx.Details{"group_id": groupID, "member_id": m.ID})
	return c.Status(fiber.StatusCreated).JSON(memberResponse(m))
}

func (h *Handler) RemoveGroupMember(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("group", nil)
	}
	groupID := httpx.PathParam(c, "group_id")
	memberID := httpx.PathParam(c, "member_id")
	changed, err := h.store.RemoveGroupMember(c.Context(), snap, httpx.PathParam(c, "node_id"), groupID, memberID)
	if err != nil {
		return mapErr(c, err, "failed to remove group member", "group", groupID)
	}
	if changed {
		auditx.Set(c, auditx.Details{"group_id": groupID, "member_id": memberID})
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// --- roles & permissions ---

func (h *Handler) Roles(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("role", nil)
	}
	all := false
	switch c.Query("all") {
	case "", "false":
	case "true":
		all = true
	default:
		return errors.FieldError("all", "all must be true or false.")
	}
	roles, creatorRole, err := h.store.ListRoles(c.Context(), snap, httpx.PathParam(c, "node_id"), all)
	if err != nil {
		return mapErr(c, err, "failed to list roles", "role", "")
	}
	out := RolesResponse{Roles: make([]RoleResponse, 0, len(roles)), CreatorRole: creatorRole}
	for _, r := range roles {
		out.Roles = append(out.Roles, roleResponse(r, snap.ExternalAuthz()))
	}
	return c.JSON(out)
}

type CreateRoleRequest struct {
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	BindableAt  []string `json:"bindable_at"`
}

type PatchRoleRequest struct {
	DisplayName *string   `json:"display_name"`
	Description *string   `json:"description"`
	Permissions *[]string `json:"permissions"`
	BindableAt  *[]string `json:"bindable_at"`
}

func (h *Handler) CreateRole(c fiber.Ctx) error {
	snap := h.src.Current()
	if snap.ExternalAuthz() {
		return errors.NotFoundError("role", nil)
	}
	var req CreateRoleRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	r, err := h.store.CreateCustomRole(ctx, snap, nodeID, CustomRoleInput(req))
	if err != nil {
		return mapErr(c, err, "failed to create role", "role", "")
	}
	auditx.Set(c, auditx.Details{"role_id": r.ID})
	auditx.SetCreated(c, r.ID)
	return c.Status(fiber.StatusCreated).JSON(roleResponse(*r, false))
}

func (h *Handler) GetRole(c fiber.Ctx) error {
	snap := h.src.Current()
	if !snap.ManagesRoles() {
		return errors.NotFoundError("role", nil)
	}
	roleID := httpx.PathParam(c, "role_id")
	r, err := h.store.GetRole(c.Context(), snap, httpx.PathParam(c, "node_id"), roleID)
	if err != nil {
		return mapErr(c, err, "failed to get role", "role", roleID)
	}
	return c.JSON(roleResponse(*r, snap.ExternalAuthz()))
}

func (h *Handler) PatchRole(c fiber.Ctx) error {
	snap := h.src.Current()
	if snap.ExternalAuthz() {
		return errors.NotFoundError("role", nil)
	}
	var req PatchRoleRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	roleID := httpx.PathParam(c, "role_id")
	before, after, err := h.store.PatchCustomRole(ctx, snap, nodeID, roleID, CustomRolePatch(req))
	if err != nil {
		return mapErr(c, err, "failed to update role", "role", roleID)
	}
	d := auditx.Details{"role_id": after.ID}
	d.Changed("display_name", before.DisplayName, after.DisplayName)
	d.Changed("description", before.Description, after.Description)
	if !slices.Equal(before.Permissions, after.Permissions) {
		d["permissions"] = auditx.Change{From: before.Permissions, To: after.Permissions}
	}
	if !slices.Equal(before.BindableAt, after.BindableAt) {
		d["bindable_at"] = auditx.Change{From: before.BindableAt, To: after.BindableAt}
	}
	auditx.Set(c, d)
	return c.JSON(roleResponse(*after, false))
}

func (h *Handler) DeleteRole(c fiber.Ctx) error {
	snap := h.src.Current()
	if snap.ExternalAuthz() {
		return errors.NotFoundError("role", nil)
	}
	roleID := httpx.PathParam(c, "role_id")
	r, err := h.store.DeleteCustomRole(c.Context(), snap, httpx.PathParam(c, "node_id"), roleID)
	if err != nil {
		return mapErr(c, err, "failed to delete role", "role", roleID)
	}
	if r != nil {
		auditx.Set(c, auditx.Details{"role_id": r.ID, "display_name": auditx.Change{From: r.DisplayName, To: nil}})
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) ListPermissions(c fiber.Ctx) error {
	snap := h.src.Current()
	if snap.ExternalAuthz() {
		return errors.NotFoundError("permission", nil)
	}
	perms, err := h.store.ListPermissions(c.Context(), snap, httpx.PathParam(c, "node_id"))
	if err != nil {
		return mapErr(c, err, "failed to list permissions", "permission", "")
	}
	return c.JSON(fiber.Map{"permissions": perms, "custom_roles": snap.CustomRoles})
}
