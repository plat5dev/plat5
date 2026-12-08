package members

import (
	"encoding/json"
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
)

// --- members ---

type AddMemberRequest struct {
	IdP *struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	} `json:"idp"`
	Role string `json:"role"`
}

func (h *Handler) ListMembers(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListMembers(c.Context(), httpx.PathParam(c, "node_id"), strings.TrimSpace(c.Query("type")), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list members", "member", "")
	}
	out := make([]MemberResponse, 0, len(list))
	for _, m := range list {
		out = append(out, memberResponse(m))
	}
	return c.JSON(fiber.Map{"members": out, "has_more": hasMore})
}

func (h *Handler) AddMember(c fiber.Ctx) error {
	var req AddMemberRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	in := AddMemberInput{Role: req.Role}
	if req.IdP != nil {
		in.Issuer, in.Subject = req.IdP.Issuer, req.IdP.Subject
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	m, b, err := h.store.AddMember(ctx, h.src.Current(), nodeID, in)
	if err != nil {
		return mapErr(c, err, "failed to add member", "member", "")
	}
	d := auditx.Details{"member_id": m.ID}
	if b != nil {
		d["binding_id"] = b.ID
	}
	auditx.Set(c, d)
	auditx.SetCreated(c, m.ID)
	return c.Status(fiber.StatusCreated).JSON(memberResponse(m))
}

func (h *Handler) GetMember(c fiber.Ctx) error {
	memberID := httpx.PathParam(c, "member_id")
	m, err := h.store.GetMember(c.Context(), httpx.PathParam(c, "node_id"), memberID)
	if err != nil {
		return mapErr(c, err, "failed to get member", "member", memberID)
	}
	return c.JSON(memberResponse(m))
}

func (h *Handler) LookupMembers(c fiber.Ctx) error {
	var req struct {
		MemberIDs []string `json:"member_ids"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	list, err := h.store.LookupMembers(c.Context(), httpx.PathParam(c, "node_id"), req.MemberIDs)
	if err != nil {
		return mapErr(c, err, "failed to look up members", "member", "")
	}
	out := make([]MemberResponse, 0, len(list))
	for _, m := range list {
		out = append(out, memberResponse(m))
	}
	return c.JSON(fiber.Map{"members": out})
}

func (h *Handler) SetMemberStatus(c fiber.Ctx) error {
	var req struct {
		Status string `json:"status"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	memberID := httpx.PathParam(c, "member_id")
	before, m, err := h.store.SetMemberStatus(c.Context(), httpx.PathParam(c, "node_id"), memberID, req.Status)
	if err != nil {
		return mapErr(c, err, "failed to set member status", "member", memberID)
	}
	d := auditx.Details{"member_id": memberID}
	d.Changed("status", before, m.Status())
	auditx.Set(c, d)
	return c.JSON(memberResponse(m))
}

func (h *Handler) RemoveMember(c fiber.Ctx) error {
	memberID := httpx.PathParam(c, "member_id")
	priorStatus, changed, err := h.store.RemoveMember(c.Context(), httpx.PathParam(c, "node_id"), memberID)
	if err != nil {
		return mapErr(c, err, "failed to remove member", "member", memberID)
	}
	if changed {
		d := auditx.Details{"member_id": memberID}
		d.Changed("status", priorStatus, StatusRemoved)
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) MemberUser(c fiber.Ctx) error {
	memberID := httpx.PathParam(c, "member_id")
	u, err := h.store.MemberUser(c.Context(), memberID)
	if err != nil {
		return mapErr(c, err, "failed to get user", "user", "")
	}
	return c.JSON(userResponse(u))
}

// --- invites ---

type CreateInviteRequest struct {
	Email     *string          `json:"email"`
	Role      string           `json:"role"`
	Grants    []Grant          `json:"grants"`
	MaxUses   httpx.PatchField `json:"max_uses"`
	ExpiresIn *string          `json:"expires_in"`
}

// read is the request with its defaults: max_uses omitted is 1, a number is
// that many and null is unlimited; expires_in omitted is 7d.
func (r CreateInviteRequest) read() (InviteInput, error) {
	in := InviteInput{Email: r.Email, Role: r.Role, Grants: r.Grants, ExpiresIn: DefaultInviteExpiry}
	switch {
	case !r.MaxUses.Set:
		one := 1
		in.MaxUses = &one
	case r.MaxUses.IsNull():
	default:
		var n int
		if err := json.Unmarshal(r.MaxUses.Raw, &n); err != nil || n < 1 {
			return in, MaxUsesError()
		}
		in.MaxUses = &n
	}
	if r.ExpiresIn != nil {
		d, err := feed.ParseDuration(*r.ExpiresIn)
		if err != nil {
			return in, ExpiresInError()
		}
		in.ExpiresIn = d
	}
	return in, nil
}

func (h *Handler) ListInvites(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	list, hasMore, err := h.store.ListInvites(c.Context(), httpx.PathParam(c, "node_id"), limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list invites", "invite", "")
	}
	omitRoles := !h.src.Current().ManagesRoles()
	out := make([]InviteResponse, 0, len(list))
	for _, inv := range list {
		out = append(out, inviteResponse(inv, omitRoles))
	}
	return c.JSON(fiber.Map{"invites": out, "has_more": hasMore})
}

func (h *Handler) CreateInvite(c fiber.Ctx) error {
	var req CreateInviteRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	in, err := req.read()
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	ctx, err := access.FiberCallerContext(c, nodeID)
	if err != nil {
		return err
	}
	snap := h.src.Current()
	inv, err := h.store.CreateInvite(ctx, snap, nodeID, in)
	if err != nil {
		return mapErr(c, err, "failed to create invite", "invite", "")
	}
	auditx.Set(c, auditx.Details{"invite_id": inv.ID})
	auditx.SetCreated(c, inv.ID)
	return c.Status(fiber.StatusCreated).JSON(inviteResponse(inv, !snap.ManagesRoles()))
}

func (h *Handler) RevokeInvite(c fiber.Ctx) error {
	inviteID := httpx.PathParam(c, "invite_id")
	changed, err := h.store.RevokeInvite(c.Context(), httpx.PathParam(c, "node_id"), inviteID)
	if err != nil {
		return mapErr(c, err, "failed to revoke invite", "invite", inviteID)
	}
	if changed {
		d := auditx.Details{"invite_id": inviteID}
		d.Changed("status", InviteActive, InviteRevoked)
		auditx.Set(c, d)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

func (h *Handler) Redeem(c fiber.Ctx) error {
	var req struct {
		Token string `json:"token"`
	}
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	userID := httpx.PathParam(c, "user_id")
	ctx := access.WithCredentialScope(c.Context(), access.CredentialScopeFromFiber(c))
	r, err := h.store.Redeem(ctx, h.src.Current(), userID, strings.TrimSpace(req.Token))
	if err != nil {
		return mapErr(c, err, "failed to redeem invite", "user", userID)
	}
	presented, err := h.store.nodes.Present(c.Context(), r.Node)
	if err != nil {
		return mapErr(c, err, "failed to read node", "node", "")
	}
	node := presented[0]
	d := auditx.Details{"node_id": node.ID}
	if r.MemberCreated {
		d["member_id"] = r.MemberID
	}
	if r.Binding != nil {
		d["binding_id"] = r.Binding.ID
		auditx.SetCreated(c, r.Binding.ID)
	} else if len(r.GrantBindings) > 0 {
		auditx.SetCreated(c, r.GrantBindings[0].ID)
	}
	chain := make([]string, 0, len(node.Ancestors)+1+len(r.GrantBindings))
	seenNodes := make(map[string]bool, len(node.Ancestors)+1+len(r.GrantBindings))
	for _, a := range node.Ancestors {
		if !seenNodes[a.ID] {
			seenNodes[a.ID] = true
			chain = append(chain, a.ID)
		}
	}
	if !seenNodes[node.ID] {
		seenNodes[node.ID] = true
		chain = append(chain, node.ID)
	}
	if len(r.GrantBindings) > 0 {
		grantIDs := make([]string, 0, len(r.GrantBindings))
		for _, gb := range r.GrantBindings {
			grantIDs = append(grantIDs, gb.ID)
			if !seenNodes[gb.NodeID] {
				seenNodes[gb.NodeID] = true
				chain = append(chain, gb.NodeID)
			}
		}
		d["grant_binding_ids"] = grantIDs
	}
	auditx.Set(c, d)
	auditx.SetNamed(c, chain, r.MemberID)
	return c.JSON(RedeemResponse{MemberID: r.MemberID, Node: node})
}
