package members

import (
	"slices"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/nodes"
)

type CreateNodeRequest struct {
	DisplayName string  `json:"display_name"`
	Slug        *string `json:"slug"`
}

func (h *Handler) CreateChild(c fiber.Ctx) error {
	var req CreateNodeRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	in := nodes.CreateInput{Kind: httpx.PathParam(c, "kind"), DisplayName: req.DisplayName, Slug: req.Slug}
	n, b, err := h.store.CreateChild(c.Context(), h.src.Current(), httpx.PathParam(c, "node_id"), in, header(c, MemberHeader))
	if err != nil {
		return mapErr(c, err, "failed to create node", "node", "")
	}
	d := auditx.Details{"node_id": n.ID}
	if b != nil {
		d["binding_id"] = b.ID
	}
	auditx.Set(c, d)
	auditx.SetCreated(c, n.ID)
	return nodes.Respond(c, h.store.nodes, fiber.StatusCreated, n)
}

type CreateRootResponse struct {
	nodes.NodeResponse
	CreatorMemberID *string `json:"creator_member_id,omitempty"`
}

func (h *Handler) CreateRoot(c fiber.Ctx) error {
	var req CreateNodeRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	in := nodes.CreateInput{Kind: httpx.PathParam(c, "kind"), DisplayName: req.DisplayName, Slug: req.Slug}
	ctx := access.WithCredentialScope(c.Context(), access.CredentialScopeFromFiber(c))
	n, memberID, err := h.store.CreateRoot(ctx, h.src.Current(), in, header(c, UserHeader))
	if err != nil {
		return mapErr(c, err, "failed to create root", "node", "")
	}
	d := auditx.Details{"node_id": n.ID}
	var creatorMemberID *string
	if memberID != "" {
		d["member_id"] = memberID
		auditx.SetNamed(c, []string{n.ID}, memberID)
		creatorMemberID = &memberID
	}
	auditx.Set(c, d)
	auditx.SetCreated(c, n.ID)
	presented, err := h.store.nodes.Present(c.Context(), n)
	if err != nil {
		return httpx.MapDB(c.Context(), err, "failed to read node", httpx.DBErr{})
	}
	return c.Status(fiber.StatusCreated).JSON(CreateRootResponse{
		NodeResponse:    presented[0],
		CreatorMemberID: creatorMemberID,
	})
}

func (h *Handler) ListChildren(c fiber.Ctx) error {
	limit, after, err := httpx.ParseListParams(c)
	if err != nil {
		return err
	}
	deleted, err := listStatus(c)
	if err != nil {
		return err
	}
	nodeID := httpx.PathParam(c, "node_id")
	caller := access.CallerFromFiber(c)
	if caller.FailClosed {
		return errors.ForbiddenError("member_identity_required", "node", nodeID)
	}
	list, hasMore, err := h.store.ListChildren(access.WithCaller(c.Context(), caller), h.src.Current(), nodeID,
		httpx.PathParam(c, "kind"), caller.MemberID, deleted, limit, after)
	if err != nil {
		return mapErr(c, err, "failed to list nodes", "node", "")
	}
	return nodes.RespondList(c, h.store.nodes, list, hasMore)
}

// --- security policy ---

type PatchSecurityPolicyRequest struct {
	AllowPersonalKeys       *bool            `json:"allow_personal_keys"`
	AllowMemberKeys         *bool            `json:"allow_member_keys"`
	AllowServiceAccountKeys *bool            `json:"allow_service_account_keys"`
	AllowedCIDRs            httpx.PatchField `json:"allowed_cidrs"`
	RequiredIdPClaims       httpx.PatchField `json:"required_idp_claims"`
}

func (h *Handler) GetSecurityPolicy(c fiber.Ctx) error {
	pol, err := h.store.GetSecurityPolicy(c.Context(), httpx.PathParam(c, "node_id"))
	if err != nil {
		return mapErr(c, err, "failed to get security policy", "node", "")
	}
	return c.JSON(securityPolicyResponse(pol))
}

func (h *Handler) PatchSecurityPolicy(c fiber.Ctx) error {
	var req PatchSecurityPolicyRequest
	if err := httpx.Body(c, &req); err != nil {
		return err
	}
	var patch SecurityPolicyPatch
	patch.AllowPersonalKeys = req.AllowPersonalKeys
	patch.AllowMemberKeys = req.AllowMemberKeys
	patch.AllowServiceAccountKeys = req.AllowServiceAccountKeys
	if req.AllowedCIDRs.Set {
		patch.AllowedCIDRsSet = true
		cidrs, err := httpx.DecodePatch[[]string](req.AllowedCIDRs, "allowed_cidrs")
		if err != nil {
			return err
		}
		if cidrs != nil {
			patch.AllowedCIDRs = *cidrs
		}
	}
	if req.RequiredIdPClaims.Set {
		patch.RequiredIdPClaimsSet = true
		claims, err := httpx.DecodePatch[map[string][]string](req.RequiredIdPClaims, "required_idp_claims")
		if err != nil {
			return err
		}
		if claims != nil {
			patch.RequiredIdPClaims = *claims
		}
	}
	before, after, err := h.store.PatchSecurityPolicy(c.Context(), h.src.Current(), httpx.PathParam(c, "node_id"), patch)
	if err != nil {
		return mapErr(c, err, "failed to update security policy", "node", "")
	}
	d := auditx.Details{}
	if before.AllowPersonalKeys != after.AllowPersonalKeys {
		d["allow_personal_keys"] = auditx.Change{From: before.AllowPersonalKeys, To: after.AllowPersonalKeys}
	}
	if before.AllowMemberKeys != after.AllowMemberKeys {
		d["allow_member_keys"] = auditx.Change{From: before.AllowMemberKeys, To: after.AllowMemberKeys}
	}
	if before.AllowServiceAccountKeys != after.AllowServiceAccountKeys {
		d["allow_service_account_keys"] = auditx.Change{From: before.AllowServiceAccountKeys, To: after.AllowServiceAccountKeys}
	}
	if !slices.Equal(before.AllowedCIDRs, after.AllowedCIDRs) {
		d["allowed_cidrs"] = auditx.Change{From: before.AllowedCIDRs, To: after.AllowedCIDRs}
	}
	if !claimMapsEqual(before.RequiredIdPClaims, after.RequiredIdPClaims) {
		d["required_idp_claims"] = auditx.Change{From: before.RequiredIdPClaims, To: after.RequiredIdPClaims}
	}
	auditx.Set(c, d)
	return c.JSON(securityPolicyResponse(after))
}
