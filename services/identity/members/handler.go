package members

import (
	stderrors "errors"
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/nodes"
)

// The caller, as the front door sends it (docs/reference/headers.md). Only
// three routes read them (docs/reference/api/identity.md).
const (
	MemberHeader = "X-Plat5-Member-Id"
	UserHeader   = "X-Plat5-User-Id"
)

// Handler serves Layer A identity routes: members, users, service accounts,
// API keys, root invites, security policies, and caller-aware node creation
// and listing (docs/reference/api/identity.md).
type Handler struct {
	store *Store
	src   *feed.Source
}

func NewHandler(store *Store, src *feed.Source) *Handler {
	return &Handler{store: store, src: src}
}

func (h *Handler) Mount(r fiber.Router, operatorOnly ...fiber.Handler) {
	mountOp := func(reg func(string, any, ...any) fiber.Router, path string, handler fiber.Handler) {
		var chain []any
		for _, mw := range operatorOnly {
			if mw != nil {
				chain = append(chain, mw)
			}
		}
		if len(chain) == 0 {
			reg(path, handler)
			return
		}
		chain = append(chain, handler)
		reg(path, chain[0], chain[1:]...)
	}

	r.Get("/nodes/:node_id/children/:kind", h.ListChildren)
	r.Post("/nodes/:node_id/children/:kind", h.CreateChild)
	r.Post("/roots/:kind", h.CreateRoot)
	r.Get("/nodes/:node_id/security-policy", h.GetSecurityPolicy)
	r.Patch("/nodes/:node_id/security-policy", h.PatchSecurityPolicy)

	r.Get("/nodes/:node_id/members", h.ListMembers)
	mountOp(r.Post, "/nodes/:node_id/members", h.AddMember)
	r.Post("/nodes/:node_id/members/lookup", h.LookupMembers)
	r.Get("/nodes/:node_id/members/:member_id", h.GetMember)
	r.Patch("/nodes/:node_id/members/:member_id/status", h.SetMemberStatus)
	r.Delete("/nodes/:node_id/members/:member_id", h.RemoveMember)
	r.Get("/nodes/:node_id/members/:member_id/keys", h.ListMemberKeys)
	r.Post("/nodes/:node_id/members/:member_id/keys", h.CreateMemberKey)
	r.Patch("/nodes/:node_id/members/:member_id/keys/:key_id", h.PatchMemberKey)
	r.Delete("/nodes/:node_id/members/:member_id/keys/:key_id", h.RevokeMemberKey)
	mountOp(r.Get, "/members/:member_id/user", h.MemberUser)

	mountOp(r.Get, "/users", h.LookupUser)
	r.Get("/users/:user_id", h.GetUser)
	r.Patch("/users/:user_id", h.SetName)
	r.Delete("/users/:user_id", h.DeleteAccount)
	mountOp(r.Patch, "/users/:user_id/status", h.SetStatus)
	mountOp(r.Get, "/users/:user_id/rate-limit-tier", h.GetUserRateLimitTier)
	mountOp(r.Patch, "/users/:user_id/rate-limit-tier", h.SetUserRateLimitTier)
	mountOp(r.Get, "/users/:user_id/idp-links", h.ListIdPLinks)
	mountOp(r.Post, "/users/:user_id/idp-links", h.AddIdPLink)
	mountOp(r.Delete, "/users/:user_id/idp-links/:link_id", h.DeleteIdPLink)
	r.Get("/users/:user_id/nodes", h.UserNodes)
	r.Get("/users/:user_id/memberships", h.UserMemberships)
	r.Get("/users/:user_id/keys", h.ListUserKeys)
	r.Post("/users/:user_id/keys", h.CreateUserKey)
	r.Patch("/users/:user_id/keys/:key_id", h.PatchUserKey)
	r.Delete("/users/:user_id/keys/:key_id", h.RevokeUserKey)
	r.Post("/users/:user_id/invites/redeem", h.Redeem)

	r.Get("/nodes/:node_id/service-accounts", h.ListServiceAccounts)
	r.Post("/nodes/:node_id/service-accounts", h.CreateServiceAccount)
	r.Get("/nodes/:node_id/service-accounts/:service_account_id", h.GetServiceAccount)
	r.Patch("/nodes/:node_id/service-accounts/:service_account_id", h.RenameServiceAccount)
	r.Delete("/nodes/:node_id/service-accounts/:service_account_id", h.DeleteServiceAccount)
	r.Get("/nodes/:node_id/service-accounts/:service_account_id/keys", h.ListServiceAccountKeys)
	r.Post("/nodes/:node_id/service-accounts/:service_account_id/keys", h.CreateServiceAccountKey)
	r.Patch("/nodes/:node_id/service-accounts/:service_account_id/keys/:key_id", h.PatchServiceAccountKey)
	r.Delete("/nodes/:node_id/service-accounts/:service_account_id/keys/:key_id", h.RevokeServiceAccountKey)

	r.Get("/nodes/:node_id/invites", h.ListInvites)
	r.Post("/nodes/:node_id/invites", h.CreateInvite)
	r.Delete("/nodes/:node_id/invites/:invite_id", h.RevokeInvite)
}

// MountInternal serves internal service-to-service identity endpoints on
// INTERNAL_PORT (docs/reference/api/internal.md).
func (h *Handler) MountInternal(r fiber.Router) {
	r.Post("/users/lookup", h.LookupUsersInternal)
}

// --- shapes (docs/reference/api/identity.md#shapes) ---

type MemberResponse struct {
	ID     string  `json:"id"`
	Type   string  `json:"type"`
	Name   *string `json:"name"`
	Email  *string `json:"email"`
	Status string  `json:"status"`
}

type UserResponse struct {
	ID     string  `json:"id"`
	Name   *string `json:"name"`
	Email  *string `json:"email"`
	Status string  `json:"status"`
}

type UserMembershipRootResponse struct {
	ID          string  `json:"id"`
	Kind        string  `json:"kind"`
	Slug        *string `json:"slug"`
	DisplayName string  `json:"display_name"`
	Status      string  `json:"status"`
}

type UserMembershipResponse struct {
	MemberID string                     `json:"member_id"`
	Status   string                     `json:"status"`
	Root     UserMembershipRootResponse `json:"root"`
}

type IdPLinkResponse struct {
	ID        string `json:"id"`
	Issuer    string `json:"issuer"`
	Subject   string `json:"subject"`
	CreatedAt string `json:"created_at"`
}

type ServiceAccountResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	NodeID    string `json:"node_id"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type UserKeyResponse struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	KeyPrefix          string   `json:"key_prefix"`
	AllowedCIDRs       []string `json:"allowed_cidrs"`
	AllowedPermissions []string `json:"allowed_permissions"`
	AllowedRoots       []string `json:"allowed_roots"`
	AllowUserScope     bool     `json:"allow_user_scope"`
	AllowTreeScope     bool     `json:"allow_tree_scope"`
	ExpiresAt          *string  `json:"expires_at"`
	CreatedAt          string   `json:"created_at"`
	RevokedAt          *string  `json:"revoked_at"`
	Key                string   `json:"key,omitempty"`
}

type MemberKeyResponse struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	KeyPrefix          string   `json:"key_prefix"`
	AllowedCIDRs       []string `json:"allowed_cidrs"`
	AllowedPermissions []string `json:"allowed_permissions"`
	ExpiresAt          *string  `json:"expires_at"`
	CreatedAt          string   `json:"created_at"`
	RevokedAt          *string  `json:"revoked_at"`
	Key                string   `json:"key,omitempty"`
}

type InviteResponse struct {
	ID          string   `json:"id"`
	RootID      string   `json:"root_id"`
	Email       *string  `json:"email"`
	Role        *string  `json:"role,omitempty"`
	Grants      *[]Grant `json:"grants,omitempty"`
	MaxUses     *int     `json:"max_uses"` // null: unlimited
	UseCount    int      `json:"use_count"`
	Status      string   `json:"status"`
	ExpiresAt   string   `json:"expires_at"`
	TokenPrefix string   `json:"token_prefix"`
	CreatedAt   string   `json:"created_at"`
	Token       string   `json:"token,omitempty"`
}

type SecurityPolicyResponse struct {
	AllowPersonalKeys       bool                `json:"allow_personal_keys"`
	AllowMemberKeys         bool                `json:"allow_member_keys"`
	AllowServiceAccountKeys bool                `json:"allow_service_account_keys"`
	AllowedCIDRs            []string            `json:"allowed_cidrs"`
	RequiredIdPClaims       map[string][]string `json:"required_idp_claims"`
	UpdatedAt               *string             `json:"updated_at"`
}

type RedeemResponse struct {
	MemberID string             `json:"member_id"`
	Node     nodes.NodeResponse `json:"node"`
}

func securityPolicyResponse(p *RootSecurityPolicy) SecurityPolicyResponse {
	cidrs := p.AllowedCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	claims := p.RequiredIdPClaims
	if claims == nil {
		claims = map[string][]string{}
	}
	return SecurityPolicyResponse{
		AllowPersonalKeys:       p.AllowPersonalKeys,
		AllowMemberKeys:         p.AllowMemberKeys,
		AllowServiceAccountKeys: p.AllowServiceAccountKeys,
		AllowedCIDRs:            cidrs,
		RequiredIdPClaims:       claims,
		UpdatedAt:               httpx.FormatTimePtr(p.UpdatedAt),
	}
}

func memberResponse(m *Member) MemberResponse {
	return MemberResponse{ID: m.ID, Type: m.Type, Name: m.Name, Email: m.Email, Status: m.Status()}
}

func userResponse(u *User) UserResponse {
	return UserResponse{ID: u.ID, Name: u.Name, Email: u.Email, Status: u.Status}
}

func idpLinkResponse(l *IdPLink) IdPLinkResponse {
	return IdPLinkResponse{
		ID:        l.ID,
		Issuer:    l.Issuer,
		Subject:   l.Subject,
		CreatedAt: httpx.FormatTime(l.CreatedAt),
	}
}

func serviceAccountResponse(sa *ServiceAccount) ServiceAccountResponse {
	return ServiceAccountResponse{ID: sa.ID, Name: sa.Name, NodeID: sa.NodeID,
		CreatedAt: httpx.FormatTime(sa.CreatedAt), UpdatedAt: httpx.FormatTime(sa.UpdatedAt)}
}

func userKeyResponse(k *UserKey) UserKeyResponse {
	cidrs := k.AllowedCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	perms := k.AllowedPermissions
	if perms == nil {
		perms = []string{}
	}
	roots := k.AllowedRoots
	if roots == nil {
		roots = []string{}
	}
	return UserKeyResponse{
		ID: k.ID, Name: k.Name, KeyPrefix: k.KeyPrefix,
		AllowedCIDRs: cidrs, AllowedPermissions: perms, AllowedRoots: roots,
		AllowUserScope: k.AllowUserScope, AllowTreeScope: k.AllowTreeScope,
		ExpiresAt: httpx.FormatTimePtr(k.ExpiresAt),
		CreatedAt: httpx.FormatTime(k.CreatedAt), RevokedAt: httpx.FormatTimePtr(k.RevokedAt),
		Key: k.Secret,
	}
}

func memberKeyResponse(k *MemberKey) MemberKeyResponse {
	cidrs := k.AllowedCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	perms := k.AllowedPermissions
	if perms == nil {
		perms = []string{}
	}
	return MemberKeyResponse{
		ID: k.ID, Name: k.Name, KeyPrefix: k.KeyPrefix,
		AllowedCIDRs: cidrs, AllowedPermissions: perms,
		ExpiresAt: httpx.FormatTimePtr(k.ExpiresAt),
		CreatedAt: httpx.FormatTime(k.CreatedAt), RevokedAt: httpx.FormatTimePtr(k.RevokedAt),
		Key: k.Secret,
	}
}

func inviteResponse(inv *Invite, omitRoles bool) InviteResponse {
	resp := InviteResponse{
		ID: inv.ID, RootID: inv.RootID, Email: inv.Email,
		MaxUses: inv.MaxUses, UseCount: inv.UseCount, Status: inv.Status, ExpiresAt: httpx.FormatTime(inv.ExpiresAt),
		TokenPrefix: inv.TokenPrefix, CreatedAt: httpx.FormatTime(inv.CreatedAt), Token: inv.Token,
	}
	if !omitRoles {
		resp.Role = inv.Role
		grants := inv.Grants
		if grants == nil {
			grants = []Grant{}
		}
		resp.Grants = &grants
	}
	return resp
}

// --- shared handler helpers ---

// mapErr maps the store's sentinels: anything not found under the address is
// 404, and a caller header naming no one is a malformed request.
func mapErr(c fiber.Ctx, err error, msg, resource, resourceID string) error {
	if stderrors.Is(err, ErrBadCaller) {
		return errors.InvalidRequestError()
	}
	if stderrors.Is(err, nodes.ErrNotFound) {
		return errors.NotFoundError("node", httpx.PathParam(c, "node_id"))
	}
	var resID any
	if resourceID != "" {
		resID = resourceID
	}
	if stderrors.Is(err, ErrForbidden) {
		return errors.ForbiddenError("allowed_roots", resource, resID)
	}
	return httpx.MapDB(c.Context(), err, msg, httpx.DBErr{NotFound: ErrNotFound, Resource: resource, ResourceID: resID})
}

func header(c fiber.Ctx, name string) string {
	return strings.TrimSpace(strings.Clone(c.Get(name)))
}

func listStatus(c fiber.Ctx) (bool, error) {
	switch c.Query("status") {
	case "", nodes.StatusActive:
		return false, nil
	case nodes.StatusDeleted:
		return true, nil
	}
	return false, errors.FieldError("status", "status must be active or deleted.")
}
