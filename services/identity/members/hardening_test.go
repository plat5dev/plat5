package members

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/lifecycle"
)

const ceilingConfig = `{
	"revision": 1, "deletion_grace": "30d", "reserved_slugs": ["new"],
	"kinds": {
		"organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
		"project": { "parent": "organization", "path": "/projects/{project}", "list_permission": "project:read" }
	},
	"roles": {
		"owner":     { "permissions": ["*"], "bindable_at": ["organization", "project"] },
		"org_admin": { "permissions": ["organization:read", "project:read"], "bindable_at": ["organization", "project"] },
		"writer":    { "permissions": ["project:read", "project:write"], "bindable_at": ["organization", "project"] },
		"viewer":    { "permissions": ["project:read"], "bindable_at": ["organization", "project"] }
	},
	"creator_role": "owner",
	"custom_roles": { "permissions": {} },
	"permission_catalog": {
		"organization:read": { "description": "Read org", "assignable": true },
		"project:read":      { "description": "Read project", "assignable": true },
		"project:write":     { "description": "Write project", "assignable": true }
	}
}`

func (e *env) callAs(method, path, memberID string, credPerms *string, body string) response {
	e.t.Helper()
	h := map[string]string{}
	if memberID != "" {
		h[access.HeaderMemberID] = memberID
	}
	if credPerms != nil {
		h[access.HeaderCredentialPermissions] = *credPerms
	}
	return e.send(e.app, method, path, h, body)
}

func TestLayerBPermissionCeilingEnforcement(t *testing.T) {
	e := setupWith(t, ceilingConfig)
	ownerU := e.person("owner")
	org, ownerM := e.org(ownerU, "Acme")
	proj := e.child(org, "project", "Alpha")

	adminM := e.join(org, "admin", "org_admin") // holds organization:read, project:read
	targetM := e.join(org, "bob", "viewer")

	// 1. CreateBinding: adminM cannot grant owner (*) or writer (project:write), CAN grant viewer (project:read).
	r := e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", adminM, nil,
		fmt.Sprintf(`{"member_id":%q,"role":"owner"}`, targetM))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateBinding escalation to owner: got %d %v, want 403 FORBIDDEN", r.status, r.body)
	}
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", adminM, nil,
		fmt.Sprintf(`{"member_id":%q,"role":"writer"}`, targetM))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateBinding escalation to writer: got %d %v, want 403 FORBIDDEN", r.status, r.body)
	}
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", adminM, nil,
		fmt.Sprintf(`{"member_id":%q,"role":"viewer"}`, targetM))
	e.expect(r, 201, "CreateBinding within ceiling")
	viewerBindingID := r.str("id")

	// Narrowed X-Plat5-Credential-Permissions blocks even ownerM from granting unheld permission.
	narrowed := "project:read"
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", ownerM, &narrowed,
		fmt.Sprintf(`{"member_id":%q,"role":"writer"}`, targetM))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("narrowed owner CreateBinding writer: got %d %v, want 403", r.status, r.body)
	}
	// Operator/system call (no X-Plat5-Member-Id) bypasses customer ceiling.
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", "", nil,
		fmt.Sprintf(`{"member_id":%q,"role":"writer"}`, targetM))
	e.expect(r, 201, "operator CreateBinding bypass")

	// 2. PatchBinding: adminM cannot escalate viewer binding to writer, CAN keep/demote to viewer.
	r = e.callAs(http.MethodPatch, "/nodes/"+proj.ID+"/bindings/"+viewerBindingID, adminM, nil, `{"role":"writer"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("PatchBinding escalation: got %d %v, want 403", r.status, r.body)
	}

	// 3. CreateGroupBinding & AddGroupMember:
	grpResp := e.callAs(http.MethodPost, "/nodes/"+org.ID+"/groups", ownerM, nil, `{"name":"Admins"}`)
	e.expect(grpResp, 201, "create group")
	groupID := grpResp.str("id")

	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", adminM, nil,
		fmt.Sprintf(`{"group_id":%q,"role":"writer"}`, groupID))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateGroupBinding escalation: got %d %v, want 403", r.status, r.body)
	}
	// Owner attaches writer binding to group; adminM must NOT be able to add targetM to that group.
	e.expect(e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/bindings", ownerM, nil,
		fmt.Sprintf(`{"group_id":%q,"role":"writer"}`, groupID)), 201, "owner group binding")
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/groups/"+groupID+"/members", adminM, nil,
		fmt.Sprintf(`{"member_id":%q}`, targetM))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("AddGroupMember escalation: got %d %v, want 403", r.status, r.body)
	}
	// Owner CAN add targetM to the group.
	e.expect(e.callAs(http.MethodPost, "/nodes/"+org.ID+"/groups/"+groupID+"/members", ownerM, nil,
		fmt.Sprintf(`{"member_id":%q}`, targetM)), 201, "owner AddGroupMember")

	// 4. CreateCustomRole & PatchCustomRole:
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/roles", adminM, nil,
		`{"display_name":"Custom Writer","permissions":["project:write"],"bindable_at":["project"]}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateCustomRole escalation: got %d %v, want 403", r.status, r.body)
	}
	crResp := e.callAs(http.MethodPost, "/nodes/"+org.ID+"/roles", adminM, nil,
		`{"display_name":"Custom Reader","permissions":["project:read"],"bindable_at":["project"]}`)
	e.expect(crResp, 201, "CreateCustomRole within ceiling")
	customRoleID := crResp.str("id")

	r = e.callAs(http.MethodPatch, "/nodes/"+org.ID+"/roles/"+customRoleID, adminM, nil,
		`{"permissions":["project:read","project:write"]}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("PatchCustomRole escalation: got %d %v, want 403", r.status, r.body)
	}

	// 5. AddMember & CreateInvite (root role + grant role):
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/members", adminM, nil,
		`{"idp":{"issuer":"https://idp.test","subject":"dave"},"role":"owner"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("AddMember escalation: got %d %v, want 403", r.status, r.body)
	}
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/invites", adminM, nil,
		`{"role":"owner"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateInvite root role escalation: got %d %v, want 403", r.status, r.body)
	}
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/invites", adminM, nil,
		fmt.Sprintf(`{"role":"org_admin","grants":[{"node_id":%q,"role":"writer"}]}`, proj.ID))
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateInvite grant escalation: got %d %v, want 403", r.status, r.body)
	}
	e.expect(e.callAs(http.MethodPost, "/nodes/"+org.ID+"/invites", adminM, nil,
		fmt.Sprintf(`{"role":"org_admin","grants":[{"node_id":%q,"role":"viewer"}]}`, proj.ID)), 201, "CreateInvite within ceiling")

	// 6. CreateServiceAccount & CreateServiceAccountKey / PatchServiceAccountKey:
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/service-accounts", adminM, nil,
		`{"name":"esc-bot","role":"writer"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateServiceAccount escalation: got %d %v, want 403", r.status, r.body)
	}
	saResp := e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/service-accounts", ownerM, nil,
		`{"name":"priv-bot","role":"owner"}`)
	e.expect(saResp, 201, "owner creates privileged SA")
	saID := saResp.str("id")

	// adminM cannot mint an unrestricted key for a privileged SA.
	r = e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/service-accounts/"+saID+"/keys", adminM, nil, `{"name":"unrestricted"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateServiceAccountKey unrestricted escalation: got %d %v, want 403", r.status, r.body)
	}
	// adminM CAN mint a narrowed key limited to permissions adminM holds.
	saKeyResp := e.callAs(http.MethodPost, "/nodes/"+proj.ID+"/service-accounts/"+saID+"/keys", adminM, nil,
		`{"name":"narrow","allowed_permissions":["project:read"]}`)
	e.expect(saKeyResp, 201, "CreateServiceAccountKey narrowed within ceiling")
	saKeyID := saKeyResp.str("id")

	// adminM CANNOT widen that SA key back to unrestricted [] or unheld permission.
	r = e.callAs(http.MethodPatch, "/nodes/"+proj.ID+"/service-accounts/"+saID+"/keys/"+saKeyID, adminM, nil,
		`{"allowed_permissions":[]}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("PatchServiceAccountKey widen to unrestricted: got %d %v, want 403", r.status, r.body)
	}
	r = e.callAs(http.MethodPatch, "/nodes/"+proj.ID+"/service-accounts/"+saID+"/keys/"+saKeyID, adminM, nil,
		`{"allowed_permissions":["project:write"]}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("PatchServiceAccountKey widen to unheld perm: got %d %v, want 403", r.status, r.body)
	}

	// 7. CreateMemberKey with narrowed credential cannot escape narrowing.
	r = e.callAs(http.MethodPost, "/nodes/"+org.ID+"/members/"+ownerM+"/keys", ownerM, &narrowed, `{"name":"escape"}`)
	if r.status != 403 || r.code() != "FORBIDDEN" {
		t.Fatalf("CreateMemberKey escape from narrowed credential: got %d %v, want 403", r.status, r.body)
	}
}

func TestDeleteLastIdPLinkRefusedAndInvalidatesMembers(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	org, aliceM := e.org(alice, "Acme")
	_ = org

	// List initial single link.
	linksResp := e.call(http.MethodGet, "/users/"+alice+"/idp-links", "", "")
	e.expect(linksResp, 200, "list idp links")
	links := linksResp.list("idp_links")
	if len(links) != 1 {
		t.Fatalf("expected 1 link, got %d", len(links))
	}
	firstLinkID := links[0]["id"].(string)

	// Deleting the sole remaining link must fail with 409 LAST_IDP_LINK.
	delResp := e.call(http.MethodDelete, "/users/"+alice+"/idp-links/"+firstLinkID, "", "")
	if delResp.status != 409 || delResp.code() != "LAST_IDP_LINK" {
		t.Fatalf("delete last link: got %d %v, want 409 LAST_IDP_LINK", delResp.status, delResp.body)
	}

	// Add a second link, record invalidation head, then delete the first link.
	addResp := e.call(http.MethodPost, "/users/"+alice+"/idp-links", "", `{"issuer":"https://idp2.test","subject":"alice-2"}`)
	e.expect(addResp, 201, "add second link")

	invStore := lifecycle.NewInvalidationStore(e.pool)
	beforeHead, err := invStore.Head(e.ctx)
	if err != nil {
		t.Fatal(err)
	}

	delResp = e.call(http.MethodDelete, "/users/"+alice+"/idp-links/"+firstLinkID, "", "")
	e.expect(delResp, 204, "delete link when 2 exist")

	deadline := time.Now().Add(5 * time.Second)
	var sawUser, sawMember bool
	var invs []lifecycle.Invalidation
	for {
		invs, err = invStore.List(e.ctx, beforeHead, 20)
		if err != nil {
			t.Fatal(err)
		}
		sawUser, sawMember = false, false
		for _, inv := range invs {
			if inv.Scope == lifecycle.ScopeUser && inv.Target == alice {
				sawUser = true
			}
			if inv.Scope == lifecycle.ScopeMember && inv.Target == aliceM {
				sawMember = true
			}
		}
		if (sawUser && sawMember) || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !sawUser || !sawMember {
		t.Fatalf("DeleteIdPLink must invalidate both user and active members; got %+v", invs)
	}
}

func TestUnknownJSONFieldsRejectedOnPublicRoutes(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	org, _ := e.org(alice, "Acme")

	r := e.call(http.MethodPatch, "/nodes/"+org.ID, "", `{"display_name":"New","typo_field":true}`)
	if r.status != 422 || r.code() != "VALIDATION_ERROR" || !strings.Contains(r.message(), "typo_field") {
		t.Fatalf("unknown field: got %d %v, want 422 naming typo_field", r.status, r.body)
	}
}

func TestInviteGrantCapAndRedeemRoleRevalidation(t *testing.T) {
	e := setupWith(t, ceilingConfig)
	owner := e.person("owner")
	org, _ := e.org(owner, "Acme")
	proj := e.child(org, "project", "Alpha")

	// Over 50 grants must be rejected with 422.
	var sb strings.Builder
	sb.WriteString(`{"role":"org_admin","grants":[`)
	for i := range 51 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"node_id":%q,"role":"viewer"}`, proj.ID)
	}
	sb.WriteString(`]}`)
	r := e.call(http.MethodPost, "/nodes/"+org.ID+"/invites", "", sb.String())
	if r.status != 422 || r.code() != "VALIDATION_ERROR" {
		t.Fatalf("51 grants: got %d %v, want 422", r.status, r.body)
	}

	// Create invite with a custom role, then delete the custom role before redemption.
	crResp := e.call(http.MethodPost, "/nodes/"+org.ID+"/roles", "",
		`{"display_name":"Temp Role","permissions":["project:read"],"bindable_at":["project"]}`)
	e.expect(crResp, 201, "create custom role")
	customRoleID := crResp.str("id")

	invResp := e.call(http.MethodPost, "/nodes/"+org.ID+"/invites", "",
		fmt.Sprintf(`{"role":"org_admin","grants":[{"node_id":%q,"role":%q}]}`, proj.ID, customRoleID))
	e.expect(invResp, 201, "create invite with custom role grant")
	token := invResp.str("token")

	e.expect(e.call(http.MethodDelete, "/nodes/"+org.ID+"/roles/"+customRoleID, "", ""), 204, "delete custom role")

	bob := e.person("bob")
	redeemResp := e.call(http.MethodPost, "/users/"+bob+"/invites/redeem", "", fmt.Sprintf(`{"token":%q}`, token))
	if redeemResp.status != 409 || redeemResp.code() != "INVITE_NOT_REDEEMABLE" {
		t.Fatalf("redeem with deleted role: got %d %v, want 409 INVITE_NOT_REDEEMABLE", redeemResp.status, redeemResp.body)
	}
	// Verify bob was NOT half-added as a member of org.
	if got := e.count(`SELECT count(*) FROM members m JOIN principals p ON p.id = m.principal_id WHERE p.user_id = $1 AND m.root_id = $2`, bob, org.ID); got != 0 {
		t.Fatalf("failed redeem must not create member; found %d rows", got)
	}

	// Also test config update removing a predefined role before redeem.
	inv2Resp := e.call(http.MethodPost, "/nodes/"+org.ID+"/invites", "", `{"role":"writer"}`)
	e.expect(inv2Resp, 201, "create invite with predefined writer role")
	token2 := inv2Resp.str("token")

	// Update config snapshot removing "writer".
	reducedCfg := strings.Replace(ceilingConfig, `"writer":    { "permissions": ["project:read", "project:write"], "bindable_at": ["organization", "project"] },`, "", 1)
	newSnap, err := feed.Parse([]byte(reducedCfg))
	if err != nil {
		t.Fatal(err)
	}
	e.src.Store(newSnap)

	redeem2 := e.call(http.MethodPost, "/users/"+bob+"/invites/redeem", "", fmt.Sprintf(`{"token":%q}`, token2))
	if redeem2.status != 409 || redeem2.code() != "INVITE_NOT_REDEEMABLE" {
		t.Fatalf("redeem with removed predefined role: got %d %v, want 409 INVITE_NOT_REDEEMABLE", redeem2.status, redeem2.body)
	}
}
