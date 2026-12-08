package members

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/access"
	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/nodes"
)

func TestAllowedRootsRejectsCreateRootAndEmptyRedeemUnit(t *testing.T) {
	snap := parseConfig(t, testConfig)
	nodeStore := nodes.NewStore(nil)
	store := NewStore(nil, nodeStore, "plat5")

	// 1. Store.CreateRoot rejects both allow_tree_scope=false (empty allowed roots)
	//    and explicit allowed_roots=[orgA] before touching Postgres.
	for _, tc := range []struct {
		name  string
		scope access.CredentialScope
	}{
		{
			name:  "allow_tree_scope_false",
			scope: access.CredentialScope{RootsRestricted: true},
		},
		{
			name:  "allowed_roots_orgA",
			scope: access.CredentialScope{RootsRestricted: true, AllowedRoots: []string{"01jbx0000000000000000000oa"}},
		},
	} {
		t.Run("store_create_root_"+tc.name, func(t *testing.T) {
			ctx := access.WithCredentialScope(context.Background(), tc.scope)
			_, _, err := store.CreateRoot(ctx, snap, nodes.CreateInput{Kind: "organization", DisplayName: "Blocked"}, "")
			if !stderrors.Is(err, ErrForbidden) {
				t.Fatalf("CreateRoot(%s): got %v, want ErrForbidden", tc.name, err)
			}
		})
	}

	// 2. Store.Redeem rejects allow_tree_scope=false before touching Postgres.
	emptyScopeCtx := access.WithCredentialScope(context.Background(), access.CredentialScope{RootsRestricted: true})
	if _, err := store.Redeem(emptyScopeCtx, snap, "01jbx0000000000000000000u1", "plat5-i-1-anything"); !stderrors.Is(err, ErrForbidden) {
		t.Fatalf("Redeem(allow_tree_scope=false): got %v, want ErrForbidden", err)
	}

	// 3. HTTP layer: Handler.CreateRoot and Handler.Redeem enforce X-Plat5-Allowed-Roots
	//    and return 403 FORBIDDEN (reason=allowed_roots), while operator calls bypass it.
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(store, feed.Static(snap)).Mount(app)

	for _, tc := range []struct {
		name           string
		method         string
		path           string
		body           string
		allowedRoots   string
		operatorID     string
		userID         string
		wantStatus     int
		wantCode       string
		wantPermission string
	}{
		{
			name:           "create_root_allow_tree_scope_false",
			method:         http.MethodPost,
			path:           "/roots/organization",
			body:           `{"display_name":"Blocked"}`,
			allowedRoots:   "",
			wantStatus:     http.StatusForbidden,
			wantCode:       "FORBIDDEN",
			wantPermission: "allowed_roots",
		},
		{
			name:           "create_root_allowed_roots_orgA",
			method:         http.MethodPost,
			path:           "/roots/organization",
			body:           `{"display_name":"Blocked"}`,
			allowedRoots:   "01jbx0000000000000000000oa",
			wantStatus:     http.StatusForbidden,
			wantCode:       "FORBIDDEN",
			wantPermission: "allowed_roots",
		},
		{
			name:         "create_root_operator_bypasses_allowed_roots",
			method:       http.MethodPost,
			path:         "/roots/organization",
			body:         `{"display_name":"Operator Bypass"}`,
			allowedRoots: "",
			operatorID:   "op-1",
			userID:       "not-a-ulid", // proves it passed the RootsRestricted check into userID validation
			wantStatus:   http.StatusBadRequest,
			wantCode:     "INVALID_REQUEST",
		},
		{
			name:           "redeem_allow_tree_scope_false",
			method:         http.MethodPost,
			path:           "/users/01jbx0000000000000000000u1/invites/redeem",
			body:           `{"token":"plat5-i-1-anything"}`,
			allowedRoots:   "",
			wantStatus:     http.StatusForbidden,
			wantCode:       "FORBIDDEN",
			wantPermission: "allowed_roots",
		},
	} {
		t.Run("http_"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(access.HeaderAllowedRoots, tc.allowedRoots)
			if tc.operatorID != "" {
				req.Header.Set(access.HeaderOperatorID, tc.operatorID)
			}
			if tc.userID != "" {
				req.Header.Set(UserHeader, tc.userID)
			}
			resp, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d %s, want %d", resp.StatusCode, raw, tc.wantStatus)
			}
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
			errObj, _ := body["error"].(map[string]any)
			if gotCode, _ := errObj["code"].(string); gotCode != tc.wantCode {
				t.Fatalf("error.code = %q, want %q (%s)", gotCode, tc.wantCode, raw)
			}
			if tc.wantPermission != "" {
				details, _ := errObj["details"].(map[string]any)
				if gotPerm, _ := details["permission"].(string); gotPerm != tc.wantPermission {
					t.Fatalf("error.details.permission = %q, want %q (%s)", gotPerm, tc.wantPermission, raw)
				}
			}
		})
	}
}

func TestAllowedRootsEnforcedOnCreateRootAndRedeem(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	bob := e.person("bob")

	orgA, _ := e.org(alice, "Org A")
	orgB, _ := e.org(alice, "Org B")
	invAID, invAToken := e.inviteToken(orgA.ID, `{"role": "member", "max_uses": 5}`)
	invBID, invBToken := e.inviteToken(orgB.ID, `{"role": "member", "max_uses": 5}`)

	// 1. allow_tree_scope: false (empty X-Plat5-Allowed-Roots header present):
	//    cannot create roots and cannot redeem any invite.
	r := e.send(e.app, http.MethodPost, "/roots/organization", map[string]string{
		UserHeader:                bob,
		access.HeaderAllowedRoots: "",
	}, `{"display_name":"Blocked Empty Scope"}`)
	if r.status != http.StatusForbidden || r.code() != "FORBIDDEN" || r.details()["permission"] != "allowed_roots" {
		t.Fatalf("CreateRoot with empty allowed roots: %d %v", r.status, r.body)
	}

	for _, tc := range []struct {
		name, invID, token string
	}{
		{"orgA", invAID, invAToken},
		{"orgB", invBID, invBToken},
	} {
		r := e.send(e.app, http.MethodPost, "/users/"+bob+"/invites/redeem", map[string]string{
			UserHeader:                bob,
			access.HeaderAllowedRoots: "",
		}, `{"token":"`+tc.token+`"}`)
		if r.status != http.StatusForbidden || r.code() != "FORBIDDEN" || r.details()["permission"] != "allowed_roots" {
			t.Fatalf("Redeem(%s) with empty allowed roots: %d %v", tc.name, r.status, r.body)
		}
		if got := e.count(`SELECT use_count FROM invites WHERE id = $1`, tc.invID); got != 0 {
			t.Fatalf("invite %s use_count = %d, want 0 after rejected redeem", tc.name, got)
		}
	}
	if got := e.count(`SELECT count(*) FROM members m JOIN principals p ON p.id = m.principal_id WHERE p.user_id = $1`, bob); got != 0 {
		t.Fatalf("bob memberships = %d, want 0", got)
	}

	// 2. allowed_roots: [orgA]:
	//    - CreateRoot MUST be forbidden (cannot escape into a brand-new root)
	//    - Redeem(orgB) MUST be forbidden (no membership created, use_count unchanged)
	//    - Redeem(orgA) MUST succeed
	r = e.send(e.app, http.MethodPost, "/roots/organization", map[string]string{
		UserHeader:                bob,
		access.HeaderAllowedRoots: orgA.ID,
	}, `{"display_name":"Blocked Scoped"}`)
	if r.status != http.StatusForbidden || r.code() != "FORBIDDEN" || r.details()["permission"] != "allowed_roots" {
		t.Fatalf("CreateRoot with allowed_roots=[orgA]: %d %v", r.status, r.body)
	}

	r = e.send(e.app, http.MethodPost, "/users/"+bob+"/invites/redeem", map[string]string{
		UserHeader:                bob,
		access.HeaderAllowedRoots: orgA.ID,
	}, `{"token":"`+invBToken+`"}`)
	if r.status != http.StatusForbidden || r.code() != "FORBIDDEN" || r.details()["permission"] != "allowed_roots" {
		t.Fatalf("Redeem(orgB) with allowed_roots=[orgA]: %d %v", r.status, r.body)
	}
	if got := e.count(`SELECT use_count FROM invites WHERE id = $1`, invBID); got != 0 {
		t.Fatalf("invB use_count = %d, want 0 after rejected redeem", got)
	}
	if got := e.count(`SELECT count(*) FROM members m JOIN principals p ON p.id = m.principal_id WHERE p.user_id = $1 AND m.root_id = $2`, bob, orgB.ID); got != 0 {
		t.Fatalf("bob should not be a member of orgB after rejected redeem")
	}

	r = e.send(e.app, http.MethodPost, "/users/"+bob+"/invites/redeem", map[string]string{
		UserHeader:                bob,
		access.HeaderAllowedRoots: orgA.ID,
	}, `{"token":"`+invAToken+`"}`)
	e.expect(r, http.StatusOK, "Redeem(orgA) with allowed_roots=[orgA]")
	if got := e.count(`SELECT use_count FROM invites WHERE id = $1`, invAID); got != 1 {
		t.Fatalf("invA use_count = %d, want 1", got)
	}
	if got := e.count(`SELECT count(*) FROM members m JOIN principals p ON p.id = m.principal_id WHERE p.user_id = $1 AND m.root_id = $2`, bob, orgA.ID); got != 1 {
		t.Fatalf("bob should be a member of orgA after allowed redeem")
	}

	// 3. Unrestricted caller (no X-Plat5-Allowed-Roots header):
	//    CreateRoot and Redeem(orgB) both succeed.
	r = e.callUser(http.MethodPost, "/roots/organization", bob, `{"display_name":"Bob Org"}`)
	e.expect(r, http.StatusCreated, "CreateRoot unrestricted")

	r = e.redeem(bob, invBToken)
	e.expect(r, http.StatusOK, "Redeem(orgB) unrestricted")
	if got := e.count(`SELECT use_count FROM invites WHERE id = $1`, invBID); got != 1 {
		t.Fatalf("invB use_count = %d, want 1", got)
	}
}
