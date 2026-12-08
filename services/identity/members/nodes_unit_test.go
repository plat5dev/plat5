package members

import (
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/feed"
)

func TestAuthorizerListQueriesRequireRolesParity(t *testing.T) {
	envAuthz := &feed.Authorizer{URL: "http://cerbos:3592", Timeout: 2 * time.Second}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	requireRolesSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen", "require_roles": true },
		"roles": {
			"admin": { "bindable_at": ["organization", "project"] },
			"viewer": { "bindable_at": ["project"] }
		},
		"creator_role": "admin"
	}`), envAuthz)
	if err != nil {
		t.Fatal(err)
	}

	// 1. listChildrenAuthorizerQuery anchors on direct + group bindings when require_roles: true.
	cq, cargs := listChildrenAuthorizerQuery(requireRolesSnap, "01org", "project", "active", "", 50, "01mem", "user", now)
	for _, want := range []string{"WITH caller_bindings AS", "FROM bindings", "FROM group_members", "bound_nodes AS", "unnest($8::text[], $9::text[])"} {
		if !strings.Contains(cq, want) {
			t.Fatalf("require_roles ListChildren query missing %q:\n%s", want, cq)
		}
	}
	if len(cargs) != 10 {
		t.Fatalf("require_roles ListChildren args = %d, want 10", len(cargs))
	}
	if kindsArg, ok := cargs[7].([]string); !ok || len(kindsArg) != 3 {
		t.Fatalf("expected 3 bindable kind pairs in args[7], got %#v", cargs[7])
	}

	// 2. listUserNodesAuthorizerQuery anchors on user direct + group bindings when require_roles: true.
	uq, uargs := listUserNodesAuthorizerQuery(requireRolesSnap, "01prin", "project", "deleted", "", 50, now, true, []string{"01org"})
	for _, want := range []string{"WITH user_members AS", "user_bindings AS", "JOIN bindings b", "JOIN group_members gm", "bound_nodes AS", "unnest($6::text[], $7::text[])", "bn.bind_status = 'active' OR bn.node_id = n.id", "NOT $9 OR m.root_id = ANY($10::text[])"} {
		if !strings.Contains(uq, want) {
			t.Fatalf("require_roles ListUserNodes query missing %q:\n%s", want, uq)
		}
	}
	if len(uargs) != 10 {
		t.Fatalf("require_roles ListUserNodes args = %d, want 10", len(uargs))
	}

	// 3. When require_roles is false (default), neither query anchors on bindings so PDP can allow unbound subjects.
	noReqSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen" },
		"roles": {
			"admin": { "bindable_at": ["organization", "project"] }
		},
		"creator_role": "admin"
	}`), envAuthz)
	if err != nil {
		t.Fatal(err)
	}
	cqPlain, cargsPlain := listChildrenAuthorizerQuery(noReqSnap, "01org", "project", "active", "", 50, "01mem", "user", now)
	if strings.Contains(cqPlain, "caller_bindings") || len(cargsPlain) != 7 {
		t.Fatalf("require_roles=false ListChildren should not anchor on bindings: args=%d\n%s", len(cargsPlain), cqPlain)
	}
	uqPlain, uargsPlain := listUserNodesAuthorizerQuery(noReqSnap, "01prin", "project", "active", "", 50, now, false, []string{})
	if strings.Contains(uqPlain, "user_bindings") || !strings.Contains(uqPlain, "NOT $6 OR m.root_id = ANY($7::text[])") || len(uargsPlain) != 7 {
		t.Fatalf("require_roles=false ListUserNodes should not anchor on bindings: args=%d\n%s", len(uargsPlain), uqPlain)
	}
}
