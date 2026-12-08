package access_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/nodes"
)

func (e *env) searchResources(body string) (all bool, nodeIDs []string, nextToken string) {
	e.t.Helper()
	r := e.callInternal("POST", "/access/v1/search/resource", body)
	if r.status != 200 {
		e.t.Fatalf("search/resource %s: %d %v", body, r.status, r.body)
	}
	if rawAll, hasAll := r.body["all"]; hasAll {
		b, ok := rawAll.(bool)
		if !ok {
			e.t.Fatalf("non-bool all: %v", r.body)
		}
		all = b
	}
	for _, it := range r.list("results") {
		nodeIDs = append(nodeIDs, it["id"].(string))
	}
	if pg, ok := r.body["page"].(map[string]any); ok && pg != nil {
		nextToken, _ = pg["next_token"].(string)
	}
	return all, nodeIDs, nextToken
}

func TestSearchResources(t *testing.T) {
	e := setup(t)
	org, alice := e.org(e.person("alice"), "Gruow")
	f1 := e.child(org, "folder", "F1")
	f2 := e.child(org, "folder", "F2")
	fDel := e.child(org, "folder", "FDel")
	p1 := e.child(f1, "project", "P1")
	p2 := e.child(f1, "project", "P2")
	p3 := e.child(f2, "project", "P3")
	p4 := e.child(f2, "project", "P4")
	pDeleted := e.child(f1, "project", "PDeleted")
	pUnderDeletedFolder := e.child(fDel, "project", "PUnderDel")
	other, erin := e.org(e.person("erin"), "Other")

	// bob: developer on org (all: true across org).
	bob := e.join(org, "bob", "developer")
	// dana: nobody on org, developer on f1 (covers p1, p2), viewer on p3.
	dana := e.join(org, "dana", "nobody")
	e.bind(f1, dana, "developer")
	e.bind(p3, dana, "viewer")
	e.bind(pDeleted, dana, "viewer")
	e.bind(pUnderDeletedFolder, dana, "viewer")

	// carol: guest via group bound on f2 as developer (covers p3, p4).
	carol := e.join(org, "carol", "nobody")
	g := e.call("POST", "/nodes/"+org.ID+"/groups", "", `{"name": "TeamF2"}`).str("id")
	e.expect(e.call("POST", "/nodes/"+org.ID+"/groups/"+g+"/members", "", fmt.Sprintf(`{"member_id": %q}`, carol)), 201, "add carol")
	e.expect(e.call("POST", "/nodes/"+f2.ID+"/bindings", "", fmt.Sprintf(`{"group_id": %q, "role": "developer"}`, g)), 201, "bind g on f2")
	// Overlapping binding on p3 to verify deduplication.
	e.bind(p3, carol, "viewer")

	// frank: suspended developer on org.
	frank := e.join(org, "frank", "developer")
	if _, _, err := e.members.SetStatus(e.ctx, e.userOf("frank"), members.StatusSuspended); err != nil {
		t.Fatal(err)
	}

	if _, err := e.nodes.Delete(e.ctx, e.snap(), pDeleted.ID); err != nil {
		t.Fatal(err)
	}
	// Mark fDel deleted directly while leaving pUnderDeletedFolder active to test ancestor check.
	e.exec(`UPDATE nodes SET status = 'deleted', deleted_at = now(), purge_after = now() + interval '30 days', deletion_id = '01testdel00000000000000002' WHERE id = $1`, fDel.ID)

	reqOpts := func(member, kind, perm string, scope *nodes.Node, extra string, allowWildcard bool) string {
		m := map[string]any{
			"subject":  map[string]any{"type": "member", "id": member},
			"action":   map[string]any{"name": perm},
			"resource": map[string]any{"type": kind},
		}
		if scope != nil {
			m["scope"] = map[string]any{"node_id": scope.ID}
		}
		if extra != "" {
			var pg map[string]any
			_ = json.Unmarshal([]byte(extra), &pg)
			m["page"] = pg
		}
		if allowWildcard {
			m["options"] = map[string]any{"allow_wildcard": true}
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	req := func(member, kind, perm string, scope *nodes.Node, extra string) string {
		return reqOpts(member, kind, perm, scope, extra, false)
	}

	// Default strict AuthZEN 1.0: returns concrete paginated nodes (all omitted/false)
	// even when the member holds a broad grant at or above scope.
	all, got, next := e.searchResources(req(alice, "project", "anything:custom", nil, ""))
	if all || !slices.Equal(got, sorted(p1.ID, p2.ID, p3.ID, p4.ID)) || next != "" {
		t.Fatalf("alice default strict search: all=%v got=%v next=%q", all, got, next)
	}
	// Explicit opt-in options.allow_wildcard: true short-circuits to all: true.
	all, got, next = e.searchResources(reqOpts(alice, "project", "anything:custom", nil, "", true))
	if !all || len(got) != 0 || next != "" {
		t.Fatalf("alice allow_wildcard: %v %v %q", all, got, next)
	}
	all, got, _ = e.searchResources(reqOpts(bob, "project", "project:write", org, "", true))
	if !all || len(got) != 0 {
		t.Fatalf("bob allow_wildcard: %v %v", all, got)
	}
	all, got, _ = e.searchResources(reqOpts(dana, "project", "project:write", f1, "", true))
	if !all || len(got) != 0 {
		t.Fatalf("dana on f1 allow_wildcard: %v %v", all, got)
	}
	all, got, _ = e.searchResources(reqOpts(carol, "project", "project:write", f2, "", true))
	if !all || len(got) != 0 {
		t.Fatalf("carol on f2 via group allow_wildcard: %v %v", all, got)
	}

	// Sparse results across org for dana: p1, p2 (via f1), p3 (direct), excluding deleted & under-deleted-folder.
	all, got, next = e.searchResources(req(dana, "project", "project:read", org, ""))
	if all || !slices.Equal(got, sorted(p1.ID, p2.ID, p3.ID)) || next != "" {
		t.Fatalf("dana project:read across org: all=%v got=%v next=%q", all, got, next)
	}
	// For project:write across org, dana only reaches p1 and p2 (viewer on p3 doesn't grant write).
	all, got, _ = e.searchResources(req(dana, "project", "project:write", nil, ""))
	if all || !slices.Equal(got, sorted(p1.ID, p2.ID)) {
		t.Fatalf("dana project:write: all=%v got=%v", all, got)
	}

	// Sparse results via group + deduplication for carol across org: p3 and p4 once each.
	all, got, _ = e.searchResources(req(carol, "project", "project:read", org, ""))
	if all || !slices.Equal(got, sorted(p3.ID, p4.ID)) {
		t.Fatalf("carol via group: all=%v got=%v", all, got)
	}

	// Pagination on sparse results.
	all, page1, next1 := e.searchResources(req(dana, "project", "project:read", org, `{"limit": 2}`))
	wantAll := sorted(p1.ID, p2.ID, p3.ID)
	if all || !slices.Equal(page1, wantAll[:2]) || next1 != wantAll[1] {
		t.Fatalf("page1: all=%v got=%v next=%q", all, page1, next1)
	}
	all, page2, next2 := e.searchResources(req(dana, "project", "project:read", org, fmt.Sprintf(`{"limit": 2, "token": %q}`, next1)))
	if all || !slices.Equal(page2, wantAll[2:]) || next2 != "" {
		t.Fatalf("page2: all=%v got=%v next=%q", all, page2, next2)
	}

	// No-match cases return 200 { all: false, results: [] }.
	for name, body := range map[string]string{
		"suspended member":     req(frank, "project", "project:read", org, ""),
		"unknown member":       req(id.New(), "project", "project:read", org, ""),
		"cross-tree scope":     req(erin, "project", "project:read", org, ""),
		"other org scope":      req(bob, "project", "project:read", other, ""),
		"deleted scope":        req(bob, "project", "project:read", fDel, ""),
		"unknown kind":         req(alice, "nope", "project:read", org, ""),
		"upward kind":          req(alice, "organization", "organization:read", f1, ""),
		"ungranted permission": req(bob, "project", "project:delete", org, ""),
	} {
		t.Run(name, func(t *testing.T) {
			all, got, next := e.searchResources(body)
			if all || len(got) != 0 || next != "" {
				t.Fatalf("%s: all=%v got=%v next=%q", name, all, got, next)
			}
		})
	}

	// Invalid request returns 400.
	r := e.callInternal("POST", "/access/v1/search/resource", `{"subject": {"type": "user", "id": "`+bob+`"}}`)
	if r.status != 400 || r.code() != "INVALID_REQUEST" {
		t.Fatalf("invalid search: %d %v", r.status, r.body)
	}
}

type recordingPDP struct {
	seen  []access.AuthzenRequest
	allow func(access.AuthzenRequest) bool
}

func (p *recordingPDP) Evaluate(_ context.Context, _ feed.Authorizer, req access.AuthzenRequest) (bool, error) {
	p.seen = append(p.seen, req)
	return p.allow(req), nil
}

func (p *recordingPDP) EvaluateBatch(_ context.Context, _ feed.Authorizer, reqs []access.AuthzenRequest) ([]bool, error) {
	out := make([]bool, len(reqs))
	for i, r := range reqs {
		p.seen = append(p.seen, r)
		out[i] = p.allow(r)
	}
	return out, nil
}

func TestSearchResourcesAuthorizerWithRolesBindingAnchored(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("alice"), "Gruow")
	f1 := e.child(org, "folder", "F1")
	f2 := e.child(org, "folder", "F2")
	f3 := e.child(org, "folder", "F3")
	p1 := e.child(f1, "project", "P1")
	p2 := e.child(f1, "project", "P2")
	p3 := e.child(f2, "project", "P3")
	p4 := e.child(f2, "project", "P4")
	_ = e.child(f3, "project", "PUnbound1")
	_ = e.child(f3, "project", "PUnbound2")

	// dana has a binding only on f1 (covers p1, p2) — never on org, f2, or f3.
	dana := e.join(org, "dana", "nobody")
	// Remove dana's org-level nobody binding so dana has zero bindings above f1.
	e.exec(`DELETE FROM bindings WHERE member_id = $1 AND node_id = $2`, dana, org.ID)
	e.bind(f1, dana, "developer")

	// carol has a group binding on f2 (covers p3, p4) and an expired direct binding on f3.
	carol := e.join(org, "carol", "nobody")
	e.exec(`DELETE FROM bindings WHERE member_id = $1 AND node_id = $2`, carol, org.ID)
	g := e.call("POST", "/nodes/"+org.ID+"/groups", "", `{"name": "TeamF2"}`).str("id")
	e.expect(e.call("POST", "/nodes/"+org.ID+"/groups/"+g+"/members", "", fmt.Sprintf(`{"member_id": %q}`, carol)), 201, "add carol")
	e.expect(e.call("POST", "/nodes/"+f2.ID+"/bindings", "", fmt.Sprintf(`{"group_id": %q, "role": "developer"}`, g)), 201, "bind g on f2")
	expired := e.clock.now().Add(-time.Hour)
	if _, err := e.rbac.CreateBinding(e.ctx, e.snap(), f3.ID, carol, "developer", &expired); err != nil {
		// Create directly if store rejects past expiry.
		e.exec(`INSERT INTO bindings (id, member_id, node_id, role, expires_at, created_at, updated_at) VALUES ($1, $2, $3, 'developer', $4, $4, $4)`,
			id.New(), carol, f3.ID, expired)
	}

	// bob has an org-level binding; searching with scope=f1 must anchor via ancestor binding.
	bob := e.join(org, "bob", "developer")

	authzSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 2, "deletion_grace": "30d", "reserved_slugs": ["new"],
		"authorizer": { "mode": "authzen", "roles_property": "roles", "require_roles": true },
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"folder": { "parent": "organization", "list_permission": "folder:read" },
			"project": { "parent": "folder", "list_permission": "project:read" }
		},
		"roles": {
			"admin": { "bindable_at": ["organization", "folder", "project"] },
			"member": { "bindable_at": ["organization"] },
			"developer": { "includes": ["member"], "bindable_at": ["organization", "folder", "project"] },
			"viewer": { "bindable_at": ["project"] }
		},
		"creator_role": "admin"
	}`), &feed.Authorizer{URL: "http://pdp.test", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Direct binding on f1: only p1 & p2 reach the PDP; PDP allows only p1.
	pdp := &recordingPDP{allow: func(r access.AuthzenRequest) bool {
		return r.Resource.ID == p1.ID
	}}
	store := e.access.WithPDP(pdp)
	res, err := store.SearchResources(e.ctx, authzSnap, access.ResourceSearch{
		MemberID:   dana,
		Kind:       "project",
		Permission: "project:read",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.All || !slices.Equal(res.NodeIDs, []string{p1.ID}) {
		t.Fatalf("dana search: %+v", res)
	}
	seenIDs := make([]string, len(pdp.seen))
	for i, r := range pdp.seen {
		seenIDs[i] = r.Resource.ID
	}
	if !slices.Equal(seenIDs, sorted(p1.ID, p2.ID)) {
		t.Fatalf("expected PDP to evaluate only bound candidates [p1,p2], saw %v", seenIDs)
	}

	// 2. Group binding on f2 + expired binding on f3: only p3 & p4 reach the PDP.
	pdp.seen = nil
	pdp.allow = func(r access.AuthzenRequest) bool { return true }
	res, err = store.SearchResources(e.ctx, authzSnap, access.ResourceSearch{
		MemberID:   carol,
		Kind:       "project",
		Permission: "project:read",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.All || !slices.Equal(res.NodeIDs, sorted(p3.ID, p4.ID)) {
		t.Fatalf("carol search: %+v", res)
	}
	seenIDs = make([]string, len(pdp.seen))
	for i, r := range pdp.seen {
		seenIDs[i] = r.Resource.ID
	}
	if !slices.Equal(seenIDs, sorted(p3.ID, p4.ID)) {
		t.Fatalf("expected PDP to evaluate only group-bound candidates [p3,p4], saw %v", seenIDs)
	}

	// 3. Ancestor binding on org with scope=f1: evaluates only p1 & p2 under f1.
	pdp.seen = nil
	res, err = store.SearchResources(e.ctx, authzSnap, access.ResourceSearch{
		MemberID:    bob,
		Kind:        "project",
		Permission:  "project:read",
		ScopeNodeID: f1.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.All || !slices.Equal(res.NodeIDs, sorted(p1.ID, p2.ID)) {
		t.Fatalf("bob scoped search: %+v", res)
	}
	seenIDs = make([]string, len(pdp.seen))
	for i, r := range pdp.seen {
		seenIDs[i] = r.Resource.ID
	}
	if !slices.Equal(seenIDs, sorted(p1.ID, p2.ID)) {
		t.Fatalf("expected PDP to evaluate only [p1,p2] under scope f1, saw %v", seenIDs)
	}
}
