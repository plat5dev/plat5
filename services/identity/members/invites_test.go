package members

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/secret"
	"github.com/plat5dev/plat5/identity/nodes"
)

func TestCreateInvite(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	other, _ := e.org(e.person("erin"), "Acme")
	otherFolder := e.child(other, "folder", "X")

	r := e.call("POST", "/nodes/"+org.ID+"/invites", "", `{"role": "member", "max_uses": 2,
		"grants": [{"node_id": "`+p.ID+`", "role": "viewer"}]}`)
	e.expect(r, 201, "create")
	token := r.str("token")
	// {brand}-i-1-{secret}: the store's brand is plat5.
	if !secret.Parse("plat5-i-1-", token) || r.str("token_prefix") != token[:14] || r.str("role") != "member" ||
		r.str("status") != "active" || r.body["max_uses"] != float64(2) || r.str("expires_at") != e.clock.t.Add(7*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("invite %v", r.body)
	}
	if g := r.list("grants"); len(g) != 1 || g[0]["node_id"] != p.ID || g[0]["role"] != "viewer" || len(g[0]) != 2 {
		t.Fatalf("grants %v", g)
	}
	if strings.Contains(r.headers[auditx.Header], token) {
		t.Fatal("token in audit details")
	}
	// Shown once: lists carry the prefix only, and it's stored as a hash.
	r = e.call("GET", "/nodes/"+org.ID+"/invites", "", "")
	if inv := r.list("invites"); len(inv) != 1 || inv[0]["token"] != nil || inv[0]["token_prefix"] != token[:14] {
		t.Fatalf("list %v", inv)
	}
	if e.count(`SELECT count(*) FROM invites WHERE token_hash = encode(sha256($1::bytea), 'hex')`, token) != 1 {
		t.Fatal("token not stored as its hash")
	}

	// max_uses: omitted is 1, a number is that many, null is unlimited, on
	// the wire and in the database.
	for body, want := range map[string]any{
		`{"role": "member", "max_uses": null}`: nil,
		`{"role": "member"}`:                   float64(1),
		`{"role": "member", "max_uses": 5}`:    float64(5),
	} {
		r := e.call("POST", "/nodes/"+org.ID+"/invites", "", body)
		if v, ok := r.body["max_uses"]; r.status != 201 || !ok || v != want {
			t.Fatalf("%s: %d max_uses %v, want %v", body, r.status, r.body["max_uses"], want)
		}
		stored := e.count(`SELECT coalesce(max_uses, -1) FROM invites WHERE id = $1`, r.str("id"))
		if (want == nil && stored != -1) || (want != nil && float64(stored) != want) {
			t.Fatalf("%s: stored %d", body, stored)
		}
		listed := e.call("GET", "/nodes/"+org.ID+"/invites?limit=100", "", "").list("invites")
		if last := listed[len(listed)-1]; last["id"] != r.str("id") || last["max_uses"] != want {
			t.Fatalf("%s: listed %v", body, last)
		}
	}
	r = e.call("POST", "/nodes/"+org.ID+"/invites", "", `{"role": "member", "expires_in": "8h"}`)
	if r.status != 201 || r.str("expires_at") != e.clock.t.Add(8*time.Hour).Format(time.RFC3339) {
		t.Fatalf("expires_in: %d %v", r.status, r.body)
	}
	for _, d := range []string{"60s", "30d"} {
		e.expect(e.call("POST", "/nodes/"+org.ID+"/invites", "", `{"role": "member", "expires_in": "`+d+`"}`), 201, "expires_in "+d)
	}

	// Grants-only invite without a root role succeeds.
	r = e.call("POST", "/nodes/"+org.ID+"/invites", "", `{"grants": [{"node_id": "`+p.ID+`", "role": "viewer"}]}`)
	e.expect(r, 201, "grants-only invite")
	if r.body["role"] != nil || r.str("root_id") != org.ID {
		t.Fatalf("grants-only invite: %v", r.body)
	}

	// Invites are root-only.
	e.expect(e.call("POST", "/nodes/"+p.ID+"/invites", "", `{"role": "viewer"}`), 404, "invite below root")
	e.expect(e.call("GET", "/nodes/"+p.ID+"/invites", "", ""), 404, "list invites below root")

	// Layer A: role-less invite without grants succeeds.
	roleless := e.call("POST", "/nodes/"+org.ID+"/invites", "", `{}`)
	e.expect(roleless, 201, "role-less invite")

	for _, c := range []struct{ node, body, msg string }{
		{org.ID, `{"email": "not-an-email"}`, "Must be a valid email address."},
		{org.ID, `{"role": "member", "expires_in": "59s"}`, "Expiry must be between 60 seconds and 30 days."},
		{org.ID, `{"role": "member", "expires_in": "31d"}`, "Expiry must be between 60 seconds and 30 days."},
		{org.ID, `{"role": "member", "expires_in": "soon"}`, "Expiry must be between 60 seconds and 30 days."},
		{org.ID, `{"role": "member", "expires_in": ""}`, "Expiry must be between 60 seconds and 30 days."},
		{org.ID, `{"role": "member", "max_uses": 0}`, "Max uses must be a number of at least 1, or null for unlimited."},
		{org.ID, `{"role": "member", "max_uses": -2}`, "Max uses must be a number of at least 1, or null for unlimited."},
		{org.ID, `{"role": "member", "max_uses": "lots"}`, "Max uses must be a number of at least 1, or null for unlimited."},
		{org.ID, `{"role": "member", "max_uses": "unlimited"}`, "Max uses must be a number of at least 1, or null for unlimited."},
		{org.ID, `{"role": "member", "max_uses": 1.5}`, "Max uses must be a number of at least 1, or null for unlimited."},
		{org.ID, `{"role": "member", "grants": [{"node_id": "` + otherFolder.ID + `", "role": "browser"}]}`, "Must name an active node below this root."},
		{org.ID, `{"role": "member", "grants": [{"node_id": "` + org.ID + `", "role": "admin"}]}`, "Must name an active node below this root."},
		{org.ID, `{"role": "member", "grants": [{"node_id": "` + p.ID + `", "role": "viewer"}, {"node_id": "` + p.ID + `", "role": "admin"}]}`, "Duplicate node_id in grants."},
		{org.ID, `{"role": "member", "grants": [{"node_id": "` + p.ID + `", "role": "member"}]}`, "That role can't be given on this project."},
		{org.ID, `{"role": "member", "grants": [{"node_id": "` + p.ID + `"}]}`, "Choose a role."},
	} {
		r := e.call("POST", "/nodes/"+c.node+"/invites", "", c.body)
		if r.status != 422 || r.message() != c.msg {
			t.Fatalf("%s: %d %q", c.body, r.status, r.message())
		}
	}
}

func (e *env) inviteToken(nodeID, body string) (id, token string) {
	e.t.Helper()
	r := e.call("POST", "/nodes/"+nodeID+"/invites", "", body)
	e.expect(r, 201, "invite")
	return r.str("id"), r.str("token")
}

func (e *env) redeem(userID, token string) response {
	e.t.Helper()
	return e.call("POST", "/users/"+userID+"/invites/redeem", "", `{"token": "`+token+`"}`)
}

func TestRedeemAtARoot(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	q := e.child(f, "project", "Two")
	_, token := e.inviteToken(org.ID, `{"max_uses": 2, "role": "developer",
		"grants": [{"node_id": "`+p.ID+`", "role": "viewer"}, {"node_id": "`+q.ID+`", "role": "admin"}]}`)

	// A newcomer: a member with the role at the root, plus each grant on a live node.
	if _, err := e.nodes.Delete(e.ctx, e.snap(), q.ID); err != nil {
		t.Fatal(err)
	}
	frank := e.person("frank")
	before := e.lastEvent()
	r := e.redeem(frank, token)
	e.expect(r, 200, "redeem")
	member := r.str("member_id")
	node, _ := r.body["node"].(map[string]any)
	if node["id"] != org.ID || node["kind"] != "organization" || len(node["ancestors"].([]any)) != 0 {
		t.Fatalf("redeem %v", r.body)
	}
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.created " + member + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
	if r.headers[auditx.NodesHeader] != org.ID+","+p.ID || r.headers[auditx.MemberHeader] != member {
		t.Fatalf("named nodes %v", r.headers)
	}
	if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = 'developer'`, member, org.ID) != 1 ||
		e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = 'viewer'`, member, p.ID) != 1 {
		t.Fatal("role at the root and the live grant")
	}
	if e.count(`SELECT count(*) FROM bindings WHERE node_id = $1`, q.ID) != 0 {
		t.Fatal("a grant on a deleted node should be skipped")
	}

	// Already bound at the root: nothing changes, and it isn't a use.
	before = e.lastEvent()
	r = e.redeem(frank, token)
	e.expect(r, 200, "redeem again")
	if r.str("member_id") != member || len(e.eventsAfter(before)) != 0 || e.count(`SELECT use_count FROM invites WHERE token_hash = encode(sha256($1::bytea), 'hex')`, token) != 1 {
		t.Fatal("a no-op redeem changed something")
	}

	// Two uses of two: redeemed.
	e.expect(e.redeem(e.person("gina"), token), 200, "second use")
	r = e.redeem(e.person("hal"), token)
	if r.status != 409 || r.code() != "INVITE_NOT_REDEEMABLE" || r.message() != "This invite has already been used." || r.details()["reason"] != "redeemed" {
		t.Fatalf("used up: %d %v", r.status, r.body)
	}
	e.expect(e.redeem(frank, "inv_nope"), 404, "unknown token")
	e.expect(e.redeem(frank, "plat5-i-1-"+strings.Repeat("A", 43)), 404, "a well-formed unknown token")
	// A token of another brand is unknown, even with a stored hash.
	acme := NewStore(e.pool, e.nodes, "acme").WithClock(e.clock.now)
	if _, err := acme.Redeem(e.ctx, e.snap(), frank, token); err == nil || err.Error() != "NOT_FOUND: Resource not found." {
		t.Fatalf("another brand's redeem: %v", err)
	}
	e.expect(e.redeem(member, token), 404, "redeem as a member id")
}

func TestRedeemGrantsOnlyInvite(t *testing.T) {
	e := setup(t)
	dana := e.person("dana")
	org, admin := e.org(dana, "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	_, token := e.inviteToken(org.ID, `{"grants": [{"node_id": "`+p.ID+`", "role": "viewer"}], "max_uses": null}`)

	outsider := e.person("outside")
	r := e.redeem(outsider, token)
	e.expect(r, 200, "redeem")
	memberID := r.str("member_id")
	node, _ := r.body["node"].(map[string]any)
	if node["id"] != org.ID {
		t.Fatalf("redeem %v", r.body)
	}
	if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2`, memberID, org.ID) != 0 {
		t.Fatal("grants-only invite should not bind at root")
	}
	if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = 'viewer'`, memberID, p.ID) != 1 {
		t.Fatal("grants-only invite should bind on child node")
	}
	// Someone already in the tree gets the child grant.
	r = e.redeem(dana, token)
	if r.status != 200 || r.str("member_id") != admin {
		t.Fatalf("member redeem %d %v", r.status, r.body)
	}
	if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = 'viewer'`, admin, p.ID) != 1 {
		t.Fatal("member not bound")
	}
}

func TestInviteEndings(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	frank := e.person("frank")

	// Revoke is idempotent; a revoked token can't be redeemed.
	inviteID, token := e.inviteToken(org.ID, `{"role": "member"}`)
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/invites/"+inviteID, "", ""), 204, "revoke")
	r := e.call("DELETE", "/nodes/"+org.ID+"/invites/"+inviteID, "", "")
	if r.status != 204 || r.headers[auditx.Header] != "" {
		t.Fatal("a second revoke changed something")
	}
	if r := e.redeem(frank, token); r.status != 409 || r.code() != "INVITE_NOT_REDEEMABLE" || r.details()["reason"] != "revoked" || r.message() != "This invite is no longer valid." {
		t.Fatalf("revoked: %d %s", r.status, r.message())
	}
	e.expect(e.call("DELETE", "/nodes/"+f.ID+"/invites/"+inviteID, "", ""), 404, "revoke on non-root")

	// Expired: read as expired at once; the sweeper writes it.
	inviteID, token = e.inviteToken(org.ID, `{"role": "member", "expires_in": "2m"}`)
	e.clock.advance(3 * time.Minute)
	if r := e.redeem(frank, token); r.status != 409 || r.code() != "INVITE_NOT_REDEEMABLE" || r.details()["reason"] != "expired" || r.message() != "This invite has expired." {
		t.Fatalf("expired: %d %s", r.status, r.message())
	}
	if r := e.call("GET", "/nodes/"+org.ID+"/invites", "", ""); r.list("invites")[1]["status"] != "expired" {
		t.Fatalf("listed %v", r.list("invites"))
	}
	if n, err := e.store.ExpireInvites(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if e.count(`SELECT count(*) FROM invites WHERE id = $1 AND status = 'expired'`, inviteID) != 1 {
		t.Fatal("sweeper didn't mark it expired")
	}

	// A delete revokes nothing: while deleted the invite is refused, and
	// restored it works again.
	_, rootToken := e.inviteToken(org.ID, `{"role": "member"}`)
	if _, err := e.nodes.Delete(e.ctx, e.snap(), org.ID); err != nil {
		t.Fatal(err)
	}
	r = e.redeem(frank, rootToken)
	if r.status != 409 || r.code() != "INVITE_NOT_REDEEMABLE" || r.details()["reason"] != "node_deleted" || r.message() != "This invite's organization was deleted." {
		t.Fatalf("on a deleted node: %d %v", r.status, r.body)
	}
	if _, _, err := e.nodes.Restore(e.ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	e.expect(e.redeem(frank, rootToken), 200, "after restore")
}

// An existing member redeeming a root invite gets any (node, role) bindings
// they don't already hold; bindings for the exact same (node, role) are skipped.
func TestRedeemAtARootByAMember(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	q := e.child(f, "project", "Two")
	gone := e.child(f, "project", "Gone")
	erin := e.person("erin")
	member := e.join(org, "erin", "member")
	e.bind(q, member, "viewer")
	inviteID, token := e.inviteToken(org.ID, `{"max_uses": 3, "role": "developer", "grants": [
		{"node_id": "`+p.ID+`", "role": "viewer"}, {"node_id": "`+q.ID+`", "role": "viewer"},
		{"node_id": "`+gone.ID+`", "role": "admin"}]}`)
	if _, err := e.nodes.Delete(e.ctx, e.snap(), gone.ID); err != nil {
		t.Fatal(err)
	}
	uses := func() int { return e.count(`SELECT use_count FROM invites WHERE id = $1`, inviteID) }

	before := e.lastEvent()
	r := e.redeem(erin, token)
	e.expect(r, 200, "redeem")
	if r.str("member_id") != member || len(e.eventsAfter(before)) != 0 {
		t.Fatalf("redeem %v, events %v", r.body, e.eventsAfter(before))
	}
	// erin keeps member on org, gains developer on org and viewer on p; already held viewer on q; gone skipped.
	for _, c := range []struct {
		node *nodes.Node
		role string
	}{{org, "member"}, {org, "developer"}, {p, "viewer"}, {q, "viewer"}} {
		if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = $3`, member, c.node.ID, c.role) != 1 {
			t.Fatalf("binding on %s: want %s", c.node.Kind+" "+c.node.DisplayName, c.role)
		}
	}
	if e.count(`SELECT count(*) FROM bindings WHERE member_id = $1`, member) != 4 {
		t.Fatal("unexpected binding count")
	}
	if uses() != 1 {
		t.Fatalf("uses %d, want 1", uses())
	}

	// Nothing left to bind: not a use.
	e.expect(e.redeem(erin, token), 200, "redeem again")
	if uses() != 1 || e.count(`SELECT count(*) FROM bindings WHERE member_id = $1`, member) != 4 {
		t.Fatal("a redeem that binds nothing changed something")
	}
}

func TestRedeemGrantsOnlyAllTargetsDeleted(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "Apps")
	p := e.child(f, "project", "Alpha")
	bob := e.person("bob")

	// Grants-only invite (no root role) targeting p.
	invID, token := e.inviteToken(org.ID, `{"grants": [{"node_id": "`+p.ID+`", "role": "viewer"}]}`)
	if _, err := e.nodes.Delete(e.ctx, e.snap(), p.ID); err != nil {
		t.Fatal(err)
	}

	r := e.redeem(bob, token)
	if r.status != 409 || r.code() != "INVITE_NOT_REDEEMABLE" || r.details()["reason"] != "targets_deleted" {
		t.Fatalf("grants-only with all targets deleted: got %d %v, want 409 targets_deleted", r.status, r.body)
	}
	// Must NOT create a zero-permission member or consume an invite use.
	if got := e.count(`SELECT count(*) FROM members m JOIN principals p ON p.id = m.principal_id WHERE p.user_id = $1 AND m.root_id = $2`, bob, org.ID); got != 0 {
		t.Fatalf("expected 0 members created, got %d", got)
	}
	if uses := e.count(`SELECT use_count FROM invites WHERE id = $1`, invID); uses != 0 {
		t.Fatalf("expected 0 uses consumed, got %d", uses)
	}
}
