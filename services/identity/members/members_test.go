package members

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/id"
)

func TestAddMember(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	before := e.lastEvent()

	// A new IdP subject: the person is made too, with a user id, user.created
	// and no other member, in the add's transaction.
	r := e.call("POST", "/nodes/"+org.ID+"/members", "", `{"idp": {"issuer": "https://idp.test", "subject": "new"}, "role": "member"}`)
	e.expect(r, 201, "add")
	memberID := r.str("id")
	if r.str("type") != MemberTypeUser || r.str("status") != "active" || r.body["name"] != nil || !id.Valid(memberID) {
		t.Fatalf("member %v", r.body)
	}
	if _, hasGuest := r.body["guest"]; hasGuest {
		t.Fatalf("member must not have guest: %v", r.body)
	}
	if _, hasPrincipal := r.body["principal"]; hasPrincipal {
		t.Fatalf("member must not have principal: %v", r.body)
	}
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.created " + memberID + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
	if n := e.count(`SELECT count(*) FROM bindings WHERE member_id = $1 AND node_id = $2 AND role = 'member'`, memberID, org.ID); n != 1 {
		t.Fatal("role not bound at the root")
	}
	if r.headers[auditx.CreatedHeader] != memberID {
		t.Fatalf("created %q", r.headers[auditx.CreatedHeader])
	}
	if e.userOf("new") == memberID {
		t.Fatal("a user id is not a member id")
	}
	if got := e.userEventsAfter(before); !slices.Equal(got, []string{"user.created " + e.userOf("new")}) {
		t.Fatalf("user events %v", got)
	}
	if at := e.occurredAt(before); len(at) != 1 {
		t.Fatalf("user.created and member.created in one transaction: %v", at)
	}
	if got := e.typesAfter(before); !slices.Equal(got, []string{"user.created", "member.created"}) {
		t.Fatalf("the add's events, adjacent in the log: %v", got)
	}

	r = e.call("POST", "/nodes/"+org.ID+"/members", "", `{"idp": {"issuer": "https://idp.test", "subject": "new"}, "role": "member"}`)
	if r.status != 409 || r.message() != "This user is already a member." {
		t.Fatalf("already a member: %d %v", r.status, r.body)
	}

	// A known subject reuses the person, with no user event.
	people := e.count(`SELECT count(*) FROM principals`)
	other, _ := e.org(e.person("erin"), "Acme")
	before = e.lastEvent()
	e.expect(e.call("POST", "/nodes/"+other.ID+"/members", "", `{"idp": {"issuer": "https://idp.test", "subject": "new"}, "role": "developer"}`), 201, "same person, other org")
	if n := e.count(`SELECT count(*) FROM principals`); n != people+1 { // erin only
		t.Fatalf("principals %d, want %d", n, people+1)
	}
	if got := e.userEventsAfter(before); len(got) != 0 {
		t.Fatalf("user events for a known person: %v", got)
	}

	// A refused add makes no one: no person, no user event.
	before = e.lastEvent()
	e.expect(e.call("POST", "/nodes/"+other.ID+"/members", "", `{"idp": {"issuer": "https://idp.test", "subject": "refused"}, "role": "viewer"}`), 422, "role not bindable")
	if got := e.userEventsAfter(before); len(got) != 0 || e.count(`SELECT count(*) FROM idp_links WHERE subject = 'refused'`) != 0 {
		t.Fatalf("a refused add wrote %v", got)
	}

	// Layer A allows adding a member without an initial root role (e.g. for child/group bindings).
	e.expect(e.call("POST", "/nodes/"+org.ID+"/members", "", `{"idp": {"issuer": "i", "subject": "roleless"}}`), 201, "roleless member add")

	for _, c := range []struct{ body, msg string }{
		{`{"idp": {"issuer": "", "subject": ""}, "role": "member"}`, "Choose someone to add."},
		{`{"role": "member"}`, "Choose someone to add."},
		{`{"idp": {"issuer": "i", "subject": "a"}, "role": "nope"}`, "That role doesn't exist."},
		{`{"idp": {"issuer": "i", "subject": "a"}, "role": "viewer"}`, "That role can't be given on this organization."},
	} {
		r := e.call("POST", "/nodes/"+org.ID+"/members", "", c.body)
		if r.status != 422 || r.message() != c.msg {
			t.Fatalf("%s: %d %q", c.body, r.status, r.message())
		}
	}

	// Only roots have members.
	f := e.child(org, "folder", "One")
	e.expect(e.call("POST", "/nodes/"+f.ID+"/members", "", `{"idp": {"issuer": "i", "subject": "b"}, "role": "member"}`), 404, "members below a root")
	e.expect(e.call("GET", "/nodes/"+f.ID+"/members", "", ""), 404, "list below a root")
}

func TestMembersAndTypes(t *testing.T) {
	e := setup(t)
	org, admin := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	plain := e.join(org, "plain", "member")
	sa, _ := e.serviceAccount(p, "viewer")

	r := e.call("GET", "/nodes/"+org.ID+"/members", "", "")
	e.expect(r, 200, "list")
	types := map[string]string{}
	for _, m := range r.list("members") {
		types[m["id"].(string)] = m["type"].(string)
	}
	if len(types) != 3 || types[admin] != MemberTypeUser || types[plain] != MemberTypeUser || types[sa] != MemberTypeServiceAccount {
		t.Fatalf("members %v", types)
	}

	// Filter by ?type=user and ?type=service_account; invalid value is 422.
	if got := ids(e.call("GET", "/nodes/"+org.ID+"/members?type=user", "", "").list("members")); !slices.Equal(got, sorted(admin, plain)) {
		t.Fatalf("type=user: %v", got)
	}
	if got := ids(e.call("GET", "/nodes/"+org.ID+"/members?type=service_account", "", "").list("members")); !slices.Equal(got, []string{sa}) {
		t.Fatalf("type=service_account: %v", got)
	}
	e.expect(e.call("GET", "/nodes/"+org.ID+"/members?type=bot", "", ""), 422, "invalid type filter")

	// Removing is final: bindings go, member.removed, a lookup says removed.
	before := e.lastEvent()
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+plain, "", ""), 204, "remove")
	if !e.removed(plain) || e.count(`SELECT count(*) FROM bindings WHERE member_id = $1`, plain) != 0 {
		t.Fatal("removed member keeps bindings")
	}
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.removed " + plain + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+plain, "", ""), 204, "remove again")
	if got := e.eventsAfter(before); len(got) != 1 {
		t.Fatalf("a second remove changed something: %v", got)
	}
	r = e.call("GET", "/nodes/"+org.ID+"/members/"+plain, "", "")
	e.expect(r, 200, "lookup removed")
	if r.str("status") != "removed" || r.str("type") != MemberTypeUser {
		t.Fatalf("removed member %v", r.body)
	}
	// Re-adding makes a new member id.
	if again := e.join(org, "plain", "member"); again == plain {
		t.Fatal("re-adding reused a member id")
	}

	e.expect(e.call("GET", "/nodes/"+org.ID+"/members/"+id.New(), "", ""), 404, "missing member")
	_, otherAdmin := e.org(e.person("erin"), "Acme")
	e.expect(e.call("GET", "/nodes/"+org.ID+"/members/"+otherAdmin, "", ""), 404, "member of another tree")

	// Service accounts are members: DELETE /members/{sa} deletes the SA cleanly.
	before = e.lastEvent()
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+sa, "", ""), 204, "remove service account member")
	if !e.removed(sa) || e.count(`SELECT count(*) FROM principals WHERE kind = 'service_account' AND node_id = $1`, p.ID) != 0 {
		t.Fatal("removing SA via DELETE /members should delete principal and remove member")
	}
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.removed " + sa + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
}

func TestBindings(t *testing.T) {
	e := setup(t)
	org, admin := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	m := e.join(org, "dev", "member")
	_, outsider := e.org(e.person("erin"), "Acme")

	// Direct bindings are for active, unsuspended members of the tree only.
	for _, who := range []string{outsider, id.New(), "nope"} {
		r := e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+who+`", "role": "viewer"}`)
		if r.status != 422 || r.message() != "Add this user to the organization first, or invite them." {
			t.Fatalf("bind %s: %d %s", who, r.status, r.message())
		}
	}
	r := e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`", "role": "viewer"}`)
	e.expect(r, 201, "bind")
	bindingID := r.str("id")
	if r.str("member_id") != m || r.str("node_id") != p.ID || r.body["inherited"] != false || r.str("role") != "viewer" {
		t.Fatalf("binding %v", r.body)
	}
	if _, hasPrincipal := r.body["principal"]; hasPrincipal {
		t.Fatalf("binding must not include principal: %v", r.body)
	}
	if v, ok := r.body["expires_at"]; !ok || v != nil {
		t.Fatalf("expected expires_at: null, got %v", r.body)
	}
	// Repeating the same role on the same node is 409; a second distinct role succeeds.
	r = e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`", "role": "viewer"}`)
	if r.status != 409 || r.message() != "This member already has that role here." {
		t.Fatalf("duplicate role binding: %d %s", r.status, r.message())
	}
	extra := e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`", "role": "admin"}`)
	e.expect(extra, 201, "second distinct role on same node")
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/bindings/"+extra.str("id"), "", ""), 204, "cleanup second role")
	e.expect(e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`", "role": "member"}`), 422, "role not bindable at project")
	e.expect(e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`"}`), 422, "role required")

	// PATCH changes the role.
	r = e.call("PATCH", "/nodes/"+p.ID+"/bindings/"+bindingID, "", `{"role": "developer"}`)
	e.expect(r, 200, "patch")
	if r.str("role") != "developer" || !strings.Contains(r.headers[auditx.Header], `"role":{"from":"viewer","to":"developer"}`) {
		t.Fatalf("patched %v %s", r.body, r.headers[auditx.Header])
	}
	e.expect(e.call("PATCH", "/nodes/"+p.ID+"/bindings/"+bindingID, "", `{}`), 422, "patch without a role")
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/bindings/"+bindingID, "", `{"role": "admin"}`), 404, "binding on another node")

	// The access list: every binding that counts here, own and inherited.
	r = e.call("GET", "/nodes/"+p.ID+"/bindings", "", "")
	e.expect(r, 200, "access list")
	type entry struct {
		member, node string
		inherited    bool
	}
	var got []entry
	for _, b := range r.list("bindings") {
		got = append(got, entry{b["member_id"].(string), b["node_id"].(string), b["inherited"].(bool)})
	}
	want := []entry{{admin, org.ID, true}, {m, org.ID, true}, {m, p.ID, false}}
	slices.SortFunc(got, func(a, b entry) int { return strings.Compare(a.member+a.node, b.member+b.node) })
	slices.SortFunc(want, func(a, b entry) int { return strings.Compare(a.member+a.node, b.member+b.node) })
	if !slices.Equal(got, want) {
		t.Fatalf("access list %v, want %v", got, want)
	}
	r = e.call("GET", "/nodes/"+p.ID+"/bindings?inherited=false", "", "")
	if got := ids(r.list("bindings")); !slices.Equal(got, []string{bindingID}) {
		t.Fatalf("own bindings %v", got)
	}
	e.expect(e.call("GET", "/nodes/"+p.ID+"/bindings?inherited=maybe", "", ""), 422, "bad inherited")

	// Deleting a user's last binding keeps the member active (0 bindings = 0 permissions).
	orgBinding := e.bindingOf(m, org.ID)
	before := e.lastEvent()
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/bindings/"+bindingID, "", ""), 204, "delete project binding")
	r = e.call("DELETE", "/nodes/"+org.ID+"/bindings/"+orgBinding, "", "")
	e.expect(r, 204, "delete last binding")
	if e.removed(m) || !strings.Contains(r.headers[auditx.Header], `"role":{"from":"member","to":null}`) {
		t.Fatalf("deleting last binding must keep member active; removed=%v details=%s", e.removed(m), r.headers[auditx.Header])
	}
	if got := e.eventsAfter(before); len(got) != 0 {
		t.Fatalf("expected no member.removed events, got %v", got)
	}
	// Suspended members cannot receive new bindings.
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/members/"+m+"/status", "", `{"status":"suspended"}`), 200, "suspend m")
	e.expect(e.call("POST", "/nodes/"+p.ID+"/bindings", "", `{"member_id": "`+m+`", "role": "viewer"}`), 422, "suspended member binding rejected")
	r = e.call("DELETE", "/nodes/"+org.ID+"/bindings/"+orgBinding, "", "")
	if r.status != 204 || r.headers[auditx.Header] != "" {
		t.Fatalf("delete again: %d %s", r.status, r.headers[auditx.Header])
	}
	e.expect(e.call("DELETE", "/nodes/"+id.New()+"/bindings/"+orgBinding, "", ""), 404, "binding on a missing node")

	// A service account's member stays with no bindings, so a team can re-bind it.
	sa, _ := e.serviceAccount(p, "viewer")
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/bindings/"+e.bindingOf(sa, p.ID), "", ""), 204, "unbind service account")
	if e.removed(sa) {
		t.Fatal("a service account's member goes only with it")
	}
	e.expect(e.call("POST", "/nodes/"+org.ID+"/bindings", "", `{"member_id": "`+sa+`", "role": "developer"}`), 201, "rebind it anywhere in its tree")
}

func TestMembership(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	q := e.child(f, "project", "Two")
	dev := e.join(org, "dev", "developer")
	e.bind(f, dev, "browser")
	e.bind(q, dev, "viewer")
	stale := e.join(org, "stale", "member")
	e.exec(`INSERT INTO bindings (id, member_id, node_id, role) VALUES ($1, $2, $3, 'gone_here')`, id.New(), stale, p.ID)

	r := e.call("GET", "/nodes/"+p.ID+"/memberships/"+dev, "", "")
	e.expect(r, 200, "membership")
	if r.str("member_id") != dev {
		t.Fatalf("membership %v", r.body)
	}
	var nodes []string
	for _, b := range r.list("bindings") {
		nodes = append(nodes, b["node_id"].(string))
		if b["inherited"] != true {
			t.Fatalf("both sit above the project: %v", b)
		}
	}
	if !slices.Equal(sorted(nodes...), sorted(org.ID, f.ID)) {
		t.Fatalf("bindings on %v", nodes)
	}
	if got := permissionsOf(r); !slices.Equal(got, []string{"folder:read", "organization:read", "project:read", "project:write"}) {
		t.Fatalf("permissions %v", got)
	}
	// A binding whose role doesn't count is listed and grants nothing.
	r = e.call("GET", "/nodes/"+p.ID+"/memberships/"+stale, "", "")
	if len(r.list("bindings")) != 2 || !slices.Equal(permissionsOf(r), []string{"organization:read"}) {
		t.Fatalf("stale membership %v", r.body)
	}
	_, otherAdmin := e.org(e.person("erin"), "Acme")
	e.expect(e.call("GET", "/nodes/"+p.ID+"/memberships/"+otherAdmin, "", ""), 404, "a member of another tree")
	e.expect(e.call("GET", "/nodes/"+p.ID+"/memberships/nope", "", ""), 404, "malformed member")
}

var (
	userKeyRe           = regexp.MustCompile(`^plat5-uk-1-[A-Za-z0-9_-]{43}$`)
	memberKeyRe         = regexp.MustCompile(`^plat5-mk-1-[A-Za-z0-9_-]{43}$`)
	serviceAccountKeyRe = regexp.MustCompile(`^plat5-sa-1-[A-Za-z0-9_-]{43}$`)
)

func TestServiceAccountsAndKeys(t *testing.T) {
	e := setup(t)
	org, _ := e.org(e.person("dana"), "Gruow")
	f := e.child(org, "folder", "One")
	p := e.child(f, "project", "One")
	before := e.lastEvent()

	r := e.call("POST", "/nodes/"+p.ID+"/service-accounts", "", `{"name": " CI ", "role": "developer"}`)
	e.expect(r, 201, "create")
	sa := r.str("id")
	if r.str("name") != "CI" || r.str("node_id") != p.ID {
		t.Fatalf("service account %v", r.body)
	}
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.created " + sa + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
	if e.bindingOf(sa, p.ID) == "" {
		t.Fatal("not bound where it belongs")
	}
	// Layer A: creating a service account without a role succeeds with no binding.
	roleless := e.call("POST", "/nodes/"+p.ID+"/service-accounts", "", `{"name": "roleless"}`)
	e.expect(roleless, 201, "roleless service account")
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+roleless.str("id"), "", ""), 204, "cleanup roleless")
	for _, c := range []struct{ body, msg string }{
		{`{"role": "viewer"}`, "Name is required."},
		{`{"name": "` + strings.Repeat("x", 129) + `", "role": "viewer"}`, "Name is too long."},
		{`{"name": "x", "role": "member"}`, "That role can't be given on this project."},
	} {
		r := e.call("POST", "/nodes/"+p.ID+"/service-accounts", "", c.body)
		if r.status != 422 || r.message() != c.msg {
			t.Fatalf("%s: %d %s", c.body, r.status, r.message())
		}
	}

	r = e.call("GET", "/nodes/"+p.ID+"/service-accounts", "", "")
	if got := ids(r.list("service_accounts")); !slices.Equal(got, []string{sa}) {
		t.Fatalf("list %v", got)
	}
	e.expect(e.call("GET", "/nodes/"+org.ID+"/service-accounts/"+sa, "", ""), 404, "doesn't belong here")
	r = e.call("PATCH", "/nodes/"+p.ID+"/service-accounts/"+sa, "", `{"name": "deploy"}`)
	if r.status != 200 || r.str("name") != "deploy" {
		t.Fatalf("rename %d %v", r.status, r.body)
	}
	if r := e.call("PATCH", "/nodes/"+p.ID+"/service-accounts/"+sa, "", `{}`); r.message() != "Nothing to update." {
		t.Fatal(r.message())
	}

	// Keys: shown once, listed by prefix, revoked idempotently.
	r = e.call("POST", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys", "", ``)
	e.expect(r, 201, "key")
	secret, keyID := r.str("key"), r.str("id")
	if !serviceAccountKeyRe.MatchString(secret) || r.str("name") != "Unnamed key" || r.str("key_prefix") != secret[:len("plat5-sa-1-")+4] || !id.Valid(keyID) {
		t.Fatalf("key %v", r.body)
	}
	if !strings.Contains(r.headers[auditx.Header], keyID) || strings.Contains(r.headers[auditx.Header], secret) {
		t.Fatalf("details %s", r.headers[auditx.Header])
	}
	r = e.call("GET", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys", "", "")
	if keys := r.list("keys"); len(keys) != 1 || keys[0]["key"] != nil {
		t.Fatalf("list keys %v", keys)
	}
	if n := e.count(`SELECT count(*) FROM service_account_api_keys WHERE key_hash = encode(sha256($1::bytea), 'hex')`, secret); n != 1 {
		t.Fatal("key not stored as its hash")
	}
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys/"+keyID, "", ""), 204, "revoke")
	r = e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys/"+keyID, "", "")
	e.expect(r, 204, "revoke again")
	if r.headers[auditx.Header] != "" {
		t.Fatal("a second revoke changed something")
	}
	r = e.call("GET", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys", "", "")
	if keys := r.list("keys"); len(keys) != 1 || keys[0]["revoked_at"] == nil {
		t.Fatalf("revoked keys stay listed: %v", keys)
	}
	e.expect(e.call("POST", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys", "", `{"name": "`+strings.Repeat("k", 129)+`"}`), 422, "long key name")

	// Delete: as at purge, principal and keys go, member removed.
	e.call("POST", "/nodes/"+p.ID+"/service-accounts/"+sa+"/keys", "", `{"name": "live"}`)
	before = e.lastEvent()
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+sa, "", ""), 204, "delete")
	if got := e.eventsAfter(before); !slices.Equal(got, []string{"member.removed " + sa + " " + org.ID}) {
		t.Fatalf("events %v", got)
	}
	if e.count(`SELECT count(*) FROM principals WHERE kind = 'service_account' AND node_id = $1`, p.ID) != 0 ||
		e.count(`SELECT count(*) FROM service_account_api_keys WHERE member_id = $1`, sa) != 0 {
		t.Fatal("principal or keys left behind")
	}
	r = e.call("GET", "/nodes/"+org.ID+"/members/"+sa, "", "")
	if r.str("status") != "removed" || r.str("name") != "deploy" || r.body["email"] != nil || r.str("type") != MemberTypeServiceAccount {
		t.Fatalf("lookup %v", r.body)
	}
	e.expect(e.call("GET", "/nodes/"+p.ID+"/service-accounts/"+sa, "", ""), 404, "deleted")
	r = e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+sa, "", "")
	if r.status != 204 || r.headers[auditx.Header] != "" || len(e.eventsAfter(before)) != 1 {
		t.Fatalf("delete again: %d %s", r.status, r.headers[auditx.Header])
	}
	e.expect(e.call("DELETE", "/nodes/"+p.ID+"/service-accounts/"+id.New(), "", ""), 404, "never a service account here")
}

func TestUsers(t *testing.T) {
	e := setup(t)
	dana := e.person("dana")
	gruow, danaGruow := e.org(dana, "Gruow")
	acme, _ := e.org(e.person("erin"), "Acme")
	danaAcme := e.join(acme, "dana", "developer")
	sa, _ := e.serviceAccount(acme, "developer")

	r := e.call("GET", "/users/"+dana, "", "")
	if r.status != 200 || r.str("status") != "active" || r.str("id") != dana {
		t.Fatalf("user %v", r.body)
	}
	e.expect(e.call("GET", "/users/"+danaAcme, "", ""), 404, "a member id isn't a user")

	// The user behind a member.
	for _, m := range []string{danaGruow, danaAcme} {
		if r := e.call("GET", "/members/"+m+"/user", "", ""); r.status != 200 || r.str("id") != dana {
			t.Fatalf("user of %s: %d %v", m, r.status, r.body)
		}
	}
	e.expect(e.call("GET", "/members/"+sa+"/user", "", ""), 404, "a service account's member")

	// Exact lookup by IdP link.
	r = e.call("GET", "/users?issuer=https://idp.test&subject=dana", "", "")
	if got := ids(r.list("users")); r.status != 200 || !slices.Equal(got, []string{dana}) || r.body["has_more"] != false {
		t.Fatalf("lookup %d %v", r.status, r.body)
	}
	r = e.call("GET", "/users?issuer=https://idp.test&subject=nobody", "", "")
	if r.status != 200 || len(r.list("users")) != 0 {
		t.Fatalf("lookup of no one %v", r.body)
	}
	e.expect(e.call("GET", "/users?subject=dana", "", ""), 422, "issuer required")
	e.expect(e.call("GET", "/users?issuer=https://idp.test", "", ""), 422, "subject required")

	// Suspension is on the person.
	r = e.call("PATCH", "/users/"+dana+"/status", "", `{"status": "suspended"}`)
	if r.status != 200 || r.str("status") != "suspended" || r.headers[auditx.Header] != `{"status":{"from":"active","to":"suspended"}}` {
		t.Fatalf("suspend %d %v %s", r.status, r.body, r.headers[auditx.Header])
	}
	e.expect(e.call("PATCH", "/users/"+dana+"/status", "", `{"status": "gone"}`), 422, "bad status")
	e.expect(e.call("PATCH", "/users/"+id.New()+"/status", "", `{"status": "active"}`), 404, "no such user")
	e.call("PATCH", "/users/"+dana+"/status", "", `{"status": "active"}`)

	// Personal keys.
	r = e.call("POST", "/users/"+dana+"/keys", "", `{"name": "laptop"}`)
	e.expect(r, 201, "personal key")
	if !userKeyRe.MatchString(r.str("key")) {
		t.Fatal(r.str("key"))
	}
	k := r.str("id")
	e.expect(e.call("GET", "/users/"+dana+"/keys", "", ""), 200, "list keys")
	e.expect(e.call("DELETE", "/users/"+dana+"/keys/"+k, "", ""), 204, "revoke")
	e.expect(e.call("DELETE", "/users/"+dana+"/keys/"+k, "", ""), 204, "revoke again")
	e.expect(e.call("POST", "/users/"+danaAcme+"/keys", "", `{}`), 404, "keys on a member id")

	// Deleting the account removes every member, deletes keys and links, keeps
	// the rows, and writes user.deleted, all in one transaction.
	before := e.lastEvent()
	e.expect(e.call("DELETE", "/users/"+dana, "", ""), 204, "delete account")
	got := e.eventsAfter(before)
	want := sorted(
		"member.removed "+danaGruow+" "+gruow.ID,
		"member.removed "+danaAcme+" "+acme.ID,
	)
	if !slices.Equal(sorted(got...), want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	if got := e.userEventsAfter(before); !slices.Equal(got, []string{"user.deleted " + dana}) {
		t.Fatalf("user events %v", got)
	}
	if at := e.occurredAt(before); len(at) != 1 {
		t.Fatalf("member.removed and user.deleted in one transaction: %v", at)
	}
	if got := e.typesAfter(before); !slices.Equal(got, []string{"member.removed", "member.removed", "user.deleted"}) {
		t.Fatalf("the deletion's events, adjacent in the log: %v", got)
	}
	if e.count(`SELECT count(*) FROM idp_links WHERE subject = 'dana'`) != 0 ||
		e.count(`SELECT count(*) FROM members WHERE id = ANY($1) AND removed_at IS NOT NULL AND principal_id IS NULL`, []string{danaGruow, danaAcme}) != 2 {
		t.Fatal("account not deleted cleanly")
	}
	r = e.call("GET", "/nodes/"+gruow.ID+"/members/"+danaGruow, "", "")
	if r.status != 200 || r.str("status") != "removed" || r.body["name"] != nil {
		t.Fatalf("a deleted account's member %v", r.body)
	}
	e.expect(e.call("GET", "/users/"+dana, "", ""), 404, "deleted account")
	e.expect(e.call("GET", "/members/"+danaGruow+"/user", "", ""), 404, "user of a deleted account")
	e.expect(e.call("DELETE", "/users/"+dana, "", ""), 204, "delete again")
	if len(e.eventsAfter(before)) != 2 || len(e.userEventsAfter(before)) != 1 {
		t.Fatal("a second delete changed something")
	}
	e.expect(e.call("GET", "/users/"+dana+"/keys", "", ""), 404, "keys of a deleted account")
}

// Concurrent deletes of one account write its events once, whether or not
// the person has members (and so tree locks) to serialize them.
func TestDeleteAccountRace(t *testing.T) {
	e := setup(t)
	member := e.person("member")
	org, m := e.org(member, "Gruow")
	loner := e.person("loner")
	for _, userID := range []string{member, loner} {
		before := e.lastEvent()
		done := make(chan response, 8)
		for range 8 {
			go func() { done <- e.call("DELETE", "/users/"+userID, "", "") }()
		}
		for range 8 {
			if r := <-done; r.status != 204 {
				t.Fatalf("delete %s: %d %v", userID, r.status, r.body)
			}
		}
		if got := e.userEventsAfter(before); !slices.Equal(got, []string{"user.deleted " + userID}) {
			t.Fatalf("user events %v", got)
		}
		want := []string{}
		if userID == member {
			want = []string{"member.removed " + m + " " + org.ID}
		}
		if got := e.eventsAfter(before); !slices.Equal(got, want) {
			t.Fatalf("tree events %v, want %v", got, want)
		}
	}
}

func TestMemberKeysLifecycle(t *testing.T) {
	e := setup(t)
	org, aliceM := e.org(e.person("alice"), "Gruow")
	folder := e.child(org, "folder", "Apps")
	bobM := e.join(org, "bob", "developer")
	saM, _ := e.serviceAccount(folder, "browser")

	// Root-only route: child node is 404.
	e.expect(e.call("GET", "/nodes/"+folder.ID+"/members/"+bobM+"/keys", "", ""), 404, "child node")

	// Create, list, patch, revoke for a user member.
	r := e.call("POST", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", `{"name": "org-bot", "allowed_permissions": ["project:read"]}`)
	e.expect(r, 201, "create member key")
	secret, keyID := r.str("key"), r.str("id")
	if !memberKeyRe.MatchString(secret) || r.str("name") != "org-bot" || r.str("key_prefix") != secret[:len("plat5-mk-1-")+4] {
		t.Fatalf("member key %v", r.body)
	}
	if _, hasRoots := r.body["allowed_roots"]; hasRoots {
		t.Fatalf("member key must not return allowed_roots: %v", r.body)
	}
	// allowed_roots is rejected on member keys (422).
	e.expect(e.call("POST", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", `{"allowed_roots": ["`+org.ID+`"]}`), 422, "allowed_roots rejected")

	// Patch live key.
	r = e.call("PATCH", "/nodes/"+org.ID+"/members/"+bobM+"/keys/"+keyID, "", `{"name": "renamed-bot"}`)
	e.expect(r, 200, "patch member key")
	if r.str("name") != "renamed-bot" {
		t.Fatalf("patched name: %v", r.body)
	}

	// Suspended member: GET/DELETE work, POST/PATCH return 422.
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/members/"+bobM+"/status", "", `{"status": "suspended"}`), 200, "suspend bob")
	e.expect(e.call("POST", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", `{"name": "blocked"}`), 422, "create on suspended")
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/members/"+bobM+"/keys/"+keyID, "", `{"name": "blocked"}`), 422, "patch on suspended")
	e.expect(e.call("GET", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", ""), 200, "list on suspended")
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+bobM+"/keys/"+keyID, "", ""), 204, "revoke on suspended")
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/members/"+bobM+"/status", "", `{"status": "active"}`), 200, "reactivate bob")

	// Service account member: strict 3-class separation — /members/{id}/keys returns 404 for all operations.
	e.expect(e.call("GET", "/nodes/"+org.ID+"/members/"+saM+"/keys", "", ""), 404, "list sa keys via member route")
	e.expect(e.call("POST", "/nodes/"+org.ID+"/members/"+saM+"/keys", "", `{"name": "nope"}`), 404, "post on sa member")
	saKeys := e.call("GET", "/nodes/"+folder.ID+"/service-accounts/"+saM+"/keys", "", "")
	e.expect(saKeys, 200, "list sa keys via service-account route")
	if len(saKeys.list("keys")) != 1 {
		t.Fatalf("expected 1 sa key, got %v", saKeys.list("keys"))
	}
	saKeyID := saKeys.list("keys")[0]["id"].(string)
	e.expect(e.call("PATCH", "/nodes/"+org.ID+"/members/"+saM+"/keys/"+saKeyID, "", `{"name": "nope"}`), 404, "patch on sa member")
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+saM+"/keys/"+saKeyID, "", ""), 404, "revoke sa key via member route")
	e.expect(e.call("DELETE", "/nodes/"+folder.ID+"/service-accounts/"+saM+"/keys/"+saKeyID, "", ""), 204, "revoke sa key via service-account route")

	// Removing a user member deletes its member_api_keys rows.
	e.expect(e.call("POST", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", `{"name": "live-bot"}`), 201, "live key before remove")
	if e.count(`SELECT count(*) FROM member_api_keys WHERE member_id = $1`, bobM) != 2 {
		t.Fatal("expected 2 member_api_keys before removal")
	}
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+bobM, "", ""), 204, "remove bob")
	if e.count(`SELECT count(*) FROM member_api_keys WHERE member_id = $1`, bobM) != 0 {
		t.Fatal("member_api_keys must be deleted on member removal")
	}
	e.expect(e.call("GET", "/nodes/"+org.ID+"/members/"+bobM+"/keys", "", ""), 404, "removed member keys")
	_ = aliceM
}

func TestRemovedMemberNameSnapshotAndEmailCleared(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	org, _ := e.org(alice, "Gruow")
	bob := e.person("bob")
	e.expect(e.call("PATCH", "/users/"+bob, "", `{"name": "Bob Original"}`), 200, "set bob name")
	if _, err := e.pool.Exec(e.ctx, `UPDATE principals SET email = 'bob@old.example' WHERE user_id = $1`, bob); err != nil {
		t.Fatal(err)
	}
	bobM := e.join(org, "bob", "developer")

	// Before removal, live name and email are visible.
	r := e.call("GET", "/nodes/"+org.ID+"/members/"+bobM, "", "")
	if r.status != 200 || r.str("name") != "Bob Original" || r.str("email") != "bob@old.example" {
		t.Fatalf("before remove: %v", r.body)
	}

	// Remove member: freezes display_name and clears email for ex-org lookups.
	e.expect(e.call("DELETE", "/nodes/"+org.ID+"/members/"+bobM, "", ""), 204, "remove bob")
	r = e.call("GET", "/nodes/"+org.ID+"/members/"+bobM, "", "")
	if r.status != 200 || r.str("status") != StatusRemoved || r.str("name") != "Bob Original" || r.body["email"] != nil {
		t.Fatalf("after remove get: %v", r.body)
	}
	lk := e.call("POST", "/nodes/"+org.ID+"/members/lookup", "", `{"member_ids":["`+bobM+`"]}`)
	e.expect(lk, 200, "lookup removed")
	items := lk.list("members")
	if len(items) != 1 || items[0]["name"] != "Bob Original" || items[0]["email"] != nil {
		t.Fatalf("after remove lookup: %v", items)
	}

	// Subsequent live name/email updates must NOT leak to the ex-org.
	e.expect(e.call("PATCH", "/users/"+bob, "", `{"name": "Bob New Identity"}`), 200, "rename bob")
	if _, err := e.pool.Exec(e.ctx, `UPDATE principals SET email = 'bob@new.example' WHERE user_id = $1`, bob); err != nil {
		t.Fatal(err)
	}
	r = e.call("GET", "/nodes/"+org.ID+"/members/"+bobM, "", "")
	if r.str("name") != "Bob Original" || r.body["email"] != nil {
		t.Fatalf("post-rename ex-org leaked live principal fields: %v", r.body)
	}

	// GDPR DeleteAccount clears even previously-snapshotted removed_name.
	e.expect(e.call("DELETE", "/users/"+bob, "", ""), 204, "delete bob account")
	r = e.call("GET", "/nodes/"+org.ID+"/members/"+bobM, "", "")
	if r.status != 200 || r.str("status") != StatusRemoved || r.body["name"] != nil || r.body["email"] != nil {
		t.Fatalf("post-DeleteAccount removed member must have nil name/email: %v", r.body)
	}
}

func TestListUserMemberships(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	owner := e.person("owner")
	org1, m1 := e.org(alice, "Alpha")
	org2, _ := e.org(owner, "Beta")
	org3, _ := e.org(owner, "Gamma")
	org4, _ := e.org(owner, "Delta")

	// org2: alice is suspended, with NO role bindings (Layer A membership only).
	m2 := e.join(org2, "alice", "")
	e.expect(e.call("PATCH", "/nodes/"+org2.ID+"/members/"+m2+"/status", "", `{"status": "suspended"}`), 200, "suspend m2")
	// org3: alice is removed (must be excluded).
	m3 := e.join(org3, "alice", "member")
	e.expect(e.call("DELETE", "/nodes/"+org3.ID+"/members/"+m3, "", ""), 204, "remove m3")
	// org4: active membership on a soft-deleted root (must still appear with root.status=deleted).
	m4 := e.join(org4, "alice", "")
	if _, err := e.nodes.Delete(e.ctx, e.snap(), org4.ID); err != nil {
		t.Fatal(err)
	}

	// Default list: returns m1 (active), m2 (suspended), excludes m3 (removed) and m4 (deleted root).
	r := e.call("GET", "/users/"+alice+"/memberships", "", "")
	e.expect(r, 200, "list memberships")
	if r.body["has_more"] != false {
		t.Fatalf("has_more = %v, want false", r.body["has_more"])
	}
	got := r.list("memberships")
	if len(got) != 2 {
		t.Fatalf("got %d active-root memberships (%v), want 2", len(got), got)
	}
	byID := map[string]map[string]any{}
	for _, it := range got {
		byID[it["member_id"].(string)] = it
	}
	if byID[m1]["status"] != StatusActive || byID[m1]["root"].(map[string]any)["id"] != org1.ID || byID[m1]["root"].(map[string]any)["status"] != "active" {
		t.Fatalf("m1 entry mismatch: %v", byID[m1])
	}
	if byID[m2]["status"] != StatusSuspended || byID[m2]["root"].(map[string]any)["id"] != org2.ID {
		t.Fatalf("m2 entry mismatch: %v", byID[m2])
	}

	// ?root_status=deleted returns deleted-root memberships (m4).
	delR := e.call("GET", "/users/"+alice+"/memberships?root_status=deleted", "", "")
	e.expect(delR, 200, "list deleted-root memberships")
	delGot := delR.list("memberships")
	if len(delGot) != 1 || delGot[0]["member_id"] != m4 || delGot[0]["root"].(map[string]any)["status"] != "deleted" {
		t.Fatalf("deleted-root memberships mismatch: %v", delGot)
	}

	// ?status=active and ?status=suspended filter membership status; ?kind= validates root kind.
	actR := e.call("GET", "/users/"+alice+"/memberships?status=active&kind=organization", "", "")
	e.expect(actR, 200, "filter active org memberships")
	if actGot := actR.list("memberships"); len(actGot) != 1 || actGot[0]["member_id"] != m1 {
		t.Fatalf("active memberships mismatch: %v", actGot)
	}
	suspR := e.call("GET", "/users/"+alice+"/memberships?status=suspended", "", "")
	e.expect(suspR, 200, "filter suspended memberships")
	if suspGot := suspR.list("memberships"); len(suspGot) != 1 || suspGot[0]["member_id"] != m2 {
		t.Fatalf("suspended memberships mismatch: %v", suspGot)
	}
	e.expect(e.call("GET", "/users/"+alice+"/memberships?kind=project", "", ""), 422, "non-root kind rejected")
	e.expect(e.call("GET", "/users/"+alice+"/memberships?status=bogus", "", ""), 422, "invalid status rejected")
	e.expect(e.call("GET", "/users/"+alice+"/memberships?root_status=purged", "", ""), 422, "invalid root_status rejected")

	// Pagination by member_id (limit + starting_after).
	p1 := e.call("GET", "/users/"+alice+"/memberships?limit=1", "", "")
	e.expect(p1, 200, "page 1")
	p1List := p1.list("memberships")
	if len(p1List) != 1 || p1.body["has_more"] != true {
		t.Fatalf("page 1: len=%d has_more=%v", len(p1List), p1.body["has_more"])
	}
	after := p1List[0]["member_id"].(string)
	p2 := e.call("GET", "/users/"+alice+"/memberships?limit=1&starting_after="+after, "", "")
	e.expect(p2, 200, "page 2")
	p2List := p2.list("memberships")
	if len(p2List) != 1 || p2.body["has_more"] != false {
		t.Fatalf("page 2: len=%d has_more=%v", len(p2List), p2.body["has_more"])
	}
	// Unknown user is 404.
	e.expect(e.call("GET", "/users/"+id.New()+"/memberships", "", ""), 404, "unknown user")
}

func TestLookupUsersInternal(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	bob := e.person("bob")
	carol := e.person("carol")
	e.expect(e.call("PATCH", "/users/"+alice, "", `{"name": "Alice"}`), 200, "name alice")
	e.expect(e.call("PATCH", "/users/"+bob, "", `{"name": "Bob"}`), 200, "name bob")
	e.expect(e.call("PATCH", "/users/"+bob+"/status", "", `{"status": "suspended"}`), 200, "suspend bob")
	e.expect(e.call("DELETE", "/users/"+carol, "", ""), 204, "delete carol")

	unknown := id.New()
	body := fmt.Sprintf(`{"user_ids":[%q, %q, %q, %q, %q]}`, alice, bob, carol, unknown, alice)
	r := e.send(e.internal, "POST", "/internal/users/lookup", nil, body)
	e.expect(r, 200, "lookup users")
	got := r.list("users")
	if len(got) != 2 {
		t.Fatalf("got %d users (%v), want 2 (active alice + suspended bob; deleted/unknown omitted)", len(got), got)
	}
	byID := map[string]map[string]any{}
	for _, u := range got {
		byID[u["id"].(string)] = u
	}
	if byID[alice]["name"] != "Alice" || byID[alice]["status"] != StatusActive {
		t.Fatalf("alice mismatch: %v", byID[alice])
	}
	if byID[bob]["name"] != "Bob" || byID[bob]["status"] != StatusSuspended {
		t.Fatalf("bob mismatch: %v", byID[bob])
	}

	// Validation errors -> 422.
	e.expect(e.send(e.internal, "POST", "/internal/users/lookup", nil, `{"user_ids":[]}`), 422, "empty user_ids")
	e.expect(e.send(e.internal, "POST", "/internal/users/lookup", nil, `{"user_ids":["bad"]}`), 422, "invalid ulid")
}
