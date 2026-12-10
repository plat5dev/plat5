package feed

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func nopLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

const good = `{
	"revision": 3, "deletion_grace": "12h", "reserved_slugs": ["new"],
	"kinds": {
		"organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
		"project": { "parent": "organization", "path": "/projects/{project}", "list_permission": "project:read" }
	},
	"roles": {}, "creator_role": "admin"
}`

func TestParse(t *testing.T) {
	s, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if s.Revision != 3 || s.DeletionGrace != 12*time.Hour || !s.ReservedSlugs["new"] || s.CreatorRole != "admin" {
		t.Fatalf("settings: %+v", s)
	}
	o, _ := s.Kind("organization")
	if !o.IsRoot() || o.ListPermission != "organization:read" {
		t.Fatalf("organization: %+v", o)
	}
	p, _ := s.Kind("project")
	if p.Parent != "organization" || p.IsRoot() || p.ListPermission != "project:read" {
		t.Fatalf("project: %+v", p)
	}
}

func TestParseResolvesIncludes(t *testing.T) {
	s, err := Parse([]byte(`{
		"kinds": { "organization": { "list_permission": "organization:read" }, "project": { "parent": "organization", "list_permission": "project:read" } },
		"roles": {
			"admin": { "permissions": ["*"], "bindable_at": ["organization", "project"] },
			"member": { "permissions": ["organization:read"], "bindable_at": ["organization"] },
			"developer": { "includes": ["member"], "permissions": ["project:write", "project:read"], "bindable_at": ["organization", "project"] },
			"lead": { "includes": ["developer", "admin"], "permissions": [], "bindable_at": ["project"] },
			"loop": { "includes": ["loop"], "permissions": ["a:b"], "bindable_at": [] }
		},
		"creator_role": "admin"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for slug, want := range map[string]string{
		"admin":     "*",
		"developer": "organization:read project:read project:write",
		"lead":      "* organization:read project:read project:write",
		"loop":      "a:b",
	} {
		r, _ := s.Role(slug)
		if got := strings.Join(r.Permissions, " "); got != want {
			t.Fatalf("%s: %q, want %q", slug, got, want)
		}
	}
	// bindable_at stays the role's own.
	if lead, _ := s.Role("lead"); lead.BindableAtKind("organization") || !lead.BindableAtKind("project") {
		t.Fatalf("lead: %+v", lead)
	}
}

func TestParseRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"no list permission":    `{"kinds": {"organization": {}}}`,
		"unknown parent":        `{"kinds": {"p": {"parent": "nope", "list_permission": "p:read"}}}`,
		"bad kind name":         `{"kinds": {"Org": {"list_permission": "o:read"}}}`,
		"bad grace":             `{"deletion_grace": "30 days", "kinds": {"o": {"list_permission": "o:read"}}}`,
		"roles without kinds":   `{"kinds": {}, "roles": {"admin": {"permissions": ["*"], "bindable_at": []}}}`,
		"creator without kinds": `{"kinds": {}, "creator_role": "admin"}`,
		"custom without kinds":  `{"kinds": {}, "custom_roles": {}}`,
		"not json":              `{`,
		"parent list":           `{"kinds": {"o": {"list_permission": "o:read"}, "p": {"parent": ["o"], "list_permission": "p:read"}}}`,
		"unknown include":       `{"kinds": {"o": {"list_permission": "o:read"}}, "roles": {"r": {"includes": ["gone"], "permissions": [], "bindable_at": []}}}`,
		"kind cycle":            `{"kinds": {"a": {"parent": "b", "list_permission": "a:read"}, "b": {"parent": "a", "list_permission": "b:read"}}}`,
		"unknown feature":       `{"required_features": ["future_v99_feature"], "kinds": {"o": {"list_permission": "o:read"}}}`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Fatalf("%s: should be refused", name)
		}
	}
}

func TestParseOptionalTenancy(t *testing.T) {
	// Pure user-first Layer 0 (no kinds, no authorizer).
	s, err := Parse([]byte(`{
		"revision": 1,
		"required_features": ["optional_tenancy"],
		"kinds": {}
	}`))
	if err != nil {
		t.Fatalf("expected empty kinds to parse: %v", err)
	}
	if s.AuthzMode != "none" || len(s.Kinds) != 0 || s.ExternalAuthz() || s.ManagesRoles() {
		t.Fatalf("unexpected Layer 0 snapshot: %+v", s)
	}

	// User-first with AuthZEN authorizer and no kinds.
	env := &Authorizer{URL: "http://topaz:8383", Timeout: 2 * time.Second}
	sAuthz, err := ParseWithAuthorizer([]byte(`{
		"revision": 2,
		"required_features": ["optional_tenancy"],
		"authorizer": { "mode": "authzen" }
	}`), env)
	if err != nil {
		t.Fatalf("expected user-first AuthZEN snapshot to parse: %v", err)
	}
	if sAuthz.AuthzMode != "external" || !sAuthz.ExternalAuthz() || sAuthz.ManagesRoles() || len(sAuthz.Kinds) != 0 {
		t.Fatalf("unexpected user-first AuthZEN snapshot: %+v", sAuthz)
	}

	// User-first AuthZEN without kinds still refuses roles_property / require_roles.
	for name, body := range map[string]string{
		"roles_property": `{"revision": 3, "authorizer": {"mode": "authzen", "roles_property": "roles"}}`,
		"require_roles":  `{"revision": 3, "authorizer": {"mode": "authzen", "require_roles": true}}`,
	} {
		if _, err := ParseWithAuthorizer([]byte(body), env); err == nil {
			t.Fatalf("%s: expected error without kinds/roles", name)
		}
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "90s": 90 * time.Second, "5m": 5 * time.Minute, "12h": 12 * time.Hour} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Fatalf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0d", "1w", "d", "-1h", "1.5h", "999999999d", "36501d"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("%q should be refused", bad)
		}
	}
}

func TestFollowerLoadsAndFollows(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/identity" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Query().Get("after") {
		case "":
			_, _ = w.Write([]byte(good))
		case "3":
			if polls.Add(1) == 1 {
				// A snapshot identity can't use: skipped, cursor moves past it.
				_, _ = w.Write([]byte(`{"revision": 4, "kinds": {"organization": {}}}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "4":
			_, _ = w.Write([]byte(`{"revision": 5, "kinds": {"team": {"list_permission": "team:read"}}}`))
		default:
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	src := &Source{}
	f := NewFollower(srv.URL+"/", src, nopLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if src.Current().Revision != 3 {
		t.Fatalf("loaded %d", src.Current().Revision)
	}
	go f.Follow(ctx)
	for src.Current().Revision != 5 {
		if ctx.Err() != nil {
			t.Fatal("no change seen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := src.Current().Kind("team"); !ok {
		t.Fatalf("followed to %+v", src.Current())
	}
}

func TestLoadWaitsForAConfig(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusNotFound) // before the first apply
			return
		}
		_, _ = w.Write([]byte(good))
	}))
	defer srv.Close()
	src := &Source{}
	if src.Loaded() {
		t.Fatal("loaded before any config")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := NewFollower(srv.URL, src, nopLogger()).Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !src.Loaded() || calls.Load() != 2 {
		t.Fatalf("loaded %v after %d calls", src.Loaded(), calls.Load())
	}
}

func TestFollowerBackoffOn404(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			_, _ = w.Write([]byte(good))
			return
		}
		polls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	src := &Source{}
	f := NewFollower(srv.URL, src, nopLogger())
	f.retryDelay = 25 * time.Millisecond
	if err := f.Load(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 140*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Follow(ctx)
	}()
	<-done

	got := polls.Load()
	// With exponential backoff (25ms, 50ms, 100ms), 140ms allows at most ~3-4 polls, never a hot-loop.
	if got < 2 || got > 5 {
		t.Fatalf("404 polls = %d, want between 2 and 5 (exponential backoff)", got)
	}
	if src.Current().Revision != 3 {
		t.Fatalf("kept revision %d, want 3", src.Current().Revision)
	}
	if f.revision != 0 {
		t.Fatalf("cursor revision = %d, want 0 after 404", f.revision)
	}
}

func TestFollowerBackoffOnMalformed200PreservesRevision(t *testing.T) {
	var polls atomic.Int32
	var badAfter atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		if after == "" {
			_, _ = w.Write([]byte(good))
			return
		}
		if after != "3" {
			badAfter.Add(1)
		}
		polls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not valid json"))
	}))
	defer srv.Close()

	src := &Source{}
	f := NewFollower(srv.URL, src, nopLogger())
	f.retryDelay = 25 * time.Millisecond
	if err := f.Load(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 140*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Follow(ctx)
	}()
	<-done

	got := polls.Load()
	if got < 2 || got > 5 {
		t.Fatalf("malformed 200 polls = %d, want between 2 and 5 (exponential backoff)", got)
	}
	if badAfter.Load() != 0 {
		t.Fatalf("saw %d polls with after != 3; previous revision was not preserved", badAfter.Load())
	}
	if f.revision != 3 {
		t.Fatalf("f.revision = %d, want 3", f.revision)
	}
}

func TestSnapshotRoleIndicesConcurrentWithEmptyBindableAt(t *testing.T) {
	s, err := Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": { "empty": { "permissions": ["organization:read"], "bindable_at": [] } },
		"creator_role": "empty"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				k, r := s.BindablePairs()
				if len(k) != 0 || len(r) != 0 {
					t.Errorf("expected empty bindable pairs, got %v %v", k, r)
				}
				gk, gr := s.GrantingPairs("organization:read")
				if len(gk) != 0 || len(gr) != 0 {
					t.Errorf("expected empty granting pairs, got %v %v", gk, gr)
				}
			}
		}()
	}
	wg.Wait()
}

func TestParseRejectsAuthorizerWithCustomRolesOrCatalog(t *testing.T) {
	for name, body := range map[string]string{
		"custom_roles": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "url": "http://topaz:8383", "timeout": "2s" },
			"custom_roles": {}
		}`,
		"permission_catalog": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "url": "http://topaz:8383", "timeout": "2s" },
			"permission_catalog": { "organization:read": { "description": "Read org", "assignable": true } }
		}`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Fatalf("%s: expected error when authorizer is combined with RBAC fields", name)
		}
	}
}

func TestParseCustomRolesAndPermissionCatalog(t *testing.T) {
	s, err := Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization"] } },
		"creator_role": "admin",
		"custom_roles": {
			"permissions": {
				"billing:write": { "description": "Billing", "bindable_at": ["organization"], "assignable": false }
			}
		},
		"permission_catalog": {
			"billing:write": { "description": "Billing", "bindable_at": ["organization"], "assignable": false },
			"organization:read": { "bindable_at": [], "assignable": true }
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !s.CustomRoles {
		t.Fatal("expected CustomRoles to be true")
	}
	cat := s.PermissionCatalog()
	if len(cat) != 2 || cat["billing:write"].Assignable || !cat["organization:read"].Assignable {
		t.Fatalf("unexpected catalog: %+v", cat)
	}
}

func TestFollowerQueryReportsReplicaLoadedAndRefused(t *testing.T) {
	f := NewFollower("http://cp:3004", &Source{}, nopLogger()).WithReplica("id-1")
	q := f.queryValues(nil)
	if q.Get("replica") != "id-1" || q.Get("loaded") != "0" || q.Get("refused") != "" || q.Get("after") != "" {
		t.Fatalf("initial query: %v", q)
	}
	f.markLoaded(7)
	after := f.revision
	q = f.queryValues(&after)
	if q.Get("after") != "7" || q.Get("loaded") != "7" || q.Get("refused") != "" {
		t.Fatalf("loaded query: %v", q)
	}
	if !f.markRefused(8, strings.Repeat("x", maxReasonChars+20)) {
		t.Fatal("first refusal should return true")
	}
	if f.markRefused(8, "duplicate") {
		t.Fatal("duplicate refusal should return false")
	}
	after = f.revision
	q = f.queryValues(&after)
	if q.Get("after") != "8" || q.Get("loaded") != "7" || q.Get("refused") != "8" || len([]rune(q.Get("reason"))) != maxReasonChars {
		t.Fatalf("refused query: %v", q)
	}
	f.markLoaded(9)
	after = f.revision
	q = f.queryValues(&after)
	if q.Get("loaded") != "9" || q.Get("refused") != "" || q.Get("reason") != "" {
		t.Fatalf("recovered query: %v", q)
	}
}

func TestParseAuthorizerWithRoles(t *testing.T) {
	env := &Authorizer{URL: "http://cerbos:3592", Timeout: 2 * time.Second}
	s, err := ParseWithAuthorizer([]byte(`{
		"revision": 2, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen", "roles_property": "cerbos.roles" },
		"roles": {
			"admin": { "includes": ["editor"], "bindable_at": ["organization", "project"] },
			"editor": { "includes": ["viewer"], "bindable_at": ["organization", "project"] },
			"viewer": { "bindable_at": ["organization", "project"] }
		},
		"creator_role": "admin"
	}`), env)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !s.ExternalAuthz() || !s.ManagesRoles() {
		t.Fatalf("expected external authz + managed roles true, got ext=%v roles=%v", s.ExternalAuthz(), s.ManagesRoles())
	}
	if s.Authorizer.RolesProperty != "cerbos.roles" {
		t.Fatalf("expected cerbos.roles, got %q", s.Authorizer.RolesProperty)
	}
	wantExpanded := []string{"admin", "editor", "viewer"}
	if got := s.Roles["admin"].ExpandedRoles; len(got) != 3 || got[0] != wantExpanded[0] || got[1] != wantExpanded[1] || got[2] != wantExpanded[2] {
		t.Fatalf("expected expanded %v, got %v", wantExpanded, got)
	}

	// Default roles_property is "roles".
	sDef, err := ParseWithAuthorizer([]byte(`{
		"revision": 3, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"authorizer": { "mode": "authzen" },
		"roles": { "admin": { "bindable_at": ["organization"] } },
		"creator_role": "admin"
	}`), env)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sDef.Authorizer.RolesProperty != "roles" {
		t.Fatalf("expected default roles_property 'roles', got %q", sDef.Authorizer.RolesProperty)
	}

	// authorizer + roles rejects permissions on roles, missing creator_role, and reserved roles_property.
	for name, body := range map[string]string{
		"role_permissions": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen" },
			"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`,
		"missing_creator_role": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen" },
			"roles": { "admin": { "bindable_at": ["organization"] } }
		}`,
		"reserved_roles_property": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": "root_id" },
			"roles": { "admin": { "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`,
		"leading_dot_roles_property": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": ".roles" },
			"roles": { "admin": { "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`,
		"empty_middle_roles_property": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": "cerbos..roles" },
			"roles": { "admin": { "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`,
		"trailing_dot_roles_property": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": "roles." },
			"roles": { "admin": { "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`,
		"full_external_roles_property": `{
			"revision": 1, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": "cerbos.roles" }
		}`,
	} {
		if _, err := ParseWithAuthorizer([]byte(body), env); err == nil {
			t.Fatalf("%s: expected parse error", name)
		}
	}
}

func TestParseWave2AuthzModeRolesPropertyAndPerRootCreatorRole(t *testing.T) {
	env := &Authorizer{URL: "http://cerbos:3592", Timeout: 2 * time.Second}

	// 1. Flat-key roles_property allows dot-prefixed keys like root_id.roles and member_type.roles.
	for _, prop := range []string{"root_id.roles", "member_type.roles"} {
		s, err := ParseWithAuthorizer([]byte(`{
			"revision": 4, "deletion_grace": "30d",
			"kinds": { "organization": { "list_permission": "organization:read" } },
			"authorizer": { "mode": "authzen", "roles_property": "`+prop+`", "require_roles": true },
			"roles": { "admin": { "bindable_at": ["organization"] } },
			"creator_role": "admin"
		}`), env)
		if err != nil {
			t.Fatalf("roles_property=%q should be accepted: %v", prop, err)
		}
		if s.AuthzMode != "external_with_roles" || !s.RequireRoles() || s.Authorizer.RolesProperty != prop {
			t.Fatalf("unexpected snapshot: mode=%q req=%v prop=%q", s.AuthzMode, s.RequireRoles(), s.Authorizer.RolesProperty)
		}
	}

	// Exact "member_type" is rejected.
	if _, err := ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"authorizer": { "mode": "authzen", "roles_property": "member_type" },
		"roles": { "admin": { "bindable_at": ["organization"] } },
		"creator_role": "admin"
	}`), env); err == nil {
		t.Fatal("expected error for roles_property=member_type")
	}

	// 2. Per-root creator_role + multi-root RootKindOf / SubtreeKinds / CreatorRoleFor.
	sMulti, err := Parse([]byte(`{
		"revision": 5, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read", "creator_role": "org_admin" },
			"project": { "parent": "organization", "list_permission": "project:read" },
			"workspace": { "list_permission": "workspace:read" },
			"board": { "parent": "workspace", "list_permission": "board:read" }
		},
		"roles": {
			"org_admin": { "bindable_at": ["organization", "project"], "permissions": ["*"] },
			"ws_admin": { "bindable_at": ["workspace", "board"], "permissions": ["*"] }
		},
		"creator_role": "ws_admin"
	}`))
	if err != nil {
		t.Fatalf("multi-root parse failed: %v", err)
	}
	if sMulti.AuthzMode != "rbac" || sMulti.RequireRoles() {
		t.Fatalf("unexpected mode=%q req=%v", sMulti.AuthzMode, sMulti.RequireRoles())
	}
	if sMulti.RootKindOf("project") != "organization" || sMulti.RootKindOf("board") != "workspace" {
		t.Fatalf("RootKindOf mismatch: project=%q board=%q", sMulti.RootKindOf("project"), sMulti.RootKindOf("board"))
	}
	orgSub := sMulti.SubtreeKinds("organization")
	if !orgSub["organization"] || !orgSub["project"] || orgSub["workspace"] || orgSub["board"] {
		t.Fatalf("unexpected org subtree: %+v", orgSub)
	}
	if sMulti.CreatorRoleFor("organization") != "org_admin" || sMulti.CreatorRoleFor("project") != "org_admin" {
		t.Fatalf("expected org_admin for org subtree, got %q / %q", sMulti.CreatorRoleFor("organization"), sMulti.CreatorRoleFor("project"))
	}
	if sMulti.CreatorRoleFor("workspace") != "ws_admin" || sMulti.CreatorRoleFor("board") != "ws_admin" {
		t.Fatalf("expected ws_admin fallback for workspace subtree, got %q / %q", sMulti.CreatorRoleFor("workspace"), sMulti.CreatorRoleFor("board"))
	}

	// Non-root creator_role is rejected.
	if _, err := Parse([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read", "creator_role": "admin" }
		},
		"roles": { "admin": { "bindable_at": ["organization", "project"], "permissions": ["*"] } },
		"creator_role": "admin"
	}`)); err == nil {
		t.Fatal("expected error for non-root creator_role")
	}

	// Standalone external authorizer rejects kinds.<root>.creator_role.
	if _, err := ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read", "creator_role": "admin" } },
		"authorizer": { "mode": "authzen" }
	}`), env); err == nil {
		t.Fatal("expected error for creator_role in standalone external mode")
	}
}

func TestParseRequiredFeaturesAcceptsSupportedAndRefusesUnknown(t *testing.T) {
	s, err := Parse([]byte(`{
		"revision": 2,
		"required_features": ["authorizer_require_roles", "optional_tenancy", "per_root_creator_role", "policy_claims"],
		"policy_claims": ["amr"],
		"kinds": { "organization": { "list_permission": "organization:read" } }
	}`))
	if err != nil {
		t.Fatalf("expected supported required_features to parse, got %v", err)
	}
	if !s.PolicyClaims["amr"] {
		t.Fatalf("expected policy_claims amr parsed, got %+v", s.PolicyClaims)
	}
	if _, err := Parse([]byte(`{
		"revision": 3,
		"required_features": ["route_require_jwt"],
		"kinds": { "organization": { "list_permission": "organization:read" } }
	}`)); err == nil {
		t.Fatal("identity should refuse gateway-only/unknown feature route_require_jwt")
	}
}
