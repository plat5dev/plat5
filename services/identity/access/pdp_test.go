package access

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/feed"
)

func TestFeedParsesAuthorizerAndEnvWiring(t *testing.T) {
	raw := []byte(`{
		"revision": 3,
		"deletion_grace": "30d",
		"reserved_slugs": [],
		"policy_claims": ["amr", "idp_connection"],
		"authorizer": {
			"mode": "authzen"
		},
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": {
				"parent": "organization",
				"list_permission": "project:read"
			}
		}
	}`)
	envAuthz := &feed.Authorizer{
		URL:     "http://topaz:8383",
		Timeout: 3 * time.Second,
		Token:   "tok-abc",
	}
	snap, err := feed.ParseWithAuthorizer(raw, envAuthz)
	if err != nil {
		t.Fatalf("ParseWithAuthorizer failed: %v", err)
	}
	if !snap.ExternalAuthz() || snap.Authorizer == nil {
		t.Fatal("expected external authorizer mode")
	}
	if snap.Authorizer.URL != "http://topaz:8383" || snap.Authorizer.Timeout != 3*time.Second || snap.Authorizer.Token != "tok-abc" {
		t.Fatalf("unexpected authorizer: %+v", snap.Authorizer)
	}
	if !snap.PolicyClaims["amr"] || !snap.PolicyClaims["idp_connection"] {
		t.Fatalf("unexpected policy_claims: %+v", snap.PolicyClaims)
	}

	// Missing env authorizer refuses the snapshot.
	if _, err := feed.ParseWithAuthorizer(raw, nil); err == nil {
		t.Fatal("expected error when AUTHORIZER_URL is unset")
	}

	// authorizer + roles forbids permissions on predefined roles.
	both := []byte(`{
		"revision": 4,
		"authorizer": { "mode": "authzen" },
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization"] } },
		"creator_role": "admin"
	}`)
	if _, err := feed.ParseWithAuthorizer(both, envAuthz); err == nil {
		t.Fatal("expected error when authorizer is combined with role permissions")
	}
}

func TestBuildNodeAuthzenRequest(t *testing.T) {
	req := BuildNodeAuthzenRequest("01m1", "01r1", "project:read", "project", "01p1", []ChainNode{
		{Kind: "organization", ID: "01r1"},
	})
	if req.Subject.Type != "member" || req.Subject.ID != "01m1" {
		t.Fatalf("unexpected subject: %+v", req.Subject)
	}
	if req.Subject.Properties["root_id"] != "01r1" {
		t.Fatalf("unexpected subject properties: %+v", req.Subject.Properties)
	}
	if _, hasPrincipal := req.Subject.Properties["principal"]; hasPrincipal {
		t.Fatalf("subject properties should not contain principal: %+v", req.Subject.Properties)
	}
	if req.Action.Name != "project:read" || req.Resource.Type != "project" || req.Resource.ID != "01p1" {
		t.Fatalf("unexpected action/resource: %+v %+v", req.Action, req.Resource)
	}
	if req.Resource.Properties["root_id"] != "01r1" {
		t.Fatalf("unexpected resource properties: %+v", req.Resource.Properties)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPPDPWireAndFailClosed(t *testing.T) {
	var seenPath, seenAuth string
	pdp := &HTTPPDP{
		client: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenPath = r.URL.Path
				seenAuth = r.Header.Get("Authorization")
				rec := httptest.NewRecorder()
				switch r.URL.Path {
				case "/access/v1/evaluation":
					rec.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(rec).Encode(map[string]any{"decision": true})
				case "/access/v1/evaluations":
					var body authzenBatchBody
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						rec.WriteHeader(http.StatusBadRequest)
						return rec.Result(), nil
					}
					if len(body.Context) == 0 {
						rec.WriteHeader(http.StatusBadRequest)
						return rec.Result(), nil
					}
					evals := make([]map[string]bool, len(body.Evaluations))
					for i, item := range body.Evaluations {
						evals[i] = map[string]bool{"decision": item.Resource.ID == "01p1"}
					}
					rec.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(rec).Encode(map[string]any{"evaluations": evals})
				default:
					rec.WriteHeader(http.StatusInternalServerError)
				}
				return rec.Result(), nil
			}),
		},
	}

	authz := feed.Authorizer{URL: "http://topaz.internal:8383", Timeout: time.Second, Token: "secret"}

	// Single evaluation hits /access/v1/evaluation.
	res, err := pdp.EvaluateBatch(context.Background(), authz, []AuthzenRequest{
		{
			Subject:  AuthzenSubject{Type: "member", ID: "01m1"},
			Action:   AuthzenAction{Name: "project:read"},
			Resource: AuthzenResource{Type: "project", ID: "01p1"},
		},
	})
	if err != nil || len(res) != 1 || !res[0] {
		t.Fatalf("single eval got (%v, %v)", res, err)
	}
	if seenPath != "/access/v1/evaluation" || seenAuth != "Bearer secret" {
		t.Fatalf("unexpected request: path=%q auth=%q", seenPath, seenAuth)
	}

	// Multi-item batch hits /access/v1/evaluations.
	res, err = pdp.EvaluateBatch(context.Background(), authz, []AuthzenRequest{
		{Subject: AuthzenSubject{Type: "member", ID: "01m1"}, Action: AuthzenAction{Name: "project:read"}, Resource: AuthzenResource{Type: "project", ID: "01p1"}},
		{Subject: AuthzenSubject{Type: "member", ID: "01m1"}, Action: AuthzenAction{Name: "project:read"}, Resource: AuthzenResource{Type: "project", ID: "01p2"}},
	})
	if err != nil || len(res) != 2 || !res[0] || res[1] {
		t.Fatalf("batch eval got (%v, %v)", res, err)
	}
	if seenPath != "/access/v1/evaluations" {
		t.Fatalf("expected /access/v1/evaluations, got %q", seenPath)
	}

	// Non-2xx fails closed with ErrPDPUnavailable.
	badPDP := &HTTPPDP{
		client: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusBadGateway)
				return rec.Result(), nil
			}),
		},
	}
	if _, err := badPDP.EvaluateBatch(context.Background(), authz, []AuthzenRequest{{}}); !errors.Is(err, ErrPDPUnavailable) {
		t.Fatalf("expected ErrPDPUnavailable, got %v", err)
	}

	// Redirects are never followed and fail closed as ErrPDPUnavailable.
	redirectPDP := NewHTTPPDP()
	redirectPDP.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
		rec.WriteHeader(http.StatusFound)
		return rec.Result(), nil
	})
	if _, err := redirectPDP.EvaluateBatch(context.Background(), authz, []AuthzenRequest{{}}); !errors.Is(err, ErrPDPUnavailable) {
		t.Fatalf("expected ErrPDPUnavailable on redirect, got %v", err)
	}

	// Batch evaluation with omitted decision fails closed with ErrPDPUnavailable.
	missingDecisionPDP := &HTTPPDP{
		client: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				_, _ = rec.WriteString(`{"evaluations":[{"decision":true},{}]}`)
				return rec.Result(), nil
			}),
		},
	}
	if _, err := missingDecisionPDP.EvaluateBatch(context.Background(), authz, []AuthzenRequest{{}, {}}); !errors.Is(err, ErrPDPUnavailable) {
		t.Fatalf("expected ErrPDPUnavailable on missing batch decision, got %v", err)
	}
}

func TestWithSubjectContextAndRolesProperty(t *testing.T) {
	req := BuildNodeAuthzenRequest("01m1", "01org", "project:read", "project", "01p1", []ChainNode{
		{Kind: "organization", ID: "01org"},
		{Kind: "project", ID: "01p1"},
	})
	req = WithSubjectContext(req, "user", "cerbos.roles", []string{"admin", "viewer"})
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	props := got["subject"].(map[string]any)["properties"].(map[string]any)
	if props["root_id"] != "01org" || props["member_type"] != "user" {
		t.Fatalf("unexpected subject properties: %#v", props)
	}
	roles, ok := props["cerbos.roles"].([]any)
	if !ok || len(roles) != 2 || roles[0] != "admin" || roles[1] != "viewer" {
		t.Fatalf("unexpected cerbos.roles: %#v", props["cerbos.roles"])
	}

	// ResolveRoles expands transitive includes and sorts/deduplicates.
	snap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": { "organization": { "list_permission": "organization:read" } },
		"authorizer": { "mode": "authzen", "roles_property": "cerbos.roles" },
		"roles": {
			"admin": { "includes": ["editor"], "bindable_at": ["organization"] },
			"editor": { "includes": ["viewer"], "bindable_at": ["organization"] },
			"viewer": { "bindable_at": ["organization"] }
		},
		"creator_role": "admin"
	}`), &feed.Authorizer{URL: "http://cerbos:3592"})
	if err != nil {
		t.Fatal(err)
	}
	gotRoles := ResolveRoles(snap, []string{"admin", "viewer", "unknown"})
	if len(gotRoles) != 3 || gotRoles[0] != "admin" || gotRoles[1] != "editor" || gotRoles[2] != "viewer" {
		t.Fatalf("unexpected ResolveRoles: %v", gotRoles)
	}
}

func TestAuthorizerCandidateQueryWithAndWithoutRoles(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	envAuthz := &feed.Authorizer{URL: "http://cerbos:3592", Timeout: 2 * time.Second}

	// Default authorizer + roles (require_roles: false) evaluates all live nodes
	// so PDPs with role-independent policies are still consulted.
	defaultRolesSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen", "roles_property": "roles" },
		"roles": {
			"admin": { "bindable_at": ["organization", "project"] },
			"viewer": { "bindable_at": ["project"] }
		},
		"creator_role": "admin"
	}`), envAuthz)
	if err != nil {
		t.Fatal(err)
	}
	if defaultRolesSnap.Authorizer.RequireRoles {
		t.Fatal("require_roles should default to false")
	}
	qDef, argsDef := authorizerCandidateQuery(defaultRolesSnap, "01scope", "project", "01after", "01member", now, 50)
	if strings.Contains(qDef, "WITH bound_nodes AS") || len(argsDef) != 4 {
		t.Fatalf("authorizer + roles with require_roles=false should not anchor on bindings, got %d args:\n%s", len(argsDef), qDef)
	}

	// Opt-in require_roles: true anchors candidates on bindings.
	withRolesSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen", "roles_property": "cerbos.roles", "require_roles": true },
		"roles": {
			"admin": { "bindable_at": ["organization", "project"] },
			"viewer": { "bindable_at": ["project"] }
		},
		"creator_role": "admin"
	}`), envAuthz)
	if err != nil {
		t.Fatal(err)
	}
	if !withRolesSnap.ExternalAuthz() || !withRolesSnap.ManagesRoles() || !withRolesSnap.Authorizer.RequireRoles {
		t.Fatal("expected authorizer + roles + require_roles snapshot")
	}
	q, args := authorizerCandidateQuery(withRolesSnap, "01scope", "project", "01after", "01member", now, 50)
	if !strings.Contains(q, "WITH bound_nodes AS") || !strings.Contains(q, "FROM bindings") || !strings.Contains(q, "FROM group_members") {
		t.Fatalf("authorizer + roles + require_roles should use binding-anchored CTE query, got:\n%s", q)
	}
	if len(args) != 8 {
		t.Fatalf("expected 8 args for binding-anchored query, got %d", len(args))
	}
	kindsArg, ok := args[4].([]string)
	if !ok || len(kindsArg) != 3 {
		t.Fatalf("expected all 3 bindable pairs in args[4], got %#v", args[4])
	}
	rolesArg, ok := args[5].([]string)
	if !ok || len(rolesArg) != 3 {
		t.Fatalf("expected all 3 bindable pairs in args[5], got %#v", args[5])
	}

	noRolesSnap, err := feed.ParseWithAuthorizer([]byte(`{
		"revision": 1, "deletion_grace": "30d",
		"kinds": {
			"organization": { "list_permission": "organization:read" },
			"project": { "parent": "organization", "list_permission": "project:read" }
		},
		"authorizer": { "mode": "authzen" }
	}`), envAuthz)
	if err != nil {
		t.Fatal(err)
	}
	if !noRolesSnap.ExternalAuthz() || noRolesSnap.ManagesRoles() {
		t.Fatal("expected standalone authorizer snapshot without roles")
	}
	qExt, argsExt := authorizerCandidateQuery(noRolesSnap, "01scope", "project", "01after", "01member", now, 50)
	if strings.Contains(qExt, "WITH bound_nodes AS") {
		t.Fatalf("standalone authorizer should not anchor on bindings, got:\n%s", qExt)
	}
	if len(argsExt) != 4 {
		t.Fatalf("expected 4 args for standalone authorizer query, got %d", len(argsExt))
	}
}

func TestHTTPPDPAuthSchemeAndTimeout(t *testing.T) {
	var seenAuth string
	pdp := &HTTPPDP{
		client: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenAuth = r.Header.Get("Authorization")
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(rec).Encode(map[string]any{"decision": true})
				return rec.Result(), nil
			}),
		},
	}

	req := []AuthzenRequest{{
		Subject:  AuthzenSubject{Type: "member", ID: "01m1"},
		Action:   AuthzenAction{Name: "project:read"},
		Resource: AuthzenResource{Type: "project", ID: "01p1"},
	}}
	for _, tc := range []struct {
		scheme, token, want string
	}{
		{"", "tok", "Bearer tok"},
		{"Bearer", "tok", "Bearer tok"},
		{"basic", "dXNlcjpwYXNz", "basic dXNlcjpwYXNz"},
		{"ApiKey", "k123", "ApiKey k123"},
		{"basic", "", ""},
	} {
		seenAuth = ""
		authz := feed.Authorizer{
			URL:        "http://pdp.internal:8383",
			Timeout:    time.Second,
			Token:      tc.token,
			AuthScheme: tc.scheme,
		}
		res, err := pdp.EvaluateBatch(context.Background(), authz, req)
		if err != nil || len(res) != 1 || !res[0] {
			t.Fatalf("scheme=%q token=%q: res=%v err=%v", tc.scheme, tc.token, res, err)
		}
		if seenAuth != tc.want {
			t.Fatalf("scheme=%q token=%q: Authorization=%q, want %q", tc.scheme, tc.token, seenAuth, tc.want)
		}
	}

	// ExternalAuthzTimeout honors large Authorizer.Timeout.
	slowSnap := &feed.Snapshot{Authorizer: &feed.Authorizer{Timeout: 30 * time.Second}}
	if got := ExternalAuthzTimeout(slowSnap); got < 31*time.Second {
		t.Fatalf("ExternalAuthzTimeout(30s) = %v, want >= 31s", got)
	}
}
