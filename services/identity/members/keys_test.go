package members

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/internal/id"
)

func TestNormalizeAllowedCIDRs(t *testing.T) {
	got, err := normalizeAllowedCIDRs(nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("nil: got %v, err %v", got, err)
	}
	got, err = normalizeAllowedCIDRs([]string{})
	if err != nil || len(got) != 0 {
		t.Fatalf("empty: got %v, err %v", got, err)
	}

	got, err = normalizeAllowedCIDRs([]string{
		" 203.0.113.7 ",
		"203.0.113.7/32",
		"198.51.100.42/24",
		"2001:db8::1",
		"2001:db8::abcd/64",
		"::ffff:192.0.2.5",
		"::ffff:192.0.2.5/120",
	})
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	want := []string{
		"192.0.2.0/24",
		"192.0.2.5/32",
		"198.51.100.0/24",
		"2001:db8::/64",
		"2001:db8::1/128",
		"203.0.113.7/32",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	bad := []struct {
		name  string
		input []string
	}{
		{"empty entry", []string{""}},
		{"garbage", []string{"not-an-ip"}},
		{"bad prefix", []string{"203.0.113.0/33"}},
		{"v6 bad prefix", []string{"2001:db8::/129"}},
		{"zone id", []string{"fe80::1%eth0"}},
		{"cidr with zone", []string{"fe80::1%eth0/64"}},
	}
	for _, tc := range bad {
		if _, err := normalizeAllowedCIDRs(tc.input); err == nil {
			t.Errorf("%s: expected error", tc.name)
		} else if apiErr, ok := err.(*errors.ApiError); !ok || apiErr.Status != 422 {
			t.Errorf("%s: expected 422 ApiError, got %v", tc.name, err)
		}
	}

	tooMany := make([]string, MaxAllowedCIDRs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	if _, err := normalizeAllowedCIDRs(tooMany); err == nil {
		t.Fatal("expected error over MaxAllowedCIDRs")
	}
}

func TestNormalizeAllowedPermissionsAndAllowedRootsAndExpiry(t *testing.T) {
	got, err := normalizeAllowedPermissions([]string{"project:write", " project:read ", "project:read"})
	if err != nil || !slices.Equal(got, []string{"project:read", "project:write"}) {
		t.Fatalf("allowed_permissions: got %v, err %v", got, err)
	}
	for _, bad := range [][]string{{"*"}, {""}, {"Bad:Perm"}, {"a b"}} {
		if _, err := normalizeAllowedPermissions(bad); err == nil {
			t.Errorf("allowed_permissions %v: expected error", bad)
		}
	}

	r1, r2 := id.New(), id.New()
	roots, err := normalizeAllowedRoots([]string{r2, r1, r1})
	wantRoots := []string{r1, r2}
	slices.Sort(wantRoots)
	if err != nil || !slices.Equal(roots, wantRoots) {
		t.Fatalf("allowed_roots: got %v, want %v, err %v", roots, wantRoots, err)
	}
	if _, err := normalizeAllowedRoots([]string{"not-a-ulid"}); err == nil {
		t.Fatal("invalid ULID must be rejected")
	}

	// User key scope combinations.
	if err := validateUserKeyScopes(true, true, nil); err != nil {
		t.Fatalf("default scopes should be valid: %v", err)
	}
	if err := validateUserKeyScopes(true, true, []string{r1}); err != nil {
		t.Fatalf("user + specific roots should be valid: %v", err)
	}
	if err := validateUserKeyScopes(true, false, nil); err != nil {
		t.Fatalf("personal-only key should be valid: %v", err)
	}
	if err := validateUserKeyScopes(false, true, []string{r1}); err != nil {
		t.Fatalf("roots-only key should be valid: %v", err)
	}
	if err := validateUserKeyScopes(false, false, nil); err == nil {
		t.Fatal("both allow_user_scope and allow_tree_scope false must be rejected")
	}
	if err := validateUserKeyScopes(true, false, []string{r1}); err == nil {
		t.Fatal("allow_tree_scope=false with non-empty allowed_roots must be rejected")
	}

	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	pf := func(raw string) httpx.PatchField { return httpx.PatchField{Set: true, Raw: json.RawMessage(raw)} }
	var unset httpx.PatchField
	set, val, err := httpx.ParseExpiry(unset, unset, now, feed.ParseDuration)
	if err != nil || set || val != nil {
		t.Fatalf("none: set=%v val=%v err=%v", set, val, err)
	}
	set, val, err = httpx.ParseExpiry(pf(`"2026-11-25T12:00:00Z"`), unset, now, feed.ParseDuration)
	if err != nil || !set || val == nil || !val.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("expires_at: set=%v val=%v err=%v", set, val, err)
	}
	set, val, err = httpx.ParseExpiry(unset, pf(`"2h"`), now, feed.ParseDuration)
	if err != nil || !set || val == nil || !val.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("expires_in: set=%v val=%v err=%v", set, val, err)
	}
	set, val, err = httpx.ParseExpiry(pf(`null`), unset, now, feed.ParseDuration)
	if err != nil || !set || val != nil {
		t.Fatalf("clear: set=%v val=%v err=%v", set, val, err)
	}
	// Mutually exclusive, past timestamp, and invalid duration fail.
	if _, _, err := httpx.ParseExpiry(pf(`"2026-11-25T12:00:00Z"`), pf(`"1h"`), now, feed.ParseDuration); err == nil {
		t.Fatal("both expires_at and expires_in must fail")
	}
	if _, _, err := httpx.ParseExpiry(pf(`"2026-11-24T11:00:00Z"`), unset, now, feed.ParseDuration); err == nil {
		t.Fatal("past expires_at must fail")
	}
	if _, _, err := httpx.ParseExpiry(unset, pf(`"bad"`), now, feed.ParseDuration); err == nil {
		t.Fatal("invalid expires_in must fail")
	}
	if _, _, err := httpx.ParseExpiry(unset, pf(`null`), now, feed.ParseDuration); err == nil {
		t.Fatal("null expires_in must fail")
	}
}

func TestKeyIPAllowlist(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	org, _ := e.org(alice, "Acme")
	saID, _ := e.serviceAccount(org, "developer")

	for _, tc := range []struct {
		name     string
		basePath string
	}{
		{"personal", "/users/" + alice + "/keys"},
		{"service_account", "/nodes/" + org.ID + "/service-accounts/" + saID + "/keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Create with IP allowlist; bare IP and unmasked CIDR canonicalize and dedupe.
			r := e.call("POST", tc.basePath, "", `{"name":"ci","allowed_cidrs":["203.0.113.7","203.0.113.7/32","198.51.100.9/24"]}`)
			if r.status != 201 {
				t.Fatalf("create: %d %v", r.status, r.body)
			}
			keyID := r.str("id")
			secret := r.str("key")
			assertCIDRs(t, r.body["allowed_cidrs"], []string{"198.51.100.0/24", "203.0.113.7/32"})

			// Admit returns the key's allowed_cidrs.
			adm := e.callInternal("POST", "/internal/admit", fmt.Sprintf(`{"credential":%q,"chain":[{"kind":"organization","ref":%q}]}`, secret, *org.Slug))
			if adm.status != 200 || adm.body["valid"] != true {
				t.Fatalf("admit: %d %v", adm.status, adm.body)
			}
			assertCIDRs(t, adm.body["allowed_cidrs"], []string{"198.51.100.0/24", "203.0.113.7/32"})

			// PATCH name and allowed_cidrs.
			r = e.call("PATCH", tc.basePath+"/"+keyID, "", `{"name":"ci-prod","allowed_cidrs":["2001:db8::1"]}`)
			if r.status != 200 || r.str("name") != "ci-prod" {
				t.Fatalf("patch: %d %v", r.status, r.body)
			}
			assertCIDRs(t, r.body["allowed_cidrs"], []string{"2001:db8::1/128"})
			var details map[string]any
			if err := json.Unmarshal([]byte(r.headers[auditx.Header]), &details); err != nil || details["name"] == nil || details["allowed_cidrs"] == nil {
				t.Fatalf("expected name and allowed_cidrs audit details, got %q", r.headers[auditx.Header])
			}

			// PATCH clear allowlist with null.
			r = e.call("PATCH", tc.basePath+"/"+keyID, "", `{"allowed_cidrs":null}`)
			if r.status != 200 {
				t.Fatalf("patch clear null: %d %v", r.status, r.body)
			}
			assertCIDRs(t, r.body["allowed_cidrs"], []string{})

			// PATCH set then clear with [].
			r = e.call("PATCH", tc.basePath+"/"+keyID, "", `{"allowed_cidrs":["10.0.0.0/8"]}`)
			if r.status != 200 {
				t.Fatalf("patch set: %d %v", r.status, r.body)
			}
			r = e.call("PATCH", tc.basePath+"/"+keyID, "", `{"allowed_cidrs":[]}`)
			if r.status != 200 {
				t.Fatalf("patch clear empty: %d %v", r.status, r.body)
			}
			assertCIDRs(t, r.body["allowed_cidrs"], []string{})

			// PATCH validation errors.
			for _, badBody := range []string{`{}`, `{"name":null}`, `{"name":""}`, `{"allowed_cidrs":["bad"]}`, `{"allowed_cidrs":"10.0.0.1"}`} {
				r = e.call("PATCH", tc.basePath+"/"+keyID, "", badBody)
				if r.status != 422 {
					t.Fatalf("patch %s: expected 422, got %d %v", badBody, r.status, r.body)
				}
			}

			// Revoke then PATCH -> 409 KEY_REVOKED.
			r = e.call("DELETE", tc.basePath+"/"+keyID, "", "")
			if r.status != 204 {
				t.Fatalf("revoke: %d %v", r.status, r.body)
			}
			r = e.call("PATCH", tc.basePath+"/"+keyID, "", `{"name":"after-revoke"}`)
			if r.status != 409 || r.code() != errors.CodeKeyRevoked {
				t.Fatalf("patch revoked: %d %v", r.status, r.body)
			}
		})
	}
}

func TestSuspendedServiceAccountKeys(t *testing.T) {
	e := setup(t)
	alice := e.person("alice")
	org, _ := e.org(alice, "Acme")
	saID, _ := e.serviceAccount(org, "developer")
	basePath := "/nodes/" + org.ID + "/service-accounts/" + saID + "/keys"

	// Create a key while active.
	r := e.call("POST", basePath, "", `{"name":"initial"}`)
	if r.status != 201 {
		t.Fatalf("create active SA key: %d %v", r.status, r.body)
	}
	keyID := r.str("id")

	// Suspend the service account member.
	r = e.call("PATCH", "/nodes/"+org.ID+"/members/"+saID+"/status", "", `{"status":"suspended"}`)
	if r.status != 200 {
		t.Fatalf("suspend SA: %d %v", r.status, r.body)
	}

	// Create and Update must be rejected (422) for a suspended service account.
	r = e.call("POST", basePath, "", `{"name":"while-suspended"}`)
	if r.status != 422 {
		t.Fatalf("create suspended SA key: want 422, got %d %v", r.status, r.body)
	}
	r = e.call("PATCH", basePath+"/"+keyID, "", `{"name":"renamed-while-suspended"}`)
	if r.status != 422 {
		t.Fatalf("update suspended SA key: want 422, got %d %v", r.status, r.body)
	}

	// Listing and revoking keys of a suspended service account remain allowed.
	r = e.call("GET", basePath, "", "")
	if r.status != 200 {
		t.Fatalf("list suspended SA keys: %d %v", r.status, r.body)
	}
	r = e.call("DELETE", basePath+"/"+keyID, "", "")
	if r.status != 204 {
		t.Fatalf("revoke suspended SA key: %d %v", r.status, r.body)
	}
}

func assertCIDRs(t *testing.T, raw any, want []string) {
	t.Helper()
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("allowed_cidrs is %T (%v), want array", raw, raw)
	}
	got := make([]string, len(arr))
	for i, v := range arr {
		got[i], _ = v.(string)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("allowed_cidrs = %v, want %v", got, want)
	}
}
