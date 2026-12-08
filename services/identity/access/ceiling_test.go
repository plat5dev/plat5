package access

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/internal/svc/signing"
	"github.com/plat5dev/plat5/internal/svc/signing/fibersig"
)

func TestPermissionsIntersectNeverTreatsStarAsWildcard(t *testing.T) {
	owner := Permissions{All: true, Set: map[string]bool{"*": true}}
	writer := Permissions{Set: map[string]bool{"project:read": true, "project:write": true}}

	// "*" in credential permissions MUST NOT act as a wildcard for either owner or writer.
	narrowOwnerStar := owner.Intersect([]string{"*"})
	if narrowOwnerStar.All || narrowOwnerStar.Has("*") || narrowOwnerStar.Has("project:read") {
		t.Fatalf("owner intersected with [*] must grant nothing, got %+v", narrowOwnerStar)
	}
	narrowWriterStar := writer.Intersect([]string{"*"})
	if narrowWriterStar.All || narrowWriterStar.Has("project:read") || narrowWriterStar.Has("project:write") {
		t.Fatalf("writer intersected with [*] must grant nothing, got %+v", narrowWriterStar)
	}

	// Owner narrowed to explicit permission + "*" retains only the explicit permission.
	narrowOwnerRead := owner.Intersect([]string{"project:read", "*"})
	if narrowOwnerRead.All || !narrowOwnerRead.Has("project:read") || narrowOwnerRead.Has("project:write") || narrowOwnerRead.Has("*") {
		t.Fatalf("owner intersected with [project:read, *]: got %+v", narrowOwnerRead)
	}

	// Writer narrowed to subset + unheld perm retains only the intersection.
	narrowWriter := writer.Intersect([]string{"project:read", "org:admin"})
	if narrowWriter.All || !narrowWriter.Has("project:read") || narrowWriter.Has("project:write") || narrowWriter.Has("org:admin") {
		t.Fatalf("writer intersection: got %+v", narrowWriter)
	}
}

func TestCallerCeilingHasCredentialPerm(t *testing.T) {
	unrestricted := CallerCeiling{MemberID: "01m"}
	if !unrestricted.HasCredentialPerm("project:read") {
		t.Fatal("unrestricted caller should allow project:read")
	}

	starOnly := CallerCeiling{MemberID: "01m", HasCredentialPerms: true, CredentialPerms: []string{"*"}}
	if starOnly.HasCredentialPerm("project:read") || starOnly.HasCredentialPerm("*") {
		t.Fatal("narrowed [*] must not match any permission")
	}

	narrow := CallerCeiling{MemberID: "01m", HasCredentialPerms: true, CredentialPerms: []string{"organization:read"}}
	if !narrow.HasCredentialPerm("organization:read") {
		t.Fatal("exact match should succeed")
	}
	if narrow.HasCredentialPerm("project:read") {
		t.Fatal("unlisted permission must fail")
	}

	empty := CallerCeiling{MemberID: "01m", HasCredentialPerms: true, CredentialPerms: nil}
	if empty.HasCredentialPerm("organization:read") {
		t.Fatal("empty narrowed perms must match nothing")
	}
}

func TestCallerFromFiberPlaneIsolationAndFailClosed(t *testing.T) {
	run := func(t *testing.T, verified *signing.Verified, headers map[string]string) (CallerCeiling, error) {
		t.Helper()
		var got CallerCeiling
		var gotErr error
		app := fiber.New()
		app.Get("/probe", func(c fiber.Ctx) error {
			if verified != nil {
				c.Locals(fibersig.VerifiedKey, verified)
			}
			got = CallerFromFiber(c)
			_, gotErr = FiberCallerContext(c, "01node")
			return c.SendStatus(http.StatusOK)
		})
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return got, gotErr
	}

	// 1. Operator-signed call bypasses ceiling even when X-Plat5-Member-Id (as-member) is present.
	c, err := run(t, &signing.Verified{Plane: signing.PlaneOperator}, map[string]string{
		HeaderMemberID:              "01m",
		HeaderCredentialPermissions: "project:read",
	})
	if err != nil || c.Active() || c.MemberID != "" || c.FailClosed {
		t.Fatalf("operator-signed bypass failed: caller=%+v err=%v", c, err)
	}

	// 2. Unsigned call with X-Plat5-Operator-Id bypasses ceiling even when X-Plat5-Member-Id is present.
	c, err = run(t, nil, map[string]string{
		HeaderOperatorID: "op-1",
		HeaderMemberID:   "01m",
	})
	if err != nil || c.Active() || c.MemberID != "" || c.FailClosed {
		t.Fatalf("unsigned operator bypass failed: caller=%+v err=%v", c, err)
	}

	// 3. Customer-signed call CANNOT spoof operator bypass via X-Plat5-Operator-Id.
	c, err = run(t, &signing.Verified{Plane: signing.PlaneCustomer}, map[string]string{
		HeaderOperatorID:            "op-spoof",
		HeaderMemberID:              "01m",
		HeaderCredentialPermissions: "project:read",
	})
	if err != nil || !c.Active() || c.MemberID != "01m" || !c.HasCredentialPerms || c.FailClosed {
		t.Fatalf("customer-signed must not honor X-Plat5-Operator-Id: caller=%+v err=%v", c, err)
	}

	// 4. Customer-signed call missing X-Plat5-Member-Id MUST fail closed with 403 FORBIDDEN.
	c, err = run(t, &signing.Verified{Plane: signing.PlaneCustomer}, map[string]string{
		HeaderOperatorID: "op-spoof",
	})
	if !c.FailClosed || !c.Active() {
		t.Fatalf("customer-signed missing member must set FailClosed: %+v", c)
	}
	var apiErr *errors.ApiError
	if !stderrors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "FORBIDDEN" {
		t.Fatalf("FiberCallerContext error = %v, want 403 FORBIDDEN", err)
	}

	// 5. Present-but-empty X-Plat5-Credential-Permissions narrows to zero permissions.
	c, err = run(t, &signing.Verified{Plane: signing.PlaneCustomer}, map[string]string{
		HeaderMemberID:              "01m",
		HeaderCredentialPermissions: "",
	})
	if err != nil || !c.HasCredentialPerms || len(c.CredentialPerms) != 0 {
		t.Fatalf("empty cred perms header: caller=%+v err=%v", c, err)
	}

	// 6. Unsigned call without operator or member headers stays bypassed for local dev/tests.
	c, err = run(t, nil, nil)
	if err != nil || c.Active() || c.FailClosed {
		t.Fatalf("unsigned dev bypass: caller=%+v err=%v", c, err)
	}
}

func TestCeilingChecksFailClosedWithoutDB(t *testing.T) {
	ctx := context.Background()
	fc := CallerCeiling{FailClosed: true}
	now := time.Now().UTC()

	assertForbidden := func(name string, err error) {
		t.Helper()
		var apiErr *errors.ApiError
		if !stderrors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "FORBIDDEN" {
			t.Fatalf("%s: got %v, want 403 FORBIDDEN", name, err)
		}
	}

	_, err := CallerPermissionsAt(ctx, nil, nil, "01n", fc, now)
	assertForbidden("CallerPermissionsAt", err)
	assertForbidden("CheckPermsCeilingTx", CheckPermsCeilingTx(ctx, nil, nil, "01n", nil, fc, now))
	assertForbidden("CheckRoleCeilingTx", CheckRoleCeilingTx(ctx, nil, nil, "01r", "01n", "", fc, now))
	assertForbidden("CheckNodePermissionMapTx", CheckNodePermissionMapTx(ctx, nil, nil, nil, fc, now))
	assertForbidden("CheckMemberBindingsCeilingTx", CheckMemberBindingsCeilingTx(ctx, nil, nil, "01r", "01m", nil, fc, now))
}

func TestCredentialScopeFromFiberAndAllows(t *testing.T) {
	run := func(t *testing.T, verified *signing.Verified, headers map[string]string) CredentialScope {
		t.Helper()
		var got CredentialScope
		app := fiber.New()
		app.Get("/users/u1/nodes", func(c fiber.Ctx) error {
			if verified != nil {
				c.Locals(fibersig.VerifiedKey, verified)
			}
			got = CredentialScopeFromFiber(c)
			return c.SendStatus(http.StatusOK)
		})
		req := httptest.NewRequest(http.MethodGet, "/users/u1/nodes", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return got
	}

	// Absent header -> unrestricted.
	cs := run(t, &signing.Verified{Plane: signing.PlaneCustomer}, nil)
	if cs.Narrowed || cs.RootsRestricted || !cs.Allows("organization:read") || !cs.AllowsRoot("01r1") {
		t.Fatalf("absent header should be unrestricted, got %+v", cs)
	}

	// Customer call with X-Plat5-Credential-Permissions & X-Plat5-Allowed-Roots.
	cs = run(t, &signing.Verified{Plane: signing.PlaneCustomer}, map[string]string{
		HeaderCredentialPermissions: "organization:read, *",
		HeaderAllowedRoots:          "01r1, 01r2",
	})
	if !cs.Narrowed || !cs.Allows("organization:read") || cs.Allows("project:read") || cs.Allows("*") {
		t.Fatalf("narrowed customer scope mismatch: %+v", cs)
	}
	if !cs.RootsRestricted || !cs.AllowsRoot("01r1") || !cs.AllowsRoot("01r2") || cs.AllowsRoot("01r3") {
		t.Fatalf("root-restricted customer scope mismatch: %+v", cs)
	}

	// Empty header values -> narrowed to zero permissions / zero roots.
	cs = run(t, &signing.Verified{Plane: signing.PlaneCustomer}, map[string]string{
		HeaderCredentialPermissions: "",
		HeaderAllowedRoots:          "",
	})
	if !cs.Narrowed || cs.Allows("organization:read") || !cs.RootsRestricted || cs.AllowsRoot("01r1") {
		t.Fatalf("empty headers should narrow to zero perms & zero roots, got %+v", cs)
	}

	// Operator-plane call bypasses credential scope narrowing (both permissions and allowed roots).
	cs = run(t, &signing.Verified{Plane: signing.PlaneOperator}, map[string]string{
		HeaderCredentialPermissions: "organization:read",
		HeaderAllowedRoots:          "01r1",
	})
	if cs.Narrowed || cs.RootsRestricted || !cs.Allows("project:read") || !cs.AllowsRoot("01r2") {
		t.Fatalf("operator call should bypass credential scope, got %+v", cs)
	}
}
