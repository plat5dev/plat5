package nodes

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
)

func TestPlanCountsValidationAndWireJSON(t *testing.T) {
	st := NewStore(nil)
	if _, err := st.PlanCounts(context.Background(), PlanRequest{Kinds: []string{""}}); err == nil {
		t.Fatal("expected validation error for empty kind")
	} else {
		_ = wantAPIError(t, err, 422, "VALIDATION_ERROR")
	}
	if _, err := st.PlanCounts(context.Background(), PlanRequest{PolicyClaims: []string{""}}); err == nil {
		t.Fatal("expected validation error for empty policy_claim")
	} else {
		_ = wantAPIError(t, err, 422, "VALIDATION_ERROR")
	}

	// Wire JSON omits policy_claims when unset (preserving backwards compatibility).
	noClaims, err := json.Marshal(PlanCounts{Kinds: map[string]KindCount{"folder": {Nodes: 1, Sample: []string{"01A"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(noClaims), "policy_claims") {
		t.Fatalf("expected policy_claims omitted when nil, got %s", string(noClaims))
	}
	withClaims, err := json.Marshal(PlanCounts{
		Kinds:        map[string]KindCount{},
		PolicyClaims: map[string]KindCount{"amr": {Nodes: 2, Sample: []string{"01R1", "01R2"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(withClaims), `"policy_claims":{"amr":{"nodes":2,"sample":["01R1","01R2"]}}`) {
		t.Fatalf("unexpected marshaled PlanCounts: %s", string(withClaims))
	}
}

func TestPlanCountsPolicyClaims(t *testing.T) {
	e := setup(t)
	orgActive := e.create(nil, "organization", "ActiveOrg")
	orgDeleted := e.create(nil, "organization", "DeletedOrg")
	orgPurged := e.create(nil, "organization", "PurgedOrg")
	orgUnrelated := e.create(nil, "organization", "OtherOrg")

	insertPolicy := func(rootID, claimsJSON string) {
		t.Helper()
		if _, err := e.pool.Exec(e.ctx, `
			INSERT INTO root_security_policies (root_id, required_idp_claims)
			VALUES ($1, $2::jsonb)
		`, rootID, claimsJSON); err != nil {
			t.Fatalf("insert root_security_policies(%s): %v", rootID, err)
		}
	}
	insertPolicy(orgActive.ID, `{"amr": ["mfa"], "idp_connection": ["okta"]}`)
	insertPolicy(orgDeleted.ID, `{"amr": ["mfa"]}`)
	insertPolicy(orgPurged.ID, `{"amr": ["mfa"]}`)
	insertPolicy(orgUnrelated.ID, `{"groups": ["eng"]}`)

	// Purge orgPurged first so advancing the test clock by 31 days does not also purge orgDeleted.
	e.purge(orgPurged)
	e.delete(orgDeleted)

	got, err := e.store.PlanCounts(e.ctx, PlanRequest{
		PolicyClaims: []string{"amr", "idp_connection", "unused"},
	})
	if err != nil {
		t.Fatalf("PlanCounts failed: %v", err)
	}
	// Purged roots never count; active roots come before deleted roots in sample.
	if amr := got.PolicyClaims["amr"]; amr.Nodes != 2 || fmt.Sprint(amr.Sample) != fmt.Sprint([]string{orgActive.ID, orgDeleted.ID}) {
		t.Fatalf("amr: got %+v, want nodes=2 sample=[%s %s]", amr, orgActive.ID, orgDeleted.ID)
	}
	if conn := got.PolicyClaims["idp_connection"]; conn.Nodes != 1 || fmt.Sprint(conn.Sample) != fmt.Sprint([]string{orgActive.ID}) {
		t.Fatalf("idp_connection: got %+v, want nodes=1 sample=[%s]", conn, orgActive.ID)
	}
	if unused, ok := got.PolicyClaims["unused"]; !ok || unused.Nodes != 0 || unused.Sample == nil || len(unused.Sample) != 0 {
		t.Fatalf("unused: got %+v ok=%v", unused, ok)
	}

	// Empty policy_claim name rejected with 422 VALIDATION_ERROR.
	_, err = e.store.PlanCounts(e.ctx, PlanRequest{PolicyClaims: []string{""}})
	_ = wantAPIError(t, err, 422, "VALIDATION_ERROR")

	// HTTP route POST /plan exposes policy_claims only when requested.
	app := fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	NewHandler(e.store, feed.Static(e.snap)).MountInternal(app)
	status, body, _ := call(t, app, "POST", "/plan", `{"policy_claims": ["amr"]}`)
	if status != 200 {
		t.Fatalf("POST /plan policy_claims: status=%d body=%v", status, body)
	}
	pc, _ := body["policy_claims"].(map[string]any)
	amrObj, _ := pc["amr"].(map[string]any)
	if amrObj["nodes"] != 2.0 {
		t.Fatalf("POST /plan policy_claims.amr = %+v", amrObj)
	}
}
