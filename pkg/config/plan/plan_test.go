package plan_test

import (
	"context"
	"errors"
	"testing"

	"github.com/plat5dev/plat5/pkg/config"
	"github.com/plat5dev/plat5/pkg/config/plan"
)

type countsFunc func(context.Context, plan.CountsRequest, string) (plan.CountsResponse, error)

func (f countsFunc) PlanCounts(ctx context.Context, req plan.CountsRequest, reqID string) (plan.CountsResponse, error) {
	return f(ctx, req, reqID)
}

func baseFlat() map[string]any {
	return map[string]any{
		"tenancy": map[string]any{
			"kinds": map[string]any{
				"organization": map[string]any{
					"path":            "/orgs/{organization}",
					"list_permission": "organization:read",
				},
				"project": map[string]any{
					"parent":          "organization",
					"path":            "/projects/{project}",
					"list_permission": "project:read",
					"bind_creator":    false,
				},
			},
			"roles": map[string]any{
				"admin": map[string]any{
					"bindable_at": []any{"organization", "project"},
					"permissions": []any{"*"},
				},
			},
			"creator_role": "admin",
		},
		"identity": true,
		"services": map[string]any{
			"api": map[string]any{
				"url": "http://api:3000",
				"timeouts": map[string]any{
					"connect": "5s",
					"read":    "15s",
				},
				"max_body_bytes": 1024,
				"scopes": map[string]any{
					"project": map[string]any{
						"upstream_prefix": "/projects/{project.id}",
						"routes": []any{
							map[string]any{
								"path":    "/tasks",
								"methods": map[string]any{"GET": map[string]any{"permissions": "project:read"}},
							},
						},
					},
				},
			},
		},
	}
}

func mustServed(t *testing.T, flat map[string]any) *config.Served {
	t.Helper()
	checked, errs, err := config.ParseAndCheck(flat)
	if err != nil || len(errs) > 0 {
		t.Fatalf("ParseAndCheck failed: errs=%v err=%v", errs, err)
	}
	served, err := config.ServedOf(checked)
	if err != nil {
		t.Fatal(err)
	}
	return served
}

func TestPlanDiffsBlindSpotsAndErrorInterface(t *testing.T) {
	s1 := mustServed(t, baseFlat())

	// Initial plan non-empty, no-op plan empty, and nil error is truly nil interface (not typed-nil).
	p1, err := plan.MakePlan(context.Background(), 0, nil, s1, plan.NoCounts{}, "req-1")
	if err != nil || p1.IsEmpty() {
		t.Fatalf("expected non-empty initial plan and nil err, got plan=%+v err=%v", p1, err)
	}
	p2, err := plan.MakePlan(context.Background(), 1, s1, s1, plan.NoCounts{}, "req-2")
	if err != nil || !p2.IsEmpty() {
		t.Fatalf("expected empty no-op plan, got plan=%+v err=%v", p2, err)
	}

	// Changing defaults.timeouts and defaults.max_body_bytes produces a setting diff even when services override them.
	fDefaults := baseFlat()
	fDefaults["defaults"] = map[string]any{
		"timeouts":       map[string]any{"connect": "2s", "read": "60s"},
		"max_body_bytes": 2097152,
	}
	pDef, err := plan.MakePlan(context.Background(), 1, s1, mustServed(t, fDefaults), plan.NoCounts{}, "req-3")
	if err != nil {
		t.Fatal(err)
	}
	foundDefaults := false
	for _, c := range pDef.Changes {
		if c.What == plan.WhatSetting && c.Name == "defaults" && c.Op == plan.OpChange {
			foundDefaults = true
		}
	}
	if !foundDefaults {
		t.Fatalf("expected setting defaults change, got %+v", pDef.Changes)
	}

	// Changing permission_separator produces a setting diff.
	fSep := baseFlat()
	fSep["permission_separator"] = "_"
	pSep, err := plan.MakePlan(context.Background(), 1, s1, mustServed(t, fSep), plan.NoCounts{}, "req-4")
	if err != nil {
		t.Fatal(err)
	}
	foundSep := false
	for _, c := range pSep.Changes {
		if c.What == plan.WhatSetting && c.Name == "permission_separator" && c.Op == plan.OpChange {
			foundSep = true
		}
	}
	if !foundSep {
		t.Fatalf("expected setting permission_separator change, got %+v", pSep.Changes)
	}

	// Switching builtin identity: true to custom services.identity shows builtin diff.
	fCustomID := baseFlat()
	delete(fCustomID, "identity")
	fCustomID["services"].(map[string]any)["identity"] = map[string]any{
		"url": config.DefaultIdentityURL,
		"scopes": map[string]any{
			"public": map[string]any{
				"routes": []any{
					map[string]any{"path": "/ping", "methods": []any{"GET"}},
				},
			},
		},
	}
	pID, err := plan.MakePlan(context.Background(), 1, s1, mustServed(t, fCustomID), plan.NoCounts{}, "req-5")
	if err != nil {
		t.Fatal(err)
	}
	foundBuiltinDiff := false
	for _, c := range pID.Changes {
		if c.What == plan.WhatService && c.Name == "identity" && len(c.Before) > 0 {
			foundBuiltinDiff = true
		}
	}
	if !foundBuiltinDiff {
		t.Fatalf("expected builtin transition diff on identity service, got %+v", pID.Changes)
	}

	// Removing a kind with live nodes blocks ApplyPlan and returns *plan.RefusedError via errors.As.
	withoutProj := baseFlat()
	ten := withoutProj["tenancy"].(map[string]any)
	delete(ten["kinds"].(map[string]any), "project")
	ten["roles"].(map[string]any)["admin"].(map[string]any)["bindable_at"] = []any{"organization"}
	delete(withoutProj["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any), "project")
	withoutProj["services"].(map[string]any)["api"].(map[string]any)["scopes"].(map[string]any)["public"] = map[string]any{
		"routes": []any{map[string]any{"path": "/health", "methods": []any{"GET"}}},
	}
	s2 := mustServed(t, withoutProj)
	fakeCounts := countsFunc(func(context.Context, plan.CountsRequest, string) (plan.CountsResponse, error) {
		return plan.CountsResponse{
			Kinds: map[string]plan.KindCount{"project": {Nodes: 2, Sample: []string{"01A", "01B"}}},
		}, nil
	})
	_, err = plan.ApplyPlan(context.Background(), 1, s1, s2, &plan.Expect{Revision: 1}, fakeCounts, "req-6")
	var refused *plan.RefusedError
	if !errors.As(err, &refused) || refused.Kind != plan.RefusedInvalid || len(refused.Fields) != 1 || refused.Fields[0].Path != "tenancy.kinds.project" {
		t.Fatalf("expected blocked kind *plan.RefusedError, got %v", err)
	}
}

func findChange(p *plan.Plan, what plan.PlanWhat, name string) *plan.Change {
	for i := range p.Changes {
		if p.Changes[i].What == what && p.Changes[i].Name == name {
			return &p.Changes[i]
		}
	}
	return nil
}

func hasWarning(p *plan.Plan, code string) bool {
	for _, w := range p.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func TestPlanGuardPolicyClaimsRemoval(t *testing.T) {
	fBase := baseFlat()
	sEmpty := mustServed(t, fBase)

	fTwo := baseFlat()
	fTwo["tenancy"].(map[string]any)["policy_claims"] = []any{"amr", "idp_connection"}
	sTwo := mustServed(t, fTwo)

	fOne := baseFlat()
	fOne["tenancy"].(map[string]any)["policy_claims"] = []any{"idp_connection"}
	sOne := mustServed(t, fOne)

	// 1. Adding policy_claims does NOT call PlanCounts and emits no destructive warning.
	called := false
	failIfCalled := countsFunc(func(context.Context, plan.CountsRequest, string) (plan.CountsResponse, error) {
		called = true
		return plan.CountsResponse{}, errors.New("should not be called")
	})
	pAdd, err := plan.MakePlan(context.Background(), 1, sEmpty, sTwo, failIfCalled, "req-add")
	if err != nil {
		t.Fatalf("additive policy_claims failed: %v", err)
	}
	if called {
		t.Fatal("PlanCounts should not be called when only adding policy_claims")
	}
	ch := findChange(pAdd, plan.WhatSetting, "policy_claims")
	if ch == nil || ch.Op != plan.OpChange || ch.Destructive || ch.Blocked != nil || len(pAdd.Warnings) != 0 {
		t.Fatalf("expected non-destructive additive policy_claims change, got change=%+v warnings=%+v", ch, pAdd.Warnings)
	}

	// 2. Removing a claim with 0 live referencing roots emits destructive warning but does not block.
	var gotReq plan.CountsRequest
	zeroCounts := countsFunc(func(_ context.Context, req plan.CountsRequest, _ string) (plan.CountsResponse, error) {
		gotReq = req
		return plan.CountsResponse{
			Kinds:        map[string]plan.KindCount{},
			PolicyClaims: map[string]plan.KindCount{"amr": {Nodes: 0, Sample: []string{}}},
		}, nil
	})
	pUnblocked, err := plan.ApplyPlan(context.Background(), 2, sTwo, sOne, &plan.Expect{Revision: 2}, zeroCounts, "req-rm-ok")
	if err != nil {
		t.Fatalf("unblocked removal should apply: %v", err)
	}
	if len(gotReq.PolicyClaims) != 1 || gotReq.PolicyClaims[0] != "amr" {
		t.Fatalf("expected PlanCounts request for [amr], got %+v", gotReq)
	}
	ch = findChange(pUnblocked, plan.WhatSetting, "policy_claims")
	if ch == nil || !ch.Destructive || ch.Warning == "" || ch.Blocked != nil || !hasWarning(pUnblocked, plan.WarningPolicyClaimsRemoved) {
		t.Fatalf("expected destructive warning on policy_claims removal, got change=%+v warnings=%+v", ch, pUnblocked.Warnings)
	}

	// 3. Removing a claim referenced by live root security policies blocks MakePlan and refuses ApplyPlan.
	inUseCounts := countsFunc(func(_ context.Context, req plan.CountsRequest, _ string) (plan.CountsResponse, error) {
		return plan.CountsResponse{
			Kinds: map[string]plan.KindCount{},
			PolicyClaims: map[string]plan.KindCount{
				"amr": {Nodes: 2, Sample: []string{"01ROOTA", "01ROOTB"}},
			},
		}, nil
	})
	pBlocked, err := plan.MakePlan(context.Background(), 2, sTwo, sOne, inUseCounts, "req-rm-blocked")
	if err != nil {
		t.Fatalf("MakePlan failed: %v", err)
	}
	ch = findChange(pBlocked, plan.WhatSetting, "policy_claims")
	if ch == nil || !ch.Destructive || ch.Blocked == nil || ch.Blocked.Reason != plan.ReasonPolicyClaimInUse ||
		ch.Blocked.InTheWay.Nodes != 2 || len(ch.Blocked.InTheWay.Sample) != 2 || pBlocked.Summary.Blocked != 1 {
		t.Fatalf("expected blocked policy_claims change, got change=%+v summary=%+v", ch, pBlocked.Summary)
	}
	_, err = plan.ApplyPlan(context.Background(), 2, sTwo, sOne, &plan.Expect{Revision: 2}, inUseCounts, "req-rm-blocked-apply")
	var refused *plan.RefusedError
	if !errors.As(err, &refused) || refused.Kind != plan.RefusedInvalid || len(refused.Fields) != 1 || refused.Fields[0].Path != "tenancy.policy_claims" {
		t.Fatalf("expected blocked policy_claims RefusedInvalid, got %v", err)
	}

	// 4. PlanCounts failure fails closed with RefusedCountsUnavailable.
	errCounts := countsFunc(func(context.Context, plan.CountsRequest, string) (plan.CountsResponse, error) {
		return plan.CountsResponse{}, errors.New("identity down")
	})
	_, err = plan.MakePlan(context.Background(), 2, sTwo, sEmpty, errCounts, "req-rm-err")
	if !errors.As(err, &refused) || refused.Kind != plan.RefusedCountsUnavailable {
		t.Fatalf("expected RefusedCountsUnavailable, got %v", err)
	}
}

func TestPlanGuardPermissionSeparatorChange(t *testing.T) {
	fColon := baseFlat()
	sColon := mustServed(t, fColon)

	fDot := baseFlat()
	fDot["permission_separator"] = "."
	sDot := mustServed(t, fDot)

	// Initial apply with custom separator is NOT destructive.
	pInit, err := plan.MakePlan(context.Background(), 0, nil, sDot, plan.NoCounts{}, "req-init")
	if err != nil {
		t.Fatal(err)
	}
	chInit := findChange(pInit, plan.WhatSetting, "permission_separator")
	if chInit == nil || chInit.Op != plan.OpAdd || chInit.Destructive || hasWarning(pInit, plan.WarningPermissionSeparatorChange) {
		t.Fatalf("initial permission_separator should be non-destructive add, got change=%+v warnings=%+v", chInit, pInit.Warnings)
	}

	// Changing separator between revisions emits destructive warning.
	pChange, err := plan.MakePlan(context.Background(), 1, sColon, sDot, plan.NoCounts{}, "req-sep")
	if err != nil {
		t.Fatal(err)
	}
	ch := findChange(pChange, plan.WhatSetting, "permission_separator")
	if ch == nil || ch.Op != plan.OpChange || !ch.Destructive || ch.Warning == "" || !hasWarning(pChange, plan.WarningPermissionSeparatorChange) {
		t.Fatalf("expected destructive permission_separator change, got change=%+v warnings=%+v", ch, pChange.Warnings)
	}
}

func TestPlanGuardAuthzModeSwitches(t *testing.T) {
	rbacFlat := baseFlat()
	sRBAC := mustServed(t, rbacFlat)

	extRolesFlat := baseFlat()
	extRolesFlat["authorizer"] = map[string]any{"mode": "authzen", "roles_property": "roles"}
	for _, r := range extRolesFlat["tenancy"].(map[string]any)["roles"].(map[string]any) {
		delete(r.(map[string]any), "permissions")
	}
	sExtRoles := mustServed(t, extRolesFlat)

	extFlat := baseFlat()
	extTen := extFlat["tenancy"].(map[string]any)
	delete(extTen, "roles")
	delete(extTen, "creator_role")
	delete(extTen["kinds"].(map[string]any)["project"].(map[string]any), "bind_creator")
	extFlat["authorizer"] = map[string]any{"mode": "authzen"}
	sExt := mustServed(t, extFlat)

	// Initial apply in none (user-only) emits no authz_mode setting line; initial apply in RBAC or external is a non-destructive add.
	userOnlyFlat := map[string]any{"identity": true}
	sNone := mustServed(t, userOnlyFlat)
	pInitNone, err := plan.MakePlan(context.Background(), 0, nil, sNone, plan.NoCounts{}, "init-none")
	if err != nil || findChange(pInitNone, plan.WhatSetting, "authz_mode") != nil || hasWarning(pInitNone, plan.WarningAuthzModeSwitch) {
		t.Fatalf("initial user-only should omit authz_mode warning, got err=%v changes=%+v warnings=%+v", err, pInitNone.Changes, pInitNone.Warnings)
	}
	pInitRBAC, err := plan.MakePlan(context.Background(), 0, nil, sRBAC, plan.NoCounts{}, "init-rbac")
	if err != nil {
		t.Fatal(err)
	}
	if ch := findChange(pInitRBAC, plan.WhatSetting, "authz_mode"); ch == nil || ch.Op != plan.OpAdd || ch.Destructive || hasWarning(pInitRBAC, plan.WarningAuthzModeSwitch) {
		t.Fatalf("initial RBAC should be non-destructive add, got change=%+v warnings=%+v", ch, pInitRBAC.Warnings)
	}
	pInitExt, err := plan.MakePlan(context.Background(), 0, nil, sExt, plan.NoCounts{}, "init-ext")
	if err != nil {
		t.Fatal(err)
	}
	if ch := findChange(pInitExt, plan.WhatSetting, "authz_mode"); ch == nil || ch.Op != plan.OpAdd || ch.Destructive || hasWarning(pInitExt, plan.WarningAuthzModeSwitch) {
		t.Fatalf("initial external should be non-destructive add, got change=%+v warnings=%+v", ch, pInitExt.Warnings)
	}

	// All 6 directed authz_mode transitions emit destructive setting change + warning.
	modes := []struct {
		name   string
		served *config.Served
	}{
		{config.AuthzModeRBAC, sRBAC},
		{config.AuthzModeExternalWithRoles, sExtRoles},
		{config.AuthzModeExternal, sExt},
	}
	for _, from := range modes {
		for _, to := range modes {
			if from.name == to.name {
				continue
			}
			p, err := plan.MakePlan(context.Background(), 1, from.served, to.served, plan.NoCounts{}, from.name+"->"+to.name)
			if err != nil {
				t.Fatalf("%s->%s: %v", from.name, to.name, err)
			}
			ch := findChange(p, plan.WhatSetting, "authz_mode")
			if ch == nil || ch.Op != plan.OpChange || !ch.Destructive || ch.Warning == "" || !hasWarning(p, plan.WarningAuthzModeSwitch) {
				t.Fatalf("%s->%s: expected destructive authz_mode switch warning, got change=%+v warnings=%+v", from.name, to.name, ch, p.Warnings)
			}
		}
	}

	// Legacy served revision missing explicit authz_mode still infers rbac and detects switch to external.
	legacyRBAC := &config.Served{
		Gateway:  map[string]any{"kinds": sRBAC.Gateway["kinds"], "services": sRBAC.Gateway["services"], "rate_limits": sRBAC.Gateway["rate_limits"], "defaults": sRBAC.Gateway["defaults"]},
		Identity: map[string]any{"kinds": sRBAC.Identity["kinds"], "roles": sRBAC.Identity["roles"], "deletion_grace": sRBAC.Identity["deletion_grace"]},
		Services: sRBAC.Services,
	}
	pLegacy, err := plan.MakePlan(context.Background(), 1, legacyRBAC, sExt, plan.NoCounts{}, "legacy->ext")
	if err != nil {
		t.Fatal(err)
	}
	if ch := findChange(pLegacy, plan.WhatSetting, "authz_mode"); ch == nil || !ch.Destructive || !hasWarning(pLegacy, plan.WarningAuthzModeSwitch) {
		t.Fatalf("legacy rbac -> external should emit authz_mode switch warning, got change=%+v warnings=%+v", ch, pLegacy.Warnings)
	}
}
