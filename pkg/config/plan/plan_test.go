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
		"identity":     true,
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
	delete(withoutProj["kinds"].(map[string]any), "project")
	withoutProj["roles"].(map[string]any)["admin"].(map[string]any)["bindable_at"] = []any{"organization"}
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
	if !errors.As(err, &refused) || refused.Kind != plan.RefusedInvalid || len(refused.Fields) != 1 || refused.Fields[0].Path != "kinds.project" {
		t.Fatalf("expected blocked kind *plan.RefusedError, got %v", err)
	}
}
