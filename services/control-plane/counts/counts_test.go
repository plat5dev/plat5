package counts_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/plat5dev/plat5/control-plane/counts"
	"github.com/plat5dev/plat5/pkg/config/plan"
)

func TestHTTPCountsKindsAndPolicyClaims(t *testing.T) {
	var gotReq plan.CountsRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/plan" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(plan.CountsResponse{
			Kinds: map[string]plan.KindCount{
				"project": {Nodes: 1, Sample: []string{"01P1"}},
			},
			PolicyClaims: map[string]plan.KindCount{
				"amr": {Nodes: 2, Sample: []string{"01R1", "01R2"}},
			},
		})
	}))
	defer srv.Close()

	c := counts.NewHTTP(srv.URL)
	resp, err := c.PlanCounts(context.Background(), plan.CountsRequest{
		Kinds:        []string{"project"},
		PolicyClaims: []string{"amr"},
	}, "req-1")
	if err != nil {
		t.Fatalf("PlanCounts failed: %v", err)
	}
	if resp.Kinds["project"].Nodes != 1 || resp.PolicyClaims["amr"].Nodes != 2 {
		t.Fatalf("unexpected counts response: %+v", resp)
	}
	if len(gotReq.Kinds) != 1 || gotReq.Kinds[0] != "project" || len(gotReq.PolicyClaims) != 1 || gotReq.PolicyClaims[0] != "amr" {
		t.Fatalf("unexpected sent request: %+v", gotReq)
	}

	// Missing policy_claim in response fails closed.
	if _, err := c.PlanCounts(context.Background(), plan.CountsRequest{
		PolicyClaims: []string{"missing_claim"},
	}, "req-2"); err == nil || !strings.Contains(err.Error(), "policy_claim missing_claim") {
		t.Fatalf("expected missing policy_claim error, got %v", err)
	}
}
