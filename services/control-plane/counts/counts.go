package counts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/plat5dev/plat5/pkg/config/plan"
)

// HTTPCounts calls `POST {IDENTITY_INTERNAL_URL}/internal/plan` for kind counts.
type HTTPCounts struct {
	url    string
	client *http.Client
}

func NewHTTP(identityInternalURL string) *HTTPCounts {
	return &HTTPCounts{
		url:    strings.TrimRight(identityInternalURL, "/") + "/internal/plan",
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *HTTPCounts) PlanCounts(ctx context.Context, req plan.CountsRequest, requestID string) (plan.CountsResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return plan.CountsResponse{}, fmt.Errorf("identity: marshal plan counts: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return plan.CountsResponse{}, fmt.Errorf("identity: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if requestID != "" {
		httpReq.Header.Set("X-Request-Id", requestID)
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(httpReq.Header))

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return plan.CountsResponse{}, fmt.Errorf("identity: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return plan.CountsResponse{}, fmt.Errorf("identity: HTTP %d", resp.StatusCode)
	}

	var out plan.CountsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return plan.CountsResponse{}, fmt.Errorf("identity: bad plan counts: %w", err)
	}
	for _, k := range req.Kinds {
		if _, ok := out.Kinds[k]; !ok {
			return plan.CountsResponse{}, fmt.Errorf("identity: no count for kind %s", k)
		}
	}
	for _, claim := range req.PolicyClaims {
		if _, ok := out.PolicyClaims[claim]; !ok {
			return plan.CountsResponse{}, fmt.Errorf("identity: no count for policy_claim %s", claim)
		}
	}
	return out, nil
}
