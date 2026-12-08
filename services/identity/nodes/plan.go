package nodes

import (
	"context"
	"slices"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
)

// planSample is how many ids a kind's count shows.
const planSample = 5

// PlanRequest is POST /internal/plan: the kinds a plan removes or moves
// under another parent, and/or policy_claims a plan removes
// (docs/reference/api/internal.md#plan-counts).
type PlanRequest struct {
	Kinds        []string `json:"kinds,omitempty"`
	PolicyClaims []string `json:"policy_claims,omitempty"`
}

// KindCount is what's in the way of changing a kind or removing a policy_claim:
// the live and deleted nodes (or root nodes whose security policy references the
// claim), and a few of their ids, live ones first. Purged nodes never count.
type KindCount struct {
	Nodes  int64    `json:"nodes"`
	Sample []string `json:"sample"`
}

type PlanCounts struct {
	Kinds        map[string]KindCount `json:"kinds"`
	PolicyClaims map[string]KindCount `json:"policy_claims,omitempty"`
}

// PlanCounts counts each kind's nodes and each removed policy_claim's referencing
// root security policies in one repeatable-read snapshot using bounded sample
// queries (avoiding full-table array_agg materialization).
func (s *Store) PlanCounts(ctx context.Context, req PlanRequest) (*PlanCounts, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "plan_counts", 4*dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if slices.Contains(req.Kinds, "") {
		return nil, op.Expected("invalid", errors.FieldError("kinds", "Kind names must not be empty."))
	}
	if slices.Contains(req.PolicyClaims, "") {
		return nil, op.Expected("invalid", errors.FieldError("policy_claims", "Policy claim names must not be empty."))
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	out := &PlanCounts{Kinds: map[string]KindCount{}}
	for _, kind := range req.Kinds {
		c := KindCount{Sample: []string{}}
		var sample []string
		if err := tx.QueryRow(ctx, `
			SELECT
				(SELECT count(*) FROM nodes WHERE kind = $1 AND status <> 'purged'),
				ARRAY(
					SELECT id FROM nodes
					WHERE kind = $1 AND status <> 'purged'
					ORDER BY (status <> 'active'), id
					LIMIT $2
				)
		`, kind, planSample).Scan(&c.Nodes, &sample); err != nil {
			return nil, op.Fail(err)
		}
		if sample != nil {
			c.Sample = sample
		}
		out.Kinds[kind] = c
	}
	if len(req.PolicyClaims) > 0 {
		out.PolicyClaims = map[string]KindCount{}
		for _, claim := range req.PolicyClaims {
			c := KindCount{Sample: []string{}}
			var sample []string
			if err := tx.QueryRow(ctx, `
				SELECT
					(SELECT count(*) FROM root_security_policies rsp
					 JOIN nodes n ON n.id = rsp.root_id
					 WHERE n.status <> 'purged' AND jsonb_exists(rsp.required_idp_claims, $1)),
					ARRAY(
						SELECT rsp.root_id FROM root_security_policies rsp
						JOIN nodes n ON n.id = rsp.root_id
						WHERE n.status <> 'purged' AND jsonb_exists(rsp.required_idp_claims, $1)
						ORDER BY (n.status <> 'active'), rsp.root_id
						LIMIT $2
					)
			`, claim, planSample).Scan(&c.Nodes, &sample); err != nil {
				return nil, op.Fail(err)
			}
			if sample != nil {
				c.Sample = sample
			}
			out.PolicyClaims[claim] = c
		}
	}
	op.OK("ok")
	return out, nil
}

// MountInternal serves plan counts on the internal port.
func (h *Handler) MountInternal(r fiber.Router) {
	r.Post("/plan", h.PlanCounts)
}

func (h *Handler) PlanCounts(c fiber.Ctx) error {
	var req PlanRequest
	if err := httpx.InternalBody(c, &req); err != nil {
		return err
	}
	out, err := h.store.PlanCounts(c.Context(), req)
	if err != nil {
		return httpx.MapDB(c.Context(), err, "failed to count plan", httpx.DBErr{})
	}
	return c.JSON(out)
}
