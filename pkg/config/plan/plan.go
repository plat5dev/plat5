// Package plan computes deployment plans, enforces apply preconditions, and
// defines the shared control-plane plan/revision DTOs used by control-plane and cli.
package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/plat5dev/plat5/pkg/config"
)

// PlanOp is the change operation in a plan line.
type PlanOp string

const (
	OpAdd    PlanOp = "add"
	OpChange PlanOp = "change"
	OpRemove PlanOp = "remove"
)

// PlanWhat classifies what a plan line changes (and defines plan sort order).
type PlanWhat string

const (
	WhatKind       PlanWhat = "kind"
	WhatSetting    PlanWhat = "setting"
	WhatRole       PlanWhat = "role"
	WhatAuthorizer PlanWhat = "authorizer"
	WhatRateLimit  PlanWhat = "rate_limit"
	WhatService    PlanWhat = "service"
)

func whatOrder(w PlanWhat) int {
	switch w {
	case WhatKind:
		return 0
	case WhatSetting:
		return 1
	case WhatRole:
		return 2
	case WhatAuthorizer:
		return 3
	case WhatRateLimit:
		return 4
	case WhatService:
		return 5
	default:
		return 6
	}
}

// Change is one top-level change line in a Plan. Before and After hold only the
// fields that differ as canonical JSON.
type Change struct {
	Op          PlanOp          `json:"op"`
	What        PlanWhat        `json:"what"`
	Name        string          `json:"name"`
	Before      json.RawMessage `json:"before,omitempty"`
	After       json.RawMessage `json:"after,omitempty"`
	Routes      []RouteChange   `json:"routes,omitempty"`
	Blocked     *Blocked        `json:"blocked,omitempty"`
	Destructive bool            `json:"destructive,omitempty"`
	Warning     string          `json:"warning,omitempty"`
}

// Warning is a high-severity operational notice attached to a Plan.
type Warning struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// RouteChange is one expanded route diff inside a service Change.
type RouteChange struct {
	Op     PlanOp          `json:"op"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}

// Blocked reports why a kind change cannot be applied.
type Blocked struct {
	Reason   string   `json:"reason"`
	InTheWay InTheWay `json:"in_the_way"`
}

// InTheWay holds the count and sample IDs of nodes blocking a kind change.
type InTheWay struct {
	Nodes  uint64   `json:"nodes"`
	Sample []string `json:"sample"`
}

// Summary counts plan changes by category; blocked changes count only in Blocked.
type Summary struct {
	Add     uint64 `json:"add"`
	Change  uint64 `json:"change"`
	Remove  uint64 `json:"remove"`
	Blocked uint64 `json:"blocked"`
}

// Plan is the full diff between the current served revision and a candidate config.
// Services is populated on `POST /apply?dry_run=true` with the expanded gateway services.
type Plan struct {
	Revision int64                             `json:"revision"`
	Summary  Summary                           `json:"summary"`
	Changes  []Change                          `json:"changes"`
	Warnings []Warning                         `json:"warnings,omitempty"`
	Services map[string]config.ExpandedService `json:"services,omitempty"`
}

// IsEmpty reports whether the plan contains no changes.
func (p *Plan) IsEmpty() bool {
	return len(p.Changes) == 0
}

// Applied is the response body of a non-dry-run `POST /apply`.
type Applied struct {
	Revision int64   `json:"revision"`
	Summary  Summary `json:"summary"`
}

// Expect is the optimistic-concurrency precondition submitted with `POST /apply`.
type Expect struct {
	Revision int64 `json:"revision"`
}

// RevisionActor is the cryptographically verified caller stored with a revision.
type RevisionActor struct {
	Type       string `json:"type"`
	Issuer     string `json:"issuer,omitempty"`
	IssuerName string `json:"issuer_name,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// ChangeMetadata is optional caller-supplied context stored alongside a revision.
type ChangeMetadata struct {
	Reason string `json:"reason,omitempty"`
	Ref    string `json:"ref,omitempty"`
}

// IsEmpty reports whether both Reason and Ref are empty.
func (m ChangeMetadata) IsEmpty() bool {
	return m.Reason == "" && m.Ref == ""
}

// Revision is one stored config revision returned by `GET /config`,
// `GET /revisions`, and `GET /revisions/{rev}`.
type Revision struct {
	Revision  int64           `json:"revision"`
	Config    json.RawMessage `json:"config,omitempty"`
	Summary   json.RawMessage `json:"summary,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	Actor     *RevisionActor  `json:"actor,omitempty"`
	Metadata  *ChangeMetadata `json:"metadata,omitempty"`
}

// KindCount holds live/deleted node counts returned by `identity` `POST /internal/plan`.
type KindCount struct {
	Nodes  uint64   `json:"nodes"`
	Sample []string `json:"sample"`
}

// CountsRequest lists kinds and removed policy_claims whose live references
// must be checked before applying.
type CountsRequest struct {
	Kinds        []string `json:"kinds,omitempty"`
	PolicyClaims []string `json:"policy_claims,omitempty"`
}

// CountsResponse maps kind name -> KindCount and removed policy_claim -> KindCount.
type CountsResponse struct {
	Kinds        map[string]KindCount `json:"kinds"`
	PolicyClaims map[string]KindCount `json:"policy_claims,omitempty"`
}

// CountsProvider queries identity for node counts blocking kind removals/moves.
type CountsProvider interface {
	PlanCounts(ctx context.Context, req CountsRequest, requestID string) (CountsResponse, error)
}

// NoCounts returns zero counts for all kinds (useful for offline plans & tests).
type NoCounts struct{}

func (NoCounts) PlanCounts(context.Context, CountsRequest, string) (CountsResponse, error) {
	return CountsResponse{Kinds: map[string]KindCount{}}, nil
}

// RefusedKind categorizes plan/apply refusal errors.
type RefusedKind int

const (
	RefusedInvalid RefusedKind = iota
	RefusedStale
	RefusedCountsUnavailable
)

// RefusedError is returned by ApplyPlan / MakePlan when a plan cannot proceed.
type RefusedError struct {
	Kind         RefusedKind
	Fields       []config.FieldError
	Precondition string
	Expected     int64
	Actual       int64
	Message      string
}

func (e *RefusedError) Error() string {
	switch e.Kind {
	case RefusedInvalid:
		return config.JoinFieldErrors(e.Fields)
	case RefusedStale:
		return fmt.Sprintf("stale %s: expected %d, actual %d", e.Precondition, e.Expected, e.Actual)
	case RefusedCountsUnavailable:
		return e.Message
	default:
		return "plan refused"
	}
}

const (
	// ReasonKindNotEmpty blocks removing or reparenting a kind with live/deleted nodes.
	ReasonKindNotEmpty = "kind_not_empty"
	// ReasonPolicyClaimInUse blocks removing policy_claims still referenced by root security policies.
	ReasonPolicyClaimInUse = "policy_claim_in_use"

	// WarningPolicyClaimsRemoved warns when logical claims are removed from policy_claims.
	WarningPolicyClaimsRemoved = "policy_claims_removed"
	// WarningPermissionSeparatorChange warns when permission_separator changes between revisions.
	WarningPermissionSeparatorChange = "permission_separator_change"
	// WarningAuthzModeSwitch warns when authz_mode changes between revisions.
	WarningAuthzModeSwitch = "authz_mode_switch"
)

// MissingExpectError returns the canonical 422 error when `expect` is omitted on apply.
func MissingExpectError() config.FieldError {
	return config.FieldError{
		Path:    "expect",
		Message: "required: the revision the plan was made against (0 for the first apply)",
	}
}

// MakePlan computes the dry-run plan between current (nil before first apply) and next.
// Returns a *RefusedError (wrapped as error) if node counts cannot be queried.
func MakePlan(ctx context.Context, revision int64, current, next *config.Served, counts CountsProvider, requestID string) (*Plan, error) {
	if counts == nil {
		counts = NoCounts{}
	}
	var oldKinds map[string]any
	if current != nil {
		oldKinds = namedMap(current.Gateway, "kinds")
	} else {
		oldKinds = map[string]any{}
	}
	newKinds := namedMap(next.Gateway, "kinds")

	parentOf := func(v any) string {
		m, _ := v.(map[string]any)
		p, _ := m["parent"].(string)
		return p
	}

	needCountsSet := map[string]bool{}
	moved := map[string]bool{}
	for k := range oldKinds {
		if _, exists := newKinds[k]; !exists {
			needCountsSet[k] = true
		}
	}
	for k, nv := range newKinds {
		if ov, exists := oldKinds[k]; exists && parentOf(ov) != parentOf(nv) {
			moved[k] = true
			needCountsSet[k] = true
		}
	}

	var removedPolicyClaims []string
	if current != nil {
		oldClaims := extractStringSlice(current.Identity, "policy_claims")
		newClaimSet := make(map[string]bool)
		for _, cl := range extractStringSlice(next.Identity, "policy_claims") {
			newClaimSet[cl] = true
		}
		for _, cl := range oldClaims {
			if !newClaimSet[cl] {
				removedPolicyClaims = append(removedPolicyClaims, cl)
			}
		}
		sort.Strings(removedPolicyClaims)
	}

	var countResp CountsResponse
	if len(needCountsSet) > 0 || len(removedPolicyClaims) > 0 {
		req := CountsRequest{
			Kinds:        sortedKeys(needCountsSet),
			PolicyClaims: removedPolicyClaims,
		}
		resp, err := counts.PlanCounts(ctx, req, requestID)
		if err != nil {
			return nil, &RefusedError{
				Kind:    RefusedCountsUnavailable,
				Message: err.Error(),
			}
		}
		countResp = resp
	}

	var changes []Change
	var warnings []Warning
	for _, c := range diffMap(WhatKind, oldKinds, newKinds) {
		needsEmpty := c.Op == OpRemove || (c.Op == OpChange && moved[c.Name])
		if needsEmpty {
			kc := countResp.Kinds[c.Name]
			if kc.Nodes > 0 {
				sample := kc.Sample
				if sample == nil {
					sample = []string{}
				}
				c.Blocked = &Blocked{
					Reason: ReasonKindNotEmpty,
					InTheWay: InTheWay{
						Nodes:  kc.Nodes,
						Sample: sample,
					},
				}
			}
		}
		changes = append(changes, c)
	}

	// Settings.
	var oldSettings map[string]any
	if current != nil {
		oldSettings = extractSettings(current)
	} else {
		oldSettings = defaultSettings()
	}
	newSettings := extractSettings(next)
	for _, name := range sortedKeys(newSettings) {
		val := newSettings[name]
		oldVal, exists := oldSettings[name]
		switch {
		case exists && jsonEqual(oldVal, val):
		case exists && current != nil:
			c := makeLine(OpChange, WhatSetting, name, oldVal, val)
			switch name {
			case "policy_claims":
				if len(removedPolicyClaims) > 0 {
					var blockedClaims []string
					var blockedNodes uint64
					sampleSeen := map[string]bool{}
					var blockedSample []string
					for _, cl := range removedPolicyClaims {
						kc := countResp.PolicyClaims[cl]
						if kc.Nodes > 0 {
							blockedClaims = append(blockedClaims, cl)
							blockedNodes += kc.Nodes
							for _, id := range kc.Sample {
								if !sampleSeen[id] && len(blockedSample) < 5 {
									sampleSeen[id] = true
									blockedSample = append(blockedSample, id)
								}
							}
						}
					}
					c.Destructive = true
					if len(blockedClaims) > 0 {
						if blockedSample == nil {
							blockedSample = []string{}
						}
						c.Blocked = &Blocked{
							Reason: ReasonPolicyClaimInUse,
							InTheWay: InTheWay{
								Nodes:  blockedNodes,
								Sample: blockedSample,
							},
						}
						c.Warning = fmt.Sprintf(
							"removing policy_claims %s is blocked: %d root security policy reference(s) still require them; clear required_idp_claims on those roots first",
							strings.Join(blockedClaims, ", "), blockedNodes,
						)
					} else {
						c.Warning = fmt.Sprintf(
							"removing policy_claims %s stops gateway from forwarding those JWT claims and prevents roots from enforcing them in required_idp_claims",
							strings.Join(removedPolicyClaims, ", "),
						)
					}
					warnings = append(warnings, Warning{
						Code:    WarningPolicyClaimsRemoved,
						Path:    "policy_claims",
						Message: c.Warning,
					})
				}
			case "permission_separator":
				oldSep, _ := oldVal.(string)
				newSep, _ := val.(string)
				c.Destructive = true
				c.Warning = fmt.Sprintf(
					"changing permission_separator from %q to %q rewrites built-in route permissions and breaks existing role definitions, custom roles, scoped API keys, and external authorizer policies that still use %q",
					oldSep, newSep, oldSep,
				)
				warnings = append(warnings, Warning{
					Code:    WarningPermissionSeparatorChange,
					Path:    "permission_separator",
					Message: c.Warning,
				})
			case "authz_mode":
				oldMode, _ := oldVal.(string)
				newMode, _ := val.(string)
				c.Destructive = true
				c.Warning = authzModeSwitchWarning(oldMode, newMode)
				warnings = append(warnings, Warning{
					Code:    WarningAuthzModeSwitch,
					Path:    "authz_mode",
					Message: c.Warning,
				})
			}
			changes = append(changes, c)
		default:
			changes = append(changes, makeLine(OpAdd, WhatSetting, name, nil, val))
		}
	}
	if current != nil {
		for _, name := range sortedKeys(oldSettings) {
			if _, exists := newSettings[name]; !exists {
				changes = append(changes, makeLine(OpRemove, WhatSetting, name, oldSettings[name], nil))
			}
		}
	}

	// Roles.
	var oldRoles map[string]any
	if current != nil {
		oldRoles = namedMap(current.Identity, "roles")
	} else {
		oldRoles = map[string]any{}
	}
	changes = append(changes, diffMap(WhatRole, oldRoles, namedMap(next.Identity, "roles"))...)

	// Authorizer.
	var oldAuthz any
	if current != nil {
		oldAuthz = current.Gateway["authorizer"]
	}
	newAuthz := next.Gateway["authorizer"]
	switch {
	case oldAuthz == nil && newAuthz != nil:
		changes = append(changes, makeLine(OpAdd, WhatAuthorizer, "authorizer", nil, newAuthz))
	case oldAuthz != nil && newAuthz == nil:
		changes = append(changes, makeLine(OpRemove, WhatAuthorizer, "authorizer", oldAuthz, nil))
	case oldAuthz != nil && newAuthz != nil && !jsonEqual(oldAuthz, newAuthz):
		changes = append(changes, makeLine(OpChange, WhatAuthorizer, "authorizer", oldAuthz, newAuthz))
	}

	// Rate limits.
	var oldRL map[string]any
	if current != nil {
		oldRL = namedMap(current.Gateway, "rate_limits")
	} else {
		oldRL = map[string]any{}
	}
	changes = append(changes, diffMap(WhatRateLimit, oldRL, namedMap(next.Gateway, "rate_limits"))...)

	// Services.
	var oldServices map[string]any
	if current != nil {
		oldServices = namedMap(current.Gateway, "services")
	} else {
		oldServices = map[string]any{}
	}
	newServices := namedMap(next.Gateway, "services")
	for _, name := range sortedKeys(newServices) {
		svc := newServices[name]
		oldSvc, exists := oldServices[name]
		if !exists {
			c := makeLine(OpAdd, WhatService, name, nil, ownFields(next, name, svc))
			c.Routes = diffRoutes(nil, svc)
			changes = append(changes, c)
			continue
		}
		routes := diffRoutes(oldSvc, svc)
		beforeOwn, afterOwn := ownFields(current, name, oldSvc), ownFields(next, name, svc)
		if jsonEqual(beforeOwn, afterOwn) && len(routes) == 0 {
			continue
		}
		var c Change
		if jsonEqual(beforeOwn, afterOwn) {
			c = makeLine(OpChange, WhatService, name, nil, nil)
		} else {
			c = makeLine(OpChange, WhatService, name, beforeOwn, afterOwn)
		}
		c.Routes = routes
		changes = append(changes, c)
	}
	for _, name := range sortedKeys(oldServices) {
		if _, exists := newServices[name]; !exists {
			oldSvc := oldServices[name]
			c := makeLine(OpRemove, WhatService, name, ownFields(current, name, oldSvc), nil)
			c.Routes = diffRoutes(oldSvc, nil)
			changes = append(changes, c)
		}
	}

	sort.Slice(changes, func(i, j int) bool {
		wi, wj := whatOrder(changes[i].What), whatOrder(changes[j].What)
		if wi != wj {
			return wi < wj
		}
		return changes[i].Name < changes[j].Name
	})
	if changes == nil {
		changes = []Change{}
	}
	if len(warnings) > 0 {
		sort.Slice(warnings, func(i, j int) bool {
			if warnings[i].Path != warnings[j].Path {
				return warnings[i].Path < warnings[j].Path
			}
			return warnings[i].Code < warnings[j].Code
		})
	}
	return &Plan{
		Revision: revision,
		Summary:  summarizeChanges(changes),
		Changes:  changes,
		Warnings: warnings,
	}, nil
}

// ApplyPlan validates expect.revision, computes the plan, and refuses blocked changes.
// Returns a *RefusedError (as error) on refusal.
func ApplyPlan(ctx context.Context, revision int64, current, next *config.Served, expect *Expect, counts CountsProvider, requestID string) (*Plan, error) {
	if expect == nil {
		return nil, &RefusedError{
			Kind:   RefusedInvalid,
			Fields: []config.FieldError{MissingExpectError()},
		}
	}
	if expect.Revision != revision {
		return nil, &RefusedError{
			Kind:         RefusedStale,
			Precondition: "revision",
			Expected:     expect.Revision,
			Actual:       revision,
		}
	}
	p, err := MakePlan(ctx, revision, current, next, counts, requestID)
	if err != nil {
		return nil, err
	}
	var blocked []config.FieldError
	for _, c := range p.Changes {
		if c.Blocked == nil {
			continue
		}
		switch c.Blocked.Reason {
		case ReasonPolicyClaimInUse:
			msg := fmt.Sprintf(
				"blocked (%s): removed policy_claims are still referenced by %d root security policy reference(s)",
				c.Blocked.Reason, c.Blocked.InTheWay.Nodes,
			)
			if len(c.Blocked.InTheWay.Sample) > 0 {
				msg += ", such as " + strings.Join(c.Blocked.InTheWay.Sample, ", ")
			}
			msg += "; remove those claim rules from root security policies first"
			blocked = append(blocked, config.FieldError{
				Path:    "policy_claims",
				Message: msg,
			})
		default:
			var path, what string
			if c.Op == OpRemove {
				path = fmt.Sprintf("kinds.%s", c.Name)
				what = "nodes, live or deleted; delete them first and wait for the purge"
			} else {
				path = fmt.Sprintf("kinds.%s.parent", c.Name)
				what = "nodes, live or deleted; a kind changes parent only while it has none"
			}
			msg := fmt.Sprintf("blocked (%s): %s has %d %s", c.Blocked.Reason, c.Name, c.Blocked.InTheWay.Nodes, what)
			if len(c.Blocked.InTheWay.Sample) > 0 {
				msg += ", such as " + strings.Join(c.Blocked.InTheWay.Sample, ", ")
			}
			blocked = append(blocked, config.FieldError{
				Path:    path,
				Message: msg,
			})
		}
	}
	if len(blocked) > 0 {
		return nil, &RefusedError{
			Kind:   RefusedInvalid,
			Fields: blocked,
		}
	}
	return p, nil
}

func namedMap(body map[string]any, key string) map[string]any {
	if body == nil {
		return map[string]any{}
	}
	m, ok := body[key].(map[string]any)
	if !ok || m == nil {
		return map[string]any{}
	}
	return m
}

func extractStringSlice(body map[string]any, key string) []string {
	if body == nil {
		return nil
	}
	raw, _ := body[key].([]any)
	strs := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			strs = append(strs, s)
		}
	}
	sort.Strings(strs)
	return strs
}

func sortedStringSliceAny(body map[string]any, key string) []any {
	strs := extractStringSlice(body, key)
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

func authzModeOf(s *config.Served) string {
	if s == nil {
		return config.AuthzModeRBAC
	}
	if m, ok := s.Gateway["authz_mode"].(string); ok && m != "" {
		return m
	}
	if m, ok := s.Identity["authz_mode"].(string); ok && m != "" {
		return m
	}
	if s.Gateway["authorizer"] == nil && s.Identity["authorizer"] == nil {
		return config.AuthzModeRBAC
	}
	if len(namedMap(s.Identity, "roles")) > 0 {
		return config.AuthzModeExternalWithRoles
	}
	return config.AuthzModeExternal
}

func authzModeSwitchWarning(oldMode, newMode string) string {
	switch oldMode + "->" + newMode {
	case config.AuthzModeRBAC + "->" + config.AuthzModeExternalWithRoles:
		return `switching authz_mode from "rbac" to "external_with_roles" delegates authorization decisions to the external AuthZEN PDP (requiring AUTHORIZER_URL on gateway and identity); predefined role bindings are preserved and forwarded as subject roles, while built-in RBAC permission checks and custom roles/permissions endpoints are disabled`
	case config.AuthzModeRBAC + "->" + config.AuthzModeExternal:
		return `switching authz_mode from "rbac" to "external" delegates all authorization decisions to the external AuthZEN PDP (requiring AUTHORIZER_URL on gateway and identity) and disables Plat5-managed roles, bindings, groups, and custom roles endpoints; existing bindings and custom roles in Postgres are no longer evaluated`
	case config.AuthzModeExternalWithRoles + "->" + config.AuthzModeRBAC:
		return `switching authz_mode from "external_with_roles" to "rbac" disables external AuthZEN PDP enforcement and evaluates authorization locally using Plat5 RBAC role permissions; ensure every existing role binding maps to a role with the intended permissions`
	case config.AuthzModeExternalWithRoles + "->" + config.AuthzModeExternal:
		return `switching authz_mode from "external_with_roles" to "external" stops forwarding Plat5 role bindings to the external AuthZEN PDP and disables Plat5-managed roles, bindings, and groups endpoints; ensure the external PDP no longer relies on Plat5 role properties`
	case config.AuthzModeExternal + "->" + config.AuthzModeExternalWithRoles:
		return `switching authz_mode from "external" to "external_with_roles" enables Plat5-managed roles, bindings, and groups forwarded to the external AuthZEN PDP; existing nodes without bindings will have empty role sets until bindings are created`
	case config.AuthzModeExternal + "->" + config.AuthzModeRBAC:
		return `switching authz_mode from "external" to "rbac" disables external AuthZEN PDP enforcement and switches to local Plat5 RBAC; existing nodes and members without Plat5 role bindings will lose access until bindings are created`
	default:
		return fmt.Sprintf("switching authz_mode from %q to %q changes deployment authorization enforcement semantics", oldMode, newMode)
	}
}

func normalizeDefaults(raw any) map[string]any {
	m, _ := raw.(map[string]any)
	rl, ok := m["rate_limit"]
	if !ok || rl == nil {
		rl = []any{}
	}
	timeouts, ok := m["timeouts"].(map[string]any)
	if !ok || timeouts == nil {
		timeouts = map[string]any{
			"connect": config.DefaultConnectTimeout,
			"read":    config.DefaultReadTimeout,
		}
	}
	maxBody, ok := m["max_body_bytes"]
	if !ok || maxBody == nil {
		maxBody = config.DefaultMaxBodyBytes
	}
	return map[string]any{
		"rate_limit":     rl,
		"timeouts":       timeouts,
		"max_body_bytes": maxBody,
	}
}

func extractSettings(s *config.Served) map[string]any {
	customRoles := s.Identity["custom_roles"]
	if customRoles == nil {
		customRoles = false
	}
	permSep, _ := s.Identity["permission_separator"].(string)
	if permSep == "" {
		permSep = config.DefaultPermissionSeparator
	}
	out := map[string]any{
		"authz_mode":           authzModeOf(s),
		"deletion_grace":       s.Identity["deletion_grace"],
		"permission_separator": permSep,
		"reserved_slugs":       sortedStringSliceAny(s.Identity, "reserved_slugs"),
		"policy_claims":        sortedStringSliceAny(s.Identity, "policy_claims"),
		"defaults":             normalizeDefaults(s.Gateway["defaults"]),
		"custom_roles":         customRoles,
	}
	if cr, ok := s.Identity["creator_role"]; ok && cr != nil {
		out["creator_role"] = cr
	}
	return out
}

func defaultSettings() map[string]any {
	return map[string]any{
		"authz_mode":           config.AuthzModeRBAC,
		"deletion_grace":       config.DefaultDeletionGrace,
		"permission_separator": config.DefaultPermissionSeparator,
		"reserved_slugs":       []any{},
		"policy_claims":        []any{},
		"defaults":             normalizeDefaults(nil),
		"custom_roles":         false,
	}
}

func serviceIsBuiltin(s *config.Served, name string) bool {
	if s == nil {
		return false
	}
	svcs := namedMap(s.Services, "services")
	entry, _ := svcs[name].(map[string]any)
	b, _ := entry["builtin"].(bool)
	return b
}

func ownFields(s *config.Served, name string, svc any) map[string]any {
	m, _ := svc.(map[string]any)
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		if k != "routes" {
			out[k] = v
		}
	}
	if serviceIsBuiltin(s, name) {
		out["builtin"] = true
	}
	return out
}

func marshalRaw(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return json.RawMessage(b)
}

func makeLine(op PlanOp, what PlanWhat, name string, before, after any) Change {
	if before != nil && after != nil {
		before, after = diffValues(before, after)
	}
	return Change{
		Op:     op,
		What:   what,
		Name:   name,
		Before: marshalRaw(before),
		After:  marshalRaw(after),
	}
}

func diffValues(before, after any) (any, any) {
	bm, bok := before.(map[string]any)
	am, aok := after.(map[string]any)
	if !bok || !aok {
		return before, after
	}
	side := func(this, other map[string]any) any {
		m := map[string]any{}
		for k, v := range this {
			ov, exists := other[k]
			if !exists || !jsonEqual(v, ov) {
				m[k] = v
			}
		}
		if len(m) == 0 {
			return nil
		}
		return m
	}
	return side(bm, am), side(am, bm)
}

func diffMap(what PlanWhat, old, next map[string]any) []Change {
	var out []Change
	for _, name := range sortedKeys(next) {
		nv := next[name]
		ov, exists := old[name]
		if !exists {
			out = append(out, makeLine(OpAdd, what, name, nil, nv))
		} else if !jsonEqual(ov, nv) {
			out = append(out, makeLine(OpChange, what, name, ov, nv))
		}
	}
	for _, name := range sortedKeys(old) {
		if _, exists := next[name]; !exists {
			out = append(out, makeLine(OpRemove, what, name, old[name], nil))
		}
	}
	return out
}

func diffRoutes(oldSvc, newSvc any) []RouteChange {
	type rKey struct {
		path      string
		verbOrder int
		method    string
	}
	extract := func(svc any) map[rKey]map[string]any {
		out := map[rKey]map[string]any{}
		m, _ := svc.(map[string]any)
		if m == nil {
			return out
		}
		list, _ := m["routes"].([]any)
		for _, item := range list {
			rm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			path, _ := rm["path"].(string)
			method, _ := rm["method"].(string)
			rest := make(map[string]any, len(rm))
			for k, v := range rm {
				if k != "path" && k != "method" {
					rest[k] = v
				}
			}
			out[rKey{path: path, verbOrder: config.VerbOrder(method), method: method}] = rest
		}
		return out
	}
	oldRows := extract(oldSvc)
	newRows := extract(newSvc)

	keySet := map[rKey]bool{}
	for k := range oldRows {
		keySet[k] = true
	}
	for k := range newRows {
		keySet[k] = true
	}
	keys := make([]rKey, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		if keys[i].verbOrder != keys[j].verbOrder {
			return keys[i].verbOrder < keys[j].verbOrder
		}
		return keys[i].method < keys[j].method
	})

	var out []RouteChange
	for _, k := range keys {
		ov, hadOld := oldRows[k]
		nv, hasNew := newRows[k]
		switch {
		case !hadOld && hasNew:
			out = append(out, RouteChange{Op: OpAdd, Method: k.method, Path: k.path, After: marshalRaw(nv)})
		case hadOld && !hasNew:
			out = append(out, RouteChange{Op: OpRemove, Method: k.method, Path: k.path, Before: marshalRaw(ov)})
		case !jsonEqual(ov, nv):
			b, a := diffValues(ov, nv)
			out = append(out, RouteChange{Op: OpChange, Method: k.method, Path: k.path, Before: marshalRaw(b), After: marshalRaw(a)})
		}
	}
	return out
}

func summarizeChanges(changes []Change) Summary {
	var s Summary
	for _, c := range changes {
		if c.Blocked != nil {
			s.Blocked++
			continue
		}
		switch c.Op {
		case OpAdd:
			s.Add++
		case OpChange:
			s.Change++
		case OpRemove:
			s.Remove++
		}
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// jsonEqual compares two JSON-compatible values normalizing numeric types.
func jsonEqual(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	ba, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ba, bb)
}
