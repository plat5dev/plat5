package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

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

// Change is one top-level change line in a Plan.
type Change struct {
	Op      PlanOp        `json:"op"`
	What    PlanWhat      `json:"what"`
	Name    string        `json:"name"`
	Before  any           `json:"before,omitempty"`
	After   any           `json:"after,omitempty"`
	Routes  []RouteChange `json:"routes,omitempty"`
	Blocked *Blocked      `json:"blocked,omitempty"`
}

// RouteChange is one expanded route diff inside a service Change.
type RouteChange struct {
	Op     PlanOp `json:"op"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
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
type Plan struct {
	Revision int64    `json:"revision"`
	Summary  Summary  `json:"summary"`
	Changes  []Change `json:"changes"`
}

// IsEmpty reports whether the plan contains no changes.
func (p *Plan) IsEmpty() bool {
	return len(p.Changes) == 0
}

// Expect is the optimistic-concurrency precondition submitted with `POST /apply`.
type Expect struct {
	Revision int64 `json:"revision"`
}

// KindCount holds live/deleted node counts returned by `identity` `POST /internal/plan`.
type KindCount struct {
	Nodes  uint64   `json:"nodes"`
	Sample []string `json:"sample"`
}

// CountsRequest lists kinds whose node counts must be checked before applying.
type CountsRequest struct {
	Kinds []string `json:"kinds"`
}

// CountsResponse maps kind name -> KindCount.
type CountsResponse struct {
	Kinds map[string]KindCount `json:"kinds"`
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
	Fields       []FieldError
	Precondition string
	Expected     int64
	Actual       int64
	Message      string
}

func (e *RefusedError) Error() string {
	switch e.Kind {
	case RefusedInvalid:
		return joinFieldErrors(e.Fields)
	case RefusedStale:
		return fmt.Sprintf("stale %s: expected %d, actual %d", e.Precondition, e.Expected, e.Actual)
	case RefusedCountsUnavailable:
		return e.Message
	default:
		return "plan refused"
	}
}

const kindNotEmpty = "kind_not_empty"

// MissingExpectError returns the canonical 422 error when `expect` is omitted on apply.
func MissingExpectError() FieldError {
	return FieldError{
		Path:    "expect",
		Message: "required: the revision the plan was made against (0 for the first apply)",
	}
}

// MakePlan computes the dry-run plan between current (nil before first apply) and next.
func MakePlan(ctx context.Context, revision int64, current, next *Served, counts CountsProvider, requestID string) (*Plan, *RefusedError) {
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

	var countResp CountsResponse
	if len(needCountsSet) > 0 {
		req := CountsRequest{Kinds: sortedMapKeys(needCountsSet)}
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
					Reason: kindNotEmpty,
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
	for _, name := range sortedMapKeys(newSettings) {
		val := newSettings[name]
		oldVal, exists := oldSettings[name]
		switch {
		case exists && jsonEqual(oldVal, val):
		case exists && current != nil:
			changes = append(changes, makeLine(OpChange, WhatSetting, name, oldVal, val))
		default:
			changes = append(changes, makeLine(OpAdd, WhatSetting, name, nil, val))
		}
	}
	if current != nil {
		for _, name := range sortedMapKeys(oldSettings) {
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
	for _, name := range sortedMapKeys(newServices) {
		svc := newServices[name]
		oldSvc, exists := oldServices[name]
		if !exists {
			c := makeLine(OpAdd, WhatService, name, nil, ownFields(svc))
			c.Routes = diffRoutes(nil, svc)
			changes = append(changes, c)
			continue
		}
		routes := diffRoutes(oldSvc, svc)
		beforeOwn, afterOwn := ownFields(oldSvc), ownFields(svc)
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
	for _, name := range sortedMapKeys(oldServices) {
		if _, exists := newServices[name]; !exists {
			oldSvc := oldServices[name]
			c := makeLine(OpRemove, WhatService, name, ownFields(oldSvc), nil)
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
	return &Plan{
		Revision: revision,
		Summary:  summarizeChanges(changes),
		Changes:  changes,
	}, nil
}

// ApplyPlan validates expect.revision, computes the plan, and refuses blocked changes.
func ApplyPlan(ctx context.Context, revision int64, current, next *Served, expect *Expect, counts CountsProvider, requestID string) (*Plan, *RefusedError) {
	if expect == nil {
		return nil, &RefusedError{
			Kind:   RefusedInvalid,
			Fields: []FieldError{MissingExpectError()},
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
	plan, refused := MakePlan(ctx, revision, current, next, counts, requestID)
	if refused != nil {
		return nil, refused
	}
	var blocked []FieldError
	for _, c := range plan.Changes {
		if c.Blocked == nil {
			continue
		}
		var path, what string
		if c.Op == OpRemove {
			path = fmt.Sprintf("kinds.%s", c.Name)
			what = "nodes, live or deleted; delete them first and wait for the purge"
		} else {
			path = fmt.Sprintf("kinds.%s.parent", c.Name)
			what = "nodes, live or deleted; a kind changes parent only while it has none"
		}
		blocked = append(blocked, FieldError{
			Path: path,
			Message: fmt.Sprintf(
				"blocked (%s): %s has %d %s, such as %s",
				c.Blocked.Reason, c.Name, c.Blocked.InTheWay.Nodes, what,
				strings.Join(c.Blocked.InTheWay.Sample, ", "),
			),
		})
	}
	if len(blocked) > 0 {
		return nil, &RefusedError{
			Kind:   RefusedInvalid,
			Fields: blocked,
		}
	}
	return plan, nil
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

func sortedStringSliceAny(body map[string]any, key string) []any {
	raw, _ := body[key].([]any)
	strs := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			strs = append(strs, s)
		}
	}
	sort.Strings(strs)
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

func extractSettings(s *Served) map[string]any {
	customRoles := s.Identity["custom_roles"]
	if customRoles == nil {
		customRoles = false
	}
	out := map[string]any{
		"deletion_grace": s.Identity["deletion_grace"],
		"reserved_slugs": sortedStringSliceAny(s.Identity, "reserved_slugs"),
		"policy_claims":  sortedStringSliceAny(s.Identity, "policy_claims"),
		"defaults":       s.Gateway["defaults"],
		"custom_roles":   customRoles,
	}
	if cr, ok := s.Identity["creator_role"]; ok && cr != nil {
		out["creator_role"] = cr
	}
	return out
}

func defaultSettings() map[string]any {
	return map[string]any{
		"deletion_grace": DefaultDeletionGrace,
		"reserved_slugs": []any{},
		"policy_claims":  []any{},
		"defaults":       map[string]any{"rate_limit": []any{}},
		"custom_roles":   false,
	}
}

func ownFields(svc any) map[string]any {
	m, _ := svc.(map[string]any)
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != "routes" {
			out[k] = v
		}
	}
	return out
}

func makeLine(op PlanOp, what PlanWhat, name string, before, after any) Change {
	if before != nil && after != nil {
		before, after = diffValues(before, after)
	}
	return Change{
		Op:     op,
		What:   what,
		Name:   name,
		Before: before,
		After:  after,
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
	for _, name := range sortedMapKeys(next) {
		nv := next[name]
		ov, exists := old[name]
		if !exists {
			out = append(out, makeLine(OpAdd, what, name, nil, nv))
		} else if !jsonEqual(ov, nv) {
			out = append(out, makeLine(OpChange, what, name, ov, nv))
		}
	}
	for _, name := range sortedMapKeys(old) {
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
			out[rKey{path: path, verbOrder: VerbOrder(method), method: method}] = rest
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
			out = append(out, RouteChange{Op: OpAdd, Method: k.method, Path: k.path, After: nv})
		case hadOld && !hasNew:
			out = append(out, RouteChange{Op: OpRemove, Method: k.method, Path: k.path, Before: ov})
		case !jsonEqual(ov, nv):
			b, a := diffValues(ov, nv)
			out = append(out, RouteChange{Op: OpChange, Method: k.method, Path: k.path, Before: b, After: a})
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
