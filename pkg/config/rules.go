package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	maxPathLen      = 1024
	maxPathParams   = 32
	maxParamNameLen = 64
)

// Checked is the validated, pre-expanded result of Check, reused by ServedOf
// so route expansion and permission extraction happen once.
type Checked struct {
	Config               *Config
	Services             map[string]ExpandedService
	RoutePermissions     map[string]bool
	RoutePermissionRoots map[string]map[string]bool
}

type scopeKind struct {
	isKind   bool
	isUser   bool
	isPublic bool
	chain    []string
}

// ParseAndCheck validates a raw JSON-shaped flat config (schema + semantic rules)
// and returns the decoded Config and Checked expansion.
func ParseAndCheck(instance any) (*Checked, []FieldError, error) {
	norm, raw, err := NormalizeJSON(instance)
	if err != nil {
		return nil, []FieldError{{Message: err.Error()}}, nil
	}
	if _, ok := norm.(map[string]any); !ok {
		return nil, []FieldError{{Message: "the config must be an object"}}, nil
	}
	schemaErrs, err := ValidateConfigSchema(norm)
	if err != nil {
		return nil, nil, err
	}
	if len(schemaErrs) > 0 {
		return nil, schemaErrs, nil
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, []FieldError{{Message: err.Error()}}, nil
	}
	checked, ruleErrs := Check(&cfg)
	if len(ruleErrs) > 0 {
		return nil, ruleErrs, nil
	}
	return checked, nil, nil
}

// Check runs all semantic validation rules over a schema-valid Config and
// returns its pre-expanded Checked form.
func Check(c *Config) (*Checked, []FieldError) {
	var errs []FieldError
	checkKindsTree(c, &errs)
	treeOK := len(errs) == 0
	checkDurations(c, &errs)

	routesByService := map[string][]ExpandedRoute{}
	routePermissions := map[string]bool{}
	routePermRoots := map[string]map[string]bool{}
	builtins := map[string]bool{}

	addRoutePerm := func(perm, scope string) {
		routePermissions[perm] = true
		if rootKind := c.RootKindOf(scope); rootKind != "" {
			if routePermRoots[perm] == nil {
				routePermRoots[perm] = map[string]bool{}
			}
			routePermRoots[perm][rootKind] = true
		}
	}

	if treeOK {
		checkKindsExtras(c, &errs)
		checkPolicies(c, &errs)
		checkBuiltinConflicts(c, &errs)

		var valid []ExpandedRoute
		claimedByUser := map[routeShapeKey]bool{}
		for _, spec := range extractSpecs(c) {
			if checkSpec(c, spec, &errs) {
				if _, isKind := c.Kinds()[spec.scope]; isKind {
					for _, v := range spec.verbs {
						if v.permissions != nil && !v.permissions.value.AnyMember {
							for _, p := range v.permissions.value.Permissions {
								addRoutePerm(p, spec.scope)
							}
						}
					}
				}
				expanded := expandSpec(c, spec)
				for _, er := range expanded {
					claimedByUser[makeRouteShapeKey(er.Method, er.Path)] = true
				}
				valid = append(valid, expanded...)
				routesByService[spec.service] = append(routesByService[spec.service], expanded...)
			}
		}

		// Expand enabled built-in identity and audit services (automatic wrap precedence).
		if c.Identity != nil && c.Identity.Enabled {
			if _, conflict := c.Services[IdentityService]; !conflict {
				builtins[IdentityService] = true
				routes, _ := expandBuiltin(c, IdentityService, c.Identity, claimedByUser, &errs)
				for _, er := range routes {
					if _, isKind := c.Kinds()[er.Scope]; isKind && er.Permissions != nil && !er.Permissions.AnyMember {
						for _, p := range er.Permissions.Permissions {
							addRoutePerm(p, er.Scope)
						}
					}
				}
				valid = append(valid, routes...)
				routesByService[IdentityService] = routes
			}
		}
		if c.Audit != nil && c.Audit.Enabled {
			if _, conflict := c.Services[AuditService]; !conflict {
				builtins[AuditService] = true
				routes, _ := expandBuiltin(c, AuditService, c.Audit, claimedByUser, &errs)
				for _, er := range routes {
					if _, isKind := c.Kinds()[er.Scope]; isKind && er.Permissions != nil && !er.Permissions.AnyMember {
						for _, p := range er.Permissions.Permissions {
							addRoutePerm(p, er.Scope)
						}
					}
				}
				valid = append(valid, routes...)
				routesByService[AuditService] = routes
			}
		}

		checkShapes(valid, &errs)
		checkRouteChecks(valid, &errs)
		checkAuthzMode(c, &errs)
	}

	if len(errs) == 0 {
		return &Checked{
			Config:               c,
			Services:             assembleServices(c, routesByService, builtins),
			RoutePermissions:     routePermissions,
			RoutePermissionRoots: routePermRoots,
		}, nil
	}

	// Deduplicate preserving first-seen order and cap at maxErrors.
	seen := make(map[string]bool, len(errs))
	dedup := make([]FieldError, 0, len(errs))
	for _, e := range errs {
		key := e.Path + "\x00" + e.Message
		if !seen[key] {
			seen[key] = true
			dedup = append(dedup, e)
			if len(dedup) >= maxErrors {
				break
			}
		}
	}
	return nil, dedup
}

func checkDurationField(raw, at string, errs *[]FieldError) {
	if raw == "" {
		return
	}
	if _, ok := ParseDurationSecs(raw); !ok {
		*errs = append(*errs, FieldError{
			Path:    at,
			Message: fmt.Sprintf("%q exceeds the maximum duration (36500d)", raw),
		})
	}
}

func checkDurations(c *Config, errs *[]FieldError) {
	if c.Tenancy != nil {
		checkDurationField(c.EffectiveDeletionGrace(), "tenancy.deletion_grace", errs)
	}
	checkDurationField(c.Defaults.Timeouts.Connect, "defaults.timeouts.connect", errs)
	checkDurationField(c.Defaults.Timeouts.Read, "defaults.timeouts.read", errs)

	rlNames := sortedMapKeys(c.RateLimits)
	for _, name := range rlNames {
		p := c.RateLimits[name]
		checkDurationField(p.Window, fmt.Sprintf("rate_limits.%s.window", name), errs)
		for _, tier := range sortedMapKeys(p.Tiers) {
			checkDurationField(p.Tiers[tier].Window, fmt.Sprintf("rate_limits.%s.tiers.%s.window", name, tier), errs)
		}
	}
	for _, name := range sortedMapKeys(c.Services) {
		svc := c.Services[name]
		checkDurationField(svc.Timeouts.Connect, fmt.Sprintf("services.%s.timeouts.connect", name), errs)
		checkDurationField(svc.Timeouts.Read, fmt.Sprintf("services.%s.timeouts.read", name), errs)
	}
	if c.Identity != nil && c.Identity.Enabled {
		checkDurationField(c.Identity.Timeouts.Connect, "identity.timeouts.connect", errs)
		checkDurationField(c.Identity.Timeouts.Read, "identity.timeouts.read", errs)
	}
	if c.Audit != nil && c.Audit.Enabled {
		checkDurationField(c.Audit.Timeouts.Connect, "audit.timeouts.connect", errs)
		checkDurationField(c.Audit.Timeouts.Read, "audit.timeouts.read", errs)
	}
}

func checkKindsTree(c *Config, errs *[]FieldError) {
	kinds := c.Kinds()
	if len(kinds) == 0 {
		return
	}
	names := sortedMapKeys(kinds)
	for _, name := range names {
		k := kinds[name]
		if k.Parent != "" {
			if _, ok := kinds[k.Parent]; !ok {
				*errs = append(*errs, FieldError{
					Path:    fmt.Sprintf("tenancy.kinds.%s.parent", name),
					Message: fmt.Sprintf("%q is not a kind", k.Parent),
				})
			}
		}
		if k.Param() != name {
			*errs = append(*errs, FieldError{
				Path:    fmt.Sprintf("tenancy.kinds.%s.path", name),
				Message: fmt.Sprintf("the param is the kind's name: %s/{%s}", k.Collection(), name),
			})
		}
	}

	reported := map[string]bool{}
	for _, name := range names {
		cycle := []string{name}
		at := name
		for {
			parent := kinds[at].Parent
			if parent == "" {
				break
			}
			if parent == name {
				cycle = append(cycle, parent)
				first := cycle[0]
				for _, node := range cycle[:len(cycle)-1] {
					if node < first {
						first = node
					}
				}
				if !reported[first] {
					reported[first] = true
					*errs = append(*errs, FieldError{
						Path:    fmt.Sprintf("tenancy.kinds.%s.parent", first),
						Message: fmt.Sprintf("parents form a cycle: %s", strings.Join(cycle, " → ")),
					})
				}
				break
			}
			if sliceContains(cycle, parent) || len(cycle) > len(kinds) {
				break
			}
			cycle = append(cycle, parent)
			at = parent
		}
	}
}

func checkKindsExtras(c *Config, errs *[]FieldError) {
	kinds := c.Kinds()
	if len(kinds) == 0 {
		return
	}
	type sibKey struct {
		parent     string
		collection string
	}
	seen := map[sibKey]string{}
	for _, name := range sortedMapKeys(kinds) {
		k := kinds[name]
		key := sibKey{parent: k.Parent, collection: k.Collection()}
		if other, ok := seen[key]; ok {
			*errs = append(*errs, FieldError{
				Path:    fmt.Sprintf("tenancy.kinds.%s.path", name),
				Message: fmt.Sprintf("collection %q is already used by sibling kind %q", k.Collection(), other),
			})
		} else {
			seen[key] = name
		}
	}
}

func checkPolicies(c *Config, errs *[]FieldError) {
	kinds := c.Kinds()
	for _, name := range sortedMapKeys(c.RateLimits) {
		p := c.RateLimits[name]
		if p.CountAt != "" {
			if _, ok := kinds[p.CountAt]; !ok {
				*errs = append(*errs, FieldError{
					Path:    fmt.Sprintf("rate_limits.%s.count_at", name),
					Message: fmt.Sprintf("%q is not a kind", p.CountAt),
				})
			}
		}
	}
	for i, name := range c.Defaults.RateLimit {
		at := fmt.Sprintf("defaults.rate_limit[%d]", i)
		p, ok := c.RateLimits[name]
		if !ok {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q is not a policy in rate_limits", name),
			})
		} else if p.CountAt != "" {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q counts at a kind: a default applies to user and public routes too, which have no node to count at", name),
			})
		}
	}
}

func checkBuiltinConflicts(c *Config, errs *[]FieldError) {
	if c.Identity != nil && c.Identity.Enabled {
		if _, ok := c.Services[IdentityService]; ok {
			*errs = append(*errs, FieldError{
				Path:    IdentityService,
				Message: "cannot configure both top-level identity and services.identity",
			})
		}
	}
	if c.Audit != nil && c.Audit.Enabled {
		if _, ok := c.Services[AuditService]; ok {
			*errs = append(*errs, FieldError{
				Path:    AuditService,
				Message: "cannot configure both top-level audit and services.audit",
			})
		}
	}
}

func checkAuthzMode(c *Config, errs *[]FieldError) {
	if !c.HasTenancy() {
		if c.Authorizer != nil {
			if c.Authorizer.RolesProperty != "" {
				*errs = append(*errs, FieldError{
					Path:    "authorizer.roles_property",
					Message: "requires tenancy.roles",
				})
			}
			if c.Authorizer.RequireRoles != nil {
				*errs = append(*errs, FieldError{
					Path:    "authorizer.require_roles",
					Message: "requires tenancy.roles",
				})
			}
		}
		return
	}

	kinds := c.Kinds()
	roles := c.Roles()
	creatorRole := c.CreatorRole()
	customRoles := c.CustomRoles()

	if c.Authorizer != nil {
		if customRoles.Enabled {
			*errs = append(*errs, FieldError{
				Path:    "tenancy.custom_roles",
				Message: "cannot be set when authorizer is configured",
			})
		}
		if len(roles) == 0 {
			if creatorRole != "" {
				*errs = append(*errs, FieldError{
					Path:    "tenancy.creator_role",
					Message: "cannot be set when authorizer is configured without tenancy.roles",
				})
			}
			if c.Authorizer.RolesProperty != "" {
				*errs = append(*errs, FieldError{
					Path:    "authorizer.roles_property",
					Message: "requires tenancy.roles",
				})
			}
			if c.Authorizer.RequireRoles != nil {
				*errs = append(*errs, FieldError{
					Path:    "authorizer.require_roles",
					Message: "requires tenancy.roles",
				})
			}
			for _, name := range sortedMapKeys(kinds) {
				if kinds[name].BindCreator != nil {
					*errs = append(*errs, FieldError{
						Path:    fmt.Sprintf("tenancy.kinds.%s.bind_creator", name),
						Message: "cannot be set when authorizer is configured without tenancy.roles",
					})
				}
				if kinds[name].CreatorRole != "" {
					*errs = append(*errs, FieldError{
						Path:    fmt.Sprintf("tenancy.kinds.%s.creator_role", name),
						Message: "cannot be set when authorizer is configured without tenancy.roles",
					})
				}
			}
			return
		}

		// authorizer + tenancy.roles.
		if raw := c.Authorizer.RolesProperty; raw != "" {
			if raw == "root_id" || raw == "member_type" {
				*errs = append(*errs, FieldError{
					Path:    "authorizer.roles_property",
					Message: fmt.Sprintf("cannot collide with reserved subject property %q", raw),
				})
			}
		}
		for _, slug := range sortedMapKeys(roles) {
			if roles[slug].Permissions != nil {
				*errs = append(*errs, FieldError{
					Path:    fmt.Sprintf("tenancy.roles.%s.permissions", slug),
					Message: "cannot be set when authorizer is configured (external authorizer evaluates role permissions)",
				})
			}
		}
	} else if len(roles) == 0 {
		*errs = append(*errs, FieldError{
			Path:    "tenancy.roles",
			Message: "required unless authorizer is configured",
		})
	}

	for _, name := range sortedMapKeys(kinds) {
		k := kinds[name]
		if k.CreatorRole != "" && !k.Root() {
			*errs = append(*errs, FieldError{
				Path:    fmt.Sprintf("tenancy.kinds.%s.creator_role", name),
				Message: "creator_role can only be set on a root kind",
			})
		}
	}

	// Determine which kinds bind tenancy.creator_role vs a per-root creator_role.
	var missingCreatorRole bool
	var topLevelBoundKinds []string
	perRootBoundKinds := map[string][]string{}
	for _, kName := range sortedMapKeys(kinds) {
		k := kinds[kName]
		if !k.BindCreatorEnabled() {
			continue
		}
		rootName := c.RootKindOf(kName)
		if rk, ok := kinds[rootName]; ok && rk.CreatorRole != "" {
			perRootBoundKinds[rootName] = append(perRootBoundKinds[rootName], kName)
		} else {
			topLevelBoundKinds = append(topLevelBoundKinds, kName)
			if creatorRole == "" {
				missingCreatorRole = true
			}
		}
	}

	if missingCreatorRole {
		msg := "required unless authorizer is configured"
		if c.Authorizer != nil {
			msg = "required when tenancy.roles is configured"
		}
		*errs = append(*errs, FieldError{Path: "tenancy.creator_role", Message: msg})
	} else if creatorRole != "" && len(roles) > 0 {
		role, ok := roles[creatorRole]
		if !ok {
			*errs = append(*errs, FieldError{
				Path:    "tenancy.creator_role",
				Message: fmt.Sprintf("%q is not a role", creatorRole),
			})
		} else {
			var missing []string
			for _, k := range topLevelBoundKinds {
				if !sliceContains(role.BindableAt, k) {
					missing = append(missing, k)
				}
			}
			if len(missing) > 0 {
				*errs = append(*errs, FieldError{
					Path:    "tenancy.creator_role",
					Message: fmt.Sprintf("%q must be bindable at every kind that binds it; it isn't at %s", creatorRole, strings.Join(missing, ", ")),
				})
			}
		}
	}

	if len(roles) > 0 {
		for _, rootName := range c.RootKinds() {
			roleSlug := kinds[rootName].CreatorRole
			if roleSlug == "" {
				continue
			}
			at := fmt.Sprintf("tenancy.kinds.%s.creator_role", rootName)
			role, ok := roles[roleSlug]
			if !ok {
				*errs = append(*errs, FieldError{
					Path:    at,
					Message: fmt.Sprintf("%q is not a role", roleSlug),
				})
				continue
			}
			var missing []string
			for _, k := range perRootBoundKinds[rootName] {
				if !sliceContains(role.BindableAt, k) {
					missing = append(missing, k)
				}
			}
			if len(missing) > 0 {
				*errs = append(*errs, FieldError{
					Path:    at,
					Message: fmt.Sprintf("%q must be bindable at every kind in %s's tree that binds it; it isn't at %s", roleSlug, rootName, strings.Join(missing, ", ")),
				})
			}
		}
	}

	for _, slug := range sortedMapKeys(roles) {
		role := roles[slug]
		for i, k := range role.BindableAt {
			if _, ok := kinds[k]; !ok {
				*errs = append(*errs, FieldError{
					Path:    fmt.Sprintf("tenancy.roles.%s.bindable_at[%d]", slug, i),
					Message: fmt.Sprintf("%q is not a kind", k),
				})
			}
		}
		for i, inc := range role.Includes {
			if _, ok := roles[inc]; !ok {
				*errs = append(*errs, FieldError{
					Path:    fmt.Sprintf("tenancy.roles.%s.includes[%d]", slug, i),
					Message: fmt.Sprintf("%q is not a role", inc),
				})
			}
		}
	}

	if cycle := findRoleIncludeCycle(c); len(cycle) > 0 {
		*errs = append(*errs, FieldError{
			Path:    fmt.Sprintf("tenancy.roles.%s.includes", cycle[0]),
			Message: fmt.Sprintf("includes form a cycle: %s", strings.Join(cycle, " → ")),
		})
	}

	if c.Authorizer == nil {
		for _, perm := range sortedMapKeys(customRoles.Permissions) {
			meta := customRoles.Permissions[perm]
			for i, k := range meta.BindableAt {
				if _, ok := kinds[k]; !ok {
					*errs = append(*errs, FieldError{
						Path:    fmt.Sprintf("tenancy.custom_roles.permissions.%s.bindable_at[%d]", perm, i),
						Message: fmt.Sprintf("%q is not a kind", k),
					})
				}
			}
		}
	}
}

func findRoleIncludeCycle(c *Config) []string {
	roles := c.Roles()
	done := map[string]bool{}
	var visit func(role string, stack []string) []string
	visit = func(role string, stack []string) []string {
		for i, s := range stack {
			if s == role {
				cycle := append([]string(nil), stack[i:]...)
				return append(cycle, role)
			}
		}
		if done[role] {
			return nil
		}
		done[role] = true
		stack = append(stack, role)
		for _, inc := range roles[role].Includes {
			if cyc := visit(inc, stack); len(cyc) > 0 {
				return cyc
			}
		}
		return nil
	}
	for _, r := range sortedMapKeys(roles) {
		if cyc := visit(r, nil); len(cyc) > 0 {
			return cyc
		}
	}
	return nil
}

func checkSpec(c *Config, spec routeSpec, errs *[]FieldError) bool {
	kinds := c.Kinds()
	var scope scopeKind
	if _, ok := kinds[spec.scope]; ok {
		scope = scopeKind{isKind: true, chain: c.Chain(spec.scope)}
	} else if spec.scope == UserScope {
		scope = scopeKind{isUser: true}
	} else if spec.scope == PublicScope {
		scope = scopeKind{isPublic: true}
	} else {
		*errs = append(*errs, FieldError{
			Path:    fmt.Sprintf("services.%s.scopes.%s", spec.service, spec.scope),
			Message: fmt.Sprintf("%q is not a kind, user or public", spec.scope),
		})
		return false
	}

	ok := true
	if spec.scopePathPrefix != nil && (spec.pathPrefix == nil || spec.pathPrefix.at != spec.scopePathPrefix.at) {
		prefixParams, prefixErr := CheckPath(spec.scopePathPrefix.value)
		if prefixErr != "" {
			*errs = append(*errs, FieldError{Path: spec.scopePathPrefix.at, Message: prefixErr})
			ok = false
		} else if len(prefixParams) > 0 {
			*errs = append(*errs, FieldError{
				Path:    spec.scopePathPrefix.at,
				Message: "path_prefix cannot contain {params}; put params on each route's path",
			})
			ok = false
		}
	}
	pathPrefix := ""
	prefixOK := true
	if spec.pathPrefix != nil {
		pathPrefix = spec.pathPrefix.value
		prefixParams, prefixErr := CheckPath(pathPrefix)
		if prefixErr != "" {
			*errs = append(*errs, FieldError{Path: spec.pathPrefix.at, Message: prefixErr})
			ok = false
			prefixOK = false
		} else if len(prefixParams) > 0 {
			*errs = append(*errs, FieldError{
				Path:    spec.pathPrefix.at,
				Message: "path_prefix cannot contain {params}; put params on each route's path",
			})
			ok = false
			prefixOK = false
		}
	}

	params, errMsg := CheckPath(spec.path)
	if errMsg != "" {
		*errs = append(*errs, FieldError{Path: spec.pathAt, Message: errMsg})
		return false
	}
	for _, p := range params {
		if _, isKind := kinds[p]; isKind {
			*errs = append(*errs, FieldError{
				Path:    spec.pathAt,
				Message: fmt.Sprintf("{%s} names a kind: a route's own params can't", p),
			})
			ok = false
			break
		}
	}

	if prefixOK {
		full := computePublicPath(c, spec.scope, pathPrefix, spec.path)
		if len(full) > maxPathLen {
			*errs = append(*errs, FieldError{
				Path:    spec.pathAt,
				Message: fmt.Sprintf("the public path %s is longer than %d bytes", full, maxPathLen),
			})
			ok = false
		}
		if len(ParamsOf(full)) > maxPathParams {
			*errs = append(*errs, FieldError{
				Path:    spec.pathAt,
				Message: fmt.Sprintf("the public path %s has more than %d params", full, maxPathParams),
			})
			ok = false
		}

		if scope.isKind {
			relPath := joinSubpath(pathPrefix, spec.path)
			for _, childName := range c.Children(spec.scope) {
				collection := kinds[childName].Collection()
				if strings.HasPrefix(relPath, collection+"/") {
					*errs = append(*errs, FieldError{
						Path: spec.pathAt,
						Message: fmt.Sprintf(
							"under the %s collection %s: the %s with that slug would be shadowed. Only %s itself can be a route here",
							childName, collection, childName, collection,
						),
					})
					ok = false
				}
			}
		}
	}

	if spec.prefix != nil {
		if msg := checkUpstreamPath(spec.prefix.value); msg != "" {
			*errs = append(*errs, FieldError{Path: spec.prefix.at, Message: msg})
		}
		checkTemplate(c, spec.scope, scope, spec.prefix.value, nil, spec.prefix.at, errs)
	}
	if spec.upstream != nil {
		if msg := checkUpstreamPath(spec.upstream.value); msg != "" {
			*errs = append(*errs, FieldError{Path: spec.upstream.at, Message: msg})
		}
		checkTemplate(c, spec.scope, scope, spec.upstream.value, params, spec.upstream.at, errs)
	}

	// Contract 1: Every node-scoped route's resolved upstream must include a `{<scope>.id}` path segment
	// so operator auto-discovery can unambiguously extract the target node ID.
	if scope.isKind {
		up := resolvedUpstream(spec)
		wantSeg := "{" + spec.scope + ".id}"
		if !hasPathSegment(up, wantSeg) {
			at := spec.pathAt
			if spec.upstream != nil {
				at = spec.upstream.at
			} else if spec.prefix != nil {
				at = spec.prefix.at
			}
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("upstream %q in a %s scope must include a %s path segment; set upstream_prefix: /<collection>/%s on the scope or specify upstream on the route", up, spec.scope, wantSeg, wantSeg),
			})
		}
	}

	if spec.routeRateLimit != nil {
		checkRateLimit(c, spec.scope, scope, spec.routeRateLimit.value, spec.routeRateLimit.at, errs)
	}
	if spec.routeResource != nil {
		checkResource(c, spec.scope, scope, params, spec.routeResource.value, spec.routeResource.at, false, true, errs)
	}
	if scope.isPublic && spec.routeReqJWT != nil {
		*errs = append(*errs, FieldError{
			Path:    spec.routeReqJWT.at,
			Message: "require_jwt is not valid in public scope",
		})
	}

	for _, v := range spec.verbs {
		reqJWT := v.requireJWT != nil && v.requireJWT.value
		hasResource := v.resource != nil
		isAnyMember := v.permissions != nil && v.permissions.value.AnyMember
		hasPolicyPerms := v.permissions != nil && !v.permissions.value.AnyMember

		if scope.isKind && v.permissions == nil {
			*errs = append(*errs, FieldError{
				Path:    v.missingAt,
				Message: fmt.Sprintf("required for %s in a %s scope: a permission, list of permissions, or any_member", v.method, spec.scope),
			})
		} else if scope.isPublic && v.permissions != nil {
			*errs = append(*errs, FieldError{
				Path:    v.permissions.at,
				Message: "a public route takes no permissions",
			})
		} else if scope.isUser && v.permissions != nil {
			if v.permissions.value.AnyMember {
				*errs = append(*errs, FieldError{
					Path:    v.permissions.at,
					Message: "any_member is only valid in a kind scope",
				})
			} else {
				if c.Authorizer == nil {
					*errs = append(*errs, FieldError{
						Path:    v.permissions.at,
						Message: "permissions on a user route require top-level authorizer and resource (use credential_permissions for credential narrowing without an authorizer)",
					})
				}
				if !hasResource {
					*errs = append(*errs, FieldError{
						Path:    v.permissions.at,
						Message: "permissions on a user route require resource (use credential_permissions for credential narrowing without authorization)",
					})
				}
			}
		}

		if v.credentialPermissions != nil {
			switch {
			case scope.isPublic:
				*errs = append(*errs, FieldError{
					Path:    v.credentialPermissions.at,
					Message: "a public route takes no credential_permissions",
				})
			case hasPolicyPerms:
				*errs = append(*errs, FieldError{
					Path:    v.credentialPermissions.at,
					Message: "credential_permissions cannot be combined with permissions (permissions already narrow credentials)",
				})
			case reqJWT:
				*errs = append(*errs, FieldError{
					Path:    v.credentialPermissions.at,
					Message: "credential_permissions cannot be combined with require_jwt: true (require_jwt refuses all API keys and narrowed tokens)",
				})
			}
		}

		if scope.isPublic && v.audit != nil {
			*errs = append(*errs, FieldError{
				Path:    v.audit.at,
				Message: "a public route has no audit log",
			})
		}
		if scope.isPublic && v.requireJWT != nil {
			*errs = append(*errs, FieldError{
				Path:    v.requireJWT.at,
				Message: "require_jwt is not valid in public scope",
			})
		}
		if v.resource != nil {
			checkResource(c, spec.scope, scope, params, v.resource.value, v.resource.at, isAnyMember, hasPolicyPerms, errs)
		}
		if v.rateLimit != nil {
			checkRateLimit(c, spec.scope, scope, v.rateLimit.value, v.rateLimit.at, errs)
		}
	}

	if !scope.isKind && spec.allowDeleted != nil {
		*errs = append(*errs, FieldError{
			Path:    spec.allowDeleted.at,
			Message: fmt.Sprintf("only in a kind scope; this is %s", spec.scope),
		})
	}
	return ok
}

func hasPathSegment(path, segment string) bool {
	for _, s := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if s == segment {
			return true
		}
	}
	return false
}

func checkTemplate(c *Config, scopeName string, scope scopeKind, tpl string, own []string, at string, errs *[]FieldError) {
	rest := tpl
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			if strings.ContainsRune(rest, '}') {
				*errs = append(*errs, FieldError{Path: at, Message: "unopened }"})
			}
			return
		}
		if strings.ContainsRune(rest[:start], '}') {
			*errs = append(*errs, FieldError{Path: at, Message: "unopened }"})
			return
		}
		after := rest[start+1:]
		end := strings.IndexByte(after, '}')
		if end < 0 {
			*errs = append(*errs, FieldError{Path: at, Message: "unclosed {"})
			return
		}
		body := after[:end]
		rest = after[end+1:]
		if body == "" {
			*errs = append(*errs, FieldError{Path: at, Message: "empty placeholder {}"})
			continue
		}
		if strings.ContainsRune(body, '{') {
			*errs = append(*errs, FieldError{Path: at, Message: fmt.Sprintf("nested { in {%s}", body)})
			continue
		}

		var problem string
		if prefix, field, hasDot := strings.Cut(body, "."); hasDot {
			switch {
			case field != "id":
				problem = fmt.Sprintf("{%s}: only .id exists, so slugs never reach a service", body)
			case prefix == "member":
				if !scope.isKind {
					problem = fmt.Sprintf("{member.id} is only in a kind scope; this is %s", scopeName)
				}
			case prefix == "user":
				if !scope.isUser {
					problem = fmt.Sprintf("{user.id} is only in the user scope; this is %s", scopeName)
				}
			default:
				if !scope.isKind {
					problem = fmt.Sprintf("{%s}: a %s route has no node", body, scopeName)
				} else if !sliceContains(scope.chain, prefix) {
					if _, exists := c.Kinds()[prefix]; exists {
						problem = fmt.Sprintf("{%s}: %s isn't in the %s chain", body, prefix, scopeName)
					} else {
						problem = fmt.Sprintf("{%s}: %q is not a kind", body, prefix)
					}
				}
			}
		} else {
			if own == nil {
				problem = fmt.Sprintf("{%s}: upstream_prefix takes only placeholders with a dot", body)
			} else if !sliceContains(own, body) {
				problem = fmt.Sprintf("{%s} isn't one of the route's params", body)
			}
		}
		if problem != "" {
			*errs = append(*errs, FieldError{Path: at, Message: problem})
		}
	}
}

func checkResource(c *Config, scopeName string, scope scopeKind, params []string, res Resource, at string, isAnyMember, hasPolicyPerms bool, errs *[]FieldError) {
	if scope.isPublic {
		*errs = append(*errs, FieldError{
			Path:    at,
			Message: "resource is not valid in public scope",
		})
		return
	}
	if c.Authorizer == nil {
		*errs = append(*errs, FieldError{
			Path:    at,
			Message: "resource requires top-level authorizer to be configured",
		})
	}
	if isAnyMember {
		*errs = append(*errs, FieldError{
			Path:    at,
			Message: "resource cannot be set when permissions is any_member",
		})
	}
	if scope.isUser && !hasPolicyPerms {
		*errs = append(*errs, FieldError{
			Path:    at,
			Message: "resource on a user route requires permissions",
		})
	}
	checkTemplate(c, scopeName, scope, res.ID, params, at+".id", errs)
}

func checkRateLimit(c *Config, scopeName string, scope scopeKind, rl RateLimit, at string, errs *[]FieldError) {
	if rl.Off {
		return
	}
	for _, name := range rl.Policies {
		p, ok := c.RateLimits[name]
		if !ok {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q is not a policy in rate_limits", name),
			})
			continue
		}
		if p.CountAt == "" {
			continue
		}
		if !scope.isKind {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q counts at %s: count_at is only for routes in a kind scope", name, p.CountAt),
			})
		} else if !sliceContains(scope.chain, p.CountAt) {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q counts at %s, which isn't %s or an ancestor", name, p.CountAt, scopeName),
			})
		}
	}
}

func checkForbiddenPathChars(path string) string {
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b < 0x21 || b > 0x7e {
			return "must be visible ASCII: no spaces; percent-encode anything else"
		}
		if b == '?' || b == '#' || b == '\\' {
			return fmt.Sprintf("must not contain %q", string(b))
		}
	}
	lower := strings.ToLower(path)
	for _, enc := range []string{"%2f", "%5c", "%00", "%3f", "%23"} {
		if strings.Contains(lower, enc) {
			return fmt.Sprintf("must not contain percent-encoded %s", enc)
		}
	}
	return ""
}

func checkUpstreamPath(tpl string) string {
	if !strings.HasPrefix(tpl, "/") {
		return "must start with /"
	}
	if tpl == "/" {
		return ""
	}
	if msg := checkForbiddenPathChars(tpl); msg != "" {
		return msg
	}
	if strings.HasSuffix(tpl, "/") {
		return fmt.Sprintf("must not end with / (use %s)", strings.TrimRight(tpl, "/"))
	}
	for _, seg := range strings.Split(tpl[1:], "/") {
		if seg == "" {
			return "has an empty segment (//)"
		}
		if seg == "." || seg == ".." {
			return fmt.Sprintf("must not contain dot segment %q", seg)
		}
	}
	return ""
}

// CheckPath checks a canonical route path and returns its `{param}` names.
func CheckPath(path string) ([]string, string) {
	if !strings.HasPrefix(path, "/") {
		return nil, "must start with /"
	}
	if path == "/" {
		return nil, ""
	}
	if msg := checkForbiddenPathChars(path); msg != "" {
		return nil, msg
	}
	if strings.HasSuffix(path, "/") {
		return nil, fmt.Sprintf("must not end with / (use %s)", strings.TrimRight(path, "/"))
	}
	var params []string
	for _, seg := range strings.Split(path[1:], "/") {
		if seg == "" {
			return nil, "has an empty segment (//)"
		}
		if seg == "." || seg == ".." {
			return nil, fmt.Sprintf("must not contain dot segment %q", seg)
		}
		if !strings.ContainsAny(seg, "{}") {
			for i := 0; i < len(seg); i++ {
				if seg[i] >= 'A' && seg[i] <= 'Z' {
					return nil, "must be lowercase outside {params}"
				}
			}
			continue
		}
		if !strings.HasPrefix(seg, "{") || !strings.HasSuffix(seg, "}") {
			return nil, fmt.Sprintf("%s: a param is a whole segment, such as /files/{name}", seg)
		}
		name := seg[1 : len(seg)-1]
		if strings.ContainsAny(name, "{}") {
			return nil, fmt.Sprintf("%s: a param is a whole segment, such as /files/{name}", seg)
		}
		if !validParamName(name) {
			return nil, fmt.Sprintf("param {%s} must be 1-%d of letters, digits or _, not starting with a digit", name, maxParamNameLen)
		}
		if sliceContains(params, name) {
			return nil, fmt.Sprintf("param {%s} appears twice", name)
		}
		params = append(params, name)
	}
	return params, ""
}

func validParamName(name string) bool {
	if len(name) == 0 || len(name) > maxParamNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		isLetter := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
		isDigit := b >= '0' && b <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// PathShape normalizes every `{param}` segment to `{}`.
func PathShape(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	parts := strings.Split(path, "/")
	for i := 1; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "{") {
			parts[i] = "{}"
		}
	}
	return strings.Join(parts, "/")
}

func checkShapes(routes []ExpandedRoute, errs *[]FieldError) {
	first := make(map[routeShapeKey]ExpandedRoute, len(routes))
	for _, r := range routes {
		key := makeRouteShapeKey(r.Method, r.Path)
		if other, ok := first[key]; ok {
			*errs = append(*errs, FieldError{
				Path: r.At,
				Message: fmt.Sprintf(
					"%s %s has the same method and shape as %s %s at %s",
					r.Method, r.Path, other.Method, other.Path, other.At,
				),
			})
		} else {
			first[key] = r
		}
	}
}

func matchesReserved(candidate, reserved string) bool {
	want := strings.Split(reserved, "/")
	have := strings.Split(candidate, "/")
	if len(have) != len(want) {
		return false
	}
	for i := range want {
		if !strings.HasPrefix(have[i], "{") && have[i] != want[i] {
			return false
		}
	}
	return true
}

func checkRouteChecks(routes []ExpandedRoute, errs *[]FieldError) {
	for _, r := range routes {
		if matchesReserved(r.Path, RouteChecksPath) {
			*errs = append(*errs, FieldError{
				Path: r.At,
				Message: fmt.Sprintf(
					"%s %s matches %s, which is reserved for gateway route checks",
					r.Method, r.Path, RouteChecksPath,
				),
			})
		}
	}
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sliceContains(s []string, target string) bool {
	for _, item := range s {
		if item == target {
			return true
		}
	}
	return false
}
