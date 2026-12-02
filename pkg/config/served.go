package config

import (
	"encoding/json"
	"sort"
)

// Served holds a revision's three feed bodies (without the top-level `revision` field).
// Each body is a canonical JSON object map ready to store, serve, and diff.
type Served struct {
	Gateway  map[string]any
	Identity map[string]any
	Services map[string]any
}

// FeedBody returns body with `revision` attached (without mutating body).
func FeedBody(revision int64, body map[string]any) map[string]any {
	out := make(map[string]any, len(body)+1)
	out["revision"] = revision
	for k, v := range body {
		if k != "revision" {
			out[k] = v
		}
	}
	return out
}

// ServedOf builds all three feed bodies from a pre-expanded Checked config.
func ServedOf(checked *Checked) (*Served, error) {
	gw, err := toJSONMap(gatewayBody(checked.Config, checked.Services))
	if err != nil {
		return nil, err
	}
	id, err := toJSONMap(identityBody(checked.Config, checked.RoutePermissions))
	if err != nil {
		return nil, err
	}
	svcs, err := toJSONMap(servicesBody(checked.Config, checked.Services))
	if err != nil {
		return nil, err
	}
	return &Served{
		Gateway:  gw,
		Identity: id,
		Services: svcs,
	}, nil
}

func toJSONMap(v any) (map[string]any, error) {
	norm, _, err := NormalizeJSON(v)
	if err != nil {
		return nil, err
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return m, nil
}

func servedAuthorizer(c *Config, authz *Authorizer) map[string]any {
	out := map[string]any{
		"mode": authz.Mode,
	}
	if c.ManagesRoles() {
		prop := authz.RolesProperty
		if prop == "" {
			prop = DefaultRolesProperty
		}
		out["roles_property"] = prop
		if authz.RequireRolesEnabled() {
			out["require_roles"] = true
		}
	}
	return out
}

func gatewayBody(c *Config, services map[string]ExpandedService) map[string]any {
	rl := c.RateLimits
	if rl == nil {
		rl = map[string]Policy{}
	}
	defRL := []string(c.Defaults.RateLimit)
	if defRL == nil {
		defRL = []string{}
	}
	svcs := services
	if svcs == nil {
		svcs = map[string]ExpandedService{}
	}
	out := map[string]any{
		"kinds":       c.Kinds,
		"services":    svcs,
		"rate_limits": rl,
		"defaults":    map[string]any{"rate_limit": defRL},
	}
	if len(c.PolicyClaims) > 0 {
		claims := append([]string(nil), c.PolicyClaims...)
		sort.Strings(claims)
		out["policy_claims"] = claims
	}
	if c.Authorizer != nil {
		out["authorizer"] = servedAuthorizer(c, c.Authorizer)
	}
	return out
}

type servedPermission struct {
	Description string   `json:"description,omitempty"`
	BindableAt  []string `json:"bindable_at"`
	Assignable  bool     `json:"assignable"`
}

type servedCustomRoles struct {
	Permissions map[string]servedPermission `json:"permissions,omitempty"`
}

func rateLimitTiers(c *Config) []string {
	set := map[string]bool{}
	for _, p := range c.RateLimits {
		for tier := range p.Tiers {
			set[tier] = true
		}
	}
	return sortedMapKeys(set)
}

func declaredCustomPermissions(c *Config) map[string]servedPermission {
	out := make(map[string]servedPermission, len(c.CustomRoles.Permissions))
	for perm, meta := range c.CustomRoles.Permissions {
		bindable := append([]string(nil), meta.BindableAt...)
		if bindable == nil {
			bindable = []string{}
		}
		sort.Strings(bindable)
		out[perm] = servedPermission{
			Description: meta.Description,
			BindableAt:  bindable,
			Assignable:  meta.AssignableEnabled(),
		}
	}
	return out
}

func permissionCatalog(c *Config, routePermissions map[string]bool) map[string]servedPermission {
	allKeys := map[string]bool{}
	for p := range c.CustomRoles.Permissions {
		allKeys[p] = true
	}
	for _, k := range c.Kinds {
		allKeys[k.ListPermission] = true
	}
	for p := range routePermissions {
		allKeys[p] = true
	}
	for _, r := range c.Roles {
		for _, p := range r.Permissions {
			if p != "*" {
				allKeys[p] = true
			}
		}
	}
	out := make(map[string]servedPermission, len(allKeys))
	for perm := range allKeys {
		if meta, ok := c.CustomRoles.Permissions[perm]; ok {
			bindable := append([]string(nil), meta.BindableAt...)
			if bindable == nil {
				bindable = []string{}
			}
			sort.Strings(bindable)
			out[perm] = servedPermission{
				Description: meta.Description,
				BindableAt:  bindable,
				Assignable:  meta.AssignableEnabled(),
			}
		} else {
			out[perm] = servedPermission{
				BindableAt: []string{},
				Assignable: true,
			}
		}
	}
	return out
}

func identityBody(c *Config, routePermissions map[string]bool) map[string]any {
	reserved := c.ReservedSlugs
	if reserved == nil {
		reserved = []string{}
	}
	out := map[string]any{
		"deletion_grace": c.EffectiveDeletionGrace(),
		"reserved_slugs": reserved,
		"kinds":          c.Kinds,
	}
	if len(c.PolicyClaims) > 0 {
		claims := append([]string(nil), c.PolicyClaims...)
		sort.Strings(claims)
		out["policy_claims"] = claims
	}
	if tiers := rateLimitTiers(c); len(tiers) > 0 {
		out["rate_limit_tiers"] = tiers
	}
	if c.Authorizer != nil {
		out["authorizer"] = servedAuthorizer(c, c.Authorizer)
	}
	if c.ManagesRoles() {
		out["roles"] = c.Roles
		if c.CreatorRole != "" {
			out["creator_role"] = c.CreatorRole
		}
		if c.Authorizer == nil {
			if c.CustomRoles.Enabled {
				out["custom_roles"] = servedCustomRoles{
					Permissions: declaredCustomPermissions(c),
				}
			}
			out["permission_catalog"] = permissionCatalog(c, routePermissions)
		}
	}
	return out
}

// servicesBody builds `GET /internal/services` — a structured service catalog
// for consumers such as `operator`, eliminating regex-inversion of gateway paths.
func servicesBody(c *Config, services map[string]ExpandedService) map[string]any {
	entries := make(map[string]ServiceCatalogEntry, len(services))
	for name, svc := range services {
		type dedupeKey struct {
			method   string
			upstream string
		}
		seen := map[dedupeKey]bool{}
		routes := make([]ServiceCatalogRoute, 0, len(svc.Routes))
		for _, r := range svc.Routes {
			dk := dedupeKey{method: r.Method, upstream: r.Upstream}
			if seen[dk] {
				continue
			}
			seen[dk] = true
			nodeParam := ""
			if _, isKind := c.Kinds[r.Scope]; isKind {
				nodeParam = r.Scope + ".id"
			}
			routes = append(routes, ServiceCatalogRoute{
				Method:      r.Method,
				Upstream:    r.Upstream,
				Scope:       r.Scope,
				NodeParam:   nodeParam,
				Permissions: r.Permissions,
			})
		}
		sort.Slice(routes, func(i, j int) bool {
			if routes[i].Upstream != routes[j].Upstream {
				return routes[i].Upstream < routes[j].Upstream
			}
			return VerbOrder(routes[i].Method) < VerbOrder(routes[j].Method)
		})
		entries[name] = ServiceCatalogEntry{
			URL:      svc.URL,
			Timeouts: svc.Timeouts,
			Builtin:  svc.Builtin,
			Routes:   routes,
		}
	}
	return map[string]any{
		"services": entries,
	}
}

// UnmarshalServed decodes stored gateway, identity, and optional services JSON
// blobs back into a normalized Served struct. If servicesRaw is empty (e.g.,
// legacy revision), Services is left empty.
func UnmarshalServed(gatewayRaw, identityRaw, servicesRaw []byte) (*Served, error) {
	decodeMap := func(raw []byte) (map[string]any, error) {
		if len(raw) == 0 {
			return map[string]any{}, nil
		}
		dec := json.NewDecoder(bytesReader(raw))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			return nil, err
		}
		if m == nil {
			m = map[string]any{}
		}
		return m, nil
	}
	gw, err := decodeMap(gatewayRaw)
	if err != nil {
		return nil, err
	}
	id, err := decodeMap(identityRaw)
	if err != nil {
		return nil, err
	}
	svcs, err := decodeMap(servicesRaw)
	if err != nil {
		return nil, err
	}
	return &Served{Gateway: gw, Identity: id, Services: svcs}, nil
}
