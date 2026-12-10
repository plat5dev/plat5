package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

const (
	// FeatureAuthorizerRequireRoles marks feed snapshots that rely on
	// `authorizer.require_roles: true` enforcement.
	FeatureAuthorizerRequireRoles = "authorizer_require_roles"

	// FeatureRouteRequireJWT marks gateway feed snapshots containing one or more
	// routes that enforce `require_jwt: true`.
	FeatureRouteRequireJWT = "route_require_jwt"

	// FeaturePolicyClaims marks feed snapshots that declare top-level `policy_claims`
	// (forwarded by gateway and enforced by identity).
	FeaturePolicyClaims = "policy_claims"

	// FeatureCredentialPermissions marks gateway feed snapshots containing one or
	// more routes that declare `credential_permissions`.
	FeatureCredentialPermissions = "credential_permissions"

	// FeatureUserRouteAuthorizer marks gateway feed snapshots containing one or
	// more `user`-scoped routes that declare AuthZEN `resource` + `permissions`.
	FeatureUserRouteAuthorizer = "user_route_authorizer"

	// FeatureOptionalTenancy marks feed snapshots without `tenancy` (zero kinds).
	FeatureOptionalTenancy = "optional_tenancy"

	// FeaturePerRootCreatorRole marks identity feed snapshots where one or more
	// root kinds declare a per-root `creator_role` override.
	FeaturePerRootCreatorRole = "per_root_creator_role"
)

// CheckRequiredFeatures returns any sorted feature names from required that are
// absent from supported. Consumers (gateway, identity, operator) use this to
// deterministically refuse snapshots requiring unknown enforcement features.
func CheckRequiredFeatures(required, supported []string) []string {
	if len(required) == 0 {
		return nil
	}
	have := make(map[string]bool, len(supported))
	for _, f := range supported {
		have[f] = true
	}
	var missing []string
	seen := map[string]bool{}
	for _, f := range required {
		if !have[f] && !seen[f] {
			seen[f] = true
			missing = append(missing, f)
		}
	}
	sort.Strings(missing)
	return missing
}

// ServicesFeed is the wire payload returned by control-plane `GET /internal/services`.
type ServicesFeed struct {
	Revision         int64                          `json:"revision"`
	RequiredFeatures []string                       `json:"required_features,omitempty"`
	Services         map[string]ServiceCatalogEntry `json:"services"`
}

// ParseServicesFeed decodes and validates a `GET /internal/services` JSON body.
// Unknown fields are ignored for forward-compatible rolling upgrades; breaking
// semantic requirements are gated explicitly via `required_features`.
func ParseServicesFeed(raw []byte) (*ServicesFeed, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var feed ServicesFeed
	if err := dec.Decode(&feed); err != nil {
		return nil, fmt.Errorf("decode services feed: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("decode services feed: unexpected trailing data")
	}
	if feed.Revision < 0 {
		return nil, fmt.Errorf("services feed revision must be non-negative, got %d", feed.Revision)
	}
	if feed.Services == nil {
		feed.Services = map[string]ServiceCatalogEntry{}
	}
	for name, entry := range feed.Services {
		if !IsValidServiceName(name) {
			return nil, fmt.Errorf("services feed contains invalid service name %q", name)
		}
		if entry.URL == "" {
			return nil, fmt.Errorf("services feed service %q has empty url", name)
		}
		if entry.Timeouts.Connect != "" {
			if _, ok := ParseDurationSecs(entry.Timeouts.Connect); !ok {
				return nil, fmt.Errorf("services feed service %q has invalid connect timeout %q", name, entry.Timeouts.Connect)
			}
		}
		if entry.Timeouts.Read != "" {
			if _, ok := ParseDurationSecs(entry.Timeouts.Read); !ok {
				return nil, fmt.Errorf("services feed service %q has invalid read timeout %q", name, entry.Timeouts.Read)
			}
		}
	}
	return &feed, nil
}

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
	id, err := toJSONMap(identityBody(checked.Config, checked.RoutePermissions, checked.RoutePermissionRoots))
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

func hasRequireJWTRoute(services map[string]ExpandedService) bool {
	for _, svc := range services {
		for _, r := range svc.Routes {
			if r.RequireJWT {
				return true
			}
		}
	}
	return false
}

func hasCredentialPermissionsRoute(services map[string]ExpandedService) bool {
	for _, svc := range services {
		for _, r := range svc.Routes {
			if len(r.CredentialPermissions) > 0 {
				return true
			}
		}
	}
	return false
}

func hasUserRouteAuthorizer(services map[string]ExpandedService) bool {
	for _, svc := range services {
		for _, r := range svc.Routes {
			if r.Scope == UserScope && r.Resource != nil {
				return true
			}
		}
	}
	return false
}

func gatewayRequiredFeatures(c *Config, services map[string]ExpandedService) []string {
	var out []string
	if c.Authorizer != nil && c.Authorizer.RequireRolesEnabled() {
		out = append(out, FeatureAuthorizerRequireRoles)
	}
	if hasRequireJWTRoute(services) {
		out = append(out, FeatureRouteRequireJWT)
	}
	if len(c.PolicyClaims()) > 0 {
		out = append(out, FeaturePolicyClaims)
	}
	if hasCredentialPermissionsRoute(services) {
		out = append(out, FeatureCredentialPermissions)
	}
	if hasUserRouteAuthorizer(services) {
		out = append(out, FeatureUserRouteAuthorizer)
	}
	if !c.HasTenancy() {
		out = append(out, FeatureOptionalTenancy)
	}
	sort.Strings(out)
	return out
}

func hasPerRootCreatorRole(c *Config) bool {
	for _, k := range c.Kinds() {
		if k.Root() && k.CreatorRole != "" {
			return true
		}
	}
	return false
}

func identityRequiredFeatures(c *Config) []string {
	var out []string
	if c.Authorizer != nil && c.Authorizer.RequireRolesEnabled() {
		out = append(out, FeatureAuthorizerRequireRoles)
	}
	if len(c.PolicyClaims()) > 0 {
		out = append(out, FeaturePolicyClaims)
	}
	if hasPerRootCreatorRole(c) {
		out = append(out, FeaturePerRootCreatorRole)
	}
	if !c.HasTenancy() {
		out = append(out, FeatureOptionalTenancy)
	}
	sort.Strings(out)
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
	kinds := c.Kinds()
	if kinds == nil {
		kinds = map[string]Kind{}
	}
	filled := c.Defaults.Filled()
	out := map[string]any{
		"kinds":       kinds,
		"services":    svcs,
		"rate_limits": rl,
		"defaults": map[string]any{
			"rate_limit":     defRL,
			"timeouts":       filled.Timeouts,
			"max_body_bytes": filled.MaxBodyBytes,
		},
	}
	if claims := c.PolicyClaims(); len(claims) > 0 {
		cp := append([]string(nil), claims...)
		sort.Strings(cp)
		out["policy_claims"] = cp
	}
	if c.Authorizer != nil {
		out["authorizer"] = servedAuthorizer(c, c.Authorizer)
	}
	if feats := gatewayRequiredFeatures(c, svcs); len(feats) > 0 {
		out["required_features"] = feats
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
	cr := c.CustomRoles()
	out := make(map[string]servedPermission, len(cr.Permissions))
	for perm, meta := range cr.Permissions {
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

func permissionCatalog(c *Config, routePermissions map[string]bool, routePermRoots map[string]map[string]bool) map[string]servedPermission {
	allKeys := map[string]bool{}
	usedRoots := map[string]map[string]bool{}
	addUsedRoot := func(perm, rootKind string) {
		if perm == "" || perm == "*" || rootKind == "" {
			return
		}
		if usedRoots[perm] == nil {
			usedRoots[perm] = map[string]bool{}
		}
		usedRoots[perm][rootKind] = true
	}

	cr := c.CustomRoles()
	for p := range cr.Permissions {
		allKeys[p] = true
	}
	for kName, k := range c.Kinds() {
		allKeys[k.ListPermission] = true
		addUsedRoot(k.ListPermission, c.RootKindOf(kName))
	}
	for p := range routePermissions {
		allKeys[p] = true
	}
	for p, roots := range routePermRoots {
		for r := range roots {
			addUsedRoot(p, r)
		}
	}
	for _, r := range c.Roles() {
		for _, p := range r.Permissions {
			if p != "*" {
				allKeys[p] = true
				for _, bk := range r.BindableAt {
					addUsedRoot(p, c.RootKindOf(bk))
				}
			}
		}
	}

	rootKinds := c.RootKinds()
	inferredBindable := func(perm string) []string {
		if len(rootKinds) <= 1 {
			return []string{}
		}
		roots := usedRoots[perm]
		if len(roots) == 0 || len(roots) >= len(rootKinds) {
			return []string{}
		}
		var out []string
		for _, rk := range sortedMapKeys(roots) {
			out = append(out, c.SubtreeKinds(rk)...)
		}
		sort.Strings(out)
		return out
	}

	out := make(map[string]servedPermission, len(allKeys))
	for perm := range allKeys {
		if meta, ok := cr.Permissions[perm]; ok {
			var bindable []string
			if len(meta.BindableAt) > 0 {
				bindable = append([]string(nil), meta.BindableAt...)
				sort.Strings(bindable)
			} else {
				bindable = inferredBindable(perm)
			}
			out[perm] = servedPermission{
				Description: meta.Description,
				BindableAt:  bindable,
				Assignable:  meta.AssignableEnabled(),
			}
		} else {
			out[perm] = servedPermission{
				BindableAt: inferredBindable(perm),
				Assignable: true,
			}
		}
	}
	return out
}

func identityBody(c *Config, routePermissions map[string]bool, routePermRoots map[string]map[string]bool) map[string]any {
	reserved := c.ReservedSlugs()
	if reserved == nil {
		reserved = []string{}
	}
	kinds := c.Kinds()
	if kinds == nil {
		kinds = map[string]Kind{}
	}
	out := map[string]any{
		"deletion_grace":       c.EffectiveDeletionGrace(),
		"permission_separator": c.EffectivePermissionSeparator(),
		"reserved_slugs":       reserved,
		"kinds":                kinds,
	}
	if claims := c.PolicyClaims(); len(claims) > 0 {
		cp := append([]string(nil), claims...)
		sort.Strings(cp)
		out["policy_claims"] = cp
	}
	if tiers := rateLimitTiers(c); len(tiers) > 0 {
		out["rate_limit_tiers"] = tiers
	}
	if c.Authorizer != nil {
		out["authorizer"] = servedAuthorizer(c, c.Authorizer)
	}
	if c.ManagesRoles() {
		out["roles"] = c.Roles()
		if cr := c.CreatorRole(); cr != "" {
			out["creator_role"] = cr
		}
		if c.Authorizer == nil {
			if c.CustomRoles().Enabled {
				out["custom_roles"] = servedCustomRoles{
					Permissions: declaredCustomPermissions(c),
				}
			}
			out["permission_catalog"] = permissionCatalog(c, routePermissions, routePermRoots)
		}
	}
	if feats := identityRequiredFeatures(c); len(feats) > 0 {
		out["required_features"] = feats
	}
	return out
}

func cloneRequired(r *Required) *Required {
	if r == nil {
		return nil
	}
	cp := &Required{AnyMember: r.AnyMember}
	if r.Permissions != nil {
		cp.Permissions = append([]string(nil), r.Permissions...)
	}
	return cp
}

func mergeRequired(a, b *Required) *Required {
	if a == nil {
		return cloneRequired(b)
	}
	if b == nil {
		return cloneRequired(a)
	}
	if a.AnyMember || b.AnyMember {
		return &Required{AnyMember: true}
	}
	set := make(map[string]bool, len(a.Permissions)+len(b.Permissions))
	for _, p := range a.Permissions {
		set[p] = true
	}
	for _, p := range b.Permissions {
		set[p] = true
	}
	return &Required{Permissions: sortedMapKeys(set)}
}

func servicesRequiredFeatures(_ *Config) []string {
	// Future breaking /internal/services features register here so older
	// consumers (such as operator) deterministically refuse snapshots via
	// CheckRequiredFeatures while ignoring additive fields.
	return nil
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
		seenIdx := map[dedupeKey]int{}
		routes := make([]ServiceCatalogRoute, 0, len(svc.Routes))
		for _, r := range svc.Routes {
			dk := dedupeKey{method: r.Method, upstream: r.Upstream}
			if idx, ok := seenIdx[dk]; ok {
				routes[idx].Permissions = mergeRequired(routes[idx].Permissions, r.Permissions)
				continue
			}
			seenIdx[dk] = len(routes)
			nodeParam := ""
			userParam := ""
			if _, isKind := c.Kinds()[r.Scope]; isKind {
				nodeParam = r.Scope + ".id"
			} else if r.Scope == UserScope && hasPathSegment(r.Upstream, "{user.id}") {
				userParam = "user.id"
			}
			routes = append(routes, ServiceCatalogRoute{
				Method:      r.Method,
				Upstream:    r.Upstream,
				Scope:       r.Scope,
				NodeParam:   nodeParam,
				UserParam:   userParam,
				Permissions: cloneRequired(r.Permissions),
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
	out := map[string]any{
		"services": entries,
	}
	if feats := servicesRequiredFeatures(c); len(feats) > 0 {
		out["required_features"] = feats
	}
	return out
}

// UnmarshalServed decodes stored gateway, identity, and optional services JSON
// blobs back into a normalized Served struct. If servicesRaw is empty (e.g.,
// legacy revision), Services is left empty.
func UnmarshalServed(gatewayRaw, identityRaw, servicesRaw []byte) (*Served, error) {
	decodeMap := func(raw []byte) (map[string]any, error) {
		if len(raw) == 0 {
			return map[string]any{}, nil
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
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
