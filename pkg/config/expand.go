package config

import (
	"fmt"
	"sort"
	"strings"
)

// atValue pairs a value with the field path where it was declared.
type atValue[T any] struct {
	value T
	at    string
}

type routeSpec struct {
	service         string
	scope           string
	path            string
	pathAt          string
	scopePathPrefix *atValue[string]
	pathPrefix      *atValue[string]
	upstream        *atValue[string]
	prefix          *atValue[string]
	verbs           []verbSpec
	allowDeleted    *atValue[bool]
	routeRateLimit  *atValue[RateLimit]
	routeResource   *atValue[Resource]
	routeReqJWT     *atValue[bool]
}

type verbSpec struct {
	method                string
	missingAt             string
	permissions           *atValue[Required]
	credentialPermissions *atValue[StringList]
	rateLimit             *atValue[RateLimit]
	audit                 *atValue[bool]
	requireJWT            *atValue[bool]
	resource              *atValue[Resource]
}

func extractSpecs(c *Config) []routeSpec {
	svcNames := make([]string, 0, len(c.Services))
	for name := range c.Services {
		svcNames = append(svcNames, name)
	}
	sort.Strings(svcNames)

	var out []routeSpec
	for _, svcName := range svcNames {
		svc := c.Services[svcName]
		scopeNames := make([]string, 0, len(svc.Scopes))
		for sName := range svc.Scopes {
			scopeNames = append(scopeNames, sName)
		}
		sort.Strings(scopeNames)

		for _, scopeName := range scopeNames {
			sc := svc.Scopes[scopeName]
			scopeAt := fmt.Sprintf("services.%s.scopes.%s", svcName, scopeName)
			var pathPrefix *atValue[string]
			if sc.PathPrefix != "" {
				pathPrefix = &atValue[string]{value: sc.PathPrefix, at: scopeAt + ".path_prefix"}
			}
			var prefix *atValue[string]
			if sc.UpstreamPrefix != "" {
				prefix = &atValue[string]{value: sc.UpstreamPrefix, at: scopeAt + ".upstream_prefix"}
			}
			for i, route := range sc.Routes {
				routeAt := fmt.Sprintf("%s.routes[%d]", scopeAt, i)
				var verbs []verbSpec
				if route.Methods.List != nil {
					for _, m := range route.Methods.List {
						verbs = append(verbs, buildVerbSpec(m, routeAt, route, nil, routeAt))
					}
				} else {
					for m, mc := range route.Methods.Map {
						verbAt := fmt.Sprintf("%s.methods.%s", routeAt, m)
						verbs = append(verbs, buildVerbSpec(m, routeAt, route, mc, verbAt))
					}
				}
				sort.Slice(verbs, func(a, b int) bool {
					return VerbOrder(verbs[a].method) < VerbOrder(verbs[b].method)
				})

				effPathPrefix := pathPrefix
				if route.PathPrefix != nil {
					if *route.PathPrefix == "" {
						effPathPrefix = nil
					} else {
						effPathPrefix = &atValue[string]{value: *route.PathPrefix, at: routeAt + ".path_prefix"}
					}
				}
				spec := routeSpec{
					service:         svcName,
					scope:           scopeName,
					path:            route.Path,
					pathAt:          routeAt + ".path",
					scopePathPrefix: pathPrefix,
					pathPrefix:      effPathPrefix,
					prefix:          prefix,
					verbs:           verbs,
				}
				if route.Upstream != "" {
					spec.upstream = &atValue[string]{value: route.Upstream, at: routeAt + ".upstream"}
				}
				if route.AllowDeleted != nil {
					spec.allowDeleted = &atValue[bool]{value: *route.AllowDeleted, at: routeAt + ".allow_deleted"}
				}
				if route.RateLimit != nil {
					spec.routeRateLimit = &atValue[RateLimit]{value: *route.RateLimit, at: routeAt + ".rate_limit"}
				}
				if route.Resource != nil {
					spec.routeResource = &atValue[Resource]{value: *route.Resource, at: routeAt + ".resource"}
				}
				if route.RequireJWT != nil {
					spec.routeReqJWT = &atValue[bool]{value: *route.RequireJWT, at: routeAt + ".require_jwt"}
				}
				out = append(out, spec)
			}
		}
	}
	return out
}

func pickAt[T any](own, fallback *T, field, verbAt, routeAt string) *atValue[T] {
	if own != nil {
		return &atValue[T]{value: *own, at: verbAt + "." + field}
	}
	if fallback != nil {
		return &atValue[T]{value: *fallback, at: routeAt + "." + field}
	}
	return nil
}

func buildVerbSpec(method, routeAt string, route Route, verb *MethodConfig, verbAt string) verbSpec {
	var vp *Required
	var vcp *StringList
	var vrl *RateLimit
	var va *bool
	var vrj *bool
	var vres *Resource
	if verb != nil {
		vp = verb.Permissions
		vcp = verb.CredentialPermissions
		vrl = verb.RateLimit
		va = verb.Audit
		vrj = verb.RequireJWT
		vres = verb.Resource
	}
	return verbSpec{
		method:                method,
		missingAt:             verbAt + ".permissions",
		permissions:           pickAt(vp, route.Permissions, "permissions", verbAt, routeAt),
		credentialPermissions: pickAt(vcp, route.CredentialPermissions, "credential_permissions", verbAt, routeAt),
		rateLimit:             pickAt(vrl, route.RateLimit, "rate_limit", verbAt, routeAt),
		audit:                 pickAt(va, route.Audit, "audit", verbAt, routeAt),
		requireJWT:            pickAt(vrj, route.RequireJWT, "require_jwt", verbAt, routeAt),
		resource:              pickAt(vres, route.Resource, "resource", verbAt, routeAt),
	}
}

func joinSubpath(prefix, routePath string) string {
	switch {
	case prefix == "" || prefix == "/":
		return routePath
	case routePath == "/":
		return prefix
	default:
		return prefix + routePath
	}
}

func computePublicPath(c *Config, scope, pathPrefix, routePath string) string {
	rel := joinSubpath(pathPrefix, routePath)
	if _, ok := c.Kinds()[scope]; !ok {
		return rel
	}
	return joinSubpath(c.NodePath(scope), rel)
}

func resolvedUpstream(spec routeSpec) string {
	if spec.upstream != nil {
		return spec.upstream.value
	}
	prefix := ""
	if spec.prefix != nil {
		prefix = spec.prefix.value
	}
	return joinSubpath(prefix, spec.path)
}

func expandSpec(c *Config, spec routeSpec) []ExpandedRoute {
	_, isKind := c.Kinds()[spec.scope]
	pathPrefix := ""
	if spec.pathPrefix != nil {
		pathPrefix = spec.pathPrefix.value
	}
	pub := computePublicPath(c, spec.scope, pathPrefix, spec.path)
	upstream := resolvedUpstream(spec)

	out := make([]ExpandedRoute, 0, len(spec.verbs))
	for _, v := range spec.verbs {
		var perms *Required
		if (isKind || spec.scope == UserScope) && v.permissions != nil {
			pCopy := v.permissions.value
			perms = &pCopy
		}
		var credPerms []string
		if (isKind || spec.scope == UserScope) && v.credentialPermissions != nil && len(v.credentialPermissions.value) > 0 {
			credPerms = append([]string(nil), v.credentialPermissions.value...)
		}
		var rl []string
		if v.rateLimit != nil {
			if v.rateLimit.value.Off {
				rl = []string{}
			} else {
				rl = append([]string(nil), v.rateLimit.value.Policies...)
			}
		} else {
			rl = append([]string(nil), c.Defaults.RateLimit...)
			if rl == nil {
				rl = []string{}
			}
		}
		audit := false
		if spec.scope != PublicScope {
			if v.audit != nil {
				audit = v.audit.value
			} else {
				audit = AuditedByDefault(v.method)
			}
		}
		var res *Resource
		if (isKind || spec.scope == UserScope) && v.resource != nil {
			rCopy := v.resource.value
			res = &rCopy
		}
		out = append(out, ExpandedRoute{
			Path:                  pub,
			Method:                v.method,
			Scope:                 spec.scope,
			Upstream:              upstream,
			Permissions:           perms,
			CredentialPermissions: credPerms,
			RateLimit:             rl,
			Audit:                 audit,
			AllowDeleted:          spec.allowDeleted != nil && spec.allowDeleted.value,
			RequireJWT:            v.requireJWT != nil && v.requireJWT.value,
			Resource:              res,
			At:                    spec.pathAt,
		})
	}
	return out
}

func assembleServices(
	c *Config,
	routesByService map[string][]ExpandedRoute,
	builtins map[string]bool,
) map[string]ExpandedService {
	defaults := c.Defaults.Filled()
	out := make(map[string]ExpandedService, len(c.Services)+len(builtins))

	sortRoutes := func(routes []ExpandedRoute) []ExpandedRoute {
		if routes == nil {
			routes = []ExpandedRoute{}
		}
		sort.Slice(routes, func(i, j int) bool {
			if routes[i].Path != routes[j].Path {
				return routes[i].Path < routes[j].Path
			}
			return VerbOrder(routes[i].Method) < VerbOrder(routes[j].Method)
		})
		return routes
	}

	fillService := func(url string, t Timeouts, maxBody *uint64, routes []ExpandedRoute, isBuiltin bool) ExpandedService {
		connect := t.Connect
		if connect == "" {
			connect = defaults.Timeouts.Connect
		}
		read := t.Read
		if read == "" {
			read = defaults.Timeouts.Read
		}
		mb := defaults.MaxBodyBytes
		if isBuiltin {
			mb = DefaultBuiltinMaxBodyBytes
		}
		if maxBody != nil {
			mb = *maxBody
		}
		return ExpandedService{
			URL:          url,
			Timeouts:     FilledTimeouts{Connect: connect, Read: read},
			MaxBodyBytes: mb,
			Routes:       sortRoutes(routes),
			Builtin:      isBuiltin,
		}
	}

	for name, svc := range c.Services {
		out[name] = fillService(svc.URL, svc.Timeouts, svc.MaxBodyBytes, routesByService[name], false)
	}
	if builtins[IdentityService] && c.Identity != nil && c.Identity.Enabled {
		u := c.Identity.URL
		if u == "" {
			u = DefaultIdentityURL
		}
		out[IdentityService] = fillService(u, c.Identity.Timeouts, c.Identity.MaxBodyBytes, routesByService[IdentityService], true)
	}
	if builtins[AuditService] && c.Audit != nil && c.Audit.Enabled {
		u := c.Audit.URL
		if u == "" {
			u = DefaultAuditURL
		}
		out[AuditService] = fillService(u, c.Audit.Timeouts, c.Audit.MaxBodyBytes, routesByService[AuditService], true)
	}
	return out
}

// ParamsOf returns the `{param}` names in path, in order.
func ParamsOf(path string) []string {
	var out []string
	rest := path
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			return out
		}
		after := rest[start+1:]
		end := strings.IndexByte(after, '}')
		if end < 0 {
			return out
		}
		out = append(out, after[:end])
		rest = after[end+1:]
	}
}
