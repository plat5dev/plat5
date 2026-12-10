package config

import (
	"fmt"
	"sort"
	"strings"
)

type routeShapeKey struct {
	method string
	shape  string
}

func makeRouteShapeKey(method, publicPath string) routeShapeKey {
	return routeShapeKey{
		method: strings.ToUpper(strings.TrimSpace(method)),
		shape:  PathShape(strings.TrimSpace(publicPath)),
	}
}

func parseRouteSelector(raw string) (routeShapeKey, bool) {
	fields := strings.Fields(raw)
	if len(fields) != 2 {
		return routeShapeKey{}, false
	}
	return makeRouteShapeKey(fields[0], fields[1]), true
}

type builtinRouteTemplate struct {
	scope                 string
	path                  string
	upstream              string
	method                string
	permissions           *Required
	credentialPermissions []string
	audit                 *bool
	allowDeleted          bool
	requireJWT            bool
}

func reqPerms(perms ...string) *Required {
	return &Required{Permissions: perms}
}

func reqAnyMember() *Required {
	return &Required{AnyMember: true}
}

func boolPtr(b bool) *bool { return &b }

// generateBuiltinTemplates produces the full un-filtered list of built-in routes
// for serviceName (`identity` or `audit`) from c's kinds, authz mode, and
// permission_separator.
func generateBuiltinTemplates(c *Config, serviceName string) []builtinRouteTemplate {
	sep := c.EffectivePermissionSeparator()
	join := func(parts ...string) string { return strings.Join(parts, sep) }

	kinds := c.Kinds()
	kindNames := make([]string, 0, len(kinds))
	for name := range kinds {
		kindNames = append(kindNames, name)
	}
	sort.Strings(kindNames)

	managesRoles := c.HasTenancy() && (c.Authorizer == nil || c.ManagesRoles())
	customRolesRoutes := c.HasTenancy() && c.Authorizer == nil && c.CustomRoles().Enabled

	var out []builtinRouteTemplate
	if serviceName == AuditService {
		for _, kName := range kindNames {
			prefix := "/nodes/{" + kName + ".id}"
			out = append(out, builtinRouteTemplate{
				scope:       kName,
				path:        "/audit-events",
				upstream:    prefix + "/audit-events",
				method:      "GET",
				permissions: reqPerms(join("audit", "read")),
			})
		}
		out = append(out, builtinRouteTemplate{
			scope:    UserScope,
			path:     "/user/audit-events",
			upstream: "/users/{user.id}/audit-events",
			method:   "GET",
		})
		return out
	}

	// Identity built-in routes.
	var rootCreates []builtinRouteTemplate
	for _, kName := range kindNames {
		k := kinds[kName]
		p := k.Prefix(kName, sep)
		prefix := "/nodes/{" + kName + ".id}"
		readPerm := reqPerms(join(p, "bindings", "read"))
		writePerm := reqPerms(join(p, "bindings", "write"))

		add := func(path, upstream, method string, perms *Required) {
			if upstream == "" {
				if path == "/" {
					upstream = prefix
				} else {
					upstream = prefix + path
				}
			}
			out = append(out, builtinRouteTemplate{
				scope:       kName,
				path:        path,
				upstream:    upstream,
				method:      method,
				permissions: perms,
			})
		}

		// Node CRUD + restore.
		add("/", prefix, "GET", reqPerms(join(p, "read")))
		add("/", prefix, "PATCH", reqPerms(join(p, "write")))
		add("/", prefix, "DELETE", reqPerms(join(p, "delete")))
		out = append(out, builtinRouteTemplate{
			scope:        kName,
			path:         "/restore",
			upstream:     prefix + "/restore",
			method:       "POST",
			permissions:  reqPerms(join(p, "delete")),
			allowDeleted: true,
		})

		// Direct child collections.
		for _, childName := range c.Children(kName) {
			child := kinds[childName]
			up := prefix + "/children/" + childName
			out = append(out, builtinRouteTemplate{
				scope:                 kName,
				path:                  child.Collection(),
				upstream:              up,
				method:                "GET",
				permissions:           reqAnyMember(),
				credentialPermissions: []string{child.ListPermission},
			})
			add(child.Collection(), up, "POST", reqPerms(join(child.Prefix(childName, sep), "create")))
		}

		// Layer B self-bindings view (when Plat5 manages roles).
		if managesRoles {
			add("/membership/bindings", prefix+"/memberships/{member.id}", "GET", reqAnyMember())
		}

		// Layer A self-membership & self-service member keys (root kinds only, always live).
		if k.Root() {
			add("/membership", prefix+"/members/{member.id}", "GET", reqAnyMember())
			out = append(out,
				builtinRouteTemplate{
					scope:       kName,
					path:        "/membership",
					upstream:    prefix + "/members/{member.id}",
					method:      "DELETE",
					permissions: reqAnyMember(),
					requireJWT:  true,
				},
				builtinRouteTemplate{
					scope:       kName,
					path:        "/membership/keys",
					upstream:    prefix + "/members/{member.id}/keys",
					method:      "GET",
					permissions: reqAnyMember(),
					requireJWT:  true,
				},
				builtinRouteTemplate{
					scope:       kName,
					path:        "/membership/keys",
					upstream:    prefix + "/members/{member.id}/keys",
					method:      "POST",
					permissions: reqAnyMember(),
					requireJWT:  true,
				},
				builtinRouteTemplate{
					scope:       kName,
					path:        "/membership/keys/{key_id}",
					upstream:    prefix + "/members/{member.id}/keys/{key_id}",
					method:      "PATCH",
					permissions: reqAnyMember(),
					requireJWT:  true,
				},
				builtinRouteTemplate{
					scope:       kName,
					path:        "/membership/keys/{key_id}",
					upstream:    prefix + "/members/{member.id}/keys/{key_id}",
					method:      "DELETE",
					permissions: reqAnyMember(),
					requireJWT:  true,
				},
			)
		}

		// Layer B bindings.
		if managesRoles {
			add("/bindings", "", "GET", readPerm)
			add("/bindings", "", "POST", writePerm)
			add("/bindings/{binding_id}", "", "PATCH", writePerm)
			add("/bindings/{binding_id}", "", "DELETE", writePerm)
		}

		// Layer A service accounts & keys (always live in all 3 authz modes).
		add("/service-accounts", "", "GET", readPerm)
		add("/service-accounts", "", "POST", writePerm)
		add("/service-accounts/{service_account_id}", "", "GET", readPerm)
		add("/service-accounts/{service_account_id}", "", "PATCH", writePerm)
		add("/service-accounts/{service_account_id}", "", "DELETE", writePerm)
		add("/service-accounts/{service_account_id}/keys", "", "GET", writePerm)
		add("/service-accounts/{service_account_id}/keys", "", "POST", writePerm)
		add("/service-accounts/{service_account_id}/keys/{key_id}", "", "PATCH", writePerm)
		add("/service-accounts/{service_account_id}/keys/{key_id}", "", "DELETE", writePerm)

		// Layer B roles.
		if managesRoles {
			add("/roles", "", "GET", reqAnyMember())
			if k.Root() && customRolesRoutes {
				add("/roles", "", "POST", writePerm)
			}
		}

		// Root-only endpoints.
		if k.Root() {
			add("/invites", "", "GET", writePerm)
			add("/invites", "", "POST", writePerm)
			add("/invites/{invite_id}", "", "DELETE", writePerm)

			if managesRoles {
				add("/roles/{role_id}", "", "GET", reqAnyMember())
				if customRolesRoutes {
					add("/roles/{role_id}", "", "PATCH", writePerm)
					add("/roles/{role_id}", "", "DELETE", writePerm)
				}
			}
			if customRolesRoutes {
				add("/permissions", "", "GET", readPerm)
			}

			add("/security-policy", "", "GET", readPerm)
			out = append(out, builtinRouteTemplate{
				scope:       kName,
				path:        "/security-policy",
				upstream:    prefix + "/security-policy",
				method:      "PATCH",
				permissions: writePerm,
				requireJWT:  true,
			})
			add("/members", "", "GET", readPerm)
			out = append(out, builtinRouteTemplate{
				scope:       kName,
				path:        "/members/lookup",
				upstream:    prefix + "/members/lookup",
				method:      "POST",
				permissions: reqAnyMember(),
				audit:       boolPtr(false),
			})
			add("/members/{member_id}", "", "GET", reqAnyMember())
			add("/members/{member_id}", "", "DELETE", writePerm)
			add("/members/{member_id}/status", "", "PATCH", writePerm)
			add("/members/{member_id}/keys", "", "GET", readPerm)
			add("/members/{member_id}/keys/{key_id}", "", "DELETE", writePerm)

			if managesRoles {
				add("/groups", "", "GET", readPerm)
				add("/groups", "", "POST", writePerm)
				add("/groups/{group_id}", "", "GET", readPerm)
				add("/groups/{group_id}", "", "PATCH", writePerm)
				add("/groups/{group_id}", "", "DELETE", writePerm)
				add("/groups/{group_id}/members", "", "GET", readPerm)
				add("/groups/{group_id}/members", "", "POST", writePerm)
				add("/groups/{group_id}/members/{member_id}", "", "DELETE", writePerm)
			}

			rootCreates = append(rootCreates, builtinRouteTemplate{
				scope:    UserScope,
				path:     k.Collection(),
				upstream: "/roots/" + kName,
				method:   "POST",
			})
		}
	}

	// User-scope identity routes.
	out = append(out, rootCreates...)
	userPrefix := "/users/{user.id}"
	out = append(out,
		builtinRouteTemplate{scope: UserScope, path: "/user", upstream: userPrefix, method: "GET"},
		builtinRouteTemplate{scope: UserScope, path: "/user", upstream: userPrefix, method: "PATCH"},
		builtinRouteTemplate{scope: UserScope, path: "/user", upstream: userPrefix, method: "DELETE", requireJWT: true},
		builtinRouteTemplate{scope: UserScope, path: "/user/keys", upstream: userPrefix + "/keys", method: "GET", requireJWT: true},
		builtinRouteTemplate{scope: UserScope, path: "/user/keys", upstream: userPrefix + "/keys", method: "POST", requireJWT: true},
		builtinRouteTemplate{scope: UserScope, path: "/user/keys/{key_id}", upstream: userPrefix + "/keys/{key_id}", method: "PATCH", requireJWT: true},
		builtinRouteTemplate{scope: UserScope, path: "/user/keys/{key_id}", upstream: userPrefix + "/keys/{key_id}", method: "DELETE", requireJWT: true},
	)
	if c.HasTenancy() {
		out = append(out,
			builtinRouteTemplate{scope: UserScope, path: "/user/nodes", upstream: userPrefix + "/nodes", method: "GET"},
			builtinRouteTemplate{scope: UserScope, path: "/user/memberships", upstream: userPrefix + "/memberships", method: "GET"},
			builtinRouteTemplate{scope: UserScope, path: "/user/invites/redeem", upstream: userPrefix + "/invites/redeem", method: "POST"},
		)
	}

	return out
}

// expandBuiltin expands an enabled top-level `identity:` or `audit:` block into
// validated ExpandedRoutes, applying exclude, user-service wrap precedence, and
// per-route overrides.
func expandBuiltin(
	c *Config,
	serviceName string,
	bs *BuiltinService,
	claimedByUser map[routeShapeKey]bool,
	errs *[]FieldError,
) ([]ExpandedRoute, []string) {
	templates := generateBuiltinTemplates(c, serviceName)

	// Index generated templates by (method, path shape).
	generatedKeys := make(map[routeShapeKey]bool, len(templates))
	pubPaths := make([]string, len(templates))
	keys := make([]routeShapeKey, len(templates))
	for i, tpl := range templates {
		pub := computePublicPath(c, tpl.scope, "", tpl.path)
		pubPaths[i] = pub
		k := makeRouteShapeKey(tpl.method, pub)
		keys[i] = k
		generatedKeys[k] = true
	}

	// Validate and build exclude set.
	excluded := make(map[routeShapeKey]bool, len(bs.Exclude))
	for i, raw := range bs.Exclude {
		k, ok := parseRouteSelector(raw)
		if !ok || !generatedKeys[k] {
			*errs = append(*errs, FieldError{
				Path:    fmt.Sprintf("%s.exclude[%d]", serviceName, i),
				Message: fmt.Sprintf("%q does not match any generated %s route", raw, serviceName),
			})
			continue
		}
		excluded[k] = true
	}

	// Build active route map (excluding excluded and user-wrapped routes).
	activeIdx := make(map[routeShapeKey]int, len(templates))
	var active []int
	for i, k := range keys {
		if excluded[k] || claimedByUser[k] {
			continue
		}
		activeIdx[k] = i
		active = append(active, i)
	}

	// Validate overrides keys against active routes (sorted for deterministic errors).
	overrideKeys := make([]string, 0, len(bs.Overrides))
	for raw := range bs.Overrides {
		overrideKeys = append(overrideKeys, raw)
	}
	sort.Strings(overrideKeys)

	overridesByKey := make(map[routeShapeKey]struct {
		raw string
		cfg MethodConfig
	}, len(bs.Overrides))
	for _, raw := range overrideKeys {
		k, ok := parseRouteSelector(raw)
		at := fmt.Sprintf("%s.overrides.%s", serviceName, raw)
		if !ok || !generatedKeys[k] {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q does not match any generated %s route", raw, serviceName),
			})
			continue
		}
		if excluded[k] || claimedByUser[k] {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q is excluded or wrapped by another service", raw),
			})
			continue
		}
		if prev, dup := overridesByKey[k]; dup {
			*errs = append(*errs, FieldError{
				Path:    at,
				Message: fmt.Sprintf("%q matches the same route shape as %q", raw, prev.raw),
			})
			continue
		}
		overridesByKey[k] = struct {
			raw string
			cfg MethodConfig
		}{raw: raw, cfg: bs.Overrides[raw]}
	}

	kinds := c.Kinds()
	var routes []ExpandedRoute
	var permsOut []string
	for _, i := range active {
		tpl := templates[i]
		pub := pubPaths[i]
		k := keys[i]
		isKind := false
		var scopeInfo scopeKind
		if _, ok := kinds[tpl.scope]; ok {
			isKind = true
			scopeInfo = scopeKind{isKind: true, chain: c.Chain(tpl.scope)}
		} else {
			scopeInfo = scopeKind{isUser: true}
		}

		perms := tpl.permissions
		credPerms := append([]string(nil), tpl.credentialPermissions...)
		rateLimit := append([]string(nil), c.Defaults.RateLimit...)
		if rateLimit == nil {
			rateLimit = []string{}
		}
		audit := AuditedByDefault(tpl.method)
		if tpl.audit != nil {
			audit = *tpl.audit
		}
		requireJWT := tpl.requireJWT
		var resource *Resource

		if ov, hasOv := overridesByKey[k]; hasOv {
			ovAt := fmt.Sprintf("%s.overrides.%s", serviceName, ov.raw)
			if ov.cfg.Permissions != nil {
				if !isKind && !scopeInfo.isUser {
					*errs = append(*errs, FieldError{
						Path:    ovAt + ".permissions",
						Message: fmt.Sprintf("a %s route takes no permissions", tpl.scope),
					})
				} else if scopeInfo.isUser && ov.cfg.Permissions.AnyMember {
					*errs = append(*errs, FieldError{
						Path:    ovAt + ".permissions",
						Message: "any_member is only valid in a kind scope",
					})
				} else {
					perms = ov.cfg.Permissions
				}
			}
			if ov.cfg.CredentialPermissions != nil {
				credPerms = append([]string(nil), *ov.cfg.CredentialPermissions...)
			}
			if ov.cfg.RateLimit != nil {
				checkRateLimit(c, tpl.scope, scopeInfo, *ov.cfg.RateLimit, ovAt+".rate_limit", errs)
				if ov.cfg.RateLimit.Off {
					rateLimit = []string{}
				} else {
					rateLimit = append([]string(nil), ov.cfg.RateLimit.Policies...)
				}
			}
			if ov.cfg.Audit != nil {
				audit = *ov.cfg.Audit
			}
			if ov.cfg.RequireJWT != nil {
				requireJWT = *ov.cfg.RequireJWT
			}
			if ov.cfg.Resource != nil {
				resCopy := *ov.cfg.Resource
				resource = &resCopy
			}

			isAnyMember := perms != nil && perms.AnyMember
			hasPolicyPerms := perms != nil && !perms.AnyMember
			if scopeInfo.isUser && hasPolicyPerms {
				if c.Authorizer == nil {
					*errs = append(*errs, FieldError{
						Path:    ovAt + ".permissions",
						Message: "permissions on a user route require top-level authorizer and resource (use credential_permissions for credential narrowing without an authorizer)",
					})
				}
				if resource == nil {
					*errs = append(*errs, FieldError{
						Path:    ovAt + ".permissions",
						Message: "permissions on a user route require resource (use credential_permissions for credential narrowing without authorization)",
					})
				}
			}
			if len(credPerms) > 0 {
				// Clear template-inherited credential_permissions if an override switches the route to policy permissions or require_jwt.
				if ov.cfg.CredentialPermissions == nil && (hasPolicyPerms || requireJWT) {
					credPerms = nil
				} else {
					if hasPolicyPerms {
						*errs = append(*errs, FieldError{
							Path:    ovAt + ".credential_permissions",
							Message: "credential_permissions cannot be combined with permissions (permissions already narrow credentials)",
						})
					}
					if requireJWT {
						errPath := ovAt + ".credential_permissions"
						if ov.cfg.CredentialPermissions == nil {
							errPath = ovAt + ".require_jwt"
						}
						*errs = append(*errs, FieldError{
							Path:    errPath,
							Message: "credential_permissions cannot be combined with require_jwt: true (require_jwt refuses all API keys and narrowed tokens)",
						})
					}
				}
			}
			if resource != nil {
				params, _ := CheckPath(tpl.path)
				checkResource(c, tpl.scope, scopeInfo, params, *resource, ovAt+".resource", isAnyMember, hasPolicyPerms, errs)
			}
		}

		if isKind && perms != nil && !perms.AnyMember {
			permsOut = append(permsOut, perms.Permissions...)
		}

		routes = append(routes, ExpandedRoute{
			Path:                  pub,
			Method:                tpl.method,
			Scope:                 tpl.scope,
			Upstream:              tpl.upstream,
			Permissions:           perms,
			CredentialPermissions: credPerms,
			RateLimit:             rateLimit,
			Audit:                 audit,
			AllowDeleted:          tpl.allowDeleted,
			RequireJWT:            requireJWT,
			Resource:              resource,
			At:                    fmt.Sprintf("%s (%s %s)", serviceName, tpl.method, pub),
		})
	}

	return routes, permsOut
}
