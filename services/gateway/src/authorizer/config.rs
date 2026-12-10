//! Authorizer configuration DTOs and snapshot resolution.

use std::time::Duration;

use serde::Deserialize;

use crate::route_map::Upstream;

/// Default HTTP Authorization scheme for outbound AuthZEN PDP calls (`AUTHORIZER_AUTH_SCHEME`).
pub const DEFAULT_AUTHORIZER_AUTH_SCHEME: &str = "Bearer";

/// Default flat `subject.properties` key used to pass Plat5-resolved roles when
/// `authz_mode` is `external_with_roles` and `authorizer.roles_property` is omitted.
pub const DEFAULT_ROLES_PROPERTY: &str = "roles";

/// Deployment-wide authorization mode served by the control plane on `/internal/gateway`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthzMode {
    /// Built-in Plat5 RBAC (permissions evaluated locally from admit).
    #[default]
    Rbac,
    /// External AuthZEN 1.0 PDP paired with Plat5-managed roles.
    ExternalWithRoles,
    /// Standalone external AuthZEN 1.0 PDP (no Plat5-managed roles).
    External,
}

impl AuthzMode {
    pub fn uses_external_authorizer(self) -> bool {
        matches!(self, AuthzMode::ExternalWithRoles | AuthzMode::External)
    }

    pub fn manages_roles(self) -> bool {
        matches!(self, AuthzMode::Rbac | AuthzMode::ExternalWithRoles)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AuthzMode::Rbac => "rbac",
            AuthzMode::ExternalWithRoles => "external_with_roles",
            AuthzMode::External => "external",
        }
    }
}

/// Raw top-level `authorizer` entry from the control plane's gateway feed.
/// Runtime PDP wiring (`AUTHORIZER_URL`, `AUTHORIZER_TOKEN`, `AUTHORIZER_AUTH_SCHEME`,
/// timeouts, cache TTLs) comes from process environment (`GatewayConfig::authorizer`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthorizerDoc {
    pub mode: String,
    #[serde(default)]
    pub roles_property: Option<String>,
    #[serde(default)]
    pub require_roles: bool,
}

/// Compiled deployment-wide authorizer (from process environment, activated
/// whenever the active control-plane snapshot enables an external authorizer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizerSpec {
    pub url: String,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    pub negative_cache_ttl: Duration,
    /// Optional credential token from `AUTHORIZER_TOKEN`.
    pub token: Option<String>,
    /// HTTP Authorization scheme for `AUTHORIZER_TOKEN` (`AUTHORIZER_AUTH_SCHEME`, default `"Bearer"`).
    pub auth_scheme: String,
    /// Flat `subject.properties` key (for example `"roles"` or `"cerbos.roles"`)
    /// for Plat5-resolved roles when `authz_mode` is `external_with_roles`.
    /// `None` in standalone `external` mode.
    pub roles_property: Option<String>,
    /// When true (opt-in adapter flag, e.g. Cerbos `minItems: 1`), short-circuit
    /// empty `roles` to deny locally without calling the PDP. Default `false`.
    pub require_roles: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RouteResourceDoc {
    #[serde(rename = "type")]
    pub r#type: String,
    pub id: String,
}

#[derive(Debug)]
pub struct RouteResource {
    pub r#type: String,
    pub id: Upstream,
}

/// Validates a flat `subject.properties` key name (`authorizer.roles_property`).
/// Rejects malformed keys and direct flat-key collisions with `"root_id"` or
/// `"member_type"` (dots are literal key characters, so `"root_id.foo"` is allowed).
fn validate_roles_property(prop: &str) -> Result<(), String> {
    if prop.is_empty()
        || prop.len() > 128
        || prop.split('.').any(|seg| {
            let bytes = seg.as_bytes();
            bytes.is_empty()
                || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
                || !bytes[1..]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        })
    {
        return Err(format!(
            "authorizer.roles_property {prop:?} must be a valid subject.properties key"
        ));
    }
    if prop == "root_id" || prop == "member_type" {
        return Err(format!(
            "authorizer.roles_property {prop:?} collides with reserved subject property"
        ));
    }
    Ok(())
}

/// Resolve the optional top-level `authorizer` in a control-plane snapshot against
/// the gateway's process-environment PDP wiring (`AUTHORIZER_*`), deriving
/// `AuthzMode` directly from `authorizer` and `roles_property`.
pub fn resolve_authorizer(
    doc: Option<&AuthorizerDoc>,
    env_spec: Option<&AuthorizerSpec>,
) -> Result<(AuthzMode, Option<AuthorizerSpec>), String> {
    let Some(doc) = doc else {
        return Ok((AuthzMode::Rbac, None));
    };
    if doc.mode != "authzen" {
        return Err(format!(
            "authorizer.mode {:?} is unsupported (expected \"authzen\")",
            doc.mode
        ));
    }
    let Some(spec) = env_spec else {
        return Err(
            "snapshot enables external authorizer (mode: authzen) but AUTHORIZER_URL is not set"
                .to_string(),
        );
    };
    let mut resolved = spec.clone();
    if let Some(roles_prop) = doc.roles_property.as_deref() {
        validate_roles_property(roles_prop)?;
        resolved.roles_property = Some(roles_prop.to_string());
        resolved.require_roles = doc.require_roles;
        Ok((AuthzMode::ExternalWithRoles, Some(resolved)))
    } else {
        if doc.require_roles {
            return Err("authorizer.require_roles requires roles to be configured".to_string());
        }
        resolved.roles_property = None;
        resolved.require_roles = false;
        Ok((AuthzMode::External, Some(resolved)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> AuthorizerSpec {
        AuthorizerSpec {
            url: "http://topaz:9393".into(),
            timeout: Duration::from_secs(2),
            cache_ttl: Duration::ZERO,
            negative_cache_ttl: Duration::from_secs(5),
            token: Some("secret-123".into()),
            auth_scheme: DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
            roles_property: None,
            require_roles: false,
        }
    }

    #[test]
    fn resolve_authorizer_requires_env_spec_when_enabled() {
        let doc = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: None,
            require_roles: false,
        };
        let env = sample_spec();
        assert_eq!(
            resolve_authorizer(Some(&doc), Some(&env)).unwrap(),
            (AuthzMode::External, Some(env.clone()))
        );
        assert_eq!(
            resolve_authorizer(None, Some(&env)).unwrap(),
            (AuthzMode::Rbac, None)
        );
        assert_eq!(
            resolve_authorizer(None, None).unwrap(),
            (AuthzMode::Rbac, None)
        );

        let with_roles = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: Some("cerbos.roles".into()),
            require_roles: true,
        };
        let (mode, resolved) = resolve_authorizer(Some(&with_roles), Some(&env)).unwrap();
        assert_eq!(mode, AuthzMode::ExternalWithRoles);
        let resolved = resolved.unwrap();
        assert_eq!(resolved.roles_property.as_deref(), Some("cerbos.roles"));
        assert!(resolved.require_roles);

        // require_roles without roles_property must fail.
        let bad_req = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: None,
            require_roles: true,
        };
        assert!(resolve_authorizer(Some(&bad_req), Some(&env)).is_err());

        let err = resolve_authorizer(Some(&doc), None).unwrap_err();
        assert!(err.contains("AUTHORIZER_URL"), "{err}");

        let bad = AuthorizerDoc {
            mode: "unknown".into(),
            roles_property: None,
            require_roles: false,
        };
        assert!(resolve_authorizer(Some(&bad), Some(&env)).is_err());
    }

    #[test]
    fn validate_roles_property_checks_flat_key_collision_only() {
        let env = sample_spec();

        // Direct flat-key collisions remain forbidden.
        for forbidden in ["root_id", "member_type"] {
            let doc = AuthorizerDoc {
                mode: "authzen".into(),
                roles_property: Some(forbidden.into()),
                require_roles: false,
            };
            let err = resolve_authorizer(Some(&doc), Some(&env)).unwrap_err();
            assert!(err.contains("reserved"), "{forbidden}: {err}");
        }

        // Dotted keys starting with root_id / member_type are distinct flat keys and allowed.
        for allowed in ["roles", "cerbos.roles", "root_id.foo", "member_type.extra"] {
            let doc = AuthorizerDoc {
                mode: "authzen".into(),
                roles_property: Some(allowed.into()),
                require_roles: false,
            };
            let (mode, spec) = resolve_authorizer(Some(&doc), Some(&env)).unwrap();
            assert_eq!(mode, AuthzMode::ExternalWithRoles);
            assert_eq!(spec.unwrap().roles_property.as_deref(), Some(allowed));
        }

        // Malformed keys are rejected.
        for bad in ["", ".roles", "roles.", "a..b", "bad key", "1roles"] {
            let doc = AuthorizerDoc {
                mode: "authzen".into(),
                roles_property: Some(bad.into()),
                require_roles: false,
            };
            assert!(
                resolve_authorizer(Some(&doc), Some(&env)).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }
}
