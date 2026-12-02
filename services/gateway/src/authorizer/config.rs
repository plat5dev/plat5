//! Authorizer configuration DTOs and snapshot resolution.

use std::time::Duration;

use serde::Deserialize;

use crate::route_map::Upstream;

/// Raw top-level `authorizer` entry from the control plane's gateway feed.
/// Runtime PDP wiring (`AUTHORIZER_URL`, `AUTHORIZER_TOKEN`, timeouts, cache TTLs)
/// comes from process environment (`GatewayConfig::authorizer`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthorizerDoc {
    pub mode: String,
    #[serde(default)]
    pub roles_property: Option<String>,
    #[serde(default)]
    pub require_roles: bool,
}

/// Compiled deployment-wide authorizer (from process environment, activated
/// whenever the active control-plane snapshot enables `authorizer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizerSpec {
    pub url: String,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    pub negative_cache_ttl: Duration,
    /// Optional bearer token from `AUTHORIZER_TOKEN`.
    pub token: Option<String>,
    /// Dotted `subject.properties` path for Plat5-resolved roles when
    /// `authorizer` is combined with `roles`. `None` when `roles` is omitted.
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

/// Resolve the optional top-level `authorizer` in a control-plane snapshot
/// against the gateway's process-environment PDP wiring (`AUTHORIZER_*`).
pub fn resolve_authorizer(
    doc: Option<&AuthorizerDoc>,
    env_spec: Option<&AuthorizerSpec>,
) -> Result<Option<AuthorizerSpec>, String> {
    let Some(doc) = doc else {
        return Ok(None);
    };
    if doc.mode != "authzen" {
        return Err(format!(
            "authorizer.mode {:?} is unsupported (expected \"authzen\")",
            doc.mode
        ));
    }
    if doc.require_roles && doc.roles_property.is_none() {
        return Err("authorizer.require_roles requires roles to be configured".to_string());
    }
    if let Some(prop) = doc.roles_property.as_deref() {
        let mut parts = prop.split('.');
        let first = parts.next().unwrap_or("");
        if prop.is_empty() || parts.clone().any(str::is_empty) || first.is_empty() {
            return Err(format!(
                "authorizer.roles_property {prop:?} must be a dot-separated property path"
            ));
        }
        if matches!(first, "root_id" | "member_type") {
            return Err(format!(
                "authorizer.roles_property {prop:?} cannot start with reserved property {first:?}"
            ));
        }
    }
    let Some(spec) = env_spec else {
        return Err(
            "snapshot enables external authorizer (mode: authzen) but AUTHORIZER_URL is not set"
                .to_string(),
        );
    };
    let mut resolved = spec.clone();
    resolved.roles_property = doc.roles_property.clone();
    resolved.require_roles = doc.require_roles;
    Ok(Some(resolved))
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
            Some(env.clone())
        );
        assert!(resolve_authorizer(None, Some(&env)).unwrap().is_none());
        assert!(resolve_authorizer(None, None).unwrap().is_none());

        let with_roles = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: Some("cerbos.roles".into()),
            require_roles: true,
        };
        let resolved = resolve_authorizer(Some(&with_roles), Some(&env))
            .unwrap()
            .unwrap();
        assert_eq!(resolved.roles_property.as_deref(), Some("cerbos.roles"));
        assert!(resolved.require_roles);

        // require_roles without roles_property must fail.
        let bad_req = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: None,
            require_roles: true,
        };
        assert!(resolve_authorizer(Some(&bad_req), Some(&env)).is_err());

        let reserved = AuthorizerDoc {
            mode: "authzen".into(),
            roles_property: Some("root_id".into()),
            require_roles: false,
        };
        assert!(resolve_authorizer(Some(&reserved), Some(&env)).is_err());

        let err = resolve_authorizer(Some(&doc), None).unwrap_err();
        assert!(err.contains("AUTHORIZER_URL"), "{err}");

        let bad = AuthorizerDoc {
            mode: "unknown".into(),
            roles_property: None,
            require_roles: false,
        };
        assert!(resolve_authorizer(Some(&bad), Some(&env)).is_err());
    }
}
