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
    let Some(spec) = env_spec else {
        return Err(
            "snapshot enables external authorizer (mode: authzen) but AUTHORIZER_URL is not set"
                .to_string(),
        );
    };
    Ok(Some(spec.clone()))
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
        }
    }

    #[test]
    fn resolve_authorizer_requires_env_spec_when_enabled() {
        let doc = AuthorizerDoc {
            mode: "authzen".into(),
        };
        let env = sample_spec();
        assert_eq!(resolve_authorizer(Some(&doc), Some(&env)).unwrap(), Some(env.clone()));
        assert!(resolve_authorizer(None, Some(&env)).unwrap().is_none());
        assert!(resolve_authorizer(None, None).unwrap().is_none());

        let err = resolve_authorizer(Some(&doc), None).unwrap_err();
        assert!(err.contains("AUTHORIZER_URL"), "{err}");

        let bad = AuthorizerDoc {
            mode: "unknown".into(),
        };
        assert!(resolve_authorizer(Some(&bad), Some(&env)).is_err());
    }
}
