//! The routes the gateway serves, built from the control plane's gateway feed
//! (docs/reference/api/internal.md#control-plane-feeds): one route per method,
//! with its upstream, permissions, policies and audit already filled in. The
//! control plane validated the config; the gateway parses it and builds its
//! table. A snapshot it can't build is refused whole.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::authorizer::{AuthzMode, RouteResource, RouteResourceDoc};
use crate::duration::parse_duration;
use crate::kinds::Kinds;

mod upstream;

pub use upstream::{canonicalize_path, decode_and_validate_segment, BadParam, Upstream, Values};

/// Default separator joining permission segments (`organization:read`).
pub const DEFAULT_PERMISSION_SEPARATOR: &str = ":";

/// A service in the gateway feed: its settings with defaults filled in, and its
/// expanded routes.
#[derive(Clone, Debug, Deserialize)]
pub struct ServiceDoc {
    pub url: String,
    pub timeouts: TimeoutsDoc,
    pub max_body_bytes: u64,
    pub routes: Vec<RouteDoc>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TimeoutsDoc {
    pub connect: String,
    pub read: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RouteDoc {
    pub path: String,
    pub method: String,
    pub scope: String,
    pub upstream: String,
    pub permissions: Option<RequiredDoc>,
    #[serde(default)]
    pub credential_permissions: Vec<String>,
    pub rate_limit: Vec<String>,
    pub audit: bool,
    pub allow_deleted: bool,
    #[serde(default)]
    pub require_jwt: bool,
    #[serde(default)]
    pub resource: Option<RouteResourceDoc>,
}

/// A list of permissions, or `"any_member"`.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum RequiredDoc {
    Permissions(Vec<String>),
    Word(String),
}

/// Per-tier limit override inside a rate-limit policy.
#[derive(Clone, Debug, Deserialize)]
pub struct TierLimitDoc {
    pub requests: u64,
    pub window: String,
}

/// A rate-limit policy from the feed's `rate_limits`.
#[derive(Clone, Debug, Deserialize)]
pub struct PolicyDoc {
    pub requests: u64,
    pub window: String,
    #[serde(default)]
    pub count_at: Option<String>,
    #[serde(default)]
    pub tiers: BTreeMap<String, TierLimitDoc>,
}

/// What a route addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// No caller, no admit.
    Public,
    /// The caller as a person: an empty chain, the user id.
    User,
    /// A node of this kind, through its chain of ancestors.
    Kind(String),
}

impl Scope {
    /// The scope's name as a route writes it.
    pub fn name(&self) -> &str {
        match self {
            Scope::Public => "public",
            Scope::User => "user",
            Scope::Kind(kind) => kind,
        }
    }
}

/// What a route requires of the caller's permissions on its node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Required {
    /// `user` and `public` routes: no permission check.
    Nothing,
    /// Any member of the tree, guests included.
    AnyMember,
    /// Any one of these.
    AnyOf(Vec<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierLimit {
    pub requests: u64,
    pub window_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub name: String,
    pub requests: u64,
    pub window_seconds: u64,
    /// The chain position of the `count_at` kind. None = each caller at the route's node.
    pub count_at: Option<usize>,
    /// Optional per-root-tier overrides keyed by the root's `rate_limit_tier`.
    pub tiers: BTreeMap<String, TierLimit>,
}

impl Policy {
    /// Effective `(requests, window_seconds)` for an optional root tier.
    pub fn effective(&self, tier: Option<&str>) -> (u64, u64) {
        if let Some(limit) = tier.and_then(|name| self.tiers.get(name)) {
            (limit.requests, limit.window_seconds)
        } else {
            (self.requests, self.window_seconds)
        }
    }
}

fn parse_tiers(
    policy_name: &str,
    tiers: &BTreeMap<String, TierLimitDoc>,
) -> Result<BTreeMap<String, TierLimit>, String> {
    tiers
        .iter()
        .map(|(tier, doc)| {
            let window_seconds = parse_duration(&doc.window)
                .filter(|d| *d >= Duration::from_secs(1))
                .ok_or_else(|| {
                    format!(
                        "rate_limit {policy_name} tier {tier:?} has invalid window {:?} (must be at least 1s)",
                        doc.window
                    )
                })?
                .as_secs();
            Ok((
                tier.clone(),
                TierLimit {
                    requests: doc.requests,
                    window_seconds,
                },
            ))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub read: Duration,
}

#[derive(Debug)]
pub struct Route {
    /// The service name in the config.
    pub service: String,
    pub base_url: String,
    /// The public path template, as audit and the logs name the route.
    pub path: String,
    pub method: String,
    pub scope: Scope,
    /// The kinds of the route's node chain, root first. Empty on `user` and `public`.
    pub chain: Vec<String>,
    pub upstream: Upstream,
    pub required: Required,
    /// Optional credential-narrowing permissions on routes without policy enforcement
    /// (`user` routes without `resource`, or `kind` routes with `permissions: any_member`).
    pub credential_permissions: Vec<String>,
    /// Every one is checked at once.
    pub policies: Vec<Policy>,
    pub audit: bool,
    pub allow_deleted: bool,
    pub require_jwt: bool,
    pub resource: Option<RouteResource>,
    pub timeouts: Timeouts,
    pub max_body_bytes: u64,
}

/// A request matched to a route: the chain params' values (slugs or ids, as
/// written, one per chain kind) and the route's own params, as matched.
#[derive(Clone, Debug)]
pub struct Matched {
    pub route: Arc<Route>,
    pub refs: Vec<String>,
    pub params: BTreeMap<String, String>,
}

#[derive(Debug)]
enum Segment {
    Literal(String),
    /// A chain param, by its position in the chain.
    Chain(usize),
    Param(String),
}

struct CompiledRoute {
    segments: Vec<Segment>,
    route: Arc<Route>,
}

#[derive(Default)]
pub struct RouteMap {
    /// Per method, in match order: a literal segment beats a param, from the left.
    by_method: HashMap<String, Vec<CompiledRoute>>,
}

impl RouteMap {
    /// Build from the feed. Err names the first route that can't be built: the
    /// caller refuses the whole snapshot.
    #[cfg(test)]
    pub fn from_feed(
        services: &BTreeMap<String, ServiceDoc>,
        rate_limits: &BTreeMap<String, PolicyDoc>,
        kinds: &Kinds,
    ) -> Result<Self, String> {
        Self::from_feed_with_options(
            services,
            rate_limits,
            kinds,
            AuthzMode::Rbac,
            DEFAULT_PERMISSION_SEPARATOR,
        )
    }

    #[cfg(test)]
    pub fn from_feed_with_options(
        services: &BTreeMap<String, ServiceDoc>,
        rate_limits: &BTreeMap<String, PolicyDoc>,
        kinds: &Kinds,
        authz_mode: AuthzMode,
        permission_separator: &str,
    ) -> Result<Self, String> {
        let compiled_policies = compile_policies(rate_limits)?;
        Self::from_compiled(
            services,
            &compiled_policies,
            kinds,
            authz_mode,
            permission_separator,
        )
    }

    pub fn from_compiled(
        services: &BTreeMap<String, ServiceDoc>,
        compiled_policies: &BTreeMap<String, CompiledPolicy>,
        kinds: &Kinds,
        authz_mode: AuthzMode,
        permission_separator: &str,
    ) -> Result<Self, String> {
        let mut by_method: HashMap<String, Vec<CompiledRoute>> = HashMap::new();
        for (name, service) in services {
            let timeouts = Timeouts {
                connect: parse_duration(&service.timeouts.connect)
                    .ok_or_else(|| format!("services.{name}.timeouts.connect"))?,
                read: parse_duration(&service.timeouts.read)
                    .ok_or_else(|| format!("services.{name}.timeouts.read"))?,
            };
            for (i, doc) in service.routes.iter().enumerate() {
                let compiled = build_route(
                    name,
                    service,
                    timeouts,
                    doc,
                    compiled_policies,
                    kinds,
                    authz_mode,
                    permission_separator,
                )
                .map_err(|e| {
                    format!(
                        "services.{name}.routes[{i}] ({} {}): {e}",
                        doc.method, doc.path
                    )
                })?;
                by_method
                    .entry(doc.method.clone())
                    .or_default()
                    .push(compiled);
            }
        }
        for routes in by_method.values_mut() {
            routes.sort_by(|a, b| {
                shape(&a.segments)
                    .cmp(&shape(&b.segments))
                    .then_with(|| a.route.path.cmp(&b.route.path))
                    .then_with(|| a.route.service.cmp(&b.route.service))
            });
        }
        Ok(Self { by_method })
    }

    pub fn find_route(&self, path: &str, method: &str) -> Option<Matched> {
        let segments = canonicalize_path(path).ok()?;
        self.find_route_segments(&segments, method)
    }

    pub fn find_route_segments(&self, segments: &[String], method: &str) -> Option<Matched> {
        self.by_method
            .get(method)?
            .iter()
            .find_map(|compiled| match_segments(compiled, segments))
    }

    pub fn route_count(&self) -> usize {
        self.by_method.values().map(Vec::len).sum()
    }

    /// Every route, in match order within each method.
    pub fn routes(&self) -> impl Iterator<Item = &Arc<Route>> {
        self.by_method.values().flatten().map(|c| &c.route)
    }
}

/// Literal before param, segment by segment: the order routes are tried in.
fn shape(segments: &[Segment]) -> Vec<bool> {
    segments
        .iter()
        .map(|s| !matches!(s, Segment::Literal(_)))
        .collect()
}

/// Pre-parsed rate-limit policy (window and tiers parsed once per snapshot).
pub struct CompiledPolicy {
    pub name: String,
    pub requests: u64,
    pub window_seconds: u64,
    pub count_at: Option<String>,
    pub tiers: BTreeMap<String, TierLimit>,
}

impl CompiledPolicy {
    pub fn compile(name: &str, doc: &PolicyDoc) -> Result<Self, String> {
        let window_seconds = parse_duration(&doc.window)
            .filter(|d| *d >= Duration::from_secs(1))
            .ok_or_else(|| {
                format!(
                    "rate_limit {name} has invalid window {:?} (must be at least 1s)",
                    doc.window
                )
            })?
            .as_secs();
        let tiers = parse_tiers(name, &doc.tiers)?;
        Ok(Self {
            name: name.to_string(),
            requests: doc.requests,
            window_seconds,
            count_at: doc.count_at.clone(),
            tiers,
        })
    }

    pub fn into_policy(&self, count_at: Option<usize>) -> Policy {
        Policy {
            name: self.name.clone(),
            requests: self.requests,
            window_seconds: self.window_seconds,
            count_at,
            tiers: self.tiers.clone(),
        }
    }
}

pub fn compile_policies(
    docs: &BTreeMap<String, PolicyDoc>,
) -> Result<BTreeMap<String, CompiledPolicy>, String> {
    docs.iter()
        .map(|(name, doc)| Ok((name.clone(), CompiledPolicy::compile(name, doc)?)))
        .collect()
}

fn match_segments(compiled: &CompiledRoute, request: &[String]) -> Option<Matched> {
    if compiled.segments.len() != request.len() {
        return None;
    }
    // Check literals and non-empty param values before allocating.
    for (segment, value) in compiled.segments.iter().zip(request) {
        match segment {
            Segment::Literal(text) if text == value => {}
            Segment::Literal(_) => return None,
            _ if value.is_empty() => return None,
            _ => {}
        }
    }
    let mut refs = vec![String::new(); compiled.route.chain.len()];
    let mut params = BTreeMap::new();
    for (segment, value) in compiled.segments.iter().zip(request) {
        match segment {
            Segment::Chain(i) => refs[*i] = value.clone(),
            Segment::Param(name) => {
                params.insert(name.clone(), value.clone());
            }
            Segment::Literal(_) => {}
        }
    }
    Some(Matched {
        route: compiled.route.clone(),
        refs,
        params,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_route(
    service_name: &str,
    service: &ServiceDoc,
    timeouts: Timeouts,
    doc: &RouteDoc,
    rate_limits: &BTreeMap<String, CompiledPolicy>,
    kinds: &Kinds,
    authz_mode: AuthzMode,
    _permission_separator: &str,
) -> Result<CompiledRoute, String> {
    let scope = match doc.scope.as_str() {
        "public" => Scope::Public,
        "user" => Scope::User,
        kind => Scope::Kind(kind.to_string()),
    };
    let chain = match &scope {
        Scope::Kind(kind) => kinds.chain(kind)?,
        _ => Vec::new(),
    };

    let segments = parse_path(&doc.path, &chain)?;
    let own_params: Vec<&str> = segments
        .iter()
        .filter_map(|s| match s {
            Segment::Param(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let upstream = Upstream::compile(&doc.upstream, &scope, &chain, &own_params)?;

    let required = match (&scope, &doc.permissions) {
        (Scope::Kind(_), Some(RequiredDoc::Permissions(list)))
            if !list.is_empty() && !list.iter().any(|p| p == "*") =>
        {
            Required::AnyOf(list.clone())
        }
        (Scope::Kind(_), Some(RequiredDoc::Word(w))) if w == "any_member" => Required::AnyMember,
        (Scope::Kind(_), other) => return Err(format!("permissions {other:?}")),
        (Scope::User, None) => Required::Nothing,
        (Scope::User, Some(RequiredDoc::Permissions(list)))
            if !list.is_empty() && !list.iter().any(|p| p == "*") =>
        {
            Required::AnyOf(list.clone())
        }
        (Scope::User, other) => return Err(format!("permissions {other:?}")),
        (Scope::Public, None) => Required::Nothing,
        (Scope::Public, other) => return Err(format!("permissions {other:?}")),
    };
    if doc
        .credential_permissions
        .iter()
        .any(|p| p.is_empty() || p == "*")
    {
        return Err("credential_permissions must not contain empty strings or \"*\"".to_string());
    }
    if !doc.credential_permissions.is_empty() {
        if scope == Scope::Public {
            return Err("credential_permissions is not valid in public scope".to_string());
        }
        if matches!(required, Required::AnyOf(_)) {
            return Err("credential_permissions cannot be combined with permissions".to_string());
        }
        if doc.require_jwt {
            return Err("credential_permissions cannot be combined with require_jwt".to_string());
        }
    }

    let policies = doc
        .rate_limit
        .iter()
        .map(|name| {
            let policy = rate_limits
                .get(name)
                .ok_or_else(|| format!("rate_limit {name} is not a policy"))?;
            let count_at = match &policy.count_at {
                None => None,
                Some(kind) => Some(chain.iter().position(|k| k == kind).ok_or_else(|| {
                    format!("rate_limit {name} counts at {kind}, outside the chain")
                })?),
            };
            Ok(policy.into_policy(count_at))
        })
        .collect::<Result<Vec<_>, String>>()?;

    let resource = match &doc.resource {
        None => {
            if scope == Scope::User && matches!(required, Required::AnyOf(_)) {
                return Err("permissions on a user route require resource".to_string());
            }
            None
        }
        Some(r) => {
            if scope == Scope::Public {
                return Err("resource is not valid in public scope".to_string());
            }
            if !authz_mode.uses_external_authorizer() {
                return Err("resource requires top-level authorizer".to_string());
            }
            if !matches!(&required, Required::AnyOf(list) if !list.is_empty()) {
                return Err("resource requires permissions to list at least one action".to_string());
            }
            Some(RouteResource {
                r#type: r.r#type.clone(),
                id: Upstream::compile(&r.id, &scope, &chain, &own_params)?,
            })
        }
    };

    Ok(CompiledRoute {
        segments,
        route: Arc::new(Route {
            service: service_name.to_string(),
            base_url: service.url.clone(),
            path: doc.path.clone(),
            method: doc.method.clone(),
            scope,
            chain,
            upstream,
            required,
            credential_permissions: doc.credential_permissions.clone(),
            policies,
            audit: doc.audit,
            allow_deleted: doc.allow_deleted,
            require_jwt: doc.require_jwt,
            resource,
            timeouts,
            max_body_bytes: service.max_body_bytes,
        }),
    })
}

/// A path's segments. Each `{param}` is a whole segment; one named for a chain
/// kind is that kind's param, and every chain kind has one.
fn parse_path(path: &str, chain: &[String]) -> Result<Vec<Segment>, String> {
    let mut segments = Vec::new();
    let mut seen = vec![false; chain.len()];
    let mut params: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(name) => match chain.iter().position(|k| k == name) {
                Some(i) if !seen[i] => {
                    seen[i] = true;
                    segments.push(Segment::Chain(i));
                }
                None if !params.contains(&name) => {
                    params.push(name);
                    segments.push(Segment::Param(name.to_string()));
                }
                _ => return Err(format!("path param {{{name}}} twice")),
            },
            None if segment.contains(['{', '}']) => {
                return Err(format!("path segment {segment} is not one param"));
            }
            None => segments.push(Segment::Literal(segment.to_string())),
        }
    }
    if let Some(i) = seen.iter().position(|s| !s) {
        return Err(format!("no {{{}}} in the path", chain[i]));
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kinds() -> Kinds {
        Kinds::from_feed(
            &serde_json::from_value(json!({
                "organization": { "path": "/orgs/{organization}" },
                "project": { "parent": "organization", "path": "/projects/{project}" }
            }))
            .unwrap(),
        )
    }

    fn route(path: &str, method: &str, scope: &str, upstream: &str) -> serde_json::Value {
        let required = match scope {
            "public" | "user" => json!(null),
            _ => json!(["x:read"]),
        };
        json!({ "path": path, "method": method, "scope": scope, "upstream": upstream,
                "permissions": required, "rate_limit": [], "audit": false,
                "allow_deleted": false })
    }

    fn service(routes: Vec<serde_json::Value>) -> serde_json::Value {
        json!({ "url": "http://svc:3000", "timeouts": { "connect": "2s", "read": "1m" },
                "max_body_bytes": 1024, "routes": routes })
    }

    fn build_with(
        services: serde_json::Value,
        rate_limits: serde_json::Value,
    ) -> Result<RouteMap, String> {
        let services: BTreeMap<String, ServiceDoc> = serde_json::from_value(services).unwrap();
        let rate_limits: BTreeMap<String, PolicyDoc> = serde_json::from_value(rate_limits).unwrap();
        RouteMap::from_feed(&services, &rate_limits, &kinds())
    }

    fn one(route: serde_json::Value) -> Result<RouteMap, String> {
        build_with(json!({ "svc": service(vec![route]) }), json!({}))
    }

    #[test]
    fn a_literal_beats_a_param_from_the_left() {
        let map = build_with(
            json!({
                "b": service(vec![
                    route("/api/{id}", "GET", "public", "/api/{id}"),
                    route("/a/{x}/c", "GET", "public", "/x"),
                ]),
                "a": service(vec![
                    route("/api/health", "GET", "public", "/health"),
                    route("/a/b/{y}", "GET", "public", "/y"),
                ]),
            }),
            json!({}),
        )
        .unwrap();
        let m = map.find_route("/api/health", "GET").unwrap();
        assert_eq!(m.route.service, "a");
        let m = map.find_route("/api/x", "GET").unwrap();
        assert_eq!(m.route.service, "b");
        assert_eq!(m.params["id"], "x");
        // Both shapes match; the literal in the second segment decides.
        assert_eq!(
            map.find_route("/a/b/c", "GET").unwrap().route.path,
            "/a/b/{y}"
        );
        // Percent-encoded literal segments canonicalize BEFORE matching (closes %73ettings smuggling).
        assert_eq!(
            map.find_route("/api/%68ealth", "GET")
                .unwrap()
                .route
                .service,
            "a"
        );
        assert!(map.find_route("/api/%2e%2e", "GET").is_none());
        assert!(map.find_route("/api/a%2fb", "GET").is_none());
        assert!(map.find_route("/api/a%5cb", "GET").is_none());
        assert!(map.find_route("/api/a\\b", "GET").is_none());
        assert!(map.find_route("/api/%2568ealth", "GET").is_none());
        assert!(map.find_route("/api/x", "POST").is_none());
        assert!(map.find_route("/api/", "GET").is_none());
        assert!(map.find_route("/api/x/", "GET").is_none());
    }

    #[test]
    fn a_kind_route_takes_its_chain_from_the_kinds() {
        let map = one(route(
            "/orgs/{organization}/projects/{project}/plans/{plan_id}",
            "GET",
            "project",
            "/projects/{project.id}/plans/{plan_id}",
        ))
        .unwrap();
        let m = map
            .find_route("/orgs/acme/projects/web/plans/pro", "GET")
            .unwrap();
        assert_eq!(m.route.scope, Scope::Kind("project".into()));
        assert_eq!(m.route.chain, vec!["organization", "project"]);
        assert_eq!(m.refs, vec!["acme", "web"]);
        assert_eq!(
            m.params,
            BTreeMap::from([("plan_id".to_string(), "pro".to_string())])
        );
        assert_eq!(m.route.required, Required::AnyOf(vec!["x:read".into()]));
        assert_eq!(
            m.route.timeouts,
            Timeouts {
                connect: Duration::from_secs(2),
                read: Duration::from_secs(60)
            }
        );
        assert_eq!(m.route.max_body_bytes, 1024);
    }

    #[test]
    fn policies_resolve_by_name_and_count_at_its_chain_position() {
        let mut r = route(
            "/orgs/{organization}/projects/{project}/check",
            "POST",
            "project",
            "/projects/{project.id}/check",
        );
        r["rate_limit"] = json!(["per-caller", "evals-org"]);
        let map = build_with(
            json!({ "svc": service(vec![r]) }),
            json!({
                "per-caller": { "requests": 100, "window": "1s" },
                "evals-org": { "requests": 300, "window": "1s", "count_at": "organization" }
            }),
        )
        .unwrap();
        let m = map.find_route("/orgs/a/projects/b/check", "POST").unwrap();
        assert_eq!(
            m.route.policies,
            vec![
                Policy {
                    name: "per-caller".into(),
                    requests: 100,
                    window_seconds: 1,
                    count_at: None,
                    tiers: BTreeMap::new(),
                },
                Policy {
                    name: "evals-org".into(),
                    requests: 300,
                    window_seconds: 1,
                    count_at: Some(0),
                    tiers: BTreeMap::new(),
                },
            ]
        );
    }

    #[test]
    fn policy_tiers_override_requests_and_window() {
        let mut r = route("/orgs/{organization}/x", "GET", "organization", "/x");
        r["rate_limit"] = json!(["tiered"]);
        let map = build_with(
            json!({ "svc": service(vec![r]) }),
            json!({
                "tiered": {
                    "requests": 10,
                    "window": "1m",
                    "tiers": {
                        "enterprise": { "requests": 1000, "window": "10s" }
                    }
                }
            }),
        )
        .unwrap();
        let m = map.find_route("/orgs/acme/x", "GET").unwrap();
        let policy = &m.route.policies[0];
        assert_eq!(policy.effective(None), (10, 60));
        assert_eq!(policy.effective(Some("unknown")), (10, 60));
        assert_eq!(policy.effective(Some("enterprise")), (1000, 10));

        // Invalid tier window is rejected.
        let mut bad = route("/orgs/{organization}/x", "GET", "organization", "/x");
        bad["rate_limit"] = json!(["tiered"]);
        let err = build_with(
            json!({ "svc": service(vec![bad]) }),
            json!({
                "tiered": {
                    "requests": 10,
                    "window": "1m",
                    "tiers": { "bad": { "requests": 5, "window": "0s" } }
                }
            }),
        )
        .err()
        .unwrap();
        assert!(err.contains("invalid window"), "{err}");
    }

    #[test]
    fn refuses_what_it_cannot_build() {
        let mut any_member = route("/orgs/{organization}/x", "GET", "organization", "/x");
        any_member["permissions"] = json!("anyone");
        let mut unset = route("/orgs/{organization}/x", "GET", "organization", "/x");
        unset["permissions"] = json!(null);
        let mut unknown_policy = route("/x", "GET", "public", "/x");
        unknown_policy["rate_limit"] = json!(["nope"]);
        let mut bad_timeout = service(vec![route("/x", "GET", "public", "/x")]);
        bad_timeout["timeouts"]["read"] = json!("soon");
        for (svc, why) in [
            (
                service(vec![route("/x", "GET", "folder", "/x")]),
                "not a kind",
            ),
            (
                service(vec![route("/projects/{project}", "GET", "project", "/p")]),
                "no {organization}",
            ),
            (
                service(vec![route("/files/{name}.json", "GET", "public", "/f")]),
                "not one param",
            ),
            (
                service(vec![route("/a/{id}/b/{id}", "GET", "public", "/f")]),
                "twice",
            ),
            (
                service(vec![route(
                    "/orgs/{organization}",
                    "GET",
                    "organization",
                    "/p/{project.id}",
                )]),
                "placeholder",
            ),
            (
                service(vec![route("/x", "GET", "public", "/u/{user.id}")]),
                "placeholder",
            ),
            (service(vec![any_member]), "permissions"),
            (service(vec![unset]), "permissions"),
            (service(vec![unknown_policy]), "not a policy"),
            (bad_timeout, "timeouts.read"),
        ] {
            let err = build_with(json!({ "svc": svc.clone() }), json!({}))
                .err()
                .unwrap_or_else(|| panic!("built {svc}"));
            assert!(err.contains(why), "{svc}: {err}");
        }

        let mut org_wide = route("/user/x", "GET", "user", "/x");
        org_wide["rate_limit"] = json!(["org"]);
        let err = build_with(
            json!({ "svc": service(vec![org_wide]) }),
            json!({ "org": { "requests": 1, "window": "1s", "count_at": "organization" } }),
        )
        .err()
        .unwrap();
        assert!(err.contains("outside the chain"), "{err}");

        let mut zero_window = route("/x", "GET", "public", "/x");
        zero_window["rate_limit"] = json!(["zero"]);
        for window in ["0s", "0m"] {
            let err = build_with(
                json!({ "svc": service(vec![zero_window.clone()]) }),
                json!({ "zero": { "requests": 10, "window": window } }),
            )
            .err()
            .unwrap();
            assert!(err.contains("invalid window"), "{window}: {err}");
        }
    }

    #[test]
    fn credential_permissions_compile_on_any_member_and_user_routes() {
        let mut children = route(
            "/orgs/{organization}/projects",
            "GET",
            "organization",
            "/nodes/{organization.id}/children/project",
        );
        children["permissions"] = json!("any_member");
        children["credential_permissions"] = json!(["project_view"]);
        let mut lookup = route(
            "/orgs/{organization}/members/lookup",
            "POST",
            "organization",
            "/nodes/{organization.id}/members/lookup",
        );
        lookup["permissions"] = json!("any_member");
        let services: BTreeMap<String, ServiceDoc> =
            serde_json::from_value(json!({ "identity": service(vec![children, lookup]) })).unwrap();
        let rate_limits: BTreeMap<String, PolicyDoc> = BTreeMap::new();
        let map = RouteMap::from_feed(&services, &rate_limits, &kinds()).unwrap();
        let m_children = map.find_route("/orgs/acme/projects", "GET").unwrap();
        assert_eq!(
            m_children.route.credential_permissions,
            vec!["project_view".to_string()]
        );
        let m_lookup = map.find_route("/orgs/acme/members/lookup", "POST").unwrap();
        assert!(m_lookup.route.credential_permissions.is_empty());
    }

    #[test]
    fn user_scope_accepts_credential_permissions_and_authzen_resources() {
        let mut ok_user = route(
            "/user/api/notes",
            "GET",
            "user",
            "/users/{user.id}/api/notes",
        );
        ok_user["credential_permissions"] = json!(["personal:read", "bot:read"]);
        let map = one(ok_user).unwrap();
        let matched = map.find_route("/user/api/notes", "GET").unwrap();
        assert_eq!(matched.route.required, Required::Nothing);
        assert_eq!(
            matched.route.credential_permissions,
            vec!["personal:read".to_string(), "bot:read".to_string()]
        );

        // User scope with AuthZEN resource + permissions + require_jwt succeeds in external authorizer mode.
        let mut res_user = route(
            "/api/todos/{todo_id}",
            "DELETE",
            "user",
            "/api/todos/{todo_id}",
        );
        res_user["permissions"] = json!(["todos_delete"]);
        res_user["resource"] = json!({ "type": "todo", "id": "{user.id}:{todo_id}" });
        res_user["require_jwt"] = json!(true);
        let services: BTreeMap<String, ServiceDoc> =
            serde_json::from_value(json!({ "svc": service(vec![res_user]) })).unwrap();
        let map = RouteMap::from_feed_with_options(
            &services,
            &BTreeMap::new(),
            &Kinds::from_feed(&BTreeMap::new()),
            AuthzMode::External,
            "_",
        )
        .unwrap();
        let matched = map.find_route("/api/todos/t1", "DELETE").unwrap();
        assert_eq!(
            matched.route.required,
            Required::AnyOf(vec!["todos_delete".into()])
        );
        assert!(matched.route.require_jwt);
        assert_eq!(matched.route.resource.as_ref().unwrap().r#type, "todo");

        // User scope rejects permissions without resource, any_member, wildcard, and credential_permissions + require_jwt.
        let mut user_no_res = route("/user/api/notes", "GET", "user", "/users/{user.id}/notes");
        user_no_res["permissions"] = json!(["personal:read"]);
        assert!(one(user_no_res).is_err());

        let mut user_any = route("/user/api/notes", "GET", "user", "/users/{user.id}/notes");
        user_any["permissions"] = json!("any_member");
        assert!(one(user_any).is_err());

        let mut user_star = route("/user/api/notes", "GET", "user", "/users/{user.id}/notes");
        user_star["credential_permissions"] = json!(["*"]);
        assert!(one(user_star).is_err());

        let mut user_jwt_cred = route("/user/api/notes", "POST", "user", "/users/{user.id}/notes");
        user_jwt_cred["credential_permissions"] = json!(["personal:write"]);
        user_jwt_cred["require_jwt"] = json!(true);
        assert!(one(user_jwt_cred).is_err());

        // Public scope still rejects permissions and credential_permissions.
        let mut pub_perms = route("/health", "GET", "public", "/health");
        pub_perms["permissions"] = json!(["health:read"]);
        assert!(one(pub_perms).is_err());

        let mut pub_cred = route("/health", "GET", "public", "/health");
        pub_cred["credential_permissions"] = json!(["health:read"]);
        assert!(one(pub_cred).is_err());
    }
}
