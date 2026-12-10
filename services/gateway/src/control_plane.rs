//! What the gateway runs on: routes and rate limits from the control plane.
//!
//! At boot the gateway waits for its first snapshot. It then long-polls
//! `GET {CONTROL_PLANE_URL}/internal/gateway?after={revision}` and swaps the
//! whole snapshot on every change. While the control plane is down it keeps
//! serving the last snapshot. A snapshot it can't parse or build is refused whole:
//! it keeps the current one and reports the refusal on its next poll. Contract:
//! docs/reference/gateway.md#control-plane.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{error, info, warn};

use crate::auth::invalidations::InvalidationTracker;
use crate::auth::is_valid_claim_key;
use crate::authorizer::{resolve_authorizer, AuthorizerDoc, AuthorizerSpec, AuthzMode};
use crate::kinds::{KindDoc, Kinds};
use crate::metrics;
use crate::route_map::{Policy, PolicyDoc, RouteMap, ServiceDoc, DEFAULT_PERMISSION_SEPARATOR};

/// Longer than the control plane's long-poll wait, so an idle poll ends with 204.
const POLL_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);
/// The most of a refusal's reason a poll reports.
const MAX_REASON_CHARS: usize = 512;
/// Required-feature capabilities this gateway build enforces (`B-1`).
const SUPPORTED_FEATURES: &[&str] = &[
    "authorizer_require_roles",
    "credential_permissions",
    "optional_tenancy",
    "policy_claims",
    "route_require_jwt",
    "user_route_authorizer",
];
/// One control-plane revision, swapped whole.
pub struct Snapshot {
    pub revision: i64,
    pub routes: RouteMap,
    /// The policies `defaults.rate_limit` names, counted per credential for
    /// `POST /access/routes`. Empty when `defaults.rate_limit` is unset.
    pub default_policies: Vec<Policy>,
    /// Deployment-wide authorization mode (`rbac`, `external_with_roles`, or `external`).
    pub authz_mode: AuthzMode,
    /// Deployment-wide external AuthZEN 1.0 authorizer, if configured.
    pub authorizer: Option<AuthorizerSpec>,
    /// Separator joining permission segments in built-in routes (`:`, `_`, `.`, or `-`).
    pub permission_separator: String,
    /// Logical claim names forwarded from JWTs to identity for per-root security policy checks.
    pub policy_claims: Vec<String>,
}

#[derive(Deserialize)]
struct GatewayFeed {
    revision: i64,
    #[serde(default)]
    required_features: Vec<String>,
    #[serde(default)]
    kinds: BTreeMap<String, KindDoc>,
    services: BTreeMap<String, ServiceDoc>,
    rate_limits: BTreeMap<String, PolicyDoc>,
    defaults: DefaultsFeed,
    #[serde(default)]
    policy_claims: Vec<String>,
    #[serde(default)]
    permission_separator: Option<String>,
    #[serde(default)]
    authorizer: Option<AuthorizerDoc>,
}

/// `defaults`. The gateway reads only `rate_limit`: a route's own timeouts
/// and body limit come filled in.
#[derive(Deserialize)]
struct DefaultsFeed {
    rate_limit: Vec<String>,
}

#[derive(Debug)]
pub enum ControlPlaneError {
    Network(String),
    Status(u16),
    Decode(String),
}

impl std::fmt::Display for ControlPlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlPlaneError::Network(m) => write!(f, "control plane unreachable: {m}"),
            ControlPlaneError::Status(s) => write!(f, "control plane answered {s}"),
            ControlPlaneError::Decode(m) => write!(f, "control plane answer did not parse: {m}"),
        }
    }
}

impl std::error::Error for ControlPlaneError {}

/// Where this replica stands, sent on every poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub replica: String,
    /// The revision it serves; `0` before its first.
    pub loaded: i64,
    /// The newest revision it was served, when it refused that one, and why.
    pub refused: Option<(i64, String)>,
}

impl Report {
    pub fn new(replica: String) -> Self {
        Self {
            replica,
            loaded: 0,
            refused: None,
        }
    }

    /// The newest revision it was served, loaded or refused: the poll's `after`.
    pub fn cursor(&self) -> i64 {
        self.refused
            .as_ref()
            .map_or(self.loaded, |(r, _)| (*r).max(self.loaded))
    }

    pub fn loaded(&mut self, revision: i64) {
        self.loaded = revision;
        self.refused = None;
        metrics::record_config_revision(revision);
    }

    /// Logs and counts a refusal once per revision. Returns `true` when this
    /// revision was newly refused, `false` if it was already refused.
    pub fn refused(&mut self, revision: i64, reason: String) -> bool {
        if self.refused.as_ref().is_some_and(|(r, _)| *r == revision) {
            return false;
        }
        error!(
            revision,
            error = %reason,
            "control-plane snapshot refused; keeping current routes"
        );
        metrics::record_config_refused();
        self.refused = Some((revision, reason.chars().take(MAX_REASON_CHARS).collect()));
        true
    }

    /// The query a poll carries.
    pub fn query(&self, after: Option<i64>) -> Vec<(&'static str, String)> {
        let mut q = Vec::new();
        if let Some(after) = after {
            q.push(("after", after.to_string()));
        }
        q.push(("replica", self.replica.clone()));
        q.push(("loaded", self.loaded.to_string()));
        if let Some((revision, reason)) = &self.refused {
            q.push(("refused", revision.to_string()));
            q.push(("reason", reason.clone()));
        }
        q
    }
}

pub struct ControlPlane {
    snapshot: Arc<ArcSwapOption<Snapshot>>,
}

impl ControlPlane {
    /// Starts loading the first snapshot and following changes in the background.
    /// Until the first snapshot arrives, `snapshot()` holds `None` so health
    /// probes can bind immediately (`/health/live` 200, `/health/ready` 503).
    pub fn start(
        base_url: &str,
        replica: String,
        env_authorizer: Option<AuthorizerSpec>,
        invalidations: InvalidationTracker,
        runtime: &tokio::runtime::Handle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let client = Client::new(base_url);
        let report = Report::new(replica);
        let snapshot = Arc::new(ArcSwapOption::empty());
        let follower = snapshot.clone();
        runtime.spawn(async move {
            run(
                client,
                report,
                follower,
                env_authorizer,
                invalidations,
                shutdown,
            )
            .await
        });
        Self { snapshot }
    }

    pub fn snapshot(&self) -> Arc<ArcSwapOption<Snapshot>> {
        self.snapshot.clone()
    }
}

fn publish_snapshot(
    target: &ArcSwapOption<Snapshot>,
    invalidations: &InvalidationTracker,
    report: &mut Report,
    next: Snapshot,
) -> (i64, usize) {
    let revision = next.revision;
    let routes = next.routes.route_count();
    invalidations.observe_snapshot_revision(revision);
    target.store(Some(Arc::new(next)));
    report.loaded(revision);
    (revision, routes)
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let _ = shutdown.wait_for(|&stopped| stopped).await;
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        _ = wait_shutdown(shutdown) => true,
        _ = sleep(delay) => false,
    }
}

async fn run(
    client: Client,
    mut report: Report,
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    env_authorizer: Option<AuthorizerSpec>,
    invalidations: InvalidationTracker,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut retry = Duration::from_secs(1);
    let first = loop {
        // After a refusal, wait for a newer revision.
        let after = report.refused.as_ref().map(|(r, _)| *r);
        let query = report.query(after);
        let fetched = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            res = client.fetch(&query) => res,
        };
        match fetched {
            Ok(Some(feed)) => match revision_of(&feed) {
                Some(revision) => match build_with_authorizer(feed, env_authorizer.as_ref()) {
                    Ok(snapshot) => break snapshot,
                    Err(e) => {
                        if !report.refused(revision, e) {
                            if sleep_or_shutdown(retry, &mut shutdown).await {
                                return;
                            }
                            retry = (retry * 2).min(MAX_RETRY_DELAY);
                        }
                    }
                },
                None => {
                    error!("control-plane answer has no revision; retrying");
                    if sleep_or_shutdown(retry, &mut shutdown).await {
                        return;
                    }
                    retry = (retry * 2).min(MAX_RETRY_DELAY);
                }
            },
            Ok(None) => {
                retry = Duration::from_secs(1);
            }
            Err(e) => {
                warn!(error = %e, "waiting for the control plane");
                if sleep_or_shutdown(retry, &mut shutdown).await {
                    return;
                }
                retry = (retry * 2).min(MAX_RETRY_DELAY);
            }
        }
    };
    let (revision, routes) = publish_snapshot(&snapshot, &invalidations, &mut report, first);
    info!(revision, routes, "control-plane snapshot loaded");

    follow(
        client,
        report,
        snapshot,
        env_authorizer,
        invalidations,
        shutdown,
    )
    .await;
}

/// Long-polls for each newer revision. A refused snapshot is skipped (the current
/// one stays) and the cursor moves past it, so the next change is still picked up.
async fn follow(
    client: Client,
    mut report: Report,
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    env_authorizer: Option<AuthorizerSpec>,
    invalidations: InvalidationTracker,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut retry = Duration::from_secs(1);
    loop {
        let query = report.query(Some(report.cursor()));
        let fetched = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            res = client.fetch(&query) => res,
        };
        match fetched {
            Ok(None) => {
                retry = Duration::from_secs(1);
            }
            Ok(Some(feed)) => {
                let Some(revision) = revision_of(&feed) else {
                    error!("control-plane answer has no revision; keeping current routes");
                    if sleep_or_shutdown(retry, &mut shutdown).await {
                        return;
                    }
                    retry = (retry * 2).min(MAX_RETRY_DELAY);
                    continue;
                };
                match build_with_authorizer(feed, env_authorizer.as_ref()) {
                    Ok(next) => {
                        retry = Duration::from_secs(1);
                        let (revision, routes) =
                            publish_snapshot(&snapshot, &invalidations, &mut report, next);
                        info!(revision, routes, "control-plane snapshot reloaded");
                    }
                    Err(e) => {
                        if !report.refused(revision, e) {
                            if sleep_or_shutdown(retry, &mut shutdown).await {
                                return;
                            }
                            retry = (retry * 2).min(MAX_RETRY_DELAY);
                        }
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "control-plane poll failed; keeping current routes");
                if sleep_or_shutdown(retry, &mut shutdown).await {
                    return;
                }
                retry = (retry * 2).min(MAX_RETRY_DELAY);
            }
        }
    }
}

/// The revision a feed answer names, if it names one: a refused snapshot is
/// reported by it.
fn revision_of(feed: &Value) -> Option<i64> {
    feed.get("revision").and_then(Value::as_i64)
}

/// Parses a feed answer and builds it, or refuses it whole with the reason.
pub fn build(feed: Value) -> Result<Snapshot, String> {
    build_with_authorizer(feed, None)
}

fn resolve_permission_separator(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None => Ok(DEFAULT_PERMISSION_SEPARATOR.to_string()),
        Some(sep @ (":" | "_" | "." | "-")) => Ok(sep.to_string()),
        Some(other) => Err(format!(
            "permission_separator {other:?} is unsupported (expected \":\", \"_\", \".\", or \"-\")"
        )),
    }
}

/// Parses a feed answer with optional process-environment authorizer wiring.
pub fn build_with_authorizer(
    feed: Value,
    env_authorizer: Option<&AuthorizerSpec>,
) -> Result<Snapshot, String> {
    let feed: GatewayFeed = serde_json::from_value(feed).map_err(|e| e.to_string())?;
    for feat in &feed.required_features {
        if !SUPPORTED_FEATURES.contains(&feat.as_str()) {
            return Err(format!(
                "required_features: unsupported feature {feat:?}; upgrade gateway before activating this revision"
            ));
        }
    }
    let kinds = Kinds::from_feed(&feed.kinds);
    let permission_separator = resolve_permission_separator(feed.permission_separator.as_deref())?;
    let (authz_mode, authorizer) = resolve_authorizer(feed.authorizer.as_ref(), env_authorizer)?;
    let compiled_policies = crate::route_map::compile_policies(&feed.rate_limits)?;
    let routes = RouteMap::from_compiled(
        &feed.services,
        &compiled_policies,
        &kinds,
        authz_mode,
        &permission_separator,
    )?;
    let default_policies = feed
        .defaults
        .rate_limit
        .iter()
        .map(|name| match compiled_policies.get(name) {
            None => Err(format!("defaults.rate_limit: no policy {name:?}")),
            Some(p) if p.count_at.is_some() => {
                Err(format!("defaults.rate_limit: {name:?} counts at a kind"))
            }
            Some(p) => Ok(p.into_policy(None)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    const MAX_POLICY_CLAIMS: usize = 32;
    let mut policy_claims = Vec::new();
    for item in &feed.policy_claims {
        let key = item.trim();
        if key.is_empty() {
            continue;
        }
        if !is_valid_claim_key(key) {
            return Err(format!("policy_claims: invalid claim key {key:?}"));
        }
        if !policy_claims.iter().any(|name| name == key) {
            if policy_claims.len() >= MAX_POLICY_CLAIMS {
                return Err(format!(
                    "policy_claims: at most {MAX_POLICY_CLAIMS} claims allowed"
                ));
            }
            policy_claims.push(key.to_string());
        }
    }
    Ok(Snapshot {
        revision: feed.revision,
        routes,
        default_policies,
        authz_mode,
        authorizer,
        permission_separator,
        policy_claims,
    })
}

struct Client {
    http: reqwest::Client,
    url: String,
}

impl Client {
    fn new(base_url: &str) -> Self {
        crate::net::install_rustls_provider();
        let http = reqwest::Client::builder()
            .timeout(POLL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to create reqwest client");
        Self {
            http,
            url: format!("{}/internal/gateway", base_url.trim_end_matches('/')),
        }
    }

    /// The snapshot the query asks for, or None when nothing newer came in the wait.
    async fn fetch(&self, query: &[(&str, String)]) -> Result<Option<Value>, ControlPlaneError> {
        let resp = self
            .http
            .get(&self.url)
            .query(query)
            .send()
            .await
            .map_err(|e| ControlPlaneError::Network(e.to_string()))?;
        match resp.status().as_u16() {
            204 => Ok(None),
            200 => resp
                .json::<Value>()
                .await
                .map(Some)
                .map_err(|e| ControlPlaneError::Decode(e.to_string())),
            other => Err(ControlPlaneError::Status(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn feed(services: Value) -> Value {
        json!({
            "revision": 7,
            "kinds": { "organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" } },
            "services": services,
            "rate_limits": {
                "default": { "requests": 1, "window": "1s" },
                "standard": { "requests": 60, "window": "30s" },
                "burst": { "requests": 5, "window": "1s" },
                "per-org": { "requests": 9, "window": "1s", "count_at": "organization" }
            },
            "defaults": { "rate_limit": ["standard", "burst"] }
        })
    }

    fn widgets(timeouts: Value) -> Value {
        json!({ "widgets": {
            "url": "http://widgets:3000", "timeouts": timeouts, "max_body_bytes": 2048,
            "routes": [{ "path": "/widgets", "method": "GET", "scope": "public", "upstream": "/widgets",
                         "permissions": null, "rate_limit": [], "audit": false,
                         "allow_deleted": false }]
        }})
    }

    #[test]
    fn builds_routes_cors_and_defaults() {
        let snapshot = build(feed(widgets(json!({ "connect": "1s", "read": "60s" })))).unwrap();
        assert_eq!(snapshot.revision, 7);
        let m = snapshot.routes.find_route("/widgets", "GET").unwrap();
        assert_eq!(m.route.timeouts.read, Duration::from_secs(60));
        assert_eq!(m.route.max_body_bytes, 2048);
        assert_eq!(snapshot.routes.route_count(), 1);
        assert_eq!(
            snapshot.default_policies,
            vec![
                Policy {
                    name: "standard".into(),
                    requests: 60,
                    window_seconds: 30,
                    count_at: None,
                    tiers: BTreeMap::new(),
                },
                Policy {
                    name: "burst".into(),
                    requests: 5,
                    window_seconds: 1,
                    count_at: None,
                    tiers: BTreeMap::new(),
                }
            ]
        );
        // Empty defaults.rate_limit is allowed (unlimited by default).
        let mut no_default_policy = feed(json!({}));
        no_default_policy["defaults"]["rate_limit"] = json!([]);
        assert!(build(no_default_policy)
            .unwrap()
            .default_policies
            .is_empty());
    }

    #[test]
    fn refuses_a_snapshot_it_cannot_parse_or_build() {
        let mut no_revision = feed(json!({}));
        no_revision.as_object_mut().unwrap().remove("revision");
        let mut no_rate_limits = feed(json!({}));
        no_rate_limits
            .as_object_mut()
            .unwrap()
            .remove("rate_limits");
        let mut no_defaults = feed(json!({}));
        no_defaults.as_object_mut().unwrap().remove("defaults");
        let mut unknown_default = feed(json!({}));
        unknown_default["defaults"]["rate_limit"] = json!(["ghost"]);
        let mut counted_default = feed(json!({}));
        counted_default["defaults"]["rate_limit"] = json!(["per-org"]);
        let mut zero_window_default = feed(json!({}));
        zero_window_default["rate_limits"]["standard"]["window"] = json!("0s");
        for bad in [
            no_revision,
            no_rate_limits,
            no_defaults,
            unknown_default,
            counted_default,
            zero_window_default,
            feed(json!({ "w": { "url": "http://w:1" } })),
            feed(widgets(json!({ "connect": "1s" }))),
            feed(widgets(json!({ "connect": "fast", "read": "1s" }))),
        ] {
            assert!(build(bad.clone()).is_err(), "{bad}");
        }
    }

    /// The control plane's canonical catalog gateway feed builds cleanly here
    /// and every route in it is reachable at its own path.
    #[test]
    fn catalog_fixture_feed_builds() {
        let path = std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../control-plane/fixtures/catalog/gateway-feed.json"
        ));
        let text = std::fs::read_to_string(&path).expect("catalog gateway-feed.json");
        let feed: Value = serde_json::from_str(&text).unwrap();
        let want: usize = feed["services"]
            .as_object()
            .unwrap()
            .values()
            .map(|s| s["routes"].as_array().unwrap().len())
            .sum();
        assert!(want >= 78, "catalog routes: {want}");
        let snapshot = build(feed).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(snapshot.routes.route_count(), want, "{}", path.display());
        for route in snapshot.routes.routes() {
            let path_of = route
                .path
                .split('/')
                .map(|s| if s.starts_with('{') { "01x" } else { s })
                .collect::<Vec<_>>()
                .join("/");
            let m = snapshot.routes.find_route(&path_of, &route.method).unwrap();
            assert_eq!(m.route.path, route.path, "{}", path.display());
        }
    }

    #[test]
    fn a_poll_reports_what_it_loaded_and_what_it_refused() {
        let mut report = Report::new("gw-1".into());
        assert_eq!(
            report.query(None),
            vec![("replica", "gw-1".to_string()), ("loaded", "0".to_string())]
        );
        report.loaded(41);
        assert!(report.refused(42, "x".repeat(MAX_REASON_CHARS + 10)));
        assert!(!report.refused(42, "same revision again".into()));
        assert_eq!(report.cursor(), 42);
        let q = report.query(Some(report.cursor()));
        assert_eq!(q[0], ("after", "42".to_string()));
        assert_eq!(q[2], ("loaded", "41".to_string()));
        assert_eq!(q[3], ("refused", "42".to_string()));
        assert_eq!(q[4].1.len(), MAX_REASON_CHARS);
        // After a store reset to a lower bad revision, refusing it again reports false so follow backs off.
        assert!(report.refused(3, "bad after reset".into()));
        assert!(!report.refused(3, "bad after reset".into()));
        assert_eq!(report.cursor(), 41);
        // A newer revision that loads clears the refusal.
        report.loaded(43);
        assert_eq!(report.cursor(), 43);
        assert_eq!(report.query(None).len(), 2);
    }

    #[test]
    fn publish_snapshot_advances_and_rewinds_invalidation_config_revision() {
        let target = ArcSwapOption::empty();
        let tracker = InvalidationTracker::new(Duration::from_secs(60));
        let mut report = Report::new("gw-1".into());
        assert_eq!(tracker.snapshot_config_revision(), None);

        let snap7 = build(feed(json!({}))).unwrap();
        let (rev, _) = publish_snapshot(&target, &tracker, &mut report, snap7);
        assert_eq!(rev, 7);
        assert_eq!(tracker.snapshot_config_revision(), Some(7));
        assert_eq!(target.load().as_ref().unwrap().revision, 7);
        assert_eq!(report.loaded, 7);

        let gen_at_7 = tracker.global_gen();
        let mut feed9 = feed(json!({}));
        feed9["revision"] = json!(9);
        let snap9 = build(feed9).unwrap();
        let (rev, _) = publish_snapshot(&target, &tracker, &mut report, snap9);
        assert_eq!(rev, 9);
        assert_eq!(tracker.snapshot_config_revision(), Some(9));
        assert!(tracker.global_gen() > gen_at_7);

        // PITR rewind (9 -> 3) updates exact revision and bumps global_gen.
        let gen_at_9 = tracker.global_gen();
        let mut feed3 = feed(json!({}));
        feed3["revision"] = json!(3);
        let snap3 = build(feed3).unwrap();
        let (rev, _) = publish_snapshot(&target, &tracker, &mut report, snap3);
        assert_eq!(rev, 3);
        assert_eq!(tracker.snapshot_config_revision(), Some(3));
        assert!(tracker.global_gen() > gen_at_9);
    }

    #[test]
    fn refuses_unknown_required_features_and_accepts_known_ones() {
        let mut ok_feed = feed(json!({}));
        ok_feed["required_features"] = json!([
            "authorizer_require_roles",
            "credential_permissions",
            "optional_tenancy",
            "policy_claims",
            "route_require_jwt",
            "user_route_authorizer"
        ]);
        assert!(build(ok_feed).is_ok());

        let mut bad_feed = feed(json!({}));
        bad_feed["required_features"] = json!(["future_v99_feature"]);
        let err = build(bad_feed).err().unwrap();
        assert!(err.contains("future_v99_feature"), "{err}");
    }

    #[test]
    fn resolves_authorizer_modes_optional_tenancy_and_permission_separator() {
        use crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME;

        let env_spec = AuthorizerSpec {
            url: "http://topaz:9393".into(),
            timeout: Duration::from_secs(2),
            cache_ttl: Duration::ZERO,
            negative_cache_ttl: Duration::ZERO,
            token: Some("topaz-key".into()),
            auth_scheme: DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
            roles_property: None,
            require_roles: false,
        };

        // 1. No authorizer -> Rbac, default separator ":".
        let snap_rbac = build_with_authorizer(feed(json!({})), Some(&env_spec)).unwrap();
        assert_eq!(snap_rbac.authz_mode, AuthzMode::Rbac);
        assert!(snap_rbac.authorizer.is_none());
        assert_eq!(snap_rbac.permission_separator, ":");

        // 2. Authorizer with roles_property -> ExternalWithRoles.
        let mut ext_roles = feed(json!({}));
        ext_roles["authorizer"] = json!({
            "mode": "authzen",
            "roles_property": "cerbos.roles",
            "require_roles": true
        });
        let snap_ext_roles = build_with_authorizer(ext_roles, Some(&env_spec)).unwrap();
        assert_eq!(snap_ext_roles.authz_mode, AuthzMode::ExternalWithRoles);
        let authz = snap_ext_roles.authorizer.unwrap();
        assert_eq!(authz.roles_property.as_deref(), Some("cerbos.roles"));
        assert!(authz.require_roles);

        // 3. Standalone authorizer + permission_separator = "_" + credential_permissions on child list.
        let mut ext_only = json!({
            "revision": 8,
            "permission_separator": "_",
            "authorizer": { "mode": "authzen" },
            "kinds": {
                "organization": { "path": "/orgs/{organization}", "list_permission": "organization_read" },
                "project": { "parent": "organization", "path": "/projects/{project}", "list_permission": "project_read" }
            },
            "services": {
                "identity": {
                    "url": "http://identity:3000",
                    "timeouts": { "connect": "2s", "read": "30s" },
                    "max_body_bytes": 1024,
                    "routes": [
                        {
                            "path": "/orgs/{organization}/members/lookup",
                            "method": "POST",
                            "scope": "organization",
                            "upstream": "/nodes/{organization.id}/members/lookup",
                            "permissions": "any_member",
                            "rate_limit": [],
                            "audit": false,
                            "allow_deleted": false
                        },
                        {
                            "path": "/orgs/{organization}/projects",
                            "method": "GET",
                            "scope": "organization",
                            "upstream": "/nodes/{organization.id}/children/project",
                            "permissions": "any_member",
                            "credential_permissions": ["project_read"],
                            "rate_limit": [],
                            "audit": false,
                            "allow_deleted": false
                        }
                    ]
                }
            },
            "rate_limits": {},
            "defaults": { "rate_limit": [] }
        });
        let snap_ext = build_with_authorizer(ext_only.clone(), Some(&env_spec)).unwrap();
        assert_eq!(snap_ext.authz_mode, AuthzMode::External);
        assert_eq!(snap_ext.permission_separator, "_");
        let lookup = snap_ext
            .routes
            .find_route("/orgs/acme/members/lookup", "POST")
            .unwrap();
        assert!(lookup.route.credential_permissions.is_empty());
        let children = snap_ext
            .routes
            .find_route("/orgs/acme/projects", "GET")
            .unwrap();
        assert_eq!(
            children.route.credential_permissions,
            vec!["project_read".to_string()]
        );

        // 4. Optional tenancy (empty kinds) + user-scope AuthZEN resource route.
        let user_first = json!({
            "revision": 9,
            "required_features": ["optional_tenancy", "user_route_authorizer"],
            "authorizer": { "mode": "authzen" },
            "kinds": {},
            "services": {
                "api": {
                    "url": "http://api:3000",
                    "timeouts": { "connect": "2s", "read": "30s" },
                    "max_body_bytes": 1024,
                    "routes": [
                        {
                            "path": "/api/todos/{todo_id}",
                            "method": "PATCH",
                            "scope": "user",
                            "upstream": "/api/todos/{todo_id}",
                            "permissions": ["todos_write"],
                            "resource": { "type": "todo", "id": "{todo_id}" },
                            "rate_limit": [],
                            "audit": true,
                            "allow_deleted": false
                        }
                    ]
                }
            },
            "rate_limits": {},
            "defaults": { "rate_limit": [] }
        });
        let snap_uf = build_with_authorizer(user_first, Some(&env_spec)).unwrap();
        assert_eq!(snap_uf.authz_mode, AuthzMode::External);
        let todo_route = snap_uf.routes.find_route("/api/todos/t1", "PATCH").unwrap();
        assert_eq!(todo_route.route.resource.as_ref().unwrap().r#type, "todo");

        // 5. Bad permission_separator is refused.
        ext_only["permission_separator"] = json!("/");
        assert!(build_with_authorizer(ext_only, Some(&env_spec)).is_err());
    }

    #[tokio::test]
    async fn follow_handles_pitr_revision_rewind_from_41_to_3() {
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let queries_ref = queries.clone();
        let (done_tx, mut done_rx) = watch::channel(false);

        let body_for = |rev: i64| {
            let mut f = feed(json!({}));
            f["revision"] = json!(rev);
            f.to_string()
        };

        tokio::spawn(async move {
            let mut step = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                queries_ref.lock().unwrap().push(line);
                step += 1;
                let resp = match step {
                    // Initial load: revision 41.
                    1 => {
                        let b = body_for(41);
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            b.len(),
                            b
                        )
                    }
                    // PITR rewind: server drops back to revision 3.
                    2 => {
                        let b = body_for(3);
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            b.len(),
                            b
                        )
                    }
                    // Follower now sends after=3&loaded=3; respond 204 and finish.
                    _ => {
                        let _ = done_tx.send(true);
                        "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let target = Arc::new(ArcSwapOption::empty());
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(run(
            Client::new(&format!("http://{addr}")),
            Report::new("gw-1".into()),
            target.clone(),
            None,
            tracker.clone(),
            shutdown_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), done_rx.wait_for(|&d| d))
            .await
            .expect("control-plane follower reached steady state after PITR rewind")
            .unwrap();
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        assert_eq!(target.load().as_ref().unwrap().revision, 3);
        assert_eq!(tracker.snapshot_config_revision(), Some(3));
        let qs = queries.lock().unwrap().clone();
        assert!(qs.len() >= 3, "{qs:?}");
        assert!(qs[1].contains("after=41"), "poll 2: {}", qs[1]);
        assert!(
            qs[2].contains("after=3") && qs[2].contains("loaded=3"),
            "poll 3 must report rewound cursor after=3&loaded=3: {}",
            qs[2]
        );
    }
}
