//! The pipeline against the catalog fixture
//! (services/control-plane/fixtures/catalog/gateway-feed.json): every route through
//! match, admit, the permission check, limits and the fill, and every row of the
//! admit table (docs/reference/gateway.md#admit).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::auth::admit::tests::{
    admitted, invalid, not_in_tree, user, user_route_forbidden, FakeAdmit, KEY_ID, MEMBER, USER,
};
use crate::auth::admit::AdmitAnswer;
use crate::control_plane::{build, Snapshot};
use crate::rate_limit::RateLimitInfo;
use crate::route_map::Required;

const IP: &str = "203.0.113.7";
const IP_BUCKET: &str = "@auth-failure:203.0.113.7";

fn key() -> Presented {
    Presented::Key("plat5-uk-1-AAAA".into())
}

fn jwt() -> Presented {
    Presented::Jwt {
        issuer: "https://auth".into(),
        subject: "sub-1".into(),
        name: Some("Dana".into()),
        email: None,
        email_synced: true,
        scopes: None,
        policy_claims: BTreeMap::new(),
        kid: Some("kid-1".into()),
    }
}

pub fn fixture(path: &str) -> Value {
    let path = format!(
        "{}/../control-plane/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture")).unwrap()
}

/// The catalog feed, with `extra` services and `rate_limits` added.
fn snapshot_with(extra_services: Value, extra_limits: Value) -> Snapshot {
    let mut feed = fixture("catalog/gateway-feed.json");
    for (name, svc) in extra_services.as_object().unwrap() {
        feed["services"][name] = svc.clone();
    }
    for (name, policy) in extra_limits.as_object().unwrap() {
        feed["rate_limits"][name] = policy.clone();
    }
    build(feed).expect("the catalog fixture builds")
}

fn catalog() -> Snapshot {
    snapshot_with(json!({}), json!({}))
}

/// Fixed-window counters in memory: every bucket checked at once, counted only
/// if all pass. Records each bucket counted.
#[derive(Default)]
struct MemCounter {
    counts: Mutex<HashMap<String, u64>>,
    order: Mutex<Vec<String>>,
    down: std::sync::atomic::AtomicBool,
}

impl MemCounter {
    fn set_down(&self, down: bool) {
        self.down.store(down, std::sync::atomic::Ordering::SeqCst);
    }
    fn count(&self, bucket: &str) -> u64 {
        self.counts
            .lock()
            .unwrap()
            .get(bucket)
            .copied()
            .unwrap_or(0)
    }
    fn buckets(&self) -> Vec<String> {
        self.order.lock().unwrap().clone()
    }
}

impl Counter for Arc<MemCounter> {
    async fn check(&self, buckets: &[Bucket]) -> Result<Verdict, Unavailable> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Unavailable);
        }
        let mut counts = self.counts.lock().unwrap();
        let full = |b: &Bucket| counts.get(&b.key).copied().unwrap_or(0) >= b.requests;
        let allowed = !buckets.iter().any(full);
        let mut infos = Vec::new();
        let mut retry_after = 0;
        for b in buckets {
            let n = counts.entry(b.key.clone()).or_default();
            let was_full = *n >= b.requests;
            if allowed {
                *n += 1;
                self.order.lock().unwrap().push(b.key.clone());
            } else if was_full {
                retry_after = retry_after.max(b.window_seconds);
            }
            infos.push(RateLimitInfo {
                limit: b.requests,
                remaining: if was_full && !allowed {
                    0
                } else {
                    b.requests.saturating_sub(*n)
                },
                reset_epoch: b.window_seconds,
            });
        }
        Ok(if allowed {
            Verdict::Allowed(infos)
        } else {
            Verdict::Exceeded { retry_after, infos }
        })
    }
}

struct Harness {
    pipeline: Pipeline<Arc<FakeAdmit>, Arc<MemCounter>>,
    admit: Arc<FakeAdmit>,
    counter: Arc<MemCounter>,
}

fn harness(answer: Result<AdmitAnswer, String>) -> Harness {
    harness_with(
        answer,
        Limit {
            requests: 60,
            window_seconds: 60,
        },
    )
}

fn harness_with(answer: Result<AdmitAnswer, String>, auth_failure: Limit) -> Harness {
    let admit = Arc::new(FakeAdmit::new(answer));
    let counter = Arc::new(MemCounter::default());
    Harness {
        pipeline: Pipeline::new(
            AdmitCache::new(
                admit.clone(),
                Duration::from_secs(300),
                Duration::from_secs(10),
            ),
            counter.clone(),
            auth_failure,
        ),
        admit,
        counter,
    }
}

impl Harness {
    fn set_answer(&self, answer: AdmitAnswer) {
        *self.admit.answer.lock().unwrap() = Ok(answer);
    }

    fn calls(&self) -> usize {
        self.admit.calls.load(Ordering::SeqCst)
    }

    fn last_request(&self) -> AdmitRequest {
        self.admit.last.lock().unwrap().clone().unwrap()
    }

    async fn run(
        &self,
        matched: &Matched,
        presented: Result<Presented, AuthError>,
    ) -> (Result<Passed, Rejection>, RequestCredential) {
        let mut cred = RequestCredential::default();
        let r = self
            .pipeline
            .decide(matched, IP, presented, &mut cred)
            .await
            .map_err(|refused| refused.rejection);
        (r, cred)
    }

    /// The whole decision: admit, the permission check and limit, then the fill.
    async fn decide(
        &self,
        matched: &Matched,
        presented: Result<Presented, AuthError>,
    ) -> Result<(Admitted, Forward), Rejection> {
        let passed = self.run(matched, presented).await.0?;
        let fwd = forward(matched, &passed.admitted)?;
        Ok((passed.admitted, fwd))
    }
}

/// A concrete request path for a route: a slug per chain kind, a value per own param.
fn concrete(route: &Route) -> String {
    route
        .path
        .split('/')
        .map(
            |seg| match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(name) if route.chain.iter().any(|k| k == name) => {
                    format!("{}-slug", name.replace('_', "-"))
                }
                Some(name) => format!("01v{}", name.replace('_', "")),
                None => seg.to_string(),
            },
        )
        .collect::<Vec<_>>()
        .join("/")
}

fn node_id(kind: &str) -> String {
    format!("01n{kind}")
}

/// The answer for a route's caller: the chain's nodes on a kind route, the user on
/// a user route.
fn answer_for(route: &Route, permissions: &[&str]) -> AdmitAnswer {
    if route.scope == Scope::User {
        return user();
    }
    let ids: Vec<(String, String)> = route
        .chain
        .iter()
        .map(|k| (k.clone(), node_id(k)))
        .collect();
    let pairs: Vec<(&str, &str)> = ids.iter().map(|(k, i)| (k.as_str(), i.as_str())).collect();
    admitted(&pairs, permissions)
}

fn find(snapshot: &Snapshot, method: &str, path: &str) -> Matched {
    snapshot
        .routes
        .find_route(path, method)
        .unwrap_or_else(|| panic!("no route for {method} {path}"))
}

fn header<'a>(fwd: &'a Forward, name: &str) -> Option<&'a str> {
    fwd.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The upstream with each placeholder replaced by what the gateway sends.
fn expected_upstream(
    feed_upstream: &str,
    route: &Route,
    params: &BTreeMap<String, String>,
) -> String {
    let mut want = feed_upstream.to_string();
    for kind in &route.chain {
        want = want.replace(&format!("{{{kind}.id}}"), &node_id(kind));
    }
    want = want
        .replace("{member.id}", MEMBER)
        .replace("{user.id}", USER);
    for (name, value) in params {
        want = want.replace(&format!("{{{name}}}"), value);
    }
    want
}

#[tokio::test]
async fn every_catalog_route_matches_admits_limits_and_fills_its_upstream() {
    let feed = fixture("catalog/gateway-feed.json");
    let snapshot = build(feed.clone()).unwrap();
    let mut seen = 0;
    let mut restore_routes = 0;
    for (service, svc) in feed["services"].as_object().unwrap() {
        for doc in svc["routes"].as_array().unwrap() {
            seen += 1;
            let method = doc["method"].as_str().unwrap();
            let template = doc["path"].as_str().unwrap();
            let probe = snapshot
                .routes
                .routes()
                .find(|r| r.path == template && r.method == method)
                .unwrap()
                .clone();
            let path = concrete(&probe);
            let matched = find(&snapshot, method, &path);
            let route = matched.route.clone();
            assert_eq!(
                (route.service.as_str(), route.path.as_str()),
                (service.as_str(), template),
                "{method} {path} matched another route"
            );

            let mut ans = answer_for(&route, &["*"]);
            let presented = if route.require_jwt {
                ans.jwt_authenticated = true;
                jwt()
            } else {
                key()
            };
            let h = harness(Ok(ans));
            let (admitted, fwd) = h
                .decide(&matched, Ok(presented))
                .await
                .unwrap_or_else(|r| panic!("{method} {template} refused: {r:?}"));

            // Admit got the credential as presented, the chain as written, and allow_deleted.
            let req = h.last_request();
            if route.require_jwt {
                assert!(matches!(req.credential, AdmitCredential::Idp { .. }));
            } else {
                assert_eq!(
                    req.credential,
                    AdmitCredential::Credential("plat5-uk-1-AAAA".into())
                );
            }
            let refs: Vec<(String, String)> = req
                .chain
                .iter()
                .map(|c| (c.kind.clone(), c.reference.clone()))
                .collect();
            let want: Vec<(String, String)> = route
                .chain
                .iter()
                .map(|k| (k.clone(), format!("{k}-slug")))
                .collect();
            assert_eq!(refs, want, "{template}");
            assert_eq!(req.allow_deleted, doc["allow_deleted"].as_bool().unwrap());
            if template.ends_with("/restore") {
                restore_routes += 1;
                assert!(req.allow_deleted, "{template} must admit a deleted node");
            }

            // The policy defaults.rate_limit names, per caller: at the node for a member, by user id on user routes.
            let bucket = match &route.scope {
                Scope::User => format!("standard:user:{USER}"),
                _ => format!("standard:{}:{MEMBER}", node_id(route.chain.last().unwrap())),
            };
            assert_eq!(h.counter.buckets(), vec![bucket], "{template}");

            // The upstream is the template with ids: no slug ever reaches a service.
            let want_path =
                expected_upstream(doc["upstream"].as_str().unwrap(), &route, &matched.params);
            assert!(!want_path.contains('{'), "{template}: {want_path}");
            assert_eq!(fwd.path, want_path, "{template}");
            for kind in &route.chain {
                assert!(
                    !fwd.path.contains("-slug"),
                    "{template}: slug of {kind} in upstream"
                );
            }

            // Headers: the chain's ids, the member and the principal; or the user.
            let Admitted::Caller(caller) = admitted else {
                panic!("{template} admitted as public")
            };
            match &route.scope {
                Scope::Kind(kind) => {
                    assert_eq!(route.chain.last(), Some(kind));
                    assert_eq!(caller.nodes().len(), route.chain.len());
                    for kind in &route.chain {
                        assert_eq!(
                            header(&fwd, &crate::kinds::id_header(kind)),
                            Some(node_id(kind).as_str())
                        );
                    }
                    assert_eq!(header(&fwd, MEMBER_ID_HEADER), Some(MEMBER));
                    assert_eq!(header(&fwd, USER_ID_HEADER), None);
                    assert_eq!(fwd.headers.len(), route.chain.len() + 1, "{template}");
                }
                Scope::User => {
                    assert!(req.chain.is_empty());
                    assert_eq!(header(&fwd, USER_ID_HEADER), Some(USER));
                    assert_eq!(header(&fwd, MEMBER_ID_HEADER), None);
                    assert_eq!(fwd.headers.len(), 1, "{template}");
                }
                Scope::Public => panic!("the catalog has no public routes"),
            }
        }
    }
    assert!(seen >= 78, "identity and audit routes: {seen}");
    assert_eq!(snapshot.routes.route_count(), seen);
    assert_eq!(restore_routes, 3, "a restore route per kind");
}

#[tokio::test]
async fn required_permissions_gate_their_routes() {
    let snapshot = catalog();
    let mut any_member = 0;
    for route in snapshot.routes.routes() {
        let matched = find(&snapshot, &route.method, &concrete(route));
        match &route.required {
            Required::AnyOf(list) => {
                for permission in list {
                    let mut ans = answer_for(route, &[permission.as_str()]);
                    if route.require_jwt {
                        ans.jwt_authenticated = true;
                    }
                    let h = harness(Ok(ans));
                    assert!(
                        h.decide(&matched, Ok(key())).await.is_ok(),
                        "{}",
                        route.path
                    );
                }
                let mut ans = answer_for(route, &["some:other-permission"]);
                if route.require_jwt {
                    ans.jwt_authenticated = true;
                }
                let h = harness(Ok(ans));
                assert_eq!(
                    h.decide(&matched, Ok(key())).await.err(),
                    Some(Rejection::Denied),
                    "{}",
                    route.path
                );
            }
            Required::AnyMember => {
                any_member += 1;
                let mut ans = answer_for(route, &[]);
                if route.require_jwt {
                    ans.jwt_authenticated = true;
                }
                let h = harness(Ok(ans));
                assert!(
                    h.decide(&matched, Ok(jwt())).await.is_ok(),
                    "{}",
                    route.path
                );
            }
            Required::Nothing => assert_eq!(route.scope, Scope::User, "{}", route.path),
        }
    }
    assert!(
        any_member >= 10,
        "child lists, membership, roles: {any_member}"
    );
}

/// `GET /orgs/{organization}/projects/{project}`: `project:read`.
fn project_read(snapshot: &Snapshot) -> Matched {
    let m = find(snapshot, "GET", "/orgs/acme/projects/web");
    assert_eq!(
        m.route.required,
        Required::AnyOf(vec!["project:read".into()])
    );
    m
}

#[tokio::test]
async fn admit_table() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let ok = || answer_for(&read.route, &["project:read"]);

    // valid: false → 401, counted on the failed-auth limiter, before the rate limit.
    for presented in [key(), jwt()] {
        let h = harness(Ok(invalid()));
        let (r, cred) = h.run(&read, Ok(presented)).await;
        assert_eq!(
            r.err(),
            Some(Rejection::Unauthorized(AuthError::InvalidCredential))
        );
        assert_eq!(cred.key_id, None);
        assert_eq!(h.counter.buckets(), vec![IP_BUCKET]);
    }

    // No credential, or a JWT refused locally → 401 without identity, not counted;
    // the JWT's reason in details, and auth_type recorded for locally-refused JWTs.
    for (err, want_auth_type) in [
        (AuthError::MissingAuthorization, None),
        (AuthError::InvalidAuthorizationHeader, None),
        (
            AuthError::InvalidToken {
                reason: "token_expired",
            },
            Some(AuthType::Jwt),
        ),
        (AuthError::MissingSubject, Some(AuthType::Jwt)),
    ] {
        let h = harness(Ok(ok()));
        let (r, cred) = h.run(&read, Err(err.clone())).await;
        let rejection = r.err().unwrap();
        assert_eq!(rejection, Rejection::Unauthorized(err.clone()));
        assert_eq!(cred.auth_type, want_auth_type, "{err:?}");
        assert_eq!(h.calls(), 0);
        assert!(h.counter.buckets().is_empty(), "{err:?} is not counted");
        let body = rejection.body(&read.route);
        assert_eq!(
            body.message,
            "Authentication required: a sign-in token or an API key."
        );
        assert_eq!(body.details, err.details());
    }

    // member_id: null (no such node, or not in the tree) → 403 before the rate limit.
    let h = harness(Ok(not_in_tree()));
    let (r, cred) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err(), Some(Rejection::NotFound));
    assert_eq!(cred.key_id.as_deref(), Some(KEY_ID));
    assert_eq!(
        h.counter.buckets(),
        vec![IP_BUCKET],
        "the tree's budget isn't spent"
    );

    // No route permission → 403 before the rate limit, counted like admit's.
    let h = harness(Ok(answer_for(&read.route, &["project:write"])));
    let mut cred = RequestCredential::default();
    let refused = h
        .pipeline
        .decide(&read, IP, Ok(key()), &mut cred)
        .await
        .unwrap_err();
    assert_eq!(refused.rejection, Rejection::Denied);
    assert_eq!(
        refused.caller.as_ref().and_then(|c| c.member_id()),
        Some(MEMBER),
        "the caller, to log and audit the denial in its tree"
    );
    assert_eq!(
        h.counter.buckets(),
        vec![IP_BUCKET],
        "the route's budget isn't spent"
    );
    assert_eq!(
        cred,
        RequestCredential {
            auth_type: Some(AuthType::ApiKey),
            key_id: Some(KEY_ID.into()),
            root_id: Some(node_id("organization")),
            node_id: Some(node_id("project")),
            member_id: Some(MEMBER.into()),
            user_id: None,
        }
    );

    // Both 403s have one body, permissions included.
    let nf = Rejection::NotFound.body(&read.route);
    let denied = Rejection::Denied.body(&read.route);
    assert_eq!(nf.to_json_bytes(Some("r")), denied.to_json_bytes(Some("r")));
    assert_eq!(nf.details, Some(json!({ "permissions": ["project:read"] })));

    // The permission, or `*` → forwarded.
    for permissions in [&["project:read"][..], &["*"], &["a", "project:read"]] {
        let h = harness(Ok(answer_for(&read.route, permissions)));
        assert!(h.decide(&read, Ok(key())).await.is_ok(), "{permissions:?}");
    }

    // An any_member route admits a member with no permissions at all.
    let list = find(&snapshot, "GET", "/orgs/acme/projects");
    assert_eq!(list.route.required, Required::AnyMember);
    let h = harness(Ok(answer_for(&list.route, &[])));
    assert!(h.decide(&list, Ok(jwt())).await.is_ok());
    // Its 403 only means the caller isn't in the tree, so it names no permissions.
    let h = harness(Ok(not_in_tree()));
    let (r, _) = h.run(&list, Ok(key())).await;
    assert_eq!(r.err(), Some(Rejection::NotFound));
    assert_eq!(Rejection::NotFound.body(&list.route).details, None);

    // Identity down, or an answer missing a node → 503, and nothing counted.
    let h = harness(Err("connection refused".into()));
    let (r, _) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err(), Some(Rejection::Unavailable));
    assert!(h.counter.buckets().is_empty());
    let mut short = ok();
    short.nodes.pop();
    let h = harness(Ok(short));
    let (r, _) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err(), Some(Rejection::Unavailable));

    // JWKS not loaded → 503.
    let h = harness(Ok(ok()));
    let (r, _) = h.run(&read, Err(AuthError::JwtValidationUnavailable)).await;
    assert_eq!(r.err(), Some(Rejection::Unavailable));
    assert!(h.counter.buckets().is_empty());
}

#[tokio::test]
async fn a_jwt_is_sent_to_admit_as_its_issuer_subject_and_name() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let h = harness(Ok(AdmitAnswer {
        key_id: None,
        ..answer_for(&read.route, &["project:read"])
    }));
    let (admitted, _) = h.decide(&read, Ok(jwt())).await.unwrap();
    assert_eq!(
        h.last_request().credential,
        AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "sub-1".into(),
            name: Some("Dana".into()),
            email: None,
            email_synced: true,
            scopes: None,
            claims: BTreeMap::new(),
        }
    );
    let Admitted::Caller(c) = admitted else {
        panic!()
    };
    assert_eq!(
        (c.auth_type, c.kid.as_deref(), c.key_id),
        (AuthType::Jwt, Some("kid-1"), None)
    );
}

#[tokio::test]
async fn the_failed_auth_limiter_answers_once_exceeded() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let h = harness_with(
        Ok(not_in_tree()),
        Limit {
            requests: 2,
            window_seconds: 30,
        },
    );
    for _ in 0..2 {
        let (r, _) = h.run(&read, Ok(key())).await;
        assert_eq!(r.err(), Some(Rejection::NotFound));
    }
    let limited = Some(Rejection::RateLimited {
        retry_after: 30,
        info: None,
    });
    let (r, _) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err(), limited);
    // A JWT refused locally still answers 401: it costs no Valkey trip.
    let (r, _) = h
        .run(
            &read,
            Err(AuthError::InvalidToken {
                reason: "token_expired",
            }),
        )
        .await;
    assert_eq!(r.err().map(|r| r.status()), Some(401));

    // Off at 0.
    let h = harness_with(
        Ok(invalid()),
        Limit {
            requests: 0,
            window_seconds: 60,
        },
    );
    let (r, _) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err().map(|r| r.status()), Some(401));
    assert!(h.counter.buckets().is_empty());
}

#[tokio::test]
async fn a_full_failed_auth_bucket_answers_missing_and_forbidden_alike() {
    let snapshot = catalog();
    let missing = find(&snapshot, "GET", "/orgs/acme/projects/nope");
    let forbidden = project_read(&snapshot);
    let limit = Limit {
        requests: 3,
        window_seconds: 30,
    };

    // Under the limit: one 403, one body.
    let h = harness_with(Ok(not_in_tree()), limit);
    let (m, _) = h.run(&missing, Ok(key())).await;
    h.set_answer(answer_for(&forbidden.route, &["project:write"]));
    let (f, _) = h.run(&forbidden, Ok(key())).await;
    let (m, f) = (m.unwrap_err(), f.unwrap_err());
    assert_eq!((m.status(), f.status()), (403, 403));
    assert_eq!(
        m.body(&missing.route).to_json_bytes(Some("r")),
        f.body(&forbidden.route).to_json_bytes(Some("r"))
    );
    assert_eq!(h.counter.count(IP_BUCKET), 2, "both counted by the IP");

    // Fill the IP's bucket with missing slugs: then a missing node and a
    // forbidden one get the same 429, Retry-After only.
    let h = harness_with(Ok(not_in_tree()), limit);
    for slug in ["a-1", "a-2", "a-3"] {
        let path = format!("/orgs/acme/projects/{slug}");
        let (r, _) = h.run(&find(&snapshot, "GET", &path), Ok(key())).await;
        assert_eq!(r.err(), Some(Rejection::NotFound));
    }
    let (m, _) = h.run(&missing, Ok(key())).await;
    h.set_answer(answer_for(&forbidden.route, &["project:write"]));
    let (f, _) = h.run(&forbidden, Ok(key())).await;
    let limited = || {
        Some(Rejection::RateLimited {
            retry_after: 30,
            info: None,
        })
    };
    assert_eq!(m.err(), limited());
    assert_eq!(f.err(), limited());
    assert!(
        h.counter.buckets().iter().all(|b| b == IP_BUCKET),
        "no route bucket: neither reached the rate limit, so neither carries X-RateLimit-*"
    );

    // A permitted caller isn't counted by the IP's bucket: it passes.
    h.set_answer(answer_for(&forbidden.route, &["project:read"]));
    assert!(h.decide(&forbidden, Ok(jwt())).await.is_ok());
}

#[tokio::test]
async fn refused_callers_spend_no_count_at_budget() {
    let limits = json!({
        "evals-caller": { "requests": 3, "window": "1s" },
        "evals-org": { "requests": 2, "window": "10s", "count_at": "project" }
    });
    let snapshot = snapshot_with(e10s(), limits);
    let check = find(&snapshot, "POST", "/orgs/acme/projects/web/check");
    let project_bucket = format!("evals-org:{}", node_id("project"));

    // A member of the tree with no permission on the project, then a caller
    // outside the tree: 403s, again and again, and the project's budget untouched.
    let h = harness(Ok(answer_for(&check.route, &["project:read"])));
    for _ in 0..5 {
        let (r, _) = h.run(&check, Ok(key())).await;
        assert_eq!(r.err(), Some(Rejection::Denied));
    }
    h.set_answer(not_in_tree());
    for _ in 0..5 {
        let (r, _) = h.run(&check, Ok(jwt())).await;
        assert_eq!(r.err(), Some(Rejection::NotFound));
    }
    assert_eq!(h.counter.count(&project_bucket), 0);
    assert!(h.counter.buckets().iter().all(|b| b == IP_BUCKET));
    assert_eq!(h.counter.count(IP_BUCKET), 10);

    // The project's own callers still have its whole budget.
    let h2 = harness(Ok(answer_for(&check.route, &["check"])));
    let passed = h2.run(&check, Ok(key())).await.0.unwrap();
    assert_eq!(
        passed.rate_limit,
        Some(RateLimitInfo {
            limit: 2,
            remaining: 1,
            reset_epoch: 10
        })
    );
}

#[tokio::test]
async fn restore_admits_a_deleted_node_through_its_own_entry() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let restore = find(&snapshot, "POST", "/orgs/acme/projects/web/restore");
    assert!(restore.route.allow_deleted);
    let h = harness(Ok(not_in_tree()));
    let (r, _) = h.run(&read, Ok(key())).await;
    assert_eq!(r.err(), Some(Rejection::NotFound));
    // The deleted project resolves on the restore route; the read's cached
    // refusal must not answer it.
    h.set_answer(answer_for(&restore.route, &["project:delete"]));
    assert!(h.decide(&restore, Ok(key())).await.is_ok());
    assert_eq!(h.calls(), 2);
}

#[tokio::test]
async fn user_routes_send_the_user_and_no_nodes() {
    let snapshot = catalog();
    let me = find(&snapshot, "GET", "/user");
    let h = harness(Ok(user()));
    let (admitted, fwd) = h.decide(&me, Ok(jwt())).await.unwrap();
    assert!(h.last_request().chain.is_empty());
    assert_eq!(fwd.path, format!("/users/{USER}"));
    assert_eq!(
        fwd.headers,
        vec![(USER_ID_HEADER.to_string(), USER.to_string())]
    );
    let Admitted::Caller(c) = admitted else {
        panic!()
    };
    assert_eq!((c.root_id(), c.member_id()), (None, None));
    assert_eq!(h.counter.buckets(), vec![format!("standard:user:{USER}")]);

    // A revoked or unknown key: identity answers valid: false, and it's a 401,
    // counted by the failed-auth limiter.
    let h = harness(Ok(invalid()));
    let (r, _) = h.run(&me, Ok(key())).await;
    let rejection = r.err().unwrap();
    assert_eq!(rejection.status(), 401);
    assert_eq!(
        rejection.body(&me.route).message,
        "Authentication required: a sign-in token or a personal API key."
    );
    assert_eq!(h.counter.buckets(), vec![IP_BUCKET]);
}

#[tokio::test]
async fn a_service_account_on_a_user_route_is_403() {
    let snapshot = catalog();
    let me = find(&snapshot, "GET", "/user");
    let h = harness(Ok(user_route_forbidden()));
    let (r, cred) = h.run(&me, Ok(key())).await;
    let rejection = r.err().unwrap();
    assert_eq!(rejection, Rejection::UserRouteForbidden);
    assert_eq!(rejection.status(), 403);
    let body = rejection.body(&me.route);
    assert_eq!(
        (body.code.as_str(), body.message.as_str(), body.details),
        ("FORBIDDEN", "This credential can't use user routes.", None)
    );
    // The credential is good: neither failed-auth nor user-route buckets are spent.
    assert!(h.counter.buckets().is_empty());
    assert_eq!(cred.key_id.as_deref(), Some(KEY_ID));
    // Cached as an answer, not a refusal.
    h.run(&me, Ok(key())).await.0.unwrap_err();
    assert_eq!(h.calls(), 1);
}

fn e10s() -> Value {
    let route =
        |path: &str, method: &str, scope: &str, upstream: &str, required: Value, limits: Value| {
            json!({ "path": path, "method": method, "scope": scope, "upstream": upstream,
                "permissions": required, "rate_limit": limits,
                "audit": false, "allow_deleted": false })
        };
    json!({
        "e10s": {
            "url": "http://e10s:3000",
            "timeouts": { "connect": "2s", "read": "30s" },
            "max_body_bytes": 1048576,
            "routes": [
                route("/orgs/{organization}/projects/{project}/check", "POST", "project",
                      "/projects/{project.id}/check", json!(["check"]),
                      json!(["evals-caller", "evals-org"])),
                route("/orgs/{organization}/projects/{project}/free", "GET", "project",
                      "/projects/{project.id}/free", json!("any_member"), json!([])),
                route("/orgs/{organization}/projects/{project}/plans/{plan_id}", "GET", "project",
                      "/projects/{project.id}/plans/{plan_id}", json!(["project:read"]), json!([])),
                route("/health", "GET", "public", "/health", json!(null), json!(["standard"])),
            ]
        }
    })
}

fn e10s_limits() -> Value {
    json!({
        "evals-caller": { "requests": 3, "window": "1s" },
        "evals-org": { "requests": 2, "window": "10s", "count_at": "organization" }
    })
}

#[tokio::test]
async fn policies_count_per_caller_or_at_count_at_all_at_once() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let check = find(&snapshot, "POST", "/orgs/acme/projects/web/check");
    let h = harness(Ok(answer_for(&check.route, &["check"])));
    let caller_bucket = format!("evals-caller:{}:{MEMBER}", node_id("project"));
    let org_bucket = format!("evals-org:{}", node_id("organization"));

    let passed = h.run(&check, Ok(key())).await.0.unwrap();
    assert_eq!(
        h.counter.buckets(),
        vec![caller_bucket.clone(), org_bucket.clone()]
    );
    // The tightest: the fewest left. The org has 1 of 2.
    assert_eq!(
        passed.rate_limit,
        Some(RateLimitInfo {
            limit: 2,
            remaining: 1,
            reset_epoch: 10
        })
    );

    // The org's budget runs out first; the refused request spends nothing.
    assert!(h.run(&check, Ok(key())).await.0.is_ok());
    let (r, _) = h.run(&check, Ok(key())).await;
    assert_eq!(
        r.err(),
        Some(Rejection::RateLimited {
            retry_after: 10,
            info: Some(RateLimitInfo {
                limit: 2,
                remaining: 0,
                reset_epoch: 10
            }),
        })
    );
    assert_eq!(
        h.counter.count(&caller_bucket),
        2,
        "refused requests spend nothing"
    );
    assert_eq!(h.counter.count(&org_bucket), 2);
}

#[tokio::test]
async fn no_policy_counts_nowhere_and_public_counts_by_ip() {
    let snapshot = snapshot_with(e10s(), e10s_limits());

    let free = find(&snapshot, "GET", "/orgs/acme/projects/web/free");
    let h = harness(Ok(answer_for(&free.route, &[])));
    let passed = h.run(&free, Ok(key())).await.0.unwrap();
    assert!(passed.rate_limit.is_none() && h.counter.buckets().is_empty());

    // A public route skips admit, counts by client IP and sends no caller.
    let health = find(&snapshot, "GET", "/health");
    let h = harness(Ok(invalid()));
    let (admitted, fwd) = h
        .decide(&health, Err(AuthError::MissingAuthorization))
        .await
        .unwrap();
    assert_eq!(admitted, Admitted::Public);
    assert_eq!(h.calls(), 0);
    assert_eq!(h.counter.buckets(), vec![format!("standard:ip:{IP}")]);
    assert_eq!(
        fwd,
        Forward {
            path: "/health".into(),
            headers: vec![]
        }
    );
}

#[tokio::test]
async fn a_param_that_would_change_the_upstream_path_is_400() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let base = find(&snapshot, "GET", "/orgs/acme/projects/web/plans/pro.v2");
    for value in ["..", ".", "%2e%2e", "a%2Fb", "a%3Fb"] {
        // Rejected at ingress path canonicalization (before route matching).
        assert!(
            crate::route_map::canonicalize_path(&format!("/orgs/acme/projects/web/plans/{value}"))
                .is_err(),
            "{value} must fail canonicalization"
        );
        // Defense in depth: even if a raw bad param reached forward(), it is rejected with 400.
        let mut bad = base.clone();
        bad.params.insert("plan_id".into(), value.into());
        let h = harness(Ok(answer_for(&bad.route, &["project:read"])));
        assert_eq!(
            h.decide(&bad, Ok(key())).await.err(),
            Some(Rejection::BadPathParam),
            "{value}"
        );
    }
    let h = harness(Ok(answer_for(&base.route, &["project:read"])));
    let (_, fwd) = h.decide(&base, Ok(key())).await.unwrap();
    assert_eq!(
        fwd.path,
        format!("/projects/{}/plans/pro.v2", node_id("project"))
    );
    assert_eq!(Rejection::BadPathParam.status(), 400);
}

// Route checks (docs/reference/gateway.md#route-checks): the same match, admit
// and permission steps, per check.

/// Identity answering by request: the chain refs joined by `/` (empty on a user
/// route), with `+deleted` for `allow_deleted`. Anything else is not in the tree.
#[derive(Default)]
struct ByChain {
    answers: HashMap<String, AdmitAnswer>,
    down: bool,
    calls: std::sync::atomic::AtomicUsize,
    requests: Mutex<Vec<AdmitRequest>>,
}

impl ByChain {
    fn with(answers: &[(&str, AdmitAnswer)]) -> Arc<Self> {
        Arc::new(Self {
            answers: answers
                .iter()
                .map(|(k, a)| (k.to_string(), a.clone()))
                .collect(),
            ..Default::default()
        })
    }
}

impl crate::auth::admit::Admit for Arc<ByChain> {
    async fn admit(
        &self,
        req: &AdmitRequest,
        _request_id: &str,
    ) -> Result<AdmitAnswer, crate::auth::admit::AdmitUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(req.clone());
        if self.down {
            return Err(crate::auth::admit::AdmitUnavailable("down".into()));
        }
        let mut key = req
            .chain
            .iter()
            .map(|c| c.reference.as_str())
            .collect::<Vec<_>>()
            .join("/");
        if req.allow_deleted {
            key.push_str("+deleted");
        }
        Ok(self.answers.get(&key).cloned().unwrap_or_else(not_in_tree))
    }
}

fn checks_pipeline(
    admit: Arc<ByChain>,
    auth_failure: Limit,
) -> (Pipeline<Arc<ByChain>, Arc<MemCounter>>, Arc<MemCounter>) {
    let counter = Arc::new(MemCounter::default());
    let pipeline = Pipeline::new(
        AdmitCache::new(admit, Duration::from_secs(300), Duration::from_secs(10)),
        counter.clone(),
        auth_failure,
    );
    (pipeline, counter)
}

const AUTH_FAILURE: Limit = Limit {
    requests: 60,
    window_seconds: 60,
};

fn checks(list: &[(&str, &str)]) -> Vec<Check> {
    list.iter()
        .map(|(method, path)| Check {
            method: method.to_string(),
            path: path.to_string(),
        })
        .collect()
}

fn key_credential() -> AdmitCredential {
    AdmitCredential::Credential("plat5-uk-1-AAAA".into())
}

fn jwt_credential() -> AdmitCredential {
    jwt().into_admit().0
}

fn org(permissions: &[&str]) -> AdmitAnswer {
    admitted(&[("organization", "01norg")], permissions)
}

fn project(permissions: &[&str]) -> AdmitAnswer {
    admitted(
        &[("organization", "01norg"), ("project", "01nproject")],
        permissions,
    )
}

async fn run_checks(
    pipeline: &Pipeline<Arc<ByChain>, Arc<MemCounter>>,
    snapshot: &Snapshot,
    credential: &AdmitCredential,
    list: &[(&str, &str)],
) -> Result<Vec<bool>, Rejection> {
    pipeline
        .check_routes(
            &snapshot.routes,
            &snapshot.default_policies,
            credential,
            &checks(list),
            IP,
        )
        .await
        .map(|c| c.allowed)
}

#[tokio::test]
async fn route_checks_answer_what_the_pipeline_would_decide() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    // A project-only member: in acme's tree with nothing at the org, project:read at web.
    let identity = ByChain::with(&[
        ("acme", org(&[])),
        ("acme/web", project(&["project:read"])),
        ("", user()),
    ]);
    let (p, _) = checks_pipeline(identity.clone(), AUTH_FAILURE);
    let got = run_checks(
        &p,
        &snapshot,
        &jwt_credential(),
        &[
            ("GET", "/orgs/acme/projects/web"),           // project:read
            ("GET", "/orgs/acme/projects/web/bindings"),  // project:bindings:read
            ("GET", "/orgs/acme/bindings"),               // organization:bindings:read
            ("GET", "/orgs/acme"),                        // organization:read
            ("GET", "/orgs/acme/projects"),               // any_member
            ("GET", "/orgs/acme/membership"),             // any_member
            ("GET", "/orgs/acme/projects/web/free"),      // any_member
            ("GET", "/orgs/acme/projects/web/plans/pro"), // project:read, own param
            ("GET", "/orgs/acme/projects/gone"),          // no such node
            ("GET", "/orgs/other"),                       // another tree
            ("GET", "/health"),                           // public
            ("GET", "/user"),                             // a person on a user route
            ("GET", "/nowhere"),                          // no route
            ("PUT", "/orgs/acme"),                        // a method the route doesn't take
            ("GET", "/orgs/acme/"),                       // not the route's path
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        got,
        vec![
            true, false, false, false, true, true, true, true, false, false, true, true, false,
            false, false
        ]
    );
    // One admit per chain: acme, acme/web, acme/gone, other and the user route.
    assert_eq!(identity.calls.load(Ordering::SeqCst), 5);
    // The credential is the JWT's issuer and subject, as on a route.
    let requests = identity.requests.lock().unwrap();
    assert!(requests.iter().all(|r| r.credential == jwt_credential()));
    assert!(requests.iter().all(|r| !r.allow_deleted));
}

#[tokio::test]
async fn a_route_check_takes_every_permission_rule() {
    let snapshot = catalog();
    let identity = ByChain::with(&[
        ("acme", org(&["*"])),
        (
            "acme/web",
            project(&["project:write", "project:bindings:read"]),
        ),
    ]);
    let (p, _) = checks_pipeline(identity, AUTH_FAILURE);
    let got = run_checks(
        &p,
        &snapshot,
        &key_credential(),
        &[
            ("DELETE", "/orgs/acme"), // * meets any permission
            ("GET", "/orgs/acme/projects/web/bindings"),
            ("PATCH", "/orgs/acme/projects/web"),
            ("DELETE", "/orgs/acme/projects/web"), // project:delete: not held
        ],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![true, true, true, false]);
}

#[tokio::test]
async fn a_restore_check_admits_the_deleted_node_as_the_route_does() {
    let snapshot = catalog();
    // web is deleted: only an allow_deleted admit finds it.
    let identity = ByChain::with(&[("acme/web+deleted", project(&["project:delete"]))]);
    let (p, _) = checks_pipeline(identity.clone(), AUTH_FAILURE);
    let got = run_checks(
        &p,
        &snapshot,
        &key_credential(),
        &[
            ("GET", "/orgs/acme/projects/web"),
            ("POST", "/orgs/acme/projects/web/restore"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![false, true]);
    let requests = identity.requests.lock().unwrap();
    assert_eq!(
        requests.iter().map(|r| r.allow_deleted).collect::<Vec<_>>(),
        vec![false, true]
    );
}

#[tokio::test]
async fn a_service_account_is_false_on_user_checks() {
    let snapshot = catalog();
    // Identity answers a service account on a user route valid, with no user.
    let identity = ByChain::with(&[("acme", org(&["*"])), ("", user_route_forbidden())]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let got = run_checks(
        &p,
        &snapshot,
        &key_credential(),
        &[("GET", "/user"), ("GET", "/orgs/acme"), ("POST", "/orgs")],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![false, true, false]);
    assert_eq!(counter.count(IP_BUCKET), 0, "a false is no failed auth");
}

#[tokio::test]
async fn api_key_ip_allowlist_enforced_in_gateway_with_shared_cache() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let mut ans = answer_for(&read.route, &["project:read"]);
    ans.allowed_cidrs = vec!["203.0.113.0/24".into()];
    let h = harness(Ok(ans));

    // Allowed IP passes.
    let mut cred = RequestCredential::default();
    assert!(h
        .pipeline
        .decide(&read, "203.0.113.7", Ok(key()), &mut cred)
        .await
        .is_ok());
    assert_eq!(h.admit.calls.load(Ordering::SeqCst), 1);

    // Disallowed IP gets 401 and counts failed-auth limiter, reusing the cached admit.
    let mut cred = RequestCredential::default();
    let err = h
        .pipeline
        .decide(&read, "198.51.100.9", Ok(key()), &mut cred)
        .await
        .unwrap_err();
    assert_eq!(
        err.rejection,
        Rejection::Unauthorized(AuthError::InvalidCredential)
    );
    assert_eq!(h.counter.count("@auth-failure:198.51.100.9"), 1);
    assert_eq!(h.admit.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn api_key_ip_allowlist_refuses_route_checks_with_401() {
    let snapshot = catalog();
    let mut ans = org(&["*"]);
    ans.allowed_cidrs = vec!["10.0.0.0/8".into()];
    let identity = ByChain::with(&[("acme", ans)]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let err = run_checks(&p, &snapshot, &key_credential(), &[("GET", "/orgs/acme")])
        .await
        .unwrap_err();
    assert_eq!(err, Rejection::Unauthorized(AuthError::InvalidCredential));
    assert_eq!(counter.count(IP_BUCKET), 1);
}

#[tokio::test]
async fn route_checks_answer_denied_and_missing_false_uncounted() {
    let snapshot = catalog();
    let identity = ByChain::with(&[("acme/web", project(&["project:write"]))]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let checks = [
        ("GET", "/orgs/acme/projects/web"),
        ("PATCH", "/orgs/acme/projects/web"),
        ("GET", "/orgs/acme/projects/nope"),
    ];
    for _ in 0..3 {
        let got = run_checks(&p, &snapshot, &key_credential(), &checks)
            .await
            .unwrap();
        assert_eq!(got, vec![false, true, false]);
    }
    assert_eq!(counter.count(IP_BUCKET), 0, "a false is no failed auth");
}

#[tokio::test]
async fn a_credential_admit_refuses_is_401_counted_once() {
    let snapshot = catalog();
    let identity = ByChain::with(&[
        ("acme", invalid()),
        ("acme/web", invalid()),
        ("", invalid()),
    ]);
    let (p, counter) = checks_pipeline(identity.clone(), AUTH_FAILURE);
    let tree_checks = [("GET", "/orgs/acme"), ("GET", "/orgs/acme/projects/web")];
    assert_eq!(
        run_checks(&p, &snapshot, &key_credential(), &tree_checks).await,
        Err(Rejection::Unauthorized(AuthError::InvalidCredential))
    );
    assert_eq!(counter.count(IP_BUCKET), 1);
    // The first refusal ends the call.
    assert_eq!(identity.calls.load(Ordering::SeqCst), 1);

    // Refused on a user check: a suspended person's JWT, a revoked key, 401.
    assert_eq!(
        run_checks(&p, &snapshot, &jwt_credential(), &[("GET", "/user")]).await,
        Err(Rejection::Unauthorized(AuthError::InvalidCredential))
    );
    assert_eq!(
        run_checks(&p, &snapshot, &key_credential(), &[("GET", "/user")]).await,
        Err(Rejection::Unauthorized(AuthError::InvalidCredential))
    );
    assert_eq!(counter.count(IP_BUCKET), 3);

    // The failed-auth limiter answers once it's full.
    let (p, _) = checks_pipeline(
        identity,
        Limit {
            requests: 1,
            window_seconds: 60,
        },
    );
    run_checks(&p, &snapshot, &key_credential(), &tree_checks)
        .await
        .unwrap_err();
    assert!(matches!(
        run_checks(&p, &snapshot, &key_credential(), &tree_checks).await,
        Err(Rejection::RateLimited { info: None, .. })
    ));
}

/// Public, user and mixed batches, for a person, a revoked key and a
/// service account: each check admits as its request would.
#[tokio::test]
async fn route_check_batches_admit_as_their_requests_would() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let public = [("GET", "/health"), ("GET", "/nowhere")];
    let only_user = [("GET", "/user"), ("POST", "/orgs")];
    let mixed = [("GET", "/health"), ("GET", "/user"), ("GET", "/orgs/acme")];
    let person = || ByChain::with(&[("", user()), ("acme", org(&["*"]))]);
    let revoked = || ByChain::with(&[("", invalid()), ("acme", invalid())]);
    let bot = || ByChain::with(&[("", user_route_forbidden()), ("acme", org(&["*"]))]);
    let refused = || Err(Rejection::Unauthorized(AuthError::InvalidCredential));
    // (identity, credential, batch, answer, admits, failed auths counted)
    type Case<'a> = (
        Arc<ByChain>,
        AdmitCredential,
        &'a [(&'a str, &'a str)],
        Result<Vec<bool>, Rejection>,
        usize,
        u64,
    );
    let cases: Vec<Case> = vec![
        // Only public and unmatched checks: no admit, whatever the credential.
        (
            person(),
            jwt_credential(),
            &public,
            Ok(vec![true, false]),
            0,
            0,
        ),
        (
            revoked(),
            key_credential(),
            &public,
            Ok(vec![true, false]),
            0,
            0,
        ),
        (
            bot(),
            key_credential(),
            &public,
            Ok(vec![true, false]),
            0,
            0,
        ),
        // Only user checks: admitted with an empty chain, once (the cache).
        (
            person(),
            jwt_credential(),
            &only_user,
            Ok(vec![true, true]),
            1,
            0,
        ),
        (revoked(), key_credential(), &only_user, refused(), 1, 1),
        (
            bot(),
            key_credential(),
            &only_user,
            Ok(vec![false, false]),
            1,
            0,
        ),
        // Mixed: the user check's admit and the tree check's.
        (
            person(),
            jwt_credential(),
            &mixed,
            Ok(vec![true, true, true]),
            2,
            0,
        ),
        (revoked(), key_credential(), &mixed, refused(), 1, 1),
        (
            bot(),
            key_credential(),
            &mixed,
            Ok(vec![true, false, true]),
            2,
            0,
        ),
    ];
    for (i, (identity, credential, batch, want, admits, counted)) in cases.into_iter().enumerate() {
        let (p, counter) = checks_pipeline(identity.clone(), AUTH_FAILURE);
        assert_eq!(
            run_checks(&p, &snapshot, &credential, batch).await,
            want,
            "case {i}"
        );
        assert_eq!(
            identity.calls.load(Ordering::SeqCst),
            admits,
            "case {i}: admits"
        );
        assert_eq!(counter.count(IP_BUCKET), counted, "case {i}: counted");
        let requests = identity.requests.lock().unwrap();
        assert!(
            requests
                .iter()
                .all(|r| r.chain.iter().all(|c| c.kind != "-" && c.reference != "-")),
            "case {i}: every chain is a route's"
        );
    }
}

#[tokio::test]
async fn route_checks_count_the_defaults_once_a_call_per_credential() {
    let snapshot = snapshot_with(
        json!({}),
        json!({ "standard": { "requests": 2, "window": "60s" } }),
    );
    let identity = ByChain::with(&[("acme", org(&["*"]))]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let three = [("GET", "/orgs/acme"); 3];
    let call = |credential: AdmitCredential| {
        let p = &p;
        let snapshot = &snapshot;
        async move {
            p.check_routes(
                &snapshot.routes,
                &snapshot.default_policies,
                &credential,
                &checks(&three),
                IP,
            )
            .await
        }
    };
    let first = call(key_credential()).await.unwrap();
    assert_eq!(first.allowed, vec![true; 3]);
    assert_eq!(
        first.rate_limit.as_ref().map(|i| (i.limit, i.remaining)),
        Some((2, 1))
    );
    let bucket = format!(
        "standard:credential:{}",
        crate::auth::admit::credential_hash(&key_credential())
    );
    assert_eq!(counter.buckets(), vec![bucket.clone()]);
    assert!(!bucket.contains("AAAA"), "never the key itself");

    call(key_credential()).await.unwrap();
    match call(key_credential()).await {
        Err(Rejection::RateLimited {
            retry_after: 60,
            info: Some(info),
        }) => assert_eq!((info.limit, info.remaining), (2, 0)),
        other => panic!("{other:?}"),
    }
    // Another credential has its own budget; a JWT's is its issuer and subject.
    call(jwt_credential()).await.unwrap();
    assert_eq!(counter.count(&bucket), 2);
}

// defaults.rate_limit names the policies route checks count, whatever their
// names: each counted per credential, checked together, the tightest reported.
#[tokio::test]
async fn route_checks_count_every_policy_defaults_rate_limit_names() {
    let mut feed = fixture("catalog/gateway-feed.json");
    feed["rate_limits"]["default"] = json!({ "requests": 1, "window": "1s" });
    feed["rate_limits"]["burst"] = json!({ "requests": 2, "window": "10s" });
    feed["rate_limits"]["standard"] = json!({ "requests": 5, "window": "60s" });
    feed["defaults"]["rate_limit"] = json!(["standard", "burst"]);
    let snapshot = build(feed).unwrap();
    let identity = ByChain::with(&[("acme", org(&["*"]))]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let key = key_credential();
    let call = || run_checks(&p, &snapshot, &key, &[("GET", "/orgs/acme")]);
    assert_eq!(call().await, Ok(vec![true]));
    let hash = crate::auth::admit::credential_hash(&key_credential());
    let mut buckets = counter.buckets();
    buckets.sort();
    assert_eq!(
        buckets,
        vec![
            format!("burst:credential:{hash}"),
            format!("standard:credential:{hash}")
        ]
    );
    call().await.unwrap();
    // burst is spent: refused, and standard isn't counted.
    assert!(matches!(
        call().await,
        Err(Rejection::RateLimited {
            retry_after: 10,
            ..
        })
    ));
    assert_eq!(counter.count(&format!("standard:credential:{hash}")), 2);
    // `default` is an ordinary name: nothing counts it.
    assert_eq!(counter.count(&format!("default:credential:{hash}")), 0);
}

#[tokio::test]
async fn route_checks_without_identity_are_503() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let identity = Arc::new(ByChain {
        down: true,
        ..Default::default()
    });
    let (p, _) = checks_pipeline(identity, AUTH_FAILURE);
    assert_eq!(
        run_checks(&p, &snapshot, &key_credential(), &[("GET", "/orgs/acme")]).await,
        Err(Rejection::Unavailable)
    );
    assert_eq!(
        run_checks(&p, &snapshot, &key_credential(), &[("GET", "/user")]).await,
        Err(Rejection::Unavailable)
    );
    // A call that needs no admit never calls identity, so it still answers.
    assert_eq!(
        run_checks(
            &p,
            &snapshot,
            &key_credential(),
            &[("GET", "/health"), ("GET", "/nowhere")]
        )
        .await,
        Ok(vec![true, false])
    );
}

#[test]
fn the_route_checks_credential_is_any_a_route_takes() {
    type P = Pipeline<Arc<ByChain>, Arc<MemCounter>>;
    assert_eq!(P::check_credential(Ok(key())), Ok(key_credential()));
    assert_eq!(P::check_credential(Ok(jwt())), Ok(jwt_credential()));
    assert_eq!(
        P::check_credential(Err(AuthError::MissingAuthorization)),
        Err(Rejection::Unauthorized(AuthError::MissingAuthorization))
    );
    assert_eq!(
        P::check_credential(Err(AuthError::JwtValidationUnavailable)),
        Err(Rejection::Unavailable)
    );
}

/// A 401's line says why in `reason`, as the auth-failure metric does; the error
/// fields are for 5xx only (docs/reference/telemetry.md#gateway-authentication-failed-line).
#[test]
fn authentication_failed_line() {
    let lines = crate::telemetry::logged(|| {
        unauthorized(
            AuthError::InvalidToken {
                reason: "token_expired",
            },
            Some(AuthType::Jwt),
            "organization",
        );
        unauthorized(AuthError::MissingAuthorization, None, "user");
    });
    assert_eq!(lines.len(), 2, "{lines:?}");
    for (line, (auth_type, reason, scope)) in lines.iter().zip([
        ("jwt", "token_expired", "organization"),
        ("none", "missing_authorization", "user"),
    ]) {
        assert_eq!(line["level"], "info");
        assert_eq!(line["message"], "authentication failed");
        assert_eq!(line["auth_type"], auth_type);
        assert_eq!(line["reason"], reason);
        assert_eq!(line["scope"], scope);
        assert!(line.get("error_message").is_none(), "{line}");
        assert!(line.get("error_type").is_none(), "{line}");
    }
}

#[tokio::test]
async fn rate_limiting_fails_open_when_valkey_is_unavailable() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let h = harness(Ok(answer_for(&read.route, &["project:read"])));
    h.counter.set_down(true);

    // Limited route succeeds without X-RateLimit-* info.
    let passed = h
        .pipeline
        .decide(
            &read,
            "198.51.100.1",
            Ok(key()),
            &mut RequestCredential::default(),
        )
        .await
        .expect("route fails open");
    assert!(passed.rate_limit.is_none());

    // Refusals preserve the underlying 403/401 instead of turning into 503.
    let h_denied = harness(Ok(answer_for(&read.route, &[])));
    h_denied.counter.set_down(true);
    let (res, _) = h_denied.run(&read, Ok(key())).await;
    assert_eq!(res.err(), Some(Rejection::Denied));

    // POST /access/routes also fails open without rate_limit info.
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let identity = Arc::new(ByChain::default());
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    counter.set_down(true);
    let checked = p
        .check_routes(
            &snapshot.routes,
            &snapshot.default_policies,
            &key_credential(),
            &[Check {
                method: "GET".into(),
                path: "/health".into(),
            }],
            "198.51.100.1",
        )
        .await
        .expect("route checks fail open");
    assert_eq!(checked.allowed, vec![true]);
    assert!(checked.rate_limit.is_none());
}

#[tokio::test]
async fn a_scoped_personal_key_on_a_user_route_is_403_and_false_in_route_checks() {
    let snapshot = catalog();
    let me = find(&snapshot, "GET", "/user");
    let h = harness(Ok(user_route_forbidden()));
    let (r, _cred) = h.run(&me, Ok(key())).await;
    let rejection = r.err().unwrap();
    assert_eq!(rejection, Rejection::UserRouteForbidden);
    assert_eq!(rejection.status(), 403);
    let body = rejection.body(&me.route);
    assert_eq!(
        (body.code.as_str(), body.message.as_str(), body.details),
        ("FORBIDDEN", "This credential can't use user routes.", None)
    );
    assert!(h.counter.buckets().is_empty());

    let identity = ByChain::with(&[("", user_route_forbidden()), ("acme", org(&["*"]))]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let got = run_checks(
        &p,
        &snapshot,
        &key_credential(),
        &[("GET", "/user"), ("GET", "/orgs/acme")],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![false, true]);
    assert_eq!(counter.count(IP_BUCKET), 0);
}

#[tokio::test]
async fn a_scoped_jwt_on_a_user_route_is_403_and_false_in_route_checks() {
    let snapshot = catalog();
    let me = find(&snapshot, "GET", "/user");
    let scoped_jwt_answer = AdmitAnswer {
        key_id: None,
        ..user_route_forbidden()
    };
    let scoped_jwt = Presented::Jwt {
        issuer: "https://auth".into(),
        subject: "sub-1".into(),
        name: Some("Dana".into()),
        email: None,
        email_synced: true,
        scopes: Some(vec!["project:read".into()]),
        policy_claims: BTreeMap::new(),
        kid: Some("kid-1".into()),
    };
    let h = harness(Ok(scoped_jwt_answer.clone()));
    let (r, _cred) = h.run(&me, Ok(scoped_jwt)).await;
    let rejection = r.err().unwrap();
    assert_eq!(rejection, Rejection::UserRouteForbidden);
    assert_eq!(rejection.status(), 403);
    let body = rejection.body(&me.route);
    assert_eq!(
        (body.code.as_str(), body.message.as_str(), body.details),
        ("FORBIDDEN", "This credential can't use user routes.", None)
    );
    assert!(h.counter.buckets().is_empty());

    let identity = ByChain::with(&[("", scoped_jwt_answer), ("acme", org(&["project:read"]))]);
    let (p, counter) = checks_pipeline(identity, AUTH_FAILURE);
    let jwt_cred = AdmitCredential::Idp {
        issuer: "https://auth".into(),
        subject: "sub-1".into(),
        name: None,
        email: None,
        email_synced: true,
        scopes: Some(vec!["project:read".into()]),
        claims: BTreeMap::new(),
    };
    let got = run_checks(
        &p,
        &snapshot,
        &jwt_cred,
        &[("GET", "/user"), ("GET", "/orgs/acme")],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![false, false]);
    assert_eq!(counter.count(IP_BUCKET), 0);
}

#[tokio::test]
async fn jwt_scopes_are_forwarded_to_admit() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let h = harness(Ok(answer_for(&read.route, &["project:read"])));
    let scoped_jwt = Presented::Jwt {
        issuer: "https://auth".into(),
        subject: "sub-1".into(),
        name: Some("Dana".into()),
        email: Some("dana@example.com".into()),
        email_synced: true,
        scopes: Some(vec!["project:read".into()]),
        policy_claims: BTreeMap::from([("amr".into(), vec!["mfa".into()])]),
        kid: Some("kid-1".into()),
    };
    assert!(h.decide(&read, Ok(scoped_jwt)).await.is_ok());
    assert_eq!(
        h.last_request().credential,
        AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "sub-1".into(),
            name: Some("Dana".into()),
            email: Some("dana@example.com".into()),
            email_synced: true,
            scopes: Some(vec!["project:read".into()]),
            claims: BTreeMap::from([("amr".into(), vec!["mfa".into()])]),
        }
    );
}

#[tokio::test]
async fn root_ip_allowlist_blocks_with_403_and_counts_refusal() {
    let snapshot = catalog();
    let read = project_read(&snapshot);
    let mut ans = answer_for(&read.route, &["project:read"]);
    ans.root_allowed_cidrs = vec!["10.0.0.0/8".into()];
    let h = harness(Ok(ans));
    let (res, _) = h.run(&read, Ok(jwt())).await;
    assert_eq!(res.unwrap_err(), Rejection::NotFound);
    assert_eq!(h.counter.count(IP_BUCKET), 1);

    // Matching CIDR passes.
    let mut ans_ok = answer_for(&read.route, &["project:read"]);
    ans_ok.root_allowed_cidrs = vec!["203.0.113.0/24".into()];
    let h_ok = harness(Ok(ans_ok));
    assert!(h_ok.decide(&read, Ok(jwt())).await.is_ok());
}

#[tokio::test]
async fn rate_limit_tiers_apply_per_root_tier() {
    let limits = json!({
        "evals-caller": { "requests": 100, "window": "1s" },
        "evals-org": {
            "requests": 1,
            "window": "10s",
            "count_at": "organization",
            "tiers": {
                "enterprise": { "requests": 5, "window": "60s" }
            }
        }
    });
    let snapshot = snapshot_with(e10s(), limits);
    let check = find(&snapshot, "POST", "/orgs/acme/projects/web/check");

    // Default (no tier) gets limit 1 / 10s.
    let h = harness(Ok(answer_for(&check.route, &["check"])));
    let passed = h.run(&check, Ok(key())).await.0.unwrap();
    assert_eq!(
        passed.rate_limit,
        Some(RateLimitInfo {
            limit: 1,
            remaining: 0,
            reset_epoch: 10
        })
    );

    // Enterprise tier gets limit 5 / 60s.
    let mut ent = answer_for(&check.route, &["check"]);
    ent.rate_limit_tier = Some("enterprise".into());
    let h_ent = harness(Ok(ent));
    let passed = h_ent.run(&check, Ok(key())).await.0.unwrap();
    assert_eq!(
        passed.rate_limit,
        Some(RateLimitInfo {
            limit: 5,
            remaining: 4,
            reset_epoch: 60
        })
    );

    // Unknown tier falls back to policy default (1 / 10s).
    let mut unknown = answer_for(&check.route, &["check"]);
    unknown.rate_limit_tier = Some("custom".into());
    let h_unk = harness(Ok(unknown));
    let passed = h_unk.run(&check, Ok(key())).await.0.unwrap();
    assert_eq!(
        passed.rate_limit,
        Some(RateLimitInfo {
            limit: 1,
            remaining: 0,
            reset_epoch: 10
        })
    );
}

#[derive(Default)]
struct FakePdp {
    seen: Mutex<Vec<crate::authorizer::AuthzenRequest>>,
    batch_calls: std::sync::atomic::AtomicUsize,
    allow: Mutex<std::collections::HashSet<(String, String, String)>>,
    down: std::sync::atomic::AtomicBool,
}

impl FakePdp {
    fn grant(&self, action: &str, res_type: &str, res_id: &str) {
        self.allow
            .lock()
            .unwrap()
            .insert((action.into(), res_type.into(), res_id.into()));
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl crate::authorizer::Authorizer for FakePdp {
    async fn evaluate(
        &self,
        _spec: &crate::authorizer::AuthorizerSpec,
        req: &crate::authorizer::AuthzenRequest,
        _request_id: &str,
    ) -> Result<bool, crate::authorizer::AuthorizerUnavailable> {
        self.seen.lock().unwrap().push(req.clone());
        if self.down.load(Ordering::SeqCst) {
            return Err(crate::authorizer::AuthorizerUnavailable("down".into()));
        }
        let key = (
            req.action.name.clone(),
            req.resource.r#type.clone(),
            req.resource.id.clone(),
        );
        Ok(self.allow.lock().unwrap().contains(&key))
    }

    async fn evaluate_batch(
        &self,
        _spec: &crate::authorizer::AuthorizerSpec,
        reqs: &[crate::authorizer::AuthzenRequest],
        _semantic: crate::authorizer::BatchSemantic,
        _request_id: &str,
    ) -> Result<Vec<bool>, crate::authorizer::AuthorizerUnavailable> {
        self.batch_calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().extend(reqs.iter().cloned());
        if self.down.load(Ordering::SeqCst) {
            return Err(crate::authorizer::AuthorizerUnavailable("down".into()));
        }
        let allow = self.allow.lock().unwrap();
        Ok(reqs
            .iter()
            .map(|r| {
                allow.contains(&(
                    r.action.name.clone(),
                    r.resource.r#type.clone(),
                    r.resource.id.clone(),
                ))
            })
            .collect())
    }
}

fn authorizer_snapshot() -> Snapshot {
    let mut feed = fixture("catalog/gateway-feed.json");
    feed["authz_mode"] = json!("external_with_roles");
    feed["authorizer"] = json!({
        "mode": "authzen"
    });
    let env_spec = crate::authorizer::AuthorizerSpec {
        url: "http://topaz:8383".into(),
        timeout: std::time::Duration::from_secs(2),
        cache_ttl: std::time::Duration::ZERO,
        negative_cache_ttl: std::time::Duration::ZERO,
        token: None,
        auth_scheme: crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: None,
        require_roles: false,
    };
    feed["services"]["docs"] = json!({
        "url": "http://docs:3000",
        "timeouts": { "connect": "2s", "read": "30s" },
        "max_body_bytes": 1048576,
        "routes": [
            {
                "path": "/orgs/{organization}/projects/{project}/docs/{doc_id}",
                "method": "GET",
                "scope": "project",
                "upstream": "/projects/{project.id}/docs/{doc_id}",
                "permissions": ["docs:read"],
                "rate_limit": [],
                "audit": false,
                "allow_deleted": false,
                "resource": { "type": "document", "id": "{doc_id}" }
            },
            {
                "path": "/orgs/{organization}/projects/{project}/docs/{doc_id}",
                "method": "DELETE",
                "scope": "project",
                "upstream": "/projects/{project.id}/docs/{doc_id}",
                "permissions": ["docs:delete"],
                "rate_limit": [],
                "audit": false,
                "allow_deleted": false,
                "resource": { "type": "document", "id": "{doc_id}" }
            },
            {
                "path": "/orgs/{organization}/projects/{project}/summary",
                "method": "GET",
                "scope": "project",
                "upstream": "/projects/{project.id}/summary",
                "permissions": "any_member",
                "rate_limit": [],
                "audit": false,
                "allow_deleted": false
            }
        ]
    });
    crate::control_plane::build_with_authorizer(feed, Some(&env_spec)).unwrap()
}

fn rbac_pipeline(answer: AdmitAnswer) -> Pipeline<Arc<FakeAdmit>, Arc<MemCounter>> {
    Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(answer))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    )
}

fn pdp_pipeline_for<A: Admit>(
    admit: A,
    counter: Arc<MemCounter>,
    pdp: Arc<FakePdp>,
) -> Pipeline<A, Arc<MemCounter>, Arc<FakePdp>> {
    Pipeline::with_authorizer(
        AdmitCache::new(admit, Duration::from_secs(60), Duration::from_secs(10)),
        counter,
        AUTH_FAILURE,
        crate::authorizer::AuthorizerCache::new(pdp),
    )
}

type PdpPipeline = Pipeline<Arc<FakeAdmit>, Arc<MemCounter>, Arc<FakePdp>>;

fn pdp_pipeline(answer: AdmitAnswer, pdp: Arc<FakePdp>) -> (PdpPipeline, Arc<MemCounter>) {
    let counter = Arc::new(MemCounter::default());
    let pipeline = pdp_pipeline_for(Arc::new(FakeAdmit::new(Ok(answer))), counter.clone(), pdp);
    (pipeline, counter)
}

#[tokio::test]
async fn authzen_delegates_record_and_kind_resources_and_skips_any_member() {
    let snapshot = authorizer_snapshot();
    let get_doc = find(&snapshot, "GET", "/orgs/acme/projects/web/docs/doc-42");
    let project_read_route = find(&snapshot, "GET", "/orgs/acme/projects/web");
    let any_member_route = find(&snapshot, "GET", "/orgs/acme/projects/web/summary");

    // All-or-nothing PDP mode: every permission route delegates to the top-level
    // authorizer (even when built-in permissions are empty or `*`). Record-level
    // `resource` overrides resource type/id; routes without `resource` default to kind + node_id.
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("docs:read", "document", "doc-42");
    pdp.grant("project:read", "project", "01nproject");
    let (p, _) = pdp_pipeline(project(&[]), pdp.clone());

    let mut cred = RequestCredential::default();
    p.decide_with_authorizer(
        &get_doc,
        IP,
        Ok(jwt()),
        &mut cred,
        snapshot.authz_mode,
        snapshot.authorizer.as_ref(),
        "r1",
    )
    .await
    .unwrap();
    assert_eq!(pdp.calls(), 1);
    let sent = pdp.seen.lock().unwrap()[0].clone();
    assert_eq!(sent.subject.r#type, "member");
    assert_eq!(sent.subject.id, MEMBER);
    assert!(!sent.subject.properties.contains_key("principal"));
    assert_eq!(sent.subject.properties["root_id"], json!("01norg"));
    assert_eq!(sent.action.name, "docs:read");
    assert_eq!(sent.resource.r#type, "document");
    assert_eq!(sent.resource.id, "doc-42");

    // Default kind resource (no route.resource) sends { type: "project", id: "01nproject" }.
    p.decide_with_authorizer(
        &project_read_route,
        IP,
        Ok(jwt()),
        &mut RequestCredential::default(),
        snapshot.authz_mode,
        snapshot.authorizer.as_ref(),
        "r2",
    )
    .await
    .unwrap();
    assert_eq!(pdp.calls(), 2);
    let sent_proj = pdp.seen.lock().unwrap()[1].clone();
    assert_eq!(sent_proj.resource.r#type, "project");
    assert_eq!(sent_proj.resource.id, "01nproject");

    // `any_member` routes are satisfied by membership at admit and never call the PDP.
    p.decide_with_authorizer(
        &any_member_route,
        IP,
        Ok(jwt()),
        &mut RequestCredential::default(),
        snapshot.authz_mode,
        snapshot.authorizer.as_ref(),
        "r3",
    )
    .await
    .unwrap();
    assert_eq!(pdp.calls(), 2);
}

#[tokio::test]
async fn credential_permissions_cannot_be_widened_by_pdp_or_rbac() {
    let snapshot = authorizer_snapshot();
    let delete_doc = find(&snapshot, "DELETE", "/orgs/acme/projects/web/docs/doc-42");
    let project_read_route = find(&snapshot, "GET", "/orgs/acme/projects/web");

    // Credential permissions cannot be widened by the PDP.
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("docs:delete", "document", "doc-42");
    let mut scoped_admin = project(&["*"]);
    scoped_admin.credential_permissions = Some(vec!["docs:read".into()]);
    let (p_scoped, _) = pdp_pipeline(scoped_admin, pdp.clone());
    let err = p_scoped
        .decide_with_authorizer(
            &delete_doc,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "r4",
        )
        .await
        .unwrap_err();
    assert_eq!(err.rejection, Rejection::Denied);
    assert_eq!(pdp.calls(), 0);

    // Credential scope "*" is NEVER a wildcard (neither external AuthZEN nor built-in RBAC).
    for scopes in [vec!["*".into()], vec![]] {
        let pdp_star = Arc::new(FakePdp::default());
        pdp_star.grant("docs:delete", "document", "doc-42");
        let mut star_admin = project(&["*"]);
        star_admin.credential_permissions = Some(scopes);
        let (p_star, _) = pdp_pipeline(star_admin, pdp_star.clone());
        let err = p_star
            .decide_with_authorizer(
                &delete_doc,
                IP,
                Ok(jwt()),
                &mut RequestCredential::default(),
                snapshot.authz_mode,
                snapshot.authorizer.as_ref(),
                "r4b",
            )
            .await
            .unwrap_err();
        assert_eq!(err.rejection, Rejection::Denied);
        assert_eq!(pdp_star.calls(), 0);

        let err_rbac = p_star
            .decide_with_authorizer(
                &delete_doc,
                IP,
                Ok(jwt()),
                &mut RequestCredential::default(),
                AuthzMode::Rbac,
                None,
                "r4c",
            )
            .await
            .unwrap_err();
        assert_eq!(err_rbac.rejection, Rejection::Denied);
    }

    // Built-in RBAC allows matching credential_permissions and denies non-matching ones.
    let mut rbac_scoped = project(&["*"]);
    rbac_scoped.credential_permissions = Some(vec!["docs:delete".into()]);
    let p_rbac_scoped = rbac_pipeline(rbac_scoped);
    p_rbac_scoped
        .decide_with_authorizer(
            &delete_doc,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            AuthzMode::Rbac,
            None,
            "r4d",
        )
        .await
        .unwrap();
    let err_rbac_denied = p_rbac_scoped
        .decide_with_authorizer(
            &project_read_route,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            AuthzMode::Rbac,
            None,
            "r4e",
        )
        .await
        .unwrap_err();
    assert_eq!(err_rbac_denied.rejection, Rejection::Denied);
}

#[tokio::test]
async fn authzen_fails_closed_503_without_counting_ip_refusals() {
    let snapshot = authorizer_snapshot();
    let delete_doc = find(&snapshot, "DELETE", "/orgs/acme/projects/web/docs/doc-42");
    let pdp = Arc::new(FakePdp::default());
    pdp.set_down(true);
    let (p_down, counter) = pdp_pipeline(project(&["*"]), pdp);
    let err = p_down
        .decide_with_authorizer(
            &delete_doc,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "r5",
        )
        .await
        .unwrap_err();
    assert_eq!(err.rejection, Rejection::Unavailable);
    assert_eq!(counter.count(IP_BUCKET), 0);
}

#[tokio::test]
async fn route_checks_batch_authzen_and_protect_rate_limit_buckets() {
    let snapshot = authorizer_snapshot();
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("docs:read", "document", "doc-1");
    pdp.grant("docs:delete", "document", "doc-1");

    // POST /access/routes batches multiple external checks into ONE evaluate_batch call
    // and returns the recognized API key_id.
    let p_checks = pdp_pipeline_for(
        ByChain::with(&[("acme/web", project(&[]))]),
        Arc::new(MemCounter::default()),
        pdp.clone(),
    );
    let mut cred_checks = RequestCredential::default();
    let checked = p_checks
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &key_credential(),
            &checks(&[
                ("GET", "/orgs/acme/projects/web/docs/doc-1"),
                ("GET", "/orgs/acme/projects/web/docs/doc-2"),
                ("DELETE", "/orgs/acme/projects/web/docs/doc-1"),
                ("DELETE", "/orgs/acme/projects/web/docs/doc-2"),
            ]),
            IP,
            "r6",
            &mut cred_checks,
        )
        .await
        .unwrap();
    assert_eq!(checked.allowed, vec![true, false, true, false]);
    assert_eq!(checked.key_id.as_deref(), Some(KEY_ID));
    assert_eq!(cred_checks.key_id.as_deref(), Some(KEY_ID));
    assert_eq!(pdp.batch_calls.load(Ordering::SeqCst), 1);

    // Invalid API key on POST /access/routes does NOT write a credential rate-limit bucket.
    let counter = Arc::new(MemCounter::default());
    let p_invalid = pdp_pipeline_for(
        ByChain::with(&[("acme/web", invalid())]),
        counter.clone(),
        pdp.clone(),
    );
    let mut invalid_cred = RequestCredential::default();
    let err = p_invalid
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &AdmitCredential::Credential("bogus-attacker-token".into()),
            &checks(&[("GET", "/orgs/acme/projects/web/docs/doc-1")]),
            IP,
            "r7",
            &mut invalid_cred,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Rejection::Unauthorized(AuthError::InvalidCredential)
    ));
    assert_eq!(counter.buckets(), vec![IP_BUCKET]);

    // Rate-limited JWT is rejected BEFORE calling admit; rate-limited API key
    // is rejected immediately after the first verified admit and still records key_id.
    let tight = vec![crate::route_map::Policy {
        name: "tight".into(),
        requests: 1,
        window_seconds: 60,
        count_at: None,
        tiers: Default::default(),
    }];
    let jwt_admit = ByChain::with(&[("acme/web", project(&[]))]);
    let p_jwt = pdp_pipeline_for(
        jwt_admit.clone(),
        Arc::new(MemCounter::default()),
        pdp.clone(),
    );
    let mut jwt_cred = RequestCredential::default();
    p_jwt
        .check_routes_with_authorizer(
            &snapshot.routes,
            &tight,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &jwt_credential(),
            &checks(&[("GET", "/orgs/acme/projects/web/docs/doc-1")]),
            IP,
            "r8a",
            &mut jwt_cred,
        )
        .await
        .unwrap();
    let calls_before = jwt_admit.calls.load(Ordering::SeqCst);
    let err = p_jwt
        .check_routes_with_authorizer(
            &snapshot.routes,
            &tight,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &jwt_credential(),
            &checks(&[
                ("GET", "/orgs/other/projects/p1/docs/doc-1"),
                ("GET", "/orgs/other/projects/p2/docs/doc-2"),
            ]),
            IP,
            "r8b",
            &mut jwt_cred,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Rejection::RateLimited { .. }));
    assert_eq!(jwt_admit.calls.load(Ordering::SeqCst), calls_before);

    let key_admit = ByChain::with(&[
        ("acme/web", project(&[])),
        ("other/p1", project(&[])),
        ("other/p2", project(&[])),
    ]);
    let p_key = pdp_pipeline_for(key_admit.clone(), Arc::new(MemCounter::default()), pdp);
    let mut c1 = RequestCredential::default();
    p_key
        .check_routes_with_authorizer(
            &snapshot.routes,
            &tight,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &key_credential(),
            &checks(&[("GET", "/orgs/acme/projects/web/docs/doc-1")]),
            IP,
            "r9a",
            &mut c1,
        )
        .await
        .unwrap();
    let calls_before = key_admit.calls.load(Ordering::SeqCst);
    let mut c2 = RequestCredential::default();
    let err = p_key
        .check_routes_with_authorizer(
            &snapshot.routes,
            &tight,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &key_credential(),
            &checks(&[
                ("GET", "/orgs/other/projects/p1/docs/doc-1"),
                ("GET", "/orgs/other/projects/p2/docs/doc-2"),
            ]),
            IP,
            "r9b",
            &mut c2,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Rejection::RateLimited { .. }));
    assert_eq!(key_admit.calls.load(Ordering::SeqCst), calls_before + 1);
    assert_eq!(c2.key_id.as_deref(), Some(KEY_ID));
}

#[tokio::test]
async fn narrowed_credential_fails_closed_on_any_member_except_child_listing() {
    let extra = json!({
        "custom": {
            "url": "http://custom:3000",
            "timeouts": { "connect": "2s", "read": "30s" },
            "max_body_bytes": 1024,
            "routes": [
                {
                    "path": "/orgs/{organization}/ping",
                    "method": "GET",
                    "scope": "organization",
                    "upstream": "/nodes/{organization.id}/ping",
                    "permissions": "any_member",
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                },
                {
                    "path": "/orgs/{organization}/ping",
                    "method": "POST",
                    "scope": "organization",
                    "upstream": "/nodes/{organization.id}/ping",
                    "permissions": "any_member",
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                }
            ]
        }
    });
    let snapshot = snapshot_with(extra, json!({}));
    let get_ping = find(&snapshot, "GET", "/orgs/acme/ping");
    let post_ping = find(&snapshot, "POST", "/orgs/acme/ping");
    let get_membership = find(&snapshot, "GET", "/orgs/acme/membership");
    let get_roles = find(&snapshot, "GET", "/orgs/acme/roles");
    let get_projects = find(&snapshot, "GET", "/orgs/acme/projects");
    let lookup_members = find(&snapshot, "POST", "/orgs/acme/members/lookup");
    let get_member = find(&snapshot, "GET", "/orgs/acme/members/01m1");

    // 1. Unnarrowed credential passes every any_member route.
    let p_full = rbac_pipeline(org(&[]));
    for route in [
        &get_ping,
        &post_ping,
        &get_membership,
        &get_roles,
        &get_projects,
        &lookup_members,
        &get_member,
    ] {
        assert!(
            p_full
                .decide(route, IP, Ok(key()), &mut RequestCredential::default())
                .await
                .is_ok(),
            "unnarrowed credential should pass {}",
            route.route.path
        );
    }

    // 2. Narrowed credential holding `project:read` passes child listing
    // (`GET /orgs/acme/projects`, matching project's list_permission), and fails
    // closed on every other any_member route (read or mutating, built-in or custom).
    let mut narrowed_proj = org(&["*"]);
    narrowed_proj.credential_permissions = Some(vec!["project:read".into()]);
    let p_narrowed = rbac_pipeline(narrowed_proj.clone());
    assert!(p_narrowed
        .decide(
            &get_projects,
            IP,
            Ok(key()),
            &mut RequestCredential::default()
        )
        .await
        .is_ok());
    for route in [
        &get_ping,
        &post_ping,
        &get_membership,
        &get_roles,
        &lookup_members,
        &get_member,
    ] {
        let err = p_narrowed
            .decide(route, IP, Ok(key()), &mut RequestCredential::default())
            .await
            .unwrap_err();
        assert_eq!(err.rejection, Rejection::Denied, "{}", route.route.path);
    }

    let (p_checks_narrowed, _) =
        checks_pipeline(ByChain::with(&[("acme", narrowed_proj)]), AUTH_FAILURE);
    assert_eq!(
        run_checks(
            &p_checks_narrowed,
            &snapshot,
            &key_credential(),
            &[
                ("GET", "/orgs/acme/projects"),
                ("GET", "/orgs/acme/membership"),
                ("GET", "/orgs/acme/roles"),
                ("GET", "/orgs/acme/ping"),
                ("POST", "/orgs/acme/ping"),
                ("POST", "/orgs/acme/members/lookup"),
                ("GET", "/orgs/acme/members/01m1"),
            ],
        )
        .await
        .unwrap(),
        vec![true, false, false, false, false, false, false]
    );

    // 3. Narrowed credential holding only `organization:read` is denied on child
    // listing (lacks project:read) AND on member-directory / membership / roles routes.
    let mut narrowed_org = org(&["*"]);
    narrowed_org.credential_permissions = Some(vec!["organization:read".into()]);
    let p_org = rbac_pipeline(narrowed_org.clone());
    for route in [
        &get_projects,
        &get_membership,
        &get_roles,
        &post_ping,
        &lookup_members,
        &get_member,
    ] {
        assert_eq!(
            p_org
                .decide(route, IP, Ok(key()), &mut RequestCredential::default())
                .await
                .unwrap_err()
                .rejection,
            Rejection::Denied,
            "{}",
            route.route.path
        );
    }
    let (p_checks_org, _) = checks_pipeline(ByChain::with(&[("acme", narrowed_org)]), AUTH_FAILURE);
    assert_eq!(
        run_checks(
            &p_checks_org,
            &snapshot,
            &key_credential(),
            &[
                ("GET", "/orgs/acme/projects"),
                ("POST", "/orgs/acme/ping"),
                ("POST", "/orgs/acme/members/lookup"),
                ("GET", "/orgs/acme/members/01m1"),
            ],
        )
        .await
        .unwrap(),
        vec![false, false, false, false]
    );
}

#[tokio::test]
async fn forward_emits_credential_scope_headers_only_to_identity() {
    let snapshot = snapshot_with(e10s(), e10s_limits());
    let id_org = find(&snapshot, "GET", "/orgs/acme");
    let id_user_nodes = find(&snapshot, "GET", "/user/nodes");
    let custom_route = find(&snapshot, "POST", "/orgs/acme/projects/web/check");

    // 1. Unnarrowed on identity: both headers omitted.
    let (_, fwd_full) = harness(Ok(org(&["*"])))
        .decide(&id_org, Ok(key()))
        .await
        .unwrap();
    assert_eq!(header(&fwd_full, CREDENTIAL_PERMISSIONS_HEADER), None);
    assert_eq!(header(&fwd_full, ALLOWED_ROOTS_HEADER), None);

    // 2. Narrowed on identity: comma-separated X-Plat5-Credential-Permissions emitted; "*" stripped.
    let mut narrowed = org(&["*"]);
    narrowed.credential_permissions = Some(vec![
        "*".into(),
        "organization:read".into(),
        "project:write".into(),
    ]);
    let (_, fwd_narrowed) = harness(Ok(narrowed))
        .decide(&id_org, Ok(key()))
        .await
        .unwrap();
    assert_eq!(
        header(&fwd_narrowed, CREDENTIAL_PERMISSIONS_HEADER),
        Some("organization:read,project:write")
    );

    // 3. Direct forward() with empty or wildcard-only credential_permissions emits "" to identity.
    for raw_perms in [vec![], vec!["*".to_string()]] {
        let caller = Caller {
            auth_type: AuthType::UserKey,
            key_id: Some(KEY_ID.into()),
            kid: None,
            jwt_authenticated: false,
            credential_permissions: Some(raw_perms.into_iter().filter(|p| p != "*").collect()),
            allowed_roots: None,
            identity: CallerIdentity::User {
                user_id: USER.into(),
                rate_limit_tier: None,
            },
        };
        let fwd = forward(&id_user_nodes, &Admitted::Caller(caller)).unwrap();
        assert_eq!(header(&fwd, CREDENTIAL_PERMISSIONS_HEADER), Some(""));
    }

    // 4. Root-restricted and personal-only keys emit X-Plat5-Allowed-Roots to identity on user routes.
    let mut restricted_user = user();
    restricted_user.allowed_roots = Some(vec!["01r1".into(), "01r2".into()]);
    let (_, fwd_roots) = harness(Ok(restricted_user))
        .decide(&id_user_nodes, Ok(key()))
        .await
        .unwrap();
    assert_eq!(header(&fwd_roots, ALLOWED_ROOTS_HEADER), Some("01r1,01r2"));

    let mut personal_only = user();
    personal_only.allowed_roots = Some(vec![]);
    let (_, fwd_no_roots) = harness(Ok(personal_only))
        .decide(&id_user_nodes, Ok(key()))
        .await
        .unwrap();
    assert_eq!(header(&fwd_no_roots, ALLOWED_ROOTS_HEADER), Some(""));

    // 5. Custom services NEVER receive X-Plat5-Credential-Permissions or X-Plat5-Allowed-Roots.
    let Required::AnyOf(custom_perms) = &custom_route.route.required else {
        panic!("expected AnyOf on custom route");
    };
    let mut narrowed_custom = answer_for(&custom_route.route, &["*"]);
    narrowed_custom.credential_permissions = Some(custom_perms.clone());
    narrowed_custom.allowed_roots = Some(vec!["01r1".into()]);
    let (_, fwd_custom) = harness(Ok(narrowed_custom))
        .decide(&custom_route, Ok(key()))
        .await
        .unwrap();
    assert_eq!(header(&fwd_custom, CREDENTIAL_PERMISSIONS_HEADER), None);
    assert_eq!(header(&fwd_custom, ALLOWED_ROOTS_HEADER), None);
}

#[tokio::test]
async fn authzen_with_roles_respects_require_roles_flag() {
    let mut feed = fixture("catalog/gateway-feed.json");
    feed["authz_mode"] = json!("external_with_roles");
    feed["authorizer"] = json!({
        "mode": "authzen",
        "roles_property": "cerbos.roles",
        "require_roles": false
    });
    feed["services"]["plans"] = json!({
        "url": "http://plans:3000",
        "timeouts": { "connect": "2s", "read": "30s" },
        "max_body_bytes": 1048576,
        "routes": [{
            "path": "/orgs/{organization}/projects/{project}/plans",
            "method": "GET",
            "scope": "project",
            "upstream": "/projects/{project.id}/plans",
            "permissions": ["project:read"],
            "rate_limit": [],
            "audit": false,
            "allow_deleted": false
        }]
    });
    let env_spec = crate::authorizer::AuthorizerSpec {
        url: "http://cerbos:3592".into(),
        timeout: std::time::Duration::from_secs(2),
        cache_ttl: std::time::Duration::ZERO,
        negative_cache_ttl: std::time::Duration::ZERO,
        token: None,
        auth_scheme: crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: None,
        require_roles: false,
    };
    let snapshot =
        crate::control_plane::build_with_authorizer(feed.clone(), Some(&env_spec)).unwrap();
    assert_eq!(snapshot.authz_mode, AuthzMode::ExternalWithRoles);
    let get_plans = snapshot
        .routes
        .find_route("/orgs/acme/projects/web/plans", "GET")
        .unwrap();

    // Member with resolved roles gets roles at subject.properties["cerbos.roles"]
    // alongside root_id and member_type.
    let mut with_roles = answer_for(&get_plans.route, &[]);
    with_roles.roles = vec!["admin".into(), "viewer".into()];
    with_roles.member_type = Some("service_account".into());
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("project:read", "project", "01nproject");
    let p = Pipeline::with_authorizer(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(with_roles))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
        crate::authorizer::AuthorizerCache::new(pdp.clone()),
    );
    let mut cred = RequestCredential::default();
    p.decide_with_authorizer(
        &get_plans,
        IP,
        Ok(Presented::Key("k".into())),
        &mut cred,
        snapshot.authz_mode,
        snapshot.authorizer.as_ref(),
        "r-roles-1",
    )
    .await
    .unwrap();
    let seen = pdp.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].subject.properties.get("root_id"),
        Some(&json!("01norganization"))
    );
    assert_eq!(
        seen[0].subject.properties.get("member_type"),
        Some(&json!("service_account"))
    );
    assert_eq!(
        seen[0].subject.properties.get("cerbos.roles"),
        Some(&json!(["admin", "viewer"]))
    );

    // Default (require_roles: false): zero roles STILL calls the PDP (Pillar 1 pure protocol).
    let no_roles = answer_for(&get_plans.route, &[]);
    let pdp_default = Arc::new(FakePdp::default());
    pdp_default.grant("project:read", "project", "01nproject");
    let p_default = Pipeline::with_authorizer(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(no_roles.clone()))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
        crate::authorizer::AuthorizerCache::new(pdp_default.clone()),
    );
    p_default
        .decide_with_authorizer(
            &get_plans,
            IP,
            Ok(Presented::Key("k".into())),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "r-roles-2a",
        )
        .await
        .unwrap();
    assert_eq!(pdp_default.calls(), 1);

    // Opt-in require_roles: true (e.g. Cerbos): zero roles short-circuits to Deny locally.
    feed["authorizer"]["require_roles"] = json!(true);
    let req_snapshot = crate::control_plane::build_with_authorizer(feed, Some(&env_spec)).unwrap();
    let pdp_empty = Arc::new(FakePdp::default());
    pdp_empty.grant("project:read", "project", "01nproject");
    let p_empty = Pipeline::with_authorizer(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(no_roles))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
        crate::authorizer::AuthorizerCache::new(pdp_empty.clone()),
    );
    let denied = p_empty
        .decide_with_authorizer(
            &get_plans,
            IP,
            Ok(Presented::Key("k".into())),
            &mut RequestCredential::default(),
            req_snapshot.authz_mode,
            req_snapshot.authorizer.as_ref(),
            "r-roles-2b",
        )
        .await
        .unwrap_err();
    assert!(matches!(denied.rejection, Rejection::Denied));
    assert!(pdp_empty.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn require_jwt_guard_on_kind_and_user_routes_and_service_account_key_type() {
    let feed = json!({
        "revision": 1,
        "kinds": { "organization": { "path": "/orgs/{organization}" } },
        "rate_limits": {},
        "defaults": { "timeouts": { "connect": "2s", "read": "30s" }, "max_body_bytes": 1024, "rate_limit": [] },
        "services": {
            "identity": {
                "url": "http://identity:3000",
                "timeouts": { "connect": "2s", "read": "30s" },
                "max_body_bytes": 1024,
                "routes": [
                    {
                        "path": "/orgs/{organization}/membership/keys",
                        "method": "POST",
                        "scope": "organization",
                        "upstream": "/nodes/{organization.id}/members/{member.id}/keys",
                        "permissions": "any_member",
                        "rate_limit": [],
                        "audit": true,
                        "allow_deleted": false,
                        "require_jwt": true
                    },
                    {
                        "path": "/user/keys",
                        "method": "POST",
                        "scope": "user",
                        "upstream": "/users/{user.id}/keys",
                        "rate_limit": [],
                        "audit": true,
                        "allow_deleted": false,
                        "require_jwt": true
                    }
                ]
            }
        }
    });
    let snapshot = crate::control_plane::build_with_authorizer(feed, None).unwrap();
    let kind_route = snapshot
        .routes
        .find_route("/orgs/acme/membership/keys", "POST")
        .unwrap();
    let user_route = snapshot.routes.find_route("/user/keys", "POST").unwrap();

    // 1. Member key & service_account_key are denied on require_jwt: true routes.
    for (kt, expected_auth) in [
        ("member_key", AuthType::MemberKey),
        ("service_account_key", AuthType::ServiceAccountKey),
        ("user_key", AuthType::UserKey),
    ] {
        let mut ans = answer_for(&kind_route.route, &["*"]);
        ans.key_type = Some(kt.into());
        ans.jwt_authenticated = false;
        let p = Pipeline::new(
            AdmitCache::new(
                Arc::new(FakeAdmit::new(Ok(ans))),
                Duration::from_secs(60),
                Duration::from_secs(10),
            ),
            Arc::new(MemCounter::default()),
            AUTH_FAILURE,
        );
        let mut cred = RequestCredential::default();
        let err = p
            .decide(
                &kind_route,
                IP,
                Ok(Presented::Key("plat5-k-1-x".into())),
                &mut cred,
            )
            .await
            .unwrap_err();
        assert!(matches!(err.rejection, Rejection::Denied), "{kt}");
        assert_eq!(cred.auth_type, Some(expected_auth));
    }

    // 2. Personal user_key on user route with require_jwt: true is also denied (JWT-only).
    let mut user_key_ans = user();
    user_key_ans.key_id = Some(KEY_ID.into());
    user_key_ans.key_type = Some("user_key".into());
    user_key_ans.jwt_authenticated = false;
    let p_uk = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(user_key_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let err = p_uk
        .decide(
            &user_route,
            IP,
            Ok(Presented::Key("plat5-uk-1-x".into())),
            &mut RequestCredential::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err.rejection, Rejection::Denied));

    // 3. Unscoped interactive JWT is allowed on both kind and user require_jwt: true routes.
    let mut jwt_kind_ans = answer_for(&kind_route.route, &[]);
    jwt_kind_ans.key_id = None;
    jwt_kind_ans.key_type = None;
    jwt_kind_ans.jwt_authenticated = true;
    let p_jwt_kind = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(jwt_kind_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let mut cred_j = RequestCredential::default();
    p_jwt_kind
        .decide(&kind_route, IP, Ok(jwt()), &mut cred_j)
        .await
        .unwrap();
    assert_eq!(cred_j.auth_type, Some(AuthType::Jwt));

    let p_jwt_user = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(user()))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    p_jwt_user
        .decide(
            &user_route,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn recognized_key_auth_type_propagates_on_non_admitted_and_route_checks() {
    let feed = json!({
        "revision": 1,
        "kinds": { "organization": { "path": "/orgs/{organization}" } },
        "rate_limits": {},
        "defaults": { "timeouts": { "connect": "2s", "read": "30s" }, "max_body_bytes": 1024, "rate_limit": [] },
        "services": {
            "identity": {
                "url": "http://identity:3000",
                "timeouts": { "connect": "2s", "read": "30s" },
                "max_body_bytes": 1024,
                "routes": [
                    {
                        "path": "/user",
                        "method": "GET",
                        "scope": "user",
                        "upstream": "/users/{user.id}",
                        "rate_limit": [],
                        "audit": false,
                        "allow_deleted": false
                    },
                    {
                        "path": "/orgs/{organization}",
                        "method": "GET",
                        "scope": "organization",
                        "upstream": "/nodes/{organization.id}",
                        "permissions": "any_member",
                        "rate_limit": [],
                        "audit": false,
                        "allow_deleted": false
                    }
                ]
            }
        }
    });
    let snapshot = crate::control_plane::build_with_authorizer(feed, None).unwrap();
    let user_route = snapshot.routes.find_route("/user", "GET").unwrap();
    let org_route = snapshot.routes.find_route("/orgs/acme", "GET").unwrap();

    // 1. Key IP allowlist rejection (InvalidCredential, 401): emits "member_key" on cred and failure log.
    let mut ip_denied_ans = answer_for(&org_route.route, &["*"]);
    ip_denied_ans.key_type = Some("member_key".into());
    ip_denied_ans.allowed_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
    let p_ip = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(ip_denied_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let mut cred_ip = RequestCredential::default();
    let err = p_ip
        .decide(
            &org_route,
            IP,
            Ok(Presented::Key("plat5-mk-1-ip".into())),
            &mut cred_ip,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.rejection,
        Rejection::Unauthorized(AuthError::InvalidCredential)
    ));
    assert_eq!(cred_ip.auth_type, Some(AuthType::MemberKey));
    assert_eq!(cred_ip.key_id.as_deref(), Some(KEY_ID));

    // Same IP-rejected key on POST /access/routes propagates AuthType::MemberKey to cred.
    let mut rc_ip_cred = RequestCredential::default();
    let rc_ip_err = p_ip
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            AuthzMode::Rbac,
            None,
            &AdmitCredential::Credential("plat5-mk-1-ip".into()),
            &checks(&[("GET", "/orgs/acme")]),
            IP,
            "rc-ip",
            &mut rc_ip_cred,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rc_ip_err,
        Rejection::Unauthorized(AuthError::InvalidCredential)
    ));
    assert_eq!(rc_ip_cred.auth_type, Some(AuthType::MemberKey));
    assert_eq!(rc_ip_cred.key_id.as_deref(), Some(KEY_ID));

    // 2. UserRouteForbidden (403): member key calling /user propagates AuthType::MemberKey.
    let mut urf_ans = user_route_forbidden();
    urf_ans.key_type = Some("member_key".into());
    let p_urf = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(urf_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let mut cred_urf = RequestCredential::default();
    let err = p_urf
        .decide(
            &user_route,
            IP,
            Ok(Presented::Key("plat5-mk-1-urf".into())),
            &mut cred_urf,
        )
        .await
        .unwrap_err();
    assert!(matches!(err.rejection, Rejection::UserRouteForbidden));
    assert_eq!(cred_urf.auth_type, Some(AuthType::MemberKey));

    let mut rc_urf_cred = RequestCredential::default();
    let checked_urf = p_urf
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            AuthzMode::Rbac,
            None,
            &AdmitCredential::Credential("plat5-mk-1-urf".into()),
            &checks(&[("GET", "/user")]),
            IP,
            "rc-urf",
            &mut rc_urf_cred,
        )
        .await
        .unwrap();
    assert_eq!(checked_urf.allowed, vec![false]);
    assert_eq!(checked_urf.auth_type, AuthType::MemberKey);
    assert_eq!(rc_urf_cred.auth_type, Some(AuthType::MemberKey));

    // 3. NotAdmitted (403, e.g. allow_personal_keys: false or not in tree): propagates AuthType::UserKey.
    let mut not_admitted_ans = not_in_tree();
    not_admitted_ans.key_type = Some("user_key".into());
    let p_na = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(not_admitted_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let mut cred_na = RequestCredential::default();
    let err = p_na
        .decide(
            &org_route,
            IP,
            Ok(Presented::Key("plat5-uk-1-na".into())),
            &mut cred_na,
        )
        .await
        .unwrap_err();
    assert!(matches!(err.rejection, Rejection::NotFound));
    assert_eq!(cred_na.auth_type, Some(AuthType::UserKey));

    let mut rc_na_cred = RequestCredential::default();
    let checked_na = p_na
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            AuthzMode::Rbac,
            None,
            &AdmitCredential::Credential("plat5-uk-1-na".into()),
            &checks(&[("GET", "/orgs/acme")]),
            IP,
            "rc-na",
            &mut rc_na_cred,
        )
        .await
        .unwrap();
    assert_eq!(checked_na.allowed, vec![false]);
    assert_eq!(checked_na.auth_type, AuthType::UserKey);
    assert_eq!(rc_na_cred.auth_type, Some(AuthType::UserKey));

    // 4. Root IP allowlist rejection (NotAdmitted with root_ip_rejected: true): propagates AuthType::UserKey.
    let mut root_ip_ans = answer_for(&org_route.route, &["*"]);
    root_ip_ans.key_type = Some("user_key".into());
    root_ip_ans.root_allowed_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
    let p_rip = Pipeline::new(
        AdmitCache::new(
            Arc::new(FakeAdmit::new(Ok(root_ip_ans))),
            Duration::from_secs(60),
            Duration::from_secs(10),
        ),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
    );
    let mut cred_rip = RequestCredential::default();
    let err = p_rip
        .decide(
            &org_route,
            IP,
            Ok(Presented::Key("plat5-uk-1-rip".into())),
            &mut cred_rip,
        )
        .await
        .unwrap_err();
    assert!(matches!(err.rejection, Rejection::NotFound));
    assert_eq!(cred_rip.auth_type, Some(AuthType::UserKey));
}

#[tokio::test]
async fn explicit_authz_mode_governs_rbac_external_with_roles_and_standalone_external() {
    let snapshot = authorizer_snapshot();
    let project_read_route = find(&snapshot, "GET", "/orgs/acme/projects/web");

    let mut ans = project(&["project:read"]);
    ans.roles = vec!["admin".into()];

    let pdp = Arc::new(FakePdp::default());
    pdp.grant("project:read", "project", "01nproject");

    // 1. AuthzMode::Rbac evaluates locally and NEVER calls the PDP even if a spec is present.
    let (p_rbac, _) = pdp_pipeline(ans.clone(), pdp.clone());
    p_rbac
        .decide_with_authorizer(
            &project_read_route,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            AuthzMode::Rbac,
            snapshot.authorizer.as_ref(),
            "mode-rbac",
        )
        .await
        .unwrap();
    assert_eq!(pdp.calls(), 0);

    // 2. AuthzMode::External calls the PDP without attaching roles, even when caller has roles.
    let (p_ext, _) = pdp_pipeline(ans.clone(), pdp.clone());
    p_ext
        .decide_with_authorizer(
            &project_read_route,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            AuthzMode::External,
            snapshot.authorizer.as_ref(),
            "mode-ext",
        )
        .await
        .unwrap();
    assert_eq!(pdp.calls(), 1);
    let sent_ext = pdp.seen.lock().unwrap()[0].clone();
    assert!(!sent_ext.subject.properties.contains_key("roles"));

    // 3. AuthzMode::ExternalWithRoles attaches roles under default "roles" when roles_property is None.
    let (p_ext_roles, _) = pdp_pipeline(ans.clone(), pdp.clone());
    p_ext_roles
        .decide_with_authorizer(
            &project_read_route,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            AuthzMode::ExternalWithRoles,
            snapshot.authorizer.as_ref(),
            "mode-ext-roles",
        )
        .await
        .unwrap();
    assert_eq!(pdp.calls(), 2);
    let sent_roles = pdp.seen.lock().unwrap()[1].clone();
    assert_eq!(
        sent_roles.subject.properties.get("roles"),
        Some(&json!(["admin"]))
    );

    // 4. External modes fail closed (503 Unavailable) when authorizer spec is missing,
    // on both direct requests and POST /access/routes.
    for mode in [AuthzMode::External, AuthzMode::ExternalWithRoles] {
        let err = p_ext
            .decide_with_authorizer(
                &project_read_route,
                IP,
                Ok(jwt()),
                &mut RequestCredential::default(),
                mode,
                None,
                "mode-missing-spec",
            )
            .await
            .unwrap_err();
        assert_eq!(err.rejection, Rejection::Unavailable);

        let p_checks = pdp_pipeline_for(
            ByChain::with(&[("acme/web", ans.clone())]),
            Arc::new(MemCounter::default()),
            pdp.clone(),
        );
        let rc_err = p_checks
            .check_routes_with_authorizer(
                &snapshot.routes,
                &snapshot.default_policies,
                mode,
                None,
                &jwt_credential(),
                &checks(&[("GET", "/orgs/acme/projects/web")]),
                IP,
                "mode-missing-spec-rc",
                &mut RequestCredential::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(rc_err, Rejection::Unavailable);
    }
}

#[tokio::test]
async fn route_checks_caps_expanded_authzen_evaluations_at_max_batch_evaluations() {
    let mut feed = fixture("catalog/gateway-feed.json");
    feed["authz_mode"] = json!("external");
    feed["authorizer"] = json!({ "mode": "authzen" });
    feed["services"]["multi"] = json!({
        "url": "http://multi:3000",
        "timeouts": { "connect": "2s", "read": "30s" },
        "max_body_bytes": 1048576,
        "routes": [{
            "path": "/orgs/{organization}/projects/{project}/items/{item_id}",
            "method": "GET",
            "scope": "project",
            "upstream": "/projects/{project.id}/items/{item_id}",
            "permissions": ["item:read", "item:admin"],
            "rate_limit": [],
            "audit": false,
            "allow_deleted": false
        }]
    });
    let env_spec = crate::authorizer::AuthorizerSpec {
        url: "http://topaz:8383".into(),
        timeout: std::time::Duration::from_secs(2),
        cache_ttl: std::time::Duration::ZERO,
        negative_cache_ttl: std::time::Duration::ZERO,
        token: None,
        auth_scheme: crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: None,
        require_roles: false,
    };
    let snapshot = crate::control_plane::build_with_authorizer(feed, Some(&env_spec)).unwrap();

    let mut ans = project(&["item:read"]);
    ans.roles = vec!["viewer".into()];
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("item:read", "project", "01nproject");

    let pipeline = pdp_pipeline_for(
        ByChain::with(&[("acme/web", ans)]),
        Arc::new(MemCounter::default()),
        pdp.clone(),
    );

    // 51 checks * 2 required permissions = 102 expanded AuthZEN evaluations > MAX_BATCH_EVALUATIONS (100).
    let too_many: Vec<Check> = (0..51)
        .map(|i| Check {
            method: "GET".into(),
            path: format!("/orgs/acme/projects/web/items/{i}"),
        })
        .collect();
    let err = pipeline
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            AuthzMode::External,
            snapshot.authorizer.as_ref(),
            &jwt_credential(),
            &too_many,
            IP,
            "cap-over",
            &mut RequestCredential::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    assert!(matches!(err, Rejection::BatchLimitExceeded(_)));
    assert_eq!(
        pdp.calls(),
        0,
        "oversized batch must fail before calling PDP"
    );

    // 50 checks * 2 permissions = 100 == MAX_BATCH_EVALUATIONS -> allowed in 1 batch PDP call.
    let at_limit = &too_many[..50];
    let ok = pipeline
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            AuthzMode::External,
            snapshot.authorizer.as_ref(),
            &jwt_credential(),
            at_limit,
            IP,
            "cap-ok",
            &mut RequestCredential::default(),
        )
        .await
        .expect("100 expanded evaluations must succeed");
    assert_eq!(ok.allowed, vec![true; 50]);
    assert_eq!(pdp.batch_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn route_checks_caps_distinct_uncached_not_admitted_probes_and_counts_refusal() {
    let snapshot = catalog();
    let identity = ByChain::with(&[]);
    let (p, counter) = checks_pipeline(identity.clone(), AUTH_FAILURE);

    // 25 probes against the SAME unauthorized org share 1 negative-cache miss and succeed.
    let same_org: Vec<Check> = (0..25)
        .map(|_| Check {
            method: "GET".into(),
            path: "/orgs/same-nope".into(),
        })
        .collect();
    let res = p
        .check_routes(
            &snapshot.routes,
            &snapshot.default_policies,
            &jwt_credential(),
            &same_org,
            IP,
        )
        .await
        .expect("repeated cached NotAdmitted checks must succeed");
    assert_eq!(res.allowed, vec![false; 25]);
    assert_eq!(identity.calls.load(Ordering::SeqCst), 1);
    assert_eq!(counter.count(IP_BUCKET), 0);

    // 25 DISTINCT uncached nonexistent org probes must fail closed after MAX_UNCACHED_NOT_ADMITTED + 1
    // and count a refusal on the failed-auth IP limiter without amplifying to 25 identity calls.
    let distinct_probes: Vec<Check> = (0..25)
        .map(|i| Check {
            method: "GET".into(),
            path: format!("/orgs/probe-{i}"),
        })
        .collect();
    let calls_before = identity.calls.load(Ordering::SeqCst);
    let err = p
        .check_routes(
            &snapshot.routes,
            &snapshot.default_policies,
            &jwt_credential(),
            &distinct_probes,
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    assert!(matches!(err, Rejection::BatchLimitExceeded(_)));
    assert_eq!(
        identity.calls.load(Ordering::SeqCst) - calls_before,
        MAX_UNCACHED_NOT_ADMITTED + 1,
        "must abort immediately once uncached NotAdmitted limit is exceeded"
    );
    assert_eq!(
        counter.count(IP_BUCKET),
        1,
        "excessive uncached NotAdmitted probes must count against failed-auth IP limiter"
    );
}

#[tokio::test]
async fn user_route_permissions_gate_narrowed_credentials_and_share_cache() {
    let extra = json!({
        "notes": {
            "url": "http://notes:3000",
            "timeouts": { "connect": "2s", "read": "30s" },
            "max_body_bytes": 1048576,
            "routes": [
                {
                    "path": "/user/api/notes",
                    "method": "GET",
                    "scope": "user",
                    "upstream": "/users/{user.id}/api/notes",
                    "permissions": null,
                    "credential_permissions": ["personal:notes:read", "bot:read"],
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                },
                {
                    "path": "/user/api/notes",
                    "method": "POST",
                    "scope": "user",
                    "upstream": "/users/{user.id}/api/notes",
                    "permissions": null,
                    "credential_permissions": ["personal:notes:write"],
                    "rate_limit": [],
                    "audit": true,
                    "allow_deleted": false
                }
            ]
        }
    });
    let snapshot = snapshot_with(extra, json!({}));
    let get_notes = find(&snapshot, "GET", "/user/api/notes");
    let post_notes = find(&snapshot, "POST", "/user/api/notes");
    let get_user = find(&snapshot, "GET", "/user");

    // 1. Unscoped JWT and unrestricted user_key pass credential_permissions user routes without X-Plat5-Credential-Permissions.
    let h_jwt = harness(Ok(user()));
    let (_, fwd_jwt) = h_jwt.decide(&get_notes, Ok(jwt())).await.unwrap();
    assert_eq!(header(&fwd_jwt, USER_ID_HEADER), Some(USER));
    assert_eq!(header(&fwd_jwt, CREDENTIAL_PERMISSIONS_HEADER), None);

    let mut unrestricted_uk = user();
    unrestricted_uk.jwt_authenticated = false;
    unrestricted_uk.key_id = Some(KEY_ID.into());
    unrestricted_uk.key_type = Some("user_key".into());
    let h_uk = harness(Ok(unrestricted_uk));
    let (_, fwd_uk) = h_uk.decide(&post_notes, Ok(key())).await.unwrap();
    assert_eq!(header(&fwd_uk, USER_ID_HEADER), Some(USER));
    assert_eq!(header(&fwd_uk, CREDENTIAL_PERMISSIONS_HEADER), None);

    // 2. Narrowed user_key: allowed when credential_permissions matches, denied when it misses,
    //    UserRouteForbidden on un-permissioned GET /user — all sharing ONE admit cache entry.
    let mut narrowed_uk = user();
    narrowed_uk.jwt_authenticated = false;
    narrowed_uk.key_id = Some(KEY_ID.into());
    narrowed_uk.key_type = Some("user_key".into());
    narrowed_uk.credential_permissions = Some(vec!["bot:read".into(), "*".into()]);
    let h_narrow = harness(Ok(narrowed_uk.clone()));

    let (_, fwd_narrow) = h_narrow.decide(&get_notes, Ok(key())).await.unwrap();
    assert_eq!(fwd_narrow.path, format!("/users/{USER}/api/notes"));
    assert_eq!(header(&fwd_narrow, USER_ID_HEADER), Some(USER));
    assert_eq!(
        header(&fwd_narrow, CREDENTIAL_PERMISSIONS_HEADER),
        None,
        "custom services must never receive X-Plat5-Credential-Permissions"
    );
    assert_eq!(
        header(&fwd_narrow, ALLOWED_ROOTS_HEADER),
        None,
        "custom services must never receive X-Plat5-Allowed-Roots"
    );

    let (post_res, post_cred) = h_narrow.run(&post_notes, Ok(key())).await;
    let denied = post_res.unwrap_err();
    assert_eq!(denied, Rejection::Denied);
    assert_eq!(
        denied.body(&post_notes.route).details,
        Some(json!({ "permissions": ["personal:notes:write"] }))
    );
    assert_eq!(post_cred.user_id.as_deref(), Some(USER));
    assert_eq!(h_narrow.counter.count(IP_BUCKET), 1);

    let (unperm_res, _) = h_narrow.run(&get_user, Ok(key())).await;
    assert_eq!(unperm_res.unwrap_err(), Rejection::UserRouteForbidden);
    assert_eq!(
        h_narrow.counter.count(IP_BUCKET),
        1,
        "UserRouteForbidden on un-permissioned user route is not counted on IP limiter"
    );
    assert_eq!(
        h_narrow.calls(),
        1,
        "all three user routes must share a single admit cache entry"
    );

    // 3. Narrowed key with only ["*"] is denied ("*" is never a wildcard on credential permissions).
    let mut star_only = narrowed_uk.clone();
    star_only.credential_permissions = Some(vec!["*".into()]);
    let h_star = harness(Ok(star_only));
    assert_eq!(
        h_star.run(&get_notes, Ok(key())).await.0.unwrap_err(),
        Rejection::Denied
    );

    // 4. Scoped JWT behaves identically to a narrowed user_key.
    let mut scoped_jwt_ans = user();
    scoped_jwt_ans.credential_permissions = Some(vec!["personal:notes:read".into()]);
    let h_sjwt = harness(Ok(scoped_jwt_ans));
    assert!(h_sjwt.decide(&get_notes, Ok(jwt())).await.is_ok());
    assert_eq!(
        h_sjwt.run(&post_notes, Ok(jwt())).await.0.unwrap_err(),
        Rejection::Denied
    );
    assert_eq!(
        h_sjwt.run(&get_user, Ok(jwt())).await.0.unwrap_err(),
        Rejection::UserRouteForbidden
    );

    // 5. Service account / member key / root-pinned user_key (user_id: None) gets UserRouteForbidden
    //    even on permissioned user routes.
    let h_sa = harness(Ok(user_route_forbidden()));
    assert_eq!(
        h_sa.run(&get_notes, Ok(key())).await.0.unwrap_err(),
        Rejection::UserRouteForbidden
    );
    assert!(h_sa.counter.buckets().is_empty());

    // 6. External authorizer modes evaluate user-route permissions locally and NEVER call the PDP.
    let pdp = Arc::new(FakePdp::default());
    let env_spec = crate::authorizer::AuthorizerSpec {
        url: "http://topaz:8383".into(),
        timeout: std::time::Duration::from_secs(2),
        cache_ttl: std::time::Duration::ZERO,
        negative_cache_ttl: std::time::Duration::ZERO,
        token: None,
        auth_scheme: crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: None,
        require_roles: false,
    };
    let (p_ext, _) = pdp_pipeline(narrowed_uk.clone(), pdp.clone());
    for mode in [AuthzMode::External, AuthzMode::ExternalWithRoles] {
        p_ext
            .decide_with_authorizer(
                &get_notes,
                IP,
                Ok(key()),
                &mut RequestCredential::default(),
                mode,
                Some(&env_spec),
                "user-ext-ok",
            )
            .await
            .expect("matching narrowed user key must pass under external authz");
        let err = p_ext
            .decide_with_authorizer(
                &post_notes,
                IP,
                Ok(key()),
                &mut RequestCredential::default(),
                mode,
                Some(&env_spec),
                "user-ext-deny",
            )
            .await
            .unwrap_err();
        assert_eq!(err.rejection, Rejection::Denied);
    }
    assert_eq!(
        pdp.calls(),
        0,
        "user-scope permissions must never invoke external AuthZEN PDP"
    );

    // 7. POST /access/routes evaluates permissioned & un-permissioned user routes in one admit call.
    let identity = ByChain::with(&[("", narrowed_uk)]);
    let (p_rc, _) = checks_pipeline(identity.clone(), AUTH_FAILURE);
    let got = run_checks(
        &p_rc,
        &snapshot,
        &key_credential(),
        &[
            ("GET", "/user/api/notes"),
            ("POST", "/user/api/notes"),
            ("GET", "/user"),
        ],
    )
    .await
    .unwrap();
    assert_eq!(got, vec![true, false, false]);
    assert_eq!(identity.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rate_limit_tiers_apply_per_user_tier() {
    let extra = json!({
        "notes": {
            "url": "http://notes:3000",
            "timeouts": { "connect": "2s", "read": "30s" },
            "max_body_bytes": 1048576,
            "routes": [{
                "path": "/user/api/notes",
                "method": "GET",
                "scope": "user",
                "upstream": "/users/{user.id}/api/notes",
                "permissions": null,
                "rate_limit": ["user-api"],
                "audit": false,
                "allow_deleted": false
            }]
        }
    });
    let limits = json!({
        "user-api": {
            "requests": 1,
            "window": "10s",
            "tiers": {
                "pro": { "requests": 5, "window": "60s" }
            }
        }
    });
    let snapshot = snapshot_with(extra, limits);
    let get_notes = find(&snapshot, "GET", "/user/api/notes");

    // 1. Default user (rate_limit_tier: None) gets limit 1 / 10s.
    let h_default = harness(Ok(user()));
    let passed = h_default.run(&get_notes, Ok(jwt())).await.0.unwrap();
    assert_eq!(passed.rate_limit.unwrap().limit, 1);
    assert!(matches!(
        h_default.run(&get_notes, Ok(jwt())).await.0,
        Err(Rejection::RateLimited {
            retry_after: 10,
            ..
        })
    ));

    // 2. User with rate_limit_tier: Some("pro") gets 5 / 60s.
    let mut pro_user = user();
    pro_user.rate_limit_tier = Some("pro".into());
    let h_pro = harness(Ok(pro_user));
    let passed_pro = h_pro.run(&get_notes, Ok(jwt())).await.0.unwrap();
    let info = passed_pro.rate_limit.unwrap();
    assert_eq!(info.limit, 5);
    assert_eq!(info.remaining, 4);
}

#[tokio::test]
async fn user_route_authzen_enforces_record_level_permissions_and_route_checks() {
    let env_spec = crate::authorizer::AuthorizerSpec {
        url: "http://topaz:9393".into(),
        timeout: std::time::Duration::from_secs(2),
        cache_ttl: std::time::Duration::ZERO,
        negative_cache_ttl: std::time::Duration::ZERO,
        token: None,
        auth_scheme: crate::authorizer::DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: Some("cerbos.roles".into()),
        require_roles: true, // must NOT short-circuit user routes!
    };
    let feed = json!({
        "revision": 1,
        "authorizer": { "mode": "authzen", "roles_property": "cerbos.roles", "require_roles": true },
        "kinds": {},
        "rate_limits": {},
        "defaults": { "rate_limit": [] },
        "services": {
            "api": {
                "url": "http://api:3000",
                "timeouts": { "connect": "2s", "read": "30s" },
                "max_body_bytes": 1048576,
                "routes": [
                    {
                        "path": "/api/todos",
                        "method": "GET",
                        "scope": "user",
                        "upstream": "/api/todos",
                        "permissions": null,
                        "credential_permissions": ["todos_read"],
                        "rate_limit": [],
                        "audit": false,
                        "allow_deleted": false
                    },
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
                    },
                    {
                        "path": "/api/todos/{todo_id}",
                        "method": "DELETE",
                        "scope": "user",
                        "upstream": "/api/todos/{todo_id}",
                        "permissions": ["todos_delete"],
                        "resource": { "type": "todo", "id": "{user.id}:{todo_id}" },
                        "require_jwt": true,
                        "rate_limit": [],
                        "audit": true,
                        "allow_deleted": false
                    }
                ]
            }
        }
    });
    let snapshot = crate::control_plane::build_with_authorizer(feed, Some(&env_spec)).unwrap();
    let patch_todo = find(&snapshot, "PATCH", "/api/todos/t-42");
    let delete_todo = find(&snapshot, "DELETE", "/api/todos/t-42");

    // 1. Allowed PATCH calls PDP with subject=user:<USER>, empty properties, resource=todo:t-42, empty resource properties.
    let pdp = Arc::new(FakePdp::default());
    pdp.grant("todos_write", "todo", "t-42");
    let (pipeline, _) = pdp_pipeline(user(), pdp.clone());
    let passed = pipeline
        .decide_with_authorizer(
            &patch_todo,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "req-user-pdp-1",
        )
        .await
        .expect("user route with resource must consult PDP and ignore require_roles");
    assert!(matches!(&passed.admitted, Admitted::Caller(c) if c.user_id() == Some(USER)));
    assert_eq!(pdp.calls(), 1);
    {
        let seen = pdp.seen.lock().unwrap();
        assert_eq!(seen[0].subject.r#type, "user");
        assert_eq!(seen[0].subject.id, USER);
        assert!(seen[0].subject.properties.is_empty());
        assert!(seen[0].resource.properties.is_empty());
        assert_eq!(seen[0].resource.r#type, "todo");
        assert_eq!(seen[0].resource.id, "t-42");
        assert_eq!(seen[0].action.name, "todos_write");
    }

    // 2. Denied DELETE (PDP returns false) returns uniform Rejection::Denied with permissions details.
    let refused = pipeline
        .decide_with_authorizer(
            &delete_todo,
            IP,
            Ok(jwt()),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "req-user-pdp-2",
        )
        .await
        .unwrap_err();
    assert_eq!(refused.rejection, Rejection::Denied);
    assert_eq!(
        refused.rejection.body(&delete_todo.route).details,
        Some(json!({ "permissions": ["todos_delete"] }))
    );

    // 3. Narrowed user key missing todos_write is denied BEFORE calling the PDP.
    let mut narrowed = user();
    narrowed.jwt_authenticated = false;
    narrowed.key_type = Some("user_key".into());
    narrowed.credential_permissions = Some(vec!["todos_read".into()]);
    let pdp_narrow = Arc::new(FakePdp::default());
    pdp_narrow.grant("todos_write", "todo", "t-42");
    let (p_narrow, _) = pdp_pipeline(narrowed.clone(), pdp_narrow.clone());
    let err = p_narrow
        .decide_with_authorizer(
            &patch_todo,
            IP,
            Ok(key()),
            &mut RequestCredential::default(),
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            "req-user-narrow",
        )
        .await
        .unwrap_err();
    assert_eq!(err.rejection, Rejection::Denied);
    assert_eq!(
        pdp_narrow.calls(),
        0,
        "narrowed key missing permission must fail closed without calling PDP"
    );

    // 4. POST /access/routes batches user-scope AuthZEN resource checks alongside credential_permissions routes.
    let identity = ByChain::with(&[("", user())]);
    let pdp_rc = Arc::new(FakePdp::default());
    pdp_rc.grant("todos_write", "todo", "t-42");
    let p_rc = Pipeline::with_authorizer(
        AdmitCache::new(identity, Duration::from_secs(60), Duration::from_secs(5)),
        Arc::new(MemCounter::default()),
        AUTH_FAILURE,
        AuthorizerCache::new(pdp_rc.clone()),
    );
    let checks = vec![
        Check {
            method: "GET".into(),
            path: "/api/todos".into(),
        },
        Check {
            method: "PATCH".into(),
            path: "/api/todos/t-42".into(),
        },
        Check {
            method: "DELETE".into(),
            path: "/api/todos/t-42".into(),
        },
    ];
    let checked = p_rc
        .check_routes_with_authorizer(
            &snapshot.routes,
            &snapshot.default_policies,
            snapshot.authz_mode,
            snapshot.authorizer.as_ref(),
            &jwt_credential(),
            &checks,
            IP,
            "req-rc-user",
            &mut RequestCredential::default(),
        )
        .await
        .unwrap();
    assert_eq!(checked.allowed, vec![true, true, false]);
    assert_eq!(
        pdp_rc.batch_calls.load(Ordering::SeqCst),
        1,
        "both user resource checks must batch into one PDP call"
    );
}
