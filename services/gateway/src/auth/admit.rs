//! Identity's admit (docs/reference/api/internal.md#admit) and the gateway's cache
//! of its answers (docs/reference/gateway.md#cache).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use serde::{Deserialize, Serialize};
use std::future::Future;
use tracing::{info, warn};

use crate::auth::call::AuthCallTimer;
use crate::auth::invalidations::InvalidationTracker;
use crate::auth::AuthType;
use crate::client_ip::Cidr;
use crate::internal_http::InternalHttpClient;
use crate::metrics;
use crate::time::parse_rfc3339_utc;

const CACHE_CAPACITY: u64 = 50_000;

/// One admit call: a credential and the route's chain. An empty chain is a user route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdmitRequest {
    #[serde(flatten)]
    pub credential: AdmitCredential,
    pub chain: Vec<ChainRef>,
    pub allow_deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmitCredential {
    /// A bearer value that isn't a JWT, as presented.
    Credential(String),
    /// A verified JWT's issuer, subject, optional name, optional verified email,
    /// optional OAuth scopes, and optional policy claims (`policy_claims`).
    Idp {
        issuer: String,
        subject: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        scopes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        claims: BTreeMap<String, Vec<String>>,
    },
}

impl AdmitCredential {
    pub fn auth_type(&self) -> AuthType {
        match self {
            AdmitCredential::Credential(_) => AuthType::ApiKey,
            AdmitCredential::Idp { .. } => AuthType::Jwt,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainRef {
    pub kind: String,
    /// A slug or an id, as written in the path.
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NodeRef {
    pub kind: String,
    pub id: String,
}

/// Admit's answer. Every field is in every answer; one missing is identity failing.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AdmitAnswer {
    pub valid: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub key_id: Option<String>,
    #[serde(default)]
    pub key_type: Option<String>,
    #[serde(default)]
    pub jwt_authenticated: bool,
    pub allowed_cidrs: Vec<String>,
    pub root_allowed_cidrs: Vec<String>,
    pub nodes: Vec<NodeRef>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub member_id: Option<String>,
    #[serde(default)]
    pub member_type: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub user_id: Option<String>,
    pub permissions: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub credential_permissions: Option<Vec<String>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rate_limit_tier: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub expires_at: Option<String>,
    pub invalidation_seq: i64,
    pub config_revision: i64,
}

/// A validated [`AdmitAnswer`] with pre-parsed IP allowlists so cache hits
/// avoid re-parsing CIDRs on every request.
#[derive(Clone, Debug)]
pub struct CachedAdmit {
    pub answer: AdmitAnswer,
    allowed_cidrs: Vec<Cidr>,
    root_allowed_cidrs: Vec<Cidr>,
}

impl std::ops::Deref for CachedAdmit {
    type Target = AdmitAnswer;

    fn deref(&self) -> &Self::Target {
        &self.answer
    }
}

impl CachedAdmit {
    fn from_answer(answer: AdmitAnswer) -> Result<Self, &'static str> {
        let (allowed_cidrs, root_allowed_cidrs) = if answer.valid {
            (
                parse_cidrs(&answer.allowed_cidrs)?,
                parse_cidrs(&answer.root_allowed_cidrs)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Ok(Self {
            answer,
            allowed_cidrs,
            root_allowed_cidrs,
        })
    }

    /// Whether the client IP is permitted by the key's IP allowlist.
    /// An empty allowlist permits any IP.
    pub fn allows_ip(&self, ip: &str) -> bool {
        cidrs_allow(&self.allowed_cidrs, ip)
    }

    /// Whether the client IP is permitted by the root security policy IP
    /// allowlist. An empty allowlist permits any IP.
    pub fn allows_root_ip(&self, ip: &str) -> bool {
        cidrs_allow(&self.root_allowed_cidrs, ip)
    }
}

impl AdmitAnswer {
    /// A refusal: an invalid credential, or on a tree route no member.
    pub fn refused(&self, req: &AdmitRequest) -> bool {
        !self.valid || (!req.chain.is_empty() && self.member_id.is_none())
    }
}

fn parse_cidrs(raw: &[String]) -> Result<Vec<Cidr>, &'static str> {
    raw.iter()
        .map(|s| Cidr::parse(s).map_err(|_| "allowed_cidrs"))
        .collect()
}

fn cidrs_allow(cidrs: &[Cidr], ip: &str) -> bool {
    if cidrs.is_empty() {
        return true;
    }
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return false;
    };
    cidrs.iter().any(|c| c.contains(addr))
}

/// Identity didn't answer usably: transport, non-2xx, or a malformed body. **503**.
#[derive(Debug)]
pub struct AdmitUnavailable(pub String);

pub trait Admit: Send + Sync {
    fn admit(
        &self,
        req: &AdmitRequest,
    ) -> impl Future<Output = Result<AdmitAnswer, AdmitUnavailable>> + Send;
}

/// `POST {IDENTITY_INTERNAL_URL}/internal/admit`.
pub struct HttpAdmit {
    url: String,
    http: InternalHttpClient,
}

impl HttpAdmit {
    pub fn new(identity_internal_url: &str, http: InternalHttpClient) -> Self {
        let url = format!("{identity_internal_url}/internal/admit");
        info!(admit_url = %url, "admit client initialized");
        Self { url, http }
    }
}

impl Admit for HttpAdmit {
    async fn admit(&self, req: &AdmitRequest) -> Result<AdmitAnswer, AdmitUnavailable> {
        let timer = AuthCallTimer::start("admit");
        match self.http.post_json::<_, AdmitAnswer>(&self.url, req).await {
            Ok(answer) => {
                timer.finish(if answer.valid { "ok" } else { "invalid" });
                Ok(answer)
            }
            Err(err) => Err(AdmitUnavailable(timer.finish_transport(err, "admit"))),
        }
    }
}

#[derive(Clone)]
struct Entry {
    answer: Arc<CachedAdmit>,
    ttl: Duration,
    global_gen: u64,
    seq: i64,
    config_revision: i64,
    is_negative: bool,
}

enum ComputeErr {
    Unavailable(AdmitUnavailable),
    /// Hit a lagging identity replica whose `config_revision` is behind what we
    /// already know: return the answer to the caller without caching it.
    Uncached(Arc<CachedAdmit>),
}

/// Admit answers by credential (a key as presented, or a JWT's issuer and subject),
/// `allow_deleted` and the chain refs. Refusals live for the negative TTL. Concurrent
/// misses for one key share a single call; an identity error is never cached.
/// Positive entries are checked against [`InvalidationTracker`] epochs on every
/// lookup so revocations and role applies take effect without waiting for TTL.
pub struct AdmitCache<A> {
    admit: A,
    ttl: Duration,
    negative_ttl: Duration,
    entries: Cache<String, Entry>,
    tracker: InvalidationTracker,
}

impl<A: Admit> AdmitCache<A> {
    pub fn new(admit: A, ttl: Duration, negative_ttl: Duration) -> Self {
        Self::with_tracker(admit, ttl, negative_ttl, InvalidationTracker::new(ttl))
    }

    pub fn with_tracker(
        admit: A,
        ttl: Duration,
        negative_ttl: Duration,
        tracker: InvalidationTracker,
    ) -> Self {
        let entries = Cache::builder()
            .max_capacity(CACHE_CAPACITY)
            .expire_after(EntryExpiry)
            .build();
        Self {
            admit,
            ttl,
            negative_ttl,
            entries,
            tracker,
        }
    }

    pub fn tracker(&self) -> &InvalidationTracker {
        &self.tracker
    }

    async fn entry_is_fresh(&self, entry: &Entry, req: &AdmitRequest) -> bool {
        if entry.is_negative {
            return self.tracker.is_negative_fresh(
                &entry.answer,
                req,
                entry.global_gen,
                entry.seq,
                entry.config_revision,
            );
        }
        self.tracker
            .is_fresh(
                &entry.answer,
                entry.global_gen,
                entry.seq,
                entry.config_revision,
            )
            .await
    }

    pub async fn get(&self, req: &AdmitRequest) -> Result<Arc<CachedAdmit>, Arc<AdmitUnavailable>> {
        let key = cache_key(req);
        if let Some(entry) = self.entries.get(&key).await {
            if self.entry_is_fresh(&entry, req).await {
                metrics::record_auth_cache_hit("admit");
                return Ok(entry.answer);
            }
        }
        metrics::record_auth_cache_miss("admit");
        let computed = self
            .entries
            .entry(key)
            .and_try_compute_with(|maybe_entry| async move {
                if let Some(existing) = maybe_entry {
                    if self.entry_is_fresh(existing.value(), req).await {
                        return Ok(Op::Nop);
                    }
                }
                let stamp = self.tracker.snapshot_before_admit();
                let answer = self
                    .admit
                    .admit(req)
                    .await
                    .map_err(ComputeErr::Unavailable)?;
                let cached = CachedAdmit::from_answer(answer).map_err(|e| {
                    warn!(error_message = e, "admit answered with an invalid CIDR");
                    ComputeErr::Unavailable(AdmitUnavailable(e.to_string()))
                })?;
                let is_negative = cached.refused(req);
                if !is_negative {
                    check_admitted(&cached.answer, req).map_err(|e| {
                        warn!(error_message = e, "admit answered without a field it needs");
                        ComputeErr::Unavailable(AdmitUnavailable(e.to_string()))
                    })?;
                }
                let min_rev = self.tracker.observe_config_revision(cached.config_revision);
                if cached.valid && cached.config_revision < min_rev {
                    return Err(ComputeErr::Uncached(Arc::new(cached)));
                }
                let ttl = if is_negative {
                    self.negative_ttl
                } else if let Some(raw) = cached.expires_at.as_deref() {
                    let Some(exp) = parse_rfc3339_utc(raw) else {
                        warn!(
                            error_message = "expires_at",
                            "admit answered with an invalid expires_at"
                        );
                        return Err(ComputeErr::Unavailable(AdmitUnavailable(
                            "expires_at".to_string(),
                        )));
                    };
                    match exp.duration_since(SystemTime::now()) {
                        Ok(remaining) if !remaining.is_zero() => self.ttl.min(remaining),
                        _ => return Err(ComputeErr::Uncached(Arc::new(cached))),
                    }
                } else {
                    self.ttl
                };
                let seq = self.tracker.entry_seq(stamp, cached.invalidation_seq);
                let config_revision = cached.config_revision;
                Ok(Op::Put(Entry {
                    answer: Arc::new(cached),
                    ttl,
                    global_gen: stamp.global_gen,
                    seq,
                    config_revision,
                    is_negative,
                }))
            })
            .await;

        match computed {
            Ok(CompResult::Inserted(entry))
            | Ok(CompResult::ReplacedWith(entry))
            | Ok(CompResult::Unchanged(entry)) => Ok(entry.into_value().answer),
            Ok(CompResult::StillNone(_)) | Ok(CompResult::Removed(_)) => Err(Arc::new(
                AdmitUnavailable("cache entry removed".to_string()),
            )),
            Err(ComputeErr::Uncached(answer)) => Ok(answer),
            Err(ComputeErr::Unavailable(err)) => Err(Arc::new(err)),
        }
    }
}

/// On a tree route, an admitted answer carries a member and one node per chain
/// ref, by kind; on a user route, `user_id` is either non-empty or `None`
/// (when a service account or narrowed credential cannot call user routes).
fn check_admitted(answer: &AdmitAnswer, req: &AdmitRequest) -> Result<(), &'static str> {
    if req.chain.is_empty() {
        return match answer.user_id.as_deref() {
            None => Ok(()),
            Some(id) if !id.is_empty() => Ok(()),
            Some(_) => Err("user_id"),
        };
    }
    if answer.member_id.as_deref().is_none_or(str::is_empty) {
        return Err("member_id");
    }
    let kinds_match = answer.nodes.len() == req.chain.len()
        && answer
            .nodes
            .iter()
            .zip(&req.chain)
            .all(|(node, link)| node.kind == link.kind && !node.id.is_empty());
    if !kinds_match {
        return Err("nodes");
    }
    Ok(())
}

/// Each part is length-prefixed so no two inputs share a hash by concatenation.
pub(crate) fn hash_part(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

/// The credential as the cache keys it: a key as presented, or a JWT's issuer,
/// subject, forwarded scopes, and policy claims.
fn hash_credential(h: &mut blake3::Hasher, credential: &AdmitCredential) {
    match credential {
        AdmitCredential::Credential(key) => {
            hash_part(h, "key");
            hash_part(h, key);
        }
        AdmitCredential::Idp {
            issuer,
            subject,
            email,
            scopes,
            claims,
            ..
        } => {
            hash_part(h, "idp");
            hash_part(h, issuer);
            hash_part(h, subject);
            if let Some(email) = email {
                hash_part(h, "email");
                hash_part(h, email);
            }
            if let Some(scopes) = scopes {
                hash_part(h, "scopes");
                hash_part(h, &scopes.len().to_string());
                for scope in scopes {
                    hash_part(h, scope);
                }
            }
            if !claims.is_empty() {
                hash_part(h, "claims");
                hash_part(h, &claims.len().to_string());
                for (k, vals) in claims {
                    hash_part(h, k);
                    hash_part(h, &vals.len().to_string());
                    for v in vals {
                        hash_part(h, v);
                    }
                }
            }
        }
    }
}

/// A hash of the credential alone, as the cache keys it: one per API key, or
/// one per JWT issuer, subject, scopes, and policy claims. Never the secret itself.
pub fn credential_hash(credential: &AdmitCredential) -> String {
    let mut h = blake3::Hasher::new();
    hash_credential(&mut h, credential);
    h.finalize().to_hex().to_string()
}

/// A hash of the credential, `allow_deleted`, and the chain refs as written.
fn cache_key(req: &AdmitRequest) -> String {
    let mut h = blake3::Hasher::new();
    hash_credential(&mut h, &req.credential);
    hash_part(&mut h, if req.allow_deleted { "1" } else { "0" });
    for link in &req.chain {
        hash_part(&mut h, &link.kind);
        hash_part(&mut h, &link.reference);
    }
    h.finalize().to_hex().to_string()
}

struct EntryExpiry;

impl moka::Expiry<String, Entry> for EntryExpiry {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &Entry,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &String,
        value: &Entry,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::UNIX_EPOCH;

    /// A fake identity: answers from `answer`, counting calls and keeping the last request.
    pub struct FakeAdmit {
        pub answer: Mutex<Result<AdmitAnswer, String>>,
        pub calls: AtomicUsize,
        pub last: Mutex<Option<AdmitRequest>>,
        pub delay: Duration,
    }

    impl FakeAdmit {
        pub fn new(answer: Result<AdmitAnswer, String>) -> Self {
            Self {
                answer: Mutex::new(answer),
                calls: AtomicUsize::new(0),
                last: Mutex::new(None),
                delay: Duration::ZERO,
            }
        }
    }

    impl Admit for Arc<FakeAdmit> {
        async fn admit(&self, req: &AdmitRequest) -> Result<AdmitAnswer, AdmitUnavailable> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last.lock().unwrap() = Some(req.clone());
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.answer
                .lock()
                .unwrap()
                .clone()
                .map_err(AdmitUnavailable)
        }
    }

    pub const MEMBER: &str = "01jby0000000000000000member";
    pub const USER: &str = "01jbu00000000000000000user";
    pub const KEY_ID: &str = "01jbz000000000000000000key";

    /// A member on a tree route, admitted by a key.
    pub fn admitted(nodes: &[(&str, &str)], permissions: &[&str]) -> AdmitAnswer {
        AdmitAnswer {
            valid: true,
            key_id: Some(KEY_ID.into()),
            key_type: None,
            jwt_authenticated: false,
            allowed_cidrs: vec![],
            root_allowed_cidrs: vec![],
            nodes: nodes
                .iter()
                .map(|(kind, id)| NodeRef {
                    kind: kind.to_string(),
                    id: id.to_string(),
                })
                .collect(),
            member_id: Some(MEMBER.into()),
            member_type: Some("user".into()),
            user_id: None,
            permissions: permissions.iter().map(|p| p.to_string()).collect(),
            roles: vec![],
            credential_permissions: None,
            rate_limit_tier: None,
            expires_at: None,
            invalidation_seq: 0,
            config_revision: 0,
        }
    }

    /// A user on a user route.
    pub fn user() -> AdmitAnswer {
        AdmitAnswer {
            valid: true,
            key_id: None,
            key_type: None,
            jwt_authenticated: true,
            allowed_cidrs: vec![],
            root_allowed_cidrs: vec![],
            nodes: vec![],
            member_id: None,
            member_type: None,
            user_id: Some(USER.into()),
            permissions: vec![],
            roles: vec![],
            credential_permissions: None,
            rate_limit_tier: None,
            expires_at: None,
            invalidation_seq: 0,
            config_revision: 0,
        }
    }

    /// A credential that cannot call user routes (service account, member key, narrowed personal key, or scoped JWT).
    pub fn user_route_forbidden() -> AdmitAnswer {
        AdmitAnswer {
            valid: true,
            key_id: Some(KEY_ID.into()),
            key_type: Some("member_key".into()),
            jwt_authenticated: false,
            allowed_cidrs: vec![],
            root_allowed_cidrs: vec![],
            nodes: vec![],
            member_id: None,
            member_type: None,
            user_id: None,
            permissions: vec![],
            roles: vec![],
            credential_permissions: None,
            rate_limit_tier: None,
            expires_at: None,
            invalidation_seq: 0,
            config_revision: 0,
        }
    }

    /// A missing node, or a caller outside the tree.
    pub fn not_in_tree() -> AdmitAnswer {
        AdmitAnswer {
            valid: true,
            key_id: Some(KEY_ID.into()),
            key_type: None,
            jwt_authenticated: false,
            allowed_cidrs: vec![],
            root_allowed_cidrs: vec![],
            nodes: vec![],
            member_id: None,
            member_type: None,
            user_id: None,
            permissions: vec![],
            roles: vec![],
            credential_permissions: None,
            rate_limit_tier: None,
            expires_at: None,
            invalidation_seq: 0,
            config_revision: 0,
        }
    }

    pub fn invalid() -> AdmitAnswer {
        AdmitAnswer {
            valid: false,
            key_id: None,
            key_type: None,
            jwt_authenticated: false,
            allowed_cidrs: vec![],
            root_allowed_cidrs: vec![],
            nodes: vec![],
            member_id: None,
            member_type: None,
            user_id: None,
            permissions: vec![],
            roles: vec![],
            credential_permissions: None,
            rate_limit_tier: None,
            expires_at: None,
            invalidation_seq: 0,
            config_revision: 0,
        }
    }

    fn request(
        credential: AdmitCredential,
        refs: &[(&str, &str)],
        allow_deleted: bool,
    ) -> AdmitRequest {
        AdmitRequest {
            credential,
            chain: refs
                .iter()
                .map(|(kind, r)| ChainRef {
                    kind: kind.to_string(),
                    reference: r.to_string(),
                })
                .collect(),
            allow_deleted,
        }
    }

    fn key(k: &str) -> AdmitCredential {
        AdmitCredential::Credential(k.into())
    }

    fn idp(subject: &str, name: Option<&str>) -> AdmitCredential {
        AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: subject.into(),
            name: name.map(str::to_string),
            email: None,
            scopes: None,
            claims: BTreeMap::new(),
        }
    }

    #[test]
    fn wire_shapes() {
        let r = request(
            key("k"),
            &[("organization", "acme"), ("project", "web")],
            true,
        );
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::json!({
                "credential": "k",
                "chain": [{ "kind": "organization", "ref": "acme" }, { "kind": "project", "ref": "web" }],
                "allow_deleted": true
            })
        );
        let jwt = request(idp("s", Some("Dana")), &[], false);
        assert_eq!(
            serde_json::to_value(&jwt).unwrap(),
            serde_json::json!({
                "idp": { "issuer": "https://auth", "subject": "s", "name": "Dana" },
                "chain": [],
                "allow_deleted": false
            })
        );
    }

    #[test]
    fn every_answer_field_is_required() {
        let full = serde_json::json!({
            "valid": true, "key_id": null, "allowed_cidrs": [],
            "root_allowed_cidrs": [], "nodes": [],
            "member_id": null, "user_id": "01u", "permissions": [],
            "credential_permissions": null,
            "rate_limit_tier": null, "expires_at": null,
            "invalidation_seq": 0, "config_revision": 1
        });
        assert!(serde_json::from_value::<AdmitAnswer>(full.clone()).is_ok());
        for field in [
            "valid",
            "key_id",
            "allowed_cidrs",
            "root_allowed_cidrs",
            "nodes",
            "member_id",
            "user_id",
            "permissions",
            "credential_permissions",
            "rate_limit_tier",
            "expires_at",
            "invalidation_seq",
            "config_revision",
        ] {
            let mut v = full.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<AdmitAnswer>(v).is_err(), "{field}");
        }
    }

    #[test]
    fn key_covers_credential_allow_deleted_and_refs() {
        let base = request(
            key("secret"),
            &[("organization", "acme"), ("project", "web")],
            false,
        );
        let k = cache_key(&base);
        assert_eq!(k, cache_key(&base.clone()));
        assert_ne!(
            k,
            cache_key(&AdmitRequest {
                credential: key("other"),
                ..base.clone()
            })
        );
        let mut other = base.clone();
        other.allow_deleted = true;
        assert_ne!(
            k,
            cache_key(&other),
            "the restore route must not share a read's entry"
        );
        let by_id = request(
            key("secret"),
            &[("organization", "01jbw"), ("project", "web")],
            false,
        );
        assert_ne!(k, cache_key(&by_id));
        // Parts can't run into each other.
        let a = request(key("s"), &[("organization", "ab"), ("project", "c")], false);
        let b = request(key("s"), &[("organization", "a"), ("project", "bc")], false);
        assert_ne!(cache_key(&a), cache_key(&b));
    }

    #[test]
    fn a_jwt_is_keyed_by_issuer_and_subject() {
        // A refreshed token, or a changed name, is the same entry.
        assert_eq!(
            cache_key(&request(idp("s", Some("Dana")), &[], false)),
            cache_key(&request(idp("s", None), &[], false))
        );
        assert_ne!(
            cache_key(&request(idp("s", None), &[], false)),
            cache_key(&request(idp("t", None), &[], false))
        );
        // A key that happens to spell a subject is another entry.
        assert_ne!(
            cache_key(&request(idp("s", None), &[], false)),
            cache_key(&request(key("s"), &[], false))
        );
        // Different forwarded scopes must not share a cache entry.
        let scoped_a = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: None,
            scopes: Some(vec!["project:read".into()]),
            claims: BTreeMap::new(),
        };
        let scoped_b = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: None,
            scopes: Some(vec!["project:write".into()]),
            claims: BTreeMap::new(),
        };
        let scoped_empty = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: None,
            scopes: Some(vec![]),
            claims: BTreeMap::new(),
        };
        assert_ne!(
            cache_key(&request(idp("s", None), &[], false)),
            cache_key(&request(scoped_a.clone(), &[], false))
        );
        assert_ne!(
            cache_key(&request(scoped_a, &[], false)),
            cache_key(&request(scoped_b, &[], false))
        );
        assert_ne!(
            cache_key(&request(idp("s", None), &[], false)),
            cache_key(&request(scoped_empty, &[], false))
        );
        // Different verified emails must not share a cache entry so email sync lands promptly.
        let with_email = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: Some("dana@example.com".into()),
            scopes: None,
            claims: BTreeMap::new(),
        };
        assert_ne!(
            cache_key(&request(idp("s", None), &[], false)),
            cache_key(&request(with_email, &[], false))
        );
        // Different policy claims must not share a cache entry.
        let mfa = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: None,
            scopes: None,
            claims: BTreeMap::from([("amr".into(), vec!["mfa".into()])]),
        };
        let pwd = AdmitCredential::Idp {
            issuer: "https://auth".into(),
            subject: "s".into(),
            name: None,
            email: None,
            scopes: None,
            claims: BTreeMap::from([("amr".into(), vec!["pwd".into()])]),
        };
        assert_ne!(
            cache_key(&request(mfa, &[], false)),
            cache_key(&request(pwd, &[], false))
        );
    }

    #[test]
    fn parse_rfc3339_utc_handles_z_fractions_and_offsets() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T12:30:45.5Z"),
            Some(UNIX_EPOCH + Duration::new(1_709_209_845, 500_000_000))
        );
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T14:30:45+02:00"),
            Some(UNIX_EPOCH + Duration::from_secs(1_709_209_845))
        );
        // Non-leap year Feb 29 and garbage timestamps are rejected.
        assert!(parse_rfc3339_utc("2023-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_utc("not-a-timestamp").is_none());
        assert!(parse_rfc3339_utc("2026-01-01T00:00:00").is_none());
    }

    #[tokio::test]
    async fn expires_at_clamps_ttl_and_rejects_bad_timestamp() {
        let req = request(key("k"), &[("organization", "acme")], false);

        // Already-expired answer is returned uncached (every call hits identity).
        let mut expired = admitted(&[("organization", "01o")], &["*"]);
        expired.expires_at = Some("2000-01-01T00:00:00Z".into());
        let (c, fake) = cache(Ok(expired));
        assert!(c.get(&req).await.is_ok());
        assert!(c.get(&req).await.is_ok());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        // Unparseable expires_at is rejected (503) and not cached.
        let mut bad = admitted(&[("organization", "01o")], &["*"]);
        bad.expires_at = Some("tomorrow".into());
        let (c, fake) = cache(Ok(bad));
        assert!(c.get(&req).await.is_err());
        assert!(c.get(&req).await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        // Far-future expires_at is cached cleanly.
        let mut future = admitted(&[("organization", "01o")], &["*"]);
        future.expires_at = Some("2099-01-01T00:00:00Z".into());
        let (c, fake) = cache(Ok(future));
        assert!(c.get(&req).await.is_ok());
        assert!(c.get(&req).await.is_ok());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    fn cache(answer: Result<AdmitAnswer, String>) -> (AdmitCache<Arc<FakeAdmit>>, Arc<FakeAdmit>) {
        let fake = Arc::new(FakeAdmit::new(answer));
        (
            AdmitCache::new(
                fake.clone(),
                Duration::from_secs(300),
                Duration::from_secs(10),
            ),
            fake,
        )
    }

    #[tokio::test]
    async fn caches_answers_and_refusals() {
        let req = request(key("k"), &[("organization", "acme")], false);
        for answer in [
            admitted(&[("organization", "01o")], &["*"]),
            not_in_tree(),
            invalid(),
        ] {
            let (c, fake) = cache(Ok(answer.clone()));
            assert_eq!(c.get(&req).await.unwrap().answer, answer);
            assert_eq!(c.get(&req).await.unwrap().answer, answer);
            assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_refusal_lives_for_the_negative_ttl() {
        let req = request(key("k"), &[("organization", "acme")], false);
        let fake = Arc::new(FakeAdmit::new(Ok(not_in_tree())));
        let c = AdmitCache::new(fake.clone(), Duration::from_secs(300), Duration::ZERO);
        c.get(&req).await.unwrap();
        c.entries.run_pending_tasks().await;
        c.get(&req).await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        // The same answer to a user route is no refusal: the person has no member there.
        let user_req = request(key("k"), &[], false);
        let fake = Arc::new(FakeAdmit::new(Ok(user())));
        let c = AdmitCache::new(fake.clone(), Duration::from_secs(300), Duration::ZERO);
        c.get(&user_req).await.unwrap();
        c.entries.run_pending_tasks().await;
        c.get(&user_req).await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn never_caches_identity_errors() {
        let req = request(key("k"), &[("organization", "acme")], false);
        let (c, fake) = cache(Err("down".into()));
        assert!(c.get(&req).await.is_err());
        assert!(c.get(&req).await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_admitted_answer_missing_a_field_is_an_error() {
        let req = request(
            key("k"),
            &[("organization", "acme"), ("project", "web")],
            false,
        );
        for bad in [
            admitted(&[("organization", "01o")], &[]),
            admitted(&[("organization", "01o"), ("folder", "01f")], &[]),
            AdmitAnswer {
                member_id: Some("".into()),
                ..admitted(&[("organization", "01o"), ("project", "01p")], &[])
            },
        ] {
            let (c, _) = cache(Ok(bad.clone()));
            assert!(c.get(&req).await.is_err(), "{bad:?}");
        }
        let user_req = request(key("k"), &[], false);
        let (c, _) = cache(Ok(AdmitAnswer {
            user_id: Some("".into()),
            ..user()
        }));
        assert!(c.get(&user_req).await.is_err());
        // A credential without user_id (service account, narrowed key, scoped JWT) is valid
        // at admit and refused with 403 on user routes, not 503.
        let (c, _) = cache(Ok(user_route_forbidden()));
        assert!(c.get(&user_req).await.is_ok());
        let scoped_jwt_req = request(
            AdmitCredential::Idp {
                issuer: "https://auth".into(),
                subject: "s".into(),
                name: None,
                email: None,
                scopes: Some(vec!["project:read".into()]),
                claims: BTreeMap::new(),
            },
            &[],
            false,
        );
        let (c, _) = cache(Ok(AdmitAnswer {
            user_id: None,
            ..user()
        }));
        assert!(c.get(&scoped_jwt_req).await.is_ok());

        // A valid answer with an unparseable CIDR is rejected (503) and not cached.
        let (c, fake) = cache(Ok(AdmitAnswer {
            allowed_cidrs: vec!["not-a-cidr".into()],
            ..admitted(&[("organization", "01o"), ("project", "01p")], &[])
        }));
        assert!(c.get(&req).await.is_err());
        assert!(c.get(&req).await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn allows_ip_matches_cidrs_and_fails_closed() {
        let mut ans = admitted(&[("organization", "01o")], &[]);
        let cached = CachedAdmit::from_answer(ans.clone()).unwrap();
        assert!(cached.allows_ip("203.0.113.7"));
        assert!(cached.allows_ip("not-an-ip"));

        ans.allowed_cidrs = vec!["203.0.113.0/24".into(), "2001:db8::1/128".into()];
        let cached = CachedAdmit::from_answer(ans).unwrap();
        assert!(cached.allows_ip("203.0.113.7"));
        assert!(cached.allows_ip("::ffff:203.0.113.99"));
        assert!(cached.allows_ip("2001:db8::1"));
        assert!(!cached.allows_ip("198.51.100.1"));
        assert!(!cached.allows_ip("2001:db8::2"));
        assert!(!cached.allows_ip("not-an-ip"));
    }

    #[tokio::test]
    async fn concurrent_misses_share_one_call() {
        let req = request(key("k"), &[("organization", "acme")], false);
        let fake = Arc::new(FakeAdmit {
            delay: Duration::from_millis(50),
            ..FakeAdmit::new(Ok(admitted(&[("organization", "01o")], &[])))
        });
        let c = Arc::new(AdmitCache::new(
            fake.clone(),
            Duration::from_secs(300),
            Duration::from_secs(10),
        ));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (c, req) = (c.clone(), req.clone());
            tasks.push(tokio::spawn(async move { c.get(&req).await.is_ok() }));
        }
        for t in tasks {
            assert!(t.await.unwrap());
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn invalidation_forces_re_admit_and_handles_in_flight_race_and_lagging_replica() {
        use crate::auth::invalidations::{FeedPage, InvalidationEvent};

        let req = request(key("k"), &[("organization", "acme")], false);
        let initial_ans = AdmitAnswer {
            invalidation_seq: 10,
            config_revision: 5,
            ..admitted(&[("organization", "01o")], &["project:write"])
        };
        let fake = Arc::new(FakeAdmit::new(Ok(initial_ans)));
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        tracker
            .apply_page(
                FeedPage {
                    head: 10,
                    config_revision: 5,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;
        let c = Arc::new(AdmitCache::with_tracker(
            fake.clone(),
            Duration::from_secs(300),
            Duration::from_secs(10),
            tracker.clone(),
        ));

        // 1. Cached hit stays at 1 call.
        assert_eq!(
            c.get(&req).await.unwrap().permissions,
            vec!["project:write"]
        );
        assert_eq!(
            c.get(&req).await.unwrap().permissions,
            vec!["project:write"]
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

        // 2. Member invalidation at seq 11 forces immediate re-admit.
        *fake.answer.lock().unwrap() = Ok(AdmitAnswer {
            invalidation_seq: 11,
            config_revision: 5,
            ..admitted(&[("organization", "01o")], &["project:read"])
        });
        tracker
            .apply_page(
                FeedPage {
                    head: 11,
                    config_revision: 5,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: 11,
                        scope: "member".into(),
                        target: MEMBER.into(),
                    }],
                },
                false,
            )
            .await;
        assert_eq!(c.get(&req).await.unwrap().permissions, vec!["project:read"]);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        // 3. In-flight race: invalidation arrives while slow admit is in flight.
        let slow_fake = Arc::new(FakeAdmit {
            delay: Duration::from_millis(60),
            ..FakeAdmit::new(Ok(AdmitAnswer {
                invalidation_seq: 11,
                config_revision: 5,
                ..admitted(&[("organization", "01o")], &["admin"])
            }))
        });
        let slow_cache = Arc::new(AdmitCache::with_tracker(
            slow_fake.clone(),
            Duration::from_secs(300),
            Duration::from_secs(10),
            tracker.clone(),
        ));
        let task = {
            let slow_cache = slow_cache.clone();
            let req = req.clone();
            tokio::spawn(async move { slow_cache.get(&req).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(15)).await;
        tracker
            .apply_page(
                FeedPage {
                    head: 12,
                    config_revision: 5,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: 12,
                        scope: "member".into(),
                        target: MEMBER.into(),
                    }],
                },
                false,
            )
            .await;
        let _ = task.await.unwrap();
        // Next request MUST re-admit because entry was stamped with seq 11 < 12.
        *slow_fake.answer.lock().unwrap() = Ok(AdmitAnswer {
            invalidation_seq: 12,
            config_revision: 5,
            ..admitted(&[("organization", "01o")], &[])
        });
        assert!(slow_cache.get(&req).await.unwrap().permissions.is_empty());
        assert_eq!(slow_fake.calls.load(Ordering::SeqCst), 2);

        // 4. Lagging identity replica (config_revision 5 < known 6) is returned uncached.
        tracker
            .apply_page(
                FeedPage {
                    head: 12,
                    config_revision: 6,
                    reset: false,
                    events: vec![],
                },
                false,
            )
            .await;
        *fake.answer.lock().unwrap() = Ok(AdmitAnswer {
            invalidation_seq: 12,
            config_revision: 5,
            ..admitted(&[("organization", "01o")], &["stale"])
        });
        assert_eq!(c.get(&req).await.unwrap().permissions, vec!["stale"]);
        // Not cached, so a second call hits identity again.
        assert_eq!(c.get(&req).await.unwrap().permissions, vec!["stale"]);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn negative_entries_invalidate_on_events_while_unknown_keys_stay_cached() {
        use crate::auth::invalidations::{FeedPage, InvalidationEvent};

        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        tracker
            .apply_page(
                FeedPage {
                    head: 20,
                    config_revision: 5,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;

        // 1. Authenticated refusal on a tree route (e.g. before invite redeem or while suspended).
        let jwt_tree_req = request(idp("bob", None), &[("organization", "acme")], false);
        let refused = AdmitAnswer {
            key_id: None,
            invalidation_seq: 20,
            config_revision: 5,
            ..not_in_tree()
        };
        let fake = Arc::new(FakeAdmit::new(Ok(refused)));
        let c = AdmitCache::with_tracker(
            fake.clone(),
            Duration::from_secs(300),
            Duration::from_secs(60),
            tracker.clone(),
        );
        assert!(c.get(&jwt_tree_req).await.unwrap().member_id.is_none());
        // Still cached while no invalidations arrive.
        assert!(c.get(&jwt_tree_req).await.unwrap().member_id.is_none());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

        // Invite redeem / member reactivation emits an invalidation event -> immediate re-admit.
        *fake.answer.lock().unwrap() = Ok(AdmitAnswer {
            key_id: None,
            invalidation_seq: 21,
            config_revision: 5,
            ..admitted(&[("organization", "01o")], &["organization:read"])
        });
        tracker
            .apply_page(
                FeedPage {
                    head: 21,
                    config_revision: 5,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: 21,
                        scope: "user".into(),
                        target: USER.into(),
                    }],
                },
                false,
            )
            .await;
        assert_eq!(
            c.get(&jwt_tree_req).await.unwrap().member_id.as_deref(),
            Some(MEMBER)
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        // 2. Invalid API key (valid: false) stays negatively cached across unrelated events.
        let bad_key_req = request(key("bad-key"), &[("organization", "acme")], false);
        let bad_fake = Arc::new(FakeAdmit::new(Ok(invalid())));
        let bad_cache = AdmitCache::with_tracker(
            bad_fake.clone(),
            Duration::from_secs(300),
            Duration::from_secs(60),
            tracker.clone(),
        );
        assert!(!bad_cache.get(&bad_key_req).await.unwrap().valid);
        tracker
            .apply_page(
                FeedPage {
                    head: 22,
                    config_revision: 5,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: 22,
                        scope: "member".into(),
                        target: MEMBER.into(),
                    }],
                },
                false,
            )
            .await;
        assert!(!bad_cache.get(&bad_key_req).await.unwrap().valid);
        assert_eq!(bad_fake.calls.load(Ordering::SeqCst), 1);
    }
}
