//! Cross-language golden conformance suite reading `../../testdata/conformance/*.json`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use http::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::auth::admit::{Admit, AdmitAnswer, AdmitCache, AdmitRequest, AdmitUnavailable, NodeRef};
use crate::auth::Presented;
use crate::authorizer::{
    Authorizer, AuthorizerCache, AuthorizerSpec, AuthorizerUnavailable, AuthzMode, AuthzenAction,
    AuthzenRequest, AuthzenResource, AuthzenSubject, BatchSemantic, HttpAuthorizer,
    DEFAULT_AUTHORIZER_AUTH_SCHEME,
};
use crate::client_ip::TrustedProxies;
use crate::config::parse_idp_config;
use crate::gateway::signing::{
    canonical_payload, content_digest, validate_kid, UpstreamSigner, SIGNATURE_VERSION,
};
use crate::kinds::Kinds;
use crate::net::PeerResolver;
use crate::pipeline::{Counter, Limit, Pipeline, RequestCredential};
use crate::rate_limit::{Bucket, RateLimitInfo, Unavailable, Verdict};
use crate::route_map::{
    canonicalize_path, BadParam, PolicyDoc, RouteMap, Scope, ServiceDoc, Upstream, Values,
    DEFAULT_PERMISSION_SEPARATOR,
};

fn conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("conformance")
}

fn load_fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = conformance_dir().join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse fixture {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// 1. X-Plat5-Signature v2 (signing_v2.json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SigningFixture {
    keys: BTreeMap<String, KeySpec>,
    content_digests: Vec<DigestCase>,
    valid_cases: Vec<ValidSignCase>,
    invalid_cases: Vec<InvalidSignCase>,
}

#[derive(Deserialize)]
struct KeySpec {
    plane: String,
    seed_b64url: String,
    public_key_b64url: String,
    kid: String,
    default_kid: String,
}

#[derive(Deserialize)]
struct BodyRepeat {
    byte: String,
    count: usize,
}

#[derive(Deserialize)]
struct DigestCase {
    name: String,
    #[serde(default)]
    body_utf8: String,
    #[serde(default)]
    body_repeat: Option<BodyRepeat>,
    expected: String,
}

#[derive(Deserialize)]
struct HeaderPair {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct ValidSignCase {
    name: String,
    key: String,
    #[serde(default)]
    use_default_kid: bool,
    plane: String,
    timestamp: u64,
    authority: String,
    method: String,
    path_and_query: String,
    request_id: String,
    #[serde(default)]
    body_utf8: String,
    #[serde(default)]
    body_repeat: Option<BodyRepeat>,
    include_content_digest: bool,
    headers: Vec<HeaderPair>,
    #[serde(default)]
    ignored_canonical_headers: Vec<HeaderPair>,
    expected_content_digest: String,
    expected_canonical_payload: String,
    expected_signature: String,
}

#[derive(Deserialize)]
struct InvalidSignCase {
    name: String,
    expected_error: String,
    customer_keys: Vec<String>,
    authority: String,
    method: String,
    path_and_query: String,
    request_id: String,
    #[serde(default)]
    body_utf8: String,
    #[serde(default)]
    body_repeat: Option<BodyRepeat>,
    signature_headers: Vec<String>,
    content_digest_headers: Vec<String>,
    headers: Vec<HeaderPair>,
}

fn resolve_body(utf8: &str, rep: &Option<BodyRepeat>) -> Vec<u8> {
    if let Some(r) = rep {
        let b = r.byte.as_bytes();
        assert_eq!(b.len(), 1, "body_repeat.byte must be a single byte");
        vec![b[0]; r.count]
    } else {
        utf8.as_bytes().to_vec()
    }
}

fn decode_verifying_key(pub_b64url: &str) -> VerifyingKey {
    let bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(pub_b64url)
        .expect("valid base64url pubkey")
        .try_into()
        .expect("32-byte pubkey");
    VerifyingKey::from_bytes(&bytes).expect("valid ed25519 verifying key")
}

fn parse_v2_signature_header(raw: &str) -> Result<(&str, &str, u64, [u8; 64]), &'static str> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 5 || parts[0] != SIGNATURE_VERSION {
        return Err("invalid version or field count");
    }
    let plane = parts[1].strip_prefix("plane=").ok_or("missing plane")?;
    if plane != "customer" && plane != "operator" {
        return Err("invalid plane");
    }
    let kid = parts[2].strip_prefix("kid=").ok_or("missing kid")?;
    validate_kid(kid).map_err(|_| "invalid kid")?;
    let t_str = parts[3].strip_prefix("t=").ok_or("missing t")?;
    if t_str.is_empty()
        || !t_str.bytes().all(|b| b.is_ascii_digit())
        || (t_str.len() > 1 && t_str.starts_with('0'))
    {
        return Err("non-canonical timestamp");
    }
    let ts: u64 = t_str.parse().map_err(|_| "timestamp overflow")?;
    let sig_b64 = parts[4].strip_prefix("sig=").ok_or("missing sig")?;
    if sig_b64.len() != 86 {
        return Err("invalid signature length");
    }
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "non-canonical or invalid base64url signature")?
        .try_into()
        .map_err(|_| "invalid signature byte length")?;
    if URL_SAFE_NO_PAD.encode(sig_bytes) != sig_b64 {
        return Err("non-canonical base64url encoding");
    }
    Ok((plane, kid, ts, sig_bytes))
}

#[test]
fn conformance_signing_v2() {
    let fx: SigningFixture = load_fixture("signing_v2.json");

    // 1. Default KID derivation for all keys.
    for (name, ks) in &fx.keys {
        let signer = UpstreamSigner::from_seed_b64url(&ks.seed_b64url, None)
            .unwrap_or_else(|e| panic!("key {name}: {e}"));
        assert_eq!(signer.kid(), ks.default_kid, "key {name} default kid");
    }

    // 2. RFC 9530 Content-Digest vectors (empty, small, 64 KiB, >64 KiB).
    for tc in &fx.content_digests {
        let body = resolve_body(&tc.body_utf8, &tc.body_repeat);
        assert_eq!(content_digest(&body), tc.expected, "digest {}", tc.name);
    }

    // 3. Valid signing & canonical payload cases across customer & operator planes.
    for tc in &fx.valid_cases {
        let ks = &fx.keys[&tc.key];
        assert_eq!(ks.plane, tc.plane, "{}: key plane mismatch", tc.name);
        let body = resolve_body(&tc.body_utf8, &tc.body_repeat);
        let digest = if tc.include_content_digest {
            content_digest(&body)
        } else {
            String::new()
        };
        assert_eq!(
            digest, tc.expected_content_digest,
            "{}: content digest",
            tc.name
        );

        let all_headers: Vec<(&str, &str)> = tc
            .headers
            .iter()
            .chain(tc.ignored_canonical_headers.iter())
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect();

        let payload = canonical_payload(
            &tc.plane,
            &ks.kid,
            tc.timestamp,
            &tc.authority,
            &tc.method,
            &tc.path_and_query,
            &tc.request_id,
            &digest,
            all_headers.iter().copied(),
        );
        assert_eq!(
            payload, tc.expected_canonical_payload,
            "{}: canonical payload",
            tc.name
        );

        if tc.plane == "customer" {
            let kid_opt = (!tc.use_default_kid).then_some(ks.kid.as_str());
            let signer = UpstreamSigner::from_seed_b64url(&ks.seed_b64url, kid_opt)
                .unwrap_or_else(|e| panic!("{}: signer init failed: {e}", tc.name));
            assert_eq!(signer.kid(), ks.kid, "{}: signer kid", tc.name);
            let sig_hdr = signer.sign(
                &tc.authority,
                &tc.method,
                &tc.path_and_query,
                &tc.request_id,
                &digest,
                all_headers.iter().copied(),
                tc.timestamp,
            );
            assert_eq!(sig_hdr, tc.expected_signature, "{}: signature", tc.name);
        }

        // Verify the golden Ed25519 signature for both customer and operator planes.
        let sig_b64 = tc
            .expected_signature
            .split(',')
            .find_map(|p| p.strip_prefix("sig="))
            .expect("sig= part");
        let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .expect("sig b64")
            .try_into()
            .expect("64-byte sig");
        let sig = Signature::from_bytes(&sig_bytes);
        let vk = decode_verifying_key(&ks.public_key_b64url);
        vk.verify(payload.as_bytes(), &sig)
            .unwrap_or_else(|e| panic!("{}: Ed25519 verify failed: {e}", tc.name));
    }

    // 4. Verify malformed/tampered/digest/missing-digest invalid cases fail strict checks.
    for tc in &fx.invalid_cases {
        if tc.expected_error == "INVALID_SIGNATURE" && tc.signature_headers.len() == 1 {
            let sig_hdr = &tc.signature_headers[0];
            if let Ok((plane, kid, ts, sig_bytes)) = parse_v2_signature_header(sig_hdr) {
                let digest = tc
                    .content_digest_headers
                    .first()
                    .map(String::as_str)
                    .unwrap_or("");
                let hdrs: Vec<(&str, &str)> = tc
                    .headers
                    .iter()
                    .map(|h| (h.name.as_str(), h.value.as_str()))
                    .collect();
                let payload = canonical_payload(
                    plane,
                    kid,
                    ts,
                    &tc.authority,
                    &tc.method,
                    &tc.path_and_query,
                    &tc.request_id,
                    digest,
                    hdrs,
                );
                let sig = Signature::from_bytes(&sig_bytes);
                let ks = &fx.keys[&tc.customer_keys[0]];
                let vk = decode_verifying_key(&ks.public_key_b64url);
                assert!(
                    vk.verify(payload.as_bytes(), &sig).is_err(),
                    "{}: tampered request must not verify",
                    tc.name
                );
            }
        } else if tc.expected_error == "DIGEST_MISMATCH" {
            let body = resolve_body(&tc.body_utf8, &tc.body_repeat);
            assert_ne!(
                content_digest(&body),
                tc.content_digest_headers[0],
                "{}: mismatched digest must differ from computed Content-Digest",
                tc.name
            );
        } else if tc.expected_error == "MISSING_DIGEST" {
            let body = resolve_body(&tc.body_utf8, &tc.body_repeat);
            assert!(
                tc.content_digest_headers.is_empty() && body.len() <= 64 * 1024,
                "{}: missing digest case must have empty digest header and body <= 64 KiB",
                tc.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 2. IDP_CONFIG_FILE validation & normalization parity (idp_config.json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IdpConformanceFixture {
    valid_cases: Vec<IdpValidCase>,
    invalid_cases: Vec<IdpInvalidCase>,
}

#[derive(Deserialize)]
struct IdpValidCase {
    name: String,
    input: Value,
    expected: Vec<IdpExpectedIssuer>,
}

#[derive(Deserialize)]
struct IdpExpectedIssuer {
    name: String,
    issuer: String,
    jwks_uri: Option<String>,
    audiences: Vec<String>,
    effective_subject_claim: String,
    effective_email_claim: String,
    effective_email_verified_claim: String,
    effective_name_claims: Vec<String>,
    trust_email_claim: bool,
    allowed_typ: Option<Vec<String>>,
    policy_claims: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct IdpInvalidCase {
    name: String,
    reason: String,
    input: Value,
}

#[test]
fn conformance_idp_config() {
    let fx: IdpConformanceFixture = load_fixture("idp_config.json");

    for tc in &fx.valid_cases {
        let raw = serde_json::to_string(&tc.input).expect("serialize input");
        let issuers =
            parse_idp_config(&raw).unwrap_or_else(|e| panic!("valid case {} failed: {e}", tc.name));
        assert_eq!(
            issuers.len(),
            tc.expected.len(),
            "{}: issuer count",
            tc.name
        );
        for (got, want) in issuers.iter().zip(&tc.expected) {
            assert_eq!(got.name, want.name, "{}: name", tc.name);
            assert_eq!(got.issuer, want.issuer, "{}: issuer", tc.name);
            assert_eq!(got.jwks_uri, want.jwks_uri, "{}: jwks_uri", tc.name);
            assert_eq!(got.audiences, want.audiences, "{}: audiences", tc.name);
            assert_eq!(
                got.subject_claim, want.effective_subject_claim,
                "{}: subject_claim",
                tc.name
            );
            let want_email = (!want.effective_email_claim.is_empty())
                .then(|| want.effective_email_claim.clone());
            assert_eq!(got.email_claim, want_email, "{}: email_claim", tc.name);
            assert_eq!(
                got.email_verified_claim, want.effective_email_verified_claim,
                "{}: email_verified_claim",
                tc.name
            );
            assert_eq!(
                got.name_claims, want.effective_name_claims,
                "{}: name_claims",
                tc.name
            );
            assert_eq!(
                got.trust_email_claim, want.trust_email_claim,
                "{}: trust_email_claim",
                tc.name
            );
            assert_eq!(
                got.allowed_typ, want.allowed_typ,
                "{}: allowed_typ",
                tc.name
            );
            assert_eq!(
                got.policy_claims, want.policy_claims,
                "{}: policy_claims",
                tc.name
            );
        }
    }

    for tc in &fx.invalid_cases {
        let raw = serde_json::to_string(&tc.input).expect("serialize input");
        assert!(
            parse_idp_config(&raw).is_err(),
            "invalid case {} ({}) must be rejected",
            tc.name,
            tc.reason
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Path normalization, traversal & semicolon hygiene (path_hygiene.json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PathHygieneFixture {
    rejected_by_both: Vec<RejectedPathCase>,
    invalid_utf8_cases: Vec<InvalidUtf8PathCase>,
    canonical_valid: Vec<CanonicalValidCase>,
    semicolon_cases: Vec<SemicolonCase>,
    empty_segment_cases: Vec<EmptySegmentCase>,
}

#[derive(Deserialize)]
struct RejectedPathCase {
    name: String,
    path: String,
}

#[derive(Deserialize)]
struct InvalidUtf8PathCase {
    name: String,
    path: String,
    customer_gateway_rejected: bool,
}

#[derive(Deserialize)]
struct CanonicalValidCase {
    name: String,
    path: String,
    decoded_segments: Vec<String>,
    upstream_path: String,
}

#[derive(Deserialize)]
struct SemicolonCase {
    name: String,
    segment: String,
    path: String,
    customer_gateway_decoded: String,
    customer_gateway_upstream_path: String,
}

#[derive(Deserialize)]
struct EmptySegmentCase {
    name: String,
    path: String,
    customer_gateway_canonical_segments: Vec<String>,
    customer_gateway_route_matches_normal_route: bool,
}

#[test]
fn conformance_path_hygiene() {
    let fx: PathHygieneFixture = load_fixture("path_hygiene.json");

    for tc in &fx.rejected_by_both {
        assert_eq!(
            canonicalize_path(&tc.path),
            Err(BadParam),
            "rejected_by_both {}: {:?}",
            tc.name,
            tc.path
        );
    }

    for tc in &fx.invalid_utf8_cases {
        if tc.customer_gateway_rejected {
            assert_eq!(
                canonicalize_path(&tc.path),
                Err(BadParam),
                "invalid_utf8_cases {}: {:?}",
                tc.name,
                tc.path
            );
        }
    }

    for tc in &fx.canonical_valid {
        let segs = canonicalize_path(&tc.path)
            .unwrap_or_else(|_| panic!("canonical_valid {} failed: {:?}", tc.name, tc.path));
        let mut expected = vec![String::new()];
        expected.extend(tc.decoded_segments.clone());
        assert_eq!(segs, expected, "canonical_valid {} segments", tc.name);

        // Re-encode the last segment via Upstream::fill to verify RFC 3986 upstream output.
        let prefix = &tc.decoded_segments[..tc.decoded_segments.len() - 1];
        let template = format!("/{}/{{seg}}", prefix.join("/"));
        let up = Upstream::compile(&template, &Scope::Public, &[], &["seg"]).unwrap();
        let params = BTreeMap::from([(
            "seg".to_string(),
            tc.decoded_segments.last().unwrap().clone(),
        )]);
        let filled = up
            .fill(Values {
                nodes: &[],
                member_id: None,
                user_id: None,
                params: &params,
            })
            .unwrap();
        assert_eq!(
            filled, tc.upstream_path,
            "canonical_valid {} upstream path",
            tc.name
        );
    }

    let up_w = Upstream::compile("/w/{id}", &Scope::Public, &[], &["id"]).unwrap();
    for tc in &fx.semicolon_cases {
        let segs = canonicalize_path(&tc.path)
            .unwrap_or_else(|_| panic!("semicolon {} canonicalize failed", tc.name));
        assert_eq!(
            segs,
            vec!["", "w", &tc.customer_gateway_decoded],
            "semicolon {} decoded",
            tc.name
        );
        let params_decoded = BTreeMap::from([("id".to_string(), segs[2].clone())]);
        let filled_decoded = up_w
            .fill(Values {
                nodes: &[],
                member_id: None,
                user_id: None,
                params: &params_decoded,
            })
            .unwrap();
        assert_eq!(
            filled_decoded, tc.customer_gateway_upstream_path,
            "semicolon {} upstream fill from canonicalized segment",
            tc.name
        );
        assert!(
            !filled_decoded.contains(';'),
            "semicolon {} must never forward raw ';': {}",
            tc.name,
            filled_decoded
        );

        // Defense-in-depth: filling directly from raw segment also produces neutralized %3B.
        let params_raw = BTreeMap::from([("id".to_string(), tc.segment.clone())]);
        let filled_raw = up_w
            .fill(Values {
                nodes: &[],
                member_id: None,
                user_id: None,
                params: &params_raw,
            })
            .unwrap();
        assert_eq!(
            filled_raw, tc.customer_gateway_upstream_path,
            "semicolon {} direct upstream fill",
            tc.name
        );
    }

    // Empty segments (double slash / trailing slash) are preserved and never match normal routes.
    let kinds = Kinds::from_feed(
        &serde_json::from_value(json!({
            "organization": { "path": "/orgs/{organization}" }
        }))
        .unwrap(),
    );
    let services: BTreeMap<String, ServiceDoc> = serde_json::from_value(json!({
        "svc": {
            "url": "http://svc:3000",
            "timeouts": { "connect": "2s", "read": "10s" },
            "max_body_bytes": 1024,
            "routes": [
                {
                    "path": "/a/b",
                    "method": "GET",
                    "scope": "public",
                    "upstream": "/a/b",
                    "permissions": null,
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                },
                {
                    "path": "/a",
                    "method": "GET",
                    "scope": "public",
                    "upstream": "/a",
                    "permissions": null,
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                },
                {
                    "path": "/a/{id}",
                    "method": "GET",
                    "scope": "public",
                    "upstream": "/a/{id}",
                    "permissions": null,
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                }
            ]
        }
    }))
    .unwrap();
    let policies: BTreeMap<String, PolicyDoc> = BTreeMap::new();
    let route_map = RouteMap::from_feed(&services, &policies, &kinds).unwrap();

    for tc in &fx.empty_segment_cases {
        let segs = canonicalize_path(&tc.path)
            .unwrap_or_else(|_| panic!("empty_segment {} canonicalize failed", tc.name));
        assert_eq!(
            segs, tc.customer_gateway_canonical_segments,
            "empty_segment {} segments",
            tc.name
        );
        assert_eq!(
            route_map.find_route(&tc.path, "GET").is_some(),
            tc.customer_gateway_route_matches_normal_route,
            "empty_segment {} route match",
            tc.name
        );
    }
}

// ---------------------------------------------------------------------------
// 4. X-Forwarded-For / X-Forwarded-Proto obs-text (client_ip_obs_text.json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ClientIpFixture {
    client_ip_cases: Vec<ClientIpCase>,
    url_scheme_cases: Vec<UrlSchemeCase>,
}

#[derive(Deserialize)]
struct ClientIpCase {
    name: String,
    trusted_proxies: String,
    peer: String,
    headers_b64: Vec<String>,
    expected_ip: String,
}

#[derive(Deserialize)]
struct UrlSchemeCase {
    name: String,
    trusted_proxies: String,
    peer: String,
    tls: bool,
    headers_b64: Vec<String>,
    expected_scheme: String,
}

#[test]
fn conformance_client_ip_and_url_scheme_obs_text() {
    let fx: ClientIpFixture = load_fixture("client_ip_obs_text.json");

    for tc in &fx.client_ip_cases {
        let trusted = TrustedProxies::parse(&tc.trusted_proxies).unwrap();
        let peer: IpAddr = tc.peer.parse().unwrap();
        let expected: IpAddr = tc.expected_ip.parse().unwrap();

        // Populate a real http::HeaderMap using raw bytes, matching gateway/mod.rs.
        let mut hmap = HeaderMap::new();
        for b64 in &tc.headers_b64 {
            let raw = STANDARD.decode(b64).expect("valid b64");
            hmap.append("x-forwarded-for", HeaderValue::from_bytes(&raw).unwrap());
        }
        let got = trusted.client_ip(
            peer,
            hmap.get_all("x-forwarded-for")
                .iter()
                .map(HeaderValue::as_bytes),
        );
        assert_eq!(got, expected, "client_ip case {}", tc.name);
    }

    for tc in &fx.url_scheme_cases {
        let trusted = TrustedProxies::parse(&tc.trusted_proxies).unwrap();
        let peer: IpAddr = tc.peer.parse().unwrap();

        let mut hmap = HeaderMap::new();
        for b64 in &tc.headers_b64 {
            let raw = STANDARD.decode(b64).expect("valid b64");
            hmap.append("x-forwarded-proto", HeaderValue::from_bytes(&raw).unwrap());
        }
        let got = trusted.url_scheme(
            Some(peer),
            tc.tls,
            hmap.get_all("x-forwarded-proto")
                .iter()
                .map(HeaderValue::as_bytes),
        );
        assert_eq!(got, tc.expected_scheme, "url_scheme case {}", tc.name);
    }
}

// ---------------------------------------------------------------------------
// 5. AuthZEN 1.0 wire shape & auth scheme (authzen_payloads.json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthzenFixture {
    auth_schemes: Vec<AuthSchemeCase>,
    wire_evaluations: Vec<WireEvalCase>,
    node_builder_parity: NodeBuilderCase,
}

#[derive(Deserialize)]
struct AuthSchemeCase {
    name: String,
    auth_scheme: String,
    token: String,
    expected_authorization: Option<String>,
}

#[derive(Deserialize)]
struct WireEvalSubject {
    #[serde(rename = "type")]
    r#type: String,
    id: String,
    #[serde(default)]
    properties: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct WireEvalAction {
    name: String,
    #[serde(default)]
    properties: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct WireEvalResource {
    #[serde(rename = "type")]
    r#type: String,
    id: String,
    #[serde(default)]
    properties: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct WireEvalCase {
    name: String,
    subject: WireEvalSubject,
    action: WireEvalAction,
    resource: WireEvalResource,
    #[serde(default)]
    context: BTreeMap<String, Value>,
    expected_json: Value,
}

#[derive(Deserialize)]
struct NodeBuilderCase {
    member_id: String,
    member_type: String,
    roles_property: String,
    roles: Vec<String>,
    action: String,
    chain: Vec<NodeRef>,
    gateway_route: GatewayRouteSpec,
    expected_subject: Value,
    expected_resource: Value,
    expected_gateway_action: Value,
    expected_gateway_context: Value,
}

#[derive(Deserialize)]
struct GatewayRouteSpec {
    method: String,
    path: String,
    client_ip: String,
    request_id: String,
}

#[derive(Default)]
struct CapturedHttp {
    raw: Mutex<String>,
}

async fn spawn_capture_pdp() -> (std::net::SocketAddr, Arc<CapturedHttp>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap = Arc::new(CapturedHttp::default());
    let cap_srv = Arc::clone(&cap);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let cap_conn = Arc::clone(&cap_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len: usize = headers_str
                            .lines()
                            .skip(1)
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                *cap_conn.raw.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
                let body = r#"{"decision":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, cap)
}

fn raw_header_value<'a>(raw_http: &'a str, name: &str) -> Option<&'a str> {
    let headers_part = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
    headers_part.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn raw_json_body(raw_http: &str) -> Value {
    let body_str = raw_http
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("HTTP body separator");
    serde_json::from_str(body_str).unwrap_or_else(|e| panic!("invalid JSON body {body_str:?}: {e}"))
}

#[tokio::test]
async fn conformance_authzen_wire_and_auth_schemes() {
    let fx: AuthzenFixture = load_fixture("authzen_payloads.json");
    let (addr, captured) = spawn_capture_pdp().await;
    let client = HttpAuthorizer::new(PeerResolver::new());

    let dummy_req = AuthzenRequest {
        subject: AuthzenSubject {
            r#type: "member".into(),
            id: "01m_1".into(),
            properties: BTreeMap::new(),
        },
        action: AuthzenAction {
            name: "project:read".into(),
            properties: BTreeMap::new(),
        },
        resource: AuthzenResource {
            r#type: "project".into(),
            id: "01p_1".into(),
            properties: BTreeMap::new(),
        },
        context: BTreeMap::new(),
    };

    for tc in &fx.auth_schemes {
        let spec = AuthorizerSpec {
            url: format!("http://{addr}"),
            timeout: Duration::from_secs(2),
            cache_ttl: Duration::ZERO,
            negative_cache_ttl: Duration::ZERO,
            token: (!tc.token.is_empty()).then(|| tc.token.clone()),
            auth_scheme: tc.auth_scheme.clone(),
            roles_property: None,
            require_roles: false,
        };
        let allowed = client
            .evaluate(&spec, &dummy_req, "req-scheme")
            .await
            .unwrap_or_else(|e| panic!("auth_scheme {} failed: {e:?}", tc.name));
        assert!(allowed);
        let raw = captured.raw.lock().unwrap().clone();
        assert!(
            raw.starts_with("POST /access/v1/evaluation HTTP/1.1"),
            "{}: request line: {raw}",
            tc.name
        );
        assert_eq!(
            raw_header_value(&raw, "authorization"),
            tc.expected_authorization.as_deref(),
            "auth_scheme {}",
            tc.name
        );
    }

    let base_spec = AuthorizerSpec {
        url: format!("http://{addr}"),
        timeout: Duration::from_secs(2),
        cache_ttl: Duration::ZERO,
        negative_cache_ttl: Duration::ZERO,
        token: None,
        auth_scheme: DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: None,
        require_roles: false,
    };

    for tc in &fx.wire_evaluations {
        let req = AuthzenRequest {
            subject: AuthzenSubject {
                r#type: tc.subject.r#type.clone(),
                id: tc.subject.id.clone(),
                properties: tc.subject.properties.clone(),
            },
            action: AuthzenAction {
                name: tc.action.name.clone(),
                properties: tc.action.properties.clone(),
            },
            resource: AuthzenResource {
                r#type: tc.resource.r#type.clone(),
                id: tc.resource.id.clone(),
                properties: tc.resource.properties.clone(),
            },
            context: tc.context.clone(),
        };
        let allowed = client
            .evaluate(&base_spec, &req, "req-wire")
            .await
            .unwrap_or_else(|e| panic!("wire_evaluation {} failed: {e:?}", tc.name));
        assert!(allowed);
        let raw = captured.raw.lock().unwrap().clone();
        let got_json = raw_json_body(&raw);
        assert_eq!(got_json, tc.expected_json, "wire_evaluation {}", tc.name);
    }
}

struct StaticAdmit(AdmitAnswer);

impl Admit for StaticAdmit {
    async fn admit(
        &self,
        _req: &AdmitRequest,
        _request_id: &str,
    ) -> Result<AdmitAnswer, AdmitUnavailable> {
        Ok(self.0.clone())
    }
}

struct AllowCounter;

impl Counter for AllowCounter {
    async fn check(&self, buckets: &[Bucket]) -> Result<Verdict, Unavailable> {
        Ok(Verdict::Allowed(
            buckets
                .iter()
                .map(|b| RateLimitInfo {
                    limit: b.requests,
                    remaining: b.requests.saturating_sub(1),
                    reset_epoch: b.window_seconds,
                })
                .collect(),
        ))
    }
}

#[derive(Default)]
struct CaptureAuthorizer {
    captured: Mutex<Vec<AuthzenRequest>>,
}

impl Authorizer for Arc<CaptureAuthorizer> {
    async fn evaluate(
        &self,
        _spec: &AuthorizerSpec,
        req: &AuthzenRequest,
        _request_id: &str,
    ) -> Result<bool, AuthorizerUnavailable> {
        self.captured.lock().unwrap().push(req.clone());
        Ok(true)
    }

    async fn evaluate_batch(
        &self,
        _spec: &AuthorizerSpec,
        reqs: &[AuthzenRequest],
        _semantic: BatchSemantic,
        _request_id: &str,
    ) -> Result<Vec<bool>, AuthorizerUnavailable> {
        self.captured.lock().unwrap().extend(reqs.iter().cloned());
        Ok(vec![true; reqs.len()])
    }
}

#[tokio::test]
async fn conformance_authzen_node_builder_parity() {
    let fx: AuthzenFixture = load_fixture("authzen_payloads.json");
    let nb = &fx.node_builder_parity;

    let kinds = Kinds::from_feed(
        &serde_json::from_value(json!({
            "organization": { "path": "/orgs/{organization}" },
            "project": { "parent": "organization", "path": "/projects/{project}" }
        }))
        .unwrap(),
    );
    let services: BTreeMap<String, ServiceDoc> = serde_json::from_value(json!({
        "svc": {
            "url": "http://svc:3000",
            "timeouts": { "connect": "2s", "read": "10s" },
            "max_body_bytes": 1024,
            "routes": [
                {
                    "path": nb.gateway_route.path,
                    "method": nb.gateway_route.method,
                    "scope": "project",
                    "upstream": "/projects/{project.id}",
                    "permissions": [nb.action],
                    "rate_limit": [],
                    "audit": false,
                    "allow_deleted": false
                }
            ]
        }
    }))
    .unwrap();
    let policies: BTreeMap<String, PolicyDoc> = BTreeMap::new();
    let route_map = RouteMap::from_feed_with_options(
        &services,
        &policies,
        &kinds,
        AuthzMode::ExternalWithRoles,
        DEFAULT_PERMISSION_SEPARATOR,
    )
    .unwrap();
    let matched = route_map
        .find_route("/orgs/acme/projects/web", &nb.gateway_route.method)
        .expect("route must match");

    let admit = AdmitCache::new(
        StaticAdmit(AdmitAnswer {
            valid: true,
            nodes: nb.chain.clone(),
            member_id: Some(nb.member_id.clone()),
            member_type: Some(nb.member_type.clone()),
            roles: nb.roles.clone(),
            ..AdmitAnswer::default()
        }),
        Duration::from_secs(60),
        Duration::from_secs(5),
    );
    let authz = Arc::new(CaptureAuthorizer::default());
    let pipeline = Pipeline::with_authorizer(
        admit,
        AllowCounter,
        Limit {
            requests: 0,
            window_seconds: 60,
        },
        AuthorizerCache::new(Arc::clone(&authz)),
    );
    let spec = AuthorizerSpec {
        url: "http://pdp.internal:8383".into(),
        timeout: Duration::from_secs(2),
        cache_ttl: Duration::ZERO,
        negative_cache_ttl: Duration::ZERO,
        token: None,
        auth_scheme: DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
        roles_property: Some(nb.roles_property.clone()),
        require_roles: false,
    };
    let mut cred = RequestCredential::default();
    pipeline
        .decide_with_authorizer(
            &matched,
            &nb.gateway_route.client_ip,
            Ok(Presented::Key("plat5-uk-1-AAAA".into())),
            &mut cred,
            AuthzMode::ExternalWithRoles,
            Some(&spec),
            &nb.gateway_route.request_id,
        )
        .await
        .expect("pipeline must allow");

    let reqs = authz.captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let got_json = serde_json::to_value(&reqs[0]).unwrap();
    assert_eq!(got_json["subject"], nb.expected_subject);
    assert_eq!(got_json["resource"], nb.expected_resource);
    assert_eq!(got_json["action"], nb.expected_gateway_action);
    assert_eq!(got_json["context"], nb.expected_gateway_context);
}
