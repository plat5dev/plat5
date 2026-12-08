//! OpenID AuthZEN 1.0 HTTP client and trait.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{warn, Instrument, Span};

use crate::internal_http::{finish_body_read, read_bounded_body, traced, TransportBreaker};
use crate::metrics;
use crate::net::PeerResolver;

use super::config::{AuthorizerSpec, DEFAULT_AUTHORIZER_AUTH_SCHEME};

/// Maximum items in one AuthZEN `/access/v1/evaluations` call.
pub const MAX_BATCH_EVALUATIONS: usize = 100;
const MAX_PDP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Metric and span label for the single deployment-wide external authorizer.
pub const AUTHORIZER_METRIC_LABEL: &str = "external";

/// AuthZEN batch `evaluations_semantic` values used by the gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchSemantic {
    ExecuteAll,
    PermitOnFirstPermit,
}

impl BatchSemantic {
    pub fn as_str(self) -> &'static str {
        match self {
            BatchSemantic::ExecuteAll => "execute_all",
            BatchSemantic::PermitOnFirstPermit => "permit_on_first_permit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuthzenSubject {
    #[serde(rename = "type")]
    pub r#type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuthzenAction {
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuthzenResource {
    #[serde(rename = "type")]
    pub r#type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuthzenRequest {
    pub subject: AuthzenSubject,
    pub action: AuthzenAction,
    pub resource: AuthzenResource,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub context: BTreeMap<String, Value>,
}

#[derive(Serialize)]
struct BatchOptions<'a> {
    evaluations_semantic: &'a str,
}

#[derive(Serialize)]
struct AuthzenBatchRequest<'a> {
    options: BatchOptions<'a>,
    evaluations: &'a [AuthzenRequest],
}

#[derive(Deserialize)]
struct AuthzenResponse {
    decision: bool,
}

#[derive(Deserialize)]
struct AuthzenBatchResponse {
    evaluations: Vec<AuthzenResponse>,
}

/// External PDP didn't answer usably: timeout, transport, non-2xx, or malformed body (**503**).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizerUnavailable(pub String);

pub trait Authorizer: Send + Sync {
    fn evaluate(
        &self,
        spec: &AuthorizerSpec,
        req: &AuthzenRequest,
        request_id: &str,
    ) -> impl Future<Output = Result<bool, AuthorizerUnavailable>> + Send;

    fn evaluate_batch(
        &self,
        spec: &AuthorizerSpec,
        reqs: &[AuthzenRequest],
        semantic: BatchSemantic,
        request_id: &str,
    ) -> impl Future<Output = Result<Vec<bool>, AuthorizerUnavailable>> + Send;
}

impl<P: Authorizer> Authorizer for Arc<P> {
    async fn evaluate(
        &self,
        spec: &AuthorizerSpec,
        req: &AuthzenRequest,
        request_id: &str,
    ) -> Result<bool, AuthorizerUnavailable> {
        (**self).evaluate(spec, req, request_id).await
    }

    async fn evaluate_batch(
        &self,
        spec: &AuthorizerSpec,
        reqs: &[AuthzenRequest],
        semantic: BatchSemantic,
        request_id: &str,
    ) -> Result<Vec<bool>, AuthorizerUnavailable> {
        (**self)
            .evaluate_batch(spec, reqs, semantic, request_id)
            .await
    }
}

/// Placeholder authorizer used when no external PDP client is wired (e.g. unit tests
/// that only test built-in RBAC).
#[derive(Clone, Copy, Default)]
pub struct NoAuthorizer;

impl Authorizer for NoAuthorizer {
    async fn evaluate(
        &self,
        _spec: &AuthorizerSpec,
        _req: &AuthzenRequest,
        _request_id: &str,
    ) -> Result<bool, AuthorizerUnavailable> {
        Err(AuthorizerUnavailable(
            "no authorizer configured".to_string(),
        ))
    }

    async fn evaluate_batch(
        &self,
        _spec: &AuthorizerSpec,
        _reqs: &[AuthzenRequest],
        _semantic: BatchSemantic,
        _request_id: &str,
    ) -> Result<Vec<bool>, AuthorizerUnavailable> {
        Err(AuthorizerUnavailable(
            "no authorizer configured".to_string(),
        ))
    }
}

/// Real HTTP AuthZEN 1.0 client backed by the shared cached [`PeerResolver`]
/// and a lightweight consecutive-transport-failure fail-fast circuit breaker.
#[derive(Clone)]
pub struct HttpAuthorizer {
    client: reqwest::Client,
    breaker: TransportBreaker,
}

impl HttpAuthorizer {
    pub fn new(resolver: PeerResolver) -> Self {
        Self::with_breaker(resolver, TransportBreaker::new())
    }

    fn with_breaker(resolver: PeerResolver, breaker: TransportBreaker) -> Self {
        crate::net::install_rustls_provider();
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(resolver))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build authorizer HTTP client");
        Self { client, breaker }
    }

    async fn post_json<B: Serialize + ?Sized, R: for<'de> Deserialize<'de>>(
        &self,
        spec: &AuthorizerSpec,
        op: &str,
        path: &str,
        body: &B,
        request_id: &str,
    ) -> Result<R, AuthorizerUnavailable> {
        let Some(guard) = self.breaker.before_request() else {
            metrics::record_authorizer_request(AUTHORIZER_METRIC_LABEL, op, "error", 0.0);
            warn!(op, "authorizer circuit breaker open; failing fast");
            return Err(AuthorizerUnavailable(
                "authorizer circuit breaker open".to_string(),
            ));
        };
        let url = format!("{}{}", spec.url, path);
        let start = Instant::now();
        let span = authorizer_span(op, &url);
        let mut req = self
            .client
            .post(&url)
            .timeout(spec.timeout)
            .header("X-Request-ID", request_id)
            .json(body);
        if let Some(token) = &spec.token {
            let scheme = if spec.auth_scheme.is_empty() {
                DEFAULT_AUTHORIZER_AUTH_SCHEME
            } else {
                spec.auth_scheme.as_str()
            };
            let mut auth_val = reqwest::header::HeaderValue::from_str(&format!("{scheme} {token}"))
                .map_err(|e| {
                    metrics::record_authorizer_request(
                        AUTHORIZER_METRIC_LABEL,
                        op,
                        "error",
                        start.elapsed().as_secs_f64(),
                    );
                    warn!(op, error = %e, "invalid authorizer authorization header");
                    AuthorizerUnavailable("invalid authorizer authorization header".to_string())
                })?;
            auth_val.set_sensitive(true);
            req = req.header(reqwest::header::AUTHORIZATION, auth_val);
        }
        let mut response = match traced(req, &span).send().instrument(span.clone()).await {
            Ok(resp) => resp,
            Err(e) => {
                guard.record_transport_failure();
                metrics::record_authorizer_request(
                    AUTHORIZER_METRIC_LABEL,
                    op,
                    "error",
                    start.elapsed().as_secs_f64(),
                );
                warn!(op, error = %e, "authorizer request failed");
                return Err(AuthorizerUnavailable(e.to_string()));
            }
        };
        let status = response.status();
        span.record("http.response.status_code", status.as_u16());
        if !status.is_success() {
            guard.record_success();
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                op,
                "error",
                start.elapsed().as_secs_f64(),
            );
            warn!(op, status = status.as_u16(), "authorizer returned non-2xx");
            return Err(AuthorizerUnavailable(format!("status {}", status.as_u16())));
        }
        let body = finish_body_read(
            guard,
            read_bounded_body(&mut response, MAX_PDP_RESPONSE_BYTES).await,
        )
        .map_err(|e| {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                op,
                "error",
                start.elapsed().as_secs_f64(),
            );
            warn!(op, error = %e, "authorizer response read failed");
            AuthorizerUnavailable(e.to_string())
        })?;
        serde_json::from_slice::<R>(&body).map_err(|e| {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                op,
                "error",
                start.elapsed().as_secs_f64(),
            );
            warn!(op, error = %e, "authorizer response decode failed");
            AuthorizerUnavailable(e.to_string())
        })
    }
}

impl Authorizer for HttpAuthorizer {
    async fn evaluate(
        &self,
        spec: &AuthorizerSpec,
        req: &AuthzenRequest,
        request_id: &str,
    ) -> Result<bool, AuthorizerUnavailable> {
        let start = Instant::now();
        let resp: AuthzenResponse = self
            .post_json(spec, "evaluation", "/access/v1/evaluation", req, request_id)
            .await?;
        let outcome = if resp.decision { "allow" } else { "deny" };
        metrics::record_authorizer_request(
            AUTHORIZER_METRIC_LABEL,
            "evaluation",
            outcome,
            start.elapsed().as_secs_f64(),
        );
        Ok(resp.decision)
    }

    async fn evaluate_batch(
        &self,
        spec: &AuthorizerSpec,
        reqs: &[AuthzenRequest],
        semantic: BatchSemantic,
        request_id: &str,
    ) -> Result<Vec<bool>, AuthorizerUnavailable> {
        if reqs.is_empty() {
            return Ok(Vec::new());
        }
        let start = Instant::now();
        let body = AuthzenBatchRequest {
            options: BatchOptions {
                evaluations_semantic: semantic.as_str(),
            },
            evaluations: reqs,
        };
        let resp: AuthzenBatchResponse = self
            .post_json(
                spec,
                "evaluations",
                "/access/v1/evaluations",
                &body,
                request_id,
            )
            .await?;
        let decisions: Vec<bool> = resp.evaluations.into_iter().map(|e| e.decision).collect();
        if semantic == BatchSemantic::ExecuteAll && decisions.len() != reqs.len() {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                "evaluations",
                "error",
                start.elapsed().as_secs_f64(),
            );
            return Err(AuthorizerUnavailable(format!(
                "expected {} evaluations, got {}",
                reqs.len(),
                decisions.len()
            )));
        }
        if decisions.is_empty() || decisions.len() > reqs.len() {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                "evaluations",
                "error",
                start.elapsed().as_secs_f64(),
            );
            return Err(AuthorizerUnavailable(format!(
                "unexpected evaluations count {}",
                decisions.len()
            )));
        }
        if semantic == BatchSemantic::PermitOnFirstPermit
            && decisions.len() < reqs.len()
            && !decisions.iter().any(|&d| d)
        {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                "evaluations",
                "error",
                start.elapsed().as_secs_f64(),
            );
            return Err(AuthorizerUnavailable(format!(
                "truncated permit_on_first_permit response ({} of {} with no permit)",
                decisions.len(),
                reqs.len()
            )));
        }
        metrics::record_authorizer_request(
            AUTHORIZER_METRIC_LABEL,
            "evaluations",
            "ok",
            start.elapsed().as_secs_f64(),
        );
        Ok(decisions)
    }
}

fn authorizer_span(op: &str, url: &str) -> Span {
    tracing::info_span!(
        "authzen_client",
        otel.kind = "client",
        otel.name = %format!("POST /access/v1/{op}"),
        plat5.authorizer = AUTHORIZER_METRIC_LABEL,
        http.request.method = "POST",
        url.full = %url,
        http.response.status_code = tracing::field::Empty,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_pdp(
        status: &'static str,
        body: &'static str,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let cap_clone = captured.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let cap = cap_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    *cap.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (addr, captured)
    }

    fn req(action: &str) -> AuthzenRequest {
        AuthzenRequest {
            subject: AuthzenSubject {
                r#type: "member".into(),
                id: "01m".into(),
                properties: BTreeMap::new(),
            },
            action: AuthzenAction {
                name: action.into(),
                properties: BTreeMap::new(),
            },
            resource: AuthzenResource {
                r#type: "project".into(),
                id: "01p".into(),
                properties: BTreeMap::new(),
            },
            context: BTreeMap::new(),
        }
    }

    fn spec(addr: std::net::SocketAddr) -> AuthorizerSpec {
        AuthorizerSpec {
            url: format!("http://{addr}"),
            timeout: Duration::from_secs(2),
            cache_ttl: Duration::ZERO,
            negative_cache_ttl: Duration::ZERO,
            token: Some("pdp-tok".into()),
            auth_scheme: DEFAULT_AUTHORIZER_AUTH_SCHEME.into(),
            roles_property: None,
            require_roles: false,
        }
    }

    fn header_value<'a>(raw_http: &'a str, name: &str) -> Option<&'a str> {
        raw_http.lines().skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    #[tokio::test]
    async fn evaluate_sends_auth_and_request_id_and_parses_decision() {
        let (addr, captured) = spawn_pdp("200 OK", r#"{"decision":true}"#).await;
        let client = HttpAuthorizer::new(PeerResolver::new());
        let ok = client
            .evaluate(&spec(addr), &req("project:read"), "req-42")
            .await
            .unwrap();
        assert!(ok);
        let raw = captured.lock().unwrap().clone();
        assert!(raw.contains("POST /access/v1/evaluation HTTP/1.1"), "{raw}");
        assert_eq!(header_value(&raw, "authorization"), Some("Bearer pdp-tok"));
        assert_eq!(header_value(&raw, "x-request-id"), Some("req-42"));
    }

    #[tokio::test]
    async fn evaluate_formats_configurable_auth_scheme_and_omits_when_no_token() {
        let (addr, captured) = spawn_pdp("200 OK", r#"{"decision":true}"#).await;
        let client = HttpAuthorizer::new(PeerResolver::new());

        // Topaz `basic` auth scheme.
        let mut basic_spec = spec(addr);
        basic_spec.auth_scheme = "basic".into();
        basic_spec.token = Some("topaz-api-key".into());
        assert!(client
            .evaluate(&basic_spec, &req("project_read"), "req-basic")
            .await
            .unwrap());
        let raw_basic = captured.lock().unwrap().clone();
        assert_eq!(
            header_value(&raw_basic, "authorization"),
            Some("basic topaz-api-key")
        );

        // Empty auth_scheme falls back to default `Bearer`.
        let mut fallback_spec = spec(addr);
        fallback_spec.auth_scheme = String::new();
        fallback_spec.token = Some("fallback-tok".into());
        assert!(client
            .evaluate(&fallback_spec, &req("project:read"), "req-fallback")
            .await
            .unwrap());
        let raw_fallback = captured.lock().unwrap().clone();
        assert_eq!(
            header_value(&raw_fallback, "authorization"),
            Some("Bearer fallback-tok")
        );

        // No token omits Authorization header altogether.
        let mut no_tok = spec(addr);
        no_tok.auth_scheme = "basic".into();
        no_tok.token = None;
        assert!(client
            .evaluate(&no_tok, &req("project:read"), "req-notok")
            .await
            .unwrap());
        let raw_notok = captured.lock().unwrap().clone();
        assert_eq!(header_value(&raw_notok, "authorization"), None);
    }

    #[tokio::test]
    async fn permit_on_first_permit_rejects_truncated_all_false_batch_and_accepts_short_permit() {
        let client = HttpAuthorizer::new(PeerResolver::new());
        let batch = [req("a:read"), req("b:read"), req("c:read")];

        // Truncated batch [false] without any true -> 503 Unavailable (never silent deny!).
        let (addr_trunc, _) = spawn_pdp("200 OK", r#"{"evaluations":[{"decision":false}]}"#).await;
        let err = client
            .evaluate_batch(
                &spec(addr_trunc),
                &batch,
                BatchSemantic::PermitOnFirstPermit,
                "r1",
            )
            .await
            .unwrap_err();
        assert!(err.0.contains("truncated"), "{err:?}");

        // Early short-circuit [false, true] -> accepted.
        let (addr_ok, _) = spawn_pdp(
            "200 OK",
            r#"{"evaluations":[{"decision":false},{"decision":true}]}"#,
        )
        .await;
        let decisions = client
            .evaluate_batch(
                &spec(addr_ok),
                &batch,
                BatchSemantic::PermitOnFirstPermit,
                "r2",
            )
            .await
            .unwrap();
        assert_eq!(decisions, vec![false, true]);

        // Redirects and non-2xx return Unavailable.
        let (addr_500, _) = spawn_pdp("500 Internal Server Error", "{}").await;
        assert!(client
            .evaluate(&spec(addr_500), &req("a:read"), "r3")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn blackholed_authorizer_trips_fail_fast_breaker_and_recovers_after_cooldown() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let blackhole = Arc::new(AtomicBool::new(true));
        let hits = Arc::new(AtomicUsize::new(0));
        let bh_srv = Arc::clone(&blackhole);
        let hits_srv = Arc::clone(&hits);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let bh = Arc::clone(&bh_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    if bh.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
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

        let client = HttpAuthorizer::with_breaker(
            PeerResolver::new(),
            TransportBreaker::with_config(5, Duration::from_millis(150)),
        );
        let mut pdp_spec = spec(addr);
        pdp_spec.timeout = Duration::from_millis(40);

        for i in 0..5 {
            assert!(client
                .evaluate(&pdp_spec, &req("project:read"), &format!("r-{i}"))
                .await
                .is_err());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 5);

        // Open breaker fails fast without waiting on timeout or dialing the blackholed PDP.
        let started = Instant::now();
        let err = client
            .evaluate(&pdp_spec, &req("project:read"), "r-open")
            .await
            .unwrap_err();
        assert!(err.0.contains("circuit breaker open"), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_millis(20),
            "expected fail-fast, took {:?}",
            started.elapsed()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 5);

        // Once the PDP recovers and cooldown elapses, the half-open probe succeeds.
        blackhole.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(client
            .evaluate(&pdp_spec, &req("project:read"), "r-recover")
            .await
            .expect("half-open probe recovers"));
    }
}
