//! OpenID AuthZEN 1.0 HTTP client and trait.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{warn, Instrument, Span};

use crate::internal_http::{read_bounded_body, traced};
use crate::metrics;
use crate::net::PeerResolver;

use super::config::AuthorizerSpec;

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

/// Real HTTP AuthZEN 1.0 client backed by the shared cached [`PeerResolver`].
#[derive(Clone)]
pub struct HttpAuthorizer {
    client: reqwest::Client,
}

impl HttpAuthorizer {
    pub fn new(resolver: PeerResolver) -> Self {
        crate::net::install_rustls_provider();
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(resolver))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build authorizer HTTP client");
        Self { client }
    }

    async fn post_json<B: Serialize + ?Sized, R: for<'de> Deserialize<'de>>(
        &self,
        spec: &AuthorizerSpec,
        op: &str,
        path: &str,
        body: &B,
        request_id: &str,
    ) -> Result<R, AuthorizerUnavailable> {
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
            req = req.bearer_auth(token);
        }
        let mut response = traced(req, &span)
            .send()
            .instrument(span.clone())
            .await
            .map_err(|e| {
                metrics::record_authorizer_request(
                    AUTHORIZER_METRIC_LABEL,
                    op,
                    "error",
                    start.elapsed().as_secs_f64(),
                );
                warn!(op, error = %e, "authorizer request failed");
                AuthorizerUnavailable(e.to_string())
            })?;
        let status = response.status();
        span.record("http.response.status_code", status.as_u16());
        if !status.is_success() {
            metrics::record_authorizer_request(
                AUTHORIZER_METRIC_LABEL,
                op,
                "error",
                start.elapsed().as_secs_f64(),
            );
            warn!(op, status = status.as_u16(), "authorizer returned non-2xx");
            return Err(AuthorizerUnavailable(format!("status {}", status.as_u16())));
        }
        let body = read_bounded_body(&mut response, MAX_PDP_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                metrics::record_authorizer_request(
                    AUTHORIZER_METRIC_LABEL,
                    op,
                    "error",
                    start.elapsed().as_secs_f64(),
                );
                warn!(op, error = %e, "authorizer response read failed");
                AuthorizerUnavailable(e)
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
            roles_property: None,
            require_roles: false,
        }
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
        assert!(
            raw.to_ascii_lowercase()
                .contains("authorization: bearer pdp-tok"),
            "{raw}"
        );
        assert!(
            raw.to_ascii_lowercase().contains("x-request-id: req-42"),
            "{raw}"
        );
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
}
