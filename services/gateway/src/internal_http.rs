use std::collections::HashMap;
use std::time::Duration;

use opentelemetry::global;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tracing::{Instrument, Span};
use tracing_opentelemetry::OpenTelemetrySpanExt;

const DEFAULT_TIMEOUT_SECS: u64 = 5;
const MAX_DRAIN_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Shared HTTP client for gateway → identity and audit internal calls. They take
/// no token: internal ports are reachable only inside the deployment's network.
/// Domain modules keep their own request/response types; this only does transport.
#[derive(Clone)]
pub struct InternalHttpClient {
    client: reqwest::Client,
}

#[derive(Debug)]
pub enum InternalHttpError {
    Network(String),
    /// Non-success HTTP status (body not decoded as domain type).
    HttpStatus {
        status: u16,
    },
    Decode(String),
}

impl Default for InternalHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl InternalHttpClient {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        crate::net::install_rustls_provider();
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to create reqwest client");

        Self { client }
    }

    /// Send JSON with `method`, optional `request_id`, and a per-call `timeout`.
    /// Returns the status, 2xx or not; only transport failures are errors.
    /// Drains small response bodies so HTTP/1.1 keep-alive connections stay reusable.
    pub async fn send_json<B>(
        &self,
        method: reqwest::Method,
        url: &str,
        body: &B,
        timeout: Duration,
        request_id: Option<&str>,
    ) -> Result<u16, InternalHttpError>
    where
        B: Serialize + ?Sized,
    {
        let span = client_span(&method, url);
        let mut req = self.client.request(method, url).timeout(timeout).json(body);
        if let Some(id) = request_id.filter(|s| !s.is_empty()) {
            req = req.header("X-Request-ID", id);
        }
        let mut response = traced(req, &span)
            .send()
            .instrument(span.clone())
            .await
            .map_err(|e| InternalHttpError::Network(e.to_string()))?;
        let status = response.status().as_u16();
        span.record("http.response.status_code", status);
        drain_response_body(&mut response).await;
        Ok(status)
    }

    /// POST JSON with optional `request_id`. On 2xx, deserialize bounded body as `R`.
    /// Otherwise `HttpStatus` (draining small error bodies for keep-alive reuse).
    pub async fn post_json<B, R>(
        &self,
        url: &str,
        body: &B,
        request_id: Option<&str>,
    ) -> Result<R, InternalHttpError>
    where
        B: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        let span = client_span(&reqwest::Method::POST, url);
        let mut req = self.client.post(url).json(body);
        if let Some(id) = request_id.filter(|s| !s.is_empty()) {
            req = req.header("X-Request-ID", id);
        }

        let mut response = traced(req, &span)
            .send()
            .instrument(span.clone())
            .await
            .map_err(|e| InternalHttpError::Network(e.to_string()))?;

        let status = response.status();
        span.record("http.response.status_code", status.as_u16());
        if !status.is_success() {
            drain_response_body(&mut response).await;
            return Err(InternalHttpError::HttpStatus {
                status: status.as_u16(),
            });
        }

        let bytes = read_bounded_body(&mut response, MAX_JSON_BODY_BYTES)
            .await
            .map_err(InternalHttpError::Decode)?;
        serde_json::from_slice::<R>(&bytes).map_err(|e| InternalHttpError::Decode(e.to_string()))
    }
}

async fn drain_response_body(response: &mut reqwest::Response) {
    let mut drained = 0usize;
    while drained < MAX_DRAIN_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => drained = drained.saturating_add(chunk.len()),
            Ok(None) | Err(_) => break,
        }
    }
}

/// Reads an HTTP response body up to `max_bytes`, failing closed if exceeded.
pub(crate) async fn read_bounded_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(format!("response body exceeds {max_bytes} bytes"));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response body exceeds {max_bytes} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// A client span for one internal call, a child of the current span: the
/// request's, so identity's and audit's spans land in the caller's trace.
fn client_span(method: &reqwest::Method, url: &str) -> Span {
    let path = reqwest::Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_default();
    tracing::info_span!(
        "internal_http",
        otel.kind = "client",
        otel.name = %format!("{method} {path}"),
        http.request.method = %method,
        url.full = %url,
        http.response.status_code = tracing::field::Empty,
    )
}

/// `req` with `span`'s trace context (`traceparent`).
pub(crate) fn traced(mut req: reqwest::RequestBuilder, span: &Span) -> reqwest::RequestBuilder {
    let mut headers = HashMap::new();
    let cx = span.context();
    global::get_text_map_propagator(|p| p.inject_context(&cx, &mut headers));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    req
}
