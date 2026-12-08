use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opentelemetry::global;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tracing::{Instrument, Span};
use tracing_opentelemetry::OpenTelemetrySpanExt;

const DEFAULT_TIMEOUT_SECS: u64 = 5;
const MAX_DRAIN_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
const BREAKER_FAILURE_THRESHOLD: u32 = 5;
const BREAKER_COOLDOWN: Duration = Duration::from_secs(2);

struct BreakerState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    probe_in_flight: bool,
    generation: u64,
}

/// Lightweight consecutive-transport-failure fail-fast circuit breaker shared
/// by [`InternalHttpClient`] and [`crate::authorizer::HttpAuthorizer`].
///
/// Trips for `cooldown` (default 2s) after `failure_threshold` (default 5)
/// consecutive transport failures (timeouts, connect failures, broken sockets),
/// then allows a single half-open probe automatically. Dropping a [`BreakerGuard`]
/// without recording an outcome releases the half-open probe slot so cancelled
/// request futures never wedge the breaker.
#[derive(Clone)]
pub(crate) struct TransportBreaker {
    state: Arc<Mutex<BreakerState>>,
    failure_threshold: u32,
    cooldown: Duration,
}

pub(crate) struct BreakerGuard<'a> {
    breaker: &'a TransportBreaker,
    started_gen: u64,
    is_probe: bool,
    finished: bool,
}

impl TransportBreaker {
    pub(crate) fn new() -> Self {
        Self::with_config(BREAKER_FAILURE_THRESHOLD, BREAKER_COOLDOWN)
    }

    pub(crate) fn with_config(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(BreakerState {
                consecutive_failures: 0,
                open_until: None,
                probe_in_flight: false,
                generation: 0,
            })),
            failure_threshold: failure_threshold.max(1),
            cooldown,
        }
    }

    pub(crate) fn before_request(&self) -> Option<BreakerGuard<'_>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let is_probe = if let Some(until) = st.open_until {
            if now < until || st.probe_in_flight {
                return None;
            }
            st.probe_in_flight = true;
            true
        } else {
            false
        };
        Some(BreakerGuard {
            breaker: self,
            started_gen: st.generation,
            is_probe,
            finished: false,
        })
    }
}

impl BreakerGuard<'_> {
    pub(crate) fn record_success(mut self) {
        self.finished = true;
        let mut st = self.breaker.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_probe || st.open_until.is_some() {
            st.generation = st.generation.wrapping_add(1);
        }
        st.consecutive_failures = 0;
        st.open_until = None;
        st.probe_in_flight = false;
    }

    pub(crate) fn record_transport_failure(mut self) {
        self.finished = true;
        let mut st = self.breaker.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation != self.started_gen {
            return;
        }
        if self.is_probe {
            st.probe_in_flight = false;
            st.open_until = Some(Instant::now() + self.breaker.cooldown);
            return;
        }
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.open_until.is_none() && st.consecutive_failures >= self.breaker.failure_threshold {
            st.open_until = Some(Instant::now() + self.breaker.cooldown);
        }
    }
}

impl Drop for BreakerGuard<'_> {
    fn drop(&mut self) {
        if !self.finished && self.is_probe {
            let mut st = self.breaker.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.generation == self.started_gen {
                st.probe_in_flight = false;
            }
        }
    }
}

/// Shared HTTP client for gateway → identity and audit internal calls. They take
/// no token: internal ports are reachable only inside the deployment's network.
/// Domain modules keep their own request/response types; this only does transport.
#[derive(Clone)]
pub struct InternalHttpClient {
    client: reqwest::Client,
    breaker: TransportBreaker,
}

#[derive(Debug)]
pub enum InternalHttpError {
    /// Failed before sending the HTTP request (e.g. connection refused, DNS, TLS handshake).
    Connect(String),
    /// Short-circuited by the transport fail-fast circuit breaker before sending.
    CircuitOpen,
    /// Ambiguous transport error after connect (e.g. timeout or mid-stream IO reset).
    Network(String),
    /// Non-success HTTP status (body not decoded as domain type).
    HttpStatus {
        status: u16,
    },
    Decode(String),
}

impl InternalHttpError {
    /// True when the HTTP request was definitively never transmitted to the peer.
    pub fn is_definitive_not_sent(&self) -> bool {
        matches!(self, Self::Connect(_) | Self::CircuitOpen)
    }
}

fn classify_reqwest_error(err: reqwest::Error) -> InternalHttpError {
    if err.is_connect() {
        InternalHttpError::Connect(err.to_string())
    } else {
        InternalHttpError::Network(err.to_string())
    }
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
        Self::with_timeout_and_breaker(timeout, BREAKER_FAILURE_THRESHOLD, BREAKER_COOLDOWN)
    }

    pub(crate) fn with_timeout_and_breaker(
        timeout: Duration,
        failure_threshold: u32,
        cooldown: Duration,
    ) -> Self {
        crate::net::install_rustls_provider();
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to create reqwest client");

        Self {
            client,
            breaker: TransportBreaker::with_config(failure_threshold, cooldown),
        }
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
        let Some(guard) = self.breaker.before_request() else {
            return Err(InternalHttpError::CircuitOpen);
        };
        let span = client_span(&method, url);
        let mut req = self.client.request(method, url).timeout(timeout).json(body);
        if let Some(id) = request_id.filter(|s| !s.is_empty()) {
            req = req.header("X-Request-ID", id);
        }
        let mut response = match traced(req, &span).send().instrument(span.clone()).await {
            Ok(resp) => {
                guard.record_success();
                resp
            }
            Err(err) => {
                guard.record_transport_failure();
                return Err(classify_reqwest_error(err));
            }
        };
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
        let Some(guard) = self.breaker.before_request() else {
            return Err(InternalHttpError::CircuitOpen);
        };
        let span = client_span(&reqwest::Method::POST, url);
        let mut req = self.client.post(url).json(body);
        if let Some(id) = request_id.filter(|s| !s.is_empty()) {
            req = req.header("X-Request-ID", id);
        }

        let mut response = match traced(req, &span).send().instrument(span.clone()).await {
            Ok(resp) => resp,
            Err(err) => {
                guard.record_transport_failure();
                return Err(classify_reqwest_error(err));
            }
        };

        let status = response.status();
        span.record("http.response.status_code", status.as_u16());
        if !status.is_success() {
            drain_response_body(&mut response).await;
            guard.record_success();
            return Err(InternalHttpError::HttpStatus {
                status: status.as_u16(),
            });
        }

        let bytes = match finish_body_read(
            guard,
            read_bounded_body(&mut response, MAX_JSON_BODY_BYTES).await,
        ) {
            Ok(bytes) => bytes,
            Err(err @ BoundedBodyError::TooLarge(_)) => {
                return Err(InternalHttpError::Decode(err.to_string()));
            }
            Err(BoundedBodyError::Transport(msg)) => {
                return Err(InternalHttpError::Network(msg));
            }
        };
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

/// Failure while reading a bounded HTTP response body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedBodyError {
    /// Response exceeded `max_bytes` (protocol/size limit, not a transport outage).
    TooLarge(usize),
    /// Mid-stream IO or timeout error while reading body chunks.
    Transport(String),
}

impl std::fmt::Display for BoundedBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(max) => write!(f, "response body exceeds {max} bytes"),
            Self::Transport(msg) => f.write_str(msg),
        }
    }
}

impl From<BoundedBodyError> for String {
    fn from(err: BoundedBodyError) -> Self {
        err.to_string()
    }
}

/// Records a [`TransportBreaker`] outcome after [`read_bounded_body`]:
/// body-read IO/timeout errors count as transport failures, while successful
/// reads and size-limit errors record transport success.
pub(crate) fn finish_body_read(
    guard: BreakerGuard<'_>,
    res: Result<Vec<u8>, BoundedBodyError>,
) -> Result<Vec<u8>, BoundedBodyError> {
    match res {
        Ok(bytes) => {
            guard.record_success();
            Ok(bytes)
        }
        Err(err @ BoundedBodyError::TooLarge(_)) => {
            guard.record_success();
            Err(err)
        }
        Err(err @ BoundedBodyError::Transport(_)) => {
            guard.record_transport_failure();
            Err(err)
        }
    }
}

/// Reads an HTTP response body up to `max_bytes`, failing closed if exceeded.
pub(crate) async fn read_bounded_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(BoundedBodyError::TooLarge(max_bytes));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| BoundedBodyError::Transport(e.to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedBodyError::TooLarge(max_bytes));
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn internal_http_breaker_fails_fast_on_blackhole_and_recovers_via_half_open_probe() {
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
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if bh.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = InternalHttpClient::with_timeout_and_breaker(
            Duration::from_millis(40),
            5,
            Duration::from_millis(150),
        );
        let url = format!("http://{addr}/internal/admit");
        let payload = serde_json::json!({"x": 1});

        // 5 consecutive transport timeouts trip the breaker.
        for _ in 0..5 {
            let err = client
                .post_json::<_, serde_json::Value>(&url, &payload, Some("r"))
                .await
                .unwrap_err();
            assert!(matches!(err, InternalHttpError::Network(_)), "{err:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 5);

        // 6th call fails fast in 0ms without touching the blackholed socket.
        let started = Instant::now();
        let err = client
            .post_json::<_, serde_json::Value>(&url, &payload, Some("r"))
            .await
            .unwrap_err();
        assert!(matches!(err, InternalHttpError::CircuitOpen), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_millis(20),
            "open breaker must fail fast, took {:?}",
            started.elapsed()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 5);

        // Wait past cooldown, restore peer, and verify half-open probe succeeds and closes breaker.
        blackhole.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(180)).await;
        let ok: serde_json::Value = client
            .post_json(&url, &payload, Some("r"))
            .await
            .expect("half-open probe must recover");
        assert_eq!(ok["ok"], true);
        let ok2: serde_json::Value = client
            .post_json(&url, &payload, Some("r"))
            .await
            .expect("closed breaker serves normally");
        assert_eq!(ok2["ok"], true);
    }

    #[test]
    fn dropped_half_open_probe_guard_does_not_wedge_breaker() {
        let breaker = TransportBreaker::with_config(1, Duration::from_millis(20));
        breaker.before_request().unwrap().record_transport_failure();
        assert!(breaker.before_request().is_none());

        std::thread::sleep(Duration::from_millis(30));
        {
            let probe = breaker.before_request().expect("first half-open probe");
            assert!(
                breaker.before_request().is_none(),
                "second concurrent request must fail fast while probe is in flight"
            );
            drop(probe); // simulate cancelled request future
        }
        // Probe slot must be released on drop so the next caller can probe and recover.
        breaker
            .before_request()
            .expect("next caller can probe after cancelled probe")
            .record_success();
        assert!(breaker.before_request().is_some());
    }

    #[test]
    fn stale_probe_drop_does_not_clear_newer_generation_probe_flag() {
        let breaker = TransportBreaker::with_config(1, Duration::from_millis(20));

        // Request X starts in generation 0 before the breaker trips.
        let inflight_x = breaker.before_request().expect("gen 0 non-probe");
        // Another request trips the breaker in generation 0.
        breaker.before_request().unwrap().record_transport_failure();
        assert!(breaker.before_request().is_none());

        // Cooldown elapses: probe A acquires the half-open slot in generation 0.
        std::thread::sleep(Duration::from_millis(30));
        let stale_probe_a = breaker.before_request().expect("gen 0 probe A");
        assert!(stale_probe_a.is_probe);
        assert!(breaker.before_request().is_none());

        // Request X finishes successfully, closing the breaker and advancing to generation 1.
        inflight_x.record_success();

        // Generation 1 trips and cools down; probe B acquires the half-open slot in generation 1.
        breaker.before_request().unwrap().record_transport_failure();
        assert!(breaker.before_request().is_none());
        std::thread::sleep(Duration::from_millis(30));
        let active_probe_b = breaker.before_request().expect("gen 1 probe B");
        assert!(active_probe_b.is_probe);
        assert!(
            breaker.before_request().is_none(),
            "gen 1 probe B holds the half-open slot"
        );

        // Dropping stale gen 0 probe A MUST NOT clear gen 1's probe_in_flight flag.
        drop(stale_probe_a);
        assert!(
            breaker.before_request().is_none(),
            "stale probe drop must not clear newer generation's probe_in_flight"
        );

        // Completing gen 1 probe B closes the breaker cleanly.
        active_probe_b.record_success();
        assert!(breaker.before_request().is_some());
    }

    #[test]
    fn stale_probe_failure_does_not_trip_newer_generation() {
        let breaker = TransportBreaker::with_config(1, Duration::from_millis(20));

        let inflight_x = breaker.before_request().expect("gen 0 non-probe");
        breaker.before_request().unwrap().record_transport_failure();
        std::thread::sleep(Duration::from_millis(30));
        let stale_probe_a = breaker.before_request().expect("gen 0 probe A");

        // Request X recovers breaker -> generation 1.
        inflight_x.record_success();

        // Stale gen 0 probe failing MUST NOT re-open the healthy gen 1 breaker.
        stale_probe_a.record_transport_failure();
        assert!(
            breaker.before_request().is_some(),
            "stale probe failure must not trip newer generation"
        );
    }

    #[test]
    fn finish_body_read_trips_breaker_only_on_transport_errors() {
        let breaker = TransportBreaker::with_config(2, Duration::from_secs(60));

        // 1. Body-read transport errors count toward tripping the breaker.
        let g1 = breaker.before_request().unwrap();
        assert!(matches!(
            finish_body_read(g1, Err(BoundedBodyError::Transport("timeout".into()))),
            Err(BoundedBodyError::Transport(_))
        ));
        assert!(
            breaker.before_request().is_some(),
            "1/2 failures: still closed"
        );

        // 2. Size-limit error records transport success and resets consecutive failures.
        let g2 = breaker.before_request().unwrap();
        assert!(matches!(
            finish_body_read(g2, Err(BoundedBodyError::TooLarge(1024))),
            Err(BoundedBodyError::TooLarge(1024))
        ));

        // 3. One transport failure after size-limit reset does not trip threshold=2.
        let g3 = breaker.before_request().unwrap();
        let _ = finish_body_read(g3, Err(BoundedBodyError::Transport("reset".into())));
        assert!(breaker.before_request().is_some());

        // 4. Second consecutive body-read transport failure trips the breaker open.
        let g4 = breaker.before_request().unwrap();
        let _ = finish_body_read(g4, Err(BoundedBodyError::Transport("eof".into())));
        assert!(
            breaker.before_request().is_none(),
            "two consecutive body-read transport failures must trip breaker"
        );
    }
}
