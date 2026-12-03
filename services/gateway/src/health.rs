use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use http::{HeaderValue, Response, StatusCode};
use pingora::apps::http_app::{HttpServer, ServeHttp};
use pingora::modules::http::compression::ResponseCompressionBuilder;
use pingora::protocols::http::ServerSession;
use prometheus::{Encoder, TextEncoder};
use tracing::warn;

use crate::auth::MultiIssuerValidator;
use crate::control_plane::Snapshot;
use crate::rate_limit::RateLimiter;

/// Shared state for health checks and metrics endpoints.
pub struct HealthState {
    start_time: Instant,
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    jwt_validators: MultiIssuerValidator,
    limiter: RateLimiter,
    draining: Arc<AtomicBool>,
}

impl HealthState {
    pub fn new(
        snapshot: Arc<ArcSwapOption<Snapshot>>,
        jwt_validators: MultiIssuerValidator,
        limiter: RateLimiter,
        draining: Arc<AtomicBool>,
    ) -> Self {
        Self {
            start_time: Instant::now(),
            snapshot,
            jwt_validators,
            limiter,
            draining,
        }
    }
}

/// HTTP app that serves `/health/live`, `/health/ready`, and `/metrics` endpoints.
pub struct HealthHttpApp {
    state: Arc<HealthState>,
}

impl HealthHttpApp {
    pub fn new(state: Arc<HealthState>) -> Self {
        Self { state }
    }
}

#[async_trait]
impl ServeHttp for HealthHttpApp {
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        let method = http_session.req_header().method.clone();
        let path = http_session.req_header().uri.path().to_string();

        match (method.as_str(), path.as_str()) {
            ("GET", "/health/live") => self.live_response(),
            ("GET", "/health/ready") => self.ready_response().await,
            ("GET", "/metrics") => self.metrics_response(),
            _ => build_response(StatusCode::NOT_FOUND, "text/plain", b"Not Found".to_vec()),
        }
    }
}

impl HealthHttpApp {
    fn live_response(&self) -> Response<Vec<u8>> {
        let body = serde_json::json!({ "status": "healthy" })
            .to_string()
            .into_bytes();
        build_response(StatusCode::OK, "application/json", body)
    }

    async fn ready_response(&self) -> Response<Vec<u8>> {
        let uptime_ms = self.state.start_time.elapsed().as_millis() as u64;
        let draining = self.state.draining.load(Ordering::Acquire);
        let config_ready = self.state.snapshot.load_full().is_some();
        let jwks_ready = self.state.jwt_validators.is_ready();
        let valkey_ready =
            !self.state.limiter.is_enabled() || self.state.limiter.ping().await.is_ok();

        // Rate limiting fails open when Valkey is down, so config, JWKS, and
        // non-draining state gate readiness.
        let (status, http_status) = if !draining && config_ready && jwks_ready {
            ("healthy", StatusCode::OK)
        } else {
            ("unhealthy", StatusCode::SERVICE_UNAVAILABLE)
        };

        let body = serde_json::json!({
            "status": status,
            "uptime_ms": uptime_ms,
            "checks": {
                "config_ready": config_ready,
                "jwks_ready": jwks_ready,
                "valkey_ready": valkey_ready,
                "draining": draining
            }
        })
        .to_string()
        .into_bytes();

        build_response(http_status, "application/json", body)
    }

    fn metrics_response(&self) -> Response<Vec<u8>> {
        let encoder = TextEncoder::new();
        let metric_families = prometheus::gather();
        let mut buffer = Vec::new();
        if let Err(err) = encoder.encode(&metric_families, &mut buffer) {
            warn!(error = %err, "failed to encode prometheus metrics");
            return build_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                b"metrics encode error".to_vec(),
            );
        }
        build_response(StatusCode::OK, encoder.format_type(), buffer)
    }
}

fn build_response(status: StatusCode, content_type: &str, body: Vec<u8>) -> Response<Vec<u8>> {
    let len = body.len();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(content_type) {
        headers.insert(http::header::CONTENT_TYPE, ct);
    }
    if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(http::header::CONTENT_LENGTH, cl);
    }
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

/// The HttpServer for HealthHttpApp with compression enabled.
pub type HealthServer = HttpServer<HealthHttpApp>;

pub fn new_health_server(state: Arc<HealthState>) -> HealthServer {
    let mut server = HealthServer::new_app(HealthHttpApp::new(state));
    server.add_module(ResponseCompressionBuilder::enable(7));
    server
}
