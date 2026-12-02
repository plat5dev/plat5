use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use http::Response;
use pingora::apps::http_app::{HttpServer, ServeHttp};
use pingora::modules::http::compression::ResponseCompressionBuilder;
use pingora::protocols::http::ServerSession;
use prometheus::{Encoder, TextEncoder};
use std::sync::Arc;
use std::time::Instant;

use crate::auth::MultiIssuerValidator;
use crate::control_plane::Snapshot;
use crate::rate_limit::RateLimiter;

/// Shared state for health checks and metrics endpoints.
pub struct HealthState {
    start_time: Instant,
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    jwt_validators: MultiIssuerValidator,
    limiter: RateLimiter,
}

impl HealthState {
    pub fn new(
        snapshot: Arc<ArcSwapOption<Snapshot>>,
        jwt_validators: MultiIssuerValidator,
        limiter: RateLimiter,
    ) -> Self {
        Self {
            start_time: Instant::now(),
            snapshot,
            jwt_validators,
            limiter,
        }
    }
}

/// HTTP app that serves /health/live, /health/ready, and /metrics endpoints.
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
            _ => Response::builder()
                .status(404)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CONTENT_LENGTH, "Not Found".len())
                .body(b"Not Found".to_vec())
                .unwrap(),
        }
    }
}

impl HealthHttpApp {
    fn live_response(&self) -> Response<Vec<u8>> {
        let body_str = serde_json::json!({ "status": "healthy" }).to_string();
        Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, body_str.len())
            .body(body_str.into_bytes())
            .unwrap()
    }

    async fn ready_response(&self) -> Response<Vec<u8>> {
        let uptime_ms = self.state.start_time.elapsed().as_millis() as u64;
        let config_ready = self.state.snapshot.load_full().is_some();
        let jwks_ready = self.state.jwt_validators.is_ready();
        let valkey_ready =
            !self.state.limiter.is_enabled() || self.state.limiter.ping().await.is_ok();

        // Rate limiting fails open when Valkey is down, so config and JWKS gate readiness.
        let (status, http_status) = if config_ready && jwks_ready {
            ("healthy", 200)
        } else {
            ("unhealthy", 503)
        };

        let body_str = serde_json::json!({
            "status": status,
            "uptime_ms": uptime_ms,
            "checks": {
                "config_ready": config_ready,
                "jwks_ready": jwks_ready,
                "valkey_ready": valkey_ready
            }
        })
        .to_string();

        Response::builder()
            .status(http_status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, body_str.len())
            .body(body_str.into_bytes())
            .unwrap()
    }

    fn metrics_response(&self) -> Response<Vec<u8>> {
        let encoder = TextEncoder::new();
        let metric_families = prometheus::gather();
        let mut buffer = vec![];
        encoder.encode(&metric_families, &mut buffer).unwrap();

        Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, encoder.format_type())
            .header(http::header::CONTENT_LENGTH, buffer.len())
            .body(buffer)
            .unwrap()
    }
}

/// The HttpServer for HealthHttpApp with compression enabled.
pub type HealthServer = HttpServer<HealthHttpApp>;

pub fn new_health_server(state: Arc<HealthState>) -> HealthServer {
    let mut server = HealthServer::new_app(HealthHttpApp::new(state));
    server.add_module(ResponseCompressionBuilder::enable(7));
    server
}
