use std::time::{Instant, SystemTime};

use pingora::upstreams::peer::HttpPeer;
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::telemetry::redact_query;

/// Pre-resolved upstream request data applied inside Pingora's
/// `upstream_request_filter` hook (after connection setup, right before sending
/// headers upstream).
#[derive(Clone)]
pub struct PendingUpstream {
    pub service: String,
    pub authority: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub content_digest: Option<String>,
    pub peer_trusted: bool,
}

pub struct GatewayContext {
    pub start: Instant,
    /// Wall clock at arrival: an audit event's `occurred_at`.
    pub received_at: SystemTime,
    pub route: Option<String>,
    pub method: Option<String>,
    pub request_id: Option<String>,
    pub request_origin: Option<String>,
    /// True when the client connected over HTTPS (direct TLS or trusted `X-Forwarded-Proto: https`).
    pub is_https: bool,
    /// True for authenticated routes (kind/user routes and `/access/routes`), emitting `Cache-Control: no-store`.
    pub authenticated: bool,
    pub root_span: Option<Span>,
    /// Child OTel `CLIENT` span for the active proxied upstream hop.
    pub upstream_span: Option<Span>,
    pub upstream_peer: Option<Box<HttpPeer>>,
    pub pending_upstream: Option<PendingUpstream>,
    pub upstream_service: Option<String>,
    pub upstream_started_at: Option<Instant>,
    pub upstream_status: Option<u16>,
    pub body_bytes: u64,
    /// True when the request body was already prebuffered into Pingora's retry
    /// buffer to compute `Content-Digest` before signing.
    pub body_prebuffered: bool,
    pub rate_limit: Option<crate::rate_limit::RateLimitInfo>,
    /// Who presented the request, for the request log. Never a secret.
    pub credential: crate::pipeline::RequestCredential,
    /// Set once an audit intent is attempted. The logging phase turns it into the outcome.
    pub audit: Option<crate::audit::AuditState>,
    /// The audited route is a user route: a service may name the tree it changed.
    pub audit_user_route: bool,
    /// The matched service's `max_body_bytes`.
    pub max_body_bytes: u64,
    /// The upstream peer was handed to Pingora: the service may have been called.
    pub forwarded: bool,
}

impl Default for GatewayContext {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayContext {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            received_at: SystemTime::now(),
            route: None,
            method: None,
            request_id: None,
            request_origin: None,
            is_https: false,
            authenticated: false,
            root_span: None,
            upstream_span: None,
            upstream_peer: None,
            pending_upstream: None,
            upstream_service: None,
            upstream_started_at: None,
            upstream_status: None,
            body_bytes: 0,
            body_prebuffered: false,
            rate_limit: None,
            credential: Default::default(),
            audit: None,
            audit_user_route: false,
            max_body_bytes: 0,
            forwarded: false,
        }
    }

    pub fn route_label(&self) -> &str {
        self.route.as_deref().unwrap_or("unmatched")
    }

    pub fn method_label(&self) -> &str {
        self.method.as_deref().unwrap_or("UNKNOWN")
    }

    /// The request's HTTP server span. `query` is the raw query (`None` without
    /// one), redacted into `url.query`; `scheme` is the client's ([`url_scheme`]).
    /// `parent_cx` is attached only when extracted from a `TRUSTED_PROXIES` peer (`B-3`).
    ///
    /// [`url_scheme`]: crate::client_ip::TrustedProxies::url_scheme
    pub fn ensure_root_span(
        &mut self,
        method: &str,
        scheme: &str,
        path: &str,
        query: Option<&str>,
        parent_cx: Option<opentelemetry::Context>,
    ) -> Span {
        if let Some(ref span) = self.root_span {
            return span.clone();
        }

        let span = tracing::info_span!(
            parent: None,
            "http",
            otel.kind = "server",
            otel.name = %method,
            http.request.method = %method,
            url.scheme = %scheme,
            url.path = %path,
            url.query = tracing::field::Empty,
            http.route = tracing::field::Empty,
            plat5.member_id = tracing::field::Empty,
            plat5.user_id = tracing::field::Empty,
            plat5.root_id = tracing::field::Empty,
            plat5.node_id = tracing::field::Empty,
            request_id = tracing::field::Empty,
            http.response.status_code = tracing::field::Empty,
            jwt.kid = tracing::field::Empty,
            error.type = tracing::field::Empty,
        );
        if let Some(cx) = parent_cx {
            let _ = span.set_parent(cx);
        }
        if let Some(query) = query.filter(|q| !q.is_empty()) {
            span.record("url.query", redact_query(query).as_str());
        }
        self.root_span = Some(span.clone());
        span
    }

    pub fn root_span(&self) -> Option<Span> {
        self.root_span.as_ref().cloned()
    }

    pub fn finish_upstream_span(&mut self) {
        self.upstream_span = None;
    }

    pub fn finish_root_span(&mut self) {
        self.root_span = None;
    }
}
