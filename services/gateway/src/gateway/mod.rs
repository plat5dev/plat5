mod context;
mod logging;
mod response;
mod route_checks;
pub mod signing;
mod upstream;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use opentelemetry::global;
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::{Status, TraceContextExt};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorSource, ErrorType, Result};
use sha2::{Digest, Sha256};
use tracing::{debug, warn, Instrument};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

use crate::audit::{self, Audit, AuditState};
use crate::auth::admit::{AdmitCache, HttpAdmit};
use crate::auth::invalidations::InvalidationTracker;
use crate::auth::{AuthError, Authenticator, MultiIssuerValidator};
use crate::authorizer::{AuthorizerCache, HttpAuthorizer};
use crate::client_ip::TrustedProxies;
use crate::config::GatewayConfig;
use crate::control_plane::Snapshot;
use crate::cors::CorsPolicy;
use crate::error::ApiError;
use crate::internal_http::InternalHttpClient;
use crate::metrics;
use crate::pipeline::{
    forward, Admitted, Caller, GatewayPipeline, Limit, Pipeline, Refused, Rejection,
};
use crate::rate_limit::RateLimiter;
use crate::route_map::{canonicalize_path, Matched, Scope};

pub use context::GatewayContext;

const ROUTE_CHECKS_PATH: &str = "/access/routes";
/// Matches Pingora's `FixedBuffer` `BODY_BUF_LIMIT` (64 KiB) so prebuffered
/// bodies are guaranteed to replay upstream without truncation.
const MAX_DIGEST_BUFFER_BYTES: u64 = 64 * 1024;

pub struct Gateway {
    authenticator: Authenticator,
    pipeline: GatewayPipeline,
    /// Routes and rate limits from the control plane, swapped whole on each change.
    /// `None` until the first snapshot arrives after boot.
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    cors: Arc<CorsPolicy>,
    audit: Audit,
    trusted_proxies: TrustedProxies,
    upstream_signer: Option<signing::UpstreamSigner>,
    upstream_resolver: upstream::PeerResolver,
}

impl Gateway {
    pub fn new(
        cfg: &GatewayConfig,
        jwt_validators: MultiIssuerValidator,
        snapshot: Arc<ArcSwapOption<Snapshot>>,
        limiter: RateLimiter,
        audit: Audit,
        invalidations: InvalidationTracker,
    ) -> Self {
        let admit = HttpAdmit::new(&cfg.identity_internal_url, InternalHttpClient::new());
        let upstream_resolver = upstream::PeerResolver::new();
        let authorizer_resolver = upstream::PeerResolver::new();
        let authorizer = AuthorizerCache::with_tracker(
            HttpAuthorizer::new(authorizer_resolver),
            invalidations.clone(),
        );
        let cors = Arc::new(CorsPolicy::new(
            cfg.cors_allowed_origins.clone(),
            &cfg.cors_allowed_headers,
        ));
        Self {
            authenticator: Authenticator::new(jwt_validators),
            pipeline: Pipeline::with_authorizer(
                AdmitCache::with_tracker(
                    admit,
                    cfg.admit_cache_ttl,
                    cfg.admit_negative_cache_ttl,
                    invalidations,
                ),
                limiter,
                Limit {
                    requests: cfg.rate_limit_auth_failure_requests,
                    window_seconds: cfg.rate_limit_auth_failure_window_seconds,
                },
                authorizer,
            ),
            snapshot,
            cors,
            audit,
            trusted_proxies: cfg.trusted_proxies.clone(),
            upstream_signer: cfg.upstream_signer.clone(),
            upstream_resolver,
        }
    }

    /// The process CORS policy.
    fn cors(&self) -> &CorsPolicy {
        &self.cors
    }

    /// CORS preflight: 204 with no body. A 204 has no body by definition, so the
    /// response is complete after the headers and the connection can be reused.
    async fn handle_preflight(&self, session: &mut Session, ctx: &GatewayContext) -> Result<bool> {
        let mut header = ResponseHeader::build(204, None)?;
        response::apply_security_headers(&mut header, ctx.is_https, false, false)?;
        self.cors()
            .apply_preflight(&mut header, ctx.request_origin.as_deref())?;
        session
            .write_response_header(Box::new(header), true)
            .await?;
        Ok(true)
    }

    async fn reject_oversized_content_length(
        &self,
        session: &mut Session,
        ctx: &GatewayContext,
    ) -> Result<Option<bool>> {
        let Some(content_length) = session.req_header().headers.get("content-length") else {
            return Ok(None);
        };
        let Ok(len_str) = content_length.to_str() else {
            return Ok(None);
        };
        let Ok(len) = len_str.parse::<u64>() else {
            return Ok(None);
        };
        if len <= ctx.max_body_bytes {
            return Ok(None);
        }
        warn!(
            content_length = len,
            max_body_size = ctx.max_body_bytes,
            "request body too large"
        );
        Ok(Some(
            response::write_json_error(
                self.cors(),
                session,
                ctx,
                413,
                ApiError::payload_too_large(ctx.max_body_bytes),
            )
            .await?,
        ))
    }

    async fn prepare_upstream(
        &self,
        session: &mut Session,
        ctx: &mut GatewayContext,
        snapshot: &Snapshot,
        matched: &Matched,
        request_id: &str,
        peer_trusted: bool,
    ) -> Result<bool> {
        let route = &matched.route;
        let cors = self.cors();
        ctx.authenticated = route.scope != Scope::Public;

        let ip = client_ip(session, &self.trusted_proxies);
        let presented = match route.scope {
            // No credential is read on a public route.
            Scope::Public => Err(AuthError::MissingAuthorization),
            _ => {
                self.authenticator
                    .present(session.req_header(), &snapshot.policy_claims)
                    .await
            }
        };
        let decided = self
            .pipeline
            .decide_with_authorizer(
                matched,
                &ip,
                presented,
                &mut ctx.credential,
                snapshot.authz_mode,
                snapshot.authorizer.as_ref(),
                request_id,
            )
            .await;
        let audited = self.audit.enabled() && route.audit;
        let passed = match decided {
            Ok(passed) => passed,
            Err(Refused { rejection, caller }) => {
                if let Some(caller) = &caller {
                    upstream::record_admission_span(ctx, caller);
                }
                if let Some(caller) = &caller {
                    match &rejection {
                        Rejection::Denied => {
                            logging::log_permission_denied(ctx, route, caller);
                            if audited {
                                let intent =
                                    audit_intent(session, ctx, matched, caller, request_id, &ip);
                                self.audit.send_rejected(
                                    intent,
                                    rejection.status(),
                                    request_context(ctx),
                                );
                            }
                        }
                        Rejection::BadPathParam if audited => {
                            let intent =
                                audit_intent(session, ctx, matched, caller, request_id, &ip);
                            self.audit.send_rejected(
                                intent,
                                rejection.status(),
                                request_context(ctx),
                            );
                        }
                        _ => {}
                    }
                }
                return response::write_rejection(cors, session, ctx, route, rejection).await;
            }
        };
        ctx.rate_limit = passed.rate_limit;
        let admitted = passed.admitted;
        let caller = match &admitted {
            Admitted::Caller(c) => Some(c),
            Admitted::Public => None,
        };
        if let Some(caller) = caller {
            upstream::record_admission_span(ctx, caller);
        }

        let forwarding = match forward(matched, &admitted) {
            Ok(f) => f,
            Err(rejection) => {
                if let (Some(caller), true) = (caller, audited) {
                    let intent = audit_intent(session, ctx, matched, caller, request_id, &ip);
                    self.audit
                        .send_rejected(intent, rejection.status(), request_context(ctx));
                }
                return response::write_rejection(cors, session, ctx, route, rejection).await;
            }
        };

        // When upstream signing v2 is enabled, compute SHA-256 Content-Digest
        // for empty and non-streaming bodies up to Pingora's 64 KiB replay buffer.
        let content_digest = if self.upstream_signer.is_some() {
            match prebuffer_body_digest(session, ctx).await {
                Ok(digest) => digest,
                Err(BodyDigestError::TooLarge) => {
                    return response::write_json_error(
                        cors,
                        session,
                        ctx,
                        413,
                        ApiError::payload_too_large(ctx.max_body_bytes),
                    )
                    .await;
                }
                Err(BodyDigestError::Io(err)) => return Err(err),
            }
        } else {
            None
        };

        // Audited: in sync mode nothing reaches the service unless the intent
        // is written; in async mode the intent is held until the logging phase
        // sends one completed event (docs/concepts/audit.md#delivery).
        if let (Some(caller), true) = (caller, audited) {
            let intent = audit_intent(session, ctx, matched, caller, request_id, &ip);
            ctx.audit_user_route = route.scope == Scope::User;
            if self.audit.is_async() {
                ctx.audit = Some(AuditState {
                    occurred_at: Some(intent.occurred_at.clone()),
                    intent: Some(intent),
                    ..AuditState::default()
                });
            } else {
                match self.audit.write_intent(&intent).await {
                    Ok(()) => {
                        ctx.audit = Some(AuditState {
                            occurred_at: Some(intent.occurred_at.clone()),
                            ..AuditState::default()
                        });
                    }
                    Err(err) => {
                        // Only arm a bounded cleanup PATCH when the PUT failed
                        // ambiguously (timeout / mid-stream IO) and may have
                        // committed unseen. Definitive refusals (connect refused,
                        // 4xx/5xx, open breaker) must NOT amplify outages with
                        // background PATCH retries.
                        if err == audit::IntentNotWritten::Ambiguous {
                            ctx.audit = Some(AuditState {
                                occurred_at: Some(intent.occurred_at.clone()),
                                cleanup_only: true,
                                ..AuditState::default()
                            });
                        }
                        return response::write_rejection(
                            cors,
                            session,
                            ctx,
                            route,
                            Rejection::Unavailable,
                        )
                        .await;
                    }
                }
            }
        }

        if let Err(err) = upstream::prepare_upstream_peer(
            session,
            ctx,
            route,
            forwarding,
            content_digest,
            peer_trusted,
            &self.upstream_resolver,
        )
        .await
        {
            let (status, error) = match err {
                upstream::UpstreamError::Internal => (500, ApiError::internal_error()),
                upstream::UpstreamError::BadUpstream => (502, ApiError::service_unavailable()),
            };
            return response::write_json_error(cors, session, ctx, status, error).await;
        }
        Ok(false)
    }
}

enum BodyDigestError {
    TooLarge,
    Io(Box<Error>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestPlan {
    /// Request has no body (no `Transfer-Encoding`, `Content-Length` absent or `0`).
    Empty,
    /// Buffer up to 64 KiB into Pingora's retry buffer and compute its SHA-256 digest.
    Buffer,
    /// Stream without prebuffering (`Content-Digest` omitted).
    Stream,
}

fn plan_body_digest(
    has_transfer_encoding: bool,
    content_length: Option<u64>,
    max_body_bytes: u64,
) -> DigestPlan {
    if has_transfer_encoding {
        if max_body_bytes <= MAX_DIGEST_BUFFER_BYTES {
            DigestPlan::Buffer
        } else {
            DigestPlan::Stream
        }
    } else {
        match content_length {
            Some(0) | None => DigestPlan::Empty,
            Some(len) if len <= MAX_DIGEST_BUFFER_BYTES && len <= max_body_bytes => {
                DigestPlan::Buffer
            }
            Some(_) => DigestPlan::Stream,
        }
    }
}

fn finalize_prebuffered_digest(total: u64, truncated: bool, hasher: Sha256) -> Option<String> {
    if truncated {
        return None;
    }
    if total == 0 {
        return Some(signing::content_digest(b""));
    }
    let sum: [u8; 32] = hasher.finalize().into();
    Some(signing::content_digest_from_hash(sum))
}

/// Computes the RFC 9530 SHA-256 `Content-Digest` for `X-Plat5-Signature v2`.
///
/// Emits the empty-body SHA-256 digest when the body is known to be empty or
/// buffers to 0 bytes without truncation; buffers non-streaming bodies up to
/// 64 KiB into Pingora's retry buffer; and returns `Ok(None)` only for streamed
/// `> 64 KiB` bodies, chunked bodies on routes with `max_body_bytes > 64 KiB`,
/// or truncated retry buffers.
async fn prebuffer_body_digest(
    session: &mut Session,
    ctx: &mut GatewayContext,
) -> std::result::Result<Option<String>, BodyDigestError> {
    let has_te = session
        .req_header()
        .headers
        .contains_key("transfer-encoding");
    let content_length = session
        .req_header()
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    match plan_body_digest(has_te, content_length, ctx.max_body_bytes) {
        DigestPlan::Empty => return Ok(Some(signing::content_digest(b""))),
        DigestPlan::Stream => return Ok(None),
        DigestPlan::Buffer => {}
    }

    session.as_mut().enable_retry_buffering();
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    while let Some(chunk) = session
        .read_request_body()
        .await
        .map_err(BodyDigestError::Io)?
    {
        total = total.saturating_add(chunk.len() as u64);
        ctx.body_bytes = total;
        if total > ctx.max_body_bytes {
            warn!(
                body_bytes = total,
                max_body_size = ctx.max_body_bytes,
                "request body exceeded maximum during digest buffering"
            );
            return Err(BodyDigestError::TooLarge);
        }
        hasher.update(&chunk);
    }
    ctx.body_prebuffered = true;
    Ok(finalize_prebuffered_digest(
        total,
        session.as_ref().retry_buffer_truncated(),
        hasher,
    ))
}

struct RequestHeaderExtractor<'a>(&'a pingora::http::HMap);

impl Extractor for RequestHeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

/// The request's trace, for a write that lands after the response.
fn request_context(ctx: &GatewayContext) -> opentelemetry::Context {
    ctx.root_span()
        .map(|span| span.context())
        .unwrap_or_default()
}

fn peer_ip(session: &Session) -> Option<IpAddr> {
    session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .map(|sock| sock.ip())
}

/// The client IP for audit and the IP limits ([`client_ip`]). A peer that is
/// not an inet socket is used as is.
pub(super) fn client_ip(session: &Session, trusted: &TrustedProxies) -> String {
    let Some(addr) = session.client_addr() else {
        return "unknown".to_string();
    };
    let Some(sock) = addr.as_inet() else {
        return addr.to_string();
    };
    let forwarded_for = session
        .req_header()
        .headers
        .get_all("x-forwarded-for")
        .iter()
        .map(http::HeaderValue::as_bytes);
    let ip: IpAddr = trusted.client_ip(sock.ip(), forwarded_for);
    ip.to_string()
}

/// `url.scheme` for the request's span ([`TrustedProxies::url_scheme`]).
fn url_scheme(session: &Session, trusted: &TrustedProxies) -> &'static str {
    let peer = peer_ip(session);
    let tls = session
        .digest()
        .is_some_and(|digest| digest.ssl_digest.is_some());
    let forwarded_proto = session
        .req_header()
        .headers
        .get_all("x-forwarded-proto")
        .iter()
        .map(http::HeaderValue::as_bytes);
    trusted.url_scheme(peer, tls, forwarded_proto)
}

/// The intent for an audited request: the chain and who acted. Chain params'
/// values are slugs or ids as typed, so they stay out of `params`: their nodes are
/// in `nodes`.
fn audit_intent(
    session: &Session,
    ctx: &GatewayContext,
    matched: &Matched,
    caller: &Caller,
    request_id: &str,
    ip: &str,
) -> audit::Intent {
    let nodes_slice: Vec<&str> = caller.nodes().iter().map(|n| n.id.as_str()).collect();
    let resource = matched.route.resource.as_ref().and_then(|res| {
        let filled = res
            .id
            .fill_resource_id(crate::route_map::Values {
                nodes: &nodes_slice,
                member_id: caller.member_id(),
                user_id: caller.user_id(),
                params: &matched.params,
            })
            .ok()?;
        let formatted = format!("{}:{filled}", res.r#type);
        audit::parse_resource(formatted.as_bytes())
    });
    audit::Intent {
        request_id: request_id.to_string(),
        occurred_at: audit::rfc3339_millis(ctx.received_at),
        nodes: caller.nodes().to_vec(),
        resource,
        actor: audit::Actor {
            r#type: if caller.member_id().is_some() {
                "member"
            } else {
                "user"
            },
            member_id: caller.member_id().map(str::to_string),
            user_id: caller.user_id().map(str::to_string),
            auth_type: caller.auth_type.as_str(),
            key_id: caller.key_id.clone(),
            actor_ref: None,
        },
        service: matched.route.service.clone(),
        method: matched.route.method.clone(),
        route: matched.route.path.clone(),
        params: matched.params.clone(),
        ip: ip.to_string(),
        user_agent: session
            .req_header()
            .headers
            .get("user-agent")
            .map(|v| audit::user_agent(v.as_bytes())),
    }
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = GatewayContext;

    fn new_ctx(&self) -> Self::CTX {
        GatewayContext::new()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let path = session.req_header().uri.path().to_string();
        let method = session.req_header().method.as_str().to_string();
        ctx.method = Some(method.clone());
        ctx.request_origin = session
            .req_header()
            .headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let query = session.req_header().uri.query().map(str::to_string);
        let peer_trusted = self.trusted_proxies.trusts_peer(peer_ip(session));
        let scheme = url_scheme(session, &self.trusted_proxies);
        ctx.is_https = scheme == "https";

        // B-3: extract inbound `traceparent` ONLY when the TCP peer is in TRUSTED_PROXIES.
        let parent_cx = if peer_trusted {
            let extracted = global::get_text_map_propagator(|propagator| {
                propagator.extract(&RequestHeaderExtractor(&session.req_header().headers))
            });
            extracted
                .span()
                .span_context()
                .is_valid()
                .then_some(extracted)
        } else {
            None
        };

        let root_span = ctx.ensure_root_span(&method, scheme, &path, query.as_deref(), parent_cx);
        let span = tracing::info_span!(parent: &root_span, "gateway.request_filter");

        async {
            let request_id = Uuid::new_v4().to_string();
            ctx.request_id = Some(request_id.clone());
            if let Some(ref span) = ctx.root_span {
                span.record("request_id", request_id.as_str());
            }

            if session.req_header().method == http::Method::OPTIONS {
                return self.handle_preflight(session, ctx).await;
            }

            // Canonicalize and validate path segments BEFORE matching `/access/routes`
            // or any snapshot route (closes `%73ettings` smuggling & traversal).
            let Ok(segments) = canonicalize_path(&path) else {
                warn!("rejected malformed or disallowed path segment");
                return response::write_json_error(
                    self.cors(),
                    session,
                    ctx,
                    400,
                    ApiError::invalid_request(),
                )
                .await;
            };
            let canonical_path = segments.join("/");

            let Some(snapshot) = self.snapshot.load_full() else {
                warn!("control-plane snapshot not yet loaded");
                return response::write_json_error(
                    self.cors(),
                    session,
                    ctx,
                    503,
                    ApiError::service_unavailable(),
                )
                .await;
            };

            // Route checks: the gateway's own answer. No route matches the path.
            if session.req_header().method == http::Method::POST
                && canonical_path == ROUTE_CHECKS_PATH
            {
                return self.handle_route_checks(session, ctx, &snapshot).await;
            }

            // Unmatched: 404, not counted by the failed-auth limiter.
            let Some(matched) = snapshot.routes.find_route_segments(&segments, &method) else {
                warn!("no matching route");
                return response::write_json_error(
                    self.cors(),
                    session,
                    ctx,
                    404,
                    ApiError::not_found(),
                )
                .await;
            };

            let route = &matched.route;
            ctx.route = Some(route.path.clone());
            ctx.max_body_bytes = route.max_body_bytes;
            if let Some(ref span) = ctx.root_span {
                span.record("http.route", route.path.as_str());
                span.context()
                    .span()
                    .update_name(format!("{} {}", method, route.path));
            }
            if let Some(done) = self.reject_oversized_content_length(session, ctx).await? {
                return Ok(done);
            }
            self.prepare_upstream(session, ctx, &snapshot, &matched, &request_id, peer_trusted)
                .await
        }
        .instrument(span)
        .await
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let root_span = ctx.root_span();
        let _root_guard = root_span.as_ref().map(|span| span.enter());

        apply_staged_upstream(upstream_request, ctx, self.upstream_signer.as_ref())
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if ctx.body_prebuffered {
            return Ok(());
        }
        if let Some(chunk) = body {
            ctx.body_bytes = ctx.body_bytes.saturating_add(chunk.len() as u64);
            if ctx.body_bytes > ctx.max_body_bytes {
                warn!(
                    body_bytes = ctx.body_bytes,
                    max_body_size = ctx.max_body_bytes,
                    "request body exceeded maximum during streaming"
                );
                return Err(Error::new(ErrorType::HTTPStatus(413)));
            }
        }
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };

        if code > 0 && session.response_written().is_none() {
            let error = match code {
                413 => ApiError::payload_too_large(ctx.max_body_bytes),
                502 => ApiError::service_unavailable(),
                _ => ApiError::internal_error(),
            };
            if let Err(err) =
                response::send_json_error(self.cors(), session, ctx, code, error).await
            {
                warn!(
                    status = code,
                    error = %err,
                    "failed to send error response to downstream"
                );
            }
        }

        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let root_span = ctx.root_span();
        let _root_guard = root_span.as_ref().map(|span| span.enter());

        select_upstream_peer(ctx)
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let root_span = ctx.root_span();
        let _root_guard = root_span.as_ref().map(|span| span.enter());

        let upstream_status = upstream_response.status.as_u16();
        ctx.upstream_status = Some(upstream_status);
        if let Some(ref span) = ctx.upstream_span {
            span.record("http.response.status_code", upstream_status);
            if upstream_status >= 500 {
                span.set_status(Status::error(""));
            }
        }

        if let Some(ref request_id) = ctx.request_id {
            upstream_response.insert_header("X-Request-ID", request_id)?;
        }

        let is_json = response::is_json_content_type(upstream_response);
        response::apply_security_headers(
            upstream_response,
            ctx.is_https,
            ctx.authenticated,
            is_json,
        )?;
        if let Some(ref info) = ctx.rate_limit {
            response::apply_rate_limit_headers(upstream_response, info)?;
        }

        upstream_response.remove_header("alt-svc");

        // A service's audit headers never reach the client, audited route or not.
        let header = |name: &str| {
            upstream_response
                .headers
                .get(name)
                .map(|v| v.as_bytes().to_vec())
        };
        let details = header(audit::DETAILS_HEADER);
        let created = header(audit::CREATED_HEADER);
        let resource = header(audit::RESOURCE_HEADER);
        let named_node_ids = header(audit::NODES_HEADER);
        let named_member = header(audit::MEMBER_HEADER);
        let service_headers: Vec<_> = upstream_response
            .headers
            .keys()
            .filter(|name| name.as_str().starts_with(audit::SERVICE_HEADER_PREFIX))
            .cloned()
            .collect();
        for name in service_headers {
            upstream_response.remove_header(&name);
        }
        let route_label = ctx.route_label().to_string();
        let user_route = ctx.audit_user_route;
        if let Some(state) = ctx.audit.as_mut() {
            state.upstream_status = Some(upstream_status);
            if let Some(raw) = details {
                state.details = audit::parse_details(&raw);
                if state.details.is_none() {
                    warn!(
                        route = %route_label,
                        "ignoring audit details that are not one ASCII JSON object within 4096 bytes"
                    );
                }
            }
            if let Some(raw) = created {
                state.created_id = audit::parse_id(&raw);
                if state.created_id.is_none() {
                    warn!(route = %route_label, "ignoring an invalid audit created id");
                }
            }
            if let Some(raw) = resource {
                if (200..300).contains(&upstream_status) {
                    state.resource = audit::parse_resource(&raw);
                    if state.resource.is_none() {
                        warn!(route = %route_label, "ignoring an invalid audit resource header");
                    }
                } else {
                    warn!(
                        route = %route_label,
                        status = upstream_status,
                        "ignoring audit resource header on non-2xx response"
                    );
                }
            }
            // Named nodes add logs only on a user route's success, and only as a pair.
            if named_node_ids.is_some() || named_member.is_some() {
                let pair = named_node_ids
                    .as_deref()
                    .and_then(audit::parse_nodes)
                    .zip(named_member.as_deref().and_then(audit::parse_id));
                if user_route && (200..300).contains(&upstream_status) && pair.is_some() {
                    state.named = pair;
                } else {
                    warn!(
                        route = %route_label,
                        status = upstream_status,
                        "ignoring audit nodes and member: not a pair on a user route's success"
                    );
                }
            }
        }
        // The gateway owns CORS: strip any upstream Access-Control-* headers
        // before applying the gateway's own CORS policy (Level 3.6).
        CorsPolicy::strip_upstream_headers(upstream_response);
        self.cors()
            .apply(upstream_response, ctx.request_origin.as_deref())?;

        debug!("rewrote upstream response headers");
        Ok(())
    }

    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        let root_span = ctx.root_span();
        let _root_guard = root_span.as_ref().map(|span| span.enter());

        let status = session
            .response_written()
            .map_or(0, |resp| resp.status.as_u16());
        let duration = ctx.start.elapsed().as_secs_f64();
        let route = ctx.route_label().to_string();
        let method = ctx.method_label().to_string();

        if ctx.forwarded {
            if let Some(ref service) = ctx.upstream_service {
                let up_duration = ctx
                    .upstream_started_at
                    .map_or(duration, |t| t.elapsed().as_secs_f64());
                metrics::record_upstream_request(
                    service,
                    ctx.upstream_status.unwrap_or(0),
                    up_duration,
                );
            }
        }

        let error_type = logging::request_error_type(status, e.is_some());
        if let Some(ref span) = ctx.root_span {
            span.record("http.response.status_code", status);
            if let Some(kind) = error_type {
                span.record("error.type", kind);
                span.set_status(Status::error(""));
            } else if e.is_some() && !(400..500).contains(&status) {
                // A failure with no HTTP status to show for it, such as a client gone.
                span.set_status(Status::error(""));
            }
        }

        let metric_method = metrics::normalize_http_method(&method);
        metrics::record_request(&route, metric_method, status, duration);

        let request_id = ctx.request_id.as_deref().unwrap_or("");
        let (trace_id, span_id) = logging::otel_trace_ids(root_span.as_ref());
        logging::log_request_outcome(
            logging::RequestLog {
                request_id,
                route: &route,
                method: &method,
                status,
                duration_ms: duration * 1000.0,
                trace_id: trace_id.as_deref(),
                span_id: span_id.as_deref(),
                credential: &ctx.credential,
                error_type,
            },
            e,
        );

        if let Some(mut state) = ctx.audit.take() {
            let intent = state.intent.take();
            let cleanup_only = state.cleanup_only;
            let written = session.response_written().map(|r| r.status.as_u16());
            let outcome = audit::outcome_for(state, ctx.forwarded, written);
            if let Some(intent) = intent {
                self.audit
                    .send_completed(intent, outcome, request_context(ctx));
            } else if cleanup_only {
                self.audit.send_cleanup_outcome(
                    request_id.to_string(),
                    outcome,
                    request_context(ctx),
                );
            } else {
                self.audit
                    .send_outcome(request_id.to_string(), outcome, request_context(ctx));
            }
        }

        if let Some(ref span) = ctx.upstream_span {
            if ctx.upstream_status.is_none() && e.is_some() {
                span.record("error.type", "network");
                span.set_status(Status::error(""));
            }
        }
        ctx.finish_upstream_span();
        ctx.finish_root_span();
    }
}

/// Returns a cloned upstream peer from `ctx` without consuming it so Pingora
/// keep-alive retries can invoke `upstream_peer()` more than once.
fn select_upstream_peer(ctx: &mut GatewayContext) -> Result<Box<HttpPeer>> {
    if let Some(peer) = ctx.upstream_peer.as_ref().cloned() {
        ctx.forwarded = true;
        return Ok(peer);
    }

    warn!("upstream_peer called without pre-resolved route");
    Err(Error::new(ErrorType::HTTPStatus(500)))
}

/// Applies the staged `PendingUpstream` request headers/URI/signature without
/// consuming `ctx.pending_upstream`, allowing Pingora keep-alive retries to
/// succeed on attempt 2+.
fn apply_staged_upstream(
    upstream_request: &mut RequestHeader,
    ctx: &mut GatewayContext,
    signer: Option<&signing::UpstreamSigner>,
) -> Result<()> {
    if ctx.pending_upstream.is_none() {
        warn!("upstream_request_filter called without staged upstream request");
        return Err(Error::new(ErrorType::HTTPStatus(500)));
    }
    ctx.upstream_started_at = Some(Instant::now());
    // End any prior attempt's upstream CLIENT span before starting a retry attempt.
    ctx.finish_upstream_span();
    let client_span = {
        let pending = ctx.pending_upstream.as_ref().expect("checked above");
        upstream::apply_upstream_request(upstream_request, ctx, pending, signer)
            .map_err(|_| Error::new(ErrorType::HTTPStatus(500)))?
    };
    ctx.upstream_span = Some(client_span);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    use super::*;
    use context::PendingUpstream;

    #[test]
    fn stale_keep_alive_retry_reuses_peer_and_pending_upstream() {
        let mut ctx = GatewayContext::new();
        ctx.request_id = Some("req-retry-1".into());
        let addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        ctx.upstream_peer = Some(Box::new(HttpPeer::new(addr, false, String::new())));
        ctx.pending_upstream = Some(PendingUpstream {
            service: "identity".into(),
            authority: "identity:3000".into(),
            path_and_query: "/nodes/01o/items?x=1".into(),
            headers: vec![("X-Plat5-Member-Id".into(), "01m".into())],
            content_digest: Some(signing::content_digest(b"")),
            peer_trusted: false,
        });
        let signer = signing::UpstreamSigner::from_seed_b64url(
            &URL_SAFE_NO_PAD.encode([3u8; 32]),
            Some("k1"),
        )
        .unwrap();

        // Attempt 1 (e.g., stale keep-alive connection resets before response).
        let peer1 = select_upstream_peer(&mut ctx).expect("attempt 1 peer");
        assert!(ctx.forwarded);
        let mut req1 = RequestHeader::build("GET", b"/orgs/acme/items?x=1", None).unwrap();
        req1.insert_header("Authorization", "Bearer secret")
            .unwrap();
        apply_staged_upstream(&mut req1, &mut ctx, Some(&signer)).expect("attempt 1 filter");
        assert_eq!(
            req1.uri.path_and_query().unwrap().as_str(),
            "/nodes/01o/items?x=1"
        );
        assert!(req1.headers.get("Authorization").is_none());
        assert_eq!(
            req1.headers
                .get(signing::CONTENT_DIGEST_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
        );
        assert!(req1.headers.get(signing::SIGNATURE_HEADER).is_some());

        // Attempt 2 (Pingora retries on a fresh connection with the same GatewayContext).
        let peer2 = select_upstream_peer(&mut ctx).expect("attempt 2 peer must succeed");
        assert_eq!(peer1._address, peer2._address);
        let mut req2 = RequestHeader::build("GET", b"/orgs/acme/items?x=1", None).unwrap();
        req2.insert_header("Authorization", "Bearer secret")
            .unwrap();
        apply_staged_upstream(&mut req2, &mut ctx, Some(&signer))
            .expect("attempt 2 filter must succeed");
        assert_eq!(
            req2.uri.path_and_query().unwrap().as_str(),
            "/nodes/01o/items?x=1"
        );
        assert!(req2.headers.get("Authorization").is_none());
        assert_eq!(
            req2.headers
                .get("X-Plat5-Member-Id")
                .and_then(|v| v.to_str().ok()),
            Some("01m")
        );
        assert_eq!(
            req2.headers
                .get(signing::CONTENT_DIGEST_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
        );
        assert!(req2.headers.get(signing::SIGNATURE_HEADER).is_some());
        assert!(ctx.upstream_peer.is_some());
        assert!(ctx.pending_upstream.is_some());
    }

    #[test]
    fn body_digest_plan_emits_empty_digest_and_streams_only_large_or_unbounded_chunked() {
        const EMPTY_DIGEST: &str = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";

        // Known empty bodies (GET, DELETE, Content-Length: 0) emit the empty SHA-256 digest.
        assert_eq!(
            plan_body_digest(false, None, 10 * 1024 * 1024),
            DigestPlan::Empty
        );
        assert_eq!(
            plan_body_digest(false, Some(0), 10 * 1024 * 1024),
            DigestPlan::Empty
        );

        // Non-empty bodies up to 64 KiB are buffered and digested.
        assert_eq!(
            plan_body_digest(false, Some(1), 10 * 1024 * 1024),
            DigestPlan::Buffer
        );
        assert_eq!(
            plan_body_digest(
                false,
                Some(MAX_DIGEST_BUFFER_BYTES),
                MAX_DIGEST_BUFFER_BYTES
            ),
            DigestPlan::Buffer
        );

        // Streamed > 64 KiB bodies omit Content-Digest.
        assert_eq!(
            plan_body_digest(false, Some(MAX_DIGEST_BUFFER_BYTES + 1), 10 * 1024 * 1024),
            DigestPlan::Stream
        );

        // Chunked bodies buffer only when route max_body_bytes <= 64 KiB.
        assert_eq!(
            plan_body_digest(true, None, MAX_DIGEST_BUFFER_BYTES),
            DigestPlan::Buffer
        );
        assert_eq!(
            plan_body_digest(true, None, MAX_DIGEST_BUFFER_BYTES + 1),
            DigestPlan::Stream
        );

        // Finalizing a 0-byte chunked buffer emits empty SHA-256 unless truncated.
        assert_eq!(
            finalize_prebuffered_digest(0, false, Sha256::new()).as_deref(),
            Some(EMPTY_DIGEST)
        );
        assert_eq!(finalize_prebuffered_digest(0, true, Sha256::new()), None);

        let mut h = Sha256::new();
        h.update(b"hello");
        assert_eq!(
            finalize_prebuffered_digest(5, false, h).as_deref(),
            Some("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:")
        );
        let mut h_trunc = Sha256::new();
        h_trunc.update(b"hello");
        assert_eq!(finalize_prebuffered_digest(5, true, h_trunc), None);
    }
}
