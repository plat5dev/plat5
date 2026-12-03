use std::time::Duration;

use http::header::HeaderName;
use http::HeaderValue;
use opentelemetry::global;
use opentelemetry::propagation::Injector;
use pingora::http::RequestHeader;
use pingora::proxy::Session;
use pingora::upstreams::peer::HttpPeer;
use tracing::{debug, info, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::error::ErrorKind;
pub use crate::net::PeerResolver;
use crate::pipeline::{Caller, Forward};
use crate::route_map::Route;

use super::context::{GatewayContext, PendingUpstream};
use super::signing::{UpstreamSigner, CONTENT_DIGEST_HEADER, SIGNATURE_HEADER};

const UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_UPSTREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_HANDSHAKE_BUDGET: Duration = Duration::from_secs(2);

/// Client credentials consumed by the gateway; never leaked to services.
pub fn strip_client_credentials(req: &mut RequestHeader) {
    req.remove_header("Authorization");
    req.remove_header("Cookie");
    req.remove_header("X-API-Key");
}

/// Forwarded proxy headers stripped when the TCP peer is NOT in `TRUSTED_PROXIES`.
pub fn strip_untrusted_forwarded_headers(req: &mut RequestHeader) {
    for name in [
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-forwarded-port",
        "forwarded",
    ] {
        req.remove_header(name);
    }
}

/// Every `X-Plat5-*` a client sent: a client can't name a node, member,
/// credential permissions, or signature (docs/reference/headers.md#stripped).
pub fn strip_plat5_headers(req: &mut RequestHeader) {
    let names: Vec<HeaderName> = req
        .headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-plat5-"))
        .cloned()
        .collect();
    for name in names {
        req.remove_header(&name);
    }
}

/// The admitted caller on the request span, forwarded or refused after admit.
pub fn record_admission_span(ctx: &GatewayContext, caller: &Caller) {
    let Some(span) = &ctx.root_span else {
        return;
    };
    if let Some(member) = caller.member_id() {
        span.record("plat5.member_id", member);
    }
    if let Some(user) = caller.user_id() {
        span.record("plat5.user_id", user);
    }
    if let Some(root) = caller.root_id() {
        span.record("plat5.root_id", root);
    }
    if let Some(node) = caller.node_id() {
        span.record("plat5.node_id", node);
    }
    if let Some(kid) = &caller.kid {
        span.record("jwt.kid", kid.as_str());
    }
}

#[derive(Debug)]
pub enum UpstreamError {
    /// The rewritten path didn't make a URI. The load check should have refused it.
    Internal,
    /// Route base URL is not a usable `host:port`.
    BadUpstream,
}

/// Resolve the upstream peer and stage header/URI/signature instructions to be
/// applied cleanly inside Pingora's `upstream_request_filter` hook.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_upstream_peer(
    session: &Session,
    ctx: &mut GatewayContext,
    route: &Route,
    forward: Forward,
    content_digest: Option<String>,
    peer_trusted: bool,
    resolver: &PeerResolver,
) -> std::result::Result<(), UpstreamError> {
    let query = session.req_header().uri.query().map(str::to_string);
    let path_and_query = path_and_query(&forward.path, query.as_deref());
    // Validate the rewritten URI before committing to forwarding.
    http::Uri::builder()
        .path_and_query(path_and_query.as_str())
        .build()
        .map_err(|err| {
            warn!(
                error_type = ErrorKind::Internal.as_str(),
                error_message = %err,
                "failed to build upstream URI"
            );
            UpstreamError::Internal
        })?;

    let Some(upstream) = parse_upstream(&route.base_url) else {
        warn!(
            route = %route.path,
            upstream = %route.base_url,
            "upstream address is not a valid host[:port]"
        );
        return Err(UpstreamError::BadUpstream);
    };
    let peer_addr = upstream.addr();
    let Some(socket_addr) = resolver.resolve(&peer_addr).await else {
        warn!(
            route = %route.path,
            upstream = %peer_addr,
            "upstream address is not a resolvable or allowed host:port"
        );
        return Err(UpstreamError::BadUpstream);
    };

    info!(
        route = %route.path,
        service = %route.service,
        upstream = %peer_addr,
        tls = upstream.tls,
        "forwarding request to upstream"
    );
    let sni = if upstream.tls {
        upstream.host.clone()
    } else {
        String::new()
    };
    let mut peer = HttpPeer::new(socket_addr, upstream.tls, sni);
    peer.options.connection_timeout = Some(route.timeouts.connect);
    peer.options.total_connection_timeout =
        Some(route.timeouts.connect.saturating_add(TLS_HANDSHAKE_BUDGET));
    peer.options.read_timeout = Some(route.timeouts.read);
    peer.options.write_timeout = Some(
        route
            .timeouts
            .read
            .min(MAX_UPSTREAM_WRITE_TIMEOUT)
            .max(route.timeouts.connect),
    );
    peer.options.idle_timeout = Some(UPSTREAM_IDLE_TIMEOUT);

    ctx.upstream_peer = Some(Box::new(peer));
    ctx.upstream_service = Some(route.service.clone());
    ctx.pending_upstream = Some(PendingUpstream {
        service: route.service.clone(),
        authority: upstream.host_header(),
        path_and_query,
        headers: forward.headers,
        content_digest,
        peer_trusted,
    });
    Ok(())
}

/// Applies stripped/rewritten headers, target URI, `Host`, `Content-Digest`,
/// W3C trace propagation, and `X-Plat5-Signature v2` inside Pingora's
/// `upstream_request_filter` hook.
pub fn apply_upstream_request(
    req: &mut RequestHeader,
    ctx: &GatewayContext,
    pending: PendingUpstream,
    signer: Option<&UpstreamSigner>,
) -> std::result::Result<(), UpstreamError> {
    let request_id = ctx.request_id.as_deref().unwrap_or("");
    let method = req.method.as_str().to_string();

    strip_client_credentials(req);
    strip_plat5_headers(req);
    if !pending.peer_trusted {
        strip_untrusted_forwarded_headers(req);
    }
    if signer.is_some() {
        req.remove_header(CONTENT_DIGEST_HEADER);
    }

    if !request_id.is_empty() {
        req.insert_header("X-Request-ID", request_id)
            .map_err(|err| {
                warn!(
                    error_type = ErrorKind::Internal.as_str(),
                    error_message = %err,
                    "failed to set X-Request-ID header"
                );
                UpstreamError::Internal
            })?;
    }
    req.insert_header("Host", &pending.authority)
        .map_err(|err| {
            warn!(
                error_type = ErrorKind::Internal.as_str(),
                error_message = %err,
                "failed to set upstream Host header"
            );
            UpstreamError::Internal
        })?;

    for (name, value) in &pending.headers {
        req.insert_header(name.clone(), value.clone())
            .map_err(|err| {
                warn!(
                    error_type = ErrorKind::Internal.as_str(),
                    error_message = %err,
                    "failed to set a caller header"
                );
                UpstreamError::Internal
            })?;
    }

    let digest_for_sig = pending.content_digest.as_deref().unwrap_or("");
    if let Some(ref digest) = pending.content_digest {
        req.insert_header(CONTENT_DIGEST_HEADER, digest.as_str())
            .map_err(|err| {
                warn!(
                    error_type = ErrorKind::Internal.as_str(),
                    error_message = %err,
                    "failed to set Content-Digest header"
                );
                UpstreamError::Internal
            })?;
    }

    if let Some(s) = signer {
        let sig = s.sign_now(
            &pending.authority,
            &method,
            &pending.path_and_query,
            request_id,
            digest_for_sig,
            pending
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
        );
        req.insert_header(SIGNATURE_HEADER, sig).map_err(|err| {
            warn!(
                error_type = ErrorKind::Internal.as_str(),
                error_message = %err,
                "failed to set upstream signature header"
            );
            UpstreamError::Internal
        })?;
    }

    let new_uri = http::Uri::builder()
        .path_and_query(pending.path_and_query.as_str())
        .build()
        .map_err(|err| {
            warn!(
                error_type = ErrorKind::Internal.as_str(),
                error_message = %err,
                "failed to build upstream URI"
            );
            UpstreamError::Internal
        })?;
    req.set_uri(new_uri);
    debug!(service = %pending.service, upstream = %pending.path_and_query, "upstream request rewritten");

    let mut injector = RequestHeaderInjector { headers: req };
    let cx = ctx
        .root_span()
        .map(|span| span.context())
        .unwrap_or_else(|| tracing::Span::current().context());
    global::get_text_map_propagator(|propagator| propagator.inject_context(&cx, &mut injector));
    Ok(())
}

fn path_and_query(path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl ParsedUpstream {
    pub fn addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Parse `http://host[:port]` (default 80), `https://host[:port]` (default 443),
/// or legacy bare `host:port`, including bracketed IPv6 literals.
pub fn parse_upstream(base_url: &str) -> Option<ParsedUpstream> {
    let s = base_url.trim();
    let (tls, default_port, rest) = if let Some(rest) = s.strip_prefix("https://") {
        (true, Some(443u16), rest)
    } else if let Some(rest) = s.strip_prefix("http://") {
        (false, Some(80u16), rest)
    } else {
        (false, None, s)
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        if ipv6.is_empty() || ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port?
        } else {
            let p = tail.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        (ipv6, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                if h.contains(':') {
                    return None;
                }
                let port = p.parse::<u16>().ok()?;
                if port == 0 {
                    return None;
                }
                (h, port)
            }
            None => (authority, default_port?),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUpstream {
        tls,
        host: host.to_string(),
        port,
    })
}

#[cfg(test)]
pub fn peer_address(base_url: &str) -> String {
    parse_upstream(base_url)
        .map(|u| u.addr())
        .unwrap_or_else(|| base_url.trim().to_string())
}

struct RequestHeaderInjector<'a> {
    headers: &'a mut RequestHeader,
}

impl Injector for RequestHeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        let header_name = match HeaderName::from_bytes(key.as_bytes()) {
            Ok(name) => name,
            Err(err) => {
                warn!(key = %key, error = ?err, "failed to parse propagation header name");
                return;
            }
        };
        let header_value = match HeaderValue::from_str(&value) {
            Ok(val) => val,
            Err(err) => {
                warn!(key = %key, error = ?err, "failed to parse propagation header value");
                return;
            }
        };
        if let Err(err) = self.headers.insert_header(header_name, header_value) {
            warn!(key = %key, error = ?err, "failed to inject propagation header");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    use super::*;
    use crate::gateway::signing::content_digest;

    #[tokio::test]
    async fn resolve_peer_rejects_bad_addresses() {
        let resolver = PeerResolver::new();
        assert!(resolver.resolve("example.com").await.is_none());
        assert!(resolver.resolve("").await.is_none());
        assert!(resolver.resolve("host:notaport").await.is_none());
        assert_eq!(
            resolver.resolve("127.0.0.1:3000").await.map(|a| a.port()),
            Some(3000)
        );
        assert_eq!(
            resolver
                .resolve("93.184.216.34:443")
                .await
                .map(|a| a.port()),
            Some(443)
        );
    }

    #[tokio::test]
    async fn peer_resolver_caches_and_round_robins_records() {
        let resolver = PeerResolver::with_ttl(Duration::from_millis(80));
        let calls = Arc::new(AtomicUsize::new(0));
        let a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let b: SocketAddr = "93.184.216.35:443".parse().unwrap();

        let lookup = |calls: Arc<AtomicUsize>, res: Option<Vec<SocketAddr>>| {
            move |_addr: String| async move {
                calls.fetch_add(1, Ordering::SeqCst);
                res
            }
        };

        assert_eq!(
            resolver
                .resolve_with(
                    "api.example.com:443",
                    lookup(calls.clone(), Some(vec![a, b]))
                )
                .await,
            Some(a)
        );
        assert_eq!(
            resolver
                .resolve_with(
                    "api.example.com:443",
                    lookup(calls.clone(), Some(vec![a, b]))
                )
                .await,
            Some(b)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            resolver
                .resolve_with("api.example.com:443", lookup(calls.clone(), Some(vec![b])))
                .await,
            Some(b)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn parse_upstream_handles_http_https_and_ipv6() {
        let http_default = parse_upstream("http://api.internal").unwrap();
        assert_eq!(http_default.host_header(), "api.internal");
        assert_eq!(
            peer_address("https://api.example.com"),
            "api.example.com:443"
        );

        let v6_tls = parse_upstream("https://[::1]:8443").unwrap();
        assert_eq!(v6_tls.addr(), "[::1]:8443");
        assert_eq!(v6_tls.host_header(), "[::1]:8443");
        assert!(parse_upstream("http://2001:db8::1").is_none());
        assert!(parse_upstream("http://api:0").is_none());
    }

    #[test]
    fn apply_upstream_request_strips_sensitive_headers_and_signs_v2_with_digest() {
        let mut req = RequestHeader::build("POST", b"/orgs/acme/items?a=1", None).unwrap();
        req.insert_header("Authorization", "Bearer secret-jwt")
            .unwrap();
        req.insert_header("Cookie", "session=secret").unwrap();
        req.insert_header("X-API-Key", "raw-key").unwrap();
        req.insert_header("X-Forwarded-For", "1.2.3.4").unwrap();
        req.insert_header("X-Forwarded-Proto", "https").unwrap();
        req.insert_header("Forwarded", "for=1.2.3.4").unwrap();
        req.insert_header("X-Plat5-Member-Id", "forged").unwrap();
        req.insert_header("Content-Digest", "sha-256=:forged:")
            .unwrap();
        req.insert_header("Content-Type", "application/json")
            .unwrap();

        let mut ctx = GatewayContext::new();
        ctx.request_id = Some("req-99".into());

        let digest = content_digest(br#"{"ok":true}"#);
        let pending = PendingUpstream {
            service: "identity".into(),
            authority: "identity:3000".into(),
            path_and_query: "/nodes/01o/items?a=1".into(),
            headers: vec![
                ("X-Plat5-Organization-Id".into(), "01o".into()),
                ("X-Plat5-Member-Id".into(), "01m".into()),
            ],
            content_digest: Some(digest.clone()),
            peer_trusted: false,
        };
        let signer =
            UpstreamSigner::from_seed_b64url(&URL_SAFE_NO_PAD.encode([7u8; 32]), Some("k1"))
                .unwrap();

        apply_upstream_request(&mut req, &ctx, pending, Some(&signer)).unwrap();

        assert!(req.headers.get("Authorization").is_none());
        assert!(req.headers.get("Cookie").is_none());
        assert!(req.headers.get("X-API-Key").is_none());
        assert!(req.headers.get("X-Forwarded-For").is_none());
        assert!(req.headers.get("X-Forwarded-Proto").is_none());
        assert!(req.headers.get("Forwarded").is_none());
        assert_eq!(
            req.headers.get("Host").and_then(|v| v.to_str().ok()),
            Some("identity:3000")
        );
        assert_eq!(
            req.headers
                .get("X-Plat5-Member-Id")
                .and_then(|v| v.to_str().ok()),
            Some("01m")
        );
        assert_eq!(
            req.headers
                .get(CONTENT_DIGEST_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(digest.as_str())
        );
        let sig = req
            .headers
            .get(SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(sig.starts_with("v2,plane=customer,kid=k1,t="), "{sig}");
        assert_eq!(
            req.uri.path_and_query().unwrap().as_str(),
            "/nodes/01o/items?a=1"
        );
    }

    #[test]
    fn preserves_query() {
        assert_eq!(
            path_and_query("/users/01u/nodes", Some("kind=project")),
            "/users/01u/nodes?kind=project"
        );
        assert_eq!(path_and_query("/users/01u", None), "/users/01u");
    }
}
