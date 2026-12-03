use bytes::Bytes;
use opentelemetry::trace::Status;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use pingora::Result;
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::cors::CorsPolicy;
use crate::error::ApiError;
use crate::pipeline::Rejection;
use crate::rate_limit::RateLimitInfo;
use crate::route_map::Route;

use super::context::GatewayContext;

const JSON_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
const HSTS_HEADER_VALUE: &str = "max-age=63072000; includeSubDomains";

/// 5xx → span Error (no description). 4xx stay unset.
pub fn apply_error_span_status(span: &Span, status: u16) {
    span.record("http.response.status_code", status);
    match status {
        503 => {
            span.record("error.type", "network");
            span.set_status(Status::error(""));
        }
        500..=599 => {
            span.record("error.type", "internal");
            span.set_status(Status::error(""));
        }
        _ => {}
    }
}

pub async fn send_json_error(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    status: u16,
    error: ApiError,
) -> Result<()> {
    send_json_error_headers(cors, session, ctx, status, error, &[]).await
}

pub async fn send_json_error_headers(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    status: u16,
    error: ApiError,
    extra_headers: &[(&'static str, String)],
) -> Result<()> {
    let body = error.to_json_bytes(ctx.request_id.as_deref());
    send_json(cors, session, ctx, status, body, extra_headers).await
}

/// A JSON response the gateway answers itself, with the headers every response
/// gets: security headers, CORS, `Cache-Control: no-store`, JSON CSP, TLS-aware
/// HSTS, and `X-Request-ID`.
pub async fn send_json(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    status: u16,
    body: Vec<u8>,
    extra_headers: &[(&'static str, String)],
) -> Result<()> {
    if let Some(ref span) = ctx.root_span {
        apply_error_span_status(span, status);
    }

    let mut header = ResponseHeader::build(status, None)?;
    header.insert_header("Content-Type", "application/json")?;
    header.insert_header("Content-Length", body.len().to_string())?;
    apply_security_headers(&mut header, ctx.is_https, true, true)?;
    cors.apply(&mut header, ctx.request_origin.as_deref())?;
    if let Some(ref request_id) = ctx.request_id {
        header.insert_header("X-Request-ID", request_id)?;
    }
    for (name, value) in extra_headers {
        header.insert_header(*name, value.clone())?;
    }
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::from(body)), true)
        .await?;
    Ok(())
}

pub async fn write_json_error(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    status: u16,
    error: ApiError,
) -> Result<bool> {
    send_json_error(cors, session, ctx, status, error).await?;
    Ok(true)
}

pub fn rate_limit_headers(info: &RateLimitInfo) -> [(&'static str, String); 3] {
    [
        ("X-RateLimit-Limit", info.limit.to_string()),
        ("X-RateLimit-Remaining", info.remaining.to_string()),
        ("X-RateLimit-Reset", info.reset_epoch.to_string()),
    ]
}

pub async fn write_rate_limited(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    retry_after_seconds: u64,
    admitted: Option<&RateLimitInfo>,
) -> Result<bool> {
    let mut extras = vec![("Retry-After", retry_after_seconds.to_string())];
    if let Some(info) = admitted {
        extras.extend(rate_limit_headers(info));
    }
    send_json_error_headers(
        cors,
        session,
        ctx,
        429,
        ApiError::rate_limited(retry_after_seconds),
        &extras,
    )
    .await?;
    Ok(true)
}

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
];

/// Overwrites baseline security headers authoritatively (never trusting upstream
/// overrides), plus optional `Cache-Control: no-store`, JSON API `CSP`, and
/// TLS-aware `Strict-Transport-Security`.
pub fn apply_security_headers(
    header: &mut ResponseHeader,
    is_https: bool,
    no_store: bool,
    is_json: bool,
) -> Result<()> {
    for (name, value) in SECURITY_HEADERS {
        header.insert_header(*name, *value)?;
    }
    if no_store {
        header.insert_header("Cache-Control", "no-store")?;
    }
    if is_json {
        header.insert_header("Content-Security-Policy", JSON_CSP)?;
    }
    if is_https {
        header.insert_header("Strict-Transport-Security", HSTS_HEADER_VALUE)?;
    }
    Ok(())
}

/// Returns true when the response `Content-Type` indicates JSON (`application/json` or `+json`).
pub fn is_json_content_type(header: &ResponseHeader) -> bool {
    let Some(ct) = header
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime == "application/json" || mime.ends_with("+json")
}

pub fn apply_rate_limit_headers(header: &mut ResponseHeader, info: &RateLimitInfo) -> Result<()> {
    for (name, value) in rate_limit_headers(info) {
        header.insert_header(name, value)?;
    }
    Ok(())
}

/// Answer a [`Rejection`] for `route`.
pub async fn write_rejection(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    route: &Route,
    rejection: Rejection,
) -> Result<bool> {
    match rejection {
        Rejection::RateLimited { retry_after, info } => {
            write_rate_limited(cors, session, ctx, retry_after, info.as_ref()).await
        }
        Rejection::Unauthorized(_) => {
            let extras = [("WWW-Authenticate", "Bearer".to_string())];
            send_json_error_headers(cors, session, ctx, 401, rejection.body(route), &extras)
                .await?;
            Ok(true)
        }
        other => write_json_error(cors, session, ctx, other.status(), other.body(route)).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_headers_overwrite_upstream_and_apply_cache_csp_and_hsts() {
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("X-Frame-Options", "SAMEORIGIN").unwrap();
        h.insert_header("X-Content-Type-Options", "sniff").unwrap();
        h.insert_header("Referrer-Policy", "unsafe-url").unwrap();
        h.insert_header("Content-Type", "application/json; charset=utf-8")
            .unwrap();
        assert!(is_json_content_type(&h));

        apply_security_headers(&mut h, true, true, true).unwrap();
        let get = |name: &str| h.headers.get(name).unwrap().to_str().unwrap().to_string();
        assert_eq!(get("X-Frame-Options"), "DENY");
        assert_eq!(get("X-Content-Type-Options"), "nosniff");
        assert_eq!(get("Referrer-Policy"), "no-referrer");
        assert_eq!(get("Cache-Control"), "no-store");
        assert_eq!(
            get("Content-Security-Policy"),
            "default-src 'none'; frame-ancestors 'none'"
        );
        assert_eq!(
            get("Strict-Transport-Security"),
            "max-age=63072000; includeSubDomains"
        );

        // Non-TLS, public, non-JSON omits HSTS, Cache-Control, and CSP.
        let mut h2 = ResponseHeader::build(200, None).unwrap();
        h2.insert_header("Content-Type", "text/plain").unwrap();
        assert!(!is_json_content_type(&h2));
        apply_security_headers(&mut h2, false, false, false).unwrap();
        assert!(h2.headers.get("Strict-Transport-Security").is_none());
        assert!(h2.headers.get("Cache-Control").is_none());
        assert!(h2.headers.get("Content-Security-Policy").is_none());
    }
}
