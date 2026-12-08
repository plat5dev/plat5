//! `POST /access/routes` handler (docs/reference/gateway.md#route-checks).

use opentelemetry::trace::TraceContextExt;
use pingora::proxy::Session;
use pingora::Result;
use tracing::warn;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::control_plane::Snapshot;
use crate::cors::CorsPolicy;
use crate::error::ApiError;
use crate::pipeline::{parse_checks, GatewayPipeline, Rejection, MAX_CHECKS_BODY};

use super::context::GatewayContext;
use super::{client_ip, response, Gateway, ROUTE_CHECKS_PATH};

impl Gateway {
    /// Route checks (docs/reference/gateway.md#route-checks): the credential as
    /// a route takes it, the body, one count of each policy `defaults.rate_limit`
    /// names, then each check through the pipeline's own match, admit and
    /// permission steps. Never forwarded, never audited.
    pub(super) async fn handle_route_checks(
        &self,
        session: &mut Session,
        ctx: &mut GatewayContext,
        snapshot: &Snapshot,
    ) -> Result<bool> {
        let route = ROUTE_CHECKS_PATH.to_string();
        if let Some(ref span) = ctx.root_span {
            span.record("http.route", route.as_str());
            span.context().span().update_name(format!("POST {route}"));
        }
        ctx.route = Some(route);
        ctx.authenticated = true;
        ctx.max_body_bytes = MAX_CHECKS_BODY;
        let cors = self.cors();

        let presented = self
            .authenticator
            .present(session.req_header(), &snapshot.policy_claims)
            .await;
        ctx.credential.auth_type = match &presented {
            Ok(p) => Some(p.auth_type()),
            Err(err) => err.auth_type(),
        };
        let credential = match GatewayPipeline::check_credential(presented) {
            Ok(c) => c,
            Err(rejection) => return write_check_rejection(cors, session, ctx, rejection).await,
        };

        if let Some(done) = self.reject_oversized_content_length(session, ctx).await? {
            return Ok(done);
        }
        let mut body = Vec::new();
        while let Some(chunk) = session.read_request_body().await? {
            if body.len() as u64 + chunk.len() as u64 > MAX_CHECKS_BODY {
                warn!(
                    max_body_size = MAX_CHECKS_BODY,
                    "route checks body too large"
                );
                return response::write_json_error(
                    cors,
                    session,
                    ctx,
                    413,
                    ApiError::payload_too_large(MAX_CHECKS_BODY),
                )
                .await;
            }
            body.extend_from_slice(&chunk);
        }
        let checks = match parse_checks(&body) {
            Ok(checks) => checks,
            Err(fields) => {
                let fields: Vec<(String, String)> =
                    fields.into_iter().map(|f| (f.path, f.message)).collect();
                return response::write_json_error(
                    cors,
                    session,
                    ctx,
                    422,
                    ApiError::validation(&fields),
                )
                .await;
            }
        };

        let ip = client_ip(session, &self.trusted_proxies);
        let checked = self
            .pipeline
            .check_routes_with_authorizer(
                &snapshot.routes,
                &snapshot.default_policies,
                snapshot.authz_mode,
                snapshot.authorizer.as_ref(),
                &credential,
                &checks,
                &ip,
                ctx.request_id.as_deref().unwrap_or(""),
                &mut ctx.credential,
            )
            .await;
        let checked = match checked {
            Ok(c) => c,
            Err(rejection) => return write_check_rejection(cors, session, ctx, rejection).await,
        };
        let answer = format_route_checks_body(&checked.allowed);
        let extras: Vec<(&'static str, String)> = checked
            .rate_limit
            .as_ref()
            .map(|info| response::rate_limit_headers(info).into_iter().collect())
            .unwrap_or_default();
        response::send_json(cors, session, ctx, 200, answer, &extras).await?;
        Ok(true)
    }
}

fn format_route_checks_body(allowed: &[bool]) -> Vec<u8> {
    serde_json::json!({
        "checks": allowed
            .iter()
            .map(|allowed| serde_json::json!({ "allowed": allowed }))
            .collect::<Vec<_>>()
    })
    .to_string()
    .into_bytes()
}

/// A route checks call refused whole: its 401, 429 or 503.
async fn write_check_rejection(
    cors: &CorsPolicy,
    session: &mut Session,
    ctx: &GatewayContext,
    rejection: Rejection,
) -> Result<bool> {
    match rejection {
        Rejection::RateLimited { retry_after, info } => {
            response::write_rate_limited(cors, session, ctx, retry_after, info.as_ref()).await
        }
        Rejection::Unauthorized(err) => {
            let extras = [("WWW-Authenticate", "Bearer".to_string())];
            response::send_json_error_headers(
                cors,
                session,
                ctx,
                401,
                ApiError::unauthorized_any(err.details()),
                &extras,
            )
            .await?;
            Ok(true)
        }
        Rejection::BatchLimitExceeded(msg) => {
            let fields = vec![("checks".to_string(), msg.to_string())];
            response::write_json_error(cors, session, ctx, 422, ApiError::validation(&fields)).await
        }
        other => {
            response::write_json_error(
                cors,
                session,
                ctx,
                other.status(),
                ApiError::service_unavailable(),
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthError;
    use crate::pipeline::Check;

    #[test]
    fn route_checks_body_formats_allowed_flags_in_order() {
        let raw = format_route_checks_body(&[true, false, true]);
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "checks": [
                    { "allowed": true },
                    { "allowed": false },
                    { "allowed": true }
                ]
            })
        );
    }

    #[test]
    fn parse_checks_rejects_smuggled_and_traversal_paths() {
        for bad_path in [
            "/orgs/acme/%2e%2e/secret",
            "/orgs/acme/a%2fb",
            "/orgs/acme/a%5cb",
            "/orgs/acme/a\\b",
            "/orgs/acme/%252e",
            "/orgs/acme/a%00b",
        ] {
            let body = serde_json::json!({
                "checks": [{ "method": "GET", "path": bad_path }]
            })
            .to_string();
            let err = parse_checks(body.as_bytes()).unwrap_err();
            assert_eq!(
                err[0].path, "checks[0].path",
                "expected reject for {bad_path}"
            );
        }
        // Valid percent-encoded literal is accepted and later canonicalized by RouteMap.
        let ok = br#"{"checks":[{"method":"GET","path":"/orgs/acme/%73ettings"}]}"#;
        assert_eq!(
            parse_checks(ok).unwrap(),
            vec![Check {
                method: "GET".into(),
                path: "/orgs/acme/%73ettings".into(),
            }]
        );
    }

    #[test]
    fn check_credential_maps_auth_errors_to_401_and_503() {
        assert_eq!(
            GatewayPipeline::check_credential(Err(AuthError::MissingAuthorization)),
            Err(Rejection::Unauthorized(AuthError::MissingAuthorization))
        );
        assert_eq!(
            GatewayPipeline::check_credential(Err(AuthError::JwtValidationUnavailable)),
            Err(Rejection::Unavailable)
        );
    }
}
