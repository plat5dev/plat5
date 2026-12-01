use std::sync::Arc;

use gateway::auth;
use gateway::config::GatewayConfig;
use gateway::control_plane::ControlPlane;
use gateway::health;
use gateway::metrics;
use gateway::telemetry;
use gateway::Gateway;
use tracing::info;

use pingora::server::configuration::Opt;
use pingora::server::Server;

fn main() {
    let _telemetry_guard = telemetry::init_telemetry().unwrap_or_else(|err| {
        eprintln!("failed to init telemetry: {err}");
        std::process::exit(1);
    });
    metrics::register_process_metrics();

    let cfg = GatewayConfig::from_env().unwrap_or_else(|e| {
        panic!("invalid gateway configuration: {e}");
    });
    info!("gateway configuration loaded");

    // Sidecar Tokio runtime for background tasks (control-plane follower,
    // JWKS refresh, Valkey reconnect, audit queue, admit invalidations);
    // Pingora manages its own request-handling worker pool.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let invalidations = auth::invalidations::InvalidationTracker::new(cfg.admit_cache_ttl);

    // Routes and rate limits: start loading and following the control plane in
    // the background so /health/live and /health/ready bind immediately.
    let snapshot = ControlPlane::start(
        &cfg.control_plane_url,
        telemetry::service_instance_id(),
        cfg.authorizer.clone(),
        invalidations.clone(),
        rt.handle(),
        shutdown_rx.clone(),
    )
    .snapshot();

    let opt = Opt::parse_args();
    let mut my_server = Server::new(Some(opt)).unwrap();
    my_server.bootstrap();

    let jwt_validator = auth::jwt::JwtValidatorState::new(
        cfg.auth_issuer.clone(),
        cfg.auth_jwks_uri.clone(),
        cfg.auth_allowed_audiences.clone(),
    );
    jwt_validator.spawn_refresh_loop(rt.handle(), shutdown_rx.clone());

    let limiter = if let Some(ref url) = cfg.valkey_url {
        info!(key_prefix = %cfg.valkey_key_prefix, "rate limiting on (fail-open when Valkey unavailable)");
        rt.block_on(gateway::rate_limit::RateLimiter::connect_or_start(
            url,
            cfg.valkey_key_prefix.clone(),
            rt.handle(),
            shutdown_rx.clone(),
        ))
        .unwrap_or_else(|e| panic!("invalid VALKEY_URL: {e}"))
    } else {
        tracing::warn!("RATE_LIMIT_ENABLED=false: rate limiting is off and Valkey is not used");
        gateway::rate_limit::RateLimiter::disabled()
    };

    if let Some(ref signer) = cfg.upstream_signer {
        info!(kid = %signer.kid(), "upstream request signing on");
    }

    // Background audit writes run on this runtime, off the request path.
    let audit = gateway::audit::Audit::new(cfg.audit_url.clone(), cfg.audit_mode, rt.handle());
    if let Some(url) = cfg.audit_url.as_deref() {
        info!(audit_url = %url, mode = cfg.audit_mode.as_str(), "audit on");
    } else {
        tracing::warn!("AUDIT_MODE=off: audit is off and no audit log is recorded");
    }

    let shutdown_coordinator = pingora::services::background::background_service(
        "Shutdown Coordinator",
        ShutdownCoordinator {
            shutdown_tx,
            audit: audit.clone(),
        },
    );
    my_server.add_service(shutdown_coordinator);

    invalidations.spawn_follower(cfg.identity_internal_url.clone(), rt.handle(), shutdown_rx);

    let mut my_proxy = pingora::proxy::http_proxy_service(
        &my_server.configuration,
        Gateway::new(
            &cfg,
            jwt_validator.clone(),
            snapshot.clone(),
            limiter.clone(),
            audit,
            invalidations,
        ),
    );
    my_proxy.add_tcp(&format!("0.0.0.0:{}", cfg.port));
    my_server.add_service(my_proxy);

    let health_state = Arc::new(health::HealthState::new(snapshot, jwt_validator, limiter));
    let health_server = health::new_health_server(health_state);
    let mut health_service =
        pingora::services::listening::Service::new("Health and Metrics".to_string(), health_server);
    health_service.add_tcp(&format!("0.0.0.0:{}", cfg.internal_port));
    my_server.add_service(health_service);

    my_server.run_forever();
}

struct ShutdownCoordinator {
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    audit: gateway::audit::Audit,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for ShutdownCoordinator {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let _ = shutdown.changed().await;
        let _ = self.shutdown_tx.send(true);
        self.audit.drain(std::time::Duration::from_secs(5)).await;
    }
}
