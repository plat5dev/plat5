use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gateway::auth;
use gateway::config::GatewayConfig;
use gateway::control_plane::ControlPlane;
use gateway::health;
use gateway::metrics;
use gateway::telemetry;
use gateway::Gateway;
use tracing::info;

use pingora::server::configuration::Opt;
use pingora::server::{RunArgs, Server};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(arg) = args.get(1).map(String::as_str) {
        if arg == "--healthcheck" || arg == "healthcheck" {
            let path = match args.get(2).map(String::as_str) {
                Some("--live") => "/health/live",
                Some("--ready") | None => "/health/ready",
                Some(s) => s.strip_prefix("--path=").unwrap_or(s),
            };
            std::process::exit(run_healthcheck(path));
        }
    }

    // Docker Compose passes `SSL_CERT_FILE: ${SSL_CERT_FILE:-}` as an empty string
    // when unset; clear empty/whitespace values before any worker threads or TLS
    // initialization so rustls-native-certs falls back to the OS CA store.
    if std::env::var_os("SSL_CERT_FILE")
        .is_some_and(|v| v.to_str().is_some_and(|s| s.trim().is_empty()))
    {
        std::env::remove_var("SSL_CERT_FILE");
    }

    gateway::net::install_rustls_provider();

    let telemetry_guard = telemetry::init_telemetry().unwrap_or_else(|err| {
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
    let draining = Arc::new(AtomicBool::new(false));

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

    let jwt_validators =
        auth::MultiIssuerValidator::with_max_stale_ttl(cfg.issuers.clone(), cfg.jwks_max_stale_ttl);
    jwt_validators.spawn_refresh_loops(rt.handle(), shutdown_rx.clone());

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
        info!(kid = %signer.kid(), "upstream request signing v2 on");
    }

    // Background audit writes run on this runtime, off the request path.
    let audit = gateway::audit::Audit::new(cfg.audit_url.clone(), cfg.audit_mode, rt.handle());
    if let Some(url) = cfg.audit_url.as_deref() {
        info!(audit_url = %url, mode = cfg.audit_mode.as_str(), "audit on");
    } else {
        tracing::warn!("AUDIT_MODE=off: audit is off and no audit log is recorded");
    }

    // Flip readiness to 503 immediately on SIGTERM while Pingora drains in-flight
    // proxy connections; audit and OTel drain AFTER `my_server.run` returns so
    // in-flight requests finish queuing their final audit outcomes and spans.
    let drain_watcher = pingora::services::background::background_service(
        "Drain Watcher",
        DrainWatcher {
            draining: Arc::clone(&draining),
        },
    );
    my_server.add_service(drain_watcher);

    invalidations.spawn_follower(cfg.identity_internal_url.clone(), rt.handle(), shutdown_rx);

    let mut my_proxy = pingora::proxy::http_proxy_service(
        &my_server.configuration,
        Gateway::new(
            &cfg,
            jwt_validators.clone(),
            snapshot.clone(),
            limiter.clone(),
            audit.clone(),
            invalidations,
        ),
    );
    my_proxy.add_tcp(&format!("0.0.0.0:{}", cfg.port));
    my_server.add_service(my_proxy);

    let health_state = Arc::new(health::HealthState::new(
        snapshot,
        jwt_validators,
        limiter,
        draining,
    ));
    let health_server = health::new_health_server(health_state);
    let mut health_service =
        pingora::services::listening::Service::new("Health and Metrics".to_string(), health_server);
    health_service.add_tcp(&format!("0.0.0.0:{}", cfg.internal_port));
    my_server.add_service(health_service);

    my_server.run(RunArgs::default());

    info!("proxy drained; shutting down background workers, audit queue, and telemetry");
    let _ = shutdown_tx.send(true);
    rt.block_on(audit.drain(Duration::from_secs(5)));
    rt.shutdown_timeout(Duration::from_secs(2));
    drop(telemetry_guard);
}

struct DrainWatcher {
    draining: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for DrainWatcher {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let _ = shutdown.changed().await;
        self.draining.store(true, Ordering::Release);
    }
}

/// Built-in distroless healthcheck (`gateway --healthcheck [/health/ready]`).
fn run_healthcheck(path: &str) -> i32 {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        eprintln!("invalid healthcheck path: {path:?}");
        return 1;
    }
    let port: u16 = std::env::var("INTERNAL_PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(8000);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Duration::from_secs(2);
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("healthcheck connect {addr} failed: {err}");
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    if let Err(err) = stream.write_all(req.as_bytes()) {
        eprintln!("healthcheck write failed: {err}");
        return 1;
    }
    let mut buf = [0u8; 256];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        Ok(_) => {
            eprintln!("healthcheck empty response");
            return 1;
        }
        Err(err) => {
            eprintln!("healthcheck read failed: {err}");
            return 1;
        }
    };
    let status_line = std::str::from_utf8(&buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200") {
        0
    } else {
        eprintln!("healthcheck unhealthy: {status_line}");
        1
    }
}
