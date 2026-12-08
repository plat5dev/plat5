use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;
use tokio::sync::{broadcast, watch, Mutex, RwLock};
use tracing::{info, warn};

use crate::internal_http::read_bounded_body;
use crate::metrics;

const FETCH_TIMEOUT_SECS: u64 = 10;
const RETRY_INTERVAL_SECS: u64 = 2;
const REFRESH_INTERVAL_SECS: u64 = 15 * 60;
const UNKNOWN_KID_REFRESH_COOLDOWN_SECS: u64 = 30;
const MAX_JWKS_BYTES: usize = 1024 * 1024;
/// Maximum duration cached JWKS remain trusted when the IdP JWKS endpoint is
/// unreachable (`JWKS_MAX_STALE_TTL`, default `24h`).
pub const DEFAULT_JWKS_MAX_STALE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

type JwksFetchTx = broadcast::Sender<Result<Arc<JwkSet>, String>>;

struct LoadedJwks {
    set: Arc<JwkSet>,
    last_refreshed: Instant,
}

struct FetchState {
    in_flight: Option<JwksFetchTx>,
    last_on_demand_refresh: Option<Instant>,
}

/// JWKS could not be fetched on the cold path: **503**.
#[derive(Debug, Clone)]
pub struct JwksUnavailable(pub String);

impl std::fmt::Display for JwksUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JwksUnavailable {}

#[derive(Clone)]
pub struct JwtValidatorState {
    issuer_name: Arc<str>,
    issuer: Arc<str>,
    jwks_uri: Option<Arc<str>>,
    discovered_jwks_uri: Arc<RwLock<Option<String>>>,
    allowed_audiences: Vec<String>,
    jwks: Arc<ArcSwapOption<LoadedJwks>>,
    client: reqwest::Client,
    /// In-flight fetch & unknown-kid refresh cooldown. Waiters subscribe; the
    /// actual fetch runs in a detached task so cancelling a caller future never
    /// leaves `in_flight` wedged.
    fetch_state: Arc<Mutex<FetchState>>,
    refresh_cooldown: Duration,
    max_stale_ttl: Duration,
    refresh_started: Arc<AtomicBool>,
}

impl JwtValidatorState {
    pub fn new(
        issuer_name: String,
        issuer: String,
        jwks_uri: Option<String>,
        allowed_audiences: Vec<String>,
    ) -> Self {
        Self::with_options(
            issuer_name,
            issuer,
            jwks_uri,
            allowed_audiences,
            Duration::from_secs(UNKNOWN_KID_REFRESH_COOLDOWN_SECS),
            DEFAULT_JWKS_MAX_STALE_TTL,
        )
    }

    pub fn with_max_stale_ttl(
        issuer_name: String,
        issuer: String,
        jwks_uri: Option<String>,
        allowed_audiences: Vec<String>,
        max_stale_ttl: Duration,
    ) -> Self {
        Self::with_options(
            issuer_name,
            issuer,
            jwks_uri,
            allowed_audiences,
            Duration::from_secs(UNKNOWN_KID_REFRESH_COOLDOWN_SECS),
            max_stale_ttl,
        )
    }

    pub fn with_refresh_cooldown(
        issuer_name: String,
        issuer: String,
        jwks_uri: Option<String>,
        allowed_audiences: Vec<String>,
        refresh_cooldown: Duration,
    ) -> Self {
        Self::with_options(
            issuer_name,
            issuer,
            jwks_uri,
            allowed_audiences,
            refresh_cooldown,
            DEFAULT_JWKS_MAX_STALE_TTL,
        )
    }

    pub fn with_options(
        issuer_name: String,
        issuer: String,
        jwks_uri: Option<String>,
        allowed_audiences: Vec<String>,
        refresh_cooldown: Duration,
        max_stale_ttl: Duration,
    ) -> Self {
        crate::net::install_rustls_provider();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to create reqwest client");

        Self {
            issuer_name: issuer_name.into(),
            issuer: issuer.into(),
            jwks_uri: jwks_uri.map(Into::into),
            discovered_jwks_uri: Arc::new(RwLock::new(None)),
            allowed_audiences,
            jwks: Arc::new(ArcSwapOption::empty()),
            client,
            fetch_state: Arc::new(Mutex::new(FetchState {
                in_flight: None,
                last_on_demand_refresh: None,
            })),
            refresh_cooldown,
            max_stale_ttl,
            refresh_started: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns the cached JWKS only if it was refreshed within `max_stale_ttl`.
    pub fn fresh_jwks(&self) -> Option<Arc<JwkSet>> {
        let loaded = self.jwks.load_full()?;
        if loaded.last_refreshed.elapsed() >= self.max_stale_ttl {
            return None;
        }
        Some(Arc::clone(&loaded.set))
    }

    #[cfg(test)]
    pub(crate) fn seed_jwks_for_test(&self, set: JwkSet, last_refreshed: Instant) {
        self.jwks.store(Some(Arc::new(LoadedJwks {
            set: Arc::new(set),
            last_refreshed,
        })));
    }

    /// Returns the currently cached JWKS (if within `max_stale_ttl`), or
    /// joins/starts a cancel-safe singleflight cold-path fetch.
    pub async fn get_jwks(&self) -> Result<Arc<JwkSet>, JwksUnavailable> {
        if let Some(jwks) = self.fresh_jwks() {
            return Ok(jwks);
        }

        let mut rx = {
            let mut state = self.fetch_state.lock().await;
            if let Some(jwks) = self.fresh_jwks() {
                return Ok(jwks);
            }
            if let Some(tx) = state.in_flight.as_ref() {
                tx.subscribe()
            } else {
                self.spawn_singleflight(&mut state, "cold_path")
            }
        };

        match rx.recv().await {
            Ok(Ok(jwks)) => Ok(jwks),
            Ok(Err(msg)) => Err(JwksUnavailable(msg)),
            Err(_) => match self.fresh_jwks() {
                Some(jwks) => Ok(jwks),
                None => Err(JwksUnavailable("in-flight jwks fetch ended".to_string())),
            },
        }
    }

    /// Triggers a singleflight-coalesced, cancel-safe, cooldown-throttled JWKS
    /// refetch when a pre-validated token presents a `kid` absent from the
    /// currently cached key set.
    pub async fn refresh_for_unknown_kid(&self, kid: &str) -> Option<Arc<JwkSet>> {
        let mut rx = {
            let mut state = self.fetch_state.lock().await;
            if let Some(jwks) = self.fresh_jwks() {
                if jwks.find(kid).is_some() {
                    return Some(jwks);
                }
            }
            if let Some(tx) = state.in_flight.as_ref() {
                tx.subscribe()
            } else {
                if let Some(last) = state.last_on_demand_refresh {
                    if last.elapsed() < self.refresh_cooldown {
                        return None;
                    }
                }
                state.last_on_demand_refresh = Some(Instant::now());
                self.spawn_singleflight(&mut state, "unknown_kid")
            }
        };

        match rx.recv().await {
            Ok(Ok(jwks)) => {
                info!(
                    issuer = %self.issuer,
                    kid = %kid,
                    "jwks refreshed after unknown kid"
                );
                Some(jwks)
            }
            Ok(Err(err)) => {
                warn!(
                    issuer = %self.issuer,
                    kid = %kid,
                    error_type = crate::error::ErrorKind::Network.as_str(),
                    error_message = %err,
                    "jwks on-demand refresh failed; keeping cached keys"
                );
                None
            }
            Err(_) => self.fresh_jwks(),
        }
    }

    /// Spawns a detached singleflight task that always clears `in_flight` and
    /// broadcasts the outcome even if every awaiting request future is dropped.
    fn spawn_singleflight(
        &self,
        state: &mut FetchState,
        trigger: &'static str,
    ) -> broadcast::Receiver<Result<Arc<JwkSet>, String>> {
        let (tx, rx) = broadcast::channel(1);
        state.in_flight = Some(tx.clone());
        let this = self.clone();
        tokio::spawn(async move {
            let result = this.fetch_and_store(trigger).await;
            {
                let mut st = this.fetch_state.lock().await;
                st.in_flight = None;
            }
            let _ = tx.send(result);
        });
        rx
    }

    /// Returns whether `kid` is present in the currently loaded fresh JWKS.
    pub fn has_kid(&self, kid: &str) -> bool {
        self.fresh_jwks()
            .is_some_and(|jwks| jwks.find(kid).is_some())
    }

    async fn resolve_jwks_uri(&self) -> Result<String, String> {
        if let Some(uri) = &self.jwks_uri {
            return Ok(uri.to_string());
        }
        if let Some(uri) = self.discovered_jwks_uri.read().await.clone() {
            return Ok(uri);
        }
        let base = self.issuer.trim_end_matches('/');
        let oidc_url = format!("{base}/.well-known/openid-configuration");
        let oauth_url = format!("{base}/.well-known/oauth-authorization-server");
        let uri = match discover_jwks_uri(&self.client, &oidc_url, &self.issuer).await {
            Ok(uri) => uri,
            Err(oidc_err) => discover_jwks_uri(&self.client, &oauth_url, &self.issuer)
                .await
                .map_err(|oauth_err| {
                    format!(
                        "jwks discovery failed: {oidc_url} ({oidc_err}); {oauth_url} ({oauth_err})"
                    )
                })?,
        };
        *self.discovered_jwks_uri.write().await = Some(uri.clone());
        Ok(uri)
    }

    async fn fetch_and_store(&self, trigger: &'static str) -> Result<Arc<JwkSet>, String> {
        let start = Instant::now();
        let res = async {
            let uri = self.resolve_jwks_uri().await?;
            match fetch_jwks(&self.client, &uri).await {
                Ok(set) if set.keys.is_empty() => {
                    Err(format!("jwks fetch {uri}: empty key set refused"))
                }
                Ok(set) => {
                    let arc = Arc::new(set);
                    self.jwks.store(Some(Arc::new(LoadedJwks {
                        set: Arc::clone(&arc),
                        last_refreshed: Instant::now(),
                    })));
                    Ok(arc)
                }
                Err(err) => {
                    if self.jwks_uri.is_none() {
                        *self.discovered_jwks_uri.write().await = None;
                    }
                    Err(format!("jwks fetch {uri}: {err}"))
                }
            }
        }
        .await;
        let outcome = if res.is_ok() { "ok" } else { "error" };
        metrics::record_jwks_refresh(
            &self.issuer_name,
            trigger,
            outcome,
            start.elapsed().as_secs_f64(),
        );
        res
    }

    pub fn get_issuer(&self) -> String {
        self.issuer.to_string()
    }

    pub fn get_allowed_audiences(&self) -> &[String] {
        &self.allowed_audiences
    }

    /// Returns `true` when JWKS was previously loaded but has exceeded
    /// `max_stale_ttl` without a successful refresh.
    pub fn is_stale(&self) -> bool {
        self.jwks
            .load_full()
            .is_some_and(|loaded| loaded.last_refreshed.elapsed() >= self.max_stale_ttl)
    }

    /// Check if JWKS is loaded and within `max_stale_ttl` (non-blocking).
    pub fn is_ready(&self) -> bool {
        self.fresh_jwks().is_some()
    }

    /// Starts fetching JWKS immediately in the background on `runtime` and
    /// refreshes every 15m (clamped to `max_stale_ttl / 2`, floor 2s, so short
    /// `JWKS_MAX_STALE_TTL` values never self-expire while healthy; or retries
    /// every 2s until loaded), stopping when `shutdown` becomes `true`.
    pub fn spawn_refresh_loop(
        &self,
        runtime: &tokio::runtime::Handle,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if self
            .refresh_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let state = self.clone();
        runtime.spawn(async move {
            let mut first = true;
            loop {
                if !first {
                    let delay = if state.is_ready() {
                        healthy_refresh_sleep(state.max_stale_ttl)
                    } else {
                        Duration::from_secs(RETRY_INTERVAL_SECS)
                    };
                    let stopped = tokio::select! {
                        biased;
                        _ = async {
                            if !*shutdown.borrow() {
                                let _ = shutdown.wait_for(|&s| s).await;
                            }
                        } => true,
                        _ = tokio::time::sleep(delay) => false,
                    };
                    if stopped {
                        return;
                    }
                }
                let trigger = if first { "startup" } else { "background" };
                first = false;
                let res = tokio::select! {
                    biased;
                    _ = async {
                        if !*shutdown.borrow() {
                            let _ = shutdown.wait_for(|&s| s).await;
                        }
                    } => return,
                    res = state.refresh_jwks(trigger) => res,
                };
                if let Err(err) = res {
                    if state.is_ready() {
                        warn!(
                            issuer = %state.issuer,
                            error_type = crate::error::ErrorKind::Network.as_str(),
                            error_message = %err,
                            "jwks background refresh failed"
                        );
                    } else {
                        warn!(
                            issuer = %state.issuer,
                            error_type = crate::error::ErrorKind::Network.as_str(),
                            error_message = %err,
                            "jwks fetch failed; will retry in background"
                        );
                    }
                }
            }
        });
    }

    async fn refresh_jwks(&self, trigger: &'static str) -> Result<(), String> {
        let was_empty = self.fresh_jwks().is_none();
        self.fetch_and_store(trigger).await?;
        if was_empty {
            info!(issuer = %self.issuer, "jwks loaded successfully");
        } else {
            info!(issuer = %self.issuer, "jwks refreshed successfully");
        }
        Ok(())
    }
}

/// Healthy background refresh sleep: 15m by default, clamped to `max_stale_ttl / 2`
/// (with a floor of `RETRY_INTERVAL_SECS` = 2s) so short `JWKS_MAX_STALE_TTL`
/// configurations refresh before keys expire.
fn healthy_refresh_sleep(max_stale_ttl: Duration) -> Duration {
    Duration::from_secs(REFRESH_INTERVAL_SECS)
        .min(max_stale_ttl / 2)
        .max(Duration::from_secs(RETRY_INTERVAL_SECS))
}

#[derive(Deserialize)]
struct DiscoveryDoc {
    issuer: Option<String>,
    jwks_uri: Option<String>,
}

async fn discover_jwks_uri(
    client: &reqwest::Client,
    url: &str,
    expected_issuer: &str,
) -> Result<String, String> {
    let mut res = client.get(url).send().await.map_err(|e| e.to_string())?;
    let status = res.status();
    if status.is_redirection() {
        return Err(format!("redirects not allowed (status {status})"));
    }
    if !status.is_success() {
        return Err(format!("status {status}"));
    }
    let body = read_bounded_body(&mut res, MAX_JWKS_BYTES).await?;
    let doc: DiscoveryDoc = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let doc_issuer = doc.issuer.as_deref().map(str::trim).unwrap_or("");
    if doc_issuer != expected_issuer {
        return Err(format!(
            "discovery issuer mismatch: got {doc_issuer:?}, expected {expected_issuer:?}"
        ));
    }
    let uri = doc
        .jwks_uri
        .map(|s| s.trim().to_string())
        .filter(|s| {
            (s.starts_with("https://") || s.starts_with("http://"))
                && !s.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
                && s.len() > "http://".len()
        })
        .ok_or_else(|| "missing valid jwks_uri".to_string())?;
    if expected_issuer.starts_with("https://") && !uri.starts_with("https://") {
        return Err(format!(
            "refusing https->http downgrade for jwks_uri {uri:?}"
        ));
    }
    Ok(uri)
}

async fn fetch_jwks(client: &reqwest::Client, uri: &str) -> Result<JwkSet, String> {
    let mut res = client.get(uri).send().await.map_err(|e| e.to_string())?;
    let status = res.status();
    if status.is_redirection() {
        return Err(format!("redirects not allowed (status {status})"));
    }
    if !status.is_success() {
        return Err(format!("status {status}"));
    }
    let body = read_bounded_body(&mut res, MAX_JWKS_BYTES).await?;
    serde_json::from_slice::<JwkSet>(&body).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn cold_path_failure_does_not_thundering_herd() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let state = JwtValidatorState::new(
            "test".into(),
            "https://auth".into(),
            Some(format!("http://{addr}/jwks")),
            vec!["api".into()],
        );
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let s = state.clone();
            tasks.push(tokio::spawn(async move { s.get_jwks().await }));
        }
        for t in tasks {
            assert!(t.await.unwrap().is_err());
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "waiters must share the failed cold-path fetch instead of retrying concurrently"
        );
    }

    async fn spawn_dynamic_jwks(
        body: Arc<std::sync::Mutex<String>>,
        delay: Duration,
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let payload = body.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (addr, hits)
    }

    fn ed25519_jwks_json(kids: &[&str]) -> String {
        let keys: Vec<serde_json::Value> = kids
            .iter()
            .map(|kid| {
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": kid,
                    "use": "sig",
                    "alg": "EdDSA",
                    "x": "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI"
                })
            })
            .collect();
        serde_json::json!({ "keys": keys }).to_string()
    }

    #[tokio::test]
    async fn unknown_kid_refetches_coalesces_and_respects_cooldown() {
        let body = Arc::new(std::sync::Mutex::new(ed25519_jwks_json(&["k1"])));
        let (addr, hits) = spawn_dynamic_jwks(body.clone(), Duration::from_millis(30)).await;

        let state = JwtValidatorState::with_refresh_cooldown(
            "test".into(),
            "https://auth".into(),
            Some(format!("http://{addr}/jwks")),
            vec!["api".into()],
            Duration::from_millis(150),
        );

        let initial = state.get_jwks().await.unwrap();
        assert!(initial.find("k1").is_some());
        assert!(initial.find("k2").is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        *body.lock().unwrap() = ed25519_jwks_json(&["k1", "k2"]);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let s = state.clone();
            tasks.push(tokio::spawn(async move {
                s.refresh_for_unknown_kid("k2").await
            }));
        }
        for t in tasks {
            let jwks = t.await.unwrap().expect("expected refreshed jwks");
            assert!(jwks.find("k2").is_some());
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        assert!(state.refresh_for_unknown_kid("bogus").await.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        tokio::time::sleep(Duration::from_millis(180)).await;
        *body.lock().unwrap() = ed25519_jwks_json(&["k2", "k3"]);
        let refreshed = state
            .refresh_for_unknown_kid("k3")
            .await
            .expect("expected refetch after cooldown");
        assert!(refreshed.find("k3").is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn cancelled_first_caller_does_not_deadlock_singleflight() {
        let body = Arc::new(std::sync::Mutex::new(ed25519_jwks_json(&["k1"])));
        let (addr, _hits) = spawn_dynamic_jwks(body, Duration::from_millis(80)).await;
        let state = JwtValidatorState::new(
            "test".into(),
            "https://auth".into(),
            Some(format!("http://{addr}/jwks")),
            vec!["api".into()],
        );

        // Start a cold-path fetch and cancel its future after 10ms.
        let s1 = state.clone();
        let timed_out = tokio::time::timeout(Duration::from_millis(10), s1.get_jwks()).await;
        assert!(timed_out.is_err());

        // Subsequent caller must NOT deadlock and must receive the completed JWKS.
        let jwks = tokio::time::timeout(Duration::from_secs(2), state.get_jwks())
            .await
            .expect("must not deadlock")
            .expect("jwks loaded");
        assert!(jwks.find("k1").is_some());
    }

    #[tokio::test]
    async fn discovery_enforces_issuer_match_no_redirects_and_no_https_downgrade() {
        let spawn_static = |status: &'static str, extra_header: &'static str, body: String| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let payload = body.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = sock.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 {status}\r\n{extra_header}content-length: {}\r\nconnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            addr
        };

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. Redirect refused.
        let redir_addr = spawn_static(
            "302 Found",
            "Location: http://127.0.0.1/other\r\n",
            String::new(),
        )
        .await;
        let err = discover_jwks_uri(
            &client,
            &format!("http://{redir_addr}/.well-known/openid-configuration"),
            &format!("http://{redir_addr}"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("redirects not allowed"), "{err}");

        // 2. Issuer mismatch refused.
        let mismatch_addr = spawn_static(
            "200 OK",
            "content-type: application/json\r\n",
            r#"{"issuer":"https://evil.example","jwks_uri":"https://evil.example/jwks"}"#.into(),
        )
        .await;
        let err = discover_jwks_uri(
            &client,
            &format!("http://{mismatch_addr}/.well-known/openid-configuration"),
            &format!("http://{mismatch_addr}"),
        )
        .await
        .unwrap_err();
        assert!(err.contains("issuer mismatch"), "{err}");

        // 3. https -> http downgrade refused.
        let downgrade_addr = spawn_static(
            "200 OK",
            "content-type: application/json\r\n",
            r#"{"issuer":"https://idp.example","jwks_uri":"http://idp.example/jwks"}"#.into(),
        )
        .await;
        let err = discover_jwks_uri(
            &client,
            &format!("http://{downgrade_addr}/.well-known/openid-configuration"),
            "https://idp.example",
        )
        .await
        .unwrap_err();
        assert!(err.contains("downgrade"), "{err}");

        // 4. Empty JWKS refused (does not wipe cache).
        let empty_body = Arc::new(std::sync::Mutex::new(ed25519_jwks_json(&["k1"])));
        let (jwks_addr, _) = spawn_dynamic_jwks(empty_body.clone(), Duration::ZERO).await;
        let state = JwtValidatorState::new(
            "test".into(),
            "https://auth".into(),
            Some(format!("http://{jwks_addr}/jwks")),
            vec!["api".into()],
        );
        assert!(state.get_jwks().await.unwrap().find("k1").is_some());
        *empty_body.lock().unwrap() = r#"{"keys":[]}"#.into();
        assert!(state.fetch_and_store("background").await.is_err());
        assert!(state.has_kid("k1"), "existing cache must remain intact");
    }

    #[tokio::test]
    async fn jwks_expires_after_max_stale_ttl_and_recovers_on_refresh() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(AtomicBool::new(true));
        let healthy_srv = Arc::clone(&healthy);
        let jwks_payload = ed25519_jwks_json(&["k1"]);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let ok = healthy_srv.load(Ordering::SeqCst);
                let payload = jwks_payload.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = if ok {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        )
                    } else {
                        "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let state = JwtValidatorState::with_max_stale_ttl(
            "test".into(),
            "https://auth".into(),
            Some(format!("http://{addr}/jwks")),
            vec!["api".into()],
            Duration::from_millis(120),
        );

        assert!(state.get_jwks().await.unwrap().find("k1").is_some());
        assert!(state.is_ready());
        assert!(state.has_kid("k1"));

        // IdP goes down: within max_stale_ttl cached keys remain trusted.
        healthy.store(false, Ordering::SeqCst);
        assert!(state.get_jwks().await.is_ok());

        // Past max_stale_ttl: stale keys MUST NOT be trusted indefinitely.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!state.is_ready());
        assert!(!state.has_kid("k1"));
        assert!(
            state.get_jwks().await.is_err(),
            "expired JWKS with unreachable IdP must fail closed with JwksUnavailable"
        );

        // Once IdP returns, get_jwks refreshes cleanly and restores readiness.
        healthy.store(true, Ordering::SeqCst);
        assert!(state.get_jwks().await.unwrap().find("k1").is_some());
        assert!(state.is_ready());
        assert!(state.has_kid("k1"));
    }

    #[test]
    fn healthy_refresh_sleep_clamps_to_half_max_stale_ttl_with_retry_floor() {
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(5 * 60)),
            Duration::from_secs(150)
        );
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(15 * 60)),
            Duration::from_secs(450)
        );
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(30 * 60)),
            Duration::from_secs(REFRESH_INTERVAL_SECS)
        );
        assert_eq!(
            healthy_refresh_sleep(DEFAULT_JWKS_MAX_STALE_TTL),
            Duration::from_secs(REFRESH_INTERVAL_SECS)
        );
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(10)),
            Duration::from_secs(5)
        );
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(2)),
            Duration::from_secs(RETRY_INTERVAL_SECS)
        );
        assert_eq!(
            healthy_refresh_sleep(Duration::from_secs(1)),
            Duration::from_secs(RETRY_INTERVAL_SECS)
        );
    }

    #[test]
    fn fresh_jwks_returns_some_while_fresh_and_none_when_unloaded_or_stale() {
        let state = JwtValidatorState::with_max_stale_ttl(
            "test".into(),
            "https://auth".into(),
            Some("http://127.0.0.1:1/jwks".into()),
            vec!["api".into()],
            Duration::from_secs(60),
        );
        assert!(state.fresh_jwks().is_none());

        let set: JwkSet = serde_json::from_str(&ed25519_jwks_json(&["k1"])).unwrap();
        state.seed_jwks_for_test(set.clone(), Instant::now());
        let loaded = state.fresh_jwks().expect("fresh jwks must be returned");
        assert!(loaded.find("k1").is_some());
        assert!(state.is_ready());

        // Past max_stale_ttl -> fresh_jwks() atomically returns None.
        let stale_at = Instant::now() - Duration::from_secs(120);
        state.seed_jwks_for_test(set, stale_at);
        assert!(state.fresh_jwks().is_none());
        assert!(!state.is_ready());
        assert!(state.is_stale());
    }
}
