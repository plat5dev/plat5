use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{Client, RedisError, Script};
use tokio::sync::{watch, Notify};
use tracing::{info, warn};

use crate::metrics;
use crate::net::install_rustls_provider;

/// Default counter key prefix (`VALKEY_KEY_PREFIX`), so a Valkey shared with other software is safe.
pub const DEFAULT_KEY_PREFIX: &str = "plat5:rl:";

/// Command and connect bound. A dead socket must surface as an error inside this window.
const VALKEY_TIMEOUT: Duration = Duration::from_millis(500);

/// Backoff sequence for the background reconnect loop after Valkey fails.
const RECONNECT_BACKOFF: &[Duration] = &[
    Duration::from_millis(200),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

/// Cluster-wide fixed-window limiter backed by Valkey, or disabled when
/// `RATE_LIMIT_ENABLED=false`. A request's buckets are checked together in one
/// round trip and counted only if every one passes.
///
/// Clones share one connection. When Valkey becomes unreachable (or returns a
/// fatal server error such as `READONLY`/`OOM`/`LOADING`/`CLUSTERDOWN`), the
/// limiter trips its generation-guarded breaker so subsequent checks return
/// [`Unavailable`] immediately (0ms) for the pipeline to fail open, while a
/// single background loop reconnects with capped backoff.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Option<Arc<Inner>>,
}

struct ActiveConn {
    conn: ConnectionManager,
    generation: u64,
}

struct BreakerState {
    up: bool,
    generation: u64,
}

struct Inner {
    client: Client,
    conn: ArcSwapOption<ActiveConn>,
    breaker: Mutex<BreakerState>,
    reconnect: Arc<Notify>,
    key_prefix: String,
    #[cfg(test)]
    _shutdown: Option<watch::Sender<bool>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitInfo {
    pub limit: u64,
    pub remaining: u64,
    pub reset_epoch: u64,
}

/// One fixed-window counter: `key` under the configured Valkey key prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub key: String,
    pub requests: u64,
    pub window_seconds: u64,
}

/// What a check of a request's buckets found, one info per bucket, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every bucket passed, and each was counted.
    Allowed(Vec<RateLimitInfo>),
    /// At least one was full; none was counted. `retry_after` is the longest wait
    /// among the full ones.
    Exceeded {
        retry_after: u64,
        infos: Vec<RateLimitInfo>,
    },
}

/// Valkey didn't answer in time, or is currently disconnected: caller fails open.
#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable;

impl RateLimiter {
    /// Connect eagerly, failing if `url` is invalid or Valkey does not answer.
    #[cfg(test)]
    pub async fn connect(url: &str, key_prefix: String) -> Result<Self, RedisError> {
        install_rustls_provider();
        let client = Client::open(url)?;
        let conn = open_manager(client.clone()).await?;
        metrics::record_valkey_up(true);
        let (tx, rx) = watch::channel(false);
        let inner = Arc::new(Inner {
            client,
            conn: ArcSwapOption::from(Some(Arc::new(ActiveConn {
                conn,
                generation: 1,
            }))),
            breaker: Mutex::new(BreakerState {
                up: true,
                generation: 1,
            }),
            reconnect: Arc::new(Notify::new()),
            key_prefix,
            _shutdown: Some(tx),
        });
        spawn_reconnect_loop(&inner, &tokio::runtime::Handle::current(), rx);
        Ok(Self { inner: Some(inner) })
    }

    /// Validate `url` eagerly and attempt an initial connect. If Valkey is
    /// unreachable at boot, starts degraded (failing open) and reconnects in
    /// the background on `runtime` until `shutdown` becomes `true`.
    pub async fn connect_or_start(
        url: &str,
        key_prefix: String,
        runtime: &tokio::runtime::Handle,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Self, RedisError> {
        install_rustls_provider();
        let client = Client::open(url)?;
        let (active, up, generation) = match open_manager(client.clone()).await {
            Ok(conn) => {
                metrics::record_valkey_up(true);
                (
                    Some(Arc::new(ActiveConn {
                        conn,
                        generation: 1,
                    })),
                    true,
                    1,
                )
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "valkey unavailable at startup; rate limiting failing open until reconnected"
                );
                metrics::record_valkey_up(false);
                (None, false, 0)
            }
        };
        let inner = Arc::new(Inner {
            client,
            conn: ArcSwapOption::from(active),
            breaker: Mutex::new(BreakerState { up, generation }),
            reconnect: Arc::new(Notify::new()),
            key_prefix,
            #[cfg(test)]
            _shutdown: None,
        });
        spawn_reconnect_loop(&inner, runtime, shutdown);
        if !up {
            inner.reconnect.notify_one();
        }
        Ok(Self { inner: Some(inner) })
    }

    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Whether Valkey is currently reachable. When already marked down, returns
    /// an error immediately instead of waiting on a dead socket.
    pub async fn ping(&self) -> Result<(), RedisError> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(());
        };
        if !is_up(inner) {
            return Err(RedisError::from(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "valkey disconnected",
            )));
        }
        let Some(active) = inner.conn.load_full() else {
            return Err(RedisError::from(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "valkey disconnected",
            )));
        };
        let mut conn = active.conn.clone();
        let start = Instant::now();
        let result = redis::cmd("PING").query_async(&mut conn).await;
        let outcome = if result.is_ok() { "ok" } else { "error" };
        metrics::record_valkey_command("ping", outcome, start.elapsed().as_secs_f64());
        if let Err(ref err) = result {
            note_disconnect(inner, active.generation, err);
        }
        result
    }

    /// Check every bucket, and count them all only if all pass. No buckets or
    /// disabled: no trip. When Valkey is marked down, returns [`Unavailable`]
    /// immediately (0ms) so the caller can fail open without paying a timeout.
    pub async fn check(&self, buckets: &[Bucket]) -> Result<Verdict, Unavailable> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(Verdict::Allowed(Vec::new()));
        };
        if buckets.is_empty() {
            return Ok(Verdict::Allowed(Vec::new()));
        }
        if !is_up(inner) {
            return Err(Unavailable);
        }
        let Some(active) = inner.conn.load_full() else {
            return Err(Unavailable);
        };
        let mut invocation = CHECK.prepare_invoke();
        for bucket in buckets {
            invocation
                .key(format!("{}{}", inner.key_prefix, bucket.key))
                .arg(bucket.requests)
                .arg(bucket.window_seconds);
        }
        let mut conn = active.conn.clone();
        let start = Instant::now();
        match invocation.invoke_async::<Vec<i64>>(&mut conn).await {
            Ok(vals) if vals.len() == 1 + 2 * buckets.len() => {
                metrics::record_valkey_command("check", "ok", start.elapsed().as_secs_f64());
                Ok(verdict(buckets, vals[0] == 1, &vals[1..], now_epoch()))
            }
            Ok(_) => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                warn!("rate limit script returned unexpected value");
                Err(Unavailable)
            }
            Err(err) => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                note_disconnect(inner, active.generation, &err);
                Err(Unavailable)
            }
        }
    }
}

fn is_up(inner: &Inner) -> bool {
    inner.breaker.lock().unwrap_or_else(|e| e.into_inner()).up
}

/// Returns true for fatal Valkey/Redis server errors that should trip the
/// circuit breaker so requests fail open immediately rather than hitting
/// repeated server errors (`READONLY`, `OOM`, `LOADING`, `CLUSTERDOWN`, etc.).
fn is_breaker_server_error(err: &RedisError) -> bool {
    let code = err.code().unwrap_or_default();
    if matches!(
        code,
        "READONLY" | "OOM" | "LOADING" | "CLUSTERDOWN" | "MASTERDOWN" | "TRYAGAIN"
    ) {
        return true;
    }
    let msg = err.to_string();
    ["READONLY", "OOM", "LOADING", "CLUSTERDOWN", "MASTERDOWN"]
        .iter()
        .any(|prefix| msg.contains(prefix))
}

/// A response timeout, broken socket, or fatal Valkey server error flips the
/// breaker to down if and only if `failed_gen` is still the current connection
/// generation (preventing a stale in-flight failure from tripping a freshly
/// reconnected connection).
fn note_disconnect(inner: &Arc<Inner>, failed_gen: u64, err: &RedisError) {
    if err.is_io_error()
        || err.is_unrecoverable_error()
        || err.is_timeout()
        || is_breaker_server_error(err)
    {
        let tripped = {
            let mut st = inner.breaker.lock().unwrap_or_else(|e| e.into_inner());
            if st.generation == failed_gen && st.up {
                st.up = false;
                true
            } else {
                false
            }
        };
        if tripped {
            warn!(error = %err, "valkey unavailable; rate limiting failing open");
            metrics::record_valkey_up(false);
            inner.reconnect.notify_one();
        }
    } else {
        warn!(error = %err, "rate limit valkey error");
    }
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let _ = shutdown.wait_for(|&stopped| stopped).await;
}

fn spawn_reconnect_loop(
    inner: &Arc<Inner>,
    runtime: &tokio::runtime::Handle,
    mut shutdown: watch::Receiver<bool>,
) {
    let weak = Arc::downgrade(inner);
    let reconnect = Arc::clone(&inner.reconnect);
    runtime.spawn(async move {
        loop {
            let up = match weak.upgrade() {
                Some(inner) => is_up(&inner),
                None => return,
            };
            if up {
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown) => return,
                    _ = reconnect.notified() => {}
                }
                continue;
            }
            let mut attempt = 0usize;
            loop {
                let delay = RECONNECT_BACKOFF[attempt.min(RECONNECT_BACKOFF.len() - 1)];
                attempt = attempt.saturating_add(1);
                let stopped = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown) => true,
                    _ = tokio::time::sleep(delay) => false,
                };
                if stopped {
                    return;
                }
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                if is_up(&inner) {
                    break;
                }
                let opened = tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown) => return,
                    res = open_manager(inner.client.clone()) => res,
                };
                match opened {
                    Ok(mut conn) => {
                        if redis::cmd("PING")
                            .query_async::<String>(&mut conn)
                            .await
                            .is_ok()
                        {
                            let mut st = inner.breaker.lock().unwrap_or_else(|e| e.into_inner());
                            st.generation = st.generation.wrapping_add(1);
                            let next_gen = st.generation;
                            inner.conn.store(Some(Arc::new(ActiveConn {
                                conn,
                                generation: next_gen,
                            })));
                            st.up = true;
                            drop(st);
                            metrics::record_valkey_up(true);
                            info!("valkey reconnected; rate limiting restored");
                            break;
                        }
                    }
                    Err(err) if attempt == 1 => {
                        warn!(error = %err, "valkey reconnect attempt failed; retrying in background");
                    }
                    Err(_) => {}
                }
            }
        }
    });
}

/// `0` is one attempt. redis-rs passes this count to backon as extra sleeps
/// after the first failure.
fn manager_config() -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_response_timeout(VALKEY_TIMEOUT)
        .set_connection_timeout(VALKEY_TIMEOUT)
        .set_number_of_retries(0)
}

async fn open_manager(client: Client) -> Result<ConnectionManager, RedisError> {
    ConnectionManager::new_with_config(client, manager_config()).await
}

/// KEYS are the buckets; ARGV holds each one's limit and window, in order.
/// Returns `{allowed, count1, ttl1, count2, ttl2, ...}`: every bucket is read
/// first, and incremented only when none is full. Self-heals keys with
/// `TTL == -1` (missing expiry after a crash between `INCR` and `EXPIRE`).
const CHECK_SCRIPT: &str = r#"
local allowed = 1
for i, key in ipairs(KEYS) do
  local n = tonumber(redis.call('GET', key) or '0')
  if n >= tonumber(ARGV[2 * i - 1]) then allowed = 0 end
end
local out = {allowed}
for i, key in ipairs(KEYS) do
  local window = tonumber(ARGV[2 * i])
  local n
  if allowed == 1 then
    n = redis.call('INCR', key)
    if n == 1 then redis.call('EXPIRE', key, window) end
  else
    n = tonumber(redis.call('GET', key) or '0')
  end
  local ttl = redis.call('TTL', key)
  if ttl == -1 then
    redis.call('EXPIRE', key, window)
    ttl = window
  elseif ttl < 0 then
    ttl = window
  end
  table.insert(out, n)
  table.insert(out, ttl)
end
return out
"#;

static CHECK: LazyLock<Script> = LazyLock::new(|| Script::new(CHECK_SCRIPT));

/// The verdict from the script's counts and TTLs (`counts` is `{count, ttl}` per bucket).
fn verdict(buckets: &[Bucket], allowed: bool, counts: &[i64], now: u64) -> Verdict {
    let mut infos = Vec::with_capacity(buckets.len());
    let mut retry_after = 0;
    for (bucket, pair) in buckets.iter().zip(counts.chunks(2)) {
        let count = pair[0].max(0) as u64;
        let ttl = pair[1].max(1) as u64;
        let full = !allowed && count >= bucket.requests;
        if full {
            retry_after = retry_after.max(ttl);
        }
        infos.push(RateLimitInfo {
            limit: bucket.requests,
            remaining: if full {
                0
            } else {
                bucket.requests.saturating_sub(count)
            },
            reset_epoch: now.saturating_add(ttl),
        });
    }
    if allowed {
        Verdict::Allowed(infos)
    } else {
        Verdict::Exceeded { retry_after, infos }
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use uuid::Uuid;

    fn valkey_test_url() -> Option<String> {
        if let Ok(url) = std::env::var("VALKEY_TEST_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if std::env::var("CI").is_ok_and(|v| !v.is_empty() && v != "false" && v != "0") {
            panic!("CI is set but VALKEY_TEST_URL is unset; refusing to skip Valkey tests");
        }
        None
    }

    #[test]
    fn a_full_bucket_refuses_and_counts_nothing() {
        let buckets = [
            Bucket {
                key: "a".into(),
                requests: 3,
                window_seconds: 1,
            },
            Bucket {
                key: "b".into(),
                requests: 2,
                window_seconds: 10,
            },
        ];
        assert_eq!(
            verdict(&buckets, true, &[1, 1, 2, 9], 100),
            Verdict::Allowed(vec![
                RateLimitInfo {
                    limit: 3,
                    remaining: 2,
                    reset_epoch: 101
                },
                RateLimitInfo {
                    limit: 2,
                    remaining: 0,
                    reset_epoch: 109
                },
            ])
        );
        assert_eq!(
            verdict(&buckets, false, &[1, 1, 2, 9], 100),
            Verdict::Exceeded {
                retry_after: 9,
                infos: vec![
                    RateLimitInfo {
                        limit: 3,
                        remaining: 2,
                        reset_epoch: 101
                    },
                    RateLimitInfo {
                        limit: 2,
                        remaining: 0,
                        reset_epoch: 109
                    },
                ]
            }
        );
    }

    #[test]
    fn breaker_trips_on_fatal_valkey_server_errors_and_ignores_stale_generation() {
        for msg in [
            "READONLY You can't write against a read only replica.",
            "OOM command not allowed when used memory > 'maxmemory'.",
            "LOADING Valkey is loading the dataset in memory",
            "CLUSTERDOWN The cluster is down",
        ] {
            let err =
                RedisError::from((redis::ErrorKind::ResponseError, "server error", msg.into()));
            assert!(is_breaker_server_error(&err), "{msg}");
        }
        let benign = RedisError::from((redis::ErrorKind::TypeError, "type error"));
        assert!(!is_breaker_server_error(&benign));

        // Stale generation failure must NOT flip breaker on a newer healthy generation.
        let client = Client::open("redis://127.0.0.1:6379").unwrap();
        let inner = Arc::new(Inner {
            client,
            conn: ArcSwapOption::empty(),
            breaker: Mutex::new(BreakerState {
                up: true,
                generation: 2,
            }),
            reconnect: Arc::new(Notify::new()),
            key_prefix: DEFAULT_KEY_PREFIX.into(),
            _shutdown: None,
        });
        let io_err = RedisError::from(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "stale timeout",
        ));
        note_disconnect(&inner, 1, &io_err);
        assert!(is_up(&inner), "stale gen 1 failure must not trip gen 2");

        note_disconnect(&inner, 2, &io_err);
        assert!(!is_up(&inner), "matching gen 2 failure must trip breaker");
    }

    #[tokio::test]
    async fn connect_to_silent_peer_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = sock.read(&mut buf).await;
                    std::future::pending::<()>().await;
                });
            }
        });

        let started = Instant::now();
        let result =
            RateLimiter::connect(&format!("redis://{addr}"), DEFAULT_KEY_PREFIX.to_string()).await;
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "connect hung for {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn rediss_url_is_accepted_with_tls_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let (_tx, rx) = watch::channel(false);
        let limiter = RateLimiter::connect_or_start(
            &format!("rediss://{addr}"),
            DEFAULT_KEY_PREFIX.to_string(),
            &tokio::runtime::Handle::current(),
            rx,
        )
        .await
        .expect("rediss:// URL should be accepted by redis client");
        assert!(limiter.is_enabled());
    }

    /// Real Valkey integration test (Q-5): executes the real Lua `CHECK_SCRIPT`
    /// for multi-bucket atomic enforcement, verifies `TTL == -1` self-healing,
    /// and exercises real disconnect + reconnect through a transparent TCP proxy.
    #[tokio::test]
    async fn real_valkey_lua_script_ttl_self_heal_and_disconnect_recovery() {
        let Some(url) = valkey_test_url() else {
            eprintln!("skipping real_valkey_lua_script test: VALKEY_TEST_URL unset");
            return;
        };

        let prefix = format!("test:{}:", Uuid::new_v4());
        let limiter = RateLimiter::connect(&url, prefix.clone())
            .await
            .expect("connect to real valkey");
        limiter.ping().await.expect("ping real valkey");

        // 1. Multi-bucket atomicity: bucket `b` limit 1, bucket `a` limit 5.
        // First request passes and counts both; second exceeds `b` and MUST NOT increment `a`.
        let buckets = [
            Bucket {
                key: "a".into(),
                requests: 5,
                window_seconds: 60,
            },
            Bucket {
                key: "b".into(),
                requests: 1,
                window_seconds: 60,
            },
        ];
        match limiter.check(&buckets).await.expect("first check") {
            Verdict::Allowed(infos) => {
                assert_eq!(infos[0].remaining, 4);
                assert_eq!(infos[1].remaining, 0);
            }
            other => panic!("expected Allowed, got {other:?}"),
        }
        match limiter.check(&buckets).await.expect("second check") {
            Verdict::Exceeded { retry_after, infos } => {
                assert!((1..=60).contains(&retry_after));
                assert_eq!(
                    infos[0].remaining, 4,
                    "a must NOT be incremented when b is full"
                );
                assert_eq!(infos[1].remaining, 0);
            }
            other => panic!("expected Exceeded, got {other:?}"),
        }

        // 2. TTL == -1 self-heal: create a key with NO expiry, run check, verify EXPIRE was applied.
        let raw_client = Client::open(url.as_str()).unwrap();
        let mut raw_conn = raw_client.get_multiplexed_async_connection().await.unwrap();
        let immortal_key = format!("{prefix}immortal");
        redis::cmd("SET")
            .arg(&immortal_key)
            .arg(10)
            .query_async::<()>(&mut raw_conn)
            .await
            .unwrap();
        let ttl_before: i64 = redis::cmd("TTL")
            .arg(&immortal_key)
            .query_async(&mut raw_conn)
            .await
            .unwrap();
        assert_eq!(ttl_before, -1);

        let immortal_bucket = [Bucket {
            key: "immortal".into(),
            requests: 5,
            window_seconds: 30,
        }];
        assert!(matches!(
            limiter
                .check(&immortal_bucket)
                .await
                .expect("immortal check"),
            Verdict::Exceeded { .. }
        ));
        let ttl_after: i64 = redis::cmd("TTL")
            .arg(&immortal_key)
            .query_async(&mut raw_conn)
            .await
            .unwrap();
        assert!(
            (1..=30).contains(&ttl_after),
            "TTL == -1 key must self-heal EXPIRE, got ttl={ttl_after}"
        );

        // 3. Transparent TCP blackhole proxy in front of real Valkey tests real
        // disconnect timeout, 0ms fail-open while down, and automatic reconnect.
        let target_addr = url
            .strip_prefix("redis://")
            .expect("VALKEY_TEST_URL must be redis://host:port")
            .split('/')
            .next()
            .unwrap()
            .to_string();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let live = Arc::new(AtomicBool::new(false));
        let live_accept = Arc::clone(&live);
        tokio::spawn(async move {
            loop {
                let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
                    return;
                };
                if !live_accept.load(Ordering::SeqCst) {
                    // Blackhole until dropped.
                    tokio::spawn(async move {
                        let mut b = [0u8; 64];
                        let _ = client_sock.read(&mut b).await;
                        std::future::pending::<()>().await;
                    });
                    continue;
                }
                let target = target_addr.clone();
                tokio::spawn(async move {
                    if let Ok(mut server_sock) = TcpStream::connect(&target).await {
                        let _ =
                            tokio::io::copy_bidirectional(&mut client_sock, &mut server_sock).await;
                    }
                });
            }
        });

        let (_tx, rx) = watch::channel(false);
        let degraded = RateLimiter::connect_or_start(
            &format!("redis://{proxy_addr}"),
            format!("test:{}:", Uuid::new_v4()),
            &tokio::runtime::Handle::current(),
            rx,
        )
        .await
        .expect("connect_or_start degrades cleanly");

        let started = Instant::now();
        assert_eq!(degraded.check(&buckets).await, Err(Unavailable));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "check must fail open in 0ms while breaker is tripped"
        );

        live.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if degraded.ping().await.is_ok() && degraded.check(&buckets).await.is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "did not reconnect to real valkey"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
