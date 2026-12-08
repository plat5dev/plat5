use std::sync::atomic::{AtomicBool, Ordering};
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

/// Minimum continuous healthy uptime required before resetting reconnect
/// backoff back to step 0, preventing 5 Hz flapping on rapid re-trips.
const HEALTHY_RESET_DURATION: Duration = Duration::from_secs(10);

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
    /// Latched when Valkey returns `CROSSSLOT` on a multi-bucket Lua eval
    /// (Valkey Cluster), switching multi-bucket checks to per-key evals with
    /// zero overhead on standalone Valkey.
    crossslot_fallback: AtomicBool,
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
            crossslot_fallback: AtomicBool::new(false),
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
        let (active, up, generation) = match open_writable_manager(client.clone(), &key_prefix)
            .await
        {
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
            crossslot_fallback: AtomicBool::new(false),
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
        let start = Instant::now();
        if buckets.len() > 1 && inner.crossslot_fallback.load(Ordering::Relaxed) {
            return check_per_key(inner, &active, buckets, start).await;
        }
        let mut invocation = CHECK.prepare_invoke();
        for bucket in buckets {
            invocation
                .key(format!("{}{}", inner.key_prefix, bucket.key))
                .arg(bucket.requests)
                .arg(bucket.window_seconds);
        }
        let mut conn = active.conn.clone();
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
            Err(err) if buckets.len() > 1 && is_crossslot_error(&err) => {
                if !inner.crossslot_fallback.swap(true, Ordering::Relaxed) {
                    info!(
                        "valkey returned CROSSSLOT on multi-bucket rate limit; falling back to per-key checks"
                    );
                }
                check_per_key(inner, &active, buckets, start).await
            }
            Err(err) => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                note_disconnect(inner, active.generation, &err);
                Err(Unavailable)
            }
        }
    }
}

fn is_crossslot_error(err: &RedisError) -> bool {
    err.code() == Some("CROSSSLOT") || err.to_string().contains("CROSSSLOT")
}

/// Per-key fallback for Valkey Cluster when multi-bucket keys hash to different
/// slots (`CROSSSLOT`). Runs a read-only pipelined `GET` + `TTL` pre-check first
/// so an already-full bucket rejects immediately without burning earlier buckets'
/// quota; otherwise runs single-key `CHECK` evals (preserving atomic
/// increment+expiry and `TTL == -1` self-healing) and stops immediately if a
/// concurrent race trips a bucket.
async fn check_per_key(
    inner: &Arc<Inner>,
    active: &ActiveConn,
    buckets: &[Bucket],
    start: Instant,
) -> Result<Verdict, Unavailable> {
    let mut conn = active.conn.clone();
    let keys: Vec<String> = buckets
        .iter()
        .map(|b| format!("{}{}", inner.key_prefix, b.key))
        .collect();

    // 1. Read-only pre-check (pipelined GET + TTL for each bucket key).
    let mut pipe = redis::pipe();
    for key in &keys {
        pipe.cmd("GET").arg(key).cmd("TTL").arg(key);
    }
    let precheck_pairs = match pipe.query_async::<Vec<redis::Value>>(&mut conn).await {
        Ok(values) => match parse_precheck_values(&values, buckets.len()) {
            Some(pairs) => pairs,
            None => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                warn!("rate limit pre-check returned unexpected value");
                return Err(Unavailable);
            }
        },
        Err(err) => {
            metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
            note_disconnect(inner, active.generation, &err);
            return Err(Unavailable);
        }
    };
    if let Some(exceeded) = precheck_exceeded(buckets, &precheck_pairs, now_epoch()) {
        metrics::record_valkey_command("check", "ok", start.elapsed().as_secs_f64());
        return Ok(exceeded);
    }

    // 2. Increment per bucket; stop immediately if a concurrent race trips one.
    let mut passed = Vec::with_capacity(buckets.len());
    let mut counts = Vec::with_capacity(2 * buckets.len());
    for (bucket, key) in buckets.iter().zip(&keys) {
        let mut invocation = CHECK.prepare_invoke();
        invocation
            .key(key)
            .arg(bucket.requests)
            .arg(bucket.window_seconds);
        match invocation.invoke_async::<Vec<i64>>(&mut conn).await {
            Ok(vals) if vals.len() == 3 => {
                let ok = vals[0] == 1;
                passed.push(ok);
                counts.push(vals[1]);
                counts.push(vals[2]);
                if !ok {
                    break;
                }
            }
            Ok(_) => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                warn!("rate limit script returned unexpected value");
                return Err(Unavailable);
            }
            Err(err) => {
                metrics::record_valkey_command("check", "error", start.elapsed().as_secs_f64());
                note_disconnect(inner, active.generation, &err);
                return Err(Unavailable);
            }
        }
    }
    metrics::record_valkey_command("check", "ok", start.elapsed().as_secs_f64());
    Ok(finalize_per_key_verdict(
        buckets,
        passed,
        counts,
        &precheck_pairs,
        now_epoch(),
    ))
}

/// Parses the flat RESP array from a pipelined `[GET k1, TTL k1, ...]` pre-check
/// into `(count, ttl)` pairs (one per bucket).
fn parse_precheck_values(
    values: &[redis::Value],
    expected_buckets: usize,
) -> Option<Vec<(i64, i64)>> {
    if values.len() != 2 * expected_buckets {
        return None;
    }
    let mut pairs = Vec::with_capacity(expected_buckets);
    for pair in values.chunks(2) {
        let count = redis::from_redis_value::<Option<i64>>(&pair[0])
            .ok()?
            .unwrap_or(0);
        let ttl = redis::from_redis_value::<i64>(&pair[1]).ok()?;
        pairs.push((count, ttl));
    }
    Some(pairs)
}

/// Evaluates the read-only `GET` + `TTL` pre-check before mutating any bucket
/// in `check_per_key`. Returns `Some(Verdict::Exceeded { .. })` when any bucket
/// is already `>= bucket.requests` with a positive TTL (leaving `TTL == -1`
/// immortal keys to fall through to `CHECK` for expiry self-healing).
fn precheck_exceeded(buckets: &[Bucket], pairs: &[(i64, i64)], now: u64) -> Option<Verdict> {
    let mut any_exceeded = false;
    let mut passed = Vec::with_capacity(buckets.len());
    let mut counts = Vec::with_capacity(2 * buckets.len());
    for (bucket, &(raw_count, raw_ttl)) in buckets.iter().zip(pairs) {
        let count = raw_count.max(0);
        let exceeded = (count as u64) >= bucket.requests && raw_ttl > 0;
        if exceeded {
            any_exceeded = true;
        }
        passed.push(!exceeded);
        let effective_ttl = if raw_ttl > 0 {
            raw_ttl
        } else {
            bucket.window_seconds.max(1) as i64
        };
        counts.push(count);
        counts.push(effective_ttl);
    }
    if any_exceeded {
        Some(verdict_per_bucket(buckets, &passed, &counts, now))
    } else {
        None
    }
}

/// Builds the final `Verdict` for `check_per_key` after evaluating single-key
/// `CHECK` on `0..passed.len()` buckets (stopping on the first tripped bucket)
/// and filling any skipped tail buckets from the read-only `precheck_pairs`.
fn finalize_per_key_verdict(
    buckets: &[Bucket],
    mut passed: Vec<bool>,
    mut counts: Vec<i64>,
    precheck_pairs: &[(i64, i64)],
    now: u64,
) -> Verdict {
    for idx in passed.len()..buckets.len() {
        let (raw_count, raw_ttl) = precheck_pairs[idx];
        let effective_ttl = if raw_ttl > 0 {
            raw_ttl
        } else {
            buckets[idx].window_seconds.max(1) as i64
        };
        passed.push(true);
        counts.push(raw_count.max(0));
        counts.push(effective_ttl);
    }
    verdict_per_bucket(buckets, &passed, &counts, now)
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

/// Tracks exponential reconnect backoff across rapid re-trips: only resets
/// `attempt = 0` once the connection stays healthy for at least
/// `healthy_reset` (10s), preventing 5 Hz flapping on `READONLY` / `OOM` / flaky
/// Valkey instances.
struct ReconnectBackoff {
    attempt: usize,
    connected_at: Option<Instant>,
    healthy_reset: Duration,
}

impl ReconnectBackoff {
    fn new(healthy_reset: Duration) -> Self {
        Self {
            attempt: 0,
            connected_at: None,
            healthy_reset,
        }
    }

    fn on_disconnect(&mut self, now: Instant) {
        if let Some(since) = self.connected_at.take() {
            if now.saturating_duration_since(since) >= self.healthy_reset {
                self.attempt = 0;
            }
        }
    }

    fn next_delay(&mut self) -> (usize, Duration) {
        let delay = RECONNECT_BACKOFF[self.attempt.min(RECONNECT_BACKOFF.len() - 1)];
        self.attempt = self.attempt.saturating_add(1);
        (self.attempt, delay)
    }

    fn on_connected(&mut self, now: Instant) {
        self.connected_at = Some(now);
    }
}

fn spawn_reconnect_loop(
    inner: &Arc<Inner>,
    runtime: &tokio::runtime::Handle,
    mut shutdown: watch::Receiver<bool>,
) {
    let weak = Arc::downgrade(inner);
    let reconnect = Arc::clone(&inner.reconnect);
    runtime.spawn(async move {
        let mut backoff = ReconnectBackoff::new(HEALTHY_RESET_DURATION);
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
            backoff.on_disconnect(Instant::now());
            loop {
                let (attempt, delay) = backoff.next_delay();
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
                    res = open_writable_manager(inner.client.clone(), &inner.key_prefix) => res,
                };
                match opened {
                    Ok(conn) => {
                        let mut st = inner.breaker.lock().unwrap_or_else(|e| e.into_inner());
                        st.generation = st.generation.wrapping_add(1);
                        let next_gen = st.generation;
                        inner.conn.store(Some(Arc::new(ActiveConn {
                            conn,
                            generation: next_gen,
                        })));
                        st.up = true;
                        drop(st);
                        backoff.on_connected(Instant::now());
                        metrics::record_valkey_up(true);
                        info!("valkey reconnected; rate limiting restored");
                        break;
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

/// Lightweight write probe (`SET {prefix}__probe 1 PX 1000`) so `READONLY`
/// replicas and `OOM` instances fail the reconnect probe and stay failed-open
/// under exponential backoff instead of passing `PING` and flapping at 5 Hz.
async fn write_probe(conn: &mut ConnectionManager, key_prefix: &str) -> Result<(), RedisError> {
    let probe_key = format!("{key_prefix}__probe");
    redis::cmd("SET")
        .arg(&probe_key)
        .arg("1")
        .arg("PX")
        .arg(1000)
        .query_async::<()>(conn)
        .await
}

async fn open_writable_manager(
    client: Client,
    key_prefix: &str,
) -> Result<ConnectionManager, RedisError> {
    let mut conn = open_manager(client).await?;
    write_probe(&mut conn, key_prefix).await?;
    Ok(conn)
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

/// Per-bucket verdict for `check_per_key`: computes `retry_after` and
/// `remaining: 0` strictly from buckets that were actually exceeded (`!passed[i]`),
/// never from an earlier bucket that succeeded and just reached `count == bucket.requests`.
fn verdict_per_bucket(buckets: &[Bucket], passed: &[bool], counts: &[i64], now: u64) -> Verdict {
    let all_allowed = passed.iter().all(|&p| p);
    let mut infos = Vec::with_capacity(buckets.len());
    let mut retry_after = 0;
    for ((bucket, &ok), pair) in buckets.iter().zip(passed).zip(counts.chunks(2)) {
        let count = pair[0].max(0) as u64;
        let ttl = pair[1].max(1) as u64;
        let exceeded = !ok;
        if exceeded {
            retry_after = retry_after.max(ttl);
        }
        let remaining = if exceeded {
            0
        } else if all_allowed {
            bucket.requests.saturating_sub(count)
        } else {
            bucket.requests.saturating_sub(count).max(1)
        };
        infos.push(RateLimitInfo {
            limit: bucket.requests,
            remaining,
            reset_epoch: now.saturating_add(ttl),
        });
    }
    if all_allowed {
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
    fn parse_precheck_values_decodes_nil_bulk_and_int_and_rejects_bad_shapes() {
        let values = vec![
            redis::Value::Nil,
            redis::Value::Int(-2),
            redis::Value::BulkString(b"4".to_vec()),
            redis::Value::Int(37),
            redis::Value::Int(2),
            redis::Value::Int(-1),
        ];
        assert_eq!(
            parse_precheck_values(&values, 3),
            Some(vec![(0, -2), (4, 37), (2, -1)])
        );
        assert_eq!(parse_precheck_values(&values, 2), None);
        assert_eq!(
            parse_precheck_values(&[redis::Value::Nil, redis::Value::Okay], 1),
            None
        );
    }

    #[test]
    fn precheck_exceeded_rejects_full_bucket_without_mutating_and_ignores_non_positive_ttl() {
        let buckets = [
            Bucket {
                key: "a".into(),
                requests: 5,
                window_seconds: 60,
            },
            Bucket {
                key: "b".into(),
                requests: 2,
                window_seconds: 10,
            },
        ];

        // Below limit -> proceed to increment loop.
        assert_eq!(precheck_exceeded(&buckets, &[(0, -2), (1, 9)], 100), None);

        // Immortal key (TTL == -1) at limit must NOT short-circuit so Lua CHECK self-heals EXPIRE.
        assert_eq!(precheck_exceeded(&buckets, &[(0, -2), (2, -1)], 100), None);

        // Key that expired between GET and TTL (TTL == -2 or 0) must NOT short-circuit.
        assert_eq!(precheck_exceeded(&buckets, &[(0, -2), (2, -2)], 100), None);
        assert_eq!(precheck_exceeded(&buckets, &[(0, -2), (2, 0)], 100), None);

        // Bucket b full with positive TTL -> Exceeded immediately with accurate Retry-After.
        assert_eq!(
            precheck_exceeded(&buckets, &[(1, 55), (2, 7)], 100),
            Some(Verdict::Exceeded {
                retry_after: 7,
                infos: vec![
                    RateLimitInfo {
                        limit: 5,
                        remaining: 4,
                        reset_epoch: 155,
                    },
                    RateLimitInfo {
                        limit: 2,
                        remaining: 0,
                        reset_epoch: 107,
                    },
                ],
            })
        );

        // Both buckets full with positive TTL -> Retry-After is the longest exceeded wait.
        assert_eq!(
            precheck_exceeded(&buckets, &[(5, 40), (2, 7)], 100),
            Some(Verdict::Exceeded {
                retry_after: 40,
                infos: vec![
                    RateLimitInfo {
                        limit: 5,
                        remaining: 0,
                        reset_epoch: 140,
                    },
                    RateLimitInfo {
                        limit: 2,
                        remaining: 0,
                        reset_epoch: 107,
                    },
                ],
            })
        );
    }

    #[test]
    fn per_key_race_computes_retry_after_and_zero_remaining_strictly_from_tripped_buckets() {
        let buckets = [
            Bucket {
                key: "a".into(),
                requests: 1,
                window_seconds: 60,
            },
            Bucket {
                key: "b".into(),
                requests: 2,
                window_seconds: 10,
            },
            Bucket {
                key: "c".into(),
                requests: 5,
                window_seconds: 30,
            },
        ];

        // When every bucket passes, a bucket hitting count == limit reports remaining: 0.
        assert_eq!(
            verdict_per_bucket(&buckets, &[true, true, true], &[1, 60, 2, 10, 1, 30], 100),
            Verdict::Allowed(vec![
                RateLimitInfo {
                    limit: 1,
                    remaining: 0,
                    reset_epoch: 160,
                },
                RateLimitInfo {
                    limit: 2,
                    remaining: 0,
                    reset_epoch: 110,
                },
                RateLimitInfo {
                    limit: 5,
                    remaining: 4,
                    reset_epoch: 130,
                },
            ])
        );

        // Concurrent race:
        // - Bucket `a` (limit 1, window 60s) PASSED and just reached count == 1 (TTL 60s).
        // - Bucket `b` (limit 2, window 10s) TRIPPED (passed=false, count=2, TTL 7s).
        // - Bucket `c` was NOT incremented (stopped early; filled from pre-check snapshot).
        // `retry_after` MUST be 7 (NOT 60 from `a`), and ONLY `b` has `remaining == 0`.
        let precheck_pairs = [(0, -2), (1, 8), (0, -2)];
        let got = finalize_per_key_verdict(
            &buckets,
            vec![true, false],
            vec![1, 60, 2, 7],
            &precheck_pairs,
            100,
        );
        assert_eq!(
            got,
            Verdict::Exceeded {
                retry_after: 7,
                infos: vec![
                    RateLimitInfo {
                        limit: 1,
                        remaining: 1,
                        reset_epoch: 160,
                    },
                    RateLimitInfo {
                        limit: 2,
                        remaining: 0,
                        reset_epoch: 107,
                    },
                    RateLimitInfo {
                        limit: 5,
                        remaining: 5,
                        reset_epoch: 130,
                    },
                ],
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
            crossslot_fallback: AtomicBool::new(false),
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

    async fn read_resp_command<R: tokio::io::AsyncBufRead + Unpin>(
        reader: &mut R,
    ) -> Option<Vec<String>> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.ok()?;
            if n == 0 {
                return None;
            }
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                continue;
            }
            let count: usize = trimmed.strip_prefix('*')?.parse().ok()?;
            let mut args = Vec::with_capacity(count);
            for _ in 0..count {
                line.clear();
                if reader.read_line(&mut line).await.ok()? == 0 {
                    return None;
                }
                let len: usize = line
                    .trim_end_matches(&['\r', '\n'][..])
                    .strip_prefix('$')?
                    .parse()
                    .ok()?;
                let mut buf = vec![0u8; len + 2];
                reader.read_exact(&mut buf).await.ok()?;
                args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
            }
            return Some(args);
        }
    }

    #[test]
    fn reconnect_backoff_preserves_delay_on_rapid_retrips_and_resets_after_healthy_window() {
        let mut backoff = ReconnectBackoff::new(Duration::from_secs(10));
        let t0 = Instant::now();

        // First disconnect -> 200ms, reconnect succeeds at t0 + 200ms.
        backoff.on_disconnect(t0);
        assert_eq!(backoff.next_delay(), (1, Duration::from_millis(200)));
        backoff.on_connected(t0 + Duration::from_millis(200));

        // Rapid re-trip 50ms later (< 10s healthy window) MUST keep escalating backoff!
        backoff.on_disconnect(t0 + Duration::from_millis(250));
        assert_eq!(backoff.next_delay(), (2, Duration::from_millis(500)));
        backoff.on_connected(t0 + Duration::from_millis(750));

        // Another rapid re-trip 100ms later escalates to 1s.
        backoff.on_disconnect(t0 + Duration::from_millis(850));
        assert_eq!(backoff.next_delay(), (3, Duration::from_secs(1)));
        backoff.on_connected(t0 + Duration::from_secs(2));

        // After staying healthy >= 10s, backoff resets to 200ms.
        backoff.on_disconnect(t0 + Duration::from_secs(12));
        assert_eq!(backoff.next_delay(), (1, Duration::from_millis(200)));
    }

    #[tokio::test]
    async fn write_probe_keeps_readonly_and_oom_failed_open_until_writable() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncWriteExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Mode: 0 = READONLY on SET, 1 = OOM on SET, 2 = writable (+OK).
        let mode = Arc::new(AtomicUsize::new(0));
        let set_probes = Arc::new(AtomicUsize::new(0));
        let mode_srv = Arc::clone(&mode);
        let probes_srv = Arc::clone(&set_probes);

        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let mode = Arc::clone(&mode_srv);
                let probes = Arc::clone(&probes_srv);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.into_split();
                    let mut reader = BufReader::new(read_half);
                    while let Some(cmd) = read_resp_command(&mut reader).await {
                        let name = cmd
                            .first()
                            .map(|s| s.to_ascii_uppercase())
                            .unwrap_or_default();
                        let reply: &[u8] = match name.as_str() {
                            "PING" => b"+PONG\r\n",
                            "CLIENT" => b"+OK\r\n",
                            "SET" => {
                                probes.fetch_add(1, Ordering::SeqCst);
                                assert!(
                                    cmd.get(1).is_some_and(|k| k == "test:rl:__probe")
                                        && cmd
                                            .get(3)
                                            .is_some_and(|px| px.eq_ignore_ascii_case("PX")),
                                    "unexpected write probe args: {cmd:?}"
                                );
                                match mode.load(Ordering::SeqCst) {
                                    0 => b"-READONLY You can't write against a read only replica.\r\n",
                                    1 => b"-OOM command not allowed when used memory > 'maxmemory'.\r\n",
                                    _ => b"+OK\r\n",
                                }
                            }
                            _ => b"+OK\r\n",
                        };
                        if write_half.write_all(reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let limiter = RateLimiter::connect_or_start(
            &format!("redis://{addr}"),
            "test:rl:".to_string(),
            &tokio::runtime::Handle::current(),
            shutdown_rx,
        )
        .await
        .expect("connect_or_start succeeds degraded on READONLY");

        // READONLY replica: PING would succeed, but write probe MUST keep breaker down.
        let inner = limiter.inner.as_ref().unwrap();
        assert!(!is_up(inner), "READONLY replica must start failed-open");

        // Wait past first reconnect delay (200ms); READONLY still fails write probe.
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(!is_up(inner), "READONLY replica must stay failed-open");

        // Switch to OOM: write probe still fails and stays in backoff.
        mode.store(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(!is_up(inner), "OOM instance must stay failed-open");
        let probes_before_heal = set_probes.load(Ordering::SeqCst);
        assert!(
            probes_before_heal <= 4,
            "exponential backoff must prevent 5 Hz flapping, got {probes_before_heal} probes"
        );

        // Switch to writable: reconnect loop probes SET +OK and restores up = true.
        mode.store(2, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(4);
        while !is_up(inner) {
            assert!(Instant::now() < deadline, "did not recover once writable");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn crossslot_falls_back_to_per_key_checks_without_tripping_breaker() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncWriteExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let crossslot_hits = Arc::new(AtomicUsize::new(0));
        let single_key_hits = Arc::new(AtomicUsize::new(0));
        let exceed_second = Arc::new(AtomicBool::new(false));
        let cs_srv = Arc::clone(&crossslot_hits);
        let sk_srv = Arc::clone(&single_key_hits);
        let ex_srv = Arc::clone(&exceed_second);

        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let cs = Arc::clone(&cs_srv);
                let sk = Arc::clone(&sk_srv);
                let ex = Arc::clone(&ex_srv);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.into_split();
                    let mut reader = BufReader::new(read_half);
                    while let Some(cmd) = read_resp_command(&mut reader).await {
                        let name = cmd
                            .first()
                            .map(|s| s.to_ascii_uppercase())
                            .unwrap_or_default();
                        let reply: Vec<u8> = match name.as_str() {
                            "PING" => b"+PONG\r\n".to_vec(),
                            "CLIENT" | "SET" => b"+OK\r\n".to_vec(),
                            "GET" => {
                                let key = cmd.get(1).map(String::as_str).unwrap_or("");
                                if ex.load(Ordering::SeqCst) {
                                    if key.ends_with(":b") {
                                        b"$1\r\n2\r\n".to_vec()
                                    } else {
                                        b"$1\r\n1\r\n".to_vec()
                                    }
                                } else {
                                    b"$-1\r\n".to_vec()
                                }
                            }
                            "TTL" => {
                                let key = cmd.get(1).map(String::as_str).unwrap_or("");
                                if ex.load(Ordering::SeqCst) {
                                    if key.ends_with(":b") {
                                        b":42\r\n".to_vec()
                                    } else {
                                        b":60\r\n".to_vec()
                                    }
                                } else {
                                    b":-2\r\n".to_vec()
                                }
                            }
                            "EVALSHA" | "EVAL" => {
                                let numkeys: usize =
                                    cmd.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                                if numkeys > 1 {
                                    cs.fetch_add(1, Ordering::SeqCst);
                                    b"-CROSSSLOT Keys in request don't hash to the same slot\r\n"
                                        .to_vec()
                                } else {
                                    sk.fetch_add(1, Ordering::SeqCst);
                                    let key = cmd.get(3).map(String::as_str).unwrap_or("");
                                    if ex.load(Ordering::SeqCst) && key.ends_with(":b") {
                                        b"*3\r\n:0\r\n:2\r\n:42\r\n".to_vec()
                                    } else {
                                        b"*3\r\n:1\r\n:1\r\n:60\r\n".to_vec()
                                    }
                                }
                            }
                            _ => b"+OK\r\n".to_vec(),
                        };
                        if write_half.write_all(&reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let limiter = RateLimiter::connect(&format!("redis://{addr}"), "test:rl:".to_string())
            .await
            .expect("connect to mock cluster valkey");

        let buckets = [
            Bucket {
                key: "a".into(),
                requests: 5,
                window_seconds: 60,
            },
            Bucket {
                key: "b".into(),
                requests: 2,
                window_seconds: 60,
            },
        ];

        // First multi-bucket call triggers CROSSSLOT once and seamlessly falls back to per-key checks.
        match limiter.check(&buckets).await.expect("fallback allowed") {
            Verdict::Allowed(infos) => {
                assert_eq!(infos.len(), 2);
                assert_eq!(infos[0].remaining, 4);
                assert_eq!(infos[1].remaining, 1);
            }
            other => panic!("expected Allowed, got {other:?}"),
        }
        assert_eq!(crossslot_hits.load(Ordering::SeqCst), 1);
        assert_eq!(single_key_hits.load(Ordering::SeqCst), 2);
        assert!(
            is_up(limiter.inner.as_ref().unwrap()),
            "CROSSSLOT must not trip the circuit breaker"
        );

        // Second call uses latched per-key fallback directly (no extra CROSSSLOT error)
        // and reports Exceeded accurately when bucket `b` is full.
        exceed_second.store(true, Ordering::SeqCst);
        match limiter.check(&buckets).await.expect("fallback exceeded") {
            Verdict::Exceeded { retry_after, infos } => {
                assert_eq!(retry_after, 42);
                assert_eq!(infos[0].remaining, 4);
                assert_eq!(infos[1].remaining, 0);
            }
            other => panic!("expected Exceeded, got {other:?}"),
        }
        assert_eq!(
            crossslot_hits.load(Ordering::SeqCst),
            1,
            "latched cluster fallback must not re-send multi-key eval"
        );
        assert_eq!(
            single_key_hits.load(Ordering::SeqCst),
            2,
            "read-only pre-check must reject already-full bucket without mutating any key"
        );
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
