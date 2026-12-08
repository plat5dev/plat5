//! Long-poll follower and epoch table for identity's admit invalidation feed
//! (`GET /internal/admit-invalidations`, docs/reference/api/internal.md#admit-invalidations).
//!
//! Instead of reverse-indexing `AdmitCache`'s blake3 keys, each cached positive
//! admit entry records `(global_gen, cursor, config_revision)` and is checked in
//! O(1) against TTL-bounded epoch maps (`key`, `user`, `member`, `root`) plus
//! `global_gen` (for resets, DB wipes, timeline forks, config changes, and epoch
//! evictions) and exact `config_revision` equality (so PITR revision rewinds
//! invalidate cleanly without spin-loops or cache death).

use std::cmp::Ordering as CmpOrdering;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use moka::future::Cache;
use moka::notification::RemovalCause;
use moka::ops::compute::Op;
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::auth::admit::{AdmitAnswer, AdmitCredential, AdmitRequest};
use crate::metrics;

const EPOCH_CACHE_CAPACITY: u64 = 100_000;
/// Extra buffer added on top of `ADMIT_CACHE_TTL` so an epoch entry never
/// expires before an admit entry cached just prior to the invalidation.
const EPOCH_TTL_BUFFER: Duration = Duration::from_secs(60);
const POLL_TIMEOUT: Duration = Duration::from_secs(40);
const RETRY_BACKOFF: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];
/// Short backoff when a poll hits a lagging identity replica reporting an older
/// `config_revision`, preventing tight CPU/HTTP spin-loops behind a load balancer.
const LAGGING_BACKOFF: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

/// Opaque Postgres 17 commit-visibility cursor: `"<timeline>:<xid8>:<seq>"` (`P4-1`, `B-2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidationCursor {
    pub timeline: String,
    pub xid: u64,
    pub seq: i64,
}

impl InvalidationCursor {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut parts = trimmed.split(':');
        let timeline = parts.next()?;
        let xid_s = parts.next()?;
        let seq_s = parts.next()?;
        if parts.next().is_some() || timeline.is_empty() {
            return None;
        }
        let xid: u64 = xid_s.parse().ok()?;
        let seq: i64 = seq_s.parse().ok()?;
        if seq < 0 {
            return None;
        }
        Some(Self {
            timeline: timeline.to_string(),
            xid,
            seq,
        })
    }

    #[inline]
    pub fn pos(&self) -> (u64, i64) {
        (self.xid, self.seq)
    }

    pub fn same_timeline(&self, other: &Self) -> bool {
        self.timeline == other.timeline
    }

    pub fn cmp_same_timeline(&self, other: &Self) -> Option<CmpOrdering> {
        if self.timeline == other.timeline {
            Some(self.pos().cmp(&other.pos()))
        } else {
            None
        }
    }
}

impl fmt::Display for InvalidationCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.timeline, self.xid, self.seq)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct InvalidationEvent {
    pub id: String,
    pub scope: String,
    pub target: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct FeedPage {
    pub head: String,
    pub config_revision: i64,
    pub reset: bool,
    pub events: Vec<InvalidationEvent>,
}

/// Shared invalidation state consulted by [`crate::auth::admit::AdmitCache`]
/// and [`crate::authorizer::AuthorizerCache`] on every lookup and updated by
/// both the invalidation feed follower and the control-plane follower.
#[derive(Clone)]
pub struct InvalidationTracker {
    inner: Arc<Inner>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum EpochScope {
    Key,
    User,
    Member,
    Root,
}

impl EpochScope {
    fn from_wire(s: &str) -> Option<Self> {
        match s {
            "key" => Some(Self::Key),
            "user" => Some(Self::User),
            "member" => Some(Self::Member),
            "root" => Some(Self::Root),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::User => "user",
            Self::Member => "member",
            Self::Root => "root",
        }
    }
}

struct TrackerState {
    synced: bool,
    global_gen: u64,
    cursor: Option<InvalidationCursor>,
    user_cursor: Option<InvalidationCursor>,
    /// Last `config_revision` reported by identity's invalidation feed (echoed
    /// back as `?config_revision=` on long-polls so PITR rewinds and rolling
    /// updates never spin-loop).
    feed_config_revision: Option<i64>,
    /// Current `revision` of the gateway's loaded control-plane snapshot.
    snapshot_config_revision: Option<i64>,
}

impl TrackerState {
    /// Expected `config_revision` that cached admit entries must match.
    /// When both gateway's snapshot and identity's feed have reported a
    /// revision, cached entries must match the active revision (and when the
    /// two temporarily diverge during a rolling apply, admit answers are
    /// served uncached until both converge).
    fn matches_expected_revision(&self, rev: i64) -> bool {
        if let Some(snap) = self.snapshot_config_revision {
            if rev != snap {
                return false;
            }
        }
        if let Some(feed) = self.feed_config_revision {
            if rev != feed {
                return false;
            }
        }
        true
    }
}

struct Inner {
    state: Arc<RwLock<TrackerState>>,
    epochs: Cache<(EpochScope, String), InvalidationCursor>,
}

/// Atomic snapshot taken right before calling `/internal/admit` so an
/// invalidation arriving while admit is in flight can never be hidden behind a
/// newer cursor.
#[derive(Clone, Debug)]
pub struct AdmitStamp {
    pub global_gen: u64,
    pub cursor: Option<InvalidationCursor>,
    pub synced: bool,
}

/// Returned when an admit answer's invalidation cursor cannot be safely compared
/// against the tracker's stamp (malformed or from a different Postgres timeline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UncacheableCursor;

impl InvalidationTracker {
    pub fn new(ttl: Duration) -> Self {
        Self::with_capacity(ttl, EPOCH_CACHE_CAPACITY)
    }

    fn with_capacity(ttl: Duration, capacity: u64) -> Self {
        let cap_ttl = ttl
            .max(Duration::from_secs(1))
            .saturating_add(EPOCH_TTL_BUFFER);
        let state = Arc::new(RwLock::new(TrackerState {
            synced: false,
            global_gen: 0,
            cursor: None,
            user_cursor: None,
            feed_config_revision: None,
            snapshot_config_revision: None,
        }));
        let evict_state = Arc::clone(&state);
        let epochs = Cache::builder()
            .max_capacity(capacity)
            .time_to_live(cap_ttl)
            .eviction_listener(move |_key, _val, cause| {
                if cause == RemovalCause::Size {
                    let mut st = evict_state.write().unwrap_or_else(|e| e.into_inner());
                    st.global_gen = st.global_gen.wrapping_add(1);
                    drop(st);
                    metrics::record_admit_invalidation("epoch_eviction");
                }
            })
            .build();
        Self {
            inner: Arc::new(Inner { state, epochs }),
        }
    }

    pub fn snapshot_before_admit(&self) -> AdmitStamp {
        let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        AdmitStamp {
            global_gen: st.global_gen,
            cursor: st.cursor.clone(),
            synced: st.synced,
        }
    }

    pub fn global_gen(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .global_gen
    }

    /// Updates the gateway's active control-plane snapshot revision. Any change
    /// (forward OR PITR rewind) bumps `global_gen` so stale admit and authorizer
    /// cache entries invalidate immediately.
    pub fn observe_snapshot_revision(&self, rev: i64) {
        let mut st = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
        let changed = st.snapshot_config_revision.is_some_and(|prev| prev != rev);
        st.snapshot_config_revision = Some(rev);
        if changed {
            st.global_gen = st.global_gen.wrapping_add(1);
        }
    }

    /// Returns whether an admit answer's `config_revision` matches the active
    /// gateway snapshot and identity feed revisions (exact equality, never
    /// monotonic floor).
    pub fn accepts_config_revision(&self, rev: i64) -> bool {
        let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        st.matches_expected_revision(rev)
    }

    pub fn snapshot_config_revision(&self) -> Option<i64> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_config_revision
    }

    pub fn feed_config_revision(&self) -> i64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .feed_config_revision
            .unwrap_or(0)
    }

    /// `config_revision` query value sent on steady-state invalidation long-polls.
    ///
    /// Normally echoes `feed_config_revision`. When the gateway's control-plane
    /// snapshot rewound below `feed_config_revision` (CP PITR rewind without an
    /// identity DB timeline reset), sends `snap.saturating_sub(1).max(0)` so
    /// identity's `currentRev > clientConfigRev` check wakes immediately once
    /// identity serves `snap` instead of blocking for `> old_rev`.
    pub(crate) fn poll_config_revision(&self) -> i64 {
        let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        let feed = st.feed_config_revision.unwrap_or(0);
        match st.snapshot_config_revision {
            Some(snap) if snap < feed => snap.saturating_sub(1).max(0),
            _ => feed,
        }
    }

    pub fn cursor(&self) -> Option<InvalidationCursor> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cursor
            .clone()
    }

    /// Computes the cursor stamped onto a newly cached admit answer.
    ///
    /// - Before initial sync: returns `Ok(None)` (entries stay valid until
    ///   initial sync bumps `global_gen`).
    /// - Once synced: parses `answer_cursor_raw`. If empty and `answer_valid`
    ///   is `false` (e.g. unknown API key), stamps `stamp.cursor`. If empty and
    ///   `answer_valid` is `true`, returns `Err(UncacheableCursor)` so the
    ///   caller serves the answer uncached rather than masking revocations. If
    ///   present and on the same timeline as `stamp.cursor`, takes
    ///   `min(stamp.cursor, answer_cursor)` so an in-flight invalidation can
    ///   never be hidden. If the timeline forked mid-flight, returns
    ///   `Err(UncacheableCursor)` so the caller serves the answer uncached.
    pub fn entry_cursor(
        &self,
        stamp: &AdmitStamp,
        answer_cursor_raw: &str,
        answer_valid: bool,
    ) -> Result<Option<InvalidationCursor>, UncacheableCursor> {
        if !stamp.synced {
            return Ok(None);
        }
        let Some(ref stamp_cur) = stamp.cursor else {
            return Ok(None);
        };
        if answer_cursor_raw.trim().is_empty() {
            if answer_valid {
                return Err(UncacheableCursor);
            }
            return Ok(Some(stamp_cur.clone()));
        }
        let Some(ans_cur) = InvalidationCursor::parse(answer_cursor_raw) else {
            return Err(UncacheableCursor);
        };
        match stamp_cur.cmp_same_timeline(&ans_cur) {
            Some(CmpOrdering::Less | CmpOrdering::Equal) => Ok(Some(stamp_cur.clone())),
            Some(CmpOrdering::Greater) => Ok(Some(ans_cur)),
            None => Err(UncacheableCursor),
        }
    }

    /// Whether a cached positive entry is still valid under every invalidation epoch.
    pub async fn is_fresh(
        &self,
        answer: &AdmitAnswer,
        global_gen: u64,
        entry_cursor: Option<&InvalidationCursor>,
        config_revision: i64,
    ) -> bool {
        {
            let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
            if global_gen != st.global_gen {
                return false;
            }
            if !st.matches_expected_revision(config_revision) {
                return false;
            }
            if st.synced && entry_cursor.is_none() {
                return false;
            }
        }
        let Some(cur) = entry_cursor else {
            return true;
        };
        let targets = [
            answer.key_id.as_deref().map(|t| (EpochScope::Key, t)),
            answer.user_id.as_deref().map(|t| (EpochScope::User, t)),
            answer.member_id.as_deref().map(|t| (EpochScope::Member, t)),
            answer
                .nodes
                .first()
                .map(|r| (EpochScope::Root, r.id.as_str())),
        ];
        for (scope, target) in targets.into_iter().flatten() {
            if let Some(epoch) = self.inner.epochs.get(&(scope, target.to_string())).await {
                if !epoch.same_timeline(cur) || epoch.pos() > cur.pos() {
                    return false;
                }
            }
        }
        true
    }

    /// Whether a cached negative entry is still valid.
    pub fn is_negative_fresh(
        &self,
        answer: &AdmitAnswer,
        req: &AdmitRequest,
        global_gen: u64,
        entry_cursor: Option<&InvalidationCursor>,
        config_revision: i64,
    ) -> bool {
        let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        if global_gen != st.global_gen {
            return false;
        }
        if answer.valid {
            if !st.matches_expected_revision(config_revision) {
                return false;
            }
            return cursor_not_advanced(st.cursor.as_ref(), entry_cursor);
        }
        if matches!(req.credential, AdmitCredential::Idp { .. }) {
            return cursor_not_advanced(st.user_cursor.as_ref(), entry_cursor);
        }
        true
    }

    /// Applies one page from `GET /internal/admit-invalidations`.
    pub async fn apply_page(&self, page: FeedPage, initial_sync: bool) {
        let _ = self.apply_page_checked(page, initial_sync).await;
    }

    /// Applies one page from `GET /internal/admit-invalidations` and returns
    /// `true` when the page came from a lagging replica reporting an older
    /// `config_revision` without a `reset`/timeline change.
    pub(crate) async fn apply_page_checked(&self, page: FeedPage, initial_sync: bool) -> bool {
        let Some(head_cursor) = InvalidationCursor::parse(&page.head) else {
            warn!(head = %page.head, "ignoring invalidation page with unparseable head cursor");
            return false;
        };

        if initial_sync {
            self.inner.epochs.invalidate_all();
            let mut st = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            st.cursor = Some(head_cursor.clone());
            st.user_cursor = Some(head_cursor);
            st.feed_config_revision = Some(page.config_revision);
            st.synced = true;
            // Flush anything cached before initial sync connected.
            st.global_gen = st.global_gen.wrapping_add(1);
            return false;
        }

        let timeline_changed = {
            let st = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
            st.cursor
                .as_ref()
                .is_some_and(|cur| !cur.same_timeline(&head_cursor))
        };

        if page.reset || timeline_changed {
            self.inner.epochs.invalidate_all();
            let mut st = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let rev_changed = st
                .feed_config_revision
                .is_some_and(|prev| prev != page.config_revision);
            st.feed_config_revision = Some(page.config_revision);
            st.cursor = Some(head_cursor.clone());
            st.user_cursor = Some(head_cursor);
            st.global_gen = st.global_gen.wrapping_add(1);
            drop(st);
            if rev_changed {
                metrics::record_admit_invalidation("config_revision");
            }
            metrics::record_admit_invalidation("reset");
            return false;
        }

        // Apply per-target epochs BEFORE advancing `cursor` so concurrent
        // lookups never observe the new cursor without the new epochs.
        let had_events = !page.events.is_empty();
        let mut max_seen = self.cursor().unwrap_or_else(|| head_cursor.clone());
        let mut max_user: Option<InvalidationCursor> = None;

        for ev in page.events {
            let Some(ev_cursor) = InvalidationCursor::parse(&ev.id) else {
                warn!(id = %ev.id, scope = %ev.scope, "ignoring invalidation event with bad cursor");
                continue;
            };
            if !ev_cursor.same_timeline(&max_seen) {
                // Unexpected timeline switch mid-page: trigger full reset.
                self.inner.epochs.invalidate_all();
                let mut st = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
                st.feed_config_revision = Some(page.config_revision);
                st.cursor = Some(head_cursor.clone());
                st.user_cursor = Some(head_cursor);
                st.global_gen = st.global_gen.wrapping_add(1);
                drop(st);
                metrics::record_admit_invalidation("reset");
                return false;
            }
            if ev_cursor.pos() > max_seen.pos() {
                max_seen = ev_cursor.clone();
            }
            match EpochScope::from_wire(&ev.scope) {
                Some(scope) => {
                    if scope == EpochScope::User
                        && max_user
                            .as_ref()
                            .is_none_or(|prev| ev_cursor.pos() > prev.pos())
                    {
                        max_user = Some(ev_cursor.clone());
                    }
                    bump_epoch(&self.inner.epochs, (scope, ev.target), ev_cursor).await;
                    metrics::record_admit_invalidation(scope.as_str());
                }
                None => {
                    warn!(
                        scope = %ev.scope,
                        id = %ev.id,
                        "ignoring unknown admit invalidation scope"
                    );
                }
            }
        }

        let mut st = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
        let mut rev_advanced = false;
        let mut lagging_revision = false;
        match st.feed_config_revision {
            None => {
                st.feed_config_revision = Some(page.config_revision);
            }
            Some(cur) if page.config_revision > cur => {
                st.feed_config_revision = Some(page.config_revision);
                st.global_gen = st.global_gen.wrapping_add(1);
                rev_advanced = true;
            }
            Some(cur) if page.config_revision < cur => {
                if st.snapshot_config_revision == Some(page.config_revision) {
                    // Control-plane PITR rewind without an identity DB timeline
                    // reset: adopt the rewound revision and flush stale entries.
                    st.feed_config_revision = Some(page.config_revision);
                    st.global_gen = st.global_gen.wrapping_add(1);
                    rev_advanced = true;
                } else {
                    // Lagging identity replica behind a LB during rolling apply/upgrade:
                    // keep the higher revision and do NOT thrash global_gen.
                    lagging_revision = true;
                }
            }
            Some(cur) => {
                // When polling with a lower revision (snapshot_config_revision < feed),
                // identity immediately echoes `cur` with no events; back off to avoid
                // a tight spin-loop until both sides converge.
                if !had_events && st.snapshot_config_revision.is_some_and(|snap| snap < cur) {
                    lagging_revision = true;
                }
            }
        }
        let should_advance_cursor = st
            .cursor
            .as_ref()
            .is_none_or(|prev| !prev.same_timeline(&max_seen) || max_seen.pos() > prev.pos());
        if should_advance_cursor {
            st.cursor = Some(max_seen);
        }
        if let Some(u) = max_user {
            let should_advance = st
                .user_cursor
                .as_ref()
                .is_none_or(|prev| !prev.same_timeline(&u) || u.pos() > prev.pos());
            if should_advance {
                st.user_cursor = Some(u);
            }
        }
        drop(st);
        if rev_advanced {
            metrics::record_admit_invalidation("config_revision");
        }
        lagging_revision
    }

    /// Spawns the background long-poll follower against identity's internal port.
    pub fn spawn_follower(
        &self,
        identity_internal_url: String,
        runtime: &tokio::runtime::Handle,
        shutdown: watch::Receiver<bool>,
    ) {
        crate::net::install_rustls_provider();
        let tracker = self.clone();
        let base_url = format!(
            "{}/internal/admit-invalidations",
            identity_internal_url.trim_end_matches('/')
        );
        let client = reqwest::Client::builder()
            .timeout(POLL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("admit invalidation http client");
        runtime.spawn(async move {
            follow_loop(tracker, client, base_url, shutdown).await;
        });
    }
}

fn cursor_not_advanced(
    current: Option<&InvalidationCursor>,
    entry: Option<&InvalidationCursor>,
) -> bool {
    match (current, entry) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(cur), Some(ent)) => cur.same_timeline(ent) && cur.pos() <= ent.pos(),
    }
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let _ = shutdown.wait_for(|&stopped| stopped).await;
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        _ = wait_shutdown(shutdown) => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

async fn bump_epoch(
    cache: &Cache<(EpochScope, String), InvalidationCursor>,
    key: (EpochScope, String),
    cursor: InvalidationCursor,
) {
    cache
        .entry(key)
        .and_compute_with(|existing| async move {
            match existing {
                Some(entry)
                    if entry.value().same_timeline(&cursor)
                        && entry.value().pos() >= cursor.pos() =>
                {
                    Op::Nop
                }
                _ => Op::Put(cursor),
            }
        })
        .await;
}

pub(crate) async fn follow_loop(
    tracker: InvalidationTracker,
    client: reqwest::Client,
    base_url: String,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut attempt = 0usize;
    let mut disconnected_logged = false;

    // 1. Initial sync (no `after`) to learn current head & config_revision.
    loop {
        let fetched = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            res = fetch_page(&client, &base_url, None) => res,
        };
        match fetched {
            Ok(Some(page)) => {
                let head = page.head.clone();
                let rev = page.config_revision;
                tracker.apply_page(page, true).await;
                info!(
                    head = %head,
                    config_revision = rev,
                    "admit invalidation feed synced"
                );
                attempt = 0;
                disconnected_logged = false;
                break;
            }
            Ok(None) => {}
            Err(err) => {
                if !disconnected_logged {
                    warn!(error = %err, "admit invalidation feed unavailable at startup; using TTL fallback");
                    disconnected_logged = true;
                }
            }
        }
        let delay = RETRY_BACKOFF[attempt.min(RETRY_BACKOFF.len() - 1)];
        attempt = attempt.saturating_add(1);
        if sleep_or_shutdown(delay, &mut shutdown).await {
            return;
        }
    }

    // 2. Steady-state long-poll loop.
    let mut lagging_streak = 0usize;
    loop {
        let after = tracker.cursor().map(|c| c.to_string()).unwrap_or_default();
        let rev = tracker.poll_config_revision();
        let query = [
            ("after", after.as_str()),
            ("config_revision", &rev.to_string()),
        ];
        let fetched = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => return,
            res = fetch_page(&client, &base_url, Some(&query)) => res,
        };
        match fetched {
            Ok(Some(page)) => {
                if disconnected_logged {
                    info!(
                        head = %page.head,
                        config_revision = page.config_revision,
                        "admit invalidation feed reconnected"
                    );
                    disconnected_logged = false;
                }
                attempt = 0;
                if tracker.apply_page_checked(page, false).await {
                    let delay = LAGGING_BACKOFF[lagging_streak.min(LAGGING_BACKOFF.len() - 1)];
                    lagging_streak = lagging_streak.saturating_add(1);
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        return;
                    }
                } else {
                    lagging_streak = 0;
                }
            }
            Ok(None) => {
                if disconnected_logged {
                    info!("admit invalidation feed reconnected");
                    disconnected_logged = false;
                }
                attempt = 0;
                lagging_streak = 0;
            }
            Err(err) => {
                if !disconnected_logged {
                    warn!(error = %err, "admit invalidation feed disconnected; falling back to TTL until reconnected");
                    disconnected_logged = true;
                }
                lagging_streak = 0;
                let delay = RETRY_BACKOFF[attempt.min(RETRY_BACKOFF.len() - 1)];
                attempt = attempt.saturating_add(1);
                if sleep_or_shutdown(delay, &mut shutdown).await {
                    return;
                }
            }
        }
    }
}

async fn fetch_page(
    client: &reqwest::Client,
    base_url: &str,
    query: Option<&[(&str, &str)]>,
) -> Result<Option<FeedPage>, String> {
    let mut req = client.get(base_url);
    if let Some(q) = query {
        req = req.query(q);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    if status == reqwest::StatusCode::NO_CONTENT {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("status {status}"));
    }
    let page = resp
        .json::<FeedPage>()
        .await
        .map_err(|e| format!("invalid json: {e}"))?;
    Ok(Some(page))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::admit::tests::{admitted, user, KEY_ID, MEMBER, USER};

    fn cur(seq: i64) -> String {
        format!("tl1:100:{seq}")
    }

    #[test]
    fn parses_opaque_composite_cursors() {
        let c = InvalidationCursor::parse("tl-abc:9999999999:42").unwrap();
        assert_eq!(c.timeline, "tl-abc");
        assert_eq!(c.xid, 9_999_999_999);
        assert_eq!(c.seq, 42);
        assert_eq!(c.to_string(), "tl-abc:9999999999:42");

        for bad in [
            "", "10", "tl:10", "tl:10:-1", ":10:1", "tl:abc:1", "tl:1:2:3",
        ] {
            assert!(InvalidationCursor::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn targeted_epochs_invalidate_matching_answers_only() {
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        tracker
            .apply_page(
                FeedPage {
                    head: cur(10),
                    config_revision: 1,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;

        let stamp = tracker.snapshot_before_admit();
        let tree_ans = admitted(
            &[("organization", "01org1"), ("project", "01proj1")],
            &["project:read"],
        );
        let other_tree = admitted(&[("organization", "01org2")], &["organization:read"]);
        let user_ans = user();

        let c = tracker.entry_cursor(&stamp, &cur(10), true).unwrap();
        assert!(
            tracker
                .is_fresh(&tree_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );
        assert!(
            tracker
                .is_fresh(&other_tree, stamp.global_gen, c.as_ref(), 1)
                .await
        );
        assert!(
            tracker
                .is_fresh(&user_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );

        // Root invalidation on 01org1 only invalidates 01org1.
        tracker
            .apply_page(
                FeedPage {
                    head: cur(11),
                    config_revision: 1,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: cur(11),
                        scope: "root".into(),
                        target: "01org1".into(),
                    }],
                },
                false,
            )
            .await;
        assert!(
            !tracker
                .is_fresh(&tree_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );
        assert!(
            tracker
                .is_fresh(&other_tree, stamp.global_gen, c.as_ref(), 1)
                .await
        );
        assert!(
            tracker
                .is_fresh(&user_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );

        // Key invalidation hits answers with KEY_ID, not user_ans (JWT, key_id = None).
        tracker
            .apply_page(
                FeedPage {
                    head: cur(12),
                    config_revision: 1,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: cur(12),
                        scope: "key".into(),
                        target: KEY_ID.into(),
                    }],
                },
                false,
            )
            .await;
        assert!(
            !tracker
                .is_fresh(&other_tree, stamp.global_gen, c.as_ref(), 1)
                .await
        );
        assert!(
            tracker
                .is_fresh(&user_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );

        // User invalidation hits user_ans.
        tracker
            .apply_page(
                FeedPage {
                    head: cur(13),
                    config_revision: 1,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: cur(13),
                        scope: "user".into(),
                        target: USER.into(),
                    }],
                },
                false,
            )
            .await;
        assert!(
            !tracker
                .is_fresh(&user_ans, stamp.global_gen, c.as_ref(), 1)
                .await
        );

        // Member invalidation hits MEMBER at seq 13.
        let stamp2 = tracker.snapshot_before_admit();
        let c2 = tracker.entry_cursor(&stamp2, &cur(13), true).unwrap();
        assert!(
            tracker
                .is_fresh(&tree_ans, stamp2.global_gen, c2.as_ref(), 1)
                .await
        );
        tracker
            .apply_page(
                FeedPage {
                    head: cur(14),
                    config_revision: 1,
                    reset: false,
                    events: vec![InvalidationEvent {
                        id: cur(14),
                        scope: "member".into(),
                        target: MEMBER.into(),
                    }],
                },
                false,
            )
            .await;
        assert!(
            !tracker
                .is_fresh(&tree_ans, stamp2.global_gen, c2.as_ref(), 1)
                .await
        );
    }

    #[tokio::test]
    async fn pitr_revision_rewind_and_timeline_fork_invalidate_without_cache_death() {
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        tracker.observe_snapshot_revision(41);
        tracker
            .apply_page(
                FeedPage {
                    head: "tl1:500:50".into(),
                    config_revision: 41,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;

        let stamp = tracker.snapshot_before_admit();
        let ans = user();
        let c = tracker.entry_cursor(&stamp, "tl1:500:50", true).unwrap();
        assert!(
            tracker
                .is_fresh(&ans, stamp.global_gen, c.as_ref(), 41)
                .await
        );

        // PITR rewind: control-plane & identity rewind 41 -> 3 on a new timeline `tl2`.
        tracker.observe_snapshot_revision(3);
        tracker
            .apply_page(
                FeedPage {
                    head: "tl2:120:0".into(),
                    config_revision: 3,
                    reset: true,
                    events: vec![],
                },
                false,
            )
            .await;

        // Prior rev 41 entry is immediately invalidated.
        assert!(
            !tracker
                .is_fresh(&ans, stamp.global_gen, c.as_ref(), 41)
                .await
        );
        assert_eq!(tracker.feed_config_revision(), 3);
        assert_eq!(tracker.cursor().unwrap().to_string(), "tl2:120:0");

        // New rev 3 entries on `tl2` are accepted and cached normally (no cache death!).
        assert!(tracker.accepts_config_revision(3));
        assert!(!tracker.accepts_config_revision(41));
        let stamp_after = tracker.snapshot_before_admit();
        let c_after = tracker
            .entry_cursor(&stamp_after, "tl2:120:0", true)
            .unwrap();
        assert!(
            tracker
                .is_fresh(&ans, stamp_after.global_gen, c_after.as_ref(), 3)
                .await
        );
    }

    #[tokio::test]
    async fn cp_pitr_rewind_without_identity_reset_adopts_rewound_revision_and_heals_cache() {
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        tracker.observe_snapshot_revision(41);
        tracker
            .apply_page(
                FeedPage {
                    head: "tl1:500:50".into(),
                    config_revision: 41,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;

        let stamp_41 = tracker.snapshot_before_admit();
        let ans = user();
        let cur_41 = tracker.entry_cursor(&stamp_41, "tl1:500:50", true).unwrap();
        assert!(tracker.accepts_config_revision(41));
        assert_eq!(tracker.poll_config_revision(), 41);
        assert!(
            tracker
                .is_fresh(&ans, stamp_41.global_gen, cur_41.as_ref(), 41)
                .await
        );

        // Control plane does PITR rewind 41 -> 3 while identity DB stays on the
        // same timeline `tl1` (no `reset: true`).
        tracker.observe_snapshot_revision(3);
        let gen_after_snap = tracker.global_gen();
        assert!(gen_after_snap > stamp_41.global_gen);
        assert!(!tracker.accepts_config_revision(41));
        assert!(
            !tracker.accepts_config_revision(3),
            "until identity feed catches up, rev 3 is served uncached"
        );
        assert!(
            tracker.poll_config_revision() < 3,
            "poll revision must drop below 3 so identity wakes at rev 3 instead of blocking for > 41"
        );

        // While identity hasn't rewound yet (still returning 41 with no events),
        // apply_page_checked requests backoff without thrashing global_gen.
        assert!(
            tracker
                .apply_page_checked(
                    FeedPage {
                        head: "tl1:500:50".into(),
                        config_revision: 41,
                        reset: false,
                        events: vec![],
                    },
                    false,
                )
                .await
        );
        assert_eq!(tracker.global_gen(), gen_after_snap);
        assert_eq!(tracker.feed_config_revision(), 41);

        // A lagging replica reporting an unrelated lower revision (e.g. 2 != snap 3)
        // is still treated as lagging and does not overwrite feed_config_revision.
        assert!(
            tracker
                .apply_page_checked(
                    FeedPage {
                        head: "tl1:500:50".into(),
                        config_revision: 2,
                        reset: false,
                        events: vec![],
                    },
                    false,
                )
                .await
        );
        assert_eq!(tracker.global_gen(), gen_after_snap);
        assert_eq!(tracker.feed_config_revision(), 41);

        // Once identity reports rev 3 on the same timeline `tl1` with `reset: false`,
        // gateway adopts feed_config_revision = 3, bumps global_gen, and restores caching.
        assert!(
            !tracker
                .apply_page_checked(
                    FeedPage {
                        head: "tl1:500:50".into(),
                        config_revision: 3,
                        reset: false,
                        events: vec![],
                    },
                    false,
                )
                .await
        );
        assert_eq!(tracker.feed_config_revision(), 3);
        assert!(
            tracker.global_gen() > gen_after_snap,
            "adopting rewound feed revision must bump global_gen"
        );
        assert!(tracker.accepts_config_revision(3));
        assert!(!tracker.accepts_config_revision(41));
        assert_eq!(tracker.poll_config_revision(), 3);

        // Prior rev 41 entry stays invalid; new rev 3 entries cache normally.
        assert!(
            !tracker
                .is_fresh(&ans, stamp_41.global_gen, cur_41.as_ref(), 41)
                .await
        );
        let stamp_3 = tracker.snapshot_before_admit();
        let cur_3 = tracker.entry_cursor(&stamp_3, "tl1:500:50", true).unwrap();
        assert!(
            tracker
                .is_fresh(&ans, stamp_3.global_gen, cur_3.as_ref(), 3)
                .await
        );
    }

    #[tokio::test]
    async fn epoch_capacity_eviction_bumps_global_gen() {
        let tracker = InvalidationTracker::with_capacity(Duration::from_secs(300), 2);
        tracker
            .apply_page(
                FeedPage {
                    head: cur(1),
                    config_revision: 1,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;
        let gen_before = tracker.global_gen();
        for i in 2..=10 {
            tracker
                .apply_page(
                    FeedPage {
                        head: cur(i),
                        config_revision: 1,
                        reset: false,
                        events: vec![InvalidationEvent {
                            id: cur(i),
                            scope: "member".into(),
                            target: format!("m-{i}"),
                        }],
                    },
                    false,
                )
                .await;
        }
        tracker.inner.epochs.run_pending_tasks().await;
        assert!(
            tracker.global_gen() > gen_before,
            "evicting epochs under capacity pressure must bump global_gen"
        );
    }

    #[tokio::test]
    async fn follow_loop_handles_pitr_revision_rewind_without_spinning() {
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let queries_ref = seen_queries.clone();
        let (done_tx, mut done_rx) = watch::channel(false);

        tokio::spawn(async move {
            let mut step = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                queries_ref.lock().unwrap().push(req_line);
                step += 1;
                let resp = match step {
                    // 1. Initial sync at rev 41 on tl1.
                    1 => {
                        let body = r#"{"head":"tl1:500:10","config_revision":41,"reset":false,"events":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    // 2. PITR rewind to rev 3 on tl2!
                    2 => {
                        let body =
                            r#"{"head":"tl2:100:0","config_revision":3,"reset":true,"events":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    // 3. Follower now polls with after=tl2:100:0&config_revision=3; answer 204 and signal done.
                    _ => {
                        let _ = done_tx.send(true);
                        "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let handle = tokio::spawn(follow_loop(
            tracker.clone(),
            client,
            format!("http://{addr}/internal/admit-invalidations"),
            shutdown_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), done_rx.wait_for(|&d| d))
            .await
            .expect("follow_loop reached post-rewind steady-state poll")
            .unwrap();
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        let qs = seen_queries.lock().unwrap().clone();
        assert!(qs.len() >= 3, "expected at least 3 polls: {qs:?}");
        assert!(qs[1].contains("config_revision=41"), "poll 2: {}", qs[1]);
        assert!(
            qs[2].contains("config_revision=3") && qs[2].contains("tl2"),
            "poll 3 must rewind to config_revision=3 & tl2 (no spin loop!): {}",
            qs[2]
        );
        assert_eq!(tracker.feed_config_revision(), 3);
        assert_eq!(tracker.cursor().unwrap().to_string(), "tl2:100:0");
    }

    #[tokio::test]
    async fn empty_cursor_is_uncacheable_for_valid_admits_and_allowed_for_invalid_keys() {
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        // Before initial sync, empty cursor returns Ok(None) for TTL fallback.
        let pre_sync = tracker.snapshot_before_admit();
        assert_eq!(tracker.entry_cursor(&pre_sync, "", true), Ok(None));
        assert_eq!(tracker.entry_cursor(&pre_sync, "", false), Ok(None));

        tracker
            .apply_page(
                FeedPage {
                    head: cur(10),
                    config_revision: 1,
                    reset: false,
                    events: vec![],
                },
                true,
            )
            .await;

        let stamp = tracker.snapshot_before_admit();
        // Once synced, valid answers with an empty cursor MUST NOT be cached.
        assert_eq!(
            tracker.entry_cursor(&stamp, "", true),
            Err(UncacheableCursor)
        );
        assert_eq!(
            tracker.entry_cursor(&stamp, "   ", true),
            Err(UncacheableCursor)
        );
        // Invalid credentials (valid == false) keep the stamp cursor fallback.
        assert_eq!(
            tracker.entry_cursor(&stamp, "", false),
            Ok(Some(InvalidationCursor::parse(&cur(10)).unwrap()))
        );
    }

    #[tokio::test]
    async fn lagging_replica_alternating_revisions_do_not_bounce_or_thrash_global_gen() {
        use std::sync::Mutex;
        use std::time::Instant;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Direct apply_page_checked verification.
        let tracker = InvalidationTracker::new(Duration::from_secs(300));
        assert!(
            !tracker
                .apply_page_checked(
                    FeedPage {
                        head: cur(10),
                        config_revision: 1,
                        reset: false,
                        events: vec![],
                    },
                    true,
                )
                .await
        );
        assert!(
            !tracker
                .apply_page_checked(
                    FeedPage {
                        head: cur(10),
                        config_revision: 2,
                        reset: false,
                        events: vec![],
                    },
                    false,
                )
                .await
        );
        let gen_at_rev2 = tracker.global_gen();
        assert_eq!(tracker.feed_config_revision(), 2);

        // Alternating rev 1 / rev 2 from lagging vs fresh replicas behind a LB:
        // must NOT overwrite feed_config_revision downward or thrash global_gen.
        for _ in 0..5 {
            assert!(
                tracker
                    .apply_page_checked(
                        FeedPage {
                            head: cur(10),
                            config_revision: 1,
                            reset: false,
                            events: vec![],
                        },
                        false,
                    )
                    .await,
                "rev 1 < cur 2 must be reported as lagging"
            );
            assert_eq!(tracker.feed_config_revision(), 2);
            assert_eq!(tracker.global_gen(), gen_at_rev2);

            assert!(
                !tracker
                    .apply_page_checked(
                        FeedPage {
                            head: cur(10),
                            config_revision: 2,
                            reset: false,
                            events: vec![],
                        },
                        false,
                    )
                    .await
            );
            assert_eq!(tracker.feed_config_revision(), 2);
            assert_eq!(tracker.global_gen(), gen_at_rev2);
        }

        // 2. End-to-end follow_loop: alternating rev 2 / rev 1 responses stay at
        //    config_revision=2, never thrash global_gen, and apply backoff sleep.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let queries_ref = seen_queries.clone();
        let (done_tx, mut done_rx) = watch::channel(false);

        tokio::spawn(async move {
            let mut step = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                queries_ref.lock().unwrap().push(req_line);
                step += 1;
                let resp = match step {
                    1 => {
                        let body = r#"{"head":"tl1:100:10","config_revision":2,"reset":false,"events":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    2 | 4 => {
                        // Lagging replica still at rev 1.
                        let body = r#"{"head":"tl1:100:10","config_revision":1,"reset":false,"events":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    3 => {
                        // Fresh replica at rev 2.
                        let body = r#"{"head":"tl1:100:10","config_revision":2,"reset":false,"events":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    _ => {
                        let _ = done_tx.send(true);
                        "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let loop_tracker = InvalidationTracker::new(Duration::from_secs(300));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let started = Instant::now();
        let handle = tokio::spawn(follow_loop(
            loop_tracker.clone(),
            client,
            format!("http://{addr}/internal/admit-invalidations"),
            shutdown_rx,
        ));

        tokio::time::timeout(Duration::from_secs(4), done_rx.wait_for(|&d| d))
            .await
            .expect("follow_loop completed alternating polls")
            .unwrap();
        let elapsed = started.elapsed();
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        assert!(
            elapsed >= Duration::from_millis(400),
            "two lagging rev-1 responses must back off instead of tight-spinning (elapsed={elapsed:?})"
        );
        assert_eq!(loop_tracker.feed_config_revision(), 2);
        // Only initial sync bumped global_gen (0 -> 1); no thrashing from rev 1 responses.
        assert_eq!(loop_tracker.global_gen(), 1);
        let qs = seen_queries.lock().unwrap().clone();
        for q in qs.iter().skip(1) {
            assert!(
                q.contains("config_revision=2"),
                "follower must keep sending config_revision=2, got: {q}"
            );
        }
    }
}
