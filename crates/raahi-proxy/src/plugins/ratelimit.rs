//! Epoch-aligned sliding-window rate limiting backed by exact sharded atomic
//! counters plus lock-free `pingora_limits::estimator::Estimator` sketches.
//!
//! Each epoch window (`epoch = unix_secs / window_secs.max(1)`) stores:
//! - 64 `RwLock`-sharded exact `AtomicU32` per-key counters (fast path takes a
//!   shared read lock + atomic `fetch_add`, giving linearizable local admission
//!   and zero write-lock contention on hot keys like `RateKey::Route`).
//! - A lock-free `pingora_limits::estimator::Estimator` (`local_est`) tracking
//!   every local key for overflow and Count-Min-guided Space-Saving heavy-hitter
//!   promotion into the bounded export shards.
//! - A lock-free `pingora_limits::estimator::Estimator` (`peer_est`) holding
//!   idempotently applied remote peer deltas.
//!
//! Peer watermarks are keyed by peer incarnation and retained for the full
//! lifetime of each active epoch (`[cur - 1, cur + 1]`) so transient peer
//! partitions or failure-detector flaps never double-count peer traffic.
//!
//! Emits `RateLimit-Limit` / `RateLimit-Remaining` / `RateLimit-Reset` response
//! headers on allowed requests, and `429` + `Retry-After` when over the limit.
//! State survives config reloads (instances are carried over when the plugin's
//! config is unchanged — see `PluginSet::build`).

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use pingora_limits::estimator::Estimator;
use raahi_core::Id;
use serde::{Deserialize, Serialize};

use super::{Action, Effects, ReqInput, ShortResp};

/// Monotonic ID assigned to every newly created [`RateLimitState`] instance so
/// gossip deduplication detects plugin config replacement and replays active
/// peer counts into the replacement state.
static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// Default count-min sketch dimensions for lazily-allocated overflow/peer sketches.
const ESTIMATOR_HASHES: usize = 4;
const DEFAULT_ESTIMATOR_SLOTS: usize = 32_768;
const ROUTE_ESTIMATOR_SLOTS: usize = 1024;
const MIN_ESTIMATOR_SLOTS: usize = 256;
const MAX_ESTIMATOR_SLOTS: usize = 262_144;

/// Number of independently locked exact-counter / heavy-hitter shards per epoch.
const EXACT_SHARDS: usize = 64;

/// Maximum exact local keys retained per epoch across all shards (8,192 keys).
pub const MAX_EXACT_KEYS: usize = 8192;

/// Per-shard entry cap (`8192 / 64 = 128`). When full, newly hot keys whose
/// `local_est` frequency exceeds the shard's minimum count displace the coldest
/// key (Count-Min-guided Space-Saving).
const SHARD_MAX_EXACT_KEYS: usize = MAX_EXACT_KEYS / EXACT_SHARDS;

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RateKey {
    #[default]
    Ip,
    Consumer,
    Route,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct RateLimitCfg {
    pub limit: u32,
    pub window_secs: u64,
    pub key: RateKey,
    /// Emit RateLimit-* headers on allowed responses.
    pub headers: bool,
    /// Optional count-min sketch width (slots per row) for high-cardinality overflow
    /// and peer estimation. Defaults to 32,768 (clamped to 256..=262,144).
    pub estimator_slots: Option<usize>,
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        RateLimitCfg {
            limit: 60,
            window_secs: 60,
            key: RateKey::Ip,
            headers: true,
            estimator_slots: None,
        }
    }
}

/// Serializable export of a node's local rate-limit counters for one epoch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitBucketExport {
    pub plugin_id: Id,
    /// Monotonic local state generation (changes when this node replaces its
    /// rate-limit plugin state, preventing sender-reset suppression, R3-14).
    #[serde(default)]
    pub instance_id: u64,
    pub window_secs: u64,
    pub epoch: u64,
    pub counts: Vec<(String, u32)>,
}

struct EpochSlot {
    epoch: u64,
    hashes: usize,
    slots: usize,
    /// Exact sharded local counters (also the heavy-hitter set for gossip export).
    exact_shards: Box<[RwLock<HashMap<String, AtomicU32>>]>,
    /// Per-shard overflow flag: true iff that specific shard has ever reached
    /// `SHARD_MAX_EXACT_KEYS` and evicted a key into `local_est` (R3-16).
    shard_overflowed: Box<[AtomicBool]>,
    /// Lazily-allocated count-min sketch used ONLY when a shard exceeds
    /// `SHARD_MAX_EXACT_KEYS` (zero memory cost for standalone/low-cardinality plugins).
    local_est: OnceLock<Estimator>,
    /// Lazily-allocated count-min sketch holding idempotently merged peer counts
    /// (zero memory cost for standalone or idle plugins).
    peer_est: OnceLock<Estimator>,
}

impl EpochSlot {
    fn new(epoch: u64, hashes: usize, slots: usize) -> Self {
        let exact_shards = (0..EXACT_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let shard_overflowed = (0..EXACT_SHARDS)
            .map(|_| AtomicBool::new(false))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        EpochSlot {
            epoch,
            hashes,
            slots,
            exact_shards,
            shard_overflowed,
            local_est: OnceLock::new(),
            peer_est: OnceLock::new(),
        }
    }

    #[inline]
    fn local_est_or_init(&self) -> &Estimator {
        self.local_est
            .get_or_init(|| Estimator::new(self.hashes, self.slots))
    }

    #[inline]
    fn peer_est_or_init(&self) -> &Estimator {
        self.peer_est
            .get_or_init(|| Estimator::new(self.hashes, self.slots))
    }

    #[inline]
    fn get_peer(&self, key: &str) -> u32 {
        match self.peer_est.get() {
            Some(est) => est_to_u32(est.get(key)),
            None => 0,
        }
    }

    #[inline]
    fn shard_idx(key: &str) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) % EXACT_SHARDS
    }

    /// Atomically increment local count for `key` and return the new local count.
    ///
    /// - Existing resident keys take only a shared read lock + `AtomicU32::fetch_add`
    ///   (linearizable exact admission, zero write-lock contention).
    /// - First observation serializes under the shard write lock before touching any
    ///   counter or sketch, eliminating the concurrent first-insertion double-count
    ///   race and keeping resident keys 100% free of sketch collision contamination.
    /// - Overflow keys beyond `SHARD_MAX_EXACT_KEYS` use the lazily-allocated
    ///   `pingora_limits::estimator::Estimator` (serialized under the shard write
    ///   lock so overflow admission is also atomic) and promote into the shard via
    ///   Space-Saving replacement once their frequency beats the shard's coldest entry.
    fn incr_local(&self, key: &str) -> u32 {
        let idx = Self::shard_idx(key);

        // Fast path: key already present in exact shard (shared read lock).
        if let Ok(shard) = self.exact_shards[idx].read()
            && let Some(counter) = shard.get(key)
        {
            return counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        }

        // Slow path: serialize first insertion and overflow updates under shard write lock.
        if let Ok(mut shard) = self.exact_shards[idx].write() {
            if let Some(counter) = shard.get(key) {
                return counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            }
            if shard.len() < SHARD_MAX_EXACT_KEYS {
                // Only consult `local_est` if THIS specific shard has ever overflowed
                // (never inherit collisions from another shard's overflow, R3-16).
                let initial = if self.shard_overflowed[idx].load(Ordering::Relaxed)
                    && let Some(est) = self.local_est.get()
                {
                    est_to_u32(est.incr(key, 1))
                } else {
                    1
                };
                shard.insert(key.to_string(), AtomicU32::new(initial));
                return initial;
            }
            // Shard is full: track overflow key in lazy Count-Min Sketch and displace
            // the coldest resident key once `est_val > cold_val`.
            self.shard_overflowed[idx].store(true, Ordering::Relaxed);
            let est = self.local_est_or_init();
            let est_val = est_to_u32(est.incr(key, 1));
            if let Some((cold_key, cold_val)) = shard
                .iter()
                .map(|(k, v)| (k, v.load(Ordering::Relaxed)))
                .min_by_key(|(_, v)| *v)
                && est_val > cold_val
            {
                let cold_key = cold_key.clone();
                shard.remove(&cold_key);
                // Preserve the evicted key's exact count in the sketch if it returns.
                let prior = est_to_u32(est.get(cold_key.as_str()));
                if cold_val > prior {
                    est.incr(cold_key.as_str(), (cold_val - prior) as isize);
                }
                shard.insert(key.to_string(), AtomicU32::new(est_val));
            }
            return est_val;
        }

        est_to_u32(self.local_est_or_init().incr(key, 1))
    }

    /// Read the local count for `key` (exact shard first, falling back to `local_est`).
    fn get_local(&self, key: &str) -> u32 {
        let idx = Self::shard_idx(key);
        if let Ok(shard) = self.exact_shards[idx].read()
            && let Some(counter) = shard.get(key)
        {
            return counter.load(Ordering::Relaxed);
        }
        match self.local_est.get() {
            Some(est) => est_to_u32(est.get(key)),
            None => 0,
        }
    }

    /// Export all non-zero local counts currently tracked in exact shards.
    fn export_local(&self, max_keys: usize) -> Vec<(String, u32)> {
        if max_keys == 0 {
            return Vec::new();
        }
        let mut counts = Vec::new();
        for shard in self.exact_shards.iter() {
            let Ok(map) = shard.read() else {
                continue;
            };
            for (k, v) in map.iter() {
                let c = v.load(Ordering::Relaxed);
                if c > 0 {
                    counts.push((k.clone(), c));
                }
            }
        }
        if counts.len() > max_keys {
            counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            counts.truncate(max_keys);
        }
        counts
    }
}

struct EpochPair {
    cur: Arc<EpochSlot>,
    prev: Option<Arc<EpochSlot>>,
    /// Pre-allocated slot for `cur.epoch + 1` when a slightly-ahead peer gossips
    /// before our local wall clock crosses the epoch boundary.
    next: Option<Arc<EpochSlot>>,
}

impl EpochPair {
    fn new(epoch: u64, hashes: usize, slots: usize) -> Self {
        EpochPair {
            cur: Arc::new(EpochSlot::new(epoch, hashes, slots)),
            prev: None,
            next: None,
        }
    }
}

type PeerEpochMap = HashMap<String, HashMap<u64, HashMap<String, u32>>>;

pub struct RateLimitState {
    instance_id: u64,
    cfg: RateLimitCfg,
    hashes: usize,
    slots: usize,
    windows: ArcSwap<EpochPair>,
    /// Serializes epoch rotation only; never acquired on the non-boundary hot path.
    rotate_lock: Mutex<()>,
    /// Idempotent watermark per `(peer_incarnation, epoch, key)` for applied peer
    /// counts. Retained for the lifetime of each active epoch (`>= cur_epoch - 1`)
    /// so transient peer disconnects never double-count peer contributions.
    peer_seen: Mutex<PeerEpochMap>,
}

impl RateLimitState {
    pub fn new(cfg: RateLimitCfg) -> Self {
        let default_slots = if cfg.key == RateKey::Route {
            ROUTE_ESTIMATOR_SLOTS
        } else {
            DEFAULT_ESTIMATOR_SLOTS
        };
        let slots = cfg
            .estimator_slots
            .unwrap_or(default_slots)
            .clamp(MIN_ESTIMATOR_SLOTS, MAX_ESTIMATOR_SLOTS);
        Self::with_dims(cfg, ESTIMATOR_HASHES, slots)
    }

    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    fn with_dims(cfg: RateLimitCfg, hashes: usize, slots: usize) -> Self {
        let window_secs = cfg.window_secs.max(1);
        let epoch = now_unix_duration().as_secs() / window_secs;
        RateLimitState {
            instance_id: NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            cfg,
            hashes,
            slots,
            windows: ArcSwap::from_pointee(EpochPair::new(epoch, hashes, slots)),
            rotate_lock: Mutex::new(()),
            peer_seen: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    fn with_initial_epoch(cfg: RateLimitCfg, epoch: u64) -> Self {
        let default_slots = if cfg.key == RateKey::Route {
            ROUTE_ESTIMATOR_SLOTS
        } else {
            DEFAULT_ESTIMATOR_SLOTS
        };
        let slots = cfg
            .estimator_slots
            .unwrap_or(default_slots)
            .clamp(MIN_ESTIMATOR_SLOTS, MAX_ESTIMATOR_SLOTS);
        RateLimitState {
            instance_id: NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            cfg,
            hashes: ESTIMATOR_HASHES,
            slots,
            windows: ArcSwap::from_pointee(EpochPair::new(epoch, ESTIMATOR_HASHES, slots)),
            rotate_lock: Mutex::new(()),
            peer_seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, input: &ReqInput, effects: &mut Effects) -> Action {
        self.check_at(input, effects, now_unix_duration())
    }

    fn check_at(&self, input: &ReqInput, effects: &mut Effects, now_dur: Duration) -> Action {
        let key = match self.cfg.key {
            RateKey::Ip => input.client_ip.unwrap_or("unknown").to_string(),
            RateKey::Consumer => effects
                .consumer
                .as_ref()
                .map(|(_, u)| format!("consumer:{u}"))
                .unwrap_or_else(|| format!("ip:{}", input.client_ip.unwrap_or("anon"))),
            RateKey::Route => format!("route:{}", input.route_id),
        };

        let window_secs = self.cfg.window_secs.max(1);
        let window_nanos = (window_secs as u128) * 1_000_000_000;
        let now_nanos = now_dur.as_nanos();
        let now_epoch = (now_nanos / window_nanos) as u64;
        let in_window_nanos = now_nanos % window_nanos;
        let in_window_frac = (in_window_nanos as f64) / (window_nanos as f64);
        let remaining_secs = ((window_nanos - in_window_nanos) / 1_000_000_000) as u64;
        let reset_secs = remaining_secs.max(1);

        let pair = self.load_or_rotate(now_epoch);

        // If wall clock stepped backward behind `pair.cur.epoch`, keep counting in
        // `cur` with full weight on `prev` rather than discarding counts.
        let prev_weight = if now_epoch < pair.cur.epoch {
            1.0
        } else {
            (1.0 - in_window_frac).clamp(0.0, 1.0)
        };

        let active_epoch = pair.cur.epoch;
        let local_cur = pair.cur.incr_local(key.as_str());
        let peer_cur = pair.cur.get_peer(key.as_str());
        let cur_count = local_cur.saturating_add(peer_cur);

        let prev_count = match &pair.prev {
            Some(p) if p.epoch + 1 == active_epoch => {
                let lp = p.get_local(key.as_str());
                let pp = p.get_peer(key.as_str());
                lp.saturating_add(pp)
            }
            _ => 0,
        };

        let weighted_prev = (prev_count as f64 * prev_weight).floor() as u32;
        let effective = weighted_prev.saturating_add(cur_count);

        if effective > self.cfg.limit {
            Action::Respond(ShortResp {
                status: 429,
                headers: vec![
                    ("retry-after".into(), reset_secs.to_string()),
                    ("ratelimit-limit".into(), self.cfg.limit.to_string()),
                    ("ratelimit-remaining".into(), "0".into()),
                    ("ratelimit-reset".into(), reset_secs.to_string()),
                    ("content-type".into(), "text/plain; charset=utf-8".into()),
                ],
                body: b"Raahi: rate limit exceeded\n".to_vec(),
            })
        } else {
            if self.cfg.headers {
                let remaining = self.cfg.limit.saturating_sub(effective);
                effects
                    .resp_add
                    .push(("ratelimit-limit".into(), self.cfg.limit.to_string()));
                effects
                    .resp_add
                    .push(("ratelimit-remaining".into(), remaining.to_string()));
                effects
                    .resp_add
                    .push(("ratelimit-reset".into(), reset_secs.to_string()));
            }
            Action::Continue
        }
    }

    /// Export active local counts for the current (and previous, if non-empty)
    /// epoch, capped to the `max_keys` highest-count keys per epoch.
    pub fn export_local_counts(
        &self,
        plugin_id: Id,
        max_keys: usize,
    ) -> Vec<RateLimitBucketExport> {
        let now_epoch = now_unix_duration().as_secs() / self.cfg.window_secs.max(1);
        self.export_local_counts_at(plugin_id, max_keys, now_epoch)
    }

    fn export_local_counts_at(
        &self,
        plugin_id: Id,
        max_keys: usize,
        now_epoch: u64,
    ) -> Vec<RateLimitBucketExport> {
        if max_keys == 0 {
            return Vec::new();
        }
        let pair = self.load_or_rotate(now_epoch);
        let window_secs = self.cfg.window_secs.max(1);
        let mut out = Vec::with_capacity(2);

        if let Some(prev) = &pair.prev
            && prev.epoch + 1 == pair.cur.epoch
        {
            let counts = prev.export_local(max_keys);
            if !counts.is_empty() {
                out.push(RateLimitBucketExport {
                    plugin_id,
                    instance_id: self.instance_id,
                    window_secs,
                    epoch: prev.epoch,
                    counts,
                });
            }
        }

        let cur_counts = pair.cur.export_local(max_keys);
        if !cur_counts.is_empty() {
            out.push(RateLimitBucketExport {
                plugin_id,
                instance_id: self.instance_id,
                window_secs,
                epoch: pair.cur.epoch,
                counts: cur_counts,
            });
        }

        out
    }

    /// Idempotently merge a peer's cumulative counts for `epoch`.
    ///
    /// Returns `Some(instance_id)` if the update was applied or permanently stale
    /// (`epoch < cur - 1`), or `None` if `epoch > cur + 1` (deferred until local
    /// clock advances).
    pub fn apply_peer_counts(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> Option<u64> {
        let now_epoch = now_unix_duration().as_secs() / self.cfg.window_secs.max(1);
        self.apply_peer_counts_at(peer_id, epoch, counts, now_epoch)
    }

    fn apply_peer_counts_at(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
        now_epoch: u64,
    ) -> Option<u64> {
        let pair = self.load_or_rotate(now_epoch);
        let cur_epoch = pair.cur.epoch;
        let min_epoch = cur_epoch.saturating_sub(1);
        let max_epoch = cur_epoch.saturating_add(1);

        if epoch > max_epoch {
            return None;
        }

        let slot = if epoch < min_epoch {
            None
        } else {
            self.slot_for_epoch(epoch, cur_epoch)
        };

        let Ok(mut seen) = self.peer_seen.lock() else {
            return None;
        };

        // Prune stale epochs from every tracked peer and drop empty peer maps.
        seen.retain(|_, epochs| {
            epochs.retain(|&e, _| e >= min_epoch);
            !epochs.is_empty()
        });

        let Some(slot) = slot else {
            // Permanently expired epoch: acknowledge so gossip does not retry forever.
            return Some(self.instance_id);
        };

        if counts.is_empty() {
            return Some(self.instance_id);
        }

        let epoch_map = seen
            .entry(peer_id.to_string())
            .or_default()
            .entry(epoch)
            .or_default();

        let peer_est = slot.peer_est_or_init();
        for (key, new_count) in counts {
            let entry = epoch_map.entry(key.clone()).or_insert(0);
            let delta = new_count.saturating_sub(*entry);
            if delta > 0 {
                *entry = *new_count;
                peer_est.incr(key.as_str(), delta as isize);
            }
        }
        Some(self.instance_id)
    }

    /// Prune expired epoch watermarks while retaining active-epoch watermarks for
    /// departed peers so a temporary partition or failure-detector flap within the
    /// same epoch never double-counts that peer's contributions upon reconnection.
    pub fn prune_peer(&self, _peer_id: &str) {
        let cur_epoch = self.windows.load().cur.epoch;
        let min_epoch = cur_epoch.saturating_sub(1);
        if let Ok(mut seen) = self.peer_seen.lock() {
            seen.retain(|_, epochs| {
                epochs.retain(|&e, _| e >= min_epoch);
                !epochs.is_empty()
            });
        }
    }

    /// Wait-free read on the hot path; acquires `rotate_lock` only when
    /// `now_epoch` advances past `cur.epoch`.
    fn load_or_rotate(&self, now_epoch: u64) -> arc_swap::Guard<Arc<EpochPair>> {
        let pair = self.windows.load();
        if now_epoch <= pair.cur.epoch {
            return pair;
        }
        drop(pair);

        if let Ok(_guard) = self.rotate_lock.lock() {
            let cur_pair = self.windows.load_full();
            if now_epoch > cur_pair.cur.epoch {
                let next_cur = match &cur_pair.next {
                    Some(n) if n.epoch == now_epoch => n.clone(),
                    _ => Arc::new(EpochSlot::new(now_epoch, self.hashes, self.slots)),
                };
                let next_prev = if cur_pair.cur.epoch + 1 == now_epoch {
                    Some(cur_pair.cur.clone())
                } else {
                    None
                };
                self.windows.store(Arc::new(EpochPair {
                    cur: next_cur,
                    prev: next_prev,
                    next: None,
                }));
            }
        }
        self.windows.load()
    }

    /// Resolve the `EpochSlot` for `epoch` within `[cur_epoch - 1, cur_epoch + 1]`.
    fn slot_for_epoch(&self, epoch: u64, cur_epoch: u64) -> Option<Arc<EpochSlot>> {
        let pair = self.windows.load();
        if pair.cur.epoch == epoch {
            return Some(pair.cur.clone());
        }
        if let Some(p) = &pair.prev
            && p.epoch == epoch
        {
            return Some(p.clone());
        }
        if let Some(n) = &pair.next
            && n.epoch == epoch
        {
            return Some(n.clone());
        }
        drop(pair);

        let _guard = self.rotate_lock.lock().ok()?;
        let cur_pair = self.windows.load_full();
        if cur_pair.cur.epoch == epoch {
            return Some(cur_pair.cur.clone());
        }
        if let Some(p) = &cur_pair.prev
            && p.epoch == epoch
        {
            return Some(p.clone());
        }
        if let Some(n) = &cur_pair.next
            && n.epoch == epoch
        {
            return Some(n.clone());
        }

        let effective_cur = cur_pair.cur.epoch.max(cur_epoch);
        if epoch == effective_cur.saturating_sub(1) {
            let slot = Arc::new(EpochSlot::new(epoch, self.hashes, self.slots));
            let cloned = slot.clone();
            self.windows.store(Arc::new(EpochPair {
                cur: cur_pair.cur.clone(),
                prev: Some(slot),
                next: cur_pair.next.clone(),
            }));
            Some(cloned)
        } else if epoch == effective_cur.saturating_add(1) {
            let slot = Arc::new(EpochSlot::new(epoch, self.hashes, self.slots));
            let cloned = slot.clone();
            self.windows.store(Arc::new(EpochPair {
                cur: cur_pair.cur.clone(),
                prev: cur_pair.prev.clone(),
                next: Some(slot),
            }));
            Some(cloned)
        } else {
            None
        }
    }
}

fn now_unix_duration() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn est_to_u32(v: isize) -> u32 {
    if v <= 0 {
        0
    } else {
        u32::try_from(v).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    fn input<'a>(headers: &'a HeaderMap, ip: &'a str) -> ReqInput<'a> {
        ReqInput {
            method: "GET",
            path: "/",
            query: None,
            host: "h",
            is_tls: false,
            client_ip: Some(ip),
            headers,
            route_id: 1,
            service_id: 1,
            config_generation: 0,
        }
    }

    #[test]
    fn blocks_after_limit_and_sets_headers() {
        let st = RateLimitState::new(RateLimitCfg {
            limit: 3,
            window_secs: 60,
            key: RateKey::Ip,
            headers: true,
            estimator_slots: None,
        });
        let headers = HeaderMap::new();
        let inp = input(&headers, "1.2.3.4");
        for i in 0..3 {
            let mut fx = Effects::default();
            assert!(matches!(st.check(&inp, &mut fx), Action::Continue));
            let rem = fx
                .resp_add
                .iter()
                .find(|(k, _)| k == "ratelimit-remaining")
                .map(|(_, v)| v.as_str());
            assert_eq!(rem, Some((2 - i).to_string().as_str()));
            assert!(fx.resp_add.iter().any(|(k, _)| k == "ratelimit-limit"));
            assert!(fx.resp_add.iter().any(|(k, _)| k == "ratelimit-reset"));
        }
        let mut fx = Effects::default();
        match st.check(&inp, &mut fx) {
            Action::Respond(r) => {
                assert_eq!(r.status, 429);
                assert_eq!(r.body, b"Raahi: rate limit exceeded\n");
                assert!(r.headers.iter().any(|(k, _)| k == "retry-after"));
                assert!(
                    r.headers
                        .iter()
                        .any(|(k, v)| k == "ratelimit-remaining" && v == "0")
                );
            }
            _ => panic!("expected 429"),
        }
    }

    #[test]
    fn sliding_window_weights_previous_epoch() {
        let window_secs = 60u64;
        let epoch = 10_000u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 10,
                window_secs,
                key: RateKey::Ip,
                headers: true,
                estimator_slots: None,
            },
            epoch,
        );
        let headers = HeaderMap::new();
        let inp = input(&headers, "10.0.0.1");

        let t0 = Duration::from_secs(epoch * window_secs + 10);
        for _ in 0..10 {
            let mut fx = Effects::default();
            assert!(matches!(st.check_at(&inp, &mut fx, t0), Action::Continue));
        }

        // Halfway through the next epoch: prev weight = 0.5 => floor(10 * 0.5) = 5.
        let t1 = Duration::from_secs((epoch + 1) * window_secs + 30);
        for _ in 0..5 {
            let mut fx = Effects::default();
            assert!(matches!(st.check_at(&inp, &mut fx, t1), Action::Continue));
        }
        let mut fx = Effects::default();
        assert!(matches!(
            st.check_at(&inp, &mut fx, t1),
            Action::Respond(r) if r.status == 429
        ));

        // After two full epochs, old counts no longer contribute.
        let t2 = Duration::from_secs((epoch + 3) * window_secs + 5);
        let mut fx = Effects::default();
        assert!(matches!(st.check_at(&inp, &mut fx, t2), Action::Continue));
    }

    #[test]
    fn concurrent_limit_one_admits_strictly_one() {
        // Synchronized contention test for R1-9: at limit=1 with 32 threads hitting
        // the exact same key simultaneously, strictly 1 request is admitted.
        let st = Arc::new(RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 1,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            10_000,
        ));
        let threads = 32usize;
        let barrier = Arc::new(Barrier::new(threads));
        let admitted = Arc::new(AtomicUsize::new(0));
        let t = Duration::from_secs(10_000 * 60 + 5);

        std::thread::scope(|s| {
            for _ in 0..threads {
                let st = st.clone();
                let barrier = barrier.clone();
                let admitted = admitted.clone();
                s.spawn(move || {
                    let headers = HeaderMap::new();
                    let inp = input(&headers, "198.51.100.1");
                    let mut fx = Effects::default();
                    barrier.wait();
                    if matches!(st.check_at(&inp, &mut fx, t), Action::Continue) {
                        admitted.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(admitted.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn concurrent_threshold_exact_admission_and_rotation() {
        let st = Arc::new(RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 50,
                window_secs: 60,
                key: RateKey::Route,
                headers: false,
                estimator_slots: None,
            },
            5_000,
        ));
        let threads = 8usize;
        let per_thread = 25usize;
        let barrier = Arc::new(Barrier::new(threads));
        let admitted = Arc::new(AtomicUsize::new(0));
        let t = Duration::from_secs(5_000 * 60 + 1);

        std::thread::scope(|s| {
            for _ in 0..threads {
                let st = st.clone();
                let barrier = barrier.clone();
                let admitted = admitted.clone();
                s.spawn(move || {
                    let headers = HeaderMap::new();
                    let inp = input(&headers, "10.0.0.1");
                    barrier.wait();
                    for _ in 0..per_thread {
                        let mut fx = Effects::default();
                        if matches!(st.check_at(&inp, &mut fx, t), Action::Continue) {
                            admitted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });

        assert_eq!(admitted.load(Ordering::Relaxed), 50);
    }

    #[test]
    fn two_node_sync_is_idempotent_across_transient_peer_disconnect() {
        let window_secs = 60u64;
        let epoch = 20_000u64;
        let cfg = RateLimitCfg {
            limit: 5,
            window_secs,
            key: RateKey::Ip,
            headers: true,
            estimator_slots: None,
        };
        let node_a = RateLimitState::with_initial_epoch(cfg.clone(), epoch);
        let node_b = RateLimitState::with_initial_epoch(cfg, epoch);
        let headers = HeaderMap::new();
        let inp = input(&headers, "203.0.113.9");
        let t = Duration::from_secs(epoch * window_secs + 10);

        for _ in 0..3 {
            let mut fx = Effects::default();
            assert!(matches!(
                node_a.check_at(&inp, &mut fx, t),
                Action::Continue
            ));
        }

        let exported = node_a.export_local_counts_at(7, 100, epoch);
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].counts, vec![("203.0.113.9".to_string(), 3)]);

        // Apply twice to node B — idempotent.
        node_b.apply_peer_counts_at("node-a:1", epoch, &exported[0].counts, epoch);
        node_b.apply_peer_counts_at("node-a:1", epoch, &exported[0].counts, epoch);

        // Simulate transient disconnect / prune_peer in the SAME epoch (R1-10):
        // re-applying the same incarnation's counts must NOT double count!
        node_b.prune_peer("node-a:1");
        node_b.apply_peer_counts_at("node-a:1", epoch, &exported[0].counts, epoch);

        // Node B still has 2 remaining (3 from A + 2 local = 5).
        for _ in 0..2 {
            let mut fx = Effects::default();
            assert!(matches!(
                node_b.check_at(&inp, &mut fx, t),
                Action::Continue
            ));
        }
        let mut fx = Effects::default();
        assert!(matches!(
            node_b.check_at(&inp, &mut fx, t),
            Action::Respond(r) if r.status == 429
        ));

        // Re-exporting from B contains only B's local counts (3 attempts), never A's.
        let b_export = node_b.export_local_counts_at(7, 100, epoch);
        assert_eq!(b_export[0].counts, vec![("203.0.113.9".to_string(), 3)]);
    }

    #[test]
    fn newly_hot_key_displaces_cold_key_in_full_shard() {
        // Regression test for R1-17: even after saturating all exact shards with
        // single-hit keys, a newly arriving hot key promotes into the export set.
        let epoch = 30_000u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 1_000_000,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            epoch,
        );
        let headers = HeaderMap::new();
        let t = Duration::from_secs(epoch * 60 + 5);

        // Saturate every shard past SHARD_MAX_EXACT_KEYS with cold (count=1) keys.
        for i in 0..(MAX_EXACT_KEYS + 2_000) {
            let ip = format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255);
            let inp = input(&headers, &ip);
            let mut fx = Effects::default();
            st.check_at(&inp, &mut fx, t);
        }

        // Now send 50 hits from a brand-new hot IP.
        let hot_ip = "198.51.100.250";
        let hot_inp = input(&headers, hot_ip);
        for _ in 0..50 {
            let mut fx = Effects::default();
            st.check_at(&hot_inp, &mut fx, t);
        }

        let exported = st.export_local_counts_at(1, 50, epoch);
        let hot_entry = exported[0].counts.iter().find(|(k, _)| k == hot_ip);
        assert!(
            hot_entry.is_some_and(|(_, c)| *c >= 50),
            "expected newly hot key {hot_ip} to displace cold keys and appear in export, got {:?}",
            exported[0].counts.first()
        );
    }

    #[test]
    fn high_cardinality_low_limit_false_positive_rate_is_negligible() {
        // Regression test for R1-19: 10,000 distinct first-time IPs with limit=1
        // must have near-zero false rejections (<2%).
        let epoch = 40_000u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 1,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            epoch,
        );
        let headers = HeaderMap::new();
        let t = Duration::from_secs(epoch * 60 + 5);
        let mut rejected = 0usize;
        for i in 0..10_000usize {
            let ip = format!("172.16.{}.{}", (i >> 8) & 255, i & 255);
            let inp = input(&headers, &ip);
            let mut fx = Effects::default();
            if matches!(st.check_at(&inp, &mut fx, t), Action::Respond(_)) {
                rejected += 1;
            }
        }
        assert!(
            rejected < 200,
            "expected <2% false rejections for 10,000 distinct IPs at limit=1, got {rejected}"
        );
    }

    #[test]
    fn stale_peer_epochs_are_ignored_and_pruned() {
        let epoch = 50_000u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 5,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            epoch,
        );
        let counts = vec![("1.1.1.1".to_string(), 100)];
        st.apply_peer_counts_at("peer-x", epoch - 2, &counts, epoch);
        st.apply_peer_counts_at("peer-x", epoch + 2, &counts, epoch);

        let headers = HeaderMap::new();
        let inp = input(&headers, "1.1.1.1");
        let t = Duration::from_secs(epoch * 60 + 10);
        let mut fx = Effects::default();
        assert!(matches!(st.check_at(&inp, &mut fx, t), Action::Continue));
        assert!(st.peer_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn export_respects_max_keys_sorted_by_count() {
        let epoch = 60_000u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 1000,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            epoch,
        );
        let headers = HeaderMap::new();
        let t = Duration::from_secs(epoch * 60 + 1);
        for (ip, n) in [("10.0.0.1", 2), ("10.0.0.2", 10), ("10.0.0.3", 5)] {
            let inp = input(&headers, ip);
            for _ in 0..n {
                let mut fx = Effects::default();
                st.check_at(&inp, &mut fx, t);
            }
        }
        let exported = st.export_local_counts_at(99, 2, epoch);
        assert_eq!(exported.len(), 1);
        assert_eq!(
            exported[0].counts,
            vec![("10.0.0.2".to_string(), 10), ("10.0.0.3".to_string(), 5)]
        );
    }

    #[test]
    fn concurrent_first_insertion_exact_count_and_lazy_sketch_allocation() {
        // Regression test for R2-12 & R2-17:
        // 1. 32 threads hitting a brand-new key simultaneously at limit=32 must ALL
        //    succeed with final exact count == 32 (zero double-counting!).
        // 2. Neither local_est nor peer_est is allocated for low-cardinality standalone plugins.
        let epoch = 70_000u64;
        let st = Arc::new(RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 32,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
                estimator_slots: None,
            },
            epoch,
        ));
        let threads = 32usize;
        let barrier = Arc::new(Barrier::new(threads));
        let admitted = Arc::new(AtomicUsize::new(0));
        let t = Duration::from_secs(epoch * 60 + 5);

        std::thread::scope(|s| {
            for _ in 0..threads {
                let st = st.clone();
                let barrier = barrier.clone();
                let admitted = admitted.clone();
                s.spawn(move || {
                    let headers = HeaderMap::new();
                    let inp = input(&headers, "198.51.100.42");
                    let mut fx = Effects::default();
                    barrier.wait();
                    if matches!(st.check_at(&inp, &mut fx, t), Action::Continue) {
                        admitted.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(admitted.load(Ordering::Relaxed), 32);
        let pair = st.windows.load();
        assert_eq!(pair.cur.get_local("198.51.100.42"), 32);
        assert!(
            pair.cur.local_est.get().is_none(),
            "local_est must remain lazy"
        );
        assert!(
            pair.cur.peer_est.get().is_none(),
            "peer_est must remain lazy"
        );
    }

    #[test]
    fn non_full_shard_first_insertion_not_contaminated_by_other_shard_overflow() {
        // R3-16: Use tiny sketch (256 slots) so collisions are guaranteed if consulted,
        // overflow shard 0, then insert a brand-new key into a non-full shard and verify
        // its initial exact count is strictly 1.
        let slot = EpochSlot::new(10, 4, 256);
        let mut shard0_keys = Vec::new();
        let mut i = 0u64;
        while shard0_keys.len() < SHARD_MAX_EXACT_KEYS + 40 {
            let k = format!("overflow-k-{i}");
            if EpochSlot::shard_idx(&k) == 0 {
                shard0_keys.push(k);
            }
            i += 1;
        }
        for k in &shard0_keys {
            for _ in 0..5 {
                slot.incr_local(k);
            }
        }
        assert!(
            slot.local_est.get().is_some(),
            "shard 0 must trigger overflow sketch"
        );

        let mut checked = 0;
        let mut j = 0u64;
        while checked < 20 {
            let k = format!("fresh-client-{j}");
            if EpochSlot::shard_idx(&k) != 0 {
                assert_eq!(
                    slot.incr_local(&k),
                    1,
                    "first insertion into non-full shard must initialize to 1, not sketch estimate"
                );
                checked += 1;
            }
            j += 1;
        }
    }
}
