//! Epoch-aligned sliding-window rate limiting backed by lock-free
//! `pingora_limits::estimator::Estimator` count-min sketches.
//!
//! Each key's count lives in two epoch-aligned estimators (`prev` and `cur`,
//! where `epoch = unix_secs / window_secs.max(1)`). The hot path does a
//! wait-free `ArcSwap` load and lock-free atomic sketch increments/reads with
//! zero estimator mutexes. Effective rate is `prev * overlap + cur`, smoothing
//! window-edge bursts while staying aligned across cluster nodes.
//!
//! A lightweight 16-shard local map tracks per-key cumulative counts for gossip
//! export only (never read on the request hot path and never fed peer counts).
//! Peer snapshots are applied idempotently via per-`(peer_id, epoch, key)`
//! deltas.
//!
//! Emits `RateLimit-Limit` / `RateLimit-Remaining` / `RateLimit-Reset` response
//! headers on allowed requests, and `429` + `Retry-After` when over the limit.
//! State survives config reloads (instances are carried over when the plugin's
//! config is unchanged — see `PluginSet::build`).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use pingora_limits::estimator::Estimator;
use raahi_core::Id;
use serde::{Deserialize, Serialize};

use super::{Action, Effects, ReqInput, ShortResp};

/// Count-min sketch dimensions: 4 hashes x 4096 slots (128 KiB per window).
const ESTIMATOR_HASHES: usize = 4;
const ESTIMATOR_SLOTS: usize = 4096;

/// Shards for local gossip-export key tracking.
const EXPORT_SHARDS: usize = 16;

/// Maximum local keys retained per epoch for gossip export (across all shards).
pub const MAX_EXPORT_KEYS: usize = 2048;

/// Per-shard entry cap so each epoch stays bounded across all shards.
const SHARD_MAX_EXPORT_KEYS: usize = MAX_EXPORT_KEYS / EXPORT_SHARDS;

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
}

impl Default for RateLimitCfg {
    fn default() -> Self {
        RateLimitCfg {
            limit: 60,
            window_secs: 60,
            key: RateKey::Ip,
            headers: true,
        }
    }
}

/// Serializable export of a node's local rate-limit counters for one epoch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitBucketExport {
    pub plugin_id: Id,
    pub window_secs: u64,
    pub epoch: u64,
    pub counts: Vec<(String, u32)>,
}

#[derive(Clone)]
struct EpochSlot {
    epoch: u64,
    est: Arc<Estimator>,
}

struct EpochPair {
    cur: EpochSlot,
    prev: Option<EpochSlot>,
    /// Pre-allocated slot for `cur.epoch + 1` when a slightly-ahead peer gossips
    /// before our local wall clock crosses the epoch boundary.
    next: Option<EpochSlot>,
}

impl EpochPair {
    fn new(epoch: u64, hashes: usize, slots: usize) -> Self {
        EpochPair {
            cur: EpochSlot {
                epoch,
                est: Arc::new(Estimator::new(hashes, slots)),
            },
            prev: None,
            next: None,
        }
    }
}

type PeerEpochMap = HashMap<String, HashMap<u64, HashMap<String, u32>>>;

pub struct RateLimitState {
    cfg: RateLimitCfg,
    hashes: usize,
    slots: usize,
    windows: ArcSwap<EpochPair>,
    /// Serializes epoch rotation only; never acquired on the non-boundary hot path.
    rotate_lock: Mutex<()>,
    /// Sharded local-only cumulative counts for gossip export (epoch -> key -> count).
    local_shards: Vec<Mutex<BTreeMap<u64, HashMap<String, u32>>>>,
    /// Idempotent watermark per `(peer_id, epoch, key)` for applied peer counts.
    peer_seen: Mutex<PeerEpochMap>,
}

impl RateLimitState {
    pub fn new(cfg: RateLimitCfg) -> Self {
        Self::with_dims(cfg, ESTIMATOR_HASHES, ESTIMATOR_SLOTS)
    }

    fn with_dims(cfg: RateLimitCfg, hashes: usize, slots: usize) -> Self {
        let window_secs = cfg.window_secs.max(1);
        let epoch = now_unix_duration().as_secs() / window_secs;
        let local_shards = (0..EXPORT_SHARDS)
            .map(|_| Mutex::new(BTreeMap::new()))
            .collect();
        RateLimitState {
            cfg,
            hashes,
            slots,
            windows: ArcSwap::from_pointee(EpochPair::new(epoch, hashes, slots)),
            rotate_lock: Mutex::new(()),
            local_shards,
            peer_seen: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    fn with_initial_epoch(cfg: RateLimitCfg, epoch: u64) -> Self {
        let local_shards = (0..EXPORT_SHARDS)
            .map(|_| Mutex::new(BTreeMap::new()))
            .collect();
        RateLimitState {
            cfg,
            hashes: ESTIMATOR_HASHES,
            slots: ESTIMATOR_SLOTS,
            windows: ArcSwap::from_pointee(EpochPair::new(
                epoch,
                ESTIMATOR_HASHES,
                ESTIMATOR_SLOTS,
            )),
            rotate_lock: Mutex::new(()),
            local_shards,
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
        let cur_count = est_to_u32(pair.cur.est.incr(key.as_str(), 1));
        let prev_count = match &pair.prev {
            Some(p) if p.epoch + 1 == active_epoch => est_to_u32(p.est.get(key.as_str())),
            _ => 0,
        };

        self.record_local(active_epoch, &key);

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
    pub fn export_local_counts(&self, plugin_id: Id, max_keys: usize) -> Vec<RateLimitBucketExport> {
        let now_epoch = now_unix_duration().as_secs() / self.cfg.window_secs.max(1);
        self.export_local_counts_at(plugin_id, max_keys, now_epoch)
    }

    fn export_local_counts_at(
        &self,
        plugin_id: Id,
        max_keys: usize,
        now_epoch: u64,
    ) -> Vec<RateLimitBucketExport> {
        let pair = self.load_or_rotate(now_epoch);
        let cur_epoch = pair.cur.epoch;
        let min_epoch = cur_epoch.saturating_sub(1);

        if max_keys == 0 {
            return Vec::new();
        }

        let mut by_epoch: BTreeMap<u64, Vec<(String, u32)>> = BTreeMap::new();
        for shard in &self.local_shards {
            let Ok(mut map) = shard.lock() else {
                continue;
            };
            map.retain(|&e, _| e >= min_epoch);
            for (&epoch, keys) in map.iter() {
                if epoch == cur_epoch || epoch == min_epoch {
                    let entry = by_epoch.entry(epoch).or_default();
                    for (k, &v) in keys {
                        if v > 0 {
                            entry.push((k.clone(), v));
                        }
                    }
                }
            }
        }

        let window_secs = self.cfg.window_secs.max(1);
        let mut out = Vec::with_capacity(by_epoch.len());
        for (epoch, mut counts) in by_epoch {
            if counts.is_empty() {
                continue;
            }
            if counts.len() > max_keys {
                counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                counts.truncate(max_keys);
            }
            out.push(RateLimitBucketExport {
                plugin_id,
                window_secs,
                epoch,
                counts,
            });
        }
        out
    }

    /// Idempotently merge a peer's cumulative counts for `epoch`.
    ///
    /// Computes `delta = new_count.saturating_sub(prev_seen)` per
    /// `(peer_id, epoch, key)` and increments the matching epoch's `Estimator`
    /// (current, previous, or `cur_epoch + 1`). Epochs older than
    /// `cur_epoch - 1` or further ahead than `cur_epoch + 1` are ignored, and
    /// stale epochs are pruned from peer tracking.
    pub fn apply_peer_counts(&self, peer_id: &str, epoch: u64, counts: &[(String, u32)]) {
        let now_epoch = now_unix_duration().as_secs() / self.cfg.window_secs.max(1);
        self.apply_peer_counts_at(peer_id, epoch, counts, now_epoch);
    }

    fn apply_peer_counts_at(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
        now_epoch: u64,
    ) {
        let pair = self.load_or_rotate(now_epoch);
        let cur_epoch = pair.cur.epoch;
        let min_epoch = cur_epoch.saturating_sub(1);
        let max_epoch = cur_epoch.saturating_add(1);

        let est = if epoch < min_epoch || epoch > max_epoch {
            None
        } else {
            self.estimator_for_epoch(epoch, cur_epoch)
        };

        let Ok(mut seen) = self.peer_seen.lock() else {
            return;
        };

        // Prune stale epochs from every tracked peer and drop empty peer maps.
        seen.retain(|_, epochs| {
            epochs.retain(|&e, _| e >= min_epoch);
            !epochs.is_empty()
        });

        let Some(est) = est else {
            return;
        };

        if counts.is_empty() {
            return;
        }

        let epoch_map = seen
            .entry(peer_id.to_string())
            .or_default()
            .entry(epoch)
            .or_default();

        for (key, new_count) in counts {
            let entry = epoch_map.entry(key.clone()).or_insert(0);
            let delta = new_count.saturating_sub(*entry);
            if delta > 0 {
                *entry = *new_count;
                est.incr(key.as_str(), delta as isize);
            }
        }
    }

    /// Remove tracked rate-limit state for a departed or dead peer.
    pub fn prune_peer(&self, peer_id: &str) {
        if let Ok(mut seen) = self.peer_seen.lock() {
            seen.remove(peer_id);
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
                    _ => EpochSlot {
                        epoch: now_epoch,
                        est: Arc::new(Estimator::new(self.hashes, self.slots)),
                    },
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

    /// Resolve the `Estimator` for `epoch` within `[cur_epoch - 1, cur_epoch + 1]`.
    fn estimator_for_epoch(&self, epoch: u64, cur_epoch: u64) -> Option<Arc<Estimator>> {
        let pair = self.windows.load();
        if pair.cur.epoch == epoch {
            return Some(pair.cur.est.clone());
        }
        if let Some(p) = &pair.prev
            && p.epoch == epoch
        {
            return Some(p.est.clone());
        }
        if let Some(n) = &pair.next
            && n.epoch == epoch
        {
            return Some(n.est.clone());
        }
        drop(pair);

        let _guard = self.rotate_lock.lock().ok()?;
        let cur_pair = self.windows.load_full();
        if cur_pair.cur.epoch == epoch {
            return Some(cur_pair.cur.est.clone());
        }
        if let Some(p) = &cur_pair.prev
            && p.epoch == epoch
        {
            return Some(p.est.clone());
        }
        if let Some(n) = &cur_pair.next
            && n.epoch == epoch
        {
            return Some(n.est.clone());
        }

        let effective_cur = cur_pair.cur.epoch.max(cur_epoch);
        if epoch == effective_cur.saturating_sub(1) {
            let slot = EpochSlot {
                epoch,
                est: Arc::new(Estimator::new(self.hashes, self.slots)),
            };
            let est = slot.est.clone();
            self.windows.store(Arc::new(EpochPair {
                cur: cur_pair.cur.clone(),
                prev: Some(slot),
                next: cur_pair.next.clone(),
            }));
            Some(est)
        } else if epoch == effective_cur.saturating_add(1) {
            let slot = EpochSlot {
                epoch,
                est: Arc::new(Estimator::new(self.hashes, self.slots)),
            };
            let est = slot.est.clone();
            self.windows.store(Arc::new(EpochPair {
                cur: cur_pair.cur.clone(),
                prev: cur_pair.prev.clone(),
                next: Some(slot),
            }));
            Some(est)
        } else {
            None
        }
    }

    fn record_local(&self, epoch: u64, key: &str) {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let shard_idx = (hasher.finish() as usize) % EXPORT_SHARDS;
        if let Ok(mut shard) = self.local_shards[shard_idx].lock() {
            let min_epoch = epoch.saturating_sub(1);
            if shard.len() > 2 || shard.keys().next().is_some_and(|&e| e < min_epoch) {
                shard.retain(|&e, _| e >= min_epoch);
            }
            let map = shard.entry(epoch).or_default();
            if let Some(cnt) = map.get_mut(key) {
                *cnt = cnt.saturating_add(1);
            } else if map.len() < SHARD_MAX_EXPORT_KEYS {
                map.insert(key.to_string(), 1);
            }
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
    use std::thread;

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
            assert_eq!(rem, Some((3 - i - 1).to_string().as_str()));
            assert!(fx.resp_add.iter().any(|(k, _)| k == "ratelimit-limit"));
            assert!(fx.resp_add.iter().any(|(k, _)| k == "ratelimit-reset"));
        }
        let mut fx = Effects::default();
        match st.check(&inp, &mut fx) {
            Action::Respond(r) => {
                assert_eq!(r.status, 429);
                assert!(r.headers.iter().any(|(k, _)| k == "retry-after"));
                assert!(r.headers.iter().any(|(k, v)| k == "ratelimit-remaining" && v == "0"));
                assert_eq!(r.body, b"Raahi: rate limit exceeded\n");
            }
            _ => panic!("expected 429"),
        }
    }

    #[test]
    fn sliding_window_weights_previous_epoch() {
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 4,
                window_secs: 10,
                key: RateKey::Ip,
                headers: true,
            },
            100,
        );
        let headers = HeaderMap::new();
        let inp = input(&headers, "10.0.0.1");

        // Epoch 100: send 4 requests (limit reached).
        let t0 = Duration::from_secs(100 * 10 + 2);
        for _ in 0..4 {
            let mut fx = Effects::default();
            assert!(matches!(st.check_at(&inp, &mut fx, t0), Action::Continue));
        }

        // Epoch 101 at 25% elapsed (prev_weight = 0.75 -> floor(4 * 0.75) = 3).
        let t1 = Duration::from_millis(101 * 10_000 + 2_500);
        let mut fx = Effects::default();
        assert!(matches!(st.check_at(&inp, &mut fx, t1), Action::Continue));
        let rem = fx
            .resp_add
            .iter()
            .find(|(k, _)| k == "ratelimit-remaining")
            .unwrap()
            .1
            .clone();
        assert_eq!(rem, "0"); // 3 + 1 == 4 -> remaining 0

        // Next request in same instant exceeds limit (3 + 2 == 5 > 4).
        let mut fx = Effects::default();
        assert!(matches!(st.check_at(&inp, &mut fx, t1), Action::Respond(r) if r.status == 429));

        // Epoch 101 at 75% elapsed (prev_weight = 0.25 -> floor(4 * 0.25) = 1).
        // With 2 already in epoch 101 + 1 new = 3, weighted_prev(1) + 3 = 4 -> allowed.
        let t2 = Duration::from_millis(101 * 10_000 + 7_500);
        let mut fx = Effects::default();
        assert!(matches!(st.check_at(&inp, &mut fx, t2), Action::Continue));

        // Epoch 103 (gap >= 2 windows): previous epoch discarded, full limit available.
        let t3 = Duration::from_secs(103 * 10 + 1);
        for _ in 0..4 {
            let mut fx = Effects::default();
            assert!(matches!(st.check_at(&inp, &mut fx, t3), Action::Continue));
        }
    }

    #[test]
    fn multithreaded_concurrency_and_rotation() {
        let st = Arc::new(RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 1000,
                window_secs: 10,
                key: RateKey::Ip,
                headers: false,
            },
            200,
        ));
        let threads = 8;
        let per_thread = 100;
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let st = st.clone();
                thread::spawn(move || {
                    let headers = HeaderMap::new();
                    let inp = input(&headers, "192.0.2.1");
                    let mut allowed = 0u32;
                    for i in 0..per_thread {
                        let mut fx = Effects::default();
                        // All threads hit epoch 200 and cross into 201 together.
                        let ts = if i < per_thread / 2 {
                            Duration::from_secs(200 * 10 + 9)
                        } else {
                            Duration::from_secs(201 * 10)
                        };
                        if matches!(st.check_at(&inp, &mut fx, ts), Action::Continue) {
                            allowed += 1;
                        }
                        if tid == 0 && i == per_thread / 2 {
                            st.apply_peer_counts_at(
                                "peer-b",
                                201,
                                &[("192.0.2.1".into(), 10)],
                                201,
                            );
                        }
                    }
                    allowed
                })
            })
            .collect();

        let total_allowed: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total_allowed, (threads * per_thread) as u32);

        // Verify local export only counts local increments (no peer count echo).
        let exported = st.export_local_counts_at(42, 100, 201);
        let sum_local: u32 = exported
            .iter()
            .flat_map(|e| e.counts.iter().map(|(_, c)| *c))
            .sum();
        assert_eq!(sum_local, (threads * per_thread) as u32);
    }

    #[test]
    fn peer_sync_is_idempotent_and_ignores_stale_epochs() {
        let cfg = RateLimitCfg {
            limit: 5,
            window_secs: 60,
            key: RateKey::Ip,
            headers: true,
        };
        let epoch = 500u64;
        let node_a = RateLimitState::with_initial_epoch(cfg.clone(), epoch);
        let node_b = RateLimitState::with_initial_epoch(cfg, epoch);

        let headers = HeaderMap::new();
        let inp = input(&headers, "203.0.113.5");
        let t = Duration::from_secs(epoch * 60 + 5);

        // Node A serves 3 local requests.
        for _ in 0..3 {
            let mut fx = Effects::default();
            assert!(matches!(node_a.check_at(&inp, &mut fx, t), Action::Continue));
        }
        // Node B serves 1 local request.
        {
            let mut fx = Effects::default();
            assert!(matches!(node_b.check_at(&inp, &mut fx, t), Action::Continue));
        }

        // Export from A and apply twice to B — must NOT double count.
        let exp1 = node_a.export_local_counts_at(7, 100, epoch);
        assert_eq!(exp1.len(), 1);
        assert_eq!(exp1[0].plugin_id, 7);
        assert_eq!(exp1[0].epoch, epoch);
        assert_eq!(exp1[0].counts, vec![("203.0.113.5".into(), 3)]);

        node_b.apply_peer_counts_at("node-a", exp1[0].epoch, &exp1[0].counts, epoch);
        node_b.apply_peer_counts_at("node-a", exp1[0].epoch, &exp1[0].counts, epoch);

        // Node B should now be at 1 (local) + 3 (from A) = 4. Next request hits 5 (allowed).
        let mut fx = Effects::default();
        assert!(matches!(node_b.check_at(&inp, &mut fx, t), Action::Continue));
        let rem = fx
            .resp_add
            .iter()
            .find(|(k, _)| k == "ratelimit-remaining")
            .unwrap()
            .1
            .clone();
        assert_eq!(rem, "0");

        // Node A serves 1 more (total 4). Incremental delta (+1) pushes B over limit.
        let mut fx = Effects::default();
        assert!(matches!(node_a.check_at(&inp, &mut fx, t), Action::Continue));
        let exp2 = node_a.export_local_counts_at(7, 100, epoch);
        assert_eq!(exp2[0].counts, vec![("203.0.113.5".into(), 4)]);
        node_b.apply_peer_counts_at("node-a", exp2[0].epoch, &exp2[0].counts, epoch);

        // Next request on B: 5 (local+prev delta) + 1 (new delta) + 1 = 7 > 5 -> 429.
        let mut fx = Effects::default();
        assert!(matches!(node_b.check_at(&inp, &mut fx, t), Action::Respond(r) if r.status == 429));

        // Stale epoch (cur_epoch - 2) and far-future epoch (cur_epoch + 2) are ignored.
        node_b.apply_peer_counts_at(
            "node-a",
            epoch - 2,
            &[("198.51.100.1".into(), 99)],
            epoch,
        );
        node_b.apply_peer_counts_at(
            "node-a",
            epoch + 2,
            &[("198.51.100.2".into(), 99)],
            epoch,
        );
        let inp_clean = input(&headers, "198.51.100.1");
        let mut fx = Effects::default();
        assert!(matches!(node_b.check_at(&inp_clean, &mut fx, t), Action::Continue));

        // Pruning a peer clears its tracked watermarks.
        node_b.prune_peer("node-a");
        assert!(!node_b.peer_seen.lock().unwrap().contains_key("node-a"));

        // Slightly-ahead epoch (cur_epoch + 1) is buffered and promoted on rollover.
        node_b.apply_peer_counts_at(
            "node-c",
            epoch + 1,
            &[("198.51.100.9".into(), 5)],
            epoch,
        );
        let t_next = Duration::from_secs((epoch + 1) * 60 + 5);
        let inp_next = input(&headers, "198.51.100.9");
        let mut fx = Effects::default();
        assert!(matches!(
            node_b.check_at(&inp_next, &mut fx, t_next),
            Action::Respond(r) if r.status == 429
        ));
    }

    #[test]
    fn export_respects_max_keys_sorted_descending() {
        let epoch = 700u64;
        let st = RateLimitState::with_initial_epoch(
            RateLimitCfg {
                limit: 100,
                window_secs: 60,
                key: RateKey::Ip,
                headers: false,
            },
            epoch,
        );
        let headers = HeaderMap::new();
        let t = Duration::from_secs(epoch * 60 + 1);

        for (ip, n) in [("10.0.0.1", 1), ("10.0.0.2", 5), ("10.0.0.3", 3)] {
            let inp = input(&headers, ip);
            for _ in 0..n {
                let mut fx = Effects::default();
                let _ = st.check_at(&inp, &mut fx, t);
            }
        }

        let exp = st.export_local_counts_at(9, 2, epoch);
        assert_eq!(exp.len(), 1);
        assert_eq!(
            exp[0].counts,
            vec![("10.0.0.2".into(), 5), ("10.0.0.3".into(), 3)]
        );
    }
}
