//! In-memory traffic metrics and a bounded recent-request log. Lives on the proxy
//! (stable across config reloads), read by the admin API for the dashboard and live
//! tail. A broadcast channel streams each request to SSE subscribers.
//!
//! Includes a lock-free 64-bucket log-scale microsecond [`LatencyHistogram`] and
//! merge helpers ([`MetricsSnapshot::merge`], [`merge_recent`]) so multi-node
//! cluster metrics aggregate cleanly without losing percentile accuracy.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use raahi_core::Id;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

const RECENT_CAP: usize = 500;

/// Number of buckets in the fixed log-scale latency histogram.
pub const HIST_BUCKETS: usize = 64;

/// Strictly increasing upper bounds (exclusive, in microseconds) for buckets
/// `0..63`, spaced by ~1.25x from 64 us up to 65.25 s. Bucket 63 holds `>= 65.25 s`.
const HIST_BOUNDS_US: [u64; HIST_BUCKETS - 1] = [
    64, 80, 100, 125, 156, 195, 244, 305, 381, 477, 596, 745, 931, 1164, 1455, 1819, 2274, 2842,
    3553, 4441, 5551, 6939, 8674, 10842, 13553, 16941, 21176, 26470, 33087, 41359, 51699, 64623,
    80779, 100974, 126218, 157772, 197215, 246519, 308149, 385186, 481482, 601853, 752316, 940395,
    1175494, 1469368, 1836710, 2295887, 2869859, 3587324, 4484155, 5605194, 7006492, 8758115,
    10947644, 13684555, 17105694, 21382118, 26727647, 33409559, 41761949, 52202436, 65253045,
];

/// Lock-free fixed 64-bucket log-scale microsecond latency histogram.
pub struct LatencyHistogram {
    buckets: [AtomicU64; HIST_BUCKETS],
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        LatencyHistogram {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    pub fn bucket_for_us(us: u64) -> usize {
        HIST_BOUNDS_US.partition_point(|&bound| us >= bound)
    }

    /// Record one sample latency in microseconds.
    #[inline]
    pub fn record_us(&self, us: u64) {
        let idx = Self::bucket_for_us(us);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot the 64 bucket counts into a plain vector.
    pub fn snapshot(&self) -> Vec<u64> {
        self.buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect()
    }

    /// Compute a percentile (`p` in `0.0..=1.0`) in milliseconds from raw bucket
    /// counts, linearly interpolating within the matched bucket.
    pub fn percentile_ms(buckets: &[u64], p: f64) -> f64 {
        let total: u64 = buckets.iter().copied().sum();
        if total == 0 {
            return 0.0;
        }
        let target = (total.saturating_sub(1) as f64) * p.clamp(0.0, 1.0);
        let mut cumulative = 0u64;
        for (i, &count) in buckets.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let next_cum = cumulative + count;
            if (next_cum as f64) > target {
                let (lo, hi) = bucket_range_us(i);
                let frac = if count <= 1 {
                    0.5
                } else {
                    ((target - cumulative as f64) / count as f64).clamp(0.0, 1.0)
                };
                let us = lo as f64 + (hi - lo) as f64 * frac;
                return (us.round()) / 1000.0;
            }
            cumulative = next_cum;
        }
        let last_nonempty = buckets.iter().rposition(|&c| c > 0).unwrap_or(0);
        let (lo, hi) = bucket_range_us(last_nonempty);
        ((lo + hi) as f64 / 2.0).round() / 1000.0
    }
}

fn bucket_range_us(idx: usize) -> (u64, u64) {
    let lo = if idx == 0 {
        0
    } else {
        HIST_BOUNDS_US[idx.min(HIST_BOUNDS_US.len()) - 1]
    };
    let hi = if idx < HIST_BOUNDS_US.len() {
        HIST_BOUNDS_US[idx]
    } else {
        // Overflow bucket: project one ~1.25x step above the top bound.
        lo.saturating_add(lo / 4)
    };
    (lo, hi)
}

/// One completed request, as surfaced to the dashboard / live tail.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestRecord {
    pub ts_ms: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    /// Fractional milliseconds (microsecond precision).
    pub latency_ms: f64,
    pub route_id: Option<Id>,
    pub service_id: Option<Id>,
    pub upstream: Option<String>,
    pub consumer: Option<String>,
}

/// Aggregate counters snapshot returned by `/api/v1/metrics`.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct MetricsSnapshot {
    pub total: u64,
    pub class_2xx: u64,
    pub class_3xx: u64,
    pub class_4xx: u64,
    pub class_5xx: u64,
    pub no_route: u64,
    pub avg_latency_ms: f64,
    /// Percentiles estimated from the 64-bucket log-scale latency histogram.
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub p99_latency_ms: f64,
    pub top_routes: Vec<RouteHit>,
    pub top_consumers: Vec<ConsumerHit>,
    /// Exact total latency sum in microseconds (used for weighted cluster averages).
    /// `Option` distinguishes legacy snapshots without this field from a genuine 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_sum_us: Option<u64>,
    /// Mergeable 64-bucket log-scale microsecond histogram counts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub latency_buckets: Vec<u64>,
}

/// Internal per-node metrics representation exchanged on `/internal/cluster/metrics`.
/// Carries complete per-route and per-consumer maps so cluster-wide top-5 rankings
/// are computed after full aggregation (preventing local-truncation loss).
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct InternalMetricsSnapshot {
    #[serde(flatten)]
    pub snapshot: MetricsSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_routes: Vec<RouteHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_consumers: Vec<ConsumerHit>,
}

impl MetricsSnapshot {
    /// Merge full internal snapshots from multiple nodes into one cluster-wide
    /// `MetricsSnapshot`, computing top-5 routes/consumers after merging all nodes.
    pub fn merge_internal(snapshots: &[InternalMetricsSnapshot]) -> MetricsSnapshot {
        let mut total = 0u64;
        let mut class_2xx = 0u64;
        let mut class_3xx = 0u64;
        let mut class_4xx = 0u64;
        let mut class_5xx = 0u64;
        let mut no_route = 0u64;
        let mut latency_sum_us = 0u64;
        let mut hist = vec![0u64; HIST_BUCKETS];
        let mut has_hist = false;

        let mut routes: HashMap<Id, (u64, u64, f64)> = HashMap::new();
        let mut consumers: HashMap<String, u64> = HashMap::new();

        for item in snapshots {
            let s = &item.snapshot;
            total = total.saturating_add(s.total);
            class_2xx = class_2xx.saturating_add(s.class_2xx);
            class_3xx = class_3xx.saturating_add(s.class_3xx);
            class_4xx = class_4xx.saturating_add(s.class_4xx);
            class_5xx = class_5xx.saturating_add(s.class_5xx);
            no_route = no_route.saturating_add(s.no_route);
            let sum_us = s.latency_sum_us.unwrap_or_else(|| {
                (s.avg_latency_ms.max(0.0) * 1000.0 * s.total as f64).round() as u64
            });
            latency_sum_us = latency_sum_us.saturating_add(sum_us);

            for (i, &c) in s.latency_buckets.iter().take(HIST_BUCKETS).enumerate() {
                if c > 0 {
                    hist[i] = hist[i].saturating_add(c);
                    has_hist = true;
                }
            }

            let route_slice = if !item.all_routes.is_empty() {
                &item.all_routes
            } else {
                &s.top_routes
            };
            for r in route_slice {
                let entry = routes.entry(r.route_id).or_insert((0, 0, 0.0));
                entry.0 = entry.0.saturating_add(r.count);
                entry.1 = entry.1.saturating_add(r.errors);
                entry.2 += r.avg_latency_ms * 1000.0 * r.count as f64;
            }

            let consumer_slice = if !item.all_consumers.is_empty() {
                &item.all_consumers
            } else {
                &s.top_consumers
            };
            for c in consumer_slice {
                *consumers.entry(c.consumer.clone()).or_insert(0) = consumers
                    .get(&c.consumer)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(c.count);
            }
        }

        let avg_latency_ms = if total > 0 {
            latency_sum_us as f64 / 1000.0 / total as f64
        } else {
            0.0
        };

        let (p50_latency_ms, p95_latency_ms, p99_latency_ms, latency_buckets) = if has_hist {
            (
                LatencyHistogram::percentile_ms(&hist, 0.50),
                LatencyHistogram::percentile_ms(&hist, 0.95),
                LatencyHistogram::percentile_ms(&hist, 0.99),
                hist,
            )
        } else {
            (0.0, 0.0, 0.0, Vec::new())
        };

        let mut top_routes: Vec<RouteHit> = routes
            .into_iter()
            .map(|(route_id, (count, errors, sum_us))| RouteHit {
                route_id,
                count,
                errors,
                avg_latency_ms: if count > 0 {
                    sum_us / 1000.0 / count as f64
                } else {
                    0.0
                },
            })
            .collect();
        top_routes.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.route_id.cmp(&b.route_id))
        });
        top_routes.truncate(5);

        let mut top_consumers: Vec<ConsumerHit> = consumers
            .into_iter()
            .map(|(consumer, count)| ConsumerHit { consumer, count })
            .collect();
        top_consumers.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.consumer.cmp(&b.consumer))
        });
        top_consumers.truncate(5);

        MetricsSnapshot {
            total,
            class_2xx,
            class_3xx,
            class_4xx,
            class_5xx,
            no_route,
            avg_latency_ms,
            p50_latency_ms,
            p95_latency_ms,
            p99_latency_ms,
            top_routes,
            top_consumers,
            latency_sum_us: Some(latency_sum_us),
            latency_buckets,
        }
    }

    /// Merge public snapshots from multiple nodes into one cluster-wide snapshot.
    pub fn merge(snapshots: &[MetricsSnapshot]) -> MetricsSnapshot {
        let wrapped: Vec<InternalMetricsSnapshot> = snapshots
            .iter()
            .cloned()
            .map(|snapshot| InternalMetricsSnapshot {
                snapshot,
                all_routes: Vec::new(),
                all_consumers: Vec::new(),
            })
            .collect();
        Self::merge_internal(&wrapped)
    }
}

/// Merge recent-request logs from multiple nodes, newest first, truncated to `limit`.
pub fn merge_recent(lists: &[Vec<RequestRecord>], limit: usize) -> Vec<RequestRecord> {
    let total: usize = lists.iter().map(Vec::len).sum();
    let mut all = Vec::with_capacity(total);
    for list in lists {
        all.extend(list.iter().cloned());
    }
    all.sort_by_key(|r| std::cmp::Reverse(r.ts_ms));
    all.truncate(limit);
    all
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteHit {
    pub route_id: Id,
    pub count: u64,
    /// 4xx + 5xx responses on this route.
    pub errors: u64,
    pub avg_latency_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsumerHit {
    pub consumer: String,
    pub count: u64,
}

#[derive(Default)]
struct RouteStats {
    count: u64,
    errors: u64,
    latency_sum_us: u64,
}

/// Number of independently locked shards. Sixteen worker threads round-robining
/// over 16 shards makes lock collisions rare; the shard count is a fixed power of
/// two so the modulo is a mask.
const SHARDS: usize = 16;

/// The mutable per-request state, sharded to avoid a global lock on the hot path.
/// Each shard holds a slice of the recent-request ring plus partial hit counters;
/// readers merge all shards.
#[derive(Default)]
struct Shard {
    recent: VecDeque<RequestRecord>,
    route_hits: HashMap<Id, RouteStats>,
    consumer_hits: HashMap<String, u64>,
}

pub struct Metrics {
    total: AtomicU64,
    class_2xx: AtomicU64,
    class_3xx: AtomicU64,
    class_4xx: AtomicU64,
    class_5xx: AtomicU64,
    no_route: AtomicU64,
    latency_sum_us: AtomicU64,
    histogram: LatencyHistogram,
    shards: Vec<Mutex<Shard>>,
    /// Round-robin cursor spreading writers across shards.
    cursor: AtomicU64,
    tx: broadcast::Sender<RequestRecord>,
}

impl Default for Metrics {
    fn default() -> Self {
        let (tx, _rx) = broadcast::channel(256);
        Metrics {
            total: AtomicU64::new(0),
            class_2xx: AtomicU64::new(0),
            class_3xx: AtomicU64::new(0),
            class_4xx: AtomicU64::new(0),
            class_5xx: AtomicU64::new(0),
            no_route: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            histogram: LatencyHistogram::new(),
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            cursor: AtomicU64::new(0),
            tx,
        }
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe to the live request stream (for SSE).
    pub fn subscribe(&self) -> broadcast::Receiver<RequestRecord> {
        self.tx.subscribe()
    }

    /// Record a completed request: bump counters, update histogram & one shard, broadcast.
    /// One shard lock and zero clones on the hot path (the record is cloned only
    /// when an SSE subscriber is actually listening).
    pub fn record(&self, rec: RequestRecord) {
        let latency_us = (rec.latency_ms.max(0.0) * 1000.0) as u64;
        self.total.fetch_add(1, Ordering::Relaxed);
        match rec.status / 100 {
            2 => &self.class_2xx,
            3 => &self.class_3xx,
            4 => &self.class_4xx,
            _ => &self.class_5xx,
        }
        .fetch_add(1, Ordering::Relaxed);
        if rec.route_id.is_none() {
            self.no_route.fetch_add(1, Ordering::Relaxed);
        }
        self.latency_sum_us.fetch_add(latency_us, Ordering::Relaxed);
        self.histogram.record_us(latency_us);

        if self.tx.receiver_count() > 0 {
            // Lagging/closed subscribers are fine to drop.
            let _ = self.tx.send(rec.clone());
        }

        let i = self.cursor.fetch_add(1, Ordering::Relaxed) as usize % SHARDS;
        if let Ok(mut shard) = self.shards[i].lock() {
            if let Some(rid) = rec.route_id {
                let s = shard.route_hits.entry(rid).or_default();
                s.count += 1;
                if rec.status >= 400 {
                    s.errors += 1;
                }
                s.latency_sum_us += latency_us;
            }
            if let Some(consumer) = &rec.consumer {
                if let Some(n) = shard.consumer_hits.get_mut(consumer.as_str()) {
                    *n += 1;
                } else {
                    shard.consumer_hits.insert(consumer.clone(), 1);
                }
            }
            if shard.recent.len() >= RECENT_CAP.div_ceil(SHARDS) {
                shard.recent.pop_back();
            }
            shard.recent.push_front(rec);
        }
    }

    /// Most recent requests across all shards, newest first.
    pub fn recent(&self, limit: usize) -> Vec<RequestRecord> {
        let mut all: Vec<RequestRecord> = Vec::with_capacity(limit.min(RECENT_CAP) * 2);
        for shard in &self.shards {
            if let Ok(s) = shard.lock() {
                all.extend(s.recent.iter().cloned());
            }
        }
        all.sort_by_key(|b| std::cmp::Reverse(b.ts_ms));
        all.truncate(limit);
        all
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        self.internal_snapshot().snapshot
    }

    /// Full per-node metrics snapshot including untruncated route/consumer maps
    /// for accurate cluster-wide scatter-gather aggregation.
    pub fn internal_snapshot(&self) -> InternalMetricsSnapshot {
        let total = self.total.load(Ordering::Relaxed);
        let latency_sum_us = self.latency_sum_us.load(Ordering::Relaxed);
        let avg = if total > 0 {
            latency_sum_us as f64 / 1000.0 / total as f64
        } else {
            0.0
        };

        let hist = self.histogram.snapshot();
        let has_hist = hist.iter().any(|&c| c > 0);
        let (p50, p95, p99, latency_buckets) = if has_hist {
            (
                LatencyHistogram::percentile_ms(&hist, 0.50),
                LatencyHistogram::percentile_ms(&hist, 0.95),
                LatencyHistogram::percentile_ms(&hist, 0.99),
                hist,
            )
        } else {
            (0.0, 0.0, 0.0, Vec::new())
        };

        // Merge every shard's partial per-route / per-consumer counters.
        let mut routes: HashMap<Id, RouteStats> = HashMap::new();
        let mut consumers: HashMap<String, u64> = HashMap::new();
        for shard in &self.shards {
            let Ok(s) = shard.lock() else { continue };
            for (&rid, st) in &s.route_hits {
                let agg = routes.entry(rid).or_default();
                agg.count += st.count;
                agg.errors += st.errors;
                agg.latency_sum_us += st.latency_sum_us;
            }
            for (c, &n) in &s.consumer_hits {
                *consumers.entry(c.clone()).or_insert(0) += n;
            }
        }

        let mut all_routes: Vec<RouteHit> = routes
            .iter()
            .map(|(&route_id, s)| RouteHit {
                route_id,
                count: s.count,
                errors: s.errors,
                avg_latency_ms: if s.count > 0 {
                    s.latency_sum_us as f64 / 1000.0 / s.count as f64
                } else {
                    0.0
                },
            })
            .collect();
        all_routes.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.route_id.cmp(&b.route_id))
        });
        let top_routes = all_routes.iter().take(5).cloned().collect();

        let mut all_consumers: Vec<ConsumerHit> = consumers
            .into_iter()
            .map(|(consumer, count)| ConsumerHit { consumer, count })
            .collect();
        all_consumers.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.consumer.cmp(&b.consumer))
        });
        let top_consumers = all_consumers.iter().take(5).cloned().collect();

        let snapshot = MetricsSnapshot {
            total,
            class_2xx: self.class_2xx.load(Ordering::Relaxed),
            class_3xx: self.class_3xx.load(Ordering::Relaxed),
            class_4xx: self.class_4xx.load(Ordering::Relaxed),
            class_5xx: self.class_5xx.load(Ordering::Relaxed),
            no_route: self.no_route.load(Ordering::Relaxed),
            avg_latency_ms: avg,
            p50_latency_ms: p50,
            p95_latency_ms: p95,
            p99_latency_ms: p99,
            top_routes,
            top_consumers,
            latency_sum_us: Some(latency_sum_us),
            latency_buckets,
        };

        InternalMetricsSnapshot {
            snapshot,
            all_routes,
            all_consumers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(
        ts_ms: u64,
        status: u16,
        latency_ms: f64,
        route_id: Option<Id>,
        consumer: Option<&str>,
    ) -> RequestRecord {
        RequestRecord {
            ts_ms,
            method: "GET".into(),
            host: "example.test".into(),
            path: "/".into(),
            status,
            latency_ms,
            route_id,
            service_id: Some(1),
            upstream: Some("127.0.0.1:8080".into()),
            consumer: consumer.map(str::to_string),
        }
    }

    fn assert_close(actual: f64, expected: f64, rel_tol: f64) {
        let diff = (actual - expected).abs();
        let allowed = expected * rel_tol;
        assert!(
            diff <= allowed,
            "expected {actual} to be within {}% of {expected} (diff={diff})",
            rel_tol * 100.0
        );
    }

    #[test]
    fn histogram_covers_zero_to_over_60s_and_estimates_percentiles() {
        let hist = LatencyHistogram::new();
        assert_eq!(LatencyHistogram::bucket_for_us(0), 0);
        assert_eq!(LatencyHistogram::bucket_for_us(63), 0);
        assert_eq!(LatencyHistogram::bucket_for_us(64), 1);
        assert_eq!(
            LatencyHistogram::bucket_for_us(70_000_000),
            HIST_BUCKETS - 1
        );

        // 1000 samples: 1ms..=1000ms uniform.
        for ms in 1..=1000u64 {
            hist.record_us(ms * 1000);
        }
        let buckets = hist.snapshot();
        assert_eq!(buckets.len(), HIST_BUCKETS);
        assert_eq!(buckets.iter().sum::<u64>(), 1000);

        let p50 = LatencyHistogram::percentile_ms(&buckets, 0.50);
        let p95 = LatencyHistogram::percentile_ms(&buckets, 0.95);
        let p99 = LatencyHistogram::percentile_ms(&buckets, 0.99);
        assert_close(p50, 500.0, 0.15);
        assert_close(p95, 950.0, 0.15);
        assert_close(p99, 990.0, 0.15);
    }

    #[test]
    fn snapshot_merge_and_serde_roundtrip() {
        let m1 = Metrics::new();
        let m2 = Metrics::new();

        for i in 0..50 {
            m1.record(req(1000 + i, 200, 10.0, Some(1), Some("alice")));
        }
        for i in 0..50 {
            m2.record(req(2000 + i, 200, 20.0, Some(1), Some("alice")));
        }
        for i in 0..10 {
            m2.record(req(3000 + i, 500, 200.0, Some(2), Some("bob")));
        }
        m2.record(req(3500, 404, 1.0, None, None));

        let s1 = m1.snapshot();
        let s2 = m2.snapshot();

        // Roundtrip through JSON to verify Serialize + Deserialize.
        let s1_rt: MetricsSnapshot =
            serde_json::from_str(&serde_json::to_string(&s1).unwrap()).unwrap();
        let s2_rt: MetricsSnapshot =
            serde_json::from_str(&serde_json::to_string(&s2).unwrap()).unwrap();

        let merged = MetricsSnapshot::merge(&[s1_rt, s2_rt]);
        assert_eq!(merged.total, 111);
        assert_eq!(merged.class_2xx, 100);
        assert_eq!(merged.class_4xx, 1);
        assert_eq!(merged.class_5xx, 10);
        assert_eq!(merged.no_route, 1);
        assert_eq!(
            merged.latency_sum_us,
            Some((50 * 10 + 50 * 20 + 10 * 200 + 1) * 1000)
        );
        let expected_avg = merged.latency_sum_us.unwrap() as f64 / 1000.0 / 111.0;
        assert!((merged.avg_latency_ms - expected_avg).abs() < 1e-6);

        assert_close(merged.p50_latency_ms, 20.0, 0.25);
        assert_close(merged.p95_latency_ms, 200.0, 0.25);
        assert_close(merged.p99_latency_ms, 200.0, 0.25);

        assert_eq!(merged.top_routes[0].route_id, 1);
        assert_eq!(merged.top_routes[0].count, 100);
        assert_eq!(merged.top_routes[0].errors, 0);
        assert!((merged.top_routes[0].avg_latency_ms - 15.0).abs() < 1e-6);
        assert_eq!(merged.top_routes[1].route_id, 2);
        assert_eq!(merged.top_routes[1].errors, 10);

        assert_eq!(merged.top_consumers[0].consumer, "alice");
        assert_eq!(merged.top_consumers[0].count, 100);
        assert_eq!(merged.top_consumers[1].consumer, "bob");
        assert_eq!(merged.top_consumers[1].count, 10);
    }

    #[test]
    fn merge_recent_orders_newest_first_and_truncates() {
        let a = vec![
            req(10, 200, 1.0, Some(1), None),
            req(30, 200, 1.0, Some(1), None),
        ];
        let b = vec![
            req(20, 200, 1.0, Some(2), None),
            req(40, 200, 1.0, Some(2), None),
        ];
        let merged = merge_recent(&[a, b], 3);
        let ts: Vec<u64> = merged.iter().map(|r| r.ts_ms).collect();
        assert_eq!(ts, vec![40, 30, 20]);
    }

    #[test]
    fn merge_internal_preserves_cluster_top_route_ranked_sixth_locally() {
        // Regression test for R1-24: route 99 ranks 6th locally on both nodes (99 hits each),
        // while 5 unique routes have 100 hits on each node; cluster-wide route 99 has 198 hits
        // and MUST rank #1!
        let m1 = Metrics::new();
        let m2 = Metrics::new();
        for rid in 1..=5 {
            for _ in 0..100 {
                m1.record(req(1000, 200, 5.0, Some(rid), Some(&format!("c{rid}"))));
            }
        }
        for rid in 6..=10 {
            for _ in 0..100 {
                m2.record(req(1000, 200, 5.0, Some(rid), Some(&format!("c{rid}"))));
            }
        }
        for _ in 0..99 {
            m1.record(req(1000, 200, 10.0, Some(99), Some("shared")));
            m2.record(req(1000, 200, 20.0, Some(99), Some("shared")));
        }

        let merged =
            MetricsSnapshot::merge_internal(&[m1.internal_snapshot(), m2.internal_snapshot()]);
        assert_eq!(merged.top_routes[0].route_id, 99);
        assert_eq!(merged.top_routes[0].count, 198);
        assert!((merged.top_routes[0].avg_latency_ms - 15.0).abs() < 1e-6);
        assert_eq!(merged.top_consumers[0].consumer, "shared");
        assert_eq!(merged.top_consumers[0].count, 198);
    }

    #[test]
    fn merge_reconstructs_legacy_missing_latency_sum_us() {
        // Regression test for R1-25: legacy snapshot lacking `latency_sum_us` must
        // reconstruct sum from `avg_latency_ms * total` instead of contributing 0.
        let legacy: MetricsSnapshot = serde_json::from_str(
            r#"{
                "total": 100,
                "class_2xx": 100,
                "class_3xx": 0,
                "class_4xx": 0,
                "class_5xx": 0,
                "no_route": 0,
                "avg_latency_ms": 10.0,
                "p50_latency_ms": 10.0,
                "p95_latency_ms": 10.0,
                "p99_latency_ms": 10.0,
                "top_routes": [],
                "top_consumers": []
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.latency_sum_us, None);

        let modern = MetricsSnapshot {
            total: 100,
            class_2xx: 100,
            avg_latency_ms: 20.0,
            latency_sum_us: Some(2_000_000),
            ..Default::default()
        };
        let merged = MetricsSnapshot::merge(&[legacy, modern]);
        assert!((merged.avg_latency_ms - 15.0).abs() < 1e-6);
    }
}
