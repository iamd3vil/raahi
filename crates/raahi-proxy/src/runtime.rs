//! Runtime view of the config: per-service load balancers with health flags, built
//! from an immutable [`ProxyConfig`] and swapped atomically via [`ConfigHandle`].

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwap;
use raahi_core::{Id, LbAlgorithm, Plugin, ProxyConfig, Service};

use crate::plugins::{PluginSet, RateLimitBucketExport, type_priority};

/// A selectable backend with a shared, live-updated health flag.
pub struct BackendRt {
    pub target_id: Id,
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub priority: u16,
    pub healthy: Arc<AtomicBool>,
    pub addresses: Arc<RwLock<Addresses>>,
}

#[derive(Default)]
pub struct Addresses {
    pub addrs: Vec<SocketAddr>,
    pub active: usize,
}

impl Addresses {
    pub fn active_addr(&self) -> Option<SocketAddr> {
        self.addrs
            .get(self.active)
            .or_else(|| self.addrs.first())
            .copied()
    }

    pub fn refresh(&mut self, addrs: Vec<SocketAddr>) {
        let previous = self.active_addr();
        self.active = previous
            .and_then(|a| addrs.iter().position(|b| *b == a))
            .unwrap_or(0);
        self.addrs = addrs;
    }
}

impl BackendRt {
    pub fn active_addr(&self) -> Option<SocketAddr> {
        self.addresses.read().unwrap().active_addr()
    }

    /// Display/connect string: the active resolved address, falling back to the
    /// configured `host:port` when resolution failed.
    pub fn addr_string(&self) -> String {
        self.active_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{}:{}", self.host, self.port))
    }
}

/// Runtime state for one service: its settings, backends, and a round-robin cursor.
pub struct ServiceRuntime {
    pub service: Service,
    pub backends: Vec<BackendRt>,
    cursor: AtomicUsize,
}

impl ServiceRuntime {
    /// Pick a backend honoring priority and the service's LB algorithm. The lowest
    /// priority tier containing a healthy backend wins. If every backend is
    /// unhealthy, return none rather than sending traffic to an endpoint that the
    /// health checker has ejected.
    pub fn select(&self, client_key: &[u8]) -> Option<&BackendRt> {
        let healthy: Vec<&BackendRt> = self
            .backends
            .iter()
            .filter(|b| b.healthy.load(Ordering::Relaxed))
            .collect();
        let available = healthy;
        let priority = available.iter().map(|backend| backend.priority).min()?;
        let pool: Vec<&BackendRt> = available
            .into_iter()
            .filter(|backend| backend.priority == priority)
            .collect();
        if pool.is_empty() {
            return None;
        }

        match self.service.lb_algorithm {
            LbAlgorithm::RoundRobin => {
                let i = self.cursor.fetch_add(1, Ordering::Relaxed);
                Some(pool[i % pool.len()])
            }
            LbAlgorithm::Random => {
                // Counter-derived pseudo-random index (no rng dependency).
                let i = self.cursor.fetch_add(1, Ordering::Relaxed);
                let scrambled = i.wrapping_mul(2_654_435_761);
                Some(pool[scrambled % pool.len()])
            }
            LbAlgorithm::Weighted => {
                let total: u64 = pool.iter().map(|b| b.weight.max(1) as u64).sum();
                let pos = (self.cursor.fetch_add(1, Ordering::Relaxed) as u64) % total;
                let mut acc = 0u64;
                for b in &pool {
                    acc += b.weight.max(1) as u64;
                    if pos < acc {
                        return Some(b);
                    }
                }
                pool.last().copied()
            }
            LbAlgorithm::Consistent => {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                client_key.hash(&mut h);
                Some(pool[(h.finish() as usize) % pool.len()])
            }
        }
    }
}

/// The full runtime config snapshot. Swapped wholesale on config change.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

pub struct RuntimeConfig {
    pub generation: u64,
    pub data: Arc<ProxyConfig>,
    pub services: HashMap<Id, Arc<ServiceRuntime>>,
    /// Stateful plugin instances keyed by plugin id (rate-limit counters, etc.).
    pub plugins: PluginSet,
    /// Plugin execution chains precompiled per (route, effective service) — scope
    /// resolution and ordering (type priority, then `ordering`, then id) are done
    /// once per snapshot instead of on every request. Split routes get one chain
    /// per split service.
    chains: HashMap<(Id, Id), Arc<Vec<Plugin>>>,
}

impl RuntimeConfig {
    /// Build runtime state from a config snapshot. When `prev` is given, health flags
    /// for targets that still exist are carried over so reloads don't reset health.
    pub fn build(data: ProxyConfig, prev: Option<&RuntimeConfig>) -> RuntimeConfig {
        let mut services = HashMap::new();
        for (&sid, service) in &data.services {
            let targets = data.targets.get(&sid).cloned().unwrap_or_default();
            let backends = targets
                .into_iter()
                .map(|t| {
                    // Carry health (and the elected address, if the target is
                    // unchanged) across reloads so config edits don't reset state.
                    let carried = prev.and_then(|p| p.services.get(&sid)).and_then(|sr| {
                        sr.backends
                            .iter()
                            .find(|b| b.target_id == t.id && b.host == t.host && b.port == t.port)
                    });
                    let healthy = carried
                        .map(|b| b.healthy.clone())
                        .unwrap_or_else(|| Arc::new(AtomicBool::new(true)));

                    let addrs: Vec<SocketAddr> = match (t.host.as_str(), t.port).to_socket_addrs() {
                        Ok(it) => it.collect(),
                        Err(e) => {
                            tracing::warn!(
                                "target {}:{} does not resolve: {e}; it will fail health checks",
                                t.host,
                                t.port
                            );
                            Vec::new()
                        }
                    };
                    let active = carried
                        .and_then(|b| b.active_addr())
                        .and_then(|a| addrs.iter().position(|b| *b == a))
                        .unwrap_or(0);
                    let addresses = Arc::new(RwLock::new(Addresses { addrs, active }));

                    BackendRt {
                        target_id: t.id,
                        host: t.host,
                        port: t.port,
                        weight: t.weight,
                        priority: t.priority,
                        healthy,
                        addresses,
                    }
                })
                .collect();
            services.insert(
                sid,
                Arc::new(ServiceRuntime {
                    service: service.clone(),
                    backends,
                    cursor: AtomicUsize::new(0),
                }),
            );
        }

        let plugins = PluginSet::build(&data, prev.map(|p| &p.plugins));

        let mut chains: HashMap<(Id, Id), Arc<Vec<Plugin>>> = HashMap::new();
        for route in &data.routes {
            let mut sids: Vec<Id> = vec![route.service_id];
            sids.extend(
                route
                    .splits
                    .iter()
                    .map(|sp| sp.service_id)
                    .filter(|sid| data.services.contains_key(sid)),
            );
            for sid in sids {
                chains
                    .entry((route.id, sid))
                    .or_insert_with(|| Arc::new(ordered_plugins(&data, route.id, sid)));
            }
        }

        RuntimeConfig {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            data: Arc::new(data),
            services,
            plugins,
            chains,
        }
    }

    /// The precompiled, execution-ordered plugin chain for a matched (route,
    /// service) pair. Falls back to computing it (never to skipping plugins —
    /// that would bypass auth) if the pair is somehow absent from the map.
    pub fn plugins_ordered(&self, route_id: Id, service_id: Id) -> Arc<Vec<Plugin>> {
        match self.chains.get(&(route_id, service_id)) {
            Some(c) => c.clone(),
            None => Arc::new(ordered_plugins(&self.data, route_id, service_id)),
        }
    }

    /// Export active local rate-limit counts for all rate-limit plugins.
    pub fn export_rate_limits(&self, max_keys_per_plugin: usize) -> Vec<RateLimitBucketExport> {
        self.plugins.export_rate_limits(max_keys_per_plugin)
    }

    /// Apply a peer's exported rate-limit counts idempotently for one plugin.
    /// Returns `Some(instance_id)` if handled, `None` if absent or deferred.
    pub fn apply_peer_rate_limits(
        &self,
        peer_id: &str,
        plugin_id: Id,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> Option<u64> {
        self.plugins
            .apply_peer_rate_limits(peer_id, plugin_id, epoch, counts)
    }

    pub fn rate_limit_instance_id(&self, plugin_id: Id) -> Option<u64> {
        self.plugins.rate_limit_instance_id(plugin_id)
    }

    /// Remove tracked rate-limit state for a departed peer across all plugins.
    pub fn prune_peer_rate_limits(&self, peer_id: &str) {
        self.plugins.prune_peer_rate_limits(peer_id);
    }
}

/// Scope-resolve and execution-order the plugins for one (route, service) pair.
fn ordered_plugins(data: &ProxyConfig, route_id: Id, service_id: Id) -> Vec<Plugin> {
    let mut v: Vec<Plugin> = data
        .plugins_for(route_id, service_id)
        .into_iter()
        .cloned()
        .collect();
    v.sort_by_key(|p| (type_priority(p.plugin_type), p.ordering, p.id));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(addrs: Vec<SocketAddr>, active: usize) -> BackendRt {
        BackendRt {
            target_id: 1,
            host: "example.internal".into(),
            port: 9000,
            weight: 1,
            priority: 0,
            healthy: Arc::new(AtomicBool::new(true)),
            addresses: Arc::new(RwLock::new(Addresses { addrs, active })),
        }
    }

    fn backend_with_priority(priority: u16, healthy: bool) -> BackendRt {
        let mut backend = backend(vec!["127.0.0.1:1".parse().unwrap()], 0);
        backend.priority = priority;
        backend.healthy.store(healthy, Ordering::Relaxed);
        backend
    }

    fn service_runtime(backends: Vec<BackendRt>) -> ServiceRuntime {
        ServiceRuntime {
            service: Service {
                kind: Default::default(),
                root: None,
                spa_fallback: false,
                id: 1,
                name: "test".into(),
                protocol: raahi_core::Protocol::Http,
                connect_timeout_ms: 1,
                read_timeout_ms: 1,
                write_timeout_ms: 1,
                retries: 0,
                lb_algorithm: LbAlgorithm::RoundRobin,
                upstream_authority: None,
                tls_sni: None,
                health_path: None,
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            },
            backends,
            cursor: AtomicUsize::new(0),
        }
    }

    #[test]
    fn target_priority_uses_lowest_healthy_tier() {
        let runtime = service_runtime(vec![
            backend_with_priority(0, false),
            backend_with_priority(10, true),
        ]);
        assert_eq!(runtime.select(b"client").unwrap().priority, 10);

        runtime.backends[0].healthy.store(true, Ordering::Relaxed);
        assert_eq!(runtime.select(b"client").unwrap().priority, 0);
    }

    #[test]
    fn all_unhealthy_targets_are_not_selected() {
        let runtime = service_runtime(vec![backend_with_priority(0, true)]);
        assert!(runtime.select(b"client").is_some());
        runtime.backends[0].healthy.store(false, Ordering::Relaxed);
        assert!(runtime.select(b"client").is_none());
    }

    #[test]
    fn active_addr_uses_elected_index_and_clamps_out_of_range() {
        let b = backend(
            vec![
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap(),
            ],
            1,
        );
        assert_eq!(b.addr_string(), "127.0.0.1:2");
        b.addresses.write().unwrap().active = 7; // stale index: fall back to first
        assert_eq!(b.addr_string(), "127.0.0.1:1");
    }

    #[test]
    fn dns_refresh_preserves_elected_address_across_reordering() {
        let a = "127.0.0.1:1".parse().unwrap();
        let b = "127.0.0.1:2".parse().unwrap();
        let mut addresses = Addresses {
            addrs: vec![a, b],
            active: 1,
        };
        addresses.refresh(vec![b, a]);
        assert_eq!(addresses.active_addr(), Some(b));
        addresses.refresh(vec![a]);
        assert_eq!(addresses.active_addr(), Some(a));
        addresses.refresh(vec![]);
        assert_eq!(addresses.active_addr(), None);
        addresses.refresh(vec![b]);
        assert_eq!(addresses.active_addr(), Some(b));
    }

    #[test]
    fn addr_string_falls_back_to_host_port_when_unresolved() {
        assert_eq!(backend(vec![], 0).addr_string(), "example.internal:9000");
    }
}

/// Cheaply-cloneable handle to the live config. The proxy reads via [`load`], the
/// admin side swaps via [`store`].
#[derive(Clone)]
pub struct ConfigHandle {
    inner: Arc<ArcSwap<RuntimeConfig>>,
    /// Highest committed SQLite `settings.config_version` installed in this handle (R9-2).
    applied_db_cfg_version: Arc<AtomicU64>,
}

impl ConfigHandle {
    pub fn new(initial: RuntimeConfig) -> Self {
        ConfigHandle {
            inner: Arc::new(ArcSwap::from_pointee(initial)),
            applied_db_cfg_version: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn load(&self) -> arc_swap::Guard<Arc<RuntimeConfig>> {
        self.inner.load()
    }

    /// Rebuild the runtime from a new data snapshot and swap it in atomically.
    pub fn store(&self, data: ProxyConfig) {
        let prev = self.inner.load();
        let next = RuntimeConfig::build(data, Some(&prev));
        self.inner.store(Arc::new(next));
        crate::plugins::purge_cache();
    }

    /// Rebuild the runtime from a snapshot built alongside `db_cfg_version` and
    /// record the applied SQLite configuration watermark atomically (R9-2).
    pub fn store_with_db_version(&self, data: ProxyConfig, db_cfg_version: u64) {
        self.store(data);
        self.applied_db_cfg_version
            .fetch_max(db_cfg_version, Ordering::AcqRel);
    }

    /// Seed the initial SQLite configuration watermark matching the snapshot passed
    /// into [`ConfigHandle::new`] at startup (R9-2).
    pub fn set_initial_db_cfg_version(&self, db_cfg_version: u64) {
        self.applied_db_cfg_version
            .fetch_max(db_cfg_version, Ordering::AcqRel);
    }

    /// Highest committed SQLite `settings.config_version` installed in this handle.
    pub fn applied_db_cfg_version(&self) -> u64 {
        self.applied_db_cfg_version.load(Ordering::Acquire)
    }

    /// Export active local rate-limit counts for all rate-limit plugins.
    pub fn export_rate_limits(&self, max_keys_per_plugin: usize) -> Vec<RateLimitBucketExport> {
        self.inner.load().export_rate_limits(max_keys_per_plugin)
    }

    /// Apply a peer's exported rate-limit counts idempotently for one plugin.
    /// Returns `Some(instance_id)` if handled, `None` if absent or deferred.
    pub fn apply_peer_rate_limits(
        &self,
        peer_id: &str,
        plugin_id: Id,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> Option<u64> {
        self.inner
            .load()
            .apply_peer_rate_limits(peer_id, plugin_id, epoch, counts)
    }

    pub fn rate_limit_instance_id(&self, plugin_id: Id) -> Option<u64> {
        self.inner.load().rate_limit_instance_id(plugin_id)
    }

    /// Remove tracked rate-limit state for a departed peer across all plugins.
    pub fn prune_peer_rate_limits(&self, peer_id: &str) {
        self.inner.load().prune_peer_rate_limits(peer_id);
    }
}
