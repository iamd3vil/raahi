//! Raahi data plane: the Pingora `ProxyHttp` implementation, load balancing, the
//! plugin layer, and in-memory metrics. Reads a hot-swappable config snapshot.

mod crypto;
pub mod h3;
mod health;
mod httplog;
mod jwks;
mod metrics;
mod plugins;
mod proxy;
mod runtime;
mod static_files;
mod stream;
mod tls;

pub use crypto::install_crypto_provider;
pub use h3::{H3ServerSession, Http3Service};
pub use health::HealthService;
pub use httplog::{HttpLogService, LogEvent, LogSender, log_channel};
pub use jwks::JwksService;
pub use metrics::{
    ConsumerHit, HIST_BUCKETS, InternalMetricsSnapshot, LatencyHistogram, Metrics, MetricsSnapshot,
    RequestRecord, RouteHit, merge_recent,
};
pub use plugins::{
    Action, Effects, MAX_COMPRESSION_LEVEL, PluginSet, RateLimitBucketExport, ReqInput, ShortResp,
    purge_cache, validate_wasm, wat_to_wasm,
};
pub use proxy::{Ctx, RaahiProxy, alt_svc_header_for_addr};
pub use runtime::{BackendRt, ConfigHandle, RuntimeConfig, ServiceRuntime};
pub use stream::{StreamProxyApp, stream_stats};
pub use tls::{
    AlpnChallengeResponder, CertHandle, CertStore, cert_covers_host, quic_server_config,
    sni_tls_settings, validate_cert,
};

use raahi_core::ProxyConfig;

/// Build the initial [`ConfigHandle`] from a config snapshot.
pub fn config_handle(initial: ProxyConfig) -> ConfigHandle {
    ConfigHandle::new(RuntimeConfig::build(initial, None))
}
