//! Raahi cluster membership, encrypted Chitchat gossip sync, snapshot replication, and peer scatter-gather.

pub mod bridge;
pub mod codec;
pub mod config;
pub mod gossip;
pub mod scatter;
pub mod snapshot_sync;
pub mod transport;

pub use bridge::{
    AlpnBridge, CachePurgeBridge, ClusterBridges, LoginFailureBridge, NoopAlpnBridge,
    NoopCachePurgeBridge, NoopLoginFailureBridge, NoopRateLimitBridge, NoopSessionRevocationBridge,
    RateLimitBridge, RateLimitExport, SessionRevocationBridge,
};
pub use config::{
    CLUSTER_SECRET_HEADER, ClusterConfig, ClusterRole, HEADER_CERT_VERSION, HEADER_CONFIG_VERSION,
    HEADER_INCARNATION, default_node_id, derive_cache_key, derive_gossip_key, derive_rpc_token,
    derive_session_key, derive_sso_key, derive_telemetry_token, is_loopback_url,
    random_incarnation, validate_peer_url, validate_peer_url_with_policy, verify_cluster_secret,
};
pub use gossip::{
    ClusterHandle, ClusterService, PeerInfo, PrimaryVersionSignal, alpn_cert_digest,
};
pub use scatter::{DEFAULT_PEER_TIMEOUT, MAX_PEER_RESPONSE_BYTES, PeerClient, ScatterResult};
pub use snapshot_sync::{
    AppliedSnapshot, CACHE_ENVELOPE_OVERHEAD, CacheAuthConfig, DEFAULT_MAX_CACHE_AGE,
    MAX_CACHE_FILE_BYTES, MAX_SNAPSHOT_BYTES, PullOutcome, SnapshotApplier, SnapshotSyncError,
    SnapshotSyncService, SnapshotSyncStatus, open_cache_envelope,
    open_cache_envelope_with_timestamp, parse_sse_versions, parse_sse_versions_with_incarnation,
    seal_cache_envelope, seal_cache_envelope_at, write_atomic,
};
pub use transport::EncryptedUdpTransport;
