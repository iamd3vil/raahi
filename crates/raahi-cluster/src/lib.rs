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
    CLUSTER_SECRET_HEADER, ClusterConfig, ClusterRole, default_node_id, derive_gossip_key,
    derive_rpc_token, derive_session_key, derive_sso_key, is_loopback_url, random_incarnation,
    validate_peer_url, verify_cluster_secret,
};
pub use gossip::{ClusterHandle, ClusterService, PeerInfo, PrimaryVersionSignal};
pub use scatter::{DEFAULT_PEER_TIMEOUT, MAX_PEER_RESPONSE_BYTES, PeerClient};
pub use snapshot_sync::{
    AppliedSnapshot, MAX_SNAPSHOT_BYTES, PullOutcome, SnapshotApplier, SnapshotSyncError,
    SnapshotSyncService, parse_sse_versions, parse_sse_versions_with_incarnation, write_atomic,
};
pub use transport::EncryptedUdpTransport;
