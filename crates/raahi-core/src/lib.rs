//! Raahi core: pure domain types, the compiled in-memory [`ProxyConfig`] snapshot,
//! and the router matching logic. No I/O, no Pingora — this crate is shared by the
//! store, the data plane, and the admin API.

mod acme;
mod config;
mod declarative;
mod matching;
mod model;
mod spec;
mod users;

pub use config::{
    ClusterActiveSession, ClusterAuthSnapshot, ClusterSnapshot, JwtCred, ProxyConfig, RouteMatch,
    compute_cert_hash, compute_config_hash,
};
pub use declarative::*;
pub use matching::{compile_path_regex, host_matches, is_regex_path, path_matches, strip_prefix};
pub use model::*;
pub use spec::*;
pub use users::{Role, SsoConfig, User, UserSpec};

/// Database row id type used across all entities.
pub type Id = i64;
pub use acme::{AlpnChallengeCertificate, AlpnChallengeRegistry, alpn_cert_digest};

mod application;
pub use application::*;
