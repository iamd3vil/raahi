//! Row → domain-model mapping helpers. We use runtime queries (not the compile-time
//! `query!` macros) so the build needs no live database.

use std::str::FromStr;

use chrono::{DateTime, NaiveDateTime, Utc};
use raahi_core::*;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

/// Tolerant timestamp parse: accepts RFC3339 or SQLite's `datetime()` text format.
pub fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .or_else(|_| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").map(|n| n.and_utc()))
        .unwrap_or_else(|_| Utc::now())
}

fn json_strings(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

pub fn map_service(r: &SqliteRow) -> Service {
    Service {
        id: r.get("id"),
        name: r.get("name"),
        kind: match r.get::<String, _>("kind").as_str() {
            "static" => ServiceKind::Static,
            _ => ServiceKind::Proxy,
        },
        root: r.get("root"),
        spa_fallback: r.get::<i64, _>("spa_fallback") != 0,
        protocol: Protocol::from_str(&r.get::<String, _>("protocol")).unwrap_or(Protocol::Http),
        connect_timeout_ms: r.get::<i64, _>("connect_timeout_ms") as u64,
        read_timeout_ms: r.get::<i64, _>("read_timeout_ms") as u64,
        write_timeout_ms: r.get::<i64, _>("write_timeout_ms") as u64,
        retries: r.get::<i64, _>("retries") as u32,
        lb_algorithm: LbAlgorithm::from_str(&r.get::<String, _>("lb_algorithm"))
            .unwrap_or_default(),
        upstream_authority: r.get("upstream_authority"),
        tls_sni: r.get("tls_sni"),
        health_path: r.get("health_path"),
        created_at: parse_dt(&r.get::<String, _>("created_at")),
        updated_at: parse_dt(&r.get::<String, _>("updated_at")),
    }
}

pub fn map_target(r: &SqliteRow) -> Target {
    Target {
        id: r.get("id"),
        service_id: r.get("service_id"),
        host: r.get("host"),
        port: r.get::<i64, _>("port") as u16,
        weight: r.get::<i64, _>("weight") as u32,
        priority: r.get::<i64, _>("priority") as u16,
        enabled: r.get::<i64, _>("enabled") != 0,
        source_id: r.get("source_id"),
        provider_key: r.get("provider_key"),
        state: TargetState::parse(&r.get::<String, _>("state")).unwrap_or_default(),
        metadata: serde_json::from_str(&r.get::<String, _>("metadata")).unwrap_or_default(),
        last_seen_at: r
            .get::<Option<String>, _>("last_seen_at")
            .as_deref()
            .map(parse_dt),
        missing_since: r
            .get::<Option<String>, _>("missing_since")
            .as_deref()
            .map(parse_dt),
    }
}

pub fn map_discovery_source(r: &SqliteRow) -> DiscoverySource {
    DiscoverySource {
        id: r.get("id"),
        service_id: r.get("service_id"),
        name: r.get("name"),
        provider: r.get("provider"),
        config: serde_json::from_str(&r.get::<String, _>("config"))
            .unwrap_or_else(|_| serde_json::json!({})),
        enabled: r.get::<i64, _>("enabled") != 0,
        stale_after_ms: r.get::<i64, _>("stale_after_ms") as u64,
        removal_grace_ms: r.get::<i64, _>("removal_grace_ms") as u64,
        created_at: parse_dt(&r.get::<String, _>("created_at")),
        updated_at: parse_dt(&r.get::<String, _>("updated_at")),
    }
}

pub fn map_route(r: &SqliteRow) -> Route {
    Route {
        id: r.get("id"),
        name: r.get("name"),
        service_id: r.get("service_id"),
        priority: r.get::<i64, _>("priority") as i32,
        hosts: json_strings(&r.get::<String, _>("hosts")),
        paths: json_strings(&r.get::<String, _>("paths")),
        methods: json_strings(&r.get::<String, _>("methods")),
        headers: serde_json::from_str(&r.get::<String, _>("headers")).unwrap_or_default(),
        splits: serde_json::from_str(&r.get::<String, _>("splits")).unwrap_or_default(),
        strip_path: r.get::<i64, _>("strip_path") != 0,
        preserve_host: r.get::<i64, _>("preserve_host") != 0,
        enabled: r.get::<i64, _>("enabled") != 0,
    }
}

pub fn map_stream_route(r: &SqliteRow) -> StreamRoute {
    StreamRoute {
        id: r.get("id"),
        name: r.get("name"),
        listen_addr: r.get("listen_addr"),
        service_id: r.get("service_id"),
        enabled: r.get::<i64, _>("enabled") != 0,
    }
}

pub fn map_plugin(r: &SqliteRow) -> Plugin {
    Plugin {
        id: r.get("id"),
        plugin_type: PluginType::from_str(&r.get::<String, _>("type")).unwrap_or(PluginType::Cors),
        scope: PluginScope::from_str(&r.get::<String, _>("scope")).unwrap_or(PluginScope::Global),
        service_id: r.get("service_id"),
        route_id: r.get("route_id"),
        config: serde_json::from_str(&r.get::<String, _>("config"))
            .unwrap_or_else(|_| serde_json::json!({})),
        ordering: r.get::<i64, _>("ordering") as i32,
        enabled: r.get::<i64, _>("enabled") != 0,
    }
}

pub fn map_consumer(r: &SqliteRow) -> Consumer {
    Consumer {
        id: r.get("id"),
        username: r.get("username"),
        groups: json_strings(&r.get::<String, _>("groups")),
    }
}

pub fn map_credential(r: &SqliteRow) -> ConsumerCredential {
    ConsumerCredential {
        id: r.get("id"),
        consumer_id: r.get("consumer_id"),
        credential_type: CredentialType::from_str(&r.get::<String, _>("type"))
            .unwrap_or(CredentialType::KeyAuth),
        identifier: r.get("identifier"),
        secret: r.get("secret"),
    }
}

pub fn map_wasm_module(r: &SqliteRow) -> WasmModule {
    WasmModule {
        id: r.get("id"),
        name: r.get("name"),
        description: r.get("description"),
        wasm: r.get("wasm"),
        created_at: parse_dt(&r.get::<String, _>("created_at")),
    }
}

pub fn map_certificate(r: &SqliteRow) -> Certificate {
    let id = r.get("id");
    let acme_config = r.get::<Option<String>, _>("acme_config").and_then(|value| {
        match serde_json::from_str(&value) {
            Ok(config) => Some(config),
            Err(error) => {
                tracing::warn!(certificate_id = id, "invalid stored ACME config: {error}");
                None
            }
        }
    });
    let acme_status = r.get::<Option<String>, _>("acme_status").and_then(|value| {
        match serde_json::from_str(&value) {
            Ok(status) => Some(status),
            Err(error) => {
                tracing::warn!(certificate_id = id, "invalid stored ACME status: {error}");
                None
            }
        }
    });
    Certificate {
        id,
        name: r.get("name"),
        sni: json_strings(&r.get::<String, _>("sni")),
        cert_pem: r.get("cert_pem"),
        key_pem: r.get("key_pem"),
        acme_config,
        acme_status,
    }
}

pub fn map_settings(r: &SqliteRow) -> Settings {
    Settings {
        proxy_http_addr: r.get("proxy_http_addr"),
        proxy_https_addr: r.get("proxy_https_addr"),
        admin_addr: r.get("admin_addr"),
        default_lb: LbAlgorithm::from_str(&r.get::<String, _>("default_lb")).unwrap_or_default(),
        active_certificate_id: r.get("active_certificate_id"),
        http3_enabled: r.get::<i64, _>("http3_enabled") != 0,
    }
}
