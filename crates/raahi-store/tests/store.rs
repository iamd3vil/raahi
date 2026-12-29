use raahi_core::*;
use raahi_store::Store;

/// Unique temp DB path per test run (no shared-cache footguns with `:memory:` pools).
/// A process-local counter guards against clock-resolution collisions when tests
/// run in parallel.
fn tmp_db() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "raahi-test-{}-{seq}-{nanos}.db",
        std::process::id()
    ));
    format!("sqlite://{}", path.display())
}

#[tokio::test]
async fn crud_and_snapshot_roundtrip() {
    let url = tmp_db();
    let store = Store::connect(&url).await.expect("connect");

    // Service + two targets.
    let svc = store
        .create_service(&ServiceSpec {
            kind: Default::default(),
            root: None,
            spa_fallback: false,
            upstream_authority: None,
            name: "api".into(),
            protocol: Protocol::Http,
            connect_timeout_ms: 1000,
            read_timeout_ms: 5000,
            write_timeout_ms: 5000,
            retries: 1,
            lb_algorithm: LbAlgorithm::RoundRobin,
            tls_sni: None,
            health_path: None,
        })
        .await
        .expect("create service");

    for port in [9001u16, 9002] {
        store
            .create_target(
                svc.id,
                &TargetSpec {
                    priority: 0,
                    host: "127.0.0.1".into(),
                    port,
                    weight: 100,
                    enabled: true,
                },
            )
            .await
            .expect("create target");
    }

    // Route bound to the service.
    let route = store
        .create_route(&RouteSpec {
            name: "api-route".into(),
            service_id: svc.id,
            priority: 0,
            hosts: vec![],
            paths: vec!["/api".into()],
            methods: vec![],
            headers: Default::default(),
            splits: vec![],
            strip_path: true,
            preserve_host: false,
            enabled: true,
        })
        .await
        .expect("create route");

    // Consumer + key-auth credential.
    let consumer = store
        .create_consumer(&ConsumerSpec {
            username: "alice".into(),
            groups: vec!["team-a".into()],
        })
        .await
        .expect("create consumer");
    store
        .create_credential(consumer.id, CredentialType::KeyAuth, "secret-key-123", None)
        .await
        .expect("create credential");

    // Plugin scoped to the route.
    store
        .create_plugin(&PluginSpec {
            plugin_type: PluginType::KeyAuth,
            scope: PluginScope::Route,
            service_id: None,
            route_id: Some(route.id),
            config: serde_json::json!({}),
            ordering: 0,
            enabled: true,
        })
        .await
        .expect("create plugin");

    // Build the snapshot and assert it reflects everything.
    let snap = store.build_snapshot().await.expect("snapshot");
    assert_eq!(snap.services.len(), 1);
    assert_eq!(snap.targets.get(&svc.id).map(|v| v.len()), Some(2));
    assert_eq!(snap.key_index.get("secret-key-123"), Some(&consumer.id));

    let m = snap
        .match_route("anything", "/api/users", "GET", &|_| None)
        .expect("route match");
    assert_eq!(m.route.id, route.id);
    assert_eq!(m.service.id, svc.id);
    assert!(m.route.strip_path);

    let plugins = snap.plugins_for(route.id, svc.id);
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].plugin_type, PluginType::KeyAuth);

    // Update + delete semantics.
    let updated = store
        .update_service(
            svc.id,
            &ServiceSpec {
                kind: Default::default(),
                root: None,
                spa_fallback: false,
                upstream_authority: None,
                name: "api2".into(),
                protocol: Protocol::Https,
                connect_timeout_ms: 1000,
                read_timeout_ms: 5000,
                write_timeout_ms: 5000,
                retries: 2,
                lb_algorithm: LbAlgorithm::Weighted,
                tls_sni: Some("api.internal".into()),
                health_path: Some("/healthz".into()),
            },
        )
        .await
        .expect("update")
        .expect("some");
    assert_eq!(updated.name, "api2");
    assert_eq!(updated.protocol, Protocol::Https);

    assert!(store.delete_route(route.id).await.unwrap());
    assert!(!store.delete_route(route.id).await.unwrap());

    // Deleting the service cascades to its targets.
    assert!(store.delete_service(svc.id).await.unwrap());
    assert!(store.list_all_targets().await.unwrap().is_empty());

    let _ = std::fs::remove_file(url.trim_start_matches("sqlite://"));
}

#[tokio::test]
async fn acme_certificate_and_secrets_roundtrip() {
    let store = Store::connect(&tmp_db()).await.expect("connect");
    let certificate = store
        .create_certificate(&CertificateSpec {
            name: "automatic".into(),
            sni: vec!["example.com".into()],
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_config: Some(AcmeConfig {
                directory_url: "staging".into(),
                challenge: AcmeChallenge::Dns01,
                email: Some("ops@example.com".into()),
            }),
        })
        .await
        .expect("create certificate");

    assert_eq!(certificate.acme_status.unwrap().state, AcmeState::Pending);
    store
        .upsert_acme_account("staging", Some("ops@example.com"), "credentials")
        .await
        .expect("save account");
    assert_eq!(
        store.get_acme_account("staging").await.unwrap(),
        Some(("credentials".into(), Some("ops@example.com".into())))
    );
    store
        .set_cloudflare_api_token(Some("secret-token"))
        .await
        .expect("save token");
    assert_eq!(
        store.get_cloudflare_api_token().await.unwrap().as_deref(),
        Some("secret-token")
    );
}

#[tokio::test]
async fn unique_violation_maps_to_conflict() {
    let url = tmp_db();
    let store = Store::connect(&url).await.unwrap();
    let spec = ServiceSpec {
        kind: Default::default(),
        root: None,
        spa_fallback: false,
        upstream_authority: None,
        name: "dup".into(),
        protocol: Protocol::Http,
        connect_timeout_ms: 1000,
        read_timeout_ms: 1000,
        write_timeout_ms: 1000,
        retries: 0,
        lb_algorithm: LbAlgorithm::RoundRobin,
        tls_sni: None,
        health_path: None,
    };
    store.create_service(&spec).await.unwrap();
    let err = store.create_service(&spec).await.unwrap_err();
    assert!(
        matches!(err, raahi_store::StoreError::Conflict(_)),
        "got {err:?}"
    );
    let _ = std::fs::remove_file(url.trim_start_matches("sqlite://"));
}

#[tokio::test]
async fn users_sessions_and_sso_config() {
    let store = Store::connect(&tmp_db()).await.expect("connect");
    assert_eq!(store.count_users().await.unwrap(), 0);

    let admin = store
        .create_user("Admin@Example.com", "Root", Role::Admin, Some("$2b$hash"))
        .await
        .expect("create admin");
    assert_eq!(admin.email, "admin@example.com", "emails are normalized");
    assert!(admin.has_password);
    assert!(
        store
            .create_user("admin@example.com", "", Role::Viewer, None)
            .await
            .is_err()
    );

    let viewer = store
        .create_user("v@example.com", "", Role::Viewer, None)
        .await
        .unwrap();
    assert!(!viewer.has_password);
    assert_eq!(store.count_users().await.unwrap(), 2);
    assert_eq!(store.count_admins().await.unwrap(), 1);
    assert_eq!(
        store
            .get_user_by_email("ADMIN@example.com")
            .await
            .unwrap()
            .map(|u| u.id),
        Some(admin.id)
    );

    // Update keeps the password hash when none is supplied.
    let updated = store
        .update_user(admin.id, "admin@example.com", "Renamed", Role::Admin, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.name, "Renamed");
    assert_eq!(
        store
            .get_user_password_hash(admin.id)
            .await
            .unwrap()
            .as_deref(),
        Some("$2b$hash")
    );

    // Sessions: live, expired, and cascade on user delete.
    let expires = store
        .create_session("h1", viewer.id, chrono::Duration::hours(1))
        .await
        .unwrap();
    assert!(expires > chrono::Utc::now());
    assert_eq!(
        store.session_user("h1").await.unwrap().map(|u| u.id),
        Some(viewer.id)
    );
    store
        .create_session("h-expired", viewer.id, chrono::Duration::seconds(-5))
        .await
        .unwrap();
    assert!(store.session_user("h-expired").await.unwrap().is_none());
    assert!(store.session_user("nope").await.unwrap().is_none());
    assert!(store.delete_user(viewer.id).await.unwrap());
    assert!(store.session_user("h1").await.unwrap().is_none());

    // SSO config round-trips as JSON in settings.
    assert!(store.get_sso_config().await.unwrap().is_none());
    let cfg = SsoConfig {
        issuer: "https://idp.example".into(),
        client_id: "raahi".into(),
        client_secret: "s3cret".into(),
        label: "Example".into(),
        auto_provision_role: Some(Role::Editor),
        allowed_domains: vec!["example.com".into()],
    };
    store.set_sso_config(Some(&cfg)).await.unwrap();
    assert_eq!(store.get_sso_config().await.unwrap(), Some(cfg));
    store.set_sso_config(None).await.unwrap();
    assert!(store.get_sso_config().await.unwrap().is_none());
}

fn application(name: &str, domain: &str) -> ApplicationSpec {
    ApplicationSpec {
        name: name.into(),
        domain: domain.into(),
        upstream_url: "http://127.0.0.1:3000".into(),
        https: false,
        hsts: false,
        allowed_cidrs: vec![],
    }
}

#[tokio::test]
async fn application_creates_complete_routing_configuration() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    store
        .create_certificate(&CertificateSpec {
            name: "wildcard".into(),
            sni: vec!["*.example.com".into()],
            cert_pem: "certificate material".into(),
            key_pem: "key material".into(),
            acme_config: None,
        })
        .await
        .unwrap();
    let mut spec = application(" Photos ", "PHOTOS.example.com.");
    spec.https = true;
    spec.hsts = true;
    spec.allowed_cidrs = vec!["100.64.0.0/10".into()];
    let created = store.create_application(&spec).await.unwrap();
    assert_eq!(created.name, "Photos");
    assert_eq!(created.url, "https://photos.example.com");
    let route = store.get_route(created.route_id).await.unwrap().unwrap();
    assert_eq!(route.service_id, created.service_id);
    assert_eq!(route.hosts, vec!["photos.example.com"]);
    assert!(route.preserve_host && !route.strip_path && route.enabled);
    assert_eq!(
        store.list_targets_for(created.service_id).await.unwrap()[0].id,
        created.target_id
    );
    let plugins = store.list_plugins().await.unwrap();
    assert_eq!(plugins.len(), 3);
    assert!(plugins.iter().all(|p| p.route_id == Some(created.route_id)));
    assert!(plugins.iter().any(|p| p.plugin_type == PluginType::Redirect
        && p.config["http_only"] == true
        && p.config["status"] == 308));
    assert!(
        plugins
            .iter()
            .any(|p| p.plugin_type == PluginType::IpRestriction
                && p.config["allow"][0] == "100.64.0.0/10")
    );
    let snapshot = store.build_snapshot().await.unwrap();
    assert_eq!(snapshot.routes.len(), 1);
    assert_eq!(snapshot.services.len(), 1);
}

#[tokio::test]
async fn application_rolls_back_all_resources_on_late_failure() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_application_plugin BEFORE INSERT ON plugins BEGIN SELECT RAISE(ABORT, 'test failure'); END").execute(store.pool()).await.unwrap();
    let mut spec = application("app", "app.example.com");
    spec.allowed_cidrs = vec!["127.0.0.1".into()];
    assert!(store.create_application(&spec).await.is_err());
    assert!(store.list_services().await.unwrap().is_empty());
    assert!(store.list_all_targets().await.unwrap().is_empty());
    assert!(store.list_routes().await.unwrap().is_empty());
    assert!(store.list_plugins().await.unwrap().is_empty());
}

#[tokio::test]
async fn application_requires_certificates_and_rejects_duplicate_domains() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let mut spec = application("app", "app.example.com");
    spec.https = true;
    assert!(matches!(
        store.create_application(&spec).await,
        Err(raahi_store::StoreError::Invalid(_))
    ));
    assert!(store.list_services().await.unwrap().is_empty());
    spec.https = false;
    store.create_application(&spec).await.unwrap();
    spec.name = "another".into();
    assert!(matches!(
        store.create_application(&spec).await,
        Err(raahi_store::StoreError::Conflict(_))
    ));
    assert_eq!(store.list_services().await.unwrap().len(), 1);
    assert_eq!(store.list_routes().await.unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_application_submissions_cannot_duplicate_a_domain() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let first = application("first", "app.example.com");
    let second = application("second", "app.example.com");
    let (a, b) = tokio::join!(
        store.create_application(&first),
        store.create_application(&second)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(store.list_services().await.unwrap().len(), 1);
    assert_eq!(store.list_routes().await.unwrap().len(), 1);
    assert_eq!(store.list_all_targets().await.unwrap().len(), 1);
}

#[tokio::test]
async fn application_rejects_higher_priority_wildcard_routes() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let existing = store
        .create_application(&application("first", "first.example.com"))
        .await
        .unwrap();
    sqlx::query("UPDATE routes SET hosts='[\"*.example.com\"]', priority=200 WHERE id=?")
        .bind(existing.route_id)
        .execute(store.pool())
        .await
        .unwrap();
    let error = store
        .create_application(&application("second", "second.example.com"))
        .await
        .unwrap_err();
    assert!(matches!(error, raahi_store::StoreError::Conflict(_)));
    assert_eq!(store.list_services().await.unwrap().len(), 1);
}

#[tokio::test]
async fn eab_secrets_are_scoped_by_directory_and_survive_backup_restore() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let secret = AcmeEabCredentials {
        directory_url: ZEROSSL_DIRECTORY.into(),
        key_id: "kid".into(),
        hmac_key: "c2VjcmV0".into(),
    };
    store.set_acme_eab(&secret).await.unwrap();
    assert!(
        store
            .get_acme_eab(LETS_ENCRYPT_PRODUCTION)
            .await
            .unwrap()
            .is_none()
    );
    let backup = serde_json::json!({"raahi_export_version":1,"acme":{"eab_credentials":store.list_acme_eab().await.unwrap()}});
    store.delete_acme_eab(ZEROSSL_DIRECTORY).await.unwrap();
    assert!(
        store
            .get_acme_eab(ZEROSSL_DIRECTORY)
            .await
            .unwrap()
            .is_none()
    );
    store
        .import(&serde_json::from_value(backup).unwrap())
        .await
        .unwrap();
    assert_eq!(
        store
            .get_acme_eab(ZEROSSL_DIRECTORY)
            .await
            .unwrap()
            .unwrap()
            .hmac_key,
        "c2VjcmV0"
    );
    let old_backup: ImportDoc = serde_json::from_value(
        serde_json::json!({"raahi_export_version":1,"acme":{"accounts":[]}}),
    )
    .unwrap();
    store.import(&old_backup).await.unwrap();
    assert!(store.list_acme_eab().await.unwrap().is_empty());
}

#[tokio::test]
async fn discovery_reconciliation_preserves_ids_and_drains_missing_targets() {
    use std::collections::BTreeMap;
    let url = tmp_db();
    let store = Store::connect(&url).await.unwrap();
    let service = store
        .create_service(&ServiceSpec {
            kind: Default::default(),
            root: None,
            spa_fallback: false,
            name: "discovered".into(),
            protocol: Protocol::Http,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
            write_timeout_ms: 1000,
            retries: 0,
            lb_algorithm: LbAlgorithm::RoundRobin,
            upstream_authority: Some("api.internal".into()),
            tls_sni: None,
            health_path: None,
        })
        .await
        .unwrap();
    let source = store
        .create_discovery_source(
            service.id,
            &DiscoverySourceSpec {
                name: "registry".into(),
                provider: "http".into(),
                config: serde_json::json!({"url":"http://registry.test"}),
                enabled: true,
                stale_after_ms: 1000,
                removal_grace_ms: 60_000,
            },
        )
        .await
        .unwrap();
    let endpoint = DiscoveredEndpoint {
        key: "a".into(),
        host: "10.0.0.1".into(),
        port: 8080,
        weight: 20,
        priority: 5,
        metadata: BTreeMap::from([("zone".into(), "a".into())]),
    };
    store
        .reconcile_discovery(
            &source,
            std::slice::from_ref(&endpoint),
            "1",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let first = store.list_targets_for(service.id).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].priority, 5);
    assert_eq!(first[0].source_id, Some(source.id));
    assert_eq!(first[0].state, TargetState::Active);

    store
        .reconcile_discovery(
            &source,
            std::slice::from_ref(&endpoint),
            "1",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(
        store.list_targets_for(service.id).await.unwrap()[0].id,
        first[0].id
    );

    store
        .reconcile_discovery(&source, &[], "2", chrono::Utc::now())
        .await
        .unwrap();
    let draining = store.list_targets_for(service.id).await.unwrap();
    assert_eq!(draining[0].state, TargetState::Draining);
    assert!(
        !store
            .build_snapshot()
            .await
            .unwrap()
            .targets
            .contains_key(&service.id)
    );
}

#[tokio::test]
async fn discovery_failure_marks_targets_stale_and_unusable() {
    use std::collections::BTreeMap;
    let url = tmp_db();
    let store = Store::connect(&url).await.unwrap();
    let service = store
        .create_service(&ServiceSpec {
            kind: Default::default(),
            root: None,
            spa_fallback: false,
            name: "stale".into(),
            protocol: Protocol::Http,
            connect_timeout_ms: 1000,
            read_timeout_ms: 1000,
            write_timeout_ms: 1000,
            retries: 0,
            lb_algorithm: LbAlgorithm::RoundRobin,
            upstream_authority: None,
            tls_sni: None,
            health_path: None,
        })
        .await
        .unwrap();
    let source = store
        .create_discovery_source(
            service.id,
            &DiscoverySourceSpec {
                name: "dns".into(),
                provider: "dns".into(),
                config: serde_json::json!({"hostname":"api.test","port":80}),
                enabled: true,
                stale_after_ms: 0,
                removal_grace_ms: 0,
            },
        )
        .await
        .unwrap();
    store
        .reconcile_discovery(
            &source,
            &[DiscoveredEndpoint {
                key: "a".into(),
                host: "10.0.0.1".into(),
                port: 80,
                weight: 100,
                priority: 0,
                metadata: BTreeMap::new(),
            }],
            "1",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert!(
        store
            .record_discovery_failure(&source, "dns down", chrono::Utc::now())
            .await
            .unwrap()
    );
    let target = &store.list_targets_for(service.id).await.unwrap()[0];
    assert_eq!(target.state, TargetState::Stale);
    assert!(!target.enabled);
}

const DECLARATIVE: &str = r#"
raahi_config: 1
services:
  - name: api
    targets:
      - { host: 10.0.0.1, port: 8080 }
      - { host: 10.0.0.2, port: 8080, weight: 50 }
    discovery:
      - { name: registry, provider: http, config: { url: "http://registry.test" } }
    plugins:
      - { type: rate-limit, config: { limit: 10 } }
  - name: canary
    targets:
      - { host: 10.0.1.1, port: 8080 }
routes:
  - name: api
    service: api
    hosts: [api.example.com]
    paths: [/]
    splits:
      - { service: api, weight: 9 }
      - { service: canary, weight: 1 }
    plugins:
      - { type: key-auth }
stream_routes:
  - { name: pg, listen_addr: "127.0.0.1:15432", service: api }
plugins:
  - { type: cors }
consumers:
  - username: ci
    groups: [internal]
    credentials:
      - { type: key-auth, identifier: ci-key }
certificates:
  - name: api
    sni: [api.example.com]
    acme_config: { challenge: dns-01, directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory" }
"#;

fn doc(text: &str) -> ConfigDoc {
    parse_config(text, ConfigFormat::Yaml).unwrap()
}

#[tokio::test]
async fn static_services_crud_declarative_and_export_roundtrip() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let input = serde_json::json!({"name":"site", "kind":"static", "root":"/srv/www/site", "spa_fallback":true});
    let spec: ServiceSpec = serde_json::from_value(input).unwrap();
    let service = store.create_service(&spec).await.unwrap();
    assert_eq!(service.kind, ServiceKind::Static);
    assert_eq!(service.root.as_deref(), Some("/srv/www/site"));
    assert!(service.spa_fallback);
    assert!(store.list_targets_for(service.id).await.unwrap().is_empty());
    let mut updated = spec.clone();
    updated.root = Some("/srv/www/updated".into());
    store.update_service(service.id, &updated).await.unwrap();
    let snapshot = store.build_snapshot().await.unwrap();
    assert_eq!(snapshot.services[&service.id].root, updated.root);
    let dumped = store.current_config().await.unwrap();
    for format in [ConfigFormat::Json, ConfigFormat::Yaml, ConfigFormat::Huml] {
        let text = render_config(&dumped, format).unwrap();
        let report = store
            .apply_config(&parse_config(&text, format).unwrap(), false)
            .await
            .unwrap();
        assert!(
            report.changes.is_empty(),
            "{format:?}: {:?}",
            report.changes
        );
    }
    let exported = serde_json::json!({
        "raahi_export_version": 1,
        "services": [{"service": store.get_service(service.id).await.unwrap().unwrap(), "targets": []}]
    });
    let imported: ImportDoc = serde_json::from_value(exported).unwrap();
    let other = Store::connect(&tmp_db()).await.unwrap();
    other.import(&imported).await.unwrap();
    let restored = other.list_services().await.unwrap().remove(0);
    assert_eq!(restored.kind, ServiceKind::Static);
    assert_eq!(restored.root, updated.root);
    assert!(restored.spa_fallback);

    // Static sites remain routable even without upstream targets.
    let config = doc(
        "raahi_config: 1\nservices:\n  - { name: site, kind: static, root: /srv/www/site }\nroutes:\n  - { name: site, service: site, hosts: [site.test], paths: [/] }\n",
    );
    store.apply_config(&config, false).await.unwrap();
    let snapshot = store.build_snapshot().await.unwrap();
    assert_eq!(
        snapshot
            .match_route("site.test", "/", "GET", &|_| None)
            .unwrap()
            .service
            .kind,
        ServiceKind::Static
    );
}

#[tokio::test]
async fn static_services_reject_invalid_roots_and_upstream_resources() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    for input in [
        serde_json::json!({"name":"bad", "kind":"static"}),
        serde_json::json!({"name":"bad", "kind":"static", "root":"relative"}),
        serde_json::json!({"name":"bad", "root":"/srv/www"}),
        serde_json::json!({"name":"bad", "spa_fallback":true}),
    ] {
        assert!(
            store
                .create_service(&serde_json::from_value(input).unwrap())
                .await
                .is_err()
        );
    }
    let spec: ServiceSpec = serde_json::from_value(
        serde_json::json!({"name":"site", "kind":"static", "root":"/srv/www"}),
    )
    .unwrap();
    let service = store.create_service(&spec).await.unwrap();
    let target: TargetSpec =
        serde_json::from_value(serde_json::json!({"host":"127.0.0.1", "port":80})).unwrap();
    let error = store.create_target(service.id, &target).await.unwrap_err();
    assert!(
        matches!(error, raahi_store::StoreError::Invalid(_)),
        "{error}"
    );
    let source: DiscoverySourceSpec =
        serde_json::from_value(serde_json::json!({"name":"dns", "provider":"dns"})).unwrap();
    assert!(
        store
            .create_discovery_source(service.id, &source)
            .await
            .is_err()
    );
    let stream = StreamRouteSpec {
        name: "tcp".into(),
        listen_addr: "127.0.0.1:12345".into(),
        service_id: service.id,
        enabled: true,
    };
    assert!(store.create_stream_route(&stream).await.is_err());

    let proxy_spec: ServiceSpec =
        serde_json::from_value(serde_json::json!({"name":"upstream"})).unwrap();
    let proxy = store.create_service(&proxy_spec).await.unwrap();
    assert_eq!(proxy.kind, ServiceKind::Proxy);
    let backend = store.create_target(proxy.id, &target).await.unwrap();
    let mut change = spec.clone();
    change.name = proxy.name;
    assert!(store.update_service(proxy.id, &change).await.is_err());
    store.delete_target(backend.id).await.unwrap();
    assert!(
        store
            .update_service(proxy.id, &change)
            .await
            .unwrap()
            .is_some()
    );

    let invalid = doc(
        "raahi_config: 1\nservices:\n  - name: broken\n    kind: static\n    root: /srv/www\n    targets: [{host: localhost, port: 80}]\n",
    );
    assert!(store.apply_config(&invalid, false).await.is_err());
    assert_eq!(store.list_services().await.unwrap().len(), 2);
}

#[tokio::test]
async fn declarative_converts_services_atomically_and_respects_stream_intent() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let proxy = doc(
        "raahi_config: 1\nservices:\n  - name: site\n    targets: [{host: localhost, port: 80}]\n    discovery: [{name: dns, provider: dns, config: {hostname: localhost}}]\nstream_routes:\n  - {name: tcp, service: site, listen_addr: '127.0.0.1:12345'}\n",
    );
    store.apply_config(&proxy, false).await.unwrap();
    let service_id = store.list_services().await.unwrap()[0].id;
    let source = store.list_discovery_sources().await.unwrap().remove(0);
    store
        .reconcile_discovery(
            &source,
            &[DiscoveredEndpoint {
                key: "discovered".into(),
                host: "10.0.0.1".into(),
                port: 80,
                weight: 100,
                priority: 0,
                metadata: Default::default(),
            }],
            "1",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(store.list_targets_for(service_id).await.unwrap().len(), 2);
    let static_site =
        doc("raahi_config: 1\nservices:\n  - {name: site, kind: static, root: /srv/www/site}\n");
    // Absent stream_routes must not silently delete a still-owned listener.
    assert!(store.apply_config(&static_site, false).await.is_err());
    assert_eq!(
        store.get_service(service_id).await.unwrap().unwrap().kind,
        ServiceKind::Proxy
    );
    assert_eq!(store.list_targets_for(service_id).await.unwrap().len(), 2);
    assert_eq!(store.list_discovery_sources().await.unwrap().len(), 1);
    let mut retaining = static_site.clone();
    retaining.stream_routes = proxy.stream_routes.clone();
    assert!(store.apply_config(&retaining, false).await.is_err());

    let mut deleting = static_site.clone();
    deleting.stream_routes = Some(vec![]);
    let dry = store.apply_config(&deleting, true).await.unwrap();
    assert!(
        dry.touched("target") && dry.touched("discovery_source") && dry.touched("stream_route")
    );
    assert_eq!(store.list_targets_for(service_id).await.unwrap().len(), 2);
    assert_eq!(store.list_stream_routes().await.unwrap().len(), 1);
    let applied = store.apply_config(&deleting, false).await.unwrap();
    assert_eq!(
        serde_json::to_value(&dry.changes).unwrap(),
        serde_json::to_value(&applied.changes).unwrap()
    );
    assert_eq!(
        store.get_service(service_id).await.unwrap().unwrap().kind,
        ServiceKind::Static
    );
    assert!(store.list_targets_for(service_id).await.unwrap().is_empty());
    assert!(store.list_discovery_sources().await.unwrap().is_empty());
    assert!(store.list_stream_routes().await.unwrap().is_empty());
    assert!(
        store
            .apply_config(&deleting, false)
            .await
            .unwrap()
            .changes
            .is_empty()
    );

    // Static -> proxy can add targets, discovery and stream routes in one apply.
    store.apply_config(&proxy, false).await.unwrap();
    assert_eq!(store.list_services().await.unwrap()[0].id, service_id);
    assert_eq!(store.list_targets_for(service_id).await.unwrap().len(), 1);
    assert_eq!(store.list_discovery_sources().await.unwrap().len(), 1);
    let stream_id = store.list_stream_routes().await.unwrap()[0].id;
    // Move a stream route to a newly-created proxy while converting its owner.
    let moving = doc(
        "raahi_config: 1\nservices:\n  - {name: site, kind: static, root: /srv/www/site}\n  - {name: backend, targets: [{host: localhost, port: 8080}]}\nstream_routes:\n  - {name: tcp, service: backend, listen_addr: '127.0.0.1:12345'}\n",
    );
    store.apply_config(&moving, false).await.unwrap();
    let stream = store.list_stream_routes().await.unwrap().remove(0);
    assert_eq!(stream.id, stream_id);
    assert_ne!(stream.service_id, service_id);
    assert_eq!(
        store.get_service(service_id).await.unwrap().unwrap().kind,
        ServiceKind::Static
    );
    assert!(
        store
            .apply_config(&moving, false)
            .await
            .unwrap()
            .changes
            .is_empty()
    );
}

#[tokio::test]
async fn static_root_policy_supports_in_memory_databases() {
    for url in [
        "sqlite::memory:",
        "sqlite://file:raahi-memory-test?mode=memory&cache=shared",
    ] {
        let store = Store::connect(url).await.unwrap();
        let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
            "name": "site", "kind": "static", "root": "/srv/www/site"
        }))
        .unwrap();
        store
            .create_service(&spec)
            .await
            .unwrap_or_else(|e| panic!("{url}: {e}"));
        let forbidden = ServiceSpec {
            root: Some("/".into()),
            ..spec
        };
        assert!(store.update_service(1, &forbidden).await.is_err());
        store.pool().close().await;
    }
}

#[tokio::test]
async fn static_roots_reject_system_and_database_directories_on_all_write_paths() {
    let fixture = std::path::PathBuf::from(tmp_db().strip_prefix("sqlite://").unwrap())
        .with_extension("roots");
    let data = fixture.join("data");
    let site = fixture.join("data-site");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&site).unwrap();
    let store = Store::connect(&format!("sqlite://{}", data.join("live.db").display()))
        .await
        .unwrap();
    let spec: ServiceSpec =
        serde_json::from_value(serde_json::json!({"name":"site", "kind":"static", "root":site}))
            .unwrap();
    let service = store.create_service(&spec).await.unwrap();
    let mut roots = vec![
        "/".to_string(),
        "/proc".into(),
        "/proc/self".into(),
        "/sys".into(),
        "/dev".into(),
        data.display().to_string(),
        fixture.display().to_string(),
        format!("{}/../data", site.display()),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&data, fixture.join("db-alias")).unwrap();
        std::os::unix::fs::symlink("/dev", fixture.join("device-alias")).unwrap();
        std::fs::create_dir(data.join("nested")).unwrap();
        std::os::unix::fs::symlink(data.join("nested"), fixture.join("nested-alias")).unwrap();
        std::os::unix::fs::symlink("missing", fixture.join("dangling-alias")).unwrap();
        roots.push(fixture.join("db-alias").display().to_string());
        roots.push(fixture.join("device-alias").display().to_string());
        roots.push(fixture.join("nested-alias/..").display().to_string());
        roots.push(fixture.join("dangling-alias").display().to_string());
    }
    let original = store.current_config().await.unwrap();
    for root in roots {
        let bad = ServiceSpec {
            root: Some(root.clone()),
            ..spec.clone()
        };
        let create = ServiceSpec {
            name: "rejected-site".into(),
            ..bad.clone()
        };
        assert!(
            matches!(
                store.create_service(&create).await,
                Err(raahi_store::StoreError::Invalid(_))
            ),
            "create: {root}"
        );
        assert!(
            store.update_service(service.id, &bad).await.is_err(),
            "update: {root}"
        );
        let mut declared = original.clone();
        declared.services.as_mut().unwrap()[0].root = Some(root.clone());
        assert!(
            store.apply_config(&declared, false).await.is_err(),
            "apply: {root}"
        );
        assert!(
            store.apply_config(&declared, true).await.is_err(),
            "dry run: {root}"
        );
        let mut imported = service.clone();
        imported.root = Some(root.clone());
        let backup: ImportDoc = serde_json::from_value(serde_json::json!({"raahi_export_version":1,"services":[{"service":imported,"targets":[]}]})).unwrap();
        assert!(store.import(&backup).await.is_err(), "import: {root}");
        assert_eq!(
            store.get_service(service.id).await.unwrap().unwrap().root,
            spec.root
        );
    }
    // Future deployment directories and safe root symlinks remain supported.
    let future = ServiceSpec {
        root: Some(site.join("future").display().to_string()),
        ..spec.clone()
    };
    store.update_service(service.id, &future).await.unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&site, fixture.join("site-alias")).unwrap();
        let alias = ServiceSpec {
            root: Some(fixture.join("site-alias").display().to_string()),
            ..spec
        };
        store.update_service(service.id, &alias).await.unwrap();
    }
    store.pool().close().await;
    std::fs::remove_dir_all(fixture).unwrap();
}

#[tokio::test]
async fn declarative_apply_reconciles_by_name_and_keeps_ids() {
    use raahi_store::ChangeAction;
    let store = Store::connect(&tmp_db()).await.unwrap();

    let report = store.apply_config(&doc(DECLARATIVE), false).await.unwrap();
    assert!(
        report
            .changes
            .iter()
            .all(|c| c.action == ChangeAction::Create)
    );
    assert!(report.touched("certificate") && report.touched("discovery_source"));
    // A key-auth identifier is the key itself; reports must not leak it.
    assert!(report.changes.iter().all(|c| !c.name.contains("ci-key")));
    let route = store.list_routes().await.unwrap().remove(0);
    let services = store.list_services().await.unwrap();
    assert_eq!(route.splits.len(), 2);
    assert_eq!(route.splits[1].service_id, services[1].id);

    // Discovered targets and ACME issuance state are runtime state, not config.
    let source = store.list_discovery_sources().await.unwrap().remove(0);
    let endpoint = DiscoveredEndpoint {
        key: "a".into(),
        host: "10.9.9.9".into(),
        port: 80,
        weight: 100,
        priority: 0,
        metadata: Default::default(),
    };
    store
        .reconcile_discovery(&source, &[endpoint], "1", chrono::Utc::now())
        .await
        .unwrap();
    let cert = store.list_certificates().await.unwrap().remove(0);
    let issued = AcmeStatus {
        state: AcmeState::Issued,
        ..AcmeStatus::pending()
    };
    store
        .update_acme_certificate(cert.id, "CERT", "KEY", &issued)
        .await
        .unwrap();

    // Re-applying the same file, or a dump of the current state, is a no-op.
    let again = store.apply_config(&doc(DECLARATIVE), false).await.unwrap();
    assert!(again.changes.is_empty(), "{:?}", again.changes);
    let dumped = store.current_config().await.unwrap();
    for format in [ConfigFormat::Yaml, ConfigFormat::Huml, ConfigFormat::Json] {
        let text = render_config(&dumped, format).unwrap();
        let back = parse_config(&text, format).unwrap();
        let report = store.apply_config(&back, false).await.unwrap();
        assert!(
            report.changes.is_empty(),
            "{format:?}: {:?}",
            report.changes
        );
    }
    assert_eq!(store.list_all_targets().await.unwrap().len(), 4);
    let cert = store.list_certificates().await.unwrap().remove(0);
    assert_eq!(cert.acme_status.unwrap().state, AcmeState::Issued);

    // Drop the canary and retarget the route: a dry run reports it and writes nothing.
    let edited = DECLARATIVE
        .replace("      - { service: canary, weight: 1 }\n", "")
        .replace(
            "  - name: canary\n    targets:\n      - { host: 10.0.1.1, port: 8080 }\n",
            "",
        )
        .replace(
            "[api.example.com]\n    paths",
            "[api2.example.com]\n    paths",
        );
    let plan = store.apply_config(&doc(&edited), true).await.unwrap();
    let mut summary: Vec<_> = plan
        .changes
        .iter()
        .map(|c| format!("{:?} {} {}", c.action, c.kind, c.name))
        .collect();
    summary.sort();
    assert_eq!(summary, ["Delete service canary", "Update route api"]);
    assert_eq!(store.list_services().await.unwrap().len(), 2);

    store.apply_config(&doc(&edited), false).await.unwrap();
    let after = store.list_routes().await.unwrap().remove(0);
    assert_eq!(after.id, route.id);
    assert_eq!(after.hosts, ["api2.example.com"]);
    assert_eq!(store.list_plugins().await.unwrap().len(), 3);
}

#[tokio::test]
async fn declarative_apply_leaves_absent_sections_and_guards_references() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    store.apply_config(&doc(DECLARATIVE), false).await.unwrap();

    // Only routes managed: consumers, certificates and global plugins stay.
    let routes_only = "raahi_config: 1\nroutes:\n  - { name: other, service: canary }\n";
    let report = store.apply_config(&doc(routes_only), false).await.unwrap();
    assert_eq!(report.changes.len(), 2, "{:?}", report.changes); // -api +other
    assert_eq!(store.list_consumers().await.unwrap().len(), 1);
    assert_eq!(store.list_certificates().await.unwrap().len(), 1);
    assert_eq!(store.list_services().await.unwrap().len(), 2);

    // Dropping a service that an unmanaged route still uses fails atomically.
    let services_only = "raahi_config: 1\nservices:\n  - { name: api }\n";
    let err = store
        .apply_config(&doc(services_only), false)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("canary") && err.contains("other"), "{err}");
    assert_eq!(store.list_services().await.unwrap().len(), 2);
    assert_eq!(store.list_all_targets().await.unwrap().len(), 3);

    // Routes in the file can't reference unknown services.
    let dangling = "raahi_config: 1\nroutes:\n  - { name: x, service: nope }\n";
    let err = store.apply_config(&doc(dangling), false).await.unwrap_err();
    assert!(err.to_string().contains("nope"), "{err}");

    let dup = "raahi_config: 1\nconsumers:\n  - { username: a }\n  - { username: a }\n";
    assert!(store.apply_config(&doc(dup), false).await.is_err());
    let version = "raahi_config: 2\n";
    assert!(store.apply_config(&doc(version), false).await.is_err());
}

#[tokio::test]
async fn declarative_apply_keeps_omitted_secrets() {
    let store = Store::connect(&tmp_db()).await.unwrap();
    let with_secret = r#"
raahi_config: 1
consumers:
  - username: alice
    credentials:
      - { type: basic-auth, identifier: alice, secret: "$2b$04$hash" }
"#;
    store.apply_config(&doc(with_secret), false).await.unwrap();
    // A dump has no secret; applying it keeps the stored one.
    let without = with_secret.replace(", secret: \"$2b$04$hash\"", "");
    let report = store.apply_config(&doc(&without), false).await.unwrap();
    assert!(report.changes.is_empty(), "{:?}", report.changes);
    let cred = store.list_all_credentials().await.unwrap().remove(0);
    assert_eq!(cred.secret.as_deref(), Some("$2b$04$hash"));

    // A new credential without its secret is rejected.
    let new = without.replace("identifier: alice", "identifier: bob");
    let err = store.apply_config(&doc(&new), false).await.unwrap_err();
    assert!(err.to_string().contains("secret is required"), "{err}");
}

#[tokio::test]
async fn settings_http3_defaults_persists_and_roundtrips_import_export() {
    let store = Store::connect(&tmp_db()).await.unwrap();

    // Defaults to false on fresh store and snapshot.
    let initial = store.get_settings().await.unwrap();
    assert!(!initial.http3_enabled);
    assert!(!store.build_snapshot().await.unwrap().settings.http3_enabled);

    // Updating to true persists and updates the snapshot.
    let updated = store
        .update_settings(&SettingsSpec {
            proxy_http_addr: initial.proxy_http_addr.clone(),
            proxy_https_addr: initial.proxy_https_addr.clone(),
            admin_addr: initial.admin_addr.clone(),
            default_lb: initial.default_lb,
            active_certificate_id: initial.active_certificate_id,
            http3_enabled: true,
        })
        .await
        .unwrap();
    assert!(updated.http3_enabled);
    assert!(store.get_settings().await.unwrap().http3_enabled);
    assert!(store.build_snapshot().await.unwrap().settings.http3_enabled);

    // Export/import roundtrip preserves http3_enabled: true.
    let exported = serde_json::json!({
        "raahi_export_version": 1,
        "settings": store.get_settings().await.unwrap(),
    });
    let doc_true: ImportDoc = serde_json::from_value(exported).unwrap();
    let other = Store::connect(&tmp_db()).await.unwrap();
    other.import(&doc_true).await.unwrap();
    assert!(other.get_settings().await.unwrap().http3_enabled);
    assert!(other.build_snapshot().await.unwrap().settings.http3_enabled);

    // Importing a legacy payload without http3_enabled defaults it to false.
    let legacy_doc: ImportDoc = serde_json::from_value(serde_json::json!({
        "raahi_export_version": 1,
        "settings": {
            "proxy_http_addr": "0.0.0.0:8080",
            "proxy_https_addr": "0.0.0.0:8443",
            "admin_addr": "127.0.0.1:9080",
            "default_lb": "round_robin",
            "active_certificate_id": null
        }
    }))
    .unwrap();
    other.import(&legacy_doc).await.unwrap();
    assert!(!other.get_settings().await.unwrap().http3_enabled);
    assert!(!other.build_snapshot().await.unwrap().settings.http3_enabled);
}

#[tokio::test]
async fn unchanged_discovery_refresh_preserves_config_version_and_hash() {
    // R8-1: Routine discovery refreshes that only advance `last_seen_at` must NOT
    // increment `settings.config_version` or perturb `compute_config_hash`, while an
    // actual endpoint attribute change MUST increment `config_version` and change the hash.
    let store = Store::connect(&tmp_db()).await.unwrap();
    let cfg = doc(
        "raahi_config: 1\nservices:\n  - name: api\n    discovery: [{name: dns, provider: dns, config: {hostname: api.internal}}]\n",
    );
    store.apply_config(&cfg, false).await.unwrap();
    let svc = store.list_services().await.unwrap().remove(0);
    let src = store.list_discovery_sources().await.unwrap().remove(0);

    let ep = DiscoveredEndpoint {
        key: "10.0.0.1:8080".into(),
        host: "10.0.0.1".into(),
        port: 8080,
        weight: 100,
        priority: 0,
        metadata: Default::default(),
    };
    let r1 = store
        .reconcile_discovery(&src, std::slice::from_ref(&ep), "1", chrono::Utc::now())
        .await
        .unwrap();
    assert!(r1.changed);

    let (cfg_ver_before, _, _) = store.committed_versions().await.unwrap();
    let snap_before = store.build_cluster_snapshot("inc-1", 1, 0).await.unwrap();
    let seen_before = store.list_targets_for(svc.id).await.unwrap()[0].last_seen_at;

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let r2 = store
        .reconcile_discovery(&src, std::slice::from_ref(&ep), "2", chrono::Utc::now())
        .await
        .unwrap();
    assert!(!r2.changed);

    let seen_after = store.list_targets_for(svc.id).await.unwrap()[0].last_seen_at;
    assert_ne!(
        seen_after, seen_before,
        "observation timestamp should advance"
    );
    let (cfg_ver_after, _, _) = store.committed_versions().await.unwrap();
    assert_eq!(
        cfg_ver_after, cfg_ver_before,
        "R8-1: unchanged discovery refresh must not bump settings.config_version"
    );
    let snap_after = store.build_cluster_snapshot("inc-1", 1, 0).await.unwrap();
    assert_eq!(
        snap_after.snapshot.config_hash, snap_before.snapshot.config_hash,
        "R8-1: unchanged discovery refresh must produce an identical config_hash"
    );

    // Changing weight MUST bump config_version and change config_hash.
    let mut ep_changed = ep;
    ep_changed.weight = 250;
    let r3 = store
        .reconcile_discovery(&src, &[ep_changed], "3", chrono::Utc::now())
        .await
        .unwrap();
    assert!(r3.changed);
    let (cfg_ver_changed, _, _) = store.committed_versions().await.unwrap();
    assert!(cfg_ver_changed > cfg_ver_before);
    let snap_changed = store.build_cluster_snapshot("inc-1", 1, 0).await.unwrap();
    assert_ne!(
        snap_changed.snapshot.config_hash,
        snap_before.snapshot.config_hash
    );
}

#[tokio::test]
async fn superseded_acme_issuance_and_failure_cannot_overwrite_declarative_replacement() {
    // R8-2: Claiming an ACME certificate binds issuance to its (sni, acme_config, acme_status).
    // Replacing the certificate declaratively (manual cert or domain change) must cause both
    // obsolete issuance commits and obsolete failure statuses to be discarded.
    let store = Store::connect(&tmp_db()).await.unwrap();
    let acme_cfg = AcmeConfig {
        directory_url: "staging".into(),
        challenge: AcmeChallenge::TlsAlpn01,
        email: Some("ops@example.com".into()),
    };
    let cert = store
        .create_certificate(&CertificateSpec {
            name: "site-cert".into(),
            sni: vec!["old.example.com".into()],
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_config: Some(acme_cfg.clone()),
        })
        .await
        .unwrap();
    let (_, cert_ver_before_claim, _) = store.committed_versions().await.unwrap();

    let mut issuing = AcmeStatus::pending();
    issuing.state = AcmeState::Issuing;
    issuing.last_attempt = Some(chrono::Utc::now());
    let claim = store
        .try_claim_acme_certificate_checked(
            cert.id,
            &cert.sni,
            &acme_cfg,
            &issuing,
            chrono::Utc::now() - chrono::Duration::hours(1),
        )
        .await
        .unwrap()
        .expect("ACME claim should succeed");
    // R8-1 bonus: status-only claim must not bump settings.cert_version.
    let (_, cert_ver_after_claim, _) = store.committed_versions().await.unwrap();
    assert_eq!(cert_ver_after_claim, cert_ver_before_claim);

    // Replace declaratively with a manual certificate for `new.example.com`.
    let manual = doc(
        "raahi_config: 1\ncertificates:\n  - name: site-cert\n    sni: [new.example.com]\n    cert_pem: MANUAL-CERT\n    key_pem: MANUAL-KEY\n",
    );
    store.apply_config(&manual, false).await.unwrap();

    let mut issued = issuing.clone();
    issued.state = AcmeState::Issued;
    assert!(
        !store
            .update_acme_certificate_if_claimed(&claim, "OLD-ACME-CERT", "OLD-ACME-KEY", &issued)
            .await
            .unwrap(),
        "R8-2: superseded ACME issuance must not overwrite manual declarative cert"
    );
    let mut failed = issuing.clone();
    failed.state = AcmeState::Failed;
    failed.last_error = Some("timeout".into());
    assert!(
        !store
            .update_certificate_acme_status_if_claimed(&claim, &failed)
            .await
            .unwrap(),
        "R8-2: obsolete ACME failure status must not overwrite manual cert status"
    );
    let live = store.get_certificate(cert.id).await.unwrap().unwrap();
    assert_eq!(live.cert_pem, "MANUAL-CERT");
    assert_eq!(live.key_pem, "MANUAL-KEY");
    assert_eq!(live.sni, vec!["new.example.com".to_string()]);
    assert!(live.acme_config.is_none());
    assert!(live.acme_status.is_none());

    // Repeat with ACME-to-ACME domain change (`a.example.com` -> `b.example.com`).
    let acme_a = doc(
        "raahi_config: 1\ncertificates:\n  - name: site-cert\n    sni: [a.example.com]\n    acme_config: { directory_url: staging, challenge: tls-alpn-01, email: ops@example.com }\n",
    );
    store.apply_config(&acme_a, false).await.unwrap();
    let claim2 = store
        .try_claim_acme_certificate_checked(
            cert.id,
            &["a.example.com".to_string()],
            &acme_cfg,
            &issuing,
            chrono::Utc::now() - chrono::Duration::hours(1),
        )
        .await
        .unwrap()
        .expect("second ACME claim");

    let acme_b = doc(
        "raahi_config: 1\ncertificates:\n  - name: site-cert\n    sni: [b.example.com]\n    acme_config: { directory_url: staging, challenge: tls-alpn-01, email: ops@example.com }\n",
    );
    store.apply_config(&acme_b, false).await.unwrap();
    assert!(
        !store
            .update_acme_certificate_if_claimed(&claim2, "STALE-A-CERT", "STALE-A-KEY", &issued)
            .await
            .unwrap(),
        "R8-2: superseded ACME issuance for old domain must be discarded"
    );
    assert!(
        !store
            .update_certificate_acme_status_if_claimed(&claim2, &failed)
            .await
            .unwrap(),
        "R8-2: obsolete ACME failure status for old domain must be discarded"
    );
}

#[tokio::test]
async fn backup_imported_acme_certificates_claim_and_renew_despite_json_key_reordering() {
    // R9-1: Exporting and importing ACME certificates through `serde_json::Value`
    // persists sorted JSON keys (`{"challenge":...,"directory_url":...}`) instead of
    // typed struct field order (`{"directory_url":...,"challenge":...}`). Checked ACME
    // claim acquisition must compare semantically and still guard against stale writes.
    let src_store = Store::connect(&tmp_db()).await.unwrap();
    let cfg_with_email = AcmeConfig {
        directory_url: "staging".into(),
        challenge: AcmeChallenge::TlsAlpn01,
        email: Some("ops@example.com".into()),
    };
    let cfg_no_email = AcmeConfig {
        directory_url: "staging".into(),
        challenge: AcmeChallenge::Dns01,
        email: None,
    };
    src_store
        .create_certificate(&CertificateSpec {
            name: "imported-with-email".into(),
            sni: vec!["email.example.com".into()],
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_config: Some(cfg_with_email.clone()),
        })
        .await
        .unwrap();
    src_store
        .create_certificate(&CertificateSpec {
            name: "imported-no-email".into(),
            sni: vec!["noemail.example.com".into()],
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_config: Some(cfg_no_email.clone()),
        })
        .await
        .unwrap();

    // Build an ImportDoc using serde_json::Value (reordering keys alphabetically & redacting key_pem).
    let exported_certs: Vec<serde_json::Value> = src_store
        .list_certificates()
        .await
        .unwrap()
        .into_iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "sni": c.sni,
                "cert_pem": c.cert_pem,
                "key_pem": "",
                "acme_config": serde_json::to_value(&c.acme_config).unwrap(),
            })
        })
        .collect();
    let backup_doc = ImportDoc {
        raahi_export_version: 1,
        services: vec![],
        discovery_sources: vec![],
        routes: vec![],
        stream_routes: vec![],
        plugins: vec![],
        consumers: vec![],
        certificates: exported_certs,
        wasm_modules: vec![],
        settings: None,
        acme: None,
    };

    let restored = Store::connect(&tmp_db()).await.unwrap();
    let report = restored.import(&backup_doc).await.unwrap();
    assert_eq!(report.certificates, 2);

    // Reload typed certificates from the restored store and acquire checked claims on both!
    let mut issuing = AcmeStatus::pending();
    issuing.state = AcmeState::Issuing;
    issuing.last_attempt = Some(chrono::Utc::now());
    let mut issued = issuing.clone();
    issued.state = AcmeState::Issued;

    for cert in restored.list_certificates().await.unwrap() {
        let acme_cfg = cert.acme_config.as_ref().expect("imported acme_config");
        let claim = restored
            .try_claim_acme_certificate_checked(
                cert.id,
                &cert.sni,
                acme_cfg,
                &issuing,
                chrono::Utc::now() - chrono::Duration::hours(1),
            )
            .await
            .unwrap()
            .expect("R9-1: checked claim must succeed for backup-imported ACME certificate");

        assert!(
            restored
                .update_acme_certificate_if_claimed(&claim, "NEW-CERT", "NEW-KEY", &issued)
                .await
                .unwrap(),
            "R9-1: committing issued PEM with claim captured from imported cert must succeed"
        );
        // Re-using the same consumed claim must fail (R8-2 concurrency guarantee preserved!).
        assert!(
            !restored
                .update_acme_certificate_if_claimed(&claim, "STALE-CERT", "STALE-KEY", &issued)
                .await
                .unwrap(),
            "R8-2/R9-1: superseded claim must still be rejected"
        );
        let live = restored.get_certificate(cert.id).await.unwrap().unwrap();
        assert_eq!(live.cert_pem, "NEW-CERT");
        assert_eq!(live.key_pem, "NEW-KEY");
    }
}

#[tokio::test]
async fn declarative_apply_covers_settings_acme_wasm_and_auth_with_roundtrip_noop() {
    let store = Store::connect(&tmp_db()).await.unwrap();

    // Minimal valid WASM binary header (`\0asm\x01\0\0\0`) base64-encoded.
    let wasm_b64 = "AGFzbQEAAAA=";
    let full = format!(
        r#"
raahi_config: 1
settings:
  proxy_http_addr: "0.0.0.0:8088"
  proxy_https_addr: "0.0.0.0:8448"
  admin_addr: "127.0.0.1:9088"
  default_lb: random
  http3_enabled: true
  active_certificate: main-cert
acme:
  cloudflare_api_token: "cf-secret-token"
  eab:
    - directory_url: "https://acme.zerossl.com/v2/DV90"
      key_id: "eab-kid-1"
      hmac_key: "dGVzdC1obWFjLWtleQ"
wasm_modules:
  - name: tag-header
    description: "adds a header"
    wasm_base64: "{wasm_b64}"
auth:
  admin_token: "deadbeef-token-hash"
  sso:
    issuer: "https://idp.example.com"
    client_id: "raahi-client"
    client_secret: "sso-secret"
    label: "Corp SSO"
    auto_provision_role: viewer
    allowed_domains: ["example.com"]
  users:
    - email: "Admin@Example.com"
      name: "Primary Admin"
      role: admin
      password: "$2b$04$initialhashvalue"
certificates:
  - name: main-cert
    sni: ["app.example.com"]
    acme_config:
      directory_url: "https://acme.zerossl.com/v2/DV90"
      challenge: dns-01
      email: "ops@example.com"
services:
  - name: app
    targets:
      - {{ host: 127.0.0.1, port: 8000 }}
routes:
  - name: app
    service: app
    hosts: ["app.example.com"]
    paths: ["/"]
    plugins:
      - type: wasm
        config: {{ module: tag-header }}
"#
    );

    let report = store.apply_config(&doc(&full), false).await.unwrap();
    assert!(report.touched("settings"));
    assert!(report.listeners_changed);
    assert!(report.active_cert_changed);
    assert!(report.touched("acme"));
    assert!(report.touched("acme_eab"));
    assert!(report.touched("wasm_module"));
    assert!(report.touched("admin_token"));
    assert!(report.touched("sso"));
    assert!(report.touched("user"));

    let settings = store.get_settings().await.unwrap();
    assert_eq!(settings.proxy_http_addr, "0.0.0.0:8088");
    assert_eq!(settings.proxy_https_addr.as_deref(), Some("0.0.0.0:8448"));
    assert_eq!(settings.admin_addr, "127.0.0.1:9088");
    assert_eq!(settings.default_lb, LbAlgorithm::Random);
    assert!(settings.http3_enabled);
    assert!(settings.active_certificate_id.is_some());
    assert_eq!(
        store.get_cloudflare_api_token().await.unwrap().as_deref(),
        Some("cf-secret-token")
    );
    let eabs = store.list_acme_eab().await.unwrap();
    assert_eq!(eabs.len(), 1);
    assert_eq!(eabs[0].key_id, "eab-kid-1");
    assert_eq!(store.list_wasm_modules().await.unwrap().len(), 1);

    let auth_snap = store.read_primary_auth_snapshot().await.unwrap();
    assert_eq!(
        auth_snap.admin_token_hash.as_deref(),
        Some("deadbeef-token-hash")
    );
    assert!(auth_snap.has_users);
    assert_eq!(
        auth_snap.sso.as_ref().unwrap().issuer,
        "https://idp.example.com"
    );

    // Dump omits all secrets/binaries, and re-applying across YAML, HUML, and JSON is a no-op.
    let dumped = store.current_config().await.unwrap();
    for format in [ConfigFormat::Yaml, ConfigFormat::Huml, ConfigFormat::Json] {
        let text = render_config(&dumped, format).unwrap();
        assert!(
            !text.contains("cf-secret-token"),
            "{format:?} leaked cf token"
        );
        assert!(
            !text.contains("dGVzdC1obWFjLWtleQ"),
            "{format:?} leaked EAB hmac"
        );
        assert!(!text.contains("sso-secret"), "{format:?} leaked SSO secret");
        assert!(
            !text.contains("deadbeef-token-hash"),
            "{format:?} leaked admin token"
        );
        assert!(
            !text.contains("initialhashvalue"),
            "{format:?} leaked password hash"
        );
        assert!(!text.contains(wasm_b64), "{format:?} leaked wasm payload");

        let back = parse_config(&text, format).unwrap();
        let again = store.apply_config(&back, false).await.unwrap();
        assert!(again.changes.is_empty(), "{format:?}: {:?}", again.changes);
    }

    // Password update revokes existing sessions for that user and bumps auth_version.
    let admin = store
        .get_user_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap();
    store
        .create_session("sess-hash-1", admin.id, chrono::Duration::hours(1))
        .await
        .unwrap();
    assert!(store.session_user("sess-hash-1").await.unwrap().is_some());
    let auth_ver_before = store.auth_version().await.unwrap();
    let pw_change = r#"
raahi_config: 1
auth:
  users:
    - email: "admin@example.com"
      name: "Primary Admin"
      role: admin
      password: "$2b$04$rotatedhashvalue"
"#;
    store.apply_config(&doc(pw_change), false).await.unwrap();
    assert!(store.session_user("sess-hash-1").await.unwrap().is_none());
    assert!(store.auth_version().await.unwrap() > auth_ver_before);

    // Removing the last admin is rejected atomically.
    let wipe_admin = "raahi_config: 1\nauth:\n  users: []\n";
    let err = store
        .apply_config(&doc(wipe_admin), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("last admin"), "{err}");

    // Dropping a WASM module still referenced by an unmanaged plugin is rejected.
    let drop_wasm = "raahi_config: 1\nwasm_modules: []\n";
    let err = store
        .apply_config(&doc(drop_wasm), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tag-header"), "{err}");

    // Disabling SSO and clearing admin_token works cleanly.
    let disable_sso = "raahi_config: 1\nauth:\n  admin_token: \"\"\n  sso:\n    enabled: false\n";
    let report = store.apply_config(&doc(disable_sso), false).await.unwrap();
    assert!(report.touched("admin_token") && report.touched("sso"));
    let auth_after = store.read_primary_auth_snapshot().await.unwrap();
    assert!(auth_after.admin_token_hash.is_none());
    assert!(auth_after.sso.is_none());
}
