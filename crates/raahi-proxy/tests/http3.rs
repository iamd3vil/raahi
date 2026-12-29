use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use chrono::Utc;
use pingora::server::configuration::ServerConf;
use pingora::services::background::BackgroundService;
use pingora::tls::{CertificateDer, ClientConfig, CryptoProvider, RootCertStore};
use raahi_core::{
    Certificate, LbAlgorithm, Plugin, PluginScope, PluginType, Protocol, ProxyConfig, Route,
    Service, ServiceKind, Target, TargetState,
};
use raahi_proxy::{
    CertHandle, CertStore, Http3Service, Metrics, RaahiProxy, alt_svc_header_for_addr,
    config_handle, h3 as raahi_h3, install_crypto_provider, log_channel,
};
use rcgen::{CertificateParams, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("raahi-http3-{label}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_cert(id: i64, host: &str) -> (Certificate, CertificateDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![host.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().clone();
    let model = Certificate {
        id,
        name: host.into(),
        sni: vec![host.into()],
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        acme_config: None,
        acme_status: None,
    };
    (model, der)
}

fn quic_client_config(trusted: &[CertificateDer<'static>]) -> quinn::ClientConfig {
    install_crypto_provider();
    let provider = CryptoProvider::get_default()
        .expect("rustls crypto provider installed")
        .clone();
    let mut roots = RootCertStore::empty();
    for der in trusted {
        roots.add(der.clone()).unwrap();
    }
    let mut tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg)).unwrap();
    quinn::ClientConfig::new(Arc::new(quic_crypto))
}

struct H3Client {
    conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _driver: tokio::task::JoinHandle<()>,
}

impl H3Client {
    async fn connect(
        addr: SocketAddr,
        sni: &str,
        trusted: &[CertificateDer<'static>],
    ) -> anyhow::Result<Self> {
        let ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        let conn = ep
            .connect_with(quic_client_config(trusted), addr, sni)?
            .await?;
        let (mut driver, send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(Self {
            conn,
            send_request,
            _driver: driver_task,
        })
    }

    async fn send(
        &mut self,
        method: http::Method,
        uri: &str,
        chunks: Vec<Bytes>,
    ) -> anyhow::Result<(http::StatusCode, http::HeaderMap, Bytes)> {
        self.send_with_headers(method, uri, &[], chunks).await
    }

    async fn send_with_headers(
        &mut self,
        method: http::Method,
        uri: &str,
        headers: &[(&str, &str)],
        chunks: Vec<Bytes>,
    ) -> anyhow::Result<(http::StatusCode, http::HeaderMap, Bytes)> {
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .version(http::Version::HTTP_3);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(())?;
        let mut stream = self.send_request.send_request(req).await?;
        for chunk in chunks {
            stream.send_data(chunk).await?;
        }
        stream.finish().await?;

        let resp = stream.recv_response().await?;
        let status = resp.status();
        let headers = resp.headers().clone();

        let mut body = Vec::new();
        while let Some(mut buf) = stream.recv_data().await? {
            let slice = buf.copy_to_bytes(buf.remaining());
            body.extend_from_slice(&slice);
        }
        Ok((status, headers, Bytes::from(body)))
    }

    fn close(self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"client done");
    }
}

fn build_proxy(
    cfg: ProxyConfig,
    http3_alt_svc: Option<String>,
) -> (RaahiProxy, tokio::task::JoinHandle<()>) {
    let (log_tx, mut log_rx) = log_channel();
    let log_drain = tokio::spawn(async move { while log_rx.recv().await.is_some() {} });
    let proxy = RaahiProxy {
        config: config_handle(cfg),
        metrics: Arc::new(Metrics::new()),
        log_tx,
        split_counter: Default::default(),
        http3_alt_svc,
        http3_active: None,
    };
    (proxy, log_drain)
}

fn upstream_service(id: i64, port: u16) -> (Service, Vec<Target>) {
    let now = Utc::now();
    let svc = Service {
        id,
        name: format!("svc-{id}"),
        kind: ServiceKind::Proxy,
        root: None,
        spa_fallback: false,
        protocol: Protocol::Http,
        connect_timeout_ms: 2_000,
        read_timeout_ms: 5_000,
        write_timeout_ms: 5_000,
        retries: 0,
        lb_algorithm: LbAlgorithm::RoundRobin,
        upstream_authority: None,
        tls_sni: None,
        health_path: None,
        created_at: now,
        updated_at: now,
    };
    let target = Target {
        id: id * 10,
        service_id: id,
        host: "127.0.0.1".into(),
        port,
        weight: 1,
        priority: 0,
        enabled: true,
        source_id: None,
        provider_key: None,
        state: TargetState::Active,
        metadata: BTreeMap::new(),
        last_seen_at: None,
        missing_since: None,
    };
    (svc, vec![target])
}

fn static_service(id: i64, root: PathBuf) -> Service {
    let now = Utc::now();
    Service {
        id,
        name: format!("static-{id}"),
        kind: ServiceKind::Static,
        root: Some(root.to_string_lossy().into_owned()),
        spa_fallback: false,
        protocol: Protocol::Http,
        connect_timeout_ms: 2_000,
        read_timeout_ms: 5_000,
        write_timeout_ms: 5_000,
        retries: 0,
        lb_algorithm: LbAlgorithm::RoundRobin,
        upstream_authority: None,
        tls_sni: None,
        health_path: None,
        created_at: now,
        updated_at: now,
    }
}

fn basic_route(id: i64, service_id: i64, host: &str) -> Route {
    Route {
        id,
        name: format!("route-{id}"),
        service_id,
        priority: 10,
        hosts: vec![host.into()],
        paths: vec!["/".into()],
        methods: Vec::new(),
        headers: BTreeMap::new(),
        splits: Vec::new(),
        strip_path: false,
        preserve_host: true,
        enabled: true,
    }
}

async fn spawn_mock_h1_upstream() -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>)
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(handle_h1_conn(stream));
                }
            }
        }
    });

    (addr, shutdown_tx, handle)
}

async fn read_h1_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    buf.drain(..header_end + 4);

    let mut lines = head.split("\r\n");
    let req_line = lines.next()?.to_string();
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked_body(stream, buf).await?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        while buf.len() < cl {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf.drain(..cl).collect()
    } else {
        Vec::new()
    };

    Some((method, path, headers, body))
}

async fn read_chunked_body(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = String::from_utf8_lossy(&buf[..line_end]).into_owned();
        buf.drain(..line_end + 2);
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        if size == 0 {
            while !buf.starts_with(b"\r\n") {
                let mut tmp = [0u8; 256];
                let n = stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            if buf.starts_with(b"\r\n") {
                buf.drain(..2);
            }
            return Some(out);
        }
        while buf.len() < size + 2 {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
}

async fn handle_h1_conn(mut stream: TcpStream) {
    let mut buf = Vec::new();
    while let Some((method, path, headers, body)) = read_h1_request(&mut stream, &mut buf).await {
        let proto = headers
            .get("x-forwarded-proto")
            .cloned()
            .unwrap_or_default();

        if path == "/chunked" {
            let head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain\r\n\
                 Connection: keep-alive, x-secret-hop\r\n\
                 Keep-Alive: timeout=5\r\n\
                 Proxy-Connection: keep-alive\r\n\
                 Upgrade: websocket\r\n\
                 X-Secret-Hop: drop-me\r\n\
                 X-Upstream-Proto: {proto}\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            );
            let chunked = b"6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err()
                || stream.write_all(chunked).await.is_err()
            {
                return;
            }
            continue;
        }

        if path == "/stream" {
            let head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Connection: keep-alive\r\n\
                 Keep-Alive: timeout=5\r\n\
                 X-Upstream-Proto: {proto}\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for byte in *b"wxyz" {
                let payload = vec![byte; 32 * 1024];
                let hdr = format!("{:x}\r\n", payload.len());
                if stream.write_all(hdr.as_bytes()).await.is_err()
                    || stream.write_all(&payload).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            if stream.write_all(b"0\r\n\r\n").await.is_err() {
                return;
            }
            continue;
        }

        let resp_body = if method == "POST" {
            body
        } else {
            format!("{method} {path} proto={proto}").into_bytes()
        };
        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/plain\r\n\
             X-Upstream-Proto: {proto}\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\r\n",
            resp_body.len()
        );
        if stream.write_all(head.as_bytes()).await.is_err()
            || stream.write_all(&resp_body).await.is_err()
        {
            return;
        }
    }
}

#[tokio::test]
async fn http3_proxy_get_and_post_echo_x_forwarded_proto_and_alt_svc() {
    let (upstream_addr, upstream_stop, upstream_task) = spawn_mock_h1_upstream().await;
    let (svc, targets) = upstream_service(1, upstream_addr.port());
    let mut cfg = ProxyConfig::default();
    cfg.services.insert(1, svc);
    cfg.targets.insert(1, targets);
    cfg.routes.push(basic_route(1, 1, "h3.example.test"));

    let (cert, der) = make_cert(1, "h3.example.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert], None));
    let (proxy, log_drain) = build_proxy(cfg, alt_svc_header_for_addr("0.0.0.0:8443"));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (h3_addr, h3_task) = raahi_h3::bind_and_run(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle,
        Arc::new(ServerConf::default()),
        proxy,
        shutdown_rx,
    )
    .unwrap();

    let mut client = H3Client::connect(h3_addr, "h3.example.test", &[der])
        .await
        .unwrap();

    let (status, headers, body) = client
        .send(
            http::Method::GET,
            "https://h3.example.test/hello?from=h3",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(headers["x-upstream-proto"], "https");
    assert_eq!(headers["alt-svc"], "h3=\":8443\"; ma=86400");
    assert_eq!(body.as_ref(), b"GET /hello?from=h3 proto=https");

    let chunk1 = Bytes::from(vec![b'a'; 8192]);
    let chunk2 = Bytes::from_static(b"-tail-echo");
    let mut expected = Vec::with_capacity(chunk1.len() + chunk2.len());
    expected.extend_from_slice(&chunk1);
    expected.extend_from_slice(&chunk2);

    let (status, headers, body) = client
        .send(
            http::Method::POST,
            "https://h3.example.test/echo",
            vec![chunk1, chunk2],
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(headers["x-upstream-proto"], "https");
    assert_eq!(headers["alt-svc"], "h3=\":8443\"; ma=86400");
    assert_eq!(body.as_ref(), expected.as_slice());

    let (status, headers, body) = client
        .send(
            http::Method::GET,
            "https://h3.example.test/stream",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(headers["x-upstream-proto"], "https");
    assert_eq!(headers["alt-svc"], "h3=\":8443\"; ma=86400");
    assert!(!headers.contains_key("transfer-encoding"));
    assert!(!headers.contains_key("connection"));
    assert!(!headers.contains_key("keep-alive"));
    assert_eq!(body.len(), 128 * 1024);
    assert!(body[..32 * 1024].iter().all(|&b| b == b'w'));
    assert!(body[32 * 1024..64 * 1024].iter().all(|&b| b == b'x'));
    assert!(body[64 * 1024..96 * 1024].iter().all(|&b| b == b'y'));
    assert!(body[96 * 1024..].iter().all(|&b| b == b'z'));

    client.close();
    let _ = shutdown_tx.send(true);
    let _ = upstream_stop.send(true);
    tokio::time::timeout(Duration::from_secs(5), h3_task)
        .await
        .expect("h3 shutdown timed out")
        .unwrap();
    let _ = upstream_task.await;
    log_drain.abort();
}

#[tokio::test]
async fn http3_serves_static_site_directory_and_alt_svc() {
    let dir = TempDir::new("static");
    std::fs::create_dir_all(dir.path.join("assets")).unwrap();
    std::fs::write(dir.path.join("index.html"), b"<h1>hello from h3</h1>").unwrap();
    std::fs::write(
        dir.path.join("assets/data.txt"),
        b"static-payload-over-http3",
    )
    .unwrap();

    let mut cfg = ProxyConfig::default();
    cfg.services.insert(1, static_service(1, dir.path.clone()));
    cfg.routes.push(basic_route(1, 1, "static.h3.test"));

    let (cert, der) = make_cert(1, "static.h3.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert], None));
    let (proxy, log_drain) = build_proxy(cfg, alt_svc_header_for_addr("[::]:9443"));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (h3_addr, h3_task) = raahi_h3::bind_and_run(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle,
        Arc::new(ServerConf::default()),
        proxy,
        shutdown_rx,
    )
    .unwrap();

    let mut client = H3Client::connect(h3_addr, "static.h3.test", &[der])
        .await
        .unwrap();

    let (status, headers, body) = client
        .send(http::Method::GET, "https://static.h3.test/", Vec::new())
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(headers["alt-svc"], "h3=\":9443\"; ma=86400");
    assert_eq!(body.as_ref(), b"<h1>hello from h3</h1>");

    let (status, _, body) = client
        .send(
            http::Method::GET,
            "https://static.h3.test/assets/data.txt",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body.as_ref(), b"static-payload-over-http3");

    let (status, _, _) = client
        .send(
            http::Method::GET,
            "https://static.h3.test/missing.txt",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::NOT_FOUND);

    client.close();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), h3_task)
        .await
        .expect("h3 static shutdown timed out")
        .unwrap();
    log_drain.abort();
}

#[tokio::test]
async fn http3_live_sni_cert_reload_without_restarting_endpoint() {
    let dir = TempDir::new("reload");
    std::fs::write(dir.path.join("index.html"), b"reloaded-ok").unwrap();

    let mut cfg = ProxyConfig::default();
    cfg.services.insert(1, static_service(1, dir.path.clone()));
    cfg.routes.push(Route {
        id: 1,
        name: "wildcard".into(),
        service_id: 1,
        priority: 10,
        hosts: vec!["one.h3.test".into(), "two.h3.test".into()],
        paths: vec!["/".into()],
        methods: Vec::new(),
        headers: BTreeMap::new(),
        splits: Vec::new(),
        strip_path: false,
        preserve_host: true,
        enabled: true,
    });

    let (cert_a, der_a) = make_cert(1, "one.h3.test");
    let (cert_b, der_b) = make_cert(2, "two.h3.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert_a.clone()], None));
    let (proxy, log_drain) = build_proxy(cfg, None);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (h3_addr, h3_task) = raahi_h3::bind_and_run(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle.clone(),
        Arc::new(ServerConf::default()),
        proxy,
        shutdown_rx,
    )
    .unwrap();

    let mut client_a = H3Client::connect(h3_addr, "one.h3.test", &[der_a])
        .await
        .unwrap();
    let (status, _, body) = client_a
        .send(http::Method::GET, "https://one.h3.test/", Vec::new())
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body.as_ref(), b"reloaded-ok");
    client_a.close();

    // Connecting for `two.h3.test` before reloading should not validate against `der_b`.
    let pre_reload = H3Client::connect(h3_addr, "two.h3.test", std::slice::from_ref(&der_b)).await;
    assert!(pre_reload.is_err());

    // Live swap certificates on the running endpoint.
    cert_handle.store(CertStore::from_certs(vec![cert_a, cert_b], None));

    let mut client_b = H3Client::connect(h3_addr, "two.h3.test", &[der_b])
        .await
        .unwrap();
    let (status, _, body) = client_b
        .send(http::Method::GET, "https://two.h3.test/", Vec::new())
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body.as_ref(), b"reloaded-ok");
    client_b.close();

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), h3_task)
        .await
        .expect("h3 reload shutdown timed out")
        .unwrap();
    log_drain.abort();
}

#[tokio::test]
async fn http3_strips_chunked_and_hop_by_hop_headers_with_body_transform() {
    let (upstream_addr, upstream_stop, upstream_task) = spawn_mock_h1_upstream().await;
    let (svc, targets) = upstream_service(1, upstream_addr.port());
    let mut cfg = ProxyConfig::default();
    cfg.services.insert(1, svc);
    cfg.targets.insert(1, targets);
    cfg.routes.push(basic_route(1, 1, "h3.example.test"));
    cfg.plugins.push(Plugin {
        id: 1,
        plugin_type: PluginType::ResponseBodyTransform,
        scope: PluginScope::Global,
        service_id: None,
        route_id: None,
        config: serde_json::json!({
            "replace": [{ "from": "world", "to": "http3" }]
        }),
        ordering: 0,
        enabled: true,
    });

    let (cert, der) = make_cert(1, "h3.example.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert], None));
    let (proxy, log_drain) = build_proxy(cfg, alt_svc_header_for_addr("0.0.0.0:443"));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (h3_addr, h3_task) = raahi_h3::bind_and_run(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle,
        Arc::new(ServerConf::default()),
        proxy,
        shutdown_rx,
    )
    .unwrap();

    let mut client = H3Client::connect(h3_addr, "h3.example.test", &[der])
        .await
        .unwrap();

    let (status, headers, body) = client
        .send(
            http::Method::GET,
            "https://h3.example.test/chunked",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body.as_ref(), b"hello http3");
    assert_eq!(headers["x-upstream-proto"], "https");
    assert_eq!(headers["alt-svc"], "h3=\":443\"; ma=86400");
    for forbidden in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "x-secret-hop",
    ] {
        assert!(
            !headers.contains_key(forbidden),
            "forbidden hop header {forbidden} leaked into HTTP/3 response"
        );
    }

    client.close();
    let _ = shutdown_tx.send(true);
    let _ = upstream_stop.send(true);
    tokio::time::timeout(Duration::from_secs(5), h3_task)
        .await
        .expect("h3 chunked shutdown timed out")
        .unwrap();
    let _ = upstream_task.await;
    log_drain.abort();
}

#[tokio::test]
async fn http3_background_service_starts_and_shuts_down_cleanly() {
    let (cert, _der) = make_cert(1, "bg.h3.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert], None));
    let (proxy, log_drain) = build_proxy(ProxyConfig::default(), None);

    let service = Http3Service::new(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle,
        Arc::new(ServerConf::default()),
        proxy,
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        service.start(shutdown_rx).await;
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("Http3Service background shutdown timed out")
        .unwrap();
    log_drain.abort();
}

#[tokio::test]
async fn http3_short_circuit_emits_alt_svc_and_rejects_malformed_streams_cleanly() {
    let (upstream_addr, upstream_stop, upstream_task) = spawn_mock_h1_upstream().await;
    let (svc, targets) = upstream_service(1, upstream_addr.port());
    let mut cfg = ProxyConfig::default();
    cfg.services.insert(1, svc);
    cfg.targets.insert(1, targets);
    cfg.routes.push(basic_route(1, 1, "h3.example.test"));
    cfg.routes.push(Route {
        id: 2,
        name: "terminated".into(),
        service_id: 1,
        priority: 20,
        hosts: vec!["h3.example.test".into()],
        paths: vec!["/halt".into()],
        methods: Vec::new(),
        headers: BTreeMap::new(),
        splits: Vec::new(),
        strip_path: false,
        preserve_host: true,
        enabled: true,
    });
    cfg.plugins.push(Plugin {
        id: 1,
        plugin_type: PluginType::RequestTermination,
        scope: PluginScope::Route,
        service_id: None,
        route_id: Some(2),
        config: serde_json::json!({
            "status": 503,
            "message": "halted"
        }),
        ordering: 0,
        enabled: true,
    });

    let (cert, der) = make_cert(1, "h3.example.test");
    let cert_handle = CertHandle::new(CertStore::from_certs(vec![cert], None));
    let (proxy, log_drain) = build_proxy(cfg, alt_svc_header_for_addr("0.0.0.0:8443"));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (h3_addr, h3_task) = raahi_h3::bind_and_run(
        "127.0.0.1:0".parse().unwrap(),
        cert_handle,
        Arc::new(ServerConf::default()),
        proxy,
        shutdown_rx,
    )
    .unwrap();

    let mut client = H3Client::connect(h3_addr, "h3.example.test", &[der])
        .await
        .unwrap();

    // Short-circuit response emits Alt-Svc.
    let (status, headers, body) = client
        .send(
            http::Method::GET,
            "https://h3.example.test/halt",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["alt-svc"], "h3=\":8443\"; ma=86400");
    assert_eq!(body.as_ref(), b"halted\n");

    // HEAD short-circuit omits response body while keeping Content-Length and Alt-Svc.
    let (status, headers, body) = client
        .send(
            http::Method::HEAD,
            "https://h3.example.test/halt",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["alt-svc"], "h3=\":8443\"; ma=86400");
    assert_eq!(headers["content-length"], "7");
    assert!(body.is_empty());

    // Malformed connection-specific request header fails only its stream.
    let bad_hop = client
        .send_with_headers(
            http::Method::GET,
            "https://h3.example.test/ok",
            &[("connection", "keep-alive")],
            Vec::new(),
        )
        .await;
    assert!(bad_hop.is_err());

    // Truncated Content-Length body fails only its stream.
    let bad_cl = client
        .send_with_headers(
            http::Method::POST,
            "https://h3.example.test/echo",
            &[("content-length", "10")],
            vec![Bytes::from_static(b"abc")],
        )
        .await;
    assert!(bad_cl.is_err());

    // Subsequent valid requests on the same QUIC connection still succeed.
    let (status, _, body) = client
        .send(
            http::Method::GET,
            "https://h3.example.test/after",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body.as_ref(), b"GET /after proto=https");

    client.close();
    let _ = shutdown_tx.send(true);
    let _ = upstream_stop.send(true);
    tokio::time::timeout(Duration::from_secs(5), h3_task)
        .await
        .expect("h3 shutdown timed out")
        .unwrap();
    let _ = upstream_task.await;
    log_drain.abort();
}
