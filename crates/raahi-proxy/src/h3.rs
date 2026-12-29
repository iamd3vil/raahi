use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures::Stream;
use h3::error::Code;
use h3::server::RequestStream;
use pingora::apps::HttpServerApp;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::http::body_buffer::FixedBuffer;
use pingora::protocols::http::custom::CustomMessageWrite;
use pingora::protocols::http::custom::server::Session as CustomServerSession;
use pingora::protocols::http::date::get_cached_date;
use pingora::protocols::http::v1::client::http_req_header_to_wire;
use pingora::protocols::http::{HttpTask, ServerSession};
use pingora::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::{Digest, SocketDigest, TimingDigest};
use pingora::proxy::{HttpProxy, http_proxy};
use pingora::server::ShutdownWatch;
use pingora::server::configuration::ServerConf;
use pingora::services::ServiceReadyNotifier;
use pingora::services::background::BackgroundService;
use pingora::{Error, ErrorType, Result};

use crate::proxy::RaahiProxy;
use crate::tls::{CertHandle, quic_server_config};

const RETRY_BUFFER_SIZE: usize = 64 * 1024;
const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// RFC 9114 §4.2 connection-specific headers that are invalid in HTTP/3.
const H3_FORBIDDEN_HOP_HEADERS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Pingora custom server session backed by an `h3` HTTP/3 stream over `h3_quinn`.
pub struct H3ServerSession {
    req_header: RequestHeader,
    send_stream: RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv_stream: RequestStream<h3_quinn::RecvStream, Bytes>,
    conn: quinn::Connection,
    response_written: Option<Box<ResponseHeader>>,
    ended: bool,
    body_done: bool,
    pending_body: Option<Bytes>,
    pending_err: Option<pingora::BError>,
    body_read: usize,
    body_sent: usize,
    expected_content_length: Option<u64>,
    retry_buffer: Option<FixedBuffer>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    total_drain_timeout: Option<Duration>,
    digest: Digest,
    client_addr: PingoraSocketAddr,
    server_addr: PingoraSocketAddr,
}

impl H3ServerSession {
    /// Construct an HTTP/3 server session from an accepted `h3` request and QUIC connection.
    pub fn new(
        req: http::Request<()>,
        stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        conn: quinn::Connection,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> Self {
        let parsed_cl = parse_content_length(req.headers());
        let req_header = convert_h3_request(req);
        let (mut send_stream, mut recv_stream) = stream.split();

        let mut ended = false;
        let mut body_done = false;
        let mut pending_body = None;
        let mut pending_err = None;
        let mut expected_content_length = None;

        match parsed_cl {
            Ok(cl) => {
                expected_content_length = cl;
                // Probe once without blocking so requests with QUIC FIN coalesced on HEADERS
                // immediately report `is_body_empty() == true` without starving async streams.
                let mut cx = Context::from_waker(Waker::noop());
                match recv_stream.poll_recv_data(&mut cx) {
                    Poll::Ready(Ok(Some(mut buf))) => {
                        let chunk = buf.copy_to_bytes(buf.remaining());
                        if !chunk.is_empty() {
                            if cl.is_some_and(|exp| chunk.len() as u64 > exp) {
                                send_stream.stop_stream(Code::H3_MESSAGE_ERROR);
                                recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
                                ended = true;
                                body_done = true;
                                pending_err = Some(
                                    Error::explain(
                                        ErrorType::InvalidHTTPHeader,
                                        "HTTP/3 request body exceeds Content-Length",
                                    )
                                    .into_down(),
                                );
                            } else {
                                pending_body = Some(chunk);
                            }
                        }
                    }
                    Poll::Ready(Ok(None)) => {
                        body_done = true;
                        if cl.is_some_and(|exp| exp > 0) {
                            send_stream.stop_stream(Code::H3_MESSAGE_ERROR);
                            recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
                            ended = true;
                            pending_err = Some(
                                Error::explain(
                                    ErrorType::ReadError,
                                    "HTTP/3 request body ended before Content-Length",
                                )
                                .into_down(),
                            );
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        pending_err = Some(map_h3_read_err("probing HTTP/3 request body", err));
                    }
                    Poll::Pending => {}
                }
            }
            Err(msg) => {
                send_stream.stop_stream(Code::H3_MESSAGE_ERROR);
                recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
                ended = true;
                body_done = true;
                pending_err = Some(Error::explain(ErrorType::InvalidHTTPHeader, msg).into_down());
            }
        }

        let client_addr = PingoraSocketAddr::Inet(remote_addr);
        let server_addr = PingoraSocketAddr::Inet(local_addr);
        let digest = build_h3_digest(&conn, &client_addr, &server_addr);

        Self {
            req_header,
            send_stream,
            recv_stream,
            conn,
            response_written: None,
            ended,
            body_done,
            pending_body,
            pending_err,
            body_read: 0,
            body_sent: 0,
            expected_content_length,
            retry_buffer: None,
            read_timeout: None,
            write_timeout: None,
            total_drain_timeout: None,
            digest,
            client_addr,
            server_addr,
        }
    }

    fn abort_send(&mut self) {
        if !self.ended {
            self.send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
            self.ended = true;
        }
    }

    fn fail_message_error(&mut self, msg: &'static str) -> pingora::BError {
        if !self.ended {
            self.send_stream.stop_stream(Code::H3_MESSAGE_ERROR);
            self.ended = true;
        }
        if !self.body_done {
            self.recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
            self.body_done = true;
        }
        Error::explain(ErrorType::ReadError, msg).into_down()
    }

    fn record_body_chunk(&mut self, chunk: &Bytes) {
        self.body_read = self.body_read.saturating_add(chunk.len());
        if let Some(buf) = self.retry_buffer.as_mut() {
            buf.write_to_buffer(chunk);
        }
    }

    async fn read_next_nonempty_chunk(&mut self) -> Result<Option<Bytes>> {
        if let Some(err) = self.pending_err.take() {
            return Err(err);
        }
        if let Some(chunk) = self.pending_body.take() {
            self.record_body_chunk(&chunk);
            return Ok(Some(chunk));
        }
        if self.body_done {
            return Ok(None);
        }

        loop {
            let next = match self.read_timeout {
                Some(t) => match tokio::time::timeout(t, self.recv_stream.recv_data()).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Err(Error::explain(
                            ErrorType::ReadTimedout,
                            format!("reading HTTP/3 request body timed out after {t:?}"),
                        )
                        .into_down());
                    }
                },
                None => self.recv_stream.recv_data().await,
            };

            match next {
                Ok(Some(mut buf)) => {
                    let chunk = buf.copy_to_bytes(buf.remaining());
                    if chunk.is_empty() {
                        continue;
                    }
                    self.record_body_chunk(&chunk);
                    if self
                        .expected_content_length
                        .is_some_and(|exp| self.body_read as u64 > exp)
                    {
                        return Err(
                            self.fail_message_error("HTTP/3 request body exceeded Content-Length")
                        );
                    }
                    return Ok(Some(chunk));
                }
                Ok(None) => {
                    self.body_done = true;
                    if self
                        .expected_content_length
                        .is_some_and(|exp| self.body_read as u64 != exp)
                    {
                        return Err(self.fail_message_error(
                            "HTTP/3 request body ended before Content-Length",
                        ));
                    }
                    return Ok(None);
                }
                Err(err) => return Err(map_h3_read_err("reading HTTP/3 request body", err)),
            }
        }
    }
}

async fn send_with_timeout<F, T, E>(
    write_timeout: Option<Duration>,
    context: &str,
    fut: F,
) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: std::error::Error + Send + Sync + 'static,
{
    let res = match write_timeout {
        Some(t) => match tokio::time::timeout(t, fut).await {
            Ok(res) => res,
            Err(_) => {
                return Err(Error::explain(
                    ErrorType::WriteTimedout,
                    format!("{context} timed out after {t:?}"),
                )
                .into_down());
            }
        },
        None => fut.await,
    };
    res.map_err(|err| map_h3_write_err(context, err))
}

impl Drop for H3ServerSession {
    fn drop(&mut self) {
        if !self.ended {
            // `quinn::SendStream` implicitly calls `finish()` on drop; send a stream
            // reset instead so incomplete responses fail closed rather than truncating silently.
            self.send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
            self.ended = true;
        }
    }
}

#[async_trait]
impl CustomServerSession for H3ServerSession {
    fn req_header(&self) -> &RequestHeader {
        &self.req_header
    }

    fn req_header_mut(&mut self) -> &mut RequestHeader {
        &mut self.req_header
    }

    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        self.read_next_nonempty_chunk().await
    }

    async fn drain_request_body(&mut self) -> Result<()> {
        if self.body_done && self.pending_body.is_none() && self.pending_err.is_none() {
            return Ok(());
        }
        let total_drain_timeout = self.total_drain_timeout;
        let drain_fut = async {
            while self.read_next_nonempty_chunk().await?.is_some() {}
            Ok(())
        };
        match total_drain_timeout {
            Some(t) => match tokio::time::timeout(t, drain_fut).await {
                Ok(res) => res,
                Err(_) => Err(Error::explain(
                    ErrorType::ReadTimedout,
                    format!("draining HTTP/3 request body timed out after {t:?}"),
                )
                .into_down()),
            },
            None => drain_fut.await,
        }
    }

    async fn write_response_header(
        &mut self,
        mut resp: Box<ResponseHeader>,
        end: bool,
    ) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        if resp.status.is_informational() {
            // `h3` sends a single response header section per stream.
            tracing::debug!(status = %resp.status, "ignoring informational 1xx header on HTTP/3");
            return Ok(());
        }
        if self.response_written.is_some() {
            tracing::warn!("HTTP/3 response header already sent; ignoring duplicate header");
            return Ok(());
        }

        if !resp.headers.contains_key(http::header::DATE) {
            resp.insert_header(http::header::DATE, get_cached_date())?;
        }
        strip_h3_hop_by_hop_response_headers(&mut resp);

        let http_resp = http::Response::from_parts(resp.as_owned_parts(), ());
        let write_timeout = self.write_timeout;
        if let Err(err) = send_with_timeout(
            write_timeout,
            "writing HTTP/3 response header",
            self.send_stream.send_response(http_resp),
        )
        .await
        {
            self.abort_send();
            return Err(err);
        }

        self.response_written = Some(resp);
        if end {
            self.finish().await?;
        }
        Ok(())
    }

    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, end: bool) -> Result<()> {
        self.write_response_header(Box::new(resp.clone()), end)
            .await
    }

    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        if self.ended {
            tracing::warn!("attempted to write HTTP/3 body after stream finished; dropping");
            return Ok(());
        }
        if self.response_written.is_none() {
            return Err(Error::explain(
                ErrorType::InternalError,
                "attempted to write HTTP/3 response body before header",
            ));
        }
        let len = data.len();
        if len > 0 {
            let write_timeout = self.write_timeout;
            if let Err(err) = send_with_timeout(
                write_timeout,
                "writing HTTP/3 response body",
                self.send_stream.send_data(data),
            )
            .await
            {
                self.abort_send();
                return Err(err);
            }
            self.body_sent = self.body_sent.saturating_add(len);
        }
        if end {
            self.finish().await?;
        }
        Ok(())
    }

    async fn write_trailers(&mut self, mut trailers: http::HeaderMap) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        if self.response_written.is_none() {
            return Err(Error::explain(
                ErrorType::InternalError,
                "attempted to write HTTP/3 trailers before header",
            ));
        }
        strip_h3_forbidden_header_map(&mut trailers);
        if !trailers.is_empty() {
            let write_timeout = self.write_timeout;
            if let Err(err) = send_with_timeout(
                write_timeout,
                "writing HTTP/3 trailers",
                self.send_stream.send_trailers(trailers),
            )
            .await
            {
                self.abort_send();
                return Err(err);
            }
        }
        self.finish().await
    }

    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        let mut end_stream = false;
        for task in tasks {
            let task_end = match task {
                HttpTask::Header(header, end) => {
                    self.write_response_header(header, end).await?;
                    end
                }
                HttpTask::Body(Some(data), end) => {
                    if !data.is_empty() {
                        self.write_body(data, end).await?;
                    }
                    end
                }
                HttpTask::Body(None, end) => end,
                HttpTask::UpgradedBody(..) => {
                    return Error::e_explain(
                        ErrorType::InternalError,
                        "upgraded body is not supported on HTTP/3 session",
                    );
                }
                HttpTask::Trailer(Some(trailers)) => {
                    self.write_trailers(*trailers).await?;
                    true
                }
                HttpTask::Trailer(None) | HttpTask::Done => true,
                HttpTask::Failed(err) => return Err(err),
            };
            end_stream |= task_end;
        }
        if end_stream {
            self.finish().await?;
        }
        Ok(end_stream)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    fn get_read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    fn get_write_timeout(&self) -> Option<Duration> {
        self.write_timeout
    }

    fn set_total_drain_timeout(&mut self, timeout: Option<Duration>) {
        self.total_drain_timeout = timeout;
    }

    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.total_drain_timeout
    }

    fn request_summary(&self) -> String {
        let host = self
            .req_header
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        format!(
            "{} {}, host: {}",
            self.req_header.method,
            self.req_header.uri.path(),
            host
        )
    }

    fn response_written(&self) -> Option<&ResponseHeader> {
        self.response_written.as_deref()
    }

    async fn shutdown(&mut self, _code: u32, _ctx: &str) {
        if !self.ended {
            self.send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
            self.ended = true;
        }
        if !self.body_done {
            self.recv_stream.stop_sending(Code::H3_INTERNAL_ERROR);
            self.body_done = true;
        }
    }

    async fn abandon(&mut self, _ctx: &str) {
        if !self.ended {
            self.send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
            self.ended = true;
        }
        if !self.body_done {
            self.recv_stream.stop_sending(Code::H3_INTERNAL_ERROR);
            self.body_done = true;
        }
    }

    fn is_body_done(&mut self) -> bool {
        self.is_body_empty()
            || (self.body_done && self.pending_body.is_none() && self.pending_err.is_none())
    }

    async fn finish(&mut self) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        let write_timeout = self.write_timeout;
        if let Err(err) = send_with_timeout(
            write_timeout,
            "finishing HTTP/3 response stream",
            self.send_stream.finish(),
        )
        .await
        {
            self.abort_send();
            return Err(err);
        }
        self.ended = true;
        Ok(())
    }

    fn is_body_empty(&mut self) -> bool {
        if self.body_read > 0 || self.pending_body.is_some() || self.pending_err.is_some() {
            return false;
        }
        if self.body_done {
            return true;
        }
        if self
            .req_header
            .headers
            .get(http::header::CONTENT_LENGTH)
            .is_some_and(|cl| cl.as_bytes() == b"0")
        {
            return true;
        }
        // RFC 9110: GET/HEAD/OPTIONS/TRACE carry no request body unless explicitly signaled
        // or already present; avoids sending spurious `Transfer-Encoding: chunked` upstream
        // if QUIC FIN arrives in a subsequent packet after HEADERS.
        matches!(
            self.req_header.method,
            http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::TRACE
        ) && !self
            .req_header
            .headers
            .contains_key(http::header::CONTENT_LENGTH)
            && !self
                .req_header
                .headers
                .contains_key(http::header::TRANSFER_ENCODING)
    }

    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.is_body_done() {
            let err = self.conn.closed().await;
            return Err(Error::because(
                ErrorType::ConnectionClosed,
                "HTTP/3 connection closed while idling",
                err,
            )
            .into_down());
        }
        self.read_body_bytes().await
    }

    fn body_bytes_sent(&self) -> usize {
        self.body_sent
    }

    fn body_bytes_read(&self) -> usize {
        self.body_read
    }

    fn digest(&self) -> Option<&Digest> {
        Some(&self.digest)
    }

    fn digest_mut(&mut self) -> Option<&mut Digest> {
        Some(&mut self.digest)
    }

    fn client_addr(&self) -> Option<&PingoraSocketAddr> {
        Some(&self.client_addr)
    }

    fn server_addr(&self) -> Option<&PingoraSocketAddr> {
        Some(&self.server_addr)
    }

    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        let mut h1 = self.req_header.clone();
        h1.set_version(http::Version::HTTP_11);
        http_req_header_to_wire(&h1)
            .map(|buf| buf.freeze())
            .unwrap_or_default()
    }

    fn enable_retry_buffering(&mut self) {
        if self.retry_buffer.is_none() {
            self.retry_buffer = Some(FixedBuffer::new(RETRY_BUFFER_SIZE));
        }
    }

    fn retry_buffer_truncated(&self) -> bool {
        self.retry_buffer
            .as_ref()
            .is_some_and(FixedBuffer::is_truncated)
    }

    fn get_retry_buffer(&self) -> Option<Bytes> {
        self.retry_buffer.as_ref().and_then(|buf| {
            if buf.is_truncated() {
                None
            } else {
                buf.get_buffer()
            }
        })
    }

    async fn finish_custom(&mut self) -> Result<()> {
        self.finish().await
    }

    fn take_custom_message_reader(
        &mut self,
    ) -> Option<Box<dyn Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>> {
        None
    }

    fn restore_custom_message_reader(
        &mut self,
        _reader: Box<dyn Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>,
    ) -> Result<()> {
        Ok(())
    }

    fn take_custom_message_writer(&mut self) -> Option<Box<dyn CustomMessageWrite>> {
        None
    }

    fn restore_custom_message_writer(
        &mut self,
        _writer: Box<dyn CustomMessageWrite>,
    ) -> Result<()> {
        Ok(())
    }
}

/// Pingora [`BackgroundService`] running Raahi's QUIC + HTTP/3 listener.
pub struct Http3Service {
    pub addr: SocketAddr,
    pub cert_handle: CertHandle,
    pub server_conf: Arc<ServerConf>,
    proxy: Mutex<Option<RaahiProxy>>,
    bind_failed: Option<Arc<std::sync::atomic::AtomicBool>>,
    active: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Http3Service {
    /// Create a new HTTP/3 listener service bound to `addr`.
    pub fn new(
        addr: SocketAddr,
        cert_handle: CertHandle,
        server_conf: Arc<ServerConf>,
        proxy: RaahiProxy,
    ) -> Self {
        Self {
            addr,
            cert_handle,
            server_conf,
            proxy: Mutex::new(Some(proxy)),
            bind_failed: None,
            active: None,
        }
    }

    /// Attach a shared health flag set to `true` if QUIC/UDP startup binding fails (R4-7).
    pub fn with_bind_failed_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.bind_failed = Some(flag);
        self
    }

    /// Attach a shared runtime activity flag set to `true` only while the QUIC UDP
    /// endpoint is bound and serving, gating `Alt-Svc` advertisement (R5-11).
    pub fn with_active_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.active = Some(flag);
        self
    }

    fn mark_bind_failed(&self) {
        if let Some(flag) = &self.bind_failed {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
        if let Some(flag) = &self.active {
            flag.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    fn set_active(&self, active: bool) {
        if let Some(flag) = &self.active {
            flag.store(active, std::sync::atomic::Ordering::Release);
        }
    }

    fn prepare_runtime(&self) -> Option<(quinn::Endpoint, SocketAddr, Arc<HttpProxy<RaahiProxy>>)> {
        let quic_cfg = match quic_server_config(self.cert_handle.clone()) {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::error!(error = %err, "failed to build QUIC TLS config for HTTP/3 service");
                self.mark_bind_failed();
                return None;
            }
        };
        let endpoint = match quinn::Endpoint::server(quic_cfg, self.addr) {
            Ok(ep) => ep,
            Err(err) => {
                tracing::error!(addr = %self.addr, error = %err, "failed to bind HTTP/3 UDP endpoint");
                self.mark_bind_failed();
                return None;
            }
        };
        let bound_addr = endpoint.local_addr().unwrap_or(self.addr);
        let Some(proxy) = self.proxy.lock().expect("http3 proxy lock").take() else {
            tracing::error!("Http3Service started more than once");
            return None;
        };
        let http_proxy = Arc::new(http_proxy(&self.server_conf, proxy));
        self.set_active(true);
        tracing::info!(addr = %bound_addr, "HTTP/3 QUIC listener started");
        Some((endpoint, bound_addr, http_proxy))
    }
}

/// Bind an HTTP/3 endpoint on `addr` (including ephemeral `:0`) and spawn the accept loop.
///
/// Returns the actual bound UDP socket address and the background task handle.
pub fn bind_and_run(
    addr: SocketAddr,
    cert_handle: CertHandle,
    server_conf: Arc<ServerConf>,
    proxy: RaahiProxy,
    shutdown: ShutdownWatch,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let quic_cfg = quic_server_config(cert_handle)?;
    let endpoint = quinn::Endpoint::server(quic_cfg, addr)?;
    let local_addr = endpoint.local_addr()?;
    let http_proxy = Arc::new(http_proxy(&server_conf, proxy));
    let handle = tokio::spawn(run_endpoint(endpoint, local_addr, http_proxy, shutdown));
    Ok((local_addr, handle))
}

#[async_trait]
impl BackgroundService for Http3Service {
    async fn start_with_ready_notifier(
        &self,
        shutdown: ShutdownWatch,
        ready_notifier: ServiceReadyNotifier,
    ) {
        let prepared = self.prepare_runtime();
        ready_notifier.notify_ready();
        if let Some((endpoint, bound_addr, http_proxy)) = prepared {
            run_endpoint(endpoint, bound_addr, http_proxy, shutdown).await;
            self.set_active(false);
        }
    }

    async fn start(&self, shutdown: ShutdownWatch) {
        if let Some((endpoint, bound_addr, http_proxy)) = self.prepare_runtime() {
            run_endpoint(endpoint, bound_addr, http_proxy, shutdown).await;
            self.set_active(false);
        }
    }
}

async fn run_endpoint(
    endpoint: quinn::Endpoint,
    bound_addr: SocketAddr,
    http_proxy: Arc<HttpProxy<RaahiProxy>>,
    mut shutdown: ShutdownWatch,
) {
    let mut conn_tasks = tokio::task::JoinSet::new();

    while !*shutdown.borrow() {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let proxy = Arc::clone(&http_proxy);
                let conn_shutdown = shutdown.clone();
                conn_tasks.spawn(serve_h3_connection(incoming, bound_addr, proxy, conn_shutdown));
            }
        }
    }

    http_proxy.http_cleanup().await;

    let drain = tokio::time::timeout(SHUTDOWN_DRAIN_GRACE, async {
        while conn_tasks.join_next().await.is_some() {}
    });
    if drain.await.is_err() {
        conn_tasks.abort_all();
    }

    endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
    let _ = tokio::time::timeout(SHUTDOWN_DRAIN_GRACE, endpoint.wait_idle()).await;
}

async fn serve_h3_connection(
    incoming: quinn::Incoming,
    bound_addr: SocketAddr,
    http_proxy: Arc<HttpProxy<RaahiProxy>>,
    mut shutdown: ShutdownWatch,
) {
    let local_ip = incoming.local_ip().unwrap_or_else(|| bound_addr.ip());
    let local_addr = SocketAddr::new(local_ip, bound_addr.port());
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(error = %err, "QUIC handshake failed");
            return;
        }
    };
    let remote_addr = conn.remote_address();
    let quinn_conn = conn.clone();
    let mut h3_conn = match h3::server::builder()
        .build(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(peer = %remote_addr, error = %err, "HTTP/3 connection setup failed");
            return;
        }
    };

    let mut req_tasks = tokio::task::JoinSet::new();

    loop {
        if *shutdown.borrow() {
            if let Err(err) = h3_conn.shutdown(0).await {
                tracing::debug!(peer = %remote_addr, error = %err, "HTTP/3 GOAWAY error");
            }
            break;
        }
        let resolver = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    if let Err(err) = h3_conn.shutdown(0).await {
                        tracing::debug!(peer = %remote_addr, error = %err, "HTTP/3 GOAWAY error");
                    }
                    break;
                }
                continue;
            }
            Some(_) = req_tasks.join_next(), if !req_tasks.is_empty() => continue,
            accepted = h3_conn.accept() => match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!(peer = %remote_addr, error = %err, "HTTP/3 accept closed");
                    break;
                }
            }
        };

        let proxy = Arc::clone(&http_proxy);
        let conn_clone = quinn_conn.clone();
        let req_shutdown = shutdown.clone();
        req_tasks.spawn(async move {
            let (req, mut stream) = match resolver.resolve_request().await {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::debug!(peer = %remote_addr, error = %err, "HTTP/3 resolve_request failed");
                    return;
                }
            };
            if let Err(reason) = validate_h3_request(&req) {
                tracing::debug!(peer = %remote_addr, reason, "rejecting malformed HTTP/3 request");
                stream.stop_stream(Code::H3_MESSAGE_ERROR);
                stream.stop_sending(Code::H3_MESSAGE_ERROR);
                return;
            }
            let session = H3ServerSession::new(req, stream, conn_clone, remote_addr, local_addr);
            let server_session = ServerSession::new_custom(Box::new(session));
            proxy.process_new_http(server_session, &req_shutdown).await;
        });
    }

    while req_tasks.join_next().await.is_some() {}
}

fn convert_h3_request(req: http::Request<()>) -> RequestHeader {
    let (mut parts, ()) = req.into_parts();
    if parts.method != http::Method::CONNECT && parts.uri.path_and_query().is_none() {
        let mut uri_parts = parts.uri.clone().into_parts();
        uri_parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
        if let Ok(rebuilt) = http::Uri::from_parts(uri_parts) {
            parts.uri = rebuilt;
        }
    }
    let authority_host = parts.uri.authority().map(|a| a.as_str().to_string());
    let mut req_header = RequestHeader::from(parts);
    req_header.set_version(http::Version::HTTP_3);
    if !req_header.headers.contains_key(http::header::HOST)
        && let Some(host) = authority_host
    {
        let _ = req_header.insert_header(http::header::HOST, host);
    }
    req_header
}

fn build_h3_digest(
    conn: &quinn::Connection,
    client_addr: &PingoraSocketAddr,
    server_addr: &PingoraSocketAddr,
) -> Digest {
    #[cfg(unix)]
    let socket_digest = SocketDigest::from_raw_fd(-1);
    #[cfg(windows)]
    let socket_digest = SocketDigest::from_raw_socket(0);
    let _ = socket_digest.peer_addr.set(Some(client_addr.clone()));
    let _ = socket_digest.local_addr.set(Some(server_addr.clone()));

    let server_name = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.server_name);

    let ssl_digest = Arc::new(SslDigest::new(
        "TLS_AES_128_GCM_SHA256",
        "TLSv1.3",
        server_name,
        None,
        Vec::new(),
    ));

    Digest {
        ssl_digest: Some(ssl_digest),
        timing_digest: vec![Some(TimingDigest::default())],
        proxy_digest: None,
        socket_digest: Some(Arc::new(socket_digest)),
    }
}

fn collect_connection_nominated(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|name| {
            !name.is_empty()
                && !H3_FORBIDDEN_HOP_HEADERS
                    .iter()
                    .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
        })
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Validate RFC 9114 §4.2 / §4.3.1 request header invariants that `h3` does not reject itself.
fn validate_h3_request(req: &http::Request<()>) -> std::result::Result<Option<u64>, &'static str> {
    let headers = req.headers();
    for name in H3_FORBIDDEN_HOP_HEADERS {
        if headers.contains_key(name) {
            return Err("connection-specific header is forbidden in HTTP/3");
        }
    }
    for te in headers.get_all(http::header::TE) {
        let Ok(val) = te.to_str() else {
            return Err("invalid TE header in HTTP/3");
        };
        if !val.trim().eq_ignore_ascii_case("trailers") {
            return Err("TE header in HTTP/3 may only contain trailers");
        }
    }
    let mut hosts = headers.get_all(http::header::HOST).iter();
    if let Some(host) = hosts.next() {
        if hosts.next().is_some() {
            return Err("duplicate Host header in HTTP/3");
        }
        if host.as_bytes().contains(&b'@') {
            return Err("userinfo in Host header");
        }
    }
    if req
        .uri()
        .authority()
        .is_some_and(|a| a.as_str().contains('@'))
    {
        return Err("userinfo in HTTP/3 authority");
    }
    parse_content_length(headers)
}

fn parse_content_length(
    headers: &http::HeaderMap,
) -> std::result::Result<Option<u64>, &'static str> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        let Ok(raw) = value.to_str() else {
            return Err("non-ASCII Content-Length header");
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid Content-Length header");
        }
        let n = trimmed
            .parse::<u64>()
            .map_err(|_| "Content-Length overflow")?;
        match parsed {
            Some(prev) if prev != n => return Err("conflicting Content-Length headers"),
            Some(_) => {}
            None => parsed = Some(n),
        }
    }
    Ok(parsed)
}

fn strip_h3_hop_by_hop_response_headers(header: &mut ResponseHeader) {
    for name in collect_connection_nominated(&header.headers) {
        header.remove_header(name.as_str());
    }
    for name in H3_FORBIDDEN_HOP_HEADERS {
        header.remove_header(name);
    }
    header.remove_header(http::header::TE.as_str());
}

fn strip_h3_forbidden_header_map(headers: &mut http::HeaderMap) {
    for name in collect_connection_nominated(headers) {
        if let Ok(header_name) = http::HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(header_name);
        }
    }
    for name in H3_FORBIDDEN_HOP_HEADERS {
        headers.remove(name);
    }
    headers.remove(http::header::TE);
}

fn map_h3_read_err(
    context: &str,
    err: impl std::error::Error + Send + Sync + 'static,
) -> pingora::BError {
    Error::because(ErrorType::ReadError, context.to_string(), err).into_down()
}

fn map_h3_write_err(
    context: &str,
    err: impl std::error::Error + Send + Sync + 'static,
) -> pingora::BError {
    Error::because(ErrorType::WriteError, context.to_string(), err).into_down()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_h3_request_synthesizing_host_and_root_path() {
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://api.example.com:8443")
            .version(http::Version::HTTP_3)
            .body(())
            .unwrap();
        let converted = convert_h3_request(req);
        assert_eq!(converted.version, http::Version::HTTP_3);
        assert_eq!(
            converted
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok()),
            Some("api.example.com:8443")
        );
        assert_eq!(converted.uri.path(), "/");
        assert_eq!(converted.raw_path(), b"/");
    }

    #[test]
    fn converts_h3_request_preserving_existing_host_and_query() {
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://authority.example/v1/items?page=2")
            .header(http::header::HOST, "override.example")
            .version(http::Version::HTTP_3)
            .body(())
            .unwrap();
        let converted = convert_h3_request(req);
        assert_eq!(
            converted
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok()),
            Some("override.example")
        );
        assert_eq!(converted.uri.path(), "/v1/items");
        assert_eq!(converted.raw_path(), b"/v1/items?page=2");
    }

    #[test]
    fn strips_h3_forbidden_hop_headers_and_connection_nominations() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("content-type", "text/plain").unwrap();
        resp.insert_header("connection", "keep-alive, x-custom-hop")
            .unwrap();
        resp.insert_header("keep-alive", "timeout=5").unwrap();
        resp.insert_header("proxy-connection", "keep-alive")
            .unwrap();
        resp.insert_header("transfer-encoding", "chunked").unwrap();
        resp.insert_header("upgrade", "websocket").unwrap();
        resp.insert_header("x-custom-hop", "secret").unwrap();
        resp.append_header("set-cookie", "a=1").unwrap();
        resp.append_header("set-cookie", "b=2").unwrap();

        strip_h3_hop_by_hop_response_headers(&mut resp);

        for forbidden in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "x-custom-hop",
        ] {
            assert!(
                !resp.headers.contains_key(forbidden),
                "{forbidden} should be stripped"
            );
        }
        assert_eq!(resp.headers["content-type"], "text/plain");
        let cookies: Vec<_> = resp
            .headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["a=1", "b=2"]);
    }

    #[test]
    fn pseudo_raw_h1_request_header_serializes_with_http11_version() {
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/health?ok=1")
            .version(http::Version::HTTP_3)
            .body(())
            .unwrap();
        let req_header = convert_h3_request(req);
        let mut h1 = req_header.clone();
        h1.set_version(http::Version::HTTP_11);
        let wire = http_req_header_to_wire(&h1).expect("HTTP/1.1 wire serialization");
        let text = String::from_utf8_lossy(&wire);
        assert!(text.starts_with("GET /health?ok=1 HTTP/1.1\r\n"));
        assert!(text.to_ascii_lowercase().contains("host: example.com\r\n"));
    }

    #[test]
    fn validates_rfc9114_request_headers_and_content_length() {
        let valid = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/upload")
            .header("te", "trailers")
            .header("content-length", "12")
            .header("content-length", "12")
            .body(())
            .unwrap();
        assert_eq!(validate_h3_request(&valid), Ok(Some(12)));

        for (hdr, val) in [
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("te", "gzip"),
            ("te", "trailers, deflate"),
        ] {
            let bad = http::Request::builder()
                .method(http::Method::GET)
                .uri("https://example.com/")
                .header(hdr, val)
                .body(())
                .unwrap();
            assert!(
                validate_h3_request(&bad).is_err(),
                "{hdr}: {val} should be rejected"
            );
        }

        let conflicting_cl = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/")
            .header("content-length", "5")
            .header("content-length", "10")
            .body(())
            .unwrap();
        assert!(validate_h3_request(&conflicting_cl).is_err());

        let dup_host = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.com/")
            .header("host", "example.com")
            .header("host", "example.com")
            .body(())
            .unwrap();
        assert!(validate_h3_request(&dup_host).is_err());
    }

    #[tokio::test]
    async fn occupied_udp_port_marks_bind_failed_and_suppresses_alt_svc() {
        // R4-7 & R5-11: When the HTTP/3 UDP port is already occupied, Http3Service marks
        // `bind_failed = true` and leaves `active = false`, suppressing Alt-Svc advertisement.
        crate::install_crypto_provider();
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();

        let bind_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (log_tx, _log_rx) = crate::httplog::log_channel();
        let proxy = RaahiProxy {
            config: crate::config_handle(raahi_core::ProxyConfig::default()),
            metrics: Arc::new(crate::Metrics::new()),
            log_tx,
            split_counter: Default::default(),
            http3_alt_svc: crate::alt_svc_header_for_addr(&addr.to_string()),
            http3_active: Some(active.clone()),
        };
        assert_eq!(
            proxy.effective_http3_alt_svc(),
            None,
            "Alt-Svc must be suppressed while HTTP/3 is inactive"
        );

        let svc = Http3Service::new(
            addr,
            CertHandle::new(crate::CertStore::from_certs(vec![], None)),
            Arc::new(ServerConf::default()),
            proxy,
        )
        .with_bind_failed_flag(bind_failed.clone())
        .with_active_flag(active.clone());

        assert!(svc.prepare_runtime().is_none());
        assert!(bind_failed.load(std::sync::atomic::Ordering::Acquire));
        assert!(!active.load(std::sync::atomic::Ordering::Acquire));
        drop(occupied);
    }
}
