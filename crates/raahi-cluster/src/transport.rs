//! Authenticated and encrypted UDP transport for Chitchat gossip.
//!
//! Wraps a network `tokio::net::UdpSocket` with ChaCha20-Poly1305 AEAD so every
//! Chitchat datagram (`Syn`, `SynAck`, `Ack`) is both confidential and
//! authenticated before reaching the Chitchat state machine. Packets failing
//! AEAD verification are dropped immediately.
//!
//! Cancellation safety (R2-15): a dedicated background task owns the receive
//! network socket and loopback decoder end-to-end, pushing completed
//! [`RecvOutcome`] values (with their authentic network sender address) into a
//! bounded channel. `EncryptedUdpSocket::recv()` simply awaits `mpsc::Receiver::recv`,
//! which is 100% cancellation-safe inside Chitchat's `tokio::select!` loop.
//!
//! Wire format: `[version: 1 byte (0x01)][nonce: 12 bytes][ciphertext + 16-byte tag]`
//! Additional authenticated data (AAD): `cluster_id.as_bytes()`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chitchat::ChitchatEnvelope;
use chitchat::transport::{
    RecvOutcome, SendOutcome, Socket, Transport, UdpSocket as ChitchatUdpSocket,
};
use rand::RngCore;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const WIRE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;
const MAX_UDP_PACKET: usize = 65_507;
const CODEC_TIMEOUT: Duration = Duration::from_millis(250);
const RECV_CHANNEL_CAPACITY: usize = 256;

/// AEAD-encrypted UDP transport implementing `chitchat::transport::Transport`.
pub struct EncryptedUdpTransport {
    key: [u8; 32],
    aad: Vec<u8>,
    dropped_oversized: Arc<AtomicU64>,
}

impl EncryptedUdpTransport {
    pub fn new(key: [u8; 32], cluster_id: impl Into<String>) -> Self {
        Self {
            key,
            aad: cluster_id.into().into_bytes(),
            dropped_oversized: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn dropped_oversized_count(&self) -> u64 {
        self.dropped_oversized.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl Transport for EncryptedUdpTransport {
    async fn open(&self, bind_addr: SocketAddr) -> anyhow::Result<Box<dyn Socket>> {
        let net_socket = Arc::new(
            tokio::net::UdpSocket::bind(bind_addr)
                .await
                .with_context(|| format!("failed to bind to {bind_addr}/UDP for encrypted gossip"))?,
        );
        let local_addr = net_socket
            .local_addr()
            .context("failed to get encrypted UDP socket address")?;

        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let codec_tx = ChitchatUdpSocket::open(loopback).await?;
        let codec_tx_addr = codec_tx.local_addr()?;
        let raw_sink = tokio::net::UdpSocket::bind(loopback).await?;
        let raw_sink_addr = raw_sink.local_addr()?;

        let codec_rx = ChitchatUdpSocket::open(loopback).await?;
        let codec_rx_addr = codec_rx.local_addr()?;
        let raw_src = tokio::net::UdpSocket::bind(loopback).await?;
        let raw_src_addr = raw_src.local_addr()?;

        let (tx, rx) = mpsc::channel::<anyhow::Result<RecvOutcome>>(RECV_CHANNEL_CAPACITY);
        let recv_net = net_socket.clone();
        let recv_cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let recv_aad = self.aad.clone();

        // Dedicated background task owns the complete receive + decrypt + decode pipeline
        // so cancelling `Socket::recv()` can never orphan a loopback datagram or swap senders.
        let recv_task = tokio::spawn(async move {
            let mut buf_recv = Box::new([0u8; MAX_UDP_PACKET]);
            let mut codec_rx = codec_rx;
            loop {
                let (num_bytes_received, from_addr) = match recv_net.recv_from(&mut buf_recv[..]).await {
                    Ok(result) => result,
                    Err(err) if is_transient_io_error(&err) => {
                        warn!(error = %err, "transient encrypted UDP recv error");
                        continue;
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(anyhow::Error::new(err).context("fatal encrypted UDP recv error")))
                            .await;
                        return;
                    }
                };

                let raw = &buf_recv[..num_bytes_received];
                if raw.len() < OVERHEAD || raw[0] != WIRE_VERSION {
                    debug!(
                        payload_len = num_bytes_received,
                        from = %from_addr,
                        "dropping unauthenticated or malformed gossip packet"
                    );
                    continue;
                }

                let nonce = Nonce::from_slice(&raw[1..1 + NONCE_LEN]);
                let ciphertext = &raw[1 + NONCE_LEN..];
                let plaintext = match recv_cipher.decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &recv_aad,
                    },
                ) {
                    Ok(pt) => pt,
                    Err(_) => {
                        debug!(
                            payload_len = num_bytes_received,
                            from = %from_addr,
                            "dropping gossip packet failing AEAD authentication"
                        );
                        continue;
                    }
                };

                if let Err(err) = raw_src.send_to(&plaintext, codec_rx_addr).await {
                    let _ = tx
                        .send(Err(anyhow::Error::new(err).context("loopback codec send failed")))
                        .await;
                    return;
                }

                let decoded = tokio::time::timeout(CODEC_TIMEOUT, async {
                    loop {
                        let mut outcome = codec_rx.recv().await?;
                        if outcome.from_addr == raw_src_addr {
                            outcome.from_addr = from_addr;
                            outcome.num_bytes_received = num_bytes_received;
                            return Ok::<RecvOutcome, anyhow::Error>(outcome);
                        }
                    }
                })
                .await;

                match decoded {
                    Ok(Ok(outcome)) => {
                        if tx.send(Ok(outcome)).await.is_err() {
                            return;
                        }
                    }
                    Ok(Err(err)) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                    Err(_) => {
                        warn!(
                            from = %from_addr,
                            "authenticated gossip packet failed Chitchat deserialization"
                        );
                    }
                }
            }
        });

        Ok(Box::new(EncryptedUdpSocket {
            local_addr,
            cipher: ChaCha20Poly1305::new(Key::from_slice(&self.key)),
            aad: self.aad.clone(),
            net_socket,
            codec_tx,
            codec_tx_addr,
            raw_sink,
            raw_sink_addr,
            buf_plain: Box::new([0u8; MAX_UDP_PACKET]),
            rx,
            recv_task,
            dropped_oversized: self.dropped_oversized.clone(),
        }))
    }
}

struct EncryptedUdpSocket {
    local_addr: SocketAddr,
    cipher: ChaCha20Poly1305,
    aad: Vec<u8>,
    net_socket: Arc<tokio::net::UdpSocket>,
    codec_tx: ChitchatUdpSocket,
    codec_tx_addr: SocketAddr,
    raw_sink: tokio::net::UdpSocket,
    raw_sink_addr: SocketAddr,
    buf_plain: Box<[u8; MAX_UDP_PACKET]>,
    rx: mpsc::Receiver<anyhow::Result<RecvOutcome>>,
    recv_task: JoinHandle<()>,
    dropped_oversized: Arc<AtomicU64>,
}

impl Drop for EncryptedUdpSocket {
    fn drop(&mut self) {
        self.recv_task.abort();
    }
}

fn is_transient_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::OutOfMemory
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

#[async_trait]
impl Socket for EncryptedUdpSocket {
    fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    async fn send(
        &mut self,
        to_addr: SocketAddr,
        envelope: ChitchatEnvelope,
    ) -> anyhow::Result<SendOutcome> {
        self.codec_tx.send(self.raw_sink_addr, envelope).await?;
        let plain_len = loop {
            let (n, from) =
                tokio::time::timeout(CODEC_TIMEOUT, self.raw_sink.recv_from(&mut self.buf_plain[..]))
                    .await
                    .context("timed out encoding gossip envelope")??;
            if from == self.codec_tx_addr {
                break n;
            }
        };

        if plain_len + OVERHEAD > MAX_UDP_PACKET {
            let dropped = self.dropped_oversized.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(
                plain_len,
                max_plain = MAX_UDP_PACKET - OVERHEAD,
                dropped_total = dropped,
                to = %to_addr,
                "dropping oversized encrypted gossip datagram"
            );
            return Ok(SendOutcome { num_bytes_sent: 0 });
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &self.buf_plain[..plain_len],
                    aad: &self.aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("AEAD encryption of gossip datagram failed"))?;

        let mut wire = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        wire.push(WIRE_VERSION);
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&ciphertext);

        let num_bytes_sent = self
            .net_socket
            .send_to(&wire, to_addr)
            .await
            .context("failed to send encrypted gossip datagram")?;
        Ok(SendOutcome { num_bytes_sent })
    }

    /// 100% cancellation-safe receive from the dedicated decoder channel.
    async fn recv(&mut self) -> anyhow::Result<RecvOutcome> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("encrypted gossip receiver task terminated"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chitchat::{ChitchatMessage, ProtocolVersion};

    fn sample_envelope() -> ChitchatEnvelope {
        ChitchatEnvelope {
            version: ProtocolVersion::V0,
            message: ChitchatMessage::BadCluster,
        }
    }

    #[tokio::test]
    async fn roundtrips_authenticated_envelope_and_drops_forged_packets() {
        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let t1 = EncryptedUdpTransport::new(key, "cluster-a");
        let t2 = EncryptedUdpTransport::new(key, "cluster-a");
        let t_wrong = EncryptedUdpTransport::new(wrong_key, "cluster-a");

        let bind: SocketAddr = ([127, 0, 0, 1], 0).into();
        let mut s1 = t1.open(bind).await.unwrap();
        let mut s2 = t2.open(bind).await.unwrap();
        let mut s_wrong = t_wrong.open(bind).await.unwrap();
        let addr2 = s2.local_addr().unwrap();

        let mut plain_sender = ChitchatUdpSocket::open(bind).await.unwrap();
        plain_sender.send(addr2, sample_envelope()).await.unwrap();
        s_wrong.send(addr2, sample_envelope()).await.unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(150), s2.recv())
                .await
                .is_err()
        );

        s1.send(addr2, sample_envelope()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), s2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.envelope, sample_envelope());
        assert_eq!(got.from_addr, s1.local_addr().unwrap());
    }

    #[tokio::test]
    async fn recv_is_cancellation_safe_and_preserves_distinct_senders() {
        // Regression test for R2-15: cancelling recv() repeatedly between packets from
        // multiple senders must NEVER misattribute sender addresses or desync the stream.
        let key = [0x77u8; 32];
        let t = EncryptedUdpTransport::new(key, "cancel-test");
        let bind: SocketAddr = ([127, 0, 0, 1], 0).into();
        let mut receiver = t.open(bind).await.unwrap();
        let mut sender_a = t.open(bind).await.unwrap();
        let mut sender_b = t.open(bind).await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        let addr_a = sender_a.local_addr().unwrap();
        let addr_b = sender_b.local_addr().unwrap();

        // Repeatedly cancel recv() before packets arrive.
        for _ in 0..5 {
            let _ = tokio::time::timeout(Duration::from_millis(5), receiver.recv()).await;
        }

        sender_a.send(recv_addr, sample_envelope()).await.unwrap();
        sender_b.send(recv_addr, sample_envelope()).await.unwrap();

        let mut seen = Vec::new();
        for _ in 0..2 {
            let got = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            seen.push(got.from_addr);
        }
        seen.sort();
        let mut expected = vec![addr_a, addr_b];
        expected.sort();
        assert_eq!(seen, expected);
    }
}
