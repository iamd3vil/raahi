//! Authenticated and encrypted UDP transport for Chitchat gossip.
//!
//! Wraps a network `tokio::net::UdpSocket` with ChaCha20-Poly1305 AEAD so every
//! Chitchat datagram (`Syn`, `SynAck`, `Ack`) is both confidential and
//! authenticated before reaching the Chitchat state machine. Packets failing
//! AEAD verification are dropped immediately.
//!
//! Because `chitchat 0.14` keeps `ChitchatEnvelope::serialize`/`deserialize`
//! crate-private while exposing `chitchat::transport::UdpSocket`, this transport
//! uses an ephemeral loopback codec pair strictly bound to `127.0.0.1:0` (with
//! strict peer-port verification) to convert between `ChitchatEnvelope` and raw
//! plaintext bytes in-process. Only AEAD ciphertext ever touches `bind_addr`.
//!
//! Wire format: `[version: 1 byte (0x01)][nonce: 12 bytes][ciphertext + 16-byte tag]`
//! Additional authenticated data (AAD): `cluster_id.as_bytes()`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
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
use tracing::{debug, warn};

const WIRE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;
const MAX_UDP_PACKET: usize = 65_507;
const CODEC_TIMEOUT: Duration = Duration::from_millis(250);

/// AEAD-encrypted UDP transport implementing `chitchat::transport::Transport`.
pub struct EncryptedUdpTransport {
    key: [u8; 32],
    aad: Vec<u8>,
}

impl EncryptedUdpTransport {
    pub fn new(key: [u8; 32], cluster_id: impl Into<String>) -> Self {
        Self {
            key,
            aad: cluster_id.into().into_bytes(),
        }
    }
}

#[async_trait]
impl Transport for EncryptedUdpTransport {
    async fn open(&self, bind_addr: SocketAddr) -> anyhow::Result<Box<dyn Socket>> {
        let net_socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind to {bind_addr}/UDP for encrypted gossip"))?;

        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let codec_tx = ChitchatUdpSocket::open(loopback).await?;
        let codec_tx_addr = codec_tx.local_addr()?;
        let raw_sink = tokio::net::UdpSocket::bind(loopback).await?;
        let raw_sink_addr = raw_sink.local_addr()?;

        let codec_rx = ChitchatUdpSocket::open(loopback).await?;
        let codec_rx_addr = codec_rx.local_addr()?;
        let raw_src = tokio::net::UdpSocket::bind(loopback).await?;
        let raw_src_addr = raw_src.local_addr()?;

        Ok(Box::new(EncryptedUdpSocket {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&self.key)),
            aad: self.aad.clone(),
            net_socket,
            codec_tx,
            codec_tx_addr,
            raw_sink,
            raw_sink_addr,
            codec_rx,
            codec_rx_addr,
            raw_src,
            raw_src_addr,
            buf_plain: Box::new([0u8; MAX_UDP_PACKET]),
            buf_recv: Box::new([0u8; MAX_UDP_PACKET]),
        }))
    }
}

struct EncryptedUdpSocket {
    cipher: ChaCha20Poly1305,
    aad: Vec<u8>,
    net_socket: tokio::net::UdpSocket,
    codec_tx: ChitchatUdpSocket,
    codec_tx_addr: SocketAddr,
    raw_sink: tokio::net::UdpSocket,
    raw_sink_addr: SocketAddr,
    codec_rx: ChitchatUdpSocket,
    codec_rx_addr: SocketAddr,
    raw_src: tokio::net::UdpSocket,
    raw_src_addr: SocketAddr,
    buf_plain: Box<[u8; MAX_UDP_PACKET]>,
    buf_recv: Box<[u8; MAX_UDP_PACKET]>,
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
        self.net_socket
            .local_addr()
            .context("failed to get encrypted UDP socket address")
    }

    async fn send(
        &mut self,
        to_addr: SocketAddr,
        envelope: ChitchatEnvelope,
    ) -> anyhow::Result<SendOutcome> {
        // Encode via Chitchat's own serializer over loopback.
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
            warn!(
                plain_len,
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

    async fn recv(&mut self) -> anyhow::Result<RecvOutcome> {
        loop {
            if let Some(outcome) = self.receive_one().await? {
                return Ok(outcome);
            }
        }
    }
}

impl EncryptedUdpSocket {
    async fn receive_one(&mut self) -> anyhow::Result<Option<RecvOutcome>> {
        let (num_bytes_received, from_addr) =
            match self.net_socket.recv_from(&mut self.buf_recv[..]).await {
                Ok(result) => result,
                Err(err) if is_transient_io_error(&err) => {
                    warn!(error = %err, "transient encrypted UDP recv error");
                    return Ok(None);
                }
                Err(err) => {
                    return Err(err).context("fatal encrypted UDP recv error");
                }
            };

        let raw = &self.buf_recv[..num_bytes_received];
        if raw.len() < OVERHEAD || raw[0] != WIRE_VERSION {
            debug!(
                payload_len = num_bytes_received,
                from = %from_addr,
                "dropping unauthenticated or malformed gossip packet"
            );
            return Ok(None);
        }

        let nonce = Nonce::from_slice(&raw[1..1 + NONCE_LEN]);
        let ciphertext = &raw[1 + NONCE_LEN..];
        let plaintext = match self.cipher.decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &self.aad,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => {
                debug!(
                    payload_len = num_bytes_received,
                    from = %from_addr,
                    "dropping gossip packet failing AEAD authentication"
                );
                return Ok(None);
            }
        };

        // Decode authenticated plaintext bytes via Chitchat's own deserializer.
        self.raw_src.send_to(&plaintext, self.codec_rx_addr).await?;
        match tokio::time::timeout(CODEC_TIMEOUT, async {
            loop {
                let mut outcome = self.codec_rx.recv().await?;
                if outcome.from_addr == self.raw_src_addr {
                    outcome.from_addr = from_addr;
                    outcome.num_bytes_received = num_bytes_received;
                    return Ok::<RecvOutcome, anyhow::Error>(outcome);
                }
            }
        })
        .await
        {
            Ok(Ok(outcome)) => Ok(Some(outcome)),
            Ok(Err(err)) => Err(err),
            Err(_) => {
                warn!(
                    from = %from_addr,
                    "authenticated gossip packet failed Chitchat deserialization"
                );
                Ok(None)
            }
        }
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

        // Raw plaintext Chitchat packet (e.g. forged SynAck/Ack) must be dropped.
        let mut plain_sender = ChitchatUdpSocket::open(bind).await.unwrap();
        plain_sender.send(addr2, sample_envelope()).await.unwrap();

        // Wrong-key encrypted packet must also be dropped.
        s_wrong.send(addr2, sample_envelope()).await.unwrap();

        // Wait briefly: neither packet should be delivered.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), s2.recv())
                .await
                .is_err()
        );

        // Properly encrypted packet is delivered intact.
        s1.send(addr2, sample_envelope()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), s2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.envelope, sample_envelope());
        assert_eq!(got.from_addr, s1.local_addr().unwrap());
    }
}
