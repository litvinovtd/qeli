//! Direct carriers operate on connected platform-owned sockets. They prove possession
//! of the two session keys pinned by the rendezvous grant before yielding packet I/O.
//! Grant expiry and the exact inner address pair are checked by the session forwarding code.
mod df;
mod pmtu;
mod tls;
mod udp;

use crate::config::peer_cipher::PeerCipher;
use crate::protocol::control_v2::peer::{ExchangeId, KeyPin};
use anyhow::{ensure, Result};
use bytes::{Buf, BytesMut};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsStream;

pub(super) type Identity = Arc<rustls::sign::CertifiedKey>;
pub(super) const MAX_BODY: usize = crate::protocol::packet::MAX_TUNNEL_MTU;
// The server requires PEER_DISCOVERY_V2 on both sessions before granting this wire format.
const CONFIRMATION_VERSION: u8 = 4;
const CONFIRMATION_LEN: usize = 3 + std::mem::size_of::<ExchangeId>();
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(5);

pub(super) fn generate_identity_key() -> Result<rcgen::KeyPair, rcgen::Error> {
    // The deployed peer wire version verifies this exact signature scheme.
    // Do not inherit the dependency's default for unrelated certificates.
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
}

pub(super) fn identity(key: &rcgen::KeyPair) -> Result<Identity> {
    tls::identity(key)
}

#[derive(Clone)]
pub(super) struct Credentials {
    pub id: ExchangeId,
    pub local: Identity,
    pub peer: KeyPin,
    pub cipher: PeerCipher,
    pub initiator: bool,
}

impl Credentials {
    fn confirmation(&self, initiator: bool) -> [u8; CONFIRMATION_LEN] {
        let mut frame = [0; CONFIRMATION_LEN];
        frame[..3].copy_from_slice(&[CONFIRMATION_VERSION, u8::from(initiator), self.cipher as u8]);
        frame[3..].copy_from_slice(&self.id);
        frame
    }
}

pub(super) async fn authenticate_tcp(
    socket: TcpStream,
    auth: &Credentials,
) -> Result<(Sender, Receiver)> {
    tokio::time::timeout(HANDSHAKE_BUDGET, async {
        socket.set_nodelay(true)?;
        let mut stream = tls::stream(socket, auth).await?;
        // The server's application record also proves it accepted the client's
        // CertificateVerify. A completed outbound connect alone does not establish that.
        stream.write_all(&auth.confirmation(auth.initiator)).await?;
        stream.flush().await?;
        let mut remote = [0; CONFIRMATION_LEN];
        stream.read_exact(&mut remote).await?;
        ensure!(
            remote == auth.confirmation(!auth.initiator),
            "peer TCP grant mismatch"
        );
        let cipher = match stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
        {
            Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256) => PeerCipher::Aes128Gcm,
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384) => PeerCipher::Aes256Gcm,
            Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => {
                PeerCipher::ChaCha20Poly1305
            }
            _ => anyhow::bail!("unsupported negotiated direct TCP cipher"),
        };
        let (reader, writer) = tokio::io::split(stream);
        Ok((
            Sender::Tcp(
                writer,
                cipher,
                #[cfg(target_os = "windows")]
                None,
            ),
            Receiver::Tcp(reader, BytesMut::new()),
        ))
    })
    .await?
}

pub(super) async fn authenticate_udp(
    socket: Arc<UdpSocket>,
    auth: &Credentials,
) -> Result<(Sender, Receiver)> {
    tokio::time::timeout(HANDSHAKE_BUDGET, udp::authenticate(socket, auth)).await?
}

pub(super) enum Sender {
    Tcp(
        tokio::io::WriteHalf<TlsStream<TcpStream>>,
        PeerCipher,
        #[cfg(target_os = "windows")] Option<crate::transport_core::windows_peer_policy::Permit>,
    ),
    Udp(Box<udp::DatagramSender>),
}

pub(super) enum Receiver {
    Tcp(tokio::io::ReadHalf<TlsStream<TcpStream>>, BytesMut),
    Udp(Box<udp::DatagramReceiver>),
}

pub(super) fn configure_udp_pmtu(
    send: &mut Sender,
    recv: &mut Receiver,
    packet_mtu: usize,
    sample_prefix: usize,
    adaptive: bool,
) {
    if let (Sender::Udp(send), Receiver::Udp(recv)) = (send, recv) {
        udp::configure_pmtu(send, recv, packet_mtu, sample_prefix, adaptive);
    }
}

pub(super) use pmtu::Message as PmtuMessage;

impl Sender {
    pub(super) async fn next_udp_pmtu_message(&mut self) -> Option<PmtuMessage> {
        match self {
            Self::Udp(sender) => sender.next_pmtu_message().await,
            _ => std::future::pending().await,
        }
    }

    pub(super) async fn probe_udp_pmtu(&mut self, now: std::time::Instant) {
        if let Self::Udp(sender) = self {
            sender.probe_pmtu(now).await;
        }
    }

    pub(super) async fn handle_udp_pmtu(&mut self, message: PmtuMessage) -> Result<()> {
        match self {
            Self::Udp(sender) => sender.handle_pmtu(message).await,
            _ => Ok(()),
        }
    }

    pub(super) fn cipher(&self) -> PeerCipher {
        match self {
            Self::Tcp(_, cipher, ..) => *cipher,
            Self::Udp(sender) => sender.cipher(),
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn hold_windows_permit(
        &mut self,
        permit: Option<crate::transport_core::windows_peer_policy::Permit>,
    ) {
        if let Self::Tcp(_, _, owner) = self {
            *owner = permit;
        }
    }

    /// Dropping an in-progress TCP send retires that connection: a partial frame
    /// must never be followed by a different one on the same stream.
    pub(super) async fn send(&mut self, body: &[u8]) -> Result<()> {
        ensure!(
            (1..=MAX_BODY).contains(&body.len()),
            "invalid direct packet length"
        );
        match self {
            Self::Tcp(stream, ..) => {
                let mut packet = Vec::with_capacity(body.len() + 2);
                packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
                packet.extend_from_slice(body);
                stream.write_all(&packet).await?;
                stream.flush().await?;
                Ok(())
            }
            Self::Udp(sender) => sender.send(body).await,
        }
    }
}

impl Receiver {
    /// Retains any partial TCP length or body across cancellation.
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Tcp(stream, pending) => loop {
                if let Some(prefix) = pending.first_chunk::<2>() {
                    let size = usize::from(u16::from_be_bytes(*prefix));
                    ensure!(
                        (1..=MAX_BODY).contains(&size),
                        "invalid direct TCP packet length"
                    );
                    if pending.len() >= size + 2 {
                        pending.advance(2);
                        return Ok(pending.split_to(size).to_vec());
                    }
                }
                let mut buf = [0; 4096];
                let count = stream.read(&mut buf).await?;
                ensure!(count > 0, "peer TCP connection closed");
                pending.extend_from_slice(&buf[..count]);
            },
            Self::Udp(receiver) => receiver.recv().await,
        }
    }
}

#[cfg(test)]
mod tests;
