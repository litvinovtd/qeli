//! Bounded TCP downlink probe, carried only inside an authenticated resume.
#[cfg(feature = "client")]
use crate::protocol::control_v2;
#[cfg(all(feature = "server", target_os = "linux"))]
use crate::protocol::control_v2::Frame;
#[cfg(any(feature = "client", all(feature = "server", target_os = "linux")))]
use crate::protocol::stream_io::WriteAllFlush;
#[cfg(any(feature = "client", all(feature = "server", target_os = "linux")))]
use crate::protocol::{read_record, Framing, PacketCodec};
#[cfg(any(feature = "client", all(feature = "server", target_os = "linux")))]
use tokio::io::{AsyncRead, AsyncWrite};

const REQUEST_TYPE: u8 = 0x28;
const PROBE: &[u8] = b"QELI-TCP-SLOT-PROBE";
pub(crate) const CHUNK: usize = 1024;
pub(crate) const CHUNKS: usize = 256;
pub(crate) const REQUEST_TTL: std::time::Duration = std::time::Duration::from_secs(20);
pub(crate) const BUDGET: std::time::Duration = std::time::Duration::from_secs(3);
pub(crate) const CONFIRMATION_BUDGET: std::time::Duration = std::time::Duration::from_millis(1500);
// Shared with the server. The client starts waiting before confirmation and burst preparation.
#[cfg(feature = "client")]
pub(crate) const CLIENT_BUDGET: std::time::Duration = BUDGET
    .saturating_add(CONFIRMATION_BUDGET)
    .saturating_add(std::time::Duration::from_millis(250));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) slot: u32,
    pub(crate) nonce: u64,
}

impl Request {
    #[cfg(all(feature = "server", target_os = "linux"))]
    pub(crate) fn encode(self) -> anyhow::Result<Vec<u8>> {
        let mut payload = [0; 12];
        payload[..4].copy_from_slice(&self.slot.to_be_bytes());
        payload[4..].copy_from_slice(&self.nonce.to_be_bytes());
        Ok(Frame {
            message_type: REQUEST_TYPE,
            flags: 0,
            message_id: 0,
            part_index: 0,
            part_count: 1,
            payload: &payload,
        }
        .encode()?)
    }

    #[cfg(feature = "client")]
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let frame = control_v2::decode(bytes).ok()?;
        if frame.message_type != REQUEST_TYPE || frame.part_count != 1 || frame.flags != 0 {
            return None;
        }
        let payload: &[u8; 12] = frame.payload.try_into().ok()?;
        Some(Self {
            slot: u32::from_be_bytes(payload[..4].try_into().ok()?),
            nonce: u64::from_be_bytes(payload[4..].try_into().ok()?),
        })
    }

    #[cfg(feature = "client")]
    pub(crate) fn probe_message(self) -> Vec<u8> {
        let mut result = PROBE.to_vec();
        result.extend_from_slice(&self.nonce.to_be_bytes());
        result
    }
}

#[cfg(all(feature = "server", target_os = "linux"))]
pub(crate) fn probe_nonce(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(
        bytes.strip_prefix(PROBE)?.try_into().ok()?,
    ))
}

#[cfg(feature = "client")]
pub(crate) async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    framing: Framing,
    tx: &mut PacketCodec,
    rx: &mut PacketCodec,
    request: Request,
) -> anyhow::Result<()> {
    stream
        .write_all_flush(&tx.encrypt_packet(&request.probe_message(), &[])?)
        .await?;
    let mut receipt = Vec::new();
    for _ in 0..CHUNKS {
        let bytes = rx.decrypt_packet(&read_record(stream, framing).await?)?;
        if bytes.len() != CHUNK {
            anyhow::bail!("invalid TCP slot probe record size");
        }
        receipt = bytes;
    }
    stream
        .write_all_flush(&tx.encrypt_packet(&receipt[..16], &[])?)
        .await?;
    Ok(())
}

#[cfg(all(test, feature = "client"))]
mod budget_tests {
    use super::*;
    #[tokio::test]
    async fn delivery_budget_includes_server_confirmation_before_first_record() {
        let (mut client, mut server) = tokio::io::duplex(512 * 1024);
        let request = Request { slot: 1, nonce: 7 };
        let server_side = async {
            let mut rx = PacketCodec::new([1; 32]);
            let mut tx = PacketCodec::new([2; 32]);
            let nonce = rx
                .decrypt_packet(&read_record(&mut server, Framing::Tls).await.unwrap())
                .unwrap();
            assert_eq!(nonce, request.probe_message());
            tokio::time::sleep(CONFIRMATION_BUDGET - std::time::Duration::from_millis(100)).await;
            for index in 0..CHUNKS {
                if index == CHUNKS / 2 {
                    tokio::time::sleep(BUDGET - std::time::Duration::from_millis(500)).await;
                }
                let record = tx.encrypt_packet(&vec![7; CHUNK], &[]).unwrap();
                server.write_all_flush(&record).await.unwrap();
            }
            let receipt = rx
                .decrypt_packet(&read_record(&mut server, Framing::Tls).await.unwrap())
                .unwrap();
            assert_eq!(receipt, vec![7; 16]);
        };
        let client_side = async {
            let mut tx = PacketCodec::new([1; 32]);
            let mut rx = PacketCodec::new([2; 32]);
            tokio::time::timeout(
                CLIENT_BUDGET,
                receive(&mut client, Framing::Tls, &mut tx, &mut rx, request),
            )
            .await
            .unwrap()
            .unwrap();
        };
        tokio::join!(server_side, client_side);
    }
}

// The client-side detector verifies actual bidirectional record delivery on a
// fresh authenticated carrier. This tiny pre-commit exchange is independent of
// the server's throughput comparison for degraded downlink slots.
#[cfg(all(
    target_os = "linux",
    any(feature = "server", feature = "experimental-peer-client")
))]
pub(crate) const RECOVERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(all(
    target_os = "linux",
    any(feature = "server", feature = "experimental-peer-client")
))]
const RECOVERY_MAGIC: &[u8] = b"QELI-TCP-ACK-RECOVERY-2";

#[cfg(all(
    target_os = "linux",
    any(feature = "server", feature = "experimental-peer-client")
))]
pub(crate) const RECOVERY_ACK_RECEIVED: &[u8] = b"QELI-TCP-ACK-RECOVERY-ACK-RECEIVED";
#[cfg(all(
    target_os = "linux",
    any(feature = "server", feature = "experimental-peer-client")
))]
const RECOVERY_CHALLENGE: usize = 768;

#[cfg(all(target_os = "linux", feature = "server"))]
pub(crate) fn recovery_payload(record: &[u8]) -> Option<(&[u8], bool)> {
    [
        (RECOVERY_MAGIC, true),
        (b"QELI-TCP-ACK-RECOVERY".as_slice(), false),
    ]
    .into_iter()
    .find_map(|(magic, receipt)| {
        let payload = record.strip_prefix(magic)?;
        (payload.len() == RECOVERY_CHALLENGE).then_some((payload, receipt))
    })
}

#[cfg(all(target_os = "linux", feature = "server"))]
pub(crate) async fn await_recovery_receipt<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    tx: &std::sync::Mutex<PacketCodec>,
    rx: &mut PacketCodec,
    framing: Framing,
) -> anyhow::Result<()> {
    let ack = crate::util::lock_or_recover(tx, "tcp::prepare_recovery_ack")
        .encrypt_packet(crate::protocol::roaming::TCP_RESUME_COMMIT_ACK, &[])?;
    tokio::time::timeout(RECOVERY_BUDGET, async {
        writer.write_all_flush(&ack).await?;
        let receipt = rx.decrypt_packet(&read_record(reader, framing).await?)?;
        anyhow::ensure!(
            receipt == RECOVERY_ACK_RECEIVED,
            "invalid TCP recovery receipt"
        );
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP recovery commit receipt timed out"))?
}

#[cfg(all(target_os = "linux", feature = "experimental-peer-client"))]
pub(crate) async fn confirm_recovery<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    framing: Framing,
    tx: &mut PacketCodec,
    rx: &mut PacketCodec,
) -> anyhow::Result<()> {
    use rand::RngExt;
    let mut challenge = RECOVERY_MAGIC.to_vec();
    challenge.extend_from_slice(&rand::rng().random::<[u8; RECOVERY_CHALLENGE]>());
    tokio::time::timeout(RECOVERY_BUDGET, async {
        stream
            .write_all_flush(&tx.encrypt_packet(&challenge, &[])?)
            .await?;
        let reply = rx.decrypt_packet(&read_record(stream, framing).await?)?;
        anyhow::ensure!(
            reply == challenge[RECOVERY_MAGIC.len()..],
            "TCP recovery challenge mismatch"
        );
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP recovery data confirmation timed out"))?
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "experimental-peer-client",
    feature = "server"
))]
mod recovery_tests {
    use super::*;

    #[tokio::test]
    async fn tcp_ack_recovery_rejects_an_authenticated_wrong_echo() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let client_side = async {
            let mut tx = PacketCodec::new([1; 32]);
            let mut rx = PacketCodec::new([2; 32]);
            let error = confirm_recovery(&mut client, Framing::Tls, &mut tx, &mut rx)
                .await
                .expect_err("candidate echo must match");
            assert!(error.to_string().contains("challenge mismatch"));
        };
        let server_side = async {
            let mut rx = PacketCodec::new([1; 32]);
            let mut tx = PacketCodec::new([2; 32]);
            let request = rx
                .decrypt_packet(&read_record(&mut server, Framing::Tls).await.unwrap())
                .unwrap();
            let (payload, receipt_required) = recovery_payload(&request).unwrap();
            assert!(receipt_required);
            let mut payload = payload.to_vec();
            payload[0] ^= 1;
            server
                .write_all_flush(&tx.encrypt_packet(&payload, &[]).unwrap())
                .await
                .unwrap();
        };
        tokio::join!(client_side, server_side);
    }

    #[tokio::test]
    async fn tcp_ack_recovery_requires_receipt_before_server_commit() {
        for delivered in [false, true] {
            let (mut client, server) = tokio::io::duplex(8192);
            let (mut reader, mut writer) = tokio::io::split(server);
            let client_side = async move {
                let record = read_record(&mut client, Framing::Tls).await.unwrap();
                if delivered {
                    let mut rx = PacketCodec::new([2; 32]);
                    let ack = rx.decrypt_packet(&record).unwrap();
                    assert_eq!(ack, crate::protocol::roaming::TCP_RESUME_COMMIT_ACK);
                    let mut tx = PacketCodec::new([1; 32]);
                    client
                        .write_all_flush(&tx.encrypt_packet(RECOVERY_ACK_RECEIVED, &[]).unwrap())
                        .await
                        .unwrap();
                }
                // In the failure case the path discarded the flushed ACK and sent no receipt.
                drop(client);
            };
            let server_side = async {
                let tx = std::sync::Mutex::new(PacketCodec::new([2; 32]));
                let mut rx = PacketCodec::new([1; 32]);
                await_recovery_receipt(&mut reader, &mut writer, &tx, &mut rx, Framing::Tls).await
            };
            let (_, result) = tokio::join!(client_side, server_side);
            assert_eq!(result.is_ok(), delivered);
        }
    }
}
