//! Only the small mutual-TLS handshake is retransmitted here. After the handshake,
//! ordinary datagrams use fresh directional exporter keys, PacketCodec replay windows
//! and the same authenticated fragment envelopes as the client/server UDP carrier.
use super::{df::DontFragment, pmtu};
use super::{tls, Credentials, Receiver, Sender, CONFIRMATION_LEN, HANDSHAKE_BUDGET};
use crate::crypto::derive_data_frag_key;
use crate::protocol::{data_frag, PacketCodec};
use anyhow::{bail, ensure, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

const UDP_BUDGET: usize = pmtu::BASE;
const MAX_SIZE_RETRIES: usize = 2;
const MAGIC: &[u8; 4] = b"QPH1";
const HEADER: usize = 4 + 12 + 3;
const TAG: usize = 16;
const CHUNK: usize = UDP_BUDGET - HEADER - TAG;
const MAX_PARTS: usize = 8;
const MAX_FLIGHT: usize = MAX_PARTS * CHUNK;
const MAX_TURNS: u8 = 8;
const MAX_HANDSHAKE_ATTEMPTS: usize = 4;
const KNOCK: u8 = 255;
const RETRY: Duration = Duration::from_millis(240);
type Attempt = [u8; 12];
type Admission = Zeroizing<[u8; 32]>;

fn admission(auth: &Credentials, sender_is_initiator: bool) -> Result<Admission> {
    let local_pin: [u8; 32] = Sha256::digest(auth.local.end_entity_cert()?.as_ref()).into();
    let (a, b) = if auth.initiator {
        (&local_pin, &auth.peer)
    } else {
        (&auth.peer, &local_pin)
    };
    // Both endpoints learned this unguessable ID inside their authenticated relay
    // sessions. Never publish it in the outer handshake header.
    let mut mac = Hmac::<Sha256>::new_from_slice(&auth.id)?;
    mac.update(b"qeli-peer-udp admission v1");
    mac.update(a);
    mac.update(b);
    mac.update(&[u8::from(sender_is_initiator)]);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

fn tag(key: &Admission, bytes: &[u8]) -> [u8; TAG] {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[..]).expect("HMAC accepts 32 bytes");
    mac.update(bytes);
    mac.finalize().into_bytes()[..TAG]
        .try_into()
        .expect("fixed tag")
}

struct Part<'a> {
    attempt: Attempt,
    sequence: u8,
    index: u8,
    count: u8,
    data: &'a [u8],
}

impl Part<'_> {
    fn encode(&self, key: &Admission) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.data.len() + TAG);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.attempt);
        bytes.extend_from_slice(&[self.sequence, self.index, self.count]);
        bytes.extend_from_slice(self.data);
        let mac = tag(key, &bytes);
        bytes.extend_from_slice(&mac);
        bytes
    }

    fn parse<'a>(bytes: &'a [u8], key: &Admission) -> Option<Part<'a>> {
        if !(HEADER + TAG..=UDP_BUDGET).contains(&bytes.len()) || !bytes.starts_with(MAGIC) {
            return None;
        }
        let (body, mac) = bytes.split_at(bytes.len() - TAG);
        let count = body[18];
        let index = body[17];
        if count == 0
            || count as usize > MAX_PARTS
            || index >= count
            || !bool::from(tag(key, body).ct_eq(mac))
        {
            return None;
        }
        let data = &body[HEADER..];
        if index + 1 < count && data.len() != CHUNK {
            return None;
        }
        Some(Part {
            attempt: body[4..16].try_into().ok()?,
            sequence: body[16],
            index,
            count,
            data,
        })
    }
}

#[derive(Default)]
struct Assembly {
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
}

impl Assembly {
    fn insert(&mut self, part: Part<'_>) -> Result<Option<Vec<u8>>> {
        ensure!(!part.data.is_empty(), "empty UDP TLS flight");
        if self.parts.is_empty() {
            self.parts.resize(usize::from(part.count), None);
        }
        ensure!(
            self.parts.len() == usize::from(part.count),
            "inconsistent UDP TLS flight size"
        );
        let entry = &mut self.parts[usize::from(part.index)];
        if let Some(old) = entry {
            ensure!(old == part.data, "conflicting UDP TLS flight fragment");
            return Ok(None);
        }
        *entry = Some(part.data.to_vec());
        self.received += 1;
        if self.received < self.parts.len() {
            return Ok(None);
        }
        let mut flight = Vec::new();
        for data in self.parts.drain(..).flatten() {
            flight.extend_from_slice(&data);
        }
        self.received = 0;
        Ok(Some(flight))
    }
}

fn take_flight(
    conn: &mut rustls::Connection,
    key: &Admission,
    attempt: Attempt,
    seq: u8,
) -> Result<Vec<Vec<u8>>> {
    let mut wire = Vec::new();
    while conn.wants_write() {
        ensure!(
            conn.write_tls(&mut wire)? > 0 && wire.len() <= MAX_FLIGHT,
            "oversized UDP TLS flight"
        );
    }
    let count = wire.len().div_ceil(CHUNK) as u8;
    Ok(wire
        .chunks(CHUNK)
        .enumerate()
        .map(|(index, data)| {
            Part {
                attempt,
                sequence: seq,
                index: index as u8,
                count,
                data,
            }
            .encode(key)
        })
        .collect())
}

async fn transmit(socket: &UdpSocket, datagrams: &[Vec<u8>]) -> Result<()> {
    for data in datagrams {
        // A connected UDP socket can see an ICMP error from the peer's previous
        // NAT mapping while that peer is still opening the new path.
        match socket.send(data).await {
            Ok(n) => ensure!(n == data.len(), "short UDP TLS send"),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

struct Handshake {
    conn: rustls::Connection,
    attempt: Attempt,
    expected: u8,
    assembly: Assembly,
    outgoing: Vec<Vec<u8>>,
    sent_confirmation: bool,
    remote_confirmation: Vec<u8>,
}

impl Handshake {
    fn new(auth: &Credentials, attempt: Attempt, tx_auth: &Admission) -> Result<Self> {
        let mut conn = tls::datagram_session(auth)?;
        conn.set_buffer_limit(Some(MAX_FLIGHT));
        let outgoing = if auth.initiator {
            take_flight(&mut conn, tx_auth, attempt, 0)?
        } else {
            Vec::new()
        };
        Ok(Self {
            conn,
            attempt,
            expected: u8::from(auth.initiator),
            assembly: Assembly::default(),
            outgoing,
            sent_confirmation: false,
            remote_confirmation: Vec::new(),
        })
    }

    fn advance(&mut self, part: Part<'_>, auth: &Credentials, tx_auth: &Admission) -> Result<bool> {
        let Some(flight) = self.assembly.insert(part)? else {
            return Ok(false);
        };
        let mut wire = flight.as_slice();
        while !wire.is_empty() {
            ensure!(
                self.conn.read_tls(&mut wire)? > 0,
                "incomplete UDP TLS flight"
            );
            let state = self.conn.process_new_packets()?;
            ensure!(!state.peer_has_closed(), "peer closed UDP TLS handshake");
        }
        if !self.conn.is_handshaking() {
            if !self.sent_confirmation {
                self.conn
                    .writer()
                    .write_all(&auth.confirmation(auth.initiator))?;
                self.sent_confirmation = true;
            }
            loop {
                let mut plaintext = [0; CONFIRMATION_LEN + 1];
                match self.conn.reader().read(&mut plaintext) {
                    Ok(0) => bail!("peer closed UDP TLS confirmation"),
                    Ok(n) => {
                        self.remote_confirmation.extend_from_slice(&plaintext[..n]);
                        ensure!(
                            self.remote_confirmation.len() <= CONFIRMATION_LEN,
                            "oversized UDP TLS confirmation"
                        );
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        ensure!(self.expected < MAX_TURNS, "too many UDP TLS flights");
        self.outgoing = take_flight(&mut self.conn, tx_auth, self.attempt, self.expected + 1)?;
        if self.remote_confirmation.len() == CONFIRMATION_LEN {
            ensure!(
                self.sent_confirmation
                    && self.remote_confirmation == auth.confirmation(!auth.initiator),
                "peer UDP grant mismatch"
            );
        } else {
            ensure!(!self.outgoing.is_empty(), "UDP TLS handshake stalled");
        }
        Ok(true)
    }

    fn complete(
        self,
        socket: Arc<UdpSocket>,
        auth: &Credentials,
        rx_auth: Admission,
    ) -> Result<(Sender, Receiver)> {
        // Keep only the winning transcript's last response for authenticated retries.
        let last = (!self.outgoing.is_empty()).then(|| LastFlight {
            bytes: self.outgoing,
            rx_auth,
            attempt: self.attempt,
            sequence: self.expected,
            next: Instant::now() + RETRY,
            until: Instant::now() + HANDSHAKE_BUDGET,
        });
        let mut keys = Zeroizing::new([0u8; 64]);
        let mut context = [0; 17];
        context[..16].copy_from_slice(&auth.id);
        context[16] = auth.cipher as u8;
        let (label, context): (&[u8], &[u8]) = if auth.cipher == super::PeerCipher::Auto {
            (b"EXPORTER-qeli-peer-udp-data-v1", &auth.id)
        } else {
            (b"EXPORTER-qeli-peer-udp-data-v2", &context)
        };
        self.conn
            .export_keying_material(&mut keys[..], label, Some(context))?;
        let (a, b) = keys.split_at(32);
        let (tx, rx) = if auth.initiator { (a, b) } else { (b, a) };
        let tx: &[u8; 32] = tx.try_into().expect("32-byte directional key");
        let rx: &[u8; 32] = rx.try_into().expect("32-byte directional key");
        let sender = DatagramSender {
            socket: socket.clone(),
            frag: Zeroizing::new(derive_data_frag_key(tx)),
            cipher: if auth.cipher == super::PeerCipher::Auto {
                super::PeerCipher::ChaCha20Poly1305
            } else {
                auth.cipher
            },
            codec: PacketCodec::new_peer(tx, auth.cipher),
            next_id: 0,
            fallback_budget: UDP_BUDGET,
            pmtu: None,
            #[cfg(test)]
            datagram_limit: None,
        };
        let receiver = DatagramReceiver {
            socket,
            last,
            frag: Zeroizing::new(derive_data_frag_key(rx)),
            codec: PacketCodec::new_peer(rx, auth.cipher),
            reassembler: data_frag::DataReassembler::new(),
            buffer: vec![0; UDP_BUDGET + 1],
            pmtu: None,
        };
        Ok((
            Sender::Udp(Box::new(sender)),
            Receiver::Udp(Box::new(receiver)),
        ))
    }
}

pub(super) async fn authenticate(
    socket: Arc<UdpSocket>,
    auth: &Credentials,
) -> Result<(Sender, Receiver)> {
    socket.peer_addr()?;
    let tx_auth = admission(auth, auth.initiator)?;
    let rx_auth = admission(auth, !auth.initiator)?;
    let mut handshakes = Vec::<Handshake>::new();
    let knock = if auth.initiator {
        let attempt = rand::random();
        ensure!(attempt != [0; 12], "empty UDP handshake nonce");
        handshakes.push(Handshake::new(auth, attempt, &tx_auth)?);
        Vec::new()
    } else {
        vec![Part {
            attempt: [0; 12],
            sequence: KNOCK,
            index: 0,
            count: 1,
            data: &[],
        }
        .encode(&tx_auth)]
    };
    let mut opened = handshakes.len();
    let mut tick = tokio::time::interval(RETRY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut tmp = [0; UDP_BUDGET + 1];
    loop {
        let n = tokio::select! {
            _ = tick.tick() => {
                if handshakes.iter().all(|handshake| handshake.outgoing.is_empty()) {
                    transmit(&socket, &knock).await?;
                }
                for handshake in &handshakes {
                    transmit(&socket, &handshake.outgoing).await?;
                }
                continue;
            }
            received = socket.recv(&mut tmp) => match received {
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let Some(part) = Part::parse(&tmp[..n], &rx_auth) else {
            continue;
        };
        if part.attempt == [0; 12] {
            continue;
        }
        let index = match handshakes
            .iter()
            .position(|handshake| handshake.attempt == part.attempt)
        {
            Some(index) => index,
            None if !auth.initiator && part.sequence == 0 && opened < MAX_HANDSHAKE_ATTEMPTS => {
                // Attempt IDs are random, so arrival order cannot tell us which
                // ClientHello is newer. A delayed hello must not replace a live
                // transcript. Bound the total candidate work to this timeout.
                let index = handshakes.len();
                handshakes.push(Handshake::new(auth, part.attempt, &tx_auth)?);
                opened += 1;
                index
            }
            None => continue,
        };
        let handshake = &mut handshakes[index];
        if handshake.expected != part.sequence {
            continue;
        }
        match handshake.advance(part, auth, &tx_auth) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(error) if !auth.initiator => {
                log::debug!("peer UDP candidate rejected: {error}");
                handshakes.swap_remove(index);
                continue;
            }
            Err(error) => return Err(error),
        }
        transmit(&socket, &handshake.outgoing).await?;
        if handshake.remote_confirmation.len() == CONFIRMATION_LEN {
            return handshakes
                .swap_remove(index)
                .complete(socket, auth, rx_auth);
        }
        handshake.expected += 2;
        tick.reset();
    }
}

struct LastFlight {
    bytes: Vec<Vec<u8>>,
    rx_auth: Admission,
    attempt: Attempt,
    sequence: u8,
    next: Instant,
    until: Instant,
}

struct TxPmtu {
    discovery: pmtu::Discovery,
    df: DontFragment,
    messages: mpsc::Receiver<pmtu::Message>,
    receive_limit: usize,
}

struct RxPmtu {
    messages: mpsc::Sender<pmtu::Message>,
}

pub(super) fn configure_pmtu(
    send: &mut DatagramSender,
    recv: &mut DatagramReceiver,
    packet_mtu: usize,
    sample_prefix: usize,
    adaptive: bool,
) {
    let Ok(peer) = send.socket.peer_addr() else {
        return;
    };
    let ipv6 = peer.is_ipv6();
    let Ok(preferred) = send
        .codec
        .encrypted_record_len(packet_mtu.min(pmtu::BASE_INNER_MTU), 0)
    else {
        return;
    };
    let ceiling = if adaptive {
        let Ok(payload) = send
            .codec
            .encrypted_record_len(packet_mtu + sample_prefix, 0)
        else {
            return;
        };
        payload
    } else {
        preferred
    };
    let ceiling = ceiling.max(UDP_BUDGET);
    let Ok(df) = DontFragment::new(send.socket.clone(), ipv6) else {
        return;
    };
    let (tx, rx) = mpsc::channel(8);
    send.pmtu = Some(TxPmtu {
        discovery: pmtu::Discovery::new(ceiling, preferred, adaptive, std::time::Instant::now()),
        df,
        messages: rx,
        receive_limit: ceiling,
    });
    recv.buffer.resize(ceiling + 1, 0);
    recv.pmtu = Some(RxPmtu { messages: tx });
}

pub(in super::super) struct DatagramSender {
    socket: Arc<UdpSocket>,
    codec: PacketCodec,
    cipher: super::PeerCipher,
    frag: Zeroizing<[u8; 32]>,
    next_id: u64,
    fallback_budget: usize,
    pmtu: Option<TxPmtu>,
    #[cfg(test)]
    datagram_limit: Option<usize>,
}

fn smaller_udp_budget(current: usize, kernel_payload: Option<usize>) -> usize {
    // This is a conservative datagram size on either address family. A peer
    // already accepts authenticated fragments of this size without PMTU negotiation.
    let floor = data_frag::IPV4_MIN_UDP_PAYLOAD;
    let fallback = if current > UDP_BUDGET {
        UDP_BUDGET
    } else {
        floor.min(current)
    };
    kernel_payload
        .filter(|&payload| (floor..current).contains(&payload))
        .map_or(fallback, |payload| payload.min(UDP_BUDGET))
}

impl DatagramSender {
    pub(super) fn cipher(&self) -> super::PeerCipher {
        self.cipher
    }

    pub(super) async fn next_pmtu_message(&mut self) -> Option<pmtu::Message> {
        match &mut self.pmtu {
            Some(state) => state.messages.recv().await,
            None => std::future::pending().await,
        }
    }

    pub(super) async fn probe_pmtu(&mut self, now: std::time::Instant) {
        let Some(state) = &mut self.pmtu else { return };
        let Some(probe) = state.discovery.probe(now) else {
            return;
        };
        let Ok(overhead) = self.codec.encrypted_record_len(0, 0) else {
            return;
        };
        let Ok(record) = self.codec.encrypt_packet(&probe.encode(overhead), &[]) else {
            return;
        };
        let failed = self.send_datagram(&record).await.is_err();
        if let Some(state) = &mut self.pmtu {
            // When expanded data is not in use, restore ordinary socket behavior.
            if state.discovery.budget(now) == UDP_BUDGET {
                let _ = state.df.set(false);
            }
            if failed {
                state.discovery.failed(now);
            }
        }
    }

    pub(super) async fn handle_pmtu(&mut self, message: pmtu::Message) -> Result<()> {
        let Some(state) = &mut self.pmtu else {
            return Ok(());
        };
        if message.acknowledgment {
            let now = std::time::Instant::now();
            let previous = state.discovery.budget(now);
            state.discovery.acknowledge(message, now);
            let budget = state.discovery.budget(now);
            if previous != budget {
                log::debug!(
                    "Direct UDP peer {:?} confirmed TX UDP payload budget {budget}",
                    self.socket.peer_addr().ok()
                );
            }
        } else {
            let overhead = self.codec.encrypted_record_len(0, 0)?;
            let ack = message.ack(state.receive_limit).encode(overhead);
            self.send(&ack).await?;
        }
        Ok(())
    }

    async fn send_datagram(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if self.datagram_limit.is_some_and(|limit| bytes.len() > limit) {
            #[cfg(target_os = "windows")]
            let code = 10040;
            #[cfg(not(target_os = "windows"))]
            let code = libc::EMSGSIZE;
            return Err(io::Error::from_raw_os_error(code));
        }
        let expanded = bytes.len() > UDP_BUDGET;
        if let Some(state) = &mut self.pmtu {
            state.df.set(expanded)?;
        }
        match self.socket.send(bytes).await {
            Ok(len) if len == bytes.len() => Ok(()),
            Ok(_) => Err(std::io::ErrorKind::WriteZero.into()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn send(&mut self, body: &[u8]) -> Result<()> {
        let mut budget = self
            .pmtu
            .as_mut()
            .map(|state| state.discovery.budget(std::time::Instant::now()))
            .filter(|&budget| budget > UDP_BUDGET)
            .unwrap_or(self.fallback_budget);
        let record = self.codec.encrypt_packet(body, &[])?;
        let mut result = self.send_record(&record, budget).await;
        for _ in 0..MAX_SIZE_RETRIES {
            if !result
                .as_ref()
                .err()
                .and_then(|error| error.downcast_ref::<io::Error>())
                .is_some_and(super::super::udp_message_too_large)
            {
                break;
            }
            if budget > UDP_BUDGET {
                if let Some(state) = &mut self.pmtu {
                    state.discovery.downshift(std::time::Instant::now());
                }
            }
            let kernel_payload = self.socket.peer_addr().ok().and_then(|peer| {
                let ipv6 = peer.is_ipv6();
                let mtu = crate::protocol::pmtu::socket_path_mtu(&self.socket, ipv6)?;
                (mtu as usize).checked_sub(if ipv6 { 48 } else { 28 })
            });
            let next_budget = smaller_udp_budget(budget, kernel_payload);
            if next_budget < budget {
                log::debug!(
                    "Direct UDP TX UDP payload budget {budget} -> {next_budget} after EMSGSIZE"
                );
            }
            budget = next_budget;
            self.fallback_budget = self.fallback_budget.min(budget);
            // Reuse the ciphertext. send_record assigns a new fragment ID so
            // any prefix from the previous attempt cannot mix with this one.
            result = self.send_record(&record, budget).await;
        }
        result
    }

    async fn send_record(&mut self, record: &[u8], budget: usize) -> Result<()> {
        if record.len() <= budget {
            self.send_datagram(record).await?;
        } else {
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("peer record ID exhausted"))?;
            for part in data_frag::fragment_record(
                record,
                &self.frag,
                self.next_id,
                budget - data_frag::HEADER_LEN,
            )? {
                self.send_datagram(&part).await?;
            }
        }
        Ok(())
    }
}

pub(in super::super) struct DatagramReceiver {
    socket: Arc<UdpSocket>,
    codec: PacketCodec,
    frag: Zeroizing<[u8; 32]>,
    reassembler: data_frag::DataReassembler,
    buffer: Vec<u8>,
    last: Option<LastFlight>,
    pmtu: Option<RxPmtu>,
}

impl DatagramReceiver {
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let n = match self.socket.recv(&mut self.buffer).await {
                Err(error) if super::super::udp_message_too_large(&error) => continue,
                result => result?,
            };
            // Unix truncates excess bytes; the extra buffer byte detects that case.
            if n == self.buffer.len() {
                continue;
            }
            let bytes = &self.buffer[..n];
            let now = Instant::now();
            if self.last.as_ref().is_some_and(|last| now >= last.until) {
                self.last = None;
            }
            if bytes.starts_with(MAGIC) {
                if let Some(last) = &mut self.last {
                    if now >= last.next
                        && Part::parse(bytes, &last.rx_auth).is_some_and(|p| {
                            p.sequence == last.sequence && p.attempt == last.attempt
                        })
                    {
                        last.next = now + RETRY;
                        transmit(&self.socket, &last.bytes).await?;
                    }
                }
                continue;
            }
            let assembled;
            let fragmented = data_frag::is_data_fragment(bytes);
            let record = if fragmented {
                let Ok(Some(value)) = self.reassembler.push(bytes, &self.frag) else {
                    continue;
                };
                assembled = value;
                &assembled
            } else {
                bytes
            };
            if let Ok(plain) = self.codec.decrypt_packet(record) {
                if pmtu::Message::is_control(&plain) {
                    if !fragmented {
                        if let Some(state) = &self.pmtu {
                            let overhead = self.codec.encrypted_record_len(0, 0)?;
                            if let Some(message) = pmtu::Message::decode(&plain, n, overhead) {
                                let _ = state.messages.try_send(message);
                            }
                        }
                    }
                    continue;
                }
                if !plain.is_empty() {
                    self.last = None;
                    return Ok(plain);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_udp_size_retries_can_go_below_the_legacy_budget() {
        let floor = data_frag::IPV4_MIN_UDP_PAYLOAD;
        assert_eq!(smaller_udp_budget(1452, None), UDP_BUDGET);
        assert_eq!(smaller_udp_budget(1452, Some(1400)), UDP_BUDGET);
        assert_eq!(smaller_udp_budget(1452, Some(1040)), 1040);
        assert_eq!(smaller_udp_budget(UDP_BUDGET, Some(1040)), 1040);
        assert_eq!(smaller_udp_budget(UDP_BUDGET, Some(1452)), floor);
        assert_eq!(smaller_udp_budget(1040, None), floor);
        assert_eq!(smaller_udp_budget(floor, Some(floor - 1)), floor);
    }

    #[tokio::test]
    async fn direct_udp_retries_emsgsize_and_delivers_to_a_legacy_receiver() {
        let tx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        tx.connect(rx.local_addr().unwrap()).await.unwrap();
        rx.connect(tx.local_addr().unwrap()).await.unwrap();
        let key = [42; 32];
        let cipher = super::super::PeerCipher::ChaCha20Poly1305;
        let mut send = DatagramSender {
            socket: tx,
            codec: PacketCodec::new_peer(&key, cipher),
            cipher,
            frag: Zeroizing::new(derive_data_frag_key(&key)),
            next_id: 0,
            fallback_budget: UDP_BUDGET,
            pmtu: None,
            datagram_limit: Some(1100),
        };
        let mut recv = DatagramReceiver {
            socket: rx,
            codec: PacketCodec::new_peer(&key, cipher),
            frag: Zeroizing::new(derive_data_frag_key(&key)),
            reassembler: data_frag::DataReassembler::new(),
            buffer: vec![0; UDP_BUDGET + 1],
            last: None,
            pmtu: None,
        };
        let packet = vec![0x45; 1800];
        send.send(&packet).await.unwrap();
        assert_eq!(send.next_id, 2);
        assert_eq!(send.fallback_budget, data_frag::IPV4_MIN_UDP_PAYLOAD);
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), recv.recv())
                .await
                .unwrap()
                .unwrap(),
            packet
        );
        send.send(&packet).await.unwrap();
        assert_eq!(send.next_id, 3);
    }

    #[test]
    fn native_peer_udp_handshake_reorders_and_authenticates_fragments() {
        let admission = Zeroizing::new([9; 32]);
        let head = [42; CHUNK];
        let make = |index, data: &[u8]| {
            Part {
                attempt: [23; 12],
                sequence: 0,
                index,
                count: 2,
                data,
            }
            .encode(&admission)
        };

        let first = make(0, &head);
        let last = make(1, b"tail");
        let mut damaged = first.clone();
        damaged[HEADER] ^= 1;
        assert!(Part::parse(&damaged, &admission).is_none());
        assert!(Part::parse(&first, &Zeroizing::new([8; 32])).is_none());
        assert!(Part::parse(&make(0, b"short"), &admission).is_none());

        let mut assembly = Assembly::default();
        let mut parse = |packet: &[u8]| assembly.insert(Part::parse(packet, &admission).unwrap());
        assert!(parse(&last).unwrap().is_none());
        assert!(parse(&last).unwrap().is_none());
        assert!(parse(&make(1, b"changed")).is_err());
        assert_eq!(
            parse(&first).unwrap().unwrap(),
            [head.as_slice(), b"tail"].concat()
        );
    }
}
