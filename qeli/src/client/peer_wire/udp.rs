//! Only the small mutual-TLS handshake is retransmitted here. After the handshake,
//! ordinary datagrams use fresh directional exporter keys, PacketCodec replay windows
//! and the same authenticated fragment envelopes as the client/server UDP carrier.
use super::{tls, Credentials, Receiver, Sender, HANDSHAKE_BUDGET};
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
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

const UDP_BUDGET: usize = 1200;
const MAGIC: &[u8; 4] = b"QPH1";
const HEADER: usize = 4 + 12 + 3;
const TAG: usize = 16;
const CHUNK: usize = UDP_BUDGET - HEADER - TAG;
const MAX_PARTS: usize = 8;
const MAX_FLIGHT: usize = MAX_PARTS * CHUNK;
const MAX_TURNS: u8 = 8;
const MAX_SUPERSEDED_ATTEMPTS: usize = 3;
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

pub(super) async fn authenticate(
    socket: Arc<UdpSocket>,
    auth: &Credentials,
) -> Result<(Sender, Receiver)> {
    socket.peer_addr()?;
    let tx_auth = admission(auth, auth.initiator)?;
    let rx_auth = admission(auth, !auth.initiator)?;
    let mut conn = tls::datagram_session(auth)?;
    conn.set_buffer_limit(Some(MAX_FLIGHT));
    let mut attempt: Attempt = if auth.initiator {
        rand::random()
    } else {
        [0; 12]
    };
    let mut outgoing = if auth.initiator {
        ensure!(attempt != [0; 12], "empty UDP handshake nonce");
        take_flight(&mut conn, &tx_auth, attempt, 0)?
    } else {
        // Open the initiator's NAT path even when both gateways block unsolicited
        // inbound packets. The knock is fixed-size and never triggers a reply.
        vec![Part {
            attempt,
            sequence: KNOCK,
            index: 0,
            count: 1,
            data: &[],
        }
        .encode(&tx_auth)]
    };
    let mut tick = tokio::time::interval(RETRY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut expected = u8::from(auth.initiator);
    let mut assembly = Assembly::default();
    let mut pending_hello = ([0; 12], Assembly::default());
    let mut superseded = Vec::new();
    let mut sent_confirmation = false;
    let mut remote_confirmation = Vec::new();
    let mut tmp = [0; UDP_BUDGET + 1];
    loop {
        let n = tokio::select! {
            _ = tick.tick() => { transmit(&socket, &outgoing).await?; continue; }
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
        let flight = if !auth.initiator && part.sequence == 0 && part.attempt != attempt {
            // NAT can pass a previous ClientHello just as an initiator times out.
            // A complete, admission-checked hello for its next attempt can replace
            // the unfinished transcript without waiting for our own deadline.
            let next = part.attempt;
            if superseded.contains(&next) || superseded.len() == MAX_SUPERSEDED_ATTEMPTS {
                continue;
            }
            if pending_hello.0 != next {
                pending_hello = (next, Assembly::default());
            }
            let Some(flight) = pending_hello.1.insert(part)? else {
                continue;
            };
            if attempt != [0; 12] {
                log::debug!("peer UDP initiator restarted before confirmation");
                superseded.push(attempt);
                conn = tls::datagram_session(auth)?;
                conn.set_buffer_limit(Some(MAX_FLIGHT));
                expected = 0;
                assembly = Assembly::default();
                sent_confirmation = false;
                remote_confirmation.clear();
            }
            attempt = next;
            flight
        } else {
            if part.sequence != expected || part.attempt != attempt {
                continue;
            }
            let Some(flight) = assembly.insert(part)? else {
                continue;
            };
            flight
        };
        let mut wire = flight.as_slice();
        while !wire.is_empty() {
            ensure!(conn.read_tls(&mut wire)? > 0, "incomplete UDP TLS flight");
            let state = conn.process_new_packets()?;
            ensure!(!state.peer_has_closed(), "peer closed UDP TLS handshake");
        }
        if !conn.is_handshaking() {
            ensure!(
                conn.alpn_protocol() == Some(tls::UDP_ALPN),
                "peer UDP ALPN mismatch"
            );
            if !sent_confirmation {
                conn.writer()
                    .write_all(&auth.confirmation(auth.initiator))?;
                sent_confirmation = true;
            }
            // Exhaust queued plaintext without treating WouldBlock as handshake failure.
            loop {
                let mut plaintext = [0; 18];
                match conn.reader().read(&mut plaintext) {
                    Ok(0) => bail!("peer closed UDP TLS confirmation"),
                    Ok(n) => {
                        remote_confirmation.extend_from_slice(&plaintext[..n]);
                        ensure!(
                            remote_confirmation.len() <= 17,
                            "oversized UDP TLS confirmation"
                        );
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        ensure!(expected < MAX_TURNS, "too many UDP TLS flights");
        outgoing = take_flight(&mut conn, &tx_auth, attempt, expected + 1)?;
        transmit(&socket, &outgoing).await?;
        if remote_confirmation.len() == 17 {
            ensure!(
                sent_confirmation && remote_confirmation == auth.confirmation(!auth.initiator),
                "peer UDP grant mismatch"
            );
            // Recover a lost final response if the peer repeats its last fully
            // authenticated flight after the receiver has started consuming packets.
            let last = (!outgoing.is_empty()).then(|| LastFlight {
                bytes: outgoing,
                rx_auth,
                attempt,
                sequence: expected,
                next: Instant::now() + RETRY,
                until: Instant::now() + HANDSHAKE_BUDGET,
            });
            let mut keys = Zeroizing::new([0u8; 64]);
            conn.export_keying_material(
                &mut keys[..],
                b"EXPORTER-qeli-peer-udp-data-v1",
                Some(&auth.id),
            )?;
            let (a, b) = keys.split_at(32);
            let (tx, rx) = if auth.initiator { (a, b) } else { (b, a) };
            let tx: &[u8; 32] = tx.try_into().expect("32-byte directional key");
            let rx: &[u8; 32] = rx.try_into().expect("32-byte directional key");
            let sender = DatagramSender {
                socket: socket.clone(),
                frag: Zeroizing::new(derive_data_frag_key(tx)),
                codec: PacketCodec::new(*tx),
                next_id: 0,
            };
            let receiver = DatagramReceiver {
                socket,
                last,
                frag: Zeroizing::new(derive_data_frag_key(rx)),
                codec: PacketCodec::new(*rx),
                reassembler: data_frag::DataReassembler::new(),
            };
            return Ok((
                Sender::Udp(Box::new(sender)),
                Receiver::Udp(Box::new(receiver)),
            ));
        }
        ensure!(!outgoing.is_empty(), "UDP TLS handshake stalled");
        expected += 2;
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

pub(in super::super) struct DatagramSender {
    socket: Arc<UdpSocket>,
    codec: PacketCodec,
    frag: Zeroizing<[u8; 32]>,
    next_id: u64,
}

impl DatagramSender {
    pub(super) async fn send(&mut self, body: &[u8]) -> Result<()> {
        let record = self.codec.encrypt_packet(body, &[])?;
        if record.len() <= UDP_BUDGET {
            ensure!(
                self.socket.send(&record).await? == record.len(),
                "short UDP record send"
            );
        } else {
            self.next_id = self
                .next_id
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("peer record ID exhausted"))?;
            for part in data_frag::fragment_record(
                &record,
                &self.frag,
                self.next_id,
                UDP_BUDGET - data_frag::HEADER_LEN,
            )? {
                ensure!(
                    self.socket.send(&part).await? == part.len(),
                    "short UDP fragment send"
                );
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
    last: Option<LastFlight>,
}

impl DatagramReceiver {
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut buf = [0; UDP_BUDGET + 1];
        loop {
            let n = self.socket.recv(&mut buf).await?;
            if n > UDP_BUDGET {
                continue;
            }
            let bytes = &buf[..n];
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
            let record = if data_frag::is_data_fragment(bytes) {
                let Ok(Some(value)) = self.reassembler.push(bytes, &self.frag) else {
                    continue;
                };
                assembled = value;
                &assembled
            } else {
                bytes
            };
            if let Ok(plain) = self.codec.decrypt_packet(record) {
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
