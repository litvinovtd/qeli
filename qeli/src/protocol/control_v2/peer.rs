//! Bounded authorization messages for a pair of existing VPN leases.
//!
//! These records belong inside an authenticated CONTROL_V2 session. A decoded
//! message is only syntactically valid. The runtime must still check negotiated
//! support, live lease ownership, policy and the pending exchange. An invitation
//! contains no certificate pin or physical network endpoint. A grant is scoped
//! to its recipient's pending request or acceptance and has a short lifetime.

use super::{ControlV2Error, Frame};
use crate::config::peer_cipher::PeerCipher;
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const PROPOSE: u8 = 0x30;
const INVITE: u8 = 0x31;
const ACCEPT: u8 = 0x32;
const GRANT: u8 = 0x33;
const REVOKE: u8 = 0x34;
const RENEW: u8 = 0x35;
const REFRESH: u8 = 0x36;
const OBSERVE: u8 = 0x37;
const OBSERVED_PORT: u8 = 0x38;
const REQUEST_OBSERVATION: u8 = 0x39;
const HINT: u8 = 0x3a;
const KEEPALIVE: u8 = 0x3b;
const LAN_GRANT: u8 = 0x3c;
const GRANT_ACK: u8 = 0x3d;
const RELEASE: u8 = 0x3e;
const TELEMETRY: u8 = 0x3f;
const REVOKE_ACK: u8 = 0x40;
pub(crate) const LAN_GRANT_V2: u8 = 0x41;
pub(crate) const LAN_V2_CHUNK_BYTES: usize = 256;
const LAN_V2_BYTES: usize = LAN_V2_CHUNK_BYTES * super::MAX_PARTS as usize;
const LAN_V1_PREFIXES: usize = 8;
const PREFIX_BYTES: usize = 5;
// Worst-case encoded grant header, both length fields and the cipher trailer.
const LAN_V2_FIXED_BYTES: usize = 132;
const PEER_DETAILS_TAG: u8 = 0x81;
pub const MIN_PEER_PORT: u16 = 1024;
pub const MAX_GRANT_SECONDS: u8 = 30;

/// A server-generated, single-exchange identifier scoped to the current sessions.
pub type ExchangeId = [u8; 16];
/// An endpoint's random challenge, renewed for each new proposal or acceptance.
pub type RequestId = [u8; 16];
/// SHA-256 of the DER SubjectPublicKeyInfo of a peer's direct-transport key.
pub type KeyPin = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportPath {
    Udp = 1,
    Tcp = 2,
    Server = 3,
    UdpFallback = 4,
    TcpPreferred = 5,
    UdpOnly = 6,
    TcpOnly = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerReport {
    pub sequence: u32,
    pub path: ReportPath,
    pub udp_bytes: u64,
    pub tcp_bytes: u64,
    pub relay_admitted_bytes: u64,
    pub ciphers: [Option<PeerCipher>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    pub local: IpAddr,
    pub peer: IpAddr,
}

impl Addresses {
    pub(crate) fn is_valid(self) -> bool {
        self.local.is_ipv4() == self.peer.is_ipv4()
            && self.local != self.peer
            && valid_lease(self.local)
            && valid_lease(self.peer)
    }
}

/// Sorted and deduplicated. Cloning a grant shares its immutable prefix lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LanPrefixes(std::sync::Arc<Vec<Ipv4Net>>);

impl LanPrefixes {
    pub(crate) fn iter(&self) -> impl Iterator<Item = Ipv4Net> + '_ {
        self.0.iter().copied()
    }

    pub(crate) fn insert(&mut self, network: Ipv4Net) -> Option<()> {
        if !valid_lan_prefix(network) {
            return None;
        }
        if let Err(index) = self.0.binary_search(&network) {
            if self.0.len() >= (LAN_V2_BYTES - LAN_V2_FIXED_BYTES) / PREFIX_BYTES {
                return None;
            }
            std::sync::Arc::make_mut(&mut self.0).insert(index, network);
        }
        Some(())
    }

    /// Both lists are sorted by network address, including nested prefixes.
    pub(crate) fn overlaps_with(&self, other: &Self) -> bool {
        let mut left = self.iter();
        let mut right = other.iter();
        let (mut a, mut b) = (left.next(), right.next());
        while let (Some(first), Some(second)) = (a, b) {
            if first.broadcast() < second.network() {
                a = left.next();
            } else if second.broadcast() < first.network() {
                b = right.next();
            } else {
                return true;
            }
        }
        false
    }

    fn contains(&self, address: IpAddr) -> bool {
        matches!(address, IpAddr::V4(ip) if self.iter().any(|net| net.contains(&ip)))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn valid_lan_prefix(network: Ipv4Net) -> bool {
    network.addr() == network.network()
        && network.network().is_private()
        && network.broadcast().is_private()
        && network.prefix_len() >= 8
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanScope {
    pub local: LanPrefixes,
    pub peer: LanPrefixes,
}

impl LanScope {
    /// One empty list restricts that side to its authenticated VPN lease.
    pub(crate) fn is_host_lan(&self) -> bool {
        self.local.is_empty() != self.peer.is_empty()
    }

    pub(crate) fn requires_v2(&self) -> bool {
        self.is_host_lan()
            || self.local.0.len() > LAN_V1_PREFIXES
            || self.peer.0.len() > LAN_V1_PREFIXES
    }

    pub(crate) fn fits_v2(&self) -> bool {
        LAN_V2_FIXED_BYTES + (self.local.0.len() + self.peer.0.len()) * PREFIX_BYTES <= LAN_V2_BYTES
    }

    fn valid(&self, addresses: Addresses) -> bool {
        let IpAddr::V4(local) = addresses.local else {
            return false;
        };
        let IpAddr::V4(peer) = addresses.peer else {
            return false;
        };
        !(self.local.is_empty() && self.peer.is_empty())
            && !self.local.contains(local.into())
            && !self.local.contains(peer.into())
            && !self.peer.contains(local.into())
            && !self.peer.contains(peer.into())
            && !self.local.overlaps_with(&self.peer)
    }

    #[cfg(any(
        test,
        feature = "experimental-peer-control",
        all(
            feature = "experimental-peer-client",
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "windows",
                target_os = "macos",
                target_os = "ios"
            )
        )
    ))]
    pub(crate) fn matches(&self, leases: Addresses, local: IpAddr, peer: IpAddr) -> bool {
        let host = |prefixes: &LanPrefixes, lease, address| {
            if prefixes.is_empty() {
                return address == lease;
            }
            matches!(address, IpAddr::V4(ip) if valid_lease(address) && prefixes.iter().any(|net| {
                net.contains(&ip) && (net.prefix_len() >= 31 || (ip != net.network() && ip != net.broadcast()))
            }))
        };
        host(&self.local, leases.local, local) && host(&self.peer, leases.peer, peer)
    }
}

fn write_prefixes(output: &mut Vec<u8>, prefixes: &LanPrefixes, v2: bool) {
    let count = prefixes.0.len();
    if v2 {
        output.extend_from_slice(&(count as u16).to_be_bytes());
    } else {
        output.push(count as u8);
    }
    for network in prefixes.iter() {
        output.extend_from_slice(&network.network().octets());
        output.push(network.prefix_len());
    }
}

fn read_prefixes(input: &mut &[u8], v2: bool) -> Result<LanPrefixes, ControlV2Error> {
    use ControlV2Error::InvalidPeerAuthorization as Invalid;
    let count = if v2 {
        usize::from(u16::from_be_bytes(take(input)?))
    } else {
        let [count] = take(input)?;
        usize::from(count)
    };
    if count > input.len() / PREFIX_BYTES || (!v2 && !(1..=LAN_V1_PREFIXES).contains(&count)) {
        return Err(Invalid);
    }
    let mut prefixes = LanPrefixes::default();
    for _ in 0..count {
        let address = Ipv4Addr::from(take::<4>(input)?);
        let [length] = take(input)?;
        let network = Ipv4Net::new(address, length).map_err(|_| Invalid)?;
        prefixes.insert(network).ok_or(Invalid)?;
    }
    if prefixes.0.len() != count {
        return Err(Invalid);
    }
    Ok(prefixes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    /// Keep the authenticated relay session available during active direct forwarding.
    KeepAlive,
    /// An authenticated hint that this relayed packet reached a current VPN lease.
    /// May prompt a proposal. It confers no authority and carries no WAN endpoint.
    Hint {
        addresses: Addresses,
    },
    Propose {
        /// A fresh, random ID per proposal. Retransmissions reuse the same ID.
        request_id: RequestId,
        addresses: Addresses,
        local_key: KeyPin,
        listen_port: u16,
        cipher: Option<PeerCipher>,
    },
    Invite {
        id: ExchangeId,
        addresses: Addresses,
    },
    Accept {
        id: ExchangeId,
        request_id: RequestId,
        local_key: KeyPin,
        listen_port: u16,
        cipher: Option<PeerCipher>,
    },
    Grant {
        id: ExchangeId,
        /// Echo this recipient's own fresh proposal or acceptance challenge.
        request_id: RequestId,
        addresses: Addresses,
        local_key: KeyPin,
        peer_key: KeyPin,
        endpoint: SocketAddr,
        lan: Option<LanScope>,
        cipher: PeerCipher,
        details: bool,
        valid_seconds: u8,
    },
    Revoke {
        id: ExchangeId,
    },
    RevokeAck {
        id: ExchangeId,
    },
    GrantAck {
        id: ExchangeId,
    },
    /// Either authenticated participant may release the current grant. The
    /// server forwards the release to the other participant.
    Release {
        id: ExchangeId,
    },
    /// Opaque capability for one outbound observation on the direct UDP socket.
    Observe {
        id: ExchangeId,
        round: u32,
        confirm: bool,
        token: [u8; 32],
    },
    /// The IP stays pinned to the authenticated primary carrier.
    ObservedPort {
        id: ExchangeId,
        round: u32,
        port: u16,
    },
    RequestObservation {
        id: ExchangeId,
        round: u32,
    },
    Telemetry {
        id: ExchangeId,
        report: PeerReport,
    },
    /// Both current session owners must independently consent to each next round.
    Renew {
        id: ExchangeId,
        round: u32,
        request_id: RequestId,
    },
    Refresh {
        id: ExchangeId,
        round: u32,
        request_id: RequestId,
        valid_seconds: u8,
    },
}

impl Message {
    /// Encode one unfragmented, ordinary-priority control record.
    pub fn encode(&self, message_id: u32) -> Result<Vec<u8>, ControlV2Error> {
        let (kind, payload) = self.clone().encode_payload()?;
        Self::part(kind, message_id, 0, 1, &payload)
    }

    #[cfg(any(feature = "experimental-peer-control", test))]
    pub(crate) fn encode_frames(self, message_id: u32) -> Result<Vec<Vec<u8>>, ControlV2Error> {
        let (kind, payload) = self.encode_payload()?;
        if kind != LAN_GRANT_V2 {
            return Ok(vec![Self::part(kind, message_id, 0, 1, &payload)?]);
        }
        let count = payload.len().div_ceil(LAN_V2_CHUNK_BYTES) as u16;
        payload
            .chunks(LAN_V2_CHUNK_BYTES)
            .enumerate()
            .map(|(index, part)| Self::part(kind, message_id, index as u16, count, part))
            .collect()
    }

    fn encode_payload(self) -> Result<(u8, Vec<u8>), ControlV2Error> {
        let mut payload = Vec::new();
        let message_type = match self {
            Self::KeepAlive => KEEPALIVE,
            Self::Hint { addresses } => {
                write_addresses(&mut payload, addresses)?;
                HINT
            }
            Self::Propose {
                request_id,
                addresses,
                local_key,
                listen_port,
                cipher,
            } => {
                payload.extend_from_slice(&request_id);
                write_addresses(&mut payload, addresses)?;
                payload.extend_from_slice(&local_key);
                payload.extend_from_slice(&listen_port.to_be_bytes());
                if let Some(cipher) = cipher {
                    payload.extend_from_slice(&[PEER_DETAILS_TAG, cipher as u8]);
                }
                PROPOSE
            }
            Self::Invite { id, addresses } => {
                payload.extend_from_slice(&id);
                write_addresses(&mut payload, addresses)?;
                INVITE
            }
            Self::Accept {
                id,
                request_id,
                local_key,
                listen_port,
                cipher,
            } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&request_id);
                payload.extend_from_slice(&local_key);
                payload.extend_from_slice(&listen_port.to_be_bytes());
                if let Some(cipher) = cipher {
                    payload.extend_from_slice(&[PEER_DETAILS_TAG, cipher as u8]);
                }
                ACCEPT
            }
            Self::Grant {
                id,
                request_id,
                addresses,
                local_key,
                peer_key,
                endpoint,
                lan,
                cipher,
                details,
                valid_seconds,
            } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&request_id);
                write_addresses(&mut payload, addresses)?;
                payload.extend_from_slice(&local_key);
                payload.extend_from_slice(&peer_key);
                match endpoint {
                    SocketAddr::V4(address) => {
                        payload.push(4);
                        payload.extend_from_slice(&address.ip().octets());
                    }
                    SocketAddr::V6(address)
                        if address.scope_id() == 0 && address.flowinfo() == 0 =>
                    {
                        payload.push(6);
                        payload.extend_from_slice(&address.ip().octets());
                    }
                    _ => return Err(ControlV2Error::InvalidPeerAuthorization),
                }
                payload.extend_from_slice(&endpoint.port().to_be_bytes());
                payload.push(valid_seconds);
                let v2 = lan.as_ref().is_some_and(LanScope::requires_v2);
                if let Some(lan) = &lan {
                    if !lan.valid(addresses) || (v2 && !lan.fits_v2()) {
                        return Err(ControlV2Error::InvalidPeerAuthorization);
                    }
                    write_prefixes(&mut payload, &lan.local, v2);
                    write_prefixes(&mut payload, &lan.peer, v2);
                }
                // Details are sent only when both peers negotiated the extension.
                if details {
                    payload.extend_from_slice(&[cipher as u8, PEER_DETAILS_TAG]);
                } else if cipher != PeerCipher::Auto {
                    payload.push(cipher as u8);
                }
                match (lan.is_some(), v2) {
                    (true, true) => LAN_GRANT_V2,
                    (true, false) => LAN_GRANT,
                    (false, _) => GRANT,
                }
            }
            Self::Renew {
                id,
                round,
                request_id,
            }
            | Self::Refresh {
                id,
                round,
                request_id,
                ..
            } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&round.to_be_bytes());
                payload.extend_from_slice(&request_id);
                if let Self::Refresh { valid_seconds, .. } = self {
                    payload.push(valid_seconds);
                    REFRESH
                } else {
                    RENEW
                }
            }
            Self::Revoke { id }
            | Self::RevokeAck { id }
            | Self::GrantAck { id }
            | Self::Release { id } => {
                payload.extend_from_slice(&id);
                match self {
                    Self::GrantAck { .. } => GRANT_ACK,
                    Self::RevokeAck { .. } => REVOKE_ACK,
                    Self::Release { .. } => RELEASE,
                    _ => REVOKE,
                }
            }
            Self::Observe {
                id,
                round,
                confirm,
                token,
            } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&round.to_be_bytes());
                payload.push(u8::from(confirm));
                payload.extend_from_slice(&token);
                OBSERVE
            }
            Self::ObservedPort { id, round, port } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&round.to_be_bytes());
                payload.extend_from_slice(&port.to_be_bytes());
                OBSERVED_PORT
            }
            Self::Telemetry { id, report } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&report.sequence.to_be_bytes());
                payload.push(report.path as u8);
                payload.extend_from_slice(&report.udp_bytes.to_be_bytes());
                payload.extend_from_slice(&report.tcp_bytes.to_be_bytes());
                payload.extend_from_slice(&report.relay_admitted_bytes.to_be_bytes());
                if report.ciphers.iter().any(Option::is_some) {
                    payload.extend(
                        report
                            .ciphers
                            .map(|cipher| cipher.map_or(0, |cipher| cipher as u8)),
                    );
                }
                TELEMETRY
            }
            Self::RequestObservation { id, round } => {
                payload.extend_from_slice(&id);
                payload.extend_from_slice(&round.to_be_bytes());
                REQUEST_OBSERVATION
            }
        };
        Ok((message_type, payload))
    }

    fn part(
        message_type: u8,
        message_id: u32,
        part_index: u16,
        part_count: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, ControlV2Error> {
        Frame {
            message_type,
            flags: 0,
            message_id,
            part_index,
            part_count,
            payload,
        }
        .encode()
    }

    /// Enforce message direction after the caller has checked capability negotiation.
    pub fn decode(frame: Frame<'_>, direction: Direction) -> Result<Option<Self>, ControlV2Error> {
        let message = parse_frame(frame)?;
        if let Some(message) = &message {
            let expected = match message {
                Self::KeepAlive
                | Self::GrantAck { .. }
                | Self::RevokeAck { .. }
                | Self::Propose { .. }
                | Self::Accept { .. }
                | Self::Renew { .. }
                | Self::Telemetry { .. }
                | Self::RequestObservation { .. } => Direction::ClientToServer,
                _ => Direction::ServerToClient,
            };
            if expected != direction && !matches!(message, Self::Release { .. }) {
                return Err(ControlV2Error::InvalidPeerAuthorization);
            }
        }
        Ok(message)
    }
}

pub(super) fn validate_frame(frame: Frame<'_>) -> Result<(), ControlV2Error> {
    if frame.message_type == LAN_GRANT_V2 {
        if frame.flags != 0
            || frame.message_id == 0
            || frame.payload.is_empty()
            || frame.payload.len() > LAN_V2_CHUNK_BYTES
            || (frame.part_index + 1 < frame.part_count
                && frame.payload.len() != LAN_V2_CHUNK_BYTES)
        {
            return Err(ControlV2Error::InvalidPeerAuthorization);
        }
        return Ok(());
    }
    parse_frame(frame).map(|_| ())
}

pub(crate) fn is_peer_type(message_type: u8) -> bool {
    matches!(
        message_type,
        PROPOSE
            | INVITE
            | ACCEPT
            | GRANT
            | LAN_GRANT
            | LAN_GRANT_V2
            | GRANT_ACK
            | RELEASE
            | TELEMETRY
            | REVOKE_ACK
            | REVOKE
            | RENEW
            | REFRESH
            | OBSERVE
            | OBSERVED_PORT
            | REQUEST_OBSERVATION
            | HINT
            | KEEPALIVE
    )
}

fn parse_frame(frame: Frame<'_>) -> Result<Option<Message>, ControlV2Error> {
    use ControlV2Error::InvalidPeerAuthorization as Invalid;

    if !is_peer_type(frame.message_type) {
        return Ok(None);
    }
    if frame.flags != 0 || frame.message_id == 0 || frame.part_index != 0 || frame.part_count != 1 {
        return Err(Invalid);
    }

    let mut payload = frame.payload;
    let message = match frame.message_type {
        KEEPALIVE => Message::KeepAlive,
        HINT => Message::Hint {
            addresses: read_addresses(&mut payload)?,
        },
        PROPOSE => Message::Propose {
            request_id: take_nonzero(&mut payload)?,
            addresses: read_addresses(&mut payload)?,
            local_key: take_nonzero(&mut payload)?,
            listen_port: read_port(&mut payload)?,
            cipher: read_cipher_preference(&mut payload)?,
        },
        INVITE => Message::Invite {
            id: take_nonzero(&mut payload)?,
            addresses: read_addresses(&mut payload)?,
        },
        ACCEPT => Message::Accept {
            id: take_nonzero(&mut payload)?,
            request_id: take_nonzero(&mut payload)?,
            local_key: take_nonzero(&mut payload)?,
            listen_port: read_port(&mut payload)?,
            cipher: read_cipher_preference(&mut payload)?,
        },
        GRANT | LAN_GRANT | LAN_GRANT_V2 => {
            let id = take_nonzero(&mut payload)?;
            let request_id = take_nonzero(&mut payload)?;
            let addresses = read_addresses(&mut payload)?;
            let local_key = take_nonzero(&mut payload)?;
            let peer_key = take_nonzero(&mut payload)?;
            let ip = match take(&mut payload)? {
                [4] => IpAddr::V4(Ipv4Addr::from(take::<4>(&mut payload)?)),
                [6] => IpAddr::V6(Ipv6Addr::from(take::<16>(&mut payload)?)),
                _ => return Err(Invalid),
            };
            if !valid_lease(ip) {
                return Err(Invalid);
            }
            let endpoint = SocketAddr::new(ip, read_port(&mut payload)?);
            let [valid_seconds] = take(&mut payload)?;
            if !(1..=MAX_GRANT_SECONDS).contains(&valid_seconds) || local_key == peer_key {
                return Err(Invalid);
            }
            let lan = if frame.message_type != GRANT {
                let v2 = frame.message_type == LAN_GRANT_V2;
                let scope = LanScope {
                    local: read_prefixes(&mut payload, v2)?,
                    peer: read_prefixes(&mut payload, v2)?,
                };
                if !scope.valid(addresses) || (v2 && (!scope.requires_v2() || !scope.fits_v2())) {
                    return Err(Invalid);
                }
                Some(scope)
            } else {
                None
            };
            let (cipher, details) = match payload {
                [] => (PeerCipher::Auto, false),
                [value] => (PeerCipher::from_wire(*value).ok_or(Invalid)?, false),
                [value, PEER_DETAILS_TAG] => (parse_cipher(*value)?, true),
                _ => return Err(Invalid),
            };
            payload = &[];
            Message::Grant {
                lan,
                cipher,
                details,
                id,
                request_id,
                addresses,
                local_key,
                peer_key,
                endpoint,
                valid_seconds,
            }
        }
        RENEW | REFRESH => {
            let id = take_nonzero(&mut payload)?;
            let round = u32::from_be_bytes(take_nonzero(&mut payload)?);
            let request_id = take_nonzero(&mut payload)?;
            if frame.message_type == RENEW {
                Message::Renew {
                    id,
                    round,
                    request_id,
                }
            } else {
                let [valid_seconds] = take(&mut payload)?;
                if !(1..=MAX_GRANT_SECONDS).contains(&valid_seconds) {
                    return Err(Invalid);
                }
                Message::Refresh {
                    id,
                    round,
                    request_id,
                    valid_seconds,
                }
            }
        }
        TELEMETRY => {
            let id = take_nonzero(&mut payload)?;
            let sequence = u32::from_be_bytes(take_nonzero(&mut payload)?);
            let path = match take::<1>(&mut payload)?[0] {
                1 => ReportPath::Udp,
                2 => ReportPath::Tcp,
                3 => ReportPath::Server,
                4 => ReportPath::UdpFallback,
                5 => ReportPath::TcpPreferred,
                6 => ReportPath::UdpOnly,
                7 => ReportPath::TcpOnly,
                _ => return Err(Invalid),
            };
            Message::Telemetry {
                id,
                report: PeerReport {
                    sequence,
                    path,
                    udp_bytes: u64::from_be_bytes(take(&mut payload)?),
                    tcp_bytes: u64::from_be_bytes(take(&mut payload)?),
                    relay_admitted_bytes: u64::from_be_bytes(take(&mut payload)?),
                    ciphers: if payload.is_empty() {
                        [None, None]
                    } else {
                        let [udp, tcp] = take(&mut payload)?;
                        let udp = parse_cipher(udp)?;
                        let tcp = parse_cipher(tcp)?;
                        if udp == PeerCipher::Auto && tcp == PeerCipher::Auto {
                            return Err(Invalid);
                        }
                        [
                            (udp != PeerCipher::Auto).then_some(udp),
                            (tcp != PeerCipher::Auto).then_some(tcp),
                        ]
                    },
                },
            }
        }
        REVOKE | REVOKE_ACK | GRANT_ACK | RELEASE => {
            let id = take_nonzero(&mut payload)?;
            match frame.message_type {
                GRANT_ACK => Message::GrantAck { id },
                REVOKE_ACK => Message::RevokeAck { id },
                RELEASE => Message::Release { id },
                _ => Message::Revoke { id },
            }
        }
        OBSERVE => Message::Observe {
            id: take_nonzero(&mut payload)?,
            round: u32::from_be_bytes(take(&mut payload)?),
            confirm: match take(&mut payload)? {
                [0] => false,
                [1] => true,
                _ => return Err(Invalid),
            },
            token: take_nonzero(&mut payload)?,
        },
        OBSERVED_PORT => Message::ObservedPort {
            id: take_nonzero(&mut payload)?,
            round: u32::from_be_bytes(take(&mut payload)?),
            port: read_port(&mut payload)?,
        },
        REQUEST_OBSERVATION => Message::RequestObservation {
            id: take_nonzero(&mut payload)?,
            round: u32::from_be_bytes(take(&mut payload)?),
        },
        _ => return Ok(None),
    };
    if !payload.is_empty() {
        return Err(Invalid);
    }
    Ok(Some(message))
}

fn parse_cipher(value: u8) -> Result<PeerCipher, ControlV2Error> {
    if value == 0 {
        return Ok(PeerCipher::Auto);
    }
    PeerCipher::from_wire(value).ok_or(ControlV2Error::InvalidPeerAuthorization)
}

fn read_cipher_preference(input: &mut &[u8]) -> Result<Option<PeerCipher>, ControlV2Error> {
    if input.is_empty() {
        return Ok(None);
    }
    let [tag, value] = take(input)?;
    if tag != PEER_DETAILS_TAG {
        return Err(ControlV2Error::InvalidPeerAuthorization);
    }
    Ok(Some(parse_cipher(value)?))
}

fn take<const N: usize>(payload: &mut &[u8]) -> Result<[u8; N], ControlV2Error> {
    let (value, rest) = payload
        .split_first_chunk()
        .ok_or(ControlV2Error::InvalidPeerAuthorization)?;
    *payload = rest;
    Ok(*value)
}

fn take_nonzero<const N: usize>(payload: &mut &[u8]) -> Result<[u8; N], ControlV2Error> {
    let value = take(payload)?;
    if value == [0; N] {
        return Err(ControlV2Error::InvalidPeerAuthorization);
    }
    Ok(value)
}

fn read_port(payload: &mut &[u8]) -> Result<u16, ControlV2Error> {
    let port = u16::from_be_bytes(take(payload)?);
    if port < MIN_PEER_PORT {
        return Err(ControlV2Error::InvalidPeerAuthorization);
    }
    Ok(port)
}

fn read_addresses(payload: &mut &[u8]) -> Result<Addresses, ControlV2Error> {
    let (local, peer) = match take(payload)? {
        [4] => (
            Ipv4Addr::from(take::<4>(payload)?).into(),
            Ipv4Addr::from(take::<4>(payload)?).into(),
        ),
        [6] => (
            Ipv6Addr::from(take::<16>(payload)?).into(),
            Ipv6Addr::from(take::<16>(payload)?).into(),
        ),
        _ => return Err(ControlV2Error::InvalidPeerAuthorization),
    };
    let addresses = Addresses { local, peer };
    if !addresses.is_valid() {
        return Err(ControlV2Error::InvalidPeerAuthorization);
    }
    Ok(addresses)
}

fn write_addresses(payload: &mut Vec<u8>, addresses: Addresses) -> Result<(), ControlV2Error> {
    match (addresses.local, addresses.peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            payload.push(4);
            payload.extend_from_slice(&local.octets());
            payload.extend_from_slice(&peer.octets());
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            payload.push(6);
            payload.extend_from_slice(&local.octets());
            payload.extend_from_slice(&peer.octets());
        }
        _ => return Err(ControlV2Error::InvalidPeerAuthorization),
    }
    Ok(())
}

pub(crate) fn valid_lease(address: IpAddr) -> bool {
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return false;
    }
    match address {
        IpAddr::V4(address) => !address.is_broadcast() && !address.is_link_local(),
        IpAddr::V6(address) => {
            !address.is_unicast_link_local() && address.to_ipv4_mapped().is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{control_v2, PacketCodec};

    const ID: ExchangeId = [0x51; 16];
    const REQUEST: RequestId = [0x73; 16];
    const FIRST: KeyPin = [0x21; 32];
    const SECOND: KeyPin = [0x31; 32];

    #[test]
    fn peer_telemetry_is_bounded_and_only_client_to_server() {
        let report = PeerReport {
            sequence: 4,
            path: ReportPath::TcpPreferred,
            udp_bytes: 0,
            tcp_bytes: 4096,
            relay_admitted_bytes: 128,
            ciphers: [None, None],
        };
        let bytes = Message::Telemetry { id: ID, report }.encode(42).unwrap();
        let frame = control_v2::decode(&bytes).unwrap();
        assert!(Message::decode(frame, Direction::ServerToClient).is_err());
        assert!(
            matches!(Message::decode(frame, Direction::ClientToServer).unwrap(),
            Some(Message::Telemetry { id: ID, report: sample }) if sample == report)
        );
        assert!(Message::Telemetry {
            id: [0; 16],
            report
        }
        .encode(42)
        .is_err());
    }

    #[test]
    fn explicit_cipher_grant_has_a_canonical_extension() {
        let addresses = Addresses {
            local: "10.77.0.2".parse().unwrap(),
            peer: "10.77.0.3".parse().unwrap(),
        };
        let build = |cipher| Message::Grant {
            id: ID,
            request_id: REQUEST,
            addresses,
            local_key: FIRST,
            peer_key: SECOND,
            endpoint: "198.51.100.2:45444".parse().unwrap(),
            lan: None,
            cipher,
            details: false,
            valid_seconds: MAX_GRANT_SECONDS,
        };
        let legacy = build(PeerCipher::Auto).encode(1).unwrap();
        let legacy = control_v2::decode(&legacy).unwrap();
        assert!(
            Message::decode(legacy, Direction::ServerToClient).unwrap()
                == Some(build(PeerCipher::Auto))
        );
        for cipher in [
            PeerCipher::Aes128Gcm,
            PeerCipher::Aes256Gcm,
            PeerCipher::ChaCha20Poly1305,
        ] {
            let upgraded = build(cipher).encode(1).unwrap();
            let upgraded = control_v2::decode(&upgraded).unwrap();
            assert_eq!(&upgraded.payload[..legacy.payload.len()], legacy.payload);
            assert_eq!(upgraded.payload.last(), Some(&(cipher as u8)));
            assert!(
                Message::decode(upgraded, Direction::ServerToClient).unwrap()
                    == Some(build(cipher))
            );
        }
        for bad in [&[0][..], &[4], &[1, 1]] {
            let invalid = [legacy.payload, bad].concat();
            assert!(Message::decode(
                Frame {
                    payload: &invalid,
                    ..legacy
                },
                Direction::ServerToClient
            )
            .is_err());
        }
    }

    #[test]
    fn peer_lan_grant_round_trips_only_for_disjoint_private_networks() {
        let pair = addresses("10.77.0.2", "10.77.0.3");
        let prefixes = |network: &str| {
            let mut prefixes = LanPrefixes::default();
            prefixes.insert(network.parse().unwrap()).unwrap();
            prefixes
        };
        let left = prefixes("192.168.10.0/24");
        let right = prefixes("192.168.20.0/24");
        let grant = |scope| Message::Grant {
            id: ID,
            request_id: REQUEST,
            addresses: pair,
            local_key: FIRST,
            peer_key: SECOND,
            endpoint: "198.51.100.2:45444".parse().unwrap(),
            lan: Some(scope),
            cipher: PeerCipher::Auto,
            details: false,
            valid_seconds: MAX_GRANT_SECONDS,
        };
        let message = grant(LanScope {
            local: left.clone(),
            peer: right.clone(),
        });
        let packet = message.encode(1).unwrap();
        let frame = control_v2::decode(&packet).unwrap();
        assert_eq!(frame.message_type, LAN_GRANT);
        assert!(Message::decode(frame, Direction::ServerToClient).unwrap() == Some(message));
        assert!(Message::decode(frame, Direction::ClientToServer).is_err());
        assert!(grant(LanScope {
            local: left,
            peer: prefixes("192.168.10.0/25")
        })
        .encode(1)
        .is_err());
        assert!(grant(LanScope {
            local: prefixes("10.77.0.0/24"),
            peer: right
        })
        .encode(1)
        .is_err());
        for unsafe_network in ["0.0.0.0/0", "224.0.0.0/8", "192.168.7.1/24"] {
            assert!(LanPrefixes::default()
                .insert(unsafe_network.parse().unwrap())
                .is_none());
        }
    }

    #[test]
    fn peer_host_lan_grant_round_trips_in_both_directions() {
        let pair = addresses("10.77.0.2", "10.77.0.3");
        let mut lan = LanPrefixes::default();
        lan.insert("192.168.10.0/24".parse().unwrap()).unwrap();
        let host = "192.168.10.10".parse().unwrap();
        let outside = "192.168.20.10".parse().unwrap();
        let broadcast = "192.168.10.255".parse().unwrap();
        let other_lease = "10.77.0.9".parse().unwrap();
        let outbound = LanScope {
            local: LanPrefixes::default(),
            peer: lan.clone(),
        };
        let inbound = LanScope {
            local: lan,
            peer: LanPrefixes::default(),
        };
        assert!(outbound.matches(pair, pair.local, host));
        assert!(!outbound.matches(pair, other_lease, host));
        assert!(!outbound.matches(pair, pair.local, outside));
        assert!(!outbound.matches(pair, pair.local, broadcast));
        let reversed = Addresses {
            local: pair.peer,
            peer: pair.local,
        };
        assert!(inbound.matches(reversed, host, pair.local));
        assert!(!inbound.matches(reversed, host, other_lease));

        let grant = |addresses, scope| Message::Grant {
            id: ID,
            request_id: REQUEST,
            addresses,
            local_key: FIRST,
            peer_key: SECOND,
            endpoint: "198.51.100.2:45444".parse().unwrap(),
            lan: Some(scope),
            cipher: PeerCipher::Auto,
            details: false,
            valid_seconds: MAX_GRANT_SECONDS,
        };
        for message in [grant(pair, outbound), grant(reversed, inbound)] {
            let packet = message.encode(1).unwrap();
            let frame = control_v2::decode(&packet).unwrap();
            assert_eq!(frame.message_type, LAN_GRANT_V2);
            assert!(Message::decode(frame, Direction::ServerToClient).unwrap() == Some(message));
        }
        let empty = LanScope {
            local: LanPrefixes::default(),
            peer: LanPrefixes::default(),
        };
        assert!(grant(pair, empty).encode(1).is_err());
    }

    #[test]
    fn peer_lan_overlap_matches_nested_networks_and_keeps_adjacent_networks_disjoint() {
        let prefixes = |nets: &[&str]| {
            let mut prefixes = LanPrefixes::default();
            for net in nets {
                prefixes.insert(net.parse().unwrap()).unwrap();
            }
            prefixes
        };
        let left = prefixes(&["172.21.0.0/23", "172.21.0.128/25", "172.21.3.0/24"]);
        let nested = prefixes(&["172.21.1.128/25"]);
        let adjacent = prefixes(&["172.21.2.0/24", "172.21.4.0/24"]);
        assert!(left.overlaps_with(&nested) && nested.overlaps_with(&left));
        assert!(!left.overlaps_with(&adjacent) && !adjacent.overlaps_with(&left));
    }

    #[test]
    fn peer_lan_v2_reassembles_disjoint_scopes_after_reordering() {
        let pair = addresses("10.77.0.2", "10.77.0.3");
        let prefixes = |site| {
            let mut list = LanPrefixes::default();
            for index in 0..24 {
                list.insert(Ipv4Net::new(Ipv4Addr::new(192, 168, site, index * 8), 29).unwrap())
                    .unwrap();
            }
            list
        };
        let grant = Message::Grant {
            id: ID,
            request_id: REQUEST,
            addresses: pair,
            local_key: FIRST,
            peer_key: SECOND,
            endpoint: "198.51.100.2:45444".parse().unwrap(),
            lan: Some(LanScope {
                local: prefixes(10),
                peer: prefixes(20),
            }),
            cipher: PeerCipher::Auto,
            details: false,
            valid_seconds: MAX_GRANT_SECONDS,
        };
        let parts = grant.clone().encode_frames(123).unwrap();
        assert_eq!(parts.len(), 2);
        let first = control_v2::decode(&parts[0]).unwrap();
        let second = control_v2::decode(&parts[1]).unwrap();
        let now = std::time::Instant::now();
        let mut reassembly = control_v2::Reassembler::new();
        use control_v2::ReassemblyOutcome::{Complete, Pending};
        assert!(matches!(reassembly.push(now, second), Ok(Pending)));
        assert!(matches!(reassembly.push(now, second), Ok(Pending)));
        let mut conflicting = second.payload.to_vec();
        conflicting[0] ^= 1;
        assert!(matches!(
            reassembly.push(
                now,
                Frame {
                    payload: &conflicting,
                    ..second
                }
            ),
            Err(ControlV2Error::Conflict)
        ));
        let Ok(Complete(assembled)) = reassembly.push(now, first) else {
            panic!("full LAN grant must assemble");
        };
        let full = Frame {
            part_index: 0,
            part_count: 1,
            payload: &assembled.payload,
            ..first
        };
        assert!(Message::decode(full, Direction::ServerToClient).unwrap() == Some(grant));
        assert!(Message::decode(full, Direction::ClientToServer).is_err());
        assert!(Message::decode(first, Direction::ServerToClient).is_err());
    }

    fn addresses(local: &str, peer: &str) -> Addresses {
        Addresses {
            local: local.parse().unwrap(),
            peer: peer.parse().unwrap(),
        }
    }

    #[test]
    fn all_messages_round_trip_through_control_v2_with_the_expected_direction() {
        use Direction::{ClientToServer, ServerToClient};

        for pair in [
            addresses("10.76.0.2", "10.76.0.3"),
            addresses("fd76::2", "fd76::3"),
        ] {
            let cases = [
                (Message::KeepAlive, ClientToServer, KEEPALIVE),
                (Message::Hint { addresses: pair }, ServerToClient, HINT),
                (
                    Message::Propose {
                        listen_port: 45444,
                        cipher: None,
                        request_id: REQUEST,
                        addresses: pair,
                        local_key: FIRST,
                    },
                    ClientToServer,
                    PROPOSE,
                ),
                (
                    Message::Invite {
                        id: ID,
                        addresses: pair,
                    },
                    ServerToClient,
                    INVITE,
                ),
                (
                    Message::Accept {
                        id: ID,
                        listen_port: 45444,
                        cipher: None,
                        request_id: REQUEST,
                        local_key: SECOND,
                    },
                    ClientToServer,
                    ACCEPT,
                ),
                (
                    Message::Grant {
                        id: ID,
                        request_id: REQUEST,
                        addresses: pair,
                        local_key: FIRST,
                        peer_key: SECOND,
                        endpoint: if pair.local.is_ipv4() {
                            "198.51.100.2:45444"
                        } else {
                            "[2001:db8::2]:45444"
                        }
                        .parse()
                        .unwrap(),
                        lan: None,
                        cipher: PeerCipher::Auto,
                        details: false,
                        valid_seconds: MAX_GRANT_SECONDS,
                    },
                    ServerToClient,
                    GRANT,
                ),
                (Message::Revoke { id: ID }, ServerToClient, REVOKE),
                (Message::RevokeAck { id: ID }, ClientToServer, REVOKE_ACK),
                (
                    Message::Observe {
                        id: ID,
                        round: 0,
                        confirm: true,
                        token: FIRST,
                    },
                    ServerToClient,
                    OBSERVE,
                ),
                (
                    Message::ObservedPort {
                        id: ID,
                        round: 7,
                        port: 53123,
                    },
                    ServerToClient,
                    OBSERVED_PORT,
                ),
                (
                    Message::RequestObservation { id: ID, round: 0 },
                    ClientToServer,
                    REQUEST_OBSERVATION,
                ),
                (
                    Message::Renew {
                        id: ID,
                        round: 1,
                        request_id: REQUEST,
                    },
                    ClientToServer,
                    RENEW,
                ),
                (
                    Message::Refresh {
                        id: ID,
                        round: 1,
                        request_id: REQUEST,
                        valid_seconds: 30,
                    },
                    ServerToClient,
                    REFRESH,
                ),
            ];
            for (message, direction, tag) in cases {
                let bytes = message.encode(19).unwrap();
                let frame = control_v2::decode(&bytes).unwrap();
                assert_eq!(frame.message_type, tag);
                assert_eq!(frame.message_id, 19);
                assert_eq!((frame.flags, frame.part_index, frame.part_count), (0, 0, 1));
                assert!(bytes.len() <= 164);
                assert!(Message::decode(frame, direction).unwrap() == Some(message));
                let opposite = if direction == ClientToServer {
                    ServerToClient
                } else {
                    ClientToServer
                };
                assert!(matches!(
                    Message::decode(frame, opposite),
                    Err(ControlV2Error::InvalidPeerAuthorization)
                ));
            }
        }
    }

    #[test]
    fn proposal_has_a_canonical_ipv4_wire_layout() {
        let message = Message::Propose {
            listen_port: 45444,
            cipher: None,
            request_id: REQUEST,
            addresses: addresses("10.76.0.2", "10.76.0.3"),
            local_key: FIRST,
        };
        let mut expected = vec![0xc1, 0x9c, 2, 0x30, 0, 0, 0, 0, 19, 0, 0, 0, 1, 0, 59];
        expected.extend_from_slice(&REQUEST);
        expected.extend_from_slice(&[4, 10, 76, 0, 2, 10, 76, 0, 3]);
        expected.extend_from_slice(&FIRST);
        expected.extend_from_slice(&45444_u16.to_be_bytes());
        assert_eq!(message.encode(19).unwrap(), expected);

        // The authenticated PacketCodec used by both carriers binds this message
        // to the current session independently of the peer-specific fields.
        let key = [0xa1; 32];
        let encrypted = PacketCodec::new_raw(key)
            .encrypt_packet(&expected, &[])
            .unwrap();
        let mut other_session = PacketCodec::new_raw([0xa2; 32]);
        assert!(other_session.decrypt_packet(&encrypted).is_err());
        let mut receiver = PacketCodec::new_raw(key);
        let decoded = receiver.decrypt_packet(&encrypted).unwrap();
        assert!(
            Message::decode(
                control_v2::decode(&decoded).unwrap(),
                Direction::ClientToServer
            )
            .unwrap()
                == Some(message)
        );
        assert!(receiver.decrypt_packet(&encrypted).is_err());
    }

    #[test]
    fn endpoint_and_renewal_fields_reject_unsafe_or_ambiguous_values() {
        let pair = addresses("10.76.0.2", "10.76.0.3");
        for endpoint in [
            "127.0.0.1:45444",
            "[ff02::1]:45444",
            "[::ffff:198.51.100.2]:45444",
            "198.51.100.2:0",
            "[2001:db8::2]:443",
        ] {
            let grant = Message::Grant {
                id: ID,
                request_id: REQUEST,
                addresses: pair,
                local_key: FIRST,
                peer_key: SECOND,
                lan: None,
                cipher: PeerCipher::Auto,
                details: false,
                valid_seconds: MAX_GRANT_SECONDS,
                endpoint: endpoint.parse().unwrap(),
            };
            assert_eq!(
                grant.encode(8),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );
        }
        for invalid in [
            Message::Propose {
                request_id: REQUEST,
                addresses: pair,
                local_key: FIRST,
                listen_port: 80,
                cipher: None,
            },
            Message::Accept {
                id: ID,
                request_id: REQUEST,
                local_key: SECOND,
                listen_port: 0,
                cipher: None,
            },
            Message::Renew {
                id: ID,
                round: 0,
                request_id: REQUEST,
            },
            Message::Renew {
                id: ID,
                round: 1,
                request_id: [0; 16],
            },
            Message::Refresh {
                id: ID,
                round: 1,
                request_id: REQUEST,
                valid_seconds: 0,
            },
        ] {
            assert_eq!(
                invalid.encode(8),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );
        }
    }

    #[test]
    fn peer_cipher_preferences_are_tagged_and_optional() {
        let request = |cipher| Message::Propose {
            listen_port: 45444,
            cipher,
            request_id: REQUEST,
            addresses: addresses("10.76.0.2", "10.76.0.3"),
            local_key: FIRST,
        };
        let legacy = request(None).encode(1).unwrap();
        for cipher in [PeerCipher::Auto, PeerCipher::Aes256Gcm] {
            let upgraded = request(Some(cipher)).encode(1).unwrap();
            assert_eq!(upgraded.len(), legacy.len() + 2);
            assert_eq!(&upgraded[legacy.len()..], &[PEER_DETAILS_TAG, cipher as u8]);
            let frame = control_v2::decode(&upgraded).unwrap();
            assert!(
                Message::decode(frame, Direction::ClientToServer).unwrap()
                    == Some(request(Some(cipher)))
            );
        }
    }

    #[test]
    fn common_decoder_rejects_trailing_truncated_and_fragmented_peer_bodies() {
        let request = Message::Propose {
            listen_port: 45444,
            cipher: None,
            request_id: REQUEST,
            addresses: addresses("10.76.0.2", "10.76.0.3"),
            local_key: FIRST,
        }
        .encode(42)
        .unwrap();
        for len in 0..request.len() {
            assert!(control_v2::decode(&request[..len]).is_err());
        }
        for (index, replacement) in [(4, control_v2::FLAG_ACK_REQUIRED), (12, 2), (31, 5)] {
            let mut invalid = request.clone();
            invalid[index] = replacement;
            assert_eq!(
                control_v2::decode(&invalid),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );
        }

        for extra in [false, true] {
            let mut invalid = request.clone();
            if extra {
                invalid.push(0);
            } else {
                invalid.pop();
            }
            let payload_bytes = invalid.len() - control_v2::HEADER_LEN;
            invalid[13..15].copy_from_slice(&(payload_bytes as u16).to_be_bytes());
            assert_eq!(
                control_v2::decode(&invalid),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );
        }
        let ack = control_v2::ack(42);
        assert!(
            Message::decode(control_v2::decode(&ack).unwrap(), Direction::ClientToServer)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn invalid_identity_address_and_lifetime_are_rejected_on_encode() {
        use ControlV2Error::InvalidPeerAuthorization as Invalid;

        let valid = addresses("10.76.0.2", "10.76.0.3");
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "169.254.1.1",
            "255.255.255.255",
            "10.76.0.2",
            "fd76::3",
        ] {
            let message = Message::Propose {
                listen_port: 45444,
                cipher: None,
                request_id: REQUEST,
                addresses: addresses("10.76.0.2", bad),
                local_key: FIRST,
            };
            assert_eq!(message.encode(1), Err(Invalid), "{bad}");
        }
        for bad in ["::", "::1", "ff02::1", "fe80::2", "::ffff:10.76.0.2"] {
            let message = Message::Propose {
                listen_port: 45444,
                cipher: None,
                request_id: REQUEST,
                addresses: addresses(bad, "fd76::3"),
                local_key: FIRST,
            };
            assert_eq!(message.encode(1), Err(Invalid), "{bad}");
        }
        let request = Message::Propose {
            listen_port: 45444,
            cipher: None,
            request_id: REQUEST,
            addresses: valid,
            local_key: FIRST,
        };
        assert_eq!(request.encode(0), Err(Invalid));
        assert_eq!(Message::Revoke { id: [0; 16] }.encode(1), Err(Invalid));
        assert_eq!(
            Message::Accept {
                id: ID,
                listen_port: 45444,
                cipher: None,
                request_id: REQUEST,
                local_key: [0; 32]
            }
            .encode(1),
            Err(Invalid)
        );
        for (peer_key, ttl) in [(FIRST, 1), (SECOND, 0), (SECOND, MAX_GRANT_SECONDS + 1)] {
            let grant = Message::Grant {
                id: ID,
                request_id: REQUEST,
                addresses: valid,
                local_key: FIRST,
                peer_key,
                endpoint: "198.51.100.2:45444".parse().unwrap(),
                lan: None,
                cipher: PeerCipher::Auto,
                details: false,
                valid_seconds: ttl,
            };
            assert_eq!(grant.encode(1), Err(Invalid));
        }
    }

    #[test]
    fn both_roles_require_a_nonzero_challenge_and_old_wire_layouts_fail_closed() {
        let pair = addresses("10.76.0.2", "10.76.0.3");
        let cases = [
            (
                Message::Propose {
                    listen_port: 45444,
                    cipher: None,
                    request_id: REQUEST,
                    addresses: pair,
                    local_key: FIRST,
                },
                0,
            ),
            (
                Message::Accept {
                    id: ID,
                    listen_port: 45444,
                    cipher: None,
                    request_id: REQUEST,
                    local_key: SECOND,
                },
                16,
            ),
            (
                Message::Grant {
                    id: ID,
                    request_id: REQUEST,
                    addresses: pair,
                    local_key: FIRST,
                    peer_key: SECOND,
                    endpoint: "198.51.100.2:45444".parse().unwrap(),
                    lan: None,
                    cipher: PeerCipher::Auto,
                    details: false,
                    valid_seconds: 30,
                },
                16,
            ),
        ];
        for (msg, offset) in cases {
            let bytes = msg.encode(73).unwrap();
            let from = control_v2::HEADER_LEN + offset;
            let mut zero = bytes.clone();
            zero[from..from + 16].fill(0);
            assert_eq!(
                control_v2::decode(&zero),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );

            let mut legacy = bytes;
            legacy.drain(from..from + 16);
            let payload_len = (legacy.len() - control_v2::HEADER_LEN) as u16;
            legacy[13..15].copy_from_slice(&payload_len.to_be_bytes());
            assert_eq!(
                control_v2::decode(&legacy),
                Err(ControlV2Error::InvalidPeerAuthorization)
            );
        }
    }
}
