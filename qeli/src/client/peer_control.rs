//! Consent for direct paths on one authenticated Qeli session.
//! Permission prepares a peer transport. It never changes forwarding on its own.

use crate::config::peer_cipher::PeerCipher;
use crate::protocol::capabilities::{
    peer_discovery_negotiated, ClientCapabilities, ServerCapabilities,
};
use crate::protocol::control_v2::peer::{
    Addresses, ExchangeId, KeyPin, LanScope, Message, MAX_GRANT_SECONDS,
};
use crate::protocol::control_v2::{self, peer};
use crate::transport_core::NetworkAddress;
use crate::util::lock_or_recover;
use rand::{rngs::SysRng, TryRng};
use rcgen::{KeyPair, PublicKeyData};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;
#[path = "peer_observation.rs"]
mod observation;

pub(super) type SharedPeerConsent = Option<Arc<Mutex<SessionConsent>>>;

/// Hints are advisory. A pair still needs fresh individual consent and a server grant.
pub(super) struct Intent {
    pub(super) addresses: Addresses,
    seen: Instant,
    invite: Option<Message>,
    outbound: bool,
}

#[derive(Default)]
pub(super) struct SessionConsent {
    pub(super) telemetry: bool,
    cipher: PeerCipher,
    keep_idle: bool,
    cipher_negotiated: bool,
    details: bool,
    leases: Vec<IpAddr>,
    lan_enabled: bool,
    lan_v2: bool,
    host_lan: bool,
    lan_frames: control_v2::Reassembler,
    pub(super) lifecycle: bool,
    releases: VecDeque<ExchangeId>,
    revoke_ack: bool,
    revoke_acks: VecDeque<ExchangeId>,
    unavailable: VecDeque<(Addresses, Instant)>,
    pub(super) pairs: VecDeque<Arc<Mutex<PeerConsent>>>,
    intents: Vec<Intent>,
    retired: VecDeque<(ExchangeId, Instant)>,
    new_intents: VecDeque<Instant>,
}

impl SessionConsent {
    fn find(&self, addresses: Addresses) -> Option<&Arc<Mutex<PeerConsent>>> {
        self.pairs
            .iter()
            .find(|pair| lock_or_recover(pair, "peer::pair").addresses == addresses)
    }

    pub(super) fn intents(&mut self, now: Instant) -> impl Iterator<Item = Addresses> + '_ {
        self.intents
            .retain(|i| now.saturating_duration_since(i.seen) < OFFER_LIFETIME);
        self.intents.iter().map(|i| i.addresses)
    }

    pub(super) fn finish_reservation(
        &mut self,
        addresses: Addresses,
        port: Option<u16>,
        now: Instant,
    ) -> Option<Arc<Mutex<PeerConsent>>> {
        let index = self.intents.iter().position(|i| i.addresses == addresses)?;
        let intent = self.intents.remove(index);
        let port = port?;
        if now.saturating_duration_since(intent.seen) >= OFFER_LIFETIME {
            return None;
        }
        let mut consent = PeerConsent::new(addresses.local, addresses.peer, port)
            .map_err(|error| log::debug!("peer consent creation failed: {error}"))
            .ok()?;
        consent.lifecycle = self.lifecycle;
        consent.cipher = self.cipher;
        consent.keep_idle = self.keep_idle;
        consent.details = self.details;
        if intent.outbound {
            consent.note_demand(now);
        }
        if let Some(message) = intent.invite {
            consent.receive(message, now);
        }
        let consent = Arc::new(Mutex::new(consent));
        self.pairs.push_back(consent.clone());
        Some(consent)
    }

    pub(super) fn remove_pair(
        &mut self,
        pair: &Arc<Mutex<PeerConsent>>,
        cooldown: bool,
        now: Instant,
    ) {
        if self.lifecycle {
            let consent = lock_or_recover(pair, "peer::pair");
            if let Some((id, _)) = consent.authorization(now) {
                self.releases.push_back(id);
                self.remember_retired(id, now);
            }
            if cooldown {
                self.unavailable
                    .retain(|(addresses, until)| *addresses != consent.addresses && *until > now);
                self.unavailable
                    .push_back((consent.addresses, now + RETRY_AFTER));
            }
        }
        self.pairs.retain(|known| !Arc::ptr_eq(known, pair));
    }

    fn is_retired(&self, id: ExchangeId) -> bool {
        self.retired.iter().any(|(old, _)| *old == id)
    }

    fn remember_retired(&mut self, id: ExchangeId, now: Instant) {
        self.retired.retain(|(_, until)| now < *until);
        if !self.is_retired(id) {
            self.retired
                .push_back((id, now + Duration::from_secs(u64::from(MAX_GRANT_SECONDS))));
        }
    }

    fn receive(&mut self, message: Message, now: Instant) {
        self.retired.retain(|(_, until)| now < *until);
        match message {
            Message::Hint { addresses } | Message::Invite { addresses, .. } => {
                if !addresses.is_valid()
                    || !self.leases.contains(&addresses.local)
                    || self.leases.contains(&addresses.peer)
                    || self
                        .unavailable
                        .iter()
                        .any(|(pair, until)| *pair == addresses && now < *until)
                {
                    return;
                }
                let invite = match message {
                    Message::Invite { id, .. } if !self.is_retired(id) => Some(message),
                    Message::Invite { .. } => return,
                    _ => None,
                };
                if let Some(pair) = self.find(addresses) {
                    if let Some(invite) = invite {
                        receive_for_pair(pair, invite, now);
                    } else {
                        // Routed packets on the relay cannot update a controller's demand
                        // before a LAN grant supplies the mapping from prefixes to this pair.
                        lock_or_recover(pair, "peer::pair").note_demand(now);
                    }
                    return;
                }
                if let Some(intent) = self.intents.iter_mut().find(|i| i.addresses == addresses) {
                    if let Some(invite) = invite {
                        intent.invite = Some(invite);
                    } else {
                        intent.outbound = true;
                    }
                    return;
                }
                // Install at most one socket reservation per pair, even under crossed offers.
                self.new_intents
                    .retain(|seen| now.saturating_duration_since(*seen) < Duration::from_secs(2));
                if self.new_intents.len() < 16 {
                    self.new_intents.push_back(now);
                    self.intents.push(Intent {
                        addresses,
                        seen: now,
                        outbound: invite.is_none(),
                        invite,
                    });
                }
            }
            Message::Grant {
                addresses,
                id,
                ref lan,
                cipher,
                details,
                ..
            } => {
                if lan.as_ref().is_none_or(|scope| {
                    if scope.is_host_lan() {
                        self.host_lan && (scope.local.is_empty() || self.lan_enabled)
                    } else {
                        self.lan_enabled && (!scope.requires_v2() || self.lan_v2)
                    }
                }) && (cipher == PeerCipher::Auto || self.cipher_negotiated)
                    && (!details || self.details)
                    && !self.is_retired(id)
                {
                    if let Some(pair) = self.find(addresses) {
                        receive_for_pair(pair, message, now);
                    }
                }
            }
            Message::Release { .. } if !self.lifecycle => {}
            Message::Revoke { id } | Message::Release { id } => {
                // Revocation can overtake a grant on another carrier. It must not cancel
                // unrelated proposals whose server-side ID is not yet known.
                self.remember_retired(id, now);
                self.intents.retain(|intent| {
                    !matches!(intent.invite, Some(Message::Invite { id: pending, .. }) if pending == id)
                });
                let needs_ack = self.revoke_ack && matches!(message, Message::Revoke { .. });
                self.receive_for_exchange(id, message, now);
                if needs_ack && self.revoke_acks.len() < 128 && !self.revoke_acks.contains(&id) {
                    self.revoke_acks.push_back(id);
                }
            }
            Message::Refresh { id, .. }
            | Message::Observe { id, .. }
            | Message::ObservedPort { id, .. } => self.receive_for_exchange(id, message, now),
            _ => {}
        }
    }

    fn receive_for_exchange(&self, id: ExchangeId, message: Message, now: Instant) {
        for pair in &self.pairs {
            let mut consent = lock_or_recover(pair, "peer::pair");
            let exchange = match consent.state {
                State::Pending(p) => p.exchange,
                State::Granted { id, .. } => Some(id),
                State::Dormant => None,
            };
            if exchange == Some(id) {
                apply_message(&mut consent, message, now);
                break;
            }
        }
    }
}

fn receive_for_pair(pair: &Mutex<PeerConsent>, message: Message, now: Instant) {
    apply_message(&mut lock_or_recover(pair, "peer::pair"), message, now);
}

fn apply_message(consent: &mut PeerConsent, message: Message, now: Instant) {
    let before = consent.authorization(now);
    consent.receive(message, now);
    match (before, consent.authorization(now)) {
        (None, Some(_)) => log::info!("peer consent granted for {}", consent.addresses.peer),
        (Some(_), None) => log::info!("peer consent revoked for {}", consent.addresses.peer),
        _ => {}
    }
}

pub(super) fn peer_consent_session(
    config: &crate::config::client::ClientConfig,
    leases: &[NetworkAddress],
    server: Option<ServerCapabilities>,
    client: Option<ClientCapabilities>,
) -> SharedPeerConsent {
    if !config.routing.peer_direct || !peer_discovery_negotiated(server?, client) {
        return None;
    }
    let leases: Vec<_> = leases
        .iter()
        .filter_map(|lease| lease.address.parse().ok())
        .collect();
    (!leases.is_empty()).then(|| {
        Arc::new(Mutex::new(SessionConsent {
            leases,
            cipher: config.routing.peer_direct_cipher,
            keep_idle: config.routing.peer_direct_idle,
            cipher_negotiated: client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_CIPHER_V1
                    != 0
            }) && server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_CIPHER_V1)
            }),
            details: client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_DETAILS_V1
                    != 0
            }) && server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_DETAILS_V1)
            }),
            telemetry: server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_TELEMETRY_V1)
            }) && client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_TELEMETRY_V1
                    != 0
            }),
            revoke_ack: server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_REVOKE_ACK_V1)
            }) && client.is_some_and(|caps| {
                caps.core_bits
                    & crate::protocol::capabilities::client_capability::PEER_REVOKE_ACK_V1
                    != 0
            }),
            lan_enabled: server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_LAN_V1)
            }) && client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_LAN_V1 != 0
            }),
            lan_v2: server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_LAN_V2)
            }) && client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_LAN_V2 != 0
            }),
            host_lan: server.is_some_and(|caps| {
                caps.contains(
                    crate::protocol::capabilities::server_capability::PEER_LAN_V2
                        | crate::protocol::capabilities::server_capability::PEER_LAN_HOST_V1,
                )
            }) && client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_LAN_HOST_V1
                    != 0
            }),
            lifecycle: server.is_some_and(|caps| {
                caps.contains(crate::protocol::capabilities::server_capability::PEER_LIFECYCLE_V1)
            }) && client.is_some_and(|caps| {
                caps.core_bits & crate::protocol::capabilities::client_capability::PEER_LIFECYCLE_V1
                    != 0
            }),
            ..Default::default()
        }))
    })
}

/// After record authentication, keep peer-control frames out of both the TUN and
/// the NOTICE/KICK reassembler, even if the session has no local permission.
pub(super) fn receive_peer_control(state: &SharedPeerConsent, bytes: &[u8]) -> bool {
    if !control_v2::is_control_v2(bytes) || !bytes.get(3).copied().is_some_and(peer::is_peer_type) {
        return false;
    }
    if let (Some(state), Ok(frame)) = (state, control_v2::decode(bytes)) {
        let mut state = lock_or_recover(state, "peer::session");
        let now = Instant::now();
        let assembled;
        let frame = if frame.message_type == peer::LAN_GRANT_V2 {
            if !(state.lan_v2 || state.host_lan) {
                return true;
            }
            let Ok(control_v2::ReassemblyOutcome::Complete(message)) =
                state.lan_frames.push(now, frame)
            else {
                return true;
            };
            assembled = message.payload;
            control_v2::Frame {
                payload: &assembled,
                part_index: 0,
                part_count: 1,
                ..frame
            }
        } else {
            frame
        };
        if let Ok(Some(message)) = Message::decode(frame, peer::Direction::ServerToClient) {
            state.receive(message, now);
        }
    }
    true
}

pub(super) fn peer_control_output(state: &SharedPeerConsent) -> Option<Vec<u8>> {
    let mut session = lock_or_recover(state.as_deref()?, "peer::session");
    let now = Instant::now();
    if let Some(message) = session
        .revoke_acks
        .pop_front()
        .map(|id| Message::RevokeAck { id })
        .or_else(|| {
            session
                .releases
                .pop_front()
                .map(|id| Message::Release { id })
        })
    {
        return message.encode(rand::random::<u32>().max(1)).ok();
    }
    // NAT observations are advisory. A burst of observations must not delay
    // grants or renewals that are already due for a different pair.
    for observe in [false, true] {
        for _ in 0..session.pairs.len() {
            let pair = session.pairs.pop_front()?;
            let message = {
                let mut consent = lock_or_recover(&pair, "peer::pair");
                if observe {
                    match consent.state {
                        State::Granted {
                            id, round, until, ..
                        } if now < until => consent.observation.request(id, round, now),
                        _ => None,
                    }
                } else {
                    consent.poll(now)
                }
            };
            session.pairs.push_back(pair);
            if let Some(message) = message {
                return message.encode(rand::random::<u32>().max(1)).ok();
            }
        }
    }
    None
}

pub(super) const UDP_PEER_CONTROL_BUDGET: usize = 8;
const OFFER_LIFETIME: Duration = Duration::from_secs(8);
const MAX_SENDS: u8 = 4;
const RENEW_AHEAD: Duration = Duration::from_secs(12);
const DEMAND_WINDOW: Duration = Duration::from_secs(15);
const RETRY_AFTER: Duration = Duration::from_secs(20);

/// A point-in-time view. The data plane must recheck the grant on every use.
#[derive(Clone)]
pub(super) struct PeerGrant {
    pub(super) id: ExchangeId,
    pub(super) addresses: Addresses,
    pub(super) key: Arc<Zeroizing<KeyPair>>,
    pub(super) peer_key: KeyPin,
    pub(super) endpoint: SocketAddr,
    pub(super) lan: Option<LanScope>,
    pub(super) cipher: PeerCipher,
    pub(super) details: bool,
}

#[derive(Clone, Copy)]
struct Pending {
    // Initiators learn the exchange ID in the grant. Invitees know it before sending Accept.
    exchange: Option<ExchangeId>,
    request: ExchangeId,
    started: Instant,
    next_send: Instant,
    sends: u8,
}

impl Pending {
    fn new(exchange: Option<ExchangeId>, now: Instant) -> Option<Self> {
        let mut request = [0; 16];
        SysRng.try_fill_bytes(&mut request).ok()?;
        (request != [0; 16]).then_some(Self {
            request,
            exchange,
            started: now,
            next_send: now,
            sends: 0,
        })
    }

    fn send_due(&mut self, now: Instant) -> bool {
        if self.sends >= MAX_SENDS || now < self.next_send {
            return false;
        }
        self.next_send = now + Duration::from_secs(1 << self.sends);
        self.sends += 1;
        true
    }
}

#[derive(Clone)]
enum State {
    Dormant,
    Pending(Pending),
    Granted {
        id: ExchangeId,
        peer_key: KeyPin,
        endpoint: SocketAddr,
        lan: Option<LanScope>,
        cipher: PeerCipher,
        details: bool,
        round: u32,
        until: Instant,
        verified_path: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IdleRetention {
    OnDemand,
    VerifiedVpn,
    VerifiedLan,
}

pub(crate) struct PeerConsent {
    observation: observation::Observation,
    pub(super) observation_changed: Arc<tokio::sync::Notify>,
    addresses: Addresses,
    // A real TLS signing identity, kept in memory for the lifetime of this primary session.
    key: Arc<Zeroizing<KeyPair>>,
    listen_port: u16,
    last_demand: Option<Instant>,
    keep_idle: bool,
    retry_after: Option<Instant>,
    renewal: Option<Pending>,
    lifecycle: bool,
    cipher: PeerCipher,
    details: bool,
    ack: Option<Pending>,
    state: State,
    last_retired: Option<ExchangeId>,
}

impl PeerConsent {
    pub(crate) fn new(local: IpAddr, peer: IpAddr, listen_port: u16) -> anyhow::Result<Self> {
        let addresses = Addresses { local, peer };
        anyhow::ensure!(addresses.is_valid(), "invalid direct peer VPN address pair");
        anyhow::ensure!(
            listen_port >= peer::MIN_PEER_PORT,
            "invalid direct listening port"
        );
        Ok(Self {
            observation: Default::default(),
            observation_changed: Default::default(),
            addresses,
            listen_port,
            key: Arc::new(Zeroizing::new(super::peer_wire::generate_identity_key()?)),
            last_demand: None,
            keep_idle: false,
            retry_after: None,
            renewal: None,
            lifecycle: false,
            cipher: PeerCipher::Auto,
            details: false,
            ack: None,
            state: State::Dormant,
            last_retired: None,
        })
    }

    fn local_pin(&self) -> KeyPin {
        Sha256::digest(self.key.subject_public_key_info()).into()
    }

    fn begin(&mut self, exchange: Option<ExchangeId>, now: Instant) {
        self.retry_after = Some(now + RETRY_AFTER);
        self.renewal = None;
        self.state = Pending::new(exchange, now).map_or(State::Dormant, State::Pending);
    }

    pub(super) fn addresses(&self) -> Addresses {
        self.addresses
    }

    /// Record traffic demand for this exact pair, separately from idle retention.
    pub(super) fn note_demand(&mut self, now: Instant) {
        self.last_demand = Some(now);
    }

    fn has_demand(&self, now: Instant) -> bool {
        self.last_demand
            .is_some_and(|seen| now.saturating_duration_since(seen) < DEMAND_WINDOW)
    }

    pub(super) fn note_verified_path(&mut self, grant: &PeerGrant, now: Instant) {
        if !(grant.lan.as_ref().is_some_and(|scope| !scope.is_host_lan()) || self.keep_idle)
            || !self.permits(grant, now)
        {
            return;
        }
        if let State::Granted { verified_path, .. } = &mut self.state {
            *verified_path = true;
        }
    }

    pub(super) fn idle_retention(&self, now: Instant) -> IdleRetention {
        match &self.state {
            State::Granted {
                verified_path: true,
                until,
                lan,
                ..
            } if now < *until => {
                if lan.as_ref().is_some_and(|scope| !scope.is_host_lan()) {
                    IdleRetention::VerifiedLan
                } else {
                    IdleRetention::VerifiedVpn
                }
            }
            _ => IdleRetention::OnDemand,
        }
    }

    pub(super) fn keeps_idle_grant(&self, now: Instant) -> bool {
        self.idle_retention(now) != IdleRetention::OnDemand
    }

    pub(super) fn idle(&mut self, now: Instant) -> bool {
        self.expire(now);
        matches!(self.state, State::Dormant) && !self.has_demand(now)
    }

    fn expire(&mut self, now: Instant) {
        let retired = match self.state {
            State::Pending(pending) if now >= pending.started + OFFER_LIFETIME => pending.exchange,
            State::Granted { id, until, .. } if now >= until => Some(id),
            _ => return,
        };
        if retired.is_some() {
            self.last_retired = retired;
        }
        self.state = State::Dormant;
        self.renewal = None;
    }

    /// Called by the session's existing supervisor. At most four frames per offer, including
    /// the initial frame. Only traffic starts an offer. Verified LAN grants and
    /// opted-in VPN grants can renew in idle periods with a fresh bilateral server reply.
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Message> {
        self.expire(now);
        if let State::Granted {
            id, round, until, ..
        } = self.state
        {
            if let Some(ack) = &mut self.ack {
                if ack.exchange == Some(id) && ack.send_due(now) {
                    return Some(Message::GrantAck { id });
                }
            }
            if until.saturating_duration_since(now) > RENEW_AHEAD
                || !(self.has_demand(now) || self.keeps_idle_grant(now))
            {
                return None;
            }
            if self.renewal.is_none() {
                self.renewal = Pending::new(Some(id), now);
            }
            let pending = self.renewal.as_mut()?;
            if !pending.send_due(now) {
                return None;
            }
            return Some(Message::Renew {
                id,
                round: round.checked_add(1)?,
                request_id: pending.request,
            });
        }
        if matches!(self.state, State::Dormant)
            && self.has_demand(now)
            && self.retry_after.is_none_or(|next| now >= next)
        {
            self.begin(None, now);
        }
        let State::Pending(mut pending) = self.state else {
            return None;
        };
        if !pending.send_due(now) {
            return None;
        }
        self.state = State::Pending(pending);
        let local_key = self.local_pin();
        Some(match pending.exchange {
            Some(id) => Message::Accept {
                id,
                request_id: pending.request,
                listen_port: self.listen_port,
                local_key,
                cipher: self.details.then_some(self.cipher),
            },
            None => Message::Propose {
                addresses: self.addresses,
                request_id: pending.request,
                listen_port: self.listen_port,
                local_key,
                cipher: self.details.then_some(self.cipher),
            },
        })
    }

    /// Only call after authenticated server-to-client CONTROL_V2 decoding and negotiation.
    pub(crate) fn receive(&mut self, message: Message, now: Instant) {
        self.expire(now);
        match message {
            Message::Invite { id, addresses }
                if addresses == self.addresses
                    && id != [0; 16]
                    && self.last_retired != Some(id) =>
            {
                // Simultaneous proposals converge on the first pair selected by the server.
                // Repeated invitations never reset the first send time or replace an accepted ID.
                if !matches!(
                    self.state,
                    State::Granted { .. }
                        | State::Pending(Pending {
                            exchange: Some(_),
                            ..
                        })
                ) {
                    self.begin(Some(id), now);
                }
            }
            Message::Grant {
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
                let State::Pending(pending) = self.state else {
                    return;
                };
                if pending.sends == 0
                    || pending.request != request_id
                    || pending.exchange.is_some_and(|expected| expected != id)
                    || self.last_retired == Some(id)
                    || id == [0; 16]
                    || addresses != self.addresses
                    || local_key != self.local_pin()
                    || peer_key == local_key
                    || peer_key == [0; 32]
                    || !peer::valid_lease(endpoint.ip())
                    || [self.addresses.local, self.addresses.peer].contains(&endpoint.ip())
                    || endpoint.port() < peer::MIN_PEER_PORT
                    || !(1..=MAX_GRANT_SECONDS).contains(&valid_seconds)
                {
                    return;
                }
                let cipher = match (self.cipher, cipher) {
                    (PeerCipher::Auto, server) => server,
                    (local, PeerCipher::Auto) => local,
                    (local, server) if local == server => local,
                    (local, server) => {
                        log::info!(
                            "direct peer cipher incompatible: local={} profile={}",
                            local.as_str(),
                            server.as_str()
                        );
                        self.state = State::Dormant;
                        return;
                    }
                };
                // Anchor lifetime to the first local consent, including in-flight time.
                // Delayed grants after retries must not add another validity interval.
                let until = pending.started + Duration::from_secs(u64::from(valid_seconds));
                if now < until {
                    self.observation = Default::default();
                    self.observation_changed.notify_one();
                    if self.lifecycle {
                        self.ack = Some(Pending {
                            exchange: Some(id),
                            request: [0; 16],
                            started: now,
                            next_send: now,
                            sends: 0,
                        });
                    }
                    self.state = State::Granted {
                        id,
                        peer_key,
                        endpoint,
                        lan,
                        cipher,
                        details,
                        round: 0,
                        until,
                        verified_path: false,
                    };
                }
            }
            Message::Refresh {
                id,
                round,
                request_id,
                valid_seconds,
            } => {
                let Some(pending) = self.renewal else { return };
                let State::Granted {
                    id: current,
                    round: previous,
                    until,
                    ..
                } = &mut self.state
                else {
                    return;
                };
                if *current == id
                    && previous.checked_add(1) == Some(round)
                    && pending.sends > 0
                    && pending.request == request_id
                    && (1..=MAX_GRANT_SECONDS).contains(&valid_seconds)
                {
                    let renewed_until =
                        pending.started + Duration::from_secs(u64::from(valid_seconds));
                    // The client has already discarded an expired grant in expire(). A duplicate
                    // refresh cannot resurrect it or extend the local challenge's first-send time.
                    if renewed_until > now {
                        self.observation.renew();
                        self.observation_changed.notify_one();
                        *previous = round;
                        *until = renewed_until;
                        self.renewal = None;
                    }
                }
            }
            Message::Observe {
                id,
                round,
                confirm,
                token,
            } => {
                if matches!(self.state, State::Granted {id:current, round:r,..} if id == current && round == r)
                {
                    self.observation.challenge(confirm, token);
                    self.observation_changed.notify_one();
                }
            }
            Message::ObservedPort { id, round, port } => {
                if matches!(self.state, State::Granted {id:current, round:r,..} if id == current && round == r)
                    && port >= peer::MIN_PEER_PORT
                {
                    self.observation.observed(port);
                }
            }
            Message::Revoke { id } | Message::Release { id } => {
                self.last_retired = Some(id);
                let applies = match self.state {
                    // The ID for an outbound proposal is not known until its first grant.
                    // A revoke arriving ahead of that grant invalidates the outstanding nonce.
                    State::Pending(pending) => pending.exchange.is_none_or(|known| known == id),
                    State::Granted { id: known, .. } => known == id,
                    _ => false,
                };
                if applies {
                    self.state = State::Dormant;
                    self.renewal = None;
                    let delay = if matches!(message, Message::Release { .. }) {
                        Duration::from_secs(2)
                    } else {
                        RETRY_AFTER
                    };
                    self.retry_after = Some(now + delay);
                }
            }
            _ => {}
        }
    }

    pub(super) fn permits(&self, grant: &PeerGrant, now: Instant) -> bool {
        self.addresses == grant.addresses
            && Arc::ptr_eq(&self.key, &grant.key)
            && matches!(self.state, State::Granted { id, peer_key, endpoint, ref lan, cipher, details, until, .. }
                if now < until && id == grant.id && peer_key == grant.peer_key && endpoint == grant.endpoint && lan == &grant.lan && cipher == grant.cipher && details == grant.details)
    }

    pub(super) fn observed_udp(&self, grant: &PeerGrant, now: Instant) -> Option<u16> {
        self.permits(grant, now)
            .then_some(self.observation.peer_port)
            .flatten()
    }

    pub(super) fn observation_probe(
        &mut self,
        grant: &PeerGrant,
        now: Instant,
    ) -> (Option<[u8; 32]>, Option<Instant>) {
        if !self.permits(grant, now) {
            return (None, None);
        }
        (
            self.observation.next_probe(now),
            self.observation.retry_at(),
        )
    }

    pub(super) fn grant(&self, now: Instant) -> Option<PeerGrant> {
        match self.state {
            State::Granted {
                id,
                peer_key,
                endpoint,
                ref lan,
                cipher,
                details,
                until,
                ..
            } if now < until => Some(PeerGrant {
                id,
                peer_key,
                endpoint,
                lan: lan.clone(),
                cipher,
                details,
                addresses: self.addresses,
                key: self.key.clone(),
            }),
            _ => None,
        }
    }

    pub(crate) fn authorization(&self, now: Instant) -> Option<(ExchangeId, KeyPin)> {
        match self.state {
            State::Granted {
                id,
                peer_key,
                until,
                ..
            } if now < until => Some((id, peer_key)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: ExchangeId = [0x41; 16];
    const OTHER_ID: ExchangeId = [0x42; 16];
    const PEER_KEY: KeyPin = [0x91; 32];

    #[test]
    fn peer_discovery_requires_a_current_lease_and_deduplicates_many_pairs() {
        let local = "10.77.0.2".parse().unwrap();
        let other_local = "fd77::2".parse().unwrap();
        let mut state = SessionConsent {
            leases: vec![local, other_local],
            ..Default::default()
        };
        let now = Instant::now();
        let unrelated = Addresses {
            local: "10.77.0.9".parse().unwrap(),
            peer: "10.77.0.3".parse().unwrap(),
        };
        state.receive(
            Message::Hint {
                addresses: unrelated,
            },
            now,
        );
        assert!(state.intents.is_empty());
        for last in 3..9 {
            let addresses = Addresses {
                local,
                peer: std::net::Ipv4Addr::new(10, 77, 0, last).into(),
            };
            state.receive(Message::Hint { addresses }, now);
            state.receive(Message::Hint { addresses }, now);
        }
        assert_eq!(state.intents.len(), 6);
        let first = state.intents[0].addresses;
        let second = state.intents[1].addresses;
        state.receive(
            Message::Invite {
                id: [7; 16],
                addresses: first,
            },
            now,
        );
        let first_pair = state.finish_reservation(first, Some(43001), now).unwrap();
        let second_pair = state.finish_reservation(second, Some(43002), now).unwrap();
        assert!(
            matches!(lock_or_recover(&first_pair, "test").poll(now), Some(Message::Accept { id, listen_port: 43001, .. }) if id == [7;16])
        );
        assert!(
            matches!(lock_or_recover(&second_pair, "test").poll(now), Some(Message::Propose { addresses, listen_port: 43002, .. }) if addresses == second)
        );
        state.receive(Message::Revoke { id: [7; 16] }, now);
        assert!(matches!(
            lock_or_recover(&first_pair, "test").state,
            State::Dormant
        ));
        assert!(matches!(
            lock_or_recover(&second_pair, "test").state,
            State::Pending(_)
        ));
    }

    #[test]
    fn fresh_relay_hints_keep_existing_consent_eligible_for_retry() {
        let start = Instant::now();
        let addresses = client().addresses();
        let hint = Message::Hint { addresses };
        let mut session = SessionConsent {
            leases: vec![addresses.local],
            lan_enabled: true,
            ..SessionConsent::default()
        };
        session.receive(hint.clone(), start);
        let pair = session
            .finish_reservation(addresses, Some(43001), start)
            .unwrap();
        let (first_request, _) = sent(&mut lock_or_recover(&pair, "test"), start);

        // The first offer times out while the LAN traffic continues on the relay.
        // Without a LAN grant the data plane cannot map those packets to this controller yet.
        for seconds in [8, 16] {
            session.receive(hint.clone(), start + Duration::from_secs(seconds));
        }
        assert!(session.intents.is_empty());
        assert_eq!(session.pairs.len(), 1);
        let mut consent = lock_or_recover(&pair, "test");
        assert!(!consent.idle(start + Duration::from_secs(16)));
        let before_retry = start + RETRY_AFTER - Duration::from_millis(1);
        assert!(consent.poll(before_retry).is_none());
        assert!(matches!(
            consent.poll(start + RETRY_AFTER),
            Some(Message::Propose { request_id, .. }) if request_id != first_request
        ));
        assert!(consent.authorization(start + RETRY_AFTER).is_none());
    }

    fn client() -> PeerConsent {
        PeerConsent::new(
            "10.7.0.2".parse().unwrap(),
            "10.7.0.3".parse().unwrap(),
            45444,
        )
        .unwrap()
    }

    fn sent(client: &mut PeerConsent, now: Instant) -> (ExchangeId, KeyPin) {
        if client.retry_after.is_none() && client.last_demand.is_none() {
            client.note_demand(now);
        }
        match client.poll(now).expect("pending outbound consent") {
            Message::Propose {
                request_id,
                local_key,
                ..
            }
            | Message::Accept {
                request_id,
                local_key,
                ..
            } => (request_id, local_key),
            _ => panic!("unexpected outbound peer message"),
        }
    }

    fn grant(
        client: &PeerConsent,
        request_id: ExchangeId,
        id: ExchangeId,
        valid_seconds: u8,
    ) -> Message {
        Message::Grant {
            id,
            request_id,
            addresses: client.addresses,
            local_key: client.local_pin(),
            peer_key: PEER_KEY,
            endpoint: "198.51.100.2:45444".parse().unwrap(),
            lan: None,
            cipher: PeerCipher::Auto,
            details: false,
            valid_seconds,
        }
    }

    #[test]
    fn consent_uses_fresh_tls_signing_identity_and_only_a_valid_pair() {
        let client = client();
        let second =
            PeerConsent::new(client.addresses.local, client.addresses.peer, 45444).unwrap();
        let spki = client.key.subject_public_key_info();
        assert_eq!(client.local_pin(), <[u8; 32]>::from(Sha256::digest(spki)));
        assert_ne!(client.local_pin(), second.local_pin());
        assert!(rcgen::SigningKey::sign(&**client.key, b"peer-identity-test").is_ok());
        for invalid in [
            client.addresses.local,
            "::1".parse().unwrap(),
            "224.0.0.1".parse().unwrap(),
        ] {
            assert!(PeerConsent::new(client.addresses.local, invalid, 45444).is_err());
        }
    }

    #[test]
    fn initial_offer_waits_for_matching_traffic_and_passive_invitee_can_accept() {
        let now = Instant::now();
        let mut initiator = client();
        let mut passive = client();
        for offset in [0, 10, 100] {
            assert!(initiator.poll(now + Duration::from_secs(offset)).is_none());
            assert!(passive.poll(now + Duration::from_secs(offset)).is_none());
        }
        let later = now + Duration::from_secs(101);
        initiator.note_demand(later);
        assert!(matches!(
            initiator.poll(later),
            Some(Message::Propose { .. })
        ));
        passive.receive(
            Message::Invite {
                id: ID,
                addresses: passive.addresses,
            },
            later,
        );
        assert!(matches!(
            passive.poll(later),
            Some(Message::Accept { id: ID, .. })
        ));
    }

    #[test]
    fn consent_renews_only_on_demand_with_an_outstanding_challenge() {
        let mut client = client();
        let start = Instant::now();
        let time = |offset| start + Duration::from_secs(offset);
        let (initial, _) = sent(&mut client, start);
        client.receive(grant(&client, initial, ID, 30), start);
        let grant = client.grant(start).unwrap();
        client.note_verified_path(&grant, start);
        assert!(client.poll(time(18)).is_none());
        client.note_demand(time(19));
        let Some(Message::Renew {
            id,
            round,
            request_id,
        }) = client.poll(time(19))
        else {
            panic!("first demand in renewal window must start renewal");
        };
        assert_eq!((id, round), (ID, 1));
        assert!(
            matches!(client.poll(time(20)), Some(Message::Renew { request_id: retry, .. }) if retry == request_id)
        );
        for (answered_id, answered_round, echo) in [
            (OTHER_ID, 1, request_id),
            (ID, 2, request_id),
            (ID, 1, initial),
        ] {
            client.receive(
                Message::Refresh {
                    id: answered_id,
                    round: answered_round,
                    request_id: echo,
                    valid_seconds: 30,
                },
                time(20),
            );
            assert!(client.grant(time(29)).is_some());
            assert!(client.grant(time(30)).is_none());
        }
        let refresh = Message::Refresh {
            id,
            round,
            request_id,
            valid_seconds: 30,
        };
        client.receive(refresh.clone(), time(22));
        let live = client.grant(time(48)).unwrap();
        assert!(client.grant(time(49)).is_none());
        assert_eq!(live.endpoint, "198.51.100.2:45444".parse().unwrap());
        client.receive(refresh.clone(), time(48));
        assert!(client.grant(time(49)).is_none());
        assert!(client.poll(time(49)).is_none());
        client.receive(refresh.clone(), time(51));
        assert!(client.authorization(time(51)).is_none());
        client.note_demand(time(52));
        assert!(
            matches!(client.poll(time(52)), Some(Message::Propose { request_id: fresh, .. }) if fresh != initial)
        );
    }

    fn idle_lan_grant(client: &mut PeerConsent, start: Instant) -> PeerGrant {
        let (initial, _) = sent(client, start);
        let mut message = grant(client, initial, ID, MAX_GRANT_SECONDS);
        let Message::Grant { lan, .. } = &mut message else {
            unreachable!();
        };
        let mut scope = LanScope {
            local: Default::default(),
            peer: Default::default(),
        };
        scope
            .local
            .insert("192.168.10.0/24".parse().unwrap())
            .unwrap();
        scope
            .peer
            .insert("192.168.20.0/24".parse().unwrap())
            .unwrap();
        *lan = Some(scope);
        client.receive(message, start);
        client.grant(start).unwrap()
    }

    #[test]
    fn peer_udp_scheduler_serves_a_burst_of_idle_offices_before_observation() {
        let start = Instant::now() - Duration::from_secs(18);
        let peers = 48;
        let mut session = SessionConsent::default();
        for office in 1..=peers {
            let mut client = client();
            client.addresses.peer = IpAddr::from([10, 7, 1, office]);
            let grant = idle_lan_grant(&mut client, start);
            client.note_verified_path(&grant, start);
            let _ = client.observation.next_probe(start);
            session.pairs.push_back(Arc::new(Mutex::new(client)));
        }
        let session = Some(Arc::new(Mutex::new(session)));
        for _ in 0..usize::from(peers).div_ceil(UDP_PEER_CONTROL_BUDGET) {
            for _ in 0..UDP_PEER_CONTROL_BUDGET {
                let bytes = peer_control_output(&session).unwrap();
                let frame = control_v2::decode(&bytes).unwrap();
                assert!(matches!(
                    Message::decode(frame, peer::Direction::ClientToServer).unwrap(),
                    Some(Message::Renew { round: 1, .. })
                ));
            }
        }
        let bytes = peer_control_output(&session).unwrap();
        let frame = control_v2::decode(&bytes).unwrap();
        assert!(matches!(
            Message::decode(frame, peer::Direction::ClientToServer).unwrap(),
            Some(Message::RequestObservation { .. })
        ));
    }

    #[test]
    fn peer_host_lan_requires_negotiation_and_explicit_idle_opt_in() {
        let start = Instant::now();
        for (host_lan, forwards_lan, local_prefix, idle, admitted) in [
            (false, false, false, false, false),
            (false, true, true, false, false),
            (true, false, true, false, false),
            (true, true, true, false, true),
            (true, false, false, false, true),
            (true, false, false, true, true),
        ] {
            let mut client = client();
            client.keep_idle = idle;
            let (request, _) = sent(&mut client, start);
            let mut message = grant(&client, request, ID, MAX_GRANT_SECONDS);
            let Message::Grant { lan, .. } = &mut message else {
                unreachable!()
            };
            let mut scope = LanScope {
                local: Default::default(),
                peer: Default::default(),
            };
            let prefixes = if local_prefix {
                &mut scope.local
            } else {
                &mut scope.peer
            };
            prefixes.insert("192.168.10.0/24".parse().unwrap()).unwrap();
            *lan = Some(scope);
            let pair = Arc::new(Mutex::new(client));
            let session = Some(Arc::new(Mutex::new(SessionConsent {
                host_lan,
                lan_enabled: forwards_lan,
                lan_v2: forwards_lan,
                pairs: VecDeque::from([pair.clone()]),
                ..SessionConsent::default()
            })));
            for packet in message.encode_frames(1).unwrap() {
                assert!(receive_peer_control(&session, &packet));
            }
            let mut consent = lock_or_recover(&pair, "test");
            let now = Instant::now() + Duration::from_secs(18);
            let received = consent.grant(now);
            assert_eq!(received.is_some(), admitted);
            if let Some(grant) = received {
                consent.note_verified_path(&grant, now);
                assert_eq!(consent.keeps_idle_grant(now), idle);
                assert_eq!(
                    matches!(consent.poll(now), Some(Message::Renew { .. })),
                    idle
                );
            }
        }
    }

    #[test]
    fn peer_verified_lan_renews_without_traffic_until_revoked() {
        let mut client = client();
        let start = Instant::now();
        let grant = idle_lan_grant(&mut client, start);
        let first = start + Duration::from_secs(18);
        assert!(
            client.poll(first).is_none(),
            "receiving a grant is not path verification"
        );
        client.note_verified_path(&grant, first);

        let mut last_refresh = None;
        for expected_round in 1..=4 {
            let now = start + Duration::from_secs(18 * u64::from(expected_round));
            let Some(Message::Renew {
                id,
                round,
                request_id,
            }) = client.poll(now)
            else {
                panic!("a verified LAN grant must renew without traffic");
            };
            assert_eq!((id, round), (ID, expected_round));
            let refresh = Message::Refresh {
                id,
                round,
                request_id,
                valid_seconds: MAX_GRANT_SECONDS,
            };
            client.receive(refresh.clone(), now + Duration::from_secs(1));
            assert!(client.permits(&grant, now + Duration::from_secs(29)));
            last_refresh = Some(refresh);
        }

        let revoked = start + Duration::from_secs(76);
        client.receive(Message::Revoke { id: ID }, revoked);
        client.receive(last_refresh.unwrap(), revoked);
        client.note_verified_path(&grant, revoked);
        assert!(!client.permits(&grant, revoked));
        assert!(!client.keeps_idle_grant(revoked));
        assert!(client.poll(revoked + Duration::from_secs(30)).is_none());
    }

    #[test]
    fn opted_in_vpn_requires_verification_and_renews_in_idle_until_revocation() {
        let mut client = client();
        client.keep_idle = true;
        let start = Instant::now();
        assert!(client.poll(start).is_none());
        let (initial, _) = sent(&mut client, start);
        client.receive(grant(&client, initial, ID, MAX_GRANT_SECONDS), start);
        let grant = client.grant(start).unwrap();
        assert!(grant.lan.is_none());
        let first = start + Duration::from_secs(18);
        assert!(client.poll(first).is_none());
        client.note_verified_path(&grant, first);
        assert!(client.idle_retention(first) == IdleRetention::VerifiedVpn);

        let mut refresh = None;
        for round in 1..=12 {
            let at = start + Duration::from_secs(18 * u64::from(round));
            let Some(Message::Renew {
                id,
                round: seen,
                request_id,
            }) = client.poll(at)
            else {
                panic!("opted-in VPN pair lost its idle renewal");
            };
            assert_eq!((id, seen), (ID, round));
            let reply = Message::Refresh {
                id,
                round,
                request_id,
                valid_seconds: MAX_GRANT_SECONDS,
            };
            client.receive(reply.clone(), at + Duration::from_secs(1));
            assert!(client.permits(&grant, at + Duration::from_secs(29)));
            refresh = Some(reply);
        }
        let revoked = start + Duration::from_secs(220);
        client.receive(Message::Revoke { id: ID }, revoked);
        client.receive(refresh.unwrap(), revoked);
        client.note_verified_path(&grant, revoked);
        assert!(!client.permits(&grant, revoked));
        assert!(!client.keeps_idle_grant(revoked));
        assert!(client.poll(revoked).is_none());
    }

    #[test]
    fn peer_verified_lan_expires_without_a_server_reply() {
        let mut client = client();
        let start = Instant::now();
        let grant = idle_lan_grant(&mut client, start);
        client.note_verified_path(&grant, start);
        assert!(matches!(
            client.poll(start + Duration::from_secs(18)),
            Some(Message::Renew { .. })
        ));
        let expired = start + Duration::from_secs(u64::from(MAX_GRANT_SECONDS));
        assert!(!client.permits(&grant, expired));
        assert!(client.poll(expired).is_none());
        assert!(client.idle(expired));
        assert!(!client.keeps_idle_grant(expired));
    }

    #[test]
    fn consent_retries_one_request_then_becomes_idle() {
        let mut client = client();
        let start = Instant::now();
        let first = sent(&mut client, start);
        assert_ne!(first.0, [0; 16]);
        for offset in 1..=90 {
            let now = start + Duration::from_secs(offset);
            if [1, 3, 7].contains(&offset) {
                assert_eq!(sent(&mut client, now), first);
            } else {
                assert!(client.poll(now).is_none());
            }
        }
        client.receive(
            grant(&client, first.0, ID, 30),
            start + Duration::from_secs(90),
        );
        assert!(client
            .authorization(start + Duration::from_secs(90))
            .is_none());
    }

    #[test]
    fn consent_checks_grant_context_and_bounds_expiry_from_first_send() {
        let mut client = client();
        let start = Instant::now();
        let (request, _) = sent(&mut client, start);
        let valid = grant(&client, request, ID, 4);
        let Message::Grant {
            id,
            request_id,
            addresses,
            local_key,
            peer_key,
            endpoint,
            ref lan,
            cipher,
            details,
            valid_seconds,
        } = valid
        else {
            unreachable!()
        };
        for invalid in [
            grant(&client, [0x70; 16], ID, 4),
            Message::Grant {
                id,
                request_id,
                addresses: Addresses {
                    local: addresses.peer,
                    peer: addresses.local,
                },
                local_key,
                peer_key,
                endpoint,
                lan: lan.clone(),
                cipher,
                details,
                valid_seconds,
            },
            Message::Grant {
                id,
                request_id,
                addresses,
                local_key: peer_key,
                peer_key: local_key,
                endpoint,
                lan: lan.clone(),
                cipher,
                details,
                valid_seconds,
            },
            Message::Grant {
                id,
                request_id,
                addresses,
                local_key,
                peer_key: local_key,
                endpoint,
                lan: lan.clone(),
                cipher,
                details,
                valid_seconds,
            },
        ] {
            client.receive(invalid, start);
            assert!(client.authorization(start).is_none());
        }
        let delayed = start + Duration::from_secs(3);
        client.receive(valid, delayed);
        assert_eq!(client.authorization(delayed), Some((ID, PEER_KEY)));
        client.receive(grant(&client, request, ID, 30), delayed);
        client.receive(grant(&client, request, OTHER_ID, 30), delayed);
        assert!(client
            .authorization(start + Duration::from_secs(4))
            .is_none());
    }

    #[test]
    fn consent_crossed_offers_converge_without_accepting_obsolete_grants() {
        let mut client = client();
        let start = Instant::now();
        let (outbound, pin) = sent(&mut client, start);
        let invite = Message::Invite {
            id: ID,
            addresses: client.addresses,
        };
        client.receive(invite.clone(), start);
        client.receive(grant(&client, outbound, OTHER_ID, 30), start);
        assert!(client.authorization(start).is_none());
        let (accept, accepted_pin) = sent(&mut client, start);
        assert_ne!(accept, outbound);
        assert_eq!(accepted_pin, pin);
        client.receive(invite.clone(), start);
        client.receive(
            Message::Invite {
                id: OTHER_ID,
                addresses: client.addresses,
            },
            start,
        );
        assert!(client.poll(start).is_none());
        assert_eq!(
            sent(&mut client, start + Duration::from_secs(1)),
            (accept, pin)
        );
        client.receive(
            grant(&client, accept, OTHER_ID, 30),
            start + Duration::from_secs(1),
        );
        assert!(client
            .authorization(start + Duration::from_secs(1))
            .is_none());
        client.receive(
            grant(&client, accept, ID, 30),
            start + Duration::from_secs(1),
        );
        assert_eq!(
            client.authorization(start + Duration::from_secs(1)),
            Some((ID, PEER_KEY))
        );
    }

    #[test]
    fn consent_reordered_revocation_and_previous_session_grants_fail_closed() {
        let mut first = client();
        let start = Instant::now();
        let (old, _) = sent(&mut first, start);
        let old_grant = grant(&first, old, ID, 30);
        first.receive(Message::Revoke { id: ID }, start);
        first.receive(old_grant.clone(), start);
        assert!(first.authorization(start).is_none());
        let mut second = client();
        let (fresh, _) = sent(&mut second, start);
        second.receive(old_grant.clone(), start);
        assert!(second.authorization(start).is_none());
        second.receive(grant(&second, fresh, OTHER_ID, 30), start);
        second.receive(Message::Revoke { id: ID }, start);
        assert_eq!(second.authorization(start), Some((OTHER_ID, PEER_KEY)));
        second.receive(Message::Revoke { id: OTHER_ID }, start);
        second.receive(grant(&second, fresh, OTHER_ID, 30), start);
        assert!(second.authorization(start).is_none());
    }

    #[test]
    fn consent_stale_invitation_and_grant_cannot_reauthorize_a_retired_exchange() {
        let mut client = client();
        let start = Instant::now();
        let mut wrong = client.addresses;
        wrong.peer = "10.7.0.99".parse().unwrap();
        client.receive(
            Message::Invite {
                id: OTHER_ID,
                addresses: wrong,
            },
            start,
        );
        assert!(client.poll(start).is_none());
        client.note_demand(start);
        assert!(matches!(client.poll(start), Some(Message::Propose { .. })));
        let invite = Message::Invite {
            id: ID,
            addresses: client.addresses,
        };
        client.receive(invite.clone(), start);
        let (old, _) = sent(&mut client, start);
        let old_grant = grant(&client, old, ID, 30);
        client.receive(Message::Revoke { id: ID }, start);
        // Even after the most recently remembered ID changes, a delayed invitation can
        // only create a fresh challenge. No old grant, however delayed, answers it.
        client.receive(Message::Revoke { id: OTHER_ID }, start);
        let late = start + Duration::from_secs(60);
        client.receive(invite.clone(), late);
        let (fresh, _) = sent(&mut client, late);
        assert_ne!(old, fresh);
        client.receive(old_grant.clone(), late);
        assert!(client.authorization(late).is_none());
    }
}
