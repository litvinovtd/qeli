//! Consent for one explicitly selected VPN peer on one authenticated Qeli session.
//! Permission prepares a peer transport. It never changes forwarding on its own.

use crate::protocol::capabilities::{
    peer_authorization_negotiated, ClientCapabilities, ServerCapabilities,
};
use crate::protocol::control_v2::peer::{
    Addresses, ExchangeId, KeyPin, Message, MAX_GRANT_SECONDS,
};
use crate::protocol::control_v2::{self, peer};
use crate::transport_core::NetworkAddress;
use rand::{rngs::SysRng, TryRng};
use rcgen::{KeyPair, PublicKeyData};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;
#[path = "peer_observation.rs"]
mod observation;

pub(super) type SharedPeerConsent = Option<Arc<Mutex<PeerConsent>>>;

pub(super) fn peer_consent_session(
    config: &crate::config::client::ClientConfig,
    leases: &[NetworkAddress],
    server: Option<ServerCapabilities>,
    client: Option<ClientCapabilities>,
) -> SharedPeerConsent {
    let peer = config.routing.experimental_peer?;
    if !peer_authorization_negotiated(server?, client) {
        return None;
    }
    let mut same_family = leases
        .iter()
        .filter_map(|lease| lease.address.parse::<IpAddr>().ok())
        .filter(|address| address.is_ipv4() == peer.is_ipv4());
    let local = same_family.next()?;
    if same_family.next().is_some() {
        return None;
    }
    match PeerConsent::new(local, peer, config.routing.experimental_peer_port) {
        Ok(consent) => Some(Arc::new(Mutex::new(consent))),
        Err(error) => {
            log::debug!("peer consent unavailable for this session: {error}");
            None
        }
    }
}

/// After record authentication, keep peer-control frames out of both the TUN and
/// the NOTICE/KICK reassembler, even if the session has no local permission.
pub(super) fn receive_peer_control(state: &SharedPeerConsent, bytes: &[u8]) -> bool {
    if !control_v2::is_control_v2(bytes) || !bytes.get(3).copied().is_some_and(peer::is_peer_type) {
        return false;
    }
    if let Some(state) = state {
        if let Ok(Some(message)) = control_v2::decode(bytes)
            .and_then(|frame| Message::decode(frame, peer::Direction::ServerToClient))
        {
            let mut state = crate::util::lock_or_recover(state, "client::peer_control");
            let now = Instant::now();
            let before = state.authorization(now);
            state.receive(message, now);
            match (before, state.authorization(now)) {
                (None, Some(_)) => log::info!("peer consent granted for {}", state.addresses.peer),
                (Some(_), None) => log::info!("peer consent revoked for {}", state.addresses.peer),
                _ => {}
            }
        }
    }
    true
}

pub(super) fn peer_control_output(state: &SharedPeerConsent) -> Option<Vec<u8>> {
    let mut consent = crate::util::lock_or_recover(state.as_deref()?, "client::peer_control");
    let now = Instant::now();
    let message = consent.poll(now).or_else(|| {
        if let State::Granted {
            id, round, until, ..
        } = consent.state
        {
            if now < until {
                return consent.observation.request(id, round, now);
            }
        }
        None
    })?;
    message.encode(rand::random::<u32>().max(1)).ok()
}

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

#[derive(Clone, Copy)]
enum State {
    Dormant,
    Pending(Pending),
    Granted {
        id: ExchangeId,
        peer_key: KeyPin,
        endpoint: SocketAddr,
        round: u32,
        until: Instant,
    },
}

pub(crate) struct PeerConsent {
    observation: observation::Observation,
    pub(super) observation_changed: Arc<tokio::sync::Notify>,
    addresses: Addresses,
    // A real TLS signing identity, kept in memory for the lifetime of this primary session.
    key: Arc<Zeroizing<KeyPair>>,
    listen_port: u16,
    last_demand: Option<Instant>,
    retry_after: Option<Instant>,
    renewal: Option<Pending>,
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
            key: Arc::new(Zeroizing::new(KeyPair::generate()?)),
            last_demand: None,
            retry_after: None,
            renewal: None,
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

    /// Only actual traffic for the exact authorized pair creates renewal demand.
    pub(super) fn note_demand(&mut self, now: Instant) {
        self.last_demand = Some(now);
    }

    fn has_demand(&self, now: Instant) -> bool {
        self.last_demand
            .is_some_and(|seen| now.saturating_duration_since(seen) < DEMAND_WINDOW)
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
    /// the initial frame. A quiet or unavailable peer never starts a recurring probe timer.
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Message> {
        self.expire(now);
        if let State::Granted {
            id, round, until, ..
        } = self.state
        {
            if until.saturating_duration_since(now) > RENEW_AHEAD || !self.has_demand(now) {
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
            },
            None => Message::Propose {
                addresses: self.addresses,
                request_id: pending.request,
                listen_port: self.listen_port,
                local_key,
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
                // Anchor lifetime to the first local consent, including in-flight time.
                // Delayed grants after retries must not add another validity interval.
                let until = pending.started + Duration::from_secs(u64::from(valid_seconds));
                if now < until {
                    self.observation = Default::default();
                    self.observation_changed.notify_one();
                    self.state = State::Granted {
                        id,
                        peer_key,
                        endpoint,
                        round: 0,
                        until,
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
            Message::Revoke { id } => {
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
                    self.retry_after = Some(now + RETRY_AFTER);
                }
            }
            _ => {}
        }
    }

    pub(super) fn permits(&self, grant: &PeerGrant, now: Instant) -> bool {
        self.addresses == grant.addresses
            && Arc::ptr_eq(&self.key, &grant.key)
            && matches!(self.state, State::Granted { id, peer_key, endpoint, until, .. }
                if now < until && id == grant.id && peer_key == grant.peer_key && endpoint == grant.endpoint)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn observed_udp(&self, grant: &PeerGrant, now: Instant) -> Option<u16> {
        self.permits(grant, now)
            .then_some(self.observation.peer_port)
            .flatten()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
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
                until,
                ..
            } if now < until => Some(PeerGrant {
                id,
                peer_key,
                endpoint,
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
        client.receive(refresh, time(22));
        let live = client.grant(time(48)).unwrap();
        assert!(client.grant(time(49)).is_none());
        assert_eq!(live.endpoint, "198.51.100.2:45444".parse().unwrap());
        client.receive(refresh, time(48));
        assert!(client.grant(time(49)).is_none());
        assert!(client.poll(time(49)).is_none());
        client.receive(refresh, time(51));
        assert!(client.authorization(time(51)).is_none());
        client.note_demand(time(52));
        assert!(
            matches!(client.poll(time(52)), Some(Message::Propose { request_id: fresh, .. }) if fresh != initial)
        );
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
                valid_seconds,
            },
            Message::Grant {
                id,
                request_id,
                addresses,
                local_key: peer_key,
                peer_key: local_key,
                endpoint,
                valid_seconds,
            },
            Message::Grant {
                id,
                request_id,
                addresses,
                local_key,
                peer_key: local_key,
                endpoint,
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
        client.receive(invite, start);
        client.receive(grant(&client, outbound, OTHER_ID, 30), start);
        assert!(client.authorization(start).is_none());
        let (accept, accepted_pin) = sent(&mut client, start);
        assert_ne!(accept, outbound);
        assert_eq!(accepted_pin, pin);
        client.receive(invite, start);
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
        first.receive(old_grant, start);
        assert!(first.authorization(start).is_none());
        let mut second = client();
        let (fresh, _) = sent(&mut second, start);
        second.receive(old_grant, start);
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
        client.receive(invite, start);
        let (old, _) = sent(&mut client, start);
        let old_grant = grant(&client, old, ID, 30);
        client.receive(Message::Revoke { id: ID }, start);
        // Even after the most recently remembered ID changes, a delayed invitation can
        // only create a fresh challenge. No old grant, however delayed, answers it.
        client.receive(Message::Revoke { id: OTHER_ID }, start);
        let late = start + Duration::from_secs(60);
        client.receive(invite, late);
        let (fresh, _) = sent(&mut client, late);
        assert_ne!(old, fresh);
        client.receive(old_grant, late);
        assert!(client.authorization(late).is_none());
    }
}
