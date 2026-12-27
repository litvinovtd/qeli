//! Authorize pairs over their existing authenticated server sessions.

use super::{ProfileRuntime, SessionMap, SessionShared};
use crate::config::{peer_cipher::PeerCipher, users::UsersDb};
use crate::protocol::control_v2::{
    self,
    peer::{
        self, Addresses, Direction, ExchangeId, KeyPin, LanPrefixes, LanScope, Message, PeerReport,
        ReportPath, RequestId,
    },
};
use crate::util::lock_or_recover;
use ipnet::Ipv4Net;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_RECENT_HINTS: usize = 16;
const HINT_INTERVAL: Duration = Duration::from_secs(2);
const HINT_REPEAT: Duration = Duration::from_secs(8);
const GRANT_ACK_WINDOW: Duration = Duration::from_secs(8);
// A routed grant schedules socket and firewall setup on both gateways. Keep
// a cold profile from queuing an entire mesh ahead of its own grant receipts.
const LAN_INVITATION_INTERVAL: Duration = Duration::from_millis(250);
const MAX_PAIR_REJECTIONS: usize = 64;
const PAIR_REJECTION_LIFETIME: Duration = Duration::from_secs(120);

/// Bounded, per-session advisory traffic. No state in the grant table is allocated
/// until the client submits a normal authenticated proposal.
#[derive(Default)]
pub(crate) struct Discovery {
    recent: std::sync::Mutex<VecDeque<(Addresses, Instant)>>,
    lan: bool,
    lan_v2: bool,
    host_lan: bool,
    lifecycle: bool,
    telemetry: bool,
    revoke_ack: bool,
    cipher: bool,
    details: bool,
}

impl Discovery {
    pub(crate) fn negotiated(
        server: crate::protocol::capabilities::ServerCapabilities,
        client: Option<crate::protocol::capabilities::ClientCapabilities>,
    ) -> Option<Self> {
        use crate::protocol::capabilities::{client_capability, server_capability};
        let both = |server_bit, client_bit| {
            server.contains(server_bit)
                && client.is_some_and(|caps| caps.core_bits & client_bit != 0)
        };
        crate::protocol::capabilities::peer_discovery_negotiated(server, client).then(|| Self {
            recent: Default::default(),
            lan: both(
                server_capability::PEER_LAN_V1,
                client_capability::PEER_LAN_V1,
            ),
            lan_v2: both(
                server_capability::PEER_LAN_V2,
                client_capability::PEER_LAN_V2,
            ),
            host_lan: both(
                server_capability::PEER_LAN_V2 | server_capability::PEER_LAN_HOST_V1,
                client_capability::PEER_LAN_HOST_V1,
            ),
            lifecycle: both(
                server_capability::PEER_LIFECYCLE_V1,
                client_capability::PEER_LIFECYCLE_V1,
            ),
            telemetry: both(
                server_capability::PEER_TELEMETRY_V1,
                client_capability::PEER_TELEMETRY_V1,
            ),
            revoke_ack: both(
                server_capability::PEER_REVOKE_ACK_V1,
                client_capability::PEER_REVOKE_ACK_V1,
            ),
            cipher: both(
                server_capability::PEER_CIPHER_V1,
                client_capability::PEER_CIPHER_V1,
            ),
            details: both(
                server_capability::PEER_DETAILS_V1,
                client_capability::PEER_DETAILS_V1,
            ),
        })
    }

    fn host_lan_with(&self, other: &Self) -> bool {
        self.host_lan && other.host_lan && (self.lan || other.lan)
    }

    fn lan_with(&self, other: &Self) -> bool {
        (self.lan && other.lan) || self.host_lan_with(other)
    }

    fn admit(&self, pair: Addresses, now: Instant) -> bool {
        let Ok(mut recent) = self.recent.try_lock() else {
            return false;
        };
        while recent
            .front()
            .is_some_and(|(_, seen)| now.saturating_duration_since(*seen) >= HINT_REPEAT)
        {
            recent.pop_front();
        }
        if recent
            .iter()
            .rev()
            .take_while(|(_, seen)| now.saturating_duration_since(*seen) < HINT_INTERVAL)
            .count()
            >= MAX_RECENT_HINTS
            || recent.iter().any(|(known, _)| *known == pair)
        {
            return false;
        }
        recent.push_back((pair, now));
        true
    }
}

pub(super) fn hint(
    profile: &ProfileRuntime,
    sessions: &SessionMap,
    sender: u64,
    local: IpAddr,
    peer: IpAddr,
) {
    let host_pair = sessions
        .get_by_address(local)
        .zip(sessions.get_by_address(peer));
    let (source, destination, addresses, routed) = if let Some((source, destination)) = host_pair {
        (source, destination, Addresses { local, peer }, false)
    } else {
        if !profile.peer_lan_enabled.load(Ordering::Acquire) {
            return;
        }
        if !local.is_ipv4() || !peer.is_ipv4() {
            return;
        }
        let owner = |address| {
            sessions
                .get_by_address(address)
                .or_else(|| sessions.source_route_lookup(address))
        };
        let Some((source, destination)) = owner(local).zip(owner(peer)) else {
            return;
        };
        if !source
            .peer_discovery
            .as_ref()
            .zip(destination.peer_discovery.as_ref())
            .is_some_and(|(first, second)| first.lan_with(second))
        {
            return;
        }
        let vpn_v4 = |session: &SessionShared| session.assigned_addresses().find(IpAddr::is_ipv4);
        let Some((local, peer)) = vpn_v4(source).zip(vpn_v4(destination)) else {
            return;
        };
        (source, destination, Addresses { local, peer }, true)
    };
    if source.session_id != sender
        || source.session_id == destination.session_id
        || destination.peer_discovery.is_none()
        || !addresses.is_valid()
    {
        return;
    }
    let Some(discovery) = &source.peer_discovery else {
        return;
    };
    let now = Instant::now();
    if (routed && !sessions.peer_exchanges.lan_ready(now)) || !discovery.admit(addresses, now) {
        return;
    }
    let Ok(users) = profile.peer_users.try_read() else {
        return;
    };
    let policy = Policy::profile(profile, &users);
    if sessions
        .peer_exchanges
        .pair_paused(&source.username, &destination.username, now)
        || policy.participant(sessions, addresses.local).is_none()
        || policy.participant(sessions, addresses.peer).is_none()
    {
        return;
    }
    if routed
        && !policy
            .scope(sessions, source, destination)
            .is_some_and(|scope| scope.matches(addresses, local, peer))
    {
        return;
    }
    send(source, Message::Hint { addresses });
}
const INVITATION_LIFETIME: Duration = Duration::from_secs(8);
const RETRY_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Participant {
    address: IpAddr,
    session_id: u64,
}

#[derive(Clone, Copy)]
struct GrantAck {
    deadline: Instant,
    received: u8,
}

#[derive(Clone, Copy)]
struct TimedReport {
    report: PeerReport,
    received_at: Instant,
    direct_since_unix_secs: Option<u64>,
}

impl TimedReport {
    fn observe(
        report: PeerReport,
        now: Instant,
        wall_time: SystemTime,
        previous: Option<Self>,
        stale_after: Duration,
    ) -> Self {
        let direct_since_unix_secs = if report.path == ReportPath::Server {
            None
        } else {
            previous
                .filter(|old| !old.is_stale(now, stale_after))
                .and_then(|old| old.direct_since_unix_secs)
                .or_else(|| {
                    wall_time
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .map(|age| age.as_secs())
                })
        };
        Self {
            report,
            received_at: now,
            direct_since_unix_secs,
        }
    }

    fn is_stale(self, now: Instant, stale_after: Duration) -> bool {
        now.saturating_duration_since(self.received_at) >= stale_after
    }
}

const MAX_PAUSED_PAIRS: usize = 128;
const PEER_PAGE_SIZE: usize = 24;
const MIN_REPORT_STALE_AFTER: Duration = Duration::from_secs(30);
const MAX_TRACKED_REVOKES_PER_PAUSE: usize = 32;
const MAX_POLICY_REVOKES: usize = 512;
const MAX_REVOKE_RETRIES: u8 = 4;
const REVOKE_SEND_BUDGET: usize = 64;

fn report_stale_after(active_grants: u32) -> Duration {
    // Allow a full reporting round plus time for renewal traffic and a missed tick.
    MIN_REPORT_STALE_AFTER.max(Duration::from_millis(500) * active_grants + Duration::from_secs(5))
}

#[derive(Clone, Default)]
pub(super) struct PairPauses(Arc<Mutex<HashMap<(String, String), PairPause>>>);

struct PairPause {
    until: Instant,
    untracked_until: Option<Instant>,
    revokes: HashMap<ExchangeId, PendingRevoke>,
}

struct PendingRevoke {
    until: Instant,
    waiting: [Option<Participant>; 2],
    retries: u8,
}

impl PendingRevoke {
    fn acknowledge(&mut self, actor_id: u64) -> bool {
        for waiting in &mut self.waiting {
            if waiting.is_some_and(|p| p.session_id == actor_id) {
                *waiting = None;
            }
        }
        self.waiting.iter().all(Option::is_none)
    }

    fn take_retry(
        &mut self,
        id: ExchangeId,
        budget: &mut usize,
        out: &mut Vec<(ExchangeId, Participant)>,
    ) {
        if *budget < 2 || self.retries == 0 {
            return;
        }
        self.retries -= 1;
        for participant in self.waiting.iter().flatten() {
            out.push((id, *participant));
            *budget -= 1;
        }
    }
}

impl PairPause {
    fn pending_until(&self, now: Instant) -> Option<Instant> {
        self.revokes
            .values()
            .map(|revoke| revoke.until)
            .chain(self.untracked_until)
            .filter(|until| *until > now)
            .max()
    }

    fn clear_expired(&mut self, now: Instant) {
        self.revokes.retain(|_, revoke| revoke.until > now);
        self.untracked_until = self.untracked_until.filter(|until| *until > now);
    }
}

impl PairPauses {
    fn acknowledge(&self, id: ExchangeId, actor_id: u64, now: Instant) {
        let mut pauses = lock_or_recover(&self.0, "peer::pauses");
        for pause in pauses.values_mut() {
            let Some(revoke) = pause.revokes.get_mut(&id).filter(|r| r.until > now) else {
                continue;
            };
            if revoke.acknowledge(actor_id) {
                pause.revokes.remove(&id);
            }
            break;
        }
    }
}

#[derive(Clone)]
struct Exchange {
    initiator: Participant,
    invited: Participant,
    proposal_id: RequestId,
    cipher: PeerCipher,
    details: bool,
    initiator_preference: Option<PeerCipher>,
    invited_preference: Option<PeerCipher>,
    initiator_key: KeyPin,
    initiator_endpoint: SocketAddr,
    acceptance: Option<(RequestId, KeyPin, SocketAddr)>,
    lan: Option<LanScope>,
    ack: Option<GrantAck>,
    round: u32,
    pending_renewals: [Option<RequestId>; 2],
    completed_renewals: [Option<RequestId>; 2],
    reports: [Option<TimedReport>; 2],
    // The observer publishes under the session map's read lock.
    observed_udp_ports: Arc<[AtomicU16; 2]>,
    deadline: Instant,
    last_proposal_reply: Instant,
    last_acceptance_reply: Instant,
}

impl Exchange {
    fn has_active_grant(&self, now: Instant) -> bool {
        self.acceptance.is_some() && self.deadline > now
    }

    fn contains(&self, session_id: u64) -> bool {
        [self.initiator.session_id, self.invited.session_id].contains(&session_id)
    }

    fn announced_endpoint(&self, session_id: u64) -> Option<SocketAddr> {
        if self.initiator.session_id == session_id {
            Some(self.initiator_endpoint)
        } else if self.invited.session_id == session_id {
            self.acceptance.map(|(_, _, endpoint)| endpoint)
        } else {
            None
        }
    }

    fn observed_ip(&self, session_id: u64) -> Option<IpAddr> {
        self.announced_endpoint(session_id)
            .map(|endpoint| endpoint.ip())
    }

    fn observed_udp_endpoint(&self, session_id: u64) -> Option<SocketAddr> {
        let address = self.observed_ip(session_id)?;
        let role = usize::from(self.invited.session_id == session_id);
        let port = self.observed_udp_ports[role].load(Ordering::Relaxed);
        (port != 0).then(|| SocketAddr::new(address, port))
    }

    fn grant(&self, id: ExchangeId, local: Participant, now: Instant) -> Option<Message> {
        let (accept_id, accepted_key, invited_endpoint) = self.acceptance?;
        let valid_seconds = self.deadline.saturating_duration_since(now).as_secs() as u8;
        if valid_seconds == 0 {
            return None;
        }
        // A multipart retry must reproduce the original bytes. V2 clients
        // anchor this lifetime to their first consent, before our deadline.
        let valid_seconds = if self.lan.as_ref().is_some_and(LanScope::requires_v2) {
            peer::MAX_GRANT_SECONDS
        } else {
            valid_seconds
        };
        let (peer, request_id, local_key, peer_key) = if local == self.initiator {
            (
                self.invited,
                self.proposal_id,
                self.initiator_key,
                accepted_key,
            )
        } else {
            (self.initiator, accept_id, accepted_key, self.initiator_key)
        };
        Some(Message::Grant {
            id,
            endpoint: if local == self.initiator {
                invited_endpoint
            } else {
                self.initiator_endpoint
            },
            request_id,
            addresses: Addresses {
                local: local.address,
                peer: peer.address,
            },
            local_key,
            peer_key,
            lan: self.lan.clone().map(|scope| {
                if local == self.initiator {
                    scope
                } else {
                    LanScope {
                        local: scope.peer,
                        peer: scope.local,
                    }
                }
            }),
            cipher: self.cipher,
            details: self.details,
            valid_seconds,
        })
    }
}

struct PairRejection {
    endpoints: [Participant; 2],
    at: Instant,
    reason: &'static str,
}

fn proposal_delayed(reason: &str) -> bool {
    matches!(reason, "lan_proposal_pacing" | "proposal_rate_limit")
}

#[derive(Default)]
pub(super) struct Exchanges {
    active: HashMap<ExchangeId, Exchange>,
    startup_hold_until: Option<Instant>,
    revoked_prefixes: HashMap<(u64, Ipv4Net), Instant>,
    recent_proposals: HashMap<u64, VecDeque<Instant>>,
    next_lan_invitation: Option<Instant>,
    paused_pairs: PairPauses,
    policy_revokes: HashMap<ExchangeId, PendingRevoke>,
    untracked_policy_until: Option<Instant>,
    last_rejection: Option<(Instant, &'static str)>,
    pair_rejections: VecDeque<PairRejection>,
}

impl Exchanges {
    pub(super) fn new(lan_enabled: bool, paused_pairs: PairPauses) -> Self {
        let mut exchanges = Self {
            paused_pairs,
            ..Self::default()
        };
        if lan_enabled {
            // A previous worker might still have live routed grants at the gateways.
            exchanges.startup_hold_until =
                Some(Instant::now() + Duration::from_secs(u64::from(peer::MAX_GRANT_SECONDS)));
        }
        exchanges
    }

    fn lan_ready(&self, now: Instant) -> bool {
        self.startup_hold_until.is_none_or(|until| now >= until)
    }

    fn clear_rejection(&mut self, endpoints: [Participant; 2]) {
        self.pair_rejections.retain(|entry| {
            entry.endpoints != endpoints && entry.endpoints != [endpoints[1], endpoints[0]]
        });
    }

    fn reject(&mut self, endpoints: Option<[Participant; 2]>, now: Instant, reason: &'static str) {
        self.last_rejection = Some((now, reason));
        let Some(endpoints) = endpoints else { return };
        let delayed = proposal_delayed(reason);
        self.pair_rejections
            .retain(|entry| now.saturating_duration_since(entry.at) < PAIR_REJECTION_LIFETIME);
        if delayed
            && self.pair_rejections.iter().any(|entry| {
                (entry.endpoints == endpoints || entry.endpoints == [endpoints[1], endpoints[0]])
                    && !proposal_delayed(entry.reason)
            })
        {
            return;
        }
        self.clear_rejection(endpoints);
        if self.pair_rejections.len() == MAX_PAIR_REJECTIONS {
            if let Some(index) = self
                .pair_rejections
                .iter()
                .position(|entry| proposal_delayed(entry.reason))
            {
                self.pair_rejections.remove(index);
            } else if delayed {
                return;
            } else {
                self.pair_rejections.pop_front();
            }
        }
        self.pair_rejections.push_back(PairRejection {
            endpoints,
            at: now,
            reason,
        });
    }

    fn hold_revoked_scope(&mut self, exchange: &Exchange) {
        if let Some(scope) = exchange
            .lan
            .as_ref()
            .filter(|_| exchange.acceptance.is_some())
        {
            for (owner, prefixes) in [
                (exchange.initiator.session_id, &scope.local),
                (exchange.invited.session_id, &scope.peer),
            ] {
                for net in prefixes.iter() {
                    let deadline = self
                        .revoked_prefixes
                        .entry((owner, net))
                        .or_insert(exchange.deadline);
                    *deadline = (*deadline).max(exchange.deadline);
                }
            }
        }
    }

    fn allows_scope(&self, scope: &LanScope, owners: [u64; 2], now: Instant) -> bool {
        self.lan_ready(now)
            && [(owners[0], &scope.local), (owners[1], &scope.peer)]
                .into_iter()
                .all(|(owner, prefixes)| {
                    !self
                        .revoked_prefixes
                        .iter()
                        .any(|(&(old_owner, old_net), &until)| {
                            old_owner != owner
                                && now < until
                                && prefixes.iter().any(|net| overlaps(net, old_net))
                        })
                })
    }

    fn track_policy_revoke(
        &mut self,
        id: ExchangeId,
        until: Instant,
        waiting: [Option<Participant>; 2],
    ) {
        if self.policy_revokes.len() < MAX_POLICY_REVOKES {
            self.policy_revokes.insert(
                id,
                PendingRevoke {
                    until,
                    waiting,
                    retries: MAX_REVOKE_RETRIES,
                },
            );
        } else {
            self.untracked_policy_until = self.untracked_policy_until.max(Some(until));
        }
    }

    fn pair_paused(&self, a: &str, b: &str, now: Instant) -> bool {
        let (first, second) = if a <= b { (a, b) } else { (b, a) };
        lock_or_recover(&self.paused_pairs.0, "peer::pauses")
            .iter()
            .any(|((left, right), pause)| left == first && right == second && now < pause.until)
    }

    fn admit_proposal(
        &mut self,
        owners: [u64; 2],
        lan_v2: bool,
        now: Instant,
    ) -> Result<(), &'static str> {
        if lan_v2 && self.next_lan_invitation.is_some_and(|next| now < next) {
            return Err("lan_proposal_pacing");
        }
        for owner in owners {
            let recent = self.recent_proposals.entry(owner).or_default();
            recent.retain(|seen| now.saturating_duration_since(*seen) < HINT_INTERVAL);
            if recent.len() >= MAX_RECENT_HINTS {
                return Err("proposal_rate_limit");
            }
        }
        for owner in owners {
            self.recent_proposals
                .entry(owner)
                .or_default()
                .push_back(now);
        }
        if lan_v2 {
            self.next_lan_invitation = Some(now + LAN_INVITATION_INTERVAL);
        }
        Ok(())
    }
}

/// A live, per-scope view of ranges this owner cannot authorize. Merge the
/// ranges before testing each proposed prefix so nested and adjacent networks
/// still match, without rescanning the route and account tables per prefix.
struct BlockedRanges(Vec<(u32, u32)>);

impl BlockedRanges {
    fn new(networks: impl Iterator<Item = Ipv4Net>) -> Self {
        let mut ranges: Vec<_> = networks
            .map(|net| (u32::from(net.network()), u32::from(net.broadcast())))
            .collect();
        ranges.sort_unstable();
        let mut used = 0;
        for index in 0..ranges.len() {
            let (start, end) = ranges[index];
            if used > 0 && start <= ranges[used - 1].1.saturating_add(1) {
                ranges[used - 1].1 = ranges[used - 1].1.max(end);
            } else {
                ranges[used] = (start, end);
                used += 1;
            }
        }
        ranges.truncate(used);
        Self(ranges)
    }

    fn overlaps(&self, net: Ipv4Net) -> bool {
        let start = u32::from(net.network());
        let end = u32::from(net.broadcast());
        let i = self.0.partition_point(|&(_, last)| last < start);
        self.0.get(i).is_some_and(|&(first, _)| first <= end)
    }
}

#[derive(Clone, Copy)]
struct Policy<'a> {
    cipher: PeerCipher,
    lan_pool: Option<Ipv4Net>,
    profile: &'a str,
    reserved: &'a [IpAddr],
    users: &'a UsersDb,
}

struct PeerRequestContext<'a> {
    policy: Policy<'a>,
    actor_id: u64,
    now: Instant,
}

impl<'a> Policy<'a> {
    fn profile(profile: &'a ProfileRuntime, users: &'a UsersDb) -> Self {
        Self {
            cipher: profile.peer_direct_cipher,
            lan_pool: profile
                .peer_lan_pool
                .filter(|_| profile.peer_lan_enabled.load(Ordering::Acquire)),
            profile: &profile.name,
            reserved: &profile.tun_addresses,
            users,
        }
    }

    fn scope(
        self,
        map: &SessionMap,
        local: &SessionShared,
        remote: &SessionShared,
    ) -> Option<LanScope> {
        let pool = self.lan_pool?;
        let local_cap = local.peer_discovery.as_ref()?;
        let remote_cap = remote.peer_discovery.as_ref()?;
        if !local_cap.lan_with(remote_cap) {
            return None;
        }
        // Rebuild from current state on each policy check. Parse configured
        // CIDRs once and reuse the normalized routes in the session map.
        let routes: Vec<_> = map
            .client_routes
            .iter()
            .filter_map(|route| {
                let super::RouteNetwork::V4(address) = route.net else {
                    return None;
                };
                let net = Ipv4Net::new(address.into(), route.prefix()).ok()?;
                (net.prefix_len() != 0).then_some((route.session.session_id, net))
            })
            .collect();
        let configured: Vec<_> = self
            .users
            .users
            .iter()
            .filter(|user| user.enabled && user.allowed_on_profile(self.profile))
            .flat_map(|user| {
                user.client_subnets.iter().filter_map(|raw| {
                    let net = ipv4_network(raw)?;
                    (net.prefix_len() != 0).then_some((user.username.as_str(), net))
                })
            })
            .collect();
        let exact_addresses: Vec<_> = self
            .reserved
            .iter()
            .chain(map.by_address.keys())
            .filter_map(|address| match address {
                IpAddr::V4(ip) => Ipv4Net::new(*ip, 32).ok(),
                IpAddr::V6(_) => None,
            })
            .collect();
        let owned = |session: &SessionShared, gateway: bool| {
            let mut prefixes = LanPrefixes::default();
            if !gateway {
                return Some(prefixes);
            }
            let user = self.users.find_user(&session.username)?;
            let declared: HashSet<_> = user
                .client_subnets
                .iter()
                .filter_map(|raw| private_lan_network(raw))
                .collect();
            let blocked =
                BlockedRanges::new(
                    std::iter::once(pool)
                        .chain(exact_addresses.iter().copied())
                        .chain(routes.iter().filter_map(|&(owner, net)| {
                            (owner != session.session_id).then_some(net)
                        }))
                        .chain(configured.iter().filter_map(|&(owner, net)| {
                            (owner != user.username.as_str()).then_some(net)
                        })),
                );
            for &(owner, net) in &routes {
                if owner == session.session_id && declared.contains(&net) && !blocked.overlaps(net)
                {
                    prefixes.insert(net)?;
                }
            }
            Some(prefixes)
        };
        let scope = LanScope {
            local: owned(local, local_cap.lan)?,
            peer: owned(remote, remote_cap.lan)?,
        };
        if scope.local.is_empty() && scope.peer.is_empty() {
            return None;
        }
        let supported = if scope.is_host_lan() {
            local_cap.host_lan_with(remote_cap)
        } else {
            !scope.requires_v2() || (local_cap.lan_v2 && remote_cap.lan_v2)
        };
        (supported && scope.fits_v2()).then_some(scope)
    }

    fn allows_physical_address(self, map: &SessionMap, observed: IpAddr) -> bool {
        peer::valid_lease(observed)
            && !self.reserved.contains(&observed)
            && !map.by_address.contains_key(&observed)
    }

    fn participant(&self, map: &SessionMap, address: IpAddr) -> Option<Arc<SessionShared>> {
        if self.reserved.contains(&address) {
            return None;
        }
        let session = map.get_by_address(address)?;
        if !session.peer_authorization
            || (self.cipher != PeerCipher::Auto
                && !session
                    .peer_discovery
                    .as_ref()
                    .is_some_and(|caps| caps.cipher))
            || !session.ndp_ready.load(Ordering::Acquire)
            || !map.is_current_owner(session)
            || !session.dst_acl.is_unrestricted()
            || session.bandwidth_limit_mbps.load(Ordering::Acquire) != 0
        {
            return None;
        }
        let user = self.users.find_user(&session.username)?;
        // Direct payload bypasses the server's ACL, counters and quota sweeper.
        (user.allowed_on_profile(self.profile)
            && !user.peer_direct_disabled
            && user.data_limit_gb == 0
            && user.expire_at.is_none()
            && user.effective_bandwidth_limit(&self.users.groups) == 0
            && super::acl::effective_allowed_networks(user, &self.users.groups).is_empty())
        .then(|| session.clone())
    }
}

fn ipv4_network(raw: &str) -> Option<Ipv4Net> {
    let raw = raw.trim();
    raw.parse::<Ipv4Net>()
        .ok()
        .map(|net| net.trunc())
        .or_else(|| Ipv4Net::new(raw.parse().ok()?, 32).ok())
}

fn private_lan_network(raw: &str) -> Option<Ipv4Net> {
    let net = ipv4_network(raw)?;
    (net.network().is_private() && net.broadcast().is_private() && net.prefix_len() >= 8)
        .then_some(net)
}

fn cipher_conflicts(
    configured: PeerCipher,
    first: Option<PeerCipher>,
    second: Option<PeerCipher>,
) -> bool {
    if configured != PeerCipher::Auto {
        return [first, second]
            .into_iter()
            .flatten()
            .any(|cipher| cipher != PeerCipher::Auto && cipher != configured);
    }
    matches!((first, second), (Some(first), Some(second)) if first != second)
}

fn overlaps(left: Ipv4Net, right: Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

type Delivery = (Arc<SessionShared>, Message);

impl SessionMap {
    fn peer_message(
        &mut self,
        policy: Policy<'_>,
        actor_id: u64,
        observed: IpAddr,
        message: Message,
        now: Instant,
    ) -> Vec<Delivery> {
        // An IPv4 peer accepted by a dual-stack listener can appear as v4-mapped IPv6.
        let observed = observed.to_canonical();
        if let Message::Telemetry { id, mut report } = message {
            if !self
                .peer_exchanges
                .active
                .get(&id)
                .is_some_and(|grant| grant.details)
            {
                report.ciphers = [None, None];
            }
            self.store_peer_report(policy, id, actor_id, observed, report, now);
            return Vec::new();
        }
        self.peer_exchanges
            .active
            .retain(|_, exchange| now < exchange.deadline);
        let context = PeerRequestContext {
            policy,
            actor_id,
            now,
        };
        match message {
            Message::Propose {
                request_id,
                addresses,
                local_key,
                listen_port,
                cipher,
            } if policy.allows_physical_address(self, observed) => self
                .peer_invitation(
                    context,
                    request_id,
                    addresses,
                    local_key,
                    SocketAddr::new(observed, listen_port),
                    cipher,
                )
                .into_iter()
                .collect(),
            Message::Accept {
                id,
                request_id,
                local_key,
                listen_port,
                cipher,
            } if policy.allows_physical_address(self, observed) => self
                .peer_acceptance(
                    context,
                    id,
                    request_id,
                    local_key,
                    SocketAddr::new(observed, listen_port),
                    cipher,
                )
                .into_iter()
                .flatten()
                .collect(),
            Message::Renew {
                id,
                round,
                request_id,
            } => self.peer_renewal(context, observed, id, round, request_id),
            Message::GrantAck { id } => {
                if let Some(exchange) = self
                    .peer_exchanges
                    .active
                    .get_mut(&id)
                    .filter(|entry| entry.observed_ip(actor_id) == Some(observed))
                {
                    if let Some(ack) = exchange.ack.as_mut().filter(|ack| now < ack.deadline) {
                        ack.received |= if exchange.initiator.session_id == actor_id {
                            1
                        } else {
                            2
                        };
                        if ack.received == 3 {
                            exchange.ack = None;
                        }
                    }
                }
                Vec::new()
            }
            Message::Release { id } => {
                if self.peer_exchanges.active.get(&id).is_some_and(|entry| {
                    entry.observed_ip(actor_id) == Some(observed)
                        && self
                            .get_by_address(if entry.initiator.session_id == actor_id {
                                entry.initiator.address
                            } else {
                                entry.invited.address
                            })
                            .is_some_and(|s| {
                                s.peer_discovery.as_ref().is_some_and(|cap| cap.lifecycle)
                            })
                }) {
                    self.retry_pair(id)
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    fn peer_invitation(
        &mut self,
        context: PeerRequestContext<'_>,
        request_id: RequestId,
        addresses: Addresses,
        key: KeyPin,
        endpoint: SocketAddr,
        preference: Option<PeerCipher>,
    ) -> Option<Delivery> {
        let PeerRequestContext {
            policy,
            actor_id,
            now,
        } = context;
        let source = self.get_by_address(addresses.local)?;
        if source.session_id != actor_id {
            return None;
        }
        let first = Participant {
            address: addresses.local,
            session_id: actor_id,
        };
        let endpoints = self.get_by_address(addresses.peer).and_then(|session| {
            (session.session_id != actor_id).then_some([
                first,
                Participant {
                    address: addresses.peer,
                    session_id: session.session_id,
                },
            ])
        });
        if policy.cipher != PeerCipher::Auto
            && [addresses.local, addresses.peer]
                .into_iter()
                .any(|address| {
                    self.get_by_address(address).is_some_and(|session| {
                        session.peer_authorization
                            && !session
                                .peer_discovery
                                .as_ref()
                                .is_some_and(|caps| caps.cipher)
                    })
                })
        {
            self.peer_exchanges
                .reject(endpoints, now, "cipher_unsupported");
            return None;
        }
        let Some((initiator, invited)) = policy
            .participant(self, addresses.local)
            .zip(policy.participant(self, addresses.peer))
        else {
            self.peer_exchanges
                .reject(endpoints, now, "lease_consent_or_account_policy");
            return None;
        };
        if self
            .peer_exchanges
            .pair_paused(&initiator.username, &invited.username, now)
        {
            self.peer_exchanges.reject(endpoints, now, "pair_paused");
            return None;
        }
        if actor_id == invited.session_id
            || initiator.peer_discovery.is_some() != invited.peer_discovery.is_some()
        {
            return None;
        }
        let details = |session: &SessionShared| {
            session
                .peer_discovery
                .as_ref()
                .is_some_and(|caps| caps.details)
        };
        let preference = preference.filter(|_| details(&initiator));
        if cipher_conflicts(policy.cipher, preference, None) {
            self.peer_exchanges
                .reject(endpoints, now, "cipher_incompatible");
            return None;
        }
        let second = Participant {
            address: addresses.peer,
            session_id: invited.session_id,
        };
        let pending = &mut self.peer_exchanges.active;
        let id = if let Some((&id, existing)) = pending.iter_mut().find(|(_, existing)| {
            (existing.initiator == first && existing.invited == second)
                || (existing.initiator == second && existing.invited == first)
        }) {
            if existing.initiator != first
                || existing.proposal_id != request_id
                || existing.initiator_endpoint != endpoint
                || existing.initiator_key != key
                || existing.initiator_preference != preference
                || now.saturating_duration_since(existing.last_proposal_reply) < RETRY_INTERVAL
            {
                return None;
            }
            existing.last_proposal_reply = now;
            if existing.acceptance.is_some() {
                if existing.round != 0 {
                    return None;
                }
                // The invitee may have received its grant while the initiator's
                // copy was lost. Either endpoint can recover its own grant.
                return Some((initiator, existing.grant(id, first, now)?));
            }
            id
        } else {
            // Bound new work per session, including work requested by its peers.
            // Only a new LAN-capable pair uses the profile's pacing budget.
            let lan_v2 = policy.lan_pool.is_some()
                && addresses.local.is_ipv4()
                && initiator
                    .peer_discovery
                    .as_ref()
                    .zip(invited.peer_discovery.as_ref())
                    .is_some_and(|(first, second)| {
                        (first.lan_v2 && second.lan_v2) || first.host_lan_with(second)
                    });
            if let Err(reason) =
                self.peer_exchanges
                    .admit_proposal([actor_id, invited.session_id], lan_v2, now)
            {
                self.peer_exchanges.reject(endpoints, now, reason);
                return None;
            }
            let id: ExchangeId = rand::random();
            if id == [0; 16] || self.peer_exchanges.active.contains_key(&id) {
                return None;
            }
            self.peer_exchanges.active.insert(
                id,
                Exchange {
                    initiator: first,
                    invited: second,
                    proposal_id: request_id,
                    cipher: policy.cipher,
                    details: details(&initiator) && details(&invited),
                    initiator_preference: preference,
                    invited_preference: None,
                    initiator_key: key,
                    initiator_endpoint: endpoint,
                    acceptance: None,
                    lan: None,
                    ack: None,
                    round: 0,
                    pending_renewals: [None; 2],
                    completed_renewals: [None; 2],
                    reports: [None; 2],
                    observed_udp_ports: Arc::default(),
                    deadline: now + INVITATION_LIFETIME,
                    last_proposal_reply: now,
                    last_acceptance_reply: now,
                },
            );
            id
        };
        self.peer_exchanges.clear_rejection([first, second]);
        Some((
            invited,
            Message::Invite {
                id,
                addresses: Addresses {
                    local: addresses.peer,
                    peer: addresses.local,
                },
            },
        ))
    }

    fn peer_acceptance(
        &mut self,
        context: PeerRequestContext<'_>,
        id: ExchangeId,
        request_id: RequestId,
        key: KeyPin,
        endpoint: SocketAddr,
        preference: Option<PeerCipher>,
    ) -> Option<[Delivery; 2]> {
        let PeerRequestContext {
            policy,
            actor_id,
            now,
        } = context;
        let exchange = self.peer_exchanges.active.get(&id)?.clone();
        if exchange.invited.session_id != actor_id || exchange.initiator_key == key {
            return None;
        }
        // Lookup each exact lease and re-apply the live policy while holding the same map lock.
        let Some([initiator, invited]) = self.live_pair(policy, &exchange) else {
            for (recipient, frame) in self.revoke_pair(id) {
                send(&recipient, frame);
            }
            return None;
        };
        let preference = preference.filter(|_| {
            invited
                .peer_discovery
                .as_ref()
                .is_some_and(|caps| caps.details)
        });
        if cipher_conflicts(policy.cipher, exchange.initiator_preference, preference) {
            self.peer_exchanges.reject(
                Some([exchange.initiator, exchange.invited]),
                now,
                "cipher_incompatible",
            );
            return None;
        }
        let lan = if exchange.acceptance.is_none() {
            let pair = [&*initiator, &*invited];
            match self.routed_scope(policy, &exchange, pair, endpoint) {
                Some(scope) if self.routed_scope_allowed(&scope, pair, now) => Some(scope),
                Some(scope) if !scope.is_host_lan() => return None,
                // The startup and prefix ownership guards restrict routed
                // addresses. The two exact leases can still form a VPN pair.
                _ => None,
            }
        } else {
            None
        };
        let stored = self.peer_exchanges.active.get_mut(&id)?;
        if let Some(accepted) = stored.acceptance {
            if accepted != (request_id, key, endpoint)
                || stored.invited_preference != preference
                || now.saturating_duration_since(stored.last_acceptance_reply) < RETRY_INTERVAL
            {
                return None;
            }
        } else {
            stored.acceptance = Some((request_id, key, endpoint));
            stored.invited_preference = preference;
            stored.lan = lan;
            if [&initiator, &invited].iter().all(|session| {
                session
                    .peer_discovery
                    .as_ref()
                    .is_some_and(|discovery| discovery.lifecycle)
            }) {
                stored.ack = Some(GrantAck {
                    deadline: now + GRANT_ACK_WINDOW,
                    received: 0,
                });
            }
            stored.deadline = now + Duration::from_secs(u64::from(peer::MAX_GRANT_SECONDS));
            stored.last_proposal_reply = now;
        }
        if stored.round != 0 {
            return None;
        } // recovery of Grant is only valid for initial consent
        stored.last_acceptance_reply = now;
        let delivery = [
            (initiator, stored.grant(id, exchange.initiator, now)?),
            (invited, stored.grant(id, exchange.invited, now)?),
        ];
        self.peer_exchanges
            .clear_rejection([exchange.initiator, exchange.invited]);
        Some(delivery)
    }
    fn peer_renewal(
        &mut self,
        context: PeerRequestContext<'_>,
        observed: IpAddr,
        id: ExchangeId,
        round: u32,
        request_id: RequestId,
    ) -> Vec<Delivery> {
        let PeerRequestContext {
            policy,
            actor_id,
            now,
        } = context;
        let Some(old) = self.peer_exchanges.active.get(&id).cloned() else {
            return Vec::new();
        };
        if old.acceptance.is_none() {
            return Vec::new();
        }
        let Some(expected_ip) = old.observed_ip(actor_id) else {
            return Vec::new();
        };
        let role = usize::from(actor_id == old.invited.session_id);
        let Some(pair) = self.live_pair(policy, &old) else {
            return self.revoke_policy_pair(id, now);
        };
        if expected_ip != observed {
            // Roaming changed the authenticated underlay. Both owners must authorize a new pair.
            return self.revoke_pair(id);
        }
        if self.mixed_upgrade_ready(policy, &old, &pair, now) {
            // Scope changes require fresh bilateral consent. Release the old
            // VPN-only grant and let active traffic negotiate the routed pair.
            return self.retry_pair(id);
        }
        let stored = self
            .peer_exchanges
            .active
            .get_mut(&id)
            .expect("exchange in current session map");
        let reply_clock = if role == 0 {
            &mut stored.last_proposal_reply
        } else {
            &mut stored.last_acceptance_reply
        };
        if now.saturating_duration_since(*reply_clock) < RETRY_INTERVAL {
            return Vec::new();
        }
        if round == stored.round && stored.completed_renewals[role] == Some(request_id) {
            let ttl = stored.deadline.saturating_duration_since(now).as_secs() as u8;
            if ttl == 0 {
                return Vec::new();
            }
            *reply_clock = now;
            return vec![(
                pair[role].clone(),
                Message::Refresh {
                    id,
                    round,
                    request_id,
                    valid_seconds: ttl,
                },
            )];
        }
        if stored.round.checked_add(1) != Some(round)
            || stored.completed_renewals.contains(&Some(request_id))
            || stored.pending_renewals[role].is_some_and(|existing| existing != request_id)
        {
            return Vec::new();
        }
        *reply_clock = now;
        stored.pending_renewals[role] = Some(request_id);
        let [Some(a), Some(b)] = stored.pending_renewals else {
            return Vec::new();
        };
        if a == b {
            return self.revoke_pair(id);
        }
        stored.completed_renewals = stored.pending_renewals;
        stored.pending_renewals = [None; 2];
        stored.round = round;
        stored.deadline = now + Duration::from_secs(u64::from(peer::MAX_GRANT_SECONDS));
        pair.into_iter()
            .zip([a, b])
            .map(|(session, request_id)| {
                (
                    session,
                    Message::Refresh {
                        id,
                        round,
                        request_id,
                        valid_seconds: peer::MAX_GRANT_SECONDS,
                    },
                )
            })
            .collect()
    }

    fn store_peer_report(
        &mut self,
        policy: Policy<'_>,
        id: ExchangeId,
        session_id: u64,
        observed: IpAddr,
        report: PeerReport,
        now: Instant,
    ) {
        let Some(exchange) = self.peer_exchanges.active.get(&id).cloned() else {
            return;
        };
        if exchange.acceptance.is_none()
            || now >= exchange.deadline
            || exchange.observed_ip(session_id) != Some(observed)
        {
            return;
        }
        let role = usize::from(exchange.invited.session_id == session_id);
        let [Some(a), Some(b)] = [exchange.initiator, exchange.invited].map(|participant| {
            policy
                .participant(self, participant.address)
                .filter(|session| session.session_id == participant.session_id)
        }) else {
            return;
        };
        if ![&a, &b][role]
            .peer_discovery
            .as_ref()
            .is_some_and(|cap| cap.telemetry)
            || self
                .peer_exchanges
                .pair_paused(&a.username, &b.username, now)
        {
            return;
        }
        let previous = exchange.reports[role];
        if previous.is_some_and(|old| {
            now.saturating_duration_since(old.received_at) < Duration::from_secs(2)
                || report.sequence <= old.report.sequence
                || report.udp_bytes < old.report.udp_bytes
                || report.tcp_bytes < old.report.tcp_bytes
                || report.relay_admitted_bytes < old.report.relay_admitted_bytes
        }) {
            return;
        }
        // For short gaps the minimum is sufficient. Count grants only when
        // a continuing direct path could have exceeded its freshness window.
        let mut stale_after = MIN_REPORT_STALE_AFTER;
        if report.path != ReportPath::Server
            && previous.is_some_and(|old| {
                old.direct_since_unix_secs.is_some() && old.is_stale(now, stale_after)
            })
        {
            let grants = self
                .peer_exchanges
                .active
                .values()
                .filter(|exchange| exchange.has_active_grant(now) && exchange.contains(session_id))
                .count() as u32;
            stale_after = report_stale_after(grants);
        }
        let sample = TimedReport::observe(report, now, SystemTime::now(), previous, stale_after);
        self.peer_exchanges
            .active
            .get_mut(&id)
            .expect("locked exchange")
            .reports[role] = Some(sample);
    }

    fn routed_scope(
        &self,
        policy: Policy<'_>,
        exchange: &Exchange,
        pair: [&SessionShared; 2],
        invited_endpoint: SocketAddr,
    ) -> Option<LanScope> {
        if !exchange.initiator.address.is_ipv4() || !exchange.invited.address.is_ipv4() {
            return None;
        }
        let scope = policy.scope(self, pair[0], pair[1])?;
        let endpoints = [exchange.initiator_endpoint.ip(), invited_endpoint.ip()];
        (!endpoints.into_iter().any(|ip| {
            matches!(ip, IpAddr::V4(ip) if scope.local.iter().chain(scope.peer.iter()).any(|net| net.contains(&ip)))
        })).then_some(scope)
    }

    fn routed_scope_allowed(
        &self,
        scope: &LanScope,
        pair: [&SessionShared; 2],
        now: Instant,
    ) -> bool {
        self.peer_exchanges
            .allows_scope(scope, pair.map(|session| session.session_id), now)
            && !self.peer_exchanges.active.values().any(|old| {
                let Some(previous) = old.lan.as_ref().filter(|_| old.has_active_grant(now)) else {
                    return false;
                };
                let new = [
                    (pair[0].session_id, &scope.local),
                    (pair[1].session_id, &scope.peer),
                ];
                let previous = [
                    (old.initiator.session_id, &previous.local),
                    (old.invited.session_id, &previous.peer),
                ];
                new.iter().any(|(owner, prefix)| {
                    previous.iter().any(|(old_owner, old_prefix)| {
                        owner != old_owner && prefix.overlaps_with(old_prefix)
                    })
                })
            })
    }

    fn mixed_upgrade_ready(
        &self,
        policy: Policy<'_>,
        exchange: &Exchange,
        pair: &[Arc<SessionShared>; 2],
        now: Instant,
    ) -> bool {
        let Some((_, _, endpoint)) = exchange.acceptance else {
            return false;
        };
        if exchange.lan.is_some()
            || !exchange.has_active_grant(now)
            || !self.peer_exchanges.lan_ready(now)
        {
            return false;
        }
        let pair = pair.each_ref().map(Arc::as_ref);
        self.routed_scope(policy, exchange, pair, endpoint)
            .is_some_and(|scope| {
                scope.is_host_lan() && self.routed_scope_allowed(&scope, pair, now)
            })
    }

    fn live_pair(
        &self,
        policy: Policy<'_>,
        exchange: &Exchange,
    ) -> Option<[Arc<SessionShared>; 2]> {
        if !policy.allows_physical_address(self, exchange.initiator_endpoint.ip())
            || exchange.acceptance.is_some_and(|(_, _, endpoint)| {
                !policy.allows_physical_address(self, endpoint.ip())
            })
        {
            return None;
        }
        let live = |p: Participant| {
            policy
                .participant(self, p.address)
                .filter(|s| s.session_id == p.session_id)
        };
        let pair = [live(exchange.initiator)?, live(exchange.invited)?];
        if self
            .peer_exchanges
            .pair_paused(&pair[0].username, &pair[1].username, Instant::now())
        {
            return None;
        }
        if let Some(scope) = exchange.lan.as_ref() {
            if policy.scope(self, &pair[0], &pair[1]).as_ref() != Some(scope) {
                return None;
            }
        }
        Some(pair)
    }

    fn revoke_policy_pair(&mut self, id: ExchangeId, now: Instant) -> Vec<Delivery> {
        if let Some(exchange) = self
            .peer_exchanges
            .active
            .get(&id)
            .cloned()
            .filter(|exchange| exchange.acceptance.is_some() && exchange.deadline > now)
        {
            self.peer_exchanges.track_policy_revoke(
                id,
                exchange.deadline,
                [Some(exchange.initiator), Some(exchange.invited)],
            );
        }
        self.revoke_pair(id)
    }

    fn retry_pair(&mut self, id: ExchangeId) -> Vec<Delivery> {
        self.revoke_pair(id)
            .into_iter()
            .map(|(session, message)| {
                if session
                    .peer_discovery
                    .as_ref()
                    .is_some_and(|cap| cap.lifecycle)
                {
                    (session, Message::Release { id })
                } else {
                    (session, message)
                }
            })
            .collect()
    }

    fn revoke_pair(&mut self, id: ExchangeId) -> Vec<Delivery> {
        let Some(exchange) = self.peer_exchanges.active.remove(&id) else {
            return Vec::new();
        };
        self.peer_exchanges.hold_revoked_scope(&exchange);
        if exchange.acceptance.is_none() {
            return Vec::new();
        }
        [exchange.initiator, exchange.invited]
            .into_iter()
            .filter_map(|p| {
                let session = self.get_by_address(p.address)?;
                (session.session_id == p.session_id)
                    .then(|| (session.clone(), Message::Revoke { id }))
            })
            .collect()
    }

    #[cfg(any(test, feature = "experimental-roaming"))]
    fn peer_address_changed(&mut self, session_id: u64, observed: IpAddr) -> Vec<Delivery> {
        let changed = self
            .peer_exchanges
            .active
            .iter()
            .filter_map(|(id, exchange)| {
                exchange
                    .observed_ip(session_id)
                    .is_some_and(|original| original != observed.to_canonical())
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        changed
            .into_iter()
            .flat_map(|id| self.revoke_pair(id))
            .collect()
    }
}

pub(super) async fn sweep_provisional(profile: Arc<ProfileRuntime>) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = Instant::now();
        let mut sessions = profile.sessions.write().await;
        sessions
            .peer_exchanges
            .active
            .retain(|_, exchange| now < exchange.deadline);
        sessions
            .peer_exchanges
            .revoked_prefixes
            .retain(|_, until| now < *until);
        sessions
            .peer_exchanges
            .recent_proposals
            .retain(|_, recent| {
                recent
                    .back()
                    .is_some_and(|seen| now.saturating_duration_since(*seen) < HINT_INTERVAL)
            });
        let incomplete = sessions
            .peer_exchanges
            .active
            .iter()
            .filter_map(|(id, exchange)| {
                exchange
                    .ack
                    .is_some_and(|ack| now >= ack.deadline)
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        retry_revokes(&mut sessions, now);
        for id in incomplete {
            log::debug!(
                "peer grant confirmation timed out on profile '{}'",
                profile.name
            );
            for (recipient, frame) in sessions.retry_pair(id) {
                send(&recipient, frame);
            }
        }
    }
}

fn retry_revokes(sessions: &mut SessionMap, now: Instant) {
    let mut retries = Vec::new();
    let mut budget = REVOKE_SEND_BUDGET / 2;
    {
        let exchanges = &mut sessions.peer_exchanges;
        let mut pauses = lock_or_recover(&exchanges.paused_pairs.0, "peer::pauses");
        pauses.retain(|_, pause| pause.until > now);
        for pause in pauses.values_mut() {
            pause.clear_expired(now);
            for (&id, revoke) in &mut pause.revokes {
                revoke.take_retry(id, &mut budget, &mut retries);
            }
        }
        budget += REVOKE_SEND_BUDGET / 2;
        exchanges
            .policy_revokes
            .retain(|_, revoke| revoke.until > now);
        exchanges.untracked_policy_until = exchanges
            .untracked_policy_until
            .filter(|until| *until > now);
        // Give every live policy revoke its first retry before spending slots on later retries.
        let mut pending = exchanges.policy_revokes.iter_mut().collect::<Vec<_>>();
        pending.sort_unstable_by_key(|(_, revoke)| std::cmp::Reverse(revoke.retries));
        for (&id, revoke) in pending {
            revoke.take_retry(id, &mut budget, &mut retries);
        }
    }
    for (id, participant) in retries {
        if let Some(session) = sessions
            .get_by_address(participant.address)
            .filter(|session| session.session_id == participant.session_id)
        {
            send(session, Message::Revoke { id });
        }
    }
}

pub(super) fn profile_pauses(
    config: &crate::config::server::ServerConfig,
) -> HashMap<String, PairPauses> {
    config
        .profiles
        .iter()
        .filter(|profile| profile.enabled)
        .map(|profile| (profile.name.clone(), PairPauses::default()))
        .collect()
}

pub(super) fn profile_policy(
    config: &crate::config::server::ServerConfig,
) -> HashMap<String, Arc<std::sync::atomic::AtomicBool>> {
    config
        .profiles
        .iter()
        .filter(|p| p.enabled)
        .map(|p| {
            let enabled =
                p.routing.peer_direct && p.routing.client_to_client && p.tun.device_type == "tun";
            (
                p.name.clone(),
                Arc::new(std::sync::atomic::AtomicBool::new(enabled)),
            )
        })
        .collect()
}

pub(super) async fn reload_policy(
    state: &super::ServerState,
    config: &crate::config::server::ServerConfig,
) {
    for (name, enabled) in &state.peer_direct_policy {
        let desired = config.profiles.iter().find(|p| p.name == *name);
        if !desired.is_some_and(|p| p.enabled && p.routing.peer_direct && p.routing.peer_direct_lan)
        {
            let active = state.profiles.read().await.get(name).cloned();
            if let Some(profile) = active {
                if profile.peer_lan_enabled.swap(false, Ordering::AcqRel) {
                    reconcile(&profile).await;
                }
            }
        }
        if let Some(desired) = desired.filter(|p| p.enabled && p.routing.peer_direct) {
            let active = state.profiles.read().await.get(name).cloned();
            if active.is_some_and(|profile| {
                profile.peer_direct_cipher != desired.routing.peer_direct_cipher
            }) {
                log::info!(
                    "profile '{}': restart the worker to change routing.peer_direct_cipher",
                    name
                );
            }
            if !enabled.load(Ordering::Acquire) {
                log::info!(
                    "profile '{}': restart the worker to enable routing.peer_direct",
                    name
                );
            }
            continue;
        }
        enabled.store(false, Ordering::Release);
        let active = state.profiles.read().await.get(name).cloned();
        if let Some(profile) = active {
            profile.peer_observer.disable().await;
            disable_direct(&profile).await;
        }
    }
}

async fn disable_direct(profile: &ProfileRuntime) {
    let mut sessions = profile.sessions.write().await;
    let ids = sessions
        .peer_exchanges
        .active
        .keys()
        .copied()
        .collect::<Vec<_>>();
    for id in ids {
        for (recipient, frame) in sessions.revoke_policy_pair(id, Instant::now()) {
            send(&recipient, frame);
        }
    }
}

pub(super) async fn pause_pair(
    profile: &ProfileRuntime,
    a: &str,
    b: &str,
    seconds: u32,
) -> Result<(), &'static str> {
    if seconds != 0 && !(60..=86400).contains(&seconds) {
        return Err("Pair pause must be between 60 and 86400 seconds");
    }
    let users = profile.peer_users.read().await;
    if seconds != 0
        && [a, b].iter().any(|name| {
            users
                .find_user(name)
                .is_none_or(|u| !u.allowed_on_profile(&profile.name))
        })
    {
        return Err("Both accounts must exist on this profile");
    }
    let mut sessions = profile.sessions.write().await;
    let now = Instant::now();
    let key = if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    };
    let paused_pairs = sessions.peer_exchanges.paused_pairs.clone();
    let mut paused = lock_or_recover(&paused_pairs.0, "peer::pauses");
    paused.retain(|_, pause| now < pause.until);
    if seconds == 0 {
        paused.remove(&key);
        return Ok(());
    }
    if paused.len() >= MAX_PAUSED_PAIRS && !paused.contains_key(&key) {
        return Err("Too many paused direct pairs on this profile");
    }
    let until = now + Duration::from_secs(u64::from(seconds));
    let pause = paused.entry(key).or_insert_with(|| PairPause {
        until,
        untracked_until: None,
        revokes: HashMap::new(),
    });
    pause.until = until;
    pause.clear_expired(now);
    let ids: Vec<_> = sessions
        .peer_exchanges
        .active
        .iter()
        .filter_map(|(id, exchange)| {
            let first = sessions.get_by_address(exchange.initiator.address)?;
            let second = sessions.get_by_address(exchange.invited.address)?;
            ((first.username == a && second.username == b)
                || (first.username == b && second.username == a))
                .then_some((*id, exchange.clone()))
        })
        .collect();
    for (id, exchange) in ids {
        if exchange.acceptance.is_some() && exchange.deadline > now {
            if pause.revokes.len() < MAX_TRACKED_REVOKES_PER_PAUSE {
                pause.revokes.insert(
                    id,
                    PendingRevoke {
                        until: exchange.deadline,
                        waiting: [Some(exchange.initiator), Some(exchange.invited)],
                        retries: MAX_REVOKE_RETRIES,
                    },
                );
            } else {
                pause.untracked_until = pause.untracked_until.max(Some(exchange.deadline));
            }
        }
        for (recipient, frame) in sessions.revoke_pair(id) {
            send(&recipient, frame);
        }
    }
    Ok(())
}

fn report_grant_counts(exchanges: &Exchanges, now: Instant) -> HashMap<u64, u32> {
    let mut counts = HashMap::new();
    for exchange in exchanges
        .active
        .values()
        .filter(|e| e.has_active_grant(now))
    {
        for participant in [exchange.initiator, exchange.invited] {
            *counts.entry(participant.session_id).or_default() += 1;
        }
    }
    counts
}

fn count_direct_pairs(sessions: &SessionMap, now: Instant) -> usize {
    let exchanges = &sessions.peer_exchanges;
    let counts = report_grant_counts(exchanges, now);
    let mut pairs = HashSet::new();
    for exchange in exchanges
        .active
        .values()
        .filter(|e| e.has_active_grant(now))
    {
        let participants = [exchange.initiator, exchange.invited];
        let direct = participants
            .into_iter()
            .zip(exchange.reports)
            .any(|(peer, report)| {
                let freshness = report_stale_after(counts[&peer.session_id]);
                report.is_some_and(|sample| {
                    !sample.is_stale(now, freshness) && sample.report.path != ReportPath::Server
                })
            });
        if direct
            && participants.into_iter().all(|peer| {
                sessions
                    .get_by_address(peer.address)
                    .is_some_and(|session| {
                        session.session_id == peer.session_id && sessions.is_current_owner(session)
                    })
            })
        {
            // IPv4 and IPv6 grants for the same two sessions are one client pair.
            let mut ids = participants.map(|peer| peer.session_id);
            ids.sort_unstable();
            pairs.insert(ids);
        }
    }
    pairs.len()
}

pub(super) fn direct_pair_count(profile: &ProfileRuntime) -> Option<usize> {
    if !profile.peer_direct_enabled.load(Ordering::Acquire) {
        return Some(0);
    }
    let sessions = profile.sessions.try_read().ok()?;
    Some(count_direct_pairs(&sessions, Instant::now()))
}

pub(super) async fn panel_snapshot(
    profile: &ProfileRuntime,
    offset: usize,
    search: &str,
    path: &str,
) -> serde_json::Value {
    use serde_json::json;
    let now = Instant::now();
    let sessions = profile.sessions.read().await;
    let exchanges = &sessions.peer_exchanges;
    let mut active: Vec<_> = exchanges
        .active
        .iter()
        .filter(|(_, exchange)| exchange.deadline > now)
        .collect();
    let report_grants = report_grant_counts(exchanges, now);
    active.sort_unstable_by_key(|(id, _)| **id);
    let search = search.trim().to_ascii_lowercase();
    let mut totals = [0usize; 5];
    let mut matched = 0usize;
    let mut pairs = Vec::new();
    for (id, exchange) in &active {
        let participants = [exchange.initiator, exchange.invited];
        let Some(first) = sessions
            .get_by_address(participants[0].address)
            .filter(|s| s.session_id == participants[0].session_id)
        else {
            continue;
        };
        let Some(second) = sessions
            .get_by_address(participants[1].address)
            .filter(|s| s.session_id == participants[1].session_id)
        else {
            continue;
        };
        let freshness = participants
            .map(|p| report_stale_after(report_grants.get(&p.session_id).copied().unwrap_or(0)));
        let categories = [0, 1].map(|role| match exchange.reports[role] {
            None => 4,
            Some(sample) if sample.is_stale(now, freshness[role]) => 3,
            Some(sample) => match sample.report.path {
                ReportPath::Udp | ReportPath::UdpFallback | ReportPath::UdpOnly => 0,
                ReportPath::Tcp | ReportPath::TcpPreferred | ReportPath::TcpOnly => 1,
                ReportPath::Server => 2,
            },
        });
        for category in categories {
            totals[category] += 1;
        }
        let names = ["udp", "tcp", "server", "stale", "unreported"];
        if !path.is_empty() && !categories.iter().any(|&category| names[category] == path) {
            continue;
        }
        if !search.is_empty()
            && ![&first.username, &second.username]
                .into_iter()
                .any(|name| name.to_ascii_lowercase().contains(&search))
            && !participants
                .into_iter()
                .any(|p| p.address.to_string().contains(&search))
            && !exchange.lan.as_ref().is_some_and(|scope| {
                scope
                    .local
                    .iter()
                    .chain(scope.peer.iter())
                    .any(|net| net.to_string().contains(&search))
            })
        {
            continue;
        }
        let index = matched;
        matched += 1;
        if index < offset || pairs.len() >= PEER_PAGE_SIZE {
            continue;
        }
        let pair = || {
            let endpoint = |role: usize, p: Participant| {
                let session = sessions
                    .get_by_address(p.address)
                    .filter(|s| s.session_id == p.session_id)?;
                let telemetry = session
                    .peer_discovery
                    .as_ref()
                    .is_some_and(|cap| cap.telemetry);
                let report = exchange.reports[role].map(|sample| {
                    let age = now.saturating_duration_since(sample.received_at);
                    let (path, reason) = match sample.report.path {
                        ReportPath::Udp => ("udp", "udp_verified"),
                        ReportPath::Tcp => ("tcp", "udp_unavailable"),
                        ReportPath::Server => ("server", "no_verified_path"),
                        ReportPath::UdpFallback => ("udp", "tcp_unavailable"),
                        ReportPath::TcpPreferred => ("tcp", "tcp_preferred"),
                        ReportPath::UdpOnly => ("udp", "udp_only"),
                        ReportPath::TcpOnly => ("tcp", "tcp_only"),
                    };
                    let stale_after = freshness[role];
                    let stale = sample.is_stale(now, stale_after);
                    let direct_since = if stale {
                        None
                    } else {
                        sample.direct_since_unix_secs
                    };
                    json!({"path": path, "reason": reason, "age_secs": age.as_secs(),
                    "stale_after_secs": stale_after.as_secs(), "stale": stale,
                    "direct_since_unix_secs": direct_since,
                    "udp_bytes": sample.report.udp_bytes, "tcp_bytes": sample.report.tcp_bytes,
                    "udp_cipher": sample.report.ciphers[0].map(PeerCipher::as_str),
                    "tcp_cipher": sample.report.ciphers[1].map(PeerCipher::as_str),
                    "relay_admitted_bytes": sample.report.relay_admitted_bytes})
                });
                Some(json!({"user":session.username, "vpn_address":p.address,
                "announced_endpoint": exchange.announced_endpoint(p.session_id),
                "observed_udp_endpoint": exchange.observed_udp_endpoint(p.session_id),
                "telemetry_supported": telemetry, "report":report}))
            };
            let lan = exchange.lan.as_ref().map(|scope| {
                [&scope.local, &scope.peer].map(|prefixes| {
                    prefixes
                        .iter()
                        .map(|net| net.to_string())
                        .collect::<Vec<_>>()
                })
            });
            let status = if exchange.acceptance.is_none() {
                "invited"
            } else if exchange.ack.is_some() {
                "awaiting_ack"
            } else {
                "authorized"
            };
            Some(
                json!({"id":format!("{:032x}", u128::from_be_bytes(**id)), "status":status,
            "endpoints":[endpoint(0, exchange.initiator)?, endpoint(1, exchange.invited)?],
            "lan":lan, "renewals":exchange.round, "renewing":exchange.pending_renewals.iter().any(Option::is_some),
            "remaining_secs":exchange.deadline.saturating_duration_since(now).as_secs()}),
            )
        };
        if let Some(pair) = pair() {
            pairs.push(pair);
        }
    }
    let active_pauses = lock_or_recover(&exchanges.paused_pairs.0, "peer::pauses");
    let mut paused: Vec<_> = active_pauses
        .iter()
        .filter(|(_, pause)| pause.until > now)
        .map(|((a, b), pause)| {
            let pending = pause.pending_until(now).map_or(0, |until| {
                until.saturating_duration_since(now).as_secs().max(1)
            });
            (
                a,
                b,
                pause.until.saturating_duration_since(now).as_secs(),
                pending,
            )
        })
        .collect();
    paused.sort_unstable();
    let last_rejection = exchanges.last_rejection
        .filter(|(at, _)| now.saturating_duration_since(*at) < PAIR_REJECTION_LIFETIME)
        .map(|(at, reason)| json!({"reason":reason, "age_secs":now.saturating_duration_since(at).as_secs()}));
    let pair_rejections: Vec<_> = exchanges.pair_rejections.iter().rev()
        .filter(|entry| now.saturating_duration_since(entry.at) < PAIR_REJECTION_LIFETIME)
        .filter_map(|entry| {
            let endpoint = |p: Participant| {
                let session = sessions.get_by_address(p.address).filter(|s| s.session_id == p.session_id)?;
                Some(json!({"user":session.username, "vpn_address":p.address}))
            };
            Some(json!({"endpoints":[endpoint(entry.endpoints[0])?, endpoint(entry.endpoints[1])?],
                "reason":entry.reason, "age_secs":now.saturating_duration_since(entry.at).as_secs()}))
        }).collect();
    json!({"enabled":profile.peer_direct_enabled.load(Ordering::Acquire),
        "lan_enabled":profile.peer_lan_enabled.load(Ordering::Acquire),
        "cipher": profile.peer_direct_cipher.as_str(),
        "policy_revoking_secs": exchanges.policy_revokes.values().map(|revoke| revoke.until)
            .chain(exchanges.untracked_policy_until).filter(|until| *until > now)
            .max().map_or(0, |until| until.saturating_duration_since(now).as_secs().max(1)),
        "observer_ready":profile.peer_observer.is_ready(), "total":matched, "offset":offset,
        "paths":{"udp":totals[0], "tcp":totals[1], "server":totals[2], "stale":totals[3], "unreported":totals[4]},
        "page_size":PEER_PAGE_SIZE, "pairs":pairs, "paused":paused,
        "last_rejection":last_rejection, "pair_rejections":pair_rejections})
}

/// Run after an administrative policy change, including nonterminal bandwidth/expiry updates.
pub(super) async fn reconcile(profile: &ProfileRuntime) {
    let users = profile.peer_users.read().await;
    let mut sessions = profile.sessions.write().await;
    let policy = Policy::profile(profile, &users);
    let now = Instant::now();
    let changed: Vec<_> = sessions
        .peer_exchanges
        .active
        .iter()
        .filter_map(
            |(&id, exchange)| match sessions.live_pair(policy, exchange) {
                None => Some((id, false)),
                Some(pair) if sessions.mixed_upgrade_ready(policy, exchange, &pair, now) => {
                    Some((id, true))
                }
                _ => None,
            },
        )
        .collect();
    for (id, upgrade) in changed {
        let deliveries = if upgrade {
            sessions.retry_pair(id)
        } else {
            sessions.revoke_policy_pair(id, now)
        };
        for (recipient, frame) in deliveries {
            send(&recipient, frame);
        }
    }
}

/// A committed CID can preserve its authenticated primary session while changing WAN
/// addresses. An outstanding offer or grant may only refer to the current endpoint.
#[cfg(feature = "experimental-roaming")]
pub(super) async fn observed_path_changed(
    profile: &ProfileRuntime,
    session_id: u64,
    observed: IpAddr,
) {
    let mut sessions = profile.sessions.write().await;
    for (recipient, frame) in sessions.peer_address_changed(session_id, observed) {
        send(&recipient, frame);
    }
}

fn encode_peer_frames(message: Message) -> Result<Vec<Vec<u8>>, control_v2::ControlV2Error> {
    let message_id = match &message {
        Message::Grant {
            id,
            lan: Some(scope),
            ..
        } if scope.requires_v2() => u32::from_be_bytes([id[0], id[1], id[2], id[3]]).max(1),
        _ => rand::random::<u32>().max(1),
    };
    message.encode_frames(message_id)
}

fn send(session: &SessionShared, message: Message) {
    let Ok(frames) = encode_peer_frames(message) else {
        return;
    };
    let Some(writer) = session.pick_stream(|| 0) else {
        return;
    };
    let mut packets = Vec::with_capacity(frames.len());
    for frame in frames {
        let Some(mut packet) = session
            .wire_pool
            .try_acquire()
            .filter(|packet| frame.len() <= packet.capacity())
        else {
            return;
        };
        packet.as_vec_mut().extend_from_slice(&frame);
        packets.push(packet);
    }
    // Reserve room for the whole grant before publishing the first fragment.
    // UDP loss is recovered by retrying the original Propose/Accept.
    let Ok(permits) = writer.try_reserve_many(packets.len()) else {
        return;
    };
    for (permit, packet) in permits.zip(packets) {
        permit.send(packet);
    }
}

/// Called only after checking an observation token, its source tuple and age.
/// Repeat live policy and lease checks before either primary-session message.
pub(super) fn observed(
    profile: &ProfileRuntime,
    id: ExchangeId,
    reporter: u64,
    round: u32,
    result: super::peer_observation::Reply,
    now: Instant,
) {
    let Ok(sessions) = profile.sessions.try_read() else {
        return;
    };
    if !profile.peer_direct_enabled.load(Ordering::Acquire) {
        return;
    }
    let Ok(users) = profile.peer_users.try_read() else {
        return;
    };
    let Some(exchange) = sessions.peer_exchanges.active.get(&id) else {
        return;
    };
    if exchange.round != round
        || exchange.deadline <= now
        || !exchange.contains(reporter)
        || exchange.acceptance.is_none()
    {
        return;
    }
    let policy = Policy::profile(profile, &users);
    let Some(pair) = sessions.live_pair(policy, exchange) else {
        return;
    };
    let role = usize::from(reporter == exchange.invited.session_id);
    match result {
        super::peer_observation::Reply::Confirm(token) => send(
            &pair[role],
            Message::Observe {
                id,
                round,
                token,
                confirm: true,
            },
        ),
        super::peer_observation::Reply::Publish(port) => {
            exchange.observed_udp_ports[role].store(port, Ordering::Relaxed);
            send(&pair[1 - role], Message::ObservedPort { id, round, port })
        }
    }
}

pub(super) fn retire(map: &mut SessionMap, session_id: u64) {
    map.peer_exchanges.recent_proposals.remove(&session_id);
    let now = Instant::now();
    let mut retired = Vec::new();
    map.peer_exchanges.active.retain(|id, exchange| {
        if !exchange.contains(session_id) {
            return true;
        }
        retired.push((*id, exchange.clone()));
        false
    });
    for (id, exchange) in retired {
        map.peer_exchanges.hold_revoked_scope(&exchange);
        if exchange.acceptance.is_none() || now >= exchange.deadline {
            continue;
        }
        let survivor = if exchange.initiator.session_id == session_id {
            exchange.invited
        } else {
            exchange.initiator
        };
        let Some(session) = map.by_address.get(&survivor.address).filter(|session| {
            session.session_id == survivor.session_id
                && !session.is_revoked()
                && !session.closing.load(Ordering::Acquire)
        }) else {
            continue;
        };
        map.peer_exchanges
            .track_policy_revoke(id, exchange.deadline, [Some(survivor), None]);
        send(session, Message::Revoke { id });
    }
}

pub(super) async fn handle_message(
    profile: &ProfileRuntime,
    session_id: u64,
    observed: IpAddr,
    message: Message,
) {
    if matches!(message, Message::KeepAlive) {
        // The authenticated carrier already recorded receive activity.
        return;
    }
    let mut sessions = profile.sessions.write().await;
    if let Message::RevokeAck { id } = message {
        if sessions.by_ip.values().any(|session| {
            session.session_id == session_id
                && session
                    .peer_discovery
                    .as_ref()
                    .is_some_and(|cap| cap.revoke_ack)
        }) {
            let now = Instant::now();
            let exchanges = &mut sessions.peer_exchanges;
            exchanges.paused_pairs.acknowledge(id, session_id, now);
            if exchanges
                .policy_revokes
                .get_mut(&id)
                .is_some_and(|revoke| revoke.until > now && revoke.acknowledge(session_id))
            {
                exchanges.policy_revokes.remove(&id);
            }
        }
        return;
    }
    if !profile.peer_direct_enabled.load(Ordering::Acquire) {
        return;
    }
    let Ok(users) = profile.peer_users.try_read() else {
        return;
    };
    let policy = Policy::profile(profile, &users);
    if let Message::RequestObservation { id, round } = message {
        let now = Instant::now();
        let Some(exchange) = sessions.peer_exchanges.active.get(&id).cloned() else {
            return;
        };
        if exchange.round != round
            || exchange.deadline <= now
            || exchange.acceptance.is_none()
            || exchange.observed_ip(session_id) != Some(observed.to_canonical())
        {
            return;
        }
        let Some(pair) = sessions.live_pair(policy, &exchange) else {
            return;
        };
        let role = usize::from(session_id == exchange.invited.session_id);
        if let Some((confirm, token)) = profile.peer_observer.issue(
            id,
            session_id,
            observed.to_canonical(),
            round,
            now,
            exchange.deadline,
        ) {
            send(
                &pair[role],
                Message::Observe {
                    id,
                    round,
                    confirm,
                    token,
                },
            );
        }
        return;
    }
    for (recipient, response) in
        sessions.peer_message(policy, session_id, observed, message, Instant::now())
    {
        send(&recipient, response);
    }
}

pub(super) async fn handle_frame(
    profile: &ProfileRuntime,
    session_id: u64,
    observed: IpAddr,
    bytes: &[u8],
) -> bool {
    if !control_v2::is_control_v2(bytes) || !bytes.get(3).copied().is_some_and(peer::is_peer_type) {
        return false;
    }
    if let Ok(Some(message)) = control_v2::decode(bytes)
        .and_then(|frame| Message::decode(frame, Direction::ClientToServer))
    {
        handle_message(profile, session_id, observed, message).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::users::UserEntry;
    use crate::server::client_route_tests::{empty_map, session};

    const OFFER: RequestId = [0x52; 16];
    const CONSENT: RequestId = [0x71; 16];
    const FIRST: KeyPin = [0x21; 32];
    const SECOND: KeyPin = [0x31; 32];

    struct Fixture {
        map: SessionMap,
        users: UsersDb,
        now: Instant,
        pair: Addresses,
        cipher: PeerCipher,
    }

    impl Fixture {
        fn new(first: &str, second: &str) -> Self {
            Self::with_telemetry(first, second, false)
        }

        fn with_telemetry(first: &str, second: &str, telemetry: bool) -> Self {
            let pair = Addresses {
                local: first.parse().unwrap(),
                peer: second.parse().unwrap(),
            };
            let mut fixture = Self {
                map: empty_map(),
                users: UsersDb::default(),
                now: Instant::now(),
                pair,
                cipher: PeerCipher::Auto,
            };
            fixture.add_endpoint(1, pair.local, telemetry);
            fixture.add_endpoint(2, pair.peer, telemetry);
            fixture
        }

        fn add(&mut self, id: u64, address: IpAddr) {
            self.add_endpoint(id, address, false);
        }

        fn add_endpoint(&mut self, id: u64, address: IpAddr, telemetry: bool) {
            let mut endpoint = session(id, address);
            let inner = Arc::get_mut(&mut endpoint).unwrap();
            inner.peer_authorization = true;
            inner.peer_discovery = telemetry.then(|| Discovery {
                telemetry,
                cipher: true,
                ..Default::default()
            });
            self.users.users.push(UserEntry {
                username: endpoint.username.clone(),
                enabled: true,
                ..UserEntry::default()
            });
            self.map.insert(endpoint);
        }

        fn receive(&mut self, actor: u64, message: Message, after: Duration) -> Vec<Delivery> {
            let policy = Policy {
                lan_pool: None,
                cipher: self.cipher,
                profile: "test",
                reserved: &[],
                users: &self.users,
            };
            self.map.peer_message(
                policy,
                actor,
                IpAddr::from([198, 51, 100, actor as u8]),
                message,
                self.now + after,
            )
        }

        fn propose(&mut self, actor: u64, after: Duration) -> Vec<Delivery> {
            self.receive(
                actor,
                Message::Propose {
                    listen_port: 45444,
                    cipher: None,
                    request_id: OFFER,
                    addresses: self.pair,
                    local_key: FIRST,
                },
                after,
            )
        }

        fn invite(&mut self) -> ExchangeId {
            let invited = self.propose(1, Duration::ZERO);
            assert_eq!(invited.len(), 1);
            assert_eq!(invited[0].0.session_id, 2);
            match invited[0].1 {
                Message::Invite { id, addresses } => {
                    assert_eq!(
                        addresses,
                        Addresses {
                            local: self.pair.peer,
                            peer: self.pair.local
                        }
                    );
                    id
                }
                _ => panic!("expected peer invitation"),
            }
        }
    }

    #[test]
    fn lan_v2_grant_retry_completes_an_inflight_message() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        let now = f.now + Duration::from_secs(1);
        assert_eq!(
            f.receive(
                2,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND,
                },
                Duration::from_secs(1),
            )
            .len(),
            2
        );
        let exchange = f.map.peer_exchanges.active.get_mut(&id).unwrap();
        let prefixes = |site| {
            let mut list = LanPrefixes::default();
            for subnet in 0..24 {
                list.insert(format!("10.{site}.{subnet}.0/24").parse().unwrap())
                    .unwrap();
            }
            list
        };
        exchange.lan = Some(LanScope {
            local: prefixes(10),
            peer: prefixes(20),
        });
        for side in [exchange.initiator, exchange.invited] {
            use control_v2::ReassemblyOutcome::{Complete, Pending};
            let first = encode_peer_frames(exchange.grant(id, side, now).unwrap()).unwrap();
            let later = now + Duration::from_secs(2);
            let retry = encode_peer_frames(exchange.grant(id, side, later).unwrap()).unwrap();
            assert!(first.len() > 1);
            assert_eq!(first, retry);
            let mut reassembly = control_v2::Reassembler::new();
            for part in &first[..first.len() - 1] {
                let part = control_v2::decode(part).unwrap();
                assert!(matches!(reassembly.push(now, part), Ok(Pending)));
            }
            let last = control_v2::decode(retry.last().unwrap()).unwrap();
            assert!(matches!(reassembly.push(later, last), Ok(Complete(_))));
        }
    }

    #[test]
    fn transient_pacing_keeps_another_pairs_policy_diagnostic() {
        let now = Instant::now();
        let endpoint = |id| Participant {
            address: IpAddr::from([10, 77, 0, id]),
            session_id: u64::from(id),
        };
        let pair = [endpoint(1), endpoint(2)];
        let mut exchanges = Exchanges::default();
        exchanges.reject(Some(pair), now, "cipher_incompatible");
        exchanges.reject(Some([pair[1], pair[0]]), now, "lan_proposal_pacing");
        for peer in 3..100 {
            exchanges.reject(
                Some([endpoint(1), endpoint(peer)]),
                now,
                "lan_proposal_pacing",
            );
        }
        assert_eq!(exchanges.pair_rejections.len(), MAX_PAIR_REJECTIONS);
        assert_eq!(exchanges.pair_rejections[0].reason, "cipher_incompatible");
        exchanges.clear_rejection([pair[1], pair[0]]);
        assert!(exchanges
            .pair_rejections
            .iter()
            .all(|entry| entry.endpoints != pair));
        exchanges.reject(
            Some(pair),
            now + PAIR_REJECTION_LIFETIME,
            "lan_proposal_pacing",
        );
        assert_eq!(exchanges.pair_rejections.len(), 1);
    }

    #[test]
    fn peer_pause_outlives_profile_generation_and_requires_both_revoke_acks() {
        let now = Instant::now();
        let paused_pairs = PairPauses::default();
        let first = Participant {
            address: "10.77.0.2".parse().unwrap(),
            session_id: 1,
        };
        let second = Participant {
            address: "10.77.0.3".parse().unwrap(),
            session_id: 2,
        };
        let id = [1; 16];
        let deadline = now + Duration::from_secs(30);
        {
            let original = Exchanges::new(false, paused_pairs.clone());
            lock_or_recover(&original.paused_pairs.0, "test pauses").insert(
                ("a".into(), "b".into()),
                PairPause {
                    until: now + Duration::from_secs(60),
                    untracked_until: None,
                    revokes: HashMap::from([(
                        id,
                        PendingRevoke {
                            until: deadline,
                            waiting: [Some(first), Some(second)],
                            retries: MAX_REVOKE_RETRIES,
                        },
                    )]),
                },
            );
        }
        let replacement = Exchanges::new(false, paused_pairs.clone());
        assert!(replacement.pair_paused("b", "a", now));
        assert!(!replacement.pair_paused("b", "c", now));
        let pending = |at| {
            lock_or_recover(&paused_pairs.0, "test pauses")
                .values()
                .next()
                .unwrap()
                .pending_until(at)
        };
        paused_pairs.acknowledge(id, 3, now);
        paused_pairs.acknowledge(id, 1, now);
        paused_pairs.acknowledge(id, 1, now);
        assert_eq!(pending(now), Some(deadline));
        assert_eq!(pending(deadline), None);
        paused_pairs.acknowledge(id, 2, now);
        assert_eq!(pending(now), None);
        assert!(replacement.pair_paused("a", "b", deadline));
        assert!(!replacement.pair_paused("a", "b", now + Duration::from_secs(60)));
        assert!(!Exchanges::default().pair_paused("a", "b", now));
    }

    #[test]
    fn peer_status_keeps_announced_addresses_and_observed_udp_ports_separate() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        let exchange = &f.map.peer_exchanges.active[&id];
        assert_eq!(
            exchange.announced_endpoint(1),
            Some("198.51.100.1:45444".parse().unwrap())
        );
        assert_eq!(exchange.announced_endpoint(2), None);
        assert_eq!(exchange.observed_udp_endpoint(1), None);

        let grants = f.receive(
            2,
            Message::Accept {
                id,
                request_id: CONSENT,
                listen_port: 45445,
                cipher: None,
                local_key: SECOND,
            },
            Duration::from_secs(1),
        );
        assert_eq!(grants.len(), 2);
        let exchange = &f.map.peer_exchanges.active[&id];
        exchange.observed_udp_ports[1].store(53121, Ordering::Relaxed);
        assert_eq!(
            exchange.announced_endpoint(2),
            Some("198.51.100.2:45445".parse().unwrap())
        );
        assert_eq!(
            exchange.observed_udp_endpoint(2),
            Some("198.51.100.2:53121".parse().unwrap())
        );
        assert_eq!(exchange.observed_udp_endpoint(1), None);
        assert_eq!(exchange.observed_udp_endpoint(3), None);
    }

    #[test]
    fn direct_pair_count_uses_live_grants_and_fresh_reports_and_deduplicates_sessions() {
        let mut f = Fixture::with_telemetry("10.76.0.2", "10.76.0.3", true);
        let id = f.invite();
        let now = f.now + Duration::from_secs(2);
        assert_eq!(count_direct_pairs(&f.map, now), 0);
        f.receive(
            2,
            Message::Accept {
                id,
                request_id: CONSENT,
                listen_port: 45445,
                cipher: None,
                local_key: SECOND,
            },
            Duration::from_secs(1),
        );
        let report = |path| TimedReport {
            report: PeerReport {
                path,
                sequence: 1,
                udp_bytes: 0,
                tcp_bytes: 0,
                relay_admitted_bytes: 0,
                ciphers: [None, None],
            },
            received_at: now,
            direct_since_unix_secs: None,
        };
        let active = &mut f.map.peer_exchanges.active;
        let exchange = active.get_mut(&id).unwrap();
        exchange.deadline = now + Duration::from_secs(30);
        exchange.reports = [
            Some(report(ReportPath::Udp)),
            Some(report(ReportPath::TcpOnly)),
        ];
        let mut duplicate = exchange.clone();
        std::mem::swap(&mut duplicate.initiator, &mut duplicate.invited);
        active.insert([0; 16], duplicate);
        assert_eq!(count_direct_pairs(&f.map, now), 1);

        f.map.peer_exchanges.active.retain(|pair, _| *pair == id);
        let exchange = f.map.peer_exchanges.active.get_mut(&id).unwrap();
        exchange.reports[1] = Some(report(ReportPath::Server));
        assert_eq!(count_direct_pairs(&f.map, now), 1);
        let exchange = f.map.peer_exchanges.active.get_mut(&id).unwrap();
        exchange.reports[0].as_mut().unwrap().received_at = now - MIN_REPORT_STALE_AFTER;
        assert_eq!(count_direct_pairs(&f.map, now), 0);
        let expired = now + Duration::from_secs(30);
        let exchange = f.map.peer_exchanges.active.get_mut(&id).unwrap();
        exchange.reports[0].as_mut().unwrap().received_at = expired;
        assert_eq!(count_direct_pairs(&f.map, expired), 0);
    }

    #[test]
    fn peer_telemetry_freshness_allows_a_reporting_round_for_many_neighbors() {
        assert_eq!(report_stale_after(1), Duration::from_secs(30));
        assert!(report_stale_after(127) > Duration::from_millis(300 * 127));
    }

    #[test]
    fn direct_report_time_survives_transport_changes_and_restarts_after_a_gap_or_relay() {
        let start = Instant::now();
        let observed_at = 1_800_000_000;
        let observe = |path, seconds, previous, active_grants| {
            TimedReport::observe(
                PeerReport {
                    sequence: seconds as u32,
                    path,
                    udp_bytes: 0,
                    tcp_bytes: 0,
                    relay_admitted_bytes: 0,
                    ciphers: [None, None],
                },
                start + Duration::from_secs(seconds),
                UNIX_EPOCH + Duration::from_secs(observed_at + seconds),
                previous,
                report_stale_after(active_grants),
            )
        };
        let udp = observe(ReportPath::Udp, 0, None, 1);
        assert_eq!(udp.direct_since_unix_secs, Some(observed_at));
        assert!(udp.is_stale(start + Duration::from_secs(30), report_stale_after(1)));

        let tcp = observe(ReportPath::TcpPreferred, 2, Some(udp), 1);
        assert_eq!(tcp.direct_since_unix_secs, Some(observed_at));
        let slow_report = observe(ReportPath::UdpFallback, 33, Some(tcp), 127);
        assert_eq!(slow_report.direct_since_unix_secs, Some(observed_at));

        let after_gap = observe(ReportPath::UdpOnly, 32, Some(tcp), 1);
        assert_eq!(after_gap.direct_since_unix_secs, Some(observed_at + 32));
        let relay = observe(ReportPath::Server, 34, Some(after_gap), 1);
        assert_eq!(relay.direct_since_unix_secs, None);
        let recovered = observe(ReportPath::TcpOnly, 36, Some(relay), 1);
        assert_eq!(recovered.direct_since_unix_secs, Some(observed_at + 36));
    }

    #[test]
    fn peer_telemetry_rejects_non_participant_and_out_of_order_reports() {
        let mut f = Fixture::with_telemetry("10.76.0.2", "10.76.0.3", true);
        f.add(3, "10.76.0.4".parse().unwrap());
        let id = f.invite();
        let accept = Message::Accept {
            id,
            request_id: CONSENT,
            listen_port: 45444,
            cipher: None,
            local_key: SECOND,
        };
        assert_eq!(
            f.receive(2, accept.clone(), Duration::from_secs(1)).len(),
            2
        );
        let telemetry = |sequence, udp_bytes| Message::Telemetry {
            id,
            report: PeerReport {
                sequence,
                path: ReportPath::Udp,
                udp_bytes,
                tcp_bytes: 0,
                relay_admitted_bytes: 0,
                ciphers: [None, None],
            },
        };
        f.receive(3, telemetry(2, 1000), Duration::from_secs(2));
        assert!(f.map.peer_exchanges.active[&id]
            .reports
            .iter()
            .all(Option::is_none));
        f.receive(1, telemetry(2, 1000), Duration::from_secs(2));
        f.receive(1, telemetry(1, 2000), Duration::from_secs(5));
        assert_eq!(
            f.map.peer_exchanges.active[&id].reports[0]
                .unwrap()
                .report
                .udp_bytes,
            1000
        );
        assert!(f.map.peer_exchanges.active[&id].reports[1].is_none());
    }

    #[test]
    fn required_peer_cipher_reaches_both_capable_clients_and_excludes_older_ones() {
        let cipher = PeerCipher::Aes256Gcm;
        let mut old = Fixture::new("10.76.0.2", "10.76.0.3");
        old.cipher = cipher;
        assert!(old.propose(1, Duration::ZERO).is_empty());

        let mut compatible = Fixture::with_telemetry("10.76.0.2", "10.76.0.3", true);
        compatible.cipher = cipher;
        let id = compatible.invite();
        let grants = compatible.receive(
            2,
            Message::Accept {
                listen_port: 45444,
                cipher: None,
                id,
                request_id: CONSENT,
                local_key: SECOND,
            },
            Duration::from_secs(1),
        );
        assert_eq!(grants.len(), 2);
        assert!(grants.into_iter().all(|(_, frame)| {
            matches!(frame, Message::Grant { cipher: selected, .. } if selected == cipher)
        }));
    }

    #[test]
    fn both_live_peers_receive_grants_only_after_the_invited_sessions_acceptance() {
        for (first, second) in [("10.76.0.2", "10.76.0.3"), ("fd76::2", "fd76::3")] {
            let mut f = Fixture::new(first, second);
            assert!(f.propose(2, Duration::ZERO).is_empty());
            let id = f.invite();
            let accept = Message::Accept {
                listen_port: 45444,
                cipher: None,
                id,
                request_id: CONSENT,
                local_key: SECOND,
            };
            assert!(f.receive(1, accept.clone(), Duration::ZERO).is_empty());
            assert!(f
                .receive(
                    2,
                    Message::Accept {
                        listen_port: 45444,
                        cipher: None,
                        id,
                        request_id: CONSENT,
                        local_key: FIRST
                    },
                    Duration::ZERO
                )
                .is_empty());
            let grants = f.receive(2, accept.clone(), Duration::from_secs(1));
            assert_eq!(grants.len(), 2);
            for (
                (recipient, message),
                (session_id, request_id, local, peer, local_key, peer_key),
            ) in grants.iter().zip([
                (1, OFFER, f.pair.local, f.pair.peer, FIRST, SECOND),
                (2, CONSENT, f.pair.peer, f.pair.local, SECOND, FIRST),
            ]) {
                assert_eq!(recipient.session_id, session_id);
                assert!(
                    *message
                        == Message::Grant {
                            id,
                            request_id,
                            addresses: Addresses { local, peer },
                            local_key,
                            peer_key,
                            endpoint: SocketAddr::new(
                                IpAddr::from([198, 51, 100, if session_id == 1 { 2 } else { 1 }]),
                                45444
                            ),
                            lan: None,
                            cipher: PeerCipher::Auto,
                            details: false,
                            valid_seconds: peer::MAX_GRANT_SECONDS
                        }
                );
                assert!(message.encode(1).is_ok());
            }
            assert!(f
                .receive(2, accept.clone(), Duration::from_millis(1050))
                .is_empty());
            let retry = f.receive(2, accept.clone(), Duration::from_secs(3));
            assert_eq!(retry.len(), 2);
            assert!(matches!(
                retry[0].1,
                Message::Grant {
                    valid_seconds: 28,
                    ..
                }
            ));
            let recovered = f.propose(1, Duration::from_secs(4));
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].0.session_id, 1);
            assert!(
                matches!(recovered[0].1, Message::Grant { id: recovered_id, valid_seconds: 27, .. } if recovered_id == id)
            );
            assert!(f
                .receive(2, accept.clone(), Duration::from_secs(31))
                .is_empty());
        }
    }

    #[tokio::test]
    async fn peer_direct_reload_withdraws_permission_across_profile_generations() {
        let startup = crate::config::parse_server_config(
            "[profile:pair]\nrouting.client_to_client = true\nrouting.peer_direct = true\n",
        )
        .unwrap();
        let state = super::super::test_api_state(startup.clone(), std::path::Path::new("unused"));
        let flag = state.peer_direct_policy["pair"].clone();
        assert!(flag.load(Ordering::Acquire));
        let mut config = startup.clone();
        config.profiles[0].routing.peer_direct = false;
        reload_policy(&state, &config).await;
        assert!(!flag.load(Ordering::Acquire));
        reload_policy(&state, &startup).await;
        assert!(!state.peer_direct_policy["pair"].load(Ordering::Acquire));
        assert!(profile_policy(&startup)["pair"].load(Ordering::Acquire));
    }

    #[test]
    fn bilateral_renewal_binds_both_challenges_and_rechecks_policy() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        let accept = Message::Accept {
            id,
            request_id: CONSENT,
            local_key: SECOND,
            listen_port: 48001,
            cipher: None,
        };
        let grants = f.receive(2, accept.clone(), Duration::ZERO);
        assert!(
            matches!(grants[0].1, Message::Grant { endpoint, .. } if endpoint == "198.51.100.2:48001".parse().unwrap())
        );
        assert!(
            matches!(grants[1].1, Message::Grant { endpoint, .. } if endpoint == "198.51.100.1:45444".parse().unwrap())
        );
        let renew = |round, nonce| Message::Renew {
            id,
            round,
            request_id: [nonce; 16],
        };
        let original_deadline = f.map.peer_exchanges.active[&id].deadline;
        assert!(f
            .receive(3, renew(1, 21), Duration::from_secs(16))
            .is_empty());
        assert!(f
            .receive(1, renew(1, 21), Duration::from_secs(16))
            .is_empty());
        assert!(f
            .receive(1, renew(1, 22), Duration::from_secs(17))
            .is_empty());
        assert_eq!(f.map.peer_exchanges.active[&id].deadline, original_deadline);
        let result = f.receive(2, renew(1, 32), Duration::from_secs(18));
        assert_eq!(result.len(), 2);
        for ((session, msg), (owner, nonce)) in result.into_iter().zip([(1, 21), (2, 32)]) {
            assert_eq!(session.session_id, owner);
            assert!(
                matches!(msg, Message::Refresh { id: returned, round: 1, request_id, valid_seconds: 30 } if returned == id && request_id == [nonce; 16])
            );
        }
        assert!(f
            .receive(2, accept.clone(), Duration::from_secs(19))
            .is_empty());
        let recovered = f.receive(1, renew(1, 21), Duration::from_secs(21));
        assert_eq!(recovered.len(), 1);
        assert!(matches!(
            recovered[0].1,
            Message::Refresh {
                valid_seconds: 27,
                ..
            }
        ));
        assert!(f
            .receive(2, renew(2, 21), Duration::from_secs(22))
            .is_empty());
        f.users.users[1].data_limit_gb = 1;
        let revoked = f.receive(1, renew(2, 45), Duration::from_secs(23));
        assert_eq!(revoked.len(), 2);
        assert!(revoked
            .iter()
            .all(|(_, msg)| *msg == Message::Revoke { id }));
        assert!(f.map.peer_exchanges.active.is_empty());
    }

    #[test]
    fn renewal_from_changed_observed_address_requires_a_new_grant() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        assert_eq!(
            f.receive(
                2,
                Message::Accept {
                    id,
                    request_id: CONSENT,
                    local_key: SECOND,
                    listen_port: 48001,
                    cipher: None,
                },
                Duration::ZERO
            )
            .len(),
            2
        );
        let policy = Policy {
            lan_pool: None,
            cipher: PeerCipher::Auto,
            profile: "test",
            reserved: &[],
            users: &f.users,
        };
        let results = f.map.peer_message(
            policy,
            1,
            "198.51.100.70".parse().unwrap(),
            Message::Renew {
                id,
                round: 1,
                request_id: [0x61; 16],
            },
            f.now + Duration::from_secs(18),
        );
        assert_eq!(results.len(), 2);
        assert!(results
            .iter()
            .all(|(_, msg)| *msg == Message::Revoke { id }));
        assert!(f.map.peer_exchanges.active.is_empty());
    }

    #[test]
    fn a_committed_move_retires_offers_and_grants_but_duplicate_paths_do_not() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let moving_to = "198.51.100.70".parse().unwrap();
        let pending = f.invite();
        assert!(f.map.peer_address_changed(1, moving_to).is_empty());
        assert!(!f.map.peer_exchanges.active.contains_key(&pending));
        let id = f.invite();
        assert_eq!(
            f.receive(
                2,
                Message::Accept {
                    id,
                    request_id: CONSENT,
                    local_key: SECOND,
                    listen_port: 48001,
                    cipher: None,
                },
                Duration::ZERO
            )
            .len(),
            2
        );
        assert!(f
            .map
            .peer_address_changed(2, "::ffff:198.51.100.2".parse().unwrap())
            .is_empty());
        assert!(f.map.peer_address_changed(9, moving_to).is_empty());
        let revoked = f.map.peer_address_changed(2, moving_to);
        assert_eq!(revoked.len(), 2);
        assert!(revoked
            .iter()
            .all(|(_, msg)| *msg == Message::Revoke { id }));
        assert!(f.map.peer_address_changed(2, moving_to).is_empty());
    }

    #[test]
    fn tunnel_addresses_cannot_be_substituted_for_physical_endpoints() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let reserved = ["10.76.0.1".parse().unwrap()];
        let policy = Policy {
            lan_pool: None,
            cipher: PeerCipher::Auto,
            profile: "test",
            reserved: &reserved,
            users: &f.users,
        };
        let proposal = Message::Propose {
            request_id: OFFER,
            addresses: f.pair,
            local_key: FIRST,
            listen_port: 45444,
            cipher: None,
        };
        for observed in [reserved[0], f.pair.local, f.pair.peer] {
            assert!(f
                .map
                .peer_message(policy, 1, observed, proposal.clone(), f.now)
                .is_empty());
            assert!(f.map.peer_exchanges.active.is_empty());
        }
    }

    #[test]
    fn neither_endpoint_can_rebind_an_existing_grant_to_a_new_request() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        let accept = Message::Accept {
            listen_port: 45444,
            cipher: None,
            id,
            request_id: CONSENT,
            local_key: SECOND,
        };
        assert_eq!(f.receive(2, accept.clone(), Duration::ZERO).len(), 2);

        let new_proposal = Message::Propose {
            listen_port: 45444,
            cipher: None,
            request_id: [0x81; 16],
            addresses: f.pair,
            local_key: FIRST,
        };
        assert!(f
            .receive(1, new_proposal.clone(), RETRY_INTERVAL)
            .is_empty());
        let changed_consent = Message::Accept {
            listen_port: 45444,
            cipher: None,
            id,
            request_id: [0x83; 16],
            local_key: SECOND,
        };
        assert!(f.receive(2, changed_consent, RETRY_INTERVAL).is_empty());
        let retried = f.receive(2, accept.clone(), RETRY_INTERVAL);
        assert!(matches!(
            retried.as_slice(),
            [
                (
                    _,
                    Message::Grant {
                        request_id: OFFER,
                        ..
                    }
                ),
                (
                    _,
                    Message::Grant {
                        request_id: CONSENT,
                        ..
                    }
                ),
            ]
        ));

        let later = Duration::from_secs(u64::from(peer::MAX_GRANT_SECONDS));
        let invited = f.receive(1, new_proposal.clone(), later);
        let [(_, Message::Invite { id: new_id, .. })] = invited.as_slice() else {
            panic!("new proposal should create a fresh invitation after expiry");
        };
        assert_ne!(*new_id, id);
        assert!(f.receive(2, accept.clone(), later).is_empty());
        let accepted = f.receive(
            2,
            Message::Accept {
                listen_port: 45444,
                cipher: None,
                id: *new_id,
                request_id: [0x83; 16],
                local_key: SECOND,
            },
            later,
        );
        assert!(matches!(accepted.as_slice(), [
            (_, Message::Grant { request_id: a, .. }),
            (_, Message::Grant { request_id: b, .. }),
        ] if a == &[0x81; 16] && b == &[0x83; 16]));
    }

    #[test]
    fn acceptance_rechecks_live_policy_for_both_sides_and_cannot_survive_reassignment() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        f.users.users[0].data_limit_gb = 1;
        assert!(f
            .receive(
                2,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                Duration::ZERO
            )
            .is_empty());
        f.users.users[0].data_limit_gb = 0;
        assert!(f
            .receive(
                2,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                Duration::ZERO
            )
            .is_empty());

        let id = f.invite();
        f.add(3, f.pair.peer);
        assert!(f.map.peer_exchanges.active.is_empty());
        assert!(f
            .receive(
                3,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                Duration::ZERO
            )
            .is_empty());

        f.users
            .users
            .last_mut()
            .unwrap()
            .allowed_networks
            .push("10.76.0.0/24".into());
        assert!(f.propose(1, Duration::ZERO).is_empty());
        f.users.users.last_mut().unwrap().allowed_networks.clear();
        let pending = f.propose(1, Duration::ZERO);
        let Message::Invite { id, .. } = pending[0].1 else {
            panic!("expected new proposal")
        };
        f.users
            .users
            .last_mut()
            .unwrap()
            .profiles
            .push("other".into());
        assert!(f
            .receive(
                3,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                Duration::ZERO
            )
            .is_empty());
    }

    #[test]
    fn lan_invitation_pacing_is_per_profile_and_does_not_spend_a_denied_sessions_budget() {
        let now = Instant::now();
        let mut profile = Exchanges::default();
        assert_eq!(profile.admit_proposal([1, 2], true, now), Ok(()));
        assert_eq!(
            profile.admit_proposal([3, 4], true, now),
            Err("lan_proposal_pacing")
        );
        assert!(!profile.recent_proposals.contains_key(&3));
        assert_eq!(profile.admit_proposal([3, 4], false, now), Ok(()));
        assert_eq!(
            Exchanges::default().admit_proposal([3, 4], true, now),
            Ok(())
        );
        assert_eq!(
            profile.admit_proposal([3, 4], true, now + LAN_INVITATION_INTERVAL),
            Ok(())
        );
    }

    #[test]
    fn peer_pending_offers_expire_and_new_offers_are_rate_limited() {
        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let id = f.invite();
        assert!(f.propose(1, Duration::from_millis(499)).is_empty());
        let replay = f.propose(1, RETRY_INTERVAL);
        assert!(matches!(replay[0].1, Message::Invite { id: repeated, .. } if repeated == id));
        for index in 1..=MAX_RECENT_HINTS {
            f.pair.peer = IpAddr::from([10, 76, 0, (index + 3) as u8]);
            f.add((index + 2) as u64, f.pair.peer);
            assert_eq!(
                f.propose(1, RETRY_INTERVAL).len(),
                usize::from(index < MAX_RECENT_HINTS)
            );
        }
        assert_eq!(f.map.peer_exchanges.active.len(), MAX_RECENT_HINTS);
        assert_eq!(f.propose(1, HINT_INTERVAL + RETRY_INTERVAL).len(), 1);
        assert_eq!(f.map.peer_exchanges.active.len(), MAX_RECENT_HINTS + 1);
        assert!(f
            .receive(
                2,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                INVITATION_LIFETIME + RETRY_INTERVAL
            )
            .is_empty());
        assert_eq!(f.propose(1, INVITATION_LIFETIME + RETRY_INTERVAL).len(), 1);
        assert_eq!(f.map.peer_exchanges.active.len(), 1);
    }

    #[test]
    fn lan_scope_checks_live_and_configured_conflicts_without_reusing_stale_ranges() {
        let mut map = empty_map();
        let first = "10.76.0.2".parse().unwrap();
        let second = "10.76.0.3".parse().unwrap();
        let host = |id, addr| {
            let mut s = session(id, addr);
            Arc::get_mut(&mut s).unwrap().peer_discovery = Some(Discovery {
                lan: true,
                lan_v2: true,
                ..Discovery::default()
            });
            s
        };
        let a = host(1, first);
        let b = host(2, second);
        map.insert(a.clone());
        map.insert(b.clone());
        let user = |session: &SessionShared, octet| UserEntry {
            username: session.username.clone(),
            enabled: true,
            client_subnets: (0..24)
                .map(|index| format!("172.{octet}.{index}.0/24"))
                .collect(),
            ..UserEntry::default()
        };
        let mut users = UsersDb {
            users: vec![user(&a, 21), user(&b, 22)],
            ..UsersDb::default()
        };
        use crate::server::ClientRoute;
        for (i, owner) in [&a, &b].into_iter().enumerate() {
            for net in &users.users[i].client_subnets {
                map.client_routes
                    .push(ClientRoute::parse(net, owner.client_ip, owner.clone()).unwrap());
            }
        }
        let scope = |map: &SessionMap, users: &UsersDb| {
            Policy {
                cipher: PeerCipher::Auto,
                lan_pool: Some("10.76.0.0/24".parse().unwrap()),
                profile: "test",
                reserved: &["172.21.15.1".parse().unwrap()],
                users,
            }
            .scope(map, &a, &b)
            .unwrap()
        };
        assert_eq!(scope(&map, &users).local.iter().count(), 23);
        users.users.push(UserEntry {
            username: "offline".into(),
            enabled: true,
            client_subnets: vec!["172.21.16.128/25".into(), "0.0.0.0/0".into()],
            ..UserEntry::default()
        });
        assert_eq!(scope(&map, &users).local.iter().count(), 22);
        users.users.last_mut().unwrap().enabled = false;
        assert_eq!(scope(&map, &users).local.iter().count(), 23);
        map.client_routes
            .push(ClientRoute::parse("172.22.18.39", a.client_ip, a.clone()).unwrap());
        let result = scope(&map, &users);
        assert_eq!(result.peer.iter().count(), 23);
        assert!(result.requires_v2());
        assert!(result
            .peer
            .iter()
            .all(|net| net != "172.22.18.0/24".parse::<Ipv4Net>().unwrap()));
    }

    #[test]
    fn host_lan_scope_requires_both_capabilities_and_a_live_owned_route() {
        use crate::server::ClientRoute;
        for (client_capable, gateway_capable, has_route) in [
            (true, true, true),
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ] {
            let mut map = empty_map();
            let endpoint = |id, last, lan, host_lan| {
                let mut session = session(id, IpAddr::from([10, 76, 0, last]));
                Arc::get_mut(&mut session).unwrap().peer_discovery = Some(Discovery {
                    lan,
                    lan_v2: lan,
                    host_lan,
                    ..Discovery::default()
                });
                session
            };
            let host = endpoint(1, 2, false, client_capable);
            let gateway = endpoint(2, 3, true, gateway_capable);
            map.insert(host.clone());
            map.insert(gateway.clone());
            let subnet = "192.168.10.0/24";
            if has_route {
                map.client_routes
                    .push(ClientRoute::parse(subnet, gateway.client_ip, gateway.clone()).unwrap());
            }
            let users = UsersDb {
                users: vec![
                    UserEntry {
                        username: host.username.clone(),
                        enabled: true,
                        ..Default::default()
                    },
                    UserEntry {
                        username: gateway.username.clone(),
                        enabled: true,
                        client_subnets: vec![subnet.into()],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };
            let policy = Policy {
                cipher: PeerCipher::Auto,
                lan_pool: Some("10.76.0.0/24".parse().unwrap()),
                profile: "test",
                reserved: &[],
                users: &users,
            };
            let outbound = policy.scope(&map, &host, &gateway);
            let inbound = policy.scope(&map, &gateway, &host);
            let granted = client_capable && gateway_capable && has_route;
            assert_eq!(outbound.is_some(), granted);
            assert_eq!(inbound.is_some(), granted);
            if let (Some(outbound), Some(inbound)) = (outbound, inbound) {
                assert!(outbound.local.is_empty() && inbound.peer.is_empty());
                assert_eq!(
                    outbound.peer.iter().collect::<Vec<_>>(),
                    [subnet.parse::<Ipv4Net>().unwrap()]
                );
                assert_eq!(outbound.peer, inbound.local);
            }
        }
    }

    #[test]
    fn peer_revoked_prefix_only_holds_a_conflicting_new_owner() {
        let now = Instant::now();
        let until = now + Duration::from_secs(30);
        let old: Ipv4Net = "192.168.10.0/24".parse().unwrap();
        let mut exchanges = Exchanges::default();
        exchanges.revoked_prefixes.insert((1, old), until);
        let scope = |net: &str| {
            let mut scope = LanScope {
                local: LanPrefixes::default(),
                peer: LanPrefixes::default(),
            };
            scope.local.insert(net.parse().unwrap()).unwrap();
            scope
                .peer
                .insert("192.168.40.0/24".parse().unwrap())
                .unwrap();
            scope
        };
        assert!(exchanges.allows_scope(&scope("192.168.30.0/24"), [3, 4], now));
        assert!(exchanges.allows_scope(&scope("192.168.10.0/24"), [1, 4], now));
        assert!(!exchanges.allows_scope(&scope("192.168.10.128/25"), [3, 4], now));
        assert!(exchanges.allows_scope(&scope("192.168.10.128/25"), [3, 4], until));
    }

    #[test]
    fn retiring_a_granted_session_queues_revocation_for_the_surviving_owner() {
        use crate::server::handler::StreamHandle;
        use tokio::sync::{mpsc, watch};

        let mut f = Fixture::new("10.76.0.2", "10.76.0.3");
        let first = f.map.get_by_address(f.pair.local).unwrap();
        let (writer, mut outgoing) = mpsc::channel(2);
        first.streams.lock().unwrap().push(StreamHandle {
            logical_slot_id: 0,
            ready: true,
            stream_id: 1,
            #[cfg(target_os = "linux")]
            tcp_sample: None,
            codec: Arc::new(std::sync::Mutex::new(crate::protocol::PacketCodec::new(
                [1; 32],
            ))),
            writer,
            terminal_management: mpsc::channel(1).0,
            kick_tx: mpsc::channel(1).0,
            retire_tx: watch::channel(false).0,
            shutdown_tx: watch::channel(false).0,
        });
        let id = f.invite();
        assert_eq!(
            f.receive(
                2,
                Message::Accept {
                    listen_port: 45444,
                    cipher: None,
                    id,
                    request_id: CONSENT,
                    local_key: SECOND
                },
                Duration::ZERO
            )
            .len(),
            2
        );
        f.map.remove(f.pair.peer);
        let queued = outgoing
            .try_recv()
            .expect("revocation sent to the surviving owner");
        let frame = control_v2::decode(&queued).unwrap();
        assert!(
            Message::decode(frame, Direction::ServerToClient).unwrap()
                == Some(Message::Revoke { id })
        );
        assert!(f.map.peer_exchanges.active.is_empty());
        assert!(outgoing.try_recv().is_err());

        // Simulate dropping the first frame and returning the writer's pooled buffer.
        drop(queued);
        // The first frame may never reach the survivor. Retry the same exchange and do not
        // wait for an ACK from the departed session or accept one in the survivor's place.
        let pending = f.map.peer_exchanges.policy_revokes.get_mut(&id).unwrap();
        assert!(!pending.acknowledge(2));
        assert_eq!(pending.retries, MAX_REVOKE_RETRIES);
        retry_revokes(&mut f.map, Instant::now());
        let retry = outgoing.try_recv().expect("lost revoke retried");
        let frame = control_v2::decode(&retry).unwrap();
        assert!(
            Message::decode(frame, Direction::ServerToClient).unwrap()
                == Some(Message::Revoke { id })
        );
        let pending = f.map.peer_exchanges.policy_revokes.get_mut(&id).unwrap();
        assert!(pending.acknowledge(1));
    }
}
