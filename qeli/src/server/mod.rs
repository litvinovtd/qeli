pub mod acl;
pub mod client_manager;
mod connection_log;
pub mod control;
mod control_socket;
pub mod dhcp;
pub mod dns;
mod network_lease;
pub mod share;
#[cfg(target_os = "linux")]
mod tcp_slot;
pub(crate) use crate::profile_tasks::{ProfileServices, ProfileTasks};
mod client_subnet_routes;
pub mod handler;
mod inter_profile;
pub(crate) mod live_profile;
pub mod metrics;
pub mod nat;
pub mod ndp_proxy;
pub mod notify;
#[cfg(feature = "experimental-peer-control")]
mod peer_control;
#[cfg(feature = "experimental-peer-control")]
mod peer_observation;
pub mod pool;
pub mod preflight;
pub(crate) mod profile_status;
pub mod reality;
pub(crate) mod reservations;
mod roaming_metrics;
mod session_drops;
pub(crate) mod statistics;
mod tun_dispatch;
mod tun_metrics;
mod tun_read;
pub mod udp_handler;
pub mod update;
pub mod usage;
pub mod web;

use crate::config::server::{ProfileConfig, ServerConfig};
use crate::config::users::UsersDb;
use crate::crypto::StaticKeypair;
use crate::server::handler::SessionShared;
use crate::server_supervisor::wait_for_shutdown as wait_for_profile_shutdown;
use crate::transport::tcp::{set_tcp_buffers, set_tcp_keepalive};
use crate::transport::TransportProtocol;
use crate::transport_core::buffer_pool::{BufferPool, PooledBuffer};
use crate::tun::iface::TunInterface;
use crate::tun::mac_from_ip;
use crate::tun::prepend_ethernet_header;
use crate::tun::server_tap_control_reply;
use crate::tun::strip_ethernet_header;
use crate::tun::DeviceType;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, RwLock};

const TAP_GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
/// Covers setup through successful bind of every profile listener. Once ready,
/// the serving generation is deliberately allowed to live indefinitely.
const PROFILE_SETUP_BUDGET: Duration = Duration::from_secs(120);

/// Re-export: the implementation moved to `crate::util` so the CLIENT can use it too.
///
/// `server` is behind `feature = "server"` and is absent from the router/client-only
/// build, which is why the client half of the tree carried 12 raw `.lock().unwrap()`
/// instead — the helper simply was not reachable from there. (Audit 2026-08-04.)
pub use crate::util::lock_or_recover;

/// Hard cap on the number of distinct source IPs tracked at once. A spoofed UDP
/// flood can present a unique forged source IP per packet; without a bound the
/// `attempts` map would grow one small entry per IP until the 300s cleanup
/// interval elapses. When the map exceeds this cap we run [`cleanup`] eagerly
/// (reclaiming any expired entries) and, if it is *still* over the cap (a live
/// flood of unique IPs all inside the window), clear the map entirely. Dropping
/// the table is safe: the entries are transient per-IP counters, and the real
/// pre-auth flood defenses (`MAX_PENDING_HANDSHAKES` + the pre-auth semaphore)
/// are unaffected. The cap is far above any plausible count of legitimate
/// distinct clients within the window.
const MAX_TRACKED_IPS: usize = 100_000;

/// Target memory budget for packets read from all TUN queues of one profile. The former
/// `raw.to_vec()` path allocated once per packet and let every 4096-slot queue retain its own
/// heap allocations. A shared pool bounds the aggregate instead and returns each allocation
/// when the async forwarder finishes with it. At least one slot per queue is retained, so an
/// explicitly extreme queue-count/read-buffer combination may raise the bound above 32 MiB.
const SERVER_TUN_READ_POOL_BYTES: usize = 32 * 1024 * 1024;
/// Independent client→TUN budget. Keeping the directions separate prevents a slow downlink
/// forwarder from consuming every allocation needed to drain authenticated uplink records.
const SERVER_TUN_WRITE_POOL_BYTES: usize = 32 * 1024 * 1024;
/// Bound the number of already-queued packets drained on one wakeup.
const SERVER_TUN_HANDOFF_BATCH: usize = 32;

fn server_tun_read_buffer_count(queue_count: usize, buffer_capacity: usize) -> usize {
    (SERVER_TUN_READ_POOL_BYTES / buffer_capacity.max(1))
        .max(queue_count)
        .max(1)
}

pub(crate) enum ServerTunPacket {
    Pooled(PooledBuffer),
    /// One authenticated, validated Recordizer frame. Keep the original
    /// allocation alive and expose only its payload at the TUN boundary.
    WholeRecord(PooledBuffer),
    /// IPv4 fragmentation is exceptional and inherently creates new packets. Keeping those
    /// owned here lets the common unfragmented path remain allocation-free.
    Fragment(Vec<u8>),
}

/// Internal exit-node defaults granted to one source session by its effective pushed
/// routes. Without this per-family authorization any authenticated client could manually
/// direct a default into qeli and consume an exit assigned to somebody else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExitAccess {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
}

impl ExitAccess {
    fn allows(self, destination: std::net::IpAddr) -> bool {
        match destination {
            std::net::IpAddr::V4(_) => self.ipv4,
            std::net::IpAddr::V6(_) => self.ipv6,
        }
    }
}

impl std::ops::Deref for ServerTunPacket {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Pooled(packet) => packet,
            Self::WholeRecord(packet) => &packet[crate::protocol::recordizer::WHOLE_HEADER_LEN..],
            Self::Fragment(packet) => packet,
        }
    }
}

struct ServerForwardPacket {
    packet: ServerTunPacket,
    /// Once the paired relay is chosen, keep this packet bound to both session owners
    /// across the bounded queue. VPN addresses can be reassigned before dequeue.
    relay: Option<ClientRelayHandoff>,
    inter_profile: Option<inter_profile::Handoff>,
}

#[derive(Clone, Copy)]
struct ClientRelayHandoff {
    source_session_id: u64,
    destination: ClientRelayDestination,
}

/// Kernel-routed traffic was already subject to the egress TUN MTU. A direct
/// inter-profile handoff skips that device, so the profile ceiling applies too.
fn inter_profile_mtu(reported: Option<u16>, profile_mtu: i32) -> Option<u16> {
    let ceiling = u16::try_from(profile_mtu).ok().filter(|mtu| *mtu != 0);
    match (reported, ceiling) {
        (Some(reported), Some(ceiling)) => Some(reported.min(ceiling)),
        (reported, ceiling) => reported.or(ceiling),
    }
}

fn mtu_error(packet: &[u8], gateway: std::net::IpAddr, mtu: u16) -> Option<Vec<u8>> {
    match gateway {
        std::net::IpAddr::V4(gateway) if crate::protocol::icmp::has_df(packet) => {
            crate::protocol::icmp::frag_needed(packet, gateway, mtu)
        }
        std::net::IpAddr::V6(gateway) => {
            crate::protocol::icmp::packet_too_big_v6(packet, gateway, u32::from(mtu))
        }
        _ => None,
    }
}

/// Return an inter-profile PTB on the authenticated source session, not via a
/// kernel route from the destination TUN. Never send it to a reassigned lease.
async fn reply_to_inter_profile_source(
    handoff: &inter_profile::Handoff,
    address: std::net::IpAddr,
    packet: &[u8],
    mtu: u16,
) {
    let Some(source) = handoff.source.upgrade() else {
        return;
    };
    let sessions = source.sessions.read().await;
    if !source.ready.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    let Some(session) = inter_profile::peer_at(&sessions, address)
        .filter(|session| session.session_id == handoff.source_id)
    else {
        return;
    };
    let Some(error) = source
        .tun_addresses
        .iter()
        .find(|gateway| gateway.is_ipv4() == address.is_ipv4())
        .and_then(|gateway| mtu_error(packet, *gateway, mtu))
    else {
        return;
    };
    let Some(writer) = session.pick_stream(|| crate::protocol::flow_hash(&error)) else {
        return;
    };
    let Some(mut queued) = session
        .wire_pool
        .try_acquire()
        .filter(|buf| buf.capacity() >= error.len())
    else {
        session.dropped.record(1);
        return;
    };
    queued.as_vec_mut().extend_from_slice(&error);
    session.queue_downlink(&writer, queued);
}

#[derive(Clone)]
enum TunIngressWriters {
    ByFlow {
        writers: Arc<[mpsc::Sender<ServerTunPacket>]>,
        width: usize,
    },
    ByLease(Arc<[mpsc::Sender<ServerTunPacket>]>),
}

impl TunIngressWriters {
    /// Assign logical bonded slots distinct lanes whenever queues permit.
    /// The width is fixed for the profile, even during JOIN, drain and recovery.
    /// For example, with 5 queues and 2 slots the lanes are {0,2,4} and {1,3}.
    fn flow_queue(hash: u64, queues: usize, width: usize) -> usize {
        if width == 1 || queues.is_multiple_of(width) {
            return (hash % queues as u64) as usize;
        }
        let slot = (hash % width as u64) as usize;
        if width >= queues {
            return slot % queues;
        }
        let lanes = (queues - 1 - slot) / width + 1;
        slot + width * ((hash / width as u64) % lanes as u64) as usize
    }

    fn for_packet(
        &self,
        primary: IpAddr,
        flow: impl FnOnce() -> u64,
    ) -> &mpsc::Sender<ServerTunPacket> {
        match self {
            Self::ByFlow { writers, width } => {
                if writers.len() == 1 {
                    return &writers[0];
                }
                &writers[Self::flow_queue(flow(), writers.len(), *width)]
            }
            Self::ByLease(writers) => {
                // Lease pools normally allocate successive addresses. The primary lease
                // keeps UDP packets on the same writer across roaming and delegated routes,
                // while unrelated sessions on the same reuseport worker can use other queues.
                let slot = match primary {
                    IpAddr::V4(address) => u64::from(u32::from(address)),
                    IpAddr::V6(address) => u128::from(address) as u64,
                };
                &writers[(slot % writers.len() as u64) as usize]
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct TunIngress {
    writers: TunIngressWriters,
    /// Direct client-to-client path into the same downlink forwarder that normally drains
    /// this TUN queue.  A default `client_subnet` (the exit-node case) must never be
    /// installed as the Linux host's default route: doing so would recursively capture the
    /// server's own WAN/control traffic.  Authenticated inner packets can instead enter the
    /// regular lookup/MTU/encryption pipeline here without touching the host routing table.
    forwarder: mpsc::Sender<ServerForwardPacket>,
    pub(crate) pool: BufferPool,
    profile_policy: Arc<inter_profile::Policy>,
    cross_source: std::sync::Weak<ProfileRuntime>,
    external_ipv6_off: bool,
}

impl TunIngress {
    /// Deliver one already-authenticated client packet either to another qeli session or
    /// to the host TUN.  Direct delivery is used only when client-to-client routing is
    /// enabled and the longest-prefix destination belongs to a *different* session.
    /// Skipping self-delivery is essential for an exit client: its own internet-bound
    /// packet also matches its `0.0.0.0/0`/`::/0` iroute and must reach the physical WAN,
    /// not bounce back into the same tunnel.
    async fn send_client_packet(
        &self,
        profile: &ProfileRuntime,
        source_session_id: u64,
        exit_access: ExitAccess,
        packet: acl::CheckedPacket,
    ) -> Result<TunIngressDelivery, mpsc::error::SendError<ServerTunPacket>> {
        let (packet, meta) = packet.into_parts();
        let (packet_source, packet_destination) = (meta.source, meta.destination);
        if self
            .profile_policy
            .owns_foreign_pool_address(&profile.name, packet_source)
        {
            return Ok(TunIngressDelivery::PolicyDrop);
        }
        if let Some(foreign) = self
            .profile_policy
            .foreign(&profile.name, packet_destination)
            .await
        {
            // Never make the kernel decide inter-profile authorization. The only
            // exception path carries the exact lease owners into the target queue.
            if let inter_profile::Foreign::Peer(target, recipient) = foreign {
                if inter_profile::allows_family(profile, packet_destination)
                    && inter_profile::allows_family(&target, packet_destination)
                {
                    let source = {
                        let sessions = profile.sessions.read().await;
                        inter_profile::peer_at(&sessions, packet_source)
                            .filter(|s| s.session_id == source_session_id)
                            .cloned()
                    };
                    if let Some(source) = source {
                        if self.profile_policy.allows(
                            (&profile.name, &source.username, &source.usage_key),
                            (&target.name, &recipient.username, &recipient.usage_key),
                        ) {
                            if let Some(sender) = target
                                .cross_forward
                                .get()
                                .and_then(|queues| {
                                    queues.get((source_session_id as usize) % queues.len())
                                })
                                .and_then(mpsc::WeakSender::upgrade)
                            {
                                return sender
                                    .send(ServerForwardPacket {
                                        packet,
                                        relay: None,
                                        inter_profile: Some(inter_profile::Handoff {
                                            source: self.cross_source.clone(),
                                            source_id: source_session_id,
                                            target_id: recipient.session_id,
                                        }),
                                    })
                                    .await
                                    .map(|()| TunIngressDelivery::Forwarded)
                                    .map_err(|error| mpsc::error::SendError(error.0.packet));
                            }
                        }
                    }
                }
            }
            return Ok(TunIngressDelivery::PolicyDrop);
        }
        let (relay_destination, source_lease) = {
            let sessions = profile.sessions.read().await;
            // SrcGuard describes configured permissions, not live route ownership. A
            // conflicting iroute can be skipped during admission, and a broader prefix
            // or exit default must not impersonate an exact lease or narrower iroute.
            // Recheck here after pacing/queueing, on every TCP/UDP ingress path.
            if profile.tun_addresses.contains(&packet_source) {
                return Ok(TunIngressDelivery::PolicyDrop);
            }
            let Some(owner) = sessions.source_owner(source_session_id, packet_source) else {
                return Ok(TunIngressDelivery::PolicyDrop);
            };
            let destination = if profile.config.routing.client_to_client {
                let destination = sessions.client_relay_destination(
                    source_session_id,
                    packet_source,
                    exit_access,
                    packet_destination,
                    &profile.tun_addresses,
                );
                #[cfg(feature = "experimental-peer-control")]
                if destination.is_some()
                    && profile
                        .peer_direct_enabled
                        .load(std::sync::atomic::Ordering::Acquire)
                {
                    peer_control::hint(
                        profile,
                        &sessions,
                        source_session_id,
                        packet_source,
                        packet_destination,
                    );
                }
                destination
            } else {
                None
            };
            // The managed IPv6 off policy normally uses a FORWARD drop. External
            // ownership cannot add that rule, so only profile-local IPv6 is admitted.
            if self.external_ipv6_off
                && packet_destination.is_ipv6()
                && destination.is_none()
                && !profile.tun_addresses.contains(&packet_destination)
                && inter_profile::peer_at(&sessions, packet_destination).is_none()
            {
                return Ok(TunIngressDelivery::PolicyDrop);
            }
            (destination, owner.client_ip)
        };
        if let Some(destination) = relay_destination {
            self.forwarder
                .send(ServerForwardPacket {
                    packet,
                    relay: Some(ClientRelayHandoff {
                        source_session_id,
                        destination,
                    }),
                    inter_profile: None,
                })
                .await
                .map(|()| TunIngressDelivery::Forwarded)
                .map_err(|error| mpsc::error::SendError(error.0.packet))
        } else {
            let writer = self.writers.for_packet(source_lease, || {
                crate::protocol::flow_hash_parsed(&packet, &meta)
            });
            match writer.try_send(packet) {
                Ok(()) => Ok(TunIngressDelivery::TunQueued { full: false }),
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    writer.send(packet).await?;
                    Ok(TunIngressDelivery::TunQueued { full: true })
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    Err(mpsc::error::SendError(packet))
                }
            }
        }
    }
}

pub(crate) enum TunIngressDelivery {
    TunQueued { full: bool },
    Forwarded,
    PolicyDrop,
}

pub struct RateLimiter {
    attempts: HashMap<IpAddr, VecDeque<Instant>>,
    max_attempts: usize,
    window: Duration,
    last_cleanup: Instant,
    cleanup_interval: Duration,
}

impl RateLimiter {
    pub fn new(max_attempts: usize, window_secs: u64) -> Self {
        RateLimiter {
            attempts: HashMap::new(),
            max_attempts,
            window: Duration::from_secs(window_secs),
            last_cleanup: Instant::now(),
            cleanup_interval: Duration::from_secs(300),
        }
    }

    pub fn check_and_record(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if now.duration_since(self.last_cleanup) > self.cleanup_interval
            || self.attempts.len() > MAX_TRACKED_IPS
        {
            self.cleanup();
            // A live spoofed flood can present unique forged source IPs faster
            // than the window expires them, so cleanup alone may not shrink the
            // map. If it is still over the cap, drop the table wholesale to keep
            // memory bounded — these are transient per-IP counters and the real
            // flood defenses live elsewhere (see MAX_TRACKED_IPS).
            if self.attempts.len() > MAX_TRACKED_IPS {
                self.attempts.clear();
            }
            self.last_cleanup = now;
        }
        let window = self.window;
        let entry = self.attempts.entry(ip.to_canonical()).or_default();
        while entry
            .front()
            .map(|t| now.duration_since(*t) > window)
            .unwrap_or(false)
        {
            entry.pop_front();
        }
        if entry.len() >= self.max_attempts {
            return false;
        }
        entry.push_back(now);
        true
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let window = self.window;
        self.attempts.retain(|_, timestamps| {
            timestamps.retain(|t| now.duration_since(*t) <= window);
            !timestamps.is_empty()
        });
    }
}

/// Anti-replay guard for REALITY `session_id` tokens.
///
/// A censor can capture a genuine ClientHello off the wire and replay it verbatim
/// while the embedded timestamp is still inside the acceptance window. Without a
/// memory of what we have already accepted, the replay re-authenticates and the
/// server unmasks itself: it terminates TLS (serving a ServerHello that does not
/// match `dest`) where a real host would simply relay the target. This guard
/// remembers every accepted token for a TTL and reports a second sighting as a
/// replay, so the caller bridges it to `dest` like any unauthenticated peer.
///
/// Honest clients never trigger a false positive: each connection seals a fresh
/// X25519 ephemeral into the token, so two genuine ClientHellos differ even with
/// the same short_id in the same second. Only a byte-for-byte replay repeats one.
///
/// The TTL is twice the acceptance window (`reality::REALITY_WINDOW_SECS`): a
/// token stays timestamp-valid for up to ±window around its embedded time — a
/// 2×window span — so 2×window retention guarantees we never forget a token that
/// could still be accepted. Expired entries are evicted FIFO on every call, so
/// memory is bounded by the number of distinct tokens accepted within the window.
pub struct ReplayGuard {
    seen: HashSet<[u8; 32]>,
    fifo: VecDeque<(Instant, [u8; 32])>,
    ttl: Duration,
}

impl ReplayGuard {
    pub fn new(ttl: Duration) -> Self {
        ReplayGuard {
            seen: HashSet::new(),
            fifo: VecDeque::new(),
            ttl,
        }
    }

    /// Record `sid` and report whether it is fresh: `true` the first time a token
    /// is seen within the TTL, `false` on replay.
    pub fn observe(&mut self, sid: &[u8; 32]) -> bool {
        self.observe_at(sid, Instant::now())
    }

    /// `observe` with an explicit clock, for deterministic tests.
    fn observe_at(&mut self, sid: &[u8; 32], now: Instant) -> bool {
        // Evict everything older than the window (oldest at the front).
        while let Some(&(t, id)) = self.fifo.front() {
            if now.saturating_duration_since(t) < self.ttl {
                break;
            }
            self.fifo.pop_front();
            self.seen.remove(&id);
        }
        if !self.seen.insert(*sid) {
            return false; // already accepted within the window → replay
        }
        self.fifo.push_back((now, *sid));
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

pub struct SessionMap {
    #[cfg(feature = "experimental-peer-control")]
    peer_exchanges: peer_control::Exchanges,
    /// Tunnel IP → session. With multipath a session aggregates several bonded
    /// connections (streams) behind this one IP.
    /// Primary tunnel address -> session. A dual-stack session is present exactly once
    /// here, so limits and control-plane enumeration never double-count it.
    pub by_ip: HashMap<std::net::IpAddr, Arc<SessionShared>>,
    /// Every assigned tunnel address -> session. Dual-stack sessions have two entries.
    pub by_address: HashMap<std::net::IpAddr, Arc<SessionShared>>,
    /// Join token → tunnel IP, for attaching secondary bonded streams.
    pub by_token: HashMap<[u8; crate::server::handler::JOIN_TOKEN_LEN], std::net::IpAddr>,
    #[cfg(feature = "experimental-roaming")]
    by_id: HashMap<u64, std::net::IpAddr>,
    /// Subnets/addresses behind clients (OpenVPN `iroute`): inbound traffic whose
    /// destination is NOT a pool IP is longest-prefix-matched here, so the server can
    /// route to a client's extra address / LAN, not only its assigned tunnel IP.
    /// Registered at auth from the user's `client_subnets`, removed when the session
    /// ends. Consulted ONLY after a `by_ip` miss (#13).
    pub client_routes: Vec<ClientRoute>,
    inter_profile_routes: Option<inter_profile::ProfileRoutes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientRelayDestination {
    /// Two exact VPN leases, each held by a current session in this profile.
    LeasePeer { session_id: u64 },
    /// A client subnet or an authorized exit route participates in forwarding.
    RoutedPeer { session_id: u64 },
}

impl ClientRelayDestination {
    fn session_id(self) -> u64 {
        match self {
            Self::LeasePeer { session_id } | Self::RoutedPeer { session_id } => session_id,
        }
    }
}

/// One inbound route to a client's session (see [`SessionMap::client_routes`]).
pub struct ClientRoute {
    /// Network address, host bits already zeroed (matches [`route_masked`]).
    net: RouteNetwork,
    /// Prefix length 0..=32 for IPv4 or 0..=128 for IPv6.
    prefix: u8,
    /// Canonical network CIDR — for the kernel `ip route` add/del and log lines.
    pub cidr: String,
    /// The owning session's pool IP, so all its routes drop together on disconnect.
    pub client_ip: std::net::IpAddr,
    /// The session this subnet is routed into.
    pub session: Arc<SessionShared>,
}

/// Mask `ip` to `prefix` bits (host bits zeroed). `prefix == 0` → 0 (avoids the
/// shift-by-32 UB `!0u32 << 32`).
fn route_masked_v4(ip: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u32 << (32 - prefix))
    }
}

fn route_masked_v6(ip: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u128 << (128 - prefix))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteNetwork {
    V4(u32),
    V6(u128),
}

impl ClientRoute {
    fn network(cidr: &str) -> Option<ipnet::IpNet> {
        let s = cidr.trim();
        let (addr, explicit_prefix) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        let ip: std::net::IpAddr = addr.parse().ok()?;
        let prefix = explicit_prefix.unwrap_or(if ip.is_ipv4() { 32 } else { 128 });
        Some(ipnet::IpNet::new(ip, prefix).ok()?.trunc())
    }

    /// Parse `"10.20.0.0/24"` or a bare `"192.168.5.7"` (= /32) into a route for
    /// `session`. Returns `None` on a malformed CIDR or an out-of-family prefix.
    pub fn parse(
        cidr: &str,
        client_ip: std::net::IpAddr,
        session: Arc<SessionShared>,
    ) -> Option<ClientRoute> {
        let network = Self::network(cidr)?;
        let net = match network.addr() {
            std::net::IpAddr::V4(ip) => RouteNetwork::V4(u32::from(ip)),
            std::net::IpAddr::V6(ip) => RouteNetwork::V6(u128::from(ip)),
        };
        Some(ClientRoute {
            net,
            prefix: network.prefix_len(),
            // Kernel route commands require a canonical network prefix on several iproute2
            // versions. Keeping host bits here also let two spellings of one subnet evade
            // the first-owner conflict check.
            cidr: network.to_string(),
            client_ip,
            session,
        })
    }

    /// Prefix length (0..=32 for IPv4, 0..=128 for IPv6); zero is an internal-only
    /// exit-node default and is never installed into the host routing table.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// True if `ip` falls inside this route's network.
    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        match (self.net, ip) {
            (RouteNetwork::V4(net), std::net::IpAddr::V4(ip)) => {
                route_masked_v4(u32::from(ip), self.prefix) == net
            }
            (RouteNetwork::V6(net), std::net::IpAddr::V6(ip)) => {
                route_masked_v6(u128::from(ip), self.prefix) == net
            }
            _ => false,
        }
    }

    pub fn same_network(&self, other: &Self) -> bool {
        self.net == other.net && self.prefix == other.prefix
    }
}

impl SessionMap {
    /// Insert one logical session and all of its family aliases.
    pub fn insert(&mut self, session: Arc<SessionShared>) -> Option<Arc<SessionShared>> {
        let primary = session.client_ip;
        let previous = self.remove(primary);
        self.by_ip.insert(primary, session.clone());
        for address in session.assigned_addresses() {
            self.by_address.insert(address, session.clone());
        }
        self.by_token.insert(session.token, primary);
        #[cfg(feature = "experimental-roaming")]
        self.by_id.insert(session.session_id, primary);
        previous
    }

    /// Remove one logical session and every address alias that still belongs to it.
    pub fn remove(&mut self, primary: std::net::IpAddr) -> Option<Arc<SessionShared>> {
        let session = self.by_ip.remove(&primary)?;
        self.by_token.remove(&session.token);
        #[cfg(feature = "experimental-roaming")]
        if self.by_id.get(&session.session_id) == Some(&primary) {
            self.by_id.remove(&session.session_id);
        }
        for address in session.assigned_addresses() {
            if self
                .by_address
                .get(&address)
                .is_some_and(|current| current.session_id == session.session_id)
            {
                self.by_address.remove(&address);
            }
        }
        #[cfg(feature = "experimental-peer-control")]
        peer_control::retire(self, session.session_id);
        Some(session)
    }

    #[cfg(feature = "experimental-roaming")]
    fn get_by_session_id(&self, id: u64) -> Option<&Arc<SessionShared>> {
        self.by_id
            .get(&id)
            .and_then(|address| self.by_ip.get(address))
            .filter(|session| session.session_id == id)
    }

    pub fn get_by_address(&self, address: std::net::IpAddr) -> Option<&Arc<SessionShared>> {
        self.by_address.get(&address)
    }

    /// Longest-prefix-match `dest` against the registered client routes. Linear scan
    /// (the route set is a handful per profile). Returns the owning session.
    pub fn route_lookup(&self, dest: std::net::IpAddr) -> Option<&Arc<SessionShared>> {
        self.route_match(dest).map(|route| &route.session)
    }

    /// Longest-prefix match including route metadata. The direct ingress path uses the
    /// prefix to distinguish an ordinary client LAN from an authorization-gated `/0` exit.
    fn route_match(&self, dest: std::net::IpAddr) -> Option<&ClientRoute> {
        self.client_routes
            .iter()
            .filter(|route| route.contains(dest))
            .max_by_key(|r| r.prefix)
    }

    /// Resolve which client genuinely owns a packet SOURCE for isolation checks.
    ///
    /// A default iroute denotes an internet *next hop* (exit node), not ownership of every
    /// address on the internet.  Treating `/0` as source ownership makes an ordinary reply
    /// from (say) 8.8.8.8 look client-originated and `client_to_client = false` drops it.
    /// Non-default site-to-site iroutes remain source ownership and are still isolated.
    pub fn source_route_lookup(&self, source: std::net::IpAddr) -> Option<&Arc<SessionShared>> {
        self.client_routes
            .iter()
            .filter(|route| route.prefix > 0 && route.contains(source))
            .max_by_key(|route| route.prefix)
            .map(|route| &route.session)
    }

    /// Classify a packet whose source has already passed `source_owned_by`.
    /// The relay distinguishes exact leases from routed subnets and exit traffic.
    fn client_relay_destination(
        &self,
        source_session_id: u64,
        source: std::net::IpAddr,
        exit_access: ExitAccess,
        destination: std::net::IpAddr,
        server_addresses: &[std::net::IpAddr],
    ) -> Option<ClientRelayDestination> {
        if server_addresses.contains(&destination) {
            return None;
        }
        if let Some(owner) = self.get_by_address(destination) {
            if owner.session_id == source_session_id || !self.is_current_owner(owner) {
                return None;
            }
            return Some(match self.get_by_address(source) {
                Some(sender) if sender.session_id == source_session_id => {
                    ClientRelayDestination::LeasePeer {
                        session_id: owner.session_id,
                    }
                }
                _ => ClientRelayDestination::RoutedPeer {
                    session_id: owner.session_id,
                },
            });
        }
        let route = self.route_match(destination)?;
        (route.session.session_id != source_session_id
            && self.is_current_owner(&route.session)
            && (route.prefix != 0 || exit_access.allows(destination)))
        .then_some(ClientRelayDestination::RoutedPeer {
            session_id: route.session.session_id,
        })
    }

    fn is_current_owner(&self, owner: &SessionShared) -> bool {
        !owner.is_revoked()
            && !owner.closing.load(std::sync::atomic::Ordering::Acquire)
            && self
                .by_ip
                .get(&owner.client_ip)
                .is_some_and(|current| current.session_id == owner.session_id)
    }

    fn relay_handoff_is_current(
        &self,
        relay: ClientRelayHandoff,
        source: std::net::IpAddr,
        receiver: &SessionShared,
    ) -> bool {
        relay.destination.session_id() == receiver.session_id
            && self.is_current_owner(receiver)
            && self.source_owned_by(relay.source_session_id, source)
    }

    /// Authoritative source ownership after the configured SrcGuard has passed.
    /// Exact leases take precedence over longest-prefix iroutes, including /0. A default
    /// permits an exit node's external reply sources, but never another client's address.
    /// A refused/unregistered iroute does not grant source ownership, and a removed,
    /// superseded or closing session cannot inject a paced/queued tail through an old Arc.
    fn source_owned_by(&self, session_id: u64, source: std::net::IpAddr) -> bool {
        self.source_owner(session_id, source).is_some()
    }

    fn source_owner(&self, session_id: u64, source: IpAddr) -> Option<&Arc<SessionShared>> {
        self.get_by_address(source)
            .or_else(|| self.route_lookup(source))
            .filter(|owner| owner.session_id == session_id && self.is_current_owner(owner))
    }

    /// Whether an active session owns an IPv6 address for upstream NDP proxying.
    ///
    /// Exact tunnel leases win absolutely: a stale/revoked exact owner must not fall through
    /// to a broader client route owned by somebody else. Delegated prefixes reuse the existing
    /// `client_subnet`/iroute registry, skip `/0` exit routes, and use the same longest-prefix
    /// ownership rule as the data plane.
    #[cfg(test)]
    pub(crate) fn owns_ipv6_neighbor_target(&self, target: std::net::Ipv6Addr) -> bool {
        self.ipv6_neighbor_owner(target).is_some()
    }

    pub(crate) fn ipv6_neighbor_owner(&self, target: std::net::Ipv6Addr) -> Option<u64> {
        use std::sync::atomic::Ordering;

        let active = |session: &SessionShared| {
            session.ndp_ready.load(Ordering::Acquire)
                && !session.revoked.load(Ordering::Acquire)
                && !session.closing.load(Ordering::Acquire)
                && self
                    .by_ip
                    .get(&session.client_ip)
                    .is_some_and(|current| current.session_id == session.session_id)
        };
        let address = std::net::IpAddr::V6(target);
        if let Some(session) = self.by_address.get(&address) {
            return active(session).then_some(session.session_id);
        }
        self.client_routes
            .iter()
            .filter(|route| {
                route.prefix > 0
                    && matches!(route.net, RouteNetwork::V6(_))
                    && route.contains(address)
            })
            .max_by_key(|route| route.prefix)
            .filter(|route| active(&route.session))
            .map(|route| route.session.session_id)
    }

    fn register_client_route(&mut self, route: ClientRoute) {
        if let Some(index) = self.inter_profile_routes.as_mut() {
            index.insert(route.cidr.parse().expect("canonical client route"));
        }
        self.client_routes.push(route);
    }

    /// Remove and return the CIDRs of a client's kernel-programmed inbound iroutes (#13)
    /// when its
    /// session leaves `by_ip`. EVERY eviction path must call this — then tear down the
    /// kernel routes after the sessions lock is released but, for authoritative teardown,
    /// before the profile admission guard is dropped — so a dead `ClientRoute` (holding an
    /// `Arc` to a kicked session) never lingers: otherwise it wins `route_lookup` and
    /// blackholes the subnet, and a same-IP reconnect stacks a duplicate each time.
    /// Empty when the client had no iroutes.
    pub fn take_client_routes(&mut self, client_ip: std::net::IpAddr) -> Vec<String> {
        let cidrs: Vec<String> = self
            .client_routes
            .iter()
            // `/0` exists only in qeli's internal exit-node lookup. Returning it to the
            // generic teardown would execute `ip route del default` and remove the host's
            // physical WAN route precisely when an exit client disconnected.
            .filter(|r| r.client_ip == client_ip && r.prefix > 0)
            .map(|r| r.cidr.clone())
            .collect();
        if let Some(index) = self.inter_profile_routes.as_mut() {
            for cidr in &cidrs {
                index.remove(cidr.parse().expect("canonical client route"));
            }
        }
        self.client_routes.retain(|r| r.client_ip != client_ip);
        cidrs
    }
}

#[cfg(test)]
mod client_route_tests {
    use super::{ClientRelayDestination, ClientRelayHandoff, ClientRoute, ExitAccess, SessionMap};
    use crate::server::handler::{DirectionalRateBuckets, SessionShared, JOIN_TOKEN_LEN};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::sync::{Arc, Mutex};

    pub(super) fn session(id: u64, address: std::net::IpAddr) -> Arc<SessionShared> {
        let (client_ipv4, client_ipv6) = match address {
            std::net::IpAddr::V4(address) => (Some(address), None),
            std::net::IpAddr::V6(address) => (None, Some(address)),
        };
        Arc::new(SessionShared {
            ndp_ready: std::sync::atomic::AtomicBool::new(true),
            #[cfg(feature = "experimental-peer-control")]
            peer_authorization: false,
            #[cfg(feature = "experimental-peer-control")]
            peer_discovery: None,
            session_id: id,
            username: format!("test-{id}"),
            usage_key: format!("test-{id}"),
            device_key: format!("device-{id}"),
            client_ip: address,
            client_ipv4,
            client_ipv6,
            peer: "127.0.0.1:1".parse().unwrap(),
            token: [0; JOIN_TOKEN_LEN],
            max_streams: 1,
            wire_pool: crate::transport_core::buffer_pool::BufferPool::new(1, 256).unwrap(),
            streams: Mutex::new(Vec::new()),
            #[cfg(feature = "experimental-roaming")]
            tcp_roaming: None,
            #[cfg(feature = "experimental-roaming")]
            tcp_control_v2: false,
            #[cfg(feature = "experimental-roaming")]
            management_v1: false,
            #[cfg(feature = "experimental-roaming")]
            management_datagram: false,
            #[cfg(feature = "experimental-roaming")]
            management_acks: Mutex::new(HashMap::new()),
            connected_at: std::time::Instant::now(),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            dropped: Default::default(),
            bandwidth_limit_mbps: Arc::new(AtomicU32::new(0)),
            rates: DirectionalRateBuckets::new(),
            cover_budget: crate::protocol::Shaper::shared_budget(
                &crate::protocol::ShapingConfig::default(),
                std::time::Instant::now(),
            ),
            recordizer: None,
            dst_acl: crate::server::acl::DstAcl::compile(&[], "test"),
            src_guard: crate::server::acl::SrcGuard::new_dual(&[address], &[], "test"),
            exit_access: super::ExitAccess::default(),
            path_mtu: Arc::new(AtomicU32::new(0)),
            revoked: Arc::new(AtomicBool::new(false)),
            closing: Arc::new(AtomicBool::new(false)),
            client_info: Arc::new(Mutex::new(None)),
        })
    }

    pub(super) fn empty_map() -> SessionMap {
        SessionMap {
            #[cfg(feature = "experimental-peer-control")]
            peer_exchanges: Default::default(),
            by_ip: HashMap::new(),
            by_address: HashMap::new(),
            by_token: HashMap::new(),
            #[cfg(feature = "experimental-roaming")]
            by_id: HashMap::new(),
            client_routes: Vec::new(),
            inter_profile_routes: None,
        }
    }

    #[cfg(feature = "experimental-roaming")]
    #[test]
    fn indexed_session_id_tracks_reconnect_and_removal() {
        let mut map = empty_map();
        let address = "10.0.0.2".parse().unwrap();
        map.insert(session(1, address));
        assert_eq!(map.get_by_session_id(1).unwrap().session_id, 1);
        map.insert(session(2, address));
        assert!(map.get_by_session_id(1).is_none());
        assert_eq!(map.get_by_session_id(2).unwrap().session_id, 2);
        map.remove(address);
        assert!(map.get_by_session_id(2).is_none());
    }

    #[test]
    fn exit_default_is_a_destination_next_hop_not_global_source_ownership() {
        let exit = session(1, "10.9.0.2".parse().unwrap());
        let mut sessions = empty_map();
        sessions
            .client_routes
            .push(ClientRoute::parse("0.0.0.0/0", exit.client_ip, exit.clone()).unwrap());

        assert_eq!(
            sessions
                .route_lookup("8.8.8.8".parse().unwrap())
                .map(|session| session.session_id),
            Some(1)
        );
        assert!(sessions
            .source_route_lookup("8.8.8.8".parse().unwrap())
            .is_none());
    }

    #[test]
    fn default_teardown_never_returns_a_host_route_command() {
        let exit = session(1, "fd71:e1::2".parse().unwrap());
        let mut sessions = empty_map();
        sessions
            .client_routes
            .push(ClientRoute::parse("::/0", exit.client_ip, exit.clone()).unwrap());
        sessions
            .client_routes
            .push(ClientRoute::parse("2001:db8:50::9/64", exit.client_ip, exit.clone()).unwrap());

        assert_eq!(
            sessions.take_client_routes(exit.client_ip),
            vec!["2001:db8:50::/64"]
        );
        assert!(sessions.client_routes.is_empty());
    }

    #[test]
    fn source_ownership_uses_exact_leases_then_longest_prefix_in_both_families() {
        for (lease, broad, narrow, inside, outside) in [
            (
                "10.76.0.2",
                "198.18.16.0/24",
                "198.18.16.128/25",
                "198.18.16.130",
                "198.18.16.9",
            ),
            (
                "fd76::2",
                "fd76:16::/64",
                "fd76:16::8000/113",
                "fd76:16::8009",
                "fd76:16::9",
            ),
        ] {
            let broad_owner = session(1, lease.parse().unwrap());
            let exact_address = inside.parse().unwrap();
            let narrow_owner = session(2, exact_address);
            let mut map = empty_map();
            map.insert(broad_owner.clone());
            map.insert(narrow_owner.clone());
            map.client_routes.push(
                ClientRoute::parse(broad, broad_owner.client_ip, broad_owner.clone()).unwrap(),
            );
            map.client_routes.push(
                ClientRoute::parse(narrow, narrow_owner.client_ip, narrow_owner.clone()).unwrap(),
            );
            assert!(map.source_owned_by(1, outside.parse().unwrap()));
            assert!(!map.source_owned_by(2, outside.parse().unwrap()));
            assert!(!map.source_owned_by(1, exact_address));
            assert!(map.source_owned_by(2, exact_address));
            // Even an exact lease inside a delegated prefix wins over that iroute.
            map.client_routes
                .retain(|route| route.session.session_id != 2);
            assert!(!map.source_owned_by(1, exact_address));
            map.remove(exact_address);
            assert!(map.source_owned_by(1, exact_address));
        }
    }

    #[test]
    fn source_ownership_never_grants_a_refused_route_or_stale_session() {
        use std::sync::atomic::Ordering;
        let first = session(1, "10.76.0.2".parse().unwrap());
        let second = session(2, "10.76.0.3".parse().unwrap());
        let source = "198.18.16.9".parse().unwrap();
        let mut map = empty_map();
        map.insert(first.clone());
        map.insert(second.clone());
        map.client_routes
            .push(ClientRoute::parse("198.18.16.0/24", first.client_ip, first.clone()).unwrap());
        assert!(map.source_owned_by(1, source));
        assert!(!map.source_owned_by(2, source));
        first.closing.store(true, Ordering::Release);
        assert!(!map.source_owned_by(1, source));
        first.closing.store(false, Ordering::Release);
        first.revoked.store(true, Ordering::Release);
        assert!(!map.source_owned_by(1, source));
        first.revoked.store(false, Ordering::Release);
        map.remove(first.client_ip);
        assert!(
            !map.source_owned_by(1, source),
            "an orphan route Arc is not authoritative"
        );
        map.take_client_routes(first.client_ip);
        assert!(
            !map.source_owned_by(2, source),
            "a skipped route must be claimed by a fresh admission"
        );
        let replacement = session(3, second.client_ip);
        map.insert(replacement);
        assert!(!map.source_owned_by(2, second.client_ip));
        assert!(map.source_owned_by(3, second.client_ip));
    }

    #[test]
    fn client_relay_classifies_exact_leases_and_other_routes_in_both_families() {
        use std::sync::atomic::Ordering;

        for (first, second, lan, lan_host, initiating_lan, initiating_host) in [
            (
                "10.76.0.2",
                "10.76.0.3",
                "10.76.0.0/24",
                "10.76.0.8",
                "192.0.2.0/24",
                "192.0.2.7",
            ),
            (
                "fd76::2",
                "fd76::3",
                "fd76::/64",
                "fd76::8",
                "fd77::/64",
                "fd77::7",
            ),
        ] {
            let first = session(1, first.parse().unwrap());
            let second = session(2, second.parse().unwrap());
            let mut map = empty_map();
            map.insert(first.clone());
            map.insert(second.clone());
            map.client_routes
                .push(ClientRoute::parse(lan, second.client_ip, second.clone()).unwrap());
            map.client_routes
                .push(ClientRoute::parse(initiating_lan, first.client_ip, first.clone()).unwrap());

            let classify = |map: &SessionMap, source, destination| {
                assert!(map.source_owned_by(first.session_id, source));
                map.client_relay_destination(
                    first.session_id,
                    source,
                    ExitAccess::default(),
                    destination,
                    &[],
                )
            };

            assert_eq!(
                classify(&map, first.client_ip, second.client_ip),
                Some(ClientRelayDestination::LeasePeer { session_id: 2 })
            );
            assert_eq!(
                classify(&map, first.client_ip, lan_host.parse().unwrap()),
                Some(ClientRelayDestination::RoutedPeer { session_id: 2 })
            );
            assert_eq!(
                classify(&map, initiating_host.parse().unwrap(), second.client_ip),
                Some(ClientRelayDestination::RoutedPeer { session_id: 2 })
            );
            assert_eq!(classify(&map, first.client_ip, first.client_ip), None);

            second.closing.store(true, Ordering::Release);
            assert_eq!(classify(&map, first.client_ip, second.client_ip), None);
            second.closing.store(false, Ordering::Release);
            second.revoked.store(true, Ordering::Release);
            assert_eq!(classify(&map, first.client_ip, second.client_ip), None);
            // An orphaned route cannot select the evicted session's queue.
            map.remove(second.client_ip);
            assert_eq!(
                classify(&map, first.client_ip, lan_host.parse().unwrap()),
                None
            );

            map.insert(session(3, second.client_ip));
            assert_eq!(
                classify(&map, first.client_ip, second.client_ip),
                Some(ClientRelayDestination::LeasePeer { session_id: 3 })
            );
            assert_eq!(
                classify(&map, first.client_ip, lan_host.parse().unwrap()),
                None
            );
        }
    }

    #[test]
    fn queued_relay_keeps_both_session_owners_across_reassignment() {
        use std::sync::atomic::Ordering;

        let first = session(1, "10.76.0.2".parse().unwrap());
        let second = session(2, "10.76.0.3".parse().unwrap());
        let mut map = empty_map();
        map.insert(first.clone());
        map.insert(second.clone());
        let destination = map
            .client_relay_destination(
                first.session_id,
                first.client_ip,
                ExitAccess::default(),
                second.client_ip,
                &[],
            )
            .unwrap();
        let queued = ClientRelayHandoff {
            source_session_id: first.session_id,
            destination,
        };

        assert!(map.relay_handoff_is_current(queued, first.client_ip, &second));
        second.closing.store(true, Ordering::Release);
        assert!(!map.relay_handoff_is_current(queued, first.client_ip, &second));
        second.closing.store(false, Ordering::Release);
        first.revoked.store(true, Ordering::Release);
        assert!(!map.relay_handoff_is_current(queued, first.client_ip, &second));
        first.revoked.store(false, Ordering::Release);

        let replacement = session(3, second.client_ip);
        map.insert(replacement.clone());
        assert!(!map.relay_handoff_is_current(queued, first.client_ip, &second));
        assert!(!map.relay_handoff_is_current(queued, first.client_ip, &replacement));

        map.insert(second.clone());
        map.insert(session(4, first.client_ip));
        assert!(!map.relay_handoff_is_current(queued, first.client_ip, &second));
    }

    #[test]
    fn exit_default_never_captures_local_tun_endpoints() {
        for (lease, gateway, default, external) in [
            ("10.76.0.6", "10.76.0.1", "0.0.0.0/0", "198.18.99.9"),
            ("fd76::6", "fd76::1", "::/0", "fd76:99::9"),
        ] {
            let exit = session(1, lease.parse().unwrap());
            let local = [gateway.parse().unwrap()];
            let other = session(2, external.parse().unwrap());
            let mut map = empty_map();
            map.insert(exit.clone());
            map.insert(other.clone());
            map.client_routes
                .push(ClientRoute::parse(default, exit.client_ip, exit.clone()).unwrap());
            let granted = ExitAccess {
                ipv4: true,
                ipv6: true,
            };
            let remote = if exit.client_ip.is_ipv4() {
                "198.18.99.10"
            } else {
                "fd76:99::10"
            }
            .parse()
            .unwrap();
            assert_eq!(
                map.client_relay_destination(2, other.client_ip, granted, local[0], &local),
                None
            );
            assert_eq!(
                map.client_relay_destination(2, other.client_ip, granted, remote, &local),
                Some(ClientRelayDestination::RoutedPeer { session_id: 1 })
            );
            assert_eq!(
                map.client_relay_destination(
                    2,
                    other.client_ip,
                    ExitAccess::default(),
                    remote,
                    &local
                ),
                None
            );
            assert_eq!(
                map.client_relay_destination(1, exit.client_ip, granted, remote, &local),
                None,
                "an exit's own egress must not bounce to itself"
            );
        }
    }

    #[test]
    fn source_exit_default_allows_replies_but_not_another_owner() {
        for (lease, other, default, external) in [
            ("10.76.0.6", "10.76.0.2", "0.0.0.0/0", "198.18.99.9"),
            ("fd76::6", "fd76::2", "::/0", "fd76:99::9"),
        ] {
            let exit = session(1, lease.parse().unwrap());
            let client = session(2, other.parse().unwrap());
            let mut map = empty_map();
            map.insert(exit.clone());
            map.insert(client.clone());
            map.client_routes
                .push(ClientRoute::parse(default, exit.client_ip, exit.clone()).unwrap());
            assert!(map.source_owned_by(1, external.parse().unwrap()));
            assert!(!map.source_owned_by(2, external.parse().unwrap()));
            assert!(!map.source_owned_by(1, client.client_ip));
            assert!(map.source_owned_by(2, client.client_ip));
        }
    }

    #[test]
    fn ndp_ownership_tracks_exact_leases_delegated_prefixes_and_session_state() {
        use std::sync::atomic::Ordering;

        let exact = session(1, "2001:db8:10::2".parse().unwrap());
        let delegated = session(2, "2001:db8:10::3".parse().unwrap());
        let mut sessions = empty_map();
        sessions.insert(exact.clone());
        sessions.insert(delegated.clone());
        sessions.client_routes.push(
            ClientRoute::parse("2001:db8:200::/56", delegated.client_ip, delegated.clone())
                .unwrap(),
        );
        sessions
            .client_routes
            .push(ClientRoute::parse("::/0", delegated.client_ip, delegated.clone()).unwrap());

        let target = "2001:db8:10::2".parse().unwrap();
        exact.ndp_ready.store(false, Ordering::Release);
        assert_eq!(sessions.ipv6_neighbor_owner(target), None);
        exact.ndp_ready.store(true, Ordering::Release);
        assert_eq!(sessions.ipv6_neighbor_owner(target), Some(1));
        assert!(sessions.owns_ipv6_neighbor_target("2001:db8:10::2".parse().unwrap()));
        assert!(sessions.owns_ipv6_neighbor_target("2001:db8:200:ab::9".parse().unwrap()));
        assert!(!sessions.owns_ipv6_neighbor_target("2001:db8:ffff::9".parse().unwrap()));

        exact.revoked.store(true, Ordering::Release);
        assert!(!sessions.owns_ipv6_neighbor_target("2001:db8:10::2".parse().unwrap()));
        delegated.closing.store(true, Ordering::Release);
        assert!(!sessions.owns_ipv6_neighbor_target("2001:db8:200:ab::9".parse().unwrap()));
        delegated.closing.store(false, Ordering::Release);
        sessions.remove(delegated.client_ip);
        assert_eq!(
            sessions.ipv6_neighbor_owner("2001:db8:200:ab::9".parse().unwrap()),
            None
        );
    }
}

/// Per-profile runtime state (pool, sessions, rate limiter).
pub struct ProfileRuntime {
    // Published only after every configured listener has bound.
    ready: std::sync::atomic::AtomicBool,
    pub name: String,
    pub config: ProfileConfig,
    /// Captured after exclusive creation, never inferred from a proposed config.
    preflight_tun: Option<preflight::LiveTun>,
    /// Parsed once per generation: never route the server's TUN endpoints into a
    /// client's exit default, or let a client claim these reserved source addresses.
    tun_addresses: Vec<std::net::IpAddr>,
    /// Generation-scoped owner used by nested session tasks as well as top-level services.
    pub(crate) tasks: ProfileTasks,
    pub pool: Arc<Mutex<pool::IpPool>>,
    pub sessions: Arc<RwLock<SessionMap>>,
    /// Once true, scanning this generation's session routes may find an iroute.
    /// Weak handles keep the forwarder from owning its own sending end.
    cross_forward: std::sync::OnceLock<Vec<mpsc::WeakSender<ServerForwardPacket>>>,
    #[cfg(feature = "experimental-peer-control")]
    peer_users: Arc<RwLock<UsersDb>>,
    #[cfg(feature = "experimental-peer-control")]
    peer_direct_enabled: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(feature = "experimental-peer-control")]
    peer_lan_enabled: std::sync::atomic::AtomicBool,
    #[cfg(feature = "experimental-peer-control")]
    peer_lan_pool: Option<ipnet::Ipv4Net>,
    #[cfg(feature = "experimental-peer-control")]
    peer_direct_cipher: crate::config::peer_cipher::PeerCipher,
    #[cfg(feature = "experimental-peer-control")]
    peer_observer: peer_observation::Registry,
    /// Profile-wide exact ownership of TCP sessions retained during roaming grace.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) tcp_orphans:
        Arc<std::sync::Mutex<crate::transport_core::tcp_roaming::OrphanLimiter>>,
    /// Serializes the state-changing half of TCP/UDP authentication and authoritative TCP,
    /// admin and quota teardown. Pool leases, session eviction/insertion/removal and kernel
    /// iroutes form one admission transaction; without this guard concurrent transports or a
    /// reconnect racing cleanup could both pass the limits or steal/free the same lease.
    pub(crate) admission: Arc<Mutex<()>>,
    pub rate_limiter: Arc<Mutex<RateLimiter>>,
    pub(crate) admission_limits: tokio::sync::watch::Sender<live_profile::Limits>,
    pub(crate) dns_policy: tokio::sync::watch::Sender<Arc<dns::QueryPolicy>>,
    /// Aggregate local UDP diagnostics across this profile's SO_REUSEPORT workers.
    tun_metrics: Arc<tun_metrics::TunMetrics>,
    pub(crate) udp_buffer_counters: Arc<crate::transport_core::udp_buffer::UdpBufferCounters>,
    pub(crate) recent_session_drops: Arc<session_drops::RecentSessionDrops>,
    /// Worker-lifetime TCP outcomes; UDP outcomes live in the shared registry itself.
    pub(crate) tcp_roaming_metrics: roaming_metrics::TcpRoamingMetrics,
    /// Generation-safe CID/session ownership shared by every UDP listener and worker.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) udp_roaming_registry: crate::transport_core::udp_roaming::UdpRoamingRegistry,
    /// This profile's own server identity (static X25519) keypair — distinct
    /// per interface, so a client pins the key of the interface it uses.
    pub static_keypair: Arc<StaticKeypair>,
    /// Cached rustls server config for REALITY real-TLS termination, built once
    /// at profile start when `reality_proxy.real_tls` is set — avoids generating
    /// a certificate per connection. `None` when real-TLS is off.
    pub reality_tls_config: Option<Arc<rustls::ServerConfig>>,
    /// Anti-replay memory for accepted REALITY session_id tokens — rejects a
    /// captured ClientHello replayed within the acceptance window.
    pub reality_replay: Arc<Mutex<ReplayGuard>>,
    /// TLS-shape to mirror in the hand-rolled ServerHello, probed once from the
    /// REALITY target at profile start. `Some` only when `real_tls + handrolled`.
    /// Borrowed REALITY state (target ServerHello shape + its real cert chain) behind
    /// a lock so a periodic refresh task tracks the target's TLS rotation. `Some` only
    /// for real_tls + handrolled. Hand-rolled terminator presents the borrowed chain;
    /// `None` falls back to a dummy cert.
    pub reality_borrow:
        Option<Arc<std::sync::RwLock<crate::protocol::realtls::server::BorrowState>>>,
}

impl ProfileRuntime {
    pub(crate) async fn admit_new_connection(&self, ip: IpAddr) -> bool {
        let mut limiter = self.rate_limiter.lock().await;
        let limits = *self.admission_limits.borrow();
        limiter.max_attempts = limits.rate_max;
        limiter.window = limits.rate_window;
        limiter.check_and_record(ip)
    }

    fn carrier_capabilities(&self, udp: bool) -> crate::protocol::capabilities::ServerCapabilities {
        use crate::protocol::capabilities::{
            server_capabilities_for_profile, udp_server_capabilities_for_profile,
        };

        let roaming = self.config.roaming.enabled;
        let caps = if udp {
            udp_server_capabilities_for_profile(roaming)
        } else {
            server_capabilities_for_profile(roaming)
        };
        #[cfg(feature = "experimental-peer-control")]
        let enabled = self
            .peer_direct_enabled
            .load(std::sync::atomic::Ordering::Acquire);
        #[cfg(not(feature = "experimental-peer-control"))]
        let enabled = false;
        let caps = caps.with_peer_authorization(enabled);
        #[cfg(feature = "experimental-peer-control")]
        if enabled
            && self
                .peer_lan_enabled
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return crate::protocol::capabilities::ServerCapabilities {
                bits: caps.bits
                    | crate::protocol::capabilities::server_capability::PEER_LAN_V1
                    | crate::protocol::capabilities::server_capability::PEER_LAN_V2
                    | crate::protocol::capabilities::server_capability::PEER_LAN_HOST_V1,
            };
        }
        caps
    }
}

/// Failed-auth tracker.
///
/// Source IPs get a *hard lockout* after too many failures — a single abusive
/// IP is cut off. Usernames, by contrast, are **never hard-locked**: doing so
/// would let anyone deny a known account service simply by spending its
/// attempts (the classic account-lockout DoS). Instead a username under active
/// guessing incurs an adaptive, capped **tarpit** (delay) that throttles
/// distributed brute-force just as effectively as a lockout — it bounds
/// guesses/second — while a correct password is always still accepted. The
/// caller sleeps `user_tarpit()` before verifying credentials.
/// Process-wide cap on how many Argon2 verifications may run at once.
///
/// Argon2 is deliberately memory-hard (~19 MiB per verify at the crate defaults), and
/// nothing bounded how many ran concurrently. The brute-force tracker only records a
/// failure AFTER the hash finishes, so every request of an arriving burst passed the
/// pre-check — none of them had been recorded yet — and each spawned its own job. A
/// thousand simultaneous attempts, cheap to send on either transport, meant on the order
/// of 19 GB in flight: an OOM of a small VPS rather than merely a guessing-rate problem.
///
/// Verification is CPU- and memory-bound, so permitting more than the core count buys no
/// throughput; queueing the remainder costs a legitimate client nothing noticeable and
/// denies the attacker the memory blow-up. Note this bounds RESOURCE use, not the number
/// of guesses. Web auth rechecks lockout at job admission and records the result
/// inside the blocking job before returning its permit (including cancelled waiters).
/// Only already admitted web jobs may finish after a source becomes locked.
pub fn argon2_gate() -> &'static tokio::sync::Semaphore {
    static GATE: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    GATE.get_or_init(|| {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        tokio::sync::Semaphore::new(cores.clamp(2, 8))
    })
}

/// The permit belongs to the blocking job, not the cancellable async waiter.
pub(crate) async fn run_argon2<T: Send + 'static>(
    permit: tokio::sync::SemaphorePermit<'static>,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
}

#[cfg(test)]
mod argon2_budget_tests {
    #[tokio::test]
    async fn cancelled_waiter_does_not_release_running_job_permit() {
        let gate: &'static tokio::sync::Semaphore =
            Box::leak(Box::new(tokio::sync::Semaphore::new(1)));
        let permit = gate.acquire().await.unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(super::run_argon2(permit, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
        }));
        ready.await.unwrap();
        task.abort();
        let _ = task.await;
        assert!(gate.try_acquire().is_err());
        finish.send(()).unwrap();
        let _permit = tokio::time::timeout(std::time::Duration::from_secs(2), gate.acquire())
            .await
            .unwrap()
            .unwrap();
    }
}

pub struct FailedAuthTracker {
    /// Master switch. When `false` the tracker is inert: `check_ip` always passes,
    /// `user_tarpit` is zero, and `record_*` store nothing — so this surface has no
    /// brute-force protection at all. Lets the panel-login and VPN-auth policies be
    /// toggled independently (`brute_force.enabled` in `[web]` / `[auth]`).
    enabled: bool,
    /// Per-username recent-failure timestamps (drives the tarpit). No lockout
    /// instant: a username is never hard-blocked, so it cannot be DoS'd.
    by_user: HashMap<String, VecDeque<Instant>>,
    by_ip: HashMap<IpAddr, (VecDeque<Instant>, Option<Instant>)>,
    max_attempts: u32,
    window: Duration,
    lockout: Duration,
    /// Tarpit unit delay (applied once recent failures reach `max_attempts`,
    /// then doubled per extra failure) and its hard cap so a legitimate user
    /// authenticating during an attack waits at most `tarpit_max`.
    tarpit_base: Duration,
    tarpit_max: Duration,
    /// Opportunistic-sweep gate: mirrors [`RateLimiter`] so the by_user / by_ip
    /// maps cannot grow without bound (each distinct attacker username / IP would
    /// otherwise leave a permanent, if tiny, entry).
    last_cleanup: Instant,
    cleanup_interval: Duration,
}

/// Longest username key we keep in the tarpit map. A caller may pass an
/// arbitrarily long attacker-controlled username; without this cap each distinct
/// oversized string would be stored verbatim, letting a peer pin megabytes of
/// keys. 64 bytes comfortably covers any legitimate account name.
const MAX_TRACKED_USERNAME_LEN: usize = 64;

/// Upper bound on a configured brute-force window/lockout (30 days).
///
/// `lockout_secs` is parsed as a bare u64 with no ceiling, and the lockout deadline is
/// computed as `Instant::now() + lockout` — which PANICS on overflow. A typo such as
/// `lockout_secs = 99999999999999999999` therefore took the server down on the first failed
/// login rather than being rejected. Anything beyond a month is indistinguishable from
/// "forever" in practice, so clamping loses nothing real.
pub const MAX_BRUTE_FORCE_SECS: u64 = 30 * 24 * 3600;

impl FailedAuthTracker {
    pub fn new(enabled: bool, max_attempts: u32, window_secs: u64, lockout_secs: u64) -> Self {
        if window_secs > MAX_BRUTE_FORCE_SECS || lockout_secs > MAX_BRUTE_FORCE_SECS {
            log::warn!(
                "brute_force: window={}s lockout={}s exceeds the {}s ceiling — clamped",
                window_secs,
                lockout_secs,
                MAX_BRUTE_FORCE_SECS
            );
        }
        FailedAuthTracker {
            enabled,
            by_user: HashMap::new(),
            by_ip: HashMap::new(),
            max_attempts,
            window: Duration::from_secs(window_secs.min(MAX_BRUTE_FORCE_SECS)),
            lockout: Duration::from_secs(lockout_secs.min(MAX_BRUTE_FORCE_SECS)),
            tarpit_base: Duration::from_millis(200),
            tarpit_max: Duration::from_secs(3),
            last_cleanup: Instant::now(),
            cleanup_interval: Duration::from_secs(300),
        }
    }

    /// Drop entries that no longer hold any live state: a username whose recent
    /// failures have all aged out of the window, and an IP whose failures aged
    /// out AND whose lockout (if any) has expired. Gated by `last_cleanup` /
    /// `cleanup_interval` so it runs at most every 5 minutes, mirroring
    /// [`RateLimiter::cleanup`].
    fn cleanup(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_cleanup) <= self.cleanup_interval {
            return;
        }
        self.last_cleanup = now;
        let window = self.window;
        self.by_user.retain(|_, q| {
            q.retain(|t| now.duration_since(*t) < window);
            !q.is_empty()
        });
        self.by_ip.retain(|_, (fails, until)| {
            fails.retain(|t| now.duration_since(*t) < window);
            let locked = until.map(|u| now < u).unwrap_or(false);
            !fails.is_empty() || locked
        });
    }

    /// Current `(enabled, max_attempts, window, lockout)` — lets a SIGHUP reload
    /// decide whether the brute-force policy actually changed (including a toggle
    /// on/off), so live lockouts can be preserved when it did not.
    pub fn thresholds(&self) -> (bool, u32, Duration, Duration) {
        (self.enabled, self.max_attempts, self.window, self.lockout)
    }

    /// Hard lockout check — source IP only. A username is never hard-locked
    /// (see [`Self::user_tarpit`]), so a flood of failures for a victim's
    /// username can never deny that victim service. Always passes when the policy
    /// is disabled for this surface.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let now = Instant::now();
        if let Some((_, Some(until))) = self.by_ip.get(&ip.to_canonical()) {
            if now < *until {
                let secs = until.duration_since(now).as_secs();
                return Err(format!(
                    "source IP locked for {}s after too many failed attempts",
                    secs
                ));
            }
        }
        Ok(())
    }

    /// Adaptive throttle for `username`: [`Duration::ZERO`] in steady state, a
    /// capped exponential delay once recent failures exceed `max_attempts`. The
    /// caller sleeps this long before the Argon2 verify, so distributed guessing
    /// of one account is rate-limited while a correct credential still passes.
    pub fn user_tarpit(&self, username: &str) -> Duration {
        if !self.enabled {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let recent = self
            .by_user
            .get(username)
            .map(|q| {
                q.iter()
                    .filter(|t| now.duration_since(**t) < self.window)
                    .count() as u32
            })
            .unwrap_or(0);
        if recent < self.max_attempts {
            return Duration::ZERO;
        }
        // Exponent capped so the Duration multiply can never overflow; the
        // result is in any case clamped to `tarpit_max`.
        let over = (recent - self.max_attempts + 1).min(16);
        (self.tarpit_base * 2u32.saturating_pow(over)).min(self.tarpit_max)
    }

    /// Record a failure against the source IP only. Used for pre-credential
    /// rejections (e.g. a missing server-key proof): a scanner that never
    /// presented a real username must not be able to drive any username's
    /// tarpit — only its own IP gets locked.
    /// Returns `true` if this failure leaves the source IP in a locked state (so the
    /// caller can fire an "IP lockout" notification).
    pub fn record_ip_failure(&mut self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        self.cleanup();
        let now = Instant::now();
        let window = self.window;
        let max = self.max_attempts as usize;
        let lockout = self.lockout;
        let ip = ip.to_canonical();
        let ip_entry = self.by_ip.entry(ip).or_default();
        ip_entry.0.retain(|t| now.duration_since(*t) < window);
        ip_entry.0.push_back(now);
        if ip_entry.0.len() >= max {
            // checked_add, not `+`: `Instant + Duration` panics on overflow, and a panic
            // here would be reachable from an unauthenticated failed login.
            ip_entry.1 = now.checked_add(lockout);
            log::warn!(
                "AUTH LOCKOUT (ip): {} locked for {}s after {} failed attempts",
                ip,
                lockout.as_secs(),
                self.max_attempts
            );
            true
        } else {
            false
        }
    }

    /// Record a credential failure (wrong password / unknown user): counts
    /// against both the username tarpit and the source-IP hard lockout. Returns
    /// `true` if the source IP is now locked (for lockout notifications).
    pub fn record_failure(&mut self, username: &str, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        let now = Instant::now();
        // Skip storing pathologically long attacker-controlled usernames so the
        // tarpit map can't be inflated with megabyte keys. The IP hard-lock
        // below still fires, so an oversized-username sprayer is not privileged.
        if username.len() <= MAX_TRACKED_USERNAME_LEN {
            let window = self.window;
            let user_entry = self.by_user.entry(username.to_string()).or_default();
            user_entry.retain(|t| now.duration_since(*t) < window);
            user_entry.push_back(now);
        }
        self.record_ip_failure(ip)
    }

    /// Clear failure history for this username on successful auth. The IP
    /// bucket is intentionally not cleared — one good login does not absolve
    /// an IP that has been spraying.
    pub fn record_success(&mut self, username: &str) {
        self.by_user.remove(username);
    }

    /// List IPs currently hard-locked by brute-force protection: for each, the
    /// number of recent failures and how many seconds remain until it unblocks.
    /// Read-only; the caller holds the tracker lock.
    pub fn list_blocked_ips(&self) -> Vec<(IpAddr, u32, u64)> {
        let now = Instant::now();
        self.by_ip
            .iter()
            .filter_map(|(ip, (fails, until))| {
                let until = (*until)?; // only currently-locked IPs
                if until <= now {
                    return None; // lockout already expired
                }
                let count = fails
                    .iter()
                    .filter(|t| now.duration_since(**t) < self.window)
                    .count() as u32;
                Some((*ip, count, until.saturating_duration_since(now).as_secs()))
            })
            .collect()
    }

    /// Manually unblock ONE IP: clears its lockout and failure history.
    /// Returns true if the IP had any tracked state.
    pub fn unblock_ip(&mut self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let existed = self.by_ip.remove(&ip).is_some();
        if existed {
            log::info!("AUTH UNBLOCK (manual): {} cleared", ip);
        }
        existed
    }

    /// Clear ALL per-IP lockout / failure state. Returns how many IPs were tracked.
    pub fn clear_all_ips(&mut self) -> usize {
        let n = self.by_ip.len();
        self.by_ip.clear();
        if n > 0 {
            log::warn!("AUTH UNBLOCK (manual): all {} tracked IP(s) cleared", n);
        }
        n
    }
}

pub(crate) type WorkerCmd = crate::server_supervisor::WorkerCmd<std::fs::File>;

/// Shared server state (auth, users, identity key, profile registry).
///
/// Used in two roles: the **worker** process (full data-plane: profiles +
/// control socket, `worker_tx = None`) and the **supervisor** process (web
/// panel only; `profiles` stays empty and it reaches live data over the control
/// socket; `worker_tx = Some` to drive the worker child).
pub struct ServerState {
    pub config: ServerConfig,
    pub(crate) startup_config_revision: String,
    pub(crate) active_log_file: Option<String>,
    /// Keep a SIGHUP revocation across subsequent worker-local profile generations.
    #[cfg(feature = "experimental-peer-control")]
    peer_direct_policy: HashMap<String, Arc<std::sync::atomic::AtomicBool>>,
    #[cfg(feature = "experimental-peer-control")]
    peer_pauses: HashMap<String, peer_control::PairPauses>,
    /// Last validated auth configuration accepted by SIGHUP. Control mutations hold
    /// a read lease until their users-file transaction and live snapshot are complete.
    pub live_auth_config: Arc<RwLock<crate::config::server::AuthConfig>>,
    /// Authorization derived from the descriptor supplying the immutable startup config.
    config_command_trust: crate::config_source::CommandTrust,
    pub users_db: Arc<RwLock<UsersDb>>,
    // Serialize signal-driven and acknowledged reloads through session reconciliation.
    users_reload_lock: Mutex<()>,
    users_reload_io: Arc<tokio::sync::Semaphore>,
    last_users_reload_failed: std::sync::atomic::AtomicBool,
    /// Valid representative Argon2 hashes for unknown-user verification. Rebuilt only when
    /// the users database changes, so hostile unknown logins cannot scan and parse every PHC
    /// entry while holding the live users read-lock.
    pub dummy_password_hashes: Arc<RwLock<Vec<String>>>,
    pub config_path: Mutex<Option<String>>,
    /// Serializes every panel read-modify-write of the server config. Atomic rename keeps
    /// each individual write crash-safe, but without a process-level lock two panel tabs
    /// could both read the same revision and the later rename would silently erase the
    /// earlier edit. Handlers also compare a content revision while holding this lock.
    pub config_write_lock: Arc<Mutex<()>>,
    pub profiles: Arc<RwLock<HashMap<String, Arc<ProfileRuntime>>>>,
    profile_iroutes_seen: Arc<std::sync::atomic::AtomicBool>,
    // Keep exception bindings stable if an individual profile is restarted.
    inter_profile_policy: Option<Arc<inter_profile::Policy>>,
    /// Applied reservation tables survive a profile restarting within this worker.
    profile_overrides: Mutex<live_profile::Overrides>,
    /// Actual per-generation values exported to lifecycle hooks. In particular WAN names are
    /// the interfaces selected by auto-detection, not the placeholder text from the config.
    profile_hook_env: Arc<Mutex<HashMap<String, ProfileHookEnv>>>,
    /// Conservatively retained for the supervisor lifetime: a restored INI does not
    /// revoke commands already captured by a worker generation.
    restore_hook_commands: std::sync::Mutex<HashSet<String>>,
    /// Cancelled generations keep resources and JoinSets here until worker shutdown joins them.
    deferred_profiles: crate::profile_teardown::Deferred<ProfileResources>,
    pub failed_auth: Arc<Mutex<FailedAuthTracker>>,
    /// Supervisor → worker control channel. `Some` only in the supervisor.
    pub(crate) worker_tx: Option<tokio::sync::mpsc::Sender<WorkerCmd>>,
    /// Outbound client tunnels the web panel can dial to other servers (lives in
    /// the supervisor, which serves the panel and has CAP_NET_ADMIN for the TUN).
    pub client_manager: Arc<client_manager::ClientManager>,
    /// Host + tunnel metrics for the dashboard (1 Hz sampler, supervisor-only).
    pub metrics: Arc<metrics::MetricsState>,
    /// Per-user lifetime traffic + quota bookkeeping (Tier-2). The worker accrues
    /// and enforces it; the supervisor's copy is reloaded for panel reads.
    pub usage: Arc<usage::UsageStore>,
    /// Live, hot-reloadable copy of the `[web]` panel settings the SUPERVISOR
    /// authenticates the panel with (admin password/username, IP allowlist, CSRF
    /// origins, public host). `config.web` is the frozen startup snapshot; the
    /// panel reads THIS instead, so a web-settings change applies without a full
    /// process restart. Socket-bound fields (bind/port/tls/enabled) still need a
    /// restart and are read from `config.web`.
    pub live_web: Arc<RwLock<crate::config::server::WebConfig>>,
    /// One memory-aware cap shared by every UDP profile/listener/SO_REUSEPORT worker.
    pub(crate) udp_buffer_budget: crate::transport_core::udp_buffer::AggregateUdpBudgetPlan,
}

#[derive(Debug, Clone)]
struct ProfileHookEnv {
    profile: String,
    tun: String,
    pool: String,
    pool_ipv4: String,
    pool_ipv6: String,
    wan: String,
    wan_ipv4: String,
    wan_ipv6: String,
    bind_port: String,
    /// Command from the same ready generation as these interface/pool values.
    post_down: String,
}

impl ProfileHookEnv {
    fn new(pcfg: &ProfileConfig, wan_ipv4: String, wan_ipv6: String) -> Self {
        use crate::config::server::IpMode;
        let pool_ipv4 = if pcfg.tun.ip_mode == IpMode::Ipv6 {
            String::new()
        } else {
            pcfg.pool.cidr.clone()
        };
        let pool_ipv6 = if pcfg.tun.ip_mode == IpMode::Ipv4 {
            String::new()
        } else {
            pcfg.pool.ipv6.cidr.clone()
        };
        let (pool, wan) = match pcfg.tun.ip_mode {
            IpMode::Ipv6 => (pool_ipv6.clone(), wan_ipv6.clone()),
            IpMode::Ipv4 | IpMode::Dual => (pool_ipv4.clone(), wan_ipv4.clone()),
        };
        Self {
            profile: pcfg.name.clone(),
            tun: pcfg.tun.name.clone(),
            pool,
            pool_ipv4,
            pool_ipv6,
            wan,
            wan_ipv4,
            wan_ipv6,
            bind_port: pcfg.bind.port.to_string(),
            post_down: pcfg.routing.post_down.clone(),
        }
    }

    fn variables(&self) -> Vec<(&'static str, String)> {
        vec![
            ("QELI_PROFILE", self.profile.clone()),
            ("QELI_TUN", self.tun.clone()),
            ("QELI_POOL", self.pool.clone()),
            ("QELI_POOL_IPV4", self.pool_ipv4.clone()),
            ("QELI_POOL_IPV6", self.pool_ipv6.clone()),
            ("QELI_WAN", self.wan.clone()),
            ("QELI_WAN_IPV4", self.wan_ipv4.clone()),
            ("QELI_WAN_IPV6", self.wan_ipv6.clone()),
            ("QELI_BIND_PORT", self.bind_port.clone()),
        ]
    }
}

/// Isolated API test state: no sockets, worker, metrics sampler or production sidecars.
#[cfg(test)]
pub(crate) fn test_api_state(
    config: ServerConfig,
    config_path: &std::path::Path,
) -> Arc<ServerState> {
    Arc::new(ServerState {
        startup_config_revision: config_revision(&config.to_ini_string()),
        active_log_file: config.logging.file.clone(),
        #[cfg(feature = "experimental-peer-control")]
        peer_direct_policy: peer_control::profile_policy(&config),
        #[cfg(feature = "experimental-peer-control")]
        peer_pauses: peer_control::profile_pauses(&config),
        live_auth_config: Arc::new(RwLock::new(config.auth.clone())),
        live_web: Arc::new(RwLock::new(config.web.clone())),
        udp_buffer_budget: server_udp_buffer_budget(&config).unwrap(),
        config,
        config_command_trust: crate::config_source::CommandTrust::denied(
            "test config has no authorized source",
        ),
        users_db: Arc::new(RwLock::new(UsersDb::default())),
        users_reload_lock: Mutex::new(()),
        users_reload_io: Arc::new(tokio::sync::Semaphore::new(1)),
        last_users_reload_failed: Default::default(),
        dummy_password_hashes: Arc::new(RwLock::new(Vec::new())),
        config_path: Mutex::new(Some(config_path.to_string_lossy().into_owned())),
        config_write_lock: Arc::new(Mutex::new(())),
        profiles: Arc::new(RwLock::new(HashMap::new())),
        profile_overrides: Default::default(),
        profile_iroutes_seen: Default::default(),
        inter_profile_policy: Default::default(),
        profile_hook_env: Arc::new(Mutex::new(HashMap::new())),
        restore_hook_commands: std::sync::Mutex::new(HashSet::new()),
        deferred_profiles: Default::default(),
        failed_auth: Arc::new(Mutex::new(FailedAuthTracker::new(true, 5, 300, 900))),
        worker_tx: None,
        client_manager: Arc::new(client_manager::ClientManager::new()),
        metrics: Arc::new(metrics::MetricsState::new()),
        usage: Arc::new(usage::UsageStore::load_read_only(
            &config_path.with_extension("usage.json").to_string_lossy(),
        )),
    })
}

impl ServerState {
    fn remember_restore_hooks(&self, config: &ServerConfig) {
        let mut commands = self
            .restore_hook_commands
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for profile in &config.profiles {
            for command in [&profile.routing.post_up, &profile.routing.post_down] {
                if !command.is_empty() {
                    commands.insert(command.clone());
                }
            }
        }
    }

    pub(crate) fn retained_restore_hooks(&self) -> Vec<String> {
        self.remember_restore_hooks(&self.config);
        self.restore_hook_commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Refresh the supervisor's live `[web]` settings from the on-disk config, so
    /// a panel change to the admin password / IP allowlist / CSRF origins /
    /// public host takes effect immediately, without a full process restart.
    /// Called after the panel writes the config file. Bind/port/TLS/enabled are
    /// bound at startup and are NOT swapped here (they still require a restart).
    pub async fn reload_web_settings(&self) -> bool {
        let path = match self.config_path.lock().await.clone() {
            Some(p) => p,
            None => {
                log::error!("panel: cannot reload live web settings without a config path");
                return false;
            }
        };
        let new_web = match read_config_text(&path) {
            Ok(raw) => match crate::config::parse_server_config(&raw) {
                Ok(config) => Some(config.web),
                Err(error) => {
                    log::error!("panel: cannot parse live web settings: {error}");
                    None
                }
            },
            Err(error) => {
                log::error!("panel: cannot read live web settings: {error}");
                None
            }
        };
        if let Some(mut web) = new_web {
            // The listener/router, TLS transport, session-key source and base path
            // were fixed when the supervisor started. Keep those values in the live
            // view as well: CSRF and login read this view on every request.
            let startup = &self.config.web;
            web.enabled = startup.enabled;
            web.bind.clone_from(&startup.bind);
            web.port = startup.port;
            web.tls = startup.tls;
            web.tls_cert.clone_from(&startup.tls_cert);
            web.tls_key.clone_from(&startup.tls_key);
            web.base_path.clone_from(&startup.base_path);
            web.persist_session_key = startup.persist_session_key;
            if let Err(error) = web.validate_active().and_then(|_| {
                if web.enabled {
                    web.brute_force.validate("[web]")
                } else {
                    Ok(())
                }
            }) {
                log::error!("panel: REFUSING live web-settings reload: {error}");
                return false;
            }
            // Fail-closed, mirroring the start-time guard (web/mod.rs): a live reload must
            // never leave a non-loopback panel password-less. put_config restores an empty
            // admin hash from disk, but put_config_raw writes verbatim — so a raw save could
            // otherwise swap in an empty password_hash and open the LIVE public panel (no
            // auth) until the next restart (which would then refuse to start). The bind can't
            // change without a restart, so decide loopback from the startup bind.
            // Apply the SAME rule the startup gate uses (web/mod.rs::start): an empty
            // password_hash is refused on ANY bind unless `insecure_no_auth` is set.
            //
            // The loopback exemption here was a hole the startup gate had already closed
            // deliberately — "an open panel on 127.0.0.1 is still full admin for every
            // local process, and for anything that can be induced to make a request on
            // someone else's behalf (SSRF)". Because `put_config_raw` writes verbatim, a
            // raw save could clear `password_hash` on a loopback panel and this reload
            // would apply it live, leaving the panel unauthenticated until a restart — at
            // which point the startup gate would refuse to serve it at all. So the two
            // paths disagreed about the same config, in the unsafe direction.
            // Apply this gate only when the startup panel is enabled: disabled panels
            // have no listener or login to protect. (Audit 2026-07-27, D2.)
            let bind = self.config.web.bind.as_str();
            if web.enabled && web.password_hash.is_empty() && !web.insecure_no_auth {
                log::error!(
                    "panel: REFUSING live web-settings reload — it would leave the panel \
                     (bind {bind}) with NO admin password. Set one with \
                     `qeli set-web-password`, or set web.insecure_no_auth = true if an \
                     unauthenticated panel is genuinely intended. Keeping the previous \
                     settings."
                );
                return false;
            }
            // Going password-less deliberately must be as loud live as it is at startup —
            // previously the only trace was a cheerful "settings reloaded".
            if web.enabled && web.password_hash.is_empty() {
                log::warn!(
                    "panel on bind {bind} is now running WITHOUT AUTHENTICATION \
                     (web.insecure_no_auth): every local process — and any SSRF on this \
                     host — has full admin access to users, password hashes and the config."
                );
            }
            let bf = &web.brute_force;
            let desired = (
                bf.enabled,
                bf.max_attempts,
                Duration::from_secs(bf.window_secs.min(MAX_BRUTE_FORCE_SECS)),
                Duration::from_secs(bf.lockout_secs.min(MAX_BRUTE_FORCE_SECS)),
            );
            // Acquire both guards before mutating either. A cancelled HTTP request
            // must not replace the lockout tracker while the web settings still
            // wait for a reader to release the write lock.
            let mut live_web = self.live_web.write().await;
            let mut tracker = self.failed_auth.lock().await;
            if tracker.thresholds() != desired {
                *tracker = FailedAuthTracker::new(
                    bf.enabled,
                    bf.max_attempts,
                    bf.window_secs,
                    bf.lockout_secs,
                );
                log::info!("panel: admin-login brute-force policy changed; tracker reset");
            }
            *live_web = web;
            log::info!(
                "panel: live web settings reloaded (admin password / allowlist / CSRF origins)"
            );
            true
        } else {
            false
        }
    }
}

/// Revision of the exact INI bytes, including comments.
pub(crate) fn config_revision(raw: &str) -> String {
    use sha2::{Digest, Sha256};

    Sha256::digest(raw.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Read the same bounded, descriptor-stable INI snapshot as the worker.
/// CLI commands use this instead of unbounded `read_to_string`.
pub fn read_config_text(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    crate::config_source::load(path).map(|snapshot| snapshot.into_parts().0)
}

/// The bytes and file-command trust must come from the same opened inode when
/// a CLI operation may create or replace an explicitly configured identity key.
pub struct ConfigSourceSnapshot {
    text: String,
    trust: crate::config_source::CommandTrust,
}

impl ConfigSourceSnapshot {
    pub fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn seal_startup(&self) -> std::io::Result<std::fs::File> {
        crate::config_source::seal_startup(&self.text, &self.trust, 0o600)
    }

    pub fn validate_identity_key_trust(&self, profile: &ProfileConfig) -> anyhow::Result<()> {
        ensure_identity_key_trust(profile, &self.trust)
    }

    pub fn validate_users_file_trust(&self, config: &ServerConfig) -> anyhow::Result<()> {
        ensure_users_file_trust(config, &self.trust)
    }

    pub fn validate_tls_paths_trust(&self, config: &ServerConfig) -> anyhow::Result<()> {
        ensure_tls_paths_trust(config, &self.trust)
    }

    pub fn validate_firewall_mode_trust(&self, config: &ServerConfig) -> anyhow::Result<()> {
        ensure_firewall_mode_trust(config, &self.trust)
    }

    pub fn require_trusted_file_output(&self, label: &str) -> anyhow::Result<()> {
        if let Err(reason) = self.trust.check() {
            anyhow::bail!("{label} requires a trusted config file: {reason}");
        }
        Ok(())
    }
}

pub fn read_config_source(
    path: impl AsRef<std::path::Path>,
) -> std::io::Result<ConfigSourceSnapshot> {
    let (text, trust) = crate::config_source::load(path)?.into_parts();
    Ok(ConfigSourceSnapshot { text, trust })
}

pub const MAX_SERVER_INI_BYTES: u64 = crate::config_source::MAX_SERVER_INI_BYTES;

/// Directory holding per-profile server identity keys.
pub const IDENTITY_DIR: &str = "/etc/qeli/identity";

/// Filesystem path of a profile's server identity (private) key. Defaults to
/// `/etc/qeli/identity/<name>.key`; overridable per profile via `identity_key`.
pub fn profile_identity_path(pcfg: &ProfileConfig) -> String {
    pcfg.identity_key
        .clone()
        .unwrap_or_else(|| format!("{}/{}.key", IDENTITY_DIR, pcfg.name))
}

fn prepare_identity_parent(path: &std::path::Path) -> anyhow::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    let existed = parent.exists();
    std::fs::create_dir_all(parent)?;
    // Enforce privacy on qeli's own directory and on a directory we just created. Never chmod
    // an arbitrary existing parent supplied via `identity_key` (for example `/etc`).
    #[cfg(unix)]
    if !existed || parent == std::path::Path::new(IDENTITY_DIR) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn ensure_identity_key_trust(
    profile: &ProfileConfig,
    trust: &crate::config_source::CommandTrust,
) -> anyhow::Result<()> {
    if profile.identity_key.is_some() {
        if let Err(reason) = trust.check() {
            anyhow::bail!(
                "profile '{}': explicit identity_key requires a trusted server config: {reason}",
                profile.name
            );
        }
    }
    Ok(())
}

/// Do not let an untrusted source change who owns the host firewall.
fn ensure_firewall_mode_trust(
    config: &ServerConfig,
    trust: &crate::config_source::CommandTrust,
) -> anyhow::Result<()> {
    if !config.firewall.is_managed() {
        trust.check().map_err(|reason| {
            anyhow::anyhow!(
                "[server] firewall = external requires a trusted server config: {reason}"
            )
        })?;
    }
    if !config.inter_profile_allow.is_empty() {
        trust.check().map_err(|reason| {
            anyhow::anyhow!("[server] inter-profile policy exceptions require a trusted server config: {reason}")
        })?;
    }
    ensure_profile_alias_trust(config, trust)
}

fn ensure_profile_alias_trust(
    config: &ServerConfig,
    trust: &crate::config_source::CommandTrust,
) -> anyhow::Result<()> {
    if config
        .profiles
        .iter()
        .any(|profile| !profile.previous_names.is_empty())
    {
        trust.check().map_err(|why| {
            anyhow::anyhow!("acl.previous_name requires a trusted server config: {why}")
        })?;
    }
    Ok(())
}

/// A custom users database path can be written by the CLI, panel and control socket.
/// Keep that path under the same snapshot trust policy as explicit identity keys.
fn ensure_users_file_trust(
    config: &ServerConfig,
    trust: &crate::config_source::CommandTrust,
) -> anyhow::Result<()> {
    if config.auth.users_file != crate::config::server::DEFAULT_USERS_FILE {
        if let Err(reason) = trust.check() {
            anyhow::bail!("auth.users_file requires a trusted server config: {reason}");
        }
    }
    Ok(())
}

/// Operator-specified TLS material may control the panel identity. Bind these
/// paths to the same trusted INI snapshot used for other file-backed settings.
fn ensure_tls_paths_trust(
    config: &ServerConfig,
    trust: &crate::config_source::CommandTrust,
) -> anyhow::Result<()> {
    let web = &config.web;
    if web.enabled && web.tls && (!web.tls_cert.is_empty() || !web.tls_key.is_empty()) {
        if let Err(reason) = trust.check() {
            anyhow::bail!("web.tls_cert/tls_key require a trusted server config: {reason}");
        }
    }
    Ok(())
}

fn validate_identity_profile_name(pcfg: &ProfileConfig) -> anyhow::Result<()> {
    if !crate::util::is_valid_profile_name(&pcfg.name) {
        anyhow::bail!(
            "profile name {:?} cannot be used for an identity key",
            pcfg.name
        );
    }
    Ok(())
}

/// Load a profile's identity key, or generate+persist a fresh one on first use.
/// Each profile (interface) has its own identity so clients pin a key specific
/// to the interface they connect to.
pub fn load_or_generate_profile_key(pcfg: &ProfileConfig) -> anyhow::Result<StaticKeypair> {
    load_profile_key_with_budget(pcfg, None)
}

pub(crate) fn load_or_generate_profile_key_timeout(
    pcfg: &ProfileConfig,
    timeout: Duration,
) -> anyhow::Result<StaticKeypair> {
    load_profile_key_with_budget(pcfg, Some(timeout))
}

fn load_profile_key_with_budget(
    pcfg: &ProfileConfig,
    timeout: Option<Duration>,
) -> anyhow::Result<StaticKeypair> {
    validate_identity_profile_name(pcfg)?;
    let path = profile_identity_path(pcfg);
    let path_ref = std::path::Path::new(&path);

    // Serialise the check-then-generate under a sidecar lock for this identity path. Without
    // it this was a TOCTOU: the worker starting a profile, the panel's identity endpoint
    // and the share endpoint can all run `exists()==false` concurrently and each generate
    // a DIFFERENT key, the last write winning. For an IDENTITY key that is catastrophic —
    // every already-pinned client would then fail to verify a server it never changed. The
    // lock makes "load if present, else generate once" atomic across processes. (identity race)
    prepare_identity_parent(path_ref)?;
    let _lock = match timeout {
        Some(timeout) => crate::util::FileLock::acquire_timeout(path_ref, timeout)?,
        None => crate::util::FileLock::acquire(path_ref)?,
    };

    match crate::crypto::key_file::read(path_ref)? {
        Some(key) => {
            log::info!("Profile '{}': loaded identity key from {}", pcfg.name, path);
            Ok(StaticKeypair::from_private_bytes(*key))
        }
        None => generate_profile_key_unlocked(pcfg, path_ref),
    }
}

/// Generate a fresh identity key for a profile and persist it (0600), creating
/// the identity directory (0700) if needed. Overwrites any existing key.
pub fn generate_profile_key(pcfg: &ProfileConfig) -> anyhow::Result<StaticKeypair> {
    generate_profile_key_with_budget(pcfg, None)
}

pub(crate) fn generate_profile_key_timeout(
    pcfg: &ProfileConfig,
    timeout: Duration,
) -> anyhow::Result<StaticKeypair> {
    generate_profile_key_with_budget(pcfg, Some(timeout))
}

fn generate_profile_key_with_budget(
    pcfg: &ProfileConfig,
    timeout: Option<Duration>,
) -> anyhow::Result<StaticKeypair> {
    validate_identity_profile_name(pcfg)?;
    let path = profile_identity_path(pcfg);
    let path_ref = std::path::Path::new(&path);
    prepare_identity_parent(path_ref)?;
    let _lock = match timeout {
        Some(timeout) => crate::util::FileLock::acquire_timeout(path_ref, timeout)?,
        None => crate::util::FileLock::acquire(path_ref)?,
    };
    generate_profile_key_unlocked(pcfg, path_ref)
}

fn generate_profile_key_unlocked(
    pcfg: &ProfileConfig,
    path: &std::path::Path,
) -> anyhow::Result<StaticKeypair> {
    let kp = StaticKeypair::generate();
    crate::util::write_atomic_private(path, &kp.private_bytes()[..])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    log::info!(
        "Profile '{}': generated new identity key at {}",
        pcfg.name,
        path.display()
    );
    Ok(kp)
}

/// Validate profiles before bringing up any listeners. Pure (no IO) so it is
/// unit-testable. Checks, in order: unique non-empty names; invalid zero values
/// (including manually built configs) for the connection timeout and client limit;
/// and the plain-is-TCP-only
/// invariant (a raw datagram stream has no framing to delimit records and is a
/// high-entropy "fully encrypted traffic" DPI red-flag, so it is refused on UDP).
/// Schema checks the data-plane worker runs before binding anything. Public so
/// the `check-config` subcommand (a separate bin crate) reaches the exact same
/// validation, and its verdict cannot drift from a real start.
/// One address a profile will actually listen on — its primary `bind`, or one of its extra
/// `listen` specs.
struct BoundEndpoint {
    host: String,
    port: u16,
    transport: String,
    profile: String,
    /// The spelling from the config, so an error can point at the line the operator wrote.
    label: String,
}

/// Normalise a bind host for comparison: lowercase, IPv6 brackets stripped, and IP literals
/// put in canonical form so `[::]` and `::` (or `010.0.0.1` and `10.0.0.1`) are one address.
fn normalize_bind_host(host: &str) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => h.to_ascii_lowercase(),
    }
}

/// True for an address that means "every address on this host", which therefore overlaps every
/// concrete address on the same port.
fn is_wildcard_bind_host(host: &str) -> bool {
    matches!(host, "" | "*" | "0.0.0.0" | "::")
}

/// Whether two configured bind hosts may claim the same kernel socket address. IPv4 and
/// IPv6 are separate listener spaces because every numeric IPv6 socket is created V6ONLY;
/// consequently `0.0.0.0:443` + `[::]:443` is the canonical dual-stack pair, not a clash.
/// Hostnames remain conservative/opaque because check-config intentionally does no DNS.
fn bind_hosts_overlap(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let left_ip = left.parse::<std::net::IpAddr>().ok();
    let right_ip = right.parse::<std::net::IpAddr>().ok();
    if let (Some(left_ip), Some(right_ip)) = (left_ip, right_ip) {
        if left_ip.is_ipv4() != right_ip.is_ipv4() {
            return false;
        }
        return is_wildcard_bind_host(left) || is_wildcard_bind_host(right);
    }
    // `*`/empty are legacy family-agnostic wildcards. A hostname is only known to
    // overlap the same spelling or such a wildcard; DNS is deliberately not consulted.
    is_wildcard_bind_host(left) || is_wildcard_bind_host(right)
}

/// The `addr:port` the profile's DHCP server binds to.
///
/// `dhcp.listen` defaults to EMPTY, meaning "the profile's tun address" — it used to default
/// to `0.0.0.0:67`, publishing an unauthenticated service on every interface for anyone who
/// merely set `dhcp.enabled = true`. One helper so the preflight collision check and
/// `run_profile` cannot drift apart on what the value means. (Audit 2026-08-04.)
fn dhcp_bind_addr(
    p: &crate::config::server::ProfileConfig,
) -> anyhow::Result<std::net::SocketAddrV4> {
    let configured = p.dhcp.listen.trim();
    let raw = if configured.is_empty() {
        p.tun.address.trim()
    } else {
        configured
    };
    let shown = if configured.is_empty() {
        format!("<default:{}>", p.tun.address.trim())
    } else {
        configured.to_string()
    };

    let address = if let Ok(ip) = raw.parse::<std::net::Ipv4Addr>() {
        std::net::SocketAddrV4::new(ip, 67)
    } else {
        match raw.parse::<std::net::SocketAddr>() {
            Ok(std::net::SocketAddr::V4(address)) => address,
            Ok(std::net::SocketAddr::V6(_)) => anyhow::bail!(
                "profile '{}': dhcp.listen = '{}' must be an IPv4 address with optional port",
                p.name,
                shown
            ),
            Err(error) => anyhow::bail!(
                "profile '{}': invalid dhcp.listen = '{}': {error}; expected IPv4 or IPv4:port",
                p.name,
                shown
            ),
        }
    };
    if address.port() == 0 {
        anyhow::bail!(
            "profile '{}': dhcp.listen = '{}' uses invalid port 0",
            p.name,
            shown
        );
    }
    if address.ip().is_unspecified() {
        anyhow::bail!(
            "profile '{}': dhcp.listen = '{}' publishes an unauthenticated DHCP server on every interface",
            p.name,
            shown
        );
    }
    if address.ip().is_multicast() || address.ip().is_broadcast() {
        anyhow::bail!(
            "profile '{}': dhcp.listen = '{}' is not a bindable unicast IPv4 address",
            p.name,
            shown
        );
    }
    Ok(address)
}

fn dhcp_bind_spec(p: &crate::config::server::ProfileConfig) -> anyhow::Result<String> {
    Ok(dhcp_bind_addr(p)?.to_string())
}

/// Split an already-form-validated `addr:port` spec into a comparable (host, port).
fn split_listen_spec(spec: &str) -> Option<(String, u16)> {
    let addr = spec.trim();
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return Some((sa.ip().to_string(), sa.port()));
    }
    let (host, port) = addr.rsplit_once(':')?;
    Some((normalize_bind_host(host), port.parse().ok()?))
}

/// Longest interface name the kernel will accept, from `IFNAMSIZ` (16) minus the NUL.
const MAX_IFNAME_LEN: usize = 15;
/// Linux TUN/TAP multi-queue ceiling (MAX_TAP_QUEUES).
const MAX_TUN_QUEUES: usize = 256;

fn validate_configured_interface(profile: &str, key: &str, value: &str) -> anyhow::Result<()> {
    let name = value.trim();
    if name.is_empty() {
        return Ok(());
    }
    if name.len() > MAX_IFNAME_LEN
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(char::is_whitespace)
    {
        anyhow::bail!(
            "profile '{}': {} = '{}' is not a valid Linux interface name",
            profile,
            key,
            value
        );
    }
    Ok(())
}

pub fn validate_profiles(config: &ServerConfig) -> anyhow::Result<()> {
    config.validate_profile_aliases()?;
    config.validate_inter_profile_policy()?;
    // Match worker startup in check-config, panel saves and restart preflight.
    if config.profiles.is_empty() {
        anyhow::bail!("no profiles defined in server config");
    }
    if !config.profiles.iter().any(|profile| profile.enabled) {
        anyhow::bail!("all profiles are disabled (enabled = false) — enable at least one");
    }
    config.web.validate_active().map_err(anyhow::Error::msg)?;
    config
        .web
        .validate_auth_admission()
        .map_err(anyhow::Error::msg)?;
    // Both brute-force policies, before anything profile-specific. This function is the
    // one gate every write path shares — `check-config`, worker startup, `PUT /api/config`
    // and `PUT /api/config/raw` all call it — so validating here is what stops a policy
    // that silently cannot rate-limit from reaching disk. (Audit 2026-07-27, C1.)
    config
        .auth
        .brute_force
        .validate("[auth]")
        .map_err(|e| anyhow::anyhow!(e))?;
    if config.web.enabled {
        config
            .web
            .brute_force
            .validate("[web]")
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    let mut seen = std::collections::HashSet::new();
    // Every endpoint this configuration will bind, in declaration order. A Vec rather than a
    // map because the collision rule is not key equality: a wildcard address overlaps every
    // concrete one on the same port, so each new endpoint is compared against all the ones
    // already claimed.
    let mut endpoints: Vec<BoundEndpoint> = Vec::new();

    // The PANEL goes in first, because it is not a profile and it starts EARLIER — the
    // supervisor spawns it before the worker. A panel sitting on a port a profile wants
    // therefore wins, and the worker crash-loops against a port that is taken by the same
    // server; from the outside the panel is fine and the VPN "just doesn't work".
    // (Audit 2026-08-01, §4.)
    if config.web.enabled {
        endpoints.push(BoundEndpoint {
            host: normalize_bind_host(&config.web.bind),
            port: config.web.port,
            transport: "tcp".to_string(),
            profile: "[web]".to_string(),
            label: format!("{}:{}", config.web.bind, config.web.port),
        });
    }
    // tun.name -> profile that claimed it first. Two profiles on one device name is not a
    // cosmetic clash: TUNSETIFF can attach another queue to an existing multi-queue device,
    // splitting traffic between unrelated profile generations. (Audit 2026-08-01, §4.)
    let mut tun_names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // Cross-profile pool collisions are purely a property of this configuration and must not
    // depend on Linux host-state discovery. `preflight::run` deliberately fails open when the
    // `ip` snapshot cannot be read; keeping this check only there allowed two enabled profiles
    // to install competing connected routes and allocate the same client addresses.
    let mut ipv4_pools: Vec<(String, crate::config::server::PoolSubnet)> = Vec::new();
    let mut ipv6_pools: Vec<(String, crate::config::server::Ipv6PoolSubnet)> = Vec::new();
    for p in &config.profiles {
        // Disabled profiles are not bound/served, so their config is not validated
        // here — this lets an operator turn off a profile that would otherwise fail
        // validation (e.g. a half-edited one) without blocking startup.
        if !p.enabled {
            continue;
        }
        if !config.firewall.is_managed() {
            anyhow::ensure!(
                p.tun.device_type == "tun",
                "profile '{}': [server] firewall = external requires tun.device_type = tun",
                p.name
            );
            anyhow::ensure!(
                p.routing.post_up.is_empty() && p.routing.post_down.is_empty(),
                "profile '{}': [server] firewall = external does not run routing.post_up/post_down hooks",
                p.name
            );
            anyhow::ensure!(
                !p.dns.enabled || p.dns.port == 53,
                "profile '{}': [server] firewall = external requires dns.port = 53 when DNS is enabled (no redirect is installed)",
                p.name
            );
        }
        if p.tun.queues > MAX_TUN_QUEUES {
            anyhow::bail!(
                "profile '{}': tun.queues = {} exceeds the kernel limit {}; use 0 for auto or an explicit 1..={}",
                p.name,
                p.tun.queues,
                MAX_TUN_QUEUES,
                MAX_TUN_QUEUES
            );
        }
        if p.name.is_empty() {
            anyhow::bail!("profile has an empty name");
        }
        if !crate::util::is_valid_profile_name(&p.name) {
            anyhow::bail!(
                "profile name {:?} is invalid (must be 1..=128 bytes, without commas, path separators, edge whitespace or control characters)",
                p.name
            );
        }
        if !seen.insert(&p.name) {
            anyhow::bail!("duplicate profile name: '{}'", p.name);
        }
        if p.routing.peer_direct_lan
            && (!p.routing.peer_direct || p.tun.ip_mode == crate::config::server::IpMode::Ipv6)
        {
            anyhow::bail!(
                "profile '{}': routing.peer_direct_lan requires routing.peer_direct and an IPv4 or dual TUN profile",
                p.name
            );
        }
        if p.routing.peer_direct {
            if !p.routing.client_to_client || p.tun.device_type != "tun" {
                anyhow::bail!(
                    "profile '{}': routing.peer_direct requires routing.client_to_client = true and tun.device_type = tun",
                    p.name
                );
            }
            if !cfg!(feature = "experimental-peer-control") {
                anyhow::bail!(
                    "profile '{}': routing.peer_direct requires a binary built with experimental-peer-control",
                    p.name
                );
            }
        }
        if p.roaming.enabled && !cfg!(feature = "experimental-roaming") {
            anyhow::bail!(
                "profile '{}': roaming.enabled = true requires a binary built with experimental-roaming",
                p.name
            );
        }

        if !(crate::config::server::ROAMING_MIN_GRACE_SECS
            ..=crate::config::server::ROAMING_MAX_GRACE_SECS)
            .contains(&p.roaming.grace_secs)
        {
            anyhow::bail!(
                "profile '{}': roaming.grace_secs = {} must be between {} and {}",
                p.name,
                p.roaming.grace_secs,
                crate::config::server::ROAMING_MIN_GRACE_SECS,
                crate::config::server::ROAMING_MAX_GRACE_SECS
            );
        }
        if !(crate::config::server::ROAMING_MIN_ORPHANED
            ..=crate::config::server::ROAMING_MAX_ORPHANED)
            .contains(&p.roaming.max_orphaned)
        {
            anyhow::bail!(
                "profile '{}': roaming.max_orphaned = {} must be between {} and {}",
                p.name,
                p.roaming.max_orphaned,
                crate::config::server::ROAMING_MIN_ORPHANED,
                crate::config::server::ROAMING_MAX_ORPHANED
            );
        }
        if !(crate::config::server::ROAMING_MIN_ORPHAN_BYTES
            ..=crate::config::server::ROAMING_MAX_ORPHAN_BYTES)
            .contains(&p.roaming.max_orphan_bytes)
        {
            anyhow::bail!(
                "profile '{}': roaming.max_orphan_bytes = {} must be between {} and {}",
                p.name,
                p.roaming.max_orphan_bytes,
                crate::config::server::ROAMING_MIN_ORPHAN_BYTES,
                crate::config::server::ROAMING_MAX_ORPHAN_BYTES
            );
        }

        // `tun.name` reaches the kernel through an ioctl that copies only the first 15 bytes
        // (IFNAMSIZ - 1). A longer name therefore CREATED a truncated device and every
        // follow-up `ip ... dev <full name>` then failed against a device that does not exist —
        // late, one command at a time, with the interface already half configured. And two
        // profiles sharing a name is worse than a clash: TUNSETIFF may attach the second
        // profile to the first one's multi-queue device and split packets between them.
        // Neither was checked anywhere. (Audit 2026-08-01, §4.)
        let tun_name = p.tun.name.trim();
        if tun_name.is_empty() {
            anyhow::bail!("profile '{}': tun.name is empty", p.name);
        }
        if tun_name.len() > MAX_IFNAME_LEN {
            // Cut on a CHARACTER boundary, not a byte one. `&tun_name[..15]` panics outright
            // when byte 15 lands inside a multi-byte code point — eight Cyrillic letters is
            // sixteen bytes — and this validator runs inside `PUT /api/config`, so a name typed
            // into the panel could take the request handler down instead of being rejected.
            // (Audit 2026-08-01, §P2.)
            let kept: String = tun_name
                .char_indices()
                .take_while(|(i, c)| i + c.len_utf8() <= MAX_IFNAME_LEN)
                .map(|(_, c)| c)
                .collect();
            anyhow::bail!(
                "profile '{}': tun.name '{}' is {} bytes — the kernel keeps only the first {}, \
                 so the device would be created as '{}' and every later `ip ... dev {}` would \
                 fail",
                p.name,
                tun_name,
                tun_name.len(),
                MAX_IFNAME_LEN,
                kept,
                tun_name
            );
        }
        if tun_name.contains('/') || tun_name.contains(char::is_whitespace) {
            anyhow::bail!(
                "profile '{}': tun.name '{}' contains a space or '/' — not a valid interface name",
                p.name,
                tun_name
            );
        }
        if let Some(other) = tun_names.insert(tun_name.to_string(), p.name.clone()) {
            anyhow::bail!(
                "profiles '{}' and '{}' both use tun.name '{}' — starting the second one \
                 could attach it to the first one's multi-queue device",
                other,
                p.name,
                tun_name
            );
        }
        if config.firewall.is_managed()
            && p.tun.ip_mode == crate::config::server::IpMode::Ipv6
            && p.routing.nat.enabled
        {
            anyhow::bail!(
                "profile '{}': routing.nat.enabled controls IPv4 NAT44 and cannot be enabled when tun.ip_mode = ipv6; use routing.ipv6.mode = manual, route or nat66",
                p.name
            );
        }
        if config.firewall.is_managed() && p.routing.nat.enabled {
            if let Some(name) = nat::nat44_interface(&p.routing.nat.interface) {
                anyhow::ensure!(
                    !name.is_empty(),
                    "profile '{}': missing interface after if:",
                    p.name
                );
                validate_configured_interface(&p.name, "routing.nat.interface", name)?;
            }
        }
        if p.routing.ipv6.mode != crate::config::server::Ipv6RoutingMode::Off
            && (config.firewall.is_managed()
                || p.routing.ipv6.ndp_proxy != crate::config::server::Ipv6NdpProxyMode::Off)
        {
            validate_configured_interface(
                &p.name,
                "routing.ipv6.interface",
                &p.routing.ipv6.interface,
            )?;
        }
        if p.routing.ipv6.ndp_proxy != crate::config::server::Ipv6NdpProxyMode::Off {
            validate_configured_interface(
                &p.name,
                "routing.ipv6.ndp_proxy_interface",
                &p.routing.ipv6.ndp_proxy_interface,
            )?;
        }

        // `perf.tun.read_buffer_size` is the exact size of the buffer each queue reads a TUN
        // frame into, and it was parsed as a bare `usize` with no bounds at all — the only
        // limit anywhere was `min="1500"` on the panel's number input, which a hand-written
        // config or `PUT /api/config/raw` never sees. Zero is the worst of them: `read()` into
        // an empty buffer returns Ok(0), the reader takes that for EOF and the profile's data
        // plane stops with no error. Anything below the MTU silently truncates every packet
        // that fills the interface. (Audit 2026-08-01, §3.)
        let is_tap = p.tun.device_type.eq_ignore_ascii_case("tap");
        // TAP frames carry a 14-byte Ethernet header on top of the IP MTU.
        let min_buf = p.tun.mtu.max(0) as usize + if is_tap { 14 } else { 0 };
        if p.performance.tun.read_buffer_size < min_buf {
            anyhow::bail!(
                "profile '{}': perf.tun.read_buffer_size = {} is smaller than {} ({} mtu {}{}) \
                 — every frame that fills the interface would be truncated, and 0 reads as EOF \
                 and stops the data plane",
                p.name,
                p.performance.tun.read_buffer_size,
                min_buf,
                if is_tap { "TAP" } else { "TUN" },
                p.tun.mtu,
                if is_tap { " + 14 ethernet" } else { "" }
            );
        }
        // The buffer is allocated PER QUEUE, and queues default to one per core, so an absurd
        // value is a multiplied allocation. 1 MiB is far above any real frame.
        const MAX_TUN_READ_BUFFER: usize = 1024 * 1024;
        if p.performance.tun.read_buffer_size > MAX_TUN_READ_BUFFER {
            anyhow::bail!(
                "profile '{}': perf.tun.read_buffer_size = {} exceeds {} — this is allocated \
                 once per TUN queue (default: one per core)",
                p.name,
                p.performance.tun.read_buffer_size,
                MAX_TUN_READ_BUFFER
            );
        }
        // The receive controller has a smaller 16 MiB automatic ceiling. Explicit values
        // remain fixed operator overrides, but still need a hard per-socket bound: UDP uses
        // one SO_REUSEPORT socket per worker, so a typo here is multiplied by the queue count.
        for (field, value) in [
            (
                "perf.udp.recv_buffer_size",
                p.performance.udp.recv_buffer_size,
            ),
            (
                "perf.udp.send_buffer_size",
                p.performance.udp.send_buffer_size,
            ),
        ] {
            if value > crate::transport_core::udp_buffer::MAX_CONFIGURED_SOCKET_BUFFER_BYTES {
                anyhow::bail!(
                    "profile '{}': {field} = {value} exceeds the per-socket UDP buffer limit {}",
                    p.name,
                    crate::transport_core::udp_buffer::MAX_CONFIGURED_SOCKET_BUFFER_BYTES
                );
            }
        }
        // Reject unknown bind.transport / obf.mode outright. Both are plain
        // Strings compared verbatim elsewhere: an unrecognised transport parses
        // via `.unwrap_or(Tcp)` (a typo silently binds TCP) and an unrecognised
        // mode falls through the plain/obfs branches to the fake-tls default —
        // so `obf.mode = "realty-tls"` would silently run fake-tls. Fail loud.
        // Accepted transports: tcp, udp (TransportProtocol::from_str).
        if !matches!(p.bind.transport.as_str(), "tcp" | "udp") {
            anyhow::bail!(
                "profile '{}': unknown bind.transport '{}' — expected 'tcp' or 'udp'",
                p.name,
                p.bind.transport
            );
        }
        // The same class as bind.transport / obf.mode above, and left unguarded: these are
        // compared verbatim against ONE literal at the use site, so anything else silently
        // selects the other branch. `obf.fronting = "webscoket"` drops the WebSocket
        // handshake the profile was configured for (and the peer then disagrees about the
        // wire), `tun.device_type = "tapp"` quietly creates a TUN, and
        // `dns.upstream_protocol = "tls"` — a value the docs advertise — falls back to
        // plaintext UDP while looking like DoT. (Audit 2026-07-29, #23.)
        // The PRIMARY bind, which the extra-listener check below never covered. `bind.port = 0`
        // was accepted and produced an ephemeral port while clients are handed the configured
        // zero; a hostname passed this early check and was then rejected far later, because
        // SO_REUSEPORT needs a numeric SocketAddr. (Audit 2026-08-01, §5.)
        if p.bind.port == 0 {
            anyhow::bail!(
                "profile '{}': bind.port = 0 would listen on an ephemeral port that no client                  can be told about — set the port you publish",
                p.name
            );
        }
        if p.bind.transport == "udp" && p.bind.address.trim().parse::<std::net::IpAddr>().is_err() {
            anyhow::bail!(
                "profile '{}': bind.address = '{}' is a hostname, but a UDP profile binds with                  SO_REUSEPORT and needs a numeric address — use an IP (0.0.0.0 or :: for all)",
                p.name,
                p.bind.address
            );
        }

        if p.obfuscation.quic.enabled {
            if p.bind.transport == "udp" {
                log::warn!(
                    "profile '{}': obf.quic.enabled selects quic-shape compatibility masking, \
                     not a real QUIC/HTTP/3 state machine and not maximum stealth; use a TCP \
                     reality-tls profile for hostile DPI",
                    p.name
                );
            } else {
                log::warn!(
                    "profile '{}': obf.quic.enabled has no effect on a TCP listener",
                    p.name
                );
            }
        }

        // Extra `listen` specs. The runtime parses these too and logs an error for a malformed
        // one, but only once the profile is already starting — so `check-config` passed on a
        // config whose second listener could never bind, and the operator learned about it from
        // a log line on a live server (or not at all). Validate here so the command and a real
        // start agree. (Audit 2026-07-30, #6.)
        for spec in &p.bind.listen {
            if validate_listen_addr(spec).is_none() {
                anyhow::bail!(
                    "profile '{}': malformed listen '{}' — expected a bare `addr:port` \
                     (IPv6 in brackets, e.g. `[::]:443`) with a non-zero port",
                    p.name,
                    spec
                );
            }
        }

        // Two listeners on the SAME endpoint is not a harmless duplicate. On UDP the sockets
        // are opened with SO_REUSEPORT, so the bind SUCCEEDS and the kernel then flow-hashes
        // datagrams across profiles with different keys, users and pools — handshakes fail at
        // random and a client can land in the wrong profile entirely. On TCP the second bind
        // simply loses. Neither is discoverable from the logs. (Audit 2026-08-01, §5.)
        //
        // Only the PRIMARY endpoint used to be entered here; the extra `listen` specs were
        // checked for form and then dropped, so `primary <-> extra` and `extra <-> extra`
        // collisions were invisible — including a profile colliding with ITSELF by repeating
        // its own bind address in `listen`. Every endpoint the profile will actually bind goes
        // in. (Audit 2026-08-01, §2.)
        //
        // Hostname/IP equivalence is deliberately NOT resolved: `check-config` must work on a
        // machine that cannot reach DNS, and a resolver answer at validation time need not be
        // the answer at bind time. Two spellings of one host therefore still slip through.
        let transport = p.bind.transport.clone();
        let mut profile_endpoints: Vec<(String, u16, String, String)> = vec![(
            normalize_bind_host(&p.bind.address),
            p.bind.port,
            transport.clone(),
            format!("bind {}:{}", p.bind.address, p.bind.port),
        )];
        for spec in &p.bind.listen {
            if let Some((host, port)) = split_listen_spec(spec) {
                profile_endpoints.push((
                    host,
                    port,
                    transport.clone(),
                    format!("listen {}", spec.trim()),
                ));
            }
        }
        // The profile's SERVICES bind too, and they were never checked against anything. Two
        // profiles each running a resolver on the same address, or — far likelier — two with
        // DHCP left at its `0.0.0.0:67` default, both passed validation; the second bind then
        // failed inside a detached task and was logged once, so the profile came up serving
        // clients that never got a lease. (Audit 2026-08-01, §4.)
        if p.dns.enabled {
            if p.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
                let dns_host = normalize_bind_host(&p.dns.listen);
                // Both transports: the resolver now serves TCP as well (RFC 7766).
                for t in ["udp", "tcp"] {
                    profile_endpoints.push((
                        dns_host.clone(),
                        p.dns.port,
                        t.to_string(),
                        format!("dns {}:{}", p.dns.listen, p.dns.port),
                    ));
                }
            }
            if p.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
                if let Some(listen_ipv6) = p.dns.listen_ipv6.as_deref() {
                    let dns_host = normalize_bind_host(listen_ipv6);
                    for transport in ["udp", "tcp"] {
                        profile_endpoints.push((
                            dns_host.clone(),
                            p.dns.port,
                            transport.to_string(),
                            format!("dns [{}]:{}", listen_ipv6.trim(), p.dns.port),
                        ));
                    }
                }
            }
        }
        if p.dhcp.enabled {
            // Mirror the runtime's own normalisation: `run_profile` appends `:67` when the
            // value carries no port. Reading the raw string instead meant a bare
            // `dhcp.listen = 10.0.0.1` produced no endpoint at all, so the very collision this
            // map exists to catch — two profiles on the DHCP default — slipped through
            // whenever the operator wrote the address without a port.
            // (Audit 2026-08-01, §2.)
            let spec = dhcp_bind_spec(p)?;
            if let Some((host, port)) = split_listen_spec(&spec) {
                profile_endpoints.push((host, port, "udp".to_string(), format!("dhcp {spec}")));
            }
        }
        for (host, port, transport, label) in profile_endpoints {
            if let Some(other) = endpoints.iter().find(|e| {
                // A wildcard covers every address on the box, so `0.0.0.0:443` collides with
                // `1.2.3.4:443` just as surely as with another `0.0.0.0:443`.
                e.port == port && e.transport == transport && bind_hosts_overlap(&e.host, &host)
            }) {
                anyhow::bail!(
                    "'{}' ({}) and '{}' ({}) both bind port {}/{} on overlapping addresses — \
                     on UDP SO_REUSEPORT lets both succeed and the kernel then splits clients \
                     between them at random",
                    other.profile,
                    other.label,
                    p.name,
                    label,
                    port,
                    transport
                );
            }
            endpoints.push(BoundEndpoint {
                host,
                port,
                transport,
                profile: p.name.clone(),
                label,
            });
        }
        if p.bind.transport == "tcp"
            && p.obfuscation.mode == "obfs"
            && p.obfuscation.fronting == "websocket"
        {
            if let Some(host) = &p.obfuscation.ws_host {
                if !crate::config::share::valid_websocket_host(host) {
                    anyhow::bail!(
                        "profile '{}': obf.ws.host must be a DNS hostname or bare IP address, not a TLS SNI marker",
                        p.name
                    );
                }
            }
        }
        // Fronting wraps only the `obfs` nonce exchange. Other wire modes neither expose
        // nor consume this field, so retain a dormant value losslessly and validate it
        // when the operator switches the profile to obfs.
        if p.obfuscation.mode == "obfs"
            && !matches!(p.obfuscation.fronting.as_str(), "websocket" | "none")
        {
            anyhow::bail!(
                "profile '{}': unknown obf.fronting '{}' — expected 'websocket' or 'none'",
                p.name,
                p.obfuscation.fronting
            );
        }
        if !matches!(p.tun.device_type.as_str(), "tun" | "tap") {
            anyhow::bail!(
                "profile '{}': unknown tun.device_type '{}' — expected 'tun' or 'tap'",
                p.name,
                p.tun.device_type
            );
        }
        if p.dns.enabled && !matches!(p.dns.upstream_protocol.as_str(), "udp" | "tcp") {
            anyhow::bail!(
                "profile '{}': unknown dns.upstream_protocol '{}' — expected 'udp' or 'tcp' \
                 (DoT/'tls' is not implemented; it would silently send plaintext UDP)",
                p.name,
                p.dns.upstream_protocol
            );
        }
        // Accepted server wire modes: plain, obfs, fake-tls (matched in
        // handler.rs / udp_handler.rs); reality-tls is honoured as a fake-tls
        // profile driven by obf.tls.reality_proxy (see server-multiprofile.conf).
        if !matches!(
            p.obfuscation.mode.as_str(),
            "plain" | "obfs" | "fake-tls" | "reality-tls"
        ) {
            anyhow::bail!(
                "profile '{}': unknown obf.mode '{}' — expected 'fake-tls', 'obfs', \
                 'plain' or 'reality-tls'",
                p.name,
                p.obfuscation.mode
            );
        }
        let perf = &p.performance.connection;
        if perf.handshake_timeout_secs == 0 || perf.max_clients == 0 {
            anyhow::bail!(
                "profile '{}': perf.connection.handshake_timeout_secs and \
                 perf.connection.max_clients must be > 0; remove an explicit zero to use \
                 the baseline default, or set a positive value",
                p.name
            );
        }
        // The pre-auth flood limiter has to have a working range too.
        //
        // `RateLimiter::new` takes these straight from the config with no bounds, and
        // nothing validated them — the neighbouring check above covers only
        // handshake_timeout_secs and max_clients. `window_secs = 0` makes
        // `now.duration_since(t) > ZERO` true for every recorded attempt, so the deque
        // empties on each call and the limiter always passes; `max_attempts = 0` makes it
        // never pass. This is the ONLY per-source-IP gate ahead of authentication, on TCP
        // accept and on every UDP datagram alike, and `qeli check-config` reported OK either
        // way because `parse_or` accepts a plain 0. `BruteForceConfig::validate` was written
        // for exactly this class of "a zero silently disables the control"; it just never
        // covered ConnectionConfig. (Audit 2026-08-04.)
        if perf.new_session_rate_max == 0 || perf.new_session_rate_window_secs == 0 {
            anyhow::bail!(
                "profile '{}': performance.connection.new_session_rate_max = {} and                  new_session_rate_window_secs = {} — a zero in either one silently DISABLES the                  only pre-authentication rate limit (0 attempts never passes; a 0-second window                  always does). Use real values, e.g. 30 attempts / 10 seconds.",
                p.name,
                perf.new_session_rate_max,
                perf.new_session_rate_window_secs
            );
        }
        p.obfuscation
            .recordizer
            .validate(&format!("profile '{}' obf.recordizer", p.name))?;
        // Heartbeat knobs drive timing and sizing, and the server also PUSHES them to
        // clients, yet nothing range-checked them. The arithmetic itself is now
        // overflow-safe at every use site, but absurd values are still nonsense: a jitter
        // at/above the interval makes the beat aperiodic to the point of meaningless, and
        // a zero interval with the beat enabled is a contradiction. Reject where the
        // config is authored rather than papering over it at runtime.
        let hb = &p.obfuscation.heartbeat;
        if hb.enabled {
            if hb.interval_ms == 0 {
                anyhow::bail!(
                    "profile '{}': obf.heartbeat.interval_ms must be > 0 when the heartbeat \
                     is enabled (set enabled = false to turn it off)",
                    p.name
                );
            }
            // A jitter at/above the interval makes the beat meaningless; cap it there.
            if hb.jitter_ms >= hb.interval_ms {
                anyhow::bail!(
                    "profile '{}': obf.heartbeat.jitter_ms ({}) must be smaller than \
                     interval_ms ({})",
                    p.name,
                    hb.jitter_ms,
                    hb.interval_ms
                );
            }
            // Leave room for the +32 cover-padding sizing adds AND for the record-format
            // ceiling. The former u16-only check accepted heartbeats that encryption could
            // never put on the wire.
            let max_heartbeat_data =
                u16::try_from(crate::protocol::packet::MAX_TUNNEL_MTU - 32).unwrap();
            if hb.data_size_bytes > max_heartbeat_data {
                anyhow::bail!(
                    "profile '{}': obf.heartbeat.data_size_bytes ({}) must be <= {}",
                    p.name,
                    hb.data_size_bytes,
                    max_heartbeat_data
                );
            }
        }
        // The same treatment for the rest of the obfuscation block. Heartbeat was validated
        // and these were not, so a nonsensical value was accepted at load and only showed up
        // as behaviour nobody could explain: an inverted min/max silently disables the
        // feature, `max_fragments_per_packet = 0` leaves the fragmenter with nowhere to put
        // the packet, and a probability outside 0..=1 (or NaN, which every comparison
        // answers `false` to) makes padding fire always or never. Reject where the config is
        // authored. (Audit 2026-07-29, #24.)
        let pad = &p.obfuscation.padding;
        if pad.enabled {
            if pad.min_bytes > pad.max_bytes {
                anyhow::bail!(
                    "profile '{}': obf.padding.min_bytes ({}) must be <= max_bytes ({})",
                    p.name,
                    pad.min_bytes,
                    pad.max_bytes
                );
            }
            if !(pad.probability.is_finite() && (0.0..=1.0).contains(&pad.probability)) {
                anyhow::bail!(
                    "profile '{}': obf.padding.probability ({}) must be a number in 0.0..=1.0",
                    p.name,
                    pad.probability
                );
            }
        }
        let frag = &p.obfuscation.fragmentation;
        if frag.enabled {
            if frag.min_chunk_size == 0 || frag.min_chunk_size > frag.max_chunk_size {
                anyhow::bail!(
                    "profile '{}': obf.fragmentation.min_chunk_size ({}) must be > 0 and \
                     <= max_chunk_size ({})",
                    p.name,
                    frag.min_chunk_size,
                    frag.max_chunk_size
                );
            }
            if frag.max_fragments_per_packet == 0 {
                anyhow::bail!(
                    "profile '{}': obf.fragmentation.max_fragments_per_packet must be > 0 \
                     (set enabled = false to turn fragmentation off)",
                    p.name
                );
            }
        }
        let norm = &p.obfuscation.traffic_normalization;
        if norm.enabled && (norm.round_sizes.is_empty() || norm.round_sizes.contains(&0)) {
            anyhow::bail!(
                "profile '{}': obf.traffic_normalization.round_sizes must be non-empty and \
                 carry no zero (set enabled = false to turn normalization off)",
                p.name
            );
        }
        let sh = &p.obfuscation.traffic_shaping;
        if sh.enabled {
            if sh.idle_gap_min_ms > sh.idle_gap_max_ms {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.idle_gap_min_ms ({}) must be <= \
                     idle_gap_max_ms ({})",
                    p.name,
                    sh.idle_gap_min_ms,
                    sh.idle_gap_max_ms
                );
            }
            if sh.idle_gap_mean_ms == 0 {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.idle_gap_mean_ms must be > 0 when \
                     shaping is enabled",
                    p.name
                );
            }
            if sh.min_size > sh.max_size {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.min_size ({}) must be <= max_size ({})",
                    p.name,
                    sh.min_size,
                    sh.max_size
                );
            }
            if sh.budget_bytes_per_sec < u32::from(sh.max_size) {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.budget_bytes_per_sec ({}) must be at least max_size ({}) so each scheduled cover record can be emitted",
                    p.name,
                    sh.budget_bytes_per_sec,
                    sh.max_size
                );
            }
            if usize::from(sh.max_size) > crate::protocol::packet::MAX_TUNNEL_MTU {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.max_size ({}) must be <= {}",
                    p.name,
                    sh.max_size,
                    crate::protocol::packet::MAX_TUNNEL_MTU
                );
            }
            if sh.budget_bytes_per_sec == 0 {
                anyhow::bail!(
                    "profile '{}': obf.traffic_shaping.budget_bytes_per_sec must be > 0 when \
                     shaping is enabled (0 sends no cover at all)",
                    p.name
                );
            }
        }
        // Validate the obfuscation parameters included in AuthOK.
        // This shared contract also covers fields that are harmless while disabled but become
        // runtime inputs as soon as the corresponding pushed feature is enabled.
        crate::config::PushedObf {
            padding: p.obfuscation.padding.clone(),
            heartbeat: p.obfuscation.heartbeat.clone(),
            traffic_normalization: p.obfuscation.traffic_normalization.clone(),
            traffic_shaping: p.obfuscation.traffic_shaping.clone(),
            recordizer: Some(p.obfuscation.recordizer.clone()),
            tcp_legacy_socket_batch: false,
            tcp_recordizer_socket_batch: false,
        }
        .validate(&format!("profile '{}' obf", p.name))?;

        // UDP has no FIN/RST. With every liveness source disabled and an unlimited idle
        // timeout, a vanished client can never be distinguished from a quiet one and keeps
        // its address/max_clients slot forever. Require at least one bounded reaper signal.
        if p.bind.transport == "udp" && !hb.enabled && !sh.enabled && perf.idle_timeout_secs == 0 {
            anyhow::bail!(
                "profile '{}': UDP cannot combine heartbeat=false, traffic_shaping=false and idle_timeout_secs=0; enable heartbeat/shaping or set a finite idle timeout so dead sessions release their IP and client slot",
                p.name
            );
        }
        // TCP normally has kernel keepalive as its final dead-peer detector. If an operator
        // explicitly disables that as well as application liveness and the idle reaper, a
        // vanished half-open peer can retain an address and max_clients slot indefinitely.
        if p.bind.transport == "tcp"
            && !hb.enabled
            && !sh.enabled
            && perf.idle_timeout_secs == 0
            && p.performance.tcp.keepalive_secs == 0
        {
            anyhow::bail!(
                "profile '{}': TCP cannot combine heartbeat=false, traffic_shaping=false, \
                 idle_timeout_secs=0 and perf.tcp.keepalive_secs=0; enable one liveness/reaper \
                 mechanism so dead sessions release their IP and client slot",
                p.name
            );
        }
        if p.obfuscation.mode == "plain" && p.bind.transport == "udp" {
            anyhow::bail!(
                "profile '{}': plain (raw) wire mode is TCP-only — set bind.transport = tcp",
                p.name
            );
        }
        // reality-tls on UDP is a profile that cannot do what its name says. REALITY wraps
        // the tunnel in a REAL TLS 1.3 session, which is a TCP stream; the UDP handler has no
        // such transport and falls through to fake-tls/obfs datagram framing. So the profile
        // started, reported itself as reality-tls, and put no genuine TLS on the wire at all
        // — the operator believes they have the strongest masking available and has the
        // weakest. Only `plain` was rejected here. (Audit 2026-07-29, #18.)
        //
        // The note here used to add that "the iOS client already refuses both combinations",
        // which was not true of any client: all four checked `proto` and `mode` separately and
        // never the pair. They refuse both now, so this end is no longer the strict one on its
        // own. (Audit 2026-08-03, P2.)
        if p.obfuscation.mode == "reality-tls" && p.bind.transport == "udp" {
            anyhow::bail!(
                "profile '{}': reality-tls is TCP-only — it terminates a real TLS session, \
                 which UDP cannot carry. Use bind.transport = tcp, or obfs for a UDP profile",
                p.name
            );
        }
        if p.obfuscation.multipath.enabled
            && !(1..=crate::config::server::MULTIPATH_MAX_STREAMS)
                .contains(&p.obfuscation.multipath.max_streams)
        {
            anyhow::bail!(
                "profile '{}': obf.multipath.max_streams must be in 1..={} when multipath is enabled",
                p.name,
                crate::config::server::MULTIPATH_MAX_STREAMS
            );
        }
        // Multipath/bonding on a UDP profile is a silent no-op: the UDP handler
        // forces max_streams=1 (UDP has no head-of-line blocking to bond around),
        // so a client that enabled it still gets one stream. Warn rather than fail
        // so a profile copied from a TCP one still starts.
        if p.obfuscation.multipath.enabled && p.bind.transport == "udp" {
            log::warn!(
                "profile '{}': obf.multipath.enabled has no effect on a UDP transport \
                 (stream bonding is TCP-only; the server caps UDP sessions at 1 stream)",
                p.name
            );
        }
        // AmneziaWG junk (obf.awg) is prepended before the handshake on TCP only in
        // the obfs wire mode (protocol::obfs), and on UDP in every mode (jc junk
        // datagrams). It has no effect ONLY on a TCP fake-tls/reality-tls profile:
        // there the client must send a real TLS ClientHello first, so junk would break
        // the mimicry and the handshake never emits it. Warn (don't fail) so the
        // operator doesn't rely on masking that isn't happening; the share link/QR
        // also omits awg for those profiles.
        if p.obfuscation.awg.enabled && p.obfuscation.mode != "obfs" && p.bind.transport != "udp" {
            log::warn!(
                "profile '{}': obf.awg.enabled has no effect on a TCP '{}' profile \
                 (AmneziaWG junk is sent only on TCP obfs and any UDP mode; a TCP \
                 fake-tls/reality-tls handshake never emits it). Use an obfs or UDP \
                 profile, or remove it.",
                p.name,
                p.obfuscation.mode
            );
        }
        // An empty obfs_key would derive a publicly-computable constant key
        // (SHA256("qeli-obfs-key-v1"‖"")) on TCP, and silently disable obfuscation
        // on UDP — either way the obfs wire mode gives zero DPI resistance while
        // looking configured. Refuse to start so the operator notices.
        if p.obfuscation.mode == "obfs" && p.obfuscation.obfs_key.trim().is_empty() {
            anyhow::bail!(
                "profile '{}': obfs wire mode requires a non-empty obfuscation.obfs_key \
                 (an empty key is publicly derivable → no DPI resistance)",
                p.name
            );
        }
        // REALITY proper requires at least one short_id: with an empty list the
        // server falls back to the legacy "no ALPN" heuristic (reality.rs), which an
        // active prober trivially defeats — it would receive the qeli handshake
        // instead of being transparently bridged to `dest`, unmasking the server.
        // Fail loud rather than start a REALITY profile with no crypto token. (An
        // all-blank list — e.g. `short_ids = [""]` — counts as empty.)
        let rp = &p.obfuscation.tls.reality_proxy;
        // `obf.mode` does not TURN ON any of this — that is the whole problem it creates.
        //
        // The runtime picks the REALITY path from `reality_proxy.enabled` and genuine TLS from
        // `real_tls`; the mode string only labels the profile. So `mode = reality-tls` with
        // either flag off started happily, called itself reality-tls in every log and in the
        // panel, and put plain fake-TLS on the wire — the operator believes they have the
        // strongest masking available and has the weakest, which is exactly the failure the
        // udp+reality-tls rule below exists to prevent, one level up.
        //
        // The converse pairing is legitimate and stays allowed: `mode = fake-tls` WITH
        // reality_proxy is the shipped "REALITY token, fake-TLS inner" variant
        // (server-multiprofile.conf) and `fake-tls` + real_tls is server-maxobf.conf. Only the
        // NAME is being held to its promise here. (Audit 2026-08-03, P2.)
        // The hand-rolled REALITY terminator deliberately borrows the decoy's certificate
        // without its private key, so that outer certificate is camouflage rather than an
        // authentication boundary. The inner pinned static key is the real server identity;
        // require the KDF to bind it into every real-TLS session instead of permitting a
        // configuration whose only remaining authentication guarantee is accidentally weaker.
        if rp.enabled && rp.real_tls && !config.auth.bind_static_to_session {
            anyhow::bail!(
                "profile '{}': REALITY real-TLS requires auth.bind_static_to_session = true —                  the borrowed outer certificate is camouflage, so the pinned static identity                  must be bound into the inner session keys",
                p.name
            );
        }
        if p.obfuscation.mode == "reality-tls" && !rp.enabled {
            anyhow::bail!(
                "profile '{}': obf.mode = reality-tls but obf.tls.reality_proxy.enabled is \
                 false — the mode name turns nothing on, so this profile is plain fake-TLS \
                 while calling itself REALITY. Set reality_proxy.enabled = true (with \
                 short_ids), or set obf.mode = fake-tls",
                p.name
            );
        }
        // A WARNING, not a refusal, and the asymmetry is deliberate.
        //
        // `reality-tls` + REALITY + `real_tls = false` is a coherent profile — REALITY token
        // detection with a fake-TLS inner handshake — that the shipped examples spell
        // `obf.mode = fake-tls` (server-multiprofile.conf). So the name overstates the wire
        // without lying about what runs, and refusing it would stop an existing server from
        // booting after an upgrade over a naming convention. The case above is different: with
        // reality_proxy off, NOTHING about REALITY is on and the label is simply false.
        if p.obfuscation.mode == "reality-tls" && !rp.real_tls {
            log::warn!(
                "profile '{}': obf.mode = reality-tls with reality_proxy.real_tls = false — no \
                 genuine TLS session is terminated, so the wire carries the fake-TLS handshake \
                 a TLS-state-machine DPI can spot. Set real_tls = true for what the name \
                 promises, or obf.mode = fake-tls for what this actually is",
                p.name
            );
        }
        // REALITY reads a TLS ClientHello. `obfs` and `plain` never send one, so the token has
        // nowhere to live and the setting is inert — the profile advertises active-probe
        // resistance it does not have.
        if rp.enabled && !matches!(p.obfuscation.mode.as_str(), "fake-tls" | "reality-tls") {
            anyhow::bail!(
                "profile '{}': obf.tls.reality_proxy.enabled with obf.mode = '{}' — REALITY \
                 identifies clients by a token in the TLS ClientHello, which this mode never \
                 sends, so the setting does nothing. Use fake-tls or reality-tls",
                p.name,
                p.obfuscation.mode
            );
        }
        // Same reasoning across transports: the UDP handler has no ClientHello to read.
        // `mode = reality-tls` on UDP is caught below; this catches the fake-tls spelling.
        if rp.enabled && p.bind.transport == "udp" {
            anyhow::bail!(
                "profile '{}': obf.tls.reality_proxy.enabled on a UDP profile — REALITY \
                 inspects a TLS ClientHello, which the datagram path never carries, so the \
                 setting is inert. Use bind.transport = tcp, or obfs for a UDP profile",
                p.name
            );
        }
        if rp.enabled && rp.short_ids.iter().all(|s| s.trim().is_empty()) {
            anyhow::bail!(
                "profile '{}': reality_proxy.enabled requires at least one non-empty \
                 obf.tls.reality_proxy.short_ids entry — an empty list falls back to the \
                 trivially-probeable ALPN-absence heuristic (no active-probe resistance)",
                p.name
            );
        }
        if rp.enabled && rp.target.trim().is_empty() {
            anyhow::bail!(
                "profile '{}': reality_proxy.enabled requires a non-empty \
                 obf.tls.reality_proxy.target for probe/decoy traffic",
                p.name
            );
        }
        if rp.enabled && rp.target_port == 0 {
            anyhow::bail!(
                "profile '{}': obf.tls.reality_proxy.target_port = 0 cannot reach a \
                 probe/decoy backend — set its real TCP port",
                p.name
            );
        }
        if rp.enabled && rp.peek_timeout_ms < crate::config::server::REALITY_MIN_PEEK_TIMEOUT_MS {
            anyhow::bail!(
                "profile '{}': reality_proxy.peek_timeout_ms must be at least {} ms when REALITY is enabled",
                p.name,
                crate::config::server::REALITY_MIN_PEEK_TIMEOUT_MS
            );
        }
        // A NON-EMPTY but unusable list is just as dangerous, and used to be silent: the
        // lenient hex parser dropped every non-hex character, so `short_ids = zzzz` became
        // all-zeros and matched any client whose short_id was equally malformed. The
        // allow-list now skips entries that don't parse (server/reality.rs), which would
        // leave such a profile quietly rejecting everyone — so refuse to start instead and
        // say which entry is at fault. (Audit 2026-07-27, C8.)
        if rp.enabled {
            let bad: Vec<&str> = rp
                .short_ids
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && crate::crypto::reality::parse_short_id(s).is_none())
                .collect();
            if !bad.is_empty() {
                anyhow::bail!(
                    "profile '{}': obf.tls.reality_proxy.short_ids contains unusable \
                     entries {:?} — each must be 1..=16 hex digits (0-9a-f, optionally \
                     separated by ':' or '-') and must not be all zeros. Generate one with \
                     `openssl rand -hex 8`",
                    p.name,
                    bad
                );
            }
        }
        // REALITY camouflages as a real TLS site (mimicking its cert + ServerHello by
        // SNI); a bare-IP target can't present a matching hostname, weakening the
        // disguise. Warn (don't fail — an operator may have a reason).
        if rp.enabled && rp.target.parse::<IpAddr>().is_ok() {
            log::warn!(
                "profile '{}': reality_proxy.target '{}' is a bare IP — REALITY mimics a real \
                 TLS site, so a hostname (e.g. www.microsoft.com) is recommended for camouflage",
                p.name,
                rp.target
            );
        }
        // fake-tls as the OUTER wire mode emits a plaintext Certificate/Finished right
        // after ServerHello, where real TLS 1.3 would send encrypted application_data —
        // a TLS-state-machine DPI distinguishes it. It is fine only as the INNER
        // handshake wrapped in real TLS (reality_proxy.real_tls). Warn otherwise so an
        // operator on a hostile network picks reality-tls or obfs instead.
        if p.obfuscation.mode == "fake-tls" && !(rp.enabled && rp.real_tls) {
            // reality-tls wraps the tunnel in a REAL TLS session, which is TCP-only — on a
            // UDP profile it cannot be enabled at all, so advertising it there sends the
            // operator chasing a setting that does not apply. obfs works on both.
            let remedy = if p.bind.transport == "udp" {
                "Prefer obfs on hostile networks (reality-tls is TCP-only and cannot be used \
                 on a UDP profile)."
            } else {
                "Prefer reality-tls (obf.tls.reality_proxy.real_tls=true + handrolled=true) \
                 or obfs on hostile networks."
            };
            // A QUIC-masked profile still puts those records on the wire verbatim — the QUIC
            // layer only prepends a header, it does not encrypt — so the warning stands; only
            // the envelope a DPI has to look inside differs.
            log::warn!(
                "profile '{}': wire mode 'fake-tls' has LOW DPI resistance (plaintext TLS \
                 handshake records on the wire). {}",
                p.name,
                remedy
            );
        }

        // Address fields. The worker parses these only once it STARTS the profile
        // (`run_profile`: `IpPool::new_with_tun`, `TunInterface::set_address`), so nothing here
        // caught a typo: `check-config` answered OK / rc=0 and the worker then died on
        // every respawn — `invalid CIDR`, `invalid CIDR prefix (>32)`, or `ip` rejecting
        // the address with "any valid prefix is expected". The panel's save path calls
        // this function too, so an admin could persist a config that bricked the server.
        //
        let ipv6_subnet = crate::config::server::validate_ipv6_profile(p)
            .map_err(|error| anyhow::anyhow!("profile '{}': {}", p.name, error))?;
        if let Some(subnet) = ipv6_subnet {
            let overlap = ipv6_pools.iter().find(|(_, other)| {
                subnet.contains(other.network) || other.contains(subnet.network)
            });
            if let Some((other_name, _)) = overlap {
                anyhow::bail!(
                    "profiles '{}' and '{}' have overlapping IPv6 pools ('{}' and '{}')",
                    other_name,
                    p.name,
                    config
                        .profiles
                        .iter()
                        .find(|profile| profile.name.as_str() == other_name.as_str())
                        .map(|profile| profile.pool.ipv6.cidr.as_str())
                        .unwrap_or("<unknown>"),
                    p.pool.ipv6.cidr
                );
            }
            ipv6_pools.push((p.name.clone(), subnet));
        }
        let tunnel_ipv6_address = p
            .tun
            .ipv6_address
            .as_deref()
            .and_then(|value| value.trim().parse::<std::net::Ipv6Addr>().ok());

        if p.routing.advertised_routes.len() > crate::transport_core::MAX_ROUTES {
            anyhow::bail!(
                "profile '{}': routing.advertised_routes has {} entries; maximum is {}",
                p.name,
                p.routing.advertised_routes.len(),
                crate::transport_core::MAX_ROUTES
            );
        }
        for route in &p.routing.advertised_routes {
            let route_address = route
                .cidr
                .split_once('/')
                .and_then(|(address, _)| address.parse::<std::net::IpAddr>().ok());
            if let Some(route_address) = route_address {
                if route_address.is_ipv6() && p.tun.ip_mode == crate::config::server::IpMode::Ipv4 {
                    anyhow::bail!(
                        "profile '{}': route {} is IPv6 but tun.ip_mode = ipv4",
                        p.name,
                        route.cidr
                    );
                }
                if route_address.is_ipv4() && p.tun.ip_mode == crate::config::server::IpMode::Ipv6 {
                    anyhow::bail!(
                        "profile '{}': route {} is IPv4 but tun.ip_mode = ipv6",
                        p.name,
                        route.cidr
                    );
                }
            }
        }

        let tunnel_address = if p.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
            let tunnel_subnet = crate::config::server::pool_subnet(&p.pool.cidr)
                .map_err(|e| anyhow::anyhow!("profile '{}': {}", p.name, e))?;
            let overlap = ipv4_pools.iter().find(|(_, other)| {
                u32::from(tunnel_subnet.network) <= u32::from(other.broadcast)
                    && u32::from(other.network) <= u32::from(tunnel_subnet.broadcast)
            });
            if let Some((other_name, other)) = overlap {
                anyhow::bail!(
                    "profiles '{}' and '{}' have overlapping IPv4 pools ('{}/{}' and '{}')",
                    other_name,
                    p.name,
                    other.network,
                    other.prefix,
                    p.pool.cidr
                );
            }
            ipv4_pools.push((p.name.clone(), tunnel_subnet));
            let tunnel_address = p.tun.address.parse::<std::net::Ipv4Addr>().map_err(|e| {
                anyhow::anyhow!(
                    "profile '{}': invalid tun.address '{}': {} — expected a plain IPv4 address \
                     (e.g. 10.9.0.1)",
                    p.name,
                    p.tun.address,
                    e
                )
            })?;
            if !tunnel_subnet.contains_usable_host(tunnel_address) {
                anyhow::bail!(
                    "profile '{}': tun.address {} is not a usable host inside pool.cidr {} \
                     (network {}, broadcast {}). The TUN prefix and all client prefixes are \
                     derived from pool.cidr; choose an address between them.",
                    p.name,
                    tunnel_address,
                    p.pool.cidr,
                    tunnel_subnet.network,
                    tunnel_subnet.broadcast
                );
            }
            pool::IpPool::new_with_tun(&p.pool, tunnel_address).map_err(|e| {
                anyhow::anyhow!("profile '{}': pool.cidr '{}': {}", p.name, p.pool.cidr, e)
            })?;
            Some(tunnel_address)
        } else {
            None
        };
        // tun.mtu is handed straight to `ip link set … mtu N` at profile start
        // (`create_multiqueue` / `set_up`); the kernel then rejects anything outside
        // the TUN device's [68, 65535] range with "mtu less/greater than device
        // minimum/maximum" — and the worker crash-loops on it. Same class as the
        // address fields above: check-config used to answer OK and the box died on
        // every respawn.
        //
        // The bound is now the shared MTU_MIN..=MTU_MAX rather than the kernel's raw
        // 68..=65535, because the kernel accepting a value is not the same as the tunnel
        // working with it: clients discard a pushed MTU outside MTU_MIN..=MTU_MAX and fall back
        // to 1400, so a server configured at, say, 300 came up fine and then black-holed
        // every packet over 300 bytes with nothing logged at either end. Reject it here
        // instead, where the operator can still read the message. (Audit 2026-07-27, C4.)
        if !crate::config::server::mtu_in_range(p.tun.mtu as i64) {
            anyhow::bail!(
                "profile '{}': tun.mtu {} is out of range — expected {}..={} (a VPN \
                 typically wants ~1280-1420). Values the kernel would accept but the \
                 clients would discard are refused here, because the resulting one-way \
                 MTU mismatch is silent on both sides.",
                p.name,
                p.tun.mtu,
                crate::config::server::MTU_MIN,
                crate::config::server::MTU_MAX
            );
        }
        if !p.obfuscation.recordizer.is_off() {
            let packet_limit = crate::protocol::packet::MAX_TUNNEL_MTU;
            crate::protocol::recordizer::RuntimeConfig::from_config(
                &p.obfuscation.recordizer,
                packet_limit,
                packet_limit,
            )?
            .validate_tunnel_mtu(p.tun.mtu as usize)
            .map_err(|error| anyhow::anyhow!("profile '{}': {error}", p.name))?;
        }
        // DHCP pool bounds are parsed as IPv4 only when the server STARTS the DHCP
        // service (`run_profile`, gated on dhcp.enabled), so a malformed address
        // slipped past check-config and crash-looped the worker with "invalid
        // dhcp.pool_start/end". Mirror that parse (defaults included) and the
        // end >= start rule here so the two paths can't drift.
        if p.dhcp.enabled {
            crate::config::server::dhcp_pool_bounds(
                &p.dhcp,
                &p.pool.cidr,
                tunnel_address.expect("DHCPv4 is rejected for IPv6-only profiles"),
            )
            .map_err(|e| anyhow::anyhow!("profile '{}': {}", p.name, e))?;
            // A zero lease is not "no expiry", it is a lease that has already expired: the
            // client is told to renew at half of zero, so it renews continuously and the
            // server's own sweep reclaims the address on its next pass. Nothing about that is
            // a configuration someone meant. (Audit 2026-08-01, §12.)
            if p.dhcp.lease_time_secs == 0 {
                anyhow::bail!(
                    "profile '{}': dhcp.lease_time_secs = 0 hands out leases that are already \
                     expired — clients would renew in a loop and addresses would churn. Set a \
                     real lifetime (the default is 86400).",
                    p.name
                );
            }
            // Option 12/15 carry a single length BYTE, so anything past 255 cannot be encoded.
            // It was silently omitted from the reply instead, leaving clients with no domain
            // and no indication why.
            if p.dhcp.domain_name.len() > 255 {
                anyhow::bail!(
                    "profile '{}': dhcp.domain_name is {} bytes — a DHCP option's length field \
                     is one byte, so anything past 255 cannot be sent at all",
                    p.name,
                    p.dhcp.domain_name.len()
                );
            }
        }
        validate_profile_dns(p, tunnel_address, ipv6_subnet, tunnel_ipv6_address)?;

        // DHCP is an UNAUTHENTICATED service and gets the same bind rule as the resolver.
        //
        // The two were treated inconsistently: `dns.listen = 0.0.0.0` is a hard error
        // above, while `dhcp.listen` defaulted to `0.0.0.0:67` and `DhcpServer::bind`
        // merely logged a warning and carried on. So a single `dhcp.enabled = true` — the
        // only key an operator sets — published DHCP on every interface including the
        // public one, where anyone able to reach UDP/67 (qeli programs NAT/FORWARD/MSS
        // rules but never touches INPUT) gets a valid OFFER/ACK carrying an address from
        // the profile's pool, its mask, gateway and DNS servers. Same class of exposure,
        // same treatment. (Audit 2026-08-04.)
        if p.dhcp.enabled {
            // Option 6 has a one-byte payload length; the proxy advertises one address,
            // while direct push DNS must fit entirely in a single supported option.
            if !p.dns.enabled
                && p.dns
                    .push_servers
                    .iter()
                    .filter(|value| value.trim().parse::<std::net::Ipv4Addr>().is_ok())
                    .count()
                    > 63
            {
                anyhow::bail!(
                    "profile '{}': DHCP supports at most 63 IPv4 dns.push_servers when dns.enabled = false",
                    p.name
                );
            }
            let _ = dhcp_bind_addr(p)?;
        }
    }
    // This depends on the complete enabled-profile/listener/queue set, so it cannot be
    // validated one profile at a time. Running it here makes check-config, panel save/restart,
    // supervisor start and direct worker start all reject the same memory overcommit.
    let _ = server_udp_buffer_budget(config)?;
    Ok(())
}

fn validate_dns_policy(name: &str, dns: &crate::config::server::DnsConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(dns.upstream_protocol.as_str(), "udp" | "tcp"),
        "profile '{name}': invalid DNS upstream protocol"
    );
    let mut usable = 0usize;
    let mut upstream_addresses = std::collections::HashSet::new();
    for up in &dns.upstream {
        let ip = match up.trim().parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                log::warn!(
                    "profile '{}': dns.upstream '{}' is not a valid IP address — this \
                     resolver will be skipped at query time",
                    name,
                    up
                );
                continue;
            }
        };
        if ip.is_unspecified() || ip.is_multicast() {
            log::warn!(
                "profile '{}': dns.upstream '{}' is not a reachable resolver address — \
                 it will be skipped at query time",
                name,
                up
            );
            continue;
        }
        if !upstream_addresses.insert(ip) {
            anyhow::bail!(
                "profile '{}': duplicate dns.upstream address '{}'",
                name,
                ip
            );
        }
        usable += 1;
    }
    // One bad entry among good ones is a warning; ALL of them bad is a resolver that
    // can never answer anything. Since clients are handed this proxy as their DNS,
    // that is a black hole for every name they look up — and the old behaviour was to
    // start anyway and fail each query in silence. (Audit 2026-07-29, #22.)
    // An EXPLICIT `dns.upstream =` replaces the defaults with an empty list, and the
    // proxy then abandons every query — clients are handed a resolver that answers
    // nothing. Empty is not "use the defaults"; it is "I configured none".
    // (Audit 2026-07-31, §8.)
    // Bounds the proxy actually needs. `dns.port = 0` binds an EPHEMERAL port the
    // operator never chose and cannot redirect to (`--to-ports 0` is meaningless), and
    // `dns.timeout_secs = 0` makes every upstream wait expire instantly — both parsed
    // cleanly and failed later, or not visibly at all. (Audit 2026-08-01, §3.)
    if dns.timeout_secs == 0 {
        anyhow::bail!(
            "profile '{}': dns.timeout_secs = 0 gives every upstream query a zero                      deadline, so the proxy can never answer",
            name
        );
    }
    if dns.timeout_secs > crate::config::server::DNS_MAX_TIMEOUT_SECS {
        anyhow::bail!(
            "profile '{}': dns.timeout_secs = {} exceeds the maximum {} seconds",
            name,
            dns.timeout_secs,
            crate::config::server::DNS_MAX_TIMEOUT_SECS
        );
    }
    if dns.upstream.len() > crate::config::server::DNS_MAX_UPSTREAMS {
        anyhow::bail!(
            "profile '{}': dns.upstream has {} entries; maximum is {}",
            name,
            dns.upstream.len(),
            crate::config::server::DNS_MAX_UPSTREAMS
        );
    }
    if dns.cache_size > crate::config::server::DNS_MAX_CACHE_ENTRIES {
        anyhow::bail!(
            "profile '{}': dns.cache_size = {} exceeds the maximum {} entries",
            name,
            dns.cache_size,
            crate::config::server::DNS_MAX_CACHE_ENTRIES
        );
    }
    if dns.blocklist.len() > crate::config::server::DNS_MAX_BLOCKLIST_ENTRIES {
        anyhow::bail!(
            "profile '{}': dns.blocklist has {} entries; maximum is {}",
            name,
            dns.blocklist.len(),
            crate::config::server::DNS_MAX_BLOCKLIST_ENTRIES
        );
    }
    let mut blocked_domains = std::collections::HashSet::new();
    for raw in &dns.blocklist {
        let Some(domain) = crate::config::server::normalize_blocklist_domain(raw) else {
            anyhow::bail!(
                "profile '{}': dns.blocklist entry {:?} is not a valid ASCII DNS name \
                 (labels 1..=63 bytes, total <=253; wildcard syntax is not supported)",
                name,
                raw
            );
        };
        if !blocked_domains.insert(domain.clone()) {
            anyhow::bail!(
                "profile '{}': duplicate dns.blocklist domain '{}'",
                name,
                domain
            );
        }
    }
    if dns.upstream.is_empty() {
        anyhow::bail!(
            "profile '{}': dns.enabled = true but dns.upstream is empty — the DNS proxy                      would abandon every query while clients are pushed to use it. Set at least                      one IP upstream, or dns.enabled = false.",
            name
        );
    }
    if usable == 0 && !dns.upstream.is_empty() {
        anyhow::bail!(
            "profile '{}': none of the {} dns.upstream entries is a usable IP address \
             (all are invalid, unspecified or multicast) — the DNS proxy \
             would answer nothing while clients are pushed to use it",
            name,
            dns.upstream.len()
        );
    }
    Ok(())
}

fn validate_profile_dns(
    p: &ProfileConfig,
    tunnel_address: Option<std::net::Ipv4Addr>,
    ipv6_subnet: Option<crate::config::server::Ipv6PoolSubnet>,
    tunnel_ipv6_address: Option<std::net::Ipv6Addr>,
) -> anyhow::Result<()> {
    if p.dns.enabled {
        validate_dns_policy(&p.name, &p.dns)?;
        if p.dns.port == 0 {
            anyhow::bail!(
                "profile '{}': dns.port = 0 would bind an ephemeral port nothing can be                      pointed at — set 53, or a fixed port",
                p.name
            );
        }
        // On IPv4/dual profiles `dns.listen` is handed to clients as their resolver AND
        // bound locally. IPv6-only profiles deliberately ignore this legacy/default IPv4
        // field and use `dns.listen_ipv6` below.
        if p.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
            match p.dns.listen.trim().parse::<std::net::IpAddr>() {
                Ok(ip) if ip.is_unspecified() || ip.is_multicast() => anyhow::bail!(
                    "profile '{}': dns.listen = {} is not an address a client can query — use                      the profile's tun address",
                    p.name,
                    p.dns.listen
                ),
                // A loopback address is bindable HERE and meaningless THERE. This value is
                // pushed to clients as their resolver, and `127.0.0.1` inside the tunnel means
                // the CLIENT's own loopback — so every lookup goes to whatever is (or is not)
                // listening on the client machine, and the profile's resolver is never asked.
                // It binds cleanly on the server, which is exactly why it was worth catching
                // here rather than leaving to fail as "DNS just doesn't work".
                // (Audit 2026-08-01, §P2.)
                Ok(ip) if ip.is_loopback() => anyhow::bail!(
                    "profile '{}': dns.listen = {} is a loopback address — clients are handed \
                 this as their resolver, and inside the tunnel it points at their OWN \
                 loopback, not at this server. Use the profile's tun address ({}).",
                    p.name,
                    p.dns.listen,
                    p.tun.address
                ),
                // The primary field remains IPv4. IPv6 has its own explicit listen key, so a
                // literal here is ambiguous in dual mode and ignored in IPv6-only mode.
                Ok(ip) if ip.is_ipv6() => anyhow::bail!(
                    "profile '{}': dns.listen = {} is IPv6 — put the IPv6 resolver address in \
                 dns.listen_ipv6; keep dns.listen equal to the IPv4 tun.address ({})",
                    p.name,
                    p.dns.listen,
                    p.tun.address
                ),
                Ok(std::net::IpAddr::V4(address)) => {
                    if tunnel_address.is_some_and(|tunnel_address| address != tunnel_address) {
                        anyhow::bail!(
                            "profile '{}': dns.listen {} must equal tun.address {} — it is the only IPv4 address configured on the server TUN",
                            p.name,
                            address,
                            tunnel_address.expect("IPv4 DNS comparison has an IPv4 tunnel")
                        );
                    }
                }
                Ok(std::net::IpAddr::V6(_)) => unreachable!(),
                Err(_) => anyhow::bail!(
                    "profile '{}': dns.listen = '{}' is not an IP address",
                    p.name,
                    p.dns.listen
                ),
            }
        }
        // A non-default dns.port is only usable because the tunnel bridges 53 to it with
        // an iptables REDIRECT — clients cannot address any other port. Without iptables
        // there is nothing to bridge with, and every client would be handed a resolver it
        // cannot reach. Say so at load instead of at the first DNS lookup.
        // (Audit 2026-07-31.)
        if p.dns.port != 53 {
            if p.tun.ip_mode != crate::config::server::IpMode::Ipv6 && !nat::available() {
                anyhow::bail!(
                    "profile '{}': dns.port = {} needs iptables for the IPv4 53 -> {} redirect. Set dns.port = 53, or install iptables.",
                    p.name,
                    p.dns.port,
                    p.dns.port
                );
            }
            if p.tun.ip_mode != crate::config::server::IpMode::Ipv4
                && p.routing.ipv6.mode != crate::config::server::Ipv6RoutingMode::Manual
                && nat::ip6tables_path().is_none()
            {
                anyhow::bail!(
                    "profile '{}': dns.port = {} needs ip6tables for the IPv6 53 -> {} redirect. Set dns.port = 53, or install ip6tables.",
                    p.name,
                    p.dns.port,
                    p.dns.port
                );
            }
        }
    }
    if p.dns.enabled && p.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
        if let Some(raw) = p.dns.listen_ipv6.as_deref() {
            let value = raw.trim();
            let address = value.parse::<std::net::Ipv6Addr>().map_err(|error| {
                anyhow::anyhow!(
                    "profile '{}': dns.listen_ipv6 = '{}' is not a bare IPv6 address: {}",
                    p.name,
                    value,
                    error
                )
            })?;
            crate::config::server::validate_tunnel_ipv6_address("dns.listen_ipv6", address)
                .map_err(|error| anyhow::anyhow!("profile '{}': {}", p.name, error))?;
            if let Some(subnet) = ipv6_subnet {
                if !subnet.contains_assignable(address) {
                    anyhow::bail!(
                        "profile '{}': dns.listen_ipv6 {} is outside pool.ipv6.cidr {}",
                        p.name,
                        address,
                        p.pool.ipv6.cidr
                    );
                }
            }
            if tunnel_ipv6_address != Some(address) {
                anyhow::bail!(
                    "profile '{}': dns.listen_ipv6 {} must equal tun.ipv6_address — it is the only IPv6 address configured on the server TUN",
                    p.name,
                    address
                );
            }
        } else {
            anyhow::bail!(
                "profile '{}': dns.enabled in dual/IPv6 mode requires dns.listen_ipv6",
                p.name
            );
        }
    }
    // The FIRST push_servers entry is what clients are told to use as their resolver, so
    // a typo there silently deprives every client of DNS (the client strict-validates the
    // pushed value and then has nothing left to use). Validate all of them: a later entry
    // being wrong is a latent trap for the day the first one is removed.
    for ps in &p.dns.push_servers {
        let ip = ps.trim().parse::<std::net::IpAddr>().map_err(|_| {
            anyhow::anyhow!(
                "profile '{}': dns.push_servers entry '{}' is not a valid IP address — it is handed to clients as their resolver",
                p.name,
                ps
            )
        })?;
        if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            anyhow::bail!(
                "profile '{}': dns.push_servers entry '{}' is not a resolver address reachable by tunnel clients",
                p.name,
                ps
            );
        }
        if ip.is_ipv6() && p.tun.ip_mode == crate::config::server::IpMode::Ipv4 {
            anyhow::bail!(
                "profile '{}': IPv6 dns.push_servers entry '{}' requires tun.ip_mode = dual or ipv6",
                p.name,
                ps
            );
        }
        if ip.is_ipv4() && p.tun.ip_mode == crate::config::server::IpMode::Ipv6 {
            anyhow::bail!(
                "profile '{}': IPv4 dns.push_servers entry '{}' is unreachable in an IPv6-only tunnel",
                p.name,
                ps
            );
        }
    }
    Ok(())
}

fn validate_fixed_ipv4_address(
    profile: &crate::config::server::ProfileConfig,
    field: &str,
    address: std::net::Ipv4Addr,
) -> anyhow::Result<()> {
    let subnet = crate::config::server::pool_subnet(&profile.pool.cidr)
        .map_err(|error| anyhow::anyhow!("profile '{}': {error}", profile.name))?;
    let tunnel = profile
        .tun
        .address
        .parse::<std::net::Ipv4Addr>()
        .map_err(|error| {
            anyhow::anyhow!(
                "profile '{}': invalid tun.address '{}': {error}",
                profile.name,
                profile.tun.address
            )
        })?;
    let excluded = profile
        .pool
        .exclude
        .iter()
        .map(|raw| {
            raw.parse::<std::net::Ipv4Addr>().map_err(|error| {
                anyhow::anyhow!(
                    "profile '{}': invalid pool.exclude entry '{}': {error}",
                    profile.name,
                    raw
                )
            })
        })
        .collect::<anyhow::Result<std::collections::HashSet<_>>>()?;
    if !subnet.contains_usable_host(address) || address == tunnel || excluded.contains(&address) {
        anyhow::bail!(
            "profile '{}': {field} = {address} is not assignable in pool.cidr {} \
             (outside the usable range, the server TUN address, or pool.exclude)",
            profile.name,
            profile.pool.cidr
        );
    }
    Ok(())
}

fn validate_fixed_ipv6_address(
    profile: &crate::config::server::ProfileConfig,
    field: &str,
    address: std::net::Ipv6Addr,
) -> anyhow::Result<()> {
    crate::config::server::validate_tunnel_ipv6_address(field, address)
        .map_err(|error| anyhow::anyhow!("profile '{}': {error}", profile.name))?;
    let subnet = crate::config::server::ipv6_pool_subnet(&profile.pool.ipv6.cidr)
        .map_err(|error| anyhow::anyhow!("profile '{}': {error}", profile.name))?;
    let tunnel_raw = profile.tun.ipv6_address.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "profile '{}': tun.ipv6_address is required for {field}",
            profile.name
        )
    })?;
    let tunnel = tunnel_raw.parse::<std::net::Ipv6Addr>().map_err(|error| {
        anyhow::anyhow!(
            "profile '{}': invalid tun.ipv6_address '{}': {error}",
            profile.name,
            tunnel_raw
        )
    })?;
    let excluded = profile
        .pool
        .ipv6
        .exclude
        .iter()
        .map(|raw| {
            raw.parse::<std::net::Ipv6Addr>().map_err(|error| {
                anyhow::anyhow!(
                    "profile '{}': invalid pool.ipv6.exclude entry '{}': {error}",
                    profile.name,
                    raw
                )
            })
        })
        .collect::<anyhow::Result<std::collections::HashSet<_>>>()?;
    if !subnet.contains_assignable(address) || address == tunnel || excluded.contains(&address) {
        anyhow::bail!(
            "profile '{}': {field} = {address} is not assignable in pool.ipv6.cidr {} \
             (outside the assignable range, the server TUN address, or pool.ipv6.exclude)",
            profile.name,
            profile.pool.ipv6.cidr
        );
    }
    Ok(())
}

/// Validate the effective address assignment after combining profiles and accounts.
/// A profile reservation overrides the matching legacy account field; validate legacy
/// addresses only where they are used. Cross-user collisions must still be rejected.
pub fn validate_static_address_sources(config: &ServerConfig, db: &UsersDb) -> anyhow::Result<()> {
    use crate::config::server::IpMode;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    for profile in config.profiles.iter().filter(|profile| profile.enabled) {
        let ipv4_reservations: HashMap<Ipv4Addr, &str> = if profile.tun.ip_mode != IpMode::Ipv6 {
            profile
                .pool
                .static_reservations
                .iter()
                .map(|(username, raw)| {
                    let address = raw.parse::<Ipv4Addr>().map_err(|error| {
                        anyhow::anyhow!(
                            "profile '{}': pool.reservation.{} = '{}' is invalid: {}",
                            profile.name,
                            username,
                            raw,
                            error
                        )
                    })?;
                    validate_fixed_ipv4_address(
                        profile,
                        &format!("pool.reservation.{username}"),
                        address,
                    )?;
                    Ok((address, username.as_str()))
                })
                .collect::<anyhow::Result<_>>()?
        } else {
            HashMap::new()
        };
        let ipv6_reservations: HashMap<Ipv6Addr, &str> = if profile.tun.ip_mode != IpMode::Ipv4 {
            profile
                .pool
                .ipv6
                .static_reservations
                .iter()
                .map(|(username, raw)| {
                    let address = raw.parse::<Ipv6Addr>().map_err(|error| {
                        anyhow::anyhow!(
                            "profile '{}': pool.ipv6.reservation.{} = '{}' is invalid: {}",
                            profile.name,
                            username,
                            raw,
                            error
                        )
                    })?;
                    validate_fixed_ipv6_address(
                        profile,
                        &format!("pool.ipv6.reservation.{username}"),
                        address,
                    )?;
                    Ok((address, username.as_str()))
                })
                .collect::<anyhow::Result<_>>()?
        } else {
            HashMap::new()
        };
        let mut ipv4_user_assignments: HashMap<Ipv4Addr, &str> = HashMap::new();
        let mut ipv6_user_assignments: HashMap<Ipv6Addr, &str> = HashMap::new();

        for user in db
            .users
            .iter()
            .filter(|user| user.enabled && user.allowed_on_profile(&profile.name))
        {
            if let Some(raw) = user.static_ip.as_deref().filter(|_| {
                profile.tun.ip_mode != IpMode::Ipv6
                    && !profile
                        .pool
                        .static_reservations
                        .contains_key(&user.username)
            }) {
                let address = raw.parse::<Ipv4Addr>().map_err(|error| {
                    anyhow::anyhow!(
                        "user '{}': static_ip '{}' is invalid: {}",
                        user.username,
                        raw,
                        error
                    )
                })?;
                validate_fixed_ipv4_address(
                    profile,
                    &format!("user '{}' static_ip", user.username),
                    address,
                )?;
                if let Some(other) = ipv4_user_assignments.insert(address, user.username.as_str()) {
                    anyhow::bail!(
                        "profile '{}': users '{}' and '{}' both request static_ip {}",
                        profile.name,
                        other,
                        user.username,
                        address
                    );
                }
                if let Some(owner) = ipv4_reservations.get(&address) {
                    if *owner != user.username {
                        anyhow::bail!(
                            "profile '{}': user '{}' static_ip {} collides with pool.reservation.{}",
                            profile.name,
                            user.username,
                            address,
                            owner
                        );
                    }
                }
            }
            if let Some(raw) = user.static_ipv6.as_deref().filter(|_| {
                profile.tun.ip_mode != IpMode::Ipv4
                    && !profile
                        .pool
                        .ipv6
                        .static_reservations
                        .contains_key(&user.username)
            }) {
                let address = raw.parse::<Ipv6Addr>().map_err(|error| {
                    anyhow::anyhow!(
                        "user '{}': static_ipv6 '{}' is invalid: {}",
                        user.username,
                        raw,
                        error
                    )
                })?;
                validate_fixed_ipv6_address(
                    profile,
                    &format!("user '{}' static_ipv6", user.username),
                    address,
                )?;
                if let Some(other) = ipv6_user_assignments.insert(address, user.username.as_str()) {
                    anyhow::bail!(
                        "profile '{}': users '{}' and '{}' both request static_ipv6 {}",
                        profile.name,
                        other,
                        user.username,
                        address
                    );
                }
                if let Some(owner) = ipv6_reservations.get(&address) {
                    if *owner != user.username {
                        anyhow::bail!(
                            "profile '{}': user '{}' static_ipv6 {} collides with pool.ipv6.reservation.{}",
                            profile.name,
                            user.username,
                            address,
                            owner
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn available_memory_bytes() -> u64 {
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        if let Some(kib) = meminfo.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some("MemAvailable:"))
                .then(|| fields.next()?.parse::<u64>().ok())
                .flatten()
        }) {
            return kib.saturating_mul(1024);
        }
    }
    // Conservative fallback when /proc is hidden by a container. `_SC_AVPHYS_PAGES` is
    // current free physical memory (less generous than MemAvailable, which includes cache).
    #[cfg(unix)]
    unsafe {
        let pages = libc::sysconf(libc::_SC_AVPHYS_PAGES);
        let page_size = libc::sysconf(libc::_SC_PAGESIZE);
        if pages > 0 && page_size > 0 {
            return (pages as u64).saturating_mul(page_size as u64);
        }
    }
    // Failing to observe memory must not accidentally authorize an unbounded configuration.
    512 * 1024 * 1024
}

// Every bound socket remains a fully serviced RX worker. One sends DF probes,
// at least one other sends regular traffic. TUN queue count is independent.
fn udp_listener_workers(queues: usize) -> usize {
    queues.max(2)
}

fn server_udp_buffer_budget(
    config: &ServerConfig,
) -> anyhow::Result<crate::transport_core::udp_buffer::AggregateUdpBudgetPlan> {
    const ESTIMATED_OS_DEFAULT_KERNEL_BYTES: u64 = 512 * 1024;
    let automatic_queues = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .clamp(1, MAX_TUN_QUEUES);
    let mut sockets = 0usize;
    let mut automatic_sockets = 0usize;
    let mut reserved_kernel_bytes = 0u64;
    for profile in config
        .profiles
        .iter()
        .filter(|profile| profile.enabled && profile.bind.transport.eq_ignore_ascii_case("udp"))
    {
        let queues = if profile.tun.queues == 0 {
            automatic_queues
        } else {
            profile.tun.queues.clamp(1, MAX_TUN_QUEUES)
        };
        let listener_count = 1usize.saturating_add(profile.bind.listen.len());
        let count = udp_listener_workers(queues).saturating_mul(listener_count);
        sockets = sockets.saturating_add(count);
        let perf = &profile.performance.udp;
        let send_kernel = if perf.send_buffer_size == 0 {
            ESTIMATED_OS_DEFAULT_KERNEL_BYTES
        } else {
            u64::from(perf.send_buffer_size).saturating_mul(2)
        };
        reserved_kernel_bytes =
            reserved_kernel_bytes.saturating_add(send_kernel.saturating_mul(count as u64));
        if perf.recv_buffer_auto && perf.recv_buffer_size > 0 {
            automatic_sockets = automatic_sockets.saturating_add(count);
        } else {
            let receive_kernel = if perf.recv_buffer_size == 0 {
                ESTIMATED_OS_DEFAULT_KERNEL_BYTES
            } else {
                u64::from(perf.recv_buffer_size).saturating_mul(2)
            };
            reserved_kernel_bytes =
                reserved_kernel_bytes.saturating_add(receive_kernel.saturating_mul(count as u64));
        }
    }
    crate::transport_core::udp_buffer::plan_aggregate_udp_budget(
        available_memory_bytes(),
        sockets,
        automatic_sockets,
        reserved_kernel_bytes,
    )
    .map_err(anyhow::Error::msg)
}

/// Data-plane worker: control socket + all VPN profiles. Runs as the child
/// process `qeli _worker`; the web panel lives in the supervisor (`run_supervisor`).
/// Load the users database the data plane authenticates against, from BOTH the
/// users file AND any inline `[user:*]` / `[group:*]` sections in the server
/// config.
///
/// The users file (written by the web panel and the `add-client` CLI) is the
/// authoritative dynamic store; inline entries are a static config convenience.
/// We take the UNION, with the **file taking precedence** for a duplicate
/// username / group. Without this, a config that carried inline users made every
/// panel / `add-client` change a silent no-op: the worker kept (re)loading the
/// inline copy and ignored the file the panel writes to, so edits never applied.
///
/// Returns `Err` whenever the users file EXISTS but cannot be loaded — corrupt, truncated,
/// unreadable, or carrying a value or key that will not parse. Inline entries do NOT excuse
/// that: serving a different access-control list than the one on disk, silently, is the worst
/// available outcome. Only a MISSING file falls back to the inline set, and only when there is
/// one; otherwise that is an error too.
///
/// (This used to say inline entries were a fallback for any load failure, which is what the
/// code did until the fix below — see the comment there. Audit 2026-08-02, §5.)
pub fn load_users_db(config: &ServerConfig) -> anyhow::Result<UsersDb> {
    let has_inline = !config.auth.users.is_empty() || !config.auth.groups.is_empty();
    let mut db = match UsersDb::load(&config.auth.users_file) {
        Ok(db) => db,
        Err(e) => {
            // A MISSING file is ordinary: a fresh install whose users all live inline, or a
            // server whose panel has not written one yet. Anything else — corrupt, truncated,
            // unreadable, a limit that will not parse — is refused even when inline entries
            // could cover for it.
            //
            // This used to fall through to an EMPTY database on any error whatsoever, without
            // so much as a log line, as long as one inline user existed. The server then came
            // up serving the inline set alone: every account, group, bandwidth cap and quota
            // in the file was gone, and the only visible symptom was users being unable to log
            // in — with a config that still listed them. Silently serving a DIFFERENT
            // access-control list than the one on disk is the worst available outcome here.
            // (Audit 2026-08-02, §5.)
            let missing = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound);
            if !missing {
                return Err(e.context(format!(
                    "users file '{}' exists but could not be loaded; refusing to run on a \
                     partial access-control list (inline [user:*] entries do NOT substitute \
                     for it)",
                    config.auth.users_file
                )));
            }
            if !has_inline {
                return Err(e);
            }
            log::info!(
                "users: no users file at '{}' — serving the inline [user:*] entries only",
                config.auth.users_file
            );
            UsersDb::default()
        }
    };
    if !has_inline {
        db.validate_group_references()?;
        project_user_profile_names(config, &mut db);
        validate_static_address_sources(config, &db)?;
        return Ok(db);
    }

    // Merge inline entries the file doesn't already define (file wins on a clash).
    let have: std::collections::HashSet<String> =
        db.users.iter().map(|u| u.username.clone()).collect();
    let mut shadowed = Vec::new();
    for u in &config.auth.users {
        if have.contains(&u.username) {
            shadowed.push(u.username.clone());
        } else {
            db.users.push(u.clone());
        }
    }
    for (name, g) in &config.auth.groups {
        db.groups.entry(name.clone()).or_insert_with(|| g.clone());
    }
    if !shadowed.is_empty() {
        log::warn!(
            "users: {} inline [user:*] entry(ies) also exist in the users file '{}'; \
             the FILE copy wins ({:?}) — remove them from the config to avoid confusion",
            shadowed.len(),
            config.auth.users_file,
            shadowed
        );
    }
    // Re-run the complete validator on the UNION. Each source was valid in isolation, but
    // conflicts can exist only after merging (for example the same static IPv6 on one file
    // user and one inline user). Group references are intentionally checked here: a file user
    // may reference a group supplied inline, but a name missing from the final union would
    // silently remove every inherited restriction.
    db.validate_network_fields()?;
    db.validate_group_references()?;
    project_user_profile_names(config, &mut db);
    validate_static_address_sources(config, &db)?;
    Ok(db)
}

/// Load the effective users database with the same first-run semantics used by the
/// data-plane: an actually missing external file and no inline entries means an empty
/// database, while every other load/parse/validation failure remains fatal.
///
/// Keeping this distinction in one place is important because the supervisor, worker,
/// SIGHUP path and web panel must authenticate/validate against the same union. In
/// particular, Path::exists() is not sufficient here: permission errors can also make
/// existence probes return false and must never be converted into an empty ACL.
pub fn load_users_db_for_runtime(config: &ServerConfig) -> anyhow::Result<UsersDb> {
    match load_users_db(config) {
        Ok(db) => Ok(db),
        Err(error)
            if config.auth.users.is_empty()
                && config.auth.groups.is_empty()
                && error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(UsersDb::default())
        }
        Err(error) => Err(error),
    }
}

/// Build and validate the exact external + inline users view used by the data-plane.
/// The external file wins on duplicate names, matching [`load_users_db`]. Callers use
/// this while holding the users-file sidecar lock so an invalid cross-file candidate is
/// rejected before it reaches disk.
pub fn effective_users_from_external(
    config: &ServerConfig,
    mut db: UsersDb,
) -> anyhow::Result<UsersDb> {
    let file_users: HashSet<String> = db.users.iter().map(|user| user.username.clone()).collect();
    for user in &config.auth.users {
        if !file_users.contains(&user.username) {
            db.users.push(user.clone());
        }
    }
    for (name, group) in &config.auth.groups {
        db.groups
            .entry(name.clone())
            .or_insert_with(|| group.clone());
    }
    db.validate_network_fields()?;
    db.validate_access_controls()?;
    db.validate_group_references()?;
    project_user_profile_names(config, &mut db);
    validate_static_address_sources(config, &db)?;
    Ok(db)
}

/// Keep the users file untouched. Canonicalize aliases only in the effective
/// view; in particular a restricted allowlist never becomes unrestricted.
fn project_user_profile_names(config: &ServerConfig, db: &mut UsersDb) {
    let aliases: HashMap<&str, &str> = config
        .profiles
        .iter()
        .flat_map(|profile| {
            profile
                .previous_names
                .iter()
                .map(|alias| (alias.as_str(), profile.name.as_str()))
        })
        .collect();
    if aliases.is_empty() {
        return;
    }
    for user in &mut db.users {
        for name in &mut user.profiles {
            if let Some(current) = aliases.get(name.as_str()) {
                *name = (*current).to_owned();
            }
        }
        let mut seen = HashSet::new();
        user.profiles.retain(|name| seen.insert(name.clone()));
    }
}

fn worker_auth_profiles(startup: &ServerConfig, pending: &ServerConfig) -> Vec<ProfileConfig> {
    let reserved: HashSet<&str> = startup
        .profiles
        .iter()
        .flat_map(|profile| {
            std::iter::once(profile.name.as_str())
                .chain(profile.previous_names.iter().map(String::as_str))
        })
        .collect();
    let mut profiles = startup.profiles.clone();
    for profile in &mut profiles {
        // A pending rename keeps the same key. Resolve edits made against its
        // new name back to the running profile without borrowing any other
        // live profile's namespace.
        if let Some(pending) = pending.profiles.iter().find(|candidate| {
            candidate.previous_names.contains(&profile.name)
                && profile_identity_path(candidate) == profile_identity_path(profile)
        }) {
            profile.previous_names.extend(
                std::iter::once(&pending.name)
                    .chain(pending.previous_names.iter())
                    .filter(|name| !reserved.contains(name.as_str()))
                    .cloned(),
            );
        }
    }
    profiles
}

/// Refuse to start on config values that were PRESENT but not understood.
///
/// These fall back to a default, and the default is frequently the PERMISSIVE end of the
/// setting: `kill_switch = ture` reads as false and disables the kill switch, an unparseable
/// limit reads as 0 and means "no limit". So the running policy silently differs from the
/// written one, in the direction that removes protection, on the file the operator believes
/// describes their server.
///
/// This used to warn and continue. The argument for that was upgrade safety — refusing would
/// take a working server down over a long-standing typo — but it trades a loud failure the
/// operator sees immediately for a quiet one they may never see, and it left the start path
/// disagreeing with `check-config` and the reload path, which both refuse. A server that will
/// not start is a five-minute fix; a server that has been silently running without its kill
/// switch is not. (Audit 2026-08-02, §6.)
///
/// Operationally: the message names every offending key, and `qeli check-config` gives the
/// same list without touching the running service, so an upgrade can be checked before it is
/// applied.
fn reject_bad_config_values(bad: &[String]) -> anyhow::Result<()> {
    if bad.is_empty() {
        return Ok(());
    }
    for msg in bad {
        log::error!("config: {msg}");
    }
    anyhow::bail!(
        "{} config value(s) are present but unreadable, listed above. Each falls back to a \
         default that may be more permissive than what you wrote, so the server refuses to \
         start rather than enforce a policy you did not choose. Fix them, or run \
         `qeli check-config` to review.",
        bad.len()
    )
}

pub async fn run_worker(cfg_path: &str) -> anyhow::Result<()> {
    run_worker_inner(cfg_path, None, None).await
}

/// CLI process boundary: this entry point installs the process shutdown monitor.
/// Library callers retain their existing signal/cleanup and quarantine contracts.
#[deprecated(note = "use run_worker_process_with_startup instead")]
pub async fn run_worker_process(cfg_path: &str) -> anyhow::Result<()> {
    run_worker_process_with_startup(cfg_path, None).await
}

pub async fn run_worker_process_with_startup(
    cfg_path: &str,
    startup: Option<crate::StartupConfig>,
) -> anyhow::Result<()> {
    let mut budget = crate::server_shutdown_budget::Budget::for_worker()?;
    run_worker_inner(cfg_path, startup, Some(&mut budget)).await
}

async fn run_worker_inner(
    cfg_path: &str,
    startup: Option<crate::StartupConfig>,
    process_budget: Option<&mut crate::server_shutdown_budget::Budget>,
) -> anyhow::Result<()> {
    // Install handlers before creating control/profile tasks or changing host networking.
    use tokio::signal::unix::{signal, SignalKind};
    let sighup = signal(SignalKind::hangup())
        .map_err(|e| anyhow::anyhow!("failed to install SIGHUP handler: {}", e))?;
    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| anyhow::anyhow!("failed to install SIGTERM handler: {}", e))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| anyhow::anyhow!("failed to install SIGINT handler: {}", e))?;
    let (config_content, config_command_trust) = match startup {
        Some(startup) => startup.snapshot,
        None => crate::config_source::load(cfg_path)?,
    }
    .into_parts();
    let (config, bad_values): (ServerConfig, Vec<String>) =
        crate::config::parse_server_config_reporting(&config_content)?;
    reject_bad_config_values(&bad_values)?;
    ensure_firewall_mode_trust(&config, &config_command_trust)?;
    if let Some(expected) = std::env::var_os("QELI_EXPECTED_WORKER_FIREWALL") {
        anyhow::ensure!(
            expected.as_os_str() == std::ffi::OsStr::new(&config.firewall.to_string()),
            "[server] firewall changed; fully restart Qeli to change firewall ownership"
        );
    }
    ensure_users_file_trust(&config, &config_command_trust)?;
    ensure_tls_paths_trust(&config, &config_command_trust)?;
    for profile in &config.profiles {
        ensure_identity_key_trust(profile, &config_command_trust)?;
    }

    validate_profiles(&config)?;
    // Filesystem control sockets do not coordinate different mount namespaces or
    // QELI_CONTROL_SOCKET paths. Hold this kernel network-namespace reservation
    // before accounting state, crash recovery, hooks or firewall mutations, until
    // every worker resource has completed shutdown.
    let mut network_lease = network_lease::acquire()?;
    if !config.firewall.is_managed() {
        crate::profile_teardown::blocking("qeli-external-admission", nat::admit_external).await??;
        log::info!("Firewall external: Qeli leaves NAT, forwarding, DNS firewall rules and sysctls to the administrator");
        use crate::config::server::{IpMode, Ipv6RoutingMode};
        if config
            .profiles
            .iter()
            .any(|p| p.enabled && p.tun.ip_mode != IpMode::Ipv6)
            && std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
                .is_ok_and(|value| value.trim() == "0")
        {
            log::warn!("Firewall external: IPv4 forwarding is disabled in this network namespace; VPN-to-LAN/WAN transit requires administrator-managed forwarding");
        }
        if config.profiles.iter().any(|p| {
            p.enabled
                && p.tun.ip_mode != IpMode::Ipv4
                && p.routing.ipv6.mode != Ipv6RoutingMode::Off
        }) && std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
            .is_ok_and(|value| value.trim() == "0")
        {
            log::warn!("Firewall external: IPv6 forwarding is disabled in this network namespace; VPN-to-LAN/WAN transit requires administrator-managed forwarding");
        }
    }
    // Defence in depth for every worker entry path, including a hand-started `_worker` and a
    // config changed on disk behind the panel.  The API performs the same check before it
    // stops the current worker, but the worker must not trust that it was its only caller.
    preflight::run(&config)?;

    // A MISSING users file and an UNREADABLE one are not the same thing, and collapsing them
    // was doing real damage. Both landed here as "users file not found, creating empty" — so a
    // file that exists but has one bad line started the server with ZERO accounts: every
    // client refused, and the log said the file was absent. An absent file is the ordinary
    // first-run state (`add-client` creates it); a present-but-broken one is a configuration
    // error, and starting anyway means locking out everybody. The save path already draws this
    // exact distinction (`UsersDb::save`, "not overwriting it with an empty database") — the
    // load path did not. (Audit 2026-08-02, §5.)
    let users_file_missing = std::fs::metadata(&config.auth.users_file)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let users_db = load_users_db_for_runtime(&config).map_err(|error| {
        anyhow::anyhow!(
            "users configuration using '{}' could not be loaded or validated: {}. Refusing \
             to start with an empty user database — every client would be rejected. Fix the \
             file, or move it aside to start fresh.",
            config.auth.users_file,
            crate::config::users::users_error_message(&error)
        )
    })?;
    if users_file_missing && config.auth.users.is_empty() && config.auth.groups.is_empty() {
        log::warn!(
            "users file '{}' does not exist yet — starting with an empty database (create \
             accounts with `qeli add-client`)",
            config.auth.users_file
        );
    }
    log::info!(
        "Loaded {} user(s) ({} inline in config, rest from '{}')",
        users_db.users.len(),
        config.auth.users.len(),
        config.auth.users_file
    );
    let udp_buffer_budget = server_udp_buffer_budget(&config)?;
    if udp_buffer_budget.socket_count > 0 {
        log::info!(
            "UDP aggregate buffer budget: {} MiB for {} socket(s), {} automatic; auto initial/max={} / {} KiB",
            udp_buffer_budget.budget_bytes / 1024 / 1024,
            udp_buffer_budget.socket_count,
            udp_buffer_budget.auto_socket_count,
            udp_buffer_budget.auto_initial_recv_bytes / 1024,
            udp_buffer_budget.auto_max_recv_bytes / 1024
        );
    }
    let dummy_password_hashes = Arc::new(RwLock::new(handler::dummy_password_hash_candidates(
        &users_db,
    )));
    let users_db = Arc::new(RwLock::new(users_db));

    // Identity keys are per-profile now (loaded in run_profile), so there is no
    // single server-wide key here.
    // Worker (data plane) — governs VPN user authentication: `[auth] brute_force`.
    let bf_cfg = &config.auth.brute_force;
    let failed_auth = Arc::new(Mutex::new(FailedAuthTracker::new(
        bf_cfg.enabled,
        bf_cfg.max_attempts,
        bf_cfg.window_secs,
        bf_cfg.lockout_secs,
    )));

    // Acquire exclusive worker ownership BEFORE loading a writable accounting snapshot.
    // A rejected second worker must never flush its stale snapshot from UsageStore::Drop.
    // Declaration order also keeps this lease alive until state has been dropped on error.
    let mut control_socket = control::bind_control_server()?;
    let live_web = Arc::new(RwLock::new(config.web.clone()));
    let managed_firewall = config.firewall.is_managed();
    let profiles = Arc::new(RwLock::new(HashMap::new()));
    let profile_iroutes_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inter_profile_policy = {
        let users = users_db.read().await;
        Arc::new(inter_profile::Policy::new(
            &config,
            &profiles,
            profile_iroutes_seen.clone(),
            &users,
        ))
    };
    let state = Arc::new(ServerState {
        startup_config_revision: config_revision(&config_content),
        active_log_file: crate::logging::active_file().map(str::to_owned),
        #[cfg(feature = "experimental-peer-control")]
        peer_direct_policy: peer_control::profile_policy(&config),
        #[cfg(feature = "experimental-peer-control")]
        peer_pauses: peer_control::profile_pauses(&config),
        live_auth_config: Arc::new(RwLock::new(config.auth.clone())),
        config,
        config_command_trust,
        users_db,
        users_reload_lock: Mutex::new(()),
        users_reload_io: Arc::new(tokio::sync::Semaphore::new(1)),
        last_users_reload_failed: Default::default(),
        dummy_password_hashes,
        config_path: Mutex::new(Some(cfg_path.to_string())),
        config_write_lock: Arc::new(Mutex::new(())),
        profiles,
        profile_overrides: Default::default(),
        profile_iroutes_seen,
        inter_profile_policy: Some(inter_profile_policy),
        profile_hook_env: Arc::new(Mutex::new(HashMap::new())),
        restore_hook_commands: std::sync::Mutex::new(HashSet::new()),
        deferred_profiles: Default::default(),
        failed_auth,
        worker_tx: None,
        client_manager: Arc::new(client_manager::ClientManager::with_outbound(
            managed_firewall,
        )),
        metrics: Arc::new(metrics::MetricsState::new()),
        usage: Arc::new(usage::UsageStore::load(&usage::runtime_path()?)?),
        live_web,
        udp_buffer_budget,
    });

    // Control socket (shared across profiles) — the supervisor's panel reaches
    // live client data (list/kick/bandwidth) through this.
    // Fail before spawning services; the socket lease rolls back on startup errors.
    // From this point, cancellation may leave network mutations and async
    // descendants behind. An unfinished worker must retain admission until exit.
    network_lease.arm();
    if managed_firewall {
        crate::profile_teardown::blocking("qeli-start-cleanup", nat::cleanup_all).await??;
        // Use the ordinary server IPv4 lease so Docker bootstrap and profile
        // NAT/routing share the original value and the same terminal cleanup.
        if std::env::var_os("QELI_DOCKER_ENTRYPOINT").as_deref() == Some(std::ffi::OsStr::new("1"))
            && state.config.profiles.iter().any(|profile| {
                profile.enabled && profile.tun.ip_mode != crate::config::server::IpMode::Ipv6
            })
        {
            let enabled = crate::profile_teardown::blocking(
                "qeli-docker-ipv4-forward",
                nat::enable_ip_forward,
            )
            .await?;
            if !enabled {
                log::info!(
                    "Docker: could not acquire ip_forward; configure it on the container if needed"
                );
            }
        }
    }
    let control_listener = control_socket
        .listener
        .take()
        .expect("new control listener");
    let notifications = notify::start()?;
    let (control_shutdown_tx, control_shutdown_rx) = tokio::sync::watch::channel(false);
    let (control_fatal_tx, mut control_fatal_rx) = mpsc::unbounded_channel::<String>();
    let ctrl_state = state.clone();
    let control_task = tokio::spawn(async move {
        let reason =
            match control::run_control_server(ctrl_state, control_listener, control_shutdown_rx)
                .await
            {
                Ok(()) => "control server stopped unexpectedly".to_string(),
                Err(error) => format!("control server failed: {error}"),
            };
        let _ = control_fatal_tx.send(reason);
    });

    // (The web panel runs in the supervisor process, not here.)

    let mut worker_services = crate::profile_tasks::WorkerServices::new();
    worker_services.spawn(
        "usage sweep",
        true,
        usage_sweep(state.clone(), worker_services.subscribe()),
    );
    worker_services.spawn(
        "usage persistence",
        true,
        usage_persistence(state.usage.clone(), worker_services.subscribe()),
    );
    worker_services.spawn(
        "statistics session history",
        false,
        session_statistics_persistence(worker_services.subscribe()),
    );
    worker_services.spawn(
        "session policy",
        true,
        session_policy_sweep(state.clone(), worker_services.subscribe()),
    );
    worker_services.spawn(
        "UDP loss report",
        true,
        udp_drop_report(state.clone(), worker_services.subscribe()),
    );
    let reload = run_sighup_loop(state.clone(), sighup, worker_services.subscribe());
    worker_services.spawn("worker SIGHUP reload", true, async move {
        if let Err(error) = reload.await {
            log::error!("{error}");
        }
    });
    let mut trace_shutdown = worker_services.subscribe();
    worker_services.spawn("packet trace", false, async move {
        tokio::select! {
            biased;
            _ = wait_for_profile_shutdown(&mut trace_shutdown) => {},
            _ = crate::trace::watch() => {},
        }
    });

    // Start one independent supervisor per profile. The JoinSet only watches for a
    // supervisor panic/return; ordinary profile failures are restarted in place.
    let (profile_shutdown_tx, profile_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut profile_set = tokio::task::JoinSet::new();
    for pcfg in &state.config.profiles {
        if !pcfg.enabled {
            log::info!(
                "Profile '{}' is disabled (enabled = false) — not binding",
                pcfg.name
            );
            continue;
        }
        let state = state.clone();
        let pcfg = pcfg.clone();
        let mut profile_shutdown = profile_shutdown_rx.clone();
        profile_set.spawn(async move {
            let pname = pcfg.name.clone();
            let mut retry_secs = 1u64;
            loop {
                if *profile_shutdown.borrow() {
                    return Ok::<(), anyhow::Error>(());
                }
                let started = tokio::time::Instant::now();
                let result =
                    run_profile(state.clone(), pcfg.clone(), profile_shutdown.clone()).await;
                let stopping = *profile_shutdown.borrow();
                if !stopping {
                    match result.result() {
                        Ok(()) => log::warn!("Profile '{}' stopped unexpectedly", pname),
                        Err(e) => log::error!("Profile '{}' error: {}", pname, e),
                    }
                }
                run_post_down(&state, &pname).await;
                // Never launch a replacement over an incompletely released generation.
                // This also keeps its error visible if stop arrives during retry backoff.
                if !result.can_restart() || *profile_shutdown.borrow() {
                    return result
                        .into_result()
                        .map_err(|error| anyhow::anyhow!("profile '{pname}': {error}"));
                }

                // Reset the backoff after a stable generation; persistent setup
                // failures back off so they cannot spin and flood the journal.
                if started.elapsed() >= Duration::from_secs(30) {
                    retry_secs = 1;
                }
                log::warn!(
                    "Profile '{}' will restart in {}s; other profiles remain online",
                    pname,
                    retry_secs
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(retry_secs)) => {}
                    _ = wait_for_profile_shutdown(&mut profile_shutdown) => return Ok(()),
                }
                retry_secs = retry_secs.saturating_mul(2).min(30);
            }
        });
    }

    // Wait for all profiles. SIGINT (ctrl-c) and SIGTERM (how the supervisor and
    // systemd stop us) both shut down gracefully so we can tear down host NAT;
    // SIGUSR1 dumps the packet trace, when one is armed (no-op otherwise).

    // Arm before stop diagnostics: even the first logger call may block.
    let arm_shutdown = || {
        if let Some(budget) = process_budget.as_deref() {
            budget.arm();
        }
    };
    let (via_signal, fatal_reason) = tokio::select! {
        joined = profile_set.join_next() => {
            arm_shutdown();
            let reason = match joined {
                Some(Ok(Ok(()))) => "a profile supervisor ended unexpectedly".to_string(),
                Some(Ok(Err(error))) => format!("a profile supervisor failed: {error}"),
                Some(Err(e)) => format!("a profile supervisor failed: {e}"),
                None => "no profile supervisors remain".to_string(),
            };
            log::error!("{reason}");
            (false, Some(reason))
        },
        reason = worker_services.next_failure() => {
            arm_shutdown();
            log::error!("{reason}");
            (false, Some(reason))
        },
        control = control_fatal_rx.recv() => {
            arm_shutdown();
            let reason = control
                .unwrap_or_else(|| "control server task disappeared".to_string());
            log::error!("{reason}");
            (false, Some(reason))
        },
        _ = sigint.recv() => {
            arm_shutdown();
            log::info!("Received SIGINT, stopping server...");
            (true, None)
        }
        _ = sigterm.recv() => {
            arm_shutdown();
            log::info!("Received SIGTERM, stopping server...");
            (true, None)
        }
    };

    if let Some(budget) = process_budget.as_deref() {
        budget.arm();
        log::info!(
            "worker shutdown: shared 45-second process budget armed; expiry exits 124 with cleanup unconfirmed"
        );
    }
    notifications.request_shutdown();
    let cleanup = async {
        // Finish accepted administrative operations before profiles lose their resources.
        let _ = control_shutdown_tx.send(true);
        worker_services.request_shutdown();
        let mut task_failures = crate::server_shutdown::Failures::default();
        task_failures.record("control task", control_task.await.map_err(Into::into));
        task_failures.record("worker services", worker_services.shutdown().await);

        // Ask every generation to leave through its normal async cleanup path. Aborting the
        // supervisors dropped `ProfileTeardown` synchronously and could remove TUN/NAT while
        // generation-owned tasks were still detached and using those resources.
        let _ = profile_shutdown_tx.send(true);
        crate::server_shutdown::drain_profiles(&mut profile_set, &mut task_failures).await;
        task_failures.record(
            "deferred profile cleanup",
            finish_deferred_profiles(&state).await,
        );

        // Tear down the host NAT rules we installed (the next start also cleans stale
        // rules, so a SIGKILL that skips this is recovered then) and run post_down.
        for pcfg in &state.config.profiles {
            // Unconditional, not `if nat.enabled`. `routing.forward_private` installs rules
            // through `nat::enable_routing` under the SAME `qeli-nat:<profile>` tag — mangle
            // FORWARD TCPMSS plus filter FORWARD ACCEPT for the tun — and nothing removed
            // them on the way out, so `systemctl stop qeli` left ACCEPT rules behind on a host
            // with `FORWARD DROP`. They were only ever cleared by the NEXT start
            // (`cleanup_all`), which never comes if the profile is deleted from the config or
            // the service is disabled. `cleanup` deletes by exact tag and is a no-op when
            // there is nothing to delete, so running it always is strictly safer — it also
            // covers a profile whose NAT was toggled off while running.
            // (Audit 2026-07-27, B6.)
            if managed_firewall {
                let profile_name = pcfg.name.clone();
                let cleanup = crate::profile_teardown::blocking("qeli-final-cleanup", move || {
                    nat::cleanup(&profile_name)
                })
                .await
                .and_then(|result| result);
                if let Err(error) = cleanup {
                    log::error!("Profile '{}': final sweep incomplete: {error}", pcfg.name);
                }
            }
            // Skips any profile whose hook already ran when that profile ended on its own — the
            // snapshot claim lives in `run_post_down`, so a shutdown racing a dying profile cannot fire
            // the hook twice.
            run_post_down(&state, &pcfg.name).await;
        }

        // Every path (including service failure) collects counters after profile writers have
        // stopped, and persists while the exclusive worker lease is still held.
        // Earlier Drop/sweep failures may have been transient. Decide from this final
        // exact ownership pass, while still attempting the accounting flush on failure.
        let owned_cleanup = if managed_firewall {
            crate::profile_teardown::blocking("qeli-owned-cleanup", nat::finish_owned_cleanup)
                .await
                .and_then(|result| result)
        } else {
            Ok(())
        };
        let usage_flush = state.usage.shutdown_async().await;
        // Telemetry is best effort, independent of the worker shutdown result.
        // The final accounting sweep above already observed retired counters.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(statistics::flush_worker_sessions),
        )
        .await;
        crate::server_shutdown::result(
            fatal_reason,
            task_failures.result(),
            owned_cleanup,
            usage_flush,
        )
    };
    // Notifications drain from the same stop point, rather than adding another
    // ten seconds after every network/accounting phase has completed.
    let (result, ()) = tokio::join!(cleanup, notifications.shutdown());
    let exit_process = via_signal || process_budget.is_some();
    if exit_process {
        // Keep the monitor armed through pathname cleanup and final diagnostics.
        drop(control_socket);
    }
    match &result {
        Ok(()) => log::info!("Server shutdown complete"),
        Err(error) => log::error!("{error}"),
    }
    if let Some(budget) = process_budget {
        if !budget.finish() {
            // No logging or Rust Drop here: either may be the very blocked operation
            // the process budget must terminate. Exact ownership journals stay on disk.
            crate::server_shutdown_budget::exit_process();
        }
    }
    if result.is_ok() {
        network_lease.mark_complete();
    }
    if exit_process {
        // CLI workers never hand blocking TUN threads back to Tokio runtime Drop.
        std::process::exit(i32::from(result.is_err()));
    }
    result
}

/// Periodic per-profile UDP loss breakdown. Off the data path entirely: one snapshot of
/// counters the handler already maintains, once per interval, per profile. Silent while
/// nothing is lost, so a healthy server does not gain a log line.
async fn udp_drop_report(
    state: Arc<ServerState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    use crate::transport_core::udp_buffer::UdpBufferSnapshot;

    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous: HashMap<String, UdpBufferSnapshot> = HashMap::new();
    while crate::profile_tasks::worker_tick(&mut tick, &mut shutdown).await {
        let profiles = state.profiles.read().await;
        for (name, profile) in profiles.iter() {
            let now = profile.udp_buffer_counters.snapshot();
            let was = previous.insert(name.clone(), now).unwrap_or_default();
            if now.path.fragmented_records != was.path.fragmented_records {
                log::debug!(
                    "UDP DATA_FRAG on profile '{}': split record attempts +{}, fragments created +{} (not IP fragments or delivery receipts)",
                    name,
                    now.path
                        .fragmented_records
                        .saturating_sub(was.path.fragmented_records),
                    now.path
                        .fragments_created
                        .saturating_sub(was.path.fragments_created)
                );
            }
            let internal = now.internal_drops.saturating_sub(was.internal_drops);
            let kernel = now.kernel_drops.saturating_sub(was.kernel_drops);
            if internal == 0 && kernel == 0 {
                continue;
            }
            log::warn!(
                "UDP loss on profile '{}': kernel +{}, internal +{} (pool_exhausted +{}, queue_full +{}, oversize +{}, unsupported +{}, tun_write +{}), buffer={} KiB, grows={}",
                name,
                kernel,
                internal,
                now.pool_exhausted_drops
                    .saturating_sub(was.pool_exhausted_drops),
                now.queue_full_drops.saturating_sub(was.queue_full_drops),
                now.oversize_drops.saturating_sub(was.oversize_drops),
                now.unsupported_drops.saturating_sub(was.unsupported_drops),
                now.tun_write_drops.saturating_sub(was.tun_write_drops),
                now.granted_recv_bytes / 1024,
                now.grow_events
            );
        }
    }
}

/// Persist on a separate tick. A slow write must never gate the quota sweep.
async fn usage_persistence(
    usage: Arc<usage::UsageStore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while crate::profile_tasks::worker_tick(&mut tick, &mut shutdown).await {
        if let Err(error) = usage.flush_async().await {
            log::error!("usage: periodic flush failed: {error}");
        }
    }
}

async fn session_statistics_persistence(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while crate::profile_tasks::worker_tick(&mut tick, &mut shutdown).await {
        match tokio::task::spawn_blocking(statistics::flush_worker_sessions).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => log::debug!("Statistics session history unavailable: {e}"),
            Err(e) => log::debug!("Statistics session history task failed: {e}"),
        }
    }
}

async fn session_policy_sweep(
    state: Arc<ServerState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while crate::profile_tasks::worker_tick(&mut tick, &mut shutdown).await {
        // Recheck immutable packet permissions and reduced device caps as well as
        // absence/disablement: admission may have finished after the reload scan.
        control::apply_user_policy_to_sessions(&state).await;
    }
}

/// Collect live and retired session counters and apply quotas/expiry in memory.
async fn usage_sweep(state: Arc<ServerState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // One bit per warning threshold, scoped to a concrete session id. Reconnects receive a
    // fresh notice while a long-lived session is not spammed every ten seconds.
    let mut management_notices: HashMap<u64, u8> = HashMap::new();
    while crate::profile_tasks::worker_tick(&mut tick, &mut shutdown).await {
        let usage_snapshot = state.usage.collect_snapshot();

        // The snapshot is used for warning notices and to find candidates.
        // Revalidate the policy and fresh bytes when taking a session offline.
        let mut authorized_profiles = HashMap::new();
        let now = usage::now_unix();
        // Per-user caps snapshot from the (hot-reloadable) users DB.
        let (limit_gb, expire): (HashMap<String, u64>, HashMap<String, Option<i64>>) = {
            let db = state.users_db.read().await;
            let mut l = HashMap::new();
            let mut e = HashMap::new();
            for u in &db.users {
                let key = u.usage_account_key().into_owned();
                l.insert(key.clone(), u.data_limit_gb);
                e.insert(key.clone(), u.expire_at);
                if u.enabled && u.permits_session_at(now) {
                    authorized_profiles.insert(key, u.profiles.clone());
                }
            }
            (l, e)
        };
        let mut live: HashSet<u64> = HashSet::new();
        let mut to_kick: HashMap<String, Vec<_>> = HashMap::new();
        #[cfg(feature = "experimental-roaming")]
        let mut to_notice: Vec<(
            Arc<crate::server::handler::SessionShared>,
            crate::protocol::control_v2::Notice,
            u8,
        )> = Vec::new();
        {
            let profiles = state.profiles.read().await;
            for (pname, profile) in profiles.iter() {
                let sessions = profile.sessions.read().await;
                for (ip, s) in sessions.by_ip.iter() {
                    // All tracked sessions were folded before checking download-only caps.
                    live.insert(s.session_id);

                    let access_revoked =
                        !authorized_profiles
                            .get(&s.usage_key)
                            .is_some_and(|allowed| {
                                allowed.is_empty() || allowed.iter().any(|name| name == pname)
                            });
                    let gb = limit_gb.get(&s.usage_key).copied().unwrap_or(0);
                    let used_down = usage_snapshot
                        .get(&s.usage_key)
                        .map_or(0, |usage| usage.used_down);
                    let over = gb > 0 && used_down >= gb.saturating_mul(1_000_000_000);
                    let expired = expire
                        .get(&s.usage_key)
                        .copied()
                        .flatten()
                        .map(|x| now >= x)
                        .unwrap_or(false);
                    #[cfg(feature = "experimental-roaming")]
                    if !over && gb > 0 {
                        let limit = gb.saturating_mul(1_000_000_000);
                        let used = used_down;
                        let percent = used.saturating_mul(100) / limit.max(1);
                        let (bit, threshold) = if percent >= 95 {
                            (2, 95)
                        } else if percent >= 80 {
                            (1, 80)
                        } else {
                            (0, 0)
                        };
                        if bit != 0
                            && management_notices.get(&s.session_id).copied().unwrap_or(0) & bit
                                == 0
                        {
                            to_notice.push((
                                s.clone(),
                                crate::protocol::control_v2::Notice {
                                    kind: crate::protocol::control_v2::NoticeKind::QuotaWarning,
                                    severity: crate::protocol::control_v2::NoticeSeverity::Warning,
                                    message: format!("Data quota is {percent}% used"),
                                    value: Some(threshold),
                                    deadline_unix: None,
                                },
                                bit,
                            ));
                        }
                    }
                    #[cfg(feature = "experimental-roaming")]
                    if !expired {
                        if let Some(deadline) = expire.get(&s.usage_key).copied().flatten() {
                            let remaining = deadline.saturating_sub(now);
                            let (bit, days) = if remaining <= 86_400 {
                                (8, 1)
                            } else if remaining <= 7 * 86_400 {
                                (4, 7)
                            } else {
                                (0, 0)
                            };
                            if bit != 0
                                && management_notices.get(&s.session_id).copied().unwrap_or(0) & bit
                                    == 0
                            {
                                to_notice.push((
                                    s.clone(),
                                    crate::protocol::control_v2::Notice {
                                        kind:
                                            crate::protocol::control_v2::NoticeKind::ExpiryWarning,
                                        severity:
                                            crate::protocol::control_v2::NoticeSeverity::Warning,
                                        message: format!("Account expires in {days} day(s)"),
                                        value: Some(days),
                                        deadline_unix: Some(deadline),
                                    },
                                    bit,
                                ));
                            }
                        }
                    }
                    if access_revoked || over || expired {
                        to_kick
                            .entry(pname.clone())
                            .or_default()
                            .push((*ip, s.session_id));
                    }
                }
            }
        }

        management_notices.retain(|session_id, _| live.contains(session_id));
        #[cfg(feature = "experimental-roaming")]
        for (session, notice, bit) in to_notice {
            let event = crate::protocol::control_v2::ManagementEvent::Notice(notice);
            if session.send_management(&event).await {
                management_notices
                    .entry(session.session_id)
                    .and_modify(|bits| *bits |= bit)
                    .or_insert(bit);
            }
        }

        enforce_usage_disconnects(&state, to_kick).await;
    }
}

type UsageKickCandidates = HashMap<String, Vec<(std::net::IpAddr, u64)>>;
#[cfg(feature = "experimental-roaming")]
type UsageDisconnect = (
    String,
    Arc<handler::SessionShared>,
    notify::AccountDisconnect,
);

fn usage_disconnect_reason(
    user: Option<&crate::config::users::UserEntry>,
    profile: &str,
    used_down: u64,
    now: i64,
) -> Option<notify::AccountDisconnect> {
    let allowed = user.is_some_and(|user| {
        user.enabled && user.allowed_on_profile(profile) && user.permits_session_at(now)
    });
    let over = user.is_some_and(|user| {
        user.data_limit_gb > 0 && used_down >= user.data_limit_gb.saturating_mul(1_000_000_000)
    });
    let expired = user
        .and_then(|user| user.expire_at)
        .is_some_and(|expiry| now >= expiry);
    notify::AccountDisconnect::from_policy(!allowed, over, expired)
}

/// Remove authoritative routing/ingress eligibility before notification I/O.
async fn enforce_usage_disconnects(state: &ServerState, candidates: UsageKickCandidates) {
    let mut removed = Vec::new();
    for (name, candidates) in candidates {
        let Some(profile) = state.profiles.read().await.get(&name).cloned() else {
            continue;
        };
        // Same lock order as admission. Keep the lease bound until its routes are removed.
        let _admission = profile.admission.lock().await;
        let (kicked, routes) = {
            let users = state.users_db.read().await;
            let mut sessions = profile.sessions.write().await;
            let mut kicked = Vec::new();
            let mut routes = Vec::new();
            for (ip, id) in candidates {
                let Some(session) = sessions
                    .by_ip
                    .get(&ip)
                    .filter(|s| s.session_id == id)
                    .cloned()
                else {
                    continue;
                };
                state.usage.with_download(&session.usage_key, |used| {
                    let Some(reason) = usage_disconnect_reason(
                        users
                            .find_user(&session.username)
                            .filter(|user| user.usage_account_key() == session.usage_key.as_str()),
                        &name,
                        used,
                        usage::now_unix(),
                    ) else {
                        return;
                    };
                    // Revalidation and removal are serialized with a successful usage reset.
                    if let Some(session) = sessions.remove(ip) {
                        session.mark_revoked();
                        routes.extend(sessions.take_client_routes(ip));
                        kicked.push((session, reason));
                    }
                });
            }
            (kicked, routes)
        };
        if !routes.is_empty() {
            let _ = handler::program_client_subnet_routes(false, &routes, &profile.config.tun.name)
                .await;
        }
        let mut pool = profile.pool.lock().await;
        for (session, reason) in kicked {
            pool.release(&session.device_key);
            removed.push((name.clone(), session, reason));
        }
    }

    #[cfg(feature = "experimental-roaming")]
    deliver_usage_disconnects(&removed).await;

    for (name, session, reason) in removed {
        // Also close legacy sessions and writers whose final reason could not be sent.
        session.kick_all();
        log::info!(
            "usage: disconnected '{}' on profile '{}' - {}",
            crate::util::log_identity(&session.username),
            name,
            reason.detail()
        );
        notify::fire_enforced_disconnect(&session.username, &name, reason);
        notify::fire_disconnect(&session.username, &name, session.peer);
    }
}

#[cfg(feature = "experimental-roaming")]
async fn deliver_usage_disconnects(removed: &[UsageDisconnect]) {
    let mut deliveries = tokio::task::JoinSet::new();
    for (_, session, reason) in removed {
        let session = session.clone();
        let reason = *reason;
        deliveries.spawn(async move {
            session.send_enforced_kick(reason).await;
            session.kick_all();
        });
    }
    // One deadline for the cohort. Revocation is already in force even if all
    // clients are unreachable. Drop cancels attempts the writers did not finish.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while deliveries.join_next().await.is_some() {}
    })
    .await;
}

#[cfg(test)]
mod usage_policy_tests {
    use super::*;

    #[test]
    fn downlink_hashes_only_when_choosing_between_bonded_writers() {
        let session = client_route_tests::session(108, "10.8.0.2".parse().unwrap());
        let unused_hash = || panic!("a flow hash cannot affect this selection");
        assert!(session.pick_stream(unused_hash).is_none());

        let add_writer = |id| {
            let (writer, _packets) = mpsc::channel(1);
            session.streams.lock().unwrap().push(handler::StreamHandle {
                #[cfg(feature = "experimental-roaming")]
                logical_slot_id: id as u32,
                #[cfg(feature = "experimental-roaming")]
                ready: true,
                stream_id: id,
                #[cfg(target_os = "linux")]
                tcp_sample: None,
                codec: Arc::new(std::sync::Mutex::new(
                    crate::protocol::packet::PacketCodec::new([0; 32]),
                )),
                writer: writer.clone(),
                #[cfg(feature = "experimental-roaming")]
                terminal_management: mpsc::channel(1).0,
                kick_tx: mpsc::channel(1).0,
                #[cfg(feature = "experimental-roaming")]
                retire_tx: tokio::sync::watch::channel(false).0,
                shutdown_tx: tokio::sync::watch::channel(false).0,
            });
            writer
        };

        let first = add_writer(0);
        assert!(session
            .pick_stream(unused_hash)
            .unwrap()
            .same_channel(&first));
        let second = add_writer(1);
        assert!(session.pick_stream(|| 2).unwrap().same_channel(&first));
        assert!(session.pick_stream(|| 3).unwrap().same_channel(&second));
        #[cfg(feature = "experimental-roaming")]
        {
            let mut writers = session.streams.lock().unwrap();
            writers[0].ready = false;
            assert!(SessionShared::pick_ready_stream(&writers, 4, unused_hash)
                .unwrap()
                .writer
                .same_channel(&second));
            writers[1].ready = false;
            assert!(SessionShared::pick_ready_stream(&writers, 4, unused_hash).is_none());
            writers[0].ready = true;
            writers[1].ready = true;
            assert!(SessionShared::pick_ready_stream(&writers, 4, || 3)
                .unwrap()
                .writer
                .same_channel(&first));
            assert!(SessionShared::pick_ready_stream(&writers, 4, || 1)
                .unwrap()
                .writer
                .same_channel(&second));
        }
    }

    #[test]
    fn downlink_counts_only_packets_accepted_by_the_writer() {
        let session = client_route_tests::session(108, "10.8.0.2".parse().unwrap());
        let pool = BufferPool::new(2, 256).unwrap();
        let (writer, mut reader) = mpsc::channel(1);
        for len in [100, 150] {
            let mut packet = pool.try_acquire().unwrap();
            packet.as_vec_mut().resize(len, 0);
            session.queue_downlink(&writer, packet);
        }
        assert_eq!(reader.try_recv().unwrap().len(), 100);
        assert!(reader.try_recv().is_err());
        assert_eq!(
            session
                .bytes_sent
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        assert_eq!(
            session.dropped.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[cfg(feature = "experimental-roaming")]
    #[tokio::test]
    async fn usage_disconnect_delivery_does_not_wait_for_previous_session() {
        fn fixture(
            id: u64,
        ) -> (
            Arc<handler::SessionShared>,
            mpsc::Receiver<handler::TerminalManagementWrite>,
            mpsc::Receiver<()>,
        ) {
            let mut session = client_route_tests::session(id, "10.8.0.2".parse().unwrap());
            Arc::get_mut(&mut session).unwrap().management_v1 = true;
            let (terminal_management, terminal_rx) = mpsc::channel(1);
            let (kick_tx, kick_rx) = mpsc::channel(1);
            session.streams.lock().unwrap().push(handler::StreamHandle {
                logical_slot_id: 0,
                ready: true,
                stream_id: id,
                tcp_sample: None,
                codec: Arc::new(std::sync::Mutex::new(
                    crate::protocol::packet::PacketCodec::new([0; 32]),
                )),
                writer: mpsc::channel(1).0,
                terminal_management,
                kick_tx,
                retire_tx: tokio::sync::watch::channel(false).0,
                shutdown_tx: tokio::sync::watch::channel(false).0,
            });
            session.mark_revoked();
            (session, terminal_rx, kick_rx)
        }
        let (slow, mut slow_rx, _slow_kick) = fixture(109);
        let (fast, mut fast_rx, mut fast_kick) = fixture(110);
        let removed = vec![
            ("tcp".to_owned(), slow, notify::AccountDisconnect::Expired),
            ("udp".to_owned(), fast, notify::AccountDisconnect::OverQuota),
        ];
        let delivery = tokio::spawn(async move { deliver_usage_disconnects(&removed).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            let stalled = slow_rx.recv().await.unwrap();
            fast_rx.recv().await.unwrap().sent.send(true).unwrap();
            fast_kick.recv().await.unwrap();
            // The first writer has still not acknowledged the frame.
            stalled.sent.send(true).unwrap();
        })
        .await
        .unwrap();
        delivery.await.unwrap();
    }

    #[test]
    fn schedule_only_disconnects_existing_sessions_when_requested() {
        let mut user = crate::config::users::UserEntry {
            enabled: true,
            ..Default::default()
        };
        user.access_schedule = Some(
            serde_json::from_value(serde_json::json!({
                "mode":"deny","utc_offset_minutes":0,"blocked_until":60,"windows":[]
            }))
            .unwrap(),
        );
        assert!(!user.permits_login_at(30));
        assert_eq!(usage_disconnect_reason(Some(&user), "tcp", 0, 30), None);
        user.access_schedule.as_mut().unwrap().disconnect_active = true;
        assert!(usage_disconnect_reason(Some(&user), "tcp", 0, 30).is_some());
        assert_eq!(usage_disconnect_reason(Some(&user), "tcp", 0, 60), None);
    }

    #[test]
    fn revalidation_uses_updated_quota_expiry_and_access() {
        let mut user = crate::config::users::UserEntry {
            enabled: true,
            data_limit_gb: 1,
            expire_at: Some(60),
            ..Default::default()
        };
        let cap = 1_000_000_000;
        assert_eq!(
            usage_disconnect_reason(Some(&user), "tcp", cap, 30),
            Some(notify::AccountDisconnect::OverQuota)
        );
        assert_eq!(usage_disconnect_reason(Some(&user), "tcp", 0, 30), None);
        user.data_limit_gb = 2;
        assert_eq!(usage_disconnect_reason(Some(&user), "tcp", cap, 30), None);
        assert_eq!(
            usage_disconnect_reason(Some(&user), "tcp", cap, 60),
            Some(notify::AccountDisconnect::Expired)
        );
        user.expire_at = Some(120);
        assert_eq!(usage_disconnect_reason(Some(&user), "tcp", cap, 60), None);
        user.enabled = false;
        assert_eq!(
            usage_disconnect_reason(Some(&user), "tcp", cap, 60),
            Some(notify::AccountDisconnect::AccessRevoked)
        );
    }
}

pub async fn run_supervisor(cfg_path: &str) -> anyhow::Result<()> {
    // Install all signal handlers before the panel, outbound clients or worker exist.
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| anyhow::anyhow!("failed to install SIGTERM handler: {}", e))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| anyhow::anyhow!("failed to install SIGINT handler: {}", e))?;
    let sighup = signal(SignalKind::hangup())
        .map_err(|e| anyhow::anyhow!("failed to install SIGHUP handler: {}", e))?;
    // Validate the config parses and has at least one profile before starting.
    let (config_content, config_command_trust) = crate::config_source::load(cfg_path)?.into_parts();
    let (config, bad_values): (ServerConfig, Vec<String>) =
        crate::config::parse_server_config_reporting(&config_content)?;
    reject_bad_config_values(&bad_values)?;
    ensure_firewall_mode_trust(&config, &config_command_trust)?;
    ensure_users_file_trust(&config, &config_command_trust)?;
    ensure_tls_paths_trust(&config, &config_command_trust)?;
    for profile in &config.profiles {
        ensure_identity_key_trust(profile, &config_command_trust)?;
    }
    validate_profiles(&config)?;

    // Pre-flight: refuse to start a config that would cut this box off the network
    // (e.g. a tunnel whose address IS the host's default gateway). Deliberately here,
    // in the SUPERVISOR and before the panel or the worker come up: by the time the
    // worker brings up a TUN the damage is done, and a failed worker under
    // Restart=on-failure would re-do it on every retry. Fails open when the host state
    // cannot be read — see the module docs.
    preflight::run(&config)?;
    let managed_firewall = config.firewall.is_managed();

    // Users DB for the panel (display + create/update/delete). The worker holds
    // its own copy and hot-reloads it on SIGHUP after the panel edits the file.
    // Same union-load (file + inline, file wins) the worker uses, so the panel
    // shows exactly what the data plane authenticates against.
    // `?`, not `unwrap_or_default()`: swallowing the error showed the operator an EMPTY user
    // list in the panel and let them "fix" it by re-creating accounts — writing a fresh file
    // over the one that failed to load. The supervisor must fail the same way the worker
    // does. (Audit 2026-08-02, §5.)
    let loaded_users = load_users_db_for_runtime(&config)?;
    let dummy_password_hashes = Arc::new(RwLock::new(handler::dummy_password_hash_candidates(
        &loaded_users,
    )));
    let users_db = Arc::new(RwLock::new(loaded_users));

    // Supervisor (web panel) — governs admin-login brute-force: `[web] brute_force`,
    // a policy independent of the VPN-auth one the worker enforces above.
    let bf = &config.web.brute_force;
    let failed_auth = Arc::new(Mutex::new(FailedAuthTracker::new(
        bf.enabled,
        bf.max_attempts,
        bf.window_secs,
        bf.lockout_secs,
    )));

    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::channel::<WorkerCmd>(8);

    let live_web = Arc::new(RwLock::new(config.web.clone()));
    let udp_buffer_budget = server_udp_buffer_budget(&config)?;
    let state = Arc::new(ServerState {
        startup_config_revision: config_revision(&config_content),
        active_log_file: crate::logging::active_file().map(str::to_owned),
        #[cfg(feature = "experimental-peer-control")]
        peer_direct_policy: peer_control::profile_policy(&config),
        #[cfg(feature = "experimental-peer-control")]
        peer_pauses: peer_control::profile_pauses(&config),
        live_auth_config: Arc::new(RwLock::new(config.auth.clone())),
        config,
        config_command_trust,
        users_db,
        users_reload_lock: Mutex::new(()),
        users_reload_io: Arc::new(tokio::sync::Semaphore::new(1)),
        last_users_reload_failed: Default::default(),
        dummy_password_hashes,
        config_path: Mutex::new(Some(cfg_path.to_string())),
        config_write_lock: Arc::new(Mutex::new(())),
        profiles: Arc::new(RwLock::new(HashMap::new())),
        profile_overrides: Default::default(),
        profile_iroutes_seen: Default::default(),
        inter_profile_policy: Default::default(),
        profile_hook_env: Arc::new(Mutex::new(HashMap::new())),
        restore_hook_commands: std::sync::Mutex::new(HashSet::new()),
        deferred_profiles: Default::default(),
        failed_auth,
        worker_tx: Some(worker_tx),
        client_manager: Arc::new(client_manager::ClientManager::with_outbound(
            managed_firewall,
        )),
        metrics: Arc::new(metrics::MetricsState::new()),
        // READ-ONLY on purpose: the worker owns this file. The supervisor only serves
        // /api/usage (which calls reload() first), and a writable handle here rolled the
        // file back to its startup snapshot via Drop on every clean shutdown. (K3)
        usage: Arc::new(usage::UsageStore::load_read_only(&usage::runtime_path()?)),
        live_web,
        udp_buffer_budget,
    });

    let exe = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("cannot resolve current_exe for worker: {}", e))?;
    let notifications = notify::start()?;
    let mut services = crate::server_supervisor::SupervisorServices::new();

    services.spawn(
        "supervisor SIGHUP reload",
        run_sighup_loop(state.clone(), sighup, services.subscribe()),
    );

    // Optional on-disk history is independent of panel availability. A failure
    // here is telemetry-only and must never prevent a VPN worker from starting.
    let init = state.metrics.statistics.clone();
    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || init.configure()),
    )
    .await
    {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => log::warn!("Statistics initialisation unavailable: {e}"),
        Ok(Err(e)) => log::warn!("Statistics initialisation task failed: {e}"),
        Err(_) => log::warn!("Statistics initialisation timed out; VPN startup continues"),
    }

    // Web panel — the always-up control plane.
    //
    // The outcome is AWAITED (briefly) rather than assumed. This used to be spawn-and-forget,
    // and the status line below then said "panel on" regardless — an operator was told the
    // control plane was up while the port refused connections. (Audit 2026-08-01, §P2.)
    let panel_state = if state.config.web.enabled {
        let web_state = state.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let shutdown = services.subscribe();
        services.spawn("web panel", async move {
            web::start(web_state, Some(tx), shutdown).await
        });
        // Bounded: a panel that has not reported either way within a few seconds is not
        // something to hold the whole worker on. Timing out reports the honest "unknown"
        // rather than inventing success.
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(true)) => "on",
            Ok(Ok(false)) | Ok(Err(_)) => "FAILED TO START",
            Err(_) => "starting (not confirmed)",
        }
    } else {
        log::warn!("web.enabled is false — the supervisor has no panel to serve");
        "off"
    };

    // Start the owners even if opening SQLite is still in progress. Both
    // tasks remain dormant in a headless, opted-out deployment.
    {
        let m = state.metrics.clone();
        // Exclude THIS server's tunnel interfaces from the WAN counters by name — a
        // profile whose tun.name is not vpn*/tun* used to be counted as WAN. (S4)
        let tun_names: Vec<String> = state
            .config
            .profiles
            .iter()
            .map(|p| p.tun.name.clone())
            .collect();
        let shutdown = services.subscribe();
        let panel_enabled = state.config.web.enabled;
        services.spawn("metrics sampler", async move {
            metrics::run_sampler(
                m,
                tun_names,
                panel_enabled,
                control::control_socket_path(),
                shutdown,
            )
            .await;
            Ok(())
        });
        let m = state.metrics.clone();
        let usage = state.usage.clone();
        let shutdown = services.subscribe();
        services.spawn("statistics history", async move {
            metrics::run_history_writer(m, usage, shutdown).await;
            Ok(())
        });
    }

    // Worker notifications also serve deployments with the web panel disabled.
    let shutdown = services.subscribe();
    services.spawn("worker notification monitor", async move {
        notify::monitor_worker(shutdown).await;
        Ok(())
    });

    // systemd: publish the running version as the `systemctl status` Status: line, so the
    // service "knows" and shows its version (needs NotifyAccess=main in the unit; no-op
    // otherwise). Also log it plainly so it lands in the journal regardless of systemd.
    // `panel_state` is what the panel ACTUALLY did, not what the config asked for. These two
    // lines are where an operator looks to see the service is healthy, and they used to print
    // "panel on" from `web.enabled` alone — a config field, which says nothing about whether
    // anything bound. (Audit 2026-08-01, §P2.)
    log::info!(
        "qeli v{} — control plane up ({} profile(s), panel {})",
        env!("CARGO_PKG_VERSION"),
        state.config.profiles.len(),
        panel_state
    );
    sd_notify(&format!(
        "STATUS=qeli v{} — {} profile(s), panel {}\n",
        env!("CARGO_PKG_VERSION"),
        state.config.profiles.len(),
        panel_state
    ));

    // Notify (Tier-3): announce that the control plane is up (no-op if disabled).
    notify::fire(
        notify::Event::ServerStart,
        &format!("qeli {} control plane is up", env!("CARGO_PKG_VERSION")),
    );

    // Auto-connect any client profiles flagged `autostart = true` (set in the panel's
    // Client tab or directly in the file). A client tunnel dials a REMOTE server, so it
    // is independent of the local worker — bring them up as soon as the supervisor is.
    // External servers cannot let a managed child change this namespace's firewall.
    if managed_firewall {
        let cm = state.client_manager.clone();
        let mut shutdown = services.subscribe();
        services.spawn("client autostart", async move {
            tokio::select! {
                biased;
                _ = crate::server_supervisor::wait_for_shutdown(&mut shutdown) => {},
                _ = cm.start_autostart() => {},
            }
            Ok(())
        });
    }

    // Supervise the data-plane worker child process.
    let spawn_worker = |startup: Option<&std::fs::File>| {
        // Remember before spawning, including configurations introduced by a local
        // administrator between worker generations. Never release these references on
        // worker exit: a concurrently stopping generation can still execute post_down.
        let pinned = startup
            .map(|file| {
                use std::os::fd::AsFd;
                crate::config_source::read_sealed_startup(file.as_fd(), MAX_SERVER_INI_BYTES)
            })
            .transpose()?;
        let disk = pinned
            .is_none()
            .then(|| read_config_text(cfg_path).ok())
            .flatten();
        if let Some(text) = pinned
            .as_ref()
            .map(crate::StartupConfig::text)
            .or(disk.as_deref())
        {
            if let Ok(config) = crate::config::parse_server_config(text) {
                state.remember_restore_hooks(&config);
            }
        }
        let mut command = tokio::process::Command::new(&exe);
        command
            .arg("_worker")
            .arg("-c")
            .arg(cfg_path)
            .env(
                "QELI_EXPECTED_WORKER_FIREWALL",
                state.config.firewall.to_string(),
            )
            .kill_on_drop(true);
        if let Some(file) = startup {
            command
                .arg("--startup-snapshot")
                .stdin(std::process::Stdio::from(file.try_clone()?));
        }
        command.spawn()
    };

    // Stop outbound clients concurrently with the worker. Admission closes in the
    // signal future before supervision requests SIGTERM, not after its sixty-second wait.
    // Primary completion also starts side cleanup if supervision returns without a signal.
    let stopping_notifications = &notifications;
    let stopping_state = &state;
    let services_stop = services.stop_sender();
    let (worker_result, (client_result, (), service_result)) = crate::server_shutdown::coordinate(
        |stopping| async move {
            crate::server_supervisor::supervise(
                spawn_worker,
                signal_worker,
                |pid| {
                    stopping_state.metrics.worker_pid.store(
                        pid.unwrap_or(0) as i32,
                        std::sync::atomic::Ordering::Relaxed,
                    )
                },
                &mut worker_rx,
                async {
                    tokio::select! {
                        _ = sigint.recv() => {},
                        _ = sigterm.recv() => {},
                    }
                    stopping_state.client_manager.request_shutdown();
                    stopping_notifications.request_shutdown();
                    services_stop.send_replace(true);
                    let _ = stopping.send(true);
                },
                crate::server_supervisor::SupervisorPolicy::default(),
            )
            .await
        },
        || async {
            tokio::join!(
                state.client_manager.shutdown_all(),
                notifications.shutdown(),
                services.shutdown()
            )
        },
    )
    .await;
    let mut shutdown_failures = crate::server_shutdown::Failures::default();
    shutdown_failures.record("worker", worker_result.map_err(Into::into));
    shutdown_failures.record("outbound clients", client_result);
    shutdown_failures.record("control-plane services", service_result);
    let result = shutdown_failures.result();

    match &result {
        Ok(()) => log::info!("Supervisor shutdown complete"),
        Err(error) => log::error!("Supervisor shutdown failed: {error}"),
    }
    result
}

/// Signal only a still-owned, unreaped child. `try_wait` makes an already exited
/// worker a no-op; no detached task can recycle this PID while it is being used here.
fn signal_worker(
    child: &mut tokio::process::Child,
    signal: crate::server_supervisor::WorkerSignal,
) -> std::io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    let Some(pid) = child.id() else {
        return Ok(());
    };
    let signal = match signal {
        crate::server_supervisor::WorkerSignal::Stop => libc::SIGTERM,
        crate::server_supervisor::WorkerSignal::ReloadUsers => libc::SIGHUP,
    };
    if unsafe { libc::kill(pid as i32, signal) } == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

/// Startup-only fields must be named when SIGHUP applies the live users/policy subset.
fn sighup_startup_only_fields(
    startup: &ServerConfig,
    candidate: &ServerConfig,
) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if startup.auth.require_client_key_proof != candidate.auth.require_client_key_proof {
        changed.push("auth.require_client_key_proof");
    }
    if startup.auth.bind_static_to_session != candidate.auth.bind_static_to_session {
        changed.push("auth.bind_static_to_session");
    }
    if startup.firewall != candidate.firewall {
        changed.push("server.firewall");
    }
    if startup.isolate_profiles != candidate.isolate_profiles {
        changed.push("server.isolate_profiles");
    }
    if startup.inter_profile_allow != candidate.inter_profile_allow {
        changed.push("server.inter_profile_allow");
    }
    if startup.logging.level != candidate.logging.level {
        changed.push("logging.level");
    }
    if startup.logging.file != candidate.logging.file {
        changed.push("logging.file");
    }
    if startup.logging.time_format != candidate.logging.time_format {
        changed.push("logging.time_format");
    }
    if startup.logging.format != candidate.logging.format {
        changed.push("logging.format");
    }
    changed
}

fn enabled_profile_names(config: &ServerConfig) -> HashSet<String> {
    config
        .profiles
        .iter()
        .filter(|profile| profile.enabled)
        .map(|profile| profile.name.clone())
        .collect()
}

/// Compare parsed profiles structurally. The in-memory serde value is used only
/// for equality; the persisted config remains INI. Map insertion order is ignored,
/// while every runtime field (including repeated routes/listeners) is compared.
fn changed_live_profile_settings(
    startup: &ServerConfig,
    candidate: &ServerConfig,
    live: &HashSet<String>,
) -> Vec<String> {
    candidate
        .profiles
        .iter()
        .filter(|profile| profile.enabled && live.contains(&profile.name))
        .filter(|profile| {
            let Some(old) = startup
                .profiles
                .iter()
                .find(|old| old.enabled && old.name == profile.name)
            else {
                return true;
            };
            match (serde_json::to_value(old), serde_json::to_value(profile)) {
                (Ok(before), Ok(after)) => before != after,
                _ => true,
            }
        })
        .map(|profile| profile.name.clone())
        .collect()
}

const USERS_RELOAD_TIMEOUT: Duration = Duration::from_secs(5);

async fn run_sighup_loop(
    state: Arc<ServerState>,
    mut sighup: tokio::signal::unix::Signal,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = crate::server_supervisor::wait_for_shutdown(&mut shutdown) => return Ok(()),
            received = sighup.recv() => {
                anyhow::ensure!(received.is_some(), "SIGHUP stream closed");
                tokio::select! {
                    biased;
                    _ = crate::server_supervisor::wait_for_shutdown(&mut shutdown) => return Ok(()),
                    _ = reload_on_sighup(&state) => {}
                }
            }
        }
    }
}

/// Keep admission with the actual blocking operation, including after a timeout.
async fn reload_read<T: Send + 'static>(
    permits: Arc<tokio::sync::Semaphore>,
    deadline: tokio::time::Instant,
    read: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let permit = tokio::time::timeout_at(deadline, permits.acquire_owned()).await??;
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "reload read deadline elapsed"
    );
    tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            read()
        }),
    )
    .await??
}

fn read_reload_config(
    path: &str,
) -> anyhow::Result<(ServerConfig, crate::config_source::CommandTrust)> {
    let (text, trust) = crate::config_source::load(path)?.into_parts();
    let (config, findings) = crate::config::parse_server_config_reporting(&text)?;
    anyhow::ensure!(
        findings.is_empty(),
        "{} unreadable settings:\n  {}",
        findings.len(),
        findings.join("\n  ")
    );
    validate_profiles(&config)?;
    Ok((config, trust))
}

async fn reload_on_sighup(state: &Arc<ServerState>) -> bool {
    let deadline = tokio::time::Instant::now() + USERS_RELOAD_TIMEOUT;
    let Ok(_reload_guard) = tokio::time::timeout_at(deadline, state.users_reload_lock.lock()).await
    else {
        log::warn!("SIGHUP: another reload is still running");
        return false;
    };
    // The reload carries a full configuration and several nested futures.
    // Do not embed its entire state in each caller (control or signal task).
    let applied = Box::pin(reload_on_sighup_inner(state, deadline)).await;
    state
        .last_users_reload_failed
        .store(!applied, std::sync::atomic::Ordering::Release);
    applied
}

async fn reload_on_sighup_inner(state: &Arc<ServerState>, deadline: tokio::time::Instant) -> bool {
    let Ok(config_path) = tokio::time::timeout_at(deadline, state.config_path.lock()).await else {
        log::warn!("SIGHUP: config path lock timed out");
        return false;
    };
    let path = config_path.clone();
    drop(config_path);
    let Some(path) = path else {
        log::warn!("SIGHUP: no config path recorded, cannot reload");
        return false;
    };
    let (new_config, new_trust) =
        match reload_read(state.users_reload_io.clone(), deadline, move || {
            read_reload_config(&path)
        })
        .await
        {
            Ok(candidate) => candidate,
            Err(error) => {
                log::error!(
                    "SIGHUP: cannot prepare configuration: {error:#} — keeping current auth state"
                );
                return false;
            }
        };
    if new_config.auth.users_file != state.config.auth.users_file {
        log::error!(
            "SIGHUP: auth.users_file changed from '{}' to '{}' — restart required; keeping current auth state",
            state.config.auth.users_file,
            new_config.auth.users_file
        );
        return false;
    }
    if let Err(error) = ensure_users_file_trust(&new_config, &new_trust) {
        log::error!("SIGHUP: {error} — keeping current auth state");
        return false;
    }
    if let Err(error) = ensure_profile_alias_trust(&new_config, &new_trust) {
        log::error!("SIGHUP: {error} — keeping current auth state");
        return false;
    }
    // Take the auth lease before reading the file. Otherwise a control-side
    // password reset could commit between this read and publishing the snapshot.
    // A rename on disk is not a running profile rename. Until the worker
    // restarts, ACLs must resolve against the names that still own sessions.
    let mut auth_config = new_config.clone();
    if state.worker_tx.is_none()
        && (state
            .config
            .profiles
            .iter()
            .any(|p| !p.previous_names.is_empty())
            || new_config
                .profiles
                .iter()
                .any(|p| !p.previous_names.is_empty()))
    {
        auth_config.profiles = worker_auth_profiles(&state.config, &new_config);
    }
    let Ok(mut auth) = tokio::time::timeout_at(deadline, state.live_auth_config.write()).await
    else {
        log::warn!("SIGHUP: auth state lock timed out");
        return false;
    };
    let (db, dummy_password_hashes) =
        match reload_read(state.users_reload_io.clone(), deadline, move || {
            let db = load_users_db_for_runtime(&auth_config)?;
            let hashes = handler::dummy_password_hash_candidates(&db);
            Ok((db, hashes))
        })
        .await
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                log::error!(
                    "SIGHUP: failed to reload users from '{}': {} — keeping current auth state",
                    new_config.auth.users_file,
                    crate::config::users::users_error_message(&error)
                );
                return false;
            }
        };

    // 1. Reload the users database (add/disable users, change routes/limits/
    //    allowed-profiles). Union of the users file (what the panel/add-client
    //    write) and inline [user:*], file wins — so a panel edit always applies
    //    even when the config also carries inline users.
    let count = db.users.len();
    let publish = async {
        // Obtain every guard before publishing any part of the new auth generation.
        let mut users = state.users_db.write().await;
        let mut hashes = state.dummy_password_hashes.write().await;
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        *auth = new_config.auth.clone();
        *users = db;
        *hashes = dummy_password_hashes;
        true
    };
    if !matches!(tokio::time::timeout_at(deadline, publish).await, Ok(true)) {
        log::warn!("SIGHUP: cannot publish users before reload deadline");
        return false;
    }
    drop(auth);
    log::info!("SIGHUP: reloaded users database ({} users)", count);
    // The supervisor's failed_auth tracker protects panel login, not VPN auth.
    // Keep it intact and let the worker apply its own policy/session changes.
    if let Some(tx) = &state.worker_tx {
        match tx.try_send(WorkerCmd::ReloadUsers) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                // Every queued command reloads or restarts the worker; it will read
                // the latest file, so no detached or unbounded sender is needed.
                log::info!("SIGHUP: worker commands already queued; latest users will be read");
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                log::warn!("SIGHUP: worker command receiver unavailable");
            }
        }
        return true;
    }
    #[cfg(feature = "experimental-peer-control")]
    {
        // The worker retains the startup listeners, tunnel and routing configuration.
        // Withdraw direct grants even if this profile generation is currently restarting.
        peer_control::reload_policy(state, &new_config).await;
    }
    let revoked = control::apply_user_policy_to_sessions(state).await;
    if revoked > 0 {
        log::info!(
            "SIGHUP: revoked {revoked} session(s) whose access policy or device cap changed"
        );
    }

    // 2. Rebuild the brute-force tracker ONLY when the thresholds actually change.
    //    Rebuilding wipes every in-flight IP lockout, and the panel SIGHUPs the
    //    worker on ordinary user edits too — so an unconditional reset would let an
    //    attacker clear their own lockout by triggering/timing a reload. Preserve
    //    live lockouts when the policy is unchanged.
    let new_bf = &new_config.auth.brute_force;
    let want = (
        new_bf.enabled,
        new_bf.max_attempts,
        Duration::from_secs(new_bf.window_secs.min(MAX_BRUTE_FORCE_SECS)),
        Duration::from_secs(new_bf.lockout_secs.min(MAX_BRUTE_FORCE_SECS)),
    );
    {
        let mut tracker = state.failed_auth.lock().await;
        if tracker.thresholds() != want {
            *tracker = FailedAuthTracker::new(
                new_bf.enabled,
                new_bf.max_attempts,
                new_bf.window_secs,
                new_bf.lockout_secs,
            );
            log::info!(
                "SIGHUP: VPN-auth brute-force policy changed (enabled={}, max_attempts={}, window={}s, lockout={}s) — tracker reset",
                new_bf.enabled,
                new_bf.max_attempts,
                new_bf.window_secs,
                new_bf.lockout_secs
            );
        } else {
            log::info!("SIGHUP: brute-force thresholds unchanged — live lockouts preserved");
        }
    }

    // 3. The worker keeps the handshake and logger settings it started with.
    //    A successful users reload must not imply that these changes applied.
    let startup_only = sighup_startup_only_fields(&state.config, &new_config);
    if !startup_only.is_empty() {
        log::warn!(
            "SIGHUP: startup-only setting(s) changed on disk: {} — restart qeli to apply them",
            startup_only.join(", ")
        );
    }

    // 4. Only ENABLED profiles own live sockets/TUNs. A dormant profile in the
    //    INI is not a set change. Compare full parsed settings too: bind/tun or
    //    routing edits to an existing name otherwise went unreported.
    let live: HashSet<String> = state.profiles.read().await.keys().cloned().collect();
    let on_disk = enabled_profile_names(&new_config);
    if live != on_disk {
        log::warn!(
            "SIGHUP: enabled profile set changed on disk (live: {:?}, config: {:?}) — \
             restart qeli to apply profile changes",
            live,
            on_disk
        );
    } else {
        let mut running = state.config.clone();
        state.profile_overrides.lock().await.project(&mut running);
        let changed = changed_live_profile_settings(&running, &new_config, &live);
        if !changed.is_empty() {
            log::warn!(
                "SIGHUP: live profile settings changed on disk for {:?} — \
                 restart qeli to apply bind/tun/routing and other profile changes",
                changed
            );
        }
    }
    true
}

/// Validate one `listen` entry (#12): a bare `addr:port`. ALL listeners of a profile share
/// its `bind.transport` — there is no per-listener transport (a profile is one transport;
/// use a separate profile for the other). Returns the trimmed bind string, or `None` if it
/// isn't a single `addr:port` token (e.g. a stray transport word `addr:port udp`).
fn validate_listen_addr(spec: &str) -> Option<String> {
    let addr = spec.trim();
    if addr.is_empty() || addr.split_whitespace().count() != 1 || !addr.contains(':') {
        return None;
    }
    // "Contains a colon" is not a bind address. `host:99999`, `1.2.3.4:` and a bare IPv6
    // literal all passed that test, sailed through `check-config`, and only failed later at
    // bind time — where the error is never read (see the listener join below), so the port
    // simply did not exist while the server looked healthy. Parse it the same way the bind
    // itself will, and split host/port so a hostname (legitimate here, `SocketAddr` cannot
    // hold one) is still accepted with its port range checked.
    // (Audit 2026-07-29, #20.)
    match addr.parse::<std::net::SocketAddr>() {
        // Port 0 parses happily but asks the OS for an ephemeral port — a listener no client
        // could ever be told to reach. Never what a `listen` entry means.
        Ok(sa) if sa.port() != 0 => {}
        Ok(_) => return None,
        Err(_) => {
            // Not an IP literal: a hostname is legitimate here (`SocketAddr` cannot hold
            // one, it is resolved at bind time), so check the shape by hand.
            let (host, port) = addr.rsplit_once(':')?;
            // A bare IPv6 literal has several colons and must be bracketed to be
            // unambiguous; unbracketed, `rsplit_once` would slice the address itself.
            if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
                return None;
            }
            if host.is_empty() || !matches!(port.parse::<u16>(), Ok(p) if p != 0) {
                return None;
            }
        }
    }
    Some(addr.to_string())
}

#[cfg(test)]
mod listen_addr_tests {
    use super::validate_listen_addr;

    /// The join strategy for the listener tasks, in miniature.
    ///
    /// Awaiting `JoinHandle`s in ORDER is what hid a failed extra listener: an accept loop
    /// never returns, so the first `await` parked forever and no later task's error was ever
    /// read. This models exactly that shape — one task that never finishes plus one that fails
    /// immediately — and asserts the failure is observed. With the old sequential loop this
    /// test hangs instead of failing, which is the point: the bug was silence, not a wrong
    /// value. (Audit 2026-07-30, #6.)
    #[tokio::test]
    async fn a_failing_listener_is_observed_even_behind_an_endless_one() {
        let mut set = tokio::task::JoinSet::new();
        // Stands in for a healthy accept loop: runs until the process ends.
        set.spawn(async {
            std::future::pending::<()>().await;
            Ok::<(), std::io::Error>(())
        });
        // Stands in for `TcpListener::bind` failing on a port already in use.
        set.spawn(async {
            Err::<(), std::io::Error>(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "address already in use",
            ))
        });

        let joined = tokio::time::timeout(std::time::Duration::from_secs(5), set.join_next())
            .await
            .expect("the failure must surface without waiting on the endless listener")
            .expect("the set is not empty");
        let err = joined.expect("the task itself did not panic").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        // The endless one is still running at this point — which is exactly why the profile
        // must NOT go on waiting for it. Surfacing the failure was only half the fix: the
        // caller used to loop until every listener had finished, so this survivor kept
        // `run_profile` parked forever, the teardown guard never ran, and the server counted a
        // profile as healthy while the endpoint its clients were handed refused connections.
        // The caller now aborts the survivors and fails the profile. (Audit 2026-08-01, §5.)
        assert_eq!(
            set.len(),
            1,
            "the healthy listener has not finished on its own"
        );
        set.abort_all();
        while tokio::time::timeout(std::time::Duration::from_secs(5), set.join_next())
            .await
            .expect("aborted listeners must be reaped promptly")
            .is_some()
        {}
        assert!(set.is_empty(), "abort_all must leave nothing running");
    }

    #[test]
    fn accepts_real_binds_and_rejects_what_cannot_bind() {
        for ok in [
            "0.0.0.0:443",
            "127.0.0.1:8080",
            "[::1]:443",
            "[2001:db8::5]:443",
            "vpn.example.com:443", // a hostname is resolved at bind time
        ] {
            assert!(validate_listen_addr(ok).is_some(), "{ok} must be accepted");
        }
        for bad in [
            "1.2.3.4:99999", // port out of range — used to pass check-config
            "1.2.3.4:0",     // port 0 asks the OS for a random one; never intended here
            "1.2.3.4:",
            "1.2.3.4:http", // not numeric
            "::1:443",      // unbracketed IPv6 — ambiguous
            "1.2.3.4",      // no port at all
            "",
            "1.2.3.4:443 udp", // stray transport word
        ] {
            assert!(
                validate_listen_addr(bad).is_none(),
                "{bad:?} must be rejected"
            );
        }
    }
}

/// Best-effort systemd `sd_notify`: send `msg` (e.g. `"STATUS=qeli v0.7.11 …"` or `"READY=1"`)
/// to `$NOTIFY_SOCKET`. Makes `systemctl status` show a live `Status:` line with the running
/// version. No-op when not under systemd (socket unset) or on non-Linux; the unit must set
/// `NotifyAccess=main` for systemd to accept it (STATUS works with `Type=simple` — no READY
/// handshake needed). Only pathname sockets (the system-service case, `/run/systemd/notify`)
/// are handled; an abstract `@…` socket is skipped.
#[cfg(target_os = "linux")]
fn sd_notify(msg: &str) {
    let sock_path = match std::env::var("NOTIFY_SOCKET") {
        Ok(p) if !p.is_empty() && !p.starts_with('@') => p,
        _ => return,
    };
    if let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = sock.send_to(msg.as_bytes(), &sock_path);
    }
}
#[cfg(not(target_os = "linux"))]
fn sd_notify(_msg: &str) {}

/// Wakes a thread parked in a blocking `read()` so it can notice a stop request.
///
/// The TUN queue readers block in `read()` with no timeout, which is exactly right for a data
/// plane — a poll/epoll round per packet would put a syscall on the hot path of a server that
/// moves hundreds of megabits. But it left them with no way to stop: the fds they hold keep a
/// non-persistent TUN device alive long after its profile is gone, and closing an fd another
/// thread is blocked in `read()` on is a use-after-free on the fd number.
///
/// A signal is the POSIX answer and it costs the hot path NOTHING. `read()` returns `EINTR`,
/// which the loop already handles (it was written to retry on it), so the only addition on the
/// packet path is one relaxed atomic load on a branch that essentially never runs.
///
/// The handler is a no-op and is installed WITHOUT `SA_RESTART` on purpose: with it, the kernel
/// silently restarts the interrupted `read()` and the thread never surfaces — which is the
/// default for `signal()` on Linux and would make this whole mechanism a no-op that looks
/// installed. SIGUSR1 is taken (it dumps the packet trace), so this uses SIGUSR2.
#[cfg(target_os = "linux")]
mod reader_wakeup {
    use std::sync::Once;

    pub const SIGNAL: libc::c_int = libc::SIGUSR2;

    extern "C" fn noop(_: libc::c_int) {}

    /// Install the no-op handler once per process.
    pub fn install() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = noop as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0; // NOT SA_RESTART — the point is for read() to return EINTR
            libc::sigaction(SIGNAL, &sa, std::ptr::null_mut());
        });
    }

    /// Interrupt one thread's blocking syscall. Safe to call on a thread that has already
    /// exited only while its handle is still held; callers pair this with the stop flag.
    pub fn interrupt(tid: libc::pthread_t) {
        unsafe {
            libc::pthread_kill(tid, SIGNAL);
        }
    }
}

/// The per-queue TUN threads, so teardown can stop them and their descriptors can close.
///
/// BOTH halves belong here. Readers alone are not enough: a queue's writer holds its own
/// `libc::dup` of the device fd and only closes it when its channel disconnects, so stopping
/// just the readers left the last descriptor open and the device survived anyway — the exact
/// leak this machinery exists to close.
///
/// `std::thread`, not `tokio::task::spawn_blocking`: these loops block for the entire life of
/// the profile, so they permanently occupy blocking-pool slots meant for short operations — and
/// more importantly a pooled thread is reused, so a signal arriving a moment after the closure
/// returned would land on an unrelated task. A dedicated thread is owned by exactly one loop
/// for exactly as long as that loop runs, which is what makes signalling it safe.
struct QueueThreads {
    stop: Arc<std::sync::atomic::AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
    /// One sender per inbound queue, used only to wake a writer parked in
    /// `blocking_recv()` after the stop flag is raised. A full queue is already a
    /// wake-up, so `try_send` is sufficient and cannot block teardown.
    wake_senders: Vec<mpsc::Sender<ServerTunPacket>>,
    /// Wakes a reader that is waiting for a pooled allocation rather than inside `read()`.
    pool_stop: tokio::sync::watch::Sender<bool>,
    /// Ids of the threads parked in a blocking syscall, published by each thread as it starts.
    /// Late registration is expected and handled — see `ProfileTeardown::drop`.
    #[cfg(target_os = "linux")]
    tids: Arc<std::sync::Mutex<Vec<libc::pthread_t>>>,
}

/// Undoes everything `run_profile` created on the host, however it leaves.
///
/// A profile start is a sequence of side effects on the SYSTEM — a TUN device, iptables rules,
/// a `post_up` hook, an entry in the shared registry — and it is only at the very end that the
/// listeners come up. Any failure after the first of those (a taken port, a bad DNS bind, a
/// pool that will not allocate) returned an error that the spawn site merely LOGGED, leaving
/// the device and the rules behind. In a multi-profile process a healthy sibling then keeps
/// the worker alive, so nothing tears them down until the whole server restarts — and the next
/// start finds a live interface it did not create.
///
/// Tearing down on the success path too is deliberate: `run_profile` only returns once the
/// profile has genuinely stopped serving, and a stopped profile should not keep a configured
/// interface. Original queue descriptors remain owned here through host cleanup and worker
/// shutdown; closing them releases the non-persistent device without reopening its name.
struct ProfileTeardown {
    profile: String,
    /// Setup retains every original; after duplication one descriptor anchors teardown.
    queues: Vec<TunInterface>,
    state: Arc<ServerState>,
    /// Set once the per-queue reader/writer threads are running, so they can be stopped before
    /// the device is removed — it only disappears when the last descriptor closes.
    readers: Option<QueueThreads>,
    /// Async descendants of this exact generation. The normal path awaits them before Drop;
    /// this synchronous abort is the panic/cancellation fallback.
    tasks: ProfileTasks,
    /// Exact INPUT-rule ownership survives a mixed native-nft chain that `iptables-nft -S`
    /// cannot enumerate. Clearing the leases deletes only this generation's DNS permits.
    dns_input_leases: Vec<nat::DnsInputLease>,
    /// Registry identity installed by this generation. Cleanup must not remove a replacement
    /// generation that registered under the same profile name.
    registered_profile: Option<Arc<ProfileRuntime>>,
    failures: crate::profile_teardown::Report,
}

struct ProfileResources {
    teardown: ProfileTeardown,
    services: ProfileServices,
}

/// The only owner allowed to hand a profile's host resources to synchronous Drop.
/// On cancellation/panic, keep both the resources and the joinable service sets.
struct ProfileScope {
    resources: Option<ProfileResources>,
}

impl ProfileScope {
    async fn cleanup(&mut self) -> anyhow::Result<()> {
        let resources = self
            .resources
            .as_mut()
            .expect("profile scope owns resources");
        let failures = resources.teardown.failures.clone();
        if let Some(profile) = &resources.teardown.registered_profile {
            profile
                .ready
                .store(false, std::sync::atomic::Ordering::Release);
        }
        let result = resources.services.shutdown(&resources.teardown.tasks).await;
        failures.record("profile tasks/services", result);
        resources.teardown.unregister().await;
        // No async descendants remain. Cancellation from this point joins the host worker
        // before releasing its resources; before this point Drop requeues the whole scope.
        let resources = self.resources.take().expect("profile scope owns resources");
        let result = crate::profile_teardown::blocking("qeli-profile-teardown", move || {
            drop(resources);
        })
        .await;
        failures.record("profile teardown worker", result);
        failures.result()
    }
}

impl Drop for ProfileScope {
    fn drop(&mut self) {
        if let Some(mut resources) = self.resources.take() {
            if let Some(profile) = &resources.teardown.registered_profile {
                profile
                    .ready
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            resources
                .services
                .request_shutdown(&resources.teardown.tasks);
            let state = resources.teardown.state.clone();
            state.deferred_profiles.failures.record(
                &resources.teardown.profile,
                Err(anyhow::anyhow!("profile scope ended before terminal cleanup; resources deferred until async descendants are joined")),
            );
            state.deferred_profiles.retain(resources);
        }
    }
}

async fn finish_deferred_profiles(state: &Arc<ServerState>) -> anyhow::Result<()> {
    while let Some(resources) = state.deferred_profiles.take() {
        let mut scope = ProfileScope {
            resources: Some(resources),
        };
        let result = scope.cleanup().await;
        state
            .deferred_profiles
            .failures
            .record("deferred generation", result);
    }
    state.deferred_profiles.failures.result()
}

impl ProfileTeardown {
    async fn unregister(&mut self) {
        let Some(expected) = self.registered_profile.clone() else {
            return;
        };
        let mut profiles = self.state.profiles.write().await;
        if profiles
            .get(&self.profile)
            .is_some_and(|current| Arc::ptr_eq(current, &expected))
        {
            profiles.remove(&self.profile);
        }
        // Clear only after the awaited removal completed. If this future is cancelled while
        // waiting for the lock, Drop still owns the identity and can run its guarded fallback.
        self.registered_profile = None;
    }
}

impl Drop for ProfileTeardown {
    fn drop(&mut self) {
        // Normal exits already awaited `shutdown`; this is essential for a cancelled or
        // panicking generation, whose wrapper cannot run async cleanup.
        self.tasks.abort_all();
        // Exact leases first; the generic tag sweep below cannot list every mixed nft chain.
        self.dns_input_leases.clear();

        // iptables first: the rules reference the interface by name, so removing them before
        // the device keeps the window where a rule points at a vanished device closed.
        if self.state.config.firewall.is_managed() {
            self.failures
                .record("NAT/routing", nat::cleanup(&self.profile));
        }

        // Stop workers before the original queue descriptors (fields of this guard) close.
        // A timed-out worker still owns its fd; report that failure, never delete by name.
        if let Some(threads) = self.readers.take() {
            // Order matters: the flag goes up FIRST, so a thread that has not reached its
            // blocking call yet sees it on its own and never parks. The signal is only for the
            // ones already inside a syscall.
            threads
                .stop
                .store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = threads.pool_stop.send(true);
            for sender in &threads.wake_senders {
                let _ = sender.try_send(ServerTunPacket::Fragment(Vec::new()));
            }

            let result = crate::profile_teardown::stop_threads(
                threads.handles,
                std::time::Duration::from_secs(3),
                || {
                    #[cfg(target_os = "linux")]
                    {
                        let tids = threads
                            .tids
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for tid in tids.iter() {
                            reader_wakeup::interrupt(*tid);
                        }
                    }
                },
            );
            self.failures.record("TUN queues", result);
        }

        // The normal path removes this entry synchronously before Drop. On panic/cancellation
        // fall back to an async removal, but only if the map still contains THIS generation.
        // An unconditional remove-by-name can erase a replacement generation after restart.
        if let Some(expected) = self.registered_profile.take() {
            let state = self.state.clone();
            let name = self.profile.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let mut profiles = state.profiles.write().await;
                    if profiles
                        .get(&name)
                        .is_some_and(|current| Arc::ptr_eq(current, &expected))
                    {
                        profiles.remove(&name);
                    }
                });
            }
        }
        match self.failures.result() {
            Ok(()) => log::info!(
                "Profile '{}': teardown attempted (TUN, NAT, registry)",
                self.profile
            ),
            Err(error) => log::error!("Profile '{}': teardown incomplete: {error}", self.profile),
        }
    }
}

/// Run a profile's `post_down` hook exactly once, whoever gets there first.
///
/// Claim the ready generation's snapshot once, atomically. Disabled profiles and
/// failures before routing/NDP setup have nothing to tear down. A generation that
/// reached post_up remains armed even if that hook failed or was interrupted.
/// Both hooks use the startup snapshot's authorization, not a fresh pathname lookup.
async fn run_post_down(state: &Arc<ServerState>, profile: &str) {
    let Some(hook_env) = state.profile_hook_env.lock().await.remove(profile) else {
        return;
    };
    if hook_env.post_down.is_empty() {
        return;
    }
    if let Err(why) = state.config_command_trust.check() {
        log::error!("Profile '{profile}': ignoring post_down — {why}");
        return;
    }
    crate::hooks::run(
        &format!("post_down:{profile}"),
        &hook_env.post_down,
        &hook_env.variables(),
    )
    .await;
}

async fn bind_tcp_listener(address: &str) -> std::io::Result<TcpListener> {
    let Ok(socket_address) = address.parse::<std::net::SocketAddr>() else {
        // Hostname binds retain Tokio's resolver behavior. The V6ONLY guarantee matters
        // for the wildcard numeric listener (`[::]`), which always takes this branch.
        return TcpListener::bind(address).await;
    };
    if socket_address.is_ipv4() {
        return TcpListener::bind(socket_address).await;
    }

    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&socket_address.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// Apply one deadline to setup, then let the established generation serve.
/// Cancelling setup drops its future; ProfileTeardown and joined host workers
/// complete rollback before the profile can be restarted.
async fn await_profile_ready<F>(
    name: &str,
    deadline: tokio::time::Instant,
    ready: tokio::sync::oneshot::Receiver<()>,
    generation: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    tokio::pin!(generation);
    tokio::select! {
        biased;
        result = &mut generation => result,
        result = tokio::time::timeout_at(deadline, ready) => match result {
            Ok(Ok(())) => generation.await,
            Ok(Err(_)) => anyhow::bail!("profile '{name}': listener readiness was lost during setup"),
            Err(_) => anyhow::bail!("profile '{name}': setup exceeded its {} second budget before all listeners bound", PROFILE_SETUP_BUDGET.as_secs()),
        }
    }
}

async fn run_profile(
    state: Arc<ServerState>,
    pcfg: ProfileConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> crate::profile_teardown::Outcome {
    let name = pcfg.name.clone();
    log::info!(
        "Starting profile '{}' ({}://{}:{})",
        name,
        pcfg.bind.transport,
        pcfg.bind.address,
        pcfg.bind.port
    );

    let tasks = ProfileTasks::new(&name);
    // Armed BEFORE the first side effect on the host. The wrapper deliberately owns this
    // guard while the generation body runs, so it can await every async child BEFORE Drop
    // removes the TUN/NAT resources those children use.
    let failures = crate::profile_teardown::Report::default();
    let teardown = ProfileTeardown {
        profile: name.clone(),
        queues: Vec::new(),
        state: state.clone(),
        readers: None,
        tasks: tasks.clone(),
        dns_input_leases: Vec::new(),
        registered_profile: None,
        failures: failures.clone(),
    };

    let mut scope = ProfileScope {
        resources: Some(ProfileResources {
            teardown,
            services: ProfileServices::default(),
        }),
    };
    let ProfileResources { teardown, services } =
        scope.resources.as_mut().expect("new profile scope");
    let setup_deadline = tokio::time::Instant::now() + PROFILE_SETUP_BUDGET;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let result = await_profile_ready(
        &name,
        setup_deadline,
        ready_rx,
        run_profile_generation(
            state,
            pcfg,
            teardown,
            tasks.clone(),
            &mut shutdown,
            services,
            ready_tx,
        ),
    )
    .await;
    let cleanup = scope.cleanup().await;
    crate::profile_teardown::Outcome::new(result, cleanup)
}

#[cfg(test)]
mod reload_io_tests {
    use super::*;

    #[tokio::test]
    async fn timed_out_reload_keeps_its_blocking_reader_slot_until_io_finishes() {
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, stalled) = std::sync::mpsc::channel();
        let deadline = || tokio::time::Instant::now() + Duration::from_millis(100);
        let attempt = tokio::spawn(reload_read(gate.clone(), deadline(), move || {
            let _ = ready.send(());
            stalled.recv()?;
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(2), started)
            .await
            .unwrap()
            .unwrap();
        assert!(attempt.await.unwrap().is_err());
        assert_eq!(gate.available_permits(), 0);
        assert!(reload_read::<()>(gate.clone(), deadline(), || panic!(
            "duplicate read admitted"
        ))
        .await
        .is_err());
        release.send(()).unwrap();
        assert_eq!(
            reload_read(
                gate,
                tokio::time::Instant::now() + Duration::from_secs(2),
                || Ok(42)
            )
            .await
            .unwrap(),
            42
        );
    }
}

#[cfg(test)]
mod deferred_profile_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn tunnel_exists() -> bool {
        std::process::Command::new("ip")
            .args(["link", "show", "qdf206"])
            .output()
            .unwrap()
            .status
            .success()
    }

    fn dns_rules_exist() -> bool {
        let output = std::process::Command::new("iptables-save")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("deferred206")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires root in private NET/mount/PID namespaces and private /var/lib"]
    async fn forced_scope_drop_keeps_tun_dns_and_joins_after_cancelled_drain() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let parent =
            std::env::var("QELI_AUDIT_PARENT_NET").expect("namespace parent identity required");
        let current = std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_ne!(current, parent, "host network test is forbidden");
        let config =
            crate::config::parse_server_config("[profile:deferred206]\ntun.name = qdf206\n")
                .unwrap();
        let state = test_api_state(config, std::path::Path::new("/tmp/qdf206.conf"));
        let tun = TunInterface::create("qdf206", 1400).unwrap();
        TunInterface::set_address("qdf206", "10.8.0.1", 24).unwrap();
        let dns =
            nat::enable_dns_input("deferred206", "qdf206", "10.8.0.0/24", "10.8.0.1", 53).unwrap();
        let tasks = ProfileTasks::new("deferred206");
        let dropped = Arc::new(AtomicBool::new(false));
        let (started, began) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        struct ChildDrop {
            started: Option<tokio::sync::oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
            dropped: Arc<AtomicBool>,
        }
        impl Drop for ChildDrop {
            fn drop(&mut self) {
                assert!(
                    tunnel_exists() && dns_rules_exist(),
                    "resources disappeared before child Drop"
                );
                let _ = self.started.take().unwrap().send(());
                self.release.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(
                    tunnel_exists() && dns_rules_exist(),
                    "resources disappeared while child Drop waited"
                );
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        let payload = ChildDrop {
            started: Some(started),
            release: blocked,
            dropped: dropped.clone(),
        };
        assert!(tasks.spawn(async move {
            let _payload = payload;
            std::future::pending::<()>().await;
        }));
        let teardown = ProfileTeardown {
            profile: "deferred206".into(),
            queues: vec![tun],
            state: state.clone(),
            readers: None,
            tasks,
            dns_input_leases: vec![dns],
            registered_profile: None,
            failures: Default::default(),
        };
        let scope = ProfileScope {
            resources: Some(ProfileResources {
                teardown,
                services: Default::default(),
            }),
        };
        if std::env::var_os("QELI_AUDIT_BASELINE_DROP").is_some() {
            // The unchanged production destructor reproduces the old local-variable order.
            let mut scope = scope;
            let ProfileResources { teardown, services } = scope.resources.take().unwrap();
            drop(services);
            drop(teardown);
        } else {
            drop(scope);
        }
        tokio::time::timeout(Duration::from_secs(2), began)
            .await
            .unwrap()
            .unwrap();
        assert!(tunnel_exists() && dns_rules_exist());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), finish_deferred_profiles(&state))
                .await
                .is_err()
        );
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(
            tunnel_exists() && dns_rules_exist(),
            "cancelled drain released unjoined resources"
        );
        release.send(()).unwrap();
        let error = finish_deferred_profiles(&state)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("deferred until async descendants"));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!tunnel_exists() && !dns_rules_exist());
        assert!(state.deferred_profiles.take().is_none());
    }
}

/// TUN fds stay local until setup completes. An abandoned worker result closes its
/// non-persistent device; once adopted, ProfileTeardown owns the original queues.
struct ProfileTunSetup {
    queues: Vec<TunInterface>,
    ifname: String,
    ifindex: Option<u32>,
    dev_type: DeviceType,
    profile_subnet: Option<crate::config::server::PoolSubnet>,
    queue_count: usize,
}

fn setup_profile_tun(pcfg: &ProfileConfig) -> anyhow::Result<ProfileTunSetup> {
    let name = pcfg.name.clone();
    // Setup TUN interface(s). With tun.queues>1 we open several IFF_MULTI_QUEUE fds
    // attached to ONE device; the kernel RSS-spreads packets across them so the data
    // plane reads/writes the interface and forwards plaintext on multiple cores.
    // The selected stream's writer owns recordization and encryption.
    // Never delete a pre-existing device here: there is no ownership marker proving it is
    // ours, and qeli-created devices are non-persistent and disappear with their last fd.
    // It can therefore be another qeli process, another application, or an operator-owned
    // persistent TUN. Without exclusive creation, TUNSETIFF could attach to an existing
    // multi-queue device and silently share its traffic. The early check
    // provides a useful diagnostic; IFF_TUN_EXCL on the first queue closes the race.
    if crate::tun::open::interface_index(&pcfg.tun.name)
        .map_err(|error| {
            anyhow::anyhow!(
                "profile '{name}': cannot inspect interface '{}': {error}",
                pcfg.tun.name
            )
        })?
        .is_some()
    {
        anyhow::bail!(
            "profile '{}': interface '{}' already exists — refusing to delete or attach to a \
             device whose ownership cannot be proved; stop its owner or choose another tun.name",
            name,
            pcfg.tun.name
        );
    }
    let dev_type = match pcfg.tun.device_type.to_lowercase().as_str() {
        "tap" => DeviceType::Tap,
        _ => DeviceType::Tun,
    };
    let nq = {
        let auto = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let n = if pcfg.tun.queues == 0 {
            auto
        } else {
            pcfg.tun.queues
        };
        // Ceiling = the kernel's tun multi-queue limit (MAX_TAP_QUEUES = 256); this
        // never reduces auto=nproc for real core counts. More queues than cores is
        // pointless (idle pollers), but explicit values are honoured up to the limit.
        n.clamp(1, MAX_TUN_QUEUES)
    };
    let queues = TunInterface::create_multiqueue(&pcfg.tun.name, pcfg.tun.mtu, dev_type, nq)?;
    // The name the KERNEL gave the device, not the one we asked for. TUNSETIFF copies at most
    // IFNAMSIZ-1 = 15 bytes and writes back what it actually used; `create_multiqueue` has
    // always read that back, and this code then threw it away and kept configuring
    // `pcfg.tun.name` — so a longer name created a truncated device and every command below
    // failed against a device that does not exist. `validate_profiles` now rejects such a name
    // up front, but taking the kernel's answer is what makes the two agree by construction
    // rather than by a check that could drift. (Audit 2026-08-01, §4.)
    let ifname = queues
        .first()
        .map(|q| q.name.clone())
        .unwrap_or_else(|| pcfg.tun.name.clone());
    if dev_type == DeviceType::Tap {
        TunInterface::set_mac(&ifname, TAP_GATEWAY_MAC)?;
    }
    let profile_subnet = if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
        Some(
            crate::config::server::pool_subnet(&pcfg.pool.cidr)
                .map_err(|e| anyhow::anyhow!("profile '{}': {}", name, e))?,
        )
    } else {
        None
    };
    let ipv6_subnet = crate::config::server::validate_ipv6_profile(pcfg)
        .map_err(|error| anyhow::anyhow!("profile '{}': {}", name, error))?;
    if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
        TunInterface::set_address(
            &ifname,
            &pcfg.tun.address,
            profile_subnet
                .expect("IPv4/dual profile has a validated IPv4 subnet")
                .prefix,
        )?;
    }
    if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
        let address = pcfg
            .tun
            .ipv6_address
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("profile '{}': missing tun.ipv6_address", name))?;
        let prefix = ipv6_subnet
            .ok_or_else(|| anyhow::anyhow!("profile '{}': missing pool.ipv6.cidr", name))?
            .prefix;
        TunInterface::set_address(&ifname, address, prefix)?;
    }
    TunInterface::set_up(&ifname, pcfg.tun.mtu)?;
    TunInterface::set_queue_len(&ifname, pcfg.tun.tx_queue_len)?;
    log::info!(
        "Profile '{}': {} {} is up with {} queue(s) ({}/{})",
        name,
        if dev_type == DeviceType::Tap {
            "TAP"
        } else {
            "TUN"
        },
        ifname,
        queues.len(),
        if pcfg.tun.ip_mode == crate::config::server::IpMode::Ipv6 {
            pcfg.tun.ipv6_address.as_deref().unwrap_or("<missing>")
        } else {
            &pcfg.tun.address
        },
        if pcfg.tun.ip_mode == crate::config::server::IpMode::Ipv6 {
            ipv6_subnet.map(|subnet| subnet.prefix).unwrap_or(0)
        } else {
            profile_subnet
                .expect("IPv4/dual profile has a validated IPv4 subnet")
                .prefix
        }
    );

    Ok(ProfileTunSetup {
        queues,
        ifindex: crate::tun::open::interface_index(&ifname).ok().flatten(),
        ifname,
        dev_type,
        profile_subnet,
        queue_count: nq,
    })
}

/// ProfileTeardown already owns the TUN before this worker starts. Cancelling its
/// waiter joins the worker first, then the outer guard can remove every NAT rule.
fn setup_profile_nat(
    state: &Arc<ServerState>,
    pcfg: &ProfileConfig,
    ifname: &str,
) -> anyhow::Result<(String, String)> {
    let name = pcfg.name.clone();
    if !state.config.firewall.is_managed() {
        if pcfg.routing.nat.enabled || pcfg.routing.forward_private {
            log::warn!("Profile '{name}': firewall = external; saved routing.nat.enabled and routing.forward_private are not applied by Qeli");
        }
        if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv4
            && matches!(
                pcfg.routing.ipv6.mode,
                crate::config::server::Ipv6RoutingMode::Route
                    | crate::config::server::Ipv6RoutingMode::Nat66
            )
        {
            log::warn!("Profile '{name}': firewall = external; saved IPv6 route/NAT66 settings are not applied by Qeli");
        }
        return Ok((String::new(), String::new()));
    }
    // Host NAT (iptables) for full-tunnel egress. Always clear any rules we left
    // behind first (covers an unclean exit, or routing.nat toggled off then a
    // restart), then (re)install if this profile requests masquerading.
    nat::cleanup(&pcfg.name)?;
    let peer_tuns: Vec<String> = state
        .config
        .profiles
        .iter()
        .filter(|profile| profile.enabled && profile.name != pcfg.name)
        .map(|profile| profile.tun.name.trim().to_string())
        .collect();
    let mut wan_ipv4 = String::new();
    if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv6 && pcfg.routing.nat.enabled {
        match nat::setup(
            &pcfg.name,
            &pcfg.routing.nat.interface,
            &pcfg.pool.cidr,
            ifname,
            &peer_tuns,
            pcfg.tun.mtu,
        ) {
            Ok(wan) => {
                log::info!(
                    "Profile '{}': NAT masquerade active via iptables ({} -> {})",
                    name,
                    pcfg.pool.cidr,
                    wan
                );
                wan_ipv4 = wan;
            }
            // Explicitly enabled and not applied is a REFUSAL, not a log line. Clients connect
            // happily and then find that full-tunnel traffic never reaches the internet, which
            // reads as a broken VPN rather than a missing iptables rule. The operator asked for
            // NAT; silently serving without it is answering a different question.
            // (Audit 2026-08-01.)
            Err(e) => anyhow::bail!(
                "profile '{}': routing.nat.enabled is set but NAT was NOT applied — {e}.                  Clients would connect and get no internet through the tunnel.",
                name
            ),
        }
    } else if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv6
        && pcfg.routing.forward_private
    {
        // No NAT, but pure L3 routing requested: enable forwarding (ip_forward + FORWARD
        // ACCEPT) WITHOUT masquerading, so transit traffic between the tunnel and the
        // server's networks keeps its real source IPs (site-to-site). The NAT branch
        // instead installs WAN-specific permits; it does not promise server-LAN transit.
        // Server-originated traffic to a client_subnet needs only the route (#13).
        // Fails the profile rather than logging: `forward_private` promises transit routing,
        // and a profile that cannot route it serves clients whose packets vanish.
        nat::enable_routing(&pcfg.name, ifname, &peer_tuns, pcfg.tun.mtu)
            .map_err(|e| anyhow::anyhow!("profile '{}': {e}", pcfg.name))?;
    }
    let mut wan_ipv6 = String::new();
    if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
        if let Some(wan) = nat::setup_ipv6(
            &pcfg.name,
            pcfg.routing.ipv6.mode,
            &pcfg.routing.ipv6.interface,
            &pcfg.pool.ipv6.cidr,
            ifname,
            &peer_tuns,
            pcfg.tun.mtu,
        )? {
            let target = if wan.is_empty() {
                "kernel routes (no IPv6 default uplink required)"
            } else {
                wan.as_str()
            };
            log::info!(
                "Profile '{}': IPv6 {} active ({} -> {})",
                name,
                pcfg.routing.ipv6.mode,
                pcfg.pool.ipv6.cidr,
                target
            );
            wan_ipv6 = wan;
        }
    }
    if pcfg.routing.ipv6.mode == crate::config::server::Ipv6RoutingMode::Manual {
        log::info!(
            "Profile '{}': manual IPv6; firewall, forwarding, accept_ra and external routing are administrator-managed",
            name
        );
    }
    Ok((wan_ipv4, wan_ipv6))
}

/// The DNS lease can run a blocking exact-rule cleanup in Drop. The worker
/// keeps an unadopted result in its own namespace until cancellation is joined.
async fn setup_profile_dns_firewall(
    firewall: crate::config::server::FirewallMode,
    profile: &str,
    tun: &str,
    pool_cidr: &str,
    listen: &str,
    port: u16,
    ipv6_mode: crate::config::server::Ipv6RoutingMode,
) -> anyhow::Result<Option<nat::DnsInputLease>> {
    if !firewall.is_managed() {
        return Ok(None);
    }
    let profile = profile.to_owned();
    let tun = tun.to_owned();
    let pool_cidr = pool_cidr.to_owned();
    let listen = listen.to_owned();
    crate::profile_teardown::blocking("qeli-profile-dns-setup", move || {
        nat::setup_dns_firewall(&profile, &tun, &pool_cidr, &listen, port, ipv6_mode)
    })
    .await?
}

fn profile_dns_bind_error(
    profile: &str,
    transport: &str,
    address: &str,
    port: u16,
    redirects: bool,
    error: impl std::fmt::Display,
) -> anyhow::Error {
    let address = crate::util::join_host_port(address, port);
    let hint = if redirects {
        format!("Free port {port}, or set a different dns.port if the managed firewall can redirect port 53.")
    } else {
        let redirect = if port != 53 {
            format!(" Keep the administrator-managed redirect from port 53 to {port} in sync.")
        } else {
            String::new()
        };
        format!("Free port {port} or disable the built-in DNS proxy and advertise a reachable resolver. Qeli does not install a DNS port redirect in this mode.{redirect}")
    };
    anyhow::anyhow!(
        "profile '{profile}': cannot bind {transport} DNS listener on {address}: {error}. {hint}"
    )
}

async fn start_profile_dns(
    state: &ServerState,
    profile: &ProfileRuntime,
    config: &ProfileConfig,
    ifname: &str,
    teardown: &mut ProfileTeardown,
    services: &mut tokio::task::JoinSet<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    use crate::config::server::{IpMode, Ipv6RoutingMode};
    if !config.dns.enabled {
        return Ok(());
    }
    let family = config.tun.ip_mode;
    let ipv6 =
        || {
            config.dns.listen_ipv6.as_deref().ok_or_else(|| {
                anyhow::anyhow!("profile '{}': missing dns.listen_ipv6", config.name)
            })
        };
    let mut listeners = Vec::with_capacity(2);
    if family != IpMode::Ipv6 {
        listeners.push((
            &*config.dns.listen,
            &*config.pool.cidr,
            Ipv6RoutingMode::Off,
        ));
    }
    if family != IpMode::Ipv4 {
        listeners.push((ipv6()?, &*config.pool.ipv6.cidr, config.routing.ipv6.mode));
    }
    for (listen, pool, mode) in listeners {
        let port = config.dns.port;
        if let Some(lease) = setup_profile_dns_firewall(
            state.config.firewall,
            &config.name,
            ifname,
            pool,
            listen,
            port,
            mode,
        )
        .await?
        {
            teardown.dns_input_leases.push(lease);
        }
        let redirects = state.config.firewall.is_managed() && mode != Ipv6RoutingMode::Manual;
        let bind_error = |transport, error| {
            profile_dns_bind_error(&config.name, transport, listen, port, redirects, error)
        };
        let udp = dns::bind_dns_proxy_at(&config.dns, listen)
            .await
            .map_err(|error| bind_error("UDP", error))?;
        let tcp = dns::bind_dns_proxy_tcp_at(&config.dns, listen)
            .await
            .map_err(|error| bind_error("TCP", error))?;
        let label = format!("profile '{}' DNS on {listen}:{port}", config.name);
        let tcp_label = label.clone();
        let policy = profile.dns_policy.clone();
        let tasks = profile.tasks.clone();
        let tcp_policy = policy.clone();
        let tcp_tasks = tasks.clone();
        services.spawn(async move {
            dns::run_dns_proxy_tcp(tcp_policy, tcp, tcp_tasks)
                .await
                .map_err(|error| anyhow::anyhow!("{tcp_label} (TCP): {error}"))
        });
        services.spawn(async move {
            dns::run_dns_proxy(policy, udp, tasks)
                .await
                .map_err(|error| anyhow::anyhow!("{label} (UDP): {error}"))
        });
    }
    Ok(())
}

async fn start_profile_dhcp(
    profile: &ProfileRuntime,
    pcfg: &ProfileConfig,
    ifname: &str,
    profile_subnet: Option<crate::config::server::PoolSubnet>,
    dhcp_journal: Option<pool::DhcpJournal>,
    service_set: &mut tokio::task::JoinSet<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let name = &pcfg.name;
    let tasks = &profile.tasks;
    // DHCP server (per-profile)
    if pcfg.dhcp.enabled {
        let journal = dhcp_journal.expect("an enabled DHCP server has an IPv4 lease journal");
        // Same helper `validate_profiles` uses, so the runtime cannot resolve a different
        // pool than the one that was validated. (Audit 2026-07-27, C9.)
        let server_ip: std::net::Ipv4Addr = pcfg
            .tun
            .address
            .parse()
            .map_err(|e| anyhow::anyhow!("profile '{}': invalid tun.address: {}", name, e))?;
        let (pool_start, pool_end) =
            crate::config::server::dhcp_pool_bounds(&pcfg.dhcp, &pcfg.pool.cidr, server_ip)
                .map_err(|e| anyhow::anyhow!("profile '{}': {}", name, e))?;
        let subnet_mask = profile_subnet
            .expect("DHCPv4 is rejected for IPv6-only profiles")
            .netmask;
        let dhcp_listen = dhcp_bind_spec(pcfg)?;

        let dhcp_server = dhcp::DhcpServer::new(
            server_ip,
            subnet_mask,
            server_ip,
            profile.dns_policy.clone(),
            pcfg.dhcp.domain_name.clone(),
            pcfg.dhcp.lease_time_secs,
            pool_start,
            pool_end,
            profile.pool.clone(),
        )
        .with_journal(journal, tasks.clone());
        // BIND FIRST, before the profile is allowed to claim it serves DHCP. This used to be
        // spawn-and-forget with the bind inside the task, so a taken port, a bad address or a
        // refused `set_broadcast` left the profile "running" while every client connected and
        // never got a lease — the cause a single ERROR line in the journal. Same treatment as
        // the DNS proxy. (Audit 2026-08-01, §2.)
        let dhcp_socket = match dhcp::DhcpServer::bind(&dhcp_listen, ifname).await {
            Ok(s) => s,
            Err(e) => anyhow::bail!(
                "profile '{}': {e}. Clients of this profile would get no lease at all. Free the \
                 port (`ss -lunp | grep ':67 '`) or set dhcp.enabled = false.",
                name
            ),
        };
        log::info!(
            "DHCP server for profile '{}' starting on {} (interface '{}'; Linux receives broadcast on device-scoped UDP/67)",
            name,
            dhcp_listen,
            ifname
        );
        let label = format!("profile '{name}' DHCP server on {dhcp_listen}");
        service_set.spawn(async move {
            Arc::new(dhcp_server)
                .run(&dhcp_listen, dhcp_socket)
                .await
                .map_err(|error| anyhow::anyhow!("{label} failed: {error}"))
        });
    }
    Ok(())
}

async fn run_profile_generation(
    state: Arc<ServerState>,
    pcfg: ProfileConfig,
    teardown: &mut ProfileTeardown,
    tasks: ProfileTasks,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    services: &mut ProfileServices,
    startup_ready: tokio::sync::oneshot::Sender<()>,
) -> anyhow::Result<()> {
    let name = pcfg.name.clone();
    let profile_policy = state
        .inter_profile_policy
        .as_ref()
        .expect("profiles are started by a VPN worker")
        .clone();
    let external_ipv6_off = !state.config.firewall.is_managed()
        && pcfg.routing.ipv6.mode == crate::config::server::Ipv6RoutingMode::Off;
    let ProfileServices {
        services: service_set,
        listeners: listener_set,
        ..
    } = services;

    // Each synchronous host phase runs on its own joined worker. The first returns
    // non-persistent TUN fds; the profile guard adopts them before NAT can mutate
    // global state. A cancelled waiter joins its worker before this guard is dropped.
    let tun_pcfg = pcfg.clone();
    let ProfileTunSetup {
        queues: created_queues,
        ifname,
        ifindex,
        dev_type,
        profile_subnet,
        queue_count: nq,
    } = crate::profile_teardown::blocking("qeli-profile-tun-setup", move || {
        setup_profile_tun(&tun_pcfg)
    })
    .await??;
    teardown.queues = created_queues;
    let queues = &teardown.queues;

    let nat_state = state.clone();
    let nat_pcfg = pcfg.clone();
    let nat_ifname = ifname.clone();
    let (wan_ipv4, wan_ipv6) =
        crate::profile_teardown::blocking("qeli-profile-nat-setup", move || {
            setup_profile_nat(&nat_state, &nat_pcfg, &nat_ifname)
        })
        .await??;
    let ndp_proxy = if pcfg.routing.ipv6.ndp_proxy == crate::config::server::Ipv6NdpProxyMode::Off {
        None
    } else {
        let interface = nat::resolve_ndp_interface(
            &pcfg.routing.ipv6.ndp_proxy_interface,
            &wan_ipv6,
            &pcfg.routing.ipv6.interface,
        );
        ndp_proxy::start(
            &name,
            pcfg.routing.ipv6.ndp_proxy,
            interface.as_deref(),
            &pcfg.routing.ipv6,
        )
        .await?
    };

    let hook_env = ProfileHookEnv::new(&pcfg, wan_ipv4, wan_ipv6);
    state
        .profile_hook_env
        .lock()
        .await
        .insert(name.clone(), hook_env.clone());

    // post_up hook: after this profile's TUN + NAT are up. Honoured ONLY from a
    // trusted config file (the panel/API never writes it — RCE guard).
    if !pcfg.routing.post_up.is_empty() {
        match state.config_command_trust.check() {
            Ok(()) => {
                crate::hooks::run(
                    &format!("post_up:{name}"),
                    &pcfg.routing.post_up,
                    &hook_env.variables(),
                )
                .await;
            }
            Err(why) => log::error!("Profile '{name}': ignoring post_up — {why}"),
        }
    }

    let tun_buf_size = pcfg.performance.tun.read_buffer_size;
    let frame_bytes = pcfg.tun.mtu as usize + if dev_type == DeviceType::Tap { 14 } else { 0 };
    let tun_read =
        tun_read::ReadPools::new(queues.len(), tun_buf_size, frame_bytes).map_err(|error| {
            anyhow::anyhow!("profile '{name}': cannot allocate TUN read pools: {error}")
        })?;
    log::info!(
        "Profile '{}': TUN read pool = {} buffers x {} bytes (read limit {}, {:.1} MiB total)",
        name,
        tun_read.primary.buffer_count(),
        tun_read.primary.buffer_capacity(),
        tun_buf_size,
        tun_read.payload_bytes as f64 / (1024.0 * 1024.0)
    );
    let tun_write_buffer_capacity =
        crate::protocol::packet::TLS_RECORD_HEADER + crate::protocol::packet::MAX_RECORD_SIZE;
    let tun_write_buffer_count = (SERVER_TUN_WRITE_POOL_BYTES / tun_write_buffer_capacity)
        .max(queues.len())
        .max(1);
    let tun_write_pool = BufferPool::new(tun_write_buffer_count, tun_write_buffer_capacity)
        .map_err(|error| {
            anyhow::anyhow!(
                "profile '{name}': cannot allocate bounded TUN write pool ({tun_write_buffer_count} x {tun_write_buffer_capacity} bytes): {error}"
            )
        })?;
    log::info!(
        "Profile '{}': bounded TUN write pool = {} buffers x {} bytes ({:.1} MiB)",
        name,
        tun_write_buffer_count,
        tun_write_buffer_capacity,
        tun_write_buffer_count.saturating_mul(tun_write_buffer_capacity) as f64 / (1024.0 * 1024.0)
    );

    // Per-queue reader/writer fds (dup'd so the blocking reader and writer threads each
    // own a closable fd for their queue). Teardown keeps one original afterward, so even
    // an early worker exit cannot release the name before host cleanup has completed.
    let mut reader_fds: Vec<OwnedFd> = Vec::with_capacity(queues.len());
    let mut writer_fds: Vec<OwnedFd> = Vec::with_capacity(queues.len());
    for q in queues {
        // Leave the fds BLOCKING: the reader thread sleeps inside read() until a
        // packet arrives (no 1ms busy-poll → 0% idle CPU even with many queues); the
        // writer blocks on a full TUN queue (backpressure, not silent drop).
        // F_DUPFD_CLOEXEC, not dup(2): dup CLEARS FD_CLOEXEC, so every one of these leaked
        // into the server's children — `iptables`/`ip6tables`, `ip`, and the operator's own
        // routing.post_up/post_down commands, which run as `/bin/sh -c <string>`. An
        // inherited TUN queue fd reads the plaintext traffic of EVERY client on the profile.
        // Same defect and same fix as the client side. (Audit 2026-08-04.)
        let rfd = unsafe { libc::fcntl(q.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if rfd < 0 {
            return Err(anyhow::anyhow!("failed to dup TUN queue fd"));
        }
        // SAFETY: fcntl returned a fresh descriptor owned by this function.
        let rfd = unsafe { OwnedFd::from_raw_fd(rfd) };
        let wfd = unsafe { libc::fcntl(q.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if wfd < 0 {
            // `rfd` and every descriptor already in the vectors close through RAII.
            return Err(anyhow::anyhow!("failed to dup TUN queue fd"));
        }
        // SAFETY: fcntl returned a fresh descriptor owned by this function.
        let wfd = unsafe { OwnedFd::from_raw_fd(wfd) };
        reader_fds.push(rfd);
        writer_fds.push(wfd);
    }
    // One attached queue is enough to retain this non-persistent device. Other originals
    // now have worker-owned duplicates; avoid retaining an extra fd for every queue.
    teardown.queues.truncate(1);

    // Inbound (client -> TUN): one channel per queue. handle_client gets a sharded
    // sender (sticky per connection) so a connection's packets stay ordered.
    let mut in_txs: Vec<mpsc::Sender<ServerTunPacket>> = Vec::with_capacity(reader_fds.len());
    let mut in_rxs: Vec<mpsc::Receiver<ServerTunPacket>> = Vec::with_capacity(reader_fds.len());
    for _ in 0..reader_fds.len() {
        let (tx, rx) = mpsc::channel::<ServerTunPacket>(4096);
        in_txs.push(tx);
        in_rxs.push(rx);
    }
    // Filled one-for-one with `in_txs` below. Listeners use the matching sender to bypass
    // the Linux routing table for session-to-session traffic (notably exit-node defaults)
    // while retaining the exact same downlink MTU, fragmentation and encryption path.
    let mut direct_out_txs: Vec<mpsc::Sender<ServerForwardPacket>> =
        Vec::with_capacity(reader_fds.len());

    let tun_ipv6 = if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
        Some(
            pcfg.tun
                .ipv6_address
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("profile '{}': missing tun.ipv6_address", name))?
                .parse::<std::net::Ipv6Addr>()
                .map_err(|error| {
                    anyhow::anyhow!("profile '{}': invalid tun.ipv6_address: {}", name, error)
                })?,
        )
    } else {
        None
    };
    let mut pool = if pcfg.tun.ip_mode == crate::config::server::IpMode::Ipv6 {
        pool::IpPool::new_ipv6_only(
            &pcfg.pool.ipv6,
            tun_ipv6.expect("IPv6-only profile has a validated IPv6 TUN address"),
        )?
    } else {
        let tun_address: std::net::Ipv4Addr = pcfg
            .tun
            .address
            .parse()
            .map_err(|e| anyhow::anyhow!("profile '{}': invalid tun.address: {}", name, e))?;
        let mut pool = pool::IpPool::new_with_tun(&pcfg.pool, tun_address)?;
        if let Some(tun_ipv6) = tun_ipv6 {
            pool.enable_ipv6(&pcfg.pool.ipv6, tun_ipv6)?;
        }
        pool
    };

    // Disabling DHCP stops new grants. Existing holds must still constrain VPN allocation.
    let dhcp_journal = if pcfg.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
        pool::DhcpJournal::restore_ipv4(
            &crate::state_storage::default_state_dir(),
            &name,
            pcfg.dhcp.enabled,
            &mut pool,
        )
        .map_err(|error| {
            anyhow::anyhow!("profile '{name}': opening DHCP lease journal: {error:#}")
        })?
    } else {
        None
    };

    // Per-profile server identity (its own static key, bound to this interface).
    let static_keypair = Arc::new(load_or_generate_profile_key(&pcfg)?);
    let pub_hex: String = static_keypair
        .public
        .as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    log::info!(
        "Profile '{}': server identity public key (pin on client): {}",
        name,
        pub_hex
    );

    // Build the REALITY real-TLS rustls config once (cert generation is not free).
    let reality_tls_config = if pcfg.obfuscation.tls.reality_proxy.enabled
        && pcfg.obfuscation.tls.reality_proxy.real_tls
    {
        log::info!(
            "Profile '{}': REALITY real-TLS termination enabled (SNI {})",
            name,
            pcfg.obfuscation.tls.reality_proxy.target
        );
        if !pcfg.obfuscation.tls.reality_proxy.handrolled {
            log::warn!(
                "Profile '{}': real-TLS via rustls — self-signed cert + rustls JA3S. Set \
                 obf.tls.reality_proxy.handrolled=true for cert-borrowing (real target cert \
                 chain) + JA3S mirroring (Xray-REALITY parity).",
                name
            );
        }
        Some(
            crate::protocol::realtls::server::make_server_config(
                &pcfg.obfuscation.tls.reality_proxy.target,
            )
            .map_err(|error| {
                anyhow::anyhow!("profile '{}': REALITY TLS setup failed: {error}", name)
            })?,
        )
    } else {
        None
    };

    // Probe the borrowed target's ServerHello once so the hand-rolled terminator
    // can mirror its shape (cipher, PQ group, extension order) — making the
    // ServerHello's JA3S match whatever `target` is set to, not just microsoft.
    let reality_borrow = if pcfg.obfuscation.tls.reality_proxy.enabled
        && pcfg.obfuscation.tls.reality_proxy.real_tls
        && pcfg.obfuscation.tls.reality_proxy.handrolled
    {
        let host = pcfg.obfuscation.tls.reality_proxy.target.clone();
        let port = pcfg.obfuscation.tls.reality_proxy.target_port;
        let probe = crate::protocol::realtls::server::probe_borrow_profile(&host, port);
        let dflt = crate::protocol::realtls::server::BorrowProfile::default();
        let (bp, cert) = match tokio::time::timeout(Duration::from_secs(8), probe).await {
            Ok(Ok((bp, cert))) => {
                log::info!(
                    "Profile '{}': borrowed TLS shape from {}:{} → {:?} (real cert chain: {})",
                    name,
                    host,
                    port,
                    bp,
                    if cert.is_some() {
                        "captured"
                    } else {
                        "unavailable → dummy"
                    }
                );
                (bp, cert)
            }
            Ok(Err(e)) => {
                log::warn!(
                    "Profile '{}': target probe {}:{} failed ({}); using default {:?}",
                    name,
                    host,
                    port,
                    e,
                    dflt
                );
                (dflt, None)
            }
            Err(_) => {
                log::warn!(
                    "Profile '{}': target probe {}:{} timed out; using default {:?}",
                    name,
                    host,
                    port,
                    dflt
                );
                (dflt, None)
            }
        };
        let state = Arc::new(std::sync::RwLock::new(
            crate::protocol::realtls::server::BorrowState { profile: bp, cert },
        ));
        // Periodic refresh so a long-running server tracks the target's TLS rotation.
        // Only the ServerHello *shape* (JA3S) is on the wire and matters for detection;
        // the borrowed cert rides inside the encrypted flight. Keep cached values if a
        // refresh probe fails (transient target unreachability must not blank the borrow).
        {
            let state = state.clone();
            let host = host.clone();
            let pname = name.clone();
            tasks.spawn(async move {
                const REFRESH: Duration = Duration::from_secs(12 * 3600);
                loop {
                    tokio::time::sleep(REFRESH).await;
                    let probe = crate::protocol::realtls::server::probe_borrow_profile(&host, port);
                    match tokio::time::timeout(Duration::from_secs(8), probe).await {
                        Ok(Ok((bp, cert))) => {
                            // Recover a poisoned lock rather than panicking, matching the
                            // reader in server/reality.rs (which documents exactly this).
                            // The two sides of one lock disagreed: a poisoned lock would
                            // kill the refresh task for good under panic=unwind, so the
                            // borrowed shape would silently freeze and JA3S would drift
                            // away from the live target while the server reported nothing.
                            // (Audit 2026-07-27, S6.)
                            let mut g = state.write().unwrap_or_else(|e| e.into_inner());
                            g.profile = bp;
                            if cert.is_some() {
                                g.cert = cert;
                            }
                            log::info!(
                                "Profile '{}': REALITY borrow refreshed (shape {:?}, cert {})",
                                pname,
                                g.profile,
                                if g.cert.is_some() { "present" } else { "none" }
                            );
                        }
                        _ => log::debug!(
                            "Profile '{}': REALITY borrow refresh failed; keeping cached",
                            pname
                        ),
                    }
                }
            });
        }
        Some(state)
    } else {
        None
    };

    let overrides = state.profile_overrides.lock().await;
    if let Some(tables) = overrides.reservations.get(&name) {
        pool.replace_reservations(tables.clone());
    }
    let limits = overrides
        .limits
        .get(&name)
        .copied()
        .unwrap_or_else(|| live_profile::Limits::from_profile(&pcfg));
    let dns_config = overrides.dns.get(&name).unwrap_or(&pcfg.dns).clone();
    let profile = Arc::new(ProfileRuntime {
        ready: Default::default(),
        name: name.clone(),
        config: pcfg.clone(),
        preflight_tun: ifindex.map(|index| preflight::LiveTun {
            profile: name.clone(),
            name: ifname.clone(),
            index,
        }),
        tun_addresses: handler::configured_tun_addresses(&pcfg),
        tasks: tasks.clone(),
        pool: Arc::new(Mutex::new(pool)),
        sessions: Arc::new(RwLock::new(SessionMap {
            #[cfg(feature = "experimental-peer-control")]
            peer_exchanges: peer_control::Exchanges::new(
                pcfg.routing.peer_direct_lan,
                state.peer_pauses.get(&name).cloned().unwrap_or_default(),
            ),
            by_ip: HashMap::new(),
            by_address: HashMap::new(),
            by_token: HashMap::new(),
            #[cfg(feature = "experimental-roaming")]
            by_id: HashMap::new(),
            client_routes: Vec::new(),
            inter_profile_routes: state
                .inter_profile_policy
                .as_ref()
                .and_then(|policy| policy.profile_routes(&name)),
        })),
        cross_forward: Default::default(),
        #[cfg(feature = "experimental-peer-control")]
        peer_users: state.users_db.clone(),
        #[cfg(feature = "experimental-peer-control")]
        peer_direct_enabled: state
            .peer_direct_policy
            .get(&name)
            .cloned()
            .unwrap_or_default(),
        #[cfg(feature = "experimental-peer-control")]
        peer_lan_enabled: std::sync::atomic::AtomicBool::new(pcfg.routing.peer_direct_lan),
        #[cfg(feature = "experimental-peer-control")]
        peer_lan_pool: pcfg.pool.cidr.parse().ok(),
        #[cfg(feature = "experimental-peer-control")]
        peer_direct_cipher: pcfg.routing.peer_direct_cipher,
        #[cfg(feature = "experimental-peer-control")]
        peer_observer: Default::default(),
        #[cfg(feature = "experimental-roaming")]
        tcp_orphans: Arc::new(std::sync::Mutex::new(
            crate::transport_core::tcp_roaming::OrphanLimiter::new(
                pcfg.roaming.max_orphaned,
                pcfg.roaming.max_orphan_bytes,
            ),
        )),
        admission: Arc::new(Mutex::new(())),
        rate_limiter: Arc::new(Mutex::new(RateLimiter::new(
            limits.rate_max,
            limits.rate_window.as_secs(),
        ))),
        admission_limits: tokio::sync::watch::Sender::new(limits),
        dns_policy: tokio::sync::watch::Sender::new(dns::QueryPolicy::new(dns_config)),
        udp_buffer_counters: Arc::new(
            crate::transport_core::udp_buffer::UdpBufferCounters::default(),
        ),
        recent_session_drops: Default::default(),
        tun_metrics: Arc::new(tun_metrics::TunMetrics::default()),
        tcp_roaming_metrics: roaming_metrics::TcpRoamingMetrics::default(),
        #[cfg(feature = "experimental-roaming")]
        udp_roaming_registry: crate::transport_core::udp_roaming::UdpRoamingRegistry::new(
            (limits.max_clients as usize).max(1),
        ),
        static_keypair,
        reality_tls_config,
        reality_replay: Arc::new(Mutex::new(ReplayGuard::new(Duration::from_secs(
            2 * reality::REALITY_WINDOW_SECS,
        )))),
        reality_borrow,
    });

    // Register in shared profile registry
    state
        .profiles
        .write()
        .await
        .insert(name.clone(), profile.clone());
    drop(overrides);
    teardown.registered_profile = Some(profile.clone());

    #[cfg(feature = "experimental-peer-control")]
    if pcfg.routing.peer_direct {
        service_set.spawn(peer_control::sweep_provisional(profile.clone()));
    }

    if let Some(proxy) = ndp_proxy {
        let ndp_profile = profile.clone();
        let label = format!("profile '{}' IPv6 NDP proxy", name);
        service_set.spawn(async move {
            proxy
                .run(ndp_profile)
                .await
                .map_err(|error| anyhow::anyhow!("{label} failed: {error}"))
        });
    }

    let is_tap = dev_type == DeviceType::Tap;
    let gateway_mac: [u8; 6] = if is_tap { TAP_GATEWAY_MAC } else { [0u8; 6] };
    let tap_server_ipv4 = is_tap
        .then(|| {
            profile
                .config
                .tun
                .address
                .parse::<std::net::Ipv4Addr>()
                .ok()
        })
        .flatten();
    let tap_server_ipv6 = is_tap
        .then(|| {
            profile
                .config
                .tun
                .ipv6_address
                .as_deref()
                .and_then(|address| address.parse::<std::net::Ipv6Addr>().ok())
        })
        .flatten();

    // Per-queue data-plane pump. Each queue gets: a blocking reader (TUN -> forwarder),
    // an async forwarder (route lookup + bounded plaintext handoff to the selected stream),
    // and a blocking writer that
    // drains the bounded inbound channel directly into TUN. The kernel RSS-distributes
    // outbound TUN packets across the queues by flow.
    // Shared with `ProfileTeardown`: the flag the readers check when a signal interrupts their
    // `read()`, and the thread ids to send that signal to.
    #[cfg(target_os = "linux")]
    reader_wakeup::install();
    let reader_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (reader_pool_stop, _) = tokio::sync::watch::channel(false);
    #[cfg(target_os = "linux")]
    let reader_tids: Arc<std::sync::Mutex<Vec<libc::pthread_t>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    // Readers AND writers: both hold a descriptor that keeps the device alive.
    let mut queue_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    // A failed `spawn` must not leave the threads already created unowned, so the error is
    // carried out of the loop and returned only AFTER the handles reach the teardown guard.
    // Returning it here with `?` was the leak: everything spawned so far became detached.
    let mut spawn_err: Option<anyhow::Error> = None;
    // A queue thread is part of the profile's health, not a detached best-effort
    // helper. Its fatal exit is delivered to the async owner so the teardown guard
    // dismantles this generation and the profile supervisor can rebuild it.
    let (tun_fatal_tx, mut tun_fatal_rx) = mpsc::channel::<String>(1);
    profile
        .tun_metrics
        .configure(tun_read.primary.buffer_count(), tun_read.payload_bytes);
    for (qi, ((reader_fd, writer_fd), mut in_rx)) in reader_fds
        .into_iter()
        .zip(writer_fds)
        .zip(in_rxs)
        .enumerate()
    {
        // Outbound: TUN[qi] -> forwarder -> client writer.
        let (out_tx, mut out_rx) = mpsc::channel::<ServerForwardPacket>(4096);
        direct_out_txs.push(out_tx.clone());
        {
            let name_r = name.clone();
            let is_tap_reader = is_tap;
            let stop = reader_stop.clone();
            let pool = tun_read.primary.clone();
            let overflow = tun_read.overflow.clone();
            let mut read_tail = Vec::new();
            if let Err(error) = read_tail.try_reserve_exact(tun_read.tail_bytes) {
                spawn_err = Some(anyhow::anyhow!(
                    "cannot allocate TUN reader q{qi} scratch: {error}"
                ));
                break;
            }
            let tun_metrics = profile.tun_metrics.clone();
            let mut pool_stop = reader_pool_stop.subscribe();
            let fatal = tun_fatal_tx.clone();
            let runtime = tokio::runtime::Handle::current();
            let tap_sessions = profile.sessions.clone();
            #[cfg(target_os = "linux")]
            let tids = reader_tids.clone();
            // A DEDICATED thread, not `spawn_blocking`: this loop blocks for the whole life of
            // the profile, so it would hold a blocking-pool slot meant for short operations —
            // and a pooled thread gets reused, so the wake-up signal could land on an unrelated
            // task moments after this closure returned. One thread, one reader, one owner.
            let handle = std::thread::Builder::new()
                .name(format!("tun-rx-{name}-q{qi}"))
                .spawn(move || {
                    // Publish this thread's id so teardown can interrupt its `read()`.
                    #[cfg(target_os = "linux")]
                    {
                        if let Ok(mut t) = tids.lock() {
                            t.push(unsafe { libc::pthread_self() });
                        }
                    }
                    log::info!("TUN reader q{} for profile '{}' started", qi, name_r);
                    let mut handoff = tun_dispatch::Dispatch::new(&out_tx);
                    let mut last_read_done: Option<Instant> = None;
                    // A starved reader waits before reading again. Teardown wakes either
                    // pool wait so a parked reader cannot retain its descriptor.
                    let mut acquire = |pool: &BufferPool| {
                        pool.try_acquire().or_else(|| {
                            let started = Instant::now();
                            let acquired = runtime.block_on(async {
                                tokio::select! {
                                    packet = pool.acquire() => packet,
                                    _ = pool_stop.changed() => None,
                                }
                            });
                            tun_metrics.pool_wait.record(started.elapsed());
                            acquired
                        })
                    };
                    loop {
                        // BEFORE parking, not only after an interrupt. A teardown that happens
                        // while this thread is still starting up would otherwise find it about
                        // to block on a read that no signal had been aimed at yet — and then
                        // wait for a thread that never comes back. Checking here is what makes
                        // the shutdown independent of thread-start timing. One relaxed load per
                        // packet is the entire cost.
                        if stop.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let Some(mut packet) = acquire(&pool) else {
                            break;
                        };
                        let read_started = Instant::now();
                        if let Some(done) = last_read_done {
                            tun_metrics
                                .between_reads
                                .record(read_started.saturating_duration_since(done));
                        }
                        let result = tun_read::read(
                            reader_fd.as_raw_fd(),
                            tun_buf_size,
                            packet.as_vec_mut(),
                            &mut read_tail,
                        );
                        let read_done = Instant::now();
                        tun_metrics
                            .kernel_read
                            .record(read_done.duration_since(read_started));
                        last_read_done = Some(read_done);
                        let n = match result {
                            Ok(0) => {
                                if !stop.load(std::sync::atomic::Ordering::Relaxed) {
                                    let _ = fatal.try_send(format!(
                                        "TUN reader q{qi} reached unexpected EOF"
                                    ));
                                }
                                break;
                            }
                            Ok(n) => n,
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(err) => {
                                let _ = fatal.try_send(format!("TUN reader q{qi} failed: {err}"));
                                log::error!(
                                    "TUN read error q{} on profile '{}': {}",
                                    qi,
                                    name_r,
                                    err
                                );
                                break;
                            }
                        };
                        tun_metrics.read_packet(n);
                        if !read_tail.is_empty() {
                            let overflow =
                                overflow.as_ref().expect("read spill has an overflow pool");
                            let Some(mut full) = acquire(overflow) else {
                                break;
                            };
                            full.as_vec_mut().extend_from_slice(&packet);
                            full.as_vec_mut().extend_from_slice(&read_tail);
                            packet = full;
                        }
                        debug_assert_eq!(packet.len(), n);
                        if is_tap_reader {
                            if let Some(reply) = server_tap_control_reply(
                                &packet,
                                tap_server_ipv4,
                                tap_server_ipv6,
                                |target| {
                                    // A real bridge may ask about arbitrary LAN addresses.
                                    // Claim only an address or iroute currently owned by an
                                    // authenticated session; the old unconditional reply
                                    // poisoned neighbour caches outside qeli's authority.
                                    let Ok(sessions) = tap_sessions.try_read() else {
                                        return false;
                                    };
                                    sessions.get_by_address(target).is_some()
                                        || sessions.route_lookup(target).is_some()
                                },
                            ) {
                                let _ = unsafe {
                                    libc::write(
                                        reader_fd.as_raw_fd(),
                                        reply.as_ptr() as *const libc::c_void,
                                        reply.len(),
                                    )
                                };
                                continue;
                            }
                            let Some(ip_packet) = strip_ethernet_header(&packet) else {
                                continue;
                            };
                            let ip_offset = ip_packet.as_ptr() as usize - packet.as_ptr() as usize;
                            let ip_len = ip_packet.len();
                            let packet_buffer = packet.as_vec_mut();
                            packet_buffer.copy_within(ip_offset..ip_offset + ip_len, 0);
                            packet_buffer.truncate(ip_len);
                        }
                        let depth = handoff.depth();
                        tun_metrics.reader_depth(depth);
                        let dispatch = handoff.send(
                            ServerForwardPacket {
                                packet: ServerTunPacket::Pooled(packet),
                                relay: None,
                                inter_profile: None,
                            },
                            depth,
                            |wait| tun_metrics.dispatch_wait.record(wait),
                        );
                        if dispatch.is_err() {
                            if !stop.load(std::sync::atomic::Ordering::Relaxed) {
                                let _ = fatal
                                    .try_send(format!("TUN reader q{qi} lost its async forwarder"));
                            }
                            break;
                        }
                    }
                    // OwnedFd closes on every thread exit path, including panic.
                    log::info!("TUN reader q{} for profile '{}' stopped", qi, name_r);
                });
            match handle {
                Ok(h) => queue_handles.push(h),
                Err(e) => {
                    spawn_err = Some(anyhow::anyhow!(
                        "profile '{name}': cannot spawn TUN reader q{qi}: {e}"
                    ));
                    break;
                }
            }
        }
        // Created before the outbound forwarder: ICMP "Fragmentation Needed" shares the
        // same bounded inbound queue as client packets and is consumed directly by the
        // dedicated TUN writer thread below.
        {
            let fwd_profile = profile.clone();
            let read_pool = tun_read.primary.clone();
            let profile_policy = profile_policy.clone();
            let icmp_tx = in_txs[qi].clone();
            // The address our ICMP errors come from: this profile's TUN address, i.e. the
            // hop that could not forward. Parsed once — an unparseable address just disables
            // the signal rather than failing the profile.
            let icmp_router_ip = fwd_profile
                .config
                .tun
                .address
                .parse::<std::net::Ipv4Addr>()
                .ok();
            let icmpv6_router_ip = fwd_profile
                .config
                .tun
                .ipv6_address
                .as_deref()
                .and_then(|address| address.parse::<std::net::Ipv6Addr>().ok());
            tokio::spawn(async move {
                let forwarding = &fwd_profile.tun_metrics.downlink_forwarding;
                let mut batch = Vec::with_capacity(SERVER_TUN_HANDOFF_BATCH);
                let mut completed = Vec::with_capacity(SERVER_TUN_HANDOFF_BATCH);
                // Per-stream writers own recordization and encryption after this handoff.
                while out_rx.recv_many(&mut batch, SERVER_TUN_HANDOFF_BATCH).await != 0 {
                    forwarding.received.add(batch.len());
                    for ServerForwardPacket {
                        packet,
                        relay,
                        inter_profile: cross,
                    } in &batch
                    {
                        let meta = match crate::protocol::ip::parse_ip_packet(packet) {
                            Ok(meta) => meta,
                            Err(_) => continue,
                        };
                        let dest_ip = meta.destination;
                        if let Some(handoff) = cross {
                            let Some(source) = handoff.source.upgrade() else {
                                continue;
                            };
                            let sessions = source.sessions.read().await;
                            if !source.ready.load(std::sync::atomic::Ordering::Acquire)
                                || !inter_profile::peer_at(&sessions, meta.source)
                                    .is_some_and(|owner| owner.session_id == handoff.source_id)
                            {
                                continue;
                            }
                        } else if relay.is_none()
                            && profile_policy
                                .foreign(&fwd_profile.name, meta.source)
                                .await
                                .is_some()
                        {
                            // The kernel path is never a substitute for an authenticated
                            // exception, including if an iroute changed while enqueued.
                            continue;
                        }
                        let sessions = fwd_profile.sessions.read().await;
                        if external_ipv6_off
                            && meta.source.is_ipv6()
                            && relay.is_none()
                            && !fwd_profile.tun_addresses.contains(&meta.source)
                            && inter_profile::peer_at(&sessions, meta.source).is_none()
                        {
                            continue;
                        }
                        // Exact pool-IP match first; then longest-prefix-match the client
                        // routes (iroute) so a packet to a client's extra address / LAN behind
                        // it is delivered into that client's tunnel, not dropped (#13).
                        let target = if cross.is_some() {
                            inter_profile::peer_at(&sessions, dest_ip)
                        } else {
                            sessions
                                .get_by_address(dest_ip)
                                .or_else(|| sessions.route_lookup(dest_ip))
                        };
                        if let Some(session) = target {
                            if cross
                                .as_ref()
                                .is_some_and(|handoff| handoff.target_id != session.session_id)
                            {
                                continue;
                            }
                            if relay.is_some_and(|handoff| {
                                !sessions.relay_handoff_is_current(handoff, meta.source, session)
                            }) {
                                continue;
                            }
                            // Client isolation: unless routing.client_to_client is enabled,
                            // drop packets whose SOURCE is ALSO a client tunnel IP (client
                            // A → client B). Internet return traffic (external source) is
                            // unaffected. This flag was previously parsed but never enforced,
                            // so clients could always reach each other regardless.
                            if cross.is_none() && !fwd_profile.config.routing.client_to_client {
                                let src_ip = meta.source;
                                // "Is the SOURCE a client?" has to be asked the same way the
                                // DESTINATION was resolved two lines up: pool address OR any
                                // subnet routed to a client (iroute).
                                //
                                // Checking only `by_ip` looked at the pool and stopped there,
                                // while `SrcGuard` deliberately lets a client send from any
                                // address inside its own `client_subnets` — the site-to-site
                                // case. So client A with `client_subnets = 192.168.50.0/24`
                                // could source a packet from 192.168.50.9 to client B's tunnel
                                // address: the uplink guard passed it (that source IS A's), the
                                // isolation check saw an address absent from `by_ip` and treated
                                // it as ordinary internet traffic, and B's reply routed straight
                                // back into A's tunnel via `route_lookup`. A full bidirectional
                                // channel with isolation switched ON. (Audit 2026-08-04.)
                                if sessions.get_by_address(src_ip).is_some()
                                    || sessions.source_route_lookup(src_ip).is_some()
                                {
                                    continue;
                                }
                            }
                            // Downlink path MTU (#13). The origin sized this packet against the
                            // path up to OUR TUN; it knows nothing about the leg from here to the
                            // client. When the client has told us its path is narrower, an
                            // oversized packet handed to the transport is dropped somewhere
                            // downstream and nobody is told — the black hole where a connection
                            // establishes and then stalls on the first big transfer.
                            //
                            // So behave like the router we are: answer the origin with ICMP
                            // Fragmentation Needed carrying the real next-hop MTU (RFC 1191) and
                            // drop the packet. PMTUD then converges and the flow continues at a
                            // size that fits. `downlink_mtu` returns None unless a client actually
                            // reported something narrower, so a pre-#13 client changes nothing.
                            // Set when an oversized non-DF packet was split instead of dropped;
                            // the send below then emits the pieces in place of the original.
                            let mut fragmented: Option<Vec<ServerTunPacket>> = None;
                            let mut session_mtu =
                                session.downlink_mtu(fwd_profile.config.tun.mtu, meta.version);
                            if cross.is_some() {
                                session_mtu =
                                    inter_profile_mtu(session_mtu, fwd_profile.config.tun.mtu);
                            }
                            if let Some(mtu) = session_mtu {
                                if packet.len() > mtu as usize {
                                    if let Some(handoff) = cross.as_ref().filter(|_| {
                                        dest_ip.is_ipv6() || crate::protocol::icmp::has_df(packet)
                                    }) {
                                        session.dropped.record(1);
                                        // Opposite-direction handoffs can run concurrently.
                                        // Do not hold the destination session lock while
                                        // resolving the source again for the ICMP reply.
                                        drop(sessions);
                                        reply_to_inter_profile_source(
                                            handoff,
                                            meta.source,
                                            packet,
                                            mtu,
                                        )
                                        .await;
                                        continue;
                                    }
                                    // Only DF packets get the error: without DF the origin is
                                    // entitled to expect fragmentation instead, and answering
                                    // anyway would be a lie about why it was dropped. Those are
                                    // dropped as they already were — no regression, just visible.
                                    if meta.version == crate::protocol::ip::IpVersion::V6 {
                                        if let Some(err) = icmpv6_router_ip.and_then(|ip| {
                                            crate::protocol::icmp::packet_too_big_v6(
                                                packet,
                                                ip,
                                                u32::from(mtu),
                                            )
                                        }) {
                                            let _ =
                                                icmp_tx.try_send(ServerTunPacket::Fragment(err));
                                        }
                                    } else if crate::protocol::icmp::has_df(packet) {
                                        if let Some(err) = icmp_router_ip.and_then(|ip| {
                                            crate::protocol::icmp::frag_needed(packet, ip, mtu)
                                        }) {
                                            // Best-effort, like every other TUN write here: a full
                                            // queue drops the notice rather than blocking the
                                            // forwarder for every other session.
                                            let _ =
                                                icmp_tx.try_send(ServerTunPacket::Fragment(err));
                                        }
                                    } else if let Some(frags) =
                                        crate::protocol::icmp::fragment_ipv4(packet, mtu as usize)
                                    {
                                        // No DF: the sender is entitled to fragmentation rather than
                                        // an error, and qeli forwards in userspace so the kernel
                                        // never gets to do it. These used to be dropped with a debug
                                        // line — a black hole for exactly the traffic that said it
                                        // did not want one. Forward the pieces instead; the client's
                                        // stack reassembles them. (Audit 2026-07-30, #10.)
                                        fragmented = Some(
                                            frags
                                                .into_iter()
                                                .map(ServerTunPacket::Fragment)
                                                .collect(),
                                        );
                                    } else {
                                        log::debug!(
                                        "downlink: dropped {} B non-DF packet for {} (path MTU {}) \
                                         — cannot fragment (options, or MTU too small)",
                                        packet.len(),
                                        dest_ip,
                                        mtu
                                    );
                                    }
                                    if fragmented.is_none() {
                                        session.dropped.record(1);
                                        continue;
                                    }
                                }
                            }
                            // Flow-pin each packet to one of the session's bonded streams
                            // (by inner 5-tuple) so a connection stays in order. Each stream
                            // carries its own crypto, so encrypt with the picked codec.
                            //
                            // The hash comes from the ORIGINAL datagram and is reused for each of
                            // its fragments: only the first fragment carries the L4 ports, so
                            // hashing the pieces separately would scatter one datagram across
                            // different bonded streams and deliver it out of order.
                            let flow = std::cell::OnceCell::new();
                            let flow_hash =
                                || *flow.get_or_init(|| crate::protocol::flow_hash(packet));
                            // Borrow the original packet as a one-element slice. The old
                            // `unwrap_or_else(|| vec![packet])` allocated a container Vec for every
                            // ordinary downlink packet even when fragmentation was not involved.
                            let packets = fragmented
                                .as_deref()
                                .unwrap_or_else(|| std::slice::from_ref(packet));
                            for packet in packets {
                                if let Some(writer) = session.pick_stream(flow_hash) {
                                    // The selected stream now owns recordization and AEAD. Queue
                                    // bounded plaintext so boundaries can be changed without
                                    // crossing bonded streams.
                                    let Some(mut queued) = session.wire_pool.try_acquire() else {
                                        forwarding.pool_unavailable.add(1);
                                        session.dropped.record(1);
                                        continue;
                                    };
                                    if packet.len() > queued.capacity() {
                                        forwarding.oversize.add(1);
                                        session.dropped.record(1);
                                        continue;
                                    }
                                    queued.as_vec_mut().extend_from_slice(packet);
                                    if session.queue_downlink(&writer, queued) {
                                        forwarding.queued.add(1);
                                    } else {
                                        forwarding.queue_rejected.add(1);
                                    }
                                } else {
                                    forwarding.no_writer.add(1);
                                }
                            }
                        } else {
                            forwarding.no_route.add(1);
                        }
                    }
                    // Release the finished allocations together so a blocked
                    // TUN reader can resume with more than one free slot.
                    completed.extend(batch.drain(..).filter_map(|entry| match entry.packet {
                        ServerTunPacket::Pooled(packet) => Some(packet),
                        ServerTunPacket::Fragment(_) | ServerTunPacket::WholeRecord(_) => None,
                    }));
                    let count = completed.len();
                    read_pool.recycle_batch(&mut completed, count);
                }
            });
        }

        // Inbound: client -> bounded in_rx -> TUN[qi]. The dedicated writer consumes the
        // Tokio receiver directly: the former async bridge plus a
        // second 256-slot std channel dropped bursts between two otherwise healthy queues.
        {
            let name_w = name.clone();
            let is_tap_writer = is_tap;
            let gw_mac = gateway_mac;
            let stop_w = reader_stop.clone();
            let fatal_w = tun_fatal_tx.clone();
            #[cfg(target_os = "linux")]
            let tids_w = reader_tids.clone();
            let handle = std::thread::Builder::new()
                .name(format!("tun-tx-{name}-q{qi}"))
                .spawn(move || {
                    // Registered like the reader: a writer parked in `write()` needs the same
                    // interruption, and its fd keeps the device alive just as surely.
                    #[cfg(target_os = "linux")]
                    {
                        if let Ok(mut t) = tids_w.lock() {
                            t.push(unsafe { libc::pthread_self() });
                        }
                    }
                    log::info!("TUN writer q{} for profile '{}' started", qi, name_w);
                    let mut batch = Vec::with_capacity(SERVER_TUN_HANDOFF_BATCH);
                    // `ProfileTeardown` raises `stop_w` and try-sends one empty wake packet.
                    // If the queue is full the writer is already runnable; if it is empty the
                    // wake releases `blocking_recv_many`. This keeps teardown bounded without an
                    // idle polling timer or a second channel.
                    'writer: loop {
                        if in_rx.blocking_recv_many(&mut batch, SERVER_TUN_HANDOFF_BATCH) == 0 {
                            if !stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                                let _ = fatal_w
                                    .try_send(format!("TUN writer q{qi} lost all ingress senders"));
                            }
                            break 'writer;
                        }
                        for packet in batch.drain(..) {
                            if stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                                break 'writer;
                            }
                            if packet.is_empty() {
                                continue;
                            }
                            // TAP prepends an Ethernet header (dst = gateway_mac; src = a MAC
                            // derived from the client src-IP for ARP attribution); TUN writes the
                            // raw IP packet as-is.
                            let tap_frame = if is_tap_writer {
                                let meta = match crate::protocol::ip::parse_ip_packet(&packet) {
                                    Ok(meta) => meta,
                                    Err(error) => {
                                        // A TAP fd accepts complete Ethernet frames only. Never
                                        // fall back to writing an invalid raw L3 packet here: that
                                        // silently turns a malformed ingress record into a TAP
                                        // data-plane black hole.
                                        log::debug!(
                                            "TUN writer q{} '{}': dropped packet that cannot be \
                                         encapsulated for TAP: {}",
                                            qi,
                                            name_w,
                                            error
                                        );
                                        continue;
                                    }
                                };
                                let src_ip_mac = mac_from_ip(meta.source);
                                let Some(frame) =
                                    prepend_ethernet_header(&packet, &gw_mac, &src_ip_mac)
                                else {
                                    log::debug!(
                                        "TUN writer q{} '{}': dropped packet with no TAP ethertype",
                                        qi,
                                        name_w
                                    );
                                    continue;
                                };
                                frame
                            } else {
                                Vec::new()
                            };
                            let buf: &[u8] = if is_tap_writer { &tap_frame } else { &packet };
                            loop {
                                let n = unsafe {
                                    libc::write(
                                        writer_fd.as_raw_fd(),
                                        buf.as_ptr() as *const libc::c_void,
                                        buf.len(),
                                    )
                                };
                                if n == buf.len() as isize {
                                    break;
                                }
                                if n >= 0 {
                                    let message = format!(
                                    "TUN writer q{qi} performed a partial packet write ({n}/{})",
                                    buf.len()
                                );
                                    log::warn!("{message} — stopping the writer");
                                    let _ = fatal_w.try_send(message);
                                    break 'writer;
                                }
                                let err = std::io::Error::last_os_error();
                                match err.raw_os_error() {
                                    // Interrupted — retry the same buffer, UNLESS the interruption was
                                    // the teardown signal aimed at exactly this case.
                                    Some(libc::EINTR) => {
                                        if stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                                            break 'writer;
                                        }
                                        continue;
                                    }
                                    // NB: on Linux EAGAIN == EWOULDBLOCK (same value) — listing one.
                                    Some(libc::ENOBUFS) | Some(libc::EAGAIN) => {
                                        // TX queue full — drop this packet like a congested link.
                                        log::debug!(
                                            "TUN writer q{} '{}': dropped packet ({})",
                                            qi,
                                            name_w,
                                            err
                                        );
                                        break;
                                    }
                                    _ => {
                                        // Bad fd / device gone — stop the writer rather than silently
                                        // discarding every future packet on a dead descriptor.
                                        log::warn!(
                                        "TUN writer q{} '{}': fatal write error ({}) — stopping",
                                        qi,
                                        name_w,
                                        err
                                    );
                                        let _ = fatal_w
                                            .try_send(format!("TUN writer q{qi} failed: {err}"));
                                        break 'writer;
                                    }
                                }
                            }
                        }
                    }
                    // OwnedFd closes on every thread exit path, including panic.
                    log::info!("TUN writer q{} for profile '{}' stopped", qi, name_w);
                });
            match handle {
                Ok(h) => queue_handles.push(h),
                Err(e) => {
                    spawn_err = Some(anyhow::anyhow!(
                        "profile '{name}': cannot spawn TUN writer q{qi}: {e}"
                    ));
                    break;
                }
            }
        }
    }

    // Hand the readers to the teardown guard, which from here on owns stopping them. Done
    // right after the loop so every path below — including a `?` out of the DNS bind — goes
    // through it.
    teardown.readers = Some(QueueThreads {
        stop: reader_stop,
        handles: queue_handles,
        wake_senders: in_txs.clone(),
        pool_stop: reader_pool_stop,
        #[cfg(target_os = "linux")]
        tids: reader_tids,
    });
    // Only NOW may a spawn failure propagate: the guard owns every thread that did start, so
    // the `?` below tears them down instead of orphaning them.
    if let Some(e) = spawn_err {
        return Err(e);
    }

    let _ = profile
        .cross_forward
        .set(direct_out_txs.iter().map(mpsc::Sender::downgrade).collect());

    start_profile_dns(&state, &profile, &pcfg, &ifname, teardown, service_set).await?;

    start_profile_dhcp(
        &profile,
        &pcfg,
        &ifname,
        profile_subnet,
        dhcp_journal,
        service_set,
    )
    .await?;

    // Listeners (#12): the primary bind + any extra `listen` specs, all sharing this ONE
    // profile (TUN / pool / identity / users). Each runs its own accept loop concurrently.
    let primary_transport: TransportProtocol = pcfg
        .bind
        .transport
        .parse()
        .unwrap_or(TransportProtocol::Tcp);
    let mut listeners: Vec<(String, TransportProtocol)> = vec![(
        crate::util::join_host_port(&pcfg.bind.address, pcfg.bind.port),
        primary_transport,
    )];
    for spec in &pcfg.bind.listen {
        match validate_listen_addr(spec) {
            // Every listener uses the profile's transport (variant A).
            Some(addr) => listeners.push((addr, primary_transport)),
            None => log::error!(
                "Profile '{}': ignoring malformed listen '{}' (want a bare `addr:port` on the profile's transport)",
                name,
                spec
            ),
        }
    }
    // Pre-auth admission gate, shared by every TCP listener of this profile. Until now
    // the accept loop spawned a task per connection with no ceiling: the per-IP rate
    // limiter throttles ONE source, but a spread-out flood (or many IPs under the limit)
    // could pile up unbounded pre-auth tasks, each holding sockets and handshake buffers.
    // The permit is released the moment the client authenticates (see handle_client), so
    // this caps concurrent HANDSHAKES, not concurrent sessions — established users are
    // never refused because others are still connecting. Mirrors the UDP worker's
    // `max_concurrent_udp_handshakes`, with a higher floor since TCP also carries the
    // REALITY decoy bridge. (S-01)
    let pre_auth_gate = {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Arc::new(tokio::sync::Semaphore::new(std::cmp::max(
            256,
            cores.saturating_mul(8),
        )))
    };
    let pre_auth_refused = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // SEPARATE budget for decoy bridges (Р4 / S-01 follow-up). A probe that fails the
    // REALITY check is proxied to the cover site and can legitimately stay open for up to
    // BRIDGE_MAX_LIFETIME. While those shared the pre-auth gate, a scan could fill every
    // slot with bridges and starve real handshakes — the resource bound turned into a
    // denial of service. Bridges now hand back the pre-auth permit and take one of these
    // instead, so the two never compete: probing can exhaust the decoy budget (after which
    // strangers are simply dropped, exactly as a firewalled host would) while legitimate
    // clients keep the whole handshake gate to themselves.
    let decoy_gate = Arc::new(tokio::sync::Semaphore::new(std::cmp::max(
        128,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .saturating_mul(4),
    )));
    let decoy_refused = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // A JoinSet, not a Vec of handles: these are awaited CONCURRENTLY below. See the join
    // loop for why awaiting them in order hid bind failures.
    let udp_workers = udp_listener_workers(nq);
    let udp_worker_count = if matches!(primary_transport, TransportProtocol::Udp) {
        listeners
            .len()
            .checked_mul(udp_workers)
            .ok_or_else(|| anyhow::anyhow!("profile '{}' has too many UDP workers", name))?
    } else {
        0
    };
    let mut udp_roaming_workers =
        udp_handler::build_udp_roaming_workers(&profile, udp_worker_count)?
            .into_iter()
            .map(Some)
            .collect::<Vec<_>>();
    #[cfg(feature = "experimental-peer-control")]
    profile
        .peer_observer
        .start(
            &profile,
            &state.config,
            &listeners,
            primary_transport,
            &tasks,
        )
        .await;
    let listener_count = listeners.len();
    let (listener_ready_tx, mut listener_ready_rx) =
        mpsc::channel::<Result<(), String>>(listener_count.max(1));
    for (listener_index, (bind_addr, transport)) in listeners.into_iter().enumerate() {
        // SO_REUSEPORT worker ids are profile-wide, not merely unique inside one bind.listen.
        // The CID registry uses this identity to return a migrated datagram to its immutable
        // codec owner even when it arrived on another listener or outer address family.
        let udp_worker_base = listener_index
            .checked_mul(udp_workers)
            .ok_or_else(|| anyhow::anyhow!("profile '{}' has too many UDP workers", name))?;
        let listener_roaming_workers = if matches!(transport, TransportProtocol::Udp) {
            let mut workers = Vec::with_capacity(udp_workers);
            for wid in 0..udp_workers {
                let worker_id = udp_worker_base
                    .checked_add(wid)
                    .ok_or_else(|| anyhow::anyhow!("profile '{}' UDP worker id overflow", name))?;
                let worker = udp_roaming_workers
                    .get_mut(worker_id)
                    .and_then(Option::take)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "profile '{}' missing UDP roaming worker {}",
                            name,
                            worker_id
                        )
                    })?;
                workers.push(worker);
            }
            workers
        } else {
            Vec::new()
        };
        let state = state.clone();
        let profile = profile.clone();
        let pre_auth_gate = pre_auth_gate.clone();
        let pre_auth_refused = pre_auth_refused.clone();
        let decoy_gate = decoy_gate.clone();
        let decoy_refused = decoy_refused.clone();
        let in_txs = in_txs.clone();
        let direct_out_txs = direct_out_txs.clone();
        let profile_policy = profile_policy.clone();
        let tun_write_pool = tun_write_pool.clone();
        let pcfg = pcfg.clone();
        let name = name.clone();
        let profile_tasks = tasks.clone();
        let listener_ready_tx = listener_ready_tx.clone();
        listener_set.spawn(async move {
            match transport {
                TransportProtocol::Tcp => {
                    let listener = match bind_tcp_listener(&bind_addr).await {
                        Ok(listener) => listener,
                        Err(error) => {
                            // Setup owns this error. Returning it again from the task
                            // would make shutdown report a false cleanup failure and bar retry.
                            let _ = listener_ready_tx.try_send(Err(error.to_string()));
                            return Ok(());
                        }
                    };
                    let _ = listener_ready_tx.try_send(Ok(()));
                    drop(listener_ready_tx);
                    log::info!("Profile '{}' listening on {} (TCP)", name, bind_addr);
                    let listener_endpoint = listener.local_addr().ok();
                    let width = if pcfg.obfuscation.multipath.enabled {
                        pcfg.obfuscation.multipath.max_streams.max(1) as usize
                    } else {
                        1
                    };
                    let writers = TunIngressWriters::ByFlow {
                        writers: in_txs.into(),
                        width,
                    };
                    loop {
                        let (stream, addr) = match listener.accept().await {
                            Ok(v) => v,
                            Err(e) => {
                                // Back off briefly so a persistent accept error (e.g. EMFILE on
                                // fd exhaustion) can't spin the loop at 100% CPU and flood the log.
                                log::error!(
                                    "Accept error on profile '{}': {} — backing off 100ms",
                                    name,
                                    e
                                );
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                continue;
                            }
                        };

                        {
                            if !profile.admit_new_connection(addr.ip()).await {
                                log::warn!(
                                    "Rate limit exceeded for {} on profile '{}'",
                                    addr.ip(),
                                    name
                                );
                                continue;
                            }
                        }

                        // Admission control BEFORE spawn: refuse the connection outright
                        // when the pre-auth gate is full instead of queueing another task
                        // that owns a socket. (S-01)
                        let pre_auth_permit = match pre_auth_gate.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                let n = pre_auth_refused
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                    + 1;
                                if n % 100 == 1 {
                                    log::warn!(
                                        "Profile '{}': pre-auth gate full — refusing {} (total refused: {})",
                                        name, addr, n
                                    );
                                }
                                drop(stream);
                                continue;
                            }
                        };

                        let context = connection_log::ConnectionLog::new(
                            "tcp", addr, listener_endpoint, stream.local_addr().ok(), 0,
                        );
                        log::info!("New TCP connection from {addr} on profile '{name}' {context}");
                        let state_clone = state.clone();
                        let profile_clone = profile.clone();
                        // Per-CONNECTION clones: the outer bindings are per-listener, and
                        // moving them into the spawn would consume them on the first
                        // iteration of the accept loop.
                        let decoy_gate_conn = decoy_gate.clone();
                        let decoy_refused_conn = decoy_refused.clone();
                        // Direct relays bypass TUN and keep their connection-local forwarder.
                        // Host-bound packets select a writer by inner flow after admission.
                        let tun_tx = {
                            use std::hash::{Hash, Hasher};
                            let mut h = std::collections::hash_map::DefaultHasher::new();
                            addr.hash(&mut h);
                            let queue = (h.finish() as usize) % direct_out_txs.len();
                            TunIngress {
                                writers: writers.clone(),
                                forwarder: direct_out_txs[queue].clone(),
                                pool: tun_write_pool.clone(),
                                profile_policy: profile_policy.clone(),
                                cross_source: Arc::downgrade(&profile),
                                external_ipv6_off,
                            }
                        };
                        let use_reality = pcfg.obfuscation.tls.reality_proxy.enabled;
                        let nodelay = pcfg.performance.tcp.nodelay;
                        let keepalive = pcfg.performance.tcp.keepalive_secs;
                        let sndbuf = pcfg.performance.tcp.send_buffer_size;
                        let rcvbuf = pcfg.performance.tcp.recv_buffer_size;
                        let obfs_key = if pcfg.obfuscation.mode == "obfs" {
                            Some(crate::protocol::obfs::derive_obfs_key(
                                &pcfg.obfuscation.obfs_key,
                            ))
                        } else {
                            None
                        };
                        let obfs_fronting = pcfg.obfuscation.fronting == "websocket";
                        let obfs_awg = crate::protocol::obfs::AwgParams {
                            enabled: pcfg.obfuscation.awg.enabled,
                            jc: pcfg.obfuscation.awg.jc,
                            jmin: pcfg.obfuscation.awg.jmin,
                            jmax: pcfg.obfuscation.awg.jmax,
                        };
                        let name_conn = profile_clone.name.clone();
                        #[cfg(target_os = "linux")]
                        let observation = tcp_slot::capture(&stream);
                        let connection = async move {
                            // Socket options on the raw TcpStream before any obfs wrapping.
                            let _ = stream.set_nodelay(nodelay);
                            if let Err(error) = set_tcp_keepalive(&stream, keepalive) {
                                log::warn!(
                                    "Profile '{}': failed to apply TCP keepalive to {}: {}",
                                    name_conn,
                                    addr,
                                    error
                                );
                            }
                            let _ = set_tcp_buffers(&stream, sndbuf, rcvbuf);
                            if use_reality {
                                if let Err(e) = reality::handle_connection(
                                    state_clone,
                                    profile_clone,
                                    stream,
                                    addr,
                                    tun_tx,
                                    Some(pre_auth_permit),
                                    reality::DecoyGate {
                                        sem: decoy_gate_conn,
                                        refused: decoy_refused_conn,
                                    },
                                )
                                .await
                                {
                                    log::debug!(
                                        "REALITY {addr} disconnected on profile '{name_conn}': {e} [{context}]"
                                    );
                                }
                            } else if let Some(key) = obfs_key {
                                match crate::protocol::obfs::ObfsStream::accept(
                                    stream,
                                    &key,
                                    obfs_fronting,
                                    obfs_awg,
                                )
                                .await
                                {
                                    Ok(s) => {
                                        if let Err(e) = handler::handle_client(
                                            state_clone,
                                            profile_clone,
                                            s,
                                            addr,
                                            tun_tx,
                                            Some(pre_auth_permit),
                                        )
                                        .await
                                        {
                                            log::debug!(
                                                "Client {addr} disconnected on profile '{name_conn}': {e} [{context}]"
                                            );
                                        }
                                    }
                                    Err(e) => log::debug!(
                                        "obfs accept failed for {addr} on profile '{name_conn}': {e} [{context}]"
                                    ),
                                }
                            } else {
                                if let Err(e) = handler::handle_client(
                                    state_clone,
                                    profile_clone,
                                    stream,
                                    addr,
                                    tun_tx,
                                    Some(pre_auth_permit),
                                )
                                .await
                                {
                                    log::debug!(
                                        "Client {addr} disconnected on profile '{name_conn}': {e} [{context}]"
                                    );
                                }
                            }
                        };
                        #[cfg(target_os = "linux")]
                        let connection = tcp_slot::SOCKET
                            .scope(std::cell::RefCell::new(observation), connection);
                        profile_tasks.spawn(connection_log::TCP_CONNECTION_LOG.scope(context, connection));
                    }
                }
                TransportProtocol::Udp => {
                    // N UDP workers, each on its own SO_REUSEPORT socket. The kernel
                    // flow-hashes datagrams across them (a client sticks to one worker), so
                    // UDP decrypt spreads across cores. Delivery to TUN is sharded by lease.
                    let workers = udp_workers;
                    // Bind the entire SO_REUSEPORT group before advertising readiness.
                    // A failure in a later worker must close every earlier socket.
                    let mut bound_sockets = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        match udp_handler::bind_reuseport(
                            &bind_addr,
                            &profile.config.performance.udp,
                            profile.udp_buffer_counters.clone(),
                            state.udp_buffer_budget,
                        ) {
                            Ok((socket, controller)) => bound_sockets.push((Arc::new(socket), controller)),
                            Err(error) => {
                                // Setup owns the bind error; partial sockets close here.
                                let _ = listener_ready_tx.try_send(Err(error.to_string()));
                                return Ok(());
                            }
                        }
                    }
                    let probes = match udp_handler::probe_sender(bound_sockets[0].0.clone()) {
                        Ok(sender) => sender,
                        Err(error) => {
                            let _ = listener_ready_tx.try_send(Err(error.to_string()));
                            return Ok(());
                        }
                    };
                    let data = bound_sockets[1].0.clone();
                    let mut worker_set = tokio::task::JoinSet::new();
                    let mut roaming_workers = listener_roaming_workers.into_iter();
                    let writers = TunIngressWriters::ByLease(in_txs.into());
                    for (wid, (socket, udp_buffer)) in bound_sockets.into_iter().enumerate() {
                        let socket = udp_handler::WorkerSockets {
                            data: if wid == 0 { data.clone() } else { socket.clone() },
                            receive: socket,
                            probes: probes.clone(),
                        };
                        let udp_state = state.clone();
                        let udp_profile = profile.clone();
                        let tun_tx_udp = TunIngress {
                            writers: writers.clone(),
                            forwarder: direct_out_txs[wid % direct_out_txs.len()].clone(),
                            pool: tun_write_pool.clone(),
                            profile_policy: profile_policy.clone(),
                            cross_source: Arc::downgrade(&profile),
                            external_ipv6_off,
                        };
                        let worker_tasks = profile_tasks.clone();
                        let worker_id = udp_worker_base.checked_add(wid).ok_or_else(|| {
                            anyhow::anyhow!("profile '{}' UDP worker id overflow", name)
                        })?;
                        let roaming_worker = roaming_workers.next().ok_or_else(|| {
                            anyhow::anyhow!("profile '{}' missing UDP roaming mailbox", name)
                        })?;
                        worker_set.spawn(async move {
                            udp_handler::run_udp_server(
                                udp_state,
                                udp_profile,
                                socket,
                                udp_buffer,
                                worker_id,
                                roaming_worker,
                                tun_tx_udp,
                                worker_tasks,
                            )
                            .await
                        });
                    }
                    let _ = listener_ready_tx.try_send(Ok(()));
                    drop(listener_ready_tx);
                    log::info!(
                        "Profile '{}' listening on {} (UDP, {} worker(s))",
                        name,
                        bind_addr,
                        workers
                    );
                    crate::profile_tasks::supervise_udp_workers(
                        &mut worker_set,
                        &profile_tasks,
                    )
                    .await
                }
            }
        });
    }
    drop(listener_ready_tx);
    for _ in 0..listener_count {
        match listener_ready_rx.recv().await {
            Some(Ok(())) => {}
            Some(Err(error)) => anyhow::bail!("profile '{name}': listener bind failed: {error}"),
            None => anyhow::bail!("profile '{name}': listener ended before reporting readiness"),
        }
    }
    profile
        .ready
        .store(true, std::sync::atomic::Ordering::Release);
    let _ = startup_ready.send(());
    // Await the listeners CONCURRENTLY.
    //
    // They used to be awaited IN ORDER, and an accept loop only returns when it breaks — so
    // the first listener's `await` never completed and every later listener's bind error sat
    // unread in its JoinHandle forever. A profile with `listen = 0.0.0.0:8443` whose extra
    // port was already taken came up looking perfectly healthy, logged nothing, and simply
    // did not answer on that port. `join_next` yields whichever task finishes FIRST, so the
    // failure surfaces the moment it happens, whichever listener it was.
    // (Audit 2026-07-30, #6.)
    // The FIRST listener to finish ends the profile — it does not wait for the rest.
    //
    // Waiting for all of them looked thorough and was the bug: an accept loop never returns on
    // its own, so a profile whose primary `:443` was taken while its extra `:8443` bound fine
    // sat here forever. The failure was logged and then nothing happened — `run_profile` never
    // returned, the teardown guard never ran, and the server went on counting the profile as
    // healthy while the endpoint every client was handed refused connections. "Some of the
    // addresses I published work" is not a serving profile; a client configured for the
    // primary has no way to discover it should use the other one.
    //
    // Failing here hands the situation to the layer that can act on it: the guard rolls the
    // profile back (TUN, NAT, registry) and the spawn site logs it per profile while the other
    // profiles keep serving. (Audit 2026-08-01, §5.)
    let why = tokio::select! {
        _ = wait_for_profile_shutdown(shutdown) => None,
        service = service_set.join_next(), if !service_set.is_empty() => Some(match service {
            Some(Ok(Err(error))) => format!("a critical profile service exited: {error}"),
            Some(Ok(Ok(()))) => "a critical profile service stopped unexpectedly".to_string(),
            Some(Err(error)) => format!("a critical profile service task panicked: {error}"),
            None => "all critical profile services disappeared".to_string(),
        }),
        fatal = tun_fatal_rx.recv() => Some(fatal
            .unwrap_or_else(|| "all TUN queue health senders disappeared".to_string())),
        joined = listener_set.join_next() => Some(match joined {
            Some(Ok(Err(e))) => format!("a listener exited: {e}"),
            Some(Ok(Ok(()))) => "a listener stopped unexpectedly".to_string(),
            Some(Err(e)) => format!("a listener task panicked: {e}"),
            // Nothing was ever spawned. The profile has a TUN, a pool and users, and accepts
            // nothing at all — reported rather than returned as success, which is what used to
            // happen when every bind failed.
            None => "no listeners were started at all".to_string(),
        }),
    };
    // The outer wrapper stops and joins listeners, services and their children on every
    // return path, including startup errors that never reach this select.
    let Some(why) = why else {
        return Ok(());
    };
    anyhow::bail!(
        "profile '{}': {} — the profile still publishes endpoints it can no longer serve",
        name,
        why
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn whole_record_keeps_one_loan_and_exposes_only_the_inner_packet() {
        let pool = BufferPool::new(1, 1500).unwrap();
        let mut loan = pool.try_acquire().unwrap();
        let start = crate::protocol::recordizer::WHOLE_HEADER_LEN;
        loan.as_vec_mut().resize(start, 0);
        loan.as_vec_mut().extend_from_slice(b"payload");
        let payload = loan[start..].as_ptr();
        let packet = ServerTunPacket::WholeRecord(loan);
        assert_eq!(&*packet, b"payload");
        assert_eq!(packet.as_ptr(), payload);
        assert!(pool.try_acquire().is_none());
        drop(packet);
        assert!(pool.try_acquire().is_some());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn setup_deadline_ends_before_healthy_serving() {
        let (_never_ready, missing) = tokio::sync::oneshot::channel();
        let error = await_profile_ready(
            "slow",
            tokio::time::Instant::now() + Duration::from_millis(20),
            missing,
            std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("setup exceeded"));

        let (ready, receiver) = tokio::sync::oneshot::channel();
        let result = await_profile_ready(
            "serving",
            tokio::time::Instant::now() + Duration::from_secs(1),
            receiver,
            async move {
                ready.send(()).unwrap();
                tokio::time::sleep(Duration::from_millis(1100)).await;
                Ok(())
            },
        )
        .await;
        assert!(
            result.is_ok(),
            "a ready profile must outlive the setup budget"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn setup_failure_precedes_deadline() {
        let (_ready, receiver) = tokio::sync::oneshot::channel();
        let error = await_profile_ready(
            "bad-bind",
            tokio::time::Instant::now() + Duration::from_secs(1),
            receiver,
            async { anyhow::bail!("fixture listener bind refused") },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("fixture listener bind refused"));
    }

    #[cfg(unix)]
    #[test]
    fn identity_generation_is_serialized_and_preserves_custom_parent_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("qeli-identity-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key_path = dir.join("custom.key");
        let profile = ProfileConfig {
            name: "identity-test".to_string(),
            identity_key: Some(key_path.to_string_lossy().into_owned()),
            ..ProfileConfig::default()
        };

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let profile = profile.clone();
                std::thread::spawn(move || load_or_generate_profile_key(&profile).unwrap())
            })
            .collect();
        let keys: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().private_bytes())
            .collect();
        assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(
            std::fs::read(&key_path).unwrap().as_slice(),
            keys[0].as_ref()
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "an existing custom parent must not be chmodded"
        );
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn restore_hooks_retain_startup_and_later_worker_generations() {
        let mut config = ServerConfig::default();
        let mut original = ProfileConfig {
            name: "first".into(),
            ..Default::default()
        };
        original.routing.post_down = "sh /etc/qeli/first.txt".into();
        config.profiles.push(original);
        let state = test_api_state(config, std::path::Path::new("/etc/qeli/server.ini"));
        let mut later = ServerConfig::default();
        let mut profile = ProfileConfig {
            name: "second".into(),
            ..Default::default()
        };
        profile.routing.post_up = "sh /etc/qeli/second.txt".into();
        later.profiles.push(profile);
        state.remember_restore_hooks(&later);
        state.remember_restore_hooks(&ServerConfig::default());
        state.remember_restore_hooks(&later);
        let hooks: HashSet<_> = state.retained_restore_hooks().into_iter().collect();
        assert_eq!(
            hooks,
            HashSet::from([
                "sh /etc/qeli/first.txt".to_string(),
                "sh /etc/qeli/second.txt".to_string()
            ])
        );
    }

    #[tokio::test]
    async fn post_down_requires_ready_generation_and_claims_its_environment_once() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-hooks-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let config_path = dir.join("server.conf");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config_path)
            .unwrap();
        let marker = dir.join("events");
        let mut config = ServerConfig::default();
        let mut ready = ProfileConfig::baseline();
        ready.name = "ready".into();
        ready.routing.post_down = format!(
            "printf '%s\\n' \"$QELI_WAN_IPV4\" >> '{}'",
            marker.display()
        );
        let mut disabled = ready.clone();
        disabled.name = "disabled".into();
        disabled.enabled = false;
        let mut early_failure = ready.clone();
        early_failure.name = "early".into();
        config.profiles = vec![ready.clone(), disabled, early_failure];
        std::fs::write(&config_path, config.to_ini_string()).unwrap();
        let (contents, trust) = crate::config_source::load(&config_path)
            .unwrap()
            .into_parts();
        trust.check().unwrap();
        let mut state = test_api_state(
            crate::config::parse_server_config(&contents).unwrap(),
            &config_path,
        );
        Arc::get_mut(&mut state).unwrap().config_command_trust = trust;
        // Removal/replacement after startup cannot suppress the authorized cleanup or
        // substitute another command for a generation that is already running.
        std::fs::remove_file(&config_path).unwrap();
        for profile in ["disabled", "early", "ready"] {
            run_post_down(&state, profile).await;
        }
        assert!(
            !marker.exists(),
            "a generation that never became ready must not run a hook"
        );
        state.profile_hook_env.lock().await.insert(
            "ready".into(),
            ProfileHookEnv::new(&ready, "actual-wan1".into(), String::new()),
        );
        tokio::join!(
            run_post_down(&state, "ready"),
            run_post_down(&state, "ready")
        );
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "actual-wan1\n");
        state.profile_hook_env.lock().await.insert(
            "ready".into(),
            ProfileHookEnv::new(&ready, "actual-wan2".into(), String::new()),
        );
        run_post_down(&state, "ready").await;
        run_post_down(&state, "ready").await;
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "actual-wan1\nactual-wan2\n"
        );
        assert!(state.profile_hook_env.lock().await.is_empty());
        drop(state);
        std::fs::remove_file(&marker).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn post_down_cannot_gain_trust_after_config_permissions_are_fixed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-untrusted-hooks-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let config_path = dir.join("server.conf");
        let marker = dir.join("events");
        let mut config = ServerConfig::default();
        let mut profile = ProfileConfig::baseline();
        profile.name = "untrusted".into();
        profile.routing.post_down = format!("printf executed >> '{}'", marker.display());
        config.profiles = vec![profile.clone()];
        std::fs::write(&config_path, config.to_ini_string()).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (contents, trust) = crate::config_source::load(&config_path)
            .unwrap()
            .into_parts();
        assert!(trust.check().is_err());
        let mut state = test_api_state(
            crate::config::parse_server_config(&contents).unwrap(),
            &config_path,
        );
        Arc::get_mut(&mut state).unwrap().config_command_trust = trust;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A fresh read would now permit commands. This running generation must retain
        // the denial attached to its original bytes, including after profile retry.
        crate::config_source::load(&config_path)
            .unwrap()
            .into_parts()
            .1
            .check()
            .unwrap();
        for _ in 0..2 {
            state.profile_hook_env.lock().await.insert(
                profile.name.clone(),
                ProfileHookEnv::new(&profile, "wan".into(), String::new()),
            );
            run_post_down(&state, &profile.name).await;
            assert!(state.profile_hook_env.lock().await.is_empty());
            assert!(
                !marker.exists(),
                "chmod must not authorize already-loaded bytes"
            );
        }
        drop(state);
        std::fs::remove_file(config_path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn lifecycle_hook_env_exports_both_families_and_legacy_primary() {
        let mut profile = ProfileConfig::baseline();
        profile.name = "dual".into();
        profile.tun.name = "vpn42".into();
        profile.tun.ip_mode = crate::config::server::IpMode::Dual;
        profile.pool.cidr = "10.42.0.0/24".into();
        profile.pool.ipv6.cidr = "fd42::/64".into();
        profile.bind.port = 8443;
        let env = ProfileHookEnv::new(&profile, "wan4".into(), "wan6".into());
        assert_eq!(env.pool, "10.42.0.0/24");
        assert_eq!(env.pool_ipv4, "10.42.0.0/24");
        assert_eq!(env.pool_ipv6, "fd42::/64");
        assert_eq!(env.wan, "wan4");
        assert_eq!(env.wan_ipv4, "wan4");
        assert_eq!(env.wan_ipv6, "wan6");
        assert_eq!(env.bind_port, "8443");

        profile.tun.ip_mode = crate::config::server::IpMode::Ipv6;
        let env = ProfileHookEnv::new(&profile, String::new(), "wan6".into());
        assert_eq!(env.pool, "fd42::/64");
        assert_eq!(env.wan, "wan6");
        assert!(env.pool_ipv4.is_empty());
    }

    #[test]
    fn one_tcp_tun_queue_never_hashes_packets() {
        let (first, _rx) = mpsc::channel(1);
        let writers = TunIngressWriters::ByFlow {
            writers: vec![first.clone()].into(),
            width: 4,
        };
        let writer = writers.for_packet("10.9.0.2".parse().unwrap(), || unreachable!());
        assert!(writer.same_channel(&first));
    }

    #[test]
    fn bonded_tun_slots_are_stable_and_disjoint_when_possible() {
        for queues in 1..=16 {
            for width in 1..=16 {
                let mut used = vec![false; queues];
                for hash in (0..256_u64).chain([u64::MAX - 1, u64::MAX]) {
                    let queue = TunIngressWriters::flow_queue(hash, queues, width);
                    let slot = (hash % width as u64) as usize;
                    if width <= queues {
                        assert_eq!(queue % width, slot);
                    } else {
                        assert_eq!(queue, slot % queues);
                    }
                    used[queue] = true;
                }
                assert!(used.into_iter().all(|v| v));
            }
        }
    }

    #[test]
    fn tcp_tun_affinity_uses_inner_ports_and_ignores_payload() {
        let (first, _rx1) = mpsc::channel(1);
        let (second, _rx2) = mpsc::channel(1);
        let writers = TunIngressWriters::ByFlow {
            writers: vec![first.clone(), second.clone()].into(),
            width: 1,
        };
        for ipv6 in [false, true] {
            let mut pkt = if ipv6 {
                let mut p = vec![0; 64];
                p[0] = 0x60;
                p[5] = 24;
                p[6] = 6;
                p[23] = 2;
                p[39] = 1;
                p
            } else {
                let mut p = vec![0; 44];
                p[0] = 0x45;
                p[3] = 44;
                p[9] = 6;
                p[15] = 2;
                p[19] = 1;
                p
            };
            let off = if ipv6 { 40 } else { 20 };
            pkt[off + 2..off + 4].copy_from_slice(&5201_u16.to_be_bytes());
            pkt[off + 12] = 0x50;
            let mut seen = [false; 2];
            for port in 50000_u16..50064 {
                pkt[off..off + 2].copy_from_slice(&port.to_be_bytes());
                let meta = crate::protocol::ip::parse_ip_packet(&pkt).unwrap();
                let hash = crate::protocol::flow_hash(&pkt);
                let pick = |p: &[u8]| {
                    writers.for_packet(meta.source, || crate::protocol::flow_hash_parsed(p, &meta))
                };
                let writer = pick(&pkt);
                let index = (hash % 2) as usize;
                seen[index] = true;
                assert!(writer.same_channel(if index == 0 { &first } else { &second }));
                pkt[off + 20] ^= 0xff;
                assert!(writer.same_channel(pick(&pkt)));
            }
            assert!(seen[0] && seen[1]);
        }
    }

    #[test]
    fn udp_tun_writers_distribute_primary_leases_without_moving_a_lease() {
        let (first, _) = mpsc::channel(1);
        let (second, _) = mpsc::channel(1);
        let writers = TunIngressWriters::ByLease(vec![first.clone(), second.clone()].into());

        let first_lease = "10.9.0.2".parse().unwrap();
        let second_lease = "10.9.0.3".parse().unwrap();
        assert!(writers
            .for_packet(first_lease, || unreachable!())
            .same_channel(&first));
        assert!(writers
            .for_packet(second_lease, || unreachable!())
            .same_channel(&second));
        assert!(writers
            .for_packet(first_lease, || unreachable!())
            .same_channel(&first));
        assert!(writers
            .for_packet("fd00::3".parse().unwrap(), || unreachable!())
            .same_channel(&second));
    }

    #[test]
    fn tun_read_pool_has_a_fixed_budget_and_at_least_one_buffer_per_queue() {
        assert_eq!(server_tun_read_buffer_count(4, 65_536), 512);
        assert_eq!(server_tun_read_buffer_count(256, 1_048_576), 256);
        assert_eq!(
            server_tun_read_buffer_count(0, SERVER_TUN_READ_POOL_BYTES * 2),
            1
        );
    }

    /// Minimal single-profile config with valid flat `perf.connection.*` keys, so
    /// `validate_profiles` reaches the wire-mode/transport check.
    fn cfg_with(mode: &str, transport: &str) -> ServerConfig {
        let ini = format!(
            "[profile:p]\n\
             bind.address = 0.0.0.0\n\
             bind.port = 4443\n\
             bind.transport = {transport}\n\
             tun.name = vpn0\n\
             tun.address = 10.1.0.1\n\
             tun.mtu = 1400\n\
             pool.cidr = 10.1.0.0/24\n\
             pool.exclude = 10.1.0.1\n\
             obf.mode = {mode}\n\
             perf.connection.max_clients = 8\n\
             perf.connection.handshake_timeout_secs = 10\n"
        );
        crate::config::parse_server_config(&ini).expect("fixture INI must parse")
    }

    #[test]
    fn pending_rename_acl_does_not_revoke_running_sessions_or_borrow_other_names() {
        let current =
            crate::config::parse_server_config("[profile:office]\n[profile:backup]\n").unwrap();
        let mut pending = current.clone();
        pending.profiles[0].name = "new-office".into();
        pending.profiles[0].previous_names = vec!["office".into(), "backup".into()];
        pending.profiles[0].identity_key = Some(profile_identity_path(&current.profiles[0]));
        let active = ServerConfig {
            profiles: worker_auth_profiles(&current, &pending),
            ..current
        };
        let mut db = UsersDb {
            users: vec![crate::config::users::UserEntry {
                profiles: vec!["new-office".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        project_user_profile_names(&active, &mut db);
        assert_eq!(db.users[0].profiles, ["office"]);
        assert!(!active.profiles[0]
            .previous_names
            .iter()
            .any(|name| name == "backup"));
        assert!(pending.validate_profile_aliases().is_err());
    }

    #[test]
    fn inter_profile_mtu_uses_the_recipient_tun_ceiling_without_a_report() {
        assert_eq!(inter_profile_mtu(None, 1280), Some(1280));
        assert_eq!(inter_profile_mtu(Some(1280), 1400), Some(1280));
        assert_eq!(inter_profile_mtu(Some(1400), 1280), Some(1280));
        assert_eq!(inter_profile_mtu(None, 0), None);
    }

    #[test]
    fn external_dns_bind_error_does_not_offer_an_unavailable_redirect() {
        for transport in ["TCP", "UDP"] {
            let error =
                profile_dns_bind_error("office", transport, "fd42::1", 53, false, "address in use")
                    .to_string();
            assert!(error.contains(&format!("{transport} DNS listener on [fd42::1]:53")));
            assert!(error.contains("address in use"));
            assert!(error.contains("Free port 53 or disable"));
            assert!(!error.contains("different dns.port"));
        }
        let managed =
            profile_dns_bind_error("office", "TCP", "10.0.0.1", 5300, true, "address in use")
                .to_string();
        assert!(managed.contains("10.0.0.1:5300"));
        assert!(managed.contains("different dns.port"));
        let manual =
            profile_dns_bind_error("office", "TCP", "fd42::1", 5353, false, "address in use")
                .to_string();
        assert!(manual.contains("Free port 5353"));
        assert!(manual.contains("redirect from port 53 to 5353"));
        assert!(!manual.contains("Free port 53 or"));
    }

    #[test]
    fn external_firewall_accepts_saved_nat_and_forwarding_but_not_implicit_firewall_work() {
        use crate::config::server::{FirewallMode, IpMode};
        let mut config = cfg_with("fake-tls", "tcp");
        config.firewall = FirewallMode::External;
        {
            let profile = &mut config.profiles[0];
            profile.routing.nat.enabled = true;
            profile.routing.forward_private = true;
            profile.routing.client_to_client = true;
        }
        validate_profiles(&config).unwrap();
        let routing = &config.profiles[0].routing;
        assert!(routing.nat.enabled && routing.forward_private && routing.client_to_client);

        let mut hooks = config.clone();
        hooks.profiles[0].routing.post_up = "fixture".into();
        assert!(validate_profiles(&hooks)
            .unwrap_err()
            .to_string()
            .contains("post_up"));
        let mut v6 = config.clone();
        v6.profiles[0].tun.ipv6_address = Some("fd43:69:21::1".into());
        v6.profiles[0].pool.ipv6.cidr = "fd43:69:21::/64".into();
        v6.profiles[0].routing.ipv6.mode = crate::config::server::Ipv6RoutingMode::Nat66;
        for mode in [IpMode::Dual, IpMode::Ipv6] {
            v6.profiles[0].tun.ip_mode = mode;
            validate_profiles(&v6).unwrap();
            assert!(
                v6.profiles[0].routing.nat.enabled,
                "stored NAT44 stays intact"
            );
        }
        let mut tap = config.clone();
        tap.profiles[0].tun.device_type = "tap".into();
        assert!(validate_profiles(&tap)
            .unwrap_err()
            .to_string()
            .contains("device_type = tun"));
        config.profiles[0].dns.enabled = true;
        config.profiles[0].dns.port = 5353;
        assert!(validate_profiles(&config)
            .unwrap_err()
            .to_string()
            .contains("dns.port = 53"));
    }

    /// The same fixture with the address fields under test made settable.
    fn cfg_addr(tun_address: &str, pool_cidr: &str) -> ServerConfig {
        let ini = format!(
            "[profile:p]\n\
             bind.address = 0.0.0.0\n\
             bind.port = 4443\n\
             bind.transport = tcp\n\
             tun.name = vpn0\n\
             tun.address = {tun_address}\n\
             tun.mtu = 1400\n\
             pool.cidr = {pool_cidr}\n\
             obf.mode = fake-tls\n\
             perf.connection.max_clients = 8\n\
             perf.connection.handshake_timeout_secs = 10\n"
        );
        crate::config::parse_server_config(&ini).expect("fixture INI must parse")
    }

    #[test]
    fn validate_profiles_rejects_an_active_recordizer_that_cannot_carry_the_mtu() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let recordizer = &mut cfg.profiles[0].obfuscation.recordizer;
        recordizer.policy = "prefer".into();
        recordizer.fragment.enabled = false;
        recordizer.record.max_payload_bytes = 1200;
        let err = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(err.contains("profile 'p': tunnel MTU 1400"), "{err}");

        let recordizer = &mut cfg.profiles[0].obfuscation.recordizer;
        recordizer.fragment.enabled = true;
        recordizer.fragment.max_reassembly_bytes = 1024;
        let err = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(err.contains("max_reassembly_bytes"), "{err}");

        cfg.profiles[0].obfuscation.recordizer.policy = "off".into();
        validate_profiles(&cfg).unwrap();
    }

    #[test]
    fn bad_address_fields_are_rejected_before_the_worker_starts() {
        // These are plain `String`s in the schema, so they parsed happily and only blew
        // up when the worker tried to START the profile: `check-config` reported OK with
        // rc=0, the panel accepted the save, and the server then crash-looped on every
        // respawn. Guard the whole class, not just the reported field.
        for (label, cfg) in [
            ("CIDR prefix >32", cfg_addr("10.1.0.1", "10.9.0.0/33")),
            ("not a CIDR at all", cfg_addr("10.1.0.1", "not-a-cidr")),
            (
                "octet >255 in tun.address",
                cfg_addr("300.1.1.1", "10.1.0.0/24"),
            ),
            (
                "tun.address outside pool.cidr",
                cfg_addr("10.2.0.1", "10.1.0.0/24"),
            ),
        ] {
            assert!(
                validate_profiles(&cfg).is_err(),
                "{label}: must be rejected by validation, not by a crash-looping worker"
            );
        }
    }

    #[test]
    fn valid_address_fields_still_pass() {
        // The guard above must not start rejecting ordinary configs.
        assert!(validate_profiles(&cfg_addr("10.1.0.1", "10.1.0.0/24")).is_ok());
        assert!(validate_profiles(&cfg_addr("10.1.0.1", "10.1.0.0/16")).is_ok());
    }

    #[test]
    fn roaming_resource_bounds_are_validated() {
        use crate::config::server::{
            ROAMING_MAX_GRACE_SECS, ROAMING_MAX_ORPHANED, ROAMING_MAX_ORPHAN_BYTES,
            ROAMING_MIN_GRACE_SECS, ROAMING_MIN_ORPHANED, ROAMING_MIN_ORPHAN_BYTES,
        };

        let baseline = cfg_with("fake-tls", "tcp");
        assert!(!baseline.profiles[0].roaming.enabled);
        validate_profiles(&baseline).expect("documented roaming defaults must validate");

        let mut enabled = baseline.clone();
        enabled.profiles[0].roaming.enabled = true;
        if cfg!(feature = "experimental-roaming") {
            validate_profiles(&enabled).expect("a feature build must accept explicit opt-in");
        } else {
            let error = validate_profiles(&enabled).unwrap_err().to_string();
            assert!(
                error.contains("requires a binary built with experimental-roaming"),
                "{error}"
            );
        }

        for (key, config) in [
            ("roaming.grace_secs", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.grace_secs = ROAMING_MIN_GRACE_SECS - 1;
                config
            }),
            ("roaming.grace_secs", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.grace_secs = ROAMING_MAX_GRACE_SECS + 1;
                config
            }),
            ("roaming.max_orphaned", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.max_orphaned = ROAMING_MIN_ORPHANED - 1;
                config
            }),
            ("roaming.max_orphaned", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.max_orphaned = ROAMING_MAX_ORPHANED + 1;
                config
            }),
            ("roaming.max_orphan_bytes", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.max_orphan_bytes = ROAMING_MIN_ORPHAN_BYTES - 1;
                config
            }),
            ("roaming.max_orphan_bytes", {
                let mut config = baseline.clone();
                config.profiles[0].roaming.max_orphan_bytes = ROAMING_MAX_ORPHAN_BYTES + 1;
                config
            }),
        ] {
            let error = validate_profiles(&config).unwrap_err().to_string();
            assert!(error.contains(key), "{key}: {error}");
        }
    }

    #[test]
    fn overlapping_profile_pools_are_rejected_without_host_discovery() {
        fn profile(
            name: &str,
            port: u16,
            tun: &str,
            mode: &str,
            address: &str,
            pool: &str,
        ) -> String {
            if mode == "ipv4" {
                format!(
                    "[profile:{name}]\n\
                     bind.address = 0.0.0.0\n\
                     bind.port = {port}\n\
                     bind.transport = tcp\n\
                     tun.name = {tun}\n\
                     tun.address = {address}\n\
                     tun.mtu = 1400\n\
                     pool.cidr = {pool}\n\
                     obf.mode = fake-tls\n"
                )
            } else {
                format!(
                    "[profile:{name}]\n\
                     bind.address = 0.0.0.0\n\
                     bind.port = {port}\n\
                     bind.transport = tcp\n\
                     tun.name = {tun}\n\
                     tun.ip_mode = ipv6\n\
                     tun.ipv6_address = {address}\n\
                     tun.mtu = 1400\n\
                     pool.ipv6.cidr = {pool}\n\
                     obf.mode = fake-tls\n"
                )
            }
        }

        let ipv4 = crate::config::parse_server_config(
            &(profile("a", 4401, "vpn0", "ipv4", "10.20.0.1", "10.20.0.0/24")
                + &profile("b", 4402, "vpn1", "ipv4", "10.20.0.129", "10.20.0.128/25")),
        )
        .unwrap();
        let error = validate_profiles(&ipv4).unwrap_err().to_string();
        assert!(error.contains("overlapping IPv4 pools"), "{error}");
        assert!(error.contains("'a'") && error.contains("'b'"), "{error}");

        let ipv6 = crate::config::parse_server_config(
            &(profile(
                "v6a",
                6401,
                "vpn6a",
                "ipv6",
                "fd71:e1:20::1",
                "fd71:e1:20::/64",
            ) + &profile(
                "v6b",
                6402,
                "vpn6b",
                "ipv6",
                "fd71:e1:20::8000:0:0:1",
                "fd71:e1:20:0:8000::/65",
            )),
        )
        .unwrap();
        let error = validate_profiles(&ipv6).unwrap_err().to_string();
        assert!(error.contains("overlapping IPv6 pools"), "{error}");
        assert!(
            error.contains("'v6a'") && error.contains("'v6b'"),
            "{error}"
        );
    }

    /// The PRIMARY bind, which the extra-listener checks never covered (§5).
    ///
    /// Built as a WHOLE config rather than appended to the shared fixture: the INI parser takes
    /// the FIRST value of a duplicate key, so appending `bind.port = 0` to a fixture that
    /// already sets 4443 changes nothing — which is how the first version of this test passed
    /// against a check that had not run at all. (Audit 2026-08-01, §5.)
    #[test]
    fn primary_bind_and_endpoint_collisions_are_rejected() {
        fn cfg(text: &str) -> ServerConfig {
            crate::config::parse_server_config(text).expect("fixture INI must parse")
        }
        fn profile(name: &str, addr: &str, port: &str, transport: &str) -> String {
            let net = if name == "a" { 1 } else { 2 };
            format!(
                "[profile:{name}]
bind.address = {addr}
bind.port = {port}
                 bind.transport = {transport}
tun.name = vpn{name}
tun.address = 10.{net}.0.1
tun.mtu = 1400
pool.cidr = 10.{net}.0.0/24
                 obf.mode = fake-tls
"
            )
        }

        // The control: without a passing case, a check that rejected everything would look
        // exactly like one that works.
        validate_profiles(&cfg(&profile("a", "0.0.0.0", "4443", "tcp")))
            .expect("a sane profile must validate");

        for (label, text) in [
            ("bind.port = 0", profile("a", "0.0.0.0", "0", "tcp")),
            (
                "udp bind.address is a hostname",
                profile("a", "vpn.example.com", "4443", "udp"),
            ),
            (
                "two profiles on one endpoint",
                profile("a", "0.0.0.0", "4443", "udp") + &profile("b", "0.0.0.0", "4443", "udp"),
            ),
        ] {
            assert!(
                validate_profiles(&cfg(&text)).is_err(),
                "{label}: must be rejected at load"
            );
        }

        // Same port on DIFFERENT transports is a legitimate pairing and must still pass.
        let mixed =
            profile("a", "0.0.0.0", "4443", "tcp") + &profile("b", "0.0.0.0", "4443", "udp");
        validate_profiles(&cfg(&mixed)).expect("tcp and udp may share a port");
    }

    /// Endpoint collisions involving the EXTRA `listen` specs, and wildcard overlap.
    ///
    /// Only the primary endpoint used to be entered into the collision map; extra `listen`
    /// entries were checked for shape and then discarded, so `primary <-> extra`,
    /// `extra <-> extra` and a profile colliding with ITSELF all validated cleanly and then
    /// bound twice — on UDP with SO_REUSEPORT both binds SUCCEED and the kernel splits clients
    /// between profiles with different keys and pools. (Audit 2026-08-01, §2.)
    #[test]
    fn extra_listeners_and_wildcards_collide_too() {
        fn cfg(text: &str) -> ServerConfig {
            crate::config::parse_server_config(text).expect("fixture INI must parse")
        }
        fn profile(name: &str, addr: &str, port: &str, tun: u8, listen: &[&str]) -> String {
            let extra: String = listen.iter().map(|l| format!("listen = {l}\n")).collect();
            format!(
                "[profile:{name}]\n\
                 bind.address = {addr}\n\
                 bind.port = {port}\n\
                 bind.transport = udp\n\
                 {extra}\
                 tun.name = vpn{tun}\n\
                 tun.address = 10.{tun}.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.{tun}.0.0/24\n\
                 obf.mode = fake-tls\n"
            )
        }

        // Controls first: extra listeners on free ports are the normal case, and two profiles
        // on genuinely different concrete addresses do not overlap.
        validate_profiles(&cfg(&profile(
            "a",
            "10.0.0.1",
            "4443",
            0,
            &["10.0.0.1:8443", "10.0.0.1:9443"],
        )))
        .expect("extra listeners on free ports must validate");
        validate_profiles(&cfg(
            &(profile("a", "10.0.0.1", "4443", 0, &[]) + &profile("b", "10.0.0.2", "4443", 1, &[]))
        ))
        .expect("different concrete addresses on one port must validate");
        validate_profiles(&cfg(&profile(
            "dual-outer",
            "0.0.0.0",
            "4443",
            2,
            &["[::]:4443"],
        )))
        .expect("separate IPv4 + V6ONLY IPv6 wildcards on one port must validate");

        for (label, text) in [
            (
                "a profile whose listen repeats its own primary",
                profile("a", "10.0.0.1", "4443", 0, &["10.0.0.1:4443"]),
            ),
            (
                "two listen entries on one endpoint",
                profile(
                    "a",
                    "10.0.0.1",
                    "4443",
                    0,
                    &["10.0.0.1:8443", "10.0.0.1:8443"],
                ),
            ),
            (
                "one profile's listen over another's primary",
                profile("a", "10.0.0.1", "4443", 0, &[])
                    + &profile("b", "10.0.0.2", "9443", 1, &["10.0.0.1:4443"]),
            ),
            (
                "wildcard over a concrete address",
                profile("a", "10.0.0.1", "4443", 0, &[]) + &profile("b", "0.0.0.0", "4443", 1, &[]),
            ),
            (
                "concrete address under an existing wildcard",
                profile("a", "0.0.0.0", "4443", 0, &[]) + &profile("b", "10.0.0.1", "4443", 1, &[]),
            ),
        ] {
            let err = validate_profiles(&cfg(&text))
                .expect_err(&format!("{label}: must be rejected at load"));
            assert!(
                err.to_string().contains("both bind port"),
                "{label}: rejected for the wrong reason: {err}"
            );
        }
    }

    /// The panel and the per-profile services bind too, and none of them used to be checked.
    ///
    /// The panel is the nastiest of the three: it is not a profile and it starts EARLIER (the
    /// supervisor spawns it before the worker), so it wins the port and the worker crash-loops
    /// against a port held by the same server — from outside, the panel looks healthy and the
    /// VPN "just doesn't work". DHCP is the likeliest: its default is `0.0.0.0:67`, so two
    /// profiles with DHCP on collide unless the operator changed it, and the loser failed
    /// inside a detached task with one log line. (Audit 2026-08-01, §4.)
    #[test]
    fn the_panel_and_profile_services_are_in_the_conflict_map() {
        fn cfg(text: &str) -> ServerConfig {
            crate::config::parse_server_config(text).expect("fixture INI must parse")
        }
        fn profile(name: &str, port: &str, tun: u8, extra: &str) -> String {
            format!(
                "[profile:{name}]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = {port}\n\
                 bind.transport = tcp\n\
                 tun.name = vpn{tun}\n\
                 tun.address = 10.{tun}.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.{tun}.0.0/24\n\
                 obf.mode = fake-tls\n\
                 {extra}"
            )
        }
        let web =
            |port: &str| format!("[web]\nenabled = true\ninsecure_no_auth = true\nport = {port}\n");

        // Control: a panel on its own port, and per-profile services on distinct addresses.
        validate_profiles(&cfg(&(web("8443")
            + &profile(
                "a",
                "4443",
                0,
                "dns.enabled = true\ndns.listen = 10.0.0.1\n",
            )
            + &profile(
                "b",
                "5443",
                1,
                "dns.enabled = true\ndns.listen = 10.1.0.1\n",
            ))))
        .expect("distinct ports and resolver addresses must validate");

        // IPv6-only binds only dns.listen_ipv6. Its legacy/default dns.listen value is an
        // inactive shadow and must neither be parsed nor reserve an imaginary IPv4 socket.
        validate_profiles(&cfg(&(profile(
            "v6a",
            "6443",
            2,
            "tun.ip_mode = ipv6\n\
                 tun.ipv6_address = fd71:e1:2::1\n\
                 pool.ipv6.cidr = fd71:e1:2::/64\n\
                 dns.enabled = true\n\
                 dns.listen = not-an-ipv4-address\n\
                 dns.listen_ipv6 = fd71:e1:2::1\n",
        ) + &profile(
            "v6b",
            "7443",
            3,
            "tun.ip_mode = ipv6\n\
                 tun.ipv6_address = fd71:e1:3::1\n\
                 pool.ipv6.cidr = fd71:e1:3::/64\n\
                 dns.enabled = true\n\
                 dns.listen = not-an-ipv4-address\n\
                 dns.listen_ipv6 = fd71:e1:3::1\n",
        ))))
        .expect("IPv6-only resolvers must ignore the inactive IPv4 listen field");

        for (label, text) in [
            (
                "the panel over a profile's bind port",
                web("4443") + &profile("a", "4443", 0, ""),
            ),
            (
                "resolver over a profile's transport bind",
                profile("a", "53", 0, "dns.enabled = true\ndns.listen = 10.0.0.1\n"),
            ),
            // NB: "two DHCP servers on the 0.0.0.0:67 default" used to live here. It cannot
            // happen any more: `dhcp.listen` defaults to EMPTY, which resolves to the
            // PROFILE'S OWN tun address, so two default-configured profiles bind two
            // different addresses instead of colliding on the wildcard. The old default
            // published an unauthenticated DHCP server on every interface, which was the
            // real problem — the collision was only how it surfaced. The case below (an
            // EXPLICIT shared address) still exercises the conflict map.
            // (Audit 2026-08-04.)
            (
                // The runtime appends `:67` to a bare address, so reading the raw string let
                // this exact collision through whenever the port was omitted.
                "two DHCP servers on one address written WITHOUT a port",
                profile(
                    "a",
                    "4443",
                    0,
                    "dhcp.enabled = true\ndhcp.listen = 10.9.0.1\n",
                ) + &profile(
                    "b",
                    "5443",
                    1,
                    "dhcp.enabled = true\ndhcp.listen = 10.9.0.1\n",
                ),
            ),
        ] {
            let err = validate_profiles(&cfg(&text))
                .expect_err(&format!("{label}: must be rejected at load"));
            assert!(
                err.to_string().contains("both bind port"),
                "{label}: rejected for the wrong reason: {err}"
            );
        }
    }

    #[test]
    fn dhcp_direct_dns_limit_is_checked_before_worker_start() {
        let mut config = crate::config::parse_server_config(
            "[web]\nenabled = false\n[profile:dhcp]\nbind.port = 26443\ntun.address = 10.9.0.1\npool.cidr = 10.9.0.0/24\ndhcp.enabled = true\ndns.enabled = false\n",
        ).unwrap();
        config.profiles[0].dns.push_servers =
            (1..=63).map(|suffix| format!("10.9.0.{suffix}")).collect();
        validate_profiles(&config).unwrap();
        config.profiles[0].dns.push_servers.push("10.9.0.64".into());
        assert!(validate_profiles(&config)
            .unwrap_err()
            .to_string()
            .contains("at most 63"));
        config.profiles[0].dns.enabled = true;
        // The local DNS proxy advertises only the gateway, independent of push count.
        validate_profiles(&config).unwrap();
        config.profiles[0].dns.enabled = false;
        config.profiles[0].dhcp.enabled = false;
        validate_profiles(&config).unwrap();
    }

    #[test]
    fn dhcp_listen_is_validated_before_worker_start() {
        let mut profile = crate::config::server::ProfileConfig {
            name: "dhcp".into(),
            tun: crate::config::server::TunConfig {
                address: "10.9.0.1".into(),
                ..Default::default()
            },
            ..Default::default()
        };

        profile.dhcp.listen.clear();
        assert_eq!(dhcp_bind_spec(&profile).unwrap(), "10.9.0.1:67");
        profile.dhcp.listen = "10.9.0.2:1067".into();
        assert_eq!(dhcp_bind_spec(&profile).unwrap(), "10.9.0.2:1067");

        for value in [
            "not-an-address",
            "[::1]:67",
            "10.9.0.1:0",
            "0.0.0.0:67",
            "224.0.0.1:67",
            "255.255.255.255:67",
        ] {
            profile.dhcp.listen = value.into();
            let error = dhcp_bind_spec(&profile)
                .expect_err("invalid DHCP bind must fail check-config")
                .to_string();
            assert!(error.contains("dhcp.listen"), "{value}: {error}");
        }
    }
    /// A device name the kernel would truncate, or one two profiles share.
    ///
    /// TUNSETIFF copies at most 15 bytes, so a longer name created a device under a DIFFERENT
    /// name than every following `ip ... dev <name>` used. It can also attach another queue
    /// to an existing multi-queue device, so two profiles sharing a name can split traffic
    /// between unrelated generations. (Audit 2026-08-01, §4.)
    #[test]
    fn tun_names_that_truncate_or_collide_are_rejected() {
        fn cfg(text: &str) -> ServerConfig {
            crate::config::parse_server_config(text).expect("fixture INI must parse")
        }
        fn profile(name: &str, tun: &str, port: &str, net: u8) -> String {
            format!(
                "[profile:{name}]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = {port}\n\
                 bind.transport = tcp\n\
                 tun.name = {tun}\n\
                 tun.address = 10.{net}.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.{net}.0.0/24\n\
                 obf.mode = fake-tls\n"
            )
        }

        // Exactly at the limit must pass — an off-by-one here would reject a legal name.
        validate_profiles(&cfg(&profile("a", "abcdefghijklmno", "4443", 0)))
            .expect("a 15-byte name is legal");

        // A NON-ASCII overlong name must be REJECTED, not panic. The error message quotes the
        // part the kernel would keep, and slicing that by byte index lands inside a multi-byte
        // code point — eight Cyrillic letters is sixteen bytes. This validator runs inside
        // `PUT /api/config`, so the panic would have been in the panel's request handler.
        // (Audit 2026-08-01, §P2.)
        let cyrillic = "интерфейс"; // 9 chars, 18 bytes
        assert!(cyrillic.len() > MAX_IFNAME_LEN && cyrillic.chars().count() <= MAX_IFNAME_LEN);
        let err = validate_profiles(&cfg(&profile("a", cyrillic, "4443", 0)))
            .expect_err("an 18-byte name must be rejected");
        assert!(err.to_string().contains("tun.name"), "wrong reason: {err}");

        for (label, text) in [
            ("16 bytes", profile("a", "abcdefghijklmnop", "4443", 0)),
            ("empty", profile("a", "", "4443", 0)),
            ("contains a space", profile("a", "vpn 0", "4443", 0)),
            (
                "two profiles share a device",
                profile("a", "vpn0", "4443", 0) + &profile("b", "vpn0", "5443", 1),
            ),
        ] {
            let err = validate_profiles(&cfg(&text))
                .expect_err(&format!("{label}: must be rejected at load"));
            assert!(
                err.to_string().contains("tun.name"),
                "{label}: rejected for the wrong reason: {err}"
            );
        }
    }

    /// The TUN read buffer had no bounds outside the panel's HTML input, and 0 is not a slow
    /// data plane — `read()` into an empty buffer returns Ok(0), the reader reads that as EOF
    /// and the profile stops moving packets with nothing logged. (Audit 2026-08-01, §3.)
    #[test]
    fn a_tun_read_buffer_smaller_than_the_mtu_is_rejected() {
        fn cfg(dev: &str, mtu: u32, buf: &str) -> ServerConfig {
            crate::config::parse_server_config(&format!(
                "[profile:p]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = 4443\n\
                 bind.transport = tcp\n\
                 tun.name = vpn0\n\
                 tun.address = 10.1.0.1\n\
                 tun.mtu = {mtu}\n\
                 tun.device_type = {dev}\n\
                 pool.cidr = 10.1.0.0/24\n\
                 obf.mode = fake-tls\n\
                 perf.tun.read_buffer_size = {buf}\n"
            ))
            .expect("fixture INI must parse")
        }

        validate_profiles(&cfg("tun", 1400, "65535")).expect("the default buffer must validate");
        // Exactly the MTU is enough for a TUN: no link header.
        validate_profiles(&cfg("tun", 1400, "1400")).expect("a buffer of exactly the mtu is fine");

        assert!(
            validate_profiles(&cfg("tun", 1400, "0")).is_err(),
            "0 reads as EOF and stops the data plane"
        );
        assert!(
            validate_profiles(&cfg("tun", 9000, "1500")).is_err(),
            "a buffer below a jumbo mtu truncates every full frame"
        );
        assert!(
            validate_profiles(&cfg("tap", 1400, "1400")).is_err(),
            "TAP frames carry a 14-byte ethernet header on top of the mtu"
        );
        assert!(
            validate_profiles(&cfg("tun", 1400, "16777216")).is_err(),
            "the buffer is allocated per queue, so an absurd value multiplies"
        );
    }

    #[test]
    fn peer_direct_requires_supported_tun_profile_with_client_routing() {
        let mut config = crate::config::parse_server_config(
            "[profile:p]\nbind.address = 127.0.0.1\nbind.port = 4443\ntun.name = vpn0\n",
        )
        .unwrap();
        validate_profiles(&config).unwrap();
        config.profiles[0].routing.peer_direct = true;
        assert!(validate_profiles(&config)
            .unwrap_err()
            .to_string()
            .contains("routing.client_to_client = true"));
        config.profiles[0].routing.client_to_client = true;
        config.profiles[0].tun.device_type = "tap".into();
        assert!(validate_profiles(&config)
            .unwrap_err()
            .to_string()
            .contains("tun.device_type = tun"));
        config.profiles[0].tun.device_type = "tun".into();
        if cfg!(feature = "experimental-peer-control") {
            validate_profiles(&config).unwrap();
        } else {
            assert!(validate_profiles(&config)
                .unwrap_err()
                .to_string()
                .contains("experimental-peer-control"));
        }
    }

    #[test]
    fn explicit_tun_queues_above_kernel_limit_are_rejected() {
        let mut config = crate::config::parse_server_config(
            "[profile:p]\nbind.address = 127.0.0.1\nbind.port = 4443\ntun.name = vpn0\n",
        )
        .expect("fixture INI must parse");
        config.profiles[0].tun.queues = 0;
        validate_profiles(&config).expect("auto queue count must validate");
        config.profiles[0].tun.queues = MAX_TUN_QUEUES;
        validate_profiles(&config).expect("kernel queue ceiling must validate");
        config.profiles[0].tun.queues = MAX_TUN_QUEUES + 1;
        let error = validate_profiles(&config).unwrap_err().to_string();
        assert!(error.contains("tun.queues"), "wrong error: {error}");
    }

    #[test]
    fn udp_socket_buffers_have_a_hard_per_worker_limit() {
        fn cfg(key: &str, value: u32) -> ServerConfig {
            crate::config::parse_server_config(&format!(
                "[profile:p]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = 4443\n\
                 bind.transport = udp\n\
                 tun.name = vpn0\n\
                 tun.address = 10.1.0.1\n\
                 tun.mtu = 1400\n\
                 tun.queues = 1\n\
                 pool.cidr = 10.1.0.0/24\n\
                 obf.mode = fake-tls\n\
                 {key} = {value}\n"
            ))
            .expect("fixture INI must parse")
        }

        for key in ["perf.udp.recv_buffer_size", "perf.udp.send_buffer_size"] {
            validate_profiles(&cfg(key, 64 * 1024 * 1024))
                .expect("the documented maximum must validate");
            let error = validate_profiles(&cfg(key, 64 * 1024 * 1024 + 1))
                .unwrap_err()
                .to_string();
            assert!(error.contains(key), "wrong validation error: {error}");
        }
    }

    /// `web.port = 0` is a whole-config property and has nothing to do with DNS — but the check
    /// was written inside the per-profile loop's `if p.dns.enabled` branch, so it never ran for
    /// a config whose profiles do not serve DNS. (Audit 2026-08-01, §9.)
    #[test]
    fn web_port_zero_is_rejected_with_dns_off() {
        fn cfg(dns: bool, port: u16) -> ServerConfig {
            crate::config::parse_server_config(&format!(
                "[web]\n\
                 enabled = true\n\
                 insecure_no_auth = true\n\
                 port = {port}\n\
                 [profile:p]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = 4443\n\
                 bind.transport = tcp\n\
                 tun.name = vpn0\n\
                 tun.address = 10.1.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.1.0.0/24\n\
                 obf.mode = fake-tls\n\
                 dns.enabled = {dns}\n"
            ))
            .expect("fixture INI must parse")
        }

        validate_profiles(&cfg(false, 8443)).expect("a real web.port must validate");
        assert!(
            validate_profiles(&cfg(false, 0)).is_err(),
            "web.port = 0 must be rejected even when no profile serves DNS"
        );
        assert!(
            validate_profiles(&cfg(true, 0)).is_err(),
            "and still rejected when DNS is on"
        );
    }

    #[test]
    fn implicit_dns_listener_follows_the_configured_tun_address() {
        let input = "[profile:custom]\ntun.address = 10.77.0.1\npool.cidr = 10.77.0.0/24\ndns.enabled = true\n";
        let config = crate::config::parse_server_config(input).unwrap();
        assert_eq!(config.profiles[0].dns.listen, "10.77.0.1");
        validate_profiles(&config).unwrap();
        let explicit =
            crate::config::parse_server_config(&format!("{input}dns.listen = 10.9.0.1\n")).unwrap();
        assert!(validate_profiles(&explicit)
            .unwrap_err()
            .to_string()
            .contains("must equal tun.address"));
    }

    #[test]
    fn dns_runtime_resource_bounds_are_validated() {
        fn cfg() -> ServerConfig {
            crate::config::parse_server_config(
                "[profile:p]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = 4443\n\
                 bind.transport = tcp\n\
                 tun.name = vpn0\n\
                 tun.address = 10.9.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.9.0.0/24\n\
                 obf.mode = fake-tls\n\
                 dns.enabled = true\n\
                 dns.listen = 10.9.0.1\n\
                 dns.upstream = 1.1.1.1\n",
            )
            .expect("fixture INI must parse")
        }

        let mut valid = cfg();
        valid.profiles[0].dns.timeout_secs = crate::config::server::DNS_MAX_TIMEOUT_SECS;
        valid.profiles[0].dns.cache_size = crate::config::server::DNS_MAX_CACHE_ENTRIES;
        valid.profiles[0].dns.upstream = (1..=crate::config::server::DNS_MAX_UPSTREAMS)
            .map(|last| format!("192.0.2.{last}"))
            .collect();
        validate_profiles(&valid).expect("documented DNS maxima must validate");

        let mut timeout = cfg();
        timeout.profiles[0].dns.timeout_secs = crate::config::server::DNS_MAX_TIMEOUT_SECS + 1;
        assert!(validate_profiles(&timeout)
            .unwrap_err()
            .to_string()
            .contains("dns.timeout_secs"));

        let mut cache = cfg();
        cache.profiles[0].dns.cache_size = crate::config::server::DNS_MAX_CACHE_ENTRIES + 1;
        assert!(validate_profiles(&cache)
            .unwrap_err()
            .to_string()
            .contains("dns.cache_size"));

        let mut upstreams = cfg();
        upstreams.profiles[0].dns.upstream = (1..=crate::config::server::DNS_MAX_UPSTREAMS + 1)
            .map(|last| format!("192.0.2.{last}"))
            .collect();
        assert!(validate_profiles(&upstreams)
            .unwrap_err()
            .to_string()
            .contains("dns.upstream"));

        let mut duplicate_upstream = cfg();
        duplicate_upstream.profiles[0].dns.upstream =
            vec!["2001:db8::1".into(), "2001:0db8:0:0::1".into()];
        assert!(validate_profiles(&duplicate_upstream)
            .unwrap_err()
            .to_string()
            .contains("duplicate dns.upstream"));

        let mut no_cache = cfg();
        no_cache.profiles[0].dns.cache_size = 0;
        validate_profiles(&no_cache).expect("zero explicitly disables DNS caching");

        let mut bad_domain = cfg();
        bad_domain.profiles[0].dns.blocklist = vec!["*.example.com".into()];
        assert!(validate_profiles(&bad_domain)
            .unwrap_err()
            .to_string()
            .contains("dns.blocklist"));

        let mut duplicate = cfg();
        duplicate.profiles[0].dns.blocklist =
            vec!["Ads.Example.com".into(), "ads.example.com.".into()];
        assert!(validate_profiles(&duplicate)
            .unwrap_err()
            .to_string()
            .contains("duplicate dns.blocklist"));

        let mut too_many = cfg();
        too_many.profiles[0].dns.blocklist =
            vec!["ads.example.com".into(); crate::config::server::DNS_MAX_BLOCKLIST_ENTRIES + 1];
        assert!(validate_profiles(&too_many)
            .unwrap_err()
            .to_string()
            .contains("dns.blocklist"));
    }

    /// Nonsensical obfuscation values must be refused at load, not accepted and then
    /// silently misbehave. Each case below is a real failure mode: an inverted min/max
    /// disables the feature without saying so, `max_fragments_per_packet = 0` leaves the
    /// fragmenter nowhere to put the packet, and a probability outside 0..=1 — or NaN,
    /// which every comparison answers `false` to — makes padding fire always or never.
    #[test]
    fn nonsensical_obfuscation_values_are_rejected() {
        fn cfg_extra(extra: &str) -> ServerConfig {
            let ini = format!(
                "[profile:p]\n\
                 bind.address = 0.0.0.0\n\
                 bind.port = 4443\n\
                 bind.transport = tcp\n\
                 tun.name = vpn0\n\
                 tun.address = 10.1.0.1\n\
                 tun.mtu = 1400\n\
                 pool.cidr = 10.1.0.0/24\n\
                 obf.mode = fake-tls\n\
                 {extra}"
            );
            crate::config::parse_server_config(&ini).expect("fixture INI must parse")
        }

        for (label, extra) in [
            // Extra listeners: the runtime already logged a malformed one, but only while
            // starting — so `check-config` said the config was fine and the operator found out
            // from a live server's log, or not at all. (Audit 2026-07-30, #6.)
            ("listen without a port", "listen = 0.0.0.0\n"),
            ("listen with port 0", "listen = 0.0.0.0:0\n"),
            (
                "listen with a bare IPv6 (needs brackets)",
                "listen = ::1:443\n",
            ),
            ("listen with a non-numeric port", "listen = 0.0.0.0:https\n"),
            (
                "padding min > max",
                "obf.padding.enabled = true\nobf.padding.min_bytes = 200\nobf.padding.max_bytes = 100\n",
            ),
            (
                "padding probability above 1",
                "obf.padding.enabled = true\nobf.padding.probability = 1.5\n",
            ),
            (
                "fragmentation max_fragments = 0",
                "obf.fragmentation.enabled = true\nobf.fragmentation.max_fragments_per_packet = 0\n",
            ),
            (
                "fragmentation min > max",
                "obf.fragmentation.enabled = true\nobf.fragmentation.min_chunk_size = 900\nobf.fragmentation.max_chunk_size = 300\n",
            ),
            (
                "unordered normalization buckets",
                "obf.traffic_normalization.enabled = true\nobf.traffic_normalization.round_sizes = 512,256\n",
            ),
            (
                "shaping gap min > max",
                "obf.traffic_shaping.enabled = true\nobf.traffic_shaping.idle_gap_min_ms = 9000\nobf.traffic_shaping.idle_gap_max_ms = 100\n",
            ),
            (
                "shaping budget 0",
                "obf.traffic_shaping.enabled = true\nobf.traffic_shaping.budget_bytes_per_sec = 0\n",
            ),
            (
                "shaping budget below one cover record",
                "obf.traffic_shaping.enabled = true\nobf.traffic_shaping.budget_bytes_per_sec = 63\nobf.traffic_shaping.max_size = 64\n",
            ),
            (
                "heartbeat larger than one record",
                "obf.heartbeat.enabled = true\nobf.heartbeat.data_size_bytes = 20000\n",
            ),
            (
                "shaping cover larger than one record",
                "obf.traffic_shaping.enabled = true\nobf.traffic_shaping.max_size = 20000\n",
            ),
        ] {
            assert!(
                validate_profiles(&cfg_extra(extra)).is_err(),
                "{label}: must be rejected at load"
            );
        }

        // A profile that merely ENABLES these with sane values must still pass — the guard
        // exists to catch nonsense, not to make the features unusable.
        assert!(validate_profiles(&cfg_extra(
            "obf.padding.enabled = true\nobf.fragmentation.enabled = true\nobf.traffic_shaping.enabled = true\n"
        ))
        .is_ok());
    }

    /// reality-tls terminates a real TLS session, which is a TCP stream. On UDP the handler
    /// silently falls back to datagram framing, so the profile advertises the strongest
    /// masking the project has and puts none of it on the wire.
    #[test]
    fn reality_tls_is_rejected_on_udp() {
        let err = validate_profiles(&cfg_with("reality-tls", "udp")).unwrap_err();
        assert!(
            err.to_string().contains("TCP-only"),
            "expected a TCP-only rejection, got: {err}"
        );
        // …and must still be allowed on TCP, which is where it belongs. The label now has to
        // come with the thing it names — `reality-tls` with reality_proxy off is a profile that
        // announces REALITY and runs plain fake-TLS — so the fixture carries a short_id, the
        // same way the shipped reality profile does.
        let mut tcp = cfg_with("reality-tls", "tcp");
        tcp.profiles[0].obfuscation.tls.reality_proxy.enabled = true;
        tcp.profiles[0].obfuscation.tls.reality_proxy.short_ids = vec!["0123456789abcdef".into()];
        tcp.profiles[0].obfuscation.tls.reality_proxy.real_tls = true;
        assert!(validate_profiles(&tcp).is_ok());
    }

    #[test]
    fn reality_real_tls_requires_static_session_binding() {
        let mut config = cfg_with("reality-tls", "tcp");
        config.profiles[0].obfuscation.tls.reality_proxy.enabled = true;
        config.profiles[0].obfuscation.tls.reality_proxy.short_ids =
            vec!["0123456789abcdef".into()];
        config.profiles[0].obfuscation.tls.reality_proxy.real_tls = true;
        config.auth.bind_static_to_session = false;

        let error = validate_profiles(&config)
            .expect_err("REALITY real-TLS must bind the pinned static identity")
            .to_string();
        assert!(
            error.contains("auth.bind_static_to_session = true"),
            "unexpected error: {error}"
        );
    }
    #[test]
    fn plain_wire_mode_is_rejected_on_udp() {
        // `plain` (raw) is TCP-only by design: a raw datagram stream is a
        // high-entropy "fully encrypted traffic" DPI red-flag and has no framing
        // to delimit records. The guard must fail loud, not silently misbehave.
        let err = validate_profiles(&cfg_with("plain", "udp")).unwrap_err();
        assert!(
            err.to_string().contains("TCP-only"),
            "expected a TCP-only rejection, got: {err}"
        );
    }

    #[test]
    fn plain_wire_mode_is_allowed_on_tcp() {
        assert!(validate_profiles(&cfg_with("plain", "tcp")).is_ok());
    }

    #[test]
    fn unknown_transport_is_rejected() {
        // A typo like `sctp` must fail loud, not silently fall back to TCP via
        // TransportProtocol::from_str().unwrap_or(Tcp).
        let err = validate_profiles(&cfg_with("fake-tls", "sctp")).unwrap_err();
        assert!(
            err.to_string().contains("unknown bind.transport"),
            "expected an unknown-transport rejection, got: {err}"
        );
    }

    #[test]
    fn unknown_wire_mode_is_rejected() {
        // A typo like `realty-tls` must fail loud, not silently run as fake-tls.
        let err = validate_profiles(&cfg_with("realty-tls", "tcp")).unwrap_err();
        assert!(
            err.to_string().contains("unknown obf.mode"),
            "expected an unknown-mode rejection, got: {err}"
        );
    }

    #[test]
    fn reality_tls_wire_mode_label_is_accepted() {
        // `reality-tls` is a valid server-config label (shipped enabled in
        // server-multiprofile.conf); it must pass the allow-list. It needs a
        // reality_proxy short_id to clear the later REALITY check.
        let mut cfg = cfg_with("reality-tls", "tcp");
        cfg.profiles[0].obfuscation.tls.reality_proxy.enabled = true;
        cfg.profiles[0].obfuscation.tls.reality_proxy.short_ids = vec!["0123456789abcdef".into()];
        cfg.profiles[0].obfuscation.tls.reality_proxy.real_tls = true;
        assert!(validate_profiles(&cfg).is_ok());

        // …but the label alone is not enough: with reality_proxy off, nothing about REALITY is
        // running and the profile announces the strongest masking the project has while putting
        // plain fake-TLS on the wire. (Audit 2026-08-03, P2.)
        let bare = cfg_with("reality-tls", "tcp");
        let err = validate_profiles(&bare).unwrap_err();
        assert!(
            err.to_string().contains("reality_proxy.enabled is false"),
            "expected the mislabelled profile to be named as such, got: {err}"
        );
    }

    #[test]
    fn fake_tls_is_the_valid_udp_wire_mode() {
        // fake-tls is the only wire mode that also rides UDP (TLS-record-framed
        // datagrams + optional QUIC masking); it must pass validation on UDP.
        assert!(validate_profiles(&cfg_with("fake-tls", "udp")).is_ok());
    }

    #[test]
    fn udp_requires_at_least_one_liveness_or_reaper_signal() {
        let mut dead_forever = cfg_with("fake-tls", "udp");
        dead_forever.profiles[0].obfuscation.heartbeat.enabled = false;
        dead_forever.profiles[0].obfuscation.traffic_shaping.enabled = false;
        dead_forever.profiles[0]
            .performance
            .connection
            .idle_timeout_secs = 0;
        let error = validate_profiles(&dead_forever).unwrap_err();
        assert!(error.to_string().contains("dead sessions"));

        dead_forever.profiles[0]
            .performance
            .connection
            .idle_timeout_secs = 300;
        assert!(validate_profiles(&dead_forever).is_ok());

        dead_forever.profiles[0]
            .performance
            .connection
            .idle_timeout_secs = 0;
        dead_forever.profiles[0].obfuscation.heartbeat.enabled = true;
        assert!(validate_profiles(&dead_forever).is_ok());
    }

    #[test]
    fn tcp_requires_keepalive_when_every_other_reaper_is_disabled() {
        let mut dead_forever = cfg_with("fake-tls", "tcp");
        dead_forever.profiles[0].obfuscation.heartbeat.enabled = false;
        dead_forever.profiles[0].obfuscation.traffic_shaping.enabled = false;
        dead_forever.profiles[0]
            .performance
            .connection
            .idle_timeout_secs = 0;
        dead_forever.profiles[0].performance.tcp.keepalive_secs = 0;
        let error = validate_profiles(&dead_forever).unwrap_err();
        assert!(error.to_string().contains("TCP cannot combine"));

        dead_forever.profiles[0].performance.tcp.keepalive_secs = 60;
        assert!(validate_profiles(&dead_forever).is_ok());

        dead_forever.profiles[0].performance.tcp.keepalive_secs = 0;
        dead_forever.profiles[0]
            .performance
            .connection
            .idle_timeout_secs = 300;
        assert!(validate_profiles(&dead_forever).is_ok());
    }

    #[test]
    fn obfs_wire_mode_requires_obfs_key() {
        // An empty obfs_key derives a publicly-computable constant key (no DPI
        // resistance); validation must fail loud rather than start silently.
        let err = validate_profiles(&cfg_with("obfs", "tcp")).unwrap_err();
        assert!(
            err.to_string().contains("obfs_key"),
            "expected an obfs_key rejection, got: {err}"
        );
    }

    #[test]
    fn obfs_wire_mode_with_key_is_allowed() {
        let mut cfg = cfg_with("obfs", "tcp");
        cfg.profiles[0].obfuscation.obfs_key = "shared-secret".into();
        assert!(validate_profiles(&cfg).is_ok());
    }

    #[test]
    fn ipv6_only_profile_ignores_inactive_ipv4_shadow_fields() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let profile = &mut cfg.profiles[0];
        profile.tun.ip_mode = crate::config::server::IpMode::Ipv6;
        profile.tun.address = "not-an-ipv4-address".into();
        profile.pool.cidr = "not-an-ipv4-cidr".into();
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1::/64".into();
        profile.routing.nat.enabled = false;
        profile.routing.forward_private = false;
        validate_profiles(&cfg).expect("inactive IPv4 fields must not block IPv6-only");
    }

    #[test]
    fn ipv6_only_profile_rejects_ipv4_nat44_switch() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let profile = &mut cfg.profiles[0];
        profile.tun.ip_mode = crate::config::server::IpMode::Ipv6;
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1::/64".into();
        profile.routing.nat.enabled = true;
        let error = validate_profiles(&cfg).unwrap_err();
        assert!(error.to_string().contains("NAT44"), "wrong reason: {error}");
    }

    #[test]
    fn reality_without_short_ids_is_rejected() {
        // REALITY with no short_id falls back to the trivially-probeable ALPN
        // heuristic — validation must refuse to start it.
        let mut cfg = cfg_with("fake-tls", "tcp");
        cfg.profiles[0].obfuscation.tls.reality_proxy.enabled = true;
        cfg.profiles[0].obfuscation.tls.reality_proxy.short_ids = vec![];
        let err = validate_profiles(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("short_ids"),
            "expected a short_ids rejection, got: {err}"
        );
        // An all-blank list counts as empty too.
        cfg.profiles[0].obfuscation.tls.reality_proxy.short_ids = vec!["".into(), "  ".into()];
        assert!(validate_profiles(&cfg).is_err());
    }

    #[test]
    fn reality_with_short_id_is_allowed() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        cfg.profiles[0].obfuscation.tls.reality_proxy.enabled = true;
        cfg.profiles[0].obfuscation.tls.reality_proxy.short_ids = vec!["0123456789abcdef".into()];
        assert!(validate_profiles(&cfg).is_ok());
    }

    #[test]
    fn reality_requires_a_reachable_decoy_endpoint_shape() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let reality = &mut cfg.profiles[0].obfuscation.tls.reality_proxy;
        reality.enabled = true;
        reality.short_ids = vec!["0123456789abcdef".into()];

        reality.target.clear();
        let err = validate_profiles(&cfg).unwrap_err();
        assert!(err.to_string().contains("reality_proxy.target"));

        cfg.profiles[0].obfuscation.tls.reality_proxy.target = "www.cloudflare.com".into();
        cfg.profiles[0].obfuscation.tls.reality_proxy.target_port = 0;
        let err = validate_profiles(&cfg).unwrap_err();
        assert!(err.to_string().contains("target_port = 0"));

        cfg.profiles[0].obfuscation.tls.reality_proxy.target_port = 443;
        assert!(validate_profiles(&cfg).is_ok());
    }

    #[test]
    fn disabled_dns_ignores_hidden_ipv6_and_upstream_settings() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let profile = &mut cfg.profiles[0];
        profile.tun.ip_mode = crate::config::server::IpMode::Dual;
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1::/64".into();
        profile.dns.enabled = false;
        profile.dns.listen_ipv6 = Some("not-an-ipv6-address".into());
        profile.dns.upstream_protocol = "tls".into();
        validate_profiles(&cfg).expect("disabled DNS must ignore hidden resolver settings");

        cfg.profiles[0].dns.enabled = true;
        cfg.profiles[0].dns.listen = "10.1.0.1".into();
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("upstream_protocol"), "wrong error: {error}");

        cfg.profiles[0].dns.upstream_protocol = "udp".into();
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("dns.listen_ipv6"), "wrong error: {error}");
    }

    #[test]
    fn ipv4_profile_ignores_dormant_ipv6_addressing_but_not_active_routing() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let profile = &mut cfg.profiles[0];
        profile.tun.ip_mode = crate::config::server::IpMode::Ipv4;
        profile.tun.ipv6_address = Some("not-an-ipv6-address".into());
        profile.pool.ipv6.cidr = "not-an-ipv6-cidr".into();
        profile.pool.ipv6.exclude = vec!["also-invalid".into()];
        profile
            .pool
            .ipv6
            .static_reservations
            .insert("user".into(), "still-invalid".into());
        validate_profiles(&cfg).expect("IPv4-only must ignore dormant IPv6 addressing");

        cfg.profiles[0].routing.ipv6.mode = crate::config::server::Ipv6RoutingMode::Route;
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(
            error.contains("requires tun.ip_mode = dual or ipv6"),
            "active incompatible routing must still fail: {error}"
        );
    }

    #[test]
    fn non_obfs_profile_ignores_dormant_fronting_until_reenabled() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        cfg.profiles[0].obfuscation.fronting = "old-private-fronting".into();
        validate_profiles(&cfg).expect("non-obfs profile must ignore dormant fronting");

        cfg.profiles[0].obfuscation.mode = "obfs".into();
        cfg.profiles[0].obfuscation.obfs_key = "regression-test-key".into();
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("obf.fronting"), "wrong error: {error}");

        cfg.profiles[0].obfuscation.fronting = "websocket".into();
        validate_profiles(&cfg).expect("supported fronting must validate after obfs is enabled");
    }

    #[test]
    fn websocket_host_validation_matches_client_admission() {
        let mut cfg = cfg_with("obfs", "tcp");
        cfg.profiles[0].obfuscation.obfs_key = "test-key".into();
        for host in ["front.example", "192.0.2.5", "2001:db8::5"] {
            cfg.profiles[0].obfuscation.ws_host = Some(host.into());
            validate_profiles(&cfg).unwrap();
        }
        for host in [
            "!",
            "~",
            "@",
            "https://front.example",
            "front.example:443",
            " x.example",
        ] {
            cfg.profiles[0].obfuscation.ws_host = Some(host.into());
            assert!(validate_profiles(&cfg)
                .unwrap_err()
                .to_string()
                .contains("obf.ws.host"));
        }
        cfg.profiles[0].obfuscation.mode = "fake-tls".into();
        validate_profiles(&cfg).expect("dormant Host is losslessly retained, not used as SNI");
    }

    #[test]
    fn disabled_web_panel_ignores_hidden_login_policy() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        cfg.web.enabled = false;
        cfg.web.brute_force.max_attempts = 0;
        validate_profiles(&cfg).expect("disabled web panel must ignore its hidden policy");

        cfg.web.enabled = true;
        cfg.web.insecure_no_auth = true;
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("[web]"), "wrong error: {error}");
    }

    #[test]
    fn reality_peek_timeout_matches_the_runtime_floor() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        let reality = &mut cfg.profiles[0].obfuscation.tls.reality_proxy;
        reality.enabled = true;
        reality.short_ids = vec!["0123456789abcdef".into()];
        reality.peek_timeout_ms = crate::config::server::REALITY_MIN_PEEK_TIMEOUT_MS - 1;
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("peek_timeout_ms"), "wrong error: {error}");

        cfg.profiles[0]
            .obfuscation
            .tls
            .reality_proxy
            .peek_timeout_ms = crate::config::server::REALITY_MIN_PEEK_TIMEOUT_MS;
        validate_profiles(&cfg).expect("runtime minimum must validate");
    }

    #[test]
    fn multipath_stream_ceiling_is_active_only_when_enabled() {
        let mut cfg = cfg_with("fake-tls", "tcp");
        cfg.profiles[0].obfuscation.multipath.enabled = false;
        cfg.profiles[0].obfuscation.multipath.max_streams = 0;
        validate_profiles(&cfg).expect("disabled multipath tuning is dormant");

        cfg.profiles[0].obfuscation.multipath.enabled = true;
        let error = validate_profiles(&cfg).unwrap_err().to_string();
        assert!(error.contains("max_streams"), "wrong error: {error}");

        cfg.profiles[0].obfuscation.multipath.max_streams =
            crate::config::server::MULTIPATH_MAX_STREAMS + 1;
        assert!(validate_profiles(&cfg).is_err());
    }
    #[test]
    fn rate_limiter_allows_up_to_limit_then_blocks() {
        let mut rl = RateLimiter::new(2, 60);
        let addr = ip("203.0.113.7");
        assert!(rl.check_and_record(addr)); // 1st
        assert!(rl.check_and_record(addr)); // 2nd
        assert!(!rl.check_and_record(addr), "3rd attempt must be blocked");
    }

    #[test]
    fn rate_limiter_is_per_ip() {
        let mut rl = RateLimiter::new(1, 60);
        assert!(rl.check_and_record(ip("203.0.113.1")));
        assert!(!rl.check_and_record(ip("203.0.113.1")));
        // a different IP has its own independent budget
        assert!(rl.check_and_record(ip("203.0.113.2")));
    }

    #[test]
    fn mapped_ipv4_shares_admission_and_lockout_buckets_in_both_directions() {
        let v4 = ip("192.0.2.1");
        let mapped = ip("::ffff:192.0.2.1");
        let v6 = ip("2001:db8::1");
        for (first, second) in [(v4, mapped), (mapped, v4)] {
            let mut limiter = RateLimiter::new(1, 60);
            assert!(limiter.check_and_record(first));
            assert!(!limiter.check_and_record(second));
            assert!(limiter.check_and_record(v6));

            let mut t = FailedAuthTracker::new(true, 2, 300, 900);
            assert!(!t.record_ip_failure(first));
            assert!(t.record_failure("alice", second));
            assert!(t.check_ip(first).is_err());
            assert!(t.check_ip(second).is_err());
            assert!(t.check_ip(v6).is_ok());
            assert!(matches!(t.list_blocked_ips().as_slice(), [(addr, 2, _)] if *addr == v4));
            assert!(t.unblock_ip(first));
            assert!(t.check_ip(second).is_ok());
            assert!(!t.unblock_ip(second));
        }
    }

    #[test]
    fn failed_auth_tarpits_user_after_max_attempts() {
        let mut t = FailedAuthTracker::new(true, 3, 300, 900);
        let user = "alice";
        let src = ip("198.51.100.5");
        assert!(t.user_tarpit(user).is_zero(), "clean state has no delay");
        for _ in 0..3 {
            t.record_failure(user, src);
        }
        assert!(
            t.user_tarpit(user) > Duration::ZERO,
            "user must be tarpitted after 3 failures"
        );
    }

    #[test]
    fn username_flood_never_hard_blocks_a_clean_ip() {
        // The core L1 guarantee: an attacker spraying a victim's username from
        // many distinct IPs throttles (tarpits) that username, but can NEVER
        // hard-lock the victim out — a clean source IP is always allowed.
        let mut t = FailedAuthTracker::new(true, 3, 300, 900);
        let victim = "alice";
        for i in 0..50u8 {
            t.record_failure(victim, ip(&format!("198.51.100.{}", i)));
        }
        assert!(
            t.user_tarpit(victim) > Duration::ZERO,
            "the sprayed username should be throttled"
        );
        assert!(
            t.check_ip(ip("203.0.113.200")).is_ok(),
            "the victim's own clean IP must never be blocked by a username flood"
        );
    }

    #[test]
    fn failed_auth_success_clears_user_but_not_ip() {
        // Several usernames sprayed from one IP trip the per-IP hard lock; a
        // single good login on one user must not unlock the spraying IP.
        let mut t = FailedAuthTracker::new(true, 3, 300, 900);
        let src = ip("198.51.100.9");
        t.record_failure("u1", src);
        t.record_failure("u2", src);
        t.record_failure("u3", src);
        assert!(t.check_ip(src).is_err(), "IP bucket should be locked");
        t.record_success("u1");
        // u1's tarpit history is cleared, but the IP bucket is intentionally kept
        assert!(
            t.check_ip(src).is_err(),
            "IP must stay locked after one success"
        );
    }

    #[test]
    fn failed_auth_skips_oversized_username_key() {
        // An attacker-supplied username longer than the cap must not be stored,
        // so the tarpit map can't be inflated with huge keys — but the source IP
        // is still counted toward the hard lockout.
        let mut t = FailedAuthTracker::new(true, 3, 300, 900);
        let long_user = "a".repeat(MAX_TRACKED_USERNAME_LEN + 1);
        let src = ip("198.51.100.77");
        for _ in 0..3 {
            t.record_failure(&long_user, src);
        }
        assert!(
            t.by_user.is_empty(),
            "oversized username must never be stored in the tarpit map"
        );
        assert!(
            t.check_ip(src).is_err(),
            "the source IP must still be hard-locked after the failures"
        );
    }

    #[test]
    fn failed_auth_is_isolated_across_ips() {
        let mut t = FailedAuthTracker::new(true, 2, 300, 900);
        let attacker = ip("198.51.100.50");
        t.record_failure("bob", attacker);
        t.record_failure("bob", attacker);
        assert!(t.check_ip(attacker).is_err(), "the abusive IP is locked");
        // a clean IP is unaffected
        assert!(t.check_ip(ip("198.51.100.51")).is_ok());
    }

    #[test]
    fn failed_auth_disabled_never_locks_or_tarpits() {
        // enabled = false → the whole policy is inert for this surface: no lockout,
        // no tarpit, no tracking, regardless of how many failures are recorded.
        let mut t = FailedAuthTracker::new(false, 1, 300, 900);
        let attacker = ip("198.51.100.60");
        for _ in 0..50 {
            assert!(
                !t.record_failure("bob", attacker),
                "a disabled policy never reports a lockout"
            );
            assert!(!t.record_ip_failure(attacker));
        }
        assert!(
            t.check_ip(attacker).is_ok(),
            "a disabled policy never blocks an IP"
        );
        assert!(
            t.user_tarpit("bob").is_zero(),
            "a disabled policy never tarpits"
        );
        assert!(
            t.list_blocked_ips().is_empty(),
            "a disabled policy tracks nothing"
        );
    }

    #[test]
    fn replay_guard_rejects_verbatim_replay() {
        let mut g = ReplayGuard::new(Duration::from_secs(120));
        let sid = [7u8; 32];
        assert!(g.observe(&sid), "first sighting must be fresh");
        assert!(!g.observe(&sid), "a verbatim replay must be rejected");
    }

    #[test]
    fn replay_guard_allows_distinct_tokens() {
        let mut g = ReplayGuard::new(Duration::from_secs(120));
        // Distinct tokens — and genuine reconnects (fresh ephemeral → fresh sid) —
        // are always accepted.
        assert!(g.observe(&[1u8; 32]));
        assert!(g.observe(&[2u8; 32]));
        assert!(g.observe(&[3u8; 32]));
    }

    #[test]
    fn replay_guard_forgets_after_ttl() {
        let ttl = Duration::from_secs(120);
        let mut g = ReplayGuard::new(ttl);
        let t0 = Instant::now();
        let sid = [9u8; 32];
        assert!(g.observe_at(&sid, t0), "first sighting fresh");
        assert!(
            !g.observe_at(&sid, t0 + Duration::from_secs(60)),
            "replay inside the window is rejected"
        );
        // Past the TTL the token is evicted; by then open_session_id's timestamp
        // check rejects it anyway, so a later fresh sighting is correctly accepted.
        assert!(
            g.observe_at(&sid, t0 + ttl + Duration::from_secs(1)),
            "an expired token is forgotten"
        );
    }

    #[test]
    fn replay_guard_evicts_expired_entries() {
        // Memory stays bounded: entries older than the TTL are dropped, not kept.
        let ttl = Duration::from_secs(10);
        let mut g = ReplayGuard::new(ttl);
        let t0 = Instant::now();
        for i in 0..100u32 {
            let mut sid = [0u8; 32];
            sid[..4].copy_from_slice(&i.to_be_bytes());
            g.observe_at(&sid, t0 + Duration::from_secs(i as u64));
        }
        assert!(
            g.len() <= 11,
            "only entries within the TTL window are retained, got {}",
            g.len()
        );
    }

    #[test]
    fn load_users_db_merges_file_and_inline_file_wins() {
        use crate::config::users::UserEntry;

        // A users file as a panel edit would leave it: u1 restricted to profile "pa".
        let path = std::env::temp_dir().join(format!("qeli-loadusers-{}.conf", std::process::id()));
        let file_db = UsersDb {
            users: vec![UserEntry {
                username: "u1".into(),
                password_hash: "$argon2id$file".into(),
                profiles: vec!["pa".into()],
                ..Default::default()
            }],
            groups: Default::default(),
        };
        file_db.save(&path).unwrap();

        // Config carries inline u1 (unrestricted) + inline-only u2, pointing at the file.
        let mut config = ServerConfig::default();
        config.auth.users_file = path.to_string_lossy().into_owned();
        config.auth.users = vec![
            UserEntry {
                username: "u1".into(),
                password_hash: "$argon2id$inline".into(),
                profiles: vec![],
                ..Default::default()
            },
            UserEntry {
                username: "u2".into(),
                password_hash: "$argon2id$inline2".into(),
                profiles: vec![],
                ..Default::default()
            },
        ];

        let db = load_users_db(&config).unwrap();
        let u1 = db
            .users
            .iter()
            .find(|u| u.username == "u1")
            .expect("u1 present");
        // The FILE copy wins → a panel edit to allowed-profiles applies even with
        // inline users in the config (the reported bug).
        assert_eq!(u1.profiles, vec!["pa".to_string()]);
        assert_eq!(u1.password_hash, "$argon2id$file");
        // Inline-only users are still merged in.
        assert!(
            db.users.iter().any(|u| u.username == "u2"),
            "inline-only u2 must be merged"
        );
        assert_eq!(db.users.len(), 2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_users_db_inline_only_when_file_absent() {
        use crate::config::users::UserEntry;
        let missing = std::env::temp_dir().join(format!("qeli-none-{}.conf", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let mut config = ServerConfig::default();
        config.auth.users_file = missing.to_string_lossy().into_owned();
        config.auth.users = vec![UserEntry {
            username: "solo".into(),
            password_hash: "$argon2id$x".into(),
            ..Default::default()
        }];
        // Missing file + inline present → inline loads (no error).
        let db = load_users_db(&config).unwrap();
        assert_eq!(db.users.len(), 1);
        assert_eq!(db.users[0].username, "solo");
    }

    #[test]
    fn identity_key_helpers_reject_unsafe_profile_name_before_filesystem_access() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-invalid-identity-name-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut profile = ProfileConfig::baseline();
        profile.name = "../escape".into();
        profile.identity_key = Some(dir.join("key").to_string_lossy().into_owned());
        assert!(load_or_generate_profile_key(&profile).is_err());
        assert!(generate_profile_key(&profile).is_err());
        assert!(
            !dir.exists(),
            "invalid profile must not create a key directory"
        );
    }

    #[test]
    fn explicit_identity_path_uses_original_config_file_trust() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-identity-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(
            &path,
            format!(
                "[profile:edge]\nidentity_key = {}\n",
                dir.join("edge.key").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let untrusted = read_config_source(&path).unwrap();
        let config = crate::config::parse_server_config(untrusted.text()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(untrusted
            .validate_identity_key_trust(&config.profiles[0])
            .is_err());
        let trusted = read_config_source(&path).unwrap();
        trusted
            .validate_identity_key_trust(&config.profiles[0])
            .unwrap();
        let mut default_path_profile = config.profiles[0].clone();
        default_path_profile.identity_key = None;
        untrusted
            .validate_identity_key_trust(&default_path_profile)
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn custom_users_file_uses_original_config_file_trust() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-users-path-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let custom_users = dir.join("users.conf");
        std::fs::write(
            &path,
            format!(
                "[auth]\nusers_file = {}\n[profile:edge]\n",
                custom_users.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let untrusted = read_config_source(&path).unwrap();
        let config = crate::config::parse_server_config(untrusted.text()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = untrusted.validate_users_file_trust(&config).unwrap_err();
        assert!(error.to_string().contains("auth.users_file"), "{error}");
        assert!(!custom_users.exists());
        read_config_source(&path)
            .unwrap()
            .validate_users_file_trust(&config)
            .unwrap();
        let mut default_path = config;
        default_path.auth.users_file = crate::config::server::DEFAULT_USERS_FILE.into();
        untrusted.validate_users_file_trust(&default_path).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn explicit_tls_paths_use_original_config_snapshot_trust() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-tls-path-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(
            &path,
            "[profile:edge]\n[web]\nenabled = true\ntls = true\ntls_cert = /etc/letsencrypt/live/example/fullchain.pem\ntls_key = /etc/letsencrypt/live/example/privkey.pem\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let untrusted = read_config_source(&path).unwrap();
        let mut config = crate::config::parse_server_config(untrusted.text()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = untrusted.validate_tls_paths_trust(&config).unwrap_err();
        assert!(
            error.to_string().contains("web.tls_cert/tls_key"),
            "{error}"
        );
        read_config_source(&path)
            .unwrap()
            .validate_tls_paths_trust(&config)
            .unwrap();
        config.web.tls_cert.clear();
        config.web.tls_key.clear();
        untrusted.validate_tls_paths_trust(&config).unwrap();
        config.web.tls_cert = "/etc/qeli/cert.pem".into();
        config.web.tls_key = "/etc/qeli/key.pem".into();
        config.web.tls = false;
        untrusted.validate_tls_paths_trust(&config).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn empty_profile_set_fails_shared_validation() {
        let error = validate_profiles(&ServerConfig::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("no profiles defined"), "{error}");
    }

    #[test]
    fn enabled_panel_without_auth_fails_shared_validation() {
        let mut config = cfg_with("fake-tls", "tcp");
        config.web.enabled = true;
        let error = validate_profiles(&config).unwrap_err().to_string();
        assert!(error.contains("web.password_hash"), "{error}");

        config.web.insecure_no_auth = true;
        validate_profiles(&config).expect("explicit no-auth is permitted");
    }

    #[test]
    fn all_disabled_profiles_fail_shared_validation() {
        let mut config = ServerConfig::default();
        let mut profile = ProfileConfig::baseline();
        profile.enabled = false;
        config.profiles.push(profile);
        let error = validate_profiles(&config).unwrap_err().to_string();
        assert!(error.contains("all profiles are disabled"), "{error}");
    }

    #[tokio::test]
    async fn web_reload_keeps_bound_settings_and_applies_only_valid_live_policy() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-web-reload-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut startup = ServerConfig {
            web: serde_json::from_str("{}").unwrap(),
            ..Default::default()
        };
        startup.profiles.push(ProfileConfig::baseline());
        startup.web.enabled = true;
        startup.web.bind = "127.0.0.1".into();
        startup.web.port = 8080;
        startup.web.password_hash = crate::crypto::hash_password(b"test-admin").unwrap();
        startup.web.base_path = "/old".into();
        let state = test_api_state(startup.clone(), &path);
        let ip = "192.0.2.11".parse().unwrap();
        state.failed_auth.lock().await.record_failure("admin", ip);

        let mut candidate = startup.clone();
        candidate.web.bind = "0.0.0.0".into();
        candidate.web.port = 9090;
        candidate.web.tls = true;
        candidate.web.enabled = false;
        candidate.web.base_path = "/new".into();
        candidate.web.public_host = "panel.example".into();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        assert!(state.reload_web_settings().await);
        {
            let live = state.live_web.read().await;
            assert!(live.enabled);
            assert_eq!(live.bind, startup.web.bind);
            assert_eq!(live.port, startup.web.port);
            assert_eq!(live.tls, startup.web.tls);
            assert_eq!(live.base_path, startup.web.base_path);
            assert_eq!(live.public_host, "panel.example");
        }
        assert!(state.failed_auth.lock().await.by_ip.contains_key(&ip));

        candidate.web.brute_force.max_attempts = 2;
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        assert!(state.reload_web_settings().await);
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);
        assert!(state.failed_auth.lock().await.by_ip.is_empty());
        assert_eq!(state.live_web.read().await.brute_force.max_attempts, 2);

        candidate.web.password_hash = "not-an-argon2-hash".into();
        candidate.web.public_host = "invalid-hash.example".into();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        assert!(!state.reload_web_settings().await);
        assert_eq!(
            state.live_web.read().await.password_hash,
            startup.web.password_hash
        );
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);

        candidate.web.password_hash.clear();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        assert!(!state.reload_web_settings().await);
        assert_eq!(
            state.live_web.read().await.password_hash,
            startup.web.password_hash
        );

        candidate.web.password_hash = startup.web.password_hash.clone();
        candidate.web.session_ttl_secs = 0;
        candidate.web.brute_force.max_attempts = 3;
        candidate.web.public_host = "invalid.example".into();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        assert!(!state.reload_web_settings().await);
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);
        assert_eq!(state.live_web.read().await.public_host, "panel.example");

        std::fs::write(&path, "[web").unwrap();
        assert!(!state.reload_web_settings().await);
        assert_eq!(state.live_web.read().await.public_host, "panel.example");
        std::fs::remove_file(&path).unwrap();
        assert!(!state.reload_web_settings().await);
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn web_reload_waits_for_both_locks_before_changing_lockout_policy() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-web-reload-locks-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut startup = ServerConfig::default();
        startup.profiles.push(ProfileConfig::baseline());
        startup.web = serde_json::from_str("{}").unwrap();
        startup.web.enabled = true;
        startup.web.insecure_no_auth = true;
        let state = test_api_state(startup.clone(), &path);

        let mut candidate = startup;
        candidate.web.brute_force.max_attempts = 2;
        std::fs::write(&path, candidate.to_ini_string()).unwrap();

        let held_web = state.live_web.read().await;
        let mut reload = Box::pin(state.reload_web_settings());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), reload.as_mut())
                .await
                .is_err()
        );
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 5);
        drop(held_web);
        assert!(reload.await);
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);
        assert_eq!(state.live_web.read().await.brute_force.max_attempts, 2);

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn sighup_restart_hints_cover_auth_logging_and_live_profiles() {
        let mut startup = ServerConfig::default();
        let mut active = ProfileConfig::baseline();
        active.name = "active".into();
        let mut dormant = ProfileConfig::baseline();
        dormant.name = "dormant".into();
        dormant.enabled = false;
        startup.profiles = vec![active, dormant];
        let live = HashSet::from(["active".to_string()]);

        let mut candidate = startup.clone();
        assert_eq!(enabled_profile_names(&candidate), live);
        assert!(changed_live_profile_settings(&startup, &candidate, &live).is_empty());
        assert!(sighup_startup_only_fields(&startup, &candidate).is_empty());

        // Editing a still-disabled profile does not change the live generation.
        candidate.profiles[1].bind.port += 1;
        assert!(changed_live_profile_settings(&startup, &candidate, &live).is_empty());

        candidate = startup.clone();
        candidate.profiles[0].bind.port += 1;
        assert_eq!(
            changed_live_profile_settings(&startup, &candidate, &live),
            vec!["active"]
        );

        candidate = startup.clone();
        candidate.profiles[0]
            .pool
            .static_reservations
            .insert("alice".into(), "10.9.0.50".into());
        candidate.profiles[0]
            .pool
            .static_reservations
            .insert("bob".into(), "10.9.0.51".into());
        let mut same_map = candidate.clone();
        same_map.profiles[0].pool.static_reservations.clear();
        same_map.profiles[0]
            .pool
            .static_reservations
            .insert("bob".into(), "10.9.0.51".into());
        same_map.profiles[0]
            .pool
            .static_reservations
            .insert("alice".into(), "10.9.0.50".into());
        assert!(changed_live_profile_settings(&candidate, &same_map, &live).is_empty());

        candidate = startup.clone();
        candidate.profiles[1].enabled = true;
        assert_ne!(enabled_profile_names(&candidate), live);

        candidate = startup.clone();
        candidate.auth.brute_force.max_attempts += 1;
        assert!(sighup_startup_only_fields(&startup, &candidate).is_empty());
        candidate.auth.require_client_key_proof = !startup.auth.require_client_key_proof;
        candidate.auth.bind_static_to_session = !startup.auth.bind_static_to_session;
        candidate.logging.level = "debug".into();
        candidate.logging.file = Some("/var/log/qeli/alternate.log".into());
        candidate.logging.time_format = "none".into();
        assert_eq!(
            sighup_startup_only_fields(&startup, &candidate),
            vec![
                "auth.require_client_key_proof",
                "auth.bind_static_to_session",
                "logging.level",
                "logging.file",
                "logging.time_format",
            ]
        );
        candidate = startup.clone();
        candidate.logging.format = "json".into();
        assert_eq!(
            sighup_startup_only_fields(&startup, &candidate),
            vec!["logging.format"]
        );
    }

    #[tokio::test]
    async fn supervisor_sighup_preserves_panel_lockouts_and_forwards_valid_users() {
        use crate::config::users::UserEntry;
        let dir = std::env::temp_dir().join(format!(
            "qeli-supervisor-hup-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut candidate = ServerConfig::default();
        candidate.auth.users_file = dir.join("users.conf").to_string_lossy().into_owned();
        candidate.profiles.push(ProfileConfig::baseline());
        let mut state = test_api_state(candidate.clone(), &path);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        Arc::get_mut(&mut state).unwrap().worker_tx = Some(tx.clone());
        let before = state.failed_auth.lock().await.thresholds();
        let address = ip("198.51.100.7");
        for _ in 0..before.1 {
            state
                .failed_auth
                .lock()
                .await
                .record_failure("admin", address);
        }
        assert!(state.failed_auth.lock().await.user_tarpit("admin") > Duration::ZERO);
        candidate.auth.brute_force.max_attempts = 2;
        candidate.auth.users.push(UserEntry {
            username: "alice".into(),
            password_hash: "$argon2id$x".into(),
            ..Default::default()
        });
        candidate.profiles[0].tun.mtu = 0;
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert!(rx.try_recv().is_err());
        assert!(state.users_db.read().await.users.is_empty());
        candidate.profiles[0].tun.mtu = 1400;
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::ReloadUsers)));
        assert_eq!(state.users_db.read().await.users[0].username, "alice");
        assert_eq!(state.failed_auth.lock().await.thresholds(), before);
        assert!(state.failed_auth.lock().await.user_tarpit("admin") > Duration::ZERO);
        tx.try_send(WorkerCmd::Restart(
            read_config_source(&path).unwrap().seal_startup().unwrap(),
        ))
        .unwrap();
        reload_on_sighup(&state).await;
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::Restart(_))));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn sighup_rejects_invalid_profile_or_users_before_changing_auth_state() {
        use crate::config::users::UserEntry;
        let dir = std::env::temp_dir().join(format!(
            "qeli-sighup-validation-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let users = dir.join("users.conf");
        let mut startup = ServerConfig::default();
        startup.auth.users_file = users.to_string_lossy().into_owned();
        let state = test_api_state(startup.clone(), &path);
        let mut candidate = startup;
        candidate.auth.brute_force.max_attempts = 2;
        candidate.auth.users.push(UserEntry {
            username: "alice".into(),
            password_hash: "$argon2id$x".into(),
            ..Default::default()
        });
        let mut profile = ProfileConfig::baseline();
        profile.name = "edge".into();
        profile.tun.mtu = 0;
        candidate.profiles.push(profile);
        assert!(validate_profiles(&candidate).is_err());
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert!(state.users_db.read().await.users.is_empty());
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 5);

        candidate.profiles[0].tun.mtu = 1400;
        assert!(validate_profiles(&candidate).is_ok());
        candidate.auth.users.clear();
        std::fs::write(
            &users,
            "[user:alice]\npassword_hash = x\nmax_sessions = invalid\n",
        )
        .unwrap();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert!(state.users_db.read().await.users.is_empty());
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 5);

        std::fs::remove_file(&users).unwrap();
        candidate.auth.users.push(UserEntry {
            username: "alice".into(),
            password_hash: "$argon2id$x".into(),
            ..Default::default()
        });
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert_eq!(state.users_db.read().await.users[0].username, "alice");
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn sighup_keeps_auth_state_when_users_path_changes_or_config_becomes_untrusted() {
        use crate::config::users::UserEntry;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-sighup-users-path-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let original = dir.join("original-users.conf");
        let redirected = dir.join("redirected-users.conf");
        let mut startup = ServerConfig::default();
        startup.auth.users_file = original.to_string_lossy().into_owned();
        let state = test_api_state(startup.clone(), &path);
        let mut candidate = startup;
        candidate.profiles.push(ProfileConfig::baseline());
        candidate.auth.brute_force.max_attempts = 2;
        candidate.auth.users.push(UserEntry {
            username: "alice".into(),
            password_hash: "$argon2id$x".into(),
            ..Default::default()
        });
        candidate.auth.users_file = redirected.to_string_lossy().into_owned();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        reload_on_sighup(&state).await;
        assert!(state.users_db.read().await.users.is_empty());
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 5);
        assert!(!redirected.exists());

        candidate.auth.users_file = original.to_string_lossy().into_owned();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        reload_on_sighup(&state).await;
        assert!(state.users_db.read().await.users.is_empty());
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 5);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        reload_on_sighup(&state).await;
        assert_eq!(state.users_db.read().await.users[0].username, "alice");
        assert_eq!(state.failed_auth.lock().await.thresholds().1, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_users_loader_allows_only_a_truly_missing_first_run_file() {
        let path =
            std::env::temp_dir().join(format!("qeli-runtime-users-{}.conf", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mut config = ServerConfig::default();
        config.auth.users_file = path.to_string_lossy().into_owned();
        assert!(load_users_db(&config).is_err());
        assert!(load_users_db_for_runtime(&config)
            .expect("missing first-run file must become an empty database")
            .users
            .is_empty());

        std::fs::write(
            &path,
            "[user:alice]\npassword_hash = x\nmax_sessions = invalid\n",
        )
        .unwrap();
        assert!(
            load_users_db_for_runtime(&config).is_err(),
            "an existing malformed file must never collapse to an empty ACL"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn profile_reservations_only_override_legacy_on_their_profile_and_family() {
        use crate::config::server::{IpMode, ProfileConfig};
        use crate::config::users::UserEntry;

        let mut first = ProfileConfig::baseline();
        first.name = "first".into();
        first.tun.ip_mode = IpMode::Dual;
        first.tun.ipv6_address = Some("fd71:e1:1234:1::1".into());
        first.pool.ipv6.cidr = "fd71:e1:1234:1::/64".into();
        first
            .pool
            .static_reservations
            .insert("alice".into(), "10.9.0.11".into());
        let mut second = first.clone();
        second.name = "second".into();
        second.pool.static_reservations.clear();
        let mut config = ServerConfig {
            profiles: vec![first, second],
            ..Default::default()
        };
        let users = UsersDb {
            users: vec![UserEntry {
                username: "alice".into(),
                enabled: true,
                static_ip: Some("10.9.0.10".into()),
                static_ipv6: Some("fd71:e1:1234:1::10".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_static_address_sources(&config, &users).unwrap();
        config.profiles[1].tun.address = "10.10.0.1".into();
        config.profiles[1].pool.cidr = "10.10.0.0/24".into();
        assert!(validate_static_address_sources(&config, &users).is_err());
        config.profiles[1]
            .pool
            .static_reservations
            .insert("alice".into(), "10.10.0.11".into());
        validate_static_address_sources(&config, &users).unwrap();
        config.profiles[1].tun.ipv6_address = Some("fd71:e1:1234:2::1".into());
        config.profiles[1].pool.ipv6.cidr = "fd71:e1:1234:2::/64".into();
        assert!(validate_static_address_sources(&config, &users).is_err());
        config.profiles[1]
            .pool
            .ipv6
            .static_reservations
            .insert("alice".into(), "fd71:e1:1234:2::11".into());
        validate_static_address_sources(&config, &users).unwrap();
    }

    #[test]
    fn static_user_addresses_and_profile_reservations_are_validated_together() {
        use crate::config::server::{IpMode, ProfileConfig};
        use crate::config::users::UserEntry;

        let mut profile = ProfileConfig::baseline();
        profile.name = "edge".into();
        profile.tun.ip_mode = IpMode::Dual;
        profile.tun.ipv6_address = Some("fd71:e1:1234:1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1:1234:1::/64".into();
        profile
            .pool
            .static_reservations
            .insert("alice".into(), "10.9.0.50".into());
        profile
            .pool
            .static_reservations
            .insert("bob".into(), "10.9.0.51".into());
        profile
            .pool
            .ipv6
            .static_reservations
            .insert("alice".into(), "fd71:e1:1234:1::50".into());
        profile
            .pool
            .ipv6
            .static_reservations
            .insert("bob".into(), "fd71:e1:1234:1::51".into());
        let config = ServerConfig {
            profiles: vec![profile],
            ..Default::default()
        };

        let same_owner_same_address = UsersDb {
            users: vec![UserEntry {
                username: "alice".into(),
                enabled: true,
                static_ip: Some("10.9.0.50".into()),
                static_ipv6: Some("fd71:e1:1234:1::50".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_static_address_sources(&config, &same_owner_same_address)
            .expect("the two sources may repeat the same assignment");

        let overrides_own_reservation = UsersDb {
            users: vec![UserEntry {
                username: "alice".into(),
                enabled: true,
                static_ip: Some("10.9.0.60".into()),
                static_ipv6: Some("fd71:e1:1234:1::60".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_static_address_sources(&config, &overrides_own_reservation)
            .expect("profile reservations override the legacy addresses for both families");

        let steals_another_reservation = UsersDb {
            users: vec![UserEntry {
                username: "charlie".into(),
                enabled: true,
                static_ipv6: Some("fd71:e1:1234:1::51".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = validate_static_address_sources(&config, &steals_another_reservation)
            .unwrap_err()
            .to_string();
        assert!(error.contains("reservation.bob"), "{error}");

        let mut restricted = steals_another_reservation;
        restricted.users[0].profiles = vec!["other-profile".into()];
        validate_static_address_sources(&config, &restricted)
            .expect("a user forbidden on this profile cannot consume its reservations");

        let duplicate_ipv4 = UsersDb {
            users: vec![
                UserEntry {
                    username: "charlie".into(),
                    enabled: true,
                    static_ip: Some("10.9.0.80".into()),
                    ..Default::default()
                },
                UserEntry {
                    username: "dave".into(),
                    enabled: true,
                    static_ip: Some("10.9.0.80".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let error = validate_static_address_sources(&config, &duplicate_ipv4)
            .unwrap_err()
            .to_string();
        assert!(error.contains("both request static_ip"), "{error}");

        let duplicate_ipv6 = UsersDb {
            users: vec![
                UserEntry {
                    username: "charlie".into(),
                    enabled: true,
                    static_ipv6: Some("fd71:e1:1234:1::80".into()),
                    ..Default::default()
                },
                UserEntry {
                    username: "dave".into(),
                    enabled: true,
                    static_ipv6: Some("fd71:e1:1234:1::80".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let error = validate_static_address_sources(&config, &duplicate_ipv6)
            .unwrap_err()
            .to_string();
        assert!(error.contains("both request static_ipv6"), "{error}");

        let outside_pool = UsersDb {
            users: vec![UserEntry {
                username: "charlie".into(),
                enabled: true,
                static_ip: Some("10.10.0.7".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = validate_static_address_sources(&config, &outside_pool)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not assignable in pool.cidr"), "{error}");

        let outside_ipv6_pool = UsersDb {
            users: vec![UserEntry {
                username: "charlie".into(),
                enabled: true,
                static_ipv6: Some("fd71:e1:9999::7".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = validate_static_address_sources(&config, &outside_ipv6_pool)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not assignable in pool.ipv6.cidr"),
            "{error}"
        );

        let mut excluded_config = config.clone();
        excluded_config.profiles[0]
            .pool
            .exclude
            .push("10.9.0.70".into());
        excluded_config.profiles[0]
            .pool
            .ipv6
            .exclude
            .push("fd71:e1:1234:1::70".into());
        let excluded = UsersDb {
            users: vec![UserEntry {
                username: "charlie".into(),
                enabled: true,
                static_ip: Some("10.9.0.70".into()),
                static_ipv6: Some("fd71:e1:1234:1::70".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = validate_static_address_sources(&excluded_config, &excluded)
            .unwrap_err()
            .to_string();
        assert!(error.contains("pool.exclude"), "{error}");
    }
}
