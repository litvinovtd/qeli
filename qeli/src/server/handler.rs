use crate::crypto::{
    build_server_auth_message, derive_keys, derive_keys_bound, derive_keys_hybrid,
    derive_keys_hybrid_bound, handshake_transcript_hash, Keypair,
};
use crate::crypto::{
    derive_session_material, derive_session_material_bound, derive_session_material_hybrid,
    derive_session_material_hybrid_bound,
};
use crate::protocol::obfs::SplitStream;
use crate::protocol::stream_io::WriteAllFlush;
use crate::protocol::{
    read_record, read_tls_record, FakeTlsHandshake, Framing, Obfuscator, PacketCodec,
};
use crate::server::{
    lock_or_recover, ExitAccess, ProfileRuntime, ServerState, ServerTunPacket, TunIngress,
};
#[cfg(feature = "experimental-roaming")]
use crate::transport_core::buffer_pool::{BufferPool, PooledBuffer};
#[cfg(feature = "experimental-roaming")]
use crate::transport_core::tcp_roaming::{
    CommitOutcome, DetachOutcome, DetachReason, LifecycleError, OrphanLimiter, ReapTicket,
    ResumeReservation, SessionLifecycle,
};
use anyhow::Context as _;
use rand::prelude::*;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

#[cfg(feature = "experimental-roaming")]
type HandshakeResumeSecret = zeroize::Zeroizing<[u8; 32]>;
#[cfg(not(feature = "experimental-roaming"))]
type HandshakeResumeSecret = ();

/// Default fallback heartbeat interval when none is configured.
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 30_000;
#[cfg(feature = "experimental-roaming")]
const TCP_RESUME_COMMIT_TIMEOUT: Duration =
    Duration::from_secs(crate::protocol::roaming::TCP_RESUME_SERVER_COMMIT_TIMEOUT_SECS);
#[cfg(feature = "experimental-roaming")]
const TCP_CARRIER_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(feature = "experimental-roaming")]
const TCP_CARRIER_DRAIN_WAIT: Duration =
    TCP_CARRIER_DRAIN_TIMEOUT.saturating_add(Duration::from_secs(2));

/// Per-session encrypted-record budget for server→client traffic. The pool is shared by
/// every bonded stream, so multipath cannot multiply queued memory by its stream count.
const SERVER_WIRE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const SERVER_WIRE_RECORD_OVERHEAD: usize = crate::protocol::packet::TLS_RECORD_HEADER
    + crate::protocol::packet::NONCE_SIZE
    + crate::protocol::packet::COUNTER_SIZE
    + crate::protocol::packet::TAG_SIZE
    + 2;

/// Size a server-owned outbound record for what this profile can actually emit. A 1400-byte
/// TUN must not reserve the protocol's ~16 KiB absolute receive ceiling for every queued packet:
/// doing that reduced a 4 MiB pool to 251 records (about 5 ms at lab throughput) and caused
/// avoidable inner-TCP retransmits. Cover and heartbeat maxima participate because UDP uses the
/// same pool for them. The absolute wire ceiling remains unchanged.
pub(crate) fn server_wire_buffer_capacity(pcfg: &crate::config::server::ProfileConfig) -> usize {
    let mtu = usize::try_from(pcfg.tun.mtu)
        .unwrap_or(crate::protocol::packet::MAX_TUNNEL_MTU)
        .clamp(1, crate::protocol::packet::MAX_TUNNEL_MTU);
    let heartbeat = usize::from(pcfg.obfuscation.heartbeat.data_size_bytes).saturating_add(32);
    let cover = usize::from(pcfg.obfuscation.traffic_shaping.max_size);
    let inner_budget = mtu
        .max(heartbeat)
        .max(cover)
        .min(crate::protocol::packet::MAX_TUNNEL_MTU);
    SERVER_WIRE_RECORD_OVERHEAD + inner_budget
}

pub(crate) fn server_wire_pool(
    pcfg: &crate::config::server::ProfileConfig,
) -> std::io::Result<BufferPool> {
    let buffer_capacity = server_wire_buffer_capacity(pcfg);
    BufferPool::new_lazy(SERVER_WIRE_BUFFER_BYTES / buffer_capacity, buffer_capacity)
}

// Stream-bonding wire constants live in `crate::protocol` (shared with the
// client); re-export here so existing `server::handler::JOIN_*` paths still work.
pub use crate::protocol::{DEVICE_ID_LEN, JOIN_MAGIC, JOIN_TOKEN_LEN};

/// Token-bucket rate limiter shared by ALL bonded streams of one session.
///
/// The cap MUST be enforced on the aggregate: the old per-stream sleep let each
/// of N multipath streams throttle itself independently, so a client got ~N× its
/// limit. This bucket lives on [`SessionShared`] and is consumed by every stream's
/// writer (TCP) and the single UDP writer alike. `consume` carries a deficit
/// (tokens can go negative) so bursts still average to `limit_mbps` over time.
pub struct RateBucket {
    state: std::sync::Mutex<RateState>,
}

/// Independent aggregate upload/download budgets for one logical session.
///
/// A single shared bucket would cap the sum of both directions. A per-user
/// `limit_mbps` instead applies to each direction concurrently, while every
/// bonded stream in that direction still shares one aggregate allowance.
#[derive(Clone)]
pub struct DirectionalRateBuckets {
    pub upload: Arc<RateBucket>,
    pub download: Arc<RateBucket>,
}

impl Default for DirectionalRateBuckets {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectionalRateBuckets {
    pub fn new() -> Self {
        Self {
            upload: Arc::new(RateBucket::new()),
            download: Arc::new(RateBucket::new()),
        }
    }
}

struct RateState {
    /// Available send budget in bits (may be negative — a carried deficit).
    tokens: f64,
    last: Instant,
}

impl Default for RateBucket {
    fn default() -> Self {
        Self::new()
    }
}

impl RateBucket {
    pub fn new() -> Self {
        RateBucket {
            state: std::sync::Mutex::new(RateState {
                tokens: 0.0,
                last: Instant::now(),
            }),
        }
    }

    /// Account `bits` against a `limit_mbps` cap (0 = unlimited → no delay) and
    /// return how long to sleep before sending. Token accumulation is capped at one
    /// second so an idle session can't bank an unbounded burst. The returned sleep
    /// includes ALL outstanding reservations, including other bonded streams.
    pub fn consume(&self, bits: u64, limit_mbps: u32) -> Duration {
        if limit_mbps == 0 {
            return Duration::ZERO;
        }
        let limit_bps = limit_mbps as f64 * 1_000_000.0;
        let mut s = lock_or_recover(&self.state, "RateBucket::consume");
        let now = Instant::now();
        let refill = now.duration_since(s.last).as_secs_f64() * limit_bps;
        s.tokens = (s.tokens + refill).min(limit_bps);
        s.last = now;
        s.tokens -= bits as f64;
        if s.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-s.tokens / limit_bps)
        }
    }
}

#[cfg(feature = "experimental-roaming")]
pub(crate) struct TerminalManagementWrite {
    pub(crate) frames: Vec<Vec<u8>>,
    pub(crate) repetitions: usize,
    /// Completes only after the writer attempted every frame on the live carrier.
    pub(crate) sent: tokio::sync::oneshot::Sender<bool>,
}

/// One bonded connection within a [`SessionShared`]. Each stream has its own
/// independent crypto (its connection did its own key exchange) and its own write
/// channel; outgoing packets are striped across streams round-robin.
pub struct StreamHandle {
    /// Stable protocol slot.  The transport id changes on handover; this id does not.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) logical_slot_id: u32,
    /// Scheduler visibility, mutated only while the session's `streams` lock is held.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) ready: bool,
    pub stream_id: u64,
    #[cfg(target_os = "linux")]
    pub(super) tcp_sample: Option<super::tcp_slot::SlotSample>,
    pub codec: Arc<std::sync::Mutex<PacketCodec>>,
    pub(crate) writer: mpsc::Sender<PooledBuffer>,
    /// Priority lane for terminal management. It cannot be trapped behind data backlog.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) terminal_management: mpsc::Sender<TerminalManagementWrite>,
    pub kick_tx: mpsc::Sender<()>,
    /// Replaced carriers finish queued records and half-close before retirement.
    /// Revocation still uses the immediate kick/shutdown lanes below.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) retire_tx: tokio::sync::watch::Sender<bool>,
    /// Stops the READER half. `kick_tx` only reaches the writer, so a kicked or
    /// superseded client kept uploading into the TUN until it chose to close the
    /// socket — and the reaper tasks that would have timed it out live in the
    /// writer loop, so nothing bounded it either. Worse after the IP is handed to
    /// the next client: the stale reader keeps injecting packets sourced as an
    /// address that now belongs to someone else.
    ///
    /// `watch` rather than a oneshot/Notify because its value persists: a shutdown
    /// raised before the reader parks is still observed, so there is no lost-wakeup
    /// race with a client that is mid-`read_record`.
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
}

#[cfg(feature = "experimental-roaming")]
impl StreamHandle {
    fn retire(&mut self) -> tokio::sync::watch::Receiver<bool> {
        let finished = self.retire_tx.subscribe();
        self.ready = false;
        let _ = self.retire_tx.send(true);
        finished
    }
}

#[cfg(feature = "experimental-roaming")]
async fn tcp_retirement_deadline(
    mut receiver: tokio::sync::watch::Receiver<bool>,
    budget: Duration,
) {
    if receiver.wait_for(|retired| *retired).await.is_err() {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(budget).await;
}

#[cfg(feature = "experimental-roaming")]
async fn wait_for_tcp_carrier_drain(
    mut receiver: tokio::sync::watch::Receiver<bool>,
    budget: Duration,
) -> bool {
    // The sole sender belongs to the old StreamHandle and is dropped only after
    // both halves have stopped and detach_stream has removed that exact carrier.
    tokio::time::timeout(budget, async { while receiver.changed().await.is_ok() {} })
        .await
        .is_ok()
}

#[cfg(feature = "experimental-roaming")]
pub(crate) struct TcpRoamingSession {
    lifecycle: std::sync::Mutex<SessionLifecycle>,
    drain_changed: tokio::sync::watch::Sender<()>,
    drain_waiter: tokio::sync::Mutex<()>,
    resume_secret: zeroize::Zeroizing<[u8; 32]>,
    limiter: Arc<std::sync::Mutex<OrphanLimiter>>,
    initial_transport_attached: std::sync::atomic::AtomicBool,
    retained_bytes: usize,
    handover_enabled: bool,
    #[cfg(target_os = "linux")]
    slot_health: std::sync::Mutex<super::tcp_slot::Health>,
    #[cfg(target_os = "linux")]
    probe_enabled: std::sync::atomic::AtomicBool,
}
#[cfg(feature = "experimental-roaming")]
#[derive(Clone, Copy)]
struct TcpRoamingPolicy {
    grace: Duration,
    handover_enabled: bool,
}

#[cfg(feature = "experimental-roaming")]
impl TcpRoamingSession {
    fn new(
        session_id: u64,
        locator: [u8; crate::protocol::roaming::SESSION_LOCATOR_LEN],
        max_slots: u32,
        primary_transport: u64,
        resume_secret: HandshakeResumeSecret,
        limiter: Arc<std::sync::Mutex<OrphanLimiter>>,
        policy: TcpRoamingPolicy,
    ) -> Result<Self, LifecycleError> {
        Ok(Self {
            lifecycle: std::sync::Mutex::new(SessionLifecycle::new(
                session_id,
                locator,
                max_slots,
                policy.grace,
                primary_transport,
            )?),
            drain_changed: tokio::sync::watch::Sender::new(()),
            drain_waiter: tokio::sync::Mutex::new(()),
            resume_secret,
            limiter,
            initial_transport_attached: std::sync::atomic::AtomicBool::new(false),
            // The fixed encrypted-record pool dominates retained session memory and is shared
            // by all streams.  Count the complete allocation, not only currently checked-out
            // records, so the profile-wide byte cap is conservative and deterministic.
            retained_bytes: SERVER_WIRE_BUFFER_BYTES,
            handover_enabled: policy.handover_enabled,
            #[cfg(target_os = "linux")]
            slot_health: Default::default(),
            #[cfg(target_os = "linux")]
            probe_enabled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(target_os = "linux")]
    fn ready_carrier(&self, slot: u32) -> Option<u64> {
        lock_or_recover(&self.lifecycle, "tcp_slot::ready_carrier").ready_transport(slot)
    }

    fn mark_initial_transport_attached(&self) {
        self.initial_transport_attached
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn begin_resume(
        &self,
        join: &crate::protocol::roaming::TcpResumeJoin,
        transcript_hash: &[u8; 32],
    ) -> Result<ResumeReservation, LifecycleError> {
        if !self
            .initial_transport_attached
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(LifecycleError::InitialTransportPending);
        }
        if join.input().is_handover() && !self.handover_enabled {
            return Err(LifecycleError::HandoverNotNegotiated);
        }
        lock_or_recover(&self.lifecycle, "TcpRoamingSession::begin_resume").begin_resume(
            join,
            transcript_hash,
            &self.resume_secret,
        )
    }

    fn commit_resume(
        &self,
        reservation: ResumeReservation,
        transport_id: u64,
    ) -> Result<CommitOutcome, LifecycleError> {
        let mut lifecycle = lock_or_recover(&self.lifecycle, "TcpRoamingSession::commit_resume");
        let mut limiter = lock_or_recover(&self.limiter, "TcpRoamingSession::commit_limiter");
        lifecycle.commit_resume(reservation, transport_id, &mut limiter)
    }

    async fn begin_resume_after_drain(
        &self,
        join: &crate::protocol::roaming::TcpResumeJoin,
        transcript_hash: &[u8; 32],
        budget: Duration,
    ) -> Result<ResumeReservation, LifecycleError> {
        // Subscribe before checking admission: a detach between SlotDraining
        // and changed().await must not leave the authenticated JOIN asleep.
        let mut changed = self.drain_changed.subscribe();
        match self.begin_resume(join, transcript_hash) {
            Err(LifecycleError::SlotDraining) => {}
            result => return result,
        }

        // SlotDraining is reported only after proof, slot and epoch validation.
        // Park at most one JOIN per session without burning its epoch or
        // reserving a stream. No lifecycle/registry lock spans this await.
        let _waiter = self
            .drain_waiter
            .try_lock()
            .map_err(|_| LifecycleError::ResumeBusy)?;
        tokio::time::timeout(budget, async {
            loop {
                match self.begin_resume(join, transcript_hash) {
                    Err(LifecycleError::SlotDraining) => {
                        changed
                            .changed()
                            .await
                            .map_err(|_| LifecycleError::Terminal)?;
                    }
                    result => return result,
                }
            }
        })
        .await
        .unwrap_or(Err(LifecycleError::SlotDraining))
    }

    fn abort_resume(&self, reservation: ResumeReservation) -> Option<ReapTicket> {
        lock_or_recover(&self.lifecycle, "TcpRoamingSession::abort_resume")
            .abort_resume(reservation)
            .ok()
            .flatten()
    }

    fn detach(
        &self,
        transport_id: u64,
        reason: DetachReason,
        now: Instant,
    ) -> Result<DetachOutcome, LifecycleError> {
        let outcome = {
            let mut lifecycle = lock_or_recover(&self.lifecycle, "TcpRoamingSession::detach");
            let mut limiter = lock_or_recover(&self.limiter, "TcpRoamingSession::detach_limiter");
            lifecycle.detach(transport_id, reason, now, self.retained_bytes, &mut limiter)
        };
        self.drain_changed.send_replace(());
        outcome
    }

    fn reap(&self, ticket: ReapTicket, now: Instant) -> bool {
        let mut lifecycle = lock_or_recover(&self.lifecycle, "TcpRoamingSession::reap");
        let mut limiter = lock_or_recover(&self.limiter, "TcpRoamingSession::reap_limiter");
        let reaped = lifecycle.reap(ticket, now, &mut limiter);
        if reaped {
            self.drain_changed.send_replace(());
        }
        reaped
    }

    fn revoke(&self) {
        let mut lifecycle = lock_or_recover(&self.lifecycle, "TcpRoamingSession::revoke");
        let mut limiter = lock_or_recover(&self.limiter, "TcpRoamingSession::revoke_limiter");
        lifecycle.revoke(&mut limiter);
        self.drain_changed.send_replace(());
    }

    fn close(&self) {
        let mut lifecycle = lock_or_recover(&self.lifecycle, "TcpRoamingSession::close");
        let mut limiter = lock_or_recover(&self.limiter, "TcpRoamingSession::close_limiter");
        lifecycle.close(&mut limiter);
        self.drain_changed.send_replace(());
    }
}

/// A client tunnel session, aggregating one or more bonded connections (streams)
/// behind ONE tun IP. With multipath off there is exactly one stream (identical
/// behaviour to the old single-connection model).
/// Decide the MTU the downlink must respect, given what a client reported (`0` = nothing)
/// and the profile's `tun.mtu`.
///
/// `None` means "nothing to enforce" and the caller skips the check entirely, so the hot path
/// is untouched for a client that never reported. Split out from
/// [`SessionShared::downlink_mtu`] so the policy is testable without building a session.
pub fn downlink_mtu_for(reported: u32, profile_mtu: i32) -> Option<u16> {
    if reported == 0 {
        return None;
    }
    let profile = u32::try_from(profile_mtu).unwrap_or(0);
    // A profile MTU of 0 or negative is not a real ceiling (it means "unset"), so a report
    // stands on its own there rather than being compared against nonsense.
    if profile != 0 && reported >= profile {
        return None;
    }
    u16::try_from(reported).ok()
}

/// Apply the address-family floor to a client-reported downlink MTU.
///
/// The control frame is shared by IPv4 and IPv6, so its parser deliberately accepts the IPv4
/// minimum of 576.  That value must never become an IPv6 next-hop MTU: IPv6 links are required
/// to expose at least 1280 bytes, and advertising anything smaller in Packet Too Big creates an
/// invalid PMTU state.  Keep the original IPv4 policy while making the packet family explicit at
/// the only point where it is known.
pub fn downlink_mtu_for_packet(
    reported: u32,
    profile_mtu: i32,
    version: crate::protocol::ip::IpVersion,
) -> Option<u16> {
    downlink_mtu_for(reported, profile_mtu).map(|mtu| match version {
        crate::protocol::ip::IpVersion::V4 => mtu,
        crate::protocol::ip::IpVersion::V6 => mtu.max(1280),
    })
}

/// Store a client-reported tunnel MTU, logging only when it actually changes.
///
/// A client sends its report once per session, but a reconnect or a re-probe can repeat it,
/// and a peer is free to send it as often as it likes — so the log is edge-triggered rather
/// than one line per frame. Shared by both transports: the TCP reader has the session in
/// hand, the UDP reader only the mirrored cell and the peer address.
pub fn note_path_mtu(cell: &AtomicU32, who: std::fmt::Arguments<'_>, mtu: u16) {
    let prev = cell.swap(u32::from(mtu), Ordering::Relaxed);
    if prev != u32::from(mtu) {
        if prev == 0 {
            log::info!("client {who} reported tunnel MTU {mtu}");
        } else {
            log::info!("client {who} reported tunnel MTU {mtu} (was {prev})");
        }
    }
}

/// Where a session's self-reported `(version, platform)` lives. Shared with the UDP data
/// plane, which holds the cell without holding the session.
pub type ClientInfoCell = Arc<std::sync::Mutex<Option<(String, String)>>>;

/// Record what a client says it is (see [`SessionShared::client_info`]). Logged once per
/// change — an operator watching a fleet upgrade wants that line, but a client that
/// resends the frame every reconnect-in-place must not spam the log.
///
/// `version` and `platform` MUST have come from [`crate::protocol::ctrl::parse_client_info`],
/// which is what guarantees they carry no control characters and cannot forge a log line.
pub fn note_client_info(
    cell: &std::sync::Mutex<Option<(String, String)>>,
    who: std::fmt::Arguments<'_>,
    version: &str,
    platform: &str,
) {
    let mut slot = lock_or_recover(cell, "note_client_info");
    let next = (version.to_string(), platform.to_string());
    if slot.as_ref() == Some(&next) {
        return;
    }
    log::info!("client {who} reports qeli {version} on {platform}");
    *slot = Some(next);
}

pub struct SessionShared {
    /// Published only after kernel routes and the primary AuthOK have committed.
    pub(crate) ndp_ready: std::sync::atomic::AtomicBool,
    #[cfg(feature = "experimental-peer-control")]
    pub(crate) peer_authorization: bool,
    #[cfg(feature = "experimental-peer-control")]
    pub(crate) peer_discovery: Option<super::peer_control::Discovery>,
    pub session_id: u64,
    pub username: String,
    pub(crate) usage_key: String,
    /// Per-device key (`username:hex(device_id)` or just `username`). Sessions are
    /// superseded by this, so multiple devices of one login coexist while the same
    /// device cleanly replaces its own old session on reconnect.
    pub device_key: String,
    /// Stable primary address used as the unique session-map key (IPv4 for dual stack,
    /// otherwise the only assigned family).
    pub client_ip: std::net::IpAddr,
    pub client_ipv4: Option<std::net::Ipv4Addr>,
    pub client_ipv6: Option<std::net::Ipv6Addr>,
    /// Source address of the PRIMARY (auth) connection — shown in list-clients.
    pub peer: SocketAddr,
    pub token: [u8; JOIN_TOKEN_LEN],
    pub max_streams: u32,
    /// Fixed-budget encrypted-record storage shared by every bonded writer in this session.
    /// A checked-out allocation returns here only after the socket writer drops it.
    pub(crate) wire_pool: BufferPool,
    /// Active bonded streams; outgoing traffic is flow-pinned across them
    /// (see [`SessionShared::pick_stream`]).
    pub streams: std::sync::Mutex<Vec<StreamHandle>>,
    /// Present only after authenticated capability negotiation in an experimental build.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) tcp_roaming: Option<TcpRoamingSession>,
    /// True only after authenticated bidirectional CONTROL_V2 negotiation on a TCP session.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) tcp_control_v2: bool,
    /// Authenticated server-to-client KICK/NOTICE support. Kept independent from roaming so
    /// disabling path migration does not disable account and administrative control events.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) management_v1: bool,
    /// Datagram carriers repeat an identical logical event three times. The shared message id
    /// lets the bounded client reassembler deduplicate them while avoiding a lost UDP KICK.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) management_datagram: bool,
    /// End-to-end receipts for terminal KICK messages. A local writer send is not delivery.
    #[cfg(feature = "experimental-roaming")]
    pub(crate) management_acks:
        std::sync::Mutex<std::collections::HashMap<u32, tokio::sync::oneshot::Sender<()>>>,
    pub connected_at: Instant,
    pub bytes_sent: Arc<AtomicU64>,
    pub bytes_recv: Arc<AtomicU64>,
    /// Outbound packets dropped because the client writer channel was full — i.e.
    /// rate-limit / slow-client backpressure. Surfaced in `list-clients` so the
    /// loss is observable instead of silent.
    pub(crate) dropped: Arc<super::session_drops::SessionDropCounter>,
    pub bandwidth_limit_mbps: Arc<AtomicU32>,
    /// Independent aggregate (all-streams) upload/download token buckets. Each
    /// direction enforces `bandwidth_limit_mbps` across the whole session, not
    /// per stream, without consuming the other direction's allowance.
    pub rates: DirectionalRateBuckets,
    /// Aggregate server→client cover budget shared by all bonded TCP writers.
    pub(crate) cover_budget: crate::protocol::SharedCoverBudget,
    /// Effective mux configuration after authenticated PACKET_MUX_V1 negotiation.
    pub(crate) recordizer: Option<crate::config::RecordizerConfig>,

    /// Compiled `allowed_networks` (user's own, else the group's) — the destination
    /// ACL applied to every inner packet before it reaches the TUN. Empty =
    /// unrestricted, which is the documented default and costs nothing per packet.
    pub dst_acl: crate::server::acl::DstAcl,
    /// Which SOURCE addresses this session may claim (own IP + its iroute
    /// subnets). Without it an authenticated client could forge any source and
    /// walk past `client_to_client = false`.
    pub src_guard: crate::server::acl::SrcGuard,
    /// Per-family permission to use a registered client `/0` exit. Derived from this
    /// session's effective pushed routes, so the documented per-user `route = .../0`
    /// actually acts as authorization rather than a cosmetic config line.
    pub(crate) exit_access: ExitAccess,
    /// Tunnel MTU the client reported after probing its path, or 0 when it never told us
    /// (every pre-#13 client, and any client with probing off).
    ///
    /// The client discovers this AFTER the handshake and sends it as an in-tunnel control
    /// frame (see [`crate::protocol::ctrl`]). Without it the server sizes the downlink by
    /// the profile's `tun.mtu` alone, so on a path narrower than the profile every large
    /// packet we forward is dropped somewhere downstream with no signal — the connection
    /// establishes and then stalls on the first big transfer. 0 keeps the old behaviour
    /// exactly, which is what an old client must get. (Audit 2026-07-30, #13.)
    pub path_mtu: Arc<AtomicU32>,
    /// Set once this session has been revoked (kick, quota cut-off, supersede).
    ///
    /// The UDP data plane demultiplexes ingress from a PER-WORKER
    /// `HashMap<SocketAddr, UdpClient>`, while every control action operates on
    /// `profile.sessions.by_ip`. Those are two different registries, and nothing
    /// connected them: `kick_all` reached only the writer task, because the UDP
    /// `shutdown_tx` is a `watch` channel with no receiver by construction. So a kicked
    /// or over-quota client stopped RECEIVING but kept injecting packets into the TUN
    /// until the reaper expired it 30-45 s later — with its pool IP already released and
    /// possibly reassigned to somebody else, which defeats `client_to_client = false`
    /// and misattributes traffic in NAT and the logs. This flag is the missing link: it
    /// lives in the session both registries point at, `kick_all` raises it, and the UDP
    /// receive loop drops (and forgets) the peer the moment it sees it.
    /// (Audit 2026-07-27, A1/A2/A3.)
    pub revoked: Arc<std::sync::atomic::AtomicBool>,
    /// Set by authenticated CLOSE_SESSION before the bonded stream tasks are stopped. Unlike
    /// revocation this is an orderly terminal state and must never enter roaming grace.
    pub closing: Arc<std::sync::atomic::AtomicBool>,
    /// `(version, platform)` the client reported about itself over the tunnel, so
    /// `list-clients` and the panel can answer "which build is this session running?".
    /// `None` for every client that predates the report, and for anything that failed
    /// validation.
    ///
    /// SELF-REPORTED. Validated for shape only (see [`crate::protocol::ctrl`]); it is a
    /// label for the operator, never an input to any decision about the session.
    ///
    /// `Arc` for the same reason as [`Self::path_mtu`]: the UDP data plane holds the cell
    /// directly on its per-worker `UdpClient` and never has the session in hand.
    pub client_info: ClientInfoCell,
}

impl SessionShared {
    pub fn assigned_addresses(&self) -> impl Iterator<Item = std::net::IpAddr> + '_ {
        self.client_ipv4
            .map(std::net::IpAddr::V4)
            .into_iter()
            .chain(self.client_ipv6.map(std::net::IpAddr::V6))
    }

    /// The MTU the downlink to this client must respect: the profile's `tun.mtu` narrowed
    /// by whatever the client reported, if anything.
    ///
    /// Returns `None` when there is nothing to enforce — no report, or a report that is not
    /// narrower than the profile — so the hot path can skip the check entirely and behave
    /// bit-for-bit as it did before #13.
    pub fn downlink_mtu(
        &self,
        profile_mtu: i32,
        version: crate::protocol::ip::IpVersion,
    ) -> Option<u16> {
        downlink_mtu_for_packet(self.path_mtu.load(Ordering::Relaxed), profile_mtu, version)
    }

    /// Record a client's reported tunnel MTU (see [`note_path_mtu`]).
    pub fn note_path_mtu(&self, mtu: u16) {
        note_path_mtu(
            &self.path_mtu,
            format_args!(
                "'{}' ({})",
                crate::util::log_identity(&self.username),
                self.client_ip
            ),
            mtu,
        );
    }

    /// Record what this client says it is (see [`note_client_info`]).
    pub fn note_client_info(&self, version: &str, platform: &str) {
        note_client_info(
            &self.client_info,
            format_args!(
                "'{}' ({})",
                crate::util::log_identity(&self.username),
                self.client_ip
            ),
            version,
            platform,
        );
    }

    /// `(version, platform)` as reported, for the control socket. See [`note_client_info`].
    pub fn reported_client(&self) -> Option<(String, String)> {
        lock_or_recover(&self.client_info, "reported_client").clone()
    }

    /// Pick the available writer for an outgoing flow. Evaluate its hash only
    /// when the stream selection needs it.
    pub(super) fn pick_stream(
        &self,
        flow_hash: impl FnOnce() -> u64,
    ) -> Option<mpsc::Sender<PooledBuffer>> {
        let streams = lock_or_recover(&self.streams, "pick_stream");
        #[cfg(feature = "experimental-roaming")]
        if self.tcp_roaming.is_some() {
            let ready = streams.iter().filter(|stream| stream.ready);
            let ready_count = ready.clone().count();
            if ready_count == 0 {
                return None;
            }
            let width = self.max_streams.max(1);
            let desired = (flow_hash() % u64::from(width)) as u32;
            let selected = streams
                .iter()
                .filter(|stream| stream.ready)
                .find(|stream| stream.logical_slot_id == desired)
                .or_else(|| {
                    // Walk clockwise through stable slot ids. Adding/removing another slot does
                    // not renumber the survivors, so only flows owned by an unavailable slot move.
                    streams
                        .iter()
                        .filter(|stream| stream.ready)
                        .min_by_key(|stream| {
                            let slot = stream.logical_slot_id % width;
                            (slot + width - desired) % width
                        })
                })?;
            return Some(selected.writer.clone());
        }

        // Preserve the exact legacy scheduler for normal and feature-disabled sessions. Merely
        // compiling roaming support must not alter stream selection for existing clients.
        let stream = match streams.as_slice() {
            [] => return None,
            [only] => only,
            streams => &streams[(flow_hash() % streams.len() as u64) as usize],
        };
        Some(stream.writer.clone())
    }

    /// Count a routed plaintext packet once when its writer accepts it. This is
    /// shared by TCP and UDP and excludes carrier overhead and protocol control traffic.
    pub(super) fn queue_downlink(
        &self,
        writer: &mpsc::Sender<PooledBuffer>,
        packet: PooledBuffer,
    ) -> bool {
        let len = packet.len() as u64;
        if writer.try_send(packet).is_ok() {
            self.bytes_sent.fetch_add(len, Ordering::Relaxed);
            true
        } else {
            self.dropped.record(1);
            false
        }
    }

    /// Queue one authenticated management event on every live carrier. CONTROL_V2 frames
    /// use the ordinary bounded queue for advisory NOTICE, while terminal KICK uses a priority
    /// lane and waits for an authenticated client ACK. A false return means the peer is legacy,
    /// no live writer sent the event, or the peer did not acknowledge it before the deadline;
    /// callers must still enforce their local revocation decision.
    #[cfg(feature = "experimental-roaming")]
    pub async fn send_management(
        &self,
        event: &crate::protocol::control_v2::ManagementEvent,
    ) -> bool {
        self.deliver_management(event, false).await
    }

    /// After local policy revocation the writer can still send the terminal reason.
    /// UDP no longer processes client acknowledgements for a revoked session.
    #[cfg(feature = "experimental-roaming")]
    pub(super) async fn send_enforced_kick(&self, reason: super::notify::AccountDisconnect) {
        use crate::protocol::control_v2::KickReason;
        let (reason, message) = match reason {
            super::notify::AccountDisconnect::OverQuota => {
                (KickReason::QuotaExceeded, "Data quota exceeded")
            }
            super::notify::AccountDisconnect::Expired => {
                (KickReason::AccountExpired, "Account expired")
            }
            super::notify::AccountDisconnect::AccessRevoked => {
                (KickReason::Administrative, "Session revoked")
            }
        };
        self.send_revoked_kick(reason, message, false).await;
    }

    #[cfg(feature = "experimental-roaming")]
    pub(super) async fn send_administrative_kick(&self, reconnect_allowed: bool) {
        self.send_revoked_kick(
            crate::protocol::control_v2::KickReason::Administrative,
            if reconnect_allowed {
                "Session closed by the server administrator"
            } else {
                "Disconnected by the server administrator"
            },
            reconnect_allowed,
        )
        .await;
    }

    #[cfg(feature = "experimental-roaming")]
    async fn send_revoked_kick(
        &self,
        reason: crate::protocol::control_v2::KickReason,
        message: &str,
        reconnect_allowed: bool,
    ) {
        use crate::protocol::control_v2::{Kick, ManagementEvent};
        let event = ManagementEvent::Kick(Kick {
            reason,
            message: message.to_string(),
            reconnect_allowed,
        });
        let _ = self.deliver_management(&event, true).await;
    }

    #[cfg(feature = "experimental-roaming")]
    async fn deliver_management(
        &self,
        event: &crate::protocol::control_v2::ManagementEvent,
        locally_revoked: bool,
    ) -> bool {
        if !self.management_v1 || (self.is_revoked() && !locally_revoked) {
            return false;
        }
        let message_id: u32 = rand::random();
        let frames = match crate::protocol::control_v2::management_frames(event, message_id) {
            Ok(frames) => frames,
            Err(error) => {
                log::error!("refusing invalid outbound CONTROL_V2 management event: {error}");
                return false;
            }
        };
        if matches!(event, crate::protocol::control_v2::ManagementEvent::Kick(_)) {
            let ack_receiver = if locally_revoked {
                None
            } else {
                let (ack_sender, ack_receiver) = tokio::sync::oneshot::channel();
                let mut pending = lock_or_recover(&self.management_acks, "send_management_acks");
                // A random collision must not replace an in-flight terminal receipt.
                if pending.contains_key(&message_id) {
                    log::warn!("terminal management message-id collision; refusing delivery");
                    return false;
                }
                pending.insert(message_id, ack_sender);
                Some(ack_receiver)
            };
            let writers = lock_or_recover(&self.streams, "send_terminal_management")
                .iter()
                .filter(|stream| stream.ready)
                .map(|stream| stream.terminal_management.clone())
                .collect::<Vec<_>>();
            let repetitions = if self.management_datagram { 3 } else { 1 };
            let mut receipts = Vec::with_capacity(writers.len());
            for writer in writers {
                let (sent, receipt) = tokio::sync::oneshot::channel();
                let write = TerminalManagementWrite {
                    frames: frames.clone(),
                    repetitions,
                    sent,
                };
                if writer.try_send(write).is_ok() {
                    receipts.push(receipt);
                }
            }
            if receipts.is_empty() {
                if ack_receiver.is_some() {
                    lock_or_recover(&self.management_acks, "send_management_acks")
                        .remove(&message_id);
                }
                return false;
            }
            let write_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut written = false;
            for receipt in receipts {
                if matches!(
                    tokio::time::timeout_at(write_deadline, receipt).await,
                    Ok(Ok(true))
                ) {
                    written = true;
                }
            }
            let Some(ack_receiver) = ack_receiver else {
                return written;
            };
            if !written {
                lock_or_recover(&self.management_acks, "send_management_acks").remove(&message_id);
                return false;
            }
            let acknowledged = matches!(
                tokio::time::timeout(Duration::from_secs(2), ack_receiver).await,
                Ok(Ok(()))
            );
            lock_or_recover(&self.management_acks, "send_management_acks").remove(&message_id);
            if !acknowledged {
                log::warn!(
                    "terminal management event for '{}' was written but not acknowledged",
                    crate::util::log_identity(&self.username)
                );
            }
            return acknowledged;
        }
        let writers = lock_or_recover(&self.streams, "send_management")
            .iter()
            .filter(|stream| stream.ready)
            .map(|stream| stream.writer.clone())
            .collect::<Vec<_>>();
        let mut accepted = false;
        let repetitions = if self.management_datagram { 3 } else { 1 };
        for writer in writers {
            for _ in 0..repetitions {
                for frame in &frames {
                    let Some(mut packet) = self.wire_pool.try_acquire() else {
                        log::debug!(
                            "management event dropped for one carrier: wire pool exhausted"
                        );
                        break;
                    };
                    if frame.len() > packet.capacity() {
                        log::error!("management event exceeds the negotiated writer buffer");
                        break;
                    }
                    packet.as_vec_mut().extend_from_slice(frame);
                    match writer.try_send(packet) {
                        Ok(()) => accepted = true,
                        Err(error) => {
                            log::debug!("management event could not be queued: {error}");
                            break;
                        }
                    }
                }
            }
        }
        accepted
    }

    #[cfg(feature = "experimental-roaming")]
    pub(crate) fn acknowledge_management(&self, message_id: u32) -> bool {
        let sender =
            lock_or_recover(&self.management_acks, "acknowledge_management").remove(&message_id);
        if let Some(sender) = sender {
            let _ = sender.send(());
            true
        } else {
            false
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn tcp_diagnostics(&self) -> serde_json::Value {
        let slots: Vec<_> = lock_or_recover(&self.streams, "tcp_slot::diagnostics")
            .iter()
            .filter(|stream| stream.ready)
            .filter_map(|stream| {
                stream
                    .tcp_sample
                    .map(|sample| sample.project(stream.logical_slot_id))
            })
            .collect();
        let outcome = self.tcp_roaming.as_ref().and_then(|roaming| {
            lock_or_recover(&roaming.slot_health, "tcp_slot::outcome").outcome()
        });
        serde_json::json!({"slots": slots, "outcome": outcome})
    }

    #[cfg(target_os = "linux")]
    fn observe_tcp_slot(&self, slot: u32, window: super::tcp_slot::DeliveryWindow) {
        let Some(roaming) = &self.tcp_roaming else {
            return;
        };
        if self.is_revoked()
            || self.bandwidth_limit_mbps.load(Ordering::Relaxed) != 0
            || !roaming.probe_enabled.load(Ordering::Relaxed)
            || roaming.ready_carrier(slot) != Some(window.carrier)
        {
            return;
        }
        let request =
            lock_or_recover(&roaming.slot_health, "tcp_slot::record").record(slot, window);
        let Some(request) = request else { return };
        let Ok(frame) = request.encode() else { return };
        // Send the request on another ready carrier. The slow socket may have
        // an arbitrarily long backlog. A failed request leaves that socket alone.
        let streams = lock_or_recover(&self.streams, "tcp_slot::request");
        for stream in streams
            .iter()
            .filter(|s| s.ready && s.logical_slot_id != slot)
        {
            let (sent, _) = tokio::sync::oneshot::channel();
            if stream
                .terminal_management
                .try_send(TerminalManagementWrite {
                    frames: vec![frame.clone()],
                    repetitions: 1,
                    sent,
                })
                .is_ok()
            {
                log::info!(
                    "TCP_SLOT_CANDIDATE_REQUEST session={} slot={slot}",
                    self.session_id
                );
                break;
            }
        }
    }

    /// Stop admitting data or new carriers before a policy kick is sent.
    pub(super) fn mark_revoked(&self) {
        let _streams = lock_or_recover(&self.streams, "mark_revoked");
        self.revoked
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// All streams' kick channels (used by control-plane kick / supersede).
    ///
    /// Also raises `revoked`, which is what actually stops the UDP INGRESS — the stream
    /// handles below only cover the TCP reader and the (UDP or TCP) writer. See the
    /// `revoked` field for why the two paths need separate treatment.
    pub fn kick_all(&self) {
        // Serialize revocation with try_add_stream. Whichever operation obtains the streams
        // lock first wins: an already-attached stream is kicked, while a later JOIN observes
        // revoked=true and is rejected. There is no window in which a stream can attach after
        // the kick snapshot and escape both mechanisms.
        let streams = lock_or_recover(&self.streams, "kick_all");
        self.revoked
            .store(true, std::sync::atomic::Ordering::Release);
        for s in streams.iter() {
            let _ = s.kick_tx.try_send(());
            // ...and the reader, which kick_tx never reached.
            let _ = s.shutdown_tx.send(true);
        }
        drop(streams);
        #[cfg(feature = "experimental-roaming")]
        if let Some(roaming) = &self.tcp_roaming {
            roaming.revoke();
        }
    }

    /// Orderly session shutdown requested by the authenticated peer. Publish the terminal flag
    /// before stopping streams so concurrent JOIN/resume admission fails closed and every detach
    /// observes CleanClose rather than incorrectly entering orphan grace.
    #[cfg(feature = "experimental-roaming")]
    fn close_all(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(feature = "experimental-roaming")]
        if let Some(roaming) = &self.tcp_roaming {
            roaming.close();
        }
        let streams = lock_or_recover(&self.streams, "close_all");
        for stream in streams.iter() {
            let _ = stream.kick_tx.try_send(());
            let _ = stream.shutdown_tx.send(true);
        }
    }

    /// True once this session has been kicked / cut off / superseded.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(feature = "experimental-roaming")]
    fn is_closing(&self) -> bool {
        self.closing.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Atomically attach a stream iff the session is live and under its `max_streams` cap.
    /// Revocation, the length check and the push are serialized by the same lock, so neither
    /// a concurrent kick nor N concurrent JOINs can race past the decision.
    fn try_add_stream(&self, h: StreamHandle, authenticated_resume_overflow: bool) -> bool {
        let mut streams = lock_or_recover(&self.streams, "try_add_stream");
        // An authenticated resume gets one temporary candidate above max_streams even without
        // make-before-break negotiation: after an asymmetric failure the server can still hold
        // the dead old carrier. SessionLifecycle::ResumeBusy bounds the overflow to one, and
        // commit immediately drains the obsolete carrier occupying the same stable slot.
        let limit = self.max_streams as usize + usize::from(authenticated_resume_overflow);
        if self.revoked.load(std::sync::atomic::Ordering::Acquire)
            || self.closing.load(std::sync::atomic::Ordering::Acquire)
            || streams.len() >= limit
        {
            return false;
        }
        streams.push(h);
        true
    }

    #[cfg(feature = "experimental-roaming")]
    fn activate_resume_stream(
        &self,
        new_transport: u64,
        outcome: CommitOutcome,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        let mut streams = lock_or_recover(&self.streams, "activate_resume_stream");
        if self.revoked.load(std::sync::atomic::Ordering::Acquire)
            || self.closing.load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }

        let mut old_finished = None;
        for stream in streams.iter_mut() {
            if stream.stream_id == new_transport {
                stream.ready = true;
            }
            if Some(stream.stream_id) == outcome.drain_transport {
                old_finished = Some(stream.retire());
            }
        }
        old_finished
    }

    #[cfg(feature = "experimental-roaming")]
    async fn begin_tcp_resume(
        &self,
        join: &crate::protocol::roaming::TcpResumeJoin,
        transcript_hash: &[u8; 32],
    ) -> Result<ResumeReservation, LifecycleError> {
        self.tcp_roaming
            .as_ref()
            .ok_or(LifecycleError::Terminal)?
            .begin_resume_after_drain(join, transcript_hash, TCP_CARRIER_DRAIN_WAIT)
            .await
    }

    /// Remove a stream by id; returns true if NO streams remain (session empty).
    fn remove_stream(&self, stream_id: u64) -> bool {
        let mut streams = lock_or_recover(&self.streams, "remove_stream");
        streams.retain(|s| s.stream_id != stream_id);
        streams.is_empty()
    }

    /// Active bonded streams (1 = single-link). Used by the panel clients view.
    pub fn stream_count(&self) -> usize {
        lock_or_recover(&self.streams, "stream_count").len()
    }
}

/// First post-handshake client message: AUTH (primary connection) or JOIN (a
/// secondary bonded stream presenting the session token).
enum FirstMessage {
    Auth {
        proof: [u8; 32],
        username: String,
        password: String,
        /// Stable per-device id (None = old client without one).
        device_id: Option<[u8; DEVICE_ID_LEN]>,
        /// Present only when this server advertised the authenticated extension.
        capabilities: Option<crate::protocol::capabilities::ClientCapabilities>,
    },
    Join {
        token: [u8; JOIN_TOKEN_LEN],
        stream_index: u8,
    },
    #[cfg(feature = "experimental-roaming")]
    Resume {
        join: crate::protocol::roaming::TcpResumeJoin,
    },
}

#[derive(Clone, Copy)]
enum StreamAttach {
    Primary,
    LegacyJoin {
        logical_slot_id: u32,
    },
    #[cfg(feature = "experimental-roaming")]
    Resume {
        reservation: ResumeReservation,
    },
}

impl StreamAttach {
    #[cfg(any(feature = "experimental-roaming", target_os = "linux"))]
    fn logical_slot_id(self) -> u32 {
        match self {
            Self::Primary => 0,
            Self::LegacyJoin { logical_slot_id } => logical_slot_id,
            #[cfg(feature = "experimental-roaming")]
            Self::Resume { reservation } => reservation.logical_slot_id(),
        }
    }

    #[cfg(feature = "experimental-roaming")]
    fn initially_ready(self) -> bool {
        #[cfg(feature = "experimental-roaming")]
        if matches!(self, Self::Resume { .. }) {
            return false;
        }
        true
    }

    fn authenticated_resume_overflow(self) -> bool {
        match self {
            #[cfg(feature = "experimental-roaming")]
            Self::Resume { .. } => true,
            _ => false,
        }
    }
}

pub(crate) async fn handle_client<S>(
    server_state: Arc<ServerState>,
    profile: Arc<ProfileRuntime>,
    stream: S,
    addr: SocketAddr,
    tun_tx: TunIngress,
    pre_auth_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + SplitStream,
{
    handle_client_inner(
        server_state,
        profile,
        stream,
        addr,
        tun_tx,
        pre_auth_permit,
        false,
    )
    .await
}

/// Handle a new maximum-stealth REALITY connection. The outer TLS + genuine
/// HTTP/2 carrier already supplies public framing, so the inner qeli exchange
/// uses raw records and cannot create a second fake-TLS fingerprint.
pub(crate) async fn handle_h2_client<S>(
    server_state: Arc<ServerState>,
    profile: Arc<ProfileRuntime>,
    stream: S,
    addr: SocketAddr,
    tun_tx: TunIngress,
    pre_auth_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + SplitStream,
{
    handle_client_inner(
        server_state,
        profile,
        stream,
        addr,
        tun_tx,
        pre_auth_permit,
        true,
    )
    .await
}
async fn handle_client_inner<S>(
    server_state: Arc<ServerState>,
    profile: Arc<ProfileRuntime>,
    mut stream: S,
    addr: SocketAddr,
    tun_tx: TunIngress,
    // Admission permit taken by the accept loop before spawning this task. Dropped as
    // soon as the client is authenticated, so the gate bounds concurrent HANDSHAKES and
    // an established session never occupies a slot. `None` for callers with no gate
    // (tests, and transports that do their own admission control). (S-01)
    mut pre_auth_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    inner_raw: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + SplitStream,
{
    let pcfg = &profile.config;
    let handshake_deadline =
        tokio::time::Instant::now() + profile.admission_limits.borrow().handshake_timeout;
    let framing = if pcfg.obfuscation.mode == "plain" || inner_raw {
        Framing::Raw
    } else {
        Framing::Tls
    };

    // KE + server identity proof + read the first client message (AUTH or JOIN).
    let (
        mut server_tx_codec,
        mut server_rx,
        static_shared,
        shared,
        transcript_hash,
        _handshake_resume_secret,
        first,
    ) = handshake_until(
        handshake_deadline,
        qeli_handshake(&server_state, &profile, &mut stream, addr, pcfg, inner_raw),
    )
    .await
    .map_err(|e| anyhow::anyhow!("handshake failed for {}: {}", addr, e))?;
    let max_streams = if pcfg.obfuscation.multipath.enabled {
        pcfg.obfuscation.multipath.max_streams.max(1)
    } else {
        1
    };

    let stream_id = loop {
        let candidate = rand::random::<u64>();
        if candidate != 0 {
            break candidate;
        }
    };
    let (session, stream_attach): (Arc<SessionShared>, StreamAttach) = match first {
        FirstMessage::Auth {
            proof,
            username,
            password,
            device_id,
            capabilities,
        } => {
            log::info!(
                "AUTH attempt from {} on profile '{}': user={}",
                addr,
                pcfg.name,
                crate::util::log_identity(&username)
            );
            let verified = handshake_until(
                handshake_deadline,
                verify_client_auth(
                    &server_state,
                    &profile,
                    addr,
                    "TCP",
                    &proof,
                    &username,
                    &password,
                    &static_shared,
                    &shared,
                    &transcript_hash,
                ),
            )
            .await?;

            // Select the wire-breaking post-auth format before allocating a lease.
            let negotiated_recordizer = match crate::protocol::capabilities::negotiate_recordizer(
                &pcfg.obfuscation.recordizer,
                capabilities,
            ) {
                Ok(config) => config,
                Err(error) => {
                    let reason = error.to_string();
                    let message = build_auth_error(&reason);
                    if let Ok(record) = server_tx_codec.encrypt_packet(message.as_bytes(), &[]) {
                        if let Err(send_error) = handshake_until(handshake_deadline, async {
                            stream.write_all_flush(&record).await?;
                            Ok(())
                        })
                        .await
                        {
                            log::debug!(
                                "TCP {addr}: failed to send recordizer negotiation error: {send_error}"
                            );
                        }
                    }
                    return Err(anyhow::anyhow!("profile '{}': {error}", pcfg.name));
                }
            };

            // Negotiate the family set before touching either pool. IPv6-only incapable
            // clients fail here; dual profiles downgrade old/off clients to legacy IPv4.
            let negotiated_ip_mode = match crate::protocol::capabilities::negotiated_profile_ip_mode(
                pcfg.tun.ip_mode,
                capabilities,
            ) {
                Ok(mode) => mode,
                Err(error) => {
                    let reason = error.to_string();
                    let message = build_auth_error(&reason);
                    match server_tx_codec.encrypt_packet(message.as_bytes(), &[]) {
                        Ok(record) => {
                            if let Err(send_error) = handshake_until(handshake_deadline, async {
                                stream.write_all_flush(&record).await?;
                                Ok(())
                            })
                            .await
                            {
                                log::debug!(
                                    "TCP {addr}: failed to send authenticated negotiation error: {send_error}"
                                );
                            }
                        }
                        Err(send_error) => log::debug!(
                            "TCP {addr}: failed to encrypt authenticated negotiation error: \
                             {send_error}"
                        ),
                    }
                    return Err(anyhow::anyhow!("profile '{}': {error}", pcfg.name));
                }
            };

            // Identify the device: same login + same device-id supersedes its own
            // old session (clean reconnect on IP change); different devices of one
            // login keep separate sessions/IPs (multi-device). Old clients send no
            // device-id → key is the bare username (one session/IP per login).
            let dkey = device_key(&username, device_id);

            // Per-user session cap (0 = unlimited): own value, else group, else none.
            let max_sessions = {
                let users_db = server_state.users_db.read().await;
                users_db
                    .find_user(&username)
                    .map(|u| u.effective_max_sessions(&users_db.groups))
                    .unwrap_or(0)
            };

            // Supersede any prior session(s) of THIS device (stale reconnect), then —
            // if the user is at their session cap — evict their OLDEST device to make
            // room. Newest primary wins; kicked sessions' streams are torn down.
            // (Multipath JOINs of the SAME live session attach instead.)
            // Variant-b static IP: a user's fixed address always wins. Resolved from the
            // LIVE users db (so a panel edit + SIGHUP applies at once); the holder is evicted
            // below and the address is stolen, so a reconnect from a new source IP keeps the
            // same tunnel IP. None = normal dynamic allocation.
            // #13 iroute: subnets/addresses behind THIS client (its extra address or LAN),
            // from the LIVE users db so a panel edit + SIGHUP applies. Registered in the
            // session map below (inbound routing) and programmed as kernel routes after the
            // locks drop, so the server can reach them through this client's tunnel.
            let client_subnets: Vec<String> = {
                let db = server_state.users_db.read().await;
                db.find_user(&username)
                    .map(|u| u.client_subnets.clone())
                    .unwrap_or_default()
            };
            // CIDRs actually registered below (valid + not refused) — their kernel routes
            // are programmed AFTER the session locks drop (an `ip` command must not run
            // while holding the sessions write lock).
            // Pool leases, session ownership and kernel iroutes must change atomically
            // across TCP and UDP authentication for this profile.
            let mut admission_guard = handshake_until(handshake_deadline, async {
                Ok(profile.admission.lock().await)
            })
            .await?;
            drop(
                handshake_until(
                    handshake_deadline,
                    verified.revalidate(&server_state, &username, &profile.name),
                )
                .await?,
            );
            let fixed = resolve_live_static_addresses(
                &server_state,
                &profile,
                &username,
                negotiated_ip_mode,
            )
            .await?;
            let (fixed_ip, fixed_ipv6) = (fixed.ipv4, fixed.ipv6);
            let mut programmed_client_routes: Vec<String> = Vec::new();
            let mut evicted_client_routes: Vec<String> = Vec::new();
            // Devices evicted by the per-user session cap below whose pool IP must be
            // released AFTER the sessions write lock drops (lock order: sessions → pool).
            let mut cap_evicted = Vec::new();
            let fixed_addresses = fixed_ip
                .filter(|_| {
                    matches!(
                        negotiated_ip_mode,
                        crate::config::server::IpMode::Ipv4 | crate::config::server::IpMode::Dual
                    )
                })
                .map(std::net::IpAddr::V4)
                .into_iter()
                .chain(
                    fixed_ipv6
                        .filter(|_| {
                            matches!(
                                negotiated_ip_mode,
                                crate::config::server::IpMode::Ipv6
                                    | crate::config::server::IpMode::Dual
                            )
                        })
                        .map(std::net::IpAddr::V6),
                )
                .collect::<Vec<_>>();
            let address_bound = auth_reply_address_bound(negotiated_ip_mode);
            let mut token = [0u8; JOIN_TOKEN_LEN];
            rand::rng().fill_bytes(&mut token[..]);

            let (routes_json, exit_access, initial_bandwidth_mbps, dst_acl, src_subnets) = {
                let users_db = server_state.users_db.read().await;
                let raw_routes =
                    build_routes_json_for_user(pcfg, &users_db, &username, address_bound);
                let exit_access = exit_access_from_routes_json(&raw_routes);
                let routes = routes_without_exit_defaults(&raw_routes);
                let u = users_db.find_user(&username);
                let bw = u
                    .map(|u| u.effective_bandwidth_limit(&users_db.groups))
                    .unwrap_or(0);
                // Destination ACL (`allowed_networks`), own or inherited from the
                // group; compiled once here so the per-packet check is a few masks.
                let acl = crate::server::acl::DstAcl::compile(
                    &u.map(|u| crate::server::acl::effective_allowed_networks(u, &users_db.groups))
                        .unwrap_or_default(),
                    &crate::util::log_identity(&username),
                );
                let subnets = u.map(|u| u.client_subnets.clone()).unwrap_or_default();
                (routes, exit_access, bw, acl, subnets)
            };
            let replacement = plan_auth_replacement(
                &profile,
                &username,
                &dkey,
                max_sessions,
                fixed,
                &fixed_addresses,
                negotiated_ip_mode,
                capabilities,
            )
            .await?;
            let auth_projection = replacement
                .as_ref()
                .map_or(address_bound, |plan| plan.assigned);
            let dns = profile.dns_policy.borrow().config.clone();
            let draft = match prepare_auth_ok(
                auth_projection,
                pcfg,
                &dns,
                &routes_json,
                &token,
                max_streams,
                capabilities,
                None,
                replacement.is_some(),
            ) {
                Ok(draft) => draft,
                Err(error) => {
                    let message = build_auth_error(&error.to_string());
                    let packet = server_tx_codec.encrypt_packet(message.as_bytes(), &[])?;
                    let _ = handshake_until(handshake_deadline, async {
                        stream.write_all_flush(&packet).await?;
                        Ok(())
                    })
                    .await;
                    log::warn!("TCP AuthOK preparation failed for {addr}: {error}");
                    return Err(error);
                }
            };
            let mut reserved = if let Some(plan) = replacement.as_ref() {
                let packet = server_tx_codec.encrypt_packet(draft.as_bytes(), &[])?;
                drop(admission_guard);
                handshake_until(handshake_deadline, async {
                    stream.write_all_flush(&packet).await?;
                    let record = crate::protocol::packet::read_record(&mut stream, framing).await?;
                    let confirmation = server_rx.decrypt_packet(&record)?;
                    anyhow::ensure!(
                        confirmation == crate::protocol::auth_routes::ACK,
                        "invalid AuthOK confirmation"
                    );
                    Ok(())
                })
                .await
                .context("TCP AuthOK confirmation failed")?;
                admission_guard = handshake_until(handshake_deadline, async {
                    Ok(profile.admission.lock().await)
                })
                .await?;
                drop(
                    handshake_until(
                        handshake_deadline,
                        verified.revalidate(&server_state, &username, &profile.name),
                    )
                    .await?,
                );
                Some(
                    reserve_confirmed_replacement(
                        &server_state,
                        &profile,
                        &username,
                        &dkey,
                        max_sessions,
                        fixed,
                        &fixed_addresses,
                        negotiated_ip_mode,
                        plan,
                        &src_subnets,
                        handshake_deadline,
                    )
                    .await?,
                )
            } else {
                None
            };
            let (evicted, routes) = supersede_admission_sessions(
                &profile,
                &username,
                &dkey,
                max_sessions,
                &fixed_addresses,
            )
            .await;
            evicted_client_routes.extend(routes);
            if let Some(admission) = &reserved {
                admission.retain_routes(&mut evicted_client_routes);
            }
            for old in evicted {
                if old.device_key != dkey {
                    cap_evicted.push(old);
                }
            }

            // Old ownership is gone from the in-memory router. Remove the corresponding
            // host routes before any replacement route is installed below.
            let _ =
                program_client_subnet_routes(false, &evicted_client_routes, &pcfg.tun.name).await;

            let session_id = loop {
                let candidate = rand::random::<u64>();
                if candidate != 0 {
                    break candidate;
                }
            };
            let assigned_result: Result<crate::server::pool::AssignedAddresses, anyhow::Error> = {
                // ONE pool lock for "give back what we evicted, then take ours". Splitting
                // the two — as this used to — leaves the freed address on the pool's `freed`
                // stack across an await, and `allocate` pops that stack first. See the
                // eviction loop above. (Audit 2026-08-04.)
                let mut pool = profile.pool.lock().await;
                for s in &cap_evicted {
                    pool.release(&s.device_key);
                }
                let result = reserved
                    .as_ref()
                    .map(|admission| admission.assigned)
                    .map_or_else(
                        || pool.allocate_for_mode(&dkey, negotiated_ip_mode, fixed_ip, fixed_ipv6),
                        Ok,
                    )
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "cannot allocate {} address set for '{}' on profile '{}': {}",
                            negotiated_ip_mode,
                            crate::util::log_identity(&username),
                            profile.name,
                            error
                        )
                    });
                // A reconnect removes the old authoritative session before allocation. The
                // allocator transaction intentionally restores this device's previous leases
                // on failure, but with no session left those leases would be orphaned forever.
                // Roll back the admission as a whole while the same pool lock is still held.
                if result.is_err() {
                    pool.release(&dkey);
                }
                result
            };
            let assigned = assigned_result?;
            let client_ip = assigned
                .ipv4
                .map(std::net::IpAddr::V4)
                .or_else(|| assigned.ipv6.map(std::net::IpAddr::V6))
                .expect("negotiated address mode assigns at least one family");
            let assigned_sources: Vec<std::net::IpAddr> = assigned
                .ipv4
                .map(std::net::IpAddr::V4)
                .into_iter()
                .chain(assigned.ipv6.map(std::net::IpAddr::V6))
                .collect();
            let src_guard = crate::server::acl::SrcGuard::new_dual(
                &assigned_sources,
                &src_subnets,
                &crate::util::log_identity(&username),
            );
            if !dst_acl.is_unrestricted() {
                log::info!(
                    "User '{}' is restricted to {} destination network(s) (allowed_networks)",
                    crate::util::log_identity(&username),
                    dst_acl.rule_count()
                );
            }

            let wire_pool = match server_wire_pool(pcfg) {
                Ok(pool) => pool,
                Err(error) => {
                    profile.pool.lock().await.release(&dkey);
                    return Err(anyhow::anyhow!(
                        "cannot allocate the bounded wire-record pool for user '{}' on profile '{}': {}",
                        crate::util::log_identity(&username),
                        profile.name,
                        error
                    ));
                }
            };

            let session = Arc::new(SessionShared {
                ndp_ready: std::sync::atomic::AtomicBool::new(false),
                #[cfg(feature = "experimental-peer-control")]
                peer_discovery: crate::server::peer_control::Discovery::negotiated(
                    profile.carrier_capabilities(false),
                    capabilities,
                ),
                #[cfg(feature = "experimental-peer-control")]
                peer_authorization: crate::protocol::capabilities::peer_discovery_negotiated(
                    profile.carrier_capabilities(false),
                    capabilities,
                ),
                session_id,
                username: username.clone(),
                usage_key: verified.usage_key.clone(),
                device_key: dkey.clone(),
                client_ip,
                client_ipv4: assigned.ipv4,
                client_ipv6: assigned.ipv6,
                peer: addr,
                token,
                max_streams,
                wire_pool,
                streams: std::sync::Mutex::new(Vec::new()),
                #[cfg(feature = "experimental-roaming")]
                tcp_roaming: if pcfg.roaming.enabled
                    && crate::protocol::capabilities::tcp_resume_supported(capabilities)
                {
                    Some(TcpRoamingSession::new(
                        session_id,
                        token,
                        max_streams,
                        stream_id,
                        _handshake_resume_secret,
                        profile.tcp_orphans.clone(),
                        TcpRoamingPolicy {
                            grace: Duration::from_secs(pcfg.roaming.grace_secs),
                            handover_enabled: crate::protocol::capabilities::tcp_handover_supported(
                                capabilities,
                            ),
                        },
                    )?)
                } else {
                    None
                },
                #[cfg(feature = "experimental-roaming")]
                tcp_control_v2: crate::protocol::capabilities::control_v2_supported(capabilities),
                #[cfg(feature = "experimental-roaming")]
                management_v1: crate::protocol::capabilities::management_v1_negotiated(
                    Some(profile.carrier_capabilities(false)),
                    capabilities,
                ),
                #[cfg(feature = "experimental-roaming")]
                management_datagram: false,
                #[cfg(feature = "experimental-roaming")]
                management_acks: std::sync::Mutex::new(std::collections::HashMap::new()),
                connected_at: Instant::now(),
                bytes_sent: Arc::new(AtomicU64::new(0)),
                bytes_recv: Arc::new(AtomicU64::new(0)),
                dropped: Arc::new(super::session_drops::SessionDropCounter::new(
                    profile.recent_session_drops.clone(),
                )),
                bandwidth_limit_mbps: Arc::new(AtomicU32::new(initial_bandwidth_mbps)),
                rates: DirectionalRateBuckets::new(),
                cover_budget: crate::protocol::Shaper::shared_budget(
                    &pcfg.obfuscation.traffic_shaping.to_shaping(),
                    std::time::Instant::now(),
                ),
                dst_acl,
                src_guard,
                exit_access,
                recordizer: negotiated_recordizer,
                // 0 = the client has not reported a path MTU. Every pre-#13 client stays
                // here, and the downlink check stays switched off for them.
                path_mtu: Arc::new(AtomicU32::new(0)),
                revoked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                closing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                // None = the client has not said what it is. Every client that predates
                // the report stays here, and both surfaces show it as unknown.
                client_info: Arc::new(std::sync::Mutex::new(None)),
            });
            #[cfg(target_os = "linux")]
            if let Some(roaming) = &session.tcp_roaming {
                use crate::protocol::capabilities::client_capability::TCP_SLOT_PROBE_V1;
                // Probe records use the profile padding and normalization. Shaping
                // promises a timing policy that a delivery burst cannot preserve.
                roaming.probe_enabled.store(
                    super::tcp_slot::enabled()
                        && max_streams > 1
                        && matches!(
                            pcfg.obfuscation.mode.as_str(),
                            "plain" | "fake-tls" | "reality-tls"
                        )
                        && !pcfg.obfuscation.traffic_shaping.enabled
                        && capabilities.is_some_and(|caps| caps.core_bits & TCP_SLOT_PROBE_V1 != 0),
                    Ordering::Relaxed,
                );
            }
            let mut replaced_session = None;
            let mut replaced_routes = Vec::new();
            {
                let mut sessions = profile.sessions.write().await;
                // Admission is serialized across TCP and UDP, so this insert cannot race a
                // competing authenticator. Handle an inconsistent pre-existing owner
                // defensively instead of silently dropping its routes and lease.
                if let Some(old) = sessions.insert(session.clone()) {
                    replaced_routes.extend(sessions.take_client_routes(old.client_ip));
                    replaced_session = Some(old);
                }
                // #13 iroute: register the subnets behind this client for INBOUND routing.
                // Defaults are internal-only exit next hops; non-default routes covering the
                // server's own tunnel IP are refused, and a subnet already claimed by a
                // DIFFERENT client is skipped (first-registered wins). Admin-configured here
                // (per-user client_subnets), so this is a footgun guard, not an
                // untrusted-input gate.
                let server_tun = configured_tun_addresses(pcfg);
                let route_count = sessions.client_routes.len();
                programmed_client_routes.extend(register_client_subnets(
                    &mut sessions,
                    reserved
                        .as_ref()
                        .map_or(client_subnets.as_slice(), |admission| {
                            admission.subnets.as_slice()
                        }),
                    client_ip,
                    &session,
                    &server_tun,
                    &profile.name,
                    &tun_tx.profile_policy,
                ));
                if sessions.client_routes.len() > route_count {
                    server_state
                        .profile_iroutes_seen
                        .store(true, std::sync::atomic::Ordering::Release);
                }
            }
            if let Some(admission) = &reserved {
                admission.retain_routes(&mut replaced_routes);
            }
            // Program the kernel routes now that the sessions write lock is released.
            let _ = program_client_subnet_routes(false, &replaced_routes, &pcfg.tun.name).await;
            if let Some(old) = &replaced_session {
                supersede_sessions(std::slice::from_ref(old)).await;
                if old.device_key != dkey {
                    profile.pool.lock().await.release(&old.device_key);
                }
                crate::server::notify::fire_disconnect(&old.username, &profile.name, old.peer);
            }
            if let Some(admission) = &mut reserved {
                admission.registered(&programmed_client_routes);
            } else if let Err(error) =
                program_client_subnet_routes(true, &programmed_client_routes, &pcfg.tun.name).await
            {
                // The session is not client-visible until AUTH OK. Roll back every part
                // of the admission when the host route cannot be owned; otherwise the
                // panel reports a connected client whose site-to-site route black-holes.
                let orphan_routes = {
                    let mut sessions = profile.sessions.write().await;
                    if sessions
                        .by_ip
                        .get(&client_ip)
                        .is_some_and(|current| current.session_id == session_id)
                    {
                        sessions.remove(client_ip);
                        sessions.take_client_routes(client_ip)
                    } else {
                        Vec::new()
                    }
                };
                profile.pool.lock().await.release(&dkey);
                return Err(anyhow::anyhow!(
                    "cannot install client_subnet routes for user '{}' on profile '{}': {} ({} in-memory route(s) rolled back)",
                    crate::util::log_identity(&username),
                    profile.name,
                    error,
                    orphan_routes.len()
                ));
            }
            // AUTH OK carries the join token + stream cap so the client can open
            // the remaining bonded streams.
            // Everything from here is already COMMITTED: the session sits in
            // by_ip/by_token, the pool IP is taken, and the iroutes are in the kernel. The
            // only code that undoes all that lives in `run_stream`, which is reached only
            // if we return Ok — so a failure below used to leak the lot. A client that
            // authenticates and immediately RSTs (write_all → EPIPE) left a ghost session
            // holding a pool address, a max_clients slot and a live `ip route … dev vpn0`,
            // with no reaper for a session that never had a stream. `device_id` is
            // client-controlled, so a legitimate user could repeat that with fresh device
            // ids until the pool or the cap was exhausted (`max_sessions = 0` is the
            // default). Roll the whole thing back before propagating the error.
            // (Audit 2026-07-27, B5.)
            let send_result = handshake_until(handshake_deadline, async {
                let users = verified
                    .revalidate(&server_state, &username, &profile.name)
                    .await?;
                let msg;
                let auth_payload = if reserved.is_some() {
                    crate::protocol::auth_routes::COMMIT
                } else {
                    msg = prepare_auth_ok(
                        assigned,
                        pcfg,
                        &dns,
                        &routes_json,
                        &token,
                        max_streams,
                        capabilities,
                        None,
                        false,
                    )?;
                    msg.as_bytes()
                };
                let auth_response = server_tx_codec.encrypt_packet(auth_payload, &[])?;
                stream.write_all_flush(&auth_response).await?;
                drop(users);
                Ok::<(), anyhow::Error>(())
            })
            .await;
            if let Err(e) = send_result {
                let orphan_routes = {
                    let mut sessions = profile.sessions.write().await;
                    sessions.remove(client_ip);
                    sessions.take_client_routes(client_ip)
                };
                let _ = program_client_subnet_routes(false, &orphan_routes, &pcfg.tun.name).await;
                profile.pool.lock().await.release(&dkey);
                log::warn!(
                    "Client {} ({}) failed to receive AUTH OK on profile '{}' ({}) — session, \
                     pool address {} and {} iroute(s) rolled back",
                    addr,
                    crate::util::log_identity(&username),
                    profile.name,
                    e,
                    client_ip,
                    orphan_routes.len()
                );
                return Err(e);
            }

            session
                .ndp_ready
                .store(true, std::sync::atomic::Ordering::Release);

            super::statistics::session_started(
                session.session_id,
                &session.username,
                &session.usage_key,
                &profile.name,
            );
            server_state.usage.track(
                session.session_id,
                &session.usage_key,
                session.bytes_sent.clone(),
                session.bytes_recv.clone(),
            );

            // Client-visible admission commits at AUTH OK. Keeping the profile admission
            // guard through this small write prevents a concurrent TCP/UDP reconnect from
            // superseding the session before the older handler has even acknowledged it.
            drop(admission_guard);
            log_committed_auth("TCP", addr, &username, &profile.name);
            crate::server::notify::fire_connect(&username, &profile.name, addr);

            super::connection_log::authenticated_tcp(
                format_args!(
                    "TCP client connected on profile '{}' bandwidth_limit_mbps={initial_bandwidth_mbps} max_streams={max_streams}",
                    profile.name
                ),
                &profile.name,
                &pcfg.tun.name,
                session.session_id,
                &username,
                client_ip,
            );
            // Only a committed primary AUTH may report the outer REALITY SNI.
            // Rejected/rolled-back admissions and JOIN/Resume never reach this hook.
            super::reality::warn_authenticated_sni_mismatch(
                &profile.name,
                addr,
                session.session_id,
            );
            (session, StreamAttach::Primary)
        }
        FirstMessage::Join {
            token,
            stream_index,
        } => {
            let session = {
                let sessions = profile.sessions.read().await;
                sessions
                    .by_token
                    .get(&token)
                    .and_then(|ip| sessions.by_ip.get(ip).cloned())
            };
            let session = session
                .ok_or_else(|| anyhow::anyhow!("JOIN with unknown/stale token from {}", addr))?;
            if session.is_revoked() || session.stream_count() >= session.max_streams as usize {
                return Err(anyhow::anyhow!(
                    "JOIN rejected for revoked/full session (max_streams={}) for user '{}'",
                    session.max_streams,
                    crate::util::log_identity(&session.username)
                ));
            }
            #[cfg(feature = "experimental-roaming")]
            if session.tcp_roaming.is_some() {
                return Err(anyhow::anyhow!(
                    "legacy bearer JOIN rejected for an authenticated-resume session"
                ));
            }
            // The authoritative check and JOINOK are deliberately deferred until run_stream
            // has atomically inserted this connection into the session.
            (
                session,
                StreamAttach::LegacyJoin {
                    logical_slot_id: u32::from(stream_index),
                },
            )
        }
        #[cfg(feature = "experimental-roaming")]
        FirstMessage::Resume { join } => {
            let locator = *join.input().session_locator();
            let session = {
                let sessions = profile.sessions.read().await;
                sessions
                    .by_token
                    .get(&locator)
                    .and_then(|ip| sessions.by_ip.get(ip).cloned())
            }
            .ok_or_else(|| anyhow::anyhow!("resume JOIN with unknown locator from {addr}"))?;
            profile.tcp_roaming_metrics.note_attempt();
            let reservation = match session.begin_tcp_resume(&join, &transcript_hash).await {
                Ok(reservation) => reservation,
                Err(error) => {
                    profile.tcp_roaming_metrics.note_failure();
                    return Err(anyhow::anyhow!(
                        "authenticated resume JOIN rejected: {error}"
                    ));
                }
            };
            log::info!(
                "ROAMING transport=tcp event=attempt profile='{}' user='{}' peer={}",
                profile.name,
                crate::util::log_identity(&session.username),
                addr
            );
            (session, StreamAttach::Resume { reservation })
        }
    };

    // Authenticated (AUTH accepted or JOIN matched a live session) — hand the pre-auth
    // slot back now. Holding it for the session's lifetime would turn a handshake gate
    // into a hard cap on concurrent users. (S-01)
    drop(pre_auth_permit.take());

    // Attach this connection as a stream and pump it until it closes. Teardown
    // (release IP, drop session) happens inside when the LAST stream detaches.
    let server_tx = Arc::new(std::sync::Mutex::new(server_tx_codec));
    stream.set_opportunistic_batching(
        session
            .recordizer
            .as_ref()
            .is_some_and(|mux| mux.batch.mode == "opportunistic"),
    );
    if let Some(mux) = session.recordizer.as_ref() {
        log::info!("Recordizer batching: {} on server TCP", mux.batch.mode);
    }
    let (read_half, write_half) = stream.split_io();
    run_stream(
        profile,
        session,
        addr,
        tun_tx,
        read_half,
        write_half,
        server_tx,
        server_rx,
        framing,
        stream_id,
        stream_attach,
    )
    .await;
    Ok(())
}

/// KE (fake-TLS / raw) + server identity proof + read the first client message.
/// Returns the per-connection codecs, the static & ephemeral shared-secret bytes
/// (for auth verification), the transcript hash, and the parsed first message.
async fn qeli_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    server_state: &Arc<ServerState>,
    profile: &Arc<ProfileRuntime>,
    stream: &mut S,
    addr: SocketAddr,
    pcfg: &crate::config::server::ProfileConfig,
    inner_raw: bool,
) -> anyhow::Result<(
    PacketCodec,
    PacketCodec,
    [u8; 32],
    [u8; 32],
    [u8; 32],
    HandshakeResumeSecret,
    FirstMessage,
)> {
    let server_kp = Keypair::generate();
    let plain = pcfg.obfuscation.mode == "plain" || inner_raw;
    // Compact clients explicitly require INNER_PQ_V1 inside TLS. Legacy raw
    // peers stay compatible, but a recognized PQ request may NEVER fall back.
    let (client_pub, transcript_hash, mlkem_shared, inner_pq) = if plain {
        let mut prefix = [0u8; 32];
        stream.read_exact(&mut prefix).await?;
        if inner_raw && prefix == crate::protocol::inner_pq::SENTINEL {
            let exchange = crate::protocol::inner_pq::server_exchange(
                stream,
                &server_kp,
                &profile.static_keypair,
            )
            .await?;
            (
                exchange.peer_public,
                exchange.transcript_hash,
                None,
                Some(exchange.material),
            )
        } else {
            let (cp, th) = raw_server_handshake(stream, &server_kp, prefix).await?;
            (cp, th, None, None)
        }
    } else {
        let (cp, th, ml) = server_handshake(stream, &server_kp, pcfg).await?;
        (cp, th, Some(ml), None)
    };

    let shared = server_kp
        .derive_shared_checked(&client_pub)
        .ok_or_else(|| anyhow::anyhow!("rejected low-order client public key"))?;
    // H-1: optionally bind the data keys to the server static identity by folding
    // the static-ephemeral DH (es) into the KDF. Gated by `bind_static_to_session`.
    let es = (inner_pq.is_none() && server_state.config.auth.bind_static_to_session)
        .then(|| profile.static_keypair.derive_shared(&client_pub).0);
    let (server_to_client, client_to_server) = if let Some(material) = &inner_pq {
        material.data_keys()
    } else {
        match (&mlkem_shared, &es) {
            (Some(ml), Some(es)) => derive_keys_hybrid_bound(&shared.0, ml, es),
            (Some(ml), None) => derive_keys_hybrid(&shared.0, ml),
            (None, Some(es)) => derive_keys_bound(&shared.0, es),
            (None, None) => derive_keys(&shared.0),
        }
    };
    // The original authenticated handshake is the sole source of the resume secret.  Keep
    // legacy builds bit-for-bit on the existing KDF path; the extra domain-separated material
    // is derived only in an experimental-roaming build and is zeroized when its owner drops.
    #[cfg(feature = "experimental-roaming")]
    let resume_secret = {
        if let Some(material) = &inner_pq {
            zeroize::Zeroizing::new(*material.resume_secret())
        } else {
            let material = match (&mlkem_shared, &es) {
                (Some(ml), Some(es)) => derive_session_material_hybrid_bound(&shared.0, ml, es),
                (Some(ml), None) => derive_session_material_hybrid(&shared.0, ml),
                (None, Some(es)) => derive_session_material_bound(&shared.0, es),
                (None, None) => derive_session_material(&shared.0),
            };
            zeroize::Zeroizing::new(*material.resume_secret())
        }
    };
    #[cfg(not(feature = "experimental-roaming"))]
    let resume_secret = ();
    let (mut server_tx, mut server_rx) = if plain {
        (
            PacketCodec::new_with_native_aead(server_to_client, Framing::Raw),
            PacketCodec::new_raw(client_to_server),
        )
    } else {
        (
            PacketCodec::new_with_native_aead(server_to_client, Framing::Tls),
            PacketCodec::new(client_to_server),
        )
    };

    let static_shared = profile.static_keypair.derive_shared(&client_pub);
    let hide_identity = server_state.config.auth.require_client_key_proof;
    {
        let auth_msg = build_server_auth_msg_with_capabilities(
            &profile.static_keypair,
            &client_pub,
            &shared.0,
            &transcript_hash,
            hide_identity,
            profile.carrier_capabilities(false),
        );
        let encrypted = server_tx.encrypt_packet(&auth_msg, &[])?;
        stream.write_all_flush(&encrypted).await?;
        log::debug!("Sent server auth proof to {}", addr);
    }

    let framing = if plain { Framing::Raw } else { Framing::Tls };
    let record = read_record(stream, framing)
        .await
        .map_err(|e| anyhow::anyhow!("failed to read first packet: {}", e))?;
    let plaintext = server_rx.decrypt_packet(&record)?;
    let first = parse_first_message(&plaintext)?;

    Ok((
        server_tx,
        server_rx,
        static_shared.0,
        shared.0,
        transcript_hash,
        resume_secret,
        first,
    ))
}

/// Classify the first client message: JOIN (magic prefix) vs AUTH (legacy
/// `[proof:32][user:pass]`). The 8-byte magic can't collide with a real auth's
/// random proof, so old single-stream clients are still parsed as AUTH.
fn parse_first_message(plaintext: &[u8]) -> anyhow::Result<FirstMessage> {
    #[cfg(feature = "experimental-roaming")]
    if plaintext.starts_with(crate::protocol::roaming::TCP_RESUME_MAGIC.as_slice()) {
        let join = crate::protocol::roaming::TcpResumeJoin::decode(plaintext)
            .map_err(|error| anyhow::anyhow!("invalid TCP resume JOIN: {error}"))?;
        return Ok(FirstMessage::Resume { join });
    }
    if plaintext.starts_with(JOIN_MAGIC.as_slice()) {
        anyhow::ensure!(
            plaintext.len() == JOIN_MAGIC.len() + JOIN_TOKEN_LEN + 1,
            "invalid TCP JOIN length"
        );
        let off = JOIN_MAGIC.len();
        let mut token = [0u8; JOIN_TOKEN_LEN];
        token.copy_from_slice(&plaintext[off..off + JOIN_TOKEN_LEN]);
        let stream_index = plaintext[off + JOIN_TOKEN_LEN];
        return Ok(FirstMessage::Join {
            token,
            stream_index,
        });
    }
    if plaintext.len() < 32 {
        return Err(anyhow::anyhow!("auth packet too short"));
    }
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&plaintext[..32]);
    let (device_id, auth_bytes) = split_device_id(&plaintext[32..]);
    let (capabilities, creds) =
        crate::protocol::capabilities::split_client_capabilities(auth_bytes)?;
    let auth_str = String::from_utf8(creds.to_vec())?;
    let (user, pass) = auth_str
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid auth format"))?;
    Ok(FirstMessage::Auth {
        proof,
        username: user.to_string(),
        password: pass.to_string(),
        device_id,
        capabilities,
    })
}

#[cfg(all(test, feature = "experimental-roaming"))]
mod tcp_resume_handler_tests {
    use super::{
        classify_control_v2, parse_first_message, ControlV2Disposition, FirstMessage,
        TcpRoamingPolicy, TcpRoamingSession,
    };
    use crate::protocol::roaming::{ResumeProofInput, TcpResumeJoin, TCP_RESUME_MAGIC};
    use crate::transport_core::tcp_roaming::{
        DetachOutcome, DetachReason, LifecycleError, OrphanLimiter,
    };
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const LOCATOR: [u8; 16] = [0x61; 16];
    const SECRET: [u8; 32] = [0x72; 32];

    fn resume(transcript: [u8; 32], epoch: u64, handover: bool) -> TcpResumeJoin {
        TcpResumeJoin::new(
            ResumeProofInput::new(transcript, LOCATOR, epoch, 0, handover),
            &SECRET,
        )
    }

    fn session_with_draining_slot() -> TcpRoamingSession {
        let session = TcpRoamingSession::new(
            9,
            LOCATOR,
            1,
            90,
            zeroize::Zeroizing::new(SECRET),
            Arc::new(Mutex::new(OrphanLimiter::new(1, 4 * 1024 * 1024))),
            TcpRoamingPolicy {
                grace: Duration::from_secs(30),
                handover_enabled: true,
            },
        )
        .unwrap();
        session.mark_initial_transport_attached();
        let transcript = [0x44; 32];
        let first = session
            .begin_resume(&resume(transcript, 1, true), &transcript)
            .unwrap();
        assert_eq!(
            session.commit_resume(first, 91).unwrap().drain_transport,
            Some(90)
        );
        session
    }

    async fn assert_pending<T>(
        mut future: std::pin::Pin<&mut impl std::future::Future<Output = T>>,
    ) {
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn rapid_reverse_join_waits_for_exact_old_carrier_then_commits_once() {
        let session = session_with_draining_slot();
        let transcript = [0x55; 32];
        let join = resume(transcript, 2, true);
        let budget = Duration::from_secs(5);
        let mut waiting =
            std::pin::pin!(session.begin_resume_after_drain(&join, &transcript, budget));
        assert_pending(waiting.as_mut()).await;
        assert_eq!(
            session
                .begin_resume_after_drain(&join, &[0x56; 32], budget)
                .await,
            Err(LifecycleError::InvalidProof),
        );
        assert_eq!(
            session
                .begin_resume_after_drain(&resume(transcript, 3, true), &transcript, budget)
                .await,
            Err(LifecycleError::ResumeBusy),
        );
        assert_eq!(
            session
                .detach(999, DetachReason::Unexpected, Instant::now())
                .unwrap(),
            DetachOutcome::StreamRemains,
        );
        assert_pending(waiting.as_mut()).await;

        session
            .detach(90, DetachReason::Unexpected, Instant::now())
            .unwrap();
        let reservation = waiting.await.unwrap();
        assert_eq!(
            session
                .commit_resume(reservation, 92)
                .unwrap()
                .drain_transport,
            Some(91)
        );
        assert_eq!(
            session.begin_resume(&join, &transcript),
            Err(LifecycleError::StaleEpoch)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn drain_wait_timeout_and_cancellation_do_not_burn_epoch_or_hold_waiter() {
        let session = session_with_draining_slot();
        let transcript = [0x55; 32];
        let join = resume(transcript, 2, true);
        let budget = Duration::from_secs(5);
        {
            let mut waiting =
                std::pin::pin!(session.begin_resume_after_drain(&join, &transcript, budget));
            assert_pending(waiting.as_mut()).await;
        }
        assert_eq!(
            session
                .begin_resume_after_drain(&join, &transcript, budget)
                .await,
            Err(LifecycleError::SlotDraining),
        );
        session
            .detach(90, DetachReason::Unexpected, Instant::now())
            .unwrap();
        assert!(session
            .begin_resume_after_drain(&join, &transcript, budget)
            .await
            .is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn revocation_wakes_a_waiting_join_without_reopening_the_session() {
        let session = session_with_draining_slot();
        let transcript = [0x55; 32];
        let join = resume(transcript, 2, true);
        let budget = Duration::from_secs(5);
        let mut waiting =
            std::pin::pin!(session.begin_resume_after_drain(&join, &transcript, budget));
        assert_pending(waiting.as_mut()).await;
        session.revoke();
        assert_eq!(waiting.await, Err(LifecycleError::Terminal));
    }

    #[test]
    fn resume_magic_is_parsed_strictly_and_never_falls_back_to_auth() {
        let transcript = [0x53; 32];
        let wire = resume(transcript, 1, false).encode();
        match parse_first_message(&wire).expect("authenticated resume message") {
            FirstMessage::Resume { join } => {
                assert!(join.matches_transcript(&transcript));
                assert!(join.verify(&SECRET));
            }
            _ => panic!("resume wire was misclassified"),
        }

        let mut truncated = Vec::from(TCP_RESUME_MAGIC);
        truncated.extend_from_slice(&[0u8; 40]);
        assert!(parse_first_message(&truncated).is_err());
    }

    #[test]
    fn handler_wrapper_uses_original_secret_and_shared_orphan_budget() {
        let limiter = Arc::new(Mutex::new(OrphanLimiter::new(1, 4 * 1024 * 1024)));
        let session = TcpRoamingSession::new(
            9,
            LOCATOR,
            1,
            90,
            zeroize::Zeroizing::new(SECRET),
            limiter.clone(),
            TcpRoamingPolicy {
                grace: Duration::from_secs(30),
                handover_enabled: true,
            },
        )
        .unwrap();
        session.mark_initial_transport_attached();
        let now = Instant::now();
        let ticket = match session.detach(90, DetachReason::Unexpected, now).unwrap() {
            DetachOutcome::Orphaned(ticket) => ticket,
            _ => panic!("last transport must enter grace"),
        };
        {
            let limiter = limiter.lock().unwrap();
            assert_eq!(limiter.sessions(), 1);
            assert_eq!(limiter.bytes(), 4 * 1024 * 1024);
        }

        let transcript = [0x44; 32];
        let reservation = session
            .begin_resume(&resume(transcript, 1, false), &transcript)
            .unwrap();
        session.commit_resume(reservation, 91).unwrap();
        let limiter = limiter.lock().unwrap();
        assert_eq!((limiter.sessions(), limiter.bytes()), (0, 0));
        drop(limiter);
        assert!(!session.reap(ticket, now + Duration::from_secs(31)));
    }

    #[test]
    fn aborted_server_resume_returns_an_overdue_generation_scoped_reap_ticket() {
        let limiter = Arc::new(Mutex::new(OrphanLimiter::new(1, 4 * 1024 * 1024)));
        let session = TcpRoamingSession::new(
            9,
            LOCATOR,
            1,
            90,
            zeroize::Zeroizing::new(SECRET),
            limiter.clone(),
            TcpRoamingPolicy {
                grace: Duration::from_secs(30),
                handover_enabled: true,
            },
        )
        .unwrap();
        session.mark_initial_transport_attached();
        let ticket = match session
            .detach(90, DetachReason::Unexpected, Instant::now())
            .unwrap()
        {
            DetachOutcome::Orphaned(ticket) => ticket,
            _ => panic!("last transport must enter grace"),
        };
        let transcript = [0x44; 32];
        let reservation = session
            .begin_resume(&resume(transcript, 1, false), &transcript)
            .unwrap();
        assert!(!session.reap(ticket, ticket.deadline()));
        assert_eq!(session.abort_resume(reservation), Some(ticket));
        assert!(session.reap(ticket, ticket.deadline()));
        assert_eq!(session.abort_resume(reservation), None);
        let limiter = limiter.lock().unwrap();
        assert_eq!((limiter.sessions(), limiter.bytes()), (0, 0));
    }

    #[test]
    fn handover_requires_its_own_authenticated_capability() {
        let limiter = Arc::new(Mutex::new(OrphanLimiter::new(1, 4 * 1024 * 1024)));
        let session = TcpRoamingSession::new(
            10,
            LOCATOR,
            1,
            100,
            zeroize::Zeroizing::new(SECRET),
            limiter,
            TcpRoamingPolicy {
                grace: Duration::from_secs(30),
                handover_enabled: false,
            },
        )
        .unwrap();
        let transcript = [0x45; 32];
        assert_eq!(
            session
                .begin_resume(&resume(transcript, 1, false), &transcript)
                .unwrap_err(),
            LifecycleError::InitialTransportPending
        );
        session.mark_initial_transport_attached();
        let now = Instant::now();
        match session.detach(100, DetachReason::Unexpected, now).unwrap() {
            DetachOutcome::Orphaned(_) => {}
            _ => panic!("last transport must enter grace"),
        }
        assert_eq!(
            session
                .begin_resume(&resume(transcript, 1, true), &transcript)
                .unwrap_err(),
            LifecycleError::HandoverNotNegotiated
        );
        // Rejection happens before epoch reservation, so a permitted hard resume with the same
        // fresh handshake and epoch can still commit.
        let reservation = session
            .begin_resume(&resume(transcript, 1, false), &transcript)
            .unwrap();
        session.commit_resume(reservation, 101).unwrap();
    }

    #[test]
    fn control_v2_dispatch_accepts_only_the_strict_terminal_close_shape() {
        let ack = crate::protocol::control_v2::ack(11);
        assert_eq!(
            classify_control_v2(&ack),
            ControlV2Disposition::ManagementAck(11)
        );

        let close = crate::protocol::control_v2::close_session(7);
        assert_eq!(
            classify_control_v2(&close),
            ControlV2Disposition::CloseSession
        );

        let fragmented_close = crate::protocol::control_v2::Frame {
            message_type: crate::protocol::control_v2::TYPE_CLOSE_SESSION,
            flags: 0,
            message_id: 8,
            part_index: 0,
            part_count: 2,
            payload: &[],
        }
        .encode()
        .unwrap();
        assert_eq!(
            classify_control_v2(&fragmented_close),
            ControlV2Disposition::ProtocolViolation
        );

        let notice = crate::protocol::control_v2::fragment_message(
            crate::protocol::control_v2::TYPE_NOTICE,
            0,
            9,
            b"future-safe",
        )
        .unwrap();
        assert_eq!(
            classify_control_v2(&notice[0]),
            ControlV2Disposition::Ignore
        );
        assert_eq!(
            classify_control_v2(&crate::protocol::control_v2::MAGIC),
            ControlV2Disposition::ProtocolViolation
        );
    }
}

/// Split the post-proof auth bytes into (optional device-id, `user:pass` bytes).
/// A new client prefixes a single `0x00` marker + DEVICE_ID_LEN id; an old client
/// sends the creds directly (its first byte is a username char, never `0x00`).
/// Shared by the TCP (`parse_first_message`) and UDP (`handle_udp_auth`) paths.
pub fn split_device_id(rest: &[u8]) -> (Option<[u8; DEVICE_ID_LEN]>, &[u8]) {
    if rest.first() == Some(&0) && rest.len() > DEVICE_ID_LEN {
        let mut did = [0u8; DEVICE_ID_LEN];
        did.copy_from_slice(&rest[1..1 + DEVICE_ID_LEN]);
        (Some(did), &rest[1 + DEVICE_ID_LEN..])
    } else {
        (None, rest)
    }
}

/// Session/pool key for a client: `username:hex(device_id)` when the client sent a
/// device-id, else just `username` (old clients = one session/IP per login, as
/// before). Same device → same key → its old session is superseded; different
/// devices of one login → different keys → they coexist.
pub fn device_key(username: &str, device_id: Option<[u8; DEVICE_ID_LEN]>) -> String {
    match device_id {
        Some(id) => {
            let hex: String = id.iter().map(|b| format!("{:02x}", b)).collect();
            format!("{}:{}", username, hex)
        }
        None => username.to_string(),
    }
}

#[cfg(feature = "experimental-roaming")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlV2Disposition {
    Ignore,
    ManagementAck(u32),
    CloseSession,
    ProtocolViolation,
}

#[cfg(feature = "experimental-roaming")]
fn classify_control_v2(bytes: &[u8]) -> ControlV2Disposition {
    match crate::protocol::control_v2::decode(bytes) {
        Ok(frame) if frame.message_type == crate::protocol::control_v2::TYPE_ACK => {
            ControlV2Disposition::ManagementAck(frame.message_id)
        }
        Ok(frame) if crate::protocol::control_v2::is_close_session(frame) => {
            ControlV2Disposition::CloseSession
        }
        Ok(frame) if frame.message_type == crate::protocol::control_v2::TYPE_CLOSE_SESSION => {
            ControlV2Disposition::ProtocolViolation
        }
        Ok(_) => ControlV2Disposition::Ignore,
        Err(_) => ControlV2Disposition::ProtocolViolation,
    }
}

/// Consume an authenticated in-tunnel control frame before it can reach the packet ACL/TUN.
/// `Some(false)` means the current reader must stop because the whole session is terminal.
fn handle_server_control(
    packet: &[u8],
    session: &Arc<SessionShared>,
    _peer: SocketAddr,
) -> Option<bool> {
    #[cfg(feature = "experimental-roaming")]
    if crate::protocol::control_v2::is_control_v2(packet) {
        if !session.tcp_control_v2 {
            log::debug!(
                "dropping unnegotiated CONTROL_V2 frame from {} for '{}'",
                _peer,
                crate::util::log_identity(&session.username)
            );
            return Some(true);
        }
        return match classify_control_v2(packet) {
            ControlV2Disposition::CloseSession => {
                log::info!(
                    "client '{}' ({}) requested orderly session close",
                    crate::util::log_identity(&session.username),
                    _peer
                );
                session.close_all();
                Some(false)
            }
            ControlV2Disposition::ManagementAck(message_id) => {
                if !session.acknowledge_management(message_id) {
                    log::debug!("ignoring stale management ACK {message_id} from {}", _peer);
                }
                Some(true)
            }
            ControlV2Disposition::Ignore => Some(true),
            ControlV2Disposition::ProtocolViolation => {
                log::warn!(
                    "malformed CONTROL_V2 frame from {} for '{}' - revoking session",
                    _peer,
                    crate::util::log_identity(&session.username)
                );
                session.kick_all();
                Some(false)
            }
        };
    }

    if crate::protocol::ctrl::is_ctrl(packet) {
        if let Some(mtu) = crate::protocol::ctrl::parse_mtu_report(packet) {
            session.note_path_mtu(mtu);
        } else if let Some((version, platform)) = crate::protocol::ctrl::parse_client_info(packet) {
            session.note_client_info(&version, &platform);
        }
        return Some(true);
    }
    None
}
/// Select old owners while admission is held, deliver the terminal reason while their
/// routing/carriers are still live, then remove only those exact session IDs. Both TCP
/// and UDP use this transition; their callers release leases under the allocation lock.
pub(crate) async fn supersede_admission_sessions(
    profile: &Arc<ProfileRuntime>,
    username: &str,
    device_key: &str,
    max_sessions: u32,
    fixed_addresses: &[std::net::IpAddr],
) -> (Vec<Arc<SessionShared>>, Vec<String>) {
    let victims = admission_victims(
        &*profile.sessions.read().await,
        username,
        device_key,
        max_sessions,
        fixed_addresses,
    );
    supersede_sessions(&victims).await;
    let mut removed = Vec::new();
    let mut routes = Vec::new();
    {
        let mut sessions = profile.sessions.write().await;
        for victim in victims {
            if sessions
                .by_ip
                .get(&victim.client_ip)
                .is_some_and(|current| current.session_id == victim.session_id)
            {
                sessions.remove(victim.client_ip);
                routes.extend(sessions.take_client_routes(victim.client_ip));
                removed.push(victim);
            }
        }
    }
    for victim in &removed {
        log::info!(
            "Replacing session for user '{}' at {} on profile '{}' with a newer connection",
            crate::util::log_identity(&victim.username),
            victim.peer,
            profile.name
        );
        crate::server::notify::fire_disconnect(&victim.username, &profile.name, victim.peer);
    }
    (removed, routes)
}

fn admission_victims(
    sessions: &super::SessionMap,
    username: &str,
    device_key: &str,
    max_sessions: u32,
    fixed_addresses: &[IpAddr],
) -> Vec<Arc<SessionShared>> {
    let mut ids = std::collections::HashSet::new();
    let mut victims = Vec::new();
    for session in sessions.by_ip.values() {
        if session.device_key == device_key && ids.insert(session.session_id) {
            victims.push(session.clone());
        }
    }
    for address in fixed_addresses {
        if let Some(holder) = sessions.get_by_address(*address) {
            if ids.insert(holder.session_id) {
                victims.push(holder.clone());
            }
        }
    }
    if max_sessions > 0 {
        let mut remaining = sessions
            .by_ip
            .values()
            .filter(|s| s.username == username && !ids.contains(&s.session_id))
            .cloned()
            .collect::<Vec<_>>();
        remaining.sort_by_key(|s| (s.connected_at, s.session_id));
        let evict_count = remaining.len().saturating_sub(max_sessions as usize - 1);
        victims.extend(remaining.into_iter().take(evict_count));
    }
    victims
}

pub(crate) struct AuthReplacement {
    pub assigned: crate::server::pool::AssignedAddresses,
    owners: Vec<u64>,
}

pub(crate) struct ConfirmedAdmission {
    pub(crate) assigned: crate::server::pool::AssignedAddresses,
    pub(crate) subnets: Vec<String>,
    profile: Arc<ProfileRuntime>,
}

impl ConfirmedAdmission {
    /// Keep a host route when only its in-memory next hop is being replaced.
    pub(crate) fn retain_routes(&self, retired: &mut Vec<String>) {
        retired.retain(|route| !self.subnets.contains(route));
    }

    pub(crate) fn registered(&mut self, installed: &[String]) {
        self.subnets.retain(|route| !installed.contains(route));
    }
}

impl Drop for ConfirmedAdmission {
    fn drop(&mut self) {
        let mut routes = std::mem::take(&mut self.subnets);
        routes.retain(|route| !route.ends_with("/0"));
        if routes.is_empty() {
            return;
        }
        let profile = self.profile.clone();
        // A cancelled or failed admission can leave prepared routes on the TUN.
        // Recheck ownership under admission because another session may have taken over.
        tokio::spawn(async move {
            let _guard = profile.admission.lock().await;
            {
                let sessions = profile.sessions.read().await;
                routes.retain(|route| !sessions.client_routes.iter().any(|r| r.cidr == *route));
            }
            let _ = program_client_subnet_routes(false, &routes, &profile.config.tun.name).await;
        });
    }
}

fn replacement_subnets(
    sessions: &super::SessionMap,
    plan: &AuthReplacement,
    client_subnets: &[String],
    server_tun: &[IpAddr],
) -> Vec<String> {
    let remaining = sessions
        .client_routes
        .iter()
        .filter(|route| !plan.owners.contains(&route.session.session_id))
        .map(|route| route.cidr.as_str())
        .collect::<std::collections::HashSet<_>>();
    client_subnets
        .iter()
        .filter_map(|cidr| super::ClientRoute::network(cidr))
        .filter(|net| {
            let active = match net {
                ipnet::IpNet::V4(_) => plan.assigned.ipv4.is_some(),
                ipnet::IpNet::V6(_) => plan.assigned.ipv6.is_some(),
            };
            active && (net.prefix_len() == 0 || !server_tun.iter().any(|ip| net.contains(ip)))
        })
        .map(|net| net.to_string())
        .filter(|cidr| !remaining.contains(cidr.as_str()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
#[test]
fn replacement_prepares_routes_without_removing_live_owners() {
    use super::client_route_tests::{empty_map, session};
    use super::ClientRoute;

    let mut sessions = empty_map();
    let current = session(1, "10.8.0.2".parse().unwrap());
    let unrelated = session(2, "10.8.0.3".parse().unwrap());
    for (cidr, owner) in [("192.0.2.0/24", &current), ("198.51.100.0/24", &unrelated)] {
        sessions
            .client_routes
            .push(ClientRoute::parse(cidr, owner.client_ip, owner.clone()).unwrap());
    }
    let plan = AuthReplacement {
        assigned: crate::server::pool::AssignedAddresses {
            ipv4: current.client_ipv4,
            ipv6: None,
        },
        owners: vec![current.session_id],
    };
    let requested = [
        "192.0.2.5/24",
        "192.0.2.0/24",
        "198.51.100.1/24",
        "203.0.113.0/24",
        "10.8.0.0/24",
        "fd00::/64",
        "0.0.0.0/0",
    ]
    .map(str::to_owned);
    let prepared =
        replacement_subnets(&sessions, &plan, &requested, &["10.8.0.1".parse().unwrap()]);
    assert_eq!(prepared, ["0.0.0.0/0", "192.0.2.0/24", "203.0.113.0/24"]);
    assert_eq!(sessions.client_routes.len(), 2);
    assert!(!current.revoked.load(Ordering::Acquire));
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_auth_replacement(
    profile: &ProfileRuntime,
    username: &str,
    device_key: &str,
    max_sessions: u32,
    fixed: crate::server::pool::AssignedAddresses,
    requested: &[IpAddr],
    mode: crate::config::server::IpMode,
    capabilities: Option<crate::protocol::capabilities::ClientCapabilities>,
) -> anyhow::Result<Option<AuthReplacement>> {
    use crate::protocol::capabilities::client_capability::AUTH_CONFIRM_V1;
    let sessions = profile.sessions.read().await;
    let victims = admission_victims(&sessions, username, device_key, max_sessions, requested);
    let limits = *profile.admission_limits.borrow();
    // Validate before retiring any existing owners, including legacy clients.
    anyhow::ensure!(
        limits.allows(sessions.by_ip.len(), victims.len()),
        "max clients ({}) reached on profile '{}'",
        limits.max_clients,
        profile.name,
    );
    drop(sessions);
    if !capabilities.is_some_and(|caps| caps.core_bits & AUTH_CONFIRM_V1 != 0) {
        return Ok(None);
    }
    if victims.is_empty() {
        return Ok(None);
    }
    let mut owners: Vec<_> = victims.iter().map(|session| session.session_id).collect();
    owners.sort_unstable();
    // Only replacements need a projection. Never hold a live pool reservation
    // or an admission lock during the repeated network exchange.
    let mut projected = profile.pool.lock().await.clone();
    for victim in victims
        .iter()
        .filter(|victim| victim.device_key != device_key)
    {
        projected.release(&victim.device_key);
    }
    let assigned = projected.allocate_for_mode(device_key, mode, fixed.ipv4, fixed.ipv6)?;
    Ok(Some(AuthReplacement { assigned, owners }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn reserve_confirmed_replacement(
    state: &ServerState,
    profile: &Arc<ProfileRuntime>,
    username: &str,
    device_key: &str,
    max_sessions: u32,
    fixed: crate::server::pool::AssignedAddresses,
    requested: &[IpAddr],
    mode: crate::config::server::IpMode,
    plan: &AuthReplacement,
    client_subnets: &[String],
    deadline: tokio::time::Instant,
) -> anyhow::Result<ConfirmedAdmission> {
    anyhow::ensure!(
        resolve_live_static_addresses(state, profile, username, mode).await? == fixed,
        "fixed IP addresses changed during AuthOK confirmation"
    );
    let sessions = profile.sessions.read().await;
    let victims = admission_victims(&sessions, username, device_key, max_sessions, requested);
    let mut owners: Vec<_> = victims.iter().map(|session| session.session_id).collect();
    owners.sort_unstable();
    anyhow::ensure!(
        owners == plan.owners,
        "session ownership changed during AuthOK confirmation"
    );
    anyhow::ensure!(
        profile
            .admission_limits
            .borrow()
            .allows(sessions.by_ip.len(), owners.len()),
        "profile reached max clients during AuthOK confirmation"
    );
    let subnets = replacement_subnets(
        &sessions,
        plan,
        client_subnets,
        &configured_tun_addresses(&profile.config),
    );
    drop(sessions);
    let mut admission = ConfirmedAdmission {
        assigned: plan.assigned,
        subnets,
        profile: profile.clone(),
    };
    // Install and verify every required host route while the old session and
    // its routes are still authoritative. A route failure must not evict it.
    let mut pool = handshake_until(deadline, async {
        program_client_subnet_routes(true, &admission.subnets, &profile.config.tun.name).await?;
        Ok(profile.pool.lock().await)
    })
    .await?;
    let mut projected = pool.clone();
    for victim in victims
        .iter()
        .filter(|victim| victim.device_key != device_key)
    {
        projected.release(&victim.device_key);
    }
    anyhow::ensure!(
        projected.allocate_for_mode(device_key, mode, fixed.ipv4, fixed.ipv6)? == plan.assigned,
        "address allocation changed during AuthOK confirmation"
    );
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "handshake authentication deadline exceeded"
    );
    admission.assigned =
        pool.allocate_for_mode(device_key, mode, plan.assigned.ipv4, plan.assigned.ipv6)?;
    Ok(admission)
}

/// Tell supported clients that replacement is terminal before closing their carriers.
/// One deadline covers the entire eviction batch; an unresponsive/legacy peer cannot
/// multiply admission latency. Leases remain owned until this bounded delivery ends.
async fn supersede_sessions(sessions: &[Arc<SessionShared>]) {
    #[cfg(feature = "experimental-roaming")]
    {
        let mut deliveries = tokio::task::JoinSet::new();
        for session in sessions {
            let session = session.clone();
            deliveries.spawn(async move {
                let event = crate::protocol::control_v2::ManagementEvent::Kick(
                    crate::protocol::control_v2::Kick {
                        reason: crate::protocol::control_v2::KickReason::SessionSuperseded,
                        message: "Session replaced by a newer connection".to_string(),
                        reconnect_allowed: false,
                    },
                );
                let _ = session.send_management(&event).await;
            });
        }
        let _ = tokio::time::timeout(Duration::from_secs(4), async {
            while deliveries.join_next().await.is_some() {}
        })
        .await;
        // Dropping JoinSet aborts any remaining delivery before leases are reassigned.
    }
    for session in sessions {
        session.kick_all();
    }
}

async fn forward_server_uplink_packet(
    packet: ServerTunPacket,
    #[cfg(feature = "experimental-peer-control")] addr: SocketAddr,
    profile: &Arc<ProfileRuntime>,
    session: &Arc<SessionShared>,
    tun_tx: &TunIngress,
    bytes_recv: &AtomicU64,
    stream_id: u64,
) -> bool {
    #[cfg(feature = "experimental-peer-control")]
    if super::peer_control::handle_frame(profile, session.session_id, addr.ip(), &packet).await {
        return true;
    }
    if let Some(keep_reading) = handle_server_control(&packet, session, session.peer) {
        return keep_reading;
    }
    if packet.is_empty() {
        return true;
    }
    if !session.src_guard.allows_packet(&packet) {
        log::debug!(
            "dropped packet from '{}' - disallowed inner source {} (expected {} or a routed subnet)",
            crate::util::log_identity(&session.username),
            crate::server::acl::packet_source(&packet)
                .map(|source| source.to_string())
                .unwrap_or_else(|| "<malformed>".to_string()),
            session.client_ip
        );
        return true;
    }
    if !session.dst_acl.is_unrestricted() && !session.dst_acl.allows_packet(&packet) {
        log::debug!(
            "ACL: dropped packet from '{}' - destination not in allowed_networks",
            crate::util::log_identity(&session.username)
        );
        return true;
    }
    let limit = session.bandwidth_limit_mbps.load(Ordering::Relaxed);
    let delay = session.rates.upload.consume(packet.len() as u64 * 8, limit);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    bytes_recv.fetch_add(packet.len() as u64, Ordering::Relaxed);
    crate::trace::record(
        crate::trace::Dir::Rx,
        "server.stream",
        packet.len(),
        stream_id,
    );
    tun_tx
        .send_client_packet(profile, session.session_id, session.exit_access, packet)
        .await
        .is_ok()
}

pub(crate) fn encrypt_server_stream_payload(
    server_tx: &std::sync::Mutex<PacketCodec>,
    data: &[u8],
    payload_budget: usize,
    pcfg: &crate::config::server::ProfileConfig,
    wire_record: &mut Vec<u8>,
    padding: &mut Vec<u8>,
) -> bool {
    let pad_cfg = &pcfg.obfuscation.padding;
    let norm_cfg = &pcfg.obfuscation.traffic_normalization;
    let mut obf = Obfuscator::new();
    let normalization_padding = if norm_cfg.enabled && !norm_cfg.round_sizes.is_empty() {
        Obfuscator::normalization_padding_len(data.len(), &norm_cfg.round_sizes, payload_budget)
    } else {
        0
    };
    let base = data
        .len()
        .saturating_add(normalization_padding)
        .saturating_add(60);
    let pad_cap = (pad_cfg.max_bytes as usize).min(payload_budget.saturating_sub(base)) as u16;
    obf.generate_padding_opts_into(
        pad_cfg.enabled,
        pad_cfg.min_bytes,
        pad_cap,
        pad_cfg.randomize,
        pad_cfg.probability,
        padding,
    );
    if norm_cfg.enabled && !norm_cfg.round_sizes.is_empty() {
        obf.append_normalization_padding_into(
            data.len(),
            &norm_cfg.round_sizes,
            payload_budget,
            padding,
        );
    }
    lock_or_recover(server_tx, "handler::data_encrypt")
        .encrypt_packet_into(data, padding, wire_record)
        .is_ok()
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn check_tcp_slot_candidate<'a, R, W>(
    pcfg: &crate::config::server::ProfileConfig,
    session: &'a SessionShared,
    slot: u32,
    nonce: u64,
    reader: &mut R,
    writer: &mut W,
    tx: &std::sync::Mutex<PacketCodec>,
    rx: &mut PacketCodec,
    framing: Framing,
) -> anyhow::Result<super::tcp_slot::Attempt<'a>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use crate::protocol::tcp_slot_probe::{Request, BUDGET, CHUNK, CHUNKS};
    let roaming = session
        .tcp_roaming
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing resume state"))?;
    let attempt = super::tcp_slot::Attempt::claim(&roaming.slot_health, Request { slot, nonce })
        .ok_or_else(|| anyhow::anyhow!("stale or unknown TCP slot probe request"))?;
    let candidate = attempt.candidate;
    if session.bandwidth_limit_mbps.load(Ordering::Relaxed) != 0
        || roaming.ready_carrier(slot) != Some(candidate.old_carrier)
    {
        anyhow::bail!("TCP slot probe is no longer eligible");
    }
    // Preparation overlaps the second observation window. A fast delivery probe
    // alone is not permission to replace a transiently slow or already recovered slot.
    let confirmation_started = tokio::time::Instant::now();
    let confirmed_bps = tokio::time::timeout(super::tcp_slot::CONFIRMATION_BUDGET, async {
        loop {
            let confirmation =
                lock_or_recover(&roaming.slot_health, "tcp_slot::confirm").confirmation(candidate);
            match confirmation {
                super::tcp_slot::Confirmation::Confirmed(rate) => return Ok(rate),
                super::tcp_slot::Confirmation::Rejected => {
                    anyhow::bail!("TCP slot recovered or confirmation evidence became stale");
                }
                super::tcp_slot::Confirmation::Waiting => {}
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP slot degradation was not confirmed in time"))??;
    log::info!(
        "TCP_SLOT_DEGRADATION_CONFIRMED session={} slot={slot} confirmation_wait_ms={}",
        session.session_id,
        confirmation_started.elapsed().as_millis()
    );
    // Keep the delivery probe immediately before COMMIT. Waiting afterwards
    // would age its result and leave the new TCP carrier idle during confirmation.
    static ACTIVE_PROBES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _probe_permit = ACTIVE_PROBES.try_acquire()?;
    let mut payload = vec![0u8; CHUNK];
    let receipt: [u8; 16] = rand::random();
    let mut record = Vec::new();
    let mut padding = Vec::new();
    const RECORD_BUDGET: usize = 1500;
    let mut burst = Vec::with_capacity(CHUNKS * RECORD_BUDGET);
    for index in 0..CHUNKS {
        if index + 1 == CHUNKS {
            payload[..receipt.len()].copy_from_slice(&receipt);
        }
        anyhow::ensure!(
            encrypt_server_stream_payload(
                tx,
                &payload,
                RECORD_BUDGET,
                pcfg,
                &mut record,
                &mut padding
            ),
            "TCP slot probe record could not be encrypted"
        );
        burst.extend_from_slice(&record);
    }
    log::debug!(
        "TCP_SLOT_CANDIDATE_PROBING session={} slot={slot}",
        session.session_id
    );
    // The start record from the client acknowledges JOINOK. The authenticated
    // receipt proves all probe records reached its decoder. Compare TCP wire
    // bytes for both carriers, including padding and transport wrappers.
    let ack_before = super::tcp_slot::acknowledged_bytes();
    let start = tokio::time::Instant::now();
    let mut progress = super::tcp_slot::ProbeProgress::new(burst.len() as u64);
    tokio::time::timeout(BUDGET, async {
        let receipt_future = async {
            writer.write_all_flush(&burst).await?;
            let answer = rx.decrypt_packet(&read_record(reader, framing).await?)?;
            anyhow::ensure!(answer == receipt, "TCP slot probe receipt mismatch");
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(receipt_future);
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                result = &mut receipt_future => break result,
                _ = tick.tick() => {
                    if let Some(bytes) = ack_before.zip(super::tcp_slot::acknowledged_bytes())
                        .and_then(|(before, after)| after.checked_sub(before)) {
                        progress.record(bytes, start.elapsed());
                    }
                }
            }
        }
    })
    .await??;
    let elapsed = start.elapsed();
    let delivered = ack_before
        .zip(super::tcp_slot::acknowledged_bytes())
        .and_then(|(before, after)| after.checked_sub(before))
        .filter(|bytes| *bytes >= burst.len() as u64)
        .ok_or_else(|| anyhow::anyhow!("TCP slot probe lacks kernel delivery evidence"))?;
    progress.record(delivered, elapsed);
    let delivery = progress.delivery(delivered, elapsed);
    drop(_probe_permit);
    // Re-check after the probe, without waiting: the evidence and its continuous
    // degradation epoch must still hold at the cutover decision.
    let (current_bps, severe) = {
        let health = lock_or_recover(&roaming.slot_health, "tcp_slot::compare");
        match health.confirmation(candidate) {
            super::tcp_slot::Confirmation::Confirmed(rate) => {
                (rate.max(confirmed_bps), health.severely_degraded(candidate))
            }
            _ => anyhow::bail!("TCP slot recovered while the replacement was being probed"),
        }
    };
    if session.bandwidth_limit_mbps.load(Ordering::Relaxed) != 0
        || roaming.ready_carrier(slot) != Some(candidate.old_carrier)
        || !candidate.improves(&delivery, current_bps, severe)
    {
        anyhow::bail!(
            "TCP slot candidate did not improve delivery: wire_bytes={delivered} elapsed_ms={} whole_Bps={} warm_Bps={:?} old_recent_Bps={current_bps}",
            elapsed.as_millis(), delivery.whole_bps(), delivery.warm_bps()
        );
    }
    log::info!(
        "TCP_SLOT_CANDIDATE_VALIDATED session={} slot={slot} elapsed_ms={} wire_bytes={delivered} whole_Bps={} warm_Bps={:?} old_recent_Bps={current_bps}",
        session.session_id,
        elapsed.as_millis(), delivery.whole_bps(), delivery.warm_bps()
    );
    Ok(attempt)
}

/// Run one bonded connection (stream) of a session: a reader task (decrypt →
/// TUN) and the writer/heartbeat/idle loop. Adds itself to the session on entry
/// and detaches on exit, tearing the session down when it was the last stream.
#[allow(clippy::too_many_arguments)]
async fn run_stream<R, W>(
    profile: Arc<ProfileRuntime>,
    session: Arc<SessionShared>,
    addr: SocketAddr,
    tun_tx: TunIngress,
    mut read_half: R,
    write_half: W,
    server_tx: Arc<std::sync::Mutex<PacketCodec>>,
    server_rx: PacketCodec,
    framing: Framing,
    stream_id: u64,
    stream_attach: StreamAttach,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: crate::protocol::obfs::CarrierWriteControl + Unpin + Send,
{
    let progress = write_half.write_progress();
    let mut write_half = crate::protocol::stream_io::StallGuard::observing(write_half, progress);
    let pcfg = &profile.config;
    let hb_config = &pcfg.obfuscation.heartbeat;
    let heartbeat_enabled = hb_config.enabled
        && hb_config.interval_ms > 0
        && !(framing == Framing::Raw && pcfg.obfuscation.mode == "reality-tls");
    let heartbeat_interval = Duration::from_millis(if heartbeat_enabled {
        hb_config.interval_ms
    } else {
        DEFAULT_HEARTBEAT_INTERVAL_MS
    });
    let idle_timeout = Duration::from_secs(pcfg.performance.connection.idle_timeout_secs);

    let queue_capacity = crate::transport_core::buffer_pool::bonded_queue_capacity(
        session.wire_pool.buffer_count(),
        session.max_streams,
    );
    let (tx, mut rx) = mpsc::channel::<PooledBuffer>(queue_capacity);
    #[cfg(feature = "experimental-roaming")]
    let (terminal_management_tx, mut terminal_management_rx) = mpsc::channel(1);
    let (kick_tx, mut kick_rx) = mpsc::channel::<()>(1);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    #[cfg(feature = "experimental-roaming")]
    let (retire_tx, mut retire_rx) = tokio::sync::watch::channel(false);
    #[cfg(feature = "experimental-roaming")]
    let retire_deadline_rx = retire_rx.clone();
    #[cfg(feature = "experimental-roaming")]
    let mut drain_before_downlink = None;
    if !session.try_add_stream(
        StreamHandle {
            #[cfg(feature = "experimental-roaming")]
            logical_slot_id: stream_attach.logical_slot_id(),
            #[cfg(feature = "experimental-roaming")]
            ready: stream_attach.initially_ready(),
            stream_id,
            #[cfg(target_os = "linux")]
            tcp_sample: None,
            codec: server_tx.clone(),
            writer: tx,
            #[cfg(feature = "experimental-roaming")]
            terminal_management: terminal_management_tx,
            kick_tx,
            #[cfg(feature = "experimental-roaming")]
            retire_tx,
            shutdown_tx: shutdown_tx.clone(),
        },
        stream_attach.authenticated_resume_overflow(),
    ) {
        // The lookup/count in handle_client is only a fast-path. This is the authoritative,
        // lock-serialized admission against both max_streams and session revocation.
        log::warn!(
            "Stream from {} dropped: session for '{}' is revoked or at max_streams ({})",
            addr,
            crate::util::log_identity(&session.username),
            session.max_streams
        );
        #[cfg(feature = "experimental-roaming")]
        if let StreamAttach::Resume { reservation } = stream_attach {
            profile.tcp_roaming_metrics.note_failure();
            abort_tcp_resume(&profile, &session, reservation, addr);
        }
        return;
    }

    #[cfg(feature = "experimental-roaming")]
    if matches!(stream_attach, StreamAttach::Primary) {
        if let Some(roaming) = &session.tcp_roaming {
            roaming.mark_initial_transport_attached();
        }
    }

    // Keep the receive codec here until a resume transaction has completed its second phase.
    // A candidate occupies a non-ready overflow slot while the old carrier remains schedulable.
    let mut server_rx = server_rx;

    // A JOIN is prepared only after its StreamHandle occupies a real slot. For authenticated
    // resume this acknowledgement is deliberately not the commit point: the client must first
    // commit its exact platform path and prove that fact over this fresh carrier.
    let join_slot = match stream_attach {
        StreamAttach::Primary => None,
        StreamAttach::LegacyJoin { logical_slot_id } => Some(logical_slot_id),
        #[cfg(feature = "experimental-roaming")]
        StreamAttach::Resume { reservation } => Some(reservation.logical_slot_id()),
    };
    if let Some(stream_index) = join_slot {
        let ack = {
            let mut codec = lock_or_recover(&server_tx, "handler::join_ack");
            codec.encrypt_packet(crate::protocol::roaming::TCP_RESUME_PREPARED_ACK, &[])
        };
        let ack_result = match ack {
            Ok(bytes) => write_half
                .write_all_flush(&bytes)
                .await
                .map_err(anyhow::Error::from),
            Err(error) => Err(anyhow::Error::from(error)),
        };
        if let Err(error) = ack_result {
            log::warn!(
                "Stream #{} for '{}' failed before JOINOK on profile '{}' from {}: {}",
                stream_index,
                crate::util::log_identity(&session.username),
                profile.name,
                addr,
                error
            );
            #[cfg(feature = "experimental-roaming")]
            if let StreamAttach::Resume { reservation } = stream_attach {
                profile.tcp_roaming_metrics.note_failure();
                session.remove_stream(stream_id);
                abort_tcp_resume(&profile, &session, reservation, addr);
                return;
            }
            detach_stream(&profile, &session, stream_id, addr).await;
            return;
        }

        #[cfg(feature = "experimental-roaming")]
        if let StreamAttach::Resume { reservation } = stream_attach {
            #[cfg(target_os = "linux")]
            let mut slot_attempt = None;
            #[cfg(target_os = "linux")]
            let mut receipt_required = false;
            #[cfg(not(target_os = "linux"))]
            let receipt_required = false;
            let client_commit = async {
                let record = tokio::time::timeout(
                    TCP_RESUME_COMMIT_TIMEOUT,
                    read_record(&mut read_half, framing),
                )
                .await
                .map_err(|_| anyhow::anyhow!("client commit confirmation timed out"))??;
                let mut plaintext = server_rx.decrypt_packet(&record)?;
                #[cfg(target_os = "linux")]
                if let Some(nonce) = crate::protocol::tcp_slot_probe::probe_nonce(&plaintext) {
                    slot_attempt = Some(
                        check_tcp_slot_candidate(
                            pcfg,
                            &session,
                            reservation.logical_slot_id(),
                            nonce,
                            &mut read_half,
                            &mut write_half,
                            &server_tx,
                            &mut server_rx,
                            framing,
                        )
                        .await?,
                    );
                    let record = tokio::time::timeout(
                        crate::protocol::tcp_slot_probe::BUDGET,
                        read_record(&mut read_half, framing),
                    )
                    .await??;
                    plaintext = server_rx.decrypt_packet(&record)?;
                }
                #[cfg(target_os = "linux")]
                if let Some((challenge, receipt)) =
                    crate::protocol::tcp_slot_probe::recovery_payload(&plaintext)
                {
                    use crate::protocol::tcp_slot_probe::RECOVERY_BUDGET;
                    receipt_required = receipt;
                    let reply = lock_or_recover(&server_tx, "tcp::recovery_reply")
                        .encrypt_packet(challenge, &[])?;
                    plaintext = tokio::time::timeout(RECOVERY_BUDGET, async {
                        write_half.write_all_flush(&reply).await?;
                        let record = read_record(&mut read_half, framing).await?;
                        Ok::<_, anyhow::Error>(server_rx.decrypt_packet(&record)?)
                    })
                    .await??;
                }
                if plaintext != crate::protocol::roaming::TCP_RESUME_COMMIT {
                    anyhow::bail!("unexpected TCP resume commit confirmation");
                }
                // The old carrier remains usable while a recovery client is still
                // waiting for its COMMIT_ACK. The authenticated receipt is ordered
                // before the client's first data on the candidate stream.
                #[cfg(target_os = "linux")]
                if receipt_required {
                    crate::protocol::tcp_slot_probe::await_recovery_receipt(
                        &mut read_half,
                        &mut write_half,
                        &server_tx,
                        &mut server_rx,
                        framing,
                    )
                    .await?;
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(error) = client_commit {
                profile.tcp_roaming_metrics.note_failure();
                session.remove_stream(stream_id);
                abort_tcp_resume(&profile, &session, reservation, addr);
                log::warn!(
                    "TCP resume candidate for '{}' aborted before commit; old carrier remains active: {}",
                    crate::util::log_identity(&session.username),
                    error
                );
                return;
            }

            let Some(roaming) = &session.tcp_roaming else {
                profile.tcp_roaming_metrics.note_failure();
                session.remove_stream(stream_id);
                return;
            };
            let outcome = match roaming.commit_resume(reservation, stream_id) {
                Ok(outcome) => outcome,
                Err(error) => {
                    profile.tcp_roaming_metrics.note_failure();
                    session.remove_stream(stream_id);
                    abort_tcp_resume(&profile, &session, reservation, addr);
                    log::warn!(
                        "Authenticated JOIN for '{}' lost its reservation before commit: {}",
                        crate::util::log_identity(&session.username),
                        error
                    );
                    return;
                }
            };
            // This is the only point that retires the old carrier: the new socket completed its
            // handshake, JOINOK reached the client, and COMMIT_PATH succeeded on the platform.
            drain_before_downlink = session.activate_resume_stream(stream_id, outcome);
            #[cfg(target_os = "linux")]
            if let Some(attempt) = slot_attempt.take() {
                attempt.committed();
            }
            if !receipt_required {
                let commit_ack = {
                    let mut codec = lock_or_recover(&server_tx, "handler::join_commit_ack");
                    codec.encrypt_packet(crate::protocol::roaming::TCP_RESUME_COMMIT_ACK, &[])
                };
                let commit_ack_result = match commit_ack {
                    Ok(bytes) => write_half
                        .write_all_flush(&bytes)
                        .await
                        .map_err(anyhow::Error::from),
                    Err(error) => Err(anyhow::Error::from(error)),
                };
                if let Err(error) = commit_ack_result {
                    profile.tcp_roaming_metrics.note_failure();
                    log::warn!(
                        "TCP resume for '{}' committed but its final acknowledgement failed: {}",
                        crate::util::log_identity(&session.username),
                        error
                    );
                    detach_stream(&profile, &session, stream_id, addr).await;
                    return;
                }
            }
            profile.tcp_roaming_metrics.note_commit();
            log::info!(
                "ROAMING transport=tcp event=commit profile='{}' user='{}' peer={}",
                profile.name,
                crate::util::log_identity(&session.username),
                addr
            );
        }

        super::connection_log::authenticated_tcp(
            format_args!("TCP stream JOINed session stream_index={stream_index}"),
            &profile.name,
            &pcfg.tun.name,
            session.session_id,
            &session.username,
            session.client_ip,
        );
    }

    let base = tokio::time::Instant::now();
    let last_act = Arc::new(AtomicU64::new(0));
    let last_rx = Arc::new(AtomicU64::new(0));
    let (dead_tx, mut dead_rx) = mpsc::channel::<()>(1);

    let reader_abort = {
        let tun_tx = tun_tx.clone();
        let profile_r = profile.clone();
        let bytes_recv = session.bytes_recv.clone();
        let session_r = session.clone();
        let last_act = last_act.clone();
        let last_rx = last_rx.clone();
        let addr_r = addr;
        let mut shutdown_rx = shutdown_rx;
        profile.tasks.spawner().spawn_abortable(async move {
            let recordizer_runtime = session_r.recordizer.as_ref().map(|config| {
                crate::protocol::recordizer::RuntimeConfig::from_config(
                    config,
                    crate::protocol::packet::MAX_TUNNEL_MTU,
                    profile_r.config.tun.mtu.max(0) as usize + 64,
                )
                .expect("validated TCP recordizer configuration")
            });
            let mut mux_packets = Vec::new();
            let mut mux_rx =
                recordizer_runtime.map(crate::protocol::recordizer::Reassembler::new);
            'reader: loop {
                // Idle streams must not reserve the shared TUN pool. Read one prefix byte
                // before acquiring a slot; the rest of the record retains the same bounded
                // pool/backpressure policy. Cancellation remains terminal: never reuse a
                // stream after consuming a prefix or a partial record.
                let record = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    result = crate::transport_core::pooled_record::read_pooled_record(
                        &mut read_half,
                        framing,
                        &tun_tx.pool,
                    ) => result,
                };
                match record {
                    Ok(mut plaintext) => {
                        let now = base.elapsed().as_millis() as u64;
                        match server_rx.decrypt_packet_in_place(plaintext.as_vec_mut()) {
                            Ok(()) => {
                                // Outer framing alone is not activity: only a record that
                                // passes the inner AEAD may retain the lease/client slot.
                                last_act.store(now, Ordering::Relaxed);
                                // rx-liveness advances ONLY on a successful decrypt:
                                // undecryptable traffic must not keep a dead session
                                // (and its pool IP) alive past the rx-dead reaper.
                                last_rx.store(now, Ordering::Relaxed);
                                #[cfg(feature = "experimental-peer-control")]
                                if super::peer_control::handle_frame(&profile_r, session_r.session_id, addr_r.ip(), &plaintext).await {
                                    continue;
                                }
                                // Priority terminal controls bypass PACKET_MUX_V1. Recognize a
                                // direct authenticated ACK/CLOSE before the recordizer; ordinary
                                // recordized controls are still consumed by
                                // forward_server_uplink_packet after mux decode.
                                if let Some(keep_reading) =
                                    handle_server_control(&plaintext, &session_r, addr_r)
                                {
                                    if keep_reading {
                                        continue;
                                    }
                                    break 'reader;
                                }
                                if let Some(reassembler) = mux_rx.as_mut() {
                                    if plaintext.is_empty() {
                                        continue;
                                    }
                                    // A complete single packet keeps its original pool permit. Multi-packet
                                    // records must release the input before any asynchronous forwarding.
                                    match reassembler.decode_single_whole_in_place(plaintext.as_vec_mut()) {
                                        Ok(true) => mux_packets.push(ServerTunPacket::Pooled(plaintext)),
                                        Ok(false) => {
                                            let result = reassembler.decode_owned_with(&plaintext, |packet| {
                                                mux_packets.push(ServerTunPacket::Fragment(packet.into_owned()));
                                            });
                                            drop(plaintext);
                                            if let Err(error) = result {
                                                log::debug!("recordizer decode error from {}: {}", addr_r, error);
                                                continue;
                                            }
                                        }
                                        Err(error) => {
                                            log::debug!("recordizer decode error from {}: {}", addr_r, error);
                                            continue;
                                        }
                                    }
                                    for packet in mux_packets.drain(..) {
                                        if !forward_server_uplink_packet(
                                            packet,
                                            #[cfg(feature = "experimental-peer-control")]
                                            addr_r,
                                            &profile_r,
                                            &session_r,
                                            &tun_tx,
                                            &bytes_recv,
                                            stream_id,
                                        )
                                        .await
                                        {
                                            break 'reader;
                                        }
                                    }
                                    // Do not retain an unusually large descriptor array for the session.
                                    if mux_packets.capacity() > 64 {
                                        mux_packets = Vec::new();
                                    }
                                    continue;
                                }
                                if !plaintext.is_empty() {
                                    // Destination ACL (`allowed_networks`). Checked AFTER
                                    // AEAD/replay (so only authenticated traffic is judged)
                                    // and BEFORE the TUN. Unrestricted sessions — the
                                    // default — short-circuit and pay nothing.
                                    // Source guard first: a forged source is a lie
                                    // about identity, so judge it before anything that
                                    // reasons about this session's rights.
                                    if !session_r.src_guard.allows_packet(&plaintext) {
                                        log::debug!(
                                            "dropped packet from '{}' — disallowed inner source {} (expected {} or a routed subnet)",
                                            crate::util::log_identity(&session_r.username),
                                            crate::server::acl::packet_source(&plaintext)
                                                .map(|source| source.to_string())
                                                .unwrap_or_else(|| "<malformed>".to_string()),
                                            session_r.client_ip
                                        );
                                        continue;
                                    }
                                    if !session_r.dst_acl.is_unrestricted()
                                        && !session_r.dst_acl.allows_packet(&plaintext)
                                    {
                                        log::debug!(
                                            "ACL: dropped packet from '{}' — destination not in allowed_networks",
                                            crate::util::log_identity(&session_r.username)
                                        );
                                        continue;
                                    }
                                    // Throttle client->server upload against the aggregate
                                    // per-session upload bucket. It is shared by all bonded
                                    // readers but independent from the download allowance.
                                    let limit =
                                        session_r.bandwidth_limit_mbps.load(Ordering::Relaxed);
                                    let delay = session_r
                                        .rates
                                        .upload
                                        .consume(plaintext.len() as u64 * 8, limit);
                                    if !delay.is_zero() {
                                        tokio::time::sleep(delay).await;
                                    }
                                    bytes_recv.fetch_add(plaintext.len() as u64, Ordering::Relaxed);
                                    crate::trace::record(
                                        crate::trace::Dir::Rx,
                                        "server.stream",
                                        plaintext.len(),
                                        stream_id,
                                    );
                                    if tun_tx
                                        .send_client_packet(
                                            &profile_r,
                                            session_r.session_id,
                                            session_r.exit_access,
                                            ServerTunPacket::Pooled(plaintext),
                                        )
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Err(e) => log::debug!("Decrypt error from {}: {}", addr_r, e),
                        }
                    }
                    Err(e) => {
                        // Distinguish a clean close/EOF from a framing desync (under-load
                        // PacketTooLarge / short-record) so the latter shows up in logs;
                        // the stream teardown path is the same either way.
                        match e {
                            crate::protocol::packet::PacketError::ConnectionClosed => {
                                log::debug!("Stream {} read closed (clean)", addr_r)
                            }
                            other => log::warn!(
                                "Stream {} framing desync ({:?}) — closing",
                                addr_r,
                                other
                            ),
                        }
                        break;
                    }
                }
            }
            let _ = dead_tx.try_send(());
        })
    };

    let mut idle_check = tokio::time::interval(Duration::from_secs(5));
    idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let idle_ms = idle_timeout.as_millis() as u64;
    let mut last_tx_ms: u64 = base.elapsed().as_millis() as u64;

    // Flow-shaping (Phase 1, DPI-AUDIT 6.1/6.2): when enabled, idle cover traffic
    // at exponential (non-periodic) gaps REPLACES the fixed heartbeat — the same
    // empty-payload encrypted record the peer drops, but no metronome beacon and
    // no dead air. Real packets are never delayed; only genuine idle is filled,
    // capped by the cover budget.
    let mut shaper = crate::protocol::Shaper::new(
        pcfg.obfuscation.traffic_shaping.to_shaping(),
        std::time::Instant::now(),
    )
    .with_shared_budget(session.cover_budget.clone());
    let shaping_on = shaper.enabled();
    let heartbeat_enabled = heartbeat_enabled && !shaping_on;
    let mut heartbeat_deadline = tokio::time::Instant::now()
        + crate::protocol::randomized_heartbeat_delay(
            heartbeat_interval,
            Duration::from_millis(hb_config.jitter_ms),
        );
    let rx_dead_ms = crate::protocol::liveness_deadline(
        heartbeat_enabled,
        heartbeat_interval,
        Duration::from_millis(hb_config.jitter_ms),
        shaping_on,
        Duration::from_millis(pcfg.obfuscation.traffic_shaping.idle_gap_max_ms),
    )
    .map(|deadline| u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX));
    // NB: never hold a `ThreadRng` (it is `!Send`) across the loop's `.await`s —
    // pass a fresh temporary at each call so the select future stays `Send`.
    let mut cover_deadline = tokio::time::Instant::now() + shaper.next_gap(&mut rand::rng());
    let mut padding = Vec::with_capacity(crate::protocol::packet::MAX_RECORD_SIZE);
    let mut cover_record = Vec::with_capacity(session.wire_pool.buffer_capacity());
    let mut wire_record = Vec::with_capacity(
        crate::protocol::packet::TLS_RECORD_HEADER + crate::protocol::packet::MAX_RECORD_SIZE,
    );
    let recordizer_runtime = session.recordizer.as_ref().map(|config| {
        crate::protocol::recordizer::RuntimeConfig::from_config(
            config,
            crate::protocol::packet::MAX_TUNNEL_MTU,
            pcfg.tun.mtu.max(0) as usize + 64,
        )
        .expect("validated TCP recordizer configuration")
    });
    let recordizer_socket_batch = framing == Framing::Tls
        && !shaping_on
        && offer_recordizer_socket_batch(pcfg, session.recordizer.as_ref());
    let mut mux_writes = crate::protocol::stream_io::RecordizerSocketBatch::default();
    if recordizer_socket_batch {
        log::info!("Recordizer opportunistic socket batching enabled (server)");
    }
    let mut recordizer = recordizer_runtime.map(crate::protocol::recordizer::Recordizer::new);
    use crate::protocol::stream_io::{
        legacy_socket_bulk, LegacySocketBatch, LEGACY_SOCKET_BATCH_MAX,
    };
    let legacy_socket_batch = framing == Framing::Tls
        && recordizer.is_none()
        && !shaping_on
        && offer_legacy_socket_batch(pcfg);
    let legacy_socket_batch_mode = crate::protocol::stream_io::legacy_socket_batch_mode(
        &pcfg.obfuscation.mode,
        pcfg.obfuscation.awg.enabled,
    )
    .filter(|_| legacy_socket_batch);
    let mut legacy_writes = LegacySocketBatch::for_mode(legacy_socket_batch_mode);
    if let Some(mode) = legacy_socket_batch_mode {
        log::info!("{mode} legacy socket batching enabled (server)");
    }

    // Reapers and cancellation supervise the whole pump, not individual select
    // branches. A pending record/flush or long pacing wait cannot hide expiry.
    let health = async {
        loop {
            idle_check.tick().await;
            let now = base.elapsed().as_millis() as u64;
            if idle_ms > 0 && now.saturating_sub(last_act.load(Ordering::Relaxed)) > idle_ms {
                break;
            }
            if let Some(rx_dead) = rx_dead_ms {
                if now.saturating_sub(last_rx.load(Ordering::Relaxed)) > rx_dead {
                    log::info!(
                        "Stream {} ({}) reaped: no inbound for >{}s on profile '{}'",
                        addr,
                        crate::util::log_identity(&session.username),
                        rx_dead / 1000,
                        profile.name
                    );
                    break;
                }
            }
        }
    };
    {
        #[cfg(target_os = "linux")]
        let dequeued = AtomicU64::new(0);
        #[cfg(target_os = "linux")]
        let observe_slot = super::tcp_slot::active();
        #[cfg(target_os = "linux")]
        let slot_observation = super::tcp_slot::observe(
            &profile.name,
            session.session_id,
            stream_attach.logical_slot_id(),
            stream_id,
            addr,
            &dequeued,
            |window, sample| {
                if let Some(stream) = lock_or_recover(&session.streams, "tcp_slot::sample")
                    .iter_mut()
                    .find(|stream| stream.stream_id == stream_id)
                {
                    stream.tcp_sample = Some(sample);
                }
                session.observe_tcp_slot(stream_attach.logical_slot_id(), window);
            },
        );
        #[cfg(not(target_os = "linux"))]
        let slot_observation = std::future::pending::<()>();
        let pump = async {
            #[cfg(feature = "experimental-roaming")]
            if let Some(previous) = drain_before_downlink {
                let drain_started = std::time::Instant::now();
                // Admit packets to the replacement immediately, but keep their
                // downlink behind the old carrier's final records. Otherwise a
                // healthy new socket overtakes the old tail and triggers inner
                // TCP retransmission/recovery even when the tail is delivered.
                if !wait_for_tcp_carrier_drain(previous, TCP_CARRIER_DRAIN_WAIT).await {
                    log::error!(
                        "TCP slot handoff could not retire its old carrier; fencing session {}",
                        session.session_id
                    );
                    session.kick_all();
                    return;
                }
                log::info!(
                    "TCP_SLOT_DRAIN_COMPLETE session={} slot={} elapsed_ms={}",
                    session.session_id,
                    stream_attach.logical_slot_id(),
                    drain_started.elapsed().as_millis()
                );
            }
            'writer: loop {
                #[cfg(feature = "experimental-roaming")]
                let retiring = *retire_rx.borrow();
                #[cfg(feature = "experimental-roaming")]
                if retiring {
                    // No new flow selects this carrier after the atomic slot swap.
                    // Close admission at a record boundary, preserving accepted packets.
                    rx.close();
                }
                let mux_deadline = recordizer
                    .as_ref()
                    .and_then(|mux| mux.deadline())
                    .map(tokio::time::Instant::from_std)
                    .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400));
                #[cfg(feature = "experimental-roaming")]
                let terminal_management = terminal_management_rx.recv();
                #[cfg(not(feature = "experimental-roaming"))]
                let terminal_management = std::future::pending::<()>();
                tokio::pin!(terminal_management);
                #[cfg(feature = "experimental-roaming")]
                let wait_retirement = !*retire_rx.borrow();
                #[cfg(not(feature = "experimental-roaming"))]
                let wait_retirement = false;
                #[cfg(feature = "experimental-roaming")]
                let retirement_event = retire_rx.changed();
                #[cfg(not(feature = "experimental-roaming"))]
                let retirement_event = std::future::pending::<()>();
                tokio::select! {
                    biased;

                    _ = retirement_event, if wait_retirement => {
                        rx.close();
                    }

                    control = std::future::poll_fn(|cx| crate::protocol::obfs::CarrierWriteControl::poll_control(&mut write_half,cx)) => {
                        if control.is_err() {break;}
                    }

                    _terminal_event = &mut terminal_management => {
                        #[cfg(feature = "experimental-roaming")]
                        {
                        let Some(terminal) = _terminal_event else { break };
                        let mut delivered = true;
                        'terminal: for _ in 0..terminal.repetitions {
                            for frame in &terminal.frames {
                                if !encrypt_server_stream_payload(
                                    &server_tx,
                                    frame,
                                    crate::protocol::packet::MAX_TUNNEL_MTU,
                                    pcfg,
                                    &mut wire_record,
                                    &mut padding,
                                ) || write_half.write_all_flush(&wire_record).await.is_err()
                                {
                                    delivered = false;
                                    break 'terminal;
                                }
                                last_tx_ms = base.elapsed().as_millis() as u64;
                                heartbeat_deadline = tokio::time::Instant::now()
                                    + crate::protocol::randomized_heartbeat_delay(
                                        heartbeat_interval,
                                        Duration::from_millis(hb_config.jitter_ms),
                                    );
                            }
                        }
                        let _ = terminal.sent.send(delivered);
                        if !delivered {
                            break 'writer;
                        }
                        }
                        #[cfg(not(feature = "experimental-roaming"))]
                        unreachable!("disabled terminal-management future is pending");
                    }

                    packet = rx.recv() => {
                        let Some(packet) = packet else {
                            #[cfg(feature = "experimental-roaming")]
                            if retiring {
                                if let Some(payload) = recordizer.as_mut().and_then(|mux| mux.flush()) {
                                    if !encrypt_server_stream_payload(
                                        &server_tx,
                                        &payload,
                                        crate::protocol::packet::MAX_TUNNEL_MTU,
                                        pcfg,
                                        &mut wire_record,
                                        &mut padding,
                                    ) || write_half.write_all_flush(&wire_record).await.is_err()
                                    {
                                        break 'writer;
                                    }
                                }
                                if write_half.shutdown().await.is_err() {
                                    break 'writer;
                                }
                                log::info!(
                                    "TCP_SLOT_DRAIN_HALF_CLOSED session={} slot={} carrier={}",
                                    session.session_id,
                                    stream_attach.logical_slot_id(),
                                    stream_id
                                );
                                // TCP ACK alone does not prove the peer decoded its final records.
                                // Its reader consumes our EOF and closes its write half; dead_rx
                                // then completes the normal cleanup. The outer deadline bounds a
                                // black-holed or non-cooperating peer without blocking the new slot.
                                std::future::pending::<()>().await;
                            }
                            break 'writer;
                        };
                        if session.is_revoked() {
                            continue;
                        }
                        macro_rules! flush_recordizer_writes {
                            () => {
                                if mux_writes.has_records() {
                                    if mux_writes.flush(&mut write_half).await.is_err() { break 'writer; }
                                    last_tx_ms = base.elapsed().as_millis() as u64;
                                    heartbeat_deadline = tokio::time::Instant::now()
                                        + crate::protocol::randomized_heartbeat_delay(
                                            heartbeat_interval,
                                            Duration::from_millis(hb_config.jitter_ms),
                                        );
                                }
                            }
                        }
                        let opportunistic = session.recordizer.as_ref().is_some_and(|mux| mux.batch.mode == "opportunistic");
                        let mut packets = Vec::new();
                        if opportunistic && !shaper.stealth() && session.bandwidth_limit_mbps.load(Ordering::Relaxed) == 0 {
                            while packets.len() + 1 < crate::transport_core::udp_batch::MAX_BATCH {
                                match rx.try_recv() {
                                    Ok(packet) => {
                                        let priority = crate::protocol::control_v2::is_control_v2(packet.as_ref());
                                        if packets.is_empty() { packets.reserve_exact(crate::transport_core::udp_batch::MAX_BATCH - 1); }
                                        packets.push(packet);
                                        if priority { break; }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        if legacy_socket_batch && legacy_socket_bulk(packet.as_ref())
                            && session.bandwidth_limit_mbps.load(Ordering::Relaxed) == 0
                        {
                            while packets.len() + 1 < LEGACY_SOCKET_BATCH_MAX {
                                let Ok(next) = rx.try_recv() else { break };
                                let bulk = legacy_socket_bulk(next.as_ref());
                                packets.push(next);
                                if !bulk { break; }
                            }
                        }
                        let batch_len = packets.len() + 1;
                        let mut coalesce = legacy_socket_batch && batch_len > 1;
                        let mut group_mux = recordizer_socket_batch;
                        for (batch_index, packet) in std::iter::once(packet).chain(packets).enumerate() {
                        last_act.store(base.elapsed().as_millis() as u64, Ordering::Relaxed);
                        crate::trace::record(
                            crate::trace::Dir::Tx, "server.stream", packet.len(), stream_id,
                        );
                        // Aggregate per-session download throttle: all bonded writers share this
                        // bucket, so multipath cannot multiply the cap by N. Upload has an
                        // independent bucket, allowing the configured rate in both directions.
                        // Stealth mode caps the data plane to the (lower) stealth rate so the
                        // flow stops looking like a line-rate bulk download.
                        let priority_control =
                            crate::protocol::control_v2::is_control_v2(packet.as_ref());
                        #[cfg(target_os = "linux")]
                        if observe_slot && !priority_control {
                            dequeued.fetch_add(packet.len() as u64, Ordering::Relaxed);
                        }
                        let bw = session.bandwidth_limit_mbps.load(Ordering::Relaxed);
                        if group_mux && (priority_control || bw != 0) {
                            flush_recordizer_writes!();
                            group_mux = false;
                        }
                        if coalesce && (bw != 0 || !legacy_socket_bulk(packet.as_ref())) {
                            if legacy_writes.flush(&mut write_half).await.is_err() {
                                break 'writer;
                            }
                            coalesce = false;
                        }
                        let limit = if shaping_on && shaper.stealth() {
                            let sr = shaper.stealth_rate_mbps();
                            if bw == 0 { sr } else { bw.min(sr) }
                        } else {
                            bw
                        };
                        let delay = if priority_control {
                            Duration::ZERO
                        } else {
                            session
                                .rates
                                .download
                                .consume(packet.len() as u64 * 8, limit)
                        };
                        if shaping_on && shaper.stealth() && !delay.is_zero() {
                            // STEALTH: instead of one smooth sleep (which evens the spacing
                            // into a metronome — a WORSE tell), fill the rate-cap gap with
                            // jittered small cover packets. This (a) breaks the 100% full-MTU
                            // size histogram and (b) makes the timing irregular (not a flat
                            // rate). Cover is budget-capped separately from the data rate.
                            let pacing = crate::protocol::shaper::StealthPacing::new(delay);
                            while let Some(step) = pacing.next_step() {
                                let csize = shaper.next_size(&mut rand::rng());
                                let cover_ready = if step.cover && shaper.try_spend(csize, std::time::Instant::now()) {
                                    let mut obf = Obfuscator::new();
                                    obf.generate_padding_into(
                                        csize as u16,
                                        csize as u16,
                                        &mut padding,
                                    );
                                    let mut codec = lock_or_recover(&server_tx, "handler::stealth_cover");
                                    codec
                                        .encrypt_packet_into(&[], &padding, &mut cover_record)
                                        .is_ok()
                                } else {
                                    false
                                };
                                if cover_ready && write_half.write_all_flush(&cover_record).await.is_err() {
                                    break 'writer;
                                }
                                tokio::time::sleep_until(step.resume_at).await;
                            }
                        } else if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if session.is_revoked() {
                            continue 'writer;
                        }
                        let packet_len = packet.len();
                        if let Some(mux) = recordizer.as_mut() {
                            let ready = mux.push(packet.as_ref(), std::time::Instant::now());
                            drop(packet);
                            let mut payloads = match ready {
                                Ok(payloads) => payloads,
                                Err(error) => {
                                    flush_recordizer_writes!();
                                    log::debug!("server TCP recordizer dropped a packet: {error}");
                                    if opportunistic { break 'writer; }
                                    continue;
                                }
                            };
                            if priority_control {
                                if let Some(payload) = mux.flush() {
                                    payloads.push(payload);
                                }
                            }
                            if batch_index + 1 == batch_len {
                                if let Some(payload) = mux.finish_ready_batch() { payloads.push(payload); }
                            }
                            let payload_count = payloads.len();
                            for (payload_index, payload) in payloads.into_iter().enumerate() {
                                if !encrypt_server_stream_payload(
                                    &server_tx,
                                    &payload,
                                    crate::protocol::packet::MAX_TUNNEL_MTU,
                                    pcfg,
                                    &mut wire_record,
                                    &mut padding,
                                ) {
                                    flush_recordizer_writes!();
                                    continue;
                                }
                                if group_mux && payload.len() >= 256
                                    && (mux_writes.has_records() || batch_index + 1 < batch_len
                                        || payload_index + 1 < payload_count)
                                {
                                    if mux_writes.push(&wire_record, payload.len()) { flush_recordizer_writes!(); }
                                    continue;
                                }
                                flush_recordizer_writes!();
                                if write_half.write_all_flush(&wire_record).await.is_err() {
                                    break 'writer;
                                }
                                last_tx_ms = base.elapsed().as_millis() as u64;
                                heartbeat_deadline = tokio::time::Instant::now()
                                    + crate::protocol::randomized_heartbeat_delay(
                                        heartbeat_interval,
                                        Duration::from_millis(hb_config.jitter_ms),
                                    );
                            }
                        } else {
                            let packet_budget = crate::protocol::ip::parse_ip_packet(packet.as_ref())
                                .ok()
                                .and_then(|meta| session.downlink_mtu(pcfg.tun.mtu, meta.version))
                                .map(usize::from)
                                .unwrap_or_else(|| pcfg.tun.mtu.max(0) as usize)
                                .max(packet_len)
                                .min(crate::protocol::packet::MAX_TUNNEL_MTU);
                            let encrypted = encrypt_server_stream_payload(
                                &server_tx,
                                packet.as_ref(),
                                packet_budget,
                                pcfg,
                                &mut wire_record,
                                &mut padding,
                            );
                            drop(packet);
                            if encrypted {
                                if coalesce {
                                    legacy_writes.push(&wire_record, packet_len);
                                    continue;
                                }
                                if write_half.write_all_flush(&wire_record).await.is_err() {
                                    break 'writer;
                                }
                                last_tx_ms = base.elapsed().as_millis() as u64;
                                heartbeat_deadline = tokio::time::Instant::now()
                                    + crate::protocol::randomized_heartbeat_delay(
                                        heartbeat_interval,
                                        Duration::from_millis(hb_config.jitter_ms),
                                    );
                            }
                        }
                    }
                        flush_recordizer_writes!();
                        if legacy_socket_batch {
                            match legacy_writes.flush(&mut write_half).await {
                                Ok(bytes) if bytes != 0 => {
                                    last_tx_ms = base.elapsed().as_millis() as u64;
                                    heartbeat_deadline = tokio::time::Instant::now()
                                        + crate::protocol::randomized_heartbeat_delay(
                                            heartbeat_interval,
                                            Duration::from_millis(hb_config.jitter_ms),
                                        );
                                }
                                Ok(_) => {}
                                Err(_) => break 'writer,
                            }
                        }

                        }
                    _ = tokio::time::sleep_until(mux_deadline),
                        if recordizer.as_ref().is_some_and(|mux| mux.is_pending()) =>
                    {
                        if let Some(payload) = recordizer
                            .as_mut()
                            .and_then(|mux| mux.flush_due(std::time::Instant::now()))
                        {
                            let encrypted = encrypt_server_stream_payload(
                                &server_tx,
                                &payload,
                                crate::protocol::packet::MAX_TUNNEL_MTU,
                                pcfg,
                                &mut wire_record,
                                &mut padding,
                            );
                            if encrypted && write_half.write_all_flush(&wire_record).await.is_err() {
                                break;
                            }
                            last_tx_ms = base.elapsed().as_millis() as u64;
                            heartbeat_deadline = tokio::time::Instant::now()
                                + crate::protocol::randomized_heartbeat_delay(
                                    heartbeat_interval,
                                    Duration::from_millis(hb_config.jitter_ms),
                                );
                        }
                    }

                    _ = tokio::time::sleep_until(heartbeat_deadline), if heartbeat_enabled => {
                        let heartbeat_ready = {
                            let mut obf = Obfuscator::new();
                            obf.generate_padding_into(
                                hb_config.data_size_bytes,
                                hb_config.data_size_bytes.saturating_add(32),
                                &mut padding,
                            );
                            let mut codec = lock_or_recover(&server_tx, "handler::heartbeat");
                            codec
                                .encrypt_packet_into(&[], &padding, &mut cover_record)
                                .is_ok()
                        };
                        if heartbeat_ready && write_half.write_all_flush(&cover_record).await.is_err() {
                            break;
                        }
                        let now_ms = base.elapsed().as_millis() as u64;
                        last_act.store(now_ms, Ordering::Relaxed);
                        last_tx_ms = now_ms;
                        heartbeat_deadline = tokio::time::Instant::now()
                            + crate::protocol::randomized_heartbeat_delay(
                                heartbeat_interval,
                                Duration::from_millis(hb_config.jitter_ms),
                            );
                    }
                    _ = tokio::time::sleep_until(cover_deadline), if shaping_on => {
                        let now_ms = base.elapsed().as_millis() as u64;
                        // Normally fill only GENUINE idle (save budget when traffic flows).
                        // In STEALTH, run cover UNDER LOAD too: the small cover packets mix
                        // into the rate-capped full-MTU stream, breaking the size+timing tell.
                        if shaper.stealth() || now_ms.saturating_sub(last_tx_ms) >= 50 {
                            let size = shaper.next_size(&mut rand::rng());
                            if shaper.try_spend(size, std::time::Instant::now()) {
                                let cover_ready = {
                                    let mut obf = Obfuscator::new();
                                    obf.generate_padding_into(
                                        size as u16,
                                        size as u16,
                                        &mut padding,
                                    );
                                    let mut codec = lock_or_recover(&server_tx, "handler::cover");
                                    codec
                                        .encrypt_packet_into(&[], &padding, &mut cover_record)
                                        .is_ok()
                                };
                                if cover_ready {
                                    if write_half.write_all_flush(&cover_record).await.is_err() {
                                        break;
                                    }
                                    let n = base.elapsed().as_millis() as u64;
                                    last_act.store(n, Ordering::Relaxed);
                                    last_tx_ms = n;
                                }
                            }
                        }
                        cover_deadline =
                            tokio::time::Instant::now() + shaper.next_gap(&mut rand::rng());
                    }

                }
            }
        };
        #[cfg(feature = "experimental-roaming")]
        let retirement_deadline = async {
            tcp_retirement_deadline(retire_deadline_rx, TCP_CARRIER_DRAIN_TIMEOUT).await;
            log::warn!(
                "TCP_SLOT_DRAIN_TIMEOUT session={} slot={} carrier={}",
                session.session_id,
                stream_attach.logical_slot_id(),
                stream_id
            );
        };
        #[cfg(not(feature = "experimental-roaming"))]
        let retirement_deadline = std::future::pending::<()>();
        tokio::select! {
            biased;
            _ = kick_rx.recv() => {},
            _ = dead_rx.recv() => {},
            _ = health => {},
            _ = slot_observation => {},
            _ = retirement_deadline => {},
            _ = pump => {},
        }
    }

    // Cancellation may interrupt a partially written encrypted record. Close both
    // halves terminally; never reuse this writer or retry the record on a sibling.
    #[cfg(target_os = "linux")]
    super::tcp_slot::release();
    drop(write_half);
    let _ = shutdown_tx.send(true);
    if let Some(reader) = reader_abort {
        reader.abort();
        // Abort requests cancellation; it does not prove resource destruction.
        // Bound the normal cleanup wait without pretending a timed-out task died.
        let stopped = tokio::time::timeout(Duration::from_secs(2), async {
            while !reader.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        if !stopped {
            session.kick_all();
            log::error!("TCP reader cleanup exceeded 2s; session fenced, retaining stream lease until task destruction");
        }
        // The profile owns both this deferred cleanup and the reader join. Keep
        // its stream counted/lease reserved until destruction is established.
        while !reader.is_finished() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    detach_stream(&profile, &session, stream_id, addr).await;
}

/// Detach one bonded stream and perform the fire-once session teardown when it was the last.
/// Kept in one helper so failures before the pump starts (notably JOINOK write failure) cannot
/// leave a token, pool lease or client route orphaned.
async fn detach_stream(
    profile: &Arc<ProfileRuntime>,
    session: &Arc<SessionShared>,
    stream_id: u64,
    addr: SocketAddr,
) {
    let was_last = session.remove_stream(stream_id);
    #[cfg(feature = "experimental-roaming")]
    if let Some(roaming) = &session.tcp_roaming {
        let reason = if session.is_revoked() {
            DetachReason::Revoked
        } else if session.is_closing() {
            DetachReason::CleanClose
        } else {
            DetachReason::Unexpected
        };
        match roaming.detach(stream_id, reason, Instant::now()) {
            Ok(DetachOutcome::StreamRemains) => return,
            Ok(DetachOutcome::Orphaned(ticket)) => {
                log::info!(
                    "Client {} ({}) lost its last TCP path on profile '{}'; retaining session for authenticated resume",
                    addr,
                    crate::util::log_identity(&session.username),
                    profile.name
                );
                schedule_tcp_orphan_reaper(profile.clone(), session.clone(), ticket, addr);
                return;
            }
            Ok(DetachOutcome::Closing | DetachOutcome::Revoked) => {}
            Err(error) => {
                profile.tcp_roaming_metrics.note_failure();
                // Cap exhaustion and terminal races fail closed. A concurrent authoritative
                // removal makes the legacy guarded cleanup below a no-op.
                log::warn!(
                    "TCP roaming detach for '{}' closed the session: {}",
                    crate::util::log_identity(&session.username),
                    error
                );
            }
        }
    }
    if was_last {
        // Serialize the authoritative session removal and pool release with every new
        // authentication for this profile. Without the admission guard, a reconnect of the
        // same device_key could observe no live session, idempotently reclaim its old lease,
        // and then have that live lease freed by this older teardown before the new session
        // was inserted. Keep the guard through release; the sessions lock itself is still
        // dropped before taking the pool lock, preserving the established lock order.
        let _admission_guard = profile.admission.lock().await;
        let mut sessions = profile.sessions.write().await;
        if sessions.by_ip.get(&session.client_ip).map(|s| s.session_id) == Some(session.session_id)
        {
            sessions.remove(session.client_ip);
            // #13 iroute: drop this client's inbound routes; delete their kernel routes
            // after the lock is released.
            let iroutes: Vec<String> = sessions
                .client_routes
                .iter()
                .filter(|r| r.client_ip == session.client_ip)
                .map(|r| r.cidr.clone())
                .collect();
            sessions
                .client_routes
                .retain(|r| r.client_ip != session.client_ip);
            drop(sessions);
            let _ = program_client_subnet_routes(false, &iroutes, &profile.config.tun.name).await;
            profile.pool.lock().await.release(&session.device_key);
            log::info!(
                "Client {} ({}) disconnected from profile '{}'",
                addr,
                crate::util::log_identity(&session.username),
                profile.name
            );
            // Notify (opt-in) — this guarded block is the fire-once per-session TCP
            // teardown (clean close), so no double-fire across bonded streams.
            crate::server::notify::fire_disconnect(&session.username, &profile.name, addr);
        }
    }
}

#[cfg(feature = "experimental-roaming")]
fn abort_tcp_resume(
    profile: &Arc<ProfileRuntime>,
    session: &Arc<SessionShared>,
    reservation: ResumeReservation,
    addr: SocketAddr,
) {
    if let Some(ticket) = session
        .tcp_roaming
        .as_ref()
        .and_then(|roaming| roaming.abort_resume(reservation))
    {
        // Before the deadline the original timer still owns cleanup. Rearm only an overdue
        // ticket, because its one-shot reaper may have yielded while JOIN was prepared.
        // Keep the exact generation/deadline; never create another future grace timer.
        if ticket.deadline() <= Instant::now() {
            schedule_tcp_orphan_reaper(profile.clone(), session.clone(), ticket, addr);
        }
    }
}

#[cfg(feature = "experimental-roaming")]
fn schedule_tcp_orphan_reaper(
    profile: Arc<ProfileRuntime>,
    session: Arc<SessionShared>,
    ticket: ReapTicket,
    addr: SocketAddr,
) {
    let tasks = profile.tasks.clone();
    tasks.spawn(async move {
        tokio::time::sleep_until(tokio::time::Instant::from_std(ticket.deadline())).await;
        let should_reap = session
            .tcp_roaming
            .as_ref()
            .is_some_and(|roaming| roaming.reap(ticket, Instant::now()));
        if should_reap {
            profile.tcp_roaming_metrics.note_grace_expired();
            finalize_orphaned_tcp_session(&profile, &session, addr).await;
        }
    });
}

#[cfg(feature = "experimental-roaming")]
async fn finalize_orphaned_tcp_session(
    profile: &Arc<ProfileRuntime>,
    session: &Arc<SessionShared>,
    addr: SocketAddr,
) {
    let _admission_guard = profile.admission.lock().await;
    let mut sessions = profile.sessions.write().await;
    if sessions.by_ip.get(&session.client_ip).map(|s| s.session_id) != Some(session.session_id) {
        return;
    }
    sessions.remove(session.client_ip);
    let iroutes = sessions.take_client_routes(session.client_ip);
    drop(sessions);
    let _ = program_client_subnet_routes(false, &iroutes, &profile.config.tun.name).await;
    profile.pool.lock().await.release(&session.device_key);
    log::info!(
        "Client {} ({}) disconnected from profile '{}' (roaming grace expired)",
        addr,
        crate::util::log_identity(&session.username),
        profile.name
    );
    crate::server::notify::fire_disconnect(&session.username, &profile.name, addr);
}

/// Interpret effective pushed `/0` routes as permissions to use an internal exit node.
/// The route JSON is already the exact per-user-or-profile set sent in AuthOK, so personal
/// route override semantics and negotiated-family filtering stay identical in both places.
pub(crate) fn exit_access_from_routes_json(routes_json: &str) -> ExitAccess {
    let Ok(routes) = serde_json::from_str::<Vec<serde_json::Value>>(routes_json) else {
        return ExitAccess::default();
    };
    let mut access = ExitAccess::default();
    for route in routes {
        let Some(cidr) = route.get("cidr").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some((address, prefix)) = cidr.trim().split_once('/') else {
            continue;
        };
        if prefix.trim() != "0" {
            continue;
        }
        match address.trim().parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => access.ipv4 = true,
            Ok(std::net::IpAddr::V6(_)) => access.ipv6 = true,
            Err(_) => {}
        }
    }
    access
}

/// Remove server-internal exit authorization markers from AuthOK. Qeli deliberately does
/// not let a server force a client into full tunnel with a pushed `/0`; the consumer opts in
/// locally with `gateway = true`. More-specific advertised routes are unchanged.
pub(crate) fn routes_without_exit_defaults(routes_json: &str) -> String {
    let Ok(mut routes) = serde_json::from_str::<Vec<serde_json::Value>>(routes_json) else {
        return "[]".to_string();
    };
    routes.retain(|route| {
        let Some(cidr) = route.get("cidr").and_then(serde_json::Value::as_str) else {
            return true;
        };
        let Some((address, prefix)) = cidr.trim().split_once('/') else {
            return true;
        };
        !(prefix.trim() == "0" && address.trim().parse::<std::net::IpAddr>().is_ok())
    });
    serde_json::Value::Array(routes).to_string()
}

async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server_kp: &Keypair,
    pcfg: &crate::config::server::ProfileConfig,
) -> anyhow::Result<(crate::crypto::PublicKey, [u8; 32], [u8; 32])> {
    let record = read_tls_record(stream)
        .await
        .map_err(|e| anyhow::anyhow!("failed to read ClientHello: {}", e))?;

    log::debug!("Received ClientHello: {} bytes", record.len());

    // Build the records + transcript once (shared with the UDP path).
    let HandshakeRecords {
        client_pub,
        server_hello,
        ccs,
        cert,
        finished,
        nst,
        transcript_hash,
        mlkem_shared,
    } = build_handshake_records(&record, server_kp.public())?;

    // Anti-fingerprinting: a constant server think-time between the ClientHello and
    // our reply is itself a tell. Spread the reply over a few ms so the timing
    // histogram stops being a spike. Cheap, and it costs the client nothing.
    if pcfg.obfuscation.anti_fingerprinting.enabled
        && pcfg.obfuscation.anti_fingerprinting.add_jitter_to_handshake
    {
        let jitter_ms = rand::random::<u64>() % 12;
        if jitter_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(jitter_ms)).await;
        }
    }

    if pcfg.obfuscation.fragmentation.enabled {
        // Split the ServerHello with the configured chunk sizes instead of the old
        // fixed `1 + (len-1) % 4` two-way cut: a deterministic split is itself a
        // signature, and the sizes were config-surfaced but never reached the wire.
        let fcfg = &pcfg.obfuscation.fragmentation;
        // Compute the split in a scope that ENDS before the first .await: the
        // Obfuscator holds a ThreadRng, which is !Send, and holding it across an
        // await would make this whole future !Send and break tokio::spawn.
        let parts = {
            let mut obf = crate::protocol::obfuscate::Obfuscator::new();
            obf.fragment_packet(
                &server_hello,
                fcfg.min_chunk_size,
                fcfg.max_chunk_size,
                fcfg.max_fragments_per_packet,
            )
        };
        for (i, part) in parts.iter().enumerate() {
            stream.write_all_flush(part).await?;
            stream.flush().await?;
            if i + 1 < parts.len() {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        }

        stream.write_all_flush(&ccs).await?;
        stream.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;

        let mut cert_fin = Vec::with_capacity(cert.len() + finished.len());
        cert_fin.extend_from_slice(&cert);
        cert_fin.extend_from_slice(&finished);
        let cf_split = 3 + (cert_fin.len() - 3) % 7;
        stream.write_all_flush(&cert_fin[..cf_split]).await?;
        stream.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        stream.write_all_flush(&cert_fin[cf_split..]).await?;
        stream.flush().await?;

        stream.write_all_flush(&nst).await?;
    } else {
        stream.write_all_flush(&server_hello).await?;
        stream.write_all_flush(&ccs).await?;
        stream.write_all_flush(&cert).await?;
        stream.write_all_flush(&finished).await?;
        stream.write_all_flush(&nst).await?;
    }

    Ok((client_pub, transcript_hash, mlkem_shared))
}

/// `plain` wire mode server handshake: read the client's raw 32-byte ephemeral
/// X25519 public key, reply with ours, and channel-bind to H(client‖server). No
/// TLS records — the mirror of the client's `plain` branch in `tcp_handshake`.
async fn raw_server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server_kp: &Keypair,
    cp: [u8; 32],
) -> anyhow::Result<(crate::crypto::PublicKey, [u8; 32])> {
    let client_pub = crate::crypto::PublicKey::from_bytes(&cp);
    stream
        .write_all_flush(server_kp.public().as_bytes())
        .await?;
    let transcript_hash = handshake_transcript_hash(&[&cp, server_kp.public().as_bytes()]);
    Ok((client_pub, transcript_hash))
}

// ── shared, transport-agnostic handshake + auth (used by TCP handler.rs AND
//    UDP udp_handler.rs — the only difference between the two is framing/IO,
//    so all the crypto and auth verification lives here once) ─────────────────

/// The fake-TLS handshake records the server emits + the channel-binding
/// transcript hash, derived from the client's ClientHello. Pure crypto; the
/// caller sends these over its own transport (stream writes / datagram bundle).
pub struct HandshakeRecords {
    pub client_pub: crate::crypto::PublicKey,
    pub server_hello: Vec<u8>,
    pub ccs: Vec<u8>,
    pub cert: Vec<u8>,
    pub finished: Vec<u8>,
    pub nst: Vec<u8>,
    pub transcript_hash: [u8; 32],
    /// ML-KEM-768 shared secret from encapsulating against the client's
    /// X25519MLKEM768 key_share — folded with the X25519 secret into the tunnel KDF
    /// ([`crate::crypto::derive_keys_hybrid`]) so the tunnel is post-quantum.
    pub mlkem_shared: [u8; 32],
}

/// Parse the ClientHello, build ServerHello/CCS/Cert/Finished/NST and the
/// transcript hash (ClientHello‖ServerHello‖Cert‖Finished — CCS/NST excluded).
pub fn build_handshake_records(
    client_hello: &[u8],
    server_pub: &crate::crypto::PublicKey,
) -> anyhow::Result<HandshakeRecords> {
    let cpk = FakeTlsHandshake::parse_client_hello(client_hello)
        .ok_or_else(|| anyhow::anyhow!("failed to parse ClientHello"))?;
    if cpk.len() != 32 {
        return Err(anyhow::anyhow!("invalid client public key length"));
    }
    let mut kb = [0u8; 32];
    kb.copy_from_slice(&cpk);
    let client_pub = crate::crypto::PublicKey::from_bytes(&kb);

    // Hybrid PQ key exchange: encapsulate against the client's ML-KEM-768
    // encapsulation key (carried in the ClientHello's X25519MLKEM768 key_share) and
    // return the ciphertext in the (hybrid) ServerHello, so both sides fold the
    // ML-KEM secret into the tunnel KDF. A ClientHello with no usable ek cannot do
    // the hybrid handshake (an old classic-only peer) and is rejected here.
    let client_ek = FakeTlsHandshake::extract_client_mlkem_ek(client_hello)
        .ok_or_else(|| anyhow::anyhow!("ClientHello missing the X25519MLKEM768 key_share"))?;
    let (ct, ml_ss) = crate::crypto::mlkem::mlkem768_encapsulate(&client_ek)
        .ok_or_else(|| anyhow::anyhow!("ML-KEM encapsulation failed (malformed ek)"))?;
    let mlkem_shared: [u8; 32] = ml_ss
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("ML-KEM shared secret not 32 bytes"))?;

    let server_hello = FakeTlsHandshake::build_server_hello_pq(server_pub, &ct);
    let cert = FakeTlsHandshake::build_certificate();
    let finished = FakeTlsHandshake::build_finished();
    let transcript_hash =
        handshake_transcript_hash(&[client_hello, &server_hello, &cert, &finished]);
    Ok(HandshakeRecords {
        client_pub,
        server_hello,
        ccs: FakeTlsHandshake::build_change_cipher_spec(),
        cert,
        finished,
        nst: FakeTlsHandshake::build_new_session_ticket(),
        transcript_hash,
        mlkem_shared,
    })
}

pub fn build_server_auth_msg_with_capabilities(
    static_kp: &crate::crypto::StaticKeypair,
    client_pub: &crate::crypto::PublicKey,
    ephemeral_shared: &[u8; 32],
    transcript_hash: &[u8; 32],
    hide_identity: bool,
    capabilities: crate::protocol::capabilities::ServerCapabilities,
) -> Vec<u8> {
    let mut message = if hide_identity {
        crate::crypto::build_server_proof_only(
            static_kp,
            client_pub,
            ephemeral_shared,
            transcript_hash,
        )
        .to_vec()
    } else {
        build_server_auth_message(static_kp, client_pub, ephemeral_shared, transcript_hash)
    };
    crate::protocol::capabilities::append_server_capabilities(&mut message, capabilities);
    message
}

/// A cached, valid Argon2id PHC hash of a throwaway password. Verifying a
/// candidate password against it gives an empty-database fallback for the "user not found"
/// path. When users exist, [`dummy_password_hash_for`] selects one of their real PHC cost
/// profiles instead, so legacy/manual costs cannot become a username oracle. Built once with
/// the crate's default params; the hashed value itself is irrelevant.
fn dummy_password_hash() -> &'static str {
    use std::sync::OnceLock;
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        use argon2::PasswordHasher;
        // Must use the SAME profile as real password hashing: this hash exists so an
        // unknown username costs the attacker exactly what a known one does. If the two
        // ever diverge — say the real cost is raised here but the dummy keeps the crate
        // default — the work gap becomes a username oracle again, which is the whole
        // thing this dummy prevents. (Audit 2026-07-27, H2.)
        let hash: argon2::PasswordHash = crate::crypto::password_hasher()
            .hash_password_with_salt(b"qeli-nonexistent-user", b"qeli-dummy-salt!")
            .expect("hash dummy password");
        hash.to_string()
    })
}

/// Select a stable, process-secret representative verifier for an unknown/disabled username.
///
/// A single current-profile dummy (`m=19456,t=2`) made unknown users measurably different from
/// valid legacy (`m=16384,t=2`) and manually-created (`m=32768,t=3`) accounts. Selecting from
/// the configured hashes makes an unknown name follow the same observed cost distribution as
/// real accounts, while keeping exactly one Argon2 job per attempt. `RandomState` seeds the
/// mapping per process, so a remote party cannot predict which profile an absent name should
/// have and compare it with the measured result.
pub(crate) fn dummy_password_hash_candidates(db: &crate::config::users::UsersDb) -> Vec<String> {
    let candidates: Vec<String> = db
        .users
        .iter()
        .map(|user| user.password_hash.as_str())
        .filter(|hash| hash.starts_with("$argon2id$") && argon2::PasswordHash::new(hash).is_ok())
        .map(str::to_owned)
        .collect();
    if candidates.is_empty() {
        vec![dummy_password_hash().to_string()]
    } else {
        candidates
    }
}

fn dummy_password_hash_for(candidates: &[String], username: &str) -> String {
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::OnceLock;

    static SELECTOR: OnceLock<std::collections::hash_map::RandomState> = OnceLock::new();
    let selector = SELECTOR.get_or_init(std::collections::hash_map::RandomState::new);
    let mut hasher = selector.build_hasher();
    b"qeli-argon2-anti-enumeration-v2".hash(&mut hasher);
    username.hash(&mut hasher);
    candidates[(hasher.finish() as usize) % candidates.len()].clone()
}

#[cfg(test)]
#[test]
fn dummy_selector_is_stable_and_uses_configured_costs() {
    let user = crate::config::users::UserEntry {
        password_hash: "$argon2id$v=19$m=16384,t=2,p=1$cWVsaVNhbHRWYWw$CCYuTv8pvqQrvhrBQW3KjPpEN0MZaFfTKv3HOcGqB8w".into(),
        ..Default::default()
    };
    let db = crate::config::users::UsersDb {
        users: vec![user],
        ..Default::default()
    };
    let candidates = dummy_password_hash_candidates(&db);
    let first = dummy_password_hash_for(&candidates, "absent");
    assert_eq!(first, dummy_password_hash_for(&candidates, "absent"));
    assert!(first.contains("m=16384,t=2,p=1"));
}

/// Keep one original deadline across handshake and authentication stages.
/// Only wrap cancellation-safe stages; admission mutations must explicitly roll back.
pub(super) async fn handshake_until<T>(
    deadline: tokio::time::Instant,
    operation: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    // timeout_at may poll an immediately-ready operation before an expired timer.
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "handshake authentication deadline exceeded"
    );
    tokio::time::timeout_at(deadline, operation)
        .await
        .map_err(|_| anyhow::anyhow!("handshake authentication deadline exceeded"))?
}

/// Account policy bound to the credentials verified for this admission.
pub(crate) struct VerifiedAuth {
    pub(crate) usage_key: String,
    revision: String,
    access_schedule: Option<crate::config::users::AccessSchedule>,
    group: Option<crate::config::users::GroupTemplate>,
}

impl VerifiedAuth {
    fn new(user: &crate::config::users::UserEntry, db: &crate::config::users::UsersDb) -> Self {
        Self {
            usage_key: user.usage_account_key().into_owned(),
            revision: crate::web::api::user_revision(user),
            access_schedule: user.access_schedule.clone(),
            group: user
                .group
                .as_ref()
                .and_then(|name| db.groups.get(name))
                .cloned(),
        }
    }

    fn matches(&self, db: &crate::config::users::UsersDb, username: &str, profile: &str) -> bool {
        db.find_user(username).is_some_and(|user| {
            user.allowed_on_profile(profile)
                && user.permits_login_at(crate::server::usage::now_unix())
                && crate::web::api::user_revision(user) == self.revision
                && user.group.as_ref().and_then(|name| db.groups.get(name)) == self.group.as_ref()
                && user
                    .expire_at
                    .is_none_or(|expiry| crate::server::usage::now_unix() < expiry)
        })
    }

    /// Keep the read guard until the bounded authorization reply is sent.
    /// Policy publication and the client's admission then have a definite order.
    pub(crate) async fn revalidate<'a>(
        &self,
        state: &'a ServerState,
        username: &str,
        profile: &str,
    ) -> anyhow::Result<tokio::sync::RwLockReadGuard<'a, crate::config::users::UsersDb>> {
        let db = state.users_db.read().await;
        anyhow::ensure!(
            self.matches(&db, username, profile),
            "account policy changed during authentication"
        );
        let limit = db
            .find_user(username)
            .expect("matched account")
            .data_limit_gb;
        anyhow::ensure!(
            limit == 0
                || state.usage.used_down(&self.usage_key) < limit.saturating_mul(1_000_000_000),
            "data quota exhausted"
        );
        Ok(db)
    }
}

pub(crate) fn log_committed_auth(proto: &str, addr: SocketAddr, username: &str, profile: &str) {
    log::info!(
        "AUTH OK {} {}: user={} on profile '{}'",
        proto,
        addr,
        crate::util::log_identity(username),
        profile
    );
}

/// Runs every check in the canonical order — server-key-proof (when required),
/// brute-force lockout, user lookup, Argon2 password, per-profile authorisation
/// — recording failures/success so both transports behave identically. Returns
/// the verified account snapshot; the caller then does its own
/// (transport-specific) session setup. `proto` is just a log label ("TCP"/"UDP").
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_client_auth(
    server_state: &Arc<ServerState>,
    profile: &Arc<ProfileRuntime>,
    addr: SocketAddr,
    proto: &str,
    client_key_proof: &[u8],
    username: &str,
    password: &str,
    static_shared: &[u8; 32],
    ephemeral_shared: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> anyhow::Result<VerifiedAuth> {
    // Server-key pinning: only a client that already had our static key can
    // produce a valid proof — rejects unpinned/TOFU clients (and scanners).
    if server_state.config.auth.require_client_key_proof {
        let expected = crate::crypto::compute_client_key_proof(
            static_shared,
            ephemeral_shared,
            transcript_hash,
        );
        if !crate::crypto::auth::ct_eq(client_key_proof, &expected[..]) {
            log::warn!(
                "AUTH DENIED {} {}: user={} — server key not pinned (require_client_key_proof)",
                proto,
                addr,
                crate::util::log_identity(username)
            );
            // Count against the source IP only: a probe that fails the
            // server-key proof never proved interest in this username, so it
            // must not be able to drive that username's tarpit (L1).
            server_state
                .failed_auth
                .lock()
                .await
                .record_ip_failure(addr.ip());
            return Err(anyhow::anyhow!(
                "client must pin server key (require_client_key_proof)"
            ));
        }
    }

    // Brute-force defence. Hard lockout is per source IP only — a username is
    // never hard-locked, so a flood of failures for a victim's username cannot
    // deny that victim service (L1).
    {
        let tracker = server_state.failed_auth.lock().await;
        if let Err(msg) = tracker.check_ip(addr.ip()) {
            log::warn!(
                "AUTH BLOCKED {} {}: user={} — {}",
                proto,
                addr,
                crate::util::log_identity(username),
                msg
            );
            return Err(anyhow::anyhow!("authentication blocked: {}", msg));
        }
    }
    // Adaptive per-username tarpit: throttles distributed guessing of THIS
    // username (an attacker rotating IPs still pays an escalating, capped delay
    // per attempt) without ever blocking it — a correct password below still
    // authenticates. Zero in steady state.
    let tarpit = server_state.failed_auth.lock().await.user_tarpit(username);
    if !tarpit.is_zero() {
        tokio::time::sleep(tarpit).await;
    }

    let (password_hash, allowed_here, data_limit_gb, expire_at, verified) = {
        let db = server_state.users_db.read().await;
        match db.find_user(username) {
            Some(user) => (
                user.password_hash.clone(),
                user.allowed_on_profile(&profile.name),
                user.data_limit_gb,
                user.expire_at,
                VerifiedAuth::new(user, &db),
            ),
            None => {
                log::warn!(
                    "AUTH FAIL {} {}: user={} — not found or disabled",
                    proto,
                    addr,
                    crate::util::log_identity(username)
                );
                drop(db);
                let selected_dummy = {
                    let candidates = server_state.dummy_password_hashes.read().await;
                    dummy_password_hash_for(&candidates, username)
                };
                // Spend the same Argon2 work as the wrong-password path below, so an
                // unknown username is not distinguishable from a known one by how
                // fast the server rejects it (anti-enumeration). Result discarded.
                //
                // Take the SAME concurrency permit the real verify holds. Without it this
                // path bypassed the memory-hard limiter entirely: a flood of made-up
                // usernames — which needs no valid credentials at all — spawned an
                // unbounded number of ~19 MiB Argon2 jobs, defeating the very gate that
                // exists to bound them. Holding it also keeps the timing equivalent under
                // load, which is the point of doing this work in the first place.
                let pw_bytes = password.as_bytes().to_vec();
                {
                    let permit = crate::server::argon2_gate().acquire().await?;
                    let _ = crate::server::run_argon2(permit, move || {
                        use argon2::PasswordVerifier;
                        if let Ok(ph) = argon2::PasswordHash::new(&selected_dummy) {
                            let _ = argon2::Argon2::default().verify_password(&pw_bytes, &ph);
                        }
                    })
                    .await;
                }
                let locked = server_state
                    .failed_auth
                    .lock()
                    .await
                    .record_failure(username, addr.ip());
                if locked {
                    crate::server::notify::fire_throttled(
                        &format!("authlock:{}", addr.ip()),
                        3600,
                        crate::server::notify::Event::AuthLockout,
                        &format!(
                            "{} locked after repeated wrong VPN credentials (last user: {})",
                            addr.ip(),
                            crate::util::log_identity(username)
                        ),
                    );
                }
                return Err(anyhow::anyhow!(
                    "user not found or disabled: {}",
                    crate::util::log_identity(username)
                ));
            }
        }
    };

    let pw_bytes = password.as_bytes().to_vec();
    let uname = username.to_string();
    // Bound concurrent memory-hard work. Nothing recorded a failure until the hash
    // finished, so a burst of auth datagrams/connections all passed the pre-check and
    // each started its own ~19 MiB Argon2 job; up to MAX_PENDING_HANDSHAKES of them on
    // the UDP path alone. Held across the verify.
    let permit = crate::server::argon2_gate().acquire().await?;
    let auth_result = crate::server::run_argon2(permit, move || {
        let ph = argon2::PasswordHash::new(&password_hash)
            .map_err(|e| anyhow::anyhow!("invalid password hash: {}", e))?;
        use argon2::PasswordVerifier;
        argon2::Argon2::default()
            .verify_password(&pw_bytes, &ph)
            .map_err(|_| {
                anyhow::anyhow!(
                    "invalid password for user: {}",
                    crate::util::log_identity(&uname)
                )
            })
    })
    .await?;

    if let Err(e) = auth_result {
        log::warn!(
            "AUTH FAIL {} {}: user={} — wrong password",
            proto,
            addr,
            crate::util::log_identity(username)
        );
        let locked = server_state
            .failed_auth
            .lock()
            .await
            .record_failure(username, addr.ip());
        if locked {
            crate::server::notify::fire_throttled(
                &format!("authlock:{}", addr.ip()),
                3600,
                crate::server::notify::Event::AuthLockout,
                &format!(
                    "{} locked after repeated wrong VPN credentials (last user: {})",
                    addr.ip(),
                    crate::util::log_identity(username)
                ),
            );
        }
        return Err(e);
    }

    server_state
        .failed_auth
        .lock()
        .await
        .record_success(username);

    // Per-profile authorisation: valid credentials are not enough.
    if !allowed_here {
        log::warn!(
            "AUTH DENIED {} {}: user={} not permitted on profile '{}'",
            proto,
            addr,
            crate::util::log_identity(username),
            profile.name
        );
        return Err(anyhow::anyhow!(
            "user '{}' not authorised for profile '{}'",
            crate::util::log_identity(username),
            profile.name
        ));
    }
    // Tier-2: data-cap / expiry enforcement. A rejection here is an ordinary auth
    // failure on the wire (same as a disabled account / wrong password), so every
    // client handles it unchanged — no protocol change, no client rebuild.
    // Both transports share this check. Do not count a scheduled denial as a
    // failed password attempt, and re-check the boundary when committing auth.
    if verified
        .access_schedule
        .as_ref()
        .is_some_and(|policy| !policy.permits(crate::server::usage::now_unix()))
    {
        return Err(anyhow::anyhow!("outside the account access schedule"));
    }
    if let Some(exp) = expire_at {
        if crate::server::usage::now_unix() >= exp {
            log::warn!(
                "AUTH DENIED {} {}: user={} — account expired",
                proto,
                addr,
                crate::util::log_identity(username)
            );
            return Err(anyhow::anyhow!("account expired"));
        }
    }
    if data_limit_gb > 0 {
        // The cap applies to DOWNLOAD only (server→client); uploads are unmetered.
        let used = server_state.usage.used_down(&verified.usage_key);
        if used >= data_limit_gb.saturating_mul(1_000_000_000) {
            log::warn!(
                "AUTH DENIED {} {}: user={} — download quota exhausted ({} / {} GB down)",
                proto,
                addr,
                crate::util::log_identity(username),
                used / 1_000_000_000,
                data_limit_gb
            );
            return Err(anyhow::anyhow!("data quota exhausted"));
        }
    }

    Ok(verified)
}

pub fn build_routes_json_pub(
    pcfg: &crate::config::server::ProfileConfig,
    users_db: &crate::config::users::UsersDb,
    username: &str,
    assigned: crate::server::pool::AssignedAddresses,
) -> String {
    build_routes_json_for_user(pcfg, users_db, username, assigned)
}

/// A live profile reservation overrides the legacy account address for this family.
fn resolve_static_ip(
    users_db: &crate::config::users::UsersDb,
    profile: &str,
    username: &str,
    reserved: Option<std::net::Ipv4Addr>,
) -> anyhow::Result<Option<std::net::Ipv4Addr>> {
    if reserved.is_some() {
        return Ok(reserved);
    }
    let Some(configured) = users_db
        .find_user(username)
        .and_then(|u| u.static_ip.clone())
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(reserved);
    };
    configured
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .map(Some)
        .map_err(|error| {
            anyhow::anyhow!(
                "static_ip '{}' for user '{}' on profile '{}' is invalid: {error}",
                configured,
                crate::util::log_identity(username),
                profile
            )
        })
}

/// Prefer the live profile's IPv6 reservation, falling back to the legacy account
/// address. Pool membership and exclusions are enforced by the allocator under the
/// same lock as the IPv4 side of a dual allocation.
fn resolve_static_ipv6(
    users_db: &crate::config::users::UsersDb,
    profile: &str,
    username: &str,
    reserved: Option<std::net::Ipv6Addr>,
) -> anyhow::Result<Option<std::net::Ipv6Addr>> {
    if reserved.is_some() {
        return Ok(reserved);
    }
    let Some(configured) = users_db
        .find_user(username)
        .and_then(|user| user.static_ipv6.clone())
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(reserved);
    };
    configured
        .trim()
        .parse::<std::net::Ipv6Addr>()
        .map(Some)
        .map_err(|error| {
            anyhow::anyhow!(
                "static_ipv6 '{}' for user '{}' on profile '{}' is invalid: {error}",
                configured,
                crate::util::log_identity(username),
                profile
            )
        })
}

/// Call with the profile admission guard held. AUTH and configuration updates
/// then use the same address ownership and allocator state.
pub(crate) async fn resolve_live_static_addresses(
    state: &ServerState,
    profile: &ProfileRuntime,
    username: &str,
    mode: crate::config::server::IpMode,
) -> anyhow::Result<crate::server::pool::AssignedAddresses> {
    let users = state.users_db.read().await;
    let pool = profile.pool.lock().await;
    let fixed = resolve_static_addresses(
        &users,
        &profile.name,
        username,
        mode,
        pool.reservation(username),
    )?;
    let fixed = crate::server::pool::AssignedAddresses {
        ipv4: fixed.0,
        ipv6: fixed.1,
    };
    anyhow::ensure!(
        !pool.reserved_for_another_user(username, fixed),
        "fixed IP is reserved for another user on profile '{}'",
        profile.name
    );
    Ok(fixed)
}

fn resolve_static_addresses(
    users_db: &crate::config::users::UsersDb,
    profile: &str,
    username: &str,
    mode: crate::config::server::IpMode,
    reserved: crate::server::pool::AssignedAddresses,
) -> anyhow::Result<(Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>)> {
    let ipv4 = if matches!(
        mode,
        crate::config::server::IpMode::Ipv4 | crate::config::server::IpMode::Dual
    ) {
        resolve_static_ip(users_db, profile, username, reserved.ipv4)?
    } else {
        None
    };
    let ipv6 = if matches!(
        mode,
        crate::config::server::IpMode::Ipv6 | crate::config::server::IpMode::Dual
    ) {
        resolve_static_ipv6(users_db, profile, username, reserved.ipv6)?
    } else {
        None
    };
    Ok((ipv4, ipv6))
}

pub(crate) fn build_auth_error(reason: &str) -> String {
    format!("ERR:{reason}")
}

fn legacy_socket_batch_profile(
    p: &crate::config::server::ProfileConfig,
    obfs_opt_in: bool,
) -> bool {
    let obf = &p.obfuscation;
    p.bind.transport == "tcp"
        && obf.recordizer.is_off()
        && !obf.traffic_shaping.enabled
        && !obf.traffic_normalization.enabled
        && !(obf.tls.reality_proxy.enabled && obf.tls.reality_proxy.real_tls)
        && match obf.mode.as_str() {
            "fake-tls" => !obf.awg.enabled,
            "obfs" => obfs_opt_in && obf.fronting == "websocket",
            _ => false,
        }
}

fn offer_legacy_socket_batch(p: &crate::config::server::ProfileConfig) -> bool {
    use crate::protocol::stream_io::{legacy_socket_batch_allowed, obfs_socket_batch_requested};
    legacy_socket_batch_allowed() && legacy_socket_batch_profile(p, obfs_socket_batch_requested())
}

fn recordizer_socket_batch_profile(
    p: &crate::config::server::ProfileConfig,
    negotiated: Option<&crate::config::RecordizerConfig>,
) -> bool {
    let obf = &p.obfuscation;
    p.bind.transport == "tcp"
        && !obf.recordizer.is_off()
        && obf.recordizer.batch.mode == "opportunistic"
        && negotiated.is_some_and(|mux| mux.batch.mode == "opportunistic")
        && !obf.traffic_shaping.enabled
        && !obf.traffic_normalization.enabled
        && !(obf.tls.reality_proxy.enabled && obf.tls.reality_proxy.real_tls)
        && crate::protocol::stream_io::recordizer_socket_batch_carrier(
            &obf.mode,
            &obf.fronting,
            obf.awg.enabled,
        )
}

fn offer_recordizer_socket_batch(
    p: &crate::config::server::ProfileConfig,
    negotiated: Option<&crate::config::RecordizerConfig>,
) -> bool {
    crate::protocol::stream_io::recordizer_socket_batch_requested()
        && recordizer_socket_batch_profile(p, negotiated)
}

fn build_auth_ok_body(
    assigned: crate::server::pool::AssignedAddresses,
    pcfg: &crate::config::server::ProfileConfig,
    dns: &crate::config::server::DnsConfig,
    routes_json: &str,
    token: &[u8; JOIN_TOKEN_LEN],
    max_streams: u32,
    client_capabilities: Option<crate::protocol::capabilities::ClientCapabilities>,
) -> serde_json::Value {
    let primary_address = assigned
        .ipv4
        .map(std::net::IpAddr::V4)
        .or_else(|| assigned.ipv6.map(std::net::IpAddr::V6));
    let client_ip = primary_address
        .map(|address| address.to_string())
        .unwrap_or_default();
    let recordizer = if !pcfg.obfuscation.recordizer.is_off()
        && crate::protocol::capabilities::packet_mux_supported(client_capabilities)
    {
        Some(pcfg.obfuscation.recordizer.clone())
    } else {
        None
    };
    let obf = crate::config::PushedObf {
        padding: pcfg.obfuscation.padding.clone(),
        heartbeat: pcfg.obfuscation.heartbeat.clone(),
        traffic_normalization: pcfg.obfuscation.traffic_normalization.clone(),
        traffic_shaping: pcfg.obfuscation.traffic_shaping.clone(),
        tcp_legacy_socket_batch: offer_legacy_socket_batch(pcfg),
        tcp_recordizer_socket_batch: offer_recordizer_socket_batch(pcfg, recordizer.as_ref()),
        recordizer,
    };
    let routes: serde_json::Value =
        serde_json::from_str(routes_json).unwrap_or_else(|_| serde_json::json!([]));
    // Filter explicit DNS pushes to negotiated inner families, independently of
    // the proxy. If none remain, an enabled proxy supplies its active listeners.
    // Typed plans carry the complete list; the legacy field below carries the first
    // address. Client planning prefers explicit client resolvers, then server push,
    // then configured/platform fallbacks; a full tunnel in `dns = tunnel` mode
    // refuses an empty resolver plan instead of silently retaining host DNS.
    let family_is_active = |address: std::net::IpAddr| {
        (address.is_ipv4() && assigned.ipv4.is_some())
            || (address.is_ipv6() && assigned.ipv6.is_some())
    };
    let mut pushed_dns_servers: Vec<&str> = if !dns.push_servers.is_empty() {
        dns.push_servers
            .iter()
            .filter_map(|value| {
                value
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .filter(|address| family_is_active(*address))
                    .map(|_| value.as_str())
            })
            .collect()
    } else {
        Vec::new()
    };
    if pushed_dns_servers.is_empty() && dns.enabled {
        if assigned.ipv4.is_some() {
            pushed_dns_servers.push(dns.listen.as_str());
        }
        if assigned.ipv6.is_some() {
            if let Some(address) = dns.listen_ipv6.as_deref() {
                pushed_dns_servers.push(address);
            }
        }
    }
    let pushed_dns = pushed_dns_servers.first().copied().unwrap_or("");
    // Push the VPN subnet prefix length so the client sets the correct on-link
    // prefix instead of assuming /24. Derived from the canonical pool CIDR parser;
    // falls back to 24 if it cannot be parsed (a non-/24 pool would otherwise break
    // client↔client on-link routing). Additive: older clients ignore the field and
    // default to 24.
    let prefix: u8 = crate::config::server::pool_subnet(&pcfg.pool.cidr)
        .map(|subnet| subnet.prefix)
        .unwrap_or(24);
    let ipv6_prefix = crate::config::server::ipv6_pool_subnet(&pcfg.pool.ipv6.cidr)
        .map(|subnet| subnet.prefix)
        .unwrap_or(64);
    let legacy_prefix = if assigned.ipv4.is_some() {
        prefix
    } else {
        ipv6_prefix
    };
    let legacy_gateway = if assigned.ipv4.is_some() {
        pcfg.tun.address.as_str()
    } else {
        pcfg.tun.ipv6_address.as_deref().unwrap_or("")
    };
    let mut body = serde_json::json!({
        "client_ip": client_ip,
        "server_ip": legacy_gateway,
        "prefix": legacy_prefix,
        // Push the server profile's TUN MTU. A client with mtu=0 (auto — the
        // default) adopts this value; a client that set its own mtu keeps it.
        // Additive: older clients ignore the field and use their own default.
        "mtu": pcfg.tun.mtu,
        "dns": pushed_dns,
        // ALWAYS 53, never pcfg.dns.port: mobile/platform resolver APIs accept only IPs.
        // Linux can apply custom ports through SetLinkDNSEx, but server-pushed DNS
        // uses one portable contract. The proxy keeps its own port;
        // `nat::setup_dns_firewall` bridges 53 to it inside the tunnel.
        "dns_port": 53,
        "routes": routes,
        "obfuscation": obf,
        // Stream bonding: the per-session join token + how many parallel
        // connections the client may open. max_streams=1 (or a client that
        // ignores these fields) → plain single-stream behaviour.
        "session_token": token.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "max_streams": max_streams,
        // When true the client auto-ramps streams up to max_streams; else it
        // opens exactly max_streams. Only meaningful when bonding is active.
        "multipath_adaptive": max_streams > 1 && pcfg.obfuscation.multipath.adaptive,
    });
    let plan_v2 = client_capabilities.is_some_and(|capabilities| {
        capabilities.core_bits & crate::protocol::capabilities::client_capability::NETWORK_PLAN_V2
            != 0
    });
    if plan_v2 {
        // An L3 TUN is point-to-point: assigning the pool prefix (especially an IPv6 /64)
        // would make the client kernel treat every peer as on-link and start ARP/NDP on an
        // interface that carries IP packets, not Ethernet frames.  Keep the pool prefix in
        // `on_link_prefix_len` for ACL/routing calculations, but assign a host prefix to the
        // TUN. TAP is a real L2 segment, so it deliberately receives the pool prefix. The
        // current shared client core normalizes this projection once more against its own
        // local device type because TUN/TAP need not match across the L3 qeli wire; keeping
        // this server-side projection preserves compatibility with older v2 clients.
        let is_tap = pcfg.tun.device_type.eq_ignore_ascii_case("tap");
        let ipv4_address_prefix = if is_tap { prefix } else { 32 };
        let ipv6_address_prefix = if is_tap { ipv6_prefix } else { 128 };
        let mut addresses = Vec::with_capacity(2);
        if let Some(address) = assigned.ipv4 {
            addresses.push(serde_json::json!({
                "family": "ipv4",
                "address": address,
                "prefix_len": ipv4_address_prefix,
                "on_link_prefix_len": prefix,
                "gateway": pcfg.tun.address,
            }));
        }
        if let Some(address) = assigned.ipv6 {
            addresses.push(serde_json::json!({
                "family": "ipv6",
                "address": address,
                "prefix_len": ipv6_address_prefix,
                "on_link_prefix_len": ipv6_prefix,
                "gateway": pcfg.tun.ipv6_address,
            }));
        }
        let family_mode = match (assigned.ipv4.is_some(), assigned.ipv6.is_some()) {
            (true, false) => "ipv4",
            (true, true) => "dual",
            (false, true) => "ipv6",
            (false, false) => "ipv4",
        };
        let dns_servers: Vec<serde_json::Value> = pushed_dns_servers
            .iter()
            .map(|address| serde_json::json!({"address": address, "port": 53}))
            .collect();
        if let Some(object) = body.as_object_mut() {
            object.insert("family_mode".into(), serde_json::json!(family_mode));
            object.insert("addresses".into(), serde_json::json!(addresses));
            object.insert("dns_servers".into(), serde_json::json!(dns_servers));
        }
    }
    body
}

pub(crate) fn auth_reply_address_bound(
    mode: crate::config::server::IpMode,
) -> crate::server::pool::AssignedAddresses {
    use crate::config::server::IpMode;
    // The test projection is at least as long as any actual address of the
    // same family. Only used to check the wire budget before changing owners.
    crate::server::pool::AssignedAddresses {
        ipv4: (mode != IpMode::Ipv6).then_some(std::net::Ipv4Addr::BROADCAST),
        ipv6: (mode != IpMode::Ipv4).then_some(std::net::Ipv6Addr::from([0xff; 16])),
    }
}

/// Build the `OK:` response and fit its routes into the negotiated wire format.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_auth_ok(
    assigned: crate::server::pool::AssignedAddresses,
    pcfg: &crate::config::server::ProfileConfig,
    dns: &crate::config::server::DnsConfig,
    routes_json: &str,
    token: &[u8; JOIN_TOKEN_LEN],
    max_streams: u32,
    client_capabilities: Option<crate::protocol::capabilities::ClientCapabilities>,
    udp_roaming_session_id: Option<u64>,
    confirm: bool,
) -> anyhow::Result<String> {
    use crate::protocol::capabilities::client_capability::AUTH_ROUTE_BATCH_V1;
    use crate::protocol::packet::MAX_TUNNEL_MTU;
    let mut body = build_auth_ok_body(
        assigned,
        pcfg,
        dns,
        routes_json,
        token,
        max_streams,
        client_capabilities,
    );
    if let Some(session_id) = udp_roaming_session_id {
        body["udp_roaming_session"] = serde_json::json!(format!("{session_id:016x}"));
    }
    if confirm {
        body["confirm"] = serde_json::json!(true);
    }
    let raw = format!("OK:{body}");
    if raw.len() <= MAX_TUNNEL_MTU {
        return Ok(raw);
    }

    // Existing clients already recover these defaults from the negotiated
    // address plan. Keep them on the legacy route representation where it fits.
    let routes = body["routes"]
        .as_array_mut()
        .expect("server serializes a route array");
    for route in routes.iter_mut() {
        let cidr = route["cidr"]
            .as_str()
            .and_then(|text| text.parse::<ipnet::IpNet>().ok());
        let Some(cidr) = cidr else { continue };
        route["cidr"] = serde_json::json!(cidr.trunc().to_string());
        let default_gateway = if matches!(cidr, ipnet::IpNet::V4(_)) {
            Some(pcfg.tun.address.as_str())
        } else {
            pcfg.tun.ipv6_address.as_deref()
        };
        let as_ip = |text: &str| text.parse::<IpAddr>().ok();
        let fields = route
            .as_object_mut()
            .expect("server serializes route objects");
        if fields
            .get("gateway")
            .and_then(serde_json::Value::as_str)
            .and_then(as_ip)
            == default_gateway.and_then(as_ip)
        {
            fields.remove("gateway");
        }
        if fields.get("metric").and_then(serde_json::Value::as_u64) == Some(100) {
            fields.remove("metric");
        }
    }
    let compact = format!("OK:{body}");
    if compact.len() <= MAX_TUNNEL_MTU {
        return Ok(compact);
    }
    anyhow::ensure!(
        client_capabilities.is_some_and(|caps| caps.core_bits & AUTH_ROUTE_BATCH_V1 != 0),
        "pushed routes exceed the AuthOK budget for this client; update the client or reduce its route list"
    );
    let batch =
        crate::protocol::auth_routes::encode(body["routes"].as_array().expect("route array"))?;
    body.as_object_mut()
        .expect("AuthOK object")
        .remove("routes");
    body["routes_v1"] = serde_json::json!(batch);
    let response = format!("OK:{body}");
    anyhow::ensure!(
        response.len() <= MAX_TUNNEL_MTU,
        "AuthOK exceeds the encrypted record budget"
    );
    Ok(response)
}

#[cfg(test)]
mod obfs_socket_batch_policy_tests {
    use super::legacy_socket_batch_profile;
    use crate::config::server::ProfileConfig;

    #[test]
    fn legacy_socket_batch_obfs_requires_explicit_opt_in() {
        let mut p = ProfileConfig::default();
        p.bind.transport = "tcp".into();
        p.obfuscation.traffic_shaping.enabled = false;
        p.obfuscation.traffic_normalization.enabled = false;
        p.obfuscation.tls.reality_proxy.enabled = false;
        p.obfuscation.recordizer.policy = "off".into();
        p.obfuscation.mode = "fake-tls".into();
        p.obfuscation.awg.enabled = false;
        assert!(legacy_socket_batch_profile(&p, false));
        p.obfuscation.awg.enabled = true;
        assert!(!legacy_socket_batch_profile(&p, true));
        p.obfuscation.mode = "obfs".into();
        p.obfuscation.fronting = "websocket".into();
        for awg in [false, true] {
            p.obfuscation.awg.enabled = awg;
            assert!(!legacy_socket_batch_profile(&p, false));
            assert!(legacy_socket_batch_profile(&p, true));
        }
        p.obfuscation.fronting = "none".into();
        assert!(!legacy_socket_batch_profile(&p, true));
        p.obfuscation.fronting = "websocket".into();
        for policy in ["prefer", "required"] {
            p.obfuscation.recordizer.policy = policy.into();
            assert!(!legacy_socket_batch_profile(&p, true));
        }
        p.obfuscation.recordizer.policy = "off".into();
        p.obfuscation.traffic_shaping.enabled = true;
        assert!(!legacy_socket_batch_profile(&p, true));
        p.obfuscation.traffic_shaping.enabled = false;
        p.obfuscation.traffic_normalization.enabled = true;
        assert!(!legacy_socket_batch_profile(&p, true));
        p.obfuscation.traffic_normalization.enabled = false;
        p.bind.transport = "udp".into();
        assert!(!legacy_socket_batch_profile(&p, true));
        p.bind.transport = "tcp".into();
        for mode in ["plain", "reality-tls"] {
            p.obfuscation.mode = mode.into();
            assert!(!legacy_socket_batch_profile(&p, true));
        }
    }
}

#[cfg(test)]
mod recordizer_socket_batch_policy_tests {
    use super::recordizer_socket_batch_profile;
    use crate::config::server::ProfileConfig;

    #[test]
    fn recordizer_socket_batch_only_after_opportunistic_negotiation() {
        let mut p = ProfileConfig::default();
        p.bind.transport = "tcp".into();
        p.obfuscation.recordizer.policy = "required".into();
        p.obfuscation.recordizer.batch.mode = "opportunistic".into();
        p.obfuscation.traffic_shaping.enabled = false;
        p.obfuscation.traffic_normalization.enabled = false;
        p.obfuscation.tls.reality_proxy.enabled = false;
        let opportunistic = p.obfuscation.recordizer.clone();
        let mut timed = opportunistic.clone();
        timed.batch.mode = "timed".into();
        for (mode, awg) in [("fake-tls", false), ("obfs", false), ("obfs", true)] {
            p.obfuscation.mode = mode.into();
            p.obfuscation.awg.enabled = awg;
            p.obfuscation.fronting = "websocket".into();
            assert!(recordizer_socket_batch_profile(&p, Some(&opportunistic)));
            assert!(!recordizer_socket_batch_profile(&p, None));
            assert!(!recordizer_socket_batch_profile(&p, Some(&timed)));
            p.obfuscation.recordizer.batch.mode = "timed".into();
            assert!(!recordizer_socket_batch_profile(&p, Some(&opportunistic)));
            p.obfuscation.recordizer.batch.mode = "opportunistic".into();
        }
        p.obfuscation.traffic_shaping.enabled = true;
        assert!(!recordizer_socket_batch_profile(&p, Some(&opportunistic)));
        p.obfuscation.traffic_shaping.enabled = false;
        p.bind.transport = "udp".into();
        assert!(!recordizer_socket_batch_profile(&p, Some(&opportunistic)));
        p.bind.transport = "tcp".into();
        p.obfuscation.mode = "reality-tls".into();
        assert!(!recordizer_socket_batch_profile(&p, Some(&opportunistic)));
    }
}

#[cfg(test)]
mod auth_ok_prefix_tests {
    use super::{
        build_auth_error, build_routes_json_for_user, prepare_auth_ok, resolve_static_addresses,
        JOIN_TOKEN_LEN,
    };
    use crate::config::server::ProfileConfig;
    use crate::protocol::capabilities::ClientCapabilities;
    use crate::server::pool::AssignedAddresses;
    use std::net::IpAddr;

    fn auth_reply(
        profile: &ProfileConfig,
        address: &str,
        capabilities: Option<ClientCapabilities>,
        roaming_session: Option<u64>,
    ) -> serde_json::Value {
        let assigned = match address.parse().unwrap() {
            IpAddr::V4(ipv4) => AssignedAddresses {
                ipv4: Some(ipv4),
                ipv6: None,
            },
            IpAddr::V6(ipv6) => AssignedAddresses {
                ipv4: None,
                ipv6: Some(ipv6),
            },
        };
        let response = prepare_auth_ok(
            assigned,
            profile,
            &profile.dns,
            "[]",
            &[0; JOIN_TOKEN_LEN],
            1,
            capabilities,
            roaming_session,
            false,
        )
        .unwrap();
        serde_json::from_str(response.strip_prefix("OK:").unwrap()).unwrap()
    }

    #[test]
    fn auth_ok_routes_fit_legacy_defaults_and_keep_large_explicit_routes() {
        use super::auth_reply_address_bound;
        use crate::config::server::IpMode;
        use crate::protocol::capabilities::client_capability;
        let profile = ProfileConfig::default();
        let assigned = auth_reply_address_bound(IpMode::Ipv4);
        let short = (0..256).map(|i| serde_json::json!({
            "cidr": format!("198.51.{i}.0/24"), "gateway": profile.tun.address, "metric": 100,
        })).collect::<Vec<_>>();
        let msg = prepare_auth_ok(
            assigned,
            &profile,
            &profile.dns,
            &serde_json::json!(short).to_string(),
            &[0; JOIN_TOKEN_LEN],
            1,
            None,
            None,
            false,
        )
        .unwrap();
        let legacy: serde_json::Value =
            serde_json::from_str(msg.strip_prefix("OK:").unwrap()).unwrap();
        assert_eq!(legacy["routes"].as_array().unwrap().len(), 256);
        assert!(legacy.get("routes_v1").is_none());

        let mut profile = profile;
        profile.tun.ipv6_address = Some("fd94:250::1".into());
        let assigned = auth_reply_address_bound(IpMode::Dual);
        let long = (0..256)
            .map(|i| {
                serde_json::json!({
                    "cidr": format!("fd80:1234:2345:3456:4567:5678:6789:{:04x}/128", 0x8000 + i),
                    "gateway": "fd81:1234:2345:3456:4567:5678:6789:aaaa",
                    "metric": 400,
                })
            })
            .collect::<Vec<_>>();
        let json = serde_json::json!(long).to_string();
        assert!(prepare_auth_ok(
            assigned,
            &profile,
            &profile.dns,
            &json,
            &[0; JOIN_TOKEN_LEN],
            1,
            None,
            None,
            false
        )
        .is_err());
        let caps = ClientCapabilities {
            core_bits: client_capability::AUTH_ROUTE_BATCH_V1,
            ..Default::default()
        };
        let msg = prepare_auth_ok(
            assigned,
            &profile,
            &profile.dns,
            &json,
            &[0; JOIN_TOKEN_LEN],
            1,
            Some(caps),
            None,
            true,
        )
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_str(msg.strip_prefix("OK:").unwrap()).unwrap();
        assert_eq!(body["confirm"], true);
        assert!(body.get("routes").is_none());
        assert_eq!(
            crate::protocol::auth_routes::decode(body["routes_v1"].as_str().unwrap()).unwrap(),
            serde_json::json!(long)
        );
    }

    #[test]
    fn profile_reservation_precedence_is_independent_for_ipv4_and_ipv6() {
        use crate::config::server::IpMode;
        use crate::config::users::{UserEntry, UsersDb};
        use crate::server::pool::AssignedAddresses;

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
        let old4 = Some("10.9.0.10".parse().unwrap());
        let old6 = Some("fd71:e1:1234:1::10".parse().unwrap());
        let new4 = Some("10.9.0.11".parse().unwrap());
        let new6 = Some("fd71:e1:1234:1::11".parse().unwrap());
        for (reserved4, reserved6, expected) in [
            (None, None, (old4, old6)),
            (new4, None, (new4, old6)),
            (None, new6, (old4, new6)),
            (new4, new6, (new4, new6)),
        ] {
            let reserved = AssignedAddresses {
                ipv4: reserved4,
                ipv6: reserved6,
            };
            assert_eq!(
                resolve_static_addresses(&users, "edge", "alice", IpMode::Dual, reserved).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn legacy_reservation_changes_keep_live_leases_until_reconnect() {
        use crate::config::server::{IpMode, ProfileConfig, ServerConfig};
        use crate::config::users::{UserEntry, UsersDb};
        use crate::server::pool::{AssignedAddresses, IpPool};

        let mut profile = ProfileConfig::baseline();
        profile.tun.ip_mode = IpMode::Dual;
        profile.tun.ipv6_address = Some("fd71:e1:1234:1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1:1234:1::/64".into();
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
        for mode in [IpMode::Ipv4, IpMode::Ipv6, IpMode::Dual] {
            let mut pool = IpPool::new(&profile.pool).unwrap();
            pool.enable_ipv6(&profile.pool.ipv6, "fd71:e1:1234:1::1".parse().unwrap())
                .unwrap();
            let fixed = |pool: &IpPool| {
                let (ipv4, ipv6) = resolve_static_addresses(
                    &users,
                    &profile.name,
                    "alice",
                    mode,
                    pool.reservation("alice"),
                )
                .unwrap();
                AssignedAddresses { ipv4, ipv6 }
            };
            let initial = fixed(&pool);
            let mut own = pool
                .allocate_for_mode("alice|device", mode, initial.ipv4, initial.ipv6)
                .unwrap();
            let other = pool
                .allocate_for_mode("bob|device", mode, None, None)
                .unwrap();
            // Repeat without changing the account DB: a second save must work too.
            for suffix in [11, 12] {
                let next4 = format!("10.9.0.{suffix}")
                    .parse::<std::net::Ipv4Addr>()
                    .unwrap();
                let next6 = format!("fd71:e1:1234:1::{suffix}")
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap();
                let mut tables = pool.reservations();
                tables.ipv4.insert("alice".into(), next4.into());
                tables.ipv6.insert("alice".into(), next6.into());
                let mut candidate = profile.clone();
                crate::server::reservations::write_tables(&mut candidate, &tables);
                crate::server::validate_static_address_sources(
                    &ServerConfig {
                        profiles: vec![candidate],
                        ..Default::default()
                    },
                    &users,
                )
                .unwrap();
                pool.validate_reservation_update(
                    "alice",
                    &tables,
                    |_, _| false,
                    std::time::Instant::now(),
                )
                .unwrap();
                pool.replace_reservations(tables);
                assert_eq!(pool.get_ip_by_username("alice|device"), own.ipv4);
                assert_eq!(pool.get_ipv6_by_username("alice|device"), own.ipv6);
                assert_eq!(pool.get_ip_by_username("bob|device"), other.ipv4);
                assert_eq!(pool.get_ipv6_by_username("bob|device"), other.ipv6);
                let next = fixed(&pool);
                assert_eq!(next.ipv4, (mode != IpMode::Ipv6).then_some(next4));
                assert_eq!(next.ipv6, (mode != IpMode::Ipv4).then_some(next6));
                pool.release("alice|device");
                own = pool
                    .allocate_for_mode("alice|device", mode, next.ipv4, next.ipv6)
                    .unwrap();
                assert_eq!(own, next);
            }
        }
    }

    #[test]
    fn inactive_static_address_family_is_not_parsed() {
        use crate::config::server::{IpMode, ProfileConfig};
        use crate::config::users::{UserEntry, UsersDb};

        let profile = ProfileConfig::baseline();
        let empty = crate::server::pool::AssignedAddresses {
            ipv4: None,
            ipv6: None,
        };
        let ipv4_db = UsersDb {
            users: vec![UserEntry {
                username: "alice".into(),
                enabled: true,
                static_ip: Some("10.8.0.7".into()),
                static_ipv6: Some("not-an-ipv6-address".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            resolve_static_addresses(&ipv4_db, &profile.name, "alice", IpMode::Ipv4, empty)
                .unwrap(),
            (Some("10.8.0.7".parse().unwrap()), None)
        );

        let ipv6_db = UsersDb {
            users: vec![UserEntry {
                username: "alice".into(),
                enabled: true,
                static_ip: Some("not-an-ipv4-address".into()),
                static_ipv6: Some("fd71:e1::7".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            resolve_static_addresses(&ipv6_db, &profile.name, "alice", IpMode::Ipv6, empty)
                .unwrap(),
            (None, Some("fd71:e1::7".parse().unwrap()))
        );
    }

    #[test]
    fn authenticated_negotiation_error_has_client_visible_wire_marker() {
        assert_eq!(
            build_auth_error("profile requires IPv6 capability"),
            "ERR:profile requires IPv6 capability"
        );
    }

    #[test]
    fn pool_cidr_prefix_is_pushed_without_a_24_fallback() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.pool.cidr = "10.20.0.0/16".into();
        profile.tun.address = "10.20.0.1".into();

        let body = auth_reply(&profile, "10.20.0.2", None, None);

        assert_eq!(body["prefix"], 16);
        assert_eq!(body["server_ip"], "10.20.0.1");
    }

    #[test]
    fn recordizer_is_pushed_only_to_a_packet_mux_capable_client() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.obfuscation.recordizer.policy = "prefer".into();
        profile.obfuscation.recordizer.batch.mode = "opportunistic".into();
        profile.obfuscation.recordizer.batch.max_packets = 7;

        let legacy = auth_reply(&profile, "10.20.0.2", None, None);
        assert!(legacy["obfuscation"].get("recordizer").is_none());

        let capabilities = crate::protocol::capabilities::ClientCapabilities {
            core_bits: crate::protocol::capabilities::client_capability::PACKET_MUX_V1,
            ..Default::default()
        };
        let current = auth_reply(&profile, "10.20.0.2", Some(capabilities), None);
        assert_eq!(current["obfuscation"]["recordizer"]["policy"], "prefer");
        assert_eq!(
            current["obfuscation"]["recordizer"]["batch"]["mode"],
            "opportunistic"
        );
        assert_eq!(
            current["obfuscation"]["recordizer"]["batch"]["max_packets"],
            7
        );
    }

    #[test]
    fn udp_roaming_bootstrap_is_additive_canonical_and_absent_from_legacy_auth_ok() {
        let profile = crate::config::server::ProfileConfig::baseline();
        let legacy = auth_reply(&profile, "10.9.0.2", None, None);
        assert!(legacy.get("udp_roaming_session").is_none());

        let roaming = auth_reply(
            &profile,
            "10.9.0.2",
            Some(crate::protocol::capabilities::ClientCapabilities {
                core_bits: crate::protocol::capabilities::client_capability::CONTROL_V2
                    | crate::protocol::capabilities::client_capability::UDP_ROAM_V1
                    | crate::protocol::capabilities::client_capability::UDP_DATA_FRAG_V1,
                ..Default::default()
            }),
            Some(0x0102_0304_0506_0708),
        );
        assert_eq!(
            roaming["udp_roaming_session"],
            serde_json::json!("0102030405060708")
        );
    }

    #[test]
    fn network_plan_v2_is_additive_and_keeps_legacy_projection() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.pool.cidr = "10.30.0.0/20".into();
        profile.tun.address = "10.30.0.1".into();
        let capabilities = crate::protocol::capabilities::ClientCapabilities {
            core_bits: crate::protocol::capabilities::client_capability::NETWORK_PLAN_V2,
            ..Default::default()
        };
        let body = auth_reply(&profile, "10.30.0.2", Some(capabilities), None);
        assert_eq!(body["client_ip"], "10.30.0.2");
        assert_eq!(body["family_mode"], "ipv4");
        assert_eq!(body["addresses"][0]["prefix_len"], 32);
        assert_eq!(body["addresses"][0]["on_link_prefix_len"], 20);
        assert_eq!(body["addresses"][0]["gateway"], "10.30.0.1");
    }

    #[test]
    fn ipv6_tun_uses_host_prefix_without_losing_pool_prefix() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.tun.device_type = "tun".into();
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1::/64".into();
        let capabilities = crate::protocol::capabilities::ClientCapabilities {
            core_bits: crate::protocol::capabilities::client_capability::NETWORK_PLAN_V2,
            ..Default::default()
        };
        let body = auth_reply(&profile, "fd71:e1::2", Some(capabilities), None);
        assert_eq!(body["addresses"][0]["prefix_len"], 128);
        assert_eq!(body["addresses"][0]["on_link_prefix_len"], 64);
        assert_eq!(body["addresses"][0]["gateway"], "fd71:e1::1");
    }

    #[test]
    fn tap_keeps_pool_prefix_for_layer_two_neighbor_discovery() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.tun.device_type = "tap".into();
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1::/64".into();
        let capabilities = crate::protocol::capabilities::ClientCapabilities {
            core_bits: crate::protocol::capabilities::client_capability::NETWORK_PLAN_V2,
            ..Default::default()
        };
        let body = auth_reply(&profile, "fd71:e1::2", Some(capabilities), None);
        assert_eq!(body["addresses"][0]["prefix_len"], 64);
        assert_eq!(body["addresses"][0]["on_link_prefix_len"], 64);
    }

    #[test]
    fn route_defaults_and_filtering_follow_the_assigned_families() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        profile.routing.advertised_routes = vec![
            crate::config::server::PushedRoute {
                cidr: "10.20.0.0/16".into(),
                ..Default::default()
            },
            crate::config::server::PushedRoute {
                cidr: "2001:db8:20::/64".into(),
                ..Default::default()
            },
        ];
        let users = crate::config::users::UsersDb::default();

        let ipv4 = build_routes_json_for_user(
            &profile,
            &users,
            "alice",
            crate::server::pool::AssignedAddresses {
                ipv4: Some("10.9.0.2".parse().unwrap()),
                ipv6: None,
            },
        );
        let ipv4: serde_json::Value = serde_json::from_str(&ipv4).unwrap();
        assert_eq!(ipv4.as_array().unwrap().len(), 1);
        assert_eq!(ipv4[0]["gateway"], "10.9.0.1");

        let ipv6 = build_routes_json_for_user(
            &profile,
            &users,
            "alice",
            crate::server::pool::AssignedAddresses {
                ipv4: None,
                ipv6: Some("fd71:e1::2".parse().unwrap()),
            },
        );
        let ipv6: serde_json::Value = serde_json::from_str(&ipv6).unwrap();
        assert_eq!(ipv6.as_array().unwrap().len(), 1);
        assert_eq!(ipv6[0]["gateway"], "fd71:e1::1");
    }
}

/// Register a client's inbound iroute subnets (#13) into the sessions map under the write
/// lock, returning the non-default CIDRs whose kernel `ip route` must be programmed after
/// the lock drops. A default route is kept only in qeli's internal longest-prefix table
/// (exit-node); installing it in the host table would capture the server's own WAN. Refuses
/// a non-default route covering the server's tunnel IP, and skips a
/// subnet already claimed by a DIFFERENT client (first-registered wins). Admin-configured
/// (per-user `client_subnets`) — a footgun guard, not an untrusted-input gate. Shared by
/// the TCP (handler) and UDP (udp_handler) auth paths so both transports route to a
/// client's LAN identically.
pub(super) fn register_client_subnets(
    sessions: &mut crate::server::SessionMap,
    client_subnets: &[String],
    client_ip: std::net::IpAddr,
    session: &std::sync::Arc<SessionShared>,
    server_tun_addresses: &[std::net::IpAddr],
    profile_name: &str,
    policy: &super::inter_profile::Policy,
) -> Vec<String> {
    let username = session.username.as_str();
    let mut programmed = Vec::new();
    for cidr in client_subnets {
        if !client_subnet_family_active(
            cidr,
            session.client_ipv4.is_some(),
            session.client_ipv6.is_some(),
        ) {
            log::warn!(
                "iroute: skipping client_subnet '{cidr}' for user '{}' because its address family was not negotiated for this session",
                crate::util::log_identity(username)
            );
            continue;
        }
        let r = match crate::server::ClientRoute::parse(cidr, client_ip, session.clone()) {
            Some(r) => r,
            None => {
                log::warn!(
                    "iroute: skipping malformed client_subnet '{cidr}' for user '{}'",
                    crate::util::log_identity(username)
                );
                continue;
            }
        };
        let is_default = r.prefix() == 0;
        if !is_default {
            let route = crate::server::ClientRoute::network(&r.cidr)
                .expect("client route has a canonical CIDR");
            if let Some(other) = policy.conflicting_pool(profile_name, &route) {
                log::warn!(
                    "iroute: refusing client_subnet '{cidr}' (user '{}', profile '{profile_name}') — overlaps VPN pool of profile '{other}'",
                    crate::util::log_identity(username)
                );
                continue;
            }
        }
        if !is_default
            && server_tun_addresses
                .iter()
                .any(|address| r.contains(*address))
        {
            log::warn!(
                "iroute: refusing client_subnet '{cidr}' (user '{}') — it would capture the tunnel gateway",
                crate::util::log_identity(username)
                );
            continue;
        }
        if let Some(existing) = sessions
            .client_routes
            .iter()
            .find(|existing| existing.same_network(&r))
        {
            if existing.client_ip != client_ip {
                log::warn!(
                    "iroute: '{cidr}' (user '{}') is already claimed by another client — skipping",
                    crate::util::log_identity(username)
                );
            } else {
                log::debug!(
                    "iroute: duplicate client_subnet '{cidr}' for user '{}' — keeping one canonical route",
                    crate::util::log_identity(username)
                );
            }
            continue;
        }
        log::info!(
            "iroute: {cidr} -> client {} ({client_ip}) on profile '{profile_name}'",
            crate::util::log_identity(username)
        );
        // `/0` is an internal session-to-session next hop. Never turn it into the Linux
        // host default route: the qeli server's own listener/WAN packets would be captured
        // by its TUN and the profile would disconnect itself. Non-default iroutes still need
        // a kernel route so traffic originating outside another qeli client reaches the TUN.
        if !is_default {
            programmed.push(r.cidr.clone());
        }
        sessions.register_client_route(r);
    }
    programmed
}

fn client_subnet_family_active(cidr: &str, has_ipv4: bool, has_ipv6: bool) -> bool {
    let address = cidr
        .trim()
        .split_once('/')
        .map_or(cidr.trim(), |(address, _)| address.trim());
    match address.parse::<std::net::IpAddr>() {
        Ok(address) if address.is_ipv4() => has_ipv4,
        Ok(_) => has_ipv6,
        // Leave malformed diagnostics to ClientRoute::parse below.
        Err(_) => true,
    }
}

pub(crate) fn configured_tun_addresses(
    profile: &crate::config::server::ProfileConfig,
) -> Vec<std::net::IpAddr> {
    let mut addresses = Vec::with_capacity(2);
    if profile.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
        if let Ok(address) = profile.tun.address.parse::<std::net::Ipv4Addr>() {
            addresses.push(std::net::IpAddr::V4(address));
        }
    }
    if profile.tun.ip_mode != crate::config::server::IpMode::Ipv4 {
        if let Some(address) = profile
            .tun
            .ipv6_address
            .as_deref()
            .and_then(|address| address.parse::<std::net::Ipv6Addr>().ok())
        {
            addresses.push(std::net::IpAddr::V6(address));
        }
    }
    addresses
}

/// Program the host routes registered in SessionMap under profile admission.
pub(crate) async fn program_client_subnet_routes(
    add: bool,
    cidrs: &[String],
    tun: &str,
) -> anyhow::Result<()> {
    let result = super::client_subnet_routes::program(add, cidrs, tun).await;
    if let Err(error) = &result {
        log::warn!("iroute: {error:#}");
    }
    result
}

#[cfg(test)]
mod iroute_family_tests {
    use super::{
        client_subnet_family_active, configured_tun_addresses, exit_access_from_routes_json,
        routes_without_exit_defaults,
    };

    #[test]
    fn routed_subnets_are_limited_to_the_negotiated_families() {
        assert!(client_subnet_family_active("10.20.0.0/16", true, false));
        assert!(!client_subnet_family_active(
            "2001:db8:20::/64",
            true,
            false
        ));
        assert!(client_subnet_family_active("2001:db8:20::/64", false, true));
        assert!(!client_subnet_family_active("10.20.0.0/16", false, true));
    }

    #[test]
    fn effective_default_routes_authorize_only_their_own_family() {
        let access = exit_access_from_routes_json(
            r#"[
                {"cidr":"0.0.0.0/0"},
                {"cidr":"2001:db8:20::/64"}
            ]"#,
        );
        assert!(access.ipv4);
        assert!(!access.ipv6);

        let both =
            exit_access_from_routes_json(r#"[{"cidr":"203.0.113.7/0"},{"cidr":"2001:db8::7/0"}]"#);
        assert!(both.ipv4 && both.ipv6);
        assert_eq!(
            exit_access_from_routes_json("not-json"),
            crate::server::ExitAccess::default()
        );

        let client_routes = routes_without_exit_defaults(
            r#"[
                {"cidr":"0.0.0.0/0"},
                {"cidr":"::/0"},
                {"cidr":"10.20.0.0/16","metric":42}
            ]"#,
        );
        let client_routes: serde_json::Value = serde_json::from_str(&client_routes).unwrap();
        assert_eq!(client_routes.as_array().unwrap().len(), 1);
        assert_eq!(client_routes[0]["cidr"], "10.20.0.0/16");
    }

    #[test]
    fn inactive_profile_address_fields_are_not_treated_as_live_gateways() {
        let mut profile = crate::config::server::ProfileConfig::baseline();
        profile.tun.ipv6_address = Some("fd71:e1::1".into());
        assert_eq!(
            configured_tun_addresses(&profile),
            vec!["10.9.0.1".parse::<std::net::IpAddr>().unwrap()]
        );

        profile.tun.ip_mode = crate::config::server::IpMode::Ipv6;
        assert_eq!(
            configured_tun_addresses(&profile),
            vec!["fd71:e1::1".parse::<std::net::IpAddr>().unwrap()]
        );
    }
}

/// Packet permissions are compiled into a session. A reload must revoke that
/// session when the effective permissions change, before accepting its old ACL,
/// delegated source addresses or exit-node defaults indefinitely.
pub(crate) fn session_access_policy_matches(
    pcfg: &crate::config::server::ProfileConfig,
    users_db: &crate::config::users::UsersDb,
    session: &SessionShared,
) -> bool {
    let Some(user) = users_db.find_user(&session.username) else {
        return false;
    };
    if user.usage_account_key() != session.usage_key.as_str() {
        return false;
    }
    let who = crate::util::log_identity(&session.username);
    let acl = crate::server::acl::DstAcl::compile(
        &crate::server::acl::effective_allowed_networks(user, &users_db.groups),
        &who,
    );
    if acl != session.dst_acl {
        return false;
    }
    let assigned = crate::server::pool::AssignedAddresses {
        ipv4: session.client_ipv4,
        ipv6: session.client_ipv6,
    };
    let sources: Vec<_> = assigned
        .ipv4
        .map(std::net::IpAddr::V4)
        .into_iter()
        .chain(assigned.ipv6.map(std::net::IpAddr::V6))
        .collect();
    if crate::server::acl::SrcGuard::new_dual(&sources, &user.client_subnets, &who)
        != session.src_guard
    {
        return false;
    }
    let routes = build_routes_json_for_user(pcfg, users_db, &session.username, assigned);
    exit_access_from_routes_json(&routes) == session.exit_access
}

fn build_routes_json_for_user(
    pcfg: &crate::config::server::ProfileConfig,
    users_db: &crate::config::users::UsersDb,
    username: &str,
    assigned: crate::server::pool::AssignedAddresses,
) -> String {
    let user_routes = users_db
        .find_user(username)
        .filter(|u| !u.routes.is_empty())
        .map(|u| u.routes.as_slice());

    // Build the JSON via serde_json so any value (cidr/gateway from config) is
    // properly escaped — a stray quote can't break the array (C-3). cidr/gateway
    // are admin-trusted config, so this is hygiene, not an injection sink. The two
    // route types (UserRoute / PushedRoute) share the cidr/gateway/metric fields.
    if let Some(routes) = user_routes {
        let arr: Vec<serde_json::Value> = routes
            .iter()
            .filter_map(|r| {
                active_route_json(pcfg, assigned, &r.cidr, r.gateway.as_deref(), r.metric)
            })
            .collect();
        serde_json::Value::Array(arr).to_string()
    } else {
        let arr: Vec<serde_json::Value> = pcfg
            .routing
            .advertised_routes
            .iter()
            .filter_map(|r| {
                active_route_json(pcfg, assigned, &r.cidr, r.gateway.as_deref(), r.metric)
            })
            .collect();
        serde_json::Value::Array(arr).to_string()
    }
}

fn active_route_json(
    pcfg: &crate::config::server::ProfileConfig,
    assigned: crate::server::pool::AssignedAddresses,
    cidr: &str,
    configured_gateway: Option<&str>,
    metric: Option<u32>,
) -> Option<serde_json::Value> {
    let route_address = cidr
        .split_once('/')
        .and_then(|(address, _)| address.parse::<std::net::IpAddr>().ok())?;
    let family_is_active = if route_address.is_ipv4() {
        assigned.ipv4.is_some()
    } else {
        assigned.ipv6.is_some()
    };
    if !family_is_active {
        return None;
    }
    let default_gateway = if route_address.is_ipv4() {
        Some(pcfg.tun.address.as_str())
    } else {
        pcfg.tun.ipv6_address.as_deref()
    }?;
    let gateway = configured_gateway.unwrap_or(default_gateway);
    let gateway_address = gateway.parse::<std::net::IpAddr>().ok()?;
    if route_address.is_ipv4() != gateway_address.is_ipv4() {
        log::warn!(
            "Profile '{}': route '{}' and gateway '{}' use different address families; route not pushed",
            pcfg.name,
            cidr,
            gateway
        );
        return None;
    }
    Some(serde_json::json!({
        "cidr": cidr,
        "gateway": gateway,
        "metric": metric.unwrap_or(100),
    }))
}

#[cfg(test)]
mod device_id_tests {
    use super::{device_key, split_device_id, DEVICE_ID_LEN};

    #[test]
    fn old_client_no_device_id() {
        // Old client: `[user:pass]` directly after the proof — first byte is a
        // username char, never 0x00. No device-id parsed; key is the bare username.
        let (id, creds) = split_device_id(b"user01:pass");
        assert!(id.is_none());
        assert_eq!(creds, b"user01:pass");
        assert_eq!(device_key("user01", id), "user01");
    }

    #[test]
    fn new_client_with_device_id() {
        // New client: 0x00 marker + 16-byte id + creds.
        let mut buf = vec![0u8];
        let did = [0xABu8; DEVICE_ID_LEN];
        buf.extend_from_slice(&did);
        buf.extend_from_slice(b"user01:pass");
        let (id, creds) = split_device_id(&buf);
        assert_eq!(id, Some(did));
        assert_eq!(creds, b"user01:pass");
        assert_eq!(
            device_key("user01", id),
            format!("user01:{}", "ab".repeat(DEVICE_ID_LEN))
        );
    }

    #[test]
    fn two_devices_one_login_get_distinct_keys() {
        let a = device_key("user01", Some([1u8; DEVICE_ID_LEN]));
        let b = device_key("user01", Some([2u8; DEVICE_ID_LEN]));
        assert_ne!(a, b);
        // ...but the SAME device is stable -> supersedes itself on reconnect.
        assert_eq!(a, device_key("user01", Some([1u8; DEVICE_ID_LEN])));
    }
}

#[cfg(test)]
mod rate_bucket_tests {
    use super::{DirectionalRateBuckets, RateBucket};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn bonded_reservations_keep_the_entire_shared_debt() {
        let bucket = RateBucket::new();
        let mut delays = Vec::new();
        for _ in 0..16 {
            delays.push(bucket.consume(250_000, 1));
        }
        assert!(delays[15] > Duration::from_millis(3500));
        assert!(delays[15] < Duration::from_millis(4100));
        assert!(delays.windows(2).all(|pair| pair[1] > pair[0]));
    }

    #[test]
    fn zero_limit_never_delays() {
        let b = RateBucket::new();
        assert_eq!(b.consume(10_000_000, 0), Duration::ZERO);
    }

    #[test]
    fn empty_bucket_throttles_a_full_second_burst() {
        // The bucket starts empty, so a 1 Mbit send at 1 Mbps must wait ~1s — proof
        // the cap actually bites (the old per-stream sleep was bypassable via N
        // streams; this single bucket is shared).
        let b = RateBucket::new();
        let d = b.consume(1_000_000, 1);
        assert!(
            d > Duration::from_millis(500),
            "expected ~1s throttle on an empty bucket, got {:?}",
            d
        );
    }

    #[test]
    fn upload_and_download_have_independent_allowances() {
        let rates = DirectionalRateBuckets::new();
        assert!(!Arc::ptr_eq(&rates.upload, &rates.download));

        // Each direction starts with its own empty bucket. Half a megabit at 1 Mbps
        // therefore costs about 500 ms in BOTH directions. With the former shared
        // bucket the second call inherited the first call's deficit and cost ~1 s.
        let upload = rates.upload.consume(500_000, 1);
        let download = rates.download.consume(500_000, 1);
        assert!(upload > Duration::from_millis(250));
        assert!(download > Duration::from_millis(250));
        assert!(upload < Duration::from_millis(750));
        assert!(download < Duration::from_millis(750));
    }
}

#[cfg(test)]
mod server_wire_pool_tests {
    use super::{server_wire_pool, SERVER_WIRE_BUFFER_BYTES};

    #[test]
    fn bounded_pool_exhausts_and_reuses_the_returned_record() {
        let profile = crate::config::server::ProfileConfig::default();
        let pool = server_wire_pool(&profile).unwrap();
        let count = pool.buffer_count();
        let capacity = pool.buffer_capacity();
        assert!(
            count > 2_000,
            "a normal-MTU pool must retain useful queue depth"
        );
        assert!(count * capacity <= SERVER_WIRE_BUFFER_BYTES);
        assert!((count + 1) * capacity > SERVER_WIRE_BUFFER_BYTES);

        let mut held = Vec::with_capacity(count);
        for _ in 0..count {
            held.push(pool.try_acquire().expect("every configured slot exists"));
        }
        assert!(pool.try_acquire().is_none(), "no fallback allocation");

        let allocation = held[0].as_ptr();
        assert_eq!(held[0].capacity(), capacity);
        drop(held.swap_remove(0));

        let reused = pool
            .try_acquire()
            .expect("dropping a record must return its allocation");
        assert!(reused.is_empty());
        assert_eq!(reused.as_ptr(), allocation);
    }
}

#[cfg(test)]
mod downlink_mtu_tests {
    use super::{downlink_mtu_for, downlink_mtu_for_packet};
    use crate::protocol::ip::IpVersion;

    /// The whole point of returning `None`: a client that never reported must leave the
    /// forwarder's behaviour bit-for-bit as it was before #13.
    #[test]
    fn no_report_means_no_enforcement() {
        assert_eq!(downlink_mtu_for(0, 1500), None);
        assert_eq!(downlink_mtu_for(0, 0), None);
    }

    /// Only a NARROWER path is worth enforcing. A client on an equal or wider path must not
    /// make the server start policing (or worse, shrinking) its own profile MTU.
    #[test]
    fn only_a_narrower_report_is_enforced() {
        assert_eq!(downlink_mtu_for(1280, 1500), Some(1280));
        assert_eq!(downlink_mtu_for(1499, 1500), Some(1499));
        assert_eq!(downlink_mtu_for(1500, 1500), None, "equal is not narrower");
        assert_eq!(
            downlink_mtu_for(9000, 1500),
            None,
            "wider must not raise the ceiling"
        );
    }

    /// An unset/absurd profile MTU is not a ceiling to compare against, so the report stands
    /// alone rather than being silently discarded (or compared against a negative).
    #[test]
    fn unset_profile_mtu_lets_the_report_stand() {
        assert_eq!(downlink_mtu_for(1280, 0), Some(1280));
        assert_eq!(downlink_mtu_for(1280, -1), Some(1280));
    }

    /// A report too large for u16 cannot be represented on the wire we act on; drop it rather
    /// than truncating into a plausible-looking small MTU.
    #[test]
    fn unrepresentable_report_is_dropped_not_truncated() {
        assert_eq!(downlink_mtu_for(70_000, 0), None);
        // 65_536 truncates to 0 in 16 bits — exactly the value that would look like "unset".
        assert_eq!(downlink_mtu_for(65_536, 0), None);
    }

    #[test]
    fn ipv6_never_inherits_the_ipv4_report_floor() {
        assert_eq!(downlink_mtu_for_packet(576, 1500, IpVersion::V4), Some(576));
        assert_eq!(
            downlink_mtu_for_packet(576, 1500, IpVersion::V6),
            Some(1280)
        );
        assert_eq!(
            downlink_mtu_for_packet(1279, 1500, IpVersion::V6),
            Some(1280)
        );
        assert_eq!(
            downlink_mtu_for_packet(1280, 1500, IpVersion::V6),
            Some(1280)
        );
    }
}

#[cfg(test)]
mod handshake_deadline_tests {
    use super::{
        handshake_until, parse_first_message, FirstMessage, VerifiedAuth, JOIN_MAGIC,
        JOIN_TOKEN_LEN,
    };
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::time::Instant;

    #[tokio::test]
    async fn final_authorization_rejects_reloaded_policy_and_pins_the_accepted_snapshot() {
        use crate::config::server::ServerConfig;
        use crate::config::users::{GroupTemplate, UserEntry, UsersDb};

        let account = UserEntry {
            username: "fixture".into(),
            password_hash: "original".into(),
            enabled: true,
            group: Some("staff".into()),
            ..Default::default()
        };
        let db = UsersDb {
            users: vec![account.clone()],
            groups: [("staff".into(), GroupTemplate::default())].into(),
        };
        let verified = VerifiedAuth::new(&account, &db);
        let state = super::super::test_api_state(
            ServerConfig::default(),
            std::path::Path::new("/tmp/qeli-auth-policy-fixture.ini"),
        );
        *state.users_db.write().await = db.clone();
        let guard = verified.revalidate(&state, "fixture", "vpn").await.unwrap();
        assert!(state.users_db.try_write().is_err());
        drop(guard);

        let mut restricted = account.clone();
        restricted.access_schedule = Some(
            serde_json::from_value(serde_json::json!({
                "mode":"deny","utc_offset_minutes":0,"windows":[],
                "blocked_until":253402300799_i64
            }))
            .unwrap(),
        );
        let mut blocked_db = db.clone();
        blocked_db.users[0] = restricted.clone();
        // The policy has not changed, but the account is still outside its window.
        assert!(!VerifiedAuth::new(&restricted, &blocked_db).matches(
            &blocked_db,
            "fixture",
            "vpn"
        ));

        for update in [
            UserEntry {
                enabled: false,
                ..account.clone()
            },
            UserEntry {
                profiles: vec!["other".into()],
                ..account.clone()
            },
            UserEntry {
                password_hash: "changed".into(),
                ..account.clone()
            },
            UserEntry {
                usage_id: Some(UserEntry::new_usage_id()),
                ..account.clone()
            },
            UserEntry {
                expire_at: Some(0),
                ..account.clone()
            },
        ] {
            state.users_db.write().await.users[0] = update;
            assert!(verified.revalidate(&state, "fixture", "vpn").await.is_err());
        }
        let mut reloaded = db;
        reloaded.groups.get_mut("staff").unwrap().max_sessions = Some(2);
        *state.users_db.write().await = reloaded;
        assert!(verified.revalidate(&state, "fixture", "vpn").await.is_err());
    }

    #[tokio::test]
    async fn expired_deadline_rejects_even_immediately_ready_auth() {
        let result =
            handshake_until(Instant::now() - Duration::from_millis(1), async { Ok(42) }).await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("authentication deadline"));
        assert_eq!(
            handshake_until(Instant::now() + Duration::from_secs(1), async { Ok(42) })
                .await
                .unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn auth_wait_cancellation_releases_pre_auth_permit() {
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = gate.clone().acquire_owned().await.unwrap();
        let deadline = Instant::now() + Duration::from_millis(20);
        let result = handshake_until(deadline, async move {
            let _permit = permit;
            std::future::pending::<anyhow::Result<()>>().await
        })
        .await;
        assert!(result.is_err());
        assert_eq!(gate.available_permits(), 1);
    }

    #[tokio::test]
    async fn blocked_auth_ok_write_obeys_original_deadline() {
        let (mut stream, _nonreading_peer) = tokio::io::duplex(1);
        let deadline = Instant::now() + Duration::from_millis(20);
        let result = handshake_until(deadline, async {
            stream.write_all(&[0; 64]).await?;
            Ok(())
        })
        .await;
        assert!(result.is_err());
        // A follow-up stage must not receive a fresh time budget.
        assert!(handshake_until(deadline, async { Ok(()) }).await.is_err());
    }

    #[test]
    fn legacy_join_has_one_exact_wire_length() {
        let mut join = JOIN_MAGIC.to_vec();
        join.extend_from_slice(&[0x61; JOIN_TOKEN_LEN]);
        join.push(2);
        assert!(matches!(
            parse_first_message(&join).unwrap(),
            FirstMessage::Join {
                stream_index: 2,
                ..
            }
        ));
        for end in JOIN_MAGIC.len()..join.len() {
            assert!(parse_first_message(&join[..end]).is_err());
        }
        join.push(0);
        assert!(parse_first_message(&join).is_err());
        let mut auth = vec![0x72; 32];
        auth.extend_from_slice(b"legacy:password:with:colon");
        match parse_first_message(&auth).unwrap() {
            FirstMessage::Auth {
                username, password, ..
            } => {
                assert_eq!(username, "legacy");
                assert_eq!(password, "password:with:colon");
            }
            _ => panic!("legacy AUTH changed classification"),
        }
    }
}

#[cfg(all(test, feature = "experimental-roaming"))]
mod tcp_retirement_tests {
    use super::*;

    #[tokio::test]
    async fn a_retirement_request_does_not_release_new_downlink_before_old_eof() {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        let finished = wait_for_tcp_carrier_drain(receiver, Duration::from_secs(1));
        tokio::pin!(finished);
        sender.send(true).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut finished)
                .await
                .is_err()
        );
        drop(sender);
        assert!(finished.await);
    }

    #[tokio::test]
    async fn downlink_handoff_refuses_an_unbounded_old_carrier() {
        let (_sender, receiver) = tokio::sync::watch::channel(true);
        assert!(!wait_for_tcp_carrier_drain(receiver, Duration::from_millis(20)).await);
    }

    #[test]
    fn retirement_stops_admission_without_cancelling_the_live_carrier() {
        let (writer, _packets) = mpsc::channel(1);
        let (terminal_management, _terminal) = mpsc::channel(1);
        let (kick_tx, mut kicks) = mpsc::channel(1);
        let (shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let (retire_tx, retirement) = tokio::sync::watch::channel(false);
        let mut stream = StreamHandle {
            logical_slot_id: 1,
            ready: true,
            stream_id: 7,
            #[cfg(target_os = "linux")]
            tcp_sample: None,
            codec: Arc::new(std::sync::Mutex::new(PacketCodec::new([0; 32]))),
            writer,
            terminal_management,
            kick_tx,
            retire_tx,
            shutdown_tx,
        };
        stream.retire();
        assert!(!stream.ready);
        assert!(*retirement.borrow());
        assert!(
            !*shutdown.borrow(),
            "the reader must finish its accepted records"
        );
        assert!(matches!(
            kicks.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(!stream.writer.is_closed());
    }

    #[tokio::test]
    async fn retirement_deadline_starts_at_retirement_not_at_connection_start() {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        let deadline = tcp_retirement_deadline(receiver, Duration::from_millis(20));
        tokio::pin!(deadline);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut deadline)
                .await
                .is_err()
        );
        sender.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), &mut deadline)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_dropped_retirement_sender_does_not_act_as_a_retirement_request() {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        drop(sender);
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            tcp_retirement_deadline(receiver, Duration::ZERO)
        )
        .await
        .is_err());
    }
}
