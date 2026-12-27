//! Direct carriers share the primary session's TUN. The authorized VPN leases
//! and routed IPv4 scope govern eligibility. Without a verified path, the client leaves
//! the original packet with the ordinary relay writer.
use super::peer_control::{
    IdleRetention, PeerConsent, PeerGrant, SessionConsent, SharedPeerConsent,
};
use super::peer_socket::{PeerSockets, PeerUnderlay, Reservation};
use super::{peer_wire, TunWriter};
use crate::config::{
    client::{ClientRoutingConfig, PeerDirectTransport},
    peer_cipher::PeerCipher,
};
use crate::protocol::control_v2::peer::{Addresses, LanScope, Message, PeerReport, ReportPath};
use crate::protocol::ip::parse_ip_packet;
use crate::transport_core::peer_metrics::{PeerMetrics as Counts, PeerRoute, PreferredPath};
use crate::transport_core::{NetworkFamilyMode, RuntimeCounters};
use crate::util::lock_or_recover;
use anyhow::{ensure, Context, Result};
use portable_atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;

const QUEUE: usize = 32;
const PROBE_PERIOD: Duration = Duration::from_secs(1);
const PROOF_TTL: Duration = Duration::from_secs(3);
const IDLE_PROBE_PERIOD: Duration = Duration::from_secs(3);
const IDLE_PROOF_TTL: Duration = Duration::from_secs(8);
const IDLE_AFTER: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_TRY_BUDGET: Duration = Duration::from_secs(5);
const BINDING_RECHECK: Duration = Duration::from_secs(15);
const PING: u8 = 1;
const PONG: u8 = 2;
const READY_PONG: u8 = 3;
const SAMPLE: u8 = 4;
const SAMPLE_ACK: u8 = 5;
const SIZE_CHECK: u8 = 6;
const SIZE_ACK: u8 = 7;
const SHORT_PROBE: usize = 9;
const LEGACY_CAPACITY_PROBE: usize = 1280;
const SAMPLE_BANDS: usize = 8;
const SAMPLE_PERIOD: Duration = Duration::from_millis(400);
const SAMPLE_TTL: Duration = Duration::from_millis(1500);
const RECOVERY_QUEUE: usize = 64;
const KEEPALIVE_PERIOD: Duration = Duration::from_secs(3);
const UNAVAILABLE_SLOT_LIMIT: Duration = Duration::from_secs(16);
const VERIFIED_VPN_OUTAGE_LIMIT: Duration = Duration::from_secs(90);
// Leave time for local firewall setup, within one grant interval.
const UNAVAILABLE_SETUP_LIMIT: Duration =
    Duration::from_secs(crate::protocol::control_v2::peer::MAX_GRANT_SECONDS as u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    Udp,
    Tcp,
}

fn preferred_carriers(transport: PeerDirectTransport) -> &'static [Carrier] {
    match transport {
        PeerDirectTransport::Auto => &[Carrier::Udp, Carrier::Tcp],
        PeerDirectTransport::PreferTcp => &[Carrier::Tcp, Carrier::Udp],
        PeerDirectTransport::UdpOnly => &[Carrier::Udp],
        PeerDirectTransport::TcpOnly => &[Carrier::Tcp],
    }
}

impl Carrier {
    fn index(self) -> usize {
        match self {
            Self::Udp => 0,
            Self::Tcp => 1,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    fn route(self) -> PeerRoute {
        match self {
            Self::Udp => PeerRoute::Udp,
            Self::Tcp => PeerRoute::Tcp,
        }
    }
}

impl Counts {
    fn note_preferred(
        &self,
        carrier: Option<Carrier>,
        authorized: bool,
        transport: PeerDirectTransport,
    ) {
        use Carrier::{Tcp, Udp};
        use PeerDirectTransport::{PreferTcp, TcpOnly, UdpOnly};
        let next = match (carrier, transport) {
            (Some(Tcp), PreferTcp) => PreferredPath::TcpPreferred,
            (Some(Tcp), TcpOnly) => PreferredPath::TcpOnly,
            (Some(Tcp), _) => PreferredPath::TcpFallback,
            (Some(Udp), PreferTcp) => PreferredPath::UdpFallback,
            (Some(Udp), UdpOnly) => PreferredPath::UdpOnly,
            (Some(Udp), _) => PreferredPath::Udp,
            (None, _) if authorized => PreferredPath::Server,
            (None, _) => PreferredPath::NoGrant,
        };
        self.set_preferred(next);
    }

    fn report(&self) {
        let (path, reason) = self.path();
        log::info!("peer payload path={path} reason={reason} peer_id={} udp_tx_bytes={} udp_rx_bytes={} tcp_tx_bytes={} tcp_rx_bytes={} relay_admitted_bytes={} last_routed_path={} last_direct_tx_path={} recovery_queue_full_drops={}",
            self.peer_id, self.tx[0].load(Ordering::Relaxed), self.rx[0].load(Ordering::Relaxed),
            self.tx[1].load(Ordering::Relaxed), self.rx[1].load(Ordering::Relaxed),
            self.relay.load(Ordering::Relaxed), self.last_routed_path().unwrap_or("none"),
            self.last_direct_tx_path().unwrap_or("none"),
            self.recovery_queue_full_drops.load(Ordering::Relaxed));
    }
}

#[derive(Clone, Copy)]
struct DeliverySample {
    token: u64,
    frame_bytes: usize,
    deadline: Instant,
}

#[derive(Default)]
struct SampleBand {
    pending: Option<DeliverySample>,
    recent_size: Option<(usize, Instant)>,
    next: Option<Instant>,
    verifying: Option<Verification>,
}

impl SampleBand {
    fn reject(&mut self, frame_bytes: usize) {
        let frame_bytes = self.verifying.as_ref().map_or(frame_bytes, |previous| {
            previous.frame_bytes.min(frame_bytes)
        });
        self.recent_size = self.recent_size.filter(|&(size, _)| size < frame_bytes);
        self.verifying = Some(Verification {
            frame_bytes,
            token: rand::random(),
            rounds: 0,
            trial: None,
        });
    }
}

struct Verification {
    frame_bytes: usize,
    token: u64,
    rounds: u8,
    trial: Option<DeliverySample>,
}

#[derive(Default)]
struct Proof {
    pending: Option<u64>,
    confirmed: Option<Instant>,
    consecutive: u8,
    receiver_ready: bool,
    paced: bool,
    slow_probe: bool,
    wake_until: Option<Instant>,
    last_payload: Option<Instant>,
    samples: [SampleBand; SAMPLE_BANDS],
    probe_cursor: usize,
}

impl Proof {
    fn idle(&self, now: Instant) -> bool {
        self.paced
            && self
                .last_payload
                .is_some_and(|last| now.saturating_duration_since(last) >= IDLE_AFTER)
            && self.samples.iter().all(|band| band.verifying.is_none())
    }

    fn fresh(&self, last: Instant, now: Instant) -> bool {
        let age = now.saturating_duration_since(last);
        if self.slow_probe {
            age < IDLE_PROOF_TTL
        } else if let Some(until) = self.wake_until {
            age < IDLE_PROOF_TTL && now < until
        } else {
            age < PROOF_TTL
        }
    }

    fn note_payload(&mut self, now: Instant) {
        if self.slow_probe {
            self.slow_probe = false;
            self.wake_until = Some(now + PROOF_TTL);
        }
        self.last_payload = Some(now);
    }

    fn probe_period(&mut self, now: Instant) -> Duration {
        if self.verified(now) && self.idle(now) {
            self.slow_probe = true;
            IDLE_PROBE_PERIOD
        } else {
            PROBE_PERIOD
        }
    }

    fn verified(&self, now: Instant) -> bool {
        self.consecutive >= 2 && self.confirmed.is_some_and(|last| self.fresh(last, now))
    }

    fn ready(&self, now: Instant) -> bool {
        self.verified(now) && self.receiver_ready
    }

    fn band(bytes: usize) -> usize {
        (bytes / 256).min(SAMPLE_BANDS - 1)
    }

    fn ready_for(&mut self, bytes: usize, now: Instant) -> bool {
        self.check_delivery(now);
        self.ready(now)
            && self.samples[Self::band(bytes)]
                .verifying
                .as_ref()
                .is_none_or(|probe| bytes + SHORT_PROBE < probe.frame_bytes)
    }

    fn answer(&mut self, nonce: u64, size: usize, accepts_data: bool, now: Instant) {
        if self.pending == Some(nonce) && size == SHORT_PROBE {
            self.consecutive = if self.confirmed.is_some_and(|last| self.fresh(last, now)) {
                self.consecutive.saturating_add(1)
            } else {
                1
            };
            self.pending = None;
            self.confirmed = Some(now);
            self.wake_until = None;
            self.receiver_ready = accepts_data;
        }
    }

    fn check_delivery(&mut self, now: Instant) {
        for band in &mut self.samples {
            let expired_trial = band.verifying.as_ref().and_then(|probe| {
                probe
                    .trial
                    .filter(|trial| now >= trial.deadline)
                    .map(|_| probe.frame_bytes)
            });
            let expired_sample = band.pending.take_if(|sample| now >= sample.deadline);
            if let Some(bytes) = expired_sample
                .map(|sample| sample.frame_bytes)
                .or(expired_trial)
            {
                band.reject(bytes);
            }
        }
    }

    fn reject_datagram_size(&mut self, packet_bytes: usize) {
        let frame_bytes = packet_bytes + SHORT_PROBE;
        let band = &mut self.samples[Self::band(packet_bytes)];
        band.pending
            .take_if(|sample| sample.frame_bytes == frame_bytes);
        band.reject(frame_bytes);
    }

    /// Limit acknowledgement traffic while sampling each range of packet sizes independently.
    fn sample(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        let frame_bytes = packet.len() + SHORT_PROBE;
        let band = &mut self.samples[Self::band(packet.len())];
        // A short packet arriving first on every interval must not keep larger packets
        // out of the sample. Let the next sample wait for the recently observed size.
        if band.recent_size.is_some_and(|(size, seen)| {
            frame_bytes < size && now.saturating_duration_since(seen) < SAMPLE_TTL
        }) {
            return None;
        }
        band.recent_size = Some((frame_bytes, now));
        if band.pending.is_some() || band.next.is_some_and(|next| now < next) {
            return None;
        }
        let token = rand::random();
        band.pending = Some(DeliverySample {
            token,
            frame_bytes,
            deadline: now + SAMPLE_TTL,
        });
        band.next = Some(now + SAMPLE_PERIOD);
        Some(sample_frame(packet, token))
    }

    fn acknowledge(&mut self, token: u64, now: Instant) {
        self.check_delivery(now);
        for band in &mut self.samples {
            if band
                .verifying
                .as_ref()
                .and_then(|probe| probe.trial)
                .is_some_and(|trial| trial.token == token)
            {
                band.verifying = None;
                break;
            }
            if band.pending.is_some_and(|sample| sample.token == token) {
                band.pending = None;
                break;
            }
        }
    }

    fn size_probe(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.check_delivery(now);
        for _ in 0..SAMPLE_BANDS {
            let at = self.probe_cursor;
            self.probe_cursor = (at + 1) % SAMPLE_BANDS;
            if let Some(probe) = self.samples[at]
                .verifying
                .as_ref()
                .filter(|probe| probe.rounds < 2)
            {
                return Some(control_frame(SIZE_CHECK, probe.token, probe.frame_bytes));
            }
        }
        None
    }

    fn size_answer(&mut self, token: u64) {
        if let Some(probe) = self
            .samples
            .iter_mut()
            .filter_map(|band| band.verifying.as_mut())
            .find(|probe| probe.rounds < 2 && probe.token == token)
        {
            probe.rounds += 1;
            probe.token = rand::random();
        }
    }

    fn trial_ready(&self, len: usize, now: Instant) -> bool {
        self.ready(now)
            && self.samples[Self::band(len)]
                .verifying
                .as_ref()
                .is_some_and(|probe| {
                    probe.rounds == 2
                        && probe.trial.is_none()
                        && len + SHORT_PROBE >= probe.frame_bytes
                })
    }

    fn trial(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        if !self.trial_ready(packet.len(), now) {
            return None;
        }
        let probe = self.samples[Self::band(packet.len())].verifying.as_mut()?;
        let token = rand::random();
        probe.trial = Some(DeliverySample {
            token,
            frame_bytes: packet.len() + SHORT_PROBE,
            deadline: now + SAMPLE_TTL,
        });
        Some(sample_frame(packet, token))
    }
}

fn sample_frame(packet: &[u8], token: u64) -> Vec<u8> {
    let mut frame = Vec::with_capacity(packet.len() + SHORT_PROBE);
    frame.push(SAMPLE);
    frame.extend_from_slice(&token.to_be_bytes());
    frame.extend_from_slice(packet);
    frame
}

struct Outlet {
    cipher: PeerCipher,
    queue: mpsc::Sender<Vec<u8>>,
    proof: Mutex<Proof>,
}

impl Outlet {
    fn ready(&self, now: Instant) -> bool {
        !self.queue.is_closed() && lock_or_recover(&self.proof, "peer::proof").ready(now)
    }
}

// Report the highest eligible path independently of which queue has capacity.
fn admit(
    outlets: &[Mutex<Option<Arc<Outlet>>>; 2],
    transport: PeerDirectTransport,
    packet: &[u8],
    now: Instant,
) -> (Option<Carrier>, Option<Carrier>) {
    let mut preferred = None;
    let mut admitted = None;
    for &carrier in preferred_carriers(transport) {
        let slot = lock_or_recover(&outlets[carrier.index()], "peer::outlet");
        if let Some(out) = slot.as_ref().filter(|out| !out.queue.is_closed()) {
            let mut proof = lock_or_recover(&out.proof, "peer::proof");
            if proof.ready_for(packet.len(), now) {
                preferred.get_or_insert(carrier);
            } else if !proof.trial_ready(packet.len(), now) {
                continue;
            }
            if admitted.is_none() {
                if let Ok(permit) = out.queue.try_reserve() {
                    permit.send(packet.to_vec());
                    admitted = Some(carrier);
                }
            }
            if preferred.is_some() && admitted.is_some() {
                break;
            }
        }
    }
    (preferred, admitted)
}

struct Sink {
    tun: TunWriter,
    family: NetworkFamilyMode,
    mtu: usize,
    counters: Arc<RuntimeCounters>,
    activity: AtomicU64,
    recovery: mpsc::Sender<Vec<u8>>,
    transport: PeerDirectTransport,
    udp_pmtu: bool,
}

struct Pair {
    grant: PeerGrant,
    retired: AtomicBool,
    first_open_result: std::sync::OnceLock<Instant>,
    last_tx_len: AtomicUsize,
    consent: Arc<Mutex<PeerConsent>>,
    outlets: [Mutex<Option<Arc<Outlet>>>; 2],
    stats: Arc<Counts>,
    sink: Arc<Sink>,
}

impl Pair {
    fn recover_unsent(&self, packet: Vec<u8>) {
        let len = packet.len();
        // The recovery queue belongs to the primary session, independent of this grant.
        match self.sink.recovery.try_send(packet) {
            Ok(()) => self.stats.note_relay(len),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats
                    .recovery_queue_full_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    fn authorized(&self, consent: &PeerConsent, now: Instant) -> bool {
        !self.retired.load(Ordering::Acquire) && consent.permits(&self.grant, now)
    }
    fn live(&self) -> bool {
        self.authorized(
            &lock_or_recover(&self.consent, "peer::consent"),
            Instant::now(),
        )
    }
}

/// Check the declared IP length and both inner addresses. An IPv4 options or
/// IPv6 routing/Home Address option may change the interpreted source or destination.
fn eligible(
    packet: &[u8],
    pair: Addresses,
    lan: Option<&LanScope>,
    mtu: usize,
    outbound: bool,
) -> bool {
    if packet.len() > mtu.min(peer_wire::MAX_BODY - SHORT_PROBE) {
        return false;
    }
    let Ok(ip) = parse_ip_packet(packet) else {
        return false;
    };
    let (local, remote) = if outbound {
        (ip.source, ip.destination)
    } else {
        (ip.destination, ip.source)
    };
    addresses_allowed(pair, lan, local, remote) && header_allowed(packet, ip.source)
}

fn addresses_allowed(
    pair: Addresses,
    lan: Option<&LanScope>,
    local: IpAddr,
    remote: IpAddr,
) -> bool {
    (local, remote) == (pair.local, pair.peer)
        || lan.is_some_and(|scope| scope.matches(pair, local, remote))
}

fn header_allowed(packet: &[u8], source: IpAddr) -> bool {
    if source.is_ipv4() {
        return packet[0] == 0x45;
    }
    // parse_ip_packet has validated header boundaries. Reject IP source routing
    // including behind Hop-by-Hop/Destination options, AH, or a Fragment header.
    let mut next = packet[6];
    let mut offset = 40;
    loop {
        if next == 43 {
            return false;
        }
        if !matches!(next, 0 | 60 | 44 | 51) {
            return true;
        }
        let Some(header) = packet.get(offset..offset + 2) else {
            return false;
        };
        let size = match next {
            44 => {
                let Some(fields) = packet.get(offset + 2..offset + 4) else {
                    return false;
                };
                if u16::from_be_bytes([fields[0], fields[1]]) & 0xfff8 != 0 {
                    // Extension headers in fragment zero may be unavailable here.
                    return !matches!(header[0], 0 | 43 | 44 | 51 | 60);
                }
                8
            }
            51 => (usize::from(header[1]) + 2) * 4,
            _ => (usize::from(header[1]) + 1) * 8,
        };
        if next == 60 {
            let Some(mut options) = packet.get(offset + 2..offset + size) else {
                return false;
            };
            // Only Pad1 and PadN leave the effective source and destination
            // unambiguous. Other destination options use the ordinary relay.
            while let Some((&kind, rest)) = options.split_first() {
                options = match kind {
                    0 => rest,
                    1 => {
                        let Some((&len, rest)) = rest.split_first() else {
                            return false;
                        };
                        let Some(tail) = rest.get(usize::from(len)..) else {
                            return false;
                        };
                        tail
                    }
                    _ => return false,
                };
            }
        }
        next = header[0];
        offset += size;
    }
}

fn unavailable_slot_deadline(
    since: Instant,
    first_open_result: Option<Instant>,
    retention: IdleRetention,
) -> Instant {
    if retention == IdleRetention::VerifiedVpn {
        return since + VERIFIED_VPN_OUTAGE_LIMIT;
    }
    let setup_deadline = since + UNAVAILABLE_SETUP_LIMIT;
    first_open_result.map_or(setup_deadline, |opened| {
        setup_deadline.min(since.max(opened) + UNAVAILABLE_SLOT_LIMIT)
    })
}

struct Controller {
    consent: Arc<Mutex<PeerConsent>>,
    reservation: Arc<Reservation>,
    pair: Addresses,
    sink: Arc<Sink>,
    current: Option<Arc<Pair>>,
    unavailable_since: Option<Instant>,
    last_path_log: Option<(u8, Instant)>,
    stats: Arc<Counts>,
    updates: watch::Sender<Option<Arc<Pair>>>,
    task: Option<JoinHandle<()>>,
}

impl Controller {
    fn new(
        consent: Arc<Mutex<PeerConsent>>,
        underlay: PeerUnderlay,
        id: u64,
        reservation: Reservation,
        sink: Arc<Sink>,
        setup_gate: Arc<Semaphore>,
    ) -> Self {
        let pair = lock_or_recover(&consent, "peer::pair").addresses();
        let reservation = Arc::new(reservation);
        let stats = Arc::new(Counts::new(pair.peer, id));
        let (updates, rx) = watch::channel(None);
        Self {
            consent,
            reservation: reservation.clone(),
            pair,
            sink,
            stats,
            updates,
            current: None,
            unavailable_since: None,
            last_path_log: None,
            task: Some(tokio::spawn(supervise(
                underlay,
                reservation,
                rx,
                setup_gate,
            ))),
        }
    }

    fn refresh(&mut self) -> bool {
        let now = Instant::now();
        self.report_path_change(now);
        let c = self;
        let consent = lock_or_recover(&c.consent, "peer::consent");
        if c.current
            .as_ref()
            .is_some_and(|p| p.authorized(&consent, now))
        {
            return false;
        }
        let grant = consent.grant(now);
        drop(consent);
        if c.current.is_none() && grant.is_none() {
            return false;
        }
        if let Some(old) = &c.current {
            old.retired.store(true, Ordering::Release);
        }
        c.unavailable_since = None;
        c.current = grant.map(|grant| {
            Arc::new(Pair {
                grant,
                retired: AtomicBool::new(false),
                first_open_result: std::sync::OnceLock::new(),
                last_tx_len: AtomicUsize::new(0),
                consent: c.consent.clone(),
                outlets: Default::default(),
                stats: c.stats.clone(),
                sink: c.sink.clone(),
            })
        });
        c.updates.send_replace(c.current.clone());
        true
    }

    fn report_path_change(&mut self, now: Instant) {
        let path = self.stats.previous.load(Ordering::Relaxed);
        if path != 0
            && !self.last_path_log.is_some_and(|(previous, logged)| {
                previous == path || now.saturating_duration_since(logged) < Duration::from_secs(1)
            })
        {
            self.stats.report();
            self.last_path_log = Some((path, now));
        }
    }

    fn try_send(&self, packet: &[u8], relay_available: bool) -> bool {
        let c = self;
        let mut consent = lock_or_recover(&c.consent, "peer::consent");
        let now = Instant::now();
        consent.note_demand(now);
        let authorized = c
            .current
            .as_ref()
            .filter(|pair| pair.authorized(&consent, now));
        let (preferred, admitted) = authorized.map_or((None, None), |pair| {
            pair.last_tx_len.store(packet.len(), Ordering::Relaxed);
            admit(&pair.outlets, c.sink.transport, packet, now)
        });
        drop(consent);
        if let Some(carrier) = admitted {
            c.stats.note_route(carrier.route());
        } else if relay_available {
            c.stats.note_relay(packet.len());
        }
        // Packet sizes and queues can favor different paths within one flow.
        // The supervisor logs the latest decision at a bounded rate.
        c.stats
            .note_preferred(preferred, authorized.is_some(), c.sink.transport);
        admitted.is_some()
    }

    fn holds_unusable_slot(&mut self, now: Instant, lifecycle: bool) -> bool {
        let unavailable = self.current.as_ref().and_then(|pair| {
            let consent = lock_or_recover(&pair.consent, "peer::consent");
            let retention = consent.idle_retention(now);
            (pair.authorized(&consent, now)
                && (retention == IdleRetention::VerifiedVpn
                    || (retention == IdleRetention::OnDemand && lifecycle))
                && !pair.outlets.iter().any(|slot| {
                    lock_or_recover(slot, "peer::outlet")
                        .as_ref()
                        .is_some_and(|path| path.ready(now))
                }))
            .then_some((pair, retention))
        });
        let Some((pair, retention)) = unavailable else {
            self.unavailable_since = None;
            return false;
        };
        let since = *self.unavailable_since.get_or_insert(now);
        now >= unavailable_slot_deadline(since, pair.first_open_result.get().copied(), retention)
    }

    fn retire(&mut self) {
        self.stats.set_preferred(PreferredPath::Shutdown);
        if let Some(old) = self.current.take() {
            old.retired.store(true, Ordering::Release);
        }
    }

    fn close(mut self) -> Option<JoinHandle<()>> {
        self.retire();
        self.stats.report();
        drop(self.updates);
        self.task.take()
    }
}

struct BindingTask {
    addresses: Addresses,
    task: JoinHandle<Result<Reservation>>,
}

/// Lookup candidates by destination before checking the grant's full address scope.
#[derive(Default)]
struct PeerDestinations {
    leases: HashMap<IpAddr, Vec<usize>>,
    networks: BTreeMap<u8, HashMap<u32, Vec<usize>>>,
}

impl PeerDestinations {
    fn insert_network(&mut self, network: ipnet::Ipv4Net, index: usize) {
        self.networks
            .entry(network.prefix_len())
            .or_default()
            .entry(u32::from(network.network()))
            .or_default()
            .push(index);
    }

    fn from_controllers(controllers: &[Controller]) -> Self {
        let mut routes = Self::default();
        for (index, controller) in controllers.iter().enumerate() {
            routes
                .leases
                .entry(controller.pair.peer)
                .or_default()
                .push(index);
            if let Some(scope) = controller
                .current
                .as_ref()
                .and_then(|pair| pair.grant.lan.as_ref())
            {
                for network in scope.peer.iter() {
                    routes.insert_network(network, index);
                }
            }
        }
        routes
    }

    fn find(&self, destination: IpAddr, mut matches: impl FnMut(usize) -> bool) -> Option<usize> {
        let mut selected = None;
        let mut check = |candidates: &[usize]| {
            for &index in candidates {
                // Preserve the controller order if more than one scope matches.
                if selected.is_none_or(|current| index < current) && matches(index) {
                    selected = Some(index);
                }
            }
        };
        if let Some(indices) = self.leases.get(&destination) {
            check(indices);
        }
        if let IpAddr::V4(address) = destination {
            for (&prefix_len, prefixes) in &self.networks {
                let mask = u32::MAX
                    .checked_shl(u32::from(32 - prefix_len))
                    .unwrap_or(0);
                if let Some(indices) = prefixes.get(&(u32::from(address) & mask)) {
                    check(indices);
                }
            }
        }
        selected
    }
}

struct PathSession {
    consent: Arc<Mutex<SessionConsent>>,
    underlay: PeerUnderlay,
    sink: Arc<Sink>,
    controllers: Vec<Controller>,
    destinations: PeerDestinations,
    binding: Vec<BindingTask>,
    next_peer_id: u64,
    last_keepalive: (Instant, u64),
    telemetry: bool,
    report_cursor: usize,
    report_sequence: u32,
    last_report: Option<Instant>,
    recovery: mpsc::Receiver<Vec<u8>>,
    closing: Vec<JoinHandle<()>>,
    setup_gate: Arc<Semaphore>,
}

pub(super) struct DirectPaths(Option<PathSession>);

impl DirectPaths {
    pub(super) fn new(
        consent: SharedPeerConsent,
        underlay: Option<PeerUnderlay>,
        tun: TunWriter,
        family: NetworkFamilyMode,
        mtu: usize,
        counters: Arc<RuntimeCounters>,
        routing: &ClientRoutingConfig,
    ) -> Self {
        *lock_or_recover(&counters.auto_peers, "peer diagnostics") = None;
        let (Some(consent), Some(underlay)) = (consent, underlay) else {
            return Self(None);
        };
        let (recover, recovery) = mpsc::channel(RECOVERY_QUEUE);
        let sink = Arc::new(Sink {
            tun,
            family,
            mtu,
            counters,
            activity: AtomicU64::new(0),
            recovery: recover,
            transport: routing.peer_direct_transport,
            udp_pmtu: routing.peer_direct_udp_pmtu,
        });
        let telemetry = lock_or_recover(&consent, "peer::session").telemetry;
        Self(Some(PathSession {
            consent,
            underlay,
            sink,
            controllers: Vec::new(),
            destinations: PeerDestinations::default(),
            binding: Vec::new(),
            next_peer_id: 1,
            last_keepalive: (Instant::now(), 0),
            telemetry,
            report_cursor: 0,
            report_sequence: 0,
            last_report: None,
            recovery,
            closing: Vec::new(),
            // Linux peer allowances already serialize on the same firewall lock.
            // Admit work before it enters the blocking workers and starts its command budget.
            setup_gate: Arc::new(Semaphore::new(if cfg!(target_os = "linux") {
                1
            } else {
                Semaphore::MAX_PERMITS
            })),
        }))
    }

    pub(super) async fn refresh(&mut self) {
        let Some(s) = &mut self.0 else {
            return;
        };
        let mut changed = s.refresh_reservations().await;
        for controller in &mut s.controllers {
            changed |= controller.refresh();
        }
        if changed {
            s.destinations = PeerDestinations::from_controllers(&s.controllers);
        }
    }

    pub(super) fn try_send(&self, packet: &[u8], relay_available: bool) -> bool {
        let Some(s) = &self.0 else {
            return false;
        };
        let Ok(ip) = parse_ip_packet(packet) else {
            return false;
        };
        if packet.len() > s.sink.mtu.min(peer_wire::MAX_BODY - SHORT_PROBE)
            || !header_allowed(packet, ip.source)
        {
            return false;
        }
        s.destinations
            .find(ip.destination, |index| {
                let controller = &s.controllers[index];
                let lan = controller
                    .current
                    .as_ref()
                    .and_then(|pair| pair.grant.lan.as_ref());
                addresses_allowed(controller.pair, lan, ip.source, ip.destination)
            })
            .is_some_and(|index| s.controllers[index].try_send(packet, relay_available))
    }

    pub(super) async fn recv_fallback(&mut self) -> Vec<u8> {
        if let Some(session) = self.0.as_mut() {
            if let Some(packet) = session.recovery.recv().await {
                return packet;
            }
        }
        std::future::pending().await
    }

    pub(super) fn keepalive(&mut self) -> Option<Vec<u8>> {
        let session = self.0.as_mut()?;
        let now = Instant::now();
        let current = session.sink.activity.load(Ordering::Relaxed);
        if now.saturating_duration_since(session.last_keepalive.0) < KEEPALIVE_PERIOD
            || (current == session.last_keepalive.1
                && !session.controllers.iter().any(|controller| {
                    lock_or_recover(&controller.consent, "peer::consent").keeps_idle_grant(now)
                }))
        {
            return None;
        }
        session.last_keepalive = (now, current);
        crate::protocol::control_v2::peer::Message::KeepAlive
            .encode(rand::random::<u32>().max(1))
            .ok()
    }

    // A round-robin report uses idle management capacity, after grants, renewals and liveness.
    pub(super) fn telemetry(&mut self) -> Option<Vec<u8>> {
        let session = self.0.as_mut()?;
        let now = Instant::now();
        if !session.telemetry
            || session.last_report.is_some_and(|last| {
                now.saturating_duration_since(last) < Duration::from_millis(250)
            })
        {
            return None;
        }
        let len = session.controllers.len();
        if len == 0 {
            return None;
        }
        for _ in 0..len {
            let index = session.report_cursor % len;
            session.report_cursor = (index + 1) % len;
            let controller = &session.controllers[index];
            let Some(pair) = controller.current.as_ref().filter(|pair| pair.live()) else {
                continue;
            };
            let last_size = pair.last_tx_len.load(Ordering::Relaxed);
            let preferred = preferred_carriers(session.sink.transport)
                .iter()
                .copied()
                .find(|carrier| {
                    lock_or_recover(&pair.outlets[carrier.index()], "peer::outlet")
                        .as_ref()
                        .is_some_and(|outlet| {
                            !outlet.queue.is_closed()
                                && lock_or_recover(&outlet.proof, "peer::proof")
                                    .ready_for(last_size, now)
                        })
                });
            session.report_sequence = session.report_sequence.checked_add(1)?;
            session.last_report = Some(now);
            let path = match (preferred, session.sink.transport) {
                (Some(Carrier::Udp), PeerDirectTransport::PreferTcp) => ReportPath::UdpFallback,
                (Some(Carrier::Tcp), PeerDirectTransport::PreferTcp) => ReportPath::TcpPreferred,
                (Some(Carrier::Udp), PeerDirectTransport::UdpOnly) => ReportPath::UdpOnly,
                (Some(Carrier::Tcp), PeerDirectTransport::TcpOnly) => ReportPath::TcpOnly,
                (Some(Carrier::Udp), _) => ReportPath::Udp,
                (Some(Carrier::Tcp), _) => ReportPath::Tcp,
                (None, _) => ReportPath::Server,
            };
            let ciphers = if pair.grant.details {
                std::array::from_fn(|index| {
                    lock_or_recover(&pair.outlets[index], "peer::outlet")
                        .as_ref()
                        .filter(|outlet| outlet.ready(now))
                        .map(|outlet| outlet.cipher)
                })
            } else {
                [None, None]
            };
            return Message::Telemetry {
                id: pair.grant.id,
                report: PeerReport {
                    sequence: session.report_sequence,
                    path,
                    ciphers,
                    udp_bytes: controller.stats.tx[0].load(Ordering::Relaxed),
                    tcp_bytes: controller.stats.tx[1].load(Ordering::Relaxed),
                    relay_admitted_bytes: controller.stats.relay.load(Ordering::Relaxed),
                },
            }
            .encode(rand::random::<u32>().max(1))
            .ok();
        }
        None
    }

    /// Count successful peer payload in both directions, including retired paths.
    pub(super) fn payload_activity(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |s| s.sink.activity.load(Ordering::Relaxed))
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut s) = self.0.take() {
            s.recovery.close();
            for bind in &s.binding {
                bind.task.abort();
            }
            let tasks = s
                .controllers
                .into_iter()
                .filter_map(Controller::close)
                .chain(s.closing)
                .collect::<Vec<_>>();
            for bind in s.binding {
                let _ = bind.task.await;
            }
            for task in tasks {
                let _ = task.await;
            }
        }
    }
}

impl PathSession {
    async fn refresh_reservations(&mut self) -> bool {
        let now = Instant::now();
        self.closing.retain(|task| !task.is_finished());
        let mut changed = false;
        let lifecycle = lock_or_recover(&self.consent, "peer::session").lifecycle;
        let mut index = 0;
        while index < self.controllers.len() {
            let controller = &mut self.controllers[index];
            let evict = controller.holds_unusable_slot(now, lifecycle);
            if evict
                || !controller.reservation.current()
                || lock_or_recover(&controller.consent, "peer::pair").idle(now)
            {
                let controller = self.controllers.swap_remove(index);
                lock_or_recover(&self.consent, "peer::session").remove_pair(
                    &controller.consent,
                    evict,
                    now,
                );
                self.closing.extend(controller.close());
                changed = true;
            } else {
                index += 1;
            }
        }
        let mut index = 0;
        while index < self.binding.len() {
            if !self.binding[index].task.is_finished() {
                index += 1;
                continue;
            }
            let binding = self.binding.swap_remove(index);
            let reservation = match binding.task.await {
                Ok(Ok(reservation)) => Some(reservation),
                Ok(Err(error)) => {
                    log::debug!("peer socket reservation unavailable: {error}");
                    None
                }
                Err(_) => None,
            };
            let pair = lock_or_recover(&self.consent, "peer::session").finish_reservation(
                binding.addresses,
                reservation.as_ref().map(Reservation::port),
                now,
            );
            if let (Some(pair), Some(reservation)) = (pair, reservation) {
                self.controllers.push(Controller::new(
                    pair,
                    self.underlay.clone(),
                    self.next_peer_id,
                    reservation,
                    self.sink.clone(),
                    self.setup_gate.clone(),
                ));
                self.next_peer_id += 1;
                changed = true;
            }
        }
        for addresses in lock_or_recover(&self.consent, "peer::session")
            .intents(now)
            .filter(|pair| !self.binding.iter().any(|b| b.addresses == *pair))
            .collect::<Vec<_>>()
        {
            let underlay = self.underlay.clone();
            let transport = self.sink.transport;
            self.binding.push(BindingTask {
                addresses,
                task: tokio::spawn(async move {
                    tokio::time::timeout(Duration::from_secs(5), underlay.reserve(transport))
                        .await?
                }),
            });
        }
        if changed {
            *lock_or_recover(&self.sink.counters.auto_peers, "peer diagnostics") =
                Some(self.controllers.iter().map(|c| c.stats.clone()).collect());
        }
        changed
    }
}

impl Drop for DirectPaths {
    fn drop(&mut self) {
        if let Some(s) = &mut self.0 {
            s.recovery.close();
            for bind in &s.binding {
                bind.task.abort();
            }
            for controller in &mut s.controllers {
                controller.retire();
                if let Some(task) = controller.task.take() {
                    task.abort();
                }
            }
        }
    }
}

async fn supervise(
    underlay: PeerUnderlay,
    reservation: Arc<Reservation>,
    mut updates: watch::Receiver<Option<Arc<Pair>>>,
    setup_gate: Arc<Semaphore>,
) {
    loop {
        let next = updates.borrow_and_update().clone();
        if let Some(pair) = next.filter(|p| p.live()) {
            let permit = tokio::select! {
                result = setup_gate.acquire() => match result {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    continue;
                }
            };
            if !pair.live() {
                continue;
            }
            match updates.has_changed() {
                Ok(false) => {}
                Ok(true) => continue,
                Err(_) => break,
            }
            // Let policy installation finish even if the grant is revoked during
            // a blocking firewall command, then remove it before opening the next one.
            let opened = underlay.open(pair.grant.endpoint, &reservation).await;
            let _ = pair.first_open_result.set(Instant::now());
            drop(permit);
            match opened {
                Ok(sockets) => {
                    let mut closed = false;
                    if pair.live() && !updates.has_changed().unwrap_or(true) {
                        tokio::select! {
                            result = updates.changed() => { closed = result.is_err(); }
                            () = run_pair(&underlay,&sockets,&pair) => {}
                        }
                    }
                    let _ = tokio::task::spawn_blocking(move || drop(sockets)).await;
                    if closed || updates.has_changed().is_err() {
                        break;
                    }
                    // changed() has already marked the new value as seen. Always
                    // reevaluate it before sleeping, including a direct A->B rekey.
                    let is_same = updates
                        .borrow()
                        .as_ref()
                        .is_some_and(|p| Arc::ptr_eq(p, &pair));
                    if !is_same {
                        continue;
                    }
                }
                Err(error) => log::debug!("peer underlay unavailable: {error}"),
            }
            tokio::select! {
                result = updates.changed() => if result.is_err() { break; },
                () = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
        } else if updates.changed().await.is_err() {
            break;
        }
    }
}

fn recheck_due(last: &mut Instant, now: Instant, has_path: bool) -> bool {
    let due = !has_path && now.saturating_duration_since(*last) >= BINDING_RECHECK;
    if has_path || due {
        *last = now;
    }
    due
}

async fn run_pair(underlay: &PeerUnderlay, sockets: &PeerSockets, pair: &Arc<Pair>) {
    let identity = match peer_wire::identity(&pair.grant.key) {
        Ok(key) => key,
        Err(error) => {
            log::warn!("peer transport identity unavailable: {error}");
            return;
        }
    };
    let auth = peer_wire::Credentials {
        id: pair.grant.id,
        local: identity,
        peer: pair.grant.peer_key,
        cipher: pair.grant.cipher,
        initiator: pair.grant.addresses.local < pair.grant.addresses.peer,
    };
    // Both futures borrow the same socket-policy owner. Cancelling run_pair drops
    // every attempt and authenticated writer before the allowance is removed.
    let lanes = async {
        tokio::join!(
            async {
                if let Some(udp) = &sockets.udp {
                    tokio::join!(
                        lane_loop(Carrier::Udp, sockets, pair, &auth),
                        observe(&sockets.outbound, udp, pair)
                    );
                }
            },
            async {
                if sockets.listener.is_some() {
                    lane_loop(Carrier::Tcp, sockets, pair, &auth).await;
                }
            }
        );
    };
    let recheck = async {
        let mut last = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let now = Instant::now();
            let has_path = pair.outlets.iter().any(|slot| {
                lock_or_recover(slot, "peer::outlet")
                    .as_ref()
                    .is_some_and(|out| out.ready(now))
            });
            if recheck_due(&mut last, now, has_path)
                && !underlay.still_current(&sockets.outbound).await
            {
                log::debug!("peer paths unavailable after physical interface or source changed");
                break;
            }
        }
    };
    tokio::select! { () = lanes => {}, () = recheck => {}, () = sockets.outbound.path_changed() => {} }
    // A changed physical interface can leave this same grant alive. Remove any
    // references to the retired channels before the next pair of workers starts.
    for slot in &pair.outlets {
        *lock_or_recover(slot, "peer::outlet") = None;
    }
}

async fn observe(
    connector: &super::peer_socket::PeerConnector,
    udp: &tokio::net::UdpSocket,
    pair: &Pair,
) {
    let changed = lock_or_recover(&pair.consent, "peer::observe")
        .observation_changed
        .clone();
    while pair.live() {
        let Some(relay) = connector.observation_relay() else {
            return;
        };
        let (token, retry) = lock_or_recover(&pair.consent, "peer::observe")
            .observation_probe(&pair.grant, Instant::now());
        if let Some(token) = token {
            let bytes = crate::protocol::control_v2::peer_observation::encode(&token);
            let _ =
                tokio::time::timeout(Duration::from_millis(300), udp.send_to(&bytes, relay)).await;
        }
        tokio::select! {
            _ = changed.notified() => {}
            _ = async { if let Some(at) = retry { tokio::time::sleep_until(at.into()).await; } else { std::future::pending::<()>().await; } } => {}
        }
    }
}

async fn dial_or_accept(
    sockets: &PeerSockets,
    listener: &tokio::net::TcpListener,
    remote: SocketAddr,
    auth: &peer_wire::Credentials,
    attempt: u32,
) -> Result<(peer_wire::Sender, peer_wire::Receiver)> {
    let delay = match (attempt % 3, auth.initiator) {
        (0, false) | (2, true) => Duration::from_millis(650),
        _ => Duration::ZERO,
    };
    let outbound = async {
        tokio::time::sleep(delay).await;
        #[cfg(not(target_os = "windows"))]
        {
            let socket = sockets.outbound.connect(remote).await?;
            peer_wire::authenticate_tcp(socket, auth).await
        }
        #[cfg(target_os = "windows")]
        {
            let (socket, permit) = sockets.outbound.connect(remote).await?;
            let (mut send, recv) = peer_wire::authenticate_tcp(socket, auth).await?;
            send.hold_windows_permit(permit);
            Ok::<_, anyhow::Error>((send, recv))
        }
    };
    let inbound = async {
        loop {
            let (socket, source) = listener.accept().await?;
            // NAT can change the source port. A matching observed IP is only admission
            // to mutual authentication, never permission to inject application packets.
            if source.ip() == remote.ip() && sockets.outbound.verify_accepted(&socket) {
                if let Ok(lane) = peer_wire::authenticate_tcp(socket, auth).await {
                    break Ok(lane);
                }
            }
        }
    };
    tokio::pin!(outbound, inbound);
    tokio::select! {
        result = &mut outbound => match result { Ok(lane) => Ok(lane), Err(_) => inbound.await },
        result = &mut inbound => result,
    }
}

async fn lane_loop(
    which: Carrier,
    sockets: &PeerSockets,
    pair: &Arc<Pair>,
    auth: &peer_wire::Credentials,
) {
    let mut attempt = 0u32;
    let announced = pair.grant.endpoint;
    while pair.live() {
        let mut endpoint = announced;
        // A server-observed NAT mapping can depend on the destination. If it
        // cannot authenticate to this peer, periodically retry the announced port.
        let observed_port = if which == Carrier::Udp && attempt % 3 != 2 {
            lock_or_recover(&pair.consent, "peer::observe")
                .observed_udp(&pair.grant, Instant::now())
                .filter(|&port| port != announced.port())
        } else {
            None
        };
        let udp_guard = if let Some(port) = observed_port {
            let candidate = SocketAddr::new(announced.ip(), port);
            #[cfg(not(target_os = "windows"))]
            let allowed = sockets.outbound.allow_observed_udp(candidate).await;
            #[cfg(target_os = "windows")]
            let allowed = sockets
                .outbound
                .allow_observed_udp(candidate, sockets.udp.as_ref().expect("UDP lane socket"))
                .await;
            match allowed {
                Ok(guard) => {
                    endpoint = candidate;
                    Some(guard)
                }
                Err(error) => {
                    log::debug!("peer observed UDP policy unavailable: {error}");
                    None
                }
            }
        } else {
            None
        };
        let connected = match which {
            Carrier::Udp => {
                async {
                    let socket = sockets.udp.as_ref().context("missing direct UDP socket")?;
                    socket.connect(endpoint).await?;
                    peer_wire::authenticate_udp(socket.clone(), auth).await
                }
                .await
            }
            Carrier::Tcp => {
                async {
                    let listener = sockets
                        .listener
                        .as_ref()
                        .context("missing direct TCP listener")?;
                    tokio::time::timeout(
                        TCP_TRY_BUDGET,
                        dial_or_accept(sockets, listener, endpoint, auth, attempt),
                    )
                    .await?
                }
                .await
            }
        };
        match connected {
            Ok((send, recv)) if pair.live() => {
                let (queue, rx) = mpsc::channel(QUEUE);
                let cipher = send.cipher();
                log::debug!(
                    "direct peer {} authenticated with {}",
                    which.name(),
                    cipher.as_str()
                );
                let outlet = Arc::new(Outlet {
                    cipher,
                    queue,
                    proof: Mutex::new(Proof {
                        paced: pair.grant.details,
                        last_payload: Some(Instant::now()),
                        ..Default::default()
                    }),
                });
                *lock_or_recover(&pair.outlets[which.index()], "peer::outlet") =
                    Some(outlet.clone());
                let result = pump(which, pair, &outlet, send, recv, rx).await;
                if let Err(error) = result {
                    log::debug!("peer {} channel retired: {error}", which.name());
                }
                attempt = 0;
            }
            Ok(_) => return,
            Err(error) => log::debug!("peer {} handshake unavailable: {error}", which.name()),
        }
        if let Some(guard) = udp_guard {
            let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
        }
        let backoff = Duration::from_millis(250 << attempt.min(4));
        attempt = attempt.wrapping_add(1);
        tokio::time::sleep(backoff).await;
    }
}

fn control_frame(kind: u8, token: u64, size: usize) -> Vec<u8> {
    let mut frame = vec![0; size];
    frame[0] = kind;
    frame[1..SHORT_PROBE].copy_from_slice(&token.to_be_bytes());
    frame
}

fn probe_message(bytes: &[u8]) -> Option<(u8, u64)> {
    let (&kind, _) = bytes.split_first()?;
    let size_valid = match kind {
        PING | PONG | READY_PONG => matches!(bytes.len(), SHORT_PROBE | LEGACY_CAPACITY_PROBE),
        SIZE_CHECK => (SHORT_PROBE + 20..=peer_wire::MAX_BODY).contains(&bytes.len()),
        SAMPLE_ACK | SIZE_ACK => bytes.len() == SHORT_PROBE,
        _ => false,
    };
    if !size_valid || !bytes[SHORT_PROBE..].iter().all(|&b| b == 0) {
        return None;
    }
    Some((
        kind,
        u64::from_be_bytes(bytes[1..SHORT_PROBE].try_into().ok()?),
    ))
}

struct Unsent<'a> {
    which: Carrier,
    queue: mpsc::Receiver<Vec<u8>>,
    pair: &'a Pair,
}

impl Drop for Unsent<'_> {
    fn drop(&mut self) {
        // Admission holds this lock across reserve and send. Detach first, so
        // a pre-existing queue permit cannot fill the queue after the drain.
        *lock_or_recover(&self.pair.outlets[self.which.index()], "peer::outlet") = None;
        self.queue.close();
        while let Ok(packet) = self.queue.try_recv() {
            self.pair.recover_unsent(packet);
        }
    }
}

fn is_udp_size_error(which: Carrier, error: &anyhow::Error) -> bool {
    which == Carrier::Udp
        && error
            .downcast_ref::<std::io::Error>()
            .is_some_and(super::udp_message_too_large)
}

async fn pump(
    which: Carrier,
    pair: &Pair,
    out: &Outlet,
    mut send: peer_wire::Sender,
    mut recv: peer_wire::Receiver,
    data: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut unsent = Unsent {
        which,
        queue: data,
        pair,
    };
    peer_wire::configure_udp_pmtu(
        &mut send,
        &mut recv,
        pair.sink.mtu.min(peer_wire::MAX_BODY - SHORT_PROBE),
        SHORT_PROBE,
        pair.sink.udp_pmtu,
    );
    let (respond, mut responses) = mpsc::channel::<Vec<u8>>(16);
    let read = async {
        loop {
            let mut bytes = recv.recv().await?;
            let mut consent = lock_or_recover(&pair.consent, "peer::consent");
            let now = Instant::now();
            ensure!(pair.authorized(&consent, now), "grant retired");
            if let Some((kind, token)) = probe_message(&bytes) {
                let mut proof = lock_or_recover(&out.proof, "peer::proof");
                match kind {
                    PING => {
                        bytes[0] = if proof.verified(now) {
                            READY_PONG
                        } else {
                            PONG
                        };
                        let _ = respond.try_send(bytes);
                    }
                    PONG | READY_PONG => {
                        proof.answer(token, bytes.len(), kind == READY_PONG, now);
                        if proof.ready(now) && !consent.keeps_idle_grant(now) {
                            consent.note_verified_path(&pair.grant, now);
                        }
                    }
                    SAMPLE_ACK => proof.acknowledge(token, now),
                    SIZE_CHECK if proof.verified(now) => {
                        let _ = respond.try_send(control_frame(SIZE_ACK, token, SHORT_PROBE));
                    }
                    SIZE_ACK => proof.size_answer(token),
                    _ => {}
                }
                continue;
            }
            let (packet, sample) = if bytes.first() == Some(&SAMPLE) {
                let Some(header) = bytes.first_chunk::<SHORT_PROBE>() else {
                    continue;
                };
                (
                    &bytes[SHORT_PROBE..],
                    Some(u64::from_be_bytes(header[1..].try_into()?)),
                )
            } else {
                (bytes.as_slice(), None)
            };
            if lock_or_recover(&out.proof, "peer::proof").verified(now)
                && eligible(
                    packet,
                    pair.grant.addresses,
                    pair.grant.lan.as_ref(),
                    pair.sink.mtu,
                    false,
                )
            {
                consent.note_demand(now);
                if super::deliver_peer_packet(
                    &pair.sink.tun,
                    &pair.sink.counters,
                    pair.sink.family,
                    pair.sink.mtu,
                    packet,
                ) {
                    lock_or_recover(&out.proof, "peer::proof").note_payload(now);
                    if let Some(token) = sample {
                        let _ = respond.try_send(control_frame(SAMPLE_ACK, token, SHORT_PROBE));
                    }
                    pair.stats.rx[which.index()].fetch_add(packet.len() as u64, Ordering::Relaxed);
                    pair.sink
                        .activity
                        .fetch_add(packet.len() as u64, Ordering::Relaxed);
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let write = async {
        let start = Instant::now();
        let mut tick = tokio::time::interval(PROBE_PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_probe: Option<Instant> = None;
        loop {
            enum Work {
                Probe,
                Response(Vec<u8>),
                Pmtu(peer_wire::PmtuMessage),
                Data(Vec<u8>),
            }
            let work = tokio::select! {
                _ = tick.tick() => Work::Probe,
                Some(response) = responses.recv() => Work::Response(response),
                Some(message) = send.next_udp_pmtu_message() => Work::Pmtu(message),
                Some(packet) = unsent.queue.recv() => Work::Data(packet),
            };
            if !pair.live() {
                if let Work::Data(packet) = work {
                    pair.recover_unsent(packet);
                }
                anyhow::bail!("grant retired");
            }
            match work {
                Work::Probe => {
                    let (probe, check, probe_mtu) = {
                        let now = Instant::now();
                        let mut proof = lock_or_recover(&out.proof, "peer::proof");
                        ensure!(
                            proof.fresh(proof.confirmed.unwrap_or(start), now),
                            "peer path probe timed out"
                        );
                        let period = proof.probe_period(now);
                        let idle = period == IDLE_PROBE_PERIOD;
                        if idle
                            && last_probe
                                .is_some_and(|last| now.saturating_duration_since(last) < period)
                        {
                            continue;
                        }
                        last_probe = Some(now);
                        let nonce = *proof.pending.get_or_insert_with(rand::random);
                        (
                            control_frame(PING, nonce, SHORT_PROBE),
                            proof.size_probe(now),
                            !idle && proof.ready(now),
                        )
                    };
                    tokio::time::timeout(WRITE_TIMEOUT, send.send(&probe)).await??;
                    if let Some(check) = check {
                        ensure!(pair.live(), "grant retired");
                        if let Err(error) =
                            tokio::time::timeout(WRITE_TIMEOUT, send.send(&check)).await?
                        {
                            if !is_udp_size_error(which, &error) {
                                return Err(error);
                            }
                        }
                    }
                    if probe_mtu && pair.live() {
                        let _ = tokio::time::timeout(
                            WRITE_TIMEOUT,
                            send.probe_udp_pmtu(Instant::now()),
                        )
                        .await;
                    }
                }
                Work::Pmtu(message) => {
                    let _ =
                        tokio::time::timeout(WRITE_TIMEOUT, send.handle_udp_pmtu(message)).await;
                }
                Work::Response(response) => {
                    if let Err(error) =
                        tokio::time::timeout(WRITE_TIMEOUT, send.send(&response)).await?
                    {
                        // Older peers can still request a padded liveness response.
                        if response.len() <= SHORT_PROBE || !is_udp_size_error(which, &error) {
                            return Err(error);
                        }
                    }
                }
                Work::Data(packet) => {
                    let now = Instant::now();
                    let framed = {
                        let mut proof = lock_or_recover(&out.proof, "peer::proof");
                        if which == Carrier::Udp && (proof.slow_probe || proof.idle(now)) {
                            tick.reset_immediately();
                        }
                        proof.note_payload(now);
                        if proof.ready_for(packet.len(), now) {
                            proof.sample(&packet, now)
                        } else if let Some(trial) = proof.trial(&packet, now) {
                            Some(trial)
                        } else {
                            drop(proof);
                            pair.recover_unsent(packet);
                            continue;
                        }
                    };
                    // A timed-out write may have reached the peer. Only the untouched
                    // queue is returned to the relay, so a UDP datagram is never replayed here.
                    let bytes = framed.as_deref().unwrap_or(&packet);
                    if let Err(error) =
                        tokio::time::timeout(WRITE_TIMEOUT, send.send(bytes)).await?
                    {
                        if !is_udp_size_error(which, &error) {
                            return Err(error);
                        }
                        lock_or_recover(&out.proof, "peer::proof")
                            .reject_datagram_size(packet.len());
                        // The rejected datagram was never sent. If the record
                        // was fragmented, the peer still lacks a required part.
                        pair.recover_unsent(packet);
                        continue;
                    }
                    pair.stats.tx[which.index()].fetch_add(packet.len() as u64, Ordering::Relaxed);
                    pair.stats.note_direct_tx(which.route());
                    pair.sink
                        .activity
                        .fetch_add(packet.len() as u64, Ordering::Relaxed);
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! { result = read => result, result = write => result }
}

#[cfg(test)]
mod tests {
    fn eligible(packet: &[u8], pair: Addresses, mtu: usize, outbound: bool) -> bool {
        super::eligible(packet, pair, None, mtu, outbound)
    }

    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn direct_destination_index_preserves_controller_order_and_checks_source_scope() {
        let mut routes = PeerDestinations::default();
        let host: IpAddr = "10.0.0.5".parse().unwrap();
        routes.leases.insert(host, vec![5]);
        routes.insert_network("10.0.0.0/24".parse().unwrap(), 4);
        routes.insert_network("10.0.0.0/8".parse().unwrap(), 2);
        routes.insert_network("192.168.10.0/24".parse().unwrap(), 0);

        assert_eq!(routes.find(host, |_| true), Some(2));
        assert_eq!(routes.find(host, |i| i != 2), Some(4));
        assert_eq!(routes.find(host, |i| i == 5), Some(5));
        assert_eq!(routes.find(host, |_| false), None);
        assert_eq!(routes.find("192.168.11.5".parse().unwrap(), |_| true), None);
        let v6 = "fd00::7".parse().unwrap();
        routes.leases.insert(v6, vec![8]);
        assert_eq!(routes.find(v6, |_| true), Some(8));
    }

    #[test]
    fn peer_retired_grant_recovers_untouched_packets_only_while_relay_is_open() {
        use crate::transport_core::buffer_pool::BufferPool;
        use zeroize::Zeroizing;

        let local = "10.76.0.2".parse().unwrap();
        let peer = "10.76.0.3".parse().unwrap();
        let (tun, _read) = std::sync::mpsc::sync_channel(1);
        let (recovery, mut relay) = mpsc::channel(1);
        let pair = Pair {
            grant: PeerGrant {
                id: [1; 16],
                addresses: Addresses { local, peer },
                key: Arc::new(Zeroizing::new(peer_wire::generate_identity_key().unwrap())),
                peer_key: [2; 32],
                endpoint: "192.0.2.3:45444".parse().unwrap(),
                lan: None,
                cipher: PeerCipher::Auto,
                details: false,
            },
            retired: AtomicBool::new(true),
            first_open_result: std::sync::OnceLock::new(),
            last_tx_len: AtomicUsize::new(0),
            consent: Arc::new(Mutex::new(PeerConsent::new(local, peer, 45444).unwrap())),
            outlets: Default::default(),
            stats: Arc::new(Counts::new(peer, 1)),
            sink: Arc::new(Sink {
                tun: TunWriter::from_parts(tun, BufferPool::new(1, 2048).unwrap()),
                family: NetworkFamilyMode::Ipv4,
                mtu: 1280,
                counters: Arc::new(RuntimeCounters::default()),
                activity: AtomicU64::new(0),
                recovery,
                transport: PeerDirectTransport::Auto,
                udp_pmtu: false,
            }),
        };
        let (write, queue) = mpsc::channel(2);
        write.try_send(vec![1, 2, 3]).unwrap();
        write.try_send(vec![4, 5]).unwrap();
        drop(Unsent {
            which: Carrier::Udp,
            queue,
            pair: &pair,
        });
        assert_eq!(relay.try_recv().unwrap(), [1, 2, 3]);
        assert_eq!(pair.stats.relay.load(Ordering::Relaxed), 3);
        assert_eq!(
            pair.stats.recovery_queue_full_drops.load(Ordering::Relaxed),
            1
        );
        assert_eq!(pair.stats.last_routed_path(), Some("server"));
        relay.close();
        pair.recover_unsent(vec![6]);
        assert!(relay.try_recv().is_err());
        assert_eq!(pair.stats.relay.load(Ordering::Relaxed), 3);
        assert_eq!(
            pair.stats.recovery_queue_full_drops.load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn unverified_slot_allows_firewall_setup_with_a_bounded_deadline() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(
            unavailable_slot_deadline(start, Some(after(0)), IdleRetention::OnDemand),
            after(16)
        );
        assert_eq!(
            unavailable_slot_deadline(start, Some(after(10)), IdleRetention::OnDemand),
            after(26)
        );
        assert_eq!(
            unavailable_slot_deadline(start, Some(after(25)), IdleRetention::OnDemand),
            after(30)
        );
        assert_eq!(
            unavailable_slot_deadline(start, None, IdleRetention::OnDemand),
            after(30)
        );
        assert_eq!(
            unavailable_slot_deadline(after(40), Some(start), IdleRetention::OnDemand),
            after(56)
        );
        assert_eq!(
            unavailable_slot_deadline(after(40), Some(start), IdleRetention::VerifiedVpn),
            after(130)
        );
    }

    #[test]
    fn peer_sustained_total_path_loss_bounds_underlay_rechecks() {
        let start = Instant::now();
        let mut last = start;
        assert!(!recheck_due(&mut last, start + BINDING_RECHECK, true));
        assert!(!recheck_due(
            &mut last,
            start + BINDING_RECHECK + PROBE_PERIOD,
            false
        ));
        assert!(recheck_due(&mut last, start + 2 * BINDING_RECHECK, false));
        assert!(!recheck_due(&mut last, start + 2 * BINDING_RECHECK, false));
        assert!(!recheck_due(&mut last, start + 3 * BINDING_RECHECK, true));
    }

    #[test]
    fn ready_paths_spill_in_order_without_changing_preference_on_full_queues() {
        let now = Instant::now();
        let lane = || {
            let (queue, rx) = mpsc::channel(1);
            let out = Arc::new(Outlet {
                cipher: PeerCipher::ChaCha20Poly1305,
                queue,
                proof: Mutex::new(Proof {
                    confirmed: Some(now),
                    consecutive: 2,
                    receiver_ready: true,
                    ..Default::default()
                }),
            });
            (Mutex::new(Some(out)), rx)
        };
        let (udp, mut udp_rx) = lane();
        let (tcp, mut tcp_rx) = lane();
        let slots = [udp, tcp];
        let auto = PeerDirectTransport::Auto;
        assert_eq!(
            admit(&slots, auto, b"udp", now),
            (Some(Carrier::Udp), Some(Carrier::Udp))
        );
        assert_eq!(
            admit(&slots, auto, b"tcp", now),
            (Some(Carrier::Udp), Some(Carrier::Tcp))
        );
        assert_eq!(
            admit(&slots, auto, b"relay", now),
            (Some(Carrier::Udp), None)
        );
        assert_eq!(udp_rx.try_recv().unwrap(), b"udp");
        assert_eq!(tcp_rx.try_recv().unwrap(), b"tcp");
        let prefer_tcp = PeerDirectTransport::PreferTcp;
        assert_eq!(
            admit(&slots, prefer_tcp, b"preferred", now),
            (Some(Carrier::Tcp), Some(Carrier::Tcp))
        );
        assert_eq!(
            admit(&slots, prefer_tcp, b"spill", now),
            (Some(Carrier::Tcp), Some(Carrier::Udp))
        );
        assert_eq!(
            admit(&slots, PeerDirectTransport::TcpOnly, b"relay", now),
            (Some(Carrier::Tcp), None)
        );
        assert_eq!(tcp_rx.try_recv().unwrap(), b"preferred");
        assert_eq!(udp_rx.try_recv().unwrap(), b"spill");
        drop(udp_rx);
        assert_eq!(
            admit(&slots, PeerDirectTransport::UdpOnly, b"relay", now),
            (None, None)
        );
        assert_eq!(
            admit(&slots, auto, b"tcp", now),
            (Some(Carrier::Tcp), Some(Carrier::Tcp))
        );
        assert_eq!(admit(&slots, auto, b"relay", now + PROOF_TTL), (None, None));
    }

    #[test]
    fn peer_snapshot_distinguishes_policy_route_and_successful_direct_send() {
        let stats = Counts::new("10.76.0.3".parse().unwrap(), 1);
        stats.note_preferred(Some(Carrier::Tcp), true, PeerDirectTransport::PreferTcp);
        assert_eq!(stats.path(), ("tcp", "tcp_preferred"));
        stats.note_preferred(Some(Carrier::Tcp), true, PeerDirectTransport::TcpOnly);
        assert_eq!(stats.path(), ("tcp", "tcp_only"));

        stats.note_preferred(Some(Carrier::Udp), true, PeerDirectTransport::Auto);
        stats.note_route(PeerRoute::Tcp);
        assert_eq!(stats.snapshot()["last_routed_path"], "tcp");
        assert!(stats.snapshot()["last_direct_tx_path"].is_null());
        stats.note_direct_tx(PeerRoute::Tcp);
        stats.note_relay(100);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot["path"], "udp");
        assert_eq!(snapshot["last_routed_path"], "server");
        assert_eq!(snapshot["last_direct_tx_path"], "tcp");
    }

    fn v4(src: Ipv4Addr, dst: Ipv4Addr, header_len: usize) -> Vec<u8> {
        let mut packet = vec![0; header_len + 8];
        packet[0] = 0x40 | (header_len / 4) as u8;
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet
    }

    #[test]
    fn direct_paths_only_admit_exact_address_pair_and_lengths() {
        let a = Ipv4Addr::new(10, 77, 0, 2);
        let b = Ipv4Addr::new(10, 77, 0, 3);
        let pair = Addresses {
            local: a.into(),
            peer: b.into(),
        };
        let packet = v4(a, b, 20);
        assert!(eligible(&packet, pair, packet.len(), true));
        assert!(eligible(&v4(b, a, 20), pair, 1280, false));
        assert!(!eligible(&packet, pair, 1280, false));
        assert!(!eligible(&packet, pair, packet.len() - 1, true));
        assert!(!eligible(
            &v4(a, Ipv4Addr::new(10, 77, 0, 33), 20),
            pair,
            1280,
            true
        ));
        assert!(!eligible(
            &v4(Ipv4Addr::new(10, 77, 0, 33), a, 20),
            pair,
            1280,
            false
        ));
        let mut extra = packet;
        extra.push(0);
        assert!(!eligible(&extra, pair, 1280, true));
        assert!(!eligible(&v4(a, b, 28), pair, 1280, true));
    }

    #[test]
    fn direct_paths_ipv6_extensions_cannot_redirect_traffic() {
        let a: Ipv6Addr = "fd77::2".parse().unwrap();
        let b: Ipv6Addr = "fd77::3".parse().unwrap();
        let pair = Addresses {
            local: a.into(),
            peer: b.into(),
        };
        let mut packet = vec![0; 64];
        packet[0] = 0x60;
        packet[5] = 24;
        packet[6] = 0;
        packet[8..24].copy_from_slice(&a.octets());
        packet[24..40].copy_from_slice(&b.octets());
        packet[40] = 60;
        packet[48] = 17;
        assert!(eligible(&packet, pair, 1280, true));
        packet[50] = 1;
        packet[51] = 4;
        assert!(eligible(&packet, pair, 1280, true));
        packet[51] = 5;
        assert!(!eligible(&packet, pair, 1280, true));
        packet[50] = 201; // Mobile IPv6 Home Address uses the receiving host's effective source.
        assert!(!eligible(&packet, pair, 1280, true));
        packet[40] = 43;
        assert!(!eligible(&packet, pair, 1280, true));
        packet[6] = 44;
        packet[40] = 60;
        packet[43] = 8;
        assert!(!eligible(&packet, pair, 1280, true));
    }

    #[test]
    fn peer_small_packets_inside_a_failed_band_keep_the_direct_path() {
        let now = Instant::now();
        let mut proof = Proof {
            confirmed: Some(now),
            consecutive: 2,
            receiver_ready: true,
            ..Default::default()
        };
        assert_eq!(Proof::band(850), Proof::band(990));
        let first = proof.sample(&[0; 850], now).unwrap();
        assert!(proof.sample(&[0; 990], now).is_none());
        proof.acknowledge(
            u64::from_be_bytes(first[1..SHORT_PROBE].try_into().unwrap()),
            now,
        );
        let next = now + SAMPLE_PERIOD;
        assert!(proof.sample(&[0; 850], next).is_none());
        assert!(proof.sample(&[0; 990], next).is_some());

        let later = next + SAMPLE_TTL;
        assert!(proof.ready_for(850, later));
        assert!(!proof.ready_for(990, later));
        let small = proof.sample(&[0; 850], later).unwrap();
        proof.acknowledge(
            u64::from_be_bytes(small[1..SHORT_PROBE].try_into().unwrap()),
            later,
        );
        assert!(!proof.ready_for(990, later));
        assert_eq!(proof.size_probe(later).unwrap().len(), 990 + SHORT_PROBE);
        proof.reject_datagram_size(875);
        assert!(proof.ready_for(850, later));
        assert!(!proof.ready_for(875, later));
        assert_eq!(proof.size_probe(later).unwrap().len(), 875 + SHORT_PROBE);
    }

    #[test]
    fn direct_paths_require_a_fresh_matching_response_in_both_directions() {
        let now = Instant::now();
        let mut proof = Proof {
            pending: Some(13),
            ..Default::default()
        };
        proof.answer(13, LEGACY_CAPACITY_PROBE, true, now);
        proof.answer(14, SHORT_PROBE, true, now);
        assert!(!proof.ready(now));
        proof.answer(13, SHORT_PROBE, false, now);
        assert!(!proof.ready(now));
        proof.answer(13, SHORT_PROBE, true, now);
        assert!(!proof.ready(now));
        proof.pending = Some(15);
        proof.answer(15, SHORT_PROBE, false, now);
        assert!(proof.verified(now));
        assert!(!proof.ready(now));
        proof.pending = Some(16);
        proof.answer(16, SHORT_PROBE, true, now);
        assert!(proof.ready(now));
        proof.answer(
            13,
            LEGACY_CAPACITY_PROBE,
            true,
            now + Duration::from_secs(2),
        );
        assert!(!proof.ready(now + PROOF_TTL));
    }

    #[test]
    fn peer_payload_timeout_fails_over_even_with_live_small_probes() {
        let now = Instant::now();
        let mut proof = Proof {
            confirmed: Some(now),
            consecutive: 2,
            receiver_ready: true,
            ..Default::default()
        };
        let short = proof.sample(&[5; 100], now).unwrap();
        let long = proof.sample(&[6; 900], now).unwrap();
        assert_eq!(long.len(), 909);
        let token = u64::from_be_bytes(short[1..SHORT_PROBE].try_into().unwrap());
        proof.acknowledge(token, now + Duration::from_millis(100));
        assert!(proof.ready_for(900, now));
        let later = now + SAMPLE_TTL;
        assert!(proof.verified(later));
        assert!(!proof.ready_for(900, later));
        assert!(proof.ready_for(100, later));
        let check = proof.size_probe(later).unwrap();
        assert_eq!(check.len(), long.len());
        let (_, first) = probe_message(&check).unwrap();
        proof.size_answer(first);
        proof.size_answer(first);
        assert!(!proof.ready_for(900, later));
        let (_, second) = probe_message(&proof.size_probe(later).unwrap()).unwrap();
        proof.size_answer(second);
        assert!(!proof.ready_for(900, later));
        assert!(proof.ready_for(100, later));
        assert!(proof.trial(&[0; 100], later).is_none());
        let trial = proof.trial(&[6; 900], later).unwrap();
        assert!(proof.trial(&[6; 900], later).is_none());
        // A healthy socket with a full TUN queue never emits a payload ACK.
        let reset = later + SAMPLE_TTL;
        proof.confirmed = Some(reset);
        assert!(!proof.ready_for(900, reset));
        assert!(proof.size_probe(reset).is_some());
        assert!(!proof.trial_ready(900, reset));
        for _ in 0..2 {
            let (_, token) = probe_message(&proof.size_probe(reset).unwrap()).unwrap();
            proof.size_answer(token);
        }
        let next = proof.trial(&[6; 900], reset).unwrap();
        proof.acknowledge(
            u64::from_be_bytes(trial[1..SHORT_PROBE].try_into().unwrap()),
            reset,
        );
        assert!(!proof.ready_for(900, reset));
        proof.acknowledge(
            u64::from_be_bytes(next[1..SHORT_PROBE].try_into().unwrap()),
            reset,
        );
        assert!(proof.ready_for(900, reset));
    }

    #[test]
    fn peer_idle_pacing_uses_the_negotiated_window_and_resumes_with_payload() {
        let start = Instant::now();
        let mut proof = Proof {
            confirmed: Some(start),
            consecutive: 2,
            receiver_ready: true,
            last_payload: Some(start),
            ..Default::default()
        };
        let idle = start + Duration::from_secs(6);
        assert!(!proof.idle(idle));
        assert!(!proof.verified(idle));
        proof.paced = true;
        assert!(
            !proof.verified(idle),
            "pacing capability alone does not extend an active deadline"
        );
        proof.confirmed = Some(idle - PROBE_PERIOD);
        assert_eq!(proof.probe_period(idle), IDLE_PROBE_PERIOD);
        let wake = idle + Duration::from_secs(2);
        assert!(proof.verified(wake));
        proof.note_payload(wake);
        assert_eq!(proof.probe_period(wake), PROBE_PERIOD);
        assert!(
            proof.verified(wake),
            "first payload still uses the recent idle proof"
        );
        assert!(
            !proof.verified(wake + PROOF_TTL),
            "resume has a bounded confirmation window"
        );
        proof.pending = Some(1);
        proof.answer(1, SHORT_PROBE, true, wake + PROBE_PERIOD);
        assert!(proof.wake_until.is_none());
        assert!(!proof.verified(wake + PROBE_PERIOD + PROOF_TTL));
    }

    #[test]
    fn direct_paths_control_frames_have_bounded_exact_encodings() {
        for size in [SHORT_PROBE, LEGACY_CAPACITY_PROBE] {
            let mut packet = vec![0; size];
            packet[0] = PING;
            packet[1..9].copy_from_slice(&13u64.to_be_bytes());
            assert_eq!(probe_message(&packet), Some((PING, 13)));
            packet[0] = PONG;
            assert_eq!(probe_message(&packet), Some((PONG, 13)));
            packet[0] = 0xff;
            assert_eq!(probe_message(&packet), None);
            if size > SHORT_PROBE {
                packet[0] = PING;
                packet[size - 1] = 1;
                assert_eq!(probe_message(&packet), None);
            }
        }
        assert_eq!(probe_message(&[]), None);
        assert_eq!(probe_message(&[PING; 10]), None);
    }
}
