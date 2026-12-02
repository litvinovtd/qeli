//! Direct carriers share the primary session's TUN. Only the exact authorized
//! lease pair is eligible, and lack of an authenticated, responsive path leaves
//! the original packet with the ordinary relay writer.
use super::peer_control::{PeerConsent, PeerGrant, SharedPeerConsent};
use super::peer_socket::{PeerSockets, PeerUnderlay};
use super::{peer_wire, TunWriter};
use crate::protocol::control_v2::peer::Addresses;
use crate::protocol::ip::parse_ip_packet;
use crate::transport_core::peer_metrics::PeerMetrics as Counts;
use crate::transport_core::{NetworkFamilyMode, RuntimeCounters};
use crate::util::lock_or_recover;
use anyhow::{ensure, Result};
use portable_atomic::{AtomicBool, Ordering};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const QUEUE: usize = 32;
const PROBE_PERIOD: Duration = Duration::from_secs(1);
const PROOF_TTL: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_TRY_BUDGET: Duration = Duration::from_secs(5);
const BINDING_RECHECK: Duration = Duration::from_secs(15);
const PING: u8 = 1;
const PONG: u8 = 2;
const SHORT_PROBE: usize = 9;
const CAPACITY_PROBE: usize = 1280;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    Udp,
    Tcp,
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
}

impl Counts {
    fn note_preferred(&self, carrier: Option<Carrier>, authorized: bool) {
        let next = carrier.map_or(if authorized { 3 } else { 4 }, |c| 1 + c.index() as u8);
        if self.previous.load(Ordering::Relaxed) != next {
            self.previous.store(next, Ordering::Relaxed);
            self.report();
        }
    }

    fn report(&self) {
        let (path, reason) = self.path();
        log::info!("peer payload path={path} reason={reason} udp_tx_bytes={} udp_rx_bytes={} tcp_tx_bytes={} tcp_rx_bytes={} relay_admitted_bytes={}",
            self.tx[0].load(Ordering::Relaxed), self.rx[0].load(Ordering::Relaxed),
            self.tx[1].load(Ordering::Relaxed), self.rx[1].load(Ordering::Relaxed),
            self.relay.load(Ordering::Relaxed));
    }
}

#[derive(Default)]
struct Proof {
    pending: Option<(u64, usize)>,
    confirmed: Option<Instant>,
    consecutive: u8,
}

impl Proof {
    fn ready(&self, now: Instant) -> bool {
        self.consecutive >= 2
            && self
                .confirmed
                .is_some_and(|last| now.saturating_duration_since(last) < PROOF_TTL)
    }
    fn answer(&mut self, nonce: u64, size: usize, now: Instant) {
        if self.pending == Some((nonce, size)) {
            self.consecutive = if self
                .confirmed
                .is_some_and(|last| now.saturating_duration_since(last) < PROOF_TTL)
            {
                self.consecutive.saturating_add(1)
            } else {
                1
            };
            self.pending = None;
            self.confirmed = Some(now);
        }
    }
}

struct Outlet {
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
    packet: &[u8],
    now: Instant,
) -> (Option<Carrier>, bool) {
    let mut preferred = None;
    for carrier in [Carrier::Udp, Carrier::Tcp] {
        let slot = lock_or_recover(&outlets[carrier.index()], "peer::outlet");
        if let Some(out) = slot.as_ref().filter(|out| out.ready(now)) {
            preferred.get_or_insert(carrier);
            if let Ok(permit) = out.queue.try_reserve() {
                permit.send(packet.to_vec());
                return (preferred, true);
            }
        }
    }
    (preferred, false)
}

struct Sink {
    tun: TunWriter,
    family: NetworkFamilyMode,
    mtu: usize,
    counters: Arc<RuntimeCounters>,
}

struct Pair {
    grant: PeerGrant,
    retired: AtomicBool,
    consent: Arc<Mutex<PeerConsent>>,
    outlets: [Mutex<Option<Arc<Outlet>>>; 2],
    stats: Arc<Counts>,
    sink: Arc<Sink>,
}

impl Pair {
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
fn eligible(packet: &[u8], pair: Addresses, mtu: usize, outbound: bool) -> bool {
    if packet.len() > mtu.min(peer_wire::MAX_BODY) {
        return false;
    }
    let Ok(ip) = parse_ip_packet(packet) else {
        return false;
    };
    if (ip.source, ip.destination)
        != if outbound {
            (pair.local, pair.peer)
        } else {
            (pair.peer, pair.local)
        }
    {
        return false;
    }
    if ip.source.is_ipv4() {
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

struct Controller {
    consent: Arc<Mutex<PeerConsent>>,
    pair: Addresses,
    sink: Arc<Sink>,
    current: Option<Arc<Pair>>,
    stats: Arc<Counts>,
    updates: watch::Sender<Option<Arc<Pair>>>,
    task: Option<JoinHandle<()>>,
}

pub(super) struct DirectPaths(Option<Controller>);

impl DirectPaths {
    pub(super) fn new(
        consent: SharedPeerConsent,
        underlay: Option<PeerUnderlay>,
        tun: TunWriter,
        family: NetworkFamilyMode,
        mtu: usize,
        counters: Arc<RuntimeCounters>,
    ) -> Self {
        let (Some(consent), Some(underlay)) = (consent, underlay) else {
            *lock_or_recover(&counters.peer, "peer diagnostics") = None;
            return Self(None);
        };
        let pair = lock_or_recover(&consent, "peer::consent").addresses();
        let stats = Arc::new(Counts::new(pair.peer));
        *lock_or_recover(&counters.peer, "peer diagnostics") = Some(stats.clone());
        let (updates, rx) = watch::channel(None);
        Self(Some(Controller {
            consent,
            pair,
            sink: Arc::new(Sink {
                tun,
                family,
                mtu,
                counters,
            }),
            current: None,
            stats,
            updates,
            task: Some(tokio::spawn(supervise(underlay, rx))),
        }))
    }

    pub(super) fn refresh(&mut self) {
        let Some(c) = &mut self.0 else {
            return;
        };
        let consent = lock_or_recover(&c.consent, "peer::consent");
        let now = Instant::now();
        if c.current
            .as_ref()
            .is_some_and(|p| p.authorized(&consent, now))
        {
            return;
        }
        let grant = consent.grant(now);
        drop(consent);
        if c.current.is_none() && grant.is_none() {
            return;
        }
        if let Some(old) = &c.current {
            old.retired.store(true, Ordering::Release);
        }
        c.current = grant.map(|grant| {
            Arc::new(Pair {
                grant,
                retired: AtomicBool::new(false),
                consent: c.consent.clone(),
                outlets: Default::default(),
                stats: c.stats.clone(),
                sink: c.sink.clone(),
            })
        });
        c.updates.send_replace(c.current.clone());
    }

    pub(super) fn try_send(&self, packet: &[u8]) -> bool {
        let Some(c) = &self.0 else {
            return false;
        };
        if !eligible(packet, c.pair, c.sink.mtu, true) {
            return false;
        }
        let mut consent = lock_or_recover(&c.consent, "peer::consent");
        let now = Instant::now();
        consent.note_demand(now);
        let authorized = c
            .current
            .as_ref()
            .filter(|pair| pair.authorized(&consent, now));
        let (preferred, admitted) =
            authorized.map_or((None, false), |pair| admit(&pair.outlets, packet, now));
        drop(consent);
        if !admitted {
            c.stats
                .relay
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
        }
        // Saturation can spill individual packets down to TCP or the relay:
        // byte counters reflect that without oscillating the path-transition log.
        c.stats.note_preferred(preferred, authorized.is_some());
        admitted
    }

    /// Sample payload progress in both directions for the session idle timer.
    /// Authentication, path probes and unsuccessful queue operations are excluded.
    pub(super) fn payload_activity(&self) -> u64 {
        let Some(c) = &self.0 else {
            return 0;
        };
        c.stats
            .tx
            .iter()
            .chain(&c.stats.rx)
            .fold(0u64, |sum, bytes| {
                sum.wrapping_add(bytes.load(Ordering::Relaxed))
            })
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut c) = self.0.take() {
            if let Some(old) = c.current.take() {
                old.retired.store(true, Ordering::Release);
            }
            drop(c.updates);
            if let Some(task) = c.task.take() {
                let _ = task.await;
            }
            c.stats.previous.store(5, Ordering::Relaxed);
            c.stats.report();
        }
    }
}

impl Drop for DirectPaths {
    fn drop(&mut self) {
        if let Some(c) = &mut self.0 {
            c.stats.previous.store(5, Ordering::Relaxed);
            if let Some(old) = &c.current {
                old.retired.store(true, Ordering::Release);
            }
            if let Some(task) = c.task.take() {
                task.abort();
            }
        }
    }
}

async fn supervise(underlay: PeerUnderlay, mut updates: watch::Receiver<Option<Arc<Pair>>>) {
    loop {
        let next = updates.borrow_and_update().clone();
        if let Some(pair) = next.filter(|p| p.live()) {
            // Let policy installation finish even if the grant is revoked during
            // a blocking firewall command, then remove it before opening the next one.
            match underlay.open(pair.grant.endpoint).await {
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
        initiator: pair.grant.addresses.local < pair.grant.addresses.peer,
    };
    // Both futures borrow the same socket-policy owner. Cancelling run_pair drops
    // every attempt and authenticated writer before the allowance is removed.
    let lanes = async {
        let (bound_udp, udp_rx) = watch::channel(sockets.udp.clone());
        tokio::join!(
            lane_loop(Carrier::Udp, sockets, pair, &auth, Some(&bound_udp)),
            lane_loop(Carrier::Tcp, sockets, pair, &auth, None),
            observe(&sockets.outbound, udp_rx, pair)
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
    mut udp: watch::Receiver<Option<Arc<tokio::net::UdpSocket>>>,
    pair: &Pair,
) {
    let changed = lock_or_recover(&pair.consent, "peer::observe")
        .observation_changed
        .clone();
    while pair.live() {
        let Some(relay) = connector.observation_relay() else {
            return;
        };
        let socket = udp.borrow_and_update().clone();
        let retry = if let Some(socket) = socket {
            let (token, retry) = lock_or_recover(&pair.consent, "peer::observe")
                .observation_probe(&pair.grant, Instant::now());
            if let Some(token) = token {
                // Linux/Android allow a connected UDP socket to send a datagram
                // to a specific other destination. The observer never replies to it.
                let bytes = crate::protocol::control_v2::peer_observation::encode(&token);
                let _ =
                    tokio::time::timeout(Duration::from_millis(300), socket.send_to(&bytes, relay))
                        .await;
            }
            retry
        } else {
            None
        };
        tokio::select! {
            _ = changed.notified() => {},
            res = udp.changed() => if res.is_err() { return },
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
        let socket = sockets.outbound.connect(remote).await?;
        peer_wire::authenticate_tcp(socket, auth).await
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
    bound_udp: Option<&watch::Sender<Option<Arc<tokio::net::UdpSocket>>>>,
) {
    let mut attempt = 0u32;
    let announced = pair.grant.endpoint;
    let mut udp = sockets.udp.clone();
    let mut listener = sockets.listener.clone();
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
            match sockets.outbound.allow_observed_udp(candidate).await {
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
                    if udp.is_none() {
                        udp = Some(sockets.outbound.udp().await?);
                        if let Some(bound) = bound_udp {
                            bound.send_replace(udp.clone());
                        }
                    }
                    let socket = udp.as_ref().expect("assigned UDP socket");
                    socket.connect(endpoint).await?;
                    peer_wire::authenticate_udp(socket.clone(), auth).await
                }
                .await
            }
            Carrier::Tcp => {
                async {
                    // While another local service owns this port, do not claim TCP
                    // reachability on its behalf. Retry the bind with normal backoff.
                    if listener.is_none() {
                        listener = Some(sockets.outbound.listener().await?);
                    }
                    let listener = listener.as_ref().expect("assigned TCP listener");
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
                let outlet = Arc::new(Outlet {
                    queue,
                    proof: Mutex::default(),
                });
                *lock_or_recover(&pair.outlets[which.index()], "peer::outlet") =
                    Some(outlet.clone());
                let result = pump(which, pair, &outlet, send, recv, rx).await;
                *lock_or_recover(&pair.outlets[which.index()], "peer::outlet") = None;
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

fn probe_message(bytes: &[u8]) -> Option<(u8, u64)> {
    if !matches!(bytes.len(), SHORT_PROBE | CAPACITY_PROBE)
        || !matches!(bytes[0], PING | PONG)
        || !bytes[SHORT_PROBE..].iter().all(|&b| b == 0)
    {
        return None;
    }
    Some((bytes[0], u64::from_be_bytes(bytes[1..9].try_into().ok()?)))
}

async fn pump(
    which: Carrier,
    pair: &Pair,
    out: &Outlet,
    mut send: peer_wire::Sender,
    mut recv: peer_wire::Receiver,
    mut data: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let (respond, mut responses) = mpsc::channel::<Vec<u8>>(4);
    let read = async {
        loop {
            let mut bytes = recv.recv().await?;
            let mut consent = lock_or_recover(&pair.consent, "peer::consent");
            let now = Instant::now();
            ensure!(pair.authorized(&consent, now), "grant retired");
            if let Some((kind, nonce)) = probe_message(&bytes) {
                if kind == PING {
                    bytes[0] = PONG;
                    let _ = respond.try_send(bytes);
                } else {
                    lock_or_recover(&out.proof, "peer::proof").answer(nonce, bytes.len(), now);
                }
            } else if out.ready(now) && eligible(&bytes, pair.grant.addresses, pair.sink.mtu, false)
            {
                consent.note_demand(now);
                if super::deliver_peer_packet(
                    &pair.sink.tun,
                    &pair.sink.counters,
                    pair.sink.family,
                    pair.sink.mtu,
                    &bytes,
                ) {
                    pair.stats.rx[which.index()].fetch_add(bytes.len() as u64, Ordering::Relaxed);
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
        let mut proofs_sent = 0u32;
        loop {
            let (body, is_data) = tokio::select! {
                _ = tick.tick() => {
                    let now = Instant::now();
                    let mut proof = lock_or_recover(&out.proof,"peer::proof");
                    ensure!(now.saturating_duration_since(proof.confirmed.unwrap_or(start)) < PROOF_TTL,"peer path probe timed out");
                    let (nonce,size) = *proof.pending.get_or_insert_with(|| {
                        let size = if proofs_sent.is_multiple_of(10) { CAPACITY_PROBE } else { SHORT_PROBE };
                        proofs_sent = proofs_sent.wrapping_add(1);
                        (rand::random(),size)
                    });
                    let mut bytes = vec![0;size];
                    bytes[0]=PING;
                    bytes[1..9].copy_from_slice(&nonce.to_be_bytes());
                    (bytes,false)
                }
                Some(response) = responses.recv() => (response,false),
                Some(bytes) = data.recv() => (bytes,true),
            };
            ensure!(pair.live(), "grant retired");
            if is_data && !out.ready(Instant::now()) {
                continue;
            }
            tokio::time::timeout(WRITE_TIMEOUT, send.send(&body)).await??;
            if is_data {
                pair.stats.tx[which.index()].fetch_add(body.len() as u64, Ordering::Relaxed);
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! { result = read => result, result = write => result }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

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
                queue,
                proof: Mutex::new(Proof {
                    pending: None,
                    confirmed: Some(now),
                    consecutive: 2,
                }),
            });
            (Mutex::new(Some(out)), rx)
        };
        let (udp, mut udp_rx) = lane();
        let (tcp, mut tcp_rx) = lane();
        let slots = [udp, tcp];
        assert_eq!(admit(&slots, b"udp", now), (Some(Carrier::Udp), true));
        assert_eq!(admit(&slots, b"tcp", now), (Some(Carrier::Udp), true));
        assert_eq!(admit(&slots, b"relay", now), (Some(Carrier::Udp), false));
        assert_eq!(udp_rx.try_recv().unwrap(), b"udp");
        assert_eq!(tcp_rx.try_recv().unwrap(), b"tcp");
        drop(udp_rx);
        assert_eq!(admit(&slots, b"tcp", now), (Some(Carrier::Tcp), true));
        assert_eq!(admit(&slots, b"relay", now + PROOF_TTL), (None, false));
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
    fn direct_paths_require_a_fresh_matching_response_in_both_directions() {
        let now = Instant::now();
        let mut proof = Proof {
            pending: Some((13, CAPACITY_PROBE)),
            confirmed: None,
            consecutive: 0,
        };
        proof.answer(13, SHORT_PROBE, now);
        proof.answer(14, CAPACITY_PROBE, now);
        assert!(!proof.ready(now));
        proof.answer(13, CAPACITY_PROBE, now);
        assert!(!proof.ready(now));
        proof.answer(13, CAPACITY_PROBE, now);
        assert!(!proof.ready(now));
        proof.pending = Some((15, SHORT_PROBE));
        proof.answer(15, SHORT_PROBE, now);
        assert!(proof.ready(now));
        proof.answer(13, CAPACITY_PROBE, now + Duration::from_secs(2));
        assert!(!proof.ready(now + PROOF_TTL));
    }

    #[test]
    fn direct_paths_control_frames_have_bounded_exact_encodings() {
        for size in [SHORT_PROBE, CAPACITY_PROBE] {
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
