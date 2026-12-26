//! Negotiated packet-to-record multiplexing shared by every data carrier.
//!
//! The legacy data plane maps one inner packet to one AEAD record. `Recordizer`
//! breaks that invariant before `PacketCodec` encryption: several packets may
//! share one record and one packet may span several records. The mux marker and
//! headers are therefore encrypted and add no visible wire signature.

use portable_atomic::{AtomicU64, Ordering};
use rand::RngExt;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAGIC: &[u8; 4] = b"QRM1";
const FRAME_HEADER_LEN: usize = 10;
pub(crate) const WHOLE_HEADER_LEN: usize = MAGIC.len() + FRAME_HEADER_LEN;
const MIN_RECORD_PAYLOAD: usize = WHOLE_HEADER_LEN + 1;

/// A full queue or a burst of large uplink packets can outlive one send.
/// Only a fresh burst renews the hint. No timer holds up transmission.
#[cfg(any(feature = "client", feature = "server", test))]
#[derive(Default)]
pub(crate) struct UdpWriterPressure {
    last_full: Option<Instant>,
}

#[cfg(any(feature = "client", feature = "server", test))]
impl UdpWriterPressure {
    pub(crate) const HOLD: Duration = Duration::from_millis(2);

    fn active(&self, now: Instant) -> bool {
        self.last_full
            .is_some_and(|last| now.duration_since(last) < Self::HOLD)
    }

    pub(crate) fn observe(&mut self, ready: usize, now: Instant) -> bool {
        if ready >= crate::transport_core::udp_batch::MAX_BATCH {
            self.last_full = Some(now);
            return true;
        }
        self.active(now)
    }
}

/// All TUN backends can deliver a busy stream as several short batches.
/// Count only accepted, fragmentable packets on the current server path.
#[cfg(any(feature = "client", test))]
#[derive(Default)]
pub(crate) struct UdpUplinkPressure {
    pressure: UdpWriterPressure,
    window_start: Option<Instant>,
    large_packets: usize,
}

#[cfg(any(feature = "client", test))]
impl UdpUplinkPressure {
    const WINDOW: Duration = Duration::from_millis(1);

    pub(crate) fn batch<'a>(
        &'a mut self,
        mux: &'a mut Recordizer,
        ready: &'a mut Vec<Vec<u8>>,
        now: Option<Instant>,
    ) -> UdpUplinkBatch<'a> {
        let backlogged = now.is_some_and(|t| self.pressure.active(t));
        let capacity = mux.config.whole_packet_capacity();
        UdpUplinkBatch {
            uplink: self,
            mux,
            ready,
            now,
            backlogged,
            capacity,
            large: 0,
        }
    }

    fn observe_batch(&mut self, large: usize, now: Instant) {
        if large == 0 {
            return;
        }
        if self
            .window_start
            .is_none_or(|start| now.duration_since(start) >= Self::WINDOW)
        {
            self.window_start = Some(now);
            self.large_packets = 0;
        }
        self.large_packets += large;
        if self.large_packets >= crate::transport_core::udp_batch::MAX_BATCH {
            self.pressure.observe(self.large_packets, now);
            self.window_start = None;
            self.large_packets = 0;
        }
    }
}

/// Snapshot the hint before draining the TUN. The current batch can only
/// change the next one. Timed and explicitly configured modes pass None.
#[cfg(any(feature = "client", test))]
pub(crate) struct UdpUplinkBatch<'a> {
    uplink: &'a mut UdpUplinkPressure,
    mux: &'a mut Recordizer,
    ready: &'a mut Vec<Vec<u8>>,
    now: Option<Instant>,
    backlogged: bool,
    capacity: usize,
    large: usize,
}

#[cfg(any(feature = "client", test))]
impl UdpUplinkBatch<'_> {
    pub(crate) fn push(&mut self, packet: &[u8]) -> Result<(), RecordizerError> {
        self.mux.push_into_with_backlog(
            packet,
            self.now.unwrap_or_else(Instant::now),
            self.ready,
            self.backlogged,
        )?;
        self.large += usize::from(packet.len() > self.capacity);
        Ok(())
    }

    pub(crate) fn finish(self) {
        if let Some(now) = self.now {
            self.uplink.observe_batch(self.large, now);
        }
        if let Some(payload) = self.mux.finish_ready_batch() {
            self.ready.push(payload);
        }
    }
}

/// Upper bound for input-packet tickets retained by an ordered TCP writer:
/// one current envelope plus the input currently being pushed into it.
#[cfg(any(feature = "client", test))]
pub(crate) fn pending_packet_capacity(config: &RuntimeConfig) -> usize {
    config
        .max_packets
        .min(config.max_payload_bytes.saturating_sub(MAGIC.len()) / (FRAME_HEADER_LEN + 1))
        .saturating_add(1)
}

/// Original payload bytes represented by a locally encoded envelope. Used only
/// for diagnostic completion accounting, never to accept or transform peer data.
#[cfg(any(feature = "client", test))]
pub(crate) fn encoded_payload_len(record: &[u8]) -> Option<usize> {
    if !record.starts_with(MAGIC) {
        return None;
    }
    let mut cursor = MAGIC.len();
    let mut bytes = 0usize;
    while cursor < record.len() {
        let header = record.get(cursor..cursor.checked_add(FRAME_HEADER_LEN)?)?;
        let total = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let offset = usize::from(u16::from_be_bytes([header[6], header[7]]));
        let len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        if len == 0 || offset.checked_add(len)? > total {
            return None;
        }
        cursor = cursor.checked_add(FRAME_HEADER_LEN)?.checked_add(len)?;
        if cursor > record.len() {
            return None;
        }
        bytes = bytes.checked_add(len)?;
    }
    Some(bytes)
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub opportunistic: bool,
    pub delay_min: Duration,
    pub delay_max: Duration,
    pub max_packets: usize,
    /// Maximum plaintext passed to PacketCodec, including mux headers.
    pub max_payload_bytes: usize,
    pub small_min_ratio: f64,
    pub small_max_ratio: f64,
    pub full_probability: f64,
    pub fragment_enabled: bool,
    pub reassembly_timeout: Duration,
    pub max_inflight_packets: usize,
    pub max_reassembly_bytes: usize,
    pub max_fragments_per_packet: usize,
    pub max_packet_bytes: usize,
}

impl RuntimeConfig {
    pub fn from_config(
        config: &crate::config::RecordizerConfig,
        carrier_payload_budget: usize,
        max_packet_bytes: usize,
    ) -> Result<Self, RecordizerError> {
        let configured_max = usize::from(config.record.max_payload_bytes);
        let max_payload_bytes = if configured_max == 0 {
            carrier_payload_budget
        } else {
            configured_max.min(carrier_payload_budget)
        }
        .min(config.batch.max_queue_bytes as usize);
        if max_payload_bytes < MIN_RECORD_PAYLOAD {
            return Err(RecordizerError::InvalidConfig(
                "record payload budget is too small",
            ));
        }
        Ok(Self {
            opportunistic: config.batch.mode == "opportunistic",
            delay_min: Duration::from_millis(config.batch.delay_min_ms),
            delay_max: Duration::from_millis(config.batch.delay_max_ms),
            max_packets: usize::from(config.batch.max_packets),
            max_payload_bytes,
            small_min_ratio: config.record.small_min_ratio,
            small_max_ratio: config.record.small_max_ratio,
            full_probability: config.record.full_probability,
            fragment_enabled: config.fragment.enabled,
            reassembly_timeout: Duration::from_millis(config.fragment.reassembly_timeout_ms),
            max_inflight_packets: usize::from(config.fragment.max_inflight_packets),
            max_reassembly_bytes: config.fragment.max_reassembly_bytes as usize,
            max_fragments_per_packet: usize::from(config.fragment.max_fragments_per_packet),
            max_packet_bytes,
        })
    }

    fn whole_packet_capacity(&self) -> usize {
        self.max_payload_bytes
            .saturating_sub(MAGIC.len() + FRAME_HEADER_LEN)
    }

    /// Largest whole inner packet that fits one UDP record, without using DATA_FRAG.
    #[cfg(any(feature = "client", test))]
    pub(crate) fn udp_whole_packet_capacity(
        config: &crate::config::RecordizerConfig,
        datagram_payload_budget: usize,
    ) -> Result<usize, RecordizerError> {
        Ok(Self::from_config(
            config,
            datagram_payload_budget,
            crate::protocol::packet::MAX_TUNNEL_MTU,
        )?
        .whole_packet_capacity())
    }

    fn payload_for_tunnel_mtu(&self, mtu: usize) -> usize {
        let fragments = if self.fragment_enabled {
            self.max_fragments_per_packet.max(1)
        } else {
            1
        };
        MAGIC.len() + FRAME_HEADER_LEN + mtu.div_ceil(fragments)
    }

    pub(crate) fn validate_tunnel_mtu(&self, mtu: usize) -> anyhow::Result<()> {
        if self.fragment_enabled && self.max_fragments_per_packet > 1 {
            anyhow::ensure!(
                mtu <= self.max_reassembly_bytes,
                "tunnel MTU {mtu} exceeds recordizer fragment.max_reassembly_bytes ({})",
                self.max_reassembly_bytes
            );
        }
        let required = self.payload_for_tunnel_mtu(mtu);
        anyhow::ensure!(
            mtu <= self.max_packet_bytes && required <= self.max_payload_bytes,
            "tunnel MTU {mtu} requires a {required}-byte recordizer payload at the configured fragment limit, but the available payload is {} bytes",
            self.max_payload_bytes
        );
        Ok(())
    }

    pub(crate) fn for_udp_sender(
        config: &crate::config::RecordizerConfig,
        datagram_payload_budget: usize,
        mtu: usize,
        data_frag_enabled: bool,
    ) -> anyhow::Result<Self> {
        let packet_limit = crate::protocol::packet::MAX_TUNNEL_MTU;
        let mut runtime = Self::from_config(config, packet_limit, packet_limit)?;
        // DATA_FRAG can split the encrypted record below the mux. Keep the mux
        // large enough for the interface MTU even after an outer PMTU reduction.
        let ceiling = if data_frag_enabled {
            datagram_payload_budget.max(runtime.payload_for_tunnel_mtu(mtu))
        } else {
            datagram_payload_budget
        };
        runtime.max_payload_bytes = runtime.max_payload_bytes.min(ceiling);
        runtime.validate_tunnel_mtu(mtu)?;
        Ok(runtime)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordizerError {
    #[error("invalid recordizer configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("inner packet is empty or exceeds the configured limit")]
    PacketSize,
    #[error("recordizer envelope is truncated")]
    Truncated,
    #[error("recordizer envelope has an unsupported marker")]
    Unsupported,
    #[error("recordizer fragment metadata is invalid")]
    InvalidMetadata,
    #[error("recordizer fragment conflicts with buffered state")]
    Conflict,
    #[error("recordizer reassembly resource limit reached")]
    ResourceLimit,
}

/// Stateful sender. Input is copied immediately into the pending mux envelope,
/// so a caller can return its pooled TUN storage before the batching delay.
pub struct Recordizer {
    datagram_carrier: bool,
    config: RuntimeConfig,
    current: Vec<u8>,
    spare_records: Vec<Vec<u8>>,
    current_target: usize,
    current_packets: usize,
    deadline: Option<Instant>,
    next_packet_id: u32,
}

impl Recordizer {
    pub fn new(config: RuntimeConfig) -> Self {
        Self {
            datagram_carrier: false,
            current: Vec::with_capacity(config.max_payload_bytes),
            spare_records: Vec::new(),
            current_target: 0,
            current_packets: 0,
            deadline: None,
            next_packet_id: rand::random(),
            config,
        }
    }

    pub(crate) fn new_udp(config: RuntimeConfig) -> Self {
        Self {
            datagram_carrier: true,
            ..Self::new(config)
        }
    }

    /// Raise the carrier payload ceiling after authenticated path-MTU discovery.
    ///
    /// A pending record keeps its original random target so changing the path
    /// budget cannot split, discard, or suddenly enlarge queued traffic. The
    /// next record is sampled from the new ceiling. To lower the budget, use
    /// `lower_runtime` and send its pending envelope through DATA_FRAG first.
    pub fn raise_runtime(&mut self, config: RuntimeConfig) -> Result<(), RecordizerError> {
        if config.max_payload_bytes < self.config.max_payload_bytes {
            return Err(RecordizerError::InvalidConfig(
                "recordizer runtime payload budget cannot shrink",
            ));
        }
        self.current
            .reserve(config.max_payload_bytes.saturating_sub(self.current.len()));
        self.config = config;
        Ok(())
    }

    /// Finish the old envelope before lowering future record targets. The
    /// caller sends this complete payload through DATA_FRAG at the new budget;
    /// queued inner packets and packet identifiers are preserved.
    pub fn lower_runtime(
        &mut self,
        config: RuntimeConfig,
    ) -> Result<Option<Vec<u8>>, RecordizerError> {
        if config.max_payload_bytes > self.config.max_payload_bytes {
            return Err(RecordizerError::InvalidConfig(
                "lower_runtime cannot raise the payload budget",
            ));
        }
        let pending = self.flush();
        self.config = config;
        Ok(pending)
    }

    pub fn is_pending(&self) -> bool {
        !self.current.is_empty()
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Finish a bounded producer batch without waiting for future input.
    /// The authenticated envelope/fragment format is identical in both modes.
    pub fn finish_ready_batch(&mut self) -> Option<Vec<u8>> {
        if self.config.opportunistic {
            self.flush()
        } else {
            None
        }
    }

    pub fn push(&mut self, packet: &[u8], now: Instant) -> Result<Vec<Vec<u8>>, RecordizerError> {
        let mut ready = Vec::new();
        self.push_into(packet, now, &mut ready)?;
        Ok(ready)
    }

    pub(crate) fn push_into(
        &mut self,
        packet: &[u8],
        now: Instant,
        ready: &mut Vec<Vec<u8>>,
    ) -> Result<(), RecordizerError> {
        self.push_into_with_backlog(packet, now, ready, false)
    }

    /// The backlog hint applies to this push only. It never resizes an
    /// existing record or changes the target for a whole UDP packet.
    pub(crate) fn push_into_with_backlog(
        &mut self,
        packet: &[u8],
        now: Instant,
        ready: &mut Vec<Vec<u8>>,
        backlogged: bool,
    ) -> Result<(), RecordizerError> {
        let preceding_records = ready.len();
        let result = self.append_packet(packet, now, ready, backlogged);
        if result.is_err() {
            ready.truncate(preceding_records);
        }
        result
    }

    fn append_packet(
        &mut self,
        packet: &[u8],
        now: Instant,
        ready: &mut Vec<Vec<u8>>,
        backlogged: bool,
    ) -> Result<(), RecordizerError> {
        if packet.is_empty()
            || packet.len() > self.config.max_packet_bytes
            || packet.len() > u16::MAX as usize
        {
            return Err(RecordizerError::PacketSize);
        }
        let packet_id = self.next_packet_id;
        let full_fragment_capacity = self.config.whole_packet_capacity();
        let minimum_fragments = packet.len().div_ceil(full_fragment_capacity.max(1));
        if self.config.fragment_enabled && minimum_fragments > self.config.max_fragments_per_packet
        {
            return Err(RecordizerError::PacketSize);
        }
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        let total_len = packet.len() as u16;
        let mut offset = 0usize;
        let mut fragment_count = 0usize;
        // Filling unused space with the head of the next packet increases the
        // number of records each packet depends on. On a lossy datagram carrier
        // this also fills reassembly slots with tails that will never arrive.
        let keep_whole = self.datagram_carrier
            && self.config.opportunistic
            && packet.len() <= full_fragment_capacity;
        while offset < packet.len() {
            if !self.config.fragment_enabled || keep_whole {
                let required = MAGIC.len() + FRAME_HEADER_LEN + packet.len();
                if required > self.config.max_payload_bytes {
                    return Err(RecordizerError::PacketSize);
                }
                self.ensure_record(now, false);
                let does_not_fit =
                    self.current.len() + FRAME_HEADER_LEN + packet.len() > self.current_target;
                if self.current_packets == 0 && does_not_fit {
                    // The random small target is optional morphology. Never emit a
                    // marker-only record merely because a whole packet needs the full cap.
                    self.current_target = self.config.max_payload_bytes;
                } else if does_not_fit || self.current_packets >= self.config.max_packets {
                    if let Some(record) = self.flush() {
                        ready.push(record);
                    }
                    self.ensure_record(now, false);
                    self.current_target = self.config.max_payload_bytes;
                }
                self.current.extend_from_slice(&packet_id.to_be_bytes());
                self.current.extend_from_slice(&total_len.to_be_bytes());
                self.current.extend_from_slice(&0u16.to_be_bytes());
                self.current.extend_from_slice(&total_len.to_be_bytes());
                self.current.extend_from_slice(packet);
                self.current_packets += 1;
                break;
            }
            let fragments_left = self
                .config
                .max_fragments_per_packet
                .saturating_sub(fragment_count);
            let remaining = packet.len() - offset;
            let minimum_remaining_fragments = remaining.div_ceil(full_fragment_capacity.max(1));
            if fragments_left == 0 || minimum_remaining_fragments > fragments_left {
                return Err(RecordizerError::PacketSize);
            }
            if minimum_remaining_fragments == fragments_left && !self.current.is_empty() {
                // Random small targets are morphology, not permission to violate the
                // authenticated receiver's fragment cap. Once no slack remains, flush
                // unrelated queued frames and use full safe records for this packet.
                if let Some(record) = self.flush() {
                    ready.push(record);
                }
            }
            // Fitting UDP packets took the whole-packet path above. For fragments
            // prefer equal-sized datagrams that can be sent together with UDP GSO.
            self.ensure_record(
                now,
                backlogged && self.datagram_carrier && self.config.opportunistic,
            );
            if minimum_remaining_fragments == fragments_left {
                self.current_target = self.config.max_payload_bytes;
            }
            if self.current_packets >= self.config.max_packets
                || self.current_target.saturating_sub(self.current.len()) <= FRAME_HEADER_LEN
            {
                if let Some(record) = self.flush() {
                    ready.push(record);
                }
                continue;
            }
            let available = self.current_target - self.current.len() - FRAME_HEADER_LEN;
            let take = available.min(packet.len() - offset).min(u16::MAX as usize);
            if take == 0 {
                if let Some(record) = self.flush() {
                    ready.push(record);
                }
                continue;
            }
            self.current.extend_from_slice(&packet_id.to_be_bytes());
            self.current.extend_from_slice(&total_len.to_be_bytes());
            self.current
                .extend_from_slice(&(offset as u16).to_be_bytes());
            self.current.extend_from_slice(&(take as u16).to_be_bytes());
            self.current
                .extend_from_slice(&packet[offset..offset + take]);
            self.current_packets += 1;
            fragment_count += 1;
            offset += take;
            if self.current.len() >= self.current_target
                || self.current_packets >= self.config.max_packets
            {
                if let Some(record) = self.flush() {
                    ready.push(record);
                }
            }
        }
        if !self.config.opportunistic && self.config.delay_max.is_zero() {
            if let Some(record) = self.flush() {
                ready.push(record);
            }
        }
        Ok(())
    }

    pub fn flush_due(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.deadline.filter(|deadline| now >= *deadline)?;
        self.flush()
    }

    /// Return a consumed record to the sender's bounded batch of spare buffers.
    #[cfg(any(feature = "client", feature = "server", test))]
    pub(crate) fn recycle_record(&mut self, mut record: Vec<u8>, limit: usize) {
        if self.spare_records.len() < limit {
            record.clear();
            self.spare_records.push(record);
        }
    }

    pub fn flush(&mut self) -> Option<Vec<u8>> {
        if self.current.is_empty() {
            return None;
        }
        self.deadline = None;
        self.current_target = 0;
        self.current_packets = 0;
        let mut next = self.spare_records.pop().unwrap_or_default();
        next.reserve(self.config.max_payload_bytes);
        Some(std::mem::replace(&mut self.current, next))
    }

    fn ensure_record(&mut self, now: Instant, full: bool) {
        if !self.current.is_empty() {
            return;
        }
        self.current.extend_from_slice(MAGIC);
        self.current_target = if full {
            self.config.max_payload_bytes
        } else {
            choose_target(&self.config)
        };
        self.deadline = if self.config.opportunistic {
            None
        } else {
            Some(now + random_duration(self.config.delay_min, self.config.delay_max))
        };
    }
}

fn choose_target(config: &RuntimeConfig) -> usize {
    let mut rng = rand::rng();
    if rng.random_bool(config.full_probability) {
        return config.max_payload_bytes;
    }
    let raw_min = ((config.max_payload_bytes as f64) * config.small_min_ratio).round() as usize;
    let raw_max = ((config.max_payload_bytes as f64) * config.small_max_ratio).round() as usize;
    let min = raw_min
        .max(MIN_RECORD_PAYLOAD)
        .min(config.max_payload_bytes);
    let max = raw_max.max(min).min(config.max_payload_bytes);
    rng.random_range(min..=max)
}

fn random_duration(min: Duration, max: Duration) -> Duration {
    if max <= min {
        return min;
    }
    let lo = u64::try_from(min.as_millis()).unwrap_or(u64::MAX);
    let hi = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(rand::rng().random_range(lo..=hi))
}

#[derive(Debug)]
struct Chunk {
    offset: usize,
    len: usize,
}

#[derive(Debug)]
struct PendingPacket {
    created_at: Instant,
    total_len: usize,
    bytes: Vec<u8>,
    chunks: Vec<Chunk>,
    received_bytes: usize,
}

/// UDP packet reassembly losses and rejected envelopes have different units, so
/// report them separately. The counters are shared by all sessions of a profile.
#[derive(Debug, Default)]
pub(crate) struct ReassemblyCounters {
    expired_packets: AtomicU64,
    evicted_packets: AtomicU64,
    resource_rejected_packets: AtomicU64,
    ignored_fragments: AtomicU64,
    rejected_envelopes: AtomicU64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ReassemblySnapshot {
    pub expired_packets: u64,
    pub evicted_packets: u64,
    pub resource_rejected_packets: u64,
    pub ignored_fragments: u64,
    pub rejected_envelopes: u64,
}

impl ReassemblyCounters {
    pub(crate) fn snapshot(&self) -> ReassemblySnapshot {
        ReassemblySnapshot {
            expired_packets: self.expired_packets.load(Ordering::Relaxed),
            evicted_packets: self.evicted_packets.load(Ordering::Relaxed),
            resource_rejected_packets: self.resource_rejected_packets.load(Ordering::Relaxed),
            ignored_fragments: self.ignored_fragments.load(Ordering::Relaxed),
            rejected_envelopes: self.rejected_envelopes.load(Ordering::Relaxed),
        }
    }
}

/// Bound the history independently of the payload allocation. Late fragments
/// of recently discarded packets must not evict packets that can still finish.
struct UdpReassembly {
    counters: Arc<ReassemblyCounters>,
    discarded: VecDeque<(u32, Instant)>,
    // Empty until the first eviction or after the table drains. While active
    // this is an exact index, with no stale entries for completed packets.
    by_age: BTreeSet<(Instant, u32)>,
    discarded_ids: HashSet<u32>,
}

impl UdpReassembly {
    fn forget_oldest(&mut self) {
        if let Some((id, _)) = self.discarded.pop_front() {
            self.discarded_ids.remove(&id);
        }
    }

    fn remember(&mut self, id: u32, now: Instant, capacity: usize) {
        if capacity == 0 || !self.discarded_ids.insert(id) {
            return;
        }
        while self.discarded.len() >= capacity {
            self.forget_oldest();
        }
        self.discarded.push_back((id, now));
    }

    fn expire(&mut self, now: Instant, timeout: Duration) {
        while self
            .discarded
            .front()
            .is_some_and(|(_, since)| now.saturating_duration_since(*since) > timeout)
        {
            self.forget_oldest();
        }
    }
}

/// Receiver state. One instance belongs to one ordered TCP stream or one UDP
/// session. All limits are authenticated-peer resource bounds.
pub struct Reassembler {
    config: RuntimeConfig,
    udp: Option<UdpReassembly>,
    pending: HashMap<u32, PendingPacket>,
    oldest_pending_since: Option<Instant>,
    buffered_bytes: usize,
}

impl Reassembler {
    pub fn new(config: RuntimeConfig) -> Self {
        Self {
            config,
            udp: None,
            pending: HashMap::new(),
            oldest_pending_since: None,
            buffered_bytes: 0,
        }
    }

    #[cfg(any(feature = "client", feature = "server", test))]
    pub(crate) fn new_udp(config: RuntimeConfig, counters: Arc<ReassemblyCounters>) -> Self {
        Self {
            udp: Some(UdpReassembly {
                counters,
                discarded: VecDeque::new(),
                by_age: BTreeSet::new(),
                discarded_ids: HashSet::new(),
            }),
            ..Self::new(config)
        }
    }

    /// Reuse an authenticated record allocation for the common one-whole-packet envelope.
    /// False leaves the record and reassembly state untouched: the general decoder must
    /// still validate multiple frames, fragments and malformed records atomically.
    /// The caller must handle management payloads before handing a successful result to TUN.
    pub fn decode_single_whole_in_place(
        &mut self,
        record: &mut Vec<u8>,
    ) -> Result<bool, RecordizerError> {
        // Large TCP batches cannot contain just one whole packet. Avoid a
        // second clock read and header parse before the general decoder.
        if record.len()
            > self
                .config
                .max_packet_bytes
                .saturating_add(WHOLE_HEADER_LEN)
        {
            return Ok(false);
        }
        self.decode_single_whole_in_place_at(record, Instant::now())
    }

    fn decode_single_whole_in_place_at(
        &mut self,
        record: &mut Vec<u8>,
        now: Instant,
    ) -> Result<bool, RecordizerError> {
        if !self.accept_single_whole_at(record, now)? {
            return Ok(false);
        }
        record.copy_within(WHOLE_HEADER_LEN.., 0);
        record.truncate(record.len() - WHOLE_HEADER_LEN);
        Ok(true)
    }

    /// On success the validated packet is the suffix at WHOLE_HEADER_LEN.
    /// A miss has no side effects, so the full decoder can still run.
    fn accept_single_whole_at(
        &mut self,
        record: &[u8],
        now: Instant,
    ) -> Result<bool, RecordizerError> {
        let start = WHOLE_HEADER_LEN;
        if record.len() < start || !record.starts_with(MAGIC) {
            return Ok(false);
        }
        let h = &record[MAGIC.len()..start];
        let id = u32::from_be_bytes(h[..4].try_into().unwrap());
        let total = usize::from(u16::from_be_bytes(h[4..6].try_into().unwrap()));
        let offset = u16::from_be_bytes(h[6..8].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes(h[8..10].try_into().unwrap()));
        if offset != 0
            || total == 0
            || total > self.config.max_packet_bytes
            || len != total
            || record.len() != start + len
        {
            return Ok(false);
        }
        self.expire(now);
        if self.pending.contains_key(&id) {
            self.remove(id);
            if let Some(udp) = &self.udp {
                udp.counters
                    .rejected_envelopes
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(RecordizerError::Conflict);
        }
        Ok(true)
    }

    /// The server can transfer the record loan itself for a single packet.
    /// Only the full decoder calls the visitor for batches and fragments.
    #[cfg(feature = "server")]
    pub(crate) fn decode_for_tun(
        &mut self,
        record: &[u8],
        completed: impl FnMut(&[u8]),
    ) -> Result<bool, RecordizerError> {
        let now = Instant::now();
        if self.accept_single_whole_at(record, now)? {
            return Ok(true);
        }
        self.decode_with_at(record, now, completed)?;
        Ok(false)
    }
    pub fn decode(&mut self, record: &[u8]) -> Result<Vec<Vec<u8>>, RecordizerError> {
        let mut completed = Vec::new();
        self.decode_owned_with(record, |packet| {
            completed.push(packet.into_owned());
        })?;
        Ok(completed)
    }

    /// Decode one mux envelope and synchronously visit every completed inner packet.
    ///
    /// Whole packets borrow the authenticated record directly, avoiding the old allocation per
    /// UDP datagram. Fragmented packets are assembled in one pre-sized buffer and borrowed from
    /// that allocation for the duration of the callback. The compatibility [`Self::decode`]
    /// wrapper remains for callers that need owned packets. No callback runs unless the
    /// complete envelope succeeds, so rejected records cannot apply management effects.
    /// Reassembly state is incremental: accepted fragments may remain after a later error;
    /// conflicting state is removed and completed packets in a rejected envelope are dropped.
    pub fn decode_with(
        &mut self,
        record: &[u8],
        completed: impl FnMut(&[u8]),
    ) -> Result<(), RecordizerError> {
        self.decode_with_at(record, Instant::now(), completed)
    }

    fn decode_with_at(
        &mut self,
        record: &[u8],
        now: Instant,
        mut completed: impl FnMut(&[u8]),
    ) -> Result<(), RecordizerError> {
        self.decode_owned_with_at(record, now, |packet| completed(&packet))
    }

    /// Whole packets borrow the input. Forward a completed reassembly allocation
    /// directly to an owning consumer, still only after the entire record validates.
    pub(crate) fn decode_owned_with<'a>(
        &mut self,
        record: &'a [u8],
        completed: impl FnMut(std::borrow::Cow<'a, [u8]>),
    ) -> Result<(), RecordizerError> {
        self.decode_owned_with_at(record, Instant::now(), completed)
    }

    fn decode_owned_with_at<'a>(
        &mut self,
        record: &'a [u8],
        now: Instant,
        completed: impl FnMut(std::borrow::Cow<'a, [u8]>),
    ) -> Result<(), RecordizerError> {
        let result = self.decode_record(record, now, completed);
        if result.is_err() {
            if let Some(udp) = &self.udp {
                udp.counters
                    .rejected_envelopes
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    fn decode_record<'a>(
        &mut self,
        record: &'a [u8],
        now: Instant,
        mut completed: impl FnMut(std::borrow::Cow<'a, [u8]>),
    ) -> Result<(), RecordizerError> {
        self.expire(now);
        if record.len() < MAGIC.len() {
            return Err(RecordizerError::Truncated);
        }
        if &record[..MAGIC.len()] != MAGIC {
            return Err(RecordizerError::Unsupported);
        }
        // Keep the common single-packet case allocation-free. Whole packets still borrow
        // record; completed fragments transfer their existing allocation without copying.
        let mut first_packet: Option<std::borrow::Cow<'a, [u8]>> = None;
        let mut extra_packets = Vec::new();
        let mut defer = |packet| {
            if first_packet.is_none() {
                first_packet = Some(packet);
            } else {
                extra_packets.push(packet);
            }
        };
        let mut cursor = MAGIC.len();
        while cursor < record.len() {
            if record.len() - cursor < FRAME_HEADER_LEN {
                return Err(RecordizerError::Truncated);
            }
            let packet_id = u32::from_be_bytes(record[cursor..cursor + 4].try_into().unwrap());
            let total_len = usize::from(u16::from_be_bytes(
                record[cursor + 4..cursor + 6].try_into().unwrap(),
            ));
            let offset = usize::from(u16::from_be_bytes(
                record[cursor + 6..cursor + 8].try_into().unwrap(),
            ));
            let payload_len = usize::from(u16::from_be_bytes(
                record[cursor + 8..cursor + 10].try_into().unwrap(),
            ));
            cursor += FRAME_HEADER_LEN;
            let end = cursor
                .checked_add(payload_len)
                .ok_or(RecordizerError::InvalidMetadata)?;
            if total_len == 0
                || total_len > self.config.max_packet_bytes
                || payload_len == 0
                || end > record.len()
                || offset
                    .checked_add(payload_len)
                    .is_none_or(|value| value > total_len)
            {
                return Err(RecordizerError::InvalidMetadata);
            }
            let payload = &record[cursor..end];
            cursor = end;

            if offset == 0 && payload_len == total_len {
                if self.pending.contains_key(&packet_id) {
                    self.remove(packet_id);
                    return Err(RecordizerError::Conflict);
                }
                defer(std::borrow::Cow::Borrowed(payload));
                continue;
            }
            let packet = if let Some(packet) = self.pending.get_mut(&packet_id) {
                if packet.total_len != total_len {
                    self.remove(packet_id);
                    return Err(RecordizerError::Conflict);
                }
                if packet
                    .chunks
                    .iter()
                    .find(|chunk| chunk.offset == offset && chunk.len == payload_len)
                    .is_some()
                {
                    if &packet.bytes[offset..offset + payload_len] == payload {
                        continue;
                    }
                    self.remove(packet_id);
                    return Err(RecordizerError::Conflict);
                }
                let new_end = offset + payload_len;
                if packet.chunks.iter().any(|chunk| {
                    let old_end = chunk.offset + chunk.len;
                    offset < old_end && chunk.offset < new_end
                }) {
                    self.remove(packet_id);
                    return Err(RecordizerError::Conflict);
                }
                packet
            } else {
                if let Some(udp) = &self.udp {
                    if udp.discarded_ids.contains(&packet_id) {
                        udp.counters
                            .ignored_fragments
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                // A UDP record may also contain complete packets. Capacity pressure is
                // local to one fragmented packet, not a malformed authenticated envelope.
                if !self.make_room(packet_id, total_len, now)? {
                    continue;
                }
                if let Some(udp) = &mut self.udp {
                    if !udp.by_age.is_empty() {
                        udp.by_age.insert((now, packet_id));
                    }
                }
                self.buffered_bytes += total_len;
                self.oldest_pending_since = Some(
                    self.oldest_pending_since
                        .map_or(now, |oldest| oldest.min(now)),
                );
                self.pending
                    .entry(packet_id)
                    .or_insert_with(|| PendingPacket {
                        created_at: now,
                        total_len,
                        bytes: vec![0; total_len],
                        chunks: Vec::new(),
                        received_bytes: 0,
                    })
            };
            if packet.chunks.len() >= self.config.max_fragments_per_packet {
                self.remove(packet_id);
                if let Some(udp) = &mut self.udp {
                    udp.remember(packet_id, now, self.config.max_inflight_packets);
                    udp.counters
                        .resource_rejected_packets
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                return Err(RecordizerError::ResourceLimit);
            }
            packet.bytes[offset..offset + payload_len].copy_from_slice(payload);
            packet.chunks.push(Chunk {
                offset,
                len: payload_len,
            });
            packet.received_bytes += payload_len;

            if packet.received_bytes == packet.total_len {
                let packet = self
                    .take_pending(packet_id)
                    .expect("complete packet exists");
                defer(std::borrow::Cow::Owned(packet.bytes));
            }
        }
        if cursor == MAGIC.len() {
            return Err(RecordizerError::InvalidMetadata);
        }
        for packet in first_packet.into_iter().chain(extra_packets) {
            completed(packet);
        }
        Ok(())
    }

    fn make_room(
        &mut self,
        id: u32,
        total_len: usize,
        now: Instant,
    ) -> Result<bool, RecordizerError> {
        let limit = self.config.max_inflight_packets;
        let bytes = self.config.max_reassembly_bytes;
        if self.pending.len() < limit && self.buffered_bytes.saturating_add(total_len) <= bytes {
            return Ok(true);
        }
        let Some(udp) = &mut self.udp else {
            return Err(RecordizerError::ResourceLimit);
        };
        if limit == 0 || total_len > bytes {
            udp.remember(id, now, limit);
            udp.counters
                .resource_rejected_packets
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        if udp.by_age.is_empty() {
            udp.by_age
                .extend(self.pending.iter().map(|(&id, p)| (p.created_at, id)));
        }
        while self.pending.len() >= limit || self.buffered_bytes.saturating_add(total_len) > bytes {
            let (_, oldest_id) = udp
                .by_age
                .pop_first()
                .expect("nonempty pending packets exceed limits");
            self.oldest_pending_since = udp.by_age.first().map(|&(time, _)| time);
            let packet = self
                .pending
                .remove(&oldest_id)
                .expect("oldest pending packet");
            self.buffered_bytes -= packet.total_len;
            udp.remember(oldest_id, now, limit);
            udp.counters.evicted_packets.fetch_add(1, Ordering::Relaxed);
        }
        Ok(true)
    }

    fn expire(&mut self, now: Instant) {
        let timeout = self.config.reassembly_timeout;
        if let Some(udp) = &mut self.udp {
            udp.expire(now, timeout);
        }
        if self
            .oldest_pending_since
            .is_none_or(|oldest| now.saturating_duration_since(oldest) <= timeout)
        {
            return;
        }
        let mut oldest_pending_since: Option<Instant> = None;
        let udp = &mut self.udp;
        let limit = self.config.max_inflight_packets;
        self.pending.retain(|id, packet| {
            if now.saturating_duration_since(packet.created_at) > timeout {
                self.buffered_bytes -= packet.total_len;
                if let Some(udp) = udp {
                    udp.by_age.remove(&(packet.created_at, *id));
                    udp.remember(*id, now, limit);
                    udp.counters.expired_packets.fetch_add(1, Ordering::Relaxed);
                }
                return false;
            }
            oldest_pending_since = Some(
                oldest_pending_since
                    .map_or(packet.created_at, |oldest| oldest.min(packet.created_at)),
            );
            true
        });
        self.oldest_pending_since = oldest_pending_since;
    }

    fn take_pending(&mut self, packet_id: u32) -> Option<PendingPacket> {
        let packet = self.pending.remove(&packet_id)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(packet.total_len);
        if let Some(udp) = &mut self.udp {
            if !udp.by_age.is_empty() && udp.by_age.remove(&(packet.created_at, packet_id)) {
                self.oldest_pending_since = udp.by_age.first().map(|&(time, _)| time);
            }
        }
        Some(packet)
    }

    fn remove(&mut self, packet_id: u32) {
        self.take_pending(packet_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(max_payload_bytes: usize) -> RuntimeConfig {
        RuntimeConfig {
            opportunistic: false,
            delay_min: Duration::ZERO,
            delay_max: Duration::ZERO,
            max_packets: 32,
            max_payload_bytes,
            small_min_ratio: 1.0,
            small_max_ratio: 1.0,
            full_probability: 1.0,
            fragment_enabled: true,
            reassembly_timeout: Duration::from_secs(3),
            max_inflight_packets: 8,
            max_reassembly_bytes: 64 * 1024,
            max_fragments_per_packet: 64,
            max_packet_bytes: 16 * 1024,
        }
    }

    #[test]
    fn tunnel_mtu_checks_record_queue_memory_and_fragment_limits() {
        let mut settings = crate::config::RecordizerConfig::default();
        let mtu = 1400;
        settings.fragment.enabled = false;
        settings.record.max_payload_bytes = 1200;
        let check = |settings: &crate::config::RecordizerConfig| {
            RuntimeConfig::from_config(settings, 16000, mtu)
                .unwrap()
                .validate_tunnel_mtu(mtu)
        };
        assert!(check(&settings).unwrap_err().to_string().contains("1414"));

        settings.record.max_payload_bytes = 1414;
        settings.batch.max_queue_bytes = 1413;
        assert!(check(&settings).is_err());
        settings.batch.max_queue_bytes = 1414;
        settings.fragment.max_reassembly_bytes = 1024;
        check(&settings).unwrap();

        settings.fragment.enabled = true;
        settings.fragment.max_fragments_per_packet = 1;
        check(&settings).unwrap();
        settings.fragment.max_fragments_per_packet = 2;
        assert!(check(&settings)
            .unwrap_err()
            .to_string()
            .contains("max_reassembly_bytes"));
        settings.fragment.max_reassembly_bytes = mtu as u32;
        settings.record.max_payload_bytes = 713;
        assert!(check(&settings).is_err());
        settings.record.max_payload_bytes = 714;
        check(&settings).unwrap();
    }

    #[test]
    fn udp_path_budget_changes_preserve_tunnel_mtu_with_outer_fragments() {
        let mtu = 1400;
        let mut settings = crate::config::RecordizerConfig::default();
        settings.fragment.enabled = false;
        settings.batch.mode = "opportunistic".into();

        let initial = RuntimeConfig::for_udp_sender(&settings, 1500, mtu, true).unwrap();
        let mut tx = Recordizer::new(initial);
        let lower = RuntimeConfig::for_udp_sender(&settings, 470, mtu, true).unwrap();
        assert_eq!(lower.max_payload_bytes, 1414);
        assert!(RuntimeConfig::for_udp_sender(&settings, 470, mtu, false).is_err());

        let now = Instant::now();
        let packet = vec![0x45; mtu];
        assert!(tx.push(&packet, now).unwrap().is_empty());
        let queued = tx.lower_runtime(lower.clone()).unwrap().unwrap();
        assert!(tx.push(&packet, now).unwrap().is_empty());
        let next = tx.finish_ready_batch().unwrap();
        let mut rx = Reassembler::new(lower);
        assert_eq!(rx.decode(&queued).unwrap(), vec![packet.clone()]);
        assert_eq!(rx.decode(&next).unwrap(), vec![packet]);
    }

    fn frame(id: u32, total: u16, offset: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = id.to_be_bytes().to_vec();
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn rejected_envelope_delivers_no_whole_packet_callbacks() {
        for suffix in [vec![0], frame(8, 0, 0, b"x"), frame(8, 3, 3, b"x")] {
            let mut record = MAGIC.to_vec();
            record.extend(frame(7, 3, 0, b"one"));
            record.extend(suffix);
            let mut calls = 0;
            assert!(Reassembler::new(config(256))
                .decode_with(&record, |_| calls += 1)
                .is_err());
            assert_eq!(calls, 0);
            assert!(Reassembler::new(config(256)).decode(&record).is_err());
        }
    }

    #[test]
    fn later_conflict_or_resource_error_delivers_no_prefix_callbacks() {
        for resource in [false, true] {
            let mut cfg = config(256);
            cfg.max_inflight_packets = 1;
            let mut rx = Reassembler::new(cfg);
            let mut initial = MAGIC.to_vec();
            initial.extend(frame(1, 6, 0, b"abc"));
            rx.decode(&initial).unwrap();
            let mut record = MAGIC.to_vec();
            record.extend(frame(7, 3, 0, b"one"));
            record.extend(if resource {
                frame(2, 6, 0, b"def")
            } else {
                frame(1, 6, 2, b"XYZ")
            });
            let mut calls = 0;
            assert_eq!(
                rx.decode_with(&record, |_| calls += 1),
                Err(if resource {
                    RecordizerError::ResourceLimit
                } else {
                    RecordizerError::Conflict
                })
            );
            assert_eq!(calls, 0);
            assert_eq!(rx.buffered_bytes, if resource { 6 } else { 0 });
        }
    }

    #[test]
    fn udp_pressure_keeps_new_packets_moving_and_ignores_evicted_tails() {
        let mut cfg = config(256);
        cfg.max_inflight_packets = 2;
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(cfg, counters.clone());
        let start = Instant::now();
        let envelope = |id, total, offset, bytes: &[u8]| {
            [MAGIC.as_slice(), frame(id, total, offset, bytes).as_slice()].concat()
        };
        for id in 1..=2 {
            rx.decode_with_at(
                &envelope(id, 6, 0, b"abc"),
                start + Duration::from_millis(id.into()),
                |_| unreachable!(),
            )
            .unwrap();
        }
        let now = start + Duration::from_millis(3);
        rx.decode_with_at(&envelope(3, 6, 0, b"abc"), now, |_| unreachable!())
            .unwrap();
        assert_eq!(rx.pending.len(), 2);
        assert!(!rx.pending.contains_key(&1));
        rx.decode_with_at(&envelope(1, 6, 3, b"def"), now, |_| unreachable!())
            .unwrap();
        let mut completed = Vec::new();
        rx.decode_with_at(&envelope(3, 6, 3, b"def"), now, |packet| {
            completed.push(packet.to_vec())
        })
        .unwrap();
        assert_eq!(completed, vec![b"abcdef".to_vec()]);
        assert!(rx.pending.contains_key(&2));
        assert_eq!(rx.buffered_bytes, 6);
        assert_eq!(counters.snapshot().evicted_packets, 1);
        assert_eq!(counters.snapshot().ignored_fragments, 1);
        assert_eq!(counters.snapshot().rejected_envelopes, 0);
    }

    #[test]
    fn udp_eviction_tracks_time_ties_multiple_victims_and_empty_table() {
        let mut cfg = config(256);
        cfg.max_inflight_packets = 3;
        cfg.max_reassembly_bytes = 24;
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(cfg, counters.clone());
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let insert = |rx: &mut Reassembler, id, total, now| {
            let mut record = MAGIC.to_vec();
            record.extend(frame(id, total, 0, b"aa"));
            rx.decode_with_at(&record, now, |_| unreachable!()).unwrap();
            assert_eq!(
                rx.oldest_pending_since,
                rx.pending.values().map(|p| p.created_at).min()
            );
        };
        insert(&mut rx, 9, 6, start);
        insert(&mut rx, 4, 6, start);
        insert(&mut rx, 1, 6, later);
        insert(&mut rx, 8, 6, later);
        assert!(!rx.pending.contains_key(&4));
        assert!(rx.pending.contains_key(&9));
        assert_eq!(rx.oldest_pending_since, Some(start));

        // Two victims by byte pressure, ordered by creation time then ID.
        insert(&mut rx, 7, 18, later);
        assert_eq!(rx.pending.len(), 2);
        assert!(rx.pending.contains_key(&8));
        assert_eq!(rx.buffered_bytes, 24);
        assert_eq!(counters.snapshot().evicted_packets, 3);

        let newest = later + Duration::from_secs(1);
        insert(&mut rx, 5, 24, newest);
        assert_eq!(rx.oldest_pending_since, Some(newest));
        assert_eq!(rx.pending.len(), 1);
        assert_eq!(counters.snapshot().evicted_packets, 5);
        rx.expire(newest + Duration::from_secs(3));
        assert!(rx.pending.contains_key(&5));
        rx.expire(newest + Duration::from_secs(4));
        assert!(rx.pending.is_empty());
        assert_eq!(rx.oldest_pending_since, None);
        assert_eq!(rx.buffered_bytes, 0);
        assert_eq!(counters.snapshot().expired_packets, 1);
    }

    #[test]
    fn udp_age_index_is_lazy_bounded_and_forgets_all_removed_ids() {
        for limit in [512usize, 2048] {
            let mut cfg = config(256);
            cfg.max_inflight_packets = limit;
            cfg.max_reassembly_bytes = limit * 6;
            let timeout = cfg.reassembly_timeout;
            let mut rx = Reassembler::new_udp(cfg, Arc::default());
            let start = Instant::now();
            for id in 0..=limit as u32 {
                assert!(rx.udp.as_ref().unwrap().by_age.is_empty());
                let mut record = MAGIC.to_vec();
                record.extend(frame(id, 6, 0, b"aa"));
                rx.decode_with_at(&record, start, |_| unreachable!())
                    .unwrap();
            }
            let index = &rx.udp.as_ref().unwrap().by_age;
            assert_eq!(index.len(), limit);
            assert_eq!(index.first(), Some(&(start, 1)));
            let mut last = MAGIC.to_vec();
            last.extend(frame(1, 6, 2, b"bbbb"));
            rx.decode_with_at(&last, start, |p| assert_eq!(p, b"aabbbb"))
                .unwrap();
            rx.remove(2);
            let index = &rx.udp.as_ref().unwrap().by_age;
            assert_eq!(index.first(), Some(&(start, 3)));
            assert_eq!(index.len(), limit - 2);
            rx.expire(start + timeout + Duration::from_millis(1));
            assert!(rx.udp.as_ref().unwrap().by_age.is_empty());
            assert_eq!(rx.buffered_bytes, 0);
        }
    }
    #[test]
    fn udp_pressure_keeps_history_and_payload_bounded_over_many_lost_packets() {
        let mut cfg = config(256);
        cfg.max_inflight_packets = 64;
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(cfg, counters.clone());
        let now = Instant::now();
        for id in 0..256 {
            let mut record = MAGIC.to_vec();
            record.extend(frame(id, 12, 0, b"abc"));
            rx.decode_with_at(&record, now, |_| unreachable!()).unwrap();
            assert!(rx.pending.len() <= 64);
            assert!(rx.buffered_bytes <= 64 * 12);
            let udp = rx.udp.as_ref().unwrap();
            assert!(udp.discarded.len() <= 64);
            assert_eq!(udp.discarded.len(), udp.discarded_ids.len());
        }
        let mut record = MAGIC.to_vec();
        record.extend(frame(256, 6, 0, b"abc"));
        record.extend(frame(256, 6, 3, b"def"));
        assert_eq!(rx.decode(&record).unwrap(), vec![b"abcdef".to_vec()]);
        assert_eq!(counters.snapshot().evicted_packets, 193);
    }

    #[test]
    fn udp_whole_packet_capacity_accounts_for_mux_and_configured_limits() {
        let mut config = crate::config::RecordizerConfig::default();
        assert_eq!(
            RuntimeConfig::udp_whole_packet_capacity(&config, 1396).unwrap(),
            1382
        );
        config.record.max_payload_bytes = 1000;
        assert_eq!(
            RuntimeConfig::udp_whole_packet_capacity(&config, 1396).unwrap(),
            986
        );
        config.record.max_payload_bytes = 0;
        config.batch.max_queue_bytes = 900;
        assert_eq!(
            RuntimeConfig::udp_whole_packet_capacity(&config, 1396).unwrap(),
            886
        );
    }

    #[test]
    fn udp_byte_limit_does_not_discard_whole_packets_or_exceed_memory() {
        let mut cfg = config(256);
        cfg.max_inflight_packets = 4;
        cfg.max_reassembly_bytes = 12;
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(cfg, counters.clone());
        let mut record = MAGIC.to_vec();
        record.extend(frame(1, 8, 0, b"abc"));
        rx.decode(&record).unwrap();
        let mut record = MAGIC.to_vec();
        record.extend(frame(2, 8, 0, b"xyz"));
        record.extend(frame(3, 20, 0, b"oversized"));
        record.extend(frame(4, 3, 0, b"one"));
        assert_eq!(rx.decode(&record).unwrap(), vec![b"one".to_vec()]);
        assert_eq!(rx.buffered_bytes, 8);
        assert_eq!(rx.pending.len(), 1);
        assert_eq!(counters.snapshot().evicted_packets, 1);
        assert_eq!(counters.snapshot().resource_rejected_packets, 1);
    }

    #[test]
    fn udp_fragment_limit_and_expiry_are_counted_and_malformed_envelopes_are_atomic() {
        let mut cfg = config(256);
        cfg.max_fragments_per_packet = 1;
        let timeout = cfg.reassembly_timeout;
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(cfg, counters.clone());
        let start = Instant::now();
        let mut record = MAGIC.to_vec();
        record.extend(frame(1, 6, 0, b"abc"));
        record.extend(frame(2, 6, 0, b"abc"));
        rx.decode_with_at(&record, start, |_| unreachable!())
            .unwrap();
        let mut record = MAGIC.to_vec();
        record.extend(frame(1, 6, 3, b"def"));
        record.extend(frame(3, 3, 0, b"one"));
        record.push(0);
        assert_eq!(
            rx.decode_with_at(&record, start, |_| panic!("invalid envelope")),
            Err(RecordizerError::Truncated)
        );
        rx.expire(start + timeout + Duration::from_millis(1));
        assert_eq!(rx.buffered_bytes, 0);
        assert_eq!(counters.snapshot().resource_rejected_packets, 1);
        assert_eq!(counters.snapshot().expired_packets, 1);
        assert_eq!(counters.snapshot().rejected_envelopes, 1);
    }

    #[test]
    fn expiry_frees_only_due_slots_and_recomputes_the_deadline() {
        let mut cfg = config(256);
        cfg.max_inflight_packets = 2;
        let timeout = cfg.reassembly_timeout;
        let mut rx = Reassembler::new(cfg);
        let start = Instant::now();
        let margin = Duration::from_millis(5);
        for (index, when) in [(1, start), (2, start + margin)] {
            let mut record = MAGIC.to_vec();
            record.extend(frame(index, 6, 0, b"abc"));
            rx.decode_with_at(&record, when, |_| unreachable!())
                .unwrap();
        }
        rx.expire(start + timeout);
        assert_eq!(rx.buffered_bytes, 12);
        rx.expire(start + timeout + margin);
        assert_eq!(rx.buffered_bytes, 6);
        assert!(rx.pending.contains_key(&2));
        rx.expire(start + timeout + margin * 2);
        assert_eq!(rx.buffered_bytes, 0);
        assert_eq!(rx.oldest_pending_since, None);
    }

    #[test]
    fn rejected_envelope_drops_completed_fragment_allocation() {
        let mut rx = Reassembler::new(config(256));
        let mut initial = MAGIC.to_vec();
        initial.extend(frame(1, 6, 0, b"abc"));
        rx.decode(&initial).unwrap();
        let mut record = MAGIC.to_vec();
        record.extend(frame(1, 6, 3, b"def"));
        record.push(0);
        let mut calls = 0;
        assert!(rx.decode_with(&record, |_| calls += 1).is_err());
        assert_eq!(calls, 0);
        assert_eq!(rx.buffered_bytes, 0);
        assert!(rx.pending.is_empty());
    }

    #[test]
    fn coalesces_and_restores_packet_boundaries() {
        let mut cfg = config(256);
        cfg.delay_min = Duration::from_millis(5);
        cfg.delay_max = Duration::from_millis(5);
        let mut tx = Recordizer::new(cfg.clone());
        let now = Instant::now();
        assert!(tx.push(b"one", now).unwrap().is_empty());
        assert!(tx.push(b"two", now).unwrap().is_empty());
        let record = tx.flush().unwrap();
        let mut rx = Reassembler::new(cfg);
        assert_eq!(
            rx.decode(&record).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
    }

    #[test]
    fn recycled_records_keep_their_allocation_and_encode_only_the_new_payload() {
        let mut cfg = config(256);
        cfg.opportunistic = true;
        let mut tx = Recordizer::new_udp(cfg.clone());
        let now = Instant::now();
        assert!(tx.push(b"previous data", now).unwrap().is_empty());
        let first = tx.finish_ready_batch().unwrap();
        let allocation = first.as_ptr();
        tx.recycle_record(first, 1);
        tx.recycle_record(Vec::with_capacity(256), 1);
        assert_eq!(tx.spare_records.len(), 1);

        assert!(tx.push(b"second", now).unwrap().is_empty());
        let second = tx.finish_ready_batch().unwrap();
        assert_ne!(second.as_ptr(), allocation);
        assert!(tx.push(b"new", now).unwrap().is_empty());
        let third = tx.finish_ready_batch().unwrap();
        assert_eq!(third.as_ptr(), allocation);
        assert_eq!(
            Reassembler::new(cfg).decode(&third).unwrap(),
            vec![b"new".to_vec()]
        );
    }

    #[test]
    fn whole_packet_decode_with_borrows_the_authenticated_record() {
        let payload = b"borrowed packet";
        let mut record = Vec::from(MAGIC.as_slice());
        record.extend_from_slice(&7u32.to_be_bytes());
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(&0u16.to_be_bytes());
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);

        let record_start = record.as_ptr() as usize;
        let record_end = record_start + record.len();
        let mut calls = 0;
        Reassembler::new(config(256))
            .decode_with(&record, |packet| {
                calls += 1;
                assert_eq!(packet, payload);
                let packet_start = packet.as_ptr() as usize;
                assert!(packet_start >= record_start);
                assert!(packet_start + packet.len() <= record_end);
            })
            .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn splits_and_reassembles_large_packet() {
        let cfg = config(80);
        let packet: Vec<u8> = (0..500).map(|value| value as u8).collect();
        let mut tx = Recordizer::new(cfg.clone());
        let records = tx.push(&packet, Instant::now()).unwrap();
        assert!(records.len() > 1);
        let mut rx = Reassembler::new(cfg);
        let packets: Vec<Vec<u8>> = records
            .iter()
            .flat_map(|record| rx.decode(record).unwrap())
            .collect();
        assert_eq!(packets, vec![packet]);
    }

    #[test]
    fn batching_waits_until_deadline() {
        let mut cfg = config(256);
        cfg.delay_min = Duration::from_millis(5);
        cfg.delay_max = Duration::from_millis(5);
        let now = Instant::now();
        let mut tx = Recordizer::new(cfg);
        assert!(tx.push(b"packet", now).unwrap().is_empty());
        assert!(tx.flush_due(now + Duration::from_millis(4)).is_none());
        assert!(tx.flush_due(now + Duration::from_millis(5)).is_some());
    }

    #[test]
    fn opportunistic_batches_ready_packets_without_a_timer() {
        let mut cfg = config(256);
        cfg.opportunistic = true;
        // Zero is not the legacy per-push immediate-flush mode in this strategy.
        let mut tx = Recordizer::new(cfg.clone());
        assert!(tx.push(b"first", Instant::now()).unwrap().is_empty());
        assert!(tx.push(b"second", Instant::now()).unwrap().is_empty());
        assert!(tx.deadline().is_none());
        let record = tx.finish_ready_batch().unwrap();
        let mut rx = Reassembler::new(cfg);
        assert_eq!(
            rx.decode(&record).unwrap(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert!(!tx.is_pending());
        assert!(tx.finish_ready_batch().is_none());
    }

    #[test]
    fn udp_uplink_backlog_accumulates_only_inside_one_window() {
        let t = Instant::now();
        let mut state = UdpUplinkPressure::default();
        let window = UdpUplinkPressure::WINDOW;
        let hold = UdpWriterPressure::HOLD;
        state.observe_batch(31, t);
        state.observe_batch(1, t + window);
        assert!(!state.pressure.active(t + window));
        let burst = t + window * 2 - Duration::from_micros(1);
        state.observe_batch(31, burst);
        assert!(state.pressure.active(burst));
        state.observe_batch(31, burst + window);
        assert!(state
            .pressure
            .active(burst + hold - Duration::from_micros(1)));
        assert!(!state.pressure.active(burst + hold));
        state.observe_batch(32, burst + hold);
        assert!(state.pressure.active(burst + hold));
    }

    #[test]
    fn udp_uplink_backlog_counts_accepted_fragments_and_applies_to_next_batch() {
        let t = Instant::now();
        let mut cfg = config(1150);
        cfg.opportunistic = true;
        cfg.full_probability = 0.0;
        cfg.small_min_ratio = 0.5;
        cfg.small_max_ratio = 0.5;
        cfg.max_packet_bytes = 1400;
        let mut tx = Recordizer::new_udp(cfg);
        let mut ready = Vec::new();
        let mut state = UdpUplinkPressure::default();
        let mut batch = state.batch(&mut tx, &mut ready, Some(t));
        for _ in 0..31 {
            batch.push(&[1; 1400]).unwrap();
        }
        batch.push(&[2; 1136]).unwrap();
        batch.finish();
        assert_eq!(state.large_packets, 31);
        ready.clear();
        let mut batch = state.batch(&mut tx, &mut ready, Some(t));
        assert_eq!(batch.push(&[3; 1401]), Err(RecordizerError::PacketSize));
        batch.finish();
        assert_eq!(state.large_packets, 31);
        for (time, expected) in [
            (Some(t), 575),
            (Some(t), 1150),
            (None, 575),
            (Some(t + UdpWriterPressure::HOLD), 575),
        ] {
            ready.clear();
            let mut batch = state.batch(&mut tx, &mut ready, time);
            batch.push(&[4; 1400]).unwrap();
            batch.finish();
            assert_eq!(ready[0].len(), expected);
        }
    }

    #[test]
    fn udp_uplink_backlog_respects_pinned_and_legacy_profiles() {
        let mut config = crate::config::RecordizerConfig::default();
        config.batch.mode = "opportunistic".into();
        assert!(config.adaptive_udp());
        let mut legacy = serde_json::to_value(&config).unwrap();
        legacy["record"]
            .as_object_mut()
            .unwrap()
            .remove("full_probability_auto");
        let legacy: crate::config::RecordizerConfig = serde_json::from_value(legacy).unwrap();
        assert!(!legacy.adaptive_udp());
        config.record.full_probability_auto = false;
        assert!(!config.adaptive_udp());
        config.record.full_probability_auto = true;
        config.fragment.enabled = false;
        assert!(!config.adaptive_udp());
        config.fragment.enabled = true;
        config.batch.mode = "timed".into();
        assert!(!config.adaptive_udp());
    }

    #[test]
    fn udp_backlog_uses_full_targets_only_for_new_fragment_records() {
        let mut cfg = config(1150);
        cfg.opportunistic = true;
        cfg.full_probability = 0.0;
        cfg.small_min_ratio = 0.5;
        cfg.small_max_ratio = 0.5;
        let now = Instant::now();
        let mut tx = Recordizer::new_udp(cfg.clone());
        let mut rx = Reassembler::new(cfg.clone());
        let mut records = Vec::new();
        for (busy, target) in [(false, 575), (true, 1150), (false, 575)] {
            let packet = vec![3; 1400];
            tx.push_into_with_backlog(&packet, now, &mut records, busy)
                .unwrap();
            records.extend(tx.finish_ready_batch());
            assert_eq!(records[0].len(), target);
            let mut decoded = Vec::new();
            for record in records.drain(..) {
                decoded.extend(rx.decode(&record).unwrap());
            }
            assert_eq!(decoded, vec![packet]);
        }

        tx.push_into_with_backlog(&[1; 100], now, &mut records, true)
            .unwrap();
        assert_eq!(tx.current_target, 575);
        tx.push_into_with_backlog(&[2; 1400], now, &mut records, true)
            .unwrap();
        assert_eq!(records[0].len(), 575);
        assert_eq!(tx.current_target, 1150);
        drop(tx.finish_ready_batch());
        cfg.max_payload_bytes = 900;
        assert!(tx.lower_runtime(cfg).unwrap().is_none());
        records.clear();
        tx.push_into_with_backlog(&[3; 1400], now, &mut records, true)
            .unwrap();
        assert_eq!(records[0].len(), 900);
        assert!(records.iter().all(|r| r.len() <= 900));
    }

    #[test]
    fn backlog_hint_does_not_change_timed_udp_or_tcp() {
        let mut cfg = config(1150);
        cfg.full_probability = 0.0;
        cfg.small_min_ratio = 0.5;
        cfg.small_max_ratio = 0.5;
        let timed = Recordizer::new_udp(cfg.clone());
        cfg.opportunistic = true;
        for mut tx in [timed, Recordizer::new(cfg)] {
            let mut ready = Vec::new();
            tx.push_into_with_backlog(&[1; 1400], Instant::now(), &mut ready, true)
                .unwrap();
            assert_eq!(ready[0].len(), 575);
        }
    }

    #[test]
    fn opportunistic_udp_keeps_fitting_packets_whole_after_a_lost_record() {
        let mut cfg = config(1450);
        cfg.opportunistic = true;
        cfg.full_probability = 0.0;
        cfg.small_min_ratio = 0.5;
        cfg.small_max_ratio = 0.5;
        cfg.max_inflight_packets = 1;
        let now = Instant::now();
        let mut tx = Recordizer::new_udp(cfg.clone());
        let mut rx = Reassembler::new(cfg);
        let oversized = vec![3; 1600];
        let partial = tx.push(&oversized, now).unwrap();
        assert!(partial.len() > 1);
        assert!(rx.decode(&partial[0]).unwrap().is_empty());
        // Lose the other records and leave the single receive slot occupied.
        drop(tx.finish_ready_batch());

        let first = vec![1; 1200];
        let second = vec![2; 1200];
        assert!(tx.push(&first, now).unwrap().is_empty());
        let mut records = tx.push(&second, now).unwrap();
        records.extend(tx.finish_ready_batch());
        assert_eq!(records.len(), 2);
        assert_eq!(rx.decode(&records[0]).unwrap(), vec![first]);
        assert_eq!(rx.decode(&records[1]).unwrap(), vec![second]);
        assert_eq!(rx.pending.len(), 1);
    }

    #[test]
    fn timed_finish_preserves_the_legacy_deadline() {
        let mut cfg = config(256);
        cfg.delay_min = Duration::from_millis(5);
        cfg.delay_max = cfg.delay_min;
        let now = Instant::now();
        let mut tx = Recordizer::new(cfg);
        assert!(tx.push(b"packet", now).unwrap().is_empty());
        assert!(tx.finish_ready_batch().is_none());
        assert_eq!(tx.deadline(), Some(now + Duration::from_millis(5)));
    }

    #[test]
    fn opportunistic_ignores_nonzero_delays_and_flushes_a_single_packet() {
        let mut cfg = config(256);
        cfg.opportunistic = true;
        cfg.delay_min = Duration::from_millis(2);
        cfg.delay_max = Duration::from_millis(8);
        let now = Instant::now();
        let mut tx = Recordizer::new(cfg.clone());
        assert!(tx.push(b"sparse", now).unwrap().is_empty());
        assert!(tx.deadline().is_none());
        assert!(tx.flush_due(now + Duration::from_secs(60)).is_none());
        let record = tx
            .finish_ready_batch()
            .expect("ready tail must not await a timer");
        let mut rx = Reassembler::new(cfg);
        assert_eq!(rx.decode(&record).unwrap(), vec![b"sparse".to_vec()]);
        assert!(!tx.is_pending());
    }

    #[test]
    fn opportunistic_fragment_tail_is_flushed_and_reassembled() {
        let mut cfg = config(80);
        cfg.opportunistic = true;
        let mut tx = Recordizer::new(cfg.clone());
        let packet = vec![7; 200];
        let mut records = tx.push(&packet, Instant::now()).unwrap();
        if let Some(tail) = tx.finish_ready_batch() {
            records.push(tail);
        }
        let mut rx = Reassembler::new(cfg);
        let packets: Vec<_> = records.iter().flat_map(|r| rx.decode(r).unwrap()).collect();
        assert_eq!(packets, vec![packet]);
        assert!(!tx.is_pending());
    }

    #[test]
    fn rejects_overlapping_fragments() {
        let cfg = config(80);
        let mut rx = Reassembler::new(cfg);
        let mut first = Vec::from(MAGIC.as_slice());
        first.extend_from_slice(&1u32.to_be_bytes());
        first.extend_from_slice(&10u16.to_be_bytes());
        first.extend_from_slice(&0u16.to_be_bytes());
        first.extend_from_slice(&6u16.to_be_bytes());
        first.extend_from_slice(b"123456");
        assert!(rx.decode(&first).unwrap().is_empty());
        let mut overlap = Vec::from(MAGIC.as_slice());
        overlap.extend_from_slice(&1u32.to_be_bytes());
        overlap.extend_from_slice(&10u16.to_be_bytes());
        overlap.extend_from_slice(&5u16.to_be_bytes());
        overlap.extend_from_slice(&5u16.to_be_bytes());
        overlap.extend_from_slice(b"67890");
        assert_eq!(rx.decode(&overlap), Err(RecordizerError::Conflict));
    }

    #[test]
    fn sender_rejects_a_packet_that_cannot_fit_the_negotiated_fragment_cap() {
        let mut cfg = config(80);
        cfg.max_fragments_per_packet = 3;
        let mut tx = Recordizer::new(cfg);
        assert_eq!(
            tx.push(&[0x42; 200], Instant::now()),
            Err(RecordizerError::PacketSize)
        );
        assert!(!tx.is_pending());
    }

    #[test]
    fn sender_switches_from_small_targets_before_exceeding_the_fragment_cap() {
        let mut cfg = config(80);
        cfg.small_min_ratio = 0.2;
        cfg.small_max_ratio = 0.2;
        cfg.full_probability = 0.0;
        cfg.max_fragments_per_packet = 4;
        let packet = vec![0x24; 100];
        let mut tx = Recordizer::new(cfg.clone());
        let records = tx.push(&packet, Instant::now()).unwrap();
        assert!(records.len() <= cfg.max_fragments_per_packet);

        let mut rx = Reassembler::new(cfg);
        let restored: Vec<Vec<u8>> = records
            .iter()
            .flat_map(|record| rx.decode(record).unwrap())
            .collect();
        assert_eq!(restored, vec![packet]);
    }

    #[test]
    fn raising_runtime_preserves_pending_data_and_uses_the_new_ceiling() {
        let mut initial = config(80);
        initial.delay_min = Duration::from_millis(5);
        initial.delay_max = Duration::from_millis(5);
        let mut tx = Recordizer::new(initial.clone());
        let now = Instant::now();
        assert!(tx.push(b"queued", now).unwrap().is_empty());

        let mut widened = initial.clone();
        widened.max_payload_bytes = 256;
        tx.raise_runtime(widened.clone()).unwrap();

        let queued = tx.flush().unwrap();
        let packet = vec![0x5a; 180];
        assert!(tx.push(&packet, now).unwrap().is_empty());
        let widened_record = tx.flush().unwrap();
        assert!(widened_record.len() > initial.max_payload_bytes);
        assert!(widened_record.len() <= widened.max_payload_bytes);

        let mut rx = Reassembler::new(widened);
        assert_eq!(rx.decode(&queued).unwrap(), vec![b"queued".to_vec()]);
        assert_eq!(rx.decode(&widened_record).unwrap(), vec![packet]);
    }
    #[test]
    fn lowering_runtime_preserves_old_pending_envelope_and_limits_new_records() {
        let mut initial = config(256);
        initial.delay_min = Duration::from_millis(5);
        initial.delay_max = Duration::from_millis(5);
        initial.full_probability = 1.0;
        let mut tx = Recordizer::new(initial.clone());
        let packet = vec![0x44; 180];
        assert!(tx.push(&packet, Instant::now()).unwrap().is_empty());
        let mut smaller = initial.clone();
        smaller.max_payload_bytes = 80;
        let old = tx.lower_runtime(smaller.clone()).unwrap().unwrap();
        assert!(old.len() > 80);
        assert!(!tx.is_pending());
        let mut records = tx.push(&packet, Instant::now()).unwrap();
        if let Some(last) = tx.flush() {
            records.push(last);
        }
        assert!(records.iter().all(|r| r.len() <= 80));
        let mut rx = Reassembler::new(initial);
        let mut got = rx.decode(&old).unwrap();
        for record in records {
            got.extend(rx.decode(&record).unwrap());
        }
        assert_eq!(got, vec![packet.clone(), packet]);
    }

    #[test]
    fn owning_decoder_moves_reassembled_bytes_and_borrows_whole_packets() {
        let mut rx = Reassembler::new(config(256));
        let mut head = MAGIC.to_vec();
        head.extend(frame(7, 6, 0, b"abc"));
        assert!(rx.decode(&head).unwrap().is_empty());
        let allocation = rx.pending[&7].bytes.as_ptr();
        let mut record = MAGIC.to_vec();
        record.extend(frame(7, 6, 3, b"def"));
        record.extend(frame(8, 3, 0, b"xyz"));
        let mut out = Vec::new();
        rx.decode_owned_with(&record, |packet| out.push(packet))
            .unwrap();
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0], std::borrow::Cow::Owned(_)));
        assert_eq!(out[0].as_ptr(), allocation);
        assert_eq!(out[0].as_ref(), b"abcdef");
        assert!(matches!(out[1], std::borrow::Cow::Borrowed(_)));
        assert_eq!(out[1].as_ref(), b"xyz");
        drop(out);
        record.push(0);
        assert!(rx
            .decode_owned_with(&record, |_| panic!("invalid suffix"))
            .is_err());
    }

    #[cfg(feature = "server")]
    #[test]
    fn tun_single_loan_requires_exactly_one_valid_frame() {
        let mut rx = Reassembler::new_udp(config(256), Arc::new(ReassemblyCounters::default()));
        let mut wire = MAGIC.to_vec();
        wire.extend(frame(1, 3, 0, b"one"));
        assert!(rx
            .decode_for_tun(&wire, |_| panic!("unexpected copy"))
            .unwrap());
        assert_eq!(&wire[WHOLE_HEADER_LEN..], b"one");
        wire.extend(frame(2, 3, 0, b"two"));
        let mut out = Vec::new();
        assert!(!rx
            .decode_for_tun(&wire, |bytes| out.extend_from_slice(bytes))
            .unwrap());
        assert_eq!(&out, b"onetwo");
        wire.push(0);
        assert!(rx
            .decode_for_tun(&wire, |_| panic!("invalid suffix delivered"))
            .is_err());
        let mut partial = MAGIC.to_vec();
        partial.extend(frame(3, 6, 0, b"abc"));
        assert!(!rx
            .decode_for_tun(&partial, |_| panic!("incomplete"))
            .unwrap());
        let mut rest = MAGIC.to_vec();
        rest.extend(frame(3, 6, 3, b"def"));
        out.clear();
        assert!(!rx
            .decode_for_tun(&rest, |bytes| out.extend_from_slice(bytes))
            .unwrap());
        assert_eq!(&out, b"abcdef");
    }
    #[test]
    fn single_whole_in_place_matches_decoder_without_reallocating() {
        for size in [1, 64, 1400, 8000] {
            let payload = vec![0x45; size];
            let mut wire = MAGIC.to_vec();
            wire.extend(frame(7, size as u16, 0, &payload));
            let expected = Reassembler::new(config(16000)).decode(&wire).unwrap();
            let ptr = wire.as_ptr();
            assert!(Reassembler::new(config(16000))
                .decode_single_whole_in_place(&mut wire)
                .unwrap());
            assert_eq!(wire.as_ptr(), ptr);
            assert_eq!(expected, vec![wire]);
        }
    }

    #[test]
    fn single_whole_in_place_declines_suffixes_and_fragments_atomically() {
        let mut whole = MAGIC.to_vec();
        whole.extend(frame(7, 3, 0, b"one"));
        let mut multi = whole.clone();
        multi.extend(frame(8, 3, 0, b"two"));
        let mut bad = whole.clone();
        bad.push(0);
        let mut fragment = MAGIC.to_vec();
        fragment.extend(frame(9, 6, 0, b"abc"));
        for original in [multi.clone(), bad.clone(), fragment, b"bad".to_vec()] {
            let mut wire = original.clone();
            let mut rx = Reassembler::new(config(256));
            assert!(!rx.decode_single_whole_in_place(&mut wire).unwrap());
            assert_eq!(wire, original);
            assert!(rx.pending.is_empty());
        }
        assert_eq!(
            Reassembler::new(config(256)).decode(&multi).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        assert!(Reassembler::new(config(256)).decode(&bad).is_err());
    }

    #[test]
    fn single_whole_in_place_preserves_conflict_and_expiry_accounting() {
        let now = Instant::now();
        let mut partial = MAGIC.to_vec();
        partial.extend(frame(9, 6, 0, b"abc"));
        let mut whole = MAGIC.to_vec();
        whole.extend(frame(9, 6, 0, b"abcdef"));
        let counters = Arc::new(ReassemblyCounters::default());
        let mut rx = Reassembler::new_udp(config(256), counters.clone());
        rx.decode_with_at(&partial, now, |_| panic!("partial packet"))
            .unwrap();
        assert!(matches!(
            rx.decode_single_whole_in_place_at(&mut whole.clone(), now),
            Err(RecordizerError::Conflict)
        ));
        assert!(rx.pending.is_empty());
        assert_eq!(rx.buffered_bytes, 0);
        assert_eq!(counters.snapshot().rejected_envelopes, 1);
        rx.decode_with_at(&partial, now, |_| panic!("partial packet"))
            .unwrap();
        let later = now + rx.config.reassembly_timeout + Duration::from_millis(1);
        assert!(rx
            .decode_single_whole_in_place_at(&mut whole, later)
            .unwrap());
        assert_eq!(whole, b"abcdef");
        assert_eq!(counters.snapshot().expired_packets, 1);
        assert_eq!(counters.snapshot().rejected_envelopes, 1);
    }

    #[cfg(all(
        target_os = "linux",
        any(feature = "client", feature = "transport-core-ffi")
    ))]
    #[test]
    fn single_whole_packet_reaches_tun_with_only_one_pool_slot() {
        use crate::transport_core::{buffer_pool::BufferPool, linux_tun::TunWriter};
        let pool = BufferPool::new(1, 2048).unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let writer = TunWriter::from_parts(sender, pool.clone());
        let mut record = writer.try_acquire().unwrap();
        record.as_vec_mut().extend_from_slice(MAGIC);
        record.as_vec_mut().extend(frame(7, 64, 0, &[0x45; 64]));
        let pointer = record.as_ptr();
        assert!(Reassembler::new(config(256))
            .decode_single_whole_in_place(record.as_vec_mut())
            .unwrap());
        assert!(writer.try_acquire().is_none());
        writer.try_send(record).unwrap();
        let delivered = receiver.recv().unwrap();
        assert_eq!(delivered.as_ptr(), pointer);
        assert_eq!(delivered.as_ref(), &[0x45; 64]);
        drop(delivered);
        assert!(writer.try_acquire().is_some());
    }
}
