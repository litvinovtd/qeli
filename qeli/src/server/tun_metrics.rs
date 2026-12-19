//! Bounded, allocation-free diagnostics for the server TUN -> carrier pipeline.
//! Kernel-read time includes deliberate idle waits. Between-read time excludes that
//! syscall and measures userspace dispatch, pool wait and scheduling stalls instead.
use portable_atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

const BOUNDS_US: [u64; 12] = [
    1,
    5,
    10,
    50,
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    u64::MAX,
];

#[derive(Default)]
pub(super) struct Timing {
    samples: AtomicU64,
    total_us: AtomicU64,
    max_us: AtomicU64,
    histogram: [AtomicU64; BOUNDS_US.len()],
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct TimingSnapshot {
    pub samples: u64,
    pub total_us: u64,
    pub max_us: u64,
    pub histogram: [u64; BOUNDS_US.len()],
}

impl Timing {
    pub(super) fn record(&self, elapsed: Duration) {
        let us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
        self.histogram[BOUNDS_US.iter().position(|limit| us <= *limit).unwrap()]
            .fetch_add(1, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }
    fn snapshot(&self) -> TimingSnapshot {
        TimingSnapshot {
            samples: self.samples.load(Ordering::Relaxed),
            total_us: self.total_us.load(Ordering::Relaxed),
            max_us: self.max_us.load(Ordering::Relaxed),
            histogram: self.histogram.each_ref().map(|n| n.load(Ordering::Relaxed)),
        }
    }
}

#[derive(Default)]
pub(super) struct Counter(AtomicU64);

impl Counter {
    pub(super) fn add(&self, count: usize) {
        self.0.fetch_add(count as u64, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub(super) struct DownlinkForwarding {
    pub received: Counter,
    pub no_route: Counter,
    pub no_writer: Counter,
    pub pool_unavailable: Counter,
    pub oversize: Counter,
    pub queue_rejected: Counter,
    pub queued: Counter,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct DownlinkForwardingSnapshot {
    pub received: u64,
    pub no_route: u64,
    pub no_writer: u64,
    pub pool_unavailable: u64,
    pub oversize: u64,
    pub queue_rejected: u64,
    pub queued: u64,
}

#[derive(Default)]
pub(super) struct UdpDownlink {
    pub dequeued: Counter,
    pub recordizer_rejected: Counter,
    pub records_produced: Counter,
    pub encryption_rejected: Counter,
    pub records_sent: Counter,
    calls: Counter,
    datagrams_requested: Counter,
    datagrams_sent: Counter,
    partial_batches: Counter,
    send_errors: Counter,
    pub gso_batches: Counter,
    pub gso_datagrams: Counter,
    pub gso_fallbacks: Counter,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct UdpDownlinkSnapshot {
    pub dequeued: u64,
    pub recordizer_rejected: u64,
    pub records_produced: u64,
    pub encryption_rejected: u64,
    pub records_sent: u64,
    pub calls: u64,
    pub datagrams_requested: u64,
    pub datagrams_sent: u64,
    pub partial_batches: u64,
    pub send_errors: u64,
    #[serde(default)]
    pub gso_batches: u64,
    #[serde(default)]
    pub gso_datagrams: u64,
    #[serde(default)]
    pub gso_fallbacks: u64,
}

impl UdpDownlink {
    pub(super) fn note_send(&self, requested: usize, result: &io::Result<usize>) {
        self.calls.add(1);
        self.datagrams_requested.add(requested);
        match result {
            Ok(sent) => {
                self.datagrams_sent.add(*sent);
                if *sent < requested {
                    self.partial_batches.add(1);
                }
            }
            Err(_) => self.send_errors.add(1),
        }
    }
}

#[derive(Default)]
pub(super) struct TunMetrics {
    pub pool_wait: Timing,
    /// Time spent waiting after a producer found its handoff queue full.
    pub dispatch_wait: Timing,
    pub between_reads: Timing,
    pub kernel_read: Timing,
    pub udp_send: Timing,
    pub downlink_forwarding: DownlinkForwarding,
    pub udp_downlink: UdpDownlink,
    packets: AtomicU64,
    bytes: AtomicU64,
    pool_slots: AtomicU64,
    pool_budget_bytes: AtomicU64,
    reader_queue_peak: AtomicU64,
    writer_queue_peak: AtomicU64,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct TunSnapshot {
    pub packets: u64,
    pub bytes: u64,
    pub pool_slots: u64,
    pub pool_budget_bytes: u64,
    pub reader_queue_peak: u64,
    pub writer_queue_peak: u64,
    pub pool_wait: TimingSnapshot,
    pub dispatch_wait: TimingSnapshot,
    pub between_reads: TimingSnapshot,
    pub kernel_read: TimingSnapshot,
    pub udp_send: TimingSnapshot,
    #[serde(default)]
    pub downlink_forwarding: DownlinkForwardingSnapshot,
    #[serde(default)]
    pub udp_downlink: UdpDownlinkSnapshot,
    pub bucket_upper_us: [u64; BOUNDS_US.len()],
}

impl TunMetrics {
    pub(super) fn configure(&self, slots: usize, slot_bytes: usize) {
        self.pool_slots.store(slots as u64, Ordering::Relaxed);
        self.pool_budget_bytes
            .store(slots.saturating_mul(slot_bytes) as u64, Ordering::Relaxed);
    }
    pub(super) fn read_packet(&self, bytes: usize) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub(super) fn reader_depth(&self, depth: usize) {
        self.reader_queue_peak
            .fetch_max(depth as u64, Ordering::Relaxed);
    }
    pub(super) fn writer_depth(&self, depth: usize) {
        self.writer_queue_peak
            .fetch_max(depth as u64, Ordering::Relaxed);
    }
    pub(super) fn snapshot(&self) -> TunSnapshot {
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let forwarding = &self.downlink_forwarding;
        let udp = &self.udp_downlink;
        TunSnapshot {
            packets: get(&self.packets),
            bytes: get(&self.bytes),
            pool_slots: get(&self.pool_slots),
            pool_budget_bytes: get(&self.pool_budget_bytes),
            reader_queue_peak: get(&self.reader_queue_peak),
            writer_queue_peak: get(&self.writer_queue_peak),
            pool_wait: self.pool_wait.snapshot(),
            dispatch_wait: self.dispatch_wait.snapshot(),
            between_reads: self.between_reads.snapshot(),
            kernel_read: self.kernel_read.snapshot(),
            udp_send: self.udp_send.snapshot(),
            downlink_forwarding: DownlinkForwardingSnapshot {
                received: forwarding.received.get(),
                no_route: forwarding.no_route.get(),
                no_writer: forwarding.no_writer.get(),
                pool_unavailable: forwarding.pool_unavailable.get(),
                oversize: forwarding.oversize.get(),
                queue_rejected: forwarding.queue_rejected.get(),
                queued: forwarding.queued.get(),
            },
            udp_downlink: UdpDownlinkSnapshot {
                dequeued: udp.dequeued.get(),
                recordizer_rejected: udp.recordizer_rejected.get(),
                records_produced: udp.records_produced.get(),
                encryption_rejected: udp.encryption_rejected.get(),
                records_sent: udp.records_sent.get(),
                calls: udp.calls.get(),
                datagrams_requested: udp.datagrams_requested.get(),
                datagrams_sent: udp.datagrams_sent.get(),
                partial_batches: udp.partial_batches.get(),
                send_errors: udp.send_errors.get(),
                gso_batches: udp.gso_batches.get(),
                gso_datagrams: udp.gso_datagrams.get(),
                gso_fallbacks: udp.gso_fallbacks.get(),
            },
            bucket_upper_us: BOUNDS_US,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_send_counters_distinguish_retries_from_accepted_datagrams() {
        let metrics = TunMetrics::default();
        metrics.udp_downlink.note_send(5, &Ok(3));
        metrics.udp_downlink.note_send(2, &Ok(2));
        metrics
            .udp_downlink
            .note_send(1, &Err(io::ErrorKind::WouldBlock.into()));
        let udp = metrics.snapshot().udp_downlink;
        assert_eq!(udp.calls, 3);
        assert_eq!(udp.datagrams_requested, 8);
        assert_eq!(udp.datagrams_sent, 5);
        assert_eq!(udp.partial_batches, 1);
        assert_eq!(udp.send_errors, 1);
    }

    #[test]
    fn stages_count_only_explicit_samples_and_do_not_allocate_per_packet() {
        let m = TunMetrics::default();
        m.configure(512, 65535);
        m.read_packet(1200);
        m.read_packet(1280);
        m.pool_wait.record(Duration::from_micros(220));
        m.pool_wait.record(Duration::from_millis(6));
        m.kernel_read.record(Duration::from_secs(10));
        m.reader_depth(32);
        m.reader_depth(7);
        m.writer_depth(64);
        let s = m.snapshot();
        assert_eq!(
            (s.packets, s.bytes, s.pool_slots, s.pool_budget_bytes),
            (2, 2480, 512, 512 * 65535)
        );
        assert_eq!((s.reader_queue_peak, s.writer_queue_peak), (32, 64));
        assert_eq!(
            (
                s.pool_wait.samples,
                s.pool_wait.total_us,
                s.pool_wait.max_us
            ),
            (2, 6220, 6000)
        );
        assert_eq!(s.pool_wait.histogram.iter().sum::<u64>(), 2);
        assert_eq!(s.between_reads.samples, 0);
        assert_eq!(s.kernel_read.samples, 1);
    }
}
