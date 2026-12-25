//! TCP receive-to-TUN handoff losses, separate from later device write errors.
use portable_atomic::{AtomicU64, Ordering};
#[cfg(any(test, all(target_os = "linux", feature = "client")))]
use serde::Serialize;

#[derive(Clone, Copy)]
pub(crate) enum DownlinkDrop {
    PoolExhausted,
    QueueFull,
    Disconnected,
}

#[derive(Default)]
pub(crate) struct DownlinkCounters {
    pub(crate) pool: PoolPressure,
    pool_exhausted: AtomicU64,
    queue_full: AtomicU64,
    disconnected: AtomicU64,
}

// A miss counts a packet once, even if returning its input record immediately
// frees a slot. Recovery measures slot acquisition, before the TUN queue send.
#[derive(Default)]
pub(crate) struct PoolPressure {
    initial_misses: AtomicU64,
    recovered: AtomicU64,
    waits: AtomicU64,
    wait_us: AtomicU64,
    timeouts: AtomicU64,
    cancelled_waits: AtomicU64,
}

#[cfg(any(test, all(target_os = "linux", feature = "client")))]
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct PoolSnapshot {
    pub initial_misses: u64,
    pub recovered: u64,
    pub waits: u64,
    pub wait_us: u64,
    pub timeouts: u64,
    pub cancelled_waits: u64,
}

impl PoolPressure {
    pub(crate) fn miss(&self) {
        self.initial_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn recover(&self) {
        self.recovered.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn waited(&self, elapsed: std::time::Duration) {
        self.waits.fetch_add(1, Ordering::Relaxed);
        self.wait_us
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
    }

    pub(crate) fn timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn cancel(&self) {
        self.cancelled_waits.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(any(test, all(target_os = "linux", feature = "client")))]
    pub(crate) fn snapshot(&self) -> PoolSnapshot {
        PoolSnapshot {
            initial_misses: self.initial_misses.load(Ordering::Relaxed),
            recovered: self.recovered.load(Ordering::Relaxed),
            waits: self.waits.load(Ordering::Relaxed),
            wait_us: self.wait_us.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            cancelled_waits: self.cancelled_waits.load(Ordering::Relaxed),
        }
    }
}

// The Linux client's status writer consumes snapshots; native adapters only note losses.
#[cfg(any(test, all(target_os = "linux", feature = "client")))]
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct DownlinkSnapshot {
    pub total: u64,
    pub pool_exhausted: u64,
    pub queue_full: u64,
    pub disconnected: u64,
}

impl DownlinkCounters {
    pub(crate) fn note(&self, reason: DownlinkDrop) {
        match reason {
            DownlinkDrop::PoolExhausted => &self.pool_exhausted,
            DownlinkDrop::QueueFull => &self.queue_full,
            DownlinkDrop::Disconnected => &self.disconnected,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(any(test, all(target_os = "linux", feature = "client")))]
    pub(crate) fn snapshot(&self) -> DownlinkSnapshot {
        let pool_exhausted = self.pool_exhausted.load(Ordering::Relaxed);
        let queue_full = self.queue_full.load(Ordering::Relaxed);
        let disconnected = self.disconnected.load(Ordering::Relaxed);
        DownlinkSnapshot {
            total: pool_exhausted
                .saturating_add(queue_full)
                .saturating_add(disconnected),
            pool_exhausted,
            queue_full,
            disconnected,
        }
    }
}

#[cfg(test)]
mod tcp_downlink_counter_tests {
    use super::*;

    #[test]
    fn reasons_have_one_sampled_total_and_fresh_counters_start_empty() {
        let counters = DownlinkCounters::default();
        for reason in [
            DownlinkDrop::PoolExhausted,
            DownlinkDrop::QueueFull,
            DownlinkDrop::QueueFull,
            DownlinkDrop::Disconnected,
        ] {
            counters.note(reason);
        }
        assert_eq!(
            counters.snapshot(),
            DownlinkSnapshot {
                total: 4,
                pool_exhausted: 1,
                queue_full: 2,
                disconnected: 1,
            }
        );
        assert_eq!(
            DownlinkCounters::default().snapshot(),
            DownlinkSnapshot::default()
        );
    }
}
