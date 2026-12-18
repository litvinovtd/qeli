use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const WINDOW_SECONDS: usize = 60;

/// Profile-local rolling count, independent of which sessions are still open.
/// One-second buckets keep recording on the packet path lock-free.
pub(crate) struct RecentSessionDrops {
    started: Instant,
    buckets: [AtomicU64; WINDOW_SECONDS],
}

impl Default for RecentSessionDrops {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl RecentSessionDrops {
    fn second(&self) -> u32 {
        self.started.elapsed().as_secs().min(u64::from(u32::MAX)) as u32
    }

    fn record_at(&self, second: u32, count: u64) {
        let count = count.min(u64::from(u32::MAX)) as u32;
        // Pack epoch and count together so rotation cannot race with an increment.
        let _ = self.buckets[second as usize % WINDOW_SECONDS].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |bucket| {
                let epoch = (bucket >> 32) as u32;
                if epoch > second {
                    // This writer was paused while the slot rotated to a newer second.
                    return None;
                }
                let prior = if epoch == second { bucket as u32 } else { 0 };
                Some((u64::from(second) << 32) | u64::from(prior.saturating_add(count)))
            },
        );
    }

    fn last_minute_at(&self, second: u32) -> u64 {
        self.buckets
            .iter()
            .map(|bucket| bucket.load(Ordering::Relaxed))
            .filter(|&bucket| {
                second
                    .checked_sub((bucket >> 32) as u32)
                    .is_some_and(|age| age < WINDOW_SECONDS as u32)
            })
            .map(|bucket| u64::from(bucket as u32))
            .sum()
    }

    pub(crate) fn last_minute(&self) -> u64 {
        self.last_minute_at(self.second())
    }
}

/// Count the same events in the legacy session total and in its profile's window.
#[derive(Default)]
pub(crate) struct SessionDropCounter {
    total: AtomicU64,
    recent: Option<Arc<RecentSessionDrops>>,
}

impl SessionDropCounter {
    pub(crate) fn new(recent: Arc<RecentSessionDrops>) -> Self {
        Self {
            recent: Some(recent),
            ..Self::default()
        }
    }

    pub(crate) fn load(&self, order: Ordering) -> u64 {
        self.total.load(order)
    }

    pub(crate) fn record(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.total.fetch_add(count, Ordering::Relaxed);
        if let Some(recent) = &self.recent {
            recent.record_at(recent.second(), count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_expires_without_another_event() {
        let recent = RecentSessionDrops::default();
        recent.record_at(10, 81);
        recent.record_at(11, 3);
        assert_eq!(recent.last_minute_at(69), 84);
        assert_eq!(recent.last_minute_at(70), 3);
        assert_eq!(recent.last_minute_at(71), 0);
    }

    #[test]
    fn stale_writer_does_not_replace_a_rotated_bucket() {
        let recent = RecentSessionDrops::default();
        recent.record_at(1, 81);
        recent.record_at(61, 4);
        recent.record_at(1, 1);
        recent.record_at(61, 3);
        assert_eq!(recent.last_minute_at(61), 7);
    }

    #[test]
    fn disconnect_does_not_clear_recent_drops() {
        let recent = Arc::new(RecentSessionDrops::default());
        let first = SessionDropCounter::new(recent.clone());
        let second = SessionDropCounter::new(recent.clone());
        first.record(81);
        assert_eq!(first.load(Ordering::Relaxed), 81);
        drop(first);
        second.record(3);
        assert_eq!(second.load(Ordering::Relaxed), 3);
        assert_eq!(recent.last_minute(), 84);
    }
}
