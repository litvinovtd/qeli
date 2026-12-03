//! Watch delivery acknowledgements on the existing Linux TCP carrier.
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STALLED_FOR: Duration = Duration::from_secs(3);
pub(super) const PREPARE_BUDGET: Duration = Duration::from_secs(3);
pub(super) const RETRY_INTERVAL: Duration = Duration::from_secs(4);
pub(super) type SharedMonitor = Arc<Mutex<Monitor>>;

#[derive(Clone, Copy)]
struct Sample {
    acked: u64,
    unacked: u32,
    backoff: u8,
    rto_us: u32,
}

impl Sample {
    fn parse(bytes: &[u8]) -> Option<Self> {
        // Linux append-only tcp_info. Ignore closed sockets and truncated records.
        if *bytes.first()? != 1 {
            return None;
        }
        Some(Self {
            acked: u64::from_ne_bytes(bytes.get(120..128)?.try_into().ok()?),
            unacked: u32::from_ne_bytes(bytes.get(24..28)?.try_into().ok()?),
            backoff: *bytes.get(4)?,
            rto_us: u32::from_ne_bytes(bytes.get(8..12)?.try_into().ok()?),
        })
    }

    fn retransmitting(self) -> bool {
        self.unacked > 0 && self.backoff >= 4 && self.rto_us >= 3_000_000
    }
}

#[derive(Default)]
struct Window(Option<(u64, Instant)>);

impl Window {
    fn observe(&mut self, sample: Option<Sample>, now: Instant) -> Option<u64> {
        let Some(sample) = sample.filter(|row| row.retransmitting()) else {
            self.0 = None;
            return None;
        };
        match self.0 {
            Some((acked, since)) if acked == sample.acked => {
                (now.saturating_duration_since(since) >= STALLED_FOR).then_some(acked)
            }
            _ => {
                self.0 = Some((sample.acked, now));
                None
            }
        }
    }
}

pub(super) struct Monitor {
    socket: OwnedFd,
    window: Window,
}

impl Monitor {
    pub(super) fn shared(socket: OwnedFd) -> SharedMonitor {
        Arc::new(Mutex::new(Self {
            socket,
            window: Window::default(),
        }))
    }

    fn sample(&self) -> Option<Sample> {
        let mut bytes = [0; 128];
        Sample::parse(crate::transport_core::linux_tcp_info::read(
            self.socket.as_fd(),
            &mut bytes,
        )?)
    }
}

pub(super) struct Ticket {
    pub(super) slot: u32,
    monitor: SharedMonitor,
    acked: u64,
}

impl Ticket {
    pub(super) fn check(slot: u32, monitor: &SharedMonitor) -> Option<Self> {
        let mut state = crate::util::lock_or_recover(monitor, "tcp::ack_monitor");
        let sample = state.sample();
        let acked = state.window.observe(sample, Instant::now())?;
        Some(Self {
            slot,
            monitor: monitor.clone(),
            acked,
        })
    }

    pub(super) fn still_stalled(&self) -> bool {
        crate::util::lock_or_recover(&self.monitor, "tcp::ack_monitor")
            .sample()
            .is_some_and(|sample| sample.retransmitting() && sample.acked == self.acked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_ack_recovery_requires_unacked_data_backoff_and_no_ack_progress() {
        let now = Instant::now();
        let stalled = Sample {
            acked: 200,
            unacked: 1,
            backoff: 7,
            rto_us: 26_624_000,
        };
        let mut window = Window::default();
        assert_eq!(window.observe(Some(stalled), now), None);
        assert_eq!(window.observe(Some(stalled), now + STALLED_FOR), Some(200));
        let advanced = Sample {
            acked: 300,
            ..stalled
        };
        assert_eq!(window.observe(Some(advanced), now + STALLED_FOR), None);
        let idle = Sample {
            unacked: 0,
            ..stalled
        };
        assert_eq!(window.observe(Some(idle), now + 2 * STALLED_FOR), None);
        assert_eq!(window.observe(Some(stalled), now + 3 * STALLED_FOR), None);
        assert_eq!(window.observe(None, now + 4 * STALLED_FOR), None);
    }

    #[test]
    fn tcp_ack_recovery_accepts_only_complete_established_samples() {
        let mut bytes = [0; 128];
        assert!(Sample::parse(&bytes).is_none());
        bytes[0] = 1;
        bytes[4] = 7;
        bytes[8..12].copy_from_slice(&26_624_000u32.to_ne_bytes());
        bytes[24..28].copy_from_slice(&1u32.to_ne_bytes());
        bytes[120..128].copy_from_slice(&500u64.to_ne_bytes());
        assert!(Sample::parse(&bytes[..127]).is_none());
        assert!(Sample::parse(&bytes).unwrap().retransmitting());
    }
}
