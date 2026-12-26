//! Observable, bounded UDP socket-buffer policy shared by every client and the server.
//!
//! UDP has no receive-window autotuner.  A small kernel queue therefore drops datagrams
//! whenever the userspace receive task is descheduled briefly. Automatic requests start
//! at 2 MiB on the server and 4 MiB on clients. The controller measures the actual grant
//! and can grow it to 16 MiB within the socket budget. It never
//! shrinks a live socket and never reacts to wire sequence gaps: those may be real network
//! loss, which allocating local memory cannot repair.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use portable_atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;

mod receive;
use receive::ReceiveBufferRequest;

pub(crate) const SERVER_INITIAL_RECV_BYTES: u32 = 2 * 1024 * 1024;
pub(crate) const AUTO_INITIAL_RECV_BYTES: u32 = 4 * 1024 * 1024;
pub(crate) const AUTO_MAX_RECV_BYTES: u32 = 16 * 1024 * 1024;
/// Upper bound for an explicit per-socket override. Automatic mode deliberately has the
/// lower cap above; this larger limit only preserves an operator's ability to tune a known
/// high-bandwidth host without allowing a typo to request gigabytes from every worker.
pub(crate) const MAX_CONFIGURED_SOCKET_BUFFER_BYTES: u32 = 64 * 1024 * 1024;
#[cfg(any(all(target_os = "linux", feature = "server"), test))]
pub(crate) const MIN_AUTO_RECV_BYTES: u32 = 256 * 1024;
const AUTO_MIDDLE_RECV_BYTES: u32 = 8 * 1024 * 1024;
const TUNE_INTERVAL: Duration = Duration::from_secs(1);
// A receive queue should absorb at least this much of the measured wire rate.  This is a
// latency budget, not a fixed byte size: at 100 Mbit/s it is ~625 KiB, at 700 Mbit/s ~4.4 MiB.
const MIN_STALL_BUDGET: Duration = Duration::from_millis(50);

/// Why a packet was discarded inside our own process.  One number for all of these was
/// actively misleading: "pool exhausted" means the allocation ceiling is too low, "queue
/// full" means the consumer is too slow, and "oversize"/"unsupported" are not congestion at
/// all.  The same figure in a log used to admit mutually exclusive readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InternalDrop {
    /// Every bounded record allocation is still in flight.
    PoolExhausted,
    /// The bounded hand-off queue to the consumer is full — real congestion.
    QueueFull,
    /// The packet does not fit the tunnel MTU or a pool slot.
    Oversize,
    /// Not an inner packet we forward (currently: anything but IPv4).
    #[cfg(any(feature = "client", test))]
    Unsupported,
    /// The TUN device itself refused the write with `EAGAIN`/`ENOBUFS`.
    #[cfg(any(feature = "client", test))]
    TunWrite,
}

/// Diagnostic metadata changes only on path commits; packet accounting uses atomics.
#[derive(Debug, Default)]
pub(crate) struct UdpPathCounters {
    state: std::sync::Mutex<UdpPathState>,
    records: AtomicU64,
    fragments: AtomicU64,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct UdpPathState {
    pub inner_mtu: u32,
    pub udp_payload_budget: usize,
    pub data_frag: bool,
    pub estimate: &'static str,
    pub fallback_reason: Option<&'static str>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct UdpPathSnapshot {
    pub path: UdpPathState,
    /// Encrypted-record split attempts, including retries/control records; not IP packets.
    pub fragmented_records: u64,
    /// Created DATA_FRAG fragments, not an assertion of carrier delivery.
    pub fragments_created: u64,
}
impl UdpPathCounters {
    #[cfg(any(feature = "client", test))]
    pub(crate) fn set(
        &self,
        inner_mtu: u32,
        udp_payload_budget: usize,
        data_frag: bool,
        estimate: &'static str,
        fallback_reason: Option<&'static str>,
    ) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = UdpPathState {
            inner_mtu,
            udp_payload_budget,
            data_frag,
            estimate,
            fallback_reason,
        };
    }
    pub(crate) fn note_fragmentation(&self, count: usize) {
        if count > 1 {
            self.records.fetch_add(1, Ordering::Relaxed);
            self.fragments.fetch_add(count as u64, Ordering::Relaxed);
        }
    }
    pub(crate) fn snapshot(&self) -> UdpPathSnapshot {
        UdpPathSnapshot {
            path: *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            fragmented_records: self.records.load(Ordering::Relaxed),
            fragments_created: self.fragments.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct UdpBufferCounters {
    pub path: UdpPathCounters,
    pub recordizer: Arc<crate::protocol::recordizer::ReassemblyCounters>,
    pub kernel_drops: AtomicU64,
    pub mux_inplace_records: AtomicU64,
    /// Sum of the five reason counters below; kept as-is so existing consumers (FFI, JNI,
    /// the mobile UIs) keep reporting the same total.
    pub internal_drops: AtomicU64,
    pub pool_exhausted_drops: AtomicU64,
    pub queue_full_drops: AtomicU64,
    pub oversize_drops: AtomicU64,
    pub unsupported_drops: AtomicU64,
    pub tun_write_drops: AtomicU64,
    pub grow_events: AtomicU64,
    pub granted_recv_bytes: AtomicU64,
    pub receive_queue: Arc<super::receive_queue::QueueCounters>,
    next_socket_id: AtomicU64,
    sockets: std::sync::Mutex<BTreeMap<u64, UdpSocketBufferSnapshot>>,
}

/// Metadata only. Raw OS accounting and normalized requests are deliberately separate;
/// failed getsockopt is null, never a fabricated successful grant. No addresses or keys.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct UdpSocketBufferSnapshot {
    pub label: String,
    pub mode: &'static str,
    pub socket_inode: Option<u64>,
    pub requested_receive_bytes: u32,
    pub requested_send_bytes: u32,
    pub auto_receive_cap_bytes: u32,
    pub receive_os_bytes: Option<usize>,
    pub send_os_bytes: Option<usize>,
    pub receive_normalized_bytes: Option<usize>,
    pub send_normalized_bytes: Option<usize>,
    pub receive_clamped: Option<bool>,
    pub send_clamped: Option<bool>,
    pub accounting: &'static str,
    pub receive_set_method: &'static str,
    pub receive_force_error: Option<i32>,
    pub receive_budget_limited: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UdpBufferSnapshot {
    pub path: UdpPathSnapshot,
    pub recordizer: crate::protocol::recordizer::ReassemblySnapshot,
    pub kernel_drops: u64,
    pub mux_inplace_records: u64,
    pub internal_drops: u64,
    pub pool_exhausted_drops: u64,
    pub queue_full_drops: u64,
    pub oversize_drops: u64,
    pub unsupported_drops: u64,
    pub tun_write_drops: u64,
    pub grow_events: u64,
    pub granted_recv_bytes: u64,
    pub receive_queue: super::receive_queue::QueueSnapshot,
}

impl UdpBufferCounters {
    // The socket list is consumed by Linux CLI status/control and by socket tests,
    // not by the portable FFI diagnostics ABI.
    #[cfg(any(
        test,
        all(target_os = "linux", any(feature = "client", feature = "server"))
    ))]
    pub(crate) fn socket_diagnostics(&self) -> Vec<UdpSocketBufferSnapshot> {
        self.sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
    pub(crate) fn snapshot(&self) -> UdpBufferSnapshot {
        UdpBufferSnapshot {
            path: self.path.snapshot(),
            recordizer: self.recordizer.snapshot(),
            kernel_drops: self.kernel_drops.load(Ordering::Relaxed),
            mux_inplace_records: self.mux_inplace_records.load(Ordering::Relaxed),
            internal_drops: self.internal_drops.load(Ordering::Relaxed),
            pool_exhausted_drops: self.pool_exhausted_drops.load(Ordering::Relaxed),
            queue_full_drops: self.queue_full_drops.load(Ordering::Relaxed),
            oversize_drops: self.oversize_drops.load(Ordering::Relaxed),
            unsupported_drops: self.unsupported_drops.load(Ordering::Relaxed),
            tun_write_drops: self.tun_write_drops.load(Ordering::Relaxed),
            grow_events: self.grow_events.load(Ordering::Relaxed),
            granted_recv_bytes: self.granted_recv_bytes.load(Ordering::Relaxed),
            receive_queue: self.receive_queue.snapshot(),
        }
    }

    pub(crate) fn note_internal_drop(&self, reason: InternalDrop) {
        self.internal_drops.fetch_add(1, Ordering::Relaxed);
        let reason = match reason {
            InternalDrop::PoolExhausted => &self.pool_exhausted_drops,
            InternalDrop::QueueFull => &self.queue_full_drops,
            InternalDrop::Oversize => &self.oversize_drops,
            #[cfg(any(feature = "client", test))]
            InternalDrop::Unsupported => &self.unsupported_drops,
            #[cfg(any(feature = "client", test))]
            InternalDrop::TunWrite => &self.tun_write_drops,
        };
        reason.fetch_add(1, Ordering::Relaxed);
    }

    /// Hand one reason to a component that has no other business knowing about UDP buffers —
    /// notably the TUN writer thread, whose `EAGAIN`/`ENOBUFS` drops were counted nowhere.
    #[cfg(any(feature = "client", test))]
    pub(crate) fn sink(self: &Arc<Self>, reason: InternalDrop) -> DropSink {
        DropSink {
            counters: Arc::clone(self),
            reason,
        }
    }
}

#[derive(Debug, Clone)]
#[cfg(any(feature = "client", test))]
pub(crate) struct DropSink {
    counters: Arc<UdpBufferCounters>,
    reason: InternalDrop,
}

#[cfg(any(feature = "client", test))]
impl DropSink {
    pub(crate) fn note(&self) {
        self.counters.note_internal_drop(self.reason);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct UdpBufferPolicy {
    pub send_bytes: u32,
    pub receive_bytes: u32,
    /// True only when `recv_buffer_size` was absent.  An explicit number is a fixed manual
    /// override and `0` keeps the OS default exactly as before.
    pub automatic_receive: bool,
    /// Linux auto clients reserve dynamically. Server sockets already have a
    /// per-socket share of the aggregate plan in `max_receive_bytes`.
    pub client: bool,
    pub max_receive_bytes: u32,
}

/// Process-wide server allocation derived from currently available RAM and the exact number
/// of SO_REUSEPORT sockets. Linux accounts both SO_RCVBUF and SO_SNDBUF at roughly twice the
/// user request, so the planner works in kernel-accounted bytes and leaves 7/8 of available
/// memory to the TUN queues, sessions, crypto and the OS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg(any(all(target_os = "linux", feature = "server"), test))]
pub(crate) struct AggregateUdpBudgetPlan {
    pub auto_initial_recv_bytes: u32,
    pub auto_max_recv_bytes: u32,
    pub budget_bytes: u64,
    pub socket_count: usize,
    pub auto_socket_count: usize,
}

#[cfg(any(all(target_os = "linux", feature = "server"), test))]
pub(crate) fn plan_aggregate_udp_budget(
    available_memory_bytes: u64,
    socket_count: usize,
    auto_socket_count: usize,
    reserved_kernel_bytes: u64,
) -> Result<AggregateUdpBudgetPlan, String> {
    let budget = available_memory_bytes / 8;
    if socket_count == 0 {
        return Ok(AggregateUdpBudgetPlan {
            budget_bytes: budget,
            ..Default::default()
        });
    }
    if reserved_kernel_bytes > budget {
        return Err(format!(
            "configured UDP socket buffers reserve {} MiB, above the safe aggregate budget {} MiB (12.5% of currently available RAM); lower perf.udp buffers or tun.queues",
            reserved_kernel_bytes / 1024 / 1024,
            budget / 1024 / 1024
        ));
    }
    let per_auto_user_bytes = if auto_socket_count == 0 {
        0
    } else {
        // Linux doubles the value for bookkeeping. Budget the maximum every automatic
        // controller may reach simultaneously, not merely its initial request.
        (budget - reserved_kernel_bytes) / auto_socket_count as u64 / 2
    };
    if auto_socket_count > 0 && per_auto_user_bytes < u64::from(MIN_AUTO_RECV_BYTES) {
        return Err(format!(
            "{} automatic UDP sockets would receive only {} KiB each under the safe aggregate memory budget; lower tun.queues/listener count or set an explicit reviewed buffer size",
            auto_socket_count,
            per_auto_user_bytes / 1024
        ));
    }
    let maximum = per_auto_user_bytes
        .min(u64::from(AUTO_MAX_RECV_BYTES))
        .min(u64::from(u32::MAX)) as u32;
    Ok(AggregateUdpBudgetPlan {
        auto_initial_recv_bytes: SERVER_INITIAL_RECV_BYTES.min(maximum),
        auto_max_recv_bytes: maximum,
        budget_bytes: budget,
        socket_count,
        auto_socket_count,
    })
}

pub(crate) struct UdpBufferController {
    label: String,
    policy: UdpBufferPolicy,
    counters: Arc<UdpBufferCounters>,
    requested_recv_bytes: u32,
    granted_recv_bytes: u32,
    bytes_in_window: u64,
    smoothed_bytes_per_second: u64,
    pressure: ReceivePressure,
    last_tick: Instant,
    socket_inode: Option<u64>,
    last_kernel_drops: Option<u64>,
    socket_id: u64,
    receive_request: ReceiveBufferRequest,
    retry_growth_until: Option<Instant>,
}

impl UdpBufferController {
    pub(crate) fn configure(
        socket: &UdpSocket,
        mut policy: UdpBufferPolicy,
        counters: Arc<UdpBufferCounters>,
        label: impl Into<String>,
    ) -> Self {
        let label = label.into();
        policy.max_receive_bytes = policy
            .max_receive_bytes
            .max(policy.receive_bytes)
            .min(AUTO_MAX_RECV_BYTES);
        policy.automatic_receive &= policy.receive_bytes > 0;

        let socket_ref = socket2::SockRef::from(socket);
        if policy.send_bytes > 0 {
            if let Err(error) = socket_ref.set_send_buffer_size(policy.send_bytes as usize) {
                log::warn!(
                    "{label}: could not request UDP SO_SNDBUF={}: {error}; using kernel value",
                    policy.send_bytes
                );
            }
        }
        let mut receive_request = ReceiveBufferRequest::new(&socket_ref, policy);
        let requested_recv_bytes = receive_request
            .request(&socket_ref, policy.receive_bytes, &label)
            .unwrap_or_else(|| {
                if policy.receive_bytes == 0 {
                    0
                } else {
                    effective_receive_bytes(&socket_ref)
                        .unwrap_or(0)
                        .min(u32::MAX as usize) as u32
                }
            });

        let granted = effective_receive_bytes(&socket_ref).unwrap_or(0);
        counters
            .granted_recv_bytes
            .fetch_add(granted as u64, Ordering::Relaxed);
        let mode = if policy.automatic_receive {
            "auto"
        } else if policy.receive_bytes == 0 {
            "os-default"
        } else {
            "fixed"
        };
        if granted > 0 {
            log::info!(
                "{label}: UDP receive buffer mode={mode}, requested={} KiB, granted={} KiB{}",
                requested_recv_bytes / 1024,
                granted / 1024,
                if policy.automatic_receive {
                    format!(", auto cap={} KiB", policy.max_receive_bytes / 1024)
                } else {
                    String::new()
                }
            );
            if requested_recv_bytes > 0 && granted < requested_recv_bytes as usize {
                log::warn!(
                    "{label}: UDP receive buffer was capped by the OS (requested {} KiB, granted {} KiB)",
                    requested_recv_bytes / 1024,
                    granted / 1024
                );
            }
        }

        let socket_inode = socket_inode(socket);
        // Establish the baseline before the first one-second sample. Otherwise drops that
        // happen during that first (and often busiest) second become the baseline and vanish
        // from both the counter and the grow decision.
        let last_kernel_drops = socket_inode
            .and_then(read_udp_socket_queue)
            .map(|sample| sample.drops);

        let socket_id = counters.next_socket_id.fetch_add(1, Ordering::Relaxed);
        let mut controller = Self {
            label,
            policy,
            counters,
            requested_recv_bytes,
            granted_recv_bytes: granted.min(u32::MAX as usize) as u32,
            bytes_in_window: 0,
            smoothed_bytes_per_second: 0,
            pressure: ReceivePressure::default(),
            last_tick: Instant::now(),
            socket_inode,
            last_kernel_drops,
            socket_id,
            receive_request,
            retry_growth_until: None,
        };
        controller.refresh_diagnostics(&socket_ref);
        controller
    }

    #[cfg(all(
        feature = "client",
        feature = "experimental-roaming",
        any(unix, windows)
    ))]
    pub(crate) async fn configure_candidate(
        socket: &UdpSocket,
        policy: UdpBufferPolicy,
        counters: Arc<UdpBufferCounters>,
        label: impl Into<String>,
        previous: &Self,
    ) -> Self {
        let mut controller = Self::configure(socket, policy, counters, label);
        #[cfg(target_os = "linux")]
        controller.finish_registration(socket).await;
        controller.warm_start_from(socket, previous);
        controller
    }

    // Only on a contended Linux client start. No lock is held across an await.
    // The timer continues the retry if another process stalls during startup.
    #[cfg(all(target_os = "linux", feature = "client"))]
    pub(crate) async fn finish_registration(&mut self, socket: &UdpSocket) {
        for delay in [1u64, 2, 4, 8, 16] {
            if !self.receive_request.registration_pending() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(
                delay + rand::random::<u64>() % (delay + 1),
            ))
            .await;
            self.retry_registration(socket);
        }
    }

    #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
    fn retry_registration(&mut self, socket: &UdpSocket) {
        if let Some(desired) = self.receive_request.retry_registration().filter(|v| *v > 0) {
            let reference = socket2::SockRef::from(socket);
            // Once active, even a deferred handover uses the ordinary memory ceiling.
            if let Some(requested) = self
                .receive_request
                .request(&reference, desired, &self.label)
            {
                self.requested_recv_bytes = requested;
            }
            self.refresh_diagnostics(&reference);
        }
    }

    /// Seed before receive/BIND and refresh immediately before COMMIT. Explicit
    /// fixed/OS-default policies stay unchanged. The overlap request is bounded
    /// by the shared process memory budget and never shrinks the working queue.
    #[cfg(all(
        feature = "client",
        feature = "experimental-roaming",
        any(unix, windows)
    ))]
    pub(crate) fn warm_start_from(&mut self, socket: &UdpSocket, previous: &Self) {
        if !self.policy.automatic_receive || !previous.policy.automatic_receive {
            return;
        }
        let desired = previous
            .granted_recv_bytes
            .max(self.requested_recv_bytes)
            .min(self.policy.max_receive_bytes);
        let reference = socket2::SockRef::from(socket);
        if desired > self.granted_recv_bytes {
            if let Some(requested) =
                self.receive_request
                    .request_handover(&reference, desired, &self.label)
            {
                self.requested_recv_bytes = requested;
            }
        }
        self.smoothed_bytes_per_second = self
            .smoothed_bytes_per_second
            .max(previous.smoothed_bytes_per_second);
        self.refresh_diagnostics(&reference);
        log::info!("{}: UDP candidate warm start requested {} KiB, granted {} KiB before path commit (active {} KiB)",
            self.label, desired / 1024, self.granted_recv_bytes / 1024, previous.granted_recv_bytes / 1024);
    }

    #[cfg(all(
        feature = "client",
        feature = "experimental-roaming",
        any(unix, windows)
    ))]
    pub(crate) fn relabel(&mut self, socket: &UdpSocket, label: &str) {
        self.label = label.to_owned();
        self.refresh_diagnostics(&socket2::SockRef::from(socket));
    }

    pub(crate) fn note_receive(&mut self, bytes: usize) {
        self.bytes_in_window = self.bytes_in_window.saturating_add(bytes as u64);
    }

    #[cfg(any(feature = "client", test))]
    pub(crate) fn note_internal_drop(&self, reason: InternalDrop) {
        self.counters.note_internal_drop(reason);
    }

    /// The interval owns the cadence. Adjacent wakes can straddle the deadline
    /// (e.g. 1001 ms then 999 ms) without missing a sampling window.
    pub(crate) fn timer() -> tokio::time::Interval {
        let start = tokio::time::Instant::now() + TUNE_INTERVAL;
        let mut timer = tokio::time::interval_at(start, TUNE_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer
    }

    /// Poll local evidence and, if the implicit policy needs it, grow one rung.  This method
    /// is intentionally synchronous and cheap: two getsockopt calls plus `/proc` reads
    /// per second on Linux/Android, and no filesystem work on other platforms.
    pub(crate) fn tick(
        &mut self,
        socket: &UdpSocket,
        due: tokio::time::Instant,
        received_total: Option<u64>,
    ) {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_tick);
        self.last_tick = now;
        #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
        if self.receive_request.registration_pending() {
            self.retry_registration(socket);
        }
        // Read back even fixed/OS-default sockets. A system limit is not evidence of
        // the value actually granted, and a read error must not leave stale grants.
        let socket_ref = socket2::SockRef::from(socket);
        let receive_os_bytes = self.refresh_diagnostics(&socket_ref);

        let elapsed_ms = elapsed.as_millis().max(1);
        let sample_rate = ((u128::from(self.bytes_in_window) * 1000) / elapsed_ms)
            .min(u128::from(u64::MAX)) as u64;
        self.bytes_in_window = 0;
        self.smoothed_bytes_per_second = if self.smoothed_bytes_per_second == 0 {
            sample_rate
        } else {
            // Fast enough to follow a new speed tier, slow enough not to react to one burst.
            self.smoothed_bytes_per_second
                .saturating_mul(3)
                .saturating_add(sample_rate)
                / 4
        };

        let (kernel_drop_delta, rx_queue) = self.poll_kernel_queue();
        let high_occupancy = receive_queue_near_capacity(rx_queue, receive_os_bytes);
        let stall_budget = stall_budget(now, due.into_std());
        // After idle, protect the first active server window from a stale low average.
        let rate = if sample_rate == 0 {
            0
        } else if self.policy.client {
            self.smoothed_bytes_per_second
        } else {
            self.smoothed_bytes_per_second.max(sample_rate)
        };
        let required = (u128::from(rate) * stall_budget.as_millis()) / 1000;
        let required = required.min(u128::from(u32::MAX)) as u32;

        let granted = self.granted_recv_bytes;
        if kernel_drop_delta > 0 && self.policy.client && self.policy.automatic_receive {
            self.retry_growth_until = Some(now + Duration::from_secs(10));
        }
        let retry = self.retry_growth_until.is_some_and(|until| now < until);
        let rung = self.requested_recv_bytes.min(granted);
        if self.pressure.defer_growth(
            received_total,
            rx_queue,
            receive_os_bytes,
            kernel_drop_delta,
            granted,
        ) || !growth_needed(
            self.policy.automatic_receive,
            rung,
            self.policy.max_receive_bytes,
            kernel_drop_delta.max(u64::from(retry)),
            high_occupancy,
            required,
            granted,
        ) {
            return;
        }

        let next = next_rung(rung, self.policy.max_receive_bytes);
        if next <= rung {
            return;
        }
        let socket_ref = socket2::SockRef::from(socket);
        let attempted = self.receive_request.request(&socket_ref, next, &self.label);
        if let Some(requested) = attempted {
            self.requested_recv_bytes = requested;
        }
        self.refresh_diagnostics(&socket_ref);
        if self.granted_recv_bytes >= next {
            self.retry_growth_until = None;
        }
        if attempted.is_none() {
            return;
        }
        let effective = self.granted_recv_bytes as usize;
        if granted > 0 && effective > granted as usize {
            self.counters.grow_events.fetch_add(1, Ordering::Relaxed);
        }
        log::info!(
            "{}: UDP receive-buffer auto-grow requested {} KiB, granted {} (reason: {}, rate={} Mbit/s, local kernel drops +{})",
            self.label,
            self.requested_recv_bytes / 1024,
            if effective > 0 { format!("{} KiB", effective / 1024) } else { "unknown".to_string() },
            if kernel_drop_delta > 0 {
                "kernel overflow"
            } else if retry {
                "recent kernel overflow"
            } else if high_occupancy {
                "kernel receive queue near capacity"
            } else {
                "measured rate/stall budget"
            },
            rate.saturating_mul(8) / 1_000_000,
            kernel_drop_delta
        );
    }

    fn refresh_diagnostics(&mut self, socket: &socket2::SockRef<'_>) -> usize {
        let mut state = socket_buffer_snapshot(
            &self.label,
            self.policy,
            self.requested_recv_bytes,
            self.socket_inode,
            socket.recv_buffer_size().ok(),
            socket.send_buffer_size().ok(),
        );
        state.receive_set_method = self.receive_request.method();
        state.receive_force_error = self.receive_request.force_error();
        state.receive_budget_limited = self.receive_request.budget_limited();
        let old = self.granted_recv_bytes;
        let actual = state
            .receive_normalized_bytes
            .unwrap_or(0)
            .min(u32::MAX as usize) as u32;
        if actual >= old {
            self.counters
                .granted_recv_bytes
                .fetch_add(u64::from(actual - old), Ordering::Relaxed);
        } else {
            self.counters
                .granted_recv_bytes
                .fetch_sub(u64::from(old - actual), Ordering::Relaxed);
        }
        self.receive_request.observe_grant(
            state
                .receive_normalized_bytes
                .map(|n| n.min(u32::MAX as usize) as u32),
        );
        self.granted_recv_bytes = actual;
        let mut sockets = self
            .counters
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = sockets.get(&self.socket_id) != Some(&state);
        if changed {
            log::info!(
                "UDP socket buffers: {}",
                serde_json::to_string(&state).expect("socket metadata serialize")
            );
            if state.receive_os_bytes.is_none() || state.send_os_bytes.is_none() {
                log::warn!("{}: UDP buffer readback unavailable; unknown sizes are null, not requested values", self.label);
            }
            if state.receive_clamped == Some(true) || state.send_clamped == Some(true) {
                log::warn!("{}: OS limited UDP socket buffers; see requested/actual diagnostics and host rmem_max/wmem_max. Qeli does not change system limits", self.label);
            }
        }
        let receive_os_bytes = state.receive_os_bytes.unwrap_or(0);
        sockets.insert(self.socket_id, state);
        receive_os_bytes
    }

    fn poll_kernel_queue(&mut self) -> (u64, Option<usize>) {
        let Some(sample) = self.socket_inode.and_then(read_udp_socket_queue) else {
            return (0, None);
        };
        let total = sample.drops;
        let delta = self
            .last_kernel_drops
            .map_or(0, |previous| total.saturating_sub(previous));
        self.last_kernel_drops = Some(total);
        if delta > 0 {
            self.counters
                .kernel_drops
                .fetch_add(delta, Ordering::Relaxed);
            log::warn!(
                "{}: UDP kernel receive queue dropped {} datagram(s) (socket total {})",
                self.label,
                delta,
                total
            );
        }
        (delta, sample.receive_bytes)
    }
}

impl Drop for UdpBufferController {
    fn drop(&mut self) {
        self.counters
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.socket_id);
        self.counters
            .granted_recv_bytes
            .fetch_sub(self.granted_recv_bytes as u64, Ordering::Relaxed);
    }
}

fn stall_budget(now: Instant, due: Instant) -> Duration {
    MIN_STALL_BUDGET.max(now.saturating_duration_since(due).saturating_mul(2))
}

#[derive(Default)]
struct ReceivePressure {
    last_received: u64,
    busy_last: bool,
}

impl ReceivePressure {
    /// A busy server queue can absorb extra memory as latency. Wait for two
    /// clear samples before growing on rate alone. Use the existing per-socket
    /// dispatch counter so that this costs nothing in the datagram loop.
    fn defer_growth(
        &mut self,
        received_total: Option<u64>,
        queued: Option<usize>,
        raw_capacity: usize,
        drops: u64,
        granted: u32,
    ) -> bool {
        let Some(total) = received_total else {
            return false;
        };
        let received = total.saturating_sub(self.last_received);
        self.last_received = total;
        let Some(bytes) = queued.filter(|_| raw_capacity > 0) else {
            self.busy_last = false;
            return false;
        };
        let busy = bytes >= raw_capacity.div_ceil(8);
        let recently_busy = busy || self.busy_last;
        self.busy_last = busy;
        // Allow the first step to 4 MiB for throughput. At least one local
        // drop per 200 received datagrams also overrides a persistent backlog.
        recently_busy && granted >= AUTO_INITIAL_RECV_BYTES && drops.saturating_mul(200) < received
    }
}

fn next_rung(current: u32, maximum: u32) -> u32 {
    let candidate = if current < AUTO_INITIAL_RECV_BYTES {
        AUTO_INITIAL_RECV_BYTES
    } else if current < AUTO_MIDDLE_RECV_BYTES {
        AUTO_MIDDLE_RECV_BYTES
    } else {
        AUTO_MAX_RECV_BYTES
    };
    candidate.min(maximum)
}

fn growth_needed(
    automatic: bool,
    requested: u32,
    maximum: u32,
    kernel_drop_delta: u64,
    high_occupancy: bool,
    required: u32,
    granted: u32,
) -> bool {
    automatic
        && requested < maximum
        && (kernel_drop_delta > 0 || high_occupancy || required > granted.saturating_mul(3) / 4)
}

fn receive_queue_near_capacity(queued: Option<usize>, raw_capacity: usize) -> bool {
    // Both Linux rx_queue and raw SO_RCVBUF include socket buffer accounting overhead.
    raw_capacity > 0 && queued.is_some_and(|bytes| bytes >= raw_capacity - raw_capacity / 4)
}

fn effective_receive_bytes(socket: &socket2::SockRef<'_>) -> std::io::Result<usize> {
    let raw = socket.recv_buffer_size()?;
    Ok(normalize_os_bytes(raw))
}

fn normalize_os_bytes(raw: usize) -> usize {
    // Linux accounts bookkeeping by reporting twice the user-visible SO_RCVBUF request.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return raw / 2;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    return raw;
}

fn socket_buffer_snapshot(
    label: &str,
    policy: UdpBufferPolicy,
    requested_receive: u32,
    inode: Option<u64>,
    receive: Option<usize>,
    send: Option<usize>,
) -> UdpSocketBufferSnapshot {
    let receive_normalized = receive.map(normalize_os_bytes);
    let send_normalized = send.map(normalize_os_bytes);
    UdpSocketBufferSnapshot {
        label: label.to_string(),
        mode: if policy.automatic_receive {
            "auto"
        } else if policy.receive_bytes == 0 {
            "os-default"
        } else {
            "fixed"
        },
        receive_set_method: if requested_receive == 0 {
            "os-default"
        } else {
            "standard"
        },
        receive_force_error: None,
        receive_budget_limited: false,
        socket_inode: inode,
        requested_receive_bytes: requested_receive,
        requested_send_bytes: policy.send_bytes,
        auto_receive_cap_bytes: if policy.automatic_receive {
            policy.max_receive_bytes
        } else {
            0
        },
        receive_os_bytes: receive,
        send_os_bytes: send,
        receive_normalized_bytes: receive_normalized,
        send_normalized_bytes: send_normalized,
        receive_clamped: receive_normalized
            .map(|n| requested_receive > 0 && n < requested_receive as usize),
        send_clamped: send_normalized
            .map(|n| policy.send_bytes > 0 && n < policy.send_bytes as usize),
        accounting: if cfg!(any(target_os = "linux", target_os = "android")) {
            "linux_raw_divided_by_two"
        } else {
            "os_readback"
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn socket_inode(socket: &UdpSocket) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let link = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).ok()?;
    let text = link.to_string_lossy();
    text.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn socket_inode(_socket: &UdpSocket) -> Option<u64> {
    None
}

#[derive(Debug, PartialEq, Eq)]
struct KernelQueueSample {
    drops: u64,
    receive_bytes: Option<usize>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_udp_socket_queue(inode: u64) -> Option<KernelQueueSample> {
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        let Ok(table) = std::fs::read_to_string(path) else {
            continue;
        };
        if let Some(sample) = parse_proc_udp_queue(&table, inode) {
            return Some(sample);
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_udp_socket_queue(_inode: u64) -> Option<KernelQueueSample> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_proc_udp_queue(table: &str, wanted_inode: u64) -> Option<KernelQueueSample> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let inode = fields.get(9)?.parse::<u64>().ok()?;
        if inode != wanted_inode {
            return None;
        }
        let receive_bytes = fields
            .get(4)
            .and_then(|queues| queues.split_once(':'))
            .and_then(|(_, receive)| usize::from_str_radix(receive, 16).ok());
        Some(KernelQueueSample {
            drops: fields.last()?.parse().ok()?,
            receive_bytes,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(automatic: bool, receive_bytes: u32) -> UdpBufferPolicy {
        UdpBufferPolicy {
            send_bytes: 262144,
            receive_bytes,
            automatic_receive: automatic,
            client: false,
            max_receive_bytes: AUTO_MAX_RECV_BYTES,
        }
    }

    #[test]
    fn failed_readback_is_unknown_never_the_requested_grant() {
        let value = socket_buffer_snapshot(
            "test",
            test_policy(true, AUTO_INITIAL_RECV_BYTES),
            AUTO_MIDDLE_RECV_BYTES,
            None,
            None,
            None,
        );
        let json = serde_json::to_value(value).unwrap();
        assert!(json["receive_os_bytes"].is_null());
        assert!(json["receive_normalized_bytes"].is_null());
        assert!(json["send_os_bytes"].is_null());
        assert!(json["receive_clamped"].is_null());
        assert_eq!(json["requested_receive_bytes"], AUTO_MIDDLE_RECV_BYTES);
    }

    #[test]
    fn socket_diagnostics_keep_raw_normalized_and_manual_zero_distinct() {
        let value = socket_buffer_snapshot(
            "test",
            test_policy(false, 0),
            0,
            Some(42),
            Some(212992),
            Some(212992),
        );
        assert_eq!(value.mode, "os-default");
        assert_eq!(value.auto_receive_cap_bytes, 0);
        assert_eq!(value.receive_os_bytes, Some(212992));
        assert_eq!(
            value.receive_normalized_bytes,
            Some(normalize_os_bytes(212992))
        );
        assert_eq!(value.receive_clamped, Some(false));
        let fixed = socket_buffer_snapshot(
            "fixed",
            test_policy(false, AUTO_INITIAL_RECV_BYTES),
            AUTO_INITIAL_RECV_BYTES,
            None,
            Some(425984),
            Some(212992),
        );
        assert_eq!(fixed.mode, "fixed");
        assert_eq!(fixed.receive_clamped, Some(true));
        assert_eq!(fixed.send_clamped, Some(true));
    }

    #[tokio::test]
    async fn live_socket_diagnostics_match_getsockopt_and_disappear_on_drop() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let counters = Arc::new(UdpBufferCounters::default());
        let controller = UdpBufferController::configure(
            &socket,
            test_policy(false, 0),
            counters.clone(),
            "test",
        );
        let value = counters.socket_diagnostics();
        assert_eq!(value.len(), 1);
        let reference = socket2::SockRef::from(&socket);
        assert_eq!(
            value[0].receive_os_bytes,
            Some(reference.recv_buffer_size().unwrap())
        );
        assert_eq!(
            value[0].send_os_bytes,
            Some(reference.send_buffer_size().unwrap())
        );
        assert_eq!(
            counters.snapshot().granted_recv_bytes,
            value[0].receive_normalized_bytes.unwrap() as u64
        );
        drop(controller);
        assert!(counters.socket_diagnostics().is_empty());
        assert_eq!(counters.snapshot().granted_recv_bytes, 0);
    }

    #[test]
    fn udp_path_diagnostics_keep_metadata_and_fragment_creation_distinct_from_loss() {
        let counters = UdpBufferCounters::default();
        counters
            .path
            .set(1400, 548, true, "fallback", Some("probe_disabled"));
        counters.path.note_fragmentation(1);
        counters.path.note_fragmentation(3);
        let before = counters.snapshot();
        assert_eq!(before.path.fragmented_records, 1);
        assert_eq!(before.path.fragments_created, 3);
        assert_eq!(before.internal_drops, 0);
        assert_eq!(before.path.path.inner_mtu, 1400);
        assert_eq!(before.path.path.fallback_reason, Some("probe_disabled"));
        counters.path.set(1400, 1472, true, "probe", None);
        assert_eq!(counters.path.snapshot().fragmented_records, 1);
        assert_eq!(counters.path.snapshot().path.udp_payload_budget, 1472);
        assert_eq!(counters.path.snapshot().path.fallback_reason, None);
    }

    #[test]
    fn proc_udp_parser_selects_receive_queue_and_drops_for_the_socket() {
        let fixture = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
  46: 0100007F:20FB 00000000:0000 07 00000000:00000000 00:00000000 00000000  100        0 11111 2 0000000000000000 3\n\
  47: 0100007F:20FC 00000000:0000 07 00000800:006000C0 00:00000000 00000000  100        0 22222 2 0000000000000000 17\n";
        assert_eq!(
            parse_proc_udp_queue(fixture, 22_222),
            Some(KernelQueueSample {
                drops: 17,
                receive_bytes: Some(0x6000c0),
            })
        );
        assert_eq!(parse_proc_udp_queue(fixture, 33_333), None);
        assert_eq!(
            parse_proc_udp_queue(&fixture.replace("006000C0", "invalid"), 22_222),
            Some(KernelQueueSample {
                drops: 17,
                receive_bytes: None,
            })
        );
    }

    #[test]
    fn every_drop_reason_is_counted_separately_and_in_the_total() {
        let counters = Arc::new(UdpBufferCounters::default());
        counters.note_internal_drop(InternalDrop::PoolExhausted);
        counters.note_internal_drop(InternalDrop::PoolExhausted);
        counters.note_internal_drop(InternalDrop::QueueFull);
        counters.note_internal_drop(InternalDrop::Oversize);
        counters.note_internal_drop(InternalDrop::Unsupported);
        // The TUN writer reaches the counters through a sink, not directly.
        counters.sink(InternalDrop::TunWrite).note();

        let snapshot = counters.snapshot();
        assert_eq!(snapshot.pool_exhausted_drops, 2);
        assert_eq!(snapshot.queue_full_drops, 1);
        assert_eq!(snapshot.oversize_drops, 1);
        assert_eq!(snapshot.unsupported_drops, 1);
        assert_eq!(snapshot.tun_write_drops, 1);
        // The pre-existing total must stay the sum, so the FFI/JNI figure does not change
        // meaning for the mobile UIs that already display it.
        assert_eq!(snapshot.internal_drops, 6);
        assert_eq!(
            snapshot.internal_drops,
            snapshot.pool_exhausted_drops
                + snapshot.queue_full_drops
                + snapshot.oversize_drops
                + snapshot.unsupported_drops
                + snapshot.tun_write_drops
        );
    }

    #[tokio::test(start_paused = true)]
    async fn timer_jitter_does_not_skip_samples_or_inflate_demand() {
        let start = tokio::time::Instant::now();
        let mut timer = UdpBufferController::timer();
        for (i, ms) in [1001, 999].into_iter().enumerate() {
            tokio::time::advance(Duration::from_millis(ms)).await;
            let due = timer.tick().await;
            assert_eq!(due, start + TUNE_INTERVAL * (i as u32 + 1));
            let now = tokio::time::Instant::now();
            assert_eq!(
                stall_budget(now.into_std(), due.into_std()),
                MIN_STALL_BUDGET
            );
        }
        let due = Instant::now();
        assert_eq!(
            stall_budget(due + Duration::from_millis(1), due),
            MIN_STALL_BUDGET
        );
        assert_eq!(
            stall_budget(due + Duration::from_millis(80), due),
            Duration::from_millis(160)
        );
    }

    #[test]
    fn standing_queue_defers_growth_until_drained_or_loss_is_material() {
        let mut pressure = ReceivePressure::default();
        let size = AUTO_INITIAL_RECV_BYTES;
        assert!(pressure.defer_growth(Some(1000), Some(100), 800, 4, size));
        assert!(pressure.defer_growth(Some(2000), Some(799), 800, 0, size));
        assert!(pressure.defer_growth(Some(3000), Some(0), 800, 0, size));
        assert!(!pressure.defer_growth(Some(4000), Some(0), 800, 0, size));
        assert!(!pressure.defer_growth(Some(5000), Some(799), 800, 5, size));
        assert!(!pressure.defer_growth(Some(5000), Some(799), 800, 1, size));
        assert!(!pressure.defer_growth(Some(6000), None, 800, 0, size));
        assert!(!pressure.defer_growth(Some(7000), Some(799), 800, 0, SERVER_INITIAL_RECV_BYTES));
        assert!(!pressure.defer_growth(None, Some(799), 800, 0, size));
    }

    #[test]
    fn auto_growth_is_bounded_by_socket_budget() {
        assert_eq!(
            next_rung(SERVER_INITIAL_RECV_BYTES, AUTO_MAX_RECV_BYTES),
            AUTO_INITIAL_RECV_BYTES
        );
        assert_eq!(
            next_rung(SERVER_INITIAL_RECV_BYTES, 3 * 1024 * 1024),
            3 * 1024 * 1024
        );
        assert_eq!(
            next_rung(AUTO_INITIAL_RECV_BYTES, AUTO_MAX_RECV_BYTES),
            8 * 1024 * 1024
        );
        assert_eq!(
            next_rung(8 * 1024 * 1024, AUTO_MAX_RECV_BYTES),
            16 * 1024 * 1024
        );
        assert_eq!(
            next_rung(16 * 1024 * 1024, AUTO_MAX_RECV_BYTES),
            16 * 1024 * 1024
        );
        assert_eq!(
            next_rung(AUTO_INITIAL_RECV_BYTES, 6 * 1024 * 1024),
            6 * 1024 * 1024
        );
    }

    #[test]
    fn only_auto_mode_uses_local_overflow_or_queue_and_rate_pressure() {
        assert!(growth_needed(true, 4, 16, 1, false, 0, 4));
        assert!(growth_needed(true, 4, 16, 0, false, 4, 4));
        assert!(!growth_needed(true, 4, 16, 0, false, 3, 4));
        assert!(!growth_needed(false, 4, 16, 99, true, 99, 4));
        assert!(!growth_needed(true, 16, 16, 99, true, 99, 16));
        let cap = 8 * 1024 * 1024;
        let high_occupancy = receive_queue_near_capacity(Some(6 * 1024 * 1024), cap);
        assert!(growth_needed(true, 4, 16, 0, high_occupancy, 0, 4));
        assert!(!receive_queue_near_capacity(Some(6 * 1024 * 1024 - 1), cap));
        assert!(!receive_queue_near_capacity(None, cap));
        assert!(!receive_queue_near_capacity(Some(6 * 1024 * 1024), 0));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn near_full_udp_receive_queue_grows_before_the_first_drop() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Auto mode preserves an already-larger OS buffer. Seed a small real queue first.
        socket2::SockRef::from(&receiver)
            .set_recv_buffer_size(16 * 1024)
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = receiver.local_addr().unwrap();
        let policy = UdpBufferPolicy {
            max_receive_bytes: 32 * 1024,
            ..test_policy(true, 16 * 1024)
        };
        let counters = Arc::new(UdpBufferCounters::default());
        let mut controller =
            UdpBufferController::configure(&receiver, policy, counters.clone(), "loopback queue");
        let capacity = socket2::SockRef::from(&receiver)
            .recv_buffer_size()
            .unwrap();
        let inode = controller.socket_inode.unwrap();
        let mut high_occupancy = false;
        for _ in 0..128 {
            sender.send_to(&[0_u8; 256], address).await.unwrap();
            let sample = read_udp_socket_queue(inode).unwrap();
            assert_eq!(sample.drops, 0);
            high_occupancy = receive_queue_near_capacity(sample.receive_bytes, capacity);
            if high_occupancy {
                break;
            }
        }
        assert!(high_occupancy);
        // A punctual wake after a slightly late tick must still sample the socket.
        controller.last_tick = Instant::now() - Duration::from_millis(999);
        controller.tick(&receiver, tokio::time::Instant::now(), Some(0));
        assert_eq!(controller.requested_recv_bytes, 32 * 1024);
        assert_eq!(counters.grow_events.load(Ordering::Relaxed), 1);
        assert_eq!(counters.kernel_drops.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn aggregate_budget_scales_with_socket_count_and_counts_linux_doubling() {
        let gib = 1024_u64 * 1024 * 1024;
        let plan = plan_aggregate_udp_budget(8 * gib, 128, 128, 0).unwrap();
        assert_eq!(plan.budget_bytes, gib);
        assert_eq!(plan.auto_max_recv_bytes, 4 * 1024 * 1024);
        assert_eq!(plan.auto_initial_recv_bytes, SERVER_INITIAL_RECV_BYTES);

        let plan = plan_aggregate_udp_budget(8 * gib, 32, 32, 0).unwrap();
        assert_eq!(plan.auto_max_recv_bytes, AUTO_MAX_RECV_BYTES);
    }

    #[test]
    fn aggregate_budget_refuses_manual_overcommit_and_unusable_auto_shares() {
        assert!(plan_aggregate_udp_budget(512 * 1024 * 1024, 4, 0, 80 * 1024 * 1024).is_err());
        assert!(plan_aggregate_udp_budget(128 * 1024 * 1024, 128, 128, 0).is_err());
    }
}
