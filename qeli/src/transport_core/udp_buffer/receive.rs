//! Linux auto receive requests use a client reservation or the server's aggregate
//! allocation. Fixed and OS-default sockets never override a host limit.
use std::io;
// Parser-only builds do not have the trusted runtime state-storage module.
#[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
mod shared;
use std::sync::{Arc, Mutex, OnceLock};

// Do not issue repeated FORCE requests for tiny MemAvailable fluctuations.
const CLIENT_RESERVATION_STEP: u32 = 256 * 1024;

trait ReceiveSocket {
    fn receive_bytes(&self) -> io::Result<u32>;
    fn standard_limit(&self) -> Option<u32>;
    fn set_receive(&self, bytes: u32) -> io::Result<()>;
    fn force_receive(&self, bytes: u32) -> io::Result<()>;
}

impl ReceiveSocket for socket2::SockRef<'_> {
    fn receive_bytes(&self) -> io::Result<u32> {
        self.recv_buffer_size()
            .map(|raw| super::normalize_os_bytes(raw).min(u32::MAX as usize) as u32)
    }
    fn standard_limit(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/sys/net/core/rmem_max")
                .ok()?
                .trim()
                .parse()
                .ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
    fn set_receive(&self, bytes: u32) -> io::Result<()> {
        self.set_recv_buffer_size(bytes as usize)
    }
    fn force_receive(&self, bytes: u32) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let value = libc::c_int::try_from(bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UDP buffer exceeds c_int")
            })?;
            // SAFETY: value is a live c_int, its exact size is passed, and SockRef keeps the FD alive.
            let result = unsafe {
                libc::setsockopt(
                    self.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUFFORCE,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of_val(&value) as libc::socklen_t,
                )
            };
            if result == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = bytes;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Linux UDP FORCE is unavailable",
            ))
        }
    }
}

#[derive(Default)]
struct ClientMemoryBudget {
    reserved_kernel_bytes: u64,
}

fn process_budget() -> Arc<Mutex<ClientMemoryBudget>> {
    static BUDGET: OnceLock<Arc<Mutex<ClientMemoryBudget>>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(Mutex::new(ClientMemoryBudget::default())))
        .clone()
}

fn available_memory_bytes() -> Option<u64> {
    if let Some(bytes) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| parse_available_memory(&text))
    {
        return Some(bytes);
    }
    // Older router kernels may expose MemFree but not MemAvailable. Free physical
    // pages are a conservative fallback; an unknown observation grants no increase.
    #[cfg(target_os = "linux")]
    unsafe {
        let pages = libc::sysconf(libc::_SC_AVPHYS_PAGES);
        let page_size = libc::sysconf(libc::_SC_PAGESIZE);
        if pages > 0 && page_size > 0 {
            return (pages as u64).checked_mul(page_size as u64);
        }
    }
    None
}

fn parse_available_memory(text: &str) -> Option<u64> {
    parse_memory_field(text, "MemAvailable:")
}

fn parse_memory_field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != name {
            return None;
        }
        let kib = fields.next()?.parse::<u64>().ok()?;
        if fields.next()? != "kB" {
            return None;
        }
        kib.checked_mul(1024)
    })
}

struct ClientReservation {
    budget: Arc<Mutex<ClientMemoryBudget>>,
    reserved: u64,
    send_kernel_bytes: u64,
    #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
    lease: Option<Box<shared::Registration>>,
}

impl ClientReservation {
    fn new(budget: Arc<Mutex<ClientMemoryBudget>>, receive: u32, send_kernel_bytes: u64) -> Self {
        let reserved = u64::from(receive)
            .saturating_mul(2)
            .saturating_add(send_kernel_bytes);
        budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reserved_kernel_bytes += reserved;
        Self {
            budget,
            reserved,
            send_kernel_bytes,
            #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
            lease: None,
        }
    }

    /// Reserve before setsockopt. Existing queues never shrink under memory pressure.
    /// Unknown memory authorizes no increase. Linux's raw receive accounting is twice the request.
    fn reserve_growth(&mut self, desired: u32, available: Option<u64>) -> Option<u32> {
        self.reserve_growth_with_divisor(desired, available, 8)
    }

    fn reserve_growth_with_divisor(
        &mut self,
        desired: u32,
        available: Option<u64>,
        divisor: u64,
    ) -> Option<u32> {
        let available = available?;
        let mut budget = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let others = budget.reserved_kernel_bytes.saturating_sub(self.reserved);
        let ceiling = available / divisor;
        #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
        let ceiling = if let Some(lease) = self.lease.as_mut() {
            let desired_raw = u64::from(desired) * 2 + self.send_kernel_bytes;
            lease
                .grow(desired, desired_raw, available, divisor == 4)?
                .saturating_add(others)
        } else {
            ceiling
        };
        let receive_allowance = ceiling
            .saturating_sub(others)
            .saturating_sub(self.send_kernel_bytes)
            / 2;
        let target = u64::from(desired)
            .min(receive_allowance)
            .min(u64::from(u32::MAX)) as u32;
        let target = target / CLIENT_RESERVATION_STEP * CLIENT_RESERVATION_STEP;
        let next = u64::from(target) * 2 + self.send_kernel_bytes;
        if next <= self.reserved {
            return None;
        }
        budget.reserved_kernel_bytes = others.saturating_add(next);
        self.reserved = next;
        Some(target)
    }

    fn reconcile(&mut self, receive: Option<u32>) {
        // A failed readback must retain the conservative reservation, not invent a smaller grant.
        let Some(receive) = receive else {
            return;
        };
        let actual = u64::from(receive) * 2 + self.send_kernel_bytes;
        let mut budget = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        budget.reserved_kernel_bytes = budget
            .reserved_kernel_bytes
            .saturating_sub(self.reserved)
            .saturating_add(actual);
        self.reserved = actual;
        #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
        if let Some(lease) = self.lease.as_ref() {
            lease.reconcile(actual);
        }
    }
}

impl Drop for ClientReservation {
    fn drop(&mut self) {
        let mut budget = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        budget.reserved_kernel_bytes = budget.reserved_kernel_bytes.saturating_sub(self.reserved);
    }
}

pub(super) struct ReceiveBufferRequest {
    automatic: bool,
    forced: bool,
    force_blocked: bool,
    force_error: Option<i32>,
    budget_limited: bool,
    os_default: bool,
    // Already budgeted for every listener and worker by plan_aggregate_udp_budget.
    server_auto_cap: Option<u32>,
    reservation: Option<ClientReservation>,
}

impl ReceiveBufferRequest {
    pub(super) fn new(socket: &socket2::SockRef<'_>, policy: super::UdpBufferPolicy) -> Self {
        let automatic = policy.automatic_receive;
        let server_auto_cap = (cfg!(target_os = "linux") && !policy.client && automatic)
            .then_some(policy.max_receive_bytes);
        let reservation = if cfg!(target_os = "linux") && policy.client {
            // Missing readback does not authorize bypassing a host memory limit.
            socket
                .receive_bytes()
                .ok()
                .zip(socket.send_buffer_size().ok())
                .map(|(receive, send)| {
                    let reservation =
                        ClientReservation::new(process_budget(), receive, send as u64);
                    #[cfg(all(
                        target_os = "linux",
                        any(test, feature = "client", feature = "server")
                    ))]
                    let reservation = {
                        let mut reservation = reservation;
                        reservation.lease = shared::Registration::open(reservation.reserved);
                        reservation
                    };
                    reservation
                })
        } else {
            None
        };
        Self {
            automatic,
            forced: false,
            force_blocked: false,
            force_error: None,
            budget_limited: false,
            os_default: false,
            server_auto_cap,
            reservation,
        }
    }

    pub(super) fn method(&self) -> &'static str {
        if self.os_default {
            "os-default"
        } else if self.forced {
            "force"
        } else {
            "standard"
        }
    }
    pub(super) fn force_error(&self) -> Option<i32> {
        self.force_error
    }
    pub(super) fn observe_grant(&mut self, actual: Option<u32>) {
        if let Some(reservation) = self.reservation.as_mut() {
            reservation.reconcile(actual);
        }
    }

    #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
    pub(super) fn retry_registration(&mut self) -> Option<u32> {
        let reservation = self.reservation.as_mut()?;
        reservation.lease.as_mut()?.retry(reservation.reserved)
    }

    #[cfg(all(target_os = "linux", any(test, feature = "client", feature = "server")))]
    pub(super) fn registration_pending(&self) -> bool {
        self.reservation
            .as_ref()
            .and_then(|r| r.lease.as_ref())
            .is_some_and(|r| r.needs_retry())
    }

    pub(super) fn budget_limited(&self) -> bool {
        self.budget_limited
    }

    pub(super) fn request(
        &mut self,
        socket: &socket2::SockRef<'_>,
        desired: u32,
        label: &str,
    ) -> Option<u32> {
        let available = self
            .reservation
            .as_ref()
            .and_then(|_| available_memory_bytes());
        self.request_with_memory(socket, desired, label, available)
    }

    /// A make-before-break candidate may briefly overlap the active/draining
    /// queue. All reservations combined stay below one quarter of MemAvailable;
    /// ordinary tuning still uses one eighth. This exception applies only to
    /// this preparation request, not to future auto-growth of the active socket.
    #[cfg(all(
        feature = "client",
        feature = "experimental-roaming",
        any(unix, windows)
    ))]
    pub(super) fn request_handover(
        &mut self,
        socket: &socket2::SockRef<'_>,
        desired: u32,
        label: &str,
    ) -> Option<u32> {
        let available = self
            .reservation
            .as_ref()
            .and_then(|_| available_memory_bytes());
        self.request_with_memory_limit(socket, desired, label, available, 4)
    }

    fn request_with_memory<S: ReceiveSocket>(
        &mut self,
        socket: &S,
        desired: u32,
        label: &str,
        available: Option<u64>,
    ) -> Option<u32> {
        self.request_with_memory_limit(socket, desired, label, available, 8)
    }

    fn request_with_memory_limit<S: ReceiveSocket>(
        &mut self,
        socket: &S,
        desired: u32,
        label: &str,
        available: Option<u64>,
        divisor: u64,
    ) -> Option<u32> {
        let desired = if self.automatic {
            desired
                .min(super::AUTO_MAX_RECV_BYTES)
                .min(self.server_auto_cap.unwrap_or(u32::MAX))
        } else {
            desired
        };
        self.os_default = desired == 0;
        if desired == 0 {
            return None;
        }
        let before = socket.receive_bytes().ok();
        if !self.automatic {
            if let Some(reservation) = self.reservation.as_mut() {
                reservation.reconcile(Some(desired));
            }
        }
        if self.automatic && before.is_some_and(|bytes| bytes >= desired) {
            if let Some(reservation) = self.reservation.as_mut() {
                reservation.reconcile(before);
            }
            // Advance the controller's rung even if the socket already has this much memory.
            return Some(desired);
        }
        // Once FORCE succeeded, a standard request could shrink the queue to rmem_max.
        // A later capability loss must leave the working queue intact.
        if self.forced && self.force_blocked {
            return Some(desired);
        }
        let target = if let Some(reservation) = self.reservation.as_mut().filter(|_| self.automatic)
        {
            let reserved = if divisor == 8 {
                reservation.reserve_growth(desired, available)
            } else {
                reservation.reserve_growth_with_divisor(desired, available, divisor)
            };
            match reserved {
                Some(target) => {
                    self.budget_limited = target < desired;
                    target
                }
                None => {
                    self.budget_limited = true;
                    return None;
                }
            }
        } else {
            desired
        };

        let standard_would_shrink = self.automatic
            && before
                .zip(socket.standard_limit())
                .is_some_and(|(current, limit)| current > limit);
        // The server plan already charges the maximum for every auto socket.
        // Never register server workers in the clients' handover budget.
        let can_force = self.automatic
            && !self.force_blocked
            && (self.reservation.is_some() || (self.server_auto_cap.is_some() && before.is_some()));
        if self.forced || standard_would_shrink {
            if can_force {
                self.try_force(socket, target, label);
            }
        } else {
            if let Err(error) = socket.set_receive(target) {
                log::warn!("{label}: could not request UDP SO_RCVBUF={target}: {error}; using kernel value");
            }
            let granted = socket.receive_bytes().ok();
            if can_force && granted.is_some_and(|bytes| bytes < target) {
                self.try_force(socket, target, label);
            }
        }
        if let Some(reservation) = self.reservation.as_mut() {
            reservation.reconcile(socket.receive_bytes().ok());
        }
        Some(target)
    }

    fn try_force<S: ReceiveSocket>(&mut self, socket: &S, target: u32, label: &str) {
        match socket.force_receive(target) {
            Ok(()) => {
                self.forced = true;
                self.force_error = None;
                log::info!("{label}: requested UDP SO_RCVBUFFORCE={target}; global socket limits unchanged, verifying readback");
            }
            Err(error) => {
                self.force_error = error.raw_os_error();
                self.force_blocked = error.kind() == io::ErrorKind::PermissionDenied
                    || error.kind() == io::ErrorKind::Unsupported;
                #[cfg(target_os = "linux")]
                {
                    self.force_blocked |= matches!(
                        error.raw_os_error(),
                        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                    );
                }
                log::warn!("{label}: UDP SO_RCVBUFFORCE={target} failed: {error}; retaining the actual kernel buffer");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    const MIB: u32 = 1024 * 1024;

    struct Socket {
        received: Cell<u32>,
        limit: u32,
        force_denied: Cell<bool>,
        read_failed: Cell<bool>,
        calls: RefCell<Vec<(&'static str, u32)>>,
    }
    impl Socket {
        fn new() -> Self {
            Self {
                received: Cell::new(106496),
                limit: 212992,
                force_denied: Cell::new(false),
                read_failed: Cell::new(false),
                calls: RefCell::new(vec![]),
            }
        }
    }
    impl ReceiveSocket for Socket {
        fn receive_bytes(&self) -> io::Result<u32> {
            if self.read_failed.get() {
                Err(io::ErrorKind::Other.into())
            } else {
                Ok(self.received.get())
            }
        }
        fn standard_limit(&self) -> Option<u32> {
            Some(self.limit)
        }
        fn set_receive(&self, bytes: u32) -> io::Result<()> {
            self.calls.borrow_mut().push(("standard", bytes));
            self.received.set(bytes.min(self.limit));
            Ok(())
        }
        fn force_receive(&self, bytes: u32) -> io::Result<()> {
            self.calls.borrow_mut().push(("force", bytes));
            if self.force_denied.get() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.received.set(bytes);
            Ok(())
        }
    }
    fn request(socket: &Socket, budget: Arc<Mutex<ClientMemoryBudget>>) -> ReceiveBufferRequest {
        ReceiveBufferRequest {
            automatic: true,
            forced: false,
            force_blocked: false,
            force_error: None,
            budget_limited: false,
            os_default: false,
            server_auto_cap: None,
            reservation: Some(ClientReservation::new(
                budget,
                socket.received.get(),
                212992,
            )),
        }
    }
    fn memory() -> Option<u64> {
        Some(512 * u64::from(MIB))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_linux_registration_defers_growth_and_recovers_without_reconnect() {
        use std::fs::File;
        let dir = std::env::temp_dir().join(format!(
            "qeli-busy-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let first = shared::Registration::start(dir.clone(), 1024).unwrap();
        let lock = File::open(&dir).unwrap();
        lock.try_lock().unwrap();
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        let res = setter.reservation.as_mut().unwrap();
        let initial = res.reserved;
        res.lease = Some(Box::new(
            shared::Registration::start(dir.clone(), initial).unwrap(),
        ));
        assert!(setter.registration_pending());
        assert_eq!(
            setter.request_with_memory(&socket, 4 * MIB, "contended", memory()),
            None
        );
        assert!(socket.calls.borrow().is_empty());
        assert_eq!(setter.retry_registration(), Some(0));
        drop(lock);
        let desired = setter.retry_registration().unwrap();
        assert_eq!(desired, 4 * MIB);
        assert_eq!(
            setter.request_with_memory(&socket, desired, "retry", memory()),
            Some(desired)
        );
        assert!(!setter.registration_pending());
        let files = || {
            let mut sizes: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().metadata().unwrap().len())
                .collect();
            sizes.sort_unstable();
            sizes
        };
        assert_eq!(files(), vec![1024, 8 * u64::from(MIB) + 212992]);
        let lock = File::open(&dir).unwrap();
        lock.try_lock().unwrap();
        assert_eq!(
            setter.request_with_memory(&socket, 8 * MIB, "busy growth", memory()),
            None
        );
        assert_eq!(socket.received.get(), 4 * MIB);
        drop(lock);
        assert_eq!(setter.retry_registration(), Some(8 * MIB));
        drop(setter);
        assert_eq!(files(), vec![1024]);
        drop(first);
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn force_bypasses_clamp_and_growth_never_uses_standard_again() {
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        setter.request_with_memory(&socket, 4 * MIB, "test", memory());
        assert_eq!(socket.received.get(), 4 * MIB);
        setter.request_with_memory(&socket, 8 * MIB, "test", memory());
        assert_eq!(socket.received.get(), 8 * MIB);
        assert_eq!(
            *socket.calls.borrow(),
            vec![
                ("standard", 4 * MIB),
                ("force", 4 * MIB),
                ("force", 8 * MIB)
            ]
        );
    }
    #[test]
    fn later_permission_loss_preserves_forced_buffer_and_does_not_retry() {
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        setter.request_with_memory(&socket, 4 * MIB, "test", memory());
        socket.force_denied.set(true);
        setter.request_with_memory(&socket, 8 * MIB, "test", memory());
        setter.request_with_memory(&socket, 16 * MIB, "test", memory());
        assert_eq!(socket.received.get(), 4 * MIB);
        assert_eq!(socket.calls.borrow().len(), 3);
    }
    #[test]
    fn initial_permission_denial_is_only_attempted_once() {
        let socket = Socket::new();
        socket.force_denied.set(true);
        let mut setter = request(&socket, Default::default());
        for bytes in [4 * MIB, 8 * MIB, 16 * MIB] {
            setter.request_with_memory(&socket, bytes, "test", memory());
        }
        assert_eq!(socket.received.get(), socket.limit);
        assert_eq!(
            socket
                .calls
                .borrow()
                .iter()
                .filter(|(kind, _)| *kind == "force")
                .count(),
            1
        );
    }
    #[test]
    fn zero_and_explicit_fixed_keep_their_original_semantics() {
        let socket = Socket::new();
        let mut setter = ReceiveBufferRequest {
            automatic: false,
            forced: false,
            force_blocked: false,
            force_error: None,
            budget_limited: false,
            os_default: false,
            server_auto_cap: None,
            reservation: None,
        };
        setter.request_with_memory(&socket, 0, "test", memory());
        assert!(socket.calls.borrow().is_empty());
        assert_eq!(setter.method(), "os-default");
        setter.request_with_memory(&socket, 4 * MIB, "test", memory());
        setter.request_with_memory(&socket, 16384, "test", memory());
        assert_eq!(socket.received.get(), 16384);
        assert_eq!(
            *socket.calls.borrow(),
            vec![("standard", 4 * MIB), ("standard", 16384)]
        );
    }
    #[test]
    fn unknown_readback_does_not_authorize_force_or_release_reserved_memory() {
        let socket = Socket::new();
        let budget = Arc::default();
        let mut setter = request(&socket, Arc::clone(&budget));
        socket.read_failed.set(true);
        setter.request_with_memory(&socket, 4 * MIB, "test", memory());
        assert_eq!(*socket.calls.borrow(), vec![("standard", 4 * MIB)]);
        assert!(budget.lock().unwrap().reserved_kernel_bytes >= u64::from(8 * MIB));
    }
    #[test]
    fn unknown_or_low_memory_does_not_allocate_or_shrink_a_working_socket() {
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        assert_eq!(
            setter.request_with_memory(&socket, 4 * MIB, "test", None),
            None
        );
        setter.request_with_memory(&socket, 4 * MIB, "test", memory());
        assert_eq!(
            setter.request_with_memory(&socket, 8 * MIB, "test", Some(1024)),
            None
        );
        assert_eq!(socket.received.get(), 4 * MIB);
    }
    #[test]
    fn overlapping_paths_share_budget_and_release_it_after_drain() {
        let budget = Arc::default();
        let one = Socket::new();
        let two = Socket::new();
        let available = 128 * u64::from(MIB);
        let mut active = request(&one, Arc::clone(&budget));
        active.request_with_memory(&one, 4 * MIB, "active", Some(available));
        let mut candidate = request(&two, Arc::clone(&budget));
        candidate.request_with_memory(&two, 4 * MIB, "candidate", Some(available));
        assert!(two.received.get() < 4 * MIB);
        assert!(budget.lock().unwrap().reserved_kernel_bytes <= available / 8);
        drop(active);
        candidate.request_with_memory(&two, 4 * MIB, "committed", Some(available));
        assert_eq!(two.received.get(), 4 * MIB);
        drop(candidate);
        assert_eq!(budget.lock().unwrap().reserved_kernel_bytes, 0);
    }
    #[test]
    fn existing_large_buffer_advances_rungs_and_survives_a_lower_host_limit() {
        let socket = Socket::new();
        socket.received.set(8 * MIB);
        socket.force_denied.set(true);
        let mut setter = request(&socket, Default::default());
        assert_eq!(
            setter.request_with_memory(&socket, 4 * MIB, "test", memory()),
            Some(4 * MIB)
        );
        assert_eq!(
            setter.request_with_memory(&socket, 8 * MIB, "test", memory()),
            Some(8 * MIB)
        );
        setter.request_with_memory(&socket, 16 * MIB, "test", memory());
        assert_eq!(socket.received.get(), 8 * MIB);
        assert_eq!(*socket.calls.borrow(), vec![("force", 16 * MIB)]);
    }
    #[test]
    fn unbudgeted_auto_does_not_bypass_a_limit_or_shrink_an_existing_buffer() {
        let socket = Socket::new();
        socket.received.set(4 * MIB);
        let mut setter = ReceiveBufferRequest {
            automatic: true,
            forced: false,
            force_blocked: false,
            force_error: None,
            budget_limited: false,
            os_default: false,
            server_auto_cap: None,
            reservation: None,
        };
        setter.request_with_memory(&socket, 8 * MIB, "test", memory());
        assert_eq!(socket.received.get(), 4 * MIB);
        assert!(socket.calls.borrow().is_empty());
    }
    #[cfg(target_os = "linux")]
    fn server_request(automatic: bool, cap: u32) -> ReceiveBufferRequest {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let policy = super::super::UdpBufferPolicy {
            client: false,
            automatic_receive: automatic,
            receive_bytes: cap.min(4 * MIB),
            max_receive_bytes: cap,
            send_bytes: 0,
        };
        ReceiveBufferRequest::new(&socket2::SockRef::from(&udp), policy)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn server_force_respects_aggregate_share_without_client_registration() {
        let plan = super::super::plan_aggregate_udp_budget(256 << 20, 3, 2, 8 << 20).unwrap();
        assert_eq!(plan.auto_max_recv_bytes, 6 * MIB);
        let socket = Socket::new();
        let mut setter = server_request(true, plan.auto_max_recv_bytes);
        assert!(setter.reservation.is_none());
        for size in [4, 8, 16] {
            setter.request_with_memory(&socket, size * MIB, "server", None);
        }
        assert_eq!(setter.method(), "force");
        assert_eq!(socket.received.get(), 6 * MIB);
        assert_eq!(
            *socket.calls.borrow(),
            vec![
                ("standard", 4 * MIB),
                ("force", 4 * MIB),
                ("force", 6 * MIB)
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn server_force_requires_auto_and_a_confirmed_clamp() {
        let mut socket = Socket::new();
        socket.limit = 4 * MIB;
        let mut setter = server_request(true, 16 * MIB);
        setter.request_with_memory(&socket, 4 * MIB, "server", None);
        assert_eq!(setter.method(), "standard");
        setter.request_with_memory(&socket, 8 * MIB, "server", None);
        setter.request_with_memory(&socket, 16 * MIB, "server", None);
        assert_eq!(socket.received.get(), 16 * MIB);
        assert_eq!(socket.calls.borrow().last(), Some(&("force", 16 * MIB)));

        let socket = Socket::new();
        let mut fixed = server_request(false, 16 * MIB);
        fixed.request_with_memory(&socket, 0, "server", None);
        fixed.request_with_memory(&socket, 4 * MIB, "server", None);
        socket.read_failed.set(true);
        server_request(true, 16 * MIB).request_with_memory(&socket, 8 * MIB, "server", None);
        assert_eq!(
            *socket.calls.borrow(),
            vec![("standard", 4 * MIB), ("standard", 8 * MIB)]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn server_permission_denial_preserves_grant_and_blocks_repeated_force() {
        let socket = Socket::new();
        socket.force_denied.set(true);
        let mut setter = server_request(true, 16 * MIB);
        for size in [4, 8, 16] {
            setter.request_with_memory(&socket, size * MIB, "server", None);
        }
        assert!(setter.force_blocked);
        assert_eq!(setter.method(), "standard");
        assert_eq!(socket.received.get(), socket.limit);
        assert_eq!(
            socket
                .calls
                .borrow()
                .iter()
                .filter(|c| c.0 == "force")
                .count(),
            1
        );
    }

    #[test]
    fn automatic_force_cannot_exceed_the_hard_per_socket_cap() {
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        setter.request_with_memory(&socket, 64 * MIB, "test", memory());
        assert_eq!(socket.received.get(), super::super::AUTO_MAX_RECV_BYTES);
    }
    #[test]
    fn concurrent_reservations_cannot_overcommit_and_are_released() {
        let budget = Arc::new(Mutex::new(ClientMemoryBudget::default()));
        let ready = Arc::new(std::sync::Barrier::new(5));
        let grown = Arc::new(std::sync::Barrier::new(5));
        let release = Arc::new(std::sync::Barrier::new(5));
        let mut threads = vec![];
        for _ in 0..4 {
            let (budget, ready, grown, release) = (
                budget.clone(),
                ready.clone(),
                grown.clone(),
                release.clone(),
            );
            threads.push(std::thread::spawn(move || {
                let mut reservation = ClientReservation::new(budget, 65536, 65536);
                ready.wait();
                reservation.reserve_growth(4 * MIB, Some(128 * u64::from(MIB)));
                grown.wait();
                release.wait();
            }));
        }
        ready.wait();
        grown.wait();
        let peak_reserved = budget.lock().unwrap().reserved_kernel_bytes;
        release.wait();
        for t in threads {
            t.join().unwrap();
        }
        assert!(peak_reserved <= 16 * u64::from(MIB));
        assert_eq!(budget.lock().unwrap().reserved_kernel_bytes, 0);
    }
    #[test]
    fn tiny_memory_fluctuations_do_not_repeat_force_requests() {
        let socket = Socket::new();
        let mut setter = request(&socket, Default::default());
        setter.request_with_memory(&socket, 4 * MIB, "test", Some(32 * u64::from(MIB)));
        let before = socket.calls.borrow().len();
        assert!(socket.received.get() > socket.limit);
        setter.request_with_memory(&socket, 8 * MIB, "test", Some(32 * u64::from(MIB) + 4096));
        assert_eq!(socket.calls.borrow().len(), before);
    }
    #[test]
    fn memory_parser_is_checked_and_requires_available_memory() {
        assert_eq!(
            parse_available_memory("MemAvailable: 1024 kB\n"),
            Some(1048576)
        );
        assert_eq!(parse_available_memory("MemTotal: 999999 kB\n"), None);
        assert_eq!(parse_available_memory("MemAvailable: 1024 bytes\n"), None);
        assert_eq!(
            parse_available_memory("MemAvailable: 18446744073709551615 kB\n"),
            None
        );
    }
    #[test]
    fn handover_seed_uses_bounded_overlap_and_returns_to_normal_after_drain() {
        let budget = Arc::new(Mutex::new(ClientMemoryBudget::default()));
        let available = 96 * u64::from(MIB);
        let old = Socket::new();
        let new = Socket::new();
        let mut active = request(&old, budget.clone());
        active.request_with_memory(&old, 5 * MIB, "active", Some(available));
        let mut candidate = request(&new, budget.clone());
        candidate.request_with_memory_limit(
            &new,
            old.received.get(),
            "candidate",
            Some(available),
            4,
        );
        assert_eq!(new.received.get(), old.received.get());
        assert!(budget.lock().unwrap().reserved_kernel_bytes <= available / 4);
        let third = Socket::new();
        let mut competing = request(&third, budget.clone());
        competing.request_with_memory_limit(
            &third,
            16 * MIB,
            "other candidate",
            Some(available),
            4,
        );
        assert!(budget.lock().unwrap().reserved_kernel_bytes <= available / 4);
        assert!(third.received.get() < 16 * MIB);
        drop(competing);
        drop(active);
        assert!(budget.lock().unwrap().reserved_kernel_bytes <= available / 8);
        let before = new.received.get();
        candidate.request_with_memory(&new, 16 * MIB, "active again", Some(available));
        assert!(new.received.get() >= before);
        assert!(budget.lock().unwrap().reserved_kernel_bytes <= available / 8);
        drop(candidate);
        assert_eq!(budget.lock().unwrap().reserved_kernel_bytes, 0);
    }

    #[test]
    fn handover_memory_unknown_or_force_denied_cannot_invent_a_grant() {
        let socket = Socket::new();
        socket.force_denied.set(true);
        let mut setter = request(&socket, Default::default());
        setter.request_with_memory_limit(&socket, 8 * MIB, "candidate", None, 4);
        assert_eq!(socket.received.get(), 106496);
        setter.request_with_memory_limit(&socket, 8 * MIB, "candidate", memory(), 4);
        assert_eq!(socket.received.get(), socket.limit);
        assert!(setter.force_blocked);
        assert!(!setter.forced);
        assert_eq!(
            socket
                .calls
                .borrow()
                .iter()
                .filter(|(kind, _)| *kind == "force")
                .count(),
            1
        );
    }
}
