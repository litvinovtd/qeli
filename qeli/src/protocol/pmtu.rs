//! Bounded, directional PMTU confirmation shared by the UDP client and server.
//!
//! The carrier owner binds each search to its path and budget revision,
//! and publishes results atomically.
use std::collections::VecDeque;
use std::io;
use std::time::Duration;
use tokio::time::Instant;

pub const CONFIRM_INTERVAL: Duration = Duration::from_secs(30);
pub const GROW_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Retry growth soon after reducing a direction's budget. A lost confirmation may
/// reflect congestion, and a route can recover before the ordinary growth interval.
#[cfg(any(feature = "client", all(target_os = "linux", feature = "server")))]
pub(crate) const RECOVERY_DELAY: Duration = Duration::from_secs(2);
/// Allow the adaptive ladder to finish across ordinary confirmation ticks,
/// but never let a slow or unreachable path delay confirmation indefinitely.
const GROW_SEARCH_TIMEOUT: Duration = Duration::from_secs(120);
const CONFIRM_SEARCH_TIMEOUT: Duration = Duration::from_secs(40);
pub const TICK: Duration = Duration::from_millis(250);
pub const INITIAL_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_TIMEOUT: Duration = Duration::from_secs(5);
const SENDS: u8 = 2;
const CONFIRMATIONS: u8 = 3;

/// Per-direction evidence retained for one physical path. A conservative send
/// fallback is temporary. Only a smaller kernel MTU observed after EMSGSIZE may
/// bound future probes even after the OS route cache expires.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PathMtuPolicy {
    kernel_ceiling: Option<u32>,
    recovery_target: Option<usize>,
}

impl PathMtuPolicy {
    pub(crate) fn note_size_error(
        &mut self,
        previous_payload: usize,
        observed_mtu: Option<u32>,
        outer_ipv6: bool,
    ) {
        let floor = crate::protocol::data_frag::conservative_udp_payload_budget(outer_ipv6);
        if let Some(mtu) = observed_mtu.filter(|&mtu| {
            udp_payload_from_mtu(mtu, outer_ipv6)
                .is_some_and(|payload| floor <= payload && payload < previous_payload)
        }) {
            self.note_kernel_size_error(mtu, outer_ipv6);
        }
        self.note_reduction(previous_payload);
    }

    /// A connected carrier reported EMSGSIZE through RX. Its failed datagram
    /// need not be the current (already smaller) data record.
    pub(crate) fn note_kernel_size_error(&mut self, mtu: u32, outer_ipv6: bool) {
        if udp_payload_from_mtu(mtu, outer_ipv6).is_some_and(|payload| {
            payload >= crate::protocol::data_frag::conservative_udp_payload_budget(outer_ipv6)
        }) {
            self.kernel_ceiling = self.cap_mtu(Some(mtu));
        }
    }

    pub(crate) fn log_event(&self, context: std::fmt::Arguments<'_>) {
        log::info!(
            "UDP PMTU {context}; kernel_mtu_ceiling={:?} recovery_payload_target={:?}",
            self.kernel_ceiling,
            self.recovery_target
        );
    }

    pub(crate) fn note_reduction(&mut self, previous_payload: usize) {
        self.recovery_target = Some(self.recovery_target.unwrap_or(0).max(previous_payload));
    }

    pub(crate) fn cap_mtu(&self, observed: Option<u32>) -> Option<u32> {
        match (self.kernel_ceiling, observed) {
            (Some(limit), Some(mtu)) => Some(limit.min(mtu)),
            (limit, observed) => limit.or(observed),
        }
    }

    pub(crate) fn cap_payload(&self, payload: usize, outer_ipv6: bool) -> usize {
        let overhead = if outer_ipv6 { 48 } else { 28 };
        self.kernel_ceiling.map_or(payload, |mtu| {
            payload.min((mtu as usize).saturating_sub(overhead))
        })
    }

    pub(crate) fn growth_interval(&self, current: usize, outer_ipv6: bool) -> Duration {
        if self
            .recovery_target
            .is_some_and(|target| self.cap_payload(target, outer_ipv6) > current)
        {
            CONFIRM_INTERVAL
        } else {
            GROW_INTERVAL
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Challenge {
    pub token: u128,
    pub budget: usize,
    sends: u8,
    sent_at: Instant,
    deadline: Instant,
}

#[derive(Debug)]
pub struct ProbeSearch {
    candidates: VecDeque<usize>,
    pub challenge: Option<Challenge>,
    confirmations: u8,
    timeout: Duration,
    discovery: bool,
    round_deadline: Option<Instant>,
    lower: Option<usize>,
    upper: Option<usize>,
    previously_certified: Option<usize>,
    rechecked_current: bool,
}

impl Default for ProbeSearch {
    fn default() -> Self {
        Self {
            candidates: VecDeque::new(),
            challenge: None,
            confirmations: 0,
            timeout: INITIAL_TIMEOUT,
            discovery: false,
            round_deadline: None,
            lower: None,
            upper: None,
            previously_certified: None,
            rechecked_current: false,
        }
    }
}

impl ProbeSearch {
    pub fn start(&mut self, candidates: impl IntoIterator<Item = usize>) {
        self.clear();
        // A caller cannot accidentally install an unbounded ladder.
        self.candidates = candidates.into_iter().take(32).collect();
    }

    /// Discovery narrows the successful/failed bracket to one byte. Hints only
    /// guide the search: publishing a new size still requires three exact echoes.
    pub fn start_discovery(&mut self, candidates: impl IntoIterator<Item = usize>) {
        self.start(candidates);
        self.discovery = true;
    }

    /// Recheck the certified size, then try at most two intermediate wire sizes
    /// before the family floor. A smaller echo triggers one final recheck of the
    /// current size before three fresh echoes can certify the smaller budget.
    pub fn start_confirmation(&mut self, current: usize, outer_ipv6: bool) {
        let base =
            crate::protocol::data_frag::conservative_udp_payload_budget(outer_ipv6).min(current);
        let ip_udp_overhead = if outer_ipv6 { 48 } else { 28 };
        let mut candidates = [1400, 1280]
            .map(|mtu| mtu - ip_udp_overhead)
            .into_iter()
            .filter(|&budget| base < budget && budget < current)
            .peekable();
        let midpoint = (candidates.peek().is_none() && current - base > 1)
            .then_some(base + (current - base) / 2);
        self.start(
            std::iter::once(current)
                .chain(candidates)
                .chain(midpoint)
                .chain((base < current).then_some(base)),
        );
        self.previously_certified = Some(current);
    }

    pub fn clear(&mut self) {
        self.candidates.clear();
        self.challenge = None;
        self.confirmations = 0;
        self.discovery = false;
        self.round_deadline = None;
        self.lower = None;
        self.upper = None;
        self.previously_certified = None;
        self.rechecked_current = false;
    }

    pub fn is_active(&self) -> bool {
        self.challenge.is_some() || !self.candidates.is_empty()
    }

    #[cfg(any(feature = "client", all(target_os = "linux", feature = "server")))]
    pub(crate) fn is_discovering(&self) -> bool {
        self.discovery
    }

    /// Select a probe. Its response timer and attempt count start only when the
    /// socket accepts it, as reported by `record_send`.
    pub fn next_send(&mut self, now: Instant) -> Option<Challenge> {
        if !self.is_active() {
            return None;
        }
        let round_timeout = if self.discovery {
            GROW_SEARCH_TIMEOUT
        } else {
            CONFIRM_SEARCH_TIMEOUT
        };
        if now >= *self.round_deadline.get_or_insert(now + round_timeout) {
            self.clear();
            return None;
        }
        loop {
            if self.challenge.is_none() {
                self.challenge = Some(Challenge {
                    token: rand::random(),
                    budget: self.candidates.pop_front()?,
                    sends: 0,
                    sent_at: now,
                    deadline: now,
                });
            }
            let challenge = self.challenge?;
            if challenge.sends != 0 && now < challenge.deadline {
                return None;
            }
            let limit =
                if self.rechecked_current && self.previously_certified == Some(challenge.budget) {
                    1
                } else {
                    SENDS
                };
            if challenge.sends < limit {
                return Some(challenge);
            }
            self.reject_size(challenge.budget);
        }
    }

    pub fn record_send(
        &mut self,
        token: u128,
        sent_at: Instant,
        result: io::Result<()>,
        is_size_error: impl FnOnce(&io::Error) -> bool,
    ) {
        let Some(challenge) = self.challenge.as_mut().filter(|probe| probe.token == token) else {
            return;
        };
        match result {
            Ok(()) => {
                challenge.sends += 1;
                challenge.sent_at = sent_at;
                challenge.deadline = self.round_deadline.map_or(sent_at + self.timeout, |end| {
                    end.min(sent_at + self.timeout)
                });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) if is_size_error(&error) => {
                let budget = challenge.budget;
                self.reject_size(budget);
            }
            Err(_) => self.clear(),
        }
    }

    fn reject_size(&mut self, budget: usize) {
        self.challenge = None;
        self.confirmations = 0;
        if self.discovery {
            self.upper = Some(self.upper.map_or(budget, |upper| upper.min(budget)));
            if let Some(lower) = self.lower {
                self.candidates.clear();
                if lower < budget {
                    self.candidates.push_back(lower + (budget - lower) / 2);
                } else {
                    // This candidate previously answered but now fails confirmation.
                    self.lower = None;
                }
            }
        }
    }

    /// Three independent exact echoes certify a size. Retransmitted challenges do
    /// not contribute an RTT sample (the returning echo may belong to either send).
    pub fn acknowledge(&mut self, token: u128, budget: usize, now: Instant) -> Option<usize> {
        let challenge = self.challenge?;
        if challenge.token != token
            || challenge.budget != budget
            || challenge.sends == 0
            || now < challenge.sent_at
            || now >= challenge.deadline
        {
            return None;
        }
        if challenge.sends == 1 {
            self.timeout = adapt_reply_timeout(self.timeout, now.duration_since(challenge.sent_at));
        }
        if let Some(current) = self
            .previously_certified
            .filter(|&current| !self.rechecked_current && current > budget)
        {
            self.rechecked_current = true;
            self.candidates.push_front(budget);
            self.candidates.push_front(current);
            self.challenge = None;
            return None;
        }
        self.confirmations += 1;
        if self.discovery && self.confirmations == 1 {
            self.lower = Some(budget);
            if let Some(upper) = self.upper.filter(|upper| *upper > budget + 1) {
                self.candidates.clear();
                self.candidates.push_back(budget + (upper - budget) / 2);
                self.challenge = None;
                self.confirmations = 0;
                return None;
            }
        }
        let required = if self.previously_certified == Some(budget) {
            1
        } else {
            CONFIRMATIONS
        };
        if self.confirmations >= required {
            self.clear();
            return Some(budget);
        }
        self.challenge = Some(Challenge {
            token: rand::random(),
            sends: 0,
            sent_at: now,
            deadline: now,
            ..challenge
        });
        None
    }
}

/// Raise quickly on a slow path and lower gradually after several samples.
pub(crate) fn adapt_reply_timeout(previous: Duration, rtt: Duration) -> Duration {
    let target = rtt.saturating_mul(4).clamp(MIN_TIMEOUT, MAX_TIMEOUT);
    if target > previous {
        target
    } else {
        (previous * 3 + target) / 4
    }
}

/// Keep the outer path independent of an intentionally small inner TUN MTU.
/// A kernel route MTU is the best ceiling; platforms without it start at an
/// Ethernet-sized path (or the larger configured inner size), then prove it.
#[cfg(any(feature = "client", test))]
pub(crate) fn probe_ceiling(inner_mtu: i32, outer_overhead: usize, route_mtu: Option<u32>) -> i32 {
    let minimum = crate::config::server::MTU_MIN as i32;
    let maximum = crate::protocol::packet::MAX_TUNNEL_MTU as i32;
    let fallback = 1500usize.max(inner_mtu.max(0) as usize + outer_overhead);
    let path = route_mtu.map_or(fallback, |mtu| mtu as usize);
    i32::try_from(path.saturating_sub(outer_overhead))
        .unwrap_or(maximum)
        .clamp(minimum, maximum)
}

/// Advertise a receiver limit independently of the sender's kernel MTU. The peer
/// still has to certify anything above its family-safe downlink budget by probing.
#[cfg(any(feature = "client", test))]
pub(crate) fn receive_payload_ceiling(inner_mtu: i32, wrapper: usize, outer_ipv6: bool) -> u16 {
    let datagram_overhead = crate::protocol::udp_frag::UDP_RECORD_PROBE_OVERHEAD + wrapper;
    let ip_udp_overhead = if outer_ipv6 { 48 } else { 28 };
    let max_probe = probe_ceiling(inner_mtu, ip_udp_overhead + datagram_overhead, None);
    u16::try_from(max_probe as usize + datagram_overhead).expect("bounded UDP probe size")
}

/// IP/UDP overhead is a property of the outer address family.
pub(crate) fn udp_payload_from_mtu(mtu: u32, ipv6: bool) -> Option<usize> {
    (mtu as usize).checked_sub(if ipv6 { 48 } else { 28 })
}

/// One normal receive member per SO_REUSEPORT group sends only DF probes.
/// Only probes can contend here, never receive or ordinary data transmission.
#[cfg(all(target_os = "linux", feature = "server"))]
pub(crate) type ProbeSender = std::sync::Mutex<std::sync::Arc<tokio::net::UdpSocket>>;

/// Request synchronous local MTU evidence for one serialized probe. Disabling
/// RECVERR purges the queue before another destination can use the socket.
#[cfg(all(target_os = "linux", feature = "server"))]
pub(crate) fn set_probe_errors(
    socket: &socket2::Socket,
    ipv6: bool,
    enabled: bool,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    };
    let enabled = libc::c_int::from(enabled);
    // SAFETY: the option value is a live integer with the expected size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(target_os = "linux", feature = "server"))]
pub(crate) fn probe_error_mtu(socket: &socket2::Socket, ipv6: bool) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut control = [0usize; 16];
    let mut data = [0u8; 1];
    let mut iovec = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: a zeroed msghdr is valid and all initialized buffers outlive recvmsg.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control);
    let received = unsafe {
        libc::recvmsg(
            socket.as_raw_fd(),
            &mut message,
            libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
        )
    };
    if received < 0 || message.msg_flags & libc::MSG_CTRUNC != 0 {
        return None;
    }
    let (level, kind) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    };
    // SAFETY: libc's CMSG helpers traverse only the ancillary buffer described
    // by message. Read the extended error only after checking its full length.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == level
                && (*header).cmsg_type == kind
                && (*header).cmsg_len
                    >= libc::CMSG_LEN(std::mem::size_of::<libc::sock_extended_err>() as _) as usize
            {
                let error = std::ptr::read_unaligned(
                    libc::CMSG_DATA(header).cast::<libc::sock_extended_err>(),
                );
                // An asynchronous ICMP error can refer to an earlier peer.
                if error.ee_origin == libc::SO_EE_ORIGIN_LOCAL
                    && error.ee_errno == libc::EMSGSIZE as u32
                    && error.ee_info > 0
                {
                    return Some(error.ee_info);
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    None
}

/// Read the connected carrier's kernel PMTU without changing the socket policy.
#[cfg(any(feature = "client", all(target_os = "linux", feature = "server"), test))]
pub(crate) fn socket_path_mtu(socket: &tokio::net::UdpSocket, ipv6: bool) -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let (level, option) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU)
        };
        let mut value = 0u32;
        let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: both pointers reference live, correctly sized output storage.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&mut value as *mut u32).cast(),
                &mut length,
            )
        };
        (result == 0 && length as usize == std::mem::size_of_val(&value) && value > 0)
            .then_some(value)
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        extern "system" {
            fn getsockopt(
                socket: usize,
                level: i32,
                option: i32,
                value: *mut u8,
                length: *mut i32,
            ) -> i32;
        }
        // Winsock IP_MTU / IPV6_MTU (not Linux's option numbers).
        let (level, option) = if ipv6 { (41, 72) } else { (0, 73) };
        let mut value = 0u32;
        let mut length = std::mem::size_of_val(&value) as i32;
        // SAFETY: the connected socket is borrowed and the output buffers are live.
        let result = unsafe {
            getsockopt(
                socket.as_raw_socket() as usize,
                level,
                option,
                (&mut value as *mut u32).cast(),
                &mut length,
            )
        };
        (result == 0 && length as usize == std::mem::size_of_val(&value) && value > 0)
            .then_some(value)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        let _ = (socket, ipv6);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_shrink_retains_recovery_cadence_through_partial_growth() {
        let mut policy = PathMtuPolicy::default();
        policy.note_reduction(1472);
        assert_eq!(policy.cap_mtu(None), None);
        assert_eq!(policy.growth_interval(548, false), CONFIRM_INTERVAL);
        assert_eq!(policy.growth_interval(1252, false), CONFIRM_INTERVAL);
        assert_eq!(policy.growth_interval(1472, false), GROW_INTERVAL);
    }

    #[test]
    fn emsgsize_without_a_smaller_kernel_hint_keeps_recovery_temporary() {
        for ipv6 in [false, true] {
            let overhead = if ipv6 { 48 } else { 28 };
            let previous = 1500 - overhead;
            let floor = crate::protocol::data_frag::conservative_udp_payload_budget(ipv6);
            for hint in [None, Some(1500), Some(9000), Some(0), Some(overhead as u32)] {
                let mut policy = PathMtuPolicy::default();
                policy.note_size_error(previous, hint, ipv6);
                assert_eq!(policy.cap_mtu(None), None);
                assert_eq!(policy.cap_payload(previous, ipv6), previous);
                assert_eq!(policy.growth_interval(floor, ipv6), CONFIRM_INTERVAL);
                assert_eq!(policy.growth_interval(previous - 1, ipv6), CONFIRM_INTERVAL);
                assert_eq!(policy.growth_interval(previous, ipv6), GROW_INTERVAL);
            }
        }
    }

    #[test]
    fn emsgsize_kernel_ceiling_survives_cache_expiry_without_freezing_the_floor() {
        for ipv6 in [false, true] {
            let overhead = if ipv6 { 48 } else { 28 };
            let mut policy = PathMtuPolicy::default();
            policy.note_size_error(1500 - overhead, Some(1480), ipv6);
            assert_eq!(policy.cap_mtu(None), Some(1480));
            assert_eq!(policy.cap_mtu(Some(1500)), Some(1480));
            assert_eq!(policy.cap_payload(1500, ipv6), 1480 - overhead);
            let floor = crate::protocol::data_frag::conservative_udp_payload_budget(ipv6);
            assert_eq!(policy.growth_interval(floor, ipv6), CONFIRM_INTERVAL);
            assert_eq!(policy.growth_interval(1480 - overhead, ipv6), GROW_INTERVAL);
            policy.note_size_error(1480 - overhead, Some(1460), ipv6);
            policy.note_size_error(floor, None, ipv6);
            assert_eq!(policy.cap_mtu(Some(9000)), Some(1460));
        }
    }

    #[test]
    fn receive_size_evidence_is_distinct_from_an_ordinary_kernel_hint() {
        for ipv6 in [false, true] {
            let mut policy = PathMtuPolicy::default();
            assert_eq!(policy.cap_mtu(Some(1480)), Some(1480));
            assert_eq!(policy.cap_mtu(Some(1500)), Some(1500));
            policy.note_kernel_size_error(0, ipv6);
            assert_eq!(policy.cap_mtu(None), None);
            policy.note_kernel_size_error(1480, ipv6);
            assert_eq!(policy.cap_mtu(None), Some(1480));
            assert_eq!(policy.cap_mtu(Some(1500)), Some(1480));
            policy.note_kernel_size_error(1500, ipv6);
            assert_eq!(policy.cap_mtu(Some(9000)), Some(1480));
            policy.note_kernel_size_error(1460, ipv6);
            assert_eq!(policy.cap_mtu(Some(1500)), Some(1460));
        }
    }

    fn send(search: &mut ProbeSearch, now: Instant) -> Option<Challenge> {
        let probe = search.next_send(now)?;
        search.record_send(probe.token, now, Ok(()), |_| false);
        search.challenge
    }

    #[test]
    fn outer_ceiling_does_not_inherit_small_inner_mtu() {
        let overhead = 48 + 13 + 8 + 20;
        assert_eq!(probe_ceiling(1365, overhead, Some(1492)), 1403);
        assert_eq!(probe_ceiling(1365, overhead, None), 1411);
        assert_eq!(probe_ceiling(9000, overhead, Some(1500)), 1411);
    }

    #[test]
    fn discovery_finds_exact_pppoe_and_asymmetric_path_budgets() {
        for limit in [1464, 1443, 1422, 1421, 1420, 548] {
            let mut search = ProbeSearch::default();
            search.start_discovery([1472, 1421, 1381, 1341, 548]);
            let mut now = Instant::now();
            let mut result = None;
            let mut echoes = Vec::new();
            for _ in 0..120 {
                let Some(probe) = send(&mut search, now) else {
                    break;
                };
                if probe.budget <= limit {
                    now += Duration::from_millis(20);
                    echoes.push((probe.budget, probe.token));
                    result = search.acknowledge(probe.token, probe.budget, now);
                    if result.is_some() {
                        break;
                    }
                } else {
                    now = probe.deadline;
                }
            }
            assert_eq!(result, Some(limit), "path budget {limit}");
            let final_echoes = &echoes[echoes.len() - 3..];
            assert!(final_echoes.iter().all(|(budget, _)| *budget == limit));
            assert_ne!(final_echoes[0].1, final_echoes[1].1);
            assert_ne!(final_echoes[1].1, final_echoes[2].1);
            assert_ne!(final_echoes[0].1, final_echoes[2].1);
            assert!(!search.is_active());
        }
    }

    #[test]
    fn discovery_does_not_publish_a_hint_that_stops_answering() {
        let mut search = ProbeSearch::default();
        search.start_discovery([1472, 1400]);
        let mut now = Instant::now();
        let mut replied_to_hint = false;
        for _ in 0..80 {
            let Some(probe) = send(&mut search, now) else {
                break;
            };
            if probe.budget == 1400 && !replied_to_hint {
                replied_to_hint = true;
                assert_eq!(search.acknowledge(probe.token, probe.budget, now), None);
            }
            now += MAX_TIMEOUT;
        }
        assert!(replied_to_hint);
        assert!(
            !search.is_active(),
            "a stale successful hint is not a certified result"
        );
    }

    #[test]
    fn successful_current_confirmation_needs_one_echo() {
        let now = Instant::now();
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let current = send(&mut search, now).unwrap();
        assert_eq!(search.acknowledge(current.token, 1472, now), Some(1472));
    }

    #[test]
    fn confirmation_certifies_intermediate_before_the_floor() {
        for (outer_ipv6, limit) in [(false, 1252), (true, 1352), (false, 548)] {
            let mut search = ProbeSearch::default();
            search.start_confirmation(1472, outer_ipv6);
            let mut now = Instant::now();
            let mut echoes = Vec::new();
            let confirmed = loop {
                let probe = send(&mut search, now).expect("must reach a working size");
                if probe.budget <= limit {
                    echoes.push((probe.budget, probe.token));
                    if let Some(size) = search.acknowledge(probe.token, probe.budget, now) {
                        break size;
                    }
                } else {
                    now = probe.deadline;
                }
            };
            assert_eq!(confirmed, limit);
            assert_eq!(echoes.len(), 4, "comparison plus three fresh echoes");
            assert!(echoes.iter().all(|(budget, _)| *budget == limit));
            assert!(echoes.windows(2).all(|pair| pair[0].1 != pair[1].1));
            assert!(!search.is_active());
        }
    }

    #[test]
    fn transient_loss_rechecks_current_size_before_downgrading() {
        let start = Instant::now();
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let initial = send(&mut search, start).unwrap();
        let retry = send(&mut search, initial.deadline).unwrap();
        assert_eq!(initial.token, retry.token);
        assert_eq!(
            search.acknowledge(retry.token, retry.budget, retry.deadline),
            None
        );
        let middle = send(&mut search, retry.deadline).unwrap();
        assert_eq!(middle.budget, 1372);
        assert_eq!(
            search.acknowledge(middle.token, middle.budget, retry.deadline),
            None
        );
        let recheck = send(&mut search, retry.deadline).unwrap();
        assert_eq!(recheck.budget, initial.budget);
        assert_ne!(recheck.token, initial.token);
        assert_eq!(
            search.acknowledge(recheck.token, recheck.budget, retry.deadline),
            Some(1472)
        );
    }

    #[test]
    fn socket_backpressure_does_not_consume_a_send_or_start_its_timer() {
        let start = Instant::now();
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let selected = search.next_send(start).unwrap();
        for tick in 0..12 {
            let now = start + TICK * tick;
            let probe = search.next_send(now).unwrap();
            assert_eq!(probe.token, selected.token);
            assert_eq!(probe.sends, 0);
            search.record_send(
                probe.token,
                now,
                Err(io::ErrorKind::WouldBlock.into()),
                |_| false,
            );
            assert_eq!(search.acknowledge(probe.token, probe.budget, now), None);
        }
        let now = start + TICK * 12;
        let first = send(&mut search, now).unwrap();
        assert_eq!(first.sends, 1);
        assert_eq!(first.deadline, now + INITIAL_TIMEOUT);
        let retry = search.next_send(first.deadline).unwrap();
        search.record_send(
            retry.token,
            first.deadline,
            Err(io::ErrorKind::WouldBlock.into()),
            |_| false,
        );
        let later = first.deadline + TICK;
        let retry = send(&mut search, later).unwrap();
        assert_eq!(retry.sends, 2);
        assert_eq!(
            search.acknowledge(retry.token, retry.budget, later),
            Some(1472)
        );
    }

    #[test]
    fn persistent_socket_backpressure_expires_the_round() {
        let start = Instant::now();
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let probe = search.next_send(start).unwrap();
        search.record_send(
            probe.token,
            start,
            Err(io::ErrorKind::WouldBlock.into()),
            |_| false,
        );
        assert!(search.next_send(start + CONFIRM_SEARCH_TIMEOUT).is_none());
        assert!(!search.is_active());
    }

    #[test]
    fn only_a_local_size_error_advances_the_ladder_without_timeout() {
        let start = Instant::now();
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let probe = search.next_send(start).unwrap();
        search.record_send(
            probe.token,
            start,
            Err(io::Error::other("size error")),
            |_| true,
        );
        let middle = search.next_send(start).unwrap();
        assert_eq!(middle.budget, 1372);
        search.record_send(
            middle.token,
            start,
            Err(io::ErrorKind::NotConnected.into()),
            |_| false,
        );
        assert!(!search.is_active());
    }

    #[test]
    fn live_discovery_can_finish_after_a_regular_confirmation_tick() {
        let mut search = ProbeSearch::default();
        let ladder = crate::protocol::udp_frag::mtu_probe_ladder(1424, 576);
        search.start_discovery(
            ladder
                .into_iter()
                .map(|rung| rung as usize + 48)
                .chain([548]),
        );
        let start = Instant::now();
        let rtt = Duration::from_secs(1);
        let mut replies = VecDeque::new();
        for tick in 0..(GROW_SEARCH_TIMEOUT.as_millis() / TICK.as_millis()) as u32 {
            let elapsed = TICK * tick;
            let now = start + elapsed;
            if elapsed == CONFIRM_INTERVAL {
                assert!(search.is_active());
            }
            while let Some(&(when, token, budget)) = replies.front() {
                if when > now {
                    break;
                }
                replies.pop_front();
                if let Some(certified) = search.acknowledge(token, budget, when) {
                    assert!(elapsed > CONFIRM_INTERVAL);
                    assert_eq!(certified, 1368);
                    return;
                }
            }
            if let Some(challenge) = send(&mut search, now) {
                if challenge.budget <= 1368 {
                    replies.push_back((now + rtt, challenge.token, challenge.budget));
                }
            }
        }
        panic!("live discovery did not certify the working budget");
    }

    #[test]
    fn live_discovery_has_an_absolute_deadline() {
        let mut search = ProbeSearch::default();
        search.start_discovery([1472, 548]);
        let start = Instant::now();
        send(&mut search, start).unwrap();
        assert!(send(&mut search, start + GROW_SEARCH_TIMEOUT).is_none());
        assert!(!search.is_active());
    }

    #[test]
    fn complete_outage_has_no_certified_downgrade() {
        let mut search = ProbeSearch::default();
        search.start_confirmation(1472, false);
        let start = Instant::now();
        for index in 0..8 {
            assert!(send(&mut search, start + INITIAL_TIMEOUT * index).is_some());
        }
        assert!(send(&mut search, start + INITIAL_TIMEOUT * 8).is_none());
        assert!(!search.is_active());
    }

    #[test]
    fn clear_invalidates_old_echo_and_rtt_timeout_adapts() {
        let mut search = ProbeSearch::default();
        let start = Instant::now();
        search.start([1460]);
        let old = send(&mut search, start).unwrap();
        search.clear();
        search.start([548]);
        let fresh = send(&mut search, start).unwrap();
        assert_eq!(search.acknowledge(old.token, old.budget, start), None);
        assert_eq!(
            search.acknowledge(
                fresh.token,
                fresh.budget,
                start + Duration::from_millis(900)
            ),
            None
        );
        assert_eq!(search.timeout, Duration::from_millis(3600));
    }
}
