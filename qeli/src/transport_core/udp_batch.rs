//! Batched UDP datagram I/O.
//!
//! The UDP data plane used to cost exactly one syscall per datagram in each direction. At an
//! MTU of 1400 that is ~45 000 `recvfrom` and ~45 000 `sendto` per second per direction at
//! 500 Mbit/s, and an `strace` of a live run confirmed the ratio almost exactly (67 194
//! datagrams received against 67 208 `recvfrom` calls). The TCP transport never paid this:
//! one `read` returns tens of kilobytes holding many records, so its per-byte syscall cost is
//! two orders of magnitude lower. A same-window old/new lab A/B did not show a meaningful
//! goodput gain; a repeated per-thread run also did not reproduce the first run's apparent CPU
//! reduction. A syscall trace did confirm successful receive batches averaging 3.55 datagrams
//! on server upload ingress and 4.46 on client download ingress. Treat batching as a verified
//! reduction in receive syscalls rather than a throughput or CPU promise; framing, crypto, the
//! serial consumer and the still-per-record egress path remain separate costs.
//! The next measured step removed that remaining egress bottleneck: client and server callers
//! opportunistically drain already-queued records into `sendmmsg` without a coalescing timer.
//! A same-window two-vCPU A/B raised median upload from 320.8 to 694.7 Mbit/s and download from
//! 359.8 to 697.5 Mbit/s while reducing relative sender CPU by 13.2% and 7.9%, respectively.
//! Kernel tracepoints confirmed that roughly 360k `sendto` calls became 34-37k `sendmmsg` calls
//! per measurement window. This uses independent datagrams and therefore keeps the Recordizer's
//! deliberately varied record sizes intact.
//!
//!
//! `recvmmsg`/`sendmmsg` handle any mix of datagram sizes. Linux UDP segmentation
//! is also available for equal-length datagrams and an optional shorter final segment.
//!
//! Every function here is non-blocking and expects the caller to own readiness (tokio's
//! `async_io`/`readable`). The batch is never waited on: `recvmmsg` returns as soon as at
//! least one datagram is queued, so batching adds no latency, only removes syscalls.

use bytes::BytesMut;
use std::io;
use std::net::SocketAddr;

/// Datagrams per syscall. Sized to cover a full receive burst at line rate without making one
/// wakeup arbitrarily long: 32 x 1400 B is ~45 KiB, about 0.7 ms of traffic at 500 Mbit/s.
pub(crate) const MAX_BATCH: usize = 32;

#[cfg(any(feature = "server", target_os = "linux", target_os = "android"))]
/// Restrict the borrowed views to the current send. Offsets count datagrams,
/// including when a partial send ends inside a much larger recordizer batch.
pub(crate) fn udp_datagram_views<'a, 'b>(
    records: &'a [Vec<u8>],
    views: &'b mut [&'a [u8]; MAX_BATCH],
) -> &'b [&'a [u8]] {
    let count = records.len().min(views.len());
    for (view, record) in views.iter_mut().zip(records) {
        *view = record;
    }
    &views[..count]
}
/// The portable fallback may return a useful partial batch only when the next non-blocking
/// operation says that the socket is drained. A permanent carrier error must not be hidden merely
/// because an earlier datagram in the same loop succeeded: on some platforms that error is
/// one-shot, so swallowing it can postpone failure detection indefinitely.
#[cfg(any(test, not(any(target_os = "linux", target_os = "android"))))]
fn finishes_partial_batch(error: &io::Error, completed: usize) -> bool {
    completed > 0 && error.kind() == io::ErrorKind::WouldBlock
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::*;
    use std::os::fd::AsRawFd;

    /// Reusable `mmsghdr`/`iovec`/`sockaddr` arrays. Rebuilt per call (32 stores, negligible
    /// beside a syscall) so no pointer can outlive the buffers it was derived from.
    pub(crate) struct BatchScratch {
        headers: Vec<libc::mmsghdr>,
        iovecs: Vec<libc::iovec>,
        names: Vec<libc::sockaddr_storage>,
        controls: Vec<super::super::udp_source::Control>,
        local: Vec<Option<super::super::udp_source::PacketInfo>>,
        #[cfg(all(target_os = "linux", any(feature = "client", test)))]
        client_gso: ClientGsoStats,
    }

    #[cfg(all(target_os = "linux", any(feature = "client", test)))]
    #[derive(Default)]
    struct ClientGsoStats {
        sent: usize,
        segmented: usize,
        groups: usize,
    }

    impl BatchScratch {
        pub(crate) fn new(batch: usize) -> Self {
            let batch = batch.clamp(1, MAX_BATCH);
            Self {
                // SAFETY: all three are plain C aggregates of integers and pointers, fully
                // overwritten before every syscall that reads them.
                headers: vec![unsafe { std::mem::zeroed() }; batch],
                iovecs: vec![unsafe { std::mem::zeroed() }; batch],
                names: vec![unsafe { std::mem::zeroed() }; batch],
                controls: vec![super::super::udp_source::Control::default(); batch],
                local: vec![None; batch],
                #[cfg(all(target_os = "linux", any(feature = "client", test)))]
                client_gso: ClientGsoStats::default(),
            }
        }

        pub(crate) fn capacity(&self) -> usize {
            self.headers.len()
        }

        #[allow(dead_code)] // Linux server receive context.
        pub(crate) fn packet_info(
            &self,
            index: usize,
        ) -> Option<super::super::udp_source::PacketInfo> {
            self.local.get(index).copied().flatten()
        }

        #[cfg(all(target_os = "linux", any(feature = "client", test)))]
        pub(crate) fn note_client_send(&mut self, sent: usize, segmented: usize, groups: usize) {
            let stats = &mut self.client_gso;
            let previous = stats.sent;
            stats.sent += sent;
            stats.segmented += segmented;
            stats.groups += groups;
            const REPORT_INTERVAL: usize = 4096;
            if stats.sent / REPORT_INTERVAL != previous / REPORT_INTERVAL {
                log::debug!(target: "qeli_udp_gso", "client UDP GSO sent={} segmented={} groups={}",
                            stats.sent, stats.segmented, stats.groups);
            }
        }

        /// Drop every pointer the last syscall used. Nothing reads these between calls — each
        /// is rewritten before the next one — but leaving them dangling would make a future
        /// caller that forgot to rebuild them fail silently on stale memory instead of loudly
        /// with `EFAULT`. It is also what makes the `Send` impl below a checkable claim rather
        /// than an asserted one: a parked scratch holds no pointer into anything.
        fn release_pointers(&mut self, used: usize) {
            for header in self.headers.iter_mut().take(used) {
                header.msg_hdr.msg_iov = std::ptr::null_mut();
                header.msg_hdr.msg_control = std::ptr::null_mut();
                header.msg_hdr.msg_controllen = 0;
                header.msg_hdr.msg_name = std::ptr::null_mut();
                header.msg_hdr.msg_namelen = 0;
                header.msg_hdr.msg_iovlen = 0 as _;
            }
            for iovec in self.iovecs.iter_mut().take(used) {
                iovec.iov_base = std::ptr::null_mut();
                iovec.iov_len = 0;
            }
        }
    }

    // SAFETY: `BatchScratch` owns its three vectors and nothing else. The only non-`Send`
    // members are the raw pointers inside `mmsghdr`/`iovec`; every one of them is written
    // immediately before the syscall that reads it and cleared immediately after
    // (`release_pointers`), so a scratch that crosses a thread boundary carries no pointer at
    // all — least of all one into another thread's memory.
    unsafe impl Send for BatchScratch {}

    /// Read up to `slots.len()` datagrams into the spare capacity of each slot.
    ///
    /// Slots must be empty; on return the first `n` have their lengths set. When `addrs` is
    /// given the peer address of each datagram is written to it (unconnected sockets).
    #[cfg(any(feature = "client", test))]
    pub(crate) fn recv_batch(
        socket: &tokio::net::UdpSocket,
        slots: &mut [BytesMut],
        addrs: Option<&mut [SocketAddr]>,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        recv_batch_inner(socket, slots, addrs, false, scratch)
    }

    #[allow(dead_code)] // Linux server only.
    pub(crate) fn recv_batch_local(
        socket: &tokio::net::UdpSocket,
        slots: &mut [BytesMut],
        addrs: &mut [SocketAddr],
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        recv_batch_inner(socket, slots, Some(addrs), true, scratch)
    }

    fn recv_batch_inner(
        socket: &tokio::net::UdpSocket,
        slots: &mut [BytesMut],
        mut addrs: Option<&mut [SocketAddr]>,
        local: bool,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        let count = slots.len().min(scratch.capacity());
        if count == 0 {
            return Ok(0);
        }
        if addrs.as_ref().is_some_and(|addrs| addrs.len() < count) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP batch address buffer is too short",
            ));
        }
        scratch.local.fill(None);
        let want_addr = addrs.is_some();
        for (i, slot) in slots.iter_mut().enumerate().take(count) {
            let spare = slot.spare_capacity_mut();
            scratch.iovecs[i] = libc::iovec {
                iov_base: spare.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: spare.len(),
            };
            let iovec_ptr = std::ptr::addr_of_mut!(scratch.iovecs[i]);
            let name_ptr = std::ptr::addr_of_mut!(scratch.names[i]).cast::<libc::c_void>();
            let header = &mut scratch.headers[i];
            header.msg_hdr.msg_iov = iovec_ptr;
            header.msg_hdr.msg_iovlen = 1 as _;
            header.msg_hdr.msg_control = std::ptr::null_mut();
            header.msg_hdr.msg_controllen = 0 as _;
            if local {
                scratch.controls[i].receive(&mut header.msg_hdr);
            }
            header.msg_hdr.msg_flags = 0;
            header.msg_len = 0;
            if want_addr {
                header.msg_hdr.msg_name = name_ptr;
                header.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            } else {
                header.msg_hdr.msg_name = std::ptr::null_mut();
                header.msg_hdr.msg_namelen = 0;
            }
        }

        // SAFETY: `headers[..count]` is initialised above and each entry points at an iovec
        // and (optionally) a sockaddr owned by the same `scratch`, both alive for this call.
        // The iovecs point at the slots' spare capacity, which cannot move while borrowed.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                scratch.headers.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            scratch.release_pointers(count);
            return Err(error);
        }
        let received = (received as usize).min(count);
        let decoded = (|| -> io::Result<()> {
            for i in 0..received {
                if local {
                    scratch.local[i] =
                        Some(scratch.controls[i].decode(&scratch.headers[i].msg_hdr)?);
                }
                // A datagram is never longer than the buffer offered, but a truncating kernel
                // reports the untruncated size, so clamp rather than trust the number.
                let written = (scratch.headers[i].msg_len as usize)
                    .min(slots[i].capacity().saturating_sub(slots[i].len()));
                // SAFETY: the kernel initialised at least `written` bytes of this slot's spare
                // capacity, and `written` is clamped to that capacity above.
                unsafe {
                    let len = slots[i].len();
                    slots[i].set_len(len + written);
                }
                if let Some(addrs) = addrs.as_deref_mut() {
                    addrs[i] =
                        decode_sockaddr(&scratch.names[i], scratch.headers[i].msg_hdr.msg_namelen)
                            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                }
            }
            Ok(())
        })();
        scratch.release_pointers(count);
        decoded?;
        Ok(received)
    }

    /// Send up to `datagrams.len()` datagrams. Returns how many the kernel accepted, which may
    /// be fewer: `sendmmsg` stops at the first datagram it cannot queue and reports the prefix
    /// it did send. The caller must retry the remainder rather than assume all-or-nothing.
    #[cfg(any(feature = "client", test))]
    pub(crate) fn send_batch(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        send_batch_inner(socket, datagrams, None, None, scratch)
    }

    /// Unconnected counterpart of the client `send_batch` helper. Every datagram in one call goes to the same
    /// immutable peer snapshot; callers split a batch when roaming publishes a new path.
    #[allow(dead_code)] // server-only in client/FFI feature builds
    pub(crate) fn send_batch_to(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        peer: SocketAddr,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        send_batch_inner(socket, datagrams, Some(peer), None, scratch)
    }

    #[allow(dead_code)] // Linux server source-pinned egress.
    pub(crate) fn send_batch_from(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        peer: SocketAddr,
        source: super::super::udp_source::LocalAddress,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        send_batch_inner(socket, datagrams, Some(peer), Some(source), scratch)
    }

    #[cfg(all(target_os = "linux", any(feature = "server", feature = "client", test)))]
    pub(crate) fn segment_prefix(datagrams: &[&[u8]]) -> Option<(u16, usize)> {
        let size = datagrams.first()?.len();
        if size == 0 {
            return None;
        }
        let count = datagrams
            .iter()
            .take(MAX_BATCH.min(65_507 / size))
            .take_while(|datagram| datagram.len() == size)
            .count();
        (count >= 4).then_some((size as u16, count))
    }

    #[cfg(all(target_os = "linux", any(feature = "server", feature = "client", test)))]
    pub(crate) fn send_segments_to(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        segment: u16,
        peer: Option<SocketAddr>,
        source: Option<super::super::udp_source::LocalAddress>,
    ) -> io::Result<usize> {
        debug_assert!(datagrams.len() <= MAX_BATCH);
        debug_assert!(datagrams
            .iter()
            .all(|datagram| datagram.len() == usize::from(segment)));
        let name = peer.map(socket2::SockAddr::from);
        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_BATCH];
        for (iovec, datagram) in iovecs.iter_mut().zip(datagrams) {
            iovec.iov_base = datagram.as_ptr() as *mut _;
            iovec.iov_len = datagram.len();
        }
        // SAFETY: zero is a valid starting value for msghdr.
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        if let Some(name) = name.as_ref() {
            header.msg_name = name.as_ptr() as *mut _;
            header.msg_namelen = name.len();
        }
        header.msg_iov = iovecs.as_mut_ptr();
        header.msg_iovlen = datagrams.len() as _;
        let mut control = super::super::udp_source::Control::default();
        control.send_segments(source, segment, &mut header)?;
        // SAFETY: every initialized slice and all ancillary storage live through sendmsg.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &header, libc::MSG_DONTWAIT) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != usize::from(segment) * datagrams.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        Ok(datagrams.len())
    }

    #[cfg(all(target_os = "linux", any(feature = "server", feature = "client", test)))]
    pub(crate) struct SegmentedSend {
        pub(crate) requested: usize,
        pub(crate) sent: usize,
        pub(crate) gso_batches: usize,
        pub(crate) gso_datagrams: usize,
    }

    #[cfg(all(target_os = "linux", any(feature = "server", feature = "client", test)))]
    pub(crate) fn send_mixed_segments_to(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        peer: Option<SocketAddr>,
        source: Option<super::super::udp_source::LocalAddress>,
        scratch: &mut BatchScratch,
        mixed_limit: usize,
    ) -> io::Result<Option<SegmentedSend>> {
        let count = datagrams.len().min(scratch.capacity()).min(mixed_limit);
        let datagrams = &datagrams[..count];
        let mut group_ends = [0; MAX_BATCH];
        let mut groups = 0;
        let mut start = 0;
        while start < datagrams.len() {
            let size = datagrams[start].len();
            let mut end = start + 1;
            if size != 0 && size <= 65_507 / 2 {
                let limit = datagrams.len().min(start + 65_507 / size);
                while end < limit && datagrams[end].len() == size {
                    end += 1;
                }
                // Linux keeps the remainder as a shorter last datagram. End
                // the group there so no two original datagrams can merge.
                if end < limit && (1..size).contains(&datagrams[end].len()) {
                    end += 1;
                }
            }
            group_ends[groups] = end;
            groups += 1;
            start = end;
        }
        if groups == datagrams.len() {
            return Ok(None);
        }

        let name = peer.map(socket2::SockAddr::from);
        for (iovec, datagram) in scratch.iovecs.iter_mut().zip(datagrams) {
            iovec.iov_base = datagram.as_ptr() as *mut libc::c_void;
            iovec.iov_len = datagram.len();
        }
        start = 0;
        for (i, &end) in group_ends[..groups].iter().enumerate() {
            let header = &mut scratch.headers[i].msg_hdr;
            let (name_ptr, name_len) = name.as_ref().map_or((std::ptr::null_mut(), 0), |name| {
                (name.as_ptr() as *mut libc::c_void, name.len())
            });
            header.msg_name = name_ptr;
            header.msg_namelen = name_len;
            header.msg_iov = std::ptr::addr_of_mut!(scratch.iovecs[start]);
            header.msg_iovlen = (end - start) as _;
            header.msg_control = std::ptr::null_mut();
            header.msg_controllen = 0;
            header.msg_flags = 0;
            let control = &mut scratch.controls[i];
            let prepared = if end > start + 1 {
                control.send_segments(source, datagrams[start].len() as u16, header)
            } else if let Some(source) = source {
                control.send(source, header)
            } else {
                Ok(())
            };
            if let Err(error) = prepared {
                scratch.release_pointers(datagrams.len());
                return Err(error);
            }
            start = end;
        }

        // SAFETY: name, headers, iovecs, control data and payloads are all
        // alive for this call. Each header's iovec slice belongs to one group.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                scratch.headers.as_mut_ptr(),
                groups as libc::c_uint,
                libc::MSG_DONTWAIT as _,
            )
        };
        let error = (sent < 0).then(io::Error::last_os_error);
        scratch.release_pointers(datagrams.len());
        if let Some(error) = error {
            return Err(error);
        }
        let mut result = SegmentedSend {
            requested: datagrams.len(),
            sent: 0,
            gso_batches: 0,
            gso_datagrams: 0,
        };
        for &end in group_ends.iter().take(sent as usize) {
            let count = end - result.sent;
            if count > 1 {
                result.gso_batches += 1;
                result.gso_datagrams += count;
            }
            result.sent = end;
        }
        Ok(Some(result))
    }

    fn send_batch_inner(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        peer: Option<SocketAddr>,
        source: Option<super::super::udp_source::LocalAddress>,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        let count = datagrams.len().min(scratch.capacity());
        if count == 0 {
            return Ok(0);
        }
        for (i, datagram) in datagrams.iter().enumerate().take(count) {
            scratch.iovecs[i] = libc::iovec {
                iov_base: datagram.as_ptr() as *mut libc::c_void,
                iov_len: datagram.len(),
            };
            let iovec_ptr = std::ptr::addr_of_mut!(scratch.iovecs[i]);
            let (name_ptr, name_len) = if let Some(peer) = peer {
                let name_len = encode_sockaddr(peer, &mut scratch.names[i]);
                (
                    std::ptr::addr_of_mut!(scratch.names[i]).cast::<libc::c_void>(),
                    name_len,
                )
            } else {
                (std::ptr::null_mut(), 0)
            };
            let header = &mut scratch.headers[i];
            header.msg_hdr.msg_iov = iovec_ptr;
            header.msg_hdr.msg_iovlen = 1 as _;
            header.msg_hdr.msg_control = std::ptr::null_mut();
            header.msg_hdr.msg_controllen = 0 as _;
            if let Some(source) = source {
                if let Err(error) = scratch.controls[i].send(source, &mut header.msg_hdr) {
                    scratch.release_pointers(i + 1);
                    return Err(error);
                }
            }
            header.msg_hdr.msg_flags = 0;
            header.msg_len = 0;
            header.msg_hdr.msg_name = name_ptr;
            header.msg_hdr.msg_namelen = name_len;
        }

        // SAFETY: as in `recv_batch` — headers, iovecs and names all live in `scratch`, and
        // the payload slices outlive this call.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                scratch.headers.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
            )
        };
        scratch.release_pointers(count);
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((sent as usize).min(count))
    }

    fn encode_sockaddr(
        address: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        // SAFETY: sockaddr_storage is a plain C aggregate and is fully initialised below.
        *storage = unsafe { std::mem::zeroed() };
        match address {
            SocketAddr::V4(address) => {
                // SAFETY: sockaddr_storage is aligned and large enough for sockaddr_in.
                let raw = unsafe { &mut *(storage as *mut _ as *mut libc::sockaddr_in) };
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = address.port().to_be();
                raw.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(address) => {
                // SAFETY: sockaddr_storage is aligned and large enough for sockaddr_in6.
                let raw = unsafe { &mut *(storage as *mut _ as *mut libc::sockaddr_in6) };
                raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                raw.sin6_port = address.port().to_be();
                raw.sin6_flowinfo = address.flowinfo().to_be();
                raw.sin6_addr.s6_addr = address.ip().octets();
                raw.sin6_scope_id = address.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    fn decode_sockaddr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
                // SAFETY: the kernel reported AF_INET and a length covering sockaddr_in.
                let raw = unsafe { *(storage as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::from((
                    std::net::Ipv4Addr::from(u32::from_be(raw.sin_addr.s_addr)),
                    u16::from_be(raw.sin_port),
                )))
            }
            libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
                // SAFETY: the kernel reported AF_INET6 and a length covering sockaddr_in6.
                let raw = unsafe { *(storage as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(raw.sin6_addr.s6_addr),
                    u16::from_be(raw.sin6_port),
                    u32::from_be(raw.sin6_flowinfo),
                    raw.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use super::*;

    /// No batching syscall on this platform; the loop below keeps the call sites identical.
    pub(crate) struct BatchScratch {
        capacity: usize,
    }

    impl BatchScratch {
        pub(crate) fn new(batch: usize) -> Self {
            Self {
                capacity: batch.clamp(1, MAX_BATCH),
            }
        }

        pub(crate) fn capacity(&self) -> usize {
            self.capacity
        }
    }

    #[cfg(any(feature = "client", test))]
    pub(crate) fn recv_batch(
        socket: &tokio::net::UdpSocket,
        slots: &mut [BytesMut],
        mut addrs: Option<&mut [SocketAddr]>,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        let count = slots.len().min(scratch.capacity());
        let mut filled = 0;
        while filled < count {
            let outcome = match addrs.as_deref_mut() {
                Some(addrs) => socket
                    .try_recv_buf_from(&mut slots[filled])
                    .map(|(read, from)| {
                        addrs[filled] = from;
                        read
                    }),
                None => socket.try_recv_buf(&mut slots[filled]),
            };
            match outcome {
                Ok(_) => filled += 1,
                // Drain only what is already queued: never wait to fill the batch.
                Err(error) if finishes_partial_batch(&error, filled) => break,
                Err(error) => return Err(error),
            }
        }
        if filled == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(filled)
    }

    // Production portable clients preserve partial-send progress one datagram at a time.
    // Keep the generic backend for its direct batch compatibility tests only.
    #[cfg(test)]
    pub(crate) fn send_batch(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        let count = datagrams.len().min(scratch.capacity());
        let mut sent = 0;
        while sent < count {
            match socket.try_send(datagrams[sent]) {
                Ok(_) => sent += 1,
                // A partial batch is normal only when the socket is temporarily full; the
                // caller retries the remainder after writable readiness. Real carrier errors
                // remain visible even if this loop already sent an earlier datagram.
                Err(error) if finishes_partial_batch(&error, sent) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }

    #[allow(dead_code)] // server-only in client/FFI feature builds
    pub(crate) fn send_batch_to(
        socket: &tokio::net::UdpSocket,
        datagrams: &[&[u8]],
        peer: SocketAddr,
        scratch: &mut BatchScratch,
    ) -> io::Result<usize> {
        let count = datagrams.len().min(scratch.capacity());
        let mut sent = 0;
        while sent < count {
            match socket.try_send_to(datagrams[sent], peer) {
                Ok(_) => sent += 1,
                Err(error) if finishes_partial_batch(&error, sent) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }
}

#[cfg(any(feature = "client", test))]
pub(crate) use imp::recv_batch;
#[cfg(any(
    test,
    all(feature = "client", any(target_os = "linux", target_os = "android"))
))]
pub(crate) use imp::send_batch;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unused_imports)] // Linux server builds own source-pinned replies.
pub(crate) use imp::{recv_batch_local, send_batch_from};
#[cfg(all(target_os = "linux", any(feature = "server", feature = "client", test)))]
pub(crate) use imp::{segment_prefix, send_mixed_segments_to, send_segments_to, SegmentedSend};
pub(crate) use imp::{send_batch_to, BatchScratch};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[cfg(target_os = "linux")]
    #[test]
    fn segmentation_stops_at_a_different_datagram_length() {
        let standard = &[0u8; 100];
        let small = &[0u8; 50];
        let mixed: [&[u8]; 6] = [standard, standard, standard, standard, small, standard];
        assert_eq!(segment_prefix(&mixed), Some((100, 4)));
        assert_eq!(segment_prefix(&mixed[1..]), None);
        let jumbo: &[u8] = &[0u8; 16_000];
        assert_eq!(segment_prefix(&[jumbo; 5]), Some((16_000, 4)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn segmented_send_preserves_individual_datagrams_and_order() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payloads = [[1u8; 100], [2u8; 100], [3u8; 100], [4u8; 100]];
        let refs = payloads.each_ref().map(|payload| payload.as_slice());
        match send_segments_to(
            &sender,
            &refs,
            100,
            Some(receiver.local_addr().unwrap()),
            None,
        ) {
            Ok(sent) => assert_eq!(sent, payloads.len()),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
                ) =>
            {
                return
            }
            Err(error) => panic!("UDP segmentation test failed: {error}"),
        }
        for expected in payloads {
            let mut datagram = [0; 200];
            let size = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                receiver.recv(&mut datagram),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&datagram[..size], expected.as_slice());
        }
    }

    async fn pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        (a, b)
    }

    fn slots(count: usize, capacity: usize) -> Vec<BytesMut> {
        (0..count)
            .map(|_| BytesMut::with_capacity(capacity))
            .collect()
    }

    #[test]
    fn portable_partial_batch_policy_never_hides_carrier_errors() {
        let would_block = io::Error::from(io::ErrorKind::WouldBlock);
        let connection_reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert!(finishes_partial_batch(&would_block, 1));
        assert!(!finishes_partial_batch(&would_block, 0));
        assert!(!finishes_partial_batch(&connection_reset, 1));
    }

    #[tokio::test]
    async fn one_call_carries_many_datagrams_of_different_sizes() {
        // The whole point of choosing mmsg over GSO: sizes may vary freely, so the
        // Recordizer's randomised record sizes survive batching untouched.
        let (sender, receiver) = pair().await;
        let payloads: Vec<Vec<u8>> = (1..=8).map(|i| vec![i as u8; i * 137]).collect();
        let refs: Vec<&[u8]> = payloads.iter().map(|p| p.as_slice()).collect();

        let mut send_scratch = BatchScratch::new(MAX_BATCH);
        sender.writable().await.unwrap();
        let sent = send_batch(&sender, &refs, &mut send_scratch).unwrap();
        assert_eq!(sent, payloads.len());

        let mut received = Vec::new();
        let mut recv_scratch = BatchScratch::new(MAX_BATCH);
        while received.len() < payloads.len() {
            receiver.readable().await.unwrap();
            let mut buffers = slots(MAX_BATCH, 4096);
            match recv_batch(&receiver, &mut buffers, None, &mut recv_scratch) {
                Ok(n) => received.extend(buffers.into_iter().take(n)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("recv_batch failed: {error}"),
            }
        }
        for (got, want) in received.iter().zip(payloads.iter()) {
            assert_eq!(got.as_ref(), want.as_slice());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn mixed_segmentation_preserves_short_tails_and_datagram_order() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let payloads = [100, 100, 63, 0, 50, 140, 51]
            .into_iter()
            .enumerate()
            .map(|(index, len)| vec![index as u8; len])
            .collect::<Vec<_>>();
        let datagrams = payloads.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let mut scratch = BatchScratch::new(MAX_BATCH);
        let first = send_mixed_segments_to(&sender, &datagrams, Some(peer), None, &mut scratch, 4);
        let SegmentedSend {
            requested,
            sent,
            gso_batches,
            gso_datagrams,
        } = match first {
            Ok(Some(batch)) => batch,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
                ) =>
            {
                return;
            }
            Ok(None) => panic!("no mixed segments selected"),
            Err(error) => panic!("mixed segmentation failed: {error}"),
        };
        assert_eq!((requested, sent, gso_batches, gso_datagrams), (4, 4, 1, 3));
        let second = send_mixed_segments_to(
            &sender,
            &datagrams[sent..],
            Some(peer),
            None,
            &mut scratch,
            MAX_BATCH,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (second.sent, second.gso_batches, second.gso_datagrams),
            (3, 1, 2)
        );

        let mut received = [0; 256];
        for expected in payloads {
            let len = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                receiver.recv(&mut received),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&received[..len], expected.as_slice());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connected_gso_retains_bytes_order_and_a_short_final_segment() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(sender) = UdpSocket::bind(bind).await else {
                assert_eq!(bind, "[::1]:0");
                continue;
            };
            let receiver = UdpSocket::bind(bind).await.unwrap();
            sender
                .connect(receiver.local_addr().unwrap())
                .await
                .unwrap();
            let payloads = [512, 512, 376, 601, 450, 450, 225, 0]
                .into_iter()
                .enumerate()
                .map(|(i, len)| vec![i as u8; len])
                .collect::<Vec<_>>();
            let refs = payloads.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let mut scratch = BatchScratch::new(MAX_BATCH);
            let sent =
                match send_mixed_segments_to(&sender, &refs, None, None, &mut scratch, MAX_BATCH) {
                    Ok(Some(report)) => report,
                    Err(error)
                        if matches!(
                            error.raw_os_error(),
                            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
                        ) =>
                    {
                        continue
                    }
                    Err(error) => panic!("connected mixed UDP GSO failed: {error}"),
                    Ok(None) => panic!("expected a connected GSO group"),
                };
            assert_eq!(sent.sent, refs.len());
            assert_eq!((sent.gso_batches, sent.gso_datagrams), (3, 7));
            for expected in payloads {
                let mut received = [0; 1024];
                let bytes = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    receiver.recv(&mut received),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(&received[..bytes], expected.as_slice());
            }
        }
    }

    #[tokio::test]
    async fn an_empty_socket_reports_would_block_rather_than_zero() {
        // A zero return would read as "peer closed" to the pump; UDP has no such state.
        let (_sender, receiver) = pair().await;
        let mut buffers = slots(MAX_BATCH, 2048);
        let mut scratch = BatchScratch::new(MAX_BATCH);
        let error = recv_batch(&receiver, &mut buffers, None, &mut scratch).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn unconnected_receive_reports_each_peer_address() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let one = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let two = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        one.send_to(b"from-one", target).await.unwrap();
        two.send_to(b"from-two", target).await.unwrap();

        let mut seen = std::collections::HashMap::new();
        let mut scratch = BatchScratch::new(MAX_BATCH);
        while seen.len() < 2 {
            server.readable().await.unwrap();
            let mut buffers = slots(MAX_BATCH, 2048);
            let mut addrs = vec![SocketAddr::from(([0, 0, 0, 0], 0)); MAX_BATCH];
            match recv_batch(&server, &mut buffers, Some(&mut addrs), &mut scratch) {
                Ok(n) => {
                    for i in 0..n {
                        seen.insert(addrs[i], buffers[i].to_vec());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("recv_batch failed: {error}"),
            }
        }
        assert_eq!(
            seen.get(&one.local_addr().unwrap()).map(|v| v.as_slice()),
            Some(b"from-one".as_slice())
        );
        assert_eq!(
            seen.get(&two.local_addr().unwrap()).map(|v| v.as_slice()),
            Some(b"from-two".as_slice())
        );
    }

    #[tokio::test]
    async fn unconnected_batch_send_preserves_order_and_peer() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let payloads: Vec<Vec<u8>> = (1..=8).map(|i| vec![i as u8; i * 113]).collect();
        let refs: Vec<&[u8]> = payloads.iter().map(|payload| payload.as_slice()).collect();
        let mut send_scratch = BatchScratch::new(MAX_BATCH);
        sender.writable().await.unwrap();
        let sent = send_batch_to(&sender, &refs, peer, &mut send_scratch).unwrap();
        assert_eq!(sent, payloads.len());

        let mut received = Vec::new();
        let mut receive_scratch = BatchScratch::new(MAX_BATCH);
        while received.len() < payloads.len() {
            receiver.readable().await.unwrap();
            let mut buffers = slots(MAX_BATCH, 2048);
            match recv_batch(&receiver, &mut buffers, None, &mut receive_scratch) {
                Ok(count) => received.extend(buffers.into_iter().take(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("recv_batch failed: {error}"),
            }
        }
        for (actual, expected) in received.iter().zip(payloads.iter()) {
            assert_eq!(actual.as_ref(), expected.as_slice());
        }
    }

    #[tokio::test]
    async fn unconnected_ipv6_batch_send_preserves_order_and_peer() {
        let Ok(sender) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let Ok(receiver) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let peer = receiver.local_addr().unwrap();
        let payloads: Vec<Vec<u8>> = (1..=8).map(|i| vec![i as u8; i * 97]).collect();
        let refs: Vec<&[u8]> = payloads.iter().map(|payload| payload.as_slice()).collect();
        let mut send_scratch = BatchScratch::new(MAX_BATCH);
        sender.writable().await.unwrap();
        let sent = send_batch_to(&sender, &refs, peer, &mut send_scratch).unwrap();
        assert_eq!(sent, payloads.len());

        let mut received = Vec::new();
        let mut receive_scratch = BatchScratch::new(MAX_BATCH);
        while received.len() < payloads.len() {
            receiver.readable().await.unwrap();
            let mut buffers = slots(MAX_BATCH, 2048);
            match recv_batch(&receiver, &mut buffers, None, &mut receive_scratch) {
                Ok(count) => received.extend(buffers.into_iter().take(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("IPv6 recv_batch failed: {error}"),
            }
        }
        assert_eq!(received, payloads);
    }

    #[tokio::test]
    async fn a_batch_larger_than_the_scratch_is_capped_not_truncated_silently() {
        let (sender, _receiver) = pair().await;
        let payloads: Vec<Vec<u8>> = (0..MAX_BATCH + 8).map(|_| vec![7u8; 64]).collect();
        let refs: Vec<&[u8]> = payloads.iter().map(|p| p.as_slice()).collect();
        let mut scratch = BatchScratch::new(4);
        sender.writable().await.unwrap();
        let sent = send_batch(&sender, &refs, &mut scratch).unwrap();
        assert!(
            sent <= 4,
            "scratch capacity must bound one call, sent {sent}"
        );
    }
}
