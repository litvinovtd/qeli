//! Unix fd-backed TUN/TAP packet backend for the shared client core.
//!
//! The TCP and UDP transports consume and produce IP packets. This backend alone owns
//! the duplicated TUN file descriptors, blocking workers, bounded queues and TAP framing,
//! so reconnect teardown has one implementation independent of the selected wire mode.

use super::buffer_pool::{BufferPool, PooledBuffer};
use super::tun_workers::TunWorkers;
use crate::tun::{
    client_tap_control_reply, destination_mac_for_ip, is_client_tap_control_frame,
    strip_ethernet_header, TapGateway,
};
use std::io;
use std::ops::{Deref, Range};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::Duration;
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
mod pollable;

enum ReadBackend {
    Threaded,
    #[cfg(target_os = "linux")]
    Pollable(tokio::runtime::Handle),
}

const FROM_TUN_CAPACITY: usize = 4096;
const TO_TUN_CAPACITY: usize = 2048;
const MAX_REUSABLE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MIN_REUSABLE_BUFFERS: usize = 4;
const MAX_REUSABLE_BUFFERS: usize = 64;
const MAX_DOWNLINK_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MIN_DOWNLINK_BUFFERS: usize = 4;
/// Slot count ceiling. Raised from 256 together with MTU-sized slots below: the two limits
/// multiply, so shrinking the slot without lifting this would still cap the pool at 256 and
/// change nothing. Matched to [`TO_TUN_CAPACITY`] — buffers beyond the queue they feed cannot
/// be in flight anyway.
const MAX_DOWNLINK_BUFFERS: usize = TO_TUN_CAPACITY;
/// Absolute slot size: one protocol-maximum record. Used only as the upper clamp now — a slot
/// this large is what limited the pool to 4 MiB / 16.3 KiB = 251 buffers while the packets
/// actually carried were ~1.3 KiB, i.e. a 13x over-reservation. At 200 Mbit/s those 251 slots
/// are ~13 ms of traffic, so any hiccup in the TUN writer exhausted the pool and the receive
/// path dropped inbound datagrams (`internal_drops`) even though the kernel socket never did.
const DOWNLINK_BUFFER_CAPACITY: usize =
    crate::protocol::packet::TLS_RECORD_HEADER + crate::protocol::packet::MAX_RECORD_SIZE;
/// Floor for an MTU-derived slot, so a tiny/bogus MTU cannot produce a pool of useless slivers.
const MIN_DOWNLINK_SLOT_BYTES: usize = 2 * 1024;
const POLL_TIMEOUT_MS: i32 = 250;
const WRITER_STOP_POLL: Duration = Duration::from_millis(100);
const READER_BUFFER_POLL: Duration = Duration::from_millis(100);
const ETHERNET_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
const DARWIN_AF_INET: u32 = 2;
const DARWIN_AF_INET6: u32 = 30;

fn packet_family(packet: &[u8]) -> Option<(u32, [u8; 2])> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => Some((DARWIN_AF_INET, ETHERTYPE_IPV4)),
        Some(6) if packet.len() >= 40 => Some((DARWIN_AF_INET6, ETHERTYPE_IPV6)),
        _ => None,
    }
}

fn ethernet_header(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ethertype: [u8; 2],
) -> [u8; ETHERNET_HEADER_LEN] {
    let mut header = [0u8; ETHERNET_HEADER_LEN];
    header[..6].copy_from_slice(dst_mac);
    header[6..12].copy_from_slice(src_mac);
    header[12..].copy_from_slice(&ethertype);
    header
}

#[derive(Debug, Clone, Copy)]
pub struct TapHeaders {
    pub client_mac: [u8; 6],
    pub gateway_mac: [u8; 6],
    pub gateway_ipv4: Option<std::net::Ipv4Addr>,
    pub ipv4_prefix_len: u8,
    pub gateway_ipv6: Option<std::net::Ipv6Addr>,
    pub ipv6_prefix_len: u8,
}

/// Framing carried by one fd-backed TUN implementation.
#[derive(Debug, Clone, Copy)]
pub enum TunFraming {
    /// Linux/Android IFF_NO_PI raw IP packets.
    Raw,
    /// Linux TAP Ethernet frames.
    Tap(TapHeaders),
    /// macOS utun packets with a four-byte big-endian address-family prefix.
    Utun,
}

#[derive(Debug, Clone)]
pub struct LinuxTunPumpConfig {
    pub buffer_size: usize,
    pub framing: TunFraming,
    /// Upper bound on ONE inbound wire record (inner packet + AEAD/counter/pad-len + record
    /// header, plus whatever the peer's padding / size-normalisation may add). Sizing the
    /// downlink pool from this instead of the protocol maximum is what turns a fixed 4 MiB
    /// budget into thousands of slots rather than 251. It is a reservation, not a cap: an
    /// unusually large record still fits (the buffer grows once and keeps the capacity), so a
    /// low estimate costs one reallocation, never a dropped packet.
    pub downlink_record_bytes: usize,
    /// Where the writer thread reports packets the TUN device itself refused with
    /// `EAGAIN`/`ENOBUFS`. Those used to be logged at `debug` and counted nowhere, so a
    /// tunnel losing packets at the very last hop looked perfectly healthy in the stats.
    pub(crate) write_drops: Option<crate::transport_core::udp_buffer::DropSink>,
}

/// Cloneable, non-owning cancellation handle used by the platform teardown guard.
#[derive(Clone)]
pub struct LinuxTunPumpStop(Arc<AtomicBool>);

impl LinuxTunPumpStop {
    pub fn request_stop(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// One IP packet backed by a connection-scoped reusable TUN read buffer.
///
/// Dropping the value returns its allocation to the reader. The full backing buffer keeps
/// its configured length; `range` exposes only the bytes read from TUN (or the IP payload
/// inside a TAP frame), so reuse never needs to zero or resize 64 KiB on the hot path.
pub struct TunPacket {
    buffer: Option<Vec<u8>>,
    range: Range<usize>,
    recycle: std_mpsc::SyncSender<Vec<u8>>,
    #[cfg(target_os = "linux")]
    on_recycle: Option<Arc<tokio::sync::Notify>>,
}

impl TunPacket {
    fn new(buffer: Vec<u8>, range: Range<usize>, recycle: std_mpsc::SyncSender<Vec<u8>>) -> Self {
        Self {
            buffer: Some(buffer),
            range,
            recycle,
            #[cfg(target_os = "linux")]
            on_recycle: None,
        }
    }
}

impl Deref for TunPacket {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self
            .buffer
            .as_ref()
            .expect("TUN packet buffer is present until drop")[self.range.clone()]
    }
}

impl AsRef<[u8]> for TunPacket {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Drop for TunPacket {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            // The pool has exactly one slot per allocated buffer, so Full would indicate
            // a bookkeeping bug. On shutdown the receiver is gone; dropping is correct.
            let recycled = self.recycle.try_send(buffer);
            #[cfg(target_os = "linux")]
            if recycled.is_ok() {
                if let Some(notify) = &self.on_recycle {
                    notify.notify_one();
                }
            }
            #[cfg(not(target_os = "linux"))]
            drop(recycled);
        }
    }
}

/// Cloneable receive-side boundary shared by every bonded TCP stream (or one UDP loop).
/// Checked-out buffers stay pooled while queued to the blocking TUN writer.
#[derive(Clone)]
pub(crate) struct TunWriter {
    to_tun: std_mpsc::SyncSender<PooledBuffer>,
    pool: BufferPool,
}

impl TunWriter {
    #[cfg(test)]
    pub(crate) fn from_parts(to_tun: std_mpsc::SyncSender<PooledBuffer>, pool: BufferPool) -> Self {
        Self { to_tun, pool }
    }
    pub(crate) async fn acquire(&self) -> Option<PooledBuffer> {
        self.pool.acquire().await
    }

    pub(crate) fn try_acquire(&self) -> Option<PooledBuffer> {
        self.pool.try_acquire()
    }

    pub(crate) fn try_send(
        &self,
        packet: PooledBuffer,
    ) -> Result<(), std_mpsc::TrySendError<PooledBuffer>> {
        self.to_tun.try_send(packet)
    }
}

/// Owns the Unix TUN packet workers and their queues for one connection generation.
pub struct LinuxTunPump {
    from_tun: mpsc::Receiver<TunPacket>,
    #[cfg(target_os = "linux")]
    pollable_from_tun: Option<pollable::Reader>,
    to_tun: Option<std_mpsc::SyncSender<PooledBuffer>>,
    downlink_pool: BufferPool,
    stop: LinuxTunPumpStop,
    workers: TunWorkers,
}

impl LinuxTunPump {
    /// Register Linux raw-IP TUN directly with the owning runtime. TAP keeps its
    /// link-control worker; other Unix platforms keep their existing backend.
    #[cfg(target_os = "linux")]
    pub(crate) fn start_pollable(
        reader_fd: OwnedFd,
        writer_fd: OwnedFd,
        config: LinuxTunPumpConfig,
        runtime: tokio::runtime::Handle,
    ) -> io::Result<Self> {
        if !matches!(config.framing, TunFraming::Raw) {
            return Self::start(reader_fd, writer_fd, config);
        }
        let pool_capacity = reusable_buffer_count(config.buffer_size);
        Self::start_with_backend(
            reader_fd,
            writer_fd,
            config,
            pool_capacity,
            ReadBackend::Pollable(runtime),
        )
    }

    pub fn start(
        reader_fd: OwnedFd,
        writer_fd: OwnedFd,
        config: LinuxTunPumpConfig,
    ) -> io::Result<Self> {
        let pool_capacity = reusable_buffer_count(config.buffer_size);
        Self::start_with_pool_capacity(reader_fd, writer_fd, config, pool_capacity)
    }

    fn start_with_pool_capacity(
        reader_fd: OwnedFd,
        writer_fd: OwnedFd,
        config: LinuxTunPumpConfig,
        pool_capacity: usize,
    ) -> io::Result<Self> {
        Self::start_with_backend(
            reader_fd,
            writer_fd,
            config,
            pool_capacity,
            ReadBackend::Threaded,
        )
    }

    fn start_with_backend(
        reader_fd: OwnedFd,
        writer_fd: OwnedFd,
        mut config: LinuxTunPumpConfig,
        pool_capacity: usize,
        backend: ReadBackend,
    ) -> io::Result<Self> {
        if config.buffer_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN buffer size must be non-zero",
            ));
        }
        if pool_capacity == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN buffer pool capacity must be non-zero",
            ));
        }
        set_nonblocking(&reader_fd)?;
        set_nonblocking(&writer_fd)?;

        let stop = LinuxTunPumpStop(Arc::new(AtomicBool::new(false)));
        let (from_tun_tx, mut from_tun) = mpsc::channel(FROM_TUN_CAPACITY);
        let (to_tun_tx, to_tun_rx) = std_mpsc::sync_channel(TO_TUN_CAPACITY);
        let downlink_slot = config
            .downlink_record_bytes
            .clamp(MIN_DOWNLINK_SLOT_BYTES, DOWNLINK_BUFFER_CAPACITY);
        let downlink_pool =
            BufferPool::new_downlink(reusable_downlink_buffer_count(downlink_slot), downlink_slot)?;
        let (recycle_tx, recycle_rx) = std_mpsc::sync_channel(pool_capacity);
        for _ in 0..pool_capacity {
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(config.buffer_size)
                .map_err(|error| {
                    io::Error::other(format!(
                        "could not reserve {}-byte TUN packet buffer: {error}",
                        config.buffer_size
                    ))
                })?;
            buffer.resize(config.buffer_size, 0);
            recycle_tx
                .send(buffer)
                .expect("new TUN buffer pool has all slots available");
        }

        // The writer's share of the config, taken before the reader thread consumes it.
        let writer_framing = config.framing;
        let write_drops = config.write_drops.take();

        let mut threads = Vec::new();
        #[cfg(target_os = "linux")]
        let pollable_from_tun;
        match backend {
            #[cfg(target_os = "linux")]
            ReadBackend::Pollable(runtime) if matches!(config.framing, TunFraming::Raw) => {
                pollable_from_tun = Some(pollable::Reader::new(
                    reader_fd,
                    recycle_tx,
                    recycle_rx,
                    stop.clone(),
                    runtime,
                )?);
                drop(from_tun_tx);
            }
            _ => {
                #[cfg(target_os = "linux")]
                {
                    pollable_from_tun = None;
                }
                let reader_stop = stop.clone();
                threads.push(
                    std::thread::Builder::new()
                        .name("qeli-tun-reader".into())
                        .spawn(move || {
                            reader_loop(
                                reader_fd,
                                from_tun_tx,
                                recycle_tx,
                                recycle_rx,
                                reader_stop,
                                config,
                            )
                        })?,
                );
            }
        }

        let writer_stop = stop.clone();
        let writer = match std::thread::Builder::new()
            .name("qeli-tun-writer".into())
            .spawn(move || {
                writer_loop(
                    writer_fd,
                    to_tun_rx,
                    writer_stop,
                    writer_framing,
                    write_drops,
                )
            }) {
            Ok(writer) => writer,
            Err(error) => {
                stop.request_stop();
                from_tun.close();
                drop(to_tun_tx);
                for reader in threads {
                    let _ = reader.join();
                }
                return Err(error);
            }
        };

        threads.push(writer);
        Ok(Self {
            from_tun,
            #[cfg(target_os = "linux")]
            pollable_from_tun,
            to_tun: Some(to_tun_tx),
            downlink_pool,
            stop,
            workers: TunWorkers::new(threads),
        })
    }

    pub fn stop_handle(&self) -> LinuxTunPumpStop {
        self.stop.clone()
    }

    pub(crate) fn sender_to_tun(&self) -> TunWriter {
        TunWriter {
            to_tun: self
                .to_tun
                .as_ref()
                .expect("TUN sender is unavailable after shutdown")
                .clone(),
            pool: self.downlink_pool.clone(),
        }
    }

    pub async fn recv_from_tun(&mut self) -> Option<TunPacket> {
        #[cfg(target_os = "linux")]
        if let Some(reader) = self.pollable_from_tun.as_mut() {
            return reader.recv().await;
        }
        self.from_tun.recv().await
    }

    pub(crate) fn try_recv_from_tun(
        &mut self,
        #[cfg(target_os = "linux")] reuse: Option<TunPacket>,
    ) -> Result<TunPacket, tokio::sync::mpsc::error::TryRecvError> {
        #[cfg(target_os = "linux")]
        if let Some(reader) = self.pollable_from_tun.as_mut() {
            return reader.try_recv(reuse);
        }
        #[cfg(target_os = "linux")]
        drop(reuse);
        self.from_tun.try_recv()
    }

    /// Stop both workers, close their descriptors and wait until ownership is released.
    pub async fn shutdown(mut self) {
        self.request_stop();
        self.workers.finish().await;
    }

    fn request_stop(&mut self) {
        self.stop.request_stop();
        self.from_tun.close();
        #[cfg(target_os = "linux")]
        self.pollable_from_tun.take();
        self.to_tun.take();
    }
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0
        && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn reusable_buffer_count(buffer_size: usize) -> usize {
    if buffer_size == 0 {
        return MIN_REUSABLE_BUFFERS;
    }
    (MAX_REUSABLE_BUFFER_BYTES / buffer_size).clamp(MIN_REUSABLE_BUFFERS, MAX_REUSABLE_BUFFERS)
}

fn reusable_downlink_buffer_count(buffer_capacity: usize) -> usize {
    if buffer_capacity == 0 {
        return MIN_DOWNLINK_BUFFERS;
    }
    (MAX_DOWNLINK_BUFFER_BYTES / buffer_capacity).clamp(MIN_DOWNLINK_BUFFERS, MAX_DOWNLINK_BUFFERS)
}

impl Drop for LinuxTunPump {
    fn drop(&mut self) {
        self.request_stop();
        // TunWorkers remains owned even when async shutdown has started. Its field Drop
        // joins before this pump is fully destroyed, including a cancelled shutdown waiter.
    }
}

fn reader_loop(
    reader_fd: OwnedFd,
    from_tun: mpsc::Sender<TunPacket>,
    recycle: std_mpsc::SyncSender<Vec<u8>>,
    available: std_mpsc::Receiver<Vec<u8>>,
    stop: LinuxTunPumpStop,
    config: LinuxTunPumpConfig,
) {
    log::info!("TUN reader started");
    'reader: loop {
        if stop.0.load(Ordering::Acquire) {
            break;
        }
        let mut buffer = match available.recv_timeout(READER_BUFFER_POLL) {
            Ok(buffer) => buffer,
            Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let read = loop {
            if stop.0.load(Ordering::Acquire) {
                break 'reader;
            }
            let read = unsafe {
                libc::read(
                    reader_fd.as_raw_fd(),
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    buffer.len(),
                )
            };
            if read >= 0 {
                break read;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    let mut poll_fd = libc::pollfd {
                        fd: reader_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let poll_result = unsafe { libc::poll(&mut poll_fd, 1, POLL_TIMEOUT_MS) };
                    if poll_result < 0 {
                        let poll_error = io::Error::last_os_error();
                        if poll_error.raw_os_error() != Some(libc::EINTR) {
                            log::warn!("TUN poll error: {poll_error}");
                            break 'reader;
                        }
                    }
                    continue;
                }
                _ => {
                    log::error!("TUN read error: {error}");
                    break 'reader;
                }
            }
        };
        if read == 0 {
            break;
        }

        let raw = &buffer[..read as usize];
        let range = match config.framing {
            TunFraming::Tap(headers) => {
                // ARP, NDP and Router Solicitation are valid Ethernet frames. Looking for a
                // control reply only after IP decapsulation made the IPv6 branches unreachable:
                // NS/RS stripped successfully and escaped into the L3 tunnel. Handle the local
                // L2 control plane first, then forward only ordinary IPv4/IPv6 payloads.
                if let Some(reply) = client_tap_control_reply(
                    raw,
                    TapGateway {
                        mac: headers.gateway_mac,
                        ipv4: headers.gateway_ipv4,
                        ipv4_prefix_len: headers.ipv4_prefix_len,
                        ipv6: headers.gateway_ipv6,
                        ipv6_prefix_len: headers.ipv6_prefix_len,
                    },
                ) {
                    let _ = unsafe {
                        libc::write(
                            reader_fd.as_raw_fd(),
                            reply.as_ptr() as *const libc::c_void,
                            reply.len(),
                        )
                    };
                    let _ = recycle.try_send(buffer);
                    continue;
                }
                if is_client_tap_control_frame(raw) {
                    let _ = recycle.try_send(buffer);
                    continue;
                }
                match strip_ethernet_header(raw) {
                    Some(ip) => {
                        let start = ip.as_ptr() as usize - raw.as_ptr() as usize;
                        start..start + ip.len()
                    }
                    None => {
                        let _ = recycle.try_send(buffer);
                        continue;
                    }
                }
            }
            TunFraming::Utun => {
                let Some(packet) = raw.get(4..) else {
                    let _ = recycle.try_send(buffer);
                    continue;
                };
                let Some((expected_family, _)) = packet_family(packet) else {
                    let _ = recycle.try_send(buffer);
                    continue;
                };
                let actual_family = u32::from_be_bytes(raw[..4].try_into().unwrap());
                if actual_family != expected_family {
                    let _ = recycle.try_send(buffer);
                    continue;
                }
                4..raw.len()
            }
            TunFraming::Raw => 0..raw.len(),
        };
        let packet = TunPacket::new(buffer, range, recycle.clone());
        if from_tun.blocking_send(packet).is_err() {
            break;
        }
    }
    log::info!("TUN reader stopped");
}

fn writer_loop(
    writer_fd: OwnedFd,
    to_tun: std_mpsc::Receiver<PooledBuffer>,
    stop: LinuxTunPumpStop,
    framing: TunFraming,
    write_drops: Option<crate::transport_core::udp_buffer::DropSink>,
) {
    log::info!("TUN writer started");
    'writer: loop {
        if stop.0.load(Ordering::Acquire) {
            break;
        }
        let packet = match to_tun.recv_timeout(WRITER_STOP_POLL) {
            Ok(packet) => packet,
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                if stop.0.load(Ordering::Acquire) {
                    break;
                }
                continue;
            }
            Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if packet.is_empty() {
            continue;
        }

        let Some((address_family, ethertype)) = packet_family(&packet) else {
            log::warn!("dropping malformed non-IP packet at TUN writer boundary");
            continue;
        };
        let mut header = [0u8; ETHERNET_HEADER_LEN];
        let header_len = match framing {
            TunFraming::Raw => 0,
            TunFraming::Tap(headers) => {
                let destination = destination_mac_for_ip(&packet).unwrap_or(headers.client_mac);
                header = ethernet_header(&destination, &headers.gateway_mac, ethertype);
                ETHERNET_HEADER_LEN
            }
            TunFraming::Utun => {
                header[..4].copy_from_slice(&address_family.to_be_bytes());
                4
            }
        };
        let expected = header_len + packet.len();
        loop {
            let written = unsafe {
                if header_len == 0 {
                    libc::write(
                        writer_fd.as_raw_fd(),
                        packet.as_ptr() as *const libc::c_void,
                        packet.len(),
                    )
                } else {
                    let vectors = [
                        libc::iovec {
                            iov_base: header.as_mut_ptr() as *mut libc::c_void,
                            iov_len: header_len,
                        },
                        libc::iovec {
                            iov_base: packet.as_ptr() as *mut libc::c_void,
                            iov_len: packet.len(),
                        },
                    ];
                    libc::writev(
                        writer_fd.as_raw_fd(),
                        vectors.as_ptr(),
                        vectors.len() as i32,
                    )
                }
            };
            if written >= 0 {
                if written as usize != expected {
                    log::warn!(
                        "TUN writer accepted only {written} of {} packet bytes",
                        expected
                    );
                }
                break;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) | Some(libc::EAGAIN) => {
                    log::debug!("TUN writer dropped packet ({error})");
                    if let Some(drops) = write_drops.as_ref() {
                        drops.note();
                    }
                    break;
                }
                _ => {
                    log::warn!("TUN writer fatal write error ({error}) - stopping");
                    break 'writer;
                }
            }
        }
    }
    log::info!("TUN writer stopped");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    fn packet_pair() -> (UnixDatagram, OwnedFd) {
        let (test_end, pump_end) = UnixDatagram::pair().unwrap();
        pump_end.set_nonblocking(true).unwrap();
        (test_end, pump_end.into())
    }

    #[test]
    fn record_sized_slots_buy_far_more_buffers_than_the_protocol_maximum() {
        // The defect this guards: a slot sized for one protocol-maximum record (16.3 KiB) let a
        // 4 MiB budget hold only 251 buffers — about 13 ms of traffic at 200 Mbit/s — so any
        // stall in the TUN writer exhausted the pool and the receive path dropped datagrams the
        // kernel had already delivered. A real record on a 1400-byte tunnel is ~1.6 KiB.
        let max_record = reusable_downlink_buffer_count(DOWNLINK_BUFFER_CAPACITY);
        let real_record = reusable_downlink_buffer_count(1400 + 400 + 128);
        assert!(
            real_record >= 8 * max_record,
            "record-sized slots must buy an order of magnitude more buffers: {real_record} vs {max_record}"
        );
        // The pool now runs into the ceiling rather than into the byte budget — which is the
        // point: it is as deep as the queue it feeds, and still inside the memory budget.
        assert_eq!(real_record, MAX_DOWNLINK_BUFFERS);
        assert!(real_record * (1400 + 400 + 128) <= MAX_DOWNLINK_BUFFER_BYTES);
    }

    #[test]
    fn downlink_slot_is_clamped_both_ways() {
        // A bogus MTU must not produce slivers, and nothing may exceed one full record.
        assert_eq!(
            0usize.clamp(MIN_DOWNLINK_SLOT_BYTES, DOWNLINK_BUFFER_CAPACITY),
            MIN_DOWNLINK_SLOT_BYTES
        );
        assert_eq!(
            usize::MAX.clamp(MIN_DOWNLINK_SLOT_BYTES, DOWNLINK_BUFFER_CAPACITY),
            DOWNLINK_BUFFER_CAPACITY
        );
    }

    #[test]
    fn reusable_pool_stays_within_its_memory_budget() {
        for buffer_size in [576, 1500, 65_535, 1024 * 1024] {
            let count = reusable_buffer_count(buffer_size);
            assert!((MIN_REUSABLE_BUFFERS..=MAX_REUSABLE_BUFFERS).contains(&count));
            assert!(count * buffer_size <= MAX_REUSABLE_BUFFER_BYTES);
        }
        let count = reusable_downlink_buffer_count(DOWNLINK_BUFFER_CAPACITY);
        assert!((MIN_DOWNLINK_BUFFERS..=MAX_DOWNLINK_BUFFERS).contains(&count));
        assert!(count * DOWNLINK_BUFFER_CAPACITY <= MAX_DOWNLINK_BUFFER_BYTES);
    }

    #[tokio::test]
    async fn pumps_packets_in_both_directions() {
        let (reader_test, reader_fd) = packet_pair();
        let (writer_test, writer_fd) = packet_pair();
        writer_test
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Raw,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();

        let uplink = [0x45, 0, 0, 20, 1, 2, 3, 4];
        reader_test.send(&uplink).unwrap();
        let received = tokio::time::timeout(Duration::from_secs(1), pump.recv_from_tun())
            .await
            .expect("TUN reader did not forward a packet")
            .expect("TUN reader stopped unexpectedly");
        assert_eq!(&*received, &uplink);

        let mut downlink = vec![0u8; 40];
        downlink[0] = 0x60;
        downlink[6] = 59; // No Next Header
        let tun_writer = pump.sender_to_tun();
        let mut packet = tun_writer.acquire().await.unwrap();
        packet.as_vec_mut().extend_from_slice(&downlink);
        tun_writer.try_send(packet).unwrap();
        let mut received = [0u8; 64];
        let count = writer_test.recv(&mut received).unwrap();
        assert_eq!(&received[..count], downlink);

        pump.shutdown().await;
    }

    #[tokio::test]
    async fn writer_returns_downlink_allocation_after_the_write() {
        let (_reader_test, reader_fd) = packet_pair();
        let (writer_test, writer_fd) = packet_pair();
        writer_test
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Raw,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();
        let writer = pump.sender_to_tun();
        // Must mirror what the pump was given (`downlink_record_bytes` above), not the
        // protocol maximum: the two differ by an order of magnitude now.
        let pool_count = reusable_downlink_buffer_count(2048);
        let mut packet = writer.acquire().await.unwrap();
        let mut ipv4 = vec![0u8; 20];
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet.as_vec_mut().extend_from_slice(&ipv4);
        let allocation = packet.as_ptr();
        let mut held = Vec::with_capacity(pool_count - 1);
        for _ in 1..pool_count {
            held.push(writer.acquire().await.unwrap());
        }
        assert!(writer.try_acquire().is_none());

        writer.try_send(packet).unwrap();
        let mut received = [0u8; 64];
        assert_eq!(writer_test.recv(&mut received).unwrap(), ipv4.len());
        let reused = tokio::time::timeout(Duration::from_secs(1), writer.acquire())
            .await
            .expect("TUN writer did not return its completed allocation")
            .unwrap();
        assert_eq!(reused.as_ptr(), allocation);

        drop(held);
        drop(reused);
        pump.shutdown().await;
    }

    #[tokio::test]
    async fn tap_mode_strips_and_restores_ethernet_headers() {
        let (reader_test, reader_fd) = packet_pair();
        let (writer_test, writer_fd) = packet_pair();
        reader_test
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        writer_test
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let headers = TapHeaders {
            client_mac: [2, 0, 0, 0, 0, 2],
            gateway_mac: [2, 0, 0, 0, 0, 1],
            gateway_ipv4: Some("10.0.0.1".parse().unwrap()),
            ipv4_prefix_len: 24,
            gateway_ipv6: Some("fd71::1".parse().unwrap()),
            ipv6_prefix_len: 64,
        };
        let mut pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Tap(headers),
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();
        let ip_packet = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let mut frame =
            ethernet_header(&headers.gateway_mac, &headers.client_mac, ETHERTYPE_IPV4).to_vec();
        frame.extend_from_slice(&ip_packet);
        frame.resize(60, 0); // Standard Ethernet padding must stay outside the L3 packet.
        reader_test.send(&frame).unwrap();
        let received = tokio::time::timeout(Duration::from_secs(1), pump.recv_from_tun())
            .await
            .expect("TAP reader did not forward an IP packet")
            .expect("TAP reader stopped unexpectedly");
        assert_eq!(&*received, ip_packet);

        let tun_writer = pump.sender_to_tun();
        let mut packet = tun_writer.acquire().await.unwrap();
        packet.as_vec_mut().extend_from_slice(&ip_packet);
        tun_writer.try_send(packet).unwrap();
        let mut received = [0u8; 128];
        let count = writer_test.recv(&mut received).unwrap();
        let mut expected =
            ethernet_header(&headers.client_mac, &headers.gateway_mac, ETHERTYPE_IPV4).to_vec();
        expected.extend_from_slice(&ip_packet);
        assert_eq!(&received[..count], expected);

        let mut ipv6_packet = vec![0u8; 40];
        ipv6_packet[0] = 0x60;
        ipv6_packet[6] = 59;
        let mut frame =
            ethernet_header(&headers.gateway_mac, &headers.client_mac, ETHERTYPE_IPV6).to_vec();
        frame.extend_from_slice(&ipv6_packet);
        frame.resize(60, 0);
        reader_test.send(&frame).unwrap();
        let outbound_ipv6 = pump.recv_from_tun().await.unwrap();
        assert_eq!(&*outbound_ipv6, ipv6_packet);

        let mut packet = tun_writer.acquire().await.unwrap();
        packet.as_vec_mut().extend_from_slice(&ipv6_packet);
        tun_writer.try_send(packet).unwrap();
        let count = writer_test.recv(&mut received).unwrap();
        let mut expected =
            ethernet_header(&headers.client_mac, &headers.gateway_mac, ETHERTYPE_IPV6).to_vec();
        expected.extend_from_slice(&ipv6_packet);
        assert_eq!(&received[..count], expected);

        // Router Solicitation is a valid IPv6 Ethernet frame, but it belongs to the local
        // TAP control plane. It must receive a Router Advertisement on the TAP fd and must
        // never appear on the L3 transport queue.
        let mut solicitation = vec![0u8; 14 + 40 + 8];
        solicitation[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
        solicitation[6..12].copy_from_slice(&headers.client_mac);
        solicitation[12..14].copy_from_slice(&ETHERTYPE_IPV6);
        solicitation[14] = 0x60;
        solicitation[18..20].copy_from_slice(&8u16.to_be_bytes());
        solicitation[20] = 58;
        solicitation[21] = 255;
        solicitation[22..38]
            .copy_from_slice(&"fe80::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        solicitation[38..54]
            .copy_from_slice(&"ff02::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        solicitation[54] = 133;
        reader_test.send(&solicitation).unwrap();
        let count = reader_test.recv(&mut received).unwrap();
        assert!(count >= 14 + 40 + 8);
        assert_eq!(&received[12..14], &ETHERTYPE_IPV6);
        assert_eq!(received[54], 134);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), pump.recv_from_tun())
                .await
                .is_err(),
            "TAP Router Solicitation leaked into the L3 transport queue"
        );

        pump.shutdown().await;
    }

    #[tokio::test]
    async fn utun_mode_strips_and_restores_address_family_prefix() {
        let (reader_test, reader_fd) = packet_pair();
        let (writer_test, writer_fd) = packet_pair();
        writer_test
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Utun,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();
        let ip_packet = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let mut framed = 2u32.to_be_bytes().to_vec();
        framed.extend_from_slice(&ip_packet);
        reader_test.send(&framed).unwrap();

        let outbound = pump.recv_from_tun().await.unwrap();
        assert_eq!(&*outbound, ip_packet);

        let writer = pump.sender_to_tun();
        let mut inbound = writer.acquire().await.unwrap();
        inbound.as_vec_mut().extend_from_slice(&ip_packet);
        writer.try_send(inbound).unwrap();
        let mut got = [0u8; 64];
        let read = writer_test.recv(&mut got).unwrap();
        assert_eq!(&got[..read], framed);

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 59;
        let mut framed = DARWIN_AF_INET6.to_be_bytes().to_vec();
        framed.extend_from_slice(&ipv6);
        reader_test.send(&framed).unwrap();
        assert_eq!(&*pump.recv_from_tun().await.unwrap(), ipv6);

        let mut inbound = writer.acquire().await.unwrap();
        inbound.as_vec_mut().extend_from_slice(&ipv6);
        writer.try_send(inbound).unwrap();
        let read = writer_test.recv(&mut got).unwrap();
        assert_eq!(&got[..read], framed);

        pump.shutdown().await;
    }

    #[tokio::test]
    async fn reader_waits_for_and_reuses_a_returned_buffer() {
        let (reader_test, reader_fd) = packet_pair();
        let (_writer_test, writer_fd) = packet_pair();
        let mut pump = LinuxTunPump::start_with_pool_capacity(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Raw,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
            2,
        )
        .unwrap();
        let packets = [
            [0x45, 0, 0, 20, 1, 0, 0, 1],
            [0x45, 0, 0, 20, 2, 0, 0, 2],
            [0x45, 0, 0, 20, 3, 0, 0, 3],
        ];

        reader_test.send(&packets[0]).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(1), pump.recv_from_tun())
            .await
            .unwrap()
            .unwrap();
        let first_allocation = first.as_ptr();
        reader_test.send(&packets[1]).unwrap();
        let second = tokio::time::timeout(Duration::from_secs(1), pump.recv_from_tun())
            .await
            .unwrap()
            .unwrap();

        // Both pool buffers are held by the caller. The third datagram may wait in the
        // kernel, but the reader must not allocate a fallback buffer to forward it.
        reader_test.send(&packets[2]).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), pump.recv_from_tun())
                .await
                .is_err()
        );

        drop(first);
        let third = tokio::time::timeout(Duration::from_secs(1), pump.recv_from_tun())
            .await
            .expect("reader did not resume after a pooled buffer was returned")
            .expect("TUN reader stopped unexpectedly");
        assert_eq!(&*third, &packets[2]);
        assert_eq!(third.as_ptr(), first_allocation);

        drop(second);
        drop(third);
        pump.shutdown().await;
    }

    #[tokio::test]
    async fn idle_shutdown_releases_both_descriptors() {
        let (_reader_test, reader_fd) = packet_pair();
        let (_writer_test, writer_fd) = packet_pair();
        let pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Raw,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();

        tokio::time::timeout(Duration::from_secs(1), pump.shutdown())
            .await
            .expect("idle TUN workers did not stop within their bounded poll interval");
    }

    #[test]
    fn drop_waits_until_both_descriptor_peers_disconnect() {
        let (reader_test, reader_fd) = packet_pair();
        let (writer_test, writer_fd) = packet_pair();
        let pump = LinuxTunPump::start(
            reader_fd,
            writer_fd,
            LinuxTunPumpConfig {
                buffer_size: 2048,
                framing: TunFraming::Raw,
                downlink_record_bytes: 2048,
                write_drops: None,
            },
        )
        .unwrap();

        drop(pump);

        // Do not inspect the old raw fd numbers: parallel tests may legitimately reuse either
        // number immediately after close. A connected Unix datagram send fails only after the
        // corresponding worker-owned endpoint is gone, which is the lifecycle invariant here.
        assert!(reader_test.send(&[1]).is_err());
        assert!(writer_test.send(&[1]).is_err());
    }
    #[test]
    fn cancelled_queued_shutdown_closes_descriptors_before_return() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (started, ready) = tokio::sync::oneshot::channel();
            let (unblock_pool, pool_wait) = std_mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = pool_wait.recv_timeout(Duration::from_secs(5));
            });
            ready.await.unwrap();
            let (reader_test, reader_fd) = packet_pair();
            let (writer_test, writer_fd) = packet_pair();
            let pump = LinuxTunPump::start(
                reader_fd,
                writer_fd,
                LinuxTunPumpConfig {
                    buffer_size: 2048,
                    framing: TunFraming::Raw,
                    downlink_record_bytes: 2048,
                    write_drops: None,
                },
            )
            .unwrap();
            let mut shutdown = Box::pin(pump.shutdown());
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(shutdown.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(shutdown);
            assert!(reader_test.send(&[1]).is_err());
            assert!(writer_test.send(&[1]).is_err());
            assert!(!blocker.is_finished());
            drop(unblock_pool);
            blocker.await.unwrap();
        });
    }
}
