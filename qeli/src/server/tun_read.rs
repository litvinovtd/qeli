use std::io;
use std::os::fd::RawFd;

use crate::transport_core::buffer_pool::BufferPool;

use super::{server_tun_read_buffer_count, SERVER_TUN_READ_POOL_BYTES};

// A slot fits the largest supported tunnel packet plus a TAP Ethernet header.
// The overflow pool still covers the full configured kernel read limit.
const COMPACT_SLOT_BYTES: usize = crate::protocol::packet::MAX_RECORD_SIZE;

struct Layout {
    slots: usize,
    slot_bytes: usize,
    overflow_slots: usize,
    tail_bytes: usize,
}

impl Layout {
    fn new(queues: usize, read_limit: usize, frame_bytes: usize) -> Self {
        let queues = queues.max(1);
        let slots = server_tun_read_buffer_count(queues, read_limit);
        if read_limit > COMPACT_SLOT_BYTES && frame_bytes <= COMPACT_SLOT_BYTES {
            let tail_bytes = read_limit - COMPACT_SLOT_BYTES;
            // Reserve a full slot and read scratch per queue for frames above the usual
            // size, including frames read after an external MTU change.
            let reserved = queues.saturating_mul(read_limit.saturating_add(tail_bytes));
            let compact_slots =
                SERVER_TUN_READ_POOL_BYTES.saturating_sub(reserved) / COMPACT_SLOT_BYTES;
            if compact_slots > slots {
                return Self {
                    slots: compact_slots,
                    slot_bytes: COMPACT_SLOT_BYTES,
                    overflow_slots: queues,
                    tail_bytes,
                };
            }
        }
        Self {
            slots,
            slot_bytes: read_limit,
            overflow_slots: 0,
            tail_bytes: 0,
        }
    }

    fn payload_bytes(&self, read_limit: usize) -> usize {
        self.slots.saturating_mul(self.slot_bytes).saturating_add(
            self.overflow_slots
                .saturating_mul(read_limit.saturating_add(self.tail_bytes)),
        )
    }
}

pub(super) struct ReadPools {
    pub(super) primary: BufferPool,
    pub(super) overflow: Option<BufferPool>,
    pub(super) tail_bytes: usize,
    pub(super) payload_bytes: usize,
}

impl ReadPools {
    pub(super) fn new(queues: usize, read_limit: usize, frame_bytes: usize) -> io::Result<Self> {
        let layout = Layout::new(queues, read_limit, frame_bytes);
        Ok(Self {
            primary: BufferPool::new(layout.slots, layout.slot_bytes)?,
            overflow: (layout.overflow_slots > 0)
                .then(|| BufferPool::new(layout.overflow_slots, read_limit))
                .transpose()?,
            tail_bytes: layout.tail_bytes,
            payload_bytes: layout.payload_bytes(read_limit),
        })
    }
}

pub(super) fn read(
    fd: RawFd,
    limit: usize,
    packet: &mut Vec<u8>,
    tail: &mut Vec<u8>,
) -> io::Result<usize> {
    packet.clear();
    tail.clear();
    // Let the kernel initialize the spare capacity. Zeroing a full slot per
    // packet caused a downlink regression in 0.7.15.
    let prefix = packet.spare_capacity_mut();
    let spill = tail.spare_capacity_mut();
    let prefix_len = prefix.len().min(limit);
    let spill_len = spill.len().min(limit - prefix_len);
    // SAFETY: the two writable regions are disjoint and their lengths are
    // bounded by their spare capacities. Both remain live during the syscall.
    let n = unsafe {
        if spill_len == 0 {
            libc::read(fd, prefix.as_mut_ptr().cast(), prefix_len)
        } else {
            let iov = [
                libc::iovec {
                    iov_base: prefix.as_mut_ptr().cast(),
                    iov_len: prefix_len,
                },
                libc::iovec {
                    iov_base: spill.as_mut_ptr().cast(),
                    iov_len: spill_len,
                },
            ];
            libc::readv(fd, iov.as_ptr(), iov.len() as libc::c_int)
        }
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    let prefix_read = n.min(prefix_len);
    // SAFETY: read and readv initialize exactly these prefixes in order.
    unsafe {
        packet.set_len(prefix_read);
        tail.set_len(n - prefix_read);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::fd::AsRawFd, os::unix::net::UnixDatagram};

    #[test]
    fn compact_layout_reserves_room_for_large_frames() {
        let frame_bytes = crate::protocol::packet::MAX_TUNNEL_MTU + 14;
        let layout = Layout::new(2, 65_536, frame_bytes);
        assert_eq!(layout.slots, 2002);
        assert_eq!(layout.slot_bytes, COMPACT_SLOT_BYTES);
        assert!(layout.slot_bytes >= frame_bytes);
        assert_eq!(layout.overflow_slots, 2);
        assert_eq!(layout.slot_bytes + layout.tail_bytes, 65_536);
        let bytes = layout.payload_bytes(65_536);
        assert!(bytes <= SERVER_TUN_READ_POOL_BYTES);
        assert!(bytes + layout.slot_bytes > SERVER_TUN_READ_POOL_BYTES);
    }

    #[test]
    fn uses_full_slots_for_large_frames_or_when_compacting_cannot_add_slots() {
        for (queues, limit, frame) in [(2, 16_384, 1400), (2, 65_536, 40_000), (256, 65_536, 1400)]
        {
            let layout = Layout::new(queues, limit, frame);
            assert_eq!(layout.slots, server_tun_read_buffer_count(queues, limit));
            assert_eq!(layout.slot_bytes, limit);
            assert_eq!(layout.overflow_slots, 0);
            assert_eq!(layout.tail_bytes, 0);
        }
    }

    #[test]
    fn read_preserves_the_configured_limit_across_both_regions() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let mut packet = Vec::with_capacity(8);
        let mut tail = Vec::with_capacity(16);
        let data: Vec<u8> = (0..20).collect();
        for size in [4, 12, 20, 2] {
            sender.send(&data[..size]).unwrap();
            let received = read(receiver.as_raw_fd(), 16, &mut packet, &mut tail).unwrap();
            assert_eq!(received, size.min(16));
            assert_eq!(
                [packet.as_slice(), tail.as_slice()].concat(),
                data[..received]
            );
            assert_eq!(tail.len(), received.saturating_sub(8));
        }
    }
}
