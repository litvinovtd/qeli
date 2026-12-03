use std::os::fd::{AsRawFd, BorrowedFd};

pub(crate) fn read<'a>(socket: BorrowedFd<'_>, bytes: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut len = libc::socklen_t::try_from(bytes.len()).ok()?;
    // SAFETY: the borrowed descriptor stays open and the initialized buffer
    // has exactly the capacity declared to getsockopt.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            bytes.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return None;
    }
    bytes.get(..len as usize)
}
