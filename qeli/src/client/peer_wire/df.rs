//! Socket-level no-fragmentation for probes and data above the legacy budget.
use std::io;
use std::sync::Arc;
use tokio::net::UdpSocket;

pub(super) struct DontFragment {
    socket: Arc<UdpSocket>,
    ipv6: bool,
    original: i32,
    active: bool,
}

impl DontFragment {
    pub(super) fn new(socket: Arc<UdpSocket>, ipv6: bool) -> io::Result<Self> {
        let original = option(&socket, ipv6, None)?;
        Ok(Self {
            socket,
            ipv6,
            original,
            active: false,
        })
    }

    pub(super) fn set(&mut self, active: bool) -> io::Result<()> {
        if self.active != active {
            option(
                &self.socket,
                self.ipv6,
                Some(if active { ENABLED } else { self.original }),
            )?;
            self.active = active;
        }
        Ok(())
    }
}

impl Drop for DontFragment {
    fn drop(&mut self) {
        let _ = self.set(false);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const ENABLED: i32 = crate::protocol::data_frag::ACTIVE_PMTUDISC_MODE;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ENABLED: i32 = 1;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn option(socket: &UdpSocket, ipv6: bool, value: Option<i32>) -> io::Result<i32> {
    use std::os::fd::AsRawFd;

    let level = if ipv6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let name = if ipv6 { 23 } else { libc::IP_MTU_DISCOVER };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let name = if ipv6 { 62 } else { 28 };
    let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
    let mut result = 0i32;
    // SAFETY: integer socket option with the platform ABI length and a live borrowed FD.
    let status = unsafe {
        match value {
            Some(value) => libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&value as *const i32).cast(),
                length,
            ),
            None => libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&mut result as *mut i32).cast(),
                &mut length,
            ),
        }
    };
    if status == 0 {
        Ok(result)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "windows")]
fn option(socket: &UdpSocket, ipv6: bool, value: Option<i32>) -> io::Result<i32> {
    use std::os::windows::io::AsRawSocket;

    #[link(name = "ws2_32")]
    extern "system" {
        fn getsockopt(
            socket: usize,
            level: i32,
            name: i32,
            value: *mut u8,
            length: *mut i32,
        ) -> i32;
        fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, length: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    let level = if ipv6 { 41 } else { 0 };
    let name = 14; // IP_DONTFRAGMENT / IPV6_DONTFRAG
    let mut length = std::mem::size_of::<i32>() as i32;
    let mut result = 0i32;
    // SAFETY: integer Winsock option with the platform ABI length and a live borrowed socket.
    unsafe {
        let status = match value {
            Some(value) => setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&value as *const i32).cast(),
                length,
            ),
            None => getsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&mut result as *mut i32).cast(),
                &mut length,
            ),
        };
        if status == 0 {
            Ok(result)
        } else {
            Err(io::Error::from_raw_os_error(WSAGetLastError()))
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
fn option(_: &UdpSocket, _: bool, _: Option<i32>) -> io::Result<i32> {
    Err(io::ErrorKind::Unsupported.into())
}
