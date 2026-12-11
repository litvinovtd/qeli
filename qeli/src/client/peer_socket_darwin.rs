//! Darwin binding shared by the macOS and iOS peer underlays.
use anyhow::{ensure, Result};
use socket2::Socket;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::ptr;

struct Interfaces(*mut libc::ifaddrs);

impl Drop for Interfaces {
    fn drop(&mut self) {
        // SAFETY: this list came from a successful getifaddrs call.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn socket_address(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: the kernel provides storage of at least sa_len bytes. Check the
    // family and length before reading the layout-specific fields.
    unsafe {
        match i32::from((*address).sa_family) {
            libc::AF_INET if usize::from((*address).sa_len) >= size_of::<libc::sockaddr_in>() => {
                let v4 = &*address.cast::<libc::sockaddr_in>();
                Some(Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes()).into())
            }
            libc::AF_INET6 if usize::from((*address).sa_len) >= size_of::<libc::sockaddr_in6>() => {
                let v6 = &*address.cast::<libc::sockaddr_in6>();
                Some(Ipv6Addr::from(v6.sin6_addr.s6_addr).into())
            }
            _ => None,
        }
    }
}

pub(super) fn interface_for(source: IpAddr) -> Result<u32> {
    let mut list = ptr::null_mut();
    // SAFETY: list is writable and is released by Interfaces after success.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let addresses = Interfaces(list);
    let mut entry = addresses.0;
    let mut index = None;
    while !entry.is_null() {
        // SAFETY: entries and names belong to the live getifaddrs list.
        let iface = unsafe { &*entry };
        entry = iface.ifa_next;
        if iface.ifa_flags & libc::IFF_UP as u32 == 0
            || iface.ifa_flags & libc::IFF_LOOPBACK as u32 != 0
            || iface.ifa_name.is_null()
            || socket_address(iface.ifa_addr) != Some(source)
        {
            continue;
        }
        let name = unsafe { CStr::from_ptr(iface.ifa_name) };
        if name.to_bytes().starts_with(b"utun") || name.to_bytes().starts_with(b"ipsec") {
            continue;
        }
        let candidate = unsafe { libc::if_nametoindex(iface.ifa_name) };
        if candidate == 0 {
            continue;
        }
        ensure!(
            index.is_none_or(|old| old == candidate),
            "ambiguous Darwin peer source interface"
        );
        index = Some(candidate);
    }
    index.ok_or_else(|| anyhow::anyhow!("no active physical interface owns the Darwin peer source"))
}

pub(super) fn bind_interface(socket: &Socket, source: IpAddr, index: u32) -> Result<()> {
    ensure!(
        interface_for(source)? == index,
        "Darwin peer source changed physical interface"
    );
    let (level, option) = if source.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    // SAFETY: the fd is borrowed from a live socket, and Darwin's option
    // receives an interface index in host byte order.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&index as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
