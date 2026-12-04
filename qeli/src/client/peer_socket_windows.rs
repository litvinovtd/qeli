//! Windows socket binding for the common direct-peer data plane.
use crate::config::client::PeerDirectTransport;
use crate::transport_core::windows_peer_policy::{Callback, Permit};
use anyhow::{ensure, Context, Result};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::ffi::c_void;
use std::io;
use std::net::SocketAddr;
use std::os::windows::io::{AsRawSocket, AsSocket, BorrowedSocket, RawSocket};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

const SOL_SOCKET: i32 = 0xffff;
const SO_EXCLUSIVEADDRUSE: i32 = -5;
const IP_UNICAST_IF: i32 = 31; // same option number for IPv6

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, len: i32) -> i32;
    fn getsockopt(socket: usize, level: i32, name: i32, value: *mut u8, len: *mut i32) -> i32;
    fn WSAGetLastError() -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetBestInterfaceEx(destination: *const c_void, index: *mut u32) -> u32;
}

fn socket_option(socket: &Socket, level: i32, name: i32, value: [u8; 4]) -> Result<()> {
    // SAFETY: socket remains live during the call, value is a DWORD.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            name,
            value.as_ptr().cast(),
            4,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    relay: SocketAddr,
    source: SocketAddr,
    index: u32,
}

impl Binding {
    fn read(socket: &Socket) -> Result<Self> {
        let relay = socket
            .peer_addr()?
            .as_socket()
            .context("missing Windows relay endpoint")?;
        let mut source = socket
            .local_addr()?
            .as_socket()
            .context("missing Windows relay source")?;
        source.set_port(0);
        ensure!(
            !source.ip().is_unspecified() && source.is_ipv4() == relay.is_ipv4(),
            "invalid Windows relay source"
        );
        let level = if source.is_ipv4() { 0 } else { 41 };
        let mut bytes = [0; 4];
        let mut len = 4;
        // SAFETY: both output locations are valid for the duration of Winsock's call.
        let result = unsafe {
            getsockopt(
                socket.as_raw_socket() as usize,
                level,
                IP_UNICAST_IF,
                bytes.as_mut_ptr(),
                &mut len,
            )
        };
        ensure!(
            result == 0 && len == 4,
            "cannot read Windows carrier interface"
        );
        // Winsock reads both selectors in host order. Only the IPv4
        // setsockopt argument uses network byte order.
        let mut index = u32::from_ne_bytes(bytes);
        if index == 0 {
            let destination = socket2::SockAddr::from(relay);
            // SAFETY: the live sockaddr represents a supported IP family.
            let result = unsafe { GetBestInterfaceEx(destination.as_ptr().cast(), &mut index) };
            ensure!(
                result == 0 && index != 0,
                "cannot resolve the Windows carrier interface ({result})"
            );
        }
        Ok(Self {
            relay,
            source,
            index,
        })
    }

    fn socket(self, ty: Type, protocol: Protocol, port: u16) -> Result<Socket> {
        let mut local = self.source;
        local.set_port(port);
        let socket = Socket::new(Domain::for_address(local), ty, Some(protocol))?;
        if local.is_ipv6() {
            socket.set_only_v6(true)?;
            socket_option(&socket, 41, IP_UNICAST_IF, self.index.to_ne_bytes())?;
        } else {
            socket_option(&socket, 0, IP_UNICAST_IF, self.index.to_be_bytes())?;
        }
        socket_option(&socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1u32.to_ne_bytes())?;
        socket.set_nonblocking(true)?;
        socket.bind(&local.into())?;
        Ok(socket)
    }
}

pub(crate) struct PeerPrimary {
    binding: watch::Sender<Option<Binding>>,
    pending: Mutex<Option<(u64, Socket)>>,
}

impl PeerPrimary {
    pub(crate) fn new() -> Self {
        Self {
            binding: watch::channel(None).0,
            pending: Mutex::default(),
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.binding.borrow().is_some()
    }

    pub(crate) fn initial(&self, socket: &impl AsSocket) {
        self.publish(&SockRef::from(socket));
    }

    fn publish(&self, socket: &Socket) {
        self.binding.send_replace(
            Binding::read(socket)
                .map_err(|error| log::debug!("Windows direct carrier unavailable: {error}"))
                .ok(),
        );
    }

    pub(crate) fn binding_candidate(&self, id: u64, raw: i64) {
        let socket = RawSocket::try_from(raw).ok().and_then(|raw| {
            // SAFETY: called synchronously from BIND_SOCKET while the dialer
            // owns this socket. Clone ownership before returning to the caller.
            let socket = unsafe { BorrowedSocket::borrow_raw(raw) };
            socket.try_clone_to_owned().ok().map(Socket::from)
        });
        *crate::util::lock_or_recover(&self.pending, "peer::windows_candidate") =
            socket.map(|socket| (id, socket));
    }

    fn take(&self, id: u64) -> Option<Socket> {
        let mut pending = crate::util::lock_or_recover(&self.pending, "peer::windows_candidate");
        pending
            .as_ref()
            .is_some_and(|(current, _)| *current == id)
            .then(|| pending.take().expect("checked candidate").1)
    }

    pub(crate) fn committed(&self, id: u64) {
        if let Some(socket) = self.take(id) {
            self.publish(&socket);
        } else {
            self.binding.send_replace(None);
        }
    }

    pub(crate) fn aborted(&self, id: u64) {
        drop(self.take(id));
    }

    pub(crate) fn underlay(&self, policy: Option<Callback>) -> PeerUnderlay {
        PeerUnderlay {
            primary: self.binding.subscribe(),
            policy,
        }
    }
}

#[derive(Clone)]
pub(crate) struct PeerUnderlay {
    primary: watch::Receiver<Option<Binding>>,
    policy: Option<Callback>,
}

pub(super) struct PeerSockets {
    pub udp: Arc<UdpSocket>,
    pub listener: Arc<TcpListener>,
    pub outbound: PeerConnector,
    _udp_permit: Option<Permit>,
    _tcp_permit: Option<Permit>,
}

pub(super) struct Reservation {
    connector: PeerConnector,
    udp: Arc<UdpSocket>,
    listener: Arc<TcpListener>,
}

impl Reservation {
    pub(super) fn port(&self) -> u16 {
        self.connector.port
    }

    pub(super) fn current(&self) -> bool {
        self.connector.current()
    }
}

#[derive(Clone)]
pub(super) struct PeerConnector {
    underlay: PeerUnderlay,
    binding: Binding,
    peer: SocketAddr,
    port: u16,
}

pub(super) type ObservedUdpGuard = Option<Permit>;

impl PeerUnderlay {
    pub(super) async fn still_current(&self, connector: &PeerConnector) -> bool {
        *self.primary.borrow() == Some(connector.binding)
    }

    pub(super) async fn reserve(&self) -> Result<Reservation> {
        let binding = (*self.primary.borrow()).context("no committed Windows carrier")?;
        for _ in 0..4 {
            let tcp = binding.socket(Type::STREAM, Protocol::TCP, 0)?;
            let port = tcp
                .local_addr()?
                .as_socket()
                .context("missing Windows peer port")?
                .port();
            if port < crate::protocol::control_v2::peer::MIN_PEER_PORT {
                continue;
            }
            let udp = match binding.socket(Type::DGRAM, Protocol::UDP, port) {
                Err(error)
                    if error.downcast_ref::<io::Error>().is_some_and(|error| {
                        matches!(error.raw_os_error(), Some(10013 | 10048))
                    }) =>
                {
                    continue
                }
                result => result?,
            };
            tcp.listen(8)?;
            let connector = PeerConnector {
                underlay: self.clone(),
                binding,
                peer: binding.source,
                port,
            };
            ensure!(
                connector.current(),
                "Windows physical carrier changed while reserving a peer port"
            );
            return Ok(Reservation {
                connector,
                udp: Arc::new(UdpSocket::from_std(udp.into())?),
                listener: Arc::new(TcpListener::from_std(tcp.into())?),
            });
        }
        anyhow::bail!("no free shared Windows TCP and UDP peer port")
    }

    pub(super) async fn open(
        &self,
        remote: SocketAddr,
        reserved: &Reservation,
        transport: PeerDirectTransport,
    ) -> Result<PeerSockets> {
        let mut outbound = reserved.connector.clone();
        ensure!(
            outbound.current()
                && self.still_current(&outbound).await
                && crate::protocol::control_v2::peer::valid_lease(remote.ip())
                && remote.port() >= crate::protocol::control_v2::peer::MIN_PEER_PORT
                && remote.is_ipv4() == outbound.binding.source.is_ipv4()
                && remote.ip() != outbound.binding.source.ip()
                && remote.ip() != outbound.binding.relay.ip(),
            "invalid Windows peer endpoint"
        );
        outbound.peer = remote;
        let udp_permit = if transport != PeerDirectTransport::TcpOnly {
            outbound
                .permit(reserved.udp.as_ref(), 17, remote, false)
                .await?
        } else {
            None
        };
        let tcp_permit = if transport != PeerDirectTransport::UdpOnly {
            outbound
                .permit(reserved.listener.as_ref(), 6, remote, true)
                .await?
        } else {
            None
        };
        ensure!(
            outbound.current(),
            "Windows physical carrier changed while applying peer policy"
        );
        Ok(PeerSockets {
            udp: reserved.udp.clone(),
            listener: reserved.listener.clone(),
            outbound,
            _udp_permit: udp_permit,
            _tcp_permit: tcp_permit,
        })
    }
}

impl PeerConnector {
    fn current(&self) -> bool {
        *self.underlay.primary.borrow() == Some(self.binding)
    }

    pub(super) async fn path_changed(&self) {
        let mut current = self.underlay.primary.clone();
        loop {
            let changed = *current.borrow_and_update() != Some(self.binding);
            if changed || current.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn observation_relay(&self) -> Option<SocketAddr> {
        self.current().then_some(self.binding.relay)
    }

    async fn permit(
        &self,
        socket: &impl AsSocket,
        protocol: u8,
        remote: SocketAddr,
        listen: bool,
    ) -> Result<Option<Permit>> {
        match self.underlay.policy {
            Some(callback) => Ok(Some(
                Permit::open(
                    callback,
                    socket,
                    self.binding.index,
                    protocol,
                    remote,
                    listen,
                )
                .await?,
            )),
            None => Ok(None),
        }
    }

    pub(super) async fn allow_observed_udp(
        &self,
        remote: SocketAddr,
        socket: &UdpSocket,
    ) -> Result<ObservedUdpGuard> {
        ensure!(
            self.current()
                && remote.ip() == self.peer.ip()
                && remote.port() >= crate::protocol::control_v2::peer::MIN_PEER_PORT,
            "invalid observed Windows peer endpoint"
        );
        self.permit(socket, 17, remote, false).await
    }

    pub(super) async fn connect(&self, remote: SocketAddr) -> Result<(TcpStream, Option<Permit>)> {
        ensure!(
            self.current() && remote == self.peer,
            "Windows peer binding changed"
        );
        // The receive port is exclusive. A separate outbound port also lets the
        // listening socket remain open across a simultaneous TCP attempt.
        let socket = self.binding.socket(Type::STREAM, Protocol::TCP, 0)?;
        let permit = self.permit(&socket, 6, remote, false).await?;
        ensure!(
            self.current(),
            "Windows physical carrier changed while applying TCP peer policy"
        );
        let stream = crate::transport_core::carrier::connect_tcp(socket, remote).await?;
        Ok((stream, permit))
    }

    pub(super) fn verify_accepted(&self, socket: &TcpStream) -> bool {
        self.current()
            && socket.local_addr().is_ok_and(|local| {
                local.ip() == self.binding.source.ip() && local.port() == self.port
            })
    }
}
