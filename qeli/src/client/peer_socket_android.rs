//! Android peer sockets use the same OS network selection and VpnService.protect
//! acknowledgement as the primary relay. No system routes or lockdown exceptions.
use anyhow::{ensure, Context, Result};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

pub(crate) type Protect =
    Arc<dyn Fn(Socket) -> Pin<Box<dyn Future<Output = Result<Socket>> + Send>> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    relay: SocketAddr,
    source: IpAddr,
    mark: u32,
}

impl Binding {
    fn read(socket: &Socket) -> Result<Self> {
        let relay = socket
            .peer_addr()?
            .as_socket()
            .context("missing physical relay endpoint")?;
        let source = socket
            .local_addr()?
            .as_socket()
            .context("missing physical relay source")?
            .ip();
        let mark = socket.mark()?;
        ensure!(
            mark != 0 && !source.is_unspecified() && source.is_ipv4() == relay.is_ipv4(),
            "missing protected physical network identity"
        );
        Ok(Self {
            relay,
            source,
            mark,
        })
    }
}

// Each successful primary handover publishes the binding obtained from the
// actual committed socket. A failed candidate never becomes the peer underlay.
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
    pub(crate) fn initial(&self, socket: &impl AsFd) {
        self.publish(&SockRef::from(socket));
    }
    fn publish(&self, socket: &Socket) {
        let binding = Binding::read(socket)
            .map_err(|error| log::debug!("Android direct carrier unavailable: {error}"))
            .ok();
        self.binding.send_replace(binding);
    }
    /// The caller still owns this live descriptor for the whole synchronous bind request.
    pub(crate) fn binding_candidate(&self, id: u64, fd: i64) {
        let owned = i32::try_from(fd).ok().and_then(|fd| {
            // SAFETY: F_DUPFD_CLOEXEC takes a numeric fd and returns EBADF for
            // an invalid one. A successful result transfers a new owned fd.
            let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            (copy >= 0).then(|| unsafe { OwnedFd::from_raw_fd(copy) })
        });
        *crate::util::lock_or_recover(&self.pending, "peer::android_candidate") =
            owned.map(|owned| (id, Socket::from(owned)));
    }
    fn take(&self, id: u64) -> Option<Socket> {
        let mut pending = crate::util::lock_or_recover(&self.pending, "peer::android_candidate");
        if pending.as_ref().is_some_and(|(current, _)| *current == id) {
            pending.take().map(|(_, s)| s)
        } else {
            None
        }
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
    pub(crate) fn underlay(&self, protect: Protect) -> PeerUnderlay {
        PeerUnderlay {
            primary: self.binding.subscribe(),
            protect,
        }
    }
}

#[derive(Clone)]
pub(crate) struct PeerUnderlay {
    primary: watch::Receiver<Option<Binding>>,
    protect: Protect,
}

pub(super) struct PeerSockets {
    pub udp: Arc<UdpSocket>,
    pub listener: Arc<TcpListener>,
    pub outbound: PeerConnector,
}

pub(super) struct Reservation {
    connector: PeerConnector,
    udp: Arc<UdpSocket>,
    listener: Arc<TcpListener>,
}

impl Reservation {
    pub(super) fn port(&self) -> u16 {
        self.connector.local_port
    }

    pub(super) fn current(&self) -> bool {
        self.connector.current()
    }
}

#[derive(Clone)]
pub(super) struct PeerConnector {
    policy: PeerUnderlay,
    binding: Binding,
    peer: SocketAddr,
    local_port: u16,
}
pub(super) struct ObservedUdpGuard;

impl PeerUnderlay {
    pub(super) async fn still_current(&self, connector: &PeerConnector) -> bool {
        *self.primary.borrow() == Some(connector.binding)
    }
    pub(super) async fn reserve(&self) -> Result<Reservation> {
        let binding = (*self.primary.borrow()).context("no committed protected Android carrier")?;
        let mut connector = PeerConnector {
            binding,
            policy: self.clone(),
            peer: SocketAddr::new(binding.source, 0),
            local_port: 0,
        };
        for _ in 0..4 {
            let tcp = connector.socket(Type::STREAM, Protocol::TCP, 0).await?;
            connector.local_port = tcp
                .local_addr()?
                .as_socket()
                .context("missing local TCP peer port")?
                .port();
            if connector.local_port < crate::protocol::control_v2::peer::MIN_PEER_PORT {
                continue;
            }
            match connector.udp().await {
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    continue
                }
                result => {
                    let udp = result?;
                    tcp.listen(8)?;
                    return Ok(Reservation {
                        connector,
                        udp,
                        listener: Arc::new(TcpListener::from_std(tcp.into())?),
                    });
                }
            }
        }
        anyhow::bail!("no free shared TCP and UDP peer port")
    }

    pub(super) async fn open(
        &self,
        remote: SocketAddr,
        reserved: &Reservation,
    ) -> Result<PeerSockets> {
        let binding = (*self.primary.borrow()).context("no committed protected Android carrier")?;
        ensure!(
            crate::protocol::control_v2::peer::valid_lease(remote.ip())
                && remote.port() >= 1024
                && remote.is_ipv4() == binding.relay.is_ipv4()
                && remote.ip() != binding.relay.ip()
                && remote.ip() != binding.source,
            "invalid Android peer endpoint"
        );
        ensure!(
            reserved.connector.binding == binding,
            "reserved Android binding is no longer current"
        );
        let mut outbound = reserved.connector.clone();
        outbound.peer = remote;
        Ok(PeerSockets {
            outbound,
            udp: reserved.udp.clone(),
            listener: reserved.listener.clone(),
        })
    }
}

impl PeerConnector {
    fn current(&self) -> bool {
        *self.policy.primary.borrow() == Some(self.binding)
    }
    pub(super) async fn path_changed(&self) {
        let mut primary = self.policy.primary.clone();
        loop {
            let changed = *primary.borrow_and_update() != Some(self.binding);
            if changed || primary.changed().await.is_err() {
                return;
            }
        }
    }
    pub(super) fn observation_relay(&self) -> Option<SocketAddr> {
        self.current().then_some(self.binding.relay)
    }
    pub(super) async fn allow_observed_udp(&self, remote: SocketAddr) -> Result<ObservedUdpGuard> {
        ensure!(
            self.current() && remote.ip() == self.peer.ip() && remote.port() >= 1024,
            "invalid observed Android peer endpoint"
        );
        Ok(ObservedUdpGuard)
    }
    async fn socket(&self, kind: Type, proto: Protocol, port: u16) -> Result<Socket> {
        ensure!(self.current(), "Android physical path changed");
        let local = SocketAddr::new(self.binding.source, port);
        let socket = Socket::new(Domain::for_address(local), kind, Some(proto))?;
        if local.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        if kind == Type::STREAM {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
        socket.set_nonblocking(true)?;
        // The socket has neither connected nor sent a packet before the app ACK.
        let socket =
            tokio::time::timeout(Duration::from_secs(5), (self.policy.protect)(socket)).await??;
        ensure!(
            self.current() && socket.mark()? == self.binding.mark,
            "Android bound peer to a different physical network"
        );
        socket.bind(&local.into())?;
        Ok(socket)
    }
    pub(super) async fn udp(&self) -> Result<Arc<UdpSocket>> {
        let socket = self
            .socket(Type::DGRAM, Protocol::UDP, self.local_port)
            .await?;
        Ok(Arc::new(UdpSocket::from_std(socket.into())?))
    }
    pub(super) async fn connect(&self, remote: SocketAddr) -> Result<TcpStream> {
        ensure!(remote == self.peer, "Android peer TCP endpoint changed");
        let socket = self
            .socket(Type::STREAM, Protocol::TCP, self.local_port)
            .await?;
        let result = crate::transport_core::carrier::connect_tcp(socket, remote).await;
        if result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<std::io::Error>())
            .is_some_and(|e| {
                matches!(
                    e.raw_os_error(),
                    Some(libc::EADDRINUSE | libc::EADDRNOTAVAIL)
                )
            })
        {
            let socket = self.socket(Type::STREAM, Protocol::TCP, 0).await?;
            return crate::transport_core::carrier::connect_tcp(socket, remote).await;
        }
        result
    }
    pub(super) fn verify_accepted(&self, stream: &TcpStream) -> bool {
        self.current()
            && stream.local_addr().is_ok_and(|local| {
                local.ip() == self.binding.source && local.port() == self.local_port
            })
            && SockRef::from(stream)
                .mark()
                .is_ok_and(|mark| mark == self.binding.mark)
    }
}
