//! Linux underlay for an explicitly authorized pair. All sockets bind to the
//! physical carrier device and source. No peer route is installed for other apps.
use super::{killswitch, route};
use crate::config::client::ClientConfig;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

// A committed physical handover invalidates even a still-responsive peer on the
// old interface. Standalone Linux processes own one primary client.
static COMMITTED_PATH: std::sync::LazyLock<watch::Sender<()>> =
    std::sync::LazyLock::new(|| watch::channel(()).0);

#[cfg(feature = "experimental-roaming")]
pub(super) fn primary_path_committed() {
    COMMITTED_PATH.send_replace(());
}

#[derive(Clone)]
pub(super) struct PeerUnderlay {
    tun: String,
    port: u16,
    source: Option<IpAddr>,
    kill_switch: bool,
}

pub(super) struct PeerSockets {
    pub udp: Option<Arc<UdpSocket>>,
    pub listener: Option<Arc<TcpListener>>,
    pub outbound: PeerConnector,
    _reverse: Option<super::peer_reverse::ReversePath>,
    _policy: Option<killswitch::peer_allowance::Allowance>,
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    local: IpAddr,
    device: String,
    ifindex: u32,
    gateway: Option<String>,
}

#[derive(Clone)]
pub(super) struct PeerConnector {
    binding: Binding,
    primary_path: watch::Receiver<()>,
    mark: u32,
    peer: SocketAddr,
    local_port: u16,
    observer: Option<SocketAddr>,
    protected_tun: Option<String>,
}

pub(super) struct ObservedUdpGuard {
    _reverse: Option<super::peer_reverse::ReversePath>,
    _allowance: Option<killswitch::peer_allowance::Allowance>,
}

impl PeerConnector {
    fn socket(&self, kind: Type, protocol: Protocol, port: u16) -> anyhow::Result<Socket> {
        let address = SocketAddr::new(self.binding.local, port);
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        if self.binding.local.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind_device(Some(self.binding.device.as_bytes()))?;
        socket.set_mark(self.mark)?;
        if kind == Type::STREAM {
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        Ok(socket)
    }

    pub(super) async fn udp(&self) -> anyhow::Result<Arc<UdpSocket>> {
        let socket = self.socket(Type::DGRAM, Protocol::UDP, self.local_port)?;
        Ok(Arc::new(UdpSocket::from_std(socket.into())?))
    }

    pub(super) async fn listener(&self) -> anyhow::Result<Arc<TcpListener>> {
        let socket = self.socket(Type::STREAM, Protocol::TCP, self.local_port)?;
        socket.listen(8)?;
        Ok(Arc::new(TcpListener::from_std(socket.into())?))
    }

    pub(super) async fn connect(&self, remote: SocketAddr) -> anyhow::Result<TcpStream> {
        anyhow::ensure!(remote == self.peer, "peer endpoint changed");
        let socket = self.socket(Type::STREAM, Protocol::TCP, self.local_port)?;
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
            let socket = self.socket(Type::STREAM, Protocol::TCP, 0)?;
            return crate::transport_core::carrier::connect_tcp(socket, remote).await;
        }
        result
    }

    pub(super) fn observation_relay(&self) -> Option<SocketAddr> {
        self.observer.filter(|expected| {
            *crate::util::lock_or_recover(&super::OBSERVATION_RELAY, "peer::observer")
                == Some(*expected)
        })
    }
    pub(super) async fn path_changed(&self) {
        let _ = self.primary_path.clone().changed().await;
    }

    pub(super) fn verify_accepted(&self, stream: &TcpStream) -> bool {
        stream
            .local_addr()
            .is_ok_and(|addr| addr.ip() == self.binding.local && addr.port() == self.local_port)
            && socket2::SockRef::from(stream)
                .mark()
                .is_ok_and(|mark| mark == self.mark)
    }

    pub(super) async fn allow_observed_udp(
        &self,
        remote: SocketAddr,
    ) -> anyhow::Result<ObservedUdpGuard> {
        anyhow::ensure!(
            remote.ip() == self.peer.ip() && remote.port() >= 1024,
            "invalid observed peer UDP endpoint"
        );
        let c = self.clone();
        tokio::task::spawn_blocking(move || {
            let b = &c.binding;
            let allowance = c
                .protected_tun
                .as_ref()
                .map(|tun| {
                    killswitch::peer_allowance::Allowance::for_paths(
                        tun,
                        &b.device,
                        b.local,
                        c.local_port,
                        None,
                        Some(remote),
                        c.mark,
                    )
                })
                .transpose()?;
            let reverse = super::peer_reverse::ReversePath::open_udp(
                b.local,
                remote,
                c.local_port,
                &b.device,
                b.gateway.as_deref(),
                c.mark,
            )?;
            Ok(ObservedUdpGuard {
                _reverse: reverse,
                _allowance: allowance,
            })
        })
        .await?
    }
}

impl PeerUnderlay {
    pub(super) fn for_session(config: &ClientConfig, tun: &str) -> Option<Self> {
        config.routing.experimental_peer?;
        (*super::CONNECTED_PEER.lock().ok()?)?;
        Some(Self {
            tun: tun.into(),
            port: config.routing.experimental_peer_port,
            source: config
                .server
                .local_address
                .as_deref()
                .and_then(|s| s.parse().ok()),
            kill_switch: config.routing.kill_switch && super::is_full_tunnel(config),
        })
    }

    async fn binding(&self, remote: SocketAddr) -> anyhow::Result<Binding> {
        let settings = self.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            anyhow::ensure!(
                remote.port() >= 1024
                    && crate::protocol::control_v2::peer::valid_lease(remote.ip()),
                "invalid peer underlay endpoint"
            );
            let relay = (*crate::util::lock_or_recover(&super::CONNECTED_PEER, "peer::relay"))
                .ok_or_else(|| anyhow::anyhow!("no committed physical relay"))?;
            let path = route::hook_physical_path_for(relay, &settings.tun, settings.source)
                .ok_or_else(|| anyhow::anyhow!("could not identify physical relay path"))?;
            anyhow::ensure!(
                remote.ip() != relay
                    && !path
                        .gateway
                        .as_deref()
                        .and_then(|gateway| gateway.parse::<IpAddr>().ok())
                        .is_some_and(|gateway| gateway == remote.ip()),
                "peer endpoint overlaps the relay or the local gateway"
            );
            anyhow::ensure!(
                path.device != "lo" && killswitch::valid_ifname(&path.device),
                "invalid physical interface"
            );
            let local = settings
                .source
                .or_else(|| path.source?.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("could not identify carrier source address"))?;
            anyhow::ensure!(
                local.is_ipv4() == remote.is_ipv4() && local != remote.ip(),
                "incompatible underlay addresses"
            );
            let name = std::ffi::CString::new(path.device.as_str())?;
            // SAFETY: name is NUL terminated and remains alive for this call.
            let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
            anyhow::ensure!(ifindex != 0, "peer physical interface is unavailable");
            Ok(Binding {
                local,
                device: path.device,
                gateway: path.gateway,
                ifindex,
            })
        })
        .await?
    }

    pub(super) async fn still_current(&self, connector: &PeerConnector) -> bool {
        self.binding(connector.peer)
            .await
            .is_ok_and(|binding| binding == connector.binding)
    }

    pub(super) async fn open(&self, remote: SocketAddr) -> anyhow::Result<PeerSockets> {
        let primary_path = COMMITTED_PATH.subscribe();
        let binding = self.binding(remote).await?;
        let mark = rand::random::<u32>().max(1);
        let connector = PeerConnector {
            binding,
            primary_path,
            mark,
            peer: remote,
            local_port: self.port,
            observer: *crate::util::lock_or_recover(&super::OBSERVATION_RELAY, "peer::observer"),
            protected_tun: self.kill_switch.then(|| self.tun.clone()),
        };
        let (udp, listener) = available_binds(connector.udp().await, connector.listener().await)?;
        let settings = self.clone();
        let binding = connector.binding.clone();
        let (policy, reverse) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let policy = if settings.kill_switch {
                Some(killswitch::peer_allowance::Allowance::open(
                    &settings.tun,
                    &binding.device,
                    binding.local,
                    settings.port,
                    remote,
                    mark,
                )?)
            } else {
                None
            };
            let reverse = super::peer_reverse::ReversePath::open(
                binding.local,
                remote,
                remote,
                settings.port,
                &binding.device,
                binding.gateway.as_deref(),
                mark,
            )?;
            Ok((policy, reverse))
        })
        .await??;
        Ok(PeerSockets {
            udp,
            listener,
            outbound: connector,
            _reverse: reverse,
            _policy: policy,
        })
    }
}

fn available_binds<U, T>(
    udp: anyhow::Result<U>,
    tcp: anyhow::Result<T>,
) -> anyhow::Result<(Option<U>, Option<T>)> {
    match (udp, tcp) {
        (Err(udp), Err(tcp)) => anyhow::bail!("peer UDP and TCP ports unavailable: {udp}, {tcp}"),
        (udp, tcp) => Ok((udp.ok(), tcp.ok())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "experimental-roaming")]
    #[tokio::test]
    async fn peer_commit_wakes_old_paths_and_preserves_a_new_subscription() {
        let mut old = COMMITTED_PATH.subscribe();
        primary_path_committed();
        assert!(old.has_changed().unwrap());
        old.changed().await.unwrap();
        assert!(!COMMITTED_PATH.subscribe().has_changed().unwrap());
    }

    #[test]
    fn peer_port_collisions_only_disable_the_occupied_protocol() -> anyhow::Result<()> {
        use std::net::{TcpListener, UdpSocket};
        let held_udp = UdpSocket::bind("127.0.0.1:0")?;
        let address = held_udp.local_addr()?;
        let try_both = || {
            available_binds(
                UdpSocket::bind(address).map_err(Into::into),
                TcpListener::bind(address).map_err(Into::into),
            )
        };
        let (udp, tcp) = try_both()?;
        assert!(udp.is_none());
        let held_tcp = tcp.expect("TCP still available next to occupied UDP");
        assert!(try_both().is_err());
        drop(held_udp);
        let (udp, tcp) = try_both()?;
        assert!(udp.is_some() && tcp.is_none());
        drop(udp);
        drop(held_tcp);
        let (udp, tcp) = try_both()?;
        assert!(udp.is_some() && tcp.is_some());
        Ok(())
    }
}
