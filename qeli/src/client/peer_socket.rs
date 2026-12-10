//! Linux underlay for an explicitly authorized pair. All sockets bind to the
//! physical carrier device and source. No peer route is installed for other apps.
use super::{killswitch, route};
use crate::config::client::ClientConfig;
use crate::config::client::PeerDirectTransport;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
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

pub(super) struct Reservation {
    connector: PeerConnector,
    udp: Option<Arc<UdpSocket>>,
    listener: Option<Arc<TcpListener>>,
}

impl Reservation {
    pub(super) fn port(&self) -> u16 {
        self.connector.local_port
    }

    pub(super) fn current(&self) -> bool {
        !self.connector.primary_path.has_changed().unwrap_or(true)
    }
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
        if !config.routing.peer_direct {
            return None;
        }
        (*super::CONNECTED_PEER.lock().ok()?)?;
        Some(Self {
            tun: tun.into(),
            source: config
                .server
                .local_address
                .as_deref()
                .and_then(|s| s.parse().ok()),
            kill_switch: config.routing.kill_switch && super::is_full_tunnel(config),
        })
    }

    async fn binding(&self, remote: Option<SocketAddr>) -> anyhow::Result<Binding> {
        let settings = self.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let relay = (*crate::util::lock_or_recover(&super::CONNECTED_PEER, "peer::relay"))
                .ok_or_else(|| anyhow::anyhow!("no committed physical relay"))?;
            let path = route::hook_physical_path_for(relay, &settings.tun, settings.source)
                .ok_or_else(|| anyhow::anyhow!("could not identify physical relay path"))?;
            anyhow::ensure!(
                path.device != "lo" && killswitch::valid_ifname(&path.device),
                "invalid physical interface"
            );
            let local = settings
                .source
                .or_else(|| path.source?.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("could not identify carrier source address"))?;
            if let Some(remote) = remote {
                anyhow::ensure!(
                    remote.port() >= crate::protocol::control_v2::peer::MIN_PEER_PORT
                        && crate::protocol::control_v2::peer::valid_lease(remote.ip())
                        && remote.ip() != relay
                        && remote.ip() != local
                        && local.is_ipv4() == remote.is_ipv4()
                        && path.gateway.as_deref().and_then(|ip| ip.parse().ok())
                            != Some(remote.ip()),
                    "invalid peer underlay endpoint"
                );
            }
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
        self.binding(Some(connector.peer))
            .await
            .is_ok_and(|binding| binding == connector.binding)
    }

    pub(super) async fn reserve(
        &self,
        transport: PeerDirectTransport,
    ) -> anyhow::Result<Reservation> {
        let primary = COMMITTED_PATH.subscribe();
        let binding = self.binding(None).await?;
        let peer = SocketAddr::new(binding.local, 0);
        let family = if binding.local.is_ipv4() { "-4" } else { "-6" };
        let mark = tokio::task::spawn_blocking(move || {
            let rules = crate::system_command::Command::new("ip")
                .args([family, "rule", "show"])
                .output_until(Instant::now() + Duration::from_secs(3))?;
            anyhow::ensure!(rules.status.success(), "could not read peer routing marks");
            peer_mark(&String::from_utf8_lossy(&rules.stdout))
        })
        .await??;
        let mut connector = PeerConnector {
            binding,
            primary_path: primary,
            mark,
            peer,
            local_port: 0,
            observer: *crate::util::lock_or_recover(&super::OBSERVATION_RELAY, "peer::observer"),
            protected_tun: self.kill_switch.then(|| self.tun.clone()),
        };
        let ports = super::peer_ports::reserve(transport, |kind, protocol, port| {
            std::future::ready(connector.socket(kind, protocol, port))
        })
        .await?;
        connector.local_port = ports.port;
        Ok(Reservation {
            connector,
            udp: ports.udp,
            listener: ports.listener,
        })
    }

    pub(super) async fn open(
        &self,
        remote: SocketAddr,
        reserved: &Reservation,
    ) -> anyhow::Result<PeerSockets> {
        let binding = self.binding(Some(remote)).await?;
        anyhow::ensure!(
            reserved.connector.binding == binding && reserved.current(),
            "reserved peer binding is no longer current"
        );
        let mut connector = reserved.connector.clone();
        connector.peer = remote;
        let settings = self.clone();
        let mark = connector.mark;
        let port = connector.local_port;
        let tcp = reserved.listener.as_ref().map(|_| remote);
        let udp = reserved.udp.as_ref().map(|_| remote);
        let (policy, reverse) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let policy = if settings.kill_switch {
                Some(killswitch::peer_allowance::Allowance::for_paths(
                    &settings.tun,
                    &binding.device,
                    binding.local,
                    port,
                    tcp,
                    udp,
                    mark,
                )?)
            } else {
                None
            };
            let reverse = super::peer_reverse::ReversePath::open(
                binding.local,
                tcp,
                udp,
                port,
                &binding.device,
                binding.gateway.as_deref(),
                mark,
            )?;
            Ok((policy, reverse))
        })
        .await??;
        Ok(PeerSockets {
            udp: reserved.udp.clone(),
            listener: reserved.listener.clone(),
            outbound: connector,
            _reverse: reverse,
            _policy: policy,
        })
    }
}

fn peer_mark(routing_rules: &str) -> anyhow::Result<u32> {
    let parse = |value: &str| match value.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => value.parse(),
    };
    let mut selectors = Vec::new();
    for rule in routing_rules.lines() {
        let mut fields = rule.split_ascii_whitespace();
        if fields.any(|field| field == "fwmark") {
            let selector = fields
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing fwmark routing selector"))?;
            let (value, mask) = match selector.split_once('/') {
                Some((value, mask)) => (parse(value)?, parse(mask)?),
                None => (parse(selector)?, u32::MAX),
            };
            if value != 0 {
                selectors.push((value, mask));
            }
        }
    }

    // A socket mark identifies an owned socket in the kill switch. Avoid
    // also selecting an existing policy route, which may ignore the WAN gateway.
    let spare_bits = !selectors
        .iter()
        .filter(|&&(_, mask)| mask != u32::MAX)
        .fold(0, |bits, &(_, mask)| bits | mask);
    (0..32)
        .map(|_| rand::random::<u32>() & spare_bits)
        .chain((0..32).map(|_| rand::random::<u32>()))
        .find(|&mark| mark != 0 && selectors.iter().all(|&(value, mask)| mark & mask != value))
        .ok_or_else(|| anyhow::anyhow!("no peer socket mark outside routing policy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_socket_mark_avoids_existing_policy_selectors() {
        let rules = "900: from all fwmark 0x10000/0xff0000 lookup 201\n\
                     904: from all fwmark 0x20000000/0x20000000 lookup 206\n\
                     905: from all fwmark 1 lookup 207\n\
                     2001: from all fwmark 0/0x3f00 lookup main";
        for _ in 0..64 {
            let mark = peer_mark(rules).unwrap();
            assert!(mark > 1);
            assert_eq!(mark & 0x20ff0000, 0);
        }
    }

    #[cfg(feature = "experimental-roaming")]
    #[tokio::test]
    async fn peer_commit_wakes_old_paths_and_preserves_a_new_subscription() {
        let mut old = COMMITTED_PATH.subscribe();
        primary_path_committed();
        assert!(old.has_changed().unwrap());
        old.changed().await.unwrap();
        assert!(!COMMITTED_PATH.subscribe().has_changed().unwrap());
    }
}
