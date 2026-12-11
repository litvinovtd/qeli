use crate::config::client::PeerDirectTransport;
use crate::protocol::control_v2::peer::MIN_PEER_PORT;
use anyhow::{Context, Result};
use socket2::{Protocol, Socket, Type};
use std::sync::Arc;
use std::{future::Future, io};
use tokio::net::{TcpListener, UdpSocket};

pub(super) struct PeerPorts {
    pub port: u16,
    pub udp: Option<Arc<UdpSocket>>,
    pub listener: Option<Arc<TcpListener>>,
}

/// Reserve only the selected transports. Mixed policies use one advertised port.
pub(super) async fn reserve<F>(
    transport: PeerDirectTransport,
    mut bind: impl FnMut(Type, Protocol, u16) -> F,
) -> Result<PeerPorts>
where
    F: Future<Output = Result<Socket>>,
{
    let use_udp = transport != PeerDirectTransport::TcpOnly;
    let use_tcp = transport != PeerDirectTransport::UdpOnly;
    for _ in 0..4 {
        let first = if use_tcp {
            bind(Type::STREAM, Protocol::TCP, 0).await?
        } else {
            bind(Type::DGRAM, Protocol::UDP, 0).await?
        };
        let port = first
            .local_addr()?
            .as_socket()
            .context("missing local peer port")?
            .port();
        if port < MIN_PEER_PORT {
            continue;
        }
        let (tcp, udp) = if use_tcp {
            let udp = if use_udp {
                match bind(Type::DGRAM, Protocol::UDP, port).await {
                    Err(error) if port_in_use(&error) => continue,
                    result => Some(result?),
                }
            } else {
                None
            };
            (Some(first), udp)
        } else {
            (None, Some(first))
        };
        let listener = tcp
            .map(|socket| {
                socket.listen(8)?;
                TcpListener::from_std(socket.into()).map(Arc::new)
            })
            .transpose()?;
        let udp = udp
            .map(|socket| UdpSocket::from_std(socket.into()).map(Arc::new))
            .transpose()?;
        return Ok(PeerPorts {
            port,
            udp,
            listener,
        });
    }
    anyhow::bail!("no free port for the selected direct transports")
}

fn port_in_use(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|error| {
        error.kind() == io::ErrorKind::AddrInUse
            || (cfg!(target_os = "windows") && error.raw_os_error() == Some(10013))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::Domain;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[tokio::test]
    async fn peer_strict_reservation_never_opens_the_other_protocol() {
        for (policy, expected) in [
            (PeerDirectTransport::TcpOnly, Protocol::TCP),
            (PeerDirectTransport::UdpOnly, Protocol::UDP),
        ] {
            let ports = reserve(policy, async |kind, protocol, port| {
                assert_eq!(protocol, expected);
                let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
                socket.set_nonblocking(true)?;
                socket.bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into())?;
                Ok(socket)
            })
            .await
            .unwrap();
            assert_eq!(ports.udp.is_some(), expected == Protocol::UDP);
            assert_eq!(ports.listener.is_some(), expected == Protocol::TCP);
        }
    }
}
