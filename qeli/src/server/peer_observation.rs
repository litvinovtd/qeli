//! A UDP observer never sends a UDP response. It returns challenges and confirmed
//! mappings through the two authenticated primary sessions of a live grant.
use super::{peer_control, ProfileRuntime, ProfileTasks};
use crate::config::server::ServerConfig;
use crate::protocol::control_v2::{peer::ExchangeId, peer_observation as wire};
use crate::transport::TransportProtocol;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, Weak,
};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

const TICKET_LIFETIME: Duration = Duration::from_secs(8);
const MAX_TICKETS: usize = 256;
const RETRY: Duration = Duration::from_millis(350);

struct Ticket {
    grant: ExchangeId,
    reporter: u64,
    expected: IpAddr,
    round: u32,
    first: [u8; 32],
    second: [u8; 32],
    until: Instant,
    retain_until: Instant,
    next_control: Instant,
    candidate: Option<SocketAddr>,
    last_reply: [Option<Instant>; 2],
}

pub(super) enum Reply {
    Confirm([u8; 32]),
    Publish(u16),
}

struct BoundSidecar {
    // Drop the socket before waking a reload waiter, including on task abort.
    socket: UdpSocket,
    _closed: oneshot::Sender<()>,
}

struct SidecarTask {
    abort: AbortHandle,
    closed: oneshot::Receiver<()>,
}

#[derive(Default)]
pub(super) struct Registry {
    sidecar_tasks: tokio::sync::Mutex<Vec<SidecarTask>>,
    ready: AtomicBool,
    tickets: Mutex<HashMap<[u8; 16], Ticket>>,
}

impl Registry {
    pub(super) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn enable(&self) {
        self.ready.store(true, Ordering::Release);
    }

    pub(super) async fn start(
        &self,
        profile: &Arc<ProfileRuntime>,
        config: &ServerConfig,
        listeners: &[(String, TransportProtocol)],
        primary: TransportProtocol,
        tasks: &ProfileTasks,
    ) {
        let mut workers = self.sidecar_tasks.lock().await;
        if !profile.peer_direct_enabled.load(Ordering::Acquire) {
            return;
        }
        if matches!(primary, TransportProtocol::Udp) {
            self.enable();
            return;
        }
        let Some(sockets) = sidecars(&profile.config, config, listeners) else {
            log::debug!(
                "profile '{}' peer UDP observer unavailable; keeping announced candidates",
                profile.name
            );
            return;
        };
        let spawner = tasks.spawner();
        for socket in sockets {
            let (closed, receipt) = oneshot::channel();
            let bound = BoundSidecar {
                socket,
                _closed: closed,
            };
            let Some(abort) = spawner.spawn_abortable(serve(bound, Arc::downgrade(profile))) else {
                return;
            };
            workers.push(SidecarTask {
                abort,
                closed: receipt,
            });
        }
        self.enable();
    }

    pub(super) async fn disable(&self) {
        let mut workers = self.sidecar_tasks.lock().await;
        self.ready.store(false, Ordering::Release);
        crate::util::lock_or_recover(&self.tickets, "peer_observer::tickets").clear();
        for worker in workers.iter() {
            worker.abort.abort();
        }
        while let Some(worker) = workers.last_mut() {
            let _ = (&mut worker.closed).await;
            workers.pop();
        }
    }

    pub(super) fn issue(
        &self,
        grant: ExchangeId,
        reporter: u64,
        expected: IpAddr,
        round: u32,
        now: Instant,
        deadline: Instant,
    ) -> Option<(bool, [u8; 32])> {
        let mut map = self.tickets.try_lock().ok()?;
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        map.retain(|_, t| {
            t.retain_until > now
                && !(t.grant == grant && t.reporter == reporter && t.round != round)
        });
        if let Some(t) = map
            .values_mut()
            .find(|t| t.grant == grant && t.reporter == reporter)
        {
            if now >= t.until || now < t.next_control {
                return None;
            }
            t.next_control = now + RETRY;
            return Some(if t.candidate.is_some() {
                (true, t.second)
            } else {
                (false, t.first)
            });
        }
        if map.len() >= MAX_TICKETS {
            return None;
        }
        let locator: [u8; 16] = rand::random();
        if map.contains_key(&locator) {
            return None;
        }
        // Never put either participant's exchange ID or request ID on clear UDP.
        // A party seeing the first token cannot produce the second one.
        let secret = Zeroizing::new(rand::random::<[u8; 32]>());
        let make = |phase: u8| {
            let mut mac = Hmac::<Sha256>::new_from_slice(&secret[..]).expect("fixed HMAC key");
            mac.update(b"qeli peer UDP observation v1");
            mac.update(&locator);
            mac.update(&[phase]);
            let mut token = [0; 32];
            token[..16].copy_from_slice(&locator);
            token[16..].copy_from_slice(&mac.finalize().into_bytes()[..16]);
            token
        };
        let first = make(0);
        map.insert(
            locator,
            Ticket {
                grant,
                reporter,
                expected,
                round,
                first,
                second: make(1),
                until: (now + TICKET_LIFETIME).min(deadline),
                retain_until: deadline,
                next_control: now + RETRY,
                candidate: None,
                last_reply: [None; 2],
            },
        );
        Some((false, first))
    }

    fn receive(
        &self,
        bytes: &[u8],
        src: SocketAddr,
        now: Instant,
    ) -> Option<(ExchangeId, u64, u32, Reply)> {
        let token = wire::decode(bytes)?;
        if src.port() < crate::protocol::control_v2::peer::MIN_PEER_PORT {
            return None;
        }
        let mut map = self.tickets.try_lock().ok()?;
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        let locator: &[u8; 16] = token[..16].try_into().ok()?;
        let ticket = map.get_mut(locator)?;
        if now >= ticket.until
            || src.ip().to_canonical() != ticket.expected
            || ticket.candidate.is_some_and(|seen| seen != src)
        {
            return None;
        }
        let (phase, reply) = if bool::from(token.ct_eq(&ticket.first)) {
            ticket.candidate = Some(src);
            (0, Reply::Confirm(ticket.second))
        } else if ticket.candidate == Some(src) && bool::from(token.ct_eq(&ticket.second)) {
            (1, Reply::Publish(src.port()))
        } else {
            return None;
        };
        if ticket.last_reply[phase].is_some_and(|last| now.saturating_duration_since(last) < RETRY)
        {
            return None;
        }
        ticket.last_reply[phase] = Some(now);
        Some((ticket.grant, ticket.reporter, ticket.round, reply))
    }
}

pub(super) fn datagram(profile: &ProfileRuntime, bytes: &[u8], source: SocketAddr) -> bool {
    if bytes.len() != wire::SIZE
        || !bytes.starts_with(wire::MAGIC)
        || !profile.peer_direct_enabled.load(Ordering::Acquire)
        || !profile.peer_observer.ready.load(Ordering::Acquire)
    {
        return false;
    }
    let now = Instant::now();
    if let Some((id, reporter, round, reply)) = profile.peer_observer.receive(bytes, source, now) {
        peer_control::observed(profile, id, reporter, round, reply, now);
    }
    true
}

async fn serve(bound: BoundSidecar, profile: Weak<ProfileRuntime>) {
    let mut buffer = [0; wire::SIZE + 1];
    loop {
        match bound.socket.recv_from(&mut buffer).await {
            Ok((size, source)) if size == wire::SIZE => {
                let Some(profile) = profile.upgrade() else {
                    return;
                };
                datagram(&profile, &buffer[..size], source);
            }
            Ok(_) => {}
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Never preempt a real UDP listener configured in another profile, including
/// one that will start later. The same-port sidecar is optional.
pub(super) fn sidecars(
    profile: &crate::config::server::ProfileConfig,
    config: &crate::config::server::ServerConfig,
    listeners: &[(String, crate::transport::TransportProtocol)],
) -> Option<Vec<tokio::net::UdpSocket>> {
    let addresses: Vec<SocketAddr> = listeners
        .iter()
        .map(|(s, _)| s.parse().ok())
        .collect::<Option<_>>()?;
    let conflicts = config
        .profiles
        .iter()
        .filter(|p| p.name != profile.name && p.bind.transport.eq_ignore_ascii_case("udp"))
        .any(|p| {
            addresses.iter().any(|a| {
                a.port() == p.bind.port
                    || p.bind.listen.iter().any(|value| {
                        value
                            .rsplit_once(':')
                            .and_then(|(_, port)| port.parse::<u16>().ok())
                            == Some(a.port())
                    })
            })
        });
    if conflicts {
        return None;
    }
    addresses
        .into_iter()
        .map(|addr| {
            let sock = socket2::Socket::new(
                socket2::Domain::for_address(addr),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .ok()?;
            if addr.is_ipv6() {
                sock.set_only_v6(true).ok()?;
            }
            sock.set_nonblocking(true).ok()?;
            sock.bind(&addr.into()).ok()?;
            tokio::net::UdpSocket::from_std(sock.into()).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn peer_observation_disable_releases_udp_but_keeps_tcp_listener() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let registry = Registry::default();
        let tasks = ProfileTasks::new("sidecar");
        let socket = UdpSocket::bind(address).await.unwrap();
        let (closed, receipt) = oneshot::channel();
        let abort = tasks
            .spawner()
            .spawn_abortable(serve(
                BoundSidecar {
                    socket,
                    _closed: closed,
                },
                Weak::new(),
            ))
            .unwrap();
        registry.sidecar_tasks.lock().await.push(SidecarTask {
            abort,
            closed: receipt,
        });
        registry.enable();
        assert!(UdpSocket::bind(address).await.is_err());

        registry.disable().await;
        registry.disable().await;
        let _released = UdpSocket::bind(address).await.unwrap();
        let _connection = tokio::net::TcpStream::connect(address).await.unwrap();
        tcp.accept().await.unwrap();
        tasks.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn peer_observation_sidecar_cannot_preempt_a_configured_or_bound_udp_listener() {
        use crate::config::server::{ProfileConfig, ServerConfig};
        use crate::transport::TransportProtocol;
        let held = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = held.local_addr().unwrap();
        let listeners = [(address.to_string(), TransportProtocol::Tcp)];
        let mut tcp = ProfileConfig::baseline();
        tcp.name = "tcp-test".into();
        let mut config = ServerConfig::default();
        assert!(sidecars(&tcp, &config, &listeners).is_none());
        drop(held);
        let mut udp = ProfileConfig::baseline();
        udp.name = "neighbor".into();
        udp.bind.transport = "udp".into();
        udp.bind.listen = vec![address.to_string()];
        config.profiles.push(udp);
        assert!(sidecars(&tcp, &config, &listeners).is_none());
        config.profiles.clear();
        let sockets = sidecars(&tcp, &config, &listeners).unwrap();
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].local_addr().unwrap(), address);
    }

    #[test]
    fn peer_observation_needs_both_primary_challenges_on_one_actual_udp_tuple() {
        let r = Registry::default();
        let now = Instant::now();
        let a: SocketAddr = "198.51.100.5:53121".parse().unwrap();
        let other_ip: SocketAddr = "198.51.100.6:53121".parse().unwrap();
        let other_port = SocketAddr::new(a.ip(), 53122);
        let deadline = now + Duration::from_secs(30);
        let id = [1; 16];
        assert!(r.issue(id, 7, a.ip(), 0, now, deadline).is_none());
        r.enable();
        let (phase, first) = r.issue(id, 7, a.ip(), 0, now, deadline).unwrap();
        assert!(!phase);
        assert!(r.issue(id, 7, a.ip(), 0, now, deadline).is_none());
        let first = wire::encode(&first);
        assert!(r.receive(&first, other_ip, now).is_none());
        assert!(r.receive(&first[..first.len() - 1], a, now).is_none());
        let mut tampered = first;
        tampered[30] ^= 1;
        assert!(r.receive(&tampered, a, now).is_none());
        let Some((_, 7, 0, Reply::Confirm(second))) = r.receive(&first, a, now) else {
            panic!("missing confirmation")
        };
        assert!(r.receive(&first, other_port, now + RETRY).is_none());
        assert!(r.receive(&first, a, now).is_none());
        let second = wire::encode(&second);
        assert!(r.receive(&second, other_port, now + RETRY).is_none());
        assert!(matches!(
            r.receive(&second, a, now),
            Some((_, 7, 0, Reply::Publish(53121)))
        ));
        assert!(r.receive(&second, a, now).is_none());
        assert!(r.receive(&second, a, now + TICKET_LIFETIME).is_none());
        assert!(r
            .issue(id, 7, a.ip(), 0, now + TICKET_LIFETIME, deadline)
            .is_none());
        let (_, fresh) = r
            .issue(id, 7, a.ip(), 1, now + TICKET_LIFETIME, deadline)
            .unwrap();
        assert_ne!(wire::encode(&fresh), first);
        assert!(r.receive(&first, a, now + TICKET_LIFETIME).is_none());
    }
}
