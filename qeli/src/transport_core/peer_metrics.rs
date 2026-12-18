use portable_atomic::{AtomicU64, AtomicU8, Ordering};
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(crate) enum PeerRoute {
    Udp = 1,
    Tcp = 2,
    Server = 3,
}

fn route_name(route: &AtomicU8) -> Option<&'static str> {
    match route.load(Ordering::Relaxed) {
        1 => Some("udp"),
        2 => Some("tcp"),
        3 => Some("server"),
        _ => None,
    }
}

pub(crate) enum PreferredPath {
    Udp = 1,
    TcpFallback,
    Server,
    NoGrant,
    Shutdown,
    TcpPreferred,
    TcpOnly,
    UdpFallback,
    UdpOnly,
}

/// One configured VPN lease. Diagnostics never contain the observed WAN tuple or key material.
pub(crate) struct PeerMetrics {
    lease: IpAddr,
    pub(crate) peer_id: u64,
    pub(crate) tx: [AtomicU64; 2],
    pub(crate) rx: [AtomicU64; 2],
    pub(crate) relay: AtomicU64,
    pub(crate) recovery_queue_full_drops: AtomicU64,
    pub(crate) previous: AtomicU8,
    last_routed: AtomicU8,
    last_direct_tx: AtomicU8,
}

impl PeerMetrics {
    pub(crate) fn new(lease: IpAddr, peer_id: u64) -> Self {
        Self {
            lease,
            peer_id,
            tx: Default::default(),
            rx: Default::default(),
            relay: 0.into(),
            recovery_queue_full_drops: 0.into(),
            previous: 0.into(),
            last_routed: 0.into(),
            last_direct_tx: 0.into(),
        }
    }

    pub(crate) fn set_preferred(&self, path: PreferredPath) {
        self.previous.store(path as u8, Ordering::Relaxed);
    }

    pub(crate) fn note_route(&self, path: PeerRoute) {
        self.last_routed.store(path as u8, Ordering::Relaxed);
    }

    pub(crate) fn note_relay(&self, bytes: usize) {
        self.relay.fetch_add(bytes as u64, Ordering::Relaxed);
        self.note_route(PeerRoute::Server);
    }

    pub(crate) fn note_direct_tx(&self, path: PeerRoute) {
        self.last_direct_tx.store(path as u8, Ordering::Relaxed);
    }

    pub(crate) fn last_routed_path(&self) -> Option<&'static str> {
        route_name(&self.last_routed)
    }

    pub(crate) fn last_direct_tx_path(&self) -> Option<&'static str> {
        route_name(&self.last_direct_tx)
    }

    pub(crate) fn path(&self) -> (&'static str, &'static str) {
        match self.previous.load(Ordering::Relaxed) {
            1 => ("udp", "udp_verified"),
            2 => ("tcp", "udp_unavailable_tcp_verified"),
            3 => ("server", "no_verified_direct_path"),
            5 => ("shutdown", "session_closed"),
            6 => ("tcp", "tcp_preferred"),
            7 => ("tcp", "tcp_only"),
            8 => ("udp", "tcp_unavailable_udp_verified"),
            9 => ("udp", "udp_only"),
            _ => ("server", "no_live_grant"),
        }
    }

    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let (path, reason) = self.path();
        serde_json::json!({
            "peer_id": self.peer_id, "vpn_address": self.lease, "path": path, "reason": reason,
            "udp_tx_bytes": self.tx[0].load(Ordering::Relaxed), "udp_rx_bytes": self.rx[0].load(Ordering::Relaxed),
            "tcp_tx_bytes": self.tx[1].load(Ordering::Relaxed), "tcp_rx_bytes": self.rx[1].load(Ordering::Relaxed),
            "relay_admitted_bytes": self.relay.load(Ordering::Relaxed),
            "recovery_queue_full_drops": self.recovery_queue_full_drops.load(Ordering::Relaxed),
            "last_routed_path": self.last_routed_path(),
            "last_direct_tx_path": self.last_direct_tx_path(),
        })
    }
}
