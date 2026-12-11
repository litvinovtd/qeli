use portable_atomic::{AtomicU64, AtomicU8, Ordering};
use std::net::IpAddr;

/// One configured VPN lease. Diagnostics never contain the observed WAN tuple or key material.
pub(crate) struct PeerMetrics {
    lease: IpAddr,
    pub(crate) peer_id: u64,
    pub(crate) tx: [AtomicU64; 2],
    pub(crate) rx: [AtomicU64; 2],
    pub(crate) relay: AtomicU64,
    pub(crate) previous: AtomicU8,
}

impl PeerMetrics {
    pub(crate) fn new(lease: IpAddr, peer_id: u64) -> Self {
        Self {
            lease,
            peer_id,
            tx: Default::default(),
            rx: Default::default(),
            relay: 0.into(),
            previous: 0.into(),
        }
    }

    pub(crate) fn path(&self) -> (&'static str, &'static str) {
        match self.previous.load(Ordering::Relaxed) {
            1 => ("udp", "udp_verified"),
            2 => ("tcp", "udp_unavailable_tcp_verified"),
            3 => ("server", "no_verified_direct_path"),
            5 => ("shutdown", "session_closed"),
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
        })
    }
}
