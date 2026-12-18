use crate::server::pool::{DhcpJournal, IpPool};
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::net::SocketAddrV4;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::{self, Duration, MissedTickBehavior};

const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;

const BOOTP_REPLY: u8 = 2;
const DHCP_OPTION_MSG_TYPE: u8 = 53;
const DHCP_MSG_TYPE_OFFER: u8 = 2;
const DHCP_MSG_TYPE_DECLINE: u8 = 4;
const DHCP_MSG_TYPE_ACK: u8 = 5;
const DHCP_MSG_TYPE_NAK: u8 = 6;
const DHCP_MSG_TYPE_RELEASE: u8 = 7;
const DHCP_OPTION_END: u8 = 255;
const DHCP_OPTION_SUBNET_MASK: u8 = 1;
const DHCP_OPTION_ROUTER: u8 = 3;
const DHCP_OPTION_DNS: u8 = 6;
const DHCP_OPTION_LEASE_TIME: u8 = 51;
const DHCP_OPTION_REBINDING_TIME: u8 = 59;
const DHCP_OPTION_RENEWAL_TIME: u8 = 58;
const DHCP_OPTION_SERVER_ID: u8 = 54;
const DHCP_OPTION_DOMAIN_NAME: u8 = 15;

#[derive(Clone, Copy)]
struct MacAddr([u8; 6]);

impl MacAddr {
    fn from_bytes(data: &[u8]) -> Self {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&data[..6]);
        MacAddr(mac)
    }
}

pub(super) const MAX_DNS_SERVERS: usize = 63;

pub(super) fn ipv4_dns_servers(
    config: &crate::config::server::DnsConfig,
) -> impl Iterator<Item = Ipv4Addr> + '_ {
    config
        .push_servers
        .iter()
        .filter_map(|value| value.parse().ok())
}

pub struct DhcpServer {
    server_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    gateway: Ipv4Addr,
    dns_policy: tokio::sync::watch::Sender<Arc<super::dns::QueryPolicy>>,
    domain_name: String,
    lease_time_secs: u32,
    pool_range: RangeInclusive<u32>,
    shared_pool: Arc<Mutex<IpPool>>,
    journal: Option<Arc<DhcpJournal>>,
    journal_gate: Arc<tokio::sync::Mutex<()>>,
    journal_tasks: Option<crate::profile_tasks::ProfileTasks>,
    /// Per-client-MAC rate limit on inbound DHCP packets. DHCP is unauthenticated,
    /// so a single source spraying DISCOVERs could otherwise churn the shared pool
    /// or drown the recv loop. Excess packets from one source are dropped silently.
    recv_limiter: Mutex<crate::server::RateLimiter>,
}

impl DhcpServer {
    #[allow(clippy::too_many_arguments)] // a DHCP server is configured by exactly these fields
    pub(super) fn new(
        server_ip: Ipv4Addr,
        subnet_mask: Ipv4Addr,
        gateway: Ipv4Addr,
        dns_policy: tokio::sync::watch::Sender<Arc<super::dns::QueryPolicy>>,
        domain_name: String,
        lease_time_secs: u32,
        pool_start: Ipv4Addr,
        pool_end: Ipv4Addr,
        shared_pool: Arc<Mutex<IpPool>>,
    ) -> Self {
        DhcpServer {
            server_ip,
            subnet_mask,
            gateway,
            dns_policy,
            domain_name,
            lease_time_secs,
            pool_range: u32::from(pool_start)..=u32::from(pool_end),
            shared_pool,
            journal: None,
            journal_gate: Arc::new(tokio::sync::Mutex::new(())),
            journal_tasks: None,
            // 60 packets per 10s window per complete client MAC: comfortably above a
            // legitimate DISCOVER/REQUEST handshake (a few packets) while capping
            // an unauthenticated flood from any single address.
            recv_limiter: Mutex::new(crate::server::RateLimiter::new(60, 10)),
        }
    }

    pub(crate) fn with_journal(
        mut self,
        journal: DhcpJournal,
        tasks: crate::profile_tasks::ProfileTasks,
    ) -> Self {
        self.journal = Some(Arc::new(journal));
        self.journal_tasks = Some(tasks);
        self
    }

    async fn persist_lease_change<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut IpPool) -> Option<T> + Send + 'static,
    ) -> anyhow::Result<Option<T>> {
        let Some(journal) = self.journal.clone() else {
            return Ok(change(&mut *self.shared_pool.lock().await));
        };
        let writer = self.journal_gate.clone().lock_owned().await;
        let pool = self.shared_pool.clone();
        let tasks = self
            .journal_tasks
            .as_ref()
            .expect("journal has a profile task owner");
        let result = tasks
            .spawn_blocking(move || {
                let _writer = writer;
                journal.persist_change(&pool, change)
            })
            .ok_or_else(|| anyhow::anyhow!("DHCP journal is shutting down"))?;
        result.await?
    }

    /// Preserve all six hardware-address bytes; IPv6 keys avoid prefix collisions
    /// between clients whose NIC addresses differ only in their final bytes.
    fn client_mac_key(data: &[u8]) -> Option<std::net::IpAddr> {
        let mac = data.get(28..34)?;
        if mac.iter().all(|&b| b == 0) {
            return None;
        }
        let mut key = [0u8; 16];
        key[10..].copy_from_slice(mac);
        Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(key)))
    }

    /// Bind the DHCP socket, separately from serving on it.
    ///
    /// A DHCP client without an address sends DISCOVER/REQUEST to 255.255.255.255. A socket
    /// bound only to the profile gateway address does not receive that traffic on Linux. Bind
    /// UDP/67 to INADDR_ANY and scope it to the actual TAP/TUN device with SO_BINDTODEVICE:
    /// this receives standards-compliant broadcast without exposing the unauthenticated server
    /// on WAN. The configured address remains a validation/display value and supplies the port.
    #[cfg(target_os = "linux")]
    pub async fn bind(bind_addr: &str, interface_name: &str) -> anyhow::Result<UdpSocket> {
        use socket2::{Domain, Protocol, Socket, Type};

        let requested: SocketAddrV4 = bind_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("DHCP invalid IPv4 listen address {bind_addr}: {e}"))?;
        if interface_name.trim().is_empty() {
            anyhow::bail!("DHCP cannot bind an empty profile interface name");
        }

        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| anyhow::anyhow!("DHCP cannot create UDP socket: {e}"))?;
        socket
            .set_reuse_address(true)
            .map_err(|e| anyhow::anyhow!("DHCP cannot enable SO_REUSEADDR: {e}"))?;
        socket
            .bind_device(Some(interface_name.as_bytes()))
            .map_err(|e| {
                anyhow::anyhow!(
                    "DHCP cannot restrict UDP/{} to interface '{}': {e}",
                    requested.port(),
                    interface_name
                )
            })?;
        socket.set_broadcast(true).map_err(|e| {
            anyhow::anyhow!("DHCP cannot enable broadcast on {interface_name}: {e}")
        })?;
        socket
            .set_nonblocking(true)
            .map_err(|e| anyhow::anyhow!("DHCP cannot make socket nonblocking: {e}"))?;
        let actual = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, requested.port());
        socket.bind(&actual.into()).map_err(|e| {
            anyhow::anyhow!(
                "DHCP cannot bind {actual} on interface '{interface_name}' (requested {bind_addr}): {e}"
            )
        })?;
        UdpSocket::from_std(socket.into())
            .map_err(|e| anyhow::anyhow!("DHCP cannot register socket with Tokio: {e}"))
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn bind(bind_addr: &str, _interface_name: &str) -> anyhow::Result<UdpSocket> {
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| anyhow::anyhow!("DHCP cannot bind {bind_addr}: {e}"))?;
        socket
            .set_broadcast(true)
            .map_err(|e| anyhow::anyhow!("DHCP cannot enable broadcast on {bind_addr}: {e}"))?;
        Ok(socket)
    }

    pub async fn run(self: Arc<Self>, bind_addr: &str, socket: UdpSocket) -> anyhow::Result<()> {
        log::info!("DHCP server bound to {}, starting recv loop", bind_addr);

        // Receive the complete UDP datagram so a valid prefix cannot hide a malformed tail.
        let mut buf = vec![0u8; 65_535];
        let mut reaper = time::interval(Duration::from_secs(Self::OFFER_RESERVATION_SECS));
        reaper.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut retry = crate::listener_retry::ReceiveRetry::default();

        loop {
            log::trace!("DHCP waiting for packet...");
            tokio::select! {
                _ = reaper.tick() => {
                    let expired = self.reap_expired().await;
                    if expired != 0 {
                        log::info!("DHCP: released {expired} expired lease(s)");
                    }
                }
                received = socket.recv_from(&mut buf) => {
                    let (n, src) = match received {
                        Ok(v) => v,
                        Err(error) => {
                            retry.failed("DHCP receive", error).await?;
                            continue;
                        }
                    };
                    retry.received();
                    log::debug!("DHCP received {} bytes from {}", n, src);
                    if let Err(e) = self.handle_packet(&buf[..n], &socket, &src).await {
                        log::debug!("DHCP error from {}: {}", src, e);
                    }
                }
            }
        }
    }

    async fn handle_packet(
        &self,
        data: &[u8],
        socket: &UdpSocket,
        _src: &std::net::SocketAddr,
    ) -> anyhow::Result<()> {
        Self::validate_request(data)?;
        // Per-CLIENT rate limit: DHCP is unauthenticated, so cap how fast any one client can
        // drive the recv/allocate path. Excess packets are dropped silently (no reply, no pool
        // churn) rather than erroring.
        //
        // Keyed on the client's MAC, not its source IP. A DHCPDISCOVER comes from 0.0.0.0 by
        // definition — the client has no address yet, that is why it is asking — so an
        // IP-keyed bucket lumped EVERY new client on the network into one counter: the tenth
        // machine to boot after a power cut was throttled because nine others had just asked.
        // The MAC is the only identity present in the packet at that point. It is spoofable,
        // but a limiter here is about accidental floods and cheap abuse, and spoofing MACs
        // costs an attacker exactly as much as spoofing source IPs did.
        // (Audit 2026-08-01, §12.)
        {
            let key = Self::client_mac_key(data).unwrap_or_else(|| _src.ip());
            let mut rl = self.recv_limiter.lock().await;
            if !rl.check_and_record(key) {
                log::debug!("DHCP: rate limit exceeded for {}, dropping packet", _src);
                return Ok(());
            }
        }
        let msg_type =
            Self::find_dhcp_option(data, DHCP_OPTION_MSG_TYPE).and_then(|opt| opt.get(2).copied());
        log::debug!("DHCP: received message type {:?}", msg_type);

        match msg_type {
            Some(1) => self.handle_discover(data, socket).await,
            Some(3) => self.handle_request(data, socket).await,
            Some(DHCP_MSG_TYPE_DECLINE) => self.handle_decline(data).await,
            Some(DHCP_MSG_TYPE_RELEASE) => self.handle_release(data).await,
            other => {
                log::warn!("DHCP: unsupported message type {:?}", other);
                Err(anyhow::anyhow!("unsupported DHCP message type"))
            }
        }
    }

    async fn handle_discover(&self, data: &[u8], socket: &UdpSocket) -> anyhow::Result<()> {
        let mac = MacAddr::from_bytes(&data[28..34]);
        let requested_ip = Self::find_dhcp_option(data, 50)
            .and_then(|opt| opt.get(2..6))
            .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]));

        log::info!(
            "DHCP DISCOVER from {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, requested_ip: {:?}",
            mac.0[0],
            mac.0[1],
            mac.0[2],
            mac.0[3],
            mac.0[4],
            mac.0[5],
            requested_ip
        );

        let offered_ip = match self.allocate_ip(&mac, requested_ip, true).await? {
            Some((ip, _)) => ip,
            None => {
                log::error!("DHCP: no IP available in pool for allocation");
                return Err(anyhow::anyhow!("no IP available"));
            }
        };

        let reply = match self.build_reply(data, offered_ip, DHCP_MSG_TYPE_OFFER) {
            Ok(r) => r,
            Err(e) => {
                log::error!("DHCP: failed to build reply: {}", e);
                return Err(e);
            }
        };

        log::info!(
            "DHCP: sending OFFER for {} ({} bytes) via broadcast",
            offered_ip,
            reply.len()
        );

        // A DISCOVER comes from a client with no address, so this is normally the broadcast —
        // but a relayed one must go back to the relay, or it never reaches the client.
        let dest = Self::reply_destination(data);
        match socket.send_to(&reply, dest).await {
            Ok(n) => log::info!(
                "DHCP OFFER {} sent to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ({} bytes)",
                offered_ip,
                mac.0[0],
                mac.0[1],
                mac.0[2],
                mac.0[3],
                mac.0[4],
                mac.0[5],
                n
            ),
            Err(e) => log::error!("DHCP: failed to send broadcast: {}", e),
        }
        Ok(())
    }

    /// Where a reply for `data` must be sent (RFC 2131 §4.1).
    ///
    /// Everything used to go to the limited broadcast address. That is right for a client that
    /// has no address yet, and wrong for the two cases below — and on a shared segment it also
    /// means every reply is seen by every host.
    ///
    ///   * `giaddr` non-zero: the request came through a RELAY, and the reply belongs to the
    ///     relay's SERVER port so it can be forwarded back down. Broadcasting instead simply
    ///     never reached a client on the far side of the relay — DHCP through a relay could
    ///     not work at all.
    ///   * `ciaddr` non-zero with the BROADCAST flag clear: a RENEWING client already has the
    ///     address and asked to be answered directly.
    ///
    /// (Audit 2026-08-01, §12.)
    fn reply_destination(data: &[u8]) -> std::net::SocketAddr {
        let broadcast = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            DHCP_CLIENT_PORT,
        );
        if data.len() < 44 {
            return broadcast;
        }
        let giaddr = Ipv4Addr::new(data[24], data[25], data[26], data[27]);
        // Relay replies go to the relay — but only to a PLAUSIBLE one.
        //
        // `giaddr` is attacker-chosen: it is a field of an unauthenticated packet, and the
        // reply was sent wherever it pointed. That makes the server a reflector — a
        // DHCPDISCOVER with `giaddr` = victim produces server-port traffic aimed at the
        // victim from OUR address, with the source hidden. Amplification is poor (~1.3x), so
        // the value is anonymisation rather than volume, but there is no reason to offer it.
        //
        // A real relay is on a network this server can plausibly serve; a public address
        // never is. Restrict to private / link-local / loopback and drop the rest back to
        // broadcast, which is the correct answer for a client with no address anyway.
        // (Audit 2026-08-04.)
        if !giaddr.is_unspecified() {
            if giaddr.is_private() || giaddr.is_link_local() || giaddr.is_loopback() {
                return std::net::SocketAddr::new(std::net::IpAddr::V4(giaddr), DHCP_SERVER_PORT);
            }
            log::warn!(
                "DHCP: ignoring giaddr {giaddr} — not a private/link-local relay address; \
                 answering by broadcast instead (a public giaddr would make this server a \
                 reflector)"
            );
        }
        // flags (bytes 10..12), high bit = BROADCAST.
        let wants_broadcast = data[10] & 0x80 != 0;
        let ciaddr = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
        if !wants_broadcast && !ciaddr.is_unspecified() {
            return std::net::SocketAddr::new(std::net::IpAddr::V4(ciaddr), DHCP_CLIENT_PORT);
        }
        broadcast
    }

    /// RFC 2131 requires a DHCPNAK to be broadcast unless it came through a relay.
    /// In particular, `ciaddr` must never turn a NAK into a unicast response.
    fn nak_destination(data: &[u8]) -> std::net::SocketAddr {
        let broadcast = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            DHCP_CLIENT_PORT,
        );
        if data.len() < 28 {
            return broadcast;
        }
        let giaddr = Ipv4Addr::new(data[24], data[25], data[26], data[27]);
        if !giaddr.is_unspecified()
            && (giaddr.is_private() || giaddr.is_link_local() || giaddr.is_loopback())
        {
            return std::net::SocketAddr::new(std::net::IpAddr::V4(giaddr), DHCP_SERVER_PORT);
        }
        broadcast
    }

    /// True when Option 54 (Server Identifier) names a DIFFERENT server.
    ///
    /// A client in SELECTING state puts the server it chose in the DHCPREQUEST it broadcasts.
    /// Every other server on the segment must then stay SILENT — answering means NAKing a
    /// perfectly good lease another server just offered, which knocks the client back to
    /// DISCOVER and can loop as long as both servers keep replying. This proxy answered every
    /// request it saw, so on a shared network it actively broke other people's DHCP.
    /// (Audit 2026-08-01, §12.)
    fn addressed_to_other_server(data: &[u8], me: Ipv4Addr) -> bool {
        match Self::find_dhcp_option(data, DHCP_OPTION_SERVER_ID).and_then(|o| o.get(2..6)) {
            Some(b) => Ipv4Addr::new(b[0], b[1], b[2], b[3]) != me,
            None => false, // no Option 54: RENEWING/REBINDING, addressed to whoever answers
        }
    }

    async fn handle_request(&self, data: &[u8], socket: &UdpSocket) -> anyhow::Result<()> {
        let mac = MacAddr::from_bytes(&data[28..34]);
        // Not for us — say nothing at all. See `addressed_to_other_server`.
        if Self::addressed_to_other_server(data, self.server_ip) {
            log::debug!("DHCP: REQUEST selects another server, staying silent");
            return Ok(());
        }
        // Prefer Option 50 (Requested IP Address). If absent, fall back to ciaddr
        // (BOOTP header bytes 12..16), where a RENEWING/REBINDING client carries
        // its current address. Option 54 (Server Identifier) is NOT a source of
        // the requested address and must not be used here. A ciaddr of 0.0.0.0
        // (SELECTING with no Option 50) is treated as "no requested IP".
        let requested_ip = Self::find_dhcp_option(data, 50)
            .and_then(|opt| opt.get(2..6))
            .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            .or_else(|| {
                let c = &data[12..16];
                let ip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
                (!ip.is_unspecified()).then_some(ip)
            });

        // Relay-aware, and unicast to a RENEWING client that asked for it.
        let destination = Self::reply_destination(data);

        // Never ACK an address just because the client asked for it. Run the
        // request through the real allocator (which honours this MAC's existing
        // lease and only hands out addresses inside our pool). ACK only when the
        // allocator agrees with the requested address; otherwise NAK so the
        // client restarts with DISCOVER. Previously the requested IP was echoed
        // straight into an ACK, letting a client claim any address it named.
        // REQUEST is exact: falling back would send a NAK while leaking the fallback lease.
        let granted = self.allocate_ip(&mac, requested_ip, false).await?;
        match (requested_ip, granted) {
            (Some(req), Some((ip, expires))) if ip == req => {
                let lease_secs = expires
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .min(u64::from(self.lease_time_secs)) as u32;
                anyhow::ensure!(lease_secs > 0, "DHCP lease expired before ACK");
                let reply = self.build_lease_reply(data, ip, DHCP_MSG_TYPE_ACK, lease_secs)?;
                socket.send_to(&reply, destination).await?;
                log::info!(
                    "DHCP ACK {} to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    ip,
                    mac.0[0],
                    mac.0[1],
                    mac.0[2],
                    mac.0[3],
                    mac.0[4],
                    mac.0[5]
                );
            }
            (Some(req), granted) => {
                log::warn!("DHCP NAK: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} requested {} but pool grants {:?}",
                    mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5], req, granted.map(|(ip, _)| ip));
                let reply = self.build_nak(data);
                socket.send_to(&reply, Self::nak_destination(data)).await?;
            }
            (None, _) => {
                log::warn!("DHCP REQUEST without requested-IP option from {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5]);
            }
        }

        Ok(())
    }
    async fn handle_release(&self, data: &[u8]) -> anyhow::Result<()> {
        if Self::addressed_to_other_server(data, self.server_ip) {
            return Ok(());
        }
        let mac = MacAddr::from_bytes(&data[28..34]);
        let ciaddr = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
        if ciaddr.is_unspecified() {
            log::debug!("DHCP RELEASE without ciaddr ignored");
            return Ok(());
        }
        self.release_client_address(&mac, ciaddr, false).await
    }

    async fn handle_decline(&self, data: &[u8]) -> anyhow::Result<()> {
        if Self::addressed_to_other_server(data, self.server_ip) {
            return Ok(());
        }
        let mac = MacAddr::from_bytes(&data[28..34]);
        let Some(address) = Self::find_dhcp_option(data, 50)
            .and_then(|opt| opt.get(2..6))
            .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        else {
            log::debug!("DHCP DECLINE without requested address ignored");
            return Ok(());
        };
        self.release_client_address(&mac, address, true).await
    }

    async fn release_client_address(
        &self,
        mac: &MacAddr,
        address: Ipv4Addr,
        quarantine: bool,
    ) -> anyhow::Result<()> {
        let mac = mac.0;
        let hold = quarantine.then(|| Duration::from_secs(Self::DECLINE_QUARANTINE_SECS));
        if self
            .persist_lease_change(move |pool| {
                pool.release_dhcp(mac, address, Instant::now(), hold)
                    .then_some(())
            })
            .await?
            .is_none()
        {
            log::warn!("DHCP: ignoring release/decline for unowned address {address}");
            return Ok(());
        }
        if quarantine {
            log::warn!(
                "DHCP: {address} declined; quarantined for {}s",
                Self::DECLINE_QUARANTINE_SECS
            );
        } else {
            log::info!("DHCP: released {address}");
        }
        Ok(())
    }

    /// Minimal DHCPNAK (message-type + server-id, yiaddr = 0.0.0.0). Sent when a
    /// REQUEST asks for an address the allocator will not grant, forcing the
    /// client back to DISCOVER.
    fn build_nak(&self, request: &[u8]) -> Vec<u8> {
        let mut reply = vec![0u8; 240];
        reply[0] = BOOTP_REPLY;
        reply[1] = 1;
        reply[2] = 6;
        reply[4..8].copy_from_slice(&request[4..8]); // xid
        reply[8..12].copy_from_slice(&request[8..12]); // secs, flags; ciaddr stays zero
                                                       // yiaddr stays 0.0.0.0
        reply[20..24].copy_from_slice(&self.server_ip.octets());
        reply[24..28].copy_from_slice(&request[24..28]); // giaddr
        reply[28..34].copy_from_slice(&request[28..34]); // client MAC
        reply[236] = 99;
        reply[237] = 130;
        reply[238] = 83;
        reply[239] = 99; // magic cookie

        let mut options = Vec::new();
        options.extend_from_slice(&[DHCP_OPTION_MSG_TYPE, 1, DHCP_MSG_TYPE_NAK]);
        options.extend_from_slice(&[DHCP_OPTION_SERVER_ID, 4]);
        options.extend_from_slice(&self.server_ip.octets());
        options.push(DHCP_OPTION_END);
        reply.extend_from_slice(&options);
        reply
    }

    /// Reservation held for an OFFER that has not been REQUESTed yet.
    ///
    /// RFC 2131 §3.1 has DISCOVER produce an offer and REQUEST commit it; this recorded the
    /// FULL `lease_time_secs` (default 86400) straight from DISCOVER. Since DISCOVER is
    /// unauthenticated and the only throttle keys on `chaddr` — four bytes out of the packet
    /// the sender writes — incrementing the MAC per packet walked past the limiter and burned
    /// one pool address per packet for a day each. A few hundred packets exhausted the window
    /// and no legitimate client could get a lease until the next day.
    ///
    /// A real client sends its REQUEST within seconds, so a short reservation costs nothing
    /// and bounds what an unauthenticated packet can hold. (Audit 2026-08-04.)
    const OFFER_RESERVATION_SECS: u64 = 30;

    const DECLINE_QUARANTINE_SECS: u64 = 600;

    async fn reap_expired(&self) -> usize {
        self.shared_pool
            .lock()
            .await
            .reap_expired_dhcp(Instant::now())
    }

    async fn allocate_ip(
        &self,
        mac: &MacAddr,
        preferred: Option<Ipv4Addr>,
        offer: bool,
    ) -> anyhow::Result<Option<(Ipv4Addr, Instant)>> {
        let mac = mac.0;
        let range = self.pool_range.clone();
        if offer {
            let mut pool = self.shared_pool.lock().await;
            let now = Instant::now();
            let lifetime = Duration::from_secs(Self::OFFER_RESERVATION_SECS);
            return Ok(pool
                .allocate_dhcp(mac, range, preferred, true, lifetime, now)
                .map(|ip| (ip, now + lifetime)));
        }
        // Option 51 is rounded down at ACK time so disk latency cannot make
        // the client's advertised lease outlast its reservation.
        let lifetime = Duration::from_secs(u64::from(self.lease_time_secs) + 1);
        self.persist_lease_change(move |pool| {
            let now = Instant::now();
            pool.allocate_dhcp(mac, range, preferred, false, lifetime, now)
                .map(|ip| (ip, now + lifetime))
        })
        .await
    }

    fn build_reply(
        &self,
        request: &[u8],
        offered_ip: Ipv4Addr,
        msg_type: u8,
    ) -> anyhow::Result<Vec<u8>> {
        self.build_lease_reply(request, offered_ip, msg_type, self.lease_time_secs)
    }

    fn build_lease_reply(
        &self,
        request: &[u8],
        offered_ip: Ipv4Addr,
        msg_type: u8,
        lease_secs: u32,
    ) -> anyhow::Result<Vec<u8>> {
        let dns = self.dns_policy.borrow().config.clone();
        let dns_servers = if dns.enabled {
            vec![self.server_ip]
        } else {
            ipv4_dns_servers(&dns).collect::<Vec<_>>()
        };
        anyhow::ensure!(
            dns_servers.len() <= MAX_DNS_SERVERS,
            "DHCP supports at most 63 IPv4 DNS servers"
        );
        let mut reply = vec![0u8; 240];

        reply[0] = BOOTP_REPLY;
        reply[1] = 1; // hardware type: Ethernet
        reply[2] = 6; // hardware address length
        reply[3] = 0; // hops

        reply[4..8].copy_from_slice(&request[4..8]); // xid
        reply[8..12].copy_from_slice(&request[8..12]); // secs, flags; ciaddr stays zero

        reply[16..20].copy_from_slice(&offered_ip.octets());
        reply[20..24].copy_from_slice(&self.server_ip.octets());
        reply[24..28].copy_from_slice(&request[24..28]); // giaddr
        reply[28..34].copy_from_slice(&request[28..34]); // client MAC

        reply[236] = 99;
        reply[237] = 130;
        reply[238] = 83;
        reply[239] = 99; // magic cookie

        let mut options = Vec::new();
        options.extend_from_slice(&[DHCP_OPTION_MSG_TYPE, 1, msg_type]);
        options.extend_from_slice(&[DHCP_OPTION_SUBNET_MASK, 4]);
        options.extend_from_slice(&self.subnet_mask.octets());
        options.extend_from_slice(&[DHCP_OPTION_ROUTER, 4]);
        options.extend_from_slice(&self.gateway.octets());

        if !dns_servers.is_empty() {
            options.extend_from_slice(&[DHCP_OPTION_DNS, (4 * dns_servers.len()) as u8]);
            for dns in dns_servers {
                options.extend_from_slice(&dns.octets());
            }
        }

        options.extend_from_slice(&[DHCP_OPTION_LEASE_TIME, 4]);
        options.extend_from_slice(&lease_secs.to_be_bytes());

        let t1 = lease_secs / 2;
        options.extend_from_slice(&[DHCP_OPTION_RENEWAL_TIME, 4]);
        options.extend_from_slice(&t1.to_be_bytes());

        // Widen before multiplying: saturation would place T2 before T1 on long leases.
        let t2 = (u64::from(lease_secs) * 3 / 4) as u32;
        options.extend_from_slice(&[DHCP_OPTION_REBINDING_TIME, 4]);
        options.extend_from_slice(&t2.to_be_bytes());

        options.extend_from_slice(&[DHCP_OPTION_SERVER_ID, 4]);
        options.extend_from_slice(&self.server_ip.octets());

        // Guard the u8 option-length: a domain_name > 255 B would truncate the length
        // byte and emit a malformed option; drop it rather than corrupt the packet.
        if !self.domain_name.is_empty() && self.domain_name.len() <= 255 {
            options.extend_from_slice(&[DHCP_OPTION_DOMAIN_NAME, self.domain_name.len() as u8]);
            options.extend_from_slice(self.domain_name.as_bytes());
        }

        options.push(DHCP_OPTION_END);
        reply.extend_from_slice(&options);
        Ok(reply)
    }

    #[cfg(test)]
    fn find_dhcp_option_pub(data: &[u8], option_code: u8) -> Option<&[u8]> {
        Self::find_dhcp_option(data, option_code)
    }

    /// Visit complete TLVs in wire order, including RFC 2132 option overload.
    /// Only fields explicitly selected by option 52 are interpreted as options.
    fn visit_dhcp_options<'a>(
        data: &'a [u8],
        mut visitor: impl FnMut(&'a [u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(data.len() >= 240, "DHCP packet too short");
        anyhow::ensure!(data[236..240] == [99, 130, 83, 99], "invalid DHCP cookie");
        fn walk<'a>(
            region: &'a [u8],
            visitor: &mut impl FnMut(&'a [u8]) -> anyhow::Result<()>,
        ) -> anyhow::Result<()> {
            let mut pos = 0;
            while pos < region.len() {
                match region[pos] {
                    0 => {
                        pos += 1;
                        continue;
                    }
                    DHCP_OPTION_END => return Ok(()),
                    _ => {}
                }
                let len = *region
                    .get(pos + 1)
                    .ok_or_else(|| anyhow::anyhow!("truncated DHCP option length"))?
                    as usize;
                let end = pos + 2 + len;
                let option = region
                    .get(pos..end)
                    .ok_or_else(|| anyhow::anyhow!("truncated DHCP option value"))?;
                visitor(option)?;
                pos = end;
            }
            anyhow::bail!("DHCP options missing END")
        }
        let mut overload = None;
        walk(&data[240..], &mut |option: &'a [u8]| {
            if option[0] == 52 {
                anyhow::ensure!(
                    option.len() == 3 && (1..=3).contains(&option[2]),
                    "invalid DHCP option overload"
                );
                anyhow::ensure!(
                    overload.replace(option[2]).is_none(),
                    "duplicate DHCP option overload"
                );
            }
            visitor(option)
        })?;
        let overload = overload.unwrap_or(0);
        for (mask, region) in [(1, &data[108..236]), (2, &data[44..108])] {
            if overload & mask != 0 {
                walk(region, &mut |option: &'a [u8]| {
                    anyhow::ensure!(option[0] != 52, "nested DHCP option overload");
                    visitor(option)
                })?;
            }
        }
        Ok(())
    }

    /// Validate before rate accounting or allocation, including options after message type.
    fn validate_request(data: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(data.len() >= 240, "DHCP packet too short");
        anyhow::ensure!(
            data[..3] == [1, 1, 6],
            "DHCP requires Ethernet BOOTREQUEST with six-byte address"
        );
        let mac = &data[28..34];
        anyhow::ensure!(
            mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0),
            "invalid DHCP client MAC"
        );
        let mut seen = [false; 3];
        Self::visit_dhcp_options(data, |option| {
            let (slot, len) = match option[0] {
                DHCP_OPTION_MSG_TYPE => (0, 1),
                50 => (1, 4),
                DHCP_OPTION_SERVER_ID => (2, 4),
                _ => return Ok(()),
            };
            anyhow::ensure!(option[1] == len, "invalid DHCP control option length");
            anyhow::ensure!(!seen[slot], "duplicate DHCP control option");
            seen[slot] = true;
            Ok(())
        })?;
        anyhow::ensure!(seen[0], "DHCP message type missing");
        Ok(())
    }

    fn find_dhcp_option(data: &[u8], option_code: u8) -> Option<&[u8]> {
        let mut found = None;
        Self::visit_dhcp_options(data, |option| {
            if option[0] == option_code && found.is_none() {
                found = Some(option);
            }
            Ok(())
        })
        .ok()?;
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl DhcpServer {
        async fn test_allocate_ip(
            &self,
            mac: &MacAddr,
            preferred: Option<Ipv4Addr>,
            offer: bool,
        ) -> Option<Ipv4Addr> {
            self.allocate_ip(mac, preferred, offer)
                .await
                .unwrap()
                .map(|(ip, _)| ip)
        }
    }

    fn dhcp_base() -> Vec<u8> {
        let mut d = vec![0u8; 240];
        d[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        d
    }

    #[test]
    fn malicious_option_length_does_not_panic() {
        // Option 53, declared len 200, but only 1 byte of value present.
        let mut d = dhcp_base();
        d.push(53); // code
        d.push(200); // len far past the buffer
        d.push(0x01);
        // Must return None (bounded), never panic / OOB.
        assert_eq!(DhcpServer::find_dhcp_option_pub(&d, 53), None);
    }

    /// A DHCPREQUEST that names ANOTHER server must be ignored, not answered.
    ///
    /// A client in SELECTING state puts the server it chose in Option 54. Answering anyway
    /// means NAKing a lease another server just offered, which knocks the client back to
    /// DISCOVER and can loop for as long as both servers keep replying — so on a shared
    /// segment this proxy actively broke other people's DHCP. No Option 54 at all is a
    /// RENEWING/REBINDING client, addressed to whoever can answer. (Audit 2026-08-01, §12.)
    #[test]
    fn a_request_selecting_another_server_is_ignored() {
        let me = Ipv4Addr::new(10, 8, 0, 1);
        fn with_server_id(ip: [u8; 4]) -> Vec<u8> {
            let mut d = vec![0u8; 240];
            d[236..240].copy_from_slice(&[99, 130, 83, 99]);
            d.extend_from_slice(&[53, 1, 3]); // REQUEST
            d.extend_from_slice(&[54, 4, ip[0], ip[1], ip[2], ip[3]]);
            d.push(255);
            d
        }
        assert!(DhcpServer::addressed_to_other_server(
            &with_server_id([10, 8, 0, 99]),
            me
        ));
        assert!(!DhcpServer::addressed_to_other_server(
            &with_server_id([10, 8, 0, 1]),
            me
        ));
        // No Option 54 — a renewing client, ours to answer.
        let mut renew = dhcp_base();
        renew.extend_from_slice(&[53, 1, 3]);
        renew.push(255);
        assert!(!DhcpServer::addressed_to_other_server(&renew, me));
    }

    /// Replies go to the relay, or unicast to a renewing client, or broadcast — in that order.
    ///
    /// Everything used to be broadcast, which meant DHCP through a relay could not work at all
    /// (the reply never crossed back) and every renewal was seen by every host on the segment.
    /// (Audit 2026-08-01, §12.)
    #[test]
    fn replies_are_addressed_per_rfc_2131() {
        let bcast =
            std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::BROADCAST), DHCP_CLIENT_PORT);

        // A fresh DISCOVER: no ciaddr, no giaddr — broadcast.
        assert_eq!(DhcpServer::reply_destination(&dhcp_base()), bcast);

        // Relayed: back to the relay's SERVER port, whatever else the packet says.
        let mut relayed = dhcp_base();
        relayed[24..28].copy_from_slice(&[10, 9, 0, 1]);
        relayed[12..16].copy_from_slice(&[10, 8, 0, 5]); // ciaddr must not win over giaddr
        assert_eq!(
            DhcpServer::reply_destination(&relayed),
            std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)), 67)
        );

        // Renewing with the broadcast flag CLEAR: straight to the client.
        let mut renew = dhcp_base();
        renew[12..16].copy_from_slice(&[10, 8, 0, 5]);
        assert_eq!(
            DhcpServer::reply_destination(&renew),
            std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 8, 0, 5)), 68)
        );

        // ...but a client that SET the broadcast flag is honoured, address or not.
        let mut wants_bcast = renew.clone();
        wants_bcast[10] = 0x80;
        assert_eq!(DhcpServer::reply_destination(&wants_bcast), bcast);

        // A runt packet must not index out of bounds.
        assert_eq!(DhcpServer::reply_destination(&[0u8; 12]), bcast);
    }

    #[test]
    fn valid_option_is_returned() {
        let mut d = dhcp_base();
        d.extend_from_slice(&[53, 1, 3]); // DHCP message type = REQUEST(3)
        d.push(255); // END
        let opt = DhcpServer::find_dhcp_option_pub(&d, 53).unwrap();
        assert_eq!(opt, &[53, 1, 3]);
    }

    #[test]
    fn truncated_packet_returns_none() {
        assert_eq!(DhcpServer::find_dhcp_option_pub(&[0u8; 10], 53), None);
    }

    fn test_server(lease_time_secs: u32) -> DhcpServer {
        let config = crate::config::server::PoolConfig {
            cidr: "10.9.0.0/24".into(),
            ..Default::default()
        };
        let pool = IpPool::new_with_tun(&config, Ipv4Addr::new(10, 9, 0, 1)).unwrap();
        DhcpServer::new(
            Ipv4Addr::new(10, 9, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 9, 0, 1),
            tokio::sync::watch::Sender::new(
                super::super::dns::QueryPolicy::new(Default::default()),
            ),
            "qeli.test".into(),
            lease_time_secs,
            Ipv4Addr::new(10, 9, 0, 100),
            Ipv4Addr::new(10, 9, 0, 110),
            Arc::new(Mutex::new(pool)),
        )
    }

    async fn journaled_test_server(state_dir: &std::path::Path) -> anyhow::Result<DhcpServer> {
        let server = test_server(3_600);
        let journal =
            DhcpJournal::open(state_dir, "fixture", &mut *server.shared_pool.lock().await)?;
        Ok(server.with_journal(
            journal,
            crate::profile_tasks::ProfileTasks::new("dhcp-test"),
        ))
    }

    #[tokio::test]
    async fn worker_restart_restores_acknowledged_addresses_and_conflict_quarantine() {
        use crate::config::server::IpMode;

        let state_dir = crate::api_tokens::tests::TestDirectory::new();
        let server = journaled_test_server(state_dir.path()).await.unwrap();
        let client = MacAddr([2, 0, 0, 0, 0, 1]);
        let conflict = MacAddr([2, 0, 0, 0, 0, 2]);
        let offered = MacAddr([2, 0, 0, 0, 0, 3]);
        let committed_ip = server.test_allocate_ip(&client, None, true).await.unwrap();
        let conflict_ip = server
            .test_allocate_ip(&conflict, None, true)
            .await
            .unwrap();
        let offered_ip = server.test_allocate_ip(&offered, None, true).await.unwrap();
        assert_eq!(
            server
                .test_allocate_ip(&client, Some(committed_ip), false)
                .await,
            Some(committed_ip)
        );
        server
            .release_client_address(&conflict, conflict_ip, true)
            .await
            .unwrap();
        drop(server);

        let server = journaled_test_server(state_dir.path()).await.unwrap();
        {
            let mut pool = server.shared_pool.lock().await;
            assert_eq!(pool.dhcp_lease(client.0).unwrap().0, committed_ip);
            assert!(pool.dhcp_lease(offered.0).is_none());
            for address in [committed_ip, conflict_ip] {
                assert!(pool
                    .allocate_for_mode("fixed", IpMode::Ipv4, Some(address), None)
                    .is_err());
            }
            assert_eq!(
                pool.allocate_for_mode("fixed", IpMode::Ipv4, Some(offered_ip), None)
                    .unwrap()
                    .ipv4,
                Some(offered_ip),
            );
        }
        assert_eq!(
            server
                .test_allocate_ip(&offered, Some(conflict_ip), false)
                .await,
            None
        );
        assert_eq!(
            server
                .test_allocate_ip(&client, Some(committed_ip), false)
                .await,
            Some(committed_ip)
        );
        server
            .release_client_address(&client, committed_ip, false)
            .await
            .unwrap();
        drop(server);

        let restarted = journaled_test_server(state_dir.path()).await.unwrap();
        assert!(restarted
            .shared_pool
            .lock()
            .await
            .dhcp_lease(client.0)
            .is_none());
        assert_eq!(
            restarted
                .test_allocate_ip(&offered, Some(committed_ip), false)
                .await,
            Some(committed_ip)
        );
    }

    #[tokio::test]
    async fn failed_dhcp_journal_publication_cannot_commit_an_offer() {
        use std::os::unix::fs::PermissionsExt;

        let directory = crate::api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("state");
        let server = journaled_test_server(&path).await.unwrap();
        let client = MacAddr([2, 0, 0, 0, 0, 1]);
        let address = server.test_allocate_ip(&client, None, true).await.unwrap();
        let offer = server.shared_pool.lock().await.dhcp_lease(client.0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o770)).unwrap();

        assert!(server
            .allocate_ip(&client, Some(address), false)
            .await
            .is_err());
        assert_eq!(server.shared_pool.lock().await.dhcp_lease(client.0), offer);
    }

    #[tokio::test]
    async fn request_promotes_offer_and_renews_existing_lease() {
        let server = test_server(3_600);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 1]);
        let before_offer = Instant::now();
        let offered = server.test_allocate_ip(&mac, None, true).await.unwrap();
        let (_, offered_expiry) = server.shared_pool.lock().await.dhcp_lease(mac.0).unwrap();
        let offer_period = Duration::from_secs(DhcpServer::OFFER_RESERVATION_SECS);
        assert!(offered_expiry >= before_offer + offer_period);
        assert!(offered_expiry <= Instant::now() + offer_period);

        let before_request = Instant::now();
        assert_eq!(
            server.test_allocate_ip(&mac, Some(offered), false).await,
            Some(offered)
        );
        let (_, committed_expiry) = server.shared_pool.lock().await.dhcp_lease(mac.0).unwrap();
        let lease_period = Duration::from_secs(3_601);
        assert!(committed_expiry >= before_request + lease_period);
        assert!(committed_expiry <= Instant::now() + lease_period);

        assert_eq!(
            server.test_allocate_ip(&mac, None, true).await,
            Some(offered)
        );
        assert_eq!(
            server.shared_pool.lock().await.dhcp_lease(mac.0),
            Some((offered, committed_expiry)),
        );
        let mut pool = server.shared_pool.lock().await;
        assert_eq!(pool.reap_expired_dhcp(offered_expiry), 0);
        assert_eq!(pool.dhcp_lease(mac.0), Some((offered, committed_expiry)));
    }

    #[tokio::test]
    async fn periodic_reaper_releases_expired_shared_pool_reservation() {
        let server = test_server(3_600);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 2]);
        let offered = server.test_allocate_ip(&mac, None, true).await.unwrap();
        let mut pool = server.shared_pool.lock().await;
        let (leased, expires) = pool.dhcp_lease(mac.0).unwrap();
        assert_eq!(leased, offered);
        assert_eq!(pool.reap_expired_dhcp(expires), 1);
        assert_eq!(pool.dhcp_lease(mac.0), None);
        assert_eq!(pool.dhcp_lease_count(), 0);
    }

    #[tokio::test]
    async fn exact_request_rejection_does_not_consume_a_fallback_lease() {
        let server = test_server(3_600);
        let holder = MacAddr([0x02, 0, 0, 0, 0, 3]);
        let requester = MacAddr([0x02, 0, 0, 0, 0, 4]);
        let held = Ipv4Addr::new(10, 9, 0, 100);
        assert_eq!(
            server.test_allocate_ip(&holder, Some(held), true).await,
            Some(held)
        );
        for requested in [held, Ipv4Addr::new(192, 0, 2, 10)] {
            assert_eq!(
                server
                    .test_allocate_ip(&requester, Some(requested), false)
                    .await,
                None
            );
            let pool = server.shared_pool.lock().await;
            assert_eq!(pool.dhcp_lease(requester.0), None);
            assert_eq!(pool.dhcp_lease_count(), 1);
        }
    }

    #[tokio::test]
    async fn release_reuses_address_and_decline_quarantines_it_in_the_shared_pool() {
        use crate::config::server::IpMode;
        use crate::server::pool::AddressAllocationError;

        let server = test_server(3_600);
        let first = MacAddr([0x02, 0, 0, 0, 0, 5]);
        let second = MacAddr([0x02, 0, 0, 0, 0, 6]);
        let third = MacAddr([0x02, 0, 0, 0, 0, 7]);

        let released = server.test_allocate_ip(&first, None, true).await.unwrap();
        server
            .release_client_address(&first, released, false)
            .await
            .unwrap();
        assert_eq!(
            server.test_allocate_ip(&second, None, true).await,
            Some(released)
        );

        server
            .release_client_address(&second, released, true)
            .await
            .unwrap();
        assert_eq!(
            server.test_allocate_ip(&third, Some(released), false).await,
            None
        );
        let replacement = server.test_allocate_ip(&third, None, true).await.unwrap();
        assert_ne!(replacement, released);

        let mut pool = server.shared_pool.lock().await;
        assert_eq!(
            pool.allocate_for_mode("static", IpMode::Ipv4, Some(released), None),
            Err(AddressAllocationError::DhcpHeldIpv4(released)),
        );
        assert_ne!(
            pool.allocate_for_mode("dynamic", IpMode::Ipv4, None, None)
                .unwrap()
                .ipv4,
            Some(released),
        );
        pool.reap_expired_dhcp(Instant::now() + Duration::from_secs(600));
        assert_eq!(
            pool.allocate_for_mode("static", IpMode::Ipv4, Some(released), None)
                .unwrap()
                .ipv4,
            Some(released),
        );
    }

    #[tokio::test]
    async fn static_vpn_cannot_replace_a_dhcp_offer_or_committed_lease() {
        use crate::config::server::IpMode;
        use crate::server::pool::AddressAllocationError;

        let server = test_server(3_600);
        let mac = MacAddr([0x02, 0, 0, 0, 0, 8]);
        let address = server.test_allocate_ip(&mac, None, true).await.unwrap();
        for commit in [false, true] {
            if commit {
                assert_eq!(
                    server.test_allocate_ip(&mac, Some(address), false).await,
                    Some(address)
                );
            }
            let mut pool = server.shared_pool.lock().await;
            assert_eq!(
                pool.allocate_for_mode("static", IpMode::Ipv4, Some(address), None),
                Err(AddressAllocationError::DhcpHeldIpv4(address)),
            );
            assert_eq!(pool.dhcp_lease(mac.0).unwrap().0, address);
            assert_eq!(pool.get_ip_by_username("static"), None);
        }
        server
            .release_client_address(&mac, address, false)
            .await
            .unwrap();
        assert_eq!(
            server
                .shared_pool
                .lock()
                .await
                .allocate_for_mode("static", IpMode::Ipv4, Some(address), None)
                .unwrap()
                .ipv4,
            Some(address),
        );
        assert_eq!(
            server.test_allocate_ip(&mac, Some(address), false).await,
            None
        );
    }

    #[tokio::test]
    async fn dhcp_server_honors_a_requested_address_near_the_end_of_a_large_range() {
        let gateway = Ipv4Addr::new(10, 96, 0, 1);
        let last = Ipv4Addr::new(10, 127, 255, 254);
        let config = crate::config::server::PoolConfig {
            cidr: "10.96.0.0/11".into(),
            ..Default::default()
        };
        let pool = IpPool::new_with_tun(&config, gateway).unwrap();
        let server = DhcpServer::new(
            gateway,
            Ipv4Addr::new(255, 224, 0, 0),
            gateway,
            tokio::sync::watch::Sender::new(
                super::super::dns::QueryPolicy::new(Default::default()),
            ),
            String::new(),
            3_600,
            Ipv4Addr::new(10, 96, 0, 2),
            last,
            Arc::new(Mutex::new(pool)),
        );
        let client = MacAddr([2, 0, 0, 0, 0, 1]);
        assert_eq!(
            server.test_allocate_ip(&client, Some(last), true).await,
            Some(last)
        );
        assert_eq!(
            server.test_allocate_ip(&client, Some(last), false).await,
            Some(last)
        );
        assert_eq!(server.shared_pool.lock().await.dhcp_lease_count(), 1);
    }

    #[test]
    fn replies_preserve_bootp_routing_fields_and_naks_broadcast() {
        let server = test_server(3_600);
        let mut request = dhcp_base();
        request[8..10].copy_from_slice(&[0x12, 0x34]);
        request[10..12].copy_from_slice(&[0x80, 0x01]);
        request[12..16].copy_from_slice(&[10, 9, 0, 100]);
        request[24..28].copy_from_slice(&[10, 9, 0, 2]);

        let reply = server
            .build_reply(&request, Ipv4Addr::new(10, 9, 0, 100), DHCP_MSG_TYPE_ACK)
            .unwrap();
        let nak = server.build_nak(&request);
        assert_eq!(&reply[8..12], &request[8..12]);
        assert_eq!(&reply[12..16], &[0, 0, 0, 0]);
        assert_eq!(&reply[24..28], &request[24..28]);
        assert_eq!(&nak[8..12], &request[8..12]);
        assert_eq!(&nak[12..16], &[0, 0, 0, 0]);
        assert_eq!(&nak[24..28], &request[24..28]);
        assert_eq!(
            DhcpServer::nak_destination(&request),
            std::net::SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
                DHCP_SERVER_PORT,
            )
        );

        request[24..28].fill(0);
        assert_eq!(
            DhcpServer::nak_destination(&request),
            std::net::SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::BROADCAST), DHCP_CLIENT_PORT,)
        );
    }
    fn ethernet_request(options: &[u8]) -> Vec<u8> {
        let mut data = dhcp_base();
        data[..3].copy_from_slice(&[1, 1, 6]);
        data[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        data.extend_from_slice(options);
        data
    }

    #[test]
    fn rate_limit_distinguishes_the_complete_client_mac() {
        let first = ethernet_request(&[53, 1, 1, 255]);
        let mut second = first.clone();
        second[33] = 2;
        let first_key = DhcpServer::client_mac_key(&first).unwrap();
        let second_key = DhcpServer::client_mac_key(&second).unwrap();
        assert_ne!(first_key, second_key);
        let mut limiter = crate::server::RateLimiter::new(60, 10);
        for _ in 0..60 {
            assert!(limiter.check_and_record(first_key));
        }
        assert!(!limiter.check_and_record(first_key));
        assert!(limiter.check_and_record(second_key));
    }

    #[tokio::test]
    async fn malformed_requests_cannot_reserve_addresses() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = "127.0.0.1:68".parse().unwrap();
        let mut packets = vec![
            ethernet_request(&[53, 2, 1, 0, 255]),
            ethernet_request(&[53, 1, 1, 50, 3, 10, 9, 0, 255]),
            ethernet_request(&[53, 1, 1, 54, 5, 10, 9, 0, 1, 0, 255]),
            ethernet_request(&[53, 1, 1, 53, 1, 3, 255]),
            ethernet_request(&[53, 1, 1, 200, 10, 1]),
            ethernet_request(&[53, 1, 1]),
        ];
        for (offset, value) in [(1, 2), (2, 0), (2, 16), (28, 3)] {
            let mut data = ethernet_request(&[53, 1, 1, 255]);
            data[offset] = value;
            packets.push(data);
        }
        let mut zero_mac = ethernet_request(&[53, 1, 1, 255]);
        zero_mac[28..34].fill(0);
        packets.push(zero_mac);
        for (index, data) in packets.iter().enumerate() {
            let server = test_server(3600);
            assert!(
                server.handle_packet(data, &socket, &src).await.is_err(),
                "case {index}"
            );
            let pool = server.shared_pool.lock().await;
            let mac = MacAddr::from_bytes(&data[28..34]);
            assert_eq!(pool.dhcp_lease_count(), 0, "case {index}");
            assert!(pool.dhcp_lease(mac.0).is_none());
        }
    }

    #[test]
    fn rebinding_timer_preserves_large_lease_arithmetic() {
        for lease in [3600, u32::MAX / 3 + 1, u32::MAX - 1, u32::MAX] {
            let server = test_server(lease);
            let reply = server
                .build_reply(
                    &dhcp_base(),
                    Ipv4Addr::new(10, 9, 0, 100),
                    DHCP_MSG_TYPE_ACK,
                )
                .unwrap();
            let t1 = u32::from_be_bytes(
                DhcpServer::find_dhcp_option(&reply, 58).unwrap()[2..6]
                    .try_into()
                    .unwrap(),
            );
            let t2 = u32::from_be_bytes(
                DhcpServer::find_dhcp_option(&reply, 59).unwrap()[2..6]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(u64::from(t2), u64::from(lease) * 3 / 4);
            assert!(t1 < t2 && t2 < lease);
        }
    }

    #[test]
    fn dhcp_replies_use_the_current_dns_policy() {
        let server = test_server(3600);
        let answer = |message| {
            let reply = server
                .build_reply(&dhcp_base(), Ipv4Addr::new(10, 9, 0, 100), message)
                .unwrap();
            DhcpServer::find_dhcp_option(&reply, DHCP_OPTION_DNS).map(<[u8]>::to_vec)
        };
        let mut dns = crate::config::server::DnsConfig {
            enabled: false,
            push_servers: vec!["192.0.2.53".into()],
            ..Default::default()
        };
        server
            .dns_policy
            .send_replace(super::super::dns::QueryPolicy::new(dns.clone()));
        assert_eq!(answer(DHCP_MSG_TYPE_OFFER), Some(vec![6, 4, 192, 0, 2, 53]));
        dns.push_servers = vec!["2001:db8::53".into(), "192.0.2.54".into()];
        server
            .dns_policy
            .send_replace(super::super::dns::QueryPolicy::new(dns.clone()));
        assert_eq!(answer(DHCP_MSG_TYPE_ACK), Some(vec![6, 4, 192, 0, 2, 54]));
        dns.push_servers.clear();
        server
            .dns_policy
            .send_replace(super::super::dns::QueryPolicy::new(dns));
        assert_eq!(answer(DHCP_MSG_TYPE_ACK), None);
    }

    #[test]
    fn dns_option_length_never_wraps() {
        let server = test_server(3600);
        let mut dns = crate::config::server::DnsConfig {
            enabled: false,
            push_servers: vec!["10.9.0.1".into(); MAX_DNS_SERVERS],
            ..Default::default()
        };
        server
            .dns_policy
            .send_replace(super::super::dns::QueryPolicy::new(dns.clone()));
        let reply = server
            .build_reply(
                &dhcp_base(),
                Ipv4Addr::new(10, 9, 0, 100),
                DHCP_MSG_TYPE_ACK,
            )
            .unwrap();
        assert_eq!(DhcpServer::find_dhcp_option(&reply, 6).unwrap().len(), 254);
        assert!(DhcpServer::find_dhcp_option(&reply, 51).is_some());
        dns.push_servers.push("10.9.0.2".into());
        server
            .dns_policy
            .send_replace(super::super::dns::QueryPolicy::new(dns));
        assert!(server
            .build_reply(
                &dhcp_base(),
                Ipv4Addr::new(10, 9, 0, 100),
                DHCP_MSG_TYPE_ACK
            )
            .is_err());
    }

    #[test]
    fn overload_fields_are_validated_and_used_in_wire_order() {
        let mut data = ethernet_request(&[53, 1, 3, 52, 1, 3, 255]);
        data[108..115].copy_from_slice(&[50, 4, 10, 9, 0, 100, 255]);
        data[44..51].copy_from_slice(&[54, 4, 10, 9, 0, 1, 255]);
        DhcpServer::validate_request(&data).unwrap();
        assert_eq!(
            DhcpServer::find_dhcp_option(&data, 50).unwrap(),
            &[50, 4, 10, 9, 0, 100]
        );
        assert_eq!(
            DhcpServer::find_dhcp_option(&data, 54).unwrap(),
            &[54, 4, 10, 9, 0, 1]
        );
        data[44..48].copy_from_slice(&[53, 1, 3, 255]);
        assert!(DhcpServer::validate_request(&data).is_err());
        data[44..48].copy_from_slice(&[200, 100, 0, 255]);
        assert!(DhcpServer::validate_request(&data).is_err());
        assert!(DhcpServer::find_dhcp_option(&data, 50).is_none());
    }

    #[tokio::test]
    async fn exhausted_and_empty_pools_do_not_evict_vpn_or_underflow() {
        let server = test_server(3600);
        let reserved = Ipv4Addr::new(10, 9, 0, 100);
        assert_eq!(
            server
                .shared_pool
                .lock()
                .await
                .allocate_fixed("vpn-session", reserved),
            Some(reserved)
        );
        for suffix in 1..=10 {
            let mac = MacAddr([2, 0, 0, 0, 0, suffix]);
            assert!(server.test_allocate_ip(&mac, None, true).await.is_some());
        }
        assert!(server
            .test_allocate_ip(&MacAddr([2, 0, 0, 0, 0, 11]), None, true)
            .await
            .is_none());
        assert_eq!(
            server
                .shared_pool
                .lock()
                .await
                .get_ip_by_username("vpn-session"),
            Some(reserved)
        );
        assert_eq!(
            server.shared_pool.lock().await.reap_expired_dhcp(
                Instant::now() + Duration::from_secs(DhcpServer::OFFER_RESERVATION_SECS)
            ),
            10,
        );
        assert!(server
            .test_allocate_ip(&MacAddr([2, 0, 0, 0, 0, 11]), None, true)
            .await
            .is_some());
        let mut empty = test_server(3600);
        empty.pool_range = RangeInclusive::new(1, 0);
        assert!(empty
            .test_allocate_ip(&MacAddr([2, 0, 0, 0, 0, 12]), None, true)
            .await
            .is_none());
    }
}
