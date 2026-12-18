use super::*;
use crate::config::peer_cipher::PeerCipher;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct DhcpConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_dhcp_listen")]
    pub listen: String,
    #[serde(default)]
    pub pool_start: Option<String>,
    #[serde(default)]
    pub pool_end: Option<String>,
    #[serde(default = "default_dhcp_lease")]
    pub lease_time_secs: u32,
    #[serde(default = "default_dhcp_domain")]
    pub domain_name: String,
}

/// EMPTY on purpose — `run_profile` substitutes the profile's tun address.
///
/// This used to be `0.0.0.0:67`, i.e. an unauthenticated DHCP server on every interface the
/// moment `dhcp.enabled = true` was set, which is the only key an operator touches. The
/// resolver has always refused an unspecified `dns.listen` outright; DHCP only logged a
/// warning and served anyway. Defaulting to the tun address makes the safe case the silent
/// one, and `validate_profiles` now rejects an explicit `0.0.0.0` the same way it does for
/// DNS. (Audit 2026-08-04.)
fn default_dhcp_listen() -> String {
    String::new()
}
fn default_dhcp_lease() -> u32 {
    86400
}
fn default_dhcp_domain() -> String {
    "vpn".into()
}

pub const ROAMING_MIN_GRACE_SECS: u64 = 1;
pub const ROAMING_MAX_GRACE_SECS: u64 = 3_600;
pub const ROAMING_MIN_ORPHANED: usize = 1;
pub const ROAMING_MAX_ORPHANED: usize = 65_536;
pub const ROAMING_MIN_ORPHAN_BYTES: usize = 4 * 1024 * 1024;
pub const ROAMING_MAX_ORPHAN_BYTES: usize = 1024 * 1024 * 1024;

fn default_roaming_grace_secs() -> u64 {
    30
}
fn default_roaming_max_orphaned() -> usize {
    256
}
fn default_roaming_max_orphan_bytes() -> usize {
    64 * 1024 * 1024
}

/// Profile-scoped server policy for authenticated session roaming.
///
/// A missing key remains false for upgrade compatibility: installing a new binary must not
/// silently opt an existing sparse config into a new wire capability. New profiles and every
/// shipped server template explicitly set it to true through [`ProfileConfig::new_profile`].
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RoamingConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_roaming_grace_secs")]
    pub grace_secs: u64,
    #[serde(default = "default_roaming_max_orphaned")]
    pub max_orphaned: usize,
    #[serde(default = "default_roaming_max_orphan_bytes")]
    pub max_orphan_bytes: usize,
}

impl Default for RoamingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            grace_secs: default_roaming_grace_secs(),
            max_orphaned: default_roaming_max_orphaned(),
            max_orphan_bytes: default_roaming_max_orphan_bytes(),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ServerConfig {
    #[serde(default, skip_serializing_if = "FirewallMode::is_managed")]
    pub firewall: FirewallMode,
    #[serde(default)]
    pub isolate_profiles: bool,
    #[serde(default)]
    pub inter_profile_allow: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<ProfileConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub web: WebConfig,
}

pub(crate) type ProfilePeer<'a> = (&'a str, &'a str);

/// A bidirectional exception is scoped to the named accounts AND profiles.
pub(crate) fn parse_inter_profile_pair(value: &str) -> anyhow::Result<[ProfilePeer<'_>; 2]> {
    fn endpoint(value: &str) -> anyhow::Result<ProfilePeer<'_>> {
        let Some((profile, user)) = value.trim().split_once('/') else {
            anyhow::bail!("expected profile/user");
        };
        anyhow::ensure!(
            crate::util::is_valid_profile_name(profile) && crate::util::is_valid_ident(user),
            "invalid profile or user in inter-profile exception"
        );
        Ok((profile, user))
    }
    let (a, b) = value
        .split_once("<->")
        .ok_or_else(|| anyhow::anyhow!("expected profile/user <-> profile/user"))?;
    anyhow::ensure!(!b.contains("<->"), "expected a single <-> separator");
    let pair = [endpoint(a)?, endpoint(b)?];
    anyhow::ensure!(
        pair[0].0 != pair[1].0,
        "exception must connect two different profiles"
    );
    Ok(pair)
}

impl ServerConfig {
    /// Do not silently transfer named inter-profile grants when an account is replaced.
    /// Include stored exceptions even while isolation is switched off.
    pub fn ensure_inter_profile_account_unreferenced(&self, username: &str) -> anyhow::Result<()> {
        let pairs = self
            .inter_profile_allow
            .iter()
            .filter(|value| {
                parse_inter_profile_pair(value)
                    .is_ok_and(|pair| pair.iter().any(|(_, user)| *user == username))
            })
            .map(String::as_str)
            .collect::<Vec<_>>();
        anyhow::ensure!(
            pairs.is_empty(),
            "Account {username:?} is referenced by inter-profile exceptions: {}. Remove or change these exceptions in Configuration, then retry.",
            pairs.join("; ")
        );
        Ok(())
    }

    /// Old profile names may designate only one profile. In particular they
    /// cannot be reused as another enabled *or disabled* profile name.
    pub(crate) fn validate_profile_aliases(&self) -> anyhow::Result<()> {
        let mut names: std::collections::HashSet<&str> =
            self.profiles.iter().map(|p| p.name.as_str()).collect();
        for profile in &self.profiles {
            anyhow::ensure!(
                profile.previous_names.len() <= 32,
                "profile {:?}: at most 32 acl.previous_name entries are supported",
                profile.name
            );
            for name in &profile.previous_names {
                anyhow::ensure!(
                    crate::util::is_valid_profile_name(name) && names.insert(name),
                    "profile {:?}: invalid or already assigned ACL alias {name:?}",
                    profile.name
                );
            }
        }
        Ok(())
    }

    pub(crate) fn validate_inter_profile_policy(&self) -> anyhow::Result<()> {
        use std::collections::HashSet;
        anyhow::ensure!(
            self.inter_profile_allow.len() <= 256,
            "at most 256 inter_profile_allow entries are supported"
        );
        let profiles: HashSet<_> = self.profiles.iter().map(|p| p.name.as_str()).collect();
        let mut unique = HashSet::new();
        for (index, value) in self.inter_profile_allow.iter().enumerate() {
            let mut pair = parse_inter_profile_pair(value).map_err(|why| {
                anyhow::anyhow!("[server] inter_profile_allow #{}: {why}", index + 1)
            })?;
            for (profile, _) in pair {
                anyhow::ensure!(
                    profiles.contains(profile),
                    "[server] inter_profile_allow #{}: unknown profile {profile:?}",
                    index + 1
                );
            }
            pair.sort_unstable();
            anyhow::ensure!(
                unique.insert(pair),
                "[server] inter_profile_allow #{} duplicates an existing pair",
                index + 1
            );
        }
        Ok(())
    }
}

/// Global ownership of the Linux server firewall and forwarding sysctls.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    #[default]
    Managed,
    External,
}

impl FirewallMode {
    pub fn is_managed(&self) -> bool {
        *self == Self::Managed
    }
}

impl std::fmt::Display for FirewallMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Managed => "managed",
            Self::External => "external",
        })
    }
}

impl std::str::FromStr for FirewallMode {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "managed" => Ok(Self::Managed),
            "external" => Ok(Self::External),
            _ => Err("expected managed or external"),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ProfileConfig {
    #[serde(default = "default_profile_name")]
    pub name: String,
    /// Path to this profile's server identity (static X25519) private key.
    /// Defaults to `/etc/qeli/identity/<name>.key` — each profile/interface has
    /// its own identity, so clients pin a key that is specific to the interface
    /// they connect to.
    #[serde(default)]
    pub identity_key: Option<String>,
    /// Reservation of prior names for existing user ACLs and owned TUN reuse.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_names: Vec<String>,
    /// Whether this profile is active. `true` (default) = bound and served;
    /// `false` = kept in the config but skipped at startup (turn a profile off
    /// without deleting it). Omitting the key keeps the profile enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub bind: BindConfig,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub pool: PoolConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub dhcp: DhcpConfig,
    #[serde(default)]
    pub obfuscation: ServerObfuscationConfig,
    #[serde(default)]
    pub performance: ServerPerformanceConfig,
    #[serde(default)]
    pub roaming: RoamingConfig,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            bind: BindConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            routing: RoutingConfig::default(),
            dns: DnsConfig::default(),
            dhcp: DhcpConfig::default(),
            obfuscation: ServerObfuscationConfig::default(),
            performance: ServerPerformanceConfig::default(),
            roaming: RoamingConfig::default(),
            identity_key: None,
            previous_names: Vec::new(),
            enabled: true,
        }
    }
}

impl ProfileConfig {
    /// A profile with every per-field serde default applied — the canonical sparse-config
    /// parser baseline. The nested objects are spelled out so serde runs
    /// the `default_*` functions rather than the derived `Default` (which would
    /// give "" / 0 / false for sub-tables). Keep the skeleton in sync with the
    /// struct's sub-tables. Use [`Self::new_profile`] for an operator-created profile.
    pub fn baseline() -> Self {
        const SKELETON: &str = r#"{
            "bind":{},"tun":{},"pool":{"ipv6":{}},
            "routing":{"nat":{},"ipv6":{}},
            "dns":{},"dhcp":{},
            "obfuscation":{"padding":{},"fragmentation":{},"heartbeat":{},
                "tls":{"reality_proxy":{}},
                "traffic_normalization":{},"traffic_shaping":{},"anti_fingerprinting":{},"quic":{},
                "multipath":{},"awg":{}},
            "performance":{"tcp":{},"tun":{},"connection":{}},
            "roaming":{}
        }"#;
        serde_json::from_str(SKELETON).expect("baseline profile skeleton is valid")
    }

    /// Defaults for a newly installed or operator-created profile. This is intentionally
    /// separate from [`Self::baseline`] for roaming compatibility. Both paths default
    /// to negotiated PACKET_MUX_V1 with opportunistic batching; explicit legacy
    /// Recordizer settings are retained by the parser.
    pub fn new_profile() -> Self {
        let mut profile = Self::baseline();
        profile.roaming.enabled = true;
        profile.obfuscation.recordizer.policy = "prefer".into();
        profile
    }
}

#[cfg(test)]
mod profile_default_tests {
    use super::ProfileConfig;

    #[test]
    fn new_and_sparse_profiles_prefer_opportunistic_recordizer() {
        let baseline = ProfileConfig::baseline();
        assert!(!baseline.roaming.enabled);
        assert_eq!(baseline.obfuscation.recordizer.policy, "prefer");
        assert_eq!(baseline.obfuscation.recordizer.batch.mode, "opportunistic");

        let created = ProfileConfig::new_profile();
        assert!(created.roaming.enabled);
        assert_eq!(created.obfuscation.recordizer.policy, "prefer");
        assert_eq!(created.obfuscation.recordizer.batch.mode, "opportunistic");
    }
}

fn default_profile_name() -> String {
    "default".into()
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct BindConfig {
    #[serde(default = "default_bind_addr")]
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_transport")]
    pub transport: String,
    /// Extra listeners beyond the primary `address:port` above, sharing this profile's ONE
    /// TUN / pool / identity / users (#12). Each entry is a bare `addr:port` on the SAME
    /// `transport` as the profile — so one profile can be reached on several ports/addresses
    /// (e.g. 443 + 8443) without cloning it. A profile is ONE transport; use a separate
    /// profile for the other. INI key `listen` (repeatable).
    #[serde(default)]
    pub listen: Vec<String>,
}

/// Address families carried inside a profile's tunnel.
///
/// This is deliberately distinct from `bind.address`: an IPv6 outer carrier may carry an
/// IPv4-only tunnel, and an IPv4 carrier may carry a dual-stack or IPv6-only tunnel.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IpMode {
    #[default]
    Ipv4,
    Dual,
    Ipv6,
}

impl std::fmt::Display for IpMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ipv4 => "ipv4",
            Self::Dual => "dual",
            Self::Ipv6 => "ipv6",
        })
    }
}

impl std::str::FromStr for IpMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ipv4" => Ok(Self::Ipv4),
            "dual" => Ok(Self::Dual),
            "ipv6" => Ok(Self::Ipv6),
            _ => Err(format!("expected one of ipv4, dual, ipv6; got '{value}'")),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct TunConfig {
    /// Inner address-family mode. Missing in old configs means IPv4 exactly as before.
    #[serde(default)]
    pub ip_mode: IpMode,
    #[serde(default = "default_tun_name")]
    pub name: String,
    #[serde(default = "default_tun_addr")]
    pub address: String,
    /// Server-side IPv6 tunnel address. Required by `dual` and `ipv6`, absent in `ipv4`.
    #[serde(default)]
    pub ipv6_address: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: i32,
    #[serde(default = "default_tx_queue")]
    pub tx_queue_len: u32,
    #[serde(default = "default_device_type")]
    pub device_type: String,
    /// Number of TUN queues (Linux `IFF_MULTI_QUEUE`) for the data-plane pump.
    /// `0` = auto (= CPU count). `>1` lets the kernel RSS-spread packets so the
    /// server reads/writes the interface and forwards plaintext on multiple cores.
    /// The selected stream writer encrypts it. `1` = single TUN queue.
    #[serde(default = "default_tun_queues")]
    pub queues: usize,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq)]
pub struct AuthConfig {
    #[serde(default = "default_users_file")]
    pub users_file: String,
    /// Require the client to prove it already knows this server's static public
    /// key (i.e. has it pinned in `auth.server_public_key`). When true, clients
    /// that did not pin the key are rejected — closing the "unpinned client is
    /// still admitted" gap. Default false (TOFU allowed).
    #[serde(default = "default_false")]
    pub require_client_key_proof: bool,
    /// Bind the data-plane keys to the server's static identity (H-1): the session
    /// KDF additionally folds in the static-ephemeral DH, so a failed ephemeral RNG
    /// alone no longer exposes the tunnel (Noise-IK property). WIRE-BREAKING — only
    /// clients that also pin the key AND set `bind_static_to_session` can connect.
    /// **Default true (secure-by-default since 0.7.1)**: a server with the default
    /// only admits H-1 clients (which must pin the key). To interoperate with a
    /// legacy 0.7.0 / TOFU fleet, set this to `false` until all clients are upgraded.
    #[serde(default = "default_true")]
    pub bind_static_to_session: bool,
    // tables/table-arrays after scalars (TOML serialization ordering):
    #[serde(default)]
    pub brute_force: BruteForceConfig,
    /// Users defined inline in the server config (with Argon2 password hashes).
    /// Runtime merges them with `users_file`; the external file wins duplicate names.
    #[serde(default)]
    pub users: Vec<crate::config::users::UserEntry>,
    /// Optional group templates for inline users.
    #[serde(default)]
    pub groups: std::collections::HashMap<String, crate::config::users::GroupTemplate>,
}

/// Brute-force lockout policy. Applied independently to two surfaces, each with its
/// own instance (so panel-login limits and VPN-auth limits are set apart):
/// `[auth] brute_force` governs VPN user authentication (the data-plane worker) and
/// `[web] brute_force` governs web-panel admin login (the supervisor). `enabled =
/// false` turns the policy off entirely for that surface (no lockout, no tarpit, no
/// tracking) — useful behind an external limiter or on a trusted network.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct BruteForceConfig {
    /// Master switch for this surface. `false` = no rate-limiting at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Max failed auth attempts before lockout
    #[serde(default = "default_bf_max_attempts")]
    pub max_attempts: u32,
    /// Time window in seconds to count failures
    #[serde(default = "default_bf_window")]
    pub window_secs: u64,
    /// Lockout duration in seconds after max_attempts exceeded
    #[serde(default = "default_bf_lockout")]
    pub lockout_secs: u64,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: default_bf_max_attempts(),
            window_secs: default_bf_window(),
            lockout_secs: default_bf_lockout(),
        }
    }
}

/// The usable tunnel MTU range, shared by every component that checks one.
///
/// There used to be three different answers. The INI parser enforced nothing, the server
/// accepted the kernel's full `68..=65535`, and the client — both its own config
/// (`config/client.rs`) and the value pushed to it in AuthOK (`client/mod.rs`) — accepted
/// only `576..=9000`, silently discarding anything else and falling back to
/// `MTU_AUTO_FALLBACK`. So `tun.mtu = 300` passed `check-config`, passed startup, brought
/// the server's TUN up at 300, and left every client on 1400: a one-way MTU mismatch that
/// dropped anything larger than 300 bytes, with nothing in the logs on either side.
/// 576 is the IPv4 minimum reassembly buffer (RFC 791).
///
/// The ceiling is DERIVED from the record format, not chosen. It used to be a flat 9000 —
/// "conventional jumbo", an Ethernet convention with nothing to do with qeli — which turned
/// away perfectly workable configurations: a 10G NIC doing 16348-byte jumbo frames has room
/// for a far larger tunnel MTU, and the codec can carry it. What actually bounds a packet is
/// [`MAX_RECORD_SIZE`]: a record holds nonce + counter + payload + padding-length + tag, and
/// anything past that the PEER REJECTS. So the largest inner packet is that budget minus the
/// per-record overhead, and going higher is a wire error rather than a matter of taste.
///
/// Note the units: this is the TUNNEL (inner) MTU. A legacy UDP peer still adds IP + UDP +
/// record + obfs/QUIC framing to one datagram, so on a 16348-byte link its largest no-fragment
/// inner MTU is nearer 16270. Negotiated DATA_FRAG instead splits the encrypted record to an
/// independently measured outer budget; the codec ceiling above still applies before splitting.
/// (Audit 2026-07-27, C4; ceiling derived 2026-07-31.)
pub const MTU_MIN: u32 = 576;
pub const MTU_MAX: u32 = crate::protocol::packet::MAX_TUNNEL_MTU as u32;

/// Canonical IPv4 subnet derived from `pool.cidr`.
///
/// The pool prefix is the single source of truth for the server TUN, client network
/// plans and DHCP. Keeping this parser in the always-built config module prevents those
/// paths from independently interpreting the same CIDR or silently assuming `/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSubnet {
    pub network: std::net::Ipv4Addr,
    pub prefix: u8,
    pub netmask: std::net::Ipv4Addr,
    pub broadcast: std::net::Ipv4Addr,
}

/// Canonical IPv6 allocation prefix derived from `pool.ipv6.cidr`.
///
/// Unlike IPv4 there is no broadcast address. The all-zero host value is nevertheless kept
/// out of allocation because it is the subnet-router anycast address for ordinary prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6PoolSubnet {
    pub network: std::net::Ipv6Addr,
    pub prefix: u8,
}

impl Ipv6PoolSubnet {
    pub fn contains(self, address: std::net::Ipv6Addr) -> bool {
        let mask = ipv6_prefix_mask(self.prefix);
        (u128::from(address) & mask) == u128::from(self.network)
    }

    pub fn contains_assignable(self, address: std::net::Ipv6Addr) -> bool {
        self.contains(address) && address != self.network
    }
}

fn ipv6_prefix_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Reject IPv6 address classes that cannot represent a tunnel host or next hop.
pub fn validate_tunnel_ipv6_address(
    field: &str,
    address: std::net::Ipv6Addr,
) -> Result<(), String> {
    let first = address.segments()[0];
    let link_local = first & 0xffc0 == 0xfe80;
    if address.is_unspecified() {
        return Err(format!(
            "{field} must not be the unspecified IPv6 address ::"
        ));
    }
    if address.is_loopback() {
        return Err(format!("{field} must not be the IPv6 loopback address ::1"));
    }
    if address.is_multicast() {
        return Err(format!("{field} must not be an IPv6 multicast address"));
    }
    if link_local {
        return Err(format!(
            "{field} must not be link-local — tunnel addresses need profile-wide scope"
        ));
    }
    if address.to_ipv4_mapped().is_some() {
        return Err(format!(
            "{field} must not be an IPv4-mapped IPv6 address; configure the real family"
        ));
    }
    Ok(())
}

pub fn ipv6_pool_subnet(cidr: &str) -> Result<Ipv6PoolSubnet, String> {
    use std::net::Ipv6Addr;

    let Some((address, prefix)) = cidr.trim().split_once('/') else {
        return Err(format!(
            "invalid pool.ipv6.cidr '{cidr}': expected IPv6 CIDR (e.g. fd71:e1:1234:1::/64)"
        ));
    };
    if prefix.contains('/') {
        return Err(format!(
            "invalid pool.ipv6.cidr '{cidr}': expected exactly one '/' separator"
        ));
    }
    let address = address
        .trim()
        .parse::<Ipv6Addr>()
        .map_err(|e| format!("invalid pool.ipv6.cidr '{cidr}': invalid IPv6 address: {e}"))?;
    let prefix = prefix
        .trim()
        .parse::<u8>()
        .map_err(|e| format!("invalid pool.ipv6.cidr '{cidr}': invalid prefix: {e}"))?;
    // /127 and /128 do not have enough distinct addresses for subnet-router anycast,
    // the server address and at least one client address. /0 is not a meaningful private
    // allocation pool and would also normalize to the unspecified address.
    if !(1..=126).contains(&prefix) {
        return Err(format!(
            "invalid pool.ipv6.cidr '{cidr}': prefix must be between 1 and 126"
        ));
    }
    let network = Ipv6Addr::from(u128::from(address) & ipv6_prefix_mask(prefix));
    validate_tunnel_ipv6_address("pool.ipv6.cidr network", network)?;
    Ok(Ipv6PoolSubnet { network, prefix })
}

/// Validate all IPv6 addressing fields of one profile without allocating or enumerating its
/// prefix. This is shared by check-config, panel saves and the worker startup gate.
pub fn validate_ipv6_profile(profile: &ProfileConfig) -> Result<Option<Ipv6PoolSubnet>, String> {
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv6Addr;

    let carries_ipv6 = profile.tun.ip_mode != IpMode::Ipv4;
    if !carries_ipv6
        && (profile.routing.ipv6.mode != Ipv6RoutingMode::Off
            || profile.routing.ipv6.ndp_proxy != Ipv6NdpProxyMode::Off)
    {
        return Err(format!(
            "IPv6 routing/NDP proxy requires tun.ip_mode = dual or ipv6 (routing.ipv6.mode = {}, routing.ipv6.ndp_proxy = {})",
            profile.routing.ipv6.mode, profile.routing.ipv6.ndp_proxy
        ));
    }
    if profile.routing.ipv6.ndp_proxy != Ipv6NdpProxyMode::Off
        && !matches!(
            profile.routing.ipv6.mode,
            Ipv6RoutingMode::Route | Ipv6RoutingMode::Manual
        )
    {
        return Err(format!(
            "routing.ipv6.ndp_proxy = {} requires routing.ipv6.mode = route or manual; NDP proxy publishes source-preserving IPv6 addresses and must not be combined with off or NAT66",
            profile.routing.ipv6.ndp_proxy
        ));
    }

    if profile.routing.ipv6.ndp_proxy != Ipv6NdpProxyMode::Off {
        let policy = &profile.routing.ipv6;
        let source = policy.ndp_proxy_source.trim();
        if !source.is_empty() && source != "auto" {
            let address = source.parse::<Ipv6Addr>().map_err(|_| {
                "routing.ipv6.ndp_proxy_source must be auto or a bare IPv6 address".to_string()
            })?;
            if address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || address.to_ipv4_mapped().is_some()
            {
                return Err("routing.ipv6.ndp_proxy_source must be a usable unicast IPv6 address assigned to the uplink".into());
            }
        }
        if policy.ndp_proxy_announce_interval_secs != 0
            && !(10..=86_400).contains(&policy.ndp_proxy_announce_interval_secs)
        {
            return Err(
                "routing.ipv6.ndp_proxy_announce_interval_secs must be 0 (disabled) or 10..86400"
                    .into(),
            );
        }
    }

    // IPv4-only profiles deliberately retain dormant IPv6 addressing values so a panel
    // mode switch is lossless. Active IPv6 routing/NDP was rejected above; the hidden
    // address/pool subtree must not block an unrelated save or IPv4-only startup.
    if !carries_ipv6 {
        return Ok(None);
    }

    let address_text = profile
        .tun
        .ipv6_address
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            "tun.ipv6_address is required when IPv6 addressing is configured".to_string()
        })?;
    let address = address_text
        .parse::<Ipv6Addr>()
        .map_err(|error| format!("invalid tun.ipv6_address '{address_text}': {error}"))?;
    validate_tunnel_ipv6_address("tun.ipv6_address", address)?;

    if profile.pool.ipv6.cidr.trim().is_empty() {
        return Err("pool.ipv6.cidr is required when IPv6 addressing is configured".to_string());
    }
    let subnet = ipv6_pool_subnet(&profile.pool.ipv6.cidr)?;
    if !subnet.contains_assignable(address) {
        return Err(format!(
            "tun.ipv6_address {address} is not an assignable host inside pool.ipv6.cidr {} \
             (network {} is reserved as subnet-router anycast)",
            profile.pool.ipv6.cidr, subnet.network
        ));
    }

    let mut excluded = HashSet::new();
    for raw in &profile.pool.ipv6.exclude {
        let value = raw.trim();
        let ip = value.parse::<Ipv6Addr>().map_err(|error| {
            format!("pool.ipv6.exclude entry '{value}' is not a bare IPv6 address: {error}")
        })?;
        validate_tunnel_ipv6_address("pool.ipv6.exclude", ip)?;
        if !subnet.contains_assignable(ip) {
            return Err(format!(
                "pool.ipv6.exclude address {ip} is outside pool.ipv6.cidr {}",
                profile.pool.ipv6.cidr
            ));
        }
        if ip == address {
            return Err(format!(
                "pool.ipv6.exclude contains tun.ipv6_address {address}"
            ));
        }
        if !excluded.insert(ip) {
            return Err(format!("pool.ipv6.exclude contains duplicate address {ip}"));
        }
    }

    let mut reservations: HashMap<Ipv6Addr, &str> = HashMap::new();
    for (username, raw) in &profile.pool.ipv6.static_reservations {
        if username.trim().is_empty() {
            return Err("pool.ipv6.reservation has an empty username".to_string());
        }
        let value = raw.trim();
        let ip = value.parse::<Ipv6Addr>().map_err(|error| {
            format!(
                "pool.ipv6.reservation.{username} = '{value}' is not a bare IPv6 address: {error}"
            )
        })?;
        validate_tunnel_ipv6_address(&format!("pool.ipv6.reservation.{username}"), ip)?;
        if !subnet.contains_assignable(ip) {
            return Err(format!(
                "pool.ipv6.reservation.{username} = {ip} is outside pool.ipv6.cidr {}",
                profile.pool.ipv6.cidr
            ));
        }
        if ip == address || excluded.contains(&ip) {
            return Err(format!(
                "pool.ipv6.reservation.{username} = {ip} collides with the server address or pool.ipv6.exclude"
            ));
        }
        if let Some(other) = reservations.insert(ip, username) {
            return Err(format!(
                "pool.ipv6 reservations for '{other}' and '{username}' both use {ip}"
            ));
        }
    }

    if carries_ipv6 && profile.tun.mtu < 1280 {
        return Err(format!(
            "tun.mtu {} is below the IPv6 minimum 1280 for tun.ip_mode = {}",
            profile.tun.mtu, profile.tun.ip_mode
        ));
    }
    if profile.tun.ip_mode == IpMode::Ipv6 && profile.dhcp.enabled {
        return Err(
            "dhcp.enabled is DHCPv4 and cannot be enabled in an IPv6-only profile".to_string(),
        );
    }

    Ok(Some(subnet))
}

impl PoolSubnet {
    pub fn contains_usable_host(self, address: std::net::Ipv4Addr) -> bool {
        let value = u32::from(address);
        value > u32::from(self.network) && value < u32::from(self.broadcast)
    }
}

pub fn pool_subnet(cidr: &str) -> Result<PoolSubnet, String> {
    use std::net::Ipv4Addr;

    let Some((address, prefix)) = cidr.trim().split_once('/') else {
        return Err(format!(
            "invalid pool.cidr '{cidr}': expected IPv4 CIDR (e.g. 10.9.0.0/24)"
        ));
    };
    if prefix.contains('/') {
        return Err(format!(
            "invalid pool.cidr '{cidr}': expected exactly one '/' separator"
        ));
    }
    let address = address
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|e| format!("invalid pool.cidr '{cidr}': invalid IPv4 address: {e}"))?;
    let prefix = prefix
        .trim()
        .parse::<u8>()
        .map_err(|e| format!("invalid pool.cidr '{cidr}': invalid prefix: {e}"))?;
    if prefix > 32 {
        return Err(format!(
            "invalid pool.cidr '{cidr}': prefix must be between 0 and 32"
        ));
    }

    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(address) & mask;
    Ok(PoolSubnet {
        network: Ipv4Addr::from(network),
        prefix,
        netmask: Ipv4Addr::from(mask),
        broadcast: Ipv4Addr::from(network | !mask),
    })
}

/// Resolve the DHCP pool bounds for a profile, defaulting them from `pool.cidr`
/// and refusing a pool that lies outside it.
///
/// `DhcpConfig.pool_start`/`pool_end` have no serde defaults, and both places that needed
/// a fallback hard-coded `10.0.0.2`/`10.0.0.254` — an address range that has nothing to do
/// with the shipped tunnel default of `10.9.0.1/24`. Turning `dhcp.enabled` on without
/// naming a pool therefore passed validation and handed clients 10.0.0.x addresses on a
/// 10.9.0.0/24 interface, where they simply did not route. Nothing checked containment
/// either, so an explicitly-configured pool on the wrong subnet was equally silent.
/// Deriving the default from `pool.cidr` and rejecting anything outside that subnet fixes
/// both. `pool.cidr` also configures the TUN prefix and client network plan, so there is
/// no second netmask that can drift from it. (Audit 2026-07-27, C9.)
pub fn dhcp_pool_bounds(
    dhcp: &DhcpConfig,
    pool_cidr: &str,
    tun_address: std::net::Ipv4Addr,
) -> Result<(std::net::Ipv4Addr, std::net::Ipv4Addr), String> {
    use std::net::Ipv4Addr;
    let subnet = pool_subnet(pool_cidr)?;
    let network = u32::from(subnet.network);
    let broadcast = u32::from(subnet.broadcast);
    if broadcast.saturating_sub(network) < 3 {
        return Err(format!(
            "pool.cidr {pool_cidr} is too small to host a DHCP pool"
        ));
    }
    // Every host between network and broadcast is usable except the actual server-side
    // TUN address. Do not assume that address is network+1: the config contract permits
    // any usable host in pool.cidr.
    let lo = network + 1;
    let hi = broadcast - 1;
    let tun = u32::from(tun_address);
    if tun < lo || tun > hi {
        return Err(format!(
            "tun.address {tun_address} is outside pool.cidr {pool_cidr}'s usable host range"
        ));
    }

    let parse = |field: &str, val: &Option<String>| -> Result<Option<Ipv4Addr>, String> {
        match val.as_deref().filter(|v| !v.trim().is_empty()) {
            Some(v) => v.trim().parse::<Ipv4Addr>().map(Some).map_err(|e| {
                format!("invalid dhcp.{field} '{v}': {e} — expected a plain IPv4 address")
            }),
            None => Ok(None),
        }
    };
    let configured_start = parse("pool_start", &dhcp.pool_start)?;
    let configured_end = parse("pool_end", &dhcp.pool_end)?;

    // An address range cannot contain a hole. For an entirely automatic pool, select the
    // larger contiguous side of tun.address (prefer the upper side on a tie). For a one-sided
    // explicit range, derive the missing boundary on the same side of the server address.
    let (default_start, default_end) = match (configured_start, configured_end) {
        (None, None) => {
            let below = tun.saturating_sub(lo);
            let above = hi.saturating_sub(tun);
            if above >= below && tun < hi {
                (tun + 1, hi)
            } else {
                (lo, tun - 1)
            }
        }
        (Some(start), None) if u32::from(start) < tun => (lo, tun - 1),
        (Some(_), None) => (lo, hi),
        (None, Some(end)) if u32::from(end) > tun => (tun + 1, hi),
        (None, Some(_)) | (Some(_), Some(_)) => (lo, hi),
    };
    let start = configured_start.unwrap_or(Ipv4Addr::from(default_start));
    let end = configured_end.unwrap_or(Ipv4Addr::from(default_end));

    if u32::from(end) < u32::from(start) {
        return Err(format!(
            "dhcp.pool_end ({end}) must not be below dhcp.pool_start ({start})"
        ));
    }
    for (field, ip) in [("pool_start", start), ("pool_end", end)] {
        let v = u32::from(ip);
        if v < lo || v > hi {
            return Err(format!(
                "dhcp.{field} ({ip}) is outside the tunnel subnet's usable range \
                 {}–{} (pool.cidr {pool_cidr}) — clients would \
                 receive addresses that cannot route on this interface",
                Ipv4Addr::from(lo),
                Ipv4Addr::from(hi)
            ));
        }
    }
    if (u32::from(start)..=u32::from(end)).contains(&tun) {
        return Err(format!(
            "DHCP range {start}–{end} contains tun.address {tun_address}; choose one contiguous side of the server address"
        ));
    }
    Ok((start, end))
}

/// `true` when `mtu` is inside [`MTU_MIN`]..=[`MTU_MAX`].
///
/// Takes `i64` because the same value is typed differently at each site it is checked —
/// `u32` in the server config, `i32` in the client config, `i64` when parsed out of
/// AuthOK — and having every caller open-code its own comparison is precisely how the
/// three ranges drifted apart in the first place. Callers pass `x as i64`.
pub fn mtu_in_range(mtu: i64) -> bool {
    (MTU_MIN as i64..=MTU_MAX as i64).contains(&mtu)
}

#[cfg(test)]
mod ipv6_config_tests {
    use super::*;

    fn dual_profile() -> ProfileConfig {
        let mut profile = ProfileConfig::baseline();
        profile.tun.ip_mode = IpMode::Dual;
        profile.tun.ipv6_address = Some("fd71:e1:1234:1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1:1234:1::/64".into();
        profile
    }

    #[test]
    fn legacy_profile_defaults_to_ipv4_without_ipv6_fields() {
        let profile = ProfileConfig::baseline();
        assert_eq!(profile.tun.ip_mode, IpMode::Ipv4);
        assert!(profile.tun.ipv6_address.is_none());
        assert!(profile.pool.ipv6.cidr.is_empty());
        assert_eq!(validate_ipv6_profile(&profile).unwrap(), None);
    }

    #[test]
    fn ipv6_pool_is_normalized_without_enumerating_it() {
        let subnet = ipv6_pool_subnet("fd71:e1:1234:1::abcd/64").unwrap();
        assert_eq!(
            subnet.network,
            "fd71:e1:1234:1::".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(subnet.prefix, 64);
        assert!(subnet.contains("fd71:e1:1234:1::ffff".parse().unwrap()));
        assert!(!subnet.contains("fd71:e1:1234:2::1".parse().unwrap()));
    }

    #[test]
    fn dual_profile_validates_addresses_reservations_and_mtu() {
        let mut profile = dual_profile();
        profile.pool.ipv6.exclude.push("fd71:e1:1234:1::10".into());
        profile
            .pool
            .ipv6
            .static_reservations
            .insert("alice".into(), "fd71:e1:1234:1::50".into());
        let subnet = validate_ipv6_profile(&profile).unwrap().unwrap();
        assert_eq!(subnet.prefix, 64);

        profile.tun.mtu = 1279;
        assert!(validate_ipv6_profile(&profile)
            .unwrap_err()
            .contains("minimum 1280"));
    }

    #[test]
    fn ipv6_profile_rejects_ambiguous_or_conflicting_values() {
        let mut profile = dual_profile();
        profile.pool.ipv6.exclude.push("fd71:e1:1234:1::1".into());
        assert!(validate_ipv6_profile(&profile)
            .unwrap_err()
            .contains("tun.ipv6_address"));

        profile.pool.ipv6.exclude.clear();
        profile.tun.ipv6_address = Some("fe80::1".into());
        assert!(validate_ipv6_profile(&profile)
            .unwrap_err()
            .contains("link-local"));

        profile.tun.ipv6_address = Some("fd71:e1:1234:1::1".into());
        profile.pool.ipv6.cidr = "fd71:e1:1234:1::/127".into();
        assert!(validate_ipv6_profile(&profile)
            .unwrap_err()
            .contains("between 1 and 126"));
    }

    #[test]
    fn ipv4_mode_cannot_activate_ipv6_routing() {
        let mut profile = ProfileConfig::baseline();
        profile.routing.ipv6.mode = Ipv6RoutingMode::Nat66;
        assert!(validate_ipv6_profile(&profile)
            .unwrap_err()
            .contains("requires tun.ip_mode"));
    }

    #[test]
    fn ndp_proxy_accepts_route_or_manual_but_not_off_nat66_or_ipv4() {
        for ndp in [Ipv6NdpProxyMode::Auto, Ipv6NdpProxyMode::Required] {
            let mut profile = dual_profile();
            profile.routing.ipv6.ndp_proxy = ndp;
            for mode in [Ipv6RoutingMode::Off, Ipv6RoutingMode::Nat66] {
                profile.routing.ipv6.mode = mode;
                assert!(validate_ipv6_profile(&profile)
                    .unwrap_err()
                    .contains("requires routing.ipv6.mode = route or manual"));
            }
            for mode in [Ipv6RoutingMode::Route, Ipv6RoutingMode::Manual] {
                profile.routing.ipv6.mode = mode;
                assert!(validate_ipv6_profile(&profile).is_ok());
            }
            profile.tun.ip_mode = IpMode::Ipv4;
            assert!(validate_ipv6_profile(&profile)
                .unwrap_err()
                .contains("requires tun.ip_mode"));
        }
    }

    #[test]
    fn manual_ipv6_still_validates_tunnel_address_and_mtu() {
        let mut profile = dual_profile();
        profile.routing.ipv6.mode = Ipv6RoutingMode::Manual;
        assert!(validate_ipv6_profile(&profile).is_ok());
        profile.tun.mtu = 1200;
        assert!(validate_ipv6_profile(&profile).is_err());
        profile.tun.mtu = 1400;
        profile.tun.ipv6_address = Some("not-an-address".into());
        assert!(validate_ipv6_profile(&profile).is_err());
    }
}

#[cfg(test)]
mod dhcp_pool_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn dhcp(start: Option<&str>, end: Option<&str>) -> DhcpConfig {
        DhcpConfig {
            enabled: true,
            pool_start: start.map(str::to_string),
            pool_end: end.map(str::to_string),
            ..Default::default()
        }
    }

    /// With no pool configured the default must come from the TUNNEL subnet, not from a
    /// hard-coded 10.0.0.x that has nothing to do with it. (Audit 2026-07-27, C9.)
    #[test]
    fn default_pool_is_derived_from_the_tun_subnet() {
        let (s, e) = dhcp_pool_bounds(
            &dhcp(None, None),
            "10.9.0.0/24",
            "10.9.0.1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(s, "10.9.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.9.0.254".parse::<Ipv4Addr>().unwrap());

        let (s, e) = dhcp_pool_bounds(
            &dhcp(None, None),
            "10.20.0.0/16",
            "10.20.0.1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(s, "10.20.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.20.255.254".parse::<Ipv4Addr>().unwrap());
    }

    /// A pool on a different subnet must be refused, not silently handed out.
    #[test]
    fn pool_outside_the_tun_subnet_is_rejected() {
        // The old hard-coded default, against the shipped tunnel default.
        let err = dhcp_pool_bounds(
            &dhcp(Some("10.0.0.2"), Some("10.0.0.254")),
            "10.9.0.0/24",
            "10.9.0.1".parse().unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("outside the tunnel subnet"), "got: {err}");

        // Only one end outside is enough.
        assert!(dhcp_pool_bounds(
            &dhcp(Some("10.9.0.10"), Some("10.9.1.10")),
            "10.9.0.0/24",
            "10.9.0.1".parse().unwrap()
        )
        .is_err());
    }

    #[test]
    fn valid_pool_and_ordering_still_work() {
        let (s, e) = dhcp_pool_bounds(
            &dhcp(Some("10.9.0.100"), Some("10.9.0.200")),
            "10.9.0.0/24",
            "10.9.0.1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(s, "10.9.0.100".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.9.0.200".parse::<Ipv4Addr>().unwrap());

        let err = dhcp_pool_bounds(
            &dhcp(Some("10.9.0.200"), Some("10.9.0.100")),
            "10.9.0.0/24",
            "10.9.0.1".parse().unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("must not be below"), "got: {err}");
    }

    #[test]
    fn arbitrary_tun_address_is_excluded_from_automatic_and_explicit_dhcp_ranges() {
        let (s, e) = dhcp_pool_bounds(
            &dhcp(None, None),
            "10.9.0.0/24",
            "10.9.0.2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(s, "10.9.0.3".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.9.0.254".parse::<Ipv4Addr>().unwrap());

        let err = dhcp_pool_bounds(
            &dhcp(Some("10.9.0.1"), Some("10.9.0.20")),
            "10.9.0.0/24",
            "10.9.0.2".parse().unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("contains tun.address"), "got: {err}");
    }

    #[test]
    fn one_sided_dhcp_ranges_stay_on_the_configured_side_of_tun_address() {
        let tun = "10.9.0.100".parse().unwrap();
        let (s, e) = dhcp_pool_bounds(&dhcp(Some("10.9.0.20"), None), "10.9.0.0/24", tun).unwrap();
        assert_eq!(s, "10.9.0.20".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.9.0.99".parse::<Ipv4Addr>().unwrap());

        let (s, e) = dhcp_pool_bounds(&dhcp(None, Some("10.9.0.200")), "10.9.0.0/24", tun).unwrap();
        assert_eq!(s, "10.9.0.101".parse::<Ipv4Addr>().unwrap());
        assert_eq!(e, "10.9.0.200".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn pool_subnet_normalizes_host_bits_and_derives_mask() {
        let subnet = pool_subnet("10.20.7.9/16").unwrap();
        assert_eq!(subnet.network, "10.20.0.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(subnet.prefix, 16);
        assert_eq!(subnet.netmask, "255.255.0.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(
            subnet.broadcast,
            "10.20.255.255".parse::<Ipv4Addr>().unwrap()
        );
        assert!(subnet.contains_usable_host("10.20.0.1".parse().unwrap()));
        assert!(!subnet.contains_usable_host(subnet.network));
    }

    #[test]
    fn malformed_pool_cidr_is_rejected() {
        for cidr in ["10.9.0.0", "10.9.0.0/33", "not-an-ip/24", "10.9.0.0/24/1"] {
            assert!(pool_subnet(cidr).is_err(), "accepted {cidr}");
        }
    }
}

impl BruteForceConfig {
    /// Reject a policy that cannot rate-limit anything. `label` names the section
    /// (`[auth]` / `[web]`) so the operator knows which one to fix.
    ///
    /// These bounds existed only inside the panel's `POST /api/blocked/settings`
    /// handler, so every other way of setting the same four keys — the INI file,
    /// `PUT /api/config`, `PUT /api/config/raw` — wrote them unchecked. Two values were
    /// quietly catastrophic:
    ///
    /// * `window_secs = 0` — `record_ip_failure` retains only entries newer than the
    ///   window, and `now.duration_since(t) < ZERO` is false even for the entry it just
    ///   pushed, so the deque is cleared on every attempt and its length never exceeds 1.
    ///   Lockout NEVER fires, while the panel keeps reporting the policy as enabled.
    /// * `max_attempts = 0` — `len() >= 0` holds always, so the first wrong password
    ///   locks the source out. A self-inflicted denial of service.
    ///
    /// Bounds are enforced even when `enabled = false`, so flipping the switch later
    /// cannot activate a policy that was never checked. (Audit 2026-07-27, C1.)
    pub fn validate(&self, label: &str) -> Result<(), String> {
        if !(1..=10_000).contains(&self.max_attempts) {
            return Err(format!(
                "{label} brute_force.max_attempts must be between 1 and 10000 (got {}) — \
                 0 would lock out on the first failed attempt",
                self.max_attempts
            ));
        }
        if !(1..=86_400).contains(&self.window_secs) {
            return Err(format!(
                "{label} brute_force.window_secs must be between 1 and 86400 (24h) (got {}) — \
                 0 clears the failure history on every attempt, so lockout never triggers",
                self.window_secs
            ));
        }
        if !(1..=2_592_000).contains(&self.lockout_secs) {
            return Err(format!(
                "{label} brute_force.lockout_secs must be between 1 and 2592000 (30d) (got {})",
                self.lockout_secs
            ));
        }
        Ok(())
    }
}

fn default_bf_max_attempts() -> u32 {
    5
}
fn default_bf_window() -> u64 {
    300
} // 5 minutes
fn default_bf_lockout() -> u64 {
    900
} // 15 minutes

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct PoolConfig {
    #[serde(default = "default_cidr")]
    pub cidr: String,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub static_reservations: HashMap<String, String>,
    #[serde(default)]
    pub ipv6: Ipv6PoolConfig,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Ipv6PoolConfig {
    /// IPv6 client allocation prefix. Empty is valid only while `tun.ip_mode = ipv4`.
    #[serde(default)]
    pub cidr: String,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub static_reservations: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct PushedRoute {
    pub cidr: String,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub metric: Option<u32>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct RoutingConfig {
    // scalars before tables (TOML serialization ordering)
    #[serde(default = "default_false")]
    pub client_to_client: bool,
    /// Allow mutually consenting, unrestricted TUN clients to negotiate a direct transport.
    #[serde(default)]
    pub peer_direct: bool,
    /// Permit direct IPv4 LAN routing from live client_subnet ownership.
    #[serde(default)]
    pub peer_direct_lan: bool,
    /// Cipher required for direct TCP and UDP paths in this profile.
    #[serde(default)]
    pub peer_direct_cipher: PeerCipher,
    #[serde(default = "default_true")]
    pub forward_private: bool,
    /// Command run once after this profile's TUN + NAT are up (Linux only, root).
    /// SECURITY: honoured ONLY from a trusted local config file (not group/world-
    /// writable); the panel/API never writes it — so a panel compromise can't run
    /// arbitrary code. Empty = no hook.
    #[serde(default)]
    pub post_up: String,
    /// Command run when the profile/server stops cleanly, mirroring `post_up`.
    /// A crash does NOT run it.
    #[serde(default)]
    pub post_down: String,
    #[serde(default)]
    pub nat: NatConfig,
    #[serde(default)]
    pub ipv6: Ipv6RoutingConfig,
    #[serde(default, alias = "push_routes")]
    pub advertised_routes: Vec<PushedRoute>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct NatConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_nat_iface")]
    pub interface: String,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6RoutingMode {
    #[default]
    Off,
    /// Administrator owns IPv6 firewall, forwarding and uplink routing. Qeli still owns
    /// the tunnel, authenticated client routes and any explicitly enabled NDP responder.
    Manual,
    Route,
    Nat66,
}

impl std::fmt::Display for Ipv6RoutingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Manual => "manual",
            Self::Route => "route",
            Self::Nat66 => "nat66",
        })
    }
}

impl std::str::FromStr for Ipv6RoutingMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "manual" => Ok(Self::Manual),
            "route" => Ok(Self::Route),
            "nat66" => Ok(Self::Nat66),
            _ => Err(format!(
                "expected one of off, manual, route, nat66; got '{value}'"
            )),
        }
    }
}

/// Whether the server answers upstream Neighbor Solicitations for active tunnel addresses.
///
/// This is deliberately independent from forwarding: route mode works without it when the
/// provider routes the prefix to the server's own address. NDP proxy is needed only when the
/// upstream treats the delegated prefix as on-link and therefore asks for every client via NDP.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6NdpProxyMode {
    #[default]
    Off,
    /// Try to attach to the selected uplink; log and continue if the host cannot support it.
    Auto,
    /// Refuse to start the profile unless the responder is active.
    Required,
}

impl std::fmt::Display for Ipv6NdpProxyMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Required => "required",
        })
    }
}

impl std::str::FromStr for Ipv6NdpProxyMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "auto" => Ok(Self::Auto),
            "required" => Ok(Self::Required),
            _ => Err(format!(
                "expected one of off, auto, required; got '{value}'"
            )),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Ipv6RoutingConfig {
    #[serde(default)]
    pub mode: Ipv6RoutingMode,
    /// Empty means auto-detect the IPv6 uplink when the selected mode needs one.
    #[serde(default)]
    pub interface: String,
    /// Session-aware NDP response policy for an upstream on-link delegated prefix.
    #[serde(default)]
    pub ndp_proxy: Ipv6NdpProxyMode,
    /// Empty means use the resolved `routing.ipv6.interface` / IPv6 default-route uplink.
    #[serde(default)]
    pub ndp_proxy_interface: String,
    /// Empty/auto prefers a usable link-local source. Explicit sources must be assigned to the uplink.
    #[serde(default)]
    pub ndp_proxy_source: String,
    #[serde(default)]
    pub ndp_proxy_router: bool,
    /// Expert Override for unsolicited announcements only; never for solicited/DAD replies.
    #[serde(default)]
    pub ndp_proxy_override: bool,
    /// Zero disables periodic refresh (initial announcements and NS replies remain enabled).
    #[serde(default)]
    pub ndp_proxy_announce_interval_secs: u64,
}

/// DNS proxy resource bounds. Validation rejects larger file/panel values and the runtime
/// clamps defensively so a direct programmatic caller cannot create unbounded failover or cache
/// state.
pub const DNS_MAX_UPSTREAMS: usize = 16;
pub const DNS_MAX_CACHE_ENTRIES: usize = 10_000;
pub const DNS_MAX_TIMEOUT_SECS: u64 = 300;
pub const DNS_MAX_BLOCKLIST_ENTRIES: usize = 10_000;

/// Canonical textual DNS owner name accepted by the blocklist.
///
/// The matcher implements exact-name and subdomain matching, not wildcard syntax. IDNs must be
/// supplied in their on-wire ASCII (punycode) form, which also keeps byte length and DNS label
/// limits unambiguous.
pub fn normalize_blocklist_domain(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return None;
        }
    }
    Some(name.to_ascii_lowercase())
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    /// Optional IPv6 listener pushed to IPv6-capable clients. Required for an enabled DNS
    /// proxy in an IPv6-only profile.
    #[serde(default)]
    pub listen_ipv6: Option<String>,
    #[serde(default = "default_dns_port")]
    pub port: u16,
    #[serde(default = "default_upstream")]
    pub upstream: Vec<String>,
    #[serde(default = "default_upstream_proto")]
    pub upstream_protocol: String,
    /// Maximum cached exchanges (0 disables caching). The shared per-profile store
    /// independently caps retained query and response bytes at 16 MiB.
    #[serde(default = "default_dns_cache")]
    pub cache_size: usize,
    #[serde(default = "default_dns_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub blocklist: Vec<String>,
    /// Resolver IPs pushed independently of the in-tunnel proxy. Typed plans carry
    /// the list filtered to negotiated inner families; the legacy field carries
    /// its first address. If no compatible entries remain, an enabled proxy supplies
    /// its active listeners; otherwise no resolver is pushed. Entries must be bare
    /// IPs. In `dns = tunnel` mode an explicit client `dns_servers` list takes priority
    /// over the push; client planning validates addresses against active families.
    #[serde(default)]
    pub push_servers: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ServerObfuscationConfig {
    /// Wire mode: fake-tls (default), obfs, plain or reality-tls.
    /// plain and reality-tls require TCP; fake-tls and obfs also support UDP.
    #[serde(default = "default_wire_mode")]
    pub mode: String,
    /// Pre-shared key for "obfs" mode. Must match the client.
    #[serde(default)]
    pub obfs_key: String,
    /// `obfs` anti-FET fronting: "websocket" (default) wraps the nonce exchange in
    /// a WebSocket Upgrade handshake so the connection's first bytes are printable
    /// HTTP text (changes the initial wire signature); "none"
    /// is the legacy raw nonce. Must match the client.
    #[serde(default = "default_obfs_fronting")]
    pub fronting: String,
    /// Explicit HTTP Host advertised in TCP WebSocket obfs links. None uses the
    /// connect endpoint; TLS server_name/REALITY target are never reused as Host.
    #[serde(default)]
    pub ws_host: Option<String>,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub padding: PaddingConfig,
    #[serde(default)]
    pub fragmentation: FragmentationConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub traffic_normalization: TrafficNormalizationConfig,
    /// Flow-shaping cover traffic (idle browsing-like cover; DPI-AUDIT 6.1/6.2).
    #[serde(default)]
    pub traffic_shaping: crate::config::TrafficShapingConfig,
    /// Negotiated packet/record boundary masking shared by every transport.
    #[serde(default)]
    pub recordizer: crate::config::RecordizerConfig,
    #[serde(default)]
    pub anti_fingerprinting: AntiFingerprintingConfig,
    #[serde(default)]
    pub quic: crate::config::QuicMaskingConfig,
    /// Stream bonding: aggregate several parallel connections into one tunnel
    /// session to beat the single-stream TCP-over-TCP throughput ceiling.
    #[serde(default)]
    pub multipath: MultipathConfig,
    /// AmneziaWG-style junk-record pre-handshake (obfs mode only; F2). Both ends
    /// must share the same `jc`. Off by default.
    #[serde(default)]
    pub awg: crate::config::AwgConfig,
}

/// Per-profile stream bonding (multipath). When enabled, a client may open up to
/// `max_streams` parallel connections that the server aggregates into ONE session
/// (one tun IP). The cap is pushed to the client in AUTH OK; the client opens
/// `min(its desired, max_streams)`. Mode-agnostic, but only useful for TCP modes
/// (UDP has no head-of-line blocking) — leave disabled / max_streams=1 on UDP
/// profiles. `max_clients * max_streams` bounds the server's total connections.
pub const MULTIPATH_MAX_STREAMS: u32 = 16;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct MultipathConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hard ceiling on parallel streams per session (server-enforced, pushed to
    /// the client). Also the fixed stream count when `adaptive = false`.
    #[serde(default = "default_max_streams")]
    pub max_streams: u32,
    /// When true the client auto-ramps the stream count from 1 up to
    /// `max_streams` based on measured throughput (so `max_streams` becomes a
    /// CEILING, not a fixed target). When false the client opens exactly
    /// `max_streams` streams. Pushed to the client.
    #[serde(default)]
    pub adaptive: bool,
}

impl Default for MultipathConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_streams: default_max_streams(),
            adaptive: false,
        }
    }
}

fn default_max_streams() -> u32 {
    4
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct TlsConfig {
    #[serde(default = "default_server_name")]
    pub server_name: String,
    /// REALITY proxy/target settings. The client uses the configured target as a
    /// stable explicit SNI; it never rotates unrelated public domains for a bare IP.
    #[serde(default)]
    pub reality_proxy: RealityProxyConfig,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct RealityProxyConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_reality_target")]
    pub target: String,
    #[serde(default = "default_reality_target_port")]
    pub target_port: u16,
    /// REALITY short_ids (hex, ≤8 bytes) accepted from clients. The server discriminates qeli
    /// clients by a crypto token in the ClientHello session_id (`crypto::reality`).
    ///
    /// At least one non-empty entry is REQUIRED when `enabled` — `validate_profiles` refuses to
    /// start otherwise. This note used to say an empty list meant "legacy ALPN-absence
    /// detection", which was true of an older build and is now the opposite of what happens: an
    /// active prober defeats that heuristic trivially, so the fallback was removed rather than
    /// left as a quiet downgrade. (Audit 2026-08-03, P3.)
    #[serde(default)]
    pub short_ids: Vec<String>,
    /// When true, an authenticated ("our") client is terminated with a genuine
    /// TLS 1.3 session and the qeli tunnel runs inside it — real TLS on the wire
    /// (M3). False = legacy fake-TLS handshake directly on the socket.
    #[serde(default = "default_false")]
    pub real_tls: bool,
    /// When `real_tls` is set, terminate with the hand-rolled byte-grade TLS 1.3
    /// stack (the **default**) — it borrows the target's real certificate chain and
    /// mirrors its ServerHello JA3S (Xray-REALITY parity). Set to `false` to fall
    /// back to rustls (self-signed cert + rustls JA3S — weaker camouflage). Both
    /// require clients on the realtls stack.
    #[serde(default = "default_true")]
    pub handrolled: bool,
    /// How long (ms) to spend peeking the ClientHello before classifying the peer as
    /// a qeli client vs a probe. A ClientHello that dribbles in over a high-latency
    /// link must not be cut short and wrongly bridged to the decoy. Default 1500.
    #[serde(default = "default_peek_timeout_ms")]
    pub peek_timeout_ms: u64,
}

pub const REALITY_MIN_PEEK_TIMEOUT_MS: u64 = 300;

fn default_peek_timeout_ms() -> u64 {
    1500
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct AntiFingerprintingConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub add_jitter_to_handshake: bool,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ServerPerformanceConfig {
    #[serde(default)]
    pub tcp: TcpConfig,
    #[serde(default)]
    pub udp: UdpPerfConfig,
    #[serde(default)]
    pub tun: TunPerfConfig,
    #[serde(default)]
    pub connection: ConnectionConfig,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct WebConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_web_bind")]
    pub bind: String,
    #[serde(default = "default_web_port")]
    pub port: u16,
    #[serde(default = "default_web_username")]
    pub username: String,
    /// The admin argon2 hash — never sent over the JSON API (`/api/config`). Written to
    /// disk by the hand-rolled INI codec (not serde), so skipping serialization is safe.
    /// The raw INI editor masks this hash on GET and restores it from the current
    /// trusted file when saving an unchanged placeholder.
    #[serde(default, skip_serializing)]
    pub password_hash: String,
    /// Add the `Secure` attribute to the session cookie. Enable when the panel is
    /// reached over HTTPS (TLS reverse proxy). Leave off for plain-HTTP localhost /
    /// SSH-tunnel access — a `Secure` cookie is never sent over HTTP, which would
    /// lock you out of an HTTP panel.
    #[serde(default = "default_false")]
    pub secure_cookie: bool,
    /// Serve the panel with NO authentication at all.
    ///
    /// An empty `password_hash` used to mean exactly this on a loopback bind — the auth
    /// guard let every request through — so a box that had simply not run
    /// `qeli set-web-password` yet handed full admin (users, hashes, config) to any local
    /// process, and to any service on the host that can be talked into making a request
    /// for someone else (SSRF). "I have not set a password yet" and "I want no password"
    /// are different intentions and now need different configuration.
    #[serde(default = "default_false")]
    pub insecure_no_auth: bool,
    /// Persist the session-signing key to a 0600 file (in `$STATE_DIRECTORY`, else
    /// `/etc/qeli/.session_key`) so panel logins SURVIVE a full process restart instead of
    /// being dropped. Default ON. Trade-off vs the per-process-random default (H-4): a leak
    /// of BOTH the config hash AND this key file could forge a token — but the key lives in a
    /// separate 0600 file (not the config, not backups), so a config-only leak still can't.
    /// Set false to keep the stricter per-process key (sessions end on every restart).
    #[serde(default = "default_true")]
    pub persist_session_key: bool,
    /// Serve the panel over HTTPS (rustls) directly — so it can be safely exposed
    /// on a public bind without a separate reverse proxy. When true, `Secure` is
    /// added to the session cookie automatically. See `tls_cert`/`tls_key`.
    #[serde(default = "default_false")]
    pub tls: bool,
    /// PEM certificate chain path. Empty = auto self-signed (generated once and
    /// persisted to /etc/qeli/web-tls-cert.pem; browsers warn but traffic is
    /// encrypted). Set this + `tls_key` to use a real (e.g. Let's Encrypt) cert.
    #[serde(default)]
    pub tls_cert: String,
    /// PEM private key path (pairs with `tls_cert`). Empty = auto self-signed.
    #[serde(default)]
    pub tls_key: String,
    /// Source-IP allowlist (CIDRs or bare IPs). When non-empty, only these peers
    /// may reach the panel — everyone else gets 403. Empty = no IP restriction.
    /// The strongest barrier when the panel is on a public IP.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Default public host (the server's reachable address, optionally `host:port`)
    /// used to pre-fill share links/QRs so the admin doesn't retype it each time.
    /// The share dialog still lets it be edited. Empty = no default.
    /// Also accepted as a CSRF same-origin host (see `allowed_origins`).
    #[serde(default)]
    pub public_host: String,
    /// Extra browser origins allowed past the CSRF same-origin check, for when the
    /// panel is reached via a domain / reverse proxy whose host differs from `bind`
    /// (e.g. `panel.example.com` or `panel.example.com:8443`). Without this, a
    /// publicly-bound panel loads but every mutating request is rejected with 403,
    /// because the browser's `Origin` never matches the raw bind address. Entries
    /// are `host[:port]` (a full `https://host:port/...` URL is also accepted — only
    /// the host:port is used). `public_host`, loopback and the bind are always
    /// allowed implicitly.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Reverse-proxy source IPs/CIDRs whose `X-Forwarded-For` is trusted. Behind a
    /// TLS reverse proxy the socket peer is the PROXY, which makes `allowed_ips`
    /// all-or-nothing and collapses login rate-limiting into one global bucket. List
    /// the proxy addresses here and the real client IP (the rightmost XFF hop the
    /// proxy set) is used for the allowlist + brute-force limiter instead. Empty =
    /// trust no proxy and use the socket peer directly (a directly-exposed panel).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Opt-in: let the web panel check GitHub Releases for a newer qeli version and show
    /// a dismissible "update available" banner. OFF by default. The check is performed
    /// BY THE OPERATOR'S BROWSER (like the marketing site does) — no server-side beacon,
    /// no telemetry, no identifying data; the panel only runs it when this is true.
    /// See docs/*/manuals/CONFIG.md.
    #[serde(default = "default_false")]
    pub update_check: bool,
    /// Base path when the panel is served behind a reverse proxy under a sub-path
    /// (e.g. "/qeli"). Empty = served at the web root. A request's
    /// `X-Forwarded-Prefix` header overrides this per-request. See docs/*/manuals/CONFIG.md.
    #[serde(default)]
    pub base_path: String,
    /// CSRF same-origin protection for mutating panel requests. **Keep `true`.**
    /// `false` disables the Origin/Referer check entirely — only acceptable on a
    /// loopback-only bind reached via an SSH forward, NEVER on a public/LAN bind (any
    /// site you open in the same browser could then drive your logged-in panel).
    /// Loopback origins are trusted on the panel's port. For an SSH forward on a
    /// different local port, list that origin in allowed_origins instead of
    /// disabling CSRF. See docs/*/manuals/CONFIG.md.
    #[serde(default = "default_true")]
    pub csrf: bool,
    /// Panel login-session lifetime in seconds — governs BOTH the session cookie's
    /// `Max-Age` and the signed token's expiry. Lower it for shorter-lived admin
    /// sessions. Default 24h. (Distinct from `auth.token_ttl_secs`, the VPN client
    /// token, which does not affect the panel.)
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: i64,
    /// Brute-force lockout policy for **web-panel admin login** — independent of the
    /// VPN-auth policy in `[auth] brute_force`. Own attempt count, window and lockout
    /// so the panel and the tunnel can be tuned separately; set `enabled = false` to
    /// turn panel-login rate-limiting off entirely. See docs/*/manuals/CONFIG.md.
    #[serde(default)]
    pub brute_force: BruteForceConfig,
}

pub const WEB_SESSION_TTL_MIN_SECS: i64 = 60;
pub const WEB_SESSION_TTL_MAX_SECS: i64 = 30 * 24 * 3600;

impl WebConfig {
    /// An enabled panel needs an admin password unless no-auth is explicitly requested.
    /// Keep this separate from validate_active so dormant syntax checks stay independent.
    pub fn validate_auth_admission(&self) -> Result<(), String> {
        if self.enabled && self.password_hash.is_empty() && !self.insecure_no_auth {
            return Err(
                "web.enabled = true requires web.password_hash or explicit web.insecure_no_auth = true; set a password with `qeli set-web-password` before enabling the panel"
                    .into(),
            );
        }
        Ok(())
    }

    /// Validate only settings consumed while the panel is enabled. Hidden dormant values
    /// are preserved losslessly and checked when the operator enables their parent feature.
    pub fn validate_active(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }

        if !self.password_hash.is_empty() {
            crate::config::validate_argon2_hash(&self.password_hash)
                .map_err(|error| format!("web.password_hash: {error}"))?;
        }

        if self.port == 0 {
            return Err(
                "web.port = 0 would bind an ephemeral port while the log reports 0; set a port in 1..=65535"
                    .into(),
            );
        }

        let bind = self.bind.trim();
        let unbracketed = bind
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(bind);
        if unbracketed != "localhost" && unbracketed.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "web.bind = {:?} is not a bare IPv4/IPv6 address or localhost; configure the port separately",
                self.bind
            ));
        }

        if !self.public_host.trim().is_empty() {
            crate::config::share::supported_public_endpoint(&self.public_host, 443)?;
        }

        validate_web_network_list("web.allowed_ips", &self.allowed_ips)?;
        validate_web_network_list("web.trusted_proxies", &self.trusted_proxies)?;

        for raw in &self.allowed_origins {
            validate_web_origin(raw)?;
        }

        let normalized_base = {
            let value = self.base_path.trim().trim_end_matches('/');
            if value.is_empty() {
                String::new()
            } else {
                format!("/{}", value.trim_start_matches('/'))
            }
        };
        if normalized_base.len() > 128
            || !normalized_base.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(character, '/' | '-' | '_' | '.' | '~' | '%')
            })
        {
            return Err(format!(
                "web.base_path = {:?} is not a plain URL path (example: /qeli)",
                self.base_path
            ));
        }

        if !(WEB_SESSION_TTL_MIN_SECS..=WEB_SESSION_TTL_MAX_SECS).contains(&self.session_ttl_secs) {
            return Err(format!(
                "web.session_ttl_secs must be in {}..={} (60 seconds to 30 days)",
                WEB_SESSION_TTL_MIN_SECS, WEB_SESSION_TTL_MAX_SECS
            ));
        }

        if self.tls && self.tls_cert.is_empty() != self.tls_key.is_empty() {
            return Err(
                "web.tls_cert and web.tls_key must either both be empty (auto self-signed) or both be set"
                    .into(),
            );
        }

        Ok(())
    }
}

fn validate_web_network_list(label: &str, values: &[String]) -> Result<(), String> {
    for raw in values {
        let value = raw.trim();
        if value.is_empty()
            || (value.parse::<ipnet::IpNet>().is_err()
                && value.parse::<std::net::IpAddr>().is_err())
        {
            return Err(format!(
                "{label} entry {:?} is not a valid IP address or CIDR",
                raw
            ));
        }
    }
    Ok(())
}

fn validate_web_origin(raw: &str) -> Result<(), String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("web.allowed_origins contains an empty entry".into());
    }
    let host_port = if let Some((scheme, rest)) = value.split_once("://") {
        if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
            return Err(format!(
                "web.allowed_origins entry {:?} uses an unsupported scheme; use http or https",
                raw
            ));
        }
        rest.split('/').next().unwrap_or("")
    } else {
        if value
            .chars()
            .any(|character| matches!(character, '/' | '?' | '#'))
        {
            return Err(format!(
                "web.allowed_origins entry {:?} must be host or host:port (a path requires a full http/https URL)",
                raw
            ));
        }
        value
    };
    crate::config::share::supported_public_endpoint(host_port, 443)
        .map(|_| ())
        .map_err(|error| format!("web.allowed_origins entry {:?}: {error}", raw))
}

#[cfg(test)]
mod web_validation_tests {
    use super::WebConfig;

    fn active_web() -> WebConfig {
        let mut web: WebConfig =
            serde_json::from_str("{}").expect("serde defaults must build WebConfig");
        web.enabled = true;
        web
    }

    fn assert_rejected(web: &WebConfig, expected: &str) {
        let error = web.validate_active().expect_err("configuration must fail");
        assert!(error.contains(expected), "wrong error: {error}");
    }

    #[test]
    fn disabled_panel_preserves_dormant_invalid_settings() {
        let mut web = active_web();
        web.enabled = false;
        web.bind = "not a bind address".into();
        web.port = 0;
        web.allowed_ips = vec!["not-a-network".into()];
        web.allowed_origins = vec!["ftp://bad.example".into()];
        web.base_path = "# not a path".into();
        web.session_ttl_secs = 0;
        web.tls = true;
        web.tls_cert = "/etc/qeli/cert.pem".into();
        web.tls_key.clear();
        web.validate_active()
            .expect("a disabled panel must not validate hidden dormant settings");
    }

    #[test]
    fn active_panel_rejects_unusable_admin_hash() {
        let mut web = active_web();
        web.password_hash = "stored-verifier".into();
        assert_rejected(&web, "web.password_hash");

        web.enabled = false;
        web.validate_active()
            .expect("disabled panel keeps its dormant hash untouched");

        web.enabled = true;
        web.password_hash = crate::crypto::hash_password(b"test-admin").unwrap();
        web.validate_active().expect("valid Argon2 hash");
    }

    #[test]
    fn active_panel_validates_every_runtime_sensitive_field() {
        active_web()
            .validate_active()
            .expect("serde defaults are a valid enabled panel");

        let mut web = active_web();
        web.bind = "panel.example.com".into();
        assert_rejected(&web, "web.bind");

        let mut web = active_web();
        web.allowed_ips = vec!["10.0.0.0/8".into(), "broken".into()];
        assert_rejected(&web, "web.allowed_ips");

        let mut web = active_web();
        web.trusted_proxies = vec!["300.1.1.1".into()];
        assert_rejected(&web, "web.trusted_proxies");

        let mut web = active_web();
        web.allowed_origins = vec!["file://panel.example.com".into()];
        assert_rejected(&web, "unsupported scheme");

        let mut web = active_web();
        web.base_path = "/panel?admin=1".into();
        assert_rejected(&web, "web.base_path");

        let mut web = active_web();
        web.session_ttl_secs = 59;
        assert_rejected(&web, "session_ttl_secs");

        let mut web = active_web();
        web.tls = true;
        web.tls_cert = "/etc/qeli/cert.pem".into();
        web.tls_key.clear();
        assert_rejected(&web, "web.tls_cert");

        let mut web = active_web();
        web.bind = "[::1]".into();
        web.allowed_origins = vec!["https://[2001:db8::1]:8443/panel".into()];
        web.validate_active()
            .expect("bracketed IPv6 bind and origin must validate");
    }
}

fn default_session_ttl() -> i64 {
    86_400
}
fn default_bind_addr() -> String {
    "0.0.0.0".into()
}
fn default_port() -> u16 {
    443
}
fn default_true() -> bool {
    true
}
fn default_transport() -> String {
    "tcp".into()
}
fn default_tun_name() -> String {
    "vpn0".into()
}
/// 10.9.x, not 10.0.0.x: a config that omits `tun.address` must not land on one of the
/// most common VPS gateway subnets. Taking the gateway's address onto the TUN black-holes
/// the host's egress and cuts the box off the network — `server::preflight` now refuses to
/// start on that collision, but the default should not walk into it in the first place.
fn default_tun_addr() -> String {
    "10.9.0.1".into()
}
fn default_mtu() -> i32 {
    1400
}
fn default_tx_queue() -> u32 {
    1000
}
fn default_tun_queues() -> usize {
    0 // auto: resolved to CPU count at profile start
}
fn default_users_file() -> String {
    DEFAULT_USERS_FILE.into()
}
pub const DEFAULT_USERS_FILE: &str = "/etc/qeli/users.conf";
/// Paired with [`default_tun_addr`] — same reasoning, see there.
fn default_cidr() -> String {
    "10.9.0.0/24".into()
}
fn default_nat_iface() -> String {
    String::new()
}
/// The in-tunnel resolver listens on the tunnel gateway, so this tracks
/// [`default_tun_addr`] — a mismatch would push clients a resolver that answers nowhere.
fn default_dns_listen() -> String {
    "10.9.0.1".into()
}
fn default_dns_port() -> u16 {
    53
}
/// Convert an upstream entry into the address used by the resolver.
pub fn dns_upstream_ip(value: &str) -> Option<std::net::IpAddr> {
    value
        .trim()
        .parse::<std::net::IpAddr>()
        .ok()
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
}

fn default_upstream() -> Vec<String> {
    vec!["1.1.1.1".into(), "8.8.8.8".into()]
}
fn default_upstream_proto() -> String {
    "udp".into()
}
fn default_dns_cache() -> usize {
    1000
}
fn default_dns_timeout() -> u64 {
    5
}
fn default_wire_mode() -> String {
    "fake-tls".into()
}
fn default_obfs_fronting() -> String {
    "websocket".into()
}
fn default_server_name() -> String {
    "www.cloudflare.com".into()
}
fn default_web_bind() -> String {
    "127.0.0.1".into()
}
fn default_web_port() -> u16 {
    8080
}
fn default_web_username() -> String {
    "admin".into()
}
fn default_reality_target() -> String {
    "www.cloudflare.com".into()
}
fn default_reality_target_port() -> u16 {
    443
}
fn default_device_type() -> String {
    "tun".into()
}

#[cfg(test)]
mod dns_blocklist_tests {
    use super::normalize_blocklist_domain;

    #[test]
    fn blocklist_domains_are_canonical_and_strict() {
        assert_eq!(
            normalize_blocklist_domain(" Ads.Example.COM. "),
            Some("ads.example.com".into())
        );
        assert_eq!(
            normalize_blocklist_domain("_service.example.com"),
            Some("_service.example.com".into())
        );
        for invalid in [
            "",
            ".",
            ".example.com",
            "example..com",
            "-bad.example",
            "bad-.example",
            "*.example.com",
            "not a domain",
            "пример.рф",
        ] {
            assert_eq!(
                normalize_blocklist_domain(invalid),
                None,
                "{invalid:?} must be rejected"
            );
        }
        let long_label = format!("{}.example", "a".repeat(64));
        assert_eq!(normalize_blocklist_domain(&long_label), None);
    }
}
