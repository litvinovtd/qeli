//! Pre-flight safety checks — run BEFORE the panel binds, the worker spawns or any
//! TUN comes up, so a config that would cut the operator off the box refuses to start
//! instead of taking the machine down.
//!
//! The check that motivated this module: a profile whose `tun.address` IS the host's
//! default gateway. Bringing that TUN up makes the gateway a LOCAL address, every
//! outbound packet dies in the tunnel, and the server drops off the network entirely —
//! SSH and ICMP included. The operator's only way back is the provider's console or a
//! reboot, and nothing in the log says why (from the box's point of view the start was
//! perfectly successful). The shipped single-profile example used `10.0.0.0/24`, which
//! is one of the most common VPS gateway subnets, so this was a loaded footgun.
//!
//! Design mirrors [`super::validate_profiles`]: the verdict logic is PURE — it takes a
//! [`HostNet`] snapshot rather than reading the system itself — so every case is
//! unit-testable without touching the host's networking, and `check-config` can reach
//! the exact same verdict a real start would.
//!
//! **Fails OPEN when the host state cannot be read** (no `ip` binary, unparseable
//! output). This is a guard against an operator mistake, not a security boundary: a
//! box we cannot introspect must still be able to start, so an unreadable state is a
//! loud warning, never a refusal. A collision we DID see, by contrast, is fatal — there
//! is no configuration in which overlapping the host's own addressing works.

use crate::config::server::ServerConfig;
use crate::system_command::Command;
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Snapshot of the host's IPv4 networking, as read from `ip`. Interface names are kept
/// so a collision can name the interface it hit (an operator fixes `net0` far faster
/// than "some interface").
#[derive(Debug, Default, Clone)]
pub struct HostNet {
    /// (interface, address) for every non-loopback IPv4 address on the host.
    pub addrs: Vec<(String, Ipv4Addr)>,
    /// Gateways of the default route(s) — the addresses that MUST stay reachable.
    pub gateways: Vec<Ipv4Addr>,
    /// (interface, destination) of every non-default route.
    pub routes: Vec<(String, Ipv4Net)>,
    /// (interface, address) for every non-loopback IPv6 address on the host.
    pub ipv6_addrs: Vec<(String, Ipv6Addr)>,
    /// IPv6 addresses ready for new egress traffic (not tentative, DAD-failed or
    /// deprecated). Kept separate because every address still matters for collision checks.
    pub ipv6_egress_addrs: Vec<(String, Ipv6Addr)>,
    /// IPv6 next hops of default routes. A directly connected default has no next hop.
    pub ipv6_gateways: Vec<Ipv6Addr>,
    /// Interfaces carrying an IPv6 default route, including directly connected defaults.
    pub ipv6_default_interfaces: Vec<String>,
    /// (interface, destination) of every non-default IPv6 route.
    pub ipv6_routes: Vec<(String, Ipv6Net)>,
}

/// Identity of a device created by a live profile, as reported by its worker.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct LiveTun {
    pub profile: String,
    pub name: String,
    pub index: u32,
}

/// Do two CIDR blocks share any address? Two blocks overlap iff one contains the
/// other's network address (the smaller is then fully inside the larger).
fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn overlaps_ipv6(a: &Ipv6Net, b: &Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn normalize_interface_name(value: &str) -> String {
    value
        .trim_end_matches(':')
        .split('@')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Parse `ip -4 -o addr show`:
/// `2: net0    inet 62.60.248.39/32 brd 62.60.248.39 scope global net0`
pub fn parse_addr_lines(out: &str) -> Vec<(String, Ipv4Addr)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        // [0]="2:", [1]=ifname, then "inet <addr>/<prefix>".
        let (Some(ifname), Some(i)) = (t.get(1), t.iter().position(|&x| x == "inet")) else {
            continue;
        };
        let Some(cidr) = t.get(i + 1) else { continue };
        if let Ok(addr) = cidr.split('/').next().unwrap_or("").parse::<Ipv4Addr>() {
            if !addr.is_loopback() {
                v.push((normalize_interface_name(ifname), addr));
            }
        }
    }
    v
}

/// Parse `ip -6 -o addr show`. Link-local addresses are intentionally retained: a
/// configured tunnel address may not use them, but their prefixes still matter when
/// checking a proposed pool against the host's live network state.
pub fn parse_ipv6_addr_lines(out: &str) -> Vec<(String, Ipv6Addr)> {
    parse_ipv6_addr_lines_filtered(out, false)
}

fn parse_usable_ipv6_addr_lines(out: &str) -> Vec<(String, Ipv6Addr)> {
    parse_ipv6_addr_lines_filtered(out, true)
}

fn parse_ipv6_addr_lines_filtered(out: &str, require_usable: bool) -> Vec<(String, Ipv6Addr)> {
    let mut addresses = Vec::new();
    for line in out.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if require_usable
            && tokens
                .iter()
                .any(|item| matches!(*item, "tentative" | "dadfailed" | "deprecated"))
        {
            continue;
        }
        let (Some(interface), Some(index)) = (
            tokens.get(1),
            tokens.iter().position(|&item| item == "inet6"),
        ) else {
            continue;
        };
        let Some(cidr) = tokens.get(index + 1) else {
            continue;
        };
        if let Ok(address) = cidr.split('/').next().unwrap_or("").parse::<Ipv6Addr>() {
            if !address.is_loopback() {
                addresses.push((normalize_interface_name(interface), address));
            }
        }
    }
    addresses
}

/// Parse `ip -4 route show`, splitting default routes (we want their gateway) from
/// ordinary ones (we want their destination prefix):
/// `default via 10.0.0.1 dev net0 onlink`
/// `10.9.0.0/24 dev vpn0 proto kernel scope link src 10.9.0.1`
/// `10.0.0.1 dev net0 scope link`   ← bare host route, implicitly /32
pub fn parse_route_lines(out: &str) -> (Vec<Ipv4Addr>, Vec<(String, Ipv4Net)>) {
    let (mut gws, mut routes) = (Vec::new(), Vec::new());
    for line in out.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = t.first() else { continue };
        // `ip route` prints non-unicast route types before the destination,
        // e.g. `blackhole 10.9.0.0/24`.  Treat their destination as a real
        // occupied route too; otherwise a tunnel can silently shadow it.
        let (route_kind, destination) = if matches!(
            first,
            "blackhole"
                | "unreachable"
                | "prohibit"
                | "throw"
                | "local"
                | "broadcast"
                | "anycast"
                | "multicast"
                | "nat"
                | "xresolve"
                | "unicast"
        ) {
            (Some(first), t.get(1).copied().unwrap_or(""))
        } else {
            (None, first)
        };
        let dev = t
            .iter()
            .position(|&x| x == "dev")
            .and_then(|i| t.get(i + 1))
            .map(|s| normalize_interface_name(s))
            .unwrap_or_default();
        if destination == "default" {
            if let Some(gw) = t
                .iter()
                .position(|&x| x == "via")
                .and_then(|i| t.get(i + 1))
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
            {
                gws.push(gw);
            }
            continue;
        }
        // A destination without a prefix is a /32 host route.
        let parsed = if destination.contains('/') {
            destination.parse::<Ipv4Net>().ok()
        } else {
            destination
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|a| Ipv4Net::new(a, 32).ok())
        };
        if let Some(net) = parsed {
            // Keep a real interface label when the kernel reports one so a
            // leftover route on qeli's own enabled TUN is still excluded on
            // restart. Pure typed routes such as `blackhole` have no `dev`.
            let owner = if dev.is_empty() {
                route_kind
                    .map(|kind| format!("<{kind}>"))
                    .unwrap_or_default()
            } else {
                dev
            };
            routes.push((owner, net));
        }
    }
    (gws, routes)
}

/// Parse `ip -6 route show`. IPv6 defaults may be `default via fe80::1 dev eth0`
/// or directly connected (`default dev eth0`), so the egress interface is tracked
/// independently from the optional next hop.
pub fn parse_ipv6_route_lines(out: &str) -> (Vec<Ipv6Addr>, Vec<String>, Vec<(String, Ipv6Net)>) {
    let (mut gateways, mut default_interfaces, mut routes) = (Vec::new(), Vec::new(), Vec::new());
    for line in out.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = tokens.first() else {
            continue;
        };
        let interface = tokens
            .iter()
            .position(|&item| item == "dev")
            .and_then(|index| tokens.get(index + 1))
            .map(|value| normalize_interface_name(value))
            .unwrap_or_default();
        if first == "default" {
            // A multipath default may carry several nexthops on one line. Health flags
            // belong to one nexthop, not the whole route: a dead first path must not hide
            // a later usable path from Quick Start's native-IPv6 readiness check.
            let nexthop_starts: Vec<usize> = tokens
                .iter()
                .enumerate()
                .filter_map(|(index, token)| (*token == "nexthop").then_some(index + 1))
                .collect();
            let mut groups: Vec<&[&str]> = Vec::new();
            if nexthop_starts.is_empty() {
                groups.push(&tokens);
            } else {
                for (position, start) in nexthop_starts.iter().copied().enumerate() {
                    let end = nexthop_starts
                        .get(position + 1)
                        .map(|next| next - 1)
                        .unwrap_or(tokens.len());
                    groups.push(&tokens[start..end]);
                }
            }
            for group in groups {
                if group
                    .iter()
                    .any(|item| matches!(*item, "dead" | "linkdown"))
                {
                    continue;
                }
                for pair in group.windows(2) {
                    if pair[0] == "dev" {
                        let candidate = normalize_interface_name(pair[1]);
                        if !candidate.is_empty() && !default_interfaces.contains(&candidate) {
                            default_interfaces.push(candidate);
                        }
                    } else if pair[0] == "via" {
                        if let Some(gateway) = pair[1]
                            .split('%')
                            .next()
                            .and_then(|value| value.parse::<Ipv6Addr>().ok())
                        {
                            if !gateways.contains(&gateway) {
                                gateways.push(gateway);
                            }
                        }
                    }
                }
            }
            continue;
        }
        // A prefix-less IPv6 destination is a /128 host route.
        let parsed = if first.contains('/') {
            first.parse::<Ipv6Net>().ok()
        } else {
            first
                .split('%')
                .next()
                .and_then(|value| value.parse::<Ipv6Addr>().ok())
                .and_then(|address| Ipv6Net::new(address, 128).ok())
        };
        if let Some(network) = parsed {
            routes.push((interface, network));
        }
    }
    (gateways, default_interfaces, routes)
}

/// Read the host's IPv4/IPv6 state using the shared command deadline/output limits.
/// `None` if an IPv4 probe fails; the caller warns and follows the fail-open policy.
/// Unavailable IPv6 observations do not discard the successfully observed host state.
pub const PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);
const PROBE_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
const PROBES: [&[&str]; 4] = [
    &["-4", "-o", "addr", "show"],
    &["-4", "route", "show"],
    &["-6", "-o", "addr", "show"],
    &["-6", "route", "show"],
];

pub fn gather_host_net() -> Option<HostNet> {
    gather_host_net_until(std::time::Instant::now() + PROBE_BUDGET)
}

fn gather_host_net_until(until: std::time::Instant) -> Option<HostNet> {
    gather_host_net_with(|args| Command::new("ip").args(args).output_until(until))
}

/// Direct async children: cancellation kills the owned command without leaving a
/// detached blocking probe behind. All four commands share the caller's deadline.
pub async fn gather_host_net_async(until: tokio::time::Instant) -> Option<HostNet> {
    gather_host_net_async_commands(until, |args| {
        let mut command = tokio::process::Command::new("ip");
        command.args(args);
        command
    })
    .await
}

async fn gather_host_net_async_commands(
    until: tokio::time::Instant,
    mut command: impl FnMut(&'static [&'static str]) -> tokio::process::Command,
) -> Option<HostNet> {
    gather_host_net_async_with(|args| {
        let mut command = command(args);
        async move { crate::hook_process::run_output(&mut command, until, PROBE_OUTPUT_LIMIT).await }
    }).await
}

async fn gather_host_net_async_with<F, Fut>(mut run: F) -> Option<HostNet>
where
    F: FnMut(&'static [&'static str]) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<std::process::Output>>,
{
    let addr_out = run(PROBES[0]).await.ok()?;
    let route_out = run(PROBES[1]).await.ok()?;
    if !addr_out.status.success() || !route_out.status.success() {
        return None;
    }
    let ipv6_addr_out = run(PROBES[2]).await.ok();
    let ipv6_route_out = run(PROBES[3]).await.ok();
    Some(parse_observations(
        addr_out,
        route_out,
        ipv6_addr_out,
        ipv6_route_out,
    ))
}

fn gather_host_net_with(
    mut run: impl FnMut(&[&str]) -> std::io::Result<std::process::Output>,
) -> Option<HostNet> {
    let addr_out = run(PROBES[0]).ok()?;
    let route_out = run(PROBES[1]).ok()?;
    if !addr_out.status.success() || !route_out.status.success() {
        return None;
    }
    // Keep the useful IPv4 safety snapshot when an old/minimal `ip` cannot report
    // IPv6. Each unavailable IPv6 part stays empty independently, following the
    // documented fail-open policy only for state we could not observe.
    let ipv6_addr_out = run(PROBES[2]).ok();
    let ipv6_route_out = run(PROBES[3]).ok();
    Some(parse_observations(
        addr_out,
        route_out,
        ipv6_addr_out,
        ipv6_route_out,
    ))
}

fn parse_observations(
    addr_out: std::process::Output,
    route_out: std::process::Output,
    ipv6_addr_out: Option<std::process::Output>,
    ipv6_route_out: Option<std::process::Output>,
) -> HostNet {
    let (gateways, routes) = parse_route_lines(&String::from_utf8_lossy(&route_out.stdout));
    let ipv6_addr_text = ipv6_addr_out
        .as_ref()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout));
    let ipv6_addrs = ipv6_addr_text
        .as_deref()
        .map(parse_ipv6_addr_lines)
        .unwrap_or_default();
    let ipv6_egress_addrs = ipv6_addr_text
        .as_deref()
        .map(parse_usable_ipv6_addr_lines)
        .unwrap_or_default();
    let (ipv6_gateways, ipv6_default_interfaces, ipv6_routes) = ipv6_route_out
        .as_ref()
        .filter(|output| output.status.success())
        .map(|output| parse_ipv6_route_lines(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default();
    HostNet {
        addrs: parse_addr_lines(&String::from_utf8_lossy(&addr_out.stdout)),
        gateways,
        routes,
        ipv6_addrs,
        ipv6_egress_addrs,
        ipv6_gateways,
        ipv6_default_interfaces,
        ipv6_routes,
    }
}

/// The verdict. PURE — no IO, so every branch is unit-testable.
///
/// Only ENABLED profiles are checked, matching `validate_profiles`: a disabled profile
/// is never brought up, so its addressing cannot collide with anything.
///
/// Interfaces qeli owns (any profile's `tun.name`) are excluded from the host side of
/// every comparison. Otherwise a restart would flag the profile's OWN leftover TUN from
/// the previous run as a collision and refuse to ever start again.
pub fn check(config: &ServerConfig, host: &HostNet) -> anyhow::Result<()> {
    let own_ifs: Vec<&str> = config
        .profiles
        .iter()
        .filter(|profile| profile.enabled)
        .map(|p| p.tun.name.as_str())
        .collect();
    check_except_owned(config, host, |ifname| own_ifs.contains(&ifname))
}

/// Validate a panel edit against the network before the old worker is stopped.
/// Neither a name from disk nor a proposed name proves ownership of a live link.
pub(crate) fn check_panel_transition(
    config: &ServerConfig,
    host: Option<&HostNet>,
    live_tuns: &[LiveTun],
    mut interface_index: impl FnMut(&str) -> std::io::Result<Option<u32>>,
) -> anyhow::Result<()> {
    let mut owned = std::collections::HashSet::new();
    for profile in config.profiles.iter().filter(|profile| profile.enabled) {
        let name = profile.tun.name.as_str();
        let live = live_tuns
            .iter()
            .find(|tun| tun.profile == profile.name)
            .or_else(|| {
                live_tuns
                    .iter()
                    .find(|tun| profile.previous_names.contains(&tun.profile))
            });
        let current_index = interface_index(name)?;
        if current_index.is_some()
            && !live.is_some_and(|tun| tun.name == name && Some(tun.index) == current_index)
        {
            anyhow::bail!(
                "profile '{}': interface '{name}' already exists and is not owned by this profile",
                profile.name,
            );
        }
        if let Some(live) = live {
            let old_index = if live.name == name {
                current_index
            } else {
                interface_index(&live.name)?
            };
            if old_index == Some(live.index) {
                owned.insert(live.name.as_str());
            }
        }
    }
    match host {
        Some(host) => check_except_owned(config, host, |name| owned.contains(name)),
        // Preserve the existing diagnostic for hosts without a usable ip tool,
        // but still enforce the live link-name check above.
        None => check_observed(config, None),
    }
}

fn check_except_owned(
    config: &ServerConfig,
    host: &HostNet,
    is_own: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    // Host addressing, minus anything on our own TUNs.
    let host_addrs: Vec<&(String, Ipv4Addr)> =
        host.addrs.iter().filter(|(i, _)| !is_own(i)).collect();
    let host_routes: Vec<&(String, Ipv4Net)> =
        host.routes.iter().filter(|(i, _)| !is_own(i)).collect();
    let host_ipv6_addrs: Vec<&(String, Ipv6Addr)> = host
        .ipv6_addrs
        .iter()
        .filter(|(interface, _)| !is_own(interface))
        .collect();
    let host_ipv6_routes: Vec<&(String, Ipv6Net)> = host
        .ipv6_routes
        .iter()
        .filter(|(interface, _)| !is_own(interface))
        .collect();

    let mut pools: Vec<(&str, Ipv4Net)> = Vec::new();
    let mut ipv6_pools: Vec<(&str, Ipv6Net)> = Vec::new();

    for p in config.profiles.iter().filter(|p| p.enabled) {
        let name = p.name.as_str();

        if p.tun.ip_mode != crate::config::server::IpMode::Ipv6 {
            // ── tun.address ────────────────────────────────────────────────────────
            // Parsed leniently: a malformed address is validate_profiles' business, and
            // failing here would report the wrong problem.
            if let Ok(tun_addr) = p.tun.address.trim().parse::<Ipv4Addr>() {
                // THE lockout. The gateway must stay reachable through the physical link;
                // taking its address onto a TUN black-holes every outbound packet.
                if host.gateways.contains(&tun_addr) {
                    anyhow::bail!(
                        "profile '{name}': tun.address {tun_addr} is this host's DEFAULT GATEWAY. \
                     Bringing the TUN up would make the gateway a local address and cut the \
                     server off the network (SSH and ping included). Move the tunnel to a free \
                     range, e.g. tun.address = 10.9.0.1 with pool.cidr = 10.9.0.0/24."
                    );
                }
                if let Some((ifname, _)) = host_addrs.iter().find(|(_, a)| *a == tun_addr) {
                    anyhow::bail!(
                    "profile '{name}': tun.address {tun_addr} is already assigned to interface \
                     '{ifname}'. Pick an address outside the host's own networks."
                );
                }
            }

            // ── pool.cidr ──────────────────────────────────────────────────────────
            if let Ok(pool) = p.pool.cidr.trim().parse::<Ipv4Net>() {
                // A pool covering the gateway hands a client the gateway's address and, via the
                // TUN's connected route, steals the host's return path just as fatally.
                if let Some(gw) = host.gateways.iter().find(|gw| pool.contains(*gw)) {
                    anyhow::bail!(
                "profile '{name}': pool.cidr {pool} contains this host's DEFAULT GATEWAY {gw}. \
                 The tunnel's connected route would capture the host's own return path and cut \
                 the server off the network. Move the pool to a free range, e.g. 10.9.0.0/24."
            );
                }
                if let Some((ifname, a)) = host_addrs.iter().find(|(_, a)| pool.contains(a)) {
                    anyhow::bail!(
                "profile '{name}': pool.cidr {pool} contains {a}, the address of interface \
                 '{ifname}'. A client would be handed the host's own address. Move the pool to \
                 a free range."
            );
                }

                // The tunnel subnet must not shadow a network the host already routes (a LAN, a
                // provider subnet, a peer VPN) — traffic to it would silently divert into the
                // tunnel. Default routes are handled above; here only concrete prefixes.
                if let Some((ifname, r)) = host_routes.iter().find(|(_, r)| overlaps(&pool, r)) {
                    anyhow::bail!(
                "profile '{name}': pool.cidr {pool} overlaps the existing route {r} on interface \
                 '{ifname}'. Traffic to that network would be diverted into the tunnel. Move the \
                 pool to a range this host does not already route."
            );
                }

                // Two profiles sharing a pool hand the same tunnel IP to two clients on two
                // TUNs — the kernel then routes the return traffic to whichever came up last.
                if let Some((other, o)) = pools.iter().find(|(_, o)| overlaps(&pool, o)) {
                    anyhow::bail!(
                        "profile '{name}': pool.cidr {pool} overlaps profile '{other}' pool {o}. \
                 Give every profile its own range (10.9.0.0/24, 10.9.1.0/24, …)."
                    );
                }
                pools.push((name, pool));

                // The TUN connected route uses this exact `pool.cidr` prefix, so the collision
                // checks above cover both address allocation and the route installed by Linux.
            }
        }

        if p.tun.ip_mode == crate::config::server::IpMode::Ipv4 {
            continue;
        }

        let Some(ipv6_pool) = (!p.pool.ipv6.cidr.trim().is_empty())
            .then(|| p.pool.ipv6.cidr.trim().parse::<Ipv6Net>().ok())
            .flatten()
        else {
            continue; // absent/malformed IPv6 CIDR is handled by validate_profiles
        };

        if let Some(tun_address) = p
            .tun
            .ipv6_address
            .as_deref()
            .and_then(|value| value.trim().parse::<Ipv6Addr>().ok())
        {
            if host.ipv6_gateways.contains(&tun_address) {
                anyhow::bail!(
                    "profile '{name}': tun.ipv6_address {tun_address} is this host's IPv6 DEFAULT GATEWAY. \
                     Bringing it onto the tunnel would cut off the host's IPv6 uplink."
                );
            }
            if let Some((interface, _)) = host_ipv6_addrs
                .iter()
                .find(|(_, address)| *address == tun_address)
            {
                anyhow::bail!(
                    "profile '{name}': tun.ipv6_address {tun_address} is already assigned to \
                     interface '{interface}'. Pick an address outside the host's own networks."
                );
            }
        }

        if let Some(gateway) = host
            .ipv6_gateways
            .iter()
            .find(|gateway| ipv6_pool.contains(*gateway))
        {
            anyhow::bail!(
                "profile '{name}': pool.ipv6.cidr {ipv6_pool} contains this host's IPv6 \
                 DEFAULT GATEWAY {gateway}. Move the pool to a free IPv6 prefix."
            );
        }
        if let Some((interface, address)) = host_ipv6_addrs
            .iter()
            .find(|(_, address)| ipv6_pool.contains(address))
        {
            anyhow::bail!(
                "profile '{name}': pool.ipv6.cidr {ipv6_pool} contains {address}, the IPv6 \
                 address of interface '{interface}'. Move the pool to a free IPv6 prefix."
            );
        }
        if let Some((interface, route)) = host_ipv6_routes
            .iter()
            .find(|(_, route)| overlaps_ipv6(&ipv6_pool, route))
        {
            anyhow::bail!(
                "profile '{name}': pool.ipv6.cidr {ipv6_pool} overlaps the existing IPv6 route \
                 {route} on interface '{interface}'. Move the pool to a free IPv6 prefix."
            );
        }
        if let Some((other, other_pool)) = ipv6_pools
            .iter()
            .find(|(_, other_pool)| overlaps_ipv6(&ipv6_pool, other_pool))
        {
            anyhow::bail!(
                "profile '{name}': pool.ipv6.cidr {ipv6_pool} overlaps profile '{other}' IPv6 \
                 pool {other_pool}. Give every profile its own IPv6 prefix."
            );
        }
        ipv6_pools.push((name, ipv6_pool));
    }
    Ok(())
}

/// Gather + check. The entry point callers use; see module docs for the fail-open rule.
pub fn run(config: &ServerConfig) -> anyhow::Result<()> {
    check_observed(config, gather_host_net().as_ref())
}

pub fn run_until(config: &ServerConfig, until: std::time::Instant) -> anyhow::Result<()> {
    check_observed(
        config,
        gather_host_net_until(until.min(std::time::Instant::now() + PROBE_BUDGET)).as_ref(),
    )
}

pub fn check_observed(config: &ServerConfig, host: Option<&HostNet>) -> anyhow::Result<()> {
    match host {
        Some(host) => check(config, host),
        None => {
            log::warn!(
                "pre-flight: could not read the host's network state (`ip` missing or \
                 unreadable) — skipping the subnet-collision check. Verify by hand that \
                 tun.address / pool.cidr do not overlap this host's addresses, gateway or routes."
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::server::ServerConfig;

    /// Fixtures are built from INI, like the `validate_profiles` tests: the real parser
    /// fills every default, so a fixture cannot drift from what an operator's file
    /// actually produces.
    fn profile_ini(name: &str, port: u16, tun_if: &str, addr: &str, pool: &str) -> String {
        format!(
            "[profile:{name}]\n\
             bind.address = 0.0.0.0\n\
             bind.port = {port}\n\
             bind.transport = tcp\n\
             tun.name = {tun_if}\n\
             tun.address = {addr}\n\
             tun.mtu = 1400\n\
             pool.cidr = {pool}\n\
             obf.mode = fake-tls\n\
             perf.connection.max_clients = 8\n\
             perf.connection.handshake_timeout_secs = 10\n"
        )
    }

    /// One profile named `tcp` on vpn0 — the shape of the shipped single-profile example.
    fn one(addr: &str, pool: &str) -> ServerConfig {
        cfg(&[profile_ini("tcp", 443, "vpn0", addr, pool)])
    }

    fn cfg(profiles: &[String]) -> ServerConfig {
        crate::config::parse_server_config(&profiles.concat()).expect("fixture INI must parse")
    }

    fn tun_rename_fixture() -> (ServerConfig, HostNet, [LiveTun; 1]) {
        let mut profile = profile_ini("tcp", 443, "vpn-new", "10.9.0.1", "10.9.0.0/24");
        profile.push_str(
            "tun.ip_mode = dual\n\
             tun.ipv6_address = fd71:e1:1234:1::1\n\
             pool.ipv6.cidr = fd71:e1:1234:1::/64\n",
        );
        let host = HostNet {
            addrs: vec![("vpn-old".into(), "10.9.0.1".parse().unwrap())],
            routes: vec![("vpn-old".into(), "10.9.0.0/24".parse().unwrap())],
            ipv6_addrs: vec![("vpn-old".into(), "fd71:e1:1234:1::1".parse().unwrap())],
            ipv6_routes: vec![("vpn-old".into(), "fd71:e1:1234:1::/64".parse().unwrap())],
            ..Default::default()
        };
        let live = LiveTun {
            profile: "tcp".into(),
            name: "vpn-old".into(),
            index: 7,
        };
        (cfg(&[profile]), host, [live])
    }

    #[test]
    fn panel_accepts_rename_before_restart_and_checks_the_new_link_afterwards() {
        let (candidate, mut host, mut live) = tun_rename_fixture();
        assert!(check(&candidate, &host).is_err());
        // Save and Apply & Restart both run this preflight while the old worker is up.
        check_panel_transition(&candidate, Some(&host), &live, |name| {
            Ok((name == "vpn-old").then_some(7))
        })
        .unwrap();
        for name in [
            &mut host.addrs[0].0,
            &mut host.routes[0].0,
            &mut host.ipv6_addrs[0].0,
            &mut host.ipv6_routes[0].0,
        ] {
            *name = "vpn-new".into();
        }
        live[0].name = "vpn-new".into();
        live[0].index = 8;
        check_panel_transition(&candidate, Some(&host), &live, |name| {
            Ok((name == "vpn-new").then_some(8))
        })
        .unwrap();
    }

    #[test]
    fn renamed_profile_matches_only_the_verified_interface_of_its_previous_name() {
        let (mut candidate, host, live) = tun_rename_fixture();
        candidate.profiles[0].name = "new-tcp".into();
        candidate.profiles[0].tun.name = "vpn-old".into();
        candidate.profiles[0].previous_names = vec!["tcp".into()];
        check_panel_transition(&candidate, Some(&host), &live, |_| Ok(Some(7))).unwrap();
        assert!(check_panel_transition(&candidate, Some(&host), &live, |_| Ok(Some(12))).is_err());
        candidate.profiles[0].previous_names.clear();
        assert!(check_panel_transition(&candidate, Some(&host), &live, |_| Ok(Some(7))).is_err());
    }

    #[test]
    fn panel_rename_still_rejects_foreign_links_addresses_and_routes() {
        let (candidate, host, live) = tun_rename_fixture();
        let occupied = check_panel_transition(&candidate, None, &live, |name| {
            Ok(Some(if name == "vpn-old" { 7 } else { 12 }))
        })
        .unwrap_err();
        assert!(occupied.to_string().contains("vpn-new"));

        let existing = |name: &str| Ok((name == "vpn-old").then_some(7));
        let mut ipv4 = host.clone();
        ipv4.addrs
            .push(("wan0".into(), "10.9.0.1".parse().unwrap()));
        assert!(
            check_panel_transition(&candidate, Some(&ipv4), &live, existing)
                .unwrap_err()
                .to_string()
                .contains("wan0")
        );

        let mut ipv6 = host;
        ipv6.ipv6_routes
            .push(("wan6".into(), "fd71:e1:1234:1::/64".parse().unwrap()));
        assert!(
            check_panel_transition(&candidate, Some(&ipv6), &live, existing)
                .unwrap_err()
                .to_string()
                .contains("wan6")
        );
    }

    #[test]
    fn panel_rename_cannot_ignore_an_unverified_old_link() {
        let (candidate, host, mut live) = tun_rename_fixture();
        let stale = check_panel_transition(&candidate, Some(&host), &live, |name| {
            Ok((name == "vpn-old").then_some(19))
        })
        .unwrap_err();
        assert!(stale.to_string().contains("vpn-old"));
        live[0].profile = "another-profile".into();
        let different = check_panel_transition(&candidate, Some(&host), &live, |name| {
            Ok((name == "vpn-old").then_some(7))
        })
        .unwrap_err();
        assert!(different.to_string().contains("vpn-old"));
    }

    /// The real lockout this module exists for, with the exact shape of the VPS that
    /// hit it: a /32 public address and an onlink gateway at 10.0.0.1, against the
    /// shipped example's 10.0.0.0/24 tunnel.
    fn vps_host() -> HostNet {
        let (gateways, routes) = parse_route_lines("default via 10.0.0.1 dev net0 onlink\n");
        HostNet {
            addrs: parse_addr_lines(
                "2: net0    inet 62.60.248.39/32 brd 62.60.248.39 scope global net0\n",
            ),
            gateways,
            routes,
            ..Default::default()
        }
    }

    #[test]
    fn tun_address_equal_to_default_gateway_is_refused() {
        let c = one("10.0.0.1", "10.0.0.0/24");
        let err = check(&c, &vps_host()).unwrap_err().to_string();
        assert!(err.contains("DEFAULT GATEWAY"), "got: {err}");
        assert!(err.contains("10.0.0.1"), "must name the address: {err}");
    }

    #[test]
    fn pool_containing_the_gateway_is_refused_even_when_tun_address_differs() {
        // tun.address is free, but the pool still swallows the gateway.
        let c = one("10.0.0.9", "10.0.0.0/24");
        let err = check(&c, &vps_host()).unwrap_err().to_string();
        assert!(err.contains("DEFAULT GATEWAY"), "got: {err}");
    }

    #[test]
    fn free_range_passes_on_the_same_host() {
        // The documented fix must actually pass.
        let c = one("10.9.0.1", "10.9.0.0/24");
        assert!(check(&c, &vps_host()).is_ok());
    }

    #[test]
    fn pool_containing_a_host_address_is_refused() {
        let c = one("62.60.248.1", "62.60.248.0/24");
        let err = check(&c, &vps_host()).unwrap_err().to_string();
        assert!(err.contains("62.60.248.39"), "must name the address: {err}");
        assert!(err.contains("net0"), "must name the interface: {err}");
    }

    #[test]
    fn pool_overlapping_an_existing_lan_route_is_refused() {
        let (gateways, routes) = parse_route_lines(
            "default via 192.168.1.1 dev eth0\n192.168.50.0/24 dev eth1 proto kernel scope link\n",
        );
        let host = HostNet {
            addrs: parse_addr_lines("2: eth0    inet 192.168.1.10/24 scope global eth0\n"),
            gateways,
            routes,
            ..Default::default()
        };
        let c = one("192.168.50.1", "192.168.50.0/24");
        let err = check(&c, &host).unwrap_err().to_string();
        assert!(err.contains("192.168.50.0/24"), "got: {err}");
        assert!(err.contains("eth1"), "must name the interface: {err}");
    }

    #[test]
    fn two_profiles_with_overlapping_pools_are_refused() {
        let c = cfg(&[
            profile_ini("tcp", 443, "vpn0", "10.9.0.1", "10.9.0.0/24"),
            profile_ini("udp", 8443, "vpn1", "10.9.0.1", "10.9.0.0/24"),
        ]);
        let err = check(&c, &vps_host()).unwrap_err().to_string();
        assert!(err.contains("overlaps profile"), "got: {err}");
    }

    #[test]
    fn distinct_pools_across_profiles_pass() {
        let c = cfg(&[
            profile_ini("tcp", 443, "vpn0", "10.9.0.1", "10.9.0.0/24"),
            profile_ini("udp", 8443, "vpn1", "10.9.1.1", "10.9.1.0/24"),
        ]);
        assert!(check(&c, &vps_host()).is_ok());
    }

    #[test]
    fn own_leftover_tun_is_not_a_collision() {
        // A restart after an unclean stop: vpn0 still carries the profile's own address
        // and connected route. Flagging that would make the server permanently unstartable.
        let (gateways, mut routes) = parse_route_lines("default via 10.0.0.1 dev net0 onlink\n");
        let (_, own) = parse_route_lines("10.9.0.0/24 dev vpn0 proto kernel scope link\n");
        routes.extend(own);
        let mut addrs = parse_addr_lines("2: net0    inet 62.60.248.39/32 scope global net0\n");
        addrs.extend(parse_addr_lines(
            "3: vpn0    inet 10.9.0.1/24 scope global vpn0\n",
        ));
        let host = HostNet {
            addrs,
            gateways,
            routes,
            ..Default::default()
        };
        let c = one("10.9.0.1", "10.9.0.0/24");
        assert!(check(&c, &host).is_ok());
    }

    #[test]
    fn disabled_profile_is_not_checked() {
        let mut ini = profile_ini("tcp", 443, "vpn0", "10.0.0.1", "10.0.0.0/24");
        ini.push_str("enabled = false\n");
        assert!(check(&cfg(&[ini]), &vps_host()).is_ok());
    }

    #[test]
    fn disabled_profile_cannot_hide_a_physical_interface() {
        let active = profile_ini("active", 443, "vpn0", "192.168.50.2", "192.168.50.0/24");
        let mut disabled = profile_ini("disabled", 8443, "eth0", "10.20.0.1", "10.20.0.0/24");
        disabled.push_str("enabled = false\n");
        let (gateways, routes) = parse_route_lines(
            "default via 192.168.1.1 dev eth0\n192.168.50.0/24 dev eth0 scope link\n",
        );
        let host = HostNet {
            addrs: parse_addr_lines("2: eth0 inet 192.168.50.1/24 scope global eth0\n"),
            gateways,
            routes,
            ..Default::default()
        };
        let error = check(&cfg(&[active, disabled]), &host)
            .expect_err("a disabled profile name must not mask the physical eth0")
            .to_string();
        assert!(error.contains("eth0"), "{error}");
    }

    #[test]
    fn empty_host_state_never_blocks() {
        // Fail-open: nothing known about the host ⇒ nothing to collide with.
        let c = one("10.0.0.1", "10.0.0.0/24");
        assert!(check(&c, &HostNet::default()).is_ok());
    }

    #[test]
    fn parses_onlink_default_and_bare_host_routes() {
        let (gws, routes) = parse_route_lines(
            "default via 10.0.0.1 dev net0 onlink\n\
             10.0.0.1 dev net0 scope link\n\
             10.9.0.0/24 dev vpn0 proto kernel scope link src 10.9.0.1\n",
        );
        assert_eq!(gws, vec!["10.0.0.1".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(routes.len(), 2);
        // A prefix-less destination is a /32 host route.
        assert_eq!(routes[0].1, "10.0.0.1/32".parse::<Ipv4Net>().unwrap());
        assert_eq!(routes[0].0, "net0");
    }

    #[test]
    fn parses_typed_routes() {
        let (_, routes) = parse_route_lines(
            "blackhole 10.9.0.0/24 metric 427\n\
             unreachable 10.10.0.0/16 metric 100\n\
             prohibit 192.0.2.5\n",
        );
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].0, "<blackhole>");
        assert_eq!(routes[0].1, "10.9.0.0/24".parse::<Ipv4Net>().unwrap());
        assert_eq!(routes[2].1, "192.0.2.5/32".parse::<Ipv4Net>().unwrap());
    }

    #[test]
    fn skips_loopback_addresses() {
        let a = parse_addr_lines(
            "1: lo    inet 127.0.0.1/8 scope host lo\n\
             2: net0    inet 62.60.248.39/32 scope global net0\n",
        );
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, "net0");
    }

    #[test]
    fn parses_ipv6_addresses_and_both_default_route_forms() {
        let addresses = parse_ipv6_addr_lines(
            "1: lo    inet6 ::1/128 scope host\n\
             2: eth0  inet6 2001:db8::10/64 scope global\n\
             2: eth0  inet6 fe80::10/64 scope link\n",
        );
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].0, "eth0");

        let (gateways, interfaces, routes) = parse_ipv6_route_lines(
            "default via fe80::1 dev eth0 proto ra\n\
             default dev wwan0 metric 2048\n\
             2001:db8:100::/48 dev eth1\n\
             2001:db8::50 dev eth0\n",
        );
        assert_eq!(gateways, vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(interfaces, vec!["eth0", "wwan0"]);
        assert_eq!(routes[0].1, "2001:db8:100::/48".parse().unwrap());
        assert_eq!(routes[1].1, "2001:db8::50/128".parse().unwrap());
    }

    #[test]
    fn ipv6_egress_parser_excludes_unusable_addresses_without_hiding_collisions() {
        let input = "2: eth0@if7 inet6 2606:4700:4700::1111/64 scope global dynamic\n\
                     2: eth0@if7 inet6 2606:4700:4700::2222/64 scope global tentative\n\
                     2: eth0@if7 inet6 2606:4700:4700::3333/64 scope global dadfailed\n\
                     2: eth0@if7 inet6 2606:4700:4700::4444/64 scope global deprecated\n";

        let all = parse_ipv6_addr_lines(input);
        let usable = parse_usable_ipv6_addr_lines(input);
        assert_eq!(all.len(), 4, "collision snapshot must retain every address");
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].0, "eth0");
        assert_eq!(
            usable[0].1,
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn ipv6_route_parser_normalizes_interfaces_and_skips_down_defaults() {
        let (gateways, interfaces, routes) = parse_ipv6_route_lines(
            "default via fe80::1 dev eth0@if7 proto ra\n\
             default dev wwan0 linkdown metric 2048\n\
             default proto static metric 100 \
                 nexthop via fe80::dead dev eth2 dead weight 1 \
                 nexthop via fe80::2 dev eth3@if11 weight 1\n\
             2001:db8:100::/48 dev eth1@if9\n",
        );

        assert_eq!(
            gateways,
            vec![
                "fe80::1".parse::<Ipv6Addr>().unwrap(),
                "fe80::2".parse::<Ipv6Addr>().unwrap()
            ]
        );
        assert_eq!(interfaces, vec!["eth0", "eth3"]);
        assert_eq!(routes[0].0, "eth1");
    }

    #[test]
    fn ipv6_pool_collisions_with_host_and_profiles_are_refused() {
        let mut first = profile_ini("first", 443, "vpn0", "10.9.0.1", "10.9.0.0/24");
        first.push_str(
            "tun.ip_mode = dual\n\
             tun.ipv6_address = fd71:e1:1234:1::1\n\
             pool.ipv6.cidr = fd71:e1:1234:1::/64\n",
        );
        let host = HostNet {
            ipv6_addrs: vec![(
                "eth1".into(),
                "fd71:e1:1234:1::99".parse::<Ipv6Addr>().unwrap(),
            )],
            ..Default::default()
        };
        let error = check(&cfg(&[first.clone()]), &host)
            .unwrap_err()
            .to_string();
        assert!(error.contains("pool.ipv6.cidr"), "got: {error}");
        assert!(error.contains("eth1"), "got: {error}");

        let mut second = profile_ini("second", 8443, "vpn1", "10.9.1.1", "10.9.1.0/24");
        second.push_str(
            "tun.ip_mode = dual\n\
             tun.ipv6_address = fd71:e1:1234:1::2\n\
             pool.ipv6.cidr = fd71:e1:1234:1::/80\n",
        );
        let error = check(&cfg(&[first, second]), &HostNet::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("overlaps profile 'first'"), "got: {error}");
    }

    #[test]
    fn own_leftover_ipv6_tun_is_not_a_collision() {
        let mut profile = profile_ini("dual", 443, "vpn0", "10.9.0.1", "10.9.0.0/24");
        profile.push_str(
            "tun.ip_mode = dual\n\
             tun.ipv6_address = fd71:e1:1234:1::1\n\
             pool.ipv6.cidr = fd71:e1:1234:1::/64\n",
        );
        let host = HostNet {
            ipv6_addrs: vec![(
                "vpn0".into(),
                "fd71:e1:1234:1::1".parse::<Ipv6Addr>().unwrap(),
            )],
            ipv6_routes: vec![(
                "vpn0".into(),
                "fd71:e1:1234:1::/64".parse::<Ipv6Net>().unwrap(),
            )],
            ..Default::default()
        };
        assert!(check(&cfg(&[profile]), &host).is_ok());
    }

    #[test]
    fn ipv6_only_ignores_ipv4_shadow_but_still_checks_ipv6_collisions() {
        let mut profile = profile_ini("v6", 443, "vpn0", "not-an-ipv4-address", "not-an-ipv4-cidr");
        profile.push_str(
            "tun.ip_mode = ipv6\n\
             tun.ipv6_address = fd71:e1:1234:1::1\n\
             pool.ipv6.cidr = fd71:e1:1234:1::/64\n",
        );
        let config = cfg(&[profile]);
        assert!(check(&config, &vps_host()).is_ok());

        let host = HostNet {
            ipv6_addrs: vec![(
                "eth1".into(),
                "fd71:e1:1234:1::99".parse::<Ipv6Addr>().unwrap(),
            )],
            ..Default::default()
        };
        let error = check(&config, &host).unwrap_err().to_string();
        assert!(error.contains("pool.ipv6.cidr"), "got: {error}");
        assert!(error.contains("eth1"), "got: {error}");
    }
}

#[cfg(test)]
#[path = "preflight/snapshot_tests.rs"]
mod snapshot_tests;
