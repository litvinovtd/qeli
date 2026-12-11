//! Strict IPv4 reverse-path validation for encrypted peer traffic on a full tunnel.
//! Unmarked local applications keep their normal route, including when they set
//! the same DSCP. No host route is installed in main, and sysctls stay untouched.
use crate::network_namespace::Namespace;
use crate::state_storage::{journal_file::Opened, state_dir::Directory};
use crate::system_command::Command;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::Ipv4Addr;
#[cfg(feature = "experimental-peer-client")]
use std::net::{IpAddr, SocketAddr};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};
use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(10);
const NFT_READBACK_ATTEMPTS: usize = 4;
const NFT_READBACK_RETRY_DELAY: Duration = Duration::from_millis(20);
const TOS: &str = "0x10";
#[cfg(feature = "experimental-peer-client")]
const DSCP: &str = "0x04";

type Args = Vec<String>;

fn args(words: &[&str]) -> Args {
    words.iter().map(|value| (*value).to_owned()).collect()
}

fn checked(output: Output, command: &str) -> Result<Vec<u8>> {
    ensure!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn selected(value: &Value, id: u32) -> bool {
    value.as_u64() == Some(u64::from(id))
        || value.as_str().and_then(|v| v.parse::<u32>().ok()) == Some(id)
}

#[cfg(feature = "experimental-peer-client")]
fn routes_to_device(routes: &[Value], device: &str) -> bool {
    matches!(routes, [route] if route["dev"].as_str() == Some(device))
}

struct Kernel {
    namespace: Namespace,
}

impl Kernel {
    fn run(&self, tool: &str, args: &[String], until: Instant) -> Result<Vec<u8>> {
        self.namespace.verify()?;
        let output = Command::new(tool).args(args).output_until(until)?;
        checked(output, tool)
    }

    fn ip_rows(&self, selectors: &[&str], until: Instant) -> Result<Vec<Value>> {
        let mut words = args(&["-j", "-N", "-4"]);
        words.extend(args(selectors));
        Ok(serde_json::from_slice(&self.run("ip", &words, until)?)?)
    }

    fn nft(&self, text: &str, until: Instant) -> Result<()> {
        self.run("nft", &[text.to_owned()], until)?;
        Ok(())
    }

    fn nft_rows(&self, selectors: &[&str], until: Instant) -> Result<Vec<Value>> {
        let mut words = args(&["-j", "-a"]);
        words.extend(args(selectors));
        let value: Value = serde_json::from_slice(&self.run("nft", &words, until)?)?;
        let rows = value["nftables"]
            .as_array()
            .context("missing nftables listing")?;
        Ok(rows
            .iter()
            .filter(|row| row.get("metainfo").is_none())
            .cloned()
            .collect())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    local: Ipv4Addr,
    peer: Ipv4Addr,
    local_port: u16,
    udp_port: Option<u16>,
    tcp_port: Option<u16>,
    device: String,
    mark: u32,
    table: u32,
    priority: u32,
    name: String,
}

impl Pair {
    // UDP is an exact tuple. TCP may arrive from a translated port or return
    // to an ephemeral active opener. Keep the known port in either direction.
    fn tuples(&self) -> Vec<(&'static str, Option<u16>, Option<u16>)> {
        let mut tuples = Vec::new();
        if let Some(udp) = self.udp_port {
            tuples.push(("udp", Some(self.local_port), Some(udp)));
        }
        if let Some(tcp) = self.tcp_port {
            tuples.push(("tcp", Some(self.local_port), None));
            tuples.push(("tcp", None, Some(tcp)));
        }
        tuples
    }

    #[cfg(feature = "experimental-peer-client")]
    fn nft_install(&self) -> String {
        let name = &self.name;
        let device = &self.device;
        let mut statements = vec![
            format!("create table ip {name} {{ comment \"{name}\"; }}"),
            format!("add chain ip {name} out {{ type route hook output priority mangle; policy accept; }}"),
            format!("add chain ip {name} incoming {{ type filter hook prerouting priority mangle; policy accept; }}"),
        ];
        for (i, (proto, sport, dport)) in self.tuples().into_iter().enumerate() {
            let ports = |sport: Option<u16>, dport: Option<u16>| {
                let mut terms = Vec::new();
                if let Some(port) = sport {
                    terms.push(format!("{proto} sport {port}"));
                }
                if let Some(port) = dport {
                    terms.push(format!("{proto} dport {port}"));
                }
                terms.join(" ")
            };
            // Some kernels mask precedence bits in IPv4 RPDB TOS selectors.
            // Clear the eight DSCP classes sharing these three route bits on
            // unmarked matching physical-output tuples before route re-evaluation.
            statements.push(format!("add rule ip {name} out oifname \"{device}\" ip saddr {} ip daddr {} meta mark != {} ip dscp {{ 4,12,20,28,36,44,52,60 }} {} ip dscp set 0 comment \"{name}_out{i}\"",
                self.local,self.peer,self.mark,ports(sport,dport)));
            statements.push(format!("add rule ip {name} incoming iifname \"{device}\" ip saddr {} ip daddr {} {} ip dscp set {DSCP} comment \"{name}_in{i}\"",
                self.peer,self.local,ports(dport,sport)));
        }
        statements.join("; ")
    }

    fn rules(&self) -> Vec<Args> {
        self.tuples()
            .into_iter()
            .enumerate()
            .map(|(i, (proto, sport, dport))| {
                let mut rule = args(&[
                    "pref",
                    &(self.priority + i as u32).to_string(),
                    "from",
                    &format!("{}/32", self.local),
                    "to",
                    &format!("{}/32", self.peer),
                    "tos",
                    TOS,
                    "ipproto",
                    proto,
                ]);
                if let Some(port) = sport {
                    rule.extend(args(&["sport", &port.to_string()]));
                }
                if let Some(port) = dport {
                    rule.extend(args(&["dport", &port.to_string()]));
                }
                rule.extend(args(&[
                    "uidrange",
                    "0-0",
                    "lookup",
                    &self.table.to_string(),
                ]));
                rule
            })
            .collect()
    }

    fn route(&self, gateway: Option<Ipv4Addr>) -> Args {
        let mut route = args(&[
            "table",
            &self.table.to_string(),
            &format!("{}/32", self.peer),
        ]);
        if let Some(gw) = gateway {
            route.extend(args(&["via", &gw.to_string()]));
        }
        route.extend(args(&["dev", &self.device]));
        if gateway.is_some() {
            route.push("onlink".to_owned());
        }
        route.extend(args(&["proto", "static", "metric", &self.mark.to_string()]));
        route
    }
}

// Keep the full successful readback, including kernel-assigned object handles.
// Cleanup only removes resources with the same receipt in the captured namespace.
pub(super) struct ReversePath {
    kernel: Kernel,
    pair: Pair,
    route: Args,
    route_attempted: bool,
    route_receipt: Option<Value>,
    attempted_rules: usize,
    rule_receipts: [Option<Value>; 3],
    nft_attempted: bool,
    nft_receipt: Option<Vec<Value>>,
    journal: Option<Journal>,
}

// Kernel-owned abstract sockets release the claim on process death without relying
// on a PID, PID namespace, or a particular clock namespace. This follows the
// existing persistent client-route owner's design.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Scope {
    boot: String,
    netns: u64,
    uid: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    scope: Scope,
    pair: Pair,
    gateway: Option<Ipv4Addr>,
    ifindex: u32,
    route: Option<Value>,
    rules: [Option<Value>; 3],
    nft: Option<Vec<Value>>,
}

struct Journal {
    directory: Arc<Directory>,
    path: PathBuf,
    #[cfg(feature = "experimental-peer-client")]
    scope: Scope,
    #[cfg(feature = "experimental-peer-client")]
    ifindex: u32,
    #[cfg(feature = "experimental-peer-client")]
    gateway: Option<Ipv4Addr>,
    _claim: UnixDatagram,
}

fn ifindex(device: &str) -> Result<u32> {
    let name = std::ffi::CString::new(device)?;
    // SAFETY: name is a live NUL-terminated interface name for the call.
    Ok(unsafe { libc::if_nametoindex(name.as_ptr()) })
}

fn directory_path() -> (u32, PathBuf) {
    // SAFETY: geteuid has no arguments.
    let uid = unsafe { libc::geteuid() };
    (
        uid,
        crate::state_storage::default_state_dir().join(format!("peer-reverse-v1-{uid}")),
    )
}

fn scope(namespace: &Namespace, uid: u32) -> Result<Scope> {
    namespace.verify()?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    ensure!(
        boot.len() == 36 && boot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "invalid boot identity"
    );
    let netns = if namespace.is_single_network() {
        0
    } else {
        crate::network_namespace::cookie()?
            .context("peer recovery requires a network namespace cookie")?
    };
    Ok(Scope { boot, netns, uid })
}

fn verified_directory(path: &std::path::Path, uid: u32) -> Result<Arc<Directory>> {
    let directory = Directory::open(path)?;
    ensure!(
        directory.owner() == uid,
        "peer reverse-path receipt directory has foreign owner"
    );
    Ok(Arc::new(directory))
}

fn claim(name: &str) -> std::io::Result<UnixDatagram> {
    UnixDatagram::bind_addr(&UnixAddr::from_abstract_name(
        format!("qeli.peer.reverse:{name}").as_bytes(),
    )?)
}

fn receipt_name(name: &str) -> Result<String> {
    let token = name
        .strip_prefix("qeli_pr_")
        .context("invalid peer table name")?;
    ensure!(
        token.len() == 16 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid peer table token"
    );
    Ok(format!("peer-{token}.json"))
}

impl Journal {
    #[cfg(feature = "experimental-peer-client")]
    fn new(pair: &Pair, gateway: Option<Ipv4Addr>, namespace: &Namespace) -> Result<Self> {
        let (uid, root) = directory_path();
        let directory = verified_directory(&root, uid)?;
        let scope = scope(namespace, uid)?;
        let path = directory.journal_path(&receipt_name(&pair.name)?)?;
        let claim = claim(&pair.name)?;
        ensure!(
            Opened::open(&path, 64 * 1024)?.is_none(),
            "peer owner token collision"
        );
        let ifindex = ifindex(&pair.device)?;
        ensure!(ifindex != 0, "peer physical interface is unavailable");
        Ok(Self {
            directory,
            path,
            scope,
            ifindex,
            gateway,
            _claim: claim,
        })
    }

    #[cfg(feature = "experimental-peer-client")]
    fn save(&self, owner: &ReversePath) -> Result<()> {
        owner.kernel.namespace.verify()?;
        self.directory.verify()?;
        let saved = Saved {
            scope: self.scope.clone(),
            pair: owner.pair.clone(),
            gateway: self.gateway,
            ifindex: self.ifindex,
            route: owner.route_receipt.clone(),
            rules: owner.rule_receipts.clone(),
            nft: owner.nft_receipt.clone(),
        };
        crate::util::write_atomic_private(&self.path, &serde_json::to_vec(&saved)?)?;
        Ok(())
    }

    fn erase(&self) -> Result<()> {
        self.directory.verify()?;
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                std::fs::File::open(self.path.parent().context("missing journal directory")?)?
                    .sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

impl ReversePath {
    pub(super) fn recover_stale() -> Result<()> {
        let (uid, path) = directory_path();
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(md) => ensure!(md.is_dir(), "peer receipt path is not a trusted directory"),
        }
        let directory = verified_directory(&path, uid)?;
        let anchor = directory.journal_path("anchor")?;
        let until = Instant::now() + BUDGET;
        let mut current_scope = None;
        for item in std::fs::read_dir(anchor.parent().context("missing journal directory")?)? {
            crate::operation_budget::check_until(until)?;
            let name = item?.file_name();
            let Some(name) = name
                .to_str()
                .filter(|n| n.starts_with("peer-") && n.ends_with(".json"))
            else {
                continue;
            };
            let path = directory.journal_path(name)?;
            let Some(file) = Opened::open(&path, 64 * 1024)? else {
                continue;
            };
            if current_scope.is_none() {
                current_scope = Some(scope(&Namespace::capture_client()?, uid)?);
            }
            let scope = current_scope.as_ref().expect("assigned namespace scope");
            let saved: Saved = serde_json::from_slice(&file.read()?)?;
            ensure!(
                name == receipt_name(&saved.pair.name)? && saved.scope.uid == scope.uid,
                "peer receipt identity mismatch"
            );
            if saved.scope.boot != scope.boot {
                // Kernel state vanished at reboot; never apply old receipts on this boot.
                directory.verify()?;
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                continue;
            }
            if saved.scope != *scope {
                continue;
            }
            let claim = match claim(&saved.pair.name) {
                Ok(claim) => claim,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => return Err(error.into()),
            };
            // The old owner may have completed cleanup and released its claim between
            // our initial listing and bind. Check the same private file again.
            let Some(file) = Opened::open(&path, 64 * 1024)? else {
                continue;
            };
            let saved: Saved = serde_json::from_slice(&file.read()?)?;
            ensure!(
                name == receipt_name(&saved.pair.name)? && saved.scope == *scope,
                "peer receipt changed while acquiring ownership"
            );
            let pair = saved.pair;
            ensure!(
                super::killswitch::valid_ifname(&pair.device)
                    && pair.mark != 0
                    && pair.local_port >= 1024
                    && (pair.udp_port.is_some() || pair.tcp_port.is_some())
                    && pair.udp_port.is_none_or(|p| p >= 1024)
                    && pair.tcp_port.is_none_or(|p| p >= 1024)
                    && (0x4000_0000..=0x7fff_ffff).contains(&pair.table)
                    && (22000..30000).contains(&pair.priority),
                "invalid peer recovery scope"
            );
            let route = pair.route(saved.gateway);
            let attempted_rules = pair.tuples().len();
            let journal = Journal {
                directory: directory.clone(),
                path,
                #[cfg(feature = "experimental-peer-client")]
                scope: scope.clone(),
                #[cfg(feature = "experimental-peer-client")]
                ifindex: saved.ifindex,
                #[cfg(feature = "experimental-peer-client")]
                gateway: saved.gateway,
                _claim: claim,
            };
            let mut owner = Self {
                kernel: Kernel {
                    namespace: Namespace::capture_client()?,
                },
                pair,
                route,
                route_attempted: true,
                route_receipt: saved.route,
                attempted_rules,
                rule_receipts: saved.rules,
                nft_attempted: true,
                nft_receipt: saved.nft,
                journal: None,
            };
            // This temporary owner must not retry a refused recovery in Drop.
            if owner.route_readback(until)?.is_some() {
                ensure!(
                    ifindex(&owner.pair.device)? == saved.ifindex,
                    "peer recovery interface was replaced"
                );
            }
            if let Some(live) = owner.nft_snapshot(until)? {
                ensure!(
                    owner.nft_receipt.as_ref().is_none_or(|v| *v == live),
                    "peer recovery nft ownership changed"
                );
            } else if owner.nft_receipt.is_none() {
                ensure!(
                    owner.route_readback(until)?.is_none(),
                    "orphan private route lacks nft owner"
                );
                for i in 0..attempted_rules {
                    ensure!(
                        owner.rule_readback(i, until)?.is_none(),
                        "orphan RPDB rule lacks nft owner"
                    );
                }
            }
            owner.retire(until)?;
            journal.erase()?;
            log::info!(
                "recovered stale peer reverse-path policy {}",
                owner.pair.name
            );
        }
        Ok(())
    }
    #[cfg(feature = "experimental-peer-client")]
    pub(super) fn open(
        local: IpAddr,
        tcp: Option<SocketAddr>,
        udp: Option<SocketAddr>,
        local_port: u16,
        device: &str,
        gateway: Option<&str>,
        mark: u32,
    ) -> Result<Option<Self>> {
        let peer = udp.or(tcp).context("no selected direct protocol")?;
        ensure!(
            tcp.is_none_or(|endpoint| endpoint.ip() == peer.ip()),
            "direct protocol endpoints use different addresses"
        );
        Self::open_inner(
            local,
            peer,
            tcp.map(|endpoint| endpoint.port()),
            udp.map(|endpoint| endpoint.port()),
            local_port,
            device,
            gateway,
            mark,
        )
    }

    #[cfg(feature = "experimental-peer-client")]
    pub(super) fn open_udp(
        local: IpAddr,
        udp_peer: SocketAddr,
        local_port: u16,
        device: &str,
        gateway: Option<&str>,
        mark: u32,
    ) -> Result<Option<Self>> {
        Self::open(
            local,
            None,
            Some(udp_peer),
            local_port,
            device,
            gateway,
            mark,
        )
    }

    #[cfg(feature = "experimental-peer-client")]
    fn open_inner(
        local: IpAddr,
        peer: SocketAddr,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        local_port: u16,
        device: &str,
        gateway: Option<&str>,
        mark: u32,
    ) -> Result<Option<Self>> {
        let (IpAddr::V4(local), SocketAddr::V4(peer)) = (local, peer) else {
            return Ok(None);
        };
        // The interface name is used inside nft syntax and in a procfs pathname.
        ensure!(
            super::killswitch::valid_ifname(device)
                && device != "."
                && device != ".."
                && mark != 0
                && local_port >= 1024
                && peer.port() >= 1024,
            "invalid peer reverse-path parameters"
        );
        let mode = |interface: &str| -> Result<u8> {
            let path = format!("/proc/sys/net/ipv4/conf/{interface}/rp_filter");
            let value = std::fs::read_to_string(path)?.trim().parse::<u8>()?;
            ensure!(value <= 2, "unrecognized reverse-path filter mode");
            Ok(value)
        };
        if mode("all")?.max(mode(device)?) != 1 {
            return Ok(None);
        }
        let kernel = Kernel {
            namespace: Namespace::capture_client()?,
        };
        let until = Instant::now() + BUDGET;
        let remote = *peer.ip();
        let routes = kernel.ip_rows(
            &[
                "route",
                "get",
                &remote.to_string(),
                "from",
                &local.to_string(),
            ],
            until,
        )?;
        if routes_to_device(&routes, device) {
            return Ok(None);
        }
        let gateway = gateway.map(str::parse::<Ipv4Addr>).transpose()?;
        let table = 0x4000_0000 | (rand::random::<u32>() & 0x3fff_ffff);
        let priority = 22000 + rand::random::<u32>() % 8000;
        let pair = Pair {
            local,
            peer: remote,
            local_port,
            udp_port,
            tcp_port,
            device: device.to_owned(),
            mark,
            table,
            priority,
            name: format!("qeli_pr_{:016x}", rand::random::<u64>()),
        };
        let rules = kernel.ip_rows(&["rule", "show"], until)?;
        ensure!(
            !rules.iter().any(|r| selected(&r["table"], table)
                || (priority..priority + 3).any(|p| selected(&r["priority"], p))),
            "peer rule priority or table is occupied"
        );
        ensure!(
            !kernel
                .ip_rows(&["route", "show", "table", "all"], until)?
                .iter()
                .any(|r| selected(&r["table"], table)),
            "peer routing table is occupied"
        );
        let route = pair.route(gateway);
        let journal = Journal::new(&pair, gateway, &kernel.namespace)?;
        let mut owner = Self {
            kernel,
            pair,
            route,
            route_attempted: false,
            route_receipt: None,
            attempted_rules: 0,
            rule_receipts: Default::default(),
            nft_attempted: false,
            nft_receipt: None,
            journal: Some(journal),
        };
        // Write the intent before the first kernel transaction. A crash during
        // setup can only leave objects with this exact reserved tuple/token.
        owner
            .journal
            .as_ref()
            .expect("assigned journal")
            .save(&owner)?;
        // Install the OUTPUT reroute protection atomically with the input marker
        // before any RPDB entry can select the physical path.
        owner.nft_attempted = true;
        owner.kernel.nft(&owner.pair.nft_install(), until)?;
        let receipt = owner
            .nft_snapshot(until)?
            .context("missing peer nft table after creation")?;
        owner.nft_receipt = Some(receipt);
        owner.route_attempted = true;
        owner.change_ip("route", "add", &owner.route, until)?;
        owner.route_receipt = Some(
            owner
                .route_readback(until)?
                .context("missing private peer route after creation")?,
        );
        for (i, rule) in owner.pair.rules().iter().enumerate() {
            owner.attempted_rules = i + 1;
            owner.change_ip("rule", "add", rule, until)?;
            owner.rule_receipts[i] = Some(
                owner
                    .rule_readback(i, until)?
                    .context("missing peer routing rule after creation")?,
            );
        }
        owner
            .journal
            .as_ref()
            .expect("assigned journal")
            .save(&owner)?;
        Ok(Some(owner))
    }

    fn change_ip(
        &self,
        what: &str,
        action: &str,
        selector: &[String],
        until: Instant,
    ) -> Result<()> {
        let mut words = args(&["-4", what, action]);
        words.extend_from_slice(selector);
        self.kernel.run("ip", &words, until)?;
        Ok(())
    }

    fn route_readback(&self, until: Instant) -> Result<Option<Value>> {
        let host = self.pair.peer.to_string();
        let mut routes = self
            .kernel
            .ip_rows(&["route", "show", "table", "all"], until)?
            .into_iter()
            .filter(|r| {
                selected(&r["table"], self.pair.table)
                    && r["dst"]
                        .as_str()
                        .is_some_and(|s| s.trim_end_matches("/32") == host)
                    && selected(&r["metric"], self.pair.mark)
            });
        let first = routes.next();
        ensure!(routes.next().is_none(), "ambiguous private peer host route");
        Ok(first)
    }

    fn rule_readback(&self, index: usize, until: Instant) -> Result<Option<Value>> {
        let priority = self.pair.priority + index as u32;
        let mut rules = self
            .kernel
            .ip_rows(&["rule", "show", "pref", &priority.to_string()], until)?
            .into_iter()
            .filter(|r| {
                selected(&r["priority"], priority) && selected(&r["table"], self.pair.table)
            });
        let first = rules.next();
        ensure!(rules.next().is_none(), "ambiguous private peer RPDB rule");
        Ok(first)
    }

    fn nft_snapshot(&self, until: Instant) -> Result<Option<Vec<Value>>> {
        let name = self.pair.name.as_str();
        if !self
            .kernel
            .nft_rows(&["list", "tables"], until)?
            .iter()
            .any(|r| r["table"]["family"] == "ip" && r["table"]["name"] == name)
        {
            return Ok(None);
        }
        // A dump taken during concurrent peer cleanup can omit rows. A new
        // dump must still pass every shape check and match the saved receipt
        // before any rules are removed.
        let expected_rows = 3 + 2 * self.pair.tuples().len();
        let owned_shape = |rows: &[Value]| {
            rows.len() == expected_rows && rows.iter().any(|r| r["table"]["comment"] == name)
        };
        let mut rows = self
            .kernel
            .nft_rows(&["list", "table", "ip", name], until)?;
        for _ in 1..NFT_READBACK_ATTEMPTS {
            if owned_shape(&rows) {
                break;
            }
            let until = crate::operation_budget::limit(until);
            crate::operation_budget::check_until(until)?;
            std::thread::sleep(
                NFT_READBACK_RETRY_DELAY.min(until.saturating_duration_since(Instant::now())),
            );
            rows = self
                .kernel
                .nft_rows(&["list", "table", "ip", name], until)?;
        }
        ensure!(
            owned_shape(&rows),
            "peer nft table has unexpected ownership or contents"
        );
        for (chain, prefix) in [("incoming", "in"), ("out", "out")] {
            ensure!(
                rows.iter()
                    .any(|r| r["chain"]["name"] == chain && r["chain"]["table"] == name),
                "missing peer nft chain"
            );
            for i in 0..self.pair.tuples().len() {
                let comment = format!("{name}_{prefix}{i}");
                ensure!(
                    rows.iter().any(|r| r["rule"]["chain"] == chain
                        && r["rule"]["comment"].as_str() == Some(comment.as_str())
                        && r["rule"]["handle"].as_u64().is_some()),
                    "missing peer nft rule"
                );
            }
        }
        Ok(Some(rows))
    }

    fn retire(&mut self, until: Instant) -> Result<()> {
        self.kernel.namespace.verify()?;
        // Delete exact RPDB matches first. If ownership or cleanup is uncertain,
        // the output guard stays installed so no unmarked socket gains a route.
        let rules = self.pair.rules();
        for i in (0..self.attempted_rules).rev() {
            if let Some(current) = self.rule_readback(i, until)? {
                ensure!(
                    self.rule_receipts[i]
                        .as_ref()
                        .is_none_or(|saved| *saved == current),
                    "peer routing rule was replaced"
                );
                self.change_ip("rule", "del", &rules[i], until)?;
                ensure!(
                    self.rule_readback(i, until)?.is_none(),
                    "peer RPDB rule still present"
                );
            }
            self.attempted_rules = i;
        }
        if self.route_attempted {
            if let Some(current) = self.route_readback(until)? {
                ensure!(
                    self.route_receipt
                        .as_ref()
                        .is_none_or(|saved| *saved == current),
                    "private peer host route was replaced"
                );
                self.change_ip("route", "del", &self.route, until)?;
                ensure!(
                    self.route_readback(until)?.is_none(),
                    "private peer host route still present"
                );
            }
            self.route_attempted = false;
        }
        if self.nft_attempted {
            if let Some(rows) = self.nft_snapshot(until)? {
                ensure!(
                    self.nft_receipt.as_ref().is_none_or(|saved| rows == *saved),
                    "peer nft table was modified; preserving it"
                );
                let name = &self.pair.name;
                let mut commands = Vec::new();
                for r in rows.iter().filter_map(|row| row.get("rule")) {
                    let chain = r["chain"].as_str().context("missing rule chain")?;
                    let handle = r["handle"].as_u64().context("missing rule handle")?;
                    commands.push(format!("delete rule ip {name} {chain} handle {handle}"));
                }
                commands.push(format!("delete chain ip {name} incoming"));
                commands.push(format!("delete chain ip {name} out"));
                commands.push(format!("delete table ip {name}"));
                self.kernel.nft(&commands.join("; "), until)?;
            }
            self.nft_attempted = false;
        }
        Ok(())
    }
}

impl Drop for ReversePath {
    fn drop(&mut self) {
        let Some(journal) = self.journal.take() else {
            return;
        };
        if let Err(error) = self
            .retire(Instant::now() + BUDGET)
            .and_then(|()| journal.erase())
        {
            log::warn!(
                "peer reverse-path cleanup {} table {}: {error:#}",
                self.pair.name,
                self.pair.table
            );
        }
    }
}

#[cfg(all(test, feature = "experimental-peer-client"))]
mod tests {
    use super::*;

    fn pair() -> Pair {
        Pair {
            local: "192.0.2.2".parse().unwrap(),
            peer: "198.51.100.2".parse().unwrap(),
            local_port: 45444,
            udp_port: Some(47333),
            tcp_port: Some(45445),
            device: "wan".into(),
            mark: 458912,
            table: 1100000000,
            priority: 25200,
            name: "qeli_pr_0000000000000101".into(),
        }
    }

    #[test]
    fn peer_reverse_rules_limit_each_family_of_transport_tuples() {
        let p = pair();
        let rules: Vec<_> = p.rules().iter().map(|r| r.join(" ")).collect();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains("ipproto udp sport 45444 dport 47333 uidrange 0-0"));
        assert!(rules[1].contains("ipproto tcp sport 45444 uidrange 0-0"));
        assert!(rules[2].contains("ipproto tcp dport 45445 uidrange 0-0"));
        for rule in rules {
            assert!(rule.contains("from 192.0.2.2/32 to 198.51.100.2/32 tos 0x10"));
            assert!(rule.ends_with("lookup 1100000000"));
        }
        let nft = p.nft_install();
        assert!(nft.contains("udp sport 47333 udp dport 45444 ip dscp set 0x04"));
        assert_eq!(
            nft.matches("meta mark != 458912 ip dscp { 4,12,20,28,36,44,52,60 }")
                .count(),
            3
        );
        let mut udp = p;
        udp.tcp_port = None;
        assert_eq!(udp.rules().len(), 1);
        assert!(!udp.nft_install().contains("tcp "));
    }

    #[test]
    fn peer_nft_rechecks_incomplete_dump_and_refuses_persistent_ownership_mismatch() {
        use crate::system_command::test_support::{arguments, with_commands, Action};
        use serde_json::json;
        use std::{cell::Cell, os::unix::process::ExitStatusExt, rc::Rc};

        let pair = pair();
        let name = pair.name.clone();
        let table = json!({"table": {"name": name, "family": "ip", "comment": name, "handle": 10}});
        let mut complete = vec![table.clone()];
        for (chain, prefix) in [("incoming", "in"), ("out", "out")] {
            complete.push(json!({"chain": {"name": chain, "table": name}}));
            for i in 0..3 {
                complete.push(
                    json!({"rule": {"chain": chain, "comment": format!("{name}_{prefix}{i}"),
                                             "handle": i + 2}}),
                );
            }
        }
        let owner = ReversePath {
            kernel: Kernel {
                namespace: Namespace::capture_client().unwrap(),
            },
            pair,
            route: Vec::new(),
            route_attempted: false,
            route_receipt: None,
            attempted_rules: 0,
            rule_receipts: Default::default(),
            nft_attempted: true,
            nft_receipt: Some(complete.clone()),
            journal: None,
        };
        for persistent in [false, true] {
            let calls = Rc::new(Cell::new(0));
            let observed = calls.clone();
            let name = name.clone();
            let table = table.clone();
            let complete = complete.clone();
            let result = with_commands(
                move |cmd| {
                    assert_eq!(cmd.get_program(), "nft");
                    let args = arguments(cmd);
                    let rows = if args == ["-j", "-a", "list", "tables"] {
                        vec![table.clone()]
                    } else {
                        assert_eq!(args, ["-j", "-a", "list", "table", "ip", &name]);
                        let attempt = observed.get();
                        observed.set(attempt + 1);
                        if persistent {
                            let mut rows = complete.clone();
                            rows[0]["table"]["comment"] = json!("unexpected owner");
                            rows
                        } else if attempt == 0 {
                            vec![table.clone()]
                        } else {
                            complete.clone()
                        }
                    };
                    Action::Reply(Ok(Output {
                        status: std::process::ExitStatus::from_raw(0),
                        stdout: serde_json::to_vec(&json!({"nftables": rows})).unwrap(),
                        stderr: Vec::new(),
                    }))
                },
                || owner.nft_snapshot(Instant::now() + BUDGET),
            );
            if persistent {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("unexpected ownership"));
                assert_eq!(calls.get(), NFT_READBACK_ATTEMPTS);
            } else {
                assert_eq!(result.unwrap(), owner.nft_receipt);
                assert_eq!(calls.get(), 2);
            }
        }
    }
}
