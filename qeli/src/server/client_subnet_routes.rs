//! Batch host-route changes for a profile's admitted client prefixes.
//!
//! The caller holds profile admission while ownership is checked and changes
//! are verified. The session table lock must be released before calling here.

use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const METRIC: u32 = 42760;
const IP_TIMEOUT: Duration = Duration::from_secs(2);
const INVENTORY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ROUTE_ROW_BYTES: usize = 1024 * 1024;
const MAX_IP_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct HostRoute {
    dst: String,
    dev: Option<String>,
    metric: Option<u32>,
    #[serde(rename = "type")]
    kind: Option<String>,
    protocol: Option<String>,
    scope: Option<String>,
    #[serde(flatten)]
    attributes: BTreeMap<String, serde_json::Value>,
}

impl HostRoute {
    fn owned(&self, family: &str, tun: &str) -> bool {
        self.may_match_delete(family, tun)
            && self.dev.as_deref() == Some(tun)
            && (family != "-4" || matches!(self.scope.as_deref(), Some("253" | "link")))
            && ["gateway", "via", "nexthops", "nhid", "from", "encap", "tos"]
                .iter()
                .all(|attribute| !self.attributes.contains_key(*attribute))
    }

    /// Keep a foreign route if the available selectors cannot distinguish it.
    /// Multipath and nexthop objects can refer to our device indirectly.
    fn may_match_delete(&self, family: &str, tun: &str) -> bool {
        self.metric == Some(METRIC)
            && self.kind.as_deref().is_none_or(|kind| kind == "unicast")
            // ip omits the default boot protocol from its JSON listing.
            && self.protocol.as_deref().is_none_or(|proto| matches!(proto, "3" | "boot"))
            && (family != "-4" || self.scope.as_deref().is_none_or(|scope| matches!(scope, "253" | "link")))
            && (self.dev.as_deref().is_none_or(|dev| dev == tun)
                || self.attributes.contains_key("nexthops")
                || self.attributes.contains_key("nhid"))
    }
}

fn destination(raw: &str) -> Result<IpNet> {
    Ok(if raw.contains('/') {
        raw.parse::<IpNet>()?.trunc()
    } else {
        IpNet::from(raw.parse::<IpAddr>()?)
    })
}

async fn read_output(pipe: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    pipe.take(MAX_IP_OUTPUT_BYTES + 1)
        .read_to_end(&mut buffer)
        .await?;
    if buffer.len() as u64 > MAX_IP_OUTPUT_BYTES {
        return Err(std::io::Error::other("ip output exceeds 16 MiB"));
    }
    Ok(buffer)
}

async fn ip(family: &str, args: &[&str], batch: Option<&str>, budget: Duration) -> Result<Vec<u8>> {
    let mut command = Command::new("ip");
    command
        .args([family])
        .args(args)
        .stdin(if batch.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let operation = format!("ip {family} {}", args.join(" "));
    ensure!(!budget.is_zero(), "{operation} timed out");
    let mut child = command.spawn().with_context(|| operation.clone())?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().expect("piped ip stdout");
    let stderr = child.stderr.take().expect("piped ip stderr");
    let output = tokio::time::timeout(budget, async {
        let write = async move {
            if let Some(mut stdin) = stdin {
                if let Err(error) = stdin
                    .write_all(batch.expect("batch stdin").as_bytes())
                    .await
                {
                    if error.kind() != std::io::ErrorKind::BrokenPipe {
                        return Err(error);
                    }
                    return Ok(false);
                }
            }
            Ok(true)
        };
        // Read output while feeding stdin. On early ip failure, prefer its
        // diagnostic over the secondary broken pipe on the input side.
        let (status, stdout, stderr, written) = tokio::try_join!(
            child.wait(),
            read_output(stdout),
            read_output(stderr),
            write
        )?;
        if status.success() && !written {
            return Err(std::io::Error::other("ip did not read the full batch"));
        }
        Ok::<_, std::io::Error>((status, stdout, stderr))
    })
    .await
    .with_context(|| format!("{operation} timed out"))
    .and_then(|output| output.with_context(|| operation.clone()));
    let (status, stdout, stderr) = match output {
        Ok(output) => output,
        Err(error) => {
            // Stop the batch before giving the caller a chance to roll it back.
            let _ = child.start_kill();
            if !tokio::time::timeout(IP_TIMEOUT, child.wait())
                .await
                .is_ok_and(|result| result.is_ok())
            {
                return Err(error.context("ip did not exit after cancellation"));
            }
            return Err(error);
        }
    };
    if !status.success() {
        bail!("{operation}: {}", String::from_utf8_lossy(&stderr).trim());
    }
    Ok(stdout)
}

#[derive(Default)]
struct Ownership {
    has_owned: bool,
    has_foreign: bool,
    ambiguous_delete: bool,
}

impl Ownership {
    fn deletable(&self) -> bool {
        self.has_owned && !self.ambiguous_delete
    }
}

fn inventory_selector(wanted: &BTreeSet<IpNet>) -> Option<(&'static str, IpNet)> {
    let first = *wanted.first()?;
    if wanted.len() == 1 {
        return Some(("exact", first));
    }
    let prefix = wanted.iter().fold(first.prefix_len(), |prefix, net| {
        let shared_bits = match (first.network(), net.network()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
            _ => 0,
        } as u8;
        prefix.min(net.prefix_len()).min(shared_bits)
    });
    // For disjoint prefixes a single streaming dump avoids one full kernel
    // route walk per prefix. Otherwise ask ip to filter the common subtree.
    (prefix > 0).then(|| {
        (
            "root",
            IpNet::new(first.network(), prefix)
                .expect("valid family prefix")
                .trunc(),
        )
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum InventoryState {
    #[default]
    Start,
    First,
    Row,
    Separator,
    End,
}

/// ip prints a JSON array, potentially on a single line. Deserialize one row
/// at a time and retain only an unfinished row across reads.
#[derive(Default)]
struct InventoryRows {
    buffer: Vec<u8>,
    state: InventoryState,
}

impl InventoryRows {
    fn push(&mut self, data: &[u8], mut visit: impl FnMut(HostRoute) -> Result<()>) -> Result<()> {
        self.buffer.extend_from_slice(data);
        let mut offset = 0;
        while offset < self.buffer.len() {
            let byte = self.buffer[offset];
            if byte.is_ascii_whitespace() {
                offset += 1;
                continue;
            }
            match self.state {
                InventoryState::Start if byte == b'[' => self.state = InventoryState::First,
                InventoryState::First | InventoryState::Separator if byte == b']' => {
                    self.state = InventoryState::End;
                }
                InventoryState::Separator if byte == b',' => self.state = InventoryState::Row,
                InventoryState::First | InventoryState::Row if byte == b'{' => {
                    let mut stream = serde_json::Deserializer::from_slice(&self.buffer[offset..])
                        .into_iter::<HostRoute>();
                    match stream.next().expect("nonempty route row") {
                        Ok(row) => {
                            ensure!(
                                stream.byte_offset() <= MAX_ROUTE_ROW_BYTES,
                                "ip route row exceeds 1 MiB"
                            );
                            visit(row)?;
                            offset += stream.byte_offset();
                            self.state = InventoryState::Separator;
                            continue;
                        }
                        Err(error) if error.is_eof() => break,
                        Err(error) => return Err(error).context("invalid ip route row"),
                    }
                }
                _ => bail!("invalid ip route inventory JSON array"),
            }
            offset += 1;
        }
        self.buffer.drain(..offset);
        ensure!(
            self.buffer.len() <= MAX_ROUTE_ROW_BYTES,
            "ip route row exceeds 1 MiB"
        );
        Ok(())
    }
}

async fn read_inventory(
    mut stdout: impl AsyncRead + Unpin,
    family: &str,
    wanted: &BTreeSet<IpNet>,
    tun: &str,
) -> Result<BTreeMap<IpNet, Ownership>> {
    let mut buffer = [0; 16 * 1024];
    let mut rows = InventoryRows::default();
    let mut routes = BTreeMap::<_, Ownership>::new();
    loop {
        let length = stdout.read(&mut buffer).await?;
        if length == 0 {
            break;
        }
        rows.push(&buffer[..length], |row| {
            if row.dst != "default" {
                let prefix =
                    destination(&row.dst).context("invalid destination returned by ip route")?;
                if wanted.contains(&prefix) {
                    let ownership = routes.entry(prefix).or_default();
                    if row.owned(family, tun) {
                        ownership.has_owned = true;
                    } else {
                        ownership.has_foreign = true;
                        ownership.ambiguous_delete |= row.may_match_delete(family, tun);
                    }
                }
            }
            Ok(())
        })?;
    }
    ensure!(
        rows.state == InventoryState::End,
        "incomplete ip route inventory"
    );
    Ok(routes)
}

async fn inventory(
    family: &str,
    wanted: &BTreeSet<IpNet>,
    tun: &str,
) -> Result<BTreeMap<IpNet, Ownership>> {
    let mut command = Command::new("ip");
    command
        .args([family, "-j", "-N", "route", "show", "table", "main"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some((filter, prefix)) = inventory_selector(wanted) {
        command.arg(filter).arg(prefix.to_string());
    }
    let mut child = command.spawn().context("start ip route inventory")?;
    let stdout = child.stdout.take().expect("piped ip stdout");
    let stderr = child.stderr.take().expect("piped ip stderr");
    let (status, routes, stderr) = tokio::time::timeout(INVENTORY_TIMEOUT, async {
        tokio::try_join!(
            async { Ok::<_, anyhow::Error>(child.wait().await?) },
            read_inventory(stdout, family, wanted, tun),
            async { Ok::<_, anyhow::Error>(read_output(stderr).await?) },
        )
    })
    .await
    .context("ip route inventory timed out")??;
    ensure!(
        status.success(),
        "ip route inventory: {}",
        String::from_utf8_lossy(&stderr).trim()
    );
    Ok(routes)
}

async fn change(family: &str, add: bool, prefixes: &BTreeSet<IpNet>, tun: &str) -> Result<()> {
    use std::fmt::Write as _;
    if prefixes.is_empty() {
        return Ok(());
    }
    let action = if add { "add" } else { "del" };
    let metric = METRIC.to_string();
    let mut selector = vec!["dev", tun, "proto", "boot", "metric", metric.as_str()];
    if family == "-4" {
        selector.extend(["scope", "link"]);
    }
    if tun.contains(['\'', '"', '\\', '#']) || tun.chars().any(char::is_whitespace) {
        // ip's batch parser treats these characters as syntax. Existing devices
        // with such names keep literal argv handling and the same time budget.
        let deadline = tokio::time::Instant::now() + IP_TIMEOUT;
        let mut first_error = None;
        for prefix in prefixes {
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                bail!("host route {action} timed out on device {tun}");
            }
            let cidr = prefix.to_string();
            let mut args = vec!["route", action, "unicast", &cidr];
            args.extend(&selector);
            if let Err(error) = ip(family, &args, None, budget).await {
                if add {
                    return Err(error);
                }
                first_error.get_or_insert(error);
            }
        }
        return first_error.map_or(Ok(()), Err);
    }
    let mut lines = String::new();
    for prefix in prefixes {
        writeln!(
            lines,
            "route {action} unicast {prefix} {}",
            selector.join(" ")
        )
        .expect("format route batch");
    }
    let args: &[&str] = if add {
        &["-batch", "-"]
    } else {
        &["-force", "-batch", "-"]
    };
    ip(family, args, Some(&lines), IP_TIMEOUT).await?;
    Ok(())
}

async fn remove_owned(family: &str, wanted: &BTreeSet<IpNet>, tun: &str) -> Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    let before = inventory(family, wanted, tun).await?;
    let owned = before
        .iter()
        .filter_map(|(&prefix, route)| route.deletable().then_some(prefix))
        .collect::<BTreeSet<_>>();
    if before.values().all(|route| !route.has_owned) {
        return Ok(());
    }
    let removed = change(family, false, &owned, tun).await;
    let after = inventory(family, wanted, tun).await?;
    if after.values().all(|ownership| !ownership.has_owned) {
        return Ok(());
    }
    removed?;
    bail!("owned {family} host routes remain after cleanup on {tun}")
}

async fn install(family: &str, wanted: &BTreeSet<IpNet>, tun: &str) -> Result<BTreeSet<IpNet>> {
    let before = inventory(family, wanted, tun).await?;
    if let Some((&prefix, _)) = before.iter().find(|(_, ownership)| ownership.has_foreign) {
        bail!("refusing to replace or adopt unowned host route for {prefix}");
    }
    let pending = wanted
        .iter()
        .filter(|prefix| !before.contains_key(prefix))
        .copied()
        .collect();
    let result = async {
        change(family, true, &pending, tun).await?;
        let after = inventory(family, wanted, tun).await?;
        for prefix in wanted {
            ensure!(
                after
                    .get(prefix)
                    .is_some_and(|ownership| ownership.has_owned && !ownership.has_foreign),
                "host route ownership changed for {prefix}"
            );
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        return Err(rollback(family, &pending, tun, error).await);
    }
    Ok(pending)
}

async fn rollback(
    family: &str,
    pending: &BTreeSet<IpNet>,
    tun: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    // ip -batch may have committed only part of the list. Delete the tentative
    // prefixes using the original route selectors, then confirm none of our
    // routes remains. Routes adopted from before this operation are excluded.
    match remove_owned(family, pending, tun).await {
        Ok(()) => error,
        Err(cleanup) => anyhow!("{error:#}; rollback of {family} routes failed: {cleanup:#}"),
    }
}

pub(super) async fn program(add: bool, cidrs: &[String], tun: &str) -> Result<()> {
    let mut families = [BTreeSet::new(), BTreeSet::new()];
    for cidr in cidrs {
        let net = destination(cidr)?;
        // Defaults are exit-node entries in SessionMap, never host routes.
        if net.prefix_len() != 0 {
            families[usize::from(matches!(net, IpNet::V6(_)))].insert(net);
        }
    }
    if families.iter().all(BTreeSet::is_empty) {
        return Ok(());
    }
    ensure!(!tun.is_empty(), "host route update requires a device name");
    let [v4, v6] = &families;
    if !add {
        let a = remove_owned("-4", v4, tun).await;
        let b = remove_owned("-6", v6, tun).await;
        return a.and(b);
    }
    let mut added_v4 = BTreeSet::new();
    if !v4.is_empty() {
        added_v4 = install("-4", v4, tun).await?;
    }
    if !v6.is_empty() {
        if let Err(error) = install("-6", v6, tun).await {
            return Err(rollback("-4", &added_v4, tun, error).await);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exit_defaults_never_reach_kernel_route_commands() {
        let defaults = ["0.0.0.0/0".into(), "::/0".into()];
        // An invalid interface would fail before the first command for any host route.
        program(true, &defaults, "").await.unwrap();
        program(false, &defaults, "").await.unwrap();
        assert!(program(true, &["0.0.0.0/1".into()], "").await.is_err());
        assert!(program(true, &["not-an-ip/0".into()], "").await.is_err());
    }

    #[test]
    fn inventory_filters_exactly_or_uses_the_smallest_common_subtree() {
        let net = |text| destination(text).unwrap();
        let wanted = BTreeSet::from([net("10.2.3.4")]);
        assert_eq!(
            inventory_selector(&wanted),
            Some(("exact", net("10.2.3.4/32")))
        );
        let wanted = BTreeSet::from([net("10.2.3.0/25"), net("10.2.2.0/24")]);
        assert_eq!(
            inventory_selector(&wanted),
            Some(("root", net("10.2.2.0/23")))
        );
        let wanted = BTreeSet::from([net("2001:db8:20::8"), net("2001:db8:20::/64")]);
        assert_eq!(
            inventory_selector(&wanted),
            Some(("root", net("2001:db8:20::/64")))
        );
        let wanted = BTreeSet::from([net("10.0.0.0/24"), net("192.0.2.0/24")]);
        assert_eq!(inventory_selector(&wanted), None);
    }

    #[tokio::test]
    async fn cleanup_keeps_foreign_routes_and_rejects_ambiguous_selectors() {
        let wanted = BTreeSet::from([destination("198.51.100.0/24").unwrap()]);
        let own = r#"{"dst":"198.51.100.0/24","dev":"vpn0","scope":"253","metric":42760}"#;
        for (foreign, deletable) in [
            (
                r#"{"dst":"198.51.100.0/24","dev":"eth0","scope":"253","metric":50000,"protocol":"4"}"#,
                true,
            ),
            (
                r#"{"dst":"198.51.100.0/24","dev":"eth0","scope":"253","metric":42760}"#,
                true,
            ),
            (
                r#"{"dst":"198.51.100.0/24","dev":"vpn0","scope":"253","metric":42760,"nhid":1}"#,
                false,
            ),
            (
                r#"{"dst":"198.51.100.0/24","scope":"253","metric":42760,"nexthops":[{"dev":"vpn0"}]}"#,
                false,
            ),
        ] {
            let data = format!("[{own},{foreign}]");
            let routes = read_inventory(data.as_bytes(), "-4", &wanted, "vpn0")
                .await
                .unwrap();
            let state = routes.values().next().unwrap();
            assert!(state.has_owned && state.has_foreign);
            assert_eq!(state.deletable(), deletable, "{foreign}");
        }
    }

    #[tokio::test]
    async fn inventory_finds_the_wanted_route_after_more_than_sixteen_mib() {
        let target = destination("198.51.100.0/24").unwrap();
        let wanted = BTreeSet::from([target]);
        let (reader, mut writer) = tokio::io::duplex(8192);
        let send = async move {
            writer.write_all(b"[").await.unwrap();
            let row = format!(
                r#"{{"dst":"192.0.2.0/24","padding":"{}"}},"#,
                "x".repeat(8192)
            );
            for _ in 0..2048 {
                writer.write_all(row.as_bytes()).await.unwrap();
            }
            writer
                .write_all(
                    br#"{"dst":"198.51.100.0/24","dev":"vpn0","scope":"253","metric":42760}]"#,
                )
                .await
                .unwrap();
        };
        let (routes, ()) = tokio::join!(read_inventory(reader, "-4", &wanted, "vpn0"), send);
        let routes = routes.unwrap();
        assert_eq!(routes.len(), 1);
        assert!(routes[&target].deletable());
    }

    #[tokio::test]
    async fn inventory_rejects_a_truncated_or_malformed_array() {
        let wanted = BTreeSet::from([destination("198.51.100.0/24").unwrap()]);
        for bytes in [
            &b"[{\"dst\":\"198.51.100.0/24\"}"[..],
            &b"[{\"dst\":\"198.51.100.0/24\"},]"[..],
            &b"[]{\"dst\":\"198.51.100.0/24\"}"[..],
        ] {
            assert!(read_inventory(bytes, "-4", &wanted, "vpn0").await.is_err());
        }
    }

    #[test]
    fn exact_routes_preserve_host_prefixes_and_ownership() {
        assert_eq!(destination("10.9.0.2").unwrap().to_string(), "10.9.0.2/32");
        assert_eq!(
            destination("2001:db8::1").unwrap().to_string(),
            "2001:db8::1/128"
        );
        let owned = |extra| {
            let row =
                format!(r#"{{"dst":"10.9.0.2","dev":"vpn0","metric":42760,"scope":"253"{extra}}}"#);
            serde_json::from_str::<HostRoute>(&row)
                .unwrap()
                .owned("-4", "vpn0")
        };
        assert!(owned(""));
        assert!(owned(r#","protocol":"3""#));
        assert!(!owned(r#","protocol":"4""#));
        assert!(!owned(r#","gateway":"10.9.0.1""#));
        assert!(!owned(r#","nhid":1"#));
        assert!(!owned(r#","type":"blackhole""#));
    }
}
