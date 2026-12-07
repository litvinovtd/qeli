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
const MAX_IP_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct HostRoute {
    dst: String,
    dev: Option<String>,
    metric: Option<u32>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(flatten)]
    attributes: BTreeMap<String, serde_json::Value>,
}

impl HostRoute {
    fn owned(&self, tun: &str) -> bool {
        self.dev.as_deref() == Some(tun)
            && self.metric == Some(METRIC)
            && self.kind.as_deref().is_none_or(|kind| kind == "unicast")
            && ["gateway", "via", "nexthops", "nhid", "from", "encap", "tos"]
                .iter()
                .all(|attribute| !self.attributes.contains_key(*attribute))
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
}

async fn inventory(
    family: &str,
    wanted: &BTreeSet<IpNet>,
    tun: &str,
) -> Result<BTreeMap<IpNet, Ownership>> {
    let output = ip(
        family,
        &["-j", "route", "show", "table", "main"],
        None,
        IP_TIMEOUT,
    )
    .await?;
    let mut routes = BTreeMap::<_, Ownership>::new();
    for row in serde_json::from_slice::<Vec<HostRoute>>(&output)? {
        if row.dst == "default" {
            continue;
        }
        let prefix = destination(&row.dst).context("invalid destination returned by ip route")?;
        if wanted.contains(&prefix) {
            let ownership = routes.entry(prefix).or_default();
            if row.owned(tun) {
                ownership.has_owned = true;
            } else {
                ownership.has_foreign = true;
            }
        }
    }
    Ok(routes)
}

async fn change(family: &str, add: bool, prefixes: &BTreeSet<IpNet>, tun: &str) -> Result<()> {
    use std::fmt::Write as _;
    if prefixes.is_empty() {
        return Ok(());
    }
    let action = if add { "add" } else { "del" };
    if tun.contains(['\'', '"', '\\', '#']) || tun.chars().any(char::is_whitespace) {
        // ip's batch parser treats these characters as syntax. Existing devices
        // with such names keep literal argv handling and the same time budget.
        let deadline = tokio::time::Instant::now() + IP_TIMEOUT;
        let mut first_error = None;
        let metric = METRIC.to_string();
        for prefix in prefixes {
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                bail!("host route {action} timed out on device {tun}");
            }
            let cidr = prefix.to_string();
            if let Err(error) = ip(
                family,
                &["route", action, &cidr, "dev", tun, "metric", &metric],
                None,
                budget,
            )
            .await
            {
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
        writeln!(lines, "route {action} {prefix} dev {tun} metric {METRIC}")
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
    // prefixes using the same device and metric, then confirm none of our
    // routes remains. Routes adopted from before this operation are excluded.
    let cleanup = change(family, false, pending, tun).await;
    if cleanup.is_ok()
        || inventory(family, pending, tun)
            .await
            .is_ok_and(|routes| routes.values().all(|ownership| !ownership.has_owned))
    {
        return error;
    }
    anyhow!(
        "{error:#}; rollback of {family} routes failed: {:#}",
        cleanup.unwrap_err()
    )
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
        let a = change("-4", false, v4, tun).await;
        let b = change("-6", false, v6, tun).await;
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
    fn exact_routes_preserve_host_prefixes_and_ownership() {
        assert_eq!(destination("10.9.0.2").unwrap().to_string(), "10.9.0.2/32");
        assert_eq!(
            destination("2001:db8::1").unwrap().to_string(),
            "2001:db8::1/128"
        );
        let owned = |extra| {
            let row = format!(r#"{{"dst":"10.9.0.2","dev":"vpn0","metric":42760{extra}}}"#);
            serde_json::from_str::<HostRoute>(&row)
                .unwrap()
                .owned("vpn0")
        };
        assert!(owned(""));
        assert!(!owned(r#","gateway":"10.9.0.1""#));
        assert!(!owned(r#","nhid":1"#));
        assert!(!owned(r#","type":"blackhole""#));
    }
}
