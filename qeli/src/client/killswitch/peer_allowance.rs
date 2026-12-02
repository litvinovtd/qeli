//! Short-lived permissions for a peer's authenticated transport sockets.
use super::{chain_for, ownership::Context, Budget, OPERATION, OPERATION_BUDGET};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

pub(in crate::client) struct Allowance {
    context: Context,
    tun: String,
    tool: String,
    output_chain: Option<String>,
    rules: Vec<Vec<String>>,
}

impl Allowance {
    pub(in crate::client) fn open(
        tun: &str,
        device: &str,
        local: IpAddr,
        port: u16,
        peer: SocketAddr,
        mark: u32,
    ) -> anyhow::Result<Self> {
        Self::for_paths(tun, device, local, port, Some(peer), Some(peer), mark)
    }

    pub(in crate::client) fn for_paths(
        tun: &str,
        device: &str,
        local: IpAddr,
        port: u16,
        tcp: Option<SocketAddr>,
        udp: Option<SocketAddr>,
        mark: u32,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            mark != 0
                && port >= 1024
                && (tcp.is_some() || udp.is_some())
                && tcp
                    .iter()
                    .chain(udp.iter())
                    .all(|s| local.is_ipv4() == s.is_ipv4() && s.port() >= 1024),
            "invalid socket allowance"
        );
        let context = Context::lookup(tun, false)?
            .ok_or_else(|| anyhow::anyhow!("no active kill-switch owner for {tun}"))?;
        let family = context
            .paths()
            .into_iter()
            .find(|(ipv6, family)| *ipv6 == local.is_ipv6() && family.protected)
            .ok_or_else(|| anyhow::anyhow!("peer family is not protected"))?
            .1;
        let gateway = family.guard_forward;
        let mut owned = Self {
            context,
            tun: tun.into(),
            tool: family.path,
            output_chain: None,
            rules: Vec::new(),
        };
        let chain = chain_for(tun);
        let budget = Budget {
            until: Instant::now() + OPERATION_BUDGET,
            operation: "peer allowance",
        };
        let ctx = owned.context.clone().with_budget(budget);
        // Declare the guard after owned: rollback on error reacquires this mutex.
        let _guard = budget.lock(&OPERATION)?;
        ctx.confirm(tun)?;
        anyhow::ensure!(
            ctx.present_checked(&owned.tool, &["-C", "OUTPUT", "-j", &chain])?
                && ctx.present_checked(&owned.tool, &["-C", &chain, "-j", "DROP"])?,
            "peer allowance requires an intact kill switch"
        );
        if gateway {
            anyhow::ensure!(
                ctx.present_checked(&owned.tool, &["-C", "FORWARD", "-j", &chain])?,
                "gateway kill-switch FORWARD jump missing"
            );
            owned.output_chain = Some(super::peer_output::open(&ctx, &owned.tool, &chain)?);
        }
        let chain = owned.output_chain.as_deref().unwrap_or(&chain);
        let local = local.to_string();
        let port = port.to_string();
        let mark = format!("0x{mark:x}/0xffffffff");
        for (protocol, peer, source, destination) in [
            ("udp", udp, true, true),
            ("tcp", tcp, false, true),
            ("tcp", tcp, true, false),
        ] {
            let Some(peer) = peer else {
                continue;
            };
            let remote = peer.ip().to_string();
            let peer_port = peer.port().to_string();
            let mut rule = vec!["-o", device, "-s", &local, "-d", &remote, "-p", protocol];
            if source {
                rule.extend(["--sport", &port]);
            }
            if destination {
                rule.extend(["--dport", &peer_port]);
            }
            rule.extend([
                "-m",
                "mark",
                "--mark",
                &mark,
                "-m",
                "owner",
                "--socket-exists",
            ]);
            if let Some(name) = owned.output_chain.as_deref() {
                rule.extend(["-m", "comment", "--comment", name]);
            }
            rule.extend(["-j", "ACCEPT"]);
            let query = [&["-C", chain][..], rule.as_slice()].concat();
            anyhow::ensure!(
                !ctx.present_checked(&owned.tool, &query)?,
                "peer socket mark already in use"
            );
            let insert = [&["-I", chain, "1"][..], rule.as_slice()].concat();
            owned
                .rules
                .push(rule.iter().map(|s| s.to_string()).collect());
            let applied = ctx.ipt(&owned.tool, &insert)?;
            anyhow::ensure!(
                applied.status.success() && ctx.present_checked(&owned.tool, &query)?,
                "could not verify peer {protocol} allowance"
            );
        }
        drop(_guard);
        Ok(owned)
    }

    fn remove(&self) -> anyhow::Result<()> {
        if self.rules.is_empty() && self.output_chain.is_none() {
            return Ok(());
        }
        let budget = Budget {
            until: Instant::now() + OPERATION_BUDGET,
            operation: "peer allowance cleanup",
        };
        let ctx = self.context.clone().with_budget(budget);
        let _guard = budget.lock(&OPERATION)?;
        ctx.confirm(&self.tun)?;
        let stock = chain_for(&self.tun);
        let chain = self.output_chain.as_deref().unwrap_or(&stock);
        let mut errors = Vec::new();
        for rule in self.rules.iter().rev() {
            let mut args = vec!["-C", chain];
            args.extend(rule.iter().map(String::as_str));
            let result = (|| -> anyhow::Result<()> {
                if ctx.present_checked(&self.tool, &args)? {
                    args[0] = "-D";
                    ctx.ipt(&self.tool, &args)?;
                    args[0] = "-C";
                    anyhow::ensure!(
                        !ctx.present_checked(&self.tool, &args)?,
                        "peer allowance still present"
                    );
                }
                Ok(())
            })();
            if let Err(error) = result {
                errors.push(error.to_string());
            }
        }
        if let Some(name) = &self.output_chain {
            super::peer_output::retire(&ctx, &self.tool, &stock, name, true)?;
        }
        anyhow::ensure!(errors.is_empty(), "{}", errors.join(", "));
        Ok(())
    }
}

impl Drop for Allowance {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            log::warn!("peer socket permissions could not be retired: {error}");
        }
    }
}
