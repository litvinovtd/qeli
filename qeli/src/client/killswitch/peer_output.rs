//! A gateway's stock kill switch is shared by OUTPUT and FORWARD. The owner
//! matcher works only for locally generated traffic. Keep peer permissions in a
//! private OUTPUT-only chain directly before that gateway's stock OUTPUT jump.
//! A counter-only marker in the owned kill-switch chain records the random name
//! before setup. It survives SIGKILL and makes partial setup recoverable.
use super::{chain_exists, Context};
#[cfg(feature = "experimental-peer-client")]
use anyhow::Context as _;
use anyhow::{ensure, Result};

const PREFIX: &str = "QELI_PL_";

fn valid_name(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn checked(ctx: &Context, ipt: &str, args: &[&str]) -> Result<String> {
    let result = ctx.ipt(ipt, args)?;
    ensure!(
        result.status.success(),
        "{ipt} {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8(result.stdout)?)
}

fn fields(line: &str) -> impl Iterator<Item = &str> {
    line.split_ascii_whitespace()
        .map(|word| word.trim_matches('"'))
}

fn marker(listing: &str, stock: &str) -> Result<Option<String>> {
    let mut name = None;
    for line in listing.lines() {
        let row: Vec<_> = fields(line).collect();
        if let ["-A", chain, "-m", "comment", "--comment", tag] = row.as_slice() {
            if *chain == stock && valid_name(tag) {
                ensure!(name.is_none(), "multiple peer output receipts for {stock}");
                name = Some((*tag).to_owned());
            }
        }
    }
    Ok(name)
}

fn tagged_jump<'a>(name: &'a str) -> [&'a str; 6] {
    ["-m", "comment", "--comment", name, "-j", name]
}

fn own_rule(row: &[&str], name: &str) -> bool {
    row.starts_with(&["-A", name])
        && row.windows(2).any(|p| p == ["--comment", name])
        && row.windows(2).any(|p| p == ["-m", "owner"])
        && row
            .windows(2)
            .any(|p| p[0] == "-p" && matches!(p[1], "udp" | "tcp"))
        && ["-s", "-d", "-o"].iter().all(|flag| row.contains(flag))
        && (row.contains(&"--sport") || row.contains(&"--dport"))
        && row.contains(&"--socket-exists")
        && row.contains(&"--mark")
        && row.ends_with(&["-j", "ACCEPT"])
}

/// Recover only this stock chain's random, tagged rules and reference. Refuse
/// to flush a name that an administrator has modified or referenced elsewhere.
pub(super) fn recover(ctx: &Context, ipt: &str, stock: &str, listing: &[u8]) -> Result<()> {
    let Some(name) = marker(&String::from_utf8_lossy(listing), stock)? else {
        return Ok(());
    };
    retire(ctx, ipt, stock, &name, false)
}

pub(super) fn retire(
    ctx: &Context,
    ipt: &str,
    stock: &str,
    name: &str,
    empty_only: bool,
) -> Result<()> {
    let receipt = marker(&checked(ctx, ipt, &["-S", stock])?, stock)?;
    ensure!(
        receipt.as_deref() == Some(name),
        "peer permission receipt changed"
    );
    if chain_exists(ctx, ipt, name)? {
        let listing = checked(ctx, ipt, &["-S"])?;
        let jump = tagged_jump(name);
        let mut rules = Vec::new();
        let mut references = 0;
        for line in listing.lines() {
            let row: Vec<_> = fields(line).collect();
            if row.starts_with(&["-A", name]) {
                ensure!(
                    own_rule(&row, name),
                    "foreign rule in peer output chain {name}"
                );
                rules.push(row);
            } else if row
                .windows(2)
                .any(|p| matches!(p[0], "-j" | "-g") && p[1] == name)
            {
                ensure!(
                    row.starts_with(&["-A", "OUTPUT"]) && row[2..] == jump,
                    "foreign peer output chain reference"
                );
                references += 1;
            }
        }
        ensure!(references <= 1, "duplicate peer output chain reference");
        if empty_only && !rules.is_empty() {
            return Ok(());
        }
        // The stock barrier is still armed while the local exceptions disappear.
        if references == 1 {
            checked(ctx, ipt, &[&["-D", "OUTPUT"][..], &jump].concat())?;
        }
        for mut rule in rules {
            rule[0] = "-D";
            checked(ctx, ipt, &rule)?;
        }
        checked(ctx, ipt, &["-X", name])?;
        ensure!(
            !chain_exists(ctx, ipt, name)?,
            "peer output chain survived cleanup"
        );
    }
    checked(ctx, ipt, &["-D", stock, "-m", "comment", "--comment", name])?;
    ensure!(
        marker(&checked(ctx, ipt, &["-S", stock])?, stock)?.is_none(),
        "peer receipt survived cleanup"
    );
    Ok(())
}

#[cfg(feature = "experimental-peer-client")]
pub(super) fn open(ctx: &Context, ipt: &str, stock: &str) -> Result<String> {
    let seen = marker(&checked(ctx, ipt, &["-S", stock])?, stock)?;
    let new = seen.is_none();
    let name = seen.unwrap_or_else(|| format!("{PREFIX}{:016x}", rand::random::<u64>()));
    if new {
        ensure!(!chain_exists(ctx, ipt, &name)?, "peer chain name collision");
        // A no-target rule counts and continues. Keep the existing unconditional
        // DROP physically last for stock verification and firewall tooling.
        checked(
            ctx,
            ipt,
            &["-I", stock, "1", "-m", "comment", "--comment", &name],
        )?;
    }
    let result = (|| -> Result<()> {
        if new {
            checked(ctx, ipt, &["-N", &name])?;
        }
        let layout = |text: &str| -> Result<(usize, Option<usize>)> {
            let mut out_pos = 0;
            let mut gate = None;
            let mut local = None;
            for line in text.lines() {
                let row: Vec<_> = fields(line).collect();
                if row.starts_with(&["-A", "OUTPUT"]) {
                    out_pos += 1;
                }
                if row == ["-A", "OUTPUT", "-j", stock] {
                    ensure!(
                        gate.replace(out_pos).is_none(),
                        "ambiguous stock OUTPUT jump"
                    );
                }
                if row
                    .windows(2)
                    .any(|p| matches!(p[0], "-j" | "-g") && p[1] == name)
                {
                    ensure!(
                        row.starts_with(&["-A", "OUTPUT"])
                            && row[2..] == tagged_jump(&name)
                            && local.replace(out_pos).is_none(),
                        "peer output chain has a foreign reference"
                    );
                }
                if row.starts_with(&["-A", &name]) {
                    ensure!(own_rule(&row, &name), "foreign peer output rule");
                }
            }
            Ok((gate.context("stock OUTPUT jump unavailable")?, local))
        };
        let (position, old) = layout(&checked(ctx, ipt, &["-S"])?)?;
        if new {
            ensure!(old.is_none(), "unexpected peer output reference");
            checked(
                ctx,
                ipt,
                &[
                    &["-I", "OUTPUT", &position.to_string()][..],
                    &tagged_jump(&name),
                ]
                .concat(),
            )?;
        }
        let (stock_pos, local_pos) = layout(&checked(ctx, ipt, &["-S"])?)?;
        ensure!(
            local_pos.is_some_and(|at| at + 1 == stock_pos),
            "peer jump not adjacent to the stock OUTPUT barrier"
        );
        Ok(())
    })();
    if let Err(error) = result {
        if new {
            retire(ctx, ipt, stock, &name, true)
                .context("could not roll back peer output setup")?;
        }
        return Err(error);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_output_recovers_only_a_unique_counter_marker_in_the_stock_chain() {
        let name = "QELI_PL_1234567890abcdef";
        let stock = "QELI_KS_edge";
        let row = format!("-A {stock} -m comment --comment \"{name}\"");
        let unrelated = format!("-A OTHER -m comment --comment {name}\n-A {stock} -m comment --comment {name} -j RETURN");
        assert!(marker(&unrelated, stock).unwrap().is_none());
        assert_eq!(marker(&row, stock).unwrap().as_deref(), Some(name));
        assert!(marker(&format!("{row}\n{row}"), stock).is_err());
        assert!(!valid_name("QELI_PL_foreign"));
        assert!(!own_rule(&["-A", name, "-j", "ACCEPT"], name));
    }
}
