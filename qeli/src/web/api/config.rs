use super::paths::{
    validate_in_whitelist, validate_path_field, ALLOWED_CONFIG_DIRS, ALLOWED_LOG_DIRS,
    ALLOWED_TLS_DIRS,
};
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, Query, State};
use axum::Json;
use serde_json::{json, Value};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

const CONFIG_HISTORY_DIR: &str = ".config-history";
const CONFIG_HISTORY_KEEP: usize = 10;

/// Serialize Qeli CLI and panel writers through the same sidecar lock. Acquire
/// it off the async runtime before reading the INI and hold it through rename.
pub(super) async fn lock_server_config(path: &FsPath) -> Result<crate::util::FileLock, String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        crate::util::FileLock::acquire_timeout(&path, std::time::Duration::from_secs(5))
    })
    .await
    .map_err(|error| format!("config writer lock task failed: {error}"))?
    .map_err(|error| format!("cannot lock server config for writing: {error}"))
}

fn read_config_text(path: impl AsRef<FsPath>) -> std::io::Result<String> {
    crate::server::read_config_text(path)
}

/// A panel save publishes a new private inode. Never promote bytes from a file
/// whose hooks and explicit paths the worker would refuse to trust.
pub(super) fn read_trusted_config_text(path: &FsPath, label: &str) -> Result<String, String> {
    let source = crate::server::read_config_source(path)
        .map_err(|error| format!("read config {}: {error}", path.display()))?;
    source
        .require_trusted_file_output(label)
        .map_err(|error| error.to_string())?;
    Ok(source.text().to_owned())
}

pub(super) use crate::server::config_revision;

pub(super) fn revision_conflict(body: &Value, current_raw: &str) -> Option<Value> {
    let Some(expected) = body
        .get("expected_revision")
        .and_then(Value::as_str)
        .filter(|revision| !revision.is_empty())
    else {
        return Some(json!({
            "ok": false,
            "kind": "config_revision_required",
            "error": "A configuration revision is required for this write. Reload the current configuration before saving.",
            "current_revision": config_revision(current_raw),
        }));
    };
    let current = config_revision(current_raw);
    (expected != current).then(|| {
        json!({
            "ok": false,
            "kind": "config_conflict",
            "error": "The server configuration changed after this page was loaded. Reload and review the newer version before saving.",
            "expected_revision": expected,
            "current_revision": current,
        })
    })
}

/// Detect a hand edit made after validation but before the final rename. The process lock
/// serializes panel writers; this second disk read extends the same protection to an operator
/// editing the INI over SSH while a panel request is validating it.
fn external_write_conflict(
    config_path: &FsPath,
    checked_raw: &str,
) -> Result<Option<Value>, String> {
    let actual_raw = read_trusted_config_text(config_path, "panel config save")?;
    let checked_revision = config_revision(checked_raw);
    let current_revision = config_revision(&actual_raw);
    Ok((checked_revision != current_revision).then(|| {
        json!({
            "ok": false,
            "kind": "config_conflict",
            "error": "The server configuration changed on disk while this save was being prepared. Nothing was written; reload and review the newer version.",
            "expected_revision": checked_revision,
            "current_revision": current_revision,
        })
    }))
}

fn config_history_dir(config_path: &FsPath) -> Result<PathBuf, String> {
    let parent = config_path
        .parent()
        .ok_or_else(|| "config path has no parent directory".to_string())?;
    Ok(parent.join(CONFIG_HISTORY_DIR))
}

/// Store the exact previous file before replacing it. Snapshots contain password hashes and
/// encrypted user credentials, so the directory and files are private and the history is
/// bounded. A failed snapshot aborts the save: rollback must not be best-effort.
fn snapshot_config(config_path: &FsPath, current_raw: &str) -> Result<Option<String>, String> {
    if current_raw.is_empty() {
        return Ok(None);
    }
    let dir = config_history_dir(config_path)?;
    std::fs::create_dir_all(&dir)
        .map_err(|error| format!("create config history {}: {error}", dir.display()))?;
    let dir_meta = std::fs::symlink_metadata(&dir)
        .map_err(|error| format!("inspect config history {}: {error}", dir.display()))?;
    if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
        return Err(format!(
            "config history {} is not a real directory",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("protect config history {}: {error}", dir.display()))?;
    }
    let revision = config_revision(current_raw);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let id = format!("{timestamp}-{}.conf", &revision[..12]);
    let snapshot = dir.join(&id);
    if snapshot.exists() {
        let metadata = std::fs::symlink_metadata(&snapshot)
            .map_err(|error| format!("inspect config snapshot {}: {error}", snapshot.display()))?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || read_config_text(&snapshot).ok().as_deref() != Some(current_raw)
        {
            return Err(format!(
                "existing config snapshot {} is not the expected regular file",
                snapshot.display()
            ));
        }
    } else {
        crate::util::write_atomic_private(&snapshot, current_raw.as_bytes())
            .map_err(|error| format!("write config snapshot {}: {error}", snapshot.display()))?;
    }

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .map_err(|error| format!("read config history {}: {error}", dir.display()))?
    {
        let entry = entry
            .map_err(|error| format!("enumerate config history {}: {error}", dir.display()))?;
        if entry.path().extension().and_then(|x| x.to_str()) == Some("conf") {
            let kind = entry
                .file_type()
                .map_err(|error| format!("inspect config history entry: {error}"))?;
            if kind.is_file() && !kind.is_symlink() {
                entries.push(entry);
            }
        }
    }
    entries.sort_by_key(|entry| entry.file_name());
    let remove_count = entries.len().saturating_sub(CONFIG_HISTORY_KEEP);
    for entry in entries.into_iter().take(remove_count) {
        std::fs::remove_file(entry.path())
            .map_err(|error| format!("rotate config history: {error}"))?;
    }
    Ok(Some(id))
}

pub(super) fn snapshot_before_changed_write(
    config_path: &FsPath,
    current_raw: &str,
    next_raw: &str,
) -> Result<Option<String>, String> {
    if next_raw.len() as u64 > crate::server::MAX_SERVER_INI_BYTES {
        return Err(format!(
            "server config is {} bytes; maximum is {}",
            next_raw.len(),
            crate::server::MAX_SERVER_INI_BYTES
        ));
    }
    if config_revision(current_raw) == config_revision(next_raw) {
        Ok(None)
    } else {
        snapshot_config(config_path, current_raw)
    }
}

/// Server INI carries admin password hashes and inline user credentials.
/// Every panel save creates a private inode even if an old config was 0644.
pub(super) fn write_server_config(path: &FsPath, raw: &str) -> anyhow::Result<()> {
    let before = super::super::audit::changes::active()
        .then(|| read_trusted_config_text(path, "configuration journal").ok())
        .flatten();
    let result = crate::util::write_atomic_private(path, raw.as_bytes());
    if result.is_ok()
        || result
            .as_ref()
            .is_err_and(crate::util::atomic_write_was_published)
    {
        if let Some(before) = before {
            super::super::audit::changes::record_server(&before, raw);
        }
    }
    result
}

/// A saved config must not leave an enabled admin panel unable to start or
/// cause a live reload to reject its authentication settings.
pub(super) fn validate_web_auth_for_save(
    web: &crate::config::server::WebConfig,
) -> Result<(), String> {
    web.validate_auth_admission()?;
    if web.enabled && !web.password_hash.is_empty() {
        super::users::validate_argon2_hash(&web.password_hash)
            .map_err(|error| format!("web.password_hash: {error}"))?;
    }
    Ok(())
}

pub(super) fn needs_full_restart(
    current: &crate::config::server::WebConfig,
    next: &crate::config::server::WebConfig,
) -> bool {
    current.bind != next.bind
        || current.port != next.port
        || current.enabled != next.enabled
        || current.tls != next.tls
        || current.tls_cert != next.tls_cert
        || current.tls_key != next.tls_key
        || current.base_path != next.base_path
        || current.persist_session_key != next.persist_session_key
}

/// The supervisor retains the startup users path and firewall ownership.
pub(super) fn needs_full_restart_for_config(
    current: &crate::config::server::ServerConfig,
    next: &crate::config::server::ServerConfig,
) -> bool {
    needs_full_restart(&current.web, &next.web)
        || current.auth.users_file != next.auth.users_file
        || current.firewall != next.firewall
        // The supervisor and worker each initialise their logger before parsing the
        // full config. Restarting only the worker would split their log policy.
        || current.logging.level != next.logging.level
        || current.logging.file != next.logging.file
        || current.logging.time_format != next.logging.time_format
        || current.logging.format != next.logging.format
}

pub async fn get_config(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    // Return the live on-disk config so the panel reflects Quick-Start / Apply
    // changes (the supervisor's in-memory `config` is only its startup snapshot).
    if let Some(path) = state.config_path.lock().await.clone() {
        let raw = match read_config_text(&path) {
            Ok(raw) => raw,
            Err(error) => {
                return Ok(Json(super::err_json(format!(
                    "cannot read current server config '{}': {error}",
                    path
                ))));
            }
        };
        let (config, findings) = match crate::config::parse_server_config_reporting(&raw) {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(Json(super::err_json(format!(
                    "cannot parse current server config '{}': {error}",
                    path
                ))));
            }
        };
        if !findings.is_empty() {
            return Ok(Json(super::err_json(format!(
                "current server config '{}' has {} unreadable or ambiguous value(s): {}",
                path,
                findings.len(),
                findings.join("; ")
            ))));
        }
        return Ok(Json(json!({
            "ok": true,
            "needs_full_restart": needs_full_restart_for_config(&state.config, &config),
            "config": config,
            "revision": config_revision(&raw),
        })));
    }
    let raw = state.config.to_ini_string();
    Ok(Json(json!({
        "ok": true,
        "config": &state.config,
        "needs_full_restart": false,
        "revision": config_revision(&raw),
    })))
}

/// Canonical defaults for a newly created UI profile. Parser defaults remain separately
/// upgrade-compatible, while new profiles opt into capabilities supported by standard builds.
/// The panel consumes this instead of duplicating the schema in JavaScript.
pub async fn get_config_defaults(_guard: auth::AuthGuard) -> Result<Json<Value>, AuthError> {
    let profile = crate::config::server::ProfileConfig::new_profile();
    Ok(Json(json!({
        "ok": true,
        "profile": profile,
    })))
}

#[derive(Clone, Copy)]
struct QuickStartSpec {
    id: &'static str,
    transport: &'static str,
    port: u16,
    index: u8,
    obfuscation: &'static str,
    reality: bool,
    real_tls: bool,
    needs_short_id: bool,
    needs_obfs_key: bool,
    fronting: &'static str,
    quic: bool,
    padding: bool,
    heartbeat: bool,
    shaping: bool,
    multipath: bool,
    awg: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuickStartIpMode {
    Auto,
    Ipv4,
    Dual,
    Ipv6,
}

impl QuickStartIpMode {
    fn parse_body(body: &Value) -> Result<Option<Self>, String> {
        let Some(value) = body.get("ip_mode") else {
            return Ok(None); // compatibility with panel/API clients predating IPv6
        };
        let value = value
            .as_str()
            .ok_or_else(|| "Quick Start ip_mode must be a string".to_string())?;
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Some(Self::Auto)),
            "ipv4" => Ok(Some(Self::Ipv4)),
            "dual" => Ok(Some(Self::Dual)),
            "ipv6" => Ok(Some(Self::Ipv6)),
            _ => Err(format!(
                "unknown Quick Start ip_mode '{value}'; expected auto, ipv4, dual or ipv6"
            )),
        }
    }

    fn concrete(self) -> Option<crate::config::server::IpMode> {
        use crate::config::server::IpMode;
        match self {
            Self::Auto => None,
            Self::Ipv4 => Some(IpMode::Ipv4),
            Self::Dual => Some(IpMode::Dual),
            Self::Ipv6 => Some(IpMode::Ipv6),
        }
    }
}

// Omission preserves the established default or a manually configured port.
// An explicit change is validated again under the existing config write lock.
fn quickstart_requested_port(body: &Value) -> Result<Option<u16>, String> {
    let Some(value) = body.get("port") else {
        return Ok(None);
    };
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .map(Some)
        .ok_or_else(|| "Quick Start port must be an integer from 1 to 65535".into())
}

fn quickstart_apply_port(profile: &mut crate::config::server::ProfileConfig, port: Option<u16>) {
    let Some(port) = port else { return };
    let old = profile.bind.port;
    if port == old {
        return;
    }
    // Quick Start adds a V6ONLY wildcard companion to its IPv4 wildcard.
    // Keep that pair on one port; unrelated manually added listeners remain.
    if profile.bind.address == "0.0.0.0" {
        let companion = format!("[::]:{old}");
        for listen in &mut profile.bind.listen {
            if listen.as_str() == companion.as_str() {
                *listen = format!("[::]:{port}");
            }
        }
    }
    profile.bind.port = port;
}

const QUICKSTART_SPECS: &[QuickStartSpec] = &[
    QuickStartSpec {
        id: "reality-tls",
        transport: "tcp",
        port: 443,
        index: 0,
        obfuscation: "reality-tls",
        reality: true,
        real_tls: true,
        needs_short_id: true,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: false,
        padding: false,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "reality",
        transport: "tcp",
        port: 8443,
        index: 1,
        obfuscation: "fake-tls",
        reality: true,
        real_tls: false,
        needs_short_id: true,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: false,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "fake-tls",
        transport: "tcp",
        port: 8444,
        index: 2,
        obfuscation: "fake-tls",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: false,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "obfs-ws",
        transport: "tcp",
        port: 8445,
        index: 3,
        obfuscation: "obfs",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: true,
        fronting: "websocket",
        quic: false,
        padding: false,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "obfs-none",
        transport: "tcp",
        port: 8446,
        index: 4,
        obfuscation: "obfs",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: true,
        fronting: "none",
        quic: false,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "plain",
        transport: "tcp",
        port: 8447,
        index: 5,
        obfuscation: "plain",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: false,
        padding: false,
        heartbeat: true,
        shaping: false,
        multipath: true,
        awg: false,
    },
    QuickStartSpec {
        id: "udp-fake-tls",
        transport: "udp",
        port: 8448,
        index: 6,
        obfuscation: "fake-tls",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: false,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: false,
        awg: false,
    },
    QuickStartSpec {
        id: "udp-quic",
        transport: "udp",
        port: 8449,
        index: 7,
        obfuscation: "fake-tls",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: false,
        fronting: "websocket",
        quic: true,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: false,
        awg: false,
    },
    QuickStartSpec {
        id: "udp-obfs",
        transport: "udp",
        port: 8450,
        index: 8,
        obfuscation: "obfs",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: true,
        fronting: "websocket",
        quic: false,
        padding: false,
        heartbeat: false,
        shaping: true,
        multipath: false,
        awg: false,
    },
    QuickStartSpec {
        id: "obfs-awg",
        transport: "tcp",
        port: 8451,
        index: 9,
        obfuscation: "obfs",
        reality: false,
        real_tls: false,
        needs_short_id: false,
        needs_obfs_key: true,
        fronting: "none",
        quic: false,
        padding: true,
        heartbeat: false,
        shaping: true,
        multipath: true,
        awg: true,
    },
];

fn random_hex(bytes: usize) -> String {
    use rand::Rng;
    let mut value = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut value);
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn build_quickstart_profile(
    mode: &str,
) -> Result<
    (
        crate::config::server::ProfileConfig,
        Option<String>,
        Option<String>,
    ),
    String,
> {
    let spec = QUICKSTART_SPECS
        .iter()
        .find(|spec| spec.id == mode)
        .ok_or_else(|| format!("unknown Quick Start mode '{mode}'"))?;
    let short_id = spec.needs_short_id.then(|| random_hex(8));
    let obfs_key = spec.needs_obfs_key.then(|| random_hex(16));
    let mut profile = crate::config::server::ProfileConfig::new_profile();
    profile.name = spec.id.to_string();
    profile.enabled = true;
    profile.bind.address = "0.0.0.0".into();
    profile.bind.transport = spec.transport.into();
    profile.bind.port = spec.port;
    // The host-aware Quick Start wrapper adds an outer IPv6 listener only when the
    // snapshot proves that an IPv6 interface exists. Keeping the pure baseline IPv4-only
    // avoids creating a profile that cannot bind at all on an IPv6-disabled kernel.
    profile.bind.listen.clear();
    profile.tun.name = format!("vpn{}", spec.index);
    profile.tun.address = format!("10.9.{}.1", spec.index);
    // UDP templates leave more room for carrier encapsulation. Existing profiles
    // are reused by the caller and the general server default remains unchanged.
    profile.tun.mtu = if spec.transport == "udp" { 1380 } else { 1400 };
    profile.pool.cidr = format!("10.9.{}.0/24", spec.index);
    profile.dns.enabled = true;
    profile.dns.listen = profile.tun.address.clone();
    profile.routing.nat.enabled = true;
    profile.obfuscation.mode = spec.obfuscation.into();
    profile.obfuscation.obfs_key = obfs_key.clone().unwrap_or_default();
    profile.obfuscation.fronting = spec.fronting.into();
    profile.obfuscation.tls.server_name = "www.microsoft.com".into();
    profile.obfuscation.tls.reality_proxy.enabled = spec.reality;
    profile.obfuscation.tls.reality_proxy.target = "www.microsoft.com".into();
    profile.obfuscation.tls.reality_proxy.target_port = 443;
    profile.obfuscation.tls.reality_proxy.short_ids = short_id.clone().into_iter().collect();
    profile.obfuscation.tls.reality_proxy.real_tls = spec.real_tls;
    profile.obfuscation.quic.enabled = spec.quic;
    profile.obfuscation.heartbeat.enabled = spec.heartbeat;
    profile.obfuscation.traffic_shaping.enabled = spec.shaping;
    profile.obfuscation.padding.enabled = spec.padding;
    profile.obfuscation.multipath.enabled = spec.multipath;
    profile.obfuscation.multipath.adaptive = spec.multipath;
    profile.obfuscation.awg.enabled = spec.awg;
    if spec.awg {
        profile.obfuscation.awg.jc = 4;
        profile.obfuscation.awg.jmin = 40;
        profile.obfuscation.awg.jmax = 200;
    }
    Ok((profile, short_id, obfs_key))
}

/// Every RFC1918 /24, generated lazily and ordered so a host-wide route for one private
/// family quickly falls through to another instead of allocating all 69,888 candidates.
fn quickstart_private_24_candidates(preferred_third: u8) -> impl Iterator<Item = (u8, u8, u8)> {
    let preferred = (10, 9, preferred_third);
    std::iter::once(preferred).chain(
        (0u8..=u8::MAX)
            .flat_map(|third| {
                (16u8..=31)
                    .map(move |second| (172, second, third))
                    .chain(std::iter::once((192, 168, third)))
                    .chain((0u8..=u8::MAX).map(move |second| (10, second, third)))
            })
            .filter(move |candidate| *candidate != preferred),
    )
}

fn ipv4_nets_overlap(a: &ipnet::Ipv4Net, b: &ipnet::Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Cheap subnet-only predicate used during the RFC1918 search. Full schema/preflight
/// validation is intentionally run once, after selection: cloning and validating the whole
/// ServerConfig for every rejected /24 made the authenticated panel handler monopolize an
/// async worker when all private families were routed on the host.
fn quickstart_pool_is_free(
    pool: &ipnet::Ipv4Net,
    occupied_pools: &[ipnet::Ipv4Net],
    own_interfaces: &std::collections::HashSet<&str>,
    host: Option<&crate::server::preflight::HostNet>,
) -> bool {
    if occupied_pools
        .iter()
        .any(|occupied| ipv4_nets_overlap(pool, occupied))
    {
        return false;
    }
    let Some(host) = host else { return true };
    if host.gateways.iter().any(|gateway| pool.contains(gateway)) {
        return false;
    }
    if host.addrs.iter().any(|(interface, address)| {
        !own_interfaces.contains(interface.as_str()) && pool.contains(address)
    }) {
        return false;
    }
    !host.routes.iter().any(|(interface, route)| {
        !own_interfaces.contains(interface.as_str()) && ipv4_nets_overlap(pool, route)
    })
}

fn existing_quickstart_ipv4_plan_is_usable(
    profile: &crate::config::server::ProfileConfig,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
) -> bool {
    // Validate the complete post-transition profile, not only its CIDR. IPv6-only mode leaves
    // every legacy IPv4 field dormant, so a stale tun address, DNS listener, exclusion,
    // reservation or DHCP range can all become invalid at the same instant as the pool.
    let mut candidate = current.clone();
    candidate.profiles.retain(|item| item.name != profile.name);
    candidate.profiles.push(profile.clone());
    if crate::server::validate_profiles(&candidate).is_err() {
        return false;
    }
    match host {
        Some(snapshot) => crate::server::preflight::check(&candidate, snapshot).is_ok(),
        None => true,
    }
}

fn place_quickstart_network(
    mut profile: crate::config::server::ProfileConfig,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
) -> Result<crate::config::server::ProfileConfig, String> {
    // Preserve the familiar 10.9.<mode>.0/24 first, then search private /24s. The complete
    // candidate config goes through both schema validation and the same host route/address
    // preflight as restart, so Quick Start chooses rather than merely hard-codes a subnet.
    let preferred = profile
        .pool
        .cidr
        .split('.')
        .nth(2)
        .and_then(|value| value.parse::<u8>().ok())
        .unwrap_or(0);
    let initial_tun = profile.tun.address.clone();
    profile
        .pool
        .exclude
        .retain(|address| address != &initial_tun);
    let occupied_pools: Vec<ipnet::Ipv4Net> = current
        .profiles
        .iter()
        .filter(|item| item.enabled && item.name != profile.name)
        // IPv6-only profiles do not install or allocate their dormant IPv4 pool.
        .filter(|item| item.tun.ip_mode != crate::config::server::IpMode::Ipv6)
        .filter_map(|item| item.pool.cidr.trim().parse().ok())
        .collect();
    let mut own_interfaces: std::collections::HashSet<&str> = current
        .profiles
        .iter()
        .map(|item| item.tun.name.as_str())
        .collect();
    own_interfaces.insert(profile.tun.name.as_str());

    let selected =
        quickstart_private_24_candidates(preferred).find_map(|(first, second, third)| {
            let network = std::net::Ipv4Addr::new(first, second, third, 0);
            let pool = ipnet::Ipv4Net::new(network, 24).ok()?;
            quickstart_pool_is_free(&pool, &occupied_pools, &own_interfaces, host)
                .then_some((first, second, third))
        });
    let Some((first, second, third)) = selected else {
        return Err(
            "no collision-free private /24 is available for this Quick Start profile".into(),
        );
    };

    profile.tun.address = format!("{first}.{second}.{third}.1");
    profile.pool.cidr = format!("{first}.{second}.{third}.0/24");
    profile.dns.listen = profile.tun.address.clone();
    // These values are addresses inside the old subnet; preserving them after re-homing would
    // either make the generated config fail startup or hand clients unreachable addresses.
    // There is no safe one-to-one translation for arbitrary reservations, so reset only the
    // dependent IPv4 allocation state. Credentials, routes and all non-address settings stay.
    profile.pool.exclude.clear();
    profile.pool.static_reservations.clear();
    profile.dhcp.listen.clear();
    profile.dhcp.pool_start = None;
    profile.dhcp.pool_end = None;
    let mut candidate = current.clone();
    candidate.profiles.retain(|item| item.name != profile.name);
    candidate.profiles.push(profile.clone());
    crate::server::validate_profiles(&candidate).map_err(|error| error.to_string())?;
    if let Some(snapshot) = host {
        crate::server::preflight::check(&candidate, snapshot).map_err(|error| error.to_string())?;
    }
    Ok(profile)
}

fn is_public_native_ipv6_address(address: &std::net::Ipv6Addr) -> bool {
    if (address.segments()[0] & 0xe000) != 0x2000 {
        return false;
    }
    // These ranges are inside 2000::/3 but are not evidence of native public egress.
    const NON_NATIVE_OR_NON_ROUTABLE: &[&str] = &[
        "2001::/32",     // Teredo
        "2001:2::/48",   // benchmarking
        "2001:10::/28",  // ORCHID (deprecated)
        "2001:20::/28",  // ORCHIDv2
        "2001:db8::/32", // documentation
        "2002::/16",     // 6to4 (deprecated)
        "3fff::/20",     // documentation
    ];
    !NON_NATIVE_OR_NON_ROUTABLE.iter().any(|prefix| {
        prefix
            .parse::<ipnet::Ipv6Net>()
            .expect("static IPv6 exclusion prefix must parse")
            .contains(address)
    })
}

fn host_has_native_ipv6_egress(host: Option<&crate::server::preflight::HostNet>) -> bool {
    let Some(host) = host else { return false };
    host.ipv6_egress_addrs.iter().any(|(interface, address)| {
        // Internet-assigned global unicast space. ULA or link-local plus a default route
        // is not evidence that NAT66 can reach the public IPv6 Internet.
        is_public_native_ipv6_address(address) && host.ipv6_default_interfaces.contains(interface)
    })
}

fn host_has_ipv6_listener(host: Option<&crate::server::preflight::HostNet>) -> bool {
    host.is_some_and(|snapshot| {
        !snapshot.ipv6_addrs.is_empty() || !snapshot.ipv6_default_interfaces.is_empty()
    })
}

fn ipv6_nets_overlap(a: &ipnet::Ipv6Net, b: &ipnet::Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn quickstart_ipv6_pool_is_free(
    pool: &ipnet::Ipv6Net,
    target_name: &str,
    target_interface: &str,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
) -> bool {
    if current
        .profiles
        .iter()
        .filter(|profile| profile.enabled && profile.name != target_name)
        .filter_map(|profile| profile.pool.ipv6.cidr.trim().parse::<ipnet::Ipv6Net>().ok())
        .any(|occupied| ipv6_nets_overlap(pool, &occupied))
    {
        return false;
    }
    let Some(host) = host else { return true };
    let mut own_interfaces: std::collections::HashSet<&str> = current
        .profiles
        .iter()
        .map(|profile| profile.tun.name.as_str())
        .collect();
    own_interfaces.insert(target_interface);
    if host
        .ipv6_gateways
        .iter()
        .any(|gateway| pool.contains(gateway))
    {
        return false;
    }
    if host.ipv6_addrs.iter().any(|(interface, address)| {
        !own_interfaces.contains(interface.as_str()) && pool.contains(address)
    }) {
        return false;
    }
    !host.ipv6_routes.iter().any(|(interface, route)| {
        !own_interfaces.contains(interface.as_str()) && ipv6_nets_overlap(pool, route)
    })
}

fn quickstart_subnet_from_site_prefix(site_prefix: u128, index: u8) -> ipnet::Ipv6Net {
    // RFC4193 site prefix is /48. Give each canonical Quick Start mode a stable,
    // non-zero /64 subnet ID inside it.
    let address = std::net::Ipv6Addr::from(
        (site_prefix & (u128::MAX << 80)) | ((u128::from(index) + 1) << 64),
    );
    ipnet::Ipv6Net::new(address, 64).expect("a /64 is always valid")
}

fn existing_quickstart_site_prefix(current: &crate::config::server::ServerConfig) -> Option<u128> {
    current
        .profiles
        .iter()
        .filter(|profile| QUICKSTART_SPECS.iter().any(|spec| spec.id == profile.name))
        .filter_map(|profile| profile.pool.ipv6.cidr.trim().parse::<ipnet::Ipv6Net>().ok())
        .map(|network| u128::from(network.network()) & (u128::MAX << 80))
        .find(|prefix| (*prefix >> 120) as u8 == 0xfd)
}

fn select_quickstart_ipv6_pool(
    target_name: &str,
    target_interface: &str,
    index: u8,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
) -> Result<ipnet::Ipv6Net, String> {
    if let Some(site_prefix) = existing_quickstart_site_prefix(current) {
        let candidate = quickstart_subnet_from_site_prefix(site_prefix, index);
        if quickstart_ipv6_pool_is_free(&candidate, target_name, target_interface, current, host) {
            return Ok(candidate);
        }
    }

    use rand::Rng;
    for _ in 0..128 {
        let mut global_id = [0u8; 5];
        rand::rng().fill_bytes(&mut global_id);
        let mut bytes = [0u8; 16];
        bytes[0] = 0xfd;
        bytes[1..6].copy_from_slice(&global_id);
        let site_prefix = u128::from_be_bytes(bytes);
        let candidate = quickstart_subnet_from_site_prefix(site_prefix, index);
        if quickstart_ipv6_pool_is_free(&candidate, target_name, target_interface, current, host) {
            return Ok(candidate);
        }
    }
    Err("could not generate a collision-free RFC4193 /64 for Quick Start".into())
}

fn configure_quickstart_ip_mode(
    profile: &mut crate::config::server::ProfileConfig,
    desired: crate::config::server::IpMode,
    index: u8,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
    ipv6_firewall_available: bool,
) -> Result<(), String> {
    use crate::config::server::{IpMode, Ipv6NdpProxyMode, Ipv6RoutingMode};

    profile.tun.ip_mode = desired;
    if desired == IpMode::Ipv4 {
        // Quick Start IPv4 always promises ordinary Internet egress. Restore NAT44 when
        // an existing IPv6-only profile (where NAT44 is deliberately disabled) is
        // switched back to IPv4.
        profile.routing.nat.enabled = true;
        profile.routing.forward_private = true;
        profile.tun.ipv6_address = None;
        profile.pool.ipv6 = Default::default();
        profile.routing.ipv6.mode = Ipv6RoutingMode::Off;
        profile.routing.ipv6.ndp_proxy = Ipv6NdpProxyMode::Off;
        profile.routing.ipv6.ndp_proxy_interface.clear();
        profile.routing.ipv6.interface.clear();
        profile.dns.listen_ipv6 = None;
        profile
            .dns
            .push_servers
            .retain(|value| value.trim().parse::<std::net::Ipv4Addr>().is_ok());
        return Ok(());
    }

    if profile.tun.mtu < 1280 {
        return Err(format!(
            "profile '{}': IPv6 requires tun.mtu >= 1280 (current value is {}); change the MTU in Configuration first",
            profile.name, profile.tun.mtu
        ));
    }
    let managed_firewall = current.firewall.is_managed();
    if managed_firewall && !host_has_native_ipv6_egress(host) {
        return Err(
            "this host has no observed global IPv6 address on an IPv6 default-route interface; Quick Start cannot promise Internet IPv6 (use IPv4, or configure route/manual/off IPv6 in Configuration)"
                .into(),
        );
    }
    if managed_firewall && !ipv6_firewall_available {
        return Err(
            "Quick Start IPv6 requires ip6tables to enforce and verify the IPv6 forwarding policy; install ip6tables or configure the profile manually after fixing the host firewall"
                .into(),
        );
    }

    let existing_addressing = profile
        .tun
        .ipv6_address
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
        && !profile.pool.ipv6.cidr.trim().is_empty();
    if !existing_addressing {
        let pool =
            select_quickstart_ipv6_pool(&profile.name, &profile.tun.name, index, current, host)?;
        let gateway = std::net::Ipv6Addr::from(u128::from(pool.network()) + 1);
        profile.tun.ipv6_address = Some(gateway.to_string());
        profile.pool.ipv6.cidr = pool.to_string();
        profile.pool.ipv6.exclude.clear();
        profile.pool.ipv6.static_reservations.clear();
    }
    // Selecting IPv6/dual in Quick Start is an explicit request for working Internet IPv6,
    // not merely for an address. Existing profiles can legally retain dormant IPv6 address
    // fields while ip_mode=ipv4 and mode=off; normalize those too instead of silently
    // reusing addressing with no egress (or failing later because DNS has no IPv6 listener).
    profile.routing.ipv6.mode = if managed_firewall {
        // A stale source-preserving NDP policy is incompatible with managed NAT66.
        profile.routing.ipv6.ndp_proxy = Ipv6NdpProxyMode::Off;
        profile.routing.ipv6.ndp_proxy_interface.clear();
        Ipv6RoutingMode::Nat66
    } else {
        Ipv6RoutingMode::Manual
    };
    profile.dns.listen_ipv6 = profile.tun.ipv6_address.clone();

    if desired == IpMode::Ipv6 {
        // An IPv6-only profile has no IPv4 lease or TUN address to forward. Leaving the
        // Quick Start NAT44 switch on would install irrelevant IPv4 sysctl/firewall state.
        profile.routing.nat.enabled = false;
        profile.routing.forward_private = false;
        profile
            .dns
            .push_servers
            .retain(|value| value.trim().parse::<std::net::Ipv6Addr>().is_ok());
    } else {
        // Quick Start dual-stack promises Internet egress for both families. Restore NAT44
        // when an existing IPv6-only Quick Start profile is deliberately changed to dual.
        profile.routing.nat.enabled = true;
        profile.routing.forward_private = true;
    }
    Ok(())
}

fn resolve_new_quickstart_ip_mode(
    requested: Option<QuickStartIpMode>,
    host: Option<&crate::server::preflight::HostNet>,
    ipv6_firewall_available: bool,
) -> crate::config::server::IpMode {
    use crate::config::server::IpMode;
    match requested {
        Some(QuickStartIpMode::Auto) => {
            // Auto promises a profile that can be launched immediately. Native IPv6 is not
            // sufficient when the host lacks the firewall backend required to enforce and
            // verify forwarding; fall back to the fully usable IPv4 profile. Explicit dual/
            // IPv6 selections remain fail-closed with the actionable ip6tables error.
            if host_has_native_ipv6_egress(host) && ipv6_firewall_available {
                IpMode::Dual
            } else {
                IpMode::Ipv4
            }
        }
        Some(mode) => mode.concrete().unwrap_or(IpMode::Ipv4),
        None => IpMode::Ipv4,
    }
}

/// Build a profile only on the first Quick Start launch. Re-launching without an explicit
/// address-family choice merely re-enables the complete existing profile; an explicit choice
/// reconciles only the requested IPv4/IPv6 network plan. Credentials are never rotated here —
/// rotation stays in the config controls where the operator can see the impact on issued links.
fn quickstart_profile_for_current(
    mode: &str,
    current: &crate::config::server::ServerConfig,
    host: Option<&crate::server::preflight::HostNet>,
    ipv6_firewall_available: bool,
    requested_ip_mode: Option<QuickStartIpMode>,
) -> Result<
    (
        crate::config::server::ProfileConfig,
        Option<String>,
        Option<String>,
        bool,
    ),
    String,
> {
    let ipv6_firewall_available = ipv6_firewall_available && current.firewall.is_managed();
    let spec = QUICKSTART_SPECS
        .iter()
        .find(|spec| spec.id == mode)
        .ok_or_else(|| format!("unknown Quick Start mode '{mode}'"))?;

    if let Some(existing) = current
        .profiles
        .iter()
        .find(|profile| profile.name == spec.id)
    {
        let mut profile = existing.clone();
        profile.enabled = true;
        // Missing/auto on an existing profile is deliberately non-mutating. `auto` is
        // resolved only at creation time, so a temporary IPv6 uplink outage on a later
        // Launch cannot silently downgrade a stored dual-stack profile.
        if let Some(desired) = requested_ip_mode.and_then(QuickStartIpMode::concrete) {
            // The explicit selection describes the complete Quick Start egress contract,
            // not only the `tun.ip_mode` enum. Re-apply it even when the enum is already
            // equal: a manually edited dual profile may still have IPv6 mode=off or no DNS
            // listener, and Launch must repair that dormant state instead of returning a
            // profile that cannot deliver the Internet mode the panel just promised.
            let activates_ipv4 = existing.tun.ip_mode == crate::config::server::IpMode::Ipv6
                && desired != crate::config::server::IpMode::Ipv6;
            configure_quickstart_ip_mode(
                &mut profile,
                desired,
                spec.index,
                current,
                host,
                ipv6_firewall_available,
            )?;
            // An IPv6-only profile may safely retain dormant IPv4 fields even when every
            // RFC1918 route is occupied. Once an explicit switch activates IPv4 those fields
            // become operational. Preserve a valid, collision-free manual subnet exactly;
            // otherwise run the same selector used at creation instead of failing later on
            // the stale baseline pool.
            if activates_ipv4 && !existing_quickstart_ipv4_plan_is_usable(&profile, current, host) {
                profile = place_quickstart_network(profile, current, host)?;
            }
        }
        let short_id = spec
            .needs_short_id
            .then(|| {
                profile
                    .obfuscation
                    .tls
                    .reality_proxy
                    .short_ids
                    .first()
                    .cloned()
            })
            .flatten();
        let obfs_key = spec
            .needs_obfs_key
            .then(|| profile.obfuscation.obfs_key.clone())
            .filter(|value| !value.is_empty());
        if spec.needs_short_id && short_id.is_none() {
            return Err(format!(
                "existing Quick Start profile '{}' has no REALITY short_id; repair it in Configuration or remove it before recreating",
                spec.id
            ));
        }
        if spec.needs_obfs_key && obfs_key.is_none() {
            return Err(format!(
                "existing Quick Start profile '{}' has no obfs_key; repair it in Configuration or remove it before recreating",
                spec.id
            ));
        }
        return Ok((profile, short_id, obfs_key, true));
    }

    let (profile, short_id, obfs_key) = build_quickstart_profile(mode)?;
    let desired = resolve_new_quickstart_ip_mode(requested_ip_mode, host, ipv6_firewall_available);
    // IPv6-only profiles do not lease, assign or route the dormant IPv4 fields. Requiring a
    // collision-free RFC1918 /24 here made an otherwise valid IPv6-only Quick Start fail on
    // corporate hosts that route all private IPv4 space. Dual/IPv4 profiles still use the
    // full host-aware selector because their IPv4 pool is active.
    let mut profile = if desired == crate::config::server::IpMode::Ipv6 {
        profile
    } else {
        place_quickstart_network(profile, current, host)?
    };
    // Outer carrier reachability is independent from inner `tun.ip_mode`. Add the V6ONLY
    // wildcard socket only when the host snapshot contains an IPv6 interface/default;
    // otherwise `[::]` can make an otherwise valid IPv4 Quick Start profile fail startup.
    if host_has_ipv6_listener(host) {
        profile.bind.listen = vec![format!("[::]:{}", spec.port)];
    }
    configure_quickstart_ip_mode(
        &mut profile,
        desired,
        spec.index,
        current,
        host,
        ipv6_firewall_available,
    )?;
    Ok((profile, short_id, obfs_key, false))
}

pub async fn get_quickstart_profile(
    State(state): State<Arc<ServerState>>,
    Path(mode): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let current = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let observed = match super::preflight::observe(true).await {
        Ok(observed) => observed,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let requested = match QuickStartIpMode::parse_body(
        &query
            .get("ip_mode")
            .map(|mode| json!({"ip_mode":mode}))
            .unwrap_or_else(|| json!({})),
    ) {
        Ok(mode) => mode,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let requested_port = match query.get("port") {
        None => None,
        Some(value) => match value.parse::<u16>().ok().filter(|port| *port != 0) {
            Some(port) => Some(port),
            None => {
                return Ok(Json(super::err_json(
                    "Quick Start port must be an integer from 1 to 65535",
                )))
            }
        },
    };
    match quickstart_profile_for_current(
        &mode,
        &current,
        observed.host.as_ref(),
        observed.ipv6_firewall_available,
        requested,
    ) {
        Ok((mut profile, short_id, obfs_key, reused)) => {
            quickstart_apply_port(&mut profile, requested_port);
            let mut candidate = current.clone();
            candidate.profiles.retain(|item| item.name != profile.name);
            candidate.profiles.push(profile.clone());
            if let Err(error) = crate::server::validate_profiles(&candidate) {
                return Ok(Json(super::err_json(format!(
                    "Quick Start config would be rejected at startup: {error}"
                ))));
            }
            if let Err(error) = observed.check(&candidate) {
                return Ok(Json(super::err_json(error.to_string())));
            }
            Ok(Json(json!({
            "ok": true,
            "profile": profile,
            "sid": short_id,
            "obfs_key": obfs_key,
            "reused": reused,
            })))
        }
        Err(error) => Ok(Json(super::err_json(error))),
    }
}

/// Build, validate and persist one Quick Start profile as a single serialized operation.
/// The former browser flow assembled a profile with one request and later PUT the complete
/// config with another, leaving an unavoidable last-writer-wins gap. This endpoint owns the
/// whole read-modify-write and returns the exact profile/credentials that reached disk.
pub async fn apply_quickstart_profile(
    State(state): State<Arc<ServerState>>,
    Path(mode): Path<String>,
    _guard: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    let (_config_write_guard, observed) = match super::preflight::lock(&state, true).await {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let Some(target) = state.config_path.lock().await.clone() else {
        return Ok(Json(super::err_json(
            "config_path not set — running from in-memory config",
        )));
    };
    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(path) => path,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let _file_write_guard = match lock_server_config(&canon).await {
        Ok(guard) => guard,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let current_raw = match read_trusted_config_text(FsPath::new(&target), "panel config save") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Some(conflict) = revision_conflict(&body, &current_raw) {
        return Ok(Json(conflict));
    }
    let requested_ip_mode = match QuickStartIpMode::parse_body(&body) {
        Ok(mode) => mode,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let requested_port = match quickstart_requested_port(&body) {
        Ok(port) => port,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut current = match crate::config::parse_server_config(&current_raw) {
        Ok(config) => config,
        Err(error) => {
            return Ok(Json(super::err_json(format!(
                "current config is invalid: {error}"
            ))));
        }
    };
    let (mut profile, short_id, obfs_key, reused) = match quickstart_profile_for_current(
        &mode,
        &current,
        observed.host.as_ref(),
        observed.ipv6_firewall_available,
        requested_ip_mode,
    ) {
        Ok(result) => result,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    quickstart_apply_port(&mut profile, requested_port);
    current.profiles.retain(|item| item.name != profile.name);
    current.profiles.push(profile.clone());
    if let Some(error) = validate_config_structure(&current) {
        return Ok(Json(super::err_json(error)));
    }
    let next_raw = current.to_ini_string();
    let reparsed = match crate::config::parse_server_config(&next_raw) {
        Ok(config) => config,
        Err(error) => {
            return Ok(Json(super::err_json(format!(
                "Quick Start generated an unreadable config: {error}"
            ))));
        }
    };
    if let Err(error) = validate_web_auth_for_save(&reparsed.web) {
        return Ok(Json(super::err_json(error)));
    }
    if let Err(error) = crate::server::validate_profiles(&reparsed) {
        return Ok(Json(super::err_json(format!(
            "Quick Start config would be rejected at startup: {error}"
        ))));
    }
    if let Err(error) = super::effective_users(&reparsed) {
        return Ok(Json(super::err_json(format!(
            "Quick Start conflicts with existing static user addresses: {error}"
        ))));
    }
    if let Err(error) = observed.check(&reparsed) {
        return Ok(Json(super::err_json(format!(
            "Quick Start conflicts with host networking: {error}"
        ))));
    }
    match external_write_conflict(&canon, &current_raw) {
        Ok(Some(conflict)) => return Ok(Json(conflict)),
        Ok(None) => {}
        Err(error) => return Ok(Json(super::err_json(error))),
    }
    let published = match super::profile_config::publish(
        &state,
        &canon,
        _file_write_guard,
        &current_raw,
        &next_raw,
        &reparsed,
    )
    .await
    {
        Ok(published) => published,
        Err(reply) => return Ok(Json(reply)),
    };
    let web_settings_applied = state.reload_web_settings().await;
    let requires_restart = !web_settings_applied
        || published.requires_restart()
        || needs_full_restart_for_config(&state.config, &reparsed);
    Ok(Json(json!({
        "ok": true,
        "profile": profile,
        "sid": short_id,
        "obfs_key": obfs_key,
        "reused": reused,
        "revision": config_revision(&next_raw),
        "snapshot": published.snapshot,
        "hot_applied": published.live,
        "warning": published.warning,
        "requires_restart": requires_restart,
        "web_settings_applied": web_settings_applied,
        "message": if !web_settings_applied {
            "Quick Start saved the INI, but panel settings were not applied live; inspect the current INI and server logs before restarting."
        } else if reused {
            "Existing profile enabled; credentials preserved and requested IP mode applied."
        } else {
            "Quick Start profile created."
        },
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRename {
    from: String,
    to: String,
}

fn preserve_profile_rename_state(
    current: &crate::config::server::ServerConfig,
    next: &mut crate::config::server::ServerConfig,
    renames: &[ProfileRename],
    users: Option<&crate::config::users::UsersDb>,
) -> anyhow::Result<()> {
    use std::collections::{HashMap, HashSet};

    anyhow::ensure!(renames.len() <= 32, "at most 32 profile renames per save");
    anyhow::ensure!(
        renames.is_empty() || current.auth.users_file == next.auth.users_file,
        "save changes to auth.users_file separately from a profile rename"
    );
    let mut by_target = HashMap::new();
    let mut sources = HashSet::new();
    for edit in renames {
        anyhow::ensure!(
            crate::util::is_valid_profile_name(&edit.from)
                && crate::util::is_valid_profile_name(&edit.to)
                && edit.from != edit.to,
            "invalid profile rename"
        );
        anyhow::ensure!(
            sources.insert(edit.from.as_str()) && !by_target.contains_key(edit.to.as_str()),
            "duplicate profile rename source or destination"
        );
        let source = current
            .profiles
            .iter()
            .find(|p| p.name == edit.from)
            .ok_or_else(|| anyhow::anyhow!("unknown profile to rename: {:?}", edit.from))?;
        anyhow::ensure!(
            !next.profiles.iter().any(|p| p.name == edit.from)
                && next.profiles.iter().any(|p| p.name == edit.to)
                && !current
                    .profiles
                    .iter()
                    .any(|p| p.name == edit.to || p.previous_names.contains(&edit.to)),
            "rename destination {:?} is not a new, unreserved name",
            edit.to
        );
        anyhow::ensure!(
            source.routing.post_up.is_empty() && source.routing.post_down.is_empty(),
            "profile {:?} has file-only lifecycle hooks; rename it in the trusted INI",
            source.name
        );
        let users = users.ok_or_else(|| anyhow::anyhow!("current user ACLs are unavailable"))?;
        anyhow::ensure!(
            !users.users.iter().chain(next.auth.users.iter()).any(|user| user.profiles.contains(&edit.to)),
            "rename destination {:?} already appears in a user allowlist; review those permissions first",
            edit.to
        );
        by_target.insert(edit.to.as_str(), source);
    }

    for profile in &mut next.profiles {
        if let Some(source) = by_target.get(profile.name.as_str()) {
            profile.previous_names = source.previous_names.clone();
            profile.previous_names.push(source.name.clone());
            profile.identity_key = Some(crate::server::profile_identity_path(source));
        } else {
            // These are server-maintained fields. The structured API cannot
            // introduce or silently discard alias ownership by editing JSON.
            profile.previous_names = current
                .profiles
                .iter()
                .find(|p| p.name == profile.name)
                .map(|p| p.previous_names.clone())
                .unwrap_or_default();
        }
    }
    next.validate_profile_aliases()
}

pub async fn put_config(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    let new_config_value = match body.get("config") {
        Some(v) => v.clone(),
        None => return Ok(Json(super::err_json("config field required"))),
    };

    // Serialize the entire read-modify-write sequence, not just the final atomic rename.
    // The expected revision is checked while this guard is held, closing the last-writer-wins
    // window between two panel tabs or Configuration and Quick Start.
    let (_config_write_guard, observed) = match super::preflight::lock(&state, false).await {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let revision_path = state.config_path.lock().await.clone();
    let (_file_write_guard, locked_config_path, original_config_path) =
        match revision_path.as_deref() {
            Some(path) => {
                let canon = match validate_in_whitelist(path, ALLOWED_CONFIG_DIRS) {
                    Ok(path) => path,
                    Err(error) => return Ok(Json(super::err_json(error))),
                };
                match lock_server_config(&canon).await {
                    Ok(guard) => (guard, canon, path.to_string()),
                    Err(error) => return Ok(Json(super::err_json(error))),
                }
            }
            None => {
                return Ok(Json(super::err_json(
                    "config_path not set — running from in-memory config",
                )));
            }
        };
    let current_raw_for_revision =
        match read_trusted_config_text(FsPath::new(&original_config_path), "panel config save") {
            Ok(raw) => raw,
            Err(error) => return Ok(Json(super::err_json(error))),
        };
    if let Some(conflict) = revision_conflict(&body, &current_raw_for_revision) {
        return Ok(Json(conflict));
    }
    let renames: Vec<ProfileRename> = match body.get("profile_renames") {
        Some(value) => match serde_json::from_value(value.clone()) {
            Ok(value) => value,
            Err(error) => {
                return Ok(Json(super::err_json(format!(
                    "invalid profile_renames: {error}"
                ))))
            }
        },
        None => Vec::new(),
    };

    // Deserialize-validate the structure first.
    let mut parsed: crate::config::server::ServerConfig =
        match crate::config::decode_server_form(new_config_value.clone()) {
            Ok(c) => c,
            Err(e) => return Ok(Json(super::err_json(format!("invalid config: {}", e)))),
        };
    // Older panel/API writers need not send a field they have never seen.
    // Omitting it is not permission to re-enable managed firewall ownership.
    if ["firewall", "isolate_profiles", "inter_profile_allow"]
        .iter()
        .any(|key| new_config_value.get(*key).is_none())
    {
        let current = match crate::config::parse_server_config(&current_raw_for_revision) {
            Ok(current) => current,
            Err(error) => return Ok(Json(super::err_json(format!(
                "Cannot preserve omitted server policy settings: {error}. Correct the saved INI or supply all server policy fields explicitly."
            )))),
        };
        if new_config_value.get("firewall").is_none() {
            parsed.firewall = current.firewall;
        }
        if new_config_value.get("isolate_profiles").is_none() {
            parsed.isolate_profiles = current.isolate_profiles;
        }
        if new_config_value.get("inter_profile_allow").is_none() {
            parsed.inter_profile_allow = current.inter_profile_allow;
        }
    }

    // SECURITY: profile/user/group names are serialized as INI section instances
    // (`[profile:<name>]`) and metadata keys as `metadata.<key>` — unlike values,
    // both are emitted BARE. A control character in one splits the line and forges
    // extra config lines on re-parse, which is enough to smuggle a
    // `routing.post_up` hook past the file-only hook restore below and get it run
    // through `/bin/sh -c` on the next start. Reject at the boundary so the
    // operator sees a clear error; `config/format.rs` also strips control chars at
    // serialize time as a fail-closed backstop.
    let name_err = |what: &str, name: &str| {
        format!(
            "{what} {name:?} is invalid — it must be non-empty, at most 128 bytes, and carry no \
             control characters or surrounding whitespace (names become INI section headers, so a \
             newline there could forge config lines)"
        )
    };
    let bad_name = parsed
        .profiles
        .iter()
        .find(|p| !crate::util::is_valid_profile_name(&p.name))
        .map(|p| {
            format!(
                "{}; profile names must not contain commas or path separators",
                name_err("profile name", &p.name)
            )
        })
        .or_else(|| {
            parsed
                .auth
                .groups
                .keys()
                .find(|g| !crate::util::is_valid_ident(g))
                .map(|g| name_err("group name", g))
        })
        .or_else(|| {
            parsed
                .auth
                .users
                .iter()
                .find(|u| !crate::util::is_valid_ident(&u.username))
                .map(|u| name_err("username", &u.username))
        })
        .or_else(|| {
            parsed
                .auth
                .users
                .iter()
                .flat_map(|u| u.metadata.keys())
                .find(|k| !crate::util::is_valid_ident(k))
                .map(|k| name_err("metadata key", k))
        });
    if let Some(e) = bad_name {
        return Ok(Json(super::err_json(e)));
    }
    // Usernames must be UNIQUE, not merely well-formed. The parser keeps the first
    // `[user:x]` block and drops the rest (first-wins, matching `find_user`), so a second
    // block saved through here would silently vanish on the next read — or worse, if the
    // duplicate is the one the admin edited, the change appears to save and has no effect.
    // (Audit 2026-07-27, C7.)
    {
        let mut seen = std::collections::HashSet::new();
        if let Some(dup) = parsed
            .auth
            .users
            .iter()
            .find(|u| !seen.insert(u.username.as_str()))
        {
            return Ok(Json(super::err_json(format!(
                "duplicate username '{}' — each user may appear only once; \
                 only the first entry would ever be used",
                dup.username
            ))));
        }
    }

    // A non-empty admin password_hash must be a REAL Argon2 PHC string. It is applied
    // verbatim, and the hash doubles as the session-signing salt — so a truncated
    // paste or a typed plaintext invalidated every session and could then never
    // verify, locking the operator out of the panel (recoverable only by editing the
    // config on the host). Empty is legal and means "keep the hash already on disk"
    // (see the restore below) — NOT "open access".
    if !parsed.web.password_hash.is_empty() {
        if let Err(e) = super::users::validate_argon2_hash(&parsed.web.password_hash) {
            return Ok(Json(super::err_json(format!(
                "web.password_hash: {e} — use the \"Set password\" button (it hashes for you); \
                 leaving the field empty keeps the current password"
            ))));
        }
    }

    // Reject configs whose logging.file would let GET /api/logs read arbitrary
    // files (e.g. /etc/shadow). Empty / None means "no file logging".
    if let Some(ref log_file) = parsed.logging.file {
        if let Err(e) = validate_path_field(log_file, ALLOWED_LOG_DIRS) {
            return Ok(Json(json!({
                "ok": false,
                "error": format!("logging.file: {}", e),
            })));
        }
    }

    // Reject users_file pointed outside config whitelist.
    if let Err(e) = validate_path_field(&parsed.auth.users_file, ALLOWED_CONFIG_DIRS) {
        return Ok(Json(json!({
            "ok": false,
            "error": format!("auth.users_file: {}", e),
        })));
    }

    // Reject profile identity_key / web TLS cert+key paths outside the config whitelist —
    // otherwise `/api/identity/*/rotate` (or `/api/share`, which generates a missing key)
    // would create/overwrite an arbitrary file (e.g. /etc/cron.d/x) with key bytes.
    for p in &parsed.profiles {
        if let Some(ref id_key) = p.identity_key {
            if let Err(e) = validate_path_field(id_key, ALLOWED_CONFIG_DIRS) {
                return Ok(Json(json!({
                    "ok": false,
                    "error": format!("profile '{}' identity_key: {}", p.name, e),
                })));
            }
        }
        // Reject advertised routes whose CIDR is missing/malformed, or whose
        // gateway is not a bare next hop. Without this the panel happily saves a
        // route with an EMPTY CIDR field (subnet typed into `gateway` instead):
        // it serializes to `route = " gateway=172.16.20.0/24 metric=100"`, parses
        // back with an empty cidr, and every client silently drops it — the admin
        // sees a saved route that never reaches anyone. Fail loudly at authoring time.
        for r in &p.routing.advertised_routes {
            if !crate::util::is_valid_cidr(&r.cidr) {
                return Ok(Json(json!({
                    "ok": false,
                    "error": format!(
                        "profile '{}': route CIDR is missing or invalid ({:?}). \
                         The network goes in the CIDR field, e.g. 172.16.20.0/24 — \
                         `gateway` takes a next-hop IP, not a subnet.",
                        p.name, r.cidr
                    ),
                })));
            }
            if let Some(ref gw) = r.gateway {
                if !crate::util::is_valid_gateway(gw) {
                    return Ok(Json(json!({
                        "ok": false,
                        "error": format!(
                            "profile '{}': route {} — gateway must be a bare next-hop IP \
                             (e.g. 10.0.0.1) or left empty to use the profile's tun address; got {:?}.",
                            p.name, r.cidr, gw
                        ),
                    })));
                }
            }
        }
    }
    if parsed.web.enabled && parsed.web.tls {
        if let Err(e) = validate_path_field(&parsed.web.tls_cert, ALLOWED_TLS_DIRS) {
            return Ok(Json(
                json!({ "ok": false, "error": format!("web.tls_cert: {}", e) }),
            ));
        }
        if let Err(e) = validate_path_field(&parsed.web.tls_key, ALLOWED_TLS_DIRS) {
            return Ok(Json(
                json!({ "ok": false, "error": format!("web.tls_key: {}", e) }),
            ));
        }
    }

    // Resolve and validate the write target. config_path is set at startup and
    // never mutated, but we re-check on every write as defense in depth.
    let config_path = state.config_path.lock().await;
    let target = match config_path.as_ref() {
        Some(p) => p.clone(),
        None => {
            return Ok(Json(json!({
                "ok": false,
                "error": "config_path not set — running from in-memory config",
            })));
        }
    };
    drop(config_path);

    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(p) => p,
        Err(e) => {
            log::error!("Refused config write to '{}': {}", target, e);
            return Ok(Json(json!({
                "ok": false,
                "error": format!("config path rejected: {}", e),
            })));
        }
    };

    if canon != locked_config_path {
        return Ok(Json(super::err_json(
            "config path changed while this save was being prepared; reload and retry",
        )));
    }

    // SECURITY: post_up/post_down run arbitrary commands as root. They are
    // FILE-ONLY — the panel/API must never set or change them, or a panel
    // compromise becomes RCE. Restore each profile's hooks from the current
    // on-disk config (discarding whatever the request sent). A failed read
    // aborts the edit; an unparseable file cannot authorize new hooks.
    let current_for_secrets = match read_trusted_config_text(&canon, "panel config save") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let _rename_users_lock;
    match crate::config::parse_server_config(&current_for_secrets).ok() {
        Some(cur) => {
            let users = if renames.is_empty() {
                None
            } else {
                _rename_users_lock =
                    match crate::server::reservations::lock_users_file(&cur, &canon).await {
                        Ok(lock) => lock,
                        Err(error) => {
                            return Ok(Json(super::err_json(format!(
                                "cannot lock profile ACLs: {error:#}"
                            ))))
                        }
                    };
                match super::effective_users(&cur) {
                    Ok(users) => Some(users),
                    Err(error) => return Ok(Json(super::err_json(error))),
                }
            };
            if let Err(error) =
                preserve_profile_rename_state(&cur, &mut parsed, &renames, users.as_ref())
            {
                return Ok(Json(super::err_json(error.to_string())));
            }
            for p in &mut parsed.profiles {
                let (up, down) = cur
                    .profiles
                    .iter()
                    .find(|c| c.name == p.name)
                    .map(|c| (c.routing.post_up.clone(), c.routing.post_down.clone()))
                    .unwrap_or_default();
                p.routing.post_up = up;
                p.routing.post_down = down;
            }
            // Inline [user:*] password secrets are #[serde(skip_serializing)], so GET
            // stripped them and the structured editor holds no field for them. Restore
            // each inline user's hash/enc from disk (matched by username) so a structured
            // save can't silently wipe them and lock the user out.
            for u in &mut parsed.auth.users {
                if let Some(cur_u) = cur.auth.users.iter().find(|c| c.username == u.username) {
                    u.usage_id = cur_u.usage_id.clone();
                    if u.password_hash.is_empty() {
                        u.password_hash = cur_u.password_hash.clone();
                        u.password_enc = cur_u.password_enc.clone();
                    }
                }
            }
            // The web ADMIN password_hash is #[serde(skip_serializing)] too (stripped
            // from GET so the browser never sees it), so a structured save carries an
            // empty hash. Restore it from disk — otherwise every config save wiped the
            // admin password, and on the next restart the panel refused to start
            // (non-loopback bind + empty password = fail-closed) and locked the operator
            // out. Only the explicit "set password" flow (hashAdminPw) sends a new hash.
            if parsed.web.password_hash.is_empty() {
                parsed.web.password_hash = cur.web.password_hash.clone();
            }
        }
        None => {
            // Can't read the current config to preserve secrets: if inline users exist,
            // refuse rather than overwrite them with empty hashes and lock everyone out.
            if !parsed.auth.users.is_empty()
                || !renames.is_empty()
                || parsed.profiles.iter().any(|p| !p.previous_names.is_empty())
            {
                return Ok(Json(super::err_json(
                    "cannot save: current config is unreadable, so inline [user:*] passwords \
                     can't be preserved — refusing to overwrite and lock users out",
                )));
            }
            for p in &mut parsed.profiles {
                p.routing.post_up.clear();
                p.routing.post_down.clear();
            }
        }
    }

    // The structured form restores its masked admin hash from disk above.
    if let Err(error) = validate_web_auth_for_save(&parsed.web) {
        return Ok(Json(super::err_json(error)));
    }

    // Write flat-INI (the canonical on-disk format) so the file stays
    // consistent with hand-edited configs. Note: structured editing through the
    // UI cannot preserve hand-written comments — for comment-heavy configs, edit
    // the file directly. We serialize the validated struct so the output is a
    // faithful, lossless round-trip of the config.
    // Panel listener, session-key source, users-file path and logging are bound at supervisor startup.
    // A worker-only restart cannot apply them; compare with the boot-time snapshot.
    let needs_full_restart = needs_full_restart_for_config(&state.config, &parsed);

    let config_str = parsed.to_ini_string();
    // Fail-closed defense-in-depth: never write a config we can't read back. The
    // control-char backstops (config/format.rs) already neutralize INI injection
    // through values, names and keys; this catches any residual serialization
    // corruption before it reaches disk (mirrors set_blocked_settings).
    let reparsed = match crate::config::parse_server_config(&config_str) {
        Ok(c) => c,
        Err(e) => {
            return Ok(Json(json!({
                "ok": false,
                "error": format!("refusing to write a config that fails re-parse: {}", e),
            })));
        }
    };
    // SECURITY: the restore loop above is the ONLY thing permitted to set
    // post_up/post_down. Re-parsing successfully is not enough — a forged section
    // or hook line would also parse. Assert the text we are about to write reads
    // back with EXACTLY the hooks we intended and no extra profile: anything else
    // means a name/key smuggled a hook past the guard, and it would run via
    // `/bin/sh -c` on the next start.
    let intended: std::collections::HashMap<&str, (&str, &str)> = parsed
        .profiles
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                (p.routing.post_up.as_str(), p.routing.post_down.as_str()),
            )
        })
        .collect();
    for p in &reparsed.profiles {
        let ok = intended
            .get(p.name.as_str())
            .is_some_and(|(up, down)| *up == p.routing.post_up && *down == p.routing.post_down);
        if !ok {
            log::error!(
                "Refused config write: profile '{}' re-parsed with unexpected lifecycle hooks \
                 (possible INI injection through a name/key)",
                crate::util::log_sanitize(&p.name)
            );
            return Ok(Json(json!({
                "ok": false,
                "error": format!(
                    "refusing to write: profile {:?} reads back with lifecycle hooks the panel \
                     did not intend — post_up/post_down are file-only and cannot be set through \
                     the API",
                    p.name
                ),
            })));
        }
    }
    // Run the SAME profile validation the worker runs at startup, against the text we
    // are about to write. Without this the panel happily saved a config the worker
    // then refused to load (duplicate profile names, `plain` over UDP, obfs with no
    // key, REALITY with no short_id, zero perf params, out-of-range heartbeat) — the
    // operator saw "saved OK" and only found out when Apply/Restart left the data
    // plane down. Validating `reparsed` (not `parsed`) checks exactly what the worker
    // will see on disk.
    if let Err(e) = crate::server::validate_profiles(&reparsed) {
        return Ok(Json(json!({
            "ok": false,
            "error": format!(
                "refusing to write a config the server would reject at startup: {}", e
            ),
        })));
    }
    if let Err(error) = super::effective_users(&reparsed) {
        return Ok(Json(json!({
            "ok": false,
            "error": format!(
                "refusing to write profile reservations that conflict with existing users: {error}"
            ),
        })));
    }
    // Host-state validation must happen BEFORE the new file replaces the working config and
    // before Quick Start asks the supervisor to kill the current worker. Structural validation
    // cannot see a LAN/default-gateway/other-VPN collision; discovering it only in the new
    // worker is too late because the known-good data plane has already been stopped.
    if let Err(e) = observed.check(&reparsed) {
        return Ok(Json(json!({
            "ok": false,
            "error": format!("refusing to save a config that conflicts with host networking: {}", e),
        })));
    }
    match external_write_conflict(&canon, &current_raw_for_revision) {
        Ok(Some(conflict)) => return Ok(Json(conflict)),
        Ok(None) => {}
        Err(error) => return Ok(Json(super::err_json(error))),
    }
    // Renames are a single cold configuration publication. No worker may
    // apply a subset (DNS, pools, admission) using the other profile name.
    let publication = if renames.is_empty() {
        super::profile_config::publish(
            &state,
            &canon,
            _file_write_guard,
            &current_raw_for_revision,
            &config_str,
            &reparsed,
        )
        .await
    } else {
        super::profile_config::persist(&canon, &current_raw_for_revision, &config_str, None)
            .map_err(|error| super::err_json(format!("{error:#}")))
    };
    let published = match publication {
        Ok(published) => published,
        Err(reply) => return Ok(Json(reply)),
    };
    // Apply the panel's own settings (admin password/username, IP allowlist, CSRF
    // origins, public host) LIVE — the supervisor serves the panel from this copy,
    // so they take effect without a restart. Profile/bind/tun/TLS still need one.
    let web_settings_applied = state.reload_web_settings().await;

    let requires_restart =
        !web_settings_applied || needs_full_restart || published.requires_restart();
    let message = if !web_settings_applied {
        "config saved, but panel settings were not applied live; the previous panel authentication remains active. Inspect the current INI and server logs before retrying or restarting."
    } else if needs_full_restart {
        "config saved. A startup-only setting changed (panel listener, session-key source, \
         auth.users_file, server.firewall or logging settings) — apply it with a FULL restart using \
         `Apply & Restart` or `systemctl restart qeli`."
    } else {
        published.message().unwrap_or(
            "config saved — web/panel settings applied live; restart to apply profile/bind/tun changes",
        )
    };
    Ok(Json(json!({
        "ok": true,
        "needs_full_restart": needs_full_restart,
        "web_settings_applied": web_settings_applied,
        "message": message,
        "path": canon.display().to_string(),
        "revision": config_revision(&config_str),
        "snapshot": published.snapshot,
        "hot_applied": published.live,
        "warning": published.warning,
        "requires_restart": requires_restart,
    })))
}

/// Return the on-disk config file **verbatim** (raw INI text, comments intact).
/// The structured `GET /api/config` reflects the parsed struct; this is the
/// actual file the server loads, for the raw-text editor.
pub async fn get_config_raw(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let config_path = state.config_path.lock().await;
    let target = match config_path.as_ref() {
        Some(p) => p.clone(),
        None => {
            return Ok(Json(json!({
                "ok": false,
                "error": "config_path not set — running from in-memory config",
            })));
        }
    };
    drop(config_path);

    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(p) => p,
        Err(e) => {
            return Ok(Json(super::err_json(format!(
                "config path rejected: {}",
                e
            ))));
        }
    };
    match read_config_text(&canon) {
        // Secrets are masked on the way out and restored on the way back in
        // (`put_config_raw`), so the raw editor keeps working without the browser ever
        // holding the admin hash or a user's stored password. (Audit 2026-07-27, P1.)
        Ok(raw) => Ok(Json(json!({
            "ok": true,
            "needs_full_restart": crate::config::parse_server_config(&raw)
                .map(|config| needs_full_restart_for_config(&state.config, &config)).unwrap_or(true),
            "raw": mask_raw_secrets(&raw),
            "path": canon.display().to_string(),
            "masked": RAW_SECRET_MASK,
            "revision": config_revision(&raw),
        }))),
        Err(e) => Ok(Json(super::err_json(format!("read error: {}", e)))),
    }
}

/// Structural checks both config-write paths must apply. Returns the error message.
///
/// The raw editor reached disk through a MUCH thinner gate than the structured one, at
/// identical privilege: no `is_valid_ident` on names that become INI section headers, no
/// uniqueness check on usernames, and no validation of advertised routes. Anything the
/// structured path rejects with an explanation was simply accepted here — so the raw
/// editor was both the easier way to author a broken config and the one that said
/// nothing about it. (Audit 2026-07-27, C2.)
fn validate_config_structure(parsed: &crate::config::server::ServerConfig) -> Option<String> {
    let name_err = |what: &str, name: &str| {
        format!(
            "{what} {name:?} is invalid — it must be non-empty, at most 128 bytes, and carry no \
             control characters or surrounding whitespace (names become INI section headers, so a \
             newline there could forge config lines)"
        )
    };
    if let Some(p) = parsed
        .profiles
        .iter()
        .find(|p| !crate::util::is_valid_profile_name(&p.name))
    {
        return Some(format!(
            "{}; profile names must not contain commas or path separators",
            name_err("profile name", &p.name)
        ));
    }
    if let Some(g) = parsed
        .auth
        .groups
        .keys()
        .find(|g| !crate::util::is_valid_ident(g))
    {
        return Some(name_err("group name", g));
    }
    if let Some(u) = parsed
        .auth
        .users
        .iter()
        .find(|u| !crate::util::is_valid_ident(&u.username))
    {
        return Some(name_err("username", &u.username));
    }
    if let Some(k) = parsed
        .auth
        .users
        .iter()
        .flat_map(|u| u.metadata.keys())
        .find(|k| !crate::util::is_valid_ident(k))
    {
        return Some(name_err("metadata key", k));
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(dup) = parsed
        .auth
        .users
        .iter()
        .find(|u| !seen.insert(u.username.as_str()))
    {
        return Some(format!(
            "duplicate username '{}' — each user may appear only once; \
             only the first entry would ever be used",
            dup.username
        ));
    }
    for p in &parsed.profiles {
        for r in &p.routing.advertised_routes {
            if !crate::util::is_valid_cidr(&r.cidr) {
                return Some(format!(
                    "profile '{}': route CIDR is missing or invalid ({:?}). The network goes in \
                     the CIDR field, e.g. 172.16.20.0/24 — `gateway` takes a next-hop IP, not a \
                     subnet.",
                    p.name, r.cidr
                ));
            }
            if let Some(ref gw) = r.gateway {
                if !crate::util::is_valid_gateway(gw) {
                    return Some(format!(
                        "profile '{}': route {} — gateway must be a bare next-hop IP (e.g. \
                         10.0.0.1) or left empty to use the profile's tun address; got {:?}.",
                        p.name, r.cidr, gw
                    ));
                }
            }
        }
    }
    None
}

/// Keys whose VALUE must never leave the server, in any section.
///
/// The structured `GET /api/config` marks these `#[serde(skip_serializing)]` with
/// comments stating the browser never sees them. The raw editor returned the file
/// byte-for-byte and so handed out exactly what the structured path was careful to
/// withhold: the admin's argon2 verifier (offline-crackable) and every inline user's
/// hash and reversibly-encrypted password. Any XSS or one borrowed panel session
/// was enough to collect them, so masking remains mandatory even with the hardened CSP.
/// (Audit 2026-07-27, P1.)
const RAW_SECRET_KEYS: &[&str] = &["password_hash", "password_enc", "password"];

/// Placeholder shown in place of a secret. Sent back unchanged by the editor, it means
/// "keep what is on disk"; the operator can still overwrite a value by typing a new one.
const RAW_SECRET_MASK: &str = "<unchanged>";

/// Split an INI line into `(key, value)` when it is a `key = value` assignment.
fn ini_kv(line: &str) -> Option<(&str, &str)> {
    let t = line.trim_start();
    if t.starts_with('#') || t.starts_with(';') || t.starts_with('[') {
        return None;
    }
    let (k, v) = t.split_once('=')?;
    Some((k.trim(), v.trim()))
}

/// Replace every secret VALUE with [`RAW_SECRET_MASK`], preserving the rest of the file
/// (comments, ordering, spacing) exactly.
fn mask_raw_secrets(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let eol = &line[body.len()..];
        match ini_kv(body) {
            Some((k, v)) if RAW_SECRET_KEYS.contains(&k) && !v.is_empty() => {
                let indent_len = body.len() - body.trim_start().len();
                out.push_str(&body[..indent_len]);
                out.push_str(k);
                out.push_str(" = ");
                out.push_str(RAW_SECRET_MASK);
                out.push_str(eol);
            }
            _ => out.push_str(line),
        }
    }
    out
}

/// Use the INI parser's canonical identity; formatting never renames a secret owner.
fn canonical_secret_section(header: &str) -> Result<String, String> {
    let doc = crate::config::format::IniDoc::parse(header).map_err(|error| error.to_string())?;
    doc.sections
        .first()
        .map(|section| section.header())
        .ok_or_else(|| "missing INI section".to_string())
}

/// An unresolved mask is an error, never an implicit request to clear credentials.
fn unmask_raw_secrets(incoming: &str, on_disk: &str) -> Result<String, String> {
    let mut disk: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut section = String::new();
    for line in on_disk.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = canonical_secret_section(t)?;
            continue;
        }
        if let Some((k, v)) = ini_kv(line) {
            if RAW_SECRET_KEYS.contains(&k)
                && disk
                    .insert((section.clone(), k.to_string()), v.to_string())
                    .is_some()
            {
                return Err(format!(
                    "ambiguous secret {k} in {section}; resolve the duplicate on disk first"
                ));
            }
        }
    }

    let mut out = String::with_capacity(incoming.len());
    let mut section = String::new();
    for line in incoming.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let eol = &line[body.len()..];
        let t = body.trim();
        if t.starts_with('[') {
            section = canonical_secret_section(t)?;
            out.push_str(line);
            continue;
        }
        match ini_kv(body) {
            Some((k, v)) if RAW_SECRET_KEYS.contains(&k) && v == RAW_SECRET_MASK => {
                let real = disk
                    .get(&(section.clone(), k.to_string()))
                    .cloned()
                    .ok_or_else(|| format!("cannot preserve masked secret {k} in {section}: no matching value on disk; enter a new value explicitly"))?;
                let indent_len = body.len() - body.trim_start().len();
                out.push_str(&body[..indent_len]);
                out.push_str(k);
                out.push_str(" = ");
                out.push_str(&real);
                out.push_str(eol);
            }
            _ => out.push_str(line),
        }
    }
    Ok(out)
}

/// Write raw INI text **verbatim** (preserving hand-written comments/formatting),
/// after validating it parses into a `ServerConfig`. Same path-field guards as the
/// structured PUT, so a hostile config can't redirect log/users reads outside the
/// whitelist.
pub async fn put_config_raw(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    if !body.get("raw").is_some_and(Value::is_string) {
        return Ok(Json(super::err_json("raw field required")));
    }
    save_raw_config(state, body, None).await
}

pub async fn put_user_ip_reservations(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    use crate::server::control::{run_user_transaction, supervised_command};
    if state.worker_tx.is_some() {
        let reply = supervised_command(
            &state,
            json!({
                "cmd": "save-ip-reservations", "username": username, "reservations": body
            }),
        )
        .await;
        match reply.and_then(|reply| {
            let message = reply["message"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing save result"))?;
            Ok(serde_json::from_str::<Value>(message)?)
        }) {
            Ok(result) => Ok(Json(result)),
            Err(error) => {
                log::warn!("VPN worker did not confirm the reservation update: {error:#}");
                Ok(Json(json!({
                    "ok": false,
                    "confirmation_unknown": true,
                    "error": "Save was not confirmed. Reload the addresses to check the result."
                })))
            }
        }
    } else {
        static WRITES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        Ok(Json(
            run_user_transaction(&WRITES, save_user_ip_reservations(state, username, body))
                .await
                .unwrap_or_else(super::err_json),
        ))
    }
}

pub(crate) async fn save_user_ip_reservations(
    state: Arc<ServerState>,
    username: String,
    body: Value,
) -> Value {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        save_raw_config(state, body, Some(username)),
    )
    .await;
    match result {
        Ok(Ok(Json(value))) => value,
        Ok(Err((_, Json(value)))) => value,
        Err(_) => super::err_json("The VPN worker is busy. Retry saving the reserved addresses."),
    }
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReservationFamily {
    Ipv4,
    Ipv6,
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct UserReservationEdit {
    profile: String,
    family: ReservationFamily,
    address: Value,
}

fn reservation_user<'a>(
    db: &'a crate::config::users::UsersDb,
    username: &str,
    body: &Value,
) -> anyhow::Result<&'a crate::config::users::UserEntry> {
    let revision = body
        .get("expected_user_revision")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("A current user revision is required. Reopen the user."))?;
    db.find_user(username)
        .filter(|user| super::users::user_revision(user) == revision)
        .ok_or_else(|| {
            anyhow::anyhow!("The user changed or was removed. Reload and review before retrying.")
        })
}

/// Edit only this login's reservation keys; leave accounts, comments and other INI
/// bytes alone. The shared raw writer reparses, validates and snapshots the result.
fn patch_user_reservations(
    raw: &str,
    config: &crate::config::server::ServerConfig,
    user: &crate::config::users::UserEntry,
    edits: Vec<UserReservationEdit>,
) -> anyhow::Result<String> {
    use crate::config::server::IpMode;
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    type Changes = BTreeMap<String, BTreeMap<String, Option<String>>>;
    anyhow::ensure!(
        crate::util::is_valid_ident(&user.username) && !user.username.contains('='),
        "Username cannot be used in a reservation key"
    );
    anyhow::ensure!(!edits.is_empty(), "No reservation changes");
    let mut changes = Changes::new();
    for edit in edits {
        let profile = config
            .profiles
            .iter()
            .find(|p| p.name == edit.profile)
            .ok_or_else(|| anyhow::anyhow!("Unknown server profile {:?}", edit.profile))?;
        anyhow::ensure!(
            profile.enabled && user.allowed_on_profile(&profile.name),
            "User cannot edit reservations on profile {:?}",
            profile.name
        );
        let requested = match &edit.address {
            Value::Null => None,
            Value::String(value) => Some(value.trim()),
            _ => anyhow::bail!("Reservation address must be an IP address or null"),
        };
        let (prefix, ip) = match edit.family {
            ReservationFamily::Ipv4 => {
                anyhow::ensure!(
                    profile.tun.ip_mode != IpMode::Ipv6,
                    "IPv4 is disabled on profile {:?}",
                    profile.name
                );
                let ip = requested
                    .map(str::parse::<Ipv4Addr>)
                    .transpose()
                    .map_err(|_| {
                        anyhow::anyhow!("Invalid IPv4 reservation on profile {:?}", profile.name)
                    })?;
                ("pool.reservation.", ip.map(|ip| ip.to_string()))
            }
            ReservationFamily::Ipv6 => {
                anyhow::ensure!(
                    profile.tun.ip_mode != IpMode::Ipv4,
                    "IPv6 is disabled on profile {:?}",
                    profile.name
                );
                let ip = requested
                    .map(str::parse::<Ipv6Addr>)
                    .transpose()
                    .map_err(|_| {
                        anyhow::anyhow!("Invalid IPv6 reservation on profile {:?}", profile.name)
                    })?;
                ("pool.ipv6.reservation.", ip.map(|ip| ip.to_string()))
            }
        };
        let previous = changes
            .entry(format!("[profile:{}]", profile.name))
            .or_default()
            .insert(format!("{prefix}{}", user.username), ip);
        anyhow::ensure!(previous.is_none(), "Duplicate reservation edit");
    }

    // Replace existing assignments in place. Insert missing ones before leaving the
    // section, without reserializing unrelated fields or exposing the raw INI.
    fn finish_section(changes: &mut Changes, section: &str, out: &mut String, eol: &str) {
        if let Some(keys) = changes.remove(section) {
            for (key, value) in keys {
                if let Some(value) = value {
                    if !out.ends_with('\n') {
                        out.push_str(eol);
                    }
                    out.push_str(&format!("{key} = {value}{eol}"));
                }
            }
        }
    }
    let mut out = String::with_capacity(raw.len());
    let mut section = String::new();
    let default_eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    for line in raw.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('[') {
            finish_section(&mut changes, &section, &mut out, default_eol);
            section = canonical_secret_section(t).map_err(anyhow::Error::msg)?;
        } else if let Some((key, _)) = ini_kv(line) {
            if let Some(value) = changes.get_mut(&section).and_then(|keys| keys.remove(key)) {
                if let Some(value) = value {
                    let body = line.trim_end_matches(['\r', '\n']);
                    let eol = &line[body.len()..];
                    let key_and_space = body.split_once('=').expect("parsed assignment").0;
                    out.push_str(&format!("{key_and_space}= {value}{eol}"));
                }
                continue;
            }
        }
        out.push_str(line);
    }
    finish_section(&mut changes, &section, &mut out, default_eol);
    anyhow::ensure!(
        changes.is_empty(),
        "Reservation profile section not found in INI"
    );
    Ok(out)
}

async fn save_raw_config(
    state: Arc<ServerState>,
    body: Value,
    reservation_username: Option<String>,
) -> Result<Json<Value>, AuthError> {
    // A reservation does not change the host's network configuration. The
    // worker checks it against its own live pool before publishing the INI.
    let (_config_write_guard, observed) = if reservation_username.is_some() {
        (state.config_write_lock.clone().lock_owned().await, None)
    } else {
        match super::preflight::lock(&state, false).await {
            Ok((guard, observed)) => (guard, Some(observed)),
            Err(error) => return Ok(Json(super::err_json(error))),
        }
    };
    let revision_path = state.config_path.lock().await.clone();
    let (_file_write_guard, locked_config_path, original_config_path) =
        match revision_path.as_deref() {
            Some(path) => {
                let canon = match validate_in_whitelist(path, ALLOWED_CONFIG_DIRS) {
                    Ok(path) => path,
                    Err(error) => return Ok(Json(super::err_json(error))),
                };
                match lock_server_config(&canon).await {
                    Ok(guard) => (guard, canon, path.to_string()),
                    Err(error) => return Ok(Json(super::err_json(error))),
                }
            }
            None => {
                return Ok(Json(super::err_json(
                    "config_path not set — running from in-memory config",
                )));
            }
        };
    let current_raw_for_revision =
        match read_trusted_config_text(FsPath::new(&original_config_path), "panel config save") {
            Ok(raw) => raw,
            Err(error) => return Ok(Json(super::err_json(error))),
        };
    if let Some(conflict) = revision_conflict(&body, &current_raw_for_revision) {
        return Ok(Json(conflict));
    }

    // Put back any secret the editor received masked, BEFORE parsing — otherwise the
    // placeholder would be validated as an argon2 hash and the save would either fail or
    // (worse) persist the placeholder and lock the operator out. Restoration is keyed by
    // (section, key), so hashes cannot be swapped between users. (Audit 2026-07-27, P1.)
    let mut reservation_edits = Vec::new();
    let raw = if let Some(username) = &reservation_username {
        let patch = (|| -> anyhow::Result<String> {
            let (config, findings) =
                crate::config::parse_server_config_reporting(&current_raw_for_revision)?;
            anyhow::ensure!(
                findings.is_empty(),
                "Resolve invalid INI values in Configuration first"
            );
            let db = super::effective_users(&config).map_err(anyhow::Error::msg)?;
            let user = reservation_user(&db, username, &body)?;
            reservation_edits =
                serde_json::from_value(body.get("edits").cloned().unwrap_or(Value::Null))?;
            patch_user_reservations(
                &current_raw_for_revision,
                &config,
                user,
                reservation_edits.clone(),
            )
        })();
        match patch {
            Ok(raw) => raw,
            Err(error) => return Ok(Json(super::err_json(error.to_string()))),
        }
    } else {
        let on_disk = match read_trusted_config_text(&locked_config_path, "panel config save") {
            Ok(raw) => raw,
            Err(error) => return Ok(Json(super::err_json(error))),
        };
        match unmask_raw_secrets(body["raw"].as_str().expect("checked raw body"), &on_disk) {
            Ok(raw) => raw,
            Err(error) => return Ok(Json(super::err_json(error))),
        }
    };

    // Validate by parsing — catches INI syntax errors and invalid/missing values.
    //
    // Findings are FATAL here, unlike at server startup, and the difference is what refusing
    // costs. Aborting a start over a long-standing typo takes a working server down on
    // upgrade, so the boot path only warns. Refusing a SAVE costs nothing: the operator is
    // looking at the very text that is wrong and gets told which key, with the running config
    // untouched. Accepting it silently is how `web.tls = ture` — or a key written twice — got
    // written to disk and then read as its default. (Audit 2026-08-01, §3.)
    let (parsed, findings) = match crate::config::parse_server_config_reporting(&raw) {
        Ok(v) => v,
        Err(e) => return Ok(Json(super::err_json(format!("invalid config: {}", e)))),
    };
    if !findings.is_empty() {
        return Ok(Json(super::err_json(format!(
            "{} problem(s) whose defaults would be substituted silently: {}",
            findings.len(),
            findings.join("; ")
        ))));
    }

    if let Err(error) = validate_web_auth_for_save(&parsed.web) {
        return Ok(Json(super::err_json(error)));
    }
    if let Some(ref log_file) = parsed.logging.file {
        if let Err(e) = validate_path_field(log_file, ALLOWED_LOG_DIRS) {
            return Ok(Json(super::err_json(format!("logging.file: {}", e))));
        }
    }
    if let Err(e) = validate_path_field(&parsed.auth.users_file, ALLOWED_CONFIG_DIRS) {
        return Ok(Json(super::err_json(format!("auth.users_file: {}", e))));
    }
    // Same Argon2 check as the structured path — the raw editor is the likelier place
    // to hand-type a bad hash and lock yourself out of the panel.
    if !parsed.web.password_hash.is_empty() {
        if let Err(e) = super::users::validate_argon2_hash(&parsed.web.password_hash) {
            return Ok(Json(super::err_json(format!("web.password_hash: {e}"))));
        }
    }
    for p in &parsed.profiles {
        if let Some(ref id_key) = p.identity_key {
            if let Err(e) = validate_path_field(id_key, ALLOWED_CONFIG_DIRS) {
                return Ok(Json(super::err_json(format!(
                    "profile '{}' identity_key: {}",
                    p.name, e
                ))));
            }
        }
    }
    if parsed.web.enabled && parsed.web.tls {
        if let Err(e) = validate_path_field(&parsed.web.tls_cert, ALLOWED_TLS_DIRS) {
            return Ok(Json(super::err_json(format!("web.tls_cert: {}", e))));
        }
        if let Err(e) = validate_path_field(&parsed.web.tls_key, ALLOWED_TLS_DIRS) {
            return Ok(Json(super::err_json(format!("web.tls_key: {}", e))));
        }
    }

    let config_path = state.config_path.lock().await;
    let target = match config_path.as_ref() {
        Some(p) => p.clone(),
        None => {
            return Ok(Json(json!({
                "ok": false,
                "error": "config_path not set — running from in-memory config",
            })));
        }
    };
    drop(config_path);

    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(p) => p,
        Err(e) => {
            log::error!("Refused raw config write to '{}': {}", target, e);
            return Ok(Json(super::err_json(format!(
                "config path rejected: {}",
                e
            ))));
        }
    };

    if canon != locked_config_path {
        return Ok(Json(super::err_json(
            "config path changed while this save was being prepared; reload and retry",
        )));
    }

    // SECURITY: post_up/post_down are file-only (they execute commands as root).
    // The raw editor must not introduce or change them — reject if the submitted
    // config's hooks differ from what's currently on disk.
    let current_for_hooks = match read_trusted_config_text(&canon, "panel config save") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let on_disk = crate::config::parse_server_config(&current_for_hooks).ok();
    for p in &parsed.profiles {
        let (cur_up, cur_down) = on_disk
            .as_ref()
            .and_then(|c| c.profiles.iter().find(|x| x.name == p.name))
            .map(|x| (x.routing.post_up.as_str(), x.routing.post_down.as_str()))
            .unwrap_or(("", ""));
        if p.routing.post_up != cur_up || p.routing.post_down != cur_down {
            return Ok(Json(super::err_json(format!(
                "profile '{}': post_up/post_down can only be set by editing the config file directly, not via the panel",
                p.name
            ))));
        }
    }

    // Same STRUCTURAL validation as the structured path — names, unique usernames,
    // advertised routes. (Audit 2026-07-27, C2.)
    if let Some(e) = validate_config_structure(&parsed) {
        return Ok(Json(super::err_json(e)));
    }

    // Same startup validation as the structured path: the raw editor is the EASIER
    // way to produce a config the worker refuses (deleting a whole `performance`
    // object yields derived-Default zeros, not the documented defaults), so it must
    // not be the unchecked one. `parsed` here is the submitted text already parsed.
    if let Err(e) = crate::server::validate_profiles(&parsed) {
        return Ok(Json(super::err_json(format!(
            "refusing to write a config the server would reject at startup: {}",
            e
        ))));
    }
    let users_check = super::effective_users(&parsed).and_then(|db| {
        if let Some(username) = &reservation_username {
            reservation_user(&db, username, &body).map_err(|error| error.to_string())?;
        }
        Ok(())
    });
    if let Err(error) = users_check {
        return Ok(Json(super::err_json(format!(
            "refusing raw config with profile reservations that conflict with existing users: {error}"
        ))));
    }

    if let Some(Err(e)) = observed.as_ref().map(|snapshot| snapshot.check(&parsed)) {
        return Ok(Json(super::err_json(format!(
            "refusing to write a config that conflicts with host networking: {}",
            e
        ))));
    }

    match external_write_conflict(&canon, &current_raw_for_revision) {
        Ok(Some(conflict)) => return Ok(Json(conflict)),
        Ok(None) => {}
        Err(error) => return Ok(Json(super::err_json(error))),
    }
    if let Some(username) = &reservation_username {
        use crate::server::reservations::{self, AddressEdit};
        let mut edits = reservations::ProfileEdits::new();
        for edit in reservation_edits {
            let Some(profile) = parsed.profiles.iter().find(|p| p.name == edit.profile) else {
                return Ok(Json(super::err_json(
                    "Reservation profile missing after validation",
                )));
            };
            let address = match edit.family {
                ReservationFamily::Ipv4 => profile
                    .pool
                    .static_reservations
                    .get(username)
                    .map(|value| value.parse())
                    .transpose()
                    .map(AddressEdit::V4),
                ReservationFamily::Ipv6 => profile
                    .pool
                    .ipv6
                    .static_reservations
                    .get(username)
                    .map(|value| value.parse())
                    .transpose()
                    .map(AddressEdit::V6),
            };
            match address {
                Ok(address) => edits.entry(edit.profile).or_default().push(address),
                Err(error) => return Ok(Json(super::err_json(error.to_string()))),
            }
        }
        let result = reservations::apply(&state, reservations::Update {
            config: &parsed,
            config_path: &canon,
            username,
            user_revision: body["expected_user_revision"].as_str().unwrap_or_default(),
            edits: &edits,
        }, |live| {
            if let Some(conflict) = external_write_conflict(&canon, &current_raw_for_revision)
                .map_err(anyhow::Error::msg)? {
                anyhow::bail!("{}", conflict["error"].as_str().unwrap_or("Configuration changed"));
            }
            let mut result = json!({
                "ok": true,
                "applied": live.applied,
                "changed": live.changed || raw != current_raw_for_revision,
                "requires_restart": live.requires_restart,
                "revision": config_revision(&raw)
            });
            if raw != current_raw_for_revision {
                let snapshot = snapshot_before_changed_write(&canon, &current_raw_for_revision, &raw)
                    .map_err(|error| anyhow::anyhow!("refusing to save without a rollback snapshot: {error}"))?;
                if let Err(error) = write_server_config(&canon, &raw) {
                    if !crate::util::atomic_write_was_published(&error) {
                        anyhow::bail!("write error: {error}");
                    }
                    log::warn!("Reservation config was published with uncertain durability: {error:#}");
                    result["warning"] = json!("IP reservation changes were written, but durable storage could not be confirmed.");
                }
                result["snapshot"] = json!(snapshot);
            }
            Ok(result)
        }).await;
        return Ok(Json(
            result.unwrap_or_else(|error| super::err_json(format!("{error:#}"))),
        ));
    }
    let published = match super::profile_config::publish(
        &state,
        &canon,
        _file_write_guard,
        &current_raw_for_revision,
        &raw,
        &parsed,
    )
    .await
    {
        Ok(published) => published,
        Err(reply) => return Ok(Json(reply)),
    };
    // Apply the panel's own settings live (see put_config); restart still needed
    // for profile/bind/tun/TLS.
    let web_settings_applied = state.reload_web_settings().await;

    // Report startup-only changes exactly as the structured editor does. A worker-only
    // restart cannot change the panel listener, session-key source, users-file path
    // or supervisor logging.
    let needs_full_restart = needs_full_restart_for_config(&state.config, &parsed);

    let requires_restart =
        !web_settings_applied || needs_full_restart || published.requires_restart();
    let message = if !web_settings_applied {
        "raw config saved (comments preserved), but panel settings were not applied live; the previous panel authentication remains active. Inspect the current INI and server logs before retrying or restarting."
    } else if needs_full_restart {
        "raw config saved (comments preserved). A startup-only setting changed (panel listener, session-key source, auth.users_file, server.firewall or logging settings); apply it with a FULL restart using the panel restart action or `systemctl restart qeli`."
    } else {
        published.message().unwrap_or(
            "raw config saved (comments preserved) — web/panel settings applied live; restart to apply profile/bind/tun changes",
        )
    };

    Ok(Json(json!({
        "ok": true,
        "message": message,
        "needs_full_restart": needs_full_restart,
        "web_settings_applied": web_settings_applied,
        "path": canon.display().to_string(),
        "revision": config_revision(&raw),
        "snapshot": published.snapshot,
        "hot_applied": published.live,
        "warning": published.warning,
        "requires_restart": requires_restart,
    })))
}

#[cfg(test)]
mod user_reservation_tests {
    use super::*;
    use crate::config::users::{UserEntry, UsersDb};

    fn fixture() -> String {
        [
            "# keep this comment",
            "[profile: edge ]",
            "tun.ip_mode = dual",
            "tun.address = 10.9.0.1",
            "tun.ipv6_address = fd71:e1:1234:1::1",
            "pool.cidr = 10.9.0.0/24",
            "pool.ipv6.cidr = fd71:e1:1234:1::/64",
            "pool.reservation.alice = 10.9.0.5",
            "pool.reservation.bob = 10.9.0.6",
            "[profile:udp]",
            "tun.address = 10.9.1.1",
            "pool.cidr = 10.9.1.0/24",
            "pool.reservation.alice = 10.9.1.20",
        ]
        .join("\r\n")
    }

    fn alice(profiles: &[&str]) -> UserEntry {
        UserEntry {
            username: "alice".into(),
            enabled: true,
            profiles: profiles.iter().map(|name| (*name).into()).collect(),
            ..Default::default()
        }
    }

    fn edit(
        profile: &str,
        family: ReservationFamily,
        address: Option<&str>,
    ) -> UserReservationEdit {
        UserReservationEdit {
            profile: profile.into(),
            family,
            address: json!(address),
        }
    }

    #[test]
    fn user_reservations_edit_both_families_and_preserve_unrelated_ini() {
        let raw = fixture();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let user = alice(&[]);
        let candidate = patch_user_reservations(
            &raw,
            &config,
            &user,
            vec![
                edit("edge", ReservationFamily::Ipv4, Some("10.9.0.10")),
                edit("edge", ReservationFamily::Ipv6, Some("fd71:e1:1234:1::10")),
                edit("udp", ReservationFamily::Ipv4, None),
            ],
        )
        .unwrap();
        assert!(candidate.starts_with("# keep this comment\r\n[profile: edge ]\r\n"));
        assert!(candidate
            .contains("pool.reservation.alice = 10.9.0.10\r\npool.reservation.bob = 10.9.0.6\r\n"));
        assert!(
            candidate.contains("pool.ipv6.reservation.alice = fd71:e1:1234:1::10\r\n[profile:udp]")
        );
        assert!(!candidate.contains("10.9.1.20"));
        let config = crate::config::parse_server_config(&candidate).unwrap();
        let db = UsersDb {
            users: vec![user],
            ..Default::default()
        };
        crate::server::validate_static_address_sources(&config, &db).unwrap();
        assert_eq!(
            config.profiles[0].pool.static_reservations["alice"],
            "10.9.0.10"
        );
        assert_eq!(
            config.profiles[0].pool.ipv6.static_reservations["alice"],
            "fd71:e1:1234:1::10"
        );
        assert!(!config.profiles[1]
            .pool
            .static_reservations
            .contains_key("alice"));
    }

    #[test]
    fn user_reservations_can_replace_legacy_addresses_repeatedly() {
        let mut raw = fixture();
        let mut user = alice(&["edge"]);
        user.static_ip = Some("10.9.0.5".into());
        user.static_ipv6 = Some("fd71:e1:1234:1::5".into());
        let users = UsersDb {
            users: vec![user.clone()],
            ..Default::default()
        };
        for suffix in [11, 12] {
            let config = crate::config::parse_server_config(&raw).unwrap();
            crate::server::effective_users_from_external(&config, users.clone()).unwrap();
            raw = patch_user_reservations(
                &raw,
                &config,
                &user,
                vec![
                    edit(
                        "edge",
                        ReservationFamily::Ipv4,
                        Some(&format!("10.9.0.{suffix}")),
                    ),
                    edit(
                        "edge",
                        ReservationFamily::Ipv6,
                        Some(&format!("fd71:e1:1234:1::{suffix}")),
                    ),
                ],
            )
            .unwrap();
            let candidate = crate::config::parse_server_config(&raw).unwrap();
            let effective =
                crate::server::effective_users_from_external(&candidate, users.clone()).unwrap();
            assert_eq!(
                effective.find_user("alice").unwrap().static_ip,
                user.static_ip
            );
            assert_eq!(
                effective.find_user("alice").unwrap().static_ipv6,
                user.static_ipv6
            );
            assert_eq!(
                candidate.profiles[0].pool.static_reservations["alice"],
                format!("10.9.0.{suffix}")
            );
            assert_eq!(
                candidate.profiles[0].pool.ipv6.static_reservations["alice"],
                format!("fd71:e1:1234:1::{suffix}")
            );
            assert_eq!(
                candidate.profiles[0].pool.static_reservations["bob"],
                "10.9.0.6"
            );
            assert_eq!(
                candidate.profiles[1].pool.static_reservations["alice"],
                "10.9.1.20"
            );
        }
    }

    #[test]
    fn profile_editors_share_reservation_precedence_and_collision_checks() {
        use crate::config::server::ServerConfig;

        let raw = fixture();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let mut user = alice(&["edge"]);
        user.static_ip = Some("10.9.0.5".into());
        user.static_ipv6 = Some("fd71:e1:1234:1::5".into());
        let users = UsersDb {
            users: vec![user],
            ..Default::default()
        };
        let mut structured = serde_json::to_value(&config).unwrap();
        structured["profiles"][0]["pool"]["static_reservations"]["alice"] = json!("10.9.0.11");
        structured["profiles"][0]["pool"]["ipv6"]["static_reservations"]["alice"] =
            json!("fd71:e1:1234:1::11");
        let structured: ServerConfig = serde_json::from_value(structured).unwrap();
        let raw_edit = raw
            .replace("pool.reservation.alice = 10.9.0.5", "pool.reservation.alice = 10.9.0.11")
            .replace("pool.ipv6.cidr = fd71:e1:1234:1::/64", "pool.ipv6.cidr = fd71:e1:1234:1::/64\r\npool.ipv6.reservation.alice = fd71:e1:1234:1::11");
        for incoming in [structured.to_ini_string(), raw_edit] {
            let candidate = crate::config::parse_server_config(&incoming).unwrap();
            crate::server::effective_users_from_external(&candidate, users.clone()).unwrap();
            for (static_ip, static_ipv6) in [
                (Some("10.9.0.11".into()), None),
                (None, Some("fd71:e1:1234:1::11".into())),
            ] {
                let mut conflict = users.clone();
                conflict.users.push(UserEntry {
                    username: "charlie".into(),
                    enabled: true,
                    profiles: vec!["edge".into()],
                    static_ip,
                    static_ipv6,
                    ..Default::default()
                });
                let error = crate::server::effective_users_from_external(&candidate, conflict)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("reservation.alice"), "{error}");
            }
        }
    }

    #[test]
    fn user_reservations_refuse_wrong_family_permissions_duplicates_and_outside_pool() {
        let raw = fixture();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let user = alice(&["edge"]);
        assert!(patch_user_reservations(
            &raw,
            &config,
            &user,
            vec![edit("udp", ReservationFamily::Ipv4, None)]
        )
        .is_err());
        assert!(patch_user_reservations(
            &raw,
            &config,
            &alice(&[]),
            vec![edit("udp", ReservationFamily::Ipv6, None)]
        )
        .is_err());
        assert!(patch_user_reservations(
            &raw,
            &config,
            &user,
            vec![
                edit("edge", ReservationFamily::Ipv4, None),
                edit("edge", ReservationFamily::Ipv4, Some("10.9.0.10")),
            ]
        )
        .is_err());
        let wrong_pool = patch_user_reservations(
            &raw,
            &config,
            &user,
            vec![edit("edge", ReservationFamily::Ipv4, Some("10.9.1.10"))],
        )
        .unwrap();
        let wrong_pool = crate::config::parse_server_config(&wrong_pool).unwrap();
        let db = UsersDb {
            users: vec![user],
            ..Default::default()
        };
        assert!(crate::server::validate_static_address_sources(&wrong_pool, &db).is_err());
    }

    #[test]
    fn user_reservation_revision_checks_account_changes() {
        let user = alice(&["edge"]);
        let revision = super::super::users::user_revision(&user);
        let mut db = UsersDb {
            users: vec![user],
            ..Default::default()
        };
        let body = json!({"expected_user_revision":revision});
        assert!(reservation_user(&db, "alice", &body).is_ok());
        db.users[0].profiles = vec!["udp".into()];
        assert!(reservation_user(&db, "alice", &body).is_err());
        assert!(reservation_user(&db, "alice", &json!({})).is_err());
    }
}

fn valid_history_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id.ends_with(".conf")
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && id != ".conf"
}

fn read_config_history_entries(dir: &FsPath, current: &str) -> Result<Vec<Value>, String> {
    match std::fs::symlink_metadata(dir) {
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Err("config history path is not a real directory".to_string());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("inspect config history {}: {error}", dir.display())),
    }
    let mut snapshots = Vec::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|error| format!("read config history {}: {error}", dir.display()))?
    {
        let entry = entry
            .map_err(|error| format!("enumerate config history {}: {error}", dir.display()))?;
        let id = entry.file_name().to_string_lossy().to_string();
        if !valid_history_id(&id) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| format!("inspect config history entry {id}: {error}"))?;
        if !kind.is_file() || kind.is_symlink() {
            continue;
        }
        let created = id
            .split('-')
            .next()
            .and_then(|part| part.parse::<u64>().ok())
            .unwrap_or(0);
        snapshots.push((created, id, entry.path()));
    }
    snapshots.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut entries = Vec::new();
    for (created, id, path) in snapshots.into_iter().take(CONFIG_HISTORY_KEEP) {
        let raw = read_config_text(path)
            .map_err(|error| format!("read config history entry {id}: {error}"))?;
        // Compare the actual files, not the next snapshot: pre-save snapshots can
        // be missing, and several writes can share the same timestamp.
        let identical = raw == current;
        let details = if identical {
            Default::default()
        } else {
            super::super::audit::changes::diff(current, &raw)
        };
        entries.push(json!({
            "id": id,
            "created": created,
            "bytes": raw.len(),
            "revision": config_revision(&raw),
            "identical": identical,
            "details": details,
        }));
    }
    Ok(entries)
}

pub async fn list_config_history(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let Some(target) = state.config_path.lock().await.clone() else {
        return Ok(Json(super::err_json(
            "config_path not set — running from in-memory config",
        )));
    };
    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(path) => path,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let dir = match config_history_dir(&canon) {
        Ok(dir) => dir,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let current = match read_trusted_config_text(FsPath::new(&target), "panel config history") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let entries = match read_config_history_entries(&dir, &current) {
        Ok(entries) => entries,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    Ok(Json(json!({
        "ok": true, "entries": entries, "current_revision": config_revision(&current)
    })))
}

fn snapshot_revision_matches(body: &Value, raw: &str) -> bool {
    // Older API clients only send expected_revision for the current file.
    body.get("expected_snapshot_revision").is_none_or(|value| {
        value
            .as_str()
            .is_some_and(|expected| expected == config_revision(raw))
    })
}

pub async fn restore_config_history(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    _guard: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    if !valid_history_id(&id) {
        return Ok(Json(super::err_json("invalid config history id")));
    }
    let (_config_write_guard, observed) = match super::preflight::lock(&state, false).await {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let Some(target) = state.config_path.lock().await.clone() else {
        return Ok(Json(super::err_json(
            "config_path not set — running from in-memory config",
        )));
    };
    let canon = match validate_in_whitelist(&target, ALLOWED_CONFIG_DIRS) {
        Ok(path) => path,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let _file_write_guard = match lock_server_config(&canon).await {
        Ok(guard) => guard,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let current_raw = match read_trusted_config_text(FsPath::new(&target), "panel config save") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Some(conflict) = revision_conflict(&body, &current_raw) {
        return Ok(Json(conflict));
    }
    let history_dir = match config_history_dir(&canon) {
        Ok(dir) => dir,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    match std::fs::symlink_metadata(&history_dir) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Ok(Json(super::err_json(
                "config history path is not a real directory",
            )));
        }
        Err(error) => {
            return Ok(Json(super::err_json(format!(
                "inspect config history: {error}"
            ))));
        }
    }
    let snapshot_path = history_dir.join(&id);
    let snapshot_meta = match std::fs::symlink_metadata(&snapshot_path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
        Ok(_) => {
            return Ok(Json(super::err_json(
                "config snapshot is not a regular file",
            )));
        }
        Err(error) => {
            return Ok(Json(super::err_json(format!(
                "inspect config snapshot {id}: {error}"
            ))));
        }
    };
    if snapshot_meta.len() > crate::server::MAX_SERVER_INI_BYTES {
        return Ok(Json(super::err_json(
            "config snapshot is unexpectedly large",
        )));
    }
    let raw = match read_trusted_config_text(&snapshot_path, "panel config snapshot restore") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if !snapshot_revision_matches(&body, &raw) {
        return Ok(Json(super::err_json(
            "The snapshot changed. Reopen configuration history before restoring.",
        )));
    }
    let (parsed, findings) = match crate::config::parse_server_config_reporting(&raw) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Ok(Json(super::err_json(format!(
                "snapshot is no longer parseable: {error}"
            ))));
        }
    };
    if !findings.is_empty() {
        return Ok(Json(super::err_json(format!(
            "snapshot has {} invalid setting(s): {}",
            findings.len(),
            findings.join("; ")
        ))));
    }
    if let Err(error) = validate_web_auth_for_save(&parsed.web) {
        return Ok(Json(super::err_json(error)));
    }
    if let Some(error) = validate_config_structure(&parsed) {
        return Ok(Json(super::err_json(error)));
    }
    if let Err(error) = crate::server::validate_profiles(&parsed) {
        return Ok(Json(super::err_json(format!(
            "snapshot would be rejected at startup: {error}"
        ))));
    }
    if let Err(error) = super::effective_users(&parsed) {
        return Ok(Json(super::err_json(format!(
            "snapshot conflicts with existing static user addresses: {error}"
        ))));
    }
    if let Err(error) = observed.check(&parsed) {
        return Ok(Json(super::err_json(format!(
            "snapshot conflicts with current host networking: {error}"
        ))));
    }
    match external_write_conflict(&canon, &current_raw) {
        Ok(Some(conflict)) => return Ok(Json(conflict)),
        Ok(None) => {}
        Err(error) => return Ok(Json(super::err_json(error))),
    }
    let published = match super::profile_config::publish(
        &state,
        &canon,
        _file_write_guard,
        &current_raw,
        &raw,
        &parsed,
    )
    .await
    {
        Ok(published) => published,
        Err(reply) => return Ok(Json(reply)),
    };
    let web_settings_applied = state.reload_web_settings().await;
    let needs_full_restart = needs_full_restart_for_config(&state.config, &parsed);
    let requires_restart =
        !web_settings_applied || needs_full_restart || published.requires_restart();
    Ok(Json(json!({
        "ok": true,
        "message": if !web_settings_applied {
            "Configuration snapshot restored, but panel settings were not applied live; inspect the current INI and server logs before restarting."
        } else if needs_full_restart {
            "Configuration snapshot restored. Apply startup settings with a full restart."
        } else {
            published.message().unwrap_or("Configuration snapshot restored — restart to apply it.")
        },
        "web_settings_applied": web_settings_applied,
        "revision": config_revision(&raw),
        "restored": id,
        "rollback_snapshot": published.snapshot,
        "hot_applied": published.live,
        "warning": published.warning,
        "requires_restart": requires_restart,
        "needs_full_restart": needs_full_restart,
    })))
}

#[cfg(test)]
mod raw_secret_tests {
    use super::*;

    #[test]
    fn profile_rename_preserves_the_key_and_both_user_acl_sources() {
        let current = crate::config::parse_server_config(
            "[profile:office]\nacl.previous_name = oldest\n\
             [profile:backup]\n\
             [user:inline]\npassword_hash = hash\nprofiles = oldest\n",
        )
        .unwrap();
        let external = crate::config::users::UsersDb {
            users: vec![crate::config::users::UserEntry {
                username: "file-user".into(),
                profiles: vec!["office".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let allowed_before =
            super::super::effective_users_from_external(&current, external.clone()).unwrap();
        let mut next = current.clone();
        next.profiles[0].name = "office-new".into();
        next.profiles[0].identity_key = Some("/etc/qeli/identity/unrelated.key".into());
        next.profiles[0].previous_names = vec!["invented".into()];
        let rename = ProfileRename {
            from: "office".into(),
            to: "office-new".into(),
        };
        preserve_profile_rename_state(&current, &mut next, &[rename], Some(&allowed_before))
            .unwrap();
        let disk = crate::config::parse_server_config(&next.to_ini_string()).unwrap();
        assert_eq!(
            crate::server::profile_identity_path(&disk.profiles[0]),
            crate::server::profile_identity_path(&current.profiles[0])
        );
        assert_eq!(disk.profiles[0].previous_names, ["oldest", "office"]);
        let effective =
            super::super::effective_users_from_external(&disk, external.clone()).unwrap();
        for user in effective.users {
            assert!(user.allowed_on_profile("office-new"));
            assert!(!user.allowed_on_profile("backup"));
        }
        assert_eq!(external.users[0].profiles, ["office"]);
        assert_eq!(disk.auth.users[0].profiles, ["oldest"]);
    }

    #[test]
    fn profile_rename_refuses_stale_acl_names_or_file_only_hooks() {
        let mut current = crate::config::parse_server_config("[profile:office]\n").unwrap();
        let mut next = current.clone();
        next.profiles[0].name = "office-new".into();
        let mut users = crate::config::users::UsersDb {
            users: vec![crate::config::users::UserEntry {
                profiles: vec!["office-new".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let rename = [ProfileRename {
            from: "office".into(),
            to: "office-new".into(),
        }];
        assert!(
            preserve_profile_rename_state(&current, &mut next, &rename, Some(&users))
                .unwrap_err()
                .to_string()
                .contains("already appears")
        );
        assert!(next.profiles[0].identity_key.is_none());
        users.users.clear();
        current.profiles[0].routing.post_down = "true".into();
        assert!(
            preserve_profile_rename_state(&current, &mut next, &rename, Some(&users))
                .unwrap_err()
                .to_string()
                .contains("lifecycle hooks")
        );
        assert!(next.profiles[0].identity_key.is_none());
    }

    const SAMPLE: &str = "[web]\nusername = admin\npassword_hash = $argon2id$v=19$m=19456,t=2,p=1$abc$def\n\n[user:alice]\npassword_hash = $argon2id$alice\npassword_enc = ZW5jcnlwdGVk\n\n[user:bob]\npassword_hash = $argon2id$bob\n";

    #[test]
    fn quickstart_port_is_optional_validated_and_keeps_unrelated_listeners() {
        assert_eq!(quickstart_requested_port(&json!({})).unwrap(), None);
        assert_eq!(
            quickstart_requested_port(&json!({"port":65535})).unwrap(),
            Some(65535)
        );
        for invalid in [
            json!(0),
            json!(65536),
            json!(-1),
            json!(1.5),
            json!("443"),
            json!(null),
        ] {
            assert!(quickstart_requested_port(&json!({"port":invalid})).is_err());
        }
        let (mut profile, _, _) = build_quickstart_profile("fake-tls").unwrap();
        let old = profile.bind.port;
        profile.bind.listen = vec![format!("[::]:{old}"), "[::1]:22000".into()];
        quickstart_apply_port(&mut profile, None);
        assert_eq!(profile.bind.port, old);
        quickstart_apply_port(&mut profile, Some(23456));
        assert_eq!(profile.bind.port, 23456);
        assert_eq!(profile.bind.listen, vec!["[::]:23456", "[::1]:22000"]);
    }

    #[test]
    fn quickstart_custom_port_goes_through_configured_listener_collision_check() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        current.web.enabled = false;
        let (one, _, _) = build_quickstart_profile("fake-tls").unwrap();
        let (mut other, _, _) = build_quickstart_profile("obfs-ws").unwrap();
        let collision = one.bind.port;
        current.profiles.push(one);
        current.profiles.push(other.clone());
        assert!(crate::server::validate_profiles(&current).is_ok());
        quickstart_apply_port(&mut other, Some(collision));
        current.profiles[1] = other;
        assert!(crate::server::validate_profiles(&current).is_err());
    }

    #[test]
    fn config_revision_covers_exact_file_bytes() {
        let a = config_revision("[web]\nport = 8080\n");
        assert_eq!(a.len(), 64);
        assert_eq!(a, config_revision("[web]\nport = 8080\n"));
        assert_ne!(a, config_revision("# comment\n[web]\nport = 8080\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_writer_lock_serializes_a_second_process_path() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-config-lock-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(&path, b"[web]\n").unwrap();

        let first = lock_server_config(&path).await.unwrap();
        let second_path = path.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let second = tokio::spawn(async move {
            let _ = started_tx.send(());
            let _guard = lock_server_config(&second_path).await.unwrap();
            read_config_text(&second_path).unwrap()
        });
        started_rx.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !second.is_finished(),
            "second writer bypassed the sidecar lock"
        );
        write_server_config(&path, "[web]\nusername = newer\n").unwrap();
        drop(first);
        assert_eq!(
            second.await.unwrap(),
            "[web]\nusername = newer\n",
            "the next writer must read the committed revision"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(format!("{}.lock", path.display())).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn expected_revision_detects_a_stale_editor() {
        let current = "[web]\nport = 8080\n";
        let matching = json!({ "expected_revision": config_revision(current) });
        assert!(revision_conflict(&matching, current).is_none());
        let stale = json!({ "expected_revision": config_revision("old") });
        let conflict = revision_conflict(&stale, current).unwrap();
        assert_eq!(conflict["kind"], "config_conflict");
        assert_eq!(conflict["current_revision"], config_revision(current));
        for missing in [
            json!({}),
            json!({"expected_revision": ""}),
            json!({"expected_revision": 1}),
        ] {
            let conflict = revision_conflict(&missing, current).unwrap();
            assert_eq!(conflict["kind"], "config_revision_required");
            assert_eq!(conflict["current_revision"], config_revision(current));
        }
    }

    #[test]
    fn config_history_ids_are_single_safe_path_segments() {
        assert!(valid_history_id("1780000000-aabbccddeeff.conf"));
        for invalid in ["../server.conf", "x/y.conf", ".conf", "x.tgz", "x conf"] {
            assert!(!valid_history_id(invalid), "accepted {invalid:?}");
        }
    }

    #[test]
    fn config_history_listing_reports_corrupt_entries() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-config-history-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        assert!(read_config_history_entries(&dir, "").unwrap().is_empty());
        std::fs::create_dir(&dir).unwrap();
        let entry = dir.join("1780000000-aabbccddeeff.conf");
        std::fs::write(&entry, b"[web]\n").unwrap();
        let listed = read_config_history_entries(&dir, "[web]\n").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], "1780000000-aabbccddeeff.conf");
        std::fs::write(&entry, [0xff]).unwrap();
        assert_eq!(listed[0]["identical"], true);
        assert!(read_config_history_entries(&dir, "")
            .unwrap_err()
            .contains("read config history entry"));
        std::fs::remove_file(&entry).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn config_history_compares_current_to_snapshot_without_exposing_credentials() {
        let dir = std::env::temp_dir().join(format!("qeli-preview-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("1780000000-aabbccddeeff.conf");
        let snapshot = "[web]\nport = 8080\npassword_hash = old-secret\n";
        let current = "[web]\nport = 9080\npassword_hash = new-secret\n";
        std::fs::write(&path, snapshot).unwrap();
        let listed = read_config_history_entries(&dir, current).unwrap();
        let changes = listed[0]["details"]["changes"].as_array().unwrap();
        let port = changes.iter().find(|c| c["field"] == "[web] port").unwrap();
        assert_eq!(port["before"], "9080");
        assert_eq!(port["after"], "8080");
        assert!(changes.iter().any(|c| c["redacted"] == true));
        assert!(!listed[0].to_string().contains("secret"));
        let request = json!({"expected_snapshot_revision": listed[0]["revision"]});
        assert!(snapshot_revision_matches(&request, snapshot));
        assert!(!snapshot_revision_matches(&request, current));
        assert!(!snapshot_revision_matches(
            &json!({"expected_snapshot_revision":null}),
            snapshot
        ));
        assert!(snapshot_revision_matches(&json!({}), snapshot));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn oversized_ini_cannot_replace_revision_or_be_saved() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-config-size-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(&path, b"[web]\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(crate::server::MAX_SERVER_INI_BYTES + 1)
            .unwrap();
        let error = read_config_text(&path).unwrap_err();
        assert!(error.to_string().contains("maximum is 16777216"));
        assert!(external_write_conflict(&path, "[web]\n").is_err());
        let large = "x".repeat(crate::server::MAX_SERVER_INI_BYTES as usize + 1);
        let error = snapshot_before_changed_write(&path, "[web]\n", &large).unwrap_err();
        assert!(error.contains("maximum is 16777216"));
        assert!(!dir.join(CONFIG_HISTORY_DIR).exists());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn panel_save_makes_existing_server_ini_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-config-private-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(&path, b"[web]\npassword_hash = old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_server_config(&path, "[web]\npassword_hash = new\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            read_config_text(&path).unwrap(),
            "[web]\npassword_hash = new\n"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn panel_save_cannot_promote_untrusted_ini_or_history_snapshot() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-config-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let raw = "[profile:default]\nrouting.post_up = echo untrusted\n";
        std::fs::write(&path, raw).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = read_trusted_config_text(&path, "panel config save").unwrap_err();
        assert!(error.contains("group/world-writable"), "{error}");
        assert!(external_write_conflict(&path, raw).is_err());
        assert!(
            read_trusted_config_text(&path, "panel config snapshot restore").is_err(),
            "a tampered history entry cannot become a trusted server config"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("server-link.conf");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            read_trusted_config_text(&link, "panel config save").is_err(),
            "canonicalizing the configured path must not make a symlink trusted"
        );
        assert_eq!(
            read_trusted_config_text(&path, "panel config save").unwrap(),
            raw
        );
        std::fs::remove_file(link).unwrap();
        assert!(external_write_conflict(&path, raw).unwrap().is_none());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn second_disk_read_detects_a_hand_edit_during_validation() {
        let unique = format!(
            "qeli-config-revision-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.conf");
        let checked = "[web]\nport = 8080\n";
        std::fs::write(&path, checked).unwrap();
        assert!(external_write_conflict(&path, checked).unwrap().is_none());
        std::fs::write(&path, "[web]\nport = 8081\n").unwrap();
        let conflict = external_write_conflict(&path, checked).unwrap().unwrap();
        assert_eq!(conflict["kind"], "config_conflict");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn secrets_are_masked_and_nothing_else_changes() {
        let masked = mask_raw_secrets(SAMPLE);
        assert!(!masked.contains("$argon2id$v=19"), "admin hash leaked");
        assert!(!masked.contains("$argon2id$alice"), "user hash leaked");
        assert!(!masked.contains("ZW5jcnlwdGVk"), "password_enc leaked");
        // Everything that is not a secret survives verbatim.
        assert!(masked.contains("[web]"));
        assert!(masked.contains("username = admin"));
        assert!(masked.contains("[user:bob]"));
        assert_eq!(masked.matches(RAW_SECRET_MASK).count(), 4);
    }

    #[test]
    fn masked_values_round_trip_back_to_the_originals() {
        let masked = mask_raw_secrets(SAMPLE);
        let restored = unmask_raw_secrets(&masked, SAMPLE).unwrap();
        assert_eq!(restored, SAMPLE, "round-trip must be byte-identical");
    }

    /// Restoration is keyed by section: alice's hash must not land on bob.
    #[test]
    fn restoration_does_not_swap_secrets_between_users() {
        let masked = mask_raw_secrets(SAMPLE);
        let restored = unmask_raw_secrets(&masked, SAMPLE).unwrap();
        let alice = restored.split("[user:alice]").nth(1).unwrap();
        let alice_block = alice.split("[user:bob]").next().unwrap();
        assert!(alice_block.contains("$argon2id$alice"));
        assert!(!alice_block.contains("$argon2id$bob"));
    }

    /// An operator typing a NEW value must override, not be treated as unchanged.
    #[test]
    fn an_explicitly_edited_secret_is_kept() {
        let edited = SAMPLE.replace("$argon2id$alice", "$argon2id$NEWVALUE");
        let restored = unmask_raw_secrets(&edited, SAMPLE).unwrap();
        assert!(restored.contains("$argon2id$NEWVALUE"));
    }

    #[test]
    fn panel_save_rejects_an_enabled_web_panel_without_auth() {
        let mut config =
            crate::config::parse_server_config("[profile:a]\n[web]\nenabled = true\n").unwrap();
        assert!(validate_web_auth_for_save(&config.web)
            .unwrap_err()
            .contains("web.password_hash"));

        config.web.insecure_no_auth = true;
        assert!(validate_web_auth_for_save(&config.web).is_ok());

        config.web.insecure_no_auth = false;
        config.web.enabled = false;
        assert!(validate_web_auth_for_save(&config.web).is_ok());

        config.web.enabled = true;
        config.web.password_hash = crate::crypto::hash_password(b"test-admin").unwrap();
        let result = validate_web_auth_for_save(&config.web);
        assert!(result.is_ok(), "{result:?}");

        config.web.password_hash = "stored-verifier".into();
        assert!(validate_web_auth_for_save(&config.web)
            .unwrap_err()
            .contains("Argon2"));
    }

    #[test]
    fn full_restart_requirement_survives_loading_the_saved_config() {
        let current = crate::config::parse_server_config("[profile:a]\n")
            .unwrap()
            .web;
        assert!(!needs_full_restart(&current, &current));
        let mut next = current.clone();
        next.port += 1;
        assert!(needs_full_restart(&current, &next));
        next = current.clone();
        next.base_path = "/vpn".into();
        assert!(needs_full_restart(&current, &next));
        next = current.clone();
        next.username = "another-admin".into();
        assert!(!needs_full_restart(&current, &next));
        next = current.clone();
        next.persist_session_key = !current.persist_session_key;
        assert!(needs_full_restart(&current, &next));

        let current_config = crate::config::parse_server_config("[profile:a]\n").unwrap();
        let mut next_config = current_config.clone();
        next_config.auth.users_file = "/etc/qeli/alternate-users.conf".into();
        assert!(needs_full_restart_for_config(&current_config, &next_config));
        next_config = current_config.clone();
        next_config.firewall = crate::config::server::FirewallMode::External;
        assert!(needs_full_restart_for_config(&current_config, &next_config));
        assert!(needs_full_restart_for_config(&next_config, &current_config));
        next_config = current_config.clone();
        next_config.web.username = "another-admin".into();
        assert!(!needs_full_restart_for_config(
            &current_config,
            &next_config
        ));
        for change in ["level", "file", "time_format", "format"] {
            let mut next_config = current_config.clone();
            match change {
                "level" => next_config.logging.level = "debug".into(),
                "file" => next_config.logging.file = Some("/var/log/qeli/alternate.log".into()),
                "time_format" => next_config.logging.time_format = "none".into(),
                "format" => next_config.logging.format = "json".into(),
                _ => unreachable!(),
            }
            assert!(
                needs_full_restart_for_config(&current_config, &next_config),
                "logging.{change} must restart the supervisor too"
            );
        }
    }

    #[test]
    fn secret_masks_follow_canonical_sections_and_reject_missing_owners() {
        let masked = mask_raw_secrets(SAMPLE)
            .replace("[web]", "[ web ]")
            .replace("[user:alice]", "[ user : alice ]");
        let restored = unmask_raw_secrets(&masked, SAMPLE).unwrap();
        assert!(restored.contains("password_hash = $argon2id$alice"));
        assert!(restored.contains("password_enc = ZW5jcnlwdGVk"));
        assert!(!restored.contains(RAW_SECRET_MASK));
        let renamed = mask_raw_secrets(SAMPLE).replace("[user:alice]", "[user:renamed]");
        assert!(unmask_raw_secrets(&renamed, SAMPLE)
            .unwrap_err()
            .contains("no matching value"));
        assert!(unmask_raw_secrets(&mask_raw_secrets(SAMPLE), "").is_err());
        let duplicated = format!("{SAMPLE}\n[user: alice ]\npassword_hash = second\n");
        assert!(unmask_raw_secrets(&mask_raw_secrets(SAMPLE), &duplicated).is_err());
    }

    #[test]
    fn every_quickstart_mode_builds_a_runtime_valid_profile() {
        let mut names = std::collections::HashSet::new();
        let mut ports = std::collections::HashSet::new();
        for spec in QUICKSTART_SPECS {
            assert!(
                names.insert(spec.id),
                "duplicate Quick Start id {}",
                spec.id
            );
            assert!(
                ports.insert((spec.transport, spec.port)),
                "duplicate Quick Start listener {}:{}",
                spec.transport,
                spec.port
            );
            let (profile, sid, obfs_key) = build_quickstart_profile(spec.id).unwrap();
            assert_eq!(
                profile.tun.mtu,
                if spec.transport == "udp" { 1380 } else { 1400 },
                "{}: Quick Start MTU",
                spec.id
            );
            assert_eq!(sid.is_some(), spec.needs_short_id);
            assert_eq!(obfs_key.is_some(), spec.needs_obfs_key);
            assert!(
                profile.roaming.enabled,
                "every newly created Quick Start mode must enable negotiated roaming"
            );
            assert_eq!(
                profile.obfuscation.recordizer.policy, "prefer",
                "every shipped Quick Start mode must negotiate PACKET_MUX_V1"
            );
            assert!(
                profile.bind.listen.is_empty(),
                "the host-independent baseline must not assume an IPv6 socket"
            );
            assert!(
                !profile.pool.exclude.contains(&profile.tun.address),
                "Quick Start must rely on automatic tun.address reservation"
            );
            let mut config = crate::config::parse_server_config("[profile:placeholder]\n")
                .expect("baseline server config parses");
            config.profiles = vec![profile];
            crate::server::validate_profiles(&config)
                .unwrap_or_else(|error| panic!("Quick Start {} is invalid: {error}", spec.id));
        }
    }

    #[test]
    fn reality_tls_quickstart_uses_the_canonical_genuine_h2_profile() {
        let (profile, short_id, _) = build_quickstart_profile("reality-tls").unwrap();
        assert_eq!(profile.obfuscation.mode, "reality-tls");
        assert!(profile.obfuscation.tls.reality_proxy.enabled);
        assert!(profile.obfuscation.tls.reality_proxy.real_tls);
        assert!(short_id.is_some());
    }

    #[test]
    fn quickstart_page_and_backend_offer_the_same_modes() {
        let page = include_str!("../templates/quickstart.html");
        assert_eq!(
            page.matches("{ id: '").count(),
            QUICKSTART_SPECS.len(),
            "the page and canonical backend mode count drifted"
        );
        for spec in QUICKSTART_SPECS {
            assert!(
                page.contains(&format!("{{ id: '{}'", spec.id)),
                "Quick Start page omitted backend mode {}",
                spec.id
            );
        }
    }

    #[test]
    fn new_profile_uses_the_canonical_recordizer_default() {
        assert_eq!(
            crate::config::server::ProfileConfig::new_profile()
                .obfuscation
                .recordizer
                .policy,
            "prefer"
        );
        // Browser consumption, deep-copy ownership and unavailable defaults are
        // exercised by test_panel_editors.cjs against the real component. Checking
        // the exact fetch spelling here rejected its legitimate no-store option.
    }

    #[test]
    fn quickstart_page_checks_the_bind_that_relaunch_will_preserve() {
        let page = include_str!("../templates/quickstart.html");
        assert!(
            page.contains("if(draft.port===null)draft.port=existingProfile?.bind?.port ?? m.port")
                && page.contains("const effectivePort=draft.port")
                && page.contains("port:String(effectivePort)")
                && page.contains("expected_revision: revision, ip_mode: ipMode, port"),
            "relaunch must default to the saved port, validate the selected port and send it on confirmation"
        );
        assert!(
            page.contains(
                "const effectiveTransport = existingProfile?.bind?.transport || m.transport"
            ),
            "relaunch collision check drifted back to the card's default transport"
        );
        assert!(page.contains("api/config/quickstart/"));
        assert!(!page.contains("const clash = cfg.profiles.find"));
    }

    #[test]
    fn quickstart_selects_a_free_subnet_instead_of_hard_coding_one() {
        let (target, _, _) = build_quickstart_profile("reality-tls").unwrap();
        let mut occupied = target.clone();
        occupied.name = "occupied".into();
        occupied.bind.port = 9443;
        occupied.bind.listen.clear();
        occupied.tun.name = "vpn200".into();
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles = vec![occupied];
        let host = crate::server::preflight::HostNet {
            routes: vec![("eth0".into(), "10.9.1.0/24".parse().unwrap())],
            ..Default::default()
        };

        let placed = place_quickstart_network(target, &current, Some(&host)).unwrap();
        assert_ne!(placed.pool.cidr, "10.9.0.0/24");
        assert_ne!(placed.pool.cidr, "10.9.1.0/24");
        current.profiles.push(placed);
        crate::server::validate_profiles(&current).unwrap();
        crate::server::preflight::check(&current, &host).unwrap();
    }

    #[test]
    fn quickstart_searches_all_three_private_address_families() {
        let candidates: Vec<_> = quickstart_private_24_candidates(7).collect();
        assert_eq!(candidates.len(), 69_888);
        assert_eq!(candidates[0], (10, 9, 7));
        assert!(candidates.contains(&(10, 255, 255)));
        assert!(candidates.contains(&(172, 31, 255)));
        assert!(candidates.contains(&(192, 168, 255)));

        let (target, _, _) = build_quickstart_profile("reality-tls").unwrap();
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = crate::server::preflight::HostNet {
            routes: vec![("eth0".into(), "10.0.0.0/8".parse().unwrap())],
            ..Default::default()
        };
        let placed = place_quickstart_network(target, &current, Some(&host)).unwrap();
        assert_eq!(placed.pool.cidr, "172.16.0.0/24");
        current.profiles.push(placed);
        crate::server::preflight::check(&current, &host).unwrap();
    }

    #[test]
    fn quickstart_rejects_fully_routed_rfc1918_without_per_candidate_validation() {
        let (target, _, _) = build_quickstart_profile("reality-tls").unwrap();
        let current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        let host = crate::server::preflight::HostNet {
            routes: vec![
                ("corp0".into(), "10.0.0.0/8".parse().unwrap()),
                ("corp0".into(), "172.16.0.0/12".parse().unwrap()),
                ("corp0".into(), "192.168.0.0/16".parse().unwrap()),
            ],
            ..Default::default()
        };
        let error = place_quickstart_network(target, &current, Some(&host)).unwrap_err();
        assert!(error.contains("no collision-free private /24"));
    }

    #[test]
    fn ipv6_only_quickstart_does_not_require_unused_rfc1918_space() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let mut host = native_ipv6_host();
        host.routes = vec![
            ("corp0".into(), "10.0.0.0/8".parse().unwrap()),
            ("corp0".into(), "172.16.0.0/12".parse().unwrap()),
            ("corp0".into(), "192.168.0.0/16".parse().unwrap()),
        ];

        let (profile, _, _, reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap();
        assert!(!reused);
        assert_eq!(profile.tun.ip_mode, crate::config::server::IpMode::Ipv6);
        current.profiles.push(profile);
        crate::server::validate_profiles(&current).unwrap();
        crate::server::preflight::check(&current, &host).unwrap();
    }

    #[test]
    fn ipv6_only_to_dual_rehomes_the_complete_stale_ipv4_plan() {
        use crate::config::server::{IpMode, Ipv6RoutingMode};

        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (mut target, _, _, _) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap();
        let old_pool = target.pool.cidr.clone();
        let old_tun = target.tun.address.clone();

        // This second active profile legitimately owns the same IPv4 subnet while the target
        // is IPv6-only. Its IPv4 shadow becomes a collision only when dual mode activates it.
        let mut occupied = target.clone();
        occupied.name = "occupied-ipv4".into();
        occupied.bind.port = 9443;
        occupied.bind.listen.clear();
        occupied.tun.name = "vpn200".into();
        occupied.tun.ip_mode = IpMode::Ipv4;
        occupied.tun.ipv6_address = None;
        occupied.pool.ipv6 = Default::default();
        occupied.routing.ipv6.mode = Ipv6RoutingMode::Off;
        occupied.dns.listen_ipv6 = None;
        occupied.routing.nat.enabled = true;
        occupied.routing.forward_private = true;

        // All of these fields are dormant in IPv6-only mode and tied to the old subnet.
        target.pool.exclude = vec!["10.9.0.200".into()];
        target
            .pool
            .static_reservations
            .insert("legacy".into(), "10.9.0.201".into());
        target.dhcp.listen = old_tun.clone();
        target.dhcp.pool_start = Some("10.9.0.20".into());
        target.dhcp.pool_end = Some("10.9.0.30".into());
        current.profiles = vec![occupied, target];
        crate::server::validate_profiles(&current).unwrap();

        let (reused, _, _, was_reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Dual),
        )
        .unwrap();

        assert!(was_reused);
        assert_eq!(reused.tun.ip_mode, IpMode::Dual);
        assert_ne!(reused.pool.cidr, old_pool);
        assert_ne!(reused.tun.address, old_tun);
        assert_eq!(reused.dns.listen, reused.tun.address);
        assert!(reused.pool.exclude.is_empty());
        assert!(reused.pool.static_reservations.is_empty());
        assert!(reused.dhcp.listen.is_empty());
        assert!(reused.dhcp.pool_start.is_none());
        assert!(reused.dhcp.pool_end.is_none());

        current
            .profiles
            .retain(|profile| profile.name != reused.name);
        current.profiles.push(reused);
        crate::server::validate_profiles(&current).unwrap();
        crate::server::preflight::check(&current, &host).unwrap();
    }

    #[test]
    fn ipv6_only_to_dual_preserves_a_valid_manual_ipv4_plan() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (mut profile, _, _, _) = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap();
        profile.pool.cidr = "10.77.12.0/25".into();
        profile.tun.address = "10.77.12.7".into();
        profile.dns.listen = "10.77.12.7".into();
        profile.pool.exclude = vec!["10.77.12.9".into()];
        profile
            .pool
            .static_reservations
            .insert("kept".into(), "10.77.12.10".into());
        current.profiles.push(profile);

        let (reused, _, _, was_reused) = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Dual),
        )
        .unwrap();

        assert!(was_reused);
        assert_eq!(reused.pool.cidr, "10.77.12.0/25");
        assert_eq!(reused.tun.address, "10.77.12.7");
        assert_eq!(reused.dns.listen, "10.77.12.7");
        assert_eq!(reused.pool.exclude, vec!["10.77.12.9"]);
        assert_eq!(
            reused
                .pool
                .static_reservations
                .get("kept")
                .map(String::as_str),
            Some("10.77.12.10")
        );

        current.profiles.clear();
        current.profiles.push(reused);
        crate::server::validate_profiles(&current).unwrap();
        crate::server::preflight::check(&current, &host).unwrap();
    }

    fn native_ipv6_host() -> crate::server::preflight::HostNet {
        let address = "2606:4700:4700::1111"
            .parse::<std::net::Ipv6Addr>()
            .unwrap();
        crate::server::preflight::HostNet {
            ipv6_addrs: vec![("eth0".into(), address)],
            ipv6_egress_addrs: vec![("eth0".into(), address)],
            ipv6_gateways: vec!["fe80::1".parse().unwrap()],
            ipv6_default_interfaces: vec!["eth0".into()],
            ..Default::default()
        }
    }

    #[test]
    fn native_ipv6_detection_requires_ready_routable_address_on_the_default_interface() {
        let public = "2606:4700:4700::1111"
            .parse::<std::net::Ipv6Addr>()
            .unwrap();
        let documentation = "2001:db8::10".parse().unwrap();

        let host = crate::server::preflight::HostNet {
            ipv6_addrs: vec![("eth0".into(), public)],
            ipv6_default_interfaces: vec!["eth0".into()],
            ..Default::default()
        };
        assert!(!host_has_native_ipv6_egress(Some(&host)));

        let host = crate::server::preflight::HostNet {
            ipv6_addrs: vec![("eth0".into(), documentation)],
            ipv6_egress_addrs: vec![("eth0".into(), documentation)],
            ipv6_default_interfaces: vec!["eth0".into()],
            ..Default::default()
        };
        assert!(!host_has_native_ipv6_egress(Some(&host)));

        let host = crate::server::preflight::HostNet {
            ipv6_addrs: vec![("eth0".into(), public)],
            ipv6_egress_addrs: vec![("eth0".into(), public)],
            ipv6_default_interfaces: vec!["eth1".into()],
            ..Default::default()
        };
        assert!(!host_has_native_ipv6_egress(Some(&host)));
        assert!(host_has_native_ipv6_egress(Some(&native_ipv6_host())));
    }

    #[test]
    fn quickstart_auto_is_resolved_once_to_a_concrete_dual_stack_profile() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (profile, _, _, reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Auto),
        )
        .unwrap();

        assert!(!reused);
        assert_eq!(profile.tun.ip_mode, crate::config::server::IpMode::Dual);
        assert!(profile.pool.ipv6.cidr.starts_with("fd"));
        assert!(profile.pool.ipv6.cidr.ends_with("/64"));
        assert_eq!(
            profile.routing.ipv6.mode,
            crate::config::server::Ipv6RoutingMode::Nat66
        );
        assert_eq!(profile.dns.listen_ipv6, profile.tun.ipv6_address);
        assert!(profile.routing.nat.enabled);
        assert_eq!(profile.bind.listen, vec!["[::]:443".to_string()]);
    }

    #[test]
    fn quickstart_auto_falls_back_to_ipv4_without_ipv6_firewall_support() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (profile, _, _, reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            false,
            Some(QuickStartIpMode::Auto),
        )
        .unwrap();

        assert!(!reused);
        assert_eq!(profile.tun.ip_mode, crate::config::server::IpMode::Ipv4);
        assert!(profile.tun.ipv6_address.is_none());
        assert!(profile.pool.ipv6.cidr.is_empty());
        assert_eq!(
            profile.routing.ipv6.mode,
            crate::config::server::Ipv6RoutingMode::Off
        );
        assert!(profile.routing.nat.enabled);
    }

    #[test]
    fn quickstart_auto_relaunch_does_not_downgrade_on_uplink_outage() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (profile, _, _, _) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Auto),
        )
        .unwrap();
        let ipv6_cidr = profile.pool.ipv6.cidr.clone();
        current.profiles.push(profile);

        let (reused, _, _, was_reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&crate::server::preflight::HostNet::default()),
            true,
            Some(QuickStartIpMode::Auto),
        )
        .unwrap();
        assert!(was_reused);
        assert_eq!(reused.tun.ip_mode, crate::config::server::IpMode::Dual);
        assert_eq!(reused.pool.ipv6.cidr, ipv6_cidr);
        assert_eq!(reused.bind.listen, vec!["[::]:443".to_string()]);
    }

    #[test]
    fn quickstart_omits_outer_ipv6_listener_when_the_host_cannot_bind_it() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let (profile, _, _, reused) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&crate::server::preflight::HostNet::default()),
            false,
            Some(QuickStartIpMode::Ipv4),
        )
        .unwrap();
        assert!(!reused);
        assert!(profile.bind.listen.is_empty());
        assert_eq!(profile.bind.address, "0.0.0.0");
    }

    #[test]
    fn quickstart_modes_share_a_site_ula_but_get_distinct_subnets() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let (first, _, _, _) = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Dual),
        )
        .unwrap();
        current.profiles.push(first.clone());
        let (second, _, _, _) = quickstart_profile_for_current(
            "udp-obfs",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Dual),
        )
        .unwrap();
        let first_net = first.pool.ipv6.cidr.parse::<ipnet::Ipv6Net>().unwrap();
        let second_net = second.pool.ipv6.cidr.parse::<ipnet::Ipv6Net>().unwrap();
        assert_eq!(
            u128::from(first_net.network()) >> 80,
            u128::from(second_net.network()) >> 80
        );
        assert_ne!(first_net, second_net);
    }

    #[test]
    fn explicit_quickstart_ipv6_refuses_to_promise_egress_without_native_ipv6() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let error = quickstart_profile_for_current(
            "reality-tls",
            &current,
            Some(&crate::server::preflight::HostNet::default()),
            true,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap_err();
        assert!(
            error.contains("cannot promise Internet IPv6"),
            "got: {error}"
        );
    }

    #[test]
    fn quickstart_ipv6_requires_firewall_support_and_does_not_install_nat44() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let host = native_ipv6_host();
        let error = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&host),
            false,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap_err();
        assert!(error.contains("ip6tables"), "got: {error}");

        let (mut profile, _, _, _) = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&host),
            true,
            Some(QuickStartIpMode::Ipv6),
        )
        .unwrap();
        assert_eq!(profile.tun.ip_mode, crate::config::server::IpMode::Ipv6);
        assert!(!profile.routing.nat.enabled);
        assert!(!profile.routing.forward_private);
        assert_eq!(
            profile.routing.ipv6.mode,
            crate::config::server::Ipv6RoutingMode::Nat66
        );
        profile.routing.ipv6.mode = crate::config::server::Ipv6RoutingMode::Route;
        profile.routing.ipv6.ndp_proxy = crate::config::server::Ipv6NdpProxyMode::Required;
        profile.routing.ipv6.ndp_proxy_interface = "eth9".into();

        current.profiles.push(profile);
        let (profile, _, _, reused) = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&host),
            false,
            Some(QuickStartIpMode::Ipv4),
        )
        .unwrap();
        assert!(reused);
        assert_eq!(profile.tun.ip_mode, crate::config::server::IpMode::Ipv4);
        assert!(profile.routing.nat.enabled);
        assert!(profile.routing.forward_private);
        assert!(profile.tun.ipv6_address.is_none());
        assert!(profile.pool.ipv6.cidr.is_empty());
        assert_eq!(
            profile.routing.ipv6.mode,
            crate::config::server::Ipv6RoutingMode::Off
        );
        assert_eq!(
            profile.routing.ipv6.ndp_proxy,
            crate::config::server::Ipv6NdpProxyMode::Off
        );
        assert!(profile.routing.ipv6.ndp_proxy_interface.is_empty());
    }

    #[test]
    fn quickstart_dual_normalizes_dormant_existing_ipv6_addressing() {
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles.clear();
        let (mut profile, _, _) = build_quickstart_profile("fake-tls").unwrap();
        // The enum already says dual, but its egress policy is dormant. This is the
        // important regression: comparing only `desired != ip_mode` skipped normalization.
        profile.tun.ip_mode = crate::config::server::IpMode::Dual;
        profile.tun.ipv6_address = Some("fd71:e1:42::1".into());
        profile.pool.ipv6.cidr = "fd71:e1:42::/64".into();
        profile.routing.ipv6.mode = crate::config::server::Ipv6RoutingMode::Route;
        profile.routing.ipv6.ndp_proxy = crate::config::server::Ipv6NdpProxyMode::Required;
        profile.routing.ipv6.ndp_proxy_interface = "eth9".into();
        profile.dns.listen_ipv6 = None;
        current.profiles.push(profile);

        let (normalized, _, _, reused) = quickstart_profile_for_current(
            "fake-tls",
            &current,
            Some(&native_ipv6_host()),
            true,
            Some(QuickStartIpMode::Dual),
        )
        .unwrap();

        assert!(reused);
        assert_eq!(normalized.tun.ip_mode, crate::config::server::IpMode::Dual);
        assert_eq!(normalized.pool.ipv6.cidr, "fd71:e1:42::/64");
        assert_eq!(
            normalized.routing.ipv6.mode,
            crate::config::server::Ipv6RoutingMode::Nat66
        );
        assert_eq!(
            normalized.routing.ipv6.ndp_proxy,
            crate::config::server::Ipv6NdpProxyMode::Off
        );
        assert!(normalized.routing.ipv6.ndp_proxy_interface.is_empty());
        assert_eq!(normalized.dns.listen_ipv6, normalized.tun.ipv6_address);
    }

    #[test]
    fn udp_quickstart_mtu_for_new_and_existing_profiles() {
        let host = native_ipv6_host();
        for id in ["udp-fake-tls", "udp-quic", "udp-obfs"] {
            for mode in [
                QuickStartIpMode::Ipv4,
                QuickStartIpMode::Dual,
                QuickStartIpMode::Ipv6,
            ] {
                let mut current =
                    crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
                current.profiles.clear();
                let (profile, _, _, reused) =
                    quickstart_profile_for_current(id, &current, Some(&host), true, Some(mode))
                        .unwrap();
                assert!(!reused);
                assert_eq!(profile.tun.mtu, 1380, "{id} {mode:?}");
                current.profiles = vec![profile];
                for saved in [1400, 1337] {
                    current.profiles[0].tun.mtu = saved;
                    for requested in [None, Some(QuickStartIpMode::Auto), Some(mode)] {
                        let (profile, _, _, reused) = quickstart_profile_for_current(
                            id,
                            &current,
                            Some(&host),
                            true,
                            requested,
                        )
                        .unwrap();
                        assert!(reused);
                        assert_eq!(profile.tun.mtu, saved, "{id} {requested:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn repeated_quickstart_preserves_credentials_and_manual_settings() {
        let (mut profile, original_sid, _) = build_quickstart_profile("reality-tls").unwrap();
        profile.enabled = false;
        profile.bind.port = 9443;
        profile.roaming.enabled = false;
        profile.tun.mtu = 1337;
        profile.obfuscation.tls.reality_proxy.short_ids =
            vec![original_sid.clone().unwrap(), "0011223344556677".into()];
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles = vec![profile.clone()];

        let (reused, sid, obfs_key, was_reused) =
            quickstart_profile_for_current("reality-tls", &current, None, false, None).unwrap();

        assert!(was_reused);
        assert!(reused.enabled, "Launch must re-enable an existing profile");
        assert_eq!(reused.bind.port, 9443, "manual listener change was reset");
        assert!(
            !reused.roaming.enabled,
            "relaunch must preserve an operator's explicit roaming override"
        );
        assert_eq!(reused.tun.mtu, 1337, "manual MTU was reset");
        assert_eq!(
            reused.obfuscation.tls.reality_proxy.short_ids,
            profile.obfuscation.tls.reality_proxy.short_ids,
            "relaunch rotated or discarded existing REALITY credentials"
        );
        assert_eq!(sid, original_sid);
        assert!(obfs_key.is_none());
    }

    #[test]
    fn repeated_obfs_quickstart_preserves_the_existing_key() {
        let (mut profile, _, _) = build_quickstart_profile("udp-obfs").unwrap();
        profile.obfuscation.obfs_key = "operator-kept-key".into();
        let mut current = crate::config::parse_server_config("[profile:placeholder]\n").unwrap();
        current.profiles = vec![profile];

        let (_, sid, obfs_key, reused) =
            quickstart_profile_for_current("udp-obfs", &current, None, false, None).unwrap();
        assert!(reused);
        assert!(sid.is_none());
        assert_eq!(obfs_key.as_deref(), Some("operator-kept-key"));
    }
}

#[cfg(test)]
mod audit_write_tests {
    use crate::web::audit::changes;
    #[tokio::test]
    async fn configuration_journal_uses_published_bytes_and_skips_failed_writes() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let file = directory.path().join("server.conf");
        std::fs::write(&file, "[web]\nport = 80\n").unwrap();
        let (_, details) = changes::capture(async {
            super::write_server_config(&file, "[web]\nport = 8080\n").unwrap();
        })
        .await;
        assert_eq!(details.changes[0].before.as_deref(), Some("80"));
        assert_eq!(details.changes[0].after.as_deref(), Some("8080"));
        let (_, failed) = changes::capture(async {
            assert!(super::write_server_config(
                &directory.path().join("missing/config"),
                "[web]\nport = 443\n"
            )
            .is_err());
        })
        .await;
        assert!(failed.is_empty());
    }
}
