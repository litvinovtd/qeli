//! Web API for the panel's CLIENT manager: outbound tunnels this box dials to other
//! qeli servers. Profiles are stored as `/etc/qeli/clients/<name>.conf` (flat-INI),
//! brought up/down via [`crate::server::client_manager::ClientManager`].
//!
//! Safety: new profiles default to SPLIT-tunnel (gateway off). Full-tunnel reroutes
//! ALL of the box's traffic through the remote server (it can cut off this very
//! panel / SSH), so it is an explicit opt-in — the UI warns about it.

use crate::config::client::ClientConfig;
use crate::config::share::ClientLink;
use crate::server::client_manager::ClientManager;
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use std::path::Path as FsPath;
use std::sync::Arc;

/// Read a stable snapshot with the client runtime's INI budget.
fn read_profile(path: &str) -> anyhow::Result<Option<String>> {
    match crate::config_source::load_bounded(path, crate::transport_core::MAX_CONFIG_BYTES as u64) {
        Ok(snapshot) => Ok(Some(snapshot.into_parts().0)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn profile_revision_conflict(body: &Value, current: Option<&str>) -> Option<Value> {
    let expected = body.get("expected_revision").and_then(Value::as_str);
    let revision = current.map(super::config::config_revision);
    match (current, expected) {
        (None, None) => None,
        (Some(_), Some(expected)) if Some(expected) == revision.as_deref() => None,
        (Some(_), None) => Some(json!({
            "ok": false, "kind": "config_revision_required",
            "error": "This client profile already exists. Open it for editing to load its revision.",
            "current_revision": revision,
        })),
        _ => Some(json!({
            "ok": false, "kind": "config_conflict",
            "error": "The client profile changed or was deleted. Reload and review it before saving.",
            "current_revision": revision,
        })),
    }
}

fn delete_revision_conflict(headers: &HeaderMap, current_raw: &str) -> Option<Value> {
    let expected = headers
        .get("x-qeli-revision")
        .and_then(|value| value.to_str().ok());
    profile_revision_conflict(&json!({ "expected_revision": expected }), Some(current_raw))
}

fn write_profile_if_unchanged(
    path: &str,
    ini: &str,
    checked_raw: Option<&str>,
) -> anyhow::Result<bool> {
    if read_profile(path)?.as_deref() != checked_raw {
        return Ok(false);
    }
    crate::util::write_atomic_private(path, ini.as_bytes())?;
    Ok(true)
}

/// Sanitize an arbitrary string (a link label or host) into a valid profile name.
fn sanitize_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '.']).to_string();
    let n = if trimmed.is_empty() {
        "client".to_string()
    } else {
        trimmed
    };
    n.chars().take(64).collect()
}

/// Last `n` lines of a (possibly missing) log file. Reads only the tail (cap ~64
/// KiB) so a pathologically large log can't OOM the panel — we only ever show the
/// last `n` lines. (audit 3.5)
fn tail_lines(path: &str, n: usize) -> String {
    read_log_tail(path, n).unwrap_or_default()
}

fn read_log_tail(path: &str, n: usize) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    const CAP: u64 = 64 * 1024;
    let (mut f, len) = open_download_log(FsPath::new(path))?;
    let start = len.saturating_sub(CAP);
    if start > 0 {
        f.seek(SeekFrom::Start(start))?;
    }
    let mut bytes = Vec::new();
    f.take(CAP).read_to_end(&mut bytes)?;
    let buf = String::from_utf8_lossy(&bytes);
    // If we seeked into the middle of a line, drop the partial first line.
    let txt = if start > 0 {
        buf.split_once('\n').map(|(_, rest)| rest).unwrap_or(&buf)
    } else {
        &buf
    };
    let lines: Vec<&str> = txt.lines().collect();
    Ok(lines[lines.len().saturating_sub(n)..].join("\n"))
}

pub async fn get_profile_log(_g: auth::AuthGuard, Path(name): Path<String>) -> Json<Value> {
    if !ClientManager::valid_name(&name) {
        return Json(super::err_json("invalid name"));
    }
    let path = ClientManager::log_path(&name);
    let result = tokio::task::spawn_blocking(move || read_log_tail(&path, 120)).await;
    match result {
        Ok(Ok(raw)) => Json(json!({"ok":true,"available":true,"raw":raw})),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Json(json!({"ok":true,"available":false,"raw":""}))
        }
        Ok(Err(error)) => Json(super::err_json(format!("Client log unavailable: {error}"))),
        Err(_) => Json(super::err_json("Client log unavailable")),
    }
}

/// Open only this profile's regular log, never a caller-supplied path or a
/// symlink/device/FIFO. O_NONBLOCK prevents a replaced FIFO from blocking open.
fn open_download_log(path: &FsPath) -> std::io::Result<(std::fs::File, u64)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Not a regular client log",
        ));
    }
    Ok((file, metadata.len()))
}

fn download_log_response(
    file: std::fs::File,
    length: u64,
    name: &str,
) -> std::io::Result<axum::response::Response> {
    use axum::body::Body;
    use axum::http::{header, HeaderValue};
    use tokio::io::AsyncReadExt;
    // Freeze the extent, not the writer: appended bytes belong to the next export.
    // Keeping the opened file also makes rotation harmless.
    let stream = tokio_util::io::ReaderStream::with_capacity(
        tokio::fs::File::from_std(file).take(length),
        16 * 1024,
    );
    let mut response = axum::response::Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&length.to_string()).unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"qeli-client-{}.log\"",
            sanitize_name(name)
        ))
        .map_err(std::io::Error::other)?,
    );
    Ok(response)
}

pub async fn download_profile_log(
    _g: auth::AuthGuard,
    Path(name): Path<String>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    if !ClientManager::valid_name(&name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(super::err_json("invalid name")),
        )
            .into_response();
    }
    let path = ClientManager::log_path(&name);
    // Filesystem access stays off the async executor, including unusual filesystems.
    let file = tokio::task::spawn_blocking(move || open_download_log(FsPath::new(&path))).await;
    match file {
        Ok(Ok((file, length))) => match download_log_response(file, length, &name) {
            Ok(response) => response,
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(super::err_json("Client log unavailable")),
            )
                .into_response(),
        },
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => (
            StatusCode::NOT_FOUND,
            Json(super::err_json("Client log not found")),
        )
            .into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(super::err_json("Client log unavailable")),
        )
            .into_response(),
    }
}
fn active_diagnostics(diagnostics: Option<Value>, attempt: Option<&str>) -> Option<Value> {
    let attempt = attempt?;
    diagnostics.filter(|status| status["attempt"].as_str() == Some(attempt))
}

fn diagnostics_stale(status: &Value, now_ms: u64) -> bool {
    status["updated_at_ms"].as_u64().is_none_or(|updated| {
        updated == 0
            || updated > now_ms.saturating_add(5_000)
            || now_ms.saturating_sub(updated) > 15_000
    })
}

fn panel_state_from_diagnostics(status: &Value) -> &'static str {
    match status.get("state").and_then(Value::as_str).unwrap_or("") {
        "running" => "up",
        "retrying" | "failed" => "error",
        _ => "connecting",
    }
}

/// Parse a stored profile's `[qeli]` essentials for the list view (best-effort).
fn profile_summary(name: &str) -> Value {
    let path = ClientManager::profile_path(name);
    let raw = read_profile(&path).ok().flatten();
    let revision = raw.as_deref().map(super::config::config_revision);
    let cfg = raw
        .as_deref()
        .and_then(|s| crate::config::parse_client_config_strict(s).ok());
    let mut summary = match cfg {
        Some(c) => json!({
            "name": name,
            "server": crate::util::join_host_port(&c.server.address, c.server.port),
            "proto": c.server.protocol,
            "mode": c.obfuscation.mode,
            "user": c.auth.username,
            "gateway": c.routing.add_default_gateway,
            "dev": c.tun.name,
            "autostart": c.autostart,
            "ipv6": c.routing.ipv6.to_string(),
            "allow_ipv4_leak": c.routing.allow_ipv4_leak,
            "allow_ipv6_leak": c.routing.allow_ipv6_leak,
        }),
        None => json!({ "name": name, "server": "?", "invalid": true }),
    };
    summary["config_available"] = json!(raw.is_some());
    if let Some(revision) = revision {
        summary["revision"] = json!(revision);
    }
    summary
}

pub async fn list_profiles(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    list_profiles_inner(state, false).await
}

pub async fn list_panel_profiles(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    list_profiles_inner(state, true).await
}

async fn list_profiles_inner(
    state: Arc<ServerState>,
    panel: bool,
) -> Result<Json<Value>, AuthError> {
    let listing = tokio::task::spawn_blocking(ClientManager::list_profiles_checked).await;
    let (stored, listing_error) = match listing {
        Ok(Ok(names)) => (names, None),
        Ok(Err(error)) => (
            Vec::new(),
            Some(format!("Client profiles unavailable: {error}")),
        ),
        Err(_) => (Vec::new(), Some("Client profiles unavailable".to_string())),
    };
    if !panel {
        if let Some(error) = &listing_error {
            return Ok(Json(super::err_json(error)));
        }
    }
    let mut names: std::collections::BTreeSet<_> = stored.into_iter().collect();
    if panel {
        names.extend(state.client_manager.managed_names().await);
    }
    let mut observed_profiles = Vec::with_capacity(names.len());
    for name in names {
        let observed = state.client_manager.observation(&name).await;
        observed_profiles.push((name, observed));
    }
    // Files and JSON decoding can block on storage. Read them off the async
    // executor, and only consult the log when structured diagnostics lack an error.
    let result = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(observed_profiles.len());
        for (name, observed) in observed_profiles {
            let mut s = profile_summary(&name);
            if !panel {
                if let Some(fields) = s.as_object_mut() {
                    fields.remove("config_available");
                }
            }
            s["connected"] = json!(observed.running);
            if let Some(wire) = observed.wire {
                s["running_wire"] = json!({"proto": wire.protocol, "mode": wire.mode});
            }
            let snapshot = crate::outbound_status::read(&ClientManager::status_path(&name), &name);
            s["state"] = json!(if observed.running {
                "connecting"
            } else {
                "down"
            });
            if observed.running {
                if let Some(diagnostics) = active_diagnostics(snapshot, observed.attempt.as_deref())
                {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
                        .unwrap_or_default();
                    let stale = diagnostics_stale(&diagnostics, now_ms);
                    s["diagnostics_stale"] = json!(stale);
                    if !stale {
                        s["state"] = json!(panel_state_from_diagnostics(&diagnostics));
                        if s["state"] == "up" {
                            if let Some(ip) = diagnostics
                                .pointer("/plan/tunnel_address")
                                .and_then(Value::as_str)
                            {
                                s["tun_ip"] = json!(ip);
                            }
                        }
                    }
                    s["diagnostics"] = diagnostics;
                }
            } else if let Some(diagnostics) = snapshot {
                // Last snapshot is for post-mortem inspection; the child has exited.
                s["diagnostics"] = diagnostics;
            }
            if let Some(error) = observed.cleanup_error {
                s["cleanup_error"] = json!(error);
            }
            if !panel
                || (s["state"] == "error"
                    && s["diagnostics"]["last_error"]
                        .as_str()
                        .is_none_or(str::is_empty))
            {
                s["log_tail"] = json!(tail_lines(&ClientManager::log_path(&name), 8));
            }
            out.push(s);
        }
        out
    })
    .await;
    Ok(Json(match result {
        Ok(out) if panel => json!({ "ok": true, "profiles": out, "listing_error": listing_error }),
        Ok(out) => json!({ "ok": true, "profiles": out }),
        Err(_) => super::err_json("Client profiles unavailable"),
    }))
}

/// Build the INI text for a profile from form fields (only non-empty ones).
fn ini_from_fields(b: &Value) -> String {
    // Field values are single-line; strip any control char so a value can't inject an
    // extra INI line (defense-in-depth alongside persist()'s hook rejection).
    let g = |k: &str| -> String {
        let value = b.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let value = if matches!(k, "pass" | "obfs_key") {
            value
        } else {
            value.trim()
        };
        value
            .chars()
            .filter(|&c| !c.is_control() || c == '\t')
            .collect()
    };
    let flag = |k: &str| b.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    // The AWG inputs use Alpine's `x-model.number`, so they arrive as JSON NUMBERS — `g()`
    // reads strings and would return "" for every one of them.
    let num = |k: &str| -> Option<i64> {
        b.get(k).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
    };
    let mut s = String::from("[qeli]\n");
    s.push_str(&format!(
        "server = {}\n",
        crate::config::format::quote_if_needed(&g("server"))
    ));
    if !g("proto").is_empty() {
        s.push_str(&format!(
            "proto = {}\n",
            crate::config::format::quote_if_needed(&g("proto"))
        ));
    }
    if !g("user").is_empty() {
        s.push_str(&format!(
            "user = {}\n",
            crate::config::format::quote_if_needed(&g("user"))
        ));
    }
    if !g("pass").is_empty() {
        s.push_str(&format!(
            "pass = {}\n",
            crate::config::format::quote_if_needed(&g("pass"))
        ));
    }
    if !g("key").is_empty() {
        s.push_str(&format!(
            "key = {}\n",
            crate::config::format::quote_if_needed(&g("key"))
        ));
    }
    if !g("mode").is_empty() {
        s.push_str(&format!(
            "mode = {}\n",
            crate::config::format::quote_if_needed(&g("mode"))
        ));
    }
    if !g("sni").is_empty() {
        s.push_str(&format!(
            "sni = {}\n",
            crate::config::format::quote_if_needed(&g("sni"))
        ));
    }
    if !g("rsid").is_empty() {
        s.push_str(&format!(
            "reality_sid = {}\n",
            crate::config::format::quote_if_needed(&g("rsid"))
        ));
    }
    if !g("obfs_key").is_empty() {
        s.push_str(&format!(
            "obfs_key = {}\n",
            crate::config::format::quote_if_needed(&g("obfs_key"))
        ));
    }
    // The form offers these; nothing read them, so an obfs profile saved from the panel lost
    // its fronting and AWG settings — the panel reported success and the client then failed to
    // handshake because the two ends disagreed about the wire. (Audit 2026-07-31, §1.)
    // `front` only when it differs from the default, mirroring the panel's own INI preview.
    if !g("front").is_empty() && g("front") != "websocket" {
        s.push_str(&format!(
            "front = {}\n",
            crate::config::format::quote_if_needed(&g("front"))
        ));
    }
    s.push_str(&format!("awg = {}\n", flag("awg")));
    for key in ["jc", "jmin", "jmax"] {
        if let Some(v) = num(key) {
            s.push_str(&format!("{key} = {v}\n"));
        }
    }
    if flag("quic") && g("proto") == "udp" {
        s.push_str("quic = true\n");
    }
    // Manual TUN interface name (optional): a legal Linux ifname (1..=15 chars,
    // [A-Za-z0-9_-]). When set it is emitted verbatim and ensure_unique_dev keeps it
    // instead of auto-assigning a free vpnN. An invalid value is ignored (falls back to
    // auto-assign) rather than writing a name the kernel would reject.
    let dev = g("dev");
    if (1..=15).contains(&dev.len())
        && dev
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        s.push_str(&format!("dev = {dev}\n"));
    }
    // Inner-family policy is independent of the outer carrier. Keep the supplied value in
    // the INI so ClientConfig performs the canonical auto|required|off validation instead of
    // silently coercing a malformed API request to the default.
    let ipv6 = g("ipv6");
    if !ipv6.is_empty() {
        s.push_str(&format!("ipv6 = {ipv6}\n"));
    }
    if flag("allow_ipv4_leak") {
        s.push_str("allow_ipv4_leak = true\n");
    }
    if flag("allow_ipv6_leak") {
        s.push_str("allow_ipv6_leak = true\n");
    }
    // New panel forms default to split; the core treats an absent key as full.
    s.push_str(&format!("gateway = {}\n", flag("gateway")));
    if flag("route_local") {
        s.push_str("route_local = true\n");
    }
    for key in ["peer_direct", "peer_direct_idle"] {
        if flag(key) {
            s.push_str(&format!("{key} = true\n"));
        }
    }
    for key in ["include", "exclude", "lan_subnet_ipv6"] {
        let value = g(key);
        if !value.is_empty() {
            s.push_str(&format!(
                "{key} = {}\n",
                crate::config::format::quote_if_needed(&value)
            ));
        }
    }
    if flag("kill_switch") {
        s.push_str("kill_switch = true\n");
    }
    // Auto-connect this profile when the supervisor starts.
    if flag("autostart") {
        s.push_str("autostart = true\n");
    }

    // Everything the FORM does not model, carried through verbatim.
    //
    // The frontend already collects these — unknown `[qeli]` keys into `_extraQeli`, whole
    // trailing sections into `_extraSections` — precisely so that a form save round-trips
    // losslessly. Nothing at this end read them, so saving an existing profile through the form
    // DELETED `mtu`, `mtu_probe`, `dns`, `password_file`, `dev_attach`, include/exclude routes,
    // `[logging]` — and, worst of the set, `kill_switch`. The comment upstream promised a
    // lossless save while this end silently dropped it. (Audit 2026-08-01, §1.)
    let lines = |k: &str| -> Vec<String> {
        b.get(k)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    // Same control-char strip as every scalar: a carried line must not be able
                    // to forge extra INI structure either.
                    .map(|l| {
                        l.chars()
                            .filter(|&c| !c.is_control() || c == '\t')
                            .collect()
                    })
                    .filter(|l: &String| !l.trim().is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    for l in lines("_extraQeli") {
        s.push_str(&l);
        s.push('\n');
    }
    let extra_sections = lines("_extraSections");
    if !extra_sections.is_empty() {
        s.push('\n');
        for l in extra_sections {
            s.push_str(&l);
            s.push('\n');
        }
    }
    s
}

/// Lowest `vpn<N>` not used as the TUN device by any OTHER stored client profile AND
/// not already a live interface on this host — so an outbound tunnel started from the
/// panel never clashes with vpn0/vpn1 already claimed by a SERVER profile on the same
/// box (or by another client, or anything else). Checking only stored client profiles
/// was the bug: on a host whose server runs on vpn1, this handed out vpn1 and the
/// client's TUN creation then failed with "device busy".
fn free_dev(exclude: &str) -> anyhow::Result<String> {
    let mut used = std::collections::HashSet::new();
    for n in ClientManager::list_profiles() {
        if n == exclude {
            continue;
        }
        if let Ok(Some(s)) = read_profile(&ClientManager::profile_path(&n)) {
            if let Ok(c) = crate::config::parse_client_config_strict(&s) {
                // ClientConfig zeroizes secrets in Drop, so clone the device name.
                used.insert(c.tun.name.clone());
            }
        }
    }
    select_free_dev(&used)
}

fn select_free_dev(used: &std::collections::HashSet<String>) -> anyhow::Result<String> {
    for i in 0..256 {
        let dev = format!("vpn{i}");
        if used.contains(&dev) {
            continue;
        }
        // A sysfs mount may still describe a different network namespace. Unknown
        // kernel inspection is an error, not evidence that the name is available.
        if crate::network_interface::index(&dev)?.is_none() {
            return Ok(dev);
        }
    }
    anyhow::bail!("no free client TUN device in vpn0..vpn255")
}

/// Ensure the profile has a distinct TUN device. If the INI already sets `dev`,
/// keep it; if this profile already exists, reuse its device (editing doesn't move
/// it); otherwise auto-assign a free `vpnN` so multiple tunnels can coexist.
fn ensure_unique_dev(name: &str, ini: &str) -> anyhow::Result<String> {
    if crate::config::editor::explicit_device(ini)?.is_some() {
        return Ok(ini.to_string());
    }
    let previous = read_profile(&ClientManager::profile_path(name))
        .ok()
        .flatten()
        .and_then(|s| crate::config::parse_client_config_strict(&s).ok())
        .map(|c| c.tun.name.clone());
    let dev = match previous {
        Some(dev) => dev,
        None => free_dev(name)?,
    };
    Ok(crate::config::set_section_keys(
        ini,
        "qeli",
        &[("dev", dev)],
    ))
}

/// Validate with the common client contract, then apply the panel's additional
/// command/path restrictions before any profile write or device assignment.
fn validate_panel_profile(ini: &str) -> anyhow::Result<()> {
    let cfg = crate::config::parse_client_config_strict(ini)?;
    // SECURITY: the panel/API must NEVER persist a client config that can run a shell
    // command as root — `post_up`/`post_down` (hooks.rs) and `password_command`
    // (client/mod.rs) are executed via `sh -c`, so a compromised/XSS/CSRF'd panel
    // would otherwise become root RCE on `connect`. This semantic check catches both a
    // literal `post_up = …` line AND any control-char-injected one, since `from_ini`
    // parses either into the same field. Hooks stay file-only (edit on the host).
    if !cfg.routing.post_up.is_empty() || !cfg.routing.post_down.is_empty() {
        anyhow::bail!(
            "post_up/post_down are not allowed in a panel-managed profile — set them by \
             editing the profile file directly on the host"
        );
    }
    if cfg.auth.password_command.is_some() {
        anyhow::bail!(
            "password_command is not allowed in a panel-managed profile — use `pass` or \
             a `password_file` under /etc/qeli/"
        );
    }
    // SECURITY: `password_file` is READ BY THIS SERVER — `client_manager` spawns
    // `qeli client -c <profile>` as a child of the supervisor (root / CAP_NET_ADMIN),
    // and the client uses the file's contents as the password, sending it to whatever
    // `server.address` the profile names. An unrestricted path therefore turns the
    // panel into an arbitrary-file-read-and-exfiltrate primitive (/etc/shadow, private
    // keys, .env), which is exactly the boundary `password_command` and the hook checks
    // above exist to defend. Confine it to the config directory, the same whitelist
    // used for identity_key / users_file / tls_cert. (`autostart` would otherwise
    // re-trigger the read on every server restart.)
    if let Some(ref pw_file) = cfg.auth.password_file {
        if let Err(e) =
            super::paths::validate_path_field(pw_file, super::paths::ALLOWED_CONFIG_DIRS)
        {
            anyhow::bail!("password_file: {e}");
        }
    }
    Ok(())
}

/// Same serializer as form save, without assigning a device or writing a profile.
pub async fn preview_profile(_g: auth::AuthGuard, Json(body): Json<Value>) -> Json<Value> {
    let ini = ini_from_fields(&body);
    match validate_panel_profile(&ini) {
        Ok(()) => Json(json!({"ok":true,"raw":ini})),
        Err(error) => Json(super::err_json(error.to_string())),
    }
}

/// Persist the original INI, retaining comments and assigning a TUN device if absent.
fn persist(name: &str, ini: &str, checked_raw: Option<&str>) -> anyhow::Result<Option<String>> {
    validate_panel_profile(ini)?;
    let ini = ensure_unique_dev(name, ini)?;
    // Validate the bytes that will be written, including the automatic device assignment.
    crate::config::parse_client_config_strict(&ini)?;
    std::fs::create_dir_all(crate::server::client_manager::CLIENTS_DIR)?;
    // The profile embeds the plaintext VPN password (`pass = …`), so it must be
    // born 0600 — `write_atomic` would fall back to 0644 for a new file, leaving
    // credentials world-readable to any local user.
    let result = write_profile_if_unchanged(&ClientManager::profile_path(name), &ini, checked_raw);
    if matches!(&result, Ok(true))
        || result
            .as_ref()
            .is_err_and(crate::util::atomic_write_was_published)
    {
        super::super::audit::changes::record_ini(checked_raw.unwrap_or_default(), &ini);
        super::super::audit::changes::target(name);
    }
    Ok(result?.then(|| super::config::config_revision(&ini)))
}

/// Create/replace a profile. Body is EITHER a full raw INI (`{name, raw}` — full
/// control over every client key) OR form fields (`{name, server, proto, ...}`).
pub async fn save_profile(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Json<Value> {
    super::user_transaction(save_profile_transaction(state, body))
        .await
        .unwrap_or_else(|error| Json(super::err_json(error)))
}

// All three writers are already on the transaction pool. Hold the lock
// through the revision check and publication, even after HTTP cancellation.
fn lock_profile(path: &str) -> Result<crate::util::FileLock, String> {
    crate::util::FileLock::acquire_timeout(path, crate::util::STATE_LOCK_TIMEOUT)
        .map_err(|error| format!("cannot lock client profile for writing: {error}"))
}

async fn save_profile_transaction(state: Arc<ServerState>, body: Value) -> Json<Value> {
    let _write_guard = state.config_write_lock.lock().await;
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .map(sanitize_name)
        .unwrap_or_default();
    if !ClientManager::valid_name(&name) {
        return Json(super::err_json("a valid profile name is required"));
    }
    // Raw INI wins when supplied (written verbatim); otherwise build from fields.
    let raw = body
        .get("raw")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());
    let ini = match raw {
        Some(r) => r.to_string(),
        None => ini_from_fields(&body),
    };
    let path = ClientManager::profile_path(&name);
    if let Err(error) = std::fs::create_dir_all(crate::server::client_manager::CLIENTS_DIR) {
        return Json(super::err_json(format!(
            "cannot create client profile directory: {error}"
        )));
    }
    let _file_lock = match lock_profile(&path) {
        Ok(lock) => lock,
        Err(error) => return Json(super::err_json(error)),
    };
    let current = match read_profile(&path) {
        Ok(current) => current,
        Err(error) => return Json(super::err_json(error.to_string())),
    };
    if let Some(conflict) = profile_revision_conflict(&body, current.as_deref()) {
        return Json(conflict);
    }
    match persist(&name, &ini, current.as_deref()) {
        Ok(Some(revision)) => {
            let requires_reconnect = state.client_manager.is_running(&name).await;
            Json(
                json!({ "ok": true, "name": name, "revision": revision, "requires_reconnect": requires_reconnect }),
            )
        }
        Ok(None) => Json(super::err_json(
            "The client profile changed on disk during this save. Reload and review it.",
        )),
        Err(e) => Json(super::err_json(e.to_string())),
    }
}

fn panel_import_config(link: &ClientLink, body: &Value) -> Result<ClientConfig, String> {
    let gateway = match body.get("gateway") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err("gateway must be a boolean".into()),
    };
    let mut config = ClientConfig::from_link(link);
    config.routing.add_default_gateway = gateway;
    Ok(config)
}

/// Import a `qeli://` link as a profile. Body: {link, name?, gateway?}.
pub async fn import_link(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Json<Value> {
    super::user_transaction(import_link_transaction(state, body))
        .await
        .unwrap_or_else(|error| Json(super::err_json(error)))
}

async fn import_link_transaction(state: Arc<ServerState>, body: Value) -> Json<Value> {
    let _write_guard = state.config_write_lock.lock().await;
    let link = body
        .get("link")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_matches([' ', '\t', '\r', '\n']);
    let parsed = match ClientLink::from_uri(link) {
        Ok(l) => l,
        Err(e) => return Json(super::err_json(format!("invalid qeli:// link: {e}"))),
    };
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(sanitize_name)
        .unwrap_or_else(|| sanitize_name(parsed.label.as_deref().unwrap_or(&parsed.host)));
    // The panel is often hosted on a remotely administered server. Its import
    // policy is explicit and does not change the portable client's defaults.
    let cfg = match panel_import_config(&parsed, &body) {
        Ok(config) => config,
        Err(error) => return Json(super::err_json(error)),
    };
    let path = ClientManager::profile_path(&name);
    if let Err(error) = std::fs::create_dir_all(crate::server::client_manager::CLIENTS_DIR) {
        return Json(super::err_json(format!(
            "cannot create client profile directory: {error}"
        )));
    }
    let _file_lock = match lock_profile(&path) {
        Ok(lock) => lock,
        Err(error) => return Json(super::err_json(error)),
    };
    let current = match read_profile(&path) {
        Ok(current) => current,
        Err(error) => return Json(super::err_json(error.to_string())),
    };
    // Import is create-only, even if an API caller supplies an edit revision.
    if let Some(conflict) = profile_revision_conflict(&json!({}), current.as_deref()) {
        return Json(conflict);
    }
    match persist(&name, &cfg.to_ini_string(), current.as_deref()) {
        Ok(Some(_)) => Json(json!({ "ok": true, "name": name })),
        Ok(None) => Json(super::err_json(
            "The client profile changed on disk during this import. Reload and review it.",
        )),
        Err(e) => Json(super::err_json(e.to_string())),
    }
}

/// Return a profile's stored INI (for the editor).
pub async fn get_profile(
    State(_state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Path(name): Path<String>,
) -> Json<Value> {
    if !ClientManager::valid_name(&name) {
        return Json(super::err_json("invalid name"));
    }
    let path = ClientManager::profile_path(&name);
    let result = tokio::task::spawn_blocking(move || read_profile(&path)).await;
    match result.map_err(anyhow::Error::from).and_then(|v| v) {
        Ok(Some(ini)) => {
            let revision = super::config::config_revision(&ini);
            Json(json!({ "ok": true, "name": name, "raw": ini, "revision": revision }))
        }
        Ok(None) => Json(super::err_json("profile not found")),
        Err(error) => Json(super::err_json(error.to_string())),
    }
}

pub async fn delete_profile(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Json<Value> {
    super::user_transaction(delete_profile_transaction(state, name, headers))
        .await
        .unwrap_or_else(|error| Json(super::err_json(error)))
}

async fn delete_profile_transaction(
    state: Arc<ServerState>,
    name: String,
    headers: HeaderMap,
) -> Json<Value> {
    if !ClientManager::valid_name(&name) {
        return Json(super::err_json("invalid name"));
    }
    let _write_guard = state.config_write_lock.lock().await;
    let profile_path = ClientManager::profile_path(&name);
    if !FsPath::new(crate::server::client_manager::CLIENTS_DIR).is_dir() {
        return Json(super::err_json("profile not found"));
    }
    let _file_lock = match lock_profile(&profile_path) {
        Ok(lock) => lock,
        Err(error) => return Json(super::err_json(error)),
    };
    let checked_raw = match read_profile(&profile_path) {
        Ok(Some(raw)) => raw,
        Ok(None) => return Json(super::err_json("profile not found")),
        Err(error) => return Json(super::err_json(error.to_string())),
    };
    if let Some(conflict) = delete_revision_conflict(&headers, &checked_raw) {
        return Json(conflict);
    }
    if let Err(error) = state.client_manager.disconnect(&name).await {
        return Json(super::err_json(format!(
            "could not stop profile '{name}': {error}"
        )));
    }
    // Detect a manual edit during graceful disconnect before unlinking the file.
    match read_profile(&profile_path) {
        Ok(Some(raw)) if raw == checked_raw => {}
        Ok(Some(raw)) => {
            return Json(json!({
                "ok": false,
                "kind": "config_conflict",
                "error": "The client profile changed during disconnect. Nothing was deleted; reload it.",
                "current_revision": super::config::config_revision(&raw),
            }))
        }
        Ok(None) => return Json(super::err_json("profile not found")),
        Err(error) => return Json(super::err_json(error.to_string())),
    }
    match std::fs::remove_file(&profile_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Json(super::err_json("profile not found"));
        }
        Err(error) => {
            return Json(super::err_json(format!(
                "could not delete {profile_path}: {error}"
            )));
        }
    }

    super::super::audit::changes::record_ini(&checked_raw, "");
    let mut cleanup_warnings = Vec::new();
    for path in ClientManager::auxiliary_paths(&name) {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => cleanup_warnings.push(format!("{path}: {error}")),
        }
    }
    Json(json!({
        "ok": true,
        "warning": if cleanup_warnings.is_empty() {
            None
        } else {
            Some(format!("profile deleted, but auxiliary cleanup failed: {}", cleanup_warnings.join("; ")))
        }
    }))
}

pub async fn connect(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Json<Value> {
    let expected = match headers.get("x-qeli-revision").map(|value| value.to_str()) {
        None => None,
        Some(Ok(value))
            if value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(value)
        }
        _ => return Json(super::err_json("Expected a valid client profile revision")),
    };
    let _write_guard = state.config_write_lock.lock().await;
    match state
        .client_manager
        .connect_if_revision(&name, expected)
        .await
    {
        Ok(()) => Json(json!({ "ok": true, "message": format!("connecting '{name}'") })),
        Err(e) => Json(super::err_json(e.to_string())),
    }
}

pub async fn disconnect(
    State(state): State<Arc<ServerState>>,
    _g: auth::AuthGuard,
    Path(name): Path<String>,
) -> Json<Value> {
    match state.client_manager.disconnect(&name).await {
        Ok(()) => Json(json!({ "ok": true, "message": format!("disconnected '{name}'") })),
        Err(e) => Json(super::err_json(e.to_string())),
    }
}

#[cfg(test)]
mod diagnostic_tests {
    #[tokio::test]
    async fn full_log_download_preserves_all_bytes_and_freezes_extent_across_rotation() {
        use axum::body::to_bytes;
        use axum::http::header;
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "qeli-full-log-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("client.log");
        let original = (0..4000)
            .map(|n| format!("{n}: diagnostic fixture\n"))
            .collect::<String>();
        assert!(original.len() > 64 * 1024);
        std::fs::write(&path, &original).unwrap();
        let (file, length) = open_download_log(&path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"next snapshot\n")
            .unwrap();
        let response = download_log_response(file, length, "fixture").unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"qeli-client-fixture.log\""
        );
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            original.len().to_string()
        );
        std::fs::rename(&path, dir.join("rotated.log")).unwrap();
        std::fs::write(&path, "replacement log").unwrap();
        let bytes = to_bytes(response.into_body(), original.len() + 1)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), original.as_bytes());
        assert_eq!(bytes.split(|byte| *byte == b'\n').count(), 4001);
        std::fs::remove_file(dir.join("rotated.log")).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn full_log_download_rejects_untrusted_names_and_non_regular_files() {
        use axum::http::StatusCode;
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "qeli-log-path-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "fixture").unwrap();
        let link = dir.join("link");
        symlink(&target, &link).unwrap();
        assert!(open_download_log(&link).is_err());
        assert!(open_download_log(&dir).is_err());
        assert_eq!(
            open_download_log(&dir.join("missing")).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        let empty = dir.join("empty");
        std::fs::write(&empty, "").unwrap();
        let (file, length) = open_download_log(&empty).unwrap();
        let response = download_log_response(file, length, "empty").unwrap();
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1)
                .await
                .unwrap()
                .len(),
            0
        );
        for name in ["../users", "..", "bad\r\nheader", "a/b"] {
            let response = download_profile_log(auth::AuthGuard, Path(name.into())).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key("content-disposition"));
        }
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(target).unwrap();
        std::fs::remove_file(empty).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn full_log_route_requires_panel_authentication() {
        use tower::ServiceExt;
        let mut config = crate::config::server::ServerConfig::default();
        config.web.password_hash = "authentication-required".into();
        config.web.insecure_no_auth = false;
        let state = crate::server::test_api_state(
            config,
            &std::env::temp_dir().join("qeli-download-auth-fixture.conf"),
        );
        let router = axum::Router::new()
            .route("/logs/{name}", axum::routing::get(download_profile_log))
            .with_state(state);
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/logs/fixture")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key("content-disposition"));
    }
    #[tokio::test]
    async fn preview_uses_the_save_serializer_and_log_rejects_untrusted_names() {
        let fields = json!({"server":"fixture.invalid:443","pass":"fixture","gateway":false,
            "mode":"fake-tls","proto":"tcp","awg":false,"jc":5,"front":"none"});
        let reply = preview_profile(auth::AuthGuard, Json(fields.clone()))
            .await
            .0;
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["raw"].as_str().unwrap(), ini_from_fields(&fields));
        let forbidden = preview_profile(
            auth::AuthGuard,
            Json(json!({
                "server":"fixture.invalid:443","_extraQeli":["post_up = forbidden"]
            })),
        )
        .await
        .0;
        assert_eq!(forbidden["ok"], false);
        let invalid = get_profile_log(auth::AuthGuard, Path("../users".into()))
            .await
            .0;
        assert_eq!(invalid["ok"], false);
    }
    #[test]
    fn log_reader_is_bounded_and_reports_absence_instead_of_inventing_empty_success() {
        let path = std::env::temp_dir().join(format!(
            "qeli-panel-log-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let absent = read_log_tail(path.to_str().unwrap(), 120).unwrap_err();
        assert_eq!(absent.kind(), std::io::ErrorKind::NotFound);
        let data = (0..3000)
            .map(|n| format!("{n}: {}\n", "x".repeat(80)))
            .collect::<String>();
        std::fs::write(&path, data).unwrap();
        let output = read_log_tail(path.to_str().unwrap(), 120).unwrap();
        assert_eq!(output.lines().count(), 120);
        assert!(output.len() <= 64 * 1024);
        assert!(output.lines().next().unwrap().starts_with("2880:"));
        std::fs::remove_file(path).unwrap();
    }
    use super::*;
    use crate::config::format::IniDoc;

    #[test]
    fn client_status_requires_matching_profile_and_stable_size_limit() {
        let path = std::env::temp_dir().join(format!(
            "qeli-client-status-{}-{}.json",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path_str = path.to_str().unwrap();
        std::fs::write(&path, r#"{"schema":1,"profile":"alpha","state":"running"}"#).unwrap();
        assert_eq!(
            crate::outbound_status::read(path_str, "alpha").unwrap()["state"],
            "running"
        );
        assert!(crate::outbound_status::read(path_str, "beta").is_none());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(64 * 1024 + 1)
            .unwrap();
        assert!(crate::outbound_status::read(path_str, "alpha").is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn only_a_current_fresh_running_snapshot_confirms_readiness() {
        let running = json!({"attempt":"old","state":"running","updated_at_ms": 20_000});
        assert!(active_diagnostics(Some(running.clone()), Some("new")).is_none());
        assert!(active_diagnostics(Some(running.clone()), None).is_none());
        assert!(active_diagnostics(None, Some("new")).is_none());
        let current = active_diagnostics(Some(running), Some("old")).unwrap();
        assert_eq!(panel_state_from_diagnostics(&current), "up");
        assert!(!diagnostics_stale(&current, 20_000));
        assert!(diagnostics_stale(&current, 35_001));
        assert!(diagnostics_stale(&current, 14_999));
        let authenticating =
            json!({"attempt":"old","state":"awaiting_network","updated_at_ms":20_000});
        assert_eq!(panel_state_from_diagnostics(&authenticating), "connecting");
    }

    #[test]
    fn delete_revision_header_rejects_missing_and_stale_versions() {
        let original = "[qeli]\nserver = first:443\n";
        let modified = "# edited\n[qeli]\nserver = first:443\n";
        let mut headers = HeaderMap::new();
        assert_eq!(
            delete_revision_conflict(&headers, original).unwrap()["kind"],
            "config_revision_required"
        );
        headers.insert(
            "x-qeli-revision",
            super::super::config::config_revision(original)
                .parse()
                .unwrap(),
        );
        assert!(delete_revision_conflict(&headers, original).is_none());
        assert_eq!(
            delete_revision_conflict(&headers, modified).unwrap()["kind"],
            "config_conflict"
        );
    }

    #[test]
    fn client_profile_revision_rejects_stale_edit_and_name_collision() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-client-revision-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("client.conf");
        let path = file.to_str().unwrap();
        let first = "[qeli]\nserver = first:443\n";
        let edited = "# manual edit\n[qeli]\nserver = first:443\n";
        assert_eq!(read_profile(path).unwrap(), None);
        assert!(write_profile_if_unchanged(path, first, None).unwrap());
        assert!(!write_profile_if_unchanged(path, edited, None).unwrap());
        assert_eq!(
            profile_revision_conflict(&json!({}), Some(first)).unwrap()["kind"],
            "config_revision_required"
        );
        let expected = super::super::config::config_revision(first);
        assert!(
            profile_revision_conflict(&json!({"expected_revision": expected}), Some(first))
                .is_none()
        );
        std::fs::write(path, edited).unwrap();
        assert!(!write_profile_if_unchanged(path, first, Some(first)).unwrap());
        assert_eq!(
            profile_revision_conflict(&json!({"expected_revision": expected}), Some(edited))
                .unwrap()["kind"],
            "config_conflict"
        );
        assert_eq!(read_profile(path).unwrap().as_deref(), Some(edited));
        assert!(write_profile_if_unchanged(path, first, Some(edited)).unwrap());
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(crate::transport_core::MAX_CONFIG_BYTES as u64 + 1)
            .unwrap();
        assert!(read_profile(path).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn panel_validation_uses_shared_config_rules_and_retains_privilege_limits() {
        for source in [
            "[qeli]\nserver=host:443\ndns=1.1.1.1\n",
            "[qeli]\nserver=host:443\ninclude=10.0.0.0/8\ninclude=192.0.2.0/24\n",
            "\u{feff}[QELI]\nSERVER=host:443\nDEV=vpn42\n",
        ] {
            validate_panel_profile(source).unwrap();
        }
        for tail in [
            "post_up=echo bad",
            "post_down=echo bad",
            "password_command=echo bad",
            "password_file=/etc/shadow",
            "reconnect_retries=-2",
            "apps_mode=include",
        ] {
            assert!(
                validate_panel_profile(&format!("[qeli]\nserver=host:443\n{tail}\n")).is_err(),
                "{tail}"
            );
        }
    }

    #[test]
    fn backend_form_agrees_with_the_browser_ini_corpus() {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../../conformance/panel-client-ini.json"
        ))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let ini =
                ini_from_fields(&json!({"server":"fixture.invalid:443","pass":case["password"]}));
            let parsed = crate::config::parse_client_config_strict(&ini).unwrap();
            assert_eq!(parsed.auth.password.as_deref(), case["password"].as_str());
            let expected = case["raw"].as_str().unwrap();
            assert_eq!(
                ini.lines().find(|line| line.starts_with("pass = ")),
                expected.lines().find(|line| line.starts_with("pass = "))
            );
        }
    }

    #[test]
    fn structured_states_map_to_honest_panel_states() {
        for (state, expected) in [
            ("running", "up"),
            ("retrying", "error"),
            ("failed", "error"),
            ("connecting", "connecting"),
            ("awaiting_network", "connecting"),
            ("stopped", "connecting"),
        ] {
            assert_eq!(
                panel_state_from_diagnostics(&json!({ "state": state })),
                expected
            );
        }
    }

    #[test]
    fn panel_import_is_split_unless_explicitly_full_without_changing_link_defaults() {
        let link = ClientLink::from_uri("qeli://alice:fixture@fixture.invalid:443").unwrap();
        assert!(ClientConfig::from_link(&link).routing.add_default_gateway);
        for (body, expected) in [
            (json!({}), false),
            (json!({"gateway":false}), false),
            (json!({"gateway":true}), true),
        ] {
            let config = panel_import_config(&link, &body).unwrap();
            let roundtrip =
                crate::config::parse_client_config_strict(&config.to_ini_string()).unwrap();
            assert_eq!(roundtrip.routing.add_default_gateway, expected);
        }
        assert!(panel_import_config(&link, &json!({"gateway":"false"})).is_err());
    }

    #[test]
    fn field_form_preserves_literal_passwords_and_obfuscation_keys() {
        for password in [
            "plain",
            "\"secret\"",
            " secret ",
            "\tsecret\t",
            "a\\b\"c",
            "#;=",
        ] {
            let ini = ini_from_fields(
                &json!({"server": "fixture.invalid:443", "pass": password, "obfs_key": password}),
            );
            let config = crate::config::parse_client_config_strict(&ini).unwrap();
            assert_eq!(config.auth.password.as_deref(), Some(password));
            assert_eq!(config.obfuscation.obfs_key, password);
        }
    }

    #[test]
    fn field_form_preserves_split_and_full_without_changing_the_core_default() {
        let parse_full = |ini: &str| {
            let config = crate::config::parse_client_config_strict(ini).unwrap();
            crate::transport_core::network::is_full_tunnel(&config)
        };
        let fields = json!({"server": "fixture.invalid:443", "pass": "fixture-password"});
        assert!(parse_full(
            "[qeli]\nserver = fixture.invalid:443\npass = fixture-password\n"
        ));
        let ini = ini_from_fields(&fields);
        assert!(ini.lines().any(|line| line == "gateway = false"));
        assert!(!parse_full(&ini));
        for enabled in [false, true] {
            let mut fields = fields.clone();
            fields["gateway"] = json!(enabled);
            let ini = ini_from_fields(&fields);
            assert!(ini
                .lines()
                .any(|line| line == format!("gateway = {enabled}")));
            assert_eq!(parse_full(&ini), enabled);
        }
    }

    #[test]
    fn field_form_serializes_ipv6_policy_routes_and_fail_closed_exceptions() {
        let ini = ini_from_fields(&json!({
            "server": "vpn.example.com:443",
            "user": "alice",
            "pass": "secret",
            "ipv6": "required",
            "include": "10.20.0.0/16, 2001:db8:20::/48",
            "exclude": "192.168.50.0/24, 2001:db8:50::/48",
            "lan_subnet_ipv6": "fd42:50::/64",
            "gateway": true,
            "allow_ipv4_leak": true,
            "allow_ipv6_leak": true
        }));
        let doc = IniDoc::parse(&ini).expect("generated INI must parse");
        let config = ClientConfig::from_ini(&doc).expect("generated profile must validate");

        assert_eq!(config.routing.ipv6.to_string(), "required");
        assert!(config.routing.add_default_gateway);
        assert!(config.routing.allow_ipv4_leak);
        assert!(config.routing.allow_ipv6_leak);
        assert_eq!(
            config.routing.include,
            vec!["10.20.0.0/16".to_string(), "2001:db8:20::/48".to_string()]
        );
        assert_eq!(
            config.routing.exclude,
            vec![
                "192.168.50.0/24".to_string(),
                "2001:db8:50::/48".to_string()
            ]
        );
        assert_eq!(config.routing.lan_subnet_ipv6, "fd42:50::/64");
        assert!(ini.contains("ipv6 = required\n"));
        assert!(ini.contains("include = 10.20.0.0/16, 2001:db8:20::/48\n"));
        assert!(ini.contains("exclude = 192.168.50.0/24, 2001:db8:50::/48\n"));
        assert!(ini.contains("lan_subnet_ipv6 = fd42:50::/64\n"));
        assert!(ini.contains("allow_ipv4_leak = true\n"));
        assert!(ini.contains("allow_ipv6_leak = true\n"));
    }

    #[cfg(feature = "experimental-peer-client")]
    #[test]
    fn field_form_preserves_idle_preference_when_direct_peer_is_disabled() {
        for enabled in [false, true] {
            let ini = ini_from_fields(&json!({
                "server": "vpn.example.com:443",
                "user": "alice",
                "pass": "secret",
                "peer_direct": enabled,
                "peer_direct_idle": true
            }));
            let doc = IniDoc::parse(&ini).unwrap();
            let config = ClientConfig::from_ini(&doc).unwrap();
            assert_eq!(config.routing.peer_direct, enabled);
            assert!(config.routing.peer_direct_idle);
        }
    }

    #[test]
    fn field_serializer_preserves_dormant_front_and_awg_values_and_gates_quic() {
        for proto in ["tcp", "udp"] {
            let raw = ini_from_fields(&json!({"server":"fixture.invalid:443","pass":"fixture",
                "proto":proto,"mode":"fake-tls","front":"none","awg":false,
                "jc":7,"jmin":0,"jmax":333,"quic":true}));
            let config = crate::config::parse_client_config_strict(&raw).unwrap();
            assert_eq!(config.obfuscation.fronting, "none");
            assert!(!config.obfuscation.awg.enabled);
            assert_eq!(config.obfuscation.awg.jc, 7);
            assert_eq!(config.obfuscation.awg.jmin, 0);
            assert_eq!(config.obfuscation.awg.jmax, 333);
            assert_eq!(config.obfuscation.quic.enabled, proto == "udp");
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires Linux CAP_SYS_ADMIN/CAP_NET_ADMIN and ip; isolated netns"]
fn native_panel_device_selection_uses_calling_namespace() -> anyhow::Result<()> {
    std::thread::spawn(|| -> anyhow::Result<()> {
        // SAFETY: only this new disposable thread changes namespace.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        anyhow::ensure!(
            !std::path::Path::new("/sys/class/net/vpn0").exists(),
            "fixture requires inherited sysfs without vpn0"
        );
        let output = crate::system_command::Command::new("ip")
            .args(["link", "add", "vpn0", "type", "dummy"])
            .output()?;
        anyhow::ensure!(output.status.success());
        let used = std::collections::HashSet::from(["vpn1".to_string()]);
        anyhow::ensure!(select_free_dev(&used)? == "vpn2");
        anyhow::ensure!(!std::path::Path::new("/sys/class/net/vpn0").exists());
        Ok(())
    })
    .join()
    .expect("native panel device test panicked")
}
