use crate::server::web::auth::{self, AuthError};
use crate::server::{ServerState, WorkerCmd};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

fn validate_restart_candidate(
    config: &crate::config::server::ServerConfig,
    preflight: impl FnOnce(&crate::config::server::ServerConfig) -> anyhow::Result<()>,
) -> Result<(), String> {
    crate::server::validate_profiles(config)
        .map_err(|error| format!("restart refused: server config is invalid: {error}"))?;
    super::effective_users(config)
        .map_err(|error| format!("restart refused: users configuration is invalid: {error}"))?;
    preflight(config).map_err(|error| {
        format!("restart refused: server config conflicts with host networking: {error}")
    })
}

/// A full process restart replaces the working panel as well as the VPN worker.
/// Check panel admission and the existing TLS material before stopping either.
fn validate_full_restart_panel(config: &crate::config::server::ServerConfig) -> Result<(), String> {
    super::config::validate_web_auth_for_save(&config.web)
        .map_err(|error| format!("restart refused: {error}"))?;
    crate::web::tls::check_config_files(&config.web)
        .map_err(|error| format!("restart refused: panel TLS: {error}"))?;
    Ok(())
}

#[derive(Default, serde::Deserialize)]
struct RestartRequest {
    expected_revision: Option<String>,
}

impl RestartRequest {
    fn parse(body: &[u8]) -> Result<Self, Value> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(body).map_err(|error| super::err_json(error.to_string()))
    }
}

fn check_restart_revision(expected: Option<&str>, current: &str) -> Result<(), Value> {
    if let Some(expected) = expected.filter(|expected| *expected != current) {
        return Err(json!({
            "ok": false,
            "kind": "config_conflict",
            "error": "The saved configuration changed before restart. Reload and review it before applying.",
            "expected_revision": expected,
            "current_revision": current,
        }));
    }
    Ok(())
}

async fn preflight_restart(
    state: &Arc<ServerState>,
    expected_revision: Option<&str>,
) -> Result<(tokio::sync::OwnedMutexGuard<()>, String), Value> {
    let (guard, observed) = super::preflight::lock(state, false)
        .await
        .map_err(super::err_json)?;
    let (config, revision) = super::current_server_config_with_revision(state)
        .await
        .map_err(|error| super::err_json(format!("restart refused: {error}")))?;
    check_restart_revision(expected_revision, &revision)?;
    validate_restart_candidate(&config, |config| observed.check(config))
        .map_err(super::err_json)?;
    validate_full_restart_panel(&config).map_err(super::err_json)?;
    Ok((guard, revision))
}

/// Apply config changes by restarting the data-plane worker process. The
/// supervisor — and with it the web panel and this very request — keep running,
/// so the panel never goes down: only the VPN profiles (TUN, listeners, DNS,
/// DHCP) are torn down by the OS as the old worker exits and recreated by a
/// fresh worker. The panel JS just polls /api/status until clients reappear.
pub async fn restart(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    body: Bytes,
) -> Result<Json<Value>, AuthError> {
    let request = match RestartRequest::parse(&body) {
        Ok(request) => request,
        Err(error) => return Ok(Json(error)),
    };
    // Re-check the exact on-disk config immediately before touching the healthy worker.  Saves
    // already preflight, but the file can also be edited by hand between save and restart.
    // Refusing here preserves the currently-working VPN instead of killing it and only then
    // discovering that the replacement would collide with the host's LAN/default gateway.
    let (_config_write_guard, observed) = match super::preflight::lock(&state, false).await {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let (config, revision, source) = match super::current_server_config_snapshot(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(format!("restart refused: {error}")))),
    };
    if let Err(conflict) = check_restart_revision(request.expected_revision.as_deref(), &revision) {
        return Ok(Json(conflict));
    }
    if super::config::needs_full_restart_for_config(&state.config, &config) {
        return Ok(Json(json!({
            "ok": false,
            "kind": "full_restart_required",
            "error": "A startup-only setting changed (panel listener, session-key source, auth.users_file, server.firewall or logging settings); a worker restart cannot apply it. Restart the full qeli process.",
        })));
    }
    if let Err(error) = validate_restart_candidate(&config, |config| observed.check(config)) {
        return Ok(Json(super::err_json(error)));
    }
    match &state.worker_tx {
        Some(tx) => {
            let Some(source) = source else {
                return Ok(Json(super::err_json(
                    "server has no on-disk configuration to restart",
                )));
            };
            let startup = match source.seal_startup() {
                Ok(startup) => startup,
                Err(error) => {
                    return Ok(Json(super::err_json(format!(
                        "restart refused: cannot preserve the checked configuration: {error}"
                    ))))
                }
            };
            let worker_pid = state
                .metrics
                .worker_pid
                .load(std::sync::atomic::Ordering::Relaxed);
            if tx.try_send(WorkerCmd::Restart(startup)).is_err() {
                return Ok(Json(super::err_json(
                    "supervisor command queue is busy or closed; retry the restart",
                )));
            }
            Ok(Json(json!({
                "ok": true, "message": "worker restarting",
                "worker_pid": worker_pid,
                "supervisor_instance": supervisor_instance(),
                "config_revision": revision,
                "enabled_profiles": config.profiles.iter().any(|profile| profile.enabled),
            })))
        }
        None => Ok(Json(super::err_json(
            "server is not running under a supervisor",
        ))),
    }
}

/// FULL process restart via systemd — needed for startup-only settings the worker
/// cannot apply (panel listener, session-key source, auth.users_file and logging). The panel
/// session survives when `web.persist_session_key` is on (the default).
///
/// Before firing, we PRE-FLIGHT so a restart that cannot work fails *loudly* with an
/// actionable message instead of a fire-and-forget that logs an error nobody reads (the
/// panel used to report success regardless — the change then simply never applied).
/// Rejected up-front: no systemd (a container or a hand-run process), a missing `systemctl`,
/// or a non-root service that polkit actually refuses to authorise. We ask polkit instead of
/// checking `/etc/polkit-1/rules.d/49-qeli.rules`: on Ubuntu that directory is commonly mode
/// 0750 root:polkitd, so `Path::exists()` from the `qeli` service user returns false even when
/// the installed rule is valid and systemd accepts the restart.
/// Only when the pre-flight passes do we schedule the real restart (returned FIRST, the
/// `systemctl restart` runs ~0.8 s later so the browser gets the reply before we're replaced).
#[derive(Clone)]
pub(super) enum FullRestartIssue {
    Failed(String),
    Unconfirmed(String),
}

const RESTART_HISTORY_LIMIT: usize = 32;

#[derive(Default)]
struct FullRestartHistory(VecDeque<(String, Option<FullRestartIssue>)>);

impl FullRestartHistory {
    fn start(&mut self, id: String) {
        if self.0.len() == RESTART_HISTORY_LIMIT {
            self.0.pop_front();
        }
        self.0.push_back((id, None));
    }

    fn record(&mut self, id: &str, issue: FullRestartIssue) {
        if let Some((_, entry)) = self.0.iter_mut().find(|(attempt, _)| attempt == id) {
            *entry = Some(issue);
        }
    }

    fn get(&self, id: Option<&str>) -> Option<(String, Option<FullRestartIssue>)> {
        match id {
            Some(id) => self.0.iter().find(|(attempt, _)| attempt == id),
            None => self.0.back(),
        }
        .cloned()
    }
}

// These results belong to the supervisor that accepted the requests.
static RESTART_HISTORY: Mutex<FullRestartHistory> = Mutex::new(FullRestartHistory(VecDeque::new()));

pub(super) fn supervisor_instance() -> &'static str {
    static INSTANCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("{:032x}", rand::random::<u128>()));
    &INSTANCE
}

fn record_restart_issue(id: &str, issue: FullRestartIssue) {
    if let Ok(mut history) = RESTART_HISTORY.lock() {
        history.record(id, issue);
    }
}

pub(super) fn restart_attempt(id: Option<&str>) -> Option<(String, Option<FullRestartIssue>)> {
    RESTART_HISTORY.lock().ok()?.get(id)
}

pub async fn full_restart(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    body: Bytes,
) -> Result<Json<Value>, AuthError> {
    let request = match RestartRequest::parse(&body) {
        Ok(request) => request,
        Err(error) => return Ok(Json(error)),
    };
    let revision = match preflight_restart(&state, request.expected_revision.as_deref()).await {
        Ok((_guard, revision)) => revision,
        Err(error) => return Ok(Json(error)),
    };
    let unit = detect_systemd_unit().unwrap_or_else(|| "qeli.service".to_string());

    let capability = restart_capability(&unit).await;
    if matches!(capability, RestartReady::Unknown(_)) {
        log::warn!("full-restart: authorization for {unit} could not be preflighted; deferring to systemctl");
    }
    match capability {
        RestartReady::Ok | RestartReady::Unknown(_) => {
            let id = format!("{:032x}", rand::random::<u128>());
            if let Ok(mut history) = RESTART_HISTORY.lock() {
                history.start(id.clone());
            }
            let unit_bg = unit.clone();
            let state_bg = state.clone();
            let revision_bg = revision.clone();
            let id_bg = id.clone();
            tokio::spawn(async move {
                // Let the HTTP response flush before systemd stops us.
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                // A config edit or network change during the response delay must not kill
                // the healthy process. Keep writes excluded through command dispatch.
                let _write_guard = match preflight_restart(&state_bg, Some(&revision_bg)).await {
                    Ok((guard, _)) => guard,
                    Err(error) => {
                        let error = error["error"]
                            .as_str()
                            .unwrap_or("restart preflight failed");
                        log::error!("full-restart: {error}");
                        record_restart_issue(&id_bg, FullRestartIssue::Failed(error.to_owned()));
                        return;
                    }
                };
                match crate::hook_process::run_output(
                    tokio::process::Command::new("systemctl").args(["restart", &unit_bg]),
                    tokio::time::Instant::now() + std::time::Duration::from_secs(15),
                    64 * 1024,
                )
                .await
                .map(|output| output.status)
                {
                    Ok(s) if s.success() => {} // being replaced — nothing more to do
                    Ok(s) => {
                        log::error!("full-restart: `systemctl restart {unit_bg}` exited with {s}");
                        record_restart_issue(
                            &id_bg,
                            FullRestartIssue::Failed(format!(
                                "`systemctl restart {unit_bg}` exited with {s} — the server is still \
                             running the OLD configuration. Restart it manually."
                            )),
                        );
                    }
                    Err(e) => {
                        log::error!(
                            "full-restart: systemctl result unknown ({e}); check {unit_bg} before retrying"
                        );
                        record_restart_issue(
                            &id_bg,
                            FullRestartIssue::Unconfirmed(format!(
                                "could not confirm `systemctl restart {unit_bg}` ({e}). The request may \
                             already be queued in systemd; check the service status and journal before retrying."
                            )),
                        );
                    }
                }
            });
            Ok(Json(json!({
                "ok": true,
                "unit": unit,
                "restart_id": id,
                "config_revision": revision,
                "supervisor_instance": supervisor_instance(),
                "message": "full restart requested — the panel will reconnect in a few seconds"
            })))
        }
        RestartReady::PolkitDenied { unit, user } => Ok(Json(json!({
            "ok": false,
            "kind": "polkit_missing",
            "unit": unit,
            "user": user,
            "install_cmd": "sudo qeli install-polkit",
            "error": format!(
                "The panel runs as '{user}', and polkit did not authorise it to restart {unit}. \
                 The rule may be missing, invalid, or target a different service user/unit. \
                 Install or refresh it as root — run `sudo qeli install-polkit --user {user} \
                 --unit {unit}` — then click Apply & Restart again. Verify independently with: \
                 `sudo -u {user} systemctl restart {unit}`. To apply changes right now: \
                 `sudo systemctl restart {unit}`."
            ),
        }))),
        RestartReady::NoSystemd { container } => Ok(Json(json!({
            "ok": false,
            "kind": "no_systemd",
            "container": container,
            "unit": unit,
            "error": if container {
                "This server runs inside a container — systemctl is not available here, so \
                 \"Apply & Restart\" cannot restart the process. Profile / data-plane changes apply \
                 with the in-process worker restart. To change startup-only settings \
                 (panel listener, session-key source, auth.users_file or logging settings), recreate the \
                 container (e.g. `docker restart <name>`) after saving."
                    .to_string()
            } else {
                "Not running under systemd — the panel cannot restart the process itself. Profile / \
                 data-plane changes apply with the worker restart; for startup-only settings \
                 restart the qeli process the way you started it."
                    .to_string()
            },
        }))),
        RestartReady::NoSystemctl => Ok(Json(json!({
            "ok": false,
            "kind": "no_systemctl",
            "unit": unit,
            "error": format!(
                "`systemctl` is not installed, so \"Apply & Restart\" cannot restart {unit}. \
                 Restart the qeli process the way your init system does; profile / data-plane \
                 changes can be applied with the worker restart."
            ),
        }))),
    }
}

/// Whether a full (systemd) restart from the panel can actually succeed — so `full_restart`
/// can return a precise, actionable reason instead of silently failing.
enum RestartReady {
    /// systemd present and we may manage the unit (root, or polkit authorises it).
    Ok,
    /// An unavailable or inconclusive probe must not deny a real request.
    Unknown(RestartProbeIssue),
    /// Not under systemd — a container (docker/podman/lxc) or a hand-run process.
    NoSystemd { container: bool },
    /// `systemctl` binary absent.
    NoSystemctl,
    /// systemd + non-root user, and polkit denied managing this unit.
    PolkitDenied { unit: String, user: String },
}

async fn restart_capability(unit: &str) -> RestartReady {
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        // The canonical sd_booted() check: this directory exists iff booted under systemd.
        return RestartReady::NoSystemd {
            container: in_container(),
        };
    }
    if !["/usr/bin/systemctl", "/bin/systemctl"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
    {
        return RestartReady::NoSystemctl;
    }
    // Root manages units directly. For an unprivileged service, ask polkit about the
    // exact action and unit instead of trying to stat its root-only rules directory.
    if unsafe { libc::geteuid() } == 0 {
        return RestartReady::Ok;
    }

    match polkit_restart_authorization(unit).await {
        PolkitAuthorization::Authorized => RestartReady::Ok,
        PolkitAuthorization::Denied => RestartReady::PolkitDenied {
            unit: unit.to_string(),
            user: effective_username(),
        },
        PolkitAuthorization::Unknown(reason) => RestartReady::Unknown(reason),
    }
}

// The dashboard advisory is intentionally separate from full_restart: no
// configuration preflight, restart command, or changes to local permissions.
// Share one bounded probe among concurrent browsers. The real restart always
// performs its own fresh authorization check.
const ADVISORY_TTL: std::time::Duration = std::time::Duration::from_secs(60);
const ADVISORY_MIN_REFRESH: std::time::Duration = std::time::Duration::from_secs(10);
static RESTART_ADVISORY: tokio::sync::Mutex<Option<(std::time::Instant, Value)>> =
    tokio::sync::Mutex::const_new(None);

#[derive(Deserialize)]
pub struct RestartAdvisoryQuery {
    #[serde(default)]
    refresh: bool,
}

fn advisory_cache_fresh(age: std::time::Duration, refresh: bool) -> bool {
    age < if refresh {
        ADVISORY_MIN_REFRESH
    } else {
        ADVISORY_TTL
    }
}

fn advisory_response(report: &Value, age: std::time::Duration, cached: bool) -> Value {
    let remaining = ADVISORY_MIN_REFRESH.saturating_sub(age);
    let mut response = report.clone();
    response["cached"] = json!(cached);
    response["retry_after_secs"] =
        json!(remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0));
    response
}

pub async fn restart_advisory(
    _guard: auth::AuthGuard,
    Query(query): Query<RestartAdvisoryQuery>,
) -> Result<Json<Value>, AuthError> {
    let mut cached = RESTART_ADVISORY.lock().await;
    if let Some((at, report)) = cached.as_ref() {
        if advisory_cache_fresh(at.elapsed(), query.refresh) {
            return Ok(Json(advisory_response(report, at.elapsed(), true)));
        }
    }
    let mut report = inspect_restart_advisory().await;
    report["checked_at"] = json!(crate::server::usage::now_unix().max(0) as u64);
    *cached = Some((std::time::Instant::now(), report.clone()));
    Ok(Json(advisory_response(
        &report,
        std::time::Duration::ZERO,
        false,
    )))
}

async fn inspect_restart_advisory() -> Value {
    // Unlike the existing restart command's fallback, an advisory must not
    // diagnose permissions for qeli.service when this process has no unit.
    let Some(unit) = detect_systemd_unit() else {
        return advisory_json(
            RestartReady::NoSystemd {
                container: in_container(),
            },
            None,
        );
    };
    advisory_json(restart_capability(&unit).await, Some(unit.as_str()))
}

fn advisory_json(capability: RestartReady, unit: Option<&str>) -> Value {
    match capability {
        RestartReady::Ok => json!({"ok":true,"capability":"authorized","unit":unit}),
        RestartReady::Unknown(reason) => {
            let mut report =
                json!({"ok":true,"capability":"unknown","unit":unit,"reason":reason.code()});
            if let Some(code) = reason.exit_code() {
                report["exit_code"] = json!(code);
            }
            report
        }
        RestartReady::NoSystemd { container } => {
            json!({"ok":true,"capability":if container {"container"} else {"manual"}})
        }
        RestartReady::NoSystemctl => {
            json!({"ok":true,"capability":"missing_systemctl","unit":unit})
        }
        RestartReady::PolkitDenied { unit, user } => {
            let install_cmd = advisory_install_command(&unit, &user);
            json!({"ok":true,"capability":"denied","unit":unit,"user":user,"install_cmd":install_cmd})
        }
    }
}

fn advisory_install_command(unit: &str, user: &str) -> Option<String> {
    // The operator may copy the suggestion into a shell. Match the existing
    // install-polkit CLI's restricted names; never render unsafe arguments.
    let valid_unit = unit.ends_with(".service")
        && unit.len() <= 255
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b':'))
        && unit.as_bytes().first().is_some_and(|b| *b != b'-');
    let valid_user = user.len() <= 64
        && user
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !user.bytes().all(|b| b.is_ascii_digit());
    (valid_unit && valid_user)
        .then(|| format!("sudo qeli install-polkit --unit {unit} --user {user}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RestartProbeIssue {
    MissingPkcheck,
    ProcStatUnreadable,
    ProcStatInvalid,
    Timeout,
    ExecPermission,
    ExecUnavailable,
    InvalidOutput,
    Io,
    Signaled,
    PolkitUnavailable(i32),
    DbusUnavailable(i32),
    Exit(i32),
}

impl RestartProbeIssue {
    fn code(self) -> &'static str {
        match self {
            Self::MissingPkcheck => "pkcheck_missing",
            Self::ProcStatUnreadable => "proc_stat_unreadable",
            Self::ProcStatInvalid => "proc_stat_invalid",
            Self::Timeout => "pkcheck_timeout",
            Self::ExecPermission => "pkcheck_permission_denied",
            Self::ExecUnavailable => "pkcheck_exec_unavailable",
            Self::InvalidOutput => "pkcheck_output_invalid",
            Self::Io => "pkcheck_io",
            Self::Signaled => "pkcheck_signaled",
            Self::PolkitUnavailable(_) => "polkit_unavailable",
            Self::DbusUnavailable(_) => "dbus_unavailable",
            Self::Exit(_) => "pkcheck_exit",
        }
    }

    fn exit_code(self) -> Option<i32> {
        match self {
            Self::PolkitUnavailable(code) | Self::DbusUnavailable(code) | Self::Exit(code) => {
                Some(code)
            }
            _ => None,
        }
    }

    fn from_io(kind: std::io::ErrorKind) -> Self {
        use std::io::ErrorKind;
        match kind {
            ErrorKind::TimedOut => Self::Timeout,
            ErrorKind::PermissionDenied => Self::ExecPermission,
            ErrorKind::NotFound => Self::ExecUnavailable,
            ErrorKind::InvalidData => Self::InvalidOutput,
            _ => Self::Io,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PolkitAuthorization {
    Authorized,
    Denied,
    Unknown(RestartProbeIssue),
}

fn classify_pkcheck_exit(code: Option<i32>, stderr: &[u8]) -> PolkitAuthorization {
    match code {
        Some(0) => PolkitAuthorization::Authorized,
        // pkcheck documents 1 as an outright denial, 2 as authorization unavailable
        // without an authentication agent / user interaction, and 3 as a dismissed
        // authentication request. A headless system service cannot proceed in any of
        // those cases. 126/127 mean the probe itself was malformed or failed.
        Some(1..=3) => PolkitAuthorization::Denied,
        None => PolkitAuthorization::Unknown(RestartProbeIssue::Signaled),
        Some(code) => {
            // Only recognize explicit transport/service errors. Do not infer a
            // permission denial from arbitrary output or expose command stderr
            // (which may include local paths or host details) to the browser.
            let error = String::from_utf8_lossy(stderr).to_ascii_lowercase();
            let reason = if (error.contains("org.freedesktop.dbus.error.serviceunknown")
                || error.contains("org.freedesktop.dbus.error.namehasnoowner")
                || error.contains("org.freedesktop.dbus.error.spawn"))
                && error.contains("org.freedesktop.policykit1")
            {
                RestartProbeIssue::PolkitUnavailable(code)
            } else if error.contains("error getting authority")
                && (error.contains("could not connect")
                    || error.contains("failed to connect")
                    || error.contains("connection refused")
                    || error.contains("org.freedesktop.dbus.error.disconnected"))
            {
                RestartProbeIssue::DbusUnavailable(code)
            } else {
                RestartProbeIssue::Exit(code)
            };
            PolkitAuthorization::Unknown(reason)
        }
    }
}

fn pkcheck_process_subject(stat: &str, pid: u32, uid: u32) -> Option<String> {
    // /proc/<pid>/stat field 22 is the process start time. The command in field 2 is
    // parenthesized and may contain spaces or ')', so split only after its final ')'.
    // Starting at field 3 (`state`), starttime is token index 19.
    let after_command = stat.rsplit_once(')')?.1;
    let start_time = after_command.split_whitespace().nth(19)?;
    start_time.parse::<u64>().ok()?;
    Some(format!("{pid},{start_time},{uid}"))
}

/// Ask polkit whether this exact qeli process may manage this exact systemd unit.
/// No user interaction is requested: the service has no terminal or authentication agent.
async fn polkit_restart_authorization(unit: &str) -> PolkitAuthorization {
    let Some(pkcheck) = ["/usr/bin/pkcheck", "/bin/pkcheck"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
    else {
        return PolkitAuthorization::Unknown(RestartProbeIssue::MissingPkcheck);
    };

    // The full pid,start-time,uid form avoids the PID-reuse race explicitly warned about
    // in pkcheck(1). If procfs is unexpectedly unavailable, treat the probe as unknown and
    // let the real systemctl request decide instead of falling back to the racy short form.
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return PolkitAuthorization::Unknown(RestartProbeIssue::ProcStatUnreadable);
    };
    let Some(subject) =
        pkcheck_process_subject(&stat, std::process::id(), unsafe { libc::geteuid() })
    else {
        return PolkitAuthorization::Unknown(RestartProbeIssue::ProcStatInvalid);
    };
    let mut command = tokio::process::Command::new(pkcheck);
    command
        .args([
            "--action-id",
            "org.freedesktop.systemd1.manage-units",
            "--process",
            &subject,
            "--detail",
            "unit",
            unit,
            "--detail",
            "verb",
            "restart",
        ])
        .env("LC_ALL", "C");
    // Bounded output collection and child ownership keep the advisory read-only
    // and prevent a stuck command or excessive output from holding the panel.
    match crate::hook_process::run_output(
        &mut command,
        tokio::time::Instant::now() + std::time::Duration::from_secs(3),
        8 * 1024,
    )
    .await
    {
        Ok(output) => {
            let result = classify_pkcheck_exit(output.status.code(), &output.stderr);
            if let PolkitAuthorization::Unknown(reason) = result {
                log::warn!("full-restart: {pkcheck} check for {unit}: {reason:?}");
            }
            result
        }
        Err(error) => {
            log::warn!("full-restart: {pkcheck} check for {unit} failed: {error}");
            PolkitAuthorization::Unknown(RestartProbeIssue::from_io(error.kind()))
        }
    }
}

/// Best-effort container detection: the Docker/Podman marker files, or a container manager
/// in PID 1's cgroup. (Under systemd this is normally false; kept for LXC-system-container
/// edge cases where /run/systemd/system exists but systemctl still cannot reach the host.)
fn in_container() -> bool {
    if std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
    {
        return true;
    }
    std::fs::read_to_string("/proc/1/cgroup")
        .map(|s| {
            s.contains("docker")
                || s.contains("containerd")
                || s.contains("/lxc")
                || s.contains("libpod")
        })
        .unwrap_or(false)
}

/// getpwuid_r(geteuid()).pw_name — the user this process runs as (the polkit rule's subject).
/// Falls back to the numeric euid if the lookup fails.
fn effective_username() -> String {
    unsafe {
        let uid = libc::geteuid();
        let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        let mut buffer = vec![0u8; 16 * 1024];
        let status = libc::getpwuid_r(
            uid,
            pw.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        );
        if status != 0 || result.is_null() || (*result).pw_name.is_null() {
            return uid.to_string();
        }
        std::ffi::CStr::from_ptr((*result).pw_name)
            .to_string_lossy()
            .into_owned()
    }
}

/// Best-effort: this process's own systemd unit from its cgroup, so the restart targets the
/// right unit whatever it is named (`qeli.service`, `qeli-server.service`, …). `None` when not
/// run under systemd (caller falls back to `qeli.service`).
fn detect_systemd_unit() -> Option<String> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    // e.g. "0::/system.slice/qeli.service" → the last `*.service` path component.
    cg.lines()
        .filter_map(|l| l.rsplit('/').next())
        .find(|c| c.ends_with(".service"))
        .map(|c| c.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        advisory_cache_fresh, advisory_install_command, advisory_json, classify_pkcheck_exit,
        pkcheck_process_subject, PolkitAuthorization, RestartProbeIssue, RestartReady,
    };

    #[test]
    fn manual_recheck_is_globally_rate_limited() {
        use std::time::Duration;
        assert!(advisory_cache_fresh(Duration::from_secs(3), true));
        assert!(!advisory_cache_fresh(Duration::from_secs(10), true));
        assert!(advisory_cache_fresh(Duration::from_secs(10), false));
        assert!(!advisory_cache_fresh(Duration::from_secs(60), false));
        let original = serde_json::json!({"ok":true,"checked_at":1234});
        let cached = super::advisory_response(&original, Duration::from_millis(3300), true);
        assert_eq!(cached["checked_at"], 1234);
        assert_eq!(cached["cached"], true);
        assert_eq!(cached["retry_after_secs"], 7);
        assert_eq!(
            super::advisory_response(&original, Duration::from_secs(11), true)["retry_after_secs"],
            0
        );
    }

    #[test]
    fn restart_advisory_distinguishes_denial_unknown_and_external_restart() {
        let report = advisory_json(
            RestartReady::PolkitDenied {
                unit: "qeli-example.service".into(),
                user: "vpn".into(),
            },
            None,
        );
        assert_eq!(report["capability"], "denied");
        assert_eq!(
            report["install_cmd"],
            "sudo qeli install-polkit --unit qeli-example.service --user vpn"
        );
        let unknown = advisory_json(
            RestartReady::Unknown(RestartProbeIssue::Timeout),
            Some("qeli.service"),
        );
        assert_eq!(unknown["capability"], "unknown");
        assert_eq!(unknown["reason"], "pkcheck_timeout");
        assert!(unknown.get("install_cmd").is_none());
        assert_eq!(
            advisory_json(RestartReady::NoSystemd { container: true }, None)["capability"],
            "container"
        );
        assert_eq!(
            advisory_json(RestartReady::NoSystemd { container: false }, None)["capability"],
            "manual"
        );
        assert_eq!(
            advisory_json(RestartReady::NoSystemctl, Some("qeli.service"))["capability"],
            "missing_systemctl"
        );
        assert_eq!(
            advisory_json(RestartReady::Ok, Some("qeli.service"))["capability"],
            "authorized"
        );
    }

    #[test]
    fn suggested_install_command_rejects_unsafe_or_unresolved_names() {
        assert!(advisory_install_command("bad;unit.service", "qeli").is_none());
        assert!(advisory_install_command("qeli.service", "bad user").is_none());
        assert!(advisory_install_command("qeli.service", "1000").is_none());
        assert!(advisory_install_command("-bad.service", "qeli").is_none());
    }

    #[test]
    fn pkcheck_exit_status_is_interpreted_without_false_denials() {
        assert_eq!(
            classify_pkcheck_exit(Some(0), b""),
            PolkitAuthorization::Authorized
        );
        for code in 1..=3 {
            assert_eq!(
                classify_pkcheck_exit(Some(code), b""),
                PolkitAuthorization::Denied
            );
        }
        assert_eq!(
            classify_pkcheck_exit(Some(126), b""),
            PolkitAuthorization::Unknown(RestartProbeIssue::Exit(126))
        );
        assert_eq!(
            classify_pkcheck_exit(Some(127), b""),
            PolkitAuthorization::Unknown(RestartProbeIssue::Exit(127))
        );
        assert_eq!(
            classify_pkcheck_exit(None, b""),
            PolkitAuthorization::Unknown(RestartProbeIssue::Signaled)
        );
    }

    #[test]
    fn restart_probe_reports_explicit_polkit_and_dbus_errors_without_leaking_stderr() {
        let cases: &[(&[u8], RestartProbeIssue)] = &[
            (b"GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.PolicyKit1 was not provided", RestartProbeIssue::PolkitUnavailable(127)),
            (b"Error getting authority: Could not connect: No such file or directory", RestartProbeIssue::DbusUnavailable(127)),
            (b"fixture confidential detail; permission denied", RestartProbeIssue::Exit(127)),
        ];
        for (stderr, expected) in cases {
            assert_eq!(
                classify_pkcheck_exit(Some(127), stderr),
                PolkitAuthorization::Unknown(*expected)
            );
            let report = advisory_json(RestartReady::Unknown(*expected), Some("qeli.service"));
            assert_eq!(report["capability"], "unknown");
            assert_eq!(report["reason"], expected.code());
            assert_eq!(report["exit_code"], 127);
            assert!(report.get("install_cmd").is_none());
            assert!(!report.to_string().contains("confidential"));
        }
    }

    #[test]
    fn every_probe_failure_has_a_distinct_advisory_reason() {
        use std::io::ErrorKind;
        let cases = [
            (RestartProbeIssue::MissingPkcheck, "pkcheck_missing"),
            (
                RestartProbeIssue::ProcStatUnreadable,
                "proc_stat_unreadable",
            ),
            (RestartProbeIssue::ProcStatInvalid, "proc_stat_invalid"),
            (
                RestartProbeIssue::from_io(ErrorKind::TimedOut),
                "pkcheck_timeout",
            ),
            (
                RestartProbeIssue::from_io(ErrorKind::PermissionDenied),
                "pkcheck_permission_denied",
            ),
            (
                RestartProbeIssue::from_io(ErrorKind::NotFound),
                "pkcheck_exec_unavailable",
            ),
            (
                RestartProbeIssue::from_io(ErrorKind::InvalidData),
                "pkcheck_output_invalid",
            ),
            (RestartProbeIssue::from_io(ErrorKind::Other), "pkcheck_io"),
            (RestartProbeIssue::Signaled, "pkcheck_signaled"),
        ];
        for (issue, reason) in cases {
            let report = advisory_json(RestartReady::Unknown(issue), Some("qeli.service"));
            assert_eq!(report["reason"], reason);
            assert_eq!(report["capability"], "unknown");
            assert!(report.get("exit_code").is_none());
            assert!(report.get("install_cmd").is_none());
        }
    }

    #[test]
    fn pkcheck_subject_uses_pid_start_time_and_uid() {
        let stat = "4242 (qeli ) worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20";
        assert_eq!(
            pkcheck_process_subject(stat, 4242, 991),
            Some("4242,987654,991".to_string())
        );
        assert!(pkcheck_process_subject(&stat.replace("987654", "invalid"), 4242, 991).is_none());
        assert!(pkcheck_process_subject("4242 (qeli) S 1", 4242, 991).is_none());
    }
}

#[cfg(test)]
mod restart_validation_tests {
    use super::*;
    #[test]
    fn errors_belong_to_individual_full_restart_attempts() {
        let mut history = FullRestartHistory::default();
        history.start("a".into());
        history.start("b".into());
        history.record("a", FullRestartIssue::Failed("first failed".into()));
        assert!(
            matches!(history.get(Some("a")), Some((_, Some(FullRestartIssue::Failed(message)))) if message == "first failed")
        );
        assert!(matches!(history.get(Some("b")), Some((id, None)) if id == "b"));
        assert!(matches!(history.get(None), Some((id, None)) if id == "b"));
    }

    #[tokio::test]
    async fn both_restart_endpoints_reject_a_stale_revision_before_dispatch() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-restart-revision-{}-{}",
            std::process::id(),
            rand::random::<u64>(),
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut config = crate::config::server::ServerConfig::default();
        config
            .profiles
            .push(crate::config::server::ProfileConfig::baseline());
        let raw = config.to_ini_string();
        std::fs::write(&path, &raw).unwrap();
        let state = crate::server::test_api_state(config, &path);
        let body = Bytes::from_static(br#"{"expected_revision":"stale"}"#);
        let worker = restart(State(state.clone()), auth::AuthGuard, body.clone())
            .await
            .unwrap()
            .0;
        let full = full_restart(State(state), auth::AuthGuard, body)
            .await
            .unwrap()
            .0;
        for result in [worker, full] {
            assert_eq!(result["kind"], "config_conflict", "{result}");
            assert_eq!(
                result["current_revision"],
                crate::server::config_revision(&raw)
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn full_restart_refuses_invalid_disk_config_before_systemd_dispatch() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-full-restart-validation-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.conf");
        std::fs::write(&path, "not valid INI").unwrap();
        let state =
            crate::server::test_api_state(crate::config::server::ServerConfig::default(), &path);
        let response = full_restart(State(state), auth::AuthGuard, Bytes::new())
            .await
            .unwrap()
            .0;
        assert_eq!(response["ok"], false);
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("restart refused"),
            "{response}"
        );
        assert!(response.get("unit").is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn full_restart_refuses_untrusted_custom_users_path_before_dispatch() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-full-restart-users-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut candidate = crate::config::server::ServerConfig::default();
        candidate
            .profiles
            .push(crate::config::server::ProfileConfig::baseline());
        let users = dir.join("other-users.conf");
        candidate.auth.users_file = users.to_string_lossy().into_owned();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let state =
            crate::server::test_api_state(crate::config::server::ServerConfig::default(), &path);
        let response = full_restart(State(state), auth::AuthGuard, Bytes::new())
            .await
            .unwrap()
            .0;
        assert_eq!(response["ok"], false, "{response}");
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("auth.users_file"),
            "{response}"
        );
        assert!(response.get("unit").is_none());
        assert!(!users.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn worker_restart_refuses_changed_users_file_before_dispatch() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-worker-restart-users-path-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.conf");
        let mut startup = crate::config::server::ServerConfig::default();
        startup
            .profiles
            .push(crate::config::server::ProfileConfig::baseline());
        let mut candidate = startup.clone();
        candidate.auth.users_file = dir.join("other-users.conf").to_string_lossy().into_owned();
        std::fs::write(&path, candidate.to_ini_string()).unwrap();
        let state = crate::server::test_api_state(startup, &path);
        let response = restart(State(state), auth::AuthGuard, Bytes::new())
            .await
            .unwrap()
            .0;
        assert_eq!(response["kind"], "full_restart_required", "{response}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn full_restart_refuses_a_panel_that_cannot_start() {
        let mut config = crate::config::server::ServerConfig::default();
        config.web.enabled = true;
        let error = validate_full_restart_panel(&config).unwrap_err();
        assert!(error.contains("web.password_hash"), "{error}");

        config.web.insecure_no_auth = true;
        config.web.tls = true;
        let dir = std::env::temp_dir().join(format!(
            "qeli-full-restart-tls-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        std::fs::write(&cert, b"not a certificate").unwrap();
        std::fs::write(&key, b"not a private key").unwrap();
        config.web.tls_cert = cert.to_string_lossy().into_owned();
        config.web.tls_key = key.to_string_lossy().into_owned();
        let error = validate_full_restart_panel(&config).unwrap_err();
        assert!(error.contains("panel TLS"), "{error}");
        assert!(error.contains("no certificates"), "{error}");
        assert_eq!(std::fs::read(&cert).unwrap(), b"not a certificate");

        config.web.enabled = false;
        validate_full_restart_panel(&config).expect("disabled panel ignores dormant TLS files");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_requires_valid_profiles_users_and_host_networking() {
        let empty = crate::config::server::ServerConfig::default();
        let error = validate_restart_candidate(&empty, |_| {
            panic!("must reject empty config before host preflight")
        })
        .unwrap_err();
        assert!(error.contains("no profiles defined"), "{error}");
        let mut config = crate::config::parse_server_config("[profile:p]\nbind.port=443\ntun.name=vpn0\ntun.address=10.0.0.1\npool.cidr=10.0.0.0/24\n").unwrap();
        let path =
            std::env::temp_dir().join(format!("qeli-restart-users-{}.conf", std::process::id()));
        config.auth.users_file = path.to_string_lossy().into_owned();
        std::fs::write(&path, "").unwrap();
        assert!(validate_restart_candidate(&config, |_| Ok(())).is_ok());
        let error =
            validate_restart_candidate(&config, |_| anyhow::bail!("fixture host collision"))
                .unwrap_err();
        assert!(error.contains("fixture host collision"), "{error}");
        std::fs::write(
            &path,
            "[user:alice]\npassword_hash=fixture\ngroup=missing\n",
        )
        .unwrap();
        let error =
            validate_restart_candidate(&config, |_| panic!("must reject users first")).unwrap_err();
        assert!(error.contains("group 'missing'"), "{error}");
        config.profiles[0].bind.port = 0;
        let error = validate_restart_candidate(&config, |_| panic!("must reject config first"))
            .unwrap_err();
        assert!(error.contains("server config is invalid"), "{error}");
        std::fs::remove_file(path).unwrap();
    }
}
