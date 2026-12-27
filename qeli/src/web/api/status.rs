use crate::server::control::WorkerReadiness;
use crate::server::web::auth::{self, AuthError};
use crate::server::{ServerState, WorkerCmd};
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Return a display-safe host name for identifying this server in the panel.
/// The status endpoint is authenticated, so this does not expose host metadata
/// on the public login page.
fn system_hostname() -> Option<String> {
    #[cfg(unix)]
    let native = {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is writable for exactly the length passed to gethostname.
        // We inspect only bytes inside that buffer and do not assume NUL termination.
        let result = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if result == 0 {
            let len = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
            std::str::from_utf8(&buf[..len])
                .ok()
                .and_then(clean_hostname)
        } else {
            None
        }
    };

    #[cfg(not(unix))]
    let native: Option<String> = None;

    native.or_else(|| {
        std::env::var("HOSTNAME")
            .ok()
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .and_then(|value| clean_hostname(&value))
    })
}

fn clean_hostname(raw: &str) -> Option<String> {
    let value: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(253)
        .collect();
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    profile: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
    search: Option<String>,
    sort: Option<String>,
}

/// Send a JSON command to the data-plane worker's control socket and parse the
/// reply. Returns None if the worker is unreachable (e.g. mid-restart).
/// Callers must distinguish unavailable data from a successfully empty reply.
pub(super) async fn control(mut cmd: Value) -> Option<Value> {
    super::request_audit(&mut cmd);
    let reply = crate::server::control::send_command(
        &crate::server::control::control_socket_path(),
        &cmd.to_string(),
    )
    .await
    .ok()?;
    let mut reply = serde_json::from_str::<Value>(&reply).ok()?;
    super::receive_audit(&mut reply);
    Some(reply)
}

pub(super) async fn runtime_profile_snapshot(
    revision: &str,
) -> Option<crate::server::profile_status::Snapshot> {
    let reply = control(json!({"cmd":"profile-settings","config_revision":revision})).await?;
    if reply["ok"] != true {
        return None;
    }
    let raw: Value = serde_json::from_str(reply["message"].as_str()?).ok()?;
    let mut snapshot = crate::server::profile_status::Snapshot::from_wire(&raw)?;
    if raw["config_revision"] != revision {
        snapshot.pending = None;
    }
    Some(snapshot)
}

pub(super) async fn live_session_snapshot() -> crate::server::control::SessionSnapshot {
    use crate::server::control::{control_socket_path, query_session_snapshot};
    query_session_snapshot(&control_socket_path()).await
}

pub(super) fn checked_client_array(reply: &Option<Value>) -> Result<Vec<Value>, String> {
    let reply = reply
        .as_ref()
        .ok_or("VPN worker unavailable; live data is unknown")?;
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("VPN worker rejected the query")
            .into());
    }
    reply
        .get("clients")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "Invalid client list from VPN worker".into())
}

fn worker_blocked_array(reply: &Option<Value>) -> Option<Value> {
    reply
        .as_ref()
        .filter(|reply| reply.get("ok").and_then(Value::as_bool) == Some(true))
        .and_then(|reply| reply.get("message").and_then(Value::as_str))
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .filter(Value::is_array)
}
fn roaming_profiles(reply: &Option<Value>) -> std::collections::HashMap<String, Value> {
    let Some(message) = reply
        .as_ref()
        .and_then(|value| value.get("message"))
        .and_then(Value::as_str)
    else {
        return std::collections::HashMap::new();
    };
    let Ok(payload) = serde_json::from_str::<Value>(message) else {
        return std::collections::HashMap::new();
    };
    payload
        .get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry.get("name").and_then(Value::as_str)?.to_string();
            let mut entry = entry.clone();
            entry
                .as_object_mut()?
                .insert("runtime_available".into(), Value::Bool(true));
            Some((name, entry))
        })
        .collect()
}

fn unavailable_roaming_profile_values(name: &str, enabled: bool, transport: &str) -> Value {
    json!({
        "name": name,
        "enabled": enabled,
        "feature_compiled": null,
        "runtime_available": false,
        "transport": transport,
        "worker_lifetime": true,
        "tcp": {
            "attempts_total": 0,
            "commits_total": 0,
            "failures_total": 0,
            "grace_expired_total": 0,
            "active_sessions": 0,
            "orphaned_sessions": 0,
            "orphaned_bytes": 0,
        },
        "udp": {
            "attempts_total": 0,
            "commits_total": 0,
            "failures_total": 0,
            "active_sessions": 0,
            "active_candidates": 0,
            "cid_aliases": 0,
        },
    })
}

/// Hardware and Internet reachability belong to end-to-end tests. This probe
/// checks the worker and the state of all enabled VPN listeners.
pub async fn ready(
    State(state): State<Arc<ServerState>>,
    _guard: auth::MetricsGuard,
) -> (axum::http::StatusCode, Json<Value>) {
    use crate::server::control::{control_socket_path, query_worker_readiness};
    use std::sync::atomic::Ordering;

    let pid = state.metrics.worker_pid.load(Ordering::Relaxed);
    let supervised = state.worker_tx.is_some();
    if supervised && pid <= 0 {
        return readiness_response(None, None);
    }
    let worker_pid = supervised.then_some(pid);
    let reply = query_worker_readiness(&control_socket_path(), worker_pid).await;
    if supervised && state.metrics.worker_pid.load(Ordering::Relaxed) != pid {
        return readiness_response(None, None);
    }
    let revision = reply
        .as_ref()
        .and_then(|reply| reply.config_revision.as_ref());
    let (code, Json(mut body)) =
        readiness_response(reply.as_ref().map(|reply| reply.state), worker_pid);
    if let Some(revision) = revision {
        body["config_revision"] = json!(revision);
    }
    (code, Json(body))
}

fn readiness_response(
    readiness: Option<WorkerReadiness>,
    worker_pid: Option<i32>,
) -> (axum::http::StatusCode, Json<Value>) {
    use axum::http::StatusCode;

    match readiness {
        Some(WorkerReadiness::Ready) => (
            StatusCode::OK,
            Json(json!({
                "ok": true, "worker_ok": true, "worker_pid": worker_pid,
                "supervisor_instance": super::control::supervisor_instance(),
                "enabled_profiles": true,
            })),
        ),
        Some(state) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false, "worker_ok": true, "kind": "profiles_not_ready",
                "worker_pid": worker_pid,
                "supervisor_instance": super::control::supervisor_instance(),
                "enabled_profiles": state == WorkerReadiness::Starting,
                "error": "enabled VPN profiles are not ready",
            })),
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false, "worker_ok": false, "kind": "worker_unavailable",
                "error": "data-plane worker unavailable",
            })),
        ),
    }
}

#[cfg(test)]
#[test]
fn vpn_readiness_distinguishes_worker_and_profile_failures() {
    use axum::http::StatusCode;

    let (status, Json(body)) = readiness_response(Some(WorkerReadiness::Ready), Some(42));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["worker_pid"], 42);
    assert_eq!(body["enabled_profiles"], true);
    for (state, enabled) in [
        (WorkerReadiness::Starting, true),
        (WorkerReadiness::NoEnabledProfiles, false),
    ] {
        let (status, Json(body)) = readiness_response(Some(state), Some(42));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["worker_ok"], true);
        assert_eq!(body["kind"], "profiles_not_ready");
        assert_eq!(body["enabled_profiles"], enabled);
    }
    let (status, Json(body)) = readiness_response(None, None);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["worker_ok"], false);
    assert_eq!(body["kind"], "worker_unavailable");
}

#[derive(serde::Deserialize)]
pub(crate) struct StatusQuery {
    restart_id: Option<String>,
}

fn status_profile_rows(
    saved: Option<&crate::config::server::ServerConfig>,
    running: Option<&crate::server::profile_status::Snapshot>,
) -> Vec<crate::server::profile_status::Row> {
    let empty = crate::config::server::ServerConfig::default();
    let mut rows = crate::server::profile_status::rows(saved.unwrap_or(&empty), running);
    // Missing saved settings are not evidence that a running profile was deleted.
    if saved.is_none() {
        for row in &mut rows {
            row.pending_restart = None;
        }
    }
    rows
}

pub async fn status(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    axum::extract::Query(query): axum::extract::Query<StatusQuery>,
) -> Result<Json<Value>, AuthError> {
    let saved = super::current_server_config_with_revision(&state).await;
    let config_available = saved.is_ok();
    let saved = saved.ok();
    let saved_revision = saved
        .as_ref()
        .map(|(_, revision)| revision.as_str())
        .unwrap_or("");
    let (live, roaming_live, running) = tokio::join!(
        live_session_snapshot(),
        control(json!({"cmd": "roaming-stats"})),
        runtime_profile_snapshot(saved_revision),
    );
    let worker_ok = live.worker_ok;
    let session_totals_available = live.totals.is_some();
    let totals = live.totals.unwrap_or_default();
    let mut summary = crate::server::control::SessionTotals::default();
    for total in totals.values() {
        summary.merge(*total);
    }
    let roaming_by_profile = roaming_profiles(&roaming_live);

    let cfg = saved.map(|(config, _)| config);
    let rows = status_profile_rows(cfg.as_ref(), running.as_ref().filter(|_| worker_ok));
    let profiles_available = config_available || (worker_ok && running.is_some());
    let settings_current =
        config_available && rows.iter().all(|row| row.pending_restart == Some(false));
    let profile_list: Vec<Value> = rows.into_iter().map(|row| {
        let p = &row.view;
        let endpoint = &p.fields["endpoint"];
        let roaming = roaming_by_profile.get(&p.name).cloned().unwrap_or_else(||
            unavailable_roaming_profile_values(&p.name,p.fields["roaming"]["enabled"]==true,endpoint["transport"].as_str().unwrap_or("")));
        json!({"name":p.name,"enabled":p.enabled,"client_count":totals.get(&p.name).map_or(0,|t|t.sessions),
            "bind":{"address":endpoint["address"],"port":endpoint["port"],"transport":endpoint["transport"],"listen":endpoint["additional_listeners"]},
            "roaming":roaming,"runtime_available":row.runtime_available,"pending_restart":row.pending_restart,
            "settings_source":if row.runtime_available {"running"} else {"saved"}})
    }).collect();

    // Surface operational problems the operator can't see otherwise. A profile asking
    // for NAT masquerade does nothing without `iptables` installed, so flag it loudly
    // here (the data-plane worker also logs an ERROR).
    let mut warnings: Vec<String> = Vec::new();
    if !config_available {
        warnings.push(
            "Saved configuration is unavailable; profile changes could not be verified.".to_owned(),
        );
    }
    if state.config.firewall.is_managed() && settings_current {
        if let Some(cfg) = &cfg {
            if let Some(warning) = super::firewall::nat_warning(cfg).await {
                warnings.push(warning.message);
            }
        }
    } else if !state.config.firewall.is_managed() {
        warnings
            .push("Firewall external: Qeli does not apply NAT or forwarding settings.".to_string());
    }
    // A systemctl timeout can leave the restart queued. Report it without
    // preventing the browser from observing a replacement supervisor later.
    let attempt = super::control::restart_attempt(query.restart_id.as_deref());
    let (restart_id, issue) = attempt.map_or((None, None), |(id, issue)| (Some(id), issue));
    let restart_error = match issue {
        Some(super::control::FullRestartIssue::Failed(message)) => {
            warnings.push(format!("Restart did NOT take effect: {message}"));
            Some(message)
        }
        Some(super::control::FullRestartIssue::Unconfirmed(message)) => {
            warnings.push(format!("Restart outcome is unconfirmed: {message}"));
            None
        }
        None => None,
    };
    // Health alerts derived from the live host snapshot (Tier-3). Surfaced in the
    // dashboard's existing warnings banner so the operator sees trouble at a glance.
    if !worker_ok {
        warnings.push(
            "Data-plane worker is not responding — VPN profiles may be down. \
             Check: journalctl -u qeli -e"
                .to_string(),
        );
    }
    if worker_ok && !session_totals_available {
        warnings.push("Session totals are temporarily unavailable.".to_string());
    }
    let sys = state.metrics.latest_json().await;
    let f = |k: &str| sys.get(k).and_then(serde_json::Value::as_f64);
    if let Some(c) = f("cpu_pct") {
        if c >= 90.0 {
            warnings.push(format!(
                "Host CPU at {c:.0}% — sustained load can throttle throughput."
            ));
        }
    }
    if let Some(m) = f("mem_pct") {
        if m >= 90.0 {
            warnings.push(format!("Host memory at {m:.0}% — risk of OOM-kill."));
        }
    }
    if let Some(d) = f("disk_pct") {
        if d >= 90.0 {
            warnings.push(format!(
                "Disk {d:.0}% full — log / identity writes may start failing."
            ));
        }
    }

    Ok(Json(json!({
        "ok": true,
        "worker_ok": worker_ok,
        "firewall": state.config.firewall,
        "session_totals_available": session_totals_available,
        "config_available": config_available,
        "profiles_available": profiles_available,
        "supervisor_instance": super::control::supervisor_instance(),
        "config_revision": state.startup_config_revision,
        "restart_id": restart_id,
        "restart_error": restart_error,
        "version": env!("CARGO_PKG_VERSION"),
        "hostname": system_hostname(),
        // Opt-in flag (default false): tells the panel front-end whether it may do a
        // browser-side GitHub Releases check and show an "update available" banner.
        "update_check": cfg.as_ref().map(|c| c.web.update_check).unwrap_or(false),
        // How this server was installed ("deb" | "docker" | "other") so the update
        // banner shows the matching copy-paste command.
        "install_kind": crate::server::update::install_kind(),
        "client_count": summary.sessions,
        "bytes_sent": summary.bytes_sent,
        "bytes_recv": summary.bytes_recv,
        "profiles": profile_list,
        "warnings": warnings,
    })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn kick_command_requires_an_explicit_boolean_to_allow_reconnect() {
        use serde_json::json;
        for body in [
            json!({}),
            json!({"profile":"main","reconnect_allowed":false}),
        ] {
            assert_eq!(super::kick_command("alice", &body).unwrap()["cmd"], "kick");
        }
        let body = json!({"profile":"main","reconnect_allowed":true});
        assert_eq!(
            super::kick_command("alice", &body).unwrap(),
            json!({"cmd":"kick-reconnect","username":"alice","profile":"main"})
        );
        for invalid in [json!(null), json!("true"), json!(1), json!([])] {
            assert!(super::kick_command("alice", &json!({"reconnect_allowed":invalid})).is_err());
        }
        assert!(super::kick_command("alice", &json!({"profile":null})).is_err());
    }

    #[test]
    fn status_keeps_running_profiles_without_claiming_unreadable_saved_config_changed() {
        use crate::config::server::{ProfileConfig, ServerConfig};
        use crate::server::profile_status::{Snapshot, View};
        let mut profile = ProfileConfig::baseline();
        profile.name = "fixture".into();
        let snapshot = Snapshot {
            profiles: [(profile.name.clone(), View::from_config(&profile))].into(),
            readiness: [(profile.name.clone(), true)].into(),
            pending: None,
        };
        let rows = super::status_profile_rows(None, Some(&snapshot));
        assert_eq!(rows.len(), 1);
        assert!(rows[0].runtime_available);
        assert_eq!(rows[0].pending_restart, None);
        let empty = ServerConfig::default();
        let rows = super::status_profile_rows(Some(&empty), Some(&snapshot));
        let row = rows.iter().find(|row| row.view.name == "fixture").unwrap();
        assert_eq!(row.pending_restart, Some(true));
    }
    #[test]
    fn lockout_journal_query_rejects_unknown_surfaces() {
        use super::{is_panel_surface, SurfaceQuery};
        for (uri, panel) in [
            ("/blocked/clear", false),
            ("/blocked/clear?surface=vpn", false),
            ("/blocked/clear?surface=panel", true),
        ] {
            let parsed =
                axum::extract::Query::<SurfaceQuery>::try_from_uri(&uri.parse().unwrap()).unwrap();
            assert_eq!(is_panel_surface(&parsed.0), panel);
        }
        let uri = "/blocked/clear?surface=unknown".parse().unwrap();
        assert!(axum::extract::Query::<SurfaceQuery>::try_from_uri(&uri).is_err());
    }

    #[test]
    fn live_lists_distinguish_missing_worker_from_empty_success() {
        for reply in [
            None,
            Some(serde_json::json!({"ok":false,"clients":[]})),
            Some(serde_json::json!({"ok":true,"clients":{}})),
        ] {
            assert!(super::checked_client_array(&reply).is_err());
        }
        assert!(
            super::checked_client_array(&Some(serde_json::json!({"ok":true,"clients":[]})))
                .unwrap()
                .is_empty()
        );
        assert!(super::worker_blocked_array(&None).is_none());
        for message in ["not JSON", "{}", "null"] {
            assert!(super::worker_blocked_array(&Some(
                serde_json::json!({"ok":true,"message":message})
            ))
            .is_none());
        }
        assert_eq!(
            super::worker_blocked_array(&Some(serde_json::json!({"ok":true,"message":"[]"}))),
            Some(serde_json::json!([]))
        );
    }
    use super::{clean_hostname, roaming_profiles, validate_bf_edit_candidate};

    #[test]
    fn brute_force_edit_rejects_unservable_or_invalid_live_candidates() {
        let no_auth = "[profile:a]\n[web]\nenabled = true\n";
        assert!(
            validate_bf_edit_candidate(no_auth, "/etc/qeli/users.conf", false)
                .unwrap_err()
                .contains("web.password_hash")
        );

        let bad_hash = "[profile:a]\n[web]\nenabled = true\npassword_hash = broken\n";
        assert!(
            validate_bf_edit_candidate(bad_hash, "/etc/qeli/users.conf", false)
                .unwrap_err()
                .contains("Argon2")
        );

        let disabled_profile = "[profile:a]\nenabled = false\n";
        assert!(
            validate_bf_edit_candidate(disabled_profile, "/etc/qeli/users.conf", false)
                .unwrap_err()
                .contains("all profiles are disabled")
        );

        let changed_users = "[auth]\nusers_file = /etc/qeli/other-users.conf\n[profile:a]\n";
        assert!(
            validate_bf_edit_candidate(changed_users, "/etc/qeli/users.conf", true)
                .unwrap_err()
                .contains("full restart")
        );

        let valid_panel_only = "[profile:a]\n[web]\nenabled = false\n";
        assert!(
            validate_bf_edit_candidate(valid_panel_only, "/etc/qeli/users.conf", false).is_ok()
        );
    }

    #[tokio::test]
    async fn blocked_settings_distinguishes_saved_and_active_panel_policy() {
        use crate::config::server::{ProfileConfig, ServerConfig};
        use crate::server::test_api_state;
        use crate::server::web::auth::AuthGuard;
        use axum::extract::State;

        let dir = std::env::temp_dir().join(format!(
            "qeli-blocked-settings-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.ini");
        let mut startup = ServerConfig::default();
        startup.web.enabled = false;
        startup.profiles.push(ProfileConfig::baseline());
        std::fs::write(&path, startup.to_ini_string()).unwrap();
        let state = test_api_state(startup.clone(), &path);

        let initial = super::blocked_settings(State(state.clone()), AuthGuard)
            .await
            .unwrap()
            .0;
        assert_eq!(initial["panel_applied"], true);
        assert_eq!(
            initial["revision"],
            super::super::config::config_revision(&startup.to_ini_string())
        );

        let mut saved = startup;
        saved.web.brute_force.max_attempts = 2;
        std::fs::write(&path, saved.to_ini_string()).unwrap();
        let pending = super::blocked_settings(State(state.clone()), AuthGuard)
            .await
            .unwrap()
            .0;
        assert_eq!(pending["panel_applied"], false);
        assert_eq!(pending["settings"]["panel"]["max_attempts"], 2);
        assert_eq!(
            pending["revision"],
            super::super::config::config_revision(&saved.to_ini_string())
        );
        assert_ne!(pending["revision"], initial["revision"]);
        assert_eq!(pending["live_panel"]["max_attempts"], 5);

        assert!(state.reload_web_settings().await);
        let applied = super::blocked_settings(State(state), AuthGuard)
            .await
            .unwrap()
            .0;
        assert_eq!(applied["panel_applied"], true);
        assert_eq!(applied["live_panel"]["max_attempts"], 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hostname_is_safe_for_panel_display() {
        assert_eq!(
            clean_hostname("  vpn-edge-01\n"),
            Some("vpn-edge-01".into())
        );
        assert_eq!(
            clean_hostname("vpn\u{0000}-edge\u{0007}"),
            Some("vpn-edge".into())
        );
        assert_eq!(clean_hostname(" \r\n\t "), None);
        assert_eq!(clean_hostname(&"a".repeat(300)).unwrap().len(), 253);
    }
    #[test]
    fn roaming_control_payload_is_joined_by_profile_without_exposing_raw_message() {
        let reply = Some(serde_json::json!({
            "ok": true,
            "message": serde_json::json!({
                "profiles": [{
                    "name": "mobile",
                    "enabled": true,
                    "transport": "udp",
                    "udp": { "commits_total": 3, "cid_aliases": 3 }
                }]
            }).to_string()
        }));
        let profiles = roaming_profiles(&reply);
        let mobile = profiles.get("mobile").expect("profile telemetry");
        assert_eq!(mobile["udp"]["commits_total"], 3);
        assert_eq!(mobile["udp"]["cid_aliases"], 3);
        assert_eq!(mobile["runtime_available"], true);
        assert!(roaming_profiles(&Some(serde_json::json!({
            "ok": true,
            "message": "not-json"
        })))
        .is_empty());
    }
}

pub async fn clients(
    State(_state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(qs): Query<ProfileQuery>,
) -> Result<Json<Value>, AuthError> {
    let pagination = match super::Pagination::optional(qs.page, qs.per_page) {
        Ok(pagination) => pagination,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    use crate::server::control::{
        control_socket_path, legacy_client_rows, refine_client_rows, validate_client_controls,
        ClientInfo,
    };

    if let Err(error) = validate_client_controls(qs.search.as_deref(), qs.sort.as_deref()) {
        return Ok(Json(super::err_json(error)));
    }
    let advanced = qs.search.is_some() || qs.sort.is_some();
    let live = control(json!({
        "cmd": if advanced { "query-clients" } else { "list-clients" },
        "client_profile": qs.profile,
        "client_search": qs.search,
        "client_sort": qs.sort,
        "page": qs.page,
        "per_page": qs.per_page,
    }))
    .await;
    if advanced
        && live.as_ref().and_then(|reply| reply["error"].as_str())
            == Some("unknown command: query-clients")
    {
        // A worker without server-side search still may support paging.
        // Collect that snapshot a page at a time before applying global order.
        let mut clients = match legacy_client_rows(&control_socket_path(), qs.profile.as_deref())
            .await
            .and_then(|rows| {
                serde_json::from_value::<Vec<ClientInfo>>(Value::Array(rows))
                    .map_err(|error| error.to_string())
            }) {
            Ok(clients) => clients,
            Err(error) => return Ok(Json(super::err_json(error))),
        };
        refine_client_rows(&mut clients, qs.search.as_deref(), qs.sort.as_deref());
        return Ok(Json(match pagination {
            Some(paging) => {
                let (clients, page) = paging.apply(clients);
                json!({"ok": true, "clients": clients, "pagination": page})
            }
            None => json!({"ok": true, "clients": clients}),
        }));
    }
    let mut clients = match checked_client_array(&live) {
        Ok(clients) => clients,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Some(pagination) = pagination {
        if let Some(page) = live
            .as_ref()
            .and_then(|reply| reply["message"].as_str())
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
        {
            return Ok(Json(
                json!({ "ok": true, "clients": clients, "pagination": page }),
            ));
        }
        // A worker still running the previous binary ignores these request fields.
        filter_clients(&mut clients, qs.profile.as_deref());
        fn session_key(session: &Value) -> [Option<&str>; 3] {
            ["profile", "username", "ip"].map(|key| session[key].as_str())
        }
        clients.sort_by(|a, b| session_key(a).cmp(&session_key(b)));
        let (clients, page) = pagination.apply(clients);
        return Ok(Json(
            json!({ "ok": true, "clients": clients, "pagination": page }),
        ));
    }
    filter_clients(&mut clients, qs.profile.as_deref());
    Ok(Json(json!({ "ok": true, "clients": clients })))
}

fn filter_clients(clients: &mut Vec<Value>, profile: Option<&str>) {
    if let Some(profile) = profile {
        clients.retain(|client| client["profile"].as_str() == Some(profile));
    }
}

fn command_profile(body: &Value) -> Result<&str, String> {
    super::require_json_object(body)?;
    match body.get("profile") {
        None => Ok(""),
        Some(Value::String(profile)) => Ok(profile),
        Some(_) => Err("profile must be a string".to_owned()),
    }
}

fn kick_command(username: &str, body: &Value) -> Result<Value, String> {
    let profile = command_profile(body)?;
    // A distinct verb makes an older worker reject the request instead of
    // silently ignoring the option and preventing automatic reconnection.
    let cmd = match body.get("reconnect_allowed") {
        Some(Value::Bool(true)) => "kick-reconnect",
        None | Some(Value::Bool(false)) => "kick",
        Some(_) => return Err("reconnect_allowed must be a boolean".to_owned()),
    };
    Ok(json!({"cmd": cmd, "username": username, "profile": profile}))
}

pub async fn kick_client(
    State(_state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    let command = match kick_command(&username, &body) {
        Ok(command) => command,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let reply = control(command)
        .await
        .unwrap_or_else(|| super::err_json("data-plane worker unavailable"));
    Ok(Json(reply))
}

fn bandwidth_mbps(body: &Value) -> Result<u32, String> {
    match body.get("mbps") {
        None | Some(Value::Null) => Err("mbps is required; use 0 to remove the override".into()),
        Some(value) => value.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| format!(
            "mbps must be a whole number between 0 and {} (got {value}). Use 0 to inherit the group limit.",
            u32::MAX
        )),
    }
}

#[cfg(test)]
#[test]
fn bandwidth_requires_explicit_integral_value() {
    assert_eq!(bandwidth_mbps(&json!({"mbps":0})), Ok(0));
    assert_eq!(bandwidth_mbps(&json!({"mbps":u32::MAX})), Ok(u32::MAX));
    for body in [
        json!({}),
        json!({"mbps":null}),
        json!({"mbps":""}),
        json!({"mbps":-1}),
        json!({"mbps":1.5}),
        json!({"mbps":4294967296u64}),
    ] {
        assert!(bandwidth_mbps(&body).is_err(), "{body}");
    }
}

pub(in crate::web) async fn set_bandwidth(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    let profile = match command_profile(&body) {
        Ok(profile) => profile.to_owned(),
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    // The worker accepts a u32. Only a valid zero clears the personal limit.
    let mbps = match bandwidth_mbps(&body) {
        Ok(mbps) => mbps,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let expected_revision = match super::users::user_revision_header(&headers) {
        Ok(revision) => revision.map(str::to_owned),
        Err(reply) => return Ok(reply),
    };
    let reply = super::user_transaction(async move {
        let _guard = state.config_write_lock.lock().await;
        let config = super::current_server_config(&state)
            .await
            .map_err(anyhow::Error::msg)?;
        crate::server::control::supervised_command(
            &state,
            json!({
                "cmd": "set-bandwidth", "username": username, "mbps": mbps, "profile": profile,
                "expected_users_file": config.auth.users_file, "expected_user_revision": expected_revision,
            }),
        )
        .await
    })
    .await
    .map_err(anyhow::Error::msg)
    .and_then(|result| result);
    Ok(Json(reply.unwrap_or_else(|error| {
        let message = error.to_string();
        if message == super::users::USER_REVISION_CONFLICT {
            json!({"ok":false,"kind":"user_revision_conflict","error":message})
        } else {
            super::err_json(message)
        }
    })))
}

/// Which brute-force surface a blocked-IP request targets: the VPN-auth journal
/// (kept by the data-plane worker) or the panel-login journal (kept by this
/// supervisor process). Two independent policies → two independent journals.
#[derive(Deserialize)]
pub struct SurfaceQuery {
    surface: Option<BlockSurface>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum BlockSurface {
    Vpn,
    Panel,
}

fn is_panel_surface(q: &SurfaceQuery) -> bool {
    matches!(q.surface, Some(BlockSurface::Panel))
}

/// Serialize the supervisor's own (panel-login) blocked list to the same JSON
/// shape the worker returns for the VPN journal.
async fn panel_blocked_json(state: &Arc<ServerState>) -> Value {
    let tracker = state.failed_auth.lock().await;
    let list: Vec<Value> = tracker
        .list_blocked_ips()
        .into_iter()
        .map(|(ip, failures, secs)| {
            json!({ "ip": ip.to_string(), "failures": failures, "unblock_in_secs": secs })
        })
        .collect();
    Value::Array(list)
}

/// GET /api/blocked — IPs currently locked by brute-force protection, split into
/// the two independent journals: `vpn` (data-plane worker) and `panel` (this
/// supervisor's admin-login tracker). The worker returns its list as a JSON array
/// inside `message`; the panel list is read in-process.
pub async fn blocked(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let live = control(json!({"cmd": "list-blocked"})).await;
    let vpn = worker_blocked_array(&live);
    let panel = panel_blocked_json(&state).await;
    Ok(Json(json!({
        "ok": true,
        "vpn_available": vpn.is_some(),
        "vpn_error": if vpn.is_none() { Some("VPN worker unavailable; VPN block list is unknown") } else { None },
        "blocked": { "vpn": vpn, "panel": panel },
    })))
}

/// POST /api/blocked/{ip}/unblock — release one IP from brute-force lockout.
/// `?surface=panel` targets the panel-login journal; `vpn` or omission targets VPN.
pub async fn unblock(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(q): Query<SurfaceQuery>,
    Path(ip): Path<String>,
) -> Result<Json<Value>, AuthError> {
    if is_panel_surface(&q) {
        let reply = match ip.parse::<std::net::IpAddr>() {
            Ok(addr) => {
                if state.failed_auth.lock().await.unblock_ip(addr) {
                    json!({ "ok": true, "message": format!("IP {} unblocked (panel)", addr) })
                } else {
                    super::err_json(format!("IP {} was not blocked (panel)", addr))
                }
            }
            Err(_) => super::err_json(format!(
                "'{}' is not a valid IP address",
                crate::util::log_sanitize(&ip)
            )),
        };
        return Ok(Json(reply));
    }
    let reply = control(json!({"cmd": "unblock", "ip": ip}))
        .await
        .unwrap_or_else(|| super::err_json("data-plane worker unavailable"));
    Ok(Json(reply))
}

/// POST /api/blocked/clear — release every currently-blocked IP on the selected
/// journal (`?surface=panel` for panel-login, `vpn` or omission for VPN-auth).
pub async fn unblock_all(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(q): Query<SurfaceQuery>,
) -> Result<Json<Value>, AuthError> {
    if is_panel_surface(&q) {
        let n = state.failed_auth.lock().await.clear_all_ips();
        return Ok(Json(json!({
            "ok": true,
            "message": format!("cleared {} blocked/penalized IP(s) (panel)", n),
        })));
    }
    let reply = control(json!({"cmd": "unblock-all"}))
        .await
        .unwrap_or_else(|| super::err_json("data-plane worker unavailable"));
    Ok(Json(reply))
}

/// Serialize one brute-force policy to the panel's JSON shape.
fn bf_settings_json(bf: &crate::config::server::BruteForceConfig) -> Value {
    json!({
        "enabled": bf.enabled,
        "max_attempts": bf.max_attempts,
        "window_secs": bf.window_secs,
        "lockout_secs": bf.lockout_secs,
    })
}

fn bf_policy_matches(
    saved: &crate::config::server::BruteForceConfig,
    live: &crate::config::server::BruteForceConfig,
) -> bool {
    saved.enabled == live.enabled
        && saved.max_attempts == live.max_attempts
        && saved.window_secs == live.window_secs
        && saved.lockout_secs == live.lockout_secs
}

/// Bounds-check one brute-force policy from a JSON object. `as_u64` yields 0 for a
/// missing/non-numeric field, which then fails the lower bound and returns a clear
/// error (not an axum 422). Returns `(enabled, max_attempts, window_secs,
/// lockout_secs)`.
fn validate_bf(v: &Value) -> Result<(bool, u32, u64, u64), String> {
    let enabled = v["enabled"].as_bool().unwrap_or(true);
    let max_attempts = v["max_attempts"].as_u64().unwrap_or(0);
    let window_secs = v["window_secs"].as_u64().unwrap_or(0);
    let lockout_secs = v["lockout_secs"].as_u64().unwrap_or(0);
    // The bounds themselves live on BruteForceConfig, so this handler and the config
    // gate (`validate_profiles`) can no longer drift apart — they used to, and everything
    // except this handler wrote the keys unchecked. (Audit 2026-07-27, C1.)
    let max_attempts_u32 = u32::try_from(max_attempts).unwrap_or(u32::MAX);
    crate::config::server::BruteForceConfig {
        enabled,
        max_attempts: max_attempts_u32,
        window_secs,
        lockout_secs,
    }
    .validate("")
    .map_err(|e| e.trim_start().to_string())?;
    Ok((enabled, max_attempts_u32, window_secs, lockout_secs))
}

/// The four dotted keys a brute-force policy occupies inside its `[section]`.
fn bf_updates(enabled: bool, max: u32, window: u64, lockout: u64) -> [(&'static str, String); 4] {
    [
        ("brute_force.enabled", enabled.to_string()),
        ("brute_force.max_attempts", max.to_string()),
        ("brute_force.window_secs", window.to_string()),
        ("brute_force.lockout_secs", lockout.to_string()),
    ]
}

/// Check the exact edited INI against the live-reload contract before publishing it.
/// VPN-auth SIGHUP cannot switch the supervisor's startup users-file path.
fn validate_bf_edit_candidate(
    raw: &str,
    startup_users_file: &str,
    reload_vpn: bool,
) -> Result<(), String> {
    let candidate = crate::config::parse_server_config(raw)
        .map_err(|error| format!("edited config no longer parses: {error}"))?;
    super::config::validate_web_auth_for_save(&candidate.web)?;
    crate::server::validate_profiles(&candidate)
        .map_err(|error| format!("edited config would be rejected at startup: {error}"))?;
    if reload_vpn {
        if candidate.auth.users_file != startup_users_file {
            return Err(
                "auth.users_file differs from the supervisor startup path; full restart is required before VPN brute-force settings can be applied live"
                    .into(),
            );
        }
        super::effective_users(&candidate)
            .map_err(|error| format!("VPN brute-force reload would fail: {error}"))?;
    }
    Ok(())
}

/// GET /api/blocked/settings — saved policies plus the supervisor's applied
/// panel-login policy. The VPN worker's applied policy is not observable here.
/// `vpn` = `[auth] brute_force` (enforced by the data-plane
/// worker on VPN user authentication); `panel` = `[web] brute_force` (enforced by
/// this supervisor on admin login). Each carries its own on/off switch, attempt
/// count, window and lockout.
pub async fn blocked_settings(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let (cfg, revision) = match super::current_server_config_with_revision(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let vpn = cfg.auth.brute_force.clone();
    let panel = cfg.web.brute_force.clone();
    let live_panel = state.live_web.read().await.brute_force.clone();
    Ok(Json(json!({
        "ok": true,
        "revision": revision,
        "settings": {
            "vpn": bf_settings_json(&vpn),
            "panel": bf_settings_json(&panel),
        },
        "panel_applied": bf_policy_matches(&panel, &live_panel),
        "live_panel": bf_settings_json(&live_panel),
    })))
}

/// POST /api/blocked/settings — update either or both brute-force policies.
///
/// Body: `{ "expected_revision": "<GET revision>", "vpn": {…}, "panel": {…} }`.
/// A surface is only touched when its object is present. (A legacy flat body —
/// `{max_attempts,…}` from an older API client — is treated as the `vpn`
/// surface.) The relevant dotted keys are patched into the on-disk config **in
/// place** (comments preserved — unlike the whole-config PUT which re-serializes
/// and strips them), then live application is attempted without dropping sessions:
/// the `vpn` keys land in `[auth] brute_force.*` and the worker is SIGHUP'd
/// (`ReloadUsers`) so `reload_on_sighup` rebuilds ITS tracker; the `panel` keys land
/// in `[web] brute_force.*` and the supervisor reloads its live settings
/// and lockout tracker together.
///
/// Applying changed thresholds live resets that surface's failure counters. If the VPN
/// worker cannot be signaled, its saved policy takes effect on its next start.
pub async fn set_blocked_settings(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    let _config_write_guard = state.config_write_lock.lock().await;
    let vpn_in = body.get("vpn");
    let panel_in = body.get("panel");
    // Back-compat: a flat body with no vpn/panel wrapper is an old panel posting
    // the (then-shared) VPN thresholds.
    let legacy_flat = vpn_in.is_none() && panel_in.is_none() && body.get("max_attempts").is_some();
    let vpn_src = vpn_in.or(if legacy_flat { Some(&body) } else { None });
    if vpn_src.is_none() && panel_in.is_none() {
        return Ok(Json(super::err_json(
            "expected at least one of 'vpn' or 'panel' brute-force settings",
        )));
    }

    // Validate everything present up front — fail before any write.
    let vpn = match vpn_src {
        Some(v) => match validate_bf(v) {
            Ok(t) => Some(t),
            Err(e) => return Ok(Json(super::err_json(format!("vpn: {}", e)))),
        },
        None => None,
    };
    let panel = match panel_in {
        Some(v) => match validate_bf(v) {
            Ok(t) => Some(t),
            Err(e) => return Ok(Json(super::err_json(format!("panel: {}", e)))),
        },
        None => None,
    };

    // Resolve + validate the write target (defense in depth, as put_config does).
    let target = match state.config_path.lock().await.clone() {
        Some(p) => p,
        None => {
            return Ok(Json(super::err_json(
                "config_path not set — running from in-memory config",
            )));
        }
    };
    let canon =
        match super::paths::validate_in_whitelist(&target, super::paths::ALLOWED_CONFIG_DIRS) {
            Ok(p) => p,
            Err(e) => {
                log::error!("Refused brute-force settings write to '{}': {}", target, e);
                return Ok(Json(super::err_json(format!(
                    "config path rejected: {}",
                    e
                ))));
            }
        };
    let _file_write_guard = match super::config::lock_server_config(&canon).await {
        Ok(guard) => guard,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut raw = match super::config::read_trusted_config_text(
        std::path::Path::new(&target),
        "panel brute-force save",
    ) {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };

    let checked_raw = raw.clone();
    if let Some(conflict) = super::config::revision_conflict(&body, &checked_raw) {
        return Ok(Json(conflict));
    }

    // Surgical, comment-preserving patch: VPN keys under [auth], panel keys under [web].
    if let Some((enabled, max, window, lockout)) = vpn {
        let updates = bf_updates(enabled, max, window, lockout);
        raw = crate::config::set_section_keys(&raw, "auth", &updates);
    }
    if let Some((enabled, max, window, lockout)) = panel {
        let updates = bf_updates(enabled, max, window, lockout);
        raw = crate::config::set_section_keys(&raw, "web", &updates);
    }

    // SIGHUP validates the complete candidate before changing the VPN policy.
    // Apply the same gate before writing, including the panel's startup auth rule.
    if let Err(error) =
        validate_bf_edit_candidate(&raw, &state.config.auth.users_file, vpn.is_some())
    {
        return Ok(Json(super::err_json(error)));
    }
    let old_raw = match super::config::read_trusted_config_text(&canon, "panel brute-force save") {
        Ok(raw) => raw,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if old_raw != checked_raw {
        return Ok(Json(super::err_json(
            "config changed on disk while editing brute-force settings; reload and retry",
        )));
    }
    if let Err(error) = super::config::snapshot_before_changed_write(&canon, &old_raw, &raw) {
        return Ok(Json(super::err_json(format!(
            "refusing to save without a rollback snapshot: {error}"
        ))));
    }
    if let Err(e) = super::config::write_server_config(&canon, &raw) {
        return Ok(Json(super::err_json(format!("write error: {}", e))));
    }

    // Apply the panel policy through the same atomic web-settings reload used by
    // other INI saves. A failed re-read leaves both the live policy and tracker old.
    let panel_applied = if let Some((enabled, max, window, lockout)) = panel {
        let reloaded = state.reload_web_settings().await;
        let live = state.live_web.read().await;
        Some(
            reloaded
                && live.brute_force.enabled == enabled
                && live.brute_force.max_attempts == max
                && live.brute_force.window_secs == window
                && live.brute_force.lockout_secs == lockout,
        )
    } else {
        None
    };
    // VPN policy → SIGHUP the worker so it rebuilds ITS tracker. No restart,
    // no dropped sessions. Report a failed signal as pending, not live-applied.
    let mut vpn_reload_requested = None;
    if let Some((enabled, max, window, lockout)) = vpn {
        let sent = match &state.worker_tx {
            Some(tx) => tx.send(WorkerCmd::ReloadUsers).await.is_ok(),
            None => false,
        };
        vpn_reload_requested = Some(sent);
        if !sent {
            log::warn!(
                "VPN brute-force settings persisted, but the data-plane worker reload \
                 could not be signaled; the worker will pick up the new policy on its next start"
            );
        }
        log::info!(
            "VPN-auth brute-force policy updated via panel (enabled={}, max_attempts={}, window={}s, lockout={}s)",
            enabled,
            max,
            window,
            lockout
        );
    }

    let message = match (panel_applied, vpn_reload_requested) {
        (Some(false), Some(false)) => {
            "brute-force settings saved; panel reload failed and VPN policy awaits worker restart"
        }
        (Some(false), _) => {
            "brute-force settings saved; panel reload failed, check the INI and logs before restart"
        }
        (_, Some(false)) => "brute-force settings saved; VPN policy applies on next worker start",
        (_, Some(true)) => "brute-force settings saved; VPN worker reload requested",
        _ => "brute-force settings saved and applied live",
    };
    Ok(Json(json!({
        "ok": true,
        "message": message,
        "panel_applied": panel_applied,
        "vpn_reload_requested": vpn_reload_requested,
        "path": canon.display().to_string(),
        "revision": super::config::config_revision(&raw),
    })))
}

#[cfg(test)]
mod runtime_status_tests {
    use super::*;

    #[tokio::test]
    async fn unknown_runtime_settings_do_not_change_the_reported_firewall_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::api_tokens::tests::TestDirectory::new();
        let path = dir.path().join("server.conf");
        let mut config = crate::config::server::ServerConfig::default();
        config
            .profiles
            .push(crate::config::server::ProfileConfig::baseline());
        std::fs::write(&path, config.to_ini_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let state = crate::server::test_api_state(config, &path);
        let response = status(
            State(state),
            auth::AuthGuard,
            axum::extract::Query(StatusQuery { restart_id: None }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(response["firewall"], "managed");
        assert!(response["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|warning| !warning.as_str().unwrap().contains("Firewall external")));
    }
}
