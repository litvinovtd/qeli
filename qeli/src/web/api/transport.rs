//! Sanitized transport-health projection for the panel.
//!
//! This endpoint joins the on-disk intended configuration with the worker's live sessions.
//! It intentionally selects fields one by one: serializing a whole profile would expose the
//! obfs pre-shared key and other deployment credentials to a page that only needs diagnostics.

use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use crate::transport_core::receive_queue::QueueSnapshot;
use axum::extract::{Query, State};
use axum::Json;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(serde::Deserialize)]
pub(super) struct PeerQuery {
    profile: String,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    search: String,
    #[serde(default)]
    path: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PeerPause {
    profile: String,
    first: String,
    second: String,
    seconds: u32,
}

pub(super) async fn peers(_guard: auth::AuthGuard, Query(query): Query<PeerQuery>) -> Json<Value> {
    if query.search.len() > 256
        || !matches!(
            query.path.as_str(),
            "" | "udp" | "tcp" | "server" | "stale" | "unreported"
        )
    {
        return Json(super::err_json("Invalid direct peer filter"));
    }
    let response = super::status::control(json!({"cmd":"peer-stats", "profile":query.profile,
        "peer_offset":query.offset, "peer_search":query.search, "peer_path":query.path}))
    .await;
    let Some(response) = response else {
        return Json(super::err_json("Profile worker is unavailable"));
    };
    if response["ok"] != true {
        return Json(response);
    }
    let data = response["message"]
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    Json(data.map_or_else(
        || super::err_json("Direct peer status is unavailable"),
        |status| json!({"ok":true, "status":status}),
    ))
}

#[derive(serde::Deserialize)]
pub(super) struct TcpQuery {
    profile: String,
    session: u64,
}

pub(super) async fn tcp_diagnostics(
    _guard: auth::AuthGuard,
    Query(query): Query<TcpQuery>,
) -> Json<Value> {
    let response = super::status::control(json!({
        "cmd": "tcp-diagnostics", "profile": query.profile, "diagnostic_session": query.session,
    }))
    .await;
    Json(control_message(response.as_ref()).map_or_else(
        || super::err_json("TCP session diagnostics unavailable"),
        |diagnostics| json!({"ok": true, "diagnostics": diagnostics}),
    ))
}

pub(super) async fn pause_peer_pair(
    _guard: auth::AuthGuard,
    Json(command): Json<PeerPause>,
) -> Json<Value> {
    let response = super::status::control(json!({"cmd":"peer-pause", "profile":command.profile,
        "username":command.first, "peer_user":command.second, "peer_pause_secs":command.seconds}))
    .await;
    Json(response.unwrap_or_else(|| super::err_json("Profile worker is unavailable")))
}

pub async fn health(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let (config, revision) = match super::current_server_config_with_revision(&state).await {
        Ok(current) => current,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let (live, queue_live, running) = tokio::join!(
        super::status::live_session_snapshot(),
        super::status::control(json!({"cmd":"queue-stats"})),
        super::status::runtime_profile_snapshot(&revision),
    );
    let queue_profiles = receive_queue_profiles(queue_live.as_ref());
    let packet_path = control_message(queue_live.as_ref());
    let worker_ok = live.worker_ok;
    let session_totals_available = live.totals.is_some();
    let totals = live.totals.unwrap_or_default();
    let running = running.as_ref().filter(|_| worker_ok);
    let rows = crate::server::profile_status::rows(&config, running);
    // A warning derived from future NAT settings must not be attributed to the
    // current worker. A pending/unknown configuration is reported explicitly below.
    let nat_warning = if state.config.firewall.is_managed()
        && rows.iter().all(|row| row.pending_restart == Some(false))
    {
        super::firewall::nat_warning(&config).await
    } else {
        None
    };
    let mut profiles = Vec::new();
    let mut total_sent = 0u64;
    let mut total_recv = 0u64;
    let mut total_dropped = 0u64;
    let mut total_dropped_last_60s = worker_ok.then_some(0u64);
    let mut active_profiles = 0usize;
    for row in rows {
        let profile = &row.view;
        let settings = &profile.fields;
        let stats = totals.get(&profile.name).copied().unwrap_or_default();
        let listeners_ready = if profile.enabled && worker_ok {
            running
                .map(|s| s.readiness.get(&profile.name).copied().unwrap_or(false))
                .or_else(|| profile_listener_readiness(packet_path.as_ref(), &profile.name))
        } else {
            None
        };
        let dropped_last_60s = if profile.enabled && worker_ok {
            recent_session_drops(packet_path.as_ref(), &profile.name)
        } else {
            None
        };
        total_sent = total_sent.saturating_add(stats.bytes_sent);
        total_recv = total_recv.saturating_add(stats.bytes_recv);
        total_dropped = total_dropped.saturating_add(stats.dropped);
        if profile.enabled {
            total_dropped_last_60s = total_dropped_last_60s
                .zip(dropped_last_60s)
                .map(|(a, b)| a.saturating_add(b));
        }
        if stats.sessions > 0 {
            active_profiles += 1;
        }
        let (status, critical) =
            profile_status(profile.enabled, worker_ok, listeners_ready, stats.sessions);
        let mut alerts = Vec::new();
        if let Some(message) = critical {
            alerts.push(json!({"severity":"critical","message":message}));
        }
        if row.pending_restart == Some(true) {
            alerts.push(json!({"severity":"warning","code":"settings_pending",
                "message":"Saved profile settings differ from the running worker. Restart to apply them."}));
        } else if row.runtime_available && row.pending_restart.is_none() {
            alerts.push(json!({"severity":"info","code":"comparison_unknown",
                "message":"Saved and running settings could not be compared. Reload to check pending changes."}));
        } else if !row.runtime_available && row.pending_restart.is_none() {
            alerts.push(json!({"severity":"info","code":"settings_unknown",
                "message":"Running profile settings are unavailable. Saved settings are shown."}));
        }
        alerts.extend(recent_drop_alert(dropped_last_60s));
        if row.runtime_available && settings["routing"]["nat"] == true {
            if let Some(warning) = &nat_warning {
                alerts.push(json!({"severity":warning.severity,"message":warning.message}));
            }
        }
        if row.runtime_available
            && settings["endpoint"]["transport"] == "udp"
            && settings["buffers"]["udp_recv_auto"] == true
            && settings["buffers"]["udp_recv"] == 0
        {
            alerts.push(json!({"severity":"info","message":"UDP receive buffering is automatic but starts from the OS default; verify kernel buffer ceilings under load."}));
        }
        if row.runtime_available
            && settings["wire"]["heartbeat"] == false
            && settings["wire"]["shaping"] == false
            && settings["limits"]["idle_timeout_secs"] == 0
        {
            alerts.push(json!({"severity":"warning","message":"Heartbeat, shaping and idle timeout are all disabled; a dead peer may remain allocated indefinitely."}));
        }
        let mut data = json!({"name":profile.name,"status":status,"listeners_ready":listeners_ready,
            "settings_source":if row.runtime_available {"running"} else {"saved"},
            "runtime_available":row.runtime_available,"pending_restart":row.pending_restart,
            "saved_enabled":row.saved.as_ref().map(|p|p.enabled),
            "saved_settings":row.saved.as_ref().filter(|_|row.pending_restart == Some(true)).map(|p|&p.fields),
            "sessions":stats.sessions,"streams":stats.streams,"bytes_sent":stats.bytes_sent,"bytes_recv":stats.bytes_recv,
            "dropped":stats.dropped,"dropped_last_60s":dropped_last_60s,
            "direct_pairs":packet_path.as_ref().filter(|_|worker_ok).and_then(|m|diagnostic::<u64>(m,"direct_pairs",&profile.name)),
            "udp_receive_queue":queue_profiles.get(&profile.name),
            "packet_path":packet_path.as_ref().map(|m|json!({"worker_pid":m.get("worker_pid").and_then(Value::as_u64),
                "drops":diagnostic::<PacketDrops>(m,"losses",&profile.name),"fragmentation":diagnostic::<Fragmentation>(m,"data_fragmentation",&profile.name),
                "buffers":diagnostic::<Vec<ReceiveBuffer>>(m,"udp_socket_buffers",&profile.name).map(|v|v.into_iter().take(32).collect::<Vec<_>>()),
                "tun":diagnostic::<TunPressure>(m,"tun_pipeline",&profile.name)})),"alerts":alerts});
        data.as_object_mut()
            .expect("object")
            .extend(settings.as_object().expect("public sections").clone());
        profiles.push(data);
    }
    let alert_count = profiles
        .iter()
        .filter(|p| p["status"] != "disabled")
        .filter_map(|p| p["alerts"].as_array())
        .flatten()
        .filter(|a| matches!(a["severity"].as_str(), Some("critical" | "warning")))
        .count();
    Ok(Json(
        json!({"ok":true,"worker_ok":worker_ok,"session_totals_available":session_totals_available,
        "generated_at_ms":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_millis().min(u128::from(u64::MAX)) as u64).unwrap_or(0),
        "summary":{"profiles":profiles.len(),"active_profiles":active_profiles,"sessions":totals.values().map(|t|t.sessions).sum::<usize>(),
            "alerts":alert_count,"bytes_sent":total_sent,"bytes_recv":total_recv,"dropped":total_dropped,"dropped_last_60s":total_dropped_last_60s},"profiles":profiles}),
    ))
}

// Deserialize only the metrics schema, then serialize that schema in the panel response.
// A worker extension must never turn this into an unfiltered configuration projection.
#[derive(serde::Deserialize, serde::Serialize)]
struct PacketDrops {
    kernel: u64,
    pool: u64,
    queue: u64,
    oversize: u64,
    unsupported: u64,
    tun_write: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Fragmentation {
    fragmented_records: u64,
    fragments_created: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ReceiveBuffer {
    requested_receive_bytes: u32,
    receive_normalized_bytes: Option<usize>,
    receive_budget_limited: bool,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct TunPressure {
    pool_budget_bytes: u64,
    reader_queue_peak: u64,
    writer_queue_peak: u64,
}

fn control_message(live: Option<&Value>) -> Option<Value> {
    let reply = live?;
    if !reply.get("ok")?.as_bool()? {
        return None;
    }
    serde_json::from_str(reply.get("message")?.as_str()?).ok()
}

fn diagnostic<T: serde::de::DeserializeOwned>(
    message: &Value,
    key: &str,
    profile: &str,
) -> Option<T> {
    serde_json::from_value(message.get(key)?.get(profile)?.clone()).ok()
}

fn recent_session_drops(message: Option<&Value>, profile: &str) -> Option<u64> {
    message?.get("session_drops_60s")?.get(profile)?.as_u64()
}

fn profile_listener_readiness(message: Option<&Value>, profile: &str) -> Option<bool> {
    let readiness = message?.get("profile_readiness")?.as_object()?;
    // A worker reporting its registry knows that an omitted profile is not live.
    // Older workers without this field cannot report individual readiness.
    readiness.get(profile).map_or(Some(false), Value::as_bool)
}

fn profile_status(
    enabled: bool,
    worker_ok: bool,
    listeners_ready: Option<bool>,
    sessions: usize,
) -> (&'static str, Option<&'static str>) {
    if !enabled {
        ("disabled", None)
    } else if !worker_ok {
        (
            "unavailable",
            Some("The data-plane worker is unavailable; this profile cannot accept tunnels."),
        )
    } else if listeners_ready == Some(false) {
        (
            "unavailable",
            Some("This profile's listeners are not ready. Check the server log."),
        )
    } else if sessions == 0 {
        ("ready", None)
    } else {
        ("active", None)
    }
}

fn recent_drop_alert(dropped_last_60s: Option<u64>) -> Option<Value> {
    let count = dropped_last_60s.filter(|&count| count > 0)?;
    Some(json!({
        "severity": "warning",
        "code": "recent_session_drops",
        "message": format!("The server dropped {count} packet(s) in the last 60 s."),
    }))
}

fn receive_queue_profiles(live: Option<&Value>) -> BTreeMap<String, QueueSnapshot> {
    let parsed = live
        .filter(|value| value.get("ok").and_then(Value::as_bool) == Some(true))
        .and_then(|value| value.get("message").and_then(Value::as_str))
        .and_then(|message| serde_json::from_str::<Value>(message).ok());
    parsed
        .filter(|value| value.get("scope").and_then(Value::as_str) == Some("udp_batch_handoff"))
        .and_then(|value| value.get("profiles").cloned())
        .and_then(|profiles| serde_json::from_value(profiles).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(profiles: Value) -> Value {
        json!({"ok":true,"message":json!({"scope":"udp_batch_handoff","profiles":profiles}).to_string()})
    }

    #[test]
    fn receive_metrics_are_typed_and_cannot_expose_worker_extensions() {
        let mut counters = serde_json::to_value(QueueSnapshot::default()).unwrap();
        counters["delivered_packets"] = json!(123);
        counters["obfs_key"] = json!("must-not-leak");
        let live = response(json!({"bench":counters}));
        let metrics = receive_queue_profiles(Some(&live));
        assert_eq!(metrics["bench"].delivered_packets, 123);
        let serialized = serde_json::to_value(&metrics).unwrap();
        assert!(serialized["bench"].get("obfs_key").is_none());
        assert!(!serialized.to_string().contains("must-not-leak"));
    }

    #[test]
    fn missing_or_old_worker_metrics_remain_unavailable_instead_of_zero() {
        assert!(receive_queue_profiles(None).is_empty());
        for live in [
            json!({"ok":false,"message":"unknown command"}),
            json!({"ok":true,"message":"not JSON"}),
            json!({"ok":true,"message":"{\"scope\":\"wrong\",\"profiles\":{}}"}),
        ] {
            assert!(receive_queue_profiles(Some(&live)).is_empty());
        }
    }

    #[test]
    fn recent_alert_uses_worker_window_and_not_the_active_session_total() {
        let packet_path = json!({
            "session_drops_60s": {"recent": 3, "quiet": 0, "invalid": "81"},
            "losses": {"quiet": {"queue": 81}, "legacy": {"queue": 81}},
        });
        let recent = recent_session_drops(Some(&packet_path), "recent");
        let alert = recent_drop_alert(recent).unwrap();
        assert_eq!(alert["code"], "recent_session_drops");
        assert_eq!(
            alert["message"],
            "The server dropped 3 packet(s) in the last 60 s."
        );
        assert_eq!(recent_session_drops(Some(&packet_path), "quiet"), Some(0));
        assert!(recent_drop_alert(Some(0)).is_none());
        for profile in ["invalid", "legacy", "unknown"] {
            assert_eq!(recent_session_drops(Some(&packet_path), profile), None);
        }
        assert!(recent_drop_alert(None).is_none());
    }

    #[test]
    fn healthy_worker_does_not_mask_a_missing_or_unready_profile() {
        let worker = json!({"profile_readiness": {"ready": true, "starting": false}});
        let status = |profile, sessions| {
            profile_status(
                true,
                true,
                profile_listener_readiness(Some(&worker), profile),
                sessions,
            )
        };
        assert_eq!(status("ready", 0), ("ready", None));
        assert_eq!(status("ready", 1), ("active", None));
        for profile in ["starting", "missing"] {
            let (state, critical) = status(profile, 1);
            assert_eq!(state, "unavailable");
            assert!(critical.unwrap().contains("listeners"));
        }
        assert_eq!(
            profile_status(false, false, Some(false), 0),
            ("disabled", None)
        );
        assert_eq!(profile_listener_readiness(Some(&json!({})), "legacy"), None);
        assert_eq!(profile_status(true, true, None, 0), ("ready", None));
    }

    #[test]
    fn incomplete_or_non_numeric_counters_are_not_presented_as_valid() {
        let incomplete = response(json!({"bench":{"delivered_packets":123}}));
        assert!(receive_queue_profiles(Some(&incomplete)).is_empty());
        let mut counters = serde_json::to_value(QueueSnapshot::default()).unwrap();
        counters["delivered_packets"] = json!("invalid");
        assert!(receive_queue_profiles(Some(&response(json!({"bench":counters})))).is_empty());
    }
}
