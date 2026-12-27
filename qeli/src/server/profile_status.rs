//! Explicit public configuration view shared by worker diagnostics and the panel.
//! Never serialize ProfileConfig itself across this boundary.
use crate::config::server::{ProfileConfig, ServerConfig};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct View {
    pub name: String,
    pub enabled: bool,
    pub fields: Value,
}

impl View {
    pub fn from_config(profile: &ProfileConfig) -> Self {
        let reality = &profile.obfuscation.tls.reality_proxy;
        let tls_fragmentation_applicable = profile.bind.transport == "tcp"
            && matches!(
                profile.obfuscation.mode.as_str(),
                "fake-tls" | "reality-tls"
            )
            && !(reality.enabled && reality.real_tls);
        Self {
            name: profile.name.clone(),
            enabled: profile.enabled,
            fields: json!({
                "endpoint": {
                    "transport": profile.bind.transport,
                    "address": profile.bind.address,
                    "port": profile.bind.port,
                    "additional_listeners": profile.bind.listen,
                },
                "tunnel": {
                    "device": profile.tun.name,
                    "ip_mode": profile.tun.ip_mode,
                    "address": profile.tun.address,
                    "pool": profile.pool.cidr,
                    "ipv4_address": profile.tun.address,
                    "ipv6_address": profile.tun.ipv6_address,
                    "ipv4_pool": profile.pool.cidr,
                    "ipv6_pool": profile.pool.ipv6.cidr,
                    "mtu": profile.tun.mtu,
                    "queues": profile.tun.queues,
                    "tx_queue_len": profile.tun.tx_queue_len,
                },
                "routing": {
                    "nat": profile.routing.nat.enabled,
                    "nat_interface": profile.routing.nat.interface,
                    "ipv6_mode": profile.routing.ipv6.mode,
                    "ipv6_interface": profile.routing.ipv6.interface,
                    "ipv6_ndp_proxy": profile.routing.ipv6.ndp_proxy,
                    "ipv6_ndp_proxy_interface": profile.routing.ipv6.ndp_proxy_interface,
                    "client_to_client": profile.routing.client_to_client,
                    "peer_direct": profile.routing.peer_direct,
                    "peer_direct_lan": profile.routing.peer_direct_lan,
                    "peer_direct_cipher": profile.routing.peer_direct_cipher,
                    "advertised_routes": profile.routing.advertised_routes.len(),
                },
                "dns": {
                    "enabled": profile.dns.enabled,
                    "listen": profile.dns.listen,
                    "listen_ipv6": profile.dns.listen_ipv6,
                    "port": profile.dns.port,
                    "upstream_protocol": profile.dns.upstream_protocol,
                    "upstreams": profile.dns.upstream,
                    "push_servers": profile.dns.push_servers,
                },
                "wire": {
                    "mode": profile.obfuscation.mode,
                    "fronting": profile.obfuscation.fronting,
                    "padding": profile.obfuscation.padding.enabled,
                    "fragmentation": profile.obfuscation.fragmentation.enabled,
                    "tls_fragmentation_applicable": tls_fragmentation_applicable,
                    "heartbeat": profile.obfuscation.heartbeat.enabled,
                    "heartbeat_interval_ms": profile.obfuscation.heartbeat.interval_ms,
                    "shaping": profile.obfuscation.traffic_shaping.enabled,
                    "stealth": profile.obfuscation.traffic_shaping.stealth,
                    "quic": profile.obfuscation.quic.enabled,
                    "multipath": profile.obfuscation.multipath.enabled,
                    "multipath_adaptive": profile.obfuscation.multipath.adaptive,
                    "max_streams": profile.obfuscation.multipath.max_streams,
                },
                "buffers": {
                    "tcp_send": profile.performance.tcp.send_buffer_size,
                    "tcp_recv": profile.performance.tcp.recv_buffer_size,
                    "udp_send": profile.performance.udp.send_buffer_size,
                    "udp_recv": profile.performance.udp.recv_buffer_size,
                    "udp_recv_auto": profile.performance.udp.recv_buffer_auto,
                    "tun_read": profile.performance.tun.read_buffer_size,
                },
                "limits": {
                    "max_clients": profile.performance.connection.max_clients,
                    "handshake_timeout_secs": profile.performance.connection.handshake_timeout_secs,
                    "idle_timeout_secs": profile.performance.connection.idle_timeout_secs,
                },

                "roaming": {"enabled":profile.roaming.enabled},
            }),
        }
    }

    fn active_config(profile: &super::ProfileRuntime) -> ProfileConfig {
        let mut active = profile.config.clone();
        active.enabled = true;
        active.dns = (*profile.dns_policy.borrow().config).clone();
        profile.admission_limits.borrow().write_to(&mut active);
        #[cfg(feature = "experimental-peer-control")]
        {
            active.routing.peer_direct = profile.peer_direct_enabled.load(Ordering::Acquire);
            active.routing.peer_direct_lan = profile.peer_lan_enabled.load(Ordering::Acquire);
        }
        active
    }

    pub fn wire(&self) -> Value {
        json!({"name":self.name,"enabled":self.enabled,"settings":self.fields})
    }

    fn from_wire(raw: &Value) -> Option<Self> {
        let name = raw["name"].as_str()?;
        if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return None;
        }
        let mut shape = Self::from_config(&ProfileConfig::baseline()).fields;
        // An older worker can still report all its settings. The UI will just
        // omit this row when the worker cannot confirm its applicability.
        if raw["settings"]["wire"]
            .get("tls_fragmentation_applicable")
            .is_none()
        {
            shape["wire"]
                .as_object_mut()?
                .remove("tls_fragmentation_applicable");
        }
        Some(Self {
            name: name.into(),
            enabled: raw["enabled"].as_bool()?,
            fields: select_fields(&raw["settings"], &shape)?,
        })
    }
}

// Re-project a worker reply as well. Unknown keys, including keys nested in a
// known section, cannot leak into HTTP when a future worker extends its schema.
fn select_fields(raw: &Value, shape: &Value) -> Option<Value> {
    match shape {
        Value::Object(keys) => keys
            .iter()
            .map(|(key, model)| Some((key.clone(), select_fields(raw.get(key)?, model)?)))
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Value::Object),
        Value::Array(_) => raw
            .as_array()?
            .iter()
            .map(|value| value.as_str().map(|text| json!(text)))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Value::String(_) => raw.as_str().map(|value| json!(value)),
        Value::Bool(_) => raw.as_bool().map(|value| json!(value)),
        Value::Number(_) => raw.as_number().map(|value| Value::Number(value.clone())),
        Value::Null => (raw.is_null() || raw.is_string()).then(|| raw.clone()),
    }
}

pub(crate) struct Snapshot {
    pub profiles: BTreeMap<String, View>,
    pub readiness: BTreeMap<String, bool>,
    pub pending: Option<BTreeMap<String, bool>>,
}

impl Snapshot {
    pub fn from_wire(raw: &Value) -> Option<Self> {
        if raw["scope"] != "profile_settings_v1" || raw["worker_pid"].as_u64()? == 0 {
            return None;
        }
        let mut profiles = BTreeMap::new();
        for value in raw["profiles"].as_array()? {
            let view = View::from_wire(value)?;
            if profiles.insert(view.name.clone(), view).is_some() {
                return None;
            }
        }
        let readiness = serde_json::from_value(raw["readiness"].clone()).ok()?;
        Some(Self {
            profiles,
            readiness,
            pending: serde_json::from_value(raw["pending_restart"].clone()).ok(),
        })
    }
}

fn pending_settings(
    active: &BTreeMap<String, ProfileConfig>,
    saved: &ServerConfig,
) -> BTreeMap<String, bool> {
    let intended: BTreeMap<_, _> = saved
        .profiles
        .iter()
        .map(|p| (p.name.as_str(), p))
        .collect();
    active
        .keys()
        .map(String::as_str)
        .chain(intended.keys().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            let pending = match (active.get(name), intended.get(name)) {
                (Some(active), Some(saved)) => {
                    match (serde_json::to_value(active), serde_json::to_value(saved)) {
                        (Ok(active), Ok(saved)) => active != saved,
                        _ => true,
                    }
                }
                (Some(_), None) => true,
                (None, Some(saved)) => saved.enabled,
                (None, None) => false,
            };
            (name.to_owned(), pending)
        })
        .collect()
}

pub(crate) async fn snapshot(state: &super::ServerState, expected: Option<&str>) -> Value {
    let _writer = state.config_write_lock.lock().await;
    let overrides = state.profile_overrides.lock().await;
    let profiles = state.profiles.read().await;
    let active: BTreeMap<_, _> = profiles
        .iter()
        .map(|(name, p)| {
            let mut config = View::active_config(p);
            if let Some(tables) = overrides.reservations.get(name) {
                super::reservations::write_tables(&mut config, tables);
            }
            (name.clone(), config)
        })
        .collect();
    let views: Vec<_> = active
        .values()
        .map(|p| View::from_config(p).wire())
        .collect();
    let readiness: BTreeMap<_, _> = profiles
        .iter()
        .map(|(name, p)| (name.clone(), p.ready.load(Ordering::Acquire)))
        .collect();
    // Public material only, separate from settings comparison: a rotated key
    // on disk is not a change to the running profile's INI fields.
    let active_public_keys: BTreeMap<_, String> = profiles
        .iter()
        .filter(|(name, _)| readiness.get(*name) == Some(&true))
        .map(|(name, p)| {
            let key = p
                .static_keypair
                .public
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            (name.clone(), key)
        })
        .collect();
    drop(profiles);
    drop(overrides);
    let path = state.config_path.lock().await.clone();
    static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let saved = match (path, READS.try_acquire()) {
        (Some(path), Ok(permit)) => tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let source = super::read_config_source(&path).ok()?;
            let (config, findings) =
                crate::config::parse_server_config_reporting(source.text()).ok()?;
            if !findings.is_empty() {
                return None;
            }
            Some((super::config_revision(source.text()), config))
        })
        .await
        .ok()
        .flatten(),
        _ => None,
    };
    let pending = saved
        .as_ref()
        .filter(|(revision, _)| Some(revision.as_str()) == expected)
        .map(|(_, saved)| pending_settings(&active, saved));
    json!({"scope":"profile_settings_v1", "worker_pid":std::process::id(), "profiles":views, "readiness":readiness,
        "active_public_keys":active_public_keys,
        "config_revision":saved.as_ref().map(|(revision,_)|revision),"pending_restart":pending})
}

pub(crate) struct Row {
    pub view: View,
    pub saved: Option<View>,
    pub runtime_available: bool,
    pub pending_restart: Option<bool>,
}

pub(crate) fn rows(saved: &ServerConfig, live: Option<&Snapshot>) -> Vec<Row> {
    let intended: BTreeMap<_, _> = saved
        .profiles
        .iter()
        .map(|p| (p.name.clone(), View::from_config(p)))
        .collect();
    let names: BTreeSet<_> = intended
        .keys()
        .chain(live.into_iter().flat_map(|s| s.profiles.keys()))
        .cloned()
        .collect();
    names
        .into_iter()
        .map(|name| {
            let saved = intended.get(&name).cloned();
            let active = live.and_then(|s| s.profiles.get(&name));
            let projection_changed = live.map(|_| match (saved.as_ref(), active) {
                (Some(saved), Some(active)) => saved != active,
                (Some(saved), None) => saved.enabled,
                (None, Some(_)) => true,
                (None, None) => false,
            });
            let pending_restart = if projection_changed == Some(true) {
                Some(true)
            } else {
                live.and_then(|s| s.pending.as_ref()?.get(&name).copied())
            };
            Row {
                view: active
                    .cloned()
                    .or_else(|| saved.clone())
                    .expect("name from union"),
                saved,
                runtime_available: active.is_some(),
                pending_restart,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_fragmentation_visibility_uses_the_effective_handshake() {
        let mut profile = ProfileConfig::baseline();
        profile.bind.transport = "tcp".into();
        profile.obfuscation.tls.reality_proxy.enabled = true;
        for mode in ["fake-tls", "reality-tls"] {
            profile.obfuscation.mode = mode.into();
            for real_tls in [false, true] {
                profile.obfuscation.tls.reality_proxy.real_tls = real_tls;
                let view = View::from_config(&profile);
                assert_eq!(
                    view.fields["wire"]["tls_fragmentation_applicable"].as_bool(),
                    Some(!real_tls)
                );
            }
        }
        let view = View::from_config(&profile);
        let mut old = view.wire();
        old["settings"]["wire"]
            .as_object_mut()
            .unwrap()
            .remove("tls_fragmentation_applicable");
        let projected = View::from_wire(&old).unwrap();
        assert!(projected.fields["wire"]
            .get("tls_fragmentation_applicable")
            .is_none());
    }

    fn config() -> ServerConfig {
        let mut config = ServerConfig::default();
        let mut p = ProfileConfig::baseline();
        p.name = "old".into();
        config.profiles.push(p);
        config
    }

    fn live(config: &ServerConfig) -> Snapshot {
        Snapshot {
            profiles: config
                .profiles
                .iter()
                .map(|p| (p.name.clone(), View::from_config(p)))
                .collect(),
            readiness: config
                .profiles
                .iter()
                .map(|p| (p.name.clone(), true))
                .collect(),
            pending: Some(
                config
                    .profiles
                    .iter()
                    .map(|p| (p.name.clone(), false))
                    .collect(),
            ),
        }
    }

    #[test]
    fn saved_disable_port_mtu_and_rename_do_not_replace_the_running_view() {
        let active = config();
        let live = live(&active);
        let mut saved = active.clone();
        saved.profiles[0].enabled = false;
        saved.profiles[0].bind.port += 1;
        saved.profiles[0].tun.mtu += 10;
        let row = rows(&saved, Some(&live)).remove(0);
        assert!(row.view.enabled && row.runtime_available);
        assert_eq!(
            row.view.fields["endpoint"]["port"],
            active.profiles[0].bind.port
        );
        assert_eq!(row.view.fields["tunnel"]["mtu"], active.profiles[0].tun.mtu);
        assert_eq!(row.pending_restart, Some(true));
        saved.profiles[0].name = "new".into();
        saved.profiles[0].enabled = true;
        let rows = rows(&saved, Some(&live));
        assert_eq!(rows.len(), 2);
        let old = rows.iter().find(|r| r.view.name == "old").unwrap();
        assert!(old.saved.is_none() && old.runtime_available && old.view.enabled);
        let new = rows.iter().find(|r| r.view.name == "new").unwrap();
        assert!(!new.runtime_available && new.pending_restart == Some(true));
    }

    #[test]
    fn hot_values_and_unknown_worker_are_reported_without_false_current_claims() {
        let mut saved = config();
        saved.profiles[0].dns.push_servers = vec!["192.0.2.53".into()];
        saved.profiles[0].performance.connection.max_clients = 12;
        let live = live(&saved);
        let row = rows(&saved, Some(&live)).remove(0);
        assert_eq!(row.pending_restart, Some(false));
        assert_eq!(
            row.view.fields["dns"]["push_servers"],
            json!(["192.0.2.53"])
        );
        assert_eq!(row.view.fields["limits"]["max_clients"], 12);
        let unknown = rows(&saved, None).remove(0);
        assert_eq!(unknown.pending_restart, None);
        assert!(!unknown.runtime_available);
        saved.profiles[0].enabled = false;
        let empty = Snapshot {
            profiles: BTreeMap::new(),
            readiness: BTreeMap::new(),
            pending: Some(
                saved
                    .profiles
                    .iter()
                    .map(|p| (p.name.clone(), false))
                    .collect(),
            ),
        };
        assert_eq!(rows(&saved, Some(&empty))[0].pending_restart, Some(false));
    }

    #[test]
    fn pending_detection_includes_private_and_reservation_settings_without_exposing_them() {
        let active = config();
        let mut saved = active.clone();
        saved.profiles[0].obfuscation.obfs_key = "changed-private-value".into();
        saved.profiles[0]
            .pool
            .static_reservations
            .insert("alice".into(), "10.8.0.10".into());
        assert_eq!(
            View::from_config(&active.profiles[0]),
            View::from_config(&saved.profiles[0])
        );
        let actual = active
            .profiles
            .iter()
            .map(|p| (p.name.clone(), p.clone()))
            .collect();
        let pending = pending_settings(&actual, &saved);
        assert!(pending["old"]);
        let mut snapshot = live(&active);
        snapshot.pending = Some(pending);
        assert_eq!(rows(&saved, Some(&snapshot))[0].pending_restart, Some(true));
        snapshot.pending = None;
        assert_eq!(rows(&active, Some(&snapshot))[0].pending_restart, None);
    }

    #[test]
    fn hot_admission_limits_do_not_leave_a_false_restart_requirement() {
        let mut active = config();
        let mut saved = active.clone();
        let limits = &mut saved.profiles[0].performance.connection;
        limits.max_clients += 1;
        limits.handshake_timeout_secs += 1;
        limits.new_session_rate_max += 1;
        limits.new_session_rate_window_secs += 1;
        super::super::live_profile::Limits::from_profile(&saved.profiles[0])
            .write_to(&mut active.profiles[0]);
        let running = active
            .profiles
            .iter()
            .map(|p| (p.name.clone(), p.clone()))
            .collect();
        assert!(!pending_settings(&running, &saved)["old"]);
        saved.profiles[0].performance.connection.idle_timeout_secs += 1;
        assert!(pending_settings(&running, &saved)["old"]);
    }

    #[test]
    fn public_snapshot_and_rolling_worker_projection_never_forward_secrets() {
        let mut config = config();
        config.profiles[0].obfuscation.obfs_key = "must-not-leak".into();
        let view = View::from_config(&config.profiles[0]);
        let mut raw = view.wire();
        raw["secret"] = json!("must-not-leak");
        raw["settings"]["wire"]["private_key"] = json!("must-not-leak");
        raw["settings"]["private_section"] = json!({"key":"must-not-leak"});
        let clean = View::from_wire(&raw).unwrap();
        assert!(!clean.wire().to_string().contains("must-not-leak"));
        assert_eq!(view, clean);
        raw["settings"]["endpoint"]["port"] = json!({"secret":"must-not-leak"});
        assert!(View::from_wire(&raw).is_none());
        assert!(
            Snapshot::from_wire(&json!({"scope":"legacy","worker_pid":1,"profiles":[]})).is_none()
        );
    }
}
