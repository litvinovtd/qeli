//! Only committed, bounded and redacted differences enter the action journal.
//! The context belongs to a request and is explicitly inherited by blocking
//! transactions. Worker replies carry it separately from their public payload.
use crate::config::{format::IniDoc, server::ServerConfig, users::UsersDb};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
};

const MAX_CHANGES: usize = 32;
const MAX_DETAILS_BYTES: usize = 12 * 1024;
const WIRE_FIELD: &str = "_journal_changes";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Details {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub changes: Vec<Change>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unavailable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Change {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub redacted: bool,
}

impl Details {
    pub(super) fn redact_legacy_webhook_url(&mut self) {
        for change in &mut self.changes {
            if change.field == "[webhook] url" {
                for value in change.before.iter_mut().chain(change.after.iter_mut()) {
                    *value = "Hidden".into();
                }
                change.redacted = true;
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && !self.truncated && !self.unavailable && self.target.is_none()
    }

    fn push(&mut self, change: Change) {
        if self.changes.len() >= MAX_CHANGES {
            self.truncated = true;
            return;
        }
        self.changes.push(change);
        if serde_json::to_vec(self).map_or(true, |bytes| bytes.len() > MAX_DETAILS_BYTES) {
            self.changes.pop();
            self.truncated = true;
        }
    }

    pub fn attach(self, value: &mut Value) {
        if !self.is_empty() {
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    WIRE_FIELD.into(),
                    serde_json::to_value(self).unwrap_or(Value::Null),
                );
            }
        }
    }
}

tokio::task_local! { static CURRENT: Arc<Mutex<Details>>; }

pub(crate) fn active() -> bool {
    CURRENT.try_with(|_| ()).is_ok()
}

pub(crate) async fn capture<F: Future>(future: F) -> (F::Output, Details) {
    let details = Arc::new(Mutex::new(Details::default()));
    let output = CURRENT.scope(details.clone(), future).await;
    let details = details
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    (output, details)
}

/// Capture the context before the future is moved to another task/thread.
pub(crate) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let context = CURRENT.try_with(Clone::clone).ok();
    async move {
        match context {
            Some(context) => CURRENT.scope(context, future).await,
            None => future.await,
        }
    }
}

fn merge(details: Details) {
    let _ = CURRENT.try_with(|context| {
        let mut current = context.lock().unwrap_or_else(|error| error.into_inner());
        if current.target.is_none() {
            current.target = details.target.map(|s| super::sanitize(&s));
        }
        current.truncated |= details.truncated;
        current.unavailable |= details.unavailable;
        for change in details.changes {
            current.push(change);
        }
    });
}

pub(crate) fn target(name: &str) {
    merge(Details {
        target: Some(super::sanitize(name)),
        ..Details::default()
    });
}

pub(crate) fn request(command: &mut Value) {
    if active() {
        if command["cmd"]
            .as_str()
            .is_some_and(crate::server::control::is_durable_mutation)
        {
            super::retain_audited_response();
        }
        if let Some(object) = command.as_object_mut() {
            object.insert("journal_changes".into(), Value::Bool(true));
        }
    }
}

/// Consume internal metadata before a control reply can become an HTTP reply.
pub(crate) fn receive(reply: &mut Value) {
    if let Some(raw) = reply
        .as_object_mut()
        .and_then(|object| object.remove(WIRE_FIELD))
    {
        if let Ok(details) = serde_json::from_value::<Details>(raw) {
            merge(details);
        }
    }
}

// Values are opt-in. New/unknown keys and arbitrary metadata are hidden until
// explicitly reviewed, even if a future writer forgets to mark them as secrets.
const PUBLIC_KEYS: &[&str] = &[
    "acl.previous_name",
    "allow_unpinned_tofu",
    "allowed_ips",
    "access_schedule",
    "allowed_networks",
    "allowed_origins",
    "bandwidth.burst_mbps",
    "bandwidth.limit_mbps",
    "bandwidth_limit_mbps",
    "base_path",
    "bind",
    "bind.address",
    "bind.port",
    "bind.transport",
    "bind_static",
    "bind_static_to_session",
    "brute_force.enabled",
    "brute_force.lockout_secs",
    "brute_force.max_attempts",
    "brute_force.window_secs",
    "chat_id",
    "client_subnet",
    "created_at",
    "csrf",
    "data_limit_gb",
    "dhcp.domain_name",
    "dhcp.enabled",
    "dhcp.lease_time_secs",
    "dhcp.listen",
    "dhcp.pool_end",
    "dhcp.pool_start",
    "dns.blocklist",
    "dns.cache_size",
    "dns.enabled",
    "dns.listen",
    "dns.listen_ipv6",
    "dns.port",
    "dns.push_servers",
    "dns.timeout_secs",
    "dns.upstream",
    "dns.upstream_protocol",
    "enabled",
    "expire_at",
    "file",
    "firewall",
    "format",
    "group",
    "insecure_no_auth",
    "inter_profile_allow",
    "isolate_profiles",
    "keepalive",
    "level",
    "listen",
    "max_sessions",
    "obf.anti_fingerprinting.add_jitter_to_handshake",
    "obf.anti_fingerprinting.enabled",
    "obf.awg.enabled",
    "obf.awg.jc",
    "obf.awg.jmax",
    "obf.awg.jmin",
    "obf.fragmentation.enabled",
    "obf.fragmentation.max_chunk_size",
    "obf.fragmentation.max_fragments_per_packet",
    "obf.fragmentation.min_chunk_size",
    "obf.heartbeat.data_size_bytes",
    "obf.heartbeat.enabled",
    "obf.heartbeat.interval_ms",
    "obf.heartbeat.jitter_ms",
    "obf.mode",
    "obf.multipath.adaptive",
    "obf.multipath.enabled",
    "obf.multipath.max_streams",
    "obf.obfs_fronting",
    "obf.padding.enabled",
    "obf.padding.max_bytes",
    "obf.padding.min_bytes",
    "obf.padding.probability",
    "obf.padding.randomize",
    "obf.quic.enabled",
    "obf.recordizer.batch.delay_max_ms",
    "obf.recordizer.batch.delay_min_ms",
    "obf.recordizer.batch.max_packets",
    "obf.recordizer.batch.max_queue_bytes",
    "obf.recordizer.batch.mode",
    "obf.recordizer.fragment.enabled",
    "obf.recordizer.fragment.max_fragments_per_packet",
    "obf.recordizer.fragment.max_inflight_packets",
    "obf.recordizer.fragment.max_reassembly_bytes",
    "obf.recordizer.fragment.reassembly_timeout_ms",
    "obf.recordizer.policy",
    "obf.recordizer.record.full_probability",
    "obf.recordizer.record.max_payload_bytes",
    "obf.recordizer.record.small_max_ratio",
    "obf.recordizer.record.small_min_ratio",
    "obf.tls.reality_proxy.enabled",
    "obf.tls.reality_proxy.handrolled",
    "obf.tls.reality_proxy.peek_timeout_ms",
    "obf.tls.reality_proxy.real_tls",
    "obf.tls.reality_proxy.target",
    "obf.tls.reality_proxy.target_port",
    "obf.tls.server_name",
    "obf.traffic_normalization.enabled",
    "obf.traffic_normalization.round_sizes",
    "obf.traffic_shaping.budget_bytes_per_sec",
    "obf.traffic_shaping.enabled",
    "obf.traffic_shaping.idle_gap_max_ms",
    "obf.traffic_shaping.idle_gap_mean_ms",
    "obf.traffic_shaping.idle_gap_min_ms",
    "obf.traffic_shaping.max_size",
    "obf.traffic_shaping.min_size",
    "obf.traffic_shaping.stealth",
    "obf.traffic_shaping.stealth_rate_mbps",
    "obf.ws.host",
    "on_access_revoked",
    "on_auth_lockout",
    "on_client_connect",
    "on_client_disconnect",
    "on_login_lockout",
    "on_quota_breach",
    "on_restore",
    "on_server_start",
    "on_worker_recovered",
    "on_worker_unavailable",
    "peer_direct_disabled",
    "perf.connection.handshake_timeout_secs",
    "perf.connection.idle_timeout_secs",
    "perf.connection.max_clients",
    "perf.connection.new_session_rate_max",
    "perf.connection.new_session_rate_window_secs",
    "perf.tcp.keepalive_secs",
    "perf.tcp.nodelay",
    "perf.tcp.recv_buffer_size",
    "perf.tcp.send_buffer_size",
    "perf.tun.read_buffer_size",
    "perf.udp.recv_buffer_size",
    "perf.udp.send_buffer_size",
    "persist_session_key",
    "pool.cidr",
    "pool.exclude",
    "pool.ipv6.cidr",
    "pool.ipv6.exclude",
    "port",
    "profiles",
    "proto",
    "public_host",
    "reconnect",
    "reconnect_retries",
    "require_client_key_proof",
    "roaming",
    "roaming.enabled",
    "roaming.grace_secs",
    "roaming.max_orphan_bytes",
    "roaming.max_orphaned",
    "route",
    "routing.client_to_client",
    "routing.forward_private",
    "routing.ipv6.interface",
    "routing.ipv6.mode",
    "routing.ipv6.ndp_proxy",
    "routing.ipv6.ndp_proxy_announce_interval_secs",
    "routing.ipv6.ndp_proxy_interface",
    "routing.ipv6.ndp_proxy_override",
    "routing.ipv6.ndp_proxy_router",
    "routing.ipv6.ndp_proxy_source",
    "routing.nat.enabled",
    "routing.nat.interface",
    "routing.peer_direct",
    "routing.peer_direct_cipher",
    "routing.peer_direct_lan",
    "server",
    "server_name",
    "session_ttl_secs",
    "static_ip",
    "static_ipv6",
    "time_format",
    "timeout",
    "tls",
    "tls_cert",
    "trusted_proxies",
    "tun.address",
    "tun.device_type",
    "tun.ip_mode",
    "tun.ipv6_address",
    "tun.mtu",
    "tun.name",
    "tun.queues",
    "tun.tx_queue_len",
    "update_check",
    "user",
    "username",
    "users_file",
];

fn public_key(key: &str) -> bool {
    key.starts_with("pool.reservation.")
        || key.starts_with("pool.ipv6.reservation.")
        || PUBLIC_KEYS.contains(&key)
}

fn public_value(value: &str) -> bool {
    !value.contains("-----BEGIN")
        && !value.contains("qeli://")
        && !value.split_whitespace().any(|part| {
            part.contains("://") && (part.contains('@') || part.contains('?') || part.contains('#'))
        })
}

fn clipped(value: &str, max: usize, truncated: &mut bool) -> String {
    let clean: String = value
        .chars()
        .filter(|ch| !ch.is_control() || *ch == '\n')
        .collect();
    let mut chars = clean.chars();
    let mut result: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        *truncated = true;
        result.push('…');
    }
    result
}

type Fields = BTreeMap<(String, String), Vec<String>>;
fn fields(raw: &str) -> Option<Fields> {
    let mut result = Fields::new();
    for section in IniDoc::parse(raw).ok()?.sections {
        let header = section.header();
        result
            .entry((header.clone(), String::new()))
            .or_default()
            .push("present".into());
        for (key, value) in section.entries {
            result.entry((header.clone(), key)).or_default().push(value);
        }
    }
    Some(result)
}

pub(crate) fn diff(before: &str, after: &str) -> Details {
    let (Some(before), Some(after)) = (fields(before), fields(after)) else {
        return Details {
            unavailable: true,
            ..Details::default()
        };
    };
    let mut details = Details::default();
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    for (section, key) in keys {
        let id = (section.clone(), key.clone());
        let old = before.get(&id);
        let new = after.get(&id);
        if old == new {
            continue;
        }
        if key.is_empty() && details.target.is_none() {
            if let Some(name) = section
                .strip_prefix("[user:")
                .or_else(|| section.strip_prefix("[group:"))
            {
                details.target = name.strip_suffix(']').map(super::sanitize);
            }
        }
        let redacted = !key.is_empty()
            && (!public_key(key)
                || old
                    .into_iter()
                    .chain(new)
                    .flatten()
                    .any(|v| !public_value(v)));
        let mut display = |values: Option<&Vec<String>>| {
            values.map(|values| {
                if redacted {
                    "Hidden".into()
                } else {
                    clipped(&values.join("\n"), 256, &mut details.truncated)
                }
            })
        };
        let old = display(old);
        let new = display(new);
        let key = if key.starts_with("metadata.") {
            "metadata.*"
        } else {
            key.as_str()
        };
        let field = clipped(
            format!("{section} {key}").trim(),
            192,
            &mut details.truncated,
        );
        details.push(Change {
            field,
            before: old,
            after: new,
            redacted,
        });
    }
    details
}

/// Compare settings rather than spelling/default lines introduced by the form
/// serializer. Raw comments and an explicit default are not parameter changes.
pub(crate) fn record_server(before: &str, after: &str) {
    if !active() {
        return;
    }
    let before_config = crate::config::parse_server_config(before);
    let after_config = crate::config::parse_server_config(after);
    match (before_config, after_config) {
        (Ok(before), Ok(after)) => record_ini(&before.to_ini_string(), &after.to_ini_string()),
        _ => record_ini(before, after),
    }
}

pub(crate) fn record_ini(before: &str, after: &str) {
    if active() {
        merge(diff(before, after));
    }
}

/// Compare the effective database under the same file lock as the mutation,
/// including inline users which become external overrides. Journal failures
/// never change validation/publication behavior of the original transaction.
pub(crate) fn update_users<R>(
    path: impl AsRef<Path>,
    config: &ServerConfig,
    change: impl FnOnce(&mut UsersDb) -> anyhow::Result<R>,
) -> anyhow::Result<(UsersDb, R)> {
    if !active() {
        return UsersDb::update_locked_checked(path, change);
    }
    let mut details = Details::default();
    let result = UsersDb::update_locked_checked(path, |db| {
        let before = crate::server::effective_users_from_external(config, db.clone())
            .unwrap_or_else(|_| db.clone())
            .to_ini_string();
        let output = change(db)?;
        let after = crate::server::effective_users_from_external(config, db.clone())
            .unwrap_or_else(|_| db.clone())
            .to_ini_string();
        details = diff(&before, &after);
        Ok(output)
    });
    if result.is_ok()
        || result
            .as_ref()
            .is_err_and(crate::util::atomic_write_was_published)
    {
        merge(details);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_preserves_repeated_values_and_reports_added_removed_sections() {
        let old = "[profile:udp]\nbind.port = 443\ndns.upstream = 1.1.1.1\ndns.upstream = 9.9.9.9\n[user:old]\nenabled = true\n";
        let next = "[profile:udp]\nbind.port = 8443\ndns.upstream = 8.8.8.8\n[user:alice]\nenabled = true\n";
        let details = diff(old, next);
        let port = details
            .changes
            .iter()
            .find(|c| c.field.ends_with("bind.port"))
            .unwrap();
        assert_eq!(port.before.as_deref(), Some("443"));
        assert_eq!(port.after.as_deref(), Some("8443"));
        assert_eq!(
            details
                .changes
                .iter()
                .find(|c| c.field.ends_with("dns.upstream"))
                .unwrap()
                .before
                .as_deref(),
            Some("1.1.1.1\n9.9.9.9")
        );
        assert!(details
            .changes
            .iter()
            .any(|c| c.field == "[user:alice]" && c.before.is_none()));
        assert!(details
            .changes
            .iter()
            .any(|c| c.field == "[user:old]" && c.after.is_none()));
        assert!(diff(old, &old.replace("\n", "\r\n")).is_empty());
    }

    #[test]
    fn secrets_and_unknown_fields_are_hidden_before_serialization() {
        let raw = "[user:alice]\npassword_hash = hash-secret\npassword_enc = enc-secret\nmetadata.note = meta-secret\nusage_id = usage-secret\n[profile:udp]\nobf.obfs_key = obfs-secret\nobf.tls.reality_proxy.short_ids = id-secret\ncustom_secret = future-secret\nobf.future_opaque = opaque-secret\ndns.upstream = https://host/dns?token=url-secret\n";
        let details = diff("", raw);
        let json = serde_json::to_string(&details).unwrap();
        for secret in [
            "hash-secret",
            "enc-secret",
            "meta-secret",
            "usage-secret",
            "obfs-secret",
            "id-secret",
            "future-secret",
            "opaque-secret",
            "url-secret",
        ] {
            assert!(!json.contains(secret), "{secret}");
        }
        assert!(details
            .changes
            .iter()
            .filter(|c| c.field != "[user:alice]" && c.field != "[profile:udp]")
            .all(|c| c.redacted));
    }

    #[test]
    fn webhook_url_changes_only_record_that_the_value_changed() {
        let details = diff(
            "[webhook]\nurl = https://hooks.example/previous\n",
            "[webhook]\nurl = https://hooks.example/current\n",
        );
        assert_eq!(details.changes.len(), 1);
        let change = &details.changes[0];
        assert_eq!(change.field, "[webhook] url");
        assert_eq!(change.before.as_deref(), Some("Hidden"));
        assert_eq!(change.after.as_deref(), Some("Hidden"));
        assert!(change.redacted);
    }

    #[test]
    fn bounds_are_explicit_and_never_cut_secret_values_into_plaintext() {
        let raw = format!(
            "[user:alice]\n{}",
            (0..100)
                .map(|i| format!("metadata.{i} = {}\n", "я".repeat(800)))
                .collect::<String>()
        );
        let details = diff("", &raw);
        assert!(details.truncated);
        assert!(details.changes.len() <= MAX_CHANGES);
        assert!(serde_json::to_vec(&details).unwrap().len() <= MAX_DETAILS_BYTES);
        assert!(diff("malformed", "").unavailable);
    }

    #[tokio::test]
    async fn server_diff_ignores_default_serialization_and_reports_only_the_setting_changed() {
        let before = "[profile:udp]\nbind.port = 443\n";
        let mut candidate = crate::config::parse_server_config(before).unwrap();
        let canonical = candidate.to_ini_string();
        let (_, unchanged) = capture(async {
            record_server(before, &canonical);
        })
        .await;
        assert!(unchanged.is_empty());
        candidate.profiles[0].bind.port = 8443;
        let (_, changed) = capture(async {
            record_server(before, &candidate.to_ini_string());
        })
        .await;
        assert_eq!(changed.changes.len(), 1);
        assert_eq!(changed.changes[0].field, "[profile:udp] bind.port");
        assert_eq!(changed.changes[0].before.as_deref(), Some("443"));
        assert_eq!(changed.changes[0].after.as_deref(), Some("8443"));
    }

    #[tokio::test]
    async fn concurrent_requests_and_blocking_transactions_keep_separate_contexts() {
        static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
        let run = |port| {
            capture(async move {
                crate::server::control::run_user_transaction(&PERMITS, async move {
                    tokio::task::yield_now().await;
                    record_ini("[web]\nport = 80\n", &format!("[web]\nport = {port}\n"));
                })
                .await
                .unwrap();
            })
        };
        let ((_, left), (_, right)) = tokio::join!(run(81), run(82));
        assert_eq!(left.changes[0].after.as_deref(), Some("81"));
        assert_eq!(right.changes[0].after.as_deref(), Some("82"));
        assert!(!active());
    }

    #[tokio::test]
    async fn worker_metadata_is_consumed_even_on_failure_and_never_returned_to_http() {
        let (_, details) = capture(async {
            let mut command = serde_json::json!({"cmd":"set-bandwidth"});
            request(&mut command);
            assert_eq!(command["journal_changes"], true);
            let mut reply = serde_json::json!({"ok":false,"error":"saved, durability uncertain"});
            diff(
                "[user:alice]\nbandwidth.limit_mbps = 10\n",
                "[user:alice]\nbandwidth.limit_mbps = 20\n",
            )
            .attach(&mut reply);
            receive(&mut reply);
            assert!(reply.get(WIRE_FIELD).is_none());
        })
        .await;
        assert_eq!(details.changes[0].after.as_deref(), Some("20"));
        let mut legacy = serde_json::json!({"ok":true});
        receive(&mut legacy);
        assert_eq!(legacy, serde_json::json!({"ok":true}));
    }

    #[tokio::test]
    async fn users_diff_uses_fresh_effective_state_and_refusals_do_not_claim_changes() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let file = directory.path().join("users.conf");
        std::fs::write(
            &file,
            "[user:alice]\nenabled = true\nbandwidth.limit_mbps = 15\n",
        )
        .unwrap();
        let config =
            crate::config::parse_server_config("[profile:udp]\n[user:inline]\nenabled = true\n")
                .unwrap();
        let (_, details) = capture(async {
            update_users(&file, &config, |db| {
                db.users[0].bandwidth.limit_mbps = 25;
                Ok(())
            })
            .unwrap();
        })
        .await;
        assert_eq!(details.changes.len(), 1);
        assert_eq!(details.changes[0].before.as_deref(), Some("15"));
        let (_, refused) = capture(async {
            assert!(update_users(&file, &config, |db| -> anyhow::Result<()> {
                db.users[0].enabled = false;
                anyhow::bail!("refused")
            })
            .is_err());
        })
        .await;
        assert!(refused.is_empty());
        assert!(UsersDb::load(&file).unwrap().users[0].enabled);
        let (_, inline) = capture(async {
            update_users(&file, &config, |db| {
                let mut user = config.auth.users[0].clone();
                user.enabled = false;
                db.users.push(user);
                Ok(())
            })
            .unwrap();
        })
        .await;
        assert_eq!(inline.changes.len(), 1);
        assert!(inline.changes[0].field.contains("[user:inline] enabled"));
    }
}
