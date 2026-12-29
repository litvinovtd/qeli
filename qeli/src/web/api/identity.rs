//! Server identity keys over the API — the panel equivalent of the
//! `qeli show-identity` / `qeli rotate-identity` CLI commands. Each profile has
//! its own static X25519 identity; clients pin the matching public key
//! (`auth.server_public_key`). Surfacing this in the UI removes the "SSH in and
//! run show-identity" step the dashboard used to instruct.

use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, State};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

fn hex_public(kp: &crate::crypto::StaticKeypair) -> String {
    kp.public
        .as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}
fn format_bind_endpoint(transport: impl std::fmt::Display, address: &str, port: u16) -> String {
    let address = address.trim();
    let host = if address.starts_with('[') && address.ends_with(']') {
        address.to_owned()
    } else if address.contains(':') {
        format!("[{address}]")
    } else {
        address.to_owned()
    };
    format!("{transport}://{host}:{port}")
}

pub(super) const IDENTITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Key reads can create the first identity. Keep both paths in the same
/// config-tree transaction as restore/config edits. user_transaction retains
/// ownership after cancellation and runs file IO on the bounded blocking pool.
async fn identity_transaction(state: Arc<ServerState>, rotate: Option<String>) -> Json<Value> {
    let result = super::user_transaction(async move {
        let _guard = state.config_write_lock.lock().await;
        let cfg = super::current_server_config(&state).await.map_err(anyhow::Error::msg)?;
        let deadline = std::time::Instant::now() + IDENTITY_TIMEOUT;
        if let Some(name) = rotate {
            let profile = cfg.profiles.iter().find(|p| p.name == name)
                .ok_or_else(|| anyhow::anyhow!("profile '{}' not found", name))?;
            let key = crate::server::generate_profile_key_timeout(profile, deadline.saturating_duration_since(std::time::Instant::now()))?;
            log::info!("CONTROL action='rotate-identity' profile='{}'", name);
            return Ok::<_, anyhow::Error>(json!({"ok":true, "public_key":hex_public(&key),
                "message":format!("rotated identity for '{}' — restart to apply, then update auth.server_public_key on its clients", name)}));
        }
        let mut profiles = Vec::new();
        for profile in &cfg.profiles {
            anyhow::ensure!(std::time::Instant::now() < deadline, "Identity key operation is busy; retry later");
            let entry = match crate::server::load_or_generate_profile_key_timeout(profile, deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok(key) => json!({"name":profile.name,
                    "bind":format_bind_endpoint(&profile.bind.transport, &profile.bind.address, profile.bind.port),
                    "public_key":hex_public(&key)}),
                Err(error) => json!({"name":profile.name,"error":error.to_string()}),
            };
            profiles.push(entry);
        }
        Ok(json!({"ok":true,"profiles":profiles}))
    }).await;
    Json(match result {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => super::err_json(error.to_string()),
        Err(error) => super::err_json(error),
    })
}

pub async fn list_identity(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let Json(mut reply) = identity_transaction(state, None).await;
    if reply["ok"] == true {
        // The disk transaction has completed before querying the worker.
        // A missing/older worker must never make saved keys look active.
        let runtime = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            super::status::control(json!({"cmd":"profile-settings"})),
        )
        .await
        .ok()
        .flatten()
        .filter(|r| r["ok"] == true)
        .and_then(|r| serde_json::from_str::<Value>(r["message"].as_str()?).ok());
        annotate_active_keys(&mut reply, runtime.as_ref());
    }
    Ok(Json(reply))
}

fn annotate_active_keys(reply: &mut Value, runtime: Option<&Value>) {
    let keys = runtime
        .filter(|raw| raw["scope"] == "profile_settings_v1")
        .and_then(|raw| raw["active_public_keys"].as_object());
    if let Some(profiles) = reply["profiles"].as_array_mut() {
        for profile in profiles {
            let Some(name) = profile["name"].as_str() else {
                continue;
            };
            let key = keys.and_then(|map| map.get(name));
            let active = key
                .and_then(Value::as_str)
                .filter(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()));
            let state = if active.is_some() {
                "active"
            } else if keys.is_some() && key.is_none() {
                "inactive"
            } else {
                "unknown"
            };
            profile["active_state"] = json!(state);
            profile["active_public_key"] = json!(active);
        }
    }
}

/// A running worker retains its loaded key until restart.
pub async fn rotate_identity(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(profile): Path<String>,
) -> Result<Json<Value>, AuthError> {
    Ok(identity_transaction(state, Some(profile)).await)
}

#[cfg(test)]
mod tests {
    use super::format_bind_endpoint;

    #[test]
    fn reports_only_confirmed_runtime_public_keys() {
        use serde_json::json;
        let saved = "a".repeat(64);
        let running = "b".repeat(64);
        let mut reply = json!({"profiles":[{"name":"p","public_key":saved},{"name":"off"}]});
        super::annotate_active_keys(&mut reply, None);
        assert_eq!(reply["profiles"][0]["active_state"], "unknown");
        super::annotate_active_keys(
            &mut reply,
            Some(&json!({"scope":"profile_settings_v1","active_public_keys":{"p":running}})),
        );
        assert_eq!(reply["profiles"][0]["active_state"], "active");
        assert_ne!(
            reply["profiles"][0]["active_public_key"],
            reply["profiles"][0]["public_key"]
        );
        assert_eq!(reply["profiles"][1]["active_state"], "inactive");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn identity_endpoints_reject_untrusted_config_before_creating_a_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-panel-identity-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("profile.key");
        let config_path = dir.join("server.conf");
        let raw = format!("[profile:p]\nidentity_key = {}\n", key.display());
        std::fs::write(&config_path, &raw).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let state = crate::server::test_api_state(config, &config_path);

        let listed = super::list_identity(
            axum::extract::State(state.clone()),
            crate::server::web::auth::AuthGuard,
        )
        .await
        .unwrap()
        .0;
        assert_eq!(listed["ok"], false);
        assert!(listed["error"].as_str().unwrap().contains("identity_key"));
        let rotated = super::rotate_identity(
            axum::extract::State(state.clone()),
            crate::server::web::auth::AuthGuard,
            axum::extract::Path("p".into()),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(rotated["ok"], false);
        assert!(!key.exists());

        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let listed = super::list_identity(
            axum::extract::State(state),
            crate::server::web::auth::AuthGuard,
        )
        .await
        .unwrap()
        .0;
        assert_eq!(listed["ok"], true, "{listed}");
        assert!(key.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn formats_ipv4_and_hostnames_without_brackets() {
        assert_eq!(
            format_bind_endpoint("tcp", "0.0.0.0", 443),
            "tcp://0.0.0.0:443"
        );
        assert_eq!(
            format_bind_endpoint("udp", "vpn.example.test", 8449),
            "udp://vpn.example.test:8449"
        );
    }

    #[test]
    fn brackets_ipv6_literals_once() {
        assert_eq!(
            format_bind_endpoint("tcp", "2001:db8:85a3::8a2e:370:7334", 443),
            "tcp://[2001:db8:85a3::8a2e:370:7334]:443"
        );
        assert_eq!(format_bind_endpoint("udp", "[::]", 8449), "udp://[::]:8449");
        assert_eq!(
            format_bind_endpoint("udp", "fe80::1%eth0", 8449),
            "udp://[fe80::1%eth0]:8449"
        );
    }
}

#[cfg(test)]
mod transaction_tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    fn fixture() -> (
        crate::api_tokens::tests::TestDirectory,
        Arc<ServerState>,
        std::path::PathBuf,
    ) {
        let dir = crate::api_tokens::tests::TestDirectory::new();
        let path = dir.path().join("server.conf");
        let key = dir.path().join("key");
        let raw = format!("[profile:p]\nidentity_key = {}\n", key.display());
        std::fs::write(&path, &raw).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let state = crate::server::test_api_state(config, &path);
        (dir, state, key)
    }

    #[tokio::test]
    async fn rotation_and_initial_key_creation_wait_for_the_tree_transaction() {
        for rotate in [false, true] {
            let (_dir, state, key) = fixture();
            let guard = state.config_write_lock.lock().await;
            let task = tokio::spawn(identity_transaction(
                state.clone(),
                rotate.then(|| "p".into()),
            ));
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!key.exists() && !task.is_finished());
            drop(guard);
            let reply = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .0;
            assert_eq!(reply["ok"], true, "{reply}");
            assert!(key.exists());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn contended_key_io_does_not_block_the_async_executor() {
        let (_dir, state, key) = fixture();
        let lock = crate::util::FileLock::acquire(&key).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            drop(lock);
        });
        let task = tokio::spawn(identity_transaction(state, Some("p".into())));
        tokio::task::yield_now().await;
        let start = Instant::now();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(start.elapsed() < Duration::from_millis(600));
        assert!(!task.is_finished());
        assert_eq!(task.await.unwrap().0["ok"], true);
        release.join().unwrap();
    }

    #[test]
    fn key_lock_timeout_preserves_the_existing_identity() {
        let (_dir, state, key) = fixture();
        std::fs::write(&key, [7; 32]).unwrap();
        let _lock = crate::util::FileLock::acquire(&key).unwrap();
        let error = crate::server::generate_profile_key_timeout(
            &state.config.profiles[0],
            Duration::from_millis(20),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(std::fs::read(&key).unwrap(), vec![7; 32]);
    }
}
