use super::{config, err_json, paths};
use crate::config::server::ServerConfig;
use crate::server::{live_profile, ServerState};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    proposal: String,
    expected_revision: String,
    proposed_revision: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Published {
    pub snapshot: Option<String>,
    pub live: Option<live_profile::Applied>,
    pub warning: Option<String>,
    #[serde(default)]
    worker_settings_current: bool,
}

impl Published {
    pub fn requires_restart(&self) -> bool {
        self.live
            .as_ref()
            .map_or(!self.worker_settings_current, |live| live.requires_restart)
    }

    pub fn message(&self) -> Option<&'static str> {
        if self.warning.is_some() {
            return Some("Configuration published, but durable storage could not be confirmed.");
        }
        if self.worker_settings_current {
            return Some("Configuration saved. The running VPN settings are current.");
        }
        self.live.as_ref().map(|live| {
            if !live.requires_restart {
                "Configuration saved and applied without restarting. Existing sessions were kept."
            } else if live.reservations + live.dns + live.admission > 0 {
                "Compatible settings applied without restarting. Other changes still require a restart."
            } else {
                "Configuration saved. A restart is required to apply these changes."
            }
        })
    }
}

fn proposal_path(config_path: &Path, id: &str) -> anyhow::Result<PathBuf> {
    ensure!(
        id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Invalid configuration proposal"
    );
    // Transient writer files use the backup-excluded *.lock namespace. The
    // worker constructs this path itself, then uses the trusted INI reader.
    Ok(config_path
        .parent()
        .context("missing configuration directory")?
        .join(format!(".qeli-live-{id}.lock")))
}

struct Proposal(PathBuf);

impl Drop for Proposal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) fn persist(
    path: &Path,
    before: &str,
    after: &str,
    live: Option<live_profile::Applied>,
) -> anyhow::Result<Published> {
    let current = config::read_trusted_config_text(path, "panel config publication")
        .map_err(anyhow::Error::msg)?;
    ensure!(current == before, "The server configuration changed on disk while this save was being prepared. Nothing was written; reload and review the newer version.");
    let snapshot = config::snapshot_before_changed_write(path, before, after)
        .map_err(anyhow::Error::msg)
        .context("refusing to save without a rollback snapshot")?;
    let warning = if before == after {
        None
    } else {
        match config::write_server_config(path, after) {
            Ok(()) => None,
            Err(error) if crate::util::atomic_write_was_published(&error) => {
                log::warn!("Server configuration published with uncertain durability: {error:#}");
                Some("Configuration published, but durable storage could not be confirmed.".into())
            }
            Err(error) => return Err(error.context("write error")),
        }
    };
    Ok(Published {
        snapshot,
        live,
        warning,
        worker_settings_current: false,
    })
}

fn validate_lifecycle_hooks(
    before: Option<&ServerConfig>,
    after: &ServerConfig,
) -> anyhow::Result<()> {
    for profile in &after.profiles {
        let old =
            before.and_then(|config| config.profiles.iter().find(|old| old.name == profile.name));
        ensure!(
            profile.routing.post_up == old.map_or("", |old| old.routing.post_up.as_str())
                && profile.routing.post_down
                    == old.map_or("", |old| old.routing.post_down.as_str()),
            "Profile lifecycle hooks can only be changed by editing the config file directly"
        );
    }
    Ok(())
}

/// Keep the supervisor's process-local writer guard. For a live update the
/// worker takes the file sidecar and checks the revision again after handoff.
pub(super) async fn publish(
    state: &Arc<ServerState>,
    path: &Path,
    locked: crate::util::FileLock,
    before: &str,
    after: &str,
    candidate: &ServerConfig,
) -> Result<Published, Value> {
    let old = crate::config::parse_server_config(before).ok();
    validate_lifecycle_hooks(old.as_ref(), candidate)
        .map_err(|error| err_json(error.to_string()))?;
    let Some(old) = old.filter(|old| live_profile::has_changes(old, candidate)) else {
        let mut published =
            persist(path, before, after, None).map_err(|error| err_json(format!("{error:#}")))?;
        published.worker_settings_current = if state.worker_tx.is_some() {
            drop(locked);
            // Compare against the running worker, since earlier saves may have
            // staged cold changes and the supervisor may predate a worker restart.
            let reply = tokio::time::timeout(
                Duration::from_secs(2),
                crate::server::control::supervised_command(
                    state,
                    json!({"cmd": "profile-restart-required", "config_revision": config::config_revision(after)}),
                ),
            )
            .await;
            matches!(reply, Ok(Ok(reply)) if reply["message"] == "false")
        } else {
            !live_profile::restart_required(state, candidate).await
        };
        return Ok(published);
    };
    if state.worker_tx.is_none() {
        return live_profile::apply(state, path, &old, candidate, |live| {
            persist(path, before, after, Some(live))
        })
        .await
        .map_err(|error| err_json(format!("{error:#}")));
    }
    if after.len() as u64 > crate::server::MAX_SERVER_INI_BYTES {
        return Err(err_json("Server configuration exceeds the maximum size"));
    }
    let id = format!("{:032x}", rand::random::<u128>());
    let proposal = proposal_path(path, &id).map_err(|error| err_json(error.to_string()))?;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&proposal)
        .map_err(|error| err_json(format!("Could not stage configuration: {error}")))?;
    let _proposal = Proposal(proposal);
    file.write_all(after.as_bytes())
        .map_err(|error| err_json(format!("Could not stage configuration: {error}")))?;
    drop(file);
    drop(locked);
    let reply = crate::server::control::supervised_command(
        state,
        json!({
            "cmd": "publish-profile-config",
            "profile_config": Request {
                proposal: id,
                expected_revision: config::config_revision(before),
                proposed_revision: config::config_revision(after),
            }
        }),
    )
    .await
    .and_then(|reply| {
        Ok(serde_json::from_str::<Value>(
            reply["message"].as_str().context("missing worker result")?,
        )?)
    });
    match reply {
        Ok(reply) if reply["ok"] == true => serde_json::from_value(reply["published"].clone())
            .map_err(|error| err_json(format!("Invalid worker result: {error}"))),
        Ok(reply) => Err(reply),
        Err(error) => {
            log::warn!("VPN worker did not confirm the configuration save: {error:#}");
            Err(json!({
                "ok": false,
                "confirmation_unknown": true,
                "error": "Configuration save was not confirmed. Reload the current configuration before retrying."
            }))
        }
    }
}

pub(crate) async fn worker_restart_required(
    state: &ServerState,
    revision: &str,
) -> anyhow::Result<bool> {
    let path = state
        .config_path
        .lock()
        .await
        .clone()
        .context("missing server configuration path")?;
    let raw = config::read_trusted_config_text(Path::new(&path), "worker restart requirement")
        .map_err(anyhow::Error::msg)?;
    ensure!(
        config::config_revision(&raw) == revision,
        "Configuration changed before worker confirmation"
    );
    let candidate = crate::config::parse_server_config(&raw)?;
    Ok(live_profile::restart_required(state, &candidate).await)
}

pub(crate) async fn worker_publish(state: &Arc<ServerState>, request: Request) -> Value {
    let result = tokio::time::timeout(Duration::from_secs(12), async {
        let _writer = state.config_write_lock.lock().await;
        let path = state
            .config_path
            .lock()
            .await
            .clone()
            .context("missing server configuration path")?;
        let path = paths::validate_in_whitelist(&path, paths::ALLOWED_CONFIG_DIRS)
            .map_err(anyhow::Error::msg)?;
        let _lock = config::lock_server_config(&path)
            .await
            .map_err(anyhow::Error::msg)?;
        let before = config::read_trusted_config_text(&path, "worker configuration publication")
            .map_err(anyhow::Error::msg)?;
        if let Some(conflict) = config::revision_conflict(
            &json!({"expected_revision":request.expected_revision}),
            &before,
        ) {
            return Ok(conflict);
        }
        let raw = config::read_trusted_config_text(
            &proposal_path(&path, &request.proposal)?,
            "worker configuration proposal",
        )
        .map_err(anyhow::Error::msg)?;
        ensure!(
            config::config_revision(&raw) == request.proposed_revision,
            "The staged configuration changed"
        );
        let before_config = crate::config::parse_server_config(&before)?;
        let (after, findings) = crate::config::parse_server_config_reporting(&raw)?;
        ensure!(findings.is_empty(), "Invalid configuration proposal");
        crate::server::validate_profiles(&after)?;
        config::validate_web_auth_for_save(&after.web).map_err(anyhow::Error::msg)?;
        validate_lifecycle_hooks(Some(&before_config), &after)?;
        super::effective_users(&after).map_err(anyhow::Error::msg)?;
        let published = live_profile::apply(state, &path, &before_config, &after, |live| {
            persist(&path, &before, &raw, Some(live))
        })
        .await?;
        Ok::<_, anyhow::Error>(json!({"ok":true, "published":published}))
    })
    .await;
    match result {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => err_json(format!("{error:#}")),
        Err(_) => err_json("The VPN worker is busy. Retry saving the configuration."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::server::ProfileConfig;

    #[test]
    fn older_worker_publication_preserves_its_restart_status() {
        let publication: Published = serde_json::from_value(json!({
            "snapshot": null,
            "live": {"reservations": 0, "dns": 1, "admission": 0, "requires_restart": false},
            "warning": null,
        }))
        .unwrap();
        assert!(!publication.requires_restart());
    }

    #[test]
    fn snapshot_hook_policy_is_independent_of_hot_fields() {
        let before = ServerConfig {
            profiles: vec![ProfileConfig {
                enabled: true,
                name: "office".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut candidate = before.clone();
        candidate.profiles[0].routing.post_up = "fixture-hook".into();
        assert!(!live_profile::has_changes(&before, &candidate));
        assert!(validate_lifecycle_hooks(Some(&before), &candidate).is_err());
        candidate.profiles[0].dns.cache_size += 1;
        assert!(live_profile::has_changes(&before, &candidate));
        assert!(validate_lifecycle_hooks(Some(&before), &candidate).is_err());
        assert!(validate_lifecycle_hooks(Some(&candidate), &candidate).is_ok());
    }
}
