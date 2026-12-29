use super::{control, usage, ServerState};
use crate::config::server::{ProfileConfig, ServerConfig};
use crate::config::share::{supported_public_endpoint, ClientLink};
use crate::config::users::{UserEntry, UsersDb};
use crate::web::api::user_revision;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

pub fn check_access(user: &UserEntry, profile: &str) -> anyhow::Result<()> {
    anyhow::ensure!(user.enabled, "user '{}' is disabled", user.username);
    anyhow::ensure!(
        user.allowed_on_profile(profile),
        "user '{}' is not allowed on profile '{}'",
        user.username,
        profile
    );
    Ok(())
}

fn check_usage(user: &UserEntry, profile: &str, usage: &usage::UsageStore) -> anyhow::Result<()> {
    let used = if user.data_limit_gb > 0 {
        usage.used_down(&user.usage_account_key())
    } else {
        0
    };
    if let Some(reason) =
        super::usage_disconnect_reason(Some(user), profile, used, usage::now_unix())
    {
        anyhow::bail!("user '{}': {}", user.username, reason.detail());
    }
    Ok(())
}

// An unavailable key is a storage error, not permission to offer or execute
// a password reset. A missing copy or a copy from an old key still permits reset.
fn stored_password(
    encrypted: Option<&str>,
    load: impl FnOnce() -> anyhow::Result<[u8; 32]>,
) -> anyhow::Result<Option<String>> {
    let Some(encrypted) = encrypted else {
        return Ok(None);
    };
    let key = zeroize::Zeroizing::new(load()?);
    Ok(crate::crypto::secret::decrypt(&key, encrypted).ok())
}

fn read_password(user: &UserEntry) -> anyhow::Result<Option<String>> {
    stored_password(user.password_enc.as_deref(), || {
        crate::crypto::secret::load_or_create_key(crate::crypto::secret::PANEL_KEY_PATH)
    })
}

pub fn recover_password(user: &UserEntry) -> anyhow::Result<Option<String>> {
    Ok(read_password(user)?.and_then(|pw| verified_recovery(pw, &user.password_hash)))
}

fn verified_recovery(password: String, hash: &str) -> Option<String> {
    (!password.is_empty() && crate::crypto::verify_password(&password, hash)).then_some(password)
}

pub(crate) async fn recover_password_bounded(user: &UserEntry) -> anyhow::Result<Option<String>> {
    // Both callers run inside a blocking transaction. Never hold an Argon2
    // permit while waiting on another process's file lock.
    let Some(password) = read_password(user)? else {
        return Ok(None);
    };
    let permit = super::argon2_gate()
        .try_acquire()
        .map_err(|_| anyhow::anyhow!("password verification busy; retry later"))?;
    let hash = user.password_hash.clone();
    Ok(super::run_argon2(permit, move || verified_recovery(password, &hash)).await?)
}

pub fn build_uri(
    profile: &ProfileConfig,
    endpoint: &str,
    username: &str,
    password: &str,
    public_key: &[u8; 32],
    label: Option<String>,
) -> anyhow::Result<String> {
    let (host, port) =
        supported_public_endpoint(endpoint, profile.bind.port).map_err(anyhow::Error::msg)?;
    let server_key = public_key.iter().map(|b| format!("{b:02x}")).collect();
    ClientLink::for_profile(
        profile,
        host,
        port,
        username.to_owned(),
        password.to_owned(),
        server_key,
        label,
    )
    .to_importable_uri()
}

/// Persist a reset against the record used to prepare the link. File overrides
/// take precedence, and inline users retain all settings in the new override.
pub fn persist_password(
    config: &ServerConfig,
    user: &UserEntry,
    profile: &str,
    hash: String,
    encrypted: Option<String>,
    usage: &usage::UsageStore,
) -> anyhow::Result<Option<String>> {
    let expected = user_revision(user);
    let update = UsersDb::update_locked_checked(&config.auth.users_file, |db| {
        let fresh = control::external_or_inline_user(db, config, &user.username)
            .ok_or_else(|| anyhow::anyhow!("user '{}' was deleted", user.username))?;
        anyhow::ensure!(
            user_revision(fresh) == expected,
            "saved settings for '{}' changed; reload them before requesting the link again",
            user.username
        );
        check_usage(fresh, profile, usage)?;
        fresh.password_hash.clone_from(&hash);
        fresh.password_enc.clone_from(&encrypted);
        super::effective_users_from_external(config, db.clone())?;
        Ok(())
    });
    match update {
        Ok(_) => Ok(None),
        Err(error) if crate::util::atomic_write_was_published(&error) => {
            // The file was replaced. Keep the link available if readback confirms
            // the credentials, even when syncing the directory failed.
            let users = super::load_users_db_for_runtime(config).map_err(|readback| {
                anyhow::anyhow!("password update was published but readback failed: {readback}")
            })?;
            anyhow::ensure!(
                users.find_user(&user.username).is_some_and(|entry| {
                    entry.password_hash == hash
                        && entry.password_enc == encrypted
                        && entry.allowed_on_profile(profile)
                }),
                "password update was published but its credentials could not be confirmed"
            );
            Ok(Some(format!(
                "Password was saved, but durability could not be confirmed: {error}"
            )))
        }
        Err(error) => Err(error),
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ShareRequest {
    pub host: String,
    pub label: Option<String>,
    pub allow_reset: bool,
    pub users_file: String,
    pub user_revision: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ShareReply {
    pub uri: Option<String>,
    pub new_password: Option<String>,
    pub warning: Option<String>,
}

pub(crate) async fn issue(
    state: &ServerState,
    username: &str,
    profile_name: &str,
    request: ShareRequest,
) -> anyhow::Result<ShareReply> {
    let auth = state.live_auth_config.read().await;
    anyhow::ensure!(
        auth.users_file == request.users_file,
        "auth.users_file has changed. Restart the VPN worker to apply the new users file."
    );
    let profiles = state.profiles.read().await;
    let profile = profiles
        .get(profile_name)
        .filter(|profile| profile.ready.load(Ordering::Acquire))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "profile '{}' is not running. Apply saved profile changes and wait for the worker.",
                profile_name
            )
        })?;
    let user = state
        .users_db
        .read()
        .await
        .users
        .iter()
        .find(|user| user.username == username)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("user '{username}' is not loaded by the VPN worker yet"))?;
    check_access(&user, profile_name)?;
    anyhow::ensure!(
        user_revision(&user) == request.user_revision,
        "saved settings for '{username}' are pending. Apply the user changes and try again."
    );
    check_usage(&user, profile_name, &state.usage)?;

    let recovered = recover_password_bounded(&user).await?;
    let reset = recovered.is_none();
    if reset && !request.allow_reset {
        return Ok(ShareReply {
            uri: None,
            new_password: None,
            warning: None,
        });
    }
    let password = recovered.unwrap_or_else(|| crate::web::api::gen_password(20));
    let uri = build_uri(
        &profile.config,
        &request.host,
        username,
        &password,
        profile.static_keypair.public.as_bytes(),
        request.label,
    )?;
    let warning = if reset {
        // Keep the new password recoverable if the caller loses the response.
        let encrypted = crate::crypto::secret::encrypt_password(&password)
            .map_err(|error| anyhow::anyhow!("cannot store a recoverable password: {error}"))?;
        let hash = crate::web::api::bounded_hash(password.clone())
            .await
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            profile.ready.load(Ordering::Acquire),
            "profile '{profile_name}' stopped before the password was reset"
        );
        // Read the saved inline policy before materializing an external override.
        // The accepted worker snapshot may be older than a manual INI edit.
        let config_path = state
            .config_path
            .lock()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("worker has no server config path"))?;
        let source = super::read_config_source(config_path)?;
        let config = crate::config::parse_server_config(source.text())?;
        source.validate_users_file_trust(&config)?;
        anyhow::ensure!(
            config.auth.users_file == auth.users_file,
            "auth.users_file has changed. Restart the VPN worker to apply the new users file."
        );
        let mut users = state.users_db.write().await;
        let live_user = users
            .users
            .iter_mut()
            .find(|entry| entry.username == username)
            .filter(|entry| user_revision(entry) == request.user_revision)
            .ok_or_else(|| {
                anyhow::anyhow!("live settings for '{username}' changed; request the link again")
            })?;
        let warning = persist_password(
            &config,
            &user,
            profile_name,
            hash.clone(),
            Some(encrypted.clone()),
            &state.usage,
        )?;
        live_user.password_hash = hash;
        live_user.password_enc = Some(encrypted);
        *state.dummy_password_hashes.write().await =
            super::handler::dummy_password_hash_candidates(&users);
        warning
    } else {
        None
    };
    Ok(ShareReply {
        uri: Some(uri),
        new_password: reset.then_some(password),
        warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reset_refuses_a_users_file_the_worker_has_not_applied() {
        let config = crate::config::parse_server_config("[profile:p]\nbind.port=443\n").unwrap();
        let state = super::super::test_api_state(config, std::path::Path::new("server.conf"));
        let result = issue(
            &state,
            "alice",
            "p",
            ShareRequest {
                host: "fixture.invalid".into(),
                label: None,
                allow_reset: true,
                users_file: "/tmp/qeli-unapplied-users.conf".into(),
                user_revision: "original".into(),
            },
        )
        .await;
        assert!(result
            .err()
            .unwrap()
            .to_string()
            .contains("auth.users_file has changed"));
    }

    #[test]
    fn reset_rejects_pending_inline_policy_and_unusable_accounts() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-inline-share-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("users.conf");
        let config = crate::config::parse_server_config(&format!(
            "[auth]\nusers_file={}\n[profile:p]\nbind.port=443\n\
             [user:alice]\npassword_hash=original\nprofiles=p\nmax_sessions=2\n",
            path.display()
        ))
        .unwrap();
        let usage_path = dir.join("usage.json");
        let mut pending = config.clone();
        pending.auth.users[0].max_sessions = 1;
        let reset = |saved: &ServerConfig, expected: &UserEntry| {
            let usage = usage::UsageStore::load_read_only(usage_path.to_str().unwrap());
            persist_password(saved, expected, "p", "new-hash".into(), None, &usage)
        };
        assert!(reset(&pending, &config.auth.users[0])
            .unwrap_err()
            .to_string()
            .contains("settings"));
        assert!(!path.exists());
        pending.auth.users[0].expire_at = Some(1);
        assert!(reset(&pending, &pending.auth.users[0])
            .unwrap_err()
            .to_string()
            .contains("expired"));
        assert!(!path.exists());
        pending.auth.users[0].expire_at = None;
        pending.auth.users[0].data_limit_gb = 1;
        std::fs::write(
            &usage_path,
            r#"{"alice":{"used_down":1000000000,"used_bytes":1000000000,"last_seen":0}}"#,
        )
        .unwrap();
        assert!(reset(&pending, &pending.auth.users[0])
            .unwrap_err()
            .to_string()
            .contains("quota"));
        assert!(!path.exists());
        pending.auth.users[0].data_limit_gb = 0;
        reset(&pending, &pending.auth.users[0]).unwrap();
        let updated = super::super::load_users_db_for_runtime(&pending).unwrap();
        let user = updated.find_user("alice").unwrap();
        assert_eq!(user.password_hash, "new-hash");
        assert_eq!(user.max_sessions, 1);
        assert_eq!(user.profiles, ["p"]);
        let before = std::fs::read(&path).unwrap();
        assert!(reset(&pending, &pending.auth.users[0]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn busy_password_store_does_not_request_a_reset() {
        let key = [42; 32];
        let copy = crate::crypto::secret::encrypt(&key, "example").unwrap();
        assert!(stored_password(Some(&copy), || anyhow::bail!("busy")).is_err());
        assert_eq!(
            stored_password(Some(&copy), || Ok(key)).unwrap().as_deref(),
            Some("example")
        );
        assert_eq!(stored_password(Some(&copy), || Ok([0; 32])).unwrap(), None);
        assert_eq!(
            stored_password(None, || panic!("no key needed")).unwrap(),
            None
        );
    }

    #[test]
    fn recovered_password_has_to_match_the_current_verifier() {
        let current = crate::crypto::hash_password(b"current-fixture").unwrap();
        assert_eq!(
            verified_recovery("current-fixture".into(), &current).as_deref(),
            Some("current-fixture")
        );
        assert!(verified_recovery("stale-fixture".into(), &current).is_none());
    }
}
