//! Shared token storage for the local CLI and the server's management API.

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const PREFIX: &str = "qeli_api_";
const MAX_TOKENS: usize = 64;
const MAX_STORE_BYTES: u64 = 64 * 1024;
// Latest Unix timestamp representable by the panel's JavaScript Date.
const MAX_EXPIRES_AT: u64 = 8_640_000_000_000;

pub fn store_path() -> PathBuf {
    std::env::var_os("STATE_DIRECTORY")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from("/var/lib/qeli"), PathBuf::from)
        .join("api-tokens.json")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Admin,
    Monitoring,
    VpnOperator,
}

#[derive(Deserialize, Serialize)]
struct TokenRecord {
    digest: [u8; 32],
    #[serde(default)]
    policy_digest: bool,
    issued_at: u64,
    #[serde(default)]
    scope: Scope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<u64>,
}

type Records = BTreeMap<String, TokenRecord>;

#[derive(Serialize)]
pub struct TokenInfo {
    pub name: String,
    pub revision: String,
    pub issued_at: u64,
    pub scope: Scope,
    pub expires_at: Option<u64>,
    pub last_used_at: Option<u64>,
}

pub(crate) struct Identity {
    pub name: String,
    pub scope: Scope,
}

#[derive(Clone, Copy)]
pub enum Change {
    Issue,
    IssueWithPolicy {
        scope: Scope,
        valid_for_days: Option<u16>,
    },
    IssueUntil {
        scope: Scope,
        expires_at: u64,
    },
    Rotate,
    Revoke,
}

fn read(path: &Path) -> Result<Records> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Records::new()),
        Err(error) => return Err(error).context("open API token store"),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("API token store must be a private regular file");
    }
    let mut bytes = Vec::new();
    file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        bail!("API token store is too large");
    }
    let records: Records = serde_json::from_slice(&bytes).context("invalid API token store")?;
    if records.len() > MAX_TOKENS {
        bail!("API token store contains too many tokens");
    }
    Ok(records)
}

pub fn list(path: &Path) -> Result<Vec<TokenInfo>> {
    Ok(read(path)?
        .into_iter()
        .map(|(name, record)| TokenInfo {
            name,
            revision: token_revision(&record),
            issued_at: record.issued_at,
            scope: record.scope,
            expires_at: record.expires_at,
            last_used_at: record.last_used_at,
        })
        .collect())
}

fn token_revision(record: &TokenRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"qeli-api-token-revision-v1\0");
    hasher.update(record.digest);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Debug, thiserror::Error)]
#[error("The API token changed or was removed. Reload the token list before retrying.")]
pub(crate) struct TokenRevisionConflict;

pub fn valid_format(token: &str) -> bool {
    token.strip_prefix(PREFIX).is_some_and(|secret| {
        secret.len() == 43
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

fn with_token_policy(digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"qeli-api-token-policy-v1\0");
    hasher.update(digest);
    hasher.finalize().into()
}

pub(crate) fn authenticate(
    path: &Path,
    token: &str,
    allows: impl FnOnce(Scope) -> bool,
) -> Result<Option<Identity>> {
    if !valid_format(token) {
        return Ok(None);
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let protected = with_token_policy(&digest);
    let records = read(path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut matched = None;
    for (name, record) in &records {
        let candidate = if record.policy_digest {
            &protected
        } else {
            &digest
        };
        if bool::from(record.digest.ct_eq(candidate))
            && record.expires_at.is_none_or(|expires| now < expires)
        {
            matched = Some((name, record));
        }
    }
    let Some((name, record)) = matched else {
        return Ok(None);
    };
    if allows(record.scope)
        && record
            .last_used_at
            .is_none_or(|last| now.saturating_sub(last) >= 60)
    {
        // Treat activity as best-effort. Re-read under the writer lock so a concurrent
        // revoke, rotation or update cannot be overwritten by this request.
        if let Err(error) = mark_used(path, name, &record.digest, now) {
            log::debug!("API token activity timestamp unavailable: {error:#}");
        }
    }
    Ok(Some(Identity {
        name: name.clone(),
        scope: record.scope,
    }))
}

fn mark_used(path: &Path, name: &str, digest: &[u8; 32], now: u64) -> Result<()> {
    let _guard = crate::util::FileLock::acquire_timeout(path, Duration::from_millis(100))?;
    let mut records = read(path)?;
    let Some(record) = records.get_mut(name) else {
        return Ok(());
    };
    if bool::from(record.digest.ct_eq(digest))
        && record
            .last_used_at
            .is_none_or(|last| now.saturating_sub(last) >= 60)
    {
        record.last_used_at = Some(now);
        crate::util::write_atomic_private(path, &serde_json::to_vec(&records)?)?;
    }
    Ok(())
}

#[cfg(test)]
fn verify(path: &Path, token: &str) -> Result<bool> {
    Ok(authenticate(path, token, |_| true)?.is_some())
}

pub fn change(path: &Path, name: &str, action: Change) -> Result<Option<String>> {
    change_if_revision(path, name, action, None)
}

pub(crate) fn change_if_revision(
    path: &Path,
    name: &str,
    action: Change,
    expected_revision: Option<&str>,
) -> Result<Option<String>> {
    if name.is_empty()
        || name.trim() != name
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
    {
        bail!("Token name must contain 1–64 characters without control characters or surrounding spaces");
    }

    let _guard = crate::util::FileLock::acquire_timeout(path, Duration::from_secs(5))?;
    let mut records = read(path)?;
    let existing = records.get(name);
    if let Some(expected) = expected_revision {
        if !existing.is_some_and(|record| token_revision(record) == expected) {
            return Err(TokenRevisionConflict.into());
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let issuance = matches!(
        action,
        Change::Issue | Change::IssueWithPolicy { .. } | Change::IssueUntil { .. }
    );
    if issuance && existing.is_some() {
        bail!("A token with this name already exists");
    }
    if issuance && records.len() >= MAX_TOKENS {
        bail!("The API token limit has been reached");
    }
    if !issuance && existing.is_none() {
        bail!("API token not found");
    }
    let (scope, expires_at) = match action {
        Change::IssueWithPolicy {
            scope,
            valid_for_days,
        } => (
            scope,
            valid_for_days
                .filter(|days| *days > 0)
                .map(|days| now + u64::from(days) * 86400),
        ),
        Change::IssueUntil { scope, expires_at } => {
            if expires_at <= now || expires_at > MAX_EXPIRES_AT {
                bail!("Choose a valid future expiration date.");
            }
            (scope, Some(expires_at))
        }
        Change::Rotate => {
            let record = existing.context("API token not found")?;
            if record.expires_at.is_some_and(|expires| now >= expires) {
                bail!("This token has expired. Issue a new token.");
            }
            (record.scope, record.expires_at)
        }
        Change::Issue | Change::Revoke => (Scope::Admin, None),
    };

    let token = if matches!(action, Change::Revoke) {
        records.remove(name);
        None
    } else {
        let secret = rand::random::<[u8; 32]>();
        let token = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(secret));
        let digest = Sha256::digest(token.as_bytes()).into();
        // Older versions authenticate by plain SHA-256 and ignore scope and expiry.
        // Keep their digest format only for unbounded administrator tokens.
        let policy_digest = scope != Scope::Admin || expires_at.is_some();
        let digest = if policy_digest {
            with_token_policy(&digest)
        } else {
            digest
        };
        records.insert(
            name.to_owned(),
            TokenRecord {
                digest,
                policy_digest,
                issued_at: now,
                scope,
                expires_at,
                last_used_at: None,
            },
        );
        Some(token)
    };
    if let Err(error) = crate::util::write_atomic_private(path, &serde_json::to_vec(&records)?) {
        if !crate::util::atomic_write_was_published(&error) {
            return Err(error).context("save API token store");
        }
        // The new digest is already visible. Return the only copy of the secret
        // even if the directory sync could not confirm durability after a crash.
        log::warn!("API token store updated with uncertain durability: {error:#}");
    }
    Ok(token)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn token_mutations_match_the_reviewed_generation_under_the_store_lock() {
        let dir = TestDirectory::new();
        let store = dir.path().join("tokens.json");
        let first = change(&store, "automation", Change::Issue)
            .unwrap()
            .unwrap();
        let reviewed = list(&store).unwrap().remove(0).revision;
        // Updating last-used metadata must not invalidate an unchanged token.
        assert!(verify(&store, &first).unwrap());
        assert_eq!(list(&store).unwrap()[0].revision, reviewed);
        let fresh = change_if_revision(&store, "automation", Change::Rotate, Some(&reviewed))
            .unwrap()
            .unwrap();
        for action in [Change::Rotate, Change::Revoke] {
            let failure =
                change_if_revision(&store, "automation", action, Some(&reviewed)).unwrap_err();
            assert!(failure.is::<TokenRevisionConflict>());
            assert!(verify(&store, &fresh).unwrap());
        }
        let latest = list(&store).unwrap().remove(0).revision;
        assert_ne!(reviewed, latest);
        change_if_revision(&store, "automation", Change::Revoke, Some(&latest)).unwrap();
        change(&store, "automation", Change::Issue).unwrap();
        assert!(change_if_revision(&store, "automation", Change::Revoke, Some(&latest)).is_err());
    }

    pub(crate) struct TestDirectory(PathBuf);

    impl TestDirectory {
        pub(crate) fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "qeli-api-token-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn api_token_policy_cannot_be_ignored_by_legacy_verifiers() {
        let directory = TestDirectory::new();
        let path = directory.path().join("tokens.json");
        for (name, action, protected) in [
            ("legacy", Change::Issue, false),
            (
                "monitor",
                Change::IssueWithPolicy {
                    scope: Scope::Monitoring,
                    valid_for_days: None,
                },
                true,
            ),
            (
                "operator",
                Change::IssueWithPolicy {
                    scope: Scope::VpnOperator,
                    valid_for_days: None,
                },
                true,
            ),
            (
                "expiring-admin",
                Change::IssueWithPolicy {
                    scope: Scope::Admin,
                    valid_for_days: Some(1),
                },
                true,
            ),
        ] {
            let token = change(&path, name, action).unwrap().unwrap();
            let legacy_digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            let stored = read(&path).unwrap().remove(name).unwrap();
            assert_ne!(stored.digest == legacy_digest, protected, "{name}");
            assert!(verify(&path, &token).unwrap());
            assert!(list(&path)
                .unwrap()
                .into_iter()
                .find(|token| token.name == name)
                .unwrap()
                .last_used_at
                .is_some());
        }
    }

    #[test]
    fn api_token_lifecycle_is_independent_and_stores_only_digests() {
        let dir = TestDirectory::new();
        let path = dir.path().join("tokens.json");
        assert!(list(&path).unwrap().is_empty());
        let first = change(&path, "automation", Change::Issue).unwrap().unwrap();
        let second = change(&path, "monitoring", Change::Issue).unwrap().unwrap();
        assert!(verify(&path, &first).unwrap());
        assert!(change(&path, "automation", Change::Issue).is_err());
        let replacement = change(&path, "automation", Change::Rotate)
            .unwrap()
            .unwrap();
        assert!(!verify(&path, &first).unwrap());
        assert!(verify(&path, &replacement).unwrap());
        change(&path, "automation", Change::Revoke).unwrap();
        assert!(!verify(&path, &replacement).unwrap());
        assert!(verify(&path, &second).unwrap());
        assert!(!std::fs::read_to_string(&path).unwrap().contains(&second));
        assert!(!serde_json::to_string(&list(&path).unwrap())
            .unwrap()
            .contains("digest"));
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn expired_tokens_are_rejected_and_rotation_retains_scope_and_expiry() {
        let dir = TestDirectory::new();
        let path = dir.path().join("tokens.json");
        let original = change(
            &path,
            "monitor",
            Change::IssueWithPolicy {
                scope: Scope::Monitoring,
                valid_for_days: Some(7),
            },
        )
        .unwrap()
        .unwrap();
        let expiry = list(&path).unwrap()[0].expires_at;
        let replacement = change(&path, "monitor", Change::Rotate).unwrap().unwrap();
        assert!(authenticate(&path, &original, |_| true).unwrap().is_none());
        assert_eq!(
            authenticate(&path, &replacement, |_| true)
                .unwrap()
                .unwrap()
                .scope,
            Scope::Monitoring
        );
        assert_eq!(list(&path).unwrap()[0].expires_at, expiry);
        let mut records = read(&path).unwrap();
        records.get_mut("monitor").unwrap().expires_at = Some(1);
        crate::util::write_atomic_private(&path, &serde_json::to_vec(&records).unwrap()).unwrap();
        assert!(authenticate(&path, &replacement, |_| true)
            .unwrap()
            .is_none());
        assert!(change(&path, "monitor", Change::Rotate).is_err());
    }

    #[test]
    fn api_token_calendar_expiry_is_exact_and_rejects_invalid_timestamps() {
        let dir = TestDirectory::new();
        let path = dir.path().join("tokens.json");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for expires_at in [0, now, MAX_EXPIRES_AT + 1] {
            assert!(change(
                &path,
                "dated",
                Change::IssueUntil {
                    scope: Scope::Monitoring,
                    expires_at
                },
            )
            .is_err());
        }
        assert!(list(&path).unwrap().is_empty());
        let expires_at = now + 3600;
        let token = change(
            &path,
            "dated",
            Change::IssueUntil {
                scope: Scope::Monitoring,
                expires_at,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(list(&path).unwrap()[0].expires_at, Some(expires_at));
        assert_eq!(
            authenticate(&path, &token, |_| true)
                .unwrap()
                .unwrap()
                .scope,
            Scope::Monitoring
        );
        change(&path, "dated", Change::Rotate).unwrap();
        assert_eq!(list(&path).unwrap()[0].expires_at, Some(expires_at));
    }

    #[test]
    fn api_token_concurrent_writers_preserve_all_names() {
        let dir = TestDirectory::new();
        let path = dir.path().join("tokens.json");
        std::thread::scope(|scope| {
            for number in 0..8 {
                let path = &path;
                scope.spawn(move || {
                    change(path, &format!("integration-{number}"), Change::Issue).unwrap()
                });
            }
        });
        assert_eq!(list(&path).unwrap().len(), 8);
    }
}
