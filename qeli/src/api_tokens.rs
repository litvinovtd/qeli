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

pub fn store_path() -> PathBuf {
    std::env::var_os("STATE_DIRECTORY")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from("/var/lib/qeli"), PathBuf::from)
        .join("api-tokens.json")
}

#[derive(Deserialize, Serialize)]
struct TokenRecord {
    digest: [u8; 32],
    issued_at: u64,
}

type Records = BTreeMap<String, TokenRecord>;

#[derive(Serialize)]
pub struct TokenInfo {
    pub name: String,
    pub issued_at: u64,
}

#[derive(Clone, Copy)]
pub enum Change {
    Issue,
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
            issued_at: record.issued_at,
        })
        .collect())
}

pub fn valid_format(token: &str) -> bool {
    token.strip_prefix(PREFIX).is_some_and(|secret| {
        secret.len() == 43
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

pub fn verify(path: &Path, token: &str) -> Result<bool> {
    if !valid_format(token) {
        return Ok(false);
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut matched = subtle::Choice::from(0);
    for record in read(path)?.values() {
        matched |= record.digest.ct_eq(&digest);
    }
    Ok(bool::from(matched))
}

pub fn change(path: &Path, name: &str, action: Change) -> Result<Option<String>> {
    if name.is_empty()
        || name.trim() != name
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
    {
        bail!("Token name must contain 1–64 characters without control characters or surrounding spaces");
    }

    let _guard = crate::util::FileLock::acquire_timeout(path, Duration::from_secs(5))?;
    let mut records = read(path)?;
    let exists = records.contains_key(name);
    match action {
        Change::Issue if exists => bail!("A token with this name already exists"),
        Change::Issue if records.len() == MAX_TOKENS => {
            bail!("The API token limit has been reached")
        }
        Change::Rotate | Change::Revoke if !exists => bail!("API token not found"),
        _ => {}
    }

    let token = if matches!(action, Change::Revoke) {
        records.remove(name);
        None
    } else {
        let secret = rand::random::<[u8; 32]>();
        let token = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(secret));
        records.insert(
            name.to_owned(),
            TokenRecord {
                digest: Sha256::digest(token.as_bytes()).into(),
                issued_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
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
    fn api_token_lifecycle_is_independent_and_stores_only_digests() {
        let dir = TestDirectory::new();
        let path = dir.path().join("tokens.json");
        assert!(list(&path).unwrap().is_empty());
        let first = change(&path, "NetworkHelm", Change::Issue)
            .unwrap()
            .unwrap();
        let second = change(&path, "monitoring", Change::Issue).unwrap().unwrap();
        assert!(verify(&path, &first).unwrap());
        assert!(change(&path, "NetworkHelm", Change::Issue).is_err());
        let replacement = change(&path, "NetworkHelm", Change::Rotate)
            .unwrap()
            .unwrap();
        assert!(!verify(&path, &first).unwrap());
        assert!(verify(&path, &replacement).unwrap());
        change(&path, "NetworkHelm", Change::Revoke).unwrap();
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
