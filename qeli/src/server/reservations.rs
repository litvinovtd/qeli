use super::{pool::Reservations, validate_static_address_sources, ProfileRuntime, ServerState};
use crate::config::server::{IpMode, ProfileConfig, ServerConfig};
use anyhow::{ensure, Context};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) enum AddressEdit {
    V4(Option<Ipv4Addr>),
    V6(Option<Ipv6Addr>),
}

pub(crate) type ProfileEdits = BTreeMap<String, Vec<AddressEdit>>;

fn update_tables(
    tables: &mut Reservations,
    profile: &mut ProfileConfig,
    username: &str,
    edits: &[AddressEdit],
) -> anyhow::Result<()> {
    for edit in edits {
        match *edit {
            AddressEdit::V4(address) => {
                ensure!(
                    profile.tun.ip_mode != IpMode::Ipv6,
                    "IPv4 is disabled in the running profile"
                );
                if let Some(address) = address {
                    let value = u32::from(address);
                    ensure!(
                        !tables
                            .ipv4
                            .iter()
                            .any(|(user, other)| user != username && *other == value),
                        "IP address {address} is reserved for another user"
                    );
                    tables.ipv4.insert(username.to_owned(), value);
                } else {
                    tables.ipv4.remove(username);
                }
            }
            AddressEdit::V6(address) => {
                ensure!(
                    profile.tun.ip_mode != IpMode::Ipv4,
                    "IPv6 is disabled in the running profile"
                );
                if let Some(address) = address {
                    let value = u128::from(address);
                    ensure!(
                        !tables
                            .ipv6
                            .iter()
                            .any(|(user, other)| user != username && *other == value),
                        "IP address {address} is reserved for another user"
                    );
                    tables.ipv6.insert(username.to_owned(), value);
                } else {
                    tables.ipv6.remove(username);
                }
            }
        }
    }
    write_tables(profile, tables);
    Ok(())
}

pub(super) fn write_tables(profile: &mut ProfileConfig, tables: &Reservations) {
    profile.pool.static_reservations = tables
        .ipv4
        .iter()
        .map(|(user, address)| (user.clone(), Ipv4Addr::from(*address).to_string()))
        .collect();
    profile.pool.ipv6.static_reservations = tables
        .ipv6
        .iter()
        .map(|(user, address)| (user.clone(), Ipv6Addr::from(*address).to_string()))
        .collect();
}

pub(crate) struct Update<'a> {
    pub config: &'a ServerConfig,
    pub config_path: &'a Path,
    pub username: &'a str,
    pub user_revision: &'a str,
    pub edits: &'a ProfileEdits,
}

pub(super) async fn lock_users_file(
    config: &ServerConfig,
    config_path: &Path,
) -> anyhow::Result<Option<crate::util::FileLock>> {
    let path = PathBuf::from(&config.auth.users_file);
    if path == config_path || path.canonicalize().is_ok_and(|path| path == config_path) {
        return Ok(None);
    }
    Ok(Some(
        tokio::task::spawn_blocking(move || {
            crate::util::FileLock::acquire_timeout(path, Duration::from_secs(3))
        })
        .await??,
    ))
}

pub(crate) struct Applied {
    pub changed: bool,
    pub applied: bool,
    pub requires_restart: bool,
}

/// The caller owns the server-config writer locks. Validate and hold all affected
/// pools across publication so DHCP or AUTH cannot claim a checked address in
/// between. Updating the tables after publication is synchronous and infallible.
pub(crate) async fn apply<T>(
    state: &ServerState,
    update: Update<'_>,
    publish: impl FnOnce(Applied) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut live = state.profile_overrides.lock().await;
    let profiles = {
        let all = state.profiles.read().await;
        update
            .edits
            .keys()
            .filter_map(|name| {
                let profile = all.get(name)?;
                let saved = update
                    .config
                    .profiles
                    .iter()
                    .find(|saved| saved.name == *name)?;
                (profile.ready.load(Ordering::Acquire)
                    && state.config.auth.users_file == update.config.auth.users_file
                    && super::live_profile::same_pool(&profile.config, saved))
                .then(|| profile.clone())
            })
            .collect::<Vec<Arc<ProfileRuntime>>>()
    };

    // Same order as AUTH and session cleanup. Profile names are ordered by ProfileEdits.
    let mut admissions = Vec::with_capacity(profiles.len());
    for profile in &profiles {
        admissions.push(profile.admission.lock().await);
    }
    let users = state.users_db.read().await;
    if !profiles.is_empty() {
        let user = users.find_user(update.username).filter(|user| {
            crate::web::api::user_revision(user) == update.user_revision
        }).context("The running user settings differ from the saved version. Reload users before saving IP reservations.")?;
        for profile in &profiles {
            ensure!(
                user.allowed_on_profile(&profile.name),
                "User cannot edit reservations on profile {:?}",
                profile.name
            );
        }
    }

    // The local control mutations lock users_db before taking this same sidecar.
    // Recheck disk while locked, including changes made by another process.
    let _user_file_lock = lock_users_file(update.config, update.config_path).await?;
    let disk_users = super::load_users_db_for_runtime(update.config)?;
    ensure!(
        disk_users
            .find_user(update.username)
            .is_some_and(|user| crate::web::api::user_revision(user) == update.user_revision),
        "The user changed or was removed. Reload and review before retrying."
    );

    let mut pool_updates = Vec::with_capacity(profiles.len());
    let mut effective = ServerConfig {
        profiles: Vec::new(),
        ..Default::default()
    };
    let mut changed = false;
    for profile in &profiles {
        let sessions = profile.sessions.read().await;
        let pool = profile.pool.lock().await;
        let current = pool.reservations();
        let mut next = current.clone();
        let mut candidate = profile.config.clone();
        update_tables(
            &mut next,
            &mut candidate,
            update.username,
            &update.edits[&profile.name],
        )
        .with_context(|| format!("profile '{}'", profile.name))?;
        pool.validate_reservation_update(
            update.username,
            &next,
            |address, key| {
                sessions.get_by_address(address).is_some_and(|session| {
                    session.username == update.username && session.device_key == key
                })
            },
            Instant::now(),
        )
        .with_context(|| format!("profile '{}'", profile.name))?;
        changed |= next != current;
        effective.profiles.push(candidate);
        pool_updates.push((pool, next));
    }
    validate_static_address_sources(&effective, &users)?;

    let registered = state
        .profiles
        .try_read()
        .context("VPN profile registry is changing. Retry the save.")?;
    for profile in &profiles {
        ensure!(
            profile.ready.load(Ordering::Acquire)
                && registered
                    .get(&profile.name)
                    .is_some_and(|current| Arc::ptr_eq(current, profile)),
            "VPN profile '{}' changed during the save. Retry the operation.",
            profile.name
        );
    }
    let result = publish(Applied {
        changed,
        applied: !profiles.is_empty(),
        requires_restart: profiles.len() != update.edits.len(),
    })?;
    for (profile, (mut pool, tables)) in profiles.iter().zip(pool_updates) {
        pool.replace_reservations(tables.clone());
        live.reservations.insert(profile.name.clone(), tables);
    }
    Ok(result)
}
