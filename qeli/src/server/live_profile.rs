use crate::config::server::{DnsConfig, ProfileConfig, ServerConfig};
use anyhow::{ensure, Context};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

use super::pool::Reservations;
use super::{dns::QueryPolicy, reservations, ServerState};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    pub max_clients: u32,
    pub handshake_timeout: Duration,
    pub rate_max: usize,
    pub rate_window: Duration,
}

impl Limits {
    pub fn from_profile(profile: &ProfileConfig) -> Self {
        let c = &profile.performance.connection;
        Self {
            max_clients: c.max_clients,
            handshake_timeout: Duration::from_secs(c.handshake_timeout_secs),
            rate_max: c.new_session_rate_max,
            rate_window: Duration::from_secs(c.new_session_rate_window_secs),
        }
    }

    pub(super) fn write_to(self, profile: &mut ProfileConfig) {
        let c = &mut profile.performance.connection;
        c.max_clients = self.max_clients;
        c.handshake_timeout_secs = self.handshake_timeout.as_secs();
        c.new_session_rate_max = self.rate_max;
        c.new_session_rate_window_secs = self.rate_window.as_secs();
    }

    pub fn allows(self, sessions: usize, replaced: usize) -> bool {
        sessions.saturating_sub(replaced) < self.max_clients as usize
    }

    fn merge(mut self, previous: Self, next: Self) -> Self {
        update_field(
            &mut self.max_clients,
            &previous.max_clients,
            &next.max_clients,
        );
        update_field(
            &mut self.handshake_timeout,
            &previous.handshake_timeout,
            &next.handshake_timeout,
        );
        update_field(&mut self.rate_max, &previous.rate_max, &next.rate_max);
        update_field(
            &mut self.rate_window,
            &previous.rate_window,
            &next.rate_window,
        );
        self
    }
}

fn update_field<T: PartialEq + Clone>(active: &mut T, previous: &T, next: &T) {
    if previous != next {
        active.clone_from(next);
    }
}

fn merge_dns(active: &ProfileConfig, previous: &ProfileConfig, next: &ProfileConfig) -> DnsConfig {
    let mut dns = active.dns.clone();
    // The disabled configuration does not validate resolver policy. Leave the running
    // listener's policy intact while enabling or disabling it is pending restart.
    if dns.enabled != next.dns.enabled {
        return dns;
    }
    let old = &previous.dns;
    let new = &next.dns;
    update_field(&mut dns.upstream, &old.upstream, &new.upstream);
    update_field(
        &mut dns.upstream_protocol,
        &old.upstream_protocol,
        &new.upstream_protocol,
    );
    update_field(&mut dns.blocklist, &old.blocklist, &new.blocklist);
    update_field(&mut dns.cache_size, &old.cache_size, &new.cache_size);
    update_field(&mut dns.timeout_secs, &old.timeout_secs, &new.timeout_secs);
    let can_advertise_dns = !active.dhcp.enabled
        || active.dns.enabled
        || super::dhcp::ipv4_dns_servers(new).count() <= super::dhcp::MAX_DNS_SERVERS;
    if same_dns_listener(active, next) && can_advertise_dns {
        update_field(&mut dns.push_servers, &old.push_servers, &new.push_servers);
    }
    if dns.enabled && dns != active.dns && super::validate_dns_policy(&active.name, &dns).is_err() {
        return active.dns.clone();
    }
    dns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_dns_save_cannot_hide_a_restart_needed_for_inline_credentials() {
        let mut active = ServerConfig::default();
        active.auth.users.push(crate::config::users::UserEntry {
            username: "test-user".into(),
            password_hash: "old-test-value".into(),
            ..Default::default()
        });
        let mut candidate = active.clone();
        candidate.auth.users[0].password_hash = "new-test-value".into();
        assert!(worker_restart_required(&active, &candidate));
    }

    #[test]
    fn disabled_future_dhcp_cannot_expand_a_live_dhcp_dns_option_past_its_limit() {
        let mut active = ProfileConfig::default();
        active.dhcp.enabled = true;
        active.dns.enabled = false;
        active.dns.push_servers = vec!["192.0.2.53".into()];
        let mut candidate = active.clone();
        candidate.dhcp.enabled = false;
        candidate.dns.push_servers =
            vec!["192.0.2.54".into(); super::super::dhcp::MAX_DNS_SERVERS + 1];
        assert_eq!(
            merge_dns(&active, &active, &candidate).push_servers,
            active.dns.push_servers
        );
    }

    #[test]
    fn pending_dns_shutdown_keeps_the_serving_policy() {
        let mut active = ProfileConfig::baseline();
        active.dns.enabled = true;
        let mut candidate = active.clone();
        candidate.dns.enabled = false;
        candidate.dns.upstream.clear();
        candidate.dns.timeout_secs = 0;
        assert_eq!(merge_dns(&active, &active, &candidate), active.dns);
        // A subsequent edit before restart still uses the active listener state.
        let mut edited = candidate.clone();
        edited.dns.upstream = vec!["192.0.2.53".into()];
        assert_eq!(merge_dns(&active, &candidate, &edited), active.dns);

        edited.dns.enabled = true;
        edited.dns.timeout_secs = 10;
        let applied = merge_dns(&active, &candidate, &edited);
        assert_eq!(applied, edited.dns);
    }

    #[test]
    fn lowering_capacity_refuses_admission_without_requiring_session_evictions() {
        let mut profile = ProfileConfig::baseline();
        profile.performance.connection.max_clients = 2;
        let limits = Limits::from_profile(&profile);
        assert!(!limits.allows(4, 0));
        assert!(!limits.allows(4, 1));
        assert!(!limits.allows(2, 0));
        assert!(limits.allows(2, 1));
        assert!(limits.allows(1, 0));
    }

    #[test]
    fn a_dns_listener_and_session_idle_timeout_are_not_live_settings() {
        let mut before = ServerConfig::default();
        before.profiles.push(ProfileConfig::baseline());
        let mut next = before.clone();
        next.profiles[0].dns.port += 1;
        next.profiles[0].performance.connection.idle_timeout_secs += 1;
        assert!(!has_changes(&before, &next));
        next.profiles[0].performance.connection.max_clients += 1;
        let changes = changes(&before, &next);
        let (_, flags) = changes.values().next().unwrap();
        assert!(flags.limits);
        assert!(!flags.dns);
        assert!(worker_restart_required(&before, &next));
    }

    #[tokio::test]
    async fn restart_check_uses_live_overrides_and_retains_pending_worker_changes() {
        let mut startup = ServerConfig::default();
        startup.profiles.push(ProfileConfig::baseline());
        let state =
            super::super::test_api_state(startup.clone(), Path::new("/tmp/current-config.conf"));
        let mut saved = startup.clone();
        saved.profiles[0].performance.connection.max_clients += 1;
        state.profile_overrides.lock().await.limits.insert(
            saved.profiles[0].name.clone(),
            Limits::from_profile(&saved.profiles[0]),
        );

        let mut panel_only = saved.clone();
        panel_only.web.update_check = !panel_only.web.update_check;
        assert!(!has_changes(&saved, &panel_only));
        assert!(!restart_required(&state, &panel_only).await);

        // A later comment-only save has no new delta. The staged MTU still needs a restart.
        panel_only.profiles[0].tun.mtu += 1;
        let raw = format!("# revised comment\n{}", panel_only.to_ini_string());
        let commented = crate::config::parse_server_config(&raw).unwrap();
        assert!(!has_changes(&panel_only, &commented));
        assert!(restart_required(&state, &commented).await);
    }

    #[test]
    fn reservation_edit_merges_its_delta_and_rejects_live_duplicates() {
        let mut before = ProfileConfig::baseline();
        before
            .pool
            .static_reservations
            .insert("old".into(), "10.8.0.9".into());
        let mut next = before.clone();
        next.pool
            .static_reservations
            .insert("new".into(), "10.8.0.10".into());
        let mut active = Reservations::default();
        active
            .ipv4
            .insert("old".into(), Ipv4Addr::new(10, 8, 0, 8).into());
        let merged = merge_reservations(active.clone(), &before, &next).unwrap();
        assert_eq!(merged.ipv4["old"], active.ipv4["old"]);
        assert_eq!(merged.ipv4["new"], u32::from(Ipv4Addr::new(10, 8, 0, 10)));
        next.pool
            .static_reservations
            .insert("new".into(), "10.8.0.8".into());
        assert!(merge_reservations(active, &before, &next).is_err());
    }
}

/// Kept across worker-local profile generations. Network resources still use the
/// startup profile, while only confirmed settings survive generation replacement.
#[derive(Default)]
pub(super) struct Overrides {
    pub reservations: HashMap<String, Reservations>,
    pub dns: HashMap<String, DnsConfig>,
    pub limits: HashMap<String, Limits>,
}

impl Overrides {
    pub fn project(&self, config: &mut ServerConfig) {
        for profile in &mut config.profiles {
            if let Some(tables) = self.reservations.get(&profile.name) {
                super::reservations::write_tables(profile, tables);
            }
            if let Some(dns) = self.dns.get(&profile.name) {
                profile.dns = dns.clone();
            }
            if let Some(limits) = self.limits.get(&profile.name) {
                limits.write_to(profile);
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Changes {
    pub reservations: bool,
    pub dns: bool,
    pub limits: bool,
}

pub(super) fn same_dns_listener(current: &ProfileConfig, next: &ProfileConfig) -> bool {
    current.tun.ip_mode == next.tun.ip_mode
        && current.dns.enabled == next.dns.enabled
        && current.dns.port == next.dns.port
        && current.dns.listen == next.dns.listen
        && current.dns.listen_ipv6 == next.dns.listen_ipv6
}

pub(super) fn same_pool(current: &ProfileConfig, next: &ProfileConfig) -> bool {
    current.tun.ip_mode == next.tun.ip_mode
        && current.tun.address == next.tun.address
        && current.tun.ipv6_address == next.tun.ipv6_address
        && current.pool.cidr == next.pool.cidr
        && current.pool.exclude == next.pool.exclude
        && current.pool.ipv6.cidr == next.pool.ipv6.cidr
        && current.pool.ipv6.exclude == next.pool.ipv6.exclude
}

/// Compute the submitted delta. A save in one editor must not accidentally
/// activate other changes that were previously staged on disk.
pub(crate) fn has_changes(before: &ServerConfig, after: &ServerConfig) -> bool {
    !changes(before, after).is_empty()
}

pub(super) fn changes<'a>(
    before: &ServerConfig,
    after: &'a ServerConfig,
) -> BTreeMap<&'a str, (&'a ProfileConfig, Changes)> {
    after
        .profiles
        .iter()
        .filter(|next| next.enabled)
        .filter_map(|next| {
            let old = before
                .profiles
                .iter()
                .find(|old| old.enabled && old.name == next.name)?;
            let delta = Changes {
                reservations: old.pool.static_reservations != next.pool.static_reservations
                    || old.pool.ipv6.static_reservations != next.pool.ipv6.static_reservations,
                dns: merge_dns(old, old, next) != old.dns
                    || old.dns.push_servers != next.dns.push_servers,
                limits: Limits::from_profile(old) != Limits::from_profile(next),
            };
            (delta.reservations || delta.dns || delta.limits)
                .then_some((next.name.as_str(), (next, delta)))
        })
        .collect()
}

pub(super) fn worker_restart_required(active: &ServerConfig, next: &ServerConfig) -> bool {
    let active_profiles = super::enabled_profile_names(active);
    active_profiles != super::enabled_profile_names(next)
        || !super::changed_live_profile_settings(active, next, &active_profiles).is_empty()
        || !super::sighup_startup_only_fields(active, next).is_empty()
        || active.auth != next.auth
}

pub(crate) async fn restart_required(state: &ServerState, candidate: &ServerConfig) -> bool {
    let mut active = state.config.clone();
    state.profile_overrides.lock().await.project(&mut active);
    worker_restart_required(&active, candidate)
}

fn merge_family<A: Copy + Eq + std::hash::Hash>(
    live: &mut HashMap<String, A>,
    old: &HashMap<String, String>,
    next: &HashMap<String, String>,
    parse: impl Fn(&str) -> anyhow::Result<A>,
) -> anyhow::Result<()> {
    for (name, value) in next {
        if old.get(name) != Some(value) {
            live.insert(name.clone(), parse(value)?);
        }
    }
    for name in old.keys().filter(|name| !next.contains_key(*name)) {
        live.remove(name);
    }
    ensure!(
        live.values().collect::<HashSet<_>>().len() == live.len(),
        "Two users would share a reserved IP address in the working pool"
    );
    Ok(())
}

fn merge_reservations(
    mut live: Reservations,
    old: &ProfileConfig,
    next: &ProfileConfig,
) -> anyhow::Result<Reservations> {
    merge_family(
        &mut live.ipv4,
        &old.pool.static_reservations,
        &next.pool.static_reservations,
        |value| Ok(value.parse::<Ipv4Addr>()?.into()),
    )?;
    merge_family(
        &mut live.ipv6,
        &old.pool.ipv6.static_reservations,
        &next.pool.ipv6.static_reservations,
        |value| Ok(value.parse::<Ipv6Addr>()?.into()),
    )?;
    Ok(live)
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Applied {
    pub reservations: usize,
    pub dns: usize,
    pub admission: usize,
    pub requires_restart: bool,
}

/// The panel has validated the file and the worker owns the writer sidecar.
/// Keep all affected admission/pool locks until the single publication succeeds.
pub(crate) async fn apply<T>(
    state: &ServerState,
    config_path: &Path,
    before: &ServerConfig,
    after: &ServerConfig,
    publish: impl FnOnce(Applied) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut overrides = state.profile_overrides.lock().await;
    let mut applied = Applied::default();
    let delta = changes(before, after);
    let profiles = state.profiles.read().await;
    let mut updates = Vec::new();
    for (name, (next, change)) in delta {
        let Some(profile) = profiles
            .get(name)
            .filter(|p| p.ready.load(Ordering::Acquire))
        else {
            continue;
        };
        let old = before
            .profiles
            .iter()
            .find(|p| p.enabled && p.name == name)
            .expect("matched in delta");
        let update_pool = change.reservations
            && same_pool(&profile.config, next)
            && state.config.auth.users_file == after.auth.users_file;
        let update_dns = change.dns;
        if update_pool || update_dns || change.limits {
            updates.push((
                profile.clone(),
                old,
                next,
                update_pool,
                update_dns,
                change.limits,
            ));
        }
    }
    drop(profiles);

    let mut admissions = Vec::with_capacity(updates.len());
    for (profile, ..) in &updates {
        admissions.push(profile.admission.lock().await);
    }

    // AUTH and account transactions use admission → users_db → pool.
    let users = state.users_db.read().await;
    let _file = if updates.iter().any(|entry| entry.3) {
        let lock = reservations::lock_users_file(after, config_path).await?;
        // Recheck the disk users after locking, as a CLI writer could have
        // changed legacy static addresses since the panel validated the editor.
        super::load_users_db_for_runtime(after)?;
        lock
    } else {
        None
    };

    let mut projected = state.config.clone();
    overrides.project(&mut projected);
    let mut reservation_profiles = Vec::new();
    let mut staged = Vec::with_capacity(updates.len());
    for (profile, old, next, update_pool, update_dns, update_limits) in &updates {
        let active = projected
            .profiles
            .iter_mut()
            .find(|p| p.enabled && p.name == profile.name)
            .context("running profile is absent from the startup configuration")?;
        let mut pool_update = None;
        if *update_pool {
            let sessions = profile.sessions.read().await;
            let pool = profile.pool.lock().await;
            let current = pool.reservations();
            let next_tables = merge_reservations(current.clone(), old, next)
                .with_context(|| format!("profile '{}'", profile.name))?;
            if current != next_tables {
                for username in next_tables
                    .ipv4
                    .keys()
                    .chain(next_tables.ipv6.keys())
                    .collect::<HashSet<_>>()
                {
                    pool.validate_reservation_update(
                        username,
                        &next_tables,
                        |address, key| {
                            sessions.get_by_address(address).is_some_and(|session| {
                                session.username == *username && session.device_key == key
                            })
                        },
                        Instant::now(),
                    )
                    .with_context(|| format!("profile '{}'", profile.name))?;
                }
                reservations::write_tables(active, &next_tables);
                reservation_profiles.push(active.clone());
                pool_update = Some((pool, next_tables));
                applied.reservations += 1;
            }
        }
        let dns = if *update_dns {
            let merged = merge_dns(active, old, next);
            (active.dns != merged).then(|| {
                active.dns = merged.clone();
                applied.dns += 1;
                QueryPolicy::new(merged)
            })
        } else {
            None
        };
        let limits = if *update_limits {
            let active_limits = Limits::from_profile(active);
            let merged = active_limits.merge(Limits::from_profile(old), Limits::from_profile(next));
            (active_limits != merged).then(|| {
                merged.write_to(active);
                applied.admission += 1;
                merged
            })
        } else {
            None
        };
        staged.push((profile, pool_update, dns, limits));
    }
    super::validate_static_address_sources(
        &ServerConfig {
            profiles: reservation_profiles,
            ..ServerConfig::default()
        },
        &users,
    )?;

    let registered = state
        .profiles
        .try_read()
        .context("VPN profile registry is changing. Retry the save.")?;
    for (profile, ..) in &staged {
        ensure!(
            profile.ready.load(Ordering::Acquire)
                && registered
                    .get(&profile.name)
                    .is_some_and(|current| Arc::ptr_eq(current, profile)),
            "VPN profile '{}' changed during the save. Retry the operation.",
            profile.name
        );
    }
    applied.requires_restart = worker_restart_required(&projected, after);
    let result = publish(applied)?;
    for (profile, pool, dns, limits) in staged {
        if let Some((mut pool, tables)) = pool {
            pool.replace_reservations(tables.clone());
            overrides.reservations.insert(profile.name.clone(), tables);
        }
        if let Some(dns) = dns {
            overrides
                .dns
                .insert(profile.name.clone(), (*dns.config).clone());
            profile.dns_policy.send_replace(dns);
        }
        if let Some(limits) = limits {
            overrides.limits.insert(profile.name.clone(), limits);
            #[cfg(feature = "experimental-roaming")]
            profile
                .udp_roaming_registry
                .set_session_limit(limits.max_clients as usize);
            profile.admission_limits.send_replace(limits);
        }
    }
    Ok(result)
}
