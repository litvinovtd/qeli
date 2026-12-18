use super::IpPool;
use crate::state_storage::{journal_file::Opened, state_dir::Directory};
use crate::util::{atomic_write_was_published, write_atomic_private, FileLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const JOURNAL_LIMIT: u64 = 64 * 1024 * 1024;

pub(crate) struct DhcpJournal {
    directory: Directory,
    path: PathBuf,
    _lock: FileLock,
    generation: AtomicU64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedHold {
    address: Ipv4Addr,
    mac: Option<[u8; 6]>,
    expires: Duration,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    generation: u64,
    holds: Vec<SavedHold>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JournalContents {
    Versioned(Snapshot),
    Previous(Vec<SavedHold>),
}

struct ScopedHolds {
    bounds: RangeInclusive<u32>,
    generation: u64,
    holds: Vec<SavedHold>,
}

fn scoped_bounds(name: &str) -> Option<RangeInclusive<u32>> {
    let (start, end) = name.strip_prefix("v4-")?.split_once('-')?;
    if start.len() != 8 || end.len() != 8 {
        return None;
    }
    let start = u32::from_str_radix(start, 16).ok()?;
    let end = u32::from_str_radix(end, 16).ok()?;
    (start <= end).then_some(start..=end)
}

fn legacy_journal_name(profile_name: &str) -> String {
    let digest = Sha256::digest(profile_name.as_bytes());
    let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("dhcp-{hash}.json")
}

impl DhcpJournal {
    pub(crate) fn restore_ipv4(
        root: &Path,
        profile_name: &str,
        dhcp_enabled: bool,
        pool: &mut IpPool,
    ) -> anyhow::Result<Option<Self>> {
        if !dhcp_enabled && !root.try_exists()? {
            return Ok(None);
        }
        Self::open(root, profile_name, pool).map(Some)
    }

    pub(crate) fn open(root: &Path, profile_name: &str, pool: &mut IpPool) -> anyhow::Result<Self> {
        let directory = Directory::open(root)?;
        let name = format!("dhcp-v4-{:08x}-{:08x}.json", pool.start_ip, pool.end_ip);
        let path = directory.journal_path(&name)?;
        let lock =
            FileLock::acquire_timeout_owned(&path, Duration::from_secs(5), directory.owner())?;
        directory.verify()?;
        let journal = Self {
            directory,
            path,
            _lock: lock,
            generation: AtomicU64::new(0),
        };
        let bounds = pool.start_ip..=pool.end_ip;
        let (scopes, legacy) = journal.read_journals(&bounds, profile_name)?;
        let generation = scopes
            .iter()
            .map(|scope| scope.generation)
            .max()
            .unwrap_or(0);
        journal.generation.store(generation, Ordering::Relaxed);
        let current = generation > 0
            && scopes
                .iter()
                .filter(|scope| scope.generation == generation)
                .count()
                == 1
            && scopes
                .iter()
                .any(|scope| scope.bounds == bounds && scope.generation == generation);
        let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let had_scoped_state = !scopes.is_empty();
        let entries = collect_holds(&bounds, scopes, legacy, unix_now);
        pool.restore_dhcp(entries, unix_now, Instant::now())?;
        if !current && (had_scoped_state || !pool.dhcp.by_address.is_empty()) {
            journal.save(&pool.dhcp)?;
        }
        Ok(journal)
    }

    fn read_journals(
        &self,
        pool: &RangeInclusive<u32>,
        profile_name: &str,
    ) -> anyhow::Result<(Vec<ScopedHolds>, Vec<SavedHold>)> {
        let mut scopes = Vec::new();
        let mut legacy_paths = Vec::new();
        for item in std::fs::read_dir(self.path.parent().expect("anchored journal path"))? {
            let item = item?;
            let filename = item.file_name();
            let Some(name) = filename.to_str() else {
                continue;
            };
            let Some(suffix) = name
                .strip_prefix("dhcp-")
                .and_then(|name| name.strip_suffix(".json"))
            else {
                continue;
            };
            if let Some(bounds) = scoped_bounds(suffix) {
                if bounds.end() < pool.start() || pool.end() < bounds.start() {
                    continue;
                }
                let Some(file) = Opened::open(&self.directory.journal_path(name)?, JOURNAL_LIMIT)?
                else {
                    continue;
                };
                let (generation, holds) = match serde_json::from_slice(&file.read()?)
                    .map_err(|error| anyhow::anyhow!("invalid DHCP journal {name}: {error}"))?
                {
                    JournalContents::Versioned(snapshot) => (snapshot.generation, snapshot.holds),
                    JournalContents::Previous(holds) => (0, holds),
                };
                anyhow::ensure!(
                    holds
                        .iter()
                        .all(|hold| bounds.contains(&u32::from(hold.address))),
                    "DHCP journal {name} contains an address outside its pool"
                );
                scopes.push(ScopedHolds {
                    bounds,
                    generation,
                    holds,
                });
            } else if suffix.len() == 64 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                legacy_paths.push(name.to_owned());
            }
        }
        let mut legacy = Vec::new();
        if !scopes
            .iter()
            .any(|scope| scope.bounds.contains(pool.start()) && scope.bounds.contains(pool.end()))
        {
            let own_legacy_name = legacy_journal_name(profile_name);
            for name in legacy_paths {
                let load = || -> anyhow::Result<Vec<SavedHold>> {
                    let Some(file) =
                        Opened::open(&self.directory.journal_path(&name)?, JOURNAL_LIMIT)?
                    else {
                        return Ok(Vec::new());
                    };
                    Ok(serde_json::from_slice(&file.read()?)?)
                };
                match load() {
                    Ok(holds) => legacy.extend(holds),
                    Err(error) if name == own_legacy_name => {
                        anyhow::bail!("cannot restore legacy DHCP journal {name} for '{profile_name}': {error:#}");
                    }
                    // Legacy filenames identify a former profile, not a network.
                    // Report unreadable files without stopping unrelated pools.
                    Err(error) => {
                        log::error!("Ignoring unreadable legacy DHCP journal {name}: {error:#}")
                    }
                }
            }
        }
        Ok((scopes, legacy))
    }

    pub(crate) fn persist_change<T>(
        &self,
        pool: &tokio::sync::Mutex<IpPool>,
        change: impl FnOnce(&mut IpPool) -> Option<T>,
    ) -> anyhow::Result<Option<T>> {
        self.persist_change_with(pool, change, |leases| self.save(leases))
    }

    fn persist_change_with<T>(
        &self,
        pool: &tokio::sync::Mutex<IpPool>,
        change: impl FnOnce(&mut IpPool) -> Option<T>,
        write: impl FnOnce(&DhcpLeases) -> anyhow::Result<()>,
    ) -> anyhow::Result<Option<T>> {
        let prepared = {
            let mut active = pool.blocking_lock();
            active.prepare_dhcp_change(change)
        };
        let Some((result, snapshot)) = prepared else {
            return Ok(None);
        };
        let publication = write(&snapshot.after);
        let keep = publication.is_ok()
            || publication
                .as_ref()
                .err()
                .is_some_and(atomic_write_was_published);
        let freed = snapshot.freed(keep);
        pool.blocking_lock().settle_dhcp_change(keep, freed);
        publication
            .map(|()| Some(result))
            .map_err(|error| error.context("Persisting DHCP lease state"))
    }

    fn save(&self, leases: &DhcpLeases) -> anyhow::Result<()> {
        self.directory.verify()?;
        let now = Instant::now();
        let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let entries: Vec<_> = leases
            .by_address
            .iter()
            .filter(|(_, hold)| hold.committed && hold.expires > now)
            .map(|(&address, hold)| SavedHold {
                address: address.into(),
                mac: hold.mac,
                expires: unix_now + hold.expires.duration_since(now),
            })
            .collect();
        let previous = self
            .generation
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("DHCP journal generation overflow"))?;
        let bytes = serde_json::to_vec(&Snapshot {
            generation: previous + 1,
            holds: entries,
        })?;
        anyhow::ensure!(
            bytes.len() as u64 <= JOURNAL_LIMIT,
            "DHCP lease journal exceeds its size limit"
        );
        write_atomic_private(&self.path, &bytes)
    }
}

fn collect_holds(
    pool: &RangeInclusive<u32>,
    mut scopes: Vec<ScopedHolds>,
    legacy: Vec<SavedHold>,
    now: Duration,
) -> Vec<SavedHold> {
    // A newer snapshot owns its entire range, including IPs it has released.
    // Unversioned scoped files may predate any range migration, so combine them
    // conservatively with one another. They still supersede legacy name-keyed files.
    scopes.sort_unstable_by_key(|scope| std::cmp::Reverse(scope.generation));
    let mut holds: HashMap<u32, SavedHold> = HashMap::new();
    let mut coverage: Vec<(u64, RangeInclusive<u32>)> = Vec::new();
    let mut collect = |entries: Vec<SavedHold>, superseded: &dyn Fn(u32) -> bool| {
        for entry in entries {
            let address = u32::from(entry.address);
            if entry.expires <= now || !pool.contains(&address) || superseded(address) {
                continue;
            }
            holds
                .entry(address)
                .and_modify(|previous| {
                    previous.expires = previous.expires.max(entry.expires);
                    if previous.mac != entry.mac {
                        previous.mac = None;
                    }
                })
                .or_insert(entry);
        }
    };
    for scope in scopes {
        collect(scope.holds, &|address| {
            coverage.iter().any(|(generation, bounds)| {
                *generation > scope.generation && bounds.contains(&address)
            })
        });
        coverage.push((scope.generation, scope.bounds));
    }
    collect(legacy, &|address| {
        coverage.iter().any(|(_, bounds)| bounds.contains(&address))
    });

    // When pools are merged a MAC may have held one lease on each old segment.
    // Keep every disputed IP reserved through expiry without selecting an arbitrary owner.
    let mut counts = HashMap::<[u8; 6], usize>::new();
    for hold in holds.values() {
        if let Some(mac) = hold.mac {
            *counts.entry(mac).or_default() += 1;
        }
    }
    holds
        .into_values()
        .map(|mut hold| {
            if hold.mac.is_some_and(|mac| counts[&mac] > 1) {
                hold.mac = None;
            }
            hold
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Hold {
    // None represents an address in conflict quarantine.
    mac: Option<[u8; 6]>,
    expires: Instant,
    committed: bool,
}

/// DHCP leases and quarantine share the VPN pool lock. Only occupied addresses
/// have entries, and renewals replace their deadline instead of queuing another.
#[derive(Clone, Default)]
pub(super) struct DhcpLeases {
    by_mac: HashMap<[u8; 6], u32>,
    by_address: HashMap<u32, Hold>,
    deadlines: BTreeSet<(Instant, u32)>,
    next: Option<u32>,
}

impl DhcpLeases {
    pub(super) fn is_held(&self, address: u32) -> bool {
        self.by_address.contains_key(&address)
    }

    pub(super) fn is_held_at(&self, address: u32, now: Instant) -> bool {
        self.by_address
            .get(&address)
            .is_some_and(|hold| hold.expires > now)
    }

    fn set_hold(&mut self, address: u32, hold: Hold) {
        if let Some(old) = self.by_address.insert(address, hold) {
            self.deadlines.remove(&(old.expires, address));
        }
        self.deadlines.insert((hold.expires, address));
    }

    fn remove_hold(&mut self, address: u32) {
        if let Some(hold) = self.by_address.remove(&address) {
            self.deadlines.remove(&(hold.expires, address));
            if let Some(mac) = hold.mac {
                self.by_mac.remove(&mac);
            }
        }
        self.next = Some(self.next.map_or(address, |next| next.min(address)));
    }
}

struct DhcpSnapshot {
    before: Arc<DhcpLeases>,
    after: Arc<DhcpLeases>,
}

impl DhcpSnapshot {
    fn freed(&self, keep: bool) -> Vec<u32> {
        let (old, new) = if keep {
            (&self.before, &self.after)
        } else {
            (&self.after, &self.before)
        };
        old.by_address
            .keys()
            .copied()
            .filter(|address| !new.is_held(*address))
            .collect()
    }
}

impl IpPool {
    fn dhcp_mut(&mut self) -> &mut DhcpLeases {
        Arc::make_mut(&mut self.dhcp)
    }

    pub(super) fn dhcp_held(&self, address: u32) -> bool {
        self.dhcp.is_held(address)
            || self
                .dhcp_before_write
                .as_ref()
                .is_some_and(|leases| leases.is_held(address))
    }

    pub(super) fn dhcp_held_at(&self, address: u32, now: Instant) -> bool {
        if self.dhcp_before_write.is_some() {
            self.dhcp_held(address)
        } else {
            self.dhcp.is_held_at(address, now)
        }
    }

    fn restore_dhcp(
        &mut self,
        entries: Vec<SavedHold>,
        unix_now: Duration,
        now: Instant,
    ) -> anyhow::Result<()> {
        let mut leases = DhcpLeases::default();
        for entry in entries {
            let address = u32::from(entry.address);
            if entry.expires <= unix_now || !(self.start_ip..=self.end_ip).contains(&address) {
                continue;
            }
            anyhow::ensure!(
                !leases.is_held(address),
                "Duplicate address in DHCP lease journal"
            );
            if let Some(mac) = entry.mac {
                anyhow::ensure!(
                    leases.by_mac.insert(mac, address).is_none(),
                    "Duplicate MAC in DHCP lease journal"
                );
            }
            let expires = now
                .checked_add(entry.expires - unix_now)
                .ok_or_else(|| anyhow::anyhow!("DHCP lease expiry overflows the clock"))?;
            leases.set_hold(
                address,
                Hold {
                    mac: entry.mac,
                    expires,
                    committed: true,
                },
            );
        }
        self.dhcp = Arc::new(leases);
        Ok(())
    }

    fn prepare_dhcp_change<T>(
        &mut self,
        change: impl FnOnce(&mut IpPool) -> Option<T>,
    ) -> Option<(T, DhcpSnapshot)> {
        assert!(
            self.dhcp_before_write.is_none(),
            "DHCP writer owns the journal gate"
        );
        let before = self.dhcp.clone();
        let result = change(self)?;
        // A tentative claim and the previous hold must both exclude VPN allocation
        // until the write either commits or rolls back. The cloned Arcs are immutable.
        self.dhcp_before_write = Some(before.clone());
        Some((
            result,
            DhcpSnapshot {
                before,
                after: self.dhcp.clone(),
            },
        ))
    }

    fn settle_dhcp_change(&mut self, keep: bool, freed: Vec<u32>) {
        let before = self.dhcp_before_write.take().expect("prepared DHCP change");
        if !keep {
            self.dhcp = before;
        }
        for address in freed {
            // A VPN allocation can discard an unavailable free-list entry while
            // the journal write is in flight. Return newly free addresses at settlement.
            self.remember_freed(address);
        }
    }

    #[cfg(test)]
    fn persist_dhcp_change<T>(
        &mut self,
        journal: &DhcpJournal,
        change: impl FnOnce(&mut IpPool) -> Option<T>,
    ) -> anyhow::Result<Option<T>> {
        let Some((result, snapshot)) = self.prepare_dhcp_change(change) else {
            return Ok(None);
        };
        let publication = journal.save(&snapshot.after);
        let keep = publication.is_ok()
            || publication
                .as_ref()
                .err()
                .is_some_and(atomic_write_was_published);
        self.settle_dhcp_change(keep, snapshot.freed(keep));
        publication
            .map(|()| Some(result))
            .map_err(|error| error.context("Persisting DHCP lease state"))
    }

    pub(crate) fn reap_expired_dhcp(&mut self, now: Instant) -> usize {
        if self.dhcp_before_write.is_some() {
            return 0;
        }
        let mut leases = 0;
        while let Some(&(expires, address)) = self.dhcp.deadlines.first() {
            if expires > now {
                break;
            }
            leases += usize::from(self.dhcp.by_address[&address].mac.is_some());
            self.dhcp_mut().remove_hold(address);
            self.remember_freed(address);
        }
        leases
    }

    /// DISCOVER may choose an available address. REQUEST renews or assigns only
    /// the exact requested address and cannot evict an existing lease or VPN owner.
    pub(crate) fn allocate_dhcp(
        &mut self,
        mac: [u8; 6],
        range: RangeInclusive<u32>,
        preferred: Option<Ipv4Addr>,
        offer: bool,
        lifetime: Duration,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        self.reap_expired_dhcp(now);
        let lo = (*range.start()).max(self.start_ip);
        let hi = (*range.end()).min(self.end_ip);
        let range = lo..=hi;
        let preferred = preferred.map(u32::from);
        let mut expires = now + lifetime;
        if let Some(&address) = self.dhcp.by_mac.get(&mac) {
            if !range.contains(&address) || (!offer && preferred != Some(address)) {
                return None;
            }
            let previous = self.dhcp.by_address[&address];
            if offer && previous.committed {
                return Some(address.into());
            }
            if offer || previous.committed {
                expires = expires.max(previous.expires);
            }
            self.dhcp_mut().set_hold(
                address,
                Hold {
                    mac: Some(mac),
                    expires,
                    committed: !offer,
                },
            );
            return Some(Ipv4Addr::from(address));
        }

        let address = if let Some(address) =
            preferred.filter(|&address| range.contains(&address) && self.ipv4_available(address))
        {
            address
        } else if offer && !range.is_empty() {
            let start = self
                .dhcp
                .next
                .filter(|next| range.contains(next))
                .unwrap_or(lo);
            let address = (start..=hi)
                .chain(lo..start)
                .find(|&address| self.ipv4_available(address))?;
            self.dhcp_mut().next = address.checked_add(1);
            address
        } else {
            return None;
        };
        self.dhcp_mut().by_mac.insert(mac, address);
        self.dhcp_mut().set_hold(
            address,
            Hold {
                mac: Some(mac),
                expires,
                committed: !offer,
            },
        );
        Some(Ipv4Addr::from(address))
    }

    pub(crate) fn release_dhcp(
        &mut self,
        mac: [u8; 6],
        address: Ipv4Addr,
        now: Instant,
        quarantine: Option<Duration>,
    ) -> bool {
        self.reap_expired_dhcp(now);
        let address = u32::from(address);
        if self.dhcp.by_mac.get(&mac) != Some(&address) {
            return false;
        }
        if let Some(duration) = quarantine {
            self.dhcp_mut().by_mac.remove(&mac);
            self.dhcp_mut().set_hold(
                address,
                Hold {
                    mac: None,
                    expires: now + duration,
                    committed: true,
                },
            );
        } else {
            self.dhcp_mut().remove_hold(address);
            self.remember_freed(address);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn dhcp_lease(&self, mac: [u8; 6]) -> Option<(Ipv4Addr, Instant)> {
        let address = *self.dhcp.by_mac.get(&mac)?;
        Some((
            Ipv4Addr::from(address),
            self.dhcp.by_address[&address].expires,
        ))
    }

    #[cfg(test)]
    pub(crate) fn dhcp_lease_count(&self) -> usize {
        self.dhcp.by_mac.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::server::{IpMode, PoolConfig};

    #[test]
    fn in_flight_dhcp_publication_does_not_lock_vpn_pool_and_rollback_preserves_the_lease() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let config = crate::config::server::ProfileConfig::baseline();
        let mut pool = IpPool::new(&config.pool).unwrap();
        let journal = DhcpJournal::open(directory.path(), "pending", &mut pool).unwrap();
        let mac = [2, 0, 0, 0, 0, 7];
        let address: Ipv4Addr = "10.9.0.100".parse().unwrap();
        let host = u32::from(address);
        let now = Instant::now();
        assert_eq!(
            pool.allocate_dhcp(
                mac,
                host..=host,
                Some(address),
                false,
                Duration::from_secs(60),
                now
            ),
            Some(address)
        );
        let pool = Arc::new(tokio::sync::Mutex::new(pool));
        let (started, staged) = std::sync::mpsc::channel();
        let (allow, wait) = std::sync::mpsc::channel();
        let write_pool = pool.clone();
        let writer = std::thread::spawn(move || {
            journal.persist_change_with(
                &write_pool,
                |pool| pool.release_dhcp(mac, address, now, None).then_some(()),
                |_| {
                    started.send(())?;
                    wait.recv_timeout(Duration::from_secs(3))?;
                    anyhow::bail!("disk is unavailable")
                },
            )
        });
        staged.recv_timeout(Duration::from_secs(3)).unwrap();
        {
            let mut active = pool.try_lock().expect("disk I/O must not hold the pool");
            assert!(active.allocate_fixed("conflict", address).is_none());
            assert!(active.allocate("another").is_some());
        }
        allow.send(()).unwrap();
        assert!(writer.join().unwrap().is_err());
        assert_eq!(pool.blocking_lock().dhcp_lease(mac).unwrap().0, address);
    }

    #[test]
    fn overlapping_pool_changes_preserve_holds_and_do_not_restore_released_addresses() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let gateway = Ipv4Addr::new(10, 96, 0, 1);
        let low = Ipv4Addr::new(10, 96, 0, 2);
        let high = Ipv4Addr::new(10, 96, 0, 200);
        let mac = [2, 0, 0, 0, 0, 1];
        let lifetime = Duration::from_secs(60);
        let wide = PoolConfig {
            cidr: "10.96.0.0/24".into(),
            ..Default::default()
        };
        let narrow = PoolConfig {
            cidr: "10.96.0.0/25".into(),
            ..Default::default()
        };
        let mut pool = IpPool::new_with_tun(&wide, gateway).unwrap();
        let journal = DhcpJournal::open(directory.path(), "before-resize", &mut pool).unwrap();
        let range = pool.start_ip..=pool.end_ip;
        for (address, mac) in [(low, mac), (high, [2, 0, 0, 0, 0, 2])] {
            assert_eq!(
                pool.persist_dhcp_change(&journal, |pool| {
                    pool.allocate_dhcp(
                        mac,
                        range.clone(),
                        Some(address),
                        false,
                        lifetime,
                        Instant::now(),
                    )
                })
                .unwrap(),
                Some(address)
            );
        }
        drop(journal);

        let mut pool = IpPool::new_with_tun(&narrow, gateway).unwrap();
        let journal = DhcpJournal::restore_ipv4(directory.path(), "narrow", false, &mut pool)
            .unwrap()
            .unwrap();
        assert!(pool
            .allocate_for_mode("vpn", IpMode::Ipv4, Some(low), None)
            .is_err());
        assert!(pool
            .persist_dhcp_change(&journal, |pool| {
                pool.release_dhcp(mac, low, Instant::now(), None)
                    .then_some(())
            })
            .unwrap()
            .is_some());
        drop(journal);

        let mut pool = IpPool::new_with_tun(&wide, gateway).unwrap();
        let _journal = DhcpJournal::open(directory.path(), "after-resize", &mut pool).unwrap();
        assert!(pool
            .allocate_for_mode("vpn", IpMode::Ipv4, Some(high), None)
            .is_err());
        assert!(pool
            .allocate_for_mode("vpn", IpMode::Ipv4, Some(low), None)
            .is_ok());
    }

    #[test]
    fn unrelated_corrupt_journals_do_not_block_an_ipv4_profile() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        for name in [
            format!("dhcp-{}.json", "a".repeat(64)),
            "dhcp-v4-0a610001-0a6100fe.json".into(),
        ] {
            std::fs::write(directory.path().join(name), "{ damaged").unwrap();
        }
        let config = PoolConfig {
            cidr: "10.96.0.0/24".into(),
            ..Default::default()
        };
        let mut pool = IpPool::new_with_tun(&config, Ipv4Addr::new(10, 96, 0, 1)).unwrap();
        assert!(DhcpJournal::restore_ipv4(directory.path(), "fixture", false, &mut pool).is_ok());
        std::fs::write(
            directory.path().join("dhcp-v4-0a600001-0a60007e.json"),
            "{ damaged",
        )
        .unwrap();
        assert!(DhcpJournal::restore_ipv4(directory.path(), "fixture", false, &mut pool).is_err());
    }

    #[test]
    fn corrupt_own_legacy_journal_stops_allocation_until_a_trusted_scope_exists() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let own = directory.path().join(legacy_journal_name("fixture"));
        std::fs::write(&own, "{ damaged").unwrap();
        let config = PoolConfig {
            cidr: "10.96.0.0/24".into(),
            ..Default::default()
        };
        let gateway = Ipv4Addr::new(10, 96, 0, 1);
        for enabled in [true, false] {
            let mut pool = IpPool::new_with_tun(&config, gateway).unwrap();
            let Err(error) =
                DhcpJournal::restore_ipv4(directory.path(), "fixture", enabled, &mut pool)
            else {
                panic!("unreadable leases for the current profile must refuse startup");
            };
            assert!(error
                .to_string()
                .contains("cannot restore legacy DHCP journal"));
            assert!(
                DhcpJournal::restore_ipv4(directory.path(), "other", enabled, &mut pool).is_ok()
            );
        }

        // A trusted IPv4-scoped journal is authoritative even when it records no holds.
        let entry = directory.path().join("dhcp-v4-0a600001-0a6000fe.json");
        std::fs::write(entry, r#"{"generation":1,"holds":[]}"#).unwrap();
        let mut pool = IpPool::new_with_tun(&config, gateway).unwrap();
        assert!(DhcpJournal::restore_ipv4(directory.path(), "fixture", false, &mut pool).is_ok());
    }

    #[test]
    fn existing_leases_survive_disabling_dhcp_and_legacy_profile_names() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let config = PoolConfig {
            cidr: "10.96.0.0/24".into(),
            ..Default::default()
        };
        let gateway = Ipv4Addr::new(10, 96, 0, 1);
        let address = Ipv4Addr::new(10, 96, 0, 2);
        let mac = [2, 0, 0, 0, 0, 0];
        let old_name = legacy_journal_name("old-profile");
        let legacy = vec![SavedHold {
            address,
            mac: Some(mac),
            expires: SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
                + Duration::from_secs(60),
        }];
        std::fs::write(
            directory.path().join(old_name),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();

        let mut pool = IpPool::new_with_tun(&config, gateway).unwrap();
        let journal = DhcpJournal::restore_ipv4(directory.path(), "new-profile", false, &mut pool)
            .unwrap()
            .unwrap();
        assert_eq!(pool.dhcp_lease(mac).unwrap().0, address);
        assert!(pool
            .allocate_for_mode("vpn", IpMode::Ipv4, Some(address), None)
            .is_err());
        assert!(pool
            .persist_dhcp_change(&journal, |pool| {
                pool.release_dhcp(mac, address, Instant::now(), None)
                    .then_some(())
            })
            .unwrap()
            .is_some());
        drop(journal);

        // The current pool journal takes precedence over the migrated snapshot.
        let mut pool = IpPool::new_with_tun(&config, gateway).unwrap();
        let _journal = DhcpJournal::restore_ipv4(directory.path(), "new-profile", true, &mut pool)
            .unwrap()
            .unwrap();
        assert!(pool
            .allocate_for_mode("vpn", IpMode::Ipv4, Some(address), None)
            .is_ok());
    }

    #[test]
    fn large_dhcp_range_is_sparse_and_assigns_addresses_past_the_old_limit() {
        let gateway = Ipv4Addr::new(10, 96, 0, 1);
        let config = PoolConfig {
            cidr: "10.96.0.0/11".into(),
            ..Default::default()
        };
        let mut pool = IpPool::new_with_tun(&config, gateway).unwrap();
        let range = (u32::from(gateway) + 1)..=u32::from(Ipv4Addr::new(10, 127, 255, 254));
        let tail = Ipv4Addr::from(*range.end());
        let now = Instant::now();
        let held = Duration::from_secs(600);
        let tail_mac = [2, 0, 0, 0, 0, 0];

        assert!(pool.dhcp.by_address.is_empty());
        assert_eq!(
            pool.allocate_dhcp(tail_mac, range.clone(), Some(tail), false, held, now),
            Some(tail)
        );
        for index in 1u16..=2_048 {
            let [high, low] = index.to_be_bytes();
            let mac = [2, 0, 0, 0, high, low];
            assert_eq!(
                pool.allocate_dhcp(mac, range.clone(), None, true, held, now),
                Some(Ipv4Addr::from(*range.start() + u32::from(index) - 1)),
            );
        }
        for offset in 1..=1_000 {
            let renewed_at = now + Duration::from_millis(offset);
            assert_eq!(
                pool.allocate_dhcp(tail_mac, range.clone(), Some(tail), false, held, renewed_at),
                Some(tail)
            );
        }

        assert_eq!(pool.dhcp.by_address.len(), 2_049);
        assert_eq!(pool.dhcp.deadlines.len(), 2_049);
        let vpn = pool
            .allocate_for_mode("vpn", IpMode::Ipv4, None, None)
            .unwrap();
        assert_eq!(vpn.ipv4, Some(Ipv4Addr::from(*range.start() + 2_048)));
        assert_eq!(pool.reap_expired_dhcp(now + held), 2_048);
        assert_eq!(pool.dhcp.by_address.len(), 1);
        assert_eq!(pool.dhcp_lease(tail_mac).unwrap().0, tail);
    }
}
