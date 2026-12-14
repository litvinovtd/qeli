use super::IpPool;
use crate::state_storage::{journal_file::Opened, state_dir::Directory};
use crate::util::{atomic_write_was_published, write_atomic_private, FileLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const JOURNAL_LIMIT: u64 = 64 * 1024 * 1024;

pub(crate) struct DhcpJournal {
    directory: Directory,
    path: PathBuf,
    _lock: FileLock,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedHold {
    address: Ipv4Addr,
    mac: Option<[u8; 6]>,
    expires: Duration,
}

impl DhcpJournal {
    pub(crate) fn open(root: &Path, profile_name: &str, pool: &mut IpPool) -> anyhow::Result<Self> {
        let directory = Directory::open(root)?;
        let digest = Sha256::digest(profile_name.as_bytes());
        let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let name = format!("dhcp-{hash}.json");
        let path = directory.journal_path(&name)?;
        let lock =
            FileLock::acquire_timeout_owned(&path, Duration::from_secs(5), directory.owner())?;
        directory.verify()?;
        if let Some(file) = Opened::open(&path, JOURNAL_LIMIT)? {
            let entries = serde_json::from_slice::<Vec<SavedHold>>(&file.read()?)?;
            pool.restore_dhcp(
                entries,
                SystemTime::now().duration_since(UNIX_EPOCH)?,
                Instant::now(),
            )?;
        }
        Ok(Self {
            directory,
            path,
            _lock: lock,
        })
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
        let bytes = serde_json::to_vec(&entries)?;
        anyhow::ensure!(
            bytes.len() as u64 <= JOURNAL_LIMIT,
            "DHCP lease journal exceeds its size limit"
        );
        write_atomic_private(&self.path, &bytes)
    }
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

impl IpPool {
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
        self.dhcp = leases;
        Ok(())
    }

    // Keep the pool locked through publication so DHCP and VPN allocation observe the
    // same state. After a successful rename, keep the published holds even if fsync fails.
    pub(crate) fn persist_dhcp_change<T>(
        &mut self,
        journal: &DhcpJournal,
        change: impl FnOnce(&mut IpPool) -> Option<T>,
    ) -> anyhow::Result<Option<T>> {
        let previous = self.dhcp.clone();
        let changed = change(self);
        if changed.is_some() {
            if let Err(error) = journal.save(&self.dhcp) {
                if !atomic_write_was_published(&error) {
                    self.dhcp = previous;
                }
                return Err(error.context("Persisting DHCP lease state"));
            }
        }
        Ok(changed)
    }

    pub(crate) fn reap_expired_dhcp(&mut self, now: Instant) -> usize {
        let mut leases = 0;
        while let Some(&(expires, address)) = self.dhcp.deadlines.first() {
            if expires > now {
                break;
            }
            leases += usize::from(self.dhcp.by_address[&address].mac.is_some());
            self.dhcp.remove_hold(address);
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
            self.dhcp.set_hold(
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
            self.dhcp.next = address.checked_add(1);
            address
        } else {
            return None;
        };
        self.dhcp.by_mac.insert(mac, address);
        self.dhcp.set_hold(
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
            self.dhcp.by_mac.remove(&mac);
            self.dhcp.set_hold(
                address,
                Hold {
                    mac: None,
                    expires: now + duration,
                    committed: true,
                },
            );
        } else {
            self.dhcp.remove_hold(address);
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
