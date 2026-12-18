use crate::config::server::{IpMode, Ipv6PoolConfig, PoolConfig};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

mod dhcp;
pub(crate) use dhcp::DhcpJournal;

enum Candidate<A> {
    Existing(A),
    Fixed(A),
    Released { address: A, index: usize },
    Fresh(A),
}

#[derive(Clone)]
pub struct IpPool {
    pub start_ip: u32,
    pub end_ip: u32,
    pub excluded: HashSet<u32>,
    static_reservations: HashMap<String, u32>,
    /// `pool.reservation.<user>` addresses: skipped by dynamic allocation, but assignable
    /// by `allocate_fixed` to the user they belong to (see `IpPool::new_with_tun`).
    reserved: HashSet<u32>,
    allocated: HashMap<u32, String>,
    dhcp: Arc<dhcp::DhcpLeases>,
    dhcp_before_write: Option<Arc<dhcp::DhcpLeases>>,
    user_allocations: HashMap<String, u32>,
    /// Reuse stack of released addresses — popped before scanning fresh ground, so
    /// a release/allocate churn stays O(1) and the pool stays compact.
    freed: Vec<u32>,
    /// Deduplicate pending reuse entries under fixed and DHCP lease churn.
    freed_set: HashSet<u32>,
    /// Next never-yet-tried address (u64 so an `end_ip` of 255.255.255.254 can't
    /// overflow). Replaces the old O(range) rescan-from-`start_ip` on every
    /// allocate; released addresses come back via `freed`, not by rewinding this.
    cursor: u64,
    ipv6: Option<Ipv6Pool>,
}

/// Sparse IPv6 allocator. A `/64` is never expanded: only exclusions, reservations and live
/// leases occupy memory, while `cursor` advances over the `u128` host space.
#[derive(Clone)]
pub struct Ipv6Pool {
    network: u128,
    prefix: u8,
    end: u128,
    excluded: HashSet<u128>,
    reserved: HashSet<u128>,
    static_reservations: HashMap<String, u128>,
    allocated: HashMap<u128, String>,
    user_allocations: HashMap<String, u128>,
    freed: Vec<u128>,
    /// Deduplicate pending reuse entries under fixed and DHCP lease churn.
    freed_set: HashSet<u128>,
    cursor: Option<u128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignedAddresses {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reservations {
    pub ipv4: HashMap<String, u32>,
    pub ipv6: HashMap<String, u128>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AddressAllocationError {
    #[error("IPv4 address pool is exhausted")]
    Ipv4Exhausted,
    #[error("fixed IPv4 address {0} is outside the pool or excluded")]
    InvalidFixedIpv4(Ipv4Addr),
    #[error("fixed IPv4 address {0} is held by DHCP or under conflict quarantine")]
    DhcpHeldIpv4(Ipv4Addr),
    #[error("IPv6 address pool is not configured")]
    Ipv6Unavailable,
    #[error("IPv6 address pool is exhausted")]
    Ipv6Exhausted,
    #[error("fixed IPv6 address {0} is outside the pool or excluded")]
    InvalidFixedIpv6(Ipv6Addr),
}

impl Ipv6Pool {
    pub fn new(config: &Ipv6PoolConfig, tun_address: Ipv6Addr) -> anyhow::Result<Self> {
        let subnet =
            crate::config::server::ipv6_pool_subnet(&config.cidr).map_err(anyhow::Error::msg)?;
        let network = u128::from(subnet.network);
        let host_mask = if subnet.prefix == 0 {
            u128::MAX
        } else {
            u128::MAX >> subnet.prefix
        };
        let end = network | host_mask;
        let tun = u128::from(tun_address);
        if !subnet.contains_assignable(tun_address) {
            anyhow::bail!(
                "tun.ipv6_address {} is not an assignable host inside pool.ipv6.cidr {}",
                tun_address,
                config.cidr
            );
        }

        let mut excluded = HashSet::new();
        excluded.insert(network); // subnet-router anycast
        excluded.insert(tun);
        for value in &config.exclude {
            let address: Ipv6Addr = value.parse().map_err(|_| {
                anyhow::anyhow!("pool.ipv6.exclude contains invalid IPv6 address '{value}'")
            })?;
            let raw = u128::from(address);
            if raw < network || raw > end {
                anyhow::bail!(
                    "pool.ipv6.exclude address {address} is outside {}",
                    config.cidr
                );
            }
            excluded.insert(raw);
        }

        let mut reserved = HashSet::new();
        let mut static_reservations = HashMap::new();
        for (username, value) in &config.static_reservations {
            let address: Ipv6Addr = value.parse().map_err(|_| {
                anyhow::anyhow!(
                    "pool.ipv6.reservation.{username} contains invalid IPv6 address '{value}'"
                )
            })?;
            let raw = u128::from(address);
            if raw <= network || raw > end || excluded.contains(&raw) {
                anyhow::bail!(
                    "pool.ipv6.reservation.{username} = {address} is not assignable in {}",
                    config.cidr
                );
            }
            if !reserved.insert(raw) {
                anyhow::bail!("duplicate IPv6 reservation for {address}");
            }
            static_reservations.insert(username.clone(), raw);
        }

        Ok(Self {
            network,
            prefix: subnet.prefix,
            end,
            excluded,
            reserved,
            static_reservations,
            allocated: HashMap::new(),
            user_allocations: HashMap::new(),
            freed: Vec::new(),
            freed_set: HashSet::new(),
            cursor: network.checked_add(1),
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    fn select_address(
        &self,
        key: &str,
        fixed: Option<Ipv6Addr>,
    ) -> Result<Candidate<u128>, AddressAllocationError> {
        if fixed.is_none() {
            if let Some(&address) = self.user_allocations.get(key) {
                return Ok(Candidate::Existing(address));
            }
        }
        let fixed = fixed.or_else(|| {
            self.static_reservations
                .get(key)
                .copied()
                .map(Ipv6Addr::from)
        });
        if let Some(address) = fixed {
            let value = u128::from(address);
            if value <= self.network || value > self.end || self.excluded.contains(&value) {
                return Err(AddressAllocationError::InvalidFixedIpv6(address));
            }
            return Ok(Candidate::Fixed(value));
        }
        let available = |value: &u128| {
            !self.excluded.contains(value)
                && !self.reserved.contains(value)
                && !self.allocated.contains_key(value)
        };
        if let Some((index, &address)) = self
            .freed
            .iter()
            .enumerate()
            .rev()
            .find(|(_, value)| available(value))
        {
            return Ok(Candidate::Released { address, index });
        }
        self.cursor
            .and_then(|start| (start..=self.end).find(available))
            .map(Candidate::Fresh)
            .ok_or(AddressAllocationError::Ipv6Exhausted)
    }

    fn commit(&mut self, key: &str, candidate: Candidate<u128>) -> Ipv6Addr {
        let address = match candidate {
            Candidate::Existing(address) => return Ipv6Addr::from(address),
            Candidate::Fixed(address) => address,
            Candidate::Released { address, index } => {
                for value in self.freed.drain(index..) {
                    self.freed_set.remove(&value);
                }
                address
            }
            Candidate::Fresh(address) => {
                self.freed.clear();
                self.freed_set.clear();
                self.cursor = (address < self.end).then(|| address + 1);
                address
            }
        };
        if self.user_allocations.get(key) != Some(&address) {
            self.release(key);
            if let Some(previous_owner) = self.allocated.insert(address, key.to_owned()) {
                self.user_allocations.remove(&previous_owner);
            }
            self.user_allocations.insert(key.to_owned(), address);
        }
        Ipv6Addr::from(address)
    }

    #[cfg(test)]
    fn allocate(&mut self, key: &str) -> Option<Ipv6Addr> {
        let candidate = self.select_address(key, None).ok()?;
        Some(self.commit(key, candidate))
    }

    #[cfg(test)]
    fn allocate_fixed(&mut self, key: &str, address: Ipv6Addr) -> Option<Ipv6Addr> {
        let candidate = self.select_address(key, Some(address)).ok()?;
        Some(self.commit(key, candidate))
    }

    pub fn release(&mut self, key: &str) {
        if let Some(value) = self.user_allocations.remove(key) {
            self.allocated.remove(&value);
            self.remember_freed(value);
        }
    }

    fn remember_freed(&mut self, value: u128) {
        // Reserved addresses cannot be dynamically reused. Fixed/range assignment does
        // not consume the stack: retain just one entry until a dynamic pop rechecks it.
        if !self.reserved.contains(&value) && self.freed_set.insert(value) {
            self.freed.push(value);
        }
    }

    #[cfg(test)]
    pub fn get_ip_by_username(&self, key: &str) -> Option<Ipv6Addr> {
        self.user_allocations.get(key).copied().map(Ipv6Addr::from)
    }
}

impl IpPool {
    pub(crate) fn reservations(&self) -> Reservations {
        Reservations {
            ipv4: self.static_reservations.clone(),
            ipv6: self
                .ipv6
                .as_ref()
                .map(|pool| pool.static_reservations.clone())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn reservation(&self, user: &str) -> AssignedAddresses {
        AssignedAddresses {
            ipv4: self
                .static_reservations
                .get(user)
                .copied()
                .map(Ipv4Addr::from),
            ipv6: self
                .ipv6
                .as_ref()
                .and_then(|pool| pool.static_reservations.get(user))
                .copied()
                .map(Ipv6Addr::from),
        }
    }

    pub(crate) fn reserved_for_another_user(&self, user: &str, fixed: AssignedAddresses) -> bool {
        fixed.ipv4.is_some_and(|ip| {
            let value = u32::from(ip);
            self.reserved.contains(&value) && self.static_reservations.get(user) != Some(&value)
        }) || self
            .ipv6
            .as_ref()
            .zip(fixed.ipv6)
            .is_some_and(|(pool, ip)| {
                let value = u128::from(ip);
                pool.reserved.contains(&value) && pool.static_reservations.get(user) != Some(&value)
            })
    }

    /// Validate new claims under the allocator lock. An existing lease for this
    /// login is compatible, but a lease for another login must never be evicted.
    pub(crate) fn validate_reservation_update(
        &self,
        user: &str,
        next: &Reservations,
        owns_lease: impl Fn(std::net::IpAddr, &str) -> bool,
        now: Instant,
    ) -> anyhow::Result<()> {
        if let Some(&value) = next
            .ipv4
            .get(user)
            .filter(|v| self.static_reservations.get(user) != Some(*v))
        {
            let address = Ipv4Addr::from(value);
            anyhow::ensure!(
                !self.dhcp_held_at(value, now),
                "IP address {address} is held by DHCP"
            );
            anyhow::ensure!(
                self.allocated
                    .get(&value)
                    .is_none_or(|key| owns_lease(address.into(), key)),
                "IP address {address} is in use by another VPN session"
            );
        }
        if let Some(pool) = &self.ipv6 {
            if let Some(&value) = next
                .ipv6
                .get(user)
                .filter(|v| pool.static_reservations.get(user) != Some(*v))
            {
                let address = Ipv6Addr::from(value);
                anyhow::ensure!(
                    pool.allocated
                        .get(&value)
                        .is_none_or(|key| owns_lease(address.into(), key)),
                    "IP address {address} is in use by another VPN session"
                );
            }
        }
        Ok(())
    }

    /// Install validated tables without touching existing lease ownership.
    /// A removed reservation may be behind the allocator cursor.
    pub(crate) fn replace_reservations(&mut self, next: Reservations) {
        let previous = std::mem::replace(&mut self.reserved, next.ipv4.values().copied().collect());
        self.static_reservations = next.ipv4;
        for value in previous {
            if self.ipv4_available(value) {
                self.remember_freed(value);
            }
        }
        if let Some(pool) = &mut self.ipv6 {
            let previous =
                std::mem::replace(&mut pool.reserved, next.ipv6.values().copied().collect());
            pool.static_reservations = next.ipv6;
            for value in previous {
                if !pool.allocated.contains_key(&value) && !pool.excluded.contains(&value) {
                    pool.remember_freed(value);
                }
            }
        }
    }

    #[cfg(test)]
    pub fn new(config: &PoolConfig) -> anyhow::Result<Self> {
        let (network, _) = parse_cidr(&config.cidr)?;
        Self::new_with_tun(config, ip_from_u32(network | 1))
    }

    /// Build the client-address allocator around the actual server-side TUN address.
    /// `tun.address` is allowed to be any usable host in `pool.cidr`; it must therefore be
    /// excluded explicitly instead of assuming that the server always owns network + 1.
    pub fn new_with_tun(config: &PoolConfig, tun_address: Ipv4Addr) -> anyhow::Result<Self> {
        let (network, subnet_mask) = parse_cidr(&config.cidr)?;

        if subnet_mask > 30 {
            anyhow::bail!(
                "subnet mask /{} is too small for IP pool (minimum /30)",
                subnet_mask
            );
        }

        let total_ips = 1u32
            .checked_shl((32 - subnet_mask) as u32)
            .ok_or_else(|| anyhow::anyhow!("invalid subnet mask"))?;

        let start_ip = network | 1;
        let end_ip = network | total_ips.saturating_sub(2);

        let tun_ip = u32_from_ip(tun_address);
        if tun_ip < start_ip || tun_ip > end_ip {
            anyhow::bail!(
                "tun.address {} is not a usable host inside pool.cidr {}",
                tun_address,
                config.cidr
            );
        }

        let mut excluded = HashSet::new();
        excluded.insert(network);
        excluded.insert(network | (total_ips - 1));

        for ip_str in &config.exclude {
            match ip_str.parse::<Ipv4Addr>() {
                Ok(ip) => {
                    excluded.insert(u32_from_ip(ip));
                }
                // Silently dropping a typo'd entry means the address the admin meant to
                // keep free stays allocatable, with nothing anywhere to say why.
                Err(_) => log::warn!(
                    "pool.exclude: '{}' is not a valid IPv4 address — entry ignored",
                    ip_str
                ),
            }
        }

        excluded.insert(tun_ip);

        // A configured reservation is a contract, not a preference. Refuse invalid,
        // unusable and duplicate values at pool construction so check-config/startup never
        // report success for an address that will later turn into a dynamic lease.
        let mut configured_reservations: HashMap<u32, &str> = HashMap::new();
        let mut reserved = HashSet::new();
        let mut static_reservations = HashMap::new();
        for (username, raw) in &config.static_reservations {
            let address = raw.parse::<Ipv4Addr>().map_err(|error| {
                anyhow::anyhow!(
                    "pool.reservation.{username} = '{raw}' is not a valid IPv4 address: {error}"
                )
            })?;
            let value = u32_from_ip(address);
            if value < start_ip || value > end_ip || excluded.contains(&value) {
                anyhow::bail!(
                    "pool.reservation.{username} = {address} is not assignable in {} \
                     (outside the usable range, the server TUN address, or pool.exclude)",
                    config.cidr
                );
            }
            if let Some(other) = configured_reservations.insert(value, username.as_str()) {
                anyhow::bail!(
                    "pool.reservation.{other} and pool.reservation.{username} both use {address}"
                );
            }
            reserved.insert(value);
            static_reservations.insert(username.clone(), value);
        }

        Ok(IpPool {
            start_ip,
            end_ip,
            excluded,
            reserved,
            static_reservations,
            allocated: HashMap::new(),
            dhcp: Default::default(),
            dhcp_before_write: None,
            user_allocations: HashMap::new(),
            freed: Vec::new(),
            freed_set: HashSet::new(),
            cursor: start_ip as u64,
            ipv6: None,
        })
    }

    /// Build a genuinely IPv6-only allocator. Legacy IPv4 fields are deliberately not parsed:
    /// `tun.address` and `pool.cidr` are inactive in this mode and must not be shadow
    /// prerequisites for starting an IPv6 profile.
    pub fn new_ipv6_only(config: &Ipv6PoolConfig, tun_address: Ipv6Addr) -> anyhow::Result<Self> {
        Ok(Self {
            start_ip: 0,
            end_ip: 0,
            excluded: HashSet::new(),
            reserved: HashSet::new(),
            static_reservations: HashMap::new(),
            allocated: HashMap::new(),
            dhcp: Default::default(),
            dhcp_before_write: None,
            user_allocations: HashMap::new(),
            freed: Vec::new(),
            freed_set: HashSet::new(),
            cursor: 0,
            ipv6: Some(Ipv6Pool::new(config, tun_address)?),
        })
    }

    pub fn enable_ipv6(
        &mut self,
        config: &Ipv6PoolConfig,
        tun_address: Ipv6Addr,
    ) -> anyhow::Result<()> {
        self.ipv6 = Some(Ipv6Pool::new(config, tun_address)?);
        Ok(())
    }

    pub fn ipv6_prefix(&self) -> Option<u8> {
        self.ipv6.as_ref().map(Ipv6Pool::prefix)
    }

    #[cfg(test)]
    pub fn allocate_ipv6(&mut self, key: &str) -> Option<Ipv6Addr> {
        self.ipv6.as_mut()?.allocate(key)
    }

    #[cfg(test)]
    pub fn get_ipv6_by_username(&self, key: &str) -> Option<Ipv6Addr> {
        self.ipv6.as_ref()?.get_ip_by_username(key)
    }

    /// Select both addresses before changing either family's allocation, under
    /// the caller's single pool lock. Failed selection leaves existing VPN
    /// leases, cursors and reuse order intact.
    pub fn allocate_for_mode(
        &mut self,
        key: &str,
        mode: IpMode,
        fixed_ipv4: Option<Ipv4Addr>,
        fixed_ipv6: Option<Ipv6Addr>,
    ) -> Result<AssignedAddresses, AddressAllocationError> {
        self.reap_expired_dhcp(Instant::now());
        let ipv4 = match mode {
            IpMode::Ipv4 | IpMode::Dual => Some(self.select_address(key, fixed_ipv4)?),
            IpMode::Ipv6 => None,
        };
        let ipv6 = match mode {
            IpMode::Ipv6 | IpMode::Dual => Some(
                self.ipv6
                    .as_ref()
                    .ok_or(AddressAllocationError::Ipv6Unavailable)?
                    .select_address(key, fixed_ipv6)?,
            ),
            IpMode::Ipv4 => None,
        };
        let ipv4 = if let Some(candidate) = ipv4 {
            Some(self.commit(key, candidate))
        } else {
            self.release_ipv4(key);
            None
        };
        let ipv6 = self.ipv6.as_mut().and_then(|pool| {
            if let Some(candidate) = ipv6 {
                Some(pool.commit(key, candidate))
            } else {
                pool.release(key);
                None
            }
        });
        Ok(AssignedAddresses { ipv4, ipv6 })
    }

    fn select_address(
        &self,
        key: &str,
        fixed: Option<Ipv4Addr>,
    ) -> Result<Candidate<u32>, AddressAllocationError> {
        if fixed.is_none() {
            if let Some(&address) = self.user_allocations.get(key) {
                return Ok(Candidate::Existing(address));
            }
        }
        // The AUTH paths resolve reservations by username up front. This lookup
        // also handles older clients whose device key is the username itself.
        let fixed = fixed.or_else(|| {
            self.static_reservations
                .get(key)
                .copied()
                .map(Ipv4Addr::from)
        });
        if let Some(address) = fixed {
            let value = u32::from(address);
            if !(self.start_ip..=self.end_ip).contains(&value) || self.excluded.contains(&value) {
                return Err(AddressAllocationError::InvalidFixedIpv4(address));
            }
            if self.dhcp_held(value) {
                return Err(AddressAllocationError::DhcpHeldIpv4(address));
            }
            return Ok(Candidate::Fixed(value));
        }
        if let Some((index, &address)) = self
            .freed
            .iter()
            .enumerate()
            .rev()
            .find(|(_, value)| self.ipv4_available(**value))
        {
            return Ok(Candidate::Released { address, index });
        }
        (self.cursor..=u64::from(self.end_ip))
            .map(|value| value as u32)
            .find(|&value| self.ipv4_available(value))
            .map(Candidate::Fresh)
            .ok_or(AddressAllocationError::Ipv4Exhausted)
    }

    fn ipv4_available(&self, value: u32) -> bool {
        !self.excluded.contains(&value)
            && !self.reserved.contains(&value)
            && !self.allocated.contains_key(&value)
            && !self.dhcp_held(value)
    }

    fn commit(&mut self, key: &str, candidate: Candidate<u32>) -> Ipv4Addr {
        let address = match candidate {
            Candidate::Existing(address) => return Ipv4Addr::from(address),
            Candidate::Fixed(address) => address,
            Candidate::Released { address, index } => {
                for value in self.freed.drain(index..) {
                    self.freed_set.remove(&value);
                }
                address
            }
            Candidate::Fresh(address) => {
                self.freed.clear();
                self.freed_set.clear();
                self.cursor = u64::from(address) + 1;
                address
            }
        };
        if self.user_allocations.get(key) != Some(&address) {
            self.release_ipv4(key);
            // VPN admission retires the previous VPN session before reassigning
            // a fixed address. DHCP leases use their own protected ownership.
            if let Some(previous_owner) = self.allocated.insert(address, key.to_owned()) {
                self.user_allocations.remove(&previous_owner);
            }
            self.user_allocations.insert(key.to_owned(), address);
        }
        Ipv4Addr::from(address)
    }

    #[cfg(test)]
    pub fn allocate(&mut self, key: &str) -> Option<Ipv4Addr> {
        let candidate = self.select_address(key, None).ok()?;
        Some(self.commit(key, candidate))
    }

    #[cfg(test)]
    pub fn allocate_fixed(&mut self, key: &str, address: Ipv4Addr) -> Option<Ipv4Addr> {
        let candidate = self.select_address(key, Some(address)).ok()?;
        Some(self.commit(key, candidate))
    }

    pub fn release(&mut self, username: &str) {
        self.release_ipv4(username);
        if let Some(ipv6) = &mut self.ipv6 {
            ipv6.release(username);
        }
    }

    fn release_ipv4(&mut self, username: &str) {
        if let Some(ip_val) = self.user_allocations.remove(username) {
            self.allocated.remove(&ip_val);
            // Offer it back to the next allocate (re-checked against excluded/allocated
            // on pop, so a stale entry is harmless).
            self.remember_freed(ip_val);
        }
    }

    fn remember_freed(&mut self, value: u32) {
        // Reserved addresses cannot be dynamically reused. Fixed/range assignment does
        // not consume the stack: retain just one entry until a dynamic pop rechecks it.
        if !self.reserved.contains(&value) && self.freed_set.insert(value) {
            self.freed.push(value);
        }
    }

    #[cfg(test)]
    pub fn get_ip_by_username(&self, username: &str) -> Option<Ipv4Addr> {
        self.user_allocations.get(username).map(|&v| ip_from_u32(v))
    }
}

pub fn parse_cidr(cidr: &str) -> anyhow::Result<(u32, u8)> {
    let subnet = crate::config::server::pool_subnet(cidr).map_err(anyhow::Error::msg)?;
    Ok((u32::from(subnet.network), subnet.prefix))
}

pub fn u32_from_ip(ip: Ipv4Addr) -> u32 {
    let octets = ip.octets();
    (octets[0] as u32) << 24 | (octets[1] as u32) << 16 | (octets[2] as u32) << 8 | octets[3] as u32
}

pub fn ip_from_u32(val: u32) -> Ipv4Addr {
    Ipv4Addr::new(
        (val >> 24) as u8,
        (val >> 16) as u8,
        (val >> 8) as u8,
        val as u8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    fn pool_config(cidr: &str) -> PoolConfig {
        PoolConfig {
            cidr: cidr.into(),
            exclude: Vec::new(),
            static_reservations: HashMap::new(),
            ipv6: Default::default(),
        }
    }

    fn ipv6_config(cidr: &str) -> Ipv6PoolConfig {
        Ipv6PoolConfig {
            cidr: cidr.into(),
            exclude: Vec::new(),
            static_reservations: HashMap::new(),
        }
    }

    #[test]
    fn reservation_update_keeps_both_live_leases_and_changes_the_next_assignment() {
        let mut pool = IpPool::new(&pool_config("10.75.0.0/29")).unwrap();
        pool.enable_ipv6(&ipv6_config("fd42:75::/64"), "fd42:75::1".parse().unwrap())
            .unwrap();
        let old = pool
            .allocate_for_mode("alice|device", IpMode::Dual, None, None)
            .unwrap();
        let next4 = "10.75.0.3".parse::<Ipv4Addr>().unwrap();
        let next6 = "fd42:75::3".parse::<Ipv6Addr>().unwrap();
        let mut tables = pool.reservations();
        tables.ipv4.insert("alice".into(), next4.into());
        tables.ipv6.insert("alice".into(), next6.into());
        pool.validate_reservation_update("alice", &tables, |_, _| false, Instant::now())
            .unwrap();
        pool.replace_reservations(tables);
        assert_eq!(pool.get_ip_by_username("alice|device"), old.ipv4);
        assert_eq!(pool.get_ipv6_by_username("alice|device"), old.ipv6);
        let other = pool
            .allocate_for_mode("bob", IpMode::Dual, None, None)
            .unwrap();
        assert_ne!(other.ipv4, Some(next4));
        assert_ne!(other.ipv6, Some(next6));
        assert!(pool.reserved_for_another_user("bob", pool.reservation("alice")));
        pool.release("alice|device");
        let fixed = pool.reservation("alice");
        assert_eq!(
            pool.allocate_for_mode("alice|device", IpMode::Dual, fixed.ipv4, fixed.ipv6)
                .unwrap(),
            fixed
        );
        pool.release("alice|device");
        pool.replace_reservations(Reservations::default());
        assert!(pool.freed.contains(&u32::from(next4)));
        assert!(pool
            .ipv6
            .as_ref()
            .unwrap()
            .freed
            .contains(&u128::from(next6)));
    }

    #[test]
    fn reservation_update_rejects_live_vpn_holders_and_dhcp_offers_or_leases() {
        let now = Instant::now();
        for offer in [true, false] {
            let mut pool = IpPool::new(&pool_config("10.75.0.0/29")).unwrap();
            pool.enable_ipv6(&ipv6_config("fd42:75::/64"), "fd42:75::1".parse().unwrap())
                .unwrap();
            let dhcp = "10.75.0.4".parse::<Ipv4Addr>().unwrap();
            let range = u32::from(dhcp)..=u32::from(dhcp);
            let mac = [2, 0, 0, 0, 0, 1];
            let lifetime = Duration::from_secs(30);
            assert_eq!(
                pool.allocate_dhcp(mac, range, Some(dhcp), offer, lifetime, now),
                Some(dhcp)
            );
            let live = pool
                .allocate_for_mode("bob|device", IpMode::Dual, None, None)
                .unwrap();
            let before = pool.reservations();
            let mut next = before.clone();
            next.ipv4.insert("alice".into(), dhcp.into());
            next.ipv6.insert("alice".into(), live.ipv6.unwrap().into());
            let error = pool
                .validate_reservation_update("alice", &next, |_, _| false, now)
                .unwrap_err();
            assert!(error.to_string().contains("DHCP"));
            let error = pool
                .validate_reservation_update("alice", &next, |_, _| false, now + lifetime)
                .unwrap_err();
            assert!(error.to_string().contains("VPN session"));
            next.ipv4.insert("alice".into(), live.ipv4.unwrap().into());
            assert!(pool
                .validate_reservation_update("alice", &next, |_, _| false, now)
                .is_err());
            assert_eq!(pool.reservations(), before);
            assert_eq!(pool.get_ip_by_username("bob|device"), live.ipv4);
            assert_eq!(pool.get_ipv6_by_username("bob|device"), live.ipv6);
            assert_eq!(pool.dhcp_lease(mac).unwrap().0, dhcp);
        }
    }

    #[test]
    fn fixed_and_range_churn_bounds_ipv4_reuse_entries() {
        let mut config = pool_config("10.75.0.0/29");
        config
            .static_reservations
            .insert("reserved".into(), "10.75.0.6".into());
        let mut pool = IpPool::new(&config).unwrap();
        let fixed: Ipv4Addr = "10.75.0.2".parse().unwrap();
        let reserved: Ipv4Addr = "10.75.0.6".parse().unwrap();
        let address: Ipv4Addr = "10.75.0.4".parse().unwrap();
        let range = u32::from(address)..=u32::from(address);
        let mac = [2, 0, 0, 0, 0, 1];
        let now = Instant::now();
        for _ in 0..10_000 {
            assert_eq!(pool.allocate_fixed("fixed", fixed), Some(fixed));
            pool.release("fixed");
            assert_eq!(pool.allocate_fixed("reserved", reserved), Some(reserved));
            pool.release("reserved");
            assert_eq!(
                pool.allocate_dhcp(mac, range.clone(), None, true, Duration::from_secs(30), now),
                Some(address),
            );
            assert!(pool.release_dhcp(mac, address, now, None));
        }
        assert!(pool.user_allocations.is_empty());
        assert_eq!(pool.freed.len(), 2);
        assert_eq!(pool.freed_set.len(), 2);
        assert!(!pool.freed_set.contains(&u32::from(reserved)));
        assert_eq!(pool.allocate_fixed("fixed", fixed), Some(fixed));
        let addresses: HashSet<_> = (0..3)
            .map(|i| pool.allocate(&format!("dynamic-{i}")).unwrap())
            .collect();
        assert_eq!(addresses.len(), 3);
        assert!(!addresses.contains(&fixed));
        assert!(!addresses.contains(&reserved));
        assert_eq!(pool.allocate("overflow"), None);
        assert!(pool.freed.is_empty() && pool.freed_set.is_empty());
        pool.release("fixed");
        assert_eq!(pool.allocate("reused"), Some(fixed));
    }

    #[test]
    fn fixed_churn_bounds_ipv6_reuse_entries() {
        let mut config = ipv6_config("fd75::/125");
        config
            .static_reservations
            .insert("reserved".into(), "fd75::7".into());
        let mut pool = Ipv6Pool::new(&config, "fd75::1".parse().unwrap()).unwrap();
        let fixed: Ipv6Addr = "fd75::2".parse().unwrap();
        let reserved: Ipv6Addr = "fd75::7".parse().unwrap();
        for _ in 0..10_000 {
            assert_eq!(pool.allocate_fixed("fixed", fixed), Some(fixed));
            pool.release("fixed");
            assert_eq!(pool.allocate_fixed("reserved", reserved), Some(reserved));
            pool.release("reserved");
        }
        assert!(pool.user_allocations.is_empty());
        assert_eq!(pool.freed.len(), 1);
        assert_eq!(pool.freed_set.len(), 1);
        assert_eq!(pool.allocate_fixed("fixed", fixed), Some(fixed));
        let addresses: HashSet<_> = (0..4)
            .map(|i| pool.allocate(&format!("dynamic-{i}")).unwrap())
            .collect();
        assert_eq!(addresses.len(), 4);
        assert!(!addresses.contains(&fixed));
        assert!(!addresses.contains(&reserved));
        assert_eq!(pool.allocate("overflow"), None);
        assert!(pool.freed.is_empty() && pool.freed_set.is_empty());
        pool.release("fixed");
        assert_eq!(pool.allocate("reused"), Some(fixed));
    }

    #[test]
    fn ipv6_64_allocator_is_sparse_distinct_and_idempotent() {
        let mut pool = Ipv6Pool::new(
            &ipv6_config("fd42:1234:5678::/64"),
            "fd42:1234:5678::1".parse().unwrap(),
        )
        .unwrap();
        let alice = pool.allocate("alice").unwrap();
        let bob = pool.allocate("bob").unwrap();
        assert_eq!(alice, "fd42:1234:5678::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!(pool.allocate("alice"), Some(alice));
        assert_ne!(alice, bob);
        assert_eq!(pool.allocated.len(), 2);
        assert_eq!(pool.user_allocations.len(), 2);
    }

    #[test]
    fn ipv6_release_reuses_address_without_enumerating_pool() {
        let mut pool =
            Ipv6Pool::new(&ipv6_config("fd42::/64"), "fd42::1".parse().unwrap()).unwrap();
        let first = pool.allocate("alice").unwrap();
        pool.release("alice");
        assert_eq!(pool.allocate("bob"), Some(first));
    }

    #[test]
    fn ipv6_reservation_is_assignable_only_explicitly() {
        let mut config = ipv6_config("fd42::/120");
        config
            .static_reservations
            .insert("alice".into(), "fd42::77".into());
        let mut pool = Ipv6Pool::new(&config, "fd42::1".parse().unwrap()).expect("valid IPv6 pool");
        let reserved = "fd42::77".parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            pool.allocate_fixed("alice-device", reserved),
            Some(reserved)
        );
        for index in 0..32 {
            assert_ne!(pool.allocate(&format!("user-{index}")).unwrap(), reserved);
        }
    }

    #[test]
    fn ipv6_126_exhaustion_reserves_anycast_and_gateway() {
        let mut pool =
            Ipv6Pool::new(&ipv6_config("fd42::/126"), "fd42::1".parse().unwrap()).unwrap();
        assert_eq!(pool.allocate("a"), Some("fd42::2".parse().unwrap()));
        assert_eq!(pool.allocate("b"), Some("fd42::3".parse().unwrap()));
        assert_eq!(pool.allocate("c"), None);
    }

    #[test]
    fn dual_allocation_rolls_back_ipv4_when_ipv6_is_exhausted() {
        let mut pool =
            IpPool::new_with_tun(&pool_config("10.8.0.0/29"), "10.8.0.1".parse().unwrap()).unwrap();
        pool.enable_ipv6(&ipv6_config("fd42::/126"), "fd42::1".parse().unwrap())
            .unwrap();
        assert!(pool.allocate_ipv6("v6-a").is_some());
        assert!(pool.allocate_ipv6("v6-b").is_some());

        assert_eq!(
            pool.allocate_for_mode("dual", IpMode::Dual, None, None),
            Err(AddressAllocationError::Ipv6Exhausted)
        );
        assert_eq!(pool.get_ip_by_username("dual"), None);
        assert_eq!(pool.get_ipv6_by_username("dual"), None);
        assert_eq!(
            pool.allocate("next"),
            Some("10.8.0.2".parse::<Ipv4Addr>().unwrap())
        );
    }

    #[test]
    fn invalid_fixed_addresses_never_fall_back_to_dynamic() {
        let mut pool =
            IpPool::new_with_tun(&pool_config("10.8.0.0/29"), "10.8.0.1".parse().unwrap()).unwrap();
        pool.enable_ipv6(&ipv6_config("fd42::/126"), "fd42::1".parse().unwrap())
            .unwrap();

        let bad_ipv4 = "10.99.0.7".parse().unwrap();
        assert_eq!(
            pool.allocate_for_mode("bad-v4", IpMode::Ipv4, Some(bad_ipv4), None),
            Err(AddressAllocationError::InvalidFixedIpv4(bad_ipv4))
        );
        assert_eq!(pool.get_ip_by_username("bad-v4"), None);
        assert_eq!(
            pool.allocate("after-v4"),
            Some("10.8.0.2".parse().unwrap()),
            "the failed fixed request must not consume a dynamic lease"
        );

        let bad_ipv6 = "fd99::7".parse().unwrap();
        assert_eq!(
            pool.allocate_for_mode("bad-v6", IpMode::Dual, None, Some(bad_ipv6)),
            Err(AddressAllocationError::InvalidFixedIpv6(bad_ipv6))
        );
        assert_eq!(pool.get_ip_by_username("bad-v6"), None);
        assert_eq!(pool.get_ipv6_by_username("bad-v6"), None);
        assert_eq!(
            pool.allocate("after-v6"),
            Some("10.8.0.3".parse().unwrap()),
            "a failed dual-stack transaction must roll its IPv4 lease back"
        );
    }

    #[test]
    fn failed_mode_upgrade_can_release_the_restored_old_lease() {
        let mut pool =
            IpPool::new_with_tun(&pool_config("10.8.0.0/29"), "10.8.0.1".parse().unwrap()).unwrap();
        pool.enable_ipv6(&ipv6_config("fd42::/126"), "fd42::1".parse().unwrap())
            .unwrap();
        let old = pool
            .allocate_for_mode("device", IpMode::Ipv4, None, None)
            .unwrap();
        assert!(old.ipv4.is_some());
        assert!(pool.allocate_ipv6("v6-a").is_some());
        assert!(pool.allocate_ipv6("v6-b").is_some());

        assert_eq!(
            pool.allocate_for_mode("device", IpMode::Dual, None, None),
            Err(AddressAllocationError::Ipv6Exhausted)
        );
        // The transaction restores the old IPv4 lease. Once admission has already removed
        // the old session, its error path must explicitly discard that restored lease.
        assert!(pool.get_ip_by_username("device").is_some());
        pool.release("device");
        assert_eq!(pool.get_ip_by_username("device"), None);
        assert_eq!(pool.get_ipv6_by_username("device"), None);
    }

    #[test]
    fn ipv6_only_allocation_does_not_consume_ipv4_pool() {
        let mut pool =
            IpPool::new_ipv6_only(&ipv6_config("fd42::/126"), "fd42::1".parse().unwrap()).unwrap();
        let assigned = pool
            .allocate_for_mode("v6", IpMode::Ipv6, None, None)
            .unwrap();
        assert_eq!(assigned.ipv4, None);
        assert_eq!(assigned.ipv6, Some("fd42::2".parse().unwrap()));
        assert_eq!(pool.get_ip_by_username("v6"), None);
    }

    #[test]
    fn actual_tun_address_is_never_allocated() {
        let mut pool =
            IpPool::new_with_tun(&pool_config("10.9.0.0/29"), "10.9.0.2".parse().unwrap()).unwrap();
        let assigned: Vec<_> = (0..5)
            .map(|i| pool.allocate(&format!("user-{i}")).unwrap())
            .collect();
        assert!(!assigned.contains(&"10.9.0.2".parse().unwrap()));
        assert_eq!(assigned[0], "10.9.0.1".parse::<Ipv4Addr>().unwrap());
        assert!(pool
            .excluded
            .contains(&u32_from_ip("10.9.0.2".parse().unwrap())));
    }

    #[test]
    fn dhcp_sub_range_stays_in_its_window_and_reuses_released_addresses() {
        let mut pool = IpPool::new(&pool_config("10.8.0.0/24")).unwrap();
        let range =
            u32::from(Ipv4Addr::new(10, 8, 0, 100))..=u32::from(Ipv4Addr::new(10, 8, 0, 102));
        let now = Instant::now();
        let hold = Duration::from_secs(30);
        let mac = |last| [2, 0, 0, 0, 0, last];

        assert_eq!(pool.allocate("vpn-user"), Some(Ipv4Addr::new(10, 8, 0, 2)));
        for index in 0..3 {
            assert_eq!(
                pool.allocate_dhcp(mac(index), range.clone(), None, true, hold, now),
                Some(Ipv4Addr::new(10, 8, 0, 100 + index)),
            );
        }
        assert_eq!(
            pool.allocate_dhcp(mac(3), range.clone(), None, true, hold, now),
            None
        );
        let first = Ipv4Addr::new(10, 8, 0, 100);
        assert_eq!(
            pool.allocate_dhcp(mac(0), range.clone(), Some(first), false, hold, now),
            Some(first)
        );
        let second = Ipv4Addr::new(10, 8, 0, 101);
        assert!(pool.release_dhcp(mac(1), second, now, None));
        assert_eq!(
            pool.allocate_dhcp(mac(4), range, None, true, hold, now),
            Some(second)
        );
        assert_eq!(
            pool.get_ip_by_username("vpn-user"),
            Some(Ipv4Addr::new(10, 8, 0, 2))
        );
    }

    #[test]
    fn dhcp_exact_request_respects_active_vpn_and_reserved_addresses() {
        let mut cfg = pool_config("10.8.0.0/24");
        let taken = Ipv4Addr::new(10, 8, 0, 2);
        let reserved = Ipv4Addr::new(10, 8, 0, 50);
        cfg.static_reservations
            .insert("reserved-user".into(), reserved.to_string());
        let mut pool = IpPool::new(&cfg).unwrap();
        let mac = [2, 0, 0, 0, 0, 1];
        let now = Instant::now();
        let hold = Duration::from_secs(30);
        let range = pool.start_ip..=pool.end_ip;
        assert_eq!(pool.allocate("vpn-user"), Some(taken));

        for address in [taken, reserved] {
            assert_eq!(
                pool.allocate_dhcp(mac, range.clone(), Some(address), false, hold, now),
                None
            );
        }
        assert_eq!(pool.get_ip_by_username("vpn-user"), Some(taken));
        let free = Ipv4Addr::new(10, 8, 0, 77);
        for _ in 0..2 {
            assert_eq!(
                pool.allocate_dhcp(mac, range.clone(), Some(free), false, hold, now),
                Some(free)
            );
        }
        assert_eq!(pool.dhcp_lease(mac).unwrap().0, free);
        assert_eq!(pool.dhcp_lease_count(), 1);
    }

    #[test]
    fn failed_dual_selection_preserves_a_fixed_ipv4_owners_lease() {
        let mut pool = IpPool::new(&pool_config("10.8.0.0/24")).unwrap();
        let owners_address = pool.allocate("original").unwrap();
        assert_eq!(
            pool.allocate_for_mode("replacement", IpMode::Dual, Some(owners_address), None),
            Err(AddressAllocationError::Ipv6Unavailable),
        );
        assert_eq!(pool.get_ip_by_username("original"), Some(owners_address));
        assert_eq!(pool.get_ip_by_username("replacement"), None);
    }

    /// `pool.reservation.<user>` must be ASSIGNABLE to its owner. Regression guard: the
    /// reserved address used to be inserted into `excluded`, and `allocate_fixed` rejects
    /// everything in `excluded` — so it refused the very address it was reserving, the
    /// handler fell back to a dynamic one, and the reservation silently did nothing.
    #[test]
    fn reserved_address_is_assignable_but_never_handed_out_dynamically() {
        let mut cfg = pool_config("10.0.0.0/24");
        cfg.static_reservations
            .insert("bob".into(), "10.0.0.77".into());
        let mut pool = IpPool::new(&cfg).unwrap();

        // The owner gets exactly the reserved address (this is what the handler does:
        // resolve_static_ip -> allocate_fixed, keyed by the device key, not the username).
        let want: Ipv4Addr = "10.0.0.77".parse().unwrap();
        assert_eq!(pool.allocate_fixed("bob|device1", want), Some(want));

        // ...and nobody else ever gets it from dynamic allocation.
        for i in 0..50 {
            if let Some(ip) = pool.allocate(&format!("other{i}")) {
                assert_ne!(ip, want, "dynamic allocation handed out a reserved address");
            }
        }
    }

    #[test]
    fn hard_excluded_addresses_are_still_refused_by_allocate_fixed() {
        let mut cfg = pool_config("10.0.0.0/24");
        cfg.exclude.push("10.0.0.50".into());
        let mut pool = IpPool::new(&cfg).unwrap();
        // admin pool.exclude, gateway and out-of-range all stay refused
        assert_eq!(pool.allocate_fixed("k", "10.0.0.50".parse().unwrap()), None);
        assert_eq!(pool.allocate_fixed("k", "10.0.0.1".parse().unwrap()), None);
        assert_eq!(pool.allocate_fixed("k", "10.9.9.9".parse().unwrap()), None);
    }

    #[test]
    fn parse_cidr_basic() {
        let (net, prefix) = parse_cidr("10.0.0.0/24").unwrap();
        assert_eq!(net, u32_from_ip("10.0.0.0".parse().unwrap()));
        assert_eq!(prefix, 24);
        // host bits are masked off
        let (net2, _) = parse_cidr("10.0.0.137/24").unwrap();
        assert_eq!(net2, u32_from_ip("10.0.0.0".parse().unwrap()));
    }

    #[test]
    fn ip_u32_roundtrip() {
        for s in ["0.0.0.0", "10.0.0.1", "192.168.1.100", "255.255.255.255"] {
            let ip: Ipv4Addr = s.parse().unwrap();
            assert_eq!(ip_from_u32(u32_from_ip(ip)), ip);
        }
    }

    #[test]
    fn allocate_is_idempotent_per_user() {
        let mut pool = IpPool::new(&pool_config("10.0.0.0/24")).unwrap();
        let first = pool.allocate("alice").unwrap();
        let again = pool.allocate("alice").unwrap();
        assert_eq!(first, again, "same user must keep the same lease");
    }

    #[test]
    fn allocate_gives_distinct_ips_and_skips_reserved() {
        let mut pool = IpPool::new(&pool_config("10.0.0.0/24")).unwrap();
        let a = pool.allocate("a").unwrap();
        let b = pool.allocate("b").unwrap();
        assert_ne!(a, b);
        // network (.0), gateway (.1) and broadcast (.255) are never handed out
        for ip in [a, b] {
            assert_ne!(ip, "10.0.0.0".parse::<Ipv4Addr>().unwrap());
            assert_ne!(ip, "10.0.0.1".parse::<Ipv4Addr>().unwrap());
            assert_ne!(ip, "10.0.0.255".parse::<Ipv4Addr>().unwrap());
        }
    }

    #[test]
    fn release_frees_the_ip_for_reuse() {
        // /29 → usable .2 .3 .4 .5 .6 (network .0, gateway .1, broadcast .7 excluded)
        let mut pool = IpPool::new(&pool_config("10.0.0.0/29")).unwrap();
        let a = pool.allocate("a").unwrap();
        pool.release("a");
        // a brand-new user can now get that freed address back
        let reused = pool.allocate("c").unwrap();
        assert_eq!(a, reused);
    }

    #[test]
    fn pool_exhaustion_returns_none() {
        // /29 yields exactly 5 usable addresses
        let mut pool = IpPool::new(&pool_config("10.0.0.0/29")).unwrap();
        let mut seen = std::collections::HashSet::new();
        for i in 0..5 {
            let ip = pool.allocate(&format!("u{i}")).expect("address available");
            assert!(seen.insert(ip), "duplicate IP handed out: {ip}");
        }
        assert!(
            pool.allocate("overflow").is_none(),
            "pool must be exhausted"
        );
    }

    #[test]
    fn static_reservation_is_honored() {
        let mut cfg = pool_config("10.0.0.0/24");
        cfg.static_reservations
            .insert("bob".into(), "10.0.0.50".into());
        let mut pool = IpPool::new(&cfg).unwrap();
        assert_eq!(
            pool.allocate("bob").unwrap(),
            "10.0.0.50".parse::<Ipv4Addr>().unwrap()
        );
        // the reserved address is excluded from the dynamic range
        let other = pool.allocate("alice").unwrap();
        assert_ne!(other, "10.0.0.50".parse::<Ipv4Addr>().unwrap());
    }

    /// A reservation that `allocate_fixed` would refuse must not be honoured by
    /// `allocate` either — the two used to disagree, and `allocate`'s branch skipped
    /// every check, so an unusable address (here: the tunnel gateway, which is always in
    /// `excluded`) was assigned anyway. (Audit 2026-07-27, C3.)
    #[test]
    fn unusable_static_reservation_is_rejected() {
        let gateway = "10.0.0.1".parse::<Ipv4Addr>().unwrap();
        let outside = "10.9.9.9".parse::<Ipv4Addr>().unwrap();

        for bad in [gateway, outside] {
            let mut cfg = pool_config("10.0.0.0/24");
            cfg.static_reservations
                .insert("bob".into(), bad.to_string());
            let error = IpPool::new(&cfg).err().expect("reservation must fail");
            assert!(error.to_string().contains("not assignable"), "{error}");
        }
    }

    #[test]
    fn too_small_subnet_is_rejected() {
        assert!(IpPool::new(&pool_config("10.0.0.0/31")).is_err());
    }

    #[test]
    fn allocate_fixed_steals_and_is_idempotent() {
        let mut pool = IpPool::new(&pool_config("10.0.0.0/24")).unwrap();
        let fixed = "10.0.0.50".parse::<Ipv4Addr>().unwrap();
        // Force a dynamic user onto the target address (cursor starts at .2, so .50 is the
        // 49th handout — allocate up to it).
        let mut holder = String::new();
        for i in 0..300 {
            let name = format!("u{i}");
            if pool.allocate(&name).unwrap() == fixed {
                holder = name;
                break;
            }
        }
        assert!(!holder.is_empty(), "someone should hold .50");
        // The static-IP owner takes it — stolen from the holder, assigned to "owner".
        assert_eq!(pool.allocate_fixed("owner", fixed).unwrap(), fixed);
        // The previous holder no longer has it; a fresh allocate gives a different address.
        let reassigned = pool.allocate(&holder).unwrap();
        assert_ne!(reassigned, fixed);
        // Idempotent for the owner across reconnects.
        assert_eq!(pool.allocate_fixed("owner", fixed).unwrap(), fixed);
        // Switching an owner from a dynamic address to a fixed one frees the old one.
        let dyn_ip = pool.allocate("owner2").unwrap();
        let want = "10.0.0.200".parse::<Ipv4Addr>().unwrap();
        assert_eq!(pool.allocate_fixed("owner2", want).unwrap(), want);
        assert_ne!(dyn_ip, want);
    }

    #[test]
    fn allocate_fixed_rejects_out_of_range_or_excluded() {
        let mut cfg = pool_config("10.0.0.0/24");
        cfg.exclude.push("10.0.0.9".into());
        let mut pool = IpPool::new(&cfg).unwrap();
        // Out of the /24 → None (caller falls back to dynamic).
        assert!(pool
            .allocate_fixed("x", "10.0.5.5".parse().unwrap())
            .is_none());
        // Network / gateway / broadcast are outside start..end → None.
        assert!(pool
            .allocate_fixed("x", "10.0.0.1".parse().unwrap())
            .is_none());
        // Admin-excluded address → None (respected, not stolen).
        assert!(pool
            .allocate_fixed("x", "10.0.0.9".parse().unwrap())
            .is_none());
    }
}
