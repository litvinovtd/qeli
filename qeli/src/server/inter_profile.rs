//! Qeli's authenticated inter-profile boundary. It neither relies on kernel
//! forwarding rules nor edits them. Exceptions use the ordinary encrypted
//! downlink, without sending a permitted packet through the host routing table.

use super::{ProfileRuntime, SessionMap};
use crate::config::server::{parse_inter_profile_pair, IpMode, Ipv6RoutingMode, ServerConfig};
use crate::config::users::UsersDb;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
};
use tokio::sync::RwLock;

type Registry = RwLock<HashMap<String, Arc<ProfileRuntime>>>;

struct PeerBinding {
    profile: String,
    username: String,
    account: String,
}

pub(super) struct Policy {
    profiles: Weak<Registry>,
    has_iroutes: Arc<AtomicBool>,
    isolate: bool,
    pools: Vec<(String, Vec<ipnet::IpNet>)>,
    pool_index: PrefixTable<Vec<String>>,
    route_index: Arc<std::sync::RwLock<PrefixTable<HashMap<String, usize>>>>,
    pairs: Vec<[PeerBinding; 2]>,
}

/// Lookup work is bounded by the distinct prefix lengths, independently of profile count.
struct PrefixTable<T>(BTreeMap<u8, HashMap<IpAddr, T>>);

impl<T: Default> PrefixTable<T> {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn entry(&mut self, network: ipnet::IpNet) -> &mut T {
        self.0
            .entry(network.prefix_len())
            .or_default()
            .entry(network.network())
            .or_default()
    }

    fn matching(&self, address: IpAddr) -> impl Iterator<Item = &T> {
        self.0.iter().rev().filter_map(move |(&prefix, values)| {
            let network = ipnet::IpNet::new(address, prefix).ok()?.network();
            values.get(&network)
        })
    }
}

/// One contribution to the shared catalog, owned by a specific profile generation.
/// The catalog only selects candidate profiles; each session is rechecked under its own map.
pub(super) struct ProfileRoutes {
    profile: String,
    current: HashSet<ipnet::IpNet>,
    index: Arc<std::sync::RwLock<PrefixTable<HashMap<String, usize>>>>,
}

impl ProfileRoutes {
    pub(super) fn insert(&mut self, network: ipnet::IpNet) {
        if network.prefix_len() == 0 || !self.current.insert(network) {
            return;
        }
        let mut index = self
            .index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *index
            .entry(network)
            .entry(self.profile.clone())
            .or_default() += 1;
    }

    pub(super) fn remove(&mut self, network: ipnet::IpNet) {
        if !self.current.remove(&network) {
            return;
        }
        let mut index = self
            .index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = network.prefix_len();
        let bucket = index.0.get_mut(&prefix).expect("registered prefix");
        let names = bucket
            .get_mut(&network.network())
            .expect("registered network");
        if let Some(count) = names.get_mut(&self.profile) {
            *count -= 1;
            if *count == 0 {
                names.remove(&self.profile);
            }
        }
        if names.is_empty() {
            bucket.remove(&network.network());
        }
        if bucket.is_empty() {
            index.0.remove(&prefix);
        }
    }
}

impl Drop for ProfileRoutes {
    fn drop(&mut self) {
        while let Some(network) = self.current.iter().next().copied() {
            self.remove(network);
        }
    }
}

pub(super) enum Foreign {
    /// The address is reserved, ambiguous, or the owner isn't ready.
    Blocked,
    Peer(Arc<ProfileRuntime>, Arc<super::SessionShared>),
}

impl Policy {
    pub(super) fn new(
        config: &ServerConfig,
        registry: &Arc<Registry>,
        has_iroutes: Arc<AtomicBool>,
        users: &UsersDb,
    ) -> Self {
        let pools: Vec<(String, Vec<ipnet::IpNet>)> = config
            .profiles
            .iter()
            .filter(|p| p.enabled)
            .map(|p| {
                let mut pools = Vec::with_capacity(2);
                if p.tun.ip_mode != IpMode::Ipv6 {
                    pools.push(
                        super::ClientRoute::network(&p.pool.cidr)
                            .expect("validated IPv4 profile pool"),
                    );
                }
                if p.tun.ip_mode != IpMode::Ipv4 {
                    pools.push(
                        super::ClientRoute::network(&p.pool.ipv6.cidr)
                            .expect("validated IPv6 profile pool"),
                    );
                }
                (p.name.clone(), pools)
            })
            .collect();
        let mut pool_index = PrefixTable::<Vec<String>>::new();
        for (profile, networks) in &pools {
            for &network in networks {
                pool_index.entry(network).push(profile.clone());
            }
        }
        let pairs = config
            .inter_profile_allow
            .iter()
            .filter_map(|value| {
                let [a, b] = parse_inter_profile_pair(value).expect("validated inter-profile pair");
                let bind = |(profile, username): (&str, &str)| {
                    // A suspended account is still the same account. Authentication
                    // gates access, and reenabling it must not require a worker restart.
                    let user = users.users.iter().find(|user| user.username == username)?;
                    Some(PeerBinding {
                        profile: profile.to_owned(),
                        username: username.to_owned(),
                        account: user.usage_account_key().into_owned(),
                    })
                };
                Some([bind(a)?, bind(b)?])
            })
            .collect();
        Self {
            profiles: Arc::downgrade(registry),
            has_iroutes,
            isolate: config.isolate_profiles,
            pools,
            pool_index,
            route_index: Arc::new(std::sync::RwLock::new(PrefixTable::new())),
            pairs,
        }
    }

    pub(super) fn profile_routes(&self, name: &str) -> Option<ProfileRoutes> {
        (self.isolate && self.pools.len() > 1).then(|| ProfileRoutes {
            profile: name.to_owned(),
            current: HashSet::new(),
            index: self.route_index.clone(),
        })
    }

    fn route_profiles(&self, address: IpAddr) -> HashSet<String> {
        self.route_index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .matching(address)
            .flat_map(|names| names.keys().cloned())
            .collect()
    }

    pub(super) fn allows(&self, source: (&str, &str, &str), target: (&str, &str, &str)) -> bool {
        fn same(a: &PeerBinding, b: (&str, &str, &str)) -> bool {
            (a.profile.as_str(), a.username.as_str(), a.account.as_str()) == b
        }
        self.pairs.iter().any(|[a, b]| {
            (same(a, source) && same(b, target)) || (same(b, source) && same(a, target))
        })
    }

    pub(super) async fn foreign(&self, local: &str, address: IpAddr) -> Option<Foreign> {
        if !self.isolate || self.pools.len() < 2 {
            return None;
        }
        let found = self.foreign_pool(local, address);
        if found.is_none()
            && (self
                .pool_index
                .matching(address)
                .any(|names| names.iter().any(|name| name == local))
                || !self.has_iroutes.load(Ordering::Acquire))
        {
            // A pool (including its gateway and unleased addresses) is
            // never superseded by an iroute belonging to a different profile.
            return None;
        }
        let registry = match self.profiles.upgrade() {
            Some(registry) => registry,
            None => return Some(Foreign::Blocked),
        };
        if let Some(name) = found {
            let profile = registry.read().await.get(name).cloned();
            if let Some(profile) = profile {
                // A pool is reserved even before its worker/first client comes up.
                // An iroute cannot claim an unallocated address in another VPN pool.
                let owner = profile
                    .sessions
                    .read()
                    .await
                    .get_by_address(address)
                    .cloned();
                if let Some(owner) = owner {
                    return Some(Foreign::Peer(profile, owner));
                }
            }
            return Some(Foreign::Blocked);
        }

        let matching = self.route_profiles(address);
        if matching.is_empty() {
            return None;
        }
        // Take one registry snapshot, then release it before reading any sessions.
        let (source, targets) = {
            let profiles = registry.read().await;
            let source = if matching.contains(local) {
                profiles.get(local).cloned()
            } else {
                None
            };
            let targets = matching
                .iter()
                .filter(|name| name.as_str() != local)
                .filter_map(|name| profiles.get(name).cloned())
                .collect::<Vec<_>>();
            (source, targets)
        };
        // A live local claim wins even over a more specific foreign prefix.
        if let Some(profile) = source {
            if peer_at(&*profile.sessions.read().await, address).is_some() {
                return None;
            }
        }

        let mut result = None;
        for profile in targets {
            let session = {
                let sessions = profile.sessions.read().await;
                sessions
                    .source_route_lookup(address)
                    .filter(|session| sessions.is_current_owner(session))
                    .cloned()
            };
            if let Some(session) = session {
                if result.is_some() {
                    return Some(Foreign::Blocked);
                }
                result = Some(Foreign::Peer(profile, session));
            }
        }
        result
    }

    fn foreign_pool(&self, local: &str, address: IpAddr) -> Option<&str> {
        self.pool_index
            .matching(address)
            .flatten()
            .find(|name| name.as_str() != local)
            .map(String::as_str)
    }

    pub(super) fn owns_foreign_pool_address(&self, local: &str, address: IpAddr) -> bool {
        self.isolate && self.foreign_pool(local, address).is_some()
    }

    /// /0 is an internal exit next hop, not a prefix owned by that session.
    pub(super) fn conflicting_pool(&self, local: &str, route: &ipnet::IpNet) -> Option<&str> {
        if route.prefix_len() == 0 {
            return None;
        }
        self.pools.iter().find_map(|(name, pools)| {
            (name != local
                && pools
                    .iter()
                    .any(|pool| pool.contains(&route.network()) || route.contains(&pool.network())))
            .then_some(name.as_str())
        })
    }
}

/// Unlike /0 exit routes, only actual leases and delegated prefixes identify a peer.
pub(super) fn peer_at(
    sessions: &SessionMap,
    address: IpAddr,
) -> Option<&Arc<super::SessionShared>> {
    sessions
        .get_by_address(address)
        .or_else(|| sessions.source_route_lookup(address))
        .filter(|owner| sessions.is_current_owner(owner))
}

/// An explicit cross-profile exception never overrides IPv6 transit=off.
pub(super) fn allows_family(profile: &ProfileRuntime, address: IpAddr) -> bool {
    address.is_ipv4() || profile.config.routing.ipv6.mode != Ipv6RoutingMode::Off
}

pub(super) struct Handoff {
    pub source: Weak<ProfileRuntime>,
    pub source_id: u64,
    pub target_id: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_routes_keep_overlapping_owners_and_forget_retired_generations() {
        let index = Arc::new(std::sync::RwLock::new(PrefixTable::new()));
        let make = |name: &str| ProfileRoutes {
            profile: name.into(),
            current: HashSet::new(),
            index: index.clone(),
        };
        let mut old = make("old");
        let mut replacement = make("old");
        let mut other = make("other");
        let broad = "192.0.2.0/24".parse().unwrap();
        let narrow = "192.0.2.128/25".parse().unwrap();
        let target = "192.0.2.129".parse().unwrap();
        old.insert(broad);
        replacement.insert(broad);
        other.insert(narrow);
        other.insert("::/0".parse().unwrap());
        drop(old);
        let matches = |ip| {
            index
                .read()
                .unwrap()
                .matching(ip)
                .flat_map(|names| names.keys().cloned())
                .collect::<HashSet<_>>()
        };
        assert_eq!(
            matches(target),
            HashSet::from(["old".into(), "other".into()])
        );
        assert!(matches("2001:db8::1".parse().unwrap()).is_empty());
        replacement.remove(broad);
        assert_eq!(matches(target), HashSet::from(["other".into()]));
        drop(other);
        assert!(matches(target).is_empty());
    }

    #[tokio::test]
    async fn policy_reserves_both_families_and_matches_only_the_named_pair() {
        let config = crate::config::parse_server_config(
            "[server]\nisolate_profiles = true\ninter_profile_allow = office/alice <-> backup/bob\n\
             [profile:office]\ntun.ip_mode = dual\npool.cidr = 10.221.1.0/24\npool.ipv6.cidr = fd42:221:1::/64\n\
             [profile:backup]\ntun.ip_mode = dual\npool.cidr = 10.221.2.0 / 24\npool.ipv6.cidr = fd42:221:2:: / 64\n",
        ).unwrap();
        let registry = Arc::new(RwLock::new(HashMap::new()));
        let has_iroutes = Arc::new(AtomicBool::new(false));
        let mut users = UsersDb::default();
        let alice = crate::config::users::UserEntry {
            username: "alice".into(),
            usage_id: Some(crate::config::users::UserEntry::new_usage_id()),
            enabled: true,
            ..Default::default()
        };
        // Bob is disabled when the policy is loaded, but may be reenabled.
        let bob = crate::config::users::UserEntry {
            username: "bob".into(),
            ..Default::default()
        };
        let alice_id = alice.usage_account_key().into_owned();
        let bob_id = bob.usage_account_key().into_owned();
        users.users.extend([alice, bob]);
        let policy = Policy::new(&config, &registry, has_iroutes.clone(), &users);
        let office = ("office", "alice", alice_id.as_str());
        let backup = ("backup", "bob", bob_id.as_str());
        assert!(policy.allows(office, backup));
        assert!(policy.allows(backup, office));
        assert!(!policy.allows(office, ("backup", "alice", &alice_id)));
        assert!(!policy.allows(backup, ("office", "alice", "recreated-account")));
        assert!(!policy.allows(("backup", "alice", &alice_id), ("office", "bob", &bob_id)));
        users.users.pop();
        let missing = Policy::new(&config, &registry, has_iroutes.clone(), &users);
        assert!(!missing.allows(office, backup));
        for address in ["10.221.2.1", "fd42:221:2::42"] {
            assert!(matches!(
                policy.foreign("office", address.parse().unwrap()).await,
                Some(Foreign::Blocked)
            ));
            assert!(policy
                .foreign("backup", address.parse().unwrap())
                .await
                .is_none());
        }
        assert!(policy
            .foreign("office", "2001:db8::1".parse().unwrap())
            .await
            .is_none());

        let mut disabled = config;
        disabled.isolate_profiles = false;
        let off = Policy::new(&disabled, &registry, has_iroutes, &users);
        assert!(off
            .foreign("office", "10.221.2.1".parse().unwrap())
            .await
            .is_none());
    }

    #[tokio::test]
    async fn iroutes_cannot_shadow_another_profiles_pool_even_without_isolation() {
        let config = crate::config::parse_server_config(
            "[server]\nisolate_profiles = false\n\
             [profile:office]\ntun.ip_mode = dual\npool.cidr = 10.221.1.0/24\npool.ipv6.cidr = fd42:221:1::/64\n\
             [profile:backup]\ntun.ip_mode = dual\npool.cidr = 10.221.2.0/24\npool.ipv6.cidr = fd42:221:2::/64\n",
        )
        .unwrap();
        let registry = Arc::new(RwLock::new(HashMap::new()));
        let seen = Arc::new(AtomicBool::new(true));
        let policy = Policy::new(&config, &registry, seen.clone(), &UsersDb::default());
        for prefix in [
            "10.221.2.42/32",
            "10.221.0.0/16",
            "fd42:221:2::/80",
            "fd42:221::/32",
        ] {
            assert_eq!(
                policy.conflicting_pool("office", &prefix.parse().unwrap()),
                Some("backup")
            );
        }
        for prefix in ["0.0.0.0/0", "::/0", "10.221.1.42/32", "fd42:221:3::/64"] {
            assert_eq!(
                policy.conflicting_pool("office", &prefix.parse().unwrap()),
                None
            );
        }
        let mut config = config;
        config.isolate_profiles = true;
        let active = Policy::new(&config, &registry, seen, &UsersDb::default());
        assert!(active.owns_foreign_pool_address("office", "10.221.2.42".parse().unwrap()));
        assert!(!active.owns_foreign_pool_address("office", "fd42:221:1::42".parse().unwrap()));
        assert!(active
            .foreign("office", "fd42:221:1::42".parse().unwrap())
            .await
            .is_none());
    }
}
