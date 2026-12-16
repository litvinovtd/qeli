//! Qeli's authenticated inter-profile boundary. It neither relies on kernel
//! forwarding rules nor edits them. Exceptions use the ordinary encrypted
//! downlink, without sending a permitted packet through the host routing table.

use super::{ProfileRuntime, SessionMap};
use crate::config::server::{parse_inter_profile_pair, IpMode, Ipv6RoutingMode, ServerConfig};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
};
use tokio::sync::RwLock;

type Registry = RwLock<HashMap<String, Arc<ProfileRuntime>>>;

pub(super) struct Policy {
    profiles: Weak<Registry>,
    has_iroutes: Arc<AtomicBool>,
    isolate: bool,
    pools: Vec<(String, Vec<ipnet::IpNet>)>,
    pairs: Vec<[(String, String); 2]>,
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
    ) -> Self {
        let pools = config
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
        let pairs = config
            .inter_profile_allow
            .iter()
            .map(|value| {
                parse_inter_profile_pair(value)
                    .expect("validated inter-profile pair")
                    .map(|(profile, user)| (profile.to_owned(), user.to_owned()))
            })
            .collect();
        Self {
            profiles: Arc::downgrade(registry),
            has_iroutes,
            isolate: config.isolate_profiles,
            pools,
            pairs,
        }
    }

    pub(super) fn allows(&self, source: (&str, &str), target: (&str, &str)) -> bool {
        fn same(a: &(String, String), b: (&str, &str)) -> bool {
            (a.0.as_str(), a.1.as_str()) == b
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
        if found.is_none() {
            if self.pools.iter().any(|(name, pools)| {
                name == local && pools.iter().any(|net| net.contains(&address))
            }) || !self.has_iroutes.load(Ordering::Acquire)
            {
                // A pool (including its gateway and unleased addresses) is
                // never superseded by an iroute belonging to a different profile.
                return None;
            }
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

        // The source profile is the routing context. If it has an actual
        // local owner (not a /0 exit), a remote claim cannot shadow it,
        // even when that claim is more specific.
        let local_profile = registry.read().await.get(local).cloned();
        if let Some(profile) = local_profile {
            if profile.has_client_subnets.load(Ordering::Acquire)
                && peer_at(&*profile.sessions.read().await, address).is_some()
            {
                return None;
            }
        }

        let mut result = None;
        // Do not hold the registry lock while acquiring a session lock. Avoid
        // walking session maps altogether for profiles that have never had iroutes.
        for (name, _) in &self.pools {
            if name == local {
                continue;
            }
            let profile = registry.read().await.get(name).cloned();
            if let Some(profile) = profile {
                if !profile.has_client_subnets.load(Ordering::Acquire) {
                    continue;
                }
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
        }
        result
    }

    fn foreign_pool(&self, local: &str, address: IpAddr) -> Option<&str> {
        self.pools.iter().find_map(|(name, pools)| {
            (name != local && pools.iter().any(|network| network.contains(&address)))
                .then_some(name.as_str())
        })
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

    #[tokio::test]
    async fn policy_reserves_both_families_and_matches_only_the_named_pair() {
        let config = crate::config::parse_server_config(
            "[server]\ninter_profile_allow = office/alice <-> backup/bob\n\
             [profile:office]\ntun.ip_mode = dual\npool.cidr = 10.221.1.0/24\npool.ipv6.cidr = fd42:221:1::/64\n\
             [profile:backup]\ntun.ip_mode = dual\npool.cidr = 10.221.2.0 / 24\npool.ipv6.cidr = fd42:221:2:: / 64\n",
        ).unwrap();
        let registry = Arc::new(RwLock::new(HashMap::new()));
        let has_iroutes = Arc::new(AtomicBool::new(false));
        let policy = Policy::new(&config, &registry, has_iroutes.clone());
        assert!(policy.allows(("office", "alice"), ("backup", "bob")));
        assert!(policy.allows(("backup", "bob"), ("office", "alice")));
        assert!(!policy.allows(("office", "alice"), ("backup", "alice")));
        assert!(!policy.allows(("backup", "alice"), ("office", "bob")));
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
        let off = Policy::new(&disabled, &registry, has_iroutes);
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
        let policy = Policy::new(&config, &registry, seen.clone());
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
        let active = Policy::new(&config, &registry, seen);
        assert!(active.owns_foreign_pool_address("office", "10.221.2.42".parse().unwrap()));
        assert!(!active.owns_foreign_pool_address("office", "fd42:221:1::42".parse().unwrap()));
        assert!(active
            .foreign("office", "fd42:221:1::42".parse().unwrap())
            .await
            .is_none());
    }
}
