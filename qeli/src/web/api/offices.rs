//! Preview and atomically save reciprocal IPv4 subnet routes for gateways.
use crate::{
    config::{
        server::ServerConfig,
        users::{UserEntry, UserRoute, UsersDb},
    },
    server::ServerState,
    web::{audit::Target, auth::AuthGuard},
};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    profile: String,
    gateways: Vec<String>,
    expected_revision: Option<String>,
}

#[derive(Debug, Serialize)]
struct Update {
    username: String,
    previously_inherited: bool,
    added: Vec<String>,
    routes: Vec<UserRoute>,
}

fn ipv4(raw: &str) -> Option<Ipv4Net> {
    raw.parse::<Ipv4Net>()
        .ok()
        .map(|net| net.trunc())
        .or_else(|| Ipv4Net::new(raw.parse::<Ipv4Addr>().ok()?, 32).ok())
}

fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn allowed(user: &UserEntry, profile: &str) -> bool {
    user.enabled && (user.profiles.is_empty() || user.profiles.iter().any(|name| name == profile))
}

fn plan(config: &ServerConfig, users: &UsersDb, request: &Request) -> anyhow::Result<Vec<Update>> {
    let profile = config
        .profiles
        .iter()
        .find(|profile| profile.name == request.profile)
        .ok_or_else(|| anyhow::anyhow!("Profile is unavailable"))?;
    anyhow::ensure!(
        profile.routing.client_to_client,
        "Enable client-to-client routing first"
    );
    let names: BTreeSet<&str> = request.gateways.iter().map(String::as_str).collect();
    anyhow::ensure!(names.len() >= 2, "Select at least two gateways");
    let mut gateways = BTreeMap::new();
    for name in &names {
        let user = users
            .find_user(name)
            .filter(|user| allowed(user, &request.profile))
            .ok_or_else(|| anyhow::anyhow!("Gateway is unavailable: {name}"))?;
        // Per-account routes apply everywhere an account connects. Require ownership
        // by this profile before copying inherited routes or adding subnet routes.
        anyhow::ensure!(
            user.profiles.as_slice() == [request.profile.as_str()],
            "Restrict the gateway to this profile: {name}"
        );
        let nets: BTreeSet<_> = user
            .client_subnets
            .iter()
            .filter_map(|raw| ipv4(raw))
            .collect();
        anyhow::ensure!(
            !nets.is_empty(),
            "Configure IPv4 LAN subnets for gateway: {name}"
        );
        gateways.insert(*name, (user, nets));
    }

    let other_nets: Vec<_> = users
        .users
        .iter()
        .filter(|user| allowed(user, &request.profile))
        .flat_map(|user| {
            user.client_subnets
                .iter()
                .filter_map(|raw| ipv4(raw))
                .map(move |net| (user.username.as_str(), net))
        })
        .collect();
    let tunnel_pool = ipv4(&profile.pool.cidr);
    for (name, (_, nets)) in &gateways {
        for &net in nets {
            if tunnel_pool.is_some_and(|pool| overlaps(pool, net)) {
                anyhow::bail!("Subnet overlaps the tunnel pool: {name} {net}");
            }
            if let Some((other, conflict)) = other_nets
                .iter()
                .find(|(other, other_net)| other != name && overlaps(net, *other_net))
            {
                anyhow::bail!("Subnet overlap: {name} {net} / {other} {conflict}");
            }
        }
    }

    let inherited: Vec<_> = profile
        .routing
        .advertised_routes
        .iter()
        .map(|route| UserRoute {
            cidr: route.cidr.clone(),
            gateway: route.gateway.clone(),
            metric: route.metric,
        })
        .collect();
    let mut updates = Vec::new();
    for (name, (user, _)) in &gateways {
        let previously_inherited = user.routes.is_empty() && !inherited.is_empty();
        let mut routes = if user.routes.is_empty() {
            inherited.clone()
        } else {
            user.routes.clone()
        };
        let mut added = Vec::new();
        for (_, (_, networks)) in gateways.iter().filter(|(other, _)| *other != name) {
            for &network in networks {
                if let Some(existing) = routes
                    .iter()
                    .find(|route| ipv4(&route.cidr) == Some(network))
                {
                    anyhow::ensure!(
                        existing
                            .gateway
                            .as_deref()
                            .is_none_or(|gateway| gateway == profile.tun.address),
                        "Existing subnet route has a different gateway: {name} {network}"
                    );
                    continue;
                }
                anyhow::ensure!(
                    routes.len() < crate::transport_core::MAX_ROUTES,
                    "Subnet route count exceeds the supported limit: {name}"
                );
                let cidr = network.to_string();
                added.push(cidr.clone());
                routes.push(UserRoute {
                    cidr,
                    gateway: None,
                    metric: None,
                });
            }
        }
        if !added.is_empty() {
            updates.push(Update {
                username: (*name).to_string(),
                previously_inherited,
                added,
                routes,
            });
        }
    }
    Ok(updates)
}

fn revision(request: &Request, updates: &[Update]) -> anyhow::Result<String> {
    let encoded = serde_json::to_string(&(&request.profile, &request.gateways, updates))?;
    Ok(super::config::config_revision(&encoded))
}

pub(super) async fn preview(
    State(state): State<Arc<ServerState>>,
    _guard: AuthGuard,
    Json(request): Json<Request>,
) -> Json<Value> {
    super::user_transaction(preview_transaction(state, request))
        .await
        .unwrap_or_else(|error| Json(super::err_json(error)))
}

async fn preview_transaction(state: Arc<ServerState>, request: Request) -> Json<Value> {
    let result = async {
        let (config, users) = super::current_config_and_users(&state)
            .await
            .map_err(anyhow::Error::msg)?;
        let updates = plan(&config, &users, &request)?;
        let revision = revision(&request, &updates)?;
        Ok::<_, anyhow::Error>(json!({"ok": true, "revision": revision, "updates": updates}))
    }
    .await;
    Json(result.unwrap_or_else(|error| super::err_json(error.to_string())))
}

pub(super) async fn apply(
    State(state): State<Arc<ServerState>>,
    _guard: AuthGuard,
    Json(request): Json<Request>,
) -> Response {
    super::user_transaction(apply_transaction(state, request))
        .await
        .unwrap_or_else(|error| Json(super::err_json(error)).into_response())
}

async fn apply_transaction(state: Arc<ServerState>, request: Request) -> Response {
    let _guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Json(super::err_json(error)).into_response(),
    };
    let file = config.auth.users_file.clone();
    let label = request.profile.clone();
    let mut active = state.users_db.write().await;
    let result = UsersDb::update_locked_checked(&file, |external| {
        let current = super::effective_users_from_external(&config, external.clone())?;
        let updates = plan(&config, &current, &request)?;
        anyhow::ensure!(
            request.expected_revision.as_deref() == Some(revision(&request, &updates)?.as_str()),
            "Subnet routes changed. Preview the plan again."
        );
        anyhow::ensure!(!updates.is_empty(), "Routes are up to date");
        for update in &updates {
            if let Some(account) = external
                .users
                .iter_mut()
                .find(|user| user.username == update.username)
            {
                account.routes.clone_from(&update.routes);
            } else {
                let mut account = current
                    .find_user(&update.username)
                    .ok_or_else(|| anyhow::anyhow!("Gateway is unavailable"))?
                    .clone();
                account.routes.clone_from(&update.routes);
                external.users.push(account);
            }
        }
        let effective = super::effective_users_from_external(&config, external.clone())?;
        Ok((effective, updates.len()))
    });
    let response = match result {
        Ok((_, (effective, count))) => {
            *active = effective;
            drop(active);
            let reload = super::users::reload_worker(&state).await;
            json!({"ok": true, "updated": count, "reload_requested": reload})
        }
        Err(error) => {
            drop(active);
            if crate::util::atomic_write_was_published(&error) {
                super::users::users_write_failure(&state, &config, &file, error).await
            } else {
                super::err_json(error.to_string())
            }
        }
    };
    let mut response = Json(response).into_response();
    response.extensions_mut().insert(Target(label));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::server::{PoolConfig, ProfileConfig, PushedRoute, RoutingConfig};

    fn fixture() -> (ServerConfig, UsersDb, Request) {
        let profile = ProfileConfig {
            name: "offices".to_string(),
            pool: PoolConfig {
                cidr: "10.8.0.0/24".to_string(),
                ..Default::default()
            },
            routing: RoutingConfig {
                client_to_client: true,
                advertised_routes: vec![PushedRoute {
                    cidr: "203.0.113.0/24".to_string(),
                    gateway: None,
                    metric: Some(11),
                    description: None,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let config = ServerConfig {
            profiles: vec![profile],
            ..Default::default()
        };
        let users = UsersDb {
            users: (1..=5)
                .map(|id| UserEntry {
                    username: format!("office-{id}"),
                    enabled: true,
                    profiles: vec!["offices".to_string()],
                    client_subnets: (1..=24).map(|net| format!("172.{id}.{net}.0/24")).collect(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let request = Request {
            profile: "offices".to_string(),
            gateways: users
                .users
                .iter()
                .map(|user| user.username.clone())
                .collect(),
            expected_revision: None,
        };
        (config, users, request)
    }

    #[test]
    fn office_plan_keeps_inherited_routes_and_handles_five_offices_with_24_networks() {
        let (config, mut users, request) = fixture();
        let updates = plan(&config, &users, &request).unwrap();
        assert_eq!(updates.len(), 5);
        for update in &updates {
            assert!(update.previously_inherited);
            assert_eq!(update.added.len(), 96);
            assert_eq!(update.routes.len(), 97);
            assert_eq!(update.routes[0].metric, Some(11));
            let account = users
                .users
                .iter_mut()
                .find(|user| user.username == update.username)
                .unwrap();
            assert!(!update
                .added
                .iter()
                .any(|net| account.client_subnets.contains(net)));
            account.routes.clone_from(&update.routes);
        }
        assert!(plan(&config, &users, &request).unwrap().is_empty());
    }

    #[test]
    fn office_plan_rejects_overlaps_including_nonselected_accounts_and_cross_profile_mutation() {
        let (config, mut users, mut request) = fixture();
        request.gateways.pop();
        users.users[4]
            .client_subnets
            .push("172.1.1.128/25".to_string());
        assert!(plan(&config, &users, &request)
            .unwrap_err()
            .to_string()
            .contains("overlap"));
        users.users[4].client_subnets.pop();
        users.users[0].profiles.clear();
        assert!(plan(&config, &users, &request)
            .unwrap_err()
            .to_string()
            .contains("Restrict"));
    }
}
