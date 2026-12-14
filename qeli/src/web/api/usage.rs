use super::status::control;
use crate::server::control::{control_socket_path, legacy_client_rows, AccountSessions};
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, State};
use axum::Json;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

fn legacy_account_sessions(rows: Vec<Value>) -> BTreeMap<String, AccountSessions> {
    let mut accounts = BTreeMap::<String, AccountSessions>::new();
    for client in rows {
        let Some(username) = client["username"].as_str() else {
            continue;
        };
        let account = accounts.entry(username.to_owned()).or_default();
        account.count += 1;
        if let Some(addresses) = client["addresses"]
            .as_array()
            .filter(|addresses| !addresses.is_empty())
        {
            account.addresses.extend(
                addresses
                    .iter()
                    .filter_map(|addr| addr.as_str()?.parse::<std::net::IpAddr>().ok()),
            );
        } else if let Some(address) = client["ip"].as_str().and_then(|addr| addr.parse().ok()) {
            account.addresses.insert(address);
        }
    }
    accounts
}

async fn active_accounts() -> Result<BTreeMap<String, AccountSessions>, String> {
    let reply = control(json!({"cmd":"account-sessions"}))
        .await
        .ok_or("VPN worker unavailable; live data is unknown")?;
    if reply["error"].as_str() == Some("unknown command: account-sessions") {
        return Ok(legacy_account_sessions(
            legacy_client_rows(&control_socket_path(), None).await?,
        ));
    }
    if reply["ok"].as_bool() != Some(true) {
        return Err(reply["error"]
            .as_str()
            .unwrap_or("VPN worker rejected the query")
            .to_owned());
    }
    let message = reply["message"]
        .as_str()
        .ok_or("VPN worker omitted active accounts")?;
    serde_json::from_str(message).map_err(|error| error.to_string())
}

/// Per-user lifetime usage + caps for the panel. Reloads the worker-flushed
/// `usage.json` sidecar, marks who is currently online (including the active
/// session count), and joins each user's configured data cap / expiry from the users DB.
pub async fn get_usage(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let snap = match state.usage.reload_snapshot_async().await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            log::error!("usage API: cannot refresh accounting state: {error}");
            return Ok(Json(super::err_json(format!(
                "usage accounting is unavailable: {error}"
            ))));
        }
    };

    let accounts = match active_accounts().await {
        Ok(accounts) => accounts,
        Err(error) => return Ok(Json(super::err_json(error))),
    };

    // Join against the exact external + inline users union selected by current server.conf.
    // A read/parse failure is surfaced instead of silently serving a boot-time ACL snapshot.
    let (_, db) = match super::current_config_and_users(&state).await {
        Ok(current) => current,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut out: Vec<Value> = Vec::new();
    for u in &db.users {
        let us = snap.get(&u.username);
        let active = accounts.get(&u.username);
        out.push(json!({
            "username": u.username,
            "used_bytes": us.map(|x| x.used_bytes).unwrap_or(0),
            "used_down": us.map(|x| x.used_down).unwrap_or(0),
            "used_up": us.map(|x| x.used_up).unwrap_or(0),
            "last_seen": us.map(|x| x.last_seen).unwrap_or(0),
            "sessions": us.map(|x| x.sessions).unwrap_or(0),
            "data_limit_gb": u.data_limit_gb,
            "expire_at": u.expire_at,
            "online": active.is_some_and(|account| account.count > 0),
            "online_sessions": active.map_or(0, |account| account.count),
            "active_addresses": active.into_iter().flat_map(|account| &account.addresses).collect::<Vec<_>>(),
        }));
    }
    Ok(Json(json!({ "ok": true, "usage": out })))
}

/// Set a user's data cap (GB; 0 = unlimited) and/or expiry (unix seconds; null =
/// never). Goes through the worker so it edits the authoritative users DB, saves
/// the file, and the enforcement sees it immediately.
pub async fn set_limit(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    if let Err(error) = super::require_json_object(&body) {
        return Ok(Json(super::err_json(error)));
    }
    // Do not reconstitute a full edit from a stale panel or supervisor snapshot.
    // The worker merges only supplied fields under the authoritative users-file lock.
    if let Err(error) = crate::server::control::validate_limit_patch(&body) {
        return Ok(Json(super::err_json(error)));
    }
    let reply = super::user_transaction(async move {
        let _guard = state.config_write_lock.lock().await;
        let config = super::current_server_config(&state)
            .await
            .map_err(anyhow::Error::msg)?;
        crate::server::control::supervised_command(
            &state,
            json!({
                "cmd": "patch-current-limit",
                "username": username,
                "limit_patch": body,
                "limit_users_file": config.auth.users_file,
            }),
        )
        .await
    })
    .await
    .map_err(anyhow::Error::msg)
    .and_then(|result| result);
    Ok(Json(reply.unwrap_or_else(|error| {
        super::err_json(error.to_string())
    })))
}

fn usage_mutation_reply(reply: anyhow::Result<Value>) -> Json<Value> {
    Json(reply.unwrap_or_else(|error| {
        if let Some(conflict) = error.downcast_ref::<super::users::UserRevisionConflict>() {
            return conflict.response().0;
        }
        let message = error.to_string();
        if message == super::users::USER_REVISION_CONFLICT {
            json!({"ok": false, "kind": "user_revision_conflict", "error": message})
        } else {
            super::err_json(message)
        }
    }))
}

/// Reset a user's lifetime usage counter to zero.
pub async fn reset_usage(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let revision = match super::users::user_revision_header(&headers) {
        Ok(Some(revision)) => revision.to_owned(),
        Ok(None) => {
            return Ok(Json(
                control(json!({"cmd": "reset-usage", "username": username}))
                    .await
                    .unwrap_or_else(|| super::err_json("data-plane worker unavailable")),
            ));
        }
        Err(reply) => return Ok(reply),
    };
    let reply = super::user_transaction(async move {
        let _guard = state.config_write_lock.lock().await;
        let (config, users) = super::current_config_and_users(&state)
            .await
            .map_err(anyhow::Error::msg)?;
        super::users::check_user_revision(
            Some(&revision),
            users.users.iter().find(|user| user.username == username),
        )?;
        crate::server::control::supervised_command(
            &state,
            json!({
                "cmd": "reset-current-usage",
                "username": username,
                "expected_users_file": config.auth.users_file,
                "expected_user_revision": revision,
            }),
        )
        .await
    })
    .await
    .map_err(anyhow::Error::msg)
    .and_then(|result| result);
    Ok(usage_mutation_reply(reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_accounts_merge_duplicate_sessions_and_preserve_both_families() {
        let clients = json!([
            {"username":"alice", "ip":"192.0.2.1"},
            {"username":"alice", "addresses":["192.0.2.1","2001:db8::1"]},
            {"username":"bob", "ip":"192.0.2.2"},
            {"ip":"192.0.2.3"}
        ]);
        let accounts = legacy_account_sessions(clients.as_array().unwrap().clone());
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts["alice"].count, 2);
        assert_eq!(accounts["alice"].addresses.len(), 2);
        assert_eq!(accounts["bob"].count, 1);
    }
}
