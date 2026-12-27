mod backup;
mod client;
mod config;
mod control;
mod firewall;
mod hash;
mod identity;
mod login;
mod logs;
mod notify;
mod offices;
mod paths;
mod preflight;
mod profile_config;
mod share;
mod status;
mod system;
mod transport;
mod usage;
mod users;
pub(crate) use config::save_user_ip_reservations;
// Request-local journal context crosses the blocking transaction and worker boundaries.
pub(crate) use super::audit::changes::{
    capture as capture_audit, inherit as inherit_audit, receive as receive_audit,
    request as request_audit, update_users as audited_users_update,
};
pub(crate) use super::audit::retain_audited_response;
pub(crate) use hash::bounded_hash;
pub(crate) use profile_config::{
    worker_publish as publish_profile_config, worker_restart_required as profile_restart_required,
    Request as ProfileConfigRequest,
};
pub(crate) use users::{check_user_revision, gen_password, user_revision, UserRevisionConflict};
pub(in crate::web) mod v1;

use crate::server::ServerState;
use axum::{
    routing::{delete, get, post, put},
    Router,
};
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

use crate::server::control::Pagination;

#[cfg(test)]
#[test]
fn pagination_only_changes_explicitly_paged_requests() {
    assert!(Pagination::optional(None, None).unwrap().is_none());
    assert!(Pagination::optional(Some(0), None).is_err());
    assert!(Pagination::optional(None, Some(201)).is_err());

    let page = Pagination::optional(Some(2), Some(2)).unwrap().unwrap();
    let (rows, metadata) = page.apply(vec!["alice", "bob", "charlie"]);
    assert_eq!(rows, vec!["charlie"]);
    assert_eq!(
        metadata,
        json!({"page": 2, "per_page": 2, "total": 3, "pages": 2})
    );

    let far = Pagination::optional(Some(u32::MAX), None).unwrap().unwrap();
    let (rows, metadata) = far.apply(vec!["alice"]);
    assert!(rows.is_empty());
    assert_eq!(metadata["total"], 1);
}

/// Keep filesystem transactions off the async executor. A separate permit pool
/// lets a panel write await its worker reply while control-socket writes progress.
async fn user_transaction<F>(transaction: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    static WRITES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    crate::server::control::run_user_transaction(&WRITES, transaction).await
}

/// Mutation endpoints must distinguish a missing field from a malformed body.
/// Indexing a scalar/array as an object otherwise silently selects default limits.
pub(super) fn require_json_object(body: &Value) -> Result<(), String> {
    if body.is_object() {
        Ok(())
    } else {
        Err("request body must be a JSON object".to_string())
    }
}

pub fn routes() -> Router<Arc<ServerState>> {
    // Path params use axum-0.8 brace syntax (`{name}`, `{*rest}`).
    Router::new()
        // Status & clients
        .route("/status", get(status::status))
        .route("/ready", get(status::ready))
        .route("/clients", get(status::clients))
        // Host + tunnel metrics (dashboard observability)
        .route("/system", get(system::get_system))
        .route("/metrics", get(system::get_metrics))
        .route(
            "/statistics/settings",
            get(system::statistics_settings).post(system::save_statistics_settings),
        )
        .route(
            "/statistics/sessions/{username}",
            get(system::statistics_sessions),
        )
        .route("/statistics/users", get(system::statistics_users))
        .route("/statistics/profiles", get(system::statistics_profiles))
        .route(
            "/statistics/profiles/export",
            get(system::statistics_profiles_export),
        )
        .route(
            "/statistics/users/export",
            get(system::statistics_users_export),
        )
        .route("/transport/health", get(transport::health))
        .route("/transport/tcp", get(transport::tcp_diagnostics))
        .route("/transport/office-routes/preview", post(offices::preview))
        .route("/transport/office-routes/apply", post(offices::apply))
        .route(
            "/transport/peers",
            get(transport::peers).post(transport::pause_peer_pair),
        )
        // Per-user lifetime usage + data caps / expiry (Tier-2)
        .route("/usage", get(usage::get_panel_usage))
        .route("/usage/summary", get(usage::summary))
        .route("/usage/{username}/limit", post(usage::set_limit))
        .route("/usage/{username}/reset", post(usage::reset_usage))
        .route("/clients/{username}/kick", post(status::kick_client))
        .route("/clients/{username}/bandwidth", post(status::set_bandwidth))
        // Brute-force blocked IPs
        .route("/blocked", get(status::blocked))
        .route("/blocked/{ip}/unblock", post(status::unblock))
        .route("/blocked/clear", post(status::unblock_all))
        // Lockout policy (one [auth] brute_force config → web-panel login + VPN auth)
        .route(
            "/blocked/settings",
            get(status::blocked_settings).post(status::set_blocked_settings),
        )
        // Config
        .route("/config", get(config::get_config))
        .route("/config", put(config::put_config))
        // Canonical UI defaults (single source of truth for new profiles)
        .route("/config/defaults", get(config::get_config_defaults))
        // Canonical, server-validated Quick Start profiles. Keeping construction in Rust
        // means all ten modes are exercised by the same validator that starts the worker.
        .route(
            "/config/quickstart/{mode}",
            get(config::get_quickstart_profile).post(config::apply_quickstart_profile),
        )
        // Raw-text config editor (preserves INI comments)
        .route("/config/raw", get(config::get_config_raw))
        .route("/config/raw", put(config::put_config_raw))
        // Bounded private snapshots created before every panel config write.
        .route("/config/history", get(config::list_config_history))
        .route(
            "/config/history/{id}/restore",
            post(config::restore_config_history),
        )
        // Users CRUD
        .route("/users", get(users::list_users))
        .route("/users", post(users::create_user))
        .route("/users/{username}", get(users::get_user))
        .route("/users/{username}/peer-policy", get(users::peer_policy))
        .route(
            "/users/{username}/ip-reservations",
            put(config::put_user_ip_reservations),
        )
        .route("/users/{username}", put(users::update_user))
        .route("/users/{username}", delete(users::delete_user))
        .route("/users/{username}/enable", post(users::enable_user))
        .route("/users/{username}/disable", post(users::disable_user))
        .route(
            "/users/{username}/bandwidth",
            post(users::set_user_bandwidth),
        )
        // Group templates (live in the users file alongside users)
        .route("/groups", get(users::list_groups))
        .route("/groups/{name}", put(users::upsert_group))
        .route("/groups/{name}", delete(users::delete_group))
        // Auth (form login → session cookie)
        // Login is the one UNAUTHENTICATED endpoint and it runs Argon2, so it gets a
        // tight ceiling of its own instead of the 16 MiB the restore upload needs. The
        // brute-force limiter already caps Argon2 work per IP, but the body is buffered
        // and JSON-parsed BEFORE the limiter is consulted — so without this a
        // locked-out client could still make the server hold 16 MiB per request (and
        // the limit doubles as the password-length bound).
        .route(
            "/login",
            post(login::login).layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/logout", post(login::logout))
        // Outbound notifications — Telegram + generic webhook (Tier-3)
        .route("/notify", get(notify::get_notify).put(notify::put_notify))
        .route("/notify/test", post(notify::test_notify))
        // Server control
        .route("/server/restart", post(control::restart))
        .route("/server/full-restart", post(control::full_restart))
        .route("/server/restart-advisory", get(control::restart_advisory))
        // Off-box backup of /etc/qeli (config + users + identity) as a .tar.gz
        .route("/backup", get(backup::download_backup))
        // Restore /etc/qeli from an uploaded backup .tar.gz (reversible)
        .route("/restore", post(backup::restore_backup))
        // Server identity keys (show / rotate — pin these on clients)
        .route("/identity", get(identity::list_identity))
        .route(
            "/identity/{profile}/rotate",
            post(identity::rotate_identity),
        )
        // Utilities
        .route("/hash-password", post(hash::hash_password))
        .route("/logs", get(logs::get_logs))
        .route("/logs/operations", get(super::audit::list))
        .route("/notify/deliveries", get(notify::delivery_status))
        // qeli:// share link / QR for a user+profile. POST (not GET) so the
        // user's password rides in the request body, never in the URL/query
        // (which would leak into access logs and browser history).
        .route("/share", post(share::share_link))
        // Client manager — outbound tunnels this box dials to other qeli servers
        .route("/client/profiles", get(client::list_panel_profiles))
        .route("/client/profiles", post(client::save_profile))
        .route("/client/import", post(client::import_link))
        .route("/client/preview", post(client::preview_profile))
        .route("/client/profiles/{name}", get(client::get_profile))
        .route("/client/profiles/{name}/log", get(client::get_profile_log))
        .route(
            "/client/profiles/{name}/log/download",
            get(client::download_profile_log),
        )
        .route("/client/profiles/{name}", delete(client::delete_profile))
        .route("/client/profiles/{name}/connect", post(client::connect))
        .route(
            "/client/profiles/{name}/disconnect",
            post(client::disconnect),
        )
        // Explicit request-body ceiling (axum's implicit default is 2 MiB): large enough
        // for an /api/restore tar.gz, but bounded so a huge body can't exhaust memory.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// Standard API error body: `{"ok": false, "error": <msg>}`. Centralizes the
/// response shape repeated across the API handlers (docs/*/archive/plans/REFACTOR-PLAN.md R8).
pub(crate) fn err_json(msg: impl Into<String>) -> Value {
    json!({"ok": false, "error": msg.into()})
}

/// Standard bare API success body: `{"ok": true}`.
pub(crate) fn ok_json() -> Value {
    json!({"ok": true})
}

/// Re-read the canonical on-disk server config. The supervisor's ServerState.config is
/// intentionally the boot-time snapshot because it owns socket-bound panel settings; using
/// that snapshot for worker/profile/user operations after an in-process restart is stale.
pub(super) async fn current_server_config(
    state: &Arc<ServerState>,
) -> Result<crate::config::server::ServerConfig, String> {
    current_server_config_with_revision(state)
        .await
        .map(|(config, _)| config)
}

/// Return the parsed config and a revision computed from the same trusted INI snapshot.
/// The lockout-policy editor uses both, so a concurrent edit cannot pair old policy
/// values with a newer revision token.
pub(super) async fn current_server_config_with_revision(
    state: &Arc<ServerState>,
) -> Result<(crate::config::server::ServerConfig, String), String> {
    current_server_config_snapshot(state)
        .await
        .map(|(config, revision, _)| (config, revision))
}

pub(super) async fn current_server_config_snapshot(
    state: &Arc<ServerState>,
) -> Result<
    (
        crate::config::server::ServerConfig,
        String,
        Option<crate::server::ConfigSourceSnapshot>,
    ),
    String,
> {
    let path = state.config_path.lock().await.clone();
    let Some(path) = path else {
        let raw = state.config.to_ini_string();
        return Ok((state.config.clone(), config::config_revision(&raw), None));
    };
    let source = crate::server::read_config_source(&path)
        .map_err(|error| format!("cannot read current server config '{}': {error}", path))?;
    let (config, findings) = crate::config::parse_server_config_reporting(source.text())
        .map_err(|error| format!("cannot parse current server config '{}': {error}", path))?;
    if !findings.is_empty() {
        return Err(format!(
            "current server config '{}' has {} unreadable or ambiguous value(s): {}",
            path,
            findings.len(),
            findings.join("; ")
        ));
    }
    source
        .validate_firewall_mode_trust(&config)
        .map_err(|error| error.to_string())?;
    source
        .validate_users_file_trust(&config)
        .map_err(|error| error.to_string())?;
    source
        .validate_tls_paths_trust(&config)
        .map_err(|error| error.to_string())?;
    for profile in &config.profiles {
        source
            .validate_identity_key_trust(profile)
            .map_err(|error| error.to_string())?;
    }
    Ok((config, config::config_revision(source.text()), Some(source)))
}

/// Load exactly the users union the data-plane will use for this config: the external
/// users file plus inline user/group sections, with the file taking precedence.
pub(super) fn effective_users(
    config: &crate::config::server::ServerConfig,
) -> Result<crate::config::users::UsersDb, String> {
    crate::server::load_users_db_for_runtime(config).map_err(|error| {
        format!(
            "cannot load users configuration '{}': {}",
            config.auth.users_file,
            crate::config::users::users_error_message(&error)
        )
    })
}

/// Merge a freshly locked external users DB with inline config entries and validate the
/// complete candidate before it is written. This closes the race where a concurrent file
/// edit was valid by itself but conflicted with an inline user or profile reservation.
pub(super) fn effective_users_from_external(
    config: &crate::config::server::ServerConfig,
    db: crate::config::users::UsersDb,
) -> anyhow::Result<crate::config::users::UsersDb> {
    crate::server::effective_users_from_external(config, db)
}

/// Return a mutually matching config/users view without consulting the supervisor's stale
/// boot-time ACL snapshot. Callers that mutate either file still take config_write_lock.
pub(super) async fn current_config_and_users(
    state: &Arc<ServerState>,
) -> Result<
    (
        crate::config::server::ServerConfig,
        crate::config::users::UsersDb,
    ),
    String,
> {
    let config = current_server_config(state).await?;
    let users = effective_users(&config)?;
    Ok((config, users))
}

#[cfg(test)]
mod current_state_tests {
    use super::effective_users_from_external;
    use crate::config::server::ServerConfig;
    use crate::config::users::{UserEntry, UsersDb};

    fn user(name: &str, enabled: bool) -> UserEntry {
        UserEntry {
            username: name.to_string(),
            password_hash: "test-hash".to_string(),
            enabled,
            ..Default::default()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn panel_rejects_untrusted_custom_users_file_from_current_ini() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-panel-users-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let users = dir.join("users.conf");
        let config_path = dir.join("server.conf");
        let raw = format!("[auth]\nusers_file = {}\n[profile:p]\n", users.display());
        std::fs::write(&config_path, &raw).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let state = crate::server::test_api_state(config, &config_path);
        let error = super::current_server_config(&state).await.unwrap_err();
        assert!(error.contains("auth.users_file"), "{error}");
        assert!(!users.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn candidate_union_keeps_file_precedence_and_inline_only_entries() {
        let mut config = ServerConfig::default();
        config.auth.users = vec![user("alice", true), user("bob", true)];
        let external = UsersDb {
            users: vec![user("alice", false)],
            ..Default::default()
        };

        let effective = effective_users_from_external(&config, external).unwrap();
        assert_eq!(effective.users.len(), 2);
        assert!(
            !effective
                .users
                .iter()
                .find(|entry| entry.username == "alice")
                .unwrap()
                .enabled
        );
        assert!(effective.users.iter().any(|entry| entry.username == "bob"));
    }
}
