use crate::config::users::{GroupTemplate, UserEntry, UserRoute, UsersDb};
use crate::server::control::{ExpectedUserState, UserStateRequest};
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

// Shared by the INI validation gate, panel saves, and user API.
pub(super) use crate::config::validate_argon2_hash;

/// Hash a plaintext password (Argon2id) and reversibly-encrypt it under the panel
/// key, so the config/QR can be re-issued later without the plaintext. Encryption
/// is best-effort: on key failure we still return the hash (enc = None) so user
/// creation isn't blocked — re-issue then needs a one-time reset.
pub(crate) async fn hash_and_enc(pw: &str) -> Result<(String, Option<String>), String> {
    let hash = super::hash::bounded_hash(pw.to_string()).await?;
    let enc = match crate::crypto::secret::encrypt_password(pw) {
        Ok(e) => Some(e),
        Err(e) => {
            log::warn!("could not encrypt password for re-issue: {}", e);
            None
        }
    };
    Ok((hash, enc))
}

/// Generate a strong random alphanumeric password (unambiguous alphabet).
pub(crate) fn gen_password(len: usize) -> String {
    use rand::prelude::*;
    const CS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| CS[rng.random_range(0..CS.len())] as char)
        .collect()
}

/// Validate `allowed_networks`: each entry must be an IPv4/IPv6 CIDR or bare IP.
/// String arrays are parsed strictly by `strings_from_json`.
///
/// This matters more than it used to: the destination ACL is now ENFORCED in the data
/// plane. Runtime compilation fails closed for an entirely malformed configured list,
/// but that would unexpectedly lock the user out. Reject at authoring time so the
/// operator sees the mistake. The API rejects blank entries before this gate.
fn validate_allowed_networks(nets: &[String]) -> Result<(), String> {
    for n in nets {
        let s = n.trim();
        if s.is_empty() {
            continue;
        }
        let ok = crate::util::is_valid_cidr(s) || s.parse::<std::net::IpAddr>().is_ok();
        if !ok {
            return Err(format!(
                "allowed_networks: {s:?} is not a valid IPv4/IPv6 CIDR or address"
            ));
        }
    }
    Ok(())
}

/// Validate a `static_ip` value: must be a bare IPv4 address.
///
/// The runtime parses it with `.ok()` and falls back to a dynamic address on failure —
/// SILENTLY, with no log line — so a typo looked saved in the panel while the user
/// quietly got a different address and any firewall rule keyed to the intended one
/// stopped matching. (Pool-membership is still checked at connect time, where the
/// profile's pool is known; that path does warn.)
fn validate_static_ip(ip: &str) -> Result<(), String> {
    let s = ip.trim();
    if s.is_empty() {
        return Ok(()); // empty = "no static IP", handled by the callers
    }
    if s.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!(
            "static_ip {s:?} is not a valid IPv4 address (e.g. 10.10.10.50); leave empty for a \
             dynamic address"
        ));
    }
    Ok(())
}

fn validate_static_ipv6(ip: &str) -> Result<(), String> {
    let value = ip.trim();
    if value.is_empty() {
        return Ok(());
    }
    let address = value.parse::<std::net::Ipv6Addr>().map_err(|_| {
        format!(
            "static_ipv6 {value:?} is not a valid bare IPv6 address; leave empty for a dynamic address"
        )
    })?;
    crate::config::server::validate_tunnel_ipv6_address("static_ipv6", address)
}

/// Validate fields whose permissive `as_*` fallback could report a successful no-op
/// or enable a newly created account after a type error. Do this before hashing or locks.
fn access_schedule_patch(
    body: &Value,
) -> Result<Option<Option<crate::config::users::AccessSchedule>>, String> {
    let Some(value) = body.get("access_schedule") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(None));
    }
    let policy: crate::config::users::AccessSchedule =
        serde_json::from_value(value.clone()).map_err(|_| "Invalid access schedule".to_string())?;
    policy.validate().map_err(|error| error.to_string())?;
    Ok(Some(Some(policy)))
}

#[test]
fn access_schedule_patch_distinguishes_omission_clear_and_invalid_policy() {
    assert_eq!(access_schedule_patch(&json!({})).unwrap(), None);
    assert_eq!(
        access_schedule_patch(&json!({"access_schedule":null})).unwrap(),
        Some(None)
    );
    let body = json!({"access_schedule":{
        "mode":"allow","utc_offset_minutes":345,
        "blocked_until":100,"allowed_until":500,"pause_from":200,"pause_until":300,
        "windows":[{"days":[1,2],"start_minute":540,"end_minute":1080}]
    }});
    let before = UserEntry {
        username: "alice".into(),
        ..UserEntry::default()
    };
    let mut after = before.clone();
    after.access_schedule = access_schedule_patch(&body).unwrap().flatten();
    assert_ne!(user_revision(&before), user_revision(&after));
    let mut fresh = before.clone();
    merge_changed_fields(&before, &after, &mut fresh);
    assert_eq!(fresh.access_schedule, after.access_schedule);
    assert_eq!(
        listed_users(vec![fresh])[0]["access_schedule"]["mode"],
        "allow"
    );
    for bad in [
        json!({"mode":"allow","utc_offset_minutes":0,"windows":[]}),
        json!({"mode":"deny","utc_offset_minutes":1,"windows":[],"blocked_until":120}),
        json!({"mode":"deny","utc_offset_minutes":0,"windows":[],"blocked_until":120,"allowed_until":120}),
        json!({"mode":"deny","utc_offset_minutes":0,"windows":[],"pause_from":120}),
        json!({"mode":"deny","utc_offset_minutes":0,"windows":[],"pause_from":130,"pause_until":120}),
        json!({"mode":"deny","utc_offset_minutes":0,"windows":[],"blocked_until":120,"extra":false}),
    ] {
        assert!(access_schedule_patch(&json!({"access_schedule":bad})).is_err());
    }
}

fn validate_user_body(body: &Value) -> Result<(), String> {
    if body
        .get("peer_direct_disabled")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("peer_direct_disabled must be a boolean".into());
    }
    super::require_json_object(body)?;
    for key in ["password", "password_hash"] {
        if body.get(key).is_some_and(|value| !value.is_string()) {
            return Err(format!("{key} must be a string"));
        }
    }
    if body.get("enabled").is_some_and(|value| !value.is_boolean()) {
        return Err("enabled must be a boolean".to_string());
    }
    if body
        .get("bandwidth")
        .is_some_and(|value| !value.is_object())
    {
        return Err("bandwidth must be an object".to_string());
    }
    Ok(())
}

/// Read a nullable string field from a partial JSON update.
///
/// The three states are intentionally distinct:
/// - missing key => leave the stored value unchanged;
/// - `null` or a blank string => clear the stored value;
/// - non-empty string => store its trimmed value.
///
/// Treating `null` like a missing key made the Users form report success while retaining
/// `static_ip`, `static_ipv6` and `group`, because the browser uses `null` for an emptied
/// optional input. Reject other JSON types instead of silently turning a malformed update
/// into a no-op.
fn nullable_trimmed_string(body: &Value, key: &str) -> Result<Option<Option<String>>, String> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(value)) => {
            let value = value.trim();
            Ok(Some((!value.is_empty()).then(|| value.to_string())))
        }
        Some(value) => Err(format!("{key} must be a string or null (got {value})")),
    }
}

/// The other user already holding `ip` as their static address, if any.
///
/// Two users cannot share one static address: `IpPool::allocate_fixed` hands it to
/// whoever connects last and evicts the previous holder, so a duplicate makes the pair
/// flap — each reconnect steals the address back from the other, forever. Nothing
/// downstream can resolve that, so reject it where it is authored.
fn static_ip_owner(
    users: &crate::config::users::UsersDb,
    ip: &str,
    except: &str,
) -> Option<String> {
    users
        .users
        .iter()
        .find(|u| u.username != except && u.static_ip.as_deref() == Some(ip))
        .map(|u| u.username.clone())
}

fn static_ipv6_owner(db: &UsersDb, ip: &str, except: &str) -> Option<String> {
    db.users
        .iter()
        .find(|user| user.username != except && user.static_ipv6.as_deref() == Some(ip))
        .map(|user| user.username.clone())
}

/// Narrow a JSON-supplied limit to `u32`, REJECTING an out-of-range value instead of
/// letting `as u32` wrap.
///
/// The panel sends JSON numbers (parsed as `u64`) while the stored fields are `u32`. A
/// bare `as u32` wraps silently: `4294967296` becomes `0` — and `0` means UNLIMITED for
/// both bandwidth (`RateBucket::consume` short-circuits on 0) and `max_sessions` (the cap
/// is only enforced `if max_sessions > 0`). So an out-of-range number quietly REMOVED the
/// limit instead of erroring, and the update path additionally shipped the untruncated
/// `u64` to the worker while writing the truncated value to disk.
/// Read an OPTIONAL numeric limit from a JSON body, distinguishing "absent" from
/// "present but invalid".
///
/// `Value::as_u64()` returns `None` for a negative (`-5`), fractional (`1.5`) or
/// string (`"abc"`) value exactly as it does for a missing key — so the old
/// `.as_u64().unwrap_or(0)` turned an operator typo into `0`, which means UNLIMITED
/// for bandwidth, sessions and data caps. That is a fail-OPEN default reported as
/// success. Returns `Ok(None)` only when the key is genuinely absent/null.
fn opt_u32_limit(body: &Value, key: &str) -> Result<Option<u32>, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) => u32_limit(n, key).map(Some),
            None => Err(format!(
                "{key} must be a non-negative whole number (got {v}); 0 means unlimited"
            )),
        },
    }
}

fn u32_limit(n: u64, what: &str) -> Result<u32, String> {
    if n <= u32::MAX as u64 {
        Ok(n as u32)
    } else {
        Err(format!(
            "{what} must be between 0 and {} (got {}); 0 means unlimited",
            u32::MAX,
            n
        ))
    }
}

fn strings_from_json(body: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(value) = body.get(key) else {
        return Ok(Vec::new());
    };
    let entries = value
        .as_array()
        .ok_or_else(|| format!("{key} must be an array of strings"))?;
    entries
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let text = value
                .as_str()
                .ok_or_else(|| format!("{key}[{index}] must be a string"))?
                .trim();
            if text.is_empty() {
                return Err(format!("{key}[{index}] must not be empty"));
            }
            Ok(text.to_string())
        })
        .collect()
}

/// Parse a JSON array of `{cidr, gateway?, metric?}` into per-user routes.
///
/// REJECTS (instead of silently skipping) an entry whose CIDR is missing or
/// malformed, or whose gateway is not a bare next-hop IP. Silently dropping such
/// an entry is how a route typed in the panel could vanish without a word and
/// never reach any client — the admin sees it "saved" and nothing happens.
fn routes_from_json(v: &Value) -> Result<Vec<UserRoute>, String> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| "routes must be an array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for r in arr {
        let cidr = r["cidr"].as_str().unwrap_or("").trim().to_string();
        if !crate::util::is_valid_cidr(&cidr) {
            return Err(format!(
                "route CIDR is missing or invalid ({:?}). The network goes in the CIDR field, \
                 e.g. 172.16.20.0/24 — `gateway` takes a next-hop IP, not a subnet.",
                cidr
            ));
        }
        let gateway = nullable_trimmed_string(r, "gateway")?.flatten();
        if let Some(gw) = &gateway {
            if !crate::util::is_valid_gateway(gw) {
                return Err(format!(
                    "route {} — gateway must be a bare next-hop IP (e.g. 10.0.0.1) or empty; got {:?}.",
                    cidr, gw
                ));
            }
        }
        let metric = match r.get("metric") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let raw = value.as_u64().ok_or_else(|| {
                    format!(
                        "route {cidr} — metric must be an integer from 0 to {}",
                        u32::MAX
                    )
                })?;
                Some(
                    u32::try_from(raw)
                        .map_err(|_| format!("route {cidr} — metric {raw} exceeds {}", u32::MAX))?,
                )
            }
        };
        out.push(UserRoute {
            cidr,
            gateway,
            metric,
        });
    }
    Ok(out)
}

/// Ask the supervisor to SIGHUP the data-plane worker so it hot-reloads the
/// users file after a panel-side change (the panel owns its own users_db copy;
/// the worker is a separate process that re-reads the file on signal).
pub(super) async fn reload_worker(state: &Arc<ServerState>) -> bool {
    if let Some(tx) = &state.worker_tx {
        return tx.send(crate::server::WorkerCmd::ReloadUsers).await.is_ok();
    }
    false
}

async fn confirm_worker_state(
    state: &Arc<ServerState>,
    username: &str,
    users_file: String,
    expected: ExpectedUserState,
) -> anyhow::Result<()> {
    crate::server::control::supervised_command(
        state,
        json!({
            "cmd": "reload-user-state",
            "username": username,
            "user_state": UserStateRequest { users_file, expected },
        }),
    )
    .await?;
    Ok(())
}

async fn confirm_saved_change(
    state: &Arc<ServerState>,
    username: &str,
    users_file: String,
    expected: ExpectedUserState,
    message: String,
) -> Json<Value> {
    match confirm_worker_state(state, username, users_file, expected).await {
        Ok(()) => Json(json!({"ok": true, "message": message})),
        Err(error) => Json(json!({
            "ok": false,
            "saved": true,
            "error": format!("{message} on disk. VPN worker did not confirm the change: {error}")
        })),
    }
}

/// Distinguish a pre-publication refusal from a published but unsynced INI.
/// Refresh the panel and request worker reload after publication even when the
/// API returns failure: the file now contains the candidate's permissions.
pub(super) async fn users_write_failure(
    state: &Arc<ServerState>,
    config: &crate::config::server::ServerConfig,
    users_file: &str,
    error: anyhow::Error,
) -> Value {
    let published = crate::util::atomic_write_was_published(&error);
    let mut message = format!(
        "could not confirm users file update '{}': {}",
        users_file, error
    );
    let mut reload_requested = false;
    if published {
        match super::effective_users(config) {
            Ok(fresh) => *state.users_db.write().await = fresh,
            Err(readback) => message.push_str(&format!("; readback failed: {readback}")),
        }
        reload_requested = reload_worker(state).await;
        message.push_str("; change published, durability uncertain");
        message.push_str(if reload_requested {
            "; worker reload requested"
        } else {
            "; worker reload unavailable"
        });
    } else {
        message.push_str(" — change NOT applied");
    }
    json!({"ok": false, "error": message, "published": published, "reload_requested": reload_requested})
}

#[derive(serde::Deserialize)]
pub struct UserListQuery {
    page: Option<u32>,
    per_page: Option<u32>,
}

pub(crate) fn user_revision(user: &UserEntry) -> String {
    // Include password updates even though the public JSON deliberately omits
    // credentials. Canonicalize maps so a fresh parse has the same revision.
    let mut public = json!(user);
    public.sort_all_objects();
    let mut revision = vec![public, json!(user.password_hash), json!(user.password_enc)];
    if let Some(id) = &user.usage_id {
        revision.push(json!(id));
    }
    super::config::config_revision(&json!(revision).to_string())
}

pub(super) fn valid_user_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[test]
fn user_revision_is_stable_and_checks_credential_changes() {
    let mut entry = UserEntry {
        username: "alice".into(),
        password_hash: "old-test-verifier".into(),
        ..Default::default()
    };
    entry.metadata.insert("a".into(), "test".into());
    entry.metadata.insert("b".into(), "test".into());
    let revision = user_revision(&entry);
    let mut reordered = entry.clone();
    reordered.metadata = [("b".into(), "test".into()), ("a".into(), "test".into())].into();
    assert_eq!(user_revision(&reordered), revision);
    assert!(valid_user_revision(&revision));
    assert!(check_user_revision(Some(&revision), Some(&entry)).is_ok());
    entry.password_hash = "new-test-verifier".into();
    let conflict = check_user_revision(Some(&revision), Some(&entry)).unwrap_err();
    assert_eq!(conflict.current, Some(user_revision(&entry)));
    assert!(check_user_revision(Some(&revision), None)
        .unwrap_err()
        .current
        .is_none());
    assert!(check_user_revision(None, Some(&entry)).is_ok());
}

pub(super) fn invalid_user_revision() -> Json<Value> {
    Json(
        json!({"ok": false, "kind": "invalid_user_revision", "error": "Expected a valid user revision"}),
    )
}

pub(super) fn user_revision_header(headers: &HeaderMap) -> Result<Option<&str>, Json<Value>> {
    match headers.get("x-qeli-revision").map(|value| value.to_str()) {
        None => Ok(None),
        Some(Ok(revision)) if valid_user_revision(revision) => Ok(Some(revision)),
        _ => Err(invalid_user_revision()),
    }
}

pub(crate) const USER_REVISION_CONFLICT: &str =
    "The user changed or was removed. Reload and review before retrying.";

#[derive(Debug, thiserror::Error)]
#[error("{USER_REVISION_CONFLICT}")]
pub(crate) struct UserRevisionConflict {
    current: Option<String>,
}

impl UserRevisionConflict {
    pub(super) fn response(&self) -> Json<Value> {
        Json(
            json!({"ok": false, "kind": "user_revision_conflict", "error": self.to_string(),
            "current_revision": self.current}),
        )
    }
}

pub(crate) fn check_user_revision(
    expected: Option<&str>,
    current: Option<&UserEntry>,
) -> Result<(), UserRevisionConflict> {
    if let Some(expected) = expected {
        let current = current.map(user_revision);
        if current.as_deref() != Some(expected) {
            return Err(UserRevisionConflict { current });
        }
    }
    Ok(())
}

fn listed_users(rows: Vec<UserEntry>) -> Vec<Value> {
    rows.into_iter()
        .map(|user| {
            let mut item = json!(user);
            item["access_schedule"] = json!(user.access_schedule);
            item["revision"] = json!(user_revision(&user));
            item
        })
        .collect()
}

pub async fn list_users(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(query): Query<UserListQuery>,
) -> Result<Json<Value>, AuthError> {
    let pagination = match super::Pagination::optional(query.page, query.per_page) {
        Ok(pagination) => pagination,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let (_, mut users) = match super::current_config_and_users(&state).await {
        Ok(current) => current,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Some(pagination) = pagination {
        users.users.sort_by(|a, b| a.username.cmp(&b.username));
        let (rows, page) = pagination.apply(users.users);
        return Ok(Json(
            json!({ "ok": true, "users": listed_users(rows), "groups": users.groups, "pagination": page, "access_schedule_supported": true, "access_periods_supported": true }),
        ));
    }
    Ok(Json(
        json!({ "ok": true, "users": listed_users(users.users), "groups": users.groups, "access_schedule_supported": true, "access_periods_supported": true }),
    ))
}

pub async fn get_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
) -> Result<Json<Value>, AuthError> {
    let (_, users) = match super::current_config_and_users(&state).await {
        Ok(current) => current,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    match users.users.iter().find(|u| u.username == username) {
        Some(user) => Ok(Json(
            json!({ "ok": true, "user": user, "revision": user_revision(user), "access_schedule_supported": true, "access_periods_supported": true }),
        )),
        None => Ok(Json(super::err_json(format!(
            "user '{}' not found",
            username
        )))),
    }
}

pub async fn peer_policy(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
) -> Json<Value> {
    let (saved, worker) = tokio::join!(
        super::current_config_and_users(&state),
        super::status::control(json!({"cmd": "peer-user-policy", "username": username})),
    );
    // A malformed INI can block reading the saved value and cause a rejected reload.
    // Keep reporting the last accepted worker policy in that case.
    let saved_disabled = match saved {
        Ok((_, users)) => match users.find_user(&username) {
            Some(user) => Some(user.peer_direct_disabled),
            None => return Json(super::err_json("User not found")),
        },
        Err(_) => None,
    };
    let worker = worker
        .filter(|reply| reply["ok"] == true)
        .and_then(|reply| serde_json::from_str::<Value>(reply["message"].as_str()?).ok());
    Json(json!({
        "ok": true,
        "saved_disabled": saved_disabled,
        "effective_disabled": worker.as_ref().and_then(|reply| reply["effective_disabled"].as_bool()),
        "last_reload_failed": worker.as_ref().and_then(|reply| reply["last_reload_failed"].as_bool()),
    }))
}

pub async fn create_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(create_user_transaction(state, body))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn create_user_transaction(
    state: Arc<ServerState>,
    body: Value,
) -> Result<Json<Value>, AuthError> {
    if let Err(error) = validate_user_body(&body) {
        return Ok(Json(super::err_json(error)));
    }
    let username = body["username"].as_str().unwrap_or("").to_string();
    let access_schedule = match access_schedule_patch(&body) {
        Ok(value) => value.flatten(),
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if username.is_empty() {
        return Ok(Json(super::err_json("username required")));
    }
    let static_ip = match nullable_trimmed_string(&body, "static_ip") {
        Ok(value) => value.flatten(),
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let static_ipv6 = match nullable_trimmed_string(&body, "static_ipv6") {
        Ok(value) => value.flatten(),
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let group = match nullable_trimmed_string(&body, "group") {
        Ok(value) => value.flatten(),
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    // Restrict to a safe charset (alnum + . _ -) and a sane length so a username can't
    // break the INI users file / control-channel JSON / downstream find() matching.
    if username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Ok(Json(super::err_json(
            "username must be 1-64 chars of letters, digits, '.', '_', '-'",
        )));
    }
    // Accept a plaintext `password` (server hashes + reversibly-encrypts it so the
    // config can be re-issued later) or a pre-computed `password_hash` (legacy, not
    // re-issuable). Argon2 runs before we take the users lock.
    let (password_hash, password_enc) = {
        let plaintext = body["password"].as_str().unwrap_or("");
        if !plaintext.is_empty() {
            match hash_and_enc(plaintext).await {
                Ok(v) => v,
                Err(e) => return Ok(Json(super::err_json(e))),
            }
        } else {
            let h = body["password_hash"].as_str().unwrap_or("").to_string();
            if h.is_empty() {
                return Ok(Json(super::err_json(
                    "password (or password_hash) required",
                )));
            }
            if let Err(e) = validate_argon2_hash(&h) {
                return Ok(Json(super::err_json(e)));
            }
            (h, None)
        }
    };

    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let current_users = match super::effective_users(&config) {
        Ok(users) => users,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut users = state.users_db.write().await;
    *users = current_users;
    if users.users.iter().any(|u| u.username == username) {
        return Ok(Json(super::err_json(format!(
            "user '{}' already exists",
            username
        ))));
    }
    if let Err(error) = config.ensure_inter_profile_account_unreferenced(&username) {
        return Ok(Json(super::err_json(error.to_string())));
    }
    if let Some(ip) = static_ip.as_deref() {
        if let Err(e) = validate_static_ip(ip) {
            return Ok(Json(super::err_json(e)));
        }
        if let Some(other) = static_ip_owner(&users, ip, &username) {
            return Ok(Json(super::err_json(format!(
                "static_ip {} is already assigned to user '{}' — two users cannot share one \
                 address (they would evict each other on every reconnect)",
                ip, other
            ))));
        }
    }
    if let Some(ip) = static_ipv6.as_deref() {
        if let Err(error) = validate_static_ipv6(ip) {
            return Ok(Json(super::err_json(error)));
        }
        if let Some(other) = static_ipv6_owner(&users, ip, &username) {
            return Ok(Json(super::err_json(format!(
                "static_ipv6 {} is already assigned to user '{}' — two users cannot share one address",
                ip, other
            ))));
        }
    }

    let routes = match routes_from_json(&body["routes"]) {
        Ok(r) => r,
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    // Range-check the numeric limits BEFORE building the user: a wrapped `as u32` would
    // silently mean "unlimited" (see `u32_limit`).
    let bw = &body["bandwidth"];
    let limit_mbps = match opt_u32_limit(bw, "limit_mbps") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let burst_mbps = match opt_u32_limit(bw, "burst_mbps") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let max_sessions = match opt_u32_limit(&body, "max_sessions") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let allowed_networks_new = match strings_from_json(&body, "allowed_networks") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let profiles = match strings_from_json(&body, "profiles") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let client_subnets = match strings_from_json(&body, "client_subnets") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Err(e) = validate_allowed_networks(&allowed_networks_new) {
        return Ok(Json(super::err_json(e)));
    }
    let new_user = UserEntry {
        username: username.clone(),
        // Read-only API metadata: do not accept a caller-supplied creation date.
        created_at: UserEntry::creation_time_now(),
        usage_id: Some(UserEntry::new_usage_id()),
        password_hash,
        password_enc,
        enabled: body["enabled"].as_bool().unwrap_or(true),
        peer_direct_disabled: body["peer_direct_disabled"].as_bool().unwrap_or(false),
        access_schedule,
        static_ip,
        static_ipv6,
        bandwidth: crate::config::users::BandwidthLimit {
            limit_mbps,
            burst_mbps,
        },
        group,
        allowed_networks: allowed_networks_new,
        max_sessions,
        profiles,
        routes,
        client_subnets,
        ..Default::default()
    };
    let mut candidate_users = users.clone();
    candidate_users.users.push(new_user.clone());
    if let Err(error) = crate::server::validate_static_address_sources(&config, &candidate_users) {
        return Ok(Json(super::err_json(format!(
            "static address conflicts with the active profile configuration: {error}"
        ))));
    }
    // Append on a freshly re-read copy: this process's view may lag the file (the worker
    // rewrites it on any control-socket change), and writing it back verbatim reverted
    // whatever it had missed. Re-check the name there too — it may have appeared since.
    let users_file = config.auth.users_file.clone();
    let revision = user_revision(&new_user);
    let taken = match super::audited_users_update(&users_file, &config, |db| {
        let taken = db.users.iter().any(|u| u.username == new_user.username);
        if !taken {
            db.users.push(new_user);
        }
        let effective = super::effective_users_from_external(&config, db.clone())?;
        Ok((taken, effective))
    }) {
        Ok((_fresh, (taken, effective))) => {
            *users = effective;
            taken
        }
        Err(e) => {
            log::error!("Failed to save users file after create: {}", e);
            drop(users);
            return Ok(Json(
                users_write_failure(&state, &config, &users_file, e).await,
            ));
        }
    };
    if taken {
        return Ok(Json(super::err_json(format!(
            "user '{}' already exists (created concurrently)",
            username
        ))));
    }
    drop(users);
    Ok(confirm_saved_change(
        &state,
        &username,
        users_file,
        ExpectedUserState::Revision { revision },
        format!("user '{username}' created"),
    )
    .await)
}

/// Copy onto `slot` only the fields that differ between `before` (the entry as this
/// process last saw it) and `after` (the same entry with this request's edits applied).
///
/// A wholesale `*slot = after` reverts anything ANOTHER writer changed in the meantime —
/// the worker applies `set-bandwidth`, `set-limit` and expiry over the control socket, and
/// the panel's snapshot can easily predate that. Comparing field by field means an edit to
/// the password touches the password and nothing else, so two writers only collide when
/// they genuinely edit the SAME field.
///
/// `username` is deliberately not merged: it is the key we matched on.
fn merge_changed_fields(
    before: &crate::config::users::UserEntry,
    after: &crate::config::users::UserEntry,
    slot: &mut crate::config::users::UserEntry,
) {
    if after.password_hash != before.password_hash {
        slot.password_hash = after.password_hash.clone();
    }
    if after.password_enc != before.password_enc {
        slot.password_enc = after.password_enc.clone();
    }
    if after.static_ip != before.static_ip {
        slot.static_ip = after.static_ip.clone();
    }
    if after.static_ipv6 != before.static_ipv6 {
        slot.static_ipv6 = after.static_ipv6.clone();
    }
    if after.enabled != before.enabled {
        slot.enabled = after.enabled;
    }
    if after.allowed_networks != before.allowed_networks {
        slot.allowed_networks = after.allowed_networks.clone();
    }
    if after.group != before.group {
        slot.group = after.group.clone();
    }
    if after.max_sessions != before.max_sessions {
        slot.max_sessions = after.max_sessions;
    }
    if after.data_limit_gb != before.data_limit_gb {
        slot.data_limit_gb = after.data_limit_gb;
    }
    if after.expire_at != before.expire_at {
        slot.expire_at = after.expire_at;
    }
    if after.profiles != before.profiles {
        slot.profiles = after.profiles.clone();
    }
    if after.bandwidth != before.bandwidth {
        slot.bandwidth = after.bandwidth.clone();
    }
    if after.metadata != before.metadata {
        slot.metadata = after.metadata.clone();
    }
    if after.routes != before.routes {
        slot.routes = after.routes.clone();
    }
    if after.peer_direct_disabled != before.peer_direct_disabled {
        slot.peer_direct_disabled = after.peer_direct_disabled;
    }
    if after.access_schedule != before.access_schedule {
        slot.access_schedule = after.access_schedule.clone();
    }
    if after.client_subnets != before.client_subnets {
        slot.client_subnets = after.client_subnets.clone();
    }
}

pub async fn update_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(update_user_transaction(state, username, body))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn update_user_transaction(
    state: Arc<ServerState>,
    username: String,
    body: Value,
) -> Result<Json<Value>, AuthError> {
    if let Err(error) = validate_user_body(&body) {
        return Ok(Json(super::err_json(error)));
    }
    let expected_revision = match body.get("expected_revision") {
        None => None,
        Some(Value::String(revision)) if valid_user_revision(revision) => Some(revision.as_str()),
        Some(_) => return Ok(invalid_user_revision()),
    };
    let static_ip_update = match nullable_trimmed_string(&body, "static_ip") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let static_ipv6_update = match nullable_trimmed_string(&body, "static_ipv6") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let group_update = match nullable_trimmed_string(&body, "group") {
        Ok(value) => value,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    // KDF must not occupy a users/config write lock while its blocking job runs.
    let password_update = if let Some(pw) = body["password"].as_str().filter(|p| !p.is_empty()) {
        match hash_and_enc(pw).await {
            Ok(value) => Some(value),
            Err(error) => return Ok(Json(super::err_json(error))),
        }
    } else {
        None
    };
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let current_users = match super::effective_users(&config) {
        Ok(users) => users,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut users = state.users_db.write().await;
    *users = current_users;
    let existing = users.users.iter().find(|u| u.username == username);
    if let Err(conflict) = check_user_revision(expected_revision, existing) {
        return Ok(conflict.response());
    }
    // Check the static-IP collision BEFORE taking the mutable borrow below (and before
    // any mutation): two users sharing one static address evict each other forever.
    if let Some(ip) = static_ip_update.as_ref().and_then(|value| value.as_deref()) {
        if let Err(e) = validate_static_ip(ip) {
            return Ok(Json(super::err_json(e)));
        }
        if let Some(other) = static_ip_owner(&users, ip, &username) {
            return Ok(Json(super::err_json(format!(
                "static_ip {} is already assigned to user '{}' — two users cannot share one \
                 address (they would evict each other on every reconnect)",
                ip, other
            ))));
        }
    }
    if let Some(ip) = static_ipv6_update
        .as_ref()
        .and_then(|value| value.as_deref())
    {
        if let Err(error) = validate_static_ipv6(ip) {
            return Ok(Json(super::err_json(error)));
        }
        if let Some(other) = static_ipv6_owner(&users, ip, &username) {
            return Ok(Json(super::err_json(format!(
                "static_ipv6 {} is already assigned to user '{}' — two users cannot share one address",
                ip, other
            ))));
        }
    }
    // Build the candidate on the in-memory entry, then merge only changed fields into a
    // freshly locked disk copy below. The in-memory database is replaced only after that
    // atomic update succeeds.
    match existing {
        Some(before) => {
            let mut edited = before.clone();
            // New password: plaintext (re-hashed + re-encrypted for re-issue) is
            // preferred; a bare password_hash is still accepted (legacy) but clears
            // the re-issue copy since we can't encrypt what we never see.
            // Empty `password` falls through to `password_hash` (was: an empty-but-present
            // password entered this branch and no-op'd, ignoring a supplied hash).
            if let Some((hash, encrypted)) = password_update {
                edited.password_hash = hash;
                edited.password_enc = encrypted;
            } else if let Some(v) = body["password_hash"].as_str().filter(|v| !v.is_empty()) {
                if let Err(e) = validate_argon2_hash(v) {
                    return Ok(Json(super::err_json(e)));
                }
                edited.password_hash = v.to_string();
                edited.password_enc = None;
            }
            if let Some(v) = body["enabled"].as_bool() {
                edited.enabled = v;
            }
            if let Some(static_ip) = static_ip_update {
                edited.static_ip = static_ip;
            }
            if let Some(static_ipv6) = static_ipv6_update {
                edited.static_ipv6 = static_ipv6;
            }
            if let Some(group) = group_update {
                edited.group = group;
            }
            // An INVALID value is now an error, not a silent no-op: `as_u64()` returns
            // None for "-5"/"1.5"/"abc" exactly as for a missing key, so the old
            // `if let Some(..)` reported success while leaving the limit untouched.
            if let Some(bw) = body.get("bandwidth") {
                match opt_u32_limit(bw, "limit_mbps") {
                    Ok(Some(limit)) => {
                        edited.bandwidth.limit_mbps = limit;
                    }
                    Ok(None) => {}
                    Err(e) => return Ok(Json(super::err_json(e))),
                }
                match opt_u32_limit(bw, "burst_mbps") {
                    Ok(Some(v)) => edited.bandwidth.burst_mbps = v,
                    Ok(None) => {}
                    Err(e) => return Ok(Json(super::err_json(e))),
                }
            }
            match opt_u32_limit(&body, "max_sessions") {
                Ok(Some(v)) => edited.max_sessions = v,
                Ok(None) => {}
                Err(e) => return Ok(Json(super::err_json(e))),
            }
            if body.get("allowed_networks").is_some() {
                let nets = match strings_from_json(&body, "allowed_networks") {
                    Ok(value) => value,
                    Err(error) => return Ok(Json(super::err_json(error))),
                };
                if let Err(e) = validate_allowed_networks(&nets) {
                    return Ok(Json(super::err_json(e)));
                }
                edited.allowed_networks = nets;
            }
            if body.get("profiles").is_some() {
                edited.profiles = match strings_from_json(&body, "profiles") {
                    Ok(value) => value,
                    Err(error) => return Ok(Json(super::err_json(error))),
                };
            }
            if body.get("routes").is_some() {
                match routes_from_json(&body["routes"]) {
                    Ok(r) => edited.routes = r,
                    Err(e) => return Ok(Json(super::err_json(e))),
                }
            }
            if let Some(value) = body["peer_direct_disabled"].as_bool() {
                edited.peer_direct_disabled = value;
            }
            match access_schedule_patch(&body) {
                Ok(Some(value)) => edited.access_schedule = value,
                Ok(None) => {}
                Err(error) => return Ok(Json(super::err_json(error))),
            }
            if body.get("client_subnets").is_some() {
                edited.client_subnets = match strings_from_json(&body, "client_subnets") {
                    Ok(value) => value,
                    Err(error) => return Ok(Json(super::err_json(error))),
                };
            }
            let mut candidate_users = users.clone();
            if let Some(candidate) = candidate_users
                .users
                .iter_mut()
                .find(|user| user.username == username)
            {
                *candidate = edited.clone();
            }
            if let Err(error) =
                crate::server::validate_static_address_sources(&config, &candidate_users)
            {
                return Ok(Json(super::err_json(format!(
                    "static address conflicts with the active profile configuration: {error}"
                ))));
            }
            // Persist just THIS entry onto a freshly re-read file. Writing the whole
            // in-memory database back is what let one edit revert another writer's — most
            // visibly its own follow-up `set-bandwidth`, which the worker applied to its
            // older snapshot and saved over the password this call had just written.
            //
            // But writing the whole ENTRY was still wrong for the same reason one level
            // down: the mutable entry used to be a handle into this process's snapshot,
            // which may predate a field the worker changed over the control socket
            // (bandwidth, data limit, expiry). Overwriting the fresh entry wholesale
            // reverted those. So diff the
            // entry against its pre-edit state and copy over ONLY what this request
            // actually changed, leaving every other field at whatever the file now holds.
            let users_file = config.auth.users_file.clone();
            let applied = match super::audited_users_update(&users_file, &config, |db| {
                let current = db
                    .users
                    .iter()
                    .find(|u| u.username == username)
                    .or_else(|| config.auth.users.iter().find(|u| u.username == username));
                check_user_revision(expected_revision, current)?;
                let applied = match db.users.iter_mut().find(|u| u.username == username) {
                    Some(slot) => {
                        merge_changed_fields(before, &edited, slot);
                        true
                    }
                    None if config.auth.users.iter().any(|u| u.username == username) => {
                        // An inline user becomes a file override; the file copy wins at runtime.
                        db.users.push(edited.clone());
                        true
                    }
                    None => false,
                };
                let effective = super::effective_users_from_external(&config, db.clone())?;
                Ok((applied, effective))
            }) {
                Ok((_fresh, (applied, effective))) => {
                    *users = effective;
                    applied
                }
                Err(e) => {
                    if let Some(conflict) = e.downcast_ref::<UserRevisionConflict>() {
                        return Ok(conflict.response());
                    }
                    log::error!("Failed to save users file after update: {}", e);
                    drop(users);
                    return Ok(Json(
                        users_write_failure(&state, &config, &users_file, e).await,
                    ));
                }
            };
            if !applied {
                return Ok(Json(super::err_json(format!(
                    "user '{}' was deleted concurrently — change NOT applied",
                    username
                ))));
            }
            let revision = user_revision(
                users
                    .users
                    .iter()
                    .find(|user| user.username == username)
                    .expect("updated user is present"),
            );
            drop(users);
            if let Err(error) = confirm_worker_state(
                &state,
                &username,
                users_file,
                ExpectedUserState::Revision {
                    revision: revision.clone(),
                },
            )
            .await
            {
                return Ok(Json(json!({
                    "ok": false,
                    "saved": true,
                    "revision": revision,
                    "error": format!("User settings saved. VPN worker did not confirm the change: {error}")
                })));
            }
            if let Some(disabled) = body["peer_direct_disabled"].as_bool() {
                log::info!(
                    "Panel direct peer account policy applied: user='{}' disabled={disabled}",
                    crate::util::log_identity(&username)
                );
            }
            Ok(Json(
                json!({"ok": true, "message": format!("user '{}' updated", username),
                    "revision": revision, "reload_requested": true}),
            ))
        }
        None => Ok(Json(super::err_json(format!(
            "user '{}' not found",
            username
        )))),
    }
}

pub async fn delete_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(delete_user_transaction(state, username, headers))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn delete_user_transaction(
    state: Arc<ServerState>,
    username: String,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let expected_revision = match user_revision_header(&headers) {
        Ok(expected) => expected,
        Err(reply) => return Ok(reply),
    };
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    if let Err(error) = config.ensure_inter_profile_account_unreferenced(&username) {
        return Ok(Json(super::err_json(error.to_string())));
    }
    let users_file = config.auth.users_file.clone();
    let mut users = state.users_db.write().await;
    // Delete on a freshly re-read copy: this process's snapshot may predate changes the
    // worker made over the control socket, and writing it back verbatim reverted them.
    let outcome = super::audited_users_update(&users_file, &config, |db| {
        let current = db
            .users
            .iter()
            .find(|user| user.username == username)
            .or_else(|| {
                config
                    .auth
                    .users
                    .iter()
                    .find(|user| user.username == username)
            });
        check_user_revision(expected_revision, current)?;
        if config
            .auth
            .users
            .iter()
            .any(|user| user.username == username)
        {
            anyhow::bail!(
                "user '{}' is defined inline in server.conf; remove that [user:*] section or disable the user instead",
                username
            );
        }
        let before = db.users.len();
        db.users.retain(|u| u.username != username);
        let removed = db.users.len() < before;
        let effective = super::effective_users_from_external(&config, db.clone())?;
        Ok((removed, effective))
    });
    let removed = match outcome {
        Ok((_fresh, (removed, effective))) => {
            *users = effective;
            removed
        }
        Err(e) => {
            if let Some(conflict) = e.downcast_ref::<UserRevisionConflict>() {
                return Ok(conflict.response());
            }
            log::error!("Failed to save users file after delete: {}", e);
            drop(users);
            return Ok(Json(
                users_write_failure(&state, &config, &users_file, e).await,
            ));
        }
    };
    if removed {
        drop(users);
        if let Err(error) = confirm_worker_state(
            &state,
            &username,
            users_file,
            ExpectedUserState::Deleted { deleted: true },
        )
        .await
        {
            return Ok(Json(json!({
                "ok": false,
                "saved": true,
                "error": format!("Account removed from disk. VPN worker did not confirm the deletion: {error}")
            })));
        }
        Ok(Json(
            json!({"ok": true, "message": format!("user '{}' deleted", username)}),
        ))
    } else {
        Ok(Json(super::err_json(format!(
            "user '{}' not found",
            username
        ))))
    }
}

pub async fn enable_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(async move { set_user_enabled(&state, &username, true, headers).await })
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

pub async fn disable_user(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(
        async move { set_user_enabled(&state, &username, false, headers).await },
    )
    .await
    .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn set_user_enabled(
    state: &Arc<ServerState>,
    username: &str,
    enabled: bool,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let expected = match user_revision_header(&headers) {
        Ok(expected) => expected,
        Err(reply) => return Ok(reply),
    };
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let users_file = config.auth.users_file.clone();
    let mut users = state.users_db.write().await;
    // Flip the flag on a freshly re-read copy (see delete_user).
    let outcome = super::audited_users_update(&users_file, &config, |db| {
        let user = crate::server::control::external_or_inline_user(db, &config, username);
        check_user_revision(expected, user.as_deref())?;
        let revision = user.map(|user| {
            user.enabled = enabled;
            user_revision(user)
        });
        let effective = super::effective_users_from_external(&config, db.clone())?;
        Ok((revision, effective))
    });
    let revision = match outcome {
        Ok((_fresh, (revision, effective))) => {
            *users = effective;
            revision
        }
        Err(e) => {
            if let Some(conflict) = e.downcast_ref::<UserRevisionConflict>() {
                return Ok(conflict.response());
            }
            log::error!("Failed to save users file after set_enabled: {}", e);
            drop(users);
            return Ok(Json(
                users_write_failure(state, &config, &users_file, e).await,
            ));
        }
    };
    match revision {
        Some(revision) => {
            let status = if enabled { "enabled" } else { "disabled" };
            drop(users);
            if let Err(error) = confirm_worker_state(
                state,
                username,
                users_file,
                ExpectedUserState::Revision { revision },
            )
            .await
            {
                return Ok(Json(json!({
                    "ok": false,
                    "saved": true,
                    "enabled": enabled,
                    "error": format!("Account status saved. VPN worker did not confirm the change: {error}")
                })));
            }
            Ok(Json(
                json!({"ok": true, "message": format!("user '{}' {}", username, status), "enabled": enabled}),
            ))
        }
        None => Ok(Json(super::err_json(format!(
            "user '{}' not found",
            username
        )))),
    }
}

#[cfg(test)]
#[tokio::test]
async fn saved_revoke_is_pending_without_a_worker_confirmation() {
    let dir = std::env::temp_dir().join(format!(
        "qeli-panel-disable-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config_path = dir.join("server.conf");
    let users_path = dir.join("users.conf");
    let ini = format!(
        "[auth]\nusers_file={}\n[profile:p]\nbind.port=443\n",
        users_path.display()
    );
    let config = crate::config::parse_server_config(&ini).unwrap();
    std::fs::write(&config_path, ini).unwrap();
    std::fs::write(
        &users_path,
        "[user:alice]\npassword_hash=original\nenabled=true\n",
    )
    .unwrap();
    let state = crate::server::test_api_state(config, &config_path);
    let mut stale = HeaderMap::new();
    stale.insert("x-qeli-revision", "a".repeat(64).parse().unwrap());
    let reply = set_user_enabled(&state, "alice", false, stale)
        .await
        .unwrap()
        .0;
    assert_eq!(reply["kind"], "user_revision_conflict");
    assert!(UsersDb::load(&users_path).unwrap().users[0].enabled);

    let reply = set_user_enabled(&state, "alice", false, HeaderMap::new())
        .await
        .unwrap()
        .0;
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["saved"], true);
    assert!(!UsersDb::load(&users_path).unwrap().users[0].enabled);
    let reply = delete_user_transaction(state, "alice".into(), HeaderMap::new())
        .await
        .unwrap()
        .0;
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["saved"], true);
    assert!(UsersDb::load(&users_path).unwrap().users.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn named_peer_exceptions_block_account_deletion_and_name_reuse() {
    let dir = crate::api_tokens::tests::TestDirectory::new();
    let config_path = dir.path().join("server.conf");
    let users_path = dir.path().join("users.conf");
    let ini = format!(
        "[server]\nisolate_profiles=true\ninter_profile_allow=office/alice <-> backup/bob\n\
         [auth]\nusers_file={}\n[profile:office]\n[profile:backup]\n",
        users_path.display()
    );
    std::fs::write(&config_path, &ini).unwrap();
    let before = "[user:alice]\npassword_hash=original\nenabled=true\n";
    std::fs::write(&users_path, before).unwrap();
    let state = crate::server::test_api_state(
        crate::config::parse_server_config(&ini).unwrap(),
        &config_path,
    );
    let deletion = delete_user_transaction(state.clone(), "alice".into(), HeaderMap::new())
        .await
        .unwrap()
        .0;
    let replacement = create_user_transaction(
        state,
        json!({"username": "bob", "password": "test-fixture", "enabled": true}),
    )
    .await
    .unwrap()
    .0;
    for reply in [deletion, replacement] {
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(reply["error"]
            .as_str()
            .unwrap()
            .contains("office/alice <-> backup/bob"));
    }
    assert_eq!(std::fs::read_to_string(&users_path).unwrap(), before);
}

#[cfg(test)]
#[tokio::test]
async fn saved_account_and_group_changes_are_pending_without_worker_confirmation() {
    let dir = crate::api_tokens::tests::TestDirectory::new();
    let config_path = dir.path().join("server.conf");
    let users_path = dir.path().join("users.conf");
    let ini = format!(
        "[auth]\nusers_file={}\n[profile:p]\nbind.port=443\n",
        users_path.display()
    );
    std::fs::write(&config_path, &ini).unwrap();
    let state = crate::server::test_api_state(
        crate::config::parse_server_config(&ini).unwrap(),
        &config_path,
    );
    let reply = create_user_transaction(
        state.clone(),
        json!({"username": "alice", "password": "test-fixture", "enabled": true}),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(
        (reply["ok"].as_bool(), reply["saved"].as_bool()),
        (Some(false), Some(true)),
        "{reply}"
    );
    assert!(UsersDb::load(&users_path)
        .unwrap()
        .find_user("alice")
        .is_some());

    let reply = set_user_bandwidth_transaction(
        state.clone(),
        "alice".into(),
        json!({"limit_mbps": 25, "burst_mbps": 30}),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(
        (reply["ok"].as_bool(), reply["saved"].as_bool()),
        (Some(false), Some(true)),
        "{reply}"
    );
    let users = UsersDb::load(&users_path).unwrap();
    let alice = users.find_user("alice").unwrap();
    assert_eq!(
        (alice.bandwidth.limit_mbps, alice.bandwidth.burst_mbps),
        (25, 30)
    );

    let reply = upsert_group_transaction(state.clone(), "staff".into(), json!({"max_sessions": 2}))
        .await
        .unwrap()
        .0;
    assert_eq!(
        (reply["ok"].as_bool(), reply["saved"].as_bool()),
        (Some(false), Some(true)),
        "{reply}"
    );
    assert_eq!(
        UsersDb::load(&users_path).unwrap().groups["staff"].max_sessions,
        Some(2)
    );
    let revision = group_revision(&UsersDb::load(&users_path).unwrap().groups["staff"]);
    let before = std::fs::read(&users_path).unwrap();
    for precondition in [Value::Null, json!("a".repeat(64))] {
        let reply = upsert_group_transaction(
            state.clone(),
            "staff".into(),
            json!({"expected_revision": precondition, "max_sessions": 10}),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(reply["kind"], "group_revision_conflict");
        assert_eq!(reply["current_revision"], revision);
        assert_eq!(std::fs::read(&users_path).unwrap(), before);
    }
    let refused = delete_group_transaction(state.clone(), "staff".into(), Some("a".repeat(64)))
        .await
        .unwrap()
        .0;
    assert_eq!(refused["kind"], "group_revision_conflict");
    assert_eq!(std::fs::read(&users_path).unwrap(), before);
    let reply = delete_group_transaction(state, "staff".into(), Some(revision))
        .await
        .unwrap()
        .0;
    assert_eq!(
        (reply["ok"].as_bool(), reply["saved"].as_bool()),
        (Some(false), Some(true)),
        "{reply}"
    );
    assert!(!UsersDb::load(&users_path)
        .unwrap()
        .groups
        .contains_key("staff"));
}

pub async fn set_user_bandwidth(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(set_user_bandwidth_transaction(state, username, body))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn set_user_bandwidth_transaction(
    state: Arc<ServerState>,
    username: String,
    body: Value,
) -> Result<Json<Value>, AuthError> {
    if let Err(error) = super::require_json_object(&body) {
        return Ok(Json(super::err_json(error)));
    }
    let limit_mbps = match opt_u32_limit(&body, "limit_mbps") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let burst_mbps = match opt_u32_limit(&body, "burst_mbps") {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return Ok(Json(super::err_json(e))),
    };

    // Persist to the users file selected by the current server config.
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let users_file = config.auth.users_file.clone();
    let mut users = state.users_db.write().await;
    // Apply on a freshly re-read copy (see create_user).
    let revision = match super::audited_users_update(&users_file, &config, |db| {
        let revision =
            crate::server::control::external_or_inline_user(db, &config, &username).map(|user| {
                user.bandwidth.limit_mbps = limit_mbps;
                user.bandwidth.burst_mbps = burst_mbps;
                user_revision(user)
            });
        let effective = super::effective_users_from_external(&config, db.clone())?;
        Ok((revision, effective))
    }) {
        Ok((_fresh, (revision, effective))) => {
            *users = effective;
            revision
        }
        Err(e) => {
            log::error!("Failed to save users file after set-bandwidth: {}", e);
            drop(users);
            return Ok(Json(
                users_write_failure(&state, &config, &users_file, e).await,
            ));
        }
    };
    drop(users);
    let Some(revision) = revision else {
        return Ok(Json(super::err_json(format!(
            "user '{username}' not found"
        ))));
    };
    Ok(confirm_saved_change(
        &state,
        &username,
        users_file,
        ExpectedUserState::Revision { revision },
        format!("bandwidth for '{username}' set to {limit_mbps} Mbps (burst {burst_mbps})"),
    )
    .await)
}

// ───────────────────────────── group templates ─────────────────────────────
// Groups live in the users file alongside users (state.users_db.groups). A user
// inherits a group's bandwidth / max_sessions / allowed_networks unless it sets
// its own. Optional fields are null = "unset" (inherit nothing for that field).

pub async fn list_groups(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let (_, users) = match super::current_config_and_users(&state).await {
        Ok(current) => current,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let revisions: std::collections::BTreeMap<_, _> = users
        .groups
        .iter()
        .map(|(name, group)| (name, group_revision(group)))
        .collect();
    Ok(Json(
        json!({ "ok": true, "groups": users.groups, "revisions": revisions }),
    ))
}

fn group_revision(group: &GroupTemplate) -> String {
    super::config::config_revision(&json!(group).to_string())
}

#[derive(Debug, thiserror::Error)]
#[error("The group changed or was removed. Reload and review before retrying.")]
struct GroupRevisionConflict {
    current: Option<String>,
}

impl GroupRevisionConflict {
    fn response(&self) -> Json<Value> {
        Json(json!({
            "ok": false,
            "kind": "group_revision_conflict",
            "error": self.to_string(),
            "current_revision": self.current,
        }))
    }
}

/// Omitted preconditions preserve compatibility. Explicit null requires a new group.
fn check_group_revision(
    expected: Option<Option<&str>>,
    current: Option<&GroupTemplate>,
) -> Result<(), GroupRevisionConflict> {
    if let Some(expected) = expected {
        let current = current.map(group_revision);
        if current.as_deref() != expected {
            return Err(GroupRevisionConflict { current });
        }
    }
    Ok(())
}

/// Create or update a group template by name.
pub async fn upsert_group(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(name): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Value>, AuthError> {
    super::user_transaction(upsert_group_transaction(state, name, body))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn upsert_group_transaction(
    state: Arc<ServerState>,
    name: String,
    body: Value,
) -> Result<Json<Value>, AuthError> {
    if let Err(error) = super::require_json_object(&body) {
        return Ok(Json(super::err_json(error)));
    }
    let expected = match body.get("expected_revision") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(revision)) if valid_user_revision(revision) => {
            Some(Some(revision.as_str()))
        }
        _ => return Ok(Json(super::err_json("Expected a valid group revision"))),
    };
    if name.trim().is_empty() {
        return Ok(Json(super::err_json("group name required")));
    }
    // The name becomes an INI section instance (`[group:<name>]`), which serializes
    // bare — a control character there could forge extra config lines on re-read.
    // (config/format.rs strips them as a backstop; reject here so the operator sees why.)
    if !crate::util::is_valid_ident(&name) {
        return Ok(Json(super::err_json(
            "group name must be non-empty, at most 128 bytes, and carry no control \
             characters or surrounding whitespace",
        )));
    }
    // Range-check before narrowing; absent / null → None (field unset), invalid → 400.
    let bandwidth_limit_mbps = match opt_u32_limit(&body, "bandwidth_limit_mbps") {
        Ok(v) => v,
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let max_sessions = match opt_u32_limit(&body, "max_sessions") {
        Ok(v) => v,
        Err(e) => return Ok(Json(super::err_json(e))),
    };
    let group_nets = if body.get("allowed_networks").is_some_and(|v| !v.is_null()) {
        let nets = match strings_from_json(&body, "allowed_networks") {
            Ok(value) => value,
            Err(error) => return Ok(Json(super::err_json(error))),
        };
        if let Err(e) = validate_allowed_networks(&nets) {
            return Ok(Json(super::err_json(e)));
        }
        Some(nets)
    } else {
        None
    };
    let group = GroupTemplate {
        bandwidth_limit_mbps,
        max_sessions,
        allowed_networks: group_nets,
    };

    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut users = state.users_db.write().await;
    // Install the validated candidate only after publication, or read it back
    // when directory fsync leaves durability uncertain.
    let users_file = config.auth.users_file.clone();
    if let Err(e) = super::audited_users_update(&users_file, &config, |db| {
        check_group_revision(
            expected,
            db.groups
                .get(&name)
                .or_else(|| config.auth.groups.get(&name)),
        )?;
        db.groups.insert(name.clone(), group.clone());
        super::effective_users_from_external(&config, db.clone())
    })
    .map(|(_fresh, effective)| *users = effective)
    {
        if let Some(conflict) = e.downcast_ref::<GroupRevisionConflict>() {
            return Ok(conflict.response());
        }
        log::error!("Failed to save users file after group upsert: {}", e);
        drop(users);
        return Ok(Json(
            users_write_failure(&state, &config, &users_file, e).await,
        ));
    }
    drop(users);
    let message = format!("group '{name}' saved");
    let revision = group_revision(&group);
    let mut reply = confirm_saved_change(
        &state,
        "",
        users_file,
        ExpectedUserState::Group {
            group_name: name,
            expected_group: Some(group),
        },
        message,
    )
    .await;
    reply.0["revision"] = json!(revision);
    Ok(reply)
}

pub async fn delete_group(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let expected = match headers.get("x-qeli-revision").map(|value| value.to_str()) {
        None => None,
        Some(Ok(revision)) if valid_user_revision(revision) => Some(revision.to_owned()),
        _ => return Ok(Json(super::err_json("Expected a valid group revision"))),
    };
    super::user_transaction(delete_group_transaction(state, name, expected))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

async fn delete_group_transaction(
    state: Arc<ServerState>,
    name: String,
    expected: Option<String>,
) -> Result<Json<Value>, AuthError> {
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = match super::current_server_config(&state).await {
        Ok(config) => config,
        Err(error) => return Ok(Json(super::err_json(error))),
    };
    let mut users = state.users_db.write().await;
    // Snapshot before mutating so a failed write can be undone (see create_user).
    let users_file = config.auth.users_file.clone();
    let existed = match super::audited_users_update(&users_file, &config, |db| {
        check_group_revision(
            expected.as_deref().map(Some),
            db.groups
                .get(&name)
                .or_else(|| config.auth.groups.get(&name)),
        )?;
        if config.auth.groups.contains_key(&name) {
            anyhow::bail!(
                "group '{}' is defined inline in server.conf; remove that [group:*] section there",
                name
            );
        }
        let existed = db.groups.remove(&name).is_some();
        let effective = super::effective_users_from_external(&config, db.clone())?;
        Ok((existed, effective))
    }) {
        Ok((_fresh, (existed, effective))) => {
            *users = effective;
            existed
        }
        Err(e) => {
            if let Some(conflict) = e.downcast_ref::<GroupRevisionConflict>() {
                return Ok(conflict.response());
            }
            log::error!("Failed to save users file after group delete: {}", e);
            drop(users);
            return Ok(Json(
                users_write_failure(&state, &config, &users_file, e).await,
            ));
        }
    };
    if !existed {
        return Ok(Json(super::err_json(format!("group '{}' not found", name))));
    }
    drop(users);
    let message = format!("group '{name}' deleted");
    Ok(confirm_saved_change(
        &state,
        "",
        users_file,
        ExpectedUserState::Group {
            group_name: name,
            expected_group: None,
        },
        message,
    )
    .await)
}

#[cfg(test)]
mod merge_tests {
    //! The field-wise merge is what keeps two writers from clobbering each other. The
    //! panel edits a user from a snapshot that may already be stale — the worker changes
    //! bandwidth/limits/expiry over the control socket — so writing the whole entry back
    //! reverted whatever it had not seen. These pin that only the edited fields travel.
    use super::{
        merge_changed_fields, nullable_trimmed_string, routes_from_json, strings_from_json,
        validate_user_body,
    };
    use crate::config::users::UserEntry;

    fn user(name: &str) -> UserEntry {
        UserEntry {
            username: name.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn nullable_optional_fields_distinguish_missing_clear_and_value() {
        let missing = serde_json::json!({});
        assert_eq!(
            nullable_trimmed_string(&missing, "static_ipv6").unwrap(),
            None
        );

        let clear_null = serde_json::json!({"static_ipv6": null});
        assert_eq!(
            nullable_trimmed_string(&clear_null, "static_ipv6").unwrap(),
            Some(None)
        );

        let clear_blank = serde_json::json!({"static_ipv6": "  "});
        assert_eq!(
            nullable_trimmed_string(&clear_blank, "static_ipv6").unwrap(),
            Some(None)
        );

        let value = serde_json::json!({"static_ipv6": "  fd71:e1:1234:1::50  "});
        assert_eq!(
            nullable_trimmed_string(&value, "static_ipv6").unwrap(),
            Some(Some("fd71:e1:1234:1::50".into()))
        );

        let wrong_type = serde_json::json!({"static_ipv6": 6});
        assert!(nullable_trimmed_string(&wrong_type, "static_ipv6").is_err());
    }

    #[test]
    fn creation_date_is_not_editable_and_fresh_disk_metadata_wins() {
        let before = user("alice");
        let mut after = before.clone();
        after.created_at = Some(999);
        after.password_hash = "changed".into();
        let mut fresh = before.clone();
        fresh.created_at = Some(123);
        merge_changed_fields(&before, &after, &mut fresh);
        assert_eq!(fresh.created_at, Some(123));
        assert_eq!(fresh.password_hash, "changed");
        let mut legacy = before.clone();
        merge_changed_fields(&before, &after, &mut legacy);
        assert_eq!(legacy.created_at, None);
    }

    #[test]
    fn clearing_optional_user_fields_reaches_the_fresh_slot() {
        let mut before = user("clear-me");
        before.static_ip = Some("10.9.0.50".into());
        before.static_ipv6 = Some("fd71:e1:1234:1::50".into());
        before.group = Some("limited".into());
        let mut after = before.clone();
        after.static_ip = None;
        after.static_ipv6 = None;
        after.group = None;
        let mut slot = before.clone();

        merge_changed_fields(&before, &after, &mut slot);

        assert_eq!(slot.static_ip, None);
        assert_eq!(slot.static_ipv6, None);
        assert_eq!(slot.group, None);
    }

    #[test]
    fn only_the_edited_field_is_written() {
        let before = user("alice");
        let mut after = before.clone();
        after.password_hash = "$argon2id$new".into();

        // The file meanwhile got a bandwidth limit from the worker.
        let mut slot = before.clone();
        slot.bandwidth.limit_mbps = 50;

        merge_changed_fields(&before, &after, &mut slot);

        assert_eq!(slot.password_hash, "$argon2id$new", "the edit must apply");
        assert_eq!(
            slot.bandwidth.limit_mbps, 50,
            "a field this request did not touch must keep the file's value"
        );
    }

    #[test]
    fn an_unrelated_concurrent_change_survives() {
        // Panel disables the user; worker had just set an expiry and a data limit.
        let before = user("bob");
        let mut after = before.clone();
        after.enabled = false;

        let mut slot = before.clone();
        slot.expire_at = Some(1_800_000_000);
        slot.data_limit_gb = 100;

        merge_changed_fields(&before, &after, &mut slot);

        assert!(!slot.enabled);
        assert_eq!(slot.expire_at, Some(1_800_000_000));
        assert_eq!(slot.data_limit_gb, 100);
    }

    #[test]
    fn a_genuine_conflict_still_takes_the_edit() {
        // Both writers touched the SAME field — last writer wins, by design.
        let before = user("carol");
        let mut after = before.clone();
        after.max_sessions = 3;

        let mut slot = before.clone();
        slot.max_sessions = 9;

        merge_changed_fields(&before, &after, &mut slot);
        assert_eq!(slot.max_sessions, 3);
    }

    #[test]
    fn no_edits_leaves_the_file_entry_untouched() {
        let before = user("dave");
        let after = before.clone();
        let mut slot = before.clone();
        slot.bandwidth.limit_mbps = 7;
        slot.static_ip = Some("10.0.0.9".into());

        merge_changed_fields(&before, &after, &mut slot);
        assert_eq!(slot.bandwidth.limit_mbps, 7);
        assert_eq!(slot.static_ip.as_deref(), Some("10.0.0.9"));
    }

    #[test]
    fn access_control_arrays_reject_wrong_types_without_dropping_entries() {
        for key in ["allowed_networks", "profiles", "client_subnets"] {
            for value in [
                serde_json::json!("10.0.0.0/8"),
                serde_json::json!(123),
                serde_json::json!({}),
                serde_json::json!(null),
                serde_json::json!([123]),
                serde_json::json!(["10.0.0.0/8", false]),
                serde_json::json!([""]),
            ] {
                let body = serde_json::json!({key: value});
                assert!(strings_from_json(&body, key).is_err(), "accepted {body}");
            }
            assert!(strings_from_json(&serde_json::json!({}), key)
                .unwrap()
                .is_empty());
            assert!(strings_from_json(&serde_json::json!({key: []}), key)
                .unwrap()
                .is_empty());
            assert_eq!(
                strings_from_json(&serde_json::json!({key: ["10.0.0.0/8"]}), key).unwrap(),
                ["10.0.0.0/8"]
            );
        }
        for bad in [
            serde_json::json!("10.0.0.0/8"),
            serde_json::json!({}),
            serde_json::json!(false),
        ] {
            assert!(routes_from_json(&bad).is_err());
        }
    }

    #[test]
    fn malformed_mutations_cannot_select_default_access_or_limits() {
        for body in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!(false),
            serde_json::json!(5),
            serde_json::json!("bad"),
        ] {
            assert!(validate_user_body(&body).is_err());
            assert!(super::super::require_json_object(&body).is_err());
        }
        for key in ["enabled", "bandwidth", "password", "password_hash"] {
            for value in [
                serde_json::json!(null),
                serde_json::json!([]),
                serde_json::json!(5),
            ] {
                assert!(validate_user_body(&serde_json::json!({key: value})).is_err());
            }
        }
        assert!(validate_user_body(&serde_json::json!({"enabled": false, "bandwidth": {}, "password": "", "password_hash": ""})).is_ok());
        assert!(validate_user_body(&serde_json::json!({})).is_ok());
    }

    #[test]
    fn route_gateway_types_cannot_silently_remove_the_next_hop() {
        for gateway in [
            serde_json::json!(false),
            serde_json::json!(5),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            assert!(routes_from_json(
                &serde_json::json!([{"cidr": "10.20.0.0/16", "gateway": gateway}])
            )
            .is_err());
        }
        for gateway in [
            serde_json::json!(null),
            serde_json::json!(""),
            serde_json::json!(" "),
        ] {
            assert_eq!(
                routes_from_json(
                    &serde_json::json!([{"cidr": "10.20.0.0/16", "gateway": gateway}])
                )
                .unwrap()[0]
                    .gateway,
                None
            );
        }
        assert_eq!(
            routes_from_json(
                &serde_json::json!([{"cidr": "10.20.0.0/16", "gateway": "10.77.0.1"}])
            )
            .unwrap()[0]
                .gateway
                .as_deref(),
            Some("10.77.0.1")
        );
    }

    #[test]
    fn route_metric_must_fit_u32() {
        let too_large = serde_json::json!([{
            "cidr": "10.20.0.0/16",
            "metric": u64::from(u32::MAX) + 1
        }]);
        assert!(routes_from_json(&too_large).is_err());

        let fractional = serde_json::json!([{
            "cidr": "10.20.0.0/16",
            "metric": 1.5
        }]);
        assert!(routes_from_json(&fractional).is_err());

        let maximum = serde_json::json!([{
            "cidr": "10.20.0.0/16",
            "metric": u32::MAX
        }]);
        assert_eq!(
            routes_from_json(&maximum).unwrap()[0].metric,
            Some(u32::MAX)
        );
    }
}
