use crate::server::notify::{self, ChannelEvents, NotifyConfig};
use crate::server::web::auth::{self, AuthError};
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

/// Mask a secret for display: keep the last 4 chars, hide the rest.
fn mask(s: &str) -> String {
    let n = s.chars().count();
    if n == 0 {
        String::new()
    } else if n <= 4 {
        "\u{2022}".repeat(n)
    } else {
        let tail: String = s.chars().skip(n - 4).collect();
        format!("\u{2026}{tail}")
    }
}

fn public_config(c: &NotifyConfig) -> Value {
    json!({
        "server_name": c.server_name,
        "telegram_enabled": c.telegram_enabled,
        "telegram_token_set": !c.telegram_token.is_empty(),
        "telegram_token_hint": mask(&c.telegram_token),
        "telegram_chat_id": c.telegram_chat_id,
        "telegram_events": c.telegram_events,
        "telegram_log_filters": c.telegram_log_filters,
        "webhook_enabled": c.webhook_enabled,
        "webhook_url": c.webhook_url,
        "webhook_events": c.webhook_events,
        "webhook_log_filters": c.webhook_log_filters,
    })
}

// The blocking transaction owns the tree guard through completion, including
// when the HTTP client disconnects. Preserve the request's audit context.
async fn notify_io<T: Send + 'static>(
    state: Arc<crate::server::ServerState>,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    super::user_transaction(async move {
        let _guard = state.config_write_lock.lock().await;
        operation()
    })
    .await
}

/// Current notify config. The Telegram token is never sent back in clear — only a
/// "set" flag and a masked hint — so the panel shows it's configured without
/// leaking it to the browser. Telegram and the webhook are independent.
pub async fn get_notify(
    State(state): State<Arc<crate::server::ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    // Serialize the INI read with backup/restore so the panel sees one stable tree.
    Ok(Json(
        match notify_io(state, notify::load_checked_with_raw)
            .await
            .and_then(|result| result)
        {
            Ok((config, raw)) => json!({
                "ok": true,
                "config": public_config(&config),
                "revision": super::config::config_revision(&raw),
            }),
            Err(error) => json!({ "ok": false, "error": error }),
        },
    ))
}

pub(super) async fn delivery_status(_guard: auth::AuthGuard) -> Json<Value> {
    Json(
        notify::delivery_snapshot(super::status::control(
            json!({"cmd": "notify-delivery-stats"}),
        ))
        .await,
    )
}

fn merge_events(ev: &mut ChannelEvents, v: Option<&Value>) {
    let Some(v) = v else {
        return;
    };
    if let Some(b) = v.get("on_server_start").and_then(Value::as_bool) {
        ev.on_server_start = b;
    }
    if let Some(b) = v.get("on_quota_breach").and_then(Value::as_bool) {
        ev.on_quota_breach = b;
    }
    if let Some(b) = v.get("on_access_revoked").and_then(Value::as_bool) {
        ev.on_access_revoked = b;
    }
    if let Some(b) = v.get("on_login_lockout").and_then(Value::as_bool) {
        ev.on_login_lockout = b;
    }
    if let Some(b) = v.get("on_auth_lockout").and_then(Value::as_bool) {
        ev.on_auth_lockout = b;
    }
    if let Some(b) = v.get("on_restore").and_then(Value::as_bool) {
        ev.on_restore = b;
    }
    // The client connect/disconnect toggles exist in the UI and the events really do
    // fire server-side, but these two keys were missing here — so the panel's switches
    // were silently discarded on save and snapped back on reload. (They stay opt-in /
    // default-off because they can be high-volume.)
    if let Some(b) = v.get("on_client_connect").and_then(Value::as_bool) {
        ev.on_client_connect = b;
    }
    if let Some(b) = v.get("on_worker_unavailable").and_then(Value::as_bool) {
        ev.on_worker_unavailable = b;
    }
    if let Some(b) = v.get("on_worker_recovered").and_then(Value::as_bool) {
        ev.on_worker_recovered = b;
    }
    if let Some(b) = v.get("on_client_disconnect").and_then(Value::as_bool) {
        ev.on_client_disconnect = b;
    }
}

/// Build an updated config from the request body, layered over the saved one. An
/// empty `telegram_token` means "keep the existing one" (write-only field), so
/// saving other settings never wipes a configured token.
fn merge(body: &Value, mut c: NotifyConfig) -> NotifyConfig {
    if let Some(v) = body.get("server_name").and_then(Value::as_str) {
        c.server_name = v.trim().to_string();
    }
    if let Some(v) = body.get("telegram_enabled").and_then(Value::as_bool) {
        c.telegram_enabled = v;
    }
    if let Some(t) = body.get("telegram_token").and_then(Value::as_str) {
        if !t.trim().is_empty() {
            c.telegram_token = t.trim().to_string();
        }
    }
    // "Empty means keep" (above) is deliberate — the panel always posts an empty token
    // after load, so without it every unrelated save would wipe a configured token.
    // But that left NO way to remove the secret: it survived even switching Telegram
    // off, sitting in notify.ini in the clear. An explicit flag is the way out.
    if body
        .get("clear_token")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        c.telegram_token.clear();
    }
    if let Some(v) = body.get("telegram_chat_id").and_then(Value::as_str) {
        c.telegram_chat_id = v.trim().to_string();
    }
    merge_events(&mut c.telegram_events, body.get("telegram_events"));
    if let Some(v) = body.get("webhook_enabled").and_then(Value::as_bool) {
        c.webhook_enabled = v;
    }
    if let Some(v) = body.get("webhook_url").and_then(Value::as_str) {
        c.webhook_url = v.trim().to_string();
    }
    merge_events(&mut c.webhook_events, body.get("webhook_events"));
    c
}

fn merge_log_filters(body: &Value, config: &mut NotifyConfig) -> Result<(), String> {
    for (field, filters) in [
        ("telegram_log_filters", &mut config.telegram_log_filters),
        ("webhook_log_filters", &mut config.webhook_log_filters),
    ] {
        if let Some(value) = body.get(field) {
            *filters = serde_json::from_value(value.clone())
                .map_err(|_| format!("Invalid log filter list: {field}"))?;
        }
    }
    Ok(())
}

/// Persist the notify config.
pub async fn put_notify(
    State(state): State<Arc<crate::server::ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    notify_io(state, move || save_notify(body))
        .await
        .unwrap_or_else(|error| Ok(Json(super::err_json(error))))
}

fn save_notify(body: Value) -> Result<Json<Value>, AuthError> {
    let (base, checked_raw) = match notify::load_checked_with_raw() {
        Ok(config) => config,
        Err(error) => return Ok(Json(json!({ "ok": false, "error": error }))),
    };
    if let Some(conflict) = super::config::revision_conflict(&body, &checked_raw) {
        return Ok(Json(conflict));
    }
    let mut c = merge(&body, base);
    if let Err(error) = merge_log_filters(&body, &mut c) {
        return Ok(Json(json!({"ok": false, "error": error})));
    }
    // Disabling the channel also drops the secret — leaving a live bot token on disk
    // for a channel the operator believes is off is a needless exposure. Done HERE and
    // not in `merge`, because `merge` is shared with the test endpoint (where clearing
    // it would break "test before saving" whenever the toggle happens to be off).
    if !c.telegram_enabled {
        c.telegram_token.clear();
    }
    if let Err(error) = notify::validate_enabled(&c) {
        return Ok(Json(json!({ "ok": false, "error": error })));
    }
    Ok(Json(match notify::save_if_unchanged(&c, &checked_raw) {
        Ok(notify::ConditionalSave::Saved(raw)) => {
            super::super::audit::changes::record_ini(&checked_raw, &raw);
            json!({
                "ok": true,
                "config": public_config(&c),
                "revision": super::config::config_revision(&raw),
            })
        }
        Ok(notify::ConditionalSave::Conflict(raw)) => super::config::revision_conflict(&body, &raw)
            .unwrap_or_else(|| {
                json!({
                    "ok": false,
                    "kind": "config_conflict",
                    "error": "Notification settings changed while saving; reload and retry",
                    "current_revision": super::config::config_revision(&raw),
                })
            }),
        Err(error) => json!({ "ok": false, "error": error.to_string() }),
    }))
}

/// Send a test notification to ONE channel (`channel` = "telegram" | "webhook"),
/// merging the request body over the saved config so edits can be tested before
/// saving. Returns the channel result (status code or error).
pub async fn test_notify(
    State(state): State<Arc<crate::server::ServerState>>,
    _guard: auth::AuthGuard,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AuthError> {
    let c = {
        let base = match notify_io(state, notify::load_checked)
            .await
            .and_then(|result| result)
        {
            Ok(config) => config,
            Err(error) => return Ok(Json(json!({ "ok": false, "error": error }))),
        };
        merge(&body, base)
    };
    let result = match body.get("channel").and_then(Value::as_str).unwrap_or("") {
        "telegram" => notify::test_telegram(&c).await,
        "webhook" => notify::test_webhook(&c).await,
        _ => json!({ "ok": false, "error": "unknown channel" }),
    };
    Ok(Json(json!({ "ok": true, "result": result })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn notify_contention_keeps_executor_live_and_holds_guard_until_done() {
        use std::time::Duration;
        let dir = crate::api_tokens::tests::TestDirectory::new();
        let path = dir.path().join("notify.ini");
        let state =
            crate::server::test_api_state(Default::default(), &dir.path().join("server.conf"));
        let lock = crate::util::FileLock::acquire(&path).unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let target = path.clone();
        let task = tokio::spawn(notify_io(state.clone(), move || {
            started.send(()).unwrap();
            crate::config::notify::save_path(&target, &NotifyConfig::default())
        }));
        ready.await.unwrap();
        assert!(state.config_write_lock.try_lock().is_err());
        task.abort();
        let _ = task.await;
        assert!(state.config_write_lock.try_lock().is_err());
        drop(lock);
        let _guard = tokio::time::timeout(Duration::from_secs(2), state.config_write_lock.lock())
            .await
            .unwrap();
        assert!(path.is_file());
    }

    #[test]
    fn log_filter_updates_keep_omitted_lists_and_allow_clearing() {
        let mut config = NotifyConfig::default();
        merge_log_filters(
            &json!({"telegram_log_filters":[{"level":"warn","pattern":"timeout"}]}),
            &mut config,
        )
        .unwrap();
        merge_log_filters(
            &json!({"webhook_log_filters":[{"level":"error"}]}),
            &mut config,
        )
        .unwrap();
        assert_eq!(config.telegram_log_filters.len(), 1);
        assert_eq!(config.webhook_log_filters.len(), 1);
        assert!(merge_log_filters(&json!({"telegram_log_filters":null}), &mut config).is_err());
        merge_log_filters(&json!({"telegram_log_filters":[]}), &mut config).unwrap();
        assert!(config.telegram_log_filters.is_empty());
        assert_eq!(config.webhook_log_filters.len(), 1);
    }

    #[test]
    fn access_revocation_event_patches_independently() {
        let mut events = ChannelEvents::default();
        merge_events(&mut events, Some(&json!({"on_access_revoked": true})));
        assert!(events.on_access_revoked && events.on_quota_breach);
    }
}
