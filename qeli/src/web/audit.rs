//! Bounded history for authenticated panel and integration mutations.
use axum::{
    body::{to_bytes, Body, HttpBody},
    extract::{MatchedPath, OriginalUri, Request},
    http::{header, Method},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) mod changes;

const LIMIT: usize = 200;
const MAX_FILE: u64 = 384 * 1024;
const MAX_RESPONSE: u64 = 1024 * 1024;
static WRITE_FAILURES: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Entry {
    at: u64,
    actor: Option<String>,
    action: String,
    target: Option<String>,
    status: u16,
    accepted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<PartialOutcome>,
    #[serde(default, skip_serializing_if = "changes::Details::is_empty")]
    details: changes::Details,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PartialOutcome {
    SavedUnconfirmed,
    PublishedUnconfirmed,
    PartialRestore,
}

fn partial_outcome(body: &Value) -> Option<PartialOutcome> {
    if body["publication_started"] == true {
        Some(PartialOutcome::PartialRestore)
    } else if body["published"] == true {
        Some(PartialOutcome::PublishedUnconfirmed)
    } else if body["saved"] == true {
        Some(PartialOutcome::SavedUnconfirmed)
    } else {
        None
    }
}

#[derive(Clone)]
pub(super) struct Target(pub String);

/// The share transaction owns its audit entry, including after HTTP cancellation.
#[derive(Clone)]
pub(super) struct ShareJournal {
    journal: PathBuf,
    actor: Option<String>,
}

impl ShareJournal {
    pub(super) async fn record(
        self,
        username: Option<String>,
        accepted: bool,
        reset: bool,
        warning: bool,
    ) {
        let action = if accepted && reset {
            "Reset password and issue connection link"
        } else {
            "Issue connection link"
        };
        append_entry(
            self.journal,
            Entry {
                at: now_unix(),
                actor: self.actor,
                action: action.to_owned(),
                target: username,
                status: 200,
                accepted: Some(accepted),
                details: changes::Details::default(),
                outcome: (accepted && reset && warning)
                    .then_some(PartialOutcome::PublishedUnconfirmed),
            },
        )
        .await;
    }
}

fn path(store: &super::api_access::TokenStore) -> PathBuf {
    store.0.with_file_name("panel-actions.json")
}

fn read(path: &Path) -> anyhow::Result<Vec<Entry>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let stat = file.metadata()?;
    anyhow::ensure!(
        stat.is_file() && stat.permissions().mode() & 0o077 == 0,
        "operation journal must be a private regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_FILE,
        "operation journal exceeds its size limit"
    );
    let mut entries: Vec<Entry> = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        entries.len() <= LIMIT,
        "operation journal exceeds its entry limit"
    );
    for entry in &mut entries {
        entry.details.redact_legacy_webhook_url();
    }
    Ok(entries)
}

fn append(path: &Path, entry: Entry) -> anyhow::Result<()> {
    let _guard = crate::util::FileLock::acquire_timeout(path, Duration::from_secs(2))?;
    let mut entries = read(path)?;
    if entries.len() == LIMIT {
        entries.remove(0);
    }
    entries.push(entry);
    // Detailed entries can reach the byte limit before the entry count limit.
    loop {
        let bytes = serde_json::to_vec(&entries)?;
        if bytes.len() as u64 <= MAX_FILE {
            return crate::util::write_atomic_private(path, &bytes);
        }
        anyhow::ensure!(entries.len() > 1, "operation entry exceeds its size limit");
        entries.remove(0);
    }
}

async fn append_entry(journal: PathBuf, entry: Entry) {
    let result = tokio::task::spawn_blocking(move || append(&journal, entry)).await;
    if !matches!(result, Ok(Ok(()))) {
        WRITE_FAILURES.fetch_add(1, Ordering::Relaxed);
        log::warn!("Could not record a panel operation: {result:?}");
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn route_suffix(path: &str) -> &str {
    let parts = path
        .rsplit_once("/api/")
        .map_or(path.trim_start_matches('/'), |(_, suffix)| suffix);
    parts.strip_prefix("v1/").unwrap_or(parts)
}

fn operation(method: &Method, route: &str) -> Option<&'static str> {
    match (method.as_str(), route) {
        ("POST", "users") => Some("Create user"),
        ("PUT", "users/{username}") => Some("Update user"),
        ("PUT", "users/{username}/ip-reservations") => Some("Save user IP reservations"),
        ("DELETE", "users/{username}") => Some("Delete user"),
        ("POST", "users/{username}/enable") => Some("Enable user"),
        ("POST", "users/{username}/disable") => Some("Disable user"),
        ("POST", "clients/{username}/kick") => Some("Kick client"),
        ("POST", "clients/{username}/bandwidth" | "users/{username}/bandwidth") => {
            Some("Set bandwidth")
        }
        ("POST", "usage/{username}/limit") => Some("Set data cap / expiry"),
        ("POST", "usage/{username}/reset") => Some("Reset usage counter"),
        ("POST", "share") => Some("Issue connection link"),
        ("PUT", "groups/{name}") => Some("Save group"),
        ("DELETE", "groups/{name}") => Some("Delete group"),
        ("PUT", "config" | "config/raw") => Some("Save configuration"),
        ("POST", "config/history/{id}/restore") => Some("Restore configuration snapshot"),
        ("POST", "config/quickstart/{mode}") => Some("Apply Quick Start"),
        ("POST", "server/restart") => Some("Restart worker"),
        ("POST", "server/full-restart") => Some("Full restart"),
        ("POST", "identity/{profile}/rotate") => Some("Rotate identity key"),
        ("POST", "blocked/{ip}/unblock") => Some("Unblock"),
        ("POST", "blocked/clear") => Some("Unblock all"),
        ("POST", "blocked/settings") => Some("Save lockout policy"),
        ("POST", "transport/peers") => Some("Change direct peer policy"),
        ("POST", "transport/office-routes/apply") => Some("Subnet route update"),
        ("PUT", "notify") => Some("Save notification settings"),
        ("POST", "restore") => Some("Restore backup"),
        ("POST", "tokens") => Some("Issue token"),
        ("PUT", "tokens") => Some("Rotate token"),
        ("DELETE", "tokens") => Some("Revoke token"),
        ("POST", "client/profiles" | "client/import") => Some("Save outbound profile"),
        ("DELETE", "client/profiles/{name}") => Some("Delete client profile"),
        ("POST", "client/profiles/{name}/connect") => Some("Connect"),
        ("POST", "client/profiles/{name}/disconnect") => Some("Disconnect"),
        _ => None,
    }
}

pub(super) fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(128)
        .collect()
}

tokio::task_local! {
    static WRITE_DISPATCHED: Cell<bool>;
}

/// A durable write can finish after the HTTP request is cancelled.
pub(crate) fn retain_audited_response() {
    let _ = WRITE_DISPATCHED.try_with(|dispatched| dispatched.set(true));
}

pub(super) async fn record(mut req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| route_suffix(matched.as_str()));
    let Some((route, action)) =
        route.and_then(|route| operation(req.method(), route).map(|action| (route, action)))
    else {
        return next.run(req).await;
    };
    let uri = req
        .extensions()
        .get::<OriginalUri>()
        .map_or(req.uri(), |original| &original.0);
    let target = route
        .split('/')
        .zip(route_suffix(uri.path()).split('/'))
        .find(|(part, _)| part.starts_with('{'))
        .map(|(_, actual)| sanitize(actual));
    let actor = req
        .extensions()
        .get::<super::api_access::TokenActor>()
        .map(|actor| sanitize(&actor.0));
    let sharing = route == "share";
    let Some(journal) = req
        .extensions()
        .get::<super::api_access::TokenStore>()
        .map(path)
    else {
        return next.run(req).await;
    };
    if sharing {
        req.extensions_mut().insert(ShareJournal { journal, actor });
        return next.run(req).await;
    }
    // Stop reading or waiting for admission when the caller leaves. After a
    // write is handed off, keep the same response and journal path alive.
    let (_caller, mut cancelled) = tokio::sync::oneshot::channel::<()>();
    let result = tokio::spawn(WRITE_DISPATCHED.scope(Cell::new(false), async move {
        let operation = record_response(req, next, journal, actor, action, target);
        tokio::pin!(operation);
        tokio::select! {
            biased;
            _ = &mut cancelled => {
                if WRITE_DISPATCHED.with(Cell::get) {
                    Some(operation.await)
                } else {
                    None
                }
            }
            response = &mut operation => Some(response),
        }
    }))
    .await;
    match result {
        Ok(Some(response)) => response,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        _ => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn record_response(
    req: Request,
    next: Next,
    journal: PathBuf,
    actor: Option<String>,
    action: &'static str,
    target: Option<String>,
) -> Response {
    let (mut response, details) = changes::capture(next.run(req)).await;
    let status = response.status();
    if matches!(status.as_u16(), 401 | 403 | 404 | 405 | 429) {
        return response;
    }
    let (reported_ok, outcome) = if response
        .body()
        .size_hint()
        .exact()
        .is_some_and(|len| len <= MAX_RESPONSE)
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|kind| {
                kind.to_str()
                    .is_ok_and(|value| value.starts_with("application/json"))
            }) {
        let (parts, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, MAX_RESPONSE as usize).await else {
            return Response::from_parts(parts, Body::empty());
        };
        let body = serde_json::from_slice::<Value>(&bytes).ok();
        let reported_ok = body.as_ref().and_then(|json| json.get("ok")?.as_bool());
        let outcome = body.as_ref().and_then(partial_outcome);
        response = Response::from_parts(parts, Body::from(bytes));
        (reported_ok, outcome)
    } else {
        (None, None)
    };
    let accepted = if status.is_success() {
        reported_ok
    } else {
        Some(false)
    };
    let target = response
        .extensions_mut()
        .remove::<Target>()
        .map(|target| sanitize(&target.0))
        .or(target)
        .or_else(|| details.target.clone());
    // A worker can report an error after its INI was published. The journal
    // carries the actual commit even when that legacy reply has no saved flag.
    let outcome = outcome.or_else(|| {
        (!details.changes.is_empty() && accepted == Some(false))
            .then_some(PartialOutcome::SavedUnconfirmed)
    });
    let entry = Entry {
        at: now_unix(),
        actor,
        action: action.to_string(),
        target,
        status: status.as_u16(),
        accepted,
        outcome,
        details,
    };
    append_entry(journal, entry).await;
    response
}

pub(super) async fn list(
    _guard: super::auth::AuthGuard,
    Extension(store): Extension<super::api_access::TokenStore>,
) -> Json<Value> {
    Json(
        match tokio::task::spawn_blocking(move || read(&path(&store))).await {
            Ok(Ok(mut entries)) => {
                entries.reverse();
                json!({"ok": true, "entries": entries, "write_failures": WRITE_FAILURES.load(Ordering::Relaxed)})
            }
            _ => json!({"ok": false, "error": "Operation journal unavailable"}),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        middleware,
        routing::{post, put},
        Router,
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn journal_captures_json_outcome_without_recording_the_request_or_response_body() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let app = Router::new().nest(
            "/panel/api/v1",
            Router::new()
                .route("/users/{username}", put(|| async {
                    Json(json!({"ok": false, "error": "fixture secret must stay out of journal"}))
                }))
                .route_layer(middleware::from_fn(record)),
        ).layer(Extension(store));
        let request = axum::http::Request::builder()
            .method("PUT")
            .uri("/panel/api/v1/users/office-b?secret=skip-me")
            .extension(super::super::api_access::TokenActor(
                "automation".to_string(),
            ))
            .body(Body::from("ignore this body"))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let response_bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(std::str::from_utf8(&response_bytes)
            .unwrap()
            .contains("fixture secret"));
        let entries = read(&journal).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "Update user");
        assert_eq!(entries[0].target.as_deref(), Some("office-b"));
        assert_eq!(entries[0].actor.as_deref(), Some("automation"));
        assert_eq!(entries[0].accepted, Some(false));
        let stored = std::fs::read_to_string(journal).unwrap();
        for value in ["fixture secret", "skip-me", "ignore this body"] {
            assert!(!stored.contains(value));
        }
    }

    #[tokio::test]
    async fn journal_distinguishes_issuing_a_link_from_a_confirmed_password_reset() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let app = Router::new()
            .route(
                "/api/share",
                post(|Extension(journal): Extension<ShareJournal>| async move {
                    journal
                        .record(Some("alice".into()), true, false, false)
                        .await;
                    Json(json!({
                        "ok": true, "reset": false, "uri": "fixture secret link"
                    }))
                }),
            )
            .route(
                "/api/v1/share",
                post(|Extension(journal): Extension<ShareJournal>| async move {
                    journal.record(Some("bob".into()), true, true, true).await;
                    Json(json!({
                        "ok": true, "reset": true, "uri": "fixture secret link",
                        "qr_svg": "fixture secret image", "new_password": "fixture secret password"
                    }))
                }),
            )
            .route_layer(middleware::from_fn(record))
            .layer(Extension(store));
        for uri in ["/api/share", "/api/v1/share"] {
            let reply = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let bytes = to_bytes(reply.into_body(), 4096).await.unwrap();
            assert!(String::from_utf8_lossy(&bytes).contains("fixture secret link"));
        }
        let entries = read(&journal).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "Issue connection link");
        assert_eq!(entries[0].target.as_deref(), Some("alice"));
        assert_eq!(
            entries[1].action,
            "Reset password and issue connection link"
        );
        assert_eq!(entries[1].target.as_deref(), Some("bob"));
        assert_eq!(
            entries[1].outcome,
            Some(PartialOutcome::PublishedUnconfirmed)
        );
        assert!(entries.iter().all(|entry| entry.accepted == Some(true)));
        assert!(!std::fs::read_to_string(journal)
            .unwrap()
            .contains("fixture secret"));
    }

    #[tokio::test]
    async fn share_journal_outlives_the_http_waiter() {
        use tokio::sync::{oneshot, Semaphore};
        static WRITES: Semaphore = Semaphore::const_new(1);
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let journal = directory.path().join("panel-actions.json");
        let context = ShareJournal {
            journal: journal.clone(),
            actor: Some("automation".into()),
        };
        let (started, ready) = oneshot::channel();
        let (resume, waiting) = oneshot::channel();
        let (done, recorded) = oneshot::channel();
        let caller = tokio::spawn(crate::server::control::run_user_transaction(
            &WRITES,
            async move {
                let _ = started.send(());
                waiting.await.unwrap();
                context
                    .record(Some("alice".into()), true, true, false)
                    .await;
                let _ = done.send(());
            },
        ));
        ready.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        resume.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), recorded)
            .await
            .unwrap()
            .unwrap();
        let entries = read(&journal).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].actor.as_deref(), Some("automation"));
        assert_eq!(entries[0].target.as_deref(), Some("alice"));
        assert_eq!(
            entries[0].action,
            "Reset password and issue connection link"
        );
    }

    #[tokio::test]
    async fn journal_completes_an_in_progress_transaction_after_the_waiter_leaves() {
        use std::sync::Arc;
        use tokio::sync::{Notify, Semaphore};

        static WRITES: Semaphore = Semaphore::const_new(1);
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let started = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let handler = {
            let started = started.clone();
            let resume = resume.clone();
            move || async move {
                crate::server::control::run_user_transaction(&WRITES, async move {
                    started.notify_one();
                    resume.notified().await;
                    changes::record_ini(
                        "[user:alice]\nenabled = false",
                        "[user:alice]\nenabled = true",
                    );
                    Json(json!({"ok": true}))
                })
                .await
                .unwrap()
            }
        };
        let app = Router::new()
            .route("/api/users/{username}", put(handler))
            .route_layer(middleware::from_fn(record))
            .layer(Extension(store));
        let request = axum::http::Request::builder()
            .method("PUT")
            .uri("/api/users/alice")
            .body(Body::empty())
            .unwrap();
        let caller = tokio::spawn(app.oneshot(request));
        let admitted = tokio::time::timeout(Duration::from_secs(2), started.notified()).await;
        if admitted.is_err() {
            resume.notify_one();
        }
        admitted.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        resume.notify_one();

        let entries = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let entries = read(&journal).unwrap();
                if !entries.is_empty() {
                    return entries;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].target.as_deref(), Some("alice"));
        assert_eq!(entries[0].accepted, Some(true));
        assert_eq!(entries[0].details.changes[0].after.as_deref(), Some("true"));
    }

    #[test]
    fn existing_journal_entries_hide_webhook_urls() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let journal = directory.path().join("panel-actions.json");
        let bytes = serde_json::to_vec(&json!([{
            "at": 1, "actor": null, "action": "Save notification settings",
            "target": null, "status": 200, "accepted": true,
            "details": {"changes": [{
                "field": "[webhook] url", "before": null,
                "after": "https://hooks.example/previous", "redacted": false
            }]}
        }]))
        .unwrap();
        crate::util::write_atomic_private(&journal, &bytes).unwrap();
        let entries = read(&journal).unwrap();
        let change = &entries[0].details.changes[0];
        assert!(change.redacted);
        assert!(change.before.is_none());
        assert_eq!(change.after.as_deref(), Some("Hidden"));
    }

    #[tokio::test]
    async fn journal_preserves_partial_outcomes_for_success_and_error_http_statuses() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let app = Router::new()
            .route("/api/users/{username}", put(|| async {
                Json(json!({"ok":false, "saved":true}))
            }))
            .route("/api/config", put(|| async {
                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok":false, "published":true})))
            }))
            .route("/api/restore", post(|| async {
                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, Json(json!({
                    "ok":false, "publication_started":true, "rollback_snapshot":"private-file-name"
                })))
            }))
            .route_layer(middleware::from_fn(record))
            .layer(Extension(store));
        for (method, uri) in [
            ("PUT", "/api/users/alice"),
            ("PUT", "/api/config"),
            ("POST", "/api/restore"),
        ] {
            app.clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        let entries = read(&journal).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.outcome)
                .collect::<Vec<_>>(),
            vec![
                Some(PartialOutcome::SavedUnconfirmed),
                Some(PartialOutcome::PublishedUnconfirmed),
                Some(PartialOutcome::PartialRestore),
            ]
        );
        assert!(entries.iter().all(|entry| entry.accepted == Some(false)));
        assert!(!std::fs::read_to_string(journal)
            .unwrap()
            .contains("private-file-name"));
        let old: Entry = serde_json::from_value(json!({
            "at":10, "actor":null, "action":"Update user", "target":"alice", "status":200, "accepted":false
        })).unwrap();
        assert_eq!(old.outcome, None);
    }

    #[tokio::test]
    async fn journal_records_committed_details_without_exposing_them_in_mutation_replies() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let app = Router::new()
            .route(
                "/api/users",
                post(|| async {
                    changes::record_ini(
                        "",
                        "[user:alice]\nenabled = true\npassword_hash = never-store-this-hash\n",
                    );
                    Json(json!({"ok":true}))
                }),
            )
            .route_layer(middleware::from_fn(record))
            .layer(Extension(store));
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
            b"{\"ok\":true}"
        );
        let entries = read(&journal).unwrap();
        assert_eq!(entries[0].target.as_deref(), Some("alice"));
        assert!(entries[0]
            .details
            .changes
            .iter()
            .any(|change| change.field == "[user:alice] enabled"));
        assert!(!std::fs::read_to_string(journal)
            .unwrap()
            .contains("never-store-this-hash"));
    }

    #[test]
    fn detailed_history_prunes_by_bytes_as_well_as_entry_count() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let file = directory.path().join("actions.json");
        let raw = (0..32)
            .map(|i| format!("[profile:p{i}]\nbind.address = {}\n", "x".repeat(256)))
            .collect::<String>();
        let details = changes::diff("", &raw);
        for i in 0..100 {
            let mut entry: Entry = serde_json::from_value(json!({"at":i,"actor":null,"action":"Save configuration","target":null,"status":200,"accepted":true})).unwrap();
            entry.details = details.clone();
            append(&file, entry).unwrap();
        }
        let entries = read(&file).unwrap();
        assert!(entries.len() < 100 && !entries.is_empty());
        assert_eq!(entries.last().unwrap().at, 99);
        assert!(std::fs::metadata(&file).unwrap().len() <= MAX_FILE);
    }

    #[tokio::test]
    async fn committed_worker_details_do_not_mislabel_a_published_change_as_an_ordinary_failure() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let store = super::super::api_access::TokenStore(directory.path().join("tokens.json"));
        let journal = path(&store);
        let app = Router::new()
            .route(
                "/api/users/{username}",
                put(|| async {
                    changes::record_ini(
                        "[user:alice]\nenabled = true\n",
                        "[user:alice]\nenabled = false\n",
                    );
                    Json(json!({"ok":false,"error":"worker did not confirm"}))
                }),
            )
            .route_layer(middleware::from_fn(record))
            .layer(Extension(store));
        app.oneshot(
            axum::http::Request::builder()
                .method("PUT")
                .uri("/api/users/alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        let entries = read(&journal).unwrap();
        assert_eq!(entries[0].accepted, Some(false));
        assert_eq!(entries[0].outcome, Some(PartialOutcome::SavedUnconfirmed));
        assert_eq!(
            entries[0].details.changes[0].after.as_deref(),
            Some("false")
        );
    }
}
