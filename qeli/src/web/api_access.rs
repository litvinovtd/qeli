use crate::{api_tokens, config::server::WebConfig, server::ServerState};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Clone)]
pub(super) struct TokenStore(pub PathBuf);

// Only issued after the integration router checks the token against the route.
#[derive(Clone)]
pub(super) struct BearerOperator(());

#[derive(Clone)]
pub(super) struct BearerAdmin(());

#[derive(Clone)]
pub(super) struct BearerMonitor;

#[derive(Clone)]
pub(super) struct TokenActor(pub String);

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({"ok": false, "error": message.into()}))).into_response()
}

fn unauthorized() -> Response {
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        "A valid Qeli API token is required",
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Bearer realm=\"Qeli API\""),
    );
    response
}

fn secure_transport(settings: &WebConfig, req: &Request) -> bool {
    if settings.tls {
        return true;
    }
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return false;
    };
    let headers = req.headers();
    super::forwarded_https(headers, peer.ip(), &settings.trusted_proxies)
        || (peer.ip().is_loopback()
            && settings
                .bind
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            && !headers.contains_key("x-forwarded-proto")
            && !headers.contains_key("x-forwarded-for")
            && !headers.contains_key(header::FORWARDED))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim_start_matches(' ');
    api_tokens::valid_format(token).then_some(token)
}

#[derive(Clone, Copy)]
enum RequiredAccess {
    Monitoring,
    VpnOperator,
    Administrator,
}

impl RequiredAccess {
    fn for_request(method: &axum::http::Method, path: &str) -> Self {
        use axum::http::Method;

        let segments: Vec<_> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
        match (method, segments.as_slice()) {
            (&Method::GET, ["ready" | "system" | "metrics"]) => Self::Monitoring,
            (&Method::GET, ["status" | "clients" | "usage" | "users" | "groups"])
            | (&Method::GET | &Method::PUT | &Method::DELETE, ["users", _])
            | (&Method::POST, ["users"])
            | (&Method::POST, ["users", _, "enable" | "disable" | "bandwidth"])
            | (&Method::POST, ["clients", _, "kick" | "bandwidth"])
            | (&Method::POST, ["usage", _, "limit" | "reset"]) => Self::VpnOperator,
            _ => Self::Administrator,
        }
    }

    fn allows(self, scope: api_tokens::Scope) -> bool {
        match scope {
            api_tokens::Scope::Admin => true,
            api_tokens::Scope::VpnOperator => !matches!(self, Self::Administrator),
            api_tokens::Scope::Monitoring => matches!(self, Self::Monitoring),
        }
    }
}

// Metadata for the method catalogue; authorization still uses the same policy.
pub(in crate::web) fn required_scope(method: &axum::http::Method, path: &str) -> &'static str {
    match RequiredAccess::for_request(method, path) {
        RequiredAccess::Monitoring => "monitoring",
        RequiredAccess::VpnOperator => "vpn_operator",
        RequiredAccess::Administrator => "admin",
    }
}

pub(super) async fn require_bearer(
    State(state): State<Arc<ServerState>>,
    Extension(TokenStore(path)): Extension<TokenStore>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = bearer(req.headers()) else {
        return unauthorized();
    };
    if !secure_transport(&*state.live_web.read().await, &req) {
        return error(
            StatusCode::FORBIDDEN,
            "Use HTTPS or a loopback SSH tunnel for the Qeli API",
        );
    }
    static READS: Semaphore = Semaphore::const_new(32);
    let Ok(permit) = READS.try_acquire() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "API token verification is busy",
        );
    };
    let access = RequiredAccess::for_request(req.method(), req.uri().path());
    let token = zeroize::Zeroizing::new(token.to_owned());
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        api_tokens::authenticate(&path, &token, |scope| access.allows(scope))
    })
    .await
    {
        Ok(Ok(Some(identity))) => {
            if !access.allows(identity.scope) {
                let message = if identity.scope == api_tokens::Scope::Monitoring {
                    "This token only has monitoring access"
                } else {
                    "This token only has VPN operator access"
                };
                return error(StatusCode::FORBIDDEN, message);
            }
            match identity.scope {
                api_tokens::Scope::Admin => {
                    req.extensions_mut().insert(BearerAdmin(()));
                }
                api_tokens::Scope::VpnOperator => {
                    req.extensions_mut().insert(BearerOperator(()));
                }
                api_tokens::Scope::Monitoring => {
                    req.extensions_mut().insert(BearerMonitor);
                }
            }
            req.extensions_mut().insert(TokenActor(identity.name));
            next.run(req).await
        }
        Ok(Ok(None)) => unauthorized(),
        _ => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "API token store is unavailable",
        ),
    }
}

pub(super) async fn require_panel_admin(
    State(state): State<Arc<ServerState>>,
    req: Request,
    next: Next,
) -> Response {
    let web = state.live_web.read().await;
    if !super::auth::is_panel_admin(req.headers(), &web) {
        return error(
            StatusCode::UNAUTHORIZED,
            "Sign in to the panel as administrator",
        );
    }
    if !secure_transport(&web, &req) {
        return error(
            StatusCode::FORBIDDEN,
            "Use HTTPS or a loopback SSH tunnel to manage tokens",
        );
    }
    drop(web);
    next.run(req).await
}

pub(super) async fn list(Extension(TokenStore(path)): Extension<TokenStore>) -> Response {
    match tokio::task::spawn_blocking(move || api_tokens::list(&path)).await {
        Ok(Ok(tokens)) => Json(json!({"ok": true, "tokens": tokens})).into_response(),
        _ => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "API token store is unavailable",
        ),
    }
}

#[derive(Deserialize)]
pub(super) struct TokenName {
    name: String,
    expected_revision: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TokenIssue {
    name: String,
    #[serde(default)]
    scope: api_tokens::Scope,
    valid_for_days: Option<u16>,
    expires_at: Option<u64>,
}

pub(super) async fn issue(store: Extension<TokenStore>, Json(input): Json<TokenIssue>) -> Response {
    let action = match (input.valid_for_days, input.expires_at) {
        (Some(_), Some(_)) => {
            return error(
                StatusCode::BAD_REQUEST,
                "Specify either an expiration date or a lifetime in days.",
            );
        }
        (None, Some(expires_at)) => api_tokens::Change::IssueUntil {
            scope: input.scope,
            expires_at,
        },
        (valid_for_days, None) => api_tokens::Change::IssueWithPolicy {
            scope: input.scope,
            valid_for_days,
        },
    };
    change(store.0, input.name, action, None).await
}

pub(super) async fn rotate(store: Extension<TokenStore>, Json(input): Json<TokenName>) -> Response {
    change(
        store.0,
        input.name,
        api_tokens::Change::Rotate,
        input.expected_revision,
    )
    .await
}

pub(super) async fn revoke(store: Extension<TokenStore>, Json(input): Json<TokenName>) -> Response {
    change(
        store.0,
        input.name,
        api_tokens::Change::Revoke,
        input.expected_revision,
    )
    .await
}

async fn change(
    store: TokenStore,
    name: String,
    action: api_tokens::Change,
    expected_revision: Option<String>,
) -> Response {
    let target = super::audit::Target(name.clone());
    let mut response = match tokio::task::spawn_blocking(move || {
        api_tokens::change_if_revision(&store.0, &name, action, expected_revision.as_deref())
    })
    .await
    {
        Ok(Ok(Some(token))) => Json(json!({"ok": true, "token": token})).into_response(),
        Ok(Ok(None)) => Json(json!({"ok": true})).into_response(),
        Ok(Err(failure)) if failure.is::<api_tokens::TokenRevisionConflict>() => (
            StatusCode::CONFLICT,
            Json(json!({"ok": false, "kind": "token_revision_conflict", "error": failure.to_string()})),
        ).into_response(),
        Ok(Err(failure)) => error(StatusCode::BAD_REQUEST, format!("{failure:#}")),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "API token store is unavailable",
        ),
    };
    response.extensions_mut().insert(target);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request as HttpRequest;
    use serde_json::Value;
    use tower::ServiceExt;

    #[test]
    fn api_token_scopes_allow_only_the_expected_methods() {
        use api_tokens::Scope;
        use axum::http::Method;

        for (method, path, monitor, operator) in [
            (Method::GET, "/ready", true, true),
            (Method::GET, "/metrics", true, true),
            (Method::GET, "/statistics/users", false, false),
            (Method::GET, "/statistics/profiles", false, false),
            (Method::GET, "/statistics/profiles/export", false, false),
            (Method::GET, "/statistics/users/export", false, false),
            (Method::GET, "/statistics/sessions/alice", false, false),
            (Method::GET, "/users", false, true),
            (Method::PUT, "/users/alice", false, true),
            (Method::POST, "/clients/alice/kick", false, true),
            (Method::DELETE, "/users/alice", false, true),
            (Method::POST, "/usage/alice/reset", false, true),
            (Method::GET, "/config/raw", false, false),
            (Method::GET, "/transport/tcp", false, false),
            (
                Method::POST,
                "/transport/office-routes/preview",
                false,
                false,
            ),
            (Method::POST, "/transport/office-routes/apply", false, false),
            (Method::GET, "/logs/operations", false, false),
            (Method::GET, "/notify/deliveries", false, false),
            (Method::POST, "/restore", false, false),
            (Method::POST, "/share", false, false),
            (Method::POST, "/users/alice/future-action", false, false),
            (Method::POST, "/ready", false, false),
        ] {
            let access = RequiredAccess::for_request(&method, path);
            assert!(access.allows(Scope::Admin), "{method} {path}");
            let expected_scope = if monitor {
                "monitoring"
            } else if operator {
                "vpn_operator"
            } else {
                "admin"
            };
            assert_eq!(
                required_scope(&method, path),
                expected_scope,
                "{method} {path}"
            );
            assert_eq!(access.allows(Scope::Monitoring), monitor, "{method} {path}");
            assert_eq!(
                access.allows(Scope::VpnOperator),
                operator,
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn api_token_operator_paginates_and_edits_users_with_revisions() {
        let directory = api_tokens::tests::TestDirectory::new();
        let tokens = directory.path().join("tokens.json");
        let users = directory.path().join("users.conf");
        let config_path = directory.path().join("server.conf");
        let raw = format!("[auth]\nusers_file = {}\n[profile:api]\n", users.display());
        std::fs::write(&config_path, &raw).unwrap();
        let mut config = crate::config::parse_server_config(&raw).unwrap();
        config.web.tls = true;
        std::fs::write(
            &users,
            "[user:bob]\npassword_hash = fixture-bob\n\n[user:alice]\npassword_hash = fixture-alice\n",
        )
        .unwrap();
        let state = crate::server::test_api_state(config, &config_path);
        let token = api_tokens::change(
            &tokens,
            "operator",
            api_tokens::Change::IssueWithPolicy {
                scope: api_tokens::Scope::VpnOperator,
                valid_for_days: None,
            },
        )
        .unwrap()
        .unwrap();
        let app = axum::Router::new()
            .nest(
                "/panel/api/v1",
                super::super::integration_routes(state.clone()),
            )
            .layer(Extension(TokenStore(tokens)))
            .with_state(state);
        let request = |method, uri: &'static str, json: Option<Value>, revision: Option<&str>| {
            let mut request = HttpRequest::builder()
                .method(method)
                .uri(format!("/panel/api/v1{uri}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(revision) = revision {
                request = request.header("X-Qeli-Revision", revision);
            }
            let body = json.map_or_else(Body::empty, |json| Body::from(json.to_string()));
            let request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = to_bytes(response.into_body(), 65536).await.unwrap();
                (status, serde_json::from_slice::<Value>(&body).unwrap())
            }
        };
        assert_eq!(
            request("GET", "/config/raw", None, None).await.0,
            StatusCode::FORBIDDEN
        );
        let (status, full) = request("GET", "/users", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(full["users"].as_array().unwrap().len(), 2);
        assert!(full.get("pagination").is_none());
        let (_, page) = request("GET", "/users?page=1&per_page=1", None, None).await;
        assert_eq!(page["users"][0]["username"], "alice");
        assert_eq!(page["pagination"]["total"], 2);
        let uri = "/users/alice";
        let (_, before) = request("GET", uri, None, None).await;
        assert!(before["user"].get("password_hash").is_none());
        let revision = before["revision"].as_str().unwrap();
        assert_eq!(page["users"][0]["revision"], revision);
        let listed = full["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["username"] == "alice")
            .unwrap();
        assert_eq!(listed["revision"], revision);
        assert!(listed.get("password_enc").is_none());
        let edit = json!({"expected_revision": revision, "max_sessions": 2});
        let (_, saved) = request("PUT", uri, Some(edit.clone()), None).await;
        // This fixture has no VPN worker to confirm changes saved to disk.
        let read_users = || crate::config::users::UsersDb::load(&users).unwrap();
        assert_eq!(saved["ok"], false, "{saved}");
        assert_eq!(saved["saved"], true, "{saved}");
        assert_ne!(saved["revision"], revision);
        assert_eq!(read_users().find_user("alice").unwrap().max_sessions, 2);
        let (_, conflict) = request("PUT", uri, Some(edit), None).await;
        assert_eq!(conflict["kind"], "user_revision_conflict");
        assert_eq!(conflict["current_revision"], saved["revision"]);
        let (_, conflict) = request("DELETE", uri, None, Some(revision)).await;
        assert_eq!(conflict["kind"], "user_revision_conflict");
        let (_, legacy) = request("PUT", uri, Some(json!({"max_sessions": 3})), None).await;
        assert_eq!(legacy["ok"], false, "{legacy}");
        assert_eq!(legacy["saved"], true, "{legacy}");
        assert_ne!(legacy["revision"], saved["revision"]);
        assert_eq!(read_users().find_user("alice").unwrap().max_sessions, 3);
        let (_, deleted) = request("DELETE", uri, None, legacy["revision"].as_str()).await;
        assert_eq!(deleted["ok"], false, "{deleted}");
        assert_eq!(deleted["saved"], true, "{deleted}");
        let remaining = read_users();
        assert!(remaining.find_user("alice").is_none());
        assert!(remaining.find_user("bob").is_some());
    }

    #[tokio::test]
    async fn api_token_calendar_expiry_is_checked_on_each_request() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let directory = api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("tokens.json");
        let mut config = crate::config::server::ServerConfig::default();
        config.web.password_hash = "test-password-hash".into();
        config.web.persist_session_key = false;
        config.web.tls = true;
        let cookie = format!(
            "{}={}",
            super::super::auth::COOKIE_NAME,
            super::super::auth::make_session_token(&config.web).unwrap()
        );
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let app = axum::Router::new()
            .nest("/api/v1", super::super::integration_routes(state.clone()))
            .nest("/api", super::super::token_routes(state.clone()))
            .layer(Extension(TokenStore(path.clone())))
            .with_state(state);
        let post = |body: Value| {
            let request = HttpRequest::builder()
                .method("POST")
                .uri("/api/tokens")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(body.to_string()))
                .unwrap();
            app.clone().oneshot(request)
        };
        let get = |token: &str| {
            let request = HttpRequest::builder()
                .uri("/api/v1/methods")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expires_at = timestamp + 4;
        assert_eq!(
            post(json!({"name":"past","expires_at":timestamp}))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post(json!({"name":"conflict","expires_at":expires_at,"valid_for_days":1}))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = post(json!({"name":"dated","expires_at":expires_at}))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let issued: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        let token = issued["token"].as_str().unwrap();
        assert_eq!(
            api_tokens::list(&path).unwrap()[0].expires_at,
            Some(expires_at)
        );
        assert_eq!(get(token).await.unwrap().status(), StatusCode::OK);

        let response = post(json!({"name":"unlimited","expires_at":null}))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let issued: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        let unlimited_token = issued["token"].as_str().unwrap();
        let deadline = UNIX_EPOCH + Duration::from_secs(expires_at);
        let delay = deadline
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(delay + Duration::from_millis(20)).await;
        assert_eq!(get(token).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(get(unlimited_token).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn api_token_routes_follow_the_live_proxy_policy() {
        let directory = api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("tokens.json");
        let token = api_tokens::change(&path, "automation", api_tokens::Change::Issue)
            .unwrap()
            .unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.web.password_hash = "test-password-hash".into();
        config.web.persist_session_key = false;
        config.web.tls = false;
        let cookie = format!(
            "{}={}",
            super::super::auth::COOKIE_NAME,
            super::super::auth::make_session_token(&config.web).unwrap()
        );
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let app = axum::Router::new()
            .nest("/api/v1", super::super::integration_routes(state.clone()))
            .nest("/api", super::super::token_routes(state.clone()))
            .layer(Extension(TokenStore(path)))
            .with_state(state.clone());
        let proxy: SocketAddr = "192.0.2.14:41000".parse().unwrap();
        let call = |uri, header, value: &str| {
            let req = HttpRequest::builder()
                .uri(uri)
                .header("x-forwarded-proto", "https")
                .header(header, value)
                .extension(ConnectInfo(proxy))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(req)
        };
        let bearer = format!("Bearer {token}");
        state.live_web.write().await.trusted_proxies = vec![proxy.ip().to_string()];
        for (uri, header, value) in [
            ("/api/v1/methods", header::AUTHORIZATION, bearer.as_str()),
            ("/api/tokens", header::COOKIE, cookie.as_str()),
        ] {
            assert_eq!(
                call(uri, header, value).await.unwrap().status(),
                StatusCode::OK
            );
        }
        state.live_web.write().await.trusted_proxies.clear();
        for (uri, header, value) in [
            ("/api/v1/methods", header::AUTHORIZATION, bearer.as_str()),
            ("/api/tokens", header::COOKIE, cookie.as_str()),
        ] {
            assert_eq!(
                call(uri, header, value).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    async fn monitoring_token_can_only_read_the_two_metrics_endpoints_under_a_prefix() {
        let directory = api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("tokens.json");
        let token = api_tokens::change(
            &path,
            "monitor",
            api_tokens::Change::IssueWithPolicy {
                scope: api_tokens::Scope::Monitoring,
                valid_for_days: Some(1),
            },
        )
        .unwrap()
        .unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.web.tls = true;
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let app = axum::Router::new()
            .nest(
                "/panel/api/v1",
                super::super::integration_routes(state.clone()),
            )
            .layer(Extension(TokenStore(path.clone())))
            .with_state(state);
        for endpoint in [
            "/system",
            "/metrics",
            "/users",
            "/logs",
            "/config/raw",
            "/methods",
        ] {
            let request = HttpRequest::builder()
                .uri(format!("/panel/api/v1{endpoint}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                if matches!(endpoint, "/system" | "/metrics") {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                },
                "{endpoint}"
            );
        }
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/panel/api/v1/users")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"unexpected"}"#))
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert!(api_tokens::list(&path).unwrap()[0].last_used_at.is_some());
        assert!(!path.with_file_name("panel-actions.json").exists());
    }

    #[tokio::test]
    async fn api_token_config_body_limit_and_client_command_validation() {
        let directory = api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("tokens.json");
        let token = api_tokens::change(&path, "automation", api_tokens::Change::Issue)
            .unwrap()
            .unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.web.tls = true;
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let app = super::super::integration_routes(state.clone())
            .layer(Extension(TokenStore(path)))
            .with_state(state);
        let call = |method, uri, body: serde_json::Value| {
            let req = HttpRequest::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            app.clone().oneshot(req)
        };
        let raw = "# ".to_owned() + &"x".repeat(2 * 1024 * 1024) + "\n";
        // An invalid revision keeps this a read-only test. The handler must see
        // the complete payload and report its regular configuration error.
        let response = call(
            "PUT",
            "/config/raw",
            json!({"raw":raw,"expected_revision":"stale"}),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        for (uri, body, expected) in [
            (
                "/clients/alice/kick",
                json!({"profile":42}),
                "profile must be a string",
            ),
            (
                "/clients/alice/kick",
                json!({"reconnect_allowed":"true"}),
                "reconnect_allowed must be a boolean",
            ),
            (
                "/clients/alice/kick",
                json!([]),
                "request body must be a JSON object",
            ),
            (
                "/clients/alice/bandwidth",
                json!({}),
                "mbps is required; use 0 to remove the override",
            ),
            (
                "/clients/alice/bandwidth",
                json!({"mbps":null}),
                "mbps is required; use 0 to remove the override",
            ),
        ] {
            let response = call("POST", uri, body).await.unwrap();
            let reply: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(reply["ok"], false);
            assert_eq!(reply["error"], expected);
        }
    }

    #[tokio::test]
    async fn api_token_routes_separate_bearer_from_panel_and_observe_revocation() {
        let directory = api_tokens::tests::TestDirectory::new();
        let path = directory.path().join("tokens.json");
        let mut config = crate::config::server::ServerConfig::default();
        config.web.password_hash = "test-password-hash".into();
        config.web.persist_session_key = false;
        config.web.tls = true;
        config.web.csrf = true;
        let cookie = format!(
            "{}={}",
            super::super::auth::COOKIE_NAME,
            super::super::auth::make_session_token(&config.web).unwrap()
        );
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let app = axum::Router::new()
            .nest("/api/v1", super::super::integration_routes(state.clone()))
            .nest(
                "/api",
                super::super::token_routes(state.clone()).route_layer(
                    axum::middleware::from_fn_with_state(
                        state.clone(),
                        super::super::csrf_same_origin,
                    ),
                ),
            )
            .layer(Extension(TokenStore(path.clone())))
            .with_state(state);

        let call = |method: &'static str,
                    uri: &'static str,
                    cookie: Option<String>,
                    token: Option<String>,
                    origin: Option<&'static str>| {
            let mut req = HttpRequest::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(cookie) = cookie {
                req = req.header(header::COOKIE, cookie);
            }
            if let Some(token) = token {
                req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            if let Some(origin) = origin {
                req = req.header(header::ORIGIN, origin);
            }
            app.clone()
                .oneshot(req.body(Body::from(r#"{"name":"automation"}"#)).unwrap())
        };

        let response = call(
            "GET",
            "/api/v1/config/defaults",
            Some(cookie.clone()),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
        let cross_site = call(
            "POST",
            "/api/tokens",
            Some(cookie.clone()),
            None,
            Some("https://unrelated.example"),
        )
        .await
        .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
        let issued = call("POST", "/api/tokens", Some(cookie.clone()), None, None)
            .await
            .unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        let payload: serde_json::Value =
            serde_json::from_slice(&to_bytes(issued.into_body(), 4096).await.unwrap()).unwrap();
        let token = payload["token"].as_str().unwrap().to_owned();
        let response = call(
            "GET",
            "/api/v1/config/defaults",
            None,
            Some(token.clone()),
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = call("GET", "/api/tokens", None, Some(token.clone()), None)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        for (method, endpoint) in [
            ("POST", "/api/v1/usage/alice/limit"),
            ("POST", "/api/v1/blocked/clear?surface=panel"),
            ("GET", "/api/v1/backup"),
            ("POST", "/api/v1/restore"),
            ("POST", "/api/v1/identity/tcp/rotate"),
            ("POST", "/api/v1/notify/test"),
            ("GET", "/api/v1/client/profiles"),
            ("GET", "/api/v1/transport/tcp?profile=api&session=1"),
            ("POST", "/api/v1/transport/office-routes/preview"),
            ("POST", "/api/v1/transport/office-routes/apply"),
            ("GET", "/api/v1/logs/operations"),
            ("GET", "/api/v1/notify/deliveries"),
        ] {
            let response = call(method, endpoint, Some(cookie.clone()), None, None)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{endpoint}");
        }
        let response = call("GET", "/api/v1/methods", None, Some(token.clone()), None)
            .await
            .unwrap();
        let catalog: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let methods = catalog["methods"].as_array().unwrap();
        assert!(methods
            .iter()
            .any(|entry| entry["path"] == "/api/v1/backup" && entry["method"] == "GET"));
        assert!(methods.iter().any(|entry| entry["path"]
            == "/api/v1/client/profiles/{name}/connect"
            && entry["method"] == "POST"));
        for (method, endpoint) in [
            ("GET", "/api/v1/transport/tcp"),
            ("POST", "/api/v1/transport/office-routes/preview"),
            ("POST", "/api/v1/transport/office-routes/apply"),
            ("GET", "/api/v1/logs/operations"),
            ("GET", "/api/v1/notify/deliveries"),
        ] {
            assert!(methods
                .iter()
                .any(|entry| entry["path"] == endpoint && entry["method"] == method));
        }
        let journal = call(
            "GET",
            "/api/v1/logs/operations",
            None,
            Some(token.clone()),
            None,
        )
        .await
        .unwrap();
        assert_eq!(journal.status(), StatusCode::OK);
        assert!(methods.iter().all(|entry| !entry["path"]
            .as_str()
            .unwrap()
            .starts_with("/api/v1/tokens")));

        let replacement = api_tokens::change(&path, "automation", api_tokens::Change::Rotate)
            .unwrap()
            .unwrap();
        let response = call("GET", "/api/v1/methods", None, Some(token), None)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = call(
            "GET",
            "/api/v1/methods",
            None,
            Some(replacement.clone()),
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let revoked = call("DELETE", "/api/tokens", Some(cookie), None, None)
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::OK);
        let response = call(
            "GET",
            "/api/v1/config/defaults",
            None,
            Some(replacement),
            None,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
