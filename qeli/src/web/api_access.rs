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

#[derive(Clone)]
pub(super) struct BearerAdmin(());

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
    let token = zeroize::Zeroizing::new(token.to_owned());
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        api_tokens::verify(&path, &token)
    })
    .await
    {
        Ok(Ok(true)) => {
            req.extensions_mut().insert(BearerAdmin(()));
            next.run(req).await
        }
        Ok(Ok(false)) => unauthorized(),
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
}

pub(super) async fn issue(store: Extension<TokenStore>, Json(input): Json<TokenName>) -> Response {
    change(store.0, input.name, api_tokens::Change::Issue).await
}

pub(super) async fn rotate(store: Extension<TokenStore>, Json(input): Json<TokenName>) -> Response {
    change(store.0, input.name, api_tokens::Change::Rotate).await
}

pub(super) async fn revoke(store: Extension<TokenStore>, Json(input): Json<TokenName>) -> Response {
    change(store.0, input.name, api_tokens::Change::Revoke).await
}

async fn change(store: TokenStore, name: String, action: api_tokens::Change) -> Response {
    match tokio::task::spawn_blocking(move || api_tokens::change(&store.0, &name, action)).await {
        Ok(Ok(Some(token))) => Json(json!({"ok": true, "token": token})).into_response(),
        Ok(Ok(None)) => Json(json!({"ok": true})).into_response(),
        Ok(Err(failure)) => error(StatusCode::BAD_REQUEST, format!("{failure:#}")),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "API token store is unavailable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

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
            super::super::auth::make_session_token(&config.web)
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
            super::super::auth::make_session_token(&config.web)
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
