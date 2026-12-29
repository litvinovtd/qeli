use crate::server::web::auth;
use crate::server::ServerState;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;

/// Verify the admin credentials and, on success, set the session cookie.
pub async fn login(
    State(state): State<Arc<ServerState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    // Live web settings (hot-reloadable: a panel password change applies without a
    // full restart). Cloned so no read guard is held across the Argon2 await.
    let web = state.live_web.read().await.clone();
    let web = &web;
    // Brute-force limiter identity: the socket peer, unless it is a configured
    // trusted reverse proxy — then the real client from X-Forwarded-For (so the
    // per-IP lockout/tarpit isn't collapsed into one global bucket behind a proxy).
    let client_ip =
        crate::server::web::effective_client_ip(&headers, peer.ip(), &web.trusted_proxies);
    let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");

    // Rate-limit panel logins with the panel's OWN brute-force tracker (governed by
    // `[web] brute_force`, independent of the VPN-auth policy) so an attacker can't
    // grind the deliberately-slow Argon2 admin hash. Hard lockout is per source IP
    // only; the admin username is never hard-locked, so it can't be DoS'd — instead
    // it is tarpitted under active guessing. Locks are held only for the quick
    // check/record, never across the Argon2 verify below. Behind a reverse proxy the
    // peer is the proxy (one shared bucket = a global limit); a directly-exposed
    // panel sees the real client IP. If `[web] brute_force.enabled = false`, the
    // tracker is inert and these calls are all no-ops.
    {
        let tracker = state.failed_auth.lock().await;
        if let Err(msg) = tracker.check_ip(client_ip) {
            return login_blocked(client_ip, username, msg);
        }
    }
    let tarpit = state.failed_auth.lock().await.user_tarpit(username);
    if !tarpit.is_zero() {
        tokio::time::sleep(tarpit).await;
    }

    match auth::verify_credentials(
        username,
        password,
        web,
        state.failed_auth.clone(),
        Some(client_ip),
    )
    .await
    {
        Ok(true) => {}
        Err(msg) => return login_blocked(client_ip, username, msg),
        Ok(false) => {
            log::warn!(
                "PANEL LOGIN FAIL from {} user='{}'",
                client_ip,
                crate::util::log_identity(username)
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(super::err_json("Invalid username or password")),
            )
                .into_response();
        }
    }

    if let Err(error) = auth::prepare_session(web.persist_session_key).await {
        return error.into_response();
    }
    // `Secure` when the panel is served over HTTPS — native TLS (web.tls), an explicit
    // opt-in (web.secure_cookie), or auto-detected behind a TLS-terminating proxy that
    // forwards `X-Forwarded-Proto: https` AND is a configured trusted_proxy. Never on
    // plain HTTP, or the browser would never send the cookie back.
    let secure = if web.secure_cookie
        || web.tls
        || crate::server::web::forwarded_https(&headers, peer.ip(), &web.trusted_proxies)
    {
        "; Secure"
    } else {
        ""
    };
    // Cookie Max-Age tracks the signed token's TTL (operator-configurable via
    // `web.session_ttl_secs`); fall back to the default on a non-positive misconfig
    // so the cookie can't outlive/undershoot the token.
    let ttl = if web.session_ttl_secs > 0 {
        web.session_ttl_secs.min(30 * 24 * 3600) // same 30-day clamp as the signed token
    } else {
        auth::SESSION_TTL_SECS
    };
    let Some(token) = auth::make_session_token(web) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(super::err_json("Session storage unavailable")),
        )
            .into_response();
    };
    let cookie = format!(
        "{}={}; HttpOnly; Path=/; Max-Age={}; SameSite=Strict{}",
        auth::COOKIE_NAME,
        token,
        ttl,
        secure,
    );
    with_cookie(super::ok_json(), &cookie)
}

/// Clear the session cookie AND invalidate every token issued so far.
///
/// Clearing the cookie only asks the browser to forget it; the token itself stayed valid
/// until `exp` (24 h by default, up to 30 days), so anyone who had captured its value kept
/// full API access after the operator pressed "Log out". Bumping the session generation
/// re-derives the signing key, which is what makes the button mean something.
///
/// It logs out every device, deliberately: the panel has one admin account and no per-device
/// session identity, and someone reaching for Log out because they suspect a stolen cookie
/// wants exactly that. The `AuthGuard` is essential because the generation bump is global;
/// without it an anonymous POST could repeatedly invalidate every administrator session.
/// (Audit 2026-08-04, follow-up 2026-08-14.)
pub async fn logout(_auth: auth::AuthGuard) -> Response {
    let result = tokio::task::spawn_blocking(auth::revoke_all_sessions).await;
    logout_response(result.map_err(anyhow::Error::from).and_then(|v| v))
}

fn logout_response(result: anyhow::Result<u64>) -> Response {
    let cookie = format!(
        "{}=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict",
        auth::COOKIE_NAME,
    );
    match result {
        Ok(_) => with_cookie(super::ok_json(), &cookie),
        Err(error) => {
            log::error!(
                "web: logout could not durably revoke existing sessions: {error}. Change the \
                 admin password to invalidate captured tokens."
            );
            with_cookie_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                super::err_json(format!(
                    "The browser cookie was cleared, but existing session tokens could not be \
                     revoked: {error}. Change the admin password before treating logout as complete."
                )),
                &cookie,
            )
        }
    }
}

fn with_cookie(body: Value, cookie: &str) -> Response {
    with_cookie_status(StatusCode::OK, body, cookie)
}

#[cfg(test)]
#[tokio::test]
async fn failed_revocation_clears_the_cookie_but_never_reports_success() {
    let response = logout_response(Err(anyhow::anyhow!("session file busy")));
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["ok"], false);
    assert!(json["error"]
        .as_str()
        .unwrap()
        .contains("session file busy"));
}

fn with_cookie_status(status: StatusCode, body: Value, cookie: &str) -> Response {
    let mut resp = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, value);
    }
    resp
}

fn login_blocked(client_ip: std::net::IpAddr, username: &str, msg: String) -> Response {
    log::warn!(
        "PANEL LOGIN BLOCKED from {} user='{}': {}",
        client_ip,
        crate::util::log_identity(username),
        msg
    );
    // Notify (Tier-3) — throttled to once/10 min per source IP.
    let key = format!("lockout:{}", client_ip);
    let detail = format!(
        "panel login blocked from {} (user '{}')",
        client_ip,
        crate::util::log_identity(username)
    );
    crate::server::notify::fire_throttled(
        &key,
        600,
        crate::server::notify::Event::LoginLockout,
        &detail,
    );
    (StatusCode::TOO_MANY_REQUESTS, Json(super::err_json(msg))).into_response()
}
