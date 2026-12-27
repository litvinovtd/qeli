use crate::server::web::auth;
use crate::server::ServerState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

const LAYOUT: &str = include_str!("../templates/layout.html");
const USERS_PAGE: &str = include_str!("../templates/users.html");

pub async fn users_page(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    render(state, headers, "Users", "users", USERS_PAGE).await
}

pub async fn statistics_page(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Response {
    render(
        state,
        headers,
        "Statistics",
        "statistics",
        include_str!("../templates/statistics.html"),
    )
    .await
}

async fn render(
    state: Arc<ServerState>,
    headers: HeaderMap,
    title: &str,
    page: &str,
    content: &str,
) -> Response {
    if !auth::is_authed_cookie_only(&headers, &*state.live_web.read().await) {
        return Redirect::to("/login").into_response();
    }

    let html = LAYOUT
        .replace("{{title}}", title)
        .replace("{{assetver}}", &crate::server::web::assets::asset_ver())
        .replace("{{page}}", page)
        .replace("{{version}}", env!("CARGO_PKG_VERSION"))
        .replace("{{content}}", content)
        .replace(
            "{{kick_dialog}}",
            include_str!("../templates/kick_dialog.html"),
        );

    Html(html).into_response()
}
