use crate::{server::ServerState, web::auth};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

pub async fn page(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    let settings = state.live_web.read().await;
    if !auth::is_panel_admin(&headers, &settings) {
        if settings.password_hash.is_empty() && settings.insecure_no_auth {
            return (
                axum::http::StatusCode::FORBIDDEN,
                "Set a panel administrator password to manage API tokens",
            )
                .into_response();
        }
        return Redirect::to("/login").into_response();
    }
    let html = include_str!("../templates/layout.html")
        .replace("{{title}}", "API")
        .replace("{{assetver}}", &crate::web::assets::asset_ver())
        .replace("{{page}}", "api-access")
        .replace("{{content}}", include_str!("../templates/api_access.html"))
        .replace("{{version}}", env!("CARGO_PKG_VERSION"));
    Html(html).into_response()
}
