use crate::server::web::auth;
use crate::server::ServerState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

const LAYOUT: &str = include_str!("../templates/layout.html");
const DASHBOARD: &str = include_str!("../templates/dashboard.html");

pub async fn dashboard(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    if !auth::is_authed_cookie_only(&headers, &*state.live_web.read().await) {
        return Redirect::to("/login").into_response();
    }

    let content = DASHBOARD.replace("{{version}}", env!("CARGO_PKG_VERSION"));

    let html = LAYOUT
        .replace("{{title}}", "Dashboard")
        .replace("{{assetver}}", &crate::server::web::assets::asset_ver())
        .replace("{{page}}", "dashboard")
        .replace("{{version}}", env!("CARGO_PKG_VERSION"))
        .replace("{{content}}", &content)
        .replace(
            "{{kick_dialog}}",
            include_str!("../templates/kick_dialog.html"),
        );

    Html(html).into_response()
}
#[cfg(test)]
mod tests {
    use super::{DASHBOARD, LAYOUT};

    #[test]
    fn roaming_rollout_uses_one_transport_aware_dashboard_contract() {
        assert!(DASHBOARD.contains("roamingLabel"));
        assert!(!DASHBOARD.contains("(experimental)"));
        assert!(DASHBOARD
            .contains("profile.enabled !== false && profile.roaming && profile.roaming.enabled"));
        assert!(DASHBOARD.contains("roaming.transport === 'udp' ? 'udp' : 'tcp'"));
        assert!(DASHBOARD.contains("stats.commits_total"));
        assert!(DASHBOARD.contains("stats.active_candidates"));
        assert!(DASHBOARD.contains("stats.orphaned_sessions"));
        assert!(DASHBOARD.contains("Counters reset when the data-plane worker restarts"));
    }

    #[test]
    fn operator_console_keeps_the_three_connection_views_and_live_actions() {
        for marker in [
            "selectConnections('inbound')",
            "selectConnections('outbound')",
            "selectConnections('peers')",
            "api/usage/summary",
            "api/transport/health",
            "await qeliReadPeers(",
            "api/logs/operations",
            "api/client/profiles",
            "limitLabel(c)",
            "openTcpDetails(c)",
            "kick(c)",
            "saveBw()",
            "dash-graph-controls",
            "History period",
        ] {
            assert!(DASHBOARD.contains(marker), "missing {marker}");
        }
        for marker in [
            "async function qeliReadPeers(",
            "api/transport/peers?",
            "qeli-settings-dialog",
            "panel-settings-link",
            "@click=\"downloadBackup()\"",
            "@click=\"chooseRestore()\"",
        ] {
            assert!(LAYOUT.contains(marker), "missing {marker}");
        }
        assert!(!LAYOUT.contains("<details class=\"dash-actions-menu"));
        assert!(!LAYOUT.contains("settingsTab === 'interface'"));
    }
}
