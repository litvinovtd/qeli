use crate::server::web::auth;
use crate::server::ServerState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use std::sync::Arc;

const LAYOUT: &str = include_str!("../templates/layout.html");
const CONFIG_PAGE: &str = include_str!("../templates/config.html");

pub async fn config_page(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    if !auth::is_authed_cookie_only(&headers, &*state.live_web.read().await) {
        return Redirect::to("/login").into_response();
    }

    // The config page fetches its data over /api/config at runtime, so the
    // template no longer carries an inlined config snapshot.
    let html = LAYOUT
        .replace("{{title}}", "Configuration")
        .replace("{{assetver}}", &crate::server::web::assets::asset_ver())
        .replace("{{page}}", "config")
        .replace("{{version}}", env!("CARGO_PKG_VERSION"))
        .replace("{{content}}", CONFIG_PAGE)
        .replace(
            "{{peerDirectSupported}}",
            if cfg!(feature = "experimental-peer-control") {
                "true"
            } else {
                "false"
            },
        );

    Html(html).into_response()
}

#[cfg(test)]
mod tests {
    use super::{CONFIG_PAGE, LAYOUT};

    #[test]
    fn recordizer_batch_mode_is_editable_without_discarding_timed_delays() {
        assert!(CONFIG_PAGE
            .contains("x-model=\"cfg.profiles[activeTab].obfuscation.recordizer.batch.mode\""));
        assert!(CONFIG_PAGE.contains("<option value=\"timed\">"));
        assert!(CONFIG_PAGE.contains("<option value=\"opportunistic\">"));
        assert!(CONFIG_PAGE
            .contains("batch: { mode: 'opportunistic', delay_min_ms: 2, delay_max_ms: 8"));
        assert_eq!(CONFIG_PAGE.matches(":disabled=\"cfg.profiles[activeTab].obfuscation.recordizer.batch.mode === 'opportunistic'\"").count(), 2);
        assert!(CONFIG_PAGE.contains("for=\"recordizer-batch-mode\""));
        assert!(CONFIG_PAGE.contains("aria-describedby=\"recordizer-batch-mode-help\""));
        assert!(!CONFIG_PAGE.contains("batch.delay_min_ms = 0"));
        assert!(!CONFIG_PAGE.contains("batch.delay_max_ms = 0"));
    }

    #[test]
    fn profile_navigation_wraps_and_uses_text_transport_badges() {
        assert!(CONFIG_PAGE.contains("config-profile-nav"));
        assert!(CONFIG_PAGE.contains(":class=\"protocolBadge(p.bind.transport)\""));
        assert!(CONFIG_PAGE.contains("x-text=\"protocolLabel(p.bind.transport)\""));
        assert!(LAYOUT.contains("tcp:'badge-tcp',udp:'badge-udp'"));
        assert!(LAYOUT.contains("protocol.toUpperCase()"));
        assert!(!CONFIG_PAGE.contains("transport-kind-"));
        assert!(!CONFIG_PAGE.contains("data-transport-icon"));
        assert!(!CONFIG_PAGE.contains("overflow-x-auto"));
        assert!(!CONFIG_PAGE.contains("profileIcon("));
        assert!(!CONFIG_PAGE.contains("📡"));
        assert!(!CONFIG_PAGE.contains("🔒"));
    }

    #[test]
    fn general_settings_share_the_profile_navigation_row() {
        let navigation = CONFIG_PAGE
            .split("<!-- ── GLOBAL TAB ── -->")
            .next()
            .unwrap();
        assert!(navigation.contains("config-profile-nav-title\">Settings</span>"));
        assert!(navigation.contains("General settings</span>"));
        assert!(navigation.contains("role=\"group\" aria-label=\"Configuration sections\""));
        assert!(navigation.contains(":aria-pressed=\"activeTab === '__global'\""));
        assert!(navigation.contains(":aria-pressed=\"activeTab === i\""));
        assert!(navigation.contains("config-profile-separator\" aria-hidden=\"true\" x-show=\"(cfg.profiles || []).length > 0\""));
        assert!(!navigation.contains("config-profile-list"));
        assert!(!navigation.contains("config-profile-nav-count"));
        assert!(!navigation.contains(">Global</span>"));
    }

    #[test]
    fn profile_form_exposes_lossless_roaming_policy() {
        assert!(CONFIG_PAGE.contains("id=\"sec-roaming\""));
        assert!(CONFIG_PAGE.contains("cfg.profiles[activeTab].roaming.enabled"));
        assert!(CONFIG_PAGE.contains("cfg.profiles[activeTab].roaming.grace_secs"));
        assert!(CONFIG_PAGE.contains("cfg.profiles[activeTab].roaming.max_orphaned"));
        assert!(CONFIG_PAGE.contains("roamingMaxMiB(cfg.profiles[activeTab])"));
        assert!(CONFIG_PAGE.contains("profile.roaming.max_orphan_bytes = mib * 1048576"));
        // Older profiles remain upgrade-compatible; new profiles use server defaults.
        assert!(
            crate::config::server::ProfileConfig::new_profile()
                .roaming
                .enabled
        );
        assert!(CONFIG_PAGE.contains("roaming: { enabled: false, grace_secs: 30, max_orphaned: 256, max_orphan_bytes: 67108864 }"));
        assert!(CONFIG_PAGE.contains("New profiles enable it by default"));
    }

    #[test]
    fn profile_form_exposes_session_aware_ndp_policy() {
        assert!(CONFIG_PAGE.contains("Upstream IPv6 NDP proxy"));
        assert!(CONFIG_PAGE.contains("routing.ipv6.ndp_proxy"));
        assert!(CONFIG_PAGE.contains("routing.ipv6.ndp_proxy_interface"));
        assert!(CONFIG_PAGE.contains("<option value=\"required\">required</option>"));
        assert!(CONFIG_PAGE.contains("onIpv6RoutingModeChange(activeTab)"));
        assert!(CONFIG_PAGE.contains("['route', 'manual'].includes"));
        assert!(CONFIG_PAGE.contains("<option value=\"manual\">manual</option>"));
        assert!(CONFIG_PAGE.contains("ndp_proxy_source: ''"));
        assert!(CONFIG_PAGE.contains("ndp_proxy_router: false"));
        assert!(CONFIG_PAGE.contains("ndp_proxy_override: false"));
        assert!(CONFIG_PAGE.contains("ndp_proxy_announce_interval_secs: 0"));
        for key in [
            "ndp_proxy_source",
            "ndp_proxy_router",
            "ndp_proxy_override",
            "ndp_proxy_announce_interval_secs",
        ] {
            assert!(CONFIG_PAGE.contains(&format!("cfg.profiles[activeTab].routing.ipv6.{key}")));
        }
    }
}
