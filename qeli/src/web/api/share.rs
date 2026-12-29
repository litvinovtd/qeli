use crate::server::share::{self, ShareReply, ShareRequest};
use crate::server::{control, ServerState};
use crate::web::{audit, auth};
use axum::extract::State;
use axum::{Extension, Json};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

/// Issue a QR/link using the profile and credentials currently served by the VPN worker.
/// A disabled profile can be prepared from disk with an existing recoverable password.
pub(super) async fn share_link(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    journal: Option<Extension<audit::ShareJournal>>,
    Json(params): Json<HashMap<String, String>>,
) -> Json<Value> {
    super::user_transaction(async move {
        let username = params
            .get("user")
            .filter(|user| !user.is_empty())
            .map(|user| audit::sanitize(user));
        let reply = match share_link_transaction(state, params).await {
            Ok(reply) => reply,
            Err(error) => match error.downcast_ref::<super::users::UserRevisionConflict>() {
                Some(conflict) => conflict.response().0,
                None => super::err_json(error.to_string()),
            },
        };
        if let Some(Extension(journal)) = journal {
            journal
                .record(
                    username,
                    reply["ok"] == true,
                    reply["reset"] == true,
                    reply["warning"].is_string(),
                )
                .await;
        }
        Json(reply)
    })
    .await
    .unwrap_or_else(|error| Json(super::err_json(error)))
}

async fn share_link_transaction(
    state: Arc<ServerState>,
    params: HashMap<String, String>,
) -> anyhow::Result<Value> {
    let profile_name = params
        .get("profile")
        .map(String::as_str)
        .unwrap_or("default");
    let username = params
        .get("user")
        .filter(|user| !user.is_empty())
        .ok_or_else(|| anyhow::anyhow!("user query param required"))?;
    let allow_reset = params.get("allow_reset").map(String::as_str) == Some("true");
    let expected = params.get("expected_user_revision").map(String::as_str);
    if expected.is_some_and(|revision| !super::users::valid_user_revision(revision)) {
        return Ok(super::users::invalid_user_revision().0);
    }
    if allow_reset && expected.is_none() {
        return Ok(json!({
            "ok": false,
            "kind": "user_revision_required",
            "error": "Reload the user before authorizing a password reset."
        }));
    }
    let _config_write_guard = state.config_write_lock.lock().await;
    let config = super::current_server_config(&state)
        .await
        .map_err(anyhow::Error::msg)?;
    let profile = config
        .profiles
        .iter()
        .find(|profile| profile.name == profile_name)
        .ok_or_else(|| anyhow::anyhow!("profile '{profile_name}' is not configured"))?;
    let users = super::effective_users(&config).map_err(anyhow::Error::msg)?;
    let user = users.users.iter().find(|user| user.username == *username);
    super::users::check_user_revision(expected, user)?;
    let user = user.ok_or_else(|| anyhow::anyhow!("user '{username}' not found"))?;
    share::check_access(user, profile_name)?;
    let user_revision = super::user_revision(user);

    let default_host = state.live_web.read().await.public_host.clone();
    let host = params
        .get("host")
        .filter(|host| !host.is_empty())
        .unwrap_or(&default_host);
    anyhow::ensure!(
        !host.is_empty(),
        "no host: pass `host` or set web.public_host (the server's public address)"
    );
    crate::config::share::supported_public_endpoint(host, profile.bind.port)
        .map_err(anyhow::Error::msg)?;
    let label = params
        .get("label")
        .filter(|label| !label.is_empty())
        .cloned();

    let reply = if profile.enabled {
        let request = json!({
            "cmd": "share-link",
            "profile": profile_name,
            "username": username,
            "share": ShareRequest {
                host: host.trim().to_owned(),
                label,
                allow_reset,
                users_file: config.auth.users_file.clone(),
                user_revision: user_revision.clone(),
            },
        });
        let response = control::supervised_command(&state, request).await?;
        serde_json::from_str::<ShareReply>(
            response["message"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("VPN worker did not return a share result"))?,
        )?
    } else {
        let password = share::recover_password_bounded(user).await?
            .ok_or_else(|| anyhow::anyhow!(
                "Enable profile '{profile_name}' and restart the VPN worker before resetting the password."
            ))?;
        let key = crate::server::load_or_generate_profile_key_timeout(
            profile,
            super::identity::IDENTITY_TIMEOUT,
        )
        .map_err(|error| anyhow::anyhow!("identity key unavailable: {error}"))?;
        ShareReply {
            uri: Some(share::build_uri(
                profile,
                host,
                username,
                &password,
                key.public.as_bytes(),
                label,
            )?),
            new_password: None,
            warning: None,
        }
    };

    let Some(uri) = reply.uri else {
        return Ok(json!({
            "ok": false,
            "needs_reset": true,
            "user_revision": user_revision,
            "error": "No recoverable password for this user. Reset to issue a new config. The previous password will stop working for new connections.",
        }));
    };
    let qr_svg = render_qr_svg(&uri);
    Ok(json!({
        "ok": true,
        "uri": uri,
        "qr_svg": qr_svg,
        "reset": reply.new_password.is_some(),
        "new_password": reply.new_password,
        "warning": reply.warning,
        "draft": !profile.enabled,
    }))
}

/// Render a `qeli://` URI to a self-contained SVG QR code (no JS/CDN needed —
/// the UI percent-encodes it into an `<img>` data URI; it is never injected as HTML).
/// The returned markup STARTS at `<svg`: the panel's `svgDataUri` guard
/// (`web/templates/users.html`) refuses anything that does not, because an `<img>` data
/// URI is the only thing it will build. Returns `null` on the rare failure (e.g. payload
/// exceeds QR capacity), so the UI can still show the URI.
fn render_qr_svg(data: &str) -> Option<String> {
    use qrcode::{render::svg, QrCode};
    let code = QrCode::new(data.as_bytes()).ok()?;
    let markup = code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build();
    // The renderer prefixes an XML prolog (`<?xml version="1.0" standalone="yes"?>`).
    // The panel requires the payload to BEGIN with `<svg`, so that prolog turned every
    // share into a blank <img> next to a perfectly good link — a 200 whose failure was
    // invisible on both sides. Searched rather than stripped as a fixed literal so a
    // future crate release rewording the prolog cannot silently reintroduce this.
    let start = markup.find("<svg")?;
    Some(markup[start..].to_string())
}

#[cfg(test)]
mod tests {
    use super::render_qr_svg;
    use std::collections::HashMap;

    #[cfg(unix)]
    #[tokio::test]
    async fn share_rejects_untrusted_identity_path_before_key_or_password_work() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-share-path-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("profile.key");
        let config_path = dir.join("server.conf");
        let raw = format!("[profile:p]\nidentity_key = {}\n", key.display());
        std::fs::write(&config_path, &raw).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let state = crate::server::test_api_state(config, &config_path);
        let params = std::collections::HashMap::from([
            ("profile".into(), "p".into()),
            ("host".into(), "fixture.invalid".into()),
            ("user".into(), "alice".into()),
            ("allow_reset".into(), "true".into()),
            ("expected_user_revision".into(), "a".repeat(64)),
        ]);
        let axum::Json(response) = super::share_link(
            axum::extract::State(state),
            crate::server::web::auth::AuthGuard,
            None,
            axum::Json(params),
        )
        .await;
        assert_eq!(response["ok"], false);
        assert!(response["error"].as_str().unwrap().contains("identity_key"));
        assert!(!key.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn share_rejects_disallowed_profile_and_unavailable_worker_before_reset() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-share-worker-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let users = dir.join("users.conf");
        let config_path = dir.join("server.conf");
        let original = "[user:alice]\npassword_hash=original-fixture-hash\nprofiles=allowed\n";
        std::fs::write(&users, original).unwrap();
        let mut config = crate::config::parse_server_config(
            "[profile:p]\nbind.port=443\n[profile:allowed]\nbind.port=8443\n",
        )
        .unwrap();
        config.auth.users_file = users.to_string_lossy().into_owned();
        std::fs::write(&config_path, config.to_ini_string()).unwrap();
        let revision = crate::web::api::user_revision(
            super::super::effective_users(&config)
                .unwrap()
                .find_user("alice")
                .unwrap(),
        );
        let state = crate::server::test_api_state(config, &config_path);
        for (profile, expected) in [("p", "not allowed"), ("allowed", "worker is unavailable")] {
            let params = std::collections::HashMap::from([
                ("profile".into(), profile.into()),
                ("host".into(), "fixture.invalid".into()),
                ("user".into(), "alice".into()),
                ("allow_reset".into(), "true".into()),
                ("expected_user_revision".into(), revision.clone()),
            ]);
            let axum::Json(response) = super::share_link(
                axum::extract::State(state.clone()),
                crate::server::web::auth::AuthGuard,
                None,
                axum::Json(params),
            )
            .await;
            assert_eq!(response["ok"], false);
            assert!(
                response["error"].as_str().unwrap().contains(expected),
                "{response}"
            );
        }
        assert_eq!(std::fs::read_to_string(&users).unwrap(), original);
        let request = |expected: Option<String>| {
            let mut params = HashMap::from([
                ("profile".into(), "allowed".into()),
                ("host".into(), "fixture.invalid".into()),
                ("user".into(), "alice".into()),
                ("allow_reset".into(), "true".into()),
            ]);
            if let Some(expected) = expected {
                params.insert("expected_user_revision".into(), expected);
            }
            super::share_link(
                axum::extract::State(state.clone()),
                crate::server::web::auth::AuthGuard,
                None,
                axum::Json(params),
            )
        };
        assert_eq!(request(None).await.0["kind"], "user_revision_required");
        assert_eq!(
            request(Some("a".repeat(64))).await.0["kind"],
            "user_revision_conflict"
        );
        assert_eq!(std::fs::read_to_string(&users).unwrap(), original);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn renders_svg_qr_for_a_share_uri() {
        let uri = "qeli://alice:pw@vpn.example.com:443?proto=tcp&mode=fake-tls\
                   &key=0a33d308295d5dc49bff020ca8a73e86b3f6797cbcc7d3aa440eee754729223a";
        let svg = render_qr_svg(uri).expect("QR should render for a normal share URI");
        // STARTS with, not merely contains. `contains` passed happily while the renderer's
        // XML prolog sat in front of `<svg`, which is exactly what the panel's data-URI
        // guard rejects — so the old assertion could not see the bug it was there to catch.
        assert!(
            svg.starts_with("<svg"),
            "output must begin with SVG markup, or the panel renders a blank <img>: {}",
            &svg[..svg.len().min(80)]
        );
        assert!(
            !svg.contains("<?xml"),
            "an XML prolog must not survive into the panel payload"
        );
        assert!(svg.contains("</svg>"));
        assert!(
            svg.len() > 200,
            "SVG unexpectedly tiny ({} bytes)",
            svg.len()
        );
    }
}
