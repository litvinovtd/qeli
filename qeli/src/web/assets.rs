//! Self-hosted static assets for the panel (CSS / Alpine.js / fonts), embedded
//! into the binary with `include_*!` and served from `/assets/*`. The panel has
//! NO runtime CDN dependency, so it works on an air-gapped server reached over
//! an SSH tunnel. Regenerate `assets/app.css` with `cd web-assets && npm run build`.

use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

const FONT_CSS: &str = include_str!("../../web-assets/fonts.css");
const APP_CSS: &str = include_str!("assets/app.css");
const ALPINE_JS: &str = include_str!("assets/alpine.js");
const I18N_JS: &str = include_str!("assets/i18n.js");
const THEME_JS: &str = include_str!("assets/theme.js");

/// Cache-busting token for the CSS/JS asset URLs. The asset URLs are stable
/// (`/assets/app.css`), so a stale immutable copy can survive even a hard reload;
/// appending `?v=<this>` to the links changes the URL whenever any asset's content
/// changes, forcing browsers to fetch the new version. Hash the contents,
/// including boundaries, once per process; equal-length edits also invalidate.
pub fn asset_ver() -> String {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION
        .get_or_init(|| content_version(&[APP_CSS, ALPINE_JS, I18N_JS, THEME_JS, FONT_CSS]))
        .clone()
}

fn content_version(assets: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for asset in assets {
        hash.update((asset.len() as u64).to_le_bytes());
        hash.update(asset.as_bytes());
    }
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn asset_version_changes_for_same_length_edits_and_boundaries() {
    assert_ne!(
        content_version(&["ab", "cd"]),
        content_version(&["ab", "ce"])
    );
    assert_ne!(
        content_version(&["ab", "cd"]),
        content_version(&["a", "bcd"])
    );
    assert_eq!(asset_ver(), asset_ver());
}
const INTER_400: &[u8] = include_bytes!("assets/fonts/inter-400.woff2");
const INTER_500: &[u8] = include_bytes!("assets/fonts/inter-500.woff2");
const INTER_600: &[u8] = include_bytes!("assets/fonts/inter-600.woff2");
const INTER_700: &[u8] = include_bytes!("assets/fonts/inter-700.woff2");
const INTER_800: &[u8] = include_bytes!("assets/fonts/inter-800.woff2");
const INTER_CYRILLIC_400: &[u8] = include_bytes!("assets/fonts/inter-cyrillic-400.woff2");
const INTER_CYRILLIC_500: &[u8] = include_bytes!("assets/fonts/inter-cyrillic-500.woff2");
const INTER_CYRILLIC_600: &[u8] = include_bytes!("assets/fonts/inter-cyrillic-600.woff2");
const INTER_CYRILLIC_700: &[u8] = include_bytes!("assets/fonts/inter-cyrillic-700.woff2");
const INTER_CYRILLIC_800: &[u8] = include_bytes!("assets/fonts/inter-cyrillic-800.woff2");
const INTER_LICENSE: &str = include_str!("assets/fonts/inter-license.txt");
const JBMONO_400: &[u8] = include_bytes!("assets/fonts/jbmono-400.woff2");
const JBMONO_600: &[u8] = include_bytes!("assets/fonts/jbmono-600.woff2");

/// Serve an embedded asset by its `/assets/<path>` tail.
///
/// Caching is split by asset kind because the URLs are NOT content-addressed
/// (stable names like `/assets/app.css`): the CSS/JS change with every build, so
/// they must be served `no-cache` (revalidate each load) — otherwise an updated
/// panel stays invisible until the user hard-refreshes. Fonts never change, so
/// they keep the long immutable lifetime.
pub async fn asset(Path(path): Path<String>) -> Response {
    let (body, ctype): (&'static [u8], &'static str) = match path.as_str() {
        "app.css" => (APP_CSS.as_bytes(), "text/css; charset=utf-8"),
        "fonts.css" => (FONT_CSS.as_bytes(), "text/css; charset=utf-8"),
        "alpine.js" => (
            ALPINE_JS.as_bytes(),
            "application/javascript; charset=utf-8",
        ),
        "i18n.js" => (I18N_JS.as_bytes(), "application/javascript; charset=utf-8"),
        "theme.js" => (THEME_JS.as_bytes(), "application/javascript; charset=utf-8"),
        "inter-400.woff2" => (INTER_400, "font/woff2"),
        "inter-500.woff2" => (INTER_500, "font/woff2"),
        "inter-600.woff2" => (INTER_600, "font/woff2"),
        "inter-700.woff2" => (INTER_700, "font/woff2"),
        "inter-800.woff2" => (INTER_800, "font/woff2"),
        "inter-cyrillic-400.woff2" => (INTER_CYRILLIC_400, "font/woff2"),
        "inter-cyrillic-500.woff2" => (INTER_CYRILLIC_500, "font/woff2"),
        "inter-cyrillic-600.woff2" => (INTER_CYRILLIC_600, "font/woff2"),
        "inter-cyrillic-700.woff2" => (INTER_CYRILLIC_700, "font/woff2"),
        "inter-cyrillic-800.woff2" => (INTER_CYRILLIC_800, "font/woff2"),
        "inter-license.txt" => (INTER_LICENSE.as_bytes(), "text/plain; charset=utf-8"),
        "jbmono-400.woff2" => (JBMONO_400, "font/woff2"),
        "jbmono-600.woff2" => (JBMONO_600, "font/woff2"),
        _ => return (StatusCode::NOT_FOUND, "asset not found").into_response(),
    };
    // Fonts are immutable; CSS/JS share a stable URL but change per build, so they
    // must revalidate or panel updates won't show without a hard refresh.
    let cache = if ctype == "font/woff2" {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(ctype)),
            (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{ALPINE_JS, APP_CSS, I18N_JS};

    // Property order is a minifier detail. Require the declarations together in
    // the exact selector's rule, so removing a required property still fails.
    fn has_declarations(css: &str, selector: &str, required: &[(&str, &str)]) -> bool {
        css.match_indices(selector).any(|(start, _)| {
            if start > 0 && !matches!(css.as_bytes()[start - 1], b'{' | b'}' | b',' | b' ' | b'\n')
            {
                return false;
            }
            let Some(body) = css[start + selector.len()..]
                .strip_prefix('{')
                .and_then(|rest| rest.split_once('}').map(|(body, _)| body))
            else {
                return false;
            };
            required.iter().all(|&(property, value)| {
                body.split(';').any(|declaration| {
                    declaration.split_once(':').is_some_and(|(name, actual)| {
                        name.trim() == property && actual.trim() == value
                    })
                })
            })
        })
    }

    #[test]
    fn vendored_alpine_is_the_csp_build() {
        assert!(ALPINE_JS.contains("3.15.12"));
        assert!(!ALPINE_JS.contains("new Function"));
        assert!(!ALPINE_JS.contains("eval("));
    }

    #[test]
    fn panel_grid_controls_and_localized_options_are_embedded() {
        assert!(has_declarations(
            APP_CSS,
            ".transport-detail-stack",
            &[("display", "grid"), ("align-content", "start")]
        ));
        // The dashboard now has a responsive workspace instead of the old
        // six-column tile grid. Test the shipped layout, including its
        // narrow-screen single-column rule.
        assert!(has_declarations(
            APP_CSS,
            ".dash-workspace",
            &[("display", "grid")]
        ));
        assert!(has_declarations(
            APP_CSS,
            ".dash-workspace",
            &[("grid-template-columns", "minmax(0,1fr)")]
        ));
        assert!(has_declarations(
            APP_CSS,
            ".config-profile-nav-body",
            &[("display", "flex"), ("flex-wrap", "wrap")]
        ));
        assert!(has_declarations(
            APP_CSS,
            ".config-profile-tab-name",
            &[
                ("min-width", "0"),
                ("white-space", "normal"),
                ("overflow-wrap", "anywhere")
            ]
        ));
        assert!(has_declarations(
            APP_CSS,
            ".badge-tcp,.badge-info,.badge-blue",
            &[("color", "var(--blue-2)")]
        ));
        assert!(has_declarations(
            APP_CSS,
            ".badge-udp",
            &[("color", "#ddd6fe")]
        ));
        assert!(APP_CSS.contains("select.inp{"));
        assert!(APP_CSS.contains(".inp[type=search]{"));
        assert!(APP_CSS.contains("html[data-theme=light] .badge-udp{"));
        assert!(APP_CSS.contains(".server-host-badge{"));
        assert!(I18N_JS.contains("'Settings':"));
        assert!(I18N_JS.contains("'General settings':"));
        assert!(I18N_JS.contains("'Configuration sections':"));
        assert!(I18N_JS.contains("'PACKET_MUX recordizer':"));
        assert!(I18N_JS.contains("'Batch mode':"));
        assert!(I18N_JS.contains("'Low latency ready batches':"));
        assert!(I18N_JS.contains("(tag === 'OPTION' && !p.hasAttribute('value'))"));
        assert!(I18N_JS.contains("[/^(\\d+) selected$/, 'Выбрано: $1']"));
    }
}
