use axum::extract::Path;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "assets/settings/dist/"]
struct SettingsAssets;

const OAUTH_CONSENT_CSS: &str = include_str!("../../assets/oauth/consent.css");

/// Strict Content-Security-Policy matching zero-inline embedded SPA assets and self-hosted fonts.
pub const SETTINGS_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Applies mandatory strict security headers to every `/settings` HTTP response.
pub fn apply_security_headers(headers: &mut HeaderMap, no_store: bool) {
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(SETTINGS_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if no_store {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".woff") {
        "font/woff"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn serve_embedded(
    path: &str,
    content_type: &'static str,
    no_store: bool,
    immutable: bool,
) -> Response {
    let Some(file) = SettingsAssets::get(path) else {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if immutable && !no_store {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    apply_security_headers(&mut headers, no_store);
    (StatusCode::OK, headers, file.data.into_owned()).into_response()
}

/// Serves `assets/settings/dist/index.html` for all SPA routes.
pub async fn index_html() -> Response {
    serve_embedded("index.html", "text/html; charset=utf-8", true, false)
}

/// Serves Vite-bundled hashed assets under `/settings/assets/*`.
pub async fn static_asset(Path(rel_path): Path<String>) -> Response {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains("..")
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    }
    let embedded_path = format!("assets/{rel_path}");
    let ct = content_type_for(&embedded_path);
    serve_embedded(&embedded_path, ct, false, true)
}

/// Serves `assets/settings/dist/favicon.svg`.
pub async fn favicon_svg() -> Response {
    serve_embedded("favicon.svg", "image/svg+xml", false, false)
}

/// Serves the standalone `assets/oauth/consent.css` stylesheet for the OAuth 2.1 consent screen.
pub async fn oauth_css() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    apply_security_headers(&mut headers, false);
    (StatusCode::OK, headers, OAUTH_CONSENT_CSS).into_response()
}
