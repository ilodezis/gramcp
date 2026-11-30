pub mod api;
pub mod assets;
pub mod auth;
pub mod qr_login;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use serde_json::json;
use tower_http::limit::RequestBodyLimitLayer;

pub use auth::{JwksProvider, ReqwestJwksProvider, SettingsAuth};
pub use qr_login::{
    LiveQrLoginProvider, MockQrLoginProvider, QrLoginPhase, QrLoginProvider, QrLoginSnapshot,
    QrUserInfo,
};

use crate::accounts::AccountRegistry;
use crate::backend::TelegramBackend;
use crate::config::Config;
use crate::security::PolicyEngine;
use crate::settings::api::SettingsState;
use crate::settings::assets::apply_security_headers;
use crate::settings::auth::verify_csrf;
use crate::storage::Storage;

/// Builds a shared `SettingsAuth` instance backed by `storage` and the live JWKS provider.
pub fn build_auth(config: &Config, storage: Arc<Storage>) -> Arc<SettingsAuth> {
    Arc::new(SettingsAuth::from_app_config(
        config,
        storage,
        Arc::new(ReqwestJwksProvider::new()),
    ))
}

/// Builds the `/settings` HTTP router using the live `reqwest` Cloudflare Access JWKS fetcher.
pub fn router<B: TelegramBackend + 'static>(
    config: Config,
    storage: Arc<Storage>,
    backend: Arc<B>,
) -> Router {
    router_with_jwks(
        config,
        storage,
        backend,
        Arc::new(ReqwestJwksProvider::new()),
    )
}

/// Builds the `/settings` HTTP router with an injectable `JwksProvider` for deterministic tests.
pub fn router_with_jwks<B: TelegramBackend + 'static>(
    config: Config,
    storage: Arc<Storage>,
    backend: Arc<B>,
    jwks_provider: Arc<dyn JwksProvider>,
) -> Router {
    let registry = Arc::new(AccountRegistry::single(Arc::new(PolicyEngine::new(
        config, storage, backend,
    ))));
    router_with_registry_and_jwks(registry, jwks_provider)
}

/// Builds the `/settings` HTTP router sharing a pre-constructed `SettingsAuth` instance.
pub fn router_with_auth<B: TelegramBackend + 'static>(
    config: Config,
    storage: Arc<Storage>,
    backend: Arc<B>,
    auth: Arc<SettingsAuth>,
) -> Router {
    let registry = Arc::new(AccountRegistry::single(Arc::new(PolicyEngine::new(
        config, storage, backend,
    ))));
    router_with_registry(registry, auth)
}

/// Builds the `/settings` HTTP router for a multi-account registry with an injectable `JwksProvider`.
pub fn router_with_registry_and_jwks<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    jwks_provider: Arc<dyn JwksProvider>,
) -> Router {
    router_with_registry_jwks_and_qr(
        registry,
        jwks_provider,
        Arc::new(LiveQrLoginProvider::new()),
    )
}

/// Builds the `/settings` HTTP router for a multi-account registry with injectable JWKS and QR providers.
pub fn router_with_registry_jwks_and_qr<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    jwks_provider: Arc<dyn JwksProvider>,
    qr_provider: Arc<dyn QrLoginProvider>,
) -> Router {
    let root_config = registry.root_config();
    let auth = Arc::new(SettingsAuth::from_app_config(
        root_config,
        Arc::clone(registry.root_storage()),
        jwks_provider,
    ));
    router_with_registry_and_qr(registry, auth, qr_provider)
}

/// Builds the `/settings` HTTP router for a multi-account registry sharing a pre-constructed `SettingsAuth`.
pub fn router_with_registry<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    auth: Arc<SettingsAuth>,
) -> Router {
    router_with_registry_and_qr(registry, auth, Arc::new(LiveQrLoginProvider::new()))
}

/// Builds the `/settings` HTTP router for a multi-account registry sharing `SettingsAuth` and an injectable `QrLoginProvider`.
pub fn router_with_registry_and_qr<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    auth: Arc<SettingsAuth>,
    qr_provider: Arc<dyn QrLoginProvider>,
) -> Router {
    let state = Arc::new(SettingsState::with_qr_provider(registry, auth, qr_provider));

    let login_api = Router::new()
        .route("/settings/api/login", post(api::login::<B>))
        .route_layer(RequestBodyLimitLayer::new(64 * 1024));

    let api_routes = Router::new()
        .route("/settings/api/logout", post(api::logout::<B>))
        .route("/settings/api/state", get(api::get_state::<B>))
        .route("/settings/api/accounts", get(api::get_accounts::<B>))
        .route(
            "/settings/api/accounts/{alias}",
            delete(api::delete_account::<B>),
        )
        .route(
            "/settings/api/accounts/qr/start",
            post(api::post_qr_start::<B>),
        )
        .route(
            "/settings/api/accounts/qr/{login_id}",
            get(api::get_qr_status::<B>),
        )
        .route(
            "/settings/api/accounts/qr/{login_id}/activate",
            post(api::post_qr_activate::<B>),
        )
        .route(
            "/settings/api/accounts/qr/{login_id}/2fa",
            post(api::post_qr_2fa::<B>),
        )
        .route(
            "/settings/api/accounts/qr/{login_id}/cancel",
            post(api::post_qr_cancel::<B>),
        )
        .route("/settings/api/tools", put(api::put_tools::<B>))
        .route("/settings/api/dialogs", get(api::get_dialogs::<B>))
        .route(
            "/settings/api/dialogs/resolve",
            post(api::resolve_dialog::<B>),
        )
        .route("/settings/api/chats", put(api::put_chats::<B>))
        .route("/settings/api/pause", post(api::post_pause::<B>))
        .route("/settings/api/audit", get(api::get_audit::<B>))
        .route("/settings/api/signature", put(api::put_signature::<B>))
        .route(
            "/settings/api/whitelist-mode",
            post(api::post_whitelist_mode::<B>).delete(api::delete_whitelist_mode::<B>),
        )
        .route(
            "/settings/api/oauth/revoke-all",
            post(api::post_oauth_revoke_all::<B>),
        )
        .route(
            "/settings/api/oauth/clients/{client_id}/revoke",
            post(api::post_oauth_revoke_client::<B>),
        )
        .route_layer(RequestBodyLimitLayer::new(512 * 1024))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_api_auth_middleware::<B>,
        ));

    Router::new()
        .route("/settings", get(assets::index_html))
        .route("/settings/", get(assets::index_html))
        .route("/settings/login", get(assets::index_html))
        .route("/settings/tools", get(assets::index_html))
        .route("/settings/chats", get(assets::index_html))
        .route("/settings/safety", get(assets::index_html))
        .route("/settings/accounts", get(assets::index_html))
        .route("/settings/oauth", get(assets::index_html))
        .route("/settings/audit", get(assets::index_html))
        .route("/settings/assets/{*path}", get(assets::static_asset))
        .route("/settings/favicon.svg", get(assets::favicon_svg))
        .route("/settings/oauth.css", get(assets::oauth_css))
        .merge(login_api)
        .merge(api_routes)
        .route("/settings/{*rest}", any(settings_not_found))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            settings_security_middleware::<B>,
        ))
        .with_state(state)
}

async fn require_api_auth_middleware<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    match state.auth.authenticate(req.headers(), peer_addr).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(err) => err.into_response(),
    }
}

async fn settings_not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

async fn settings_security_middleware<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let is_api = path.starts_with("/settings/api/");

    // Reject MCP bearer_token on all `/settings*` routes unconditionally (HTTP 403).
    if state.auth.is_mcp_bearer_token_async(req.headers()).await {
        let mut resp = (
            StatusCode::FORBIDDEN,
            axum::Json(json!({ "error": "mcp_bearer_forbidden" })),
        )
            .into_response();
        apply_security_headers(resp.headers_mut(), true);
        return resp;
    }

    // Fail closed with 404 when no `/settings` authentication adapter is configured.
    if !state.auth.is_configured() {
        let mut resp = (StatusCode::NOT_FOUND, "not found").into_response();
        apply_security_headers(resp.headers_mut(), true);
        return resp;
    }

    // Enforce CSRF protections on all state-changing `/settings/api/*` requests.
    if is_api && let Err((status, err_json)) = verify_csrf(&method, req.headers(), req.uri()) {
        let mut resp = (status, err_json).into_response();
        apply_security_headers(resp.headers_mut(), true);
        return resp;
    }

    let mut resp = next.run(req).await;
    let cacheable_asset = path.starts_with("/settings/assets/")
        || matches!(
            path.as_str(),
            "/settings/favicon.svg" | "/settings/oauth.css"
        );
    apply_security_headers(resp.headers_mut(), !cacheable_asset);
    resp
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use jsonwebtoken::jwk::JwkSet;
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::config::SettingsAuthConfig;

    struct EmptyJwks;

    #[async_trait]
    impl JwksProvider for EmptyJwks {
        async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
            Ok(JwkSet { keys: Vec::new() })
        }
    }

    #[tokio::test]
    async fn settings_api_enforces_body_size_limits() {
        let cfg = Config {
            settings_auth: SettingsAuthConfig {
                admin_password: Some("owner-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let app = router_with_jwks(cfg, storage, backend, Arc::new(EmptyJwks));

        // Login > 64 KiB must return 413 Payload Too Large.
        let oversized_login = json!({ "password": "x".repeat(65 * 1024) }).to_string();
        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings/api/login")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized_login))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Normal login succeeds and provides session cookie.
        let ok_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings/api/login")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"owner-secret"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_login.status(), StatusCode::OK);
        let cookie = ok_login
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|raw| raw.split(';').next().map(str::to_string))
            .unwrap();

        // Other /settings/api/* routes allow > 64 KiB (e.g. 70 KiB) up to 512 KiB, and reject > 512 KiB with 413.
        let mid_tools = format!(
            r#"{{"enabled_tools":["status"],"pad":"{}"}}"#,
            "a".repeat(70 * 1024)
        );
        let mid_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/settings/api/tools")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(mid_tools))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mid_resp.status(), StatusCode::OK);

        let huge_tools = format!(
            r#"{{"enabled_tools":["status"],"pad":"{}"}}"#,
            "a".repeat(520 * 1024)
        );
        let huge_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/settings/api/tools")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(huge_tools))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(huge_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn unauthenticated_requests_reject_before_body_or_query_parsing() {
        let cfg = Config {
            settings_auth: SettingsAuthConfig {
                admin_password: Some("owner-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let app = router_with_jwks(cfg, storage, backend, Arc::new(EmptyJwks));

        // Invalid JSON without auth must return 401 (never 400/422 from Json extractor).
        let invalid_json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/settings/api/tools")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not-valid-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_json_resp.status(), StatusCode::UNAUTHORIZED);

        // Oversized body (> 512 KiB) without auth must return 401 (never 413).
        let oversized_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/settings/api/tools")
                    .header(header::HOST, "localhost:8020")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("x".repeat(600 * 1024)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized_unauth.status(), StatusCode::UNAUTHORIZED);

        // Invalid query without auth must return 401 (never 400 from Query extractor).
        let invalid_query_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/settings/api/audit?limit=not_a_number")
                    .header(header::HOST, "localhost:8020")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_query_resp.status(), StatusCode::UNAUTHORIZED);
    }
}
