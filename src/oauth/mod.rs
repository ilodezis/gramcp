pub mod crypto;
pub mod handlers;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};
use tower_http::limit::RequestBodyLimitLayer;

use crate::config::Config;
use crate::oauth::handlers::OAuthState;
use crate::settings::auth::{ReqwestJwksProvider, SettingsAuth};
use crate::storage::Storage;

/// Builds the built-in MCP OAuth 2.1 router, or returns `None` when `config.oauth.enabled` is false.
pub fn router(config: Config, storage: Arc<Storage>) -> Option<Router> {
    if !config.oauth.enabled {
        return None;
    }
    let auth = Arc::new(SettingsAuth::from_app_config(
        &config,
        Arc::clone(&storage),
        Arc::new(ReqwestJwksProvider::new()),
    ));
    router_with_auth(config, storage, auth)
}

/// Builds the built-in MCP OAuth 2.1 router sharing an existing `SettingsAuth` instance.
pub fn router_with_auth(
    config: Config,
    storage: Arc<Storage>,
    auth: Arc<SettingsAuth>,
) -> Option<Router> {
    if !config.oauth.enabled {
        return None;
    }
    let state = Arc::new(OAuthState {
        config,
        storage,
        auth,
    });

    Some(
        Router::new()
            .route(
                "/.well-known/oauth-protected-resource",
                get(handlers::protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(handlers::protected_resource_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp/{alias}",
                get(handlers::protected_resource_metadata_for_account),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(handlers::authorization_server_metadata),
            )
            .route("/oauth/register", post(handlers::register_client))
            .route(
                "/oauth/authorize",
                get(handlers::authorize_get).post(handlers::authorize_post),
            )
            .route("/oauth/token", post(handlers::token))
            .route("/oauth/revoke", post(handlers::revoke))
            .layer(RequestBodyLimitLayer::new(64 * 1024))
            .with_state(state),
    )
}
