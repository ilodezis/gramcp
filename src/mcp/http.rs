use std::collections::HashMap;
use std::error::Error;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;

use crate::accounts::AccountRegistry;
use crate::backend::TelegramBackend;
use crate::config::Config;
use crate::mcp::server::GramcpServer;
use crate::mcp::upload;
use crate::security::PolicyEngine;
use crate::types::AccountId;

/// Maximum accepted HTTP request body size on `/mcp` (8 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 256;
const MCP_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const GRACEFUL_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

const ALLOWED_RPC_METHODS: [&str; 9] = [
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "prompts/list",
    "prompts/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
];
const ALLOWED_RPC_NOTIFICATIONS: [&str; 3] = [
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
];

type PinnedService<B> = StreamableHttpService<GramcpServer<B>, NeverSessionManager>;

const HEALTHZ_MAX_PER_SEC: u32 = 120;

struct McpHttpState<B: TelegramBackend> {
    registry: Arc<AccountRegistry<B>>,
    session_manager: Arc<NeverSessionManager>,
    http_cfg: StreamableHttpServerConfig,
    pinned_services: Arc<RwLock<HashMap<AccountId, PinnedService<B>>>>,
    allowed_hosts: Option<Arc<Vec<AllowedHostEntry>>>,
    healthz_sec: Arc<AtomicI64>,
    healthz_count: Arc<AtomicU32>,
}

impl<B: TelegramBackend> Clone for McpHttpState<B> {
    fn clone(&self) -> Self {
        Self {
            registry: Arc::clone(&self.registry),
            session_manager: Arc::clone(&self.session_manager),
            http_cfg: self.http_cfg.clone(),
            pinned_services: Arc::clone(&self.pinned_services),
            allowed_hosts: self.allowed_hosts.clone(),
            healthz_sec: Arc::clone(&self.healthz_sec),
            healthz_count: Arc::clone(&self.healthz_count),
        }
    }
}

/// Builds the Axum router exposing `/mcp`, `/healthz`, optional `/settings`, and optional `/oauth` routers.
pub fn build_router<B: TelegramBackend + 'static>(
    policy: Arc<PolicyEngine<B>>,
    settings_router: Option<Router>,
    oauth_router: Option<Router>,
) -> Router {
    build_router_multi(
        Arc::new(AccountRegistry::single(policy)),
        settings_router,
        oauth_router,
    )
}

/// Builds the multi-account Axum router exposing `/mcp`, `/mcp/{alias}`, `/healthz`, optional `/settings`, and optional `/oauth`.
pub fn build_router_multi<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    settings_router: Option<Router>,
    oauth_router: Option<Router>,
) -> Router {
    let root_config = registry.root_config();
    let allowed_hosts = resolve_allowed_hosts(root_config).map(Arc::new);
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(MAX_MCP_BODY_BYTES);

    http_cfg = match allowed_hosts.as_ref() {
        Some(hosts) => {
            let raw: Vec<String> = hosts.iter().map(|h| h.raw.clone()).collect();
            http_cfg.with_allowed_hosts(raw)
        }
        None => http_cfg.disable_allowed_hosts(),
    };

    let session_manager = Arc::new(NeverSessionManager::default());
    let unpinned_registry = Arc::clone(&registry);
    let mcp_service = StreamableHttpService::new(
        move || Ok(GramcpServer::with_registry(Arc::clone(&unpinned_registry))),
        Arc::clone(&session_manager),
        http_cfg.clone(),
    );

    let state = McpHttpState {
        registry: Arc::clone(&registry),
        session_manager,
        http_cfg,
        pinned_services: Arc::new(RwLock::new(HashMap::new())),
        allowed_hosts: allowed_hosts.clone(),
        healthz_sec: Arc::new(AtomicI64::new(i64::MIN)),
        healthz_count: Arc::new(AtomicU32::new(0)),
    };

    let mcp_router = Router::new()
        .route_service("/mcp", mcp_service)
        .route("/mcp/{alias}", any(pinned_mcp_handler::<B>))
        .route("/mcp/{alias}/{*rest}", any(unknown_account_mcp_handler))
        .with_state(state.clone())
        .route_layer(RequestBodyLimitLayer::new(MAX_MCP_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            mcp_security_guard::<B>,
        ));

    let mut router = Router::new()
        .route("/healthz", get(healthz_handler::<B>))
        .with_state(state)
        .merge(mcp_router)
        .merge(upload::router(registry));

    if let Some(settings) = settings_router {
        router = router.merge(settings);
    }
    if let Some(oauth) = oauth_router {
        router = router.merge(oauth);
    }

    router.layer(middleware::from_fn_with_state(
        allowed_hosts,
        host_validation_guard,
    ))
}

/// Binds `config.http_bind` and serves Streamable HTTP MCP (with optional `/settings` and `/oauth` routers).
pub async fn serve_http<B: TelegramBackend + 'static>(
    policy: Arc<PolicyEngine<B>>,
    settings_router: Option<Router>,
    oauth_router: Option<Router>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_http_multi(
        Arc::new(AccountRegistry::single(policy)),
        settings_router,
        oauth_router,
    )
    .await
}

/// Binds `root_config().http_bind` and serves multi-account Streamable HTTP MCP (`/mcp` and `/mcp/{alias}`).
pub async fn serve_http_multi<B: TelegramBackend + 'static>(
    registry: Arc<AccountRegistry<B>>,
    settings_router: Option<Router>,
    oauth_router: Option<Router>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    serve_http_multi_with_shutdown(registry, settings_router, oauth_router, shutdown_signal()).await
}

/// Binds `root_config().http_bind` and serves multi-account Streamable HTTP MCP until `shutdown` resolves.
pub async fn serve_http_multi_with_shutdown<B, F>(
    registry: Arc<AccountRegistry<B>>,
    settings_router: Option<Router>,
    oauth_router: Option<Router>,
    shutdown: F,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    B: TelegramBackend + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    registry.root_config().validate()?;
    let bind_addr = registry.root_config().http_bind.clone();
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(
        bind = %bind_addr,
        accounts = registry.len(),
        "serving gramcp over Streamable HTTP"
    );
    let sweeper = tokio::spawn(upload::sweep_forever(Arc::clone(&registry)));
    let router = build_router_multi(registry, settings_router, oauth_router);
    let served = serve_listener_with_limits(
        listener,
        router,
        MAX_CONCURRENT_HTTP_CONNECTIONS,
        GRACEFUL_SHUTDOWN_DRAIN_TIMEOUT,
        shutdown,
    )
    .await;
    sweeper.abort();
    served
}

async fn concurrency_limit_guard(
    State(semaphore): State<Arc<Semaphore>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Ok(_permit) = semaphore.acquire_owned().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({
                "error": "server_shutting_down",
                "message": "server is no longer accepting requests",
            })),
        )
            .into_response();
    };
    next.run(request).await
}

async fn serve_listener_with_limits<F>(
    listener: tokio::net::TcpListener,
    router: Router,
    max_concurrent_requests: usize,
    drain_timeout: Duration,
    shutdown: F,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(max_concurrent_requests.max(1)));
    let bounded_router = router.layer(middleware::from_fn_with_state(
        semaphore,
        concurrency_limit_guard,
    ));
    let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(
        listener,
        bounded_router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = signal_rx.await;
    });

    let mut server_fut = std::pin::pin!(server.into_future());
    tokio::select! {
        res = &mut server_fut => {
            res?;
        }
        _ = shutdown => {
            let _ = signal_tx.send(());
            match tokio::time::timeout(drain_timeout, &mut server_fut).await {
                Ok(res) => res?,
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = drain_timeout.as_secs(),
                        "HTTP graceful shutdown drain timed out; closing remaining connections"
                    );
                }
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install Ctrl+C shutdown handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM shutdown handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    tracing::info!("shutdown signal received; stopping HTTP server gracefully");
}

async fn healthz_handler<B: TelegramBackend>(State(state): State<McpHttpState<B>>) -> Response {
    let now_sec = jiff::Timestamp::now().as_second();
    let prev_sec = state.healthz_sec.load(Ordering::Acquire);
    if prev_sec != now_sec
        && state
            .healthz_sec
            .compare_exchange(prev_sec, now_sec, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        state.healthz_count.store(0, Ordering::Release);
    }
    if state.healthz_count.fetch_add(1, Ordering::AcqRel) >= HEALTHZ_MAX_PER_SEC {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            axum::Json(json!({ "status": "rate_limited" })),
        )
            .into_response();
    }

    let storage = Arc::clone(state.registry.root_storage());
    let storage_ok = tokio::task::spawn_blocking(move || storage.get_session_epoch().is_ok())
        .await
        .unwrap_or(false);
    let backends_ok = state
        .registry
        .entries()
        .into_iter()
        .all(|entry| entry.policy.backend().is_healthy());
    if storage_ok && backends_ok {
        (StatusCode::OK, axum::Json(json!({ "status": "ok" }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({
                "status": "unhealthy",
                "storage_ok": storage_ok,
                "backends_healthy": backends_ok,
            })),
        )
            .into_response()
    }
}

async fn unknown_account_mcp_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({ "error": "unknown_account" })),
    )
}

async fn pinned_mcp_handler<B: TelegramBackend + 'static>(
    State(state): State<McpHttpState<B>>,
    Path(alias): Path<String>,
    request: Request<Body>,
) -> Response {
    let Ok(account_id) = AccountId::parse(&alias) else {
        return unknown_account_mcp_handler().await.into_response();
    };
    if state.registry.get(&account_id).is_none() {
        if let Ok(mut guard) = state.pinned_services.write() {
            guard.remove(&account_id);
        }
        return unknown_account_mcp_handler().await.into_response();
    }

    let service = {
        let existing = state
            .pinned_services
            .read()
            .ok()
            .and_then(|guard| guard.get(&account_id).cloned());
        if let Some(svc) = existing {
            svc
        } else {
            let pinned_registry = Arc::clone(&state.registry);
            let pinned_alias = account_id.clone();
            let session_manager = Arc::clone(&state.session_manager);
            let http_cfg = state.http_cfg.clone();
            let Ok(mut guard) = state.pinned_services.write() else {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(json!({ "error": "internal_server_error" })),
                )
                    .into_response();
            };
            guard
                .entry(account_id)
                .or_insert_with(|| {
                    StreamableHttpService::new(
                        move || {
                            Ok(GramcpServer::pinned(
                                Arc::clone(&pinned_registry),
                                pinned_alias.clone(),
                            ))
                        },
                        session_manager,
                        http_cfg,
                    )
                })
                .clone()
        }
    };

    service.handle(request).await.into_response()
}

fn push_unique_host(hosts: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && !hosts.iter().any(|h| h.eq_ignore_ascii_case(&candidate)) {
        hosts.push(candidate);
    }
}

fn normalize_configured_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://")
        && let Ok(uri) = trimmed.parse::<Uri>()
        && let Some(auth) = uri.authority()
    {
        return Some(auth.as_str().to_ascii_lowercase());
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next()?.trim();
    (!authority.is_empty()).then(|| authority.to_ascii_lowercase())
}

#[derive(Debug, Clone)]
struct AllowedHostEntry {
    raw: String,
    host: String,
    port: Option<u16>,
}

fn parse_host_entry(raw: &str) -> Option<AllowedHostEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return None;
    }
    if let Ok(authority) = Authority::try_from(trimmed) {
        return Some(AllowedHostEntry {
            raw: trimmed.to_string(),
            host: normalize_host_label(authority.host()),
            port: authority.port_u16(),
        });
    }
    Some(AllowedHostEntry {
        raw: trimmed.to_string(),
        host: normalize_host_label(trimmed),
        port: None,
    })
}

fn normalize_host_label(host: &str) -> String {
    host.trim_matches('[')
        .trim_matches(']')
        .to_ascii_lowercase()
}

/// Returns true when the router-wide `Host` allowlist resolves to "disabled" for this config.
///
/// This is the single source of truth shared with `Config::validate`, so config validation
/// and the runtime guard cannot disagree about when DNS-rebinding protection is off.
pub(crate) fn host_allowlist_disabled(config: &Config) -> bool {
    resolve_allowed_hosts(config).is_none()
}

fn resolve_allowed_hosts(config: &Config) -> Option<Vec<AllowedHostEntry>> {
    let mut extra_hosts = Vec::new();
    for entry in &config.allowed_hosts {
        if let Some(normalized) = normalize_configured_host(entry) {
            push_unique_host(&mut extra_hosts, normalized);
        }
    }

    if config.oauth.enabled
        && let Some(issuer_auth) = config.oauth.issuer_authority()
    {
        let default_port = config.oauth.issuer.as_deref().and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.starts_with("https://") {
                Some(443)
            } else if trimmed.starts_with("http://") {
                Some(80)
            } else {
                None
            }
        });
        if let Ok(auth) = Authority::try_from(issuer_auth.as_str()) {
            push_unique_host(&mut extra_hosts, auth.host().to_ascii_lowercase());
            if let Some(port) = auth.port_u16()
                && Some(port) != default_port
            {
                push_unique_host(&mut extra_hosts, auth.as_str().to_ascii_lowercase());
            }
        } else {
            push_unique_host(&mut extra_hosts, issuer_auth);
        }
    }

    let trimmed = config.http_bind.trim();
    let is_wildcard = trimmed.starts_with("0.0.0.0:")
        || trimmed.starts_with("[::]:")
        || trimmed
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_unspecified());

    if is_wildcard && extra_hosts.is_empty() {
        // Wildcard container binds often sit behind reverse proxies with custom Host headers,
        // so Host validation is skipped for the whole router. `/mcp` stays gated by Bearer or
        // OAuth 2.1 tokens, but `/settings*` and `/oauth*` do not rely on those, which is why
        // `Config::validate` refuses this state when the trusted proxy header adapter is set.
        return None;
    }

    let mut allowed = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];

    if let Ok(addr) = trimmed.parse::<SocketAddr>()
        && !addr.ip().is_loopback()
        && !addr.ip().is_unspecified()
    {
        push_unique_host(&mut allowed, addr.ip().to_string());
        push_unique_host(&mut allowed, addr.to_string());
    }

    for host in extra_hosts {
        push_unique_host(&mut allowed, host);
    }

    Some(
        allowed
            .into_iter()
            .filter_map(|raw| parse_host_entry(&raw))
            .collect(),
    )
}

async fn host_validation_guard(
    State(allowed_hosts): State<Option<Arc<Vec<AllowedHostEntry>>>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if request.uri().path() == "/healthz" && matches!(*request.method(), Method::GET | Method::HEAD)
    {
        return next.run(request).await;
    }

    let Some(allowed) = allowed_hosts.as_ref() else {
        return next.run(request).await;
    };

    let (req_host, req_port) = match extract_request_host(request.uri(), request.headers()) {
        Ok(parsed) => parsed,
        Err(resp) => return *resp,
    };

    let is_allowed = allowed.iter().any(|entry| {
        entry.host == req_host && entry.port.is_none_or(|port| req_port == Some(port))
    });
    if !is_allowed {
        tracing::warn!(host = %req_host, port = ?req_port, path = %upload::loggable_path(request.uri().path()), "rejected request with disallowed Host header");
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Host header is not allowed",
        )
            .into_response();
    }

    next.run(request).await
}

fn extract_request_host(
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(String, Option<u16>), Box<Response>> {
    let uri_authority = match uri.authority() {
        Some(auth) => {
            if auth.as_str().contains('@') {
                return Err(Box::new(
                    (
                        StatusCode::BAD_REQUEST,
                        "Bad Request: invalid request target authority",
                    )
                        .into_response(),
                ));
            }
            Some((normalize_host_label(auth.host()), auth.port_u16()))
        }
        None => None,
    };

    let mut values = headers.get_all(header::HOST).iter();
    if let Some(first) = values.next() {
        if values.next().is_some() {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    "Bad Request: multiple Host headers",
                )
                    .into_response(),
            ));
        }
        let host_str = first.to_str().map_err(|_| {
            Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    "Bad Request: invalid Host header encoding",
                )
                    .into_response(),
            )
        })?;
        if host_str.contains('@') {
            return Err(Box::new(
                (StatusCode::BAD_REQUEST, "Bad Request: invalid Host header").into_response(),
            ));
        }
        let authority = Authority::try_from(host_str).map_err(|_| {
            Box::new((StatusCode::BAD_REQUEST, "Bad Request: invalid Host header").into_response())
        })?;
        let parsed = (normalize_host_label(authority.host()), authority.port_u16());
        if let Some(ref uri_host) = uri_authority
            && (uri_host.0 != parsed.0 || uri_host.1 != parsed.1)
        {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    "Bad Request: Host header conflicts with request target authority",
                )
                    .into_response(),
            ));
        }
        return Ok(parsed);
    }

    uri_authority.ok_or_else(|| {
        Box::new((StatusCode::BAD_REQUEST, "Bad Request: missing Host header").into_response())
    })
}

fn extract_mcp_target_alias(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/mcp/")?;
    (!rest.is_empty()).then_some(rest)
}

async fn mcp_security_guard<B: TelegramBackend>(
    State(state): State<McpHttpState<B>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(resp) = validate_mcp_origin(
        request.headers(),
        request.uri(),
        state.allowed_hosts.as_deref().map(Vec::as_slice),
    ) {
        return *resp;
    }

    let config = state.registry.root_config();
    let storage = state.registry.root_storage();
    let target_alias = extract_mcp_target_alias(request.uri().path()).map(str::to_string);
    let Some(token) = extract_bearer_token(request.headers()) else {
        return unauthorized_response(config, target_alias.as_deref());
    };

    if config.verify_bearer_token(token) {
        // Root bearer token permits /mcp and /mcp/{alias}.
    } else if let Some(ref alias) = target_alias
        && (config.verify_account_bearer_token(alias, token)
            || AccountId::parse(alias).ok().is_some_and(|id| {
                state
                    .registry
                    .get(&id)
                    .is_some_and(|entry| entry.policy.config().verify_bearer_token(token))
            }))
    {
        // Per-account bearer token permits only its own /mcp/{alias}.
    } else if config.oauth.enabled {
        let token_hash = sha256_hex(token);
        let now_ms = jiff::Timestamp::now().as_millisecond();
        let storage_for_verify = Arc::clone(storage);
        let verify_res = tokio::task::spawn_blocking(move || {
            storage_for_verify.verify_oauth_access_token(&token_hash, now_ms)
        })
        .await;
        let Ok(Ok(Some(token_rec))) = verify_res else {
            return unauthorized_response(config, target_alias.as_deref());
        };
        let tokens: Vec<&str> = token_rec.scope.split_whitespace().collect();
        if !tokens.contains(&"mcp:tools") {
            return insufficient_scope_response(config, target_alias.as_deref());
        }
        let scoped_aliases: Vec<&str> = tokens
            .iter()
            .filter_map(|tok| tok.strip_prefix("account:"))
            .collect();
        match scoped_aliases.as_slice() {
            [] => {}
            [allowed_alias]
                if target_alias.as_deref() == Some(*allowed_alias)
                    && AccountId::parse(allowed_alias)
                        .ok()
                        .is_some_and(|id| state.registry.get(&id).is_some()) => {}
            _ => {
                return insufficient_scope_response(config, target_alias.as_deref());
            }
        }
    } else {
        return unauthorized_response(config, target_alias.as_deref());
    }

    if let Some(content_len) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && content_len > MAX_MCP_BODY_BYTES
    {
        return payload_too_large_response();
    }

    if request.method() != Method::POST {
        return next.run(request).await;
    }

    let (parts, body) = request.into_parts();
    let bytes =
        match read_mcp_body_with_timeout(body, MAX_MCP_BODY_BYTES, MCP_BODY_READ_TIMEOUT).await {
            Ok(bytes) => bytes,
            Err(resp) => return *resp,
        };

    if let Err(err) = validate_jsonrpc_envelope(&bytes) {
        let (id, code, message) = *err;
        return jsonrpc_error_response(id, code, &message);
    }

    let rebuilt = Request::from_parts(parts, Body::from(bytes));
    next.run(rebuilt).await
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() { None } else { Some(token) }
}

fn normalize_origin_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    match (scheme, port) {
        (s, Some(443)) if s.eq_ignore_ascii_case("https") => None,
        (s, Some(80)) if s.eq_ignore_ascii_case("http") => None,
        (_, p) => p,
    }
}

fn forbidden_origin_response(message: &'static str) -> Box<Response> {
    Box::new(
        (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": "forbidden_origin",
                "message": message,
            })),
        )
            .into_response(),
    )
}

fn validate_mcp_origin(
    headers: &HeaderMap,
    uri: &Uri,
    allowed_hosts: Option<&[AllowedHostEntry]>,
) -> Result<(), Box<Response>> {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(forbidden_origin_response("multiple Origin headers"));
    }
    let raw_origin = first
        .to_str()
        .map_err(|_| forbidden_origin_response("invalid Origin header encoding"))?
        .trim();
    let parsed = reqwest::Url::parse(raw_origin)
        .map_err(|_| forbidden_origin_response("invalid Origin header"))?;
    let raw_after_scheme = raw_origin
        .split_once("://")
        .map(|(_, rest)| rest.trim_end_matches('/'))
        .unwrap_or("");
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/"
        || raw_after_scheme.is_empty()
        || raw_after_scheme.contains(['/', '@', '#', '?'])
    {
        return Err(forbidden_origin_response("Origin header is not allowed"));
    }

    let origin_host = parsed
        .host_str()
        .map(normalize_host_label)
        .ok_or_else(|| forbidden_origin_response("Origin header missing host"))?;
    let origin_port = normalize_origin_port(parsed.scheme(), parsed.port());

    if let Some(allowed) = allowed_hosts {
        let host_allowed = allowed.iter().any(|entry| {
            entry.host == origin_host
                && entry.port.is_none_or(|port| {
                    origin_port == normalize_origin_port(parsed.scheme(), Some(port))
                })
        });
        if !host_allowed {
            tracing::warn!(origin = %raw_origin, path = %uri.path(), "rejected /mcp request with disallowed Origin header");
            return Err(forbidden_origin_response("Origin header is not allowed"));
        }
    }

    match extract_request_host(uri, headers) {
        Ok((req_host, req_port)) => {
            let norm_req_port = normalize_origin_port(parsed.scheme(), req_port);
            if origin_host != req_host || origin_port != norm_req_port {
                tracing::warn!(origin = %raw_origin, host = %req_host, path = %uri.path(), "rejected /mcp request with Origin/Host mismatch");
                return Err(forbidden_origin_response(
                    "Origin header does not match Host",
                ));
            }
        }
        Err(_) if allowed_hosts.is_none() => {
            return Err(forbidden_origin_response(
                "missing Host header for Origin validation",
            ));
        }
        Err(_) => {}
    }

    Ok(())
}

async fn read_mcp_body_with_timeout(
    body: Body,
    max_bytes: usize,
    timeout: Duration,
) -> Result<axum::body::Bytes, Box<Response>> {
    match tokio::time::timeout(timeout, axum::body::to_bytes(body, max_bytes)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(err)) => {
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("length limit")
            {
                Err(Box::new(payload_too_large_response()))
            } else {
                Err(Box::new(jsonrpc_error_response(
                    Value::Null,
                    -32600,
                    "malformed or truncated HTTP body",
                )))
            }
        }
        Err(_) => Err(Box::new(
            (
                StatusCode::REQUEST_TIMEOUT,
                axum::Json(json!({
                    "error": "request_timeout",
                    "message": "request body read timed out",
                })),
            )
                .into_response(),
        )),
    }
}

fn validate_jsonrpc_envelope(bytes: &[u8]) -> Result<(), Box<(Value, i64, String)>> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|err| Box::new((Value::Null, -32700, format!("parse error: {err}"))))?;

    if value.is_array() {
        return Err(Box::new((
            Value::Null,
            -32600,
            "JSON-RPC batch arrays are rejected".to_string(),
        )));
    }

    let Some(obj) = value.as_object() else {
        return Err(Box::new((
            Value::Null,
            -32600,
            "JSON-RPC payload must be a JSON object".to_string(),
        )));
    };

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Err(Box::new((
            id,
            -32600,
            "missing or invalid JSON-RPC method".to_string(),
        )));
    };

    if let Some(id) = obj.get("id") {
        if !ALLOWED_RPC_METHODS.contains(&method) {
            return Err(Box::new((
                id.clone(),
                -32601,
                format!("method not allowed: {method}"),
            )));
        }
    } else if !ALLOWED_RPC_NOTIFICATIONS.contains(&method) {
        return Err(Box::new((
            Value::Null,
            -32601,
            format!("notification not allowed: {method}"),
        )));
    }

    Ok(())
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn protected_resource_metadata_url(config: &Config, target_alias: Option<&str>) -> Option<String> {
    if !config.oauth.enabled {
        return None;
    }
    let issuer = config.oauth.issuer.as_deref()?.trim().trim_end_matches('/');
    if issuer.is_empty() {
        return None;
    }
    if let Some(alias) = target_alias
        && AccountId::parse(alias).is_ok()
    {
        Some(format!(
            "{issuer}/.well-known/oauth-protected-resource/mcp/{alias}"
        ))
    } else {
        Some(format!("{issuer}/.well-known/oauth-protected-resource"))
    }
}

fn unauthorized_response(config: &Config, target_alias: Option<&str>) -> Response {
    let www_auth = match protected_resource_metadata_url(config, target_alias) {
        Some(prm_url) => format!("Bearer resource_metadata=\"{prm_url}\""),
        None => "Bearer".to_string(),
    };
    let header_value =
        HeaderValue::from_str(&www_auth).unwrap_or_else(|_| HeaderValue::from_static("Bearer"));
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, header_value)],
        axum::Json(json!({
            "error": "unauthorized",
            "message": "missing or invalid bearer token",
        })),
    )
        .into_response()
}

fn insufficient_scope_response(config: &Config, target_alias: Option<&str>) -> Response {
    let www_auth = match protected_resource_metadata_url(config, target_alias) {
        Some(prm_url) => {
            format!("Bearer error=\"insufficient_scope\", resource_metadata=\"{prm_url}\"")
        }
        None => "Bearer error=\"insufficient_scope\"".to_string(),
    };
    let header_value = HeaderValue::from_str(&www_auth)
        .unwrap_or_else(|_| HeaderValue::from_static("Bearer error=\"insufficient_scope\""));
    (
        StatusCode::FORBIDDEN,
        [(header::WWW_AUTHENTICATE, header_value)],
        axum::Json(json!({
            "error": "insufficient_scope",
            "message": "token scope does not permit access to this MCP endpoint",
        })),
    )
        .into_response()
}

fn payload_too_large_response() -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        axum::Json(json!({
            "error": "payload_too_large",
            "message": format!("request body exceeds {} byte limit", MAX_MCP_BODY_BYTES),
        })),
    )
        .into_response()
}

fn jsonrpc_error_response(id: Value, code: i64, message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            }
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::storage::Storage;
    use crate::types::{AccountId, BackendStatus, CanonicalChatId};
    use tower::ServiceExt;

    const TEST_TOKEN: &str = "test-multi-account-bearer-token-0123456789";

    fn multi_registry() -> Arc<AccountRegistry<MockBackend>> {
        let cfg = Config::from_toml_str(&format!(
            r#"
            bearer_token = "{TEST_TOKEN}"
            default_account = "work"

            [accounts.work]
            label = "Work"
            hard_ceiling = ["read"]
            whitelist_mode = "strict"

            [accounts.personal]
            label = "Personal"
            hard_ceiling = ["read", "send"]
            whitelist_mode = "off"
            "#,
        ))
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry = AccountRegistry::from_config_with_factory(cfg, storage, |id, _| {
            let backend = MockBackend::new();
            let raw_id = if id.as_str() == "work" { "101" } else { "202" };
            backend.set_status(BackendStatus {
                connected: true,
                user_id: Some(CanonicalChatId::parse(raw_id).unwrap()),
                username: Some(format!("{}_user", id.as_str())),
                phone_masked: None,
                dc_id: Some(2),
            });
            Ok(Arc::new(backend))
        })
        .unwrap();
        registry
            .get(&AccountId::parse("personal").unwrap())
            .unwrap()
            .policy
            .storage()
            .set_sending_paused(true)
            .unwrap();
        Arc::new(registry)
    }

    async fn post_mcp(
        app: &Router,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::HOST, "127.0.0.1:8020")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(tok) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn multi_account_http_routes_mcp_pinned_aliases_and_protects_unknown_paths() {
        let app = build_router_multi(multi_registry(), None, None);

        // Unauthenticated requests to any /mcp* path must return 401 without revealing valid aliases.
        for path in ["/mcp", "/mcp/work", "/mcp/personal", "/mcp/nonexistent"] {
            let (status, _) = post_mcp(
                &app,
                path,
                None,
                json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "path={path}");

            let get_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .header(header::HOST, "127.0.0.1:8020")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(get_resp.status(), StatusCode::UNAUTHORIZED, "GET {path}");
        }

        // Authenticated requests to an unknown account alias return 404 JSON error.
        let (unknown_status, unknown_body) = post_mcp(
            &app,
            "/mcp/nonexistent",
            Some(TEST_TOKEN),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        )
        .await;
        assert_eq!(unknown_status, StatusCode::NOT_FOUND);
        assert_eq!(unknown_body["error"], "unknown_account");

        let unknown_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/mcp/nonexistent")
                    .header(header::HOST, "127.0.0.1:8020")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_get.status(), StatusCode::NOT_FOUND);

        // Unpinned /mcp tools/list exposes union + account parameter on non-list_accounts tools.
        let (status, list_resp) = post_mcp(
            &app,
            "/mcp",
            Some(TEST_TOKEN),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        let send_tool = tools.iter().find(|t| t["name"] == "send_message").unwrap();
        assert!(send_tool["inputSchema"]["properties"]["account"].is_object());
        let list_acc_tool = tools.iter().find(|t| t["name"] == "list_accounts").unwrap();
        assert!(list_acc_tool["inputSchema"]["properties"]["account"].is_null());

        // Unpinned /mcp list_accounts returns both accounts.
        let (status, la_resp) = post_mcp(
            &app,
            "/mcp",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_accounts", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let la_sc = &la_resp["result"]["structuredContent"];
        assert_eq!(la_sc["default_account"], "work");
        assert!(la_sc["pinned_account"].is_null());
        assert_eq!(la_sc["accounts"].as_array().unwrap().len(), 2);

        // Unpinned /mcp routes status with account="personal" to personal backend & storage.
        let (status, personal_status_resp) = post_mcp(
            &app,
            "/mcp",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "status", "arguments": { "account": "personal" } }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !personal_status_resp["result"]["isError"]
                .as_bool()
                .unwrap_or(false)
        );
        let p_sc = &personal_status_resp["result"]["structuredContent"];
        assert_eq!(p_sc["sending_paused"], true);
        assert_eq!(p_sc["telegram"]["username"], "personal_user");

        // Unpinned /mcp fails closed on unknown account alias.
        let (status, ghost_call) = post_mcp(
            &app,
            "/mcp",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "status", "arguments": { "account": "ghost" } }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ghost_call["result"]["isError"], true);

        // Pinned /mcp/personal omits account selector from schemas.
        let (status, pinned_list) = post_mcp(
            &app,
            "/mcp/personal",
            Some(TEST_TOKEN),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let pinned_tools = pinned_list["result"]["tools"].as_array().unwrap();
        let pinned_status_tool = pinned_tools.iter().find(|t| t["name"] == "status").unwrap();
        assert!(pinned_status_tool["inputSchema"]["properties"]["account"].is_null());

        // Pinned /mcp/personal list_accounts only exposes personal.
        let (status, pinned_la) = post_mcp(
            &app,
            "/mcp/personal",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "list_accounts", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let pla_sc = &pinned_la["result"]["structuredContent"];
        assert_eq!(pla_sc["pinned_account"], "personal");
        assert_eq!(pla_sc["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(pla_sc["accounts"][0]["alias"], "personal");

        // Pinned /mcp/personal rejects cross-account access to work.
        let (status, cross_resp) = post_mcp(
            &app,
            "/mcp/personal",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "status", "arguments": { "account": "work" } }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cross_resp["result"]["isError"], true);

        // Pinned /mcp/personal accepts matching account or omitted account.
        let (status, same_resp) = post_mcp(
            &app,
            "/mcp/personal",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "status", "arguments": { "account": "personal" } }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!same_resp["result"]["isError"].as_bool().unwrap_or(false));
        assert_eq!(
            same_resp["result"]["structuredContent"]["telegram"]["username"],
            "personal_user"
        );

        let (status, omitted_resp) = post_mcp(
            &app,
            "/mcp/personal",
            Some(TEST_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "status", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!omitted_resp["result"]["isError"].as_bool().unwrap_or(false));
        assert_eq!(
            omitted_resp["result"]["structuredContent"]["telegram"]["username"],
            "personal_user"
        );
    }

    #[tokio::test]
    async fn wildcard_bind_with_oauth_issuer_activates_host_validation_guard() {
        let mut cfg = Config {
            http_bind: "0.0.0.0:8020".to_string(),
            allowed_hosts: Vec::new(),
            ..Config::default()
        };
        cfg.oauth.enabled = true;
        cfg.oauth.issuer = Some("https://mcp.example.com".to_string());
        cfg.settings_auth.admin_password = Some("owner-secret".to_string());

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );
        let app = build_router_multi(registry, None, None);

        let evil_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "evil.attacker.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .unwrap();
        let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        let allowed_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "mcp.example.com")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .unwrap();
        let allowed_resp = app.clone().oneshot(allowed_req).await.unwrap();
        assert_eq!(allowed_resp.status(), StatusCode::UNAUTHORIZED);

        let health_req = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header(header::HOST, "172.17.0.5:8020")
            .body(Body::empty())
            .unwrap();
        let health_resp = app.oneshot(health_req).await.unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_returns_503_unhealthy_when_storage_fails() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let cfg = Config {
            state_db_path: db_path.clone(),
            bearer_token: Some(TEST_TOKEN.to_string()),
            ..Config::default()
        };

        let storage = Arc::new(Storage::open(&db_path).unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );
        let app = build_router_multi(registry, None, None);

        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (account_id, key, value, updated_at_ms)
             VALUES ('__global__', 'settings_session_epoch', 'not-a-u64', 0)",
            [],
        )
        .unwrap();
        drop(conn);

        let bad_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(bad_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "unhealthy");
    }

    #[tokio::test]
    async fn per_account_bearer_token_and_oauth_scope_isolate_mcp_endpoints() {
        let root_tok = "r".repeat(32);
        let work_tok = "w".repeat(32);
        let personal_tok = "p".repeat(32);
        let cfg = Config::from_toml_str(&format!(
            r#"
            transport = "http"
            bearer_token = "{root_tok}"
            default_account = "work"

            [settings_auth]
            admin_password = "owner-secret"

            [oauth]
            enabled = true
            issuer = "https://mcp.example.com"

            [accounts.work]
            label = "Work"
            bearer_token = "{work_tok}"
            hard_ceiling = ["read"]

            [accounts.personal]
            label = "Personal"
            bearer_token = "{personal_tok}"
            hard_ceiling = ["read"]
            "#,
        ))
        .unwrap();

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let now_ms = jiff::Timestamp::now().as_millisecond();
        storage
            .create_oauth_client(
                "client-1",
                Some("Test"),
                &["https://claude.ai/api/mcp/auth_callback".to_string()],
                now_ms,
            )
            .unwrap();
        let work_oauth_tok = "gramcp_at_work_scoped_token_0123456789";
        storage
            .store_oauth_token_pair(&crate::storage::OAuthTokenPair {
                access_hash: sha256_hex(work_oauth_tok),
                refresh_hash: sha256_hex("gramcp_rt_work_scoped_0123456789"),
                family_id: "fam-work".to_string(),
                client_id: "client-1".to_string(),
                subject: "admin".to_string(),
                scope: "mcp:tools account:work".to_string(),
                access_expires_at_ms: now_ms + 600_000,
                refresh_expires_at_ms: now_ms + 86_400_000,
                created_at_ms: now_ms,
            })
            .unwrap();

        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );
        let app = build_router_multi(registry, None, None);

        // Unauthenticated WWW-Authenticate is path-aware.
        let unauth_root = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_root.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_root.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\""
        );

        let unauth_work = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp/work")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_work.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_work.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp/work\""
        );

        let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
        // Root bearer token works on /mcp, /mcp/work, and /mcp/personal.
        for path in ["/mcp", "/mcp/work", "/mcp/personal"] {
            let (st, _) = post_mcp(&app, path, Some(&root_tok), ping.clone()).await;
            assert_eq!(st, StatusCode::OK, "root token should work on {path}");
        }

        // Per-account bearer token works ONLY on its own /mcp/{alias} and returns 401 elsewhere.
        let (st, _) = post_mcp(&app, "/mcp/work", Some(&work_tok), ping.clone()).await;
        assert_eq!(st, StatusCode::OK);
        for forbidden_path in ["/mcp", "/mcp/personal", "/mcp/nonexistent"] {
            let (st, _) = post_mcp(&app, forbidden_path, Some(&work_tok), ping.clone()).await;
            assert_eq!(
                st,
                StatusCode::UNAUTHORIZED,
                "work token must fail 401 on {forbidden_path}"
            );
        }

        // OAuth token scoped to account:work works on /mcp/work and returns 403 insufficient_scope on /mcp and /mcp/personal.
        let (st, _) = post_mcp(&app, "/mcp/work", Some(work_oauth_tok), ping.clone()).await;
        assert_eq!(st, StatusCode::OK);

        for (bad_path, expected_prm) in [
            (
                "/mcp",
                "https://mcp.example.com/.well-known/oauth-protected-resource",
            ),
            (
                "/mcp/personal",
                "https://mcp.example.com/.well-known/oauth-protected-resource/mcp/personal",
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(bad_path)
                        .header(header::HOST, "mcp.example.com")
                        .header(header::AUTHORIZATION, format!("Bearer {work_oauth_tok}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "application/json, text/event-stream")
                        .body(Body::from(ping.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                resp.headers().get(header::WWW_AUTHENTICATE).unwrap(),
                &format!(
                    "Bearer error=\"insufficient_scope\", resource_metadata=\"{expected_prm}\""
                )
            );
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let err_json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(err_json["error"], "insufficient_scope");
        }
    }

    #[tokio::test]
    async fn healthz_returns_503_unhealthy_when_any_backend_is_unhealthy() {
        let registry = multi_registry();
        let personal_backend = Arc::clone(
            registry
                .get(&AccountId::parse("personal").unwrap())
                .unwrap()
                .policy
                .backend(),
        );
        let app = build_router_multi(registry, None, None);

        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        personal_backend.set_healthy(false);
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(bad_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_text = String::from_utf8_lossy(&bytes);
        assert!(!body_text.contains("personal"));
        assert!(!body_text.contains("work"));
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "unhealthy");
        assert_eq!(body["storage_ok"], true);
        assert_eq!(body["backends_healthy"], false);

        personal_backend.set_healthy(true);
        let recovered_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(recovered_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn serve_http_multi_with_shutdown_stops_cleanly_on_signal() {
        let cfg = Config {
            transport: crate::config::TransportMode::Http,
            http_bind: "127.0.0.1:0".to_string(),
            bearer_token: Some(TEST_TOKEN.to_string()),
            ..Config::default()
        };
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve_http_multi_with_shutdown(registry, None, None, async move {
                let _ = rx.await;
            })
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let _ = tx.send(());
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("HTTP server should stop within timeout after shutdown signal")
            .expect("server task should not panic");
        assert!(res.is_ok(), "server exited with error: {res:?}");
    }

    #[tokio::test]
    async fn mcp_validates_origin_header_when_present_and_allows_omitted_origin() {
        let app = build_router_multi(multi_registry(), None, None);
        let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string();

        // Non-browser client omitting Origin succeeds.
        let (st, _) = post_mcp(
            &app,
            "/mcp",
            Some(TEST_TOKEN),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Matching Origin succeeds.
        let matching = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8020")
                    .header(header::ORIGIN, "http://127.0.0.1:8020")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(ping.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(matching.status(), StatusCode::OK);

        // Mismatched Origin (different domain, wrong port, or Host mismatch) is rejected with 403.
        for bad_origin in [
            "https://evil.attacker.example",
            "http://127.0.0.1:9999",
            "http://localhost:8020",
        ] {
            for path in ["/mcp", "/mcp/work"] {
                let resp = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(path)
                            .header(header::HOST, "127.0.0.1:8020")
                            .header(header::ORIGIN, bad_origin)
                            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::ACCEPT, "application/json, text/event-stream")
                            .body(Body::from(ping.clone()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::FORBIDDEN,
                    "origin={bad_origin} path={path}"
                );
            }
        }

        let dup_origin = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8020")
                    .header(header::ORIGIN, "http://127.0.0.1:8020")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(ping))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_origin.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn read_mcp_body_with_timeout_rejects_stalled_body_with_408() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let test_router = Router::new().route(
            "/stalled",
            axum::routing::post(|req: Request<Body>| async move {
                match read_mcp_body_with_timeout(
                    req.into_body(),
                    MAX_MCP_BODY_BYTES,
                    Duration::from_millis(50),
                )
                .await
                {
                    Ok(_) => StatusCode::OK.into_response(),
                    Err(resp) => *resp,
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve_listener_with_limits(
                listener,
                test_router,
                4,
                Duration::from_millis(100),
                async move {
                    let _ = rx.await;
                },
            )
            .await
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"POST /stalled HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\npart",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("stalled body should return 408 promptly")
            .unwrap();
        let resp_text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp_text.starts_with("HTTP/1.1 408 Request Timeout"),
            "{resp_text}"
        );

        let _ = tx.send(());
        let _ = server.await;
    }

    #[tokio::test]
    async fn serve_listener_with_limits_bounds_concurrency_and_shutdown_drain() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::Notify;

        let gate = Arc::new(Notify::new());
        let entered = Arc::new(AtomicU32::new(0));
        let gate_clone = Arc::clone(&gate);
        let entered_clone = Arc::clone(&entered);

        let app = Router::new()
            .route(
                "/hold",
                get(
                    move |axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<
                        SocketAddr,
                    >| {
                        let gate = Arc::clone(&gate_clone);
                        let entered = Arc::clone(&entered_clone);
                        async move {
                            assert!(addr.ip().is_loopback());
                            entered.fetch_add(1, Ordering::SeqCst);
                            gate.notified().await;
                            "ok"
                        }
                    },
                ),
            )
            .route("/fast", get(|| async { "fast" }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            serve_listener_with_limits(listener, app, 2, Duration::from_millis(120), async move {
                let _ = rx.await;
            })
            .await
        });

        // Hold 2 concurrent /hold requests inside the semaphore.
        let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while entered.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both held requests should enter handler");

        // A 3rd request must wait behind the 2-permit semaphore limit.
        let mut s3 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s3.write_all(b"GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let blocked = tokio::time::timeout(Duration::from_millis(80), s3.read(&mut buf)).await;
        assert!(
            blocked.is_err(),
            "3rd request must wait behind the 2-request semaphore limit"
        );

        // Release held requests; s3 now completes /fast.
        gate.notify_waiters();
        let n = tokio::time::timeout(Duration::from_secs(2), s3.read(&mut buf))
            .await
            .expect("3rd request should proceed after permit release")
            .unwrap();
        let resp_head = String::from_utf8_lossy(&buf[..n]);
        assert!(resp_head.starts_with("HTTP/1.1 200 OK"), "{resp_head}");

        // Hold an idle keep-alive connection open and trigger shutdown; bounded drain exits cleanly.
        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        idle.write_all(b"GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let _ = idle.read(&mut buf).await.unwrap();

        let _ = tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("shutdown drain timeout must prevent indefinite hang")
            .expect("server task must not panic");
        assert!(res.is_ok(), "server exited with error: {res:?}");
    }
}
