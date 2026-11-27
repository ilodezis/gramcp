use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, OriginalUri, Path, Query, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::Config;
use crate::oauth::crypto::{
    escape_html, generate_random_token, is_valid_pkce_s256_challenge, percent_encode,
    pkce_s256_verify, sha256_hex, sign_consent_csrf, validate_dcr_redirect_uri,
    validate_safe_next_redirect, verify_consent_csrf,
};
use crate::settings::auth::SettingsAuth;
use crate::storage::{
    AuthCodeConsumeOutcome, OAuthAuthCodeRecord, OAuthTokenPair, RefreshOutcome, Storage,
};
use crate::types::{AccountId, AuditEvent, SecurityError, SecurityReason};

const AUTH_CODE_TTL_MS: i64 = 5 * 60 * 1000;
const DCR_STALE_UNCONSENTED_TTL_MS: i64 = 10 * 60 * 1000;
/// Minimum age before a full client table may evict an unconsented registration to admit a new one.
const DCR_EVICTABLE_UNCONSENTED_AGE_MS: i64 = 60 * 1000;
const DCR_RATE_LIMIT_WINDOW_MS: i64 = 10 * 60 * 1000;
const DCR_RATE_LIMIT_PER_CLIENT: u32 = 10;
const DCR_GLOBAL_RATE_LIMIT_WINDOW_MS: i64 = 10 * 60 * 1000;
const DCR_GLOBAL_RATE_LIMIT_CAP: u32 = 100;
const TOKEN_RATE_LIMIT_WINDOW_MS: i64 = 60 * 1000;
const TOKEN_RATE_LIMIT_PER_CLIENT: u32 = 30;
const TOKEN_GLOBAL_RATE_LIMIT_CAP: u32 = 120;
const REFRESH_RATE_LIMIT_WINDOW_MS: i64 = 60 * 1000;
const REFRESH_RATE_LIMIT_PER_CLIENT: u32 = 10;
const REFRESH_GLOBAL_RATE_LIMIT_CAP: u32 = 30;
const REFRESH_FAMILY_RATE_LIMIT_PER_FAMILY: u32 = 10;
const REVOKE_RATE_LIMIT_WINDOW_MS: i64 = 60 * 1000;
const REVOKE_RATE_LIMIT_PER_CLIENT: u32 = 20;
const CONSENT_CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Shared state for built-in MCP OAuth 2.1 HTTP handlers.
pub struct OAuthState {
    pub config: Config,
    pub storage: Arc<Storage>,
    pub auth: Arc<SettingsAuth>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterClientRequest {
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeDecisionForm {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub decision: String,
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RevokeRequest {
    #[serde(default)]
    token: String,
}

#[derive(Debug, Serialize)]
struct AuthServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_endpoint: Option<String>,
    revocation_endpoint: String,
    response_types_supported: Vec<&'static str>,
    grant_types_supported: Vec<&'static str>,
    code_challenge_methods_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<String>,
}

fn issuer_str(state: &OAuthState) -> &str {
    state
        .config
        .oauth
        .issuer
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
}

fn oauth_error(status: StatusCode, code: &str, desc: impl Into<String>) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": code,
            "error_description": desc.into(),
        })),
    )
        .into_response();
    apply_no_store(resp.headers_mut());
    resp
}

fn apply_no_store(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn redirect_origin_for_csp(redirect_uri: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(redirect_uri).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let origin = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    if origin
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '\'' | '"'))
    {
        return None;
    }
    Some(origin)
}

fn apply_consent_security_headers(headers: &mut HeaderMap, form_action_origin: Option<&str>) {
    let csp_header = form_action_origin
        .map(|origin| {
            format!(
                "default-src 'none'; style-src 'self'; form-action 'self' {origin}; base-uri 'none'; frame-ancestors 'none'"
            )
        })
        .and_then(|val| HeaderValue::from_str(&val).ok())
        .unwrap_or_else(|| HeaderValue::from_static(CONSENT_CSP));
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        csp_header,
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
    apply_no_store(headers);
}

fn oauth_internal_error(context: &str, detail: impl std::fmt::Display) -> Response {
    tracing::error!(context = context, error = %detail, "OAuth internal server error");
    oauth_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "internal server error",
    )
}

async fn run_blocking<F, T>(f: F) -> Result<T, Box<Response>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| Box::new(oauth_internal_error("blocking_task", err)))
}

/// Which rate-limit buckets a token request is charged to, decided by a read-only probe BEFORE any
/// bucket is touched: requests that do not present a live credential only consume their per-source
/// buckets, so anonymous junk can never exhaust a bucket that legitimate clients depend on.
enum TokenCredential {
    Anonymous,
    LiveAuthCode,
    LiveRefresh { family_id: String },
}

/// Atomically charges `checks` and maps a denial or storage failure to an OAuth error response.
async fn charge_rate_limits(
    storage: &Arc<Storage>,
    checks: Vec<(String, i64, u32)>,
    now_ms: i64,
    exceeded_description: &'static str,
) -> Option<Response> {
    let storage = Arc::clone(storage);
    let outcome = match run_blocking(move || {
        let borrowed: Vec<(&str, i64, u32)> = checks
            .iter()
            .map(|(bucket, window, cap)| (bucket.as_str(), *window, *cap))
            .collect();
        storage.check_oauth_rate_limit(&borrowed, now_ms)
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return Some(*resp),
    };
    match outcome {
        Ok(true) => None,
        Ok(false) => Some(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            exceeded_description,
        )),
        Err(err) => Some(oauth_internal_error("rate_limit_check", err.message)),
    }
}

fn best_effort_audit(storage: &Storage, event: AuditEvent) {
    let _ = storage.record_global_audit(&event);
}

/// `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/mcp`
pub async fn protected_resource_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let issuer = issuer_str(&state).trim_end_matches('/');
    Json(json!({
        "resource": format!("{issuer}/mcp"),
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }))
    .into_response()
}

/// `GET /.well-known/oauth-protected-resource/mcp/{alias}`
pub async fn protected_resource_metadata_for_account(
    State(state): State<Arc<OAuthState>>,
    Path(alias): Path<String>,
) -> Response {
    // Only syntactic validity is checked here. Whether the alias exists is deliberately not
    // revealed: /oauth/authorize and /oauth/token still reject unknown aliases.
    let Ok(target_id) = AccountId::parse(&alias) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown_account" })),
        )
            .into_response();
    };

    let issuer = issuer_str(&state).trim_end_matches('/');
    let alias_str = target_id.as_str();
    Json(json!({
        "resource": format!("{issuer}/mcp/{alias_str}"),
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools", format!("account:{alias_str}")],
    }))
    .into_response()
}

/// `GET /.well-known/oauth-authorization-server`
pub async fn authorization_server_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let issuer = issuer_str(&state).trim_end_matches('/').to_string();
    let registration_endpoint = state
        .config
        .oauth
        .allow_dynamic_registration
        .then(|| format!("{issuer}/oauth/register"));
    // Account aliases are not enumerated here: this document is public and would leak them.
    let scopes_supported = vec!["mcp:tools".to_string()];
    let meta = AuthServerMetadata {
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        registration_endpoint,
        revocation_endpoint: format!("{issuer}/oauth/revoke"),
        issuer,
        response_types_supported: vec!["code"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec!["none"],
        scopes_supported,
    };
    Json(meta).into_response()
}

/// `POST /oauth/register` (RFC 7591 Dynamic Client Registration)
pub async fn register_client(
    State(state): State<Arc<OAuthState>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<RegisterClientRequest>,
) -> Response {
    if !state.config.oauth.allow_dynamic_registration {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "registration_disabled",
            "dynamic client registration is disabled",
        );
    }

    let now_ms = Timestamp::now().as_millisecond();
    let peer_addr = ext_addr.map(|Extension(ConnectInfo(addr))| addr);
    let client_bucket = format!(
        "oauth_dcr:{}",
        state.auth.client_ip_bucket_key(&headers, peer_addr)
    );
    // Charge only the per-client bucket before metadata validation so invalid requests from
    // distinct IPs cannot exhaust the shared global registration budget.
    if let Some(resp) = charge_rate_limits(
        &state.storage,
        vec![(
            client_bucket,
            DCR_RATE_LIMIT_WINDOW_MS,
            DCR_RATE_LIMIT_PER_CLIENT,
        )],
        now_ms,
        "dynamic client registration rate limit exceeded",
    )
    .await
    {
        return resp;
    }

    if body.redirect_uris.is_empty() || body.redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1 to 10 URIs",
        );
    }

    if let Some(ref auth_method) = body.token_endpoint_auth_method
        && auth_method != "none"
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only token_endpoint_auth_method=none (public PKCE client) is supported",
        );
    }

    let mut validated_uris = Vec::with_capacity(body.redirect_uris.len());
    for uri in &body.redirect_uris {
        match validate_dcr_redirect_uri(uri) {
            Ok(valid) => validated_uris.push(valid),
            Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", msg),
        }
    }

    let client_name = body
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>());

    if let Some(resp) = charge_rate_limits(
        &state.storage,
        vec![(
            "oauth_dcr:global".to_string(),
            DCR_GLOBAL_RATE_LIMIT_WINDOW_MS,
            DCR_GLOBAL_RATE_LIMIT_CAP,
        )],
        now_ms,
        "dynamic client registration rate limit exceeded",
    )
    .await
    {
        return resp;
    }

    let client_id = generate_random_token("gramcp_c_");
    let stale_before_ms = now_ms.saturating_sub(DCR_STALE_UNCONSENTED_TTL_MS);
    let evictable_before_ms = now_ms.saturating_sub(DCR_EVICTABLE_UNCONSENTED_AGE_MS);
    let max_clients = state.config.oauth.max_registered_clients;
    let reg_storage = Arc::clone(&state.storage);
    let client_id_db = client_id.clone();
    let client_name_db = client_name.clone();
    let uris_db = validated_uris.clone();

    let created_res = match run_blocking(move || {
        let res = reg_storage.create_oauth_client_with_cap(
            &client_id_db,
            client_name_db.as_deref(),
            &uris_db,
            now_ms,
            max_clients,
            stale_before_ms,
            evictable_before_ms,
        );
        if let Ok(Some(ref rec)) = res {
            best_effort_audit(
                &reg_storage,
                AuditEvent::new("oauth_client_registered", "oauth").with_details(json!({
                    "client_id": rec.client_id,
                    "client_name": rec.client_name,
                })),
            );
        }
        res
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };

    let created = match created_res {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return oauth_error(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_clients",
                "maximum registered OAuth client limit reached",
            );
        }
        Err(err) => {
            return oauth_internal_error("register_client", err.message);
        }
    };

    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "client_id": created.client_id,
            "client_name": created.client_name,
            "redirect_uris": created.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_id_issued_at": created.created_at_ms / 1000,
        })),
    )
        .into_response();
    apply_no_store(resp.headers_mut());
    resp
}

/// `GET /oauth/authorize`
pub async fn authorize_get(
    State(state): State<Arc<OAuthState>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let storage_for_client = Arc::clone(&state.storage);
    let q_resp_type = query.response_type.clone();
    let q_client_id = query.client_id.clone();
    let q_redir = query.redirect_uri.clone();
    let q_method = query.code_challenge_method.clone();
    let q_chal = query.code_challenge.clone();
    let client_res = match run_blocking(move || {
        validate_authorize_params(
            &storage_for_client,
            &q_resp_type,
            &q_client_id,
            &q_redir,
            &q_method,
            &q_chal,
        )
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };
    let client = match client_res {
        Ok(c) => c,
        Err(err_resp) => return *err_resp,
    };

    // Validate only syntax and issuer BEFORE authenticating the owner so unauthenticated requests
    // can never probe whether an account alias exists.
    let auth_target = match resolve_authorize_syntax(
        issuer_str(&state),
        query.scope.as_deref(),
        query.resource.as_deref(),
    ) {
        Ok(target) => target,
        Err(err_resp) => return *err_resp,
    };

    let peer_addr = ext_addr.map(|Extension(ConnectInfo(addr))| addr);
    let principal = match state.auth.authenticate(&headers, peer_addr).await {
        Ok(p) => p,
        Err(_) => {
            let raw_next = orig_uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/oauth/authorize");
            let safe_next = validate_safe_next_redirect(Some(raw_next));
            let location = format!("/settings/login?next={}", percent_encode(&safe_next));
            let mut resp = (StatusCode::FOUND, [(header::LOCATION, location)]).into_response();
            apply_consent_security_headers(resp.headers_mut(), None);
            return resp;
        }
    };

    let cfg_aliases = state.config.clone();
    let storage_aliases = Arc::clone(&state.storage);
    let (aliases_res, epoch_res) = match run_blocking(move || {
        let aliases = valid_account_aliases(&cfg_aliases, &storage_aliases);
        let epoch = storage_aliases.get_session_epoch();
        (aliases, epoch)
    })
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    let aliases = match aliases_res {
        Ok(a) => a,
        Err(err_resp) => return *err_resp,
    };
    let session_epoch = match epoch_res {
        Ok(e) => e,
        Err(err) => {
            return oauth_internal_error("register_client", err.message);
        }
    };
    if let Err(err_resp) = check_authorized_target_aliases(&aliases, &auth_target) {
        return *err_resp;
    }

    let subject = principal.user.unwrap_or_else(|| "admin".to_string());
    let resource_str = auth_target.canonical_resource.as_deref().unwrap_or("");
    let state_str = query.state.as_deref().unwrap_or("");
    let now_ms = Timestamp::now().as_millisecond();
    let csrf_token = sign_consent_csrf(
        state.auth.cookie_signing_key(),
        &client.client_id,
        &query.redirect_uri,
        &query.code_challenge,
        &subject,
        &auth_target.granted_scope,
        resource_str,
        state_str,
        session_epoch,
        now_ms,
    );

    let client_display = client.client_name.as_deref().unwrap_or(&client.client_id);
    let html = render_consent_html(
        client_display,
        &client.client_id,
        &query.redirect_uri,
        &auth_target.granted_scope,
        resource_str,
        auth_target.account.as_ref().map(AccountId::as_str),
        &subject,
        &query.code_challenge,
        state_str,
        &csrf_token,
    );

    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    let form_origin = redirect_origin_for_csp(&query.redirect_uri);
    apply_consent_security_headers(resp.headers_mut(), form_origin.as_deref());
    resp
}

/// `POST /oauth/authorize`
pub async fn authorize_post(
    State(state): State<Arc<OAuthState>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    uri: Uri,
    headers: HeaderMap,
    axum::Form(form): axum::Form<AuthorizeDecisionForm>,
) -> Response {
    if let Err(resp) = verify_consent_origin(&headers, &uri, issuer_str(&state)) {
        return *resp;
    }

    let peer_addr = ext_addr.map(|Extension(ConnectInfo(addr))| addr);
    let principal = match state.auth.authenticate(&headers, peer_addr).await {
        Ok(p) => p,
        Err((status, body)) => return (status, body).into_response(),
    };
    let subject = principal.user.unwrap_or_else(|| "admin".to_string());

    let storage_for_client = Arc::clone(&state.storage);
    let cfg_for_aliases = state.config.clone();
    let f_resp_type = form.response_type.clone();
    let f_client_id = form.client_id.clone();
    let f_redir = form.redirect_uri.clone();
    let f_method = form.code_challenge_method.clone();
    let f_chal = form.code_challenge.clone();
    let (client_res, aliases_res, epoch_res) = match run_blocking(move || {
        let client = validate_authorize_params(
            &storage_for_client,
            &f_resp_type,
            &f_client_id,
            &f_redir,
            &f_method,
            &f_chal,
        );
        let aliases = valid_account_aliases(&cfg_for_aliases, &storage_for_client);
        let epoch = storage_for_client.get_session_epoch();
        (client, aliases, epoch)
    })
    .await
    {
        Ok(tuple) => tuple,
        Err(resp) => return *resp,
    };
    let client = match client_res {
        Ok(c) => c,
        Err(err_resp) => return *err_resp,
    };
    let aliases = match aliases_res {
        Ok(a) => a,
        Err(err_resp) => return *err_resp,
    };
    let session_epoch = match epoch_res {
        Ok(e) => e,
        Err(err) => {
            return oauth_internal_error("register_client", err.message);
        }
    };

    let now_ms = Timestamp::now().as_millisecond();
    let raw_scope = form.scope.as_deref().unwrap_or("");
    let raw_resource = form.resource.as_deref().unwrap_or("");
    let state_str = form.state.as_deref().unwrap_or("");
    let resolved_target = resolve_authorize_syntax(
        issuer_str(&state),
        form.scope.as_deref(),
        form.resource.as_deref(),
    );

    let raw_csrf_ok = verify_consent_csrf(
        state.auth.cookie_signing_key(),
        &form.csrf_token,
        &client.client_id,
        &form.redirect_uri,
        &form.code_challenge,
        &subject,
        raw_scope,
        raw_resource,
        state_str,
        session_epoch,
        now_ms,
    );
    let canonical_csrf_ok = match &resolved_target {
        Ok(target) => verify_consent_csrf(
            state.auth.cookie_signing_key(),
            &form.csrf_token,
            &client.client_id,
            &form.redirect_uri,
            &form.code_challenge,
            &subject,
            &target.granted_scope,
            target.canonical_resource.as_deref().unwrap_or(""),
            state_str,
            session_epoch,
            now_ms,
        ),
        Err(_) => false,
    };
    if !raw_csrf_ok && !canonical_csrf_ok {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "invalid_csrf",
            "consent CSRF token is missing, invalid, or expired",
        );
    }
    let auth_target = match resolved_target {
        Ok(target) => target,
        Err(err_resp) => return *err_resp,
    };
    if let Err(err_resp) = check_authorized_target_aliases(&aliases, &auth_target) {
        return *err_resp;
    }

    let state_param = form.state.as_deref().filter(|s| !s.is_empty());
    if form.decision == "deny" {
        let mut params = vec![("error", "access_denied")];
        if let Some(st) = state_param {
            params.push(("state", st));
        }
        let loc = append_query_params(&form.redirect_uri, &params);
        let mut resp = (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response();
        apply_no_store(resp.headers_mut());
        return resp;
    }

    if form.decision != "approve" {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "decision must be 'approve' or 'deny'",
        );
    }

    let raw_code = generate_random_token("gramcp_code_");
    let code_hash = sha256_hex(&raw_code);
    let record = OAuthAuthCodeRecord {
        code_hash,
        client_id: client.client_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: "S256".to_string(),
        scope: auth_target.granted_scope,
        subject: subject.clone(),
        expires_at_ms: now_ms + AUTH_CODE_TTL_MS,
        used_at_ms: None,
    };
    let store_storage = Arc::clone(&state.storage);
    let client_id_audit = client.client_id.clone();
    let subject_audit = subject.clone();
    let store_res = match run_blocking(move || {
        let res = store_storage.store_oauth_auth_code_at(&record, now_ms);
        if res.is_ok() {
            best_effort_audit(
                &store_storage,
                AuditEvent::new("oauth_code_issued", "oauth").with_details(json!({
                    "client_id": client_id_audit,
                    "subject": subject_audit,
                })),
            );
        }
        res
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };
    if let Err(err) = store_res {
        return oauth_internal_error("store_oauth_auth_code", err.message);
    }

    let mut params = vec![("code", raw_code.as_str())];
    if let Some(st) = state_param {
        params.push(("state", st));
    }
    let loc = append_query_params(&form.redirect_uri, &params);
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response();
    apply_no_store(resp.headers_mut());
    resp
}

/// `POST /oauth/token`
pub async fn token(
    State(state): State<Arc<OAuthState>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: TokenRequest = match parse_form_or_json(&headers, &body) {
        Ok(r) => r,
        Err(err) => return *err,
    };

    // Perform stateless parameter validation BEFORE probing or charging global rate-limit buckets
    // so malformed 400 requests carrying a live credential cannot exhaust `oauth_token:global`.
    let req_resource = match validate_resource_syntax(issuer_str(&state), req.resource.as_deref()) {
        Ok(res) => res,
        Err(err_resp) => return *err_resp,
    };
    let req_scope = if req.scope.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        let parsed = match validate_scope_syntax(req.scope.as_deref()) {
            Ok(p) => p,
            Err(err_resp) => return *err_resp,
        };
        if parsed.explicit && !parsed.has_mcp_tools {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                "explicit scope must include mcp:tools",
            );
        }
        Some(parsed)
    } else {
        None
    };

    enum ValidatedGrant<'a> {
        AuthorizationCode {
            code: &'a str,
            redirect_uri: &'a str,
            client_id: &'a str,
            code_verifier: &'a str,
        },
        RefreshToken {
            presented_refresh: &'a str,
        },
    }

    let validated_grant = match req.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri), Some(client_id), Some(code_verifier)) = (
                req.code.as_deref().filter(|s| !s.is_empty()),
                req.redirect_uri.as_deref().filter(|s| !s.is_empty()),
                req.client_id.as_deref().filter(|s| !s.is_empty()),
                req.code_verifier.as_deref().filter(|s| !s.is_empty()),
            ) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code, redirect_uri, client_id, and code_verifier are required",
                );
            };
            ValidatedGrant::AuthorizationCode {
                code,
                redirect_uri,
                client_id,
                code_verifier,
            }
        }
        "refresh_token" => {
            let Some(presented_refresh) = req.refresh_token.as_deref().filter(|s| !s.is_empty())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            ValidatedGrant::RefreshToken { presented_refresh }
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "supported grant types: authorization_code, refresh_token",
            );
        }
    };

    let now_ms = Timestamp::now().as_millisecond();
    let peer_addr = ext_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip_bucket_suffix = state.auth.client_ip_bucket_key(&headers, peer_addr);
    let probe_storage = Arc::clone(&state.storage);
    let probe_code_hash = match validated_grant {
        ValidatedGrant::AuthorizationCode { code, .. } => Some(sha256_hex(code)),
        ValidatedGrant::RefreshToken { .. } => None,
    };
    let probe_refresh_hash = match validated_grant {
        ValidatedGrant::RefreshToken { presented_refresh } => Some(sha256_hex(presented_refresh)),
        ValidatedGrant::AuthorizationCode { .. } => None,
    };
    let credential = match run_blocking(move || -> Result<TokenCredential, SecurityError> {
        if let Some(hash) = probe_code_hash {
            if probe_storage.oauth_auth_code_is_live(&hash, now_ms)? {
                return Ok(TokenCredential::LiveAuthCode);
            }
        } else if let Some(hash) = probe_refresh_hash
            && let Some(family_id) = probe_storage.live_oauth_refresh_family(&hash, now_ms)?
        {
            return Ok(TokenCredential::LiveRefresh { family_id });
        }
        Ok(TokenCredential::Anonymous)
    })
    .await
    {
        Ok(Ok(credential)) => credential,
        Ok(Err(err)) => {
            return oauth_internal_error("token_probe", err.message);
        }
        Err(resp) => return *resp,
    };
    let (checks, exceeded_description) = match &credential {
        TokenCredential::Anonymous => {
            let mut checks = vec![(
                format!("oauth_token:{ip_bucket_suffix}"),
                TOKEN_RATE_LIMIT_WINDOW_MS,
                TOKEN_RATE_LIMIT_PER_CLIENT,
            )];
            if matches!(validated_grant, ValidatedGrant::RefreshToken { .. }) {
                checks.push((
                    format!("oauth_refresh:{ip_bucket_suffix}"),
                    REFRESH_RATE_LIMIT_WINDOW_MS,
                    REFRESH_RATE_LIMIT_PER_CLIENT,
                ));
            }
            (checks, "token endpoint rate limit exceeded")
        }
        TokenCredential::LiveAuthCode => (
            vec![(
                "oauth_token:global".to_string(),
                TOKEN_RATE_LIMIT_WINDOW_MS,
                TOKEN_GLOBAL_RATE_LIMIT_CAP,
            )],
            "token endpoint rate limit exceeded",
        ),
        TokenCredential::LiveRefresh { family_id } => (
            vec![
                (
                    format!("oauth_refresh_family:{family_id}"),
                    REFRESH_RATE_LIMIT_WINDOW_MS,
                    REFRESH_FAMILY_RATE_LIMIT_PER_FAMILY,
                ),
                (
                    "oauth_refresh:global".to_string(),
                    REFRESH_RATE_LIMIT_WINDOW_MS,
                    REFRESH_GLOBAL_RATE_LIMIT_CAP,
                ),
                (
                    "oauth_token:global".to_string(),
                    TOKEN_RATE_LIMIT_WINDOW_MS,
                    TOKEN_GLOBAL_RATE_LIMIT_CAP,
                ),
            ],
            "refresh token rate limit exceeded",
        ),
    };
    if let Some(resp) =
        charge_rate_limits(&state.storage, checks, now_ms, exceeded_description).await
    {
        return resp;
    }

    let access_ttl = state.config.oauth.access_token_ttl_secs;
    let refresh_ttl_ms = i64::try_from(state.config.oauth.refresh_token_ttl_days)
        .unwrap_or(30)
        .saturating_mul(86_400_000);
    let access_exp_ms = now_ms
        + i64::try_from(access_ttl)
            .unwrap_or(900)
            .saturating_mul(1000);
    let refresh_exp_ms = now_ms + refresh_ttl_ms;

    match validated_grant {
        ValidatedGrant::AuthorizationCode {
            code,
            redirect_uri,
            client_id,
            code_verifier,
        } => {
            let code_hash = sha256_hex(code);
            let code_hash_for_consume = code_hash.clone();
            let cfg_auth = state.config.clone();
            let storage_auth = Arc::clone(&state.storage);
            let (consume_res, aliases_res) = match run_blocking(move || {
                let outcome =
                    storage_auth.consume_oauth_auth_code_checked(&code_hash_for_consume, now_ms);
                if let Ok(AuthCodeConsumeOutcome::ReuseDetected {
                    ref client_id,
                    ref subject,
                    ref minted_family_id,
                }) = outcome
                {
                    best_effort_audit(
                        &storage_auth,
                        AuditEvent::new("oauth_code_reuse", "oauth")
                            .with_high_risk(true)
                            .with_reason(SecurityReason::InvalidInput)
                            .with_details(json!({
                                "client_id": client_id,
                                "family_id": minted_family_id,
                                "subject": subject,
                            })),
                    );
                }
                let aliases = valid_account_aliases(&cfg_auth, &storage_auth);
                (outcome, aliases)
            })
            .await
            {
                Ok(pair) => pair,
                Err(resp) => return *resp,
            };

            let record = match consume_res {
                Ok(AuthCodeConsumeOutcome::Consumed(rec)) => rec,
                Ok(AuthCodeConsumeOutcome::ReuseDetected { .. }) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "authorization code reuse detected; token family revoked",
                    );
                }
                Ok(AuthCodeConsumeOutcome::InvalidOrExpired) => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "authorization code is invalid, expired, or already used",
                    );
                }
                Err(err) => {
                    return oauth_internal_error("consume_oauth_auth_code", err.message);
                }
            };

            if record.client_id != client_id
                || record.redirect_uri != redirect_uri
                || record.code_challenge_method != "S256"
                || !pkce_s256_verify(code_verifier, &record.code_challenge)
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id, redirect_uri, or PKCE code_verifier mismatch",
                );
            }

            let aliases = match aliases_res {
                Ok(a) => a,
                Err(err_resp) => return *err_resp,
            };
            if let Some(granted_acc) = extract_account_scope(&record.scope)
                && !aliases.iter().any(|id| id.as_str() == granted_acc)
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "account scope grant has been revoked",
                );
            }
            if let Some(ResourceTarget::Account(ref acc)) = req_resource
                && !aliases.contains(acc)
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_target",
                    "unknown account resource",
                );
            }
            if let Some(ref ps) = req_scope
                && let Some(ref acc) = ps.account
                && !aliases.contains(acc)
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    format!("unknown account scope: account:{}", acc.as_str()),
                );
            }

            if let Err(err_resp) = check_token_scope_and_resource(
                &record.scope,
                req_resource.as_ref(),
                req_scope.as_ref(),
            ) {
                return *err_resp;
            }

            let access_token = generate_random_token("gramcp_at_");
            let refresh_token = generate_random_token("gramcp_rt_");
            let family_id = Uuid::new_v4().to_string();

            let pair = OAuthTokenPair {
                access_hash: sha256_hex(&access_token),
                refresh_hash: sha256_hex(&refresh_token),
                family_id: family_id.clone(),
                client_id: record.client_id.clone(),
                subject: record.subject.clone(),
                scope: record.scope.clone(),
                access_expires_at_ms: access_exp_ms,
                refresh_expires_at_ms: refresh_exp_ms,
                created_at_ms: now_ms,
            };
            let store_tok_storage = Arc::clone(&state.storage);
            let client_id_audit = record.client_id.clone();
            let family_id_audit = family_id.clone();
            let subject_audit = record.subject.clone();
            let store_res = match run_blocking(move || {
                let res = store_tok_storage.store_oauth_token_pair_for_auth_code(&pair, &code_hash);
                if res.is_ok() {
                    best_effort_audit(
                        &store_tok_storage,
                        AuditEvent::new("oauth_token_issued", "oauth").with_details(json!({
                            "client_id": client_id_audit,
                            "family_id": family_id_audit,
                            "subject": subject_audit,
                        })),
                    );
                }
                res
            })
            .await
            {
                Ok(res) => res,
                Err(resp) => return *resp,
            };
            if let Err(err) = store_res {
                return oauth_internal_error("store_oauth_token_pair", err.message);
            }

            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": access_ttl,
                    "refresh_token": refresh_token,
                    "scope": record.scope,
                })),
            )
                .into_response();
            apply_no_store(resp.headers_mut());
            resp
        }
        ValidatedGrant::RefreshToken { presented_refresh } => {
            let static_aliases: std::collections::BTreeSet<AccountId> =
                match state.config.resolve_accounts() {
                    Ok(resolved) => resolved.accounts.into_iter().map(|a| a.id).collect(),
                    Err(err) => {
                        return oauth_internal_error("resolve_accounts_refresh", err.message);
                    }
                };

            let new_access = generate_random_token("gramcp_at_");
            let new_refresh = generate_random_token("gramcp_rt_");
            let new_access_hash = sha256_hex(&new_access);
            let new_refresh_hash = sha256_hex(&new_refresh);
            let presented_hash = sha256_hex(presented_refresh);
            let req_client_id = req.client_id.clone();
            let req_resource_tx = req_resource.clone();
            let req_scope_tx = req_scope.clone();
            let rotate_storage = Arc::clone(&state.storage);

            let rotate_res = match run_blocking(move || {
                let res = rotate_storage.rotate_oauth_refresh_token_checked(
                    &presented_hash,
                    &new_access_hash,
                    &new_refresh_hash,
                    access_exp_ms,
                    refresh_exp_ms,
                    now_ms,
                    move |tx, tok_client_id, tok_scope| {
                        if let Some(ref cid) = req_client_id
                            && !cid.is_empty()
                            && cid != tok_client_id
                        {
                            return Err((
                                "invalid_grant",
                                "client_id mismatch on refresh token".to_string(),
                            ));
                        }
                        let dyn_ids = Storage::list_dynamic_account_ids_tx(tx)
                            .map_err(|err| ("server_error", err.message))?;
                        let alias_exists =
                            |acc: &AccountId| static_aliases.contains(acc) || dyn_ids.contains(acc);
                        if let Some(granted_acc) = extract_account_scope(tok_scope)
                            && !AccountId::parse(granted_acc)
                                .ok()
                                .is_some_and(|acc| alias_exists(&acc))
                        {
                            return Err((
                                "invalid_grant",
                                "account scope grant has been revoked".to_string(),
                            ));
                        }
                        if let Some(ResourceTarget::Account(ref acc)) = req_resource_tx
                            && !alias_exists(acc)
                        {
                            return Err(("invalid_target", "unknown account resource".to_string()));
                        }
                        if let Some(ref ps) = req_scope_tx
                            && let Some(ref acc) = ps.account
                            && !alias_exists(acc)
                        {
                            return Err((
                                "invalid_scope",
                                format!("unknown account scope: account:{}", acc.as_str()),
                            ));
                        }
                        check_token_scope_and_resource_tx(
                            tok_scope,
                            req_resource_tx.as_ref(),
                            req_scope_tx.as_ref(),
                        )
                    },
                );
                match &res {
                    Ok(RefreshOutcome::Rotated {
                        family_id,
                        client_id,
                        subject,
                        ..
                    }) => {
                        best_effort_audit(
                            &rotate_storage,
                            AuditEvent::new("oauth_token_refreshed", "oauth").with_details(json!({
                                "client_id": client_id,
                                "family_id": family_id,
                                "subject": subject,
                            })),
                        );
                    }
                    Ok(RefreshOutcome::ReuseDetected {
                        family_id,
                        client_id,
                        subject,
                    }) => {
                        best_effort_audit(
                            &rotate_storage,
                            AuditEvent::new("oauth_refresh_reuse", "oauth")
                                .with_high_risk(true)
                                .with_reason(SecurityReason::InvalidInput)
                                .with_details(json!({
                                    "client_id": client_id,
                                    "family_id": family_id,
                                    "subject": subject,
                                })),
                        );
                    }
                    _ => {}
                }
                res
            })
            .await
            {
                Ok(res) => res,
                Err(resp) => return *resp,
            };

            match rotate_res {
                Ok(RefreshOutcome::Rotated { scope, .. }) => {
                    let mut resp = (
                        StatusCode::OK,
                        Json(json!({
                            "access_token": new_access,
                            "token_type": "Bearer",
                            "expires_in": access_ttl,
                            "refresh_token": new_refresh,
                            "scope": scope,
                        })),
                    )
                        .into_response();
                    apply_no_store(resp.headers_mut());
                    resp
                }
                Ok(RefreshOutcome::Rejected { error, description }) => {
                    if error == "server_error" {
                        oauth_internal_error("refresh_token_validation", description)
                    } else {
                        oauth_error(StatusCode::BAD_REQUEST, error, description)
                    }
                }
                Ok(RefreshOutcome::ReuseDetected { .. }) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token reuse detected; token family revoked",
                ),
                Ok(RefreshOutcome::InvalidOrExpired) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token is invalid or expired",
                ),
                Err(err) => oauth_internal_error("rotate_oauth_refresh_token", err.message),
            }
        }
    }
}

/// `POST /oauth/revoke` (RFC 7009)
pub async fn revoke(
    State(state): State<Arc<OAuthState>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: RevokeRequest = match parse_form_or_json(&headers, &body) {
        Ok(r) => r,
        Err(err) => return *err,
    };

    let now_ms = Timestamp::now().as_millisecond();
    let peer_addr = ext_addr.map(|Extension(ConnectInfo(addr))| addr);
    let revoke_bucket = format!(
        "oauth_revoke:{}",
        state.auth.client_ip_bucket_key(&headers, peer_addr)
    );
    // Per-source limit only: revocation has no global bucket because anonymous callers must not be
    // able to exhaust a shared counter, and a valid revoke target is already bounded by token issuance.
    if let Some(resp) = charge_rate_limits(
        &state.storage,
        vec![(
            revoke_bucket,
            REVOKE_RATE_LIMIT_WINDOW_MS,
            REVOKE_RATE_LIMIT_PER_CLIENT,
        )],
        now_ms,
        "revocation rate limit exceeded",
    )
    .await
    {
        return resp;
    }

    let trimmed = req.token.trim().to_string();
    if !trimmed.is_empty() {
        let rev_storage = Arc::clone(&state.storage);
        let tok_hash = sha256_hex(&trimmed);
        let rev_res = match run_blocking(move || {
            let res = rev_storage.revoke_oauth_token_or_family(&tok_hash, now_ms);
            if Ok(true) == res {
                best_effort_audit(
                    &rev_storage,
                    AuditEvent::new("oauth_token_revoked", "oauth"),
                );
            }
            res
        })
        .await
        {
            Ok(res) => res,
            Err(resp) => return *resp,
        };
        if let Err(err) = rev_res {
            return oauth_internal_error("revoke_oauth_token_or_family", err.message);
        }
    }

    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    apply_no_store(resp.headers_mut());
    resp
}

fn validate_authorize_params(
    storage: &Storage,
    response_type: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge_method: &str,
    code_challenge: &str,
) -> Result<crate::storage::OAuthClientRecord, Box<Response>> {
    if response_type != "code" {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "response_type=code is required",
        )));
    }

    let client = match storage.get_oauth_client(client_id) {
        Ok(Some(c)) if c.revoked_at_ms.is_none() => c,
        Ok(_) => {
            return Err(Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "unknown or revoked client_id",
            )));
        }
        Err(err) => {
            return Err(Box::new(oauth_internal_error(
                "validate_authorize_params",
                err.message,
            )));
        }
    };

    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri does not match registered client redirect_uris",
        )));
    }

    if code_challenge_method != "S256" {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_challenge_method=S256 is mandatory",
        )));
    }

    if !is_valid_pkce_s256_challenge(code_challenge) {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid S256 code_challenge",
        )));
    }

    Ok(client)
}

enum HeaderRead<'a> {
    Missing,
    Single(&'a str),
    Invalid,
}

fn read_single_header<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> HeaderRead<'a> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return HeaderRead::Missing;
    };
    if values.next().is_some() {
        return HeaderRead::Invalid;
    }
    match first.to_str() {
        Ok(s) => HeaderRead::Single(s.trim()),
        Err(_) => HeaderRead::Invalid,
    }
}

fn normalize_default_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    match (scheme, port) {
        (s, Some(443)) if s.eq_ignore_ascii_case("https") => None,
        (s, Some(80)) if s.eq_ignore_ascii_case("http") => None,
        (_, p) => p,
    }
}

fn normalize_host_label(host: &str) -> String {
    host.trim_matches('[')
        .trim_matches(']')
        .to_ascii_lowercase()
}

fn parse_host_and_port(raw: &str, default_scheme: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return None;
    }
    let auth = Authority::try_from(trimmed).ok()?;
    Some((
        normalize_host_label(auth.host()),
        normalize_default_port(default_scheme, auth.port_u16()),
    ))
}

fn expected_consent_scheme<'a>(issuer: &'a str, uri: &'a Uri) -> Option<&'a str> {
    let trimmed = issuer.trim();
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        Some("https")
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        Some("http")
    } else {
        uri.scheme_str()
            .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
    }
}

fn verify_consent_origin(
    headers: &HeaderMap,
    uri: &Uri,
    issuer: &str,
) -> Result<(), Box<Response>> {
    let sec_fetch_name = header::HeaderName::from_static("sec-fetch-site");
    let sec_fetch = match read_single_header(headers, &sec_fetch_name) {
        HeaderRead::Invalid => {
            return Err(Box::new(oauth_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "invalid Sec-Fetch-Site header on consent POST",
            )));
        }
        HeaderRead::Single(sfs) => {
            if !sfs.eq_ignore_ascii_case("same-origin") {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "cross-site consent POST rejected",
                )));
            }
            true
        }
        HeaderRead::Missing => false,
    };

    let host_header = match read_single_header(headers, &header::HOST) {
        HeaderRead::Invalid => {
            return Err(Box::new(oauth_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "invalid Host header on consent POST",
            )));
        }
        HeaderRead::Single(h) if !h.is_empty() => Some(h),
        _ => None,
    };
    let uri_authority = uri.authority().map(|a| a.as_str());
    let expected_scheme = expected_consent_scheme(issuer, uri);
    let port_norm_scheme = expected_scheme.unwrap_or("https");
    let effective_host = match (host_header, uri_authority) {
        (Some(h), Some(u)) => {
            let parsed_h = parse_host_and_port(h, port_norm_scheme);
            let parsed_u = parse_host_and_port(u, port_norm_scheme);
            if parsed_h.is_none() || parsed_h != parsed_u {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "conflicting Host and authority on consent POST",
                )));
            }
            Some(h)
        }
        (Some(h), None) => Some(h),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };

    match read_single_header(headers, &header::ORIGIN) {
        HeaderRead::Invalid => {
            return Err(Box::new(oauth_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "invalid Origin header on consent POST",
            )));
        }
        HeaderRead::Single(origin) => {
            let Some(expected_scheme) = expected_scheme else {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            };
            let Some(host_raw) = effective_host else {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            };
            let Some((host_name, host_port)) = parse_host_and_port(host_raw, expected_scheme)
            else {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            };
            let Ok(parsed_origin) = reqwest::Url::parse(origin) else {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            };
            let raw_after_scheme = origin
                .split_once("://")
                .map(|(_, rest)| rest.trim_end_matches('/'))
                .unwrap_or("");
            if !parsed_origin.scheme().eq_ignore_ascii_case(expected_scheme)
                || !parsed_origin.username().is_empty()
                || parsed_origin.password().is_some()
                || parsed_origin.query().is_some()
                || parsed_origin.fragment().is_some()
                || parsed_origin.path() != "/"
                || raw_after_scheme.is_empty()
                || raw_after_scheme.contains(['/', '@', '#', '?'])
            {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            }
            let Some(origin_host) = parsed_origin.host_str().map(normalize_host_label) else {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            };
            let origin_port = normalize_default_port(parsed_origin.scheme(), parsed_origin.port());
            if origin_host != host_name || origin_port != host_port {
                return Err(Box::new(oauth_error(
                    StatusCode::FORBIDDEN,
                    "invalid_csrf",
                    "Origin mismatch on consent POST",
                )));
            }
        }
        HeaderRead::Missing if !sec_fetch => {
            return Err(Box::new(oauth_error(
                StatusCode::FORBIDDEN,
                "invalid_csrf",
                "same-origin header required on consent POST",
            )));
        }
        HeaderRead::Missing => {}
    }

    Ok(())
}

fn parse_form_or_json<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<T, Box<Response>> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .unwrap_or("");

    if ct.eq_ignore_ascii_case("application/json") {
        serde_json::from_slice(body).map_err(|err| {
            Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("invalid JSON body: {err}"),
            ))
        })
    } else if ct.is_empty() || ct.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let map = parse_form_urlencoded_map(body).map_err(|err| {
            Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("invalid form body: {err}"),
            ))
        })?;
        serde_json::from_value(Value::Object(map)).map_err(|err| {
            Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("invalid form fields: {err}"),
            ))
        })
    } else {
        Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Content-Type must be application/x-www-form-urlencoded or application/json",
        )))
    }
}

fn parse_form_urlencoded_map(body: &[u8]) -> Result<serde_json::Map<String, Value>, String> {
    let raw = std::str::from_utf8(body).map_err(|_| "form body is not valid UTF-8".to_string())?;
    let mut map = serde_json::Map::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_form_component(k)?;
        let val = decode_form_component(v)?;
        if map.contains_key(&key) {
            return Err(format!("duplicate form field: {key}"));
        }
        map.insert(key, Value::String(val));
    }
    Ok(map)
}

fn decode_form_component(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated percent escape in form body".to_string());
                }
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "invalid percent escape".to_string())?;
                let byte = u8::from_str_radix(hex_str, 16)
                    .map_err(|_| "invalid hex escape in form body".to_string())?;
                out.push(byte);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded form field is not valid UTF-8".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResourceTarget {
    Root,
    Account(AccountId),
}

#[derive(Debug, Clone)]
struct ParsedScope {
    explicit: bool,
    has_mcp_tools: bool,
    account: Option<AccountId>,
}

fn valid_account_aliases(
    config: &Config,
    storage: &Storage,
) -> Result<Vec<AccountId>, Box<Response>> {
    let resolved = config
        .resolve_accounts()
        .map_err(|err| Box::new(oauth_internal_error("resolve_accounts", err.message)))?;
    let mut set: std::collections::BTreeSet<AccountId> =
        resolved.accounts.into_iter().map(|a| a.id).collect();
    let dynamic = storage
        .list_dynamic_accounts()
        .map_err(|err| Box::new(oauth_internal_error("list_dynamic_accounts", err.message)))?;
    for acc in dynamic {
        set.insert(acc.account_id);
    }
    Ok(set.into_iter().collect())
}

fn validate_resource_syntax(
    issuer: &str,
    raw_resource: Option<&str>,
) -> Result<Option<ResourceTarget>, Box<Response>> {
    let Some(raw) = raw_resource.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let issuer = issuer.trim().trim_end_matches('/');
    let root_resource = format!("{issuer}/mcp");
    if raw == root_resource {
        return Ok(Some(ResourceTarget::Root));
    }
    let account_prefix = format!("{issuer}/mcp/");
    if let Some(alias) = raw.strip_prefix(&account_prefix)
        && let Ok(id) = AccountId::parse(alias)
    {
        return Ok(Some(ResourceTarget::Account(id)));
    }
    Err(Box::new(oauth_error(
        StatusCode::BAD_REQUEST,
        "invalid_target",
        "resource must match this server's /mcp or /mcp/<account> endpoint",
    )))
}

fn validate_scope_syntax(raw_scope: Option<&str>) -> Result<ParsedScope, Box<Response>> {
    let trimmed = raw_scope.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Ok(ParsedScope {
            explicit: false,
            has_mcp_tools: true,
            account: None,
        });
    }
    let mut has_mcp_tools = false;
    let mut account: Option<AccountId> = None;
    for tok in trimmed.split_whitespace() {
        if tok == "mcp:tools" {
            has_mcp_tools = true;
        } else if let Some(alias) = tok.strip_prefix("account:") {
            let Ok(id) = AccountId::parse(alias) else {
                return Err(Box::new(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    format!("invalid account scope: {tok}"),
                )));
            };
            if account.is_some() {
                return Err(Box::new(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "at most one account:<alias> scope may be requested",
                )));
            }
            account = Some(id);
        } else {
            return Err(Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                format!("unsupported scope: {tok}"),
            )));
        }
    }
    Ok(ParsedScope {
        explicit: true,
        has_mcp_tools,
        account,
    })
}

#[derive(Debug, Clone)]
struct PendingAuthorizeTarget {
    granted_scope: String,
    account: Option<AccountId>,
    canonical_resource: Option<String>,
    account_from_scope: bool,
}

fn resolve_authorize_syntax(
    issuer: &str,
    raw_scope: Option<&str>,
    raw_resource: Option<&str>,
) -> Result<PendingAuthorizeTarget, Box<Response>> {
    let resource_target = validate_resource_syntax(issuer, raw_resource)?;
    let parsed_scope = validate_scope_syntax(raw_scope)?;

    match (&parsed_scope.account, &resource_target) {
        (Some(_), Some(ResourceTarget::Root)) => {
            return Err(Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "account-scoped request cannot target unpinned /mcp resource",
            )));
        }
        (Some(scope_acc), Some(ResourceTarget::Account(res_acc))) if scope_acc != res_acc => {
            return Err(Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "requested account scope does not match target resource",
            )));
        }
        _ => {}
    }

    if parsed_scope.explicit && !parsed_scope.has_mcp_tools {
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "explicit scope must include mcp:tools",
        )));
    }

    let account_from_scope = parsed_scope.account.is_some();
    let account = parsed_scope
        .account
        .clone()
        .or_else(|| match &resource_target {
            Some(ResourceTarget::Account(id)) => Some(id.clone()),
            _ => None,
        });

    let mut scope_parts = Vec::new();
    if parsed_scope.has_mcp_tools || !parsed_scope.explicit {
        scope_parts.push("mcp:tools".to_string());
    }
    if let Some(ref acc) = account {
        scope_parts.push(format!("account:{}", acc.as_str()));
    }
    let issuer_clean = issuer.trim().trim_end_matches('/');
    let canonical_resource = resource_target.map(|target| match target {
        ResourceTarget::Root => format!("{issuer_clean}/mcp"),
        ResourceTarget::Account(id) => format!("{issuer_clean}/mcp/{}", id.as_str()),
    });

    Ok(PendingAuthorizeTarget {
        granted_scope: scope_parts.join(" "),
        account,
        canonical_resource,
        account_from_scope,
    })
}

fn check_authorized_target_aliases(
    aliases: &[AccountId],
    target: &PendingAuthorizeTarget,
) -> Result<(), Box<Response>> {
    if let Some(ref acc) = target.account
        && !aliases.contains(acc)
    {
        if target.account_from_scope {
            return Err(Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                format!("unknown account scope: account:{}", acc.as_str()),
            )));
        }
        return Err(Box::new(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "unknown account resource",
        )));
    }
    Ok(())
}

fn extract_account_scope(scope: &str) -> Option<&str> {
    scope
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("account:"))
}

fn check_token_scope_and_resource_tx(
    granted_scope: &str,
    req_resource: Option<&ResourceTarget>,
    req_scope: Option<&ParsedScope>,
) -> Result<(), (&'static str, String)> {
    let granted_account = extract_account_scope(granted_scope);
    match req_resource {
        Some(ResourceTarget::Root) if granted_account.is_some() => {
            return Err((
                "invalid_target",
                "account-scoped grant cannot exchange for unpinned /mcp resource".to_string(),
            ));
        }
        Some(ResourceTarget::Account(target_id)) if granted_account != Some(target_id.as_str()) => {
            return Err((
                "invalid_target",
                "grant scope does not permit requested account resource".to_string(),
            ));
        }
        _ => {}
    }

    if let Some(parsed) = req_scope {
        let req_acc = parsed.account.as_ref().map(AccountId::as_str);
        if req_acc != granted_account {
            return Err((
                "invalid_scope",
                "requested scope does not match granted account scope".to_string(),
            ));
        }
        if parsed.has_mcp_tools && !granted_scope.split_whitespace().any(|t| t == "mcp:tools") {
            return Err((
                "invalid_scope",
                "requested scope exceeds granted scope".to_string(),
            ));
        }
    }

    Ok(())
}

fn check_token_scope_and_resource(
    granted_scope: &str,
    req_resource: Option<&ResourceTarget>,
    req_scope: Option<&ParsedScope>,
) -> Result<(), Box<Response>> {
    check_token_scope_and_resource_tx(granted_scope, req_resource, req_scope)
        .map_err(|(code, msg)| Box::new(oauth_error(StatusCode::BAD_REQUEST, code, msg)))
}

fn append_query_params(base: &str, params: &[(&str, &str)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let encoded: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect();
    format!("{base}{sep}{}", encoded.join("&"))
}

#[allow(clippy::too_many_arguments)]
fn render_consent_html(
    client_display: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    resource: &str,
    scoped_account: Option<&str>,
    subject: &str,
    code_challenge: &str,
    state: &str,
    csrf_token: &str,
) -> String {
    let account_row = scoped_account
        .map(|alias| {
            format!(
                "\n        <div class=\"consent-row\">Account: <span class=\"mono\">{}</span></div>",
                escape_html(alias)
            )
        })
        .unwrap_or_default();
    let resource_row = if resource.is_empty() {
        String::new()
    } else {
        format!(
            "\n        <div class=\"consent-row\">Resource: <span class=\"mono\">{}</span></div>",
            escape_html(resource)
        )
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="light dark">
  <title>Authorize MCP Client — gramcp</title>
  <link rel="stylesheet" href="/settings/oauth.css">
</head>
<body class="consent-body">
  <div class="consent-shell">
    <main class="consent-card">
      <div class="consent-brand">
        <h1>gramcp</h1>
        <span class="consent-tag">OAuth 2.1</span>
      </div>
      <p class="consent-desc">An MCP client requests access to your gramcp tools as <strong>{subject}</strong>.</p>
      <div class="consent-kv">
        <div class="consent-row">Client: <span class="mono">{client_display}</span></div>
        <div class="consent-row">Client ID: <span class="mono">{client_id}</span></div>
        <div class="consent-row">Redirect URI: <span class="mono">{redirect_uri}</span></div>
        <div class="consent-row">Scope: <span class="mono">{scope}</span></div>{account_row}{resource_row}
      </div>
      <form method="post" action="/oauth/authorize">
        <input type="hidden" name="response_type" value="code">
        <input type="hidden" name="client_id" value="{client_id}">
        <input type="hidden" name="redirect_uri" value="{redirect_uri}">
        <input type="hidden" name="code_challenge" value="{code_challenge}">
        <input type="hidden" name="code_challenge_method" value="S256">
        <input type="hidden" name="scope" value="{scope}">
        <input type="hidden" name="resource" value="{resource}">
        <input type="hidden" name="state" value="{state}">
        <input type="hidden" name="csrf_token" value="{csrf_token}">
        <div class="consent-actions">
          <button type="submit" name="decision" value="deny" class="btn">Deny</button>
          <button type="submit" name="decision" value="approve" class="btn btn-primary">Approve access</button>
        </div>
      </form>
    </main>
  </div>
</body>
</html>"#,
        subject = escape_html(subject),
        client_display = escape_html(client_display),
        client_id = escape_html(client_id),
        redirect_uri = escape_html(redirect_uri),
        scope = escape_html(scope),
        resource = escape_html(resource),
        account_row = account_row,
        resource_row = resource_row,
        code_challenge = escape_html(code_challenge),
        state = escape_html(state),
        csrf_token = escape_html(csrf_token),
    )
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, StatusCode, header};
    use jsonwebtoken::jwk::JwkSet;
    use tower::ServiceExt;

    use super::*;
    use crate::config::{Config, OAuthConfig, SettingsAuthConfig};
    use crate::oauth::router_with_auth;
    use crate::settings::auth::JwksProvider;

    struct DummyJwks;

    #[async_trait]
    impl JwksProvider for DummyJwks {
        async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
            Ok(JwkSet { keys: Vec::new() })
        }
    }

    #[tokio::test]
    async fn invalid_dcr_requests_from_multiple_ips_do_not_exhaust_global_rate_limit() {
        let cfg = Config {
            oauth: OAuthConfig {
                enabled: true,
                issuer: Some("https://mcp.example.com".to_string()),
                allow_dynamic_registration: true,
                max_registered_clients: 100,
                ..OAuthConfig::default()
            },
            settings_auth: SettingsAuthConfig {
                admin_password: Some("owner-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let auth = Arc::new(SettingsAuth::from_app_config(
            &cfg,
            Arc::clone(&storage),
            Arc::new(DummyJwks),
        ));
        let app = router_with_auth(cfg, Arc::clone(&storage), auth).unwrap();

        // 11 distinct IPs * 10 invalid DCR requests each = 110 > DCR_GLOBAL_RATE_LIMIT_CAP (100).
        for ip_last in 1..=11u8 {
            let peer: SocketAddr = format!("198.51.100.{ip_last}:4000").parse().unwrap();
            for _ in 0..DCR_RATE_LIMIT_PER_CLIENT {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ConnectInfo(peer))
                    .body(Body::from(
                        r#"{"client_name":"Invalid","redirect_uris":["http://evil.example.com/cb"]}"#,
                    ))
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            }
        }

        // A 12th IP submitting valid metadata must still succeed (global bucket must not be exhausted).
        let legit_peer: SocketAddr = "198.51.100.99:4000".parse().unwrap();
        let legit_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(legit_peer))
            .body(Body::from(
                r#"{"client_name":"Legit","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
            ))
            .unwrap();
        let legit_resp = app.oneshot(legit_req).await.unwrap();
        assert_eq!(legit_resp.status(), StatusCode::CREATED);
    }
}
