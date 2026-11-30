use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Json;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use zeroize::Zeroize as _;

use crate::accounts::{AccountEntry, AccountRegistry};
use crate::backend::TelegramBackend;
use crate::config::{Config, SignatureConfig, WhitelistMode};
use crate::oauth::crypto::validate_safe_next_redirect;
use crate::settings::auth::{AuthenticatedUser, LoginOutcome, SettingsAuth};
use crate::settings::qr_login::{
    LiveQrLoginProvider, MAX_2FA_PASSWORD_BYTES, QrLoginPhase, QrLoginProvider, QrLoginSnapshot,
};
use crate::storage::Storage;
use crate::tools;
use crate::types::{
    AccountId, AuditEvent, CanonicalChatId, Dialog, PeerRef, PinnedChat, PresetId, SecurityError,
    SecurityReason, ToolTier,
};

const DIALOG_CACHE_TTL: Duration = Duration::from_secs(300);

/// Per-account cached live dialog snapshot for the Settings WebUI.
#[derive(Debug, Clone)]
pub struct CachedDialogs {
    pub fetched_at: Instant,
    pub upstream_ok: bool,
    pub dialogs: Vec<Dialog>,
}

/// Shared application state for `/settings` handlers.
pub struct SettingsState<B: TelegramBackend> {
    pub registry: Arc<AccountRegistry<B>>,
    pub auth: Arc<SettingsAuth>,
    pub dialog_cache: RwLock<HashMap<AccountId, CachedDialogs>>,
    pub qr_provider: Arc<dyn QrLoginProvider>,
    qr_activation_lock: tokio::sync::Mutex<()>,
}

impl<B: TelegramBackend> SettingsState<B> {
    /// Creates a new `SettingsState` with an empty dialog cache and the live QR login provider.
    pub fn new(registry: Arc<AccountRegistry<B>>, auth: Arc<SettingsAuth>) -> Self {
        Self::with_qr_provider(registry, auth, Arc::new(LiveQrLoginProvider::new()))
    }

    /// Creates a new `SettingsState` with an injectable `QrLoginProvider`.
    pub fn with_qr_provider(
        registry: Arc<AccountRegistry<B>>,
        auth: Arc<SettingsAuth>,
        qr_provider: Arc<dyn QrLoginProvider>,
    ) -> Self {
        Self {
            registry,
            auth,
            dialog_cache: RwLock::new(HashMap::new()),
            qr_provider,
            qr_activation_lock: tokio::sync::Mutex::new(()),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AccountQuery {
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub password: String,
    #[serde(default)]
    pub next: Option<String>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("password", &"[REDACTED]")
            .field("next", &self.next)
            .finish()
    }
}

impl Drop for LoginRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Debug, Deserialize)]
pub struct SignatureUpdateRequest {
    pub enabled: bool,
    pub text: String,
    pub opt_out_token: String,
    pub collapse_label: String,
}

#[derive(Debug, Deserialize)]
pub struct PutToolsRequest {
    pub enabled_tools: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DialogsQuery {
    #[serde(default)]
    pub refresh: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResolveDialogRequest {
    pub query: String,
}

#[derive(Debug, Deserialize)]
pub struct AllowSendEntry {
    pub peer_id: String,
    #[serde(default)]
    pub pinned_username: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BlockReadEntry {
    pub peer_id: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PutChatsRequest {
    pub allow_send: Vec<AllowSendEntry>,
    pub block_read: Vec<BlockReadEntry>,
}

#[derive(Debug, Deserialize)]
pub struct PauseRequest {
    pub paused: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhitelistModeUpdateRequest {
    pub mode: WhitelistMode,
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub event: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartQrLoginRequest {
    pub alias: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitQr2faRequest {
    pub password: String,
}

impl std::fmt::Debug for SubmitQr2faRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmitQr2faRequest")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SubmitQr2faRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Debug, Serialize)]
struct DomainDto {
    id: &'static str,
    label_en: &'static str,
    label_ru: &'static str,
}

#[derive(Debug, Serialize)]
struct PresetDto {
    id: &'static str,
    label: &'static str,
    tools: BTreeSet<String>,
}

#[derive(Debug, Serialize)]
struct ToolDto {
    name: &'static str,
    domain: &'static str,
    tier: ToolTier,
    high_risk: bool,
    default_enabled: bool,
    annotations: crate::types::ToolAnnotations,
    description_en: &'static str,
    description_ru: &'static str,
    estimated_tokens: u32,
    enabled: bool,
    locked_by_ceiling: bool,
}

#[derive(Debug, Serialize)]
struct DialogDto {
    peer_id: String,
    kind: String,
    title: String,
    username: Option<String>,
    pinned_username: Option<String>,
    username_mismatch: bool,
    allow_send: bool,
    block_read: bool,
    pinned_only: bool,
}

fn peer_addr_from_ext(ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>) -> Option<SocketAddr> {
    ext_addr.map(|Extension(ConnectInfo(addr))| addr)
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn map_storage_err(err: SecurityError) -> Response {
    api_error(StatusCode::INTERNAL_SERVER_ERROR, err.message)
}

async fn run_storage_blocking<F, T>(f: F) -> Result<T, Box<Response>>
where
    F: FnOnce() -> Result<T, SecurityError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => Err(Box::new(map_storage_err(err))),
        Err(err) => Err(Box::new(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("blocking storage task failed: {err}"),
        ))),
    }
}

fn best_effort_audit(storage: &Storage, event: AuditEvent) {
    let _ = storage.record_audit(&event);
}

fn best_effort_global_audit(storage: &Storage, event: AuditEvent) {
    let _ = storage.record_global_audit(&event);
}

async fn best_effort_global_audit_async(storage: &Storage, event: AuditEvent) {
    let _ = storage
        .run_blocking(move |s| {
            let _ = s.record_global_audit(&event);
            Ok(())
        })
        .await;
}

fn resolve_account_entry<B: TelegramBackend>(
    state: &SettingsState<B>,
    raw: Option<&str>,
) -> Result<AccountEntry<B>, Box<Response>> {
    state
        .registry
        .resolve(raw)
        .map_err(|err| Box::new(api_error(StatusCode::BAD_REQUEST, err.message)))
}

fn hard_ceiling_labels(config: &Config) -> Vec<&'static str> {
    ToolTier::all()
        .iter()
        .filter(|tier| config.hard_ceiling.contains(tier))
        .map(ToolTier::as_str)
        .collect()
}

/// `POST /settings/api/login`
pub async fn login<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Response {
    let peer_addr = peer_addr_from_ext(ext_addr);
    let redirect_to = validate_safe_next_redirect(body.next.as_deref());
    let root_storage = state.registry.root_storage();
    match state
        .auth
        .verify_password_login_for_request(&body.password, peer_addr, &headers)
        .await
    {
        LoginOutcome::Success { token } => {
            best_effort_global_audit_async(
                root_storage,
                AuditEvent::new("login_success", "settings_auth"),
            )
            .await;
            let cookie = state
                .auth
                .session_set_cookie_header_for_request(&token, &headers, peer_addr);
            let mut resp = (
                StatusCode::OK,
                Json(json!({ "ok": true, "redirect_to": redirect_to })),
            )
                .into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            resp
        }
        LoginOutcome::PasswordDisabled => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid credentials" })),
        )
            .into_response(),
        LoginOutcome::InvalidCredentials => {
            best_effort_global_audit_async(
                root_storage,
                AuditEvent::new("login_failed", "settings_auth")
                    .with_reason(SecurityReason::InvalidInput),
            )
            .await;
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "invalid credentials" })),
            )
                .into_response()
        }
        LoginOutcome::LockedOut {
            retry_after_secs,
            emit_audit,
        } => {
            if emit_audit {
                best_effort_global_audit_async(
                    root_storage,
                    AuditEvent::new("login_locked", "settings_auth")
                        .with_reason(SecurityReason::RateLimitExceeded)
                        .with_details(json!({ "retry_after_secs": retry_after_secs })),
                )
                .await;
            }
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "ok": false,
                    "error": "too many failed attempts",
                    "retry_after_secs": retry_after_secs,
                })),
            )
                .into_response();
            if let Ok(hv) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, hv);
            }
            resp
        }
    }
}

/// `POST /settings/api/logout`
pub async fn logout<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    ext_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = state.auth.revoke_sessions_async().await {
        return map_storage_err(err);
    }
    best_effort_global_audit_async(
        state.registry.root_storage(),
        AuditEvent::new("logout", "settings_auth"),
    )
    .await;
    let peer_addr = peer_addr_from_ext(ext_addr);
    let cleared = state
        .auth
        .clear_session_cookie_header_for_request(&headers, peer_addr);
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cleared) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

/// `GET /settings/api/state`
pub async fn get_state<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_cfg = entry.policy.config();
    let account_storage = Arc::clone(entry.policy.storage());
    let root_cfg = state.registry.root_config();
    let root_storage = Arc::clone(state.registry.root_storage());
    let default_account = state.registry.default_account();
    let entries = state.registry.entries();
    let acc_meta: Vec<(Arc<Storage>, WhitelistMode)> = entries
        .iter()
        .map(|acc| {
            (
                Arc::clone(acc.policy.storage()),
                acc.policy.config().whitelist_mode,
            )
        })
        .collect();
    let now_ms = Timestamp::now().as_millisecond();

    let (
        sending_paused,
        configured_tools,
        whitelisted,
        blacklisted,
        scheduled_sends,
        sig_override,
        wl_override,
        oauth_clients,
        acc_runtime,
    ) = match run_storage_blocking(move || {
        let sending_paused = account_storage.is_sending_paused()?;
        let configured_tools = account_storage
            .get_enabled_tools()?
            .unwrap_or_else(tools::default_enabled_tools);
        let whitelisted = account_storage.list_whitelisted_chats()?;
        let blacklisted = account_storage.list_blacklisted_chats()?;
        let scheduled_sends = account_storage.list_pending_scheduled_sends(now_ms)?;
        let sig_override = account_storage.get_signature_override()?;
        let wl_override = account_storage.get_whitelist_mode_override()?;
        let oauth_clients = root_storage.list_oauth_clients()?;
        let acc_runtime = acc_meta
            .iter()
            .map(|(s, cfg_wl)| {
                let paused = s.is_sending_paused()?;
                let eff_wl = s.get_whitelist_mode_override()?.unwrap_or(*cfg_wl);
                Ok((paused, eff_wl))
            })
            .collect::<Result<Vec<_>, SecurityError>>()?;
        Ok((
            sending_paused,
            configured_tools,
            whitelisted,
            blacklisted,
            scheduled_sends,
            sig_override,
            wl_override,
            oauth_clients,
            acc_runtime,
        ))
    })
    .await
    {
        Ok(tuple) => tuple,
        Err(resp) => return *resp,
    };

    let is_sig_override = sig_override.is_some();
    let effective_sig = sig_override.unwrap_or_else(|| account_cfg.signature.clone());
    let is_wl_override = wl_override.is_some();
    let effective_wl = wl_override.unwrap_or(account_cfg.whitelist_mode);
    let hard_ceiling = hard_ceiling_labels(account_cfg);
    let mut accounts_vec = Vec::with_capacity(entries.len());
    for (acc, (acc_paused, acc_wl)) in entries.into_iter().zip(acc_runtime) {
        accounts_vec.push(json!({
            "alias": acc.id.as_str(),
            "display_name": acc.display_name,
            "is_default": &acc.id == default_account,
            "is_static": state.registry.is_static_account(&acc.id),
            "sending_paused": acc_paused,
            "hard_ceiling": hard_ceiling_labels(acc.policy.config()),
            "whitelist_mode": acc_wl,
        }));
    }

    let domains: Vec<DomainDto> = tools::DOMAINS
        .iter()
        .map(|&id| {
            let (label_en, label_ru) = domain_labels(id);
            DomainDto {
                id,
                label_en,
                label_ru,
            }
        })
        .collect();

    let presets: Vec<PresetDto> = [
        (PresetId::Core, "Core"),
        (PresetId::ReadOnly, "Read Only"),
        (PresetId::Daily, "Daily"),
        (PresetId::Standard, "Standard"),
        (PresetId::Admin, "Admin"),
        (PresetId::Full, "Full"),
    ]
    .into_iter()
    .map(|(preset, label)| PresetDto {
        id: preset.as_str(),
        label,
        tools: tools::tools_for_preset(preset),
    })
    .collect();

    let tool_dtos: Vec<ToolDto> = tools::all_tools()
        .iter()
        .map(|tool| {
            let locked = !account_cfg.hard_ceiling.contains(&tool.tier);
            let enabled = !locked && configured_tools.contains(tool.name);
            ToolDto {
                name: tool.name,
                domain: tool.domain,
                tier: tool.tier,
                high_risk: tool.high_risk,
                default_enabled: tool.default_enabled,
                annotations: tool.annotations,
                description_en: tool.description_en,
                description_ru: tool.description_ru,
                estimated_tokens: tools::guidance::estimated_tokens(tool),
                enabled,
                locked_by_ceiling: locked,
            }
        })
        .collect();

    let cached_dialogs = {
        let guard = state.dialog_cache.read().await;
        guard
            .get(&entry.id)
            .filter(|c| c.upstream_ok && c.fetched_at.elapsed() < DIALOG_CACHE_TTL)
            .cloned()
    };
    let mismatch_count = if let Some(cached) = cached_dialogs {
        if whitelisted.iter().any(|p| p.pinned_username.is_some()) {
            let _ = entry.policy.refresh_self_user_id().await;
            let wl_map: HashMap<CanonicalChatId, PinnedChat> = whitelisted
                .iter()
                .map(|p| (p.peer_id.clone(), p.clone()))
                .collect();
            let mut seen_wl = HashSet::new();
            let mut count = 0usize;
            for d in &cached.dialogs {
                let matched_key = if wl_map.contains_key(&d.chat_id) {
                    Some(d.chat_id.clone())
                } else {
                    entry
                        .policy
                        .self_user_alias(&d.chat_id)
                        .filter(|alias| wl_map.contains_key(alias))
                };
                if let Some(key) = matched_key
                    && seen_wl.insert(key.clone())
                {
                    let pinned = wl_map.get(&key).and_then(|p| p.pinned_username.as_deref());
                    let live_uname = d
                        .username
                        .as_deref()
                        .map(normalize_username)
                        .filter(|u| !u.is_empty());
                    if is_username_mismatch(pinned, live_uname.as_deref(), cached.upstream_ok) {
                        count += 1;
                    }
                }
            }
            count
        } else {
            0
        }
    } else {
        0
    };

    Json(json!({
        "auth": {
            "mode": principal.mode,
            "user": principal.user,
        },
        "account": entry.id.as_str(),
        "default_account": default_account.as_str(),
        "accounts": accounts_vec,
        "sending_paused": sending_paused,
        "scheduled_sends": {
            "pending_count": scheduled_sends.len(),
            "items": scheduled_sends,
        },
        "hard_ceiling": hard_ceiling,
        "domains": domains,
        "presets": presets,
        "tools": tool_dtos,
        "policy": {
            "whitelist_mode": effective_wl,
            "config_whitelist_mode": account_cfg.whitelist_mode,
            "whitelist_mode_overridden": is_wl_override,
            "safe_delete_only": account_cfg.safe_delete_only,
            "safe_delete_window_mins": account_cfg.safe_delete_window_mins,
            "rate_limit": account_cfg.rate_limit,
            "signature": effective_sig,
            "hard_ceiling": hard_ceiling,
            "media_max_bytes": account_cfg.media_max_bytes,
            "in_memory_media_max_bytes": account_cfg.in_memory_media_max_bytes,
            "max_schedule_horizon_days": account_cfg.max_schedule_horizon_days,
            "transport": account_cfg.transport,
        },
        "effective_signature": {
            "enabled": effective_sig.enabled,
            "text": effective_sig.text,
            "opt_out_token": effective_sig.opt_out_token,
            "collapse_label": effective_sig.collapse_label,
            "is_override": is_sig_override,
        },
        "oauth": {
            "enabled": root_cfg.oauth.enabled,
            "issuer": root_cfg.oauth.issuer,
            "allow_dynamic_registration": root_cfg.oauth.allow_dynamic_registration,
            "max_registered_clients": root_cfg.oauth.max_registered_clients,
            "clients": oauth_clients,
        },
        "chat_summary": {
            "allow_send_count": whitelisted.len(),
            "block_read_count": blacklisted.len(),
            "mismatch_count": mismatch_count,
        },
    }))
    .into_response()
}

/// `PUT /settings/api/signature`
pub async fn put_signature<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<SignatureUpdateRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };

    for (field, val) in [
        ("text", &body.text),
        ("opt_out_token", &body.opt_out_token),
        ("collapse_label", &body.collapse_label),
    ] {
        if val.chars().count() > 256 {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("signature.{field} exceeds maximum length of 256 characters"),
            );
        }
        if val
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("signature.{field} contains disallowed control characters"),
            );
        }
    }

    let sig = SignatureConfig {
        enabled: body.enabled,
        text: body.text,
        opt_out_token: body.opt_out_token,
        collapse_label: body.collapse_label,
    };

    let account_storage = Arc::clone(entry.policy.storage());
    let sig_for_db = sig.clone();
    if let Err(resp) = run_storage_blocking(move || {
        account_storage.set_signature_override(&sig_for_db)?;
        best_effort_audit(
            &account_storage,
            AuditEvent::new("signature_updated", "settings_api").with_details(json!({
                "enabled": sig_for_db.enabled,
                "text_chars": sig_for_db.text.chars().count(),
                "opt_out_blank": sig_for_db.opt_out_token.is_empty(),
            })),
        );
        Ok(())
    })
    .await
    {
        return *resp;
    }

    let sig_dto = json!({
        "enabled": sig.enabled,
        "text": sig.text,
        "opt_out_token": sig.opt_out_token,
        "collapse_label": sig.collapse_label,
        "is_override": true,
    });
    Json(json!({
        "ok": true,
        "signature": sig_dto,
        "effective_signature": sig_dto,
    }))
    .into_response()
}

/// `POST /settings/api/oauth/revoke-all`
pub async fn post_oauth_revoke_all<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
) -> Response {
    let now_ms = Timestamp::now().as_millisecond();
    let root_storage = Arc::clone(state.registry.root_storage());
    let revoked_clients = match run_storage_blocking(move || {
        let revoked = root_storage.revoke_all_oauth_clients(now_ms)?;
        best_effort_global_audit(
            &root_storage,
            AuditEvent::new("oauth_revoked_all", "settings_api")
                .with_high_risk(true)
                .with_details(json!({ "revoked_clients": revoked })),
        );
        Ok(revoked)
    })
    .await
    {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    Json(json!({
        "ok": true,
        "revoked_clients": revoked_clients,
    }))
    .into_response()
}

/// `POST /settings/api/oauth/clients/{client_id}/revoke`
pub async fn post_oauth_revoke_client<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(client_id): Path<String>,
) -> Response {
    let trimmed_id = client_id.trim();
    if trimmed_id.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "oauth client not found");
    }

    let now_ms = Timestamp::now().as_millisecond();
    let root_storage = Arc::clone(state.registry.root_storage());
    let client_id_owned = trimmed_id.to_string();
    let revoked_opt = match run_storage_blocking(move || {
        let opt = root_storage.revoke_oauth_client_with_token_count(&client_id_owned, now_ms)?;
        if let Some(revoked_tokens) = opt {
            best_effort_global_audit(
                &root_storage,
                AuditEvent::new("oauth_client_revoked", "settings_api")
                    .with_high_risk(true)
                    .with_details(json!({
                        "client_id": client_id_owned,
                        "revoked_tokens": revoked_tokens,
                    })),
            );
        }
        Ok(opt)
    })
    .await
    {
        Ok(opt) => opt,
        Err(resp) => return *resp,
    };
    let Some(revoked_tokens) = revoked_opt else {
        return api_error(StatusCode::NOT_FOUND, "oauth client not found");
    };

    Json(json!({
        "ok": true,
        "client_id": trimmed_id,
        "revoked_tokens": revoked_tokens,
    }))
    .into_response()
}

/// `PUT /settings/api/tools`
pub async fn put_tools<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<PutToolsRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_cfg = entry.policy.config();
    let account_storage = Arc::clone(entry.policy.storage());

    let mut validated = BTreeSet::new();
    for raw_name in body.enabled_tools {
        let Some(meta) = tools::find_tool(&raw_name) else {
            return api_error(StatusCode::BAD_REQUEST, format!("unknown tool: {raw_name}"));
        };
        if !account_cfg.hard_ceiling.contains(&meta.tier) {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "hard_ceiling_exceeded: tool '{}' requires tier '{}'",
                    meta.name, meta.tier
                ),
            );
        }
        validated.insert(meta.name.to_string());
    }

    let estimated_tokens = tools::total_estimated_tokens(&validated);
    let validated_for_db = validated.clone();
    if let Err(resp) = run_storage_blocking(move || {
        account_storage.set_enabled_tools(&validated_for_db)?;
        best_effort_audit(
            &account_storage,
            AuditEvent::new("tools_updated", "settings_api").with_details(json!({
                "enabled_count": validated_for_db.len(),
                "estimated_tokens": estimated_tokens,
            })),
        );
        Ok(())
    })
    .await
    {
        return *resp;
    }

    Json(json!({
        "ok": true,
        "enabled_tools": validated,
        "estimated_tokens": estimated_tokens,
    }))
    .into_response()
}

/// `GET /settings/api/dialogs?refresh=0|1`
pub async fn get_dialogs<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<DialogsQuery>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let _ = entry.policy.refresh_self_user_id().await;
    let account_storage = Arc::clone(entry.policy.storage());
    let account_cfg = entry.policy.config();

    let config_whitelist_mode = account_cfg.whitelist_mode;
    let (whitelisted, blacklisted, effective_whitelist_mode) =
        match run_storage_blocking(move || {
            let whitelisted = account_storage.list_whitelisted_chats()?;
            let blacklisted = account_storage.list_blacklisted_entries()?;
            let effective_wl = account_storage
                .get_whitelist_mode_override()?
                .unwrap_or(config_whitelist_mode);
            Ok((whitelisted, blacklisted, effective_wl))
        })
        .await
        {
            Ok(tuple) => tuple,
            Err(resp) => return *resp,
        };

    let whitelist_map: HashMap<CanonicalChatId, PinnedChat> = whitelisted
        .into_iter()
        .map(|entry| (entry.peer_id.clone(), entry))
        .collect();
    let blacklist_map: HashMap<CanonicalChatId, Option<String>> = blacklisted
        .into_iter()
        .map(|entry| (entry.peer_id, entry.label))
        .collect();

    let force_refresh = matches!(query.refresh.as_deref().map(str::trim), Some("1" | "true"));
    let cached = if !force_refresh {
        let guard = state.dialog_cache.read().await;
        guard
            .get(&entry.id)
            .filter(|c| c.upstream_ok && c.fetched_at.elapsed() < DIALOG_CACHE_TTL)
            .map(|c| (c.upstream_ok, c.dialogs.clone()))
    } else {
        None
    };

    let (upstream_ok, live_dialogs) = match cached {
        Some(hit) => hit,
        None => match entry.policy.backend().list_dialogs(200).await {
            Ok(list) => {
                let mut guard = state.dialog_cache.write().await;
                guard.insert(
                    entry.id.clone(),
                    CachedDialogs {
                        fetched_at: Instant::now(),
                        upstream_ok: true,
                        dialogs: list.clone(),
                    },
                );
                (true, list)
            }
            Err(_) => {
                if force_refresh {
                    let mut guard = state.dialog_cache.write().await;
                    guard.remove(&entry.id);
                }
                (false, Vec::new())
            }
        },
    };

    let mut seen_ids = HashSet::new();
    let mut rows = Vec::new();

    for d in live_dialogs {
        let alias_id = entry.policy.self_user_alias(&d.chat_id);
        seen_ids.insert(d.chat_id.clone());
        if let Some(ref alias) = alias_id {
            seen_ids.insert(alias.clone());
        }
        let live_uname = d
            .username
            .as_deref()
            .map(normalize_username)
            .filter(|u| !u.is_empty());
        let allow_entry = whitelist_map
            .get(&d.chat_id)
            .or_else(|| alias_id.as_ref().and_then(|a| whitelist_map.get(a)));
        let allow_send = allow_entry.is_some();
        let block_read = blacklist_map.contains_key(&d.chat_id)
            || alias_id
                .as_ref()
                .is_some_and(|a| blacklist_map.contains_key(a));
        let pinned_username = allow_entry.and_then(|p| p.pinned_username.clone());
        let username_mismatch = is_username_mismatch(
            pinned_username.as_deref(),
            live_uname.as_deref(),
            upstream_ok,
        );

        rows.push(DialogDto {
            peer_id: d.chat_id.as_str().to_string(),
            kind: d.kind.as_str().to_string(),
            title: d.title,
            username: live_uname,
            pinned_username,
            username_mismatch,
            allow_send,
            block_read,
            pinned_only: false,
        });
    }

    let mut extra_ids: Vec<CanonicalChatId> = whitelist_map
        .keys()
        .chain(blacklist_map.keys())
        .filter(|id| !seen_ids.contains(*id))
        .cloned()
        .collect();
    // Order `"me"` before numeric IDs so any uncached self-chat merges cleanly under `"me"`.
    extra_ids.sort_by(|a, b| match (a.is_me(), b.is_me()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.cmp(b),
    });
    extra_ids.dedup();

    let mut collapsed_extra = HashSet::new();
    for peer_id in extra_ids {
        if !collapsed_extra.insert(peer_id.clone()) {
            continue;
        }
        let alias_id = entry.policy.self_user_alias(&peer_id);
        if let Some(ref alias) = alias_id {
            collapsed_extra.insert(alias.clone());
        }
        let allow_entry = whitelist_map
            .get(&peer_id)
            .or_else(|| alias_id.as_ref().and_then(|a| whitelist_map.get(a)));
        let block_entry = blacklist_map
            .get(&peer_id)
            .or_else(|| alias_id.as_ref().and_then(|a| blacklist_map.get(a)));
        let title = allow_entry
            .and_then(|p| p.label.clone())
            .or_else(|| block_entry.and_then(|l| l.clone()))
            .unwrap_or_else(|| peer_id.as_str().to_string());
        rows.push(DialogDto {
            peer_id: peer_id.as_str().to_string(),
            kind: infer_kind_str(&peer_id).to_string(),
            title,
            username: None,
            pinned_username: allow_entry.and_then(|p| p.pinned_username.clone()),
            username_mismatch: false,
            allow_send: allow_entry.is_some(),
            block_read: block_entry.is_some(),
            pinned_only: true,
        });
    }

    Json(json!({
        "upstream_ok": upstream_ok,
        "whitelist_mode": effective_whitelist_mode,
        "dialogs": rows,
    }))
    .into_response()
}

/// `POST /settings/api/dialogs/resolve`
pub async fn resolve_dialog<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<ResolveDialogRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };

    let peer_ref = match PeerRef::parse(&body.query) {
        Ok(p) => p,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
    };

    match entry.policy.backend().resolve_peer(&peer_ref).await {
        Ok(resolved) => {
            let normalized_uname = resolved
                .username
                .as_deref()
                .map(normalize_username)
                .filter(|u| !u.is_empty());
            Json(json!({
                "peer_id": resolved.chat_id,
                "kind": resolved.kind,
                "title": resolved.title,
                "username": normalized_uname,
            }))
            .into_response()
        }
        Err(err) => {
            let status = match err.reason {
                SecurityReason::DestinationMissing => StatusCode::NOT_FOUND,
                SecurityReason::InvalidInput => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            };
            api_error(status, err.message)
        }
    }
}

/// `PUT /settings/api/chats`
pub async fn put_chats<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<PutChatsRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_storage = Arc::clone(entry.policy.storage());

    let mut validated_send: Vec<PinnedChat> = Vec::with_capacity(body.allow_send.len());
    let mut seen_send = HashSet::new();
    for entry in body.allow_send {
        let peer_id = match CanonicalChatId::parse(&entry.peer_id) {
            Ok(id) => id,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
        };
        if !seen_send.insert(peer_id.clone()) {
            continue;
        }
        let mut pinned = PinnedChat::new(peer_id);
        if let Some(ref uname) = entry.pinned_username
            && !uname.trim().is_empty()
        {
            pinned = match pinned.with_username(uname) {
                Ok(p) => p,
                Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
            };
        }
        if let Some(ref label) = entry.label
            && !label.trim().is_empty()
        {
            pinned = pinned.with_label(label.trim());
        }
        validated_send.push(pinned);
    }

    let mut validated_block: Vec<(CanonicalChatId, Option<String>)> =
        Vec::with_capacity(body.block_read.len());
    let mut seen_block = HashSet::new();
    for entry in body.block_read {
        let peer_id = match CanonicalChatId::parse(&entry.peer_id) {
            Ok(id) => id,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
        };
        if !seen_block.insert(peer_id.clone()) {
            continue;
        }
        let label = entry
            .label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        validated_block.push((peer_id, label));
    }

    let now_ms = Timestamp::now().as_millisecond();
    let allow_send_count = validated_send.len();
    let block_read_count = validated_block.len();
    if let Err(resp) = run_storage_blocking(move || {
        account_storage.replace_chats(&validated_send, &validated_block, now_ms)?;
        best_effort_audit(
            &account_storage,
            AuditEvent::new("chats_updated", "settings_api").with_details(json!({
                "allow_send_count": allow_send_count,
                "block_read_count": block_read_count,
            })),
        );
        Ok(())
    })
    .await
    {
        return *resp;
    }

    Json(json!({
        "ok": true,
        "allow_send_count": allow_send_count,
        "block_read_count": block_read_count,
    }))
    .into_response()
}

/// `POST /settings/api/pause`
pub async fn post_pause<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<PauseRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_storage = Arc::clone(entry.policy.storage());
    let paused = body.paused;
    if let Err(resp) = run_storage_blocking(move || {
        account_storage.set_sending_paused(paused)?;
        let event_name = if paused {
            "kill_switch_paused"
        } else {
            "kill_switch_resumed"
        };
        best_effort_audit(
            &account_storage,
            AuditEvent::new(event_name, "settings_api")
                .with_high_risk(true)
                .with_details(json!({ "sending_paused": paused })),
        );
        Ok(())
    })
    .await
    {
        return *resp;
    }

    // Scheduled sends are queued upstream and would otherwise fire after the kill-switch is on.
    let scheduled_cancel = if body.paused {
        match entry.policy.cancel_pending_scheduled_sends().await {
            Ok(report) => Some(report),
            Err(err) => return map_storage_err(err),
        }
    } else {
        None
    };

    Json(json!({
        "ok": true,
        "sending_paused": body.paused,
        "scheduled_cancel": scheduled_cancel,
    }))
    .into_response()
}

/// `POST /settings/api/whitelist-mode`
pub async fn post_whitelist_mode<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
    Json(body): Json<WhitelistModeUpdateRequest>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_storage = Arc::clone(entry.policy.storage());
    let config_mode = entry.policy.config().whitelist_mode;
    let target_mode = body.mode;

    let (prev_mode, effective_mode) = match run_storage_blocking(move || {
        let from_mode = account_storage
            .get_whitelist_mode_override()?
            .unwrap_or(config_mode);
        account_storage.record_audit(
            &AuditEvent::new("settings_whitelist_mode_updated", "settings_api")
                .with_high_risk(target_mode == WhitelistMode::Off)
                .with_details(json!({
                    "from": from_mode,
                    "to": target_mode,
                    "config_default": config_mode,
                })),
        )?;
        account_storage.set_whitelist_mode_override(target_mode)?;
        Ok((from_mode, target_mode))
    })
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };

    Json(json!({
        "ok": true,
        "account": entry.id.as_str(),
        "whitelist_mode": effective_mode,
        "config_whitelist_mode": config_mode,
        "whitelist_mode_overridden": true,
        "previous_whitelist_mode": prev_mode,
    }))
    .into_response()
}

/// `DELETE /settings/api/whitelist-mode`
pub async fn delete_whitelist_mode<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AccountQuery>,
) -> Response {
    let entry = match resolve_account_entry(&state, query.account.as_deref()) {
        Ok(e) => e,
        Err(resp) => return *resp,
    };
    let account_storage = Arc::clone(entry.policy.storage());
    let config_mode = entry.policy.config().whitelist_mode;

    let (prev_mode, effective_mode) = match run_storage_blocking(move || {
        let from_mode = account_storage
            .get_whitelist_mode_override()?
            .unwrap_or(config_mode);
        account_storage.record_audit(
            &AuditEvent::new("settings_whitelist_mode_updated", "settings_api")
                .with_high_risk(
                    config_mode == WhitelistMode::Off && from_mode == WhitelistMode::Strict,
                )
                .with_details(json!({
                    "from": from_mode,
                    "to": config_mode,
                    "config_default": config_mode,
                    "reset_to_default": true,
                })),
        )?;
        account_storage.clear_whitelist_mode_override()?;
        Ok((from_mode, config_mode))
    })
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };

    Json(json!({
        "ok": true,
        "account": entry.id.as_str(),
        "whitelist_mode": effective_mode,
        "config_whitelist_mode": config_mode,
        "whitelist_mode_overridden": false,
        "previous_whitelist_mode": prev_mode,
    }))
    .into_response()
}

/// `GET /settings/api/audit?event=<filter>&limit=<1..500>&account=<alias|all>`
pub async fn get_audit<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Query(query): Query<AuditQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let event_filter = query
        .event
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(str::to_string);

    let use_global = query.scope.as_deref().map(str::trim) == Some("all")
        || (query.account.as_deref().map(str::trim) == Some("all")
            && state.registry.resolve(Some("all")).is_err());

    let records = if use_global {
        let root_storage = Arc::clone(state.registry.root_storage());
        match run_storage_blocking(move || {
            root_storage.list_all_audit_events_filtered(event_filter.as_deref(), limit)
        })
        .await
        {
            Ok(list) => list,
            Err(resp) => return *resp,
        }
    } else {
        let entry = match resolve_account_entry(&state, query.account.as_deref()) {
            Ok(e) => e,
            Err(resp) => return *resp,
        };
        let account_storage = Arc::clone(entry.policy.storage());
        match run_storage_blocking(move || {
            account_storage.list_audit_events_filtered(event_filter.as_deref(), limit)
        })
        .await
        {
            Ok(list) => list,
            Err(resp) => return *resp,
        }
    };

    let events: Vec<Value> = records
        .into_iter()
        .map(|rec| {
            json!({
                "id": rec.id,
                "account_id": rec.account_id,
                "ts_ms": rec.event.ts_ms,
                "event_type": rec.event.event_type,
                "tool_name": rec.event.tool_name,
                "target_peer": rec.event.target_peer,
                "reason": rec.event.reason.map(|r| r.as_str()),
                "high_risk": rec.event.high_risk,
                "details": rec.event.details,
            })
        })
        .collect();

    Json(json!({ "events": events })).into_response()
}

/// `GET /settings/api/accounts`
pub async fn get_accounts<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
) -> Response {
    let default_account = state.registry.default_account();
    let entries = state.registry.entries();
    let acc_meta: Vec<(Arc<Storage>, WhitelistMode)> = entries
        .iter()
        .map(|acc| {
            (
                Arc::clone(acc.policy.storage()),
                acc.policy.config().whitelist_mode,
            )
        })
        .collect();
    let acc_runtime = match run_storage_blocking(move || {
        acc_meta
            .iter()
            .map(|(s, cfg_wl)| {
                let paused = s.is_sending_paused()?;
                let eff_wl = s.get_whitelist_mode_override()?.unwrap_or(*cfg_wl);
                Ok((paused, eff_wl))
            })
            .collect::<Result<Vec<_>, SecurityError>>()
    })
    .await
    {
        Ok(flags) => flags,
        Err(resp) => return *resp,
    };

    let mut accounts_vec = Vec::with_capacity(entries.len());
    for (acc, (acc_paused, acc_wl)) in entries.into_iter().zip(acc_runtime) {
        accounts_vec.push(json!({
            "alias": acc.id.as_str(),
            "display_name": acc.display_name,
            "is_default": &acc.id == default_account,
            "is_static": state.registry.is_static_account(&acc.id),
            "sending_paused": acc_paused,
            "hard_ceiling": hard_ceiling_labels(acc.policy.config()),
            "whitelist_mode": acc_wl,
        }));
    }

    Json(json!({
        "default_account": default_account.as_str(),
        "accounts": accounts_vec,
    }))
    .into_response()
}

/// `POST /settings/api/accounts/qr/start`
pub async fn post_qr_start<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Json(body): Json<StartQrLoginRequest>,
) -> Response {
    let alias = match AccountId::parse(body.alias.trim()) {
        Ok(id) => id,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
    };

    if let Some(ref raw_label) = body.display_name {
        if raw_label.chars().count() > 120 {
            return api_error(
                StatusCode::BAD_REQUEST,
                "display_name exceeds maximum length of 120 characters",
            );
        }
        if raw_label.chars().any(char::is_control) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "display_name cannot contain control characters",
            );
        }
    }

    let existing = state.registry.get(&alias);
    let display_name = if state.registry.is_static_account(&alias) {
        existing
            .as_ref()
            .map(|e| e.display_name.clone())
            .unwrap_or_else(|| alias.as_str().to_string())
    } else {
        body.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| existing.as_ref().map(|e| e.display_name.clone()))
            .unwrap_or_else(|| alias.as_str().to_string())
    };

    let acct_cfg = match state.registry.account_config_for(&alias) {
        Ok(cfg) => cfg,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
    };

    let mut snapshot = match state
        .qr_provider
        .start_qr_login(alias, display_name, acct_cfg)
        .await
    {
        Ok(snap) => snap,
        Err(err) => return map_qr_err(err),
    };

    if snapshot.phase == QrLoginPhase::Authorized
        && let Err(resp) = maybe_activate_authorized_account(&state, &mut snapshot).await
    {
        return *resp;
    }

    Json(snapshot).into_response()
}

/// `GET /settings/api/accounts/qr/{login_id}` (strictly read-only status poll)
pub async fn get_qr_status<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(login_id): Path<String>,
) -> Response {
    let trimmed_id = login_id.trim();
    if trimmed_id.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "qr login session not found");
    }

    match state.qr_provider.poll_qr_login(trimmed_id).await {
        Ok(Some(snap)) => Json(snap).into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "qr login session not found"),
        Err(err) => map_qr_err(err),
    }
}

/// `POST /settings/api/accounts/qr/{login_id}/activate`
pub async fn post_qr_activate<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(login_id): Path<String>,
) -> Response {
    let trimmed_id = login_id.trim();
    if trimmed_id.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "qr login session not found");
    }

    let mut snapshot = match state.qr_provider.poll_qr_login(trimmed_id).await {
        Ok(Some(snap)) => snap,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "qr login session not found"),
        Err(err) => return map_qr_err(err),
    };

    if snapshot.phase != QrLoginPhase::Authorized {
        return (StatusCode::CONFLICT, Json(snapshot)).into_response();
    }

    if let Err(resp) = maybe_activate_authorized_account(&state, &mut snapshot).await {
        return *resp;
    }

    Json(snapshot).into_response()
}

/// `POST /settings/api/accounts/qr/{login_id}/2fa`
pub async fn post_qr_2fa<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(login_id): Path<String>,
    Json(body): Json<SubmitQr2faRequest>,
) -> Response {
    if body.password.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "2FA password is required");
    }
    if body.password.len() > MAX_2FA_PASSWORD_BYTES {
        return api_error(
            StatusCode::BAD_REQUEST,
            "2FA password exceeds maximum length of 1024 bytes",
        );
    }

    let trimmed_id = login_id.trim();
    if trimmed_id.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "qr login session not found");
    }

    let mut snapshot = match state
        .qr_provider
        .submit_2fa_password(trimmed_id, &body.password)
        .await
    {
        Ok(Some(snap)) => snap,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "qr login session not found"),
        Err(err) => return map_qr_err(err),
    };

    if snapshot.phase == QrLoginPhase::Authorized {
        if let Err(resp) = maybe_activate_authorized_account(&state, &mut snapshot).await {
            return *resp;
        }
        return Json(snapshot).into_response();
    }

    let status = match snapshot.phase {
        QrLoginPhase::Needs2fa | QrLoginPhase::Expired | QrLoginPhase::Cancelled => {
            StatusCode::BAD_REQUEST
        }
        QrLoginPhase::Error => StatusCode::BAD_GATEWAY,
        QrLoginPhase::PendingQr | QrLoginPhase::Authorized => StatusCode::OK,
    };
    (status, Json(snapshot)).into_response()
}

/// `POST /settings/api/accounts/qr/{login_id}/cancel`
pub async fn post_qr_cancel<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(login_id): Path<String>,
) -> Response {
    let trimmed_id = login_id.trim();
    if trimmed_id.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "qr login session not found");
    }

    match state.qr_provider.cancel_qr_login(trimmed_id).await {
        Ok(Some(snap)) => Json(snap).into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "qr login session not found"),
        Err(err) => map_qr_err(err),
    }
}

/// `DELETE /settings/api/accounts/{alias}`
pub async fn delete_account<B: TelegramBackend>(
    State(state): State<Arc<SettingsState<B>>>,
    Extension(_principal): Extension<AuthenticatedUser>,
    Path(alias): Path<String>,
) -> Response {
    let account_id = match AccountId::parse(alias.trim()) {
        Ok(id) => id,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.message),
    };

    let _qr_guard = state.qr_activation_lock.lock().await;
    state.qr_provider.cancel_for_alias(&account_id).await;

    let registry = Arc::clone(&state.registry);
    let remove_id = account_id.clone();
    let remove_res = match tokio::task::spawn_blocking(move || {
        registry.remove_dynamic_account(&remove_id)
    })
    .await
    {
        Ok(res) => res,
        Err(err) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("blocking account removal task failed: {err}"),
            );
        }
    };

    match remove_res {
        Ok(true) => {
            {
                let mut cache = state.dialog_cache.write().await;
                cache.remove(&account_id);
            }
            best_effort_global_audit_async(
                state.registry.root_storage(),
                AuditEvent::new("account_removed", "settings_api")
                    .with_high_risk(true)
                    .with_target_peer(account_id.as_str())
                    .with_details(json!({ "alias": account_id.as_str() })),
            )
            .await;
            Json(json!({
                "ok": true,
                "alias": account_id.as_str(),
            }))
            .into_response()
        }
        Ok(false) => api_error(StatusCode::NOT_FOUND, "dynamic account not found"),
        Err(err) if err.reason == SecurityReason::StorageError => map_storage_err(err),
        Err(err) => api_error(StatusCode::BAD_REQUEST, err.message),
    }
}

struct SessionBackup {
    original: std::path::PathBuf,
    backup: std::path::PathBuf,
}

fn session_file_with_suffix(base: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut raw = base.as_os_str().to_os_string();
    raw.push(suffix);
    std::path::PathBuf::from(raw)
}

fn backup_session_files(target: &std::path::Path) -> Result<Vec<SessionBackup>, SecurityError> {
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let mut backups = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let original = session_file_with_suffix(target, suffix);
        match std::fs::symlink_metadata(&original) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                cleanup_session_backups(&backups);
                return Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to inspect existing session file {}: {err}",
                        original.display()
                    ),
                ));
            }
        }
        let backup = session_file_with_suffix(target, &format!(".qr-bak-{tag}{suffix}"));
        if let Err(err) = std::fs::copy(&original, &backup) {
            cleanup_session_backups(&backups);
            let _ = std::fs::remove_file(&backup);
            return Err(SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to back up session file {} to {}: {err}",
                    original.display(),
                    backup.display()
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
        }
        backups.push(SessionBackup { original, backup });
    }
    Ok(backups)
}

fn restore_session_backups(
    target: &std::path::Path,
    backups: &[SessionBackup],
) -> Result<(), SecurityError> {
    crate::accounts::remove_session_files(target)?;
    for entry in backups {
        if let Err(rename_err) = std::fs::rename(&entry.backup, &entry.original) {
            std::fs::copy(&entry.backup, &entry.original).map_err(|copy_err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to restore session backup {} -> {} (rename: {rename_err}; copy: {copy_err})",
                        entry.backup.display(),
                        entry.original.display()
                    ),
                )
            })?;
            let _ = std::fs::remove_file(&entry.backup);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&entry.original, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

fn cleanup_session_backups(backups: &[SessionBackup]) {
    for entry in backups {
        let _ = std::fs::remove_file(&entry.backup);
    }
}

async fn maybe_activate_authorized_account<B: TelegramBackend>(
    state: &SettingsState<B>,
    snapshot: &mut QrLoginSnapshot,
) -> Result<(), Box<Response>> {
    if snapshot.phase != QrLoginPhase::Authorized {
        return Ok(());
    }

    let _guard = state.qr_activation_lock.lock().await;
    if state.qr_provider.is_activated(&snapshot.login_id).await {
        snapshot.activated = Some(true);
        return Ok(());
    }
    if !state.qr_provider.is_authorized(&snapshot.login_id).await {
        if let Ok(Some(live)) = state.qr_provider.poll_qr_login(&snapshot.login_id).await {
            *snapshot = live;
        }
        return Err(Box::new(
            (StatusCode::CONFLICT, Json(snapshot.clone())).into_response(),
        ));
    }

    let is_static = state.registry.is_static_account(&snapshot.alias);
    let acct_cfg = state
        .registry
        .account_config_for(&snapshot.alias)
        .map_err(|err| Box::new(map_qr_err(err)))?;
    // Disconnect and drop any running backend for this alias BEFORE backing up and promoting the
    // staging session DB so RusqliteSession releases file and WAL locks on target{,-wal,-shm}.
    let had_existing = state
        .registry
        .disconnect_existing_for_reload(&snapshot.alias);

    let backups = if had_existing {
        match backup_session_files(&acct_cfg.telegram.session_db_path) {
            Ok(list) => list,
            Err(err) => {
                let _ = state.registry.add_or_reload_account(&snapshot.alias, None);
                return Err(Box::new(map_qr_err(err)));
            }
        }
    } else {
        Vec::new()
    };

    if let Err(err) = state
        .qr_provider
        .commit_authorized_session(&snapshot.login_id)
        .await
    {
        if had_existing {
            if !backups.is_empty() {
                let _ = restore_session_backups(&acct_cfg.telegram.session_db_path, &backups);
            }
            let _ = state.registry.add_or_reload_account(&snapshot.alias, None);
        }
        return Err(Box::new(map_qr_err(err)));
    }

    let entry = match state
        .registry
        .add_or_reload_account(&snapshot.alias, Some(&snapshot.display_name))
    {
        Ok(entry) => entry,
        Err(err) => {
            if had_existing {
                if !backups.is_empty() {
                    let _ = restore_session_backups(&acct_cfg.telegram.session_db_path, &backups);
                } else {
                    let _ =
                        crate::accounts::remove_session_files(&acct_cfg.telegram.session_db_path);
                }
                let _ = state.registry.add_or_reload_account(&snapshot.alias, None);
            } else if !is_static {
                let _ = crate::accounts::remove_session_files(&acct_cfg.telegram.session_db_path);
            }
            return Err(Box::new(match err.reason {
                SecurityReason::StorageError => map_storage_err(err),
                SecurityReason::InvalidInput => api_error(StatusCode::BAD_REQUEST, err.message),
                _ => api_error(StatusCode::BAD_GATEWAY, err.message),
            }));
        }
    };

    cleanup_session_backups(&backups);

    {
        let mut cache = state.dialog_cache.write().await;
        cache.remove(&snapshot.alias);
    }
    state.qr_provider.mark_activated(&snapshot.login_id).await;

    best_effort_global_audit(
        state.registry.root_storage(),
        AuditEvent::new("account_qr_authorized", "settings_api")
            .with_high_risk(true)
            .with_target_peer(entry.id.as_str())
            .with_details(json!({
                "alias": entry.id.as_str(),
                "display_name": entry.display_name,
                "is_static": state.registry.is_static_account(&entry.id),
            })),
    );

    snapshot.activated = Some(true);
    Ok(())
}

fn map_qr_err(err: SecurityError) -> Response {
    let status = match err.reason {
        SecurityReason::RateLimitExceeded => StatusCode::TOO_MANY_REQUESTS,
        SecurityReason::InvalidInput => StatusCode::BAD_REQUEST,
        SecurityReason::StorageError => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_GATEWAY,
    };
    api_error(status, err.message)
}

fn normalize_username(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_ascii_lowercase()
}

fn is_username_mismatch(
    pinned_username: Option<&str>,
    live_uname: Option<&str>,
    upstream_ok: bool,
) -> bool {
    match (pinned_username, live_uname) {
        (Some(pinned), Some(live)) => {
            let p = normalize_username(pinned);
            !p.is_empty() && !p.eq_ignore_ascii_case(live)
        }
        (Some(pinned), None) => upstream_ok && !normalize_username(pinned).is_empty(),
        (None, _) => false,
    }
}

fn infer_kind_str(peer_id: &CanonicalChatId) -> &'static str {
    if peer_id.is_supergroup_or_channel() {
        "supergroup"
    } else if peer_id.is_basic_group() {
        "basic_group"
    } else {
        "user"
    }
}

fn domain_labels(id: &str) -> (&'static str, &'static str) {
    match id {
        "status_sessions" => ("Status & Sessions", "Статус и сессии"),
        "chats_contacts" => ("Chats & Contacts", "Чаты и контакты"),
        "reading_media" => ("Reading & Media", "Чтение и медиа"),
        "sending_editing" => ("Sending & Editing", "Отправка и правка"),
        "interactive_bots" => ("Interactive & Bots", "Интерактив и боты"),
        "organization_folders" => ("Organization & Folders", "Порядок и папки"),
        "forums" => ("Forums", "Форумы"),
        "groups_moderation" => ("Groups & Moderation", "Группы и модерация"),
        "stories" => ("Stories", "Истории"),
        "stickers_boosts_calls" => ("Stickers, Boosts & Calls", "Стикеры, бусты и звонки"),
        "profile_privacy" => ("Profile & Privacy", "Профиль и приватность"),
        "business" => ("Business", "Бизнес"),
        "stars_gifts" => ("Stars & Gifts", "Stars и подарки"),
        _ => ("Other", "Другое"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use jiff::Timestamp;
    use jsonwebtoken::jwk::JwkSet;
    use serde_json::Value;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::accounts::AccountRegistry;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, OAuthConfig, SettingsAuthConfig};
    use crate::settings::{
        JwksProvider, QrLoginPhase, QrLoginProvider, QrLoginSnapshot, router_with_registry_and_jwks,
    };
    use crate::storage::{OAuthTokenPair, Storage};
    use crate::types::{
        AccountId, CanonicalChatId, Dialog, GLOBAL_ACCOUNT_ID, PeerKind, PinnedChat, SecurityError,
        SecurityReason,
    };

    struct EmptyJwksProvider;

    #[async_trait]
    impl JwksProvider for EmptyJwksProvider {
        async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
            Ok(JwkSet { keys: Vec::new() })
        }
    }

    async fn response_json(res: axum::response::Response) -> (StatusCode, Value) {
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    fn same_origin_json_req(
        method: &str,
        uri: &str,
        body: Value,
        cookie: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "localhost:8020")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = cookie {
            builder = builder.header(header::COOKIE, c);
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    fn extract_session_cookie(res: &axum::response::Response) -> Option<String> {
        res.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|raw| {
                let pair = raw.split(';').next()?.trim();
                if pair.starts_with("gramcp_session=") && !pair.ends_with('=') {
                    Some(pair.to_string())
                } else {
                    None
                }
            })
    }

    fn test_dialog(chat_id: &str, title: &str, username: Option<&str>) -> Dialog {
        Dialog {
            chat_id: CanonicalChatId::parse(chat_id).unwrap(),
            kind: PeerKind::User,
            title: title.to_string(),
            username: username.map(str::to_string),
            unread_count: 0,
            unread_mark: false,
            last_message_ts: None,
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        }
    }

    #[tokio::test]
    async fn multi_account_endpoints_isolate_accounts_and_audit_globally() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"
            hard_ceiling = ["read", "organize", "send"]
            whitelist_mode = "strict"

            [accounts.work]
            label = "Work"
            whitelist_mode = "strict"

            [accounts.personal]
            label = "Personal"
            hard_ceiling = ["read", "organize", "send", "moderate"]
            whitelist_mode = "off"
            "#,
        )
        .unwrap();
        cfg.state_db_path = dir.path().join("state/state.db");
        cfg.outbox_dir = dir.path().join("outbox");
        std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
        cfg.settings_auth = SettingsAuthConfig {
            admin_password: Some("multi-secret".to_string()),
            ..SettingsAuthConfig::default()
        };
        cfg.oauth = OAuthConfig {
            enabled: true,
            issuer: Some("https://mcp.example.com".to_string()),
            ..OAuthConfig::default()
        };

        let root_storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());

        let work_backend = Arc::new(MockBackend::new());
        work_backend.upsert_dialog(test_dialog("1001", "Work Alice", Some("work_alice")));

        let personal_backend = Arc::new(MockBackend::new());
        personal_backend.upsert_dialog(test_dialog("2001", "Personal Bob", Some("personal_bob")));

        let mut backends: HashMap<String, Arc<MockBackend>> = HashMap::new();
        backends.insert("work".to_string(), Arc::clone(&work_backend));
        backends.insert("personal".to_string(), Arc::clone(&personal_backend));

        let cfg_snapshot = cfg.clone();
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(
                cfg,
                Arc::clone(&root_storage),
                move |id, _acct_cfg| Ok(Arc::clone(backends.get(id.as_str()).unwrap())),
            )
            .unwrap(),
        );

        let now_ms = Timestamp::now().as_millisecond();
        root_storage
            .create_oauth_client(
                "client-multi-1",
                Some("Claude"),
                &["https://claude.ai/api/mcp/auth_callback".to_string()],
                now_ms,
            )
            .unwrap();
        root_storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-hash-1".to_string(),
                refresh_hash: "ref-hash-1".to_string(),
                family_id: "fam-multi-1".to_string(),
                client_id: "client-multi-1".to_string(),
                subject: "admin".to_string(),
                scope: "mcp:tools".to_string(),
                access_expires_at_ms: now_ms + 600_000,
                refresh_expires_at_ms: now_ms + 86_400_000,
                created_at_ms: now_ms,
            })
            .unwrap();

        let app = router_with_registry_and_jwks(Arc::clone(&registry), Arc::new(EmptyJwksProvider));

        // Unauthenticated probe with an unknown account alias must still fail 401 before alias lookup.
        let unauth_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state?account=nonexistent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

        // Login succeeds and records audit under __global__.
        let login_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "multi-secret" }),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie = extract_session_cookie(&login_res).unwrap();

        // Unknown or reserved __global__ alias returns 400 when authenticated.
        for bad_alias in ["nonexistent", "__global__", "bad%20alias!"] {
            let bad_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/settings/api/state?account={bad_alias}"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);
        }

        // Default state resolves to "work" and returns full accounts metadata.
        let default_state_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, work_state) = response_json(default_state_res).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(work_state["account"], "work");
        assert_eq!(work_state["default_account"], "work");
        assert_eq!(work_state["policy"]["whitelist_mode"], "strict");
        assert_eq!(
            work_state["policy"]["max_schedule_horizon_days"],
            cfg_snapshot.max_schedule_horizon_days
        );
        assert_eq!(
            work_state["policy"]["in_memory_media_max_bytes"],
            cfg_snapshot.in_memory_media_max_bytes
        );
        assert_eq!(work_state["oauth"]["clients"].as_array().unwrap().len(), 1);
        let accounts_arr = work_state["accounts"].as_array().unwrap();
        assert_eq!(accounts_arr.len(), 2);
        assert_eq!(accounts_arr[0]["alias"], "personal");
        assert_eq!(accounts_arr[0]["is_default"], false);
        assert_eq!(accounts_arr[1]["alias"], "work");
        assert_eq!(accounts_arr[1]["is_default"], true);

        // Selecting ?account=personal exposes personal's moderate hard_ceiling and whitelist_mode = off.
        let personal_state_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state?account=personal")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, personal_state) = response_json(personal_state_res).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(personal_state["account"], "personal");
        assert_eq!(personal_state["policy"]["whitelist_mode"], "off");
        let contact_tool = personal_state["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "manage_contact")
            .unwrap();
        assert_eq!(contact_tool["locked_by_ceiling"], false);

        // Tools: moderate tool succeeds on personal, rejected on work, and isolated in storage.
        let personal_tools_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "PUT",
                "/settings/api/tools?account=personal",
                serde_json::json!({ "enabled_tools": ["status", "manage_contact"] }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(personal_tools_res.status(), StatusCode::OK);

        let work_tools_bad = app
            .clone()
            .oneshot(same_origin_json_req(
                "PUT",
                "/settings/api/tools?account=work",
                serde_json::json!({ "enabled_tools": ["status", "manage_contact"] }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(work_tools_bad.status(), StatusCode::BAD_REQUEST);

        let work_storage = Arc::clone(
            registry
                .get(&AccountId::parse("work").unwrap())
                .unwrap()
                .policy
                .storage(),
        );
        let personal_storage = Arc::clone(
            registry
                .get(&AccountId::parse("personal").unwrap())
                .unwrap()
                .policy
                .storage(),
        );
        assert!(work_storage.get_enabled_tools().unwrap().is_none());
        assert_eq!(
            personal_storage.get_enabled_tools().unwrap().unwrap().len(),
            2
        );

        // Pause: toggling pause on work does not pause personal, and /state reports it per account.
        let pause_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/pause?account=work",
                serde_json::json!({ "paused": true }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(pause_res.status(), StatusCode::OK);
        assert!(work_storage.is_sending_paused().unwrap());
        assert!(!personal_storage.is_sending_paused().unwrap());

        let state_after_pause = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (_, pause_state_json) = response_json(state_after_pause).await;
        let accts = pause_state_json["accounts"].as_array().unwrap();
        assert_eq!(
            accts.iter().find(|a| a["alias"] == "work").unwrap()["sending_paused"],
            true
        );
        assert_eq!(
            accts.iter().find(|a| a["alias"] == "personal").unwrap()["sending_paused"],
            false
        );

        // Chats: replace_chats scopes to target account only.
        let put_personal_chats = app
            .clone()
            .oneshot(same_origin_json_req(
                "PUT",
                "/settings/api/chats?account=personal",
                serde_json::json!({
                    "allow_send": [{ "peer_id": "2001", "pinned_username": "personal_bob", "label": "Personal Bob" }],
                    "block_read": [{ "peer_id": "2002", "label": "Secret" }]
                }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(put_personal_chats.status(), StatusCode::OK);

        let put_work_chats = app
            .clone()
            .oneshot(same_origin_json_req(
                "PUT",
                "/settings/api/chats?account=work",
                serde_json::json!({
                    "allow_send": [{ "peer_id": "1001", "pinned_username": "work_alice", "label": "Work Alice" }],
                    "block_read": []
                }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(put_work_chats.status(), StatusCode::OK);

        assert_eq!(personal_storage.list_whitelisted_chats().unwrap().len(), 1);
        assert_eq!(personal_storage.list_blacklisted_chats().unwrap().len(), 1);
        assert_eq!(work_storage.list_whitelisted_chats().unwrap().len(), 1);
        assert_eq!(work_storage.list_blacklisted_chats().unwrap().len(), 0);

        // Dialogs & Resolve use each account's own backend.
        let personal_dialogs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/dialogs?account=personal")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, p_dlgs) = response_json(personal_dialogs_res).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(p_dlgs["whitelist_mode"], "off");
        assert!(
            p_dlgs["dialogs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["peer_id"] == "2001" && d["allow_send"] == true)
        );
        assert!(
            !p_dlgs["dialogs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["peer_id"] == "1001")
        );

        let resolve_personal = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/dialogs/resolve?account=personal",
                serde_json::json!({ "query": "@personal_bob" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        let (st, res_json) = response_json(resolve_personal).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(res_json["peer_id"], "2001");

        // Resolving @personal_bob via work backend must fail (404 DestinationMissing).
        let resolve_wrong_acct = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/dialogs/resolve?account=work",
                serde_json::json!({ "query": "@personal_bob" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(resolve_wrong_acct.status(), StatusCode::NOT_FOUND);

        // Signature override isolates per account.
        let sig_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "PUT",
                "/settings/api/signature?account=personal",
                serde_json::json!({
                    "enabled": true,
                    "text": "\n\n-- Personal Bot",
                    "opt_out_token": "[nosig]",
                    "collapse_label": "[bot]"
                }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(sig_res.status(), StatusCode::OK);
        assert!(personal_storage.get_signature_override().unwrap().is_some());
        assert!(work_storage.get_signature_override().unwrap().is_none());

        // Global OAuth revoke-all revokes from root_storage and audits under __global__.
        let revoke_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/oauth/revoke-all",
                serde_json::json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(revoke_res.status(), StatusCode::OK);
        assert_eq!(root_storage.count_active_oauth_clients().unwrap(), 0);

        // Audit: ?account=work returns work + __global__ only; ?account=all returns work + personal + __global__.
        let work_audit_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/audit?account=work&limit=50")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, work_audit_json) = response_json(work_audit_res).await;
        assert_eq!(st, StatusCode::OK);
        let work_events = work_audit_json["events"].as_array().unwrap();
        assert!(
            work_events
                .iter()
                .all(|ev| ev["account_id"] == "work" || ev["account_id"] == GLOBAL_ACCOUNT_ID)
        );
        assert!(
            work_events
                .iter()
                .any(|ev| ev["account_id"] == "work" && ev["event_type"] == "kill_switch_paused")
        );
        assert!(
            work_events
                .iter()
                .any(|ev| ev["account_id"] == GLOBAL_ACCOUNT_ID
                    && ev["event_type"] == "oauth_revoked_all")
        );
        assert!(
            !work_events
                .iter()
                .any(|ev| ev["event_type"] == "signature_updated")
        );

        let all_audit_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/audit?account=all&limit=50")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, all_audit_json) = response_json(all_audit_res).await;
        assert_eq!(st, StatusCode::OK);
        let all_events = all_audit_json["events"].as_array().unwrap();
        assert!(all_events.iter().any(|ev| ev["account_id"] == "work"));
        assert!(
            all_events
                .iter()
                .any(|ev| ev["account_id"] == "personal" && ev["event_type"] == "signature_updated")
        );
        assert!(
            all_events
                .iter()
                .any(|ev| ev["account_id"] == GLOBAL_ACCOUNT_ID
                    && ev["event_type"] == "login_success")
        );

        // Logout records audit under __global__.
        let logout_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/logout",
                serde_json::json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::OK);
        let global_records = root_storage
            .list_all_audit_events_filtered(Some("logout"), 10)
            .unwrap();
        assert_eq!(global_records.len(), 1);
        assert_eq!(global_records[0].account_id, GLOBAL_ACCOUNT_ID);
    }

    #[tokio::test]
    async fn pinned_only_whitelisted_peers_emit_no_username_mismatch_and_blank_pin_is_ignored() {
        assert!(!super::is_username_mismatch(Some("  "), None, true));
        assert!(super::is_username_mismatch(
            Some("valid_handle"),
            None,
            true
        ));
        assert!(!super::is_username_mismatch(
            Some("valid_handle"),
            None,
            false
        ));

        let dir = tempdir().unwrap();
        let mut cfg = Config::from_toml_str(
            r#"
            whitelist_mode = "strict"
            "#,
        )
        .unwrap();
        cfg.state_db_path = dir.path().join("state/state.db");
        cfg.outbox_dir = dir.path().join("outbox");
        std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
        cfg.settings_auth = SettingsAuthConfig {
            admin_password: Some("dialogs-secret".to_string()),
            ..SettingsAuthConfig::default()
        };

        let root_storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
        let backend = Arc::new(MockBackend::new());
        backend.upsert_dialog(test_dialog("1001", "Live Alice", Some("live_alice")));

        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(
                cfg,
                Arc::clone(&root_storage),
                move |_id, _acct_cfg| Ok(Arc::clone(&backend)),
            )
            .unwrap(),
        );

        let default_entry = registry.default_entry();
        let default_storage = default_entry.policy.storage();
        let now_ms = Timestamp::now().as_millisecond();
        default_storage
            .add_whitelisted_chat(
                &PinnedChat::new(CanonicalChatId::parse("2001").unwrap())
                    .with_username("pinned_offline")
                    .unwrap()
                    .with_label("Pinned Offline"),
                now_ms,
            )
            .unwrap();

        let app = router_with_registry_and_jwks(Arc::clone(&registry), Arc::new(EmptyJwksProvider));
        let login_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "dialogs-secret" }),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let cookie = extract_session_cookie(&login_res).unwrap();

        let dialogs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/dialogs?refresh=1")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, dialogs_json) = response_json(dialogs_res).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(dialogs_json["upstream_ok"], true);

        let pinned_only_row = dialogs_json["dialogs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["peer_id"] == "2001")
            .expect("pinned-only row should appear in /settings/api/dialogs");
        assert_eq!(pinned_only_row["pinned_only"], true);
        assert_eq!(pinned_only_row["username"], serde_json::Value::Null);
        assert_eq!(pinned_only_row["pinned_username"], "pinned_offline");
        assert_eq!(pinned_only_row["username_mismatch"], false);
        assert_eq!(pinned_only_row["allow_send"], true);
    }

    #[tokio::test]
    async fn qr_activation_disconnects_before_commit_and_cleans_orphan_files_on_failure() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct RecordingQrProvider {
            events: Arc<StdMutex<Vec<String>>>,
            fail_commit: AtomicBool,
            target_path: StdMutex<Option<std::path::PathBuf>>,
        }

        #[async_trait]
        impl QrLoginProvider for RecordingQrProvider {
            async fn start_qr_login(
                &self,
                alias: AccountId,
                display_name: String,
                account_cfg: Config,
            ) -> Result<QrLoginSnapshot, SecurityError> {
                *self.target_path.lock().unwrap() = Some(account_cfg.telegram.session_db_path);
                Ok(QrLoginSnapshot {
                    login_id: "qr_rec_1".to_string(),
                    alias,
                    display_name,
                    phase: QrLoginPhase::Authorized,
                    qr_svg_data_uri: None,
                    expires_at_ms: None,
                    hint: None,
                    error: None,
                    user: None,
                    activated: None,
                })
            }

            async fn poll_qr_login(
                &self,
                _login_id: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn submit_2fa_password(
                &self,
                _login_id: &str,
                _password: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn cancel_qr_login(
                &self,
                _login_id: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn cancel_for_alias(&self, _alias: &AccountId) {}

            async fn commit_authorized_session(
                &self,
                _login_id: &str,
            ) -> Result<(), SecurityError> {
                self.events.lock().unwrap().push("commit".to_string());
                if self.fail_commit.load(Ordering::SeqCst) {
                    return Err(SecurityError::new(
                        SecurityReason::StorageError,
                        "commit failed",
                    ));
                }
                if let Some(ref path) = *self.target_path.lock().unwrap() {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent).unwrap();
                    }
                    std::fs::write(path, b"promoted-db").unwrap();
                    let mut wal = path.as_os_str().to_os_string();
                    wal.push("-wal");
                    std::fs::write(wal, b"promoted-wal").unwrap();
                    let mut shm = path.as_os_str().to_os_string();
                    shm.push("-shm");
                    std::fs::write(shm, b"promoted-shm").unwrap();
                }
                Ok(())
            }

            async fn is_activated(&self, _login_id: &str) -> bool {
                false
            }

            async fn mark_activated(&self, _login_id: &str) {}
        }

        // Part 1: Re-authing an existing account runs disconnect_hook BEFORE commit_authorized_session,
        // and restores the old session if commit fails.
        let dir = tempdir().unwrap();
        let mut cfg = Config {
            state_db_path: dir.path().join("state/state.db"),
            settings_auth: SettingsAuthConfig {
                admin_password: Some("qr-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        cfg.telegram.session_db_path = dir.path().join("state/session.db");

        let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
        let events = Arc::new(StdMutex::new(Vec::new()));
        let events_hook = Arc::clone(&events);
        let fail_factory = Arc::new(AtomicBool::new(false));
        let fail_factory_cb = Arc::clone(&fail_factory);
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), move |_, _| {
                if fail_factory_cb.load(Ordering::SeqCst) {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "backend init failed",
                    ));
                }
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap()
            .with_disconnect_hook(move |_b: &MockBackend| {
                events_hook.lock().unwrap().push("disconnect".to_string());
            }),
        );
        let qr_provider = Arc::new(RecordingQrProvider {
            events: Arc::clone(&events),
            fail_commit: AtomicBool::new(false),
            target_path: StdMutex::new(None),
        });
        let app = crate::settings::router_with_registry_jwks_and_qr(
            Arc::clone(&registry),
            Arc::new(EmptyJwksProvider),
            Arc::clone(&qr_provider) as Arc<dyn QrLoginProvider>,
        );

        let login_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "qr-secret" }),
                None,
            ))
            .await
            .unwrap();
        let cookie = extract_session_cookie(&login_res).unwrap();

        let reauth_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/accounts/qr/start",
                serde_json::json!({ "alias": "default" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(reauth_res.status(), StatusCode::OK);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["disconnect".to_string(), "commit".to_string()]
        );
        assert!(registry.get(&AccountId::default_account()).is_some());

        // When commit fails on an existing account, disconnect runs first and old account is re-opened.
        events.lock().unwrap().clear();
        qr_provider.fail_commit.store(true, Ordering::SeqCst);
        let failed_commit_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/accounts/qr/start",
                serde_json::json!({ "alias": "default" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(
            failed_commit_res.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["disconnect".to_string(), "commit".to_string()]
        );
        assert!(registry.get(&AccountId::default_account()).is_some());

        // Part 2: New dynamic alias whose add_or_reload_account fails cleans up orphan promoted files.
        qr_provider.fail_commit.store(false, Ordering::SeqCst);
        fail_factory.store(true, Ordering::SeqCst);
        let dyn_fail_res = app
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/accounts/qr/start",
                serde_json::json!({ "alias": "orphan_dyn", "display_name": "Orphan" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(dyn_fail_res.status(), StatusCode::BAD_GATEWAY);
        let orphan_db = dir.path().join("state/session_orphan_dyn.db");
        let orphan_wal = dir.path().join("state/session_orphan_dyn.db-wal");
        let orphan_shm = dir.path().join("state/session_orphan_dyn.db-shm");
        assert!(!orphan_db.exists());
        assert!(!orphan_wal.exists());
        assert!(!orphan_shm.exists());
        assert!(
            registry
                .get(&AccountId::parse("orphan_dyn").unwrap())
                .is_none()
        );
    }

    #[tokio::test]
    async fn qr_reauth_restores_default_account_and_session_backup_on_reload_failure() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct BackupTestQrProvider {
            fail_commit: AtomicBool,
            target_path: StdMutex<Option<std::path::PathBuf>>,
        }

        #[async_trait]
        impl QrLoginProvider for BackupTestQrProvider {
            async fn start_qr_login(
                &self,
                alias: AccountId,
                display_name: String,
                account_cfg: Config,
            ) -> Result<QrLoginSnapshot, SecurityError> {
                *self.target_path.lock().unwrap() = Some(account_cfg.telegram.session_db_path);
                Ok(QrLoginSnapshot {
                    login_id: "qr_bak_1".to_string(),
                    alias,
                    display_name,
                    phase: QrLoginPhase::Authorized,
                    qr_svg_data_uri: None,
                    expires_at_ms: None,
                    hint: None,
                    error: None,
                    user: None,
                    activated: None,
                })
            }

            async fn poll_qr_login(
                &self,
                _login_id: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn submit_2fa_password(
                &self,
                _login_id: &str,
                _password: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn cancel_qr_login(
                &self,
                _login_id: &str,
            ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
                Ok(None)
            }

            async fn cancel_for_alias(&self, _alias: &AccountId) {}

            async fn commit_authorized_session(
                &self,
                _login_id: &str,
            ) -> Result<(), SecurityError> {
                let target = self.target_path.lock().unwrap().clone().unwrap();
                // Simulate partial/destructive WAL cleanup before failure when fail_commit is set.
                let mut wal = target.as_os_str().to_os_string();
                wal.push("-wal");
                let _ = std::fs::remove_file(&wal);
                if self.fail_commit.load(Ordering::SeqCst) {
                    return Err(SecurityError::new(
                        SecurityReason::StorageError,
                        "commit failed after wal removal",
                    ));
                }
                std::fs::write(&target, b"promoted-bad-db").unwrap();
                std::fs::write(&wal, b"promoted-bad-wal").unwrap();
                let mut shm = target.as_os_str().to_os_string();
                shm.push("-shm");
                std::fs::write(&shm, b"promoted-bad-shm").unwrap();
                Ok(())
            }

            async fn is_activated(&self, _login_id: &str) -> bool {
                false
            }

            async fn mark_activated(&self, _login_id: &str) {}
        }

        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let session_path = state_dir.join("session.db");
        let wal_path = state_dir.join("session.db-wal");
        let shm_path = state_dir.join("session.db-shm");
        std::fs::write(&session_path, b"original-db").unwrap();
        std::fs::write(&wal_path, b"original-wal").unwrap();
        std::fs::write(&shm_path, b"original-shm").unwrap();

        let mut cfg = Config {
            state_db_path: state_dir.join("state.db"),
            settings_auth: SettingsAuthConfig {
                admin_password: Some("qr-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        cfg.telegram.session_db_path = session_path.clone();

        let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, acct_cfg| {
                if std::fs::read(&acct_cfg.telegram.session_db_path)
                    .is_ok_and(|bytes| bytes == b"promoted-bad-db")
                {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "promoted session rejected",
                    ));
                }
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );
        let qr_provider = Arc::new(BackupTestQrProvider {
            fail_commit: AtomicBool::new(true),
            target_path: StdMutex::new(None),
        });
        let app = crate::settings::router_with_registry_jwks_and_qr(
            Arc::clone(&registry),
            Arc::new(EmptyJwksProvider),
            Arc::clone(&qr_provider) as Arc<dyn QrLoginProvider>,
        );

        let login_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "qr-secret" }),
                None,
            ))
            .await
            .unwrap();
        let cookie = extract_session_cookie(&login_res).unwrap();

        // 1. Commit failure restores WAL/SHM/DB from backup and restores default_account.
        let commit_err_res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/accounts/qr/start",
                serde_json::json!({ "alias": "default" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(commit_err_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read(&session_path).unwrap(), b"original-db");
        assert_eq!(std::fs::read(&wal_path).unwrap(), b"original-wal");
        assert_eq!(std::fs::read(&shm_path).unwrap(), b"original-shm");
        assert!(registry.try_default_entry().is_ok());

        // 2. Post-commit reload failure rolls back promoted files and restores default_account.
        qr_provider.fail_commit.store(false, Ordering::SeqCst);
        let reload_err_res = app
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/accounts/qr/start",
                serde_json::json!({ "alias": "default" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(reload_err_res.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(std::fs::read(&session_path).unwrap(), b"original-db");
        assert_eq!(std::fs::read(&wal_path).unwrap(), b"original-wal");
        assert_eq!(std::fs::read(&shm_path).unwrap(), b"original-shm");
        assert!(registry.try_default_entry().is_ok());

        let leftovers: Vec<_> = std::fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".qr-bak-"))
            .collect();
        assert!(leftovers.is_empty(), "backup files should be cleaned up");
    }
}
