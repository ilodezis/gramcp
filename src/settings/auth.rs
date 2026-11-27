use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::Argon2;
use argon2::password_hash::{PasswordVerifier, phc::PasswordHash};
use async_trait::async_trait;
use axum::Json;
use axum::http::{HeaderMap, HeaderName, Method, StatusCode, header};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{Config, IpCidr, SettingsAuthConfig};
use crate::storage::Storage;
use crate::types::SecurityError;

type HmacSha256 = Hmac<Sha256>;

/// Cookie name storing the HMAC-SHA256 signed settings session token.
pub const SESSION_COOKIE_NAME: &str = "gramcp_session";

const SESSION_TTL_SECS: i64 = 12 * 3600;
const LOCKOUT_MAX_FAILURES: usize = 5;
const LOCKOUT_WINDOW_SECS: i64 = 10 * 60;
const MAX_LOCKOUT_BUCKETS: usize = 4096;
const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_ARGON2_CONCURRENCY: usize = 4;
const ARGON2_ACQUIRE_TIMEOUT_MS: u64 = 2_000;
const JWKS_CACHE_TTL_SECS: i64 = 300;
const JWKS_MIN_REFETCH_INTERVAL_SECS: i64 = 60;
const JWKS_EMPTY_RETRY_INTERVAL_SECS: i64 = 5;

/// Returns whether a JWKS fetch may start now, given the previous attempt time
/// and whether a valid cached key set already exists.
///
/// When cached keys exist, unknown `kid` rotation refetches are throttled to 60s
/// so forged headers cannot trigger outbound traffic per request. When the cache
/// is still empty after a cold-start or transient network error, a shorter 5s
/// backoff avoids locking out valid logins for a full minute.
fn jwks_refetch_allowed(last_attempt_at: Option<i64>, has_cached: bool, now: i64) -> bool {
    let min_interval = if has_cached {
        JWKS_MIN_REFETCH_INTERVAL_SECS
    } else {
        JWKS_EMPTY_RETRY_INTERVAL_SECS
    };
    match last_attempt_at {
        None => true,
        Some(last) => now.saturating_sub(last) >= min_interval,
    }
}

/// Authenticated settings principal returned by one of the active auth adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub mode: &'static str,
    pub user: Option<String>,
}

/// Provider trait for fetching Cloudflare Access JWKS key sets.
#[async_trait]
pub trait JwksProvider: Send + Sync {
    async fn fetch_jwks(&self, team_domain: &str) -> Result<JwkSet, String>;
}

/// Live HTTP JWKS fetcher backed by `reqwest`.
#[derive(Debug, Clone)]
pub struct ReqwestJwksProvider {
    client: reqwest::Client,
}

impl Default for ReqwestJwksProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestJwksProvider {
    /// Builds an HTTP client configured with explicit timeouts and no redirects for JWKS retrieval.
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }
}

#[async_trait]
impl JwksProvider for ReqwestJwksProvider {
    async fn fetch_jwks(&self, team_domain: &str) -> Result<JwkSet, String> {
        let host = normalize_cf_team_host(team_domain)?;
        let url = format!("https://{host}/cdn-cgi/access/certs");
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|err| format!("failed to fetch JWKS from {host}: {err}"))?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
        }
        resp.json::<JwkSet>()
            .await
            .map_err(|err| format!("invalid JWKS JSON from {host}: {err}"))
    }
}

#[derive(Debug, Default)]
struct LockoutBucket {
    failures: Vec<i64>,
    in_flight: usize,
    locked_until: Option<i64>,
    lockout_audited: bool,
    last_seen: i64,
}

impl LockoutBucket {
    fn is_active(&self, now: i64) -> bool {
        self.in_flight > 0
            || self.locked_until.is_some_and(|until| now < until)
            || self
                .failures
                .iter()
                .any(|ts| now.saturating_sub(*ts) < LOCKOUT_WINDOW_SECS)
    }
}

/// Frees one slot in a full lockout table by dropping the least-recently-seen bucket that has no
/// in-flight attempt, preferring buckets that are not currently locked out. Returns false only when
/// every bucket has an attempt in flight, in which case the caller must fail closed.
///
/// Brute-force protection stays intact for the evicted key's owner only in the sense that its
/// counters reset; an attacker needs one distinct key per five guesses to exploit that, and the
/// Argon2 semaphore bounds how fast distinct keys can be filled in the first place.
fn evict_lockout_bucket(map: &mut HashMap<String, LockoutBucket>, now: i64) -> bool {
    let victim = map
        .iter()
        .filter(|(_, b)| b.in_flight == 0)
        .min_by_key(|(_, b)| {
            let locked = b.locked_until.is_some_and(|until| now < until);
            (locked, b.last_seen)
        })
        .map(|(key, _)| key.clone());
    match victim {
        Some(key) => {
            map.remove(&key);
            true
        }
        None => false,
    }
}

#[derive(Debug, Clone)]
struct CachedJwks {
    jwks: JwkSet,
    fetched_at: i64,
}

/// Cloudflare Access JWKS cache plus the time of the last fetch attempt (success or failure).
#[derive(Debug, Default)]
struct JwksCacheState {
    cached: Option<CachedJwks>,
    last_attempt_at: Option<i64>,
}

impl JwksCacheState {
    fn has_fresh_cache(&self, now: i64) -> bool {
        self.cached
            .as_ref()
            .is_some_and(|cached| now.saturating_sub(cached.fetched_at) < JWKS_CACHE_TTL_SECS)
    }

    fn fresh_key(&self, kid: &str, now: i64) -> Option<jsonwebtoken::jwk::Jwk> {
        self.cached
            .as_ref()
            .filter(|cached| now.saturating_sub(cached.fetched_at) < JWKS_CACHE_TTL_SECS)
            .and_then(|cached| cached.jwks.find(kid).cloned())
    }
}

#[derive(Debug, Deserialize)]
struct CfAccessClaims {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    sub: Option<String>,
}

enum BearerCandidateCheck {
    Matched,
    CheckStorageHashes(Vec<String>),
}

/// Composable authentication, lockout, session cookie, and CSRF guard for `/settings`.
pub struct SettingsAuth {
    config: SettingsAuthConfig,
    mcp_bearer_token: Option<String>,
    extra_mcp_bearer_tokens: Vec<String>,
    secure_cookies: bool,
    trusted_proxy_cidrs: Vec<IpCidr>,
    cf_connecting_ip_trusted_cidrs: Vec<IpCidr>,
    storage: Option<Arc<Storage>>,
    cookie_key: [u8; 32],
    fallback_session_epoch: AtomicU64,
    lockouts: Arc<Mutex<HashMap<String, LockoutBucket>>>,
    argon2_semaphore: Arc<Semaphore>,
    jwks_provider: Arc<dyn JwksProvider>,
    jwks_cache: RwLock<JwksCacheState>,
    jwks_refresh_lock: AsyncMutex<()>,
}

impl SettingsAuth {
    /// Initializes settings authentication adapters and session signing keys.
    pub fn new(
        config: SettingsAuthConfig,
        mcp_bearer_token: Option<String>,
        jwks_provider: Arc<dyn JwksProvider>,
    ) -> Self {
        let base_key: [u8; 32] = match config.cookie_secret.as_deref() {
            Some(secret) if !secret.trim().is_empty() => Sha256::digest(secret.as_bytes()).into(),
            _ => {
                let mut key = [0u8; 32];
                key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
                key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
                key
            }
        };

        // Mix password credential digests into the cookie key so password rotation
        // immediately invalidates prior sessions even with a static cookie_secret.
        let mut key_hasher = Sha256::new();
        key_hasher.update(b"gramcp-settings-cookie-key-v1\0");
        key_hasher.update(base_key);
        if let Some(hash) = config
            .admin_password_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            key_hasher.update(b"\0hash\0");
            key_hasher.update(hash.as_bytes());
        }
        if let Some(plain) = config
            .admin_password
            .as_deref()
            .filter(|p| !p.trim().is_empty())
        {
            key_hasher.update(b"\0plain\0");
            key_hasher.update(Sha256::digest(plain.as_bytes()));
        }
        let cookie_key: [u8; 32] = key_hasher.finalize().into();
        let trusted_proxy_cidrs = config
            .trusted_proxy_cidrs
            .iter()
            .filter_map(|raw| IpCidr::parse(raw).ok())
            .collect();

        let cf_connecting_ip_trusted_cidrs = config
            .cf_connecting_ip_trusted_cidrs
            .iter()
            .filter_map(|raw| IpCidr::parse(raw).ok())
            .collect();

        Self {
            config,
            mcp_bearer_token,
            extra_mcp_bearer_tokens: Vec::new(),
            secure_cookies: false,
            trusted_proxy_cidrs,
            cf_connecting_ip_trusted_cidrs,
            storage: None,
            cookie_key,
            fallback_session_epoch: AtomicU64::new(0),
            lockouts: Arc::new(Mutex::new(HashMap::new())),
            argon2_semaphore: Arc::new(Semaphore::new(MAX_ARGON2_CONCURRENCY)),
            jwks_provider,
            jwks_cache: RwLock::new(JwksCacheState::default()),
            jwks_refresh_lock: AsyncMutex::new(()),
        }
    }

    /// Attaches SQLite `Storage` for OAuth access token isolation checks.
    pub fn with_storage(mut self, storage: Arc<Storage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Configures whether issued session cookies always emit the `Secure` attribute.
    pub fn with_secure_cookies(mut self, secure_cookies: bool) -> Self {
        self.secure_cookies = secure_cookies;
        self
    }

    /// Registers additional MCP bearer tokens (e.g. per-account tokens) to reject on `/settings*`.
    pub fn with_extra_mcp_bearer_tokens(mut self, tokens: Vec<String>) -> Self {
        self.extra_mcp_bearer_tokens = tokens;
        self
    }

    /// Constructs `SettingsAuth` from full `Config`, deriving `Secure` cookies from `oauth.issuer`
    /// and collecting root plus all per-account MCP bearer tokens.
    pub fn from_app_config(
        config: &Config,
        storage: Arc<Storage>,
        jwks_provider: Arc<dyn JwksProvider>,
    ) -> Self {
        let secure_cookies = config
            .oauth
            .issuer
            .as_deref()
            .is_some_and(|iss| iss.trim().to_ascii_lowercase().starts_with("https://"));
        Self::new(
            config.settings_auth.clone(),
            config.bearer_token.clone(),
            jwks_provider,
        )
        .with_storage(storage)
        .with_secure_cookies(secure_cookies)
        .with_extra_mcp_bearer_tokens(config.account_bearer_tokens())
    }

    /// Returns true if at least one `/settings` authentication adapter is configured.
    pub fn is_configured(&self) -> bool {
        self.config.is_any_adapter_configured()
    }

    /// Returns true when password login is enabled.
    pub fn has_password_adapter(&self) -> bool {
        self.config
            .admin_password
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            || self
                .config
                .admin_password_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty())
    }

    /// Returns true when Cloudflare Access JWT verification is configured.
    pub fn has_cf_access_adapter(&self) -> bool {
        self.config
            .cf_team_domain
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty())
            && self
                .config
                .cf_aud
                .as_deref()
                .is_some_and(|a| !a.trim().is_empty())
    }

    /// Returns true when trusted proxy header authentication is configured.
    pub fn has_proxy_header_adapter(&self) -> bool {
        self.config.is_trusted_proxy_adapter_configured()
    }

    /// Returns the 32-byte HMAC signing key used for session cookies and consent CSRF tokens.
    pub fn cookie_signing_key(&self) -> &[u8; 32] {
        &self.cookie_key
    }

    /// Returns true when the incoming request carries the MCP HTTP bearer token or an OAuth access token.
    /// Both MCP bearer tokens and OAuth tokens MUST ALWAYS be rejected on `/settings*` with HTTP 403.
    pub fn is_mcp_bearer_token(&self, headers: &HeaderMap) -> bool {
        let hashes = match self.check_static_mcp_bearer_tokens(headers) {
            BearerCandidateCheck::Matched => return true,
            BearerCandidateCheck::CheckStorageHashes(hashes) => hashes,
        };
        if hashes.is_empty() {
            return false;
        }
        let Some(ref storage) = self.storage else {
            return false;
        };
        let now_ms = Timestamp::now().as_millisecond();
        hashes
            .iter()
            .any(|hash| matches!(storage.verify_oauth_access_token(hash, now_ms), Ok(Some(_))))
    }

    /// Async counterpart to [`Self::is_mcp_bearer_token`] that offloads OAuth SQLite token lookups
    /// onto Tokio's blocking pool while still resolving static tokens and `gramcp_at_` prefixes inline.
    pub async fn is_mcp_bearer_token_async(&self, headers: &HeaderMap) -> bool {
        let hashes = match self.check_static_mcp_bearer_tokens(headers) {
            BearerCandidateCheck::Matched => return true,
            BearerCandidateCheck::CheckStorageHashes(hashes) => hashes,
        };
        if hashes.is_empty() {
            return false;
        }
        let Some(ref storage) = self.storage else {
            return false;
        };
        let now_ms = Timestamp::now().as_millisecond();
        storage
            .run_blocking(move |storage| {
                Ok(hashes.iter().any(|hash| {
                    matches!(storage.verify_oauth_access_token(hash, now_ms), Ok(Some(_)))
                }))
            })
            .await
            .unwrap_or(false)
    }

    fn check_static_mcp_bearer_tokens(&self, headers: &HeaderMap) -> BearerCandidateCheck {
        let mut hashes_to_check = Vec::new();
        for header_val in headers.get_all(header::AUTHORIZATION) {
            let Ok(auth_val) = header_val.to_str() else {
                continue;
            };
            let trimmed = auth_val.trim();
            if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                let candidate = trimmed[7..].trim();
                let candidate_digest = Sha256::digest(candidate.as_bytes());
                let mut matched = Choice::from(0u8);
                if let Some(expected) = self.mcp_bearer_token.as_deref().map(str::trim)
                    && expected.chars().count() >= 32
                {
                    let expected_digest = Sha256::digest(expected.as_bytes());
                    matched |= expected_digest
                        .as_slice()
                        .ct_eq(candidate_digest.as_slice());
                }
                for extra in &self.extra_mcp_bearer_tokens {
                    let expected = extra.trim();
                    if expected.chars().count() >= 32 {
                        let expected_digest = Sha256::digest(expected.as_bytes());
                        matched |= expected_digest
                            .as_slice()
                            .ct_eq(candidate_digest.as_slice());
                    }
                }
                if bool::from(matched)
                    || candidate.starts_with("gramcp_at_")
                    || candidate.starts_with("gramcp_rt_")
                {
                    return BearerCandidateCheck::Matched;
                }
                if !candidate.is_empty() {
                    hashes_to_check.push(hex::encode(candidate_digest));
                }
            }
        }
        BearerCandidateCheck::CheckStorageHashes(hashes_to_check)
    }

    fn matches_trusted_proxy_cidr(&self, ip: IpAddr) -> bool {
        self.trusted_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
    }

    fn is_trusted_proxy_ip(&self, ip: IpAddr) -> bool {
        self.matches_trusted_proxy_cidr(ip)
            || (is_loopback_ip(ip)
                && (self.has_proxy_header_adapter() || self.has_cf_access_adapter()))
    }

    /// Derives a rate-limit / lockout key for the incoming client socket without trusting
    /// spoofed forwarding headers from untrusted peers.
    pub fn client_ip_bucket_key(
        &self,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> String {
        let Some(addr) = peer_addr else {
            return "default".to_string();
        };
        let peer_ip = addr.ip();
        if !self.is_trusted_proxy_ip(peer_ip) {
            return format!("peer:{}", format_bucket_ip(peer_ip));
        }

        if let Some(ip) = self.trusted_cf_connecting_ip(headers, peer_ip) {
            return format!("forwarded:{}", format_bucket_ip(ip));
        }

        if let Some(ip) = self.extract_rightmost_untrusted_forwarded_ip(headers) {
            return format!("forwarded:{}", format_bucket_ip(ip));
        }

        if let SingleHeader::Present(real_ip) =
            read_single_header(headers, &HeaderName::from_static("x-real-ip"))
            && let Ok(ip) = real_ip.parse::<IpAddr>()
        {
            return format!("forwarded:{}", format_bucket_ip(ip));
        }

        format!("peer:{}", format_bucket_ip(peer_ip))
    }

    /// Returns the `CF-Connecting-IP` client address only when the hop that handed the request to our
    /// trusted proxy (rightmost untrusted `X-Forwarded-For` entry, or the peer itself when no proxy hop
    /// is recorded) lies inside `cf_connecting_ip_trusted_cidrs`. Any other hop could have forged the
    /// header, and a pass-through reverse proxy would deliver it unchanged.
    fn trusted_cf_connecting_ip(&self, headers: &HeaderMap, peer_ip: IpAddr) -> Option<IpAddr> {
        if self.cf_connecting_ip_trusted_cidrs.is_empty() {
            return None;
        }
        let upstream_hop = self
            .extract_rightmost_untrusted_forwarded_ip(headers)
            .unwrap_or(peer_ip);
        if !self
            .cf_connecting_ip_trusted_cidrs
            .iter()
            .any(|cidr| cidr.contains(upstream_hop))
        {
            return None;
        }
        match read_single_header(headers, &HeaderName::from_static("cf-connecting-ip")) {
            SingleHeader::Present(raw) => raw.parse::<IpAddr>().ok(),
            _ => None,
        }
    }

    fn extract_rightmost_untrusted_forwarded_ip(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut fallback_trusted: Option<IpAddr> = None;
        for header_val in headers.get_all("x-forwarded-for").iter().rev() {
            let Ok(raw) = header_val.to_str() else {
                continue;
            };
            for token in raw.rsplit(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(ip) = trimmed.parse::<IpAddr>() else {
                    return fallback_trusted;
                };
                if !self.is_trusted_proxy_ip(ip) {
                    return Some(ip);
                }
                if fallback_trusted.is_none() {
                    fallback_trusted = Some(ip);
                }
            }
        }
        fallback_trusted
    }

    /// Revokes all issued session cookies by incrementing the monotonic session epoch.
    pub fn revoke_sessions(&self) -> Result<u64, SecurityError> {
        let fallback_next = self
            .fallback_session_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if let Some(ref storage) = self.storage {
            storage.bump_session_epoch()
        } else {
            Ok(fallback_next)
        }
    }

    /// Asynchronously revokes all issued session cookies by bumping the monotonic session epoch
    /// on Tokio's blocking pool.
    pub async fn revoke_sessions_async(&self) -> Result<u64, SecurityError> {
        let fallback_next = self
            .fallback_session_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if let Some(ref storage) = self.storage {
            storage.run_blocking(|s| s.bump_session_epoch()).await
        } else {
            Ok(fallback_next)
        }
    }

    async fn current_session_epoch_async(&self) -> Result<u64, SecurityError> {
        if let Some(ref storage) = self.storage {
            storage.run_blocking(|s| s.get_session_epoch()).await
        } else {
            Ok(self.fallback_session_epoch.load(Ordering::Acquire))
        }
    }

    /// Verifies password login credentials with brute-force lockout (5 failures / 10 min -> 429).
    pub async fn verify_password_login(
        &self,
        password: &str,
        peer_addr: Option<SocketAddr>,
    ) -> Result<String, LoginFailure> {
        match self
            .verify_password_login_for_request(password, peer_addr, &HeaderMap::new())
            .await
        {
            LoginOutcome::Success { token } => Ok(token),
            LoginOutcome::PasswordDisabled | LoginOutcome::InvalidCredentials => {
                Err(LoginFailure::InvalidCredentials)
            }
            LoginOutcome::LockedOut {
                retry_after_secs, ..
            } => Err(LoginFailure::LockedOut { retry_after_secs }),
        }
    }

    /// Verifies password login credentials for an HTTP request, reserving lockout budget BEFORE
    /// running Argon2id in a detached task behind a bounded semaphore and isolating loopback-proxied
    /// client IP buckets.
    pub(crate) async fn verify_password_login_for_request(
        &self,
        password: &str,
        peer_addr: Option<SocketAddr>,
        headers: &HeaderMap,
    ) -> LoginOutcome {
        if !self.has_password_adapter() {
            return LoginOutcome::PasswordDisabled;
        }

        // Oversized passwords can never be valid and cost no Argon2 work, so they are rejected
        // before the lockout table is touched: they must not count as failures, otherwise a
        // free request would lock out every client sharing the source bucket.
        if password.len() > MAX_PASSWORD_BYTES {
            return LoginOutcome::InvalidCredentials;
        }

        let client_key = self.client_ip_bucket_key(headers, peer_addr);
        let now = Timestamp::now().as_second();

        {
            let mut map = self.lockouts.lock().unwrap_or_else(|p| p.into_inner());
            map.retain(|_, b| b.is_active(now));
            if !map.contains_key(&client_key)
                && map.len() >= MAX_LOCKOUT_BUCKETS
                && !evict_lockout_bucket(&mut map, now)
            {
                return LoginOutcome::LockedOut {
                    retry_after_secs: 60,
                    emit_audit: false,
                };
            }

            let bucket = map.entry(client_key.clone()).or_default();
            bucket.last_seen = now;
            if let Some(until) = bucket.locked_until {
                if now < until {
                    let remaining = u64::try_from(until - now).unwrap_or(1).max(1);
                    let emit_audit = !bucket.lockout_audited;
                    bucket.lockout_audited = true;
                    return LoginOutcome::LockedOut {
                        retry_after_secs: remaining,
                        emit_audit,
                    };
                }
                bucket.locked_until = None;
                bucket.failures.clear();
                bucket.lockout_audited = false;
            }

            bucket
                .failures
                .retain(|ts| now.saturating_sub(*ts) < LOCKOUT_WINDOW_SECS);
            if bucket.failures.len() + bucket.in_flight >= LOCKOUT_MAX_FAILURES {
                let emit_audit = !bucket.lockout_audited;
                bucket.lockout_audited = true;
                return LoginOutcome::LockedOut {
                    retry_after_secs: u64::try_from(LOCKOUT_WINDOW_SECS).unwrap_or(600),
                    emit_audit,
                };
            }

            bucket.in_flight += 1;
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let lockouts = Arc::clone(&self.lockouts);
        let semaphore = Arc::clone(&self.argon2_semaphore);
        let client_key_task = client_key;
        let hash_cfg = self.config.admin_password_hash.clone().map(Zeroizing::new);
        let plain_cfg = self.config.admin_password.clone().map(Zeroizing::new);
        let candidate = Zeroizing::new(password.to_string());

        tokio::spawn(async move {
            let mut slot_guard = LockoutSlotGuard {
                lockouts: Arc::clone(&lockouts),
                client_key: client_key_task.clone(),
                armed: true,
            };

            let Ok(permit) = tokio::time::timeout(
                Duration::from_millis(ARGON2_ACQUIRE_TIMEOUT_MS),
                semaphore.acquire_owned(),
            )
            .await
            else {
                let _ = tx.send(Err(5));
                return;
            };
            let Ok(permit) = permit else {
                let _ = tx.send(Err(5));
                return;
            };

            let matched = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                verify_password_secret(
                    hash_cfg.as_deref().map(String::as_str),
                    plain_cfg.as_deref().map(String::as_str),
                    &candidate,
                )
            })
            .await
            .unwrap_or(false);

            slot_guard.armed = false;
            let finish_now = Timestamp::now().as_second();
            if matched {
                let mut map = lockouts.lock().unwrap_or_else(|p| p.into_inner());
                map.remove(&client_key_task);
            } else {
                let mut map = lockouts.lock().unwrap_or_else(|p| p.into_inner());
                let bucket = map.entry(client_key_task).or_default();
                bucket.in_flight = bucket.in_flight.saturating_sub(1);
                bucket
                    .failures
                    .retain(|ts| finish_now.saturating_sub(*ts) < LOCKOUT_WINDOW_SECS);
                bucket.failures.push(finish_now);
                bucket.last_seen = finish_now;
                if bucket.failures.len() >= LOCKOUT_MAX_FAILURES {
                    bucket.locked_until = Some(finish_now + LOCKOUT_WINDOW_SECS);
                }
            }
            let _ = tx.send(Ok(matched));
        });

        match rx.await {
            Ok(Ok(true)) => match self
                .issue_session_token_async(Timestamp::now().as_second())
                .await
            {
                Ok(token) => LoginOutcome::Success { token },
                Err(_) => LoginOutcome::InvalidCredentials,
            },
            Ok(Ok(false)) | Err(_) => LoginOutcome::InvalidCredentials,
            Ok(Err(retry_after_secs)) => LoginOutcome::LockedOut {
                retry_after_secs,
                emit_audit: false,
            },
        }
    }

    /// Formats a `Set-Cookie` header value storing a signed `HttpOnly; SameSite=Strict` session token.
    pub fn session_set_cookie_header(&self, token: &str) -> String {
        self.format_session_cookie(token, self.secure_cookies)
    }

    fn is_https_request(&self, headers: &HeaderMap, peer_addr: Option<SocketAddr>) -> bool {
        let forwarded_https = peer_addr.is_some_and(|addr| self.is_trusted_proxy_ip(addr.ip()))
            && matches!(
                read_single_header(headers, &HeaderName::from_static("x-forwarded-proto")),
                SingleHeader::Present(proto) if proto.eq_ignore_ascii_case("https")
            );
        self.secure_cookies || forwarded_https
    }

    /// Formats a `Set-Cookie` header value adding `; Secure` when `secure_cookies` is true
    /// or a trusted proxy reports `X-Forwarded-Proto: https`.
    pub fn session_set_cookie_header_for_request(
        &self,
        token: &str,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> String {
        self.format_session_cookie(token, self.is_https_request(headers, peer_addr))
    }

    fn format_session_cookie(&self, token: &str, secure: bool) -> String {
        if secure {
            format!(
                "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age={SESSION_TTL_SECS}"
            )
        } else {
            format!(
                "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}"
            )
        }
    }

    /// Formats a `Set-Cookie` header value clearing the session cookie.
    pub fn clear_session_cookie_header(&self) -> String {
        format_clear_session_cookie(self.secure_cookies)
    }

    /// Formats a `Set-Cookie` header value clearing the session cookie, preserving `; Secure`
    /// when cleared over a trusted HTTPS reverse proxy.
    pub fn clear_session_cookie_header_for_request(
        &self,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> String {
        format_clear_session_cookie(self.is_https_request(headers, peer_addr))
    }

    /// Authenticates an incoming `/settings/api/*` request across all configured adapters.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> Result<AuthenticatedUser, (StatusCode, Json<Value>)> {
        if self.has_password_adapter()
            && let Some(cookie_token) = extract_cookie(headers, SESSION_COOKIE_NAME)
            && self
                .verify_session_token_async(&cookie_token, Timestamp::now().as_second())
                .await
        {
            return Ok(AuthenticatedUser {
                mode: "password",
                user: Some("admin".to_string()),
            });
        }

        if self.has_cf_access_adapter() {
            match read_single_header(headers, &HeaderName::from_static("cf-access-jwt-assertion")) {
                SingleHeader::Ambiguous => {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "unauthorized" })),
                    ));
                }
                SingleHeader::Present(jwt) => {
                    if let Ok(user) = self.verify_cf_access_jwt(jwt).await {
                        return Ok(AuthenticatedUser {
                            mode: "cloudflare_access",
                            user,
                        });
                    }
                }
                SingleHeader::Absent => {}
            }
        }

        if self.has_proxy_header_adapter()
            && let Some(user) = self.verify_trusted_proxy_header(headers, peer_addr)
        {
            return Ok(AuthenticatedUser {
                mode: "proxy_header",
                user: Some(user),
            });
        }

        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        ))
    }

    async fn issue_session_token_async(&self, now_secs: i64) -> Result<String, SecurityError> {
        let epoch = self.current_session_epoch_async().await?;
        Ok(self.format_signed_session_token(epoch, now_secs))
    }

    fn format_signed_session_token(&self, epoch: u64, now_secs: i64) -> String {
        let expires = now_secs + SESSION_TTL_SECS;
        let nonce = hex::encode(Uuid::new_v4().as_bytes());
        let payload = format!("{epoch}.{now_secs}.{expires}.{nonce}");
        let mut mac =
            HmacSha256::new_from_slice(&self.cookie_key).expect("HMAC key accepts 32 bytes");
        mac.update(payload.as_bytes());
        let sig_hex = hex::encode(mac.finalize().into_bytes());
        format!("{payload}.{sig_hex}")
    }

    fn verify_session_token_signature(&self, token: &str, now_secs: i64) -> Option<u64> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 5 {
            return None;
        }
        let (Ok(epoch), Ok(issued), Ok(expires), nonce, sig_hex) = (
            parts[0].parse::<u64>(),
            parts[1].parse::<i64>(),
            parts[2].parse::<i64>(),
            parts[3],
            parts[4],
        ) else {
            return None;
        };
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if issued > now_secs + 60 || now_secs > expires {
            return None;
        }
        let sig_bytes = hex::decode(sig_hex).ok()?;
        let payload = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
        let mut mac = HmacSha256::new_from_slice(&self.cookie_key).ok()?;
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig_bytes).ok()?;
        Some(epoch)
    }

    async fn verify_session_token_async(&self, token: &str, now_secs: i64) -> bool {
        let Some(epoch) = self.verify_session_token_signature(token, now_secs) else {
            return false;
        };
        matches!(self.current_session_epoch_async().await, Ok(current) if current == epoch)
    }

    fn verify_trusted_proxy_header(
        &self,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> Option<String> {
        let addr = peer_addr?;
        if !is_loopback_ip(addr.ip()) {
            return None;
        }
        let header_name_str = self.config.trusted_proxy_header.as_deref()?.trim();
        let header_name = HeaderName::from_bytes(header_name_str.as_bytes()).ok()?;
        let SingleHeader::Present(user_val) = read_single_header(headers, &header_name) else {
            return None;
        };
        let allowed = self
            .config
            .trusted_proxy_users
            .iter()
            .any(|u| u.trim().eq_ignore_ascii_case(user_val));
        if allowed {
            Some(user_val.to_string())
        } else {
            None
        }
    }

    async fn verify_cf_access_jwt(&self, jwt: &str) -> Result<Option<String>, ()> {
        let team_domain = self.config.cf_team_domain.as_deref().ok_or(())?;
        let aud = self.config.cf_aud.as_deref().ok_or(())?.trim();
        let team_host = normalize_cf_team_host(team_domain).map_err(|_| ())?;

        let header = decode_header(jwt).map_err(|_| ())?;
        if header.alg != Algorithm::RS256 {
            return Err(());
        }
        let kid = header.kid.ok_or(())?;

        let jwk = self.resolve_jwk_with_rotation(&team_host, &kid).await?;
        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|_| ())?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.set_issuer(&[format!("https://{team_host}")]);
        validation.set_audience(&[aud]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;

        let token_data =
            decode::<CfAccessClaims>(jwt, &decoding_key, &validation).map_err(|_| ())?;
        let claims = token_data.claims;

        if !self.config.cf_emails.is_empty() {
            let email = claims.email.as_deref().map(str::trim).ok_or(())?;
            let allowed = self
                .config
                .cf_emails
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(email));
            if !allowed {
                return Err(());
            }
        }

        Ok(claims.email.or(claims.sub))
    }

    async fn resolve_jwk_with_rotation(
        &self,
        team_host: &str,
        kid: &str,
    ) -> Result<jsonwebtoken::jwk::Jwk, ()> {
        let now = Timestamp::now().as_second();
        if let Some(found) = self.jwks_cache.read().await.fresh_key(kid, now) {
            return Ok(found);
        }

        // Single-flight refresh lock serializes outbound fetches without holding jwks_cache
        // across network I/O so concurrent readers are never stalled.
        let _refresh_guard = self.jwks_refresh_lock.lock().await;
        let check_now = Timestamp::now().as_second();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(found) = guard.fresh_key(kid, check_now) {
                return Ok(found);
            }
            if !jwks_refetch_allowed(
                guard.last_attempt_at,
                guard.has_fresh_cache(check_now),
                check_now,
            ) {
                return Err(());
            }
        }
        {
            let mut guard = self.jwks_cache.write().await;
            guard.last_attempt_at = Some(check_now);
        }

        let fresh = match self.jwks_provider.fetch_jwks(team_host).await {
            Ok(jwks) => jwks,
            Err(err) => {
                tracing::warn!(team_host, error = %err, "Cloudflare Access JWKS fetch failed");
                return Err(());
            }
        };
        let found = fresh.find(kid).cloned();
        let fetched_now = Timestamp::now().as_second();
        {
            let mut guard = self.jwks_cache.write().await;
            guard.cached = Some(CachedJwks {
                jwks: fresh,
                fetched_at: fetched_now,
            });
        }
        found.ok_or(())
    }

    /// Test hook: moves the JWKS refetch throttle's last attempt back by `secs` seconds,
    /// simulating the passage of time without sleeping.
    #[doc(hidden)]
    pub async fn age_jwks_refetch_throttle(&self, secs: i64) {
        let mut guard = self.jwks_cache.write().await;
        if let Some(last) = guard.last_attempt_at {
            guard.last_attempt_at = Some(last.saturating_sub(secs));
        }
    }
}

/// Login failure outcomes for `POST /settings/api/login`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginFailure {
    InvalidCredentials,
    LockedOut { retry_after_secs: u64 },
}

/// Enforces CSRF protections on all state-changing `/settings/api/*` endpoints.
pub fn verify_csrf(
    method: &Method,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Result<(), (StatusCode, Json<Value>)> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }

    let ct_raw = match read_single_header(headers, &header::CONTENT_TYPE) {
        SingleHeader::Present(val) => val,
        SingleHeader::Absent | SingleHeader::Ambiguous => "",
    };
    let content_type = ct_raw.split(';').next().map(str::trim).unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "csrf_rejected: application/json Content-Type required" })),
        ));
    }

    let sec_fetch = match read_single_header(headers, &HeaderName::from_static("sec-fetch-site")) {
        SingleHeader::Absent => None,
        SingleHeader::Present(val) => Some(val),
        SingleHeader::Ambiguous => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: ambiguous Sec-Fetch-Site header" })),
            ));
        }
    };
    let origin = match read_single_header(headers, &header::ORIGIN) {
        SingleHeader::Absent => None,
        SingleHeader::Present(val) => Some(val),
        SingleHeader::Ambiguous => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: ambiguous Origin header" })),
            ));
        }
    };
    let referer = match read_single_header(headers, &header::REFERER) {
        SingleHeader::Absent => None,
        SingleHeader::Present(val) => Some(val),
        SingleHeader::Ambiguous => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: ambiguous Referer header" })),
            ));
        }
    };
    let host_header = match read_single_header(headers, &header::HOST) {
        SingleHeader::Absent => None,
        SingleHeader::Present(val) => Some(val),
        SingleHeader::Ambiguous => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: ambiguous Host header" })),
            ));
        }
    };
    let uri_authority = uri
        .authority()
        .map(|a| a.as_str().trim())
        .filter(|s| !s.is_empty());
    if let (Some(h), Some(u)) = (host_header, uri_authority)
        && !h.eq_ignore_ascii_case(u)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "csrf_rejected: Host does not match request authority" })),
        ));
    }
    let host = host_header.or(uri_authority);

    if let Some(ref_val) = referer
        && !referer_matches_host(ref_val, host)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "csrf_rejected: Referer does not match Host" })),
        ));
    }

    if let Some(sfs) = sec_fetch {
        if !sfs.eq_ignore_ascii_case("same-origin") {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: Sec-Fetch-Site must be same-origin" })),
            ));
        }
        if let Some(orig) = origin
            && !origin_matches_host(orig, host)
        {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "csrf_rejected: Origin does not match Host" })),
            ));
        }
        return Ok(());
    }

    if let Some(orig) = origin
        && origin_matches_host(orig, host)
    {
        return Ok(());
    }

    Err((
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "csrf_rejected: missing or mismatched same-origin header" })),
    ))
}

fn authority_matches_host(
    scheme: &str,
    url_host: &str,
    url_port: Option<u16>,
    host: Option<&str>,
) -> bool {
    let Some(host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    if host.contains(['/', '@', '?', '#', '\\']) || host.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(host_url) = reqwest::Url::parse(&format!("{scheme}://{host}")) else {
        return false;
    };
    if !host_url.username().is_empty()
        || host_url.password().is_some()
        || host_url.path() != "/"
        || host_url.query().is_some()
        || host_url.fragment().is_some()
    {
        return false;
    }
    let Some(expected_host) = host_url.host_str() else {
        return false;
    };
    url_host.eq_ignore_ascii_case(expected_host) && url_port == host_url.port_or_known_default()
}

fn referer_matches_host(referer: &str, host: Option<&str>) -> bool {
    let Ok(url) = reqwest::Url::parse(referer) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    let Some(ref_host) = url.host_str() else {
        return false;
    };
    authority_matches_host(url.scheme(), ref_host, url.port_or_known_default(), host)
}

fn format_bucket_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let masked = u128::from(v6) & (u128::MAX << 64);
            format!("{}/64", std::net::Ipv6Addr::from(masked))
        }
    }
}

fn format_clear_session_cookie(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    }
}

fn origin_matches_host(origin: &str, host: Option<&str>) -> bool {
    let origin = origin.trim();
    if origin.contains(['@', '?', '#', '\\']) {
        return false;
    }
    let Some((_, after_scheme)) = origin.split_once("://") else {
        return false;
    };
    if after_scheme.trim_end_matches('/').contains('/') {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(origin) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let Some(orig_host) = url.host_str() else {
        return false;
    };
    authority_matches_host(url.scheme(), orig_host, url.port_or_known_default(), host)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=')
                && k.trim() == name
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub(crate) fn normalize_cf_team_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("http://") {
        return Err("cf_team_domain must be an HTTPS hostname".to_string());
    }
    let bare = trimmed
        .strip_prefix("https://")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if bare.is_empty()
        || !bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("invalid cf_team_domain: {raw}"));
    }
    if bare.contains('.') {
        Ok(bare.to_ascii_lowercase())
    } else {
        Ok(format!(
            "{}.cloudflareaccess.com",
            bare.to_ascii_lowercase()
        ))
    }
}

pub(crate) enum LoginOutcome {
    Success {
        token: String,
    },
    PasswordDisabled,
    InvalidCredentials,
    LockedOut {
        retry_after_secs: u64,
        emit_audit: bool,
    },
}

struct LockoutSlotGuard {
    lockouts: Arc<Mutex<HashMap<String, LockoutBucket>>>,
    client_key: String,
    armed: bool,
}

impl Drop for LockoutSlotGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut map = self.lockouts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bucket) = map.get_mut(&self.client_key) {
            bucket.in_flight = bucket.in_flight.saturating_sub(1);
        }
    }
}

enum SingleHeader<'a> {
    Absent,
    Present(&'a str),
    Ambiguous,
}

fn read_single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> SingleHeader<'a> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return SingleHeader::Absent;
    };
    if values.next().is_some() {
        return SingleHeader::Ambiguous;
    }
    let Ok(raw) = first.to_str() else {
        return SingleHeader::Ambiguous;
    };
    match raw.trim() {
        "" => SingleHeader::Absent,
        v => SingleHeader::Present(v),
    }
}

fn verify_password_secret(
    hash_cfg: Option<&str>,
    plain_cfg: Option<&str>,
    candidate: &str,
) -> bool {
    if let Some(hash_str) = hash_cfg
        && !hash_str.trim().is_empty()
    {
        let Ok(parsed) = PasswordHash::new(hash_str.trim()) else {
            return false;
        };
        return Argon2::default()
            .verify_password(candidate.as_bytes(), &parsed)
            .is_ok();
    }

    if let Some(plain) = plain_cfg
        && !plain.trim().is_empty()
    {
        let lhs = Sha256::digest(plain.as_bytes());
        let rhs = Sha256::digest(candidate.as_bytes());
        return bool::from(lhs.as_slice().ct_eq(rhs.as_slice()));
    }

    false
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use jsonwebtoken::jwk::JwkSet;

    use super::*;
    use crate::oauth::crypto::sha256_hex;

    struct DummyJwks;

    #[async_trait]
    impl JwksProvider for DummyJwks {
        async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
            Ok(JwkSet { keys: Vec::new() })
        }
    }

    /// JWKS provider that counts fetches and serves a single known `kid`.
    struct CountingJwks {
        calls: AtomicUsize,
        known_kid: &'static str,
    }

    #[async_trait]
    impl JwksProvider for CountingJwks {
        async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            serde_json::from_value(json!({
                "keys": [{ "kty": "oct", "kid": self.known_kid, "k": "AAAA" }]
            }))
            .map_err(|err| err.to_string())
        }
    }

    fn counting_auth(known_kid: &'static str) -> (SettingsAuth, Arc<CountingJwks>) {
        let provider = Arc::new(CountingJwks {
            calls: AtomicUsize::new(0),
            known_kid,
        });
        let auth = SettingsAuth::new(
            SettingsAuthConfig::default(),
            None,
            provider.clone() as Arc<dyn JwksProvider>,
        );
        (auth, provider)
    }

    #[tokio::test]
    async fn unknown_kids_do_not_trigger_one_fetch_per_request() {
        let (auth, provider) = counting_auth("known");
        for i in 0..20 {
            let kid = format!("forged-{i}");
            assert!(
                auth.resolve_jwk_with_rotation("team.example", &kid)
                    .await
                    .is_err()
            );
        }
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn known_kid_resolves_from_cache_without_extra_fetch() {
        let (auth, provider) = counting_auth("known");
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_ok()
        );
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_ok()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_unknown_kids_share_a_single_fetch() {
        let (auth, provider) = counting_auth("known");
        let auth = Arc::new(auth);
        let mut handles = Vec::new();
        for i in 0..10 {
            let auth = Arc::clone(&auth);
            handles.push(tokio::spawn(async move {
                auth.resolve_jwk_with_rotation("team.example", &format!("forged-{i}"))
                    .await
                    .is_err()
            }));
        }
        for handle in handles {
            assert!(handle.await.expect("task panicked"));
        }
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn jwks_refetch_respects_min_interval() {
        let now = 1_000_000;
        assert!(jwks_refetch_allowed(None, false, now));
        assert!(jwks_refetch_allowed(None, true, now));
        assert!(!jwks_refetch_allowed(
            Some(now - JWKS_MIN_REFETCH_INTERVAL_SECS + 1),
            true,
            now
        ));
        assert!(jwks_refetch_allowed(
            Some(now - JWKS_MIN_REFETCH_INTERVAL_SECS),
            true,
            now
        ));
        assert!(!jwks_refetch_allowed(
            Some(now - JWKS_EMPTY_RETRY_INTERVAL_SECS + 1),
            false,
            now
        ));
        assert!(jwks_refetch_allowed(
            Some(now - JWKS_EMPTY_RETRY_INTERVAL_SECS),
            false,
            now
        ));
    }

    #[tokio::test]
    async fn empty_jwks_cache_recovers_after_short_backoff_on_transient_failure() {
        struct FlakyJwks {
            calls: AtomicUsize,
        }

        #[async_trait]
        impl JwksProvider for FlakyJwks {
            async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if call == 1 {
                    return Err("temporary dns failure".to_string());
                }
                serde_json::from_value(json!({
                    "keys": [{ "kty": "oct", "kid": "known", "k": "AAAA" }]
                }))
                .map_err(|err| err.to_string())
            }
        }

        let provider = Arc::new(FlakyJwks {
            calls: AtomicUsize::new(0),
        });
        let auth = SettingsAuth::new(
            SettingsAuthConfig::default(),
            None,
            provider.clone() as Arc<dyn JwksProvider>,
        );

        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_err()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

        // Immediate retry within the 5s empty-cache backoff stays throttled.
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_err()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

        // Once the short 5s backoff expires, recovery succeeds without waiting 60s.
        auth.age_jwks_refetch_throttle(JWKS_EMPTY_RETRY_INTERVAL_SECS)
            .await;
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_ok()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn session_cookie_uses_root_path() {
        let auth = SettingsAuth::new(
            SettingsAuthConfig {
                admin_password: Some("secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        );
        let set_hdr = auth.session_set_cookie_header("tok123");
        assert!(set_hdr.contains("Path=/;"), "unexpected cookie: {set_hdr}");
        assert!(!set_hdr.contains("Path=/settings"));
        let clear_hdr = auth.clear_session_cookie_header();
        assert!(
            clear_hdr.contains("Path=/;"),
            "unexpected clear cookie: {clear_hdr}"
        );
        assert!(!clear_hdr.contains("Path=/settings"));
    }

    #[test]
    fn loopback_password_only_does_not_trust_forwarded_headers() {
        let auth = SettingsAuth::new(
            SettingsAuthConfig {
                admin_password: Some("secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.55".parse().unwrap());
        headers.insert("x-real-ip", "203.0.113.56".parse().unwrap());
        let key = auth.client_ip_bucket_key(&headers, Some("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(key, "peer:127.0.0.1");
    }

    #[test]
    fn trusted_proxy_cidrs_and_adapters_govern_forwarding_and_secure_cookies() {
        let auth = SettingsAuth::new(
            SettingsAuthConfig {
                admin_password: Some("secret".to_string()),
                trusted_proxy_cidrs: vec!["172.16.0.0/12".to_string()],
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.9, 203.0.113.77, 172.17.0.3".parse().unwrap(),
        );
        headers.insert("x-forwarded-proto", "https".parse().unwrap());

        // Docker bridge proxy skips trusted 172.17.0.3 and selects rightmost untrusted IP.
        let docker_peer: SocketAddr = "172.17.0.2:41234".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&headers, Some(docker_peer)),
            "forwarded:203.0.113.77"
        );
        let cookie_from_proxy =
            auth.session_set_cookie_header_for_request("tok123", &headers, Some(docker_peer));
        assert!(cookie_from_proxy.contains("; Secure;"));

        // Untrusted remote peer cannot spoof X-Forwarded-For or X-Forwarded-Proto.
        let remote_peer: SocketAddr = "198.51.100.44:5000".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&headers, Some(remote_peer)),
            "peer:198.51.100.44"
        );
        let cookie_from_remote =
            auth.session_set_cookie_header_for_request("tok123", &headers, Some(remote_peer));
        assert!(!cookie_from_remote.contains("; Secure"));
    }

    #[test]
    fn cf_connecting_ip_is_honored_only_from_listed_upstream_hops() {
        let cf_config = |cidrs: Vec<String>| SettingsAuthConfig {
            cf_team_domain: Some("team.cloudflareaccess.com".to_string()),
            cf_aud: Some("aud-1".to_string()),
            cf_connecting_ip_trusted_cidrs: cidrs,
            ..SettingsAuthConfig::default()
        };
        let loopback_peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let mut spoofed = HeaderMap::new();
        spoofed.insert("cf-connecting-ip", "203.0.113.88".parse().unwrap());

        // Default (empty list): never honored, even from a loopback proxy with the CF adapter.
        let default_auth = SettingsAuth::new(cf_config(Vec::new()), None, Arc::new(DummyJwks));
        assert_eq!(
            default_auth.client_ip_bucket_key(&spoofed, Some(loopback_peer)),
            "peer:127.0.0.1"
        );

        let auth = SettingsAuth::new(
            cf_config(vec![
                "173.245.48.0/20".to_string(),
                "2400:cb00::/32".to_string(),
            ]),
            None,
            Arc::new(DummyJwks),
        );

        // Loopback proxy, no forwarding chain: the peer itself is not a listed hop.
        assert_eq!(
            auth.client_ip_bucket_key(&spoofed, Some(loopback_peer)),
            "peer:127.0.0.1"
        );

        // Client-supplied header relayed by a pass-through proxy from a non-Cloudflare hop.
        let mut forged = spoofed.clone();
        forged.insert("x-forwarded-for", "198.51.100.23".parse().unwrap());
        assert_eq!(
            auth.client_ip_bucket_key(&forged, Some(loopback_peer)),
            "forwarded:198.51.100.23"
        );

        // Same header, but the hop that reached the proxy is a listed Cloudflare edge range.
        let mut via_edge = spoofed.clone();
        via_edge.insert("x-forwarded-for", "173.245.48.10".parse().unwrap());
        assert_eq!(
            auth.client_ip_bucket_key(&via_edge, Some(loopback_peer)),
            "forwarded:203.0.113.88"
        );
        let mut via_edge_v6 = spoofed.clone();
        via_edge_v6.insert("x-forwarded-for", "2400:cb00:1::7".parse().unwrap());
        assert_eq!(
            auth.client_ip_bucket_key(&via_edge_v6, Some(loopback_peer)),
            "forwarded:203.0.113.88"
        );

        // A listed hop that is itself the trusted peer (tunnel daemon on loopback).
        let tunnel_auth = SettingsAuth::new(
            cf_config(vec!["127.0.0.1/32".to_string()]),
            None,
            Arc::new(DummyJwks),
        );
        assert_eq!(
            tunnel_auth.client_ip_bucket_key(&spoofed, Some(loopback_peer)),
            "forwarded:203.0.113.88"
        );

        // An untrusted peer can never set the key via the header, listed hop or not.
        let remote_peer: SocketAddr = "173.245.48.10:4000".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&spoofed, Some(remote_peer)),
            "peer:173.245.48.10"
        );
    }

    #[test]
    fn from_app_config_sets_secure_cookies_and_collects_all_account_bearer_tokens() {
        let root_tok = "r".repeat(32);
        let work_tok = "w".repeat(32);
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
            bearer_token = "{work_tok}"
            "#,
        ))
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let auth = SettingsAuth::from_app_config(&cfg, storage, Arc::new(DummyJwks));

        assert!(auth.session_set_cookie_header("tok").contains("; Secure;"));
        assert!(auth.clear_session_cookie_header().contains("; Secure;"));

        let mut root_hdr = HeaderMap::new();
        root_hdr.insert(
            header::AUTHORIZATION,
            format!("Bearer {root_tok}").parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token(&root_hdr));

        let mut work_hdr = HeaderMap::new();
        work_hdr.insert(
            header::AUTHORIZATION,
            format!("Bearer {work_tok}").parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token(&work_hdr));
    }

    #[test]
    fn ipv6_slash_64_bucketing_and_ipv4_mapped_normalization() {
        let auth = SettingsAuth::new(
            SettingsAuthConfig {
                admin_password: Some("secret".to_string()),
                trusted_proxy_cidrs: vec!["172.17.0.0/16".to_string()],
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        );
        let v6_a: SocketAddr = "[2001:db8:0:1::10]:4000".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8:0:1:abcd:1234::99]:4001".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&HeaderMap::new(), Some(v6_a)),
            "peer:2001:db8:0:1::/64"
        );
        assert_eq!(
            auth.client_ip_bucket_key(&HeaderMap::new(), Some(v6_a)),
            auth.client_ip_bucket_key(&HeaderMap::new(), Some(v6_b))
        );

        let mapped_peer: SocketAddr = "[::ffff:203.0.113.5]:5000".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&HeaderMap::new(), Some(mapped_peer)),
            "peer:203.0.113.5"
        );

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-forwarded-for", "2001:db8:2:3::beef".parse().unwrap());
        let proxy_peer: SocketAddr = "172.17.0.2:4444".parse().unwrap();
        assert_eq!(
            auth.client_ip_bucket_key(&hdrs, Some(proxy_peer)),
            "forwarded:2001:db8:2:3::/64"
        );
    }

    #[tokio::test]
    async fn lockout_ignores_oversized_passwords_and_evicts_idle_buckets_under_pressure() {
        let auth = SettingsAuth::new(
            SettingsAuthConfig {
                admin_password: Some("owner-secret".to_string()),
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        );
        let huge = "x".repeat(MAX_PASSWORD_BYTES + 1);
        let peer: SocketAddr = "198.51.100.77:5555".parse().unwrap();
        for _ in 0..(LOCKOUT_MAX_FAILURES * 2) {
            assert!(matches!(
                auth.verify_password_login_for_request(&huge, Some(peer), &HeaderMap::new())
                    .await,
                LoginOutcome::InvalidCredentials
            ));
        }
        assert!(
            auth.lockouts.lock().unwrap().is_empty(),
            "oversized passwords must not create or charge lockout buckets"
        );
        assert!(matches!(
            auth.verify_password_login_for_request("owner-secret", Some(peer), &HeaderMap::new())
                .await,
            LoginOutcome::Success { .. }
        ));

        // Fill MAX_LOCKOUT_BUCKETS active entries: a fresh peer with the right password must still
        // get in, evicting the least-recently-seen idle bucket while the table stays bounded.
        let now = Timestamp::now().as_second();
        {
            let mut map = auth.lockouts.lock().unwrap();
            map.clear();
            for i in 0..MAX_LOCKOUT_BUCKETS {
                map.insert(
                    format!("peer:10.0.{}.{}", i / 256, i % 256),
                    LockoutBucket {
                        failures: vec![now],
                        last_seen: now - i64::try_from(MAX_LOCKOUT_BUCKETS - i).unwrap(),
                        ..LockoutBucket::default()
                    },
                );
            }
        }
        let fresh_peer: SocketAddr = "203.0.113.199:5555".parse().unwrap();
        assert!(matches!(
            auth.verify_password_login_for_request(
                "owner-secret",
                Some(fresh_peer),
                &HeaderMap::new()
            )
            .await,
            LoginOutcome::Success { .. }
        ));
        {
            let map = auth.lockouts.lock().unwrap();
            assert!(map.len() <= MAX_LOCKOUT_BUCKETS);
            assert!(
                !map.contains_key("peer:10.0.0.0"),
                "the least-recently-seen idle bucket is the one evicted"
            );
        }

        // A currently locked bucket outlives idle ones; wrong passwords from a fresh key still count.
        {
            let mut map = auth.lockouts.lock().unwrap();
            map.clear();
            for i in 0..MAX_LOCKOUT_BUCKETS {
                map.insert(
                    format!("peer:10.1.{}.{}", i / 256, i % 256),
                    LockoutBucket {
                        failures: vec![now],
                        last_seen: now,
                        locked_until: (i == 0).then_some(now + LOCKOUT_WINDOW_SECS),
                        ..LockoutBucket::default()
                    },
                );
            }
        }
        let wrong_peer: SocketAddr = "203.0.113.200:5555".parse().unwrap();
        assert!(matches!(
            auth.verify_password_login_for_request("wrong", Some(wrong_peer), &HeaderMap::new())
                .await,
            LoginOutcome::InvalidCredentials
        ));
        {
            let map = auth.lockouts.lock().unwrap();
            assert!(
                map.contains_key("peer:10.1.0.0"),
                "locked bucket must be kept"
            );
            assert_eq!(map["peer:203.0.113.200"].failures.len(), 1);
        }

        // Every bucket has an attempt in flight: nothing can be evicted, so fail closed.
        {
            let mut map = auth.lockouts.lock().unwrap();
            map.clear();
            for i in 0..MAX_LOCKOUT_BUCKETS {
                map.insert(
                    format!("peer:10.2.{}.{}", i / 256, i % 256),
                    LockoutBucket {
                        in_flight: 1,
                        last_seen: now,
                        ..LockoutBucket::default()
                    },
                );
            }
        }
        let blocked_peer: SocketAddr = "203.0.113.201:5555".parse().unwrap();
        assert!(matches!(
            auth.verify_password_login_for_request(
                "owner-secret",
                Some(blocked_peer),
                &HeaderMap::new()
            )
            .await,
            LoginOutcome::LockedOut {
                retry_after_secs: 60,
                emit_audit: false
            }
        ));
    }

    #[tokio::test]
    async fn jwks_rotation_releases_cache_read_lock_during_network_fetch() {
        struct SlowJwks {
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl JwksProvider for SlowJwks {
            async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
                self.started.notify_one();
                self.release.notified().await;
                serde_json::from_value(json!({
                    "keys": [{ "kty": "oct", "kid": "k-new", "k": "AAAA" }]
                }))
                .map_err(|e| e.to_string())
            }
        }

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let auth = Arc::new(SettingsAuth::new(
            SettingsAuthConfig::default(),
            None,
            Arc::new(SlowJwks {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            }),
        ));

        let auth_task = Arc::clone(&auth);
        let handle = tokio::spawn(async move {
            auth_task
                .resolve_jwk_with_rotation("team.example", "k-new")
                .await
        });
        started.notified().await;

        // Reading `jwks_cache` must succeed without blocking while the HTTP fetch is in flight.
        let read_guard = tokio::time::timeout(Duration::from_millis(200), auth.jwks_cache.read())
            .await
            .expect("jwks_cache read lock stalled during outbound JWKS fetch");
        drop(read_guard);

        release.notify_one();
        assert!(handle.await.unwrap().is_ok());
    }

    #[test]
    fn csrf_rejects_ambiguous_headers_host_conflict_and_supports_http2_authority() {
        let mut h2_headers = HeaderMap::new();
        h2_headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h2_headers.insert(header::ORIGIN, "https://mcp.example.com".parse().unwrap());
        let h2_uri: axum::http::Uri = "https://mcp.example.com/settings/api/pause"
            .parse()
            .unwrap();
        assert!(verify_csrf(&Method::POST, &h2_headers, &h2_uri).is_ok());

        let mismatch_uri: axum::http::Uri = "https://other.example.com/settings/api/pause"
            .parse()
            .unwrap();
        let mut mismatch_headers = HeaderMap::new();
        mismatch_headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        mismatch_headers.insert(header::HOST, "mcp.example.com".parse().unwrap());
        mismatch_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(verify_csrf(&Method::POST, &mismatch_headers, &mismatch_uri).is_err());

        let mut dup_host = HeaderMap::new();
        dup_host.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        dup_host.append(header::HOST, "mcp.example.com".parse().unwrap());
        dup_host.append(header::HOST, "mcp.example.com".parse().unwrap());
        dup_host.insert("sec-fetch-site", "same-origin".parse().unwrap());
        let rel_uri: axum::http::Uri = "/settings/api/pause".parse().unwrap();
        assert!(verify_csrf(&Method::POST, &dup_host, &rel_uri).is_err());

        let mut non_utf8_origin = HeaderMap::new();
        non_utf8_origin.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        non_utf8_origin.insert(header::HOST, "mcp.example.com".parse().unwrap());
        non_utf8_origin.insert("sec-fetch-site", "same-origin".parse().unwrap());
        non_utf8_origin.insert(
            header::ORIGIN,
            axum::http::HeaderValue::from_bytes(b"https://\xff.example").unwrap(),
        );
        assert!(verify_csrf(&Method::POST, &non_utf8_origin, &rel_uri).is_err());
    }

    #[tokio::test]
    async fn aborted_login_requests_still_record_argon2_failures_for_lockout() {
        let auth = Arc::new(SettingsAuth::new(
            SettingsAuthConfig {
                admin_password_hash: Some(
                    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        .to_string(),
                ),
                ..SettingsAuthConfig::default()
            },
            None,
            Arc::new(DummyJwks),
        ));
        let peer: SocketAddr = "198.51.100.88:5555".parse().unwrap();
        for _ in 0..LOCKOUT_MAX_FAILURES {
            let auth_ref = Arc::clone(&auth);
            let _ = tokio::time::timeout(Duration::from_millis(1), async move {
                auth_ref
                    .verify_password_login_for_request("wrong", Some(peer), &HeaderMap::new())
                    .await
            })
            .await;
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(matches!(
            auth.verify_password_login_for_request("wrong", Some(peer), &HeaderMap::new())
                .await,
            LoginOutcome::LockedOut { .. }
        ));
    }

    #[tokio::test]
    async fn is_mcp_bearer_token_async_checks_static_prefix_and_storage_oauth_tokens() {
        let root_tok = "r".repeat(32);
        let cfg = Config::from_toml_str(&format!(
            r#"
            transport = "http"
            bearer_token = "{root_tok}"

            [settings_auth]
            admin_password = "owner-secret"
            "#,
        ))
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let now_ms = Timestamp::now().as_millisecond();
        storage
            .create_oauth_client(
                "client-async",
                Some("Test"),
                &["http://127.0.0.1:9000/cb".to_string()],
                now_ms,
            )
            .unwrap();
        let db_token = "custom_non_prefixed_oauth_token_secret";
        storage
            .store_oauth_token_pair(&crate::storage::OAuthTokenPair {
                access_hash: sha256_hex(db_token),
                refresh_hash: sha256_hex("refresh_token_secret"),
                family_id: "fam-async".to_string(),
                client_id: "client-async".to_string(),
                subject: "admin".to_string(),
                scope: "mcp:tools".to_string(),
                access_expires_at_ms: now_ms + 600_000,
                refresh_expires_at_ms: now_ms + 86_400_000,
                created_at_ms: now_ms,
            })
            .unwrap();

        let auth = SettingsAuth::from_app_config(&cfg, storage, Arc::new(DummyJwks));

        let mut static_hdr = HeaderMap::new();
        static_hdr.insert(
            header::AUTHORIZATION,
            format!("Bearer {root_tok}").parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token_async(&static_hdr).await);

        let mut prefix_hdr = HeaderMap::new();
        prefix_hdr.insert(
            header::AUTHORIZATION,
            "Bearer gramcp_at_any".parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token_async(&prefix_hdr).await);

        let mut refresh_prefix_hdr = HeaderMap::new();
        refresh_prefix_hdr.insert(
            header::AUTHORIZATION,
            "Bearer gramcp_rt_any".parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token(&refresh_prefix_hdr));
        assert!(auth.is_mcp_bearer_token_async(&refresh_prefix_hdr).await);

        let mut db_hdr = HeaderMap::new();
        db_hdr.insert(
            header::AUTHORIZATION,
            format!("Bearer {db_token}").parse().unwrap(),
        );
        assert!(auth.is_mcp_bearer_token_async(&db_hdr).await);

        let mut unknown_hdr = HeaderMap::new();
        unknown_hdr.insert(
            header::AUTHORIZATION,
            "Bearer unrelated_token".parse().unwrap(),
        );
        assert!(!auth.is_mcp_bearer_token_async(&unknown_hdr).await);
    }

    #[tokio::test]
    async fn revoke_sessions_async_invalidates_authenticated_session_cookie() {
        let cfg = Config::from_toml_str(
            r#"
            [settings_auth]
            admin_password = "owner-secret"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let auth = SettingsAuth::from_app_config(&cfg, storage, Arc::new(DummyJwks));

        let token = auth
            .verify_password_login("owner-secret", None)
            .await
            .unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}={token}").parse().unwrap(),
        );
        assert_eq!(
            auth.authenticate(&hdrs, None).await.unwrap().mode,
            "password"
        );

        let epoch = auth.revoke_sessions_async().await.unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(
            auth.authenticate(&hdrs, None).await.unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn expired_jwks_cache_recovers_after_short_backoff_on_transient_failure() {
        struct FlakyAfterExpiryJwks {
            calls: AtomicUsize,
        }

        #[async_trait]
        impl JwksProvider for FlakyAfterExpiryJwks {
            async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if call == 2 {
                    return Err("transient upstream failure after ttl".to_string());
                }
                serde_json::from_value(json!({
                    "keys": [{ "kty": "oct", "kid": "known", "k": "AAAA" }]
                }))
                .map_err(|err| err.to_string())
            }
        }

        let provider = Arc::new(FlakyAfterExpiryJwks {
            calls: AtomicUsize::new(0),
        });
        let auth = SettingsAuth::new(
            SettingsAuthConfig::default(),
            None,
            provider.clone() as Arc<dyn JwksProvider>,
        );

        // 1) Initial fetch populates cache.
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_ok()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

        // 2) Expire cache TTL (>300s) and last_attempt_at.
        {
            let mut guard = auth.jwks_cache.write().await;
            if let Some(ref mut cached) = guard.cached {
                cached.fetched_at -= JWKS_CACHE_TTL_SECS + 10;
            }
            if let Some(ref mut last) = guard.last_attempt_at {
                *last -= JWKS_CACHE_TTL_SECS + 10;
            }
        }

        // 3) Refresh after TTL expiry hits transient error.
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_err()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 2);

        // 4) Immediate retry within 5s stays throttled.
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_err()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 2);

        // 5) After 5s (NOT 60s), retry succeeds and refreshes cache.
        auth.age_jwks_refetch_throttle(JWKS_EMPTY_RETRY_INTERVAL_SECS)
            .await;
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "known")
                .await
                .is_ok()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 3);

        // 6) With fresh cache restored, unknown kid stays throttled for 60s.
        assert!(
            auth.resolve_jwk_with_rotation("team.example", "forged-kid")
                .await
                .is_err()
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn origin_and_referer_normalize_default_ports_and_validate_scheme() {
        assert!(origin_matches_host(
            "https://mcp.example.com",
            Some("mcp.example.com:443")
        ));
        assert!(origin_matches_host(
            "https://mcp.example.com:443",
            Some("mcp.example.com")
        ));
        assert!(origin_matches_host(
            "http://mcp.example.com",
            Some("mcp.example.com:80")
        ));
        assert!(origin_matches_host(
            "http://mcp.example.com:80",
            Some("mcp.example.com")
        ));
        assert!(origin_matches_host("http://[::1]", Some("[::1]:80")));
        assert!(origin_matches_host("https://[::1]:443", Some("[::1]")));
        assert!(origin_matches_host(
            "http://localhost:8020",
            Some("localhost:8020")
        ));

        // Mismatched non-default ports for scheme, paths, userinfo, and non-HTTP schemes fail.
        assert!(!origin_matches_host(
            "https://mcp.example.com:80",
            Some("mcp.example.com")
        ));
        assert!(!origin_matches_host(
            "http://mcp.example.com:443",
            Some("mcp.example.com")
        ));
        assert!(!origin_matches_host(
            "ftp://mcp.example.com",
            Some("mcp.example.com")
        ));
        assert!(!origin_matches_host(
            "https://mcp.example.com/path",
            Some("mcp.example.com")
        ));
        assert!(!origin_matches_host(
            "https://evil.com@mcp.example.com",
            Some("mcp.example.com")
        ));

        assert!(referer_matches_host(
            "https://mcp.example.com/settings",
            Some("mcp.example.com:443")
        ));
        assert!(referer_matches_host(
            "https://mcp.example.com:443/settings",
            Some("mcp.example.com")
        ));
    }

    #[test]
    fn static_bearer_token_check_handles_length_mismatches_and_exact_matches() {
        let root_tok = "r".repeat(32);
        let extra_tok = "e".repeat(40);
        let auth = SettingsAuth::new(
            SettingsAuthConfig::default(),
            Some(root_tok.clone()),
            Arc::new(DummyJwks),
        )
        .with_extra_mcp_bearer_tokens(vec![extra_tok.clone()]);

        for valid in [&root_tok, &extra_tok] {
            let mut hdr = HeaderMap::new();
            hdr.insert(
                header::AUTHORIZATION,
                format!("Bearer {valid}").parse().unwrap(),
            );
            assert!(auth.is_mcp_bearer_token(&hdr));
        }

        for invalid in [
            "r".repeat(31),
            "r".repeat(33),
            "e".repeat(39),
            "e".repeat(41),
            "short".to_string(),
        ] {
            let mut hdr = HeaderMap::new();
            hdr.insert(
                header::AUTHORIZATION,
                format!("Bearer {invalid}").parse().unwrap(),
            );
            assert!(!auth.is_mcp_bearer_token(&hdr));
        }
    }
}
