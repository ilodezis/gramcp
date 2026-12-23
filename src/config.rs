use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use axum::http::HeaderName;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

use crate::types::{AccountId, DEFAULT_ACCOUNT_ID, SecurityError, SecurityReason, ToolTier};

/// Default per-download cap for inline base64 `get_media` responses (4 MiB).
pub const DEFAULT_IN_MEMORY_MEDIA_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Default farthest `schedule_date` accepted by `send_message` / `send_media`, in days.
pub const DEFAULT_MAX_SCHEDULE_HORIZON_DAYS: u64 = 7;

/// Upper bound accepted for `max_schedule_horizon_days` (Telegram itself caps scheduling near one year).
pub const MAX_SCHEDULE_HORIZON_DAYS_CEILING: u64 = 365;

/// Parsed IPv4/IPv6 address or CIDR range for trusted proxy matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Parses a single IPv4/IPv6 address or `ip/prefix` CIDR string.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("trusted_proxy_cidrs entry cannot be empty".to_string());
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP address in trusted_proxy_cidrs entry '{raw}'"))?;
            if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "invalid CIDR prefix length in trusted_proxy_cidrs entry '{raw}'"
                ));
            }
            let prefix_len: u8 = prefix_part.parse().map_err(|_| {
                format!("invalid CIDR prefix length in trusted_proxy_cidrs entry '{raw}'")
            })?;
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix_len > max_prefix {
                return Err(format!(
                    "CIDR prefix /{prefix_len} out of range for '{raw}'"
                ));
            }
            Ok(Self {
                network: ip,
                prefix_len,
            })
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP or CIDR in trusted_proxy_cidrs: '{raw}'"))?;
            let prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                network: ip,
                prefix_len,
            })
        }
    }

    /// Returns true if `candidate` falls inside this IP/CIDR range, enforcing address family
    /// matching and normalizing IPv4-mapped IPv6 addresses to IPv4 for IPv4 CIDRs only.
    pub(crate) fn contains(&self, candidate: IpAddr) -> bool {
        let norm_cand = match candidate {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 @ IpAddr::V4(_) => v4,
        };
        match (self.network, norm_cand) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => ipv4_matches_prefix(net, cand, self.prefix_len),
            (IpAddr::V6(net), IpAddr::V6(cand)) => ipv6_matches_prefix(net, cand, self.prefix_len),
            _ => false,
        }
    }
}

fn ipv4_matches_prefix(net: Ipv4Addr, cand: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
    };
    (u32::from(net) & mask) == (u32::from(cand) & mask)
}

fn ipv6_matches_prefix(net: Ipv6Addr, cand: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0)
    };
    (u128::from(net) & mask) == (u128::from(cand) & mask)
}

/// Server transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Stdio,
    Http,
}

/// Destination whitelist enforcement mode for `Send`-tier tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhitelistMode {
    #[default]
    Strict,
    Off,
}

impl WhitelistMode {
    /// Returns the canonical lowercase identifier (`"strict"` or `"off"`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Off => "off",
        }
    }
}

fn redacted_opt<T>(val: &Option<T>) -> Option<&'static str> {
    val.as_ref().map(|_| "[REDACTED]")
}

/// Persistent rolling-window rate limit thresholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    pub global_per_hour: u32,
    pub per_chat_per_hour: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            global_per_hour: 60,
            per_chat_per_hour: 20,
        }
    }
}

/// Outgoing message AI attribution signature settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignatureConfig {
    pub enabled: bool,
    pub text: String,
    pub opt_out_token: String,
    pub collapse_label: String,
}

impl Default for SignatureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            text: "\n\n— Sent by AI".to_string(),
            opt_out_token: "[nosig]".to_string(),
            collapse_label: "[via AI]".to_string(),
        }
    }
}

/// Telegram MTProto client credentials and session storage settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelegramConfig {
    pub api_id: Option<i32>,
    #[serde(skip_serializing)]
    pub api_hash: Option<String>,
    pub session_db_path: PathBuf,
}

impl std::fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramConfig")
            .field("api_id", &self.api_id)
            .field("api_hash", &redacted_opt(&self.api_hash))
            .field("session_db_path", &self.session_db_path)
            .finish()
    }
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            api_id: None,
            api_hash: None,
            session_db_path: PathBuf::from("data/session.db"),
        }
    }
}

/// Authentication adapters for the embedded `/settings` admin UI.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SettingsAuthConfig {
    #[serde(skip_serializing)]
    pub admin_password: Option<String>,
    #[serde(skip_serializing)]
    pub admin_password_hash: Option<String>,
    pub cf_team_domain: Option<String>,
    pub cf_aud: Option<String>,
    pub cf_emails: Vec<String>,
    pub trusted_proxy_header: Option<String>,
    pub trusted_proxy_users: Vec<String>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub cf_connecting_ip_trusted_cidrs: Vec<String>,
    #[serde(skip_serializing)]
    pub cookie_secret: Option<String>,
}

impl std::fmt::Debug for SettingsAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SettingsAuthConfig")
            .field("admin_password", &redacted_opt(&self.admin_password))
            .field(
                "admin_password_hash",
                &redacted_opt(&self.admin_password_hash),
            )
            .field("cf_team_domain", &self.cf_team_domain)
            .field("cf_aud", &self.cf_aud)
            .field("cf_emails", &self.cf_emails)
            .field("trusted_proxy_header", &self.trusted_proxy_header)
            .field("trusted_proxy_users", &self.trusted_proxy_users)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field(
                "cf_connecting_ip_trusted_cidrs",
                &self.cf_connecting_ip_trusted_cidrs,
            )
            .field("cookie_secret", &redacted_opt(&self.cookie_secret))
            .finish()
    }
}

impl SettingsAuthConfig {
    /// Returns true when at least one `/settings` authentication adapter is configured.
    pub fn is_any_adapter_configured(&self) -> bool {
        let has_password = self
            .admin_password
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            || self
                .admin_password_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty());
        let has_cf = self
            .cf_team_domain
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty())
            && self.cf_aud.as_deref().is_some_and(|a| !a.trim().is_empty());
        has_password || has_cf || self.is_trusted_proxy_adapter_configured()
    }

    /// Returns true when the trusted reverse-proxy header adapter is fully configured
    /// (non-empty header name and a non-empty user allowlist).
    pub fn is_trusted_proxy_adapter_configured(&self) -> bool {
        self.trusted_proxy_header
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
            && self
                .trusted_proxy_users
                .iter()
                .any(|u| !u.trim().is_empty())
    }
}

/// Built-in OAuth 2.1 authorization server settings for remote MCP clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OAuthConfig {
    pub enabled: bool,
    pub issuer: Option<String>,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_days: u64,
    pub allow_dynamic_registration: bool,
    pub max_registered_clients: u32,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: None,
            access_token_ttl_secs: 900,
            refresh_token_ttl_days: 30,
            allow_dynamic_registration: true,
            max_registered_clients: 25,
        }
    }
}

impl OAuthConfig {
    /// Extracts the `host[:port]` authority from the configured issuer URL when valid.
    pub fn issuer_authority(&self) -> Option<String> {
        let issuer = self.issuer.as_deref()?.trim();
        let url = reqwest::Url::parse(issuer).ok()?;
        let host = url.host_str()?.to_ascii_lowercase();
        match url.port() {
            Some(port) => Some(format!("{host}:{port}")),
            None => Some(host),
        }
    }
}

/// Partial per-account overrides for rolling-window rate limit thresholds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitOverride {
    pub global_per_hour: Option<u32>,
    pub per_chat_per_hour: Option<u32>,
}

/// Partial per-account overrides for outgoing message AI attribution signature settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignatureOverride {
    pub enabled: Option<bool>,
    pub text: Option<String>,
    pub opt_out_token: Option<String>,
    pub collapse_label: Option<String>,
}

/// Per-account configuration overrides declared under `[accounts.<alias>]`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccountConfig {
    pub label: Option<String>,
    #[serde(skip_serializing)]
    pub bearer_token: Option<String>,
    pub api_id: Option<i32>,
    #[serde(skip_serializing)]
    pub api_hash: Option<String>,
    pub session_db_path: Option<PathBuf>,
    #[serde(default, deserialize_with = "deserialize_opt_hard_ceiling")]
    pub hard_ceiling: Option<BTreeSet<ToolTier>>,
    pub whitelist_mode: Option<WhitelistMode>,
    pub outbox_dir: Option<PathBuf>,
    pub inbox_dir: Option<PathBuf>,
    pub media_max_bytes: Option<u64>,
    pub in_memory_media_max_bytes: Option<u64>,
    pub safe_delete_only: Option<bool>,
    pub safe_delete_window_mins: Option<u64>,
    pub max_schedule_horizon_days: Option<u64>,
    pub rate_limit: Option<RateLimitOverride>,
    pub signature: Option<SignatureOverride>,
}

impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("label", &self.label)
            .field("bearer_token", &redacted_opt(&self.bearer_token))
            .field("api_id", &self.api_id)
            .field("api_hash", &redacted_opt(&self.api_hash))
            .field("session_db_path", &self.session_db_path)
            .field("hard_ceiling", &self.hard_ceiling)
            .field("whitelist_mode", &self.whitelist_mode)
            .field("outbox_dir", &self.outbox_dir)
            .field("inbox_dir", &self.inbox_dir)
            .field("media_max_bytes", &self.media_max_bytes)
            .field("in_memory_media_max_bytes", &self.in_memory_media_max_bytes)
            .field("safe_delete_only", &self.safe_delete_only)
            .field("safe_delete_window_mins", &self.safe_delete_window_mins)
            .field("max_schedule_horizon_days", &self.max_schedule_horizon_days)
            .field("rate_limit", &self.rate_limit)
            .field("signature", &self.signature)
            .finish()
    }
}

/// Effective resolved configuration and metadata for a single Telegram account.
#[derive(Debug, Clone)]
pub struct ResolvedAccount {
    pub id: AccountId,
    pub display_name: String,
    pub is_default: bool,
    pub config: Config,
}

/// Complete resolved account set and default alias for the server.
#[derive(Debug, Clone)]
pub struct ResolvedAccounts {
    pub default_account: AccountId,
    pub accounts: Vec<ResolvedAccount>,
}

/// Application configuration loaded from TOML and environment overrides.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub state_db_path: PathBuf,
    pub transport: TransportMode,
    pub http_bind: String,
    pub allowed_hosts: Vec<String>,
    /// Public base URL used in links handed to clients; falls back to `oauth.issuer`.
    pub public_url: Option<String>,
    #[serde(skip_serializing)]
    pub bearer_token: Option<String>,
    #[serde(deserialize_with = "deserialize_hard_ceiling")]
    pub hard_ceiling: BTreeSet<ToolTier>,
    pub outbox_dir: PathBuf,
    pub inbox_dir: Option<PathBuf>,
    pub media_max_bytes: u64,
    pub in_memory_media_max_bytes: u64,
    pub rate_limit: RateLimitConfig,
    pub signature: SignatureConfig,
    pub safe_delete_only: bool,
    pub safe_delete_window_mins: u64,
    /// Farthest `schedule_date` (in days from now) accepted by `send_message` / `send_media`.
    pub max_schedule_horizon_days: u64,
    pub whitelist_mode: WhitelistMode,
    pub telegram: TelegramConfig,
    pub settings_auth: SettingsAuthConfig,
    pub oauth: OAuthConfig,
    pub default_account: Option<String>,
    #[serde(default)]
    pub accounts: BTreeMap<String, AccountConfig>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("state_db_path", &self.state_db_path)
            .field("transport", &self.transport)
            .field("http_bind", &self.http_bind)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("public_url", &self.public_url)
            .field("bearer_token", &redacted_opt(&self.bearer_token))
            .field("hard_ceiling", &self.hard_ceiling)
            .field("outbox_dir", &self.outbox_dir)
            .field("inbox_dir", &self.inbox_dir)
            .field("media_max_bytes", &self.media_max_bytes)
            .field("in_memory_media_max_bytes", &self.in_memory_media_max_bytes)
            .field("rate_limit", &self.rate_limit)
            .field("signature", &self.signature)
            .field("safe_delete_only", &self.safe_delete_only)
            .field("safe_delete_window_mins", &self.safe_delete_window_mins)
            .field("max_schedule_horizon_days", &self.max_schedule_horizon_days)
            .field("whitelist_mode", &self.whitelist_mode)
            .field("telegram", &self.telegram)
            .field("settings_auth", &self.settings_auth)
            .field("oauth", &self.oauth)
            .field("default_account", &self.default_account)
            .field("accounts", &self.accounts)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_db_path: PathBuf::from("data/state.db"),
            transport: TransportMode::Stdio,
            http_bind: "127.0.0.1:8020".to_string(),
            allowed_hosts: Vec::new(),
            public_url: None,
            bearer_token: None,
            hard_ceiling: default_hard_ceiling(),
            outbox_dir: PathBuf::from("data/outbox"),
            inbox_dir: None,
            media_max_bytes: 50 * 1024 * 1024,
            in_memory_media_max_bytes: DEFAULT_IN_MEMORY_MEDIA_MAX_BYTES,
            rate_limit: RateLimitConfig::default(),
            signature: SignatureConfig::default(),
            safe_delete_only: true,
            safe_delete_window_mins: 60,
            max_schedule_horizon_days: DEFAULT_MAX_SCHEDULE_HORIZON_DAYS,
            whitelist_mode: WhitelistMode::Strict,
            telegram: TelegramConfig::default(),
            settings_auth: SettingsAuthConfig::default(),
            oauth: OAuthConfig::default(),
            default_account: None,
            accounts: BTreeMap::new(),
        }
    }
}

/// Default immutable tier ceiling (`Read`, `Organize`, `Send`).
pub fn default_hard_ceiling() -> BTreeSet<ToolTier> {
    [ToolTier::Read, ToolTier::Organize, ToolTier::Send]
        .into_iter()
        .collect()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CeilingRepr {
    List(Vec<ToolTier>),
    Single(String),
}

fn parse_ceiling_repr(repr: CeilingRepr) -> Result<BTreeSet<ToolTier>, String> {
    match repr {
        CeilingRepr::List(tiers) => Ok(tiers.into_iter().collect()),
        CeilingRepr::Single(raw) => {
            let max_tier = ToolTier::from_str(&raw).map_err(|err| err.to_string())?;
            Ok(ToolTier::all()
                .iter()
                .copied()
                .filter(|t| *t <= max_tier)
                .collect())
        }
    }
}

fn deserialize_hard_ceiling<'de, D>(deserializer: D) -> Result<BTreeSet<ToolTier>, D::Error>
where
    D: Deserializer<'de>,
{
    let repr = CeilingRepr::deserialize(deserializer)?;
    parse_ceiling_repr(repr).map_err(serde::de::Error::custom)
}

fn deserialize_opt_hard_ceiling<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeSet<ToolTier>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<CeilingRepr>::deserialize(deserializer)?;
    opt.map(parse_ceiling_repr)
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn parse_hard_ceiling_env(raw: &str) -> Result<BTreeSet<ToolTier>, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(BTreeSet::new());
    }
    if !trimmed.contains(',') {
        let max_tier = ToolTier::from_str(trimmed)?;
        return Ok(ToolTier::all()
            .iter()
            .copied()
            .filter(|t| *t <= max_tier)
            .collect());
    }
    let mut set = BTreeSet::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "empty tier in GRAMCP_HARD_CEILING",
            ));
        }
        set.insert(ToolTier::from_str(part)?);
    }
    Ok(set)
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, SecurityError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("invalid boolean for {name}: {raw}"),
        )),
    }
}

fn parse_csv_env(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns true when `bind` (`host:port`) listens on loopback only.
fn bind_is_loopback(bind: &str) -> bool {
    let trimmed = bind.trim();
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    trimmed
        .rsplit_once(':')
        .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"))
}

impl Config {
    /// Parses configuration from a TOML string and runs fail-closed validation.
    pub fn from_toml_str(raw: &str) -> Result<Self, SecurityError> {
        let (cfg, _) = Self::parse_toml_unvalidated(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn parse_toml_unvalidated(raw: &str) -> Result<(Self, bool), SecurityError> {
        let mut cfg: Self = toml::from_str(raw).map_err(|err| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("invalid TOML config: {err}"),
            )
        })?;
        let toml_had_in_memory = toml::from_str::<toml::Table>(raw)
            .is_ok_and(|table| table.contains_key("in_memory_media_max_bytes"));
        if !toml_had_in_memory
            && cfg.media_max_bytes > 0
            && cfg.in_memory_media_max_bytes > cfg.media_max_bytes
        {
            cfg.in_memory_media_max_bytes = cfg.media_max_bytes;
        }
        Ok((cfg, toml_had_in_memory))
    }

    /// Loads configuration from an optional TOML file path, applies `GRAMCP_*` env overrides, and validates.
    pub fn load(path: Option<&Path>) -> Result<Self, SecurityError> {
        Self::load_with(path, |key| std::env::var(key).ok())
    }

    /// Loads configuration and applies `GRAMCP_*` env overrides without running `validate()`.
    pub fn load_unvalidated(path: Option<&Path>) -> Result<Self, SecurityError> {
        Self::load_with_unvalidated(path, |key| std::env::var(key).ok())
    }

    /// Loads configuration from an optional TOML file path, applies env overrides via `get_env`, and validates.
    pub fn load_with<F>(path: Option<&Path>, get_env: F) -> Result<Self, SecurityError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let cfg = Self::load_with_unvalidated(path, get_env)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads configuration from an optional TOML file path and applies env overrides via `get_env` without running `validate()`.
    pub fn load_with_unvalidated<F>(path: Option<&Path>, get_env: F) -> Result<Self, SecurityError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let (mut cfg, toml_had_in_memory) = match path {
            Some(p) => {
                if !p.exists() {
                    return Err(SecurityError::new(
                        SecurityReason::FileNotFound,
                        format!("config file not found: {}", p.display()),
                    ));
                }
                let raw = std::fs::read_to_string(p).map_err(|err| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("failed to read config {}: {err}", p.display()),
                    )
                })?;
                Self::parse_toml_unvalidated(&raw)?
            }
            None => (Self::default(), false),
        };
        cfg.apply_env_with_origin(get_env, toml_had_in_memory, false)?;
        Ok(cfg)
    }

    /// Returns operator warnings about a deployment where every login client is likely to share one
    /// lockout bucket: the password adapter is served over HTTP on a non-loopback bind, yet
    /// `trusted_proxy_cidrs` is empty or lists only loopback addresses. Behind docker-proxy or a
    /// reverse proxy all clients then arrive from a single peer address, so five failed logins from
    /// anyone lock out everyone, including the administrator. These are warnings, never errors.
    pub fn proxy_trust_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        let has_password = self
            .settings_auth
            .admin_password
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            || self
                .settings_auth
                .admin_password_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty());
        if self.transport != TransportMode::Http
            || !has_password
            || bind_is_loopback(&self.http_bind)
        {
            return warnings;
        }
        let covers_proxy_network = self
            .settings_auth
            .trusted_proxy_cidrs
            .iter()
            .filter_map(|raw| IpCidr::parse(raw).ok())
            .any(|cidr| !cidr.network.is_loopback());
        if !covers_proxy_network {
            warnings.push(
                "settings_auth: password login is enabled on a non-loopback HTTP bind but \
                 settings_auth.trusted_proxy_cidrs does not list the reverse proxy or container \
                 bridge network; clients behind docker-proxy or a reverse proxy then share one \
                 lockout bucket, so five failed logins from anyone lock out everyone including \
                 the administrator. List the proxy network (for example 172.16.0.0/12) and make \
                 the proxy overwrite X-Forwarded-For."
                    .to_string(),
            );
        }
        warnings
    }

    /// Validates all non-HTTP invariants for local subcommands (`login`, `chats`, and `doctor`) even when `GRAMCP_TRANSPORT=http`.
    pub fn validate_for_local_cli(&self) -> Result<(), SecurityError> {
        let mut local = self.clone();
        local.transport = TransportMode::Stdio;
        local.validate()
    }

    /// Applies environment overrides using a lookup closure and validates the resulting config.
    pub fn apply_env_with<F>(&mut self, get_env: F) -> Result<(), SecurityError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let in_mem_explicit = self.in_memory_media_max_bytes != DEFAULT_IN_MEMORY_MEDIA_MAX_BYTES;
        self.apply_env_with_origin(get_env, in_mem_explicit, true)
    }

    fn apply_env_with_origin<F>(
        &mut self,
        get_env: F,
        toml_had_in_memory: bool,
        validate_after: bool,
    ) -> Result<(), SecurityError>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Blank/whitespace env vars (such as `${VAR:-}` in docker-compose) are treated as unset
        // so they do not wipe TOML allowlists, secrets, or paths.
        let get_non_empty_env = |key: &str| get_env(key).filter(|v| !v.trim().is_empty());

        if let Some(v) = get_non_empty_env("GRAMCP_STATE_DB_PATH") {
            self.state_db_path = PathBuf::from(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TRANSPORT") {
            self.transport = match v.trim().to_ascii_lowercase().as_str() {
                "stdio" => TransportMode::Stdio,
                "http" => TransportMode::Http,
                _ => {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("invalid GRAMCP_TRANSPORT: {v}"),
                    ));
                }
            };
        }
        if let Some(v) = get_non_empty_env("GRAMCP_HTTP_BIND") {
            self.http_bind = v;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_PUBLIC_URL") {
            self.public_url = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_BEARER_TOKEN") {
            self.bearer_token = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_HARD_CEILING") {
            self.hard_ceiling = parse_hard_ceiling_env(&v)?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OUTBOX_DIR") {
            self.outbox_dir = PathBuf::from(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_INBOX_DIR") {
            self.inbox_dir = Some(PathBuf::from(v));
        }
        let mut env_had_media_max = false;
        let mut env_had_in_memory = false;
        if let Some(v) = get_non_empty_env("GRAMCP_MEDIA_MAX_BYTES") {
            self.media_max_bytes = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_MEDIA_MAX_BYTES: {v}"),
                )
            })?;
            env_had_media_max = true;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_IN_MEMORY_MEDIA_MAX_BYTES") {
            self.in_memory_media_max_bytes = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_IN_MEMORY_MEDIA_MAX_BYTES: {v}"),
                )
            })?;
            env_had_in_memory = true;
        }
        if env_had_media_max
            && !env_had_in_memory
            && !toml_had_in_memory
            && self.media_max_bytes > 0
            && self.in_memory_media_max_bytes > self.media_max_bytes
        {
            self.in_memory_media_max_bytes = self.media_max_bytes;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_RATE_LIMIT_GLOBAL_PER_HOUR") {
            self.rate_limit.global_per_hour = v.trim().parse::<u32>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_RATE_LIMIT_GLOBAL_PER_HOUR: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_RATE_LIMIT_PER_CHAT_PER_HOUR") {
            self.rate_limit.per_chat_per_hour = v.trim().parse::<u32>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_RATE_LIMIT_PER_CHAT_PER_HOUR: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_SIGNATURE_ENABLED") {
            self.signature.enabled = parse_bool_env("GRAMCP_SIGNATURE_ENABLED", &v)?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_SIGNATURE_TEXT") {
            self.signature.text = v;
        }
        // Empty GRAMCP_SIGNATURE_OPT_OUT_TOKEN intentionally disables opt-out.
        if let Some(v) = get_env("GRAMCP_SIGNATURE_OPT_OUT_TOKEN") {
            self.signature.opt_out_token = v;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_SAFE_DELETE_ONLY") {
            self.safe_delete_only = parse_bool_env("GRAMCP_SAFE_DELETE_ONLY", &v)?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_SAFE_DELETE_WINDOW_MINS") {
            self.safe_delete_window_mins = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_SAFE_DELETE_WINDOW_MINS: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_MAX_SCHEDULE_HORIZON_DAYS") {
            self.max_schedule_horizon_days = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_MAX_SCHEDULE_HORIZON_DAYS: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_WHITELIST_MODE") {
            self.whitelist_mode = match v.trim().to_ascii_lowercase().as_str() {
                "strict" => WhitelistMode::Strict,
                "off" => WhitelistMode::Off,
                _ => {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("invalid GRAMCP_WHITELIST_MODE: {v}"),
                    ));
                }
            };
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TELEGRAM_API_ID")
            .or_else(|| get_non_empty_env("TELEGRAM_API_ID"))
        {
            self.telegram.api_id = Some(v.trim().parse::<i32>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid TELEGRAM_API_ID: {v}"),
                )
            })?);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TELEGRAM_API_HASH")
            .or_else(|| get_non_empty_env("TELEGRAM_API_HASH"))
        {
            self.telegram.api_hash = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_SESSION_DB_PATH") {
            self.telegram.session_db_path = PathBuf::from(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_ADMIN_PASSWORD") {
            self.settings_auth.admin_password = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_ADMIN_PASSWORD_HASH") {
            self.settings_auth.admin_password_hash = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_CF_TEAM_DOMAIN") {
            self.settings_auth.cf_team_domain = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_CF_AUD") {
            self.settings_auth.cf_aud = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_CF_EMAILS") {
            let parsed = parse_csv_env(&v);
            if !parsed.is_empty() {
                self.settings_auth.cf_emails = parsed;
            }
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TRUSTED_PROXY_HEADER") {
            self.settings_auth.trusted_proxy_header = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TRUSTED_PROXY_USERS") {
            let parsed = parse_csv_env(&v);
            if !parsed.is_empty() {
                self.settings_auth.trusted_proxy_users = parsed;
            }
        }
        if let Some(v) = get_non_empty_env("GRAMCP_TRUSTED_PROXY_CIDRS") {
            let parsed = parse_csv_env(&v);
            if !parsed.is_empty() {
                self.settings_auth.trusted_proxy_cidrs = parsed;
            }
        }
        if let Some(v) = get_non_empty_env("GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS") {
            let parsed = parse_csv_env(&v);
            if !parsed.is_empty() {
                self.settings_auth.cf_connecting_ip_trusted_cidrs = parsed;
            }
        }
        if let Some(v) = get_non_empty_env("GRAMCP_COOKIE_SECRET") {
            self.settings_auth.cookie_secret = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_ALLOWED_HOSTS") {
            let parsed = parse_csv_env(&v);
            if !parsed.is_empty() {
                self.allowed_hosts = parsed;
            }
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_ENABLED") {
            self.oauth.enabled = parse_bool_env("GRAMCP_OAUTH_ENABLED", &v)?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_ISSUER") {
            self.oauth.issuer = Some(v);
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_ACCESS_TTL_SECS") {
            self.oauth.access_token_ttl_secs = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_OAUTH_ACCESS_TTL_SECS: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_REFRESH_TTL_DAYS") {
            self.oauth.refresh_token_ttl_days = v.trim().parse::<u64>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_OAUTH_REFRESH_TTL_DAYS: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_ALLOW_DCR") {
            self.oauth.allow_dynamic_registration = parse_bool_env("GRAMCP_OAUTH_ALLOW_DCR", &v)?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_OAUTH_MAX_CLIENTS") {
            self.oauth.max_registered_clients = v.trim().parse::<u32>().map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid GRAMCP_OAUTH_MAX_CLIENTS: {v}"),
                )
            })?;
        }
        if let Some(v) = get_non_empty_env("GRAMCP_DEFAULT_ACCOUNT") {
            self.default_account = Some(v);
        }
        if validate_after {
            self.validate()
        } else {
            Ok(())
        }
    }

    /// Resolves configured Telegram accounts (or legacy single-account default) fail-closed.
    pub fn resolve_accounts(&self) -> Result<ResolvedAccounts, SecurityError> {
        if self.accounts.is_empty() {
            let raw_alias = self
                .default_account
                .as_deref()
                .unwrap_or(DEFAULT_ACCOUNT_ID);
            let id = AccountId::parse(raw_alias)?;
            return Ok(ResolvedAccounts {
                default_account: id.clone(),
                accounts: vec![ResolvedAccount {
                    id: id.clone(),
                    display_name: id.as_str().to_string(),
                    is_default: true,
                    config: self.clone(),
                }],
            });
        }

        let mut parsed_accounts = BTreeMap::new();
        for (raw_key, acc) in &self.accounts {
            let id = AccountId::parse(raw_key)?;
            if parsed_accounts.insert(id.clone(), acc).is_some() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("duplicate account alias: {id}"),
                ));
            }
        }

        let default_account = match &self.default_account {
            Some(raw) => {
                let id = AccountId::parse(raw)?;
                if !parsed_accounts.contains_key(&id) {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!(
                            "default_account '{id}' does not match any configured [accounts.*] entry"
                        ),
                    ));
                }
                id
            }
            None => {
                if parsed_accounts.len() == 1 {
                    parsed_accounts.keys().next().cloned().ok_or_else(|| {
                        SecurityError::new(SecurityReason::InvalidInput, "no accounts configured")
                    })?
                } else if parsed_accounts.contains_key(&AccountId::default_account()) {
                    AccountId::default_account()
                } else {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "default_account must be set when multiple [accounts.*] are configured without a 'default' alias",
                    ));
                }
            }
        };

        let session_dir = self
            .telegram
            .session_db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("data"));

        let mut seen_sessions: BTreeMap<PathBuf, AccountId> = BTreeMap::new();
        let mut resolved = Vec::with_capacity(parsed_accounts.len());

        for (id, acc) in parsed_accounts {
            let session_db_path = acc
                .session_db_path
                .clone()
                .unwrap_or_else(|| session_dir.join(format!("session_{}.db", id.as_str())));

            let mut acct_cfg = self.clone();
            acct_cfg.accounts.clear();
            acct_cfg.default_account = Some(id.as_str().to_string());
            acct_cfg.telegram.session_db_path = session_db_path;
            acct_cfg.bearer_token = match acc.bearer_token.as_deref() {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.chars().count() < 32 {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!(
                                "accounts.{id}.bearer_token must be at least 32 characters whenever set"
                            ),
                        ));
                    }
                    Some(trimmed.to_string())
                }
                None => None,
            };
            if let Some(api_id) = acc.api_id {
                acct_cfg.telegram.api_id = Some(api_id);
            }
            if let Some(ref api_hash) = acc.api_hash {
                acct_cfg.telegram.api_hash = Some(api_hash.clone());
            }
            if let Some(ref hard_ceiling) = acc.hard_ceiling {
                acct_cfg.hard_ceiling = hard_ceiling.clone();
            }
            if let Some(whitelist_mode) = acc.whitelist_mode {
                acct_cfg.whitelist_mode = whitelist_mode;
            }
            if let Some(ref outbox_dir) = acc.outbox_dir {
                acct_cfg.outbox_dir = outbox_dir.clone();
            }
            if let Some(ref inbox_dir) = acc.inbox_dir {
                acct_cfg.inbox_dir = Some(inbox_dir.clone());
            }
            if let Some(media_max_bytes) = acc.media_max_bytes {
                acct_cfg.media_max_bytes = media_max_bytes;
            }
            if let Some(in_memory_media_max_bytes) = acc.in_memory_media_max_bytes {
                acct_cfg.in_memory_media_max_bytes = in_memory_media_max_bytes;
            } else if acct_cfg.media_max_bytes > 0
                && acct_cfg.in_memory_media_max_bytes > acct_cfg.media_max_bytes
            {
                acct_cfg.in_memory_media_max_bytes = acct_cfg.media_max_bytes;
            }
            if let Some(safe_delete_only) = acc.safe_delete_only {
                acct_cfg.safe_delete_only = safe_delete_only;
            }
            if let Some(safe_delete_window_mins) = acc.safe_delete_window_mins {
                acct_cfg.safe_delete_window_mins = safe_delete_window_mins;
            }
            if let Some(max_schedule_horizon_days) = acc.max_schedule_horizon_days {
                acct_cfg.max_schedule_horizon_days = max_schedule_horizon_days;
            }
            if let Some(ref rate_limit) = acc.rate_limit {
                if let Some(global_per_hour) = rate_limit.global_per_hour {
                    acct_cfg.rate_limit.global_per_hour = global_per_hour;
                }
                if let Some(per_chat_per_hour) = rate_limit.per_chat_per_hour {
                    acct_cfg.rate_limit.per_chat_per_hour = per_chat_per_hour;
                }
            }
            if let Some(ref signature) = acc.signature {
                if let Some(enabled) = signature.enabled {
                    acct_cfg.signature.enabled = enabled;
                }
                if let Some(ref text) = signature.text {
                    acct_cfg.signature.text = text.clone();
                }
                if let Some(ref opt_out_token) = signature.opt_out_token {
                    acct_cfg.signature.opt_out_token = opt_out_token.clone();
                }
                if let Some(ref collapse_label) = signature.collapse_label {
                    acct_cfg.signature.collapse_label = collapse_label.clone();
                }
            }

            validate_account_invariants(&acct_cfg, Some(&id))?;

            let norm_state = normalize_db_path(&self.state_db_path);
            let norm_session = normalize_db_path(&acct_cfg.telegram.session_db_path);
            if norm_session == norm_state {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "accounts.{id}.session_db_path '{}' cannot collide with state_db_path",
                        norm_session.display()
                    ),
                ));
            }
            if let Some(existing_id) = seen_sessions.insert(norm_session.clone(), id.clone()) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "accounts '{existing_id}' and '{id}' resolve to the same session_db_path '{}'",
                        norm_session.display()
                    ),
                ));
            }

            let display_name = acc
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(id.as_str())
                .to_string();

            resolved.push(ResolvedAccount {
                is_default: id == default_account,
                id,
                display_name,
                config: acct_cfg,
            });
        }

        Ok(ResolvedAccounts {
            default_account,
            accounts: resolved,
        })
    }

    /// Resolves a single configured account by optional alias, falling back to the default when `None` or blank.
    pub fn resolve_account(&self, alias: Option<&str>) -> Result<ResolvedAccount, SecurityError> {
        let resolved = self.resolve_accounts()?;
        let target_id = match alias {
            Some(raw) if !raw.trim().is_empty() => AccountId::parse(raw)?,
            _ => resolved.default_account.clone(),
        };
        resolved
            .accounts
            .into_iter()
            .find(|acc| acc.id == target_id)
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("unknown account alias: {target_id}"),
                )
            })
    }

    /// Performs fail-closed validation on configuration invariants.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if is_blank_path(&self.state_db_path) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "state_db_path cannot be empty or blank",
            ));
        }
        validate_account_invariants(self, None)?;
        if normalize_db_path(&self.telegram.session_db_path)
            == normalize_db_path(&self.state_db_path)
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.session_db_path cannot collide with state_db_path",
            ));
        }
        if let Some(ref token) = self.bearer_token
            && token.trim().chars().count() < 32
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "bearer_token must be at least 32 characters whenever set",
            ));
        }
        for cidr in self
            .settings_auth
            .trusted_proxy_cidrs
            .iter()
            .chain(&self.settings_auth.cf_connecting_ip_trusted_cidrs)
        {
            IpCidr::parse(cidr)
                .map_err(|msg| SecurityError::new(SecurityReason::InvalidInput, msg))?;
        }
        if let Some(ref raw_header) = self.settings_auth.trusted_proxy_header {
            let trimmed = raw_header.trim();
            if trimmed.is_empty() || HeaderName::from_bytes(trimmed.as_bytes()).is_err() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "settings_auth.trusted_proxy_header must be a valid HTTP header name",
                ));
            }
            if self.settings_auth.trusted_proxy_users.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "settings_auth.trusted_proxy_header requires at least one entry in settings_auth.trusted_proxy_users",
                ));
            }
        } else if !self.settings_auth.trusted_proxy_users.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "settings_auth.trusted_proxy_users requires settings_auth.trusted_proxy_header",
            ));
        }
        if self
            .settings_auth
            .trusted_proxy_users
            .iter()
            .any(|u| u.trim().is_empty())
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "trusted_proxy_users cannot contain blank entries",
            ));
        }
        let has_cf_domain = self
            .settings_auth
            .cf_team_domain
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty());
        let has_cf_aud = self
            .settings_auth
            .cf_aud
            .as_deref()
            .is_some_and(|a| !a.trim().is_empty());
        if has_cf_domain != has_cf_aud {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "settings_auth.cf_team_domain and settings_auth.cf_aud must both be set together",
            ));
        }
        if !self.settings_auth.cf_emails.is_empty() && !(has_cf_domain && has_cf_aud) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "settings_auth.cf_emails requires both settings_auth.cf_team_domain and settings_auth.cf_aud",
            ));
        }
        if self
            .settings_auth
            .cf_emails
            .iter()
            .any(|email| email.trim().is_empty())
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "settings_auth.cf_emails cannot contain blank entries",
            ));
        }
        if let Some(team_domain) = self
            .settings_auth
            .cf_team_domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            crate::settings::auth::normalize_cf_team_host(team_domain)
                .map_err(|msg| SecurityError::new(SecurityReason::InvalidInput, msg))?;
        }
        if let Some(hash) = self
            .settings_auth
            .admin_password_hash
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            let parsed = argon2::password_hash::phc::PasswordHash::new(hash).map_err(|err| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid settings_auth.admin_password_hash: {err}"),
                )
            })?;
            if parsed.algorithm.as_str() != "argon2id"
                || parsed.salt.is_none()
                || parsed.hash.is_none()
                || argon2::Params::try_from(&parsed).is_err()
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "settings_auth.admin_password_hash must be a valid Argon2id PHC hash",
                ));
            }
        }
        if !(1..=86_400).contains(&self.oauth.access_token_ttl_secs) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "oauth.access_token_ttl_secs must be between 1 and 86400 seconds",
            ));
        }
        if !(1..=365).contains(&self.oauth.refresh_token_ttl_days) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "oauth.refresh_token_ttl_days must be between 1 and 365 days",
            ));
        }
        if self.oauth.enabled {
            let issuer = self.oauth.issuer.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "oauth.issuer is required when oauth.enabled is true",
                )
            })?;
            validate_base_url("oauth.issuer", issuer)?;
            if !self.settings_auth.is_any_adapter_configured() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "oauth.enabled requires at least one settings_auth adapter to authenticate /oauth/authorize",
                ));
            }
            if self.oauth.allow_dynamic_registration && self.oauth.max_registered_clients == 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "oauth.max_registered_clients must be greater than zero when dynamic registration is enabled",
                ));
            }
        }
        if let Some(public_url) = self.public_url.as_deref() {
            validate_base_url("public_url", public_url)?;
        }
        if self.transport == TransportMode::Http {
            if self.http_bind.trim().is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "http_bind cannot be empty in HTTP transport mode",
                ));
            }
            if self.bearer_token.is_none()
                && !self.oauth.enabled
                && !self.has_any_account_bearer_token()
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "HTTP mode requires bearer_token (>= 32 chars) or oauth.enabled = true",
                ));
            }
            // The trusted proxy header adapter authenticates any loopback peer that sends the
            // header. Without a Host allowlist, a DNS-rebinding page that resolves to loopback
            // could set that header itself, so the allowlist must stay active in this setup.
            if self.settings_auth.is_trusted_proxy_adapter_configured()
                && crate::mcp::http::host_allowlist_disabled(self)
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "allowed_hosts must be set (or oauth.issuer configured) when \
                     settings_auth.trusted_proxy_header is used with a wildcard http_bind, \
                     otherwise Host validation is disabled for /settings",
                ));
            }
        }
        self.resolve_accounts()?;
        Ok(())
    }

    /// Base URL clients can reach this server at, without a trailing slash.
    ///
    /// Taken from configuration only, never from a request's `Host` header. `None` when the server
    /// speaks stdio or its public address is unknown.
    pub fn client_base_url(&self) -> Option<String> {
        if self.transport != TransportMode::Http {
            return None;
        }
        if let Some(public_url) = self.public_url.as_deref() {
            return Some(public_url.trim_end_matches('/').to_string());
        }
        if self.oauth.enabled
            && let Some(issuer) = self.oauth.issuer.as_deref()
        {
            return Some(issuer.trim_end_matches('/').to_string());
        }
        let bind = self.http_bind.trim();
        bind.parse::<std::net::SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_loopback())
            .then(|| format!("http://{bind}"))
    }

    /// Compares a candidate HTTP bearer token against the root token in constant time.
    pub fn verify_bearer_token(&self, candidate: &str) -> bool {
        match self.bearer_token.as_deref().map(str::trim) {
            Some(expected) if expected.chars().count() >= 32 => {
                ct_eq_secret(expected.as_bytes(), candidate.as_bytes())
            }
            _ => false,
        }
    }

    /// Compares a candidate HTTP bearer token against a specific account alias token in constant time without cross-leaking.
    pub fn verify_account_bearer_token(&self, alias: &str, candidate: &str) -> bool {
        let mut matched = Choice::from(0u8);
        for (acc_alias, acc) in &self.accounts {
            if let Some(expected) = acc.bearer_token.as_deref().map(str::trim)
                && expected.chars().count() >= 32
            {
                let alias_ok = Choice::from(u8::from(acc_alias == alias));
                let lhs = Sha256::digest(expected.as_bytes());
                let rhs = Sha256::digest(candidate.as_bytes());
                let token_ok = lhs.as_slice().ct_eq(rhs.as_slice());
                matched |= alias_ok & token_ok;
            }
        }
        bool::from(matched)
    }

    /// Returns true if any configured `[accounts.<alias>]` declares a valid bearer token.
    pub fn has_any_account_bearer_token(&self) -> bool {
        self.accounts.values().any(|acc| {
            acc.bearer_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|t| t.chars().count() >= 32)
        })
    }

    /// Collects all trimmed per-account MCP bearer tokens (`>= 32` chars).
    pub fn account_bearer_tokens(&self) -> Vec<String> {
        self.accounts
            .values()
            .filter_map(|acc| acc.bearer_token.as_deref().map(str::trim))
            .filter(|tok| tok.chars().count() >= 32)
            .map(str::to_string)
            .collect()
    }

    /// Collects the root MCP bearer token plus all per-account MCP bearer tokens.
    pub fn all_mcp_bearer_tokens(&self) -> Vec<String> {
        let mut tokens = Vec::new();
        if let Some(root) = self
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|t| t.chars().count() >= 32)
        {
            tokens.push(root.to_string());
        }
        for tok in self.account_bearer_tokens() {
            if !tokens.iter().any(|existing| existing == &tok) {
                tokens.push(tok);
            }
        }
        tokens
    }
}

/// Compares two secret byte slices in constant time via fixed-length SHA-256 digests.
pub fn ct_eq_secret(a: &[u8], b: &[u8]) -> bool {
    let lhs = Sha256::digest(a);
    let rhs = Sha256::digest(b);
    bool::from(lhs.as_slice().ct_eq(rhs.as_slice()))
}

fn is_blank_path(path: &Path) -> bool {
    path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty())
}

fn validate_account_invariants(
    cfg: &Config,
    account: Option<&AccountId>,
) -> Result<(), SecurityError> {
    let prefix = match account {
        Some(id) => format!("accounts.{id}."),
        None => String::new(),
    };
    if is_blank_path(&cfg.telegram.session_db_path) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}telegram.session_db_path cannot be empty or blank"),
        ));
    }
    if let Some(api_id) = cfg.telegram.api_id
        && api_id <= 0
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}telegram.api_id must be positive"),
        ));
    }
    if let Some(ref api_hash) = cfg.telegram.api_hash
        && api_hash.trim().is_empty()
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}telegram.api_hash cannot be blank"),
        ));
    }
    if is_blank_path(&cfg.outbox_dir) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}outbox_dir cannot be empty or blank"),
        ));
    }
    if let Some(ref inbox_dir) = cfg.inbox_dir
        && is_blank_path(inbox_dir)
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}inbox_dir cannot be empty or blank"),
        ));
    }
    if cfg.media_max_bytes == 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}media_max_bytes must be greater than zero"),
        ));
    }
    if cfg.in_memory_media_max_bytes == 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{prefix}in_memory_media_max_bytes must be greater than zero"),
        ));
    }
    if cfg.in_memory_media_max_bytes > cfg.media_max_bytes {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "{prefix}in_memory_media_max_bytes ({}) cannot exceed media_max_bytes ({})",
                cfg.in_memory_media_max_bytes, cfg.media_max_bytes
            ),
        ));
    }
    if !(1..=MAX_SCHEDULE_HORIZON_DAYS_CEILING).contains(&cfg.max_schedule_horizon_days) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "{prefix}max_schedule_horizon_days must be between 1 and {MAX_SCHEDULE_HORIZON_DAYS_CEILING}"
            ),
        ));
    }
    Ok(())
}

pub(crate) fn normalize_db_path_with_rules(
    path: &Path,
    case_insensitive: bool,
    trim_windows_trailing: bool,
) -> PathBuf {
    use std::path::Prefix;

    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }

    let mut clean = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    let drive = format!("{}:", (letter as char).to_ascii_uppercase());
                    clean.push(drive);
                }
                Prefix::VerbatimUNC(server, share) | Prefix::UNC(server, share) => {
                    let mut unc = std::ffi::OsString::from(r"\\");
                    if case_insensitive {
                        match (server.to_str(), share.to_str()) {
                            (Some(srv), Some(sh)) => {
                                unc.push(srv.to_lowercase());
                                unc.push(r"\");
                                unc.push(sh.to_lowercase());
                            }
                            _ => {
                                unc.push(server);
                                unc.push(r"\");
                                unc.push(share);
                            }
                        }
                    } else {
                        unc.push(server);
                        unc.push(r"\");
                        unc.push(share);
                    }
                    clean.push(unc);
                }
                _ => {
                    if case_insensitive && let Some(s) = p.as_os_str().to_str() {
                        clean.push(s.to_lowercase());
                    } else {
                        clean.push(p.as_os_str());
                    }
                }
            },
            Component::RootDir => {
                clean.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = clean
                    .components()
                    .next_back()
                    .is_some_and(|c| matches!(c, Component::Normal(_)));
                if can_pop {
                    clean.pop();
                } else if !has_root {
                    clean.push("..");
                }
            }
            Component::Normal(s) => {
                if let Some(raw) = s.to_str() {
                    let mut normalized = raw;
                    if trim_windows_trailing {
                        let trimmed = normalized.trim_end_matches(['.', ' ']);
                        if !trimmed.is_empty() {
                            normalized = trimmed;
                        }
                    }
                    if case_insensitive {
                        clean.push(normalized.to_lowercase());
                    } else {
                        clean.push(normalized);
                    }
                } else {
                    clean.push(s);
                }
            }
        }
    }
    clean
}

pub(crate) fn normalize_db_path(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let clean = normalize_db_path_with_rules(&abs, false, false);
    let mut cursor: &Path = &clean;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let resolved = loop {
        if let Ok(mut base) = std::fs::canonicalize(cursor) {
            for part in tail.into_iter().rev() {
                base.push(part);
            }
            break base;
        }
        let Some(name) = cursor.file_name() else {
            break clean;
        };
        let Some(parent) = cursor.parent() else {
            break clean;
        };
        tail.push(name.to_os_string());
        cursor = parent;
    };
    normalize_db_path_with_rules(
        &resolved,
        cfg!(any(windows, target_os = "macos")),
        cfg!(windows),
    )
}

fn validate_base_url(field: &str, value: &str) -> Result<(), SecurityError> {
    if value.is_empty()
        || value != value.trim()
        || value.contains(char::is_whitespace)
        || value.ends_with('/')
        || value.contains(['?', '#', '@', '\\'])
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "{field} must be a clean base URL without trailing slash, query, fragment, or userinfo"
            ),
        ));
    }

    let url = reqwest::Url::parse(value).map_err(|_| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{field} must be a valid URL"),
        )
    })?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "{field} must be a clean base URL at root path without userinfo, query, or fragment"
            ),
        ));
    }

    match url.scheme() {
        "https" => {
            if url.host_str().is_none_or(str::is_empty) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("{field} HTTPS URL must specify a host"),
                ));
            }
            Ok(())
        }
        "http" => {
            let host_str = url.host_str().unwrap_or("");
            let is_loopback = host_str.eq_ignore_ascii_case("localhost")
                || host_str
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host_str)
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if is_loopback {
                Ok(())
            } else {
                Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "{field} must use https:// (or http://localhost / http://127.0.0.1 / http://[::1] for local development)"
                    ),
                ))
            }
        }
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "{field} must use https:// (or http://localhost / http://127.0.0.1 / http://[::1] for local development)"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn http_mode_requires_32_char_bearer_token() {
        let bad = r#"
            transport = "http"
            bearer_token = "too-short"
        "#;
        let err = Config::from_toml_str(bad).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let missing = r#"
            transport = "http"
        "#;
        let err = Config::from_toml_str(missing).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let valid = format!(
            "transport = \"http\"\nbearer_token = \"{}\"\n",
            "a".repeat(32)
        );
        let cfg = Config::from_toml_str(&valid).unwrap();
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(cfg.bearer_token.as_deref().map(str::len), Some(32));
    }

    #[test]
    fn hard_ceiling_parses_list_or_single_tier() {
        let list_toml = r#"
            hard_ceiling = ["read", "organize", "send", "moderate"]
        "#;
        let cfg = Config::from_toml_str(list_toml).unwrap();
        assert!(cfg.hard_ceiling.contains(&ToolTier::Moderate));
        assert!(!cfg.hard_ceiling.contains(&ToolTier::Destructive));

        let single_toml = r#"
            hard_ceiling = "send"
        "#;
        let cfg = Config::from_toml_str(single_toml).unwrap();
        assert_eq!(
            cfg.hard_ceiling,
            [ToolTier::Read, ToolTier::Organize, ToolTier::Send]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn env_overrides_apply_and_fail_closed_on_invalid_values() {
        let mut cfg = Config::default();
        let vars = HashMap::from([
            ("GRAMCP_WHITELIST_MODE", "off"),
            ("GRAMCP_RATE_LIMIT_GLOBAL_PER_HOUR", "120"),
            ("GRAMCP_RATE_LIMIT_PER_CHAT_PER_HOUR", "15"),
            ("GRAMCP_HARD_CEILING", "read,send"),
            ("GRAMCP_SAFE_DELETE_WINDOW_MINS", "30"),
            ("GRAMCP_MAX_SCHEDULE_HORIZON_DAYS", "14"),
        ]);
        assert_eq!(
            Config::default().max_schedule_horizon_days,
            DEFAULT_MAX_SCHEDULE_HORIZON_DAYS
        );
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.max_schedule_horizon_days, 14);
        assert_eq!(cfg.whitelist_mode, WhitelistMode::Off);
        assert_eq!(cfg.rate_limit.global_per_hour, 120);
        assert_eq!(cfg.rate_limit.per_chat_per_hour, 15);
        assert_eq!(cfg.safe_delete_window_mins, 30);
        assert_eq!(
            cfg.hard_ceiling,
            [ToolTier::Read, ToolTier::Send].into_iter().collect()
        );

        let bad_vars = HashMap::from([("GRAMCP_MEDIA_MAX_BYTES", "not-a-number")]);
        let err = cfg
            .apply_env_with(|k| bad_vars.get(k).map(|v| (*v).to_string()))
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let bad_horizon = HashMap::from([("GRAMCP_MAX_SCHEDULE_HORIZON_DAYS", "soon")]);
        let err = cfg
            .apply_env_with(|k| bad_horizon.get(k).map(|v| (*v).to_string()))
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn schedule_horizon_must_be_within_one_day_and_one_year() {
        for days in [0u64, MAX_SCHEDULE_HORIZON_DAYS_CEILING + 1] {
            let cfg = Config {
                max_schedule_horizon_days: days,
                ..Config::default()
            };
            let err = cfg.validate().unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput);
            assert!(err.message.contains("max_schedule_horizon_days"));
        }
        let cfg = Config {
            max_schedule_horizon_days: MAX_SCHEDULE_HORIZON_DAYS_CEILING,
            ..Config::default()
        };
        cfg.validate().unwrap();
    }

    #[test]
    fn load_missing_explicit_file_fails_closed() {
        let err = Config::load(Some(Path::new("/nonexistent/gramcp/config.toml"))).unwrap_err();
        assert_eq!(err.reason, SecurityReason::FileNotFound);
    }

    #[test]
    fn load_validates_after_applying_env_overrides() {
        use std::io::Write;

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "transport = \"http\"").unwrap();

        let err = Config::load_with(Some(tmp.path()), |_| None).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let token = "b".repeat(32);
        let cfg = Config::load_with(Some(tmp.path()), |key| {
            (key == "GRAMCP_BEARER_TOKEN").then(|| token.clone())
        })
        .unwrap();
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(cfg.bearer_token.as_deref(), Some(token.as_str()));
    }

    #[test]
    fn telegram_and_settings_auth_env_overrides_and_example_toml() {
        let example = include_str!("../config.example.toml");
        let parsed = Config::from_toml_str(example).unwrap();
        assert_eq!(
            parsed.telegram.session_db_path,
            PathBuf::from("data/session.db")
        );
        assert!(!parsed.settings_auth.is_any_adapter_configured());

        let mut cfg = Config::default();
        assert_eq!(cfg.http_bind, "127.0.0.1:8020");

        let vars = HashMap::from([
            ("TELEGRAM_API_ID", "123456"),
            ("GRAMCP_TELEGRAM_API_HASH", "deadbeefhash"),
            ("GRAMCP_SESSION_DB_PATH", "/tmp/tg-session.db"),
            ("GRAMCP_ADMIN_PASSWORD", "s3cret-pass"),
            ("GRAMCP_CF_TEAM_DOMAIN", "example.cloudflareaccess.com"),
            ("GRAMCP_CF_AUD", "aud-123"),
            ("GRAMCP_CF_EMAILS", "admin@example.com, ops@example.com"),
            ("GRAMCP_TRUSTED_PROXY_HEADER", "X-Forwarded-User"),
            ("GRAMCP_TRUSTED_PROXY_USERS", "alice,bob"),
            ("GRAMCP_COOKIE_SECRET", "cookie-signing-key"),
        ]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.telegram.api_id, Some(123_456));
        assert_eq!(cfg.telegram.api_hash.as_deref(), Some("deadbeefhash"));
        assert_eq!(
            cfg.telegram.session_db_path,
            PathBuf::from("/tmp/tg-session.db")
        );
        assert!(cfg.settings_auth.is_any_adapter_configured());
        assert_eq!(
            cfg.settings_auth.cf_emails,
            vec!["admin@example.com", "ops@example.com"]
        );
        assert_eq!(cfg.settings_auth.trusted_proxy_users, vec!["alice", "bob"]);

        let bad_id = HashMap::from([("GRAMCP_TELEGRAM_API_ID", "-5")]);
        assert_eq!(
            cfg.apply_env_with(|k| bad_id.get(k).map(|v| (*v).to_string()))
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
    }

    fn trusted_proxy_http_config(bind: &str) -> Config {
        Config {
            transport: TransportMode::Http,
            http_bind: bind.to_string(),
            bearer_token: Some("b".repeat(32)),
            settings_auth: SettingsAuthConfig {
                trusted_proxy_header: Some("X-Forwarded-User".to_string()),
                trusted_proxy_users: vec!["operator".to_string()],
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        }
    }

    #[test]
    fn trusted_proxy_header_on_wildcard_bind_requires_allowed_hosts() {
        for bind in ["0.0.0.0:8020", "[::]:8020"] {
            let cfg = trusted_proxy_http_config(bind);
            let err = cfg.validate().unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput, "bind {bind}");
            assert!(
                err.to_string().contains("allowed_hosts"),
                "error must name allowed_hosts: {err}"
            );
        }

        // Entries that normalize to nothing do not count as a configured host.
        let mut blank = trusted_proxy_http_config("0.0.0.0:8020");
        blank.allowed_hosts = vec!["   ".to_string()];
        assert_eq!(
            blank.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn trusted_proxy_header_on_wildcard_bind_ok_with_allowed_hosts() {
        let mut cfg = trusted_proxy_http_config("0.0.0.0:8020");
        cfg.allowed_hosts = vec!["gramcp.example.com".to_string()];
        cfg.validate().unwrap();
    }

    #[test]
    fn trusted_proxy_header_on_wildcard_bind_ok_with_oauth_issuer() {
        let mut cfg = trusted_proxy_http_config("0.0.0.0:8020");
        cfg.oauth.enabled = true;
        cfg.oauth.issuer = Some("https://mcp.example.com".to_string());
        cfg.validate().unwrap();
    }

    #[test]
    fn trusted_proxy_header_on_loopback_bind_unchanged() {
        trusted_proxy_http_config("127.0.0.1:8020")
            .validate()
            .unwrap();
    }

    #[test]
    fn password_adapter_on_wildcard_bind_without_allowed_hosts_unchanged() {
        let mut cfg = trusted_proxy_http_config("0.0.0.0:8020");
        cfg.settings_auth = SettingsAuthConfig {
            admin_password: Some("owner-pass".to_string()),
            ..SettingsAuthConfig::default()
        };
        cfg.validate().unwrap();
    }

    #[test]
    fn trusted_proxy_header_on_stdio_wildcard_bind_unchanged() {
        let mut cfg = trusted_proxy_http_config("0.0.0.0:8020");
        cfg.transport = TransportMode::Stdio;
        cfg.validate().unwrap();
    }

    #[test]
    fn env_loader_rejects_trusted_proxy_header_on_wildcard_bind_without_allowed_hosts() {
        let vars = HashMap::from([
            ("GRAMCP_TRANSPORT", "http"),
            ("GRAMCP_HTTP_BIND", "0.0.0.0:8020"),
            (
                "GRAMCP_BEARER_TOKEN",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            ("GRAMCP_TRUSTED_PROXY_HEADER", "X-Forwarded-User"),
            ("GRAMCP_TRUSTED_PROXY_USERS", "operator"),
        ]);
        let err = Config::load_with(None, |k| vars.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let mut with_hosts = vars.clone();
        with_hosts.insert("GRAMCP_ALLOWED_HOSTS", "gramcp.example.com");
        Config::load_with(None, |k| with_hosts.get(k).map(|v| (*v).to_string())).unwrap();
    }

    #[test]
    fn allowed_hosts_and_oauth_config_validate_fail_closed() {
        let mut cfg = Config::default();
        let vars = HashMap::from([
            ("GRAMCP_TRANSPORT", "http"),
            (
                "GRAMCP_ALLOWED_HOSTS",
                "proxy.example.com, internal.local:8443",
            ),
            ("GRAMCP_OAUTH_ENABLED", "true"),
            ("GRAMCP_OAUTH_ISSUER", "https://mcp.example.com"),
            ("GRAMCP_OAUTH_ACCESS_TTL_SECS", "600"),
            ("GRAMCP_OAUTH_REFRESH_TTL_DAYS", "14"),
            ("GRAMCP_OAUTH_ALLOW_DCR", "false"),
            ("GRAMCP_OAUTH_MAX_CLIENTS", "10"),
            ("GRAMCP_ADMIN_PASSWORD", "owner-pass"),
        ]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(
            cfg.allowed_hosts,
            vec!["proxy.example.com", "internal.local:8443"]
        );
        assert!(cfg.oauth.enabled);
        assert_eq!(cfg.oauth.issuer.as_deref(), Some("https://mcp.example.com"));
        assert_eq!(
            cfg.oauth.issuer_authority().as_deref(),
            Some("mcp.example.com")
        );
        assert_eq!(cfg.oauth.access_token_ttl_secs, 600);
        assert_eq!(cfg.oauth.refresh_token_ttl_days, 14);
        assert!(!cfg.oauth.allow_dynamic_registration);
        assert_eq!(cfg.oauth.max_registered_clients, 10);

        // OAuth enabled without any settings_auth adapter must fail closed.
        let mut no_auth = cfg.clone();
        no_auth.settings_auth = SettingsAuthConfig::default();
        assert_eq!(
            no_auth.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // HTTP mode without bearer_token AND with oauth.enabled = false fails closed.
        let mut http_no_auth = Config {
            transport: TransportMode::Http,
            ..Config::default()
        };
        assert_eq!(
            http_no_auth.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // Short bearer token still fails even when oauth is enabled.
        http_no_auth.oauth = cfg.oauth.clone();
        http_no_auth.settings_auth = cfg.settings_auth.clone();
        http_no_auth.bearer_token = Some("too-short".to_string());
        assert_eq!(
            http_no_auth.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // Issuer validation rejects trailing slash, query, fragment, userinfo, and lookalike localhost.
        for bad_issuer in [
            "http://mcp.example.com",
            "https://mcp.example.com/",
            "https://mcp.example.com?a=1",
            "https://mcp.example.com#frag",
            "https://user@mcp.example.com",
            "http://localhost.attacker.example:8020",
        ] {
            let mut bad_cfg = cfg.clone();
            bad_cfg.oauth.issuer = Some(bad_issuer.to_string());
            assert_eq!(
                bad_cfg.validate().unwrap_err().reason,
                SecurityReason::InvalidInput,
                "issuer should fail: {bad_issuer}"
            );
        }

        // Local dev HTTP loopback issuers pass.
        for dev_issuer in [
            "http://localhost:8020",
            "http://127.0.0.1:8020",
            "http://[::1]:8020",
        ] {
            let mut ok_dev = cfg.clone();
            ok_dev.oauth.issuer = Some(dev_issuer.to_string());
            ok_dev.validate().unwrap();
        }
    }

    #[test]
    fn legacy_single_account_resolves_default_and_rejects_invalid_alias() {
        let cfg = Config::default();
        let resolved = cfg.resolve_accounts().unwrap();
        assert_eq!(resolved.default_account.as_str(), DEFAULT_ACCOUNT_ID);
        assert_eq!(resolved.accounts.len(), 1);
        assert_eq!(resolved.accounts[0].id.as_str(), DEFAULT_ACCOUNT_ID);
        assert_eq!(resolved.accounts[0].display_name, DEFAULT_ACCOUNT_ID);
        assert!(resolved.accounts[0].is_default);

        assert_eq!(
            cfg.resolve_account(None).unwrap().id.as_str(),
            DEFAULT_ACCOUNT_ID
        );
        assert_eq!(
            cfg.resolve_account(Some("")).unwrap().id.as_str(),
            DEFAULT_ACCOUNT_ID
        );
        assert_eq!(
            cfg.resolve_account(Some("   ")).unwrap().id.as_str(),
            DEFAULT_ACCOUNT_ID
        );
        assert_eq!(
            cfg.resolve_account(Some("unknown")).unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let mut custom = Config {
            default_account: Some("work".to_string()),
            ..Config::default()
        };
        custom.validate().unwrap();
        assert_eq!(custom.resolve_account(None).unwrap().id.as_str(), "work");

        custom.default_account = Some("Bad Alias".to_string());
        assert_eq!(
            custom.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn multi_account_inherits_overrides_and_enforces_defaults() {
        let toml = r#"
            default_account = "work"
            hard_ceiling = ["read", "send"]
            whitelist_mode = "strict"
            outbox_dir = "data/outbox"
            media_max_bytes = 1048576
            safe_delete_only = true
            safe_delete_window_mins = 60

            [telegram]
            api_id = 1001
            api_hash = "root-hash"
            session_db_path = "/var/lib/gramcp/session.db"

            [accounts.work]
            label = "  Work Account  "
            hard_ceiling = "moderate"
            whitelist_mode = "off"
            outbox_dir = "data/work_outbox"
            inbox_dir = "data/work_inbox"
            media_max_bytes = 2048
            safe_delete_only = false
            safe_delete_window_mins = 15

            [accounts.work.rate_limit]
            global_per_hour = 30
            per_chat_per_hour = 10

            [accounts.work.signature]
            enabled = false
            text = ""
            opt_out_token = ""
            collapse_label = "[bot]"

            [accounts.personal]
            api_id = 2002
            api_hash = "personal-hash"
            session_db_path = "/var/lib/gramcp/personal.db"
        "#;

        let cfg = Config::from_toml_str(toml).unwrap();
        let resolved = cfg.resolve_accounts().unwrap();
        assert_eq!(resolved.default_account.as_str(), "work");
        assert_eq!(resolved.accounts.len(), 2);

        let personal = cfg.resolve_account(Some("personal")).unwrap();
        assert!(!personal.is_default);
        assert_eq!(personal.display_name, "personal");
        assert_eq!(personal.config.telegram.api_id, Some(2002));
        assert_eq!(
            personal.config.telegram.api_hash.as_deref(),
            Some("personal-hash")
        );
        assert_eq!(
            personal.config.telegram.session_db_path,
            PathBuf::from("/var/lib/gramcp/personal.db")
        );
        assert_eq!(personal.config.whitelist_mode, WhitelistMode::Strict);
        assert_eq!(personal.config.outbox_dir, PathBuf::from("data/outbox"));
        assert!(personal.config.accounts.is_empty());

        let work = cfg.resolve_account(None).unwrap();
        assert!(work.is_default);
        assert_eq!(work.display_name, "Work Account");
        assert_eq!(work.config.telegram.api_id, Some(1001));
        assert_eq!(work.config.telegram.api_hash.as_deref(), Some("root-hash"));
        assert_eq!(
            work.config.telegram.session_db_path,
            PathBuf::from("/var/lib/gramcp/session_work.db")
        );
        assert!(work.config.hard_ceiling.contains(&ToolTier::Moderate));
        assert!(!work.config.hard_ceiling.contains(&ToolTier::Destructive));
        assert_eq!(work.config.whitelist_mode, WhitelistMode::Off);
        assert_eq!(work.config.outbox_dir, PathBuf::from("data/work_outbox"));
        assert_eq!(
            work.config.inbox_dir,
            Some(PathBuf::from("data/work_inbox"))
        );
        assert_eq!(work.config.media_max_bytes, 2048);
        assert!(!work.config.safe_delete_only);
        assert_eq!(work.config.safe_delete_window_mins, 15);
        assert_eq!(work.config.rate_limit.global_per_hour, 30);
        assert!(!work.config.signature.enabled);
    }

    #[test]
    fn multi_account_defaults_and_fail_closed_validation() {
        // Single entry in [accounts.*] becomes default automatically.
        let single = Config::from_toml_str(
            r#"
            [accounts.solo]
            label = "Solo"
            "#,
        )
        .unwrap();
        assert_eq!(
            single.resolve_accounts().unwrap().default_account.as_str(),
            "solo"
        );

        // Multiple entries with 'default' alias select 'default' automatically.
        let with_default = Config::from_toml_str(
            r#"
            [accounts.default]
            [accounts.alt]
            "#,
        )
        .unwrap();
        assert_eq!(
            with_default
                .resolve_accounts()
                .unwrap()
                .default_account
                .as_str(),
            "default"
        );

        // Multiple entries without 'default' and without default_account fail closed.
        let missing_default = Config::from_toml_str(
            r#"
            [accounts.work]
            [accounts.personal]
            "#,
        );
        assert_eq!(
            missing_default.unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // Unknown default_account fails closed.
        let unknown_default = Config::from_toml_str(
            r#"
            default_account = "ghost"
            [accounts.work]
            "#,
        );
        assert_eq!(
            unknown_default.unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // Invalid account alias fails closed (including __global__ and uppercase).
        for bad_alias in ["__global__", "Work", "bad/alias", "has space"] {
            let toml = format!("[accounts.\"{bad_alias}\"]\n");
            assert_eq!(
                Config::from_toml_str(&toml).unwrap_err().reason,
                SecurityReason::InvalidInput,
                "alias '{bad_alias}' should fail"
            );
        }

        // Duplicate lexical session_db_path across accounts fails closed.
        let dup_session = Config::from_toml_str(
            r#"
            default_account = "a"
            [accounts.a]
            session_db_path = "./data/./shared.db"
            [accounts.b]
            session_db_path = "data//shared.db"
            "#,
        );
        assert_eq!(
            dup_session.unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        // Invalid per-account overrides fail closed.
        for bad_override in [
            "api_id = 0",
            "api_hash = \"   \"",
            "media_max_bytes = 0",
            "outbox_dir = \"\"",
            "session_db_path = \"\"",
        ] {
            let toml = format!("default_account = \"a\"\n[accounts.a]\n{bad_override}\n");
            assert_eq!(
                Config::from_toml_str(&toml).unwrap_err().reason,
                SecurityReason::InvalidInput,
                "override '{bad_override}' should fail"
            );
        }
    }

    #[test]
    fn env_default_account_override_applies_and_validates() {
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"
            [accounts.work]
            [accounts.personal]
            "#,
        )
        .unwrap();

        let vars = HashMap::from([("GRAMCP_DEFAULT_ACCOUNT", "personal")]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.resolve_account(None).unwrap().id.as_str(), "personal");

        let bad_vars = HashMap::from([("GRAMCP_DEFAULT_ACCOUNT", "missing")]);
        assert_eq!(
            cfg.apply_env_with(|k| bad_vars.get(k).map(|v| (*v).to_string()))
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn blank_signature_opt_out_token_is_allowed_when_enabled() {
        let root_cfg = Config::from_toml_str(
            r#"
            [signature]
            enabled = true
            text = "\n\n— Sent by AI"
            opt_out_token = ""
            "#,
        )
        .unwrap();
        assert!(root_cfg.signature.enabled);
        assert_eq!(root_cfg.signature.opt_out_token, "");

        let account_cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work.signature]
            enabled = true
            text = "\n\n— Work Bot"
            opt_out_token = ""
            "#,
        )
        .unwrap();
        let work = account_cfg.resolve_account(Some("work")).unwrap();
        assert!(work.config.signature.enabled);
        assert_eq!(work.config.signature.opt_out_token, "");
    }

    #[test]
    fn account_bearer_token_validation_trimming_and_constant_time_isolation() {
        let short_toml = r#"
            default_account = "work"
            [accounts.work]
            bearer_token = "too-short"
        "#;
        assert_eq!(
            Config::from_toml_str(short_toml).unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let ws_short_toml = format!(
            "default_account = \"work\"\n[accounts.work]\nbearer_token = \"   {}   \"\n",
            "x".repeat(30)
        );
        assert_eq!(
            Config::from_toml_str(&ws_short_toml).unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let root_tok = "r".repeat(32);
        let work_tok = "w".repeat(32);
        let cfg = Config::from_toml_str(&format!(
            r#"
            transport = "http"
            bearer_token = "{root_tok}"
            default_account = "work"

            [accounts.work]
            bearer_token = "  {work_tok}  "

            [accounts.personal]
            label = "Personal"
            "#,
        ))
        .unwrap();

        assert!(cfg.verify_bearer_token(&root_tok));
        assert!(!cfg.verify_bearer_token(&work_tok));
        assert!(cfg.verify_account_bearer_token("work", &work_tok));
        assert!(!cfg.verify_account_bearer_token("work", &root_tok));
        assert!(!cfg.verify_account_bearer_token("personal", &work_tok));
        assert!(!cfg.verify_account_bearer_token("unknown", &work_tok));

        let work_resolved = cfg.resolve_account(Some("work")).unwrap();
        assert_eq!(
            work_resolved.config.bearer_token.as_deref(),
            Some(work_tok.as_str())
        );
        let personal_resolved = cfg.resolve_account(Some("personal")).unwrap();
        assert_eq!(personal_resolved.config.bearer_token, None);

        assert_eq!(cfg.account_bearer_tokens(), vec![work_tok.clone()]);
        assert_eq!(cfg.all_mcp_bearer_tokens(), vec![root_tok, work_tok]);

        // Per-account bearer token alone satisfies HTTP transport auth requirement.
        let per_acc_only = Config::from_toml_str(&format!(
            "transport = \"http\"\ndefault_account = \"work\"\n[accounts.work]\nbearer_token = \"{}\"\n",
            "k".repeat(32)
        ))
        .unwrap();
        assert!(per_acc_only.has_any_account_bearer_token());
    }

    #[test]
    fn in_memory_media_max_bytes_defaults_env_and_validation() {
        let mut cfg = Config::default();
        assert_eq!(cfg.in_memory_media_max_bytes, 4 * 1024 * 1024);

        let vars = HashMap::from([("GRAMCP_IN_MEMORY_MEDIA_MAX_BYTES", "1048576")]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(cfg.in_memory_media_max_bytes, 1_048_576);

        let zero_vars = HashMap::from([("GRAMCP_IN_MEMORY_MEDIA_MAX_BYTES", "0")]);
        assert_eq!(
            cfg.apply_env_with(|k| zero_vars.get(k).map(|v| (*v).to_string()))
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );

        let too_big = Config::from_toml_str(
            r#"
            media_max_bytes = 1024
            in_memory_media_max_bytes = 2048
            "#,
        );
        assert_eq!(too_big.unwrap_err().reason, SecurityReason::InvalidInput);

        let acc_bad = Config::from_toml_str(
            r#"
            default_account = "work"
            [accounts.work]
            media_max_bytes = 4096
            in_memory_media_max_bytes = 8192
            "#,
        );
        assert_eq!(acc_bad.unwrap_err().reason, SecurityReason::InvalidInput);

        let acc_zero = Config::from_toml_str(
            r#"
            default_account = "work"
            [accounts.work]
            in_memory_media_max_bytes = 0
            "#,
        );
        assert_eq!(acc_zero.unwrap_err().reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn proxy_trust_warnings_flag_shared_lockout_bucket_without_proxy_cidrs() {
        let mut cfg = Config {
            transport: TransportMode::Http,
            http_bind: "0.0.0.0:8020".to_string(),
            ..Config::default()
        };
        cfg.settings_auth.admin_password = Some("owner-secret".to_string());
        assert_eq!(cfg.proxy_trust_warnings().len(), 1);

        cfg.settings_auth.trusted_proxy_cidrs = vec!["127.0.0.1/32".to_string(), "::1".to_string()];
        assert_eq!(cfg.proxy_trust_warnings().len(), 1);

        cfg.settings_auth.trusted_proxy_cidrs = vec!["172.16.0.0/12".to_string()];
        assert!(cfg.proxy_trust_warnings().is_empty());

        cfg.settings_auth.trusted_proxy_cidrs.clear();
        cfg.http_bind = "127.0.0.1:8020".to_string();
        assert!(cfg.proxy_trust_warnings().is_empty());

        cfg.http_bind = "0.0.0.0:8020".to_string();
        cfg.settings_auth.admin_password = None;
        assert!(cfg.proxy_trust_warnings().is_empty());

        cfg.settings_auth.admin_password = Some("owner-secret".to_string());
        cfg.transport = TransportMode::Stdio;
        assert!(cfg.proxy_trust_warnings().is_empty());
    }

    #[test]
    fn cf_connecting_ip_trusted_cidrs_env_and_validation() {
        let mut cfg = Config::default();
        assert!(cfg.settings_auth.cf_connecting_ip_trusted_cidrs.is_empty());
        let vars = HashMap::from([(
            "GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS",
            "173.245.48.0/20, 2400:cb00::/32",
        )]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(
            cfg.settings_auth.cf_connecting_ip_trusted_cidrs,
            vec!["173.245.48.0/20", "2400:cb00::/32"]
        );
        cfg.validate().unwrap();

        cfg.settings_auth.cf_connecting_ip_trusted_cidrs = vec!["not-a-cidr".to_string()];
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn trusted_proxy_cidrs_env_and_validation() {
        let mut cfg = Config::default();
        assert!(cfg.settings_auth.trusted_proxy_cidrs.is_empty());

        let vars = HashMap::from([(
            "GRAMCP_TRUSTED_PROXY_CIDRS",
            "172.16.0.0/12, 127.0.0.1, fd00::/8",
        )]);
        cfg.apply_env_with(|k| vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(
            cfg.settings_auth.trusted_proxy_cidrs,
            vec!["172.16.0.0/12", "127.0.0.1", "fd00::/8"]
        );

        for bad_cidr in [
            "not-an-ip",
            "172.16.0.0/33",
            "fd00::/129",
            "10.0.0.1/+8",
            "",
        ] {
            let mut bad_cfg = Config::default();
            bad_cfg.settings_auth.trusted_proxy_cidrs = vec![bad_cidr.to_string()];
            assert_eq!(
                bad_cfg.validate().unwrap_err().reason,
                SecurityReason::InvalidInput,
                "expected invalid CIDR '{bad_cidr}' to fail"
            );
        }
    }

    #[test]
    fn unknown_fields_are_rejected_across_all_config_sections() {
        for bad_toml in [
            "hard_ceilling = [\"read\"]\n",
            "[rate_limit]\nunknown_key = 1\n",
            "[signature]\nunknown_key = true\n",
            "[telegram]\nunknown_key = \"x\"\n",
            "[settings_auth]\ncf_email = [\"a@b.c\"]\n",
            "[oauth]\nunknown_key = true\n",
            "default_account = \"work\"\n[accounts.work]\nunknown_key = 1\n",
        ] {
            let err = Config::from_toml_str(bad_toml).unwrap_err();
            assert_eq!(
                err.reason,
                SecurityReason::InvalidInput,
                "expected unknown field rejection for:\n{bad_toml}"
            );
        }
    }

    #[test]
    fn debug_redacts_all_secret_fields() {
        let mut cfg = Config {
            bearer_token: Some("root-super-secret-bearer-token-value-12345".to_string()),
            telegram: TelegramConfig {
                api_id: Some(12345),
                api_hash: Some("secret-tg-api-hash".to_string()),
                session_db_path: PathBuf::from("data/session.db"),
            },
            settings_auth: SettingsAuthConfig {
                admin_password: Some("secret-admin-pass".to_string()),
                admin_password_hash: Some(
                    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ".to_string(),
                ),
                cookie_secret: Some("secret-cookie-hmac-key".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        cfg.default_account = Some("work".to_string());
        cfg.accounts.insert(
            "work".to_string(),
            AccountConfig {
                bearer_token: Some("work-super-secret-bearer-token-value-12345".to_string()),
                api_hash: Some("work-secret-tg-api-hash".to_string()),
                ..AccountConfig::default()
            },
        );

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        for secret in [
            "root-super-secret-bearer-token-value-12345",
            "secret-tg-api-hash",
            "secret-admin-pass",
            "c2FsdHNhbHQ",
            "secret-cookie-hmac-key",
            "work-super-secret-bearer-token-value-12345",
            "work-secret-tg-api-hash",
        ] {
            assert!(!dbg.contains(secret), "secret leaked into Debug: {dbg}");
        }
    }

    #[test]
    fn ip_cidr_enforces_strict_address_family_and_normalizes_ipv4_mapped() {
        let v6_zero = IpCidr::parse("::/64").unwrap();
        assert!(!v6_zero.contains("1.2.3.4".parse().unwrap()));
        assert!(!v6_zero.contains("::ffff:1.2.3.4".parse().unwrap()));
        assert!(v6_zero.contains("::1".parse().unwrap()));

        let v4_docker = IpCidr::parse("172.16.0.0/12").unwrap();
        assert!(v4_docker.contains("::ffff:172.17.0.2".parse().unwrap()));
        assert!(!v4_docker.contains("fd00::1".parse().unwrap()));

        let v4_all = IpCidr::parse("0.0.0.0/0").unwrap();
        assert!(v4_all.contains("203.0.113.9".parse().unwrap()));
        assert!(!v4_all.contains("fd00::1".parse().unwrap()));

        let v6_all = IpCidr::parse("::/0").unwrap();
        assert!(v6_all.contains("fd00::1".parse().unwrap()));
        assert!(!v6_all.contains("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn normalize_db_path_detects_parent_dir_and_state_session_collisions() {
        let single_collision = Config {
            state_db_path: PathBuf::from("data/state.db"),
            telegram: TelegramConfig {
                session_db_path: PathBuf::from("./nested/../data/state.db"),
                ..TelegramConfig::default()
            },
            ..Config::default()
        };
        assert_eq!(
            single_collision.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let multi_collision = Config::from_toml_str(
            r#"
            state_db_path = "data/state.db"
            default_account = "a"
            [accounts.a]
            session_db_path = "data/shared.db"
            [accounts.b]
            session_db_path = "data/sub/../shared.db"
            "#,
        );
        assert_eq!(
            multi_collision.unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let multi_state_collision = Config::from_toml_str(
            r#"
            state_db_path = "data/state.db"
            default_account = "a"
            [accounts.a]
            session_db_path = "./other/../data/state.db"
            "#,
        );
        assert_eq!(
            multi_state_collision.unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn gramcp_media_max_bytes_clamps_unset_in_memory_cap_but_keeps_explicit_toml() {
        use std::io::Write;

        let mut implicit_toml = tempfile::NamedTempFile::new().unwrap();
        writeln!(implicit_toml, "transport = \"stdio\"").unwrap();
        let cfg = Config::load_with(Some(implicit_toml.path()), |key| {
            (key == "GRAMCP_MEDIA_MAX_BYTES").then(|| "1048576".to_string())
        })
        .unwrap();
        assert_eq!(cfg.media_max_bytes, 1_048_576);
        assert_eq!(cfg.in_memory_media_max_bytes, 1_048_576);

        let mut explicit_toml = tempfile::NamedTempFile::new().unwrap();
        writeln!(explicit_toml, "in_memory_media_max_bytes = 2097152").unwrap();
        let err = Config::load_with(Some(explicit_toml.path()), |key| {
            (key == "GRAMCP_MEDIA_MAX_BYTES").then(|| "1048576".to_string())
        })
        .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn validates_oauth_ttls_cf_domain_admin_hash_trusted_users_and_char_bearer_length() {
        for bad_toml in [
            "[oauth]\naccess_token_ttl_secs = 0\n",
            "[oauth]\naccess_token_ttl_secs = 86401\n",
            "[oauth]\nrefresh_token_ttl_days = 0\n",
            "[oauth]\nrefresh_token_ttl_days = 366\n",
            "[settings_auth]\ntrusted_proxy_header = \"X-User\"\ntrusted_proxy_users = [\"alice\", \"   \"]\n",
            "[settings_auth]\ncf_team_domain = \"http://team.cloudflareaccess.com\"\ncf_aud = \"aud-1\"\n",
            "[settings_auth]\nadmin_password_hash = \"not-a-valid-phc\"\n",
            "transport = \"http\"\n[settings_auth]\nadmin_password = \"pw\"\n[oauth]\nenabled = true\nissuer = \"https://mcp.example.com/subpath\"\n",
        ] {
            let err = Config::from_toml_str(bad_toml).unwrap_err();
            assert_eq!(
                err.reason,
                SecurityReason::InvalidInput,
                "expected validation failure for:\n{bad_toml}"
            );
        }

        // 16 multi-byte characters = 32 UTF-8 bytes (< 32 chars) must fail closed.
        let multibyte_tok = "\u{00e9}".repeat(16);
        assert_eq!(multibyte_tok.len(), 32);
        let multibyte_cfg = Config::from_toml_str(&format!(
            "transport = \"http\"\nbearer_token = \"{multibyte_tok}\"\n"
        ));
        assert_eq!(
            multibyte_cfg.unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn load_with_unvalidated_and_validate_for_local_cli_allow_cli_overrides_under_http_env() {
        let mut cfg = Config::load_with_unvalidated(None, |key| match key {
            "GRAMCP_TRANSPORT" => Some("http".to_string()),
            "GRAMCP_HTTP_BIND" => Some("0.0.0.0:8020".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
        cfg.validate_for_local_cli().unwrap();

        cfg.transport = TransportMode::Stdio;
        cfg.validate().unwrap();
    }

    #[test]
    fn blank_env_vars_preserve_toml_allowlists_secrets_paths_and_typed_values() {
        use std::io::Write;

        let bearer = "t".repeat(32);
        let toml = format!(
            r#"
state_db_path = "custom/state.db"
transport = "http"
http_bind = "0.0.0.0:9090"
allowed_hosts = ["mcp.example.com", "internal.local:8443"]
bearer_token = "{bearer}"
hard_ceiling = ["read", "organize"]
outbox_dir = "custom/outbox"
inbox_dir = "custom/inbox"
media_max_bytes = 2097152
in_memory_media_max_bytes = 1048576
safe_delete_only = false
safe_delete_window_mins = 120
max_schedule_horizon_days = 30
whitelist_mode = "off"
default_account = "work"

[rate_limit]
global_per_hour = 90
per_chat_per_hour = 25

[signature]
enabled = true
text = "\n\n— Custom AI"
opt_out_token = "[nosig]"

[telegram]
api_id = 424242
api_hash = "toml-api-hash"
session_db_path = "custom/session.db"

[settings_auth]
admin_password = "toml-password"
admin_password_hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ"
cf_team_domain = "team.cloudflareaccess.com"
cf_aud = "toml-aud"
cf_emails = ["alice@example.com", "bob@example.com"]
trusted_proxy_header = "X-Forwarded-User"
trusted_proxy_users = ["alice", "bob"]
trusted_proxy_cidrs = ["172.16.0.0/12", "127.0.0.1/32"]
cf_connecting_ip_trusted_cidrs = ["173.245.48.0/20"]
cookie_secret = "toml-cookie-secret"

[oauth]
enabled = true
issuer = "https://mcp.example.com"
access_token_ttl_secs = 1200
refresh_token_ttl_days = 14
allow_dynamic_registration = false
max_registered_clients = 12

[accounts.work]
label = "Work"
"#
        );

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, "{toml}").unwrap();

        let blank_vars = HashMap::from([
            ("GRAMCP_STATE_DB_PATH", ""),
            ("GRAMCP_TRANSPORT", "   "),
            ("GRAMCP_HTTP_BIND", ""),
            ("GRAMCP_ALLOWED_HOSTS", ""),
            ("GRAMCP_BEARER_TOKEN", "   "),
            ("GRAMCP_HARD_CEILING", ""),
            ("GRAMCP_OUTBOX_DIR", "  "),
            ("GRAMCP_INBOX_DIR", ""),
            ("GRAMCP_MEDIA_MAX_BYTES", ""),
            ("GRAMCP_IN_MEMORY_MEDIA_MAX_BYTES", "   "),
            ("GRAMCP_RATE_LIMIT_GLOBAL_PER_HOUR", ""),
            ("GRAMCP_RATE_LIMIT_PER_CHAT_PER_HOUR", " "),
            ("GRAMCP_SIGNATURE_ENABLED", ""),
            ("GRAMCP_SIGNATURE_TEXT", "   "),
            ("GRAMCP_SAFE_DELETE_ONLY", " "),
            ("GRAMCP_SAFE_DELETE_WINDOW_MINS", ""),
            ("GRAMCP_MAX_SCHEDULE_HORIZON_DAYS", ""),
            ("GRAMCP_WHITELIST_MODE", "   "),
            ("GRAMCP_TELEGRAM_API_ID", ""),
            ("TELEGRAM_API_ID", "   "),
            ("GRAMCP_TELEGRAM_API_HASH", "   "),
            ("TELEGRAM_API_HASH", ""),
            ("GRAMCP_SESSION_DB_PATH", ""),
            ("GRAMCP_ADMIN_PASSWORD", ""),
            ("GRAMCP_ADMIN_PASSWORD_HASH", "   "),
            ("GRAMCP_CF_TEAM_DOMAIN", ""),
            ("GRAMCP_CF_AUD", "  "),
            ("GRAMCP_CF_EMAILS", "   "),
            ("GRAMCP_TRUSTED_PROXY_HEADER", ""),
            ("GRAMCP_TRUSTED_PROXY_USERS", "  "),
            ("GRAMCP_TRUSTED_PROXY_CIDRS", ""),
            ("GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS", "   "),
            ("GRAMCP_COOKIE_SECRET", ""),
            ("GRAMCP_OAUTH_ENABLED", ""),
            ("GRAMCP_OAUTH_ISSUER", "   "),
            ("GRAMCP_OAUTH_ACCESS_TTL_SECS", ""),
            ("GRAMCP_OAUTH_REFRESH_TTL_DAYS", " "),
            ("GRAMCP_OAUTH_ALLOW_DCR", ""),
            ("GRAMCP_OAUTH_MAX_CLIENTS", "  "),
            ("GRAMCP_DEFAULT_ACCOUNT", ""),
        ]);

        let cfg = Config::load_with(Some(tmp.path()), |k| {
            blank_vars.get(k).map(|v| (*v).to_string())
        })
        .unwrap();

        assert_eq!(cfg.state_db_path, PathBuf::from("custom/state.db"));
        assert_eq!(cfg.transport, TransportMode::Http);
        assert_eq!(cfg.http_bind, "0.0.0.0:9090");
        assert_eq!(
            cfg.allowed_hosts,
            vec!["mcp.example.com", "internal.local:8443"]
        );
        assert_eq!(cfg.bearer_token.as_deref(), Some(bearer.as_str()));
        assert_eq!(
            cfg.hard_ceiling,
            [ToolTier::Read, ToolTier::Organize].into_iter().collect()
        );
        assert_eq!(cfg.outbox_dir, PathBuf::from("custom/outbox"));
        assert_eq!(cfg.inbox_dir, Some(PathBuf::from("custom/inbox")));
        assert_eq!(cfg.media_max_bytes, 2_097_152);
        assert_eq!(cfg.in_memory_media_max_bytes, 1_048_576);
        assert_eq!(cfg.rate_limit.global_per_hour, 90);
        assert_eq!(cfg.rate_limit.per_chat_per_hour, 25);
        assert!(cfg.signature.enabled);
        assert_eq!(cfg.signature.text, "\n\n— Custom AI");
        assert_eq!(cfg.signature.opt_out_token, "[nosig]");
        assert!(!cfg.safe_delete_only);
        assert_eq!(cfg.safe_delete_window_mins, 120);
        assert_eq!(cfg.max_schedule_horizon_days, 30);
        assert_eq!(cfg.whitelist_mode, WhitelistMode::Off);
        assert_eq!(cfg.telegram.api_id, Some(424_242));
        assert_eq!(cfg.telegram.api_hash.as_deref(), Some("toml-api-hash"));
        assert_eq!(
            cfg.telegram.session_db_path,
            PathBuf::from("custom/session.db")
        );
        assert_eq!(
            cfg.settings_auth.admin_password.as_deref(),
            Some("toml-password")
        );
        assert_eq!(
            cfg.settings_auth.admin_password_hash.as_deref(),
            Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ")
        );
        assert_eq!(
            cfg.settings_auth.cf_team_domain.as_deref(),
            Some("team.cloudflareaccess.com")
        );
        assert_eq!(cfg.settings_auth.cf_aud.as_deref(), Some("toml-aud"));
        assert_eq!(
            cfg.settings_auth.cf_emails,
            vec!["alice@example.com", "bob@example.com"]
        );
        assert_eq!(
            cfg.settings_auth.trusted_proxy_header.as_deref(),
            Some("X-Forwarded-User")
        );
        assert_eq!(cfg.settings_auth.trusted_proxy_users, vec!["alice", "bob"]);
        assert_eq!(
            cfg.settings_auth.trusted_proxy_cidrs,
            vec!["172.16.0.0/12", "127.0.0.1/32"]
        );
        assert_eq!(
            cfg.settings_auth.cf_connecting_ip_trusted_cidrs,
            vec!["173.245.48.0/20"]
        );
        assert_eq!(
            cfg.settings_auth.cookie_secret.as_deref(),
            Some("toml-cookie-secret")
        );
        assert!(cfg.oauth.enabled);
        assert_eq!(cfg.oauth.issuer.as_deref(), Some("https://mcp.example.com"));
        assert_eq!(cfg.oauth.access_token_ttl_secs, 1200);
        assert_eq!(cfg.oauth.refresh_token_ttl_days, 14);
        assert!(!cfg.oauth.allow_dynamic_registration);
        assert_eq!(cfg.oauth.max_registered_clients, 12);
        assert_eq!(cfg.default_account.as_deref(), Some("work"));

        // Comma-only CSV allowlists must not wipe TOML allowlists either.
        let comma_vars = HashMap::from([
            ("GRAMCP_CF_EMAILS", " , , "),
            ("GRAMCP_ALLOWED_HOSTS", ","),
            ("GRAMCP_TRUSTED_PROXY_USERS", " , "),
            ("GRAMCP_TRUSTED_PROXY_CIDRS", ","),
            ("GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS", " , "),
        ]);
        let mut comma_cfg = cfg.clone();
        comma_cfg
            .apply_env_with(|k| comma_vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(
            comma_cfg.settings_auth.cf_emails,
            cfg.settings_auth.cf_emails
        );
        assert_eq!(comma_cfg.allowed_hosts, cfg.allowed_hosts);
        assert_eq!(
            comma_cfg.settings_auth.trusted_proxy_users,
            cfg.settings_auth.trusted_proxy_users
        );
        assert_eq!(
            comma_cfg.settings_auth.trusted_proxy_cidrs,
            cfg.settings_auth.trusted_proxy_cidrs
        );
        assert_eq!(
            comma_cfg.settings_auth.cf_connecting_ip_trusted_cidrs,
            cfg.settings_auth.cf_connecting_ip_trusted_cidrs
        );

        // Blank GRAMCP_TELEGRAM_API_ID / _HASH must fall back to TELEGRAM_API_ID / _HASH.
        let fallback_vars = HashMap::from([
            ("GRAMCP_TELEGRAM_API_ID", "   "),
            ("TELEGRAM_API_ID", "998877"),
            ("GRAMCP_TELEGRAM_API_HASH", ""),
            ("TELEGRAM_API_HASH", "fallback-hash"),
        ]);
        let mut fallback_cfg = cfg.clone();
        fallback_cfg
            .apply_env_with(|k| fallback_vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(fallback_cfg.telegram.api_id, Some(998_877));
        assert_eq!(
            fallback_cfg.telegram.api_hash.as_deref(),
            Some("fallback-hash")
        );

        // Empty GRAMCP_SIGNATURE_OPT_OUT_TOKEN MUST still overwrite to "" (disallows opt-out).
        let opt_out_vars = HashMap::from([("GRAMCP_SIGNATURE_OPT_OUT_TOKEN", "")]);
        let mut opt_out_cfg = cfg;
        opt_out_cfg
            .apply_env_with(|k| opt_out_vars.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(opt_out_cfg.signature.opt_out_token, "");
    }

    #[test]
    fn partial_per_account_rate_limit_and_signature_preserve_omitted_root_fields() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [rate_limit]
            global_per_hour = 120
            per_chat_per_hour = 15

            [signature]
            enabled = true
            text = "\n\n-- Root AI"
            opt_out_token = "[nosig]"
            collapse_label = "[root-ai]"

            [accounts.work.rate_limit]
            global_per_hour = 240

            [accounts.work.signature]
            opt_out_token = ""

            [accounts.personal.rate_limit]
            per_chat_per_hour = 5

            [accounts.personal.signature]
            enabled = false
            collapse_label = "[custom]"
            "#,
        )
        .unwrap();

        let work = cfg.resolve_account(Some("work")).unwrap();
        assert_eq!(work.config.rate_limit.global_per_hour, 240);
        assert_eq!(work.config.rate_limit.per_chat_per_hour, 15);
        assert!(work.config.signature.enabled);
        assert_eq!(work.config.signature.text, "\n\n-- Root AI");
        assert_eq!(work.config.signature.opt_out_token, "");
        assert_eq!(work.config.signature.collapse_label, "[root-ai]");

        let personal = cfg.resolve_account(Some("personal")).unwrap();
        assert_eq!(personal.config.rate_limit.global_per_hour, 120);
        assert_eq!(personal.config.rate_limit.per_chat_per_hour, 5);
        assert!(!personal.config.signature.enabled);
        assert_eq!(personal.config.signature.text, "\n\n-- Root AI");
        assert_eq!(personal.config.signature.opt_out_token, "[nosig]");
        assert_eq!(personal.config.signature.collapse_label, "[custom]");

        // Unknown keys in partial override subsections are still rejected.
        for bad_toml in [
            "default_account = \"work\"\n[accounts.work.rate_limit]\nunknown_key = 1\n",
            "default_account = \"work\"\n[accounts.work.signature]\nunknown_key = true\n",
        ] {
            assert_eq!(
                Config::from_toml_str(bad_toml).unwrap_err().reason,
                SecurityReason::InvalidInput
            );
        }
    }

    #[test]
    fn normalize_db_path_with_rules_handles_case_and_windows_trailing_dots_spaces() {
        let p_base = Path::new("data/sub/state.db");
        let p_mixed = Path::new("Data/SUB/State.DB");
        let p_trailing = Path::new("Data./SUB /State.DB. .");

        assert_eq!(
            normalize_db_path_with_rules(p_base, true, false),
            normalize_db_path_with_rules(p_mixed, true, false)
        );
        assert_ne!(
            normalize_db_path_with_rules(p_base, false, false),
            normalize_db_path_with_rules(p_mixed, false, false)
        );

        assert_eq!(
            normalize_db_path_with_rules(p_base, true, true),
            normalize_db_path_with_rules(p_trailing, true, true)
        );
        assert_ne!(
            normalize_db_path_with_rules(p_base, true, false),
            normalize_db_path_with_rules(p_trailing, true, false)
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn config_rejects_case_insensitive_db_path_collisions_before_files_exist() {
        let dir = tempfile::tempdir().unwrap();
        let missing_dir = dir.path().join("nonexistent_parent");
        let cfg = Config {
            state_db_path: missing_dir.join("State.DB"),
            telegram: TelegramConfig {
                session_db_path: missing_dir.join("state.db"),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_normalize_db_path_strips_verbatim_prefix_and_detects_trailing_dot_space_collisions()
    {
        let verbatim = Path::new(r"\\?\c:\NonExistent\Dir. \State.DB. ");
        let standard = Path::new(r"C:\nonexistent\dir\state.db");
        assert_eq!(
            normalize_db_path_with_rules(verbatim, true, true),
            normalize_db_path_with_rules(standard, true, true)
        );
        assert_eq!(
            normalize_db_path_with_rules(verbatim, true, true),
            PathBuf::from(r"C:\nonexistent\dir\state.db")
        );

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nonexistent_dir");
        let cfg = Config {
            state_db_path: missing.join("state.db"),
            telegram: TelegramConfig {
                session_db_path: missing.join("STATE.DB. "),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );
    }

    #[test]
    fn validate_rejects_non_argon2id_phc_hashes() {
        for bad_hash in [
            "$pbkdf2-sha256$i=600000,l=32$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ",
            "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ",
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ",
            "$argon2d$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ",
            "$argon2id$v=19$m=19456,t=2,p=1",
        ] {
            let mut cfg = Config::default();
            cfg.settings_auth.admin_password_hash = Some(bad_hash.to_string());
            assert_eq!(
                cfg.validate().unwrap_err().reason,
                SecurityReason::InvalidInput,
                "hash should be rejected: {bad_hash}"
            );
        }

        let mut ok_cfg = Config::default();
        ok_cfg.settings_auth.admin_password_hash =
            Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ".to_string());
        ok_cfg.validate().unwrap();
    }

    #[test]
    fn validate_rejects_half_configured_cf_proxy_and_invalid_header_name() {
        let half_configs = [
            // CF Access half-configured
            SettingsAuthConfig {
                cf_team_domain: Some("team.cloudflareaccess.com".to_string()),
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                cf_aud: Some("aud-123".to_string()),
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                cf_emails: vec!["admin@example.com".to_string()],
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                cf_team_domain: Some("team.cloudflareaccess.com".to_string()),
                cf_emails: vec!["admin@example.com".to_string()],
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                cf_aud: Some("aud-123".to_string()),
                cf_emails: vec!["admin@example.com".to_string()],
                ..SettingsAuthConfig::default()
            },
            // Trusted proxy half-configured or invalid HTTP header name
            SettingsAuthConfig {
                trusted_proxy_header: Some("X-Forwarded-User".to_string()),
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                trusted_proxy_users: vec!["alice".to_string()],
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                trusted_proxy_header: Some("   ".to_string()),
                trusted_proxy_users: vec!["alice".to_string()],
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                trusted_proxy_header: Some("Invalid Header Name".to_string()),
                trusted_proxy_users: vec!["alice".to_string()],
                ..SettingsAuthConfig::default()
            },
            SettingsAuthConfig {
                trusted_proxy_header: Some("X-Bad\nHeader".to_string()),
                trusted_proxy_users: vec!["alice".to_string()],
                ..SettingsAuthConfig::default()
            },
        ];

        for auth in half_configs {
            let cfg = Config {
                settings_auth: auth,
                ..Config::default()
            };
            assert_eq!(
                cfg.validate().unwrap_err().reason,
                SecurityReason::InvalidInput,
                "half-configured/invalid settings_auth should fail: {:?}",
                cfg.settings_auth
            );
        }
    }

    #[test]
    fn validate_rejects_whitespace_only_paths() {
        let cfg = Config {
            state_db_path: PathBuf::from("   "),
            ..Config::default()
        };
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let mut cfg = Config::default();
        cfg.telegram.session_db_path = PathBuf::from(" \t ");
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let cfg = Config {
            outbox_dir: PathBuf::from("   "),
            ..Config::default()
        };
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let cfg = Config {
            inbox_dir: Some(PathBuf::from("   ")),
            ..Config::default()
        };
        assert_eq!(
            cfg.validate().unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        for bad_acc in [
            "session_db_path = \"   \"",
            "outbox_dir = \"   \"",
            "inbox_dir = \"   \"",
        ] {
            let toml = format!("default_account = \"work\"\n[accounts.work]\n{bad_acc}\n");
            assert_eq!(
                Config::from_toml_str(&toml).unwrap_err().reason,
                SecurityReason::InvalidInput,
                "whitespace-only account path should fail: {bad_acc}"
            );
        }
    }

    #[test]
    fn config_serialization_skips_all_secret_fields() {
        let mut cfg = Config {
            bearer_token: Some("root-super-secret-bearer-token-value-12345".to_string()),
            telegram: TelegramConfig {
                api_id: Some(12345),
                api_hash: Some("secret-tg-api-hash".to_string()),
                session_db_path: PathBuf::from("data/session.db"),
            },
            settings_auth: SettingsAuthConfig {
                admin_password: Some("secret-admin-pass".to_string()),
                admin_password_hash: Some(
                    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAQ".to_string(),
                ),
                cookie_secret: Some("secret-cookie-hmac-key".to_string()),
                ..SettingsAuthConfig::default()
            },
            ..Config::default()
        };
        cfg.default_account = Some("work".to_string());
        cfg.accounts.insert(
            "work".to_string(),
            AccountConfig {
                bearer_token: Some("work-super-secret-bearer-token-value-12345".to_string()),
                api_hash: Some("work-secret-tg-api-hash".to_string()),
                ..AccountConfig::default()
            },
        );

        let json_out = serde_json::to_string(&cfg).unwrap();
        let toml_out = toml::to_string(&cfg).unwrap();
        for secret in [
            "root-super-secret-bearer-token-value-12345",
            "secret-tg-api-hash",
            "secret-admin-pass",
            "c2FsdHNhbHQ",
            "secret-cookie-hmac-key",
            "work-super-secret-bearer-token-value-12345",
            "work-secret-tg-api-hash",
        ] {
            assert!(
                !json_out.contains(secret),
                "secret leaked in JSON serialization: {json_out}"
            );
            assert!(
                !toml_out.contains(secret),
                "secret leaked in TOML serialization: {toml_out}"
            );
        }
    }

    #[test]
    fn ct_eq_secret_handles_equal_and_mismatched_lengths() {
        assert!(ct_eq_secret(b"", b""));
        assert!(ct_eq_secret(b"correct-secret", b"correct-secret"));
        assert!(!ct_eq_secret(b"correct-secret", b"correct-secrex"));
        assert!(!ct_eq_secret(b"short", b"much-longer-secret-value"));
        assert!(!ct_eq_secret(b"much-longer-secret-value", b"short"));
    }
}
