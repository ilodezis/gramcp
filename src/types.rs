use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;

pub use crate::types_parity_read::FactCheckInfo;

/// Canonical alias for the primary default Telegram account.
pub const DEFAULT_ACCOUNT_ID: &str = "default";

/// Reserved internal scope key used for global cross-account state and audit entries.
pub const GLOBAL_ACCOUNT_ID: &str = "__global__";

/// Validated Telegram account alias (`[a-z0-9][a-z0-9_-]{0,31}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct AccountId(String);

impl AccountId {
    /// Parses and validates an account alias fail-closed.
    ///
    /// Requires 1..=32 ASCII characters starting with `[a-z0-9]` followed by `[a-z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        if raw.is_empty() || raw.len() > 32 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "account alias must be 1..=32 ASCII characters",
            ));
        }
        let mut bytes = raw.bytes();
        let first = bytes.next().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "account alias cannot be empty",
            )
        })?;
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("account alias '{raw}' must start with [a-z0-9]"),
            ));
        }
        if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("account alias '{raw}' may only contain [a-z0-9_-]"),
            ));
        }
        Ok(Self(raw.to_string()))
    }

    /// Returns the default account identifier (`"default"`).
    pub fn default_account() -> Self {
        Self(DEFAULT_ACCOUNT_ID.to_string())
    }

    /// Returns the underlying validated account alias slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for AccountId {
    fn default() -> Self {
        Self::default_account()
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AccountId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for AccountId {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Telegram peer kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKind {
    User,
    BasicGroup,
    Supergroup,
    Channel,
}

impl PeerKind {
    /// Returns the stable lowercase string identifier for this peer kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::BasicGroup => "basic_group",
            Self::Supergroup => "supergroup",
            Self::Channel => "channel",
        }
    }
}

impl fmt::Display for PeerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerKind {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(Self::User),
            "basic_group" | "group" | "chat" => Ok(Self::BasicGroup),
            "supergroup" => Ok(Self::Supergroup),
            "channel" => Ok(Self::Channel),
            _ => Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("unknown peer kind: {s}"),
            )),
        }
    }
}

/// Canonical Telegram chat/peer identifier preserving entity-type prefix rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CanonicalChatId(String);

/// Alias for canonical peer identifiers used by security filters.
pub type PeerId = CanonicalChatId;

const CHANNEL_BOT_API_OFFSET: i64 = 1_000_000_000_000;
const BASIC_GROUP_MAX_ABS: u64 = 999_999_999_999;

impl CanonicalChatId {
    /// Returns the canonical identifier for Saved Messages (`me`).
    pub fn me() -> Self {
        Self("me".to_string())
    }

    /// Parses and canonicalizes a chat identifier string using Telegram's disjoint Bot API space.
    ///
    /// - Users: positive integers or `"me"`
    /// - Basic groups: `-1` to `-999999999999`
    /// - Channels/supergroups: `-(1_000_000_000_000 + raw_id)` (e.g. `channel:500` -> `"-1000000000500"`)
    pub fn parse(input: &str) -> Result<Self, SecurityError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "chat id cannot be empty",
            ));
        }
        if trimmed.eq_ignore_ascii_case("me") || trimmed.eq_ignore_ascii_case("self") {
            return Ok(Self::me());
        }

        if let Some((prefix, rest)) = trimmed.split_once(':') {
            let kind = prefix.trim().to_ascii_lowercase();
            let rest = rest.trim();
            return match kind.as_str() {
                "user" => {
                    let digits = rest.strip_prefix('+').unwrap_or(rest);
                    let num = parse_positive_i64(digits, "user id")?;
                    Ok(Self(num.to_string()))
                }
                "chat" | "group" | "basic_group" => {
                    let digits = rest.strip_prefix('-').unwrap_or(rest);
                    let num = parse_positive_i64(digits, "basic group id")?;
                    if (num as u64) > BASIC_GROUP_MAX_ABS {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("basic group id exceeds 999999999999: {trimmed}"),
                        ));
                    }
                    Ok(Self(format!("-{num}")))
                }
                "channel" | "supergroup" => {
                    if let Some(neg_digits) = rest.strip_prefix('-') {
                        let abs = parse_positive_i64(neg_digits, "channel/supergroup id")?;
                        let full = -abs;
                        if full > -(CHANNEL_BOT_API_OFFSET + 1) {
                            return Err(SecurityError::new(
                                SecurityReason::InvalidInput,
                                format!(
                                    "channel/supergroup negative id must be <= -1000000000001: {trimmed}"
                                ),
                            ));
                        }
                        Ok(Self(full.to_string()))
                    } else {
                        let bare = parse_positive_i64(rest, "channel/supergroup id")?;
                        Self::from_parts(PeerKind::Channel, bare)
                    }
                }
                _ => Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("unknown chat id prefix: {prefix}"),
                )),
            };
        }

        if let Some(digits) = trimmed.strip_prefix('-') {
            let num = parse_positive_i64(digits, "chat id")?;
            if num == CHANNEL_BOT_API_OFFSET {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "channel/supergroup raw id cannot be zero",
                ));
            }
            return Ok(Self(format!("-{num}")));
        }

        let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
        let num = parse_positive_i64(digits, "user id")?;
        Ok(Self(num.to_string()))
    }

    /// Builds a canonical chat identifier from a peer kind and raw numeric identifier.
    pub fn from_parts(kind: PeerKind, raw_id: i64) -> Result<Self, SecurityError> {
        match kind {
            PeerKind::User => {
                if raw_id <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "user id must be positive",
                    ));
                }
                Ok(Self(raw_id.to_string()))
            }
            PeerKind::BasicGroup => {
                if raw_id == 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "basic group id cannot be zero",
                    ));
                }
                let abs = raw_id.unsigned_abs();
                if abs > BASIC_GROUP_MAX_ABS {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "basic group id exceeds 999999999999",
                    ));
                }
                Ok(Self(format!("-{abs}")))
            }
            PeerKind::Supergroup | PeerKind::Channel => {
                if raw_id <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "raw channel/supergroup id must be positive",
                    ));
                }
                let bot_api_abs = CHANNEL_BOT_API_OFFSET.checked_add(raw_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "channel/supergroup id out of range",
                    )
                })?;
                Ok(Self(format!("-{bot_api_abs}")))
            }
        }
    }

    /// Returns true if this identifier refers to Saved Messages (`me`).
    pub fn is_me(&self) -> bool {
        self.0 == "me"
    }

    /// Returns the underlying canonical string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns true if this identifier encodes a supergroup or channel (`<= -1000000000001`).
    pub fn is_supergroup_or_channel(&self) -> bool {
        self.0
            .parse::<i64>()
            .is_ok_and(|n| n <= -(CHANNEL_BOT_API_OFFSET + 1))
    }

    /// Returns true if this identifier represents a basic group (`-999999999999..=-1`).
    pub fn is_basic_group(&self) -> bool {
        self.0
            .parse::<i64>()
            .is_ok_and(|n| (-(BASIC_GROUP_MAX_ABS as i64)..=-1).contains(&n))
    }

    /// Returns the raw positive MTProto channel/supergroup ID when applicable.
    pub fn channel_raw_id(&self) -> Option<i64> {
        self.0
            .parse::<i64>()
            .ok()
            .filter(|&n| n <= -(CHANNEL_BOT_API_OFFSET + 1))
            .map(|n| (-n) - CHANNEL_BOT_API_OFFSET)
    }

    /// Returns the raw positive MTProto basic group chat ID when applicable.
    pub fn basic_group_raw_id(&self) -> Option<i64> {
        self.0
            .parse::<i64>()
            .ok()
            .filter(|&n| (-(BASIC_GROUP_MAX_ABS as i64)..=-1).contains(&n))
            .map(|n| -n)
    }

    /// Returns true if this identifier represents a user (`me` or positive integer).
    pub fn is_user(&self) -> bool {
        self.is_me() || !self.0.starts_with('-')
    }
}

impl fmt::Display for CanonicalChatId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CanonicalChatId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for CanonicalChatId {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for CanonicalChatId {
    type Error = SecurityError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<CanonicalChatId> for String {
    fn from(value: CanonicalChatId) -> Self {
        value.0
    }
}

/// Reference to a Telegram peer by canonical ID, `@username`, or `me`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PeerRef {
    Id(CanonicalChatId),
    Username(String),
    Me,
}

impl PeerRef {
    /// Parses a peer reference from canonical ID, `@username`, or `me`/`self`.
    pub fn parse(input: &str) -> Result<Self, SecurityError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "peer reference cannot be empty",
            ));
        }
        if trimmed.eq_ignore_ascii_case("me") || trimmed.eq_ignore_ascii_case("self") {
            return Ok(Self::Me);
        }
        if trimmed.starts_with('@') {
            return Self::username(trimmed);
        }
        let id = CanonicalChatId::parse(trimmed)?;
        if id.is_me() {
            Ok(Self::Me)
        } else {
            Ok(Self::Id(id))
        }
    }

    /// Normalizes and validates a username string (with or without leading `@`).
    pub fn username(input: &str) -> Result<Self, SecurityError> {
        let trimmed = input.trim();
        let bare = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if bare.is_empty() || bare.len() > 64 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("invalid username length: {input}"),
            ));
        }
        if !bare.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("invalid characters in username: {input}"),
            ));
        }
        Ok(Self::Username(bare.to_ascii_lowercase()))
    }

    /// Returns the canonical chat ID when the reference does not require username lookup.
    pub fn canonical_id(&self) -> Option<CanonicalChatId> {
        match self {
            Self::Id(id) => Some(id.clone()),
            Self::Me => Some(CanonicalChatId::me()),
            Self::Username(_) => None,
        }
    }

    /// Returns the normalized lowercase username without `@` if this is a username ref.
    pub fn as_username(&self) -> Option<&str> {
        match self {
            Self::Username(name) => Some(name.as_str()),
            _ => None,
        }
    }
}

impl fmt::Display for PeerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => f.write_str(id.as_str()),
            Self::Username(name) => write!(f, "@{name}"),
            Self::Me => f.write_str("me"),
        }
    }
}

impl FromStr for PeerRef {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for PeerRef {
    type Error = SecurityError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PeerRef> for String {
    fn from(value: PeerRef) -> Self {
        value.to_string()
    }
}

/// Whitelisted destination pinned to a canonical peer ID and optional expected username.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedChat {
    pub peer_id: CanonicalChatId,
    pub pinned_username: Option<String>,
    pub label: Option<String>,
}

impl PinnedChat {
    /// Creates a pinned whitelist entry for a canonical peer ID.
    pub fn new(peer_id: CanonicalChatId) -> Self {
        Self {
            peer_id,
            pinned_username: None,
            label: None,
        }
    }

    /// Attaches a normalized username pin (stripping leading `@` and lowercasing).
    pub fn with_username(mut self, username: impl AsRef<str>) -> Result<Self, SecurityError> {
        let parsed = PeerRef::username(username.as_ref())?;
        self.pinned_username = parsed.as_username().map(str::to_string);
        Ok(self)
    }

    /// Attaches a human-readable label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// Telegram native message entity kinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntityKind {
    Bold,
    Italic,
    Strike,
    Code,
    Pre { language: Option<String> },
    Spoiler,
    TextUrl { url: String },
}

/// Message entity using UTF-16 code-unit offsets and lengths as required by Telegram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEntity {
    pub offset: usize,
    pub length: usize,
    pub kind: EntityKind,
}

/// Returns the UTF-16 code-unit length of a string slice.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Text parsing mode for outgoing message formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseMode {
    #[default]
    Markdown,
    Plain,
    Html,
}

/// Forward origin metadata on a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardInfo {
    pub from_chat_id: Option<CanonicalChatId>,
    pub from_name: Option<String>,
    pub from_message_id: Option<i64>,
    pub date_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_from_peer_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_from_id: Option<CanonicalChatId>,
}

/// Reply reference metadata on a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyInfo {
    pub reply_to_message_id: i64,
    pub quote_text: Option<String>,
    #[serde(default)]
    pub reply_to_peer_id: Option<CanonicalChatId>,
    #[serde(default)]
    pub reply_from_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_saved_from_peer_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_saved_from_id: Option<CanonicalChatId>,
}

/// Reaction summary on a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionCount {
    pub emoji: String,
    pub count: u32,
    pub chosen: bool,
}

/// Media classification for messages with attachments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Photo,
    Video,
    Document,
    Audio,
    Voice,
    Sticker,
    Animation,
    Other,
}

/// Media attachment metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMeta {
    pub kind: MediaKind,
    pub file_name: Option<String>,
    pub mime_type: Option<String>,
    pub size_bytes: Option<u64>,
    pub duration_secs: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Inline keyboard button attached to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageButton {
    pub text: String,
    pub callback_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_data_b64: Option<String>,
    pub url: Option<String>,
}

/// Telegram message representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: i64,
    pub chat_id: CanonicalChatId,
    pub sender_id: Option<CanonicalChatId>,
    pub sender_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_bot_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_business_bot_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_peer_id: Option<CanonicalChatId>,
    pub date_ts: i64,
    pub text: String,
    pub entities: Vec<MessageEntity>,
    pub reply_to: Option<ReplyInfo>,
    pub forward_from: Option<ForwardInfo>,
    pub media: Option<MediaMeta>,
    pub reactions: Vec<ReactionCount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buttons: Vec<Vec<MessageButton>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_check: Option<FactCheckInfo>,
    pub outgoing: bool,
    pub edited_ts: Option<i64>,
}

/// Dialog summary returned by chat listing/search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dialog {
    pub chat_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
    pub unread_count: u32,
    #[serde(default)]
    pub unread_mark: bool,
    pub last_message_ts: Option<i64>,
    pub pinned: bool,
    pub archived: bool,
    pub folder_id: Option<i32>,
    pub muted: bool,
}

/// Result of resolving a peer or `@username` against the Telegram backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPeer {
    pub chat_id: CanonicalChatId,
    pub kind: PeerKind,
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_usernames: Vec<String>,
    pub title: String,
}

impl ResolvedPeer {
    /// Returns true if `expected` (with or without leading `@`, ASCII case-insensitive)
    /// matches either `username` or any entry in `active_usernames`.
    pub fn matches_username(&self, expected: &str) -> bool {
        let needle = expected.trim().trim_start_matches('@');
        if needle.is_empty() {
            return false;
        }
        if let Some(ref primary) = self.username
            && primary
                .trim()
                .trim_start_matches('@')
                .eq_ignore_ascii_case(needle)
        {
            return true;
        }
        self.active_usernames.iter().any(|u| {
            u.trim()
                .trim_start_matches('@')
                .eq_ignore_ascii_case(needle)
        })
    }
}

/// Detailed chat information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatInfo {
    pub chat_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
    pub description: Option<String>,
    pub member_count: Option<u64>,
    pub is_verified: bool,
    pub is_scam: bool,
}

/// Chat participant entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMember {
    pub user_id: CanonicalChatId,
    pub username: Option<String>,
    pub display_name: String,
    pub role: String,
}

/// Stored draft message metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftMessage {
    pub chat_id: CanonicalChatId,
    pub text: String,
    pub reply_to_message_id: Option<i64>,
    pub date_ts: i64,
}

/// Seven mutually exclusive risk tiers for MCP tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolTier {
    Read,
    Organize,
    Send,
    Moderate,
    Destructive,
    Account,
    Money,
}

impl ToolTier {
    /// Returns all seven risk tiers in ascending order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Read,
            Self::Organize,
            Self::Send,
            Self::Moderate,
            Self::Destructive,
            Self::Account,
            Self::Money,
        ]
    }

    /// Returns the canonical lowercase identifier for this tier.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Organize => "organize",
            Self::Send => "send",
            Self::Moderate => "moderate",
            Self::Destructive => "destructive",
            Self::Account => "account",
            Self::Money => "money",
        }
    }
}

impl fmt::Display for ToolTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ToolTier {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "organize" => Ok(Self::Organize),
            "send" => Ok(Self::Send),
            "moderate" => Ok(Self::Moderate),
            "destructive" => Ok(Self::Destructive),
            "account" => Ok(Self::Account),
            "money" => Ok(Self::Money),
            _ => Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("unknown tool tier: {s}"),
            )),
        }
    }
}

/// MCP tool behavioral annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAnnotations {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

/// Static metadata describing an MCP tool in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ToolMeta {
    pub name: &'static str,
    pub domain: &'static str,
    pub tier: ToolTier,
    pub high_risk: bool,
    pub default_enabled: bool,
    pub annotations: ToolAnnotations,
    pub description_en: &'static str,
    pub description_ru: &'static str,
    pub estimated_tokens: u32,
}

/// Named capability presets controlling enabled tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetId {
    Core,
    ReadOnly,
    Daily,
    Standard,
    Admin,
    Full,
}

impl PresetId {
    /// Returns the canonical identifier string for this preset.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::ReadOnly => "read_only",
            Self::Daily => "daily",
            Self::Standard => "standard",
            Self::Admin => "admin",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for PresetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PresetId {
    type Err = SecurityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "core" => Ok(Self::Core),
            "read_only" | "readonly" => Ok(Self::ReadOnly),
            "daily" => Ok(Self::Daily),
            "standard" => Ok(Self::Standard),
            "admin" => Ok(Self::Admin),
            "full" => Ok(Self::Full),
            _ => Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("unknown preset: {s}"),
            )),
        }
    }
}

/// Machine-readable reason codes for security policy and validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityReason {
    UnknownTool,
    ToolDisabled,
    HardCeilingExceeded,
    ReadBlacklisted,
    NotWhitelisted,
    UsernameMismatch,
    DestinationMissing,
    DestinationAmbiguous,
    PathForbidden,
    FileNotFound,
    LengthExceeded,
    RateLimitExceeded,
    SendingPaused,
    SafeDeleteViolation,
    AuditFailed,
    UpstreamError,
    FloodWait,
    InvalidInput,
    StorageError,
}

impl SecurityReason {
    /// Returns the canonical snake_case code string.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UnknownTool => "unknown_tool",
            Self::ToolDisabled => "tool_disabled",
            Self::HardCeilingExceeded => "hard_ceiling_exceeded",
            Self::ReadBlacklisted => "read_blacklisted",
            Self::NotWhitelisted => "not_whitelisted",
            Self::UsernameMismatch => "username_mismatch",
            Self::DestinationMissing => "destination_missing",
            Self::DestinationAmbiguous => "destination_ambiguous",
            Self::PathForbidden => "path_forbidden",
            Self::FileNotFound => "file_not_found",
            Self::LengthExceeded => "length_exceeded",
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::SendingPaused => "sending_paused",
            Self::SafeDeleteViolation => "safe_delete_violation",
            Self::AuditFailed => "audit_failed",
            Self::UpstreamError => "upstream_error",
            Self::FloodWait => "flood_wait",
            Self::InvalidInput => "invalid_input",
            Self::StorageError => "storage_error",
        }
    }
}

impl fmt::Display for SecurityReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecurityReason {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "unknown_tool" => Ok(Self::UnknownTool),
            "tool_disabled" => Ok(Self::ToolDisabled),
            "hard_ceiling_exceeded" => Ok(Self::HardCeilingExceeded),
            "read_blacklisted" => Ok(Self::ReadBlacklisted),
            "not_whitelisted" => Ok(Self::NotWhitelisted),
            "username_mismatch" => Ok(Self::UsernameMismatch),
            "destination_missing" => Ok(Self::DestinationMissing),
            "destination_ambiguous" => Ok(Self::DestinationAmbiguous),
            "path_forbidden" => Ok(Self::PathForbidden),
            "file_not_found" => Ok(Self::FileNotFound),
            "length_exceeded" => Ok(Self::LengthExceeded),
            "rate_limit_exceeded" => Ok(Self::RateLimitExceeded),
            "sending_paused" => Ok(Self::SendingPaused),
            "safe_delete_violation" => Ok(Self::SafeDeleteViolation),
            "audit_failed" => Ok(Self::AuditFailed),
            "upstream_error" => Ok(Self::UpstreamError),
            "flood_wait" => Ok(Self::FloodWait),
            "invalid_input" => Ok(Self::InvalidInput),
            "storage_error" => Ok(Self::StorageError),
            other => Err(format!("unknown security reason: {other}")),
        }
    }
}

/// Typed security or execution error returned across all policy and backend boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{reason}: {message}")]
pub struct SecurityError {
    pub reason: SecurityReason,
    pub message: String,
}

impl SecurityError {
    /// Creates a new `SecurityError` with the specified reason and diagnostic message.
    pub fn new(reason: SecurityReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

/// Structured audit event persisted before/during/after sensitive tool executions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_ms: i64,
    pub event_type: String,
    pub tool_name: String,
    pub target_peer: Option<String>,
    pub reason: Option<SecurityReason>,
    pub high_risk: bool,
    pub details: Value,
}

impl AuditEvent {
    /// Creates a new audit event timestamped at the current UTC instant.
    pub fn new(event_type: impl Into<String>, tool_name: impl Into<String>) -> Self {
        Self {
            ts_ms: Timestamp::now().as_millisecond(),
            event_type: event_type.into(),
            tool_name: tool_name.into(),
            target_peer: None,
            reason: None,
            high_risk: false,
            details: Value::Null,
        }
    }

    /// Sets the target peer identifier or handle.
    pub fn with_target_peer(mut self, target_peer: impl Into<String>) -> Self {
        self.target_peer = Some(target_peer.into());
        self
    }

    /// Sets an associated failure or decision reason.
    pub fn with_reason(mut self, reason: SecurityReason) -> Self {
        self.reason = Some(reason);
        self
    }

    /// Marks whether this event corresponds to a high-risk operation.
    pub fn with_high_risk(mut self, high_risk: bool) -> Self {
        self.high_risk = high_risk;
        self
    }

    /// Attaches structured JSON details.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

/// Stored audit log record including database row ID and account scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub account_id: String,
    pub event: AuditEvent,
}

/// Result metadata for message sending or forwarding actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOutcome {
    pub chat_id: CanonicalChatId,
    pub message_ids: Vec<i64>,
    pub timestamp_ts: i64,
    pub signature_applied: bool,
}

impl SendOutcome {
    /// Constructs a `SendOutcome` for a single message ID.
    pub fn single(
        chat_id: CanonicalChatId,
        message_id: i64,
        timestamp_ts: i64,
        signature_applied: bool,
    ) -> Self {
        Self {
            chat_id,
            message_ids: vec![message_id],
            timestamp_ts,
            signature_applied,
        }
    }

    /// Returns the first message ID if present.
    pub fn first_message_id(&self) -> Option<i64> {
        self.message_ids.first().copied()
    }
}

/// Media attachment payload downloaded into memory up to `media_max_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedMedia {
    pub bytes: Vec<u8>,
    pub mime_type: String,
    pub file_name: Option<String>,
}

/// Live Telegram connection and account status reported by `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    pub connected: bool,
    pub user_id: Option<CanonicalChatId>,
    pub username: Option<String>,
    pub phone_masked: Option<String>,
    pub dc_id: Option<i32>,
}

/// Recent Telegram update summary item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateEvent {
    pub update_id: i64,
    pub kind: String,
    pub chat_id: Option<CanonicalChatId>,
    pub message_id: Option<i64>,
    pub sender_id: Option<CanonicalChatId>,
    #[serde(default)]
    pub forward_from_id: Option<CanonicalChatId>,
    #[serde(default)]
    pub reply_to_peer_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_from_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_peer_ids: Vec<CanonicalChatId>,
    pub text: Option<String>,
    pub timestamp_ts: i64,
}

/// Active Telegram account authorization session metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSession {
    pub hash: i64,
    pub device_model: String,
    pub platform: String,
    pub system_version: String,
    pub app_name: String,
    pub app_version: String,
    pub date_created: i64,
    pub date_active: i64,
    pub ip: String,
    pub country: String,
    pub current: bool,
}

/// Saved Telegram contact summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactEntry {
    pub user_id: CanonicalChatId,
    pub first_name: String,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub phone: Option<String>,
    pub mutual: bool,
}

/// Mutation operations for `manage_contact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ContactAction {
    Add {
        user_id: CanonicalChatId,
        first_name: String,
        last_name: Option<String>,
        phone: Option<String>,
    },
    Update {
        user_id: CanonicalChatId,
        first_name: String,
        last_name: Option<String>,
        phone: Option<String>,
    },
    Remove {
        user_id: CanonicalChatId,
    },
    Block {
        user_id: CanonicalChatId,
    },
    Unblock {
        user_id: CanonicalChatId,
    },
}

/// Detailed Telegram user profile metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub user_id: CanonicalChatId,
    pub first_name: String,
    pub last_name: Option<String>,
    pub username: Option<String>,
    pub bio: Option<String>,
    pub phone: Option<String>,
    pub is_bot: bool,
    pub is_verified: bool,
    pub is_scam: bool,
}

/// Resolved web page link preview metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPreview {
    pub url: String,
    pub display_url: Option<String>,
    pub site_name: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
}

/// Typed structured message payloads for `send_structured`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructuredMessage {
    Poll {
        question: String,
        options: Vec<String>,
        multiple_choice: bool,
        quiz: bool,
        public_voters: bool,
        #[serde(default)]
        correct_option_index: Option<usize>,
    },
    Dice {
        emoticon: String,
    },
    Location {
        latitude: f64,
        longitude: f64,
    },
    Contact {
        phone_number: String,
        first_name: String,
        last_name: Option<String>,
    },
    Venue {
        latitude: f64,
        longitude: f64,
        title: String,
        address: String,
        provider: Option<String>,
        venue_id: Option<String>,
    },
}

/// Chat action indicator types for `send_typing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatActionKind {
    Typing,
    UploadPhoto,
    UploadDocument,
    RecordVoice,
    UploadVideo,
    Cancel,
}

/// Single option inside a Telegram poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollOptionInfo {
    pub index: usize,
    pub text: String,
    pub voters: u32,
    pub chosen: bool,
}

/// Poll metadata and results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollInfo {
    pub message_id: i64,
    pub chat_id: CanonicalChatId,
    pub question: String,
    pub closed: bool,
    pub public_voters: bool,
    pub multiple_choice: bool,
    pub total_voters: u32,
    pub options: Vec<PollOptionInfo>,
}

/// Poll interaction action for `poll_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PollActionKind {
    Vote { option_indices: Vec<usize> },
    Retract,
    Close,
}

/// Individual inline bot query result entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineResultItem {
    pub id: String,
    pub kind: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
}

/// Results returned by querying an inline bot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineQueryResultSet {
    pub query_id: i64,
    pub next_offset: Option<String>,
    pub results: Vec<InlineResultItem>,
}

/// Outcome of triggering an inline keyboard callback button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPressOutcome {
    pub message: Option<String>,
    pub alert: bool,
    pub url: Option<String>,
}

/// Chat organization action for `organize_chat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ChatOrganizeAction {
    Archive,
    Unarchive,
    Mute { until_ts: Option<i32> },
    Unmute,
    Pin,
    Unpin,
}

/// Telegram chat folder / dialog filter definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFolder {
    pub id: i32,
    pub title: String,
    pub include_peers: Vec<CanonicalChatId>,
    pub exclude_peers: Vec<CanonicalChatId>,
    pub contacts: bool,
    pub non_contacts: bool,
    pub groups: bool,
    pub broadcasts: bool,
    pub bots: bool,
}

/// Supergroup forum topic summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForumTopic {
    pub id: i32,
    pub title: String,
    pub icon_emoji_id: Option<i64>,
    pub closed: bool,
    pub pinned: bool,
    pub unread_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_id: Option<CanonicalChatId>,
}

/// Forum topic mutation actions for `manage_topic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TopicAction {
    Create { title: String },
    Rename { topic_id: i32, title: String },
    Close { topic_id: i32, closed: bool },
    Pin { topic_id: i32, pinned: bool },
}

/// Single entry in a channel/supergroup admin event log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAdminLogEntry {
    pub id: i64,
    pub date: i64,
    pub user_id: CanonicalChatId,
    pub action: String,
    #[serde(default)]
    pub embedded_peer_ids: Vec<CanonicalChatId>,
}

/// Exported Telegram invite link metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteLinkInfo {
    pub link: String,
    pub admin_id: CanonicalChatId,
    pub date: i64,
    pub expire_date: Option<i64>,
    pub usage_limit: Option<i32>,
    pub usage: i32,
    pub request_needed: bool,
    pub requested: Option<i32>,
    pub revoked: bool,
    pub permanent: bool,
    pub title: Option<String>,
}

/// Channel broadcast or megagroup analytics summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatStatsSummary {
    pub stats_kind: String,
    pub period_min_date: i64,
    pub period_max_date: i64,
    pub followers: Option<i64>,
    pub views_per_post: Option<f64>,
    pub shares_per_post: Option<f64>,
    pub reactions_per_post: Option<f64>,
    pub messages: Option<i64>,
    pub posters: Option<i64>,
    pub raw_summary: Value,
}

/// Query mode for `get_chat_admin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChatAdminQuery {
    AdminLog { query: String, limit: usize },
    InviteLinks { revoked: bool, limit: usize },
    Stats { dark: bool },
}

/// Response union returned by `get_chat_admin`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChatAdminResult {
    AdminLog { entries: Vec<ChatAdminLogEntry> },
    InviteLinks { links: Vec<InviteLinkInfo> },
    Stats(ChatStatsSummary),
}

/// Action for `join_or_create_chat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum JoinOrCreateAction {
    Join {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_chat_id: Option<CanonicalChatId>,
    },
    CreateGroup {
        title: String,
        users: Vec<PeerRef>,
        ttl_period: Option<i32>,
    },
    CreateChannel {
        title: String,
        about: String,
        megagroup: bool,
        forum: bool,
    },
    Invite {
        chat_id: CanonicalChatId,
        users: Vec<PeerRef>,
    },
}

/// Result of `join_or_create_chat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinOrCreateOutcome {
    pub chat_id: Option<CanonicalChatId>,
    pub title: Option<String>,
    pub invited_count: usize,
    pub detail: String,
}

/// Default member permission flags for `edit_chat_settings` (true = allowed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPermissionsConfig {
    pub view_messages: bool,
    pub send_messages: bool,
    pub send_media: bool,
    pub send_stickers: bool,
    pub send_gifs: bool,
    pub send_games: bool,
    pub send_inline: bool,
    pub embed_links: bool,
    pub send_polls: bool,
    pub change_info: bool,
    pub invite_users: bool,
    pub pin_messages: bool,
    pub manage_topics: bool,
    pub until_date: i32,
}

impl Default for ChatPermissionsConfig {
    fn default() -> Self {
        Self {
            view_messages: true,
            send_messages: true,
            send_media: true,
            send_stickers: true,
            send_gifs: true,
            send_games: true,
            send_inline: true,
            embed_links: true,
            send_polls: true,
            change_info: false,
            invite_users: true,
            pin_messages: false,
            manage_topics: false,
            until_date: 0,
        }
    }
}

/// Available reactions configuration for `edit_chat_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChatReactionsMode {
    None,
    All { allow_custom: bool },
    Some { emojis: Vec<String> },
}

/// Settings mutation action for `edit_chat_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum EditChatSettingsAction {
    EditDetails {
        title: Option<String>,
        about: Option<String>,
        photo_path: Option<PathBuf>,
        clear_photo: bool,
    },
    Permissions(ChatPermissionsConfig),
    Reactions {
        mode: ChatReactionsMode,
        reactions_limit: Option<i32>,
        paid_enabled: Option<bool>,
    },
    AutoDelete {
        period_seconds: i32,
    },
    SlowMode {
        seconds: i32,
    },
    AntiSpam {
        enabled: bool,
    },
    ChannelSignatures {
        signatures_enabled: bool,
        profiles_enabled: bool,
    },
    ForumMode {
        enabled: bool,
        tabs: bool,
        sidebar: bool,
    },
    PrehistoryHidden {
        hidden: bool,
    },
}

/// Administrator rights configuration for `moderate_member`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAdminRightsConfig {
    pub change_info: bool,
    pub post_messages: bool,
    pub edit_messages: bool,
    pub delete_messages: bool,
    pub ban_users: bool,
    pub invite_users: bool,
    pub pin_messages: bool,
    pub add_admins: bool,
    pub anonymous: bool,
    pub manage_call: bool,
    pub manage_topics: bool,
    pub post_stories: bool,
    pub edit_stories: bool,
    pub delete_stories: bool,
    pub other: bool,
}

/// Member moderation action for `moderate_member`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ModerateMemberAction {
    Ban {
        user_id: CanonicalChatId,
        until_date: Option<i32>,
    },
    Unban {
        user_id: CanonicalChatId,
    },
    Kick {
        user_id: CanonicalChatId,
    },
    SetAdmin {
        user_id: CanonicalChatId,
        rights: ChatAdminRightsConfig,
        rank: Option<String>,
    },
    RemoveAdmin {
        user_id: CanonicalChatId,
    },
    ApproveJoin {
        user_id: CanonicalChatId,
    },
    DeclineJoin {
        user_id: CanonicalChatId,
    },
}

/// Invite link mutation action for `manage_invite_link`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InviteLinkAction {
    Create {
        expire_date: Option<i32>,
        usage_limit: Option<i32>,
        request_needed: bool,
        title: Option<String>,
    },
    Revoke {
        link: String,
    },
}

/// Fact-check note action for `manage_fact_check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FactCheckAction {
    Edit {
        message_id: i32,
        text: String,
        entities: Vec<MessageEntity>,
    },
    Delete {
        message_id: i32,
    },
}

/// Abuse/spam report target for `report_content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ReportContentAction {
    Spam {
        chat_id: CanonicalChatId,
        message_ids: Vec<i32>,
        option: Option<String>,
        message: String,
    },
    Story {
        peer_id: CanonicalChatId,
        story_ids: Vec<i32>,
        option: Option<String>,
        message: String,
    },
}

/// Result returned by `report_content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportOutcome {
    pub status: String,
    pub detail: Option<String>,
    pub options: Vec<String>,
}

/// Visibility audience preset for stories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoryPrivacyKind {
    #[default]
    Everyone,
    Contacts,
    CloseFriends,
    SelectedContacts,
}

/// Story item metadata returned by `get_stories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryItemInfo {
    pub id: i32,
    pub peer_id: CanonicalChatId,
    pub from_id: Option<CanonicalChatId>,
    pub fwd_from_id: Option<CanonicalChatId>,
    pub date: i64,
    pub expire_date: i64,
    pub caption: Option<String>,
    pub entities: Vec<MessageEntity>,
    pub media: Option<MediaMeta>,
    pub pinned: bool,
    pub public: bool,
    pub views_count: Option<i32>,
    pub reactions_count: Option<i32>,
}

/// Individual story viewer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryViewEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub story_id: Option<i32>,
    pub user_id: CanonicalChatId,
    pub date: i64,
    pub reaction: Option<String>,
}

/// Aggregate view and reaction counters for a single story ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryViewCount {
    pub story_id: i32,
    pub views_count: i32,
    pub reactions_count: i32,
}

/// Query mode for `get_stories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum StoriesQuery {
    Feed {
        hidden: bool,
        limit: usize,
    },
    Peer {
        peer_id: CanonicalChatId,
    },
    ById {
        peer_id: CanonicalChatId,
        story_ids: Vec<i32>,
    },
    Archive {
        peer_id: CanonicalChatId,
        offset_id: i32,
        limit: usize,
    },
    Views {
        peer_id: CanonicalChatId,
        story_ids: Vec<i32>,
    },
    Link {
        peer_id: CanonicalChatId,
        story_id: i32,
    },
}

/// Response union returned by `get_stories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoriesResult {
    Stories {
        items: Vec<StoryItemInfo>,
        stealth_active_until: Option<i64>,
    },
    Views {
        viewers: Vec<StoryViewEntry>,
        counts: Vec<StoryViewCount>,
    },
    Link {
        link: String,
    },
}

/// Interaction verb for `interact_story`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StoryInteractAction {
    Read {
        peer_id: CanonicalChatId,
        max_id: i32,
    },
    React {
        peer_id: CanonicalChatId,
        story_id: i32,
        emoji: Option<String>,
        add_to_recent: bool,
    },
    Stealth {
        past: bool,
        future: bool,
    },
}

/// Publishing action for `publish_story`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PublishStoryAction {
    Send {
        peer_id: CanonicalChatId,
        file_path: PathBuf,
        caption: Option<String>,
        entities: Vec<MessageEntity>,
        privacy: StoryPrivacyKind,
        period_seconds: Option<i32>,
        pinned: bool,
        noforwards: bool,
    },
    Edit {
        peer_id: CanonicalChatId,
        story_id: i32,
        file_path: Option<PathBuf>,
        caption: Option<String>,
        entities: Vec<MessageEntity>,
        privacy: Option<StoryPrivacyKind>,
    },
    Pin {
        peer_id: CanonicalChatId,
        story_ids: Vec<i32>,
        pinned: bool,
    },
    PinToTop {
        peer_id: CanonicalChatId,
        story_ids: Vec<i32>,
    },
}

/// Outcome returned by `publish_story`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishStoryOutcome {
    pub story_ids: Vec<i32>,
    pub detail: String,
}

/// Sticker set summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickerSetSummary {
    pub id: i64,
    pub short_name: String,
    pub title: String,
    pub count: i32,
    pub animated: bool,
    pub video: bool,
    pub emojis: bool,
}

/// Individual sticker descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickerItemInfo {
    pub id: i64,
    #[serde(default)]
    pub access_hash: i64,
    #[serde(default)]
    pub file_reference_b64: String,
    pub alt: String,
    pub mime_type: String,
}

/// Detailed sticker pack contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickerSetDetail {
    pub set: StickerSetSummary,
    pub stickers: Vec<StickerItemInfo>,
}

/// Query mode for `get_stickers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum StickersQuery {
    Installed,
    Recent {
        attached: bool,
    },
    Set {
        short_name: String,
    },
    Search {
        query: String,
        exclude_featured: bool,
    },
}

/// Response union returned by `get_stickers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StickersResult {
    Sets { sets: Vec<StickerSetSummary> },
    Stickers { stickers: Vec<StickerItemInfo> },
    SetDetail(StickerSetDetail),
}

/// Account boost slot allocation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyBoostSlot {
    pub slot: i32,
    pub peer_id: Option<CanonicalChatId>,
    pub date: i64,
    pub expires: i64,
    pub cooldown_until_date: Option<i64>,
}

/// Boost progress status for a chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatBoostStatus {
    pub level: i32,
    pub boosts: i32,
    pub current_level_boosts: i32,
    pub next_level_boosts: Option<i32>,
    pub my_boost: bool,
    pub my_boost_slots: Vec<i32>,
    pub boost_url: String,
}

/// Active boost grant entry on a chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoostEntry {
    pub id: String,
    pub user_id: Option<CanonicalChatId>,
    pub multiplier: i32,
    pub date: i64,
    pub expires: i64,
    pub gift: bool,
    pub giveaway: bool,
    pub stars: Option<i64>,
}

/// Query mode for `get_boosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BoostsQuery {
    My,
    ChatStatus {
        chat_id: CanonicalChatId,
    },
    ChatList {
        chat_id: CanonicalChatId,
        gifts: bool,
        offset: String,
        limit: usize,
    },
}

/// Response union returned by `get_boosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BoostsResult {
    My {
        slots: Vec<MyBoostSlot>,
    },
    ChatStatus(ChatBoostStatus),
    ChatList {
        count: i32,
        boosts: Vec<BoostEntry>,
        next_offset: Option<String>,
    },
}

/// Active participant inside a group call or voice chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCallParticipantInfo {
    pub peer_id: CanonicalChatId,
    pub date: i64,
    pub muted: bool,
    pub can_self_unmute: bool,
    pub video_joined: bool,
    pub raise_hand_rating: Option<i64>,
    pub about: Option<String>,
    pub volume: Option<i32>,
}

/// Group call or live stream metadata returned by `get_group_call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCallInfo {
    pub id: i64,
    pub access_hash: i64,
    pub title: Option<String>,
    pub participants_count: i32,
    pub schedule_date: Option<i64>,
    pub record_video_active: bool,
    pub participants: Vec<GroupCallParticipantInfo>,
}

/// Global account privacy preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalPrivacyInfo {
    pub archive_and_mute_new_noncontact_peers: bool,
    pub keep_archived_unmuted: bool,
    pub keep_archived_folders: bool,
    pub hide_read_marks: bool,
    pub new_noncontact_peers_require_premium: bool,
    pub display_gifts_button: bool,
    pub noncontact_peers_paid_stars: Option<i64>,
}

/// Query mode for `get_account_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountSettingsQuery {
    GlobalPrivacy,
    EmojiStatuses,
    PaidReactionPrivacy,
}

/// Response union returned by `get_account_settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountSettingsResult {
    GlobalPrivacy(GlobalPrivacyInfo),
    EmojiStatuses {
        document_ids: Vec<i64>,
    },
    PaidReactionPrivacy {
        mode: String,
        peer_id: Option<CanonicalChatId>,
    },
}

/// Emoji status update verb for `update_profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EmojiStatusAction {
    Set {
        document_id: i64,
        until: Option<i32>,
    },
    Clear,
}

/// Profile mutation action for `update_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ProfileUpdateAction {
    Profile {
        first_name: Option<String>,
        last_name: Option<String>,
        about: Option<String>,
    },
    SetPhoto {
        photo_path: PathBuf,
    },
    DeletePhoto {
        photo_ids: Vec<i64>,
    },
    Birthday {
        day: Option<i32>,
        month: Option<i32>,
        year: Option<i32>,
    },
    Color {
        color: Option<i32>,
        background_emoji_id: Option<i64>,
        for_profile: bool,
    },
    PersonalChannel {
        channel_id: Option<CanonicalChatId>,
    },
    EmojiStatus(EmojiStatusAction),
    ClearEmojiStatuses,
    DefaultReaction {
        emoji: String,
    },
}

/// Account privacy rule category key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyKeyKind {
    StatusTimestamp,
    ChatInvite,
    PhoneCall,
    PhoneP2P,
    Forwards,
    ProfilePhoto,
    PhoneNumber,
    AddedByPhone,
    VoiceMessages,
    About,
    Birthday,
    StarGiftsAutoSave,
    NoPaidMessages,
    SavedMusic,
}

/// Privacy rule entry for `update_privacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum PrivacyRuleSpec {
    AllowAll,
    AllowContacts,
    DisallowAll,
    DisallowContacts,
    AllowUsers { user_ids: Vec<CanonicalChatId> },
    DisallowUsers { user_ids: Vec<CanonicalChatId> },
    AllowChatParticipants { chat_ids: Vec<CanonicalChatId> },
    DisallowChatParticipants { chat_ids: Vec<CanonicalChatId> },
    AllowCloseFriends,
    AllowPremium,
    AllowBots,
    DisallowBots,
}

/// Paid reaction attribution mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PaidReactionPrivacyMode {
    Default,
    Anonymous,
    Peer { peer_id: CanonicalChatId },
}

/// Privacy mutation action for `update_privacy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UpdatePrivacyAction {
    Privacy {
        key: PrivacyKeyKind,
        rules: Vec<PrivacyRuleSpec>,
    },
    GlobalPrivacy(GlobalPrivacyInfo),
    PaidReactionPrivacy {
        peer_id: CanonicalChatId,
        message_id: i32,
        mode: PaidReactionPrivacyMode,
    },
}

/// Telegram Business quick-reply shortcut metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickReplyInfo {
    pub shortcut_id: i32,
    pub shortcut: String,
    pub top_message: i32,
    pub count: i32,
}

/// Telegram Business chat link descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessChatLinkInfo {
    pub link: String,
    pub message: String,
    pub title: Option<String>,
    pub views: i32,
}

/// Recipient filter for Telegram Business auto-greeting and away rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessRecipientsSpec {
    pub existing_chats: bool,
    pub new_chats: bool,
    pub contacts: bool,
    pub non_contacts: bool,
    pub exclude_selected: bool,
    pub user_ids: Vec<CanonicalChatId>,
}

/// Schedule window for Telegram Business away messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "schedule", rename_all = "snake_case")]
pub enum BusinessAwayScheduleSpec {
    Always,
    OutsideWorkHours,
    Custom { start_date: i32, end_date: i32 },
}

/// Weekly open interval (minutes since Monday 00:00).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessWeeklyOpenSpec {
    pub start_minute: i32,
    pub end_minute: i32,
}

/// Query mode for `get_business`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BusinessQuery {
    QuickReplies,
    QuickReplyMessages { shortcut_id: i32 },
    ChatLinks,
    ResolveLink { slug: String },
}

/// Response union returned by `get_business`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BusinessQueryResult {
    QuickReplies {
        replies: Vec<QuickReplyInfo>,
    },
    QuickReplyMessages {
        messages: Vec<Message>,
    },
    ChatLinks {
        links: Vec<BusinessChatLinkInfo>,
    },
    ResolvedLink {
        peer_id: Option<CanonicalChatId>,
        link: Option<BusinessChatLinkInfo>,
        detail: String,
    },
}

/// Mutation action for `manage_business`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ManageBusinessAction {
    Away {
        enabled: bool,
        shortcut_id: Option<i32>,
        offline_only: bool,
        schedule: Option<BusinessAwayScheduleSpec>,
        recipients: Option<BusinessRecipientsSpec>,
    },
    Greeting {
        enabled: bool,
        shortcut_id: Option<i32>,
        no_activity_days: i32,
        recipients: Option<BusinessRecipientsSpec>,
    },
    Hours {
        enabled: bool,
        timezone_id: Option<String>,
        weekly_open: Vec<BusinessWeeklyOpenSpec>,
    },
    Intro {
        enabled: bool,
        title: String,
        description: String,
    },
    Location {
        address: Option<String>,
        lat: Option<f64>,
        lon: Option<f64>,
    },
    CreateLink {
        message: String,
        title: Option<String>,
    },
    EditLink {
        slug: String,
        message: String,
        title: Option<String>,
    },
}

/// Result returned by `manage_business`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageBusinessOutcome {
    pub link: Option<BusinessChatLinkInfo>,
    pub updated: bool,
    pub detail: String,
}

/// Telegram Stars or TON balance summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarsBalanceInfo {
    pub balance_amount: i64,
    pub balance_nanos: i32,
    pub ton: bool,
}

/// Individual Stars transaction entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarsTransactionInfo {
    pub id: String,
    pub amount: i64,
    pub nanos: i32,
    pub date: i64,
    pub peer_label: String,
    #[serde(default)]
    pub peer_id: Option<CanonicalChatId>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub refund: bool,
    pub pending: bool,
    pub failed: bool,
}

/// Active or canceled Stars subscription entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarsSubscriptionInfo {
    pub id: String,
    pub peer_id: Option<CanonicalChatId>,
    pub title: Option<String>,
    pub until_date: i64,
    pub canceled: bool,
    pub can_refulfill: bool,
    pub amount: i64,
    pub period: i32,
}

/// Stars top-up bundle option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarsTopupOptionInfo {
    pub amount: i64,
    pub currency: String,
    pub amount_minor_units: i64,
    pub store_product: Option<String>,
    pub extended: bool,
}

/// Catalog Star Gift definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarGiftInfo {
    pub id: i64,
    pub title: Option<String>,
    pub stars: i64,
    pub convert_stars: i64,
    pub limited: bool,
    pub sold_out: bool,
    pub availability_remains: Option<i32>,
    pub availability_total: Option<i32>,
}

/// Received Star Gift stored on a user or chat profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedStarGiftInfo {
    pub saved_id: Option<i64>,
    pub msg_id: Option<i32>,
    pub from_id: Option<CanonicalChatId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_peer_ids: Vec<CanonicalChatId>,
    pub date: i64,
    pub gift: StarGiftInfo,
    pub message: Option<String>,
    pub unsaved: bool,
    pub convert_stars: Option<i64>,
}

/// Query mode for `get_stars`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum StarsQuery {
    Status {
        peer_id: Option<CanonicalChatId>,
        ton: bool,
    },
    Transactions {
        peer_id: Option<CanonicalChatId>,
        ton: bool,
        inbound: bool,
        outbound: bool,
        offset: String,
        limit: usize,
    },
    Subscriptions {
        peer_id: Option<CanonicalChatId>,
        offset: String,
    },
    TopupOptions,
    AvailableGifts,
    SavedGifts {
        peer_id: Option<CanonicalChatId>,
        offset: String,
        limit: usize,
    },
}

/// Response union returned by `get_stars`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StarsQueryResult {
    Status(StarsBalanceInfo),
    Transactions {
        balance: StarsBalanceInfo,
        transactions: Vec<StarsTransactionInfo>,
        next_offset: Option<String>,
    },
    Subscriptions {
        balance: StarsBalanceInfo,
        subscriptions: Vec<StarsSubscriptionInfo>,
        next_offset: Option<String>,
    },
    TopupOptions {
        options: Vec<StarsTopupOptionInfo>,
    },
    AvailableGifts {
        gifts: Vec<StarGiftInfo>,
    },
    SavedGifts {
        count: i32,
        gifts: Vec<SavedStarGiftInfo>,
        next_offset: Option<String>,
    },
}

/// Reference to a saved Star Gift for `save_gift` / `convert_gift`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum SavedGiftTarget {
    UserMessage {
        msg_id: i32,
    },
    ChatSaved {
        peer_id: CanonicalChatId,
        saved_id: i64,
    },
    Slug {
        slug: String,
    },
}

/// Financial or gift mutation action for `stars_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StarsAction {
    PaidReaction {
        chat_id: CanonicalChatId,
        message_id: i32,
        count: i32,
        privacy: PaidReactionPrivacyMode,
    },
    Subscription {
        peer_id: Option<CanonicalChatId>,
        subscription_id: String,
        canceled: bool,
    },
    SaveGift {
        target: SavedGiftTarget,
        unsave: bool,
    },
    ConvertGift {
        target: SavedGiftTarget,
    },
}

/// Result returned by `stars_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarsActionOutcome {
    pub ok: bool,
    pub detail: String,
}

fn parse_positive_i64(digits: &str, label: &str) -> Result<i64, SecurityError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("invalid {label}: {digits}"),
        ));
    }
    let val: u64 = digits.parse().map_err(|_| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{label} out of range: {digits}"),
        )
    })?;
    if val == 0 || val > i64::MAX as u64 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{label} must be positive and fit i64: {digits}"),
        ));
    }
    Ok(val as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_id_normalizes_spellings_and_preserves_entity_prefixes() {
        assert_eq!(CanonicalChatId::parse("me").unwrap().as_str(), "me");
        assert_eq!(CanonicalChatId::parse("  SELF ").unwrap().as_str(), "me");
        assert_eq!(
            CanonicalChatId::parse("+0012345").unwrap().as_str(),
            "12345"
        );
        assert_eq!(CanonicalChatId::parse("user:42").unwrap().as_str(), "42");
        assert_eq!(CanonicalChatId::parse("-0042").unwrap().as_str(), "-42");
        assert_eq!(CanonicalChatId::parse("group:42").unwrap().as_str(), "-42");
        assert_eq!(CanonicalChatId::parse("chat:-42").unwrap().as_str(), "-42");
        assert_eq!(
            CanonicalChatId::parse(" -1001234567890 ").unwrap().as_str(),
            "-1001234567890"
        );
        assert_eq!(
            CanonicalChatId::parse("channel:500").unwrap().as_str(),
            "-1000000000500"
        );
        assert_eq!(
            CanonicalChatId::parse("channel:1234567890")
                .unwrap()
                .as_str(),
            "-1001234567890"
        );
        assert_eq!(
            CanonicalChatId::parse("channel:12345").unwrap().as_str(),
            "-1000000012345"
        );
        assert_eq!(
            CanonicalChatId::parse("supergroup:-1000000012345")
                .unwrap()
                .as_str(),
            "-1000000012345"
        );
        assert_eq!(
            CanonicalChatId::parse("channel:00123").unwrap().as_str(),
            "-1000000000123"
        );

        let user = CanonicalChatId::from_parts(PeerKind::User, 12345).unwrap();
        let group = CanonicalChatId::from_parts(PeerKind::BasicGroup, 12345).unwrap();
        let collision_group = CanonicalChatId::from_parts(PeerKind::BasicGroup, 100_500).unwrap();
        let supergroup = CanonicalChatId::from_parts(PeerKind::Supergroup, 12345).unwrap();
        let channel = CanonicalChatId::from_parts(PeerKind::Channel, 500).unwrap();
        let ten_digit_channel =
            CanonicalChatId::from_parts(PeerKind::Channel, 1_234_567_890).unwrap();

        assert_eq!(user.as_str(), "12345");
        assert_eq!(group.as_str(), "-12345");
        assert_eq!(collision_group.as_str(), "-100500");
        assert!(collision_group.is_basic_group());
        assert!(!collision_group.is_supergroup_or_channel());
        assert_eq!(supergroup.as_str(), "-1000000012345");
        assert_eq!(channel.as_str(), "-1000000000500");
        assert_eq!(ten_digit_channel.as_str(), "-1001234567890");
        assert!(channel.is_supergroup_or_channel());
        assert!(!channel.is_basic_group());
        assert_ne!(collision_group, channel);
        assert_ne!(user, group);
        assert_ne!(group, supergroup);
        assert_ne!(user, supergroup);

        assert!(CanonicalChatId::parse("").is_err());
        assert!(CanonicalChatId::parse("0").is_err());
        assert!(CanonicalChatId::parse("-0").is_err());
        assert!(CanonicalChatId::parse("-1000000000000").is_err());
        assert!(CanonicalChatId::parse("channel:-100500").is_err());
        assert!(CanonicalChatId::parse("chat:1000000000000").is_err());
        assert!(CanonicalChatId::parse("not_an_id").is_err());
        assert!(CanonicalChatId::from_parts(PeerKind::User, -5).is_err());
        assert!(CanonicalChatId::from_parts(PeerKind::Channel, 0).is_err());
    }

    #[test]
    fn peer_ref_parses_id_username_and_me() {
        assert_eq!(PeerRef::parse("me").unwrap(), PeerRef::Me);
        assert_eq!(PeerRef::parse("SELF").unwrap(), PeerRef::Me);
        assert_eq!(
            PeerRef::parse("me").unwrap().canonical_id(),
            Some(CanonicalChatId::me())
        );

        let handle = PeerRef::parse(" @Alice_Bot ").unwrap();
        assert_eq!(handle, PeerRef::Username("alice_bot".to_string()));
        assert_eq!(handle.as_username(), Some("alice_bot"));
        assert_eq!(handle.canonical_id(), None);
        assert_eq!(handle.to_string(), "@alice_bot");

        let chat = PeerRef::parse("-100998877").unwrap();
        assert_eq!(
            chat.canonical_id(),
            Some(CanonicalChatId::parse("-100998877").unwrap())
        );

        assert!(PeerRef::parse("bare_username_without_at").is_err());
        assert!(PeerRef::parse("@").is_err());
        assert!(PeerRef::parse("@bad handle").is_err());
        assert!(PeerRef::parse("@bad/slash").is_err());
    }

    #[test]
    fn pinned_chat_normalizes_username() {
        let pinned = PinnedChat::new(CanonicalChatId::parse("12345").unwrap())
            .with_username("@Alice_Dev")
            .unwrap()
            .with_label("Alice");
        assert_eq!(pinned.pinned_username.as_deref(), Some("alice_dev"));
        assert_eq!(pinned.label.as_deref(), Some("Alice"));
    }

    #[test]
    fn utf16_len_counts_surrogate_pairs_accurately() {
        assert_eq!(utf16_len("hello"), 5);
        assert_eq!(utf16_len("😀"), 2);
        assert_eq!(utf16_len("a😀b"), 4);
    }

    #[test]
    fn account_id_validates_strictly_and_never_collides_with_global() {
        assert_eq!(AccountId::default().as_str(), DEFAULT_ACCOUNT_ID);
        assert_eq!(AccountId::parse("default").unwrap().as_str(), "default");
        assert_eq!(AccountId::parse("work-1_a").unwrap().as_str(), "work-1_a");
        assert_eq!(
            AccountId::parse(&"a".repeat(32)).unwrap().as_str().len(),
            32
        );

        for invalid in [
            "",
            &"a".repeat(33),
            GLOBAL_ACCOUNT_ID,
            "_leading_underscore",
            "-leading-dash",
            " default",
            "default ",
            "a b",
            "Work",
            "a/b",
            "a\\b",
            "a.b",
            "a:b",
            "üser",
        ] {
            let err = AccountId::parse(invalid).unwrap_err();
            assert_eq!(
                err.reason,
                SecurityReason::InvalidInput,
                "expected InvalidInput for '{invalid}'"
            );
            let json = serde_json::to_string(invalid).unwrap();
            assert!(serde_json::from_str::<AccountId>(&json).is_err());
        }

        let parsed: AccountId = serde_json::from_str("\"personal_01\"").unwrap();
        assert_eq!(parsed.to_string(), "personal_01");
        assert_eq!(parsed.as_ref(), "personal_01");
    }

    #[test]
    fn flood_wait_and_message_buttons_serialize_cleanly() {
        assert_eq!(SecurityReason::FloodWait.as_str(), "flood_wait");
        assert_eq!(SecurityReason::FloodWait.to_string(), "flood_wait");
        assert_eq!(
            "flood_wait".parse::<SecurityReason>().unwrap(),
            SecurityReason::FloodWait
        );
        let serialized_reason = serde_json::to_string(&SecurityReason::FloodWait).unwrap();
        assert_eq!(serialized_reason, "\"flood_wait\"");

        let plain_msg = Message {
            id: 1,
            chat_id: CanonicalChatId::me(),
            sender_id: None,
            sender_name: None,
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 100,
            text: "hi".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: true,
            edited_ts: None,
        };
        let plain_val = serde_json::to_value(&plain_msg).unwrap();
        assert!(plain_val.get("buttons").is_none());

        let mut btn_msg = plain_msg.clone();
        btn_msg.buttons = vec![vec![
            MessageButton {
                text: "Approve".to_string(),
                callback_data: Some("ok:1".to_string()),
                callback_data_b64: None,
                url: None,
            },
            MessageButton {
                text: "Binary".to_string(),
                callback_data: None,
                callback_data_b64: Some("/wD+gA==".to_string()),
                url: None,
            },
        ]];
        let btn_val = serde_json::to_value(&btn_msg).unwrap();
        assert_eq!(btn_val["buttons"][0][0]["text"], "Approve");
        assert_eq!(btn_val["buttons"][0][0]["callback_data"], "ok:1");
        assert!(btn_val["buttons"][0][0].get("callback_data_b64").is_none());
        assert_eq!(btn_val["buttons"][0][1]["callback_data_b64"], "/wD+gA==");
        let round_trip: Message = serde_json::from_value(btn_val).unwrap();
        assert_eq!(round_trip, btn_msg);
    }
}
