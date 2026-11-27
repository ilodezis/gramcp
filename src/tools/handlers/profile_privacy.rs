use std::path::Path;

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, ensure_message_not_blacklisted, parse_args,
    render_external_result, resolve_read_peer_id,
};
use crate::tools::handlers::sending_editing::record_gate_check_audit;
use crate::types::{
    AccountSettingsQuery, AccountSettingsResult, AuditEvent, EmojiStatusAction, GlobalPrivacyInfo,
    PaidReactionPrivacyMode, PeerRef, PrivacyKeyKind, PrivacyRuleSpec, ProfileUpdateAction,
    SecurityError, SecurityReason, UpdatePrivacyAction,
};

/// Query mode for `get_account_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountSettingsModeArg {
    GlobalPrivacy,
    EmojiStatuses,
    PaidReactionPrivacy,
    SavedMusic,
}

/// Input parameters for `get_account_settings`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAccountSettingsInput {
    /// Settings category (`global_privacy`, `emoji_statuses`, `paid_reaction_privacy`, or `saved_music`).
    pub mode: AccountSettingsModeArg,
    /// Target user reference for `saved_music` (canonical ID, `@username`, or `"me"`; default `"me"`).
    pub user: Option<String>,
    /// Pagination offset for `saved_music` (default `0`).
    pub offset: Option<i32>,
    /// Maximum number of saved music tracks to return for `saved_music` (1..=100, default `50`).
    pub limit: Option<usize>,
}

/// Action verb for `update_profile`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileUpdateActionArg {
    Profile,
    SetPhoto,
    DeletePhoto,
    Birthday,
    Color,
    PersonalChannel,
    EmojiStatus,
    ClearEmojiStatuses,
    DefaultReaction,
}

/// Input parameters for `update_profile`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileInput {
    /// Update action (`profile`, `set_photo`, `delete_photo`, `birthday`, `color`, `personal_channel`, `emoji_status`, `clear_emoji_statuses`, or `default_reaction`).
    pub action: ProfileUpdateActionArg,
    /// First name (for `profile`).
    pub first_name: Option<String>,
    /// Last name (for `profile`).
    pub last_name: Option<String>,
    /// Bio/about text (for `profile`).
    pub about: Option<String>,
    /// Relative path inside outbox directory (for `set_photo`).
    pub photo_path: Option<String>,
    /// Profile photo IDs to delete (for `delete_photo`).
    pub photo_ids: Option<Vec<i64>>,
    /// Birth day 1..=31 (for `birthday`).
    pub day: Option<i32>,
    /// Birth month 1..=12 (for `birthday`).
    pub month: Option<i32>,
    /// Birth year (for `birthday`).
    pub year: Option<i32>,
    /// Accent color ID (for `color`).
    pub color: Option<i32>,
    /// Background custom emoji document ID (for `color`).
    pub background_emoji_id: Option<i64>,
    /// Apply color to profile instead of replies/accent (for `color`, default `false`).
    pub for_profile: Option<bool>,
    /// Channel peer reference for `personal_channel` (omit to clear).
    pub channel: Option<String>,
    /// Custom emoji document ID (for `emoji_status`).
    pub document_id: Option<i64>,
    /// Optional expiration Unix timestamp (for `emoji_status`).
    pub until: Option<i32>,
    /// Clear current emoji status when `true` (for `emoji_status`, default `false`).
    pub clear_emoji_status: Option<bool>,
    /// Default reaction emoji (for `default_reaction`).
    pub emoji: Option<String>,
}

/// Privacy key category for `update_privacy`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyKeyArg {
    StatusTimestamp,
    ChatInvite,
    PhoneCall,
    #[serde(rename = "phone_p2p")]
    PhoneP2p,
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

impl From<PrivacyKeyArg> for PrivacyKeyKind {
    fn from(value: PrivacyKeyArg) -> Self {
        match value {
            PrivacyKeyArg::StatusTimestamp => Self::StatusTimestamp,
            PrivacyKeyArg::ChatInvite => Self::ChatInvite,
            PrivacyKeyArg::PhoneCall => Self::PhoneCall,
            PrivacyKeyArg::PhoneP2p => Self::PhoneP2P,
            PrivacyKeyArg::Forwards => Self::Forwards,
            PrivacyKeyArg::ProfilePhoto => Self::ProfilePhoto,
            PrivacyKeyArg::PhoneNumber => Self::PhoneNumber,
            PrivacyKeyArg::AddedByPhone => Self::AddedByPhone,
            PrivacyKeyArg::VoiceMessages => Self::VoiceMessages,
            PrivacyKeyArg::About => Self::About,
            PrivacyKeyArg::Birthday => Self::Birthday,
            PrivacyKeyArg::StarGiftsAutoSave => Self::StarGiftsAutoSave,
            PrivacyKeyArg::NoPaidMessages => Self::NoPaidMessages,
            PrivacyKeyArg::SavedMusic => Self::SavedMusic,
        }
    }
}

/// Privacy rule kind for `update_privacy`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyRuleKindArg {
    AllowAll,
    AllowContacts,
    DisallowAll,
    DisallowContacts,
    AllowUsers,
    DisallowUsers,
    AllowChatParticipants,
    DisallowChatParticipants,
    AllowCloseFriends,
    AllowPremium,
    AllowBots,
    DisallowBots,
}

/// Single rule entry in `update_privacy`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrivacyRuleInput {
    /// Rule predicate (`allow_all`, `allow_contacts`, `allow_users`, etc.).
    pub rule: PrivacyRuleKindArg,
    /// Target user or chat references for user/chat-participant rules.
    #[serde(default)]
    pub peers: Vec<String>,
}

/// Global privacy settings payload for `update_privacy(global_privacy)`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GlobalPrivacyInput {
    #[serde(default)]
    pub archive_and_mute_new_noncontact_peers: bool,
    #[serde(default)]
    pub keep_archived_unmuted: bool,
    #[serde(default)]
    pub keep_archived_folders: bool,
    #[serde(default)]
    pub hide_read_marks: bool,
    #[serde(default)]
    pub new_noncontact_peers_require_premium: bool,
    #[serde(default)]
    pub display_gifts_button: bool,
    pub noncontact_peers_paid_stars: Option<i64>,
}

/// Paid reaction attribution mode.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PaidReactionPrivacyModeArg {
    Default,
    Anonymous,
    Peer,
}

/// Operation verb for `update_privacy`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePrivacyActionArg {
    Privacy,
    GlobalPrivacy,
    PaidReactionPrivacy,
}

/// Input parameters for `update_privacy`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePrivacyInput {
    /// Action (`privacy`, `global_privacy`, or `paid_reaction_privacy`).
    pub action: UpdatePrivacyActionArg,
    /// Privacy setting key (for `privacy`).
    pub key: Option<PrivacyKeyArg>,
    /// Ordered privacy rule list (for `privacy`).
    #[serde(default)]
    pub rules: Vec<PrivacyRuleInput>,
    /// Global privacy toggles (for `global_privacy`).
    pub global_privacy: Option<GlobalPrivacyInput>,
    /// Target channel/chat reference (for `paid_reaction_privacy`).
    pub peer: Option<String>,
    /// Target message ID (for `paid_reaction_privacy`).
    pub message_id: Option<i32>,
    /// Paid reaction privacy mode (`default`, `anonymous`, or `peer`).
    pub paid_reaction_mode: Option<PaidReactionPrivacyModeArg>,
    /// Attribution peer when `paid_reaction_mode` is `peer`.
    pub paid_reaction_peer: Option<String>,
}

/// Handles `get_account_settings` (`Account` tier), enforcing blacklist checks and `[external data]` wrapping.
pub async fn handle_get_account_settings<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetAccountSettingsInput = parse_args(arguments)?;
    if input.mode == AccountSettingsModeArg::SavedMusic {
        if let Some(off) = input.offset
            && off < 0
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "offset cannot be negative",
            ));
        }
        let user_raw = input
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("me");
        let peer = PeerRef::parse(user_raw)?;
        let user_id = check_gate_and_resolve_peer(policy, "get_account_settings", &peer).await?;
        if !user_id.is_user() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "saved_music requires a user peer or 'me'",
            ));
        }
        let offset = input.offset.unwrap_or(0);
        let limit = clamp_limit(input.limit, 50, 100);
        let music = policy
            .backend()
            .get_saved_music(&user_id, offset, limit)
            .await?;
        return render_external_result(policy, "get_account_settings", &music);
    }

    if input.user.is_some() || input.offset.is_some() || input.limit.is_some() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "user, offset, and limit are only valid when mode is 'saved_music'",
        ));
    }

    policy.check_tool_gate("get_account_settings", None).await?;

    let query = match input.mode {
        AccountSettingsModeArg::GlobalPrivacy => AccountSettingsQuery::GlobalPrivacy,
        AccountSettingsModeArg::EmojiStatuses => AccountSettingsQuery::EmojiStatuses,
        AccountSettingsModeArg::PaidReactionPrivacy => AccountSettingsQuery::PaidReactionPrivacy,
        AccountSettingsModeArg::SavedMusic => unreachable!(),
    };

    let result = policy.backend().get_account_settings(query).await?;

    if let AccountSettingsResult::PaidReactionPrivacy {
        peer_id: Some(peer_id),
        ..
    } = &result
    {
        let blacklisted = policy.filter().blacklisted_set()?;
        if blacklisted.contains(peer_id) {
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                format!(
                    "paid reaction privacy references blacklisted chat '{}'",
                    peer_id.as_str()
                ),
            ));
        }
    }

    render_external_result(policy, "get_account_settings", &result)
}

/// Handles `update_profile` (`Account` tier), enforcing outbox canonicalize sandbox and fail-closed auditing.
pub async fn handle_update_profile<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: UpdateProfileInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("update_profile")?;

    let target_peer = match input.channel.as_deref() {
        Some(raw) => {
            let peer = PeerRef::parse(raw)?;
            let id = resolve_read_peer_id(policy, &peer).await?;
            policy.ensure_target_migration_checked(&id).await?;
            policy.filter().ensure_allowed(&id)?;
            Some(id)
        }
        None => None,
    };

    let action = match input.action {
        ProfileUpdateActionArg::Profile => {
            if input.first_name.is_none() && input.last_name.is_none() && input.about.is_none() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "update_profile(profile) requires at least one of first_name, last_name, or about",
                ));
            }
            ProfileUpdateAction::Profile {
                first_name: input.first_name,
                last_name: input.last_name,
                about: input.about,
            }
        }
        ProfileUpdateActionArg::SetPhoto => {
            let raw_path = input.photo_path.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "photo_path is required for set_photo",
                )
            })?;
            let safe_path = policy.paths().validate_outbox_read_with_max_bytes(
                Path::new(raw_path),
                policy.config().media_max_bytes,
            )?;
            ProfileUpdateAction::SetPhoto {
                photo_path: safe_path,
            }
        }
        ProfileUpdateActionArg::DeletePhoto => {
            let photo_ids = input.photo_ids.unwrap_or_default();
            if photo_ids.is_empty() || photo_ids.len() > 100 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "photo_ids must contain between 1 and 100 items for delete_photo",
                ));
            }
            ProfileUpdateAction::DeletePhoto { photo_ids }
        }
        ProfileUpdateActionArg::Birthday => match (input.day, input.month, input.year) {
            (None, None, None) => ProfileUpdateAction::Birthday {
                day: None,
                month: None,
                year: None,
            },
            (Some(day), Some(month), year_opt) => {
                let day_u32 = u32::try_from(day).ok().filter(|&d| (1..=31).contains(&d));
                let month_u32 = u32::try_from(month).ok().filter(|&m| (1..=12).contains(&m));
                let (Some(d), Some(m)) = (day_u32, month_u32) else {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "birthday day must be 1..=31 and month must be 1..=12",
                    ));
                };
                if let Some(y) = year_opt {
                    let max_year = i32::from(Timestamp::now().to_zoned(TimeZone::UTC).year());
                    let is_valid = (1900..=max_year).contains(&y)
                        && i16::try_from(y)
                            .ok()
                            .zip(i8::try_from(m).ok())
                            .zip(i8::try_from(d).ok())
                            .and_then(|((yy, mm), dd)| Date::new(yy, mm, dd).ok())
                            .is_some();
                    if !is_valid {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("invalid calendar birthday date: {y:04}-{m:02}-{d:02}"),
                        ));
                    }
                } else if i8::try_from(m)
                    .ok()
                    .zip(i8::try_from(d).ok())
                    .and_then(|(mm, dd)| Date::new(2024, mm, dd).ok())
                    .is_none()
                {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("invalid calendar birthday month/day: {m:02}-{d:02}"),
                    ));
                }
                ProfileUpdateAction::Birthday {
                    day: Some(day),
                    month: Some(month),
                    year: year_opt,
                }
            }
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "birthday requires both day and month (with optional year), or all fields omitted to clear",
                ));
            }
        },
        ProfileUpdateActionArg::Color => ProfileUpdateAction::Color {
            color: input.color,
            background_emoji_id: input.background_emoji_id,
            for_profile: input.for_profile.unwrap_or(false),
        },
        ProfileUpdateActionArg::PersonalChannel => ProfileUpdateAction::PersonalChannel {
            channel_id: target_peer.clone(),
        },
        ProfileUpdateActionArg::EmojiStatus => {
            if input.clear_emoji_status.unwrap_or(false) {
                ProfileUpdateAction::EmojiStatus(EmojiStatusAction::Clear)
            } else {
                let document_id = input.document_id.ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "document_id or clear_emoji_status=true is required for emoji_status",
                    )
                })?;
                ProfileUpdateAction::EmojiStatus(EmojiStatusAction::Set {
                    document_id,
                    until: input.until,
                })
            }
        }
        ProfileUpdateActionArg::ClearEmojiStatuses => ProfileUpdateAction::ClearEmojiStatuses,
        ProfileUpdateActionArg::DefaultReaction => {
            let emoji = input
                .emoji
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "non-empty emoji is required for default_reaction",
                    )
                })?;
            ProfileUpdateAction::DefaultReaction { emoji }
        }
    };

    record_gate_check_audit(policy, meta, target_peer.as_ref())?;
    let mut audit = AuditEvent::new("pre_update_profile", "update_profile").with_high_risk(true);
    if let Some(peer) = target_peer.as_ref() {
        audit = audit.with_target_peer(peer.as_str());
    }
    policy.storage().record_audit(&audit)?;

    policy.backend().update_profile(action).await?;
    render_external_result(policy, "update_profile", &json!({ "ok": true }))
}

const MAX_PRIVACY_RULES: usize = 20;
const MAX_PRIVACY_PEERS_PER_RULE: usize = 100;

/// Handles `update_privacy` (`Account` tier), enforcing peer blacklist checks and fail-closed auditing.
pub async fn handle_update_privacy<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: UpdatePrivacyInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("update_privacy")?;

    let (action, target_peer) = match input.action {
        UpdatePrivacyActionArg::Privacy => {
            let key = input.key.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "key is required for privacy update",
                )
            })?;
            if input.rules.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "privacy rules cannot be empty",
                ));
            }
            if input.rules.len() > MAX_PRIVACY_RULES {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "privacy rules count {} exceeds maximum of {MAX_PRIVACY_RULES}",
                        input.rules.len()
                    ),
                ));
            }
            for rule in &input.rules {
                let expects_peers = matches!(
                    rule.rule,
                    PrivacyRuleKindArg::AllowUsers
                        | PrivacyRuleKindArg::DisallowUsers
                        | PrivacyRuleKindArg::AllowChatParticipants
                        | PrivacyRuleKindArg::DisallowChatParticipants
                );
                if expects_peers && rule.peers.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "privacy peer rule requires at least one peer",
                    ));
                }
                if !expects_peers && !rule.peers.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "non-peer privacy rule cannot specify peers",
                    ));
                }
                if rule.peers.len() > MAX_PRIVACY_PEERS_PER_RULE {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!(
                            "privacy rule peer count {} exceeds maximum of {MAX_PRIVACY_PEERS_PER_RULE}",
                            rule.peers.len()
                        ),
                    ));
                }
            }
            let mut converted_rules = Vec::with_capacity(input.rules.len());
            for rule in input.rules {
                let mut resolved_ids = Vec::with_capacity(rule.peers.len());
                for raw_peer in &rule.peers {
                    let peer = PeerRef::parse(raw_peer)?;
                    let resolved = resolve_read_peer_id(policy, &peer).await?;
                    policy.ensure_target_migration_checked(&resolved).await?;
                    policy.filter().ensure_allowed(&resolved)?;
                    resolved_ids.push(resolved);
                }
                let converted = match rule.rule {
                    PrivacyRuleKindArg::AllowAll => PrivacyRuleSpec::AllowAll,
                    PrivacyRuleKindArg::AllowContacts => PrivacyRuleSpec::AllowContacts,
                    PrivacyRuleKindArg::DisallowAll => PrivacyRuleSpec::DisallowAll,
                    PrivacyRuleKindArg::DisallowContacts => PrivacyRuleSpec::DisallowContacts,
                    PrivacyRuleKindArg::AllowUsers => PrivacyRuleSpec::AllowUsers {
                        user_ids: resolved_ids,
                    },
                    PrivacyRuleKindArg::DisallowUsers => PrivacyRuleSpec::DisallowUsers {
                        user_ids: resolved_ids,
                    },
                    PrivacyRuleKindArg::AllowChatParticipants => {
                        PrivacyRuleSpec::AllowChatParticipants {
                            chat_ids: resolved_ids,
                        }
                    }
                    PrivacyRuleKindArg::DisallowChatParticipants => {
                        PrivacyRuleSpec::DisallowChatParticipants {
                            chat_ids: resolved_ids,
                        }
                    }
                    PrivacyRuleKindArg::AllowCloseFriends => PrivacyRuleSpec::AllowCloseFriends,
                    PrivacyRuleKindArg::AllowPremium => PrivacyRuleSpec::AllowPremium,
                    PrivacyRuleKindArg::AllowBots => PrivacyRuleSpec::AllowBots,
                    PrivacyRuleKindArg::DisallowBots => PrivacyRuleSpec::DisallowBots,
                };
                converted_rules.push(converted);
            }
            (
                UpdatePrivacyAction::Privacy {
                    key: key.into(),
                    rules: converted_rules,
                },
                None,
            )
        }
        UpdatePrivacyActionArg::GlobalPrivacy => {
            let gp = input.global_privacy.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "global_privacy object is required for global_privacy update",
                )
            })?;
            if gp.noncontact_peers_paid_stars.is_some_and(|s| s < 0) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "noncontact_peers_paid_stars cannot be negative",
                ));
            }
            (
                UpdatePrivacyAction::GlobalPrivacy(GlobalPrivacyInfo {
                    archive_and_mute_new_noncontact_peers: gp.archive_and_mute_new_noncontact_peers,
                    keep_archived_unmuted: gp.keep_archived_unmuted,
                    keep_archived_folders: gp.keep_archived_folders,
                    hide_read_marks: gp.hide_read_marks,
                    new_noncontact_peers_require_premium: gp.new_noncontact_peers_require_premium,
                    display_gifts_button: gp.display_gifts_button,
                    noncontact_peers_paid_stars: gp.noncontact_peers_paid_stars,
                }),
                None,
            )
        }
        UpdatePrivacyActionArg::PaidReactionPrivacy => {
            let raw_peer = input.peer.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "peer is required for paid_reaction_privacy",
                )
            })?;
            let message_id = input.message_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_id is required for paid_reaction_privacy",
                )
            })?;
            if message_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_id must be positive for paid_reaction_privacy",
                ));
            }
            let mode_arg = input.paid_reaction_mode.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "paid_reaction_mode is required for paid_reaction_privacy",
                )
            })?;
            let peer = PeerRef::parse(raw_peer)?;
            let peer_id = resolve_read_peer_id(policy, &peer).await?;
            ensure_message_not_blacklisted(policy, &peer_id, i64::from(message_id)).await?;
            let mode = match mode_arg {
                PaidReactionPrivacyModeArg::Default => PaidReactionPrivacyMode::Default,
                PaidReactionPrivacyModeArg::Anonymous => PaidReactionPrivacyMode::Anonymous,
                PaidReactionPrivacyModeArg::Peer => {
                    let raw_mode_peer = input.paid_reaction_peer.as_deref().ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "paid_reaction_peer is required when paid_reaction_mode is peer",
                        )
                    })?;
                    let mode_peer = PeerRef::parse(raw_mode_peer)?;
                    let resolved = resolve_read_peer_id(policy, &mode_peer).await?;
                    policy.ensure_target_migration_checked(&resolved).await?;
                    policy.filter().ensure_allowed(&resolved)?;
                    PaidReactionPrivacyMode::Peer { peer_id: resolved }
                }
            };
            (
                UpdatePrivacyAction::PaidReactionPrivacy {
                    peer_id: peer_id.clone(),
                    message_id,
                    mode,
                },
                Some(peer_id),
            )
        }
    };

    record_gate_check_audit(policy, meta, target_peer.as_ref())?;
    let mut audit = AuditEvent::new("pre_update_privacy", "update_privacy").with_high_risk(true);
    if let Some(peer) = target_peer.as_ref() {
        audit = audit.with_target_peer(peer.as_str());
    }
    policy.storage().record_audit(&audit)?;

    policy.backend().update_privacy(action).await?;
    render_external_result(policy, "update_privacy", &json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::handle_update_privacy;
    use crate::backend::mock::MockBackend;
    use crate::config::Config;
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{PresetId, SecurityReason};

    fn privacy_policy() -> PolicyEngine<MockBackend> {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            ..Config::default()
        };
        PolicyEngine::new(cfg, storage, Arc::new(MockBackend::new()))
    }

    #[tokio::test]
    async fn update_privacy_rejects_excess_rules_and_peers_before_resolution() {
        let policy = privacy_policy();

        let too_many_rules: Vec<_> = (0..21)
            .map(|_| json!({ "rule": "allow_users", "peers": ["@nonexistent"] }))
            .collect();
        let rules_args = json!({
            "action": "privacy",
            "key": "status_timestamp",
            "rules": too_many_rules,
        })
        .as_object()
        .cloned();
        let err = handle_update_privacy(&policy, rules_args)
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let too_many_peers: Vec<_> = (0..101).map(|i| format!("@nonexistent_{i}")).collect();
        let peers_args = json!({
            "action": "privacy",
            "key": "status_timestamp",
            "rules": [
                { "rule": "allow_users", "peers": ["@nonexistent_first"] },
                { "rule": "disallow_users", "peers": too_many_peers }
            ],
        })
        .as_object()
        .cloned();
        let err = handle_update_privacy(&policy, peers_args)
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
    }
}
