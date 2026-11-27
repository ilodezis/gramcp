use std::collections::HashSet;
use std::path::Path;

use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::{MAX_MESSAGE_CHARS, parse_entities};
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, ensure_message_not_blacklisted,
    ensure_messages_not_blacklisted, parse_args, render_external_result, resolve_read_peer_id,
};
use crate::tools::handlers::sending_editing::{
    ParseModeArg, authorize_read_peer_without_gate_audit, record_gate_check_audit,
};
use crate::types::{
    AuditEvent, ChatAdminQuery, ChatAdminResult, ChatAdminRightsConfig, ChatPermissionsConfig,
    ChatReactionsMode, EditChatSettingsAction, FactCheckAction, InviteLinkAction,
    JoinOrCreateAction, ModerateMemberAction, PeerRef, ReportContentAction, SecurityError,
    SecurityReason,
};

/// Query mode for `get_chat_admin`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatAdminModeArg {
    AdminLog,
    InviteLinks,
    Stats,
    MyRole,
}

/// Input parameters for `get_chat_admin`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetChatAdminInput {
    /// Target group, supergroup, or channel reference.
    pub chat: String,
    /// Inspection mode (`admin_log`, `invite_links`, `stats`, or `my_role`).
    pub mode: ChatAdminModeArg,
    /// Optional search query string (for `admin_log`).
    pub query: Option<String>,
    /// Return revoked invite links when `true` (for `invite_links`, default `false`).
    pub revoked: Option<bool>,
    /// Maximum number of entries or links to return (1..=200, default 50).
    pub limit: Option<usize>,
    /// Request dark-theme statistics when `true` (for `stats`, default `false`).
    pub dark: Option<bool>,
}

/// Operation verb for `join_or_create_chat`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JoinOrCreateActionArg {
    Join,
    CreateGroup,
    CreateChannel,
    Invite,
}

/// Input parameters for `join_or_create_chat`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinOrCreateChatInput {
    /// Operation (`join`, `create_group`, `create_channel`, or `invite`).
    pub action: JoinOrCreateActionArg,
    /// Target username, link, or invite hash (for `join`).
    pub target: Option<String>,
    /// Target chat reference (for `invite`).
    pub chat: Option<String>,
    /// Group/channel title (for `create_group` and `create_channel`).
    pub title: Option<String>,
    /// Channel/supergroup description (for `create_channel`).
    pub about: Option<String>,
    /// Initial or invited user references (IDs or `@username`).
    pub users: Option<Vec<String>>,
    /// Auto-delete TTL period in seconds (for `create_group`).
    pub ttl_period: Option<i32>,
    /// Create as megagroup/supergroup instead of broadcast channel (default `false`).
    pub megagroup: Option<bool>,
    /// Enable forum topics on created supergroup (default `false`).
    pub forum: Option<bool>,
}

/// Input parameters for `leave_chat`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeaveChatInput {
    /// Target group, supergroup, or channel reference.
    pub chat: String,
}

/// Operation verb for `edit_chat_settings`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EditChatSettingsActionArg {
    EditDetails,
    Permissions,
    Reactions,
    AutoDelete,
    SlowMode,
    AntiSpam,
    ChannelSignatures,
    ForumMode,
    PrehistoryHidden,
}

/// Reactions availability mode for `edit_chat_settings`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatReactionsModeArg {
    None,
    All,
    Some,
}

/// Default chat member permission flags (`edit_chat_settings`).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatPermissionsArg {
    pub view_messages: Option<bool>,
    pub send_messages: Option<bool>,
    pub send_media: Option<bool>,
    pub send_stickers: Option<bool>,
    pub send_gifs: Option<bool>,
    pub send_games: Option<bool>,
    pub send_inline: Option<bool>,
    pub embed_links: Option<bool>,
    pub send_polls: Option<bool>,
    pub change_info: Option<bool>,
    pub invite_users: Option<bool>,
    pub pin_messages: Option<bool>,
    pub manage_topics: Option<bool>,
    pub until_date: Option<i32>,
}

/// Input parameters for `edit_chat_settings`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditChatSettingsInput {
    /// Target chat reference.
    pub chat: String,
    /// Settings mutation operation.
    pub action: EditChatSettingsActionArg,
    /// New chat title (for `edit_details`).
    pub title: Option<String>,
    /// New chat description/about text (for `edit_details`).
    pub about: Option<String>,
    /// Sandboxed `outbox_dir` photo path (for `edit_details`).
    pub photo_path: Option<String>,
    /// Remove current chat photo when `true` (for `edit_details`, default `false`).
    pub clear_photo: Option<bool>,
    /// Default member permissions (for `permissions`).
    pub permissions: Option<ChatPermissionsArg>,
    /// Reaction mode (`none`, `all`, or `some`; for `reactions`).
    pub reactions_mode: Option<ChatReactionsModeArg>,
    /// Allow custom emoji reactions when `reactions_mode == all`.
    pub allow_custom: Option<bool>,
    /// Allowed emoji list when `reactions_mode == some`.
    pub emojis: Option<Vec<String>>,
    /// Maximum reactions per message (for `reactions`).
    pub reactions_limit: Option<i32>,
    /// Enable paid Star reactions (for `reactions`).
    pub paid_enabled: Option<bool>,
    /// Auto-delete TTL in seconds (`0` disables; for `auto_delete`).
    pub period_seconds: Option<i32>,
    /// Slow-mode interval in seconds (`0` disables; for `slow_mode`).
    pub seconds: Option<i32>,
    /// Toggle flag for `anti_spam` or `forum_mode`.
    pub enabled: Option<bool>,
    /// Show admin signatures on channel posts (for `channel_signatures`).
    pub signatures_enabled: Option<bool>,
    /// Show admin profiles on channel posts (for `channel_signatures`).
    pub profiles_enabled: Option<bool>,
    /// Display forum topics as tabs (for `forum_mode`, default `false`).
    pub tabs: Option<bool>,
    /// Display forum topics sidebar (for `forum_mode`, default `false`).
    pub sidebar: Option<bool>,
    /// Hide pre-join message history for new members (for `prehistory_hidden`).
    pub hidden: Option<bool>,
}

/// Moderation verb for `moderate_member`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModerateMemberActionArg {
    Ban,
    Unban,
    Kick,
    SetAdmin,
    RemoveAdmin,
    ApproveJoin,
    DeclineJoin,
}

/// Admin permission flags for `moderate_member` (`set_admin`).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminRightsArg {
    pub change_info: Option<bool>,
    pub post_messages: Option<bool>,
    pub edit_messages: Option<bool>,
    pub delete_messages: Option<bool>,
    pub ban_users: Option<bool>,
    pub invite_users: Option<bool>,
    pub pin_messages: Option<bool>,
    pub add_admins: Option<bool>,
    pub anonymous: Option<bool>,
    pub manage_call: Option<bool>,
    pub manage_topics: Option<bool>,
    pub post_stories: Option<bool>,
    pub edit_stories: Option<bool>,
    pub delete_stories: Option<bool>,
    pub other: Option<bool>,
}

/// Input parameters for `moderate_member`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModerateMemberInput {
    /// Target group, supergroup, or channel reference.
    pub chat: String,
    /// Moderation operation.
    pub action: ModerateMemberActionArg,
    /// Target user reference (canonical ID or `@username`).
    pub user: String,
    /// Ban expiration UNIX timestamp in seconds (for `ban`).
    pub until_date: Option<i32>,
    /// Administrator rights configuration (for `set_admin`).
    pub rights: Option<AdminRightsArg>,
    /// Custom admin title/rank (for `set_admin`).
    pub rank: Option<String>,
}

/// Action verb for `manage_invite_link`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteLinkActionArg {
    Create,
    Revoke,
}

/// Input parameters for `manage_invite_link`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageInviteLinkInput {
    /// Target chat reference.
    pub chat: String,
    /// Invite link operation (`create` or `revoke`).
    pub action: InviteLinkActionArg,
    /// Optional expiration UNIX timestamp in seconds (for `create`).
    pub expire_date: Option<i32>,
    /// Optional maximum member joins (for `create`).
    pub usage_limit: Option<i32>,
    /// Require admin approval for join requests (for `create`, default `false`).
    pub request_needed: Option<bool>,
    /// Optional link label (for `create`).
    pub title: Option<String>,
    /// Existing invite URL to revoke (required for `revoke`).
    pub link: Option<String>,
}

/// Action verb for `manage_fact_check`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FactCheckActionArg {
    Edit,
    Delete,
}

/// Input parameters for `manage_fact_check`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageFactCheckInput {
    /// Target channel or chat reference.
    pub chat: String,
    /// Operation (`edit` or `delete`).
    pub action: FactCheckActionArg,
    /// Message ID in the chat.
    pub message_id: i32,
    /// Fact-check note text (required for `edit`).
    pub text: Option<String>,
    /// Input parse mode for `edit` (`markdown`, `plain`, or `html`).
    pub parse_mode: Option<ParseModeArg>,
}

/// Target kind for `report_content`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportContentActionArg {
    Spam,
    Story,
}

/// Input parameters for `report_content`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportContentInput {
    /// Report target kind (`spam` or `story`).
    pub action: ReportContentActionArg,
    /// Target chat or peer reference (`chat` or `peer`).
    pub chat: String,
    /// Message IDs (for `spam`).
    pub message_ids: Option<Vec<i32>>,
    /// Story IDs (for `story`).
    pub story_ids: Option<Vec<i32>>,
    /// Optional Telegram report option token.
    pub option: Option<String>,
    /// Explanatory report text.
    pub message: Option<String>,
}

/// Handles `get_chat_admin`, filtering blacklisted peers from admin logs and invite links.
pub async fn handle_get_chat_admin<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetChatAdminInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "get_chat_admin", &peer).await?;
    if matches!(input.mode, ChatAdminModeArg::MyRole) {
        let role = policy.backend().get_my_chat_role(&chat_id).await?;
        return render_external_result(policy, "get_chat_admin", &role);
    }
    let limit = clamp_limit(input.limit, 50, 200);

    let query = match input.mode {
        ChatAdminModeArg::AdminLog => ChatAdminQuery::AdminLog {
            query: input.query.unwrap_or_default(),
            limit,
        },
        ChatAdminModeArg::InviteLinks => ChatAdminQuery::InviteLinks {
            revoked: input.revoked.unwrap_or(false),
            limit,
        },
        ChatAdminModeArg::Stats => ChatAdminQuery::Stats {
            dark: input.dark.unwrap_or(false),
        },
        ChatAdminModeArg::MyRole => unreachable!(),
    };

    let mut result = policy.backend().get_chat_admin(&chat_id, query).await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    match &mut result {
        ChatAdminResult::AdminLog { entries } => {
            entries.retain(|entry| {
                !blacklisted.contains(&entry.user_id)
                    && !entry
                        .embedded_peer_ids
                        .iter()
                        .any(|pid| blacklisted.contains(pid))
            });
        }
        ChatAdminResult::InviteLinks { links } => {
            links.retain(|link| !blacklisted.contains(&link.admin_id));
        }
        ChatAdminResult::Stats(_) => {}
    }

    render_external_result(policy, "get_chat_admin", &result)
}

/// Handles `join_or_create_chat` (`Moderate` tier).
pub async fn handle_join_or_create_chat<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: JoinOrCreateChatInput = parse_args(arguments)?;

    let mut is_join_action = false;
    let action = match input.action {
        JoinOrCreateActionArg::Join => {
            is_join_action = true;
            let target = require_non_empty(input.target, "target")?;
            let resolved_chat_id = if crate::backend::extract_invite_hash(&target).is_some() {
                policy.check_tool_gate("join_or_create_chat", None).await?;
                if let Some(preview_chat_id) = policy.backend().check_chat_invite(&target).await? {
                    policy.filter().ensure_allowed(&preview_chat_id)?;
                }
                None
            } else {
                let peer = match PeerRef::parse(&target) {
                    Ok(p) => p,
                    Err(orig_err) => {
                        if let Some(uname) = crate::backend::extract_public_tme_username(&target) {
                            PeerRef::Username(uname)
                        } else {
                            return Err(orig_err);
                        }
                    }
                };
                Some(check_gate_and_resolve_peer(policy, "join_or_create_chat", &peer).await?)
            };
            JoinOrCreateAction::Join {
                target,
                resolved_chat_id,
            }
        }
        JoinOrCreateActionArg::CreateGroup => {
            let title = require_non_empty(input.title, "title")?;
            policy.check_tool_gate("join_or_create_chat", None).await?;
            let users = parse_and_check_users(policy, input.users.unwrap_or_default()).await?;
            JoinOrCreateAction::CreateGroup {
                title,
                users,
                ttl_period: input.ttl_period,
            }
        }
        JoinOrCreateActionArg::CreateChannel => {
            let title = require_non_empty(input.title, "title")?;
            policy.check_tool_gate("join_or_create_chat", None).await?;
            JoinOrCreateAction::CreateChannel {
                title,
                about: input.about.unwrap_or_default(),
                megagroup: input.megagroup.unwrap_or(false),
                forum: input.forum.unwrap_or(false),
            }
        }
        JoinOrCreateActionArg::Invite => {
            let chat_str = require_non_empty(input.chat, "chat")?;
            let chat_peer = PeerRef::parse(&chat_str)?;
            let chat_id =
                check_gate_and_resolve_peer(policy, "join_or_create_chat", &chat_peer).await?;
            let users = parse_and_check_users(policy, input.users.unwrap_or_default()).await?;
            if users.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "users cannot be empty when inviting",
                ));
            }
            JoinOrCreateAction::Invite { chat_id, users }
        }
    };

    let outcome = policy.backend().join_or_create_chat(action).await?;
    if let Some(ref chat_id) = outcome.chat_id
        && let Err(err) = policy.filter().ensure_allowed(chat_id)
    {
        if is_join_action && let Err(leave_err) = policy.backend().leave_chat(chat_id).await {
            // The account is now a member of a blacklisted chat: surface it loudly and leave a trail.
            let audit = AuditEvent::new("join_blacklisted_leave_failed", "join_or_create_chat")
                .with_target_peer(chat_id.as_str())
                .with_reason(SecurityReason::ReadBlacklisted)
                .with_high_risk(true)
                .with_details(json!({ "leave_error": leave_err.message }));
            // The join error below is returned either way, so an audit failure must not mask it.
            let _ = policy.storage().record_audit(&audit);
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                format!(
                    "joined {chat_id}, which is blacklisted, and leaving it failed ({}); the account is still a member and must leave manually",
                    leave_err.message
                ),
            ));
        }
        return Err(err);
    }
    render_external_result(policy, "join_or_create_chat", &outcome)
}

/// Handles `leave_chat` (`Destructive` tier, `high_risk = true`).
pub async fn handle_leave_chat<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: LeaveChatInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "leave_chat", &peer).await?;
    policy.backend().leave_chat(&chat_id).await?;
    render_external_result(
        policy,
        "leave_chat",
        &json!({ "chat_id": chat_id, "left": true }),
    )
}

const MAX_CHAT_TITLE_CHARS: usize = 255;
const MAX_CHAT_ABOUT_CHARS: usize = 255;
const MAX_SLOW_MODE_SECONDS: i32 = 3600;
const MAX_AUTO_DELETE_SECONDS: i32 = 365 * 86_400;
const MAX_REACTIONS_LIST: usize = 100;
const MAX_REACTIONS_LIMIT: i32 = 20;
const MAX_REPORT_OPTION_CHARS: usize = 128;
const MAX_REPORT_MESSAGE_CHARS: usize = 512;

/// Handles `edit_chat_settings` (`Moderate` tier), validating any `photo_path` against `outbox_dir`.
pub async fn handle_edit_chat_settings<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: EditChatSettingsInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) =
        authorize_read_peer_without_gate_audit(policy, "edit_chat_settings", &peer).await?;

    let action = match input.action {
        EditChatSettingsActionArg::EditDetails => {
            if let Some(ref title) = input.title {
                if title.trim().is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "title cannot be empty when provided",
                    ));
                }
                if title.chars().count() > MAX_CHAT_TITLE_CHARS {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("title exceeds maximum of {MAX_CHAT_TITLE_CHARS} chars"),
                    ));
                }
            }
            if let Some(ref about) = input.about
                && about.chars().count() > MAX_CHAT_ABOUT_CHARS
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("about exceeds maximum of {MAX_CHAT_ABOUT_CHARS} chars"),
                ));
            }
            let photo_path = match input.photo_path.as_deref() {
                Some(raw) => Some(policy.paths().validate_outbox_read_with_max_bytes(
                    Path::new(raw),
                    policy.config().media_max_bytes,
                )?),
                None => None,
            };
            EditChatSettingsAction::EditDetails {
                title: input.title,
                about: input.about,
                photo_path,
                clear_photo: input.clear_photo.unwrap_or(false),
            }
        }
        EditChatSettingsActionArg::Permissions => {
            let p = input.permissions.unwrap_or_default();
            let def = ChatPermissionsConfig::default();
            EditChatSettingsAction::Permissions(ChatPermissionsConfig {
                view_messages: p.view_messages.unwrap_or(def.view_messages),
                send_messages: p.send_messages.unwrap_or(def.send_messages),
                send_media: p.send_media.unwrap_or(def.send_media),
                send_stickers: p.send_stickers.unwrap_or(def.send_stickers),
                send_gifs: p.send_gifs.unwrap_or(def.send_gifs),
                send_games: p.send_games.unwrap_or(def.send_games),
                send_inline: p.send_inline.unwrap_or(def.send_inline),
                embed_links: p.embed_links.unwrap_or(def.embed_links),
                send_polls: p.send_polls.unwrap_or(def.send_polls),
                change_info: p.change_info.unwrap_or(def.change_info),
                invite_users: p.invite_users.unwrap_or(def.invite_users),
                pin_messages: p.pin_messages.unwrap_or(def.pin_messages),
                manage_topics: p.manage_topics.unwrap_or(def.manage_topics),
                until_date: p.until_date.unwrap_or(def.until_date),
            })
        }
        EditChatSettingsActionArg::Reactions => {
            if let Some(limit) = input.reactions_limit
                && !(1..=MAX_REACTIONS_LIMIT).contains(&limit)
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("reactions_limit must be between 1 and {MAX_REACTIONS_LIMIT}"),
                ));
            }
            let mode = match input.reactions_mode.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "reactions_mode is required for reactions action",
                )
            })? {
                ChatReactionsModeArg::None => ChatReactionsMode::None,
                ChatReactionsModeArg::All => ChatReactionsMode::All {
                    allow_custom: input.allow_custom.unwrap_or(true),
                },
                ChatReactionsModeArg::Some => {
                    let emojis = input.emojis.unwrap_or_default();
                    if emojis.is_empty()
                        || emojis.len() > MAX_REACTIONS_LIST
                        || emojis.iter().any(|e| e.trim().is_empty())
                    {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!(
                                "emojis must contain 1..={MAX_REACTIONS_LIST} non-empty reactions when reactions_mode is some"
                            ),
                        ));
                    }
                    ChatReactionsMode::Some { emojis }
                }
            };
            EditChatSettingsAction::Reactions {
                mode,
                reactions_limit: input.reactions_limit,
                paid_enabled: input.paid_enabled,
            }
        }
        EditChatSettingsActionArg::AutoDelete => {
            let period_seconds = input.period_seconds.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "period_seconds is required for auto_delete",
                )
            })?;
            if !(0..=MAX_AUTO_DELETE_SECONDS).contains(&period_seconds) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("period_seconds must be between 0 and {MAX_AUTO_DELETE_SECONDS}"),
                ));
            }
            EditChatSettingsAction::AutoDelete { period_seconds }
        }
        EditChatSettingsActionArg::SlowMode => {
            let seconds = input.seconds.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "seconds is required for slow_mode",
                )
            })?;
            if !(0..=MAX_SLOW_MODE_SECONDS).contains(&seconds) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("seconds must be between 0 and {MAX_SLOW_MODE_SECONDS}"),
                ));
            }
            EditChatSettingsAction::SlowMode { seconds }
        }
        EditChatSettingsActionArg::AntiSpam => EditChatSettingsAction::AntiSpam {
            enabled: input.enabled.unwrap_or(true),
        },
        EditChatSettingsActionArg::ChannelSignatures => EditChatSettingsAction::ChannelSignatures {
            signatures_enabled: input.signatures_enabled.unwrap_or(true),
            profiles_enabled: input.profiles_enabled.unwrap_or(false),
        },
        EditChatSettingsActionArg::ForumMode => EditChatSettingsAction::ForumMode {
            enabled: input.enabled.unwrap_or(true),
            tabs: input.tabs.unwrap_or(false),
            sidebar: input.sidebar.unwrap_or(false),
        },
        EditChatSettingsActionArg::PrehistoryHidden => EditChatSettingsAction::PrehistoryHidden {
            hidden: input.hidden.unwrap_or(true),
        },
    };

    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    policy
        .backend()
        .edit_chat_settings(&chat_id, action)
        .await?;
    render_external_result(
        policy,
        "edit_chat_settings",
        &json!({ "chat_id": chat_id, "updated": true }),
    )
}

/// Handles `moderate_member` (`Destructive` tier, `high_risk = true`).
pub async fn handle_moderate_member<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ModerateMemberInput = parse_args(arguments)?;
    let chat_peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "moderate_member", &chat_peer).await?;
    let user_peer = PeerRef::parse(&input.user)?;
    let user_id = resolve_read_peer_id(policy, &user_peer).await?;

    let action = match input.action {
        ModerateMemberActionArg::Ban => ModerateMemberAction::Ban {
            user_id: user_id.clone(),
            until_date: input.until_date,
        },
        ModerateMemberActionArg::Unban => ModerateMemberAction::Unban {
            user_id: user_id.clone(),
        },
        ModerateMemberActionArg::Kick => ModerateMemberAction::Kick {
            user_id: user_id.clone(),
        },
        ModerateMemberActionArg::SetAdmin => {
            let r = input.rights.unwrap_or_default();
            ModerateMemberAction::SetAdmin {
                user_id: user_id.clone(),
                rights: ChatAdminRightsConfig {
                    change_info: r.change_info.unwrap_or(false),
                    post_messages: r.post_messages.unwrap_or(false),
                    edit_messages: r.edit_messages.unwrap_or(false),
                    delete_messages: r.delete_messages.unwrap_or(false),
                    ban_users: r.ban_users.unwrap_or(false),
                    invite_users: r.invite_users.unwrap_or(false),
                    pin_messages: r.pin_messages.unwrap_or(false),
                    add_admins: r.add_admins.unwrap_or(false),
                    anonymous: r.anonymous.unwrap_or(false),
                    manage_call: r.manage_call.unwrap_or(false),
                    manage_topics: r.manage_topics.unwrap_or(false),
                    post_stories: r.post_stories.unwrap_or(false),
                    edit_stories: r.edit_stories.unwrap_or(false),
                    delete_stories: r.delete_stories.unwrap_or(false),
                    other: r.other.unwrap_or(false),
                },
                rank: input.rank,
            }
        }
        ModerateMemberActionArg::RemoveAdmin => ModerateMemberAction::RemoveAdmin {
            user_id: user_id.clone(),
        },
        ModerateMemberActionArg::ApproveJoin => ModerateMemberAction::ApproveJoin {
            user_id: user_id.clone(),
        },
        ModerateMemberActionArg::DeclineJoin => ModerateMemberAction::DeclineJoin {
            user_id: user_id.clone(),
        },
    };

    policy.backend().moderate_member(&chat_id, action).await?;
    render_external_result(
        policy,
        "moderate_member",
        &json!({ "chat_id": chat_id, "user_id": user_id, "applied": true }),
    )
}

/// Handles `manage_invite_link` (`Moderate` tier).
pub async fn handle_manage_invite_link<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageInviteLinkInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "manage_invite_link", &peer).await?;

    let action = match input.action {
        InviteLinkActionArg::Create => InviteLinkAction::Create {
            expire_date: input.expire_date,
            usage_limit: input.usage_limit,
            request_needed: input.request_needed.unwrap_or(false),
            title: input.title,
        },
        InviteLinkActionArg::Revoke => InviteLinkAction::Revoke {
            link: require_non_empty(input.link, "link")?,
        },
    };

    let info = policy
        .backend()
        .manage_invite_link(&chat_id, action)
        .await?;
    policy.refresh_self_user_id().await?;
    policy.filter().ensure_allowed(&info.admin_id)?;
    render_external_result(policy, "manage_invite_link", &info)
}

/// Handles `manage_fact_check` (`Moderate` tier).
pub async fn handle_manage_fact_check<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageFactCheckInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "manage_fact_check", &peer).await?;
    ensure_message_not_blacklisted(policy, &chat_id, i64::from(input.message_id)).await?;

    let action = match input.action {
        FactCheckActionArg::Edit => {
            let raw = require_non_empty(input.text, "text")?;
            let (plain, entities) =
                parse_entities(&raw, input.parse_mode.unwrap_or_default().into())?;
            if plain.trim().is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "fact-check text cannot be empty",
                ));
            }
            if plain.chars().count() > MAX_MESSAGE_CHARS {
                return Err(SecurityError::new(
                    SecurityReason::LengthExceeded,
                    format!("fact-check text exceeds {MAX_MESSAGE_CHARS} characters"),
                ));
            }
            FactCheckAction::Edit {
                message_id: input.message_id,
                text: plain,
                entities,
            }
        }
        FactCheckActionArg::Delete => FactCheckAction::Delete {
            message_id: input.message_id,
        },
    };

    policy.backend().manage_fact_check(&chat_id, action).await?;
    render_external_result(
        policy,
        "manage_fact_check",
        &json!({ "chat_id": chat_id, "message_id": input.message_id, "updated": true }),
    )
}

/// Handles `report_content` (`Destructive` tier, `high_risk = true`).
pub async fn handle_report_content<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ReportContentInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, peer_id) =
        authorize_read_peer_without_gate_audit(policy, "report_content", &peer).await?;
    if let Some(ref opt) = input.option
        && opt.chars().count() > MAX_REPORT_OPTION_CHARS
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("option exceeds maximum of {MAX_REPORT_OPTION_CHARS} chars"),
        ));
    }
    let message = input.message.unwrap_or_default();
    if message.chars().count() > MAX_REPORT_MESSAGE_CHARS {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("message exceeds maximum of {MAX_REPORT_MESSAGE_CHARS} chars"),
        ));
    }

    let action = match input.action {
        ReportContentActionArg::Spam => {
            let raw_ids = input.message_ids.unwrap_or_default();
            if raw_ids.is_empty() || raw_ids.len() > 100 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_ids must contain between 1 and 100 items for spam report",
                ));
            }
            let mut unique_i32 = Vec::with_capacity(raw_ids.len());
            let mut unique_i64 = Vec::with_capacity(raw_ids.len());
            let mut seen = HashSet::with_capacity(raw_ids.len());
            for mid in raw_ids {
                if mid <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "message_ids must contain positive integers",
                    ));
                }
                if seen.insert(mid) {
                    unique_i32.push(mid);
                    unique_i64.push(i64::from(mid));
                }
            }
            ensure_messages_not_blacklisted(policy, &peer_id, &unique_i64).await?;
            ReportContentAction::Spam {
                chat_id: peer_id.clone(),
                message_ids: unique_i32,
                option: input.option,
                message,
            }
        }
        ReportContentActionArg::Story => {
            let raw_ids = input.story_ids.unwrap_or_default();
            if raw_ids.is_empty() || raw_ids.len() > 100 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_ids must contain between 1 and 100 items for story report",
                ));
            }
            let mut unique_ids = Vec::with_capacity(raw_ids.len());
            let mut seen = HashSet::with_capacity(raw_ids.len());
            for sid in raw_ids {
                if sid <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "story_ids must contain positive integers",
                    ));
                }
                if seen.insert(sid) {
                    unique_ids.push(sid);
                }
            }
            crate::tools::handlers::stories::ensure_stories_not_blacklisted(
                policy,
                &peer_id,
                &unique_ids,
            )
            .await?;
            ReportContentAction::Story {
                peer_id: peer_id.clone(),
                story_ids: unique_ids,
                option: input.option,
                message,
            }
        }
    };

    record_gate_check_audit(policy, meta, Some(&peer_id))?;
    let outcome = policy.backend().report_content(action).await?;
    render_external_result(policy, "report_content", &outcome)
}

async fn parse_and_check_users<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    raw_users: Vec<String>,
) -> Result<Vec<PeerRef>, SecurityError> {
    if raw_users.len() > 100 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "users list must contain at most 100 entries",
        ));
    }
    let mut out = Vec::with_capacity(raw_users.len());
    for raw in raw_users {
        let peer = PeerRef::parse(&raw)?;
        let _ = resolve_read_peer_id(policy, &peer).await?;
        out.push(peer);
    }
    Ok(out)
}

fn require_non_empty(value: Option<String>, field: &str) -> Result<String, SecurityError> {
    match value {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{field} is required and cannot be empty"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::handle_join_or_create_chat;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{CanonicalChatId, PeerKind, PresetId, ResolvedPeer, ToolTier};

    #[tokio::test]
    async fn join_or_create_chat_passes_resolved_chat_id_without_re_resolving_username() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let expected_id = CanonicalChatId::from_parts(PeerKind::Supergroup, 888).unwrap();
        backend.set_username_mapping(
            "pubchan",
            ResolvedPeer {
                chat_id: expected_id.clone(),
                kind: PeerKind::Supergroup,
                username: Some("pubchan".to_string()),
                active_usernames: Vec::new(),
                title: "Public Channel".to_string(),
            },
        );
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, storage, Arc::clone(&backend));

        let res = handle_join_or_create_chat(
            &policy,
            json!({ "action": "join", "target": "@pubchan" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        assert!(!res.is_error.unwrap_or(false));
        let sc = res.structured_content.unwrap();
        assert_eq!(
            sc["payload"]["chat_id"].as_str(),
            Some(expected_id.as_str())
        );
        assert_eq!(backend.resolve_username_call_count(), 1);
    }
}
