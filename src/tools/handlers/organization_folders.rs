use std::collections::HashSet;

use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, check_send_and_resolve, ensure_message_not_blacklisted,
    execute_rate_limited_send_action, parse_args, render_external_result, resolve_read_peer_id,
};
use crate::tools::handlers::sending_editing::{
    authorize_send_without_gate_audit, record_gate_check_audit,
};
use crate::types::{
    CanonicalChatId, ChatFolder, ChatOrganizeAction, PeerRef, SecurityError, SecurityReason,
};
use crate::types_parity_write::{FoldersWithSuggestedResult, SaveFolderAction};

/// Chat organization verb for `organize_chat`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrganizeActionArg {
    Archive,
    Unarchive,
    Mute,
    Unmute,
    Pin,
    Unpin,
    MarkUnread,
}

/// Input parameters for `organize_chat`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrganizeChatInput {
    /// Target chat reference.
    pub chat: String,
    /// Organization operation (`archive`, `unarchive`, `mute`, `unmute`, `pin`, `unpin`, or `mark_unread`).
    pub action: OrganizeActionArg,
    /// Optional mute expiration UNIX timestamp in seconds (only used with `mute`).
    pub until_ts: Option<i32>,
}

/// Input parameters for `mark_as_read`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MarkAsReadInput {
    /// Target chat reference.
    pub chat: String,
    /// Optional highest message ID to acknowledge as read.
    pub max_id: Option<i64>,
}

/// Input parameters for `pin_message`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PinMessageInput {
    /// Target chat reference.
    pub chat: String,
    /// Message ID to pin or unpin.
    pub message_id: i64,
    /// `true` to pin, `false` to unpin (default `true`).
    pub pin: Option<bool>,
    /// Notify chat members when pinning (default `false`).
    pub notify: Option<bool>,
}

/// Input parameters for `get_folders`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFoldersInput {
    /// Also include Telegram's suggested folders when `true` (default `false`).
    pub include_suggested: Option<bool>,
}

/// Input parameters for `save_folder`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveFolderInput {
    /// Folder operation (`save` default, `reorder`, or `toggle_tags`).
    pub action: Option<SaveFolderAction>,
    /// Folder ID (`>= 2` for custom Telegram folders, required when `action` is `save`).
    pub id: Option<i32>,
    /// Display title of the chat folder (required when `action` is `save`).
    pub title: Option<String>,
    /// Included chat references (IDs or `@username`, for `save`).
    pub include_peers: Option<Vec<String>>,
    /// Excluded chat references (IDs or `@username`, for `save`).
    pub exclude_peers: Option<Vec<String>>,
    /// Include contacts (for `save`).
    pub contacts: Option<bool>,
    /// Include non-contacts (for `save`).
    pub non_contacts: Option<bool>,
    /// Include groups and supergroups (for `save`).
    pub groups: Option<bool>,
    /// Include broadcast channels (for `save`).
    pub broadcasts: Option<bool>,
    /// Include bots (for `save`).
    pub bots: Option<bool>,
    /// Ordered list of folder IDs (required when `action` is `reorder`).
    pub order: Option<Vec<i32>>,
    /// Enable or disable folder tags (required when `action` is `toggle_tags`).
    pub tags_enabled: Option<bool>,
}

/// Input parameters for `delete_folder`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteFolderInput {
    /// Folder ID to delete.
    pub folder_id: i32,
}

/// Handles `organize_chat` (`Organize` tier).
pub async fn handle_organize_chat<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: OrganizeChatInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "organize_chat", &peer).await?;
    if matches!(input.action, OrganizeActionArg::MarkUnread) {
        policy.backend().mark_dialog_unread(&chat_id, true).await?;
        return render_external_result(
            policy,
            "organize_chat",
            &json!({
                "chat_id": chat_id,
                "action": "mark_unread",
                "applied": true,
            }),
        );
    }

    let action = match input.action {
        OrganizeActionArg::Archive => ChatOrganizeAction::Archive,
        OrganizeActionArg::Unarchive => ChatOrganizeAction::Unarchive,
        OrganizeActionArg::Mute => ChatOrganizeAction::Mute {
            until_ts: input.until_ts,
        },
        OrganizeActionArg::Unmute => ChatOrganizeAction::Unmute,
        OrganizeActionArg::Pin => ChatOrganizeAction::Pin,
        OrganizeActionArg::Unpin => ChatOrganizeAction::Unpin,
        OrganizeActionArg::MarkUnread => unreachable!(),
    };

    policy.backend().organize_chat(&chat_id, action).await?;
    render_external_result(
        policy,
        "organize_chat",
        &json!({
            "chat_id": chat_id,
            "action": action,
            "applied": true,
        }),
    )
}

/// Handles `mark_as_read` (`Send` tier).
pub async fn handle_mark_as_read<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: MarkAsReadInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_send_and_resolve(policy, "mark_as_read", &peer).await?;

    execute_rate_limited_send_action(policy, &chat_id, || async {
        policy.backend().mark_as_read(&chat_id, input.max_id).await
    })
    .await?;

    render_external_result(
        policy,
        "mark_as_read",
        &json!({
            "chat_id": chat_id,
            "max_id": input.max_id,
            "marked": true,
        }),
    )
}

/// Handles `pin_message` (`Send` tier).
pub async fn handle_pin_message<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: PinMessageInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "pin_message", &peer).await?;
    ensure_message_not_blacklisted(policy, &chat_id, input.message_id).await?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    let pin = input.pin.unwrap_or(true);
    let notify = input.notify.unwrap_or(false);

    execute_rate_limited_send_action(policy, &chat_id, || async {
        policy
            .backend()
            .pin_message(&chat_id, input.message_id, pin, notify)
            .await
    })
    .await?;

    render_external_result(
        policy,
        "pin_message",
        &json!({
            "chat_id": chat_id,
            "message_id": input.message_id,
            "pin": pin,
            "notify": notify,
        }),
    )
}

/// Handles `get_folders`, stripping blacklisted peer IDs from folder and suggested-folder peer lists.
pub async fn handle_get_folders<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetFoldersInput = parse_args(arguments)?;
    policy.check_tool_gate("get_folders", None).await?;
    let mut folders = policy.backend().get_folders().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    for folder in &mut folders {
        strip_folder_blacklisted_peers(folder, &blacklisted);
    }

    if input.include_suggested == Some(true) {
        let mut suggested = policy.backend().get_suggested_folders().await?;
        for item in &mut suggested {
            strip_folder_blacklisted_peers(&mut item.folder, &blacklisted);
        }
        return render_external_result(
            policy,
            "get_folders",
            &FoldersWithSuggestedResult { folders, suggested },
        );
    }

    render_external_result(policy, "get_folders", &folders)
}

const MAX_FOLDER_ORDER_LEN: usize = 256;
const MAX_FOLDER_TITLE_CHARS: usize = 64;

/// Handles `save_folder` (`Organize` tier).
pub async fn handle_save_folder<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SaveFolderInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("save_folder")?;
    let action = input.action.unwrap_or(SaveFolderAction::Save);
    match action {
        SaveFolderAction::Reorder => {
            if input.id.is_some()
                || input.title.is_some()
                || input.tags_enabled.is_some()
                || input.include_peers.is_some()
                || input.exclude_peers.is_some()
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "reorder action accepts only order",
                ));
            }
            let order = input.order.filter(|o| !o.is_empty()).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "non-empty order is required for reorder action",
                )
            })?;
            if order.len() > MAX_FOLDER_ORDER_LEN {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "folder order length {} exceeds maximum of {MAX_FOLDER_ORDER_LEN}",
                        order.len()
                    ),
                ));
            }
            let mut seen = HashSet::with_capacity(order.len());
            for &id in &order {
                if id != 0 && !(2..=255).contains(&id) {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("invalid folder id {id} in reorder (expected 0 or 2..=255)"),
                    ));
                }
                if !seen.insert(id) {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("duplicate folder id {id} in reorder"),
                    ));
                }
            }
            record_gate_check_audit(policy, meta, None)?;
            policy.backend().reorder_folders(&order).await?;
            render_external_result(
                policy,
                "save_folder",
                &json!({
                    "action": "reorder",
                    "order": order,
                    "updated": true,
                }),
            )
        }
        SaveFolderAction::ToggleTags => {
            if input.id.is_some()
                || input.title.is_some()
                || input.order.is_some()
                || input.include_peers.is_some()
                || input.exclude_peers.is_some()
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "toggle_tags action accepts only tags_enabled",
                ));
            }
            let enabled = input.tags_enabled.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "tags_enabled is required for toggle_tags action",
                )
            })?;
            record_gate_check_audit(policy, meta, None)?;
            policy.backend().toggle_folder_tags(enabled).await?;
            render_external_result(
                policy,
                "save_folder",
                &json!({
                    "action": "toggle_tags",
                    "tags_enabled": enabled,
                    "updated": true,
                }),
            )
        }
        SaveFolderAction::Save => {
            if input.order.is_some() || input.tags_enabled.is_some() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "order and tags_enabled are not valid for save action",
                ));
            }
            let folder_id = input.id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "id is required when saving a folder",
                )
            })?;
            if !(2..=255).contains(&folder_id) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "folder id must be between 2 and 255",
                ));
            }
            let title = input
                .title
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(SecurityReason::InvalidInput, "folder title cannot be empty")
                })?;
            if title.chars().count() > MAX_FOLDER_TITLE_CHARS {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("folder title exceeds maximum of {MAX_FOLDER_TITLE_CHARS} chars"),
                ));
            }

            let existing_folders = policy.backend().get_folders().await?;
            let blacklisted = policy.filter().blacklisted_set()?;
            let mut include_peers =
                resolve_peer_list(policy, input.include_peers.unwrap_or_default()).await?;
            let mut exclude_peers =
                resolve_peer_list(policy, input.exclude_peers.unwrap_or_default()).await?;
            record_gate_check_audit(policy, meta, None)?;

            if let Some(existing) = existing_folders.into_iter().find(|f| f.id == folder_id) {
                for peer in existing.include_peers {
                    if blacklisted.contains(&peer) && !include_peers.contains(&peer) {
                        include_peers.push(peer);
                    }
                }
                for peer in existing.exclude_peers {
                    if blacklisted.contains(&peer) && !exclude_peers.contains(&peer) {
                        exclude_peers.push(peer);
                    }
                }
            }

            let folder = ChatFolder {
                id: folder_id,
                title,
                include_peers,
                exclude_peers,
                contacts: input.contacts.unwrap_or(false),
                non_contacts: input.non_contacts.unwrap_or(false),
                groups: input.groups.unwrap_or(false),
                broadcasts: input.broadcasts.unwrap_or(false),
                bots: input.bots.unwrap_or(false),
            };
            let mut saved = policy.backend().save_folder(&folder).await?;
            strip_folder_blacklisted_peers(&mut saved, &blacklisted);
            render_external_result(policy, "save_folder", &saved)
        }
    }
}

fn strip_folder_blacklisted_peers(
    folder: &mut ChatFolder,
    blacklisted: &std::collections::HashSet<CanonicalChatId>,
) {
    folder
        .include_peers
        .retain(|peer_id| !blacklisted.contains(peer_id));
    folder
        .exclude_peers
        .retain(|peer_id| !blacklisted.contains(peer_id));
}

/// Handles `delete_folder` (`Destructive` tier, `high_risk = true`).
pub async fn handle_delete_folder<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: DeleteFolderInput = parse_args(arguments)?;
    if !(2..=255).contains(&input.folder_id) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "folder_id must be between 2 and 255",
        ));
    }
    policy.check_tool_gate("delete_folder", None).await?;
    let deleted = policy.backend().delete_folder(input.folder_id).await?;
    render_external_result(
        policy,
        "delete_folder",
        &json!({
            "folder_id": input.folder_id,
            "deleted": deleted,
        }),
    )
}

async fn resolve_peer_list<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    raw_peers: Vec<String>,
) -> Result<Vec<CanonicalChatId>, SecurityError> {
    if raw_peers.len() > 100 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "folder peer list must contain at most 100 entries",
        ));
    }
    let mut resolved = Vec::with_capacity(raw_peers.len());
    for raw in raw_peers {
        let peer = PeerRef::parse(&raw)?;
        resolved.push(resolve_read_peer_id(policy, &peer).await?);
    }
    Ok(resolved)
}
