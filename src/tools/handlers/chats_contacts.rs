use std::collections::HashSet;

use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::backend::TelegramBackend;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    EmptyInput, check_gate_and_resolve_peer, clamp_limit, parse_args, render_external_result,
};
use crate::tools::handlers::parity_read::{
    handle_list_contact_requests, handle_list_discussion_groups, handle_list_saved_dialogs,
    handle_list_unread_summary,
};
use crate::tools::handlers::sending_editing::{
    authorize_read_peer_without_gate_audit, record_gate_check_audit,
};
use crate::types::{
    CanonicalChatId, ContactAction, Dialog, PeerKind, PeerRef, SecurityError, SecurityReason,
};
use crate::types_parity_read::ListChatsMode;

/// Input parameters for `list_chats`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListChatsInput {
    /// Listing mode (`"dialogs"` default, `"unread_summary"`, `"saved_dialogs"`, `"discussion_groups"`, `"contact_requests"`).
    pub mode: Option<ListChatsMode>,
    /// Maximum number of dialogs to return (1..=500, default 50).
    pub limit: Option<usize>,
    /// Filter dialogs assigned to a specific folder ID (`dialogs` / `unread_summary`).
    pub folder_id: Option<i32>,
    /// Filter dialogs by archived state (`dialogs` / `unread_summary` / `contact_requests`).
    pub archived: Option<bool>,
    /// Return only dialogs with unread messages when `true`.
    pub unread_only: Option<bool>,
}

/// Input parameters for `search_chats`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchChatsInput {
    /// Search query matching dialog title, username, or canonical ID.
    pub query: String,
    /// Maximum number of matches to return (1..=200, default 20).
    pub limit: Option<usize>,
}

/// Input parameters for `get_chat_info`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetChatInfoInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
}

/// Input parameters for `get_chat_members`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetChatMembersInput {
    /// Target group or supergroup chat reference.
    pub chat: String,
    /// Maximum number of members to return (1..=500, default 50).
    pub limit: Option<usize>,
}

/// Input parameters for `get_user`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetUserInput {
    /// Target user reference (canonical ID, `@username`, or `"me"`).
    pub user: String,
}

/// Operation verb for `manage_contact`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManageContactAction {
    Add,
    Update,
    Remove,
    Block,
    Unblock,
}

/// Input parameters for `manage_contact`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageContactInput {
    /// Contact operation (`add`, `update`, `remove`, `block`, or `unblock`).
    pub action: ManageContactAction,
    /// Target user reference (canonical ID or `@username`).
    pub user: String,
    /// First name (required for `add` and `update`).
    pub first_name: Option<String>,
    /// Optional last name (`add` and `update`).
    pub last_name: Option<String>,
    /// Optional phone number (`add` and `update`).
    pub phone: Option<String>,
}

/// Handles `list_chats`, stripping blacklisted peers before serialization.
pub async fn handle_list_chats<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ListChatsInput = parse_args(arguments)?;
    if let Some(folder_id) = input.folder_id
        && !(0..=255).contains(&folder_id)
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("folder_id must be between 0 and 255, got {folder_id}"),
        ));
    }
    let limit = clamp_limit(input.limit, 50, 500);
    let mode = input.mode.unwrap_or_default();

    match mode {
        ListChatsMode::Dialogs => {
            let has_filter = input.folder_id.is_some()
                || input.archived.is_some()
                || input.unread_only.is_some();
            let fetch_limit = if has_filter { 500.max(limit) } else { limit };
            let dialogs = policy.list_dialogs(fetch_limit).await?;
            let mut dialogs = apply_dialog_filters(
                policy,
                dialogs,
                input.folder_id,
                input.archived,
                input.unread_only,
            )
            .await?;
            dialogs.truncate(limit);
            render_external_result(policy, "list_chats", &dialogs)
        }
        ListChatsMode::UnreadSummary => {
            handle_list_unread_summary(policy, limit, input.folder_id, input.archived).await
        }
        ListChatsMode::SavedDialogs => handle_list_saved_dialogs(policy, limit).await,
        ListChatsMode::DiscussionGroups => handle_list_discussion_groups(policy, limit).await,
        ListChatsMode::ContactRequests => {
            handle_list_contact_requests(policy, limit, input.archived, input.unread_only).await
        }
    }
}

pub(crate) async fn apply_dialog_filters<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    mut dialogs: Vec<Dialog>,
    folder_id: Option<i32>,
    archived: Option<bool>,
    unread_only: Option<bool>,
) -> Result<Vec<Dialog>, SecurityError> {
    if let Some(folder_id) = folder_id {
        if folder_id >= 2 {
            policy.authorize_tool("get_folders")?;
            let folders = policy.backend().get_folders().await?;
            if let Some(folder) = folders.into_iter().find(|f| f.id == folder_id) {
                let exclude: HashSet<&CanonicalChatId> = folder.exclude_peers.iter().collect();
                let include: HashSet<&CanonicalChatId> = folder.include_peers.iter().collect();
                let need_user_checks = folder.contacts || folder.non_contacts || folder.bots;
                let contact_ids: HashSet<CanonicalChatId> =
                    if folder.contacts || folder.non_contacts {
                        policy.authorize_tool("get_contacts")?;
                        policy
                            .backend()
                            .get_contacts()
                            .await?
                            .into_iter()
                            .map(|c| c.user_id)
                            .collect()
                    } else {
                        HashSet::new()
                    };
                let mut filtered = Vec::with_capacity(dialogs.len());
                for d in dialogs {
                    if exclude.contains(&d.chat_id) {
                        continue;
                    }
                    if include.contains(&d.chat_id) {
                        filtered.push(d);
                        continue;
                    }
                    let keep = match d.kind {
                        PeerKind::BasicGroup | PeerKind::Supergroup => folder.groups,
                        PeerKind::Channel => folder.broadcasts,
                        PeerKind::User => {
                            if !need_user_checks {
                                false
                            } else if policy.backend().is_bot(&d.chat_id).await {
                                folder.bots
                            } else if contact_ids.contains(&d.chat_id) {
                                folder.contacts
                            } else {
                                folder.non_contacts
                            }
                        }
                    };
                    if keep {
                        filtered.push(d);
                    }
                }
                dialogs = filtered;
            } else {
                dialogs.clear();
            }
        } else if folder_id == 0 {
            dialogs.retain(|d| d.folder_id.is_none() || d.folder_id == Some(0));
        } else {
            dialogs.retain(|d| d.folder_id == Some(folder_id));
        }
    }
    if let Some(archived) = archived {
        dialogs.retain(|d| d.archived == archived);
    }
    if unread_only == Some(true) {
        dialogs.retain(|d| d.unread_count > 0);
    }
    Ok(dialogs)
}

/// Handles `search_chats`, stripping blacklisted peers before serialization.
pub async fn handle_search_chats<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SearchChatsInput = parse_args(arguments)?;
    if input.query.trim().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "search query cannot be empty",
        ));
    }
    let limit = clamp_limit(input.limit, 20, 200);
    let dialogs = policy.search_dialogs(&input.query, limit).await?;
    render_external_result(policy, "search_chats", &dialogs)
}

/// Handles `get_chat_info`.
pub async fn handle_get_chat_info<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetChatInfoInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let info = policy.get_chat_info(&peer).await?;
    render_external_result(policy, "get_chat_info", &info)
}

/// Handles `get_chat_members`, stripping blacklisted members.
pub async fn handle_get_chat_members<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetChatMembersInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let limit = clamp_limit(input.limit, 50, 500);
    let members = policy.get_chat_members(&peer, limit).await?;
    render_external_result(policy, "get_chat_members", &members)
}

/// Handles `get_contacts`, stripping blacklisted contacts before serialization.
pub async fn handle_get_contacts<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let _: EmptyInput = parse_args(arguments)?;
    policy.check_tool_gate("get_contacts", None).await?;
    let contacts = policy.backend().get_contacts().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let filtered: Vec<_> = contacts
        .into_iter()
        .filter(|c| !blacklisted.contains(&c.user_id))
        .collect();
    render_external_result(policy, "get_contacts", &filtered)
}

/// Handles `get_user`.
pub async fn handle_get_user<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetUserInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.user)?;
    let user_id = check_gate_and_resolve_peer(policy, "get_user", &peer).await?;
    let profile = policy.backend().get_user(&user_id).await?;
    render_external_result(policy, "get_user", &profile)
}

/// Handles `manage_contact` (`Moderate` tier).
pub async fn handle_manage_contact<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageContactInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.user)?;
    let (meta, user_id) =
        authorize_read_peer_without_gate_audit(policy, "manage_contact", &peer).await?;

    let action = match input.action {
        ManageContactAction::Add => {
            let first_name = require_non_empty(input.first_name, "first_name")?;
            ContactAction::Add {
                user_id,
                first_name,
                last_name: input.last_name,
                phone: input.phone,
            }
        }
        ManageContactAction::Update => {
            let first_name = require_non_empty(input.first_name, "first_name")?;
            ContactAction::Update {
                user_id,
                first_name,
                last_name: input.last_name,
                phone: input.phone,
            }
        }
        ManageContactAction::Remove => ContactAction::Remove { user_id },
        ManageContactAction::Block => ContactAction::Block { user_id },
        ManageContactAction::Unblock => ContactAction::Unblock { user_id },
    };

    let target_id = match &action {
        ContactAction::Add { user_id, .. }
        | ContactAction::Update { user_id, .. }
        | ContactAction::Remove { user_id }
        | ContactAction::Block { user_id }
        | ContactAction::Unblock { user_id } => user_id,
    };
    record_gate_check_audit(policy, meta, Some(target_id))?;
    let entry = policy.backend().manage_contact(action).await?;
    render_external_result(policy, "manage_contact", &entry)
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

    use super::handle_list_chats;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{CanonicalChatId, Dialog, PeerKind, PresetId, ToolTier};

    fn make_dialog(id: &str, title: &str, folder_id: Option<i32>, archived: bool) -> Dialog {
        Dialog {
            chat_id: CanonicalChatId::parse(id).unwrap(),
            kind: PeerKind::User,
            title: title.to_string(),
            username: None,
            unread_count: 1,
            unread_mark: false,
            last_message_ts: Some(1_700_000_000),
            pinned: false,
            archived,
            folder_id,
            muted: false,
        }
    }

    #[tokio::test]
    async fn list_chats_folder_zero_includes_main_list_and_excludes_archived() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        backend.upsert_dialog(make_dialog("1001", "MainNone", None, false));
        backend.upsert_dialog(make_dialog("1002", "MainZero", Some(0), false));
        backend.upsert_dialog(make_dialog("1003", "Archived", Some(1), true));
        backend.upsert_dialog(make_dialog("1004", "CustomFolder", Some(5), false));

        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));

        let res = handle_list_chats(&policy, json!({ "folder_id": 0 }).as_object().cloned())
            .await
            .unwrap();
        let items = res.structured_content.as_ref().unwrap()["payload"]
            .as_array()
            .unwrap();
        let ids: Vec<&str> = items
            .iter()
            .map(|d| d["chat_id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"1001"));
        assert!(ids.contains(&"1002"));
        assert!(!ids.contains(&"1003"));
        assert!(!ids.contains(&"1004"));
    }
}
