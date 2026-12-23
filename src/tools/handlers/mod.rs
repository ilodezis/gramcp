pub mod business;
pub mod chats_contacts;
pub mod common;
pub mod forums;
pub mod groups_moderation;
pub mod interactive_bots;
pub mod organization_folders;
pub mod parity_read;
pub mod profile_privacy;
pub mod reading_media;
pub mod sending_editing;
pub mod stars_gifts;
pub mod status_sessions;
pub mod stickers_boosts_calls;
pub mod stories;

use std::sync::Arc;

use rmcp::model::{CallToolResult, JsonObject, Tool};

use crate::backend::TelegramBackend;
use crate::config::{Config, SignatureConfig};
use crate::security::PolicyEngine;
use crate::tools::handlers::business::{
    DeleteBusinessLinkInput, GetBusinessInput, ManageBusinessInput, handle_delete_business_link,
    handle_get_business, handle_manage_business,
};
use crate::tools::handlers::chats_contacts::{
    GetChatInfoInput, GetChatMembersInput, GetUserInput, ListChatsInput, ManageContactInput,
    SearchChatsInput, handle_get_chat_info, handle_get_chat_members, handle_get_contacts,
    handle_get_user, handle_list_chats, handle_manage_contact, handle_search_chats,
};
use crate::tools::handlers::common::{
    EmptyInput, build_account_summary_json, build_tool_description, extract_target_peer_hint,
    json_result, parse_args, schema_for, schema_with_account_param, security_error_result,
    to_rmcp_annotations,
};
use crate::tools::handlers::forums::{
    DeleteTopicInput, ListTopicsInput, ManageTopicInput, handle_delete_topic, handle_list_topics,
    handle_manage_topic,
};
use crate::tools::handlers::groups_moderation::{
    EditChatSettingsInput, GetChatAdminInput, JoinOrCreateChatInput, LeaveChatInput,
    ManageFactCheckInput, ManageInviteLinkInput, ModerateMemberInput, ReportContentInput,
    handle_edit_chat_settings, handle_get_chat_admin, handle_join_or_create_chat,
    handle_leave_chat, handle_manage_fact_check, handle_manage_invite_link, handle_moderate_member,
    handle_report_content,
};
use crate::tools::handlers::interactive_bots::{
    GetPollInput, GetReactionCatalogInput, InlineQueryInput, InlineQuerySendInput, PollActionInput,
    PressButtonInput, SendReactionInput, TransformMessageInput, handle_get_poll,
    handle_get_reaction_catalog, handle_inline_query, handle_inline_query_send, handle_poll_action,
    handle_press_button, handle_send_reaction, handle_transform_message,
};
use crate::tools::handlers::organization_folders::{
    DeleteFolderInput, GetFoldersInput, MarkAsReadInput, OrganizeChatInput, PinMessageInput,
    SaveFolderInput, handle_delete_folder, handle_get_folders, handle_mark_as_read,
    handle_organize_chat, handle_pin_message, handle_save_folder,
};
use crate::tools::handlers::parity_read::{
    TranscribeAudioInput, TranslateMessageInput, handle_transcribe_audio, handle_translate_message,
};
use crate::tools::handlers::profile_privacy::{
    GetAccountSettingsInput, UpdatePrivacyInput, UpdateProfileInput, handle_get_account_settings,
    handle_update_privacy, handle_update_profile,
};
use crate::tools::handlers::reading_media::{
    GetMediaInput, GetMessageMetaInput, GetWebPreviewInput, ReadMessagesInput, SearchMessagesInput,
    handle_get_media, handle_get_message_meta, handle_get_web_preview, handle_read_messages,
    handle_search_messages,
};
use crate::tools::handlers::sending_editing::{
    DeleteMessagesInput, EditMessageInput, ForwardMessagesInput, GetDraftsInput, ManageDraftInput,
    SendMediaInput, SendMessageInput, SendStructuredInput, SendTypingInput,
    handle_create_upload_link, handle_delete_messages, handle_edit_message,
    handle_forward_messages, handle_get_drafts, handle_manage_draft, handle_send_media,
    handle_send_message, handle_send_structured, handle_send_typing,
};
use crate::tools::handlers::stars_gifts::{
    GetStarsInput, StarsActionInput, handle_get_stars, handle_stars_action,
};
use crate::tools::handlers::status_sessions::{
    GetUpdatesInput, TerminateSessionInput, handle_get_sessions, handle_get_updates, handle_status,
    handle_terminate_session,
};
use crate::tools::handlers::stickers_boosts_calls::{
    GetBoostsInput, GetGroupCallInput, GetStickersInput, handle_get_boosts, handle_get_group_call,
    handle_get_stickers,
};
use crate::tools::handlers::stories::{
    DeleteStoriesInput, GetStoriesInput, InteractStoryInput, PublishStoryInput,
    handle_delete_stories, handle_get_stories, handle_interact_story, handle_publish_story,
};
use crate::types::{SecurityError, SecurityReason, ToolMeta};

/// Returns the JSON Schema object for the given catalog tool name.
pub fn input_schema_for_tool(name: &str) -> Arc<JsonObject> {
    match name {
        // Domain 1: Status & Sessions (5)
        "status" | "list_accounts" | "get_sessions" => schema_for::<EmptyInput>(),
        "get_updates" => schema_for::<GetUpdatesInput>(),
        "terminate_session" => schema_for::<TerminateSessionInput>(),
        // Domain 2: Chats & Contacts (7)
        "list_chats" => schema_for::<ListChatsInput>(),
        "search_chats" => schema_for::<SearchChatsInput>(),
        "get_chat_info" => schema_for::<GetChatInfoInput>(),
        "get_chat_members" => schema_for::<GetChatMembersInput>(),
        "get_contacts" => schema_for::<EmptyInput>(),
        "get_user" => schema_for::<GetUserInput>(),
        "manage_contact" => schema_for::<ManageContactInput>(),
        // Domain 3: Reading & Media (7)
        "read_messages" => schema_for::<ReadMessagesInput>(),
        "search_messages" => schema_for::<SearchMessagesInput>(),
        "get_message_meta" => schema_for::<GetMessageMetaInput>(),
        "get_media" => schema_for::<GetMediaInput>(),
        "get_web_preview" => schema_for::<GetWebPreviewInput>(),
        "transcribe_audio" => schema_for::<TranscribeAudioInput>(),
        "translate_message" => schema_for::<TranslateMessageInput>(),
        // Domain 4: Sending & Editing (10)
        "send_message" => schema_for::<SendMessageInput>(),
        "send_media" => schema_for::<SendMediaInput>(),
        "create_upload_link" => schema_for::<EmptyInput>(),
        "send_structured" => schema_for::<SendStructuredInput>(),
        "edit_message" => schema_for::<EditMessageInput>(),
        "forward_messages" => schema_for::<ForwardMessagesInput>(),
        "send_typing" => schema_for::<SendTypingInput>(),
        "get_drafts" => schema_for::<GetDraftsInput>(),
        "manage_draft" => schema_for::<ManageDraftInput>(),
        "delete_messages" => schema_for::<DeleteMessagesInput>(),
        // Domain 5: Interactive & Bots (8)
        "send_reaction" => schema_for::<SendReactionInput>(),
        "get_reaction_catalog" => schema_for::<GetReactionCatalogInput>(),
        "get_poll" => schema_for::<GetPollInput>(),
        "poll_action" => schema_for::<PollActionInput>(),
        "transform_message" => schema_for::<TransformMessageInput>(),
        "inline_query" => schema_for::<InlineQueryInput>(),
        "inline_query_send" => schema_for::<InlineQuerySendInput>(),
        "press_button" => schema_for::<PressButtonInput>(),
        // Domain 6: Organization & Folders (6)
        "organize_chat" => schema_for::<OrganizeChatInput>(),
        "mark_as_read" => schema_for::<MarkAsReadInput>(),
        "pin_message" => schema_for::<PinMessageInput>(),
        "get_folders" => schema_for::<GetFoldersInput>(),
        "save_folder" => schema_for::<SaveFolderInput>(),
        "delete_folder" => schema_for::<DeleteFolderInput>(),
        // Domain 7: Forums (3)
        "list_topics" => schema_for::<ListTopicsInput>(),
        "manage_topic" => schema_for::<ManageTopicInput>(),
        "delete_topic" => schema_for::<DeleteTopicInput>(),
        // Domain 8: Groups, Channels & Moderation (8)
        "get_chat_admin" => schema_for::<GetChatAdminInput>(),
        "join_or_create_chat" => schema_for::<JoinOrCreateChatInput>(),
        "leave_chat" => schema_for::<LeaveChatInput>(),
        "edit_chat_settings" => schema_for::<EditChatSettingsInput>(),
        "moderate_member" => schema_for::<ModerateMemberInput>(),
        "manage_invite_link" => schema_for::<ManageInviteLinkInput>(),
        "manage_fact_check" => schema_for::<ManageFactCheckInput>(),
        "report_content" => schema_for::<ReportContentInput>(),
        // Domain 9: Stories (4)
        "get_stories" => schema_for::<GetStoriesInput>(),
        "interact_story" => schema_for::<InteractStoryInput>(),
        "publish_story" => schema_for::<PublishStoryInput>(),
        "delete_stories" => schema_for::<DeleteStoriesInput>(),
        // Domain 10: Stickers, Boosts & Group Calls (3)
        "get_stickers" => schema_for::<GetStickersInput>(),
        "get_boosts" => schema_for::<GetBoostsInput>(),
        "get_group_call" => schema_for::<GetGroupCallInput>(),
        // Domain 11: Account Settings, Profile & Privacy (3)
        "get_account_settings" => schema_for::<GetAccountSettingsInput>(),
        "update_profile" => schema_for::<UpdateProfileInput>(),
        "update_privacy" => schema_for::<UpdatePrivacyInput>(),
        // Domain 12: Telegram Business (3)
        "get_business" => schema_for::<GetBusinessInput>(),
        "manage_business" => schema_for::<ManageBusinessInput>(),
        "delete_business_link" => schema_for::<DeleteBusinessLinkInput>(),
        // Domain 13: Stars & Gifts (2)
        "get_stars" => schema_for::<GetStarsInput>(),
        "stars_action" => schema_for::<StarsActionInput>(),
        _ => schema_for::<EmptyInput>(),
    }
}

/// Builds an `rmcp::model::Tool` descriptor, optionally injecting an `account` selector parameter.
pub fn build_rmcp_tool_with_account(
    meta: &ToolMeta,
    config: &Config,
    signature: &SignatureConfig,
    account_aliases: Option<(&[&str], &str)>,
) -> Tool {
    let mut schema = input_schema_for_tool(meta.name);
    if let Some((aliases, default_alias)) = account_aliases
        && meta.name != "list_accounts"
    {
        schema = schema_with_account_param(schema, aliases, default_alias);
    }
    Tool::new(
        meta.name,
        build_tool_description(meta, config, signature),
        schema,
    )
    .annotate(to_rmcp_annotations(meta.annotations))
}

/// Builds an `rmcp::model::Tool` descriptor from static catalog metadata, runtime config, and live signature.
pub fn build_rmcp_tool(meta: &ToolMeta, config: &Config, signature: &SignatureConfig) -> Tool {
    build_rmcp_tool_with_account(meta, config, signature, None)
}

/// Authorizes and dispatches an MCP `tools/call` strictly through `PolicyEngine`.
///
/// All policy refusals, invalid inputs, and upstream errors return an MCP
/// `CallToolResult` with `is_error = Some(true)` and `_meta.reason`.
pub async fn dispatch_tool<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    name: &str,
    arguments: Option<JsonObject>,
) -> CallToolResult {
    let target_peer = extract_target_peer_hint(arguments.as_ref());
    let (result, already_audited) = crate::security::policy::scope_denial_audit(async {
        policy.authorize_tool(name)?;

        match name {
            // Domain 1: Status & Sessions (5)
            "status" => handle_status(policy, arguments).await,
            "list_accounts" => handle_list_accounts_single(policy, arguments).await,
            "get_updates" => handle_get_updates(policy, arguments).await,
            "get_sessions" => handle_get_sessions(policy, arguments).await,
            "terminate_session" => handle_terminate_session(policy, arguments).await,
            // Domain 2: Chats & Contacts (7)
            "list_chats" => handle_list_chats(policy, arguments).await,
            "search_chats" => handle_search_chats(policy, arguments).await,
            "get_chat_info" => handle_get_chat_info(policy, arguments).await,
            "get_chat_members" => handle_get_chat_members(policy, arguments).await,
            "get_contacts" => handle_get_contacts(policy, arguments).await,
            "get_user" => handle_get_user(policy, arguments).await,
            "manage_contact" => handle_manage_contact(policy, arguments).await,
            // Domain 3: Reading & Media (7)
            "read_messages" => handle_read_messages(policy, arguments).await,
            "search_messages" => handle_search_messages(policy, arguments).await,
            "get_message_meta" => handle_get_message_meta(policy, arguments).await,
            "get_media" => handle_get_media(policy, arguments).await,
            "get_web_preview" => handle_get_web_preview(policy, arguments).await,
            "transcribe_audio" => handle_transcribe_audio(policy, arguments).await,
            "translate_message" => handle_translate_message(policy, arguments).await,
            // Domain 4: Sending & Editing (10)
            "send_message" => handle_send_message(policy, arguments).await,
            "send_media" => handle_send_media(policy, arguments).await,
            "create_upload_link" => handle_create_upload_link(policy, arguments).await,
            "send_structured" => handle_send_structured(policy, arguments).await,
            "edit_message" => handle_edit_message(policy, arguments).await,
            "forward_messages" => handle_forward_messages(policy, arguments).await,
            "send_typing" => handle_send_typing(policy, arguments).await,
            "get_drafts" => handle_get_drafts(policy, arguments).await,
            "manage_draft" => handle_manage_draft(policy, arguments).await,
            "delete_messages" => handle_delete_messages(policy, arguments).await,
            // Domain 5: Interactive & Bots (8)
            "send_reaction" => handle_send_reaction(policy, arguments).await,
            "get_reaction_catalog" => handle_get_reaction_catalog(policy, arguments).await,
            "get_poll" => handle_get_poll(policy, arguments).await,
            "poll_action" => handle_poll_action(policy, arguments).await,
            "transform_message" => handle_transform_message(policy, arguments).await,
            "inline_query" => handle_inline_query(policy, arguments).await,
            "inline_query_send" => handle_inline_query_send(policy, arguments).await,
            "press_button" => handle_press_button(policy, arguments).await,
            // Domain 6: Organization & Folders (6)
            "organize_chat" => handle_organize_chat(policy, arguments).await,
            "mark_as_read" => handle_mark_as_read(policy, arguments).await,
            "pin_message" => handle_pin_message(policy, arguments).await,
            "get_folders" => handle_get_folders(policy, arguments).await,
            "save_folder" => handle_save_folder(policy, arguments).await,
            "delete_folder" => handle_delete_folder(policy, arguments).await,
            // Domain 7: Forums (3)
            "list_topics" => handle_list_topics(policy, arguments).await,
            "manage_topic" => handle_manage_topic(policy, arguments).await,
            "delete_topic" => handle_delete_topic(policy, arguments).await,
            // Domain 8: Groups, Channels & Moderation (8)
            "get_chat_admin" => handle_get_chat_admin(policy, arguments).await,
            "join_or_create_chat" => handle_join_or_create_chat(policy, arguments).await,
            "leave_chat" => handle_leave_chat(policy, arguments).await,
            "edit_chat_settings" => handle_edit_chat_settings(policy, arguments).await,
            "moderate_member" => handle_moderate_member(policy, arguments).await,
            "manage_invite_link" => handle_manage_invite_link(policy, arguments).await,
            "manage_fact_check" => handle_manage_fact_check(policy, arguments).await,
            "report_content" => handle_report_content(policy, arguments).await,
            // Domain 9: Stories (4)
            "get_stories" => handle_get_stories(policy, arguments).await,
            "interact_story" => handle_interact_story(policy, arguments).await,
            "publish_story" => handle_publish_story(policy, arguments).await,
            "delete_stories" => handle_delete_stories(policy, arguments).await,
            // Domain 10: Stickers, Boosts & Group Calls (3)
            "get_stickers" => handle_get_stickers(policy, arguments).await,
            "get_boosts" => handle_get_boosts(policy, arguments).await,
            "get_group_call" => handle_get_group_call(policy, arguments).await,
            // Domain 11: Account Settings, Profile & Privacy (3)
            "get_account_settings" => handle_get_account_settings(policy, arguments).await,
            "update_profile" => handle_update_profile(policy, arguments).await,
            "update_privacy" => handle_update_privacy(policy, arguments).await,
            // Domain 12: Telegram Business (3)
            "get_business" => handle_get_business(policy, arguments).await,
            "manage_business" => handle_manage_business(policy, arguments).await,
            "delete_business_link" => handle_delete_business_link(policy, arguments).await,
            // Domain 13: Stars & Gifts (2)
            "get_stars" => handle_get_stars(policy, arguments).await,
            "stars_action" => handle_stars_action(policy, arguments).await,
            _ => Err(SecurityError::new(
                SecurityReason::UnknownTool,
                format!("unknown tool '{name}'"),
            )),
        }
    })
    .await;

    match result {
        Ok(res) => res,
        Err(err) => {
            if !already_audited {
                policy.record_denial_audit(name, target_peer.as_deref(), &err);
            }
            security_error_result(&err)
        }
    }
}

async fn handle_list_accounts_single<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let _: EmptyInput = parse_args(arguments)?;
    policy.authorize_tool("list_accounts")?;
    let summary = build_account_summary_json(policy, policy.account_id().as_str(), true).await?;
    Ok(json_result(serde_json::json!({
        "default_account": policy.account_id().as_str(),
        "pinned_account": serde_json::Value::Null,
        "accounts": [summary],
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::storage::Storage;
    use crate::tools;
    use crate::types::AccountId;

    #[test]
    fn build_rmcp_tool_with_account_skips_list_accounts_and_injects_others() {
        let cfg = Config::default();
        let list_meta = tools::find_tool("list_accounts").unwrap();
        let status_meta = tools::find_tool("status").unwrap();

        let list_tool = build_rmcp_tool_with_account(
            list_meta,
            &cfg,
            &cfg.signature,
            Some((&["work", "personal"], "work")),
        );
        assert!(
            list_tool
                .input_schema
                .get("properties")
                .and_then(|p| p.get("account"))
                .is_none()
        );

        let status_tool = build_rmcp_tool_with_account(
            status_meta,
            &cfg,
            &cfg.signature,
            Some((&["work", "personal"], "work")),
        );
        assert!(
            status_tool
                .input_schema
                .get("properties")
                .and_then(|p| p.get("account"))
                .is_some()
        );
    }

    #[tokio::test]
    async fn dispatch_tool_handles_list_accounts_and_rejects_unknown_fields() {
        let storage = Arc::new(
            Storage::open_in_memory()
                .unwrap()
                .for_account(AccountId::parse("work").unwrap()),
        );
        let policy = PolicyEngine::new(Config::default(), storage, Arc::new(MockBackend::new()));

        let ok = dispatch_tool(&policy, "list_accounts", None).await;
        assert!(!ok.is_error.unwrap_or(false));
        let structured = ok.structured_content.unwrap();
        assert_eq!(structured["default_account"], "work");
        assert!(structured["pinned_account"].is_null());
        assert_eq!(structured["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(structured["accounts"][0]["alias"], "work");

        let mut bad_args = JsonObject::new();
        bad_args.insert("unexpected".to_string(), serde_json::Value::Bool(true));
        let err = dispatch_tool(&policy, "list_accounts", Some(bad_args)).await;
        assert!(err.is_error.unwrap_or(false));
    }
}
