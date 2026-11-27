use std::collections::HashSet;
use std::path::Path;

use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::{MAX_MESSAGE_CHARS, collapse_signature};
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, ensure_message_not_blacklisted,
    ensure_messages_not_blacklisted, parse_args, render_external_result, sanitize_reply_quotes,
};
use crate::tools::handlers::reading_media::{
    GetMediaInput, GetMessageMetaInput, GetMessageMetaMode, MessageView,
    render_in_memory_media_result, to_message_view,
};
use crate::types::{AuditEvent, CanonicalChatId, PeerKind, PeerRef, SecurityError, SecurityReason};
use crate::types_parity_read::{
    ContactRequestEntry, DiscussionGroupInfo, MessageFactCheckView, PollWithVoters,
    SavedDialogView, UnreadChatSummary,
};

/// Operation mode for `transcribe_audio`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TranscribeAudioAction {
    #[default]
    Transcribe,
    Get,
    Rate,
}

/// Input parameters for `transcribe_audio`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TranscribeAudioInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
    /// Message ID of the voice note or round video message.
    pub message_id: i64,
    /// Operation (`"transcribe"` default, `"get"`, or `"rate"`).
    pub action: Option<TranscribeAudioAction>,
    /// Transcription ID returned by `transcribe` (required for `action = "rate"`).
    pub transcription_id: Option<i64>,
    /// Quality rating (`true` = good, `false` = bad; required for `action = "rate"`).
    pub good: Option<bool>,
}

/// Input parameters for `translate_message`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TranslateMessageInput {
    /// Target chat reference when translating existing chat messages (pair with `message_ids`).
    pub chat: Option<String>,
    /// Message IDs within `chat` to translate (1..=100 items; pair with `chat`).
    pub message_ids: Option<Vec<i64>>,
    /// Raw text string to translate directly (mutually exclusive with `chat` and `message_ids`).
    pub text: Option<String>,
    /// Target ISO language or locale code (e.g. `"en"`, `"ru"`, `"zh-CN"`).
    pub to_lang: String,
}

fn validate_positive_i32_id(id: i64, field: &str) -> Result<i64, SecurityError> {
    if id <= 0 || i32::try_from(id).is_err() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{field} must be a positive 32-bit Telegram ID: {id}"),
        ));
    }
    Ok(id)
}

fn validate_lang_tag(raw: &str) -> Result<&str, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 16 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "to_lang must be a 2..=16 character ISO language/locale tag",
        ));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "to_lang cannot be empty",
        ));
    };
    if !first.is_ascii_alphabetic()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("invalid language tag: {raw}"),
        ));
    }
    Ok(trimmed)
}

/// Handles `transcribe_audio` (`Read` tier).
pub async fn handle_transcribe_audio<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: TranscribeAudioInput = parse_args(arguments)?;
    let msg_id = validate_positive_i32_id(input.message_id, "message_id")?;
    let action = input.action.unwrap_or_default();

    let rate_params = if action == TranscribeAudioAction::Rate {
        let transcription_id = input.transcription_id.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "transcription_id is required when action is \"rate\"",
            )
        })?;
        let good = input.good.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "good is required when action is \"rate\"",
            )
        })?;
        Some((transcription_id, good))
    } else {
        None
    };

    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "transcribe_audio", &peer).await?;
    ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;

    match (action, rate_params) {
        (TranscribeAudioAction::Rate, Some((transcription_id, good))) => {
            let audit = AuditEvent::new("pre_transcribe_rate", "transcribe_audio")
                .with_target_peer(chat_id.as_str())
                .with_details(json!({
                    "message_id": msg_id,
                    "transcription_id": transcription_id,
                    "good": good,
                }));
            policy.storage().record_audit(&audit)?;
            let rated = policy
                .backend()
                .rate_transcribed_audio(&chat_id, msg_id, transcription_id, good)
                .await?;
            render_external_result(policy, "transcribe_audio", &rated)
        }
        _ => {
            let transcribed = policy.backend().transcribe_audio(&chat_id, msg_id).await?;
            render_external_result(policy, "transcribe_audio", &transcribed)
        }
    }
}

/// Handles `translate_message` (`Read` tier).
pub async fn handle_translate_message<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: TranslateMessageInput = parse_args(arguments)?;
    let to_lang = validate_lang_tag(&input.to_lang)?;

    match (
        input.chat.as_deref(),
        input.message_ids.as_ref(),
        input.text.as_deref(),
    ) {
        (Some(chat_raw), Some(ids), None) => {
            if ids.is_empty() || ids.len() > 100 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_ids must contain 1..=100 items",
                ));
            }
            let mut unique_ids = Vec::with_capacity(ids.len());
            let mut seen = HashSet::with_capacity(ids.len());
            for &raw_id in ids {
                let id = validate_positive_i32_id(raw_id, "message_id")?;
                if seen.insert(id) {
                    unique_ids.push(id);
                }
            }

            let peer = PeerRef::parse(chat_raw)?;
            let chat_id = check_gate_and_resolve_peer(policy, "translate_message", &peer).await?;
            policy.refresh_self_user_id().await?;

            ensure_messages_not_blacklisted(policy, &chat_id, &unique_ids).await?;

            let res = policy
                .backend()
                .translate_message(Some(&chat_id), Some(&unique_ids), None, to_lang)
                .await?;
            render_external_result(policy, "translate_message", &res)
        }
        (None, None, Some(raw_text)) => {
            if raw_text.trim().is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "text cannot be empty",
                ));
            }
            let char_count = raw_text.chars().count();
            if char_count > MAX_MESSAGE_CHARS {
                return Err(SecurityError::new(
                    SecurityReason::LengthExceeded,
                    format!("text length {char_count} exceeds {MAX_MESSAGE_CHARS} chars"),
                ));
            }
            policy.check_tool_gate("translate_message", None).await?;
            let res = policy
                .backend()
                .translate_message(None, None, Some(raw_text), to_lang)
                .await?;
            render_external_result(policy, "translate_message", &res)
        }
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "provide either (chat + message_ids) or text, never both or partial arguments",
        )),
    }
}

/// Dispatches extended `get_message_meta` modes (`link`, `read_participants`, `outbox_read_date`, `reactions`, `fact_check`, `discussion`).
pub(crate) async fn handle_get_message_meta_extended<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    chat_id: CanonicalChatId,
    input: GetMessageMetaInput,
) -> Result<CallToolResult, SecurityError> {
    let mode = input.mode.unwrap_or_default();
    let msg_id = validate_positive_i32_id(input.message_id, "message_id")?;

    match mode {
        GetMessageMetaMode::Summary => unreachable!("summary handled directly"),
        GetMessageMetaMode::FactCheck => {
            let msg = policy.backend().get_message_meta(&chat_id, msg_id).await?;
            let mut filtered = policy.filter().filter_messages(vec![msg])?;
            let Some(visible) = filtered.pop() else {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "message touches a blacklisted peer",
                ));
            };
            let view = MessageFactCheckView {
                chat_id,
                message_id: msg_id,
                has_fact_check: visible.fact_check.is_some(),
                fact_check: visible.fact_check,
            };
            render_external_result(policy, "get_message_meta", &view)
        }
        GetMessageMetaMode::Link => {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
            let link = policy
                .backend()
                .export_message_link(
                    &chat_id,
                    msg_id,
                    input.grouped.unwrap_or(false),
                    input.thread.unwrap_or(false),
                )
                .await?;
            render_external_result(policy, "get_message_meta", &link)
        }
        GetMessageMetaMode::ReadParticipants => {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
            let mut participants = policy
                .backend()
                .get_message_read_participants(&chat_id, msg_id)
                .await?;
            policy.refresh_self_user_id().await?;
            let blacklisted = policy.filter().blacklisted_set()?;
            participants.retain(|p| !blacklisted.contains(&p.user_id));
            render_external_result(
                policy,
                "get_message_meta",
                &json!({
                    "chat_id": chat_id,
                    "message_id": msg_id,
                    "participants": participants,
                }),
            )
        }
        GetMessageMetaMode::OutboxReadDate => {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
            let outbox = policy
                .backend()
                .get_outbox_read_date(&chat_id, msg_id)
                .await?;
            render_external_result(policy, "get_message_meta", &outbox)
        }
        GetMessageMetaMode::Reactions => {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
            let limit = clamp_limit(input.limit, 50, 100);
            let mut page = policy
                .backend()
                .get_message_reactions_list(
                    &chat_id,
                    msg_id,
                    input.reaction.as_deref(),
                    input.offset.as_deref(),
                    limit,
                )
                .await?;
            policy.refresh_self_user_id().await?;
            let blacklisted = policy.filter().blacklisted_set()?;
            page.reactions.retain(|r| !blacklisted.contains(&r.peer_id));
            page.count = page.reactions.len();
            render_external_result(policy, "get_message_meta", &page)
        }
        GetMessageMetaMode::Discussion => {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
            let mut thread = policy
                .backend()
                .get_discussion_message(&chat_id, msg_id)
                .await?;
            policy.refresh_self_user_id().await?;
            let blacklisted = policy.filter().blacklisted_set()?;
            let raw_chats_len = thread.chats.len();
            let raw_msgs_len = thread.messages.len();
            thread.chats.retain(|c| !blacklisted.contains(&c.chat_id));
            let mut visible_msgs = policy.filter().filter_messages(thread.messages)?;
            sanitize_reply_quotes(policy, &mut visible_msgs).await?;
            let sig = policy.effective_signature()?;
            let views: Vec<MessageView> = visible_msgs
                .into_iter()
                .map(|m| to_message_view(m, &sig, true))
                .collect();
            if thread.chats.len() < raw_chats_len || views.len() < raw_msgs_len {
                thread.unread_count = 0;
                thread.max_id = None;
                thread.read_inbox_max_id = None;
                thread.read_outbox_max_id = None;
            }
            render_external_result(
                policy,
                "get_message_meta",
                &json!({
                    "chat_id": thread.chat_id,
                    "message_id": thread.message_id,
                    "max_id": thread.max_id,
                    "read_inbox_max_id": thread.read_inbox_max_id,
                    "read_outbox_max_id": thread.read_outbox_max_id,
                    "unread_count": thread.unread_count,
                    "chats": thread.chats,
                    "messages": views,
                }),
            )
        }
    }
}

/// Handles `get_media(profile_photo = true)` for RAM or sandboxed `inbox_dir` downloads.
pub(crate) async fn handle_get_profile_photo<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    input: GetMediaInput,
) -> Result<CallToolResult, SecurityError> {
    let peer = PeerRef::parse(&input.chat)?;
    let size = input.size.unwrap_or_default();
    let chat_id = check_gate_and_resolve_peer(policy, "get_media", &peer).await?;

    if let Some(save_path) = input.save_path.as_deref() {
        let safe_dest = policy.paths().validate_inbox_write(Path::new(save_path))?;
        let audit_event = AuditEvent::new("media_download", "get_media")
            .with_target_peer(chat_id.as_str())
            .with_details(json!({
                "profile_photo": true,
                "size": size.as_str(),
                "dest": safe_dest.file_name().and_then(|n| n.to_str()),
            }));
        policy.storage().record_audit(&audit_event)?;

        let saved = policy
            .backend()
            .download_profile_photo(&chat_id, size, &safe_dest)
            .await?;
        return render_external_result(
            policy,
            "get_media",
            &json!({
                "chat_id": chat_id,
                "profile_photo": true,
                "size": size.as_str(),
                "saved_path": saved,
            }),
        );
    }

    let max_bytes = policy
        .config()
        .in_memory_media_max_bytes
        .min(policy.config().media_max_bytes);
    let media = match policy
        .backend()
        .download_profile_photo_bytes(&chat_id, size, max_bytes)
        .await
    {
        Ok(m) => m,
        Err(err) if err.reason == SecurityReason::LengthExceeded => {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "{}; provide save_path to download larger files directly to inbox_dir",
                    err.message
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    let meta_payload = json!({
        "chat_id": chat_id,
        "profile_photo": true,
        "size": size.as_str(),
        "mime_type": media.mime_type,
        "file_name": media.file_name,
        "size_bytes": media.bytes.len(),
        "in_memory": true,
    });
    render_in_memory_media_result(policy, media, meta_payload, max_bytes)
}

/// Builds `PollWithVoters` with blacklisted voter peer IDs stripped.
pub(crate) async fn handle_get_poll_with_voters<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    chat_id: &CanonicalChatId,
    message_id: i64,
    option_index: Option<usize>,
    offset: Option<&str>,
    limit: usize,
) -> Result<CallToolResult, SecurityError> {
    let poll = policy.backend().get_poll(chat_id, message_id).await?;
    let mut page = policy
        .backend()
        .get_poll_voters(chat_id, message_id, option_index, offset, limit)
        .await?;
    policy.refresh_self_user_id().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    page.voters.retain(|v| !blacklisted.contains(&v.peer_id));
    let combined = PollWithVoters {
        poll,
        voters_count: page.voters.len(),
        next_offset: page.next_offset,
        voters: page.voters,
    };
    render_external_result(policy, "get_poll", &combined)
}

/// Maximum forum topic queries issued per `unread_summary` call to bound N+1 fan-out.
const MAX_UNREAD_SUMMARY_FORUM_QUERIES: usize = 20;

/// Handles `list_chats(mode = "unread_summary")`.
pub(crate) async fn handle_list_unread_summary<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    limit: usize,
    folder_id: Option<i32>,
    archived: Option<bool>,
) -> Result<CallToolResult, SecurityError> {
    policy.check_tool_gate("list_chats", None).await?;
    policy.refresh_self_user_id().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let has_filter = folder_id.is_some() || archived.is_some();
    let fetch_limit = if has_filter || !blacklisted.is_empty() {
        500.max(limit)
    } else {
        limit
    };
    let candidates = policy.backend().list_unread_dialogs(fetch_limit).await?;

    let mut forum_flags = std::collections::HashMap::with_capacity(candidates.len());
    let mut dialogs = Vec::with_capacity(candidates.len());
    for c in candidates {
        if blacklisted.contains(&c.dialog.chat_id) || c.dialog.unread_count == 0 {
            continue;
        }
        forum_flags.insert(c.dialog.chat_id.clone(), c.is_forum);
        dialogs.push(c.dialog);
    }

    dialogs = crate::tools::handlers::chats_contacts::apply_dialog_filters(
        policy,
        dialogs,
        folder_id,
        archived,
        Some(true),
    )
    .await?;
    dialogs.truncate(limit);

    let can_list_topics = policy.authorize_tool("list_topics").is_ok();
    let mut forum_queries = 0usize;
    let mut summaries = Vec::with_capacity(dialogs.len());
    for dialog in dialogs {
        let is_forum = forum_flags.get(&dialog.chat_id).copied().unwrap_or(false);
        let unread_topics =
            if is_forum && can_list_topics && forum_queries < MAX_UNREAD_SUMMARY_FORUM_QUERIES {
                forum_queries += 1;
                policy
                    .backend()
                    .list_topics(&dialog.chat_id, 100)
                    .await?
                    .into_iter()
                    .filter(|t| t.unread_count > 0)
                    .collect()
            } else {
                Vec::new()
            };
        summaries.push(UnreadChatSummary {
            dialog,
            is_forum,
            unread_topics,
        });
    }
    render_external_result(policy, "list_chats", &summaries)
}

/// Handles `list_chats(mode = "saved_dialogs")`.
pub(crate) async fn handle_list_saved_dialogs<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    limit: usize,
) -> Result<CallToolResult, SecurityError> {
    policy.check_tool_gate("list_chats", None).await?;
    policy.refresh_self_user_id().await?;
    policy.filter().ensure_allowed(&CanonicalChatId::me())?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let sig = policy.effective_signature()?;
    let entries = policy.backend().list_saved_dialogs(500.max(limit)).await?;

    let mut out = Vec::with_capacity(entries.len().min(limit));
    for entry in entries {
        if blacklisted.contains(&entry.peer_id) {
            continue;
        }
        let preview = match entry.last_message {
            Some(msg) => {
                let mut visible = policy.filter().filter_messages(vec![msg])?;
                if visible.is_empty() {
                    None
                } else {
                    sanitize_reply_quotes(policy, &mut visible).await?;
                    visible
                        .pop()
                        .map(|m| collapse_signature(&m.text, &sig.text, &sig.collapse_label))
                        .filter(|t| !t.is_empty())
                }
            }
            None => entry
                .last_message_preview
                .map(|t| collapse_signature(&t, &sig.text, &sig.collapse_label))
                .filter(|t| !t.is_empty()),
        };

        out.push(SavedDialogView {
            peer_id: entry.peer_id,
            kind: entry.kind,
            title: entry.title,
            username: entry.username,
            pinned: entry.pinned,
            top_message_id: entry.top_message_id,
            last_message_ts: entry.last_message_ts,
            last_message_preview: preview,
            unread_count: entry.unread_count,
        });
        if out.len() >= limit {
            break;
        }
    }

    render_external_result(policy, "list_chats", &out)
}

/// Handles `list_chats(mode = "discussion_groups")`.
pub(crate) async fn handle_list_discussion_groups<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    limit: usize,
) -> Result<CallToolResult, SecurityError> {
    policy.check_tool_gate("list_chats", None).await?;
    policy.refresh_self_user_id().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let mut groups: Vec<DiscussionGroupInfo> = policy
        .backend()
        .list_discussion_groups(500.max(limit))
        .await?
        .into_iter()
        .filter(|g| !blacklisted.contains(&g.chat_id))
        .collect();
    groups.truncate(limit);
    render_external_result(policy, "list_chats", &groups)
}

/// Handles `list_chats(mode = "contact_requests")`.
pub(crate) async fn handle_list_contact_requests<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    limit: usize,
    archived: Option<bool>,
    unread_only: Option<bool>,
) -> Result<CallToolResult, SecurityError> {
    policy.check_tool_gate("list_chats", None).await?;
    policy.authorize_tool("get_contacts")?;
    policy.refresh_self_user_id().await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let self_id = policy.backend().self_user_id().await?;
    let contacts: HashSet<CanonicalChatId> = policy
        .backend()
        .get_contacts()
        .await?
        .into_iter()
        .map(|c| c.user_id)
        .collect();
    let sig = policy.effective_signature()?;
    let candidates = policy
        .backend()
        .list_contact_request_candidates(500.max(limit))
        .await?;

    let mut requests = Vec::new();
    for candidate in candidates {
        let dialog = candidate.dialog;
        if dialog.kind != PeerKind::User
            || candidate.is_bot
            || dialog.chat_id.is_me()
            || self_id.as_ref() == Some(&dialog.chat_id)
            || blacklisted.contains(&dialog.chat_id)
            || contacts.contains(&dialog.chat_id)
        {
            continue;
        }
        if let Some(arch) = archived
            && dialog.archived != arch
        {
            continue;
        }
        if unread_only == Some(true) && dialog.unread_count == 0 {
            continue;
        }
        if candidate.last_message.as_ref().is_some_and(|m| m.outgoing) && dialog.unread_count == 0 {
            continue;
        }
        if dialog.unread_count == 0 && candidate.last_message.is_none() {
            continue;
        }

        let preview = match candidate.last_message {
            Some(msg) => {
                let mut visible = policy.filter().filter_messages(vec![msg])?;
                if visible.is_empty() {
                    None
                } else {
                    sanitize_reply_quotes(policy, &mut visible).await?;
                    visible
                        .pop()
                        .map(|m| collapse_signature(&m.text, &sig.text, &sig.collapse_label))
                        .filter(|t| !t.is_empty())
                }
            }
            None => None,
        };

        requests.push(ContactRequestEntry {
            chat_id: dialog.chat_id,
            title: dialog.title,
            username: dialog.username,
            unread_count: dialog.unread_count,
            last_message_ts: dialog.last_message_ts,
            preview,
        });
        if requests.len() >= limit {
            break;
        }
    }

    render_external_result(policy, "list_chats", &requests)
}
