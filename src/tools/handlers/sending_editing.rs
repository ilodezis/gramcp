use std::collections::HashSet;
use std::path::{Path, PathBuf};

use base64::Engine;
use jiff::Timestamp;
use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::{
    MAX_MESSAGE_CHARS, MessageTargetKind, collapse_signature, parse_entities, prepare_outgoing_text,
};
use crate::config::{TransportMode, WhitelistMode};
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    EmptyInput, check_gate_and_resolve_peer, check_send_and_resolve,
    execute_rate_limited_send_action, parse_args, render_external_result, resolve_read_peer_id,
    sanitize_reply_quotes,
};
use crate::types::{
    AuditEvent, CanonicalChatId, ChatActionKind, ParseMode, PeerRef, SecurityError, SecurityReason,
    SendOutcome, StructuredMessage, ToolMeta, ToolTier,
};
use crate::types_parity_write::{
    ExtendedMediaPayload, ExtendedMediaSend, ScheduledSendOutcome, SendMediaMode,
};
use crate::uploads::{CREATE_UPLOAD_LINK_TOOL, LINK_TTL, MAX_FILES_PER_LINK, UPLOAD_PATH_PREFIX};

/// Schema-friendly text parse mode (`markdown`, `plain`, or `html`).
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParseModeArg {
    #[default]
    Markdown,
    Plain,
    Html,
}

impl From<ParseModeArg> for ParseMode {
    fn from(value: ParseModeArg) -> Self {
        match value {
            ParseModeArg::Markdown => Self::Markdown,
            ParseModeArg::Plain => Self::Plain,
            ParseModeArg::Html => Self::Html,
        }
    }
}

/// Input parameters for `send_message`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageInput {
    /// Destination peer reference (canonical ID, `@username`, or `"me"`).
    pub to: String,
    /// Message text.
    pub text: String,
    /// Input formatting mode (`markdown`, `plain`, or `html`; default `markdown`).
    pub parse_mode: Option<ParseModeArg>,
    /// Optional message ID to reply to.
    pub reply_to_message_id: Option<i64>,
    /// Optional future Unix timestamp in seconds to schedule the message.
    pub schedule_date: Option<i32>,
}

/// Input parameters for `send_media`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMediaInput {
    /// Destination peer reference (canonical ID, `@username`, or `"me"`).
    pub to: String,
    /// Media file path inside the sandboxed `outbox_dir` (for single-media modes).
    pub file_path: Option<String>,
    /// Media file paths inside the sandboxed `outbox_dir` (2..=10 items for albums).
    pub file_paths: Option<Vec<String>>,
    /// Media sending mode (`auto`, `photo`, `document`, `voice`, `video_note`, `sticker`, or `album`).
    pub media_mode: Option<SendMediaMode>,
    /// Optional media caption.
    pub caption: Option<String>,
    /// Caption formatting mode (`markdown`, `plain`, or `html`; default `markdown`).
    pub parse_mode: Option<ParseModeArg>,
    /// Optional message ID to reply to.
    pub reply_to_message_id: Option<i64>,
    /// Optional future Unix timestamp in seconds to schedule the media message.
    pub schedule_date: Option<i32>,
    /// Optional duration in seconds (for `voice` or `video_note`).
    pub duration_secs: Option<i32>,
    /// Existing Telegram sticker document ID (for `sticker`).
    pub sticker_doc_id: Option<i64>,
    /// Existing Telegram sticker document access hash (for `sticker`).
    pub sticker_access_hash: Option<i64>,
    /// Base64-encoded Telegram sticker file reference (for `sticker`).
    pub sticker_file_reference_b64: Option<String>,
}

/// Structured message payload kind for `send_structured`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StructuredKindArg {
    Poll,
    Dice,
    Location,
    Contact,
    Venue,
}

/// Input parameters for `send_structured`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendStructuredInput {
    /// Destination peer reference (canonical ID, `@username`, or `"me"`).
    pub to: String,
    /// Structured payload kind (`poll`, `dice`, `location`, `contact`, or `venue`).
    pub kind: StructuredKindArg,
    /// Poll question (for `poll`).
    pub question: Option<String>,
    /// Poll answer options (2..=10 options, for `poll`).
    pub options: Option<Vec<String>>,
    /// Allow selecting multiple poll options (default `false`).
    pub multiple_choice: Option<bool>,
    /// Enable quiz mode (default `false`).
    pub quiz: Option<bool>,
    /// Zero-based index of the correct answer option when `quiz` is `true`.
    pub correct_option_index: Option<usize>,
    /// Show public voter identities (default `false`).
    pub public_voters: Option<bool>,
    /// Dice emoticon such as `🎲` or `🎯` (for `dice`).
    pub emoticon: Option<String>,
    /// Latitude in degrees (`-90.0..=90.0`, for `location` and `venue`).
    pub latitude: Option<f64>,
    /// Longitude in degrees (`-180.0..=180.0`, for `location` and `venue`).
    pub longitude: Option<f64>,
    /// Contact phone number (for `contact`).
    pub phone_number: Option<String>,
    /// Contact first name (for `contact`).
    pub first_name: Option<String>,
    /// Contact optional last name (for `contact`).
    pub last_name: Option<String>,
    /// Venue title (for `venue`).
    pub title: Option<String>,
    /// Venue street address (for `venue`).
    pub address: Option<String>,
    /// Optional venue provider name (for `venue`).
    pub provider: Option<String>,
    /// Optional provider venue ID (for `venue`).
    pub venue_id: Option<String>,
}

/// Input parameters for `edit_message`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditMessageInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
    /// ID of the outgoing message to edit.
    pub message_id: i64,
    /// Replacement message text.
    pub text: String,
    /// Input formatting mode (`markdown`, `plain`, or `html`; default `markdown`).
    pub parse_mode: Option<ParseModeArg>,
}

/// Input parameters for `forward_messages`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardMessagesInput {
    /// Source chat reference (must not be blacklisted).
    pub from_chat: String,
    /// Destination chat reference (subject to send whitelist and pinning).
    pub to_chat: String,
    /// Message IDs to forward in order.
    pub message_ids: Vec<i64>,
}

/// Schema-friendly chat typing/upload indicator action.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChatActionArg {
    #[default]
    Typing,
    UploadPhoto,
    UploadDocument,
    RecordVoice,
    UploadVideo,
    Cancel,
}

impl From<ChatActionArg> for ChatActionKind {
    fn from(value: ChatActionArg) -> Self {
        match value {
            ChatActionArg::Typing => Self::Typing,
            ChatActionArg::UploadPhoto => Self::UploadPhoto,
            ChatActionArg::UploadDocument => Self::UploadDocument,
            ChatActionArg::RecordVoice => Self::RecordVoice,
            ChatActionArg::UploadVideo => Self::UploadVideo,
            ChatActionArg::Cancel => Self::Cancel,
        }
    }
}

/// Input parameters for `send_typing`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendTypingInput {
    /// Destination chat reference.
    pub chat: String,
    /// Action indicator kind (`typing`, `upload_photo`, `upload_document`, `record_voice`, `upload_video`, `cancel`).
    pub action: Option<ChatActionArg>,
}

/// Draft operation verb for `manage_draft`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DraftActionArg {
    Save,
    Clear,
}

/// Input parameters for `manage_draft`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageDraftInput {
    /// Draft operation (`save` or `clear`).
    pub action: DraftActionArg,
    /// Target chat reference (required for `save` and for `clear` in strict whitelist mode).
    pub chat: Option<String>,
    /// Draft text (required for `save`).
    pub text: Option<String>,
    /// Input formatting mode for `save` (`markdown`, `plain`, or `html`).
    pub parse_mode: Option<ParseModeArg>,
    /// Optional reply target message ID for `save`.
    pub reply_to_message_id: Option<i64>,
}

/// Input parameters for `get_drafts`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDraftsInput {
    /// Target chat reference (required when `scheduled` is `true`, optional filter for drafts).
    pub chat: Option<String>,
    /// Fetch scheduled message history for `chat` instead of saved drafts when `true`.
    pub scheduled: Option<bool>,
}

/// Input parameters for `delete_messages`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteMessagesInput {
    /// Target chat reference.
    pub chat: String,
    /// Message IDs to delete (enforced against `safe_delete_only` window).
    pub message_ids: Vec<i64>,
    /// Delete for all participants when supported (default `true`).
    pub revoke: Option<bool>,
    /// Delete scheduled messages instead of sent messages when `true` (default `false`).
    pub scheduled: Option<bool>,
}

/// Handles `send_message`.
pub async fn handle_send_message<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SendMessageInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.to)?;
    let parse_mode: ParseMode = input.parse_mode.unwrap_or_default().into();

    if input.schedule_date.is_none() {
        let needs_reply_guard = match input.reply_to_message_id {
            Some(id) => id <= 0 || !policy.filter().blacklisted_set()?.is_empty(),
            None => false,
        };
        if !needs_reply_guard {
            let outcome = policy
                .send_message(&peer, &input.text, parse_mode, input.reply_to_message_id)
                .await?;
            return render_external_result(policy, "send_message", &outcome);
        }

        let (_, chat_id) = authorize_send_without_gate_audit(policy, "send_message", &peer).await?;
        ensure_reply_target_not_blacklisted(policy, &chat_id, input.reply_to_message_id).await?;
        let signature = policy.effective_signature()?;
        let formatted = prepare_outgoing_text(
            &input.text,
            parse_mode,
            &signature,
            MessageTargetKind::Message,
        )?;
        let details = json!({
            "char_count": formatted.text.chars().count(),
            "entity_count": formatted.entities.len(),
            "signature_applied": formatted.signature_applied,
            "reply_to": input.reply_to_message_id,
        });
        let (msg_ids, now_ms) = execute_audited_rate_limited_send(
            policy,
            "send_message",
            &input.to,
            &chat_id,
            SendKind {
                schedule_date: None,
                units: 1,
            },
            details,
            || async {
                let id = policy
                    .backend()
                    .send_message(
                        &chat_id,
                        &formatted.text,
                        &formatted.entities,
                        input.reply_to_message_id,
                    )
                    .await?;
                Ok(vec![id])
            },
        )
        .await?;
        let outcome = SendOutcome::single(
            chat_id,
            msg_ids[0],
            now_ms / 1000,
            formatted.signature_applied,
        );
        return render_external_result(policy, "send_message", &outcome);
    }

    let raw_schedule = input.schedule_date.expect("checked above");
    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "send_message", &peer).await?;
    let schedule_date = validate_schedule_date(policy, raw_schedule)?;
    ensure_reply_target_not_blacklisted(policy, &chat_id, input.reply_to_message_id).await?;
    let signature = policy.effective_signature()?;
    let formatted = prepare_outgoing_text(
        &input.text,
        parse_mode,
        &signature,
        MessageTargetKind::Message,
    )?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;

    let details = json!({
        "char_count": formatted.text.chars().count(),
        "entity_count": formatted.entities.len(),
        "signature_applied": formatted.signature_applied,
        "reply_to": input.reply_to_message_id,
        "schedule_date": schedule_date,
    });
    let (msg_ids, now_ms) = execute_audited_rate_limited_send(
        policy,
        "send_message",
        &input.to,
        &chat_id,
        SendKind {
            schedule_date: Some(schedule_date),
            units: 1,
        },
        details,
        || async {
            let id = policy
                .backend()
                .send_message_scheduled(
                    &chat_id,
                    &formatted.text,
                    &formatted.entities,
                    input.reply_to_message_id,
                    Some(schedule_date),
                )
                .await?;
            Ok(vec![id])
        },
    )
    .await?;

    let outcome = ScheduledSendOutcome {
        outcome: SendOutcome::single(
            chat_id,
            msg_ids[0],
            now_ms / 1000,
            formatted.signature_applied,
        ),
        scheduled: true,
        schedule_date,
    };
    render_external_result(policy, "send_message", &outcome)
}

/// Handles `create_upload_link`.
pub async fn handle_create_upload_link<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let _: EmptyInput = parse_args(arguments)?;
    policy.authorize_upload_async().await?;
    let config = policy.config();
    if config.transport != TransportMode::Http {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "upload links need the HTTP transport; over stdio, put the file into outbox_dir directly",
        ));
    }
    let base_url = config.client_base_url().ok_or_else(|| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            "the server does not know its public address; its operator must set public_url",
        )
    })?;

    let event =
        AuditEvent::new("upload_link_created", CREATE_UPLOAD_LINK_TOOL).with_details(json!({
            "max_files": MAX_FILES_PER_LINK,
            "expires_in_secs": LINK_TTL.as_secs(),
        }));
    policy
        .storage()
        .run_blocking(move |s| s.record_audit(&event))
        .await?;
    let token = policy.uploads().create()?;
    let upload_url = format!("{base_url}{UPLOAD_PATH_PREFIX}{token}/");
    // `-g` keeps curl from expanding brackets in file names.
    let curl_command =
        format!("curl -g -sS --fail-with-body -T '/path/to/file.pdf' '{upload_url}'");
    render_external_result(
        policy,
        CREATE_UPLOAD_LINK_TOOL,
        &json!({
            "upload_url": upload_url,
            "curl_command": curl_command,
            "expires_in_secs": LINK_TTL.as_secs(),
            "max_files": MAX_FILES_PER_LINK,
            "max_file_bytes": config.media_max_bytes,
        }),
    )
}

/// Handles `send_media`.
pub async fn handle_send_media<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SendMediaInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.to)?;
    let parse_mode: ParseMode = input.parse_mode.unwrap_or_default().into();

    let is_legacy_fast_path = input.file_path.is_some()
        && input.file_paths.is_none()
        && matches!(input.media_mode, None | Some(SendMediaMode::Auto))
        && input.schedule_date.is_none()
        && input.duration_secs.is_none()
        && input.sticker_doc_id.is_none()
        && input.sticker_access_hash.is_none()
        && input.sticker_file_reference_b64.is_none();

    if is_legacy_fast_path {
        let fp = input.file_path.as_deref().unwrap_or_default();
        let needs_reply_guard = match input.reply_to_message_id {
            Some(id) => id <= 0 || !policy.filter().blacklisted_set()?.is_empty(),
            None => false,
        };
        if !needs_reply_guard {
            let outcome = policy
                .send_media(
                    &peer,
                    Path::new(fp),
                    input.caption.as_deref(),
                    parse_mode,
                    input.reply_to_message_id,
                )
                .await?;
            return render_external_result(policy, "send_media", &outcome);
        }

        let (_, chat_id) = authorize_send_without_gate_audit(policy, "send_media", &peer).await?;
        ensure_reply_target_not_blacklisted(policy, &chat_id, input.reply_to_message_id).await?;
        let safe_path = policy
            .paths()
            .validate_outbox_read_with_max_bytes(Path::new(fp), policy.config().media_max_bytes)?;
        let signature = policy.effective_signature()?;
        let formatted = prepare_outgoing_text(
            input.caption.as_deref().unwrap_or(""),
            parse_mode,
            &signature,
            MessageTargetKind::Caption,
        )?;
        let caption_opt = (!formatted.text.is_empty()).then_some(formatted.text.as_str());
        let details = json!({
            "file_name": safe_path.file_name().and_then(|n| n.to_str()),
            "caption_chars": formatted.text.chars().count(),
            "signature_applied": formatted.signature_applied,
            "reply_to": input.reply_to_message_id,
        });
        let (msg_ids, now_ms) = execute_audited_rate_limited_send(
            policy,
            "send_media",
            &input.to,
            &chat_id,
            SendKind {
                schedule_date: None,
                units: 1,
            },
            details,
            || async {
                let id = policy
                    .backend()
                    .send_media(
                        &chat_id,
                        &safe_path,
                        caption_opt,
                        &formatted.entities,
                        input.reply_to_message_id,
                    )
                    .await?;
                Ok(vec![id])
            },
        )
        .await?;
        let outcome = SendOutcome::single(
            chat_id,
            msg_ids[0],
            now_ms / 1000,
            formatted.signature_applied,
        );
        return render_external_result(policy, "send_media", &outcome);
    }

    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "send_media", &peer).await?;
    let schedule_date = input
        .schedule_date
        .map(|raw| validate_schedule_date(policy, raw))
        .transpose()?;

    let (send_req, signature_applied, mode_label) =
        match build_extended_media_send(policy, &input, parse_mode, schedule_date) {
            Ok(built) => built,
            Err(err) => {
                policy.record_denial_audit("send_media", Some(&input.to), &err);
                return Err(err);
            }
        };
    ensure_reply_target_not_blacklisted(policy, &chat_id, send_req.reply_to_message_id).await?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;

    let details = json!({
        "mode": mode_label,
        "caption_chars": send_req.caption.as_deref().map_or(0, |c| c.chars().count()),
        "signature_applied": signature_applied,
        "reply_to": send_req.reply_to_message_id,
        "schedule_date": schedule_date,
    });
    let (msg_ids, now_ms) = execute_audited_rate_limited_send(
        policy,
        "send_media",
        &input.to,
        &chat_id,
        SendKind {
            schedule_date,
            units: media_send_units(&send_req),
        },
        details,
        || async {
            let ids = policy
                .backend()
                .send_media_extended(&chat_id, &send_req)
                .await?;
            if ids.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::UpstreamError,
                    "backend returned no message IDs for send_media",
                ));
            }
            Ok(ids)
        },
    )
    .await?;

    let outcome = SendOutcome {
        chat_id,
        message_ids: msg_ids,
        timestamp_ts: now_ms / 1000,
        signature_applied,
    };
    if let Some(sched_ts) = schedule_date {
        let scheduled_outcome = ScheduledSendOutcome {
            outcome,
            scheduled: true,
            schedule_date: sched_ts,
        };
        render_external_result(policy, "send_media", &scheduled_outcome)
    } else {
        render_external_result(policy, "send_media", &outcome)
    }
}

/// Handles `send_structured` (`Send` tier).
pub async fn handle_send_structured<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SendStructuredInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.to)?;
    let (meta, chat_id) =
        authorize_send_without_gate_audit(policy, "send_structured", &peer).await?;
    let payload = build_structured_message(&input)?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;

    let (msg_id, now_ms) = execute_rate_limited_send_action(policy, &chat_id, || async {
        policy.backend().send_structured(&chat_id, &payload).await
    })
    .await?;
    policy
        .storage()
        .record_sent_message(&chat_id, msg_id, now_ms)?;

    let outcome = SendOutcome::single(chat_id, msg_id, now_ms / 1000, false);
    render_external_result(policy, "send_structured", &outcome)
}

/// Handles `edit_message`.
pub async fn handle_edit_message<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: EditMessageInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let outcome = policy
        .edit_message(
            &peer,
            input.message_id,
            &input.text,
            input.parse_mode.unwrap_or_default().into(),
        )
        .await?;
    render_external_result(policy, "edit_message", &outcome)
}

/// Handles `forward_messages`, returning the exact new message IDs in the destination chat.
pub async fn handle_forward_messages<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ForwardMessagesInput = parse_args(arguments)?;
    let from = PeerRef::parse(&input.from_chat)?;
    let to = PeerRef::parse(&input.to_chat)?;
    let outcome = policy
        .forward_messages(&from, &to, &input.message_ids)
        .await?;
    render_external_result(policy, "forward_messages", &outcome)
}

/// Handles `send_typing` (`Send` tier).
pub async fn handle_send_typing<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SendTypingInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let action: ChatActionKind = input.action.unwrap_or_default().into();
    let chat_id = check_send_and_resolve(policy, "send_typing", &peer).await?;

    execute_rate_limited_send_action(policy, &chat_id, || async {
        policy.backend().send_typing(&chat_id, action).await
    })
    .await?;

    render_external_result(
        policy,
        "send_typing",
        &json!({
            "chat_id": chat_id,
            "action": action,
            "sent": true,
        }),
    )
}

/// Handles `get_drafts`, stripping blacklisted chats or returning scheduled history when `scheduled = true`.
pub async fn handle_get_drafts<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetDraftsInput = parse_args(arguments)?;
    if input.scheduled == Some(true) {
        let chat_raw = input
            .chat
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "chat is required when scheduled is true",
                )
            })?;
        let peer = PeerRef::parse(chat_raw)?;
        let chat_id = check_gate_and_resolve_peer(policy, "get_drafts", &peer).await?;
        let raw_msgs = policy.backend().get_scheduled_messages(&chat_id).await?;
        let mut filtered = policy.filter().filter_messages(raw_msgs)?;
        sanitize_reply_quotes(policy, &mut filtered).await?;
        let sig = policy.effective_signature()?;
        for msg in &mut filtered {
            msg.text = collapse_signature(&msg.text, &sig.text, &sig.collapse_label);
        }
        return render_external_result(policy, "get_drafts", &filtered);
    }

    if let Some(chat_raw) = input.chat.as_deref().filter(|s| !s.trim().is_empty()) {
        let peer = PeerRef::parse(chat_raw)?;
        let chat_id = check_gate_and_resolve_peer(policy, "get_drafts", &peer).await?;
        let alias = policy.self_user_alias(&chat_id);
        let mut drafts = policy.get_drafts().await?;
        drafts.retain(|d| d.chat_id == chat_id || alias.as_ref() == Some(&d.chat_id));
        return render_external_result(policy, "get_drafts", &drafts);
    }

    let drafts = policy.get_drafts().await?;
    render_external_result(policy, "get_drafts", &drafts)
}

/// Handles `manage_draft` (`Send` tier).
pub async fn handle_manage_draft<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageDraftInput = parse_args(arguments)?;
    match input.action {
        DraftActionArg::Save => {
            let meta = policy.authorize_tool("manage_draft")?;
            policy.ensure_sending_not_paused()?;
            let chat_str = input.chat.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "chat is required when saving a draft",
                )
            })?;
            let text_raw = input.text.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "text is required when saving a draft",
                )
            })?;
            let peer = PeerRef::parse(chat_str)?;
            let chat_id = policy.resolve_and_check_send_destination(&peer).await?;
            let (plain, entities) =
                parse_entities(text_raw, input.parse_mode.unwrap_or_default().into())?;
            if plain.trim().is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "draft text cannot be empty",
                ));
            }
            let char_count = plain.chars().count();
            if char_count > MAX_MESSAGE_CHARS {
                return Err(SecurityError::new(
                    SecurityReason::LengthExceeded,
                    format!("draft length {char_count} exceeds {MAX_MESSAGE_CHARS} chars"),
                ));
            }
            ensure_reply_target_not_blacklisted(policy, &chat_id, input.reply_to_message_id)
                .await?;
            record_gate_check_audit(policy, meta, Some(&chat_id))?;

            execute_rate_limited_send_action(policy, &chat_id, || async {
                policy
                    .backend()
                    .save_draft(&chat_id, &plain, &entities, input.reply_to_message_id)
                    .await
            })
            .await?;

            render_external_result(
                policy,
                "manage_draft",
                &json!({
                    "action": "save",
                    "chat_id": chat_id,
                    "char_count": char_count,
                }),
            )
        }
        DraftActionArg::Clear => {
            if let Some(chat_str) = input.chat.as_deref() {
                let peer = PeerRef::parse(chat_str)?;
                let (meta, chat_id) =
                    authorize_send_without_gate_audit(policy, "manage_draft", &peer).await?;
                record_gate_check_audit(policy, meta, Some(&chat_id))?;
                execute_rate_limited_send_action(policy, &chat_id, || async {
                    policy.backend().clear_drafts(Some(&chat_id)).await
                })
                .await?;
                render_external_result(
                    policy,
                    "manage_draft",
                    &json!({
                        "action": "clear",
                        "chat_id": chat_id,
                    }),
                )
            } else {
                let meta = policy.authorize_tool("manage_draft")?;
                policy.ensure_sending_not_paused()?;
                if policy.effective_whitelist_mode_async().await? == WhitelistMode::Strict {
                    return Err(SecurityError::new(
                        SecurityReason::DestinationMissing,
                        "chat is required to clear a draft in strict whitelist mode",
                    ));
                }
                policy.refresh_self_user_id().await?;
                if !policy.filter().blacklisted_set()?.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::ReadBlacklisted,
                        "global clear_drafts is blocked while read_blacklist is non-empty; specify a target chat",
                    ));
                }
                record_gate_check_audit(policy, meta, None)?;
                execute_rate_limited_send_action(policy, &CanonicalChatId::me(), || async {
                    policy.backend().clear_drafts(None).await
                })
                .await?;
                render_external_result(
                    policy,
                    "manage_draft",
                    &json!({
                        "action": "clear",
                        "all": true,
                    }),
                )
            }
        }
    }
}

/// Handles `delete_messages`, honoring `safe_delete_only`, `scheduled`, and fail-closed auditing.
pub async fn handle_delete_messages<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: DeleteMessagesInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    if input.scheduled == Some(true) {
        let (meta, chat_id) =
            authorize_read_peer_without_gate_audit(policy, "delete_messages", &peer).await?;
        if input.message_ids.is_empty()
            || input.message_ids.len() > 100
            || input.message_ids.iter().any(|&id| id <= 0)
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "message_ids must contain 1..=100 positive message IDs",
            ));
        }

        if policy.config().safe_delete_only {
            let now_ms = Timestamp::now().as_millisecond();
            let window_ms = i64::try_from(policy.config().safe_delete_window_mins)
                .unwrap_or(i64::MAX)
                .saturating_mul(60_000);
            let alias = policy.self_user_alias(&chat_id);
            let mut chat_ids: Vec<&CanonicalChatId> = vec![&chat_id];
            if let Some(ref alias_id) = alias {
                chat_ids.push(alias_id);
            }
            let allowed = policy
                .storage()
                .are_all_messages_within_delete_window_aliases_kind(
                    &chat_ids,
                    &input.message_ids,
                    true,
                    now_ms,
                    window_ms,
                )?;
            if !allowed {
                let err = SecurityError::new(
                    SecurityReason::SafeDeleteViolation,
                    "one or more scheduled message IDs were not sent by gramcp within the safe_delete_only window",
                );
                policy.record_denial_audit("delete_messages", Some(&input.chat), &err);
                return Err(err);
            }
        } else if !policy.filter().blacklisted_set()?.is_empty() {
            let scheduled = policy.backend().get_scheduled_messages(&chat_id).await?;
            let matched: Vec<_> = scheduled
                .into_iter()
                .filter(|m| input.message_ids.contains(&m.id))
                .collect();
            let matched_ids: HashSet<i64> = matched.iter().map(|m| m.id).collect();
            if let Some(missing_id) = input
                .message_ids
                .iter()
                .find(|id| !matched_ids.contains(id))
            {
                let err = SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("scheduled message {missing_id} not found in {chat_id}"),
                );
                policy.record_denial_audit("delete_messages", Some(&input.chat), &err);
                return Err(err);
            }
            for peer_id in collect_message_peer_ids(&matched) {
                policy.ensure_target_migration_checked(peer_id).await?;
            }
            let matched_len = matched.len();
            if policy.filter().filter_messages(matched)?.len() != matched_len {
                let err = SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "cannot delete scheduled message touching a blacklisted peer",
                );
                policy.record_denial_audit("delete_messages", Some(&input.chat), &err);
                return Err(err);
            }
        }

        record_gate_check_audit(policy, meta, Some(&chat_id))?;
        let audit_event = AuditEvent::new("pre_delete", meta.name)
            .with_target_peer(chat_id.as_str())
            .with_high_risk(meta.high_risk)
            .with_details(json!({
                "message_ids": input.message_ids,
                "scheduled": true,
            }));
        policy.storage().record_audit(&audit_event)?;

        let deleted_count = policy
            .backend()
            .delete_scheduled_messages(&chat_id, &input.message_ids)
            .await?;
        policy
            .storage()
            .remove_scheduled_sends(&chat_id, &input.message_ids)?;
        if let Some(alias) = policy.self_user_alias(&chat_id) {
            policy
                .storage()
                .remove_scheduled_sends(&alias, &input.message_ids)?;
        }
        return render_external_result(
            policy,
            "delete_messages",
            &json!({
                "chat": input.chat,
                "requested_ids": input.message_ids,
                "deleted_count": deleted_count,
                "scheduled": true,
            }),
        );
    }

    let deleted_count = policy
        .delete_messages(&peer, &input.message_ids, input.revoke.unwrap_or(true))
        .await?;
    render_external_result(
        policy,
        "delete_messages",
        &json!({
            "chat": input.chat,
            "requested_ids": input.message_ids,
            "deleted_count": deleted_count,
        }),
    )
}

fn collect_message_peer_ids(messages: &[crate::types::Message]) -> Vec<&CanonicalChatId> {
    let mut peers = Vec::new();
    for msg in messages {
        peers.push(&msg.chat_id);
        if let Some(ref sender) = msg.sender_id {
            peers.push(sender);
        }
        if let Some(ref via_bot) = msg.via_bot_id {
            peers.push(via_bot);
        }
        if let Some(ref via_biz) = msg.via_business_bot_id {
            peers.push(via_biz);
        }
        if let Some(ref saved) = msg.saved_peer_id {
            peers.push(saved);
        }
        if let Some(ref fwd) = msg.forward_from {
            if let Some(ref from_chat) = fwd.from_chat_id {
                peers.push(from_chat);
            }
            if let Some(ref saved_from) = fwd.saved_from_peer_id {
                peers.push(saved_from);
            }
            if let Some(ref saved_from_id) = fwd.saved_from_id {
                peers.push(saved_from_id);
            }
        }
        if let Some(ref reply) = msg.reply_to {
            if let Some(ref reply_peer) = reply.reply_to_peer_id {
                peers.push(reply_peer);
            }
            if let Some(ref reply_from) = reply.reply_from_id {
                peers.push(reply_from);
            }
            if let Some(ref reply_saved) = reply.reply_saved_from_peer_id {
                peers.push(reply_saved);
            }
            if let Some(ref reply_saved_id) = reply.reply_saved_from_id {
                peers.push(reply_saved_id);
            }
        }
    }
    peers
}

/// Authorizes a send/callback tool and resolves its destination without writing `gate_check` audit yet.
pub(crate) async fn authorize_send_without_gate_audit<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    tool_name: &str,
    peer: &PeerRef,
) -> Result<(&'static ToolMeta, CanonicalChatId), SecurityError> {
    let meta = policy.authorize_tool(tool_name)?;
    policy.ensure_sending_not_paused()?;
    let chat_id = policy.resolve_and_check_send_destination(peer).await?;
    Ok((meta, chat_id))
}

/// Authorizes a non-send tool and resolves a read-checked peer without writing `gate_check` audit yet.
pub(crate) async fn authorize_read_peer_without_gate_audit<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    tool_name: &str,
    peer: &PeerRef,
) -> Result<(&'static ToolMeta, CanonicalChatId), SecurityError> {
    let meta = policy.authorize_tool(tool_name)?;
    let chat_id = resolve_read_peer_id(policy, peer).await?;
    policy.ensure_target_migration_checked(&chat_id).await?;
    policy.filter().ensure_allowed(&chat_id)?;
    Ok((meta, chat_id))
}

/// Records a fail-closed `gate_check` audit event for non-Read tools after all validations pass.
pub(crate) fn record_gate_check_audit<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    meta: &'static ToolMeta,
    target_peer: Option<&CanonicalChatId>,
) -> Result<(), SecurityError> {
    if meta.tier == ToolTier::Read {
        return Ok(());
    }
    let mut event = AuditEvent::new("gate_check", meta.name).with_high_risk(meta.high_risk);
    if let Some(peer_id) = target_peer {
        event = event.with_target_peer(peer_id.as_str());
    }
    policy.storage().record_audit(&event)?;
    Ok(())
}

/// Verifies `reply_to_message_id` is positive and (when `read_blacklist` is non-empty) does not touch a blacklisted peer.
pub(crate) async fn ensure_reply_target_not_blacklisted<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    chat_id: &CanonicalChatId,
    reply_to_message_id: Option<i64>,
) -> Result<(), SecurityError> {
    let Some(reply_id) = reply_to_message_id else {
        return Ok(());
    };
    if reply_id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "reply_to_message_id must be positive",
        ));
    }
    policy.refresh_self_user_id().await?;
    if policy.filter().blacklisted_set()?.is_empty() {
        return Ok(());
    }
    let msg = match policy.backend().get_message_meta(chat_id, reply_id).await {
        Ok(m) => m,
        Err(err) if err.reason == SecurityReason::InvalidInput => {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("reply_to_message_id {reply_id} not found in {chat_id}"),
            ));
        }
        Err(err) => return Err(err),
    };
    for peer_id in collect_message_peer_ids(std::slice::from_ref(&msg)) {
        policy.ensure_target_migration_checked(peer_id).await?;
    }
    if msg.id != reply_id || policy.filter().filter_messages(vec![msg])?.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::ReadBlacklisted,
            "replied-to message touches a blacklisted peer",
        ));
    }
    Ok(())
}

fn validate_schedule_date<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    schedule_date: i32,
) -> Result<i32, SecurityError> {
    let now_secs = Timestamp::now().as_second();
    if schedule_date <= 0 || i64::from(schedule_date) <= now_secs {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "schedule_date must be a positive future Unix timestamp",
        ));
    }
    let horizon_days = policy.config().max_schedule_horizon_days;
    let horizon_secs = i64::try_from(horizon_days)
        .unwrap_or(i64::MAX)
        .saturating_mul(86_400);
    if i64::from(schedule_date) > now_secs.saturating_add(horizon_secs) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "schedule_date is beyond the allowed horizon of {horizon_days} day(s) (max_schedule_horizon_days)"
            ),
        ));
    }
    Ok(schedule_date)
}

/// Scheduling mode and message count of an audited send, used for rate-limit and pending tracking.
#[derive(Debug, Clone, Copy)]
struct SendKind {
    schedule_date: Option<i32>,
    units: u32,
}

async fn execute_audited_rate_limited_send<B, F, Fut>(
    policy: &PolicyEngine<B>,
    tool_name: &str,
    target_label: &str,
    chat_id: &CanonicalChatId,
    kind: SendKind,
    details: serde_json::Value,
    op: F,
) -> Result<(Vec<i64>, i64), SecurityError>
where
    B: TelegramBackend,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<i64>, SecurityError>>,
{
    let SendKind {
        schedule_date,
        units,
    } = kind;
    let scheduled = schedule_date.is_some();
    let now_ms = Timestamp::now().as_millisecond();
    let mut permit = match policy.rate_limiter().reserve_at(chat_id, now_ms, units) {
        Ok(p) => p,
        Err(err) => {
            policy.record_denial_audit(tool_name, Some(target_label), &err);
            return Err(err);
        }
    };
    let high_risk = crate::tools::find_tool(tool_name).is_some_and(|meta| meta.high_risk);
    let audit_event = AuditEvent::new("pre_send", tool_name)
        .with_target_peer(chat_id.as_str())
        .with_high_risk(high_risk)
        .with_details(details);
    if let Err(err) = policy.storage().record_audit(&audit_event) {
        let _ = permit.rollback();
        return Err(err);
    }
    permit.disarm_drop_rollback();
    match op().await {
        Ok(msg_ids) => {
            permit.commit()?;
            for msg_id in &msg_ids {
                policy
                    .storage()
                    .record_sent_message_kind(chat_id, *msg_id, now_ms, scheduled)?;
                if let Some(date) = schedule_date {
                    policy.storage().record_scheduled_send(
                        chat_id,
                        *msg_id,
                        i64::from(date).saturating_mul(1000),
                        now_ms,
                    )?;
                }
            }
            Ok((msg_ids, now_ms))
        }
        Err(err) => {
            let _ = permit.rollback();
            policy.record_denial_audit(tool_name, Some(target_label), &err);
            Err(err)
        }
    }
}

/// Number of outgoing messages a media request produces (one per album item, otherwise one).
fn media_send_units(req: &ExtendedMediaSend) -> u32 {
    match &req.payload {
        ExtendedMediaPayload::Album { file_paths, .. } => {
            u32::try_from(file_paths.len()).unwrap_or(u32::MAX).max(1)
        }
        _ => 1,
    }
}

fn build_extended_media_send<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    input: &SendMediaInput,
    parse_mode: ParseMode,
    schedule_date: Option<i32>,
) -> Result<(ExtendedMediaSend, bool, &'static str), SecurityError> {
    let signature = policy.effective_signature()?;
    let has_sticker_args = input.sticker_doc_id.is_some()
        || input.sticker_access_hash.is_some()
        || input.sticker_file_reference_b64.is_some();

    if input.file_paths.is_some() || input.media_mode == Some(SendMediaMode::Album) {
        if input.file_path.is_some() || has_sticker_args || input.duration_secs.is_some() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "album mode accepts file_paths only and cannot combine with file_path, sticker fields, or duration_secs",
            ));
        }
        let item_mode = match input.media_mode.unwrap_or(SendMediaMode::Album) {
            SendMediaMode::Album | SendMediaMode::Auto => SendMediaMode::Album,
            SendMediaMode::Photo => SendMediaMode::Photo,
            SendMediaMode::Document => SendMediaMode::Document,
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "album file_paths only supports album, auto, photo, or document media_mode",
                ));
            }
        };
        let raw_paths = input.file_paths.as_ref().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "file_paths (2..=10 items) is required for album mode",
            )
        })?;
        if !(2..=10).contains(&raw_paths.len()) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "album file_paths must contain between 2 and 10 items",
            ));
        }
        let mut safe_paths: Vec<PathBuf> = Vec::with_capacity(raw_paths.len());
        for raw in raw_paths {
            safe_paths.push(policy.paths().validate_outbox_read_with_max_bytes(
                Path::new(raw),
                policy.config().media_max_bytes,
            )?);
        }
        let formatted = prepare_outgoing_text(
            input.caption.as_deref().unwrap_or(""),
            parse_mode,
            &signature,
            MessageTargetKind::Caption,
        )?;
        let caption = (!formatted.text.is_empty()).then_some(formatted.text);
        return Ok((
            ExtendedMediaSend {
                payload: ExtendedMediaPayload::Album {
                    file_paths: safe_paths,
                    item_mode,
                },
                caption,
                entities: formatted.entities,
                reply_to_message_id: input.reply_to_message_id,
                schedule_date,
            },
            formatted.signature_applied,
            "album",
        ));
    }

    if input.media_mode == Some(SendMediaMode::Sticker) {
        if input.file_path.is_some() || input.duration_secs.is_some() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "sticker mode cannot combine with file_path or duration_secs",
            ));
        }
        let doc_id = input.sticker_doc_id.filter(|&id| id != 0).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "non-zero sticker_doc_id is required for sticker mode",
            )
        })?;
        let access_hash = input.sticker_access_hash.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "sticker_access_hash is required for sticker mode",
            )
        })?;
        let ref_b64 = input
            .sticker_file_reference_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "sticker_file_reference_b64 is required for sticker mode",
                )
            })?;
        let file_reference = base64::engine::general_purpose::STANDARD
            .decode(ref_b64)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("invalid base64 in sticker_file_reference_b64: {err}"),
                )
            })?;
        let (caption, entities, signature_applied) = if let Some(cap) = input.caption.as_deref() {
            let formatted =
                prepare_outgoing_text(cap, parse_mode, &signature, MessageTargetKind::Caption)?;
            (
                (!formatted.text.is_empty()).then_some(formatted.text),
                formatted.entities,
                formatted.signature_applied,
            )
        } else {
            (None, Vec::new(), false)
        };
        return Ok((
            ExtendedMediaSend {
                payload: ExtendedMediaPayload::Sticker {
                    doc_id,
                    access_hash,
                    file_reference,
                },
                caption,
                entities,
                reply_to_message_id: input.reply_to_message_id,
                schedule_date,
            },
            signature_applied,
            "sticker",
        ));
    }

    if has_sticker_args {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "sticker_* fields are only valid when media_mode is 'sticker'",
        ));
    }
    let mode = input.media_mode.unwrap_or(SendMediaMode::Auto);
    if let Some(dur) = input.duration_secs {
        if dur < 0 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "duration_secs cannot be negative",
            ));
        }
        if !matches!(mode, SendMediaMode::Voice | SendMediaMode::VideoNote) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "duration_secs is only valid for voice or video_note media_mode",
            ));
        }
    }
    let raw_path = input
        .file_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "file_path is required for single-media send",
            )
        })?;
    let safe_path = policy.paths().validate_outbox_read_with_max_bytes(
        Path::new(raw_path),
        policy.config().media_max_bytes,
    )?;
    let formatted = prepare_outgoing_text(
        input.caption.as_deref().unwrap_or(""),
        parse_mode,
        &signature,
        MessageTargetKind::Caption,
    )?;
    let caption = (!formatted.text.is_empty()).then_some(formatted.text);
    let label = match mode {
        SendMediaMode::Auto => "auto",
        SendMediaMode::Photo => "photo",
        SendMediaMode::Document => "document",
        SendMediaMode::Voice => "voice",
        SendMediaMode::VideoNote => "video_note",
        SendMediaMode::Sticker => "sticker",
        SendMediaMode::Album => "album",
    };

    Ok((
        ExtendedMediaSend {
            payload: ExtendedMediaPayload::Single {
                file_path: safe_path,
                mode,
                duration_secs: input.duration_secs,
            },
            caption,
            entities: formatted.entities,
            reply_to_message_id: input.reply_to_message_id,
            schedule_date,
        },
        formatted.signature_applied,
        label,
    ))
}

fn build_structured_message(
    input: &SendStructuredInput,
) -> Result<StructuredMessage, SecurityError> {
    match input.kind {
        StructuredKindArg::Poll => {
            let question = req_str(input.question.as_deref(), "question")?;
            let options = input.options.clone().unwrap_or_default();
            if options.len() < 2
                || options.len() > 10
                || options.iter().any(|o| o.trim().is_empty())
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "poll requires between 2 and 10 non-empty options",
                ));
            }
            let mut seen_options = HashSet::with_capacity(options.len());
            if options.iter().any(|o| !seen_options.insert(o.trim())) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "poll options must be unique",
                ));
            }
            let multiple_choice = input.multiple_choice.unwrap_or(false);
            let quiz = input.quiz.unwrap_or(false);
            if quiz && multiple_choice {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "quiz polls cannot enable multiple_choice",
                ));
            }
            if quiz && input.correct_option_index.is_none() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "correct_option_index is required when quiz is true",
                ));
            }
            if !quiz && input.correct_option_index.is_some() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "correct_option_index is only valid when quiz is true",
                ));
            }
            if quiz
                && let Some(idx) = input.correct_option_index
                && idx >= options.len()
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "correct_option_index {idx} is out of range for {} options",
                        options.len()
                    ),
                ));
            }
            Ok(StructuredMessage::Poll {
                question,
                options,
                multiple_choice,
                quiz,
                public_voters: input.public_voters.unwrap_or(false),
                correct_option_index: input.correct_option_index,
            })
        }
        StructuredKindArg::Dice => {
            let emoticon = req_str(input.emoticon.as_deref(), "emoticon")?;
            Ok(StructuredMessage::Dice { emoticon })
        }
        StructuredKindArg::Location => {
            let (latitude, longitude) = validate_coords(input.latitude, input.longitude)?;
            Ok(StructuredMessage::Location {
                latitude,
                longitude,
            })
        }
        StructuredKindArg::Contact => {
            let phone_number = req_str(input.phone_number.as_deref(), "phone_number")?;
            let first_name = req_str(input.first_name.as_deref(), "first_name")?;
            Ok(StructuredMessage::Contact {
                phone_number,
                first_name,
                last_name: input.last_name.clone(),
            })
        }
        StructuredKindArg::Venue => {
            let (latitude, longitude) = validate_coords(input.latitude, input.longitude)?;
            let title = req_str(input.title.as_deref(), "title")?;
            let address = req_str(input.address.as_deref(), "address")?;
            Ok(StructuredMessage::Venue {
                latitude,
                longitude,
                title,
                address,
                provider: input.provider.clone(),
                venue_id: input.venue_id.clone(),
            })
        }
    }
}

fn req_str(val: Option<&str>, field: &str) -> Result<String, SecurityError> {
    match val {
        Some(s) if !s.trim().is_empty() => Ok(s.to_string()),
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{field} is required and cannot be empty"),
        )),
    }
}

fn validate_coords(lat: Option<f64>, lon: Option<f64>) -> Result<(f64, f64), SecurityError> {
    let latitude = lat
        .ok_or_else(|| SecurityError::new(SecurityReason::InvalidInput, "latitude is required"))?;
    let longitude = lon
        .ok_or_else(|| SecurityError::new(SecurityReason::InvalidInput, "longitude is required"))?;
    if !latitude.is_finite() || !(-90.0..=90.0).contains(&latitude) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "latitude must be between -90.0 and 90.0",
        ));
    }
    if !longitude.is_finite() || !(-180.0..=180.0).contains(&longitude) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "longitude must be between -180.0 and 180.0",
        ));
    }
    Ok((latitude, longitude))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine;
    use jiff::Timestamp;
    use serde_json::json;

    use super::handle_delete_messages;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{CanonicalChatId, PresetId};

    #[tokio::test]
    async fn scheduled_delete_via_me_cleans_up_self_user_id_alias_row() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Admin))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        let self_uid = CanonicalChatId::parse("777001").unwrap();
        backend.set_self_user_id(Some(self_uid.clone()));
        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            safe_delete_only: true,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), backend);

        let now_ms = Timestamp::now().as_millisecond();
        storage
            .record_sent_message_kind(&self_uid, 42, now_ms, true)
            .unwrap();
        storage
            .record_scheduled_send(&self_uid, 42, now_ms + 3_600_000, now_ms)
            .unwrap();

        let args = json!({
            "chat": "me",
            "message_ids": [42],
            "scheduled": true
        })
        .as_object()
        .cloned();
        handle_delete_messages(&policy, args).await.unwrap();

        assert!(
            storage
                .list_pending_scheduled_sends(now_ms)
                .unwrap()
                .is_empty(),
            "scheduled_sends entry stored under self_user_id must be removed when deleting via 'me'"
        );
    }

    fn test_message(
        id: i64,
        chat_id: &CanonicalChatId,
        sender_id: Option<CanonicalChatId>,
        forward_from_chat: Option<CanonicalChatId>,
        text: &str,
    ) -> crate::types::Message {
        crate::types::Message {
            id,
            chat_id: chat_id.clone(),
            sender_id,
            sender_name: Some("User".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000,
            text: text.to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: forward_from_chat.map(|from_chat| crate::types::ForwardInfo {
                from_chat_id: Some(from_chat),
                from_name: Some("Fwd".to_string()),
                from_message_id: Some(1),
                date_ts: Some(1_700_000_000),
                saved_from_peer_id: None,
                saved_from_id: None,
            }),
            media: None,
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        }
    }

    #[tokio::test]
    async fn delete_messages_unsafe_mode_enforces_read_blacklist_and_migration_checks() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        let chat_id = CanonicalChatId::parse("1001").unwrap();
        let blocked_user = CanonicalChatId::parse("9009").unwrap();
        let old_group = CanonicalChatId::parse("-2001").unwrap();
        let new_supergroup = CanonicalChatId::parse("-1001234567890").unwrap();

        storage
            .add_blacklisted_chat(&blocked_user, Some("Blocked"), 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&old_group, Some("OldGroup"), 1_000)
            .unwrap();
        backend.set_chat_migration(&old_group, &new_supergroup);

        backend.push_message(test_message(
            10,
            &chat_id,
            Some(blocked_user.clone()),
            None,
            "blacklisted sender",
        ));
        backend.push_message(test_message(
            11,
            &chat_id,
            Some(chat_id.clone()),
            Some(new_supergroup.clone()),
            "forwarded from migrated blacklisted group",
        ));
        backend.push_message(test_message(
            12,
            &chat_id,
            Some(chat_id.clone()),
            None,
            "clean message",
        ));

        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            safe_delete_only: false,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));

        let err_sender = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [10] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_sender.reason,
            crate::types::SecurityReason::ReadBlacklisted
        );

        let err_migrated = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [11] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_migrated.reason,
            crate::types::SecurityReason::ReadBlacklisted
        );

        let err_missing = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [999] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_missing.reason,
            crate::types::SecurityReason::InvalidInput
        );

        assert!(backend.deleted_message_ids(&chat_id).is_empty());

        let ok = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [12] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let payload = ok.structured_content.as_ref().unwrap();
        assert_eq!(payload["payload"]["deleted_count"], 1);
    }

    #[tokio::test]
    async fn scheduled_delete_unsafe_mode_enforces_read_blacklist_and_migration_checks() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        let chat_id = CanonicalChatId::parse("1001").unwrap();
        let blocked_user = CanonicalChatId::parse("9009").unwrap();
        let old_group = CanonicalChatId::parse("-2001").unwrap();
        let new_supergroup = CanonicalChatId::parse("-1001234567890").unwrap();

        storage
            .add_blacklisted_chat(&blocked_user, Some("Blocked"), 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&old_group, Some("OldGroup"), 1_000)
            .unwrap();
        backend.set_chat_migration(&old_group, &new_supergroup);

        backend.set_scheduled_messages(
            &chat_id,
            vec![
                test_message(20, &chat_id, Some(blocked_user), None, "sched blacklisted"),
                test_message(
                    21,
                    &chat_id,
                    Some(chat_id.clone()),
                    Some(new_supergroup),
                    "sched migrated fwd",
                ),
                test_message(22, &chat_id, Some(chat_id.clone()), None, "sched clean"),
            ],
        );

        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            safe_delete_only: false,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));

        let err_sender = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [20], "scheduled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_sender.reason,
            crate::types::SecurityReason::ReadBlacklisted
        );

        let err_migrated = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [21], "scheduled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_migrated.reason,
            crate::types::SecurityReason::ReadBlacklisted
        );

        let err_missing = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [999], "scheduled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_missing.reason,
            crate::types::SecurityReason::InvalidInput
        );

        assert!(backend.deleted_scheduled_ids(&chat_id).is_empty());

        let ok = handle_delete_messages(
            &policy,
            json!({ "chat": "1001", "message_ids": [22], "scheduled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let payload = ok.structured_content.as_ref().unwrap();
        assert_eq!(payload["payload"]["deleted_count"], 1);
    }

    #[tokio::test]
    async fn get_stickers_output_roundtrips_into_send_media_sticker_mode() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        let alice = CanonicalChatId::parse("1001").unwrap();
        backend.upsert_dialog(crate::types::Dialog {
            chat_id: alice.clone(),
            kind: crate::types::PeerKind::User,
            title: "Alice".to_string(),
            username: Some("alice".to_string()),
            unread_count: 0,
            unread_mark: false,
            last_message_ts: None,
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        });
        let sticker = crate::types::StickerItemInfo {
            id: 555001,
            access_hash: -8899776655,
            file_reference_b64: base64::engine::general_purpose::STANDARD.encode(b"live-ref-bytes"),
            alt: "🔥".to_string(),
            mime_type: "image/webp".to_string(),
        };
        backend.set_sticker_sets(
            vec![crate::types::StickerSetDetail {
                set: crate::types::StickerSetSummary {
                    id: 77,
                    short_name: "fire_pack".to_string(),
                    title: "Fire".to_string(),
                    count: 1,
                    animated: false,
                    video: false,
                    emojis: false,
                },
                stickers: vec![sticker.clone()],
            }],
            vec![sticker],
        );

        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));

        let stickers_res = crate::tools::handlers::stickers_boosts_calls::handle_get_stickers(
            &policy,
            json!({ "mode": "set", "short_name": "fire_pack" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let stickers_json = stickers_res.structured_content.as_ref().unwrap();
        let first = &stickers_json["payload"]["stickers"][0];

        let send_res = super::handle_send_media(
            &policy,
            json!({
                "to": "@alice",
                "media_mode": "sticker",
                "sticker_doc_id": first["id"],
                "sticker_access_hash": first["access_hash"],
                "sticker_file_reference_b64": first["file_reference_b64"],
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        let send_json = send_res.structured_content.as_ref().unwrap();
        assert_eq!(
            send_json["payload"]["message_ids"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let records = backend.media_send_records_snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sticker_doc_id, Some(555001));
    }
}
