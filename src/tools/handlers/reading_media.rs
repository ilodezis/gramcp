use std::collections::HashSet;
use std::path::Path;

use base64::Engine;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::collapse_signature;
use crate::config::SignatureConfig;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    EXTERNAL_DATA_DISCLAIMER, check_gate_and_resolve_peer, clamp_limit,
    ensure_message_not_blacklisted, execute_rate_limited_send_action, parse_args,
    render_external_result, resolve_read_peer_id, sanitize_reply_quotes,
};
use crate::tools::handlers::parity_read::{
    handle_get_message_meta_extended, handle_get_profile_photo,
};
use crate::tools::handlers::sending_editing::record_gate_check_audit;
use crate::types::{
    BusinessQuery, BusinessQueryResult, CanonicalChatId, DownloadedMedia, FactCheckInfo,
    ForwardInfo, MediaKind, MediaMeta, Message, MessageButton, MessageEntity, PeerKind, PeerRef,
    ReactionCount, ReplyInfo, SecurityError, SecurityReason,
};
use crate::types_parity_read::{ProfilePhotoSize, ReadMessagesFilter, ReadMessagesScope};

/// Schema-friendly media kind filter for `read_messages`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MediaKindArg {
    Photo,
    Video,
    Document,
    Audio,
    Voice,
    Sticker,
    Animation,
    Other,
}

impl From<MediaKindArg> for MediaKind {
    fn from(value: MediaKindArg) -> Self {
        match value {
            MediaKindArg::Photo => Self::Photo,
            MediaKindArg::Video => Self::Video,
            MediaKindArg::Document => Self::Document,
            MediaKindArg::Audio => Self::Audio,
            MediaKindArg::Voice => Self::Voice,
            MediaKindArg::Sticker => Self::Sticker,
            MediaKindArg::Animation => Self::Animation,
            MediaKindArg::Other => Self::Other,
        }
    }
}

/// Input parameters for 7-in-1 `read_messages`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadMessagesInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
    /// Maximum number of messages to return (1..=200, default 20).
    pub limit: Option<usize>,
    /// Return messages strictly older than this message ID.
    pub offset_id: Option<i64>,
    /// Minimum inclusive message ID filter.
    pub min_id: Option<i64>,
    /// Maximum inclusive message ID filter.
    pub max_id: Option<i64>,
    /// Fetch specific message IDs within the chat.
    pub message_ids: Option<Vec<i64>>,
    /// Filter messages by sender (canonical ID, `@username`, or `"me"`).
    pub sender: Option<String>,
    /// Filter messages by whether they contain media attachments.
    pub has_media: Option<bool>,
    /// Filter messages by media attachment kind.
    pub media_kind: Option<MediaKindArg>,
    /// Filter messages replying to a specific message ID.
    pub reply_to_message_id: Option<i64>,
    /// Server-side reply thread or forum topic root message ID (`messages.getReplies`).
    pub thread_id: Option<i64>,
    /// Alias for `thread_id` (forum topic root message ID; must match if both are provided).
    pub topic_id: Option<i64>,
    /// Server-side message filter (`"all"` default, `"unread_mentions"`, or `"unread_reactions"`).
    pub filter: Option<ReadMessagesFilter>,
    /// Collapse trailing AI attribution signatures into `[via AI]` (default `true`).
    pub collapse_signatures: Option<bool>,
}

/// Input parameters for `search_messages`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchMessagesInput {
    /// Optional target chat reference; searches across allowed dialogs when omitted.
    pub chat: Option<String>,
    /// Text substring query.
    pub query: String,
    /// Maximum number of matching messages (1..=200, default 20).
    pub limit: Option<usize>,
    /// Collapse trailing AI attribution signatures into `[via AI]` (default `true`).
    pub collapse_signatures: Option<bool>,
}

/// Inspection mode for `get_message_meta`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GetMessageMetaMode {
    #[default]
    Summary,
    Link,
    ReadParticipants,
    OutboxReadDate,
    Reactions,
    FactCheck,
    Discussion,
}

/// Input parameters for `get_message_meta`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetMessageMetaInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
    /// Message ID within the chat.
    pub message_id: i64,
    /// Inspection mode (`"summary"` default, `"link"`, `"read_participants"`, `"outbox_read_date"`, `"reactions"`, `"fact_check"`, or `"discussion"`).
    pub mode: Option<GetMessageMetaMode>,
    /// Export link covering the whole album when `mode = "link"` (default `false`).
    pub grouped: Option<bool>,
    /// Export link pointing to the comment thread when `mode = "link"` (default `false`).
    pub thread: Option<bool>,
    /// Optional reaction emoji, `"custom:<doc_id>"`, or `"paid"` filter when `mode = "reactions"`.
    pub reaction: Option<String>,
    /// Pagination offset returned by an earlier `mode = "reactions"` call.
    pub offset: Option<String>,
    /// Maximum reaction entries to return when `mode = "reactions"` (1..=100, default 50).
    pub limit: Option<usize>,
}

/// Input parameters for `get_media`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetMediaInput {
    /// Target chat reference (canonical ID, `@username`, or `"me"`).
    pub chat: String,
    /// Message ID carrying the media attachment (required unless `profile_photo` is `true`).
    pub message_id: Option<i64>,
    /// Download the peer's current profile or chat photo instead of message media (`default false`).
    pub profile_photo: Option<bool>,
    /// Profile photo resolution (`"big"` default or `"small"`, valid only with `profile_photo = true`).
    pub size: Option<ProfilePhotoSize>,
    /// Optional relative or sandboxed destination path inside `inbox_dir`.
    /// When omitted, returns media bytes in memory (`ImageContent` for images) without touching disk.
    pub save_path: Option<String>,
}

/// Input parameters for `get_web_preview`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetWebPreviewInput {
    /// HTTP/HTTPS URL to resolve via Telegram web preview.
    pub url: String,
}

/// Serialized message representation with `fwd_from`, `reply_to`, `reactions`, `buttons`, `fact_check`, and collapsed AI signatures.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MessageView {
    id: i64,
    chat_id: CanonicalChatId,
    sender_id: Option<CanonicalChatId>,
    sender_name: Option<String>,
    date_ts: i64,
    text: String,
    entities: Vec<MessageEntity>,
    reply_to: Option<ReplyInfo>,
    fwd_from: Option<ForwardInfo>,
    media: Option<MediaMeta>,
    reactions: Vec<ReactionCount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    buttons: Vec<Vec<MessageButton>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fact_check: Option<FactCheckInfo>,
    outgoing: bool,
    edited_ts: Option<i64>,
}

pub(crate) fn to_message_view(msg: Message, sig: &SignatureConfig, collapse: bool) -> MessageView {
    let text = if collapse {
        collapse_signature(&msg.text, &sig.text, &sig.collapse_label)
    } else {
        msg.text
    };
    MessageView {
        id: msg.id,
        chat_id: msg.chat_id,
        sender_id: msg.sender_id,
        sender_name: msg.sender_name,
        date_ts: msg.date_ts,
        text,
        entities: msg.entities,
        reply_to: msg.reply_to,
        fwd_from: msg.forward_from,
        media: msg.media,
        reactions: msg.reactions,
        buttons: msg.buttons,
        fact_check: msg.fact_check,
        outgoing: msg.outgoing,
        edited_ts: msg.edited_ts,
    }
}

/// Handles 7-in-1 `read_messages`.
pub async fn handle_read_messages<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ReadMessagesInput = parse_args(arguments)?;
    let thread_id = match (input.thread_id, input.topic_id) {
        (Some(t), Some(top)) if t != top => {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "thread_id and topic_id must match when both are provided",
            ));
        }
        (Some(t), _) | (None, Some(t)) => {
            if t <= 0 || i32::try_from(t).is_err() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("thread_id/topic_id must be a positive 32-bit Telegram ID: {t}"),
                ));
            }
            Some(t)
        }
        (None, None) => None,
    };
    let filter = input.filter.unwrap_or_default();

    let peer = PeerRef::parse(&input.chat)?;
    let limit = clamp_limit(input.limit, 20, 200);
    let collapse = input.collapse_signatures.unwrap_or(true);

    for (field, val) in [
        ("offset_id", input.offset_id),
        ("min_id", input.min_id),
        ("max_id", input.max_id),
        ("reply_to_message_id", input.reply_to_message_id),
    ] {
        if let Some(id) = val
            && (id <= 0 || i32::try_from(id).is_err())
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("{field} must be a positive 32-bit Telegram ID: {id}"),
            ));
        }
    }
    if let Some(ref requested_ids) = input.message_ids {
        if requested_ids.is_empty() || requested_ids.len() > 100 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "message_ids must contain 1..=100 IDs",
            ));
        }
        for &id in requested_ids {
            if id <= 0 || i32::try_from(id).is_err() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message_id must be a positive 32-bit Telegram ID: {id}"),
                ));
            }
        }
    }

    let sender_filter_id = match input.sender.as_deref() {
        Some(raw) => {
            let sender_peer = PeerRef::parse(raw)?;
            Some(resolve_read_peer_id(policy, &sender_peer).await?)
        }
        None => None,
    };

    let mut messages = if thread_id.is_some() || filter != ReadMessagesFilter::All {
        let chat_id = check_gate_and_resolve_peer(policy, "read_messages", &peer).await?;
        let has_local_filters = input.message_ids.is_some()
            || sender_filter_id.is_some()
            || input.has_media.is_some()
            || input.media_kind.is_some()
            || input.reply_to_message_id.is_some();
        let fetch_limit = if has_local_filters {
            200.max(limit)
        } else {
            limit
        };
        let scope = ReadMessagesScope {
            thread_id,
            filter,
            limit: fetch_limit,
            offset_id: input.offset_id,
            min_id: input.min_id,
            max_id: input.max_id,
        };
        let raw = policy
            .backend()
            .read_messages_scoped(&chat_id, &scope)
            .await?;
        let mut filtered = policy.filter().filter_messages(raw)?;
        if let Some(ref requested_ids) = input.message_ids {
            let wanted: HashSet<i64> = requested_ids.iter().copied().collect();
            filtered.retain(|m| wanted.contains(&m.id));
            filtered.sort_by_key(|m| std::cmp::Reverse(m.id));
        }
        filtered
    } else if let Some(ref requested_ids) = input.message_ids
        && input.offset_id.is_none()
    {
        let chat_id = check_gate_and_resolve_peer(policy, "read_messages", &peer).await?;
        let mut unique_ids = Vec::with_capacity(requested_ids.len());
        let mut seen = HashSet::with_capacity(requested_ids.len());
        for &id in requested_ids {
            if seen.insert(id) {
                unique_ids.push(id);
            }
        }
        let raw = if unique_ids.is_empty() {
            Vec::new()
        } else {
            policy
                .backend()
                .get_messages_by_id(&chat_id, &unique_ids)
                .await?
        };
        let mut filtered = policy.filter().filter_messages(raw)?;
        filtered.retain(|m| seen.contains(&m.id));
        filtered.sort_by_key(|m| std::cmp::Reverse(m.id));
        filtered
    } else {
        let has_filters = input.min_id.is_some()
            || input.max_id.is_some()
            || input.message_ids.is_some()
            || sender_filter_id.is_some()
            || input.has_media.is_some()
            || input.media_kind.is_some()
            || input.reply_to_message_id.is_some();

        let fetch_limit = if has_filters { 200.max(limit) } else { limit };
        let mut messages = policy
            .read_messages(&peer, fetch_limit, input.offset_id)
            .await?;

        if let Some(ref requested_ids) = input.message_ids {
            let wanted: HashSet<i64> = requested_ids.iter().copied().collect();
            messages.retain(|m| wanted.contains(&m.id));
            messages.sort_by_key(|m| std::cmp::Reverse(m.id));
        }
        messages
    };

    if let Some(min_id) = input.min_id {
        messages.retain(|m| m.id >= min_id);
    }
    if let Some(max_id) = input.max_id {
        messages.retain(|m| m.id <= max_id);
    }
    if let Some(ref sender_id) = sender_filter_id {
        let alias = policy.self_user_alias(sender_id);
        messages.retain(|m| {
            m.sender_id
                .as_ref()
                .is_some_and(|s| s == sender_id || alias.as_ref() == Some(s))
        });
    }
    if let Some(has_media) = input.has_media {
        messages.retain(|m| m.media.is_some() == has_media);
    }
    if let Some(kind_arg) = input.media_kind {
        let kind: MediaKind = kind_arg.into();
        messages.retain(|m| m.media.as_ref().is_some_and(|media| media.kind == kind));
    }
    if let Some(reply_id) = input.reply_to_message_id {
        messages.retain(|m| {
            m.reply_to
                .as_ref()
                .is_some_and(|reply| reply.reply_to_message_id == reply_id)
        });
    }

    messages.truncate(limit);
    sanitize_reply_quotes(policy, &mut messages).await?;
    let sig = policy.effective_signature()?;
    let views: Vec<MessageView> = messages
        .into_iter()
        .map(|m| to_message_view(m, &sig, collapse))
        .collect();
    render_external_result(policy, "read_messages", &views)
}

/// Handles `search_messages`.
pub async fn handle_search_messages<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SearchMessagesInput = parse_args(arguments)?;
    if input.query.trim().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "search query cannot be empty",
        ));
    }
    let peer = input.chat.as_deref().map(PeerRef::parse).transpose()?;
    let limit = clamp_limit(input.limit, 20, 200);
    let collapse = input.collapse_signatures.unwrap_or(true);

    let mut messages = policy
        .search_messages(peer.as_ref(), &input.query, limit)
        .await?;
    sanitize_reply_quotes(policy, &mut messages).await?;
    let sig = policy.effective_signature()?;
    let views: Vec<MessageView> = messages
        .into_iter()
        .map(|m| to_message_view(m, &sig, collapse))
        .collect();
    render_external_result(policy, "search_messages", &views)
}

/// Handles `get_message_meta`, ensuring blacklisted senders/forward sources are refused fail-closed.
pub async fn handle_get_message_meta<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetMessageMetaInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "get_message_meta", &peer).await?;
    let mode = input.mode.unwrap_or_default();
    if mode != GetMessageMetaMode::Summary {
        return handle_get_message_meta_extended(policy, chat_id, input).await;
    }

    let msg = policy
        .backend()
        .get_message_meta(&chat_id, input.message_id)
        .await?;
    let mut filtered = policy.filter().filter_messages(vec![msg])?;
    if filtered.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::ReadBlacklisted,
            "message touches a blacklisted peer",
        ));
    }
    sanitize_reply_quotes(policy, &mut filtered).await?;
    let visible = filtered.pop().ok_or_else(|| {
        SecurityError::new(
            SecurityReason::ReadBlacklisted,
            "message touches a blacklisted peer",
        )
    })?;
    let sig = policy.effective_signature()?;
    let view = to_message_view(visible, &sig, true);
    render_external_result(policy, "get_message_meta", &view)
}

/// Handles `get_media`, returning MCP `ImageContent` in RAM by default or saving to `inbox_dir` only when requested.
pub async fn handle_get_media<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetMediaInput = parse_args(arguments)?;
    let want_profile_photo = input.profile_photo.unwrap_or(false);
    match (want_profile_photo, input.message_id) {
        (true, Some(_)) => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "cannot specify both message_id and profile_photo = true",
        )),
        (false, None) => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "either message_id or profile_photo = true is required",
        )),
        (false, Some(_)) if input.size.is_some() => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "size is only valid when profile_photo = true",
        )),
        (true, None) => handle_get_profile_photo(policy, input).await,
        (false, Some(message_id)) => {
            let peer = PeerRef::parse(&input.chat)?;
            let chat_id = check_gate_and_resolve_peer(policy, "get_media", &peer).await?;
            ensure_message_not_blacklisted(policy, &chat_id, message_id).await?;

            if let Some(save_path) = input.save_path.as_deref() {
                let resolved_peer = PeerRef::Id(chat_id.clone());
                let saved = policy
                    .download_media(&resolved_peer, message_id, Path::new(save_path))
                    .await?;
                return render_external_result(
                    policy,
                    "get_media",
                    &json!({
                        "chat_id": chat_id,
                        "message_id": message_id,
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
                .download_media_bytes(&chat_id, message_id, max_bytes)
                .await
            {
                Ok(media) => media,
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
                "message_id": message_id,
                "mime_type": media.mime_type,
                "file_name": media.file_name,
                "size_bytes": media.bytes.len(),
                "in_memory": true,
            });
            render_in_memory_media_result(policy, media, meta_payload, max_bytes)
        }
    }
}

pub(crate) fn render_in_memory_media_result<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    media: DownloadedMedia,
    meta_payload: serde_json::Value,
    max_bytes: u64,
) -> Result<CallToolResult, SecurityError> {
    if media.bytes.len() as u64 > max_bytes {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            format!(
                "in-memory media size {} bytes exceeds limit ({max_bytes} bytes); provide save_path to download larger files directly to inbox_dir",
                media.bytes.len()
            ),
        ));
    }

    let b64 = base64::engine::general_purpose::STANDARD.encode(&media.bytes);
    let meta_envelope = policy.render_tool_output("get_media", &meta_payload)?;

    if media.mime_type.starts_with("image/") {
        let mut result = CallToolResult::success(vec![
            ContentBlock::image(b64, media.mime_type),
            ContentBlock::text(meta_envelope.to_string()),
            ContentBlock::text(EXTERNAL_DATA_DISCLAIMER),
        ]);
        result.structured_content = Some(meta_envelope);
        return Ok(result);
    }

    if media.mime_type.starts_with("audio/") {
        let mut result = CallToolResult::success(vec![
            ContentBlock::audio(b64, media.mime_type),
            ContentBlock::text(meta_envelope.to_string()),
            ContentBlock::text(EXTERNAL_DATA_DISCLAIMER),
        ]);
        result.structured_content = Some(meta_envelope);
        return Ok(result);
    }

    let mut full_payload = meta_payload;
    if let Some(obj) = full_payload.as_object_mut() {
        obj.insert("data_base64".to_string(), serde_json::Value::String(b64));
    }
    render_external_result(policy, "get_media", &full_payload)
}

/// Handles `get_web_preview` (`Send` tier, disabled by default: Telegram's crawler fetches the URL).
pub async fn handle_get_web_preview<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetWebPreviewInput = parse_args(arguments)?;
    let trimmed = input.url.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "url cannot be empty",
        ));
    }
    if trimmed.len() > 2048 {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            "url must be at most 2048 bytes",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "url must not contain control characters",
        ));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|err| {
        SecurityError::new(SecurityReason::InvalidInput, format!("invalid url: {err}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none_or(str::is_empty) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "url must use http:// or https:// with a valid host",
        ));
    }

    let meta = policy.authorize_tool("get_web_preview")?;
    policy.ensure_sending_not_paused()?;
    check_telegram_url_not_blacklisted(policy, &parsed).await?;
    record_gate_check_audit(policy, meta, None)?;

    let (preview, _) = execute_rate_limited_send_action(policy, &CanonicalChatId::me(), || async {
        policy.backend().get_web_preview(trimmed).await
    })
    .await?;
    render_external_result(policy, "get_web_preview", &preview)
}

fn parse_positive_msg_id(segment: Option<&&str>) -> Option<i64> {
    segment
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&id| id > 0)
}

async fn check_username_not_blacklisted<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    username: &str,
) -> Result<Option<CanonicalChatId>, SecurityError> {
    let peer = PeerRef::parse(&format!("@{username}")).map_err(|err| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("invalid Telegram username '{username}': {err}"),
        )
    })?;
    match resolve_read_peer_id(policy, &peer).await {
        Ok(chat_id) => Ok(Some(chat_id)),
        Err(err) if err.reason == SecurityReason::DestinationMissing => Ok(None),
        Err(err) => Err(err),
    }
}

async fn check_telegram_url_not_blacklisted<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    parsed: &reqwest::Url,
) -> Result<(), SecurityError> {
    let Some(host) = parsed.host_str() else {
        return Ok(());
    };
    let host_norm = host.trim_end_matches('.').to_ascii_lowercase();
    let subdomain = if matches!(host_norm.as_str(), "t.me" | "telegram.me" | "telegram.dog") {
        None
    } else if let Some(prefix) = host_norm
        .strip_suffix(".t.me")
        .or_else(|| host_norm.strip_suffix(".telegram.me"))
        .or_else(|| host_norm.strip_suffix(".telegram.dog"))
        && !prefix.is_empty()
    {
        Some(prefix)
    } else {
        return Ok(());
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "telegram url must not contain userinfo",
        ));
    }
    if parsed.port().is_some() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "telegram url must not specify an explicit port",
        ));
    }
    if parsed.path().contains("//") {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "telegram url must not contain empty path segments",
        ));
    }

    let segments: Vec<&str> = parsed
        .path_segments()
        .map(|it| it.filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if segments.iter().any(|s| s.contains('%')) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "telegram url path must not contain percent-encoded characters",
        ));
    }
    let first_lower = segments.first().map(|s| s.to_ascii_lowercase());

    let mut subdomain_peer_chat_id = None;
    let mut has_subdomain_peer = false;
    if let Some(sub) = subdomain
        && sub != "www"
    {
        if sub.contains('.') {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "unsupported multi-label Telegram subdomain",
            ));
        }
        subdomain_peer_chat_id = check_username_not_blacklisted(policy, sub).await?;
        has_subdomain_peer = true;
    }

    if let Some(&first) = segments.first() {
        if let Some(hash) = first.strip_prefix('+') {
            if hash.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "telegram invite url is missing invite hash",
                ));
            }
            let canonical = format!("https://t.me/+{hash}");
            if let Some(chat_id) = policy.backend().check_chat_invite(&canonical).await? {
                policy.filter().ensure_allowed(&chat_id)?;
            }
            return Ok(());
        }
        if first_lower.as_deref() == Some("joinchat") {
            let hash = segments.get(1).copied().unwrap_or("");
            if hash.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "telegram joinchat url is missing invite hash",
                ));
            }
            let canonical = format!("https://t.me/joinchat/{hash}");
            if let Some(chat_id) = policy.backend().check_chat_invite(&canonical).await? {
                policy.filter().ensure_allowed(&chat_id)?;
            }
            return Ok(());
        }
    }

    if first_lower.as_deref() == Some("c")
        && let Some(raw_cid) = segments.get(1)
        && let Ok(cid_num) = raw_cid.parse::<i64>()
        && cid_num > 0
        && let Ok(chat_id) = CanonicalChatId::from_parts(PeerKind::Channel, cid_num)
    {
        policy.filter().ensure_allowed(&chat_id)?;
        if let Some(msg_id) = segments
            .get(2..)
            .and_then(|rest| parse_positive_msg_id(rest.last()))
        {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
        }
        return Ok(());
    }

    if first_lower.as_deref() == Some("boost") {
        if let Some(username) = segments.get(1) {
            check_username_not_blacklisted(policy, username).await?;
        }
        for (k, v) in parsed.query_pairs() {
            if k == "c"
                && let Ok(cid_num) = v.parse::<i64>()
                && cid_num > 0
                && let Ok(chat_id) = CanonicalChatId::from_parts(PeerKind::Channel, cid_num)
            {
                policy.filter().ensure_allowed(&chat_id)?;
            }
        }
        return Ok(());
    }

    if first_lower.as_deref() == Some("m") {
        if let Some(slug) = segments.get(1)
            && !slug.is_empty()
        {
            match policy
                .backend()
                .get_business(BusinessQuery::ResolveLink {
                    slug: (*slug).to_string(),
                })
                .await
            {
                Ok(BusinessQueryResult::ResolvedLink {
                    peer_id: Some(pid), ..
                }) => {
                    policy.filter().ensure_allowed(&pid)?;
                }
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.reason,
                        SecurityReason::DestinationMissing | SecurityReason::InvalidInput
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        return Ok(());
    }

    if has_subdomain_peer {
        if let Some(chat_id) = subdomain_peer_chat_id
            && let Some(msg_id) = parse_positive_msg_id(segments.last())
        {
            ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
        }
        return Ok(());
    }

    let (candidate, trailing_msg_id) = if first_lower.as_deref() == Some("s") {
        (
            segments.get(1).copied(),
            segments
                .get(2..)
                .and_then(|rest| parse_positive_msg_id(rest.last())),
        )
    } else if let Some(&first) = segments.first() {
        let lower = first_lower.as_deref().unwrap_or("");
        let is_non_peer_route = matches!(
            lower,
            "iv" | "addstickers"
                | "addemoji"
                | "addlist"
                | "addtheme"
                | "setlanguage"
                | "proxy"
                | "socks"
                | "share"
                | "login"
                | "confirm"
                | "giftcode"
                | "boost"
                | "invoice"
                | "m"
        );
        if is_non_peer_route {
            (None, None)
        } else {
            (
                Some(first),
                segments
                    .get(1..)
                    .and_then(|rest| parse_positive_msg_id(rest.last())),
            )
        }
    } else {
        (None, None)
    };

    if let Some(username) = candidate
        && let Some(chat_id) = check_username_not_blacklisted(policy, username).await?
        && let Some(msg_id) = trailing_msg_id
    {
        ensure_message_not_blacklisted(policy, &chat_id, msg_id).await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::handle_get_web_preview;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{
        BusinessChatLinkInfo, CanonicalChatId, Message, PeerKind, PresetId, ResolvedPeer,
        SecurityReason, WebPreview,
    };

    fn preview_policy(
        backend: Arc<MockBackend>,
        storage: Arc<Storage>,
    ) -> PolicyEngine<MockBackend> {
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        PolicyEngine::new(cfg, storage, backend)
    }

    fn preview_args(url: &str) -> Option<rmcp::model::JsonObject> {
        json!({ "url": url }).as_object().cloned()
    }

    #[tokio::test]
    async fn get_web_preview_blocks_blacklisted_telegram_url_variants() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        backend.set_web_preview(WebPreview {
            url: "https://t.me/ok".to_string(),
            display_url: None,
            site_name: Some("Telegram".to_string()),
            title: Some("Ok".to_string()),
            description: None,
        });

        let blocked_group = CanonicalChatId::parse("-100123").unwrap();
        let blocked_channel = CanonicalChatId::from_parts(PeerKind::Channel, 500).unwrap();
        let blocked_user = CanonicalChatId::parse("7001").unwrap();
        let allowed_channel = CanonicalChatId::from_parts(PeerKind::Channel, 888).unwrap();

        storage
            .add_blacklisted_chat(&blocked_group, None, 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked_channel, None, 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked_user, None, 1_000)
            .unwrap();

        backend.set_chat_invite_target("https://t.me/+secret_invite", blocked_group.clone());
        backend.set_chat_invite_target("https://t.me/joinchat/legacy_invite", blocked_group);
        backend.set_username_mapping(
            "secretchan",
            ResolvedPeer {
                chat_id: blocked_channel.clone(),
                kind: PeerKind::Channel,
                username: Some("secretchan".to_string()),
                active_usernames: Vec::new(),
                title: "Secret".to_string(),
            },
        );
        backend.set_username_mapping(
            "allowedchan",
            ResolvedPeer {
                chat_id: allowed_channel.clone(),
                kind: PeerKind::Channel,
                username: Some("allowedchan".to_string()),
                active_usernames: Vec::new(),
                title: "Allowed".to_string(),
            },
        );
        backend.push_message(Message {
            id: 42,
            chat_id: allowed_channel.clone(),
            sender_id: Some(allowed_channel.clone()),
            sender_name: Some("Allowed".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000,
            text: "Public allowed post".to_string(),
            entities: vec![],
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: vec![],
            buttons: vec![],
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });
        backend.push_message(Message {
            id: 99,
            chat_id: allowed_channel,
            sender_id: Some(blocked_user.clone()),
            sender_name: Some("Blocked".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_001,
            text: "Post by blacklisted sender".to_string(),
            entities: vec![],
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: vec![],
            buttons: vec![],
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });
        backend.set_business_link(
            BusinessChatLinkInfo {
                link: "https://t.me/m/bizblocked".to_string(),
                message: "hi".to_string(),
                title: None,
                views: 0,
            },
            Some(blocked_user),
        );

        let policy = preview_policy(Arc::clone(&backend), Arc::clone(&storage));

        for blocked_url in [
            "https://www.t.me/+secret_invite?x=1",
            "https://t.me:443/+secret_invite",
            "https://t.me./+secret_invite",
            "https://t.me/joinchat/legacy_invite?x=1",
            "https://secretchan.t.me/123",
            "https://www.t.me/secretchan",
            "https://t.me/boost/secretchan",
            "https://t.me/boost?c=500",
            "https://t.me/m/bizblocked",
            "https://t.me/allowedchan/99",
            "https://t.me/s/allowedchan/99",
            "https://t.me/allowedchan/5/99",
            "https://t.me/c/888/99",
            "https://t.me/c/888/5/99",
            "https://allowedchan.t.me/99",
        ] {
            let err = handle_get_web_preview(&policy, preview_args(blocked_url))
                .await
                .unwrap_err();
            assert_eq!(
                err.reason,
                SecurityReason::ReadBlacklisted,
                "expected ReadBlacklisted for {blocked_url}"
            );
        }

        for invalid_url in [
            "https://t.me//+secret_invite",
            "https://u@t.me/+secret_invite",
            "https://t.me:8443/+secret_invite",
            "https://t.me/%2Bsecret_invite",
            "https://t.me/%73ecretchan",
            "https://t.me/%63/500/1",
            "https://t.me/%6d/bizblocked",
            "https://t.me/boost/%73ecretchan",
            "https://t.me/bad!user",
            "https://t.me/+",
            "https://t.me/joinchat",
            "https://a.b.t.me/foo",
        ] {
            let err = handle_get_web_preview(&policy, preview_args(invalid_url))
                .await
                .unwrap_err();
            assert_eq!(
                err.reason,
                SecurityReason::InvalidInput,
                "expected InvalidInput for {invalid_url}, got {err:?}"
            );
        }

        for allowed_url in [
            "https://www.t.me/allowedchan",
            "https://allowedchan.t.me/42",
            "https://t.me/allowedchan/42",
            "https://t.me/s/allowedchan/42",
            "https://t.me/allowedchan/5/42",
            "https://t.me/c/888/42",
            "https://t.me/c/888/5/42",
            "https://t.me/boost/allowedchan",
            "https://t.me/boost?c=888",
            "https://t.me/m/unknown_slug",
        ] {
            handle_get_web_preview(&policy, preview_args(allowed_url))
                .await
                .unwrap_or_else(|e| panic!("expected Ok for {allowed_url}, got {e:?}"));
        }
    }
}
