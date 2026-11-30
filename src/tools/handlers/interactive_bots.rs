use base64::Engine;
use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::MessageTargetKind;
use crate::config::WhitelistMode;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, ensure_message_not_blacklisted,
    execute_rate_limited_send_action, parse_args, render_external_result, resolve_read_peer_id,
};
use crate::tools::handlers::parity_read::handle_get_poll_with_voters;
use crate::tools::handlers::sending_editing::{
    ParseModeArg, authorize_send_without_gate_audit, ensure_reply_target_not_blacklisted,
    record_gate_check_audit,
};
use crate::types::{PeerRef, PollActionKind, SecurityError, SecurityReason, SendOutcome};
use crate::types_parity_read::ReactionCatalogMode;

/// Input parameters for `send_reaction`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SendReactionInput {
    /// Target chat reference.
    pub chat: String,
    /// Target message ID.
    pub message_id: i64,
    /// Reaction emoji; omit or pass `null` to clear existing reaction.
    pub emoji: Option<String>,
    /// Play big reaction animation when `true` (default `false`).
    pub big: Option<bool>,
}

/// Input parameters for `get_reaction_catalog`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetReactionCatalogInput {
    /// Target chat reference (required when `mode` is `"available"` or omitted).
    pub chat: Option<String>,
    /// Catalog mode (`"available"` default, `"top"`, or `"recent"`).
    pub mode: Option<ReactionCatalogMode>,
    /// Maximum reactions to return (1..=100, default 50).
    pub limit: Option<usize>,
}

/// Input parameters for `get_poll`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPollInput {
    /// Target chat reference.
    pub chat: String,
    /// Message ID of the poll.
    pub message_id: i64,
    /// Include individual voter list for public polls (`default false`).
    pub include_voters: Option<bool>,
    /// Zero-based poll option index to filter voters (only when `include_voters = true`).
    pub option_index: Option<usize>,
    /// Pagination offset returned by an earlier `get_poll` voters query.
    pub offset: Option<String>,
    /// Maximum number of voters to return (1..=100, default 50).
    pub limit: Option<usize>,
}

/// Action verb for `poll_action`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PollActionArg {
    Vote,
    Retract,
    Close,
}

/// Input parameters for `poll_action`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PollActionInput {
    /// Target chat reference.
    pub chat: String,
    /// Message ID of the poll.
    pub message_id: i64,
    /// Poll operation (`vote`, `retract`, or `close`).
    pub action: PollActionArg,
    /// Zero-based option indices (required for `vote`).
    pub option_indices: Option<Vec<usize>>,
    /// Explicit safety confirmation; MUST be `true` when closing a poll.
    pub confirm: Option<bool>,
}

/// Target surface for `transform_message`.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransformTargetArg {
    #[default]
    Message,
    Caption,
}

/// Input parameters for `transform_message`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransformMessageInput {
    /// Raw text to parse and format locally without sending.
    pub text: String,
    /// Input parse mode (`markdown`, `plain`, or `html`; default `markdown`).
    pub parse_mode: Option<ParseModeArg>,
    /// Target length-limit surface (`message` = 4096 chars, `caption` = 1024 chars).
    pub target: Option<TransformTargetArg>,
}

/// Input parameters for `inline_query`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InlineQueryInput {
    /// Inline bot reference (canonical ID or `@bot_username`).
    pub bot: String,
    /// Optional chat context reference.
    pub chat: Option<String>,
    /// Inline query text.
    pub query: String,
    /// Optional pagination offset returned by an earlier query.
    pub offset: Option<String>,
}

/// Input parameters for `inline_query_send`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InlineQuerySendInput {
    /// Destination chat reference (subject to send whitelist and pinning).
    pub to: String,
    /// `query_id` returned by `inline_query`.
    pub query_id: i64,
    /// Selected result ID from `inline_query`.
    pub result_id: String,
    /// Optional message ID to reply to.
    pub reply_to_message_id: Option<i64>,
}

/// Input parameters for `press_button`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PressButtonInput {
    /// Target chat reference.
    pub chat: String,
    /// Message ID containing the inline keyboard.
    pub message_id: i64,
    /// Exact UTF-8 callback payload string to send.
    pub callback_data: Option<String>,
    /// Base64-encoded raw callback payload bytes (for non-UTF-8 binary callback data).
    pub callback_data_b64: Option<String>,
    /// Button caption text to match when callback data is omitted.
    pub button_text: Option<String>,
}

/// Handles `send_reaction` (`Send` tier).
pub async fn handle_send_reaction<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: SendReactionInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "send_reaction", &peer).await?;
    if input.message_id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "message_id must be positive",
        ));
    }
    if let Some(ref emoji) = input.emoji
        && emoji.trim().is_empty()
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "emoji cannot be empty or whitespace",
        ));
    }
    ensure_message_not_blacklisted(policy, &chat_id, input.message_id).await?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    let big = input.big.unwrap_or(false);

    execute_rate_limited_send_action(policy, &chat_id, || async {
        policy
            .backend()
            .send_reaction(&chat_id, input.message_id, input.emoji.as_deref(), big)
            .await
    })
    .await?;

    render_external_result(
        policy,
        "send_reaction",
        &json!({
            "chat_id": chat_id,
            "message_id": input.message_id,
            "emoji": input.emoji,
            "applied": true,
        }),
    )
}

/// Handles `get_reaction_catalog` (`Read` tier).
pub async fn handle_get_reaction_catalog<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetReactionCatalogInput = parse_args(arguments)?;
    let mode = input.mode.unwrap_or_default();
    match mode {
        ReactionCatalogMode::Available => {
            let raw_chat = input
                .chat
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "chat is required when mode is \"available\"",
                    )
                })?;
            let peer = PeerRef::parse(raw_chat)?;
            let chat_id =
                check_gate_and_resolve_peer(policy, "get_reaction_catalog", &peer).await?;
            let mut emojis = policy.backend().get_reaction_catalog(&chat_id).await?;
            if let Some(limit) = input.limit {
                emojis.truncate(clamp_limit(Some(limit), 50, 100));
            }
            render_external_result(policy, "get_reaction_catalog", &emojis)
        }
        ReactionCatalogMode::Top | ReactionCatalogMode::Recent => {
            if input.chat.is_some() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "chat is only valid when mode is \"available\"",
                ));
            }
            policy.check_tool_gate("get_reaction_catalog", None).await?;
            let limit = clamp_limit(input.limit, 50, 100);
            let emojis = policy
                .backend()
                .get_reaction_catalog_by_mode(mode, limit)
                .await?;
            render_external_result(policy, "get_reaction_catalog", &emojis)
        }
    }
}

/// Handles `get_poll` (`Read` tier).
pub async fn handle_get_poll<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetPollInput = parse_args(arguments)?;
    let include_voters = input.include_voters.unwrap_or(false);
    if !include_voters
        && (input.option_index.is_some() || input.offset.is_some() || input.limit.is_some())
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "option_index, offset, and limit require include_voters = true",
        ));
    }

    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "get_poll", &peer).await?;
    ensure_message_not_blacklisted(policy, &chat_id, input.message_id).await?;
    if include_voters {
        let limit = clamp_limit(input.limit, 50, 100);
        return handle_get_poll_with_voters(
            policy,
            &chat_id,
            input.message_id,
            input.option_index,
            input.offset.as_deref(),
            limit,
        )
        .await;
    }

    let poll = policy
        .backend()
        .get_poll(&chat_id, input.message_id)
        .await?;
    render_external_result(policy, "get_poll", &poll)
}

/// Handles `poll_action` (`Destructive` tier, `high_risk = true`).
pub async fn handle_poll_action<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: PollActionInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "poll_action", &peer).await?;
    if input.message_id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "message_id must be positive",
        ));
    }
    let action = match input.action {
        PollActionArg::Vote => {
            let option_indices = input.option_indices.unwrap_or_default();
            if option_indices.is_empty() || option_indices.len() > 10 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "option_indices must contain between 1 and 10 options when voting",
                ));
            }
            PollActionKind::Vote { option_indices }
        }
        PollActionArg::Retract => PollActionKind::Retract,
        PollActionArg::Close => {
            if input.confirm != Some(true) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "closing a poll is irreversible and requires explicit confirm: true",
                ));
            }
            PollActionKind::Close
        }
    };

    ensure_message_not_blacklisted(policy, &chat_id, input.message_id).await?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    let (poll, _) = execute_rate_limited_send_action(policy, &chat_id, || async {
        policy
            .backend()
            .poll_action(&chat_id, input.message_id, action)
            .await
    })
    .await?;

    render_external_result(policy, "poll_action", &poll)
}

/// Handles `transform_message` (`Read` tier, local preview).
pub async fn handle_transform_message<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: TransformMessageInput = parse_args(arguments)?;
    policy.check_tool_gate("transform_message", None).await?;
    let target = match input.target.unwrap_or_default() {
        TransformTargetArg::Message => MessageTargetKind::Message,
        TransformTargetArg::Caption => MessageTargetKind::Caption,
    };
    let sig = policy.effective_signature()?;
    let formatted = policy
        .backend()
        .transform_message(
            &input.text,
            input.parse_mode.unwrap_or_default().into(),
            &sig,
            target,
        )
        .await?;

    render_external_result(
        policy,
        "transform_message",
        &json!({
            "text": formatted.text,
            "entities": formatted.entities,
            "signature_applied": formatted.signature_applied,
            "char_count": formatted.text.chars().count(),
        }),
    )
}

/// Handles `inline_query` (`Send` tier: the query text is delivered to the bot's owner).
pub async fn handle_inline_query<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: InlineQueryInput = parse_args(arguments)?;
    let bot_peer = PeerRef::parse(&input.bot)?;
    let (meta, bot_id) =
        authorize_send_without_gate_audit(policy, "inline_query", &bot_peer).await?;
    let chat_id = match input.chat.as_deref() {
        Some(raw) => {
            let resolved = resolve_read_peer_id(policy, &PeerRef::parse(raw)?).await?;
            policy.ensure_target_migration_checked(&resolved).await?;
            policy.filter().ensure_allowed(&resolved)?;
            Some(resolved)
        }
        None => None,
    };
    record_gate_check_audit(policy, meta, Some(&bot_id))?;

    let (results, _) = execute_rate_limited_send_action(policy, &bot_id, || async {
        policy
            .backend()
            .inline_query(
                &bot_id,
                chat_id.as_ref(),
                &input.query,
                input.offset.as_deref(),
            )
            .await
    })
    .await?;
    render_external_result(policy, "inline_query", &results)
}

/// Handles `inline_query_send` (`Send` tier).
pub async fn handle_inline_query_send<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: InlineQuerySendInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.to)?;
    let (meta, chat_id) =
        authorize_send_without_gate_audit(policy, "inline_query_send", &peer).await?;
    if input.result_id.trim().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "result_id cannot be empty",
        ));
    }
    ensure_reply_target_not_blacklisted(policy, &chat_id, input.reply_to_message_id).await?;
    record_gate_check_audit(policy, meta, Some(&chat_id))?;

    let (msg_id, now_ms) = execute_rate_limited_send_action(policy, &chat_id, || async {
        policy
            .backend()
            .inline_query_send(
                &chat_id,
                input.query_id,
                &input.result_id,
                input.reply_to_message_id,
            )
            .await
    })
    .await?;
    policy
        .storage()
        .record_sent_message(&chat_id, msg_id, now_ms)?;

    let outcome = SendOutcome::single(chat_id, msg_id, now_ms / 1000, false);
    render_external_result(policy, "inline_query_send", &outcome)
}

fn button_callback_bytes(btn: &crate::types::MessageButton) -> Option<Vec<u8>> {
    if let Some(ref b64) = btn.callback_data_b64 {
        base64::engine::general_purpose::STANDARD.decode(b64).ok()
    } else {
        btn.callback_data.as_ref().map(|s| s.as_bytes().to_vec())
    }
}

/// Handles `press_button` (`Destructive` tier, `high_risk = true`).
pub async fn handle_press_button<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: PressButtonInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) = authorize_send_without_gate_audit(policy, "press_button", &peer).await?;
    if input.callback_data.is_some() && input.callback_data_b64.is_some() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "provide either callback_data or callback_data_b64, not both",
        ));
    }
    if input.callback_data.is_none()
        && input.callback_data_b64.is_none()
        && input.button_text.is_none()
    {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "either callback_data, callback_data_b64, or button_text must be provided",
        ));
    }
    let decoded_callback_bytes = match (&input.callback_data, &input.callback_data_b64) {
        (Some(raw), None) => Some(raw.as_bytes().to_vec()),
        (None, Some(b64)) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("invalid base64 in callback_data_b64: {err}"),
                    )
                })?;
            Some(bytes)
        }
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!(),
    };

    let msg = policy
        .backend()
        .get_message_meta(&chat_id, input.message_id)
        .await?;
    let mut visible = policy.filter().filter_messages(vec![msg])?;
    let Some(visible_msg) = visible.pop() else {
        return Err(SecurityError::new(
            SecurityReason::ReadBlacklisted,
            "message touches a blacklisted peer",
        ));
    };
    if policy.effective_whitelist_mode_async().await? == WhitelistMode::Strict {
        let self_alias = policy.self_user_alias(&chat_id);
        for extra_peer in [
            visible_msg.via_bot_id.as_ref(),
            visible_msg.via_business_bot_id.as_ref(),
            visible_msg.sender_id.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if *extra_peer != chat_id && self_alias.as_ref() != Some(extra_peer) {
                policy
                    .resolve_and_check_send_destination(&PeerRef::Id(extra_peer.clone()))
                    .await?;
            }
        }
    }
    let has_matching_button = visible_msg.buttons.iter().flatten().any(|btn| {
        let Some(btn_bytes) = button_callback_bytes(btn) else {
            return false;
        };
        if let Some(ref target_bytes) = decoded_callback_bytes
            && btn_bytes.as_slice() != target_bytes.as_slice()
        {
            return false;
        }
        if let Some(ref label) = input.button_text {
            let needle = label.trim().to_lowercase();
            if btn.text.trim().to_lowercase() != needle {
                return false;
            }
        }
        true
    });
    if !has_matching_button {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "matching callback button not found on message {}",
                input.message_id
            ),
        ));
    }
    record_gate_check_audit(policy, meta, Some(&chat_id))?;

    let (outcome, _) = execute_rate_limited_send_action(policy, &chat_id, || async {
        policy
            .backend()
            .press_button(
                &chat_id,
                input.message_id,
                decoded_callback_bytes.as_deref(),
                input.button_text.as_deref(),
            )
            .await
    })
    .await?;
    render_external_result(policy, "press_button", &outcome)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine;
    use serde_json::json;

    use super::handle_press_button;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{
        CanonicalChatId, Message, MessageButton, PeerKind, PinnedChat, PresetId, SecurityReason,
        ToolTier,
    };

    #[tokio::test]
    async fn press_button_supports_binary_callback_data_b64_and_rejects_invalid_b64() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let chat_id = CanonicalChatId::from_parts(PeerKind::User, 1001).unwrap();
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        storage
            .add_whitelisted_chat(&PinnedChat::new(chat_id.clone()), 1_000)
            .unwrap();

        let raw_bytes = vec![0xff, 0x00, 0xfe, 0x80];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
        backend.push_message(Message {
            id: 42,
            chat_id: chat_id.clone(),
            sender_id: Some(chat_id.clone()),
            sender_name: Some("Bot".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000,
            text: "Choose".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: Vec::new(),
            buttons: vec![vec![MessageButton {
                text: "BinaryAction".to_string(),
                callback_data: None,
                callback_data_b64: Some(b64.clone()),
                url: None,
            }]],
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });

        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, storage, backend);

        let bad_b64 = handle_press_button(
            &policy,
            json!({
                "chat": "1001",
                "message_id": 42,
                "callback_data_b64": "not!valid!base64"
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(bad_b64.reason, SecurityReason::InvalidInput);

        let both_err = handle_press_button(
            &policy,
            json!({
                "chat": "1001",
                "message_id": 42,
                "callback_data": "x",
                "callback_data_b64": b64
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(both_err.reason, SecurityReason::InvalidInput);

        let res_b64 = handle_press_button(
            &policy,
            json!({
                "chat": "1001",
                "message_id": 42,
                "callback_data_b64": b64
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        assert!(!res_b64.is_error.unwrap_or(false));

        let res_text = handle_press_button(
            &policy,
            json!({
                "chat": "1001",
                "message_id": 42,
                "button_text": "BinaryAction"
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        assert!(!res_text.is_error.unwrap_or(false));
    }
}
