use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::backend::TelegramBackend;
use crate::backend::entities::collapse_signature;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    EmptyInput, check_gate_and_resolve_peer, clamp_limit, json_result, parse_args,
    render_external_result,
};
use crate::types::{PeerRef, SecurityError, SecurityReason, UpdateEvent};
use crate::types_parity_write::UpdatesWithState;

/// Input parameters for `get_updates`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetUpdatesInput {
    /// Maximum number of update events to return (1..=200, default 50).
    pub limit: Option<usize>,
    /// Optional update ID / channel pts cursor; returns updates strictly greater than `offset`.
    pub offset: Option<i64>,
    /// Optional supergroup or channel reference to fetch `updates.getChannelDifference`.
    pub chat: Option<String>,
    /// Include current raw MTProto sync state (`pts`, `qts`, `date`, `seq`, `unread_count`) alongside updates (default `false`).
    pub include_state: Option<bool>,
    /// Return only the current raw MTProto sync state from `updates.getState` (default `false`).
    pub state_only: Option<bool>,
}

/// Input parameters for `terminate_session`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TerminateSessionInput {
    /// Session hash identifier returned by `get_sessions`.
    pub session_hash: i64,
}

/// Handles `status` without `[external data]` wrapping.
pub async fn handle_status<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let _: EmptyInput = parse_args(arguments)?;
    let mut local = policy.status_snapshot()?;
    let telegram_json = match policy.backend().get_status().await {
        Ok(tg) => serde_json::to_value(tg).unwrap_or(Value::Null),
        Err(err) => json!({
            "connected": false,
            "error": err.message,
        }),
    };
    if let Value::Object(ref mut map) = local {
        map.insert("telegram".to_string(), telegram_json);
    }
    Ok(json_result(local))
}

/// Handles `get_updates`, filtering out blacklisted peers and collapsing trailing AI signatures.
pub async fn handle_get_updates<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetUpdatesInput = parse_args(arguments)?;
    if input.state_only == Some(true) {
        if input.chat.as_deref().is_some_and(|c| !c.trim().is_empty()) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "chat cannot be combined with state_only=true",
            ));
        }
        policy.check_tool_gate("get_updates", None).await?;
        let state = policy.backend().get_updates_state().await?;
        return render_external_result(policy, "get_updates", &state);
    }

    let limit = clamp_limit(input.limit, 50, 200);
    let include_state = input.include_state == Some(true);

    if let Some(chat_raw) = input.chat.as_deref().filter(|s| !s.trim().is_empty()) {
        let peer = PeerRef::parse(chat_raw)?;
        let chat_id = check_gate_and_resolve_peer(policy, "get_updates", &peer).await?;
        let mut page = policy
            .backend()
            .get_channel_updates(&chat_id, limit, input.offset)
            .await?;
        page.updates = filter_and_collapse_updates(policy, page.updates)?;
        if include_state {
            page.state = Some(policy.backend().get_updates_state().await?);
        }
        return render_external_result(policy, "get_updates", &page);
    }

    policy.check_tool_gate("get_updates", None).await?;
    let updates = policy.backend().get_updates(limit, input.offset).await?;
    let filtered = filter_and_collapse_updates(policy, updates)?;

    if include_state {
        let state = policy.backend().get_updates_state().await?;
        return render_external_result(
            policy,
            "get_updates",
            &UpdatesWithState {
                updates: filtered,
                state,
            },
        );
    }

    render_external_result(policy, "get_updates", &filtered)
}

fn filter_and_collapse_updates<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    updates: Vec<UpdateEvent>,
) -> Result<Vec<UpdateEvent>, SecurityError> {
    let blacklisted = policy.filter().blacklisted_set()?;
    let sig = policy.effective_signature()?;
    Ok(updates
        .into_iter()
        .filter(|u| {
            u.chat_id.as_ref().is_none_or(|c| !blacklisted.contains(c))
                && u.sender_id
                    .as_ref()
                    .is_none_or(|s| !blacklisted.contains(s))
                && u.forward_from_id
                    .as_ref()
                    .is_none_or(|f| !blacklisted.contains(f))
                && u.reply_to_peer_id
                    .as_ref()
                    .is_none_or(|r| !blacklisted.contains(r))
                && u.reply_from_id
                    .as_ref()
                    .is_none_or(|r| !blacklisted.contains(r))
                && !u.embedded_peer_ids.iter().any(|p| blacklisted.contains(p))
        })
        .map(|mut u| {
            if let Some(ref text) = u.text {
                u.text = Some(collapse_signature(text, &sig.text, &sig.collapse_label));
            }
            u
        })
        .collect())
}

/// Handles `get_sessions` (`Account` tier).
pub async fn handle_get_sessions<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let _: EmptyInput = parse_args(arguments)?;
    policy.check_tool_gate("get_sessions", None).await?;
    let sessions = policy.backend().get_sessions().await?;
    render_external_result(policy, "get_sessions", &sessions)
}

/// Handles `terminate_session` (`Destructive` tier, `high_risk = true`).
pub async fn handle_terminate_session<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: TerminateSessionInput = parse_args(arguments)?;
    if input.session_hash == 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "session_hash must be non-zero (cannot target the current session)",
        ));
    }
    policy.check_tool_gate("terminate_session", None).await?;
    let terminated = policy
        .backend()
        .terminate_session(input.session_hash)
        .await?;
    render_external_result(
        policy,
        "terminate_session",
        &json!({
            "session_hash": input.session_hash,
            "terminated": terminated,
        }),
    )
}
