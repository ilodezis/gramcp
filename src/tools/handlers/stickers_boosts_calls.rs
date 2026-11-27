use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::backend::TelegramBackend;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, parse_args, render_external_result,
};
use crate::types::{
    BoostsQuery, BoostsResult, PeerRef, SecurityError, SecurityReason, StickersQuery,
};

/// Query mode for `get_stickers`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StickersModeArg {
    Installed,
    Recent,
    Set,
    Search,
}

/// Input parameters for `get_stickers`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStickersInput {
    /// Query mode (`installed`, `recent`, `set`, or `search`).
    pub mode: StickersModeArg,
    /// Return attached recent stickers when `true` (for `recent`, default `false`).
    pub attached: Option<bool>,
    /// Sticker set short name (required for `set`).
    pub short_name: Option<String>,
    /// Sticker pack search query (required for `search`).
    pub query: Option<String>,
    /// Exclude featured sticker packs from search (for `search`, default `false`).
    pub exclude_featured: Option<bool>,
}

/// Query mode for `get_boosts`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BoostsModeArg {
    My,
    ChatStatus,
    ChatList,
}

/// Input parameters for `get_boosts`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetBoostsInput {
    /// Query mode (`my`, `chat_status`, or `chat_list`).
    pub mode: BoostsModeArg,
    /// Target channel or supergroup reference (required for `chat_status` and `chat_list`).
    pub chat: Option<String>,
    /// Include gift boosts only when `true` (for `chat_list`, default `false`).
    pub gifts: Option<bool>,
    /// Pagination offset token (for `chat_list`).
    pub offset: Option<String>,
    /// Maximum boost entries to return (1..=100, default 50; for `chat_list`).
    pub limit: Option<usize>,
}

/// Input parameters for `get_group_call`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetGroupCallInput {
    /// Target group, supergroup, or channel reference.
    pub chat: String,
    /// Include active participants list when `true` (default `true`).
    pub include_participants: Option<bool>,
    /// Maximum participants to return (1..=200, default 50).
    pub limit: Option<usize>,
}

/// Handles `get_stickers` (`Read` tier) with `[external data]` wrapping.
pub async fn handle_get_stickers<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetStickersInput = parse_args(arguments)?;
    policy.check_tool_gate("get_stickers", None).await?;

    let query = match input.mode {
        StickersModeArg::Installed => StickersQuery::Installed,
        StickersModeArg::Recent => StickersQuery::Recent {
            attached: input.attached.unwrap_or(false),
        },
        StickersModeArg::Set => {
            let short_name = input
                .short_name
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "short_name is required for set mode",
                    )
                })?;
            StickersQuery::Set { short_name }
        }
        StickersModeArg::Search => {
            let query = input.query.unwrap_or_default();
            if query.trim().is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "query cannot be empty for search mode",
                ));
            }
            StickersQuery::Search {
                query,
                exclude_featured: input.exclude_featured.unwrap_or(false),
            }
        }
    };

    let result = policy.backend().get_stickers(query).await?;
    render_external_result(policy, "get_stickers", &result)
}

/// Handles `get_boosts` (`Read` tier), stripping blacklisted peers and wrapping in `[external data]`.
pub async fn handle_get_boosts<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetBoostsInput = parse_args(arguments)?;

    let query = match input.mode {
        BoostsModeArg::My => {
            policy.check_tool_gate("get_boosts", None).await?;
            BoostsQuery::My
        }
        BoostsModeArg::ChatStatus => {
            let raw = input.chat.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "chat is required for chat_status",
                )
            })?;
            let peer = PeerRef::parse(raw)?;
            let chat_id = check_gate_and_resolve_peer(policy, "get_boosts", &peer).await?;
            BoostsQuery::ChatStatus { chat_id }
        }
        BoostsModeArg::ChatList => {
            let raw = input.chat.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "chat is required for chat_list",
                )
            })?;
            let peer = PeerRef::parse(raw)?;
            let chat_id = check_gate_and_resolve_peer(policy, "get_boosts", &peer).await?;
            BoostsQuery::ChatList {
                chat_id,
                gifts: input.gifts.unwrap_or(false),
                offset: input.offset.unwrap_or_default(),
                limit: clamp_limit(input.limit, 50, 100),
            }
        }
    };

    let mut result = policy.backend().get_boosts(query).await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    match &mut result {
        BoostsResult::My { slots } => {
            slots.retain(|slot| {
                slot.peer_id
                    .as_ref()
                    .is_none_or(|p| !blacklisted.contains(p))
            });
        }
        BoostsResult::ChatList { count, boosts, .. } => {
            let before = boosts.len();
            boosts.retain(|b| b.user_id.as_ref().is_none_or(|u| !blacklisted.contains(u)));
            let removed = before - boosts.len();
            if removed > 0 {
                *count = (*count - removed as i32).max(boosts.len() as i32);
            }
        }
        BoostsResult::ChatStatus(_) => {}
    }

    render_external_result(policy, "get_boosts", &result)
}

/// Handles `get_group_call` (`Read` tier), filtering blacklisted participants and wrapping in `[external data]`.
pub async fn handle_get_group_call<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetGroupCallInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "get_group_call", &peer).await?;
    let include_participants = input.include_participants.unwrap_or(true);
    let limit = clamp_limit(input.limit, 50, 200);

    let mut call = policy
        .backend()
        .get_group_call(&chat_id, include_participants, limit)
        .await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let before = call.participants.len();
    call.participants
        .retain(|p| !blacklisted.contains(&p.peer_id));
    let removed = before - call.participants.len();
    if removed > 0 {
        call.participants_count =
            (call.participants_count - removed as i32).max(call.participants.len() as i32);
    }

    render_external_result(policy, "get_group_call", &call)
}
