use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::backend::TelegramBackend;
use crate::config::WhitelistMode;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    clamp_limit, ensure_message_not_blacklisted, execute_rate_limited_send_action, parse_args,
    render_external_result, resolve_read_peer_id,
};
use crate::tools::handlers::sending_editing::record_gate_check_audit;
use crate::types::{
    AuditEvent, CanonicalChatId, PaidReactionPrivacyMode, PeerRef, SavedGiftTarget,
    SavedStarGiftInfo, SecurityError, SecurityReason, StarsAction, StarsQuery, StarsQueryResult,
    StarsSubscriptionInfo,
};

/// Query mode for `get_stars`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StarsQueryModeArg {
    Status,
    Transactions,
    Subscriptions,
    TopupOptions,
    AvailableGifts,
    SavedGifts,
}

/// Input parameters for `get_stars`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStarsInput {
    /// Query mode (`status`, `transactions`, `subscriptions`, `topup_options`, `available_gifts`, or `saved_gifts`).
    pub mode: StarsQueryModeArg,
    /// Optional peer reference (defaults to current account).
    pub peer: Option<String>,
    /// Query TON balance/transactions instead of Telegram Stars when `true` (default `false`).
    pub ton: Option<bool>,
    /// Filter inbound transactions (for `transactions`, default `false`).
    pub inbound: Option<bool>,
    /// Filter outbound transactions (for `transactions`, default `false`).
    pub outbound: Option<bool>,
    /// Pagination offset token.
    pub offset: Option<String>,
    /// Maximum records to return (1..=100, default 50).
    pub limit: Option<usize>,
}

/// Privacy mode for paid star reactions.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PaidReactionPrivacyArg {
    Default,
    Anonymous,
    Peer,
}

/// Target kind for gift operations (`save_gift`, `convert_gift`).
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SavedGiftTargetKindArg {
    UserMessage,
    ChatSaved,
    Slug,
}

/// Target descriptor for saved star gifts.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SavedGiftTargetInput {
    /// Gift reference kind (`user_message`, `chat_saved`, or `slug`).
    pub kind: SavedGiftTargetKindArg,
    /// Service message ID of a received gift (for `user_message`). The message is looked up by id
    /// to find the chat and sender it really belongs to; the call is refused when the lookup fails
    /// or either of them is on `read_blacklist`.
    pub msg_id: Option<i32>,
    /// Channel or chat reference (for `chat_saved`).
    pub peer: Option<String>,
    /// Saved gift ID within the chat (for `chat_saved`).
    pub saved_id: Option<i64>,
    /// Unique collectible gift slug (for `slug`).
    pub slug: Option<String>,
}

/// Operation verb for `stars_action`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StarsActionKindArg {
    PaidReaction,
    Subscription,
    SaveGift,
    ConvertGift,
}

/// Input parameters for `stars_action`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StarsActionInput {
    /// Operation (`paid_reaction`, `subscription`, `save_gift`, or `convert_gift`).
    pub action: StarsActionKindArg,
    /// Target chat/channel reference for `paid_reaction` (subject to `send_whitelist`).
    pub chat: Option<String>,
    /// Target message ID (for `paid_reaction`).
    pub message_id: Option<i32>,
    /// Star count >= 1 (for `paid_reaction`).
    pub count: Option<i32>,
    /// Attribution privacy mode (`default`, `anonymous`, or `peer`; for `paid_reaction`).
    pub privacy: Option<PaidReactionPrivacyArg>,
    /// Attribution peer when `privacy` is `peer`.
    pub privacy_peer: Option<String>,
    /// Target peer reference (for `subscription`).
    pub peer: Option<String>,
    /// Subscription identifier (required for `subscription`).
    pub subscription_id: Option<String>,
    /// Cancel (`true`) or resume (`false`) subscription (required for `subscription`).
    pub canceled: Option<bool>,
    /// Target gift descriptor (required for `save_gift` and `convert_gift`).
    pub target: Option<SavedGiftTargetInput>,
    /// Remove gift from profile (`true`) or pin/save (`false`, default `false`).
    pub unsave: Option<bool>,
    /// Explicit safety confirmation; MUST be `true` for `convert_gift` (permanently destroys the gift).
    pub confirm: Option<bool>,
}

async fn ensure_saved_gift_not_blacklisted<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    gift: &SavedStarGiftInfo,
) -> Result<(), SecurityError> {
    policy.refresh_self_user_id().await?;
    if let Some(ref from_id) = gift.from_id {
        policy.ensure_target_migration_checked(from_id).await?;
        policy.filter().ensure_allowed(from_id)?;
    }
    for embedded_id in &gift.embedded_peer_ids {
        policy.ensure_target_migration_checked(embedded_id).await?;
        policy.filter().ensure_allowed(embedded_id)?;
    }
    if let Some(msg_id) = gift.msg_id {
        if gift.from_id.is_none() {
            if msg_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "gift message id must be positive",
                ));
            }
            let msg = policy
                .backend()
                .get_message_by_global_id(i64::from(msg_id))
                .await?;
            if msg.id != i64::from(msg_id) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("gift message {msg_id} could not be verified"),
                ));
            }
            if policy.filter().filter_messages(vec![msg])?.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "gift message touches a blacklisted peer",
                ));
            }
        } else if msg_id > 0
            && let Ok(msg) = policy
                .backend()
                .get_message_by_global_id(i64::from(msg_id))
                .await
            && msg.id == i64::from(msg_id)
            && policy.filter().filter_messages(vec![msg])?.is_empty()
        {
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                "gift message touches a blacklisted peer",
            ));
        }
    }
    Ok(())
}

async fn saved_gift_allowed_in_listing<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    gift: &SavedStarGiftInfo,
    blacklisted: &std::collections::HashSet<CanonicalChatId>,
) -> Result<bool, SecurityError> {
    if let Some(ref from_id) = gift.from_id {
        if !blacklisted.is_empty() {
            policy.ensure_target_migration_checked(from_id).await?;
        }
        if blacklisted.contains(from_id) {
            return Ok(false);
        }
    }
    for embedded_id in &gift.embedded_peer_ids {
        if !blacklisted.is_empty() {
            policy.ensure_target_migration_checked(embedded_id).await?;
        }
        if blacklisted.contains(embedded_id) {
            return Ok(false);
        }
    }
    if !blacklisted.is_empty()
        && gift.from_id.is_none()
        && let Some(msg_id) = gift.msg_id
    {
        if msg_id <= 0 {
            return Ok(false);
        }
        let Ok(msg) = policy
            .backend()
            .get_message_by_global_id(i64::from(msg_id))
            .await
        else {
            return Ok(false);
        };
        if msg.id != i64::from(msg_id) || policy.filter().filter_messages(vec![msg])?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn resolve_gift_target<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arg: Option<SavedGiftTargetInput>,
) -> Result<(SavedGiftTarget, Option<CanonicalChatId>), SecurityError> {
    let arg = arg.ok_or_else(|| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            "target is required for gift operation",
        )
    })?;
    match arg.kind {
        SavedGiftTargetKindArg::UserMessage => {
            let msg_id = arg.msg_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "msg_id is required for user_message gift target",
                )
            })?;
            if msg_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "msg_id must be a positive integer",
                ));
            }
            // A gift received from a user is a service message in the DM with the sender, not in
            // Saved Messages. Look up the message's real chat and sender and fail closed when the
            // lookup fails or either side is blacklisted.
            resolve_read_peer_id(policy, &PeerRef::Me).await?;
            policy.refresh_self_user_id().await?;
            let msg = policy
                .backend()
                .get_message_by_global_id(i64::from(msg_id))
                .await?;
            if msg.id != i64::from(msg_id) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("gift message {msg_id} could not be verified"),
                ));
            }
            let message_chat = msg.chat_id.clone();
            if policy.filter().filter_messages(vec![msg])?.is_empty() {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "gift message touches a blacklisted peer",
                ));
            }
            Ok((SavedGiftTarget::UserMessage { msg_id }, Some(message_chat)))
        }
        SavedGiftTargetKindArg::ChatSaved => {
            let raw_peer = arg.peer.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "peer is required for chat_saved gift target",
                )
            })?;
            let saved_id = arg.saved_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "saved_id is required for chat_saved gift target",
                )
            })?;
            if saved_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "saved_id must be a positive integer",
                ));
            }
            let peer = PeerRef::parse(raw_peer)?;
            let peer_id = resolve_read_peer_id(policy, &peer).await?;
            let target = SavedGiftTarget::ChatSaved {
                peer_id: peer_id.clone(),
                saved_id,
            };
            let inspected = policy
                .backend()
                .inspect_saved_star_gift(&target)
                .await?
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        format!("saved star gift {saved_id} not found or could not be verified"),
                    )
                })?;
            ensure_saved_gift_not_blacklisted(policy, &inspected).await?;
            Ok((target, Some(peer_id)))
        }
        SavedGiftTargetKindArg::Slug => {
            let slug = arg.slug.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "non-empty slug is required for slug gift target",
                )
            })?;
            resolve_read_peer_id(policy, &PeerRef::Me).await?;
            let target = SavedGiftTarget::Slug { slug };
            let inspected = policy
                .backend()
                .inspect_saved_star_gift(&target)
                .await?
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        "saved star gift slug not found or could not be verified",
                    )
                })?;
            ensure_saved_gift_not_blacklisted(policy, &inspected).await?;
            Ok((target, None))
        }
    }
}

/// Handles `get_stars` (`Read` tier), filtering blacklisted peers/senders and wrapping in `[external data]`.
pub async fn handle_get_stars<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetStarsInput = parse_args(arguments)?;

    let peer_ref = match input.peer.as_deref() {
        Some(raw) => Some(PeerRef::parse(raw)?),
        None => match input.mode {
            StarsQueryModeArg::Status
            | StarsQueryModeArg::Transactions
            | StarsQueryModeArg::Subscriptions
            | StarsQueryModeArg::SavedGifts => Some(PeerRef::Me),
            StarsQueryModeArg::TopupOptions | StarsQueryModeArg::AvailableGifts => None,
        },
    };
    let (_, peer_id) = policy
        .check_tool_gate_resolved("get_stars", peer_ref.as_ref())
        .await?;

    let query = match input.mode {
        StarsQueryModeArg::Status => StarsQuery::Status {
            peer_id,
            ton: input.ton.unwrap_or(false),
        },
        StarsQueryModeArg::Transactions => StarsQuery::Transactions {
            peer_id,
            ton: input.ton.unwrap_or(false),
            inbound: input.inbound.unwrap_or(false),
            outbound: input.outbound.unwrap_or(false),
            offset: input.offset.unwrap_or_default(),
            limit: clamp_limit(input.limit, 50, 100),
        },
        StarsQueryModeArg::Subscriptions => StarsQuery::Subscriptions {
            peer_id,
            offset: input.offset.unwrap_or_default(),
        },
        StarsQueryModeArg::TopupOptions => StarsQuery::TopupOptions,
        StarsQueryModeArg::AvailableGifts => StarsQuery::AvailableGifts,
        StarsQueryModeArg::SavedGifts => StarsQuery::SavedGifts {
            peer_id,
            offset: input.offset.unwrap_or_default(),
            limit: clamp_limit(input.limit, 50, 100),
        },
    };

    let mut result = policy.backend().get_stars(query).await?;

    match &mut result {
        StarsQueryResult::Transactions { transactions, .. } => {
            let blacklisted = policy.filter().blacklisted_set()?;
            transactions.retain(|tx| {
                tx.peer_id
                    .as_ref()
                    .is_none_or(|id| !blacklisted.contains(id))
            });
        }
        StarsQueryResult::Subscriptions { subscriptions, .. } => {
            if !policy.filter().blacklisted_set()?.is_empty() {
                for sub in subscriptions.iter() {
                    if let Some(ref sub_peer) = sub.peer_id {
                        policy.ensure_target_migration_checked(sub_peer).await?;
                    }
                }
            }
            let blacklisted = policy.filter().blacklisted_set()?;
            subscriptions.retain(|sub| {
                sub.peer_id
                    .as_ref()
                    .is_none_or(|id| !blacklisted.contains(id))
            });
        }
        StarsQueryResult::SavedGifts { count, gifts, .. } => {
            let initial_blacklisted = policy.filter().blacklisted_set()?;
            if !initial_blacklisted.is_empty() {
                for gift in gifts.iter() {
                    if let Some(ref from_id) = gift.from_id {
                        policy.ensure_target_migration_checked(from_id).await?;
                    }
                    for embedded_id in &gift.embedded_peer_ids {
                        policy.ensure_target_migration_checked(embedded_id).await?;
                    }
                }
            }
            let blacklisted = policy.filter().blacklisted_set()?;
            let before = gifts.len();
            let mut filtered = Vec::with_capacity(gifts.len());
            for gift in std::mem::take(gifts) {
                if saved_gift_allowed_in_listing(policy, &gift, &blacklisted).await? {
                    filtered.push(gift);
                }
            }
            *gifts = filtered;
            let removed = before.saturating_sub(gifts.len());
            if removed > 0 {
                *count = (*count - removed as i32).max(gifts.len() as i32);
            }
        }
        _ => {}
    }

    render_external_result(policy, "get_stars", &result)
}

/// Handles `stars_action` (`Money` tier, `high_risk = true`), enforcing kill-switch, send whitelist, and rate limiting for paid reactions.
pub async fn handle_stars_action<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: StarsActionInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("stars_action")?;

    match input.action {
        StarsActionKindArg::PaidReaction => {
            let raw_chat = input.chat.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    "chat is required for paid_reaction",
                )
            })?;
            let message_id = input.message_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_id is required for paid_reaction",
                )
            })?;
            if message_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "message_id must be positive for paid_reaction",
                ));
            }
            let count = input.count.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "count is required for paid_reaction",
                )
            })?;
            if count <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "count must be positive for paid_reaction",
                ));
            }

            policy.ensure_sending_not_paused()?;

            let peer_ref = PeerRef::parse(raw_chat)?;
            let chat_id = policy.resolve_and_check_send_destination(&peer_ref).await?;
            ensure_message_not_blacklisted(policy, &chat_id, i64::from(message_id)).await?;

            let privacy = match input.privacy.unwrap_or(PaidReactionPrivacyArg::Default) {
                PaidReactionPrivacyArg::Default => PaidReactionPrivacyMode::Default,
                PaidReactionPrivacyArg::Anonymous => PaidReactionPrivacyMode::Anonymous,
                PaidReactionPrivacyArg::Peer => {
                    let raw_priv_peer = input.privacy_peer.as_deref().ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "privacy_peer is required when privacy is peer",
                        )
                    })?;
                    let priv_peer = PeerRef::parse(raw_priv_peer)?;
                    let resolved = resolve_read_peer_id(policy, &priv_peer).await?;
                    PaidReactionPrivacyMode::Peer { peer_id: resolved }
                }
            };
            record_gate_check_audit(policy, meta, Some(&chat_id))?;

            let action = StarsAction::PaidReaction {
                chat_id: chat_id.clone(),
                message_id,
                count,
                privacy,
            };

            let (outcome, _) = execute_rate_limited_send_action(policy, &chat_id, || async {
                let audit = AuditEvent::new("pre_stars_paid_reaction", "stars_action")
                    .with_target_peer(chat_id.as_str())
                    .with_high_risk(true);
                policy.storage().record_audit(&audit)?;
                policy.backend().stars_action(action).await
            })
            .await?;

            render_external_result(policy, "stars_action", &outcome)
        }
        StarsActionKindArg::Subscription => {
            const MAX_SUBSCRIPTION_LOOKUP_PAGES: usize = 5;
            let subscription_id = input
                .subscription_id
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "non-empty subscription_id is required for subscription action",
                    )
                })?;
            let canceled = input.canceled.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "canceled (true or false) is required for subscription action",
                )
            })?;
            policy.ensure_sending_not_paused()?;

            let peer_id = match input.peer.as_deref() {
                Some(raw) => {
                    let peer = PeerRef::parse(raw)?;
                    resolve_read_peer_id(policy, &peer).await?
                }
                None => resolve_read_peer_id(policy, &PeerRef::Me).await?,
            };

            let mut offset = String::new();
            let mut found_sub: Option<StarsSubscriptionInfo> = None;
            for page in 0..MAX_SUBSCRIPTION_LOOKUP_PAGES {
                let res = policy
                    .backend()
                    .get_stars(StarsQuery::Subscriptions {
                        peer_id: Some(peer_id.clone()),
                        offset: offset.clone(),
                    })
                    .await?;
                let StarsQueryResult::Subscriptions {
                    subscriptions,
                    next_offset,
                    ..
                } = res
                else {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "unexpected backend response while looking up Stars subscription",
                    ));
                };
                if let Some(sub) = subscriptions.into_iter().find(|s| s.id == subscription_id) {
                    found_sub = Some(sub);
                    break;
                }
                match next_offset {
                    Some(next)
                        if !next.is_empty()
                            && next != offset
                            && page + 1 < MAX_SUBSCRIPTION_LOOKUP_PAGES =>
                    {
                        offset = next;
                    }
                    _ => break,
                }
            }
            let sub = found_sub.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!(
                        "stars subscription '{subscription_id}' not found or could not be verified"
                    ),
                )
            })?;

            let target_peer = match sub.peer_id {
                Some(sub_peer) => {
                    policy
                        .resolve_and_check_send_destination(&PeerRef::Id(sub_peer))
                        .await?
                }
                None => {
                    if policy.effective_whitelist_mode_async().await? == WhitelistMode::Strict {
                        return Err(SecurityError::new(
                            SecurityReason::NotWhitelisted,
                            "subscription counterparty is unknown and cannot be verified against send_whitelist in strict mode",
                        ));
                    }
                    policy
                        .resolve_and_check_send_destination(&PeerRef::Id(peer_id.clone()))
                        .await?
                }
            };
            record_gate_check_audit(policy, meta, Some(&target_peer))?;

            let (outcome, _) = execute_rate_limited_send_action(policy, &target_peer, || async {
                let audit = AuditEvent::new("pre_stars_subscription", "stars_action")
                    .with_target_peer(target_peer.as_str())
                    .with_high_risk(true);
                policy.storage().record_audit(&audit)?;
                policy
                    .backend()
                    .stars_action(StarsAction::Subscription {
                        peer_id: Some(peer_id),
                        subscription_id,
                        canceled,
                    })
                    .await
            })
            .await?;
            render_external_result(policy, "stars_action", &outcome)
        }
        StarsActionKindArg::SaveGift => {
            let (target, target_peer) = resolve_gift_target(policy, input.target).await?;
            record_gate_check_audit(policy, meta, target_peer.as_ref())?;
            let mut audit =
                AuditEvent::new("pre_stars_save_gift", "stars_action").with_high_risk(true);
            if let Some(peer) = target_peer.as_ref() {
                audit = audit.with_target_peer(peer.as_str());
            }
            policy.storage().record_audit(&audit)?;

            let outcome = policy
                .backend()
                .stars_action(StarsAction::SaveGift {
                    target,
                    unsave: input.unsave.unwrap_or(false),
                })
                .await?;
            render_external_result(policy, "stars_action", &outcome)
        }
        StarsActionKindArg::ConvertGift => {
            let (target, target_peer) = resolve_gift_target(policy, input.target).await?;
            if input.confirm != Some(true) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "convert_gift permanently destroys the gift and requires explicit confirm: true",
                ));
            }
            record_gate_check_audit(policy, meta, target_peer.as_ref())?;
            let rate_limit_peer = target_peer.clone().unwrap_or_else(CanonicalChatId::me);
            let (outcome, _) =
                execute_rate_limited_send_action(policy, &rate_limit_peer, || async {
                    let mut audit = AuditEvent::new("pre_stars_convert_gift", "stars_action")
                        .with_high_risk(true);
                    if let Some(peer) = target_peer.as_ref() {
                        audit = audit.with_target_peer(peer.as_str());
                    }
                    policy.storage().record_audit(&audit)?;
                    policy
                        .backend()
                        .stars_action(StarsAction::ConvertGift { target })
                        .await
                })
                .await?;
            render_external_result(policy, "stars_action", &outcome)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use jiff::Timestamp;
    use serde_json::{Value, json};

    use super::{handle_get_stars, handle_stars_action};
    use crate::backend::mock::MockBackend;
    use crate::backend::{MigrationProbe, TelegramBackend};
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{
        AccountSession, AccountSettingsQuery, AccountSettingsResult, BackendStatus, BoostsQuery,
        BoostsResult, BusinessQuery, BusinessQueryResult, ButtonPressOutcome, CanonicalChatId,
        ChatActionKind, ChatAdminQuery, ChatAdminResult, ChatFolder, ChatInfo, ChatMember,
        ChatOrganizeAction, ContactAction, ContactEntry, Dialog, DownloadedMedia, DraftMessage,
        EditChatSettingsAction, FactCheckAction, ForumTopic, GroupCallInfo, InlineQueryResultSet,
        InviteLinkAction, InviteLinkInfo, JoinOrCreateAction, JoinOrCreateOutcome,
        ManageBusinessAction, ManageBusinessOutcome, Message, MessageEntity, ModerateMemberAction,
        PeerKind, PeerRef, PinnedChat, PollActionKind, PollInfo, PresetId, ProfileUpdateAction,
        PublishStoryAction, PublishStoryOutcome, ReportContentAction, ReportOutcome, ResolvedPeer,
        SavedGiftTarget, SavedStarGiftInfo, SecurityError, SecurityReason, StarGiftInfo,
        StarsAction, StarsActionOutcome, StarsBalanceInfo, StarsQuery, StarsQueryResult,
        StarsSubscriptionInfo, StickersQuery, StickersResult, StoriesQuery, StoriesResult,
        StoryInteractAction, StructuredMessage, ToolTier, TopicAction, UpdateEvent,
        UpdatePrivacyAction, UserProfile, WebPreview,
    };

    fn self_id() -> CanonicalChatId {
        CanonicalChatId::parse("5555").unwrap()
    }

    fn alice_id() -> CanonicalChatId {
        CanonicalChatId::parse("1001").unwrap()
    }

    fn bob_id() -> CanonicalChatId {
        CanonicalChatId::parse("2002").unwrap()
    }

    fn blocked_id() -> CanonicalChatId {
        CanonicalChatId::parse("9009").unwrap()
    }

    fn old_group_id() -> CanonicalChatId {
        CanonicalChatId::parse("-42").unwrap()
    }

    fn migrated_channel_id() -> CanonicalChatId {
        CanonicalChatId::parse("-1000000004200").unwrap()
    }

    fn sample_gift(
        saved_id: Option<i64>,
        msg_id: Option<i32>,
        from_id: Option<CanonicalChatId>,
        embedded_peer_ids: Vec<CanonicalChatId>,
        title: &str,
    ) -> SavedStarGiftInfo {
        SavedStarGiftInfo {
            saved_id,
            msg_id,
            from_id,
            embedded_peer_ids,
            date: 1_700_000_000,
            gift: StarGiftInfo {
                id: 1,
                title: Some(title.to_string()),
                stars: 100,
                convert_stars: 60,
                limited: false,
                sold_out: false,
                availability_remains: None,
                availability_total: None,
            },
            message: None,
            unsaved: false,
            convert_stars: Some(60),
        }
    }

    fn sample_message(id: i64, chat: &CanonicalChatId, sender: &CanonicalChatId) -> Message {
        Message {
            id,
            chat_id: chat.clone(),
            sender_id: Some(sender.clone()),
            sender_name: Some("User".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000 + id,
            text: "gift".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        }
    }

    fn sample_sub(id: &str, peer_id: Option<CanonicalChatId>) -> StarsSubscriptionInfo {
        StarsSubscriptionInfo {
            id: id.to_string(),
            peer_id,
            title: Some("Sub".to_string()),
            until_date: 1_800_000_000,
            canceled: false,
            can_refulfill: true,
            amount: 50,
            period: 2_592_000,
        }
    }

    fn setup_policy(
        whitelist_mode: WhitelistMode,
    ) -> (Arc<Storage>, Arc<MockBackend>, PolicyEngine<MockBackend>) {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        storage
            .add_whitelisted_chat(&PinnedChat::new(alice_id()), 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked_id(), Some("Blocked"), 1_000)
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        backend.set_self_user_id(Some(self_id()));
        backend.upsert_dialog(Dialog {
            chat_id: alice_id(),
            kind: PeerKind::User,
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
        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));
        (storage, backend, policy)
    }

    fn parse_payload(res: &rmcp::model::CallToolResult) -> Value {
        serde_json::to_value(res.structured_content.as_ref().unwrap()).unwrap()
    }

    struct PaginatedSubBackend {
        inner: Arc<MockBackend>,
        pages: Vec<Vec<StarsSubscriptionInfo>>,
        fail_stars_action: AtomicBool,
    }

    #[async_trait]
    impl TelegramBackend for PaginatedSubBackend {
        async fn self_user_id(&self) -> Result<Option<CanonicalChatId>, SecurityError> {
            self.inner.self_user_id().await
        }
        async fn chat_migration_counterpart(
            &self,
            chat_id: &CanonicalChatId,
        ) -> Result<MigrationProbe, SecurityError> {
            self.inner.chat_migration_counterpart(chat_id).await
        }
        async fn get_status(&self) -> Result<BackendStatus, SecurityError> {
            self.inner.get_status().await
        }
        async fn get_updates(
            &self,
            limit: usize,
            offset: Option<i64>,
        ) -> Result<Vec<UpdateEvent>, SecurityError> {
            self.inner.get_updates(limit, offset).await
        }
        async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError> {
            self.inner.get_sessions().await
        }
        async fn terminate_session(&self, session_hash: i64) -> Result<bool, SecurityError> {
            self.inner.terminate_session(session_hash).await
        }
        async fn resolve_username(&self, username: &str) -> Result<ResolvedPeer, SecurityError> {
            self.inner.resolve_username(username).await
        }
        async fn resolve_peer(&self, peer: &PeerRef) -> Result<ResolvedPeer, SecurityError> {
            self.inner.resolve_peer(peer).await
        }
        async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
            self.inner.list_dialogs(limit).await
        }
        async fn search_dialogs(
            &self,
            query: &str,
            limit: usize,
        ) -> Result<Vec<Dialog>, SecurityError> {
            self.inner.search_dialogs(query, limit).await
        }
        async fn get_chat_info(
            &self,
            chat_id: &CanonicalChatId,
        ) -> Result<ChatInfo, SecurityError> {
            self.inner.get_chat_info(chat_id).await
        }
        async fn get_chat_members(
            &self,
            chat_id: &CanonicalChatId,
            limit: usize,
        ) -> Result<Vec<ChatMember>, SecurityError> {
            self.inner.get_chat_members(chat_id, limit).await
        }
        async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError> {
            self.inner.get_contacts().await
        }
        async fn get_user(&self, peer: &CanonicalChatId) -> Result<UserProfile, SecurityError> {
            self.inner.get_user(peer).await
        }
        async fn manage_contact(
            &self,
            action: ContactAction,
        ) -> Result<ContactEntry, SecurityError> {
            self.inner.manage_contact(action).await
        }
        async fn read_messages(
            &self,
            chat_id: &CanonicalChatId,
            limit: usize,
            offset_id: Option<i64>,
        ) -> Result<Vec<Message>, SecurityError> {
            self.inner.read_messages(chat_id, limit, offset_id).await
        }
        async fn search_messages(
            &self,
            chat_id: Option<&CanonicalChatId>,
            query: &str,
            limit: usize,
        ) -> Result<Vec<Message>, SecurityError> {
            self.inner.search_messages(chat_id, query, limit).await
        }
        async fn get_message_meta(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
        ) -> Result<Message, SecurityError> {
            self.inner.get_message_meta(chat_id, message_id).await
        }
        async fn get_message_by_global_id(
            &self,
            message_id: i64,
        ) -> Result<Message, SecurityError> {
            self.inner.get_message_by_global_id(message_id).await
        }
        async fn download_media_bytes(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            max_bytes: u64,
        ) -> Result<DownloadedMedia, SecurityError> {
            self.inner
                .download_media_bytes(chat_id, message_id, max_bytes)
                .await
        }
        async fn download_media(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            dest_path: &std::path::Path,
        ) -> Result<std::path::PathBuf, SecurityError> {
            self.inner
                .download_media(chat_id, message_id, dest_path)
                .await
        }
        async fn get_web_preview(&self, url: &str) -> Result<WebPreview, SecurityError> {
            self.inner.get_web_preview(url).await
        }
        async fn send_message(
            &self,
            chat_id: &CanonicalChatId,
            text: &str,
            entities: &[MessageEntity],
            reply_to_message_id: Option<i64>,
        ) -> Result<i64, SecurityError> {
            self.inner
                .send_message(chat_id, text, entities, reply_to_message_id)
                .await
        }
        async fn send_media(
            &self,
            chat_id: &CanonicalChatId,
            file_path: &std::path::Path,
            caption: Option<&str>,
            entities: &[MessageEntity],
            reply_to_message_id: Option<i64>,
        ) -> Result<i64, SecurityError> {
            self.inner
                .send_media(chat_id, file_path, caption, entities, reply_to_message_id)
                .await
        }
        async fn send_structured(
            &self,
            chat_id: &CanonicalChatId,
            payload: &StructuredMessage,
        ) -> Result<i64, SecurityError> {
            self.inner.send_structured(chat_id, payload).await
        }
        async fn edit_message(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            text: &str,
            entities: &[MessageEntity],
        ) -> Result<(), SecurityError> {
            self.inner
                .edit_message(chat_id, message_id, text, entities)
                .await
        }
        async fn forward_messages(
            &self,
            from_chat_id: &CanonicalChatId,
            to_chat_id: &CanonicalChatId,
            message_ids: &[i64],
        ) -> Result<Vec<i64>, SecurityError> {
            self.inner
                .forward_messages(from_chat_id, to_chat_id, message_ids)
                .await
        }
        async fn send_typing(
            &self,
            chat_id: &CanonicalChatId,
            action: ChatActionKind,
        ) -> Result<(), SecurityError> {
            self.inner.send_typing(chat_id, action).await
        }
        async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError> {
            self.inner.get_drafts().await
        }
        async fn save_draft(
            &self,
            chat_id: &CanonicalChatId,
            text: &str,
            entities: &[MessageEntity],
            reply_to_message_id: Option<i64>,
        ) -> Result<(), SecurityError> {
            self.inner
                .save_draft(chat_id, text, entities, reply_to_message_id)
                .await
        }
        async fn clear_drafts(
            &self,
            chat_id: Option<&CanonicalChatId>,
        ) -> Result<(), SecurityError> {
            self.inner.clear_drafts(chat_id).await
        }
        async fn delete_messages(
            &self,
            chat_id: &CanonicalChatId,
            message_ids: &[i64],
            revoke: bool,
        ) -> Result<usize, SecurityError> {
            self.inner
                .delete_messages(chat_id, message_ids, revoke)
                .await
        }
        async fn send_reaction(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            emoji: Option<&str>,
            big: bool,
        ) -> Result<(), SecurityError> {
            self.inner
                .send_reaction(chat_id, message_id, emoji, big)
                .await
        }
        async fn mark_as_read(
            &self,
            chat_id: &CanonicalChatId,
            max_id: Option<i64>,
        ) -> Result<(), SecurityError> {
            self.inner.mark_as_read(chat_id, max_id).await
        }
        async fn get_reaction_catalog(
            &self,
            chat_id: &CanonicalChatId,
        ) -> Result<Vec<String>, SecurityError> {
            self.inner.get_reaction_catalog(chat_id).await
        }
        async fn get_poll(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
        ) -> Result<PollInfo, SecurityError> {
            self.inner.get_poll(chat_id, message_id).await
        }
        async fn inline_query(
            &self,
            bot: &CanonicalChatId,
            chat_id: Option<&CanonicalChatId>,
            query: &str,
            offset: Option<&str>,
        ) -> Result<InlineQueryResultSet, SecurityError> {
            self.inner.inline_query(bot, chat_id, query, offset).await
        }
        async fn inline_query_send(
            &self,
            chat_id: &CanonicalChatId,
            query_id: i64,
            result_id: &str,
            reply_to_message_id: Option<i64>,
        ) -> Result<i64, SecurityError> {
            self.inner
                .inline_query_send(chat_id, query_id, result_id, reply_to_message_id)
                .await
        }
        async fn press_button(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            callback_data: Option<&[u8]>,
            button_text: Option<&str>,
        ) -> Result<ButtonPressOutcome, SecurityError> {
            self.inner
                .press_button(chat_id, message_id, callback_data, button_text)
                .await
        }
        async fn poll_action(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            action: PollActionKind,
        ) -> Result<PollInfo, SecurityError> {
            self.inner.poll_action(chat_id, message_id, action).await
        }
        async fn pin_message(
            &self,
            chat_id: &CanonicalChatId,
            message_id: i64,
            pin: bool,
            notify: bool,
        ) -> Result<(), SecurityError> {
            self.inner
                .pin_message(chat_id, message_id, pin, notify)
                .await
        }
        async fn list_topics(
            &self,
            chat_id: &CanonicalChatId,
            limit: usize,
        ) -> Result<Vec<ForumTopic>, SecurityError> {
            self.inner.list_topics(chat_id, limit).await
        }
        async fn manage_topic(
            &self,
            chat_id: &CanonicalChatId,
            action: TopicAction,
        ) -> Result<ForumTopic, SecurityError> {
            self.inner.manage_topic(chat_id, action).await
        }
        async fn delete_topic(
            &self,
            chat_id: &CanonicalChatId,
            topic_id: i32,
        ) -> Result<bool, SecurityError> {
            self.inner.delete_topic(chat_id, topic_id).await
        }
        async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError> {
            self.inner.get_folders().await
        }
        async fn save_folder(&self, folder: &ChatFolder) -> Result<ChatFolder, SecurityError> {
            self.inner.save_folder(folder).await
        }
        async fn delete_folder(&self, folder_id: i32) -> Result<bool, SecurityError> {
            self.inner.delete_folder(folder_id).await
        }
        async fn organize_chat(
            &self,
            chat_id: &CanonicalChatId,
            action: ChatOrganizeAction,
        ) -> Result<(), SecurityError> {
            self.inner.organize_chat(chat_id, action).await
        }
        async fn get_chat_admin(
            &self,
            chat_id: &CanonicalChatId,
            query: ChatAdminQuery,
        ) -> Result<ChatAdminResult, SecurityError> {
            self.inner.get_chat_admin(chat_id, query).await
        }
        async fn join_or_create_chat(
            &self,
            action: JoinOrCreateAction,
        ) -> Result<JoinOrCreateOutcome, SecurityError> {
            self.inner.join_or_create_chat(action).await
        }
        async fn edit_chat_settings(
            &self,
            chat_id: &CanonicalChatId,
            action: EditChatSettingsAction,
        ) -> Result<(), SecurityError> {
            self.inner.edit_chat_settings(chat_id, action).await
        }
        async fn moderate_member(
            &self,
            chat_id: &CanonicalChatId,
            action: ModerateMemberAction,
        ) -> Result<(), SecurityError> {
            self.inner.moderate_member(chat_id, action).await
        }
        async fn manage_invite_link(
            &self,
            chat_id: &CanonicalChatId,
            action: InviteLinkAction,
        ) -> Result<InviteLinkInfo, SecurityError> {
            self.inner.manage_invite_link(chat_id, action).await
        }
        async fn manage_fact_check(
            &self,
            chat_id: &CanonicalChatId,
            action: FactCheckAction,
        ) -> Result<(), SecurityError> {
            self.inner.manage_fact_check(chat_id, action).await
        }
        async fn report_content(
            &self,
            action: ReportContentAction,
        ) -> Result<ReportOutcome, SecurityError> {
            self.inner.report_content(action).await
        }
        async fn leave_chat(&self, chat_id: &CanonicalChatId) -> Result<(), SecurityError> {
            self.inner.leave_chat(chat_id).await
        }
        async fn get_stories(&self, query: StoriesQuery) -> Result<StoriesResult, SecurityError> {
            self.inner.get_stories(query).await
        }
        async fn interact_story(&self, action: StoryInteractAction) -> Result<(), SecurityError> {
            self.inner.interact_story(action).await
        }
        async fn publish_story(
            &self,
            action: PublishStoryAction,
        ) -> Result<PublishStoryOutcome, SecurityError> {
            self.inner.publish_story(action).await
        }
        async fn delete_stories(
            &self,
            peer_id: &CanonicalChatId,
            story_ids: &[i32],
        ) -> Result<Vec<i32>, SecurityError> {
            self.inner.delete_stories(peer_id, story_ids).await
        }
        async fn get_stickers(
            &self,
            query: StickersQuery,
        ) -> Result<StickersResult, SecurityError> {
            self.inner.get_stickers(query).await
        }
        async fn get_boosts(&self, query: BoostsQuery) -> Result<BoostsResult, SecurityError> {
            self.inner.get_boosts(query).await
        }
        async fn get_group_call(
            &self,
            chat_id: &CanonicalChatId,
            include_participants: bool,
            limit: usize,
        ) -> Result<GroupCallInfo, SecurityError> {
            self.inner
                .get_group_call(chat_id, include_participants, limit)
                .await
        }
        async fn get_account_settings(
            &self,
            query: AccountSettingsQuery,
        ) -> Result<AccountSettingsResult, SecurityError> {
            self.inner.get_account_settings(query).await
        }
        async fn update_profile(&self, action: ProfileUpdateAction) -> Result<(), SecurityError> {
            self.inner.update_profile(action).await
        }
        async fn update_privacy(&self, action: UpdatePrivacyAction) -> Result<(), SecurityError> {
            self.inner.update_privacy(action).await
        }
        async fn get_business(
            &self,
            query: BusinessQuery,
        ) -> Result<BusinessQueryResult, SecurityError> {
            self.inner.get_business(query).await
        }
        async fn manage_business(
            &self,
            action: ManageBusinessAction,
        ) -> Result<ManageBusinessOutcome, SecurityError> {
            self.inner.manage_business(action).await
        }
        async fn delete_business_link(&self, slug: &str) -> Result<bool, SecurityError> {
            self.inner.delete_business_link(slug).await
        }
        async fn get_stars(&self, query: StarsQuery) -> Result<StarsQueryResult, SecurityError> {
            if let StarsQuery::Subscriptions { offset, .. } = query {
                let idx = if offset.is_empty() {
                    0
                } else {
                    offset.parse::<usize>().unwrap_or(self.pages.len())
                };
                let subscriptions = self.pages.get(idx).cloned().unwrap_or_default();
                let next_offset = (idx + 1 < self.pages.len()).then(|| (idx + 1).to_string());
                return Ok(StarsQueryResult::Subscriptions {
                    balance: StarsBalanceInfo {
                        balance_amount: 100,
                        balance_nanos: 0,
                        ton: false,
                    },
                    subscriptions,
                    next_offset,
                });
            }
            self.inner.get_stars(query).await
        }
        async fn inspect_saved_star_gift(
            &self,
            target: &SavedGiftTarget,
        ) -> Result<Option<SavedStarGiftInfo>, SecurityError> {
            self.inner.inspect_saved_star_gift(target).await
        }
        async fn stars_action(
            &self,
            action: StarsAction,
        ) -> Result<StarsActionOutcome, SecurityError> {
            if self.fail_stars_action.swap(false, Ordering::SeqCst) {
                return Err(SecurityError::new(
                    SecurityReason::UpstreamError,
                    "simulated upstream failure",
                ));
            }
            self.inner.stars_action(action).await
        }
    }

    #[tokio::test]
    async fn get_stars_saved_gifts_drops_embedded_blacklist_and_unverified_hidden_senders() {
        let (_storage, backend, policy) = setup_policy(WhitelistMode::Strict);
        backend.push_message(sample_message(700, &blocked_id(), &blocked_id()));
        backend.push_message(sample_message(702, &alice_id(), &alice_id()));
        backend.set_stars_state(
            100,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![
                sample_gift(
                    Some(1),
                    None,
                    Some(alice_id()),
                    vec![blocked_id()],
                    "embedded-blocked",
                ),
                sample_gift(Some(2), Some(700), None, vec![], "hidden-blacklisted-msg"),
                sample_gift(Some(3), Some(701), None, vec![], "hidden-missing-msg"),
                sample_gift(Some(4), Some(702), None, vec![], "hidden-allowed-msg"),
                sample_gift(
                    Some(5),
                    None,
                    Some(alice_id()),
                    vec![alice_id()],
                    "allowed-embedded",
                ),
            ],
        );

        let res = handle_get_stars(
            &policy,
            json!({ "mode": "saved_gifts" }).as_object().cloned(),
        )
        .await
        .unwrap();
        let body = parse_payload(&res);
        let gifts = body["payload"]["gifts"].as_array().unwrap();
        assert_eq!(body["payload"]["count"], 2);
        assert_eq!(gifts.len(), 2);
        let titles: Vec<&str> = gifts
            .iter()
            .map(|g| g["gift"]["title"].as_str().unwrap())
            .collect();
        assert_eq!(titles, vec!["hidden-allowed-msg", "allowed-embedded"]);
    }

    #[tokio::test]
    async fn stars_action_chat_saved_and_slug_enforce_inspection_embedded_peers_and_hidden_names() {
        let (storage, backend, policy) = setup_policy(WhitelistMode::Strict);
        backend.push_message(sample_message(700, &blocked_id(), &blocked_id()));
        backend.push_message(sample_message(702, &alice_id(), &alice_id()));

        // Missing gift fails closed for both ChatSaved and Slug.
        let missing_chat = handle_stars_action(
            &policy,
            json!({
                "action": "save_gift",
                "target": { "kind": "chat_saved", "peer": "1001", "saved_id": 999 }
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(missing_chat.reason, SecurityReason::DestinationMissing);

        let missing_slug = handle_stars_action(
            &policy,
            json!({
                "action": "save_gift",
                "target": { "kind": "slug", "slug": "missing-slug" }
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(missing_slug.reason, SecurityReason::DestinationMissing);

        backend.set_stars_state(
            100,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![
                sample_gift(
                    Some(10),
                    None,
                    Some(blocked_id()),
                    vec![],
                    "slug-from-blocked",
                ),
                sample_gift(
                    Some(11),
                    None,
                    Some(alice_id()),
                    vec![blocked_id()],
                    "slug-embedded-blocked",
                ),
                sample_gift(Some(12), Some(700), None, vec![], "slug-hidden-blocked"),
                sample_gift(Some(13), Some(701), None, vec![], "slug-hidden-missing"),
                sample_gift(Some(14), Some(702), None, vec![], "slug-hidden-allowed"),
                sample_gift(
                    Some(15),
                    None,
                    Some(alice_id()),
                    vec![alice_id()],
                    "slug-allowed",
                ),
            ],
        );

        for (saved_id, slug, expected) in [
            (10, "slug-from-blocked", SecurityReason::ReadBlacklisted),
            (11, "slug-embedded-blocked", SecurityReason::ReadBlacklisted),
            (12, "slug-hidden-blocked", SecurityReason::ReadBlacklisted),
            (13, "slug-hidden-missing", SecurityReason::InvalidInput),
        ] {
            let err_chat = handle_stars_action(
                &policy,
                json!({
                    "action": "save_gift",
                    "target": { "kind": "chat_saved", "peer": "1001", "saved_id": saved_id }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err_chat.reason, expected, "chat_saved saved_id={saved_id}");

            let err_slug = handle_stars_action(
                &policy,
                json!({
                    "action": "save_gift",
                    "target": { "kind": "slug", "slug": slug }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err_slug.reason, expected, "slug={slug}");
        }

        // Allowed hidden-name and allowed normal gifts succeed.
        handle_stars_action(
            &policy,
            json!({
                "action": "save_gift",
                "target": { "kind": "chat_saved", "peer": "1001", "saved_id": 14 }
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        handle_stars_action(
            &policy,
            json!({
                "action": "convert_gift",
                "target": { "kind": "slug", "slug": "slug-allowed" },
                "confirm": true
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();

        // Slug also checks PeerRef::Me against read_blacklist.
        storage
            .add_blacklisted_chat(&self_id(), Some("Self"), 1_000)
            .unwrap();
        let err_me = handle_stars_action(
            &policy,
            json!({
                "action": "save_gift",
                "target": { "kind": "slug", "slug": "slug-hidden-allowed" }
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_me.reason, SecurityReason::ReadBlacklisted);
    }

    #[tokio::test]
    async fn stars_action_convert_gift_requires_confirm_and_uses_rate_limiter() {
        let (storage, backend, policy) = setup_policy(WhitelistMode::Strict);
        backend.push_message(sample_message(702, &alice_id(), &alice_id()));
        backend.set_stars_state(
            100,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![sample_gift(
                Some(20),
                Some(702),
                Some(alice_id()),
                vec![],
                "convertible",
            )],
        );

        let hits_before = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();

        for bad_args in [
            json!({ "action": "convert_gift", "target": { "kind": "user_message", "msg_id": 702 } }),
            json!({ "action": "convert_gift", "target": { "kind": "user_message", "msg_id": 702 }, "confirm": false }),
        ] {
            let err = handle_stars_action(&policy, bad_args.as_object().cloned())
                .await
                .unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput);
        }

        let hits_after_reject = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        assert_eq!(hits_after_reject, hits_before);

        handle_stars_action(
            &policy,
            json!({
                "action": "convert_gift",
                "target": { "kind": "user_message", "msg_id": 702 },
                "confirm": true
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();

        let hits_after_ok = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        assert_eq!(hits_after_ok, hits_before + 1);
    }

    #[tokio::test]
    async fn stars_action_subscription_enforces_canceled_pause_lookup_blacklist_whitelist_and_rate_limit()
     {
        let (storage, backend, policy) = setup_policy(WhitelistMode::Strict);
        storage
            .add_blacklisted_chat(&old_group_id(), Some("OldGroup"), 1_000)
            .unwrap();
        backend.set_chat_migration(&old_group_id(), &migrated_channel_id());
        backend.set_stars_state(
            100,
            vec![],
            vec![
                sample_sub("sub_allowed", Some(alice_id())),
                sample_sub("sub_unwl", Some(bob_id())),
                sample_sub("sub_blk", Some(blocked_id())),
                sample_sub("sub_migrated", Some(migrated_channel_id())),
                sample_sub("sub_anon", None),
            ],
            vec![],
            vec![],
            vec![],
        );

        // Missing canceled fails closed.
        let err_canceled = handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_allowed" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_canceled.reason, SecurityReason::InvalidInput);

        // sending_paused blocks subscription mutations.
        storage.set_sending_paused(true).unwrap();
        let err_paused = handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_allowed", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_paused.reason, SecurityReason::SendingPaused);
        storage.set_sending_paused(false).unwrap();

        // Unknown subscription fails closed.
        let err_missing = handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_missing", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_missing.reason, SecurityReason::DestinationMissing);

        // Blacklisted direct & migrated counterparties fail closed.
        for sub_id in ["sub_blk", "sub_migrated"] {
            let err = handle_stars_action(
                &policy,
                json!({ "action": "subscription", "subscription_id": sub_id, "canceled": true })
                    .as_object()
                    .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.reason, SecurityReason::ReadBlacklisted, "{sub_id}");
        }

        // Unwhitelisted & unknown counterparty fail closed in Strict mode.
        for sub_id in ["sub_unwl", "sub_anon"] {
            let err = handle_stars_action(
                &policy,
                json!({ "action": "subscription", "subscription_id": sub_id, "canceled": false })
                    .as_object()
                    .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.reason, SecurityReason::NotWhitelisted, "{sub_id}");
        }

        // Whitelisted counterparty succeeds and consumes 1 rate-limit slot.
        let hits_before = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_allowed", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let hits_after = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        assert_eq!(hits_after, hits_before + 1);

        // WhitelistMode::Off allows absent sub.peer_id using resolved peer_id.
        let cfg_off = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy_off = PolicyEngine::new(cfg_off, Arc::clone(&storage), Arc::clone(&backend));
        handle_stars_action(
            &policy_off,
            json!({ "action": "subscription", "subscription_id": "sub_anon", "canceled": false })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn stars_action_subscription_searches_up_to_5_pages_and_rolls_back_on_error() {
        let (storage, inner, _) = setup_policy(WhitelistMode::Strict);
        inner.set_stars_state(
            100,
            vec![],
            vec![sample_sub("sub_page5", Some(alice_id()))],
            vec![],
            vec![],
            vec![],
        );
        let paginated = Arc::new(PaginatedSubBackend {
            inner: Arc::clone(&inner),
            pages: vec![
                vec![sample_sub("sub_p1", Some(alice_id()))],
                vec![sample_sub("sub_p2", Some(alice_id()))],
                vec![sample_sub("sub_p3", Some(alice_id()))],
                vec![sample_sub("sub_p4", Some(alice_id()))],
                vec![sample_sub("sub_page5", Some(alice_id()))],
                vec![sample_sub("sub_page6", Some(alice_id()))],
            ],
            fail_stars_action: AtomicBool::new(true),
        });
        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), paginated);

        // Page 6 is beyond the 5-page cap, so it fails closed.
        let err_p6 = handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_page6", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_p6.reason, SecurityReason::DestinationMissing);

        // Page 5 is found; simulated backend failure rolls back the rate-limit slot.
        let hits_before = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        let err_upstream = handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_page5", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_upstream.reason, SecurityReason::UpstreamError);
        let hits_after_err = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        assert_eq!(hits_after_err, hits_before);

        // Second attempt succeeds and commits 1 slot.
        handle_stars_action(
            &policy,
            json!({ "action": "subscription", "subscription_id": "sub_page5", "canceled": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let hits_after_ok = storage
            .count_rate_limit_hits(
                "global",
                Timestamp::now().as_millisecond() + 60_000,
                3_600_000,
            )
            .unwrap();
        assert_eq!(hits_after_ok, hits_before + 1);
    }

    #[tokio::test]
    async fn get_stars_saved_gifts_preserves_total_count_when_paginated() {
        let (_storage, inner, _) = setup_policy(WhitelistMode::Strict);
        let page_gifts = vec![
            sample_gift(Some(1), None, Some(alice_id()), vec![], "gift-1"),
            sample_gift(Some(2), None, Some(blocked_id()), vec![], "gift-2-blocked"),
            sample_gift(Some(3), None, Some(alice_id()), vec![], "gift-3"),
        ];

        struct TotalCountGiftsBackend {
            inner: Arc<MockBackend>,
            gifts: Vec<SavedStarGiftInfo>,
        }

        #[async_trait]
        impl TelegramBackend for TotalCountGiftsBackend {
            async fn self_user_id(&self) -> Result<Option<CanonicalChatId>, SecurityError> {
                self.inner.self_user_id().await
            }
            async fn chat_migration_counterpart(
                &self,
                chat_id: &CanonicalChatId,
            ) -> Result<MigrationProbe, SecurityError> {
                self.inner.chat_migration_counterpart(chat_id).await
            }
            async fn get_status(&self) -> Result<BackendStatus, SecurityError> {
                self.inner.get_status().await
            }
            async fn get_updates(
                &self,
                limit: usize,
                offset: Option<i64>,
            ) -> Result<Vec<UpdateEvent>, SecurityError> {
                self.inner.get_updates(limit, offset).await
            }
            async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError> {
                self.inner.get_sessions().await
            }
            async fn terminate_session(&self, session_hash: i64) -> Result<bool, SecurityError> {
                self.inner.terminate_session(session_hash).await
            }
            async fn resolve_username(
                &self,
                username: &str,
            ) -> Result<ResolvedPeer, SecurityError> {
                self.inner.resolve_username(username).await
            }
            async fn resolve_peer(&self, peer: &PeerRef) -> Result<ResolvedPeer, SecurityError> {
                self.inner.resolve_peer(peer).await
            }
            async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
                self.inner.list_dialogs(limit).await
            }
            async fn search_dialogs(
                &self,
                query: &str,
                limit: usize,
            ) -> Result<Vec<Dialog>, SecurityError> {
                self.inner.search_dialogs(query, limit).await
            }
            async fn get_chat_info(
                &self,
                chat_id: &CanonicalChatId,
            ) -> Result<ChatInfo, SecurityError> {
                self.inner.get_chat_info(chat_id).await
            }
            async fn get_chat_members(
                &self,
                chat_id: &CanonicalChatId,
                limit: usize,
            ) -> Result<Vec<ChatMember>, SecurityError> {
                self.inner.get_chat_members(chat_id, limit).await
            }
            async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError> {
                self.inner.get_contacts().await
            }
            async fn get_user(&self, peer: &CanonicalChatId) -> Result<UserProfile, SecurityError> {
                self.inner.get_user(peer).await
            }
            async fn manage_contact(
                &self,
                action: ContactAction,
            ) -> Result<ContactEntry, SecurityError> {
                self.inner.manage_contact(action).await
            }
            async fn read_messages(
                &self,
                chat_id: &CanonicalChatId,
                limit: usize,
                offset_id: Option<i64>,
            ) -> Result<Vec<Message>, SecurityError> {
                self.inner.read_messages(chat_id, limit, offset_id).await
            }
            async fn search_messages(
                &self,
                chat_id: Option<&CanonicalChatId>,
                query: &str,
                limit: usize,
            ) -> Result<Vec<Message>, SecurityError> {
                self.inner.search_messages(chat_id, query, limit).await
            }
            async fn get_message_meta(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
            ) -> Result<Message, SecurityError> {
                self.inner.get_message_meta(chat_id, message_id).await
            }
            async fn get_message_by_global_id(
                &self,
                message_id: i64,
            ) -> Result<Message, SecurityError> {
                self.inner.get_message_by_global_id(message_id).await
            }
            async fn download_media(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                dest_path: &std::path::Path,
            ) -> Result<std::path::PathBuf, SecurityError> {
                self.inner
                    .download_media(chat_id, message_id, dest_path)
                    .await
            }
            async fn download_media_bytes(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                max_bytes: u64,
            ) -> Result<crate::types::DownloadedMedia, SecurityError> {
                self.inner
                    .download_media_bytes(chat_id, message_id, max_bytes)
                    .await
            }
            async fn get_web_preview(&self, url: &str) -> Result<WebPreview, SecurityError> {
                self.inner.get_web_preview(url).await
            }
            async fn send_message(
                &self,
                chat_id: &CanonicalChatId,
                text: &str,
                entities: &[MessageEntity],
                reply_to_message_id: Option<i64>,
            ) -> Result<i64, SecurityError> {
                self.inner
                    .send_message(chat_id, text, entities, reply_to_message_id)
                    .await
            }
            async fn send_media(
                &self,
                chat_id: &CanonicalChatId,
                file_path: &std::path::Path,
                caption: Option<&str>,
                entities: &[MessageEntity],
                reply_to_message_id: Option<i64>,
            ) -> Result<i64, SecurityError> {
                self.inner
                    .send_media(chat_id, file_path, caption, entities, reply_to_message_id)
                    .await
            }
            async fn send_structured(
                &self,
                chat_id: &CanonicalChatId,
                payload: &StructuredMessage,
            ) -> Result<i64, SecurityError> {
                self.inner.send_structured(chat_id, payload).await
            }
            async fn edit_message(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                text: &str,
                entities: &[MessageEntity],
            ) -> Result<(), SecurityError> {
                self.inner
                    .edit_message(chat_id, message_id, text, entities)
                    .await
            }
            async fn forward_messages(
                &self,
                from_chat: &CanonicalChatId,
                to_chat: &CanonicalChatId,
                message_ids: &[i64],
            ) -> Result<Vec<i64>, SecurityError> {
                self.inner
                    .forward_messages(from_chat, to_chat, message_ids)
                    .await
            }
            async fn send_typing(
                &self,
                chat_id: &CanonicalChatId,
                action: ChatActionKind,
            ) -> Result<(), SecurityError> {
                self.inner.send_typing(chat_id, action).await
            }
            async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError> {
                self.inner.get_drafts().await
            }
            async fn save_draft(
                &self,
                chat_id: &CanonicalChatId,
                text: &str,
                entities: &[MessageEntity],
                reply_to_message_id: Option<i64>,
            ) -> Result<(), SecurityError> {
                self.inner
                    .save_draft(chat_id, text, entities, reply_to_message_id)
                    .await
            }
            async fn clear_drafts(
                &self,
                chat_id: Option<&CanonicalChatId>,
            ) -> Result<(), SecurityError> {
                self.inner.clear_drafts(chat_id).await
            }
            async fn delete_messages(
                &self,
                chat_id: &CanonicalChatId,
                message_ids: &[i64],
                revoke: bool,
            ) -> Result<usize, SecurityError> {
                self.inner
                    .delete_messages(chat_id, message_ids, revoke)
                    .await
            }
            async fn send_reaction(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                emoji: Option<&str>,
                big: bool,
            ) -> Result<(), SecurityError> {
                self.inner
                    .send_reaction(chat_id, message_id, emoji, big)
                    .await
            }
            async fn get_reaction_catalog(
                &self,
                chat_id: &CanonicalChatId,
            ) -> Result<Vec<String>, SecurityError> {
                self.inner.get_reaction_catalog(chat_id).await
            }
            async fn get_poll(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
            ) -> Result<PollInfo, SecurityError> {
                self.inner.get_poll(chat_id, message_id).await
            }
            async fn poll_action(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                action: PollActionKind,
            ) -> Result<PollInfo, SecurityError> {
                self.inner.poll_action(chat_id, message_id, action).await
            }
            async fn inline_query(
                &self,
                bot_id: &CanonicalChatId,
                chat_id: Option<&CanonicalChatId>,
                query: &str,
                offset: Option<&str>,
            ) -> Result<InlineQueryResultSet, SecurityError> {
                self.inner
                    .inline_query(bot_id, chat_id, query, offset)
                    .await
            }
            async fn inline_query_send(
                &self,
                chat_id: &CanonicalChatId,
                query_id: i64,
                result_id: &str,
                reply_to_message_id: Option<i64>,
            ) -> Result<i64, SecurityError> {
                self.inner
                    .inline_query_send(chat_id, query_id, result_id, reply_to_message_id)
                    .await
            }
            async fn press_button(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                callback_data: Option<&[u8]>,
                button_text: Option<&str>,
            ) -> Result<ButtonPressOutcome, SecurityError> {
                self.inner
                    .press_button(chat_id, message_id, callback_data, button_text)
                    .await
            }
            async fn organize_chat(
                &self,
                chat_id: &CanonicalChatId,
                action: ChatOrganizeAction,
            ) -> Result<(), SecurityError> {
                self.inner.organize_chat(chat_id, action).await
            }
            async fn mark_as_read(
                &self,
                chat_id: &CanonicalChatId,
                max_id: Option<i64>,
            ) -> Result<(), SecurityError> {
                self.inner.mark_as_read(chat_id, max_id).await
            }
            async fn pin_message(
                &self,
                chat_id: &CanonicalChatId,
                message_id: i64,
                pin: bool,
                notify: bool,
            ) -> Result<(), SecurityError> {
                self.inner
                    .pin_message(chat_id, message_id, pin, notify)
                    .await
            }
            async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError> {
                self.inner.get_folders().await
            }
            async fn save_folder(&self, folder: &ChatFolder) -> Result<ChatFolder, SecurityError> {
                self.inner.save_folder(folder).await
            }
            async fn delete_folder(&self, folder_id: i32) -> Result<bool, SecurityError> {
                self.inner.delete_folder(folder_id).await
            }
            async fn list_topics(
                &self,
                chat_id: &CanonicalChatId,
                limit: usize,
            ) -> Result<Vec<ForumTopic>, SecurityError> {
                self.inner.list_topics(chat_id, limit).await
            }
            async fn manage_topic(
                &self,
                chat_id: &CanonicalChatId,
                action: TopicAction,
            ) -> Result<ForumTopic, SecurityError> {
                self.inner.manage_topic(chat_id, action).await
            }
            async fn delete_topic(
                &self,
                chat_id: &CanonicalChatId,
                topic_id: i32,
            ) -> Result<bool, SecurityError> {
                self.inner.delete_topic(chat_id, topic_id).await
            }
            async fn get_chat_admin(
                &self,
                chat_id: &CanonicalChatId,
                query: ChatAdminQuery,
            ) -> Result<ChatAdminResult, SecurityError> {
                self.inner.get_chat_admin(chat_id, query).await
            }
            async fn join_or_create_chat(
                &self,
                action: JoinOrCreateAction,
            ) -> Result<JoinOrCreateOutcome, SecurityError> {
                self.inner.join_or_create_chat(action).await
            }
            async fn leave_chat(&self, chat_id: &CanonicalChatId) -> Result<(), SecurityError> {
                self.inner.leave_chat(chat_id).await
            }
            async fn edit_chat_settings(
                &self,
                chat_id: &CanonicalChatId,
                action: EditChatSettingsAction,
            ) -> Result<(), SecurityError> {
                self.inner.edit_chat_settings(chat_id, action).await
            }
            async fn moderate_member(
                &self,
                chat_id: &CanonicalChatId,
                action: ModerateMemberAction,
            ) -> Result<(), SecurityError> {
                self.inner.moderate_member(chat_id, action).await
            }
            async fn manage_invite_link(
                &self,
                chat_id: &CanonicalChatId,
                action: InviteLinkAction,
            ) -> Result<InviteLinkInfo, SecurityError> {
                self.inner.manage_invite_link(chat_id, action).await
            }
            async fn manage_fact_check(
                &self,
                chat_id: &CanonicalChatId,
                action: FactCheckAction,
            ) -> Result<(), SecurityError> {
                self.inner.manage_fact_check(chat_id, action).await
            }
            async fn report_content(
                &self,
                action: ReportContentAction,
            ) -> Result<ReportOutcome, SecurityError> {
                self.inner.report_content(action).await
            }
            async fn get_stories(
                &self,
                query: StoriesQuery,
            ) -> Result<StoriesResult, SecurityError> {
                self.inner.get_stories(query).await
            }
            async fn interact_story(
                &self,
                action: StoryInteractAction,
            ) -> Result<(), SecurityError> {
                self.inner.interact_story(action).await
            }
            async fn publish_story(
                &self,
                action: PublishStoryAction,
            ) -> Result<PublishStoryOutcome, SecurityError> {
                self.inner.publish_story(action).await
            }
            async fn delete_stories(
                &self,
                peer_id: &CanonicalChatId,
                story_ids: &[i32],
            ) -> Result<Vec<i32>, SecurityError> {
                self.inner.delete_stories(peer_id, story_ids).await
            }
            async fn get_stickers(
                &self,
                query: StickersQuery,
            ) -> Result<StickersResult, SecurityError> {
                self.inner.get_stickers(query).await
            }
            async fn get_boosts(&self, query: BoostsQuery) -> Result<BoostsResult, SecurityError> {
                self.inner.get_boosts(query).await
            }
            async fn get_group_call(
                &self,
                chat_id: &CanonicalChatId,
                include_participants: bool,
                limit: usize,
            ) -> Result<GroupCallInfo, SecurityError> {
                self.inner
                    .get_group_call(chat_id, include_participants, limit)
                    .await
            }
            async fn get_account_settings(
                &self,
                query: AccountSettingsQuery,
            ) -> Result<AccountSettingsResult, SecurityError> {
                self.inner.get_account_settings(query).await
            }
            async fn update_profile(
                &self,
                action: ProfileUpdateAction,
            ) -> Result<(), SecurityError> {
                self.inner.update_profile(action).await
            }
            async fn update_privacy(
                &self,
                action: UpdatePrivacyAction,
            ) -> Result<(), SecurityError> {
                self.inner.update_privacy(action).await
            }
            async fn get_business(
                &self,
                query: BusinessQuery,
            ) -> Result<BusinessQueryResult, SecurityError> {
                self.inner.get_business(query).await
            }
            async fn manage_business(
                &self,
                action: ManageBusinessAction,
            ) -> Result<ManageBusinessOutcome, SecurityError> {
                self.inner.manage_business(action).await
            }
            async fn delete_business_link(&self, slug: &str) -> Result<bool, SecurityError> {
                self.inner.delete_business_link(slug).await
            }
            async fn get_stars(
                &self,
                query: StarsQuery,
            ) -> Result<StarsQueryResult, SecurityError> {
                match query {
                    StarsQuery::SavedGifts { .. } => Ok(StarsQueryResult::SavedGifts {
                        count: 42,
                        gifts: self.gifts.clone(),
                        next_offset: Some("page2".to_string()),
                    }),
                    other => self.inner.get_stars(other).await,
                }
            }
            async fn inspect_saved_star_gift(
                &self,
                target: &SavedGiftTarget,
            ) -> Result<Option<SavedStarGiftInfo>, SecurityError> {
                self.inner.inspect_saved_star_gift(target).await
            }
            async fn stars_action(
                &self,
                action: StarsAction,
            ) -> Result<StarsActionOutcome, SecurityError> {
                self.inner.stars_action(action).await
            }
        }

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked_id(), Some("Blocked"), 1_000)
            .unwrap();
        let backend = Arc::new(TotalCountGiftsBackend {
            inner,
            gifts: page_gifts,
        });
        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, storage, backend);

        let res = handle_get_stars(
            &policy,
            json!({ "mode": "saved_gifts", "limit": 3 })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let body = parse_payload(&res);
        assert_eq!(body["payload"]["gifts"].as_array().unwrap().len(), 2);
        // Total was 42, 1 blacklisted gift stripped from this page -> 41.
        assert_eq!(body["payload"]["count"], 41);
    }
}
