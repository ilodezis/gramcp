use std::path::Path;

use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::{MessageTargetKind, collapse_signature, prepare_outgoing_text};
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, execute_rate_limited_send_action, parse_args,
    render_external_result,
};
use crate::tools::handlers::sending_editing::{
    ParseModeArg, authorize_read_peer_without_gate_audit, authorize_send_without_gate_audit,
    record_gate_check_audit,
};
use crate::types::{
    AuditEvent, CanonicalChatId, PeerRef, PublishStoryAction, SecurityError, SecurityReason,
    StoriesQuery, StoriesResult, StoryInteractAction, StoryPrivacyKind,
};

/// Query mode for `get_stories`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoriesModeArg {
    Feed,
    Peer,
    ById,
    Archive,
    Views,
    Link,
}

/// Input parameters for `get_stories`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStoriesInput {
    /// Query mode (`feed`, `peer`, `by_id`, `archive`, `views`, or `link`).
    pub mode: StoriesModeArg,
    /// Target user or channel reference (required for `peer`, `by_id`, `archive`, `views`, `link`).
    pub peer: Option<String>,
    /// Fetch hidden stories feed when `true` (for `feed`, default `false`).
    pub hidden: Option<bool>,
    /// Maximum story count (1..=100, default 50; for `feed` and `archive`).
    pub limit: Option<usize>,
    /// Story ID list (for `by_id` and `views`).
    pub story_ids: Option<Vec<i32>>,
    /// Pagination offset story ID (for `archive`, default `0`).
    pub offset_id: Option<i32>,
    /// Single story ID (for `link`).
    pub story_id: Option<i32>,
}

/// Interaction verb for `interact_story`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoryInteractActionArg {
    Read,
    React,
    Stealth,
}

/// Input parameters for `interact_story`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InteractStoryInput {
    /// Interaction verb (`read`, `react`, or `stealth`).
    pub action: StoryInteractActionArg,
    /// Target peer reference (required for `read` and `react`; subject to `send_whitelist`).
    pub peer: Option<String>,
    /// Highest story ID marked as read (for `read`).
    pub max_id: Option<i32>,
    /// Target story ID (for `react`).
    pub story_id: Option<i32>,
    /// Reaction emoji (`react`; omit to clear reaction).
    pub emoji: Option<String>,
    /// Add reaction to recent list (for `react`, default `false`).
    pub add_to_recent: Option<bool>,
    /// Erase recent view history (for `stealth`, default `true`).
    pub past: Option<bool>,
    /// Hide future story views temporarily (for `stealth`, default `true`).
    pub future: Option<bool>,
}

/// Publishing action verb for `publish_story`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublishStoryActionArg {
    Send,
    Edit,
    Pin,
    PinToTop,
}

/// Story audience visibility preset.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoryPrivacyArg {
    #[default]
    Everyone,
    Contacts,
    CloseFriends,
    SelectedContacts,
}

impl From<StoryPrivacyArg> for StoryPrivacyKind {
    fn from(value: StoryPrivacyArg) -> Self {
        match value {
            StoryPrivacyArg::Everyone => Self::Everyone,
            StoryPrivacyArg::Contacts => Self::Contacts,
            StoryPrivacyArg::CloseFriends => Self::CloseFriends,
            StoryPrivacyArg::SelectedContacts => Self::SelectedContacts,
        }
    }
}

/// Input parameters for `publish_story`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishStoryInput {
    /// Story publishing action (`send`, `edit`, `pin`, or `pin_to_top`).
    pub action: PublishStoryActionArg,
    /// Destination peer (`"me"` by default, or whitelisted channel/chat).
    pub peer: Option<String>,
    /// Media file path inside sandboxed `outbox_dir` (required for `send`, optional for `edit`).
    pub file_path: Option<String>,
    /// Optional caption (up to 1024 chars post-signature; ends with `[nosig]` to suppress footer).
    pub caption: Option<String>,
    /// Caption parse mode (`markdown`, `plain`, or `html`; default `markdown`).
    pub parse_mode: Option<ParseModeArg>,
    /// Audience visibility (`everyone`, `contacts`, or `close_friends`; required for `send`).
    pub privacy: Option<StoryPrivacyArg>,
    /// Story lifetime in seconds (for `send`, e.g. `86400`).
    pub period_seconds: Option<i32>,
    /// Pin story to profile (for `send` and `pin`).
    pub pinned: Option<bool>,
    /// Disable forwarding/saving of the published story (for `send`, default `false`).
    pub noforwards: Option<bool>,
    /// Target story ID (required for `edit`).
    pub story_id: Option<i32>,
    /// Target story IDs (required for `pin` and `pin_to_top`).
    pub story_ids: Option<Vec<i32>>,
}

/// Input parameters for `delete_stories`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteStoriesInput {
    /// Target story owner (`"me"` by default, or channel reference).
    pub peer: Option<String>,
    /// Story IDs to permanently delete.
    pub story_ids: Vec<i32>,
    /// Explicit safety confirmation; MUST be `true`.
    pub confirm: Option<bool>,
}

/// Handles `get_stories`, applying `read_blacklist` checks, structural filtering, and `[external data]`.
pub async fn handle_get_stories<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetStoriesInput = parse_args(arguments)?;

    let query = match input.mode {
        StoriesModeArg::Feed => {
            policy.check_tool_gate("get_stories", None).await?;
            StoriesQuery::Feed {
                hidden: input.hidden.unwrap_or(false),
                limit: clamp_limit(input.limit, 50, 100),
            }
        }
        StoriesModeArg::Peer => {
            let peer_id = resolve_required_read_peer(policy, input.peer.as_deref()).await?;
            StoriesQuery::Peer { peer_id }
        }
        StoriesModeArg::ById => {
            let peer_id = resolve_required_read_peer(policy, input.peer.as_deref()).await?;
            let story_ids = require_story_ids(input.story_ids)?;
            StoriesQuery::ById { peer_id, story_ids }
        }
        StoriesModeArg::Archive => {
            let peer_id = resolve_required_read_peer(policy, input.peer.as_deref()).await?;
            let offset_id = input.offset_id.unwrap_or(0);
            if offset_id < 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "offset_id cannot be negative for archive",
                ));
            }
            StoriesQuery::Archive {
                peer_id,
                offset_id,
                limit: clamp_limit(input.limit, 50, 100),
            }
        }
        StoriesModeArg::Views => {
            let peer_id = resolve_required_read_peer(policy, input.peer.as_deref()).await?;
            let story_ids = require_story_ids(input.story_ids)?;
            ensure_stories_not_blacklisted(policy, &peer_id, &story_ids).await?;
            StoriesQuery::Views { peer_id, story_ids }
        }
        StoriesModeArg::Link => {
            let peer_id = resolve_required_read_peer(policy, input.peer.as_deref()).await?;
            let story_id = input.story_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id is required for link",
                )
            })?;
            if story_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id must be positive",
                ));
            }
            ensure_stories_not_blacklisted(policy, &peer_id, &[story_id]).await?;
            StoriesQuery::Link { peer_id, story_id }
        }
    };

    let mut result = policy.backend().get_stories(query).await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    let sig = policy.effective_signature()?;

    match &mut result {
        StoriesResult::Stories { items, .. } => {
            items.retain(|s| {
                !blacklisted.contains(&s.peer_id)
                    && s.from_id.as_ref().is_none_or(|f| !blacklisted.contains(f))
                    && s.fwd_from_id
                        .as_ref()
                        .is_none_or(|f| !blacklisted.contains(f))
            });
            for item in items {
                if let Some(ref cap) = item.caption {
                    item.caption = Some(collapse_signature(cap, &sig.text, &sig.collapse_label));
                }
            }
        }
        StoriesResult::Views { viewers, counts } => {
            let single_count = counts.len() == 1;
            viewers.retain(|v| {
                if !blacklisted.contains(&v.user_id) {
                    return true;
                }
                for count in counts.iter_mut() {
                    if v.story_id == Some(count.story_id) || (v.story_id.is_none() && single_count)
                    {
                        count.views_count = count.views_count.saturating_sub(1).max(0);
                        if v.reaction.is_some() {
                            count.reactions_count = count.reactions_count.saturating_sub(1).max(0);
                        }
                    }
                }
                false
            });
        }
        StoriesResult::Link { .. } => {}
    }

    render_external_result(policy, "get_stories", &result)
}

/// Handles `interact_story` (`Send` tier), enforcing `send_whitelist` on `read`/`react` and rate limits on all actions.
pub async fn handle_interact_story<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: InteractStoryInput = parse_args(arguments)?;

    match input.action {
        StoryInteractActionArg::Read => {
            let peer = parse_required_peer(input.peer.as_deref())?;
            let (meta, peer_id) =
                authorize_send_without_gate_audit(policy, "interact_story", &peer).await?;
            let max_id = input.max_id.ok_or_else(|| {
                SecurityError::new(SecurityReason::InvalidInput, "max_id is required for read")
            })?;
            if max_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "max_id must be positive for read",
                ));
            }
            record_gate_check_audit(policy, meta, Some(&peer_id))?;
            let action = StoryInteractAction::Read {
                peer_id: peer_id.clone(),
                max_id,
            };
            execute_rate_limited_send_action(policy, &peer_id, || async {
                policy.backend().interact_story(action).await
            })
            .await?;
            render_external_result(
                policy,
                "interact_story",
                &json!({ "action": "read", "peer_id": peer_id, "max_id": max_id }),
            )
        }
        StoryInteractActionArg::React => {
            let peer = parse_required_peer(input.peer.as_deref())?;
            let (meta, peer_id) =
                authorize_send_without_gate_audit(policy, "interact_story", &peer).await?;
            let story_id = input.story_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id is required for react",
                )
            })?;
            if story_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id must be positive for react",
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
            ensure_stories_not_blacklisted(policy, &peer_id, &[story_id]).await?;
            record_gate_check_audit(policy, meta, Some(&peer_id))?;
            let action = StoryInteractAction::React {
                peer_id: peer_id.clone(),
                story_id,
                emoji: input.emoji.clone(),
                add_to_recent: input.add_to_recent.unwrap_or(false),
            };
            execute_rate_limited_send_action(policy, &peer_id, || async {
                policy.backend().interact_story(action).await
            })
            .await?;
            render_external_result(
                policy,
                "interact_story",
                &json!({
                    "action": "react",
                    "peer_id": peer_id,
                    "story_id": story_id,
                    "emoji": input.emoji,
                }),
            )
        }
        StoryInteractActionArg::Stealth => {
            let (meta, self_id) =
                authorize_send_without_gate_audit(policy, "interact_story", &PeerRef::Me).await?;
            record_gate_check_audit(policy, meta, Some(&self_id))?;
            let past = input.past.unwrap_or(true);
            let future = input.future.unwrap_or(true);
            let action = StoryInteractAction::Stealth { past, future };
            execute_rate_limited_send_action(policy, &self_id, || async {
                policy.backend().interact_story(action).await
            })
            .await?;
            render_external_result(
                policy,
                "interact_story",
                &json!({ "action": "stealth", "past": past, "future": future }),
            )
        }
    }
}

/// Handles `publish_story` (`Send` tier, `high_risk = true`) with strict whitelist, outbox sandbox, caption signature + 1024-char cap, high-risk audit, and rate-limit rollback.
pub async fn handle_publish_story<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: PublishStoryInput = parse_args(arguments)?;
    let peer = match input.peer.as_deref() {
        Some(raw) => PeerRef::parse(raw)?,
        None => PeerRef::Me,
    };
    let (meta, peer_id) = authorize_send_without_gate_audit(policy, "publish_story", &peer).await?;
    let parse_mode = input.parse_mode.unwrap_or_default().into();

    let action = match input.action {
        PublishStoryActionArg::Send => {
            let raw_path = input.file_path.as_deref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "file_path is required when publishing a story",
                )
            })?;
            let privacy_arg = input.privacy.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "privacy is required when publishing a story (choose everyone, contacts, or close_friends)",
                )
            })?;
            if matches!(privacy_arg, StoryPrivacyArg::SelectedContacts) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "selected_contacts story privacy requires explicit allow_user_ids and is not supported; choose contacts, close_friends, or everyone",
                ));
            }
            let safe_path = policy.paths().validate_outbox_read_with_max_bytes(
                Path::new(raw_path),
                policy.config().media_max_bytes,
            )?;
            let (caption, entities) =
                prepare_story_caption(policy, input.caption.as_deref(), parse_mode, true)?;
            PublishStoryAction::Send {
                peer_id: peer_id.clone(),
                file_path: safe_path,
                caption,
                entities,
                privacy: privacy_arg.into(),
                period_seconds: input.period_seconds,
                pinned: input.pinned.unwrap_or(false),
                noforwards: input.noforwards.unwrap_or(false),
            }
        }
        PublishStoryActionArg::Edit => {
            if matches!(input.privacy, Some(StoryPrivacyArg::SelectedContacts)) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "selected_contacts story privacy requires explicit allow_user_ids and is not supported; choose contacts, close_friends, or everyone",
                ));
            }
            let story_id = input.story_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id is required for edit",
                )
            })?;
            if story_id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "story_id must be positive for edit",
                ));
            }
            let safe_path = match input.file_path.as_deref() {
                Some(raw) => Some(policy.paths().validate_outbox_read_with_max_bytes(
                    Path::new(raw),
                    policy.config().media_max_bytes,
                )?),
                None => None,
            };
            let (caption, entities) =
                prepare_story_caption(policy, input.caption.as_deref(), parse_mode, false)?;
            PublishStoryAction::Edit {
                peer_id: peer_id.clone(),
                story_id,
                file_path: safe_path,
                caption,
                entities,
                privacy: input.privacy.map(Into::into),
            }
        }
        PublishStoryActionArg::Pin => {
            let story_ids = require_story_ids(input.story_ids)?;
            PublishStoryAction::Pin {
                peer_id: peer_id.clone(),
                story_ids,
                pinned: input.pinned.unwrap_or(true),
            }
        }
        PublishStoryActionArg::PinToTop => {
            let story_ids = require_story_ids(input.story_ids)?;
            PublishStoryAction::PinToTop {
                peer_id: peer_id.clone(),
                story_ids,
            }
        }
    };

    record_gate_check_audit(policy, meta, Some(&peer_id))?;
    let (outcome, _) = execute_rate_limited_send_action(policy, &peer_id, || async {
        let audit_event = AuditEvent::new("pre_publish_story", "publish_story")
            .with_target_peer(peer_id.as_str())
            .with_high_risk(true);
        policy.storage().record_audit(&audit_event)?;
        policy.backend().publish_story(action).await
    })
    .await?;

    render_external_result(policy, "publish_story", &outcome)
}

/// Handles `delete_stories` (`Destructive` tier, `high_risk = true`), requiring explicit `confirm: true`.
pub async fn handle_delete_stories<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: DeleteStoriesInput = parse_args(arguments)?;
    let peer = match input.peer.as_deref() {
        Some(raw) => PeerRef::parse(raw)?,
        None => PeerRef::Me,
    };
    let (meta, peer_id) =
        authorize_read_peer_without_gate_audit(policy, "delete_stories", &peer).await?;
    if input.confirm != Some(true) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "delete_stories requires explicit confirm: true",
        ));
    }
    let story_ids = require_story_ids(Some(input.story_ids))?;
    record_gate_check_audit(policy, meta, Some(&peer_id))?;
    let deleted_ids = policy
        .backend()
        .delete_stories(&peer_id, &story_ids)
        .await?;

    render_external_result(
        policy,
        "delete_stories",
        &json!({
            "peer_id": peer_id,
            "deleted_ids": deleted_ids,
        }),
    )
}

/// Verifies that every requested story exists on `peer_id` and does not touch `read_blacklist`.
pub(crate) async fn ensure_stories_not_blacklisted<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    peer_id: &CanonicalChatId,
    story_ids: &[i32],
) -> Result<(), SecurityError> {
    policy.refresh_self_user_id().await?;
    policy.ensure_target_migration_checked(peer_id).await?;
    policy.filter().ensure_allowed(peer_id)?;
    let blacklisted = policy.filter().blacklisted_set()?;
    if blacklisted.is_empty() {
        return Ok(());
    }
    let result = policy
        .backend()
        .get_stories(StoriesQuery::ById {
            peer_id: peer_id.clone(),
            story_ids: story_ids.to_vec(),
        })
        .await?;
    let items = match result {
        StoriesResult::Stories { items, .. } => items,
        _ => {
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                "unexpected response kind for story lookup",
            ));
        }
    };
    let fetched_ids: std::collections::HashSet<i32> = items.iter().map(|s| s.id).collect();
    if let Some(missing) = story_ids.iter().find(|id| !fetched_ids.contains(id)) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("story {missing} not found for {peer_id}"),
        ));
    }
    for item in &items {
        policy
            .ensure_target_migration_checked(&item.peer_id)
            .await?;
        if let Some(ref from_id) = item.from_id {
            policy.ensure_target_migration_checked(from_id).await?;
        }
        if let Some(ref fwd_from_id) = item.fwd_from_id {
            policy.ensure_target_migration_checked(fwd_from_id).await?;
        }
    }
    let blacklisted = policy.filter().blacklisted_set()?;
    for item in &items {
        if blacklisted.contains(&item.peer_id)
            || item
                .from_id
                .as_ref()
                .is_some_and(|f| blacklisted.contains(f))
            || item
                .fwd_from_id
                .as_ref()
                .is_some_and(|f| blacklisted.contains(f))
        {
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                "story touches a blacklisted peer",
            ));
        }
    }
    Ok(())
}

fn prepare_story_caption<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    caption: Option<&str>,
    parse_mode: crate::types::ParseMode,
    apply_when_empty: bool,
) -> Result<(Option<String>, Vec<crate::types::MessageEntity>), SecurityError> {
    let raw = match caption {
        Some(raw) => raw,
        None if apply_when_empty => "",
        None => return Ok((None, Vec::new())),
    };
    let sig = policy.effective_signature()?;
    let formatted = prepare_outgoing_text(raw, parse_mode, &sig, MessageTargetKind::Caption)?;
    let out_text = if formatted.text.is_empty() {
        None
    } else {
        Some(formatted.text)
    };
    Ok((out_text, formatted.entities))
}

async fn resolve_required_read_peer<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    raw: Option<&str>,
) -> Result<CanonicalChatId, SecurityError> {
    let peer = parse_required_peer(raw)?;
    check_gate_and_resolve_peer(policy, "get_stories", &peer).await
}

fn parse_required_peer(raw: Option<&str>) -> Result<PeerRef, SecurityError> {
    let s = raw.ok_or_else(|| {
        SecurityError::new(SecurityReason::DestinationMissing, "peer is required")
    })?;
    PeerRef::parse(s)
}

fn require_story_ids(ids: Option<Vec<i32>>) -> Result<Vec<i32>, SecurityError> {
    let list = ids.unwrap_or_default();
    if list.is_empty() || list.len() > 100 || list.iter().any(|&id| id <= 0) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "story_ids must contain between 1 and 100 positive items",
        ));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tempfile::TempDir;

    use super::{handle_get_stories, handle_interact_story, handle_publish_story};
    use crate::backend::TelegramBackend;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::handlers::groups_moderation::handle_report_content;
    use crate::tools::tools_for_preset;
    use crate::types::{
        CanonicalChatId, Dialog, PeerKind, PresetId, SecurityReason, StoriesQuery, StoriesResult,
        StoryItemInfo, StoryViewEntry, ToolTier,
    };

    fn setup_policy(
        sig_enabled: bool,
    ) -> (
        TempDir,
        Arc<MockBackend>,
        Arc<Storage>,
        PolicyEngine<MockBackend>,
    ) {
        let dir = TempDir::new().unwrap();
        let outbox_dir = dir.path().join("outbox");
        std::fs::create_dir_all(&outbox_dir).unwrap();
        std::fs::write(outbox_dir.join("story.jpg"), b"story-bytes").unwrap();

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let backend = Arc::new(MockBackend::new());
        let self_uid = CanonicalChatId::parse("500").unwrap();
        backend.set_self_user_id(Some(self_uid));

        let mut cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            outbox_dir,
            ..Config::default()
        };
        cfg.signature.enabled = sig_enabled;
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));
        (dir, backend, storage, policy)
    }

    fn seed_alice_and_blocked(
        backend: &MockBackend,
        storage: &Storage,
    ) -> (CanonicalChatId, CanonicalChatId, CanonicalChatId) {
        let alice = CanonicalChatId::parse("1001").unwrap();
        let bob = CanonicalChatId::parse("1002").unwrap();
        let blocked = CanonicalChatId::parse("9009").unwrap();

        for (id, title, uname) in [
            (&alice, "Alice", "alice"),
            (&bob, "Bob", "bob"),
            (&blocked, "Blocked", "blocked"),
        ] {
            backend.upsert_dialog(Dialog {
                chat_id: id.clone(),
                kind: PeerKind::User,
                title: title.to_string(),
                username: Some(uname.to_string()),
                unread_count: 0,
                unread_mark: false,
                last_message_ts: None,
                pinned: false,
                archived: false,
                folder_id: None,
                muted: false,
            });
        }
        storage
            .add_blacklisted_chat(&blocked, Some("Blocked"), 1_000)
            .unwrap();

        backend.set_stories(
            &alice,
            vec![
                StoryItemInfo {
                    id: 10,
                    peer_id: alice.clone(),
                    from_id: Some(alice.clone()),
                    fwd_from_id: None,
                    date: 500,
                    expire_date: 9000,
                    caption: Some("Clean story".to_string()),
                    entities: vec![],
                    media: None,
                    pinned: false,
                    public: true,
                    views_count: Some(3),
                    reactions_count: Some(2),
                },
                StoryItemInfo {
                    id: 11,
                    peer_id: alice.clone(),
                    from_id: Some(alice.clone()),
                    fwd_from_id: Some(blocked.clone()),
                    date: 501,
                    expire_date: 9001,
                    caption: Some("Forwarded from blocked".to_string()),
                    entities: vec![],
                    media: None,
                    pinned: false,
                    public: true,
                    views_count: Some(1),
                    reactions_count: Some(0),
                },
            ],
        );
        (alice, bob, blocked)
    }

    #[tokio::test]
    async fn publish_story_send_without_caption_applies_mandatory_signature() {
        let (_dir, backend, _storage, policy) = setup_policy(true);
        let published = handle_publish_story(
            &policy,
            json!({
                "action": "send",
                "peer": "me",
                "file_path": "story.jpg",
                "privacy": "contacts"
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        let story_id = published.structured_content.as_ref().unwrap()["payload"]["story_ids"][0]
            .as_i64()
            .unwrap() as i32;

        let StoriesResult::Stories { items, .. } = backend
            .get_stories(StoriesQuery::ById {
                peer_id: CanonicalChatId::me(),
                story_ids: vec![story_id],
            })
            .await
            .unwrap()
        else {
            panic!("expected Stories result");
        };
        assert_eq!(items[0].caption.as_deref(), Some("\n\n— Sent by AI"));

        // Editing without caption must not inject a signature caption.
        handle_publish_story(
            &policy,
            json!({
                "action": "edit",
                "peer": "me",
                "story_id": story_id,
                "privacy": "everyone"
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        let StoriesResult::Stories { items, .. } = backend
            .get_stories(StoriesQuery::ById {
                peer_id: CanonicalChatId::me(),
                story_ids: vec![story_id],
            })
            .await
            .unwrap()
        else {
            panic!("expected Stories result");
        };
        assert_eq!(items[0].caption.as_deref(), Some("\n\n— Sent by AI"));

        // When signature is disabled, sending without caption keeps None.
        let (_dir2, backend2, _storage2, policy_no_sig) = setup_policy(false);
        let published_no_sig = handle_publish_story(
            &policy_no_sig,
            json!({
                "action": "send",
                "peer": "me",
                "file_path": "story.jpg",
                "privacy": "contacts"
            })
            .as_object()
            .cloned(),
        )
        .await
        .unwrap();
        let sid2 = published_no_sig.structured_content.as_ref().unwrap()["payload"]["story_ids"][0]
            .as_i64()
            .unwrap() as i32;
        let StoriesResult::Stories { items, .. } = backend2
            .get_stories(StoriesQuery::ById {
                peer_id: CanonicalChatId::me(),
                story_ids: vec![sid2],
            })
            .await
            .unwrap()
        else {
            panic!("expected Stories result");
        };
        assert_eq!(items[0].caption, None);
    }

    #[tokio::test]
    async fn story_per_item_blacklist_blocks_views_link_react_and_report() {
        let (_dir, backend, storage, policy) = setup_policy(true);
        let (alice, _bob, _blocked) = seed_alice_and_blocked(&backend, &storage);

        let err_views = handle_get_stories(
            &policy,
            json!({ "mode": "views", "peer": "@alice", "story_ids": [11] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_views.reason, SecurityReason::ReadBlacklisted);

        let err_link = handle_get_stories(
            &policy,
            json!({ "mode": "link", "peer": "@alice", "story_id": 11 })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_link.reason, SecurityReason::ReadBlacklisted);

        let err_missing = handle_get_stories(
            &policy,
            json!({ "mode": "link", "peer": "@alice", "story_id": 999 })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_missing.reason, SecurityReason::InvalidInput);

        let err_react = handle_interact_story(
            &policy,
            json!({ "action": "react", "peer": "@alice", "story_id": 11, "emoji": "🔥" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_react.reason, SecurityReason::ReadBlacklisted);

        let err_report = handle_report_content(
            &policy,
            json!({ "action": "story", "chat": "@alice", "story_ids": [11], "message": "spam" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err_report.reason, SecurityReason::ReadBlacklisted);

        // Allowed story still succeeds on link and report.
        let ok_link = handle_get_stories(
            &policy,
            json!({ "mode": "link", "peer": "@alice", "story_id": 10 })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        assert!(
            ok_link.structured_content.as_ref().unwrap()["payload"]["link"]
                .as_str()
                .unwrap()
                .contains(&format!("{}/10", alice))
        );
        let ok_report = handle_report_content(
            &policy,
            json!({ "action": "story", "chat": "@alice", "story_ids": [10] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        assert_eq!(
            ok_report.structured_content.as_ref().unwrap()["payload"]["status"],
            "reported"
        );
    }

    #[tokio::test]
    async fn get_stories_views_decrements_counts_when_stripping_blacklisted_viewers() {
        let (_dir, backend, storage, policy) = setup_policy(true);
        let (alice, bob, blocked) = seed_alice_and_blocked(&backend, &storage);
        let carol = CanonicalChatId::parse("1003").unwrap();

        backend.set_story_views(
            &alice,
            10,
            vec![
                StoryViewEntry {
                    story_id: Some(10),
                    user_id: bob.clone(),
                    date: 600,
                    reaction: Some("🔥".to_string()),
                },
                StoryViewEntry {
                    story_id: Some(10),
                    user_id: blocked,
                    date: 601,
                    reaction: Some("❤️".to_string()),
                },
                StoryViewEntry {
                    story_id: Some(10),
                    user_id: carol.clone(),
                    date: 602,
                    reaction: None,
                },
            ],
        );

        let res = handle_get_stories(
            &policy,
            json!({ "mode": "views", "peer": "@alice", "story_ids": [10] })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        let payload = &res.structured_content.as_ref().unwrap()["payload"];
        let viewers = payload["viewers"].as_array().unwrap();
        assert_eq!(viewers.len(), 2);
        assert_eq!(viewers[0]["story_id"], 10);
        assert_eq!(viewers[1]["story_id"], 10);

        let counts = payload["counts"].as_array().unwrap();
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0]["story_id"], 10);
        assert_eq!(counts[0]["views_count"], 2);
        assert_eq!(counts[0]["reactions_count"], 1);
    }
}
