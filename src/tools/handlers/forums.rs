use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    check_gate_and_resolve_peer, clamp_limit, parse_args, render_external_result,
};
use crate::tools::handlers::sending_editing::{
    authorize_read_peer_without_gate_audit, record_gate_check_audit,
};
use crate::types::{PeerRef, SecurityError, SecurityReason, TopicAction};

/// Input parameters for `list_topics`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListTopicsInput {
    /// Target forum supergroup reference.
    pub chat: String,
    /// Maximum number of topics to return (1..=100, default 50).
    pub limit: Option<usize>,
}

/// Forum topic operation verb for `manage_topic`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TopicActionArg {
    Create,
    Rename,
    Close,
    Pin,
}

/// Input parameters for `manage_topic`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageTopicInput {
    /// Target forum supergroup reference.
    pub chat: String,
    /// Operation (`create`, `rename`, `close`, or `pin`).
    pub action: TopicActionArg,
    /// Forum topic ID (required for `rename`, `close`, and `pin`).
    pub topic_id: Option<i32>,
    /// Topic title (required for `create` and `rename`).
    pub title: Option<String>,
    /// Whether the topic should be closed (`true`) or reopened (`false`) for `close`.
    pub closed: Option<bool>,
    /// Whether the topic should be pinned (`true`) or unpinned (`false`) for `pin`.
    pub pinned: Option<bool>,
}

/// Input parameters for `delete_topic`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteTopicInput {
    /// Target forum supergroup reference.
    pub chat: String,
    /// Forum topic ID to permanently delete.
    pub topic_id: i32,
    /// Explicit safety confirmation; MUST be `true`.
    pub confirm: Option<bool>,
}

/// Handles `list_topics` (`Read` tier).
pub async fn handle_list_topics<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ListTopicsInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let chat_id = check_gate_and_resolve_peer(policy, "list_topics", &peer).await?;
    let limit = clamp_limit(input.limit, 50, 100);
    let mut topics = policy.backend().list_topics(&chat_id, limit).await?;
    let blacklisted = policy.filter().blacklisted_set()?;
    if !blacklisted.is_empty() {
        topics.retain(|topic| {
            topic
                .from_id
                .as_ref()
                .is_none_or(|creator| !blacklisted.contains(creator))
        });
    }
    render_external_result(policy, "list_topics", &topics)
}

/// Handles `manage_topic` (`Moderate` tier).
pub async fn handle_manage_topic<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageTopicInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) =
        authorize_read_peer_without_gate_audit(policy, "manage_topic", &peer).await?;

    let action = match input.action {
        TopicActionArg::Create => TopicAction::Create {
            title: require_title(input.title)?,
        },
        TopicActionArg::Rename => TopicAction::Rename {
            topic_id: require_topic_id(input.topic_id)?,
            title: require_title(input.title)?,
        },
        TopicActionArg::Close => TopicAction::Close {
            topic_id: require_topic_id(input.topic_id)?,
            closed: input.closed.unwrap_or(true),
        },
        TopicActionArg::Pin => TopicAction::Pin {
            topic_id: require_topic_id(input.topic_id)?,
            pinned: input.pinned.unwrap_or(true),
        },
    };

    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    let topic = policy.backend().manage_topic(&chat_id, action).await?;
    render_external_result(policy, "manage_topic", &topic)
}

/// Handles `delete_topic` (`Destructive` tier, `high_risk = true`).
pub async fn handle_delete_topic<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: DeleteTopicInput = parse_args(arguments)?;
    let peer = PeerRef::parse(&input.chat)?;
    let (meta, chat_id) =
        authorize_read_peer_without_gate_audit(policy, "delete_topic", &peer).await?;
    if policy.config().safe_delete_only {
        let err = SecurityError::new(
            SecurityReason::SafeDeleteViolation,
            "delete_topic is blocked while safe_delete_only is enabled",
        );
        policy.record_denial_audit("delete_topic", Some(&input.chat), &err);
        return Err(err);
    }
    if input.confirm != Some(true) {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "delete_topic requires explicit confirm: true",
        ));
    }
    if input.topic_id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "topic_id must be positive",
        ));
    }
    record_gate_check_audit(policy, meta, Some(&chat_id))?;
    let deleted = policy
        .backend()
        .delete_topic(&chat_id, input.topic_id)
        .await?;
    render_external_result(
        policy,
        "delete_topic",
        &json!({
            "chat_id": chat_id,
            "topic_id": input.topic_id,
            "deleted": deleted,
        }),
    )
}

const MAX_TOPIC_TITLE_CHARS: usize = 128;

fn require_title(title: Option<String>) -> Result<String, SecurityError> {
    match title {
        Some(t) if !t.trim().is_empty() => {
            if t.chars().count() > MAX_TOPIC_TITLE_CHARS {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("topic title exceeds maximum of {MAX_TOPIC_TITLE_CHARS} chars"),
                ));
            }
            Ok(t)
        }
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "topic title is required and cannot be empty",
        )),
    }
}

fn require_topic_id(topic_id: Option<i32>) -> Result<i32, SecurityError> {
    let id = topic_id
        .ok_or_else(|| SecurityError::new(SecurityReason::InvalidInput, "topic_id is required"))?;
    if id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "topic_id must be positive",
        ));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::handle_delete_topic;
    use crate::backend::TelegramBackend;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{
        CanonicalChatId, PeerKind, PresetId, ResolvedPeer, SecurityReason, ToolTier, TopicAction,
    };

    #[tokio::test]
    async fn delete_topic_enforces_precedence_safe_delete_confirm_and_positive_id() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let forum_id = CanonicalChatId::from_parts(PeerKind::Channel, 777).unwrap();
        let blocked_id = CanonicalChatId::from_parts(PeerKind::Channel, 778).unwrap();
        backend.set_username_mapping(
            "eng_forum",
            ResolvedPeer {
                chat_id: forum_id.clone(),
                kind: PeerKind::Channel,
                username: Some("eng_forum".to_string()),
                active_usernames: Vec::new(),
                title: "Engineering".to_string(),
            },
        );
        backend.set_username_mapping(
            "blocked_forum",
            ResolvedPeer {
                chat_id: blocked_id.clone(),
                kind: PeerKind::Channel,
                username: Some("blocked_forum".to_string()),
                active_usernames: Vec::new(),
                title: "Blocked".to_string(),
            },
        );
        storage
            .add_blacklisted_chat(&blocked_id, None, 1_000)
            .unwrap();
        let topic = backend
            .manage_topic(
                &forum_id,
                TopicAction::Create {
                    title: "Release".to_string(),
                },
            )
            .await
            .unwrap();

        // ToolDisabled takes precedence even if confirm is missing/false
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Standard))
            .unwrap();
        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            safe_delete_only: false,
            ..Config::default()
        };
        let disabled_policy =
            PolicyEngine::new(cfg.clone(), Arc::clone(&storage), Arc::clone(&backend));
        let err = handle_delete_topic(
            &disabled_policy,
            json!({ "chat": "@eng_forum", "topic_id": topic.id })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.reason, SecurityReason::ToolDisabled);

        // Enable delete_topic (Admin preset); ReadBlacklisted takes precedence over safe_delete_only/confirm
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Admin))
            .unwrap();
        let safe_cfg = Config {
            safe_delete_only: true,
            ..cfg.clone()
        };
        let safe_policy = PolicyEngine::new(safe_cfg, Arc::clone(&storage), Arc::clone(&backend));
        let bl_err = handle_delete_topic(
            &safe_policy,
            json!({ "chat": "@blocked_forum", "topic_id": topic.id })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(bl_err.reason, SecurityReason::ReadBlacklisted);

        // safe_delete_only blocks delete_topic on allowed forum
        let sd_err = handle_delete_topic(
            &safe_policy,
            json!({ "chat": "@eng_forum", "topic_id": topic.id, "confirm": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(sd_err.reason, SecurityReason::SafeDeleteViolation);

        // With safe_delete_only = false, confirm: true and positive topic_id are enforced
        let relaxed_policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));
        for bad_args in [
            json!({ "chat": "@eng_forum", "topic_id": topic.id }),
            json!({ "chat": "@eng_forum", "topic_id": topic.id, "confirm": false }),
            json!({ "chat": "@eng_forum", "topic_id": 0, "confirm": true }),
            json!({ "chat": "@eng_forum", "topic_id": -5, "confirm": true }),
        ] {
            let err = handle_delete_topic(&relaxed_policy, bad_args.as_object().cloned())
                .await
                .unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput);
        }

        let res = handle_delete_topic(
            &relaxed_policy,
            json!({ "chat": "@eng_forum", "topic_id": topic.id, "confirm": true })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        assert!(!res.is_error.unwrap_or(false));
    }

    #[tokio::test]
    async fn list_topics_filters_blacklisted_creators_and_caps_limit_at_100() {
        use super::handle_list_topics;
        use crate::types::ForumTopic;

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let forum_id = CanonicalChatId::from_parts(PeerKind::Supergroup, 777).unwrap();
        let allowed_creator = CanonicalChatId::from_parts(PeerKind::User, 1001).unwrap();
        let blocked_creator = CanonicalChatId::from_parts(PeerKind::User, 9009).unwrap();

        backend.set_username_mapping(
            "eng_forum",
            ResolvedPeer {
                chat_id: forum_id.clone(),
                kind: PeerKind::Supergroup,
                username: Some("eng_forum".to_string()),
                active_usernames: Vec::new(),
                title: "Engineering".to_string(),
            },
        );
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Standard))
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked_creator, Some("Blocked"), 1_000)
            .unwrap();

        let mut topics = vec![
            ForumTopic {
                id: 1,
                title: "Visible".to_string(),
                icon_emoji_id: None,
                closed: false,
                pinned: false,
                unread_count: 0,
                from_id: Some(allowed_creator),
            },
            ForumTopic {
                id: 2,
                title: "Secret Creator Topic".to_string(),
                icon_emoji_id: None,
                closed: false,
                pinned: false,
                unread_count: 1,
                from_id: Some(blocked_creator),
            },
        ];
        for i in 3..=120 {
            topics.push(ForumTopic {
                id: i,
                title: format!("Topic {i}"),
                icon_emoji_id: None,
                closed: false,
                pinned: false,
                unread_count: 0,
                from_id: None,
            });
        }
        backend.set_topics(&forum_id, topics);

        let cfg = Config {
            hard_ceiling: ToolTier::all().iter().copied().collect(),
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, storage, backend);

        let res = handle_list_topics(
            &policy,
            json!({ "chat": "@eng_forum", "limit": 200 })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
        assert!(!res.is_error.unwrap_or(false));
        let sc = res.structured_content.unwrap();
        let returned = sc["payload"].as_array().unwrap();
        // MockBackend truncates to limit=100 first (topics 1..=100), then topic 2 is filtered out => 99 items.
        assert_eq!(returned.len(), 99);
        assert!(returned.iter().all(|t| t["id"].as_i64() != Some(2)));
        assert_eq!(returned[0]["id"].as_i64(), Some(1));
    }
}
