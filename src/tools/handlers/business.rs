use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::entities::{MAX_MESSAGE_CHARS, collapse_signature};
use crate::config::WhitelistMode;
use crate::security::PolicyEngine;
use crate::tools::handlers::common::{
    parse_args, render_external_result, resolve_read_peer_id, sanitize_reply_quotes,
};
use crate::tools::handlers::sending_editing::record_gate_check_audit;
use crate::types::{
    AuditEvent, BusinessAwayScheduleSpec, BusinessQuery, BusinessQueryResult,
    BusinessRecipientsSpec, BusinessWeeklyOpenSpec, ManageBusinessAction, PeerRef, SecurityError,
    SecurityReason,
};

/// Query mode for `get_business`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BusinessQueryModeArg {
    QuickReplies,
    QuickReplyMessages,
    ChatLinks,
    ResolveLink,
}

/// Input parameters for `get_business`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetBusinessInput {
    /// Query mode (`quick_replies`, `quick_reply_messages`, `chat_links`, or `resolve_link`).
    pub mode: BusinessQueryModeArg,
    /// Quick-reply shortcut ID (required for `quick_reply_messages`).
    pub shortcut_id: Option<i32>,
    /// Business chat link slug (required for `resolve_link`).
    pub slug: Option<String>,
}

/// Recipient filter configuration for `manage_business` away and greeting rules.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BusinessRecipientsInput {
    #[serde(default)]
    pub existing_chats: bool,
    #[serde(default)]
    pub new_chats: bool,
    #[serde(default)]
    pub contacts: bool,
    #[serde(default)]
    pub non_contacts: bool,
    #[serde(default)]
    pub exclude_selected: bool,
    #[serde(default)]
    pub users: Vec<String>,
}

/// Schedule mode for `manage_business(away)`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BusinessAwayScheduleArg {
    Always,
    OutsideWorkHours,
    Custom,
}

/// Weekly open interval in minutes from Monday 00:00 UTC.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BusinessWeeklyOpenInput {
    pub start_minute: i32,
    pub end_minute: i32,
}

/// Operation verb for `manage_business`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManageBusinessActionArg {
    Away,
    Greeting,
    Hours,
    Intro,
    Location,
    CreateLink,
    EditLink,
}

/// Input parameters for `manage_business`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageBusinessInput {
    /// Operation (`away`, `greeting`, `hours`, `intro`, `location`, `create_link`, or `edit_link`).
    pub action: ManageBusinessActionArg,
    /// Enable the configured rule/schedule (default `false`).
    pub enabled: Option<bool>,
    /// Quick-reply shortcut ID (for `away` and `greeting`).
    pub shortcut_id: Option<i32>,
    /// Send away reply only while offline (for `away`, default `false`).
    pub offline_only: Option<bool>,
    /// Away schedule mode (`always`, `outside_work_hours`, or `custom`).
    pub schedule: Option<BusinessAwayScheduleArg>,
    /// Custom schedule start Unix timestamp (for `custom`).
    pub start_date: Option<i32>,
    /// Custom schedule end Unix timestamp (for `custom`).
    pub end_date: Option<i32>,
    /// Recipient selection rules (for `away` and `greeting`).
    pub recipients: Option<BusinessRecipientsInput>,
    /// Minimum days of inactivity before greeting triggers (for `greeting`).
    pub no_activity_days: Option<i32>,
    /// IANA or Telegram timezone identifier (required for `hours`).
    pub timezone_id: Option<String>,
    /// Weekly opening intervals in minutes (for `hours`).
    #[serde(default)]
    pub weekly_open: Vec<BusinessWeeklyOpenInput>,
    /// Intro or link title (for `intro`, `create_link`, `edit_link`).
    pub title: Option<String>,
    /// Intro description (for `intro`).
    pub description: Option<String>,
    /// Business street address (for `location`).
    pub address: Option<String>,
    /// Latitude coordinate (for `location`).
    pub lat: Option<f64>,
    /// Longitude coordinate (for `location`).
    pub lon: Option<f64>,
    /// Pre-filled chat link message text (required for `create_link` and `edit_link`).
    pub message: Option<String>,
    /// Target chat link slug (required for `edit_link`).
    pub slug: Option<String>,
}

/// Input parameters for `delete_business_link`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteBusinessLinkInput {
    /// Target business chat link slug to delete.
    pub slug: String,
}

const MAX_BUSINESS_RECIPIENT_USERS: usize = 100;
const MAX_BUSINESS_WEEKLY_OPEN: usize = 168;
const MAX_BUSINESS_TITLE_CHARS: usize = 128;
const MAX_BUSINESS_DESC_CHARS: usize = 512;
const MAX_BUSINESS_TIMEZONE_CHARS: usize = 128;
const MAX_BUSINESS_SLUG_CHARS: usize = 128;
const MAX_BUSINESS_NO_ACTIVITY_DAYS: i32 = 365;
const MINUTES_PER_WEEK: i32 = 7 * 24 * 60;

fn validate_max_chars(value: &str, max_chars: usize, field: &str) -> Result<(), SecurityError> {
    let len = value.chars().count();
    if len > max_chars {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{field} length {len} exceeds maximum of {max_chars} chars"),
        ));
    }
    Ok(())
}

async fn resolve_business_recipients<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arg: Option<BusinessRecipientsInput>,
    enabling_auto_reply: bool,
) -> Result<Option<BusinessRecipientsSpec>, SecurityError> {
    let arg = match arg {
        Some(arg) => arg,
        None => {
            if enabling_auto_reply {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "recipients is required when enabling business away/greeting auto-reply",
                ));
            }
            return Ok(None);
        }
    };
    if arg.users.len() > MAX_BUSINESS_RECIPIENT_USERS {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "business recipients user count {} exceeds maximum of {MAX_BUSINESS_RECIPIENT_USERS}",
                arg.users.len()
            ),
        ));
    }
    let strict_enabling = enabling_auto_reply
        && policy.effective_whitelist_mode_async().await? == WhitelistMode::Strict;
    if strict_enabling {
        if arg.existing_chats
            || arg.new_chats
            || arg.contacts
            || arg.non_contacts
            || arg.exclude_selected
        {
            return Err(SecurityError::new(
                SecurityReason::NotWhitelisted,
                "broad business auto-reply recipient flags are forbidden in strict whitelist mode",
            ));
        }
        if arg.users.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "recipients.users must be non-empty when enabling business away/greeting in strict whitelist mode",
            ));
        }
    }
    let mut user_ids = Vec::with_capacity(arg.users.len());
    for raw in &arg.users {
        let peer = PeerRef::parse(raw)?;
        let resolved = if strict_enabling {
            policy.resolve_and_check_send_destination(&peer).await?
        } else {
            resolve_read_peer_id(policy, &peer).await?
        };
        user_ids.push(resolved);
    }
    Ok(Some(BusinessRecipientsSpec {
        existing_chats: arg.existing_chats,
        new_chats: arg.new_chats,
        contacts: arg.contacts,
        non_contacts: arg.non_contacts,
        exclude_selected: arg.exclude_selected,
        user_ids,
    }))
}

/// Handles `get_business` (`Read` tier), filtering blacklisted peers/senders and wrapping in `[external data]`.
pub async fn handle_get_business<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: GetBusinessInput = parse_args(arguments)?;
    policy.check_tool_gate("get_business", None).await?;

    let query = match input.mode {
        BusinessQueryModeArg::QuickReplies => BusinessQuery::QuickReplies,
        BusinessQueryModeArg::QuickReplyMessages => {
            let shortcut_id = input.shortcut_id.ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "shortcut_id is required for quick_reply_messages",
                )
            })?;
            BusinessQuery::QuickReplyMessages { shortcut_id }
        }
        BusinessQueryModeArg::ChatLinks => BusinessQuery::ChatLinks,
        BusinessQueryModeArg::ResolveLink => {
            let slug = input.slug.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "non-empty slug is required for resolve_link",
                )
            })?;
            BusinessQuery::ResolveLink { slug }
        }
    };

    let result = policy.backend().get_business(query).await?;
    let blacklisted = policy.filter().blacklisted_set()?;

    let filtered = match result {
        BusinessQueryResult::QuickReplyMessages { messages } => {
            let sig = policy.effective_signature()?;
            let mut safe_msgs = policy.filter().filter_messages(messages)?;
            sanitize_reply_quotes(policy, &mut safe_msgs).await?;
            for msg in &mut safe_msgs {
                msg.text = collapse_signature(&msg.text, &sig.text, &sig.collapse_label);
            }
            BusinessQueryResult::QuickReplyMessages {
                messages: safe_msgs,
            }
        }
        BusinessQueryResult::ResolvedLink {
            peer_id,
            link,
            detail,
        } => {
            if let Some(pid) = peer_id.as_ref()
                && blacklisted.contains(pid)
            {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    format!(
                        "business link resolves to blacklisted chat '{}'",
                        pid.as_str()
                    ),
                ));
            }
            BusinessQueryResult::ResolvedLink {
                peer_id,
                link,
                detail,
            }
        }
        other => other,
    };

    render_external_result(policy, "get_business", &filtered)
}

/// Handles `manage_business` (`Account` tier), enforcing peer blacklist checks and fail-closed auditing.
pub async fn handle_manage_business<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: ManageBusinessInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("manage_business")?;

    let enabled = input.enabled.unwrap_or(false);
    let action = match input.action {
        ManageBusinessActionArg::Away => {
            if enabled {
                policy.ensure_sending_not_paused()?;
            }
            if let Some(id) = input.shortcut_id
                && id <= 0
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "shortcut_id must be positive",
                ));
            }
            let schedule = match input.schedule {
                Some(BusinessAwayScheduleArg::Always) => Some(BusinessAwayScheduleSpec::Always),
                Some(BusinessAwayScheduleArg::OutsideWorkHours) => {
                    Some(BusinessAwayScheduleSpec::OutsideWorkHours)
                }
                Some(BusinessAwayScheduleArg::Custom) => {
                    let (Some(start_date), Some(end_date)) = (input.start_date, input.end_date)
                    else {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "start_date and end_date are required for custom away schedule",
                        ));
                    };
                    if start_date <= 0 || end_date <= start_date {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "custom away schedule requires 0 < start_date < end_date",
                        ));
                    }
                    Some(BusinessAwayScheduleSpec::Custom {
                        start_date,
                        end_date,
                    })
                }
                None => None,
            };
            let recipients = resolve_business_recipients(policy, input.recipients, enabled).await?;
            ManageBusinessAction::Away {
                enabled,
                shortcut_id: input.shortcut_id,
                offline_only: input.offline_only.unwrap_or(false),
                schedule,
                recipients,
            }
        }
        ManageBusinessActionArg::Greeting => {
            if enabled {
                policy.ensure_sending_not_paused()?;
            }
            if let Some(id) = input.shortcut_id
                && id <= 0
            {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "shortcut_id must be positive",
                ));
            }
            let no_activity_days = input.no_activity_days.unwrap_or(7);
            if !(1..=MAX_BUSINESS_NO_ACTIVITY_DAYS).contains(&no_activity_days) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "no_activity_days must be between 1 and {MAX_BUSINESS_NO_ACTIVITY_DAYS}"
                    ),
                ));
            }
            let recipients = resolve_business_recipients(policy, input.recipients, enabled).await?;
            ManageBusinessAction::Greeting {
                enabled,
                shortcut_id: input.shortcut_id,
                no_activity_days,
                recipients,
            }
        }
        ManageBusinessActionArg::Hours => {
            let timezone_id = input.timezone_id.filter(|s| !s.trim().is_empty());
            if let Some(ref tz) = timezone_id {
                validate_max_chars(tz, MAX_BUSINESS_TIMEZONE_CHARS, "timezone_id")?;
            }
            if input.weekly_open.len() > MAX_BUSINESS_WEEKLY_OPEN {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "weekly_open interval count {} exceeds maximum of {MAX_BUSINESS_WEEKLY_OPEN}",
                        input.weekly_open.len()
                    ),
                ));
            }
            let mut intervals = Vec::with_capacity(input.weekly_open.len());
            for w in input.weekly_open {
                if w.start_minute < 0
                    || w.end_minute > MINUTES_PER_WEEK
                    || w.start_minute >= w.end_minute
                {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!(
                            "weekly_open interval must satisfy 0 <= start_minute < end_minute <= {MINUTES_PER_WEEK}"
                        ),
                    ));
                }
                intervals.push(BusinessWeeklyOpenSpec {
                    start_minute: w.start_minute,
                    end_minute: w.end_minute,
                });
            }
            ManageBusinessAction::Hours {
                enabled,
                timezone_id,
                weekly_open: intervals,
            }
        }
        ManageBusinessActionArg::Intro => {
            let title = input.title.unwrap_or_default();
            let description = input.description.unwrap_or_default();
            validate_max_chars(&title, MAX_BUSINESS_TITLE_CHARS, "title")?;
            validate_max_chars(&description, MAX_BUSINESS_DESC_CHARS, "description")?;
            ManageBusinessAction::Intro {
                enabled,
                title,
                description,
            }
        }
        ManageBusinessActionArg::Location => {
            if let Some(ref addr) = input.address {
                validate_max_chars(addr, MAX_BUSINESS_DESC_CHARS, "address")?;
            }
            match (input.lat, input.lon) {
                (None, None) => ManageBusinessAction::Location {
                    address: input.address,
                    lat: None,
                    lon: None,
                },
                (Some(lat), Some(lon)) => {
                    if !lat.is_finite()
                        || !(-90.0..=90.0).contains(&lat)
                        || !lon.is_finite()
                        || !(-180.0..=180.0).contains(&lon)
                    {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "business location lat must be -90..=90 and lon must be -180..=180",
                        ));
                    }
                    ManageBusinessAction::Location {
                        address: input.address,
                        lat: Some(lat),
                        lon: Some(lon),
                    }
                }
                _ => {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "business location requires both lat and lon, or neither to clear coordinates",
                    ));
                }
            }
        }
        ManageBusinessActionArg::CreateLink => {
            let message = input
                .message
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "non-empty message is required for create_link",
                    )
                })?;
            validate_max_chars(&message, MAX_MESSAGE_CHARS, "message")?;
            if let Some(ref title) = input.title {
                validate_max_chars(title, MAX_BUSINESS_TITLE_CHARS, "title")?;
            }
            ManageBusinessAction::CreateLink {
                message,
                title: input.title,
            }
        }
        ManageBusinessActionArg::EditLink => {
            let slug = input.slug.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "non-empty slug is required for edit_link",
                )
            })?;
            validate_max_chars(&slug, MAX_BUSINESS_SLUG_CHARS, "slug")?;
            let message = input
                .message
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "non-empty message is required for edit_link",
                    )
                })?;
            validate_max_chars(&message, MAX_MESSAGE_CHARS, "message")?;
            if let Some(ref title) = input.title {
                validate_max_chars(title, MAX_BUSINESS_TITLE_CHARS, "title")?;
            }
            ManageBusinessAction::EditLink {
                slug,
                message,
                title: input.title,
            }
        }
    };

    record_gate_check_audit(policy, meta, None)?;
    let high_risk = enabled
        && matches!(
            action,
            ManageBusinessAction::Away { .. } | ManageBusinessAction::Greeting { .. }
        );
    policy.storage().record_audit(
        &AuditEvent::new("pre_manage_business", "manage_business").with_high_risk(high_risk),
    )?;
    let outcome = policy.backend().manage_business(action).await?;
    render_external_result(policy, "manage_business", &outcome)
}

/// Handles `delete_business_link` (`Destructive` tier), requiring non-empty slug and fail-closed auditing.
pub async fn handle_delete_business_link<B: TelegramBackend>(
    policy: &PolicyEngine<B>,
    arguments: Option<JsonObject>,
) -> Result<CallToolResult, SecurityError> {
    let input: DeleteBusinessLinkInput = parse_args(arguments)?;
    let meta = policy.authorize_tool("delete_business_link")?;
    let slug = input.slug.trim();
    if slug.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "slug cannot be empty for delete_business_link",
        ));
    }
    validate_max_chars(slug, MAX_BUSINESS_SLUG_CHARS, "slug")?;

    record_gate_check_audit(policy, meta, None)?;
    policy.storage().record_audit(
        &AuditEvent::new("pre_delete_business_link", "delete_business_link").with_high_risk(true),
    )?;

    let deleted = policy.backend().delete_business_link(slug).await?;
    render_external_result(
        policy,
        "delete_business_link",
        &json!({ "deleted": deleted }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::handle_manage_business;
    use crate::backend::mock::MockBackend;
    use crate::config::{Config, WhitelistMode};
    use crate::security::PolicyEngine;
    use crate::storage::Storage;
    use crate::tools::tools_for_preset;
    use crate::types::{CanonicalChatId, Dialog, PeerKind, PinnedChat, PresetId, SecurityReason};

    fn business_policy_with_mode(
        whitelist_mode: WhitelistMode,
    ) -> (Arc<Storage>, Arc<MockBackend>, PolicyEngine<MockBackend>) {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage
            .set_enabled_tools(&tools_for_preset(PresetId::Full))
            .unwrap();
        let alice = CanonicalChatId::parse("1001").unwrap();
        let bob = CanonicalChatId::parse("2002").unwrap();
        let blocked = CanonicalChatId::parse("9009").unwrap();
        storage
            .add_whitelisted_chat(&PinnedChat::new(alice.clone()), 1_000)
            .unwrap();
        storage
            .add_blacklisted_chat(&blocked, Some("Blocked"), 1_000)
            .unwrap();

        let backend = Arc::new(MockBackend::new());
        for (id, title, uname) in [
            (alice, "Alice", "alice"),
            (bob, "Bob", "bob"),
            (blocked, "Blocked", "blocked_user"),
        ] {
            backend.upsert_dialog(Dialog {
                chat_id: id,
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
        let cfg = Config {
            hard_ceiling: crate::types::ToolTier::all().iter().copied().collect(),
            whitelist_mode,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));
        (storage, backend, policy)
    }

    fn business_policy() -> PolicyEngine<MockBackend> {
        business_policy_with_mode(WhitelistMode::Strict).2
    }

    #[tokio::test]
    async fn manage_business_rejects_excess_recipient_users_before_resolution() {
        let policy = business_policy();
        let users: Vec<_> = (0..101).map(|i| format!("@nonexistent_{i}")).collect();

        for action in ["away", "greeting"] {
            let args = json!({
                "action": action,
                "enabled": false,
                "recipients": {
                    "users": users
                }
            })
            .as_object()
            .cloned();
            let err = handle_manage_business(&policy, args).await.unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput);
        }
    }

    #[tokio::test]
    async fn manage_business_enforces_pause_recipients_strict_whitelist_and_high_risk_audit() {
        let (storage, _backend, strict_policy) = business_policy_with_mode(WhitelistMode::Strict);
        let (_, _, off_policy) = business_policy_with_mode(WhitelistMode::Off);

        for action in ["away", "greeting"] {
            // sending_paused blocks enabling auto-reply.
            storage.set_sending_paused(true).unwrap();
            let err_paused = handle_manage_business(
                &strict_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "users": ["@alice"] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err_paused.reason, SecurityReason::SendingPaused, "{action}");

            // Disabling remains permitted while sending is paused and omits recipients.
            handle_manage_business(
                &strict_policy,
                json!({ "action": action, "enabled": false })
                    .as_object()
                    .cloned(),
            )
            .await
            .unwrap();
            let disable_audit = storage.list_audit_events(5).unwrap();
            assert_eq!(disable_audit[0].event.event_type, "pre_manage_business");
            assert!(!disable_audit[0].event.high_risk);

            storage.set_sending_paused(false).unwrap();

            // Omitted recipients fails closed.
            let err_missing_rec = handle_manage_business(
                &strict_policy,
                json!({ "action": action, "enabled": true, "shortcut_id": 1 })
                    .as_object()
                    .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_missing_rec.reason,
                SecurityReason::InvalidInput,
                "{action}"
            );

            // Strict mode rejects every broad recipient flag.
            for flag in [
                "existing_chats",
                "new_chats",
                "contacts",
                "non_contacts",
                "exclude_selected",
            ] {
                let mut rec = serde_json::Map::new();
                rec.insert(flag.to_string(), json!(true));
                rec.insert("users".to_string(), json!(["@alice"]));
                let err_flag = handle_manage_business(
                    &strict_policy,
                    json!({
                        "action": action,
                        "enabled": true,
                        "shortcut_id": 1,
                        "recipients": rec
                    })
                    .as_object()
                    .cloned(),
                )
                .await
                .unwrap_err();
                assert_eq!(
                    err_flag.reason,
                    SecurityReason::NotWhitelisted,
                    "{action} flag={flag}"
                );
            }

            // Strict mode requires non-empty users.
            let err_empty_users = handle_manage_business(
                &strict_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "users": [] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_empty_users.reason,
                SecurityReason::InvalidInput,
                "{action}"
            );

            // Strict mode rejects unwhitelisted and blacklisted users.
            let err_unwl = handle_manage_business(
                &strict_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "users": ["@bob"] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err_unwl.reason, SecurityReason::NotWhitelisted, "{action}");

            let err_blk = handle_manage_business(
                &strict_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "users": ["9009"] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(err_blk.reason, SecurityReason::ReadBlacklisted, "{action}");

            // Whitelisted user succeeds in Strict mode with high_risk audit.
            handle_manage_business(
                &strict_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "users": ["@alice"] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap();
            let enable_audit = storage.list_audit_events(5).unwrap();
            assert_eq!(enable_audit[0].event.event_type, "pre_manage_business");
            assert!(enable_audit[0].event.high_risk);

            // WhitelistMode::Off allows broad flags when recipients is provided, but still enforces read_blacklist.
            let err_off_blk = handle_manage_business(
                &off_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "contacts": true, "users": ["9009"] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_off_blk.reason,
                SecurityReason::ReadBlacklisted,
                "{action}"
            );

            handle_manage_business(
                &off_policy,
                json!({
                    "action": action,
                    "enabled": true,
                    "shortcut_id": 1,
                    "recipients": { "contacts": true, "users": [] }
                })
                .as_object()
                .cloned(),
            )
            .await
            .unwrap();
        }
    }
}
