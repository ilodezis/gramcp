//! Regression tests for read-blacklist gates. Message-level gates must fail closed when a message id
//! cannot be verified as belonging to the requested chat. Telegram does not verify the peer of a message id for
//! private chats and basic groups, so a message from a blacklisted chat could otherwise be reached
//! through any allowed chat.

use std::collections::BTreeSet;
use std::sync::Arc;

use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use tempfile::TempDir;

use gramcp::backend::TelegramBackend;
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, TransportMode, WhitelistMode};
use gramcp::security::PolicyEngine;
use gramcp::storage::Storage;
use gramcp::tools;
use gramcp::tools::handlers::dispatch_tool;
use gramcp::types::{
    CanonicalChatId, Dialog, Message, PeerKind, PinnedChat, PresetId, SavedStarGiftInfo,
    SecurityError, SecurityReason, StarGiftInfo, ToolTier,
};

struct Fixture {
    _dir: TempDir,
    storage: Arc<Storage>,
    backend: Arc<MockBackend>,
    config: Config,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("state.db");
        let outbox_dir = dir.path().join("outbox");
        std::fs::create_dir_all(&outbox_dir).expect("create outbox");
        let storage = Arc::new(Storage::open(&db_path).expect("open storage"));
        let backend = Arc::new(MockBackend::new());
        let ceiling: BTreeSet<ToolTier> = ToolTier::all().iter().copied().collect();
        let config = Config {
            state_db_path: db_path,
            transport: TransportMode::Http,
            http_bind: "127.0.0.1:8020".to_string(),
            hard_ceiling: ceiling,
            outbox_dir,
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        Self {
            _dir: dir,
            storage,
            backend,
            config,
        }
    }

    fn policy(&self) -> Arc<PolicyEngine<MockBackend>> {
        Arc::new(PolicyEngine::new(
            self.config.clone(),
            Arc::clone(&self.storage),
            Arc::clone(&self.backend),
        ))
    }
}

fn allowed_id() -> CanonicalChatId {
    CanonicalChatId::parse("1001").unwrap()
}

fn secret_id() -> CanonicalChatId {
    CanonicalChatId::parse("9009").unwrap()
}

fn self_id() -> CanonicalChatId {
    CanonicalChatId::parse("5555").unwrap()
}

fn msg(id: i64, chat: &CanonicalChatId, sender: &CanonicalChatId, text: &str) -> Message {
    Message {
        id,
        chat_id: chat.clone(),
        sender_id: Some(sender.clone()),
        sender_name: Some("User".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_000 + id,
        text: text.to_string(),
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

fn dialog(chat_id: CanonicalChatId, title: &str, username: &str) -> Dialog {
    Dialog {
        chat_id,
        kind: PeerKind::User,
        title: title.to_string(),
        username: Some(username.to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_000),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    }
}

/// Allowed chat `@alice` holds message 1; message 500 lives only in the blacklisted chat.
fn seed(fx: &Fixture) {
    fx.backend.set_self_user_id(Some(self_id()));
    fx.backend
        .upsert_dialog(dialog(allowed_id(), "Alice", "alice"));
    fx.backend
        .upsert_dialog(dialog(secret_id(), "Secret", "secret_peer"));
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    fx.storage
        .add_whitelisted_chat(&PinnedChat::new(allowed_id()), 1_000)
        .unwrap();
    fx.storage
        .add_blacklisted_chat(&secret_id(), Some("Secret"), 1_000)
        .unwrap();
    fx.backend
        .push_message(msg(1, &allowed_id(), &allowed_id(), "Hello"));
    fx.backend
        .push_message(msg(500, &secret_id(), &secret_id(), "top secret"));
}

async fn call(policy: &PolicyEngine<MockBackend>, name: &str, args: Value) -> CallToolResult {
    dispatch_tool(policy, name, args.as_object().cloned()).await
}

fn assert_refused(res: &CallToolResult, label: &str) {
    assert_eq!(
        res.is_error,
        Some(true),
        "{label}: expected a refusal, got {:?}",
        res.structured_content
    );
}

#[tokio::test]
async fn foreign_message_id_is_refused_before_any_raw_message_rpc() {
    let fx = Fixture::new();
    seed(&fx);
    let policy = fx.policy();

    let calls: Vec<(&str, Value)> = vec![
        (
            "translate_message",
            json!({ "chat": "@alice", "message_ids": [500], "to_lang": "en" }),
        ),
        (
            "translate_message",
            json!({ "chat": "@alice", "message_ids": [1, 500], "to_lang": "en" }),
        ),
        (
            "transcribe_audio",
            json!({ "chat": "@alice", "message_id": 500 }),
        ),
        (
            "transcribe_audio",
            json!({
                "chat": "@alice",
                "message_id": 500,
                "action": "rate",
                "transcription_id": 7,
                "good": true
            }),
        ),
        (
            "send_reaction",
            json!({ "chat": "@alice", "message_id": 500, "emoji": "👍" }),
        ),
        (
            "pin_message",
            json!({ "chat": "@alice", "message_id": 500 }),
        ),
        (
            "edit_message",
            json!({ "chat": "@alice", "message_id": 500, "text": "x" }),
        ),
        (
            "get_message_meta",
            json!({ "chat": "@alice", "message_id": 500, "mode": "link" }),
        ),
        (
            "get_message_meta",
            json!({ "chat": "@alice", "message_id": 500, "mode": "read_participants" }),
        ),
        (
            "get_message_meta",
            json!({ "chat": "@alice", "message_id": 500, "mode": "outbox_read_date" }),
        ),
        (
            "get_message_meta",
            json!({ "chat": "@alice", "message_id": 500, "mode": "reactions" }),
        ),
        (
            "get_message_meta",
            json!({ "chat": "@alice", "message_id": 500, "mode": "discussion" }),
        ),
    ];

    for (idx, (tool, args)) in calls.into_iter().enumerate() {
        let res = call(&policy, tool, args).await;
        assert_refused(&res, &format!("{tool} #{idx}"));
    }
    assert_eq!(
        fx.backend.message_rpc_calls(),
        Vec::<&str>::new(),
        "no raw peer + message id RPC may run for an unverified message"
    );
}

#[tokio::test]
async fn nonexistent_message_id_is_refused_with_not_found_style_error() {
    let fx = Fixture::new();
    seed(&fx);
    let policy = fx.policy();

    let res = call(
        &policy,
        "send_reaction",
        json!({ "chat": "@alice", "message_id": 4242, "emoji": "👍" }),
    )
    .await;
    assert_refused(&res, "send_reaction on a missing message");
    let reason = res
        .meta
        .as_ref()
        .and_then(|m| m.0.get("reason"))
        .and_then(Value::as_str);
    assert_eq!(reason, Some("invalid_input"));
    assert!(fx.backend.message_rpc_calls().is_empty());
}

#[tokio::test]
async fn verified_message_in_requested_chat_still_works() {
    let fx = Fixture::new();
    seed(&fx);
    let policy = fx.policy();

    let res = call(
        &policy,
        "translate_message",
        json!({ "chat": "@alice", "message_ids": [1], "to_lang": "en" }),
    )
    .await;
    assert_ne!(res.is_error, Some(true), "{:?}", res.structured_content);
    let res = call(
        &policy,
        "send_reaction",
        json!({ "chat": "@alice", "message_id": 1, "emoji": "👍" }),
    )
    .await;
    assert_ne!(res.is_error, Some(true), "{:?}", res.structured_content);
    assert_eq!(
        fx.backend.message_rpc_calls(),
        vec!["translate_message", "send_reaction"]
    );
}

fn gift(msg_id: i32, from: &CanonicalChatId) -> SavedStarGiftInfo {
    SavedStarGiftInfo {
        saved_id: None,
        msg_id: Some(msg_id),
        from_id: Some(from.clone()),
        embedded_peer_ids: Vec::new(),
        date: 1_700_000_000,
        gift: StarGiftInfo {
            id: 1,
            title: Some("Gift".to_string()),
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

fn reason(res: &CallToolResult) -> Option<&str> {
    res.meta
        .as_ref()
        .and_then(|m| m.0.get("reason"))
        .and_then(Value::as_str)
}

#[tokio::test]
async fn gift_service_message_from_blacklisted_dm_is_refused() {
    let fx = Fixture::new();
    seed(&fx);
    // Gift service message 700 sits in the blacklisted DM, not in Saved Messages.
    fx.backend
        .push_message(msg(700, &secret_id(), &secret_id(), "gift"));
    fx.backend.set_stars_state(
        0,
        vec![],
        vec![],
        vec![],
        vec![],
        vec![gift(700, &secret_id())],
    );
    let policy = fx.policy();

    for action in ["save_gift", "convert_gift"] {
        let res = call(
            &policy,
            "stars_action",
            json!({ "action": action, "target": { "kind": "user_message", "msg_id": 700 } }),
        )
        .await;
        assert_refused(&res, action);
        assert_eq!(reason(&res), Some("read_blacklisted"), "{action}");
    }
}

#[tokio::test]
async fn gift_message_that_cannot_be_looked_up_fails_closed() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend.set_stars_state(
        0,
        vec![],
        vec![],
        vec![],
        vec![],
        vec![gift(701, &allowed_id())],
    );
    let policy = fx.policy();

    let res = call(
        &policy,
        "stars_action",
        json!({ "action": "convert_gift", "target": { "kind": "user_message", "msg_id": 701 } }),
    )
    .await;
    assert_refused(&res, "unknown gift message");
}

#[tokio::test]
async fn gift_message_from_allowed_dm_still_works() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend
        .push_message(msg(702, &allowed_id(), &allowed_id(), "gift"));
    fx.backend.set_stars_state(
        0,
        vec![],
        vec![],
        vec![],
        vec![],
        vec![gift(702, &allowed_id())],
    );
    let policy = fx.policy();

    let res = call(
        &policy,
        "stars_action",
        json!({ "action": "convert_gift", "target": { "kind": "user_message", "msg_id": 702 }, "confirm": true }),
    )
    .await;
    assert_ne!(res.is_error, Some(true), "{:?}", res.structured_content);
}

#[tokio::test]
async fn failed_leave_after_joining_blacklisted_chat_is_surfaced_and_audited() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend
        .set_hidden_invite_target("https://t.me/+freshinvite", secret_id());
    fx.backend.set_fail_next_leave(Some(SecurityError::new(
        SecurityReason::FloodWait,
        "Telegram FLOOD_WAIT: retry after 30s",
    )));
    let policy = fx.policy();

    let res = call(
        &policy,
        "join_or_create_chat",
        json!({ "action": "join", "target": "https://t.me/+freshinvite" }),
    )
    .await;
    assert_refused(&res, "join_or_create_chat");
    let text = serde_json::to_string(&res.content).unwrap();
    assert!(
        text.contains("joined") && text.contains("leaving it failed"),
        "error must say the account joined and leaving failed: {text}"
    );

    let events = fx
        .storage
        .list_audit_events_filtered(Some("join_blacklisted_leave_failed"), 10)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].event.high_risk);
}

#[tokio::test]
async fn successful_leave_after_joining_blacklisted_chat_reports_blacklist_only() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend
        .set_hidden_invite_target("https://t.me/+freshinvite", secret_id());
    let policy = fx.policy();

    let res = call(
        &policy,
        "join_or_create_chat",
        json!({ "action": "join", "target": "https://t.me/+freshinvite" }),
    )
    .await;
    assert_refused(&res, "join_or_create_chat");
    assert_eq!(reason(&res), Some("read_blacklisted"));
    let text = serde_json::to_string(&res.content).unwrap();
    assert!(!text.contains("leaving it failed"), "{text}");
    assert!(
        fx.storage
            .list_audit_events_filtered(Some("join_blacklisted_leave_failed"), 10)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn stars_subscription_and_embedded_gift_peers_enforce_read_blacklist_and_migrations() {
    let fx = Fixture::new();
    seed(&fx);
    let old_group = CanonicalChatId::parse("-42").unwrap();
    let migrated_channel = CanonicalChatId::parse("-1000000004200").unwrap();
    fx.storage
        .add_blacklisted_chat(&old_group, Some("Old group"), 1_000)
        .unwrap();
    fx.backend.set_chat_migration(&old_group, &migrated_channel);
    fx.backend
        .push_message(msg(705, &secret_id(), &secret_id(), "hidden gift"));

    let mut embedded_gift = gift(706, &allowed_id());
    embedded_gift.saved_id = Some(55);
    embedded_gift.embedded_peer_ids = vec![secret_id()];

    let mut hidden_gift = gift(705, &allowed_id());
    hidden_gift.saved_id = Some(56);
    hidden_gift.from_id = None;

    fx.backend.set_stars_state(
        500,
        vec![],
        vec![
            gramcp::types::StarsSubscriptionInfo {
                id: "sub_secret".to_string(),
                peer_id: Some(secret_id()),
                title: Some("Secret Sub".to_string()),
                until_date: 1_800_000_000,
                canceled: false,
                can_refulfill: true,
                amount: 10,
                period: 2_592_000,
            },
            gramcp::types::StarsSubscriptionInfo {
                id: "sub_migrated".to_string(),
                peer_id: Some(migrated_channel),
                title: Some("Migrated Sub".to_string()),
                until_date: 1_800_000_000,
                canceled: false,
                can_refulfill: true,
                amount: 10,
                period: 2_592_000,
            },
        ],
        vec![],
        vec![],
        vec![embedded_gift, hidden_gift],
    );
    let policy = fx.policy();

    for sub_id in ["sub_secret", "sub_migrated"] {
        let res = call(
            &policy,
            "stars_action",
            json!({ "action": "subscription", "subscription_id": sub_id, "canceled": true }),
        )
        .await;
        assert_refused(&res, sub_id);
        assert_eq!(reason(&res), Some("read_blacklisted"), "{sub_id}");
    }

    for saved_id in [55, 56] {
        let res = call(
            &policy,
            "stars_action",
            json!({
                "action": "convert_gift",
                "target": { "kind": "chat_saved", "peer": "@alice", "saved_id": saved_id },
                "confirm": true
            }),
        )
        .await;
        assert_refused(&res, &format!("chat_saved {saved_id}"));
        assert_eq!(reason(&res), Some("read_blacklisted"));
    }
}

#[tokio::test]
async fn reply_to_message_id_touching_blacklisted_peer_is_refused() {
    let fx = Fixture::new();
    seed(&fx);
    let bot_id = CanonicalChatId::parse("8001").unwrap();
    fx.backend
        .upsert_dialog(dialog(bot_id.clone(), "Helper Bot", "helper_bot"));
    fx.backend.set_username_mapping(
        "helper_bot",
        gramcp::types::ResolvedPeer {
            chat_id: bot_id.clone(),
            kind: PeerKind::User,
            username: Some("helper_bot".to_string()),
            active_usernames: Vec::new(),
            title: "Helper Bot".to_string(),
        },
    );
    fx.storage
        .add_whitelisted_chat(&PinnedChat::new(bot_id.clone()), 1_000)
        .unwrap();
    fx.backend.set_inline_results(
        &bot_id,
        gramcp::types::InlineQueryResultSet {
            query_id: 777,
            next_offset: None,
            results: vec![gramcp::types::InlineResultItem {
                id: "res-1".to_string(),
                kind: "article".to_string(),
                title: Some("Result".to_string()),
                description: None,
                url: None,
            }],
        },
    );

    // Message 42 in @alice was sent by or forwarded from blacklisted secret_id().
    fx.backend.push_message(msg(
        42,
        &allowed_id(),
        &secret_id(),
        "blacklisted sender inside allowed chat",
    ));
    std::fs::write(fx.dir_path_outbox_file("note.txt"), b"hello").unwrap();

    let policy = fx.policy();
    let future_ts = jiff::Timestamp::now().as_second() + 3600;

    let cases: Vec<(&str, Value)> = vec![
        (
            "send_message",
            json!({ "to": "@alice", "text": "hi", "reply_to_message_id": 42 }),
        ),
        (
            "send_message",
            json!({
                "to": "@alice",
                "text": "hi later",
                "reply_to_message_id": 42,
                "schedule_date": future_ts
            }),
        ),
        (
            "send_media",
            json!({
                "to": "@alice",
                "file_path": "note.txt",
                "reply_to_message_id": 42
            }),
        ),
        (
            "send_media",
            json!({
                "to": "@alice",
                "file_path": "note.txt",
                "media_mode": "document",
                "reply_to_message_id": 42,
                "schedule_date": future_ts
            }),
        ),
        (
            "manage_draft",
            json!({
                "action": "save",
                "chat": "@alice",
                "text": "draft reply",
                "reply_to_message_id": 42
            }),
        ),
        (
            "inline_query_send",
            json!({
                "to": "@alice",
                "query_id": 777,
                "result_id": "res-1",
                "reply_to_message_id": 42
            }),
        ),
    ];

    for (tool, args) in cases {
        let res = call(&policy, tool, args).await;
        assert_refused(&res, tool);
        assert_eq!(reason(&res), Some("read_blacklisted"), "{tool}");
    }

    assert_eq!(
        policy
            .rate_limiter()
            .global_hits(jiff::Timestamp::now().as_millisecond() + 60_000)
            .unwrap(),
        0
    );

    // Replying to a clean message in @alice succeeds.
    let ok = call(
        &policy,
        "send_message",
        json!({ "to": "@alice", "text": "clean reply", "reply_to_message_id": 1 }),
    )
    .await;
    assert_ne!(ok.is_error, Some(true), "{:?}", ok.structured_content);
}

#[tokio::test]
async fn press_button_enforces_strict_whitelist_on_via_bot_and_sender() {
    let fx = Fixture::new();
    seed(&fx);
    let unwhitelisted_bot = CanonicalChatId::parse("8101").unwrap();
    let whitelisted_bot = CanonicalChatId::parse("8102").unwrap();
    fx.storage
        .add_whitelisted_chat(&PinnedChat::new(whitelisted_bot.clone()), 1_000)
        .unwrap();

    let button = gramcp::types::MessageButton {
        text: "Go".to_string(),
        callback_data: Some("go:1".to_string()),
        callback_data_b64: None,
        url: None,
    };

    let mut via_unwl = msg(601, &allowed_id(), &allowed_id(), "inline msg");
    via_unwl.via_bot_id = Some(unwhitelisted_bot.clone());
    via_unwl.buttons = vec![vec![button.clone()]];
    fx.backend.push_message(via_unwl);

    let mut sender_unwl = msg(602, &allowed_id(), &unwhitelisted_bot, "bot msg in chat");
    sender_unwl.buttons = vec![vec![button.clone()]];
    fx.backend.push_message(sender_unwl);

    let mut via_wl = msg(603, &allowed_id(), &whitelisted_bot, "whitelisted bot");
    via_wl.via_bot_id = Some(whitelisted_bot);
    via_wl.buttons = vec![vec![button]];
    fx.backend.push_message(via_wl);

    let policy = fx.policy();

    for msg_id in [601_i64, 602] {
        let res = call(
            &policy,
            "press_button",
            json!({ "chat": "@alice", "message_id": msg_id, "callback_data": "go:1" }),
        )
        .await;
        assert_refused(&res, &format!("press_button msg {msg_id}"));
        assert_eq!(reason(&res), Some("not_whitelisted"));
    }
    assert!(
        fx.storage
            .list_audit_events_filtered(Some("gate_check"), 10)
            .unwrap()
            .is_empty(),
        "blocked press_button must not record gate_check"
    );

    let ok = call(
        &policy,
        "press_button",
        json!({ "chat": "@alice", "message_id": 603, "callback_data": "go:1" }),
    )
    .await;
    assert_ne!(ok.is_error, Some(true), "{:?}", ok.structured_content);
}

#[tokio::test]
async fn list_chats_folder_filter_enforces_get_folders_and_get_contacts_authorization() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend
        .save_folder(&gramcp::types::ChatFolder {
            id: 2,
            title: "Contacts".to_string(),
            include_peers: vec![],
            exclude_peers: vec![],
            contacts: true,
            non_contacts: false,
            groups: false,
            broadcasts: false,
            bots: false,
        })
        .await
        .unwrap();

    // Disable get_folders while keeping list_chats enabled.
    let mut tools_no_folders = tools::tools_for_preset(PresetId::Full);
    tools_no_folders.remove("get_folders");
    fx.storage.set_enabled_tools(&tools_no_folders).unwrap();
    let policy = fx.policy();
    let err_folders = call(&policy, "list_chats", json!({ "folder_id": 2 })).await;
    assert_refused(&err_folders, "list_chats folder_id=2 without get_folders");
    assert_eq!(reason(&err_folders), Some("tool_disabled"));

    // Enable get_folders, disable get_contacts.
    let mut tools_no_contacts = tools::tools_for_preset(PresetId::Full);
    tools_no_contacts.remove("get_contacts");
    fx.storage.set_enabled_tools(&tools_no_contacts).unwrap();
    let err_contacts = call(&policy, "list_chats", json!({ "folder_id": 2 })).await;
    assert_refused(&err_contacts, "list_chats folder_id=2 without get_contacts");
    assert_eq!(reason(&err_contacts), Some("tool_disabled"));
}

#[tokio::test]
async fn gate_check_is_not_logged_when_secondary_validation_fails() {
    let fx = Fixture::new();
    seed(&fx);
    fx.backend.push_message(msg(
        99,
        &allowed_id(),
        &secret_id(),
        "blacklisted sender in allowed chat",
    ));
    let policy = fx.policy();

    let failing_calls: Vec<(&str, Value)> = vec![
        (
            "get_web_preview",
            json!({ "url": "https://t.me/secret_peer" }),
        ),
        (
            "delete_messages",
            json!({ "chat": "@alice", "message_ids": [0], "scheduled": true }),
        ),
        (
            "report_content",
            json!({ "chat": "@alice", "action": "spam", "message_ids": [99] }),
        ),
        (
            "edit_chat_settings",
            json!({ "chat": "@alice", "action": "slow_mode", "seconds": -1 }),
        ),
        (
            "update_profile",
            json!({ "action": "birthday", "day": 31, "month": 2 }),
        ),
        (
            "update_privacy",
            json!({
                "action": "paid_reaction_privacy",
                "peer": "@alice",
                "message_id": 0,
                "paid_reaction_mode": "anonymous"
            }),
        ),
        (
            "manage_business",
            json!({ "action": "location", "lat": 200.0, "lon": 0.0 }),
        ),
        (
            "stars_action",
            json!({ "action": "convert_gift", "target": { "kind": "slug", "slug": "missing" } }),
        ),
        (
            "delete_topic",
            json!({ "chat": "@alice", "topic_id": 0, "confirm": true }),
        ),
        (
            "delete_stories",
            json!({ "peer": "@alice", "story_ids": [0], "confirm": true }),
        ),
        ("pin_message", json!({ "chat": "@alice", "message_id": 99 })),
        (
            "save_folder",
            json!({ "action": "reorder", "order": [2, 2] }),
        ),
    ];

    for (tool, args) in failing_calls {
        let res = call(&policy, tool, args).await;
        assert_refused(&res, tool);
    }

    let gate_events = fx
        .storage
        .list_audit_events_filtered(Some("gate_check"), 50)
        .unwrap();
    assert!(
        gate_events.is_empty(),
        "gate_check must not be recorded when secondary validation fails, got: {gate_events:?}"
    );
}

trait FixtureExt {
    fn dir_path_outbox_file(&self, name: &str) -> std::path::PathBuf;
}

impl FixtureExt for Fixture {
    fn dir_path_outbox_file(&self, name: &str) -> std::path::PathBuf {
        self.config.outbox_dir.join(name)
    }
}
