use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use jiff::Timestamp;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use tempfile::TempDir;

use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, RateLimitConfig, TransportMode, WhitelistMode};
use gramcp::security::PolicyEngine;
use gramcp::storage::Storage;
use gramcp::tools;
use gramcp::tools::handlers;
use gramcp::tools::handlers::common::EXTERNAL_DATA_DISCLAIMER;
use gramcp::types::{
    CanonicalChatId, ChatAdminRightsConfig, ChatFolder, Dialog, ForwardInfo, Message, PeerKind,
    PinnedChat, PresetId, ReplyInfo, SecurityError, SecurityReason, ToolTier, UpdateEvent,
};
use gramcp::types_parity_write::{
    MyChatRoleInfo, RawUpdatesState, SavedMusicTrack, SendMediaMode, SuggestedChatFolder,
};

struct ParityFixture {
    _dir: TempDir,
    outbox_dir: PathBuf,
    storage: Arc<Storage>,
    backend: Arc<MockBackend>,
    config: Config,
}

impl ParityFixture {
    fn new(ceiling: BTreeSet<ToolTier>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("state.db");
        let outbox_dir = dir.path().join("outbox");
        let inbox_dir = dir.path().join("inbox");
        std::fs::create_dir_all(&outbox_dir).expect("create outbox");
        std::fs::create_dir_all(&inbox_dir).expect("create inbox");

        let storage = Arc::new(Storage::open(&db_path).expect("open storage"));
        let backend = Arc::new(MockBackend::new());

        let config = Config {
            state_db_path: db_path,
            transport: TransportMode::Stdio,
            hard_ceiling: ceiling,
            outbox_dir,
            inbox_dir: Some(inbox_dir),
            media_max_bytes: 1024 * 1024,
            whitelist_mode: WhitelistMode::Strict,
            safe_delete_only: true,
            safe_delete_window_mins: 60,
            rate_limit: RateLimitConfig {
                global_per_hour: 100,
                per_chat_per_hour: 50,
            },
            ..Config::default()
        };

        Self {
            _dir: dir,
            outbox_dir: config.outbox_dir.clone(),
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

fn alice_id() -> CanonicalChatId {
    CanonicalChatId::parse("1001").unwrap()
}

fn bob_id() -> CanonicalChatId {
    CanonicalChatId::parse("1002").unwrap()
}

fn blocked_id() -> CanonicalChatId {
    CanonicalChatId::parse("9009").unwrap()
}

fn channel_id() -> CanonicalChatId {
    CanonicalChatId::from_parts(PeerKind::Supergroup, 777).unwrap()
}

fn basic_group_id() -> CanonicalChatId {
    CanonicalChatId::from_parts(PeerKind::BasicGroup, 555).unwrap()
}

fn seed_world(fx: &ParityFixture) {
    fx.backend.upsert_dialog(Dialog {
        chat_id: alice_id(),
        kind: PeerKind::User,
        title: "Alice".to_string(),
        username: Some("alice".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_100),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: bob_id(),
        kind: PeerKind::User,
        title: "Bob".to_string(),
        username: Some("bob".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_050),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: channel_id(),
        kind: PeerKind::Supergroup,
        title: "Ops Channel".to_string(),
        username: Some("ops_chan".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_020),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: basic_group_id(),
        kind: PeerKind::BasicGroup,
        title: "Basic Group".to_string(),
        username: None,
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_010),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: blocked_id(),
        kind: PeerKind::User,
        title: "Blocked".to_string(),
        username: Some("blocked_peer".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_200),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });

    fx.storage
        .add_whitelisted_chat(
            &PinnedChat::new(alice_id()).with_username("alice").unwrap(),
            1_000,
        )
        .unwrap();
    fx.storage
        .add_whitelisted_chat(&PinnedChat::new(CanonicalChatId::me()), 1_000)
        .unwrap();
    fx.storage
        .add_blacklisted_chat(&blocked_id(), Some("blocked"), 1_000)
        .unwrap();
}

async fn call_tool(policy: &PolicyEngine<MockBackend>, name: &str, args: Value) -> CallToolResult {
    let map = args.as_object().cloned();
    handlers::dispatch_tool(policy, name, map).await
}

fn ok_payload(res: &CallToolResult) -> Value {
    assert!(
        !res.is_error.unwrap_or(false),
        "expected tool success, got error: {res:?}"
    );
    let last_text = res
        .content
        .last()
        .and_then(|b| b.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("");
    assert_eq!(last_text, EXTERNAL_DATA_DISCLAIMER);
    let env = res
        .structured_content
        .clone()
        .expect("structured_content expected");
    assert_eq!(env["classification"], "[external data]");
    env["payload"].clone()
}

fn assert_err_reason(res: &CallToolResult, expected: &str) {
    assert!(
        res.is_error.unwrap_or(false),
        "expected error '{expected}', got success: {res:?}"
    );
    let reason = res
        .meta
        .as_ref()
        .and_then(|m| m.0.get("reason"))
        .and_then(Value::as_str);
    assert_eq!(reason, Some(expected), "unexpected error result: {res:?}");
}

#[tokio::test]
async fn scheduled_messages_lifecycle_enforces_validation_whitelist_signature_and_safe_delete() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();

    let future_ts = i32::try_from(Timestamp::now().as_second() + 3600).unwrap();
    let policy = fx.policy();

    // Past / non-positive schedule_date rejected without consuming rate limit.
    let zero_sched = call_tool(
        &policy,
        "send_message",
        json!({ "to": "@alice", "text": "Hello", "schedule_date": 0 }),
    )
    .await;
    assert_err_reason(&zero_sched, "invalid_input");

    let past_sched = call_tool(
        &policy,
        "send_message",
        json!({ "to": "@alice", "text": "Hello", "schedule_date": 1_000_000 }),
    )
    .await;
    assert_err_reason(&past_sched, "invalid_input");
    assert_eq!(
        policy
            .rate_limiter()
            .global_hits(Timestamp::now().as_millisecond() + 10_000)
            .unwrap(),
        0
    );

    // Non-whitelisted destination rejected for scheduled send.
    let not_wl = call_tool(
        &policy,
        "send_message",
        json!({ "to": "@bob", "text": "Hello", "schedule_date": future_ts }),
    )
    .await;
    assert_err_reason(&not_wl, "not_whitelisted");

    // Scheduled send_message applies signature, records sent_messages & pre_send audit.
    let sched_msg = ok_payload(
        &call_tool(
            &policy,
            "send_message",
            json!({ "to": "@alice", "text": "**Later** reminder", "schedule_date": future_ts }),
        )
        .await,
    );
    let sched_msg_id = sched_msg["message_ids"][0].as_i64().unwrap();
    assert_eq!(sched_msg["scheduled"], true);
    assert_eq!(sched_msg["schedule_date"], future_ts);
    assert_eq!(sched_msg["signature_applied"], true);

    // Rate-limit rollback on backend error for scheduled send_message.
    let hits_before = policy
        .rate_limiter()
        .global_hits(Timestamp::now().as_millisecond() + 10_000)
        .unwrap();
    fx.backend.set_fail_next_send(Some(SecurityError::new(
        SecurityReason::UpstreamError,
        "boom",
    )));
    let failed_sched = call_tool(
        &policy,
        "send_message",
        json!({ "to": "@alice", "text": "Will fail", "schedule_date": future_ts }),
    )
    .await;
    assert_err_reason(&failed_sched, "upstream_error");
    assert_eq!(
        policy
            .rate_limiter()
            .global_hits(Timestamp::now().as_millisecond() + 10_000)
            .unwrap(),
        hits_before
    );

    // Scheduled send_media validates outbox and records sent_messages.
    std::fs::write(fx.outbox_dir.join("note.txt"), b"hello").unwrap();
    let sched_media = ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({
                "to": "@alice",
                "file_path": "note.txt",
                "caption": "Media later [nosig]",
                "schedule_date": future_ts
            }),
        )
        .await,
    );
    let sched_media_id = sched_media["message_ids"][0].as_i64().unwrap();
    assert_eq!(sched_media["scheduled"], true);
    assert_eq!(sched_media["signature_applied"], false);

    // Seed a scheduled reply touching a blacklisted parent AND a blacklisted scheduled msg to test filtering.
    fx.backend.push_message(Message {
        id: 888,
        chat_id: alice_id(),
        sender_id: Some(blocked_id()),
        sender_name: Some("Blocked".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_000,
        text: "SECRET_PARENT".to_string(),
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
    let mut existing_sched = fx.backend.scheduled_messages_snapshot(&alice_id());
    existing_sched.push(Message {
        id: 7001,
        chat_id: alice_id(),
        sender_id: Some(alice_id()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: i64::from(future_ts),
        text: "Reply check".to_string(),
        entities: vec![],
        reply_to: Some(ReplyInfo {
            reply_to_message_id: 888,
            quote_text: Some("SHOULD_BE_REDACTED".to_string()),
            reply_to_peer_id: None,
            reply_from_id: None,
            reply_saved_from_peer_id: None,
            reply_saved_from_id: None,
        }),
        forward_from: None,
        media: None,
        reactions: vec![],
        buttons: vec![],
        fact_check: None,
        outgoing: true,
        edited_ts: None,
    });
    existing_sched.push(Message {
        id: 7002,
        chat_id: alice_id(),
        sender_id: Some(alice_id()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: i64::from(future_ts),
        text: "Leaked fwd".to_string(),
        entities: vec![],
        reply_to: None,
        forward_from: Some(ForwardInfo {
            from_chat_id: Some(blocked_id()),
            from_name: None,
            from_message_id: None,
            date_ts: None,
            saved_from_peer_id: None,
            saved_from_id: None,
        }),
        media: None,
        reactions: vec![],
        buttons: vec![],
        fact_check: None,
        outgoing: true,
        edited_ts: None,
    });
    fx.backend
        .set_scheduled_messages(&alice_id(), existing_sched);

    // get_drafts({}) backwards compatibility + scheduled validation.
    let drafts_empty = ok_payload(&call_tool(&policy, "get_drafts", json!({})).await);
    assert!(drafts_empty.is_array());
    let missing_chat = call_tool(&policy, "get_drafts", json!({ "scheduled": true })).await;
    assert_err_reason(&missing_chat, "invalid_input");
    let blocked_sched = call_tool(
        &policy,
        "get_drafts",
        json!({ "chat": "9009", "scheduled": true }),
    )
    .await;
    assert_err_reason(&blocked_sched, "read_blacklisted");

    // get_drafts(scheduled=true) filters blacklisted forward, redacts blacklisted quote, collapses signature.
    let sched_list = ok_payload(
        &call_tool(
            &policy,
            "get_drafts",
            json!({ "chat": "@alice", "scheduled": true }),
        )
        .await,
    );
    let items = sched_list.as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|m| m["id"] != 7002));
    let first_msg = items.iter().find(|m| m["id"] == sched_msg_id).unwrap();
    assert_eq!(first_msg["text"], "Later reminder [via AI]");
    let quoted_msg = items.iter().find(|m| m["id"] == 7001).unwrap();
    assert!(quoted_msg["reply_to"]["quote_text"].is_null());

    // delete_messages(scheduled=true) enforces safe_delete_only and pre_delete audit.
    let unsafe_del = call_tool(
        &policy,
        "delete_messages",
        json!({ "chat": "@alice", "message_ids": [7001], "scheduled": true }),
    )
    .await;
    assert_err_reason(&unsafe_del, "safe_delete_violation");

    let safe_del = ok_payload(
        &call_tool(
            &policy,
            "delete_messages",
            json!({
                "chat": "@alice",
                "message_ids": [sched_msg_id, sched_media_id],
                "scheduled": true
            }),
        )
        .await,
    );
    assert_eq!(safe_del["scheduled"], true);
    assert_eq!(safe_del["deleted_count"], 2);
    assert_eq!(
        fx.backend.deleted_scheduled_ids(&alice_id()),
        vec![sched_msg_id, sched_media_id]
    );
    let audit = fx.storage.list_audit_events(20).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.event.event_type == "pre_delete" && a.event.tool_name == "delete_messages")
    );
    assert!(
        audit
            .iter()
            .any(|a| a.event.event_type == "pre_send" && a.event.tool_name == "send_message")
    );
}

#[tokio::test]
async fn special_media_voice_video_note_sticker_and_albums_enforce_sandbox_and_caps() {
    let mut fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    fx.config.media_max_bytes = 64;
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();

    std::fs::write(fx.outbox_dir.join("voice.ogg"), b"ogg-audio").unwrap();
    std::fs::write(fx.outbox_dir.join("round.mp4"), b"mp4-video").unwrap();
    std::fs::write(fx.outbox_dir.join("pic1.jpg"), b"jpg1").unwrap();
    std::fs::write(fx.outbox_dir.join("pic2.png"), b"png2").unwrap();
    std::fs::write(fx.outbox_dir.join("doc3.txt"), b"txt3").unwrap();
    std::fs::write(fx.outbox_dir.join("oversize.bin"), vec![b'x'; 128]).unwrap();

    let policy = fx.policy();

    // Voice note with duration & sandbox escape rejection.
    let voice_escape = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_path": "../voice.ogg", "media_mode": "voice" }),
    )
    .await;
    assert_err_reason(&voice_escape, "path_forbidden");

    let bad_dur = call_tool(
        &policy,
        "send_media",
        json!({
            "to": "@alice",
            "file_path": "voice.ogg",
            "media_mode": "voice",
            "duration_secs": -5
        }),
    )
    .await;
    assert_err_reason(&bad_dur, "invalid_input");

    let voice_ok = ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({
                "to": "@alice",
                "file_path": "voice.ogg",
                "media_mode": "voice",
                "duration_secs": 15,
                "caption": "Voice note"
            }),
        )
        .await,
    );
    assert_eq!(voice_ok["signature_applied"], true);

    // Video note.
    let vnote_ok = ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({
                "to": "@alice",
                "file_path": "round.mp4",
                "media_mode": "video_note",
                "duration_secs": 9
            }),
        )
        .await,
    );
    assert!(vnote_ok["message_ids"][0].as_i64().unwrap() > 0);

    // Sticker validation & send.
    let bad_b64 = call_tool(
        &policy,
        "send_media",
        json!({
            "to": "@alice",
            "media_mode": "sticker",
            "sticker_doc_id": 123456,
            "sticker_access_hash": 789012,
            "sticker_file_reference_b64": "%%%invalid%%%"
        }),
    )
    .await;
    assert_err_reason(&bad_b64, "invalid_input");

    let ref_b64 = base64::engine::general_purpose::STANDARD.encode(b"sticker-ref");
    let sticker_ok = ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({
                "to": "@alice",
                "media_mode": "sticker",
                "sticker_doc_id": 987654321i64,
                "sticker_access_hash": 1122334455i64,
                "sticker_file_reference_b64": ref_b64
            }),
        )
        .await,
    );
    let sticker_msg_id = sticker_ok["message_ids"][0].as_i64().unwrap();
    assert!(sticker_msg_id > 0);

    // Album validation: <2 items, >10 items, path traversal, media cap.
    let too_few = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_paths": ["pic1.jpg"] }),
    )
    .await;
    assert_err_reason(&too_few, "invalid_input");

    let too_many: Vec<String> = (0..11).map(|_| "pic1.jpg".to_string()).collect();
    let eleven = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_paths": too_many, "media_mode": "album" }),
    )
    .await;
    assert_err_reason(&eleven, "invalid_input");

    let album_escape = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_paths": ["pic1.jpg", "../secret.jpg"] }),
    )
    .await;
    assert_err_reason(&album_escape, "path_forbidden");

    let album_oversize = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_paths": ["pic1.jpg", "oversize.bin"] }),
    )
    .await;
    assert_err_reason(&album_oversize, "length_exceeded");

    // Valid 3-item album records ALL 3 sent IDs in sent_messages (verifiable via delete_messages).
    let album_ok = ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({
                "to": "@alice",
                "file_paths": ["pic1.jpg", "pic2.png", "doc3.txt"],
                "caption": "Trip **album**"
            }),
        )
        .await,
    );
    let album_ids: Vec<i64> = album_ok["message_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    assert_eq!(album_ids.len(), 3);
    assert_eq!(album_ok["signature_applied"], true);

    let del_album = ok_payload(
        &call_tool(
            &policy,
            "delete_messages",
            json!({ "chat": "@alice", "message_ids": album_ids }),
        )
        .await,
    );
    assert_eq!(del_album["deleted_count"], 3);

    // sending_paused blocks special media sends.
    fx.storage.set_sending_paused(true).unwrap();
    let paused = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_path": "voice.ogg", "media_mode": "voice" }),
    )
    .await;
    assert_err_reason(&paused, "sending_paused");

    let records = fx.backend.media_send_records_snapshot();
    assert!(
        records
            .iter()
            .any(|r| r.mode == SendMediaMode::Voice && r.duration_secs == Some(15))
    );
    assert!(
        records
            .iter()
            .any(|r| r.mode == SendMediaMode::VideoNote && r.duration_secs == Some(9))
    );
    assert!(
        records
            .iter()
            .any(|r| r.mode == SendMediaMode::Sticker && r.sticker_doc_id == Some(987654321))
    );
    assert!(
        records
            .iter()
            .any(|r| r.mode == SendMediaMode::Album && r.message_ids.len() == 3)
    );
}

#[tokio::test]
async fn unread_mark_and_folder_controls_enforce_blacklist_and_backwards_compat() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.backend.set_suggested_folders(vec![SuggestedChatFolder {
        folder: ChatFolder {
            id: 20,
            title: "Unread Mix".to_string(),
            include_peers: vec![alice_id(), blocked_id()],
            exclude_peers: vec![blocked_id(), bob_id()],
            contacts: false,
            non_contacts: false,
            groups: false,
            broadcasts: false,
            bots: false,
        },
        description: "Suggested unread chats".to_string(),
    }]);

    let policy = fx.policy();

    // mark_unread on allowed vs blacklisted chat.
    let blocked_unread = call_tool(
        &policy,
        "organize_chat",
        json!({ "chat": "9009", "action": "mark_unread" }),
    )
    .await;
    assert_err_reason(&blocked_unread, "read_blacklisted");

    let mark_unread = ok_payload(
        &call_tool(
            &policy,
            "organize_chat",
            json!({ "chat": "@alice", "action": "mark_unread" }),
        )
        .await,
    );
    assert_eq!(mark_unread["action"], "mark_unread");
    assert_eq!(mark_unread["applied"], true);
    assert_eq!(fx.backend.unread_marks_snapshot(), vec![(alice_id(), true)]);

    // save_folder save, reorder, toggle_tags.
    let _f2 = ok_payload(
        &call_tool(
            &policy,
            "save_folder",
            json!({ "id": 2, "title": "Two", "include_peers": ["@alice"] }),
        )
        .await,
    );
    let _f5 = ok_payload(
        &call_tool(
            &policy,
            "save_folder",
            json!({ "id": 5, "title": "Five", "include_peers": ["@bob"] }),
        )
        .await,
    );

    let bad_reorder = call_tool(
        &policy,
        "save_folder",
        json!({ "action": "reorder", "order": [] }),
    )
    .await;
    assert_err_reason(&bad_reorder, "invalid_input");

    let reordered = ok_payload(
        &call_tool(
            &policy,
            "save_folder",
            json!({ "action": "reorder", "order": [5, 2] }),
        )
        .await,
    );
    assert_eq!(reordered["action"], "reorder");
    assert_eq!(fx.backend.folder_order_snapshot(), vec![5, 2]);

    let bad_tags = call_tool(&policy, "save_folder", json!({ "action": "toggle_tags" })).await;
    assert_err_reason(&bad_tags, "invalid_input");

    let tags = ok_payload(
        &call_tool(
            &policy,
            "save_folder",
            json!({ "action": "toggle_tags", "tags_enabled": true }),
        )
        .await,
    );
    assert_eq!(tags["tags_enabled"], true);
    assert!(fx.backend.folder_tags_enabled());

    // get_folders({}) remains a JSON array in reordered order.
    let plain_folders = ok_payload(&call_tool(&policy, "get_folders", json!({})).await);
    let arr = plain_folders.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], 5);
    assert_eq!(arr[1]["id"], 2);

    // get_folders(include_suggested=true) strips blacklisted peers from suggested folders.
    let with_sugg =
        ok_payload(&call_tool(&policy, "get_folders", json!({ "include_suggested": true })).await);
    assert_eq!(with_sugg["folders"].as_array().unwrap().len(), 2);
    let sugg = &with_sugg["suggested"].as_array().unwrap()[0];
    assert_eq!(sugg["id"], 20);
    assert_eq!(sugg["description"], "Suggested unread chats");
    assert_eq!(sugg["include_peers"], json!([alice_id().as_str()]));
    assert_eq!(sugg["exclude_peers"], json!([bob_id().as_str()]));
}

#[tokio::test]
async fn channel_updates_raw_state_my_role_and_saved_music_enforce_security_invariants() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();

    fx.backend.set_updates_state(RawUpdatesState {
        pts: 420,
        qts: 12,
        date: 1_795_000_000,
        seq: 7,
        unread_count: 3,
    });
    fx.backend.push_update(UpdateEvent {
        update_id: 100,
        kind: "new_message".to_string(),
        chat_id: Some(alice_id()),
        message_id: Some(1),
        sender_id: Some(alice_id()),
        forward_from_id: None,
        reply_to_peer_id: None,
        reply_from_id: None,
        embedded_peer_ids: Vec::new(),
        text: Some("Hi\n\n— Sent by AI".to_string()),
        timestamp_ts: 1_795_000_001,
    });
    fx.backend.set_channel_updates(
        &channel_id(),
        900,
        vec![
            UpdateEvent {
                update_id: 901,
                kind: "new_message".to_string(),
                chat_id: Some(channel_id()),
                message_id: Some(10),
                sender_id: Some(alice_id()),
                forward_from_id: None,
                reply_to_peer_id: None,
                reply_from_id: None,
                embedded_peer_ids: Vec::new(),
                text: Some("Deploy ready\n\n— Sent by AI".to_string()),
                timestamp_ts: 1_795_000_010,
            },
            UpdateEvent {
                update_id: 902,
                kind: "new_message".to_string(),
                chat_id: Some(channel_id()),
                message_id: Some(11),
                sender_id: Some(blocked_id()),
                forward_from_id: None,
                reply_to_peer_id: None,
                reply_from_id: None,
                embedded_peer_ids: Vec::new(),
                text: Some("SECRET".to_string()),
                timestamp_ts: 1_795_000_011,
            },
        ],
    );
    fx.backend.set_my_chat_role(
        &channel_id(),
        MyChatRoleInfo {
            chat_id: channel_id(),
            role: "admin".to_string(),
            admin_rights: Some(ChatAdminRightsConfig {
                post_messages: true,
                delete_messages: true,
                ..ChatAdminRightsConfig::default()
            }),
            rank: Some("Maintainer".to_string()),
        },
    );
    fx.backend.set_my_chat_role(
        &basic_group_id(),
        MyChatRoleInfo {
            chat_id: basic_group_id(),
            role: "creator".to_string(),
            admin_rights: None,
            rank: Some("Owner".to_string()),
        },
    );
    fx.backend.set_saved_music(
        &CanonicalChatId::me(),
        vec![
            SavedMusicTrack {
                document_id: 101,
                title: Some("Track One".to_string()),
                performer: Some("Artist A".to_string()),
                duration_secs: Some(185),
                mime_type: "audio/mpeg".to_string(),
                file_name: Some("track1.mp3".to_string()),
                size_bytes: Some(4_200_000),
            },
            SavedMusicTrack {
                document_id: 102,
                title: Some("Track Two".to_string()),
                performer: Some("Artist B".to_string()),
                duration_secs: Some(210),
                mime_type: "audio/flac".to_string(),
                file_name: None,
                size_bytes: None,
            },
        ],
    );

    let policy = fx.policy();

    // 4a. get_updates state_only, include_state, and channel updates.
    let state_only =
        ok_payload(&call_tool(&policy, "get_updates", json!({ "state_only": true })).await);
    assert_eq!(state_only["pts"], 420);
    assert_eq!(state_only["qts"], 12);
    assert_eq!(state_only["unread_count"], 3);

    let with_state =
        ok_payload(&call_tool(&policy, "get_updates", json!({ "include_state": true })).await);
    assert_eq!(with_state["state"]["pts"], 420);
    assert_eq!(with_state["updates"][0]["text"], "Hi [via AI]");

    let blocked_chan_upd = call_tool(&policy, "get_updates", json!({ "chat": "9009" })).await;
    assert_err_reason(&blocked_chan_upd, "read_blacklisted");

    let user_chan_upd = call_tool(&policy, "get_updates", json!({ "chat": "@alice" })).await;
    assert_err_reason(&user_chan_upd, "invalid_input");

    let chan_upd = ok_payload(
        &call_tool(
            &policy,
            "get_updates",
            json!({ "chat": "@ops_chan", "include_state": true }),
        )
        .await,
    );
    assert_eq!(chan_upd["pts"], 900);
    assert_eq!(chan_upd["state"]["pts"], 420);
    let chan_events = chan_upd["updates"].as_array().unwrap();
    assert_eq!(chan_events.len(), 1);
    assert_eq!(chan_events[0]["text"], "Deploy ready [via AI]");

    // 5. get_chat_admin(mode="my_role").
    let blocked_role = call_tool(
        &policy,
        "get_chat_admin",
        json!({ "chat": "9009", "mode": "my_role" }),
    )
    .await;
    assert_err_reason(&blocked_role, "read_blacklisted");

    let user_role = call_tool(
        &policy,
        "get_chat_admin",
        json!({ "chat": "@alice", "mode": "my_role" }),
    )
    .await;
    assert_err_reason(&user_role, "invalid_input");

    let chan_role = ok_payload(
        &call_tool(
            &policy,
            "get_chat_admin",
            json!({ "chat": "@ops_chan", "mode": "my_role" }),
        )
        .await,
    );
    assert_eq!(chan_role["role"], "admin");
    assert_eq!(chan_role["rank"], "Maintainer");
    assert_eq!(chan_role["admin_rights"]["post_messages"], true);

    let group_role = ok_payload(
        &call_tool(
            &policy,
            "get_chat_admin",
            json!({ "chat": basic_group_id().as_str(), "mode": "my_role" }),
        )
        .await,
    );
    assert_eq!(group_role["role"], "creator");
    assert_eq!(group_role["rank"], "Owner");

    // 6. get_account_settings(mode="saved_music") including blacklist & "me" aliasing.
    let blocked_music = call_tool(
        &policy,
        "get_account_settings",
        json!({ "mode": "saved_music", "user": "9009" }),
    )
    .await;
    assert_err_reason(&blocked_music, "read_blacklisted");

    let music = ok_payload(
        &call_tool(
            &policy,
            "get_account_settings",
            json!({ "mode": "saved_music", "offset": 1, "limit": 1 }),
        )
        .await,
    );
    assert_eq!(music["count"], 2);
    let tracks = music["tracks"].as_array().unwrap();
    assert_eq!(tracks.len(), 1);
    assert_eq!(tracks[0]["document_id"], 102);
    assert_eq!(tracks[0]["title"], "Track Two");
    assert_eq!(tracks[0]["mime_type"], "audio/flac");

    // Numeric self_user_id blacklisted -> "me" saved_music refused fail-closed.
    let self_uid = CanonicalChatId::parse("44445555").unwrap();
    fx.backend.set_self_user_id(Some(self_uid.clone()));
    fx.storage
        .add_blacklisted_chat(&self_uid, Some("self"), 1_000)
        .unwrap();
    let fresh_policy = fx.policy();
    let me_music_blocked = call_tool(
        &fresh_policy,
        "get_account_settings",
        json!({ "mode": "saved_music" }),
    )
    .await;
    assert_err_reason(&me_music_blocked, "read_blacklisted");
}

#[tokio::test]
async fn scheduled_vs_regular_delete_isolated_and_me_filters_match_self_uid() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    let self_uid = CanonicalChatId::parse("555001").unwrap();
    fx.backend.set_self_user_id(Some(self_uid.clone()));
    fx.backend.upsert_dialog(Dialog {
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
    fx.backend.set_username_mapping(
        "alice",
        gramcp::types::ResolvedPeer {
            chat_id: alice_id(),
            kind: PeerKind::User,
            username: Some("alice".to_string()),
            active_usernames: Vec::new(),
            title: "Alice".to_string(),
        },
    );
    fx.storage
        .add_whitelisted_chat(
            &PinnedChat::new(alice_id()).with_username("alice").unwrap(),
            1_000,
        )
        .unwrap();
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Admin))
        .unwrap();

    let policy = fx.policy();
    let future_ts = Timestamp::now().as_second() + 3600;

    // Scheduled send records under scheduled=true; regular delete_messages cannot delete that ID.
    let sched_res = ok_payload(
        &call_tool(
            &policy,
            "send_message",
            json!({ "to": "@alice", "text": "Sched only [nosig]", "schedule_date": future_ts }),
        )
        .await,
    );
    let sched_id = sched_res["message_ids"][0].as_i64().unwrap();
    let cross_del = call_tool(
        &policy,
        "delete_messages",
        json!({ "chat": "@alice", "message_ids": [sched_id], "scheduled": false }),
    )
    .await;
    assert_err_reason(&cross_del, "safe_delete_violation");

    // Scheduled delete succeeds.
    let sched_del = ok_payload(
        &call_tool(
            &policy,
            "delete_messages",
            json!({ "chat": "@alice", "message_ids": [sched_id], "scheduled": true }),
        )
        .await,
    );
    assert_eq!(sched_del["deleted_count"], 1);

    // read_messages(sender = "me") matches messages authored by numeric self_user_id.
    fx.backend.push_message(Message {
        id: 301,
        chat_id: alice_id(),
        sender_id: Some(self_uid.clone()),
        sender_name: Some("Me".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_001,
        text: "From numeric self".to_string(),
        entities: Vec::new(),
        reply_to: None,
        forward_from: None,
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: true,
        edited_ts: None,
    });
    fx.backend.push_message(Message {
        id: 302,
        chat_id: alice_id(),
        sender_id: Some(alice_id()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_002,
        text: "From alice".to_string(),
        entities: Vec::new(),
        reply_to: None,
        forward_from: None,
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });
    let filtered_msgs = ok_payload(
        &call_tool(
            &policy,
            "read_messages",
            json!({ "chat": "@alice", "sender": "me" }),
        )
        .await,
    );
    let arr = filtered_msgs.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], 301);

    // get_drafts(chat = "me") matches drafts keyed under numeric self_user_id.
    fx.backend.set_drafts(vec![
        gramcp::types::DraftMessage {
            chat_id: self_uid,
            text: "Self note draft".to_string(),
            reply_to_message_id: None,
            date_ts: 1_700_000_010,
        },
        gramcp::types::DraftMessage {
            chat_id: alice_id(),
            text: "Alice draft".to_string(),
            reply_to_message_id: None,
            date_ts: 1_700_000_011,
        },
    ]);
    let me_drafts = ok_payload(&call_tool(&policy, "get_drafts", json!({ "chat": "me" })).await);
    let d_arr = me_drafts.as_array().unwrap();
    assert_eq!(d_arr.len(), 1);
    assert_eq!(d_arr[0]["text"], "Self note draft");
}

#[tokio::test]
async fn album_consumes_one_rate_slot_per_item_and_denial_sends_nothing() {
    let mut fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    fx.config.rate_limit = RateLimitConfig {
        global_per_hour: 100,
        per_chat_per_hour: 4,
    };
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    for name in ["a.jpg", "b.jpg", "c.jpg"] {
        std::fs::write(fx.outbox_dir.join(name), b"img").unwrap();
    }
    let policy = fx.policy();
    let soon = || Timestamp::now().as_millisecond() + 10_000;
    let album = json!({ "to": "@alice", "file_paths": ["a.jpg", "b.jpg", "c.jpg"] });

    let first = ok_payload(&call_tool(&policy, "send_media", album.clone()).await);
    assert_eq!(first["message_ids"].as_array().unwrap().len(), 3);
    assert_eq!(
        policy
            .rate_limiter()
            .chat_hits(&alice_id(), soon())
            .unwrap(),
        3
    );

    // 3 + 3 exceeds the cap of 4: refused whole, nothing delivered, nothing reserved.
    let records_before = fx.backend.media_send_records_snapshot().len();
    let denied = call_tool(&policy, "send_media", album).await;
    assert_err_reason(&denied, "rate_limit_exceeded");
    assert_eq!(
        fx.backend.media_send_records_snapshot().len(),
        records_before
    );
    assert_eq!(
        policy
            .rate_limiter()
            .chat_hits(&alice_id(), soon())
            .unwrap(),
        3
    );

    // One slot remains for a single file.
    ok_payload(
        &call_tool(
            &policy,
            "send_media",
            json!({ "to": "@alice", "file_path": "a.jpg", "media_mode": "photo" }),
        )
        .await,
    );
    assert_eq!(
        policy
            .rate_limiter()
            .chat_hits(&alice_id(), soon())
            .unwrap(),
        4
    );
}

#[tokio::test]
async fn schedule_date_beyond_configured_horizon_is_rejected_without_side_effects() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    assert_eq!(fx.config.max_schedule_horizon_days, 7);
    let policy = fx.policy();
    let now = Timestamp::now().as_second();

    let too_far = i32::try_from(now + 8 * 86_400).unwrap();
    let res = call_tool(
        &policy,
        "send_message",
        json!({ "to": "@alice", "text": "later", "schedule_date": too_far }),
    )
    .await;
    assert_err_reason(&res, "invalid_input");
    std::fs::write(fx.outbox_dir.join("n.txt"), b"x").unwrap();
    let res = call_tool(
        &policy,
        "send_media",
        json!({ "to": "@alice", "file_path": "n.txt", "schedule_date": too_far }),
    )
    .await;
    assert_err_reason(&res, "invalid_input");
    assert_eq!(
        policy
            .rate_limiter()
            .global_hits(Timestamp::now().as_millisecond() + 10_000)
            .unwrap(),
        0
    );
    assert!(
        fx.backend
            .scheduled_messages_snapshot(&alice_id())
            .is_empty()
    );

    let ok_ts = i32::try_from(now + 6 * 86_400).unwrap();
    ok_payload(
        &call_tool(
            &policy,
            "send_message",
            json!({ "to": "@alice", "text": "within horizon", "schedule_date": ok_ts }),
        )
        .await,
    );
}

#[tokio::test]
async fn pending_scheduled_sends_are_tracked_and_cancelled_when_kill_switch_engages() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    let policy = fx.policy();
    let future_ts = Timestamp::now().as_second() + 3600;
    let now_ms = || Timestamp::now().as_millisecond();

    let mut ids = Vec::new();
    for text in ["one [nosig]", "two [nosig]"] {
        let res = ok_payload(
            &call_tool(
                &policy,
                "send_message",
                json!({ "to": "@alice", "text": text, "schedule_date": future_ts }),
            )
            .await,
        );
        ids.push(res["message_ids"][0].as_i64().unwrap());
    }
    // An immediate (non-scheduled) send is never tracked as pending.
    ok_payload(
        &call_tool(
            &policy,
            "send_message",
            json!({ "to": "@alice", "text": "now [nosig]" }),
        )
        .await,
    );
    let pending = fx.storage.list_pending_scheduled_sends(now_ms()).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|p| p.chat_id == alice_id()));
    assert_eq!(pending[0].schedule_at_ms, future_ts * 1000);

    // Upstream deletion fails first: sends stay listed and the failure is reported.
    fx.storage.set_sending_paused(true).unwrap();
    fx.backend
        .set_fail_next_delete_scheduled(Some(SecurityError::new(
            SecurityReason::UpstreamError,
            "telegram unavailable",
        )));
    let report = policy.cancel_pending_scheduled_sends().await.unwrap();
    assert_eq!(report.pending, 2);
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].chat_id, alice_id());
    assert_eq!(report.failed[0].message_ids.len(), 2);
    assert!(report.failed[0].error.contains("telegram unavailable"));
    assert_eq!(
        fx.storage
            .list_pending_scheduled_sends(now_ms())
            .unwrap()
            .len(),
        2
    );
    assert!(fx.backend.deleted_scheduled_ids(&alice_id()).is_empty());

    // Retry succeeds through the backend's scheduled-delete path and records an audit event.
    let report = policy.cancel_pending_scheduled_sends().await.unwrap();
    assert_eq!(report.cancelled, 2);
    assert!(report.failed.is_empty());
    let mut deleted = fx.backend.deleted_scheduled_ids(&alice_id());
    deleted.sort_unstable();
    ids.sort_unstable();
    assert_eq!(deleted, ids);
    assert!(
        fx.backend
            .scheduled_messages_snapshot(&alice_id())
            .is_empty()
    );
    assert!(
        fx.storage
            .list_pending_scheduled_sends(now_ms())
            .unwrap()
            .is_empty()
    );
    let audit = fx
        .storage
        .list_audit_events_filtered(Some("scheduled_sends_cancelled"), 10)
        .unwrap();
    assert_eq!(audit.len(), 2);

    // Nothing pending: no extra audit noise, no backend call.
    let report = policy.cancel_pending_scheduled_sends().await.unwrap();
    assert_eq!(report.pending, 0);
    assert_eq!(
        fx.storage
            .list_audit_events_filtered(Some("scheduled_sends_cancelled"), 10)
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn deleting_a_scheduled_send_removes_it_from_the_pending_list() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    let policy = fx.policy();
    let future_ts = Timestamp::now().as_second() + 3600;
    let res = ok_payload(
        &call_tool(
            &policy,
            "send_message",
            json!({ "to": "@alice", "text": "x [nosig]", "schedule_date": future_ts }),
        )
        .await,
    );
    let id = res["message_ids"][0].as_i64().unwrap();
    assert_eq!(
        fx.storage
            .list_pending_scheduled_sends(Timestamp::now().as_millisecond())
            .unwrap()
            .len(),
        1
    );
    ok_payload(
        &call_tool(
            &policy,
            "delete_messages",
            json!({ "chat": "@alice", "message_ids": [id], "scheduled": true }),
        )
        .await,
    );
    assert!(
        fx.storage
            .list_pending_scheduled_sends(Timestamp::now().as_millisecond())
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn mock_parity_write_enforces_positive_32bit_id_bounds_and_actual_delete_count() {
    use gramcp::backend::TelegramBackend;
    use gramcp::types::SecurityReason;

    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);

    let overflow_id = i64::from(i32::MAX) + 1;
    for bad_id in [0_i64, -1, overflow_id] {
        assert_eq!(
            fx.backend
                .send_message_scheduled(&alice_id(), "hi", &[], Some(bad_id), Some(1_800_000_000))
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .delete_scheduled_messages(&alice_id(), &[bad_id])
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .get_channel_updates(&channel_id(), 10, Some(bad_id))
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
    }

    let missing_deleted = fx
        .backend
        .delete_scheduled_messages(&alice_id(), &[12345])
        .await
        .unwrap();
    assert_eq!(missing_deleted, 0);
}

#[tokio::test]
async fn write_handlers_enforce_validation_bounds_and_batch_spam_report() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    fx.backend.push_message(Message {
        id: 101,
        chat_id: alice_id(),
        sender_id: Some(alice_id()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_001,
        text: "m101".to_string(),
        entities: Vec::new(),
        reply_to: None,
        forward_from: None,
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });
    fx.backend.push_message(Message {
        id: 102,
        chat_id: alice_id(),
        sender_id: Some(alice_id()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_002,
        text: "m102".to_string(),
        entities: Vec::new(),
        reply_to: None,
        forward_from: None,
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });
    let policy = fx.policy();

    let invalid_cases: Vec<(&str, Value)> = vec![
        // save_folder(reorder): duplicates, invalid IDs, oversized
        (
            "save_folder",
            json!({ "action": "reorder", "order": [2, 2] }),
        ),
        ("save_folder", json!({ "action": "reorder", "order": [1] })),
        ("save_folder", json!({ "action": "reorder", "order": [-1] })),
        (
            "save_folder",
            json!({ "action": "reorder", "order": [256] }),
        ),
        // send_reaction: empty or whitespace-only emoji
        (
            "send_reaction",
            json!({ "chat": "@alice", "message_id": 101, "emoji": "" }),
        ),
        (
            "send_reaction",
            json!({ "chat": "@alice", "message_id": 101, "emoji": "   " }),
        ),
        // manage_topic: <= 0 topic_id
        (
            "manage_topic",
            json!({ "chat": "@ops_chan", "action": "close", "topic_id": 0 }),
        ),
        (
            "manage_topic",
            json!({ "chat": "@ops_chan", "action": "pin", "topic_id": -5 }),
        ),
        // stories: <= 0 IDs, negative archive offset, whitespace emoji
        (
            "get_stories",
            json!({ "mode": "by_id", "peer": "@alice", "story_ids": [0] }),
        ),
        (
            "get_stories",
            json!({ "mode": "link", "peer": "@alice", "story_id": -1 }),
        ),
        (
            "get_stories",
            json!({ "mode": "archive", "peer": "@alice", "offset_id": -1 }),
        ),
        (
            "interact_story",
            json!({ "action": "read", "peer": "@alice", "max_id": 0 }),
        ),
        (
            "interact_story",
            json!({ "action": "react", "peer": "@alice", "story_id": 0 }),
        ),
        (
            "interact_story",
            json!({ "action": "react", "peer": "@alice", "story_id": 1, "emoji": "  " }),
        ),
        (
            "publish_story",
            json!({ "action": "edit", "peer": "@alice", "story_id": 0 }),
        ),
        (
            "publish_story",
            json!({ "action": "pin", "peer": "@alice", "story_ids": [-1] }),
        ),
        (
            "delete_stories",
            json!({ "peer": "@alice", "story_ids": [0], "confirm": true }),
        ),
        // manage_business bounds
        (
            "manage_business",
            json!({ "action": "greeting", "enabled": false, "no_activity_days": 0 }),
        ),
        (
            "manage_business",
            json!({ "action": "greeting", "enabled": false, "no_activity_days": 366 }),
        ),
        (
            "manage_business",
            json!({
                "action": "hours",
                "timezone_id": "UTC",
                "weekly_open": [{ "start_minute": 100, "end_minute": 50 }]
            }),
        ),
        (
            "manage_business",
            json!({
                "action": "hours",
                "timezone_id": "UTC",
                "weekly_open": [{ "start_minute": 0, "end_minute": 20_000 }]
            }),
        ),
        (
            "manage_business",
            json!({ "action": "intro", "title": "x".repeat(200) }),
        ),
        (
            "manage_business",
            json!({ "action": "create_link", "message": "x".repeat(5000) }),
        ),
        // edit_chat_settings bounds
        (
            "edit_chat_settings",
            json!({ "chat": "@ops_chan", "action": "edit_details", "title": "   " }),
        ),
        (
            "edit_chat_settings",
            json!({ "chat": "@ops_chan", "action": "edit_details", "title": "x".repeat(300) }),
        ),
        (
            "edit_chat_settings",
            json!({ "chat": "@ops_chan", "action": "slow_mode", "seconds": -1 }),
        ),
        (
            "edit_chat_settings",
            json!({ "chat": "@ops_chan", "action": "slow_mode", "seconds": 7200 }),
        ),
        (
            "edit_chat_settings",
            json!({ "chat": "@ops_chan", "action": "auto_delete", "period_seconds": -1 }),
        ),
        // update_privacy bounds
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
            "update_privacy",
            json!({
                "action": "global_privacy",
                "global_privacy": { "noncontact_peers_paid_stars": -5 }
            }),
        ),
        (
            "update_privacy",
            json!({
                "action": "privacy",
                "key": "status_timestamp",
                "rules": [{ "rule": "allow_all", "peers": ["@alice"] }]
            }),
        ),
        (
            "update_privacy",
            json!({
                "action": "privacy",
                "key": "status_timestamp",
                "rules": [{ "rule": "allow_users", "peers": [] }]
            }),
        ),
        // report_content <= 0 IDs
        (
            "report_content",
            json!({ "chat": "@alice", "action": "spam", "message_ids": [0] }),
        ),
        (
            "report_content",
            json!({ "chat": "@alice", "action": "story", "story_ids": [-1] }),
        ),
    ];

    for (tool, args) in invalid_cases {
        let res = call_tool(&policy, tool, args.clone()).await;
        assert_err_reason(&res, "invalid_input");
    }

    // report_content(spam) batches message lookup in one call instead of N get_message_meta calls.
    let before = fx.backend.message_rpc_calls().len();
    ok_payload(
        &call_tool(
            &policy,
            "report_content",
            json!({ "chat": "@alice", "action": "spam", "message_ids": [101, 102, 101] }),
        )
        .await,
    );
    let calls = &fx.backend.message_rpc_calls()[before..];
    assert_eq!(
        calls.iter().filter(|c| **c == "get_message_meta").count(),
        0,
        "report_content(spam) must batch lookups via get_messages_by_id instead of per-id get_message_meta"
    );
}

#[tokio::test]
async fn profile_privacy_and_business_pre_events_mark_high_risk() {
    let fx = ParityFixture::new(ToolTier::all().iter().copied().collect());
    seed_world(&fx);
    fx.storage
        .set_enabled_tools(&tools::tools_for_preset(PresetId::Full))
        .unwrap();
    let policy = fx.policy();

    ok_payload(
        &call_tool(
            &policy,
            "update_profile",
            json!({ "action": "profile", "first_name": "Alice" }),
        )
        .await,
    );
    ok_payload(
        &call_tool(
            &policy,
            "update_privacy",
            json!({
                "action": "privacy",
                "key": "status_timestamp",
                "rules": [{ "rule": "allow_contacts" }]
            }),
        )
        .await,
    );
    ok_payload(&call_tool(&policy, "delete_business_link", json!({ "slug": "demo" })).await);

    for event_type in [
        "pre_update_profile",
        "pre_update_privacy",
        "pre_delete_business_link",
    ] {
        let events = fx
            .storage
            .list_audit_events_filtered(Some(event_type), 5)
            .unwrap();
        assert_eq!(events.len(), 1, "missing audit event {event_type}");
        assert!(
            events[0].event.high_risk,
            "{event_type} must set high_risk=true"
        );
    }
}
