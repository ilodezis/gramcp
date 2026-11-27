use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use tempfile::TempDir;

use gramcp::backend::TelegramBackend;
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, TransportMode, WhitelistMode};
use gramcp::security::PolicyEngine;
use gramcp::storage::Storage;
use gramcp::tools;
use gramcp::tools::handlers::common::EXTERNAL_DATA_DISCLAIMER;
use gramcp::tools::handlers::dispatch_tool;
use gramcp::types::{
    CanonicalChatId, ContactEntry, Dialog, DownloadedMedia, EntityKind, FactCheckInfo, ForumTopic,
    ForwardInfo, Message, MessageEntity, PeerKind, PinnedChat, PresetId, ReactionCount, ReplyInfo,
    StructuredMessage, ToolTier,
};
use gramcp::types_parity_read::{
    AudioTranscription, DiscussionChatInfo, DiscussionGroupInfo, DiscussionThreadData,
    ExportedMessageLinkInfo, MessageReactionEntry, MessageReadParticipant, PollVoterInfo,
    PollVotersPage, ProfilePhotoSize, SavedDialogEntry,
};

struct ParityFixture {
    _dir: TempDir,
    inbox_dir: PathBuf,
    storage: Arc<Storage>,
    backend: Arc<MockBackend>,
    config: Config,
}

impl ParityFixture {
    fn new(inbox_enabled: bool) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("state.db");
        let outbox_dir = dir.path().join("outbox");
        let inbox_dir = dir.path().join("inbox");
        std::fs::create_dir_all(&outbox_dir).expect("create outbox");
        std::fs::create_dir_all(&inbox_dir).expect("create inbox");

        let storage = Arc::new(Storage::open(&db_path).expect("open storage"));
        let backend = Arc::new(MockBackend::new());
        let ceiling: BTreeSet<ToolTier> = ToolTier::all().iter().copied().collect();

        let config = Config {
            state_db_path: db_path,
            transport: TransportMode::Http,
            http_bind: "127.0.0.1:8020".to_string(),
            hard_ceiling: ceiling,
            outbox_dir,
            inbox_dir: inbox_enabled.then(|| inbox_dir.clone()),
            media_max_bytes: 1024 * 1024,
            in_memory_media_max_bytes: 4096,
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };

        Self {
            _dir: dir,
            inbox_dir,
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

fn self_num_id() -> CanonicalChatId {
    CanonicalChatId::parse("5555").unwrap()
}

fn forum_id() -> CanonicalChatId {
    CanonicalChatId::from_parts(PeerKind::Supergroup, 555).unwrap()
}

fn channel_id() -> CanonicalChatId {
    CanonicalChatId::from_parts(PeerKind::Channel, 888).unwrap()
}

fn stranger_id() -> CanonicalChatId {
    CanonicalChatId::parse("7777").unwrap()
}

fn bot_id() -> CanonicalChatId {
    CanonicalChatId::parse("8888").unwrap()
}

fn make_msg(
    id: i64,
    chat_id: &CanonicalChatId,
    sender_id: Option<CanonicalChatId>,
    text: &str,
) -> Message {
    Message {
        id,
        chat_id: chat_id.clone(),
        sender_id,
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

fn seed_world(fx: &ParityFixture) {
    fx.backend.set_self_user_id(Some(self_num_id()));
    fx.backend.upsert_dialog(Dialog {
        chat_id: alice_id(),
        kind: PeerKind::User,
        title: "Alice".to_string(),
        username: Some("alice".to_string()),
        unread_count: 2,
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
        chat_id: blocked_id(),
        kind: PeerKind::User,
        title: "Blocked Peer".to_string(),
        username: Some("blocked_peer".to_string()),
        unread_count: 5,
        unread_mark: false,
        last_message_ts: Some(1_700_000_300),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: forum_id(),
        kind: PeerKind::Supergroup,
        title: "Eng Forum".to_string(),
        username: Some("eng_forum".to_string()),
        unread_count: 4,
        unread_mark: false,
        last_message_ts: Some(1_700_000_200),
        pinned: true,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: channel_id(),
        kind: PeerKind::Channel,
        title: "News Channel".to_string(),
        username: Some("news_chan".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_010),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });

    fx.storage
        .add_whitelisted_chat(&PinnedChat::new(alice_id()), 1_000)
        .unwrap();
    fx.storage
        .add_blacklisted_chat(&blocked_id(), Some("Blocked"), 1_000)
        .unwrap();
}

async fn call(policy: &PolicyEngine<MockBackend>, name: &str, args: Value) -> CallToolResult {
    let map = args.as_object().cloned();
    dispatch_tool(policy, name, map).await
}

fn ok_json(res: &CallToolResult) -> Value {
    assert_ne!(
        res.is_error,
        Some(true),
        "expected tool success, got error: {:?}",
        res.structured_content
    );
    let last_text = res
        .content
        .last()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str());
    assert_eq!(
        last_text,
        Some(EXTERNAL_DATA_DISCLAIMER),
        "external tool output must end with EXTERNAL_DATA_DISCLAIMER"
    );
    let val = res.structured_content.clone().expect("structured_content");
    assert_eq!(val["classification"], "[external data]");
    val
}

fn err_reason(res: &CallToolResult) -> &str {
    assert_eq!(res.is_error, Some(true), "expected error tool result");
    res.meta
        .as_ref()
        .and_then(|m| m.0.get("reason"))
        .and_then(Value::as_str)
        .expect("error _meta.reason")
}

#[tokio::test]
async fn catalog_includes_transcribe_and_translate_as_read_default_enabled() {
    assert_eq!(tools::TOOL_COUNT, 68);
    for name in ["transcribe_audio", "translate_message"] {
        let meta = tools::find_tool(name).expect("tool in catalog");
        assert_eq!(meta.domain, "reading_media");
        assert_eq!(meta.tier, ToolTier::Read);
        assert!(meta.default_enabled);
        assert!(!meta.high_risk);
    }
    let std_tools = tools::tools_for_preset(PresetId::Standard);
    assert!(std_tools.contains("transcribe_audio"));
    assert!(std_tools.contains("translate_message"));
}

#[tokio::test]
async fn transcribe_audio_supports_transcribe_get_rate_and_blacklist_guards() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    fx.backend
        .push_message(make_msg(10, &alice_id(), Some(alice_id()), "voice"));
    fx.backend.push_message(make_msg(
        11,
        &alice_id(),
        Some(blocked_id()),
        "blocked voice",
    ));
    fx.backend.set_transcription(
        &alice_id(),
        10,
        AudioTranscription {
            chat_id: alice_id(),
            message_id: 10,
            transcription_id: 9001,
            text: "Deploy is green".to_string(),
            pending: false,
            trial_remains_num: Some(3),
            trial_remains_until_date: Some(1_700_100_000),
        },
    );

    let policy = fx.policy();

    // Default action ("transcribe") + single username resolution
    let res = ok_json(
        &call(
            &policy,
            "transcribe_audio",
            json!({ "chat": "@alice", "message_id": 10 }),
        )
        .await,
    );
    assert_eq!(res["payload"]["transcription_id"], 9001);
    assert_eq!(res["payload"]["text"], "Deploy is green");
    assert_eq!(res["payload"]["pending"], false);
    assert_eq!(res["payload"]["trial_remains_num"], 3);
    assert_eq!(fx.backend.resolve_username_call_count(), 1);

    // Poll action ("get")
    let polled = ok_json(
        &call(
            &policy,
            "transcribe_audio",
            json!({ "chat": "1001", "message_id": 10, "action": "get" }),
        )
        .await,
    );
    assert_eq!(polled["payload"]["text"], "Deploy is green");

    // Rate action requires transcription_id and good
    let missing_rate_fields = call(
        &policy,
        "transcribe_audio",
        json!({ "chat": "1001", "message_id": 10, "action": "rate" }),
    )
    .await;
    assert_eq!(err_reason(&missing_rate_fields), "invalid_input");

    let rated = ok_json(
        &call(
            &policy,
            "transcribe_audio",
            json!({
                "chat": "1001",
                "message_id": 10,
                "action": "rate",
                "transcription_id": 9001,
                "good": true
            }),
        )
        .await,
    );
    assert_eq!(rated["payload"]["rated"], true);
    assert_eq!(
        fx.backend.transcription_ratings(),
        vec![(alice_id(), 10, 9001, true)]
    );

    // Blacklist: direct blacklisted chat AND blacklisted sender message
    let blocked_chat = call(
        &policy,
        "transcribe_audio",
        json!({ "chat": "@blocked_peer", "message_id": 1 }),
    )
    .await;
    assert_eq!(err_reason(&blocked_chat), "read_blacklisted");

    let blocked_msg = call(
        &policy,
        "transcribe_audio",
        json!({ "chat": "1001", "message_id": 11 }),
    )
    .await;
    assert_eq!(err_reason(&blocked_msg), "read_blacklisted");
}

#[tokio::test]
async fn translate_message_supports_messages_and_raw_text_with_strict_validation() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    fx.backend
        .push_message(make_msg(1, &alice_id(), Some(alice_id()), "Hello world"));
    fx.backend
        .push_message(make_msg(2, &alice_id(), Some(blocked_id()), "Secret text"));
    fx.backend
        .set_translation("Hello world", "es", "Hola mundo");

    let policy = fx.policy();

    // Translate chat message_ids with single username resolution
    let msg_res = ok_json(
        &call(
            &policy,
            "translate_message",
            json!({ "chat": "@alice", "message_ids": [1], "to_lang": "es" }),
        )
        .await,
    );
    assert_eq!(msg_res["payload"]["to_lang"], "es");
    assert_eq!(msg_res["payload"]["items"][0]["message_id"], 1);
    assert_eq!(msg_res["payload"]["items"][0]["text"], "Hola mundo");
    assert_eq!(fx.backend.resolve_username_call_count(), 1);

    // Translate raw text
    let raw_res = ok_json(
        &call(
            &policy,
            "translate_message",
            json!({ "text": "Hello world", "to_lang": "es" }),
        )
        .await,
    );
    assert_eq!(raw_res["payload"]["items"][0]["text"], "Hola mundo");

    // Validation failures: invalid to_lang, mixed modes, missing fields, >100 ids
    for bad in [
        json!({ "text": "Hi", "to_lang": " " }),
        json!({ "text": "Hi", "to_lang": "en!" }),
        json!({ "to_lang": "en" }),
        json!({ "chat": "1001", "to_lang": "en" }),
        json!({ "message_ids": [1], "to_lang": "en" }),
        json!({ "chat": "1001", "message_ids": [], "to_lang": "en" }),
        json!({ "chat": "1001", "message_ids": [1], "text": "Hi", "to_lang": "en" }),
        json!({ "chat": "1001", "message_ids": (1..=101).collect::<Vec<i64>>(), "to_lang": "en" }),
    ] {
        let err = call(&policy, "translate_message", bad).await;
        assert_eq!(err_reason(&err), "invalid_input");
    }

    // Blacklist: chat and per-message check on ANY message_id in batch
    let blocked_chat = call(
        &policy,
        "translate_message",
        json!({ "chat": "9009", "message_ids": [1], "to_lang": "es" }),
    )
    .await;
    assert_eq!(err_reason(&blocked_chat), "read_blacklisted");

    let blocked_batch = call(
        &policy,
        "translate_message",
        json!({ "chat": "1001", "message_ids": [1, 2], "to_lang": "es" }),
    )
    .await;
    assert_eq!(err_reason(&blocked_batch), "read_blacklisted");
}

#[tokio::test]
async fn get_message_meta_supports_all_extended_modes_and_strips_blacklisted_data() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    fx.storage
        .add_blacklisted_chat(&CanonicalChatId::me(), Some("Self hidden"), 1_000)
        .unwrap();

    let mut fc_msg = make_msg(50, &channel_id(), None, "Claim text");
    fc_msg.fact_check = Some(FactCheckInfo {
        need_check: false,
        country: Some("US".to_string()),
        text: Some("Verified context".to_string()),
        entities: vec![MessageEntity {
            offset: 0,
            length: 8,
            kind: EntityKind::Bold,
        }],
        hash: 777,
    });
    fx.backend.push_message(fc_msg);
    fx.backend.push_message(make_msg(
        51,
        &channel_id(),
        Some(blocked_id()),
        "Blocked post",
    ));

    fx.backend.set_message_link(
        &channel_id(),
        50,
        ExportedMessageLinkInfo {
            chat_id: channel_id(),
            message_id: 50,
            link: "https://t.me/news_chan/50?thread=50".to_string(),
            html: "<a href=\"https://t.me/news_chan/50\">link</a>".to_string(),
        },
    );
    fx.backend.set_read_participants(
        &channel_id(),
        50,
        vec![
            MessageReadParticipant {
                user_id: alice_id(),
                date_ts: 1_700_000_500,
            },
            MessageReadParticipant {
                user_id: blocked_id(),
                date_ts: 1_700_000_501,
            },
            // Self numeric ID aliases "me" which is blacklisted above!
            MessageReadParticipant {
                user_id: self_num_id(),
                date_ts: 1_700_000_502,
            },
        ],
    );
    fx.backend
        .set_outbox_read_date(&alice_id(), 1, 1_700_000_900);
    fx.backend
        .push_message(make_msg(1, &alice_id(), Some(alice_id()), "Ping"));
    fx.backend.set_message_reactions_list(
        &channel_id(),
        50,
        vec![
            MessageReactionEntry {
                peer_id: alice_id(),
                display_name: Some("Alice".to_string()),
                username: Some("alice".to_string()),
                reaction: "👍".to_string(),
                date_ts: 1_700_000_600,
                big: false,
                unread: false,
                my: false,
            },
            MessageReactionEntry {
                peer_id: blocked_id(),
                display_name: Some("Blocked".to_string()),
                username: Some("blocked_peer".to_string()),
                reaction: "👍".to_string(),
                date_ts: 1_700_000_601,
                big: false,
                unread: false,
                my: false,
            },
        ],
        Some("next_cur".to_string()),
    );
    let mut disc_allowed = make_msg(
        70,
        &forum_id(),
        Some(alice_id()),
        "Great post\n\n— Sent by AI",
    );
    disc_allowed.reply_to = Some(ReplyInfo {
        reply_to_message_id: 71,
        quote_text: Some("Secret quote".to_string()),
        reply_to_peer_id: None,
        reply_from_id: None,
        reply_saved_from_peer_id: None,
        reply_saved_from_id: None,
    });
    let disc_blocked = make_msg(71, &forum_id(), Some(blocked_id()), "Hidden comment");
    let mut disc_cross_chat_blocked = make_msg(
        72,
        &forum_id(),
        Some(alice_id()),
        "Cross-chat blocked reply",
    );
    disc_cross_chat_blocked.reply_to = Some(ReplyInfo {
        reply_to_message_id: 1,
        quote_text: None,
        reply_to_peer_id: Some(blocked_id()),
        reply_from_id: None,
        reply_saved_from_peer_id: None,
        reply_saved_from_id: None,
    });
    fx.backend.push_message(disc_blocked.clone());
    fx.backend.set_discussion_message(
        &channel_id(),
        50,
        DiscussionThreadData {
            chat_id: channel_id(),
            message_id: 50,
            max_id: Some(72),
            read_inbox_max_id: Some(70),
            read_outbox_max_id: None,
            unread_count: 2,
            chats: vec![
                DiscussionChatInfo {
                    chat_id: forum_id(),
                    kind: PeerKind::Supergroup,
                    title: "Eng Forum".to_string(),
                    username: Some("eng_forum".to_string()),
                },
                DiscussionChatInfo {
                    chat_id: blocked_id(),
                    kind: PeerKind::User,
                    title: "Blocked Chat".to_string(),
                    username: None,
                },
            ],
            messages: vec![disc_allowed, disc_blocked, disc_cross_chat_blocked],
        },
    );

    let policy = fx.policy();

    // Default summary includes fact_check
    let summary = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({ "chat": "@news_chan", "message_id": 50 }),
        )
        .await,
    );
    assert_eq!(summary["payload"]["fact_check"]["text"], "Verified context");
    assert_eq!(fx.backend.resolve_username_call_count(), 1);

    // mode = "fact_check"
    let fc = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({ "chat": channel_id().as_str(), "message_id": 50, "mode": "fact_check" }),
        )
        .await,
    );
    assert_eq!(fc["payload"]["has_fact_check"], true);
    assert_eq!(fc["payload"]["fact_check"]["country"], "US");

    // mode = "link"
    let link = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({
                "chat": channel_id().as_str(),
                "message_id": 50,
                "mode": "link",
                "grouped": true,
                "thread": true
            }),
        )
        .await,
    );
    assert!(
        link["payload"]["link"]
            .as_str()
            .unwrap()
            .contains("news_chan/50")
    );

    // mode = "read_participants" filters both blocked_id and self_num_id ("me")
    let readers = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({ "chat": channel_id().as_str(), "message_id": 50, "mode": "read_participants" }),
        )
        .await,
    );
    let r_arr = readers["payload"]["participants"].as_array().unwrap();
    assert_eq!(r_arr.len(), 1);
    assert_eq!(r_arr[0]["user_id"], alice_id().as_str());

    // mode = "outbox_read_date"
    let outbox = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({ "chat": "1001", "message_id": 1, "mode": "outbox_read_date" }),
        )
        .await,
    );
    assert_eq!(outbox["payload"]["date_ts"], 1_700_000_900);

    // mode = "reactions" strips blacklisted peers
    let reacts = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({
                "chat": channel_id().as_str(),
                "message_id": 50,
                "mode": "reactions",
                "reaction": "👍",
                "limit": 10
            }),
        )
        .await,
    );
    let rx_arr = reacts["payload"]["reactions"].as_array().unwrap();
    assert_eq!(rx_arr.len(), 1);
    assert_eq!(rx_arr[0]["peer_id"], alice_id().as_str());
    assert_eq!(reacts["payload"]["next_offset"], "next_cur");

    // mode = "discussion" strips blacklisted chats & messages and collapses signatures
    let disc = ok_json(
        &call(
            &policy,
            "get_message_meta",
            json!({ "chat": channel_id().as_str(), "message_id": 50, "mode": "discussion" }),
        )
        .await,
    );
    assert_eq!(disc["payload"]["chats"].as_array().unwrap().len(), 1);
    assert_eq!(disc["payload"]["chats"][0]["chat_id"], forum_id().as_str());
    assert_eq!(disc["payload"]["messages"].as_array().unwrap().len(), 1);
    assert_eq!(disc["payload"]["messages"][0]["id"], 70);
    assert_eq!(
        disc["payload"]["messages"][0]["text"],
        "Great post [via AI]"
    );
    assert!(disc["payload"]["messages"][0]["reply_to"]["quote_text"].is_null());
    assert!(!disc.to_string().contains("Secret quote"));
    assert_eq!(disc["payload"]["unread_count"], 0);
    assert!(disc["payload"]["max_id"].is_null());
    assert!(disc["payload"]["read_inbox_max_id"].is_null());
    assert!(disc["payload"]["read_outbox_max_id"].is_null());

    // ensure_message_not_blacklisted across ALL modes on message 51 (sent by blocked_id)
    for mode in [
        "summary",
        "link",
        "read_participants",
        "outbox_read_date",
        "reactions",
        "fact_check",
        "discussion",
    ] {
        let err = call(
            &policy,
            "get_message_meta",
            json!({ "chat": channel_id().as_str(), "message_id": 51, "mode": mode }),
        )
        .await;
        assert_eq!(
            err_reason(&err),
            "read_blacklisted",
            "mode {mode} must enforce per-message blacklist"
        );
    }
}

#[tokio::test]
async fn read_messages_supports_threads_topics_and_unread_filters() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);

    let mut t1 = make_msg(
        101,
        &forum_id(),
        Some(alice_id()),
        "Topic reply 1\n\n— Sent by AI",
    );
    t1.reply_to = Some(ReplyInfo {
        reply_to_message_id: 100,
        quote_text: Some("Secret parent".to_string()),
        reply_to_peer_id: None,
        reply_from_id: None,
        reply_saved_from_peer_id: None,
        reply_saved_from_id: None,
    });
    let t_parent = make_msg(100, &forum_id(), Some(blocked_id()), "Secret parent");
    let t2 = make_msg(102, &forum_id(), Some(blocked_id()), "Blocked topic reply");
    let t3 = make_msg(103, &forum_id(), Some(bob_id()), "Topic reply 3");
    let mut t4 = make_msg(106, &forum_id(), Some(bob_id()), "Cross-chat leak");
    t4.reply_to = Some(ReplyInfo {
        reply_to_message_id: 1,
        quote_text: None,
        reply_to_peer_id: Some(blocked_id()),
        reply_from_id: None,
        reply_saved_from_peer_id: None,
        reply_saved_from_id: None,
    });
    let mention = make_msg(104, &forum_id(), Some(alice_id()), "@self check this");
    let mut reacted = make_msg(105, &forum_id(), Some(bob_id()), "Reacted message");
    reacted.reactions = vec![ReactionCount {
        emoji: "🔥".to_string(),
        count: 1,
        chosen: false,
    }];

    for m in [t_parent, t1, t2, t3, t4, mention, reacted] {
        fx.backend.push_message(m);
    }
    fx.backend
        .set_thread_messages(&forum_id(), 100, vec![101, 102, 103, 106]);
    fx.backend.set_unread_mentions(&forum_id(), vec![104, 102]);
    fx.backend.set_unread_reactions(&forum_id(), vec![105, 102]);

    let policy = fx.policy();

    // Conflicting thread_id and topic_id rejected
    let conflict = call(
        &policy,
        "read_messages",
        json!({ "chat": "@eng_forum", "thread_id": 100, "topic_id": 200 }),
    )
    .await;
    assert_eq!(err_reason(&conflict), "invalid_input");

    // Matching thread_id + topic_id with min_id/max_id/offset_id pagination + blacklist + signature collapse
    let thread_res = ok_json(
        &call(
            &policy,
            "read_messages",
            json!({
                "chat": "@eng_forum",
                "topic_id": 100,
                "min_id": 101,
                "max_id": 106
            }),
        )
        .await,
    );
    let t_msgs = thread_res["payload"].as_array().unwrap();
    assert_eq!(t_msgs.len(), 2);
    assert_eq!(t_msgs[0]["id"], 103);
    assert_eq!(t_msgs[1]["id"], 101);
    assert_eq!(t_msgs[1]["text"], "Topic reply 1 [via AI]");
    assert!(t_msgs[1]["reply_to"]["quote_text"].is_null());
    assert!(!thread_res.to_string().contains("Secret parent"));

    // filter = "unread_mentions"
    let mentions_res = ok_json(
        &call(
            &policy,
            "read_messages",
            json!({ "chat": forum_id().as_str(), "filter": "unread_mentions" }),
        )
        .await,
    );
    let m_arr = mentions_res["payload"].as_array().unwrap();
    assert_eq!(m_arr.len(), 1);
    assert_eq!(m_arr[0]["id"], 104);

    // filter = "unread_reactions"
    let reacts_res = ok_json(
        &call(
            &policy,
            "read_messages",
            json!({ "chat": forum_id().as_str(), "filter": "unread_reactions" }),
        )
        .await,
    );
    let r_arr = reacts_res["payload"].as_array().unwrap();
    assert_eq!(r_arr.len(), 1);
    assert_eq!(r_arr[0]["id"], 105);
}

#[tokio::test]
async fn get_media_profile_photo_enforces_validation_blacklist_ram_cap_and_sandbox() {
    let fx = ParityFixture::new(true);
    seed_world(&fx);
    let png_small = vec![0x89, 0x50, 0x4E, 0x47, 1, 2, 3];
    let jpeg_big = vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4, 5];
    let oversized_photo = vec![0xFF; 5000];

    fx.backend.set_profile_photo(
        &alice_id(),
        ProfilePhotoSize::Small,
        DownloadedMedia {
            bytes: png_small.clone(),
            mime_type: "image/png".to_string(),
            file_name: Some("avatar_small.png".to_string()),
        },
    );
    fx.backend.set_profile_photo(
        &alice_id(),
        ProfilePhotoSize::Big,
        DownloadedMedia {
            bytes: jpeg_big.clone(),
            mime_type: "image/jpeg".to_string(),
            file_name: Some("avatar_big.jpg".to_string()),
        },
    );
    fx.backend.set_profile_photo(
        &bob_id(),
        ProfilePhotoSize::Big,
        DownloadedMedia {
            bytes: oversized_photo,
            mime_type: "image/jpeg".to_string(),
            file_name: Some("bob_big.jpg".to_string()),
        },
    );

    let policy = fx.policy();

    // Ambiguous / invalid combos rejected
    for bad in [
        json!({ "chat": "@alice" }),
        json!({ "chat": "@alice", "message_id": 1, "profile_photo": true }),
        json!({ "chat": "@alice", "message_id": 1, "size": "small" }),
        json!({ "chat": "@alice", "profile_photo": false }),
    ] {
        let err = call(&policy, "get_media", bad).await;
        assert_eq!(err_reason(&err), "invalid_input");
    }

    // RAM ImageContent download (small) + single username resolution
    let ram_small = call(
        &policy,
        "get_media",
        json!({ "chat": "@alice", "profile_photo": true, "size": "small" }),
    )
    .await;
    let img = ram_small
        .content
        .iter()
        .find_map(|c| c.as_image())
        .expect("ImageContent for profile_photo");
    assert_eq!(img.mime_type, "image/png");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&img.data)
            .unwrap(),
        png_small
    );
    assert_eq!(fx.backend.resolve_username_call_count(), 1);

    // RAM cap enforced with save_path recommendation
    let too_big_ram = call(
        &policy,
        "get_media",
        json!({ "chat": "1002", "profile_photo": true }),
    )
    .await;
    assert_eq!(err_reason(&too_big_ram), "length_exceeded");

    // Disk save enforces PathSandbox
    let traversal = call(
        &policy,
        "get_media",
        json!({ "chat": "1001", "profile_photo": true, "save_path": "../escape.jpg" }),
    )
    .await;
    assert_eq!(err_reason(&traversal), "path_forbidden");

    let saved = ok_json(
        &call(
            &policy,
            "get_media",
            json!({ "chat": "1001", "profile_photo": true, "save_path": "alice_avatar.jpg" }),
        )
        .await,
    );
    let expected_path = fx
        .inbox_dir
        .canonicalize()
        .unwrap()
        .join("alice_avatar.jpg");
    assert_eq!(
        saved["payload"]["saved_path"],
        expected_path.to_str().unwrap()
    );

    // Blacklisted chat rejected
    let blocked = call(
        &policy,
        "get_media",
        json!({ "chat": "@blocked_peer", "profile_photo": true }),
    )
    .await;
    assert_eq!(err_reason(&blocked), "read_blacklisted");
}

#[tokio::test]
async fn get_reaction_catalog_and_get_poll_support_extended_modes() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    fx.backend
        .set_top_reactions(vec!["🔥".to_string(), "👍".to_string(), "❤️".to_string()]);
    fx.backend
        .set_recent_reactions(vec!["🎉".to_string(), "🤔".to_string()]);

    let poll_msg_id = fx
        .backend
        .send_structured(
            &alice_id(),
            &StructuredMessage::Poll {
                question: "Launch?".to_string(),
                options: vec!["Now".to_string(), "Later".to_string()],
                multiple_choice: false,
                quiz: false,
                public_voters: true,
                correct_option_index: None,
            },
        )
        .await
        .unwrap();
    fx.backend.set_poll_voters(
        &alice_id(),
        poll_msg_id,
        vec![
            PollVoterInfo {
                peer_id: alice_id(),
                display_name: Some("Alice".to_string()),
                username: Some("alice".to_string()),
                option_indices: vec![0],
                date_ts: 1_700_000_700,
            },
            PollVoterInfo {
                peer_id: blocked_id(),
                display_name: Some("Blocked".to_string()),
                username: Some("blocked_peer".to_string()),
                option_indices: vec![1],
                date_ts: 1_700_000_701,
            },
        ],
        Some("vote_cur".to_string()),
    );
    let _ = PollVotersPage {
        count: 0,
        next_offset: None,
        voters: vec![],
    };

    let policy = fx.policy();

    // get_reaction_catalog: available requires chat, top/recent do not
    let missing_chat = call(&policy, "get_reaction_catalog", json!({})).await;
    assert_eq!(err_reason(&missing_chat), "invalid_input");

    let top = ok_json(
        &call(
            &policy,
            "get_reaction_catalog",
            json!({ "mode": "top", "limit": 2 }),
        )
        .await,
    );
    assert_eq!(top["payload"], json!(["🔥", "👍"]));

    let recent = ok_json(&call(&policy, "get_reaction_catalog", json!({ "mode": "recent" })).await);
    assert_eq!(recent["payload"], json!(["🎉", "🤔"]));

    // get_poll with include_voters strips blacklisted voter peer IDs
    let poll_res = ok_json(
        &call(
            &policy,
            "get_poll",
            json!({
                "chat": "@alice",
                "message_id": poll_msg_id,
                "include_voters": true,
                "limit": 10
            }),
        )
        .await,
    );
    assert_eq!(poll_res["payload"]["question"], "Launch?");
    assert_eq!(poll_res["payload"]["next_offset"], "vote_cur");
    let voters = poll_res["payload"]["voters"].as_array().unwrap();
    assert_eq!(voters.len(), 1);
    assert_eq!(voters[0]["peer_id"], alice_id().as_str());
}

#[tokio::test]
async fn list_chats_supports_unread_summary_saved_dialogs_discussion_groups_and_contact_requests() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);

    // Forum topics for unread_summary
    fx.backend.set_forum_chat(&forum_id(), true);
    fx.backend.set_topics(
        &forum_id(),
        vec![
            ForumTopic {
                id: 1,
                title: "General".to_string(),
                icon_emoji_id: None,
                closed: false,
                pinned: false,
                unread_count: 0,
                from_id: None,
            },
            ForumTopic {
                id: 2,
                title: "Incidents".to_string(),
                icon_emoji_id: None,
                closed: false,
                pinned: true,
                unread_count: 4,
                from_id: None,
            },
        ],
    );

    // Saved dialogs (one allowed, one blacklisted)
    fx.backend.set_saved_dialogs(vec![
        SavedDialogEntry {
            peer_id: alice_id(),
            kind: PeerKind::User,
            title: "Alice".to_string(),
            username: Some("alice".to_string()),
            pinned: true,
            top_message_id: 20,
            last_message_ts: Some(1_700_000_111),
            last_message_preview: Some("Saved note\n\n— Sent by AI".to_string()),
            last_message: Some(make_msg(
                20,
                &alice_id(),
                Some(alice_id()),
                "Saved note\n\n— Sent by AI",
            )),
            unread_count: 0,
        },
        SavedDialogEntry {
            peer_id: blocked_id(),
            kind: PeerKind::User,
            title: "Blocked".to_string(),
            username: None,
            pinned: false,
            top_message_id: 21,
            last_message_ts: Some(1_700_000_112),
            last_message_preview: Some("Secret note".to_string()),
            last_message: None,
            unread_count: 1,
        },
    ]);

    // Discussion groups (one allowed, one blacklisted)
    fx.backend.set_discussion_groups(vec![
        DiscussionGroupInfo {
            chat_id: forum_id(),
            kind: PeerKind::Supergroup,
            title: "Eng Forum".to_string(),
            username: Some("eng_forum".to_string()),
            member_count: Some(42),
        },
        DiscussionGroupInfo {
            chat_id: blocked_id(),
            kind: PeerKind::Supergroup,
            title: "Secret Group".to_string(),
            username: None,
            member_count: Some(5),
        },
    ]);

    // Contact requests: Alice is a saved contact, Self is self_num_id, Bot is bot_id, Stranger is incoming non-contact
    fx.backend.set_contacts(vec![ContactEntry {
        user_id: alice_id(),
        first_name: "Alice".to_string(),
        last_name: None,
        username: Some("alice".to_string()),
        phone: None,
        mutual: true,
    }]);
    fx.backend.upsert_dialog(Dialog {
        chat_id: self_num_id(),
        kind: PeerKind::User,
        title: "Self".to_string(),
        username: None,
        unread_count: 1,
        unread_mark: false,
        last_message_ts: Some(1_700_000_150),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.upsert_dialog(Dialog {
        chat_id: bot_id(),
        kind: PeerKind::User,
        title: "Notify Bot".to_string(),
        username: Some("notify_bot".to_string()),
        unread_count: 1,
        unread_mark: false,
        last_message_ts: Some(1_700_000_160),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.set_bot_peer(&bot_id(), true);
    fx.backend.upsert_dialog(Dialog {
        chat_id: stranger_id(),
        kind: PeerKind::User,
        title: "New Lead".to_string(),
        username: Some("new_lead".to_string()),
        unread_count: 3,
        unread_mark: false,
        last_message_ts: Some(1_700_000_400),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.push_message(make_msg(
        500,
        &stranger_id(),
        Some(stranger_id()),
        "Hey, wanted to connect",
    ));
    // Bob is non-contact but his latest message is outgoing and unread_count == 0 -> not an incoming request
    let mut bob_out = make_msg(501, &bob_id(), Some(self_num_id()), "I reached out");
    bob_out.outgoing = true;
    fx.backend.push_message(bob_out);

    let policy = fx.policy();

    // 1. unread_summary
    let unread = ok_json(&call(&policy, "list_chats", json!({ "mode": "unread_summary" })).await);
    let u_arr = unread["payload"].as_array().unwrap();
    assert!(!u_arr.iter().any(|d| d["chat_id"] == blocked_id().as_str()));
    let forum_summary = u_arr
        .iter()
        .find(|d| d["chat_id"] == forum_id().as_str())
        .expect("unread forum in summary");
    assert_eq!(forum_summary["is_forum"], true);
    let topics = forum_summary["unread_topics"].as_array().unwrap();
    assert_eq!(topics.len(), 1);
    assert_eq!(topics[0]["title"], "Incidents");
    assert_eq!(topics[0]["unread_count"], 4);

    // 2. saved_dialogs
    let saved = ok_json(&call(&policy, "list_chats", json!({ "mode": "saved_dialogs" })).await);
    let s_arr = saved["payload"].as_array().unwrap();
    assert_eq!(s_arr.len(), 1);
    assert_eq!(s_arr[0]["peer_id"], alice_id().as_str());
    assert_eq!(s_arr[0]["last_message_preview"], "Saved note [via AI]");

    // 3. discussion_groups
    let disc_groups = ok_json(
        &call(
            &policy,
            "list_chats",
            json!({ "mode": "discussion_groups" }),
        )
        .await,
    );
    let g_arr = disc_groups["payload"].as_array().unwrap();
    assert_eq!(g_arr.len(), 1);
    assert_eq!(g_arr[0]["chat_id"], forum_id().as_str());

    // 4. contact_requests
    let reqs = ok_json(&call(&policy, "list_chats", json!({ "mode": "contact_requests" })).await);
    let r_arr = reqs["payload"].as_array().unwrap();
    assert_eq!(r_arr.len(), 1);
    assert_eq!(r_arr[0]["chat_id"], stranger_id().as_str());
    assert_eq!(r_arr[0]["unread_count"], 3);
    assert_eq!(r_arr[0]["preview"], "Hey, wanted to connect");

    // Verify Forwarded-from-blacklisted preview in contact_requests is stripped cleanly
    let mut poisoned_preview =
        make_msg(502, &stranger_id(), Some(stranger_id()), "Forwarded secret");
    poisoned_preview.forward_from = Some(ForwardInfo {
        from_chat_id: Some(blocked_id()),
        from_name: Some("Blocked".to_string()),
        from_message_id: Some(9),
        date_ts: Some(1_700_000_001),
        saved_from_peer_id: None,
        saved_from_id: None,
    });
    fx.backend.push_message(poisoned_preview);
    let reqs_sanitized =
        ok_json(&call(&policy, "list_chats", json!({ "mode": "contact_requests" })).await);
    assert!(
        reqs_sanitized["payload"][0]["preview"].is_null(),
        "preview touching blacklist must be redacted"
    );
}

#[tokio::test]
async fn mock_parity_read_enforces_positive_32bit_id_bounds() {
    use gramcp::backend::TelegramBackend;
    use gramcp::types::SecurityReason;
    use gramcp::types_parity_read::{ReadMessagesFilter, ReadMessagesScope};

    let fx = ParityFixture::new(false);
    seed_world(&fx);

    let overflow_id = i64::from(i32::MAX) + 1;
    for bad_id in [0_i64, -5, overflow_id] {
        assert_eq!(
            fx.backend
                .transcribe_audio(&alice_id(), bad_id)
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .translate_message(Some(&alice_id()), Some(&[bad_id]), None, "en")
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .export_message_link(&alice_id(), bad_id, false, false)
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .get_message_reactions_list(&alice_id(), bad_id, None, None, 10)
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            fx.backend
                .read_messages_scoped(
                    &forum_id(),
                    &ReadMessagesScope {
                        thread_id: Some(bad_id),
                        filter: ReadMessagesFilter::All,
                        offset_id: None,
                        min_id: None,
                        max_id: None,
                        limit: 10,
                    },
                )
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
    }

    assert_eq!(
        fx.backend
            .read_messages_scoped(
                &forum_id(),
                &ReadMessagesScope {
                    thread_id: None,
                    filter: ReadMessagesFilter::UnreadMentions,
                    offset_id: Some(overflow_id),
                    min_id: None,
                    max_id: None,
                    limit: 10,
                },
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::InvalidInput
    );
}

#[tokio::test]
async fn transcribe_audio_rate_records_fail_closed_audit() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    fx.backend
        .push_message(make_msg(10, &alice_id(), Some(alice_id()), "voice"));
    fx.backend.set_transcription(
        &alice_id(),
        10,
        AudioTranscription {
            chat_id: alice_id(),
            message_id: 10,
            transcription_id: 9001,
            text: "Ready".to_string(),
            pending: false,
            trial_remains_num: None,
            trial_remains_until_date: None,
        },
    );
    let policy = fx.policy();

    ok_json(
        &call(
            &policy,
            "transcribe_audio",
            json!({ "chat": "@alice", "message_id": 10 }),
        )
        .await,
    );
    assert!(
        fx.storage
            .list_audit_events_filtered(Some("pre_transcribe_rate"), 10)
            .unwrap()
            .is_empty()
    );

    ok_json(
        &call(
            &policy,
            "transcribe_audio",
            json!({
                "chat": "@alice",
                "message_id": 10,
                "action": "rate",
                "transcription_id": 9001,
                "good": true
            }),
        )
        .await,
    );
    let events = fx
        .storage
        .list_audit_events_filtered(Some("pre_transcribe_rate"), 10)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event.tool_name, "transcribe_audio");
    assert_eq!(
        events[0].event.target_peer.as_deref(),
        Some(alice_id().as_str())
    );
}

#[tokio::test]
async fn translate_message_and_read_messages_validate_text_length_and_positive_ids() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    let policy = fx.policy();

    let oversized = "x".repeat(4097);
    let too_long = call(
        &policy,
        "translate_message",
        json!({ "text": oversized, "to_lang": "en" }),
    )
    .await;
    assert_eq!(err_reason(&too_long), "length_exceeded");

    for bad_read in [
        json!({ "chat": "@alice", "offset_id": 0 }),
        json!({ "chat": "@alice", "offset_id": -1 }),
        json!({ "chat": "@alice", "min_id": 0 }),
        json!({ "chat": "@alice", "max_id": -2 }),
        json!({ "chat": "@alice", "reply_to_message_id": 0 }),
        json!({ "chat": "@alice", "message_ids": [] }),
        json!({ "chat": "@alice", "message_ids": [0] }),
        json!({ "chat": "@alice", "message_ids": [1, -3] }),
    ] {
        let err = call(&policy, "read_messages", bad_read.clone()).await;
        assert_eq!(err_reason(&err), "invalid_input", "{bad_read}");
    }
}

#[tokio::test]
async fn unread_summary_paginates_past_blacklisted_dialogs_and_respects_list_topics_auth() {
    let fx = ParityFixture::new(false);
    seed_world(&fx);
    // Add an extra unread dialog after blocked_id() so limit=1 must skip blocked_id() and return it.
    let extra_id = CanonicalChatId::parse("1005").unwrap();
    fx.backend.upsert_dialog(Dialog {
        chat_id: extra_id.clone(),
        kind: PeerKind::User,
        title: "Extra Unread".to_string(),
        username: Some("extra".to_string()),
        unread_count: 5,
        unread_mark: false,
        last_message_ts: Some(1_700_000_005),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    fx.backend.set_forum_chat(&forum_id(), true);
    fx.backend.set_topics(
        &forum_id(),
        vec![ForumTopic {
            id: 7,
            title: "Alerts".to_string(),
            icon_emoji_id: None,
            closed: false,
            pinned: false,
            unread_count: 3,
            from_id: None,
        }],
    );

    let policy = fx.policy();
    let res = ok_json(
        &call(
            &policy,
            "list_chats",
            json!({ "mode": "unread_summary", "limit": 1 }),
        )
        .await,
    );
    let items = res["payload"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "unread_summary must paginate past blacklisted dialogs"
    );
    assert_ne!(items[0]["chat_id"], blocked_id().as_str());

    // Disable list_topics: unread_summary still succeeds without calling backend list_topics.
    let mut without_topics = tools::tools_for_preset(PresetId::Standard);
    without_topics.remove("list_topics");
    fx.storage.set_enabled_tools(&without_topics).unwrap();
    let res_no_topics = ok_json(
        &call(
            &policy,
            "list_chats",
            json!({ "mode": "unread_summary", "limit": 10 }),
        )
        .await,
    );
    let forum_item = res_no_topics["payload"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["chat_id"] == forum_id().as_str())
        .unwrap();
    assert!(
        forum_item
            .get("unread_topics")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    );
}
