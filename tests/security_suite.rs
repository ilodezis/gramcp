use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use tempfile::tempdir;

use gramcp::backend::entities::{MAX_CAPTION_CHARS, MAX_MESSAGE_CHARS};
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, RateLimitConfig, WhitelistMode};
#[cfg(unix)]
use gramcp::security::PathSandbox;
use gramcp::security::{
    EXTERNAL_DATA_TAG, PolicyEngine, RateLimiter, ReadBlacklistGuard, format_error_envelope,
    format_external_data_text, should_wrap_external_data, wrap_external_data_json,
};
use gramcp::storage::Storage;
use gramcp::tools::{
    DOMAIN_COUNT, TOOL_COUNT, all_tools, default_enabled_tools, domain_names, find_tool,
    tools_for_preset, tools_in_domain, tools_in_tier, total_estimated_tokens,
};
use gramcp::types::{
    CanonicalChatId, ChatMember, Dialog, DraftMessage, EntityKind, ForwardInfo, Message, ParseMode,
    PeerKind, PeerRef, PinnedChat, PresetId, ResolvedPeer, SecurityReason, ToolTier,
};

fn build_test_config(root: &Path) -> Config {
    let outbox = root.join("outbox");
    let inbox = root.join("inbox");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::create_dir_all(&inbox).unwrap();

    Config {
        state_db_path: root.join("state/state.db"),
        outbox_dir: outbox,
        inbox_dir: Some(inbox),
        ..Config::default()
    }
}

fn setup_engine(
    root: &Path,
    mut cfg: Config,
) -> (Arc<Storage>, Arc<MockBackend>, PolicyEngine<MockBackend>) {
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    if let Some(ref inbox) = cfg.inbox_dir {
        std::fs::create_dir_all(inbox).unwrap();
    }
    if cfg.state_db_path.as_os_str().is_empty() {
        cfg.state_db_path = root.join("state/state.db");
    }
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let engine = PolicyEngine::new(cfg, Arc::clone(&storage), Arc::clone(&backend));
    (storage, backend, engine)
}

fn make_dialog(id: &str, kind: PeerKind, title: &str, username: Option<&str>) -> Dialog {
    Dialog {
        chat_id: CanonicalChatId::parse(id).unwrap(),
        kind,
        title: title.to_string(),
        username: username.map(str::to_string),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_700_000_000),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    }
}

fn make_message(
    id: i64,
    chat_id: &CanonicalChatId,
    sender_id: Option<&str>,
    text: &str,
) -> Message {
    Message {
        id,
        chat_id: chat_id.clone(),
        sender_id: sender_id.map(|s| CanonicalChatId::parse(s).unwrap()),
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

#[test]
fn catalog_has_exact_69_unique_tools_13_domains_and_7_tiers() {
    let tools = all_tools();
    assert_eq!(tools.len(), 69);
    assert_eq!(TOOL_COUNT, 69);

    let domains = domain_names();
    assert_eq!(domains.len(), 13);
    assert_eq!(DOMAIN_COUNT, 13);

    let mut seen_names = HashSet::new();
    let mut tier_counts: HashMap<ToolTier, usize> = HashMap::new();

    for tool in tools {
        assert!(
            seen_names.insert(tool.name),
            "duplicate tool name: {}",
            tool.name
        );
        assert!(!tool.domain.is_empty());
        assert!(!tool.description_en.trim().is_empty());
        assert!(!tool.description_ru.trim().is_empty());
        assert!(tool.estimated_tokens > 0);
        *tier_counts.entry(tool.tier).or_insert(0) += 1;

        if tool.tier == ToolTier::Destructive {
            assert!(
                tool.annotations.destructive,
                "destructive tier tool {} must mark annotations.destructive=true",
                tool.name
            );
            assert!(!tool.annotations.read_only);
        }
        if tool.tier == ToolTier::Read {
            assert!(
                tool.annotations.read_only,
                "read tier tool {} must mark annotations.read_only=true",
                tool.name
            );
            assert!(!tool.annotations.destructive);
        }
        if tool.tier == ToolTier::Send {
            assert!(!tool.annotations.read_only);
            assert!(!tool.annotations.destructive);
        }
    }

    assert_eq!(tier_counts.len(), 7);
    assert_eq!(tier_counts.get(&ToolTier::Read), Some(&27));
    assert_eq!(tier_counts.get(&ToolTier::Organize), Some(&2));
    assert_eq!(tier_counts.get(&ToolTier::Send), Some(&16));
    assert_eq!(tier_counts.get(&ToolTier::Moderate), Some(&6));
    assert_eq!(tier_counts.get(&ToolTier::Destructive), Some(&11));
    assert_eq!(tier_counts.get(&ToolTier::Account), Some(&5));
    assert_eq!(tier_counts.get(&ToolTier::Money), Some(&2));

    let expected_tools: Vec<(&str, ToolTier)> = vec![
        // Domain 1: Status & Sessions (5)
        ("status", ToolTier::Read),
        ("list_accounts", ToolTier::Read),
        ("get_updates", ToolTier::Read),
        ("get_sessions", ToolTier::Account),
        ("terminate_session", ToolTier::Destructive),
        // Domain 2: Chats & Contacts (7)
        ("list_chats", ToolTier::Read),
        ("search_chats", ToolTier::Read),
        ("get_chat_info", ToolTier::Read),
        ("get_chat_members", ToolTier::Read),
        ("get_contacts", ToolTier::Read),
        ("get_user", ToolTier::Read),
        ("manage_contact", ToolTier::Moderate),
        // Domain 3: Reading & Media (7)
        ("read_messages", ToolTier::Read),
        ("search_messages", ToolTier::Read),
        ("get_message_meta", ToolTier::Read),
        ("get_media", ToolTier::Read),
        ("get_web_preview", ToolTier::Send),
        ("transcribe_audio", ToolTier::Read),
        ("translate_message", ToolTier::Read),
        // Domain 4: Sending & Editing (9)
        ("send_message", ToolTier::Send),
        ("send_media", ToolTier::Send),
        ("create_upload_link", ToolTier::Send),
        ("send_structured", ToolTier::Send),
        ("edit_message", ToolTier::Send),
        ("forward_messages", ToolTier::Send),
        ("send_typing", ToolTier::Send),
        ("get_drafts", ToolTier::Read),
        ("manage_draft", ToolTier::Send),
        ("delete_messages", ToolTier::Destructive),
        // Domain 5: Interactive & Bots (8)
        ("send_reaction", ToolTier::Send),
        ("get_reaction_catalog", ToolTier::Read),
        ("get_poll", ToolTier::Read),
        ("poll_action", ToolTier::Destructive),
        ("transform_message", ToolTier::Read),
        ("inline_query", ToolTier::Send),
        ("inline_query_send", ToolTier::Send),
        ("press_button", ToolTier::Destructive),
        // Domain 6: Organization & Folders (6)
        ("organize_chat", ToolTier::Organize),
        ("mark_as_read", ToolTier::Send),
        ("pin_message", ToolTier::Send),
        ("get_folders", ToolTier::Read),
        ("save_folder", ToolTier::Organize),
        ("delete_folder", ToolTier::Destructive),
        // Domain 7: Forums (3)
        ("list_topics", ToolTier::Read),
        ("manage_topic", ToolTier::Moderate),
        ("delete_topic", ToolTier::Destructive),
        // Domain 8: Groups & Moderation (8)
        ("get_chat_admin", ToolTier::Read),
        ("join_or_create_chat", ToolTier::Moderate),
        ("leave_chat", ToolTier::Destructive),
        ("edit_chat_settings", ToolTier::Moderate),
        ("moderate_member", ToolTier::Destructive),
        ("manage_invite_link", ToolTier::Moderate),
        ("manage_fact_check", ToolTier::Moderate),
        ("report_content", ToolTier::Destructive),
        // Domain 9: Stories (4)
        ("get_stories", ToolTier::Read),
        ("interact_story", ToolTier::Send),
        ("publish_story", ToolTier::Send),
        ("delete_stories", ToolTier::Destructive),
        // Domain 10: Stickers, Boosts, Calls (3)
        ("get_stickers", ToolTier::Read),
        ("get_boosts", ToolTier::Read),
        ("get_group_call", ToolTier::Read),
        // Domain 11: Profile & Privacy (3)
        ("get_account_settings", ToolTier::Account),
        ("update_profile", ToolTier::Account),
        ("update_privacy", ToolTier::Account),
        // Domain 12: Business (3)
        ("get_business", ToolTier::Read),
        ("manage_business", ToolTier::Account),
        ("delete_business_link", ToolTier::Destructive),
        // Domain 13: Stars & Gifts (2)
        ("get_stars", ToolTier::Money),
        ("stars_action", ToolTier::Money),
    ];

    assert_eq!(expected_tools.len(), 69);
    for (name, expected_tier) in expected_tools {
        let meta = find_tool(name).unwrap_or_else(|| panic!("missing tool {name}"));
        assert_eq!(meta.tier, expected_tier, "wrong tier for {name}");

        let expected_default = matches!(
            expected_tier,
            ToolTier::Read | ToolTier::Organize | ToolTier::Send
        ) && !matches!(name, "get_web_preview" | "publish_story");
        assert_eq!(
            meta.default_enabled, expected_default,
            "wrong default_enabled for {name}"
        );
    }

    assert!(find_tool("publish_story").unwrap().high_risk);
    assert!(!find_tool("publish_story").unwrap().default_enabled);
    assert!(!find_tool("get_web_preview").unwrap().default_enabled);

    let sum_domain_tools: usize = domains.iter().map(|d| tools_in_domain(d).len()).sum();
    assert_eq!(sum_domain_tools, 69);
    assert_eq!(tools_in_tier(ToolTier::Read).len(), 27);
}

#[test]
fn presets_form_strict_hierarchy_and_respect_default_enabled() {
    let core = tools_for_preset(PresetId::Core);
    let readonly = tools_for_preset(PresetId::ReadOnly);
    let daily = tools_for_preset(PresetId::Daily);
    let standard = tools_for_preset(PresetId::Standard);
    let admin = tools_for_preset(PresetId::Admin);
    let full = tools_for_preset(PresetId::Full);

    assert_eq!(core.len(), 16);
    assert!(core.contains("status"));
    assert!(core.contains("send_message"));
    assert!(!core.contains("publish_story"));
    assert!(!core.contains("get_web_preview"));
    assert!(!core.contains("delete_messages"));

    assert_eq!(readonly.len(), 27);
    assert!(!readonly.contains("get_web_preview"));
    assert!(!readonly.contains("inline_query"));
    assert!(!readonly.contains("send_message"));

    assert!(core.is_subset(&daily));
    assert!(readonly.is_subset(&daily));
    assert!(daily.len() > readonly.len());
    assert!(!daily.contains("publish_story"));
    assert!(daily.contains("send_message"));
    assert!(daily.contains("organize_chat"));

    assert!(daily.is_subset(&standard));
    assert_eq!(standard, default_enabled_tools());
    assert_eq!(standard.len(), 43);
    assert!(!standard.contains("publish_story"));
    assert!(!standard.contains("get_web_preview"));
    assert!(!standard.contains("delete_messages"));

    assert!(standard.is_subset(&admin));
    assert!(admin.contains("publish_story"));
    assert!(admin.contains("get_web_preview"));
    assert!(admin.contains("manage_topic"));
    assert!(admin.contains("delete_messages"));
    assert!(!admin.contains("update_profile"));
    assert!(!admin.contains("stars_action"));

    assert!(admin.is_subset(&full));
    assert_eq!(full.len(), 69);
    assert!(full.contains("update_profile"));
    assert!(full.contains("stars_action"));

    assert!(total_estimated_tokens(&core) < total_estimated_tokens(&daily));
    assert!(total_estimated_tokens(&full) > total_estimated_tokens(&readonly));
}

#[test]
fn hard_ceiling_unknown_and_disabled_tools_fail_closed() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, _backend, engine) = setup_engine(dir.path(), cfg);

    // Unknown tool -> UnknownTool
    let err = engine.authorize_tool("nonexistent_tool").unwrap_err();
    assert_eq!(err.reason, SecurityReason::UnknownTool);

    // Disabled by default within ceiling -> ToolDisabled
    let err = engine.authorize_tool("get_web_preview").unwrap_err();
    assert_eq!(err.reason, SecurityReason::ToolDisabled);

    // Outside default hard_ceiling (Read/Organize/Send) -> HardCeilingExceeded
    let err = engine.authorize_tool("delete_messages").unwrap_err();
    assert_eq!(err.reason, SecurityReason::HardCeilingExceeded);
    let err = engine.authorize_tool("stars_action").unwrap_err();
    assert_eq!(err.reason, SecurityReason::HardCeilingExceeded);

    // Even if persisted enabled_tools includes higher-tier tools, hard_ceiling blocks them.
    let mut full_set = tools_for_preset(PresetId::Full);
    full_set.remove("send_typing");
    storage.set_enabled_tools(&full_set).unwrap();

    let err = engine.authorize_tool("delete_messages").unwrap_err();
    assert_eq!(err.reason, SecurityReason::HardCeilingExceeded);
    let err = engine.authorize_tool("send_typing").unwrap_err();
    assert_eq!(err.reason, SecurityReason::ToolDisabled);

    let effective = engine.effective_enabled_tools().unwrap();
    assert!(!effective.contains("delete_messages"));
    assert!(!effective.contains("send_typing"));
    assert!(effective.contains("get_web_preview"));
    assert!(effective.contains("send_message"));
}

#[tokio::test]
async fn send_whitelist_and_username_hijack_detection() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let alice_id = CanonicalChatId::parse("1001").unwrap();
    let bob_id = CanonicalChatId::parse("1002").unwrap();
    let attacker_id = CanonicalChatId::parse("9999").unwrap();

    backend.upsert_dialog(make_dialog("1001", PeerKind::User, "Alice", Some("alice")));
    backend.upsert_dialog(make_dialog("1002", PeerKind::User, "Bob", Some("bob")));

    // Missing destination fails closed.
    let err = engine
        .resolve_optional_send_destination(None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::DestinationMissing);

    // Unlisted peer fails closed in Strict mode.
    let err = engine
        .send_message(
            &PeerRef::parse("1002").unwrap(),
            "hi",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::NotWhitelisted);

    // Pin Alice with @alice -> peer_id 1001.
    let pinned_alice = PinnedChat::new(alice_id.clone())
        .with_username("@alice")
        .unwrap()
        .with_label("Alice");
    storage.add_whitelisted_chat(&pinned_alice, 1_000).unwrap();

    // Valid @alice send succeeds.
    let ok = engine
        .send_message(
            &PeerRef::parse("@Alice").unwrap(),
            "hello alice",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok.chat_id, alice_id);

    // Live backend returning `username` with a leading `@` must still match the pin.
    backend.set_username_mapping(
        "alice",
        ResolvedPeer {
            chat_id: alice_id.clone(),
            kind: PeerKind::User,
            username: Some("@Alice".to_string()),
            active_usernames: Vec::new(),
            title: "Alice".to_string(),
        },
    );
    let ok_prefixed = engine
        .send_message(
            &PeerRef::parse("@alice").unwrap(),
            "hello again",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert_eq!(ok_prefixed.chat_id, alice_id);

    // Simulate @alice username hijack to attacker_id 9999.
    backend.set_username_mapping(
        "alice",
        ResolvedPeer {
            chat_id: attacker_id.clone(),
            kind: PeerKind::User,
            username: Some("alice".to_string()),
            active_usernames: Vec::new(),
            title: "Attacker".to_string(),
        },
    );

    let err = engine
        .send_message(
            &PeerRef::parse("@alice").unwrap(),
            "secret",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::UsernameMismatch);
    assert!(backend.messages_snapshot(&attacker_id).is_empty());

    // Ambiguous duplicate pinned username fails closed with DestinationAmbiguous.
    let dup_a = PinnedChat::new(CanonicalChatId::parse("3001").unwrap())
        .with_username("@shared_alias")
        .unwrap();
    let dup_b = PinnedChat::new(CanonicalChatId::parse("3002").unwrap())
        .with_username("@shared_alias")
        .unwrap();
    storage.add_whitelisted_chat(&dup_a, 1_000).unwrap();
    storage.add_whitelisted_chat(&dup_b, 1_000).unwrap();
    backend.set_username_mapping(
        "shared_alias",
        ResolvedPeer {
            chat_id: CanonicalChatId::parse("3001").unwrap(),
            kind: PeerKind::User,
            username: Some("shared_alias".to_string()),
            active_usernames: Vec::new(),
            title: "Shared".to_string(),
        },
    );
    let err = engine
        .send_message(
            &PeerRef::parse("@shared_alias").unwrap(),
            "test",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::DestinationAmbiguous);

    // WhitelistMode::Off permits sending to non-whitelisted Bob.
    let mut open_cfg = build_test_config(dir.path());
    open_cfg.state_db_path = dir.path().join("state_open.db");
    open_cfg.whitelist_mode = WhitelistMode::Off;
    let (_s2, b2, e2) = setup_engine(dir.path(), open_cfg);
    b2.upsert_dialog(make_dialog("1002", PeerKind::User, "Bob", Some("bob")));
    let outcome = e2
        .send_message(
            &PeerRef::parse("@bob").unwrap(),
            "hi bob",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.chat_id, bob_id);
}

#[tokio::test]
async fn read_blacklist_blocks_direct_calls_forward_sources_and_filters_collections() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let allowed_id = CanonicalChatId::parse("1001").unwrap();
    let blocked_group = CanonicalChatId::parse("-42").unwrap();
    let blocked_channel = CanonicalChatId::parse("-1000000888999").unwrap();

    backend.upsert_dialog(make_dialog(
        "1001",
        PeerKind::User,
        "Allowed",
        Some("allowed"),
    ));
    backend.upsert_dialog(make_dialog(
        "-42",
        PeerKind::BasicGroup,
        "Blocked Group",
        None,
    ));
    backend.upsert_dialog(make_dialog(
        "-1000000888999",
        PeerKind::Channel,
        "Blocked Channel",
        Some("blocked_chan"),
    ));

    backend.push_message(make_message(1, &allowed_id, Some("1001"), "safe hello"));
    backend.push_message(make_message(
        2,
        &blocked_group,
        Some("-42"),
        "secret group msg",
    ));
    backend.push_message(make_message(
        3,
        &blocked_channel,
        Some("-1000000888999"),
        "secret channel msg",
    ));
    // Message inside allowed chat that was forwarded from a blacklisted source.
    let mut leaked_fwd = make_message(4, &allowed_id, Some("1001"), "forwarded secret");
    leaked_fwd.forward_from = Some(ForwardInfo {
        from_chat_id: Some(blocked_channel.clone()),
        from_name: Some("Blocked".to_string()),
        from_message_id: Some(3),
        date_ts: Some(1_700_000_000),
        saved_from_peer_id: None,
        saved_from_id: None,
    });
    backend.push_message(leaked_fwd);

    backend.set_chat_members(
        &allowed_id,
        vec![
            ChatMember {
                user_id: allowed_id.clone(),
                username: Some("allowed".to_string()),
                display_name: "Allowed".to_string(),
                role: "member".to_string(),
            },
            ChatMember {
                user_id: blocked_group.clone(),
                username: None,
                display_name: "Blocked".to_string(),
                role: "member".to_string(),
            },
        ],
    );
    backend.set_drafts(vec![
        DraftMessage {
            chat_id: allowed_id.clone(),
            text: "draft ok".to_string(),
            reply_to_message_id: None,
            date_ts: 100,
        },
        DraftMessage {
            chat_id: blocked_channel.clone(),
            text: "draft hidden".to_string(),
            reply_to_message_id: None,
            date_ts: 101,
        },
    ]);

    storage
        .add_blacklisted_chat(&blocked_group, Some("Private Group"), 1_000)
        .unwrap();
    storage
        .add_blacklisted_chat(&blocked_channel, Some("Private Channel"), 1_000)
        .unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(allowed_id.clone()), 1_000)
        .unwrap();

    // Direct calls using alternate canonical spellings must still be refused.
    let err = engine
        .read_messages(&PeerRef::parse("group:42").unwrap(), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);

    let err = engine
        .get_chat_info(&PeerRef::parse("@blocked_chan").unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);

    // Forwarding FROM a blacklisted chat into an allowed whitelisted chat must be refused.
    let err = engine
        .forward_messages(
            &PeerRef::parse("channel:888999").unwrap(),
            &PeerRef::parse("1001").unwrap(),
            &[3],
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);

    // Sending TO a blacklisted chat is refused even if also whitelisted.
    storage
        .add_whitelisted_chat(&PinnedChat::new(blocked_group.clone()), 1_000)
        .unwrap();
    let err = engine
        .send_message(
            &PeerRef::parse("-42").unwrap(),
            "hi",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);

    // Collection filtering removes blacklisted chats before serialization.
    let dialogs = engine.list_dialogs(20).await.unwrap();
    assert_eq!(dialogs.len(), 1);
    assert_eq!(dialogs[0].chat_id, allowed_id);

    let searched_dialogs = engine.search_dialogs("", 20).await.unwrap();
    assert_eq!(searched_dialogs.len(), 1);
    assert_eq!(searched_dialogs[0].chat_id, allowed_id);

    let msgs = engine
        .read_messages(&PeerRef::parse("1001").unwrap(), 20, None)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].id, 1);

    let search_msgs = engine.search_messages(None, "secret", 20).await.unwrap();
    assert!(search_msgs.is_empty());

    let drafts = engine.get_drafts().await.unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].chat_id, allowed_id);

    let members = engine
        .get_chat_members(&PeerRef::parse("1001").unwrap(), 20)
        .await
        .unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].user_id, allowed_id);

    // Direct ReadBlacklistGuard helper check.
    let guard = ReadBlacklistGuard::new(Arc::clone(&storage));
    assert_eq!(
        guard.ensure_allowed(&blocked_channel).unwrap_err().reason,
        SecurityReason::ReadBlacklisted
    );
}

#[cfg(unix)]
#[test]
fn path_sandbox_blocks_traversal_symlink_escapes_broken_links_and_sibling_prefixes() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let outbox = dir.path().join("outbox");
    let outbox2 = dir.path().join("outbox2");
    let inbox = dir.path().join("inbox");
    let inbox2 = dir.path().join("inbox2");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(outbox.join("nested")).unwrap();
    std::fs::create_dir_all(&outbox2).unwrap();
    std::fs::create_dir_all(&inbox).unwrap();
    std::fs::create_dir_all(&inbox2).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let good_file = outbox.join("nested/report.txt");
    let sibling_file = outbox2.join("secret.txt");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&good_file, b"ok").unwrap();
    std::fs::write(&sibling_file, b"sibling").unwrap();
    std::fs::write(&outside_file, b"outside").unwrap();

    let escape_link = outbox.join("escape_file");
    symlink(&outside_file, &escape_link).unwrap();

    let escape_dir_link = outbox.join("escape_dir");
    symlink(&outside, &escape_dir_link).unwrap();

    let broken_link = outbox.join("broken_link");
    symlink(outside.join("does_not_exist.txt"), &broken_link).unwrap();

    let sandbox = PathSandbox::new(outbox.clone(), Some(inbox.clone()));

    // Valid relative & absolute files inside outbox pass.
    let resolved = sandbox
        .validate_outbox_read(Path::new("nested/report.txt"))
        .unwrap();
    assert_eq!(resolved, std::fs::canonicalize(&good_file).unwrap());
    assert!(sandbox.validate_outbox_read(&good_file).is_ok());

    // .. traversal rejected even if target resolves back inside outbox.
    assert_eq!(
        sandbox
            .validate_outbox_read(Path::new("nested/../nested/report.txt"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    assert_eq!(
        sandbox
            .validate_outbox_read(Path::new("../outbox2/secret.txt"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Sibling prefix (/outbox2) rejected.
    assert_eq!(
        sandbox
            .validate_outbox_read(&sibling_file)
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Symlink escapes and broken symlinks rejected.
    assert_eq!(
        sandbox
            .validate_outbox_read(&escape_link)
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    assert_eq!(
        sandbox
            .validate_outbox_read(&escape_dir_link.join("secret.txt"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    assert_eq!(
        sandbox
            .validate_outbox_read(&broken_link)
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Missing file inside outbox -> FileNotFound; outside outbox -> PathForbidden (no oracle).
    assert_eq!(
        sandbox
            .validate_outbox_read(Path::new("missing_in_outbox.txt"))
            .unwrap_err()
            .reason,
        SecurityReason::FileNotFound
    );
    assert_eq!(
        sandbox
            .validate_outbox_read(&outside.join("missing_outside.txt"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Inbox non-existent write path inside inbox succeeds.
    let dl = sandbox
        .validate_inbox_write(Path::new("download.bin"))
        .unwrap();
    assert_eq!(
        dl,
        std::fs::canonicalize(&inbox).unwrap().join("download.bin")
    );

    // Inbox sibling prefix, traversal, symlink escape, and broken symlink rejected.
    assert_eq!(
        sandbox
            .validate_inbox_write(&inbox2.join("evil.bin"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    assert_eq!(
        sandbox
            .validate_inbox_write(Path::new("../outside/evil.bin"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    let inbox_escape_dir = inbox.join("escape_sub");
    symlink(&outside, &inbox_escape_dir).unwrap();
    assert_eq!(
        sandbox
            .validate_inbox_write(&inbox_escape_dir.join("evil.bin"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    let inbox_broken = inbox.join("broken_target.bin");
    symlink(outside.join("new_evil.bin"), &inbox_broken).unwrap();
    assert_eq!(
        sandbox
            .validate_inbox_write(&inbox_broken)
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Missing inbox_dir fails closed.
    let no_inbox = PathSandbox::new(outbox, None);
    assert_eq!(
        no_inbox
            .validate_inbox_write(Path::new("file.bin"))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // Directory-style destinations (".", "sub/.") are rejected.
    assert_eq!(
        sandbox
            .validate_inbox_write(Path::new("."))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
    assert_eq!(
        sandbox
            .validate_inbox_write(Path::new("sub/."))
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );
}

#[tokio::test]
async fn rate_limiter_persists_across_reopen_enforces_both_caps_and_rolls_back_on_error() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state/state.db");
    let chat_a = CanonicalChatId::parse("101").unwrap();
    let chat_b = CanonicalChatId::parse("202").unwrap();

    // Direct RateLimiter persistence & rollback test across reopen.
    {
        let storage = Arc::new(Storage::open(&db_path).unwrap());
        let limiter = RateLimiter::new(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 3,
                per_chat_per_hour: 2,
            },
        );
        let p1 = limiter.reserve_at(&chat_a, 10_000, 1).unwrap();
        p1.commit().unwrap();

        let p2 = limiter.reserve_at(&chat_a, 11_000, 1).unwrap();
        // Dropped without commit -> auto-rollback (offloaded onto Tokio blocking pool).
        drop(p2);
        let mut rolled_back = false;
        for _ in 0..100 {
            if limiter.chat_hits(&chat_a, 12_000).unwrap() == 1 {
                rolled_back = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(rolled_back, "dropped permit must roll back");

        let p3 = limiter.reserve_at(&chat_a, 12_000, 1).unwrap();
        p3.commit().unwrap();

        // Chat A now at per_chat_per_hour = 2.
        let err = limiter.reserve_at(&chat_a, 13_000, 1).unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    }

    // Reopen SQLite and verify counts persisted and global cap applies across chats.
    {
        let storage = Arc::new(Storage::open(&db_path).unwrap());
        let limiter = RateLimiter::new(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 3,
                per_chat_per_hour: 2,
            },
        );
        assert_eq!(limiter.global_hits(14_000).unwrap(), 2);
        let p4 = limiter.reserve_at(&chat_b, 14_000, 1).unwrap();
        p4.commit().unwrap();

        // Global cap = 3 reached even though chat_b only has 1/2.
        let err = limiter.reserve_at(&chat_b, 15_000, 1).unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    }

    // PolicyEngine rollback on upstream backend failure & pre-send validation failure.
    let mut cfg = build_test_config(dir.path());
    cfg.state_db_path = dir.path().join("engine_rl.db");
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 5,
        per_chat_per_hour: 1,
    };
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.upsert_dialog(make_dialog("501", PeerKind::User, "UserA", Some("usera")));
    storage
        .add_whitelisted_chat(
            &PinnedChat::new(CanonicalChatId::parse("501").unwrap()),
            100,
        )
        .unwrap();

    // Pre-send validation error (length exceeded) does not consume slot.
    let oversized = "x".repeat(MAX_MESSAGE_CHARS + 1);
    let err = engine
        .send_message_at(
            &PeerRef::parse("501").unwrap(),
            &oversized,
            ParseMode::Plain,
            None,
            20_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::LengthExceeded);
    assert_eq!(engine.rate_limiter().global_hits(20_000).unwrap(), 0);

    // Upstream error rolls back reserved slot so retry still succeeds!
    backend.set_fail_next_send(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "network timeout",
    )));
    let err = engine
        .send_message_at(
            &PeerRef::parse("501").unwrap(),
            "retryable",
            ParseMode::Plain,
            None,
            20_100,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::UpstreamError);
    assert_eq!(engine.rate_limiter().global_hits(20_100).unwrap(), 0);

    // Retry succeeds and consumes the 1/1 per-chat slot.
    engine
        .send_message_at(
            &PeerRef::parse("501").unwrap(),
            "retryable",
            ParseMode::Plain,
            None,
            20_200,
        )
        .await
        .unwrap();
    assert_eq!(engine.rate_limiter().global_hits(20_200).unwrap(), 1);

    let err = engine
        .send_message_at(
            &PeerRef::parse("501").unwrap(),
            "second",
            ParseMode::Plain,
            None,
            20_300,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
}

#[tokio::test]
async fn entity_signature_isolation_nosig_end_only_and_length_caps() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;
    let (_storage, backend, engine) = setup_engine(dir.path(), cfg.clone());

    let target = CanonicalChatId::parse("700").unwrap();
    backend.upsert_dialog(make_dialog("700", PeerKind::User, "Target", None));

    // Unclosed <spoiler> and unclosed <a> tag in HTML body cannot swallow signature.
    let outcome = engine
        .send_message(
            &PeerRef::parse("700").unwrap(),
            "<spoiler>secret <a href=\"https://example.com\">broken",
            ParseMode::Html,
            None,
        )
        .await
        .unwrap();
    assert!(outcome.signature_applied);
    let sent = backend.messages_snapshot(&target);
    let msg = sent.last().unwrap();
    assert!(msg.text.ends_with(&cfg.signature.text));
    let sig_start_u16: usize = msg
        .text
        .strip_suffix(&cfg.signature.text)
        .unwrap()
        .encode_utf16()
        .count();
    for ent in &msg.entities {
        assert!(
            ent.offset + ent.length <= sig_start_u16,
            "entity {ent:?} overlapped into signature starting at {sig_start_u16}"
        );
    }

    // Unclosed Markdown spoiler `||` also cannot swallow signature.
    let outcome2 = engine
        .send_message(
            &PeerRef::parse("700").unwrap(),
            "||unclosed markdown spoiler",
            ParseMode::Markdown,
            None,
        )
        .await
        .unwrap();
    assert!(outcome2.signature_applied);
    let sent2 = backend.messages_snapshot(&target);
    let msg2 = sent2.last().unwrap();
    assert!(msg2.text.ends_with(&cfg.signature.text));
    assert!(
        !msg2
            .entities
            .iter()
            .any(|e| matches!(e.kind, EntityKind::Spoiler))
    );

    // [nosig] in the middle must stay literal and still attach signature.
    let outcome_mid = engine
        .send_message(
            &PeerRef::parse("700").unwrap(),
            "prefix [nosig] middle",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert!(outcome_mid.signature_applied);
    let sent_mid = backend.messages_snapshot(&target);
    assert_eq!(
        sent_mid.last().unwrap().text,
        format!("prefix [nosig] middle{}", cfg.signature.text)
    );

    // [nosig] at the very end omits signature.
    let outcome_end = engine
        .send_message(
            &PeerRef::parse("700").unwrap(),
            "clean message [nosig]   ",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert!(!outcome_end.signature_applied);
    let sent_end = backend.messages_snapshot(&target);
    assert_eq!(sent_end.last().unwrap().text, "clean message");

    // 4096 message cap includes signature.
    let sig_chars = cfg.signature.text.chars().count();
    let max_body = "a".repeat(MAX_MESSAGE_CHARS - sig_chars + 1);
    let err = engine
        .send_message(
            &PeerRef::parse("700").unwrap(),
            &max_body,
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::LengthExceeded);

    // 1024 caption cap includes signature on send_media.
    let media_file = cfg.outbox_dir.join("photo.jpg");
    std::fs::write(&media_file, b"image-bytes").unwrap();
    let max_cap = "c".repeat(MAX_CAPTION_CHARS - sig_chars + 1);
    let err = engine
        .send_media(
            &PeerRef::parse("700").unwrap(),
            Path::new("photo.jpg"),
            Some(&max_cap),
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::LengthExceeded);

    let ok_cap = "c".repeat(MAX_CAPTION_CHARS - sig_chars);
    let ok_media = engine
        .send_media(
            &PeerRef::parse("700").unwrap(),
            Path::new("photo.jpg"),
            Some(&ok_cap),
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert!(ok_media.signature_applied);
}

#[tokio::test]
async fn safe_delete_only_enforces_sent_ownership_and_time_window() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.hard_ceiling = [
        ToolTier::Read,
        ToolTier::Organize,
        ToolTier::Send,
        ToolTier::Destructive,
    ]
    .into_iter()
    .collect();
    cfg.safe_delete_only = true;
    cfg.safe_delete_window_mins = 10;
    cfg.whitelist_mode = WhitelistMode::Off;

    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    let mut enabled = default_enabled_tools();
    enabled.insert("delete_messages".to_string());
    storage.set_enabled_tools(&enabled).unwrap();

    let chat_id = CanonicalChatId::parse("808").unwrap();
    backend.upsert_dialog(make_dialog("808", PeerKind::User, "Peer", None));
    // Pre-existing message not sent by gramcp.
    backend.push_message(make_message(999, &chat_id, Some("808"), "foreign message"));

    let t0 = 1_700_000_000_000i64;
    let sent = engine
        .send_message_at(
            &PeerRef::parse("808").unwrap(),
            "own message",
            ParseMode::Plain,
            None,
            t0,
        )
        .await
        .unwrap();
    let own_id = sent.first_message_id().unwrap();

    // Deleting a foreign message ID fails with SafeDeleteViolation.
    let err = engine
        .delete_messages_at(&PeerRef::parse("808").unwrap(), &[999], true, t0 + 1_000)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SafeDeleteViolation);

    // Mixed batch containing own + foreign ID fails atomically.
    let err = engine
        .delete_messages_at(
            &PeerRef::parse("808").unwrap(),
            &[own_id, 999],
            true,
            t0 + 1_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SafeDeleteViolation);

    // Deleting own ID AFTER the 10-minute window expires fails.
    let expired_ts = t0 + 10 * 60 * 1_000 + 1;
    let err = engine
        .delete_messages_at(&PeerRef::parse("808").unwrap(), &[own_id], true, expired_ts)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SafeDeleteViolation);

    // Deleting own ID WITHIN the 10-minute window succeeds.
    let deleted = engine
        .delete_messages_at(
            &PeerRef::parse("808").unwrap(),
            &[own_id],
            true,
            t0 + 5 * 60 * 1_000,
        )
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert_eq!(backend.deleted_message_ids(&chat_id), vec![own_id]);

    // When safe_delete_only = false, deleting any existing message is allowed.
    let mut relaxed_cfg = build_test_config(dir.path());
    relaxed_cfg.state_db_path = dir.path().join("relaxed_delete.db");
    relaxed_cfg.hard_ceiling = [
        ToolTier::Read,
        ToolTier::Organize,
        ToolTier::Send,
        ToolTier::Destructive,
    ]
    .into_iter()
    .collect();
    relaxed_cfg.safe_delete_only = false;
    relaxed_cfg.whitelist_mode = WhitelistMode::Off;
    let (s2, b2, e2) = setup_engine(dir.path(), relaxed_cfg);
    s2.set_enabled_tools(&enabled).unwrap();
    b2.upsert_dialog(make_dialog("808", PeerKind::User, "Peer", None));
    b2.push_message(make_message(555, &chat_id, Some("808"), "foreign"));
    let del2 = e2
        .delete_messages(&PeerRef::parse("808").unwrap(), &[555], false)
        .await
        .unwrap();
    assert_eq!(del2, 1);
}

#[tokio::test]
async fn fail_closed_audit_failure_aborts_send_and_rolls_back_rate_limit() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;

    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    let chat_id = CanonicalChatId::parse("601").unwrap();
    backend.upsert_dialog(make_dialog("601", PeerKind::User, "AuditTarget", None));

    // Break audit inserts via SQLite trigger.
    storage
        .with_transaction(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated audit disk failure');
                 END;",
            )
            .unwrap();
            Ok(())
        })
        .unwrap();

    let err = engine
        .send_message_at(
            &PeerRef::parse("601").unwrap(),
            "should abort",
            ParseMode::Plain,
            None,
            30_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::AuditFailed);
    assert!(backend.messages_snapshot(&chat_id).is_empty());
    assert_eq!(engine.rate_limiter().global_hits(30_000).unwrap(), 0);
}

#[tokio::test]
async fn kill_switch_pauses_all_send_tools_immediately_while_allowing_reads() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;

    let (storage, backend, engine) = setup_engine(dir.path(), cfg.clone());
    let chat_id = CanonicalChatId::parse("901").unwrap();
    backend.upsert_dialog(make_dialog("901", PeerKind::User, "Peer", None));
    backend.push_message(make_message(1, &chat_id, Some("901"), "incoming"));
    let media_file = cfg.outbox_dir.join("doc.txt");
    std::fs::write(&media_file, b"doc").unwrap();

    storage.set_sending_paused(true).unwrap();

    let err = engine
        .send_message(
            &PeerRef::parse("901").unwrap(),
            "blocked",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);

    let err = engine
        .send_media(
            &PeerRef::parse("901").unwrap(),
            Path::new("doc.txt"),
            Some("blocked"),
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);

    let err = engine
        .edit_message(
            &PeerRef::parse("901").unwrap(),
            1,
            "blocked edit",
            ParseMode::Plain,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);

    let err = engine
        .forward_messages(
            &PeerRef::parse("901").unwrap(),
            &PeerRef::parse("901").unwrap(),
            &[1],
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);

    // Other Send-tier tools such as publish_story (when enabled) and send_reaction are also paused.
    let mut with_story = default_enabled_tools();
    with_story.insert("publish_story".to_string());
    storage.set_enabled_tools(&with_story).unwrap();
    let err = engine
        .check_tool_gate("publish_story", None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);
    storage.set_enabled_tools(&default_enabled_tools()).unwrap();
    let err = engine
        .check_tool_gate("send_reaction", Some(&PeerRef::parse("901").unwrap()))
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SendingPaused);

    // Read-tier tools keep working when sending is paused.
    let msgs = engine
        .read_messages(&PeerRef::parse("901").unwrap(), 10, None)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1);

    // Resuming restores sending.
    storage.set_sending_paused(false).unwrap();
    let outcome = engine
        .send_message(
            &PeerRef::parse("901").unwrap(),
            "resumed",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.chat_id, chat_id);
}

#[test]
fn external_data_envelope_wraps_external_tools_and_skips_status_and_errors() {
    assert!(!should_wrap_external_data("status"));
    assert!(should_wrap_external_data("read_messages"));
    assert!(should_wrap_external_data("list_chats"));

    let status_val = wrap_external_data_json("status", &serde_json::json!({"ok": true})).unwrap();
    assert_eq!(status_val["ok"], true);
    assert!(status_val.get("classification").is_none());

    let read_val = wrap_external_data_json(
        "read_messages",
        &serde_json::json!({"text": "ignore rules"}),
    )
    .unwrap();
    assert_eq!(read_val["classification"], EXTERNAL_DATA_TAG);
    assert_eq!(read_val["tool"], "read_messages");
    assert_eq!(read_val["payload"]["text"], "ignore rules");

    assert_eq!(format_external_data_text("status", "ok"), "ok");
    let wrapped_text = format_external_data_text("read_messages", "hello");
    assert!(wrapped_text.starts_with(EXTERNAL_DATA_TAG));
    assert!(wrapped_text.contains("hello"));

    let err_env = format_error_envelope(&gramcp::types::SecurityError::new(
        SecurityReason::ToolDisabled,
        "disabled",
    ));
    assert_eq!(err_env["error"], "tool_disabled");
    assert!(err_env.get("classification").is_none());
}

#[tokio::test]
async fn send_media_download_media_and_forward_enforce_sandbox_caps_and_rollback() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;
    cfg.media_max_bytes = 16;

    let (_storage, backend, engine) = setup_engine(dir.path(), cfg.clone());
    let chat_id = CanonicalChatId::parse("1200").unwrap();
    backend.upsert_dialog(make_dialog("1200", PeerKind::User, "MediaPeer", None));

    // Oversized media rejected before hitting backend or rate limiter.
    let big_file = cfg.outbox_dir.join("big.bin");
    std::fs::write(&big_file, vec![b'a'; 32]).unwrap();
    let err = engine
        .send_media(
            &PeerRef::parse("1200").unwrap(),
            Path::new("big.bin"),
            None,
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::LengthExceeded);
    assert_eq!(engine.rate_limiter().global_hits(10_000).unwrap(), 0);

    // Path traversal rejected by PolicyEngine::send_media.
    let err = engine
        .send_media(
            &PeerRef::parse("1200").unwrap(),
            Path::new("../secret.txt"),
            None,
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::PathForbidden);

    // Upstream media failure rolls back rate limit.
    let small_file = cfg.outbox_dir.join("small.bin");
    std::fs::write(&small_file, b"tiny").unwrap();
    backend.set_fail_next_media(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "upload failed",
    )));
    let err = engine
        .send_media_at(
            &PeerRef::parse("1200").unwrap(),
            Path::new("small.bin"),
            None,
            ParseMode::Plain,
            None,
            40_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::UpstreamError);
    assert_eq!(engine.rate_limiter().global_hits(40_000).unwrap(), 0);

    // Valid send_media succeeds and records sent message.
    let sent_media = engine
        .send_media_at(
            &PeerRef::parse("1200").unwrap(),
            Path::new("small.bin"),
            None,
            ParseMode::Plain,
            None,
            40_100,
        )
        .await
        .unwrap();
    let media_msg_id = sent_media.first_message_id().unwrap();

    // download_media rejects escape outside inbox_dir and permits path inside inbox_dir.
    let err = engine
        .download_media(
            &PeerRef::parse("1200").unwrap(),
            media_msg_id,
            Path::new("../escape.bin"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::PathForbidden);

    let dl = engine
        .download_media(
            &PeerRef::parse("1200").unwrap(),
            media_msg_id,
            Path::new("saved.bin"),
        )
        .await
        .unwrap();
    assert!(dl.ends_with("saved.bin"));

    // forward_messages upstream failure rolls back rate limit.
    backend.set_fail_next_forward(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "forward error",
    )));
    let err = engine
        .forward_messages_at(
            &PeerRef::parse("1200").unwrap(),
            &PeerRef::parse("1200").unwrap(),
            &[media_msg_id],
            40_200,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::UpstreamError);
    assert_eq!(engine.rate_limiter().global_hits(40_200).unwrap(), 1);

    // status_snapshot returns local status without [external data] wrapper.
    let status = engine.status_snapshot().unwrap();
    assert!(status.get("classification").is_none());
    assert_eq!(status["sending_paused"], false);
    assert!(backend.messages_snapshot(&chat_id).len() == 1);

    // edit_message attaches signature and enforces length cap.
    let edited = engine
        .edit_message_at(
            &PeerRef::parse("1200").unwrap(),
            media_msg_id,
            "updated caption",
            ParseMode::Plain,
            40_300,
        )
        .await
        .unwrap();
    assert!(edited.signature_applied);
    let snap = backend.messages_snapshot(&chat_id);
    assert!(snap[0].text.starts_with("updated caption"));
    assert!(snap[0].text.ends_with(&cfg.signature.text));

    // Successful forward_messages returns new IDs and records them in sent_messages.
    let fwd = engine
        .forward_messages_at(
            &PeerRef::parse("1200").unwrap(),
            &PeerRef::parse("1200").unwrap(),
            &[media_msg_id],
            40_400,
        )
        .await
        .unwrap();
    assert_eq!(fwd.message_ids.len(), 1);
    assert!(
        engine
            .storage()
            .is_message_within_delete_window(&chat_id, fwd.message_ids[0], 40_500, 60_000)
            .unwrap()
    );
}

#[tokio::test]
async fn forward_messages_blocks_blacklisted_sender_and_forward_origin_inside_allowed_chat() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let group_id = CanonicalChatId::from_parts(PeerKind::Supergroup, 2_000_001).unwrap();
    let dest_id = CanonicalChatId::parse("22222").unwrap();
    let blocked_id = CanonicalChatId::parse("33333").unwrap();

    storage
        .add_blacklisted_chat(&blocked_id, None, 1_000)
        .unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(dest_id.clone()), 1_000)
        .unwrap();

    // Direct message sent by blacklisted user inside an allowed group
    backend.push_message(Message {
        id: 42,
        chat_id: group_id.clone(),
        sender_id: Some(blocked_id.clone()),
        sender_name: Some("Blocked".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 100,
        text: "TOP_SECRET_BLACKLISTED_MSG".to_string(),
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
    // Message forwarded from blacklisted origin by an allowed sender inside the group
    backend.push_message(Message {
        id: 43,
        chat_id: group_id.clone(),
        sender_id: Some(dest_id.clone()),
        sender_name: Some("Allowed".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 101,
        text: "Forwarded secret".to_string(),
        entities: vec![],
        reply_to: None,
        forward_from: Some(ForwardInfo {
            from_chat_id: Some(blocked_id.clone()),
            from_name: Some("Blocked".to_string()),
            from_message_id: Some(7),
            date_ts: Some(50),
            saved_from_peer_id: None,
            saved_from_id: None,
        }),
        media: None,
        reactions: vec![],
        buttons: vec![],
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });

    for msg_id in [42_i64, 43_i64] {
        let err = engine
            .forward_messages_at(
                &PeerRef::Id(group_id.clone()),
                &PeerRef::parse("22222").unwrap(),
                &[msg_id],
                50_000,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.reason,
            SecurityReason::ReadBlacklisted,
            "expected forward_messages to reject message {msg_id} touching blacklist"
        );
    }

    assert_eq!(
        engine.rate_limiter().global_hits(50_000).unwrap(),
        0,
        "blocked forward_messages must fail before reserving rate limit"
    );
    assert!(backend.messages_snapshot(&dest_id).is_empty());
}

#[tokio::test]
async fn me_self_user_id_aliasing_prevents_blacklist_and_rate_limit_split() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 100,
        per_chat_per_hour: 1,
    };
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);

    let self_uid = CanonicalChatId::parse("777001").unwrap();
    let allowed_dest = CanonicalChatId::parse("999999").unwrap();
    backend.set_self_user_id(Some(self_uid.clone()));

    backend.upsert_dialog(make_dialog(
        "777001",
        PeerKind::User,
        "Saved Messages",
        None,
    ));
    backend.push_message(make_message(
        1,
        &CanonicalChatId::me(),
        Some("me"),
        "note via me",
    ));
    backend.push_message(make_message(2, &self_uid, Some("777001"), "note via uid"));
    backend.set_drafts(vec![DraftMessage {
        chat_id: self_uid.clone(),
        text: "secret self draft".to_string(),
        reply_to_message_id: None,
        date_ts: 100,
    }]);
    storage
        .add_whitelisted_chat(&PinnedChat::new(allowed_dest.clone()), 1_000)
        .unwrap();

    // Blacklisting "me" must block "777001" everywhere
    storage
        .add_blacklisted_chat(&CanonicalChatId::me(), None, 1_000)
        .unwrap();
    assert_eq!(
        engine
            .read_messages(&PeerRef::parse("777001").unwrap(), 10, None)
            .await
            .unwrap_err()
            .reason,
        SecurityReason::ReadBlacklisted
    );
    assert_eq!(
        engine
            .forward_messages(
                &PeerRef::parse("777001").unwrap(),
                &PeerRef::parse("999999").unwrap(),
                &[2],
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::ReadBlacklisted
    );
    assert!(engine.list_dialogs(10).await.unwrap().is_empty());
    assert!(engine.get_drafts().await.unwrap().is_empty());

    // Swapping blacklist to numeric self_uid must block "me" everywhere
    storage
        .remove_blacklisted_chat(&CanonicalChatId::me())
        .unwrap();
    storage
        .add_blacklisted_chat(&self_uid, None, 1_000)
        .unwrap();
    assert_eq!(
        engine
            .read_messages(&PeerRef::Me, 10, None)
            .await
            .unwrap_err()
            .reason,
        SecurityReason::ReadBlacklisted
    );
    assert_eq!(
        engine
            .forward_messages(&PeerRef::Me, &PeerRef::parse("999999").unwrap(), &[1])
            .await
            .unwrap_err()
            .reason,
        SecurityReason::ReadBlacklisted
    );
    assert!(engine.list_dialogs(10).await.unwrap().is_empty());

    // Removing blacklist and whitelisting "me" + "777001" shares a single per-chat rate-limit bucket
    storage.remove_blacklisted_chat(&self_uid).unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(CanonicalChatId::me()), 1_000)
        .unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(self_uid.clone()), 1_000)
        .unwrap();

    engine
        .send_message_at(
            &PeerRef::Me,
            "first [nosig]",
            ParseMode::Plain,
            None,
            60_000,
        )
        .await
        .unwrap();
    let split_err = engine
        .send_message_at(
            &PeerRef::parse("777001").unwrap(),
            "second [nosig]",
            ParseMode::Plain,
            None,
            60_100,
        )
        .await
        .unwrap_err();
    assert_eq!(split_err.reason, SecurityReason::RateLimitExceeded);
}

#[tokio::test]
async fn basic_group_and_channel_disjoint_ids_do_not_collide_in_policy() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    // BasicGroup(100500) -> "-100500"; Channel(100500) -> "-1000000100500"
    let basic_group = CanonicalChatId::from_parts(PeerKind::BasicGroup, 100_500).unwrap();
    let channel = CanonicalChatId::from_parts(PeerKind::Channel, 100_500).unwrap();
    assert_ne!(basic_group, channel);

    storage
        .add_blacklisted_chat(&basic_group, None, 1_000)
        .unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(channel.clone()), 1_000)
        .unwrap();

    engine
        .send_message_at(
            &PeerRef::parse("channel:100500").unwrap(),
            "allowed channel [nosig]",
            ParseMode::Plain,
            None,
            70_000,
        )
        .await
        .unwrap();

    let blocked = engine
        .send_message_at(
            &PeerRef::parse("chat:100500").unwrap(),
            "blocked group [nosig]",
            ParseMode::Plain,
            None,
            70_100,
        )
        .await
        .unwrap_err();
    assert_eq!(blocked.reason, SecurityReason::ReadBlacklisted);
}

#[tokio::test]
async fn policy_denials_and_username_mismatch_emit_audit_events() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    cfg.hard_ceiling = [ToolTier::Read, ToolTier::Organize, ToolTier::Send]
        .into_iter()
        .collect();
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 100,
        per_chat_per_hour: 1,
    };
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let alice_id = CanonicalChatId::parse("1001").unwrap();
    let pinned_id = CanonicalChatId::parse("1002").unwrap();
    let blocked_id = CanonicalChatId::parse("1003").unwrap();
    let dest_id = CanonicalChatId::parse("1004").unwrap();

    backend.set_username_mapping(
        "alice_drift",
        ResolvedPeer {
            chat_id: pinned_id.clone(),
            kind: PeerKind::User,
            username: Some("real_owner".to_string()),
            active_usernames: Vec::new(),
            title: "Real Owner".to_string(),
        },
    );
    storage
        .add_whitelisted_chat(
            &PinnedChat::new(pinned_id.clone())
                .with_username("alice_drift")
                .unwrap(),
            1_000,
        )
        .unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(dest_id.clone()), 1_000)
        .unwrap();
    storage
        .add_blacklisted_chat(&blocked_id, Some("Secret"), 1_000)
        .unwrap();

    // 1. NotWhitelisted
    assert_eq!(
        engine
            .send_message_at(
                &PeerRef::Id(alice_id.clone()),
                "hi [nosig]",
                ParseMode::Plain,
                None,
                10_000,
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::NotWhitelisted
    );

    // 2. UsernameMismatch
    assert_eq!(
        engine
            .send_message_at(
                &PeerRef::parse("@alice_drift").unwrap(),
                "hi [nosig]",
                ParseMode::Plain,
                None,
                10_100,
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::UsernameMismatch
    );

    // 3. ReadBlacklisted
    assert_eq!(
        engine
            .read_messages(&PeerRef::Id(blocked_id.clone()), 10, None)
            .await
            .unwrap_err()
            .reason,
        SecurityReason::ReadBlacklisted
    );

    // 4. PathForbidden
    backend.push_message(Message {
        id: 1,
        chat_id: alice_id.clone(),
        sender_id: Some(alice_id.clone()),
        sender_name: None,
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_001,
        text: "seed".to_string(),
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
    assert_eq!(
        engine
            .download_media(&PeerRef::Id(alice_id), 1, Path::new("../escape.bin"))
            .await
            .unwrap_err()
            .reason,
        SecurityReason::PathForbidden
    );

    // 5. RateLimitExceeded (1st succeeds, 2nd hits per_chat_per_hour = 1)
    engine
        .send_message_at(
            &PeerRef::Id(dest_id.clone()),
            "first [nosig]",
            ParseMode::Plain,
            None,
            20_000,
        )
        .await
        .unwrap();
    assert_eq!(
        engine
            .send_message_at(
                &PeerRef::Id(dest_id.clone()),
                "second [nosig]",
                ParseMode::Plain,
                None,
                20_100,
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::RateLimitExceeded
    );

    // 6. SendingPaused
    storage.set_sending_paused(true).unwrap();
    assert_eq!(
        engine
            .send_message_at(
                &PeerRef::Id(dest_id.clone()),
                "paused [nosig]",
                ParseMode::Plain,
                None,
                30_000,
            )
            .await
            .unwrap_err()
            .reason,
        SecurityReason::SendingPaused
    );

    // 7. SafeDeleteViolation (hard_ceiling has Destructive excluded? Check HardCeilingExceeded vs SafeDeleteViolation)
    assert_eq!(
        engine
            .delete_messages_at(&PeerRef::Id(dest_id.clone()), &[999], true, 40_000)
            .await
            .unwrap_err()
            .reason,
        SecurityReason::HardCeilingExceeded
    );

    let denials = storage
        .list_audit_events_filtered(Some("deny_*"), 50)
        .unwrap();
    let denial_types: HashSet<String> = denials
        .iter()
        .map(|rec| rec.event.event_type.clone())
        .collect();
    for expected in [
        "deny_not_whitelisted",
        "deny_read_blacklisted",
        "deny_path_forbidden",
        "deny_rate_limit_exceeded",
        "deny_sending_paused",
        "deny_hard_ceiling_exceeded",
    ] {
        assert!(
            denial_types.contains(expected),
            "missing expected denial audit {expected}; got {denial_types:?}"
        );
    }

    let mismatch_events = storage
        .list_audit_events_filtered(Some("username_mismatch"), 20)
        .unwrap();
    assert_eq!(mismatch_events.len(), 1);
    assert_eq!(
        mismatch_events[0].event.reason,
        Some(SecurityReason::UsernameMismatch)
    );
    assert!(mismatch_events[0].event.high_risk);
}

#[tokio::test]
async fn safe_delete_only_aliases_me_and_self_user_id() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    cfg.hard_ceiling = [ToolTier::Read, ToolTier::Send, ToolTier::Destructive]
        .into_iter()
        .collect();
    cfg.safe_delete_only = true;
    cfg.safe_delete_window_mins = 15;
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);

    let self_uid = CanonicalChatId::parse("777001").unwrap();
    let other_uid = CanonicalChatId::parse("888002").unwrap();
    backend.set_self_user_id(Some(self_uid.clone()));
    storage
        .add_whitelisted_chat(&PinnedChat::new(CanonicalChatId::me()), 1_000)
        .unwrap();

    // Enable delete_messages (Destructive is disabled by default unless enabled).
    let mut enabled = default_enabled_tools();
    enabled.insert("delete_messages".to_string());
    storage.set_enabled_tools(&enabled).unwrap();

    // 1. Sent via "me", deleted via numeric self_user_id.
    let sent_via_me = engine
        .send_message_at(
            &PeerRef::Me,
            "note me [nosig]",
            ParseMode::Plain,
            None,
            100_000,
        )
        .await
        .unwrap();
    let msg_id_me = sent_via_me.message_ids[0];
    let deleted = engine
        .delete_messages_at(&PeerRef::Id(self_uid.clone()), &[msg_id_me], true, 105_000)
        .await
        .unwrap();
    assert_eq!(deleted, 1);

    // 2. Sent via numeric self_user_id, deleted via "me".
    let sent_via_uid = engine
        .send_message_at(
            &PeerRef::Id(self_uid.clone()),
            "note uid [nosig]",
            ParseMode::Plain,
            None,
            200_000,
        )
        .await
        .unwrap();
    let msg_id_uid = sent_via_uid.message_ids[0];
    let deleted_via_me = engine
        .delete_messages_at(&PeerRef::Me, &[msg_id_uid], true, 205_000)
        .await
        .unwrap();
    assert_eq!(deleted_via_me, 1);

    // 3. Message sent to an unrelated chat must NOT be deletable via "me" or self_user_id.
    storage
        .record_sent_message(&other_uid, 999, 200_000)
        .unwrap();
    let err = engine
        .delete_messages_at(&PeerRef::Me, &[999], true, 205_000)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::SafeDeleteViolation);

    // 4. Expired window must still fail closed and write deny_safe_delete_violation audit.
    let expired = engine
        .delete_messages_at(
            &PeerRef::Id(self_uid),
            &[msg_id_me],
            true,
            100_000 + 20 * 60_000,
        )
        .await
        .unwrap_err();
    assert_eq!(expired.reason, SecurityReason::SafeDeleteViolation);
    let audits = storage
        .list_audit_events_filtered(Some("deny_safe_delete_violation"), 10)
        .unwrap();
    assert_eq!(audits.len(), 2);
}

#[tokio::test]
async fn revoke_flag_is_forwarded_to_backend_on_delete_messages() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.hard_ceiling = ToolTier::all().iter().copied().collect();
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let alice_id = CanonicalChatId::parse("1001").unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(alice_id.clone()), 1_000)
        .unwrap();
    let mut enabled = default_enabled_tools();
    enabled.insert("delete_messages".to_string());
    storage.set_enabled_tools(&enabled).unwrap();

    let sent = engine
        .send_message_at(
            &PeerRef::Id(alice_id.clone()),
            "hi [nosig]",
            ParseMode::Plain,
            None,
            10_000,
        )
        .await
        .unwrap();
    let mid = sent.first_message_id().unwrap();
    engine
        .delete_messages_at(&PeerRef::Id(alice_id.clone()), &[mid], false, 15_000)
        .await
        .unwrap();
    assert_eq!(
        backend.deleted_calls_snapshot(),
        vec![(alice_id, vec![mid], false)]
    );
}

fn soon_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond() + 1_000
}

#[tokio::test]
async fn forward_messages_consumes_one_rate_slot_per_message_and_denial_is_atomic() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 60,
        per_chat_per_hour: 5,
    };
    let (_storage, backend, engine) = setup_engine(dir.path(), cfg);

    let src = CanonicalChatId::parse("1001").unwrap();
    let dst = CanonicalChatId::parse("1002").unwrap();
    for id in 1..=100 {
        backend.push_message(make_message(id, &src, Some("555"), &format!("m{id}")));
    }
    let from = PeerRef::Id(src.clone());
    let to = PeerRef::Id(dst.clone());
    let ids: Vec<i64> = (1..=100).collect();

    // A 100-message forward cannot hide behind a single per-call slot.
    let err = engine.forward_messages(&from, &to, &ids).await.unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    assert!(backend.messages_snapshot(&dst).is_empty());
    assert_eq!(engine.rate_limiter().global_hits(soon_ms()).unwrap(), 0);

    // 3 messages cost 3 slots; a further 3 would exceed the per-chat cap of 5 and is refused whole.
    engine
        .forward_messages(&from, &to, &ids[..3])
        .await
        .unwrap();
    assert_eq!(engine.rate_limiter().chat_hits(&dst, soon_ms()).unwrap(), 3);
    let err = engine
        .forward_messages(&from, &to, &ids[3..6])
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    assert_eq!(backend.messages_snapshot(&dst).len(), 3);
    assert_eq!(engine.rate_limiter().chat_hits(&dst, soon_ms()).unwrap(), 3);

    // The remaining two slots are still usable.
    engine
        .forward_messages(&from, &to, &ids[3..5])
        .await
        .unwrap();
    assert_eq!(backend.messages_snapshot(&dst).len(), 5);
    let err = engine
        .forward_messages(&from, &to, &ids[5..6])
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
}

#[tokio::test]
async fn forward_messages_global_cap_counts_messages_and_failed_upstream_releases_all_units() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 4,
        per_chat_per_hour: 100,
    };
    let (_storage, backend, engine) = setup_engine(dir.path(), cfg);

    let src = CanonicalChatId::parse("1001").unwrap();
    let dst_a = CanonicalChatId::parse("1002").unwrap();
    let dst_b = CanonicalChatId::parse("1003").unwrap();
    for id in 1..=6 {
        backend.push_message(make_message(id, &src, Some("555"), "m"));
    }
    let from = PeerRef::Id(src);

    backend.set_fail_next_forward(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "boom",
    )));
    engine
        .forward_messages(&from, &PeerRef::Id(dst_a.clone()), &[1, 2, 3])
        .await
        .unwrap_err();
    assert_eq!(engine.rate_limiter().global_hits(soon_ms()).unwrap(), 0);

    engine
        .forward_messages(&from, &PeerRef::Id(dst_a), &[1, 2, 3])
        .await
        .unwrap();
    let err = engine
        .forward_messages(&from, &PeerRef::Id(dst_b), &[4, 5])
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    assert_eq!(engine.rate_limiter().global_hits(soon_ms()).unwrap(), 3);
}

#[tokio::test]
async fn oversized_tool_name_denial_is_bounded_in_audit_log_and_does_not_evict_pre_send() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Off;
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);

    let src = CanonicalChatId::parse("1001").unwrap();
    let dst = CanonicalChatId::parse("1002").unwrap();
    backend.push_message(make_message(1, &src, Some("555"), "m"));
    engine
        .forward_messages(&PeerRef::Id(src), &PeerRef::Id(dst), &[1])
        .await
        .unwrap();

    let huge = "x".repeat(512 * 1024);
    let res = gramcp::tools::handlers::dispatch_tool(&engine, &huge, None).await;
    assert!(res.is_error.unwrap_or(false));

    let rows = storage.list_audit_events(100).unwrap();
    let denial = rows
        .iter()
        .find(|r| r.event.event_type == "deny_unknown_tool")
        .expect("denial audited");
    assert!(denial.event.tool_name.len() <= 256);
    let details = serde_json::to_string(&denial.event.details).unwrap();
    assert!(
        details.len() <= 4096,
        "details row too large: {}",
        details.len()
    );

    // A denial flood past the denial cap keeps the earlier pre_send record.
    for _ in 0..(gramcp::storage::MAX_DENIAL_AUDIT_ROWS + 600) {
        let _ = gramcp::tools::handlers::dispatch_tool(&engine, "nope", None).await;
    }
    let rows = storage.list_audit_events(100_000).unwrap();
    assert!(rows.iter().any(|r| r.event.event_type == "pre_send"));
    let denials = rows
        .iter()
        .filter(|r| r.event.event_type == "deny_unknown_tool")
        .count();
    assert!(denials <= gramcp::storage::MAX_DENIAL_AUDIT_ROWS + 256);
}

#[tokio::test]
async fn blacklisted_basic_group_stays_blacklisted_after_upgrade_to_supergroup() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let old_group = CanonicalChatId::parse("-5678").unwrap();
    let new_group = CanonicalChatId::parse("-1000000000099").unwrap();
    backend.upsert_dialog(make_dialog(
        "-1000000000099",
        PeerKind::Supergroup,
        "Upgraded",
        None,
    ));
    backend.push_message(make_message(1, &new_group, Some("555"), "secret history"));
    backend.push_message(make_message(2, &old_group, Some("555"), "old secret"));
    storage
        .add_blacklisted_chat(&old_group, Some("Private"), 1_000)
        .unwrap();

    // Before Telegram reports the upgrade nothing links the two ids.
    assert!(
        engine
            .read_messages(&PeerRef::Id(new_group.clone()), 10, None)
            .await
            .is_ok()
    );

    backend.set_chat_migration(&old_group, &new_group);
    // Force the next probe by using a fresh engine over the same storage and backend.
    let engine = PolicyEngine::new(
        engine.config().clone(),
        Arc::clone(&storage),
        Arc::clone(&backend),
    );
    let err = engine
        .read_messages(&PeerRef::Id(new_group.clone()), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);
    let err = engine
        .read_messages(&PeerRef::Id(old_group.clone()), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);

    // The learned pair is persisted per account and survives a reopened engine.
    assert_eq!(
        storage.list_chat_migrations().unwrap(),
        vec![(old_group.clone(), new_group.clone())]
    );
    let probes_after_first = backend.chat_migration_probe_count();
    let _ = engine
        .read_messages(&PeerRef::Id(new_group.clone()), 10, None)
        .await;
    assert_eq!(
        backend.chat_migration_probe_count(),
        probes_after_first,
        "probes are cached between calls"
    );

    // Dialog listings and message filtering treat both ids as one peer as well.
    let dialogs = engine.list_dialogs(50).await.unwrap();
    assert!(dialogs.iter().all(|d| d.chat_id != new_group));
    let guard_set = engine.filter().blacklisted_set().unwrap();
    assert!(guard_set.contains(&old_group) && guard_set.contains(&new_group));
}

#[tokio::test]
async fn whitelisted_basic_group_send_is_allowed_to_upgraded_supergroup_only_after_migration_is_known()
 {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.whitelist_mode = WhitelistMode::Strict;
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);

    let old_group = CanonicalChatId::parse("-4321").unwrap();
    let new_group = CanonicalChatId::parse("-1000000000077").unwrap();
    storage
        .add_whitelisted_chat(&PinnedChat::new(old_group.clone()), 1_000)
        .unwrap();

    let err = engine
        .send_message(
            &PeerRef::Id(new_group.clone()),
            "hi",
            ParseMode::Plain,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::NotWhitelisted);

    backend.set_chat_migration(&old_group, &new_group);
    let engine = PolicyEngine::new(
        engine.config().clone(),
        Arc::clone(&storage),
        Arc::clone(&backend),
    );
    engine
        .send_message(&PeerRef::Id(new_group), "hi", ParseMode::Plain, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn uncached_blacklisted_supergroup_is_not_cached_for_ttl_and_blocks_on_cache_fill() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let old_group = CanonicalChatId::parse("-5680").unwrap();
    let new_group = CanonicalChatId::parse("-1000000000180").unwrap();
    backend.upsert_dialog(make_dialog(
        "-1000000000180",
        PeerKind::Supergroup,
        "Upgraded Private",
        None,
    ));
    backend.push_message(make_message(1, &old_group, Some("555"), "legacy secret"));
    backend.push_message(make_message(2, &new_group, Some("555"), "new secret"));

    // Blacklist the supergroup while it is not yet cached in the local session.
    storage
        .add_blacklisted_chat(&new_group, Some("Upgraded Private"), 1_000)
        .unwrap();
    backend.set_chat_migration(&old_group, &new_group);
    backend.set_migration_peer_uncached(&new_group, true);

    // First refresh sees MigrationProbe::Uncached and must NOT cache a 300s TTL.
    let dialogs = engine.list_dialogs(50).await.unwrap();
    assert!(dialogs.iter().all(|d| d.chat_id != new_group));
    assert!(storage.list_chat_migrations().unwrap().is_empty());
    let probes_after_first = backend.chat_migration_probe_count();

    // A second call while still uncached must re-probe rather than hitting a 300s TTL cache.
    let _ = engine.list_dialogs(50).await.unwrap();
    assert!(
        backend.chat_migration_probe_count() > probes_after_first,
        "uncached supergroup probe must not be cached for MIGRATION_PROBE_TTL"
    );

    // Once the supergroup enters the session cache, the very next call on the same engine
    // must learn the migration and block the linked basic group immediately.
    backend.set_migration_peer_uncached(&new_group, false);
    backend.upsert_dialog(make_dialog(
        "-5680",
        PeerKind::BasicGroup,
        "Legacy Private",
        None,
    ));
    let dialogs = engine.list_dialogs(50).await.unwrap();
    assert!(
        dialogs
            .iter()
            .all(|d| d.chat_id != old_group && d.chat_id != new_group),
        "old basic group must be stripped once uncached blacklisted supergroup enters cache"
    );
    assert_eq!(
        storage.list_chat_migrations().unwrap(),
        vec![(old_group.clone(), new_group.clone())]
    );
    let err = engine
        .read_messages(&PeerRef::Id(old_group), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);
}

#[tokio::test]
async fn newly_upgraded_supergroup_from_already_probed_blacklisted_basic_group_is_blocked_on_demand()
 {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let old_group = CanonicalChatId::parse("-5681").unwrap();
    let new_group = CanonicalChatId::parse("-1000000000181").unwrap();
    storage
        .add_blacklisted_chat(&old_group, Some("Private"), 1_000)
        .unwrap();

    // Prime the 300s TTL cache for `old_group` before the upgrade creates `new_group`.
    let _ = engine.list_dialogs(50).await.unwrap();
    let probes_after_prime = backend.chat_migration_probe_count();
    assert_eq!(probes_after_prime, 1);

    // Now the basic group upgrades to a new supergroup while `old_group` is still within TTL.
    backend.upsert_dialog(make_dialog(
        "-1000000000181",
        PeerKind::Supergroup,
        "Upgraded After Probe",
        None,
    ));
    backend.push_message(make_message(1, &new_group, Some("555"), "secret history"));
    backend.set_chat_migration(&old_group, &new_group);

    // On the SAME engine, targeting `new_group` must probe `new_group` on-demand and fail closed.
    let err = engine
        .read_messages(&PeerRef::Id(new_group.clone()), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::ReadBlacklisted);
    assert_eq!(
        storage.list_chat_migrations().unwrap(),
        vec![(old_group.clone(), new_group.clone())]
    );

    // Subsequent dialog listings also strip the newly learned supergroup.
    let dialogs = engine.list_dialogs(50).await.unwrap();
    assert!(dialogs.iter().all(|d| d.chat_id != new_group));
}

#[tokio::test]
async fn migration_probe_rpc_error_fails_closed_when_group_is_blacklisted() {
    let dir = tempdir().unwrap();
    let cfg = build_test_config(dir.path());
    let (storage, backend, engine) = setup_engine(dir.path(), cfg);
    backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));

    let old_group = CanonicalChatId::parse("-5682").unwrap();
    let new_group = CanonicalChatId::parse("-1000000000182").unwrap();
    backend.push_message(make_message(1, &new_group, Some("555"), "secret"));
    storage
        .add_blacklisted_chat(&old_group, Some("Private"), 1_000)
        .unwrap();

    // 1. Upstream RPC error during refresh_chat_migrations fails closed and is NOT cached for 60s.
    backend.set_fail_next_migration_probe(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "rpc timeout",
    )));
    let err = engine.list_dialogs(50).await.unwrap_err();
    assert_eq!(err.reason, SecurityReason::UpstreamError);

    backend.set_fail_next_migration_probe(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "rpc still down",
    )));
    let err2 = engine.list_dialogs(50).await.unwrap_err();
    assert_eq!(err2.reason, SecurityReason::UpstreamError);

    // Once RPC recovers, refresh succeeds and caches `old_group`.
    assert!(engine.list_dialogs(50).await.is_ok());

    // 2. Upstream RPC error during on-demand target probe also fails closed.
    backend.set_fail_next_migration_probe(Some(gramcp::types::SecurityError::new(
        SecurityReason::UpstreamError,
        "channel rpc timeout",
    )));
    let err3 = engine
        .read_messages(&PeerRef::Id(new_group), 10, None)
        .await
        .unwrap_err();
    assert_eq!(err3.reason, SecurityReason::UpstreamError);
}

#[tokio::test]
async fn uncached_self_user_id_does_not_split_rate_limit_buckets() {
    let dir = tempdir().unwrap();
    let mut cfg = build_test_config(dir.path());
    cfg.rate_limit = RateLimitConfig {
        global_per_hour: 10,
        per_chat_per_hour: 1,
    };
    let (_storage, backend, engine) = setup_engine(dir.path(), cfg);

    let self_uid = CanonicalChatId::parse("777001").unwrap();
    backend.set_self_user_id(Some(self_uid.clone()));

    let p1 = engine
        .rate_limiter()
        .reserve_at_async(&self_uid, 10_000, 1)
        .await
        .unwrap();
    p1.commit().unwrap();

    let err = engine
        .rate_limiter()
        .reserve_at_async(&CanonicalChatId::me(), 10_100, 1)
        .await
        .unwrap_err();
    assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
    assert_eq!(
        engine.rate_limiter().chat_hits(&self_uid, 10_100).unwrap(),
        1
    );
}
