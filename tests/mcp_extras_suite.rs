use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use rmcp::model::{
    GetPromptResult, ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult,
    ReadResourceResult, ResourceContents,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, TransportMode, WhitelistMode};
use gramcp::mcp::build_router_multi;
use gramcp::mcp::stdio::{serve_io, serve_io_registry};
use gramcp::security::PolicyEngine;
use gramcp::storage::Storage;
use gramcp::tools::handlers::common::EXTERNAL_DATA_DISCLAIMER;
use gramcp::tools::{self, tools_for_preset, total_estimated_tokens};
use gramcp::types::{
    AccountId, BackendStatus, CanonicalChatId, Dialog, ForwardInfo, Message, PeerKind, PresetId,
    ReplyInfo, ToolTier,
};

const TEST_BEARER_TOKEN: &str = "mcp-extras-test-bearer-token-0123456789abcdef";

struct StdioTestClient {
    reader: BufReader<DuplexStream>,
    writer: DuplexStream,
    next_id: i64,
    init_resp: Value,
    handle: JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl StdioTestClient {
    async fn connect_single(policy: Arc<PolicyEngine<MockBackend>>) -> Self {
        let (client_read, server_write) = tokio::io::duplex(256 * 1024);
        let (server_read, client_write) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move { serve_io(policy, server_read, server_write).await });
        Self::handshake(client_read, client_write, handle).await
    }

    async fn connect_registry(registry: Arc<AccountRegistry<MockBackend>>) -> Self {
        let (client_read, server_write) = tokio::io::duplex(256 * 1024);
        let (server_read, client_write) = tokio::io::duplex(256 * 1024);
        let handle =
            tokio::spawn(
                async move { serve_io_registry(registry, server_read, server_write).await },
            );
        Self::handshake(client_read, client_write, handle).await
    }

    async fn handshake(
        client_read: DuplexStream,
        mut client_write: DuplexStream,
        handle: JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
    ) -> Self {
        let mut reader = BufReader::new(client_read);
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-extras-test", "version": "1.0" }
            }
        })
        .to_string();
        client_write
            .write_all(format!("{init_line}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();

        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert!(
            init_resp.get("result").is_some(),
            "init failed: {init_resp}"
        );

        client_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        client_write.flush().await.unwrap();

        Self {
            reader,
            writer: client_write,
            next_id: 2,
            init_resp,
            handle,
        }
    }

    async fn request(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;

        let mut req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            req.as_object_mut().unwrap().insert("params".to_string(), p);
        }
        self.writer
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();

        let mut line = String::new();
        self.reader.read_line(&mut line).await.unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["id"], id);
        resp
    }

    async fn close(self) {
        drop(self.writer);
        let res = self.handle.await.unwrap();
        assert!(res.is_ok(), "MCP server task failed: {res:?}");
    }
}

async fn post_mcp(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8020")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn make_dialog(id: &str, title: &str, username: Option<&str>, unread: u32) -> Dialog {
    Dialog {
        chat_id: CanonicalChatId::parse(id).unwrap(),
        kind: PeerKind::User,
        title: title.to_string(),
        username: username.map(str::to_string),
        unread_count: unread,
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
        sender_name: Some("Sender".to_string()),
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

fn extract_text_contents(res: &ReadResourceResult) -> Vec<(&str, Option<&str>, &str)> {
    res.contents
        .iter()
        .map(|c| match c {
            ResourceContents::TextResourceContents {
                uri,
                mime_type,
                text,
                ..
            } => (uri.as_str(), mime_type.as_deref(), text.as_str()),
            _ => panic!("unexpected non-text resource contents"),
        })
        .collect()
}

fn setup_single_fixture() -> (
    TempDir,
    Arc<Storage>,
    Arc<MockBackend>,
    Arc<PolicyEngine<MockBackend>>,
) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("state.db");
    let storage = Arc::new(Storage::open(&db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let cfg = Config {
        state_db_path: db_path,
        transport: TransportMode::Stdio,
        whitelist_mode: WhitelistMode::Strict,
        ..Config::default()
    };

    backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse("5005").unwrap()),
        username: Some("self_user".to_string()),
        phone_masked: None,
        dc_id: Some(2),
    });
    backend.set_self_user_id(Some(CanonicalChatId::parse("5005").unwrap()));

    let alice = CanonicalChatId::parse("1001").unwrap();
    let blocked = CanonicalChatId::parse("9009").unwrap();

    backend.upsert_dialog(make_dialog("1001", "Alice", Some("alice"), 2));
    backend.upsert_dialog(make_dialog("9009", "Secret Peer", Some("secret_peer"), 5));
    backend.set_username_mapping(
        "alice",
        gramcp::types::ResolvedPeer {
            chat_id: alice.clone(),
            kind: PeerKind::User,
            username: Some("alice".to_string()),
            active_usernames: Vec::new(),
            title: "Alice".to_string(),
        },
    );
    backend.set_username_mapping(
        "secret_peer",
        gramcp::types::ResolvedPeer {
            chat_id: blocked.clone(),
            kind: PeerKind::User,
            username: Some("secret_peer".to_string()),
            active_usernames: Vec::new(),
            title: "Secret Peer".to_string(),
        },
    );

    storage
        .add_blacklisted_chat(&blocked, Some("Blocked"), 1_000)
        .unwrap();

    // Seed 25 visible messages + 1 message from blocked peer + 1 reply with blocked parent quote.
    for id in 1..=25 {
        let text = if id == 25 {
            "Latest visible\n\n— Sent by AI".to_string()
        } else {
            format!("Message {id}")
        };
        backend.push_message(make_message(id, &alice, Some("1001"), &text));
    }
    backend.push_message(make_message(
        26,
        &alice,
        Some("9009"),
        "Blocked sender leaked",
    ));
    backend.push_message(Message {
        id: 27,
        chat_id: alice.clone(),
        sender_id: Some(alice.clone()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_027,
        text: "Reply with unsafe quote".to_string(),
        entities: Vec::new(),
        reply_to: Some(ReplyInfo {
            reply_to_message_id: 26,
            quote_text: Some("secret quote text".to_string()),
            reply_to_peer_id: None,
            reply_from_id: None,
            reply_saved_from_peer_id: None,
            reply_saved_from_id: None,
        }),
        forward_from: None,
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });
    backend.push_message(Message {
        id: 28,
        chat_id: alice.clone(),
        sender_id: Some(alice.clone()),
        sender_name: Some("Alice".to_string()),
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_028,
        text: "Forwarded from blocked".to_string(),
        entities: Vec::new(),
        reply_to: None,
        forward_from: Some(ForwardInfo {
            from_chat_id: Some(blocked),
            from_name: Some("Secret".to_string()),
            from_message_id: Some(1),
            date_ts: Some(1_700_000_000),
            saved_from_peer_id: None,
            saved_from_id: None,
        }),
        media: None,
        reactions: Vec::new(),
        buttons: Vec::new(),
        fact_check: None,
        outgoing: false,
        edited_ts: None,
    });

    let policy = Arc::new(PolicyEngine::new(
        cfg,
        Arc::clone(&storage),
        Arc::clone(&backend),
    ));
    (dir, storage, backend, policy)
}

struct MultiFixture {
    _dir: TempDir,
    registry: Arc<AccountRegistry<MockBackend>>,
}

fn setup_multi_fixture() -> MultiFixture {
    let dir = TempDir::new().unwrap();
    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        transport = "http"
        http_bind = "127.0.0.1:8020"
        bearer_token = "{TEST_BEARER_TOKEN}"
        default_account = "work"

        [accounts.work]
        label = "Work"
        whitelist_mode = "strict"

        [accounts.personal]
        label = "Personal"
        whitelist_mode = "off"
        "#,
        dir.path().join("state.db").display()
    ))
    .unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let work_backend = Arc::new(MockBackend::new());
    work_backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse("101").unwrap()),
        username: Some("work_user".to_string()),
        phone_masked: None,
        dc_id: Some(2),
    });
    work_backend.upsert_dialog(make_dialog("1001", "Work Client", Some("work_client"), 3));
    work_backend.push_message(make_message(
        10,
        &CanonicalChatId::parse("1001").unwrap(),
        Some("1001"),
        "Work message",
    ));

    let personal_backend = Arc::new(MockBackend::new());
    personal_backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse("202").unwrap()),
        username: Some("personal_user".to_string()),
        phone_masked: None,
        dc_id: Some(4),
    });
    personal_backend.upsert_dialog(make_dialog("2002", "Personal Friend", Some("friend"), 1));
    personal_backend.upsert_dialog(make_dialog("9999", "Personal Secret", Some("p_secret"), 4));
    personal_backend.push_message(make_message(
        20,
        &CanonicalChatId::parse("2002").unwrap(),
        Some("2002"),
        "Personal note\n\n— Sent by AI",
    ));

    let wb = Arc::clone(&work_backend);
    let pb = Arc::clone(&personal_backend);
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), move |id, _| {
            if id.as_str() == "work" {
                Ok(Arc::clone(&wb))
            } else {
                Ok(Arc::clone(&pb))
            }
        })
        .unwrap(),
    );

    let personal_id = AccountId::parse("personal").unwrap();
    registry
        .get(&personal_id)
        .unwrap()
        .policy
        .storage()
        .add_blacklisted_chat(
            &CanonicalChatId::parse("9999").unwrap(),
            Some("Hidden"),
            1_000,
        )
        .unwrap();

    MultiFixture {
        _dir: dir,
        registry,
    }
}

#[test]
fn core_preset_hierarchy_and_estimated_token_footprint() {
    assert_eq!(PresetId::Core.as_str(), "core");
    assert_eq!(PresetId::Core.to_string(), "core");
    assert_eq!("core".parse::<PresetId>().unwrap(), PresetId::Core);
    assert_eq!(" CORE ".parse::<PresetId>().unwrap(), PresetId::Core);
    assert_eq!(serde_json::to_string(&PresetId::Core).unwrap(), "\"core\"");
    assert_eq!(
        serde_json::from_str::<PresetId>("\"core\"").unwrap(),
        PresetId::Core
    );

    let expected_core: BTreeSet<String> = [
        "status",
        "list_accounts",
        "list_chats",
        "search_chats",
        "get_chat_info",
        "get_user",
        "read_messages",
        "search_messages",
        "get_media",
        "send_message",
        "send_media",
        "create_upload_link",
        "edit_message",
        "forward_messages",
        "send_reaction",
        "mark_as_read",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let core = tools_for_preset(PresetId::Core);
    assert_eq!(core.len(), 16);
    assert_eq!(core, expected_core);

    let default_ceiling = Config::default().hard_ceiling;
    for name in &core {
        let meta = tools::find_tool(name).unwrap();
        assert!(
            matches!(
                meta.tier,
                ToolTier::Read | ToolTier::Organize | ToolTier::Send
            ),
            "core tool {name} must stay in Read|Organize|Send"
        );
        assert!(default_ceiling.contains(&meta.tier));
        assert!(meta.default_enabled);
        assert!(!meta.high_risk);
    }

    let daily = tools_for_preset(PresetId::Daily);
    let standard = tools_for_preset(PresetId::Standard);
    let admin = tools_for_preset(PresetId::Admin);
    let full = tools_for_preset(PresetId::Full);

    assert!(core.is_subset(&daily));
    assert!(core.len() < daily.len());
    assert!(daily.is_subset(&standard));
    assert!(standard.is_subset(&admin));
    assert!(admin.is_subset(&full));

    let core_tokens = total_estimated_tokens(&core);
    let daily_tokens = total_estimated_tokens(&daily);
    let standard_tokens = total_estimated_tokens(&standard);
    assert!(
        core_tokens < daily_tokens && daily_tokens <= standard_tokens,
        "expected core ({core_tokens}) < daily ({daily_tokens}) <= standard ({standard_tokens})"
    );
}

#[tokio::test]
async fn stdio_prompts_and_resources_enforce_validation_blacklist_and_external_tagging() {
    let (_dir, storage, _backend, policy) = setup_single_fixture();
    let mut client = StdioTestClient::connect_single(Arc::clone(&policy)).await;

    assert!(client.init_resp["result"]["capabilities"]["tools"].is_object());
    assert!(client.init_resp["result"]["capabilities"]["prompts"].is_object());
    assert!(client.init_resp["result"]["capabilities"]["resources"].is_object());

    // 1. prompts/list returns the 4 curated prompts with expected arguments.
    let prompts_resp = client.request("prompts/list", None).await;
    assert!(prompts_resp.get("error").is_none(), "{prompts_resp}");
    let listed_prompts: ListPromptsResult =
        serde_json::from_value(prompts_resp["result"].clone()).unwrap();
    let names: Vec<&str> = listed_prompts
        .prompts
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "unread_triage",
            "chat_digest",
            "draft_reply",
            "search_brief"
        ]
    );
    for p in &listed_prompts.prompts {
        let args = p.arguments.as_ref().unwrap();
        assert!(
            args.iter()
                .any(|a| a.name == "account" && a.required == Some(false)),
            "unpinned prompt {} should include optional account argument",
            p.name
        );
    }

    // 2. prompts/get renders all 4 prompts with [external data] reminder and draft-only guardrails.
    let triage_resp = client
        .request(
            "prompts/get",
            Some(json!({ "name": "unread_triage", "arguments": { "limit": "15" } })),
        )
        .await;
    assert!(triage_resp.get("error").is_none(), "{triage_resp}");
    let triage: GetPromptResult = serde_json::from_value(triage_resp["result"].clone()).unwrap();
    let triage_text = triage.messages[0].content.as_text().unwrap().text.as_str();
    assert!(triage_text.contains("15"));
    assert!(triage_text.contains("[external data]"));

    let digest_resp = client
        .request(
            "prompts/get",
            Some(json!({ "name": "chat_digest", "arguments": { "chat": "@alice", "limit": 30 } })),
        )
        .await;
    assert!(digest_resp.get("error").is_none(), "{digest_resp}");
    let digest: GetPromptResult = serde_json::from_value(digest_resp["result"].clone()).unwrap();
    let digest_text = digest.messages[0].content.as_text().unwrap().text.as_str();
    assert!(digest_text.contains("@alice"));
    assert!(digest_text.contains("30"));
    assert!(digest_text.contains("[external data]"));

    let draft_resp = client
        .request(
            "prompts/get",
            Some(json!({ "name": "draft_reply", "arguments": { "chat": "1001", "goal": "politely decline" } })),
        )
        .await;
    assert!(draft_resp.get("error").is_none(), "{draft_resp}");
    let draft: GetPromptResult = serde_json::from_value(draft_resp["result"].clone()).unwrap();
    let draft_text = draft.messages[0].content.as_text().unwrap().text.as_str();
    assert!(draft_text.contains("DRAFT ONLY"));
    assert!(draft_text.contains("NEVER call `send_message`"));
    assert!(draft_text.contains("politely decline"));
    assert!(draft_text.contains("[external data]"));

    let search_resp = client
        .request(
            "prompts/get",
            Some(json!({ "name": "search_brief", "arguments": { "query": "invoice" } })),
        )
        .await;
    assert!(search_resp.get("error").is_none(), "{search_resp}");
    let search: GetPromptResult = serde_json::from_value(search_resp["result"].clone()).unwrap();
    let search_text = search.messages[0].content.as_text().unwrap().text.as_str();
    assert!(search_text.contains("invoice"));
    assert!(search_text.contains("[external data]"));

    // Prompt validation failures return -32602 INVALID_PARAMS.
    let long_chat = "a".repeat(201);
    let long_query = "q".repeat(301);
    let long_goal = "g".repeat(501);
    for bad_params in [
        json!({ "name": "unknown_prompt", "arguments": {} }),
        json!({ "name": "chat_digest", "arguments": {} }),
        json!({ "name": "chat_digest", "arguments": { "chat": "   " } }),
        json!({ "name": "chat_digest", "arguments": { "chat": 123 } }),
        json!({ "name": "chat_digest", "arguments": { "chat": "bad\nline" } }),
        json!({ "name": "chat_digest", "arguments": { "chat": "bad\rline" } }),
        json!({ "name": "chat_digest", "arguments": { "chat": long_chat } }),
        json!({ "name": "draft_reply", "arguments": {} }),
        json!({ "name": "draft_reply", "arguments": { "chat": "@alice", "goal": "bad\nline" } }),
        json!({ "name": "draft_reply", "arguments": { "chat": "@alice", "goal": long_goal } }),
        json!({ "name": "search_brief", "arguments": {} }),
        json!({ "name": "search_brief", "arguments": { "query": "hello\u{0000}world" } }),
        json!({ "name": "search_brief", "arguments": { "query": long_query } }),
        json!({ "name": "unread_triage", "arguments": { "limit": "0" } }),
        json!({ "name": "unread_triage", "arguments": { "limit": 201 } }),
        json!({ "name": "unread_triage", "arguments": { "unknown_arg": "1" } }),
        json!({ "name": "unread_triage", "arguments": { "account": "ghost" } }),
    ] {
        let err_resp = client.request("prompts/get", Some(bad_params)).await;
        assert_eq!(err_resp["error"]["code"], -32602, "{err_resp}");
    }

    // 3. resources/list & resources/templates/list on single-account omit multi-account templates.
    let res_list_resp = client.request("resources/list", None).await;
    let res_list: ListResourcesResult =
        serde_json::from_value(res_list_resp["result"].clone()).unwrap();
    let uris: Vec<&str> = res_list.resources.iter().map(|r| r.uri.as_str()).collect();
    assert_eq!(
        uris,
        vec![
            "telegram://status",
            "telegram://accounts",
            "telegram://dialogs",
        ]
    );

    let tpl_list_resp = client.request("resources/templates/list", None).await;
    let tpl_list: ListResourceTemplatesResult =
        serde_json::from_value(tpl_list_resp["result"].clone()).unwrap();
    let tpls: Vec<&str> = tpl_list
        .resource_templates
        .iter()
        .map(|t| t.uri_template.as_str())
        .collect();
    assert_eq!(tpls, vec!["telegram://chat/{chat_id}/recent"]);

    // 4. telegram://status & telegram://accounts have NO external disclaimer.
    let status_resp = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://status" })),
        )
        .await;
    assert!(status_resp.get("error").is_none(), "{status_resp}");
    let status_res: ReadResourceResult =
        serde_json::from_value(status_resp["result"].clone()).unwrap();
    let status_blocks = extract_text_contents(&status_res);
    assert_eq!(status_blocks.len(), 1);
    assert!(!status_blocks[0].2.contains(EXTERNAL_DATA_DISCLAIMER));
    let status_json: Value = serde_json::from_str(status_blocks[0].2).unwrap();
    assert_eq!(status_json["account"], "default");
    assert_eq!(status_json["telegram"]["connected"], true);

    let accounts_resp = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://accounts" })),
        )
        .await;
    assert!(accounts_resp.get("error").is_none(), "{accounts_resp}");
    let accounts_res: ReadResourceResult =
        serde_json::from_value(accounts_resp["result"].clone()).unwrap();
    let accounts_blocks = extract_text_contents(&accounts_res);
    assert_eq!(accounts_blocks.len(), 1);
    let accounts_json: Value = serde_json::from_str(accounts_blocks[0].2).unwrap();
    assert_eq!(accounts_json["default_account"], "default");
    assert_eq!(accounts_json["accounts"].as_array().unwrap().len(), 1);

    // 5. telegram://dialogs filters read_blacklist and attaches [external data] + disclaimer.
    let dialogs_resp = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://dialogs" })),
        )
        .await;
    assert!(dialogs_resp.get("error").is_none(), "{dialogs_resp}");
    let dialogs_res: ReadResourceResult =
        serde_json::from_value(dialogs_resp["result"].clone()).unwrap();
    let dialog_blocks = extract_text_contents(&dialogs_res);
    assert_eq!(dialog_blocks.len(), 2);
    assert_eq!(dialog_blocks[1].2, EXTERNAL_DATA_DISCLAIMER);
    let dialogs_json: Value = serde_json::from_str(dialog_blocks[0].2).unwrap();
    assert_eq!(dialogs_json["classification"], "[external data]");
    let dialog_arr = dialogs_json["payload"].as_array().unwrap();
    assert_eq!(dialog_arr.len(), 1);
    assert_eq!(dialog_arr[0]["chat_id"], "1001");

    // 6. telegram://chat/{chat_id}/recent returns <= 20 messages, collapses signatures, sanitizes reply quotes, filters blacklist.
    let recent_resp = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://chat/%40alice/recent" })),
        )
        .await;
    assert!(recent_resp.get("error").is_none(), "{recent_resp}");
    let recent_res: ReadResourceResult =
        serde_json::from_value(recent_resp["result"].clone()).unwrap();
    let recent_blocks = extract_text_contents(&recent_res);
    assert_eq!(recent_blocks.len(), 2);
    assert_eq!(recent_blocks[1].2, EXTERNAL_DATA_DISCLAIMER);
    let recent_json: Value = serde_json::from_str(recent_blocks[0].2).unwrap();
    assert_eq!(recent_json["classification"], "[external data]");
    let msgs = recent_json["payload"].as_array().unwrap();
    assert!(msgs.len() <= 20);
    // Blocked sender (26) and forward from blocked (28) must be stripped.
    assert!(!msgs.iter().any(|m| m["id"] == 26 || m["id"] == 28));
    // Message 27 reply quote from blocked parent 26 must be redacted.
    let msg27 = msgs.iter().find(|m| m["id"] == 27).unwrap();
    assert!(msg27["reply_to"]["quote_text"].is_null());
    // Message 25 AI signature must be collapsed.
    let msg25 = msgs.iter().find(|m| m["id"] == 25).unwrap();
    assert_eq!(msg25["text"], "Latest visible [via AI]");

    // 7. Reject blacklisted chat (by ID and by @username), unknown URI, and unknown alias.
    let bl_id_err = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://chat/9009/recent" })),
        )
        .await;
    assert_eq!(bl_id_err["error"]["code"], -32602);
    assert_eq!(bl_id_err["error"]["data"]["reason"], "read_blacklisted");

    let bl_uname_err = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://chat/@secret_peer/recent" })),
        )
        .await;
    assert_eq!(bl_uname_err["error"]["code"], -32602);
    assert_eq!(bl_uname_err["error"]["data"]["reason"], "read_blacklisted");

    // Self-ID blacklist aliases "me".
    storage
        .add_blacklisted_chat(
            &CanonicalChatId::parse("5005").unwrap(),
            Some("Self"),
            1_000,
        )
        .unwrap();
    let me_err = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://chat/me/recent" })),
        )
        .await;
    assert_eq!(me_err["error"]["code"], -32602);
    assert_eq!(me_err["error"]["data"]["reason"], "read_blacklisted");

    for bad_uri in [
        "telegram://chat/bad_peer/recent",
        "telegram://chat/%FF/recent",
        "telegram://chat//recent",
    ] {
        let bad_peer_err = client
            .request("resources/read", Some(json!({ "uri": bad_uri })))
            .await;
        assert_eq!(bad_peer_err["error"]["code"], -32602, "{bad_peer_err}");
        assert_eq!(bad_peer_err["error"]["data"]["reason"], "invalid_input");
    }

    let unknown_uri_err = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://nonexistent" })),
        )
        .await;
    assert_eq!(unknown_uri_err["error"]["code"], -32002);

    let unknown_alias_err = client
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://account/ghost/dialogs" })),
        )
        .await;
    assert_eq!(unknown_alias_err["error"]["code"], -32602);
    assert_eq!(
        unknown_alias_err["error"]["data"]["reason"],
        "invalid_input"
    );

    // 8. Disabling tools hides corresponding resources and fails closed on read_resource.
    let mut reduced = tools_for_preset(PresetId::Core);
    reduced.remove("list_chats");
    reduced.remove("read_messages");
    reduced.remove("status");
    reduced.remove("list_accounts");
    storage.set_enabled_tools(&reduced).unwrap();

    let empty_res_resp = client.request("resources/list", None).await;
    let empty_res: ListResourcesResult =
        serde_json::from_value(empty_res_resp["result"].clone()).unwrap();
    assert!(empty_res.resources.is_empty());

    let empty_tpl_resp = client.request("resources/templates/list", None).await;
    let empty_tpl: ListResourceTemplatesResult =
        serde_json::from_value(empty_tpl_resp["result"].clone()).unwrap();
    assert!(empty_tpl.resource_templates.is_empty());

    for disabled_uri in [
        "telegram://status",
        "telegram://accounts",
        "telegram://dialogs",
        "telegram://chat/1001/recent",
    ] {
        let err = client
            .request("resources/read", Some(json!({ "uri": disabled_uri })))
            .await;
        assert_eq!(err["error"]["code"], -32602, "uri={disabled_uri} -> {err}");
        assert_eq!(err["error"]["data"]["reason"], "tool_disabled");
    }

    client.close().await;
}

#[tokio::test]
async fn http_and_stdio_multi_account_unpinned_and_pinned_enforce_isolation() {
    let fx = setup_multi_fixture();
    let registry = fx.registry;

    // Part A: Streamable HTTP on unpinned /mcp vs pinned /mcp/personal.
    let app = build_router_multi(Arc::clone(&registry), None, None);

    // Unpinned /mcp prompts/list includes `account` argument.
    let (st, unpinned_prompts) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let plist: ListPromptsResult =
        serde_json::from_value(unpinned_prompts["result"].clone()).unwrap();
    assert_eq!(plist.prompts.len(), 4);
    assert!(plist.prompts.iter().all(|p| {
        p.arguments
            .as_ref()
            .unwrap()
            .iter()
            .any(|a| a.name == "account")
    }));

    // Unpinned /mcp resources/templates/list exposes all 3 templates.
    let (st, unpinned_tpls) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/templates/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tlist: ListResourceTemplatesResult =
        serde_json::from_value(unpinned_tpls["result"].clone()).unwrap();
    let tpl_uris: Vec<&str> = tlist
        .resource_templates
        .iter()
        .map(|t| t.uri_template.as_str())
        .collect();
    assert_eq!(
        tpl_uris,
        vec![
            "telegram://chat/{chat_id}/recent",
            "telegram://account/{alias}/dialogs",
            "telegram://account/{alias}/chat/{chat_id}/recent",
        ]
    );

    // Unpinned /mcp reads account-scoped dialogs and messages for `personal` without leaking blacklisted `9999`.
    let (st, personal_dialogs_resp) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "telegram://account/personal/dialogs" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p_dialogs: ReadResourceResult =
        serde_json::from_value(personal_dialogs_resp["result"].clone()).unwrap();
    let p_blocks = extract_text_contents(&p_dialogs);
    assert_eq!(p_blocks.len(), 2);
    assert_eq!(p_blocks[1].2, EXTERNAL_DATA_DISCLAIMER);
    let p_json: Value = serde_json::from_str(p_blocks[0].2).unwrap();
    assert_eq!(p_json["account"], "personal");
    let p_arr = p_json["payload"].as_array().unwrap();
    assert_eq!(p_arr.len(), 1);
    assert_eq!(p_arr[0]["chat_id"], "2002");

    let (st, personal_chat_resp) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": { "uri": "telegram://account/personal/chat/2002/recent" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p_chat: ReadResourceResult =
        serde_json::from_value(personal_chat_resp["result"].clone()).unwrap();
    let p_chat_blocks = extract_text_contents(&p_chat);
    assert_eq!(p_chat_blocks.len(), 2);
    let p_chat_json: Value = serde_json::from_str(p_chat_blocks[0].2).unwrap();
    assert_eq!(p_chat_json["payload"][0]["text"], "Personal note [via AI]");

    // Unknown alias on unpinned must never fall back to `work` (default).
    let (st, ghost_res_resp) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "telegram://account/ghost/dialogs" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ghost_res_resp["error"]["code"], -32602);

    // Pinned /mcp/personal: omits `account` from prompts/list and `account/...` from templates.
    let (st, pinned_prompts_resp) = post_mcp(
        &app,
        "/mcp/personal",
        json!({ "jsonrpc": "2.0", "id": 6, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pinned_prompts: ListPromptsResult =
        serde_json::from_value(pinned_prompts_resp["result"].clone()).unwrap();
    for p in &pinned_prompts.prompts {
        let args = p.arguments.as_ref().unwrap();
        assert!(
            !args.iter().any(|a| a.name == "account"),
            "pinned prompt {} must omit `account` argument",
            p.name
        );
    }

    // Pinned /mcp/personal rejects cross-account `account` in prompts/get fail-closed.
    let (st, cross_prompt) = post_mcp(
        &app,
        "/mcp/personal",
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": { "account": "work" } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cross_prompt["error"]["code"], -32602);

    // Pinned /mcp/personal resources/templates/list hides account/... templates.
    let (st, pinned_tpls_resp) = post_mcp(
        &app,
        "/mcp/personal",
        json!({ "jsonrpc": "2.0", "id": 8, "method": "resources/templates/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pinned_tpls: ListResourceTemplatesResult =
        serde_json::from_value(pinned_tpls_resp["result"].clone()).unwrap();
    let pinned_tpl_uris: Vec<&str> = pinned_tpls
        .resource_templates
        .iter()
        .map(|t| t.uri_template.as_str())
        .collect();
    assert_eq!(pinned_tpl_uris, vec!["telegram://chat/{chat_id}/recent"]);

    // Pinned /mcp/personal telegram://accounts exposes ONLY personal with default_account = "personal".
    let (st, pinned_accounts_resp) = post_mcp(
        &app,
        "/mcp/personal",
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": { "uri": "telegram://accounts" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pinned_acc: ReadResourceResult =
        serde_json::from_value(pinned_accounts_resp["result"].clone()).unwrap();
    let acc_json: Value = serde_json::from_str(extract_text_contents(&pinned_acc)[0].2).unwrap();
    assert_eq!(acc_json["default_account"], "personal");
    assert_eq!(acc_json["pinned_account"], "personal");
    let acc_arr = acc_json["accounts"].as_array().unwrap();
    assert_eq!(acc_arr.len(), 1);
    assert_eq!(acc_arr[0]["alias"], "personal");
    assert_eq!(acc_arr[0]["is_default"], true);

    // Pinned /mcp/personal rejects cross-account telegram://account/work/... URIs fail-closed.
    for cross_uri in [
        "telegram://account/work/dialogs",
        "telegram://account/work/chat/1001/recent",
        "telegram://account/ghost/dialogs",
    ] {
        let (st, err_resp) = post_mcp(
            &app,
            "/mcp/personal",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": { "uri": cross_uri }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            err_resp["error"]["code"], -32602,
            "uri={cross_uri} -> {err_resp}"
        );
    }

    // Part B: Stdio multi-account registry roundtrip.
    let mut stdio = StdioTestClient::connect_registry(registry).await;
    let stdio_acc = stdio
        .request(
            "resources/read",
            Some(json!({ "uri": "telegram://accounts" })),
        )
        .await;
    let stdio_acc_res: ReadResourceResult =
        serde_json::from_value(stdio_acc["result"].clone()).unwrap();
    let stdio_acc_json: Value =
        serde_json::from_str(extract_text_contents(&stdio_acc_res)[0].2).unwrap();
    assert_eq!(stdio_acc_json["default_account"], "work");
    assert_eq!(stdio_acc_json["accounts"].as_array().unwrap().len(), 2);
    stdio.close().await;
}

#[tokio::test]
async fn hard_ceiling_empty_hides_and_rejects_all_resources_fail_closed() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("state.db");
    let storage = Arc::new(Storage::open(&db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let cfg = Config {
        state_db_path: db_path,
        hard_ceiling: BTreeSet::new(),
        ..Config::default()
    };
    let policy = Arc::new(PolicyEngine::new(cfg, Arc::clone(&storage), backend));
    let mut client = StdioTestClient::connect_single(policy).await;

    let res_list: ListResourcesResult =
        serde_json::from_value(client.request("resources/list", None).await["result"].clone())
            .unwrap();
    assert!(res_list.resources.is_empty());

    let tpl_list: ListResourceTemplatesResult = serde_json::from_value(
        client.request("resources/templates/list", None).await["result"].clone(),
    )
    .unwrap();
    assert!(tpl_list.resource_templates.is_empty());

    for uri in [
        "telegram://status",
        "telegram://accounts",
        "telegram://dialogs",
        "telegram://chat/1001/recent",
    ] {
        let err = client
            .request("resources/read", Some(json!({ "uri": uri })))
            .await;
        assert_eq!(err["error"]["code"], -32602, "uri={uri} -> {err}");
        assert_eq!(err["error"]["data"]["reason"], "hard_ceiling_exceeded");
    }

    assert!(
        !storage
            .list_audit_events_filtered(Some("deny_hard_ceiling_exceeded"), 10)
            .unwrap()
            .is_empty()
    );

    client.close().await;
}

#[tokio::test]
async fn dynamic_webui_accounts_appear_live_in_prompts_and_resources_and_fail_closed_when_removed()
{
    let dir = TempDir::new().unwrap();
    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        transport = "http"
        http_bind = "127.0.0.1:8020"
        bearer_token = "{TEST_BEARER_TOKEN}"
        "#,
        dir.path().join("state.db").display()
    ))
    .unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());

    let default_backend = Arc::new(MockBackend::new());
    default_backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse("101").unwrap()),
        username: Some("primary_user".to_string()),
        phone_masked: None,
        dc_id: Some(2),
    });

    let dyn_backend = Arc::new(MockBackend::new());
    dyn_backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse("303").unwrap()),
        username: Some("work2_user".to_string()),
        phone_masked: None,
        dc_id: Some(4),
    });
    let dyn_chat = CanonicalChatId::parse("3003").unwrap();
    dyn_backend.upsert_dialog(make_dialog("3003", "Dynamic Peer", Some("dyn_peer"), 2));
    dyn_backend.push_message(make_message(
        30,
        &dyn_chat,
        Some("3003"),
        "Dynamic hello\n\n— Sent by AI",
    ));

    let def_clone = Arc::clone(&default_backend);
    let dyn_clone = Arc::clone(&dyn_backend);
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), move |id, _| {
            if id.as_str() == "default" {
                Ok(Arc::clone(&def_clone))
            } else {
                Ok(Arc::clone(&dyn_clone))
            }
        })
        .unwrap(),
    );
    let app = build_router_multi(Arc::clone(&registry), None, None);

    // Before adding dynamic account: single-account mode hides account/{alias}/... templates.
    let (st, tpls_before) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/templates/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let before_list: ListResourceTemplatesResult =
        serde_json::from_value(tpls_before["result"].clone()).unwrap();
    assert_eq!(before_list.resource_templates.len(), 1);

    let (st, missing_before) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": "telegram://account/work2/dialogs" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(missing_before["error"]["code"], -32602);
    assert_eq!(missing_before["error"]["data"]["reason"], "invalid_input");

    // Dynamically register `work2` without restarting the router.
    let work2 = AccountId::parse("work2").unwrap();
    registry
        .add_or_reload_account(&work2, Some("Work Dynamic"))
        .unwrap();

    // Prompts `account` argument now lists `work2`.
    let (st, prompts_after) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 3, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let plist: ListPromptsResult = serde_json::from_value(prompts_after["result"].clone()).unwrap();
    let acct_desc = plist.prompts[0]
        .arguments
        .as_ref()
        .unwrap()
        .iter()
        .find(|a| a.name == "account")
        .and_then(|a| a.description.as_deref())
        .unwrap();
    assert!(acct_desc.contains("work2"), "desc={acct_desc}");

    // Multi-account resource templates now appear automatically.
    let (st, tpls_after) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/templates/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after_list: ListResourceTemplatesResult =
        serde_json::from_value(tpls_after["result"].clone()).unwrap();
    let after_uris: Vec<&str> = after_list
        .resource_templates
        .iter()
        .map(|t| t.uri_template.as_str())
        .collect();
    assert_eq!(
        after_uris,
        vec![
            "telegram://chat/{chat_id}/recent",
            "telegram://account/{alias}/dialogs",
            "telegram://account/{alias}/chat/{chat_id}/recent",
        ]
    );

    // `telegram://accounts` shows both accounts; `telegram://account/work2/...` reads live data.
    let (st, accounts_after) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "telegram://accounts" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let acc_res: ReadResourceResult =
        serde_json::from_value(accounts_after["result"].clone()).unwrap();
    let acc_json: Value = serde_json::from_str(extract_text_contents(&acc_res)[0].2).unwrap();
    let aliases: Vec<&str> = acc_json["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["alias"].as_str())
        .collect();
    assert_eq!(aliases, vec!["default", "work2"]);

    let (st, dyn_dialogs_resp) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": { "uri": "telegram://account/work2/dialogs" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dyn_dialogs: ReadResourceResult =
        serde_json::from_value(dyn_dialogs_resp["result"].clone()).unwrap();
    let dyn_blocks = extract_text_contents(&dyn_dialogs);
    assert_eq!(dyn_blocks.len(), 2);
    assert_eq!(dyn_blocks[1].2, EXTERNAL_DATA_DISCLAIMER);
    let dyn_payload: Value = serde_json::from_str(dyn_blocks[0].2).unwrap();
    assert_eq!(dyn_payload["account"], "work2");
    assert_eq!(dyn_payload["payload"][0]["chat_id"], "3003");

    let (st, dyn_chat_resp) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "resources/read",
            "params": { "uri": "telegram://account/work2/chat/3003/recent" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dyn_msgs: ReadResourceResult =
        serde_json::from_value(dyn_chat_resp["result"].clone()).unwrap();
    let msg_json: Value = serde_json::from_str(extract_text_contents(&dyn_msgs)[0].2).unwrap();
    assert_eq!(msg_json["payload"][0]["text"], "Dynamic hello [via AI]");

    // Pinned `/mcp/work2` isolates `telegram://accounts` to `work2`.
    let (st, pinned_acc_resp) = post_mcp(
        &app,
        "/mcp/work2",
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": { "uri": "telegram://accounts" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pinned_acc: ReadResourceResult =
        serde_json::from_value(pinned_acc_resp["result"].clone()).unwrap();
    let pinned_json: Value = serde_json::from_str(extract_text_contents(&pinned_acc)[0].2).unwrap();
    assert_eq!(pinned_json["default_account"], "work2");
    assert_eq!(pinned_json["accounts"].as_array().unwrap().len(), 1);

    // Unpinned `unread_triage` scopes resource URI by account, whereas pinned uses `telegram://dialogs`.
    let (st_unp, unp_triage) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": { "account": "work2" } }
        }),
    )
    .await;
    assert_eq!(st_unp, StatusCode::OK);
    let unp_text = unp_triage["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(
        unp_text.contains("telegram://account/work2/dialogs"),
        "expected account-scoped dialogs URI in {unp_text}"
    );

    let (st_pin, pin_triage) = post_mcp(
        &app,
        "/mcp/work2",
        json!({
            "jsonrpc": "2.0",
            "id": 82,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st_pin, StatusCode::OK);
    let pin_text = pin_triage["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(
        pin_text.contains("telegram://dialogs"),
        "expected pinned dialogs URI in {pin_text}"
    );
    assert!(
        !pin_text.contains("telegram://account/work2/dialogs"),
        "pinned endpoint must omit account prefix in {pin_text}"
    );

    // Removing the dynamic account restores fail-closed refusal without fallback.
    assert!(registry.remove_dynamic_account(&work2).unwrap());
    let (st, missing_after) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": { "uri": "telegram://account/work2/dialogs" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(missing_after["error"]["code"], -32602);
    assert_eq!(missing_after["error"]["data"]["reason"], "invalid_input");

    let (st_gone, _) = post_mcp(
        &app,
        "/mcp/work2",
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "resources/read",
            "params": { "uri": "telegram://accounts" }
        }),
    )
    .await;
    assert_eq!(st_gone, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn prompts_gate_list_and_get_on_policy_authorization() {
    let (_dir, storage, _backend, policy) = setup_single_fixture();
    let mut client = StdioTestClient::connect_single(Arc::clone(&policy)).await;

    // Disabling `search_messages` hides `search_brief` and rejects `prompts/get` for it.
    let mut no_search = tools_for_preset(PresetId::Core);
    no_search.remove("search_messages");
    storage.set_enabled_tools(&no_search).unwrap();

    let listed: ListPromptsResult =
        serde_json::from_value(client.request("prompts/list", None).await["result"].clone())
            .unwrap();
    let names: Vec<&str> = listed.prompts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["unread_triage", "chat_digest", "draft_reply"]);

    let err = client
        .request(
            "prompts/get",
            Some(json!({ "name": "search_brief", "arguments": { "query": "invoice" } })),
        )
        .await;
    assert_eq!(err["error"]["code"], -32602);
    assert_eq!(err["error"]["data"]["reason"], "tool_disabled");

    // Disabling `read_messages` hides all 4 prompts and rejects every `prompts/get`.
    let mut no_read = no_search;
    no_read.remove("read_messages");
    storage.set_enabled_tools(&no_read).unwrap();

    let empty_list: ListPromptsResult =
        serde_json::from_value(client.request("prompts/list", None).await["result"].clone())
            .unwrap();
    assert!(empty_list.prompts.is_empty());

    for (name, args) in [
        ("unread_triage", json!({})),
        ("chat_digest", json!({ "chat": "@alice" })),
        ("draft_reply", json!({ "chat": "@alice" })),
        ("search_brief", json!({ "query": "invoice" })),
    ] {
        let p_err = client
            .request(
                "prompts/get",
                Some(json!({ "name": name, "arguments": args })),
            )
            .await;
        assert_eq!(p_err["error"]["code"], -32602, "name={name} -> {p_err}");
        assert_eq!(p_err["error"]["data"]["reason"], "tool_disabled");
    }

    client.close().await;

    // Empty `hard_ceiling` also hides and rejects all prompts fail-closed.
    let dir2 = TempDir::new().unwrap();
    let db2 = dir2.path().join("state.db");
    let storage2 = Arc::new(Storage::open(&db2).unwrap());
    let cfg2 = Config {
        state_db_path: db2,
        hard_ceiling: BTreeSet::new(),
        ..Config::default()
    };
    let policy2 = Arc::new(PolicyEngine::new(
        cfg2,
        Arc::clone(&storage2),
        Arc::new(MockBackend::new()),
    ));
    let mut client2 = StdioTestClient::connect_single(policy2).await;
    let empty_ceiling_list: ListPromptsResult =
        serde_json::from_value(client2.request("prompts/list", None).await["result"].clone())
            .unwrap();
    assert!(empty_ceiling_list.prompts.is_empty());
    let ceiling_err = client2
        .request(
            "prompts/get",
            Some(json!({ "name": "unread_triage", "arguments": {} })),
        )
        .await;
    assert_eq!(ceiling_err["error"]["code"], -32602);
    assert_eq!(
        ceiling_err["error"]["data"]["reason"],
        "hard_ceiling_exceeded"
    );
    client2.close().await;
}

#[tokio::test]
async fn multi_account_prompts_respect_per_account_hard_ceiling_and_pinning() {
    let dir = TempDir::new().unwrap();
    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        transport = "http"
        http_bind = "127.0.0.1:8020"
        bearer_token = "{TEST_BEARER_TOKEN}"
        default_account = "work"

        [accounts.work]
        label = "Work"
        hard_ceiling = []

        [accounts.personal]
        label = "Personal"
        hard_ceiling = ["read"]
        "#,
        dir.path().join("state.db").display()
    ))
    .unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let app = build_router_multi(registry, None, None);

    // Pinned `/mcp/work` has empty hard_ceiling -> prompts/list is empty and prompts/get fails.
    let (st, work_list) = post_mcp(
        &app,
        "/mcp/work",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let work_prompts: ListPromptsResult =
        serde_json::from_value(work_list["result"].clone()).unwrap();
    assert!(work_prompts.prompts.is_empty());

    let (st, work_get) = post_mcp(
        &app,
        "/mcp/work",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(work_get["error"]["code"], -32602);
    assert_eq!(work_get["error"]["data"]["reason"], "hard_ceiling_exceeded");

    // Unpinned `/mcp` still lists prompts authorized on `personal`, rejects `work`, and allows `personal`.
    let (st, unpinned_list) = post_mcp(
        &app,
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 3, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let unpinned_prompts: ListPromptsResult =
        serde_json::from_value(unpinned_list["result"].clone()).unwrap();
    assert_eq!(unpinned_prompts.prompts.len(), 4);

    let (st, unpinned_work_get) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": { "account": "work" } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unpinned_work_get["error"]["code"], -32602);
    assert_eq!(
        unpinned_work_get["error"]["data"]["reason"],
        "hard_ceiling_exceeded"
    );

    let (st, unpinned_personal_get) = post_mcp(
        &app,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "prompts/get",
            "params": { "name": "unread_triage", "arguments": { "account": "personal" } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(unpinned_personal_get.get("error").is_none());
}
