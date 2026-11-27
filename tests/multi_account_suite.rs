use std::collections::{BTreeSet, HashMap};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use jsonwebtoken::jwk::JwkSet;
use rmcp::ServerHandler as _;
use rmcp::model::{CallToolResult, ListToolsResult};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::mock::MockBackend;
use gramcp::cli::{ChatsAction, run_chats_action, run_doctor_all, run_doctor_for_account};
use gramcp::config::{Config, WhitelistMode};
use gramcp::mcp::build_router_multi;
use gramcp::mcp::server::GramcpServer;
use gramcp::mcp::stdio::serve_io_registry;
use gramcp::settings::{JwksProvider, router_with_registry_and_jwks};
use gramcp::storage::Storage;
use gramcp::tools;
use gramcp::types::{
    AccountId, AuditEvent, BackendStatus, CanonicalChatId, Dialog, GLOBAL_ACCOUNT_ID, Message,
    PeerKind, PinnedChat, PresetId, SecurityReason, ToolTier,
};

fn seed_text_message(backend: &MockBackend, chat: &CanonicalChatId, id: i64) {
    backend.push_message(Message {
        id,
        chat_id: chat.clone(),
        sender_id: Some(chat.clone()),
        sender_name: None,
        via_bot_id: None,
        via_business_bot_id: None,
        saved_peer_id: None,
        date_ts: 1_700_000_000 + id,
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
}

const TEST_BEARER_TOKEN: &str = "multi-account-test-bearer-token-0123456789";

struct EmptyJwksProvider;

#[async_trait]
impl JwksProvider for EmptyJwksProvider {
    async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
        Ok(JwkSet { keys: Vec::new() })
    }
}

struct McpDuplexClient {
    reader: BufReader<DuplexStream>,
    writer: DuplexStream,
    next_id: i64,
    handle: JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl McpDuplexClient {
    async fn connect(registry: Arc<AccountRegistry<MockBackend>>) -> Self {
        let (client_read, server_write) = tokio::io::duplex(256 * 1024);
        let (server_read, mut client_write) = tokio::io::duplex(256 * 1024);
        let handle =
            tokio::spawn(
                async move { serve_io_registry(registry, server_read, server_write).await },
            );

        let mut reader = BufReader::new(client_read);
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "multi-account-test", "version": "1.0" }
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
            "MCP initialize failed: {init_resp}"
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

    async fn list_tools(&mut self) -> ListToolsResult {
        let resp = self.request("tools/list", None).await;
        assert!(resp.get("error").is_none(), "tools/list failed: {resp}");
        serde_json::from_value(resp["result"].clone()).expect("deserialize ListToolsResult")
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> CallToolResult {
        let resp = self
            .request(
                "tools/call",
                Some(json!({ "name": name, "arguments": arguments })),
            )
            .await;
        assert!(
            resp.get("error").is_none(),
            "JSON-RPC tools/call must not return protocol error for '{name}': {resp}"
        );
        serde_json::from_value(resp["result"].clone()).expect("deserialize CallToolResult")
    }

    async fn close(self) {
        drop(self.writer);
        let res = self.handle.await.unwrap();
        assert!(res.is_ok(), "MCP server task exited with error: {res:?}");
    }
}

fn make_dialog(id: &str, title: &str, username: Option<&str>) -> Dialog {
    Dialog {
        chat_id: CanonicalChatId::parse(id).unwrap(),
        kind: PeerKind::User,
        title: title.to_string(),
        username: username.map(str::to_string),
        unread_count: 1,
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
        sender_name: Some("Tester".to_string()),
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

fn build_registry_from_toml(
    root: &Path,
    toml_body: &str,
    backends: HashMap<String, Arc<MockBackend>>,
) -> (Arc<Storage>, Arc<AccountRegistry<MockBackend>>) {
    let mut cfg = Config::from_toml_str(toml_body).unwrap();
    cfg.state_db_path = root.join("state/state.db");
    if cfg.outbox_dir == Path::new("data/outbox") {
        cfg.outbox_dir = root.join("outbox");
    }
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(
            cfg,
            Arc::clone(&storage),
            move |id, acct_cfg| {
                std::fs::create_dir_all(&acct_cfg.outbox_dir).unwrap();
                if let Some(ref inbox) = acct_cfg.inbox_dir {
                    std::fs::create_dir_all(inbox).unwrap();
                }
                Ok(backends
                    .get(id.as_str())
                    .cloned()
                    .unwrap_or_else(|| Arc::new(MockBackend::new())))
            },
        )
        .unwrap(),
    );
    (storage, registry)
}

fn assert_tool_error_reason(res: &CallToolResult, expected_reason: &str) {
    assert_eq!(res.is_error, Some(true), "expected is_error=true: {res:?}");
    let reason = res
        .meta
        .as_ref()
        .and_then(|m| m.0.get("reason"))
        .and_then(Value::as_str);
    assert_eq!(
        reason,
        Some(expected_reason),
        "expected _meta.reason={expected_reason}: {res:?}"
    );
}

fn result_json(res: &CallToolResult) -> Value {
    assert_ne!(res.is_error, Some(true), "unexpected tool error: {res:?}");
    if let Some(ref sc) = res.structured_content {
        return sc.clone();
    }
    let text = res
        .content
        .first()
        .and_then(|c| c.as_text())
        .expect("expected text content");
    serde_json::from_str(&text.text).expect("valid JSON text content")
}

async fn post_mcp(
    app: &Router,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, "127.0.0.1:8020")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(tok) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn response_json(res: axum::response::Response) -> (StatusCode, Value) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

fn same_origin_json_req(
    method: &str,
    uri: &str,
    body: Value,
    cookie: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost:8020")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn extract_session_cookie(res: &axum::response::Response) -> Option<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let pair = raw.split(';').next()?.trim();
            if pair.starts_with("gramcp_session=") && !pair.ends_with('=') {
                Some(pair.to_string())
            } else {
                None
            }
        })
}

fn set_status(backend: &MockBackend, user_id: &str, username: &str, dc_id: i32) {
    backend.set_status(BackendStatus {
        connected: true,
        user_id: Some(CanonicalChatId::parse(user_id).unwrap()),
        username: Some(username.to_string()),
        phone_masked: None,
        dc_id: Some(dc_id),
    });
}

#[tokio::test]
async fn legacy_single_account_config_resolves_to_default_and_omits_account_param() {
    let dir = tempdir().unwrap();
    let cfg = Config::from_toml_str(
        r#"
        whitelist_mode = "strict"

        [telegram]
        session_db_path = "data/legacy.db"
        "#,
    )
    .unwrap();

    let resolved = cfg.resolve_accounts().unwrap();
    assert_eq!(resolved.default_account.as_str(), "default");
    assert_eq!(resolved.accounts.len(), 1);
    assert_eq!(resolved.accounts[0].id.as_str(), "default");
    assert_eq!(resolved.accounts[0].display_name, "default");
    assert!(resolved.accounts[0].is_default);
    assert_eq!(
        resolved.accounts[0].config.telegram.session_db_path,
        PathBuf::from("data/legacy.db")
    );

    let (_, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        whitelist_mode = "strict"
        "#,
        HashMap::new(),
    );
    assert!(!registry.is_multi_account());
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.default_account().as_str(), "default");

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;
    let listed = client.list_tools().await;
    for tool in &listed.tools {
        let has_account_prop = tool
            .input_schema
            .get("properties")
            .and_then(|p| p.get("account"))
            .is_some();
        assert!(
            !has_account_prop,
            "single-account mode must omit 'account' property on tool '{}'",
            tool.name
        );
    }
    client.close().await;
}

#[test]
fn multi_account_config_inherits_and_overrides_all_per_account_fields() {
    let toml = r#"
        default_account = "work"
        hard_ceiling = ["read", "send"]
        whitelist_mode = "strict"
        outbox_dir = "data/root_outbox"
        inbox_dir = "data/root_inbox"
        media_max_bytes = 4194304
        safe_delete_only = true
        safe_delete_window_mins = 45

        [rate_limit]
        global_per_hour = 80
        per_chat_per_hour = 25

        [signature]
        enabled = true
        text = "\n\n-- Root Sig"
        opt_out_token = "[root_nosig]"
        collapse_label = "[root_ai]"

        [telegram]
        api_id = 100100
        api_hash = "root_api_hash"
        session_db_path = "data/sessions/session.db"

        [accounts.inherited]
        label = "Inherited Account"

        [accounts.work]
        label = "Work Override"
        api_id = 200200
        api_hash = "work_api_hash"
        hard_ceiling = ["read", "organize", "send", "destructive"]
        whitelist_mode = "off"
        outbox_dir = "data/work_outbox"
        inbox_dir = "data/work_inbox"
        media_max_bytes = 8192
        safe_delete_only = false
        safe_delete_window_mins = 12

        [accounts.work.rate_limit]
        global_per_hour = 10
        per_chat_per_hour = 3

        [accounts.work.signature]
        enabled = false
        text = ""
        opt_out_token = ""
        collapse_label = "[bot]"
    "#;

    let cfg = Config::from_toml_str(toml).unwrap();
    let resolved = cfg.resolve_accounts().unwrap();
    assert_eq!(resolved.default_account.as_str(), "work");
    assert_eq!(resolved.accounts.len(), 2);

    let inherited = cfg.resolve_account(Some("inherited")).unwrap();
    assert!(!inherited.is_default);
    assert_eq!(inherited.display_name, "Inherited Account");
    assert_eq!(
        inherited.config.telegram.session_db_path,
        PathBuf::from("data/sessions/session_inherited.db")
    );
    assert_eq!(inherited.config.telegram.api_id, Some(100_100));
    assert_eq!(
        inherited.config.telegram.api_hash.as_deref(),
        Some("root_api_hash")
    );
    assert_eq!(
        inherited.config.hard_ceiling,
        [ToolTier::Read, ToolTier::Send].into_iter().collect()
    );
    assert_eq!(inherited.config.whitelist_mode, WhitelistMode::Strict);
    assert_eq!(
        inherited.config.outbox_dir,
        PathBuf::from("data/root_outbox")
    );
    assert_eq!(
        inherited.config.inbox_dir,
        Some(PathBuf::from("data/root_inbox"))
    );
    assert_eq!(inherited.config.media_max_bytes, 4_194_304);
    assert!(inherited.config.safe_delete_only);
    assert_eq!(inherited.config.safe_delete_window_mins, 45);
    assert_eq!(inherited.config.rate_limit.global_per_hour, 80);
    assert_eq!(inherited.config.rate_limit.per_chat_per_hour, 25);
    assert!(inherited.config.signature.enabled);
    assert_eq!(inherited.config.signature.text, "\n\n-- Root Sig");

    let work = cfg.resolve_account(None).unwrap();
    assert!(work.is_default);
    assert_eq!(work.display_name, "Work Override");
    assert_eq!(
        work.config.telegram.session_db_path,
        PathBuf::from("data/sessions/session_work.db")
    );
    assert_eq!(work.config.telegram.api_id, Some(200_200));
    assert_eq!(
        work.config.telegram.api_hash.as_deref(),
        Some("work_api_hash")
    );
    assert!(work.config.hard_ceiling.contains(&ToolTier::Destructive));
    assert!(!work.config.hard_ceiling.contains(&ToolTier::Account));
    assert_eq!(work.config.whitelist_mode, WhitelistMode::Off);
    assert_eq!(work.config.outbox_dir, PathBuf::from("data/work_outbox"));
    assert_eq!(
        work.config.inbox_dir,
        Some(PathBuf::from("data/work_inbox"))
    );
    assert_eq!(work.config.media_max_bytes, 8192);
    assert!(!work.config.safe_delete_only);
    assert_eq!(work.config.safe_delete_window_mins, 12);
    assert_eq!(work.config.rate_limit.global_per_hour, 10);
    assert_eq!(work.config.rate_limit.per_chat_per_hour, 3);
    assert!(!work.config.signature.enabled);
    assert_eq!(work.config.signature.collapse_label, "[bot]");
}

#[test]
fn multi_account_config_fails_closed_on_invalid_defaults_aliases_and_duplicate_sessions() {
    // Two accounts without "default" alias and without default_account.
    let err = Config::from_toml_str(
        r#"
        [accounts.personal]
        [accounts.work]
        "#,
    )
    .unwrap_err();
    assert_eq!(err.reason, SecurityReason::InvalidInput);

    // Unknown default_account.
    let err = Config::from_toml_str(
        r#"
        default_account = "ghost"
        [accounts.work]
        "#,
    )
    .unwrap_err();
    assert_eq!(err.reason, SecurityReason::InvalidInput);

    // Invalid aliases.
    let too_long = "a".repeat(33);
    for bad_alias in [
        "../evil",
        "Upper",
        "",
        too_long.as_str(),
        "_leading",
        GLOBAL_ACCOUNT_ID,
    ] {
        let toml = format!("[accounts.\"{bad_alias}\"]\n");
        let err = Config::from_toml_str(&toml).unwrap_err();
        assert_eq!(
            err.reason,
            SecurityReason::InvalidInput,
            "alias '{bad_alias}' must be rejected fail-closed"
        );
    }

    // Duplicate lexical session_db_path across accounts.
    let dup_lexical = Config::from_toml_str(
        r#"
        default_account = "a"
        [accounts.a]
        session_db_path = "data/shared.db"
        [accounts.b]
        session_db_path = "data/./shared.db"
        "#,
    )
    .unwrap_err();
    assert_eq!(dup_lexical.reason, SecurityReason::InvalidInput);

    // Explicit path colliding with auto-derived session_<alias>.db.
    let dup_autoderived = Config::from_toml_str(
        r#"
        default_account = "work"
        [telegram]
        session_db_path = "data/session.db"
        [accounts.work]
        [accounts.other]
        session_db_path = "data/./session_work.db"
        "#,
    )
    .unwrap_err();
    assert_eq!(dup_autoderived.reason, SecurityReason::InvalidInput);
}

#[test]
fn sqlite_v1_to_v2_migration_preserves_rows_moves_session_epoch_globally_and_is_idempotent() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state/v1_legacy.db");
    std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();

    // Seed raw v1 SQLite database lacking `account_id` columns on all six tables.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE send_whitelist (
                 peer_id TEXT PRIMARY KEY,
                 pinned_username TEXT,
                 label TEXT,
                 added_at INTEGER NOT NULL
             );
             CREATE TABLE read_blacklist (
                 peer_id TEXT PRIMARY KEY,
                 label TEXT,
                 added_at INTEGER NOT NULL
             );
             CREATE TABLE rate_limits (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 bucket_key TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_rate_limits_bucket_ts ON rate_limits (bucket_key, created_at_ms);
             CREATE TABLE audit_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts_ms INTEGER NOT NULL,
                 event_type TEXT NOT NULL,
                 tool_name TEXT NOT NULL,
                 target_peer TEXT,
                 reason TEXT,
                 high_risk INTEGER NOT NULL,
                 details_json TEXT NOT NULL
             );
             CREATE INDEX idx_audit_log_event_type ON audit_log (event_type, id DESC);
             CREATE TABLE sent_messages (
                 chat_id TEXT NOT NULL,
                 message_id INTEGER NOT NULL,
                 sent_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (chat_id, message_id)
             );

             INSERT INTO settings (key, value, updated_at_ms)
                 VALUES ('sending_paused', 'true', 100),
                        ('enabled_tools', '[\"status\",\"read_messages\"]', 101),
                        ('settings_session_epoch', '7', 102);
             INSERT INTO send_whitelist (peer_id, pinned_username, label, added_at)
                 VALUES ('1001', 'alice', 'Alice', 200);
             INSERT INTO read_blacklist (peer_id, label, added_at)
                 VALUES ('9009', 'Secret', 300);
             INSERT INTO rate_limits (bucket_key, created_at_ms)
                 VALUES ('global', 400), ('chat:1001', 400);
             INSERT INTO sent_messages (chat_id, message_id, sent_at_ms)
                 VALUES ('1001', 55, 500);
             INSERT INTO audit_log (ts_ms, event_type, tool_name, target_peer, reason, high_risk, details_json)
                 VALUES (600, 'pre_send', 'send_message', '1001', NULL, 0, '{\"ok\":true}');",
        )
        .unwrap();
    }

    // First open triggers v1 -> v2 migration.
    {
        let storage = Storage::open(&db_path).unwrap();
        assert_eq!(storage.account_id().as_str(), "default");
        assert!(storage.is_sending_paused().unwrap());
        assert_eq!(
            storage.get_enabled_tools().unwrap(),
            Some(
                ["status", "read_messages"]
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            )
        );
        assert_eq!(storage.get_session_epoch().unwrap(), 7);

        let alice = CanonicalChatId::parse("1001").unwrap();
        let blocked = CanonicalChatId::parse("9009").unwrap();
        assert_eq!(
            storage
                .get_whitelisted_chat(&alice)
                .unwrap()
                .unwrap()
                .pinned_username
                .as_deref(),
            Some("alice")
        );
        assert!(storage.is_blacklisted(&blocked).unwrap());
        assert_eq!(
            storage.count_rate_limit_hits("global", 450, 100).unwrap(),
            1
        );
        assert_eq!(
            storage
                .count_rate_limit_hits("chat:1001", 450, 100)
                .unwrap(),
            1
        );
        assert!(
            storage
                .is_message_within_delete_window(&alice, 55, 550, 100)
                .unwrap()
        );
        let audits = storage.list_audit_events(10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].account_id, "default");

        // Any other account handle reads the shared global session epoch while seeing isolated tables.
        let work = storage.for_account(AccountId::parse("work").unwrap());
        let personal = storage.for_account(AccountId::parse("personal").unwrap());
        assert_eq!(work.get_session_epoch().unwrap(), 7);
        assert_eq!(personal.get_session_epoch().unwrap(), 7);
        assert!(!work.is_sending_paused().unwrap());
        assert!(work.get_whitelisted_chat(&alice).unwrap().is_none());
        assert!(!work.is_blacklisted(&blocked).unwrap());
    }

    // Verify PRAGMA user_version and exact migrated account_id scopes via raw SQLite inspection.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);

        let epoch_acct: String = conn
            .query_row(
                "SELECT account_id FROM settings WHERE key = 'settings_session_epoch'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(epoch_acct, GLOBAL_ACCOUNT_ID);

        for query in [
            "SELECT account_id FROM settings WHERE key = 'sending_paused'",
            "SELECT account_id FROM send_whitelist WHERE peer_id = '1001'",
            "SELECT account_id FROM read_blacklist WHERE peer_id = '9009'",
            "SELECT DISTINCT account_id FROM rate_limits",
            "SELECT account_id FROM sent_messages WHERE chat_id = '1001'",
            "SELECT account_id FROM audit_log",
        ] {
            let acct: String = conn.query_row(query, [], |r| r.get(0)).unwrap();
            assert_eq!(acct, "default", "unexpected account_id for query: {query}");
        }
    }

    // Second open must be completely idempotent.
    let reopened = Storage::open(&db_path).unwrap();
    assert_eq!(reopened.get_session_epoch().unwrap(), 7);
    assert!(reopened.is_sending_paused().unwrap());
    assert_eq!(reopened.list_whitelisted_chats().unwrap().len(), 1);
    assert_eq!(reopened.list_blacklisted_chats().unwrap().len(), 1);
    assert_eq!(reopened.list_audit_events(10).unwrap().len(), 1);
    assert_eq!(
        reopened
            .for_account(AccountId::parse("alt").unwrap())
            .get_session_epoch()
            .unwrap(),
        7
    );

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 7);
}

#[test]
fn storage_per_account_handles_isolate_all_account_tables_and_audit_scopes() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state/state.db");
    let root = Storage::open(&db_path).unwrap();
    let personal = root.for_account(AccountId::parse("personal").unwrap());
    let work = root.for_account(AccountId::parse("work").unwrap());

    // Settings isolation.
    let personal_tools: BTreeSet<String> = ["status", "read_messages"]
        .into_iter()
        .map(str::to_string)
        .collect();
    personal.set_enabled_tools(&personal_tools).unwrap();
    personal.set_sending_paused(true).unwrap();

    assert_eq!(personal.get_enabled_tools().unwrap(), Some(personal_tools));
    assert!(work.get_enabled_tools().unwrap().is_none());
    assert!(personal.is_sending_paused().unwrap());
    assert!(!work.is_sending_paused().unwrap());

    let p_sig = gramcp::config::SignatureConfig {
        enabled: true,
        text: "\n\n-- Personal".to_string(),
        opt_out_token: "[nosig]".to_string(),
        collapse_label: "[p]".to_string(),
    };
    personal.set_signature_override(&p_sig).unwrap();
    assert_eq!(personal.get_signature_override().unwrap(), Some(p_sig));
    assert!(work.get_signature_override().unwrap().is_none());

    // Whitelist, blacklist, and replace_chats isolation.
    let p1001 = CanonicalChatId::parse("1001").unwrap();
    let p1002 = CanonicalChatId::parse("1002").unwrap();
    let p9009 = CanonicalChatId::parse("9009").unwrap();

    personal
        .add_whitelisted_chat(
            &PinnedChat::new(p1001.clone())
                .with_username("@alice")
                .unwrap(),
            1_000,
        )
        .unwrap();
    personal
        .add_blacklisted_chat(&p9009, Some("Personal Blocked"), 1_000)
        .unwrap();

    work.replace_chats(
        &[PinnedChat::new(p1002.clone())
            .with_username("@bob")
            .unwrap()
            .with_label("Work Bob")],
        &[(p1001.clone(), Some("Blocked On Work".to_string()))],
        2_000,
    )
    .unwrap();

    assert_eq!(personal.list_whitelisted_chats().unwrap().len(), 1);
    assert!(personal.get_whitelisted_chat(&p1001).unwrap().is_some());
    assert!(personal.get_whitelisted_chat(&p1002).unwrap().is_none());
    assert!(personal.is_blacklisted(&p9009).unwrap());
    assert!(!personal.is_blacklisted(&p1001).unwrap());

    assert_eq!(work.list_whitelisted_chats().unwrap().len(), 1);
    assert!(work.get_whitelisted_chat(&p1002).unwrap().is_some());
    assert!(work.get_whitelisted_chat(&p1001).unwrap().is_none());
    assert!(work.is_blacklisted(&p1001).unwrap());
    assert!(!work.is_blacklisted(&p9009).unwrap());

    // Rate limit isolation.
    let p_res = personal
        .reserve_rate_limit(&p1001, 50_000, 60_000, 1, 1, 1)
        .unwrap();
    assert_eq!(
        personal
            .reserve_rate_limit(&p1001, 50_100, 60_000, 1, 1, 1)
            .unwrap_err()
            .reason,
        SecurityReason::RateLimitExceeded
    );
    let _w_res = work
        .reserve_rate_limit(&p1001, 50_100, 60_000, 1, 1, 1)
        .unwrap();
    assert_eq!(
        personal
            .count_rate_limit_hits("global", 50_200, 60_000)
            .unwrap(),
        1
    );
    assert_eq!(
        work.count_rate_limit_hits("global", 50_200, 60_000)
            .unwrap(),
        1
    );
    personal.rollback_rate_limit(&p_res).unwrap();
    assert_eq!(
        personal
            .count_rate_limit_hits("global", 50_300, 60_000)
            .unwrap(),
        0
    );
    assert_eq!(
        work.count_rate_limit_hits("global", 50_300, 60_000)
            .unwrap(),
        1
    );

    // Sent messages delete-window isolation.
    personal.record_sent_message(&p1001, 42, 70_000).unwrap();
    assert!(
        personal
            .is_message_within_delete_window(&p1001, 42, 75_000, 60_000)
            .unwrap()
    );
    assert!(
        !work
            .is_message_within_delete_window(&p1001, 42, 75_000, 60_000)
            .unwrap()
    );

    // Audit log isolation: account + __global__ vs strict vs all.
    personal
        .record_audit(&AuditEvent::new("pre_send", "send_message"))
        .unwrap();
    work.record_audit(&AuditEvent::new("pre_delete", "delete_messages"))
        .unwrap();
    root.record_global_audit(&AuditEvent::new("login_success", "settings_auth"))
        .unwrap();

    let personal_visible = personal.list_audit_events_filtered(None, 20).unwrap();
    assert_eq!(personal_visible.len(), 2);
    assert!(
        personal_visible
            .iter()
            .all(|r| r.account_id == "personal" || r.account_id == GLOBAL_ACCOUNT_ID)
    );
    assert!(!personal_visible.iter().any(|r| r.account_id == "work"));

    let work_visible = work.list_audit_events_filtered(None, 20).unwrap();
    assert_eq!(work_visible.len(), 2);
    assert!(
        work_visible
            .iter()
            .all(|r| r.account_id == "work" || r.account_id == GLOBAL_ACCOUNT_ID)
    );

    let work_strict = work.list_audit_events_strict(None, 20).unwrap();
    assert_eq!(work_strict.len(), 1);
    assert_eq!(work_strict[0].account_id, "work");

    let all_visible = root.list_all_audit_events_filtered(None, 20).unwrap();
    assert_eq!(all_visible.len(), 3);
    assert!(all_visible.iter().any(|r| r.account_id == "personal"));
    assert!(all_visible.iter().any(|r| r.account_id == "work"));
    assert!(
        all_visible
            .iter()
            .any(|r| r.account_id == GLOBAL_ACCOUNT_ID)
    );
}

#[tokio::test]
async fn mcp_tools_list_union_schema_and_list_accounts_metadata_are_accurate() {
    let dir = tempdir().unwrap();

    let personal_backend = Arc::new(MockBackend::new());
    set_status(&personal_backend, "202", "personal_tg", 4);
    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_tg", 2);

    let mut backends = HashMap::new();
    backends.insert("personal".to_string(), personal_backend);
    backends.insert("work".to_string(), work_backend);

    let (root_storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"

        [accounts.personal]
        label = "Personal Phone"
        hard_ceiling = ["read"]
        whitelist_mode = "strict"

        [accounts.work]
        label = "Work Desk"
        hard_ceiling = ["read", "organize", "send"]
        whitelist_mode = "off"
        "#,
        backends,
    );

    // `personal` runs the read-only preset. `get_web_preview` is Send tier, so it is enabled ONLY
    // on `work` (which keeps the default Send tools); `personal`'s read-only ceiling could never expose it.
    let personal_storage = root_storage.for_account(AccountId::parse("personal").unwrap());
    let personal_tools = tools::tools_for_preset(PresetId::ReadOnly);
    personal_storage.set_enabled_tools(&personal_tools).unwrap();

    let work_storage = root_storage.for_account(AccountId::parse("work").unwrap());
    let mut work_tools = tools::default_enabled_tools();
    work_tools.insert("get_web_preview".to_string());
    work_storage.set_enabled_tools(&work_tools).unwrap();
    work_storage.set_sending_paused(true).unwrap();

    // Direct GramcpServer::with_registry schema inspection mirrors serve_io_registry.
    let server = GramcpServer::with_registry(Arc::clone(&registry));
    assert!(server.get_tool("get_web_preview").is_some());
    assert!(server.get_tool("send_message").is_some());
    assert!(
        server
            .get_tool("list_accounts")
            .unwrap()
            .input_schema
            .get("properties")
            .and_then(|p| p.get("account"))
            .is_none()
    );

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;

    // 1. tools/list computes union across accounts and injects optional account selector except on list_accounts.
    let listed = client.list_tools().await;
    assert!(
        listed.tools.iter().any(|t| t.name == "get_web_preview"),
        "union must include get_web_preview enabled on work"
    );
    assert!(
        listed.tools.iter().any(|t| t.name == "send_message"),
        "union must include send_message enabled on work"
    );

    for tool in &listed.tools {
        assert_eq!(
            tool.input_schema
                .get("additionalProperties")
                .and_then(Value::as_bool),
            Some(false),
            "tool '{}' must preserve additionalProperties: false",
            tool.name
        );

        let account_prop = tool
            .input_schema
            .get("properties")
            .and_then(|p| p.get("account"));
        if tool.name == "list_accounts" {
            assert!(
                account_prop.is_none(),
                "list_accounts schema must NOT inject 'account'"
            );
        } else {
            let prop = account_prop.unwrap_or_else(|| {
                panic!("tool '{}' missing 'account' selector property", tool.name)
            });
            assert_eq!(prop["type"], json!(["string", "null"]));
        }
    }

    // 2. list_accounts returns full metadata, live MockBackend status, and zero [external data] wrapper.
    let la_res = client.call_tool("list_accounts", json!({})).await;
    assert_eq!(
        la_res.content.len(),
        1,
        "list_accounts must emit a single ContentBlock without external disclaimer"
    );
    let la_text = la_res.content[0].as_text().unwrap().text.as_str();
    assert!(!la_text.contains("[external data]"));

    let la_json = result_json(&la_res);
    assert_eq!(la_json["default_account"], "work");
    assert!(la_json["pinned_account"].is_null());
    let accounts = la_json["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 2);

    let p_entry = accounts.iter().find(|a| a["alias"] == "personal").unwrap();
    assert_eq!(p_entry["display_name"], "Personal Phone");
    assert_eq!(p_entry["is_default"], false);
    assert_eq!(p_entry["hard_ceiling"], json!(["read"]));
    assert_eq!(p_entry["whitelist_mode"], "strict");
    assert_eq!(p_entry["sending_paused"], false);
    assert_eq!(p_entry["enabled_tool_count"], personal_tools.len());
    assert_eq!(p_entry["telegram"]["connected"], true);
    assert_eq!(p_entry["telegram"]["user_id"], "202");
    assert_eq!(p_entry["telegram"]["username"], "personal_tg");
    assert_eq!(p_entry["telegram"]["dc_id"], 4);

    let w_entry = accounts.iter().find(|a| a["alias"] == "work").unwrap();
    assert_eq!(w_entry["display_name"], "Work Desk");
    assert_eq!(w_entry["is_default"], true);
    assert_eq!(w_entry["hard_ceiling"], json!(["read", "organize", "send"]));
    assert_eq!(w_entry["whitelist_mode"], "off");
    assert_eq!(w_entry["sending_paused"], true);
    assert_eq!(w_entry["telegram"]["connected"], true);
    assert_eq!(w_entry["telegram"]["user_id"], "101");
    assert_eq!(w_entry["telegram"]["username"], "work_tg");
    assert_eq!(w_entry["telegram"]["dc_id"], 2);

    // 3. list_accounts rejects unexpected arguments fail-closed.
    let bad_la = client
        .call_tool("list_accounts", json!({ "account": "work" }))
        .await;
    assert_tool_error_reason(&bad_la, "invalid_input");

    client.close().await;
}

#[tokio::test]
async fn mcp_stateless_routing_strips_account_selector_and_never_falls_back_on_bad_alias() {
    let dir = tempdir().unwrap();

    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_tg", 2);
    work_backend.upsert_dialog(make_dialog("1001", "Work Alice", Some("alice")));

    let personal_backend = Arc::new(MockBackend::new());
    set_status(&personal_backend, "202", "personal_tg", 4);
    personal_backend.upsert_dialog(make_dialog("2001", "Personal Bob", Some("bob")));

    let mut backends = HashMap::new();
    backends.insert("work".to_string(), Arc::clone(&work_backend));
    backends.insert("personal".to_string(), Arc::clone(&personal_backend));

    let (storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"
        whitelist_mode = "off"

        [accounts.work]
        label = "Work"

        [accounts.personal]
        label = "Personal"
        "#,
        backends,
    );

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;

    // Omitted account -> routes to default ("work").
    let omitted = result_json(&client.call_tool("status", json!({})).await);
    assert_eq!(omitted["account"], "work");
    assert_eq!(omitted["telegram"]["username"], "work_tg");

    // Explicit null account -> routes to default ("work") and strips "account" from EmptyInput / SendMessageInput.
    let null_status = result_json(&client.call_tool("status", json!({ "account": null })).await);
    assert_eq!(null_status["account"], "work");
    let null_send = result_json(
        &client
            .call_tool(
                "send_message",
                json!({ "account": null, "to": "1001", "text": "hello default" }),
            )
            .await,
    );
    assert_eq!(null_send["payload"]["chat_id"], "1001");
    assert_eq!(
        work_backend
            .messages_snapshot(&CanonicalChatId::parse("1001").unwrap())
            .len(),
        1
    );

    // Explicit account: "personal" routes to personal and cleanly strips "account" despite #[serde(deny_unknown_fields)].
    let personal_status = result_json(
        &client
            .call_tool("status", json!({ "account": "personal" }))
            .await,
    );
    assert_eq!(personal_status["account"], "personal");
    assert_eq!(personal_status["telegram"]["username"], "personal_tg");

    let personal_send = result_json(
        &client
            .call_tool(
                "send_message",
                json!({ "account": "personal", "to": "2001", "text": "hello personal" }),
            )
            .await,
    );
    assert_eq!(personal_send["payload"]["chat_id"], "2001");
    assert_eq!(
        personal_backend
            .messages_snapshot(&CanonicalChatId::parse("2001").unwrap())
            .len(),
        1
    );
    assert_eq!(
        work_backend
            .messages_snapshot(&CanonicalChatId::parse("2001").unwrap())
            .len(),
        0
    );

    // Unknown, invalid, or non-string account MUST fail closed with invalid_input and NEVER fall back to default.
    let before_work_msgs = work_backend
        .messages_snapshot(&CanonicalChatId::parse("1001").unwrap())
        .len();
    let before_work_audits = storage
        .for_account(AccountId::parse("work").unwrap())
        .list_audit_events_strict(None, 50)
        .unwrap()
        .len();

    for bad in [
        json!("ghost"),
        json!("../bad"),
        json!(GLOBAL_ACCOUNT_ID),
        json!("Upper"),
        json!(""),
        json!(123),
        json!(true),
    ] {
        let res = client
            .call_tool(
                "send_message",
                json!({ "account": bad, "to": "1001", "text": "must not fall back" }),
            )
            .await;
        assert_tool_error_reason(&res, "invalid_input");
    }

    assert_eq!(
        work_backend
            .messages_snapshot(&CanonicalChatId::parse("1001").unwrap())
            .len(),
        before_work_msgs,
        "invalid account aliases must never fall back to sending on default account"
    );
    assert_eq!(
        storage
            .for_account(AccountId::parse("work").unwrap())
            .list_audit_events_strict(None, 50)
            .unwrap()
            .len(),
        before_work_audits
    );

    client.close().await;
}

#[tokio::test]
async fn mcp_cross_account_hard_ceiling_blocks_personal_while_work_succeeds() {
    let dir = tempdir().unwrap();

    let personal_backend = Arc::new(MockBackend::new());
    personal_backend.upsert_dialog(make_dialog("1001", "Alice", Some("alice")));
    let work_backend = Arc::new(MockBackend::new());
    work_backend.upsert_dialog(make_dialog("1001", "Alice", Some("alice")));

    let mut backends = HashMap::new();
    backends.insert("personal".to_string(), Arc::clone(&personal_backend));
    backends.insert("work".to_string(), Arc::clone(&work_backend));

    let (_storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"
        whitelist_mode = "off"

        [accounts.personal]
        label = "Personal ReadOnly"
        hard_ceiling = ["read"]

        [accounts.work]
        label = "Work Sender"
        hard_ceiling = ["read", "organize", "send"]
        "#,
        backends,
    );

    let mut client = McpDuplexClient::connect(registry).await;

    let blocked = client
        .call_tool(
            "send_message",
            json!({ "account": "personal", "to": "1001", "text": "blocked by ceiling" }),
        )
        .await;
    assert_tool_error_reason(&blocked, "hard_ceiling_exceeded");
    assert!(
        personal_backend
            .messages_snapshot(&CanonicalChatId::parse("1001").unwrap())
            .is_empty()
    );

    let allowed = result_json(
        &client
            .call_tool(
                "send_message",
                json!({ "account": "work", "to": "1001", "text": "allowed on work" }),
            )
            .await,
    );
    assert_eq!(allowed["payload"]["chat_id"], "1001");
    assert_eq!(
        work_backend
            .messages_snapshot(&CanonicalChatId::parse("1001").unwrap())
            .len(),
        1
    );

    client.close().await;
}

#[tokio::test]
async fn mcp_cross_account_blacklist_whitelist_pause_ratelimit_signature_safedelete_and_concurrency()
 {
    let dir = tempdir().unwrap();
    let alice = CanonicalChatId::parse("1001").unwrap();
    let secret = CanonicalChatId::parse("9009").unwrap();

    let personal_backend = Arc::new(MockBackend::new());
    personal_backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));
    set_status(&personal_backend, "202", "personal_user", 4);
    personal_backend.upsert_dialog(make_dialog("1001", "Alice", Some("alice")));
    personal_backend.upsert_dialog(make_dialog("9009", "Secret", Some("secret")));
    personal_backend.push_message(make_message(1, &alice, Some("1001"), "Personal Alice msg"));
    personal_backend.push_message(make_message(70, &alice, Some("1001"), "Seeded Alice msg"));
    personal_backend.push_message(make_message(
        50,
        &secret,
        Some("9009"),
        "Personal secret msg",
    ));

    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_user", 2);
    work_backend.upsert_dialog(make_dialog("1001", "Alice", Some("alice")));
    work_backend.upsert_dialog(make_dialog("9009", "Secret", Some("secret")));
    work_backend.push_message(make_message(
        10,
        &secret,
        Some("9009"),
        "Work non-blacklisted msg",
    ));

    let mut backends = HashMap::new();
    backends.insert("personal".to_string(), Arc::clone(&personal_backend));
    backends.insert("work".to_string(), Arc::clone(&work_backend));

    let (storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"
        hard_ceiling = ["read", "organize", "send", "destructive"]
        whitelist_mode = "strict"
        safe_delete_only = true
        safe_delete_window_mins = 60

        [accounts.personal]
        label = "Personal"
        [accounts.personal.rate_limit]
        global_per_hour = 20
        per_chat_per_hour = 20
        [accounts.personal.signature]
        enabled = false
        text = ""
        opt_out_token = "[nosig]"
        collapse_label = "[p]"

        [accounts.work]
        label = "Work"
        [accounts.work.rate_limit]
        global_per_hour = 1
        per_chat_per_hour = 1
        [accounts.work.signature]
        enabled = true
        text = "\n\n-- Work AI"
        opt_out_token = "[nosig]"
        collapse_label = "[w]"
        "#,
        backends,
    );

    let personal_storage = storage.for_account(AccountId::parse("personal").unwrap());
    let work_storage = storage.for_account(AccountId::parse("work").unwrap());

    // Enable destructive tier (delete_messages) on both accounts.
    let admin_tools = tools::tools_for_preset(PresetId::Admin);
    personal_storage.set_enabled_tools(&admin_tools).unwrap();
    work_storage.set_enabled_tools(&admin_tools).unwrap();

    // Blacklist 9009 ONLY on personal; whitelist 1001 ONLY on work initially.
    personal_storage
        .add_blacklisted_chat(&secret, Some("Personal Secret"), 1_000)
        .unwrap();
    work_storage
        .add_whitelisted_chat(
            &PinnedChat::new(alice.clone())
                .with_username("alice")
                .unwrap(),
            1_000,
        )
        .unwrap();

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;

    // 1. Read blacklist on personal does not block work.
    let p_read_blocked = client
        .call_tool(
            "read_messages",
            json!({ "account": "personal", "chat": "9009" }),
        )
        .await;
    assert_tool_error_reason(&p_read_blocked, "read_blacklisted");

    let w_read_ok = result_json(
        &client
            .call_tool(
                "read_messages",
                json!({ "account": "work", "chat": "9009" }),
            )
            .await,
    );
    assert_eq!(w_read_ok["payload"][0]["text"], "Work non-blacklisted msg");

    // 2. Whitelist on work does not authorize personal.
    let p_not_whitelisted = client
        .call_tool(
            "send_message",
            json!({ "account": "personal", "to": "1001", "text": "not allowed yet" }),
        )
        .await;
    assert_tool_error_reason(&p_not_whitelisted, "not_whitelisted");

    // 3. Send on work applies work signature, consumes work's 1/hour rate limit, and records work's sent_messages.
    let w_send = result_json(
        &client
            .call_tool(
                "send_message",
                json!({ "account": "work", "to": "@alice", "text": "Work update" }),
            )
            .await,
    );
    assert_eq!(w_send["payload"]["signature_applied"], true);
    let w_msg_id = w_send["payload"]["message_ids"][0].as_i64().unwrap();
    let work_msgs = work_backend.messages_snapshot(&alice);
    assert!(
        work_msgs
            .iter()
            .any(|m| m.id == w_msg_id && m.text == "Work update\n\n-- Work AI")
    );

    // Work's 2nd send hits work's rate_limit = 1.
    let w_rate_limited = client
        .call_tool(
            "send_message",
            json!({ "account": "work", "to": "1001", "text": "Second work update" }),
        )
        .await;
    assert_tool_error_reason(&w_rate_limited, "rate_limit_exceeded");

    // 4. Now whitelist 1001 on personal AND pause sending on work -> personal still sends without signature!
    personal_storage
        .add_whitelisted_chat(
            &PinnedChat::new(alice.clone())
                .with_username("alice")
                .unwrap(),
            1_100,
        )
        .unwrap();
    work_storage.set_sending_paused(true).unwrap();

    let w_paused = client
        .call_tool(
            "send_message",
            json!({ "account": "work", "to": "1001", "text": "paused" }),
        )
        .await;
    assert_tool_error_reason(&w_paused, "sending_paused");

    let p_send = result_json(
        &client
            .call_tool(
                "send_message",
                json!({ "account": "personal", "to": "@alice", "text": "Personal hello" }),
            )
            .await,
    );
    assert_eq!(p_send["payload"]["signature_applied"], false);
    let p_msg_id = p_send["payload"]["message_ids"][0].as_i64().unwrap();
    assert!(
        personal_backend
            .messages_snapshot(&alice)
            .iter()
            .any(|m| m.id == p_msg_id && m.text == "Personal hello")
    );

    // 5. safe_delete_only sent_messages stay partitioned per account:
    // personal (sent p_msg_id=71) cannot delete work's sent message (w_msg_id=1),
    // and work cannot delete personal's sent message (p_msg_id=71), while each deletes its own.
    assert_ne!(w_msg_id, p_msg_id);
    let p_delete_foreign = client
        .call_tool(
            "delete_messages",
            json!({ "account": "personal", "chat": "1001", "message_ids": [w_msg_id] }),
        )
        .await;
    assert_tool_error_reason(&p_delete_foreign, "safe_delete_violation");

    let w_delete_foreign = client
        .call_tool(
            "delete_messages",
            json!({ "account": "work", "chat": "1001", "message_ids": [p_msg_id] }),
        )
        .await;
    assert_tool_error_reason(&w_delete_foreign, "safe_delete_violation");

    let w_delete_own = result_json(
        &client
            .call_tool(
                "delete_messages",
                json!({ "account": "work", "chat": "1001", "message_ids": [w_msg_id] }),
            )
            .await,
    );
    assert_eq!(w_delete_own["payload"]["deleted_count"], 1);
    assert_eq!(work_backend.deleted_message_ids(&alice), vec![w_msg_id]);
    assert!(personal_backend.deleted_message_ids(&alice).is_empty());

    let p_delete_own = result_json(
        &client
            .call_tool(
                "delete_messages",
                json!({ "account": "personal", "chat": "1001", "message_ids": [p_msg_id] }),
            )
            .await,
    );
    assert_eq!(p_delete_own["payload"]["deleted_count"], 1);
    assert_eq!(personal_backend.deleted_message_ids(&alice), vec![p_msg_id]);

    // 6. Concurrent tokio::join! calls targeting personal and work never interfere.
    let mut c_personal_a = McpDuplexClient::connect(Arc::clone(&registry)).await;
    let mut c_personal_b = McpDuplexClient::connect(Arc::clone(&registry)).await;
    let mut c_work_a = McpDuplexClient::connect(Arc::clone(&registry)).await;
    let mut c_work_b = McpDuplexClient::connect(Arc::clone(&registry)).await;

    let (r_p1, r_p2, r_w1, r_w2) = tokio::join!(
        c_personal_a.call_tool(
            "send_message",
            json!({ "account": "personal", "to": "1001", "text": "concurrent personal 1" })
        ),
        c_personal_b.call_tool("status", json!({ "account": "personal" })),
        c_work_a.call_tool(
            "read_messages",
            json!({ "account": "work", "chat": "9009" })
        ),
        c_work_b.call_tool("status", json!({ "account": "work" }))
    );

    let j_p1 = result_json(&r_p1);
    assert_eq!(j_p1["payload"]["signature_applied"], false);
    let j_p2 = result_json(&r_p2);
    assert_eq!(j_p2["account"], "personal");
    assert_eq!(j_p2["sending_paused"], false);
    assert_eq!(j_p2["telegram"]["username"], "personal_user");

    let j_w1 = result_json(&r_w1);
    assert_eq!(j_w1["payload"][0]["text"], "Work non-blacklisted msg");
    let j_w2 = result_json(&r_w2);
    assert_eq!(j_w2["account"], "work");
    assert_eq!(j_w2["sending_paused"], true);
    assert_eq!(j_w2["telegram"]["username"], "work_user");

    c_personal_a.close().await;
    c_personal_b.close().await;
    c_work_a.close().await;
    c_work_b.close().await;
    client.close().await;
}

#[tokio::test]
async fn http_pinned_mcp_endpoints_isolate_accounts_and_prevent_alias_enumeration() {
    let dir = tempdir().unwrap();

    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_tg", 2);
    work_backend.upsert_dialog(make_dialog("1001", "Work Alice", Some("alice")));

    let personal_backend = Arc::new(MockBackend::new());
    set_status(&personal_backend, "202", "personal_tg", 4);
    personal_backend.upsert_dialog(make_dialog("2001", "Personal Bob", Some("bob")));

    let mut backends = HashMap::new();
    backends.insert("work".to_string(), Arc::clone(&work_backend));
    backends.insert("personal".to_string(), Arc::clone(&personal_backend));

    let (_storage, registry) = build_registry_from_toml(
        dir.path(),
        &format!(
            r#"
            transport = "http"
            bearer_token = "{TEST_BEARER_TOKEN}"
            default_account = "personal"
            whitelist_mode = "off"

            [accounts.work]
            label = "Work"
            hard_ceiling = ["read", "send"]

            [accounts.personal]
            label = "Personal"
            hard_ceiling = ["read"]
            "#
        ),
        backends,
    );

    let app = build_router_multi(registry, None, None);

    // 1. Unauthenticated /mcp/work AND /mcp/nonexistent both return 401 (no alias enumeration).
    for path in ["/mcp/work", "/mcp/nonexistent"] {
        let (post_status, _) = post_mcp(
            &app,
            path,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        )
        .await;
        assert_eq!(
            post_status,
            StatusCode::UNAUTHORIZED,
            "unauthenticated POST {path} must return 401"
        );

        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::HOST, "127.0.0.1:8020")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            get_resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated GET {path} must return 401"
        );
    }

    // 2. Authenticated /mcp/nonexistent returns 404.
    let (unknown_status, unknown_body) = post_mcp(
        &app,
        "/mcp/nonexistent",
        Some(TEST_BEARER_TOKEN),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    )
    .await;
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_body["error"], "unknown_account");

    // 3. Pinned /mcp/work omits "account" from tools/list schema.
    let (status, list_resp) = post_mcp(
        &app,
        "/mcp/work",
        Some(TEST_BEARER_TOKEN),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let work_tools = list_resp["result"]["tools"].as_array().unwrap();
    assert!(work_tools.iter().any(|t| t["name"] == "send_message"));
    for tool in work_tools {
        assert!(
            tool["inputSchema"]["properties"]["account"].is_null(),
            "pinned /mcp/work tool '{}' must omit 'account' property",
            tool["name"]
        );
    }

    // 4. Pinned /mcp/work list_accounts exposes ONLY work and never leaks personal.
    let (status, la_resp) = post_mcp(
        &app,
        "/mcp/work",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_accounts", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let la_sc = &la_resp["result"]["structuredContent"];
    assert_eq!(la_sc["default_account"], "work");
    assert_eq!(la_sc["pinned_account"], "work");
    let listed_accounts = la_sc["accounts"].as_array().unwrap();
    assert_eq!(listed_accounts.len(), 1);
    assert_eq!(listed_accounts[0]["alias"], "work");
    assert_eq!(listed_accounts[0]["is_default"], true);

    // 5. /mcp/work works with omitted account, account: null, and account: "work".
    for (req_id, args) in [
        (5, json!({})),
        (6, json!({ "account": null })),
        (7, json!({ "account": "work" })),
    ] {
        let (st, resp) = post_mcp(
            &app,
            "/mcp/work",
            Some(TEST_BEARER_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": { "name": "status", "arguments": args }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(resp["result"]["structuredContent"]["account"], "work");
        assert_eq!(
            resp["result"]["structuredContent"]["telegram"]["username"],
            "work_tg"
        );
    }

    // 6. /mcp/work rejects account: "personal" with invalid_input.
    let (status, cross_resp) = post_mcp(
        &app,
        "/mcp/work",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "status", "arguments": { "account": "personal" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cross_resp["result"]["isError"], true);
    assert_eq!(cross_resp["result"]["_meta"]["reason"], "invalid_input");
}

#[tokio::test]
async fn settings_api_multi_account_queries_mutations_and_audit_scopes_stay_isolated() {
    let dir = tempdir().unwrap();

    let work_backend = Arc::new(MockBackend::new());
    work_backend.upsert_dialog(make_dialog("1001", "Work Alice", Some("work_alice")));

    let personal_backend = Arc::new(MockBackend::new());
    personal_backend.upsert_dialog(make_dialog("2001", "Personal Bob", Some("personal_bob")));

    let mut backends = HashMap::new();
    backends.insert("work".to_string(), Arc::clone(&work_backend));
    backends.insert("personal".to_string(), Arc::clone(&personal_backend));

    let (root_storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "personal"
        whitelist_mode = "strict"

        [settings_auth]
        admin_password = "settings-multi-secret"

        [accounts.personal]
        label = "Personal"
        hard_ceiling = ["read", "organize", "send"]

        [accounts.work]
        label = "Work"
        hard_ceiling = ["read", "organize", "send", "moderate"]
        whitelist_mode = "off"
        "#,
        backends,
    );

    let app = router_with_registry_and_jwks(Arc::clone(&registry), Arc::new(EmptyJwksProvider));

    // Login via password auth + CSRF headers.
    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            json!({ "password": "settings-multi-secret" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = extract_session_cookie(&login_res).unwrap();

    // GET /settings/api/state returns accounts, default_account, account, and account-specific state.
    let state_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, default_state) = response_json(state_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(default_state["default_account"], "personal");
    assert_eq!(default_state["account"], "personal");
    assert_eq!(default_state["policy"]["whitelist_mode"], "strict");
    let accounts_arr = default_state["accounts"].as_array().unwrap();
    assert_eq!(accounts_arr.len(), 2);
    assert_eq!(accounts_arr[0]["alias"], "personal");
    assert_eq!(accounts_arr[0]["is_default"], true);
    assert_eq!(accounts_arr[1]["alias"], "work");
    assert_eq!(accounts_arr[1]["is_default"], false);

    // Invalid ?account=ghost returns 400.
    let bad_state = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state?account=ghost")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state.status(), StatusCode::BAD_REQUEST);

    let bad_audit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?account=ghost")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_audit.status(), StatusCode::BAD_REQUEST);

    // Mutate work ONLY: tools, chats, pause, signature.
    let put_tools = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/tools?account=work",
            json!({ "enabled_tools": ["status", "manage_contact"] }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(put_tools.status(), StatusCode::OK);

    let put_chats = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/chats?account=work",
            json!({
                "allow_send": [{ "peer_id": "1001", "pinned_username": "work_alice", "label": "Work Alice" }],
                "block_read": [{ "peer_id": "9001", "label": "Work Noise" }]
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(put_chats.status(), StatusCode::OK);

    let post_pause = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/pause?account=work",
            json!({ "paused": true }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(post_pause.status(), StatusCode::OK);

    let put_sig = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/signature?account=work",
            json!({
                "enabled": true,
                "text": "\n\n-- Work Settings Sig",
                "opt_out_token": "[nosig]",
                "collapse_label": "[work]"
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(put_sig.status(), StatusCode::OK);

    // Query dialogs & resolve for work ONLY (must use work's backend and work's chat rules).
    let work_dialogs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/dialogs?account=work")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, w_dlgs) = response_json(work_dialogs).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(w_dlgs["whitelist_mode"], "off");
    assert!(
        w_dlgs["dialogs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["peer_id"] == "1001" && d["allow_send"] == true)
    );
    assert!(
        !w_dlgs["dialogs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["peer_id"] == "2001")
    );

    let work_resolve = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/dialogs/resolve?account=work",
            json!({ "query": "@work_alice" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (st, w_res) = response_json(work_resolve).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(w_res["peer_id"], "1001");

    // Verify personal was left completely untouched across storage and /settings/api/state.
    let personal_storage = root_storage.for_account(AccountId::parse("personal").unwrap());
    assert!(personal_storage.get_enabled_tools().unwrap().is_none());
    assert!(
        personal_storage
            .list_whitelisted_chats()
            .unwrap()
            .is_empty()
    );
    assert!(
        personal_storage
            .list_blacklisted_chats()
            .unwrap()
            .is_empty()
    );
    assert!(!personal_storage.is_sending_paused().unwrap());
    assert!(personal_storage.get_signature_override().unwrap().is_none());

    let p_state_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state?account=personal")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, p_state) = response_json(p_state_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(p_state["sending_paused"], false);
    assert_eq!(p_state["chat_summary"]["allow_send_count"], 0);
    assert_eq!(p_state["chat_summary"]["block_read_count"], 0);
    assert_eq!(p_state["effective_signature"]["is_override"], false);

    // Emit an audit event specifically on personal as well to verify audit isolation.
    let personal_pause = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/pause?account=personal",
            json!({ "paused": false }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(personal_pause.status(), StatusCode::OK);

    // GET /settings/api/audit?account=work includes work + __global__, excluding personal.
    let work_audit_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?account=work&limit=50")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, work_audit) = response_json(work_audit_res).await;
    assert_eq!(st, StatusCode::OK);
    let w_events = work_audit["events"].as_array().unwrap();
    assert!(
        w_events
            .iter()
            .all(|ev| ev["account_id"] == "work" || ev["account_id"] == GLOBAL_ACCOUNT_ID)
    );
    assert!(
        w_events
            .iter()
            .any(|ev| ev["account_id"] == "work" && ev["event_type"] == "tools_updated")
    );
    assert!(
        w_events
            .iter()
            .any(|ev| ev["account_id"] == GLOBAL_ACCOUNT_ID && ev["event_type"] == "login_success")
    );
    assert!(!w_events.iter().any(|ev| ev["account_id"] == "personal"));

    // GET /settings/api/audit?account=all includes work, personal, and __global__.
    let all_audit_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?account=all&limit=50")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, all_audit) = response_json(all_audit_res).await;
    assert_eq!(st, StatusCode::OK);
    let all_events = all_audit["events"].as_array().unwrap();
    assert!(all_events.iter().any(|ev| ev["account_id"] == "work"));
    assert!(
        all_events
            .iter()
            .any(|ev| ev["account_id"] == "personal" && ev["event_type"] == "kill_switch_resumed")
    );
    assert!(
        all_events
            .iter()
            .any(|ev| ev["account_id"] == GLOBAL_ACCOUNT_ID && ev["event_type"] == "login_success")
    );
}

#[tokio::test]
async fn cli_run_doctor_all_reports_isolated_sessions_permissions_and_chat_counts() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let personal_session = state_dir.join("session_personal.db");
    let work_session = state_dir.join("session_work.db");
    std::fs::write(&personal_session, b"").unwrap();
    std::fs::write(&work_session, b"").unwrap();
    #[cfg(unix)]
    {
        std::fs::set_permissions(&personal_session, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::set_permissions(&work_session, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut cfg = Config::from_toml_str(
        r#"
        default_account = "personal"

        [accounts.personal]
        label = "Personal"

        [accounts.work]
        label = "Work"
        "#,
    )
    .unwrap();
    cfg.state_db_path = state_dir.join("state.db");
    cfg.telegram.session_db_path = state_dir.join("session.db");

    let root = Storage::open(&cfg.state_db_path).unwrap();
    let personal_storage = root.for_account(AccountId::parse("personal").unwrap());
    let work_storage = root.for_account(AccountId::parse("work").unwrap());

    run_chats_action(
        &personal_storage,
        ChatsAction::Allow {
            peer_id: "1001".to_string(),
            username: Some("alice".to_string()),
            label: Some("Alice".to_string()),
        },
    )
    .unwrap();
    run_chats_action(
        &personal_storage,
        ChatsAction::Allow {
            peer_id: "1002".to_string(),
            username: None,
            label: Some("Bob".to_string()),
        },
    )
    .unwrap();
    run_chats_action(
        &personal_storage,
        ChatsAction::Block {
            peer_id: "-1000000000999".to_string(),
            label: Some("Muted".to_string()),
        },
    )
    .unwrap();
    run_chats_action(&personal_storage, ChatsAction::Pause).unwrap();

    run_chats_action(
        &work_storage,
        ChatsAction::Allow {
            peer_id: "2001".to_string(),
            username: Some("ops".to_string()),
            label: None,
        },
    )
    .unwrap();
    run_chats_action(
        &work_storage,
        ChatsAction::Block {
            peer_id: "-1000000000888".to_string(),
            label: None,
        },
    )
    .unwrap();
    run_chats_action(
        &work_storage,
        ChatsAction::Block {
            peer_id: "-1000000000777".to_string(),
            label: None,
        },
    )
    .unwrap();

    let reports = run_doctor_all(&cfg).await.unwrap();
    assert_eq!(reports.len(), 2);

    let personal_report = reports.iter().find(|r| r.account == "personal").unwrap();
    assert!(personal_report.report.config_ok);
    assert!(personal_report.report.state_db_ok);
    assert!(personal_report.report.session_db_exists);
    assert!(personal_report.report.session_db_perms_ok);
    assert_eq!(personal_report.report.whitelist_count, 2);
    assert_eq!(personal_report.report.blacklist_count, 1);
    assert!(personal_report.report.sending_paused);

    let work_report = reports.iter().find(|r| r.account == "work").unwrap();
    assert!(work_report.report.config_ok);
    assert!(work_report.report.state_db_ok);
    assert!(work_report.report.session_db_exists);
    #[cfg(unix)]
    assert!(
        !work_report.report.session_db_perms_ok,
        "work session_work.db with 0644 perms must fail 0600 check"
    );
    assert_eq!(work_report.report.whitelist_count, 1);
    assert_eq!(work_report.report.blacklist_count, 2);
    assert!(!work_report.report.sending_paused);

    // Fix work session perms to 0600 and re-verify via run_doctor_for_account + run_doctor_all.
    #[cfg(unix)]
    std::fs::set_permissions(&work_session, std::fs::Permissions::from_mode(0o600)).unwrap();
    let updated_work = run_doctor_for_account(&cfg, Some("work")).await.unwrap();
    assert!(updated_work.report.session_db_perms_ok);
    assert_eq!(updated_work.report.whitelist_count, 1);
    assert_eq!(updated_work.report.blacklist_count, 2);
    assert!(!updated_work.report.sending_paused);
}

#[tokio::test]
async fn mcp_list_accounts_unpinned_authorizes_if_any_account_enables_and_filters_summaries() {
    let dir = tempdir().unwrap();

    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_tg", 2);
    let personal_backend = Arc::new(MockBackend::new());
    set_status(&personal_backend, "202", "personal_tg", 4);

    let mut backends = HashMap::new();
    backends.insert("work".to_string(), work_backend);
    backends.insert("personal".to_string(), personal_backend);

    let (root_storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"

        [accounts.work]
        label = "Work"

        [accounts.personal]
        label = "Personal"
        "#,
        backends,
    );

    // Disable list_accounts on the default account ("work"), keep it enabled on "personal".
    let work_storage = root_storage.for_account(AccountId::parse("work").unwrap());
    let mut work_tools = tools::default_enabled_tools();
    work_tools.remove("list_accounts");
    work_storage.set_enabled_tools(&work_tools).unwrap();

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;
    let listed = client.list_tools().await;
    assert!(listed.tools.iter().any(|t| t.name == "list_accounts"));

    let res = client.call_tool("list_accounts", json!({})).await;
    assert!(!res.is_error.unwrap_or(false));
    let payload = result_json(&res);
    let accounts = payload["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["alias"], "personal");
    assert_eq!(accounts[0]["is_default"], false);

    // Disable list_accounts on personal too -> must fail closed and audit deny_tool_disabled.
    let personal_storage = root_storage.for_account(AccountId::parse("personal").unwrap());
    let mut personal_tools = tools::default_enabled_tools();
    personal_tools.remove("list_accounts");
    personal_storage.set_enabled_tools(&personal_tools).unwrap();

    let denied = client.call_tool("list_accounts", json!({})).await;
    assert_tool_error_reason(&denied, "tool_disabled");

    let denials = work_storage
        .list_audit_events_filtered(Some("deny_tool_disabled"), 10)
        .unwrap();
    assert_eq!(denials.len(), 1);
    assert_eq!(denials[0].event.tool_name, "list_accounts");

    client.close().await;
}

#[tokio::test]
async fn mcp_unpinned_tool_descriptions_warn_on_per_account_signature_and_safe_delete_differences()
{
    let dir = tempdir().unwrap();

    let mut backends = HashMap::new();
    backends.insert("work".to_string(), Arc::new(MockBackend::new()));
    backends.insert("personal".to_string(), Arc::new(MockBackend::new()));

    let (root_storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        default_account = "work"
        hard_ceiling = ["read", "send", "destructive"]

        [accounts.work]
        label = "Work"
        safe_delete_only = true

        [accounts.work.signature]
        enabled = true
        opt_out_token = "[nosig]"

        [accounts.personal]
        label = "Personal"
        safe_delete_only = false

        [accounts.personal.signature]
        enabled = false
        "#,
        backends,
    );

    let work_storage = root_storage.for_account(AccountId::parse("work").unwrap());
    let mut work_tools = tools::default_enabled_tools();
    work_tools.insert("delete_messages".to_string());
    work_storage.set_enabled_tools(&work_tools).unwrap();

    let server = GramcpServer::with_registry(Arc::clone(&registry));
    let send_desc = server
        .get_tool("send_message")
        .unwrap()
        .description
        .unwrap();
    assert!(send_desc.contains("per-account"));
    assert!(send_desc.contains("signature"));

    let delete_desc = server
        .get_tool("delete_messages")
        .unwrap()
        .description
        .unwrap();
    assert!(delete_desc.contains("per-account"));
    assert!(delete_desc.contains("safe_delete_only") || delete_desc.contains("safety"));

    // Pinned endpoint must NOT emit the multi-account variance notice.
    let pinned = GramcpServer::pinned(registry, AccountId::parse("work").unwrap());
    let pinned_send_desc = pinned
        .get_tool("send_message")
        .unwrap()
        .description
        .unwrap();
    assert!(!pinned_send_desc.contains("per-account"));
}

#[tokio::test]
async fn mcp_call_tool_audits_gate_and_post_gate_denials_exactly_once() {
    let dir = tempdir().unwrap();
    let inbox = dir.path().join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();

    let work_backend = Arc::new(MockBackend::new());
    set_status(&work_backend, "101", "work_tg", 2);
    seed_text_message(&work_backend, &CanonicalChatId::parse("1001").unwrap(), 1);
    let mut backends = HashMap::new();
    backends.insert("work".to_string(), work_backend);
    backends.insert("personal".to_string(), Arc::new(MockBackend::new()));

    let (root_storage, registry) = build_registry_from_toml(
        dir.path(),
        &format!(
            r#"
            default_account = "work"
            hard_ceiling = ["read", "send"]
            whitelist_mode = "strict"
            inbox_dir = '{}'

            [rate_limit]
            global_per_hour = 100
            per_chat_per_hour = 1

            [accounts.work]
            label = "Work"

            [accounts.personal]
            label = "Personal"
            "#,
            inbox.display()
        ),
        backends,
    );

    let work_storage = root_storage.for_account(AccountId::parse("work").unwrap());
    let allowed = CanonicalChatId::parse("1001").unwrap();
    work_storage
        .add_whitelisted_chat(&PinnedChat::new(allowed.clone()), 1_000)
        .unwrap();

    let mut client = McpDuplexClient::connect(Arc::clone(&registry)).await;

    // 1. Unknown tool -> deny_unknown_tool (once)
    let unknown = client.call_tool("no_such_tool", json!({})).await;
    assert_tool_error_reason(&unknown, "unknown_tool");

    // 2. Disabled tool -> deny_tool_disabled (once)
    let disabled = client
        .call_tool("get_web_preview", json!({ "url": "https://example.com" }))
        .await;
    assert_tool_error_reason(&disabled, "tool_disabled");

    // 3. Post-gate PathForbidden on get_media -> deny_path_forbidden (once)
    let path_bad = client
        .call_tool(
            "get_media",
            json!({ "chat": "1001", "message_id": 1, "save_path": "../escape.bin" }),
        )
        .await;
    assert_tool_error_reason(&path_bad, "path_forbidden");

    // 4. Post-gate RateLimitExceeded on send_structured (after check_tool_gate emits gate_check!)
    let ok_poll = client
        .call_tool(
            "send_structured",
            json!({
                "to": "1001",
                "kind": "poll",
                "question": "Q?",
                "options": ["A", "B"]
            }),
        )
        .await;
    assert!(!ok_poll.is_error.unwrap_or(false));
    let rl_poll = client
        .call_tool(
            "send_structured",
            json!({
                "to": "1001",
                "kind": "poll",
                "question": "Q2?",
                "options": ["A", "B"]
            }),
        )
        .await;
    assert_tool_error_reason(&rl_poll, "rate_limit_exceeded");

    // 5. NotWhitelisted on send_message -> deny_not_whitelisted (exactly ONCE, not double-audited)
    let not_wl = client
        .call_tool(
            "send_message",
            json!({ "to": "9999", "text": "blocked [nosig]" }),
        )
        .await;
    assert_tool_error_reason(&not_wl, "not_whitelisted");

    assert_eq!(
        work_storage
            .list_audit_events_filtered(Some("deny_unknown_tool"), 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        work_storage
            .list_audit_events_filtered(Some("deny_tool_disabled"), 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        work_storage
            .list_audit_events_filtered(Some("deny_path_forbidden"), 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        work_storage
            .list_audit_events_filtered(Some("deny_rate_limit_exceeded"), 10)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        work_storage
            .list_audit_events_filtered(Some("deny_not_whitelisted"), 10)
            .unwrap()
            .len(),
        1
    );

    client.close().await;
}

#[tokio::test]
async fn removing_dynamic_account_kills_scoped_oauth_token_even_after_alias_is_readded() {
    use gramcp::oauth::crypto::sha256_hex;

    let dir = tempdir().unwrap();
    let (storage, registry) = build_registry_from_toml(
        dir.path(),
        r#"
        transport = "http"
        bearer_token = "multi-account-test-bearer-token-0123456789"

        [settings_auth]
        admin_password = "owner-secret"

        [oauth]
        enabled = true
        issuer = "https://mcp.example.com"
        "#,
        HashMap::new(),
    );
    let work = AccountId::parse("work").unwrap();
    registry.add_or_reload_account(&work, Some("Work")).unwrap();

    let now_ms = jiff::Timestamp::now().as_millisecond();
    storage
        .create_oauth_client(
            "client-1",
            Some("Claude"),
            &["https://claude.ai/api/mcp/auth_callback".to_string()],
            now_ms,
        )
        .unwrap();
    let store_token = |tag: &str, scope: &str| -> String {
        let access = format!("gramcp_at_{tag}_0123456789abcdef0123456789");
        storage
            .store_oauth_token_pair(&gramcp::storage::OAuthTokenPair {
                access_hash: sha256_hex(&access),
                refresh_hash: sha256_hex(&format!("gramcp_rt_{tag}_0123456789abcdef0123456789")),
                family_id: format!("fam-{tag}"),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
                scope: scope.to_string(),
                access_expires_at_ms: now_ms + 600_000,
                refresh_expires_at_ms: now_ms + 86_400_000,
                created_at_ms: now_ms,
            })
            .unwrap();
        access
    };
    let old_token = store_token("old", "mcp:tools account:work");
    let unscoped_token = store_token("unscoped", "mcp:tools");

    let app = build_router_multi(Arc::clone(&registry), None, None);
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

    let (st, _) = post_mcp(&app, "/mcp/work", Some(&old_token), ping.clone()).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "scoped token works while account exists"
    );

    // Remove, then re-add the same alias (as if bound to a different Telegram account).
    assert!(registry.remove_dynamic_account(&work).unwrap());
    let (st, _) = post_mcp(&app, "/mcp/work", Some(&old_token), ping.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "token dies with the account");

    registry
        .add_or_reload_account(&work, Some("Work Again"))
        .unwrap();
    let (st, _) = post_mcp(&app, "/mcp/work", Some(&old_token), ping.clone()).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "old OAuth client must not gain access to the re-added alias"
    );

    // Unscoped grants are unaffected, and a freshly issued scoped token works again.
    let (st, _) = post_mcp(&app, "/mcp/work", Some(&unscoped_token), ping.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let fresh_token = store_token("fresh", "mcp:tools account:work");
    let (st, _) = post_mcp(&app, "/mcp/work", Some(&fresh_token), ping).await;
    assert_eq!(st, StatusCode::OK);
}
