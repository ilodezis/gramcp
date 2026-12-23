//! End-to-end checks of `create_upload_link` and `PUT /upload/{token}/{file_name}`.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::mock::MockBackend;
use gramcp::config::Config;
use gramcp::mcp::build_router_multi;
use gramcp::storage::Storage;
use gramcp::tools::default_enabled_tools;
use gramcp::types::AccountId;

const BEARER: &str = "upload-suite-root-bearer-0123456789abcdef";
const MAX_BYTES: usize = 4096;

struct Fixture {
    app: Router,
    registry: Arc<AccountRegistry<MockBackend>>,
    outbox: TempDir,
}

impl Fixture {
    fn new(extra: &str) -> Self {
        let outbox = TempDir::new().unwrap();
        let cfg = Config::from_toml_str(&format!(
            r#"
            transport = "http"
            bearer_token = "{BEARER}"
            outbox_dir = '{}'
            media_max_bytes = {MAX_BYTES}
            in_memory_media_max_bytes = {MAX_BYTES}
            whitelist_mode = "off"
            default_account = "work"
            {extra}

            [accounts.work]
            [accounts.personal]
            "#,
            outbox.path().display()
        ))
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry = Arc::new(
            AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap(),
        );
        Self {
            app: build_router_multi(Arc::clone(&registry), None, None),
            registry,
            outbox,
        }
    }

    fn storage(&self, account: &str) -> Arc<Storage> {
        let id = AccountId::parse(account).unwrap();
        Arc::clone(self.registry.get(&id).unwrap().policy.storage())
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:8020")
            .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-06-18")
            .body(Body::from(
                json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string(),
            ))
            .unwrap();
        let (status, body) = self.send(req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["result"].clone()
    }

    async fn call(&self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await
    }

    /// Mints a link and returns its path without the host, ending with a slash.
    async fn link(&self, account: &str) -> String {
        let res = self
            .call("create_upload_link", json!({"account": account}))
            .await;
        assert_eq!(res["isError"], false, "{res}");
        let url = res["structuredContent"]["upload_url"].as_str().unwrap();
        url.strip_prefix("http://127.0.0.1:8020")
            .unwrap()
            .to_string()
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, Value) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn put(&self, path: &str, body: impl Into<Body>) -> (StatusCode, Value) {
        self.send(
            Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8020")
                .body(body.into())
                .unwrap(),
        )
        .await
    }

    /// Names of everything under `_uploads`, partial files included.
    fn stored(&self) -> Vec<String> {
        std::fs::read_dir(self.outbox.path().join("_uploads"))
            .map(|dir| {
                dir.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn reason(res: &Value) -> &str {
    res["_meta"]["reason"].as_str().unwrap_or("")
}

#[tokio::test]
async fn uploaded_file_can_be_sent_and_everything_is_audited_without_the_token() {
    let fx = Fixture::new("");
    let res = fx.call("create_upload_link", json!({})).await;
    let info = &res["structuredContent"];
    assert_eq!(info["max_files"], 10);
    assert_eq!(info["expires_in_secs"], 900);
    assert_eq!(info["max_file_bytes"], MAX_BYTES);
    let url = info["upload_url"].as_str().unwrap();
    assert!(info["curl_command"].as_str().unwrap().contains(url));

    let path = url.strip_prefix("http://127.0.0.1:8020").unwrap();
    let encoded = "%D0%BE%D1%82%D1%87%D1%91%D1%82%201.pdf";
    let (status, body) = fx
        .put(&format!("{path}{encoded}"), b"%PDF-1.7".to_vec())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["size_bytes"], 8);
    assert_eq!(body["files_left"], 9);
    let file_path = body["file_path"].as_str().unwrap();
    assert!(file_path.ends_with("/отчёт 1.pdf"), "{file_path}");
    assert_eq!(
        std::fs::read(fx.outbox.path().join(file_path)).unwrap(),
        b"%PDF-1.7"
    );

    let sent = fx
        .call("send_media", json!({"to": "me", "file_path": file_path}))
        .await;
    assert_eq!(sent["isError"], false, "{sent}");

    let token = path.trim_matches('/').rsplit('/').next().unwrap();
    let events = fx.storage("work").list_audit_events(50).unwrap();
    for kind in ["upload_link_created", "file_uploaded"] {
        assert!(
            events.iter().any(|r| r.event.event_type == kind),
            "no {kind} audit event"
        );
    }
    assert!(!format!("{events:?}").contains(token));
}

#[tokio::test]
async fn invalid_tokens_are_refused_and_nothing_is_written() {
    let fx = Fixture::new("");
    let live = fx.link("work").await;
    let token = live.trim_matches('/').rsplit('/').next().unwrap();
    let mut wrong = token.to_string();
    wrong.replace_range(..1, if token.starts_with('0') { "1" } else { "0" });
    for bad in [wrong.as_str(), &token[..63], "x", BEARER] {
        let (status, body) = fx.put(&format!("/upload/{bad}/a.txt"), "x").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "upload_link_invalid");
    }
    assert!(fx.stored().is_empty());
}

#[tokio::test]
async fn hostile_names_and_sizes_are_refused_without_burning_the_link() {
    let fx = Fixture::new("");
    let link = fx.link("work").await;
    for name in [
        "..%2F..%2Fevil",
        "%2Fetc%2Fpasswd",
        "a%5Cb",
        "a%00b",
        "%2E%2E",
    ] {
        let (status, body) = fx.put(&format!("{link}{name}"), "x").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
    }
    for path in [link.as_str(), link.trim_end_matches('/')] {
        let (status, body) = fx.put(path, "x").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_file_name");
    }

    let (status, body) = fx.put(&format!("{link}empty"), "").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("empty_file"))
    );

    // No Content-Length on a hand-built stream, so the limit is enforced while reading.
    let (status, body) = fx
        .put(&format!("{link}big"), vec![0u8; MAX_BYTES + 1])
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");

    let declared = Request::builder()
        .method(Method::PUT)
        .uri(format!("{link}big"))
        .header(header::HOST, "127.0.0.1:8020")
        .header(header::CONTENT_LENGTH, MAX_BYTES + 1)
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(fx.send(declared).await.0, StatusCode::PAYLOAD_TOO_LARGE);

    assert!(fx.stored().is_empty());
    let (status, body) = fx.put(&format!("{link}ok"), vec![0u8; MAX_BYTES]).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["files_left"], 9);
}

#[tokio::test]
async fn link_stops_after_ten_files() {
    let fx = Fixture::new("");
    let link = fx.link("work").await;
    for _ in 0..10 {
        assert_eq!(
            fx.put(&format!("{link}a"), "x").await.0,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        fx.put(&format!("{link}a"), "x").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(fx.stored().len(), 10);
}

#[tokio::test]
async fn policy_changes_stop_links_that_are_already_out() {
    let fx = Fixture::new("");
    let work = fx.link("work").await;
    let personal = fx.link("personal").await;

    fx.storage("work").set_sending_paused(true).unwrap();
    let (status, body) = fx.put(&format!("{work}a"), "x").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("sending_paused"))
    );
    let res = fx.call("create_upload_link", json!({})).await;
    assert_eq!(reason(&res), "sending_paused");
    // The pause belongs to one account; the other one's link still works.
    assert_eq!(
        fx.put(&format!("{personal}a"), "x").await.0,
        StatusCode::CREATED
    );
    fx.storage("work").set_sending_paused(false).unwrap();

    let mut tools = default_enabled_tools();
    tools.remove("create_upload_link");
    fx.storage("work").set_enabled_tools(&tools).unwrap();
    assert_eq!(
        fx.put(&format!("{work}a"), "x").await.0,
        StatusCode::FORBIDDEN
    );

    // Uploading is pointless, so refused, when no enabled tool could use the file.
    let only_link = BTreeSet::from(["create_upload_link".to_string()]);
    fx.storage("work").set_enabled_tools(&only_link).unwrap();
    let (status, body) = fx.put(&format!("{work}a"), "x").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tool_disabled"))
    );
    assert_eq!(
        reason(&fx.call("create_upload_link", json!({})).await),
        "tool_disabled"
    );

    let denials = fx
        .storage("work")
        .list_audit_events_filtered(Some("deny_tool_disabled"), 10)
        .unwrap();
    assert!(!denials.is_empty());
}

#[tokio::test]
async fn read_only_ceiling_cannot_mint_links() {
    let fx = Fixture::new("hard_ceiling = [\"read\"]");
    let res = fx.call("create_upload_link", json!({})).await;
    assert_eq!(reason(&res), "hard_ceiling_exceeded");
}

#[tokio::test]
async fn endpoint_only_accepts_put_and_an_allowed_host() {
    let fx = Fixture::new("");
    let link = fx.link("work").await;
    fx.put(&format!("{link}a"), "x").await;
    for method in [Method::GET, Method::HEAD, Method::POST, Method::DELETE] {
        let req = Request::builder()
            .method(method)
            .uri(format!("{link}a"))
            .header(header::HOST, "127.0.0.1:8020")
            .body(Body::empty())
            .unwrap();
        assert_eq!(fx.send(req).await.0, StatusCode::METHOD_NOT_ALLOWED);
    }
    let foreign = Request::builder()
        .method(Method::PUT)
        .uri(format!("{link}a"))
        .header(header::HOST, "evil.example")
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(fx.send(foreign).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn interrupted_upload_leaves_no_file_and_returns_the_use() {
    let fx = Fixture::new("");
    let link = fx.link("work").await;
    let addr = serve(fx.app.clone()).await;

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head =
        format!("PUT {link}a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\npart");
    tokio::io::AsyncWriteExt::write_all(&mut stream, head.as_bytes())
        .await
        .unwrap();
    wait_until(|| fx.stored().len() == 1).await;
    drop(stream);
    wait_until(|| fx.stored().is_empty()).await;

    let (status, body) = fx.put(&format!("{link}a"), "x").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["files_left"], 9);
}

#[tokio::test]
async fn link_url_comes_from_configuration_not_from_the_request() {
    let url_of = |res: Value| {
        res["structuredContent"]["upload_url"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let fx = Fixture::new(
        "public_url = \"https://tg.example.com\"\nallowed_hosts = [\"tg.example.com\"]",
    );
    let url = url_of(fx.call("create_upload_link", json!({})).await);
    assert!(url.starts_with("https://tg.example.com/upload/"), "{url}");

    let fx = Fixture::new("http_bind = \"0.0.0.0:8020\"");
    let res = fx.call("create_upload_link", json!({})).await;
    assert_eq!(reason(&res), "invalid_input");
    assert!(res.to_string().contains("public_url"));

    for bad in ["http://tg.example.com", "https://tg.example.com/", "tg"] {
        let toml = format!("public_url = \"{bad}\"");
        assert!(
            Config::from_toml_str(&toml).is_err_and(|e| e.to_string().contains("public_url")),
            "accepted {bad}"
        );
    }
}

#[tokio::test]
async fn tool_is_listed_over_http_only() {
    let fx = Fixture::new("");
    let listed = fx.rpc("tools/list", json!({})).await;
    assert!(listed.to_string().contains("\"create_upload_link\""));

    let fx = Fixture::new("");
    let mut cfg = fx.registry.root_config().clone();
    cfg.transport = gramcp::config::TransportMode::Stdio;
    let storage = Arc::new(Storage::open_in_memory().unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg, storage, |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let stdio = Fixture {
        app: build_router_multi(Arc::clone(&registry), None, None),
        registry,
        outbox: fx.outbox,
    };
    let listed = stdio.rpc("tools/list", json!({})).await;
    assert!(!listed.to_string().contains("\"create_upload_link\""));
    let res = stdio.call("create_upload_link", json!({})).await;
    assert_eq!(reason(&res), "invalid_input");
}

#[tokio::test]
async fn storage_errors_do_not_leak_server_paths() {
    let fx = Fixture::new("");
    let link = fx.link("work").await;
    std::fs::remove_dir_all(fx.outbox.path()).unwrap();
    let (status, body) = fx.put(&format!("{link}a"), "x").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "upload_failed");
    assert!(!body.to_string().contains(&path_str(fx.outbox.path())));
}

fn path_str(path: &Path) -> String {
    path.display().to_string()
}

async fn serve(app: Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

async fn wait_until(check: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition not met in time");
}
