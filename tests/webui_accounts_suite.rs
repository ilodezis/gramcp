use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tower::ServiceExt;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, WhitelistMode};
use gramcp::mcp::build_router_multi;
use gramcp::oauth;
use gramcp::settings::auth::{JwksProvider, SettingsAuth};
use gramcp::settings::qr_login::{
    MockQrLoginProvider, MockQrStep, QrLoginPhase, QrLoginProvider, QrUserInfo,
};
use gramcp::settings::{self};
use gramcp::storage::Storage;
use gramcp::types::{AccountId, BackendStatus, CanonicalChatId, GLOBAL_ACCOUNT_ID, ToolTier};

const TEST_BEARER_TOKEN: &str = "webui-accounts-test-bearer-token-0123456789";
const TEST_ADMIN_PASSWORD: &str = "webui-accounts-admin-secret";
const TEST_HOST: &str = "mcp.example.com";

struct NullJwksProvider;

#[async_trait]
impl JwksProvider for NullJwksProvider {
    async fn fetch_jwks(&self, _team_domain: &str) -> Result<jsonwebtoken::jwk::JwkSet, String> {
        Err("JWKS disabled in test".to_string())
    }
}

fn s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let pos = html.find(&needle)?;
    let tag_start = html[..pos].rfind('<')?;
    let tag_end = html[pos..].find('>')? + pos;
    let tag = &html[tag_start..tag_end];
    let val_marker = "value=\"";
    let vstart = tag.find(val_marker)? + val_marker.len();
    let vend = tag[vstart..].find('"')? + vstart;
    Some(
        tag[vstart..vend]
            .replace("&amp;", "&")
            .replace("&#x27;", "'")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
    )
}

fn query_param_from_location(location: &str, key: &str) -> Option<String> {
    let query = location.split_once('?')?.1.split('#').next()?;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

async fn resp_json(res: axum::response::Response) -> (StatusCode, Value) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn resp_text(res: axum::response::Response) -> (StatusCode, String) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn same_origin_json_req(
    method: Method,
    uri: &str,
    body: Value,
    cookie: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, TEST_HOST)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn authed_get_req(uri: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, TEST_HOST)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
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

async fn login_owner_cookie(app: &Router) -> String {
    let res = app
        .clone()
        .oneshot(same_origin_json_req(
            Method::POST,
            "/settings/api/login",
            json!({ "password": TEST_ADMIN_PASSWORD }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    extract_session_cookie(&res).expect("login must set gramcp_session cookie")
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
        .header(header::HOST, TEST_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(tok) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    resp_json(res).await
}

type CreatedBackends = Arc<Mutex<Vec<(String, Arc<MockBackend>)>>>;

struct TestHarness {
    _dir: tempfile::TempDir,
    cfg: Config,
    storage: Arc<Storage>,
    registry: Arc<AccountRegistry<MockBackend>>,
    disconnects: Arc<Mutex<Vec<String>>>,
    backends: CreatedBackends,
    app: Router,
}

fn split_root_toml(toml: &str) -> (String, String) {
    let lines: Vec<&str> = toml.lines().collect();
    if let Some(idx) = lines
        .iter()
        .position(|line| line.trim_start().starts_with('['))
    {
        (lines[..idx].join("\n"), lines[idx..].join("\n"))
    } else {
        (toml.to_string(), String::new())
    }
}

fn build_harness(root_toml: &str, qr_provider: Arc<MockQrLoginProvider>) -> TestHarness {
    let dir = tempdir().unwrap();
    let state_db = dir.path().join("state/state.db");
    let root_session = dir.path().join("state/session.db");
    let outbox = dir.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    let (root_scalars, account_sections) = split_root_toml(root_toml);

    let full_toml = format!(
        r#"
        state_db_path = '{}'
        outbox_dir = '{}'
        transport = "http"
        bearer_token = "{TEST_BEARER_TOKEN}"
        {root_scalars}

        [telegram]
        api_id = 12345
        api_hash = "0123456789abcdef0123456789abcdef"
        session_db_path = '{}'

        [settings_auth]
        admin_password = "{TEST_ADMIN_PASSWORD}"
        cookie_secret = "webui-accounts-cookie-secret-key"

        [oauth]
        enabled = true
        issuer = "https://{TEST_HOST}"

        {account_sections}
        "#,
        state_db.display(),
        outbox.display(),
        root_session.display(),
    );

    let cfg = Config::from_toml_str(&full_toml).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backends: CreatedBackends = Arc::new(Mutex::new(Vec::new()));
    let disconnects: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let backends_ref = Arc::clone(&backends);
    let next_uid = Arc::new(AtomicU64::new(7001));
    let registry_raw = AccountRegistry::from_config_with_factory(
        cfg.clone(),
        Arc::clone(&storage),
        move |id, _| {
            let uid = next_uid.fetch_add(1, Ordering::Relaxed);
            let b = Arc::new(MockBackend::new());
            b.set_status(BackendStatus {
                connected: true,
                user_id: Some(CanonicalChatId::parse(&uid.to_string()).unwrap()),
                username: Some(format!("tg_{}", id.as_str())),
                phone_masked: None,
                dc_id: Some(2),
            });
            backends_ref
                .lock()
                .unwrap()
                .push((id.as_str().to_string(), Arc::clone(&b)));
            Ok(b)
        },
    )
    .unwrap();

    let backends_disc = Arc::clone(&backends);
    let disconnects_ref = Arc::clone(&disconnects);
    let registry = Arc::new(registry_raw.with_disconnect_hook(move |backend| {
        let list = backends_disc.lock().unwrap();
        let alias = list
            .iter()
            .find_map(|(k, v)| std::ptr::eq(Arc::as_ptr(v), backend).then(|| k.clone()))
            .unwrap_or_else(|| "unknown".to_string());
        disconnects_ref.lock().unwrap().push(alias);
    }));

    let jwks: Arc<dyn JwksProvider> = Arc::new(NullJwksProvider);
    let auth = Arc::new(SettingsAuth::from_app_config(
        &cfg,
        Arc::clone(&storage),
        jwks,
    ));
    let oauth_router =
        oauth::router_with_auth(cfg.clone(), Arc::clone(&storage), Arc::clone(&auth));
    let settings_router = settings::router_with_registry_and_qr(
        Arc::clone(&registry),
        Arc::clone(&auth),
        Arc::clone(&qr_provider) as Arc<dyn settings::qr_login::QrLoginProvider>,
    );
    let app = build_router_multi(Arc::clone(&registry), Some(settings_router), oauth_router);

    TestHarness {
        _dir: dir,
        cfg,
        storage,
        registry,
        disconnects,
        backends,
        app,
    }
}

fn sample_user(alias: &str) -> QrUserInfo {
    QrUserInfo {
        user_id: Some(format!("700{alias}")),
        username: Some(format!("{alias}_tg")),
        display_name: Some(format!("TG {alias}")),
    }
}

#[tokio::test]
async fn qr_login_pending_to_authorized_activates_account_mcp_and_oauth_dynamically() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        hard_ceiling = ["read"]
        whitelist_mode = "strict"
        safe_delete_only = true

        [accounts.work]
        label = "Work Static"
        hard_ceiling = ["read", "organize"]
        "#,
        Arc::clone(&qr_provider),
    );

    let sales_id = AccountId::parse("sales").unwrap();
    qr_provider.set_poll_sequence(
        &sales_id,
        vec![
            MockQrStep::Pending {
                token_payload: "tg://login?token=mock_sales_pending_0".to_string(),
            },
            MockQrStep::Pending {
                token_payload: "tg://login?token=mock_sales_pending_1".to_string(),
            },
            MockQrStep::Authorized {
                user: sample_user("sales"),
            },
        ],
    );

    let cookie = login_owner_cookie(&h.app).await;

    // Before QR login: only static "work" exists; /mcp/sales and PRM are 404.
    let (st, initial_accts) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req("/settings/api/accounts", &cookie))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(initial_accts["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(initial_accts["accounts"][0]["alias"], "work");
    assert_eq!(initial_accts["accounts"][0]["is_static"], true);

    let (st, missing_mcp) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(missing_mcp["error"], "unknown_account");

    let missing_prm = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/mcp/sales")
                .header(header::HOST, TEST_HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // A valid alias that is not configured yet gets the same PRM shape as a configured one.
    let (st, missing_prm_json) = resp_json(missing_prm).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        missing_prm_json["scopes_supported"],
        json!(["mcp:tools", "account:sales"])
    );

    // Start QR login for "sales".
    let (st, start_snap) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "sales", "display_name": "Sales Desk" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(start_snap["phase"], "pending_qr");
    assert_eq!(start_snap["alias"], "sales");
    assert_eq!(start_snap["display_name"], "Sales Desk");
    let login_id = start_snap["login_id"].as_str().unwrap().to_string();
    let svg_uri = start_snap["qr_svg_data_uri"].as_str().unwrap();
    let b64 = svg_uri
        .strip_prefix("data:image/svg+xml;base64,")
        .expect("SVG data URI prefix");
    let svg = String::from_utf8(B64_STD.decode(b64).unwrap()).unwrap();
    assert!(svg.contains("<svg") && svg.contains("</svg>"));

    // Poll #1: still pending.
    let (st, poll1) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll1["phase"], "pending_qr");
    assert!(poll1["activated"].is_null());

    // Poll #2: authorized (GET is strictly read-only, so account is NOT activated yet).
    let (st, poll2) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll2["phase"], "authorized");
    assert!(poll2["activated"].is_null());
    assert!(h.registry.get(&sales_id).is_none());

    // Explicit POST .../activate activates the authorized session without restart.
    let (st, act1) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(act1["phase"], "authorized");
    assert_eq!(act1["activated"], true);
    assert_eq!(act1["user"]["username"], "sales_tg");

    // Duplicate POST .../activate and follow-up GET poll remain idempotent with 1 audit row.
    let (st, act2) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(act2["phase"], "authorized");
    assert_eq!(act2["activated"], true);

    let (st, poll3) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll3["phase"], "authorized");
    assert_eq!(poll3["activated"], true);

    let (st, audit_resp) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                "/settings/api/audit?account=all&event=account_qr_authorized",
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auth_events = audit_resp["events"].as_array().unwrap();
    assert_eq!(auth_events.len(), 1);
    assert_eq!(auth_events[0]["account_id"], GLOBAL_ACCOUNT_ID);
    assert_eq!(auth_events[0]["target_peer"], "sales");

    // GET /settings/api/accounts and /settings/api/state?account=sales immediately expose "sales".
    let (st, accts_after) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req("/settings/api/accounts", &cookie))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sales_item = accts_after["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["alias"] == "sales")
        .expect("sales account listed");
    assert_eq!(sales_item["display_name"], "Sales Desk");
    assert_eq!(sales_item["is_static"], false);
    assert_eq!(sales_item["is_default"], false);
    assert_eq!(sales_item["whitelist_mode"], "strict");
    assert_eq!(sales_item["hard_ceiling"], json!(["read"]));

    let (st, sales_state) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req("/settings/api/state?account=sales", &cookie))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sales_state["account"], "sales");
    assert_eq!(sales_state["hard_ceiling"], json!(["read"]));

    // Dynamic /mcp/sales works immediately, isolates to sales backend, and enforces root hard_ceiling=["read"].
    let (st, mcp_status) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "status", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        mcp_status["result"]["structuredContent"]["telegram"]["username"],
        "tg_sales"
    );

    let (st, tools_list) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tool_names: Vec<&str> = tools_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!tool_names.contains(&"send_message"));
    assert!(tool_names.contains(&"read_messages"));

    // Unpinned /mcp list_accounts includes both work and sales.
    let (st, unpinned_list) = post_mcp(
        &h.app,
        "/mcp",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_accounts", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let listed = unpinned_list["result"]["structuredContent"]["accounts"]
        .as_array()
        .unwrap();
    let aliases: Vec<&str> = listed.iter().filter_map(|a| a["alias"].as_str()).collect();
    assert_eq!(aliases, vec!["sales", "work"]);

    // Dynamic OAuth discovery & PKCE issuance for account:sales work without restart!
    let (st, sales_prm) = resp_json(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource/mcp/sales")
                    .header(header::HOST, TEST_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sales_prm["resource"],
        format!("https://{TEST_HOST}/mcp/sales")
    );
    assert_eq!(
        sales_prm["scopes_supported"],
        json!(["mcp:tools", "account:sales"])
    );

    let (st, as_meta) = resp_json(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .header(header::HOST, TEST_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(as_meta["scopes_supported"], json!(["mcp:tools"]));

    // Register OAuth client and issue token scoped to /mcp/sales.
    let (st, dcr) = resp_json(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/register")
                    .header(header::HOST, TEST_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"client_name":"DynamicSalesClient","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let client_id = dcr["client_id"].as_str().unwrap();
    let verifier = "dynamic-sales-account-pkce-verifier-with-sufficient-entropy-01234";
    let challenge = s256_challenge(verifier);

    let (st, auth_html) = resp_text(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&scope=mcp%3Atools&resource=https%3A%2F%2F{TEST_HOST}%2Fmcp%2Fsales"
                ),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csrf = extract_hidden_input(&auth_html, "csrf_token").unwrap();

    let approve = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/authorize")
                .header(header::HOST, TEST_HOST)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&scope=mcp%3Atools%20account%3Asales&resource=https%3A%2F%2F{TEST_HOST}%2Fmcp%2Fsales&csrf_token={csrf}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve.status(), StatusCode::FOUND);
    let code = query_param_from_location(
        approve
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    let (st, tok_json) = resp_json(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/oauth/token")
                    .header(header::HOST, TEST_HOST)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&client_id={client_id}&code_verifier={verifier}&resource=https%3A%2F%2F{TEST_HOST}%2Fmcp%2Fsales"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tok_json["scope"], "mcp:tools account:sales");
    let oauth_token = tok_json["access_token"].as_str().unwrap();

    let (st, _) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(oauth_token),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    for bad_path in ["/mcp", "/mcp/work"] {
        let (st, _) = post_mcp(
            &h.app,
            bad_path,
            Some(oauth_token),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "ping" }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "path={bad_path}");
    }

    // Simulated restart: rebuild AccountRegistry from Storage and confirm dynamic "sales" persists.
    let reloaded =
        AccountRegistry::from_config_with_factory(h.cfg.clone(), Arc::clone(&h.storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap();
    let sales_reloaded = reloaded.get(&sales_id).expect("sales persisted in sqlite");
    assert_eq!(sales_reloaded.display_name, "Sales Desk");
    assert!(!reloaded.is_static_account(&sales_id));
    assert_eq!(
        sales_reloaded.policy.config().hard_ceiling,
        [ToolTier::Read].into_iter().collect()
    );
    assert_eq!(
        sales_reloaded.policy.config().whitelist_mode,
        WhitelistMode::Strict
    );
}

#[tokio::test]
async fn qr_login_2fa_wrong_password_retries_and_succeeds() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        Arc::clone(&qr_provider),
    );
    let support_id = AccountId::parse("support").unwrap();
    qr_provider.set_poll_sequence(
        &support_id,
        vec![MockQrStep::Needs2fa {
            hint: Some("first pet".to_string()),
            expected_password: "correct-horse-battery".to_string(),
            user: sample_user("support"),
        }],
    );

    let cookie = login_owner_cookie(&h.app).await;
    let (st, start_snap) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "support" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let login_id = start_snap["login_id"].as_str().unwrap().to_string();

    // Poll moves to needs_2fa with password hint.
    let (st, needs_2fa) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(needs_2fa["phase"], "needs_2fa");
    assert_eq!(needs_2fa["hint"], "first pet");
    assert!(needs_2fa["qr_svg_data_uri"].is_null());

    // Empty password fails cleanly with 400.
    let (st, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/2fa"),
                json!({ "password": "" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Wrong 2FA password returns 400 with needs_2fa (NOT 401 so WebUI doesn't log user out).
    let (st, wrong_resp) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/2fa"),
                json!({ "password": "wrong-password" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(wrong_resp["phase"], "needs_2fa");
    assert!(
        wrong_resp["error"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("invalid")
    );
    assert!(h.registry.get(&support_id).is_none());

    // Correct password completes login and activates account.
    let (st, ok_resp) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/2fa"),
                json!({ "password": "correct-horse-battery" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_resp["phase"], "authorized");
    assert_eq!(ok_resp["activated"], true);
    assert!(h.registry.get(&support_id).is_some());

    let (st, mcp_status) = post_mcp(
        &h.app,
        "/mcp/support",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "status", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        mcp_status["result"]["structuredContent"]["telegram"]["username"],
        "tg_support"
    );
}

#[tokio::test]
async fn qr_login_expiry_cancellation_and_concurrency_cap() {
    let qr_provider = Arc::new(MockQrLoginProvider::with_limits(5, Duration::from_secs(60)));
    let h = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        Arc::clone(&qr_provider),
    );
    let cookie = login_owner_cookie(&h.app).await;

    let mut login_ids = Vec::new();
    for i in 1..=5 {
        let (st, snap) = resp_json(
            h.app
                .clone()
                .oneshot(same_origin_json_req(
                    Method::POST,
                    "/settings/api/accounts/qr/start",
                    json!({ "alias": format!("cap{i}") }),
                    Some(&cookie),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        login_ids.push(snap["login_id"].as_str().unwrap().to_string());
    }

    // 6th concurrent session exceeds bound (5) -> 429 Too Many Requests.
    let (st, cap_err) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "cap6" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(cap_err["error"].as_str().is_some());

    // Cancel first session -> phase=cancelled, slot freed, account NOT created.
    let (st, cancel_resp) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{}/cancel", login_ids[0]),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cancel_resp["phase"], "cancelled");
    assert!(h.registry.get(&AccountId::parse("cap1").unwrap()).is_none());

    // Slot is now free for cap6.
    let (st, cap6_resp) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "cap6" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cap6_resp["phase"], "pending_qr");

    // Forced expiration transitions cleanly to expired without activation.
    assert!(qr_provider.expire_now(&login_ids[1]));
    let (st, exp_resp) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{}", login_ids[1]),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp_resp["phase"], "expired");
    assert!(h.registry.get(&AccountId::parse("cap2").unwrap()).is_none());

    // Submitting 2FA to an expired session fails cleanly with 400 and never activates.
    let (st, exp_2fa) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{}/2fa", login_ids[1]),
                json!({ "password": "anything" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(exp_2fa["error"].as_str().unwrap().contains("Expired"));

    // Short TTL automatic timeout verification.
    let short_provider = Arc::new(MockQrLoginProvider::with_limits(
        5,
        Duration::from_millis(20),
    ));
    let h_short = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        short_provider,
    );
    let short_cookie = login_owner_cookie(&h_short.app).await;
    let (_, short_start) = resp_json(
        h_short
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "shortttl" }),
                Some(&short_cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    let short_id = short_start["login_id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(35)).await;
    let (st, short_poll) = resp_json(
        h_short
            .app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{short_id}"),
                &short_cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(short_poll["phase"], "expired");
    assert!(
        h_short
            .registry
            .get(&AccountId::parse("shortttl").unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn qr_login_enforces_server_derived_paths_hard_ceiling_static_preservation_and_csrf_auth() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        hard_ceiling = ["read"]
        whitelist_mode = "strict"

        [accounts.work]
        label = "Work Custom Static"
        hard_ceiling = ["read", "organize"]
        "#,
        Arc::clone(&qr_provider),
    );
    let cookie = login_owner_cookie(&h.app).await;

    // 1. Unauthenticated access returns 401 across all account endpoints.
    for (method, path) in [
        (Method::GET, "/settings/api/accounts"),
        (Method::POST, "/settings/api/accounts/qr/start"),
        (Method::DELETE, "/settings/api/accounts/ops"),
    ] {
        let res = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, TEST_HOST)
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"alias":"ops"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "path={path}");
    }

    // 2. MCP Bearer token is rejected 403 on settings account routes.
    let res = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/accounts")
                .header(header::HOST, TEST_HOST)
                .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 3. CSRF guards block cross-site / missing origin headers on POST & DELETE mutations.
    for (method, uri, body) in [
        (
            Method::POST,
            "/settings/api/accounts/qr/start",
            json!({ "alias": "ops" }),
        ),
        (
            Method::POST,
            "/settings/api/accounts/qr/id1/activate",
            json!({}),
        ),
        (
            Method::POST,
            "/settings/api/accounts/qr/id1/2fa",
            json!({ "password": "pw" }),
        ),
        (
            Method::POST,
            "/settings/api/accounts/qr/id1/cancel",
            json!({}),
        ),
        (Method::DELETE, "/settings/api/accounts/ops", json!({})),
    ] {
        let res = h
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header(header::HOST, TEST_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("sec-fetch-site", "cross-site")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }

    // 4. Reject unknown/privileged fields via deny_unknown_fields and reject invalid alias/label inputs.
    for bad_payload in [
        json!({ "alias": "evil", "session_db_path": "/tmp/pwn.db" }),
        json!({ "alias": "evil", "hard_ceiling": ["admin"] }),
        json!({ "alias": "evil", "is_static": true }),
    ] {
        let res = h
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                bad_payload.clone(),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert!(
            res.status().is_client_error(),
            "forbidden field payload must fail closed: {bad_payload} -> {}",
            res.status()
        );
    }

    for invalid_req in [
        json!({ "alias": "../../etc" }),
        json!({ "alias": "Uppercase" }),
        json!({ "alias": "" }),
        json!({ "alias": "ok", "display_name": "a\nb" }),
        json!({ "alias": "ok", "display_name": "x".repeat(121) }),
    ] {
        let res = h
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                invalid_req,
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // 5. Server derives session_db_path and inherits root hard_ceiling on dynamic "ops".
    let ops_id = AccountId::parse("ops").unwrap();
    qr_provider.set_poll_sequence(
        &ops_id,
        vec![MockQrStep::Authorized {
            user: sample_user("ops"),
        }],
    );
    let (st, ops_start) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "ops" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ops_login_id = ops_start["login_id"].as_str().unwrap();
    let (st, ops_auth) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{ops_login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ops_auth["phase"], "authorized");
    assert!(h.registry.get(&ops_id).is_none());
    let (st, ops_act) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{ops_login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ops_act["activated"], true);

    // 6. Re-login on static TOML "work" preserves its exact TOML label + hard_ceiling and disconnects old backend!
    let work_id = AccountId::parse("work").unwrap();
    let work_backend_before = {
        let list = h.backends.lock().unwrap();
        Arc::clone(&list.iter().rfind(|(k, _)| k == "work").unwrap().1)
    };
    qr_provider.set_poll_sequence(
        &work_id,
        vec![MockQrStep::Authorized {
            user: sample_user("work"),
        }],
    );
    let (st, work_start) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "work", "display_name": "Attempted Overwrite" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(work_start["display_name"], "Work Custom Static");
    let work_login_id = work_start["login_id"].as_str().unwrap();
    let (st, work_done) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{work_login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(work_done["phase"], "authorized");
    let (st, work_act) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{work_login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(work_act["activated"], true);

    let work_entry = h.registry.get(&work_id).unwrap();
    assert!(h.registry.is_static_account(&work_id));
    assert_eq!(work_entry.display_name, "Work Custom Static");
    assert_eq!(
        work_entry.policy.config().hard_ceiling,
        [ToolTier::Read, ToolTier::Organize].into_iter().collect()
    );
    let work_backend_after = {
        let list = h.backends.lock().unwrap();
        Arc::clone(&list.iter().rfind(|(k, _)| k == "work").unwrap().1)
    };
    assert!(!Arc::ptr_eq(&work_backend_before, &work_backend_after));
    assert!(h.disconnects.lock().unwrap().iter().any(|a| a == "work"));

    // Verify captured provider configs strictly match server-derived paths & ceilings.
    let captured = qr_provider.captured_configs();
    let (_, ops_cfg) = captured.iter().find(|(id, _)| id == &ops_id).unwrap();
    assert_eq!(
        ops_cfg.telegram.session_db_path,
        h.cfg
            .telegram
            .session_db_path
            .parent()
            .unwrap()
            .join("session_ops.db")
    );
    assert_eq!(ops_cfg.hard_ceiling, [ToolTier::Read].into_iter().collect());
    assert_eq!(ops_cfg.whitelist_mode, WhitelistMode::Strict);

    let (_, work_cfg) = captured.iter().find(|(id, _)| id == &work_id).unwrap();
    assert_eq!(
        work_cfg.hard_ceiling,
        [ToolTier::Read, ToolTier::Organize].into_iter().collect()
    );
}

#[tokio::test]
async fn delete_dynamic_account_cleans_up_runtime_sqlite_session_mcp_and_oauth() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        [accounts.static2]
        label = "Static Two"
        "#,
        Arc::clone(&qr_provider),
    );
    let cookie = login_owner_cookie(&h.app).await;
    let tempdyn_id = AccountId::parse("tempdyn").unwrap();

    // Seed session files matching RusqliteSession WAL naming so removal verifies full disk cleanup.
    let dyn_cfg = h.registry.account_config_for(&tempdyn_id).unwrap();
    let sess_db = dyn_cfg.telegram.session_db_path;
    let sess_wal = std::path::PathBuf::from(format!("{}-wal", sess_db.display()));
    let sess_shm = std::path::PathBuf::from(format!("{}-shm", sess_db.display()));
    std::fs::create_dir_all(sess_db.parent().unwrap()).unwrap();
    std::fs::write(&sess_db, b"sqlite").unwrap();
    std::fs::write(&sess_wal, b"wal").unwrap();
    std::fs::write(&sess_shm, b"shm").unwrap();

    qr_provider.set_poll_sequence(
        &tempdyn_id,
        vec![MockQrStep::Authorized {
            user: sample_user("tempdyn"),
        }],
    );
    let (_, start_snap) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "tempdyn", "display_name": "Temp Dyn" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    let login_id = start_snap["login_id"].as_str().unwrap();
    let (st, poll) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(poll["phase"], "authorized");
    let (st, act) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(act["activated"], true);

    // Static accounts (both default and non-default) cannot be deleted via API.
    for static_alias in ["work", "static2"] {
        let (st, err) = resp_json(
            h.app
                .clone()
                .oneshot(same_origin_json_req(
                    Method::DELETE,
                    &format!("/settings/api/accounts/{static_alias}"),
                    json!({}),
                    Some(&cookie),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "alias={static_alias}");
        assert!(err["error"].as_str().is_some());
    }

    // Deleting unknown alias returns 404.
    let (st, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::DELETE,
                "/settings/api/accounts/ghost",
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Delete dynamic "tempdyn" -> removes from runtime, SQLite, disk, MCP, and OAuth.
    let (st, del_ok) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::DELETE,
                "/settings/api/accounts/tempdyn",
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_ok["ok"], true);
    assert_eq!(del_ok["alias"], "tempdyn");

    assert!(h.disconnects.lock().unwrap().iter().any(|a| a == "tempdyn"));
    assert!(!sess_db.exists());
    assert!(!sess_wal.exists());
    assert!(!sess_shm.exists());
    assert!(h.registry.get(&tempdyn_id).is_none());
    assert!(
        h.storage
            .list_dynamic_accounts()
            .unwrap()
            .into_iter()
            .all(|r| r.account_id != tempdyn_id)
    );

    let (st, mcp_after) = post_mcp(
        &h.app,
        "/mcp/tempdyn",
        Some(TEST_BEARER_TOKEN),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(mcp_after["error"], "unknown_account");

    let prm_after = h
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/mcp/tempdyn")
                .header(header::HOST, TEST_HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // A removed alias is still a valid alias shape, so its PRM has the same structure as any other.
    let (st, prm_after_json) = resp_json(prm_after).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        prm_after_json["resource"],
        format!("https://{TEST_HOST}/mcp/tempdyn")
    );
    assert_eq!(
        prm_after_json["scopes_supported"],
        json!(["mcp:tools", "account:tempdyn"])
    );

    let (st, as_meta_after) = resp_json(
        h.app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .header(header::HOST, TEST_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(as_meta_after["scopes_supported"], json!(["mcp:tools"]));

    let (st, audit_resp) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                "/settings/api/audit?account=all&event=account_removed",
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(audit_resp["events"].as_array().unwrap().len(), 1);
    assert_eq!(audit_resp["events"][0]["account_id"], GLOBAL_ACCOUNT_ID);
    assert_eq!(audit_resp["events"][0]["target_peer"], "tempdyn");

    // Second delete returns 404.
    let (st, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::DELETE,
                "/settings/api/accounts/tempdyn",
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn settings_html_and_app_js_include_qr_modal_i18n_and_csp_safe_markup() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        qr_provider,
    );
    let cookie = login_owner_cookie(&h.app).await;

    let html_res = h
        .app
        .clone()
        .oneshot(authed_get_req("/settings", &cookie))
        .await
        .unwrap();
    assert_eq!(html_res.status(), StatusCode::OK);
    let csp = html_res
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| HeaderValue::to_str(v).ok())
        .unwrap_or("");
    assert!(csp.contains("img-src 'self' data:"), "csp={csp}");
    assert!(!csp.contains("'unsafe-inline'"), "csp={csp}");

    let (_, html) = resp_text(html_res).await;
    assert!(html.contains("id=\"root\""), "HTML missing #root");
    assert!(
        html.contains("/settings/assets/"),
        "HTML missing built /settings/assets/ bundle"
    );
    let js_path = html
        .split("src=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("built JS bundle script src in index.html");

    let (st, js) = resp_text(
        h.app
            .clone()
            .oneshot(authed_get_req(js_path, &cookie))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for marker in [
        "/settings/api/accounts/qr/start",
        "/settings/api/accounts/qr/",
        "/cancel",
        "/2fa",
        "DELETE",
        "data:image/svg+xml;base64,",
        "Add account (QR)",
        "Добавить аккаунт (QR)",
        "scope=all",
    ] {
        assert!(js.contains(marker), "built JS bundle missing {marker}");
    }

    // Deleting an account cancels any active QR login session cleanly instead of leaving it alive.
    let qr_for_race = Arc::new(MockQrLoginProvider::new());
    let h_race = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        Arc::clone(&qr_for_race),
    );
    let race_cookie = login_owner_cookie(&h_race.app).await;
    let (st_start, start_snap) = resp_json(
        h_race
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "tempdyn", "display_name": "Temp" }),
                Some(&race_cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_start, StatusCode::OK);
    let login_id = start_snap["login_id"].as_str().unwrap().to_string();

    // Activate via Authorize -> poll -> POST .../activate -> confirm DELETE cancels follow-up re-login QR before removing.
    assert!(qr_for_race.authorize_now(
        &login_id,
        QrUserInfo {
            user_id: Some("4242".to_string()),
            username: Some("tempdyn_user".to_string()),
            display_name: Some("Temp Dyn".to_string()),
        }
    ));
    let (st_poll, _) = resp_json(
        h_race
            .app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &race_cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK);
    let (st_act, _) = resp_json(
        h_race
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&race_cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_act, StatusCode::OK);

    let (st_relogin, relogin_snap) = resp_json(
        h_race
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "tempdyn" }),
                Some(&race_cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_relogin, StatusCode::OK);
    let relogin_id = relogin_snap["login_id"].as_str().unwrap().to_string();

    let (st_del, _) = resp_json(
        h_race
            .app
            .clone()
            .oneshot(same_origin_json_req(
                Method::DELETE,
                "/settings/api/accounts/tempdyn",
                json!({}),
                Some(&race_cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);

    let cancelled_snap = qr_for_race
        .poll_qr_login(&relogin_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cancelled_snap.phase, QrLoginPhase::Cancelled);
}

#[tokio::test]
async fn qr_get_is_strictly_readonly_and_activate_enforces_state_machine_and_2fa_cap() {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        [accounts.work]
        label = "Work"
        "#,
        Arc::clone(&qr_provider),
    );
    let cookie = login_owner_cookie(&h.app).await;

    // Unknown login_id -> 404.
    let (st_missing, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/missing_id/activate",
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_missing, StatusCode::NOT_FOUND);

    // PendingQr -> POST .../activate returns 409 Conflict with snapshot.
    let (st, start) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "pending_only" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let login_id = start["login_id"].as_str().unwrap().to_string();

    let (st_conflict, conflict_body) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_conflict, StatusCode::CONFLICT);
    assert_eq!(conflict_body["phase"], "pending_qr");

    // Transition to Needs2fa -> POST .../2fa rejects >1024-byte password with 400; activate returns 409.
    assert!(qr_provider.require_2fa(
        &login_id,
        Some("hint"),
        "secret",
        sample_user("pending_only"),
    ));
    let (st_2fa_cap, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/2fa"),
                json!({ "password": "x".repeat(1025) }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_2fa_cap, StatusCode::BAD_REQUEST);

    let (st_2fa_conflict, body_2fa_conflict) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_2fa_conflict, StatusCode::CONFLICT);
    assert_eq!(body_2fa_conflict["phase"], "needs_2fa");

    // Transition to Authorized -> GET stays read-only (does not activate); DELETE cancels unactivated Authorized session.
    let (st_2fa_ok, body_2fa_ok) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/2fa"),
                json!({ "password": "secret" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_2fa_ok, StatusCode::OK);
    assert_eq!(body_2fa_ok["phase"], "authorized");
    assert_eq!(body_2fa_ok["activated"], true);

    // SW-03: Start a second unactivated Authorized QR session for a deleted/existing alias,
    // then DELETE /accounts/{alias} and verify poll + activate cannot resurrect it.
    let ghost_alias = AccountId::parse("ghostdyn").unwrap();
    let (st_g, g_start) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "ghostdyn" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_g, StatusCode::OK);
    let ghost_login_id = g_start["login_id"].as_str().unwrap().to_string();
    assert!(qr_provider.authorize_now(&ghost_login_id, sample_user("ghostdyn")));

    // GET must NOT activate ghostdyn.
    let (st_get_ghost, get_ghost) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{ghost_login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_get_ghost, StatusCode::OK);
    assert_eq!(get_ghost["phase"], "authorized");
    assert!(get_ghost["activated"].is_null());
    assert!(h.registry.get(&ghost_alias).is_none());

    // DELETE /accounts/ghostdyn cancels the unactivated Authorized QR session.
    let (st_del_ghost, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::DELETE,
                "/settings/api/accounts/ghostdyn",
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_del_ghost, StatusCode::NOT_FOUND);

    // Poll shows Cancelled and POST .../activate returns 409 without resurrecting ghostdyn.
    let (st_after_del, after_del) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{ghost_login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_after_del, StatusCode::OK);
    assert_eq!(after_del["phase"], "cancelled");

    let (st_resurrect, resurrect_body) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{ghost_login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_resurrect, StatusCode::CONFLICT);
    assert_eq!(resurrect_body["phase"], "cancelled");
    assert!(h.registry.get(&ghost_alias).is_none());
}

#[tokio::test]
async fn runtime_whitelist_mode_switches_independently_across_static_and_qr_accounts_without_restart()
 {
    let qr_provider = Arc::new(MockQrLoginProvider::new());
    let h = build_harness(
        r#"
        default_account = "work"
        hard_ceiling = ["read", "organize", "send"]
        whitelist_mode = "strict"

        [accounts.work]
        label = "Work"
        whitelist_mode = "strict"

        [accounts.personal]
        label = "Personal"
        whitelist_mode = "strict"
        "#,
        Arc::clone(&qr_provider),
    );
    let cookie = login_owner_cookie(&h.app).await;

    // Add a dynamic QR account "sales".
    let sales_id = AccountId::parse("sales").unwrap();
    qr_provider.set_poll_sequence(
        &sales_id,
        vec![MockQrStep::Authorized {
            user: sample_user("sales"),
        }],
    );
    let (st_start, start_json) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/accounts/qr/start",
                json!({ "alias": "sales", "display_name": "Sales QR" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_start, StatusCode::OK);
    let login_id = start_json["login_id"].as_str().unwrap();

    let (st_poll, poll_json) = resp_json(
        h.app
            .clone()
            .oneshot(authed_get_req(
                &format!("/settings/api/accounts/qr/{login_id}"),
                &cookie,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK);
    assert_eq!(poll_json["phase"], "authorized");

    let (st_act, act_json) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                &format!("/settings/api/accounts/qr/{login_id}/activate"),
                json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_act, StatusCode::OK);
    assert_eq!(act_json["activated"], true);

    // Initially, sending to non-whitelisted peer "9001" is blocked on both work and sales.
    for path in ["/mcp/work", "/mcp/sales"] {
        let (st, res) = post_mcp(
            &h.app,
            path,
            Some(TEST_BEARER_TOKEN),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_message",
                    "arguments": { "to": "9001", "text": "hello before" }
                }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(res["result"]["isError"], true, "path={path}");
        assert_eq!(
            res["result"]["structuredContent"]["reason"],
            "not_whitelisted"
        );
    }

    // Toggle "sales" (dynamic QR) to whitelist_mode = "off" via Settings API.
    let (st, sales_off) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/whitelist-mode?account=sales",
                json!({ "mode": "off" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sales_off["whitelist_mode"], "off");

    // /mcp/sales send_message now succeeds immediately without restart, while /mcp/work & /mcp/personal stay blocked.
    let (st, sales_send) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "send_message",
                "arguments": { "to": "9001", "text": "hello sales" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(sales_send["result"]["isError"], true);

    let (st, work_still_blocked) = post_mcp(
        &h.app,
        "/mcp/work",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "send_message",
                "arguments": { "to": "9001", "text": "hello work" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(work_still_blocked["result"]["isError"], true);
    assert_eq!(
        work_still_blocked["result"]["structuredContent"]["reason"],
        "not_whitelisted"
    );

    // MCP status & list_accounts reflect live per-account modes.
    let (st, sales_status) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "status", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sales_status["result"]["structuredContent"]["whitelist_mode"],
        "off"
    );

    let (st, list_res) = post_mcp(
        &h.app,
        "/mcp",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "list_accounts", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let listed = list_res["result"]["structuredContent"]["accounts"]
        .as_array()
        .unwrap();
    assert_eq!(
        listed.iter().find(|a| a["alias"] == "sales").unwrap()["whitelist_mode"],
        "off"
    );
    assert_eq!(
        listed.iter().find(|a| a["alias"] == "work").unwrap()["whitelist_mode"],
        "strict"
    );

    // Toggle "personal" (static) -> off, then toggle "sales" back -> strict.
    let (st, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/whitelist-mode?account=personal",
                json!({ "mode": "off" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = resp_json(
        h.app
            .clone()
            .oneshot(same_origin_json_req(
                Method::POST,
                "/settings/api/whitelist-mode?account=sales",
                json!({ "mode": "strict" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, sales_reblocked) = post_mcp(
        &h.app,
        "/mcp/sales",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "send_message",
                "arguments": { "to": "9001", "text": "blocked again" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sales_reblocked["result"]["isError"], true);

    let (st, personal_allowed) = post_mcp(
        &h.app,
        "/mcp/personal",
        Some(TEST_BEARER_TOKEN),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "send_message",
                "arguments": { "to": "9001", "text": "allowed on personal" }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(personal_allowed["result"]["isError"], true);

    // Simulated restart: personal override survives reload from SQLite.
    let reloaded =
        AccountRegistry::from_config_with_factory(h.cfg.clone(), Arc::clone(&h.storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap();
    assert_eq!(
        reloaded
            .get(&AccountId::parse("personal").unwrap())
            .unwrap()
            .policy
            .effective_whitelist_mode()
            .unwrap(),
        WhitelistMode::Off
    );
    assert_eq!(
        reloaded
            .get(&AccountId::parse("work").unwrap())
            .unwrap()
            .policy
            .effective_whitelist_mode()
            .unwrap(),
        WhitelistMode::Strict
    );
}
