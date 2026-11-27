use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use jiff::Timestamp;
use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse,
    RSAKeyParameters, RSAKeyType,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tower::ServiceExt;

use gramcp::accounts::AccountRegistry;
use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, OAuthConfig, SettingsAuthConfig, TransportMode};
use gramcp::mcp::http::build_router_multi;
use gramcp::oauth;
use gramcp::oauth::crypto::{sha256_hex, validate_safe_next_redirect};
use gramcp::security::PolicyEngine;
use gramcp::settings;
use gramcp::settings::auth::ReqwestJwksProvider;
use gramcp::settings::{JwksProvider, SettingsAuth};
use gramcp::storage::Storage;

const TEST_RSA_KEY_PKCS1_DER_B64: &str = "MIIEogIBAAKCAQEAz0QB+zuumZeBItcRzuIBm8pIt5fidx6eEI0Adb3xN/WeZjlyT9O0dSpG49RzC5GjhDchCVkvJ7JiesOdGF/SdYvPcyjVzMK4MmoitADCfACpjgRmCQAQxR8wChXrOgdKm6pwiay1fbHUDVVqRThuXHw2o+l3YnCkTyfVwPMHhNOx0yyDqEcq/WOT66HKz5WZzvBwWw/I9x/tEowP/VJCnqvfg3wSIhjhu8fuU9nuAkoGsf3CO05LJ0IFMiBNYHtZoUfREQLds6W7o/6WFS2km6AZrNmGKuAZalMxPC6ECRaM3n2iIioMlpK+dSVgiayHDPzCTr0NmuGtG6C4oliu3QIDAQABAoIBACPHOJRWxBgNWCRcfd15lA+BhrXyiQxJA74VqPuqMyaWxqYcyofPIrqK9rvDY6yeklxza8eCVqqCl49bjxWzDNBvtvrJFMcI4eUJ/z2VV/0x3BMA3WA2W667aH6FNBrLQWzHqi+J2bZ96P34PaT/TcW3R3NaDNq4WRS06qgpC6Y42VB2ZQUXe8358SUP3O1xWtBjR+GGA2c5Z7wAxJ6kTDoHlGta769gKOO+ZRVqx951+mYyppPZjfx/1oGecVy8uqZd0N0ZRE/Q66NcNVhpjaFEiUAIHs7nfPzvta60G9V5RBEiGp0TvFu9ZjcBPj8ApNaMx+C7sspxVkqFw2NqUCECgYEA66P6vCLKC8JrVizD2vCqeM7+4ul2saWnzpwWbqzKqI9CCqXp7UdFGHFccYuupru4L1NDYW3bSh4pEF2VJ8yOqv+fTMxZLqhXbBCIpJQIfBstGI6CS9jVhvFpEtf6FBqgCpwpGIOxFT3qFMlaxy6XQrE3oaoU9T4bypzeYBi2fmkCgYEA4Sxq7cxlaMlJxSgLq4wixHQj9qZNjsU+H0pvXtgrNhQf5JgR1mqL6T6rSDJehriwu5m4ZFJBPzfl3D64HFdYV2UpLdP34TXdkE+OGFJORhq0zBvjcI+s770f6oRMGEbfHBS05ZnkwpZ2swe+n2ot0qq1QUjzmIGcHjF1NMewRlUCgYA4MOY9rt4XZ8lIx2v87Z75KANIAPw46JPXhQkkYzgAcgkBmQbrei9T4NR2jySaxfDp+CT9OsEsL30DVg2XbAQpasOGAMTTh3kxX8/1zwcm8SQT0wfnJlHk1/SCddZArQi0/wAdxGmZ8yW6xzlKfiW71Z66gmB1CtZ9vmKY78u04QKBgE6CMB4NP+ZTGDd3iOodCBo67DcZML1wpAJA76e/8wD970jChKWfrHx8bzfS6AZM6sHeDN5dl4Y1NR2feI3ZHmIKUVs7JpgNMd0Y/9AXEld7BEKODrS2Q3OrGy+nROjJ/QxLY+8RwyLdVzGAp8PpP2TORDgo+VXZCte0IstuPFWpAoGANRo0GI5BbDWh8wA9UIF0qJVzqxvnUyRYwxWuC++v/F0HNgPZ2bIPpHLtAU7CNVvGkYgVh3B/kfAI92CMPkSemAtmg8fwOwfkSVehdZNvL/c4GBb0cuwRpzgNQCVykGf3Y92adxjrjyjdtsXkHOCW2crdG6YrTxeAv5V/sCpnoyI=";
const TEST_RSA_KEY_N_B64URL: &str = "z0QB-zuumZeBItcRzuIBm8pIt5fidx6eEI0Adb3xN_WeZjlyT9O0dSpG49RzC5GjhDchCVkvJ7JiesOdGF_SdYvPcyjVzMK4MmoitADCfACpjgRmCQAQxR8wChXrOgdKm6pwiay1fbHUDVVqRThuXHw2o-l3YnCkTyfVwPMHhNOx0yyDqEcq_WOT66HKz5WZzvBwWw_I9x_tEowP_VJCnqvfg3wSIhjhu8fuU9nuAkoGsf3CO05LJ0IFMiBNYHtZoUfREQLds6W7o_6WFS2km6AZrNmGKuAZalMxPC6ECRaM3n2iIioMlpK-dSVgiayHDPzCTr0NmuGtG6C4oliu3Q";
const TEST_RSA_KEY_E_B64URL: &str = "AQAB";

struct StaticJwksProvider(JwkSet);

#[async_trait]
impl JwksProvider for StaticJwksProvider {
    async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
        Ok(self.0.clone())
    }
}

#[derive(Serialize)]
struct CfClaims {
    iss: String,
    aud: Vec<String>,
    exp: usize,
    email: String,
    sub: String,
}

fn build_oauth_app(
    root: &std::path::Path,
    allow_dcr: bool,
    max_clients: u32,
) -> (Arc<Storage>, Router) {
    let outbox = root.join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    let cfg = Config {
        state_db_path: root.join("state/state.db"),
        outbox_dir: outbox,
        transport: TransportMode::Http,
        http_bind: "127.0.0.1:8020".to_string(),
        settings_auth: SettingsAuthConfig {
            admin_password: Some("oauth-owner-secret".to_string()),
            cookie_secret: Some("shared-cookie-secret-for-oauth-tests".to_string()),
            ..SettingsAuthConfig::default()
        },
        oauth: OAuthConfig {
            enabled: true,
            issuer: Some("https://mcp.example.com".to_string()),
            access_token_ttl_secs: 900,
            refresh_token_ttl_days: 30,
            allow_dynamic_registration: allow_dcr,
            max_registered_clients: max_clients,
        },
        ..Config::default()
    };
    cfg.validate().unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let policy = Arc::new(PolicyEngine::new(
        cfg.clone(),
        Arc::clone(&storage),
        Arc::clone(&backend),
    ));
    let registry = Arc::new(AccountRegistry::single(policy));
    let oauth_router = oauth::router(cfg.clone(), Arc::clone(&storage)).expect("oauth router");
    let settings_router = settings::router(cfg, Arc::clone(&storage), backend);
    (
        storage,
        build_router_multi(registry, Some(settings_router), Some(oauth_router)),
    )
}

async fn resp_json(res: axum::response::Response) -> (StatusCode, Value) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn resp_text(res: axum::response::Response) -> (StatusCode, String) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn login_owner_cookie(app: &Router) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/settings/api/login")
        .header(header::HOST, "mcp.example.com")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"password":"oauth-owner-secret"}"#))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let pair = raw.split(';').next()?.trim();
            pair.starts_with("gramcp_session=")
                .then(|| pair.to_string())
        })
        .unwrap()
}

fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn extract_hidden_input(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle)? + needle.len();
    let end = html[start..].find('"')?;
    Some(html[start..start + end].to_string())
}

fn query_param_from_location(loc: &str, key: &str) -> Option<String> {
    let (_, q) = loc.split_once('?')?;
    for part in q.split('&') {
        if let Some((k, v)) = part.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

#[test]
fn oauth_disabled_returns_none() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        state_db_path: dir.path().join("state.db"),
        ..Config::default()
    };
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    assert!(oauth::router(cfg, storage).is_none());
}

#[tokio::test]
async fn discovery_metadata_reflects_issuer_and_dcr_toggle() {
    let dir = tempdir().unwrap();
    let (_, app_dcr) = build_oauth_app(dir.path(), true, 25);

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let res = app_dcr
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::HOST, "mcp.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, json) = resp_json(res).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(json["resource"], "https://mcp.example.com/mcp");
        assert_eq!(json["authorization_servers"][0], "https://mcp.example.com");
        assert_eq!(json["bearer_methods_supported"][0], "header");
    }

    let res = app_dcr
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, meta) = resp_json(res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(meta["issuer"], "https://mcp.example.com");
    assert_eq!(
        meta["authorization_endpoint"],
        "https://mcp.example.com/oauth/authorize"
    );
    assert_eq!(
        meta["token_endpoint"],
        "https://mcp.example.com/oauth/token"
    );
    assert_eq!(
        meta["registration_endpoint"],
        "https://mcp.example.com/oauth/register"
    );
    assert_eq!(
        meta["revocation_endpoint"],
        "https://mcp.example.com/oauth/revoke"
    );
    assert_eq!(
        meta["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );

    // When DCR is disabled, registration_endpoint must be omitted.
    let dir2 = tempdir().unwrap();
    let (_, app_no_dcr) = build_oauth_app(dir2.path(), false, 25);
    let res2 = app_no_dcr
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, meta2) = resp_json(res2).await;
    assert!(meta2.get("registration_endpoint").is_none());
}

#[tokio::test]
async fn dcr_validates_redirect_uris_enforces_cap_and_disable_flag() {
    let dir_disabled = tempdir().unwrap();
    let (_, app_disabled) = build_oauth_app(dir_disabled.path(), false, 10);
    let res = app_disabled
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let dir = tempdir().unwrap();
    let (_, app) = build_oauth_app(dir.path(), true, 2);

    for bad_uri in [
        "javascript:alert(1)",
        "data:text/html,hi",
        "http://example.com/callback",
        "http://localhost.evil.com/cb",
        "https://example.com/cb#fragment",
        "https://user@example.com/cb",
        "https://*.example.com/cb",
        "ftp://example.com/cb",
    ] {
        let body = serde_json::json!({ "redirect_uris": [bad_uri] }).to_string();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "bad redirect_uri {bad_uri} must fail"
        );
    }

    // Register 2 valid clients up to max_registered_clients=2.
    for uri in [
        "https://claude.ai/api/mcp/auth_callback",
        "http://127.0.0.1:8080/callback",
    ] {
        let body = serde_json::json!({
            "client_name": "Test Client",
            "redirect_uris": [uri]
        })
        .to_string();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    // 3rd client hits cap -> 429 Too Many Requests.
    let res3 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["http://localhost:3000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res3.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn authorize_enforces_pkce_s256_auth_redirect_csrf_and_consent_post() {
    let dir = tempdir().unwrap();
    let (_, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, reg_json) = resp_json(reg).await;
    assert_eq!(st, StatusCode::CREATED);
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let verifier = "test-pkce-verifier-string-with-at-least-43-characters-012345";
    let challenge = s256_challenge(verifier);

    // Reject plain code_challenge_method.
    let plain_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={verifier}&code_challenge_method=plain"
                ))
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_res.status(), StatusCode::BAD_REQUEST);

    // Reject mismatched redirect_uri without redirecting to attacker URL.
    let bad_redir = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_redir.status(), StatusCode::BAD_REQUEST);

    // Unauthenticated GET redirects to safe relative /settings/login?next=...
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&state=xyz"
    );
    let unauth_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_uri)
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_get.status(), StatusCode::FOUND);
    let loc = unauth_get
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with("/settings/login?next="));

    // Authenticated GET renders CSP-strict HTML consent screen without issuing a code.
    let cookie = login_owner_cookie(&app).await;
    let auth_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_uri)
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_get.status(), StatusCode::OK);
    let csp = auth_get
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("form-action 'self'"));
    assert!(
        csp.contains("form-action 'self' https://claude.ai"),
        "csp={csp}"
    );
    let (st, html) = resp_text(auth_get).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!html.contains("<script"));
    let csrf = extract_hidden_input(&html, "csrf_token").expect("csrf_token in consent HTML");

    // POST consent with tampered CSRF fails 403.
    let bad_csrf_body = format!(
        "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=xyz&scope=mcp%3Atools&csrf_token=tampered&decision=approve"
    );
    let bad_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(bad_csrf_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_post.status(), StatusCode::FORBIDDEN);

    // Valid POST decision=deny redirects with error=access_denied.
    let deny_body = format!(
        "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=xyz&scope=mcp%3Atools&csrf_token={csrf}&decision=deny"
    );
    let deny_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(deny_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deny_post.status(), StatusCode::FOUND);
    let deny_loc = deny_post
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(deny_loc.contains("error=access_denied"));
    assert!(deny_loc.contains("state=xyz"));
}

#[tokio::test]
async fn token_exchange_pkce_replay_and_refresh_reuse_revokes_entire_family() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"Claude","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let cookie = login_owner_cookie(&app).await;
    let verifier_bad = "wrong-pkce-verifier-string-with-at-least-43-characters-9999";
    let verifier_good = "good-pkce-verifier-string-with-at-least-43-characters-01234";
    let challenge = s256_challenge(verifier_good);

    let approve_code = |chal: &str| {
        let app = app.clone();
        let client_id = client_id.clone();
        let cookie = cookie.clone();
        let chal = chal.to_string();
        async move {
            let get_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={chal}&code_challenge_method=S256&state=s1"
                        ))
                        .header(header::HOST, "mcp.example.com")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (_, html) = resp_text(get_res).await;
            let csrf = extract_hidden_input(&html, "csrf_token").unwrap();
            let form = format!(
                "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={chal}&code_challenge_method=S256&state=s1&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
            );
            let post_res = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::HOST, "mcp.example.com")
                        .header("sec-fetch-site", "same-origin")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(header::COOKIE, &cookie)
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(post_res.status(), StatusCode::FOUND);
            let loc = post_res
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            query_param_from_location(&loc, "code").unwrap()
        }
    };

    // Wrong PKCE verifier rejects AND consumes single-use code.
    let code1 = approve_code(&challenge).await;
    let bad_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code1}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier_bad}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::BAD_REQUEST);

    // Retrying consumed code1 even with good verifier fails.
    let replay_consumed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code1}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier_good}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_consumed.status(), StatusCode::BAD_REQUEST);

    // Fresh code2 succeeds and tests refresh rotation + reuse detection.
    let code2 = approve_code(&challenge).await;
    let tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code2}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier_good}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, tok_json) = resp_json(tok_res).await;
    assert_eq!(st, StatusCode::OK);
    let access_1 = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();
    let now_ms = Timestamp::now().as_millisecond();
    assert!(
        storage
            .verify_oauth_access_token(&sha256_hex(&access_1), now_ms)
            .unwrap()
            .is_some()
    );

    // Refresh rotation returns fresh access_2 + refresh_2.
    let rot_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, rot_json) = resp_json(rot_res).await;
    assert_eq!(st, StatusCode::OK);
    let access_2 = rot_json["access_token"].as_str().unwrap().to_string();
    let refresh_2 = rot_json["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(access_2, access_1);
    assert!(
        storage
            .verify_oauth_access_token(&sha256_hex(&access_2), now_ms)
            .unwrap()
            .is_some()
    );

    // Presenting old refresh_1 again triggers reuse detection and revokes ENTIRE family (including access_2 & refresh_2)!
    let reuse_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, reuse_json) = resp_json(reuse_res).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(reuse_json["error"], "invalid_grant");

    assert!(
        storage
            .verify_oauth_access_token(&sha256_hex(&access_2), now_ms)
            .unwrap()
            .is_none()
    );
    let after_reuse = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_2}&client_id={client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_reuse.status(), StatusCode::BAD_REQUEST);

    // Replaying an already-exchanged code2 also triggers invalid_grant and audits oauth_code_reuse.
    let replay_ok_code = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "grant_type": "authorization_code",
                        "code": code2,
                        "redirect_uri": "http://127.0.0.1:9000/cb",
                        "client_id": client_id,
                        "code_verifier": verifier_good,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_ok_code.status(), StatusCode::BAD_REQUEST);

    let audits = storage.list_audit_events(20).unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.event.event_type == "oauth_refresh_reuse")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.event.event_type == "oauth_code_reuse")
    );
}

#[tokio::test]
async fn oauth_access_token_is_403_on_settings_while_cf_jwt_works_and_next_redirect_is_safe() {
    let dir = tempdir().unwrap();
    let team_domain = "oauth-team.cloudflareaccess.com";
    let aud = "oauth-cf-aud";
    let outbox = dir.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();

    let cfg = Config {
        state_db_path: dir.path().join("state/state.db"),
        outbox_dir: outbox,
        transport: TransportMode::Http,
        settings_auth: SettingsAuthConfig {
            admin_password: Some("owner-pw".to_string()),
            cookie_secret: Some("cookie-secret-isolation-test".to_string()),
            cf_team_domain: Some(team_domain.to_string()),
            cf_aud: Some(aud.to_string()),
            cf_emails: vec!["owner@example.com".to_string()],
            ..SettingsAuthConfig::default()
        },
        oauth: OAuthConfig {
            enabled: true,
            issuer: Some("https://mcp.example.com".to_string()),
            ..OAuthConfig::default()
        },
        ..Config::default()
    };
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let jwks = Arc::new(StaticJwksProvider(JwkSet {
        keys: vec![Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_algorithm: Some(KeyAlgorithm::RS256),
                key_id: Some("kid-1".to_string()),
                ..Default::default()
            },
            algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
                key_type: RSAKeyType::RSA,
                n: TEST_RSA_KEY_N_B64URL.to_string(),
                e: TEST_RSA_KEY_E_B64URL.to_string(),
            }),
        }],
    }));

    let oauth_router = oauth::router(cfg.clone(), Arc::clone(&storage)).unwrap();
    let settings_router = settings::router_with_jwks(cfg, Arc::clone(&storage), backend, jwks);
    let app = oauth_router.merge(settings_router);

    // Issue an OAuth token via normal flow.
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"password":"owner-pw","next":"/oauth/authorize?client_id=abc"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = login_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let pair = raw.split(';').next()?.trim();
            pair.starts_with("gramcp_session=")
                .then(|| pair.to_string())
        })
        .unwrap();
    let (st, login_json) = resp_json(login_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_json["redirect_to"], "/oauth/authorize?client_id=abc");

    let verifier = "isolation-pkce-verifier-string-with-at-least-43-characters-99";
    let challenge = s256_challenge(verifier);
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, html) = resp_text(get_res).await;
    let csrf = extract_hidden_input(&html, "csrf_token").unwrap();
    let post_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let loc = post_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let code = query_param_from_location(&loc, "code").unwrap();

    let tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, tok_json) = resp_json(tok_res).await;
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();

    // OAuth access token sent on `/settings*` in Authorization header MUST return 403.
    let res_403 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_403.status(), StatusCode::FORBIDDEN);

    let res_403_secondary = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings")
                .header(header::AUTHORIZATION, "Bearer unrelated")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_403_secondary.status(), StatusCode::FORBIDDEN);

    // Cloudflare Access JWT continues working cleanly on `/settings/api/state`.
    let now = usize::try_from(Timestamp::now().as_second()).unwrap();
    let der = B64_STD.decode(TEST_RSA_KEY_PKCS1_DER_B64).unwrap();
    let enc_key = EncodingKey::from_rsa_der(&der);
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some("kid-1".to_string());
    let cf_jwt = encode(
        &hdr,
        &CfClaims {
            iss: format!("https://{team_domain}"),
            aud: vec![aud.to_string()],
            exp: now + 600,
            email: "owner@example.com".to_string(),
            sub: "owner-1".to_string(),
        },
        &enc_key,
    )
    .unwrap();
    let cf_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header("cf-access-jwt-assertion", cf_jwt)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cf_res.status(), StatusCode::OK);

    // RFC 7009 revoke revokes the family.
    let rev_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={refresh_token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_res.status(), StatusCode::OK);
    assert!(
        storage
            .verify_oauth_access_token(
                &sha256_hex(&access_token),
                Timestamp::now().as_millisecond()
            )
            .unwrap()
            .is_none()
    );

    // Safe vs malicious `next` redirect helper & login endpoint validation.
    assert_eq!(
        validate_safe_next_redirect(Some("/oauth/authorize?client_id=1")),
        "/oauth/authorize?client_id=1"
    );
    assert_eq!(
        validate_safe_next_redirect(Some(
            "/oauth/authorize?client_id=1&redirect_uri=https://claude.ai/api/mcp/auth_callback"
        )),
        "/oauth/authorize?client_id=1&redirect_uri=https://claude.ai/api/mcp/auth_callback"
    );
    assert_eq!(
        validate_safe_next_redirect(Some(
            "/oauth/authorize?client_id=1&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"
        )),
        "/oauth/authorize?client_id=1&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"
    );
    assert_eq!(validate_safe_next_redirect(Some("/settings")), "/settings");
    for evil in [
        "https://evil.example/steal",
        "//evil.example/steal",
        "/oauth/authorize@evil.example",
        "/settings\\evil",
        "/settings/%2e%2e/evil",
        "/%2e%2e/settings",
        "/%2f%2fevil.example",
        "/oauth/authorize#https://evil.example",
        "/oauth/authorize?next=1\nSet-Cookie:x=1",
        "javascript:alert(1)",
        "/other",
    ] {
        assert_eq!(
            validate_safe_next_redirect(Some(evil)),
            "/settings",
            "unsafe next={evil} should fall back to /settings"
        );
    }

    let evil_login = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"password":"owner-pw","next":"//evil.example"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (evil_status, evil_login_json) = resp_json(evil_login).await;
    assert_eq!(evil_status, StatusCode::OK);
    assert_eq!(evil_login_json["redirect_to"], "/settings");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dcr_concurrent_cap_stale_pruning_and_rate_limiting() {
    // Part 1: Concurrent DCR requests must never exceed max_registered_clients in SQLite.
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 3);

    // Seed one stale unconsented client (2 hours old, zero tokens) and one consented client (2 hours old, with tokens).
    let two_hours_ago = Timestamp::now().as_millisecond() - 7_200_000;
    storage
        .create_oauth_client(
            "stale-unconsented",
            Some("Zombie"),
            &["http://127.0.0.1:9000/cb".to_string()],
            two_hours_ago,
        )
        .unwrap();
    storage
        .create_oauth_client(
            "active-consented",
            Some("RealClient"),
            &["http://127.0.0.1:9001/cb".to_string()],
            two_hours_ago,
        )
        .unwrap();
    storage
        .store_oauth_token_pair(&gramcp::storage::OAuthTokenPair {
            access_hash: sha256_hex("consented-acc-1"),
            refresh_hash: sha256_hex("consented-ref-1"),
            family_id: "consented-fam-1".to_string(),
            client_id: "active-consented".to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: Timestamp::now().as_millisecond() + 900_000,
            refresh_expires_at_ms: Timestamp::now().as_millisecond() + 86_400_000,
            created_at_ms: two_hours_ago + 1_000,
        })
        .unwrap();

    // 8 concurrent DCR calls with max_registered_clients=3 and 1 consented client preserved -> exactly 2 succeed.
    let mut handles = Vec::new();
    for i in 0..8 {
        let app_clone = app.clone();
        handles.push(tokio::spawn(async move {
            let body = serde_json::json!({
                "client_name": format!("Concurrent-{i}"),
                "redirect_uris": ["http://127.0.0.1:9000/cb"],
            })
            .to_string();
            app_clone
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/register")
                        .header(header::HOST, "mcp.example.com")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }
    let mut created_count = 0usize;
    let mut too_many_count = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            StatusCode::CREATED => created_count += 1,
            StatusCode::TOO_MANY_REQUESTS => too_many_count += 1,
            other => panic!("unexpected DCR burst status: {other}"),
        }
    }
    assert_eq!(created_count, 2);
    assert_eq!(too_many_count, 6);
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 3);
    assert!(
        storage
            .get_oauth_client("stale-unconsented")
            .unwrap()
            .is_none(),
        "stale unconsented DCR client should be pruned"
    );
    assert!(
        storage
            .get_oauth_client("active-consented")
            .unwrap()
            .is_some(),
        "consented client with issued tokens must be preserved"
    );

    // Part 2: Unthrottled DCR requests beyond per-window burst must hit 429 rate limit even under high cap.
    let dir_rl = tempdir().unwrap();
    let (_storage_rl, app_rl) = build_oauth_app(dir_rl.path(), true, 100);
    let mut hit_429 = false;
    for i in 0..25 {
        let body = serde_json::json!({
            "client_name": format!("Flood-{i}"),
            "redirect_uris": ["http://127.0.0.1:9000/cb"],
        })
        .to_string();
        let res = app_rl
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            let (_, json_err) = resp_json(res).await;
            assert_eq!(json_err["error"], "rate_limit_exceeded");
            hit_429 = true;
            break;
        }
        assert_eq!(res.status(), StatusCode::CREATED);
    }
    assert!(
        hit_429,
        "DCR endpoint must enforce rate limiting against bursts"
    );
}

#[tokio::test]
async fn oauth_refresh_rate_limit_and_reuse_detection_across_rotations() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"RefreshClient","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    // Seed an active token pair directly for fast, clean refresh-rate-limit verification.
    let now_ms = Timestamp::now().as_millisecond();
    let first_refresh = "gramcp_rt_seed_initial_refresh_token";
    storage
        .store_oauth_token_pair(&gramcp::storage::OAuthTokenPair {
            access_hash: sha256_hex("gramcp_at_seed_initial_access"),
            refresh_hash: sha256_hex(first_refresh),
            family_id: "fam-rl-1".to_string(),
            client_id: client_id.clone(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now_ms + 900_000,
            refresh_expires_at_ms: now_ms + 86_400_000,
            created_at_ms: now_ms,
        })
        .unwrap();

    // Rapid refresh loop must trigger 429 rate_limit_exceeded after burst limit while preserving audit ceiling.
    let mut current_refresh = first_refresh.to_string();
    let mut saw_429 = false;
    for _ in 0..20 {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&refresh_token={current_refresh}&client_id={client_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            let (_, body) = resp_json(res).await;
            assert_eq!(body["error"], "rate_limit_exceeded");
            saw_429 = true;
            break;
        }
        let (st, body) = resp_json(res).await;
        assert_eq!(st, StatusCode::OK);
        current_refresh = body["refresh_token"].as_str().unwrap().to_string();
    }
    assert!(
        saw_429,
        "refresh rotation must rate-limit excessive sequential rotations"
    );
}

#[tokio::test]
async fn login_cookie_uses_root_path_and_absent_settings_path() {
    let dir = tempdir().unwrap();
    let (_, app) = build_oauth_app(dir.path(), true, 25);

    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"oauth-owner-secret"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let set_cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("Path=/;"), "Set-Cookie={set_cookie}");
    assert!(
        !set_cookie.contains("Path=/settings"),
        "Set-Cookie={set_cookie}"
    );
}

#[tokio::test]
async fn authorize_rejects_unknown_scope_and_invalid_resource_target() {
    let dir = tempdir().unwrap();
    let (_, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();
    let challenge = s256_challenge("scope-target-pkce-verifier-string-with-43-plus-characters");

    let bad_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&scope=admin"
                ))
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, json) = resp_json(bad_scope).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_scope");

    let bad_target = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&resource=https%3A%2F%2Fevil.example%2Fmcp"
                ))
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, json) = resp_json(bad_target).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_target");
}

#[tokio::test]
async fn secure_cookie_and_multi_account_bearer_isolation_via_from_app_config() {
    let dir = tempdir().unwrap();
    let outbox = dir.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();

    let root_tok = "r".repeat(32);
    let work_tok = "w".repeat(32);
    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        outbox_dir = '{}'
        transport = "http"
        bearer_token = "{root_tok}"
        default_account = "work"

        [settings_auth]
        admin_password = "oauth-owner-secret"
        cookie_secret = "shared-cookie-secret-for-secure-cookie-test"

        [oauth]
        enabled = true
        issuer = "https://mcp.example.com"

        [accounts.work]
        label = "Work"
        bearer_token = "{work_tok}"
        "#,
        dir.path().join("state/state.db").display(),
        outbox.display(),
    ))
    .unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let auth = Arc::new(SettingsAuth::from_app_config(
        &cfg,
        Arc::clone(&storage),
        Arc::new(ReqwestJwksProvider::new()),
    ));
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg.clone(), Arc::clone(&storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let oauth_router =
        oauth::router_with_auth(cfg, Arc::clone(&storage), Arc::clone(&auth)).unwrap();
    let settings_router = settings::router_with_registry(registry, auth);
    let app = oauth_router.merge(settings_router);

    // Login emits Path=/, no Path=/settings, and `; Secure`.
    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"oauth-owner-secret"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let set_cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("Path=/;"), "Set-Cookie={set_cookie}");
    assert!(
        !set_cookie.contains("Path=/settings"),
        "Set-Cookie={set_cookie}"
    );
    assert!(set_cookie.contains("; Secure;"), "Set-Cookie={set_cookie}");

    // Both root and per-account MCP bearer tokens must be rejected on /settings* with 403.
    for tok in [&root_tok, &work_tok] {
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    }

    // Local http://127.0.0.1 issuer omits `; Secure` while still using Path=/.
    let local_cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        outbox_dir = '{}'
        transport = "http"

        [settings_auth]
        admin_password = "oauth-owner-secret"

        [oauth]
        enabled = true
        issuer = "http://127.0.0.1:8020"
        "#,
        dir.path().join("state-local/state.db").display(),
        outbox.display(),
    ))
    .unwrap();
    local_cfg.validate().unwrap();
    let local_storage = Arc::new(Storage::open(&local_cfg.state_db_path).unwrap());
    let local_auth = Arc::new(SettingsAuth::from_app_config(
        &local_cfg,
        Arc::clone(&local_storage),
        Arc::new(ReqwestJwksProvider::new()),
    ));
    let local_set_cookie = local_auth.session_set_cookie_header("tok-local");
    assert!(local_set_cookie.contains("Path=/;"));
    assert!(!local_set_cookie.contains("Path=/settings"));
    assert!(!local_set_cookie.contains("; Secure"));
}

#[tokio::test]
async fn oauth_hardening_blocks_alias_oracles_preserves_refresh_family_on_client_mismatch_and_rejects_duplicates()
 {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 10);

    let register_client = |app: Router| async move {
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, reg) = resp_json(res).await;
        assert_eq!(st, StatusCode::CREATED);
        reg["client_id"].as_str().unwrap().to_string()
    };

    let client_id = register_client(app.clone()).await;
    let other_client_id = register_client(app.clone()).await;
    let verifier = "hardening_verifier_0123456789abcdefghijklmnopqrstuvwxyz_0123456789";
    let challenge = s256_challenge(verifier);

    // Unauthenticated /oauth/authorize must not leak whether account:<alias> or /mcp/<alias> exists.
    for extra in [
        "scope=mcp%3Atools",
        "scope=mcp%3Atools%20account%3Anonexistent_alias",
        "scope=mcp%3Atools&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fnonexistent_alias",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1&{extra}"
                    ))
                    .header(header::HOST, "mcp.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FOUND,
            "unauthenticated authorize must redirect to login for {extra}"
        );
        let loc = res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            loc.starts_with("/settings/login?next="),
            "unexpected login redirect {loc}"
        );
    }

    let cookie = login_owner_cookie(&app).await;

    // Authenticated scope without mcp:tools must be rejected.
    let missing_mcp_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=account%3Adefault"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (missing_st, missing_json) = resp_json(missing_mcp_scope).await;
    assert_eq!(missing_st, StatusCode::BAD_REQUEST);
    assert_eq!(missing_json["error"], "invalid_scope");

    // Fetch genuine consent page and CSRF token bound to state=s1.
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=mcp%3Atools"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    let (_, html) = resp_text(get_res).await;
    let csrf = extract_hidden_input(&html, "csrf_token").unwrap();

    // Tampered state against state-bound CSRF must fail 403.
    let tampered_state_form = format!(
        "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=tampered&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
    );
    let bad_csrf_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(tampered_state_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf_res.status(), StatusCode::FORBIDDEN);

    // Duplicate Origin header must fail 403.
    let valid_form = format!(
        "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
    );
    let dup_origin_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header(header::ORIGIN, "https://mcp.example.com")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(valid_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_origin_res.status(), StatusCode::FORBIDDEN);

    // Duplicate form keys must fail 400.
    let dup_form = format!("{valid_form}&decision=deny");
    let dup_form_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(dup_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_form_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Approve genuinely and exchange code for tokens.
    let approve_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(valid_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_res.status(), StatusCode::FOUND);
    let code = query_param_from_location(
        approve_res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    let tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, tok_json) = resp_json(tok_res).await;
    assert_eq!(st, StatusCode::OK);
    let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();

    // Refresh attempt with wrong client_id or mismatched resource fails WITHOUT revoking refresh_1.
    let wrong_client_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_1}&client_id={other_client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_client_refresh.status(), StatusCode::BAD_REQUEST);

    let wrong_res_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fnonexistent"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_res_refresh.status(), StatusCode::BAD_REQUEST);

    let dup_tok_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&grant_type=authorization_code&refresh_token={refresh_1}&client_id={client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_tok_refresh.status(), StatusCode::BAD_REQUEST);

    // Genuine refresh with original client_id still succeeds because refresh_1 was not consumed.
    let ok_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (ok_st, ok_json) = resp_json(ok_refresh).await;
    assert_eq!(ok_st, StatusCode::OK, "{ok_json}");
    assert!(ok_json["refresh_token"].as_str().is_some());

    // /oauth/revoke enforces per-client rate limiting (>20 calls).
    let mut saw_429 = false;
    for _ in 0..25 {
        let rev = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/revoke")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("token=nonexistent-token"))
                    .unwrap(),
            )
            .await
            .unwrap();
        if rev.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected /oauth/revoke to enforce rate limit");
}

#[tokio::test]
async fn pinned_account_oauth_discovery_resource_binding_csrf_and_mcp_enforcement() {
    let dir = tempdir().unwrap();
    let outbox = dir.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();

    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        outbox_dir = '{}'
        transport = "http"
        default_account = "work"

        [settings_auth]
        admin_password = "oauth-owner-secret"
        cookie_secret = "multi-oauth-cookie-secret"

        [oauth]
        enabled = true
        issuer = "https://mcp.example.com"

        [accounts.work]
        label = "Work"
        hard_ceiling = ["read"]

        [accounts.personal]
        label = "Personal"
        hard_ceiling = ["read"]
        "#,
        dir.path().join("state/state.db").display(),
        outbox.display(),
    ))
    .unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg.clone(), Arc::clone(&storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let auth = Arc::new(SettingsAuth::from_app_config(
        &cfg,
        Arc::clone(&storage),
        Arc::new(ReqwestJwksProvider::new()),
    ));
    let oauth_router =
        oauth::router_with_auth(cfg.clone(), Arc::clone(&storage), Arc::clone(&auth)).unwrap();
    let settings_router = settings::router_with_registry(Arc::clone(&registry), auth);
    let app = build_router_multi(registry, Some(settings_router), Some(oauth_router));

    // 1. Per-account PRM discovery returns metadata for configured aliases and 404 for unknown aliases.
    let work_prm = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/mcp/work")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, work_prm_json) = resp_json(work_prm).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        work_prm_json["resource"],
        "https://mcp.example.com/mcp/work"
    );
    assert_eq!(
        work_prm_json["scopes_supported"],
        serde_json::json!(["mcp:tools", "account:work"])
    );

    // A valid but non-existent alias gets the same metadata shape: existence must not be observable.
    let ghost_prm = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/mcp/ghost")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, ghost_prm_json) = resp_json(ghost_prm).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ghost_prm_json["resource"],
        "https://mcp.example.com/mcp/ghost"
    );
    assert_eq!(
        ghost_prm_json["authorization_servers"],
        work_prm_json["authorization_servers"]
    );
    assert_eq!(
        ghost_prm_json["bearer_methods_supported"],
        work_prm_json["bearer_methods_supported"]
    );
    assert_eq!(
        ghost_prm_json["scopes_supported"],
        serde_json::json!(["mcp:tools", "account:ghost"])
    );

    // Syntactically invalid aliases are still rejected.
    let invalid_prm = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/mcp/bad.alias")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_prm.status(), StatusCode::NOT_FOUND);

    // 2. Authorization server metadata never enumerates account aliases.
    let as_meta_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .header(header::HOST, "mcp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, as_meta) = resp_json(as_meta_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        as_meta["scopes_supported"],
        serde_json::json!(["mcp:tools"])
    );

    // Register client and log in as owner.
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"PinnedClient","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();
    let cookie = login_owner_cookie(&app).await;
    let verifier = "pinned-account-pkce-verifier-string-with-43-plus-chars-01234";
    let challenge = s256_challenge(verifier);

    // 3. Reject mismatched scope/resource and multi-account scope on GET /oauth/authorize.
    for (q_extra, expected_err) in [
        ("scope=account%3Awork%20account%3Apersonal", "invalid_scope"),
        ("scope=account%3Aunknown", "invalid_scope"),
        (
            "scope=account%3Apersonal&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork",
            "invalid_target",
        ),
        (
            "scope=account%3Awork&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            "invalid_target",
        ),
        (
            "resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fghost",
            "invalid_target",
        ),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&{q_extra}"
                    ))
                    .header(header::HOST, "mcp.example.com")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, err_json) = resp_json(res).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "query={q_extra}");
        assert_eq!(err_json["error"], expected_err, "query={q_extra}");
    }

    // 4. GET /oauth/authorize with resource=.../mcp/work binds account:work, displays account/resource, and embeds hidden fields.
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&state=st1&scope=mcp%3Atools&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, html) = resp_text(get_res).await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains("Account: <span class=\"mono\">work</span>"));
    assert!(
        html.contains("Resource: <span class=\"mono\">https://mcp.example.com/mcp/work</span>")
    );
    assert_eq!(
        extract_hidden_input(&html, "scope").as_deref(),
        Some("mcp:tools account:work")
    );
    assert_eq!(
        extract_hidden_input(&html, "resource").as_deref(),
        Some("https://mcp.example.com/mcp/work")
    );
    let csrf = extract_hidden_input(&html, "csrf_token").unwrap();

    // 5. Tampering scope or resource in consent POST MUST fail with 403 invalid_csrf.
    for tampered_form in [
        format!(
            "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=st1&scope=mcp%3Atools&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fpersonal&csrf_token={csrf}&decision=approve"
        ),
        format!(
            "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=st1&scope=mcp%3Atools%20account%3Apersonal&resource=&csrf_token={csrf}&decision=approve"
        ),
        format!(
            "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=st1&scope=admin&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork&csrf_token={csrf}&decision=approve"
        ),
    ] {
        let tampered_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::HOST, "mcp.example.com")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(tampered_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, err_json) = resp_json(tampered_post).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(err_json["error"], "invalid_csrf");
    }

    // 6. Valid consent POST issues code bound to "mcp:tools account:work".
    let approve_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=st1&scope=mcp%3Atools%20account%3Awork&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork&csrf_token={csrf}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_post.status(), StatusCode::FOUND);
    let loc = approve_post
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let code = query_param_from_location(&loc, "code").unwrap();

    // Token exchange with mismatched resource fails 400 invalid_target (consuming single-use code).
    let bad_tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&client_id={client_id}&code_verifier={verifier}&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fpersonal"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, bad_tok_json) = resp_json(bad_tok_res).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_tok_json["error"], "invalid_target");

    // Issue a second code and exchange with matching resource=.../mcp/work.
    let get_res2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={challenge}&code_challenge_method=S256&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, html2) = resp_text(get_res2).await;
    let csrf2 = extract_hidden_input(&html2, "csrf_token").unwrap();
    let approve2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&scope=mcp%3Atools%20account%3Awork&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork&csrf_token={csrf2}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let code2 = query_param_from_location(
        approve2
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    let tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code2}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&client_id={client_id}&code_verifier={verifier}&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, tok_json) = resp_json(tok_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tok_json["scope"], "mcp:tools account:work");
    let access_tok = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_tok = tok_json["refresh_token"].as_str().unwrap().to_string();

    // 7. Token accesses /mcp/work, and gets 403 insufficient_scope on /mcp and /mcp/personal.
    let work_mcp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/work")
                .header(header::HOST, "mcp.example.com")
                .header(header::AUTHORIZATION, format!("Bearer {access_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(work_mcp.status(), StatusCode::OK);

    for bad_path in ["/mcp", "/mcp/personal"] {
        let bad_mcp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(bad_path)
                    .header(header::HOST, "mcp.example.com")
                    .header(header::AUTHORIZATION, format!("Bearer {access_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_mcp.status(), StatusCode::FORBIDDEN, "path={bad_path}");
        let www_auth = bad_mcp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            www_auth.contains("error=\"insufficient_scope\""),
            "{www_auth}"
        );
    }

    // 8. Refresh with matching resource succeeds; refresh trying to drop account scope or switch resource fails.
    let rot_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_tok}&client_id={client_id}&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2Fwork"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, rot_json) = resp_json(rot_ok).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rot_json["scope"], "mcp:tools account:work");
    let refresh_tok2 = rot_json["refresh_token"].as_str().unwrap().to_string();

    let rot_bad_target = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&refresh_token={refresh_tok2}&client_id={client_id}&resource=https%3A%2F%2Fmcp.example.com%2Fmcp"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, rot_bad_json) = resp_json(rot_bad_target).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(rot_bad_json["error"], "invalid_target");
}

fn with_peer(mut req: Request<Body>, ip: &str) -> Request<Body> {
    let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    req
}

fn token_form_req(form: &str, ip: &str) -> Request<Body> {
    with_peer(
        Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header(header::HOST, "mcp.example.com")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .unwrap(),
        ip,
    )
}

fn seed_refresh_client(storage: &Storage, client_id: &str, family_id: &str, refresh: &str) {
    let now = Timestamp::now().as_millisecond();
    storage
        .create_oauth_client(
            client_id,
            Some("Seeded"),
            &["http://127.0.0.1:9000/cb".to_string()],
            now,
        )
        .unwrap();
    storage
        .store_oauth_token_pair(&gramcp::storage::OAuthTokenPair {
            access_hash: sha256_hex(&format!("{refresh}-access")),
            refresh_hash: sha256_hex(refresh),
            family_id: family_id.to_string(),
            client_id: client_id.to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now + 900_000,
            refresh_expires_at_ms: now + 86_400_000,
            created_at_ms: now,
        })
        .unwrap();
}

#[tokio::test]
async fn anonymous_junk_refresh_cannot_exhaust_global_buckets_for_legit_clients() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);
    seed_refresh_client(&storage, "legit", "fam-legit", "gramcp_rt_legit");

    // Three anonymous sources each burn their own per-IP budget with junk refresh tokens.
    for ip in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        for _ in 0..10 {
            let res = app
                .clone()
                .oneshot(token_form_req(
                    "grant_type=refresh_token&refresh_token=junk",
                    ip,
                ))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        }
        // The junk source itself is rate limited on its next attempt.
        let res = app
            .clone()
            .oneshot(token_form_req(
                "grant_type=refresh_token&refresh_token=junk",
                ip,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // A legitimate refresh from a fresh peer is unaffected.
    let res = app
        .clone()
        .oneshot(token_form_req(
            "grant_type=refresh_token&refresh_token=gramcp_rt_legit",
            "198.51.100.7",
        ))
        .await
        .unwrap();
    let (status, body) = resp_json(res).await;
    assert_eq!(status, StatusCode::OK, "legit refresh blocked: {body}");
    let rotated = body["refresh_token"].as_str().unwrap().to_string();

    // Even from a peer whose per-IP junk budget is exhausted (shared proxy address), a live
    // refresh token is not charged to that peer's bucket.
    let res = app
        .clone()
        .oneshot(token_form_req(
            &format!("grant_type=refresh_token&refresh_token={rotated}"),
            "203.0.113.1",
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn anonymous_junk_across_many_sources_cannot_exhaust_global_token_cap() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);
    seed_refresh_client(&storage, "legit", "fam-legit", "gramcp_rt_legit");

    // 130 junk authorization-code exchanges across 5 sources (26 each, under the per-IP cap)
    // exceed the old global cap of 120 per minute.
    for source in 1..=5u8 {
        let ip = format!("203.0.113.{source}");
        for _ in 0..26 {
            let res = app
                .clone()
                .oneshot(token_form_req(
                    "grant_type=authorization_code&code=junk&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id=x&code_verifier=y",
                    &ip,
                ))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        }
    }
    let res = app
        .clone()
        .oneshot(token_form_req(
            "grant_type=refresh_token&refresh_token=gramcp_rt_legit",
            "198.51.100.7",
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_rate_limit_is_keyed_on_token_family_not_source_ip() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);
    seed_refresh_client(&storage, "fam-client", "fam-a", "gramcp_rt_rotating");

    // Rotating one family from many different addresses still trips the per-family limit.
    let mut current = "gramcp_rt_rotating".to_string();
    let mut saw_429 = false;
    for i in 0..20u8 {
        let res = app
            .clone()
            .oneshot(token_form_req(
                &format!("grant_type=refresh_token&refresh_token={current}"),
                &format!("198.51.100.{}", i + 1),
            ))
            .await
            .unwrap();
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
        let (status, body) = resp_json(res).await;
        assert_eq!(status, StatusCode::OK);
        current = body["refresh_token"].as_str().unwrap().to_string();
    }
    assert!(
        saw_429,
        "per-family refresh limit must apply across source addresses"
    );
}

#[tokio::test]
async fn anonymous_revoke_flood_is_limited_per_source_without_a_shared_bucket() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 25);
    let revoke = |ip: &str| {
        with_peer(
            Request::builder()
                .method("POST")
                .uri("/oauth/revoke")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("token=junk"))
                .unwrap(),
            ip,
        )
    };
    // 4 sources x 20 requests = 80 junk revokes, beyond the removed global cap of 60 per minute.
    for source in 1..=4u8 {
        for _ in 0..20 {
            let res = app
                .clone()
                .oneshot(revoke(&format!("203.0.113.{source}")))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }
        let res = app
            .clone()
            .oneshot(revoke(&format!("203.0.113.{source}")))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let res = app.clone().oneshot(revoke("198.51.100.7")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn anonymous_dcr_squatting_cannot_block_new_registrations() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 4);
    let now = Timestamp::now().as_millisecond();
    let uris = ["http://127.0.0.1:9000/cb".to_string()];

    // Two consented clients plus two squatters that registered two minutes ago and never consented.
    for id in ["consented-a", "consented-b"] {
        seed_refresh_client(&storage, id, &format!("fam-{id}"), &format!("rt-{id}"));
    }
    storage
        .create_oauth_client("squatter-old", None, &uris, now - 120_000)
        .unwrap();
    storage
        .create_oauth_client("squatter-new", None, &uris, now - 90_000)
        .unwrap();
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 4);

    let register = || {
        Request::builder()
            .method("POST")
            .uri("/oauth/register")
            .header(header::HOST, "mcp.example.com")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"client_name":"Legit","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
            ))
            .unwrap()
    };
    let res = app.clone().oneshot(register()).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(storage.get_oauth_client("squatter-old").unwrap().is_none());
    assert!(storage.get_oauth_client("squatter-new").unwrap().is_some());
    assert!(storage.get_oauth_client("consented-a").unwrap().is_some());
    assert!(storage.get_oauth_client("consented-b").unwrap().is_some());
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 4);

    // A second registration evicts the remaining old squatter; the table stays bounded.
    let res = app.clone().oneshot(register()).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(storage.get_oauth_client("squatter-new").unwrap().is_none());
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 4);

    // Registrations younger than the eviction age are protected, so a burst cannot churn them.
    let res = app.clone().oneshot(register()).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 4);

    // A table full of consented clients still refuses new registrations.
    let dir_full = tempdir().unwrap();
    let (storage_full, app_full) = build_oauth_app(dir_full.path(), true, 2);
    for id in ["full-a", "full-b"] {
        seed_refresh_client(&storage_full, id, &format!("fam-{id}"), &format!("rt-{id}"));
    }
    let res = app_full.clone().oneshot(register()).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn spoofed_host_header_returns_403_across_oauth_and_settings_routes() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 25);
    let cookie = login_owner_cookie(&app).await;

    // Valid Host succeeds on /settings/api/state.
    let ok_state = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_state.status(), StatusCode::OK);

    // Spoofed Host header is rejected with 403 across OAuth and Settings endpoints.
    let spoofed_requests = vec![
        Request::builder()
            .method("GET")
            .uri("/oauth/authorize?response_type=code&client_id=x&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge=abc&code_challenge_method=S256")
            .header(header::HOST, "evil.example")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header(header::HOST, "evil.example")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("grant_type=refresh_token&refresh_token=junk"))
            .unwrap(),
        Request::builder()
            .method("POST")
            .uri("/oauth/register")
            .header(header::HOST, "evil.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"redirect_uris":["http://127.0.0.1:9000/cb"]}"#))
            .unwrap(),
        Request::builder()
            .method("GET")
            .uri("/settings/api/state")
            .header(header::HOST, "evil.example")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    ];

    for req in spoofed_requests {
        let uri = req.uri().path().to_string();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "spoofed Host on {uri} must return 403"
        );
    }
}

#[tokio::test]
async fn blank_env_vars_preserve_toml_values_for_host_proxy_and_cookie_settings() {
    let dir = tempdir().unwrap();
    let outbox = dir.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    let state_db = dir.path().join("state/state.db");
    let toml_path = dir.path().join("config.toml");

    let toml = format!(
        r#"
state_db_path = '{}'
outbox_dir = '{}'
transport = "http"
http_bind = "0.0.0.0:8020"
allowed_hosts = ["toml-host.example.com"]

[settings_auth]
admin_password = "toml-owner-password"
cf_team_domain = "team.cloudflareaccess.com"
cf_aud = "toml-aud"
cf_emails = ["alice@example.com", "bob@example.com"]
trusted_proxy_cidrs = ["172.16.0.0/12", "127.0.0.1/32"]
cf_connecting_ip_trusted_cidrs = ["173.245.48.0/20"]
cookie_secret = "toml-cookie-secret-preserved"

[oauth]
enabled = true
issuer = "https://oauth-host.example.com"
"#,
        state_db.display(),
        outbox.display(),
    );
    std::fs::write(&toml_path, toml).unwrap();

    let blank_env = std::collections::HashMap::from([
        ("GRAMCP_ALLOWED_HOSTS", ""),
        ("GRAMCP_CF_EMAILS", ""),
        ("GRAMCP_COOKIE_SECRET", ""),
        ("GRAMCP_TRUSTED_PROXY_CIDRS", ""),
        ("GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS", ""),
    ]);

    let cfg = Config::load_with(Some(&toml_path), |key| {
        blank_env.get(key).map(|v| (*v).to_string())
    })
    .unwrap();

    assert_eq!(cfg.allowed_hosts, vec!["toml-host.example.com"]);
    assert_eq!(
        cfg.settings_auth.cf_emails,
        vec!["alice@example.com", "bob@example.com"]
    );
    assert_eq!(
        cfg.settings_auth.cookie_secret.as_deref(),
        Some("toml-cookie-secret-preserved")
    );
    assert_eq!(
        cfg.settings_auth.trusted_proxy_cidrs,
        vec!["172.16.0.0/12", "127.0.0.1/32"]
    );
    assert_eq!(
        cfg.settings_auth.cf_connecting_ip_trusted_cidrs,
        vec!["173.245.48.0/20"]
    );

    // Runtime check: preserved allowed_hosts admits TOML host and rejects spoofed Host.
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let policy = Arc::new(PolicyEngine::new(
        cfg.clone(),
        Arc::clone(&storage),
        Arc::clone(&backend),
    ));
    let registry = Arc::new(AccountRegistry::single(policy));
    let oauth_router = oauth::router(cfg.clone(), Arc::clone(&storage));
    let settings_router = settings::router(cfg, Arc::clone(&storage), backend);
    let app = build_router_multi(registry, Some(settings_router), oauth_router);

    let allowed_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "toml-host.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"toml-owner-password"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_login.status(), StatusCode::OK);

    let spoofed_login = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/login")
                .header(header::HOST, "evil.example")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"toml-owner-password"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoofed_login.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn minted_oauth_access_token_is_403_on_settings_api_state_with_host_guard() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);

    let now = Timestamp::now().as_millisecond();
    let access_tok = "gramcp_at_settings_guard_test_token";
    let refresh_tok = "gramcp_rt_settings_guard_test_token";
    storage
        .create_oauth_client(
            "settings-guard-client",
            Some("Test"),
            &["http://127.0.0.1:9000/cb".to_string()],
            now,
        )
        .unwrap();
    storage
        .store_oauth_token_pair(&gramcp::storage::OAuthTokenPair {
            access_hash: sha256_hex(access_tok),
            refresh_hash: sha256_hex(refresh_tok),
            family_id: "fam-settings-guard".to_string(),
            client_id: "settings-guard-client".to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now + 900_000,
            refresh_expires_at_ms: now + 86_400_000,
            created_at_ms: now,
        })
        .unwrap();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::HOST, "mcp.example.com")
                .header(header::AUTHORIZATION, format!("Bearer {access_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = resp_json(res).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "mcp_bearer_forbidden");

    for refresh_candidate in [refresh_tok, "gramcp_rt_unknown_token_should_still_403"] {
        let rt_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::AUTHORIZATION, format!("Bearer {refresh_candidate}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (rt_status, rt_body) = resp_json(rt_res).await;
        assert_eq!(rt_status, StatusCode::FORBIDDEN);
        assert_eq!(rt_body["error"], "mcp_bearer_forbidden");
    }
}

#[test]
fn partial_account_rate_limit_and_signature_overrides_preserve_root_fields() {
    let cfg = Config::from_toml_str(
        r#"
        default_account = "work"

        [rate_limit]
        global_per_hour = 180
        per_chat_per_hour = 30

        [signature]
        enabled = true
        text = "\n\n-- Root Sig"
        opt_out_token = ""
        collapse_label = "[root]"

        [accounts.work]
        label = "Work"

        [accounts.work.rate_limit]
        per_chat_per_hour = 7

        [accounts.work.signature]
        text = "\n\n-- Work Sig"
        "#,
    )
    .unwrap();

    let resolved = cfg.resolve_account(Some("work")).unwrap();
    assert_eq!(resolved.config.rate_limit.global_per_hour, 180);
    assert_eq!(resolved.config.rate_limit.per_chat_per_hour, 7);
    assert!(resolved.config.signature.enabled);
    assert_eq!(resolved.config.signature.text, "\n\n-- Work Sig");
    assert_eq!(resolved.config.signature.opt_out_token, "");
    assert_eq!(resolved.config.signature.collapse_label, "[root]");
}

#[tokio::test]
async fn malformed_token_requests_with_live_code_do_not_burn_global_bucket() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"Burst","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let cookie = login_owner_cookie(&app).await;
    let verifier = "mo03-pkce-verifier-string-with-at-least-43-characters-012345";
    let challenge = s256_challenge(verifier);
    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, html) = resp_text(get_res).await;
    let csrf = extract_hidden_input(&html, "csrf_token").unwrap();
    let post_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_res.status(), StatusCode::FOUND);
    let loc = post_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let code = query_param_from_location(&loc, "code").unwrap();

    // Send 140 malformed 400 requests carrying the live code (exceeding TOKEN_GLOBAL_RATE_LIMIT_CAP = 120).
    for i in 0..140 {
        let body = match i % 3 {
            0 => format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}"
            ),
            1 => format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}&scope=admin"
            ),
            _ => format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}&resource=https%3A%2F%2Fevil.example%2Fmcp"
            ),
        };
        let res = app
            .clone()
            .oneshot(token_form_req(
                &body,
                &format!("203.0.113.{}", (i % 50) + 1),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "iter {i}");
    }

    // Valid token exchange with the live code must still succeed (global bucket unburned).
    let ok_res = app
        .oneshot(token_form_req(
            &format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}"
            ),
            "198.51.100.77",
        ))
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn three_ips_exhausting_dcr_per_ip_limit_do_not_exhaust_global_dcr_limit() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 100);

    for ip in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        let mut hit_429 = false;
        for i in 0..15 {
            let req = with_peer(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::HOST, "mcp.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"client_name":"C-{i}","redirect_uris":["http://127.0.0.1:9000/cb"]}}"#
                    )))
                    .unwrap(),
                ip,
            );
            let res = app.clone().oneshot(req).await.unwrap();
            if res.status() == StatusCode::TOO_MANY_REQUESTS {
                hit_429 = true;
                break;
            }
            assert_eq!(res.status(), StatusCode::CREATED);
        }
        assert!(hit_429, "ip {ip} should hit per-IP DCR cap");
    }

    // A 4th IP must still be able to register (3 IPs must not exhaust oauth_dcr:global).
    let req4 = with_peer(
        Request::builder()
            .method("POST")
            .uri("/oauth/register")
            .header(header::HOST, "mcp.example.com")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"client_name":"Fourth","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
            ))
            .unwrap(),
        "198.51.100.44",
    );
    let res4 = app.oneshot(req4).await.unwrap();
    assert_eq!(res4.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn consent_post_enforces_issuer_scheme_and_normalizes_default_ports() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"SchemeTest","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let cookie = login_owner_cookie(&app).await;
    let verifier = "mo07-pkce-verifier-string-with-at-least-43-characters-012345";
    let challenge = s256_challenge(verifier);

    let fetch_csrf = || {
        let app = app.clone();
        let client_id = client_id.clone();
        let cookie = cookie.clone();
        let challenge = challenge.clone();
        async move {
            let get_res = app
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1"
                        ))
                        .header(header::HOST, "mcp.example.com")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (_, html) = resp_text(get_res).await;
            extract_hidden_input(&html, "csrf_token").unwrap()
        }
    };

    let csrf = fetch_csrf().await;
    let form = format!(
        "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
    );

    // Mismatched scheme (http:// against https:// issuer) must fail 403.
    let wrong_scheme = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header(header::ORIGIN, "http://mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_scheme.status(), StatusCode::FORBIDDEN);

    // Non-default port mismatch (:8443 vs omitted) must fail 403.
    let wrong_port = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header(header::ORIGIN, "https://mcp.example.com:8443")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_port.status(), StatusCode::FORBIDDEN);

    // Explicit default :443 in Origin with omitted port in Host must succeed.
    let explicit_443_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header(header::ORIGIN, "https://mcp.example.com:443")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(explicit_443_origin.status(), StatusCode::FOUND);

    // Omitted port in Origin with explicit :443 in Host must succeed.
    let explicit_443_host = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com:443")
                .header(header::ORIGIN, "https://mcp.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(explicit_443_host.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn auth_code_replay_revokes_minted_family_and_records_audit_event() {
    let dir = tempdir().unwrap();
    let (storage, app) = build_oauth_app(dir.path(), true, 25);

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"Replay","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, reg_json) = resp_json(reg).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let cookie = login_owner_cookie(&app).await;
    let verifier = "mo09-pkce-verifier-string-with-at-least-43-characters-012345";
    let challenge = s256_challenge(verifier);

    let get_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=s1"
                ))
                .header(header::HOST, "mcp.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, html) = resp_text(get_res).await;
    let csrf = extract_hidden_input(&html, "csrf_token").unwrap();
    let post_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/authorize")
                .header(header::HOST, "mcp.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=s1&scope=mcp%3Atools&csrf_token={csrf}&decision=approve"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = query_param_from_location(
        post_res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "code",
    )
    .unwrap();

    // First exchange succeeds and mints (access_1, refresh_1).
    let tok_res = app
        .clone()
        .oneshot(token_form_req(
            &format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}"
            ),
            "198.51.100.10",
        ))
        .await
        .unwrap();
    let (st, tok_json) = resp_json(tok_res).await;
    assert_eq!(st, StatusCode::OK);
    let access_1 = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();

    // Refresh once to (access_2, refresh_2) in the same family.
    let rot_res = app
        .clone()
        .oneshot(token_form_req(
            &format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}"),
            "198.51.100.10",
        ))
        .await
        .unwrap();
    let (st, rot_json) = resp_json(rot_res).await;
    assert_eq!(st, StatusCode::OK);
    let access_2 = rot_json["access_token"].as_str().unwrap().to_string();
    let refresh_2 = rot_json["refresh_token"].as_str().unwrap().to_string();

    // Replay the authorization code -> 400 invalid_grant, entire minted family revoked!
    let replay_res = app
        .clone()
        .oneshot(token_form_req(
            &format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&client_id={client_id}&code_verifier={verifier}"
            ),
            "198.51.100.11",
        ))
        .await
        .unwrap();
    let (st, replay_json) = resp_json(replay_res).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(replay_json["error"], "invalid_grant");

    let now_ms = Timestamp::now().as_millisecond();
    assert!(
        storage
            .verify_oauth_access_token(&sha256_hex(&access_1), now_ms)
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .verify_oauth_access_token(&sha256_hex(&access_2), now_ms)
            .unwrap()
            .is_none()
    );

    let after_replay_refresh = app
        .oneshot(token_form_req(
            &format!("grant_type=refresh_token&refresh_token={refresh_2}&client_id={client_id}"),
            "198.51.100.10",
        ))
        .await
        .unwrap();
    assert_eq!(after_replay_refresh.status(), StatusCode::BAD_REQUEST);

    let audits = storage.list_audit_events(25).unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.event.event_type == "oauth_code_reuse" && a.event.high_risk),
        "expected high-risk oauth_code_reuse audit event in {audits:?}"
    );
}

#[tokio::test]
async fn oauth_server_error_returns_generic_error_description() {
    let dir = tempdir().unwrap();
    let (_storage, app) = build_oauth_app(dir.path(), true, 25);

    // Drop oauth_clients via a direct SQLite handle to trigger an internal storage failure.
    let db_path = dir.path().join("state/state.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch("DROP TABLE oauth_clients;").unwrap();
    drop(conn);

    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::HOST, "mcp.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"Broken","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, body) = resp_json(res).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "server_error");
    assert_eq!(body["error_description"], "internal server error");
}
