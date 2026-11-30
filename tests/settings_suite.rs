use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use argon2::Argon2;
use argon2::password_hash::PasswordHasher;
use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use jiff::Timestamp;
use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse,
    RSAKeyParameters, RSAKeyType,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Serialize;
use serde_json::Value;
use tempfile::tempdir;
use tower::ServiceExt;

use gramcp::backend::mock::MockBackend;
use gramcp::config::{Config, OAuthConfig, SettingsAuthConfig, TransportMode, WhitelistMode};
use gramcp::security::PolicyEngine;
use gramcp::settings::{JwksProvider, SettingsAuth, router, router_with_auth, router_with_jwks};
use gramcp::storage::{OAuthTokenPair, Storage};
use gramcp::types::{CanonicalChatId, Dialog, PeerKind, PinnedChat, ToolTier};

// Ephemeral test-only RSA keypair (TEST_RSA_KEY_1)
const TEST_RSA_KEY_1_PKCS1_DER_B64: &str = "MIIEogIBAAKCAQEAz0QB+zuumZeBItcRzuIBm8pIt5fidx6eEI0Adb3xN/WeZjlyT9O0dSpG49RzC5GjhDchCVkvJ7JiesOdGF/SdYvPcyjVzMK4MmoitADCfACpjgRmCQAQxR8wChXrOgdKm6pwiay1fbHUDVVqRThuXHw2o+l3YnCkTyfVwPMHhNOx0yyDqEcq/WOT66HKz5WZzvBwWw/I9x/tEowP/VJCnqvfg3wSIhjhu8fuU9nuAkoGsf3CO05LJ0IFMiBNYHtZoUfREQLds6W7o/6WFS2km6AZrNmGKuAZalMxPC6ECRaM3n2iIioMlpK+dSVgiayHDPzCTr0NmuGtG6C4oliu3QIDAQABAoIBACPHOJRWxBgNWCRcfd15lA+BhrXyiQxJA74VqPuqMyaWxqYcyofPIrqK9rvDY6yeklxza8eCVqqCl49bjxWzDNBvtvrJFMcI4eUJ/z2VV/0x3BMA3WA2W667aH6FNBrLQWzHqi+J2bZ96P34PaT/TcW3R3NaDNq4WRS06qgpC6Y42VB2ZQUXe8358SUP3O1xWtBjR+GGA2c5Z7wAxJ6kTDoHlGta769gKOO+ZRVqx951+mYyppPZjfx/1oGecVy8uqZd0N0ZRE/Q66NcNVhpjaFEiUAIHs7nfPzvta60G9V5RBEiGp0TvFu9ZjcBPj8ApNaMx+C7sspxVkqFw2NqUCECgYEA66P6vCLKC8JrVizD2vCqeM7+4ul2saWnzpwWbqzKqI9CCqXp7UdFGHFccYuupru4L1NDYW3bSh4pEF2VJ8yOqv+fTMxZLqhXbBCIpJQIfBstGI6CS9jVhvFpEtf6FBqgCpwpGIOxFT3qFMlaxy6XQrE3oaoU9T4bypzeYBi2fmkCgYEA4Sxq7cxlaMlJxSgLq4wixHQj9qZNjsU+H0pvXtgrNhQf5JgR1mqL6T6rSDJehriwu5m4ZFJBPzfl3D64HFdYV2UpLdP34TXdkE+OGFJORhq0zBvjcI+s770f6oRMGEbfHBS05ZnkwpZ2swe+n2ot0qq1QUjzmIGcHjF1NMewRlUCgYA4MOY9rt4XZ8lIx2v87Z75KANIAPw46JPXhQkkYzgAcgkBmQbrei9T4NR2jySaxfDp+CT9OsEsL30DVg2XbAQpasOGAMTTh3kxX8/1zwcm8SQT0wfnJlHk1/SCddZArQi0/wAdxGmZ8yW6xzlKfiW71Z66gmB1CtZ9vmKY78u04QKBgE6CMB4NP+ZTGDd3iOodCBo67DcZML1wpAJA76e/8wD970jChKWfrHx8bzfS6AZM6sHeDN5dl4Y1NR2feI3ZHmIKUVs7JpgNMd0Y/9AXEld7BEKODrS2Q3OrGy+nROjJ/QxLY+8RwyLdVzGAp8PpP2TORDgo+VXZCte0IstuPFWpAoGANRo0GI5BbDWh8wA9UIF0qJVzqxvnUyRYwxWuC++v/F0HNgPZ2bIPpHLtAU7CNVvGkYgVh3B/kfAI92CMPkSemAtmg8fwOwfkSVehdZNvL/c4GBb0cuwRpzgNQCVykGf3Y92adxjrjyjdtsXkHOCW2crdG6YrTxeAv5V/sCpnoyI=";
const TEST_RSA_KEY_1_N_B64URL: &str = "z0QB-zuumZeBItcRzuIBm8pIt5fidx6eEI0Adb3xN_WeZjlyT9O0dSpG49RzC5GjhDchCVkvJ7JiesOdGF_SdYvPcyjVzMK4MmoitADCfACpjgRmCQAQxR8wChXrOgdKm6pwiay1fbHUDVVqRThuXHw2o-l3YnCkTyfVwPMHhNOx0yyDqEcq_WOT66HKz5WZzvBwWw_I9x_tEowP_VJCnqvfg3wSIhjhu8fuU9nuAkoGsf3CO05LJ0IFMiBNYHtZoUfREQLds6W7o_6WFS2km6AZrNmGKuAZalMxPC6ECRaM3n2iIioMlpK-dSVgiayHDPzCTr0NmuGtG6C4oliu3Q";
const TEST_RSA_KEY_1_E_B64URL: &str = "AQAB";

// Ephemeral test-only RSA keypair (TEST_RSA_KEY_2)
const TEST_RSA_KEY_2_PKCS1_DER_B64: &str = "MIIEpAIBAAKCAQEAx3PxL1ff5920sK4styU/pkF7BBTDJGNqUFWFDWD5L1UqV2sNoryLtSz/RLxxMB1i2t9Exz0bttjl7M5E4gW+BQ3Bx/qkwha1jSx00TgYd5zxLfGHl5PIrsWbUR3aze464j30LtshlEt2B7zMIAMEUJUDRVX4xekKIcPzeAneXArO6KI55w9KuVdyWC19fHnLo2fSsZ3YsHR+h5+Ctr7PhMIgkQ+ljhcUvTr7zQ3e50J2PoqhCoCSAiQVVpfNJednrEXh7na7nYtVgvEe8BIRHgBIyKRSkyymJUw6Ll213haP2rZfkk/+GmWf6BYN7zFHFJWtbaegkjAkaN3rjE+hpQIDAQABAoIBAAalO2FmsI2O7UI1bMTQZKcYh5hVTG2GCMjdmeszcodWyNb0o0BraaM9znve5Hg5g8LuTUzEduEtfQxaELZQLH/fcLgF8Z824acvFphRob0QhAJSHxYC5PJFIBLrPKWqXO4PVDdgcpAN60RAOzPg2IVf0FCrLTiuNk8gMoNAHuzFmgahjT+BQpPWQhh5dTvHr/c5e3+O+HLJo2+rOweNRdWoIpbYFCEUx4r6n29RjUm1oGgyoGktrMGi2R+3yixrE/ZZrpCqz1FG05V6/5fMGppsp9dtuI4MNEvlJar4/GFh+UoUeR+CYh9AzVOZi9Ibps6idNwLuxhykzc5xc4phIkCgYEA5PlJ8IpCdxGaaNNgC/FumLjBpXfv2RutWsjW3AKv9qC0Jb7ZVQPnQNo15HOwsXCRmQ/mmChplicUwouledM555R0JwDZ9HndSW1TyFJuNNTpead37wiz1PTSWwMAXfvEOH+E56tRQPdr5R9RwZ6m6SYVylLdt9USzs1+aSD9xtkCgYEA3v6lKQwAlnIDfGKch9vjkqHyo42gR9kUI5oMjs/s4YQgtYafXQlIt2+ZRW5A5p72aW4GFQpK45cHnSI9ona/eK0lBz0iYfjSdNIQ2UXQrUKAz3Ous4tSIw8b2VAe0tVzyGqq0NHrs5NRgyqE/6bhTyfE2nVBxNfEL0iVpAQDqa0CgYEAiyJL4qUw1AdXS2E92KQBLz39NV3W2Zcu1J57qL7dS8DFFraMe1Ne3xJ5cvM1p+yeHGMEHOtZlYrz229dwtQuOGEF33lt91dhtq9/HJeyLdo+cNTpVM917u5BMFp3i6RjzGz4RoncWty9rEFGvZ95Du08im+mGIGZ5x4JNTp92qkCgYB8tvROAZ1uhrN2ZHxg61TalGJsoG/M3xaJVsXBNX6pHclhXLpSQTf/B5Y0I5Z+pNbxXgxexhPeN4CVnCnWbA1oA4YbB1DsdEnX9ghgS9CKpg/+dhd16Ox2GSQdJNcoWSLZKvb/tPfaxgCnmCcsB/wo1fgdqcivu3DIdRLj2S7nPQKBgQDa+3s5BRX1Lcf5p+PqzPPwx4CXbCQR3RyQ+fsGbZwfBnjkxWmDMbk7bwhDnhCkgNhM6+XAlvcYSpyzXt+d/WM7m70dsfLgA8w+s7KEWGwrLhOG9a/V7+hC8p7yxZ6clOdXVI/QPM5uGoU1EtyU2yFpSgNU9vAprMNk7XbSfxbcoA==";
const TEST_RSA_KEY_2_N_B64URL: &str = "x3PxL1ff5920sK4styU_pkF7BBTDJGNqUFWFDWD5L1UqV2sNoryLtSz_RLxxMB1i2t9Exz0bttjl7M5E4gW-BQ3Bx_qkwha1jSx00TgYd5zxLfGHl5PIrsWbUR3aze464j30LtshlEt2B7zMIAMEUJUDRVX4xekKIcPzeAneXArO6KI55w9KuVdyWC19fHnLo2fSsZ3YsHR-h5-Ctr7PhMIgkQ-ljhcUvTr7zQ3e50J2PoqhCoCSAiQVVpfNJednrEXh7na7nYtVgvEe8BIRHgBIyKRSkyymJUw6Ll213haP2rZfkk_-GmWf6BYN7zFHFJWtbaegkjAkaN3rjE-hpQ";
const TEST_RSA_KEY_2_E_B64URL: &str = "AQAB";

struct MockJwksProvider {
    sets: RwLock<HashMap<String, JwkSet>>,
    calls: RwLock<usize>,
}

impl MockJwksProvider {
    fn new(initial: JwkSet) -> Self {
        let mut map = HashMap::new();
        map.insert("default".to_string(), initial);
        Self {
            sets: RwLock::new(map),
            calls: RwLock::new(0),
        }
    }

    fn set_jwks(&self, jwks: JwkSet) {
        self.sets
            .write()
            .unwrap()
            .insert("default".to_string(), jwks);
    }

    fn call_count(&self) -> usize {
        *self.calls.read().unwrap()
    }
}

#[async_trait]
impl JwksProvider for MockJwksProvider {
    async fn fetch_jwks(&self, _team_domain: &str) -> Result<JwkSet, String> {
        *self.calls.write().unwrap() += 1;
        Ok(self.sets.read().unwrap().get("default").unwrap().clone())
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

fn rsa_jwk(kid: &str, n: &str, e: &str) -> Jwk {
    Jwk {
        common: CommonParameters {
            public_key_use: Some(PublicKeyUse::Signature),
            key_algorithm: Some(KeyAlgorithm::RS256),
            key_id: Some(kid.to_string()),
            ..Default::default()
        },
        algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
            key_type: RSAKeyType::RSA,
            n: n.to_string(),
            e: e.to_string(),
        }),
    }
}

fn sign_cf_jwt(der_b64: &str, kid: &str, claims: &CfClaims) -> String {
    let der = B64_STD.decode(der_b64).unwrap();
    let key = EncodingKey::from_rsa_der(&der);
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some(kid.to_string());
    encode(&hdr, claims, &key).unwrap()
}

fn setup_router_with_cfg(
    root: &std::path::Path,
    mut cfg: Config,
) -> (Arc<Storage>, Arc<MockBackend>, Router) {
    cfg.state_db_path = root.join("state/state.db");
    cfg.outbox_dir = root.join("outbox");
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let r = router(cfg, Arc::clone(&storage), Arc::clone(&backend));
    (storage, backend, r)
}

async fn response_json(res: axum::response::Response) -> (StatusCode, Value) {
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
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

#[tokio::test]
async fn unconfigured_auth_returns_404_and_mcp_bearer_is_always_403() {
    let dir = tempdir().unwrap();
    let mut cfg = Config {
        transport: TransportMode::Http,
        bearer_token: Some("a".repeat(32)),
        settings_auth: SettingsAuthConfig::default(),
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg.clone());

    for path in [
        "/settings",
        "/settings/login",
        "/settings/tools",
        "/settings/oauth.css",
        "/settings/favicon.svg",
        "/settings/api/state",
    ] {
        let res = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "path {path} must fail closed with 404"
        );
    }

    // Even when no adapter is configured, sending the MCP bearer_token on /settings* returns 403.
    let res = app
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::AUTHORIZATION, format!("Bearer {}", "a".repeat(32)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // When password auth IS configured, MCP bearer_token MUST still be rejected with 403.
    cfg.settings_auth = SettingsAuthConfig {
        admin_password: Some("correct-horse-battery-staple".to_string()),
        ..SettingsAuthConfig::default()
    };
    let (_, _, app_auth) = setup_router_with_cfg(dir.path(), cfg);
    let res = app_auth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::AUTHORIZATION, format!("Bearer {}", "a".repeat(32)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Secondary Authorization header carrying MCP bearer_token MUST also return 403.
    let multi_hdr = app_auth
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::AUTHORIZATION, "Bearer other-non-mcp-token")
                .header(header::AUTHORIZATION, format!("Bearer {}", "a".repeat(32)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(multi_hdr.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn embedded_assets_and_strict_security_headers_are_served() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("super-secret-pass".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg);

    let mut html_paths = vec![
        ("/settings", "text/html", true),
        ("/settings/login", "text/html", true),
        ("/settings/tools", "text/html", true),
        ("/settings/oauth.css", "text/css", false),
        ("/settings/favicon.svg", "image/svg+xml", false),
    ];

    let index_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(index_res.status(), StatusCode::OK);
    let index_bytes = to_bytes(index_res.into_body(), 1024 * 1024).await.unwrap();
    let index_html = String::from_utf8(index_bytes.to_vec()).unwrap();
    assert!(!index_html.contains("<style"));

    for marker in ["/settings/assets/", ".js\"", ".css\""] {
        assert!(
            index_html.contains(marker),
            "built index.html missing {marker}: {index_html}"
        );
    }

    let js_src = index_html
        .split("src=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_string();
    let css_href = index_html
        .split("rel=\"stylesheet\"")
        .nth(1)
        .and_then(|s| s.split("href=\"").nth(1))
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_string();
    html_paths.push((Box::leak(js_src.into_boxed_str()), "javascript", false));
    html_paths.push((Box::leak(css_href.into_boxed_str()), "text/css", false));

    for (path, expected_ct, expect_no_store) in html_paths {
        let res = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "failed on {path}");
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            ct.contains(expected_ct),
            "unexpected content-type {ct} for {path}"
        );

        let csp = res
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("font-src 'self'"));
        assert!(csp.contains("img-src 'self' data:"));
        assert!(csp.contains("connect-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("'unsafe-inline'"));
        assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(res.headers().get("referrer-policy").unwrap(), "no-referrer");
        if expect_no_store {
            assert_eq!(
                res.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
        }
    }

    // Path traversal / unknown assets fail closed with 404.
    let bad_asset = app
        .oneshot(
            Request::builder()
                .uri("/settings/assets/..%2FCargo.toml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_asset.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn password_argon2_login_lockout_cookie_and_logout_flow() {
    let dir = tempdir().unwrap();
    let hash = Argon2::default()
        .hash_password(b"hunter-admin-2026")
        .unwrap()
        .to_string();

    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password_hash: Some(hash),
            cookie_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg);

    // Unauthenticated API call returns 401.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 5 failed login attempts trigger lockout; 6th returns 429 even with correct password.
    for _ in 0..5 {
        let req = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "wrong-password" }),
            None,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    let locked_req = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "hunter-admin-2026" }),
        None,
    );
    let locked_res = app.clone().oneshot(locked_req).await.unwrap();
    let (status, body) = response_json(locked_res).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body["retry_after_secs"].as_u64().unwrap_or(0) > 0);

    // Use a separate client IP (via ConnectInfo) that is not locked out to test successful login.
    let mut ok_req = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "hunter-admin-2026" }),
        None,
    );
    ok_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 2], 4444))));
    let ok_res = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);
    let set_cookie = ok_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = extract_session_cookie(&ok_res).unwrap();

    // Authenticated GET /settings/api/state works with signed cookie.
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
    assert_eq!(state_res.status(), StatusCode::OK);

    // Tampered cookie is rejected with 401.
    let tampered = format!("{cookie}x");
    let bad_cookie_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header(header::COOKIE, tampered)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cookie_res.status(), StatusCode::UNAUTHORIZED);

    // Logout clears session cookie.
    let logout_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/logout",
            serde_json::json!({}),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let cleared = logout_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cleared.contains("Max-Age=0"));
}

#[tokio::test]
async fn csrf_blocks_cross_site_missing_origin_and_non_json_mutations() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("admin-pass-123".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg);

    // Login first with valid same-origin headers.
    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "admin-pass-123" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login_res).unwrap();

    // Cross-site Sec-Fetch-Site rejected.
    let cross_site = Request::builder()
        .method("POST")
        .uri("/settings/api/pause")
        .header(header::HOST, "localhost:8020")
        .header("sec-fetch-site", "cross-site")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(r#"{"paused":true}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(cross_site).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Mismatched Origin rejected.
    let bad_origin = Request::builder()
        .method("POST")
        .uri("/settings/api/pause")
        .header(header::HOST, "localhost:8020")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(r#"{"paused":true}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Userinfo / query / fragment smuggling in Origin rejected.
    for sneaky_origin in [
        "http://evil.com@localhost:8020",
        "http://localhost:8020#evil",
        "http://localhost:8020?evil=1",
    ] {
        let sneaky = Request::builder()
            .method("POST")
            .uri("/settings/api/pause")
            .header(header::HOST, "localhost:8020")
            .header(header::ORIGIN, sneaky_origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &cookie)
            .body(Body::from(r#"{"paused":true}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(sneaky).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "sneaky origin {sneaky_origin} should be rejected"
        );
    }

    // Missing both Sec-Fetch-Site and Origin rejected.
    let no_origin = Request::builder()
        .method("POST")
        .uri("/settings/api/pause")
        .header(header::HOST, "localhost:8020")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(r#"{"paused":true}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Non-JSON Content-Type rejected even with matching Origin.
    let form_ct = Request::builder()
        .method("POST")
        .uri("/settings/api/pause")
        .header(header::HOST, "localhost:8020")
        .header(header::ORIGIN, "http://localhost:8020")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, &cookie)
        .body(Body::from("paused=true"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(form_ct).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Matching Origin + Host without Sec-Fetch-Site succeeds.
    let ok_origin = Request::builder()
        .method("POST")
        .uri("/settings/api/pause")
        .header(header::HOST, "localhost:8020")
        .header(header::ORIGIN, "http://localhost:8020")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(r#"{"paused":true}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(ok_origin).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn cloudflare_access_rs256_jwt_validates_claims_and_handles_kid_rotation() {
    let dir = tempdir().unwrap();
    let team_domain = "example-team.cloudflareaccess.com";
    let aud = "aud-tag-12345";

    let mut cfg = Config {
        settings_auth: SettingsAuthConfig {
            cf_team_domain: Some(team_domain.to_string()),
            cf_aud: Some(aud.to_string()),
            cf_emails: vec!["admin@example.com".to_string()],
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    cfg.state_db_path = dir.path().join("state/state.db");
    cfg.outbox_dir = dir.path().join("outbox");
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let jwks = Arc::new(MockJwksProvider::new(JwkSet {
        keys: vec![rsa_jwk(
            "kid-1",
            TEST_RSA_KEY_1_N_B64URL,
            TEST_RSA_KEY_1_E_B64URL,
        )],
    }));
    let auth = Arc::new(SettingsAuth::from_app_config(
        &cfg,
        Arc::clone(&storage),
        jwks.clone(),
    ));
    let app = router_with_auth(cfg, storage, backend, Arc::clone(&auth));

    let now = usize::try_from(Timestamp::now().as_second()).unwrap();
    let valid_claims = CfClaims {
        iss: format!("https://{team_domain}"),
        aud: vec![aud.to_string()],
        exp: now + 600,
        email: "admin@example.com".to_string(),
        sub: "user-1".to_string(),
    };
    let token_1 = sign_cf_jwt(TEST_RSA_KEY_1_PKCS1_DER_B64, "kid-1", &valid_claims);

    // Valid RS256 token passes and reports email in auth.user.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header("cf-access-jwt-assertion", &token_1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = response_json(res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["auth"]["user"], "admin@example.com");
    assert_eq!(jwks.call_count(), 1);

    // Bad aud, bad iss, expired exp, and unlisted email are all rejected with 401.
    for bad_claims in [
        CfClaims {
            aud: vec!["wrong-aud".to_string()],
            ..CfClaims {
                iss: valid_claims.iss.clone(),
                aud: valid_claims.aud.clone(),
                exp: valid_claims.exp,
                email: valid_claims.email.clone(),
                sub: valid_claims.sub.clone(),
            }
        },
        CfClaims {
            iss: "https://evil.cloudflareaccess.com".to_string(),
            aud: valid_claims.aud.clone(),
            exp: valid_claims.exp,
            email: valid_claims.email.clone(),
            sub: valid_claims.sub.clone(),
        },
        CfClaims {
            iss: valid_claims.iss.clone(),
            aud: valid_claims.aud.clone(),
            exp: now.saturating_sub(3600),
            email: valid_claims.email.clone(),
            sub: valid_claims.sub.clone(),
        },
        CfClaims {
            iss: valid_claims.iss.clone(),
            aud: valid_claims.aud.clone(),
            exp: valid_claims.exp,
            email: "intruder@example.com".to_string(),
            sub: valid_claims.sub.clone(),
        },
    ] {
        let tok = sign_cf_jwt(TEST_RSA_KEY_1_PKCS1_DER_B64, "kid-1", &bad_claims);
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header("cf-access-jwt-assertion", tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Tokens omitting required `iss` or `aud` claims must fail closed (401).
    #[derive(Serialize)]
    struct MissingClaimClaims {
        #[serde(skip_serializing_if = "Option::is_none")]
        iss: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        aud: Option<Vec<String>>,
        exp: usize,
        email: String,
    }
    for bad in [
        MissingClaimClaims {
            iss: None,
            aud: Some(vec![aud.to_string()]),
            exp: now + 600,
            email: "admin@example.com".to_string(),
        },
        MissingClaimClaims {
            iss: Some(format!("https://{team_domain}")),
            aud: None,
            exp: now + 600,
            email: "admin@example.com".to_string(),
        },
    ] {
        let der = B64_STD.decode(TEST_RSA_KEY_1_PKCS1_DER_B64).unwrap();
        let key = EncodingKey::from_rsa_der(&der);
        let mut hdr = Header::new(Algorithm::RS256);
        hdr.kid = Some("kid-1".to_string());
        let tok = encode(&hdr, &bad, &key).unwrap();
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header("cf-access-jwt-assertion", tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Simulate key rotation to kid-2. The first fetch happened moments ago, so the
    // 60s refetch throttle is active: the unknown kid must be rejected without a fetch.
    jwks.set_jwks(JwkSet {
        keys: vec![rsa_jwk(
            "kid-2",
            TEST_RSA_KEY_2_N_B64URL,
            TEST_RSA_KEY_2_E_B64URL,
        )],
    });
    let token_2 = sign_cf_jwt(TEST_RSA_KEY_2_PKCS1_DER_B64, "kid-2", &valid_claims);
    let throttled_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header("cf-access-jwt-assertion", &token_2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        jwks.call_count(),
        1,
        "throttled kid must not trigger a fetch"
    );

    // Once the refetch window has passed, the rotated kid is fetched and accepted.
    auth.age_jwks_refetch_throttle(61).await;
    let rot_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/state")
                .header("cf-access-jwt-assertion", &token_2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (rot_status, rot_body) = response_json(rot_res).await;
    assert_eq!(rot_status, StatusCode::OK);
    assert_eq!(rot_body["auth"]["user"], "admin@example.com");
    assert_eq!(jwks.call_count(), 2);
}

#[tokio::test]
async fn trusted_proxy_header_requires_loopback_peer_socket() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            trusted_proxy_header: Some("x-remote-user".to_string()),
            trusted_proxy_users: vec!["operator@example.com".to_string()],
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg);

    // Without ConnectInfo -> fail closed 401.
    let no_peer = Request::builder()
        .uri("/settings/api/state")
        .header("x-remote-user", "operator@example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_peer).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Non-loopback peer IP -> fail closed 401.
    let mut remote_peer = Request::builder()
        .uri("/settings/api/state")
        .header("x-remote-user", "operator@example.com")
        .body(Body::empty())
        .unwrap();
    remote_peer
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 10], 5555))));
    assert_eq!(
        app.clone().oneshot(remote_peer).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Loopback IPv4 with disallowed user -> 401.
    let mut wrong_user = Request::builder()
        .uri("/settings/api/state")
        .header("x-remote-user", "stranger@example.com")
        .body(Body::empty())
        .unwrap();
    wrong_user
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5555))));
    assert_eq!(
        app.clone().oneshot(wrong_user).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Loopback IPv4 & IPv6 with allowed user -> 200.
    for addr in [
        SocketAddr::from(([127, 0, 0, 1], 5555)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 5555)),
    ] {
        let mut ok_req = Request::builder()
            .uri("/settings/api/state")
            .header("x-remote-user", "operator@example.com")
            .body(Body::empty())
            .unwrap();
        ok_req.extensions_mut().insert(ConnectInfo(addr));
        let res = app.clone().oneshot(ok_req).await.unwrap();
        let (status, body) = response_json(res).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["auth"]["mode"], "proxy_header");
        assert_eq!(body["auth"]["user"], "operator@example.com");
    }

    // End-to-end real loopback TCP socket via into_make_service_with_connect_info.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let client = reqwest::Client::new();
    let live_res = client
        .get(format!("http://{local_addr}/settings/api/state"))
        .header("x-remote-user", "operator@example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(live_res.status(), reqwest::StatusCode::OK);
    server_handle.abort();
}

#[tokio::test]
async fn settings_api_crud_tools_dialogs_chats_pause_and_audit() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        whitelist_mode: WhitelistMode::Strict,
        settings_auth: SettingsAuthConfig {
            admin_password: Some("admin-secret".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, backend, app) = setup_router_with_cfg(dir.path(), cfg);

    let alice_id = CanonicalChatId::parse("1001").unwrap();
    let bob_id = CanonicalChatId::parse("1002").unwrap();
    backend.upsert_dialog(Dialog {
        chat_id: alice_id.clone(),
        kind: PeerKind::User,
        title: "Alice".to_string(),
        username: Some("alice_new".to_string()),
        unread_count: 2,
        unread_mark: false,
        last_message_ts: Some(1_700_000_000),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    backend.upsert_dialog(Dialog {
        chat_id: bob_id.clone(),
        kind: PeerKind::User,
        title: "Bob".to_string(),
        username: Some("bob".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: Some(1_699_000_000),
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    // Pre-pin Alice to old username so mismatch drift is flagged!
    storage
        .add_whitelisted_chat(
            &PinnedChat::new(alice_id.clone())
                .with_username("alice_old")
                .unwrap()
                .with_label("Alice"),
            1000,
        )
        .unwrap();

    // Authenticate.
    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "admin-secret" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login_res).unwrap();

    // 1. GET /settings/api/state returns 68 tools, 13 domains, 6 presets, and ceiling flags.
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
    let (status, state_json) = response_json(state_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state_json["tools"].as_array().unwrap().len(), 68);
    assert_eq!(state_json["domains"].as_array().unwrap().len(), 13);
    let presets = state_json["presets"].as_array().unwrap();
    assert_eq!(presets.len(), 6);
    assert!(presets.iter().any(|p| p["id"] == "core"));
    let del_tool = state_json["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "delete_messages")
        .unwrap();
    assert_eq!(del_tool["locked_by_ceiling"], true);
    assert_eq!(del_tool["enabled"], false);
    assert_eq!(state_json["hard_ceiling"].as_array().unwrap().len(), 3);
    assert!(ToolTier::Read.as_str() == "read");

    // 2. PUT /settings/api/tools rejects unknown or ceiling-locked tools, persists valid updates.
    let bad_tool_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/tools",
            serde_json::json!({ "enabled_tools": ["status", "delete_messages"] }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(bad_tool_res.status(), StatusCode::BAD_REQUEST);

    let ok_tools_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/tools",
            serde_json::json!({ "enabled_tools": ["status", "read_messages", "send_message"] }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (status, tools_json) = response_json(ok_tools_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tools_json["enabled_tools"].as_array().unwrap().len(), 3);
    assert!(tools_json["estimated_tokens"].as_u64().unwrap() > 0);
    assert_eq!(storage.get_enabled_tools().unwrap().unwrap().len(), 3);

    // 3. GET /settings/api/dialogs flags username drift for Alice.
    let dialogs_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/dialogs?refresh=1")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, dlg_json) = response_json(dialogs_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dlg_json["upstream_ok"], true);
    let alice_row = dlg_json["dialogs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["peer_id"] == "1001")
        .unwrap();
    assert_eq!(alice_row["allow_send"], true);
    assert_eq!(alice_row["pinned_username"], "alice_old");
    assert_eq!(alice_row["username"], "alice_new");
    assert_eq!(alice_row["username_mismatch"], true);

    // 4. POST /settings/api/dialogs/resolve resolves @bob.
    let resolve_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/dialogs/resolve",
            serde_json::json!({ "query": "@bob" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (status, res_json) = response_json(resolve_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res_json["peer_id"], "1002");

    // 5. PUT /settings/api/chats updates send_whitelist and read_blacklist atomically.
    let put_chats_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/chats",
            serde_json::json!({
                "allow_send": [{ "peer_id": "1001", "pinned_username": "alice_new", "label": "Alice" }],
                "block_read": [{ "peer_id": "1002", "label": "Bob" }]
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (status, chats_json) = response_json(put_chats_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(chats_json["allow_send_count"], 1);
    assert_eq!(chats_json["block_read_count"], 1);
    assert!(storage.is_blacklisted(&bob_id).unwrap());
    assert_eq!(
        storage
            .get_whitelisted_chat(&alice_id)
            .unwrap()
            .unwrap()
            .pinned_username
            .as_deref(),
        Some("alice_new")
    );

    // 6. POST /settings/api/pause toggles kill-switch.
    let pause_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/pause",
            serde_json::json!({ "paused": true }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (status, pause_json) = response_json(pause_res).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pause_json["sending_paused"], true);
    assert!(storage.is_sending_paused().unwrap());

    // 7. GET /settings/api/audit returns recent events and supports filtering.
    let audit_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?limit=10")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, audit_json) = response_json(audit_res).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!audit_json["events"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn runtime_signature_override_and_oauth_revoke_all_endpoints() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("admin-secret".to_string()),
            ..SettingsAuthConfig::default()
        },
        oauth: OAuthConfig {
            enabled: true,
            issuer: Some("https://mcp.example.com".to_string()),
            ..OAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, backend, app) = setup_router_with_cfg(dir.path(), cfg.clone());

    // Seed an OAuth client and token pair so /settings/api/state and revoke-all exercise real rows.
    let now_ms = Timestamp::now().as_millisecond();
    storage
        .create_oauth_client(
            "client-1",
            Some("Claude"),
            &["https://claude.ai/api/mcp/auth_callback".to_string()],
            now_ms,
        )
        .unwrap();
    storage
        .store_oauth_token_pair(&OAuthTokenPair {
            access_hash: "hash-access-1".to_string(),
            refresh_hash: "hash-refresh-1".to_string(),
            family_id: "fam-1".to_string(),
            client_id: "client-1".to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now_ms + 600_000,
            refresh_expires_at_ms: now_ms + 86_400_000,
            created_at_ms: now_ms,
        })
        .unwrap();

    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "admin-secret", "next": "/settings" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login_res).unwrap();

    // State reports effective_signature + oauth metadata and registered client list.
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
    let (st, state_json) = response_json(state_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(state_json["effective_signature"]["enabled"], true);
    assert_eq!(state_json["oauth"]["enabled"], true);
    assert_eq!(state_json["oauth"]["clients"].as_array().unwrap().len(), 1);

    // Reject oversized (>256 chars) or disallowed control char in PUT /settings/api/signature.
    let bad_len = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/signature",
            serde_json::json!({
                "enabled": true,
                "text": "x".repeat(257),
                "opt_out_token": "[nosig]",
                "collapse_label": "[via AI]"
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(bad_len.status(), StatusCode::BAD_REQUEST);

    let bad_ctrl = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/signature",
            serde_json::json!({
                "enabled": true,
                "text": "hello\u{0007}world",
                "opt_out_token": "[nosig]",
                "collapse_label": "[via AI]"
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(bad_ctrl.status(), StatusCode::BAD_REQUEST);

    // Valid signature update (allowing \n and blank opt_out_token) persists and updates PolicyEngine.
    let ok_sig = app
        .clone()
        .oneshot(same_origin_json_req(
            "PUT",
            "/settings/api/signature",
            serde_json::json!({
                "enabled": true,
                "text": "\n\n-- Bot",
                "opt_out_token": "",
                "collapse_label": "[bot]"
            }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (st, sig_json) = response_json(ok_sig).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sig_json["effective_signature"]["text"], "\n\n-- Bot");
    assert_eq!(sig_json["signature"]["opt_out_token"], "");

    let engine = PolicyEngine::new(cfg, Arc::clone(&storage), backend);
    let eff = engine.effective_signature().unwrap();
    assert_eq!(eff.text, "\n\n-- Bot");
    assert_eq!(eff.opt_out_token, "");

    // POST /settings/api/oauth/revoke-all revokes clients and tokens and audits oauth_revoked_all.
    let rev_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/oauth/revoke-all",
            serde_json::json!({}),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (st, rev_json) = response_json(rev_res).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_json["revoked_clients"], 1);
    assert!(
        storage
            .verify_oauth_access_token("hash-access-1", now_ms + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 0);

    let audits = storage.list_audit_events(20).unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.event.event_type == "signature_updated")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.event.event_type == "oauth_revoked_all")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_argon2_login_respects_lockout_and_reverse_proxy_isolation() {
    let dir = tempdir().unwrap();
    let hash = Argon2::default()
        .hash_password(b"valid-argon2-pass")
        .unwrap()
        .to_string();

    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password_hash: Some(hash),
            cookie_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg);

    // 1. Concurrent Argon2id burst from one remote peer IP must never allow >5 invalid attempts.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let app_clone = app.clone();
        handles.push(tokio::spawn(async move {
            let mut req = same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "wrong-password" }),
                None,
            );
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 5555))));
            app_clone.oneshot(req).await.unwrap().status()
        }));
    }
    let mut unauthorized_count = 0usize;
    let mut locked_count = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            StatusCode::UNAUTHORIZED => unauthorized_count += 1,
            StatusCode::TOO_MANY_REQUESTS => locked_count += 1,
            other => panic!("unexpected login burst status: {other}"),
        }
    }
    assert!(
        unauthorized_count <= 5,
        "concurrent login burst allowed {unauthorized_count} > 5 failures"
    );
    assert!(
        locked_count >= 5,
        "expected >= 5 locked rejections in 10-call burst, got {locked_count}"
    );

    // Subsequent valid login from the locked IP must still be blocked (429).
    let mut locked_valid = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "valid-argon2-pass" }),
        None,
    );
    locked_valid
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 5556))));
    assert_eq!(
        app.clone().oneshot(locked_valid).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // 2a. Password-only loopback (127.0.0.1) with empty trusted_proxy_cidrs must ignore spoofed
    // X-Forwarded-For and enforce 429 lockout on the loopback bucket after 5 failures.
    for i in 1..=5u8 {
        let mut req = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "wrong-password" }),
            None,
        );
        req.headers_mut().insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_str(&format!("203.0.113.{i}")).unwrap(),
        );
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    let mut loopback_locked = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "valid-argon2-pass" }),
        None,
    );
    loopback_locked.headers_mut().insert(
        "x-forwarded-for",
        axum::http::HeaderValue::from_static("198.51.100.2"),
    );
    loopback_locked
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4001))));
    assert_eq!(
        app.clone().oneshot(loopback_locked).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // 2b. Configured trusted_proxy_cidrs isolates proxied client IPs via X-Forwarded-For
    // for both loopback (127.0.0.1) and Docker bridge (172.17.0.1) reverse-proxy peers.
    let trusted_dir = tempdir().unwrap();
    let trusted_hash = Argon2::default()
        .hash_password(b"valid-argon2-pass")
        .unwrap()
        .to_string();
    let trusted_cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password_hash: Some(trusted_hash),
            cookie_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
            trusted_proxy_cidrs: vec!["127.0.0.1/32".to_string(), "172.16.0.0/12".to_string()],
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (_, _, trusted_app) = setup_router_with_cfg(trusted_dir.path(), trusted_cfg);

    for (proxy_ip, attacker_xff, owner_xff) in [
        ([127, 0, 0, 1], "203.0.113.55", "198.51.100.2"),
        ([172, 17, 0, 1], "203.0.113.66", "198.51.100.3"),
    ] {
        for port in 0..5u16 {
            let mut req = same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "wrong-password" }),
                None,
            );
            req.headers_mut().insert(
                "x-forwarded-for",
                axum::http::HeaderValue::from_static(attacker_xff),
            );
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((proxy_ip, 4100 + port))));
            assert_eq!(
                trusted_app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }

        let mut attacker_6 = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "valid-argon2-pass" }),
            None,
        );
        attacker_6.headers_mut().insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static(attacker_xff),
        );
        attacker_6
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((proxy_ip, 4110))));
        assert_eq!(
            trusted_app
                .clone()
                .oneshot(attacker_6)
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        let mut owner_req = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "valid-argon2-pass" }),
            None,
        );
        owner_req.headers_mut().insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static(owner_xff),
        );
        owner_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((proxy_ip, 4111))));
        assert_eq!(
            trusted_app
                .clone()
                .oneshot(owner_req)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    // 3. Non-loopback client spoofing rotating X-Forwarded-For headers must still hit lockout.
    for i in 1..=5u8 {
        let mut spoofed = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "wrong-password" }),
            None,
        );
        spoofed.headers_mut().insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_str(&format!("10.0.0.{i}")).unwrap(),
        );
        spoofed
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 77], 7000))));
        assert_eq!(
            app.clone().oneshot(spoofed).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let mut spoofed_6 = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "valid-argon2-pass" }),
        None,
    );
    spoofed_6.headers_mut().insert(
        "x-forwarded-for",
        axum::http::HeaderValue::from_static("10.0.0.99"),
    );
    spoofed_6
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 77], 7001))));
    assert_eq!(
        app.oneshot(spoofed_6).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn login_audit_flood_prevention_and_sql_filtered_audit_query() {
    // Part A: CF-Access-only setup (no password adapter) must reject login/logout without auditing.
    let dir_cf = tempdir().unwrap();
    let jwks = Arc::new(MockJwksProvider::new(JwkSet {
        keys: vec![rsa_jwk(
            "kid-1",
            TEST_RSA_KEY_1_N_B64URL,
            TEST_RSA_KEY_1_E_B64URL,
        )],
    }));
    let cfg_cf = Config {
        state_db_path: dir_cf.path().join("state/state.db"),
        outbox_dir: dir_cf.path().join("outbox"),
        settings_auth: SettingsAuthConfig {
            cf_team_domain: Some("team.cloudflareaccess.com".to_string()),
            cf_aud: Some("aud-1".to_string()),
            cf_emails: vec!["admin@example.com".to_string()],
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    std::fs::create_dir_all(&cfg_cf.outbox_dir).unwrap();
    let storage_cf = Arc::new(Storage::open(&cfg_cf.state_db_path).unwrap());
    let backend_cf = Arc::new(MockBackend::new());
    let app_cf = router_with_jwks(cfg_cf, Arc::clone(&storage_cf), backend_cf, jwks);

    for _ in 0..10 {
        let login_res = app_cf
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/login",
                serde_json::json!({ "password": "x" }),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::UNAUTHORIZED);

        let logout_res = app_cf
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/logout",
                serde_json::json!({}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        storage_cf.list_audit_events(50).unwrap().len(),
        0,
        "password-disabled login and unauthenticated logout must not write audit_log"
    );

    // Part B: Password setup: lockout emits login_locked once; SQL WHERE finds pre_send beyond 500 newer rows.
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("audit-secret-pw".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, _, app) = setup_router_with_cfg(dir.path(), cfg);

    storage
        .record_audit(&gramcp::types::AuditEvent::new("pre_send", "send_message"))
        .unwrap();
    storage
        .record_audit(
            &gramcp::types::AuditEvent::new("pre_send", "send_message")
                .with_details(serde_json::json!({ "signature_applied": false })),
        )
        .unwrap();

    // Seed 520 filler audit rows so naive `LIMIT 500` in Rust would drop pre_send.
    for _ in 0..520 {
        storage
            .record_audit(&gramcp::types::AuditEvent::new(
                "oauth_token_refreshed",
                "oauth",
            ))
            .unwrap();
    }

    // Trigger 5 failures + 25 locked retries from same client IP.
    for i in 0..30 {
        let mut req = same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "wrong" }),
            None,
        );
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 9], 8000))));
        let st = app.clone().oneshot(req).await.unwrap().status();
        if i < 5 {
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let locked_events = storage
        .list_audit_events(100)
        .unwrap()
        .into_iter()
        .filter(|e| e.event.event_type == "login_locked")
        .count();
    assert_eq!(
        locked_events, 1,
        "login_locked must be audited at most once per lockout window"
    );

    // Log in cleanly from a distinct IP to query `/settings/api/audit`.
    let mut login_ok = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "audit-secret-pw" }),
        None,
    );
    login_ok
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 2], 8001))));
    let ok_res = app.clone().oneshot(login_ok).await.unwrap();
    let cookie = extract_session_cookie(&ok_res).unwrap();

    let filtered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?event=pre_send&limit=10")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, json_body) = response_json(filtered).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        json_body["events"].as_array().unwrap().len(),
        2,
        "SQL WHERE filtering must surface older pre_send rows beyond 500 newer rows"
    );

    let sig_suppressed = app
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?event=signature_suppressed&limit=10")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st2, sig_body) = response_json(sig_suppressed).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(sig_body["events"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn logout_epoch_and_password_rotation_invalidate_prior_session_cookies() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        state_db_path: dir.path().join("state/state.db"),
        outbox_dir: dir.path().join("outbox"),
        settings_auth: SettingsAuthConfig {
            admin_password: Some("password-v1".to_string()),
            cookie_secret: Some("shared-static-cookie-secret-12345".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let app_v1 = router(cfg.clone(), Arc::clone(&storage), Arc::clone(&backend));

    let login_1 = app_v1
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "password-v1" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(login_1.status(), StatusCode::OK);
    let cookie_1 = extract_session_cookie(&login_1).unwrap();

    // Unauthenticated logout must be rejected (401).
    let unauth_logout = app_v1
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/logout",
            serde_json::json!({}),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(unauth_logout.status(), StatusCode::UNAUTHORIZED);

    // Cookie works before logout.
    assert_eq!(
        app_v1
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie_1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Authenticated logout bumps session_epoch and invalidates cookie_1 server-side.
    let logout_ok = app_v1
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/logout",
            serde_json::json!({}),
            Some(&cookie_1),
        ))
        .await
        .unwrap();
    assert_eq!(logout_ok.status(), StatusCode::OK);

    assert_eq!(
        app_v1
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie_1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED,
        "replaying pre-logout session cookie must fail closed with 401"
    );

    // Re-login after logout -> cookie_2 works, then rotating password with SAME cookie_secret invalidates cookie_2.
    let login_2 = app_v1
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "password-v1" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(login_2.status(), StatusCode::OK);
    let cookie_2 = extract_session_cookie(&login_2).unwrap();

    let mut cfg_v2 = cfg;
    cfg_v2.settings_auth.admin_password = Some("password-v2".to_string());
    let app_v2 = router(cfg_v2, Arc::clone(&storage), backend);

    assert_eq!(
        app_v2
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie_2)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED,
        "rotating admin password must invalidate prior cookies even with unchanged cookie_secret"
    );
}

#[tokio::test]
async fn duplicate_trusted_proxy_and_cf_access_headers_are_rejected() {
    let dir = tempdir().unwrap();
    let team_domain = "dup-team.cloudflareaccess.com";
    let aud = "dup-aud";
    let jwks = Arc::new(MockJwksProvider::new(JwkSet {
        keys: vec![rsa_jwk(
            "kid-1",
            TEST_RSA_KEY_1_N_B64URL,
            TEST_RSA_KEY_1_E_B64URL,
        )],
    }));
    let cfg = Config {
        state_db_path: dir.path().join("state/state.db"),
        outbox_dir: dir.path().join("outbox"),
        settings_auth: SettingsAuthConfig {
            trusted_proxy_header: Some("x-remote-user".to_string()),
            trusted_proxy_users: vec!["operator@example.com".to_string()],
            cf_team_domain: Some(team_domain.to_string()),
            cf_aud: Some(aud.to_string()),
            cf_emails: vec!["operator@example.com".to_string()],
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(MockBackend::new());
    let app = router_with_jwks(cfg, storage, backend, jwks);

    // Duplicate trusted_proxy_header (regardless of order) must fail closed 401.
    for (first, second) in [
        ("operator@example.com", "stranger@example.com"),
        ("stranger@example.com", "operator@example.com"),
    ] {
        let mut req = Request::builder()
            .uri("/settings/api/state")
            .header("x-remote-user", first)
            .header("x-remote-user", second)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5555))));
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // Duplicate cf-access-jwt-assertion headers must fail closed 401.
    let now = usize::try_from(Timestamp::now().as_second()).unwrap();
    let valid_jwt = sign_cf_jwt(
        TEST_RSA_KEY_1_PKCS1_DER_B64,
        "kid-1",
        &CfClaims {
            iss: format!("https://{team_domain}"),
            aud: vec![aud.to_string()],
            exp: now + 600,
            email: "operator@example.com".to_string(),
            sub: "sub-1".to_string(),
        },
    );
    let dup_cf = Request::builder()
        .uri("/settings/api/state")
        .header("cf-access-jwt-assertion", &valid_jwt)
        .header("cf-access-jwt-assertion", "spoofed.jwt.value")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(dup_cf).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn oauth_per_client_revoke_revokes_tokens_audits_globally_and_returns_404_when_missing() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("oauth-client-revoke-pw".to_string()),
            ..SettingsAuthConfig::default()
        },
        oauth: OAuthConfig {
            enabled: true,
            issuer: Some("https://mcp.example.com".to_string()),
            ..OAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, _, app) = setup_router_with_cfg(dir.path(), cfg);
    let now_ms = Timestamp::now().as_millisecond();

    storage
        .create_oauth_client(
            "client-a",
            Some("Client A"),
            &["https://claude.ai/api/mcp/auth_callback".to_string()],
            now_ms,
        )
        .unwrap();
    storage
        .create_oauth_client(
            "client-b",
            Some("Client B"),
            &["https://claude.ai/api/mcp/auth_callback".to_string()],
            now_ms,
        )
        .unwrap();
    storage
        .store_oauth_token_pair(&OAuthTokenPair {
            access_hash: "acc-a-1".to_string(),
            refresh_hash: "ref-a-1".to_string(),
            family_id: "fam-a-1".to_string(),
            client_id: "client-a".to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now_ms + 600_000,
            refresh_expires_at_ms: now_ms + 86_400_000,
            created_at_ms: now_ms,
        })
        .unwrap();
    storage
        .store_oauth_token_pair(&OAuthTokenPair {
            access_hash: "acc-b-1".to_string(),
            refresh_hash: "ref-b-1".to_string(),
            family_id: "fam-b-1".to_string(),
            client_id: "client-b".to_string(),
            subject: "admin".to_string(),
            scope: "mcp:tools".to_string(),
            access_expires_at_ms: now_ms + 600_000,
            refresh_expires_at_ms: now_ms + 86_400_000,
            created_at_ms: now_ms,
        })
        .unwrap();

    // Unauthenticated request fails closed 401.
    let unauth = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/oauth/clients/client-a/revoke",
            serde_json::json!({}),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let login = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "oauth-client-revoke-pw" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login).unwrap();

    // Missing CSRF Content-Type fails 403.
    let bad_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/settings/api/oauth/clients/client-a/revoke")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Revoking client-a revokes its 2 tokens (access + refresh), keeps client-b active.
    let revoke_a = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/oauth/clients/client-a/revoke",
            serde_json::json!({}),
            Some(&cookie),
        ))
        .await
        .unwrap();
    let (st_a, json_a) = response_json(revoke_a).await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(json_a["ok"], true);
    assert_eq!(json_a["client_id"], "client-a");
    assert_eq!(json_a["revoked_tokens"], 2);

    assert!(
        storage
            .verify_oauth_access_token("acc-a-1", now_ms + 1_000)
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .verify_oauth_access_token("acc-b-1", now_ms + 1_000)
            .unwrap()
            .is_some()
    );
    assert_eq!(storage.count_active_oauth_clients().unwrap(), 1);

    // Re-revoking client-a or revoking unknown client returns 404.
    for cid in ["client-a", "unknown-client"] {
        let missing = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                &format!("/settings/api/oauth/clients/{cid}/revoke"),
                serde_json::json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    let audits = storage
        .list_audit_events_filtered(Some("oauth_client_revoked"), 10)
        .unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].account_id, gramcp::types::GLOBAL_ACCOUNT_ID);
    assert_eq!(audits[0].event.details["client_id"], "client-a");
    assert_eq!(audits[0].event.details["revoked_tokens"], 2);
}

#[tokio::test]
async fn dialogs_cache_me_aliasing_and_real_mismatch_count_in_state() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("dialogs-cache-pw".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, backend, app) = setup_router_with_cfg(dir.path(), cfg);

    let self_uid = CanonicalChatId::parse("777001").unwrap();
    backend.set_self_user_id(Some(self_uid.clone()));
    backend.upsert_dialog(Dialog {
        chat_id: self_uid.clone(),
        kind: PeerKind::User,
        title: "Saved Messages".to_string(),
        username: None,
        unread_count: 0,
        unread_mark: false,
        last_message_ts: None,
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    backend.upsert_dialog(Dialog {
        chat_id: CanonicalChatId::parse("1001").unwrap(),
        kind: PeerKind::User,
        title: "Alice".to_string(),
        username: Some("Alice_New".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: None,
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });

    // Whitelist "me" (aliases self_uid 777001) and 1001 pinned to "@alice_old" (drifted!).
    storage
        .add_whitelisted_chat(&PinnedChat::new(CanonicalChatId::me()), 1_000)
        .unwrap();
    storage
        .add_whitelisted_chat(
            &PinnedChat::new(CanonicalChatId::parse("1001").unwrap())
                .with_username("alice_old")
                .unwrap(),
            1_000,
        )
        .unwrap();
    // Blacklist "me" too to verify block_read aliasing on live dialog 777001.
    storage
        .add_blacklisted_chat(&CanonicalChatId::me(), Some("Self"), 1_000)
        .unwrap();

    let login = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "dialogs-cache-pw" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login).unwrap();

    // Before dialogs are fetched, mismatch_count is 0 (no cached dialogs yet).
    let pre_state = app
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
    let (st0, state0) = response_json(pre_state).await;
    assert_eq!(st0, StatusCode::OK);
    assert_eq!(state0["chat_summary"]["mismatch_count"], 0);

    // Fetch dialogs (populates 60s cache) and verify "me" <-> 777001 aliasing without duplicates.
    let dlgs_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/dialogs")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st_d, dlgs_json) = response_json(dlgs_res).await;
    assert_eq!(st_d, StatusCode::OK);
    let rows = dlgs_json["dialogs"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        2,
        "me alias must not create duplicate pinned_only row"
    );
    let self_row = rows.iter().find(|r| r["peer_id"] == "777001").unwrap();
    assert_eq!(self_row["allow_send"], true);
    assert_eq!(self_row["block_read"], true);

    // Now get_state computes real mismatch_count = 1 from cached dialogs.
    let post_state = app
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
    let (st1, state1) = response_json(post_state).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(state1["chat_summary"]["mismatch_count"], 1);

    // Re-pin 1001 to "ALICE_NEW" (case-insensitive match) -> mismatch_count drops to 0.
    storage
        .add_whitelisted_chat(
            &PinnedChat::new(CanonicalChatId::parse("1001").unwrap())
                .with_username("ALICE_NEW")
                .unwrap(),
            2_000,
        )
        .unwrap();
    let matched_state = app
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
    let (_, state2) = response_json(matched_state).await;
    assert_eq!(state2["chat_summary"]["mismatch_count"], 0);

    // Mutate backend dialogs: ?refresh=0 serves cached 2 dialogs, ?refresh=1 fetches new 3rd dialog.
    backend.upsert_dialog(Dialog {
        chat_id: CanonicalChatId::parse("2002").unwrap(),
        kind: PeerKind::User,
        title: "Bob".to_string(),
        username: Some("bob".to_string()),
        unread_count: 0,
        unread_mark: false,
        last_message_ts: None,
        pinned: false,
        archived: false,
        folder_id: None,
        muted: false,
    });
    let cached_dlgs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/dialogs?refresh=0")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, cached_json) = response_json(cached_dlgs).await;
    assert_eq!(cached_json["dialogs"].as_array().unwrap().len(), 2);

    let fresh_dlgs = app
        .oneshot(
            Request::builder()
                .uri("/settings/api/dialogs?refresh=1")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (_, fresh_json) = response_json(fresh_dlgs).await;
    assert_eq!(fresh_json["dialogs"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn per_account_bearer_token_is_403_and_trusted_proxy_https_sets_secure_cookie() {
    use gramcp::accounts::AccountRegistry;
    use gramcp::settings::router_with_registry_and_jwks;

    let dir = tempdir().unwrap();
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
        admin_password = "settings-owner-password"
        cookie_secret = "cookie-secret-for-proxy-secure-test"
        trusted_proxy_cidrs = ["172.16.0.0/12"]

        [accounts.work]
        label = "Work"
        bearer_token = "{work_tok}"
        "#,
        dir.path().join("state/state.db").display(),
        dir.path().join("outbox").display(),
    ))
    .unwrap();
    cfg.validate().unwrap();
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();

    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg.clone(), Arc::clone(&storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let jwks = Arc::new(MockJwksProvider::new(JwkSet { keys: Vec::new() }));
    let multi_app = router_with_registry_and_jwks(registry, jwks);
    let single_app = router(
        cfg.clone(),
        Arc::clone(&storage),
        Arc::new(MockBackend::new()),
    );

    // Both root and per-account MCP bearer tokens MUST be rejected with 403 on /settings*.
    for app_ref in [&multi_app, &single_app] {
        for tok in [&root_tok, &work_tok] {
            let res = app_ref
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
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        }
    }

    // Untrusted peer sending X-Forwarded-Proto: https MUST NOT receive a `; Secure` cookie.
    let mut untrusted_login = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "settings-owner-password" }),
        None,
    );
    untrusted_login.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
    untrusted_login
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 44], 5555))));
    let untrusted_resp = multi_app.clone().oneshot(untrusted_login).await.unwrap();
    assert_eq!(untrusted_resp.status(), StatusCode::OK);
    let untrusted_cookie = untrusted_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!untrusted_cookie.contains("; Secure"));

    // Trusted proxy peer sending X-Forwarded-Proto: https MUST receive `; Secure`.
    let mut trusted_login = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "settings-owner-password" }),
        None,
    );
    trusted_login.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
    trusted_login
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([172, 17, 0, 2], 5556))));
    let trusted_resp = multi_app.oneshot(trusted_login).await.unwrap();
    assert_eq!(trusted_resp.status(), StatusCode::OK);
    let trusted_cookie = trusted_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        trusted_cookie.contains("; Secure;"),
        "expected ; Secure; on trusted proxy HTTPS cookie, got {trusted_cookie}"
    );

    // HTTPS oauth.issuer sets `; Secure` unconditionally even via settings::router(...).
    let dir_https = tempdir().unwrap();
    let mut https_cfg = cfg;
    https_cfg.state_db_path = dir_https.path().join("state/state.db");
    https_cfg.outbox_dir = dir_https.path().join("outbox");
    https_cfg.oauth = OAuthConfig {
        enabled: true,
        issuer: Some("https://mcp.example.com".to_string()),
        ..OAuthConfig::default()
    };
    let (_, _, https_app) = setup_router_with_cfg(dir_https.path(), https_cfg);
    let https_login = https_app
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "settings-owner-password" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(https_login.status(), StatusCode::OK);
    let https_cookie = https_login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        https_cookie.contains("; Secure;"),
        "expected ; Secure; for https oauth.issuer, got {https_cookie}"
    );
}

#[tokio::test]
async fn logout_over_trusted_https_sets_secure_and_audit_scope_all_handles_alias_named_all() {
    use gramcp::accounts::AccountRegistry;
    use gramcp::settings::router_with_registry_and_jwks;

    let dir = tempdir().unwrap();
    let cfg = Config::from_toml_str(&format!(
        r#"
        state_db_path = '{}'
        outbox_dir = '{}'
        transport = "http"
        bearer_token = "audit-all-test-bearer-token-0123456789"
        default_account = "all"

        [settings_auth]
        admin_password = "settings-owner-password"
        cookie_secret = "audit-all-alias-secret"
        trusted_proxy_cidrs = ["172.16.0.0/12"]

        [accounts.all]
        label = "All Alias"

        [accounts.work]
        label = "Work"
        "#,
        dir.path().join("state/state.db").display(),
        dir.path().join("outbox").display(),
    ))
    .unwrap();
    cfg.validate().unwrap();
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let registry = Arc::new(
        AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
            Ok(Arc::new(MockBackend::new()))
        })
        .unwrap(),
    );
    let jwks = Arc::new(MockJwksProvider::new(JwkSet { keys: Vec::new() }));
    let app = router_with_registry_and_jwks(registry, jwks);

    // Log in via trusted proxy HTTPS and confirm logout clear cookie preserves `; Secure;`.
    let mut proxy_login = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": "settings-owner-password" }),
        None,
    );
    proxy_login.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
    proxy_login
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([172, 17, 0, 2], 5556))));
    let login_res = app.clone().oneshot(proxy_login).await.unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Create account-scoped audit events on both `work` and `all`.
    for path in [
        "/settings/api/pause?account=work",
        "/settings/api/pause?account=all",
    ] {
        let res = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                path,
                serde_json::json!({ "paused": true }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // `?account=all` resolves to the literal account named "all", NOT global scope.
    let account_all_res = app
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
    let (st, account_all_json) = response_json(account_all_res).await;
    assert_eq!(st, StatusCode::OK);
    let events = account_all_json["events"].as_array().unwrap();
    assert!(events.iter().any(|ev| ev["account_id"] == "all"));
    assert!(!events.iter().any(|ev| ev["account_id"] == "work"));

    // `?scope=all` explicitly returns events across all accounts (`all`, `work`, and `__global__`).
    let scope_all_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/settings/api/audit?scope=all&limit=50")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (st, scope_all_json) = response_json(scope_all_res).await;
    assert_eq!(st, StatusCode::OK);
    let all_events = scope_all_json["events"].as_array().unwrap();
    assert!(all_events.iter().any(|ev| ev["account_id"] == "all"));
    assert!(all_events.iter().any(|ev| ev["account_id"] == "work"));

    // Logout over trusted HTTPS emits `; Secure;` on clear cookie.
    let mut proxy_logout = same_origin_json_req(
        "POST",
        "/settings/api/logout",
        serde_json::json!({}),
        Some(&cookie),
    );
    proxy_logout.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
    proxy_logout
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([172, 17, 0, 2], 5556))));
    let logout_res = app.oneshot(proxy_logout).await.unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let cleared = logout_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cleared.contains("Max-Age=0"), "got {cleared}");
    assert!(
        cleared.contains("; Secure;"),
        "expected ; Secure; on logout clear cookie behind HTTPS proxy, got {cleared}"
    );
}

fn password_login_req(password: &str, peer: &str, cf_connecting_ip: Option<&str>) -> Request<Body> {
    let mut req = same_origin_json_req(
        "POST",
        "/settings/api/login",
        serde_json::json!({ "password": password }),
        None,
    );
    let addr: SocketAddr = if peer.contains(':') {
        format!("[{peer}]:40000")
    } else {
        format!("{peer}:40000")
    }
    .parse()
    .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    if let Some(ip) = cf_connecting_ip {
        req.headers_mut().insert(
            "cf-connecting-ip",
            axum::http::HeaderValue::from_str(ip).unwrap(),
        );
    }
    req
}

fn plain_password_cfg() -> Config {
    Config {
        settings_auth: SettingsAuthConfig {
            admin_password: Some("correct-horse-battery".to_string()),
            cookie_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    }
}

#[tokio::test]
async fn oversized_passwords_do_not_lock_out_a_shared_peer() {
    let dir = tempdir().unwrap();
    let (_, _, app) = setup_router_with_cfg(dir.path(), plain_password_cfg());
    let oversized = "x".repeat(1025);
    for _ in 0..5 {
        let res = app
            .clone()
            .oneshot(password_login_req(&oversized, "172.17.0.1", None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(password_login_req(
            "correct-horse-battery",
            "172.17.0.1",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn full_lockout_table_does_not_refuse_the_admin_from_a_new_peer() {
    let dir = tempdir().unwrap();
    let (_, _, app) = setup_router_with_cfg(dir.path(), plain_password_cfg());
    // 4096 distinct IPv6 /64 sources each leave one failed attempt in the lockout table.
    for i in 0..4096u32 {
        let ip = format!("2001:db8:{:x}:{:x}::1", i >> 8, i & 0xff);
        let res = app
            .clone()
            .oneshot(password_login_req("wrong", &ip, None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(password_login_req(
            "correct-horse-battery",
            "198.51.100.9",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn spoofed_cf_connecting_ip_does_not_choose_the_lockout_bucket() {
    // CF Access configured and the request arrives from a loopback reverse proxy that passes the
    // client-supplied header through unchanged. Without an operator-listed upstream range the
    // header must be ignored, so rotating it cannot reset the lockout.
    let mut cfg = plain_password_cfg();
    cfg.settings_auth.cf_team_domain = Some("team.cloudflareaccess.com".to_string());
    cfg.settings_auth.cf_aud = Some("aud-1".to_string());
    let dir = tempdir().unwrap();
    let (_, _, app) = setup_router_with_cfg(dir.path(), cfg.clone());
    for i in 0..5u8 {
        let res = app
            .clone()
            .oneshot(password_login_req(
                "wrong",
                "127.0.0.1",
                Some(&format!("203.0.113.{}", i + 1)),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(password_login_req(
            "correct-horse-battery",
            "127.0.0.1",
            Some("203.0.113.99"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

    // Same traffic with the loopback proxy listed as the upstream allowed to set the header:
    // each distinct CF-Connecting-IP gets its own bucket.
    cfg.settings_auth.cf_connecting_ip_trusted_cidrs = vec!["127.0.0.1/32".to_string()];
    let dir_listed = tempdir().unwrap();
    let (_, _, listed_app) = setup_router_with_cfg(dir_listed.path(), cfg);
    for i in 0..5u8 {
        let res = listed_app
            .clone()
            .oneshot(password_login_req(
                "wrong",
                "127.0.0.1",
                Some("203.0.113.1"),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let res = listed_app
        .clone()
        .oneshot(password_login_req(
            "correct-horse-battery",
            "127.0.0.1",
            Some("203.0.113.1"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let res = listed_app
        .clone()
        .oneshot(password_login_req(
            "correct-horse-battery",
            "127.0.0.1",
            Some("203.0.113.2"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn pause_cancels_pending_scheduled_sends_and_state_lists_them_with_failures_surfaced() {
    let dir = tempdir().unwrap();
    let cfg = Config {
        whitelist_mode: WhitelistMode::Strict,
        settings_auth: SettingsAuthConfig {
            admin_password: Some("admin-secret".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, backend, app) = setup_router_with_cfg(dir.path(), cfg);
    let chat = CanonicalChatId::parse("1001").unwrap();
    let now_ms = Timestamp::now().as_millisecond();
    let later_ms = now_ms + 3_600_000;
    storage
        .record_scheduled_send(&chat, 41, later_ms, now_ms)
        .unwrap();
    storage
        .record_scheduled_send(&chat, 42, later_ms + 1_000, now_ms)
        .unwrap();

    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "admin-secret" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login_res).unwrap();

    let state_req = || {
        Request::builder()
            .uri("/settings/api/state")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (status, state_json) = response_json(app.clone().oneshot(state_req()).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state_json["scheduled_sends"]["pending_count"], 2);
    let items = state_json["scheduled_sends"]["items"].as_array().unwrap();
    assert_eq!(items[0]["chat_id"], "1001");
    assert_eq!(items[0]["message_id"], 41);
    assert_eq!(items[0]["schedule_at_ms"], later_ms);

    // Switching the kill-switch back off never touches scheduled sends.
    let (status, resume_json) = response_json(
        app.clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/pause",
                serde_json::json!({ "paused": false }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(resume_json["scheduled_cancel"].is_null());
    assert_eq!(
        storage.list_pending_scheduled_sends(now_ms).unwrap().len(),
        2
    );

    // Upstream deletion failure: pause still engages, sends stay listed, failure is surfaced.
    backend.set_fail_next_delete_scheduled(Some(gramcp::types::SecurityError::new(
        gramcp::types::SecurityReason::UpstreamError,
        "telegram unavailable",
    )));
    let (status, pause_json) = response_json(
        app.clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/pause",
                serde_json::json!({ "paused": true }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pause_json["sending_paused"], true);
    assert!(storage.is_sending_paused().unwrap());
    assert_eq!(pause_json["scheduled_cancel"]["pending"], 2);
    assert_eq!(pause_json["scheduled_cancel"]["cancelled"], 0);
    let failed = pause_json["scheduled_cancel"]["failed"].as_array().unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["chat_id"], "1001");
    assert_eq!(failed[0]["message_ids"], serde_json::json!([41, 42]));
    assert!(
        failed[0]["error"]
            .as_str()
            .unwrap()
            .contains("telegram unavailable")
    );
    let (_, state_json) = response_json(app.clone().oneshot(state_req()).await.unwrap()).await;
    assert_eq!(state_json["scheduled_sends"]["pending_count"], 2);

    // Pausing again retries and cancels through the backend's scheduled-delete path.
    let (status, pause_json) = response_json(
        app.clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/pause",
                serde_json::json!({ "paused": true }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pause_json["scheduled_cancel"]["cancelled"], 2);
    assert_eq!(
        pause_json["scheduled_cancel"]["failed"],
        serde_json::json!([])
    );
    assert_eq!(backend.deleted_scheduled_ids(&chat), vec![41, 42]);
    let (_, state_json) = response_json(app.clone().oneshot(state_req()).await.unwrap()).await;
    assert_eq!(state_json["scheduled_sends"]["pending_count"], 0);
    assert!(
        !storage
            .list_audit_events_filtered(Some("scheduled_sends_cancelled"), 10)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn resolve_dialog_maps_missing_invalid_and_upstream_errors_to_404_400_502() {
    use gramcp::backend::TelegramBackend;
    use gramcp::types::{
        AccountSession, AccountSettingsQuery, AccountSettingsResult, BoostsQuery, BoostsResult,
        BusinessQuery, BusinessQueryResult, ButtonPressOutcome, ChatActionKind, ChatAdminQuery,
        ChatAdminResult, ChatFolder, ChatInfo, ChatMember, ChatOrganizeAction, ContactAction,
        ContactEntry, DownloadedMedia, EditChatSettingsAction, FactCheckAction, ForumTopic,
        GroupCallInfo, InlineQueryResultSet, InviteLinkAction, InviteLinkInfo, JoinOrCreateAction,
        JoinOrCreateOutcome, ManageBusinessAction, ManageBusinessOutcome, Message, MessageEntity,
        ModerateMemberAction, PeerRef, PollActionKind, PollInfo, ProfileUpdateAction,
        PublishStoryAction, PublishStoryOutcome, ReportContentAction, ReportOutcome, ResolvedPeer,
        SecurityError, SecurityReason, StarsAction, StarsActionOutcome, StarsQuery,
        StarsQueryResult, StickersQuery, StickersResult, StoriesQuery, StoriesResult,
        StoryInteractAction, StructuredMessage, TopicAction, UpdateEvent, UpdatePrivacyAction,
        UserProfile, WebPreview,
    };

    struct ResolveStubBackend {
        mode: RwLock<Result<ResolvedPeer, SecurityError>>,
    }

    #[async_trait]
    impl TelegramBackend for ResolveStubBackend {
        async fn get_status(&self) -> Result<gramcp::types::BackendStatus, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_updates(
            &self,
            _: usize,
            _: Option<i64>,
        ) -> Result<Vec<UpdateEvent>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn terminate_session(&self, _: i64) -> Result<bool, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn resolve_username(&self, _: &str) -> Result<ResolvedPeer, SecurityError> {
            self.mode.read().unwrap().clone()
        }
        async fn resolve_peer(&self, _: &PeerRef) -> Result<ResolvedPeer, SecurityError> {
            self.mode.read().unwrap().clone()
        }
        async fn list_dialogs(&self, _: usize) -> Result<Vec<Dialog>, SecurityError> {
            Ok(Vec::new())
        }
        async fn search_dialogs(&self, _: &str, _: usize) -> Result<Vec<Dialog>, SecurityError> {
            Ok(Vec::new())
        }
        async fn get_chat_info(&self, _: &CanonicalChatId) -> Result<ChatInfo, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_chat_members(
            &self,
            _: &CanonicalChatId,
            _: usize,
        ) -> Result<Vec<ChatMember>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_user(&self, _: &CanonicalChatId) -> Result<UserProfile, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn manage_contact(&self, _: ContactAction) -> Result<ContactEntry, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn read_messages(
            &self,
            _: &CanonicalChatId,
            _: usize,
            _: Option<i64>,
        ) -> Result<Vec<Message>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn search_messages(
            &self,
            _: Option<&CanonicalChatId>,
            _: &str,
            _: usize,
        ) -> Result<Vec<Message>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_message_meta(
            &self,
            _: &CanonicalChatId,
            _: i64,
        ) -> Result<Message, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn download_media_bytes(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: u64,
        ) -> Result<DownloadedMedia, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn download_media(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: &std::path::Path,
        ) -> Result<std::path::PathBuf, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_web_preview(&self, _: &str) -> Result<WebPreview, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn send_message(
            &self,
            _: &CanonicalChatId,
            _: &str,
            _: &[MessageEntity],
            _: Option<i64>,
        ) -> Result<i64, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn send_media(
            &self,
            _: &CanonicalChatId,
            _: &std::path::Path,
            _: Option<&str>,
            _: &[MessageEntity],
            _: Option<i64>,
        ) -> Result<i64, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn send_structured(
            &self,
            _: &CanonicalChatId,
            _: &StructuredMessage,
        ) -> Result<i64, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn edit_message(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: &str,
            _: &[MessageEntity],
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn forward_messages(
            &self,
            _: &CanonicalChatId,
            _: &CanonicalChatId,
            _: &[i64],
        ) -> Result<Vec<i64>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn send_typing(
            &self,
            _: &CanonicalChatId,
            _: ChatActionKind,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_drafts(&self) -> Result<Vec<gramcp::types::DraftMessage>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn save_draft(
            &self,
            _: &CanonicalChatId,
            _: &str,
            _: &[MessageEntity],
            _: Option<i64>,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn clear_drafts(&self, _: Option<&CanonicalChatId>) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn delete_messages(
            &self,
            _: &CanonicalChatId,
            _: &[i64],
            _: bool,
        ) -> Result<usize, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn send_reaction(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: Option<&str>,
            _: bool,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_reaction_catalog(
            &self,
            _: &CanonicalChatId,
        ) -> Result<Vec<String>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_poll(&self, _: &CanonicalChatId, _: i64) -> Result<PollInfo, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn poll_action(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: PollActionKind,
        ) -> Result<PollInfo, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn inline_query(
            &self,
            _: &CanonicalChatId,
            _: Option<&CanonicalChatId>,
            _: &str,
            _: Option<&str>,
        ) -> Result<InlineQueryResultSet, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn inline_query_send(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: &str,
            _: Option<i64>,
        ) -> Result<i64, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn press_button(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: Option<&[u8]>,
            _: Option<&str>,
        ) -> Result<ButtonPressOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn organize_chat(
            &self,
            _: &CanonicalChatId,
            _: ChatOrganizeAction,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn mark_as_read(
            &self,
            _: &CanonicalChatId,
            _: Option<i64>,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn pin_message(
            &self,
            _: &CanonicalChatId,
            _: i64,
            _: bool,
            _: bool,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn save_folder(&self, _: &ChatFolder) -> Result<ChatFolder, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn delete_folder(&self, _: i32) -> Result<bool, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn list_topics(
            &self,
            _: &CanonicalChatId,
            _: usize,
        ) -> Result<Vec<ForumTopic>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn manage_topic(
            &self,
            _: &CanonicalChatId,
            _: TopicAction,
        ) -> Result<ForumTopic, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn delete_topic(&self, _: &CanonicalChatId, _: i32) -> Result<bool, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_chat_admin(
            &self,
            _: &CanonicalChatId,
            _: ChatAdminQuery,
        ) -> Result<ChatAdminResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn join_or_create_chat(
            &self,
            _: JoinOrCreateAction,
        ) -> Result<JoinOrCreateOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn leave_chat(&self, _: &CanonicalChatId) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn edit_chat_settings(
            &self,
            _: &CanonicalChatId,
            _: EditChatSettingsAction,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn moderate_member(
            &self,
            _: &CanonicalChatId,
            _: ModerateMemberAction,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn manage_invite_link(
            &self,
            _: &CanonicalChatId,
            _: InviteLinkAction,
        ) -> Result<InviteLinkInfo, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn manage_fact_check(
            &self,
            _: &CanonicalChatId,
            _: FactCheckAction,
        ) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn report_content(
            &self,
            _: ReportContentAction,
        ) -> Result<ReportOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_stories(&self, _: StoriesQuery) -> Result<StoriesResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn interact_story(&self, _: StoryInteractAction) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn publish_story(
            &self,
            _: PublishStoryAction,
        ) -> Result<PublishStoryOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn delete_stories(
            &self,
            _: &CanonicalChatId,
            _: &[i32],
        ) -> Result<Vec<i32>, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_stickers(&self, _: StickersQuery) -> Result<StickersResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_boosts(&self, _: BoostsQuery) -> Result<BoostsResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_group_call(
            &self,
            _: &CanonicalChatId,
            _: bool,
            _: usize,
        ) -> Result<GroupCallInfo, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_account_settings(
            &self,
            _: AccountSettingsQuery,
        ) -> Result<AccountSettingsResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn update_profile(&self, _: ProfileUpdateAction) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn update_privacy(&self, _: UpdatePrivacyAction) -> Result<(), SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_business(
            &self,
            _: BusinessQuery,
        ) -> Result<BusinessQueryResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn manage_business(
            &self,
            _: ManageBusinessAction,
        ) -> Result<ManageBusinessOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn delete_business_link(&self, _: &str) -> Result<bool, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn get_stars(&self, _: StarsQuery) -> Result<StarsQueryResult, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
        async fn stars_action(&self, _: StarsAction) -> Result<StarsActionOutcome, SecurityError> {
            Err(SecurityError::new(SecurityReason::UpstreamError, "stub"))
        }
    }

    let dir = tempdir().unwrap();
    let mut cfg = plain_password_cfg();
    cfg.state_db_path = dir.path().join("state/state.db");
    cfg.outbox_dir = dir.path().join("outbox");
    std::fs::create_dir_all(&cfg.outbox_dir).unwrap();
    let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
    let backend = Arc::new(ResolveStubBackend {
        mode: RwLock::new(Err(SecurityError::new(
            SecurityReason::DestinationMissing,
            "peer missing",
        ))),
    });
    let app = router(cfg, storage, Arc::clone(&backend));

    let login = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "correct-horse-battery" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login).unwrap();

    // Invalid PeerRef syntax -> 400.
    let bad_query = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/dialogs/resolve",
            serde_json::json!({ "query": "" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);

    // Backend InvalidInput -> 400.
    *backend.mode.write().unwrap() = Err(SecurityError::new(
        SecurityReason::InvalidInput,
        "invalid peer",
    ));
    let backend_invalid = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/dialogs/resolve",
            serde_json::json!({ "query": "@alice" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(backend_invalid.status(), StatusCode::BAD_REQUEST);

    // Backend DestinationMissing -> 404.
    *backend.mode.write().unwrap() = Err(SecurityError::new(
        SecurityReason::DestinationMissing,
        "peer missing",
    ));
    let missing = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/dialogs/resolve",
            serde_json::json!({ "query": "@alice" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Backend UpstreamError / StorageError -> 502.
    for reason in [SecurityReason::UpstreamError, SecurityReason::StorageError] {
        *backend.mode.write().unwrap() = Err(SecurityError::new(reason, "telegram offline"));
        let err_resp = app
            .clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/dialogs/resolve",
                serde_json::json!({ "query": "@alice" }),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(err_resp.status(), StatusCode::BAD_GATEWAY);
    }
}

#[tokio::test]
async fn unauthenticated_invalid_json_and_oversized_body_return_401() {
    let dir = tempdir().unwrap();
    let (_, _, app) = setup_router_with_cfg(dir.path(), plain_password_cfg());

    let invalid_json = Request::builder()
        .method("PUT")
        .uri("/settings/api/tools")
        .header(header::HOST, "localhost:8020")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{invalid-json"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(invalid_json).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let oversized = Request::builder()
        .method("PUT")
        .uri("/settings/api/chats")
        .header(header::HOST, "localhost:8020")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("a".repeat(600 * 1024)))
        .unwrap();
    assert_eq!(
        app.oneshot(oversized).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn runtime_whitelist_mode_endpoint_enforces_security_and_updates_policy_and_audit() {
    let dir = tempdir().unwrap();
    let bearer = "settings-whitelist-test-bearer-0123456789";
    let cfg = Config {
        bearer_token: Some(bearer.to_string()),
        whitelist_mode: WhitelistMode::Strict,
        settings_auth: SettingsAuthConfig {
            admin_password: Some("admin-secret".to_string()),
            ..SettingsAuthConfig::default()
        },
        ..Config::default()
    };
    let (storage, backend, app) = setup_router_with_cfg(dir.path(), cfg.clone());

    // 1. Unauthenticated POST /settings/api/whitelist-mode -> 401.
    let unauth = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/whitelist-mode",
            serde_json::json!({ "mode": "off" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. MCP bearer_token on /settings/api/whitelist-mode -> 403.
    let bearer_req = Request::builder()
        .method("POST")
        .uri("/settings/api/whitelist-mode")
        .header(header::HOST, "localhost:8020")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(r#"{"mode":"off"}"#))
        .unwrap();
    let bearer_resp = app.clone().oneshot(bearer_req).await.unwrap();
    assert_eq!(bearer_resp.status(), StatusCode::FORBIDDEN);

    let login_res = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/login",
            serde_json::json!({ "password": "admin-secret" }),
            None,
        ))
        .await
        .unwrap();
    let cookie = extract_session_cookie(&login_res).unwrap();

    // 3. Missing CSRF headers -> 403.
    let no_csrf = Request::builder()
        .method("POST")
        .uri("/settings/api/whitelist-mode")
        .header(header::HOST, "localhost:8020")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .body(Body::from(r#"{"mode":"off"}"#))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_csrf).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 4. Unknown fields or invalid mode values are rejected by deny_unknown_fields / enum validation.
    let unknown_field = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/whitelist-mode",
            serde_json::json!({ "mode": "off", "extra": 1 }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert!(unknown_field.status().is_client_error());

    let invalid_mode = app
        .clone()
        .oneshot(same_origin_json_req(
            "POST",
            "/settings/api/whitelist-mode",
            serde_json::json!({ "mode": "permissive" }),
            Some(&cookie),
        ))
        .await
        .unwrap();
    assert!(invalid_mode.status().is_client_error());

    // 5. Initial state reports strict (config default, not overridden).
    let (st, initial_state) = response_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(initial_state["policy"]["whitelist_mode"], "strict");
    assert_eq!(initial_state["policy"]["config_whitelist_mode"], "strict");
    assert_eq!(initial_state["policy"]["whitelist_mode_overridden"], false);

    // 6. Toggle to "off" -> persists override, records audit, updates state/accounts/dialogs/PolicyEngine.
    let (st, off_json) = response_json(
        app.clone()
            .oneshot(same_origin_json_req(
                "POST",
                "/settings/api/whitelist-mode",
                serde_json::json!({ "mode": "off" }),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(off_json["ok"], true);
    assert_eq!(off_json["whitelist_mode"], "off");
    assert_eq!(off_json["config_whitelist_mode"], "strict");
    assert_eq!(off_json["whitelist_mode_overridden"], true);
    assert_eq!(
        storage.get_whitelist_mode_override().unwrap(),
        Some(WhitelistMode::Off)
    );

    let engine = PolicyEngine::new(cfg, Arc::clone(&storage), backend);
    assert_eq!(
        engine.effective_whitelist_mode().unwrap(),
        WhitelistMode::Off
    );

    let (st, after_state) = response_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/state")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(after_state["policy"]["whitelist_mode"], "off");
    assert_eq!(after_state["policy"]["whitelist_mode_overridden"], true);
    assert_eq!(after_state["accounts"][0]["whitelist_mode"], "off");

    let (st, accts_json) = response_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/accounts")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(accts_json["accounts"][0]["whitelist_mode"], "off");

    let (st, dlgs_json) = response_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/settings/api/dialogs")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dlgs_json["whitelist_mode"], "off");

    // 7. DELETE /settings/api/whitelist-mode resets back to startup config default ("strict").
    let (st, reset_json) = response_json(
        app.clone()
            .oneshot(same_origin_json_req(
                "DELETE",
                "/settings/api/whitelist-mode",
                serde_json::json!({}),
                Some(&cookie),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reset_json["whitelist_mode"], "strict");
    assert_eq!(reset_json["whitelist_mode_overridden"], false);
    assert!(storage.get_whitelist_mode_override().unwrap().is_none());

    let audits = storage.list_audit_events(20).unwrap();
    let wl_audits: Vec<_> = audits
        .iter()
        .filter(|a| a.event.event_type == "settings_whitelist_mode_updated")
        .collect();
    assert_eq!(wl_audits.len(), 2);
    assert!(
        wl_audits
            .iter()
            .any(|a| a.event.details["from"] == "strict" && a.event.details["to"] == "off")
    );
    assert!(wl_audits.iter().any(|a| {
        a.event.details["from"] == "off"
            && a.event.details["to"] == "strict"
            && a.event.details["reset_to_default"] == true
    }));
}
