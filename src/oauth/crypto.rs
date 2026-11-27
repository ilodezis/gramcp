use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const CONSENT_CSRF_TTL_MS: i64 = 10 * 60 * 1000;

/// Computes lowercase hex-encoded SHA-256 digest of `input`.
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Generates a high-entropy CSPRNG bearer/code/client identifier with the given prefix.
pub fn generate_random_token(prefix: &str) -> String {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw))
}

/// Verifies PKCE `S256` challenge (`BASE64URL_NOPAD(SHA256(code_verifier)) == code_challenge`)
/// in constant time after validating RFC 7636 verifier syntax.
pub fn pkce_s256_verify(code_verifier: &str, expected_challenge: &str) -> bool {
    if !(43..=128).contains(&code_verifier.len()) {
        return false;
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    if !is_valid_pkce_s256_challenge(expected_challenge) {
        return false;
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}

/// Validates that a `code_challenge` for `S256` is a 43-character unpadded base64url digest.
pub fn is_valid_pkce_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strictly validates a Dynamic Client Registration `redirect_uri`.
/// Permits ONLY `https://` with a valid host or loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]`.
pub fn validate_dcr_redirect_uri(uri: &str) -> Result<String, String> {
    if uri.is_empty() || uri != uri.trim() {
        return Err("redirect_uri cannot be empty or have leading/trailing whitespace".to_string());
    }
    if uri.len() > 2048 {
        return Err("redirect_uri exceeds 2048 byte limit".to_string());
    }
    if uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '@' | '*' | '\\'))
    {
        return Err("redirect_uri contains forbidden characters".to_string());
    }

    let (is_https, after_scheme) = if let Some(rest) = uri.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = uri.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("redirect_uri must use https:// or loopback http://".to_string());
    };

    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err("redirect_uri is missing host authority".to_string());
    }

    let host = parse_host_and_optional_port(authority)?;
    if is_https {
        if !is_valid_https_host(host) {
            return Err(format!("invalid https host in redirect_uri: {host}"));
        }
    } else if !is_loopback_host(host) {
        return Err(
            "plain http:// redirect_uri is only permitted for localhost, 127.0.0.1, or [::1]"
                .to_string(),
        );
    }

    Ok(uri.to_string())
}

fn parse_host_and_optional_port(authority: &str) -> Result<&str, String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("unclosed IPv6 bracket in redirect_uri".to_string());
        };
        let bracketed_host = &authority[..=close_idx + 1];
        let rest = &after_open[close_idx + 1..];
        if !rest.is_empty() {
            let port_str = rest
                .strip_prefix(':')
                .ok_or_else(|| "invalid port separator after IPv6 host".to_string())?;
            validate_port(port_str)?;
        }
        return Ok(bracketed_host);
    }

    if let Some((host, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err("unbracketed IPv6 or extra colon in host".to_string());
        }
        validate_port(port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn validate_port(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port in redirect_uri".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "port out of range in redirect_uri".to_string())?;
    if port == 0 {
        return Err("port 0 is invalid in redirect_uri".to_string());
    }
    Ok(port)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn is_valid_https_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn decode_percent_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let byte = u8::from_str_radix(hex_str, 16).ok()?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Validates relative post-login `next` redirect targets, failing safely to `"/settings"`.
pub fn validate_safe_next_redirect(next: Option<&str>) -> String {
    let Some(raw) = next else {
        return "/settings".to_string();
    };
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 || s.chars().any(|c| c.is_control() || c == '\\') {
        return "/settings".to_string();
    }
    let path_only = s.split('?').next().unwrap_or("");
    let Some(decoded_path) = decode_percent_strict(path_only) else {
        return "/settings".to_string();
    };
    for candidate in [path_only, decoded_path.as_str()] {
        if !candidate.starts_with('/')
            || candidate.starts_with("//")
            || candidate.contains("..")
            || candidate.contains("://")
            || candidate
                .chars()
                .any(|c| c.is_control() || matches!(c, '\\' | '@' | '#'))
        {
            return "/settings".to_string();
        }
    }
    let is_login_route =
        decoded_path == "/settings/login" || decoded_path.starts_with("/settings/login/");
    let allowed = !is_login_route
        && (decoded_path == "/settings"
            || decoded_path.starts_with("/settings/")
            || decoded_path == "/oauth/authorize");
    if allowed {
        s.to_string()
    } else {
        "/settings".to_string()
    }
}

/// Signs an OAuth consent CSRF token bound to client, redirect URI, PKCE challenge, owner subject, scope, resource, state, and session epoch.
#[allow(clippy::too_many_arguments)]
pub fn sign_consent_csrf(
    key: &[u8; 32],
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    subject: &str,
    scope: &str,
    resource: &str,
    state_param: &str,
    session_epoch: u64,
    now_ms: i64,
) -> String {
    let expires_ms = now_ms + CONSENT_CSRF_TTL_MS;
    let nonce = hex::encode(Uuid::new_v4().as_bytes());
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts 32 bytes");
    update_csrf_mac(
        &mut mac,
        client_id,
        redirect_uri,
        code_challenge,
        subject,
        scope,
        resource,
        state_param,
        session_epoch,
        expires_ms,
        &nonce,
    );
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("{expires_ms}.{nonce}.{sig_hex}")
}

/// Verifies a bound OAuth consent CSRF token in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_consent_csrf(
    key: &[u8; 32],
    token: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    subject: &str,
    scope: &str,
    resource: &str,
    state_param: &str,
    session_epoch: u64,
    now_ms: i64,
) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(expires_ms) = parts[0].parse::<i64>() else {
        return false;
    };
    if now_ms > expires_ms {
        return false;
    }
    let nonce = parts[1];
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(parts[2]) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    update_csrf_mac(
        &mut mac,
        client_id,
        redirect_uri,
        code_challenge,
        subject,
        scope,
        resource,
        state_param,
        session_epoch,
        expires_ms,
        nonce,
    );
    mac.verify_slice(&sig_bytes).is_ok()
}

#[allow(clippy::too_many_arguments)]
fn update_csrf_mac(
    mac: &mut HmacSha256,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    subject: &str,
    scope: &str,
    resource: &str,
    state_param: &str,
    session_epoch: u64,
    expires_ms: i64,
    nonce: &str,
) {
    let epoch_str = session_epoch.to_string();
    let expires_str = expires_ms.to_string();
    for part in [
        "gramcp-oauth-consent-csrf-v2",
        client_id,
        redirect_uri,
        code_challenge,
        subject,
        scope,
        resource,
        state_param,
        epoch_str.as_str(),
        expires_str.as_str(),
        nonce,
    ] {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        mac.update(&len.to_be_bytes());
        mac.update(part.as_bytes());
    }
}

/// Percent-encodes a string per RFC 3986 unreserved characters.
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Escapes untrusted text for safe HTML interpolation.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_csrf_binds_scope_and_resource_with_length_prefixing() {
        let key = [42u8; 32];
        let now = 1_700_000_000_000i64;
        let tok = sign_consent_csrf(
            &key,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools account:work",
            "https://mcp.example.com/mcp/work",
            "st1",
            7,
            now,
        );

        assert!(verify_consent_csrf(
            &key,
            &tok,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools account:work",
            "https://mcp.example.com/mcp/work",
            "st1",
            7,
            now + 1000,
        ));

        // Scope tampering must fail.
        assert!(!verify_consent_csrf(
            &key,
            &tok,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools",
            "https://mcp.example.com/mcp/work",
            "st1",
            7,
            now + 1000,
        ));

        // Resource tampering must fail.
        assert!(!verify_consent_csrf(
            &key,
            &tok,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools account:work",
            "https://mcp.example.com/mcp/personal",
            "st1",
            7,
            now + 1000,
        ));

        // State and session epoch tampering must fail.
        assert!(!verify_consent_csrf(
            &key,
            &tok,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools account:work",
            "https://mcp.example.com/mcp/work",
            "st2",
            7,
            now + 1000,
        ));
        assert!(!verify_consent_csrf(
            &key,
            &tok,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "mcp:tools account:work",
            "https://mcp.example.com/mcp/work",
            "st1",
            8,
            now + 1000,
        ));

        // Newline delimiter-collision boundary check.
        let tok2 = sign_consent_csrf(
            &key,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "a\nb",
            "c",
            "s",
            1,
            now,
        );
        assert!(!verify_consent_csrf(
            &key,
            &tok2,
            "client-1",
            "https://claude.ai/api/mcp/auth_callback",
            "challenge-abc",
            "admin",
            "a",
            "b\nc",
            "s",
            1,
            now + 100,
        ));
    }

    #[test]
    fn validate_safe_next_redirect_rejects_login_routes_and_allows_oauth_query_at() {
        for login_target in [
            "/settings/login",
            "/settings/login/",
            "/settings/login?next=/settings/tools",
            "/settings/login?foo=1&bar=2",
            "/settings/%6cogin",
            "/settings/%6cogin?next=/settings",
        ] {
            assert_eq!(
                validate_safe_next_redirect(Some(login_target)),
                "/settings",
                "login target {login_target} must collapse to /settings"
            );
        }

        assert_eq!(
            validate_safe_next_redirect(Some("/settings/tools?account=work")),
            "/settings/tools?account=work"
        );
        assert_eq!(
            validate_safe_next_redirect(Some(
                "/oauth/authorize?client_id=1&state=user@example.com"
            )),
            "/oauth/authorize?client_id=1&state=user@example.com"
        );
    }
}
