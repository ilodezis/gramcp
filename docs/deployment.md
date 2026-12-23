# Deployment

gramcp speaks MCP over `stdio` or Streamable HTTP. Over HTTP there are two separate doors: `/mcp` for MCP clients, and the pages a person logs in to (`/settings` and the OAuth consent page at `/oauth/authorize`). Each setup below guards them differently.

| Setup | Typical client | What guards `/mcp` | What guards `/settings` and consent |
| --- | --- | --- | --- |
| [1. Local stdio](#1-local-stdio) | Claude Desktop, Claude Code, Cursor, Zed on the same machine | No listener; the client starts the process | Not served |
| [2. HTTP with a bearer token](#2-http-with-a-bearer-token) | Scripts, agents on your LAN or tailnet | `bearer_token` (32+ characters) | Optional: any adapter below |
| [3. Built-in OAuth 2.1](#3-built-in-oauth-21-claudeai-custom-connector) | Claude.ai custom connector | OAuth 2.1, PKCE `S256`, dynamic client registration | Admin password (Argon2id hash) |
| [4. OAuth with Cloudflare Access on the login pages](#4-oauth-with-cloudflare-access-on-the-login-pages) | Claude.ai custom connector | OAuth 2.1 | Your SSO through Cloudflare Access; gramcp verifies the Access JWT |
| [5. Behind a Cloudflare MCP server portal](#5-behind-a-cloudflare-mcp-server-portal) | Any client that connects to the portal | `bearer_token` sent by the portal | Cloudflare Access (portal login) |

Tailscale Serve, Authelia, or Authentik can also log people in to `/settings`: set `trusted_proxy_header` + `trusted_proxy_users`, and gramcp accepts that header only on a loopback socket.

Over HTTP, startup refuses to continue unless at least one of these is configured: a root `bearer_token`, a per-account `bearer_token`, or `[oauth].enabled = true`. Enabling OAuth also requires `oauth.issuer` and at least one `[settings_auth]` adapter, because the consent screen needs someone to log in.

## 1. Local stdio

The default. Your client launches `gramcp serve --stdio` and talks to it over pipes, so nothing listens on the network and the web panel is not served. Manage chats with the CLI (`chats allow`, `chats block`, `chats pause`). Setup is in the [README quickstart](../README.md#quickstart) or [agent-install.md](agent-install.md).

## 2. HTTP with a bearer token

```toml
transport = "http"
http_bind = "127.0.0.1:8020"
bearer_token = "output of: openssl rand -hex 32"
```

Clients send `Authorization: Bearer <token>` to `/mcp`. A per-account `[accounts.<alias>].bearer_token` works only on `/mcp/<alias>`, which gives a script a key to one account and nothing else. Keep the bind on loopback or a private interface; for anything public, put TLS in front (Caddy, Tailscale Serve, Cloudflare Tunnel) or use one of the setups below.

## 3. Built-in OAuth 2.1 (Claude.ai custom connector)

Run gramcp on loopback and put a TLS reverse proxy in front of it (Caddy, Nginx, Tailscale Serve, Cloudflare Tunnel all work).

```toml
transport = "http"
http_bind = "127.0.0.1:8020"
allowed_hosts = ["mcp.example.com"]

[settings_auth]
admin_password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."
cookie_secret = "output of: openssl rand -hex 32"

[oauth]
enabled = true
issuer = "https://mcp.example.com"
```

Then add `https://mcp.example.com/mcp` as a custom connector in Claude.ai. The client registers itself (RFC 7591), you log in on the consent page, and approve. Per-account endpoints work the same way: `https://mcp.example.com/mcp/work` gives a connector that can only touch the `work` account.

`admin_password_hash` takes an Argon2id PHC string from any standard tool (for example `argon2` from your package manager). Plaintext `admin_password` works too, but then the password sits in the config file as is; prefer the hash.

A few details that bite people behind proxies:

- `allowed_hosts` must list the public hostname, or the DNS-rebinding guard answers `403`. The `oauth.issuer` authority is added automatically.
- If password login goes through a proxy or Docker's port forwarding, set `settings_auth.trusted_proxy_cidrs` to the proxy's address and make the proxy overwrite `X-Forwarded-For`. Without that, every visitor shares one lockout bucket, and five wrong passwords lock everyone out. `serve` and `doctor` print a warning about this.
- `/upload/*` must reach gramcp without a login page in front, and the proxy must accept bodies up to `media_max_bytes` (nginx needs `client_max_body_size`). The URL itself is the credential, so keep these paths out of access logs you share.
- `CF-Connecting-IP` is ignored unless the upstream hop is inside `settings_auth.cf_connecting_ip_trusted_cidrs`.
- A wildcard bind (`0.0.0.0`) with neither `allowed_hosts` nor `oauth.issuer` turns Host validation off, so startup refuses that combination when trusted proxy headers are enabled.

## 4. OAuth with Cloudflare Access on the login pages

Same as setup 3, but the person approving a connector logs in with your identity provider instead of a gramcp password. Cloudflare Access sits in front of the human pages only; the machine endpoints stay reachable for the connector, and gramcp's own OAuth keeps guarding `/mcp`.

1. Proxy the hostname through Cloudflare (orange cloud, or a Cloudflare Tunnel to `127.0.0.1:8020`).
2. Create a self-hosted Access application with two paths: `mcp.example.com/settings` and `mcp.example.com/oauth/authorize`. A path also covers everything under it. Add an Allow policy for your account or team.
3. Copy the application's audience (AUD) tag and point gramcp at it:

```toml
[settings_auth]
cf_team_domain = "yourteam.cloudflareaccess.com"
cf_aud = "the AUD tag of that Access application"
cf_emails = ["you@example.com"]   # optional extra check on the email claim
cookie_secret = "output of: openssl rand -hex 32"

[oauth]
enabled = true
issuer = "https://mcp.example.com"
```

gramcp reads the `Cf-Access-Jwt-Assertion` header that Access adds, checks the RS256 signature against your team's JWKS, the issuer, the audience, and the expiry, and only then shows the panel or the consent page. A request that reaches the origin without a valid JWT gets `401`, so traffic that slips past Access (a missing path, a direct hit on the origin) is still refused.

Leave `/mcp`, `/upload/*`, `/.well-known/*`, `/oauth/register`, `/oauth/token`, and `/oauth/revoke` outside the Access application. Claude.ai calls them from its servers and cannot complete an Access login. They don't need it: `/mcp` requires a gramcp OAuth token or bearer token, `/upload/*` only accepts links minted through `/mcp`, and the OAuth endpoints only hand out tokens after a consent that went through Access.

## 5. Behind a Cloudflare MCP server portal

A [Cloudflare MCP server portal](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/) puts several MCP servers behind one URL. People log in to the portal through Cloudflare Access, the portal applies your Access policies and its own tool allowlist, and it calls gramcp server to server.

1. Run gramcp over HTTP with a bearer token (setup 2) on a hostname Cloudflare can reach: a proxied public hostname, or a private one through Cloudflare Tunnel with Gateway routing.
2. In Zero Trust → Access controls → MCP Portals → MCP servers, add `https://mcp.example.com/mcp` and configure bearer authentication with the gramcp token. Through the API that is `"auth_type": "bearer"` with the token as `auth_credentials`.
3. If gramcp's own hostname is also behind an Access application, use the custom-headers form of `auth_credentials` and send `Authorization: Bearer <gramcp token>` together with an Access service token (`CF-Access-Client-Id`, `CF-Access-Client-Secret`).
4. Add the server to a portal and connect your client to the portal URL.

Things to know before you rely on it:

- Cloudflare's docs warn that a user blocked in the portal can still call a server directly by its URL. gramcp's bearer token is what stops that, so keep it set and secret even though the portal handles user login.
- With bearer authentication every portal user reaches gramcp with the same key. The audit log records the call, not which portal user made it.
- The portal's tool switches are a second filter on top of gramcp's. `hard_ceiling` in gramcp's config stays the limit nobody can raise from the portal or the panel.
- The portal times out upstream tool calls after 60 seconds. Large media downloads through `get_media` can hit that.
- The portal prefixes tool names with the server ID: with the ID `telegram`, clients see `telegram_read_messages` instead of `read_messages`.

## Docker

Each release publishes a multi-arch image (`linux/amd64`, `linux/arm64`) to `ghcr.io/ilodezis/gramcp`, tagged with the version (`0.1.0`), the minor line (`0.1`), and `latest`. The multi-stage [Dockerfile](../Dockerfile) it is built from builds the web panel and the binary, then runs as `nonroot` (UID `65532`) on `gcr.io/distroless/cc-debian12`. Inside the image, `GRAMCP_TRANSPORT=http` and `GRAMCP_HTTP_BIND=0.0.0.0:8020`, so plain `serve` starts HTTP. `login`, `doctor`, `chats`, and `serve --stdio` work without HTTP credentials.

The examples use a locally built image; to use the published one, replace `gramcp:local` with `ghcr.io/ilodezis/gramcp:0.1.0` (or `:latest`).

```bash
docker build -t gramcp:local .

# One-time Telegram login, stored in the volume as /data/session.db
docker run --rm -it \
  -v gramcp-data:/data \
  -e TELEGRAM_API_ID=123456 \
  -e TELEGRAM_API_HASH=your_api_hash \
  gramcp:local login

# HTTP with a static bearer token
docker run --rm -p 127.0.0.1:8020:8020 \
  -v gramcp-data:/data \
  -e GRAMCP_BEARER_TOKEN="$(openssl rand -hex 32)" \
  -e TELEGRAM_API_ID=123456 \
  -e TELEGRAM_API_HASH=your_api_hash \
  gramcp:local

# stdio, for a local client that launches containers
docker run --rm -i \
  -v gramcp-data:/data \
  -e TELEGRAM_API_ID=123456 \
  -e TELEGRAM_API_HASH=your_api_hash \
  gramcp:local serve --stdio
```

### docker compose

[`docker-compose.yml`](../docker-compose.yml) reads its settings from `.env` (template: [`.env.example`](../.env.example)). It publishes the port on loopback only, mounts the root filesystem read-only, drops all capabilities, and caps memory at 400 MB.

It bind-mounts `./data`, so create the directory and hand it to the container user first:

```bash
mkdir -p data/outbox && sudo chown -R 65532:65532 data
docker compose up -d --build
```

gramcp enforces `0700` on its data directory and `0600` on `state.db`, the session files, and their `-wal`/`-shm` siblings. It cannot do that on a directory it does not own.

### deploy.sh

[`deploy.sh`](../deploy.sh) is a small pull-and-restart script for a server that tracks `main`: it resets the checkout to `origin/main`, rebuilds with compose, polls `/healthz` for 60 seconds, and rolls back to the previous commit if the check never passes. Read it before using it; `git reset --hard` discards local edits in that checkout.

## Health checks

`GET /healthz` checks that SQLite is readable and that every account's MTProto connection is alive. It returns `200 {"status":"ok"}` or `503` with `{"status":"unhealthy", ...}`. It needs no authentication, reveals nothing beyond that, and is rate-limited per second.
