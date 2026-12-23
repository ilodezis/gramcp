# Configuration

Reference for multi-account setups, transports, authentication, and the `/settings` panel. Every option lives in `config.toml` (see [`config.example.toml`](../config.example.toml) for the annotated template) and most have a `GRAMCP_*` environment override.

## Multiple accounts

A single `gramcp` instance can manage multiple Telegram sessions with isolated policies, rate limits, whitelists, blacklists, audit logs, and MTProto session files.

### Defining accounts

Define `[accounts.<alias>]` blocks in `config.toml` and set `default_account` (`GRAMCP_DEFAULT_ACCOUNT`) when configuring multiple accounts without an alias named `default`:

```toml
default_account = "personal"

[accounts.personal]
label = "Personal"

[accounts.work]
label = "Work"
hard_ceiling = ["read", "organize", "send"]
whitelist_mode = "strict"
outbox_dir = "data/outbox/work"

[accounts.work.rate_limit]
global_per_hour = 30
per_chat_per_hour = 10

[accounts.work.signature]
enabled = true
text = "\n\n— Sent by AI (Work)"
opt_out_token = "[nosig]"
collapse_label = "[via AI]"
```

- **Auto-derived session DBs**: When `session_db_path` is omitted for `[accounts.<alias>]`, `gramcp` derives `<session_dir>/session_<alias>.db` (for example `data/session_personal.db` and `data/session_work.db`) and enforces `0600` Unix permissions. Duplicate `session_db_path` targets across accounts fail closed at startup.
- **Per-account policy overrides**: Each entry can override `label`, `bearer_token`, `api_id`, `api_hash`, `session_db_path`, `hard_ceiling`, `whitelist_mode`, `outbox_dir`, `inbox_dir`, `media_max_bytes`, `in_memory_media_max_bytes`, `safe_delete_only`, `safe_delete_window_mins`, `max_schedule_horizon_days`, `rate_limit`, and `signature`. A per-account `bearer_token` (`>= 32` chars) grants access only to its own `/mcp/<alias>` endpoint and returns `401` on `/mcp` or other accounts.
- **Isolated SQLite state**: All mutable state in `state.db` (enabled tools, `send_whitelist`, `read_blacklist`, `sending_paused`, rate-limit buckets, sent message history, runtime signature, and `audit_log`) is partitioned by account alias.

### Choosing an account per call

When multiple accounts are configured, every unpinned tool except `list_accounts` accepts an optional `account` string parameter (`null` or omitted routes to `default_account`; any unknown alias fails closed with `invalid_input` rather than falling back). Call `list_accounts` (`read` tier) to inspect configured aliases, display labels, active `hard_ceiling`, `sending_paused` state, and connection status.

Account selection is intentionally stateless per call rather than stateful via a `switch_account` tool: stateful switching breaks under parallel tool calls and creates a cross-account privilege-escalation path where prompt injection inside one account's messages could redirect subsequent calls to another account.

### Pinned endpoints: `/mcp/<alias>`

In Streamable HTTP mode, `/mcp` routes calls dynamically across all configured accounts using the `account` parameter, while `/mcp/<alias>` pins a connector to one account:

- `/mcp/<alias>` omits the `account` parameter from exposed tool schemas, returns only that account from `list_accounts`, and rejects calls passing a different `account` alias with `invalid_input`.
- When `[oauth].enabled = true`, `GET /.well-known/oauth-protected-resource/mcp/<alias>` publishes per-account OAuth 2.1 resource metadata (`404` on unknown aliases), `/mcp/<alias>` emits path-aware `WWW-Authenticate` `resource_metadata` URLs, and tokens scoped with `account:<alias>` (or RFC 8707 `resource`) are restricted exclusively to `/mcp/<alias>` (`403 insufficient_scope` on `/mcp` or other aliases).
- Unconfigured `/mcp/<unknown>` paths fail closed with HTTP `404` after authentication and host checks.

### Adding accounts from the web panel, and `--account` on the CLI

The embedded `/settings` WebUI provides a per-account selector so enabled tools, chat whitelists/blacklists, the sending kill-switch, outgoing signature, and audit logs can be inspected and edited independently per account.

Administrators can also add or re-authenticate Telegram accounts live from `/settings` (`src/settings/qr_login.rs`) without restarting `gramcp`:

- **SQLite persistence & hot-swap**: Dynamic aliases persist in the `dynamic_accounts` table in `state.db` and load immediately into `AccountRegistry`, `/mcp` (`account` parameter), dynamic `/mcp/<alias>` endpoints, `telegram://accounts` / `telegram://account/<alias>/...` resources, and OAuth 2.1 `account:<alias>` scopes/discovery.
- **Fail-closed inheritance**: Dynamic accounts strictly inherit the root `hard_ceiling`, `outbox_dir`, `inbox_dir`, `media_max_bytes`, `in_memory_media_max_bytes`, `whitelist_mode`, `safe_delete_only`, `rate_limit`, `signature`, and Telegram API credentials, and always derive `session_<alias>.db` server-side inside the root session directory (HTTP requests can never supply session paths or override ceilings). Static `[accounts.<alias>]` TOML entries always take precedence over `dynamic_accounts` and cannot be deleted via HTTP.
- **Clean removal**: Removing a dynamic account (`DELETE /settings/api/accounts/{alias}`) disconnects its MTProto sender pool, removes it from `AccountRegistry` and `dynamic_accounts`, and deletes its `session_<alias>.db` (`-wal`/`-shm`) files.

The CLI `login`, `doctor`, and `chats` subcommands accept a global `--account <alias>` flag:

```bash
gramcp --config config.local.toml --account work login
gramcp --config config.local.toml --account work doctor
gramcp --config config.local.toml --account work chats allow 12345 --username @colleague --label "Colleague"
```

When `--account` is omitted and multiple accounts are configured, `doctor` checks all accounts and reports per-account status (`doctor[<alias>]: ...`). `serve` always loads and exposes all configured accounts; passing `--account` to `serve` fails closed.

## Transports

Which transport and auth adapter to use for which setup is covered in [deployment.md](deployment.md). This section lists what each transport enforces.

### stdio

Run `gramcp serve --stdio` for local desktop MCP clients. Structured diagnostics write to `stderr` so `stdout` carries only JSON-RPC frames.

### Streamable HTTP and `allowed_hosts`

`gramcp serve --http 127.0.0.1:8020` (or `0.0.0.0:8020` in containers) exposes `/mcp`, per-account `/mcp/<alias>` endpoints, `/healthz`, `/upload/<token>/<file name>` for links from `create_upload_link`, optional `/settings*`, and optional OAuth 2.1 endpoints (`/.well-known/*`, `/oauth/*`).

Startup fails closed unless at least one of root `bearer_token` (`>= 32` chars), a per-account `[accounts.<alias>].bearer_token` (`>= 32` chars), or `oauth.enabled = true` is configured, and when `oauth.enabled = true` both `oauth.issuer` and at least one `[settings_auth]` adapter are mandatory. On `/mcp` and `/mcp/<alias>`, unauthenticated requests return `401` (advertising path-aware `WWW-Authenticate: Bearer resource_metadata="..."` when OAuth is enabled), reject JSON-RPC batch arrays, cap bodies at 8 MiB (`413`), and enforce a strict method/notification allowlist. `/healthz` checks both SQLite readability and every account backend's MTProto liveness, returning `200 {"status":"ok"}` or `503 Service Unavailable` (`{"status":"unhealthy", ...}`) if SQLite fails or any backend is unhealthy.

On loopback binds (`127.0.0.1:8020`)—and on wildcard binds (`0.0.0.0:*` / `[::]:*`) whenever `allowed_hosts` or `oauth.issuer` is configured—DNS-rebinding `Host` protection stays active: list your reverse-proxy hostnames in `allowed_hosts` (`GRAMCP_ALLOWED_HOSTS`) so legitimate proxy traffic passes while spoofed `Host` headers return `403`. When `oauth.enabled = true`, the authority from `oauth.issuer` is automatically added to `allowed_hosts`. Because a wildcard bind with neither configured turns `Host` validation off for `/settings*` as well, startup fails closed when `settings_auth.trusted_proxy_header` (with `trusted_proxy_users`) is combined with such a bind: set `allowed_hosts` (or enable OAuth with an `issuer`) in that case.

### `public_url`

`create_upload_link` returns an absolute URL, so gramcp has to know the address clients reach it at. It uses `public_url` (`GRAMCP_PUBLIC_URL`, for example `https://mcp.example.com`), then `oauth.issuer` when OAuth is enabled, then the bind address when that is a loopback one. The request's `Host` header is never used. If none of these apply, the tool answers `invalid_input`. The value must be an `https://` origin without a trailing slash; `http://` is accepted for loopback only.

## The `/settings` panel

The embedded `/settings` UI (`assets/settings/`, served by `src/settings/`) provides English/Russian controls for tool toggles, presets, chat whitelists/blacklists, the emergency kill-switch, audit logs, **runtime outgoing signature configuration** (`PUT /settings/api/signature` updates `enabled`, `text`, `opt_out_token`, and `collapse_label` in SQLite immediately across `tools/list`, outgoing messages/stories, and read collapse), and **OAuth 2.1 client management / revocation** (`POST /settings/api/oauth/clients/{client_id}/revoke` per client and `POST /settings/api/oauth/revoke-all` globally).

- `/settings*` returns `404` fail-closed when no adapter is configured in `[settings_auth]`.
- Any request carrying a root or per-account static MCP `bearer_token` or an OAuth access token in any `Authorization` header is rejected on `/settings*` with HTTP `403`.
- Session cookies use `Path=/; HttpOnly; SameSite=Strict` and add `; Secure` when `oauth.issuer` uses `https://` or when a trusted proxy sends `X-Forwarded-Proto: https`. Configure `settings_auth.trusted_proxy_cidrs` (`GRAMCP_TRUSTED_PROXY_CIDRS`, empty by default) for reverse-proxy IP/CIDR allowlisting (e.g. `["127.0.0.1/32"]` or Docker `["172.16.0.0/12"]`); password-only loopback does not trust `X-Forwarded-For` unless `trusted_proxy_cidrs` is set. When password login is served through a reverse proxy or Docker's port proxy, list the proxy network in `trusted_proxy_cidrs` and make the proxy overwrite forwarding headers: otherwise every client shares one lockout bucket and five failed logins lock everyone out (`serve` and `doctor` warn about this). `CF-Connecting-IP` is ignored unless the upstream hop is inside `settings_auth.cf_connecting_ip_trusted_cidrs` (`GRAMCP_CF_CONNECTING_IP_TRUSTED_CIDRS`, empty by default). Password attempts longer than 1024 bytes are rejected without counting toward the lockout, and a full lockout table evicts the least-recently-seen idle entry instead of refusing new clients.
- Login redirects (`?next=...` / `redirect_to`) accept only relative `/settings...` or `/oauth/authorize` targets.
