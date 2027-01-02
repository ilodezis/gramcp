# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2027-01-02

- Added `create_upload_link`: a remote client gets a short-lived URL, uploads files with one `curl` command, and passes the returned `file_path` to `send_media`. No SSH access to the server is needed. HTTP transport only. If you saved your own tool selection in `/settings`, switch the new tool on there.
- Added `public_url` (`GRAMCP_PUBLIC_URL`) for servers that are behind a proxy and do not use OAuth.
- Set an explicit local image tag (`gramcp:local`) in `docker-compose.yml`.
- Updated dependencies, including `serde_json` 1.0.157, which fixes [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html).

## [0.2.0] - 2026-11-30

- Added per-account runtime `whitelist_mode` (`strict` / `off`) switching in `/settings` (`POST` and `DELETE /settings/api/whitelist-mode`), working for both static config accounts and dynamically added QR accounts with SQLite persistence, fail-closed audit logging, and immediate effect without restart.
- Fixed trailing opt-out tokens (such as `[nosig]`) leaking verbatim into outgoing Telegram messages when `signature.enabled = false`, and removed hardcoded `[nosig]` hints from tool parameter schemas.
- Added automatic Official MCP Registry publishing (`mcp-publisher` via GitHub Actions OIDC) to the release workflow.

## [0.1.1] - 2026-11-30

- Added model-facing usage guidance (`When to use`, `Side effects`, and workflow hints) for all 68 catalog tools to improve tool selection accuracy across MCP clients.
- Fixed `server.json` OCI `packageArguments` (`serve` and `--stdio` as required positional arguments plus `GRAMCP_TRANSPORT=stdio`) for Official MCP Registry and directory auto-runners.
- Added English and Russian documentation site published via GitHub Pages (`https://ilodezis.github.io/gramcp/`) and a factual Telegram MCP server comparison (`docs/comparison.md`).

## [0.1.0] - 2026-11-27

First public release.

- 68 Telegram tools across 13 domains and 7 risk tiers, over MCP stdio and Streamable HTTP.
- Policy engine: `hard_ceiling`, send whitelist with username pinning, read blacklist, kill switch, persistent rate limits, file sandbox, safe deletes, audit log written before every mutating call.
- `[external data]` framing for everything read from Telegram.
- Multiple accounts with isolated state, per-call `account` routing, and pinned `/mcp/<alias>` endpoints.
- Built-in OAuth 2.1 authorization server for remote clients.
- `/settings` web panel (English and Russian) with password, Cloudflare Access, and trusted-proxy authentication.
- CLI: `serve`, `login` (QR or phone with 2FA), `doctor`, `chats`.
- Docker image on distroless, running as non-root, published to `ghcr.io/ilodezis/gramcp` for `linux/amd64` and `linux/arm64`.
- Prebuilt binaries with the web panel built in for Linux (x86_64, arm64), macOS (Apple Silicon, Intel), and Windows (x86_64), with `SHA256SUMS` and build provenance attestations.

[0.3.0]: https://github.com/ilodezis/gramcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ilodezis/gramcp/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/ilodezis/gramcp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ilodezis/gramcp/releases/tag/v0.1.0
