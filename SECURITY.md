# Security policy

gramcp holds a live Telegram session and gives an AI agent access to it, so bugs in its policy layer are treated as security bugs.

## Reporting

Please don't open a public issue. Use **Report a vulnerability** on the repository's [Security tab](https://github.com/ilodezis/gramcp/security/advisories/new), which opens a private advisory only the maintainer can see.

A useful report includes:

1. The component or check involved (for example `src/security/policy.rs`, `src/oauth/`, a specific tool handler).
2. Steps to reproduce, or better, a failing test against `MockBackend`.
3. What you expected (a `SecurityReason` code, an HTTP status) and what happened instead.

You'll get an acknowledgement within 7 days. Fixes for confirmed issues ship as a patch release with a published advisory, credited to you unless you'd rather not be named.

## In scope

Anything that lets a caller do more than the configuration allows:

- Running a tool outside `enabled_tools ∩ hard_ceiling`, or sending while `sending_paused` is on.
- Reading a blacklisted chat, directly or through forwards, replies, search, or any list.
- Sending to a destination outside `send_whitelist` in strict mode, or past a `username_mismatch`.
- Reaching one account's data or tools through another account's endpoint, alias, or token.
- Reading or writing files outside `outbox_dir` / `inbox_dir`.
- Deleting messages outside the `safe_delete_only` window.
- Bypassing authentication on `/mcp`, `/settings`, or `/oauth`; OAuth flaws (PKCE, redirect URIs, code or refresh token reuse); CSRF; Host header and DNS rebinding issues.
- A mutating call running without its audit record.

## Out of scope

- A model being persuaded to write something misleading in a chat it's allowed to use. gramcp limits what the agent can do, not what it says.
- Telegram restricting an account for automated behavior.
- Weaknesses that need an attacker who already controls the host, the config file, or the data directory.
- Findings in dependencies with no exploitable path through gramcp; report those upstream.

## Supported versions

Only the latest release gets fixes while gramcp is below 1.0.

The design behind these checks is described in [docs/security-model.md](docs/security-model.md).
