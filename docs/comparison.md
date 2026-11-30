# Comparing Telegram MCP servers

There are several open-source Telegram MCP servers built on MTProto, and they optimize for different tradeoffs. This page compares `gramcp` against other actively maintained projects so you can pick the one that fits your threat model and runtime.

## Where gramcp sits

Most Telegram MCP servers treat the LLM as a trusted operator and focus on API breadth, setup convenience, or hosted multi-user access. Some add allowlists, content sanitization, or human-approval bots.

`gramcp` optimizes for one specific failure mode: **your AI agent reads a hostile message in a group chat, gets prompt-injected, and tries to abuse its Telegram tools**. The goal is a deterministic blast-radius ceiling enforced in Rust before any MTProto call leaves the process.

## Side-by-side comparison

Snapshot based on public repositories and documentation as of November 2026:

| Project | Runtime & MTProto | Deployment model | Security controls | Tradeoffs vs `gramcp` |
| --- | --- | --- | --- | --- |
| **`gramcp`** (`ilodezis/gramcp`) | Rust (`grammers`), single binary or distroless OCI image | Self-hosted (`stdio`, Streamable HTTP, built-in OAuth 2.1, embedded EN/RU `/settings` panel with hot QR account login & token budget) | Immutable `hard_ceiling`, strict `send_whitelist` + `@username -> peer_id` pinning, structural `read_blacklist`, SQLite message-counting rate limits, pre-execution fail-closed audit log, `[external data]` tagging, kill switch, stateless multi-account + pinned `/mcp/<alias>` | 68 tools (narrower than full-TL wrappers); opinionated defaults require explicitly whitelisting send destinations before the agent can write anywhere |
| **`chigwell/telegram-mcp`** | Python (`Telethon`) | Local / self-hosted | Chat allowlist, blocklist, text sanitization, deletion logging | Largest community and Python ecosystem; no immutable startup tier ceiling, no `@username -> peer_id` pinning, no built-in OAuth 2.1 connector or isolated multi-account `/mcp/<alias>` |
| **`chaindead/telegram-mcp`** | Go (`gotd`) | Local binary | Basic dialog, message, and draft operations | Compact single Go binary; smaller tool catalog, no prompt-injection policy engine, audit log, or OAuth 2.1 web panel |
| **`mcp-telegram/mcp-telegram`** | TypeScript (`GramJS`) | Hosted SaaS or self-hosted (`npx` / Docker), OAuth 2.1 | Standard OAuth / session access | 182 tools and hosted onboarding convenience; not designed around fail-closed blast-radius limits or structural read blacklisting |
| **`KiaroSama/Telegram-mcp`** | Rust (`grammers`) | Local / multi-account | Telegram approval-bot safeguards | Broadest Rust MTProto coverage (391 tools, secret chats, Mini Apps), GPL-3.0; relies on interactive approval bot flow instead of a deterministic config ceiling + OAuth 2.1 web panel |
| **`tolboy/telegram-mcp-tdlib`** | Kotlin / JVM (`TDLib`) | Local / self-hosted | Read-only default, human approval for destructive actions | Backed by official TDLib with strong safe defaults; heavier JVM + native TDLib footprint and no built-in OAuth 2.1 remote connector |
| **`AiReformator/postun`** | TypeScript (Cloudflare Workers) | Hosted / Cloudflare Workers, OAuth | Strictly read-only, per-client read scopes, revocable grants | Great fit if you never want an agent to write or organize anything; cannot draft, send, or manage folders |

## When to pick something else

- **You want maximum raw MTProto coverage** (secret chats, Mini Apps, 300+ methods): look at `KiaroSama/Telegram-mcp` or `mcp-telegram/mcp-telegram`.
- **You want a strictly read-only hosted connector** with zero write surface: look at `AiReformator/postun`.
- **You want a Telegram Bot API integration** (posting from a bot token to channels rather than acting as your personal account): use a Bot API MCP server instead of any MTProto userbot.

## When gramcp is the right fit

- You want your agent connected to your **personal Telegram account** (locally over `stdio` or remotely from Claude.ai via OAuth 2.1), including reading, triaging, drafting, and selective sending.
- You want hard guarantees enforced outside the LLM: a config ceiling the agent and web UI cannot raise, chats that disappear completely before serialization, destination pinning that catches reassigned `@usernames`, rate limits that survive restarts, and an audit trail written before every mutation.
- You prefer a **single self-hosted Rust binary** (or distroless container) with MIT licensing and no third-party hosted relay holding your Telegram session.
