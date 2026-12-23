# Tools

gramcp ships 69 tools in 13 domains. Each tool belongs to exactly one risk tier, and the tier decides whether the tool can run at all:

```
allowed = enabled_tools ∩ hard_ceiling
```

`enabled_tools` is what you switch on in `/settings` or with a preset; it lives in SQLite and can change at runtime. `hard_ceiling` is read from the config file at startup and cannot be widened from the web panel or by the agent. The default ceiling is `["read", "organize", "send"]`.

Tools marked **high risk** are excluded from the `daily` preset and get extra checks described in the table.

## Tiers

| Tier | Count | On by default | What it covers |
| --- | --- | --- | --- |
| `read` | 27 | all | Reading chats, messages, media, members, folders, stories, drafts |
| `organize` | 2 | all | Mute, pin, archive, folders |
| `send` | 16 | 14 | Anything that puts data in front of someone else |
| `moderate` | 6 | none | Contacts, topics, joining chats, chat settings, invite links |
| `destructive` | 11 | none | Deleting, banning, leaving, pressing bot buttons, ending sessions |
| `account` | 5 | none | Profile, privacy, sessions, Telegram Business |
| `money` | 2 | none | Telegram Stars and gifts |

Two `send` tools surprise people. `inline_query` sends your query text to the bot's owner, and `get_web_preview` makes Telegram's servers fetch a URL that can carry data in its path. Both move data off the account, so both obey the ceiling, the kill switch, and the audit log; `inline_query` also needs the bot in `send_whitelist`. `get_web_preview` is off by default.

## Presets

| Preset | Tools | Rule |
| --- | --- | --- |
| `core` | 16 | A fixed everyday set: read, search, send, react, mark as read |
| `read_only` | 27 | Every default-on `read` tool |
| `daily` | 43 | Default-on `read`, `organize`, and `send` tools, minus high-risk ones |
| `standard` | 43 | Every default-on tool |
| `admin` | 62 | Every tool in `read`, `organize`, `send`, `moderate`, `destructive` |
| `full` | 69 | Everything, still cut by `hard_ceiling` |

## Catalog

### read

| Domain | Tools |
| --- | --- |
| status and sessions | `status`, `list_accounts`, `get_updates` |
| chats and contacts | `list_chats`, `search_chats`, `get_chat_info`, `get_chat_members`, `get_contacts`, `get_user` |
| reading and media | `read_messages`, `search_messages`, `get_message_meta`, `get_media`, `transcribe_audio`, `translate_message` |
| sending and editing | `get_drafts` |
| bots and interactions | `get_reaction_catalog`, `get_poll`, `transform_message` |
| folders | `get_folders` |
| forums | `list_topics` |
| groups | `get_chat_admin` |
| stories | `get_stories` |
| stickers, boosts, calls | `get_stickers`, `get_boosts`, `get_group_call` |
| business | `get_business` |

### organize

`organize_chat`, `save_folder`

### send

`send_message`, `send_media`, `create_upload_link`, `send_structured`, `edit_message`, `forward_messages`, `send_typing`, `manage_draft`, `send_reaction`, `inline_query`, `inline_query_send`, `mark_as_read`, `pin_message`, `interact_story`

Off by default: `get_web_preview`, `publish_story` (high risk).

`create_upload_link` sends nothing. It gives a remote client a way to place a file into `outbox_dir` without shell access to the server:

```bash
curl -g -sS --fail-with-body -T 'report.pdf' 'https://mcp.example.com/upload/<token>/'
# {"file_path":"_uploads/4f…/report.pdf","files_left":9,"size_bytes":48211}
```

Pass `file_path` to `send_media` (or `publish_story`, `update_profile`, `edit_chat_settings`). A link takes up to 10 files of `media_max_bytes` each and expires after 15 minutes; uploaded files are deleted after 24 hours. The tool is offered over HTTP only: with stdio the client runs on the same machine and can use `outbox_dir` directly.

Every other `send` tool with a destination needs it in `send_whitelist` when `whitelist_mode = "strict"` (the default). A whitelisted entry can pin a `@username` to a peer ID; if the username later points somewhere else, the call fails with `username_mismatch`.

### moderate

`manage_contact`, `manage_topic`, `join_or_create_chat`, `edit_chat_settings`, `manage_invite_link`, `manage_fact_check`

### destructive

All high risk: `terminate_session`, `delete_messages`, `poll_action`, `press_button`, `delete_folder`, `delete_topic`, `leave_chat`, `moderate_member`, `report_content`, `delete_stories`, `delete_business_link`

Extra guards:

- `delete_messages` only deletes messages gramcp itself sent within the last 60 minutes while `safe_delete_only = true` (the default).
- `delete_stories` requires `confirm: true` in the call.
- `press_button` checks the submitted `callback_data` against the buttons actually on that message.

### account

`get_sessions`, `get_account_settings`, `update_profile` (high risk), `update_privacy` (high risk), `manage_business` (high risk)

### money

`get_stars`, `stars_action` (high risk). The `paid_reaction` action of `stars_action` spends Stars, so it also obeys the kill switch and the whitelist.

## Prompts

Four prompt templates are advertised to clients that support MCP prompts:

| Prompt | Uses | Does |
| --- | --- | --- |
| `unread_triage` | `list_chats`, `read_messages` | Ranks unread chats by urgency and proposes next steps, sending nothing |
| `chat_digest` | `get_chat_info`, `read_messages` | Summarizes recent messages, decisions, and open questions in one chat |
| `draft_reply` | `get_chat_info`, `read_messages` | Writes a reply and stops; it is told never to send without your confirmation |
| `search_brief` | `search_messages`, `read_messages` | Searches messages and summarizes the matches with references |

Each prompt carries the same `[external data]` warning as tool output.

## Resources

| URI | Returns |
| --- | --- |
| `telegram://status` | Account and connection status |
| `telegram://accounts` | Configured accounts (only the pinned one on `/mcp/<alias>`) |
| `telegram://dialogs` | Dialog list, blacklist applied |
| `telegram://chat/{chat_id}/recent` | Last 20 messages of a chat that is not blacklisted |
| `telegram://account/{alias}/dialogs`, `telegram://account/{alias}/chat/{chat_id}/recent` | The same for a named account; unpinned endpoints only |

## Refusals

When a policy check fails, the tool returns an MCP error result with a machine-readable code in `_meta.reason` and a readable message:

| Code | Meaning |
| --- | --- |
| `unknown_tool` | No such tool |
| `tool_disabled` | The tool is switched off for this account |
| `hard_ceiling_exceeded` | The tool's tier is above the startup ceiling |
| `read_blacklisted` | The chat, a forward source, or a sender is on the read blacklist |
| `not_whitelisted` | The destination is not in `send_whitelist` |
| `username_mismatch` | A pinned `@username` now resolves to a different peer |
| `destination_missing`, `destination_ambiguous` | The target could not be resolved to exactly one peer |
| `path_forbidden`, `file_not_found` | A media path is outside the sandbox or missing |
| `length_exceeded` | Text is over 4096 characters (1024 for captions) after formatting and signature |
| `rate_limit_exceeded` | The hourly global or per-chat budget is used up |
| `sending_paused` | The kill switch is on |
| `safe_delete_violation` | The message was not sent by gramcp, or is too old to delete |
| `audit_failed` | The audit log could not be written, so the call did not run |
| `flood_wait` | Telegram asked to slow down |
| `upstream_error` | Telegram returned an error |
| `invalid_input` | Arguments failed validation (unknown fields are rejected) |
| `storage_error` | SQLite failed |
