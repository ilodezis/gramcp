//! Model-facing usage notes appended to MCP tool descriptions.
//!
//! `ToolMeta::description_en` / `description_ru` stay short because the settings WebUI shows them
//! as row titles. The notes here only reach MCP clients: they tell the model when to pick a tool
//! over its neighbours, what comes back, and how a call is refused, without repeating the schema.

use crate::types::ToolMeta;

/// Usage notes keyed by tool name.
pub static TOOL_GUIDANCE: &[(&str, &str)] = &[
    // Status & sessions
    (
        "status",
        "Call it first when other tools fail or get refused: it shows whether Telegram is connected, whether the sending_paused kill switch is on, whitelist_mode, hard_ceiling, and how many tools are enabled. It reads no chats or messages. In multi-account setups use list_accounts to pick an alias.",
    ),
    (
        "list_accounts",
        "Use it to pick the value of the account argument that every other tool accepts. Routing is per call; an unknown or mistyped alias is refused, never silently sent to the default account. Each entry has the alias, display name, is_default, connection state, sending_paused, and whitelist_mode.",
    ),
    (
        "get_updates",
        "Use it to poll for new events since your last call: pass the returned cursor back as offset to get only newer updates. With chat set it reads one supergroup's or channel's difference instead of the account-wide stream. Use read_messages for chat history and list_chats mode=unread_summary for unread counts.",
    ),
    (
        "get_sessions",
        "Read-only account audit tool (Account tier, off by default). Lists active Telegram login sessions with device, IP region, and session_hash values needed by terminate_session. Use status for local gramcp health instead.",
    ),
    (
        "terminate_session",
        "Signs out another Telegram client immediately using a session_hash from get_sessions (Destructive tier, off by default). Never call it without explicit user confirmation; terminating the wrong session kicks out an active device.",
    ),
    // Chats & contacts
    (
        "list_chats",
        "Start here when you need a chat ID or want to see what is waiting. mode=dialogs lists recent chats; unread_summary reports unread counts, split by topic for forums; saved_dialogs lists Saved Messages sub-chats, discussion_groups the groups you can link to a channel, and contact_requests private chats with people who are not in your contacts (also needs get_contacts enabled). Use search_chats when you know part of a name and get_chat_info for one chat's details.",
    ),
    (
        "search_chats",
        "Use it when you know part of a title or @username and need the canonical chat ID that other tools take. It matches your own dialogs and contacts plus public channels and groups, up to limit results. Use list_chats to browse without a query, then get_chat_info or get_user to inspect a match.",
    ),
    (
        "get_chat_info",
        "Use it for one group's, channel's, or private chat's details once you have its ID or @username. Use get_chat_members for the people in it, get_user for a person's profile, and get_chat_admin for invite links, stats, or your own admin rights. A blacklisted chat is refused with read_blacklisted.",
    ),
    (
        "get_chat_members",
        "Use it to see who is in a group or supergroup and their role (creator, admin, member). Use get_user for one person's profile and get_chat_admin mode=my_role for your own rights. Telegram only lets admins list channel subscribers and may truncate large groups; denials come back as upstream_error.",
    ),
    (
        "get_contacts",
        "Use it to list your saved address book. To find someone who is not a contact use search_chats; for one user's full profile use get_user. Contacts that are on the read blacklist are left out.",
    ),
    (
        "get_user",
        "Use it for one person's or bot's profile (names, @username, bio, bot flag) when you already have their ID or @username; \"me\" returns your own account. For groups and channels use get_chat_info. To find a user by name first, use search_chats.",
    ),
    (
        "manage_contact",
        "Mutates your Telegram address book (Moderate tier, off by default): add or update requires first_name; remove deletes the contact; block and unblock control who can message you. Read existing contacts with get_contacts first.",
    ),
    // Reading & media
    (
        "read_messages",
        "The main tool for reading a chat. To page back, pass the oldest ID you received as offset_id. Set thread_id for a forum topic or comment thread, message_ids for specific messages, or filter=unread_mentions / unread_reactions for what needs your attention. Use search_messages to find text and get_message_meta for one message's reactions, link, or read receipts. Messages from blacklisted senders are removed before you see them.",
    ),
    (
        "search_messages",
        "Use it to find messages by text: inside one chat when chat is set, otherwise across all of your non-blacklisted dialogs. Each hit carries its chat_id and message ID, so you can open the surrounding context with read_messages. To browse a chat without a query, use read_messages.",
    ),
    (
        "get_message_meta",
        "Use it for facts about one message rather than its text: summary (entities, reply and forward origin, reaction counts), link (t.me URL), read_participants and outbox_read_date (who read it and when, where Telegram exposes it), reactions (who reacted, paged with offset), fact_check, or discussion (the linked comment thread). Read the message itself with read_messages.",
    ),
    (
        "get_media",
        "Use it after read_messages shows a message with media, or with profile_photo=true for a user's or chat's avatar. For voice notes and round videos, transcribe_audio gives you text instead of audio bytes.",
    ),
    (
        "get_web_preview",
        "Asks Telegram's servers to fetch url and return its link-preview card (Send tier, off by default). Because the URL reaches an external host, never embed private data in it; blocked while sending_paused is active. Refusals: tool_disabled, hard_ceiling_exceeded, sending_paused.",
    ),
    (
        "transcribe_audio",
        "Turns a voice note or round video into text. Call action=transcribe first. If the result has pending=true, call action=get with the same message later until pending is false. action=rate only sends a good/bad vote for a finished transcription_id. Neither call changes the message. Telegram requires Premium or a free trial (trial_remains_num shows what is left) and otherwise refuses with upstream_error.",
    ),
    (
        "translate_message",
        "Pass either chat plus message_ids (up to 100 messages already in a chat) or text (a free string), not both. Translation runs on Telegram's servers; nothing is posted to the chat. To check formatting or length before sending, use transform_message instead.",
    ),
    // Sending & editing
    (
        "send_message",
        "Use it for text. Use send_media for files and stickers, send_structured for polls, dice, locations, contacts, and venues, and edit_message to change something you already sent. Set schedule_date to queue the message instead of sending it now. Returns chat_id, message_ids, and signature_applied. Not idempotent: a retry after a timeout can post twice, so check read_messages first. Refusals in _meta.reason: not_whitelisted, sending_paused, rate_limit_exceeded, length_exceeded (over 4096 characters after formatting).",
    ),
    (
        "send_media",
        "Use it for files from outbox_dir or an existing sticker; to send a file from your own machine, upload it with create_upload_link first. Plain text goes through send_message and polls or locations through send_structured. media_mode=auto sends one file_path by file type and 2-10 file_paths as an album. For a sticker, copy id, access_hash, and file_reference_b64 from get_stickers. Returns the new message_ids, one per album item. Not idempotent: a retry posts again. Refusals: path_forbidden, file_not_found, length_exceeded (caption over 1024), not_whitelisted, sending_paused, rate_limit_exceeded.",
    ),
    (
        "create_upload_link",
        "Use it when the file to send is on your machine, not on the server. Run the returned curl_command with your file: the response has a file_path to pass to send_media (or publish_story, update_profile, edit_chat_settings). One link takes several files for 15 minutes, so reuse it for an album. Treat the URL as a secret, and upload only files the user asked you to send. Uploading sends nothing by itself; files are deleted after 24 hours. Refusals: tool_disabled, sending_paused, rate_limit_exceeded, invalid_input when the server's public URL is not configured.",
    ),
    (
        "send_structured",
        "Use it for non-text messages: poll (question plus 2-10 options, optionally a quiz with correct_option_index), dice (emoticon), location, contact card, or venue. Fill only the fields of the chosen kind. Use send_message for text and send_media for files. It sends immediately, with no scheduling and no AI signature, and returns chat_id and message_ids. A retry posts a second copy. Refusals: invalid_input when the kind's required fields are missing, not_whitelisted, sending_paused, rate_limit_exceeded.",
    ),
    (
        "edit_message",
        "Use it to fix or update a message you already sent instead of posting a correction. Only your own outgoing messages can be edited, and the chat must pass send_whitelist. The new text replaces the old text entirely and goes through the same formatting, signature, and 4096-character checks as send_message. Repeating the same edit is harmless.",
    ),
    (
        "forward_messages",
        "Use it to pass existing messages on with their original author shown; to post new content use send_message. The call is all-or-nothing: every message_id (1-100) is checked first, and if one is missing or touches a blacklisted peer, nothing is forwarded (invalid_input or read_blacklisted). Returns the new message IDs in to_chat. Each forwarded message counts against the rate limit, and a retry forwards them again. Other refusals: not_whitelisted for to_chat, sending_paused, rate_limit_exceeded.",
    ),
    (
        "send_typing",
        "Use it just before a slow reply or upload so the other side sees typing or uploading; it never sends a message. Telegram drops the indicator after a few seconds or when your next message arrives, so repeat it for longer waits and use action=cancel to clear it early. Each call counts against the per-chat rate limit. Refusals: not_whitelisted, sending_paused, rate_limit_exceeded.",
    ),
    (
        "get_drafts",
        "Use it to see unsent cloud drafts (all chats, or one chat with chat set), or with scheduled=true the messages queued in one chat by schedule_date. Change or clear a draft with manage_draft.",
    ),
    (
        "manage_draft",
        "Use it to leave text in a chat's input box for a human to review and send, instead of sending it yourself with send_message. Nothing is delivered, and the draft syncs to all of your devices. save needs chat and text and replaces any draft already in that chat. clear with chat empties one chat; clear without chat empties every draft and is refused in strict whitelist mode (destination_missing) or while the read blacklist is non-empty (read_blacklisted). Check current drafts with get_drafts.",
    ),
    (
        "delete_messages",
        "Removes messages from chat (Destructive tier, off by default). Set scheduled=true to cancel queued scheduled messages instead of sent ones. With safe_delete_only enabled, only messages gramcp itself sent inside the safety window can be deleted; others fail with safe_delete_violation. Refusals: hard_ceiling_exceeded, read_blacklisted, safe_delete_violation.",
    ),
    // Interactive & bots
    (
        "send_reaction",
        "Use it to react to a message instead of replying with text. It replaces your previous reaction on that message; omitting emoji removes it. Check which emoji the chat allows with get_reaction_catalog mode=available, since Telegram rejects others with upstream_error. Repeating the same call is harmless. Refusals: not_whitelisted, sending_paused, rate_limit_exceeded.",
    ),
    (
        "get_reaction_catalog",
        "Call it before send_reaction. mode=available needs chat and lists the emoji that chat accepts; top and recent list the account's most-used and latest reactions and take no chat.",
    ),
    (
        "get_poll",
        "Use it to read a poll's results: options, vote counts, whether it is closed, and, for public polls with include_voters=true, who chose which option (paged with offset). Voting and closing go through poll_action, which is off by default. To create a poll use send_structured kind=poll.",
    ),
    (
        "poll_action",
        "Casts or retracts your vote or permanently closes a poll (Destructive tier, off by default). Read option indices with get_poll first. action=vote requires option_indices; action=close is irreversible and requires confirm=true (otherwise invalid_input).",
    ),
    (
        "transform_message",
        "Use it to dry-run formatting before send_message, send_media, or edit_message. It returns the final text with the signature applied, its UTF-16 entities, and char_count; text over the message (4096) or caption (1024) limit is refused with length_exceeded, just as a real send would be. It runs locally and sends nothing to Telegram, so it is safe to call repeatedly.",
    ),
    (
        "inline_query",
        "Step one of posting through an inline bot: returns a query_id and result cards, each with a result_id. Post the chosen card with inline_query_send soon after, while Telegram still caches the query. Refusals: not_whitelisted when the bot is not in send_whitelist, sending_paused.",
    ),
    (
        "inline_query_send",
        "Step two after inline_query: posts the result_id from that call's query_id into to. Returns chat_id and message_ids. If the query has expired Telegram answers upstream_error; run inline_query again. Not idempotent: a retry posts the result twice. Refusals: not_whitelisted, sending_paused, rate_limit_exceeded.",
    ),
    (
        "press_button",
        "Clicks an inline keyboard callback button on a bot message (Destructive tier, off by default). Pass callback_data, callback_data_b64, or button_text matching a button actually present on that message; unverified payloads fail closed. Also obeys send_whitelist, sending_paused, and rate limits because bot callbacks can trigger external side effects.",
    ),
    // Organization & folders
    (
        "organize_chat",
        "Changes how a chat appears in your own chat list; other members see nothing. archive moves it out of the main list, pin keeps it at the top of your list (pin_message pins a message for everyone instead), mute silences notifications until until_ts or forever when it is omitted, and mark_unread sets the unread badge (mark_as_read sends read receipts instead). Repeating an action is harmless. Returns chat_id, action, and applied=true.",
    ),
    (
        "mark_as_read",
        "Use it after handling a chat to clear its unread counter. Unlike organize_chat, it sends read receipts that the other side can see, so the chat must pass send_whitelist. It marks everything up to max_id, or the whole chat when max_id is omitted. Repeating it is harmless.",
    ),
    (
        "pin_message",
        "Pins a message at the top of a chat for every member, or unpins it with pin=false; to pin a chat in your own list use organize_chat. Groups and channels need pin rights (otherwise upstream_error), and the chat must pass send_whitelist. notify=true alerts members; unpinning never notifies. Repeating it is harmless.",
    ),
    (
        "get_folders",
        "Call it before save_folder to see existing folder IDs, titles, filter flags, and chat lists. include_suggested adds folders Telegram recommends. Folder chat lists never include blacklisted chats.",
    ),
    (
        "save_folder",
        "Changes your own chat folders; nobody else sees them. action=save creates folder id (2-255) or fully replaces it: omitted flags become false and the chat lists you pass replace the old ones, so read the folder with get_folders first and resend every field you want to keep. action=reorder sets the order of existing folder IDs; action=toggle_tags switches folder tags (Telegram Premium). Returns the saved folder or updated=true.",
    ),
    (
        "delete_folder",
        "Removes a chat folder filter by folder_id without deleting any chats or messages inside it (Destructive tier, off by default). Check existing folder IDs with get_folders first.",
    ),
    // Forums
    (
        "list_topics",
        "Use it in forum supergroups to get topic IDs and titles, then pass a topic ID as thread_id to read_messages to read that topic. For unread counts per topic use list_chats mode=unread_summary. It only works on forum-enabled chats.",
    ),
    (
        "manage_topic",
        "Creates, renames, closes/reopens, or pins/unpins a topic in a forum supergroup (Moderate tier, off by default). Use list_topics first to find topic_id; permanent deletion requires delete_topic.",
    ),
    (
        "delete_topic",
        "Permanently deletes a forum topic and every message inside it (Destructive tier, off by default). Requires explicit confirm=true (otherwise invalid_input). Use manage_topic action=close to archive a topic without destroying history.",
    ),
    // Groups & moderation
    (
        "get_chat_admin",
        "Use it for admin-side data about a chat you manage: admin_log (recent admin actions, searchable with query), invite_links (active, or revoked=true), stats (channel or megagroup statistics), or my_role (your own status and rights, which works in any chat). Every mode except my_role needs admin rights; without them Telegram answers upstream_error.",
    ),
    (
        "join_or_create_chat",
        "Joins a public chat or invite link (action=join with target), creates a new group or channel (create_group / create_channel with title), or invites users into an existing chat (action=invite with chat and users). Moderate tier, off by default.",
    ),
    (
        "leave_chat",
        "Removes your account from a group, supergroup, or channel (Destructive tier, off by default). Private groups cannot be rejoined without a new invite link; confirm the target chat ID with get_chat_info first.",
    ),
    (
        "edit_chat_settings",
        "Modifies admin-controlled chat settings (Moderate tier, off by default): edit_details (title, about, photo_path from outbox_dir), permissions, reactions, auto_delete, slow_mode, anti_spam, channel_signatures, forum_mode, or prehistory_hidden. Requires matching admin rights; photo_path is sandboxed to outbox_dir.",
    ),
    (
        "moderate_member",
        "Bans, unbans, restricts, or changes admin rights/rank for a member in a group or channel (Destructive tier, off by default). Requires admin rights; use get_chat_members first to verify the target user ID and current role.",
    ),
    (
        "manage_invite_link",
        "Creates a new invite link (with optional expire_date, usage_limit, request_needed, and title) or revokes an existing link (Moderate tier, off by default). Inspect current links with get_chat_admin mode=invite_links first.",
    ),
    (
        "manage_fact_check",
        "Adds, edits, or deletes a Telegram channel fact-check note on message_id (Moderate tier, off by default). Only works for accounts authorized as fact-checkers; read existing notes with get_message_meta mode=fact_check.",
    ),
    (
        "report_content",
        "Submits a spam or abuse report to Telegram moderators for messages (action=spam) or stories (action=story). Destructive tier, off by default; cannot be undone once sent.",
    ),
    // Stories
    (
        "get_stories",
        "Pick a mode: feed (active stories from people you follow; hidden=true for hidden ones), peer (one user's or channel's active and pinned stories), by_id, archive (expired stories, paged with offset_id), views (view data for story_ids), or link (a t.me link for story_id). Reading never marks stories as viewed; interact_story action=read does.",
    ),
    (
        "interact_story",
        "action=read marks a peer's stories up to max_id as seen, so the owner sees you in the viewer list. react sets a reaction on story_id, or clears it when emoji is omitted. stealth hides your viewing instead: past erases views from the last 5 minutes and future hides new views for the next 25 minutes (Telegram Premium). read and react need the peer in send_whitelist; stealth applies to your whole account. Fetch stories with get_stories.",
    ),
    (
        "publish_story",
        "Publishes, edits, or pins a story (Send tier, high_risk, off by default). action=send requires a sandboxed file_path in outbox_dir and an explicit privacy audience (everyone, contacts, or close_friends). Obeys send_whitelist, sending_paused, rate limits, and caption signature rules.",
    ),
    (
        "delete_stories",
        "Permanently removes published stories by story_ids (Destructive tier, off by default). Requires explicit confirm=true (otherwise invalid_input). Inspect story IDs with get_stories first.",
    ),
    // Stickers, boosts & calls
    (
        "get_stickers",
        "Use it to find a sticker to send: installed lists your sticker sets, recent your recently used stickers, set the stickers in one pack by short_name, and search finds packs by query. Each sticker carries id, access_hash, and file_reference_b64, which send_media needs for media_mode=sticker.",
    ),
    (
        "get_boosts",
        "mode=my lists the boosts your account has given and the slots left. chat_status shows a channel's or supergroup's boost level and progress. chat_list lists who boosted it (admins only; gifts=true for gift boosts, paged with offset).",
    ),
    (
        "get_group_call",
        "Use it to see whether a group or channel has a live voice or video chat and who is in it. It returns the call metadata and, unless include_participants=false, up to limit participants. It never joins the call.",
    ),
    // Profile & privacy
    (
        "get_account_settings",
        "Reads account-wide privacy preferences, default emoji statuses, paid reaction privacy, or saved profile music by mode (Account tier, off by default). Use update_privacy or update_profile to make changes.",
    ),
    (
        "update_profile",
        "Modifies your public Telegram identity and appearance (Account tier, high_risk, off by default): profile (name/bio), set_photo (from outbox_dir), delete_photo, birthday, color, personal_channel, emoji_status, clear_emoji_statuses, or default_reaction. Changes are visible to other users immediately.",
    ),
    (
        "update_privacy",
        "Changes who can see your phone, last seen, profile photos, forwards, calls, or groups (action=privacy), global privacy toggles (global_privacy), or paid reaction attribution (paid_reaction_privacy). Account tier, high_risk, off by default; read current rules with get_account_settings first.",
    ),
    // Business
    (
        "get_business",
        "Reads your account's Telegram Business setup: quick_replies lists shortcuts, quick_reply_messages shows the messages in one shortcut_id, chat_links lists your business chat links, and resolve_link opens one by slug. Changing them needs manage_business, which is off by default. Accounts without Telegram Business get upstream_error.",
    ),
    (
        "manage_business",
        "Updates Telegram Business automation and profile metadata (Account tier, high_risk, off by default): away, greeting, hours, intro, location, create_link, or edit_link. Inspect existing shortcuts and links with get_business first; deleting a link requires delete_business_link.",
    ),
    (
        "delete_business_link",
        "Permanently deletes a Telegram Business chat link by slug (Destructive tier, off by default). Existing shared URLs stop working immediately; list current slugs with get_business mode=chat_links first.",
    ),
    // Stars & gifts
    (
        "get_stars",
        "Read-only financial inspection (Money tier, off by default): status (balance), transactions (filter with inbound/outbound or ton=true), subscriptions, topup_options, available_gifts, or saved_gifts. Never spends Stars; spending actions live in stars_action.",
    ),
    (
        "stars_action",
        "Performs Telegram Stars and gift mutations (Money tier, high_risk, off by default): paid_reaction spends real Stars and obeys send_whitelist and sending_paused; subscription cancels or resumes a Stars subscription; save_gift pins or unpins a gift; convert_gift permanently destroys the gift for Stars and requires confirm=true.",
    ),
];

/// Returns the model-facing usage note for a tool, if one exists.
pub fn tool_guidance(name: &str) -> Option<&'static str> {
    TOOL_GUIDANCE
        .iter()
        .find(|(tool, _)| *tool == name)
        .map(|(_, note)| *note)
}

/// Estimated prompt tokens for a tool, including its usage note (about 4 characters per token).
pub fn estimated_tokens(meta: &ToolMeta) -> u32 {
    let note_chars = tool_guidance(meta.name).map_or(0, str::len);
    meta.estimated_tokens + u32::try_from(note_chars.div_ceil(4)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::tools::{TOOL_CATALOG, find_tool};

    #[test]
    fn every_guidance_entry_names_a_catalog_tool_exactly_once() {
        let mut seen = HashSet::new();
        for (name, note) in TOOL_GUIDANCE {
            assert!(
                find_tool(name).is_some(),
                "unknown tool in guidance: {name}"
            );
            assert!(seen.insert(*name), "duplicate guidance entry: {name}");
            assert!(!note.trim().is_empty(), "empty guidance for {name}");
        }
    }

    #[test]
    fn every_catalog_tool_has_guidance() {
        for tool in &TOOL_CATALOG {
            assert!(
                tool_guidance(tool.name).is_some(),
                "catalog tool {} has no usage guidance",
                tool.name
            );
        }
    }

    #[test]
    fn guidance_stays_compact() {
        for (name, note) in TOOL_GUIDANCE {
            assert!(
                note.len() <= 700,
                "guidance for {name} is {} chars; keep it under 700",
                note.len()
            );
        }
    }

    #[test]
    fn estimated_tokens_include_guidance() {
        let meta = find_tool("send_structured").unwrap();
        assert!(estimated_tokens(meta) > meta.estimated_tokens);
    }
}
