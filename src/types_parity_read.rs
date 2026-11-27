use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::types::{
    CanonicalChatId, Dialog, ForumTopic, Message, MessageEntity, PeerKind, PollInfo,
};

/// Telegram fact-check note attached to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactCheckInfo {
    pub need_check: bool,
    pub country: Option<String>,
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<MessageEntity>,
    pub hash: i64,
}

/// Result of `messages.transcribeAudio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioTranscription {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub transcription_id: i64,
    pub text: String,
    pub pending: bool,
    pub trial_remains_num: Option<i32>,
    pub trial_remains_until_date: Option<i32>,
}

/// Result of `messages.rateTranscribedAudio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioTranscriptionRating {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub transcription_id: i64,
    pub good: bool,
    pub rated: bool,
}

/// Single translated text segment returned by `translate_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedTextItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<i64>,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<MessageEntity>,
}

/// Result payload of `translate_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslateMessageResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<CanonicalChatId>,
    pub to_lang: String,
    pub items: Vec<TranslatedTextItem>,
}

/// Exported permanent message link (`channels.exportMessageLink`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedMessageLinkInfo {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub link: String,
    pub html: String,
}

/// Read receipt entry from `messages.getMessageReadParticipants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReadParticipant {
    pub user_id: CanonicalChatId,
    pub date_ts: i64,
}

/// Outbox read timestamp (`messages.getOutboxReadDate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxReadDateInfo {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub date_ts: i64,
}

/// Single peer reaction entry from `messages.getMessageReactionsList`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReactionEntry {
    pub peer_id: CanonicalChatId,
    pub display_name: Option<String>,
    pub username: Option<String>,
    pub reaction: String,
    pub date_ts: i64,
    pub big: bool,
    pub unread: bool,
    pub my: bool,
}

/// Paginated reaction list returned by `get_message_meta(mode = "reactions")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReactionsPage {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub count: usize,
    pub next_offset: Option<String>,
    pub reactions: Vec<MessageReactionEntry>,
}

/// Structured fact-check view returned by `get_message_meta(mode = "fact_check")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageFactCheckView {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub has_fact_check: bool,
    pub fact_check: Option<FactCheckInfo>,
}

/// Chat entry returned as part of `get_message_meta(mode = "discussion")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscussionChatInfo {
    pub chat_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
}

/// Backend payload for `messages.getDiscussionMessage` before handler view-mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscussionThreadData {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    pub max_id: Option<i64>,
    pub read_inbox_max_id: Option<i64>,
    pub read_outbox_max_id: Option<i64>,
    pub unread_count: u32,
    pub chats: Vec<DiscussionChatInfo>,
    pub messages: Vec<Message>,
}

/// Server-side message filter mode for `read_messages`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadMessagesFilter {
    #[default]
    All,
    UnreadMentions,
    UnreadReactions,
}

/// Query options for server-side thread / unread-mentions / unread-reactions reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadMessagesScope {
    pub thread_id: Option<i64>,
    pub filter: ReadMessagesFilter,
    pub limit: usize,
    pub offset_id: Option<i64>,
    pub min_id: Option<i64>,
    pub max_id: Option<i64>,
}

/// Profile photo resolution selector for `get_media(profile_photo = true)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfilePhotoSize {
    #[default]
    Big,
    Small,
}

impl ProfilePhotoSize {
    /// Returns the lowercase string identifier (`"big"` or `"small"`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Big => "big",
            Self::Small => "small",
        }
    }
}

/// Mode selector for `get_reaction_catalog`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReactionCatalogMode {
    #[default]
    Available,
    Top,
    Recent,
}

/// Individual voter entry returned by `messages.getPollVotes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollVoterInfo {
    pub peer_id: CanonicalChatId,
    pub display_name: Option<String>,
    pub username: Option<String>,
    pub option_indices: Vec<usize>,
    pub date_ts: i64,
}

/// Paginated poll votes result returned by `TelegramBackend::get_poll_voters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollVotersPage {
    pub count: usize,
    pub next_offset: Option<String>,
    pub voters: Vec<PollVoterInfo>,
}

/// Combined poll metadata and voter list returned by `get_poll(include_voters = true)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollWithVoters {
    #[serde(flatten)]
    pub poll: PollInfo,
    pub voters_count: usize,
    pub next_offset: Option<String>,
    pub voters: Vec<PollVoterInfo>,
}

/// Mode selector for `list_chats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListChatsMode {
    #[default]
    Dialogs,
    UnreadSummary,
    SavedDialogs,
    DiscussionGroups,
    ContactRequests,
}

/// Backend dialog entry tagged with `is_forum` for `list_chats(mode = "unread_summary")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadDialogCandidate {
    pub dialog: Dialog,
    pub is_forum: bool,
}

/// Unread dialog summary (including per-topic unread counts for forum chats).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadChatSummary {
    #[serde(flatten)]
    pub dialog: Dialog,
    pub is_forum: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_topics: Vec<ForumTopic>,
}

/// Saved Messages dialog entry (`messages.getSavedDialogs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDialogEntry {
    pub peer_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
    pub pinned: bool,
    pub top_message_id: i64,
    pub last_message_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
    pub unread_count: u32,
}

/// Serialized Saved Messages dialog view returned by `list_chats(mode = "saved_dialogs")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDialogView {
    pub peer_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
    pub pinned: bool,
    pub top_message_id: i64,
    pub last_message_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    pub unread_count: u32,
}

/// Group linked/eligible for channel discussion (`channels.getGroupsForDiscussion`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscussionGroupInfo {
    pub chat_id: CanonicalChatId,
    pub kind: PeerKind,
    pub title: String,
    pub username: Option<String>,
    pub member_count: Option<u64>,
}

/// Backend candidate for `list_chats(mode = "contact_requests")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRequestCandidate {
    pub dialog: Dialog,
    pub is_bot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
}

/// Incoming non-contact private dialog summary (`list_chats(mode = "contact_requests")`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRequestEntry {
    pub chat_id: CanonicalChatId,
    pub title: String,
    pub username: Option<String>,
    pub unread_count: u32,
    pub last_message_ts: Option<i64>,
    pub preview: Option<String>,
}
