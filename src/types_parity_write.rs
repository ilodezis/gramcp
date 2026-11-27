use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::types::{
    CanonicalChatId, ChatAdminRightsConfig, ChatFolder, MessageEntity, SendOutcome, UpdateEvent,
};

/// Media sending mode for `send_media`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SendMediaMode {
    #[default]
    Auto,
    Photo,
    Document,
    Voice,
    VideoNote,
    Sticker,
    Album,
}

/// Validated media payload passed from `send_media` handler to `TelegramBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedMediaPayload {
    Single {
        file_path: PathBuf,
        mode: SendMediaMode,
        duration_secs: Option<i32>,
    },
    Sticker {
        doc_id: i64,
        access_hash: i64,
        file_reference: Vec<u8>,
    },
    Album {
        file_paths: Vec<PathBuf>,
        item_mode: SendMediaMode,
    },
}

/// Backend request for extended `send_media` modes (special media, stickers, albums, scheduled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedMediaSend {
    pub payload: ExtendedMediaPayload,
    pub caption: Option<String>,
    pub entities: Vec<MessageEntity>,
    pub reply_to_message_id: Option<i64>,
    pub schedule_date: Option<i32>,
}

/// Outcome returned when `send_message` or `send_media` schedules a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledSendOutcome {
    #[serde(flatten)]
    pub outcome: SendOutcome,
    pub scheduled: bool,
    pub schedule_date: i32,
}

/// Suggested Telegram chat folder returned when `include_suggested` is `true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedChatFolder {
    #[serde(flatten)]
    pub folder: ChatFolder,
    pub description: String,
}

/// Combined folder list response when `get_folders(include_suggested = true)` is requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldersWithSuggestedResult {
    pub folders: Vec<ChatFolder>,
    pub suggested: Vec<SuggestedChatFolder>,
}

/// Operation verb for `save_folder`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaveFolderAction {
    #[default]
    Save,
    Reorder,
    ToggleTags,
}

/// Raw MTProto synchronization state returned by `updates.getState`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawUpdatesState {
    pub pts: i32,
    pub qts: i32,
    pub date: i32,
    pub seq: i32,
    pub unread_count: i32,
}

/// Channel update difference payload returned by `get_updates(chat = ...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelUpdatesPage {
    pub chat_id: CanonicalChatId,
    pub pts: i32,
    #[serde(rename = "final")]
    pub is_final: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<i32>,
    pub updates: Vec<UpdateEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<RawUpdatesState>,
}

/// Combined `get_updates` payload when `include_state` is `true` without `chat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesWithState {
    pub updates: Vec<UpdateEvent>,
    pub state: RawUpdatesState,
}

/// Authenticated user's role, admin rights, and custom rank in a group, supergroup, or channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyChatRoleInfo {
    pub chat_id: CanonicalChatId,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_rights: Option<ChatAdminRightsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rank: Option<String>,
}

/// Saved profile audio track metadata returned by `users.getSavedMusic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMusicTrack {
    pub document_id: i64,
    pub title: Option<String>,
    pub performer: Option<String>,
    pub duration_secs: Option<i32>,
    pub mime_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
}

/// Saved profile music playlist returned by `get_account_settings(mode = "saved_music")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMusicResult {
    pub user_id: CanonicalChatId,
    pub count: i32,
    pub tracks: Vec<SavedMusicTrack>,
}
