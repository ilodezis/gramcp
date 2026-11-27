use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use jiff::Timestamp;

use crate::backend::mock::MockBackend;
use crate::backend::{MigrationProbe, TelegramBackend};
use crate::types::{
    CanonicalChatId, ChatFolder, MediaKind, MediaMeta, Message, MessageEntity, PeerKind, ReplyInfo,
    SecurityError, SecurityReason, UpdateEvent,
};
use crate::types_parity_write::{
    ChannelUpdatesPage, ExtendedMediaPayload, ExtendedMediaSend, MyChatRoleInfo, RawUpdatesState,
    SavedMusicResult, SavedMusicTrack, SendMediaMode, SuggestedChatFolder,
};

/// Recorded `send_media` invocation metadata in `MockBackend` for test assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockMediaSendRecord {
    pub chat_id: CanonicalChatId,
    pub mode: SendMediaMode,
    pub file_paths: Vec<PathBuf>,
    pub sticker_doc_id: Option<i64>,
    pub duration_secs: Option<i32>,
    pub schedule_date: Option<i32>,
    pub caption: Option<String>,
    pub message_ids: Vec<i64>,
}

/// Extended mock state backing scheduled messages, special media, folders, channel updates, roles, and saved music.
#[derive(Debug, Default)]
pub struct MockParityWriteState {
    pub scheduled_messages: HashMap<CanonicalChatId, Vec<Message>>,
    pub scheduled_dates: HashMap<(CanonicalChatId, i64), i32>,
    pub deleted_scheduled_ids: HashMap<CanonicalChatId, Vec<i64>>,
    pub fail_next_delete_scheduled: Option<SecurityError>,
    /// Basic-group upgrades as `(old basic group id, new supergroup id)` pairs.
    pub chat_migrations: Vec<(CanonicalChatId, CanonicalChatId)>,
    pub chat_migration_probes: Vec<CanonicalChatId>,
    pub uncached_migration_peers: HashSet<CanonicalChatId>,
    pub fail_next_migration_probe: Option<SecurityError>,
    pub media_send_records: Vec<MockMediaSendRecord>,
    pub unread_marks: Vec<(CanonicalChatId, bool)>,
    pub suggested_folders: Vec<SuggestedChatFolder>,
    pub folder_order: Vec<i32>,
    pub folder_tags_enabled: bool,
    pub updates_state: RawUpdatesState,
    pub channel_updates: HashMap<CanonicalChatId, Vec<UpdateEvent>>,
    pub channel_pts: HashMap<CanonicalChatId, i32>,
    pub my_chat_roles: HashMap<CanonicalChatId, MyChatRoleInfo>,
    pub saved_music: HashMap<CanonicalChatId, Vec<SavedMusicTrack>>,
}

impl MockBackend {
    fn read_pw(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, MockParityWriteState>, SecurityError> {
        self.parity_write.read().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "mock parity_write lock poisoned",
            )
        })
    }

    fn write_pw(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, MockParityWriteState>, SecurityError> {
        self.parity_write.write().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "mock parity_write lock poisoned",
            )
        })
    }

    /// Returns scheduled messages currently stored for `chat_id`.
    pub fn scheduled_messages_snapshot(&self, chat_id: &CanonicalChatId) -> Vec<Message> {
        self.read_pw()
            .ok()
            .and_then(|pw| pw.scheduled_messages.get(chat_id).cloned())
            .unwrap_or_default()
    }

    /// Seeds scheduled messages for `chat_id` (used by `get_drafts(scheduled=true)` tests).
    pub fn set_scheduled_messages(&self, chat_id: &CanonicalChatId, msgs: Vec<Message>) {
        if let Ok(mut pw) = self.write_pw() {
            pw.scheduled_messages.insert(chat_id.clone(), msgs);
        }
    }

    /// Declares that basic group `old` was upgraded to supergroup `new`.
    pub fn set_chat_migration(&self, old: &CanonicalChatId, new: &CanonicalChatId) {
        if let Ok(mut pw) = self.write_pw() {
            pw.chat_migrations.push((old.clone(), new.clone()));
        }
    }

    /// Returns how many times the policy probed the backend for chat migrations.
    pub fn chat_migration_probe_count(&self) -> usize {
        self.read_pw()
            .map(|pw| pw.chat_migration_probes.len())
            .unwrap_or(0)
    }

    /// Marks `chat_id` as uncached (or cached) for supergroup/channel migration probes.
    pub fn set_migration_peer_uncached(&self, chat_id: &CanonicalChatId, uncached: bool) {
        if let Ok(mut pw) = self.write_pw() {
            if uncached {
                pw.uncached_migration_peers.insert(chat_id.clone());
            } else {
                pw.uncached_migration_peers.remove(chat_id);
            }
        }
    }

    /// Makes the next `chat_migration_counterpart` probe fail with `err`.
    pub fn set_fail_next_migration_probe(&self, err: Option<SecurityError>) {
        if let Ok(mut pw) = self.write_pw() {
            pw.fail_next_migration_probe = err;
        }
    }

    pub(super) async fn parity_chat_migration_counterpart(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<MigrationProbe, SecurityError> {
        let mut pw = self.write_pw()?;
        pw.chat_migration_probes.push(chat_id.clone());
        if let Some(err) = pw.fail_next_migration_probe.take() {
            return Err(err);
        }
        if chat_id.is_supergroup_or_channel() && pw.uncached_migration_peers.contains(chat_id) {
            return Ok(MigrationProbe::Uncached);
        }
        Ok(
            match pw.chat_migrations.iter().find_map(|(old, new)| {
                if old == chat_id {
                    Some(new.clone())
                } else if new == chat_id {
                    Some(old.clone())
                } else {
                    None
                }
            }) {
                Some(counterpart) => MigrationProbe::Found(counterpart),
                None => MigrationProbe::None,
            },
        )
    }

    /// Makes the next `delete_scheduled_messages` call fail with `err`.
    pub fn set_fail_next_delete_scheduled(&self, err: Option<SecurityError>) {
        if let Ok(mut pw) = self.write_pw() {
            pw.fail_next_delete_scheduled = err;
        }
    }

    /// Returns all scheduled message IDs deleted via `delete_messages(scheduled=true)` for `chat_id`.
    pub fn deleted_scheduled_ids(&self, chat_id: &CanonicalChatId) -> Vec<i64> {
        self.read_pw()
            .ok()
            .and_then(|pw| pw.deleted_scheduled_ids.get(chat_id).cloned())
            .unwrap_or_default()
    }

    /// Returns a snapshot of recorded `send_media_extended` invocations.
    pub fn media_send_records_snapshot(&self) -> Vec<MockMediaSendRecord> {
        self.read_pw()
            .map(|pw| pw.media_send_records.clone())
            .unwrap_or_default()
    }

    /// Returns recorded `(chat_id, unread)` calls to `mark_dialog_unread`.
    pub fn unread_marks_snapshot(&self) -> Vec<(CanonicalChatId, bool)> {
        self.read_pw()
            .map(|pw| pw.unread_marks.clone())
            .unwrap_or_default()
    }

    /// Seeds suggested chat folders returned when `get_folders(include_suggested=true)`.
    pub fn set_suggested_folders(&self, suggested: Vec<SuggestedChatFolder>) {
        if let Ok(mut pw) = self.write_pw() {
            pw.suggested_folders = suggested;
        }
    }

    /// Returns the last recorded folder order from `save_folder(action="reorder")`.
    pub fn folder_order_snapshot(&self) -> Vec<i32> {
        self.read_pw()
            .map(|pw| pw.folder_order.clone())
            .unwrap_or_default()
    }

    /// Returns whether folder tags are currently enabled.
    pub fn folder_tags_enabled(&self) -> bool {
        self.read_pw()
            .map(|pw| pw.folder_tags_enabled)
            .unwrap_or(false)
    }

    /// Configures raw MTProto `updates.getState` snapshot.
    pub fn set_updates_state(&self, state: RawUpdatesState) {
        if let Ok(mut pw) = self.write_pw() {
            pw.updates_state = state;
        }
    }

    /// Seeds channel update difference events and `pts` for a channel/supergroup.
    pub fn set_channel_updates(
        &self,
        chat_id: &CanonicalChatId,
        pts: i32,
        events: Vec<UpdateEvent>,
    ) {
        if let Ok(mut pw) = self.write_pw() {
            pw.channel_pts.insert(chat_id.clone(), pts);
            pw.channel_updates.insert(chat_id.clone(), events);
        }
    }

    /// Seeds the authenticated user's role in `chat_id` for `get_chat_admin(mode="my_role")`.
    pub fn set_my_chat_role(&self, chat_id: &CanonicalChatId, role: MyChatRoleInfo) {
        if let Ok(mut pw) = self.write_pw() {
            pw.my_chat_roles.insert(chat_id.clone(), role);
        }
    }

    /// Seeds saved music tracks for `user_id` (`"me"` or canonical user ID).
    pub fn set_saved_music(&self, user_id: &CanonicalChatId, tracks: Vec<SavedMusicTrack>) {
        if let Ok(mut pw) = self.write_pw() {
            pw.saved_music.insert(user_id.clone(), tracks);
        }
    }

    pub(super) fn parity_sort_folders(&self, mut folders: Vec<ChatFolder>) -> Vec<ChatFolder> {
        let order = self
            .read_pw()
            .map(|pw| pw.folder_order.clone())
            .unwrap_or_default();
        if order.is_empty() {
            folders.sort_by_key(|f| f.id);
            return folders;
        }
        folders.sort_by_key(|f| {
            let pos = order
                .iter()
                .position(|&id| id == f.id)
                .unwrap_or(usize::MAX);
            (pos, f.id)
        });
        folders
    }

    pub(super) async fn parity_send_message_scheduled(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
        schedule_date: Option<i32>,
    ) -> Result<i64, SecurityError> {
        crate::backend::grammers::validate_reply_to_message_id(reply_to_message_id)?;
        let Some(sched_ts) = schedule_date else {
            return self
                .send_message(chat_id, text, entities, reply_to_message_id)
                .await;
        };

        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_send.take() {
            return Err(err);
        }
        let id = st.next_message_id;
        st.next_message_id += 1;
        drop(st);

        let mut pw = self.write_pw()?;
        pw.scheduled_dates.insert((chat_id.clone(), id), sched_ts);
        pw.scheduled_messages
            .entry(chat_id.clone())
            .or_default()
            .push(Message {
                id,
                chat_id: chat_id.clone(),
                sender_id: Some(CanonicalChatId::me()),
                sender_name: Some("Self".to_string()),
                via_bot_id: None,
                via_business_bot_id: None,
                saved_peer_id: None,
                date_ts: i64::from(sched_ts),
                text: text.to_string(),
                entities: entities.to_vec(),
                reply_to: reply_to_message_id.map(|reply_id| ReplyInfo {
                    reply_to_message_id: reply_id,
                    quote_text: None,
                    reply_to_peer_id: None,
                    reply_from_id: None,
                    reply_saved_from_peer_id: None,
                    reply_saved_from_id: None,
                }),
                forward_from: None,
                media: None,
                reactions: Vec::new(),
                buttons: Vec::new(),
                fact_check: None,
                outgoing: true,
                edited_ts: None,
            });
        Ok(id)
    }

    pub(super) async fn parity_send_media_extended(
        &self,
        chat_id: &CanonicalChatId,
        request: &ExtendedMediaSend,
    ) -> Result<Vec<i64>, SecurityError> {
        crate::backend::grammers::validate_reply_to_message_id(request.reply_to_message_id)?;
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_media.take() {
            return Err(err);
        }

        let now_ts = request
            .schedule_date
            .map(i64::from)
            .unwrap_or_else(|| Timestamp::now().as_second());
        let reply_to = request.reply_to_message_id.map(|reply_id| ReplyInfo {
            reply_to_message_id: reply_id,
            quote_text: None,
            reply_to_peer_id: None,
            reply_from_id: None,
            reply_saved_from_peer_id: None,
            reply_saved_from_id: None,
        });

        let mut created_msgs = Vec::new();
        let mut message_ids = Vec::new();
        let (mode, file_paths, sticker_doc_id, duration_secs) = match &request.payload {
            ExtendedMediaPayload::Single {
                file_path,
                mode,
                duration_secs,
            } => {
                let id = st.next_message_id;
                st.next_message_id += 1;
                message_ids.push(id);
                let file_name = file_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string);
                let size_bytes = std::fs::metadata(file_path).ok().map(|m| m.len());
                let (kind, width, height, dur) = match mode {
                    SendMediaMode::Photo => (MediaKind::Photo, None, None, None),
                    SendMediaMode::Voice => (
                        MediaKind::Voice,
                        None,
                        None,
                        duration_secs.and_then(|d| u32::try_from(d).ok()),
                    ),
                    SendMediaMode::VideoNote => (
                        MediaKind::Video,
                        Some(384),
                        Some(384),
                        duration_secs.and_then(|d| u32::try_from(d).ok()),
                    ),
                    _ => (MediaKind::Document, None, None, None),
                };
                created_msgs.push(Message {
                    id,
                    chat_id: chat_id.clone(),
                    sender_id: Some(CanonicalChatId::me()),
                    sender_name: Some("Self".to_string()),
                    via_bot_id: None,
                    via_business_bot_id: None,
                    saved_peer_id: None,
                    date_ts: now_ts,
                    text: request.caption.clone().unwrap_or_default(),
                    entities: request.entities.clone(),
                    reply_to,
                    forward_from: None,
                    media: Some(MediaMeta {
                        kind,
                        file_name,
                        mime_type: None,
                        size_bytes,
                        duration_secs: dur,
                        width,
                        height,
                    }),
                    reactions: Vec::new(),
                    buttons: Vec::new(),
                    fact_check: None,
                    outgoing: true,
                    edited_ts: None,
                });
                (*mode, vec![file_path.clone()], None, *duration_secs)
            }
            ExtendedMediaPayload::Sticker { doc_id, .. } => {
                let id = st.next_message_id;
                st.next_message_id += 1;
                message_ids.push(id);
                created_msgs.push(Message {
                    id,
                    chat_id: chat_id.clone(),
                    sender_id: Some(CanonicalChatId::me()),
                    sender_name: Some("Self".to_string()),
                    via_bot_id: None,
                    via_business_bot_id: None,
                    saved_peer_id: None,
                    date_ts: now_ts,
                    text: request.caption.clone().unwrap_or_default(),
                    entities: request.entities.clone(),
                    reply_to,
                    forward_from: None,
                    media: Some(MediaMeta {
                        kind: MediaKind::Sticker,
                        file_name: None,
                        mime_type: Some("image/webp".to_string()),
                        size_bytes: None,
                        duration_secs: None,
                        width: None,
                        height: None,
                    }),
                    reactions: Vec::new(),
                    buttons: Vec::new(),
                    fact_check: None,
                    outgoing: true,
                    edited_ts: None,
                });
                (SendMediaMode::Sticker, Vec::new(), Some(*doc_id), None)
            }
            ExtendedMediaPayload::Album {
                file_paths,
                item_mode,
            } => {
                for (idx, file_path) in file_paths.iter().enumerate() {
                    let id = st.next_message_id;
                    st.next_message_id += 1;
                    message_ids.push(id);
                    let file_name = file_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_string);
                    let size_bytes = std::fs::metadata(file_path).ok().map(|m| m.len());
                    let kind = match item_mode {
                        SendMediaMode::Photo => MediaKind::Photo,
                        SendMediaMode::Document => MediaKind::Document,
                        _ => {
                            let is_img = file_path
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| {
                                    matches!(
                                        e.to_ascii_lowercase().as_str(),
                                        "jpg" | "jpeg" | "png"
                                    )
                                });
                            if is_img {
                                MediaKind::Photo
                            } else {
                                MediaKind::Document
                            }
                        }
                    };
                    created_msgs.push(Message {
                        id,
                        chat_id: chat_id.clone(),
                        sender_id: Some(CanonicalChatId::me()),
                        sender_name: Some("Self".to_string()),
                        via_bot_id: None,
                        via_business_bot_id: None,
                        saved_peer_id: None,
                        date_ts: now_ts,
                        text: if idx == 0 {
                            request.caption.clone().unwrap_or_default()
                        } else {
                            String::new()
                        },
                        entities: if idx == 0 {
                            request.entities.clone()
                        } else {
                            Vec::new()
                        },
                        reply_to: if idx == 0 { reply_to.clone() } else { None },
                        forward_from: None,
                        media: Some(MediaMeta {
                            kind,
                            file_name,
                            mime_type: None,
                            size_bytes,
                            duration_secs: None,
                            width: None,
                            height: None,
                        }),
                        reactions: Vec::new(),
                        buttons: Vec::new(),
                        fact_check: None,
                        outgoing: true,
                        edited_ts: None,
                    });
                }
                (SendMediaMode::Album, file_paths.clone(), None, None)
            }
        };

        if request.schedule_date.is_none() {
            st.messages
                .entry(chat_id.clone())
                .or_default()
                .extend(created_msgs.clone());
        }
        drop(st);

        let mut pw = self.write_pw()?;
        if let Some(sched_ts) = request.schedule_date {
            for &id in &message_ids {
                pw.scheduled_dates.insert((chat_id.clone(), id), sched_ts);
            }
            pw.scheduled_messages
                .entry(chat_id.clone())
                .or_default()
                .extend(created_msgs);
        }
        pw.media_send_records.push(MockMediaSendRecord {
            chat_id: chat_id.clone(),
            mode,
            file_paths,
            sticker_doc_id,
            duration_secs,
            schedule_date: request.schedule_date,
            caption: request.caption.clone(),
            message_ids: message_ids.clone(),
        });

        Ok(message_ids)
    }

    pub(super) async fn parity_get_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<Message>, SecurityError> {
        let pw = self.read_pw()?;
        Ok(pw
            .scheduled_messages
            .get(chat_id)
            .cloned()
            .unwrap_or_default())
    }

    pub(super) async fn parity_delete_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<usize, SecurityError> {
        for &id in message_ids {
            if id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message_id must be positive: {id}"),
                ));
            }
            i32::try_from(id).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message_id out of range: {id}"),
                )
            })?;
        }
        let mut pw = self.write_pw()?;
        if let Some(err) = pw.fail_next_delete_scheduled.take() {
            return Err(err);
        }
        let mut deleted_count = 0usize;
        if let Some(list) = pw.scheduled_messages.get_mut(chat_id) {
            let before = list.len();
            list.retain(|m| !message_ids.contains(&m.id));
            deleted_count = before.saturating_sub(list.len());
        }
        pw.deleted_scheduled_ids
            .entry(chat_id.clone())
            .or_default()
            .extend(message_ids.iter().copied());
        Ok(deleted_count)
    }

    pub(super) async fn parity_mark_dialog_unread(
        &self,
        chat_id: &CanonicalChatId,
        unread: bool,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        let dialog = st.dialogs.get_mut(chat_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("dialog {chat_id} not found"),
            )
        })?;
        dialog.unread_count = if unread {
            dialog.unread_count.max(1)
        } else {
            0
        };
        drop(st);

        let mut pw = self.write_pw()?;
        pw.unread_marks.push((chat_id.clone(), unread));
        Ok(())
    }

    pub(super) async fn parity_get_suggested_folders(
        &self,
    ) -> Result<Vec<SuggestedChatFolder>, SecurityError> {
        let pw = self.read_pw()?;
        Ok(pw.suggested_folders.clone())
    }

    pub(super) async fn parity_reorder_folders(&self, order: &[i32]) -> Result<(), SecurityError> {
        let mut pw = self.write_pw()?;
        pw.folder_order = order.to_vec();
        Ok(())
    }

    pub(super) async fn parity_toggle_folder_tags(
        &self,
        enabled: bool,
    ) -> Result<(), SecurityError> {
        let mut pw = self.write_pw()?;
        pw.folder_tags_enabled = enabled;
        Ok(())
    }

    pub(super) async fn parity_get_updates_state(&self) -> Result<RawUpdatesState, SecurityError> {
        let pw = self.read_pw()?;
        Ok(pw.updates_state.clone())
    }

    pub(super) async fn parity_get_channel_updates(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_pts: Option<i64>,
    ) -> Result<ChannelUpdatesPage, SecurityError> {
        let is_channel_kind = {
            let st = self.read_state()?;
            chat_id.is_supergroup_or_channel()
                || st
                    .dialogs
                    .get(chat_id)
                    .is_some_and(|d| matches!(d.kind, PeerKind::Channel | PeerKind::Supergroup))
        };
        if !is_channel_kind {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "operation requires a supergroup or channel",
            ));
        }
        if let Some(o) = offset_pts {
            if o <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "offset pts must be positive",
                ));
            }
            i32::try_from(o).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("offset pts out of range: {o}"),
                )
            })?;
        }

        let pw = self.read_pw()?;
        let pts = pw.channel_pts.get(chat_id).copied().unwrap_or(1);
        let mut events: Vec<UpdateEvent> = pw
            .channel_updates
            .get(chat_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|ev| offset_pts.is_none_or(|off| ev.update_id > off))
            .collect();
        events.truncate(limit);

        Ok(ChannelUpdatesPage {
            chat_id: chat_id.clone(),
            pts,
            is_final: true,
            timeout: None,
            updates: events,
            state: None,
        })
    }

    pub(super) async fn parity_get_my_chat_role(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<MyChatRoleInfo, SecurityError> {
        if chat_id.is_user() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "my_role requires a group, supergroup, or channel",
            ));
        }
        let pw = self.read_pw()?;
        if let Some(role) = pw.my_chat_roles.get(chat_id) {
            return Ok(role.clone());
        }
        drop(pw);

        let st = self.read_state()?;
        let self_id = st.self_user_id.clone().unwrap_or_else(CanonicalChatId::me);
        if let Some(members) = st.chat_members.get(chat_id)
            && let Some(me) = members
                .iter()
                .find(|m| m.user_id == self_id || m.user_id == CanonicalChatId::me())
        {
            return Ok(MyChatRoleInfo {
                chat_id: chat_id.clone(),
                role: me.role.clone(),
                admin_rights: None,
                rank: None,
            });
        }
        Ok(MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "member".to_string(),
            admin_rights: None,
            rank: None,
        })
    }

    pub(super) async fn parity_get_saved_music(
        &self,
        user_id: &CanonicalChatId,
        offset: i32,
        limit: usize,
    ) -> Result<SavedMusicResult, SecurityError> {
        if !user_id.is_user() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "saved_music requires a user peer or 'me'",
            ));
        }
        let st = self.read_state()?;
        let self_id = st.self_user_id.clone();
        drop(st);

        let pw = self.read_pw()?;
        let all_tracks = pw
            .saved_music
            .get(user_id)
            .or_else(|| {
                if user_id.is_me() {
                    self_id.as_ref().and_then(|id| pw.saved_music.get(id))
                } else if self_id.as_ref() == Some(user_id) {
                    pw.saved_music.get(&CanonicalChatId::me())
                } else {
                    None
                }
            })
            .cloned()
            .unwrap_or_default();

        let count = i32::try_from(all_tracks.len()).unwrap_or(i32::MAX);
        let start = usize::try_from(offset.max(0)).unwrap_or(usize::MAX);
        let tracks = if start >= all_tracks.len() {
            Vec::new()
        } else {
            all_tracks.into_iter().skip(start).take(limit).collect()
        };
        Ok(SavedMusicResult {
            user_id: user_id.clone(),
            count,
            tracks,
        })
    }
}
