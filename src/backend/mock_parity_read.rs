use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::backend::mock::MockBackend;
use crate::types::{
    CanonicalChatId, DownloadedMedia, ForumTopic, Message, PeerKind, SecurityError, SecurityReason,
};
use crate::types_parity_read::{
    AudioTranscription, AudioTranscriptionRating, ContactRequestCandidate, DiscussionGroupInfo,
    DiscussionThreadData, ExportedMessageLinkInfo, MessageReactionEntry, MessageReactionsPage,
    MessageReadParticipant, OutboxReadDateInfo, PollVoterInfo, PollVotersPage, ProfilePhotoSize,
    ReactionCatalogMode, ReadMessagesFilter, ReadMessagesScope, SavedDialogEntry,
    TranslateMessageResult, TranslatedTextItem, UnreadDialogCandidate,
};

#[derive(Debug, Default)]
pub(crate) struct MockParityReadState {
    pub(crate) transcriptions: HashMap<(CanonicalChatId, i64), AudioTranscription>,
    pub(crate) transcription_ratings: Vec<(CanonicalChatId, i64, i64, bool)>,
    pub(crate) translations: HashMap<(String, String), String>,
    pub(crate) message_links: HashMap<(CanonicalChatId, i64), ExportedMessageLinkInfo>,
    pub(crate) read_participants: HashMap<(CanonicalChatId, i64), Vec<MessageReadParticipant>>,
    pub(crate) outbox_read_dates: HashMap<(CanonicalChatId, i64), i64>,
    pub(crate) message_reactions_list:
        HashMap<(CanonicalChatId, i64), (Vec<MessageReactionEntry>, Option<String>)>,
    pub(crate) discussion_messages: HashMap<(CanonicalChatId, i64), DiscussionThreadData>,
    pub(crate) thread_messages: HashMap<(CanonicalChatId, i64), Vec<i64>>,
    pub(crate) unread_mentions: HashMap<CanonicalChatId, Vec<i64>>,
    pub(crate) unread_reactions: HashMap<CanonicalChatId, Vec<i64>>,
    pub(crate) profile_photos: HashMap<(CanonicalChatId, ProfilePhotoSize), DownloadedMedia>,
    pub(crate) top_reactions: Vec<String>,
    pub(crate) recent_reactions: Vec<String>,
    pub(crate) poll_voters: HashMap<(CanonicalChatId, i64), (Vec<PollVoterInfo>, Option<String>)>,
    pub(crate) forum_chats: HashMap<CanonicalChatId, bool>,
    pub(crate) saved_dialogs: Vec<SavedDialogEntry>,
    pub(crate) discussion_groups: Vec<DiscussionGroupInfo>,
    pub(crate) bot_peers: HashSet<CanonicalChatId>,
}

fn to_msg_id_i32(message_id: i64) -> Result<i32, SecurityError> {
    if message_id <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("message_id must be positive: {message_id}"),
        ));
    }
    i32::try_from(message_id).map_err(|_| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("message_id out of range: {message_id}"),
        )
    })
}

fn to_bound_i32(label: &str, value: i64) -> Result<i32, SecurityError> {
    if value <= 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{label} must be positive: {value}"),
        ));
    }
    i32::try_from(value).map_err(|_| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("{label} out of range: {value}"),
        )
    })
}

impl MockBackend {
    /// Seeds a mock voice/video-note transcription result for `(chat_id, message_id)`.
    pub fn set_transcription(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        entry: AudioTranscription,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.transcriptions
                .insert((chat_id.clone(), message_id), entry);
        }
    }

    /// Returns recorded `(chat_id, message_id, transcription_id, good)` feedback ratings.
    pub fn transcription_ratings(&self) -> Vec<(CanonicalChatId, i64, i64, bool)> {
        self.parity_read_state()
            .lock()
            .map(|st| st.transcription_ratings.clone())
            .unwrap_or_default()
    }

    /// Seeds an explicit translation override for `(source_text, to_lang)`.
    pub fn set_translation(&self, source_text: &str, to_lang: &str, translated: &str) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.translations.insert(
                (source_text.to_string(), to_lang.to_ascii_lowercase()),
                translated.to_string(),
            );
        }
    }

    /// Seeds an exported link for `(chat_id, message_id)`.
    pub fn set_message_link(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        link: ExportedMessageLinkInfo,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.message_links.insert((chat_id.clone(), message_id), link);
        }
    }

    /// Seeds read participants for `(chat_id, message_id)`.
    pub fn set_read_participants(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        participants: Vec<MessageReadParticipant>,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.read_participants
                .insert((chat_id.clone(), message_id), participants);
        }
    }

    /// Seeds the outbox read timestamp for `(chat_id, message_id)`.
    pub fn set_outbox_read_date(&self, chat_id: &CanonicalChatId, message_id: i64, date_ts: i64) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.outbox_read_dates
                .insert((chat_id.clone(), message_id), date_ts);
        }
    }

    /// Seeds detailed reactions list entries for `(chat_id, message_id)`.
    pub fn set_message_reactions_list(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        reactions: Vec<MessageReactionEntry>,
        next_offset: Option<String>,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.message_reactions_list
                .insert((chat_id.clone(), message_id), (reactions, next_offset));
        }
    }

    /// Seeds a discussion thread payload for `(chat_id, message_id)`.
    pub fn set_discussion_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        data: DiscussionThreadData,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.discussion_messages
                .insert((chat_id.clone(), message_id), data);
        }
    }

    /// Seeds message IDs belonging to a thread/topic root `thread_id` in `chat_id`.
    pub fn set_thread_messages(
        &self,
        chat_id: &CanonicalChatId,
        thread_id: i64,
        message_ids: Vec<i64>,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.thread_messages
                .insert((chat_id.clone(), thread_id), message_ids);
        }
    }

    /// Seeds unread mention message IDs for `chat_id`.
    pub fn set_unread_mentions(&self, chat_id: &CanonicalChatId, message_ids: Vec<i64>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.unread_mentions.insert(chat_id.clone(), message_ids);
        }
    }

    /// Seeds unread reaction message IDs for `chat_id`.
    pub fn set_unread_reactions(&self, chat_id: &CanonicalChatId, message_ids: Vec<i64>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.unread_reactions.insert(chat_id.clone(), message_ids);
        }
    }

    /// Seeds a peer profile photo for `(chat_id, size)`.
    pub fn set_profile_photo(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        media: DownloadedMedia,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.profile_photos.insert((chat_id.clone(), size), media);
        }
    }

    /// Seeds top reaction catalog entries.
    pub fn set_top_reactions(&self, reactions: Vec<String>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.top_reactions = reactions;
        }
    }

    /// Seeds recent reaction catalog entries.
    pub fn set_recent_reactions(&self, reactions: Vec<String>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.recent_reactions = reactions;
        }
    }

    /// Seeds public poll voters for `(chat_id, message_id)`.
    pub fn set_poll_voters(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        voters: Vec<PollVoterInfo>,
        next_offset: Option<String>,
    ) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.poll_voters
                .insert((chat_id.clone(), message_id), (voters, next_offset));
        }
    }

    /// Marks whether `chat_id` is a forum supergroup.
    pub fn set_forum_chat(&self, chat_id: &CanonicalChatId, is_forum: bool) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.forum_chats.insert(chat_id.clone(), is_forum);
        }
    }

    /// Seeds forum topics for `chat_id`.
    pub fn set_topics(&self, chat_id: &CanonicalChatId, topics: Vec<ForumTopic>) {
        self.set_topics_for_chat(chat_id, topics);
    }

    /// Seeds Saved Messages dialogs for `list_chats(mode = "saved_dialogs")`.
    pub fn set_saved_dialogs(&self, dialogs: Vec<SavedDialogEntry>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.saved_dialogs = dialogs;
        }
    }

    /// Seeds eligible discussion groups for `list_chats(mode = "discussion_groups")`.
    pub fn set_discussion_groups(&self, groups: Vec<DiscussionGroupInfo>) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            st.discussion_groups = groups;
        }
    }

    /// Marks whether a user peer is a bot for `is_bot` and `contact_requests`.
    pub fn set_bot_peer(&self, peer_id: &CanonicalChatId, is_bot: bool) {
        if let Ok(mut st) = self.parity_read_state().lock() {
            if is_bot {
                st.bot_peers.insert(peer_id.clone());
            } else {
                st.bot_peers.remove(peer_id);
            }
        }
    }

    pub(crate) fn is_bot_marked(&self, peer_id: &CanonicalChatId) -> bool {
        self.parity_read_state()
            .lock()
            .is_ok_and(|st| st.bot_peers.contains(peer_id))
    }

    fn lock_parity_read(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, MockParityReadState>, SecurityError> {
        self.parity_read_state().lock().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "mock parity_read lock poisoned",
            )
        })
    }

    fn lookup_profile_photo(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
    ) -> Result<DownloadedMedia, SecurityError> {
        let st = self.lock_parity_read()?;
        let fallback = match size {
            ProfilePhotoSize::Big => ProfilePhotoSize::Small,
            ProfilePhotoSize::Small => ProfilePhotoSize::Big,
        };
        st.profile_photos
            .get(&(chat_id.clone(), size))
            .or_else(|| st.profile_photos.get(&(chat_id.clone(), fallback)))
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("peer {chat_id} has no profile photo"),
                )
            })
    }

    pub(crate) async fn transcribe_audio_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<AudioTranscription, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        if let Some(entry) = st.transcriptions.get(&(chat_id.clone(), message_id)) {
            return Ok(entry.clone());
        }
        drop(st);
        if self.snapshot_message(chat_id, message_id).is_some() {
            return Ok(AudioTranscription {
                chat_id: chat_id.clone(),
                message_id,
                transcription_id: message_id.saturating_mul(100),
                text: format!("Mock transcription for message {message_id}"),
                pending: false,
                trial_remains_num: None,
                trial_remains_until_date: None,
            });
        }
        Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("message {message_id} not found in {chat_id}"),
        ))
    }

    pub(crate) async fn rate_transcribed_audio_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        transcription_id: i64,
        good: bool,
    ) -> Result<AudioTranscriptionRating, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let mut st = self.lock_parity_read()?;
        st.transcription_ratings
            .push((chat_id.clone(), message_id, transcription_id, good));
        Ok(AudioTranscriptionRating {
            chat_id: chat_id.clone(),
            message_id,
            transcription_id,
            good,
            rated: true,
        })
    }

    pub(crate) async fn translate_message_mock(
        &self,
        chat_id: Option<&CanonicalChatId>,
        message_ids: Option<&[i64]>,
        text: Option<&str>,
        to_lang: &str,
    ) -> Result<TranslateMessageResult, SecurityError> {
        let lang_norm = to_lang.to_ascii_lowercase();
        let st = self.lock_parity_read()?;
        let translate_str = |src: &str| -> String {
            st.translations
                .get(&(src.to_string(), lang_norm.clone()))
                .cloned()
                .unwrap_or_else(|| format!("[{to_lang}] {src}"))
        };

        let items = match (chat_id, message_ids, text) {
            (Some(cid), Some(ids), None) => {
                let mut items = Vec::with_capacity(ids.len());
                for &id in ids {
                    let _ = to_msg_id_i32(id)?;
                    let msg = self.snapshot_message(cid, id).ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("message {id} not found in {cid}"),
                        )
                    })?;
                    items.push(TranslatedTextItem {
                        message_id: Some(id),
                        text: translate_str(&msg.text),
                        entities: Vec::new(),
                    });
                }
                items
            }
            (None, None, Some(raw_text)) => vec![TranslatedTextItem {
                message_id: None,
                text: translate_str(raw_text),
                entities: Vec::new(),
            }],
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "translate_message requires either (chat + message_ids) or text",
                ));
            }
        };

        Ok(TranslateMessageResult {
            chat_id: chat_id.cloned(),
            to_lang: to_lang.to_string(),
            items,
        })
    }

    pub(crate) async fn export_message_link_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        grouped: bool,
        thread: bool,
    ) -> Result<ExportedMessageLinkInfo, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        if let Some(link) = st.message_links.get(&(chat_id.clone(), message_id)) {
            return Ok(link.clone());
        }
        drop(st);
        if self.snapshot_message(chat_id, message_id).is_none() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} not found in {chat_id}"),
            ));
        }
        let mut query = Vec::new();
        if grouped {
            query.push("grouped=1".to_string());
        }
        if thread {
            query.push(format!("thread={message_id}"));
        }
        let suffix = if query.is_empty() {
            String::new()
        } else {
            format!("?{}", query.join("&"))
        };
        let link = format!("https://t.me/c/{}/{message_id}{suffix}", chat_id.as_str());
        Ok(ExportedMessageLinkInfo {
            chat_id: chat_id.clone(),
            message_id,
            html: format!("<a href=\"{link}\">link</a>"),
            link,
        })
    }

    pub(crate) async fn get_message_read_participants_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Vec<MessageReadParticipant>, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        Ok(st
            .read_participants
            .get(&(chat_id.clone(), message_id))
            .cloned()
            .unwrap_or_default())
    }

    pub(crate) async fn get_outbox_read_date_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<OutboxReadDateInfo, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        let date_ts = st
            .outbox_read_dates
            .get(&(chat_id.clone(), message_id))
            .copied()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("outbox read date not found for message {message_id} in {chat_id}"),
                )
            })?;
        Ok(OutboxReadDateInfo {
            chat_id: chat_id.clone(),
            message_id,
            date_ts,
        })
    }

    pub(crate) async fn get_message_reactions_list_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        reaction: Option<&str>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<MessageReactionsPage, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        let (all, next_offset) = st
            .message_reactions_list
            .get(&(chat_id.clone(), message_id))
            .cloned()
            .unwrap_or_default();
        let start = offset
            .and_then(|o| o.parse::<usize>().ok())
            .unwrap_or(0)
            .min(all.len());
        let mut filtered: Vec<MessageReactionEntry> = all
            .into_iter()
            .skip(start)
            .filter(|entry| reaction.is_none_or(|r| entry.reaction == r.trim()))
            .collect();
        filtered.truncate(limit.clamp(1, 100));
        Ok(MessageReactionsPage {
            chat_id: chat_id.clone(),
            message_id,
            count: filtered.len(),
            next_offset,
            reactions: filtered,
        })
    }

    pub(crate) async fn get_discussion_message_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<DiscussionThreadData, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let st = self.lock_parity_read()?;
        st.discussion_messages
            .get(&(chat_id.clone(), message_id))
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("discussion thread not found for message {message_id} in {chat_id}"),
                )
            })
    }

    pub(crate) async fn read_messages_scoped_mock(
        &self,
        chat_id: &CanonicalChatId,
        scope: &ReadMessagesScope,
    ) -> Result<Vec<Message>, SecurityError> {
        if let Some(tid) = scope.thread_id {
            let _ = to_msg_id_i32(tid)?;
        }
        if let Some(v) = scope.offset_id {
            let _ = to_bound_i32("offset_id", v)?;
        }
        if let Some(v) = scope.min_id {
            let _ = to_bound_i32("min_id", v)?;
        }
        if let Some(v) = scope.max_id {
            let _ = to_bound_i32("max_id", v)?;
        }
        let msgs = self.messages_snapshot(chat_id);
        let st = self.lock_parity_read()?;
        let thread_ids: Option<HashSet<i64>> = scope.thread_id.map(|tid| {
            st.thread_messages
                .get(&(chat_id.clone(), tid))
                .map(|ids| ids.iter().copied().collect())
                .unwrap_or_default()
        });

        let filter_set: Option<HashSet<i64>> = match scope.filter {
            ReadMessagesFilter::All => None,
            ReadMessagesFilter::UnreadMentions => Some(
                st.unread_mentions
                    .get(chat_id)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default(),
            ),
            ReadMessagesFilter::UnreadReactions => Some(
                st.unread_reactions
                    .get(chat_id)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default(),
            ),
        };

        let mut out: Vec<Message> = msgs
            .into_iter()
            .filter(|m| {
                let in_thread = match (scope.thread_id, thread_ids.as_ref()) {
                    (Some(tid), Some(explicit)) => {
                        explicit.contains(&m.id)
                            || m.reply_to
                                .as_ref()
                                .is_some_and(|r| r.reply_to_message_id == tid)
                    }
                    _ => true,
                };
                let in_filter = filter_set
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&m.id));
                let after_offset = scope.offset_id.is_none_or(|off| m.id < off);
                let above_min = scope.min_id.is_none_or(|min_id| m.id >= min_id);
                let below_max = scope.max_id.is_none_or(|max_id| m.id <= max_id);
                in_thread && in_filter && after_offset && above_min && below_max
            })
            .collect();

        out.sort_by_key(|m| std::cmp::Reverse(m.id));
        out.truncate(scope.limit.max(1));
        Ok(out)
    }

    pub(crate) async fn download_profile_photo_bytes_mock(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        let media = self.lookup_profile_photo(chat_id, size)?;
        if (media.bytes.len() as u64) > max_bytes {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "media size {} bytes exceeds media_max_bytes limit ({max_bytes} bytes)",
                    media.bytes.len()
                ),
            ));
        }
        Ok(media)
    }

    pub(crate) async fn download_profile_photo_mock(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        let media = self.lookup_profile_photo(chat_id, size)?;
        let cap = self.snapshot_media_max_bytes();
        if (media.bytes.len() as u64) > cap {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "media size {} bytes exceeds media_max_bytes limit ({cap} bytes)",
                    media.bytes.len()
                ),
            ));
        }
        tokio::fs::write(dest_path, &media.bytes)
            .await
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to write profile photo to {}: {err}",
                        dest_path.display()
                    ),
                )
            })?;
        Ok(dest_path.to_path_buf())
    }

    pub(crate) async fn get_reaction_catalog_by_mode_mock(
        &self,
        mode: ReactionCatalogMode,
        limit: usize,
    ) -> Result<Vec<String>, SecurityError> {
        let st = self.lock_parity_read()?;
        let clamped = limit.clamp(1, 100);
        let mut out = match mode {
            ReactionCatalogMode::Top => {
                if st.top_reactions.is_empty() {
                    vec!["👍".to_string(), "❤️".to_string(), "🔥".to_string()]
                } else {
                    st.top_reactions.clone()
                }
            }
            ReactionCatalogMode::Recent => {
                if st.recent_reactions.is_empty() {
                    vec!["👍".to_string(), "🎉".to_string()]
                } else {
                    st.recent_reactions.clone()
                }
            }
            ReactionCatalogMode::Available => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "available reaction catalog requires a target chat",
                ));
            }
        };
        out.truncate(clamped);
        Ok(out)
    }

    pub(crate) async fn get_poll_voters_mock(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        option_index: Option<usize>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<PollVotersPage, SecurityError> {
        let _ = to_msg_id_i32(message_id)?;
        let poll = self.snapshot_poll(chat_id, message_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("poll message {message_id} not found in {chat_id}"),
            )
        })?;
        if !poll.public_voters {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("poll {message_id} in {chat_id} does not expose public voters"),
            ));
        }
        if let Some(idx) = option_index
            && idx >= poll.options.len()
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("poll option index out of range: {idx}"),
            ));
        }

        let st = self.lock_parity_read()?;
        let (all, next_offset) = st
            .poll_voters
            .get(&(chat_id.clone(), message_id))
            .cloned()
            .unwrap_or_default();
        let start = offset
            .and_then(|o| o.parse::<usize>().ok())
            .unwrap_or(0)
            .min(all.len());
        let mut voters: Vec<PollVoterInfo> = all
            .into_iter()
            .skip(start)
            .filter(|v| option_index.is_none_or(|idx| v.option_indices.contains(&idx)))
            .collect();
        voters.truncate(limit.clamp(1, 100));
        Ok(PollVotersPage {
            count: voters.len(),
            next_offset,
            voters,
        })
    }

    pub(crate) async fn list_unread_dialogs_mock(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadDialogCandidate>, SecurityError> {
        let dialogs = self.snapshot_dialogs();
        let st = self.lock_parity_read()?;
        let mut out = Vec::new();
        for dialog in dialogs {
            if dialog.unread_count == 0 {
                continue;
            }
            let is_forum = st
                .forum_chats
                .get(&dialog.chat_id)
                .copied()
                .unwrap_or_else(|| self.snapshot_has_topics(&dialog.chat_id));
            out.push(UnreadDialogCandidate { dialog, is_forum });
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    pub(crate) async fn list_saved_dialogs_mock(
        &self,
        limit: usize,
    ) -> Result<Vec<SavedDialogEntry>, SecurityError> {
        let st = self.lock_parity_read()?;
        let mut out = st.saved_dialogs.clone();
        out.truncate(limit);
        Ok(out)
    }

    pub(crate) async fn list_discussion_groups_mock(
        &self,
        limit: usize,
    ) -> Result<Vec<DiscussionGroupInfo>, SecurityError> {
        let st = self.lock_parity_read()?;
        let mut out = st.discussion_groups.clone();
        out.truncate(limit);
        Ok(out)
    }

    pub(crate) async fn list_contact_request_candidates_mock(
        &self,
        limit: usize,
    ) -> Result<Vec<ContactRequestCandidate>, SecurityError> {
        let dialogs = self.snapshot_dialogs();
        let st = self.lock_parity_read()?;
        let mut out = Vec::new();
        for dialog in dialogs {
            if dialog.kind != PeerKind::User {
                continue;
            }
            let is_bot = st.bot_peers.contains(&dialog.chat_id)
                || self.snapshot_is_user_bot(&dialog.chat_id);
            let last_message = self
                .messages_snapshot(&dialog.chat_id)
                .into_iter()
                .max_by(|a, b| a.date_ts.cmp(&b.date_ts).then_with(|| a.id.cmp(&b.id)));
            out.push(ContactRequestCandidate {
                dialog,
                is_bot,
                last_message,
            });
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }
}
