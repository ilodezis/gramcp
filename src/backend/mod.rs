pub mod entities;
pub mod grammers;
pub mod grammers_parity_read;
pub mod grammers_parity_write;
pub mod mock;
pub mod mock_parity_read;
pub mod mock_parity_write;

use std::path::{Path, PathBuf};

use async_trait::async_trait;

use crate::backend::entities::{FormattedText, MessageTargetKind, prepare_outgoing_text};
use crate::config::SignatureConfig;
use crate::types::{
    AccountSession, AccountSettingsQuery, AccountSettingsResult, BackendStatus, BoostsQuery,
    BoostsResult, BusinessQuery, BusinessQueryResult, ButtonPressOutcome, CanonicalChatId,
    ChatActionKind, ChatAdminQuery, ChatAdminResult, ChatFolder, ChatInfo, ChatMember,
    ChatOrganizeAction, ContactAction, ContactEntry, Dialog, DownloadedMedia, DraftMessage,
    EditChatSettingsAction, FactCheckAction, ForumTopic, GroupCallInfo, InlineQueryResultSet,
    InviteLinkAction, InviteLinkInfo, JoinOrCreateAction, JoinOrCreateOutcome,
    ManageBusinessAction, ManageBusinessOutcome, Message, MessageEntity, ModerateMemberAction,
    ParseMode, PeerRef, PollActionKind, PollInfo, ProfileUpdateAction, PublishStoryAction,
    PublishStoryOutcome, ReportContentAction, ReportOutcome, ResolvedPeer, SavedGiftTarget,
    SavedStarGiftInfo, SecurityError, SecurityReason, StarsAction, StarsActionOutcome, StarsQuery,
    StarsQueryResult, StickersQuery, StickersResult, StoriesQuery, StoriesResult,
    StoryInteractAction, StructuredMessage, TopicAction, UpdateEvent, UpdatePrivacyAction,
    UserProfile, WebPreview,
};
use crate::types_parity_read::{
    AudioTranscription, AudioTranscriptionRating, ContactRequestCandidate, DiscussionGroupInfo,
    DiscussionThreadData, ExportedMessageLinkInfo, MessageReactionEntry, MessageReactionsPage,
    MessageReadParticipant, OutboxReadDateInfo, PollVotersPage, ProfilePhotoSize,
    ReactionCatalogMode, ReadMessagesScope, SavedDialogEntry, TranslateMessageResult,
    UnreadDialogCandidate,
};
use crate::types_parity_write::{
    ChannelUpdatesPage, ExtendedMediaPayload, ExtendedMediaSend, MyChatRoleInfo, RawUpdatesState,
    SavedMusicResult, SendMediaMode, SuggestedChatFolder,
};

/// Extracts an invite hash from a `t.me/+...`, `t.me/joinchat/...`, or non-numeric `+...` target string.
pub(crate) fn extract_invite_hash(target: &str) -> Option<String> {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    let mut matched_url_prefix = false;
    let raw_hash = [
        "https://t.me/+",
        "http://t.me/+",
        "t.me/+",
        "https://www.t.me/+",
        "http://www.t.me/+",
        "www.t.me/+",
        "https://t.me/joinchat/",
        "http://t.me/joinchat/",
        "t.me/joinchat/",
        "https://www.t.me/joinchat/",
        "http://www.t.me/joinchat/",
        "www.t.me/joinchat/",
        "https://telegram.me/+",
        "http://telegram.me/+",
        "telegram.me/+",
        "https://www.telegram.me/+",
        "http://www.telegram.me/+",
        "www.telegram.me/+",
        "https://telegram.me/joinchat/",
        "http://telegram.me/joinchat/",
        "telegram.me/joinchat/",
        "https://www.telegram.me/joinchat/",
        "http://www.telegram.me/joinchat/",
        "www.telegram.me/joinchat/",
        "https://telegram.dog/+",
        "http://telegram.dog/+",
        "telegram.dog/+",
        "https://www.telegram.dog/+",
        "http://www.telegram.dog/+",
        "www.telegram.dog/+",
        "https://telegram.dog/joinchat/",
        "http://telegram.dog/joinchat/",
        "telegram.dog/joinchat/",
        "https://www.telegram.dog/joinchat/",
        "http://www.telegram.dog/joinchat/",
        "www.telegram.dog/joinchat/",
    ]
    .iter()
    .find_map(|prefix| {
        if lower.starts_with(prefix) {
            matched_url_prefix = true;
            Some(&trimmed[prefix.len()..])
        } else {
            None
        }
    })
    .or_else(|| trimmed.strip_prefix('+'))?;

    let without_query_or_fragment = if matched_url_prefix {
        raw_hash.split(['?', '#']).next().unwrap_or("")
    } else {
        raw_hash
    };
    let clean = without_query_or_fragment.trim_end_matches('/').trim();
    if clean.is_empty() || clean.chars().any(char::is_whitespace) || clean.contains(['/', '?', '#'])
    {
        return None;
    }
    if !matched_url_prefix && !clean.chars().any(|c| !c.is_ascii_digit()) {
        return None;
    }
    Some(clean.to_string())
}

/// Normalizes a Telegram Business chat link URL or slug into its bare slug component.
pub(crate) fn normalize_business_link_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let stripped = [
        "https://t.me/m/",
        "http://t.me/m/",
        "t.me/m/",
        "https://telegram.me/m/",
        "http://telegram.me/m/",
        "telegram.me/m/",
    ]
    .iter()
    .find_map(|prefix| lower.starts_with(prefix).then(|| &trimmed[prefix.len()..]))
    .unwrap_or(trimmed);
    stripped.trim_matches('/').to_string()
}

/// Extracts a public Telegram `@username` (without leading `@`) from `t.me/<user>` URLs when not an invite link.
pub(crate) fn extract_public_tme_username(target: &str) -> Option<String> {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = [
        "https://t.me/",
        "http://t.me/",
        "t.me/",
        "https://telegram.me/",
        "http://telegram.me/",
        "telegram.me/",
        "https://telegram.dog/",
        "http://telegram.dog/",
        "telegram.dog/",
    ]
    .iter()
    .find_map(|prefix| lower.starts_with(prefix).then(|| &trimmed[prefix.len()..]))?;

    let seg = rest
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');
    if seg.is_empty()
        || seg.contains('/')
        || seg.starts_with('+')
        || seg.eq_ignore_ascii_case("joinchat")
    {
        return None;
    }
    if PeerRef::parse(&format!("@{seg}")).is_ok() {
        Some(seg.to_string())
    } else {
        None
    }
}

/// Result of probing Telegram for a basic-group <-> supergroup migration counterpart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationProbe {
    /// Telegram reported a linked migration counterpart (`old <-> new`).
    Found(CanonicalChatId),
    /// Telegram confirmed no migration counterpart exists for this peer.
    None,
    /// Supergroup/channel peer is not yet cached in the local session, so no RPC could be sent.
    Uncached,
}

/// Abstract Telegram client backend implemented by live MTProto transport and `MockBackend`.
#[async_trait]
pub trait TelegramBackend: Send + Sync + 'static {
    /// Reports whether the backend transport loop is currently healthy.
    fn is_healthy(&self) -> bool {
        true
    }

    /// Returns whether the given user peer is cached/known as a bot account.
    async fn is_bot(&self, _peer: &CanonicalChatId) -> bool {
        false
    }

    async fn self_user_id(&self) -> Result<Option<CanonicalChatId>, SecurityError> {
        Ok(None)
    }

    /// Returns the other half of a basic-group to supergroup upgrade for `chat_id`, if Telegram
    /// reports one: the new supergroup id for a deactivated basic group, or the former basic
    /// group id for a supergroup. Policy treats both ids as one peer for blacklist and whitelist.
    async fn chat_migration_counterpart(
        &self,
        _chat_id: &CanonicalChatId,
    ) -> Result<MigrationProbe, SecurityError> {
        Ok(MigrationProbe::None)
    }
    async fn check_chat_invite(
        &self,
        _hash_or_url: &str,
    ) -> Result<Option<CanonicalChatId>, SecurityError> {
        Ok(None)
    }

    async fn get_status(&self) -> Result<BackendStatus, SecurityError>;
    async fn get_updates(
        &self,
        limit: usize,
        offset: Option<i64>,
    ) -> Result<Vec<UpdateEvent>, SecurityError>;
    async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError>;
    async fn terminate_session(&self, session_hash: i64) -> Result<bool, SecurityError>;

    async fn resolve_username(&self, username: &str) -> Result<ResolvedPeer, SecurityError>;
    async fn resolve_peer(&self, peer: &PeerRef) -> Result<ResolvedPeer, SecurityError>;
    async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError>;
    async fn search_dialogs(&self, query: &str, limit: usize)
    -> Result<Vec<Dialog>, SecurityError>;
    async fn get_chat_info(&self, chat_id: &CanonicalChatId) -> Result<ChatInfo, SecurityError>;
    async fn get_chat_members(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ChatMember>, SecurityError>;
    async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError>;
    async fn get_user(&self, peer: &CanonicalChatId) -> Result<UserProfile, SecurityError>;
    async fn manage_contact(&self, action: ContactAction) -> Result<ContactEntry, SecurityError>;

    async fn read_messages(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_id: Option<i64>,
    ) -> Result<Vec<Message>, SecurityError>;
    async fn search_messages(
        &self,
        chat_id: Option<&CanonicalChatId>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Message>, SecurityError>;
    async fn get_message_meta(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Message, SecurityError>;
    async fn get_messages_by_id(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<Message>, SecurityError> {
        let mut out = Vec::with_capacity(message_ids.len());
        for &id in message_ids {
            match self.get_message_meta(chat_id, id).await {
                Ok(msg) => out.push(msg),
                Err(err) if err.reason == SecurityReason::InvalidInput => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }
    /// Fetches one message by its account-global id without naming a peer.
    ///
    /// Telegram resolves ids for private chats and basic groups through the account-wide message box,
    /// so the result exposes the message's real chat and sender. Channel and supergroup ids are not
    /// global and are never returned by this lookup.
    async fn get_message_by_global_id(&self, _message_id: i64) -> Result<Message, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "global message lookup not implemented by backend",
        ))
    }
    async fn download_media_bytes(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError>;
    async fn download_media(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError>;
    async fn get_web_preview(&self, url: &str) -> Result<WebPreview, SecurityError>;

    async fn send_message(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError>;
    async fn send_media(
        &self,
        chat_id: &CanonicalChatId,
        file_path: &Path,
        caption: Option<&str>,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError>;
    async fn send_structured(
        &self,
        chat_id: &CanonicalChatId,
        payload: &StructuredMessage,
    ) -> Result<i64, SecurityError>;
    async fn edit_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        text: &str,
        entities: &[MessageEntity],
    ) -> Result<(), SecurityError>;
    async fn forward_messages(
        &self,
        from_chat_id: &CanonicalChatId,
        to_chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<i64>, SecurityError>;
    async fn send_typing(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatActionKind,
    ) -> Result<(), SecurityError>;
    async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError>;
    async fn save_draft(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<(), SecurityError>;
    async fn clear_drafts(&self, chat_id: Option<&CanonicalChatId>) -> Result<(), SecurityError>;
    async fn delete_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
        revoke: bool,
    ) -> Result<usize, SecurityError>;

    async fn send_reaction(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        emoji: Option<&str>,
        big: bool,
    ) -> Result<(), SecurityError>;
    async fn get_reaction_catalog(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<String>, SecurityError>;
    async fn get_poll(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<PollInfo, SecurityError>;
    async fn poll_action(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        action: PollActionKind,
    ) -> Result<PollInfo, SecurityError>;
    async fn transform_message(
        &self,
        text: &str,
        parse_mode: ParseMode,
        signature: &SignatureConfig,
        target: MessageTargetKind,
    ) -> Result<FormattedText, SecurityError> {
        prepare_outgoing_text(text, parse_mode, signature, target)
    }
    async fn inline_query(
        &self,
        bot: &CanonicalChatId,
        chat_id: Option<&CanonicalChatId>,
        query: &str,
        offset: Option<&str>,
    ) -> Result<InlineQueryResultSet, SecurityError>;
    async fn inline_query_send(
        &self,
        chat_id: &CanonicalChatId,
        query_id: i64,
        result_id: &str,
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError>;
    async fn press_button(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        callback_data: Option<&[u8]>,
        button_text: Option<&str>,
    ) -> Result<ButtonPressOutcome, SecurityError>;

    async fn organize_chat(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatOrganizeAction,
    ) -> Result<(), SecurityError>;
    async fn mark_as_read(
        &self,
        chat_id: &CanonicalChatId,
        max_id: Option<i64>,
    ) -> Result<(), SecurityError>;
    async fn pin_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        pin: bool,
        notify: bool,
    ) -> Result<(), SecurityError>;
    async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError>;
    async fn save_folder(&self, folder: &ChatFolder) -> Result<ChatFolder, SecurityError>;
    async fn delete_folder(&self, folder_id: i32) -> Result<bool, SecurityError>;

    async fn list_topics(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ForumTopic>, SecurityError>;
    async fn manage_topic(
        &self,
        chat_id: &CanonicalChatId,
        action: TopicAction,
    ) -> Result<ForumTopic, SecurityError>;
    async fn delete_topic(
        &self,
        chat_id: &CanonicalChatId,
        topic_id: i32,
    ) -> Result<bool, SecurityError>;

    // Domain 8: Groups & Moderation (8)
    async fn get_chat_admin(
        &self,
        chat_id: &CanonicalChatId,
        query: ChatAdminQuery,
    ) -> Result<ChatAdminResult, SecurityError>;
    async fn join_or_create_chat(
        &self,
        action: JoinOrCreateAction,
    ) -> Result<JoinOrCreateOutcome, SecurityError>;
    async fn leave_chat(&self, chat_id: &CanonicalChatId) -> Result<(), SecurityError>;
    async fn edit_chat_settings(
        &self,
        chat_id: &CanonicalChatId,
        action: EditChatSettingsAction,
    ) -> Result<(), SecurityError>;
    async fn moderate_member(
        &self,
        chat_id: &CanonicalChatId,
        action: ModerateMemberAction,
    ) -> Result<(), SecurityError>;
    async fn manage_invite_link(
        &self,
        chat_id: &CanonicalChatId,
        action: InviteLinkAction,
    ) -> Result<InviteLinkInfo, SecurityError>;
    async fn manage_fact_check(
        &self,
        chat_id: &CanonicalChatId,
        action: FactCheckAction,
    ) -> Result<(), SecurityError>;
    async fn report_content(
        &self,
        action: ReportContentAction,
    ) -> Result<ReportOutcome, SecurityError>;

    // Domain 9: Stories (4)
    async fn get_stories(&self, query: StoriesQuery) -> Result<StoriesResult, SecurityError>;
    async fn interact_story(&self, action: StoryInteractAction) -> Result<(), SecurityError>;
    async fn publish_story(
        &self,
        action: PublishStoryAction,
    ) -> Result<PublishStoryOutcome, SecurityError>;
    async fn delete_stories(
        &self,
        peer_id: &CanonicalChatId,
        story_ids: &[i32],
    ) -> Result<Vec<i32>, SecurityError>;

    // Domain 10: Stickers, Boosts, Calls (3)
    async fn get_stickers(&self, query: StickersQuery) -> Result<StickersResult, SecurityError>;
    async fn get_boosts(&self, query: BoostsQuery) -> Result<BoostsResult, SecurityError>;
    async fn get_group_call(
        &self,
        chat_id: &CanonicalChatId,
        include_participants: bool,
        limit: usize,
    ) -> Result<GroupCallInfo, SecurityError>;

    // Domain 11: Profile & Privacy (3)
    async fn get_account_settings(
        &self,
        query: AccountSettingsQuery,
    ) -> Result<AccountSettingsResult, SecurityError>;
    async fn update_profile(&self, action: ProfileUpdateAction) -> Result<(), SecurityError>;
    async fn update_privacy(&self, action: UpdatePrivacyAction) -> Result<(), SecurityError>;

    // Domain 12: Business (3)
    async fn get_business(
        &self,
        query: BusinessQuery,
    ) -> Result<BusinessQueryResult, SecurityError>;
    async fn manage_business(
        &self,
        action: ManageBusinessAction,
    ) -> Result<ManageBusinessOutcome, SecurityError>;
    async fn delete_business_link(&self, slug: &str) -> Result<bool, SecurityError>;

    // Domain 13: Stars & Gifts (2)
    async fn get_stars(&self, query: StarsQuery) -> Result<StarsQueryResult, SecurityError>;
    async fn inspect_saved_star_gift(
        &self,
        _target: &SavedGiftTarget,
    ) -> Result<Option<SavedStarGiftInfo>, SecurityError> {
        Ok(None)
    }
    async fn stars_action(&self, action: StarsAction) -> Result<StarsActionOutcome, SecurityError>;

    // Parity Read Extensions (Read / Interactive / Voice / Translate / Threads / Profile Photos)
    async fn transcribe_audio(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
    ) -> Result<AudioTranscription, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "transcribe_audio not implemented on backend",
        ))
    }

    async fn rate_transcribed_audio(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
        _transcription_id: i64,
        _good: bool,
    ) -> Result<AudioTranscriptionRating, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "rate_transcribed_audio not implemented on backend",
        ))
    }

    async fn translate_message(
        &self,
        _chat_id: Option<&CanonicalChatId>,
        _message_ids: Option<&[i64]>,
        _text: Option<&str>,
        _to_lang: &str,
    ) -> Result<TranslateMessageResult, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "translate_message not implemented on backend",
        ))
    }

    async fn export_message_link(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
        _grouped: bool,
        _thread: bool,
    ) -> Result<ExportedMessageLinkInfo, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "export_message_link not implemented on backend",
        ))
    }

    async fn get_message_read_participants(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
    ) -> Result<Vec<MessageReadParticipant>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_message_read_participants not implemented on backend",
        ))
    }

    async fn get_outbox_read_date(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
    ) -> Result<OutboxReadDateInfo, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_outbox_read_date not implemented on backend",
        ))
    }

    async fn get_message_reactions_list(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
        _reaction: Option<&str>,
        _offset: Option<&str>,
        _limit: usize,
    ) -> Result<MessageReactionsPage, SecurityError> {
        let _ = std::marker::PhantomData::<MessageReactionEntry>;
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_message_reactions_list not implemented on backend",
        ))
    }

    async fn get_discussion_message(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
    ) -> Result<DiscussionThreadData, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_discussion_message not implemented on backend",
        ))
    }

    async fn read_messages_scoped(
        &self,
        _chat_id: &CanonicalChatId,
        _scope: &ReadMessagesScope,
    ) -> Result<Vec<Message>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "read_messages_scoped not implemented on backend",
        ))
    }

    async fn download_profile_photo_bytes(
        &self,
        _chat_id: &CanonicalChatId,
        _size: ProfilePhotoSize,
        _max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "download_profile_photo_bytes not implemented on backend",
        ))
    }

    async fn download_profile_photo(
        &self,
        _chat_id: &CanonicalChatId,
        _size: ProfilePhotoSize,
        _dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "download_profile_photo not implemented on backend",
        ))
    }

    async fn get_reaction_catalog_by_mode(
        &self,
        _mode: ReactionCatalogMode,
        _limit: usize,
    ) -> Result<Vec<String>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_reaction_catalog_by_mode not implemented on backend",
        ))
    }

    async fn get_poll_voters(
        &self,
        _chat_id: &CanonicalChatId,
        _message_id: i64,
        _option_index: Option<usize>,
        _offset: Option<&str>,
        _limit: usize,
    ) -> Result<PollVotersPage, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "get_poll_voters not implemented on backend",
        ))
    }

    async fn list_unread_dialogs(
        &self,
        _limit: usize,
    ) -> Result<Vec<UnreadDialogCandidate>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "list_unread_dialogs not implemented on backend",
        ))
    }

    async fn list_saved_dialogs(
        &self,
        _limit: usize,
    ) -> Result<Vec<SavedDialogEntry>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "list_saved_dialogs not implemented on backend",
        ))
    }

    async fn list_discussion_groups(
        &self,
        _limit: usize,
    ) -> Result<Vec<DiscussionGroupInfo>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "list_discussion_groups not implemented on backend",
        ))
    }

    async fn list_contact_request_candidates(
        &self,
        _limit: usize,
    ) -> Result<Vec<ContactRequestCandidate>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "list_contact_request_candidates not implemented on backend",
        ))
    }

    // Extended parity-write operations (default-implemented for backwards compatibility)
    async fn send_message_scheduled(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
        schedule_date: Option<i32>,
    ) -> Result<i64, SecurityError> {
        if schedule_date.is_none() {
            return self
                .send_message(chat_id, text, entities, reply_to_message_id)
                .await;
        }
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "scheduled messages not implemented by backend",
        ))
    }

    async fn send_media_extended(
        &self,
        chat_id: &CanonicalChatId,
        request: &ExtendedMediaSend,
    ) -> Result<Vec<i64>, SecurityError> {
        if request.schedule_date.is_none()
            && let ExtendedMediaPayload::Single {
                file_path,
                mode: SendMediaMode::Auto,
                ..
            } = &request.payload
        {
            let id = self
                .send_media(
                    chat_id,
                    file_path,
                    request.caption.as_deref(),
                    &request.entities,
                    request.reply_to_message_id,
                )
                .await?;
            return Ok(vec![id]);
        }
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "extended media send not implemented by backend",
        ))
    }

    async fn get_scheduled_messages(
        &self,
        _chat_id: &CanonicalChatId,
    ) -> Result<Vec<Message>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "scheduled history not implemented by backend",
        ))
    }

    async fn delete_scheduled_messages(
        &self,
        _chat_id: &CanonicalChatId,
        _message_ids: &[i64],
    ) -> Result<usize, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "scheduled message deletion not implemented by backend",
        ))
    }

    async fn mark_dialog_unread(
        &self,
        _chat_id: &CanonicalChatId,
        _unread: bool,
    ) -> Result<(), SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "mark_dialog_unread not implemented by backend",
        ))
    }

    async fn get_suggested_folders(&self) -> Result<Vec<SuggestedChatFolder>, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "suggested folders not implemented by backend",
        ))
    }

    async fn reorder_folders(&self, _order: &[i32]) -> Result<(), SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "folder reordering not implemented by backend",
        ))
    }

    async fn toggle_folder_tags(&self, _enabled: bool) -> Result<(), SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "folder tag toggling not implemented by backend",
        ))
    }

    async fn get_updates_state(&self) -> Result<RawUpdatesState, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "updates state query not implemented by backend",
        ))
    }

    async fn get_channel_updates(
        &self,
        _chat_id: &CanonicalChatId,
        _limit: usize,
        _offset_pts: Option<i64>,
    ) -> Result<ChannelUpdatesPage, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "channel updates not implemented by backend",
        ))
    }

    async fn get_my_chat_role(
        &self,
        _chat_id: &CanonicalChatId,
    ) -> Result<MyChatRoleInfo, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "my_role query not implemented by backend",
        ))
    }

    async fn get_saved_music(
        &self,
        _user_id: &CanonicalChatId,
        _offset: i32,
        _limit: usize,
    ) -> Result<SavedMusicResult, SecurityError> {
        Err(SecurityError::new(
            SecurityReason::UpstreamError,
            "saved music query not implemented by backend",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::extract_invite_hash;

    #[test]
    fn extract_invite_hash_strips_query_and_fragment_on_url_prefixes_including_www() {
        assert_eq!(
            extract_invite_hash("https://t.me/+AbCdEf123?x=1"),
            Some("AbCdEf123".to_string())
        );
        assert_eq!(
            extract_invite_hash("https://t.me/joinchat/XYZ_99#frag"),
            Some("XYZ_99".to_string())
        );
        assert_eq!(
            extract_invite_hash("https://t.me/+AbCdEf123/?next=/a%20b#frag"),
            Some("AbCdEf123".to_string())
        );
        assert_eq!(
            extract_invite_hash("https://www.t.me/+AbCdEf123?x=1"),
            Some("AbCdEf123".to_string())
        );
        assert_eq!(
            extract_invite_hash("http://www.telegram.me/joinchat/XYZ_99?x=1#top"),
            Some("XYZ_99".to_string())
        );
        assert_eq!(
            extract_invite_hash("www.telegram.dog/+DogHash99#section"),
            Some("DogHash99".to_string())
        );

        // Bare numeric phone-like tokens and malformed invite paths remain rejected.
        assert_eq!(extract_invite_hash("+123456"), None);
        assert_eq!(extract_invite_hash("+AbCdEf?x=1"), None);
        assert_eq!(extract_invite_hash("https://t.me/+AbCdEf/extra"), None);
        assert_eq!(extract_invite_hash("https://t.me/+Ab Cd?x=1"), None);
    }
}
