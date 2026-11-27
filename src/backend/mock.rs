use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use base64::Engine;
use jiff::Timestamp;

use crate::backend::TelegramBackend;
use crate::backend::mock_parity_read::MockParityReadState;
use crate::backend::mock_parity_write::MockParityWriteState;
use crate::types::{
    AccountSession, AccountSettingsQuery, AccountSettingsResult, BackendStatus, BoostEntry,
    BoostsQuery, BoostsResult, BusinessChatLinkInfo, BusinessQuery, BusinessQueryResult,
    ButtonPressOutcome, CanonicalChatId, ChatActionKind, ChatAdminLogEntry, ChatAdminQuery,
    ChatAdminResult, ChatBoostStatus, ChatFolder, ChatInfo, ChatMember, ChatOrganizeAction,
    ChatStatsSummary, ContactAction, ContactEntry, Dialog, DownloadedMedia, DraftMessage,
    EditChatSettingsAction, FactCheckAction, ForumTopic, GlobalPrivacyInfo, GroupCallInfo,
    InlineQueryResultSet, InviteLinkAction, InviteLinkInfo, JoinOrCreateAction,
    JoinOrCreateOutcome, ManageBusinessAction, ManageBusinessOutcome, MediaKind, MediaMeta,
    Message, MessageEntity, ModerateMemberAction, MyBoostSlot, PaidReactionPrivacyMode, PeerKind,
    PeerRef, PollActionKind, PollInfo, PollOptionInfo, PrivacyRuleSpec, ProfileUpdateAction,
    PublishStoryAction, PublishStoryOutcome, QuickReplyInfo, ReactionCount, ReplyInfo,
    ReportContentAction, ReportOutcome, ResolvedPeer, SavedGiftTarget, SavedStarGiftInfo,
    SecurityError, SecurityReason, StarGiftInfo, StarsAction, StarsActionOutcome, StarsBalanceInfo,
    StarsQuery, StarsQueryResult, StarsSubscriptionInfo, StarsTopupOptionInfo,
    StarsTransactionInfo, StickerItemInfo, StickerSetDetail, StickersQuery, StickersResult,
    StoriesQuery, StoriesResult, StoryInteractAction, StoryItemInfo, StoryViewCount,
    StoryViewEntry, StructuredMessage, TopicAction, UpdateEvent, UpdatePrivacyAction, UserProfile,
    WebPreview,
};
use crate::types_parity_read::{
    AudioTranscription, AudioTranscriptionRating, ContactRequestCandidate, DiscussionGroupInfo,
    DiscussionThreadData, ExportedMessageLinkInfo, MessageReactionsPage, MessageReadParticipant,
    OutboxReadDateInfo, PollVotersPage, ProfilePhotoSize, ReactionCatalogMode, ReadMessagesScope,
    SavedDialogEntry, TranslateMessageResult, UnreadDialogCandidate,
};
use crate::types_parity_write::{
    ChannelUpdatesPage, ExtendedMediaSend, MyChatRoleInfo, RawUpdatesState, SavedMusicResult,
    SuggestedChatFolder,
};

/// Stateful thread-safe mock implementation of `TelegramBackend` for unit and integration tests.
#[derive(Debug, Clone, Default)]
pub struct MockBackend {
    pub(super) state: Arc<RwLock<MockState>>,
    parity_read: Arc<Mutex<MockParityReadState>>,
    pub(super) parity_write: Arc<RwLock<MockParityWriteState>>,
}

#[derive(Debug, Default)]
pub(super) struct MockState {
    pub(super) next_message_id: i64,
    next_topic_id: i32,
    next_story_id: i32,
    next_peer_seq: i64,
    pub(super) self_user_id: Option<CanonicalChatId>,
    invite_previews: HashMap<String, CanonicalChatId>,
    hidden_invite_targets: HashMap<String, CanonicalChatId>,
    status: Option<BackendStatus>,
    pub(super) dialogs: HashMap<CanonicalChatId, Dialog>,
    chat_infos: HashMap<CanonicalChatId, ChatInfo>,
    pub(super) chat_members: HashMap<CanonicalChatId, Vec<ChatMember>>,
    pub(super) messages: HashMap<CanonicalChatId, Vec<Message>>,
    username_map: HashMap<String, ResolvedPeer>,
    drafts: Vec<DraftMessage>,
    deleted_ids: HashMap<CanonicalChatId, Vec<i64>>,
    deleted_calls: Vec<(CanonicalChatId, Vec<i64>, bool)>,
    updates: Vec<UpdateEvent>,
    sessions: Vec<AccountSession>,
    contacts: HashMap<CanonicalChatId, ContactEntry>,
    blocked_users: HashSet<CanonicalChatId>,
    users: HashMap<CanonicalChatId, UserProfile>,
    media_bytes: HashMap<(CanonicalChatId, i64), DownloadedMedia>,
    web_previews: HashMap<String, WebPreview>,
    typing_actions: Vec<(CanonicalChatId, ChatActionKind)>,
    pinned_messages: HashMap<CanonicalChatId, Vec<i64>>,
    polls: HashMap<(CanonicalChatId, i64), PollInfo>,
    inline_results: HashMap<CanonicalChatId, InlineQueryResultSet>,
    inline_query_map: HashMap<i64, InlineQueryResultSet>,
    button_outcomes: HashMap<(CanonicalChatId, i64), ButtonPressOutcome>,
    folders: HashMap<i32, ChatFolder>,
    topics: HashMap<CanonicalChatId, Vec<ForumTopic>>,
    admin_logs: HashMap<CanonicalChatId, Vec<ChatAdminLogEntry>>,
    invite_links: HashMap<CanonicalChatId, Vec<InviteLinkInfo>>,
    chat_stats: HashMap<CanonicalChatId, ChatStatsSummary>,
    fact_checks: HashMap<(CanonicalChatId, i32), String>,
    reports: Vec<ReportContentAction>,
    stories: HashMap<CanonicalChatId, Vec<StoryItemInfo>>,
    story_views: HashMap<(CanonicalChatId, i32), Vec<StoryViewEntry>>,
    stealth_active_until: Option<i64>,
    sticker_sets: Vec<StickerSetDetail>,
    recent_stickers: Vec<StickerItemInfo>,
    my_boosts: Vec<MyBoostSlot>,
    boost_statuses: HashMap<CanonicalChatId, ChatBoostStatus>,
    boost_lists: HashMap<CanonicalChatId, Vec<BoostEntry>>,
    group_calls: HashMap<CanonicalChatId, GroupCallInfo>,
    global_privacy: GlobalPrivacyInfo,
    emoji_statuses: Vec<i64>,
    default_reaction: Option<String>,
    privacy_rules: HashMap<String, Vec<PrivacyRuleSpec>>,
    paid_reaction_privacy: Option<(PaidReactionPrivacyMode, Option<CanonicalChatId>)>,
    quick_replies: Vec<QuickReplyInfo>,
    quick_reply_messages: HashMap<i32, Vec<Message>>,
    business_links: Vec<BusinessChatLinkInfo>,
    business_link_peers: HashMap<String, CanonicalChatId>,
    stars_balance: i64,
    stars_transactions: Vec<StarsTransactionInfo>,
    stars_subscriptions: Vec<StarsSubscriptionInfo>,
    stars_topup_options: Vec<StarsTopupOptionInfo>,
    available_gifts: Vec<StarGiftInfo>,
    saved_gifts: Vec<SavedStarGiftInfo>,
    pub(super) fail_next_send: Option<SecurityError>,
    pub(super) fail_next_self_user_id: Option<SecurityError>,
    delay_send_ms: u64,
    pub(super) fail_next_media: Option<SecurityError>,
    fail_next_forward: Option<SecurityError>,
    fail_next_leave: Option<SecurityError>,
    healthy: bool,
    media_max_bytes: u64,
    read_messages_calls: usize,
    get_messages_by_id_calls: usize,
    message_rpc_calls: Vec<&'static str>,
    resolve_username_calls: AtomicUsize,
    read_receipts: Vec<(CanonicalChatId, Option<i64>)>,
    poll_correct_answers: HashMap<(CanonicalChatId, i64), Option<usize>>,
}

fn assert_valid_peer_id_kind(chat_id: &CanonicalChatId, kind: PeerKind) {
    match kind {
        PeerKind::Supergroup | PeerKind::Channel => {
            debug_assert!(
                chat_id.is_supergroup_or_channel(),
                "PeerKind::{kind:?} requires Bot-API supergroup/channel ID (<= -1000000000001), got {chat_id}"
            );
        }
        PeerKind::BasicGroup => {
            debug_assert!(
                chat_id.is_basic_group(),
                "PeerKind::BasicGroup requires basic group ID (-999999999999..=-1), got {chat_id}"
            );
        }
        PeerKind::User => {
            debug_assert!(
                chat_id.is_user(),
                "PeerKind::User requires user ID (positive or 'me'), got {chat_id}"
            );
        }
    }
}

impl MockBackend {
    /// Creates an empty `MockBackend` with message IDs starting at 1.
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(MockState {
                next_message_id: 1,
                next_topic_id: 1,
                next_story_id: 1,
                next_peer_seq: 90000,
                self_user_id: Some(CanonicalChatId::parse("999000001").unwrap()),
                stars_balance: 500,
                healthy: true,
                media_max_bytes: crate::config::Config::default().media_max_bytes,
                ..MockState::default()
            })),
            parity_read: Arc::new(Mutex::new(MockParityReadState::default())),
            parity_write: Arc::new(RwLock::new(MockParityWriteState::default())),
        }
    }

    pub(crate) fn parity_read_state(&self) -> &Mutex<MockParityReadState> {
        &self.parity_read
    }

    pub(crate) fn set_topics_for_chat(&self, chat_id: &CanonicalChatId, topics: Vec<ForumTopic>) {
        if let Ok(mut st) = self.write_state() {
            st.topics.insert(chat_id.clone(), topics);
        }
    }

    pub(crate) fn snapshot_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Option<Message> {
        self.read_state().ok().and_then(|st| {
            st.messages
                .get(chat_id)
                .and_then(|list| list.iter().find(|m| m.id == message_id).cloned())
        })
    }

    pub(crate) fn snapshot_dialogs(&self) -> Vec<Dialog> {
        self.read_state()
            .map(|st| {
                let mut dialogs: Vec<Dialog> = st.dialogs.values().cloned().collect();
                dialogs.sort_by(|a, b| {
                    b.pinned
                        .cmp(&a.pinned)
                        .then_with(|| b.last_message_ts.cmp(&a.last_message_ts))
                        .then_with(|| a.chat_id.cmp(&b.chat_id))
                });
                dialogs
            })
            .unwrap_or_default()
    }

    pub(crate) fn snapshot_has_topics(&self, chat_id: &CanonicalChatId) -> bool {
        self.read_state()
            .ok()
            .and_then(|st| st.topics.get(chat_id).map(|t| !t.is_empty()))
            .unwrap_or(false)
    }

    pub(crate) fn snapshot_media_max_bytes(&self) -> u64 {
        self.read_state()
            .map(|st| st.media_max_bytes)
            .unwrap_or_else(|_| crate::config::Config::default().media_max_bytes)
    }

    pub(crate) fn snapshot_poll(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Option<PollInfo> {
        self.read_state()
            .ok()
            .and_then(|st| st.polls.get(&(chat_id.clone(), message_id)).cloned())
    }

    pub(crate) fn snapshot_is_user_bot(&self, peer_id: &CanonicalChatId) -> bool {
        self.read_state()
            .ok()
            .and_then(|st| st.users.get(peer_id).map(|u| u.is_bot))
            .unwrap_or(false)
    }

    pub(super) fn read_state(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, MockState>, SecurityError> {
        self.state.read().map_err(|_| {
            SecurityError::new(SecurityReason::UpstreamError, "mock backend lock poisoned")
        })
    }

    pub(super) fn write_state(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, MockState>, SecurityError> {
        self.state.write().map_err(|_| {
            SecurityError::new(SecurityReason::UpstreamError, "mock backend lock poisoned")
        })
    }

    /// Inserts or updates a dialog and registers its username mapping if present.
    pub fn upsert_dialog(&self, dialog: Dialog) {
        assert_valid_peer_id_kind(&dialog.chat_id, dialog.kind);
        if let Ok(mut st) = self.write_state() {
            if let Some(ref uname) = dialog.username {
                let normalized = uname.trim().trim_start_matches('@').to_ascii_lowercase();
                if !normalized.is_empty() {
                    st.username_map.insert(
                        normalized.clone(),
                        ResolvedPeer {
                            chat_id: dialog.chat_id.clone(),
                            kind: dialog.kind,
                            username: Some(normalized),
                            active_usernames: Vec::new(),
                            title: dialog.title.clone(),
                        },
                    );
                }
            }
            st.chat_infos
                .entry(dialog.chat_id.clone())
                .or_insert_with(|| ChatInfo {
                    chat_id: dialog.chat_id.clone(),
                    kind: dialog.kind,
                    title: dialog.title.clone(),
                    username: dialog.username.clone(),
                    description: None,
                    member_count: None,
                    is_verified: false,
                    is_scam: false,
                });
            st.dialogs.insert(dialog.chat_id.clone(), dialog);
        }
    }

    /// Inserts or updates chat metadata.
    pub fn set_chat_info(&self, info: ChatInfo) {
        assert_valid_peer_id_kind(&info.chat_id, info.kind);
        if let Ok(mut st) = self.write_state() {
            if let Some(ref uname) = info.username {
                let normalized = uname.trim().trim_start_matches('@').to_ascii_lowercase();
                if !normalized.is_empty() {
                    st.username_map.insert(
                        normalized.clone(),
                        ResolvedPeer {
                            chat_id: info.chat_id.clone(),
                            kind: info.kind,
                            username: Some(normalized),
                            active_usernames: Vec::new(),
                            title: info.title.clone(),
                        },
                    );
                }
            }
            st.chat_infos.insert(info.chat_id.clone(), info);
        }
    }

    /// Overrides the live username resolution target (supports simulating username hijacks).
    pub fn set_username_mapping(&self, username: &str, resolved: ResolvedPeer) {
        let normalized = username.trim().trim_start_matches('@').to_ascii_lowercase();
        if let Ok(mut st) = self.write_state() {
            st.username_map.insert(normalized, resolved);
        }
    }

    /// Appends a message to a chat's history.
    pub fn push_message(&self, message: Message) {
        if let Ok(mut st) = self.write_state() {
            if message.id >= st.next_message_id {
                st.next_message_id = message.id + 1;
            }
            st.messages
                .entry(message.chat_id.clone())
                .or_default()
                .push(message);
        }
    }

    /// Sets member list for a chat.
    pub fn set_chat_members(&self, chat_id: &CanonicalChatId, members: Vec<ChatMember>) {
        if let Ok(mut st) = self.write_state() {
            st.chat_members.insert(chat_id.clone(), members);
        }
    }

    /// Sets stored drafts.
    pub fn set_drafts(&self, drafts: Vec<DraftMessage>) {
        if let Ok(mut st) = self.write_state() {
            st.drafts = drafts;
        }
    }

    /// Injects a one-shot error on the next `send_message` call.
    pub fn set_fail_next_send(&self, err: Option<SecurityError>) {
        if let Ok(mut st) = self.write_state() {
            st.fail_next_send = err;
        }
    }

    /// Injects a one-shot error on the next `send_media` call.
    pub fn set_fail_next_media(&self, err: Option<SecurityError>) {
        if let Ok(mut st) = self.write_state() {
            st.fail_next_media = err;
        }
    }

    /// Injects a one-shot error on the next `forward_messages` call.
    pub fn set_fail_next_forward(&self, err: Option<SecurityError>) {
        if let Ok(mut st) = self.write_state() {
            st.fail_next_forward = err;
        }
    }

    /// Returns a snapshot of messages currently stored in a chat.
    pub fn messages_snapshot(&self, chat_id: &CanonicalChatId) -> Vec<Message> {
        self.read_state()
            .ok()
            .and_then(|st| st.messages.get(chat_id).cloned())
            .unwrap_or_default()
    }

    /// Returns all message IDs deleted from a chat.
    pub fn deleted_message_ids(&self, chat_id: &CanonicalChatId) -> Vec<i64> {
        self.read_state()
            .ok()
            .and_then(|st| st.deleted_ids.get(chat_id).cloned())
            .unwrap_or_default()
    }

    /// Overrides the reported backend connection health flag.
    pub fn set_healthy(&self, healthy: bool) {
        if let Ok(mut st) = self.write_state() {
            st.healthy = healthy;
        }
    }

    /// Configures the byte cap enforced by `download_media` on disk downloads.
    pub fn set_media_max_bytes(&self, max_bytes: u64) {
        if let Ok(mut st) = self.write_state() {
            st.media_max_bytes = max_bytes;
        }
    }

    /// Replaces the mock saved contacts map.
    pub fn set_contacts(&self, contacts: Vec<ContactEntry>) {
        if let Ok(mut st) = self.write_state() {
            st.contacts = contacts
                .into_iter()
                .map(|c| (c.user_id.clone(), c))
                .collect();
        }
    }

    /// Returns the number of `read_messages` calls recorded.
    pub fn read_messages_call_count(&self) -> usize {
        self.read_state()
            .map(|st| st.read_messages_calls)
            .unwrap_or(0)
    }

    /// Returns the number of `get_messages_by_id` calls recorded.
    pub fn get_messages_by_id_call_count(&self) -> usize {
        self.read_state()
            .map(|st| st.get_messages_by_id_calls)
            .unwrap_or(0)
    }

    /// Returns names of raw peer + message id operations the mock backend executed
    /// (for example `translate_message` or `send_reaction`), in call order.
    pub fn message_rpc_calls(&self) -> Vec<&'static str> {
        self.read_state()
            .map(|st| st.message_rpc_calls.clone())
            .unwrap_or_default()
    }

    pub(crate) fn record_message_rpc(&self, name: &'static str) {
        if let Ok(mut st) = self.write_state() {
            st.message_rpc_calls.push(name);
        }
    }

    /// Returns the number of `resolve_username` calls recorded.
    pub fn resolve_username_call_count(&self) -> usize {
        self.read_state()
            .map(|st| st.resolve_username_calls.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Returns recorded `(chat_id, message_ids, revoke)` tuples from `delete_messages`.
    pub fn deleted_calls_snapshot(&self) -> Vec<(CanonicalChatId, Vec<i64>, bool)> {
        self.read_state()
            .map(|st| st.deleted_calls.clone())
            .unwrap_or_default()
    }

    /// Configures an error to be returned by the next `self_user_id()` call.
    pub fn set_fail_next_self_user_id(&self, err: Option<SecurityError>) {
        if let Ok(mut st) = self.write_state() {
            st.fail_next_self_user_id = err;
        }
    }

    /// Configures an artificial delay (in milliseconds) on `send_message()` for cancellation tests.
    pub fn set_send_delay_ms(&self, delay_ms: u64) {
        if let Ok(mut st) = self.write_state() {
            st.delay_send_ms = delay_ms;
        }
    }

    /// Returns recorded `(chat_id, max_id)` pairs from `mark_as_read` calls.
    pub fn mark_as_read_calls(&self) -> Vec<(CanonicalChatId, Option<i64>)> {
        self.read_state()
            .map(|st| st.read_receipts.clone())
            .unwrap_or_default()
    }

    /// Returns the recorded `correct_option_index` for a poll/quiz message.
    pub fn poll_correct_answer(&self, chat_id: &CanonicalChatId, message_id: i64) -> Option<usize> {
        self.read_state()
            .ok()
            .and_then(|st| {
                st.poll_correct_answers
                    .get(&(chat_id.clone(), message_id))
                    .copied()
            })
            .flatten()
    }

    /// Overrides the reported backend connection status.
    pub fn set_status(&self, status: BackendStatus) {
        if let Ok(mut st) = self.write_state() {
            st.status = Some(status);
        }
    }

    /// Appends a mock update event.
    pub fn push_update(&self, update: UpdateEvent) {
        if let Ok(mut st) = self.write_state() {
            st.updates.push(update);
        }
    }

    /// Replaces mock active account sessions.
    pub fn set_sessions(&self, sessions: Vec<AccountSession>) {
        if let Ok(mut st) = self.write_state() {
            st.sessions = sessions;
        }
    }

    /// Seeds a user profile for `get_user`.
    pub fn set_user_profile(&self, profile: UserProfile) {
        if let Ok(mut st) = self.write_state() {
            st.users.insert(profile.user_id.clone(), profile);
        }
    }

    /// Seeds in-memory media bytes for `(chat_id, message_id)`.
    pub fn set_message_media_bytes(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        media: DownloadedMedia,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.media_bytes.insert((chat_id.clone(), message_id), media);
        }
    }

    /// Seeds a web link preview for `get_web_preview`.
    pub fn set_web_preview(&self, preview: WebPreview) {
        if let Ok(mut st) = self.write_state() {
            st.web_previews.insert(preview.url.clone(), preview);
        }
    }

    /// Seeds inline query results for a bot peer.
    pub fn set_inline_results(&self, bot: &CanonicalChatId, results: InlineQueryResultSet) {
        if let Ok(mut st) = self.write_state() {
            st.inline_query_map
                .insert(results.query_id, results.clone());
            st.inline_results.insert(bot.clone(), results);
        }
    }

    /// Seeds the outcome returned when pressing a callback button on a message.
    pub fn set_button_outcome(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        outcome: ButtonPressOutcome,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.button_outcomes
                .insert((chat_id.clone(), message_id), outcome);
        }
    }

    /// Returns a snapshot of recorded typing actions.
    pub fn typing_actions_snapshot(&self) -> Vec<(CanonicalChatId, ChatActionKind)> {
        self.read_state()
            .map(|st| st.typing_actions.clone())
            .unwrap_or_default()
    }

    /// Seeds admin log entries for `get_chat_admin`.
    pub fn set_admin_log(&self, chat_id: &CanonicalChatId, entries: Vec<ChatAdminLogEntry>) {
        if let Ok(mut st) = self.write_state() {
            st.admin_logs.insert(chat_id.clone(), entries);
        }
    }

    /// Seeds invite links for `get_chat_admin` / `manage_invite_link`.
    pub fn set_invite_links(&self, chat_id: &CanonicalChatId, links: Vec<InviteLinkInfo>) {
        if let Ok(mut st) = self.write_state() {
            st.invite_links.insert(chat_id.clone(), links);
        }
    }

    /// Seeds chat statistics for `get_chat_admin`.
    pub fn set_chat_stats(&self, chat_id: &CanonicalChatId, stats: ChatStatsSummary) {
        if let Ok(mut st) = self.write_state() {
            st.chat_stats.insert(chat_id.clone(), stats);
        }
    }

    /// Seeds active stories for a peer (user/channel).
    pub fn set_stories(&self, peer_id: &CanonicalChatId, stories: Vec<StoryItemInfo>) {
        if let Ok(mut st) = self.write_state() {
            st.stories.insert(peer_id.clone(), stories);
        }
    }

    /// Seeds viewer entries for a specific `(peer_id, story_id)`.
    pub fn set_story_views(
        &self,
        peer_id: &CanonicalChatId,
        story_id: i32,
        views: Vec<StoryViewEntry>,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.story_views.insert((peer_id.clone(), story_id), views);
        }
    }

    /// Seeds sticker packs for `get_stickers`.
    pub fn set_sticker_sets(&self, sets: Vec<StickerSetDetail>, recent: Vec<StickerItemInfo>) {
        if let Ok(mut st) = self.write_state() {
            st.sticker_sets = sets;
            st.recent_stickers = recent;
        }
    }

    /// Seeds boost slots, chat boost status, and chat boost entries for `get_boosts`.
    pub fn set_boosts_data(
        &self,
        my_boosts: Vec<MyBoostSlot>,
        chat_id: Option<&CanonicalChatId>,
        status: Option<ChatBoostStatus>,
        entries: Vec<BoostEntry>,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.my_boosts = my_boosts;
            if let Some(cid) = chat_id {
                if let Some(s) = status {
                    st.boost_statuses.insert(cid.clone(), s);
                }
                st.boost_lists.insert(cid.clone(), entries);
            }
        }
    }

    /// Seeds a group call entry for `get_group_call`.
    pub fn set_group_call(&self, chat_id: &CanonicalChatId, call: GroupCallInfo) {
        if let Ok(mut st) = self.write_state() {
            st.group_calls.insert(chat_id.clone(), call);
        }
    }

    /// Seeds business quick replies and quick reply messages.
    pub fn set_quick_replies(
        &self,
        replies: Vec<QuickReplyInfo>,
        messages: HashMap<i32, Vec<Message>>,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.quick_replies = replies;
            st.quick_reply_messages = messages;
        }
    }

    /// Seeds a business link and optional resolved peer mapping.
    pub fn set_business_link(
        &self,
        link: BusinessChatLinkInfo,
        resolved_peer: Option<CanonicalChatId>,
    ) {
        if let Ok(mut st) = self.write_state() {
            if let Some(peer) = resolved_peer {
                let slug = link
                    .link
                    .rsplit('/')
                    .next()
                    .unwrap_or(&link.link)
                    .to_string();
                st.business_link_peers.insert(slug, peer);
            }
            st.business_links.push(link);
        }
    }

    /// Configures the authenticated Telegram numeric user ID returned by `self_user_id()`.
    pub fn set_self_user_id(&self, user_id: Option<CanonicalChatId>) {
        if let Ok(mut st) = self.write_state() {
            st.self_user_id = user_id;
        }
    }

    /// Maps an invite link/hash to a chat that `join` lands in while `check_chat_invite` returns no
    /// preview, like a fresh invite whose target cannot be inspected before joining.
    pub fn set_hidden_invite_target(&self, hash_or_url: &str, chat_id: CanonicalChatId) {
        if let Ok(mut st) = self.write_state()
            && let Some(hash) = crate::backend::extract_invite_hash(hash_or_url)
        {
            st.hidden_invite_targets.insert(hash, chat_id);
        }
    }

    /// Injects a one-shot error on the next `leave_chat` call.
    pub fn set_fail_next_leave(&self, err: Option<SecurityError>) {
        if let Ok(mut st) = self.write_state() {
            st.fail_next_leave = err;
        }
    }

    /// Maps an invite link/hash to its previewed `CanonicalChatId` for `check_chat_invite` & `join`.
    pub fn set_chat_invite_target(&self, hash_or_url: &str, chat_id: CanonicalChatId) {
        if let Ok(mut st) = self.write_state()
            && let Some(hash) = crate::backend::extract_invite_hash(hash_or_url)
        {
            st.invite_previews.insert(hash, chat_id);
        }
    }

    /// Seeds Stars balance, transactions, subscriptions, topup options, and gifts.
    pub fn set_stars_state(
        &self,
        balance: i64,
        transactions: Vec<StarsTransactionInfo>,
        subscriptions: Vec<StarsSubscriptionInfo>,
        topup_options: Vec<StarsTopupOptionInfo>,
        available_gifts: Vec<StarGiftInfo>,
        saved_gifts: Vec<SavedStarGiftInfo>,
    ) {
        if let Ok(mut st) = self.write_state() {
            st.stars_balance = balance;
            st.stars_transactions = transactions;
            st.stars_subscriptions = subscriptions;
            st.stars_topup_options = topup_options;
            st.available_gifts = available_gifts;
            st.saved_gifts = saved_gifts;
        }
    }
}

#[async_trait]
impl TelegramBackend for MockBackend {
    fn is_healthy(&self) -> bool {
        self.read_state().is_ok_and(|st| st.healthy)
    }

    async fn is_bot(&self, peer: &CanonicalChatId) -> bool {
        self.is_bot_marked(peer)
            || self
                .read_state()
                .ok()
                .and_then(|st| st.users.get(peer).map(|u| u.is_bot))
                .unwrap_or(false)
    }

    async fn self_user_id(&self) -> Result<Option<CanonicalChatId>, SecurityError> {
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_self_user_id.take() {
            return Err(err);
        }
        Ok(st.self_user_id.clone())
    }

    async fn chat_migration_counterpart(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<crate::backend::MigrationProbe, SecurityError> {
        self.parity_chat_migration_counterpart(chat_id).await
    }

    async fn check_chat_invite(
        &self,
        hash_or_url: &str,
    ) -> Result<Option<CanonicalChatId>, SecurityError> {
        let st = self.read_state()?;
        if let Some(hash) = crate::backend::extract_invite_hash(hash_or_url) {
            return Ok(st.invite_previews.get(&hash).cloned());
        }
        Ok(None)
    }

    async fn resolve_username(&self, username: &str) -> Result<ResolvedPeer, SecurityError> {
        let normalized = username.trim().trim_start_matches('@').to_ascii_lowercase();
        let st = self.read_state()?;
        st.resolve_username_calls.fetch_add(1, Ordering::Relaxed);
        st.username_map.get(&normalized).cloned().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("username @{normalized} could not be resolved"),
            )
        })
    }

    async fn resolve_peer(&self, peer: &PeerRef) -> Result<ResolvedPeer, SecurityError> {
        match peer {
            PeerRef::Username(name) => self.resolve_username(name).await,
            PeerRef::Me => {
                let st = self.read_state()?;
                let me = CanonicalChatId::me();
                if let Some(d) = st.dialogs.get(&me) {
                    return Ok(ResolvedPeer {
                        chat_id: me,
                        kind: d.kind,
                        username: d.username.clone(),
                        active_usernames: Vec::new(),
                        title: d.title.clone(),
                    });
                }
                Ok(ResolvedPeer {
                    chat_id: me,
                    kind: PeerKind::User,
                    username: None,
                    active_usernames: Vec::new(),
                    title: "Saved Messages".to_string(),
                })
            }
            PeerRef::Id(id) => {
                if id.is_me() {
                    return self.resolve_peer(&PeerRef::Me).await;
                }
                let st = self.read_state()?;
                if let Some(d) = st.dialogs.get(id) {
                    return Ok(ResolvedPeer {
                        chat_id: d.chat_id.clone(),
                        kind: d.kind,
                        username: d.username.clone(),
                        active_usernames: Vec::new(),
                        title: d.title.clone(),
                    });
                }
                if let Some(info) = st.chat_infos.get(id) {
                    return Ok(ResolvedPeer {
                        chat_id: info.chat_id.clone(),
                        kind: info.kind,
                        username: info.username.clone(),
                        active_usernames: Vec::new(),
                        title: info.title.clone(),
                    });
                }
                Err(SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!("peer {id} not found"),
                ))
            }
        }
    }

    async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
        let st = self.read_state()?;
        let mut dialogs: Vec<Dialog> = st.dialogs.values().cloned().collect();
        dialogs.sort_by(|a, b| {
            b.last_message_ts
                .cmp(&a.last_message_ts)
                .then_with(|| a.chat_id.cmp(&b.chat_id))
        });
        dialogs.truncate(limit);
        Ok(dialogs)
    }

    async fn search_dialogs(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Dialog>, SecurityError> {
        let q = query.trim().to_lowercase();
        let st = self.read_state()?;
        let mut dialogs: Vec<Dialog> = st
            .dialogs
            .values()
            .filter(|d| {
                q.is_empty()
                    || d.title.to_lowercase().contains(&q)
                    || d.username
                        .as_deref()
                        .is_some_and(|u| u.to_lowercase().contains(&q))
                    || d.chat_id.as_str().contains(&q)
            })
            .cloned()
            .collect();
        dialogs.sort_by(|a, b| a.chat_id.cmp(&b.chat_id));
        dialogs.truncate(limit);
        Ok(dialogs)
    }

    async fn get_chat_info(&self, chat_id: &CanonicalChatId) -> Result<ChatInfo, SecurityError> {
        let st = self.read_state()?;
        let mut info = st
            .chat_infos
            .get(chat_id)
            .or_else(|| {
                if chat_id.is_me() {
                    st.self_user_id
                        .as_ref()
                        .and_then(|uid| st.chat_infos.get(uid))
                } else if st.self_user_id.as_ref() == Some(chat_id) {
                    st.chat_infos.get(&CanonicalChatId::me())
                } else {
                    None
                }
            })
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!("chat info not found for {chat_id}"),
                )
            })?;
        if info.chat_id.is_me()
            && let Some(ref self_uid) = st.self_user_id
        {
            info.chat_id = self_uid.clone();
        }
        Ok(info)
    }

    async fn get_chat_members(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ChatMember>, SecurityError> {
        let st = self.read_state()?;
        let mut members = st.chat_members.get(chat_id).cloned().unwrap_or_default();
        members.truncate(limit);
        Ok(members)
    }

    async fn read_messages(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_id: Option<i64>,
    ) -> Result<Vec<Message>, SecurityError> {
        let mut st = self.write_state()?;
        st.read_messages_calls += 1;
        let mut msgs: Vec<Message> = st
            .messages
            .get(chat_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|m| offset_id.is_none_or(|off| m.id < off))
            .collect();
        msgs.sort_by_key(|a| std::cmp::Reverse(a.id));
        msgs.truncate(limit);
        Ok(msgs)
    }

    async fn search_messages(
        &self,
        chat_id: Option<&CanonicalChatId>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Message>, SecurityError> {
        let q = query.trim().to_ascii_lowercase();
        let st = self.read_state()?;
        let mut out = Vec::new();

        for (cid, msgs) in &st.messages {
            if chat_id.is_some_and(|target| target != cid) {
                continue;
            }
            for msg in msgs {
                if q.is_empty() || msg.text.to_ascii_lowercase().contains(&q) {
                    out.push(msg.clone());
                }
            }
        }
        out.sort_by(|a, b| b.date_ts.cmp(&a.date_ts).then_with(|| b.id.cmp(&a.id)));
        out.truncate(limit);
        Ok(out)
    }

    async fn send_message(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let delay_ms = self.read_state()?.delay_send_ms;
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_send.take() {
            return Err(err);
        }
        let id = st.next_message_id;
        st.next_message_id += 1;

        st.messages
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
                date_ts: Timestamp::now().as_second(),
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

    async fn send_media(
        &self,
        chat_id: &CanonicalChatId,
        file_path: &Path,
        caption: Option<&str>,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_media.take() {
            return Err(err);
        }
        let id = st.next_message_id;
        st.next_message_id += 1;

        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
        let size_bytes = std::fs::metadata(file_path).ok().map(|m| m.len());

        st.messages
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
                date_ts: Timestamp::now().as_second(),
                text: caption.unwrap_or_default().to_string(),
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
                media: Some(MediaMeta {
                    kind: MediaKind::Document,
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

        Ok(id)
    }

    async fn edit_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        text: &str,
        entities: &[MessageEntity],
    ) -> Result<(), SecurityError> {
        self.record_message_rpc("edit_message");
        let mut st = self.write_state()?;
        let msgs = st.messages.get_mut(chat_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("chat {chat_id} not found"),
            )
        })?;
        let target = msgs
            .iter_mut()
            .find(|m| m.id == message_id)
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} not found in {chat_id}"),
                )
            })?;
        target.text = text.to_string();
        target.entities = entities.to_vec();
        target.edited_ts = Some(Timestamp::now().as_second());
        Ok(())
    }

    async fn forward_messages(
        &self,
        from_chat_id: &CanonicalChatId,
        to_chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<i64>, SecurityError> {
        if message_ids.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "message_ids cannot be empty",
            ));
        }
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_forward.take() {
            return Err(err);
        }

        let source_msgs: Vec<Message> = st
            .messages
            .get(from_chat_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|m| message_ids.contains(&m.id))
            .collect();

        let mut new_ids = Vec::with_capacity(message_ids.len());
        let now_ts = Timestamp::now().as_second();
        for orig_id in message_ids {
            let new_id = st.next_message_id;
            st.next_message_id += 1;
            let src = source_msgs.iter().find(|m| m.id == *orig_id);
            let fwd = Message {
                id: new_id,
                chat_id: to_chat_id.clone(),
                sender_id: Some(CanonicalChatId::me()),
                sender_name: Some("Self".to_string()),
                via_bot_id: None,
                via_business_bot_id: None,
                saved_peer_id: None,
                date_ts: now_ts,
                text: src.map(|m| m.text.clone()).unwrap_or_default(),
                entities: src.map(|m| m.entities.clone()).unwrap_or_default(),
                reply_to: None,
                forward_from: Some(crate::types::ForwardInfo {
                    from_chat_id: Some(from_chat_id.clone()),
                    from_name: src.and_then(|m| m.sender_name.clone()),
                    from_message_id: Some(*orig_id),
                    date_ts: src.map(|m| m.date_ts),
                    saved_from_peer_id: None,
                    saved_from_id: None,
                }),
                media: src.and_then(|m| m.media.clone()),
                reactions: Vec::new(),
                buttons: Vec::new(),
                fact_check: None,
                outgoing: true,
                edited_ts: None,
            };
            st.messages.entry(to_chat_id.clone()).or_default().push(fwd);
            new_ids.push(new_id);
        }

        Ok(new_ids)
    }

    async fn delete_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
        revoke: bool,
    ) -> Result<usize, SecurityError> {
        let mut st = self.write_state()?;
        let self_alias = if chat_id.is_me() {
            st.self_user_id.clone()
        } else if st.self_user_id.as_ref() == Some(chat_id) {
            Some(CanonicalChatId::me())
        } else {
            None
        };
        let mut deleted_count = 0usize;
        if let Some(list) = st.messages.get_mut(chat_id) {
            let before = list.len();
            list.retain(|m| !message_ids.contains(&m.id));
            deleted_count += before.saturating_sub(list.len());
        }
        if let Some(ref alias_id) = self_alias
            && let Some(list) = st.messages.get_mut(alias_id)
        {
            let before = list.len();
            list.retain(|m| !message_ids.contains(&m.id));
            deleted_count += before.saturating_sub(list.len());
        }
        st.deleted_ids
            .entry(chat_id.clone())
            .or_default()
            .extend(message_ids.iter().copied());
        st.deleted_calls
            .push((chat_id.clone(), message_ids.to_vec(), revoke));
        Ok(deleted_count)
    }

    async fn download_media(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        let (bytes, max_bytes) = {
            let st = self.read_state()?;
            let max_bytes = st.media_max_bytes;
            let bytes = if let Some(m) = st.media_bytes.get(&(chat_id.clone(), message_id)) {
                m.bytes.clone()
            } else {
                let found = st
                    .messages
                    .get(chat_id)
                    .and_then(|list| list.iter().find(|m| m.id == message_id))
                    .ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("message {message_id} not found in {chat_id}"),
                        )
                    })?;
                let media = found.media.as_ref().ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message {message_id} in {chat_id} has no media attachment"),
                    )
                })?;
                let size_bytes = media.size_bytes.unwrap_or(0);
                if size_bytes > max_bytes {
                    return Err(SecurityError::new(
                        SecurityReason::LengthExceeded,
                        format!(
                            "media size {size_bytes} bytes exceeds media_max_bytes limit ({max_bytes} bytes)",
                        ),
                    ));
                }
                let size_usize = usize::try_from(size_bytes).map_err(|_| {
                    SecurityError::new(
                        SecurityReason::LengthExceeded,
                        format!("media size {size_bytes} bytes exceeds platform usize"),
                    )
                })?;
                (0..size_usize).map(|i| (i & 0xFF) as u8).collect()
            };
            (bytes, max_bytes)
        };

        let size_bytes = bytes.len() as u64;
        if size_bytes > max_bytes {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "media size {size_bytes} bytes exceeds media_max_bytes limit ({max_bytes} bytes)",
                ),
            ));
        }

        crate::backend::grammers::write_temp_and_commit_atomic(
            dest_path,
            "Mock media download",
            |mut file| async move {
                use tokio::io::AsyncWriteExt;
                file.write_all(&bytes).await.map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to write media to {}: {err}", dest_path.display()),
                    )
                })?;
                Ok(file)
            },
        )
        .await
    }

    async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError> {
        let st = self.read_state()?;
        Ok(st.drafts.clone())
    }

    async fn get_status(&self) -> Result<BackendStatus, SecurityError> {
        let st = self.read_state()?;
        let mut status = st.status.clone().unwrap_or_else(|| BackendStatus {
            connected: true,
            user_id: Some(st.self_user_id.clone().unwrap_or_else(CanonicalChatId::me)),
            username: None,
            phone_masked: None,
            dc_id: Some(2),
        });
        if status.user_id.as_ref().is_some_and(CanonicalChatId::is_me)
            && let Some(ref self_uid) = st.self_user_id
        {
            status.user_id = Some(self_uid.clone());
        }
        status.connected = status.connected && st.healthy;
        Ok(status)
    }

    async fn get_updates(
        &self,
        limit: usize,
        offset: Option<i64>,
    ) -> Result<Vec<UpdateEvent>, SecurityError> {
        let st = self.read_state()?;
        let mut updates: Vec<UpdateEvent> = st
            .updates
            .iter()
            .filter(|u| offset.is_none_or(|off| u.update_id > off))
            .cloned()
            .collect();
        updates.truncate(limit);
        Ok(updates)
    }

    async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError> {
        let st = self.read_state()?;
        Ok(st.sessions.clone())
    }

    async fn terminate_session(&self, session_hash: i64) -> Result<bool, SecurityError> {
        let mut st = self.write_state()?;
        let before = st.sessions.len();
        st.sessions.retain(|s| s.hash != session_hash);
        Ok(st.sessions.len() < before)
    }

    async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError> {
        let st = self.read_state()?;
        let mut out: Vec<ContactEntry> = st.contacts.values().cloned().collect();
        out.sort_by(|a, b| a.user_id.cmp(&b.user_id));
        Ok(out)
    }

    async fn get_user(&self, peer: &CanonicalChatId) -> Result<UserProfile, SecurityError> {
        let st = self.read_state()?;
        if let Some(profile) = st.users.get(peer) {
            return Ok(profile.clone());
        }
        if let Some(contact) = st.contacts.get(peer) {
            return Ok(UserProfile {
                user_id: contact.user_id.clone(),
                first_name: contact.first_name.clone(),
                last_name: contact.last_name.clone(),
                username: contact.username.clone(),
                bio: None,
                phone: contact.phone.clone(),
                is_bot: false,
                is_verified: false,
                is_scam: false,
            });
        }
        if let Some(dialog) = st.dialogs.get(peer) {
            return Ok(UserProfile {
                user_id: dialog.chat_id.clone(),
                first_name: dialog.title.clone(),
                last_name: None,
                username: dialog.username.clone(),
                bio: None,
                phone: None,
                is_bot: false,
                is_verified: false,
                is_scam: false,
            });
        }
        Err(SecurityError::new(
            SecurityReason::DestinationMissing,
            format!("user {peer} not found"),
        ))
    }

    async fn manage_contact(&self, action: ContactAction) -> Result<ContactEntry, SecurityError> {
        let mut st = self.write_state()?;
        match action {
            ContactAction::Add {
                user_id,
                first_name,
                last_name,
                phone,
            }
            | ContactAction::Update {
                user_id,
                first_name,
                last_name,
                phone,
            } => {
                let entry = ContactEntry {
                    user_id: user_id.clone(),
                    first_name,
                    last_name,
                    username: st.dialogs.get(&user_id).and_then(|d| d.username.clone()),
                    phone,
                    mutual: true,
                };
                st.contacts.insert(user_id, entry.clone());
                Ok(entry)
            }
            ContactAction::Remove { user_id } => st.contacts.remove(&user_id).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!("contact {user_id} not found"),
                )
            }),
            ContactAction::Block { user_id } => {
                st.blocked_users.insert(user_id.clone());
                Ok(st.contacts.get(&user_id).cloned().unwrap_or(ContactEntry {
                    user_id,
                    first_name: "Blocked".to_string(),
                    last_name: None,
                    username: None,
                    phone: None,
                    mutual: false,
                }))
            }
            ContactAction::Unblock { user_id } => {
                st.blocked_users.remove(&user_id);
                Ok(st.contacts.get(&user_id).cloned().unwrap_or(ContactEntry {
                    user_id,
                    first_name: "Unblocked".to_string(),
                    last_name: None,
                    username: None,
                    phone: None,
                    mutual: false,
                }))
            }
        }
    }

    async fn get_message_meta(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Message, SecurityError> {
        let st = self.read_state()?;
        st.messages
            .get(chat_id)
            .and_then(|list| list.iter().find(|m| m.id == message_id))
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} not found in {chat_id}"),
                )
            })
    }

    async fn get_messages_by_id(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<Message>, SecurityError> {
        let mut st = self.write_state()?;
        st.get_messages_by_id_calls += 1;
        let list = st.messages.get(chat_id);
        let mut out = Vec::new();
        if let Some(msgs) = list {
            for &id in message_ids {
                if let Some(msg) = msgs.iter().find(|m| m.id == id) {
                    out.push(msg.clone());
                }
            }
        }
        Ok(out)
    }

    async fn get_message_by_global_id(&self, message_id: i64) -> Result<Message, SecurityError> {
        let st = self.read_state()?;
        let mut hits: Vec<(&CanonicalChatId, &Message)> = st
            .messages
            .iter()
            .filter(|(chat, _)| !chat.is_supergroup_or_channel())
            .filter_map(|(chat, list)| list.iter().find(|m| m.id == message_id).map(|m| (chat, m)))
            .collect();
        hits.sort_by(|a, b| a.0.cmp(b.0));
        hits.first().map(|(_, m)| (*m).clone()).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} not found"),
            )
        })
    }

    async fn download_media_bytes(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        let st = self.read_state()?;
        let media = if let Some(m) = st.media_bytes.get(&(chat_id.clone(), message_id)) {
            m.clone()
        } else {
            let msg = st
                .messages
                .get(chat_id)
                .and_then(|list| list.iter().find(|m| m.id == message_id))
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message {message_id} not found in {chat_id}"),
                    )
                })?;
            let meta = msg.media.as_ref().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} in {chat_id} has no media attachment"),
                )
            })?;
            DownloadedMedia {
                bytes: vec![0x89, 0x50, 0x4E, 0x47],
                mime_type: meta
                    .mime_type
                    .clone()
                    .unwrap_or_else(|| "image/png".to_string()),
                file_name: meta.file_name.clone(),
            }
        };

        if media.bytes.len() as u64 > max_bytes {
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

    async fn get_web_preview(&self, url: &str) -> Result<WebPreview, SecurityError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "url cannot be empty",
            ));
        }
        let st = self.read_state()?;
        Ok(st
            .web_previews
            .get(trimmed)
            .cloned()
            .unwrap_or_else(|| WebPreview {
                url: trimmed.to_string(),
                display_url: Some(trimmed.to_string()),
                site_name: Some("Mock".to_string()),
                title: Some("Mock Web Preview".to_string()),
                description: None,
            }))
    }

    async fn send_structured(
        &self,
        chat_id: &CanonicalChatId,
        payload: &StructuredMessage,
    ) -> Result<i64, SecurityError> {
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_send.take() {
            return Err(err);
        }
        let id = st.next_message_id;
        st.next_message_id += 1;

        let summary = match payload {
            StructuredMessage::Poll {
                question,
                options,
                multiple_choice,
                public_voters,
                correct_option_index,
                ..
            } => {
                let poll = PollInfo {
                    message_id: id,
                    chat_id: chat_id.clone(),
                    question: question.clone(),
                    closed: false,
                    public_voters: *public_voters,
                    multiple_choice: *multiple_choice,
                    total_voters: 0,
                    options: options
                        .iter()
                        .enumerate()
                        .map(|(idx, text)| PollOptionInfo {
                            index: idx,
                            text: text.clone(),
                            voters: 0,
                            chosen: false,
                        })
                        .collect(),
                };
                st.polls.insert((chat_id.clone(), id), poll);
                st.poll_correct_answers
                    .insert((chat_id.clone(), id), *correct_option_index);
                format!("[Poll] {question}")
            }
            StructuredMessage::Dice { emoticon } => format!("[Dice] {emoticon}"),
            StructuredMessage::Location {
                latitude,
                longitude,
            } => format!("[Location] {latitude},{longitude}"),
            StructuredMessage::Contact {
                phone_number,
                first_name,
                ..
            } => format!("[Contact] {first_name} ({phone_number})"),
            StructuredMessage::Venue { title, address, .. } => {
                format!("[Venue] {title} - {address}")
            }
        };

        st.messages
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
                date_ts: Timestamp::now().as_second(),
                text: summary,
                entities: Vec::new(),
                reply_to: None,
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

    async fn send_typing(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatActionKind,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        st.typing_actions.push((chat_id.clone(), action));
        Ok(())
    }

    async fn save_draft(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        _entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        st.drafts.retain(|d| &d.chat_id != chat_id);
        st.drafts.push(DraftMessage {
            chat_id: chat_id.clone(),
            text: text.to_string(),
            reply_to_message_id,
            date_ts: Timestamp::now().as_second(),
        });
        Ok(())
    }

    async fn clear_drafts(&self, chat_id: Option<&CanonicalChatId>) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        match chat_id {
            Some(cid) => st.drafts.retain(|d| &d.chat_id != cid),
            None => st.drafts.clear(),
        }
        Ok(())
    }

    async fn send_reaction(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        emoji: Option<&str>,
        _big: bool,
    ) -> Result<(), SecurityError> {
        self.record_message_rpc("send_reaction");
        let mut st = self.write_state()?;
        let msgs = st.messages.get_mut(chat_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("chat {chat_id} not found"),
            )
        })?;
        let msg = msgs
            .iter_mut()
            .find(|m| m.id == message_id)
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} not found in {chat_id}"),
                )
            })?;
        for r in &mut msg.reactions {
            if r.chosen {
                r.chosen = false;
                r.count = r.count.saturating_sub(1);
            }
        }
        msg.reactions.retain(|r| r.count > 0);
        if let Some(emoji_val) = emoji {
            if let Some(existing) = msg.reactions.iter_mut().find(|r| r.emoji == emoji_val) {
                existing.count += 1;
                existing.chosen = true;
            } else {
                msg.reactions.push(ReactionCount {
                    emoji: emoji_val.to_string(),
                    count: 1,
                    chosen: true,
                });
            }
        }
        Ok(())
    }

    async fn get_reaction_catalog(
        &self,
        _chat_id: &CanonicalChatId,
    ) -> Result<Vec<String>, SecurityError> {
        Ok(vec![
            "👍".to_string(),
            "👎".to_string(),
            "❤️".to_string(),
            "🔥".to_string(),
            "🎉".to_string(),
        ])
    }

    async fn get_poll(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<PollInfo, SecurityError> {
        let st = self.read_state()?;
        st.polls
            .get(&(chat_id.clone(), message_id))
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("poll message {message_id} not found in {chat_id}"),
                )
            })
    }

    async fn poll_action(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        action: PollActionKind,
    ) -> Result<PollInfo, SecurityError> {
        self.record_message_rpc("poll_action");
        let mut st = self.write_state()?;
        let poll = st
            .polls
            .get_mut(&(chat_id.clone(), message_id))
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("poll message {message_id} not found in {chat_id}"),
                )
            })?;
        match action {
            PollActionKind::Vote { option_indices } => {
                if poll.closed {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "cannot vote on closed poll",
                    ));
                }
                for idx in option_indices {
                    let opt = poll.options.get_mut(idx).ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("invalid poll option index: {idx}"),
                        )
                    })?;
                    if !opt.chosen {
                        opt.chosen = true;
                        opt.voters += 1;
                    }
                }
                poll.total_voters = poll.options.iter().map(|o| o.voters).sum();
            }
            PollActionKind::Retract => {
                for opt in &mut poll.options {
                    if opt.chosen {
                        opt.chosen = false;
                        opt.voters = opt.voters.saturating_sub(1);
                    }
                }
                poll.total_voters = poll.options.iter().map(|o| o.voters).sum();
            }
            PollActionKind::Close => {
                poll.closed = true;
            }
        }
        Ok(poll.clone())
    }

    async fn inline_query(
        &self,
        bot: &CanonicalChatId,
        _chat_id: Option<&CanonicalChatId>,
        _query: &str,
        _offset: Option<&str>,
    ) -> Result<InlineQueryResultSet, SecurityError> {
        let st = self.read_state()?;
        Ok(st
            .inline_results
            .get(bot)
            .cloned()
            .unwrap_or_else(|| InlineQueryResultSet {
                query_id: 1,
                next_offset: None,
                results: Vec::new(),
            }))
    }

    async fn inline_query_send(
        &self,
        chat_id: &CanonicalChatId,
        query_id: i64,
        result_id: &str,
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_send.take() {
            return Err(err);
        }
        let title = st
            .inline_query_map
            .get(&query_id)
            .and_then(|set| set.results.iter().find(|r| r.id == result_id))
            .and_then(|r| r.title.clone())
            .unwrap_or_else(|| format!("inline:{query_id}:{result_id}"));
        let id = st.next_message_id;
        st.next_message_id += 1;
        st.messages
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
                date_ts: Timestamp::now().as_second(),
                text: title,
                entities: Vec::new(),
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

    async fn press_button(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        callback_data: Option<&[u8]>,
        button_text: Option<&str>,
    ) -> Result<ButtonPressOutcome, SecurityError> {
        let st = self.read_state()?;
        if let Some(outcome) = st.button_outcomes.get(&(chat_id.clone(), message_id)) {
            return Ok(outcome.clone());
        }
        let resolved_callback = if callback_data.is_none()
            && let Some(target_text) = button_text
            && let Some(msg) = st
                .messages
                .get(chat_id)
                .and_then(|list| list.iter().find(|m| m.id == message_id))
            && !msg.buttons.is_empty()
        {
            let needle = target_text.trim().to_lowercase();
            let matched = msg
                .buttons
                .iter()
                .flatten()
                .filter_map(|btn| {
                    let bytes = btn
                        .callback_data_b64
                        .as_ref()
                        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                        .or_else(|| btn.callback_data.as_ref().map(|s| s.as_bytes().to_vec()))?;
                    (btn.text.trim().to_lowercase() == needle).then_some(bytes)
                })
                .next()
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!(
                            "callback button '{}' not found on message {message_id}",
                            target_text.trim()
                        ),
                    )
                })?;
            Some(matched)
        } else {
            callback_data.map(|b| b.to_vec())
        };
        let rendered = resolved_callback.map(|bytes| {
            String::from_utf8(bytes).unwrap_or_else(|err| {
                base64::engine::general_purpose::STANDARD.encode(err.into_bytes())
            })
        });
        Ok(ButtonPressOutcome {
            message: Some(
                rendered
                    .or_else(|| button_text.map(str::to_string))
                    .unwrap_or_else(|| "ok".to_string()),
            ),
            alert: false,
            url: None,
        })
    }

    async fn organize_chat(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatOrganizeAction,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        let dialog = st.dialogs.get_mut(chat_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("dialog {chat_id} not found"),
            )
        })?;
        match action {
            ChatOrganizeAction::Archive => dialog.archived = true,
            ChatOrganizeAction::Unarchive => dialog.archived = false,
            ChatOrganizeAction::Mute { .. } => dialog.muted = true,
            ChatOrganizeAction::Unmute => dialog.muted = false,
            ChatOrganizeAction::Pin => dialog.pinned = true,
            ChatOrganizeAction::Unpin => dialog.pinned = false,
        }
        Ok(())
    }

    async fn mark_as_read(
        &self,
        chat_id: &CanonicalChatId,
        max_id: Option<i64>,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        st.read_receipts.push((chat_id.clone(), max_id));
        if let Some(dialog) = st.dialogs.get_mut(chat_id) {
            dialog.unread_count = 0;
        }
        Ok(())
    }

    async fn pin_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        pin: bool,
        _notify: bool,
    ) -> Result<(), SecurityError> {
        self.record_message_rpc("pin_message");
        let mut st = self.write_state()?;
        let list = st.pinned_messages.entry(chat_id.clone()).or_default();
        if pin {
            if !list.contains(&message_id) {
                list.push(message_id);
            }
        } else {
            list.retain(|id| *id != message_id);
        }
        Ok(())
    }

    async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError> {
        let st = self.read_state()?;
        let folders: Vec<ChatFolder> = st.folders.values().cloned().collect();
        Ok(self.parity_sort_folders(folders))
    }

    async fn save_folder(&self, folder: &ChatFolder) -> Result<ChatFolder, SecurityError> {
        let mut st = self.write_state()?;
        st.folders.insert(folder.id, folder.clone());
        Ok(folder.clone())
    }

    async fn delete_folder(&self, folder_id: i32) -> Result<bool, SecurityError> {
        let mut st = self.write_state()?;
        Ok(st.folders.remove(&folder_id).is_some())
    }

    async fn list_topics(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ForumTopic>, SecurityError> {
        let st = self.read_state()?;
        let mut topics = st.topics.get(chat_id).cloned().unwrap_or_default();
        topics.truncate(limit);
        Ok(topics)
    }

    async fn manage_topic(
        &self,
        chat_id: &CanonicalChatId,
        action: TopicAction,
    ) -> Result<ForumTopic, SecurityError> {
        let mut st = self.write_state()?;
        match action {
            TopicAction::Create { title } => {
                let id = st.next_topic_id;
                st.next_topic_id += 1;
                let topic = ForumTopic {
                    id,
                    title,
                    icon_emoji_id: None,
                    closed: false,
                    pinned: false,
                    unread_count: 0,
                    from_id: None,
                };
                st.topics
                    .entry(chat_id.clone())
                    .or_default()
                    .push(topic.clone());
                Ok(topic)
            }
            TopicAction::Rename { topic_id, title } => {
                let list = st.topics.get_mut(chat_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                let topic = list.iter_mut().find(|t| t.id == topic_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                topic.title = title;
                Ok(topic.clone())
            }
            TopicAction::Close { topic_id, closed } => {
                let list = st.topics.get_mut(chat_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                let topic = list.iter_mut().find(|t| t.id == topic_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                topic.closed = closed;
                Ok(topic.clone())
            }
            TopicAction::Pin { topic_id, pinned } => {
                let list = st.topics.get_mut(chat_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                let topic = list.iter_mut().find(|t| t.id == topic_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("topic {topic_id} not found in {chat_id}"),
                    )
                })?;
                topic.pinned = pinned;
                Ok(topic.clone())
            }
        }
    }

    async fn delete_topic(
        &self,
        chat_id: &CanonicalChatId,
        topic_id: i32,
    ) -> Result<bool, SecurityError> {
        let mut st = self.write_state()?;
        if let Some(list) = st.topics.get_mut(chat_id) {
            let before = list.len();
            list.retain(|t| t.id != topic_id);
            return Ok(list.len() < before);
        }
        Ok(false)
    }

    async fn get_chat_admin(
        &self,
        chat_id: &CanonicalChatId,
        query: ChatAdminQuery,
    ) -> Result<ChatAdminResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            ChatAdminQuery::AdminLog { query, limit } => {
                let mut entries = st.admin_logs.get(chat_id).cloned().unwrap_or_default();
                let q = query.trim().to_ascii_lowercase();
                if !q.is_empty() {
                    entries.retain(|e| e.action.to_ascii_lowercase().contains(&q));
                }
                entries.truncate(limit);
                Ok(ChatAdminResult::AdminLog { entries })
            }
            ChatAdminQuery::InviteLinks { revoked, limit } => {
                let mut links: Vec<InviteLinkInfo> = st
                    .invite_links
                    .get(chat_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|l| l.revoked == revoked)
                    .collect();
                links.truncate(limit);
                Ok(ChatAdminResult::InviteLinks { links })
            }
            ChatAdminQuery::Stats { .. } => {
                let stats =
                    st.chat_stats
                        .get(chat_id)
                        .cloned()
                        .unwrap_or_else(|| ChatStatsSummary {
                            stats_kind: if st
                                .dialogs
                                .get(chat_id)
                                .is_some_and(|d| d.kind == PeerKind::Channel)
                            {
                                "broadcast".to_string()
                            } else {
                                "megagroup".to_string()
                            },
                            period_min_date: 0,
                            period_max_date: Timestamp::now().as_second(),
                            followers: Some(0),
                            views_per_post: Some(0.0),
                            shares_per_post: Some(0.0),
                            reactions_per_post: Some(0.0),
                            messages: Some(0),
                            posters: Some(0),
                            raw_summary: serde_json::json!({}),
                        });
                Ok(ChatAdminResult::Stats(stats))
            }
        }
    }

    async fn join_or_create_chat(
        &self,
        action: JoinOrCreateAction,
    ) -> Result<JoinOrCreateOutcome, SecurityError> {
        let mut st = self.write_state()?;
        match action {
            JoinOrCreateAction::Join {
                target,
                resolved_chat_id,
            } => {
                if let Some(cid) = resolved_chat_id {
                    let title = st
                        .dialogs
                        .get(&cid)
                        .map(|d| d.title.clone())
                        .or_else(|| st.chat_infos.get(&cid).map(|i| i.title.clone()));
                    return Ok(JoinOrCreateOutcome {
                        chat_id: Some(cid),
                        title,
                        invited_count: 0,
                        detail: "joined chat".to_string(),
                    });
                }
                let trimmed = target.trim();
                if trimmed.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "join target cannot be empty",
                    ));
                }
                let normalized = trimmed
                    .trim_start_matches("https://t.me/")
                    .trim_start_matches("t.me/")
                    .trim_start_matches('@')
                    .to_ascii_lowercase();
                if let Some(peer) = st.username_map.get(&normalized).cloned() {
                    return Ok(JoinOrCreateOutcome {
                        chat_id: Some(peer.chat_id),
                        title: Some(peer.title),
                        invited_count: 0,
                        detail: "joined peer".to_string(),
                    });
                }
                if let Ok(cid) = CanonicalChatId::parse(trimmed) {
                    return Ok(JoinOrCreateOutcome {
                        title: st.dialogs.get(&cid).map(|d| d.title.clone()),
                        chat_id: Some(cid),
                        invited_count: 0,
                        detail: "joined chat".to_string(),
                    });
                }
                if let Some(hash) = crate::backend::extract_invite_hash(trimmed)
                    && let Some(cid) = st
                        .invite_previews
                        .get(&hash)
                        .or_else(|| st.hidden_invite_targets.get(&hash))
                        .cloned()
                {
                    let title = st
                        .dialogs
                        .get(&cid)
                        .map(|d| d.title.clone())
                        .unwrap_or_else(|| format!("Joined ({hash})"));
                    return Ok(JoinOrCreateOutcome {
                        chat_id: Some(cid),
                        title: Some(title),
                        invited_count: 0,
                        detail: "joined via invite".to_string(),
                    });
                }
                st.next_peer_seq += 1;
                let cid = CanonicalChatId::from_parts(PeerKind::Supergroup, st.next_peer_seq)?;
                let title = format!("Joined ({normalized})");
                st.dialogs.insert(
                    cid.clone(),
                    Dialog {
                        chat_id: cid.clone(),
                        kind: PeerKind::Supergroup,
                        title: title.clone(),
                        username: None,
                        unread_count: 0,
                        unread_mark: false,
                        last_message_ts: None,
                        archived: false,
                        pinned: false,
                        muted: false,
                        folder_id: None,
                    },
                );
                Ok(JoinOrCreateOutcome {
                    chat_id: Some(cid),
                    title: Some(title),
                    invited_count: 0,
                    detail: "joined via invite".to_string(),
                })
            }
            JoinOrCreateAction::CreateGroup { title, users, .. } => {
                if title.trim().is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "group title cannot be empty",
                    ));
                }
                st.next_peer_seq += 1;
                let cid = CanonicalChatId::from_parts(PeerKind::BasicGroup, st.next_peer_seq)?;
                st.dialogs.insert(
                    cid.clone(),
                    Dialog {
                        chat_id: cid.clone(),
                        kind: PeerKind::BasicGroup,
                        title: title.clone(),
                        username: None,
                        unread_count: 0,
                        unread_mark: false,
                        last_message_ts: None,
                        archived: false,
                        pinned: false,
                        muted: false,
                        folder_id: None,
                    },
                );
                st.chat_infos.insert(
                    cid.clone(),
                    ChatInfo {
                        chat_id: cid.clone(),
                        kind: PeerKind::BasicGroup,
                        title: title.clone(),
                        username: None,
                        description: None,
                        member_count: Some(users.len() as u64 + 1),
                        is_verified: false,
                        is_scam: false,
                    },
                );
                Ok(JoinOrCreateOutcome {
                    chat_id: Some(cid),
                    title: Some(title),
                    invited_count: users.len(),
                    detail: "created basic group".to_string(),
                })
            }
            JoinOrCreateAction::CreateChannel {
                title,
                about,
                megagroup,
                ..
            } => {
                if title.trim().is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "channel title cannot be empty",
                    ));
                }
                st.next_peer_seq += 1;
                let kind = if megagroup {
                    PeerKind::Supergroup
                } else {
                    PeerKind::Channel
                };
                let cid = CanonicalChatId::from_parts(kind, st.next_peer_seq)?;
                st.dialogs.insert(
                    cid.clone(),
                    Dialog {
                        chat_id: cid.clone(),
                        kind,
                        title: title.clone(),
                        username: None,
                        unread_count: 0,
                        unread_mark: false,
                        last_message_ts: None,
                        archived: false,
                        pinned: false,
                        muted: false,
                        folder_id: None,
                    },
                );
                st.chat_infos.insert(
                    cid.clone(),
                    ChatInfo {
                        chat_id: cid.clone(),
                        kind,
                        title: title.clone(),
                        username: None,
                        description: Some(about),
                        member_count: Some(1),
                        is_verified: false,
                        is_scam: false,
                    },
                );
                Ok(JoinOrCreateOutcome {
                    chat_id: Some(cid),
                    title: Some(title),
                    invited_count: 0,
                    detail: if megagroup {
                        "created supergroup"
                    } else {
                        "created channel"
                    }
                    .to_string(),
                })
            }
            JoinOrCreateAction::Invite { chat_id, users } => {
                let invited_count = users.len();
                let mut resolved_users = Vec::with_capacity(users.len());
                for user in users {
                    let uid = match user {
                        PeerRef::Id(id) => id,
                        PeerRef::Me => CanonicalChatId::me(),
                        PeerRef::Username(u) => st
                            .username_map
                            .get(&u)
                            .map(|r| r.chat_id.clone())
                            .ok_or_else(|| {
                                SecurityError::new(
                                    SecurityReason::DestinationMissing,
                                    format!("unknown user @{u}"),
                                )
                            })?,
                    };
                    resolved_users.push(uid);
                }
                let list = st.chat_members.entry(chat_id.clone()).or_default();
                for uid in resolved_users {
                    if !list.iter().any(|m| m.user_id == uid) {
                        list.push(ChatMember {
                            user_id: uid.clone(),
                            username: None,
                            display_name: uid.to_string(),
                            role: "member".to_string(),
                        });
                    }
                }
                Ok(JoinOrCreateOutcome {
                    chat_id: Some(chat_id),
                    title: None,
                    invited_count,
                    detail: format!("invited {invited_count} user(s)"),
                })
            }
        }
    }

    async fn leave_chat(&self, chat_id: &CanonicalChatId) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        if let Some(err) = st.fail_next_leave.take() {
            return Err(err);
        }
        st.dialogs.remove(chat_id);
        Ok(())
    }

    async fn edit_chat_settings(
        &self,
        chat_id: &CanonicalChatId,
        action: EditChatSettingsAction,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        if let EditChatSettingsAction::EditDetails {
            title,
            about,
            photo_path: _,
            clear_photo: _,
        } = action
        {
            if let Some(ref t) = title
                && let Some(dialog) = st.dialogs.get_mut(chat_id)
            {
                dialog.title = t.clone();
            }
            if let Some(info) = st.chat_infos.get_mut(chat_id) {
                if let Some(t) = title {
                    info.title = t;
                }
                if let Some(a) = about {
                    info.description = Some(a);
                }
            }
        }
        Ok(())
    }

    async fn moderate_member(
        &self,
        chat_id: &CanonicalChatId,
        action: ModerateMemberAction,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        let list = st.chat_members.entry(chat_id.clone()).or_default();
        match action {
            ModerateMemberAction::Ban { user_id, .. } | ModerateMemberAction::Kick { user_id } => {
                list.retain(|m| m.user_id != user_id);
            }
            ModerateMemberAction::Unban { user_id }
            | ModerateMemberAction::ApproveJoin { user_id } => {
                if !list.iter().any(|m| m.user_id == user_id) {
                    list.push(ChatMember {
                        user_id: user_id.clone(),
                        username: None,
                        display_name: user_id.to_string(),
                        role: "member".to_string(),
                    });
                }
            }
            ModerateMemberAction::SetAdmin { user_id, .. } => {
                if let Some(m) = list.iter_mut().find(|m| m.user_id == user_id) {
                    m.role = "admin".to_string();
                } else {
                    list.push(ChatMember {
                        user_id: user_id.clone(),
                        username: None,
                        display_name: user_id.to_string(),
                        role: "admin".to_string(),
                    });
                }
            }
            ModerateMemberAction::RemoveAdmin { user_id } => {
                if let Some(m) = list.iter_mut().find(|m| m.user_id == user_id) {
                    m.role = "member".to_string();
                }
            }
            ModerateMemberAction::DeclineJoin { user_id } => {
                list.retain(|m| m.user_id != user_id);
            }
        }
        Ok(())
    }

    async fn manage_invite_link(
        &self,
        chat_id: &CanonicalChatId,
        action: InviteLinkAction,
    ) -> Result<InviteLinkInfo, SecurityError> {
        let mut st = self.write_state()?;
        let now = Timestamp::now().as_second();
        match action {
            InviteLinkAction::Create {
                expire_date,
                usage_limit,
                request_needed,
                title,
            } => {
                st.next_peer_seq += 1;
                let info = InviteLinkInfo {
                    link: format!("https://t.me/+mock{}", st.next_peer_seq),
                    admin_id: CanonicalChatId::me(),
                    date: now,
                    expire_date: expire_date.map(i64::from),
                    usage_limit,
                    usage: 0,
                    request_needed,
                    requested: if request_needed { Some(0) } else { None },
                    revoked: false,
                    permanent: false,
                    title,
                };
                st.invite_links
                    .entry(chat_id.clone())
                    .or_default()
                    .push(info.clone());
                Ok(info)
            }
            InviteLinkAction::Revoke { link } => {
                let list = st.invite_links.entry(chat_id.clone()).or_default();
                if let Some(found) = list.iter_mut().find(|item| item.link == link) {
                    found.revoked = true;
                    return Ok(found.clone());
                }
                Err(SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!("invite link not found: {link}"),
                ))
            }
        }
    }

    async fn manage_fact_check(
        &self,
        chat_id: &CanonicalChatId,
        action: FactCheckAction,
    ) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        match action {
            FactCheckAction::Edit {
                message_id, text, ..
            } => {
                st.fact_checks.insert((chat_id.clone(), message_id), text);
            }
            FactCheckAction::Delete { message_id } => {
                st.fact_checks.remove(&(chat_id.clone(), message_id));
            }
        }
        Ok(())
    }

    async fn report_content(
        &self,
        action: ReportContentAction,
    ) -> Result<ReportOutcome, SecurityError> {
        let mut st = self.write_state()?;
        st.reports.push(action);
        Ok(ReportOutcome {
            status: "reported".to_string(),
            detail: Some("report submitted".to_string()),
            options: Vec::new(),
        })
    }

    async fn get_stories(&self, query: StoriesQuery) -> Result<StoriesResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            StoriesQuery::Feed { hidden: _, limit } => {
                let mut items: Vec<StoryItemInfo> =
                    st.stories.values().flatten().cloned().collect();
                items.sort_by_key(|s| s.id);
                items.truncate(limit);
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: st.stealth_active_until,
                })
            }
            StoriesQuery::Peer { peer_id } => {
                let items = st.stories.get(&peer_id).cloned().unwrap_or_default();
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: None,
                })
            }
            StoriesQuery::ById { peer_id, story_ids } => {
                let items = st
                    .stories
                    .get(&peer_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| story_ids.contains(&s.id))
                    .collect();
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: None,
                })
            }
            StoriesQuery::Archive {
                peer_id,
                offset_id,
                limit,
            } => {
                let mut items: Vec<StoryItemInfo> = st
                    .stories
                    .get(&peer_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| offset_id == 0 || s.id < offset_id)
                    .collect();
                items.truncate(limit);
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: None,
                })
            }
            StoriesQuery::Views { peer_id, story_ids } => {
                let mut viewers = Vec::new();
                let mut counts = Vec::new();
                for sid in story_ids {
                    let v: Vec<StoryViewEntry> = st
                        .story_views
                        .get(&(peer_id.clone(), sid))
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|mut entry| {
                            entry.story_id.get_or_insert(sid);
                            entry
                        })
                        .collect();
                    let reactions_count = v.iter().filter(|x| x.reaction.is_some()).count() as i32;
                    let views_count = v.len() as i32;
                    viewers.extend(v);
                    counts.push(StoryViewCount {
                        story_id: sid,
                        views_count,
                        reactions_count,
                    });
                }
                Ok(StoriesResult::Views { viewers, counts })
            }
            StoriesQuery::Link { peer_id, story_id } => Ok(StoriesResult::Link {
                link: format!("https://t.me/s/{}/{story_id}", peer_id),
            }),
        }
    }

    async fn interact_story(&self, action: StoryInteractAction) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        match action {
            StoryInteractAction::Read { peer_id, max_id } => {
                if let Some(items) = st.stories.get_mut(&peer_id) {
                    for s in items.iter_mut().filter(|s| s.id <= max_id) {
                        s.views_count = Some(s.views_count.unwrap_or(0) + 1);
                    }
                }
            }
            StoryInteractAction::React {
                peer_id,
                story_id,
                emoji,
                ..
            } => {
                let items = st.stories.entry(peer_id).or_default();
                let story = items.iter_mut().find(|s| s.id == story_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        format!("story {story_id} not found"),
                    )
                })?;
                if emoji.is_some() {
                    story.reactions_count = Some(story.reactions_count.unwrap_or(0) + 1);
                }
            }
            StoryInteractAction::Stealth { .. } => {
                st.stealth_active_until = Some(Timestamp::now().as_second() + 1500);
            }
        }
        Ok(())
    }

    async fn publish_story(
        &self,
        action: PublishStoryAction,
    ) -> Result<PublishStoryOutcome, SecurityError> {
        let mut st = self.write_state()?;
        let now = Timestamp::now().as_second();
        match action {
            PublishStoryAction::Send {
                peer_id,
                file_path,
                caption,
                entities,
                privacy,
                period_seconds,
                pinned,
                ..
            } => {
                let id = st.next_story_id;
                st.next_story_id += 1;
                let story = StoryItemInfo {
                    id,
                    peer_id: peer_id.clone(),
                    from_id: Some(peer_id.clone()),
                    fwd_from_id: None,
                    date: now,
                    expire_date: now + i64::from(period_seconds.unwrap_or(86400)),
                    caption,
                    entities,
                    media: Some(MediaMeta {
                        kind: MediaKind::Photo,
                        mime_type: Some("image/jpeg".to_string()),
                        file_name: file_path
                            .file_name()
                            .map(|f| f.to_string_lossy().to_string()),
                        size_bytes: Some(128),
                        duration_secs: None,
                        width: None,
                        height: None,
                    }),
                    pinned,
                    public: privacy == crate::types::StoryPrivacyKind::Everyone,
                    views_count: Some(0),
                    reactions_count: Some(0),
                };
                st.stories.entry(peer_id).or_default().push(story);
                Ok(PublishStoryOutcome {
                    story_ids: vec![id],
                    detail: format!("published story {id}"),
                })
            }
            PublishStoryAction::Edit {
                peer_id,
                story_id,
                caption,
                entities,
                privacy,
                ..
            } => {
                let items = st.stories.entry(peer_id).or_default();
                let story = items.iter_mut().find(|s| s.id == story_id).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        format!("story {story_id} not found"),
                    )
                })?;
                if let Some(c) = caption {
                    story.caption = Some(c);
                    story.entities = entities;
                }
                if let Some(p) = privacy {
                    story.public = p == crate::types::StoryPrivacyKind::Everyone;
                }
                Ok(PublishStoryOutcome {
                    story_ids: vec![story_id],
                    detail: format!("edited story {story_id}"),
                })
            }
            PublishStoryAction::Pin {
                peer_id,
                story_ids,
                pinned,
            } => {
                let mut updated = Vec::new();
                if let Some(items) = st.stories.get_mut(&peer_id) {
                    for s in items.iter_mut().filter(|s| story_ids.contains(&s.id)) {
                        s.pinned = pinned;
                        updated.push(s.id);
                    }
                }
                Ok(PublishStoryOutcome {
                    story_ids: updated,
                    detail: if pinned {
                        "pinned stories"
                    } else {
                        "unpinned stories"
                    }
                    .to_string(),
                })
            }
            PublishStoryAction::PinToTop { peer_id, story_ids } => {
                let mut updated = Vec::new();
                if let Some(items) = st.stories.get_mut(&peer_id) {
                    for s in items.iter_mut().filter(|s| story_ids.contains(&s.id)) {
                        s.pinned = true;
                        updated.push(s.id);
                    }
                }
                Ok(PublishStoryOutcome {
                    story_ids: updated,
                    detail: "pinned stories to top".to_string(),
                })
            }
        }
    }

    async fn delete_stories(
        &self,
        peer_id: &CanonicalChatId,
        story_ids: &[i32],
    ) -> Result<Vec<i32>, SecurityError> {
        let mut st = self.write_state()?;
        let mut deleted = Vec::new();
        if let Some(items) = st.stories.get_mut(peer_id) {
            items.retain(|s| {
                if story_ids.contains(&s.id) {
                    deleted.push(s.id);
                    false
                } else {
                    true
                }
            });
        }
        Ok(deleted)
    }

    async fn get_stickers(&self, query: StickersQuery) -> Result<StickersResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            StickersQuery::Installed => Ok(StickersResult::Sets {
                sets: st.sticker_sets.iter().map(|d| d.set.clone()).collect(),
            }),
            StickersQuery::Recent { .. } => Ok(StickersResult::Stickers {
                stickers: st.recent_stickers.clone(),
            }),
            StickersQuery::Set { short_name } => st
                .sticker_sets
                .iter()
                .find(|d| d.set.short_name == short_name)
                .cloned()
                .map(StickersResult::SetDetail)
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        format!("sticker set not found: {short_name}"),
                    )
                }),
            StickersQuery::Search { query, .. } => {
                let q = query.trim().to_ascii_lowercase();
                let sets = st
                    .sticker_sets
                    .iter()
                    .filter(|d| {
                        q.is_empty()
                            || d.set.title.to_ascii_lowercase().contains(&q)
                            || d.set.short_name.to_ascii_lowercase().contains(&q)
                    })
                    .map(|d| d.set.clone())
                    .collect();
                Ok(StickersResult::Sets { sets })
            }
        }
    }

    async fn get_boosts(&self, query: BoostsQuery) -> Result<BoostsResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            BoostsQuery::My => Ok(BoostsResult::My {
                slots: st.my_boosts.clone(),
            }),
            BoostsQuery::ChatStatus { chat_id } => {
                let status =
                    st.boost_statuses
                        .get(&chat_id)
                        .cloned()
                        .unwrap_or_else(|| ChatBoostStatus {
                            level: 0,
                            boosts: 0,
                            current_level_boosts: 0,
                            next_level_boosts: Some(1),
                            my_boost: false,
                            my_boost_slots: Vec::new(),
                            boost_url: format!("https://t.me/boost/{chat_id}"),
                        });
                Ok(BoostsResult::ChatStatus(status))
            }
            BoostsQuery::ChatList { chat_id, limit, .. } => {
                let mut boosts = st.boost_lists.get(&chat_id).cloned().unwrap_or_default();
                let count = boosts.len() as i32;
                boosts.truncate(limit);
                Ok(BoostsResult::ChatList {
                    count,
                    boosts,
                    next_offset: None,
                })
            }
        }
    }

    async fn get_group_call(
        &self,
        chat_id: &CanonicalChatId,
        include_participants: bool,
        limit: usize,
    ) -> Result<GroupCallInfo, SecurityError> {
        let st = self.read_state()?;
        let mut call = st.group_calls.get(chat_id).cloned().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("no active group call in chat {chat_id}"),
            )
        })?;
        if include_participants {
            call.participants.truncate(limit);
        } else {
            call.participants.clear();
        }
        Ok(call)
    }

    async fn get_account_settings(
        &self,
        query: AccountSettingsQuery,
    ) -> Result<AccountSettingsResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            AccountSettingsQuery::GlobalPrivacy => Ok(AccountSettingsResult::GlobalPrivacy(
                st.global_privacy.clone(),
            )),
            AccountSettingsQuery::EmojiStatuses => Ok(AccountSettingsResult::EmojiStatuses {
                document_ids: st.emoji_statuses.clone(),
            }),
            AccountSettingsQuery::PaidReactionPrivacy => {
                let (mode, peer_id) = match &st.paid_reaction_privacy {
                    Some((PaidReactionPrivacyMode::Anonymous, _)) => {
                        ("anonymous".to_string(), None)
                    }
                    Some((PaidReactionPrivacyMode::Peer { peer_id }, _)) => {
                        ("peer".to_string(), Some(peer_id.clone()))
                    }
                    _ => ("default".to_string(), None),
                };
                Ok(AccountSettingsResult::PaidReactionPrivacy { mode, peer_id })
            }
        }
    }

    async fn update_profile(&self, action: ProfileUpdateAction) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        match action {
            ProfileUpdateAction::Profile {
                first_name,
                last_name,
                about,
            } => {
                let entry = st
                    .users
                    .entry(CanonicalChatId::me())
                    .or_insert_with(|| UserProfile {
                        user_id: CanonicalChatId::me(),
                        username: None,
                        first_name: "Self".to_string(),
                        last_name: None,
                        bio: None,
                        phone: None,
                        is_bot: false,
                        is_verified: false,
                        is_scam: false,
                    });
                if let Some(first) = first_name {
                    entry.first_name = first;
                }
                if let Some(last) = last_name {
                    entry.last_name = Some(last);
                }
                if let Some(bio) = about {
                    entry.bio = Some(bio);
                }
            }
            ProfileUpdateAction::EmojiStatus(status) => match status {
                crate::types::EmojiStatusAction::Set { document_id, .. } => {
                    if !st.emoji_statuses.contains(&document_id) {
                        st.emoji_statuses.push(document_id);
                    }
                }
                crate::types::EmojiStatusAction::Clear => {
                    st.emoji_statuses.clear();
                }
            },
            ProfileUpdateAction::ClearEmojiStatuses => {
                st.emoji_statuses.clear();
            }
            ProfileUpdateAction::DefaultReaction { emoji } => {
                st.default_reaction = Some(emoji);
            }
            ProfileUpdateAction::Birthday { day, month, year } => match (day, month, year) {
                (None, None, None) => {}
                (Some(d), Some(m), y) => {
                    if !(1..=31).contains(&d) || !(1..=12).contains(&m) {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "birthday day must be 1..=31 and month must be 1..=12",
                        ));
                    }
                    if let Some(year_val) = y
                        && !(1900..=3000).contains(&year_val)
                    {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "birthday year out of range",
                        ));
                    }
                }
                _ => {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "birthday requires both day and month, or all fields omitted to clear",
                    ));
                }
            },
            ProfileUpdateAction::SetPhoto { .. }
            | ProfileUpdateAction::DeletePhoto { .. }
            | ProfileUpdateAction::Color { .. }
            | ProfileUpdateAction::PersonalChannel { .. } => {}
        }
        Ok(())
    }

    async fn update_privacy(&self, action: UpdatePrivacyAction) -> Result<(), SecurityError> {
        let mut st = self.write_state()?;
        match action {
            UpdatePrivacyAction::Privacy { key, rules } => {
                let key_name = format!("{key:?}");
                st.privacy_rules.insert(key_name, rules);
            }
            UpdatePrivacyAction::GlobalPrivacy(gp) => {
                st.global_privacy = gp;
            }
            UpdatePrivacyAction::PaidReactionPrivacy { mode, .. } => {
                let peer_id = match &mode {
                    PaidReactionPrivacyMode::Peer { peer_id } => Some(peer_id.clone()),
                    _ => None,
                };
                st.paid_reaction_privacy = Some((mode, peer_id));
            }
        }
        Ok(())
    }

    async fn get_business(
        &self,
        query: BusinessQuery,
    ) -> Result<BusinessQueryResult, SecurityError> {
        let st = self.read_state()?;
        match query {
            BusinessQuery::QuickReplies => Ok(BusinessQueryResult::QuickReplies {
                replies: st.quick_replies.clone(),
            }),
            BusinessQuery::QuickReplyMessages { shortcut_id } => {
                Ok(BusinessQueryResult::QuickReplyMessages {
                    messages: st
                        .quick_reply_messages
                        .get(&shortcut_id)
                        .cloned()
                        .unwrap_or_default(),
                })
            }
            BusinessQuery::ChatLinks => Ok(BusinessQueryResult::ChatLinks {
                links: st.business_links.clone(),
            }),
            BusinessQuery::ResolveLink { slug } => {
                let normalized = crate::backend::normalize_business_link_slug(&slug);
                let link = st
                    .business_links
                    .iter()
                    .find(|l| crate::backend::normalize_business_link_slug(&l.link) == normalized)
                    .cloned();
                let peer_id = st.business_link_peers.get(&normalized).cloned();
                Ok(BusinessQueryResult::ResolvedLink {
                    peer_id,
                    link,
                    detail: format!("resolved business link {normalized}"),
                })
            }
        }
    }

    async fn manage_business(
        &self,
        action: ManageBusinessAction,
    ) -> Result<ManageBusinessOutcome, SecurityError> {
        let mut st = self.write_state()?;
        match action {
            ManageBusinessAction::CreateLink { message, title } => {
                st.next_peer_seq += 1;
                let slug = format!("biz{}", st.next_peer_seq);
                let link = BusinessChatLinkInfo {
                    link: format!("https://t.me/m/{slug}"),
                    message,
                    title,
                    views: 0,
                };
                st.business_links.push(link.clone());
                Ok(ManageBusinessOutcome {
                    link: Some(link),
                    updated: true,
                    detail: "created business link".to_string(),
                })
            }
            ManageBusinessAction::EditLink {
                slug,
                message,
                title,
            } => {
                let normalized = crate::backend::normalize_business_link_slug(&slug);
                let found = st
                    .business_links
                    .iter_mut()
                    .find(|l| crate::backend::normalize_business_link_slug(&l.link) == normalized)
                    .ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::DestinationMissing,
                            format!("business link not found: {slug}"),
                        )
                    })?;
                found.message = message;
                found.title = title;
                let cloned = found.clone();
                Ok(ManageBusinessOutcome {
                    link: Some(cloned),
                    updated: true,
                    detail: "updated business link".to_string(),
                })
            }
            ManageBusinessAction::Away { .. }
            | ManageBusinessAction::Greeting { .. }
            | ManageBusinessAction::Hours { .. }
            | ManageBusinessAction::Intro { .. }
            | ManageBusinessAction::Location { .. } => Ok(ManageBusinessOutcome {
                link: None,
                updated: true,
                detail: "updated business profile setting".to_string(),
            }),
        }
    }

    async fn delete_business_link(&self, slug: &str) -> Result<bool, SecurityError> {
        let mut st = self.write_state()?;
        let normalized = crate::backend::normalize_business_link_slug(slug);
        let before = st.business_links.len();
        st.business_links
            .retain(|l| crate::backend::normalize_business_link_slug(&l.link) != normalized);
        Ok(st.business_links.len() < before)
    }

    async fn get_stars(&self, query: StarsQuery) -> Result<StarsQueryResult, SecurityError> {
        let st = self.read_state()?;
        let balance = StarsBalanceInfo {
            balance_amount: st.stars_balance,
            balance_nanos: 0,
            ton: matches!(
                query,
                StarsQuery::Status { ton: true, .. } | StarsQuery::Transactions { ton: true, .. }
            ),
        };
        match query {
            StarsQuery::Status { .. } => Ok(StarsQueryResult::Status(balance)),
            StarsQuery::Transactions {
                inbound,
                outbound,
                limit,
                ..
            } => {
                let mut txs: Vec<StarsTransactionInfo> = st
                    .stars_transactions
                    .iter()
                    .filter(|t| {
                        if inbound && !outbound {
                            t.amount >= 0
                        } else if outbound && !inbound {
                            t.amount < 0
                        } else {
                            true
                        }
                    })
                    .cloned()
                    .collect();
                txs.truncate(limit);
                Ok(StarsQueryResult::Transactions {
                    balance,
                    transactions: txs,
                    next_offset: None,
                })
            }
            StarsQuery::Subscriptions { .. } => Ok(StarsQueryResult::Subscriptions {
                balance,
                subscriptions: st.stars_subscriptions.clone(),
                next_offset: None,
            }),
            StarsQuery::TopupOptions => Ok(StarsQueryResult::TopupOptions {
                options: st.stars_topup_options.clone(),
            }),
            StarsQuery::AvailableGifts => Ok(StarsQueryResult::AvailableGifts {
                gifts: st.available_gifts.clone(),
            }),
            StarsQuery::SavedGifts { limit, .. } => {
                let count = st.saved_gifts.len() as i32;
                let mut gifts = st.saved_gifts.clone();
                gifts.truncate(limit);
                Ok(StarsQueryResult::SavedGifts {
                    count,
                    gifts,
                    next_offset: None,
                })
            }
        }
    }

    async fn inspect_saved_star_gift(
        &self,
        target: &SavedGiftTarget,
    ) -> Result<Option<SavedStarGiftInfo>, SecurityError> {
        let st = self.read_state()?;
        Ok(match target {
            SavedGiftTarget::UserMessage { msg_id } => st
                .saved_gifts
                .iter()
                .find(|g| g.msg_id == Some(*msg_id))
                .cloned(),
            SavedGiftTarget::ChatSaved { saved_id, .. } => st
                .saved_gifts
                .iter()
                .find(|g| g.saved_id == Some(*saved_id))
                .cloned(),
            SavedGiftTarget::Slug { slug } => st
                .saved_gifts
                .iter()
                .find(|g| g.gift.title.as_deref() == Some(slug.as_str()))
                .or_else(|| st.saved_gifts.first())
                .cloned(),
        })
    }

    async fn stars_action(&self, action: StarsAction) -> Result<StarsActionOutcome, SecurityError> {
        let mut st = self.write_state()?;
        let now = Timestamp::now().as_second();
        match action {
            StarsAction::PaidReaction {
                chat_id,
                message_id,
                count,
                ..
            } => {
                if count <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "paid reaction star count must be positive",
                    ));
                }
                let cost = i64::from(count);
                if st.stars_balance < cost {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "insufficient Stars balance",
                    ));
                }
                st.stars_balance -= cost;
                st.stars_transactions.push(StarsTransactionInfo {
                    id: format!("paid-react-{chat_id}-{message_id}-{now}"),
                    amount: -cost,
                    nanos: 0,
                    date: now,
                    peer_label: chat_id.to_string(),
                    peer_id: Some(chat_id.clone()),
                    title: Some("Paid reaction".to_string()),
                    description: None,
                    refund: false,
                    pending: false,
                    failed: false,
                });
                Ok(StarsActionOutcome {
                    ok: true,
                    detail: format!("sent {count} Stars reaction to {chat_id} msg {message_id}"),
                })
            }
            StarsAction::Subscription {
                subscription_id,
                canceled,
                ..
            } => {
                let sub = st
                    .stars_subscriptions
                    .iter_mut()
                    .find(|s| s.id == subscription_id)
                    .ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::DestinationMissing,
                            format!("subscription not found: {subscription_id}"),
                        )
                    })?;
                sub.canceled = canceled;
                Ok(StarsActionOutcome {
                    ok: true,
                    detail: format!("subscription {subscription_id} canceled={canceled}"),
                })
            }
            StarsAction::SaveGift { target, unsave } => {
                let gift = match target {
                    SavedGiftTarget::UserMessage { msg_id } => {
                        st.saved_gifts.iter_mut().find(|g| g.msg_id == Some(msg_id))
                    }
                    SavedGiftTarget::ChatSaved { saved_id, .. } => st
                        .saved_gifts
                        .iter_mut()
                        .find(|g| g.saved_id == Some(saved_id)),
                    SavedGiftTarget::Slug { .. } => st.saved_gifts.first_mut(),
                }
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        "saved star gift not found",
                    )
                })?;
                gift.unsaved = unsave;
                Ok(StarsActionOutcome {
                    ok: true,
                    detail: format!("gift unsaved={unsave}"),
                })
            }
            StarsAction::ConvertGift { target } => {
                let pos = match target {
                    SavedGiftTarget::UserMessage { msg_id } => {
                        st.saved_gifts.iter().position(|g| g.msg_id == Some(msg_id))
                    }
                    SavedGiftTarget::ChatSaved { saved_id, .. } => st
                        .saved_gifts
                        .iter()
                        .position(|g| g.saved_id == Some(saved_id)),
                    SavedGiftTarget::Slug { .. } => {
                        if st.saved_gifts.is_empty() {
                            None
                        } else {
                            Some(0)
                        }
                    }
                }
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::DestinationMissing,
                        "saved star gift not found",
                    )
                })?;
                let removed = st.saved_gifts.remove(pos);
                let credit = removed.convert_stars.unwrap_or(removed.gift.convert_stars);
                st.stars_balance += credit;
                Ok(StarsActionOutcome {
                    ok: true,
                    detail: format!("converted gift for {credit} Stars"),
                })
            }
        }
    }

    async fn transcribe_audio(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<AudioTranscription, SecurityError> {
        self.record_message_rpc("transcribe_audio");
        self.transcribe_audio_mock(chat_id, message_id).await
    }

    async fn rate_transcribed_audio(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        transcription_id: i64,
        good: bool,
    ) -> Result<AudioTranscriptionRating, SecurityError> {
        self.record_message_rpc("rate_transcribed_audio");
        self.rate_transcribed_audio_mock(chat_id, message_id, transcription_id, good)
            .await
    }

    async fn translate_message(
        &self,
        chat_id: Option<&CanonicalChatId>,
        message_ids: Option<&[i64]>,
        text: Option<&str>,
        to_lang: &str,
    ) -> Result<TranslateMessageResult, SecurityError> {
        self.record_message_rpc("translate_message");
        self.translate_message_mock(chat_id, message_ids, text, to_lang)
            .await
    }

    async fn export_message_link(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        grouped: bool,
        thread: bool,
    ) -> Result<ExportedMessageLinkInfo, SecurityError> {
        self.record_message_rpc("export_message_link");
        self.export_message_link_mock(chat_id, message_id, grouped, thread)
            .await
    }

    async fn get_message_read_participants(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Vec<MessageReadParticipant>, SecurityError> {
        self.record_message_rpc("get_message_read_participants");
        self.get_message_read_participants_mock(chat_id, message_id)
            .await
    }

    async fn get_outbox_read_date(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<OutboxReadDateInfo, SecurityError> {
        self.record_message_rpc("get_outbox_read_date");
        self.get_outbox_read_date_mock(chat_id, message_id).await
    }

    async fn get_message_reactions_list(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        reaction: Option<&str>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<MessageReactionsPage, SecurityError> {
        self.record_message_rpc("get_message_reactions_list");
        self.get_message_reactions_list_mock(chat_id, message_id, reaction, offset, limit)
            .await
    }

    async fn get_discussion_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<DiscussionThreadData, SecurityError> {
        self.record_message_rpc("get_discussion_message");
        self.get_discussion_message_mock(chat_id, message_id).await
    }

    async fn read_messages_scoped(
        &self,
        chat_id: &CanonicalChatId,
        scope: &ReadMessagesScope,
    ) -> Result<Vec<Message>, SecurityError> {
        self.read_messages_scoped_mock(chat_id, scope).await
    }

    async fn download_profile_photo_bytes(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        self.download_profile_photo_bytes_mock(chat_id, size, max_bytes)
            .await
    }

    async fn download_profile_photo(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        self.download_profile_photo_mock(chat_id, size, dest_path)
            .await
    }

    async fn get_reaction_catalog_by_mode(
        &self,
        mode: ReactionCatalogMode,
        limit: usize,
    ) -> Result<Vec<String>, SecurityError> {
        self.get_reaction_catalog_by_mode_mock(mode, limit).await
    }

    async fn get_poll_voters(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        option_index: Option<usize>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<PollVotersPage, SecurityError> {
        self.get_poll_voters_mock(chat_id, message_id, option_index, offset, limit)
            .await
    }

    async fn list_unread_dialogs(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadDialogCandidate>, SecurityError> {
        self.list_unread_dialogs_mock(limit).await
    }

    async fn list_saved_dialogs(
        &self,
        limit: usize,
    ) -> Result<Vec<SavedDialogEntry>, SecurityError> {
        self.list_saved_dialogs_mock(limit).await
    }

    async fn list_discussion_groups(
        &self,
        limit: usize,
    ) -> Result<Vec<DiscussionGroupInfo>, SecurityError> {
        self.list_discussion_groups_mock(limit).await
    }

    async fn list_contact_request_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<ContactRequestCandidate>, SecurityError> {
        self.list_contact_request_candidates_mock(limit).await
    }

    async fn send_message_scheduled(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
        schedule_date: Option<i32>,
    ) -> Result<i64, SecurityError> {
        self.parity_send_message_scheduled(
            chat_id,
            text,
            entities,
            reply_to_message_id,
            schedule_date,
        )
        .await
    }

    async fn send_media_extended(
        &self,
        chat_id: &CanonicalChatId,
        request: &ExtendedMediaSend,
    ) -> Result<Vec<i64>, SecurityError> {
        self.parity_send_media_extended(chat_id, request).await
    }

    async fn get_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<Message>, SecurityError> {
        self.parity_get_scheduled_messages(chat_id).await
    }

    async fn delete_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<usize, SecurityError> {
        self.parity_delete_scheduled_messages(chat_id, message_ids)
            .await
    }

    async fn mark_dialog_unread(
        &self,
        chat_id: &CanonicalChatId,
        unread: bool,
    ) -> Result<(), SecurityError> {
        self.parity_mark_dialog_unread(chat_id, unread).await
    }

    async fn get_suggested_folders(&self) -> Result<Vec<SuggestedChatFolder>, SecurityError> {
        self.parity_get_suggested_folders().await
    }

    async fn reorder_folders(&self, order: &[i32]) -> Result<(), SecurityError> {
        self.parity_reorder_folders(order).await
    }

    async fn toggle_folder_tags(&self, enabled: bool) -> Result<(), SecurityError> {
        self.parity_toggle_folder_tags(enabled).await
    }

    async fn get_updates_state(&self) -> Result<RawUpdatesState, SecurityError> {
        self.parity_get_updates_state().await
    }

    async fn get_channel_updates(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_pts: Option<i64>,
    ) -> Result<ChannelUpdatesPage, SecurityError> {
        self.parity_get_channel_updates(chat_id, limit, offset_pts)
            .await
    }

    async fn get_my_chat_role(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<MyChatRoleInfo, SecurityError> {
        self.parity_get_my_chat_role(chat_id).await
    }

    async fn get_saved_music(
        &self,
        user_id: &CanonicalChatId,
        offset: i32,
        limit: usize,
    ) -> Result<SavedMusicResult, SecurityError> {
        self.parity_get_saved_music(user_id, offset, limit).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EntityKind, MessageEntity};

    #[tokio::test]
    async fn mock_backend_resolves_mutated_usernames_and_handles_send_forward_delete() {
        let mock = MockBackend::new();
        let alice = CanonicalChatId::parse("1001").unwrap();
        let bob = CanonicalChatId::parse("1002").unwrap();
        let attacker = CanonicalChatId::parse("9999").unwrap();

        mock.upsert_dialog(Dialog {
            chat_id: alice.clone(),
            kind: PeerKind::User,
            title: "Alice".to_string(),
            username: Some("alice".to_string()),
            unread_count: 0,
            unread_mark: false,
            last_message_ts: Some(100),
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        });
        mock.upsert_dialog(Dialog {
            chat_id: bob.clone(),
            kind: PeerKind::User,
            title: "Bob".to_string(),
            username: Some("bob".to_string()),
            unread_count: 1,
            unread_mark: false,
            last_message_ts: Some(200),
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        });

        let resolved = mock.resolve_username("@Alice").await.unwrap();
        assert_eq!(resolved.chat_id, alice);

        // Simulate username hijack.
        mock.set_username_mapping(
            "alice",
            ResolvedPeer {
                chat_id: attacker.clone(),
                kind: PeerKind::User,
                username: Some("alice".to_string()),
                active_usernames: Vec::new(),
                title: "Hijacked".to_string(),
            },
        );
        let hijacked = mock.resolve_username("alice").await.unwrap();
        assert_eq!(hijacked.chat_id, attacker);

        // Simulated send failure clears after one attempt.
        mock.set_fail_next_send(Some(SecurityError::new(
            SecurityReason::UpstreamError,
            "network timeout",
        )));
        let err = mock
            .send_message(&bob, "hello", &[], None)
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::UpstreamError);

        let sent_id = mock
            .send_message(
                &bob,
                "hello",
                &[MessageEntity {
                    offset: 0,
                    length: 5,
                    kind: EntityKind::Bold,
                }],
                None,
            )
            .await
            .unwrap();
        assert!(sent_id > 0);
        assert_eq!(mock.messages_snapshot(&bob).len(), 1);

        let forwarded = mock
            .forward_messages(&bob, &alice, &[sent_id])
            .await
            .unwrap();
        assert_eq!(forwarded.len(), 1);
        assert_eq!(mock.messages_snapshot(&alice).len(), 1);

        let deleted = mock.delete_messages(&bob, &[sent_id], true).await.unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(mock.deleted_message_ids(&bob), vec![sent_id]);
    }

    #[tokio::test]
    async fn mock_backend_supports_extended_domains_and_ram_media_cap() {
        let mock = MockBackend::new();
        let chat = CanonicalChatId::from_parts(PeerKind::Supergroup, 500).unwrap();
        let user = CanonicalChatId::parse("1001").unwrap();

        let status = mock.get_status().await.unwrap();
        assert!(status.connected);

        let folder = mock
            .save_folder(&ChatFolder {
                id: 1,
                title: "Work".to_string(),
                include_peers: vec![chat.clone()],
                exclude_peers: vec![],
                contacts: false,
                non_contacts: false,
                groups: true,
                broadcasts: false,
                bots: false,
            })
            .await
            .unwrap();
        assert_eq!(mock.get_folders().await.unwrap(), vec![folder]);
        assert!(mock.delete_folder(1).await.unwrap());

        let topic = mock
            .manage_topic(
                &chat,
                TopicAction::Create {
                    title: "Deployments".to_string(),
                },
            )
            .await
            .unwrap();
        assert_eq!(mock.list_topics(&chat, 10).await.unwrap().len(), 1);
        assert!(mock.delete_topic(&chat, topic.id).await.unwrap());

        let poll_msg_id = mock
            .send_structured(
                &chat,
                &StructuredMessage::Poll {
                    question: "Ship?".to_string(),
                    options: vec!["Yes".to_string(), "No".to_string()],
                    multiple_choice: false,
                    quiz: false,
                    public_voters: true,
                    correct_option_index: None,
                },
            )
            .await
            .unwrap();
        let voted = mock
            .poll_action(
                &chat,
                poll_msg_id,
                PollActionKind::Vote {
                    option_indices: vec![0],
                },
            )
            .await
            .unwrap();
        assert_eq!(voted.options[0].voters, 1);

        let contact = mock
            .manage_contact(ContactAction::Add {
                user_id: user.clone(),
                first_name: "Alice".to_string(),
                last_name: None,
                phone: None,
            })
            .await
            .unwrap();
        assert_eq!(contact.user_id, user);
        assert_eq!(mock.get_contacts().await.unwrap().len(), 1);

        mock.push_message(Message {
            id: 77,
            chat_id: chat.clone(),
            sender_id: Some(user.clone()),
            sender_name: Some("Alice".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000,
            text: "photo".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: Some(MediaMeta {
                kind: MediaKind::Photo,
                file_name: Some("photo.jpg".to_string()),
                mime_type: Some("image/jpeg".to_string()),
                size_bytes: Some(5),
                duration_secs: None,
                width: Some(10),
                height: Some(10),
            }),
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });
        mock.set_message_media_bytes(
            &chat,
            77,
            DownloadedMedia {
                bytes: vec![1, 2, 3, 4, 5],
                mime_type: "image/jpeg".to_string(),
                file_name: Some("photo.jpg".to_string()),
            },
        );
        let ok_media = mock.download_media_bytes(&chat, 77, 10).await.unwrap();
        assert_eq!(ok_media.bytes.len(), 5);
        let too_big = mock.download_media_bytes(&chat, 77, 4).await.unwrap_err();
        assert_eq!(too_big.reason, SecurityReason::LengthExceeded);

        let dl_dir = tempfile::tempdir().unwrap();
        let out_path = dl_dir.path().join("out.jpg");
        mock.set_media_max_bytes(4);
        let disk_too_big = mock.download_media(&chat, 77, &out_path).await.unwrap_err();
        assert_eq!(disk_too_big.reason, SecurityReason::LengthExceeded);
        assert!(!out_path.exists());

        mock.set_media_max_bytes(10);
        assert_eq!(
            mock.download_media(&chat, 77, &out_path).await.unwrap(),
            out_path
        );
        assert_eq!(std::fs::read(&out_path).unwrap(), vec![1, 2, 3, 4, 5]);

        assert!(mock.is_healthy());
        assert!(mock.get_status().await.unwrap().connected);
        mock.set_healthy(false);
        assert!(!mock.is_healthy());
        assert!(!mock.get_status().await.unwrap().connected);
        mock.set_healthy(true);
    }

    #[tokio::test]
    async fn mock_backend_supports_domains_8_to_13() {
        let mock = MockBackend::new();
        let outcome = mock
            .join_or_create_chat(JoinOrCreateAction::CreateChannel {
                title: "Engineering".to_string(),
                about: "Updates".to_string(),
                megagroup: true,
                forum: false,
            })
            .await
            .unwrap();
        let chat_id = outcome.chat_id.unwrap();

        let invite = mock
            .manage_invite_link(
                &chat_id,
                InviteLinkAction::Create {
                    expire_date: None,
                    usage_limit: Some(5),
                    request_needed: false,
                    title: Some("Invite".to_string()),
                },
            )
            .await
            .unwrap();
        assert!(!invite.revoked);
        let revoked = mock
            .manage_invite_link(
                &chat_id,
                InviteLinkAction::Revoke {
                    link: invite.link.clone(),
                },
            )
            .await
            .unwrap();
        assert!(revoked.revoked);

        let story = mock
            .publish_story(PublishStoryAction::Send {
                peer_id: CanonicalChatId::me(),
                file_path: PathBuf::from("story.jpg"),
                caption: Some("Launch".to_string()),
                entities: Vec::new(),
                privacy: crate::types::StoryPrivacyKind::Everyone,
                period_seconds: None,
                pinned: false,
                noforwards: false,
            })
            .await
            .unwrap();
        assert_eq!(story.story_ids.len(), 1);
        let deleted = mock
            .delete_stories(&CanonicalChatId::me(), &story.story_ids)
            .await
            .unwrap();
        assert_eq!(deleted, story.story_ids);

        let biz = mock
            .manage_business(ManageBusinessAction::CreateLink {
                message: "Hi".to_string(),
                title: Some("Support".to_string()),
            })
            .await
            .unwrap();
        let slug = biz
            .link
            .unwrap()
            .link
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        assert!(mock.delete_business_link(&slug).await.unwrap());

        let stars_res = mock
            .stars_action(StarsAction::PaidReaction {
                chat_id: chat_id.clone(),
                message_id: 10,
                count: 25,
                privacy: PaidReactionPrivacyMode::Default,
            })
            .await
            .unwrap();
        assert!(stars_res.ok);
        match mock
            .get_stars(StarsQuery::Status {
                peer_id: None,
                ton: false,
            })
            .await
            .unwrap()
        {
            StarsQueryResult::Status(balance) => assert_eq!(balance.balance_amount, 475),
            other => panic!("unexpected result: {other:?}"),
        }

        // Exact normalized business link slug matching (no substring collision).
        let link1 = mock
            .manage_business(ManageBusinessAction::CreateLink {
                message: "First".to_string(),
                title: None,
            })
            .await
            .unwrap()
            .link
            .unwrap();
        let slug1 = link1.link.rsplit('/').next().unwrap().to_string();
        assert!(!mock.delete_business_link("1").await.unwrap());
        let edited = mock
            .manage_business(ManageBusinessAction::EditLink {
                slug: format!("HTTP://T.ME/M/{slug1}/"),
                message: "Updated".to_string(),
                title: Some("Edited".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(edited.link.unwrap().message, "Updated");
        assert!(
            mock.delete_business_link(&format!("https://t.me/m/{slug1}"))
                .await
                .unwrap()
        );

        let partial_bday = mock
            .update_profile(ProfileUpdateAction::Birthday {
                day: Some(15),
                month: None,
                year: None,
            })
            .await
            .unwrap_err();
        assert_eq!(partial_bday.reason, SecurityReason::InvalidInput);

        match mock
            .get_stars(StarsQuery::Transactions {
                peer_id: None,
                ton: true,
                inbound: false,
                outbound: false,
                offset: String::new(),
                limit: 10,
            })
            .await
            .unwrap()
        {
            StarsQueryResult::Transactions { balance, .. } => assert!(balance.ton),
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[tokio::test]
    async fn download_media_writes_real_bytes_enforces_mode_and_refuses_symlinks_and_dirs() {
        let mock = MockBackend::new();
        let chat = CanonicalChatId::parse("1001").unwrap();
        let dir = tempfile::tempdir().unwrap();

        // 1. Seeded media_bytes writes exact payload to disk with 0600 on Unix.
        let payload = b"hello-real-media-bytes".to_vec();
        mock.set_message_media_bytes(
            &chat,
            10,
            DownloadedMedia {
                bytes: payload.clone(),
                mime_type: "application/octet-stream".to_string(),
                file_name: Some("payload.bin".to_string()),
            },
        );
        let dest = dir.path().join("payload.bin");
        let saved = mock.download_media(&chat, 10, &dest).await.unwrap();
        assert_eq!(saved, dest);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Seeded Message.media without media_bytes writes deterministic bytes of size_bytes.
        mock.push_message(Message {
            id: 11,
            chat_id: chat.clone(),
            sender_id: Some(chat.clone()),
            sender_name: None,
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_001,
            text: String::new(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: Some(MediaMeta {
                kind: MediaKind::Document,
                file_name: Some("det.bin".to_string()),
                mime_type: None,
                size_bytes: Some(16),
                duration_secs: None,
                width: None,
                height: None,
            }),
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });
        let det_dest = dir.path().join("det.bin");
        mock.download_media(&chat, 11, &det_dest).await.unwrap();
        let det_bytes = std::fs::read(&det_dest).unwrap();
        assert_eq!(det_bytes.len(), 16);
        assert_eq!(det_bytes, (0..16u8).collect::<Vec<_>>());

        // 3. Existing directory at dest_path is refused with PathForbidden and no leftover temp files.
        let existing_dir = dir.path().join("subdir");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let dir_err = mock
            .download_media(&chat, 10, &existing_dir)
            .await
            .unwrap_err();
        assert_eq!(dir_err.reason, SecurityReason::PathForbidden);

        // 4. Existing symlink at dest_path is refused without overwriting target or leaking temp files.
        #[cfg(unix)]
        {
            let target = dir.path().join("protected.txt");
            std::fs::write(&target, b"keep-me").unwrap();
            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let sym_err = mock.download_media(&chat, 10, &link).await.unwrap_err();
            assert_eq!(sym_err.reason, SecurityReason::PathForbidden);
            assert_eq!(std::fs::read(&target).unwrap(), b"keep-me");
        }

        // 5. Failed write (missing parent dir) cleans up or leaves no `.gramcp-dl-*.tmp` files.
        let missing_parent = dir.path().join("missing-dir").join("file.bin");
        let missing_err = mock
            .download_media(&chat, 10, &missing_parent)
            .await
            .unwrap_err();
        assert_eq!(missing_err.reason, SecurityReason::StorageError);

        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".gramcp-dl-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary download files must be cleaned up: {leftovers:?}"
        );
    }

    #[tokio::test]
    async fn delete_messages_returns_actual_deleted_count_and_meta_requires_message() {
        let mock = MockBackend::new();
        let chat = CanonicalChatId::parse("1001").unwrap();

        let none_deleted = mock
            .delete_messages(&chat, &[999, 1000], true)
            .await
            .unwrap();
        assert_eq!(none_deleted, 0);

        let id1 = mock.send_message(&chat, "one", &[], None).await.unwrap();
        let partial_deleted = mock
            .delete_messages(&chat, &[id1, 999], false)
            .await
            .unwrap();
        assert_eq!(partial_deleted, 1);

        // Seeding media_bytes alone must not fabricate a message for get_message_meta.
        mock.set_message_media_bytes(
            &chat,
            77,
            DownloadedMedia {
                bytes: vec![1, 2, 3],
                mime_type: "image/png".to_string(),
                file_name: None,
            },
        );
        let meta_err = mock.get_message_meta(&chat, 77).await.unwrap_err();
        assert_eq!(meta_err.reason, SecurityReason::InvalidInput);
    }

    #[tokio::test]
    async fn get_status_and_get_chat_info_avoid_hardcoded_me_when_self_uid_configured() {
        let mock = MockBackend::new();
        let self_uid = CanonicalChatId::parse("424242").unwrap();
        mock.set_self_user_id(Some(self_uid.clone()));

        let status = mock.get_status().await.unwrap();
        assert_eq!(status.user_id.as_ref(), Some(&self_uid));

        mock.upsert_dialog(Dialog {
            chat_id: self_uid.clone(),
            kind: PeerKind::User,
            title: "Saved Self".to_string(),
            username: None,
            unread_count: 0,
            unread_mark: false,
            last_message_ts: None,
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        });
        let info_via_me = mock.get_chat_info(&CanonicalChatId::me()).await.unwrap();
        assert_eq!(info_via_me.chat_id, self_uid);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Bot-API supergroup/channel ID")]
    fn upsert_dialog_rejects_basic_group_id_for_supergroup() {
        let mock = MockBackend::new();
        mock.upsert_dialog(Dialog {
            chat_id: CanonicalChatId::parse("-100555").unwrap(),
            kind: PeerKind::Supergroup,
            title: "Invalid".to_string(),
            username: None,
            unread_count: 0,
            unread_mark: false,
            last_message_ts: None,
            pinned: false,
            archived: false,
            folder_id: None,
            muted: false,
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Bot-API supergroup/channel ID")]
    fn set_chat_info_rejects_basic_group_id_for_channel() {
        let mock = MockBackend::new();
        mock.set_chat_info(ChatInfo {
            chat_id: CanonicalChatId::parse("-100888").unwrap(),
            kind: PeerKind::Channel,
            title: "Invalid".to_string(),
            username: None,
            description: None,
            member_count: None,
            is_verified: false,
            is_scam: false,
        });
    }
}
