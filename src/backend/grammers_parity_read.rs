use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use grammers_client::media::Downloadable;
use grammers_client::peer::Peer;
use grammers_session::types::PeerId;
use grammers_tl_types as tl;

use crate::backend::grammers::{
    DEFAULT_RPC_TIMEOUT, GrammersBackend, MEDIA_TRANSFER_TIMEOUT, convert_dialog, convert_message,
    convert_poll, convert_tl_message_raw, enforce_media_byte_cap, map_invocation_err,
    peer_to_canonical_id, reaction_label, ref_to_input_channel, ref_to_input_user,
    tl_chat_to_canonical, tl_peer_to_canonical, tl_to_entities,
};
use crate::types::{
    CanonicalChatId, DownloadedMedia, FactCheckInfo, Message, PeerKind, PollInfo, SecurityError,
    SecurityReason,
};
use crate::types_parity_read::{
    AudioTranscription, AudioTranscriptionRating, ContactRequestCandidate, DiscussionChatInfo,
    DiscussionGroupInfo, DiscussionThreadData, ExportedMessageLinkInfo, MessageReactionEntry,
    MessageReactionsPage, MessageReadParticipant, OutboxReadDateInfo, PollVoterInfo,
    PollVotersPage, ProfilePhotoSize, ReactionCatalogMode, ReadMessagesFilter, ReadMessagesScope,
    SavedDialogEntry, TranslateMessageResult, TranslatedTextItem, UnreadDialogCandidate,
};

const MAX_SCOPED_PAGES: usize = 20;
const DIALOG_SCAN_MIN: usize = 200;
const DIALOG_SCAN_MAX: usize = 1000;

/// Converts a raw Telegram `FactCheck` structure into `FactCheckInfo`.
pub(crate) fn convert_tl_fact_check(fc: &tl::enums::FactCheck) -> Option<FactCheckInfo> {
    let tl::enums::FactCheck::Check(c) = fc;
    let (text, entities) = match c.text.as_ref() {
        Some(tl::enums::TextWithEntities::Entities(t)) => {
            (Some(t.text.clone()), tl_to_entities(&t.entities))
        }
        None => (None, Vec::new()),
    };
    Some(FactCheckInfo {
        need_check: c.need_check,
        country: c.country.clone(),
        text,
        entities,
        hash: c.hash,
    })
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

fn compute_tl_scope_bounds(
    offset_id: Option<i64>,
    min_id: Option<i64>,
    max_id: Option<i64>,
) -> Result<(i32, i32, i32), SecurityError> {
    let cur_offset_id = offset_id.map(to_msg_id_i32).transpose()?.unwrap_or(0);
    let tl_min_id = min_id
        .map(to_msg_id_i32)
        .transpose()?
        .map(|v| v.saturating_sub(1))
        .unwrap_or(0);
    // Telegram TL `max_id` is exclusive and `0` means unbounded; saturate instead of wrapping to 0.
    let tl_max_id = max_id
        .map(to_msg_id_i32)
        .transpose()?
        .map(|v| v.saturating_add(1))
        .unwrap_or(0);
    Ok((cur_offset_id, tl_min_id, tl_max_id))
}

async fn resolve_saved_dialog_offset_peer(
    backend: &GrammersBackend,
    peer: &tl::enums::Peer,
    user_hashes: &HashMap<i64, i64>,
    chat_hashes: &HashMap<i64, i64>,
) -> tl::enums::InputPeer {
    match peer {
        tl::enums::Peer::User(u) => {
            let access_hash = match user_hashes.get(&u.user_id).copied() {
                Some(h) => h,
                None => match PeerId::user(u.user_id) {
                    Some(pid) => backend.cached_peer_access_hash(pid).await.unwrap_or(0),
                    None => 0,
                },
            };
            tl::enums::InputPeer::User(tl::types::InputPeerUser {
                user_id: u.user_id,
                access_hash,
            })
        }
        tl::enums::Peer::Chat(c) => {
            tl::enums::InputPeer::Chat(tl::types::InputPeerChat { chat_id: c.chat_id })
        }
        tl::enums::Peer::Channel(c) => {
            let access_hash = match chat_hashes.get(&c.channel_id).copied() {
                Some(h) => h,
                None => match PeerId::channel(c.channel_id) {
                    Some(pid) => backend.cached_peer_access_hash(pid).await.unwrap_or(0),
                    None => 0,
                },
            };
            tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                channel_id: c.channel_id,
                access_hash,
            })
        }
    }
}

fn parse_tl_reaction(raw: &str) -> Result<tl::enums::Reaction, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "reaction filter cannot be empty",
        ));
    }
    if trimmed == "paid" {
        return Ok(tl::enums::Reaction::Paid);
    }
    if let Some(doc_id_str) = trimmed.strip_prefix("custom:") {
        let document_id = doc_id_str.trim().parse::<i64>().map_err(|_| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("invalid custom reaction document_id: {raw}"),
            )
        })?;
        return Ok(tl::enums::Reaction::CustomEmoji(
            tl::types::ReactionCustomEmoji { document_id },
        ));
    }
    Ok(tl::enums::Reaction::Emoji(tl::types::ReactionEmoji {
        emoticon: trimmed.to_string(),
    }))
}

#[derive(Clone)]
struct PeerDisplayMeta {
    kind: PeerKind,
    display_name: Option<String>,
    username: Option<String>,
}

fn build_peer_meta_map(
    users: &[tl::enums::User],
    chats: &[tl::enums::Chat],
) -> HashMap<CanonicalChatId, PeerDisplayMeta> {
    let mut map = HashMap::new();
    for u in users {
        if let tl::enums::User::User(user) = u
            && let Ok(cid) = CanonicalChatId::from_parts(PeerKind::User, user.id)
        {
            let name = [user.first_name.as_deref(), user.last_name.as_deref()]
                .into_iter()
                .flatten()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let username = user
                .username
                .as_deref()
                .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase());
            let display_name = if name.is_empty() {
                username.as_ref().map(|u| format!("@{u}"))
            } else {
                Some(name)
            };
            map.insert(
                cid,
                PeerDisplayMeta {
                    kind: PeerKind::User,
                    display_name,
                    username,
                },
            );
        }
    }
    for c in chats {
        if let Some((cid, title)) = tl_chat_to_canonical(c) {
            let (kind, username) = match c {
                tl::enums::Chat::Channel(ch) => (
                    if ch.megagroup {
                        PeerKind::Supergroup
                    } else {
                        PeerKind::Channel
                    },
                    ch.username
                        .as_deref()
                        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase()),
                ),
                tl::enums::Chat::ChannelForbidden(ch) => (
                    if ch.megagroup {
                        PeerKind::Supergroup
                    } else {
                        PeerKind::Channel
                    },
                    None,
                ),
                tl::enums::Chat::Community(_) | tl::enums::Chat::CommunityForbidden(_) => {
                    (PeerKind::Supergroup, None)
                }
                _ => (PeerKind::BasicGroup, None),
            };
            map.insert(
                cid,
                PeerDisplayMeta {
                    kind,
                    display_name: title,
                    username,
                },
            );
        }
    }
    map
}

fn convert_tl_message_with_peers(
    raw: tl::enums::Message,
    fallback_chat: &CanonicalChatId,
    peer_map: &HashMap<CanonicalChatId, PeerDisplayMeta>,
) -> Option<Message> {
    let mut msg = convert_tl_message_raw(raw, fallback_chat)?;
    if msg.sender_name.is_none()
        && let Some(ref sid) = msg.sender_id
        && let Some(meta) = peer_map.get(sid)
    {
        msg.sender_name = meta.display_name.clone();
    }
    Some(msg)
}

fn chat_to_discussion_info(chat: &tl::enums::Chat) -> Option<DiscussionChatInfo> {
    let (chat_id, title_opt) = tl_chat_to_canonical(chat)?;
    let (kind, username) = match chat {
        tl::enums::Chat::Chat(_) | tl::enums::Chat::Forbidden(_) => (PeerKind::BasicGroup, None),
        tl::enums::Chat::Channel(ch) => (
            if ch.megagroup {
                PeerKind::Supergroup
            } else {
                PeerKind::Channel
            },
            ch.username
                .as_deref()
                .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase()),
        ),
        tl::enums::Chat::ChannelForbidden(ch) => (
            if ch.megagroup {
                PeerKind::Supergroup
            } else {
                PeerKind::Channel
            },
            None,
        ),
        tl::enums::Chat::Community(_) | tl::enums::Chat::CommunityForbidden(_) => {
            (PeerKind::Supergroup, None)
        }
        tl::enums::Chat::Empty(_) => return None,
    };
    Some(DiscussionChatInfo {
        chat_id,
        kind,
        title: title_opt.unwrap_or_default(),
        username,
    })
}

fn chat_to_discussion_group(chat: &tl::enums::Chat) -> Option<DiscussionGroupInfo> {
    let info = chat_to_discussion_info(chat)?;
    let member_count = match chat {
        tl::enums::Chat::Chat(c) => u64::try_from(c.participants_count).ok(),
        tl::enums::Chat::Channel(c) => c.participants_count.and_then(|n| u64::try_from(n).ok()),
        _ => None,
    };
    Some(DiscussionGroupInfo {
        chat_id: info.chat_id,
        kind: info.kind,
        title: info.title,
        username: info.username,
        member_count,
    })
}

fn unpack_tl_messages(
    res: tl::enums::messages::Messages,
) -> (
    Vec<tl::enums::Message>,
    Vec<tl::enums::User>,
    Vec<tl::enums::Chat>,
) {
    match res {
        tl::enums::messages::Messages::Messages(m) => (m.messages, m.users, m.chats),
        tl::enums::messages::Messages::Slice(m) => (m.messages, m.users, m.chats),
        tl::enums::messages::Messages::ChannelMessages(m) => (m.messages, m.users, m.chats),
        tl::enums::messages::Messages::NotModified(_) => (Vec::new(), Vec::new(), Vec::new()),
    }
}

fn raw_tl_message_id(msg: &tl::enums::Message) -> i32 {
    match msg {
        tl::enums::Message::Empty(m) => m.id,
        tl::enums::Message::Message(m) => m.id,
        tl::enums::Message::Service(m) => m.id,
    }
}

fn sniff_image_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        "image/png"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else {
        "image/jpeg"
    }
}

fn pick_photo_thumb_size(sizes: &[tl::enums::PhotoSize], size: ProfilePhotoSize) -> String {
    let mut ranked: Vec<(i32, &str)> = sizes
        .iter()
        .filter_map(|ps| match ps {
            tl::enums::PhotoSize::Size(s) => Some((s.size, s.r#type.as_str())),
            tl::enums::PhotoSize::PhotoCachedSize(c) => {
                Some((i32::try_from(c.bytes.len()).unwrap_or(0), c.r#type.as_str()))
            }
            tl::enums::PhotoSize::Progressive(p) => {
                Some((*p.sizes.last().unwrap_or(&0), p.r#type.as_str()))
            }
            _ => None,
        })
        .collect();
    ranked.sort_by_key(|(sz, _)| *sz);
    match size {
        ProfilePhotoSize::Big => ranked
            .last()
            .map(|(_, t)| (*t).to_string())
            .unwrap_or_else(|| "c".to_string()),
        ProfilePhotoSize::Small => ranked
            .first()
            .map(|(_, t)| (*t).to_string())
            .unwrap_or_else(|| "a".to_string()),
    }
}

enum ProfilePhotoSource {
    Peer(grammers_client::media::ChatPhoto),
    Raw(tl::enums::InputFileLocation),
}

impl Downloadable for ProfilePhotoSource {
    fn to_raw_input_location(&self) -> Option<tl::enums::InputFileLocation> {
        match self {
            Self::Peer(cp) => cp.to_raw_input_location(),
            Self::Raw(loc) => Some(loc.clone()),
        }
    }
}

fn peer_is_forum(peer: &Peer) -> bool {
    match peer {
        Peer::Channel(ch) => ch.raw.forum,
        Peer::Group(g) => matches!(&g.raw, tl::enums::Chat::Channel(ch) if ch.forum),
        _ => false,
    }
}

impl GrammersBackend {
    async fn resolve_profile_photo_source(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
    ) -> Result<ProfilePhotoSource, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let peer = if chat_id.is_me() {
            let me = self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client().get_me())
                .await?;
            Peer::User(me)
        } else {
            self.invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client().resolve_peer(peer_ref))
                .await?
        };
        let big = matches!(size, ProfilePhotoSize::Big);
        if let Some(chat_photo) = peer.photo(big).await.map_err(map_invocation_err)? {
            return Ok(ProfilePhotoSource::Peer(chat_photo));
        }

        if let Ok(user_id) = ref_to_input_user(peer_ref) {
            let photos_res = self
                .invoke_rpc(&tl::functions::photos::GetUserPhotos {
                    user_id,
                    offset: 0,
                    max_id: 0,
                    limit: 1,
                })
                .await?;
            let photos = match photos_res {
                tl::enums::photos::Photos::Photos(p) => p.photos,
                tl::enums::photos::Photos::Slice(p) => p.photos,
            };
            if let Some(tl::enums::Photo::Photo(photo)) = photos.into_iter().next() {
                let thumb_size = pick_photo_thumb_size(&photo.sizes, size);
                return Ok(ProfilePhotoSource::Raw(
                    tl::enums::InputFileLocation::InputPhotoFileLocation(
                        tl::types::InputPhotoFileLocation {
                            id: photo.id,
                            access_hash: photo.access_hash,
                            file_reference: photo.file_reference,
                            thumb_size,
                        },
                    ),
                ));
            }
        }

        Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("peer {chat_id} has no profile photo"),
        ))
    }

    pub(crate) async fn get_message_by_global_id_impl(
        &self,
        message_id: i64,
    ) -> Result<Message, SecurityError> {
        let id = to_msg_id_i32(message_id)?;
        let res = self
            .invoke_rpc(&tl::functions::messages::GetMessages {
                id: vec![tl::enums::InputMessage::Id(tl::types::InputMessageId {
                    id,
                })],
            })
            .await?;
        let (raw_msgs, users, chats) = unpack_tl_messages(res);
        self.cache_tl_peers(&users, &chats).await;
        let peer_map = build_peer_meta_map(&users, &chats);
        let not_found = || {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} not found"),
            )
        };
        let raw = raw_msgs
            .into_iter()
            .find(|m| raw_tl_message_id(m) == id)
            .ok_or_else(not_found)?;
        convert_tl_message_with_peers(raw, &CanonicalChatId::me(), &peer_map)
            .filter(|m| m.id == message_id)
            .ok_or_else(not_found)
    }

    pub(crate) async fn transcribe_audio_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<AudioTranscription, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id = to_msg_id_i32(message_id)?;
        let tl::enums::messages::TranscribedAudio::Audio(res) = self
            .invoke_rpc(&tl::functions::messages::TranscribeAudio {
                peer: peer_ref.into(),
                msg_id,
            })
            .await?;
        Ok(AudioTranscription {
            chat_id: chat_id.clone(),
            message_id,
            transcription_id: res.transcription_id,
            text: res.text,
            pending: res.pending,
            trial_remains_num: res.trial_remains_num,
            trial_remains_until_date: res.trial_remains_until_date,
        })
    }

    pub(crate) async fn rate_transcribed_audio_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        transcription_id: i64,
        good: bool,
    ) -> Result<AudioTranscriptionRating, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id = to_msg_id_i32(message_id)?;
        let rated = self
            .invoke_rpc(&tl::functions::messages::RateTranscribedAudio {
                peer: peer_ref.into(),
                msg_id,
                transcription_id,
                good,
            })
            .await?;
        Ok(AudioTranscriptionRating {
            chat_id: chat_id.clone(),
            message_id,
            transcription_id,
            good,
            rated,
        })
    }

    pub(crate) async fn translate_message_impl(
        &self,
        chat_id: Option<&CanonicalChatId>,
        message_ids: Option<&[i64]>,
        text: Option<&str>,
        to_lang: &str,
    ) -> Result<TranslateMessageResult, SecurityError> {
        let req = match (chat_id, message_ids, text) {
            (Some(cid), Some(ids), None) => {
                let peer_ref = self.resolve_peer_ref(cid).await?;
                let id_vec = ids
                    .iter()
                    .copied()
                    .map(to_msg_id_i32)
                    .collect::<Result<Vec<_>, _>>()?;
                tl::functions::messages::TranslateText {
                    peer: Some(peer_ref.into()),
                    id: Some(id_vec),
                    text: None,
                    to_lang: to_lang.to_string(),
                    tone: None,
                }
            }
            (None, None, Some(raw_text)) => tl::functions::messages::TranslateText {
                peer: None,
                id: None,
                text: Some(vec![tl::enums::TextWithEntities::Entities(
                    tl::types::TextWithEntities {
                        text: raw_text.to_string(),
                        entities: Vec::new(),
                    },
                )]),
                to_lang: to_lang.to_string(),
                tone: None,
            },
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "translate_message requires either (chat + message_ids) or text",
                ));
            }
        };

        let tl::enums::messages::TranslatedText::TranslateResult(res) =
            self.invoke_rpc(&req).await?;
        let items = res
            .result
            .into_iter()
            .enumerate()
            .map(
                |(idx, tl::enums::TextWithEntities::Entities(t))| TranslatedTextItem {
                    message_id: message_ids.and_then(|ids| ids.get(idx).copied()),
                    text: t.text,
                    entities: tl_to_entities(&t.entities),
                },
            )
            .collect();

        Ok(TranslateMessageResult {
            chat_id: chat_id.cloned(),
            to_lang: to_lang.to_string(),
            items,
        })
    }

    pub(crate) async fn export_message_link_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        grouped: bool,
        thread: bool,
    ) -> Result<ExportedMessageLinkInfo, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let channel = ref_to_input_channel(peer_ref)?;
        let id = to_msg_id_i32(message_id)?;
        let tl::enums::ExportedMessageLink::Link(res) = self
            .invoke_rpc(&tl::functions::channels::ExportMessageLink {
                grouped,
                thread,
                channel,
                id,
            })
            .await?;
        Ok(ExportedMessageLinkInfo {
            chat_id: chat_id.clone(),
            message_id,
            link: res.link,
            html: res.html,
        })
    }

    pub(crate) async fn get_message_read_participants_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Vec<MessageReadParticipant>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id = to_msg_id_i32(message_id)?;
        let res = self
            .invoke_rpc(&tl::functions::messages::GetMessageReadParticipants {
                peer: peer_ref.into(),
                msg_id,
            })
            .await?;
        res.into_iter()
            .map(|tl::enums::ReadParticipantDate::Date(d)| {
                Ok(MessageReadParticipant {
                    user_id: CanonicalChatId::from_parts(PeerKind::User, d.user_id)?,
                    date_ts: i64::from(d.date),
                })
            })
            .collect()
    }

    pub(crate) async fn get_outbox_read_date_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<OutboxReadDateInfo, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id = to_msg_id_i32(message_id)?;
        let tl::enums::OutboxReadDate::Date(res) = self
            .invoke_rpc(&tl::functions::messages::GetOutboxReadDate {
                peer: peer_ref.into(),
                msg_id,
            })
            .await?;
        Ok(OutboxReadDateInfo {
            chat_id: chat_id.clone(),
            message_id,
            date_ts: i64::from(res.date),
        })
    }

    pub(crate) async fn get_message_reactions_list_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        reaction: Option<&str>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<MessageReactionsPage, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let id = to_msg_id_i32(message_id)?;
        let reaction_tl = reaction.map(parse_tl_reaction).transpose()?;
        let tl::enums::messages::MessageReactionsList::List(res) = self
            .invoke_rpc(&tl::functions::messages::GetMessageReactionsList {
                peer: peer_ref.into(),
                id,
                reaction: reaction_tl,
                offset: offset.map(str::to_string),
                limit: i32::try_from(limit.clamp(1, 100)).unwrap_or(50),
            })
            .await?;

        self.cache_tl_peers(&res.users, &res.chats).await;
        let peer_map = build_peer_meta_map(&res.users, &res.chats);
        let reactions: Vec<MessageReactionEntry> = res
            .reactions
            .into_iter()
            .filter_map(|tl::enums::MessagePeerReaction::Reaction(r)| {
                let peer_id = tl_peer_to_canonical(&r.peer_id)?;
                let meta = peer_map.get(&peer_id);
                let reaction_str = reaction_label(&r.reaction).unwrap_or_default();
                Some(MessageReactionEntry {
                    peer_id,
                    display_name: meta.and_then(|m| m.display_name.clone()),
                    username: meta.and_then(|m| m.username.clone()),
                    reaction: reaction_str,
                    date_ts: i64::from(r.date),
                    big: r.big,
                    unread: r.unread,
                    my: r.my,
                })
            })
            .collect();

        Ok(MessageReactionsPage {
            chat_id: chat_id.clone(),
            message_id,
            count: reactions.len(),
            next_offset: res.next_offset,
            reactions,
        })
    }

    pub(crate) async fn get_discussion_message_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<DiscussionThreadData, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id = to_msg_id_i32(message_id)?;
        let tl::enums::messages::DiscussionMessage::Message(res) = self
            .invoke_rpc(&tl::functions::messages::GetDiscussionMessage {
                peer: peer_ref.into(),
                msg_id,
            })
            .await?;

        self.cache_tl_peers(&res.users, &res.chats).await;
        let peer_map = build_peer_meta_map(&res.users, &res.chats);
        let chats: Vec<DiscussionChatInfo> = res
            .chats
            .iter()
            .filter_map(chat_to_discussion_info)
            .collect();
        let fallback_chat = chats
            .first()
            .map(|c| c.chat_id.clone())
            .unwrap_or_else(|| chat_id.clone());
        let messages: Vec<Message> = res
            .messages
            .into_iter()
            .filter_map(|m| convert_tl_message_with_peers(m, &fallback_chat, &peer_map))
            .collect();

        Ok(DiscussionThreadData {
            chat_id: chat_id.clone(),
            message_id,
            max_id: res.max_id.map(i64::from),
            read_inbox_max_id: res.read_inbox_max_id.map(i64::from),
            read_outbox_max_id: res.read_outbox_max_id.map(i64::from),
            unread_count: u32::try_from(res.unread_count).unwrap_or(0),
            chats,
            messages,
        })
    }

    pub(crate) async fn read_messages_scoped_impl(
        &self,
        chat_id: &CanonicalChatId,
        scope: &ReadMessagesScope,
    ) -> Result<Vec<Message>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let thread_i32 = scope.thread_id.map(to_msg_id_i32).transpose()?;
        let (mut cur_offset_id, tl_min_id, tl_max_id) =
            compute_tl_scope_bounds(scope.offset_id, scope.min_id, scope.max_id)?;

        let target_limit = scope.limit.max(1);
        let mut out = Vec::new();
        let mut seen_ids = HashSet::new();

        for _ in 0..MAX_SCOPED_PAGES {
            if out.len() >= target_limit {
                break;
            }
            let remaining = (target_limit - out.len()).clamp(1, 100) as i32;
            let res = match scope.filter {
                ReadMessagesFilter::UnreadMentions => {
                    self.invoke_rpc(&tl::functions::messages::GetUnreadMentions {
                        peer: peer_ref.into(),
                        top_msg_id: thread_i32,
                        offset_id: cur_offset_id,
                        add_offset: 0,
                        limit: remaining,
                        max_id: tl_max_id,
                        min_id: tl_min_id,
                    })
                    .await?
                }
                ReadMessagesFilter::UnreadReactions => {
                    self.invoke_rpc(&tl::functions::messages::GetUnreadReactions {
                        peer: peer_ref.into(),
                        top_msg_id: thread_i32,
                        saved_peer_id: None,
                        offset_id: cur_offset_id,
                        add_offset: 0,
                        limit: remaining,
                        max_id: tl_max_id,
                        min_id: tl_min_id,
                    })
                    .await?
                }
                ReadMessagesFilter::All => {
                    let msg_id = thread_i32.ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "thread_id is required for scoped GetReplies",
                        )
                    })?;
                    self.invoke_rpc(&tl::functions::messages::GetReplies {
                        peer: peer_ref.into(),
                        msg_id,
                        offset_id: cur_offset_id,
                        offset_date: 0,
                        add_offset: 0,
                        limit: remaining,
                        max_id: tl_max_id,
                        min_id: tl_min_id,
                        hash: 0,
                    })
                    .await?
                }
            };

            let (raw_msgs, users, chats) = unpack_tl_messages(res);
            self.cache_tl_peers(&users, &chats).await;
            if raw_msgs.is_empty() {
                break;
            }
            let min_batch_id = raw_msgs.iter().map(raw_tl_message_id).min().unwrap_or(0);
            let peer_map = build_peer_meta_map(&users, &chats);
            for raw in raw_msgs {
                if let Some(msg) = convert_tl_message_with_peers(raw, chat_id, &peer_map)
                    && seen_ids.insert(msg.id)
                {
                    out.push(msg);
                }
            }
            if min_batch_id <= 0 || min_batch_id == cur_offset_id {
                break;
            }
            cur_offset_id = min_batch_id;
        }

        out.sort_by_key(|m| std::cmp::Reverse(m.id));
        out.truncate(target_limit);
        Ok(out)
    }

    pub(crate) async fn download_profile_photo_bytes_impl(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        let source = self.resolve_profile_photo_source(chat_id, size).await?;
        let mut download = self.client().iter_download(&source);
        let buf = tokio::time::timeout(MEDIA_TRANSFER_TIMEOUT, async {
            let mut buf = Vec::new();
            while let Some(chunk) = download.next().await.map_err(map_invocation_err)? {
                let next_total = buf.len().saturating_add(chunk.len());
                enforce_media_byte_cap(None, next_total, max_bytes)?;
                buf.extend_from_slice(&chunk);
            }
            Ok::<_, SecurityError>(buf)
        })
        .await
        .map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                format!(
                    "Telegram profile photo download timed out after {}s",
                    MEDIA_TRANSFER_TIMEOUT.as_secs()
                ),
            )
        })??;

        let mime_type = sniff_image_mime(&buf).to_string();
        let ext = match mime_type.as_str() {
            "image/png" => "png",
            "image/webp" => "webp",
            "image/gif" => "gif",
            _ => "jpg",
        };
        Ok(DownloadedMedia {
            bytes: buf,
            mime_type,
            file_name: Some(format!("profile_{}.{ext}", size.as_str())),
        })
    }

    pub(crate) async fn download_profile_photo_impl(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        let source = self.resolve_profile_photo_source(chat_id, size).await?;
        self.download_to_path_atomic(&source, dest_path, "Telegram profile photo download")
            .await
    }

    pub(crate) async fn get_reaction_catalog_by_mode_impl(
        &self,
        mode: ReactionCatalogMode,
        limit: usize,
    ) -> Result<Vec<String>, SecurityError> {
        let clamped = limit.clamp(1, 100);
        let limit_i32 = i32::try_from(clamped).unwrap_or(50);
        let res = match mode {
            ReactionCatalogMode::Top => {
                self.invoke_rpc(&tl::functions::messages::GetTopReactions {
                    limit: limit_i32,
                    hash: 0,
                })
                .await?
            }
            ReactionCatalogMode::Recent => {
                self.invoke_rpc(&tl::functions::messages::GetRecentReactions {
                    limit: limit_i32,
                    hash: 0,
                })
                .await?
            }
            ReactionCatalogMode::Available => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "available reaction catalog requires a target chat",
                ));
            }
        };

        match res {
            tl::enums::messages::Reactions::NotModified => Ok(Vec::new()),
            tl::enums::messages::Reactions::Reactions(r) => Ok(r
                .reactions
                .iter()
                .filter_map(reaction_label)
                .take(clamped)
                .collect()),
        }
    }

    pub(crate) async fn get_poll_voters_impl(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        option_index: Option<usize>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<PollVotersPage, SecurityError> {
        let (peer_ref, msg) = self.fetch_single_message(chat_id, message_id).await?;
        let poll_media = match msg.media() {
            Some(grammers_client::media::Media::Poll(p)) => p,
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} in {chat_id} is not a poll"),
                ));
            }
        };
        if !poll_media.raw.public_voters {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("poll {message_id} in {chat_id} does not expose public voters"),
            ));
        }

        let answer_bytes: Vec<Option<Vec<u8>>> = poll_media
            .raw
            .answers
            .iter()
            .map(|ans| match ans {
                tl::enums::PollAnswer::Answer(a) => Some(a.option.clone()),
                tl::enums::PollAnswer::InputPollAnswer(_) => None,
            })
            .collect();

        let option = match option_index {
            Some(idx) => {
                let bytes = answer_bytes
                    .get(idx)
                    .and_then(|opt| opt.as_ref())
                    .ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("poll option index out of range: {idx}"),
                        )
                    })?;
                Some(bytes.clone())
            }
            None => None,
        };

        let msg_id = to_msg_id_i32(message_id)?;
        let tl::enums::messages::VotesList::List(vl) = self
            .invoke_rpc(&tl::functions::messages::GetPollVotes {
                peer: peer_ref.into(),
                id: msg_id,
                option,
                offset: offset.map(str::to_string),
                limit: i32::try_from(limit.clamp(1, 100)).unwrap_or(50),
            })
            .await?;

        self.cache_tl_peers(&vl.users, &vl.chats).await;
        let peer_map = build_peer_meta_map(&vl.users, &vl.chats);
        let resolve_opt_idx = |bytes: &[u8]| -> Option<usize> {
            answer_bytes
                .iter()
                .position(|opt| opt.as_deref() == Some(bytes))
        };

        let voters: Vec<PollVoterInfo> = vl
            .votes
            .into_iter()
            .filter_map(|v| {
                let (peer, option_indices, date) = match v {
                    tl::enums::MessagePeerVote::Vote(pv) => (
                        pv.peer,
                        resolve_opt_idx(&pv.option).into_iter().collect(),
                        pv.date,
                    ),
                    tl::enums::MessagePeerVote::Multiple(pv) => (
                        pv.peer,
                        pv.options
                            .iter()
                            .filter_map(|o| resolve_opt_idx(o))
                            .collect(),
                        pv.date,
                    ),
                    tl::enums::MessagePeerVote::InputOption(pv) => {
                        (pv.peer, option_index.into_iter().collect(), pv.date)
                    }
                };
                let peer_id = tl_peer_to_canonical(&peer)?;
                let meta = peer_map.get(&peer_id);
                Some(PollVoterInfo {
                    peer_id,
                    display_name: meta.and_then(|m| m.display_name.clone()),
                    username: meta.and_then(|m| m.username.clone()),
                    option_indices,
                    date_ts: i64::from(date),
                })
            })
            .collect();

        Ok(PollVotersPage {
            count: voters.len(),
            next_offset: vl.next_offset,
            voters,
        })
    }

    pub(crate) async fn list_unread_dialogs_impl(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadDialogCandidate>, SecurityError> {
        let scan_limit = limit
            .saturating_mul(10)
            .clamp(DIALOG_SCAN_MIN, DIALOG_SCAN_MAX);
        let mut iter = self.client().iter_dialogs();
        let mut out = Vec::new();
        let mut scanned = 0usize;

        while scanned < scan_limit && out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(d) => {
                    scanned += 1;
                    let dialog = convert_dialog(&d)?;
                    if dialog.unread_count > 0 {
                        let is_forum = peer_is_forum(d.peer());
                        out.push(UnreadDialogCandidate { dialog, is_forum });
                    }
                }
                None => break,
            }
        }
        Ok(out)
    }

    pub(crate) async fn list_saved_dialogs_impl(
        &self,
        limit: usize,
    ) -> Result<Vec<SavedDialogEntry>, SecurityError> {
        let target_limit = limit.clamp(1, 500);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut offset_date = 0i32;
        let mut offset_id = 0i32;
        let mut offset_peer = tl::enums::InputPeer::Empty;

        for _ in 0..MAX_SCOPED_PAGES {
            if out.len() >= target_limit {
                break;
            }
            let page_limit = (target_limit - out.len()).clamp(1, 100) as i32;
            let res = self
                .invoke_rpc(&tl::functions::messages::GetSavedDialogs {
                    exclude_pinned: false,
                    parent_peer: None,
                    offset_date,
                    offset_id,
                    offset_peer: offset_peer.clone(),
                    limit: page_limit,
                    hash: 0,
                })
                .await?;

            let (dialogs, messages, chats, users, is_slice) = match res {
                tl::enums::messages::SavedDialogs::Dialogs(d) => {
                    (d.dialogs, d.messages, d.chats, d.users, false)
                }
                tl::enums::messages::SavedDialogs::Slice(d) => {
                    (d.dialogs, d.messages, d.chats, d.users, true)
                }
                tl::enums::messages::SavedDialogs::NotModified(_) => break,
            };
            if dialogs.is_empty() {
                break;
            }

            self.cache_tl_peers(&users, &chats).await;
            let peer_map = build_peer_meta_map(&users, &chats);
            let mut msg_by_id: HashMap<i32, tl::enums::Message> = messages
                .into_iter()
                .map(|m| (raw_tl_message_id(&m), m))
                .collect();

            let mut last_cursor: Option<(i32, i32, tl::enums::InputPeer)> = None;
            let user_hashes: HashMap<i64, i64> = users
                .iter()
                .filter_map(|u| match u {
                    tl::enums::User::User(user) if !user.min => {
                        user.access_hash.map(|h| (user.id, h))
                    }
                    _ => None,
                })
                .collect();
            let chat_hashes: HashMap<i64, i64> = chats
                .iter()
                .filter_map(|c| match c {
                    tl::enums::Chat::Channel(ch) if !ch.min => ch.access_hash.map(|h| (ch.id, h)),
                    _ => None,
                })
                .collect();

            for sd in dialogs {
                let (peer, pinned, top_message, unread_count) = match sd {
                    tl::enums::SavedDialog::Dialog(d) => (d.peer, d.pinned, d.top_message, 0u32),
                    tl::enums::SavedDialog::MonoForumDialog(d) => (
                        d.peer,
                        false,
                        d.top_message,
                        u32::try_from(d.unread_count).unwrap_or(0),
                    ),
                };
                let Some(peer_id) = tl_peer_to_canonical(&peer) else {
                    continue;
                };
                let raw_top = msg_by_id.remove(&top_message);
                let raw_date = raw_top.as_ref().and_then(|rm| match rm {
                    tl::enums::Message::Message(m) => Some(m.date),
                    tl::enums::Message::Service(m) => Some(m.date),
                    tl::enums::Message::Empty(_) => None,
                });
                let last_message =
                    raw_top.and_then(|rm| convert_tl_message_with_peers(rm, &peer_id, &peer_map));
                let last_message_ts = last_message
                    .as_ref()
                    .map(|m| m.date_ts)
                    .or_else(|| raw_date.map(i64::from));
                let last_message_preview = last_message
                    .as_ref()
                    .map(|m| m.text.clone())
                    .filter(|t| !t.is_empty());

                let next_offset_peer =
                    resolve_saved_dialog_offset_peer(self, &peer, &user_hashes, &chat_hashes).await;
                last_cursor = Some((
                    top_message,
                    raw_date
                        .or_else(|| last_message_ts.and_then(|ts| i32::try_from(ts).ok()))
                        .unwrap_or(0),
                    next_offset_peer,
                ));

                if !seen.insert(peer_id.clone()) {
                    continue;
                }
                let meta = peer_map.get(&peer_id);
                let kind = meta.map(|m| m.kind).unwrap_or_else(|| {
                    if peer_id.is_user() {
                        PeerKind::User
                    } else if peer_id.is_basic_group() {
                        PeerKind::BasicGroup
                    } else {
                        PeerKind::Channel
                    }
                });
                let title = meta
                    .and_then(|m| m.display_name.clone())
                    .unwrap_or_else(|| peer_id.to_string());
                let username = meta.and_then(|m| m.username.clone());

                out.push(SavedDialogEntry {
                    peer_id,
                    kind,
                    title,
                    username,
                    pinned,
                    top_message_id: i64::from(top_message),
                    last_message_ts,
                    last_message_preview,
                    last_message,
                    unread_count,
                });
            }

            if !is_slice {
                break;
            }
            match last_cursor {
                Some((id, date, peer_cursor))
                    if id > 0 && (id != offset_id || date != offset_date) =>
                {
                    offset_id = id;
                    offset_date = date;
                    offset_peer = peer_cursor;
                }
                _ => break,
            }
        }

        out.truncate(target_limit);
        Ok(out)
    }

    pub(crate) async fn list_discussion_groups_impl(
        &self,
        limit: usize,
    ) -> Result<Vec<DiscussionGroupInfo>, SecurityError> {
        let res = self
            .invoke_rpc(&tl::functions::channels::GetGroupsForDiscussion {})
            .await?;
        let chats = match res {
            tl::enums::messages::Chats::Chats(c) => c.chats,
            tl::enums::messages::Chats::Slice(c) => c.chats,
        };
        self.cache_tl_peers(&[], &chats).await;
        let mut groups: Vec<DiscussionGroupInfo> =
            chats.iter().filter_map(chat_to_discussion_group).collect();
        groups.truncate(limit);
        Ok(groups)
    }

    pub(crate) async fn list_contact_request_candidates_impl(
        &self,
        limit: usize,
    ) -> Result<Vec<ContactRequestCandidate>, SecurityError> {
        let scan_limit = limit
            .saturating_mul(10)
            .clamp(DIALOG_SCAN_MIN, DIALOG_SCAN_MAX);
        let mut iter = self.client().iter_dialogs();
        let mut out = Vec::new();
        let mut scanned = 0usize;

        while scanned < scan_limit && out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(d) => {
                    scanned += 1;
                    let Peer::User(user) = d.peer() else {
                        continue;
                    };
                    if user.is_self() || user.deleted() {
                        continue;
                    }
                    let dialog = convert_dialog(&d)?;
                    let is_bot = user.is_bot();
                    let last_message = d
                        .last_message
                        .as_ref()
                        .map(|m| convert_message(m, &dialog.chat_id));
                    out.push(ContactRequestCandidate {
                        dialog,
                        is_bot,
                        last_message,
                    });
                }
                None => break,
            }
        }
        Ok(out)
    }
}

/// Keeps `convert_poll` / `peer_to_canonical_id` exports verified alongside parity helpers.
#[allow(dead_code)]
pub(crate) fn _verify_reused_exports(
    chat_id: &CanonicalChatId,
    message_id: i64,
    poll: &tl::types::Poll,
    results: &tl::types::PollResults,
    peer: &Peer,
) -> (PollInfo, Result<CanonicalChatId, SecurityError>) {
    (
        convert_poll(chat_id, message_id, poll, results),
        peer_to_canonical_id(peer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EntityKind;

    #[test]
    fn convert_tl_fact_check_extracts_fields_and_entities() {
        let fc = tl::enums::FactCheck::Check(tl::types::FactCheck {
            need_check: false,
            country: Some("DE".to_string()),
            text: Some(tl::enums::TextWithEntities::Entities(
                tl::types::TextWithEntities {
                    text: "Checked text".to_string(),
                    entities: vec![tl::enums::MessageEntity::Bold(
                        tl::types::MessageEntityBold {
                            offset: 0,
                            length: 7,
                        },
                    )],
                },
            )),
            hash: 999,
        });
        let parsed = convert_tl_fact_check(&fc).unwrap();
        assert!(!parsed.need_check);
        assert_eq!(parsed.country.as_deref(), Some("DE"));
        assert_eq!(parsed.text.as_deref(), Some("Checked text"));
        assert_eq!(parsed.entities.len(), 1);
        assert_eq!(parsed.entities[0].kind, EntityKind::Bold);
        assert_eq!(parsed.hash, 999);
    }

    #[test]
    fn parse_tl_reaction_and_mime_sniffing_work_across_variants() {
        assert!(matches!(
            parse_tl_reaction("👍").unwrap(),
            tl::enums::Reaction::Emoji(_)
        ));
        assert!(matches!(
            parse_tl_reaction("paid").unwrap(),
            tl::enums::Reaction::Paid
        ));
        assert!(matches!(
            parse_tl_reaction("custom:12345").unwrap(),
            tl::enums::Reaction::CustomEmoji(tl::types::ReactionCustomEmoji { document_id: 12345 })
        ));
        assert_eq!(
            parse_tl_reaction(" ").unwrap_err().reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            sniff_image_mime(&[0x89, 0x50, 0x4E, 0x47, 0x0D]),
            "image/png"
        );
        assert_eq!(sniff_image_mime(b"RIFF\x00\x00\x00\x00WEBP"), "image/webp");
        assert_eq!(sniff_image_mime(&[0xFF, 0xD8, 0xFF]), "image/jpeg");
    }

    #[test]
    fn pick_photo_thumb_size_selects_largest_for_big_and_smallest_for_small() {
        let sizes = vec![
            tl::enums::PhotoSize::Size(tl::types::PhotoSize {
                r#type: "a".to_string(),
                w: 160,
                h: 160,
                size: 4_000,
            }),
            tl::enums::PhotoSize::Size(tl::types::PhotoSize {
                r#type: "c".to_string(),
                w: 640,
                h: 640,
                size: 42_000,
            }),
        ];
        assert_eq!(pick_photo_thumb_size(&sizes, ProfilePhotoSize::Big), "c");
        assert_eq!(pick_photo_thumb_size(&sizes, ProfilePhotoSize::Small), "a");
    }

    #[test]
    fn compute_tl_scope_bounds_rejects_non_positive_and_prevents_i32_max_overflow_to_zero() {
        assert_eq!(
            compute_tl_scope_bounds(Some(0), None, None)
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            compute_tl_scope_bounds(None, Some(-1), None)
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            compute_tl_scope_bounds(None, None, Some(-5))
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            compute_tl_scope_bounds(None, None, Some(i64::from(i32::MAX) + 1))
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );

        let (off, min, max) =
            compute_tl_scope_bounds(Some(10), Some(1), Some(i64::from(i32::MAX))).unwrap();
        assert_eq!(off, 10);
        assert_eq!(min, 0);
        assert_eq!(max, i32::MAX);
    }

    #[tokio::test]
    async fn cache_tl_peers_and_saved_dialog_offset_peer_avoid_zero_access_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.db");
        let backend = GrammersBackend::connect_with_session_max_bytes(&path, 12345, 1024).unwrap();

        let tl_user = tl::enums::User::User(tl::types::User {
            is_self: false,
            contact: false,
            mutual_contact: false,
            deleted: false,
            bot: false,
            bot_chat_history: false,
            bot_nochats: false,
            verified: false,
            restricted: false,
            min: false,
            bot_inline_geo: false,
            support: false,
            scam: false,
            apply_min_photo: false,
            fake: false,
            bot_attach_menu: false,
            premium: false,
            attach_menu_enabled: false,
            bot_can_edit: false,
            close_friend: false,
            stories_hidden: false,
            stories_unavailable: false,
            contact_require_premium: false,
            bot_business: false,
            bot_has_main_app: false,
            bot_forum_view: false,
            bot_forum_can_manage_topics: false,
            bot_can_manage_bots: false,
            bot_guestchat: false,
            bot_guard: false,
            bot_forum_sidebar: false,
            id: 555_111,
            access_hash: Some(987_654_321),
            first_name: Some("Saved".to_string()),
            last_name: None,
            username: None,
            phone: None,
            photo: None,
            status: None,
            bot_info_version: None,
            restriction_reason: None,
            bot_inline_placeholder: None,
            lang_code: None,
            emoji_status: None,
            usernames: None,
            stories_max_id: None,
            color: None,
            profile_color: None,
            bot_active_users: None,
            bot_verification_icon: None,
            send_paid_messages_stars: None,
            linked_community_id: None,
        });
        backend.cache_tl_peers(&[tl_user], &[]).await;

        let empty_hashes = HashMap::new();
        let peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 555_111 });
        let input_peer =
            resolve_saved_dialog_offset_peer(&backend, &peer, &empty_hashes, &empty_hashes).await;
        match input_peer {
            tl::enums::InputPeer::User(u) => {
                assert_eq!(u.user_id, 555_111);
                assert_eq!(u.access_hash, 987_654_321);
            }
            other => panic!("expected InputPeer::User, got {other:?}"),
        }

        backend.disconnect();
    }
}
