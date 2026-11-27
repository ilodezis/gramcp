use std::collections::{HashMap, HashSet};
use std::path::Path;

use grammers_client::media::{Media, Uploaded};
use grammers_session::Session;
use grammers_session::types::UpdateState;
use grammers_tl_types as tl;

use crate::backend::TelegramBackend;
use crate::backend::grammers::{
    GrammersBackend, convert_dialog_filter, convert_tl_message_raw, convert_update_message,
    entities_to_tl, extract_other_update_events, rand_id, ref_to_input_channel, ref_to_input_user,
    should_send_as_photo, tl_peer_to_canonical, validate_reply_to_message_id,
};
use crate::types::{
    CanonicalChatId, ChatAdminRightsConfig, Message, MessageEntity, PeerKind, SecurityError,
    SecurityReason, UpdateEvent,
};
use crate::types_parity_write::{
    ChannelUpdatesPage, ExtendedMediaPayload, ExtendedMediaSend, MyChatRoleInfo, RawUpdatesState,
    SavedMusicResult, SavedMusicTrack, SendMediaMode, SuggestedChatFolder,
};

impl GrammersBackend {
    pub(super) async fn parity_send_message_scheduled(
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
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = build_reply_to(reply_to_message_id)?;
        let tl_ents = entities_to_tl(entities);
        let random_id = rand_id();
        let updates = self
            .invoke_rpc(&tl::functions::messages::SendMessage {
                no_webpage: false,
                silent: false,
                background: false,
                clear_draft: false,
                noforwards: false,
                update_stickersets_order: false,
                invert_media: false,
                allow_paid_floodskip: false,
                peer: peer_ref.into(),
                reply_to,
                message: text.to_string(),
                random_id,
                reply_markup: None,
                entities: (!tl_ents.is_empty()).then_some(tl_ents),
                schedule_date,
                schedule_repeat_period: None,
                send_as: None,
                quick_reply_shortcut: None,
                effect: None,
                allow_paid_stars: None,
                suggested_post: None,
                rich_message: None,
            })
            .await?;
        let self_id = if chat_id.is_me() {
            self.self_user_id().await.ok().flatten()
        } else {
            None
        };
        let ids = extract_all_sent_message_ids(&updates, &[random_id], chat_id, self_id.as_ref());
        ids.into_iter().next().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "could not extract message id from scheduled SendMessage updates",
            )
        })
    }

    pub(super) async fn parity_send_media_extended(
        &self,
        chat_id: &CanonicalChatId,
        request: &ExtendedMediaSend,
    ) -> Result<Vec<i64>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = build_reply_to(request.reply_to_message_id)?;
        let tl_ents = entities_to_tl(&request.entities);

        match &request.payload {
            ExtendedMediaPayload::Single {
                file_path,
                mode,
                duration_secs,
            } => {
                self.ensure_outbox_file_within_cap(file_path).await?;
                let uploaded = self.upload_file_with_timeout(file_path).await?;
                let input_media =
                    build_single_input_media(uploaded, file_path, *mode, *duration_secs);
                let random_id = rand_id();
                let updates = self
                    .invoke_rpc(&tl::functions::messages::SendMedia {
                        silent: false,
                        background: false,
                        clear_draft: false,
                        noforwards: false,
                        update_stickersets_order: false,
                        invert_media: false,
                        allow_paid_floodskip: false,
                        peer: peer_ref.into(),
                        reply_to,
                        media: input_media,
                        message: request.caption.clone().unwrap_or_default(),
                        random_id,
                        reply_markup: None,
                        entities: (!tl_ents.is_empty()).then_some(tl_ents),
                        schedule_date: request.schedule_date,
                        schedule_repeat_period: None,
                        send_as: None,
                        quick_reply_shortcut: None,
                        effect: None,
                        allow_paid_stars: None,
                        suggested_post: None,
                    })
                    .await?;
                let self_id = if chat_id.is_me() {
                    self.self_user_id().await.ok().flatten()
                } else {
                    None
                };
                let ids =
                    extract_all_sent_message_ids(&updates, &[random_id], chat_id, self_id.as_ref());
                if ids.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "could not extract message id from SendMedia updates",
                    ));
                }
                Ok(ids)
            }
            ExtendedMediaPayload::Sticker {
                doc_id,
                access_hash,
                file_reference,
            } => {
                let input_media = tl::enums::InputMedia::Document(tl::types::InputMediaDocument {
                    spoiler: false,
                    id: tl::enums::InputDocument::Document(tl::types::InputDocument {
                        id: *doc_id,
                        access_hash: *access_hash,
                        file_reference: file_reference.clone(),
                    }),
                    video_cover: None,
                    video_timestamp: None,
                    ttl_seconds: None,
                    query: None,
                });
                let random_id = rand_id();
                let updates = self
                    .invoke_rpc(&tl::functions::messages::SendMedia {
                        silent: false,
                        background: false,
                        clear_draft: false,
                        noforwards: false,
                        update_stickersets_order: false,
                        invert_media: false,
                        allow_paid_floodskip: false,
                        peer: peer_ref.into(),
                        reply_to,
                        media: input_media,
                        message: request.caption.clone().unwrap_or_default(),
                        random_id,
                        reply_markup: None,
                        entities: (!tl_ents.is_empty()).then_some(tl_ents),
                        schedule_date: request.schedule_date,
                        schedule_repeat_period: None,
                        send_as: None,
                        quick_reply_shortcut: None,
                        effect: None,
                        allow_paid_stars: None,
                        suggested_post: None,
                    })
                    .await?;
                let self_id = if chat_id.is_me() {
                    self.self_user_id().await.ok().flatten()
                } else {
                    None
                };
                let ids =
                    extract_all_sent_message_ids(&updates, &[random_id], chat_id, self_id.as_ref());
                if ids.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "could not extract message id from sticker SendMedia updates",
                    ));
                }
                Ok(ids)
            }
            ExtendedMediaPayload::Album {
                file_paths,
                item_mode,
            } => {
                if !(2..=10).contains(&file_paths.len()) {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "album requires between 2 and 10 media files",
                    ));
                }
                for path in file_paths {
                    self.ensure_outbox_file_within_cap(path).await?;
                }

                let mut multi_media = Vec::with_capacity(file_paths.len());
                let mut random_ids = Vec::with_capacity(file_paths.len());
                for (idx, path) in file_paths.iter().enumerate() {
                    let uploaded = self.upload_file_with_timeout(path).await?;
                    let raw_input = build_single_input_media(uploaded, path, *item_mode, None);
                    let uploaded_media = self
                        .invoke_rpc(&tl::functions::messages::UploadMedia {
                            business_connection_id: None,
                            peer: peer_ref.into(),
                            media: raw_input,
                        })
                        .await?;
                    let reusable_media = Media::from_raw(uploaded_media)
                        .and_then(|m| m.to_raw_input_media())
                        .ok_or_else(|| {
                            SecurityError::new(
                                SecurityReason::UpstreamError,
                                "Telegram UploadMedia returned unsupported album item",
                            )
                        })?;
                    let random_id = rand_id();
                    random_ids.push(random_id);
                    let (msg_text, msg_entities) = if idx == 0 {
                        (
                            request.caption.clone().unwrap_or_default(),
                            (!tl_ents.is_empty()).then_some(tl_ents.clone()),
                        )
                    } else {
                        (String::new(), None)
                    };
                    multi_media.push(tl::enums::InputSingleMedia::Media(
                        tl::types::InputSingleMedia {
                            media: reusable_media,
                            random_id,
                            message: msg_text,
                            entities: msg_entities,
                        },
                    ));
                }

                let updates = self
                    .invoke_rpc(&tl::functions::messages::SendMultiMedia {
                        silent: false,
                        background: false,
                        clear_draft: false,
                        noforwards: false,
                        update_stickersets_order: false,
                        invert_media: false,
                        allow_paid_floodskip: false,
                        peer: peer_ref.into(),
                        reply_to,
                        multi_media,
                        schedule_date: request.schedule_date,
                        send_as: None,
                        quick_reply_shortcut: None,
                        effect: None,
                        allow_paid_stars: None,
                    })
                    .await?;
                let self_id = if chat_id.is_me() {
                    self.self_user_id().await.ok().flatten()
                } else {
                    None
                };
                let ids =
                    extract_all_sent_message_ids(&updates, &random_ids, chat_id, self_id.as_ref());
                if ids.is_empty() {
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "could not extract message ids from SendMultiMedia updates",
                    ));
                }
                Ok(ids)
            }
        }
    }

    pub(super) async fn parity_get_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<Message>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let res = self
            .invoke_rpc(&tl::functions::messages::GetScheduledHistory {
                peer: peer_ref.into(),
                hash: 0,
            })
            .await?;

        let (messages, users, chats) = match res {
            tl::enums::messages::Messages::Messages(m) => (m.messages, m.users, m.chats),
            tl::enums::messages::Messages::Slice(m) => (m.messages, m.users, m.chats),
            tl::enums::messages::Messages::ChannelMessages(m) => (m.messages, m.users, m.chats),
            tl::enums::messages::Messages::NotModified(_) => (Vec::new(), Vec::new(), Vec::new()),
        };

        let sender_names = build_sender_name_map(&users, &chats);
        let mut out = Vec::with_capacity(messages.len());
        for raw in messages {
            if let Some(mut msg) = convert_tl_message_raw(raw, chat_id) {
                if msg.sender_name.is_none()
                    && let Some(ref sid) = msg.sender_id
                    && let Some(name) = sender_names.get(sid)
                {
                    msg.sender_name = Some(name.clone());
                }
                out.push(msg);
            }
        }
        Ok(out)
    }

    pub(super) async fn parity_delete_scheduled_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<usize, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let ids_i32 = message_ids
            .iter()
            .map(|id| {
                i32::try_from(*id).map_err(|_| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message_id out of range: {id}"),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let updates = self
            .invoke_rpc(&tl::functions::messages::DeleteScheduledMessages {
                peer: peer_ref.into(),
                id: ids_i32.clone(),
            })
            .await?;

        Ok(count_deleted_scheduled_updates(&updates).unwrap_or(ids_i32.len()))
    }

    pub(super) async fn parity_mark_dialog_unread(
        &self,
        chat_id: &CanonicalChatId,
        unread: bool,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        self.invoke_rpc(&tl::functions::messages::MarkDialogUnread {
            unread,
            parent_peer: None,
            peer: tl::enums::InputDialogPeer::Peer(tl::types::InputDialogPeer {
                peer: peer_ref.into(),
            }),
        })
        .await?;
        Ok(())
    }

    pub(super) async fn parity_get_suggested_folders(
        &self,
    ) -> Result<Vec<SuggestedChatFolder>, SecurityError> {
        let suggested = self
            .invoke_rpc(&tl::functions::messages::GetSuggestedDialogFilters {})
            .await?;
        Ok(suggested
            .into_iter()
            .filter_map(|item| {
                let tl::enums::DialogFilterSuggested::Suggested(s) = item;
                convert_dialog_filter(s.filter).map(|folder| SuggestedChatFolder {
                    folder,
                    description: s.description,
                })
            })
            .collect())
    }

    pub(super) async fn parity_reorder_folders(&self, order: &[i32]) -> Result<(), SecurityError> {
        self.invoke_rpc(&tl::functions::messages::UpdateDialogFiltersOrder {
            order: order.to_vec(),
        })
        .await?;
        Ok(())
    }

    pub(super) async fn parity_toggle_folder_tags(
        &self,
        enabled: bool,
    ) -> Result<(), SecurityError> {
        self.invoke_rpc(&tl::functions::messages::ToggleDialogFilterTags { enabled })
            .await?;
        Ok(())
    }

    pub(super) async fn parity_get_updates_state(&self) -> Result<RawUpdatesState, SecurityError> {
        let tl::enums::updates::State::State(st) = self
            .invoke_rpc(&tl::functions::updates::GetState {})
            .await?;
        Ok(RawUpdatesState {
            pts: st.pts,
            qts: st.qts,
            date: st.date,
            seq: st.seq,
            unread_count: st.unread_count,
        })
    }

    pub(super) async fn parity_get_channel_updates(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_pts: Option<i64>,
    ) -> Result<ChannelUpdatesPage, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let channel = ref_to_input_channel(peer_ref)?;
        let bare_channel_id = match &channel {
            tl::enums::InputChannel::Channel(c) => c.channel_id,
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "operation requires a supergroup or channel",
                ));
            }
        };

        let pts = match offset_pts {
            Some(o) if o > 0 => i32::try_from(o).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("offset pts out of range: {o}"),
                )
            })?,
            Some(_) => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "offset pts must be positive",
                ));
            }
            None => {
                let cached = self
                    .session()
                    .updates_state()
                    .await
                    .ok()
                    .and_then(|st| {
                        st.channels
                            .into_iter()
                            .find(|c| c.id == bare_channel_id)
                            .map(|c| c.pts)
                    })
                    .unwrap_or(0);
                if cached > 0 {
                    cached
                } else {
                    self.fetch_channel_pts(channel.clone())
                        .await
                        .unwrap_or(1)
                        .max(1)
                }
            }
        };

        let diff = self
            .invoke_rpc(&tl::functions::updates::GetChannelDifference {
                force: false,
                channel: channel.clone(),
                filter: tl::enums::ChannelMessagesFilter::Empty,
                pts,
                limit: i32::try_from(limit.min(100)).unwrap_or(100),
            })
            .await?;

        let (next_pts, is_final, timeout, mut updates) = match diff {
            tl::enums::updates::ChannelDifference::Empty(e) => {
                (e.pts, e.r#final, e.timeout, Vec::new())
            }
            tl::enums::updates::ChannelDifference::Difference(d) => {
                let mut events = Vec::new();
                events.extend(d.new_messages.iter().map(convert_update_message));
                events.extend(extract_other_update_events(&d.other_updates));
                (d.pts, d.r#final, d.timeout, events)
            }
            tl::enums::updates::ChannelDifference::TooLong(t) => {
                let dialog_pts = match &t.dialog {
                    tl::enums::Dialog::Dialog(d) => d.pts,
                    _ => None,
                };
                let refreshed_pts = match dialog_pts {
                    Some(p) if p > 0 => p,
                    _ => self.fetch_channel_pts(channel).await.unwrap_or(pts).max(1),
                };
                let mut events: Vec<UpdateEvent> =
                    t.messages.iter().map(convert_update_message).collect();
                if limit > 0 {
                    events.truncate(limit.saturating_sub(1));
                    events.push(UpdateEvent {
                        update_id: i64::from(refreshed_pts),
                        kind: "too_long".to_string(),
                        chat_id: Some(chat_id.clone()),
                        message_id: None,
                        sender_id: None,
                        forward_from_id: None,
                        reply_to_peer_id: None,
                        reply_from_id: None,
                        embedded_peer_ids: Vec::new(),
                        text: None,
                        timestamp_ts: 0,
                    });
                } else {
                    events.clear();
                }
                (refreshed_pts, t.r#final, t.timeout, events)
            }
        };

        persist_channel_pts_if_live(
            self.session().as_ref(),
            bare_channel_id,
            next_pts,
            offset_pts,
        )
        .await;

        for ev in &mut updates {
            if ev.chat_id.is_none() {
                ev.chat_id = Some(chat_id.clone());
            }
        }
        updates.truncate(limit);

        Ok(ChannelUpdatesPage {
            chat_id: chat_id.clone(),
            pts: next_pts,
            is_final,
            timeout,
            updates,
            state: None,
        })
    }

    async fn fetch_channel_pts(&self, channel: tl::enums::InputChannel) -> Option<i32> {
        let full = self
            .invoke_rpc(&tl::functions::channels::GetFullChannel { channel })
            .await
            .ok()?;
        let tl::enums::messages::ChatFull::Full(f) = full;
        match f.full_chat {
            tl::enums::ChatFull::ChannelFull(cf) => Some(cf.pts),
            _ => None,
        }
    }

    pub(super) async fn parity_get_my_chat_role(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<MyChatRoleInfo, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::Channel(ch) => {
                let channel = tl::enums::InputChannel::Channel(tl::types::InputChannel {
                    channel_id: ch.channel_id,
                    access_hash: ch.access_hash,
                });
                let resp = self
                    .invoke_rpc(&tl::functions::channels::GetParticipant {
                        channel,
                        participant: tl::enums::InputPeer::PeerSelf,
                    })
                    .await;
                match resp {
                    Ok(tl::enums::channels::ChannelParticipant::Participant(p)) => {
                        Ok(channel_participant_to_role(chat_id, p.participant))
                    }
                    Err(err) if err.message.contains("USER_NOT_PARTICIPANT") => {
                        Ok(MyChatRoleInfo {
                            chat_id: chat_id.clone(),
                            role: "left".to_string(),
                            admin_rights: None,
                            rank: None,
                        })
                    }
                    Err(err) => Err(err),
                }
            }
            tl::enums::InputPeer::Chat(c) => {
                let tl::enums::messages::ChatFull::Full(full) = self
                    .invoke_rpc(&tl::functions::messages::GetFullChat { chat_id: c.chat_id })
                    .await?;
                let mut self_raw_id = full.users.iter().find_map(|u| match u {
                    tl::enums::User::User(usr) if usr.is_self => Some(usr.id),
                    _ => None,
                });
                if self_raw_id.is_none()
                    && let Some(cid) = self.self_user_id().await?
                {
                    self_raw_id = cid.as_str().parse::<i64>().ok();
                }

                let mut chat_forbidden = false;
                let mut chat_left = false;
                let mut chat_creator = false;
                let mut chat_admin_rights = None;
                for ch in &full.chats {
                    match ch {
                        tl::enums::Chat::Chat(chat) if chat.id == c.chat_id => {
                            chat_left = chat.left;
                            chat_creator = chat.creator;
                            chat_admin_rights =
                                chat.admin_rights.as_ref().map(tl_admin_rights_to_config);
                        }
                        tl::enums::Chat::Forbidden(chat) if chat.id == c.chat_id => {
                            chat_forbidden = true;
                        }
                        _ => {}
                    }
                }

                let (role, rank) = match full.full_chat {
                    tl::enums::ChatFull::Full(cf) => match cf.participants {
                        tl::enums::ChatParticipants::Forbidden(forb) => {
                            match forb.self_participant {
                                Some(p) => chat_participant_role(&p),
                                None => (
                                    if chat_forbidden {
                                        "banned".to_string()
                                    } else if chat_creator {
                                        "creator".to_string()
                                    } else {
                                        "left".to_string()
                                    },
                                    None,
                                ),
                            }
                        }
                        tl::enums::ChatParticipants::Participants(parts) => {
                            if let Some(uid) = self_raw_id
                                && let Some(found) = parts.participants.iter().find(|p| match p {
                                    tl::enums::ChatParticipant::Participant(x) => x.user_id == uid,
                                    tl::enums::ChatParticipant::Creator(x) => x.user_id == uid,
                                    tl::enums::ChatParticipant::Admin(x) => x.user_id == uid,
                                })
                            {
                                chat_participant_role(found)
                            } else if chat_forbidden {
                                ("banned".to_string(), None)
                            } else if chat_left {
                                ("left".to_string(), None)
                            } else if chat_creator {
                                ("creator".to_string(), None)
                            } else if chat_admin_rights.is_some() {
                                ("admin".to_string(), None)
                            } else {
                                ("member".to_string(), None)
                            }
                        }
                    },
                    _ => (
                        if chat_forbidden {
                            "banned".to_string()
                        } else {
                            "left".to_string()
                        },
                        None,
                    ),
                };

                Ok(MyChatRoleInfo {
                    chat_id: chat_id.clone(),
                    role,
                    admin_rights: chat_admin_rights,
                    rank,
                })
            }
            _ => Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "my_role requires a group, supergroup, or channel",
            )),
        }
    }

    pub(super) async fn parity_get_saved_music(
        &self,
        user_id: &CanonicalChatId,
        offset: i32,
        limit: usize,
    ) -> Result<SavedMusicResult, SecurityError> {
        let peer_ref = self.resolve_peer_ref(user_id).await?;
        let input_user = ref_to_input_user(peer_ref)?;
        let res = self
            .invoke_rpc(&tl::functions::users::GetSavedMusic {
                id: input_user,
                offset,
                limit: i32::try_from(limit.min(100)).unwrap_or(100),
                hash: 0,
            })
            .await?;

        match res {
            tl::enums::users::SavedMusic::NotModified(n) => Ok(SavedMusicResult {
                user_id: user_id.clone(),
                count: n.count,
                tracks: Vec::new(),
            }),
            tl::enums::users::SavedMusic::Music(m) => {
                let mut tracks: Vec<SavedMusicTrack> = m
                    .documents
                    .into_iter()
                    .filter_map(convert_saved_music_doc)
                    .collect();
                tracks.truncate(limit);
                Ok(SavedMusicResult {
                    user_id: user_id.clone(),
                    count: m.count,
                    tracks,
                })
            }
        }
    }

    async fn ensure_outbox_file_within_cap(&self, path: &Path) -> Result<(), SecurityError> {
        let meta = tokio::fs::symlink_metadata(path).await.map_err(|err| {
            SecurityError::new(
                SecurityReason::FileNotFound,
                format!("failed to inspect media file {}: {err}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(SecurityError::new(
                SecurityReason::PathForbidden,
                format!(
                    "media upload target is not a regular file: {}",
                    path.display()
                ),
            ));
        }
        let cap = self.media_max_bytes();
        if meta.len() > cap {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "media file size {} bytes exceeds media_max_bytes limit of {} bytes",
                    meta.len(),
                    cap
                ),
            ));
        }
        Ok(())
    }
}

async fn persist_channel_pts_if_live<S: Session>(
    session: &S,
    bare_channel_id: i64,
    next_pts: i32,
    offset_pts: Option<i64>,
) {
    if offset_pts.is_none() {
        let _ = session
            .set_update_state(UpdateState::Channel {
                id: bare_channel_id,
                pts: next_pts,
            })
            .await;
    }
}

pub(super) fn build_reply_to(
    reply_to_message_id: Option<i64>,
) -> Result<Option<tl::enums::InputReplyTo>, SecurityError> {
    validate_reply_to_message_id(reply_to_message_id).map(|opt| {
        opt.map(|reply_to_msg_id| {
            tl::enums::InputReplyTo::Message(tl::types::InputReplyToMessage {
                reply_to_msg_id,
                top_msg_id: None,
                reply_to_peer_id: None,
                quote_text: None,
                quote_entities: None,
                quote_offset: None,
                monoforum_peer_id: None,
                todo_item_id: None,
                poll_option: None,
                quote_rich: None,
            })
        })
    })
}

pub(super) fn build_single_input_media(
    uploaded: Uploaded,
    file_path: &Path,
    mode: SendMediaMode,
    duration_secs: Option<i32>,
) -> tl::enums::InputMedia {
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("media.bin")
        .to_string();

    let send_as_photo = match mode {
        SendMediaMode::Photo => true,
        SendMediaMode::Document | SendMediaMode::Voice | SendMediaMode::VideoNote => false,
        SendMediaMode::Auto | SendMediaMode::Album | SendMediaMode::Sticker => {
            should_send_as_photo(file_path)
        }
    };

    if send_as_photo {
        return tl::enums::InputMedia::UploadedPhoto(tl::types::InputMediaUploadedPhoto {
            spoiler: false,
            live_photo: false,
            file: uploaded.raw,
            stickers: None,
            ttl_seconds: None,
            video: None,
        });
    }

    match mode {
        SendMediaMode::Voice => {
            tl::enums::InputMedia::UploadedDocument(tl::types::InputMediaUploadedDocument {
                nosound_video: false,
                force_file: false,
                spoiler: false,
                file: uploaded.raw,
                thumb: None,
                mime_type: guess_mime_type(file_path, "audio/ogg"),
                attributes: vec![
                    tl::enums::DocumentAttribute::Filename(tl::types::DocumentAttributeFilename {
                        file_name,
                    }),
                    tl::enums::DocumentAttribute::Audio(tl::types::DocumentAttributeAudio {
                        voice: true,
                        duration: duration_secs.unwrap_or(0).max(0),
                        title: None,
                        performer: None,
                        waveform: None,
                    }),
                ],
                stickers: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            })
        }
        SendMediaMode::VideoNote => {
            tl::enums::InputMedia::UploadedDocument(tl::types::InputMediaUploadedDocument {
                nosound_video: false,
                force_file: false,
                spoiler: false,
                file: uploaded.raw,
                thumb: None,
                mime_type: guess_mime_type(file_path, "video/mp4"),
                attributes: vec![
                    tl::enums::DocumentAttribute::Filename(tl::types::DocumentAttributeFilename {
                        file_name,
                    }),
                    tl::enums::DocumentAttribute::Video(tl::types::DocumentAttributeVideo {
                        round_message: true,
                        supports_streaming: true,
                        nosound: false,
                        duration: f64::from(duration_secs.unwrap_or(0).max(0)),
                        w: 384,
                        h: 384,
                        preload_prefix_size: None,
                        video_start_ts: None,
                        video_codec: None,
                    }),
                ],
                stickers: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            })
        }
        _ => {
            let mime_type = guess_mime_type(file_path, "application/octet-stream");
            let mut attributes = vec![tl::enums::DocumentAttribute::Filename(
                tl::types::DocumentAttributeFilename { file_name },
            )];
            if !matches!(mode, SendMediaMode::Document) && mime_type.starts_with("video/") {
                attributes.push(tl::enums::DocumentAttribute::Video(
                    tl::types::DocumentAttributeVideo {
                        round_message: false,
                        supports_streaming: true,
                        nosound: false,
                        duration: f64::from(duration_secs.unwrap_or(0).max(0)),
                        w: 0,
                        h: 0,
                        preload_prefix_size: None,
                        video_start_ts: None,
                        video_codec: None,
                    },
                ));
            }
            tl::enums::InputMedia::UploadedDocument(tl::types::InputMediaUploadedDocument {
                nosound_video: false,
                force_file: matches!(mode, SendMediaMode::Document),
                spoiler: false,
                file: uploaded.raw,
                thumb: None,
                mime_type,
                attributes,
                stickers: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            })
        }
    }
}

fn guess_mime_type(path: &Path, fallback: &str) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("ogg" | "oga" | "opus") => "audio/ogg",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("json") => "application/json",
        _ => fallback,
    }
    .to_string()
}

fn message_matches_sent_target(
    msg: &tl::enums::Message,
    target_chat: &CanonicalChatId,
    self_user_id: Option<&CanonicalChatId>,
    is_scheduled: bool,
) -> bool {
    let peer_matches = |peer: &tl::enums::Peer| -> bool {
        let Some(canon) = tl_peer_to_canonical(peer) else {
            return false;
        };
        if target_chat.is_me() {
            canon == CanonicalChatId::me() || self_user_id.is_some_and(|s| &canon == s)
        } else {
            &canon == target_chat
        }
    };
    match msg {
        tl::enums::Message::Message(m) => (is_scheduled || m.out) && peer_matches(&m.peer_id),
        tl::enums::Message::Service(s) => (is_scheduled || s.out) && peer_matches(&s.peer_id),
        tl::enums::Message::Empty(e) => e.peer_id.as_ref().is_some_and(peer_matches),
    }
}

pub(crate) fn extract_all_sent_message_ids(
    updates: &tl::enums::Updates,
    random_ids: &[i64],
    target_chat: &CanonicalChatId,
    self_user_id: Option<&CanonicalChatId>,
) -> Vec<i64> {
    if let tl::enums::Updates::UpdateShortSentMessage(u) = updates {
        let id = i64::from(u.id);
        return if id > 0 { vec![id] } else { Vec::new() };
    }

    let slice = match updates {
        tl::enums::Updates::Updates(u) => u.updates.as_slice(),
        tl::enums::Updates::Combined(u) => u.updates.as_slice(),
        tl::enums::Updates::UpdateShort(u) => std::slice::from_ref(&u.update),
        _ => return Vec::new(),
    };

    let expected: HashSet<i64> = random_ids.iter().copied().collect();
    let mut by_random_id: HashMap<i64, i64> = HashMap::new();
    let mut by_random_id_order: Vec<i64> = Vec::new();
    let mut message_updates: Vec<i64> = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();

    for up in slice {
        match up {
            tl::enums::Update::MessageId(m) => {
                let id = i64::from(m.id);
                if id > 0 && (expected.is_empty() || expected.contains(&m.random_id)) {
                    if !by_random_id.contains_key(&m.random_id) {
                        by_random_id_order.push(id);
                    }
                    by_random_id.insert(m.random_id, id);
                }
            }
            tl::enums::Update::NewMessage(m)
                if message_matches_sent_target(&m.message, target_chat, self_user_id, false) =>
            {
                let id = i64::from(m.message.id());
                if id > 0 && seen.insert(id) {
                    message_updates.push(id);
                }
            }
            tl::enums::Update::NewChannelMessage(m)
                if message_matches_sent_target(&m.message, target_chat, self_user_id, false) =>
            {
                let id = i64::from(m.message.id());
                if id > 0 && seen.insert(id) {
                    message_updates.push(id);
                }
            }
            tl::enums::Update::NewScheduledMessage(m)
                if message_matches_sent_target(&m.message, target_chat, self_user_id, true) =>
            {
                let id = i64::from(m.message.id());
                if id > 0 && seen.insert(id) {
                    message_updates.push(id);
                }
            }
            _ => {}
        }
    }

    if !by_random_id.is_empty() {
        let mut ordered = Vec::new();
        let mut ordered_seen = HashSet::new();
        if !random_ids.is_empty() {
            for rid in random_ids {
                if let Some(&id) = by_random_id.get(rid)
                    && ordered_seen.insert(id)
                {
                    ordered.push(id);
                }
            }
            if ordered.len() < random_ids.len() {
                for &id in &message_updates {
                    if ordered_seen.insert(id) {
                        ordered.push(id);
                    }
                    if ordered.len() >= random_ids.len() {
                        break;
                    }
                }
            }
        } else {
            for id in by_random_id_order {
                if ordered_seen.insert(id) {
                    ordered.push(id);
                }
            }
            for &id in &message_updates {
                if ordered_seen.insert(id) {
                    ordered.push(id);
                }
            }
        }
        if !ordered.is_empty() {
            return ordered;
        }
    }

    message_updates
}

fn count_deleted_scheduled_updates(updates: &tl::enums::Updates) -> Option<usize> {
    match updates {
        tl::enums::Updates::Updates(u) => Some(
            u.updates
                .iter()
                .filter_map(|up| match up {
                    tl::enums::Update::DeleteScheduledMessages(d) => Some(d.messages.len()),
                    _ => None,
                })
                .sum(),
        ),
        tl::enums::Updates::Combined(u) => Some(
            u.updates
                .iter()
                .filter_map(|up| match up {
                    tl::enums::Update::DeleteScheduledMessages(d) => Some(d.messages.len()),
                    _ => None,
                })
                .sum(),
        ),
        tl::enums::Updates::UpdateShort(u) => match &u.update {
            tl::enums::Update::DeleteScheduledMessages(d) => Some(d.messages.len()),
            _ => Some(0),
        },
        _ => None,
    }
}

fn build_sender_name_map(
    users: &[tl::enums::User],
    chats: &[tl::enums::Chat],
) -> HashMap<CanonicalChatId, String> {
    let mut map = HashMap::new();
    for user in users {
        if let tl::enums::User::User(u) = user
            && let Ok(cid) = CanonicalChatId::from_parts(PeerKind::User, u.id)
        {
            let name = [u.first_name.as_deref(), u.last_name.as_deref()]
                .into_iter()
                .flatten()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if !name.is_empty() {
                map.insert(cid, name);
            } else if let Some(ref uname) = u.username {
                map.insert(cid, format!("@{uname}"));
            }
        }
    }
    for chat in chats {
        match chat {
            tl::enums::Chat::Chat(c) => {
                if let Ok(cid) = CanonicalChatId::from_parts(PeerKind::BasicGroup, c.id) {
                    map.insert(cid, c.title.clone());
                }
            }
            tl::enums::Chat::Forbidden(c) => {
                if let Ok(cid) = CanonicalChatId::from_parts(PeerKind::BasicGroup, c.id) {
                    map.insert(cid, c.title.clone());
                }
            }
            tl::enums::Chat::Channel(c) => {
                let kind = if c.megagroup {
                    PeerKind::Supergroup
                } else {
                    PeerKind::Channel
                };
                if let Ok(cid) = CanonicalChatId::from_parts(kind, c.id) {
                    map.insert(cid, c.title.clone());
                }
            }
            tl::enums::Chat::ChannelForbidden(c) => {
                let kind = if c.megagroup {
                    PeerKind::Supergroup
                } else {
                    PeerKind::Channel
                };
                if let Ok(cid) = CanonicalChatId::from_parts(kind, c.id) {
                    map.insert(cid, c.title.clone());
                }
            }
            _ => {}
        }
    }
    map
}

fn tl_admin_rights_to_config(rights: &tl::enums::ChatAdminRights) -> ChatAdminRightsConfig {
    let tl::enums::ChatAdminRights::Rights(r) = rights;
    ChatAdminRightsConfig {
        change_info: r.change_info,
        post_messages: r.post_messages,
        edit_messages: r.edit_messages,
        delete_messages: r.delete_messages,
        ban_users: r.ban_users,
        invite_users: r.invite_users,
        pin_messages: r.pin_messages,
        add_admins: r.add_admins,
        anonymous: r.anonymous,
        manage_call: r.manage_call,
        manage_topics: r.manage_topics,
        post_stories: r.post_stories,
        edit_stories: r.edit_stories,
        delete_stories: r.delete_stories,
        other: r.other,
    }
}

fn channel_participant_to_role(
    chat_id: &CanonicalChatId,
    participant: tl::enums::ChannelParticipant,
) -> MyChatRoleInfo {
    match participant {
        tl::enums::ChannelParticipant::Creator(c) => MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "creator".to_string(),
            admin_rights: Some(tl_admin_rights_to_config(&c.admin_rights)),
            rank: c.rank,
        },
        tl::enums::ChannelParticipant::Admin(a) => MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "admin".to_string(),
            admin_rights: Some(tl_admin_rights_to_config(&a.admin_rights)),
            rank: a.rank,
        },
        tl::enums::ChannelParticipant::Participant(p) => MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "member".to_string(),
            admin_rights: None,
            rank: p.rank,
        },
        tl::enums::ChannelParticipant::ParticipantSelf(p) => MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "member".to_string(),
            admin_rights: None,
            rank: p.rank,
        },
        tl::enums::ChannelParticipant::Banned(b) => {
            let tl::enums::ChatBannedRights::Rights(rights) = &b.banned_rights;
            let role = if rights.view_messages {
                "banned"
            } else {
                "restricted"
            };
            MyChatRoleInfo {
                chat_id: chat_id.clone(),
                role: role.to_string(),
                admin_rights: None,
                rank: b.rank,
            }
        }
        tl::enums::ChannelParticipant::Left(_) => MyChatRoleInfo {
            chat_id: chat_id.clone(),
            role: "left".to_string(),
            admin_rights: None,
            rank: None,
        },
    }
}

fn chat_participant_role(participant: &tl::enums::ChatParticipant) -> (String, Option<String>) {
    match participant {
        tl::enums::ChatParticipant::Creator(c) => ("creator".to_string(), c.rank.clone()),
        tl::enums::ChatParticipant::Admin(a) => ("admin".to_string(), a.rank.clone()),
        tl::enums::ChatParticipant::Participant(p) => ("member".to_string(), p.rank.clone()),
    }
}

fn convert_saved_music_doc(doc: tl::enums::Document) -> Option<SavedMusicTrack> {
    let tl::enums::Document::Document(d) = doc else {
        return None;
    };
    let mut title = None;
    let mut performer = None;
    let mut duration_secs = None;
    let mut file_name = None;

    for attr in d.attributes {
        match attr {
            tl::enums::DocumentAttribute::Audio(a) => {
                title = a.title;
                performer = a.performer;
                duration_secs = Some(a.duration);
            }
            tl::enums::DocumentAttribute::Filename(f) => {
                file_name = Some(f.file_name);
            }
            _ => {}
        }
    }

    Some(SavedMusicTrack {
        document_id: d.id,
        title,
        performer,
        duration_secs,
        mime_type: d.mime_type,
        file_name,
        size_bytes: Some(d.size),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::grammers::tl_peer_to_canonical;

    #[test]
    fn extract_all_sent_message_ids_handles_scheduled_and_multimedia_without_duplicates() {
        let target = CanonicalChatId::parse("1001").unwrap();
        let dummy_msg =
            |id: i32| tl::enums::Message::Empty(tl::types::MessageEmpty { id, peer_id: None });

        let scheduled = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 501,
                    random_id: 11,
                }),
                tl::enums::Update::NewScheduledMessage(tl::types::UpdateNewScheduledMessage {
                    message: dummy_msg(501),
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            extract_all_sent_message_ids(&scheduled, &[11], &target, None),
            vec![501]
        );

        let album = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 602,
                    random_id: 22,
                }),
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 601,
                    random_id: 21,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: dummy_msg(601),
                    pts: 1,
                    pts_count: 1,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: dummy_msg(602),
                    pts: 2,
                    pts_count: 1,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            extract_all_sent_message_ids(&album, &[21, 22], &target, None),
            vec![601, 602]
        );
    }

    #[test]
    fn extract_all_sent_message_ids_ignores_foreign_incoming_and_handles_update_short() {
        let target = CanonicalChatId::parse("1001").unwrap();
        let foreign_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 9999 });
        let target_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 1001 });
        let make_msg = |id: i32, out: bool, peer_id: tl::enums::Peer| {
            tl::enums::Message::Message(tl::types::Message {
                out,
                mentioned: false,
                media_unread: false,
                silent: false,
                post: false,
                from_scheduled: false,
                legacy: false,
                edit_hide: false,
                pinned: false,
                noforwards: false,
                invert_media: false,
                offline: false,
                video_processing_pending: false,
                paid_suggested_post_stars: false,
                paid_suggested_post_ton: false,
                id,
                from_id: None,
                from_boosts_applied: None,
                from_rank: None,
                peer_id,
                saved_peer_id: None,
                fwd_from: None,
                via_bot_id: None,
                via_business_bot_id: None,
                guestchat_via_from: None,
                reply_to: None,
                date: 1_700_000_000,
                message: "x".to_string(),
                media: None,
                reply_markup: None,
                entities: None,
                views: None,
                forwards: None,
                replies: None,
                edit_date: None,
                post_author: None,
                grouped_id: None,
                reactions: None,
                restriction_reason: None,
                ttl_period: None,
                quick_reply_shortcut_id: None,
                effect: None,
                factcheck: None,
                report_delivery_until_date: None,
                paid_message_stars: None,
                suggested_post: None,
                schedule_repeat_period: None,
                summary_from_language: None,
                rich_message: None,
            })
        };

        let mixed = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: make_msg(77, false, foreign_peer.clone()),
                    pts: 1,
                    pts_count: 1,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: make_msg(78, true, foreign_peer),
                    pts: 2,
                    pts_count: 1,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: make_msg(79, false, target_peer.clone()),
                    pts: 3,
                    pts_count: 1,
                }),
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 601,
                    random_id: 21,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: make_msg(602, true, target_peer),
                    pts: 4,
                    pts_count: 1,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            extract_all_sent_message_ids(&mixed, &[21, 22], &target, None),
            vec![601, 602]
        );

        let short = tl::enums::Updates::UpdateShort(tl::types::UpdateShort {
            update: tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                id: 808,
                random_id: 55,
            }),
            date: 100,
        });
        assert_eq!(
            extract_all_sent_message_ids(&short, &[55], &target, None),
            vec![808]
        );
    }

    #[test]
    fn build_single_input_media_sets_voice_and_video_note_attributes() {
        let dummy_uploaded = Uploaded::from_raw(tl::enums::InputFile::File(tl::types::InputFile {
            id: 1,
            parts: 1,
            name: "clip.ogg".to_string(),
            md5_checksum: String::new(),
        }));
        let voice = build_single_input_media(
            dummy_uploaded.clone(),
            Path::new("voice.ogg"),
            SendMediaMode::Voice,
            Some(12),
        );
        match voice {
            tl::enums::InputMedia::UploadedDocument(doc) => {
                assert_eq!(doc.mime_type, "audio/ogg");
                assert!(doc.attributes.iter().any(|a| matches!(
                    a,
                    tl::enums::DocumentAttribute::Audio(audio) if audio.voice && audio.duration == 12
                )));
            }
            other => panic!("expected UploadedDocument for voice, got {other:?}"),
        }

        let round = build_single_input_media(
            dummy_uploaded,
            Path::new("round.mp4"),
            SendMediaMode::VideoNote,
            Some(7),
        );
        match round {
            tl::enums::InputMedia::UploadedDocument(doc) => {
                assert_eq!(doc.mime_type, "video/mp4");
                assert!(doc.attributes.iter().any(|a| matches!(
                    a,
                    tl::enums::DocumentAttribute::Video(v)
                        if v.round_message && v.w == 384 && v.h == 384 && (v.duration - 7.0).abs() < 0.001
                )));
            }
            other => panic!("expected UploadedDocument for video_note, got {other:?}"),
        }
    }

    #[test]
    fn tl_peer_to_canonical_conversion_smoke() {
        let p = tl::enums::Peer::User(tl::types::PeerUser { user_id: 42 });
        assert_eq!(tl_peer_to_canonical(&p).unwrap().as_str(), "42");
    }

    #[test]
    fn scheduled_delete_album_video_and_restricted_role_behave_cleanly() {
        let short_del = tl::enums::Updates::UpdateShort(tl::types::UpdateShort {
            update: tl::enums::Update::DeleteScheduledMessages(
                tl::types::UpdateDeleteScheduledMessages {
                    peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 42 }),
                    messages: vec![11, 12],
                    sent_messages: None,
                },
            ),
            date: 100,
        });
        assert_eq!(count_deleted_scheduled_updates(&short_del), Some(2));
        let empty_updates = tl::enums::Updates::Updates(tl::types::Updates {
            updates: Vec::new(),
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(count_deleted_scheduled_updates(&empty_updates), Some(0));
        assert_eq!(
            count_deleted_scheduled_updates(&tl::enums::Updates::TooLong),
            None
        );

        let dummy_uploaded = Uploaded::from_raw(tl::enums::InputFile::File(tl::types::InputFile {
            id: 2,
            parts: 1,
            name: "clip.mp4".to_string(),
            md5_checksum: String::new(),
        }));
        let album_video = build_single_input_media(
            dummy_uploaded.clone(),
            Path::new("clip.mp4"),
            SendMediaMode::Album,
            Some(9),
        );
        match album_video {
            tl::enums::InputMedia::UploadedDocument(doc) => {
                assert!(!doc.force_file);
                assert!(doc.attributes.iter().any(|a| matches!(
                    a,
                    tl::enums::DocumentAttribute::Video(v) if !v.round_message && v.supports_streaming
                )));
            }
            other => panic!("expected UploadedDocument for album video, got {other:?}"),
        }
        let doc_video = build_single_input_media(
            dummy_uploaded,
            Path::new("clip.mp4"),
            SendMediaMode::Document,
            None,
        );
        match doc_video {
            tl::enums::InputMedia::UploadedDocument(doc) => {
                assert!(doc.force_file);
                assert!(
                    !doc.attributes
                        .iter()
                        .any(|a| matches!(a, tl::enums::DocumentAttribute::Video(_)))
                );
            }
            other => panic!("expected UploadedDocument, got {other:?}"),
        }

        let target = CanonicalChatId::parse("-1000000000500").unwrap();
        let make_rights = |view_messages: bool| {
            tl::enums::ChatBannedRights::Rights(tl::types::ChatBannedRights {
                view_messages,
                send_messages: true,
                send_media: true,
                send_stickers: true,
                send_gifs: true,
                send_games: true,
                send_inline: true,
                embed_links: true,
                send_polls: true,
                change_info: true,
                invite_users: true,
                pin_messages: true,
                manage_topics: true,
                send_photos: true,
                send_videos: true,
                send_roundvideos: true,
                send_audios: true,
                send_voices: true,
                send_docs: true,
                send_plain: true,
                edit_rank: true,
                send_reactions: true,
                manage_linked_peers: true,
                until_date: 0,
            })
        };
        let restricted = channel_participant_to_role(
            &target,
            tl::enums::ChannelParticipant::Banned(tl::types::ChannelParticipantBanned {
                left: false,
                peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 9 }),
                kicked_by: 1,
                date: 100,
                banned_rights: make_rights(false),
                rank: None,
            }),
        );
        assert_eq!(restricted.role, "restricted");
        let banned = channel_participant_to_role(
            &target,
            tl::enums::ChannelParticipant::Banned(tl::types::ChannelParticipantBanned {
                left: false,
                peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 9 }),
                kicked_by: 1,
                date: 100,
                banned_rights: make_rights(true),
                rank: None,
            }),
        );
        assert_eq!(banned.role, "banned");
    }

    #[test]
    fn extract_all_sent_message_ids_rejects_foreign_message_id_and_non_positive_ids() {
        let target = CanonicalChatId::parse("1001").unwrap();
        let target_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 1001 });

        // Foreign Update::MessageId with unmatched random_id must never enter ordered or message_updates.
        let foreign_only = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                id: 999,
                random_id: 777,
            })],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert!(extract_all_sent_message_ids(&foreign_only, &[42], &target, None).is_empty());

        // Foreign UpdateShort(Update::MessageId) must also be rejected.
        let foreign_short = tl::enums::Updates::UpdateShort(tl::types::UpdateShort {
            update: tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                id: 999,
                random_id: 777,
            }),
            date: 100,
        });
        assert!(extract_all_sent_message_ids(&foreign_short, &[42], &target, None).is_empty());

        // Matched random_id ignores an accompanying foreign Update::MessageId even for albums.
        let mixed_album = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 999,
                    random_id: 777,
                }),
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 601,
                    random_id: 21,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            extract_all_sent_message_ids(&mixed_album, &[21, 22], &target, None),
            vec![601]
        );

        // Non-positive IDs (0 or negative) are rejected across all update variants.
        let non_positive_short_sent =
            tl::enums::Updates::UpdateShortSentMessage(tl::types::UpdateShortSentMessage {
                out: true,
                id: 0,
                pts: 1,
                pts_count: 1,
                date: 100,
                media: None,
                entities: None,
                ttl_period: None,
            });
        assert!(
            extract_all_sent_message_ids(&non_positive_short_sent, &[1], &target, None).is_empty()
        );

        let non_positive_updates = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 0,
                    random_id: 1,
                }),
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: -5,
                    random_id: 2,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: tl::enums::Message::Empty(tl::types::MessageEmpty {
                        id: 0,
                        peer_id: Some(target_peer),
                    }),
                    pts: 1,
                    pts_count: 1,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert!(
            extract_all_sent_message_ids(&non_positive_updates, &[1, 2], &target, None).is_empty()
        );
    }

    #[tokio::test]
    async fn channel_updates_cursor_only_persists_when_offset_pts_is_none() {
        use crate::backend::grammers::RusqliteSession;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("session.db");
        let session = RusqliteSession::open(&db_path).unwrap();
        let channel_id = 777_i64;

        // Seed live channel cursor at pts = 500.
        persist_channel_pts_if_live(&session, channel_id, 500, None).await;
        let stored_pts = || async {
            session
                .updates_state()
                .await
                .unwrap()
                .channels
                .into_iter()
                .find(|c| c.id == channel_id)
                .map(|c| c.pts)
        };
        assert_eq!(stored_pts().await, Some(500));

        // Historical offset_pts must neither rewind (e.g. 50) nor fast-forward (e.g. 900).
        persist_channel_pts_if_live(&session, channel_id, 50, Some(10)).await;
        assert_eq!(stored_pts().await, Some(500));
        persist_channel_pts_if_live(&session, channel_id, 900, Some(10)).await;
        assert_eq!(stored_pts().await, Some(500));

        // Live poll (offset_pts = None) advances the stored cursor.
        persist_channel_pts_if_live(&session, channel_id, 512, None).await;
        assert_eq!(stored_pts().await, Some(512));
    }
}
