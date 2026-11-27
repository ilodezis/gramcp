use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use grammers_client::Client;
use grammers_client::media::{Media, Uploaded};
use grammers_client::message::{InputMessage, InputReactions};
use grammers_client::peer::{ActionSender, Peer};
use grammers_mtsender::{InvocationError, SenderPool, SenderPoolFatHandle};
use grammers_session::types::{
    ChannelKind, ChannelState, DcOption, PeerAuth, PeerId, PeerInfo, PeerKind as SessionPeerKind,
    PeerRef as GrPeerRef, UpdateState, UpdatesState,
};
use grammers_session::{BoxFuture, Session, SessionData};
use grammers_tl_types as tl;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use crate::backend::{TelegramBackend, extract_invite_hash};
use crate::config::Config;
use crate::types::{
    AccountSession, AccountSettingsQuery, AccountSettingsResult, BackendStatus, BoostEntry,
    BoostsQuery, BoostsResult, BusinessAwayScheduleSpec, BusinessChatLinkInfo, BusinessQuery,
    BusinessQueryResult, BusinessRecipientsSpec, ButtonPressOutcome, CanonicalChatId,
    ChatActionKind, ChatAdminLogEntry, ChatAdminQuery, ChatAdminResult, ChatAdminRightsConfig,
    ChatBoostStatus, ChatFolder, ChatInfo, ChatMember, ChatOrganizeAction, ChatPermissionsConfig,
    ChatReactionsMode, ChatStatsSummary, ContactAction, ContactEntry, Dialog, DownloadedMedia,
    DraftMessage, EditChatSettingsAction, EmojiStatusAction, EntityKind, FactCheckAction,
    ForumTopic, ForwardInfo, GlobalPrivacyInfo, GroupCallInfo, GroupCallParticipantInfo,
    InlineQueryResultSet, InlineResultItem, InviteLinkAction, InviteLinkInfo, JoinOrCreateAction,
    JoinOrCreateOutcome, ManageBusinessAction, ManageBusinessOutcome, MediaKind, MediaMeta,
    Message, MessageButton, MessageEntity, ModerateMemberAction, MyBoostSlot,
    PaidReactionPrivacyMode, PeerKind, PeerRef, PollActionKind, PollInfo, PollOptionInfo,
    PrivacyKeyKind, PrivacyRuleSpec, ProfileUpdateAction, PublishStoryAction, PublishStoryOutcome,
    QuickReplyInfo, ReactionCount, ReplyInfo, ReportContentAction, ReportOutcome, ResolvedPeer,
    SavedGiftTarget, SavedStarGiftInfo, SecurityError, SecurityReason, StarGiftInfo, StarsAction,
    StarsActionOutcome, StarsBalanceInfo, StarsQuery, StarsQueryResult, StarsSubscriptionInfo,
    StarsTopupOptionInfo, StarsTransactionInfo, StickerItemInfo, StickerSetDetail,
    StickerSetSummary, StickersQuery, StickersResult, StoriesQuery, StoriesResult,
    StoryInteractAction, StoryItemInfo, StoryPrivacyKind, StoryViewCount, StoryViewEntry,
    StructuredMessage, TopicAction, UpdateEvent, UpdatePrivacyAction, UserProfile, WebPreview,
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

const SESSION_SCHEMA_VERSION: i64 = 1;

/// Errors produced by the `rusqlite`-backed Telegram MTProto session store.
#[derive(Debug, thiserror::Error)]
pub enum RusqliteSessionError {
    #[error("session lock poisoned")]
    Poisoned,
    #[error("session connection closed")]
    Closed,
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid socket address: {0}")]
    AddrParse(#[from] std::net::AddrParseError),
    #[error("invalid auth key length: expected 256, got {0}")]
    InvalidAuthKeyLength(usize),
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum PeerSubtype {
    UserSelf = 1,
    UserBot = 2,
    UserSelfBot = 3,
    Megagroup = 4,
    Broadcast = 8,
    Gigagroup = 12,
    Community = 16,
}

struct SessionCache {
    home_dc: i32,
    dc_options: HashMap<i32, DcOption>,
}

/// Persistent `grammers_session::Session` backed by `rusqlite` with `0700`/`0600` Unix permissions.
pub struct RusqliteSession {
    conn: Arc<Mutex<Option<Connection>>>,
    cache: Arc<Mutex<SessionCache>>,
    path: Option<PathBuf>,
}

impl RusqliteSession {
    /// Opens or creates a Telegram session database at `path` enforcing `0700` dir and `0600` file permissions.
    pub fn open(path: &Path) -> Result<Self, RusqliteSessionError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }

        #[cfg(unix)]
        if !path.exists() {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }

        let conn = Connection::open(path)?;
        enforce_session_permissions(path)?;
        init_session_schema(&conn)?;
        enforce_session_permissions(path)?;

        let defaults = SessionData::default();
        let home_dc = conn
            .query_row("SELECT dc_id FROM dc_home LIMIT 1", [], |row| {
                row.get::<_, i32>(0)
            })
            .optional()?
            .unwrap_or(defaults.home_dc);

        let mut dc_options = defaults.dc_options;
        let mut stmt = conn.prepare("SELECT dc_id, ipv4, ipv6, auth_key FROM dc_option")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i32>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, ipv4_s, ipv6_s, key_opt) = row?;
            let auth_key = match key_opt {
                None => None,
                Some(bytes) => {
                    let len = bytes.len();
                    Some(
                        bytes
                            .try_into()
                            .map_err(|_| RusqliteSessionError::InvalidAuthKeyLength(len))?,
                    )
                }
            };
            dc_options.insert(
                id,
                DcOption {
                    id,
                    ipv4: ipv4_s.parse()?,
                    ipv6: ipv6_s.parse()?,
                    auth_key,
                },
            );
        }
        drop(stmt);

        Ok(Self {
            conn: Arc::new(Mutex::new(Some(conn))),
            cache: Arc::new(Mutex::new(SessionCache {
                home_dc,
                dc_options,
            })),
            path: Some(path.to_path_buf()),
        })
    }

    /// Returns the filesystem path of the session database if file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Flushes the WAL journal and drops the underlying SQLite connection so OS file locks
    /// on the session database and sidecars release synchronously.
    pub fn close(&self) {
        let conn = match self.conn.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(conn) = conn {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            drop(conn);
        }
    }
}

fn with_session_conn_ref<R>(
    conn: &Mutex<Option<Connection>>,
    f: impl FnOnce(&Connection) -> Result<R, RusqliteSessionError>,
) -> Result<R, RusqliteSessionError> {
    let guard = conn.lock().map_err(|_| RusqliteSessionError::Poisoned)?;
    let conn = guard.as_ref().ok_or(RusqliteSessionError::Closed)?;
    f(conn)
}

fn with_session_conn_mut<R>(
    conn: &Mutex<Option<Connection>>,
    f: impl FnOnce(&mut Connection) -> Result<R, RusqliteSessionError>,
) -> Result<R, RusqliteSessionError> {
    let mut guard = conn.lock().map_err(|_| RusqliteSessionError::Poisoned)?;
    let conn = guard.as_mut().ok_or(RusqliteSessionError::Closed)?;
    f(conn)
}

fn enforce_session_permissions(db_path: &Path) -> Result<(), RusqliteSessionError> {
    #[cfg(unix)]
    {
        if db_path.exists() {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if sidecar_path.exists() {
                std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

fn init_session_schema(conn: &Connection) -> Result<(), RusqliteSessionError> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;",
    )?;
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if user_version >= SESSION_SCHEMA_VERSION {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dc_home (
             dc_id INTEGER NOT NULL,
             PRIMARY KEY (dc_id)
         );
         CREATE TABLE IF NOT EXISTS dc_option (
             dc_id INTEGER NOT NULL,
             ipv4 TEXT NOT NULL,
             ipv6 TEXT NOT NULL,
             auth_key BLOB,
             PRIMARY KEY (dc_id)
         );
         CREATE TABLE IF NOT EXISTS peer_info (
             peer_id INTEGER NOT NULL,
             hash INTEGER,
             subtype INTEGER,
             PRIMARY KEY (peer_id)
         );
         CREATE TABLE IF NOT EXISTS update_state (
             pts INTEGER NOT NULL,
             qts INTEGER NOT NULL,
             date INTEGER NOT NULL,
             seq INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS channel_state (
             peer_id INTEGER NOT NULL,
             pts INTEGER NOT NULL,
             PRIMARY KEY (peer_id)
         );
         PRAGMA user_version = 1;",
    )?;
    Ok(())
}

fn decode_peer_row(
    peer: PeerId,
    peer_id_col: i64,
    hash_col: Option<i64>,
    subtype_col: Option<i64>,
) -> PeerInfo {
    let subtype = subtype_col.map(|s| s as u8);
    match peer.kind() {
        SessionPeerKind::User => PeerInfo::User {
            id: PeerId::user_unchecked(peer_id_col).bare_id_unchecked(),
            auth: hash_col.map(PeerAuth::from_hash),
            bot: subtype.map(|s| s & (PeerSubtype::UserBot as u8) != 0),
            is_self: subtype.map(|s| s & (PeerSubtype::UserSelf as u8) != 0),
        },
        SessionPeerKind::Chat => PeerInfo::Chat {
            id: peer.bare_id_unchecked(),
        },
        SessionPeerKind::Channel => PeerInfo::Channel {
            id: peer.bare_id_unchecked(),
            auth: hash_col.map(PeerAuth::from_hash),
            kind: subtype.and_then(|s| {
                if (s & (PeerSubtype::Gigagroup as u8)) == (PeerSubtype::Gigagroup as u8) {
                    Some(ChannelKind::Gigagroup)
                } else if s & (PeerSubtype::Broadcast as u8) != 0 {
                    Some(ChannelKind::Broadcast)
                } else if s & (PeerSubtype::Megagroup as u8) != 0 {
                    Some(ChannelKind::Megagroup)
                } else if s & (PeerSubtype::Community as u8) != 0 {
                    Some(ChannelKind::Community)
                } else {
                    None
                }
            }),
        },
    }
}

fn encode_peer_info(peer: &PeerInfo) -> (i64, Option<i64>, Option<i64>) {
    let subtype = match peer {
        PeerInfo::User { bot, is_self, .. } => {
            match (bot.unwrap_or_default(), is_self.unwrap_or_default()) {
                (true, true) => Some(PeerSubtype::UserSelfBot as i64),
                (true, false) => Some(PeerSubtype::UserBot as i64),
                (false, true) => Some(PeerSubtype::UserSelf as i64),
                (false, false) => None,
            }
        }
        PeerInfo::Chat { .. } => None,
        PeerInfo::Channel { kind, .. } => kind.map(|k| match k {
            ChannelKind::Megagroup => PeerSubtype::Megagroup as i64,
            ChannelKind::Broadcast => PeerSubtype::Broadcast as i64,
            ChannelKind::Gigagroup => PeerSubtype::Gigagroup as i64,
            ChannelKind::Community => PeerSubtype::Community as i64,
        }),
    };
    let peer_id = peer.id().bot_api_dialog_id_unchecked();
    let hash = peer.auth().map(|a| a.hash());
    (peer_id, hash, subtype)
}

/// After a user flagged as self is cached, drops the self flag from every other row.
///
/// grammers only caches the new self user after a login and never clears the previous one, so
/// re-logging an alias into a different account would otherwise leave two self rows and the
/// unordered self lookup could return the previous account.
fn clear_stale_self_rows(
    conn: &Connection,
    cached: &PeerInfo,
    cached_peer_id: i64,
) -> Result<(), RusqliteSessionError> {
    if !matches!(
        cached,
        PeerInfo::User {
            is_self: Some(true),
            ..
        }
    ) {
        return Ok(());
    }
    let self_bit = PeerSubtype::UserSelf as i64;
    conn.execute(
        "UPDATE peer_info SET subtype = NULLIF(subtype & ~?1, 0)
         WHERE peer_id != ?2 AND (subtype & ?1) != 0",
        params![self_bit, cached_peer_id],
    )?;
    Ok(())
}

fn query_peer_sync(
    conn: &Connection,
    peer: PeerId,
) -> Result<Option<PeerInfo>, RusqliteSessionError> {
    let row = if let Some(bot_id) = peer.bot_api_dialog_id() {
        conn.query_row(
            "SELECT peer_id, hash, subtype FROM peer_info WHERE peer_id = ?1 LIMIT 1",
            params![bot_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()?
    } else {
        conn.query_row(
            "SELECT peer_id, hash, subtype FROM peer_info WHERE (subtype & ?1) != 0 LIMIT 1",
            params![PeerSubtype::UserSelf as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()?
    };

    Ok(row.map(|(pid, hash, subtype)| decode_peer_row(peer, pid, hash, subtype)))
}

impl Session for RusqliteSession {
    type Error = RusqliteSessionError;

    fn home_dc_id(&self) -> Result<i32, Self::Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| RusqliteSessionError::Poisoned)?
            .home_dc)
    }

    fn set_home_dc_id(&self, dc_id: i32) -> BoxFuture<'_, Result<(), Self::Error>> {
        let conn = Arc::clone(&self.conn);
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_mut(&conn, |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute("DELETE FROM dc_home", [])?;
                    tx.execute("INSERT INTO dc_home (dc_id) VALUES (?1)", params![dc_id])?;
                    tx.commit()?;
                    Ok(())
                })?;
                let mut cache = cache.lock().map_err(|_| RusqliteSessionError::Poisoned)?;
                cache.home_dc = dc_id;
                Ok(())
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn dc_option(&self, dc_id: i32) -> Result<Option<DcOption>, Self::Error> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| RusqliteSessionError::Poisoned)?;
        Ok(cache.dc_options.get(&dc_id).cloned())
    }

    fn set_dc_option(&self, dc_option: &DcOption) -> BoxFuture<'_, Result<(), Self::Error>> {
        let conn = Arc::clone(&self.conn);
        let cache = Arc::clone(&self.cache);
        let dc_option = dc_option.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_mut(&conn, |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO dc_option (dc_id, ipv4, ipv6, auth_key)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![
                            dc_option.id,
                            dc_option.ipv4.to_string(),
                            dc_option.ipv6.to_string(),
                            dc_option.auth_key.map(|k| k.to_vec()),
                        ],
                    )?;
                    tx.commit()?;
                    Ok(())
                })?;
                let mut cache = cache.lock().map_err(|_| RusqliteSessionError::Poisoned)?;
                cache.dc_options.insert(dc_option.id, dc_option);
                Ok(())
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn peer(&self, peer: PeerId) -> BoxFuture<'_, Result<Option<PeerInfo>, Self::Error>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_ref(&conn, |conn| query_peer_sync(conn, peer))
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn cache_peer(&self, peer: PeerInfo) -> BoxFuture<'_, Result<(), Self::Error>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_mut(&conn, |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let merged = if let Some(mut existing) = query_peer_sync(&tx, peer.id())? {
                        existing.extend_info(&peer);
                        existing
                    } else {
                        peer
                    };
                    let (pid, hash, subtype) = encode_peer_info(&merged);
                    tx.execute(
                        "INSERT OR REPLACE INTO peer_info (peer_id, hash, subtype) VALUES (?1, ?2, ?3)",
                        params![pid, hash, subtype],
                    )?;
                    clear_stale_self_rows(&tx, &merged, pid)?;
                    tx.commit()?;
                    Ok(())
                })
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn cache_peers(&self, peers: Vec<PeerInfo>) -> BoxFuture<'_, Result<(), Self::Error>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut batch: Vec<PeerInfo> = Vec::with_capacity(peers.len());
                let mut positions: HashMap<PeerId, usize> = HashMap::with_capacity(peers.len());
                for peer in peers {
                    if let Some(&idx) = positions.get(&peer.id()) {
                        batch[idx].extend_info(&peer);
                    } else {
                        positions.insert(peer.id(), batch.len());
                        batch.push(peer);
                    }
                }

                with_session_conn_mut(&conn, |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    {
                        let mut stmt = tx.prepare(
                            "INSERT OR REPLACE INTO peer_info (peer_id, hash, subtype) VALUES (?1, ?2, ?3)",
                        )?;
                        for peer in batch {
                            let merged = if let Some(mut existing) = query_peer_sync(&tx, peer.id())? {
                                existing.extend_info(&peer);
                                existing
                            } else {
                                peer
                            };
                            let (pid, hash, subtype) = encode_peer_info(&merged);
                            stmt.execute(params![pid, hash, subtype])?;
                            clear_stale_self_rows(&tx, &merged, pid)?;
                        }
                    }
                    tx.commit()?;
                    Ok(())
                })
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn updates_state(&self) -> BoxFuture<'_, Result<UpdatesState, Self::Error>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_ref(&conn, |conn| {
                    let mut state = conn
                        .query_row(
                            "SELECT pts, qts, date, seq FROM update_state LIMIT 1",
                            [],
                            |r| {
                                Ok(UpdatesState {
                                    pts: r.get(0)?,
                                    qts: r.get(1)?,
                                    date: r.get(2)?,
                                    seq: r.get(3)?,
                                    channels: Vec::new(),
                                })
                            },
                        )
                        .optional()?
                        .unwrap_or_default();

                    let mut stmt = conn.prepare("SELECT peer_id, pts FROM channel_state")?;
                    let rows = stmt.query_map([], |r| {
                        Ok(ChannelState {
                            id: r.get(0)?,
                            pts: r.get(1)?,
                        })
                    })?;
                    for row in rows {
                        state.channels.push(row?);
                    }
                    Ok(state)
                })
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }

    fn set_update_state(&self, update: UpdateState) -> BoxFuture<'_, Result<(), Self::Error>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                with_session_conn_mut(&conn, |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let current = tx
                        .query_row(
                            "SELECT pts, qts, date, seq FROM update_state LIMIT 1",
                            [],
                            |r| {
                                Ok((
                                    r.get::<_, i32>(0)?,
                                    r.get::<_, i32>(1)?,
                                    r.get::<_, i32>(2)?,
                                    r.get::<_, i32>(3)?,
                                ))
                            },
                        )
                        .optional()?;

                    match update {
                        UpdateState::All(st) => {
                            tx.execute("DELETE FROM update_state", [])?;
                            tx.execute(
                                "INSERT INTO update_state (pts, qts, date, seq) VALUES (?1, ?2, ?3, ?4)",
                                params![st.pts, st.qts, st.date, st.seq],
                            )?;
                            tx.execute("DELETE FROM channel_state", [])?;
                            for ch in st.channels {
                                tx.execute(
                                    "INSERT OR REPLACE INTO channel_state (peer_id, pts) VALUES (?1, ?2)",
                                    params![ch.id, ch.pts],
                                )?;
                            }
                        }
                        UpdateState::Primary { pts, date, seq } => {
                            let qts = current.map(|c| c.1).unwrap_or(0);
                            tx.execute("DELETE FROM update_state", [])?;
                            tx.execute(
                                "INSERT INTO update_state (pts, qts, date, seq) VALUES (?1, ?2, ?3, ?4)",
                                params![pts, qts, date, seq],
                            )?;
                        }
                        UpdateState::Secondary { qts } => {
                            let (pts, date, seq) =
                                current.map(|c| (c.0, c.2, c.3)).unwrap_or((0, 0, 0));
                            tx.execute("DELETE FROM update_state", [])?;
                            tx.execute(
                                "INSERT INTO update_state (pts, qts, date, seq) VALUES (?1, ?2, ?3, ?4)",
                                params![pts, qts, date, seq],
                            )?;
                        }
                        UpdateState::Channel { id, pts } => {
                            tx.execute(
                                "INSERT OR REPLACE INTO channel_state (peer_id, pts) VALUES (?1, ?2)",
                                params![id, pts],
                            )?;
                        }
                    }
                    tx.commit()?;
                    Ok(())
                })
            })
            .await
            .map_err(|_| RusqliteSessionError::Poisoned)?
        })
    }
}

/// Converts a `grammers_session` peer ID and optional kind into a `CanonicalChatId`.
pub fn grammers_peer_to_canonical_id(
    peer_id: PeerId,
    kind: Option<PeerKind>,
) -> Result<CanonicalChatId, SecurityError> {
    if peer_id == PeerId::self_user() {
        return Ok(CanonicalChatId::me());
    }
    let resolved_kind = kind.unwrap_or(match peer_id.kind() {
        SessionPeerKind::User => PeerKind::User,
        SessionPeerKind::Chat => PeerKind::BasicGroup,
        SessionPeerKind::Channel => PeerKind::Channel,
    });
    CanonicalChatId::from_parts(resolved_kind, peer_id.bare_id_unchecked())
}

/// Converts a `CanonicalChatId` into a `grammers_session::types::PeerId`.
pub fn canonical_id_to_grammers_peer_id(id: &CanonicalChatId) -> Result<PeerId, SecurityError> {
    if id.is_me() {
        return Ok(PeerId::self_user());
    }
    if let Some(bare) = id.channel_raw_id() {
        return PeerId::channel(bare).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("channel id out of Telegram range: {id}"),
            )
        });
    }
    if let Some(bare) = id.basic_group_raw_id() {
        return PeerId::chat(bare).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("basic group id out of Telegram range: {id}"),
            )
        });
    }
    let bare: i64 = id.as_str().parse().map_err(|_| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("invalid user id: {id}"),
        )
    })?;
    PeerId::user(bare).ok_or_else(|| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("user id out of Telegram range: {id}"),
        )
    })
}

/// Converts internal UTF-16 `MessageEntity` items into Telegram TL `MessageEntity` values.
pub fn entities_to_tl(entities: &[MessageEntity]) -> Vec<tl::enums::MessageEntity> {
    entities
        .iter()
        .filter_map(|ent| {
            let offset = i32::try_from(ent.offset).ok()?;
            let length = i32::try_from(ent.length).ok()?;
            Some(match &ent.kind {
                EntityKind::Bold => {
                    tl::enums::MessageEntity::Bold(tl::types::MessageEntityBold { offset, length })
                }
                EntityKind::Italic => {
                    tl::enums::MessageEntity::Italic(tl::types::MessageEntityItalic {
                        offset,
                        length,
                    })
                }
                EntityKind::Strike => {
                    tl::enums::MessageEntity::Strike(tl::types::MessageEntityStrike {
                        offset,
                        length,
                    })
                }
                EntityKind::Code => {
                    tl::enums::MessageEntity::Code(tl::types::MessageEntityCode { offset, length })
                }
                EntityKind::Pre { language } => {
                    tl::enums::MessageEntity::Pre(tl::types::MessageEntityPre {
                        offset,
                        length,
                        language: language.clone().unwrap_or_default(),
                    })
                }
                EntityKind::Spoiler => {
                    tl::enums::MessageEntity::Spoiler(tl::types::MessageEntitySpoiler {
                        offset,
                        length,
                    })
                }
                EntityKind::TextUrl { url } => {
                    tl::enums::MessageEntity::TextUrl(tl::types::MessageEntityTextUrl {
                        offset,
                        length,
                        url: url.clone(),
                    })
                }
            })
        })
        .collect()
}

/// Converts Telegram TL `MessageEntity` values back into internal `MessageEntity` items.
pub fn tl_to_entities(entities: &[tl::enums::MessageEntity]) -> Vec<MessageEntity> {
    entities
        .iter()
        .filter_map(|ent| {
            use tl::enums::MessageEntity as E;
            match ent {
                E::Bold(v) => Some((v.offset, v.length, EntityKind::Bold)),
                E::Italic(v) => Some((v.offset, v.length, EntityKind::Italic)),
                E::Strike(v) => Some((v.offset, v.length, EntityKind::Strike)),
                E::Code(v) => Some((v.offset, v.length, EntityKind::Code)),
                E::Pre(v) => Some((
                    v.offset,
                    v.length,
                    EntityKind::Pre {
                        language: (!v.language.is_empty()).then(|| v.language.clone()),
                    },
                )),
                E::Spoiler(v) => Some((v.offset, v.length, EntityKind::Spoiler)),
                E::TextUrl(v) => Some((
                    v.offset,
                    v.length,
                    EntityKind::TextUrl { url: v.url.clone() },
                )),
                _ => None,
            }
            .and_then(|(off, len, kind)| {
                Some(MessageEntity {
                    offset: usize::try_from(off).ok()?,
                    length: usize::try_from(len).ok()?,
                    kind,
                })
            })
        })
        .collect()
}

/// Rejects media downloads whose declared or accumulated size exceeds `max_bytes`.
pub fn enforce_media_byte_cap(
    declared_size: Option<usize>,
    accumulated_len: usize,
    max_bytes: u64,
) -> Result<(), SecurityError> {
    if let Some(declared) = declared_size
        && (declared as u64) > max_bytes
    {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            format!("media declared size {declared} bytes exceeds media_max_bytes ({max_bytes})"),
        ));
    }
    if (accumulated_len as u64) > max_bytes {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            format!("media size {accumulated_len} bytes exceeds media_max_bytes ({max_bytes})"),
        ));
    }
    Ok(())
}

/// Masks a phone number for safe status/log output.
pub fn mask_phone(phone: &str) -> String {
    let trimmed = phone.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(3).collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{prefix}***{suffix}")
}

pub(crate) const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MEDIA_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
const SEARCH_DIALOG_SCAN_MIN: usize = 200;
const SEARCH_DIALOG_SCAN_MAX: usize = 1000;
const RESOLVE_PEER_DIALOG_SCAN_MAX: usize = 500;
const BATCH_GET_MESSAGES_CHUNK: usize = 100;

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub(crate) async fn write_temp_and_commit_atomic<F, Fut>(
    dest_path: &Path,
    label: &str,
    writer: F,
) -> Result<PathBuf, SecurityError>
where
    F: FnOnce(tokio::fs::File) -> Fut,
    Fut: std::future::Future<Output = Result<tokio::fs::File, SecurityError>>,
{
    match tokio::fs::symlink_metadata(dest_path).await {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_dir() => {
            return Err(SecurityError::new(
                SecurityReason::PathForbidden,
                format!(
                    "{label} destination cannot be a symlink or directory: {}",
                    dest_path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to inspect destination {}: {err}",
                    dest_path.display()
                ),
            ));
        }
    }

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let temp_path = parent.join(format!(".gramcp-dl-{}.tmp", uuid::Uuid::new_v4().simple()));
    let open_path = temp_path.clone();
    let std_file = tokio::task::spawn_blocking(move || {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        opts.open(&open_path)
    })
    .await
    .map_err(|err| SecurityError::new(SecurityReason::StorageError, err.to_string()))?
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "failed to create temporary file for {}: {err}",
                dest_path.display()
            ),
        )
    })?;

    let mut guard = TempFileGuard::new(temp_path.clone());
    let file = writer(tokio::fs::File::from_std(std_file)).await?;
    let mut file = file;
    file.flush().await.map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to flush destination {}: {err}", dest_path.display()),
        )
    })?;
    file.sync_all().await.map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to sync destination {}: {err}", dest_path.display()),
        )
    })?;
    drop(file);

    if let Ok(meta) = tokio::fs::symlink_metadata(dest_path).await
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "{label} destination cannot be a symlink or directory: {}",
                dest_path.display()
            ),
        ));
    }

    tokio::fs::rename(&temp_path, dest_path)
        .await
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to finalize destination {}: {err}",
                    dest_path.display()
                ),
            )
        })?;
    guard.disarm();
    Ok(dest_path.to_path_buf())
}

/// Live Telegram MTProto backend powered by `grammers-client 0.12`.
pub struct GrammersBackend {
    client: Client,
    session: Arc<RusqliteSession>,
    pool_handle: SenderPoolFatHandle,
    pool_task: Mutex<Option<JoinHandle<()>>>,
    cached_self_user_id: Mutex<Option<CanonicalChatId>>,
    media_max_bytes: u64,
}

impl Drop for GrammersBackend {
    fn drop(&mut self) {
        self.disconnect();
    }
}

impl GrammersBackend {
    /// Connects a `GrammersBackend` using `Config::telegram` credentials and persistent SQLite session.
    pub fn connect(config: &Config) -> Result<Self, SecurityError> {
        let api_id = config.telegram.api_id.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_id (GRAMCP_TELEGRAM_API_ID / TELEGRAM_API_ID) is required",
            )
        })?;
        let api_hash = config.telegram.api_hash.as_deref().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_hash (GRAMCP_TELEGRAM_API_HASH / TELEGRAM_API_HASH) is required",
            )
        })?;
        if api_hash.trim().is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_hash cannot be empty",
            ));
        }
        Self::connect_with_session_max_bytes(
            &config.telegram.session_db_path,
            api_id,
            config.media_max_bytes,
        )
    }

    /// Connects a `GrammersBackend` with an explicit session database path and API ID.
    pub fn connect_with_session(
        session_db_path: &Path,
        api_id: i32,
    ) -> Result<Self, SecurityError> {
        Self::connect_with_session_max_bytes(
            session_db_path,
            api_id,
            Config::default().media_max_bytes,
        )
    }

    /// Connects a `GrammersBackend` with an explicit session database path, API ID, and disk media byte cap.
    pub fn connect_with_session_max_bytes(
        session_db_path: &Path,
        api_id: i32,
        media_max_bytes: u64,
    ) -> Result<Self, SecurityError> {
        if api_id <= 0 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_id must be positive",
            ));
        }
        let session = Arc::new(RusqliteSession::open(session_db_path).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to open Telegram session database {}: {err}",
                    session_db_path.display()
                ),
            )
        })?);
        let SenderPool { runner, handle, .. } = SenderPool::new(Arc::clone(&session), api_id);
        let client = Client::new(handle.clone());
        let pool_task = tokio::spawn(runner.run());
        Ok(Self {
            client,
            session,
            pool_handle: handle,
            pool_task: Mutex::new(Some(pool_task)),
            cached_self_user_id: Mutex::new(None),
            media_max_bytes,
        })
    }

    pub(crate) fn media_max_bytes(&self) -> u64 {
        self.media_max_bytes
    }

    pub(crate) async fn invoke_with_timeout<T, F>(
        &self,
        duration: Duration,
        fut: F,
    ) -> Result<T, SecurityError>
    where
        F: std::future::Future<Output = Result<T, InvocationError>>,
    {
        tokio::time::timeout(duration, fut)
            .await
            .map_err(|_| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    format!("Telegram RPC timed out after {}s", duration.as_secs()),
                )
            })?
            .map_err(map_invocation_err)
    }

    pub(crate) async fn invoke_rpc<R: tl::RemoteCall>(
        &self,
        request: &R,
    ) -> Result<R::Return, SecurityError> {
        self.invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.invoke(request))
            .await
    }

    pub(crate) async fn cache_tl_peers(
        &self,
        users: &[tl::enums::User],
        chats: &[tl::enums::Chat],
    ) {
        let peers = collect_peer_infos(users, chats);
        if !peers.is_empty() {
            let _ = self.session.cache_peers(peers).await;
        }
    }

    pub(crate) async fn cache_updates_peers(&self, updates: &tl::enums::Updates) {
        match updates {
            tl::enums::Updates::Updates(u) => self.cache_tl_peers(&u.users, &u.chats).await,
            tl::enums::Updates::Combined(u) => self.cache_tl_peers(&u.users, &u.chats).await,
            _ => {}
        }
    }

    pub(crate) async fn cached_peer_access_hash(&self, peer_id: PeerId) -> Option<i64> {
        self.session
            .peer_ref(peer_id)
            .await
            .ok()
            .flatten()
            .map(|pr| pr.auth.hash())
    }

    pub(super) async fn download_to_path_atomic<D: grammers_client::media::Downloadable>(
        &self,
        downloadable: &D,
        dest_path: &Path,
        label: &str,
    ) -> Result<PathBuf, SecurityError> {
        let max_bytes = self.media_max_bytes;
        let client = self.client.clone();
        write_temp_and_commit_atomic(dest_path, label, |mut file| async move {
            let mut download = client.iter_download(downloadable);
            tokio::time::timeout(MEDIA_TRANSFER_TIMEOUT, async {
                let mut total_bytes: usize = 0;
                while let Some(chunk) = download.next().await.map_err(map_invocation_err)? {
                    total_bytes = total_bytes.saturating_add(chunk.len());
                    enforce_media_byte_cap(None, total_bytes, max_bytes)?;
                    file.write_all(&chunk).await.map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!(
                                "failed to write media chunk to {}: {err}",
                                dest_path.display()
                            ),
                        )
                    })?;
                }
                Ok::<_, SecurityError>(())
            })
            .await
            .map_err(|_| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    format!(
                        "{label} timed out after {}s",
                        MEDIA_TRANSFER_TIMEOUT.as_secs()
                    ),
                )
            })??;
            Ok(file)
        })
        .await
    }

    pub(super) async fn upload_file_with_timeout(
        &self,
        path: &Path,
    ) -> Result<Uploaded, SecurityError> {
        let open_path = path.to_path_buf();
        let max_bytes = self.media_max_bytes;
        let (std_file, len) = tokio::task::spawn_blocking(move || {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            opts.custom_flags(libc::O_NOFOLLOW);
            let file = opts.open(&open_path).map_err(|err| {
                #[cfg(unix)]
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return SecurityError::new(
                        SecurityReason::PathForbidden,
                        format!("symlinks are not permitted for media upload: {}", open_path.display()),
                    );
                }
                let reason = if err.kind() == std::io::ErrorKind::NotFound {
                    SecurityReason::FileNotFound
                } else {
                    SecurityReason::StorageError
                };
                SecurityError::new(
                    reason,
                    format!("failed to open media file {}: {err}", open_path.display()),
                )
            })?;
            let meta = file.metadata().map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to inspect media file {}: {err}", open_path.display()),
                )
            })?;
            if !meta.is_file() {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    format!("media upload target is not a regular file: {}", open_path.display()),
                ));
            }
            let len = meta.len();
            if len > max_bytes {
                return Err(SecurityError::new(
                    SecurityReason::LengthExceeded,
                    format!(
                        "media file size {len} bytes exceeds media_max_bytes limit of {max_bytes} bytes"
                    ),
                ));
            }
            Ok::<_, SecurityError>((file, len))
        })
        .await
        .map_err(|err| SecurityError::new(SecurityReason::StorageError, err.to_string()))??;

        let size = usize::try_from(len).map_err(|_| {
            SecurityError::new(
                SecurityReason::LengthExceeded,
                format!("media file size {len} bytes exceeds platform usize"),
            )
        })?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("media.bin")
            .to_string();
        let mut bounded = tokio::fs::File::from_std(std_file).take(len);

        tokio::time::timeout(
            MEDIA_TRANSFER_TIMEOUT,
            self.client.upload_stream(&mut bounded, size, file_name),
        )
        .await
        .map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                format!(
                    "Telegram file upload timed out after {}s",
                    MEDIA_TRANSFER_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))
    }

    /// Refreshes and persists the account's primary update state from `updates::GetState`.
    pub async fn refresh_update_state(&self) -> Result<UpdatesState, SecurityError> {
        let existing_channels = self
            .session
            .updates_state()
            .await
            .map(|s| s.channels)
            .unwrap_or_default();
        let tl::enums::updates::State::State(st) = self
            .invoke_rpc(&tl::functions::updates::GetState {})
            .await?;
        let next = UpdatesState {
            pts: st.pts,
            qts: st.qts,
            date: st.date,
            seq: st.seq,
            channels: existing_channels,
        };
        self.session
            .set_update_state(UpdateState::All(next.clone()))
            .await
            .map_err(|e| map_session_err("set_update_state", e))?;
        Ok(next)
    }

    fn cache_self_user_id(&self, id: &CanonicalChatId) {
        if *id != CanonicalChatId::me()
            && let Ok(mut guard) = self.cached_self_user_id.lock()
        {
            *guard = Some(id.clone());
        }
    }

    /// Exposes the underlying `grammers_client::Client` for interactive CLI flows.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Exposes the persistent SQLite session handle.
    pub fn session(&self) -> &Arc<RusqliteSession> {
        &self.session
    }

    /// Signals the underlying MTProto sender pool to disconnect cleanly, aborts its background task,
    /// and closes the SQLite session connection to release OS file locks synchronously.
    pub fn disconnect(&self) {
        self.pool_handle.quit();
        if let Ok(mut guard) = self.pool_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
        self.session.close();
    }

    /// Persists a home DC migration during QR login.
    pub async fn migrate_home_dc(&self, new_dc_id: i32) -> Result<(), SecurityError> {
        let old_dc = self
            .session
            .home_dc_id()
            .map_err(|e| map_session_err("home_dc_id", e))?;
        if old_dc != new_dc_id {
            self.pool_handle.disconnect_from_dc(old_dc);
            self.session
                .set_home_dc_id(new_dc_id)
                .await
                .map_err(|e| map_session_err("set_home_dc_id", e))?;
        }
        Ok(())
    }

    /// Caches the logged-in user and initial update state after QR authorization succeeds.
    pub async fn cache_qr_authorization(
        &self,
        auth: tl::enums::auth::Authorization,
    ) -> Result<(), SecurityError> {
        if let tl::enums::auth::Authorization::Authorization(a) = auth
            && let tl::enums::User::User(u) = a.user
        {
            self.session
                .cache_peer(PeerInfo::User {
                    id: u.id,
                    auth: u.access_hash.map(PeerAuth::from_hash),
                    bot: Some(u.bot),
                    is_self: Some(true),
                })
                .await
                .map_err(|e| map_session_err("cache_peer", e))?;
        }
        let _ = self.refresh_update_state().await;
        Ok(())
    }

    pub(crate) async fn resolve_peer_ref(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<GrPeerRef, SecurityError> {
        if chat_id.is_me() {
            return Ok(GrPeerRef {
                id: PeerId::self_user(),
                auth: PeerAuth::default(),
            });
        }
        let peer_id = canonical_id_to_grammers_peer_id(chat_id)?;
        if let Some(peer_ref) = self
            .session
            .peer_ref(peer_id)
            .await
            .map_err(|e| map_session_err("peer_ref", e))?
        {
            return Ok(peer_ref);
        }
        // Populate session cache from dialogs if peer has not been cached yet.
        let mut dialogs = self.client.iter_dialogs();
        let mut scanned = 0usize;
        while scanned < RESOLVE_PEER_DIALOG_SCAN_MAX {
            let Some(dialog) = self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, dialogs.next())
                .await?
            else {
                break;
            };
            scanned += 1;
            let cid = peer_to_canonical_id(dialog.peer())?;
            if &cid == chat_id {
                let _ = self.session.cache_peer(PeerInfo::from(dialog.peer())).await;
                return Ok(dialog.peer_ref());
            }
        }
        Err(SecurityError::new(
            SecurityReason::DestinationMissing,
            format!("peer {chat_id} is not cached or visible in dialogs"),
        ))
    }

    /// Resolves `chat_id` to a concrete `GrPeerRef`, expanding `"me"` to the authenticated user's
    /// numeric `PeerId::user(...)` when known. Required for `grammers_client::Client::get_messages_by_id`,
    /// which filters returned messages by `m.peer_id() == peer.id` rather than `PeerId::self_user()`.
    pub(crate) async fn resolve_concrete_peer_ref(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<GrPeerRef, SecurityError> {
        if chat_id.is_me() {
            if let Ok(Some(PeerInfo::User { id, auth, .. })) =
                self.session.peer(PeerId::self_user()).await
                && let Some(peer_id) = PeerId::user(id)
            {
                return Ok(GrPeerRef {
                    id: peer_id,
                    auth: auth.unwrap_or_default(),
                });
            }
            if let Some(self_id) = self.self_user_id().await?
                && !self_id.is_me()
            {
                return self.resolve_peer_ref(&self_id).await;
            }
        }
        self.resolve_peer_ref(chat_id).await
    }

    pub(crate) async fn message_peer_matches_chat(
        &self,
        msg_peer: PeerId,
        chat_id: &CanonicalChatId,
    ) -> Result<bool, SecurityError> {
        let msg_canon = grammers_peer_to_canonical_id(msg_peer, None).ok();
        if chat_id.is_me() {
            if msg_peer == PeerId::self_user() {
                return Ok(true);
            }
            let Some(self_id) = self.self_user_id().await? else {
                return Ok(false);
            };
            return Ok(msg_canon.as_ref() == Some(&self_id));
        }
        if msg_canon.as_ref() == Some(chat_id) {
            return Ok(true);
        }
        if msg_peer == PeerId::self_user() {
            let Some(self_id) = self.self_user_id().await? else {
                return Ok(false);
            };
            return Ok(&self_id == chat_id);
        }
        Ok(false)
    }

    pub(crate) async fn fetch_single_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<(GrPeerRef, grammers_client::message::Message), SecurityError> {
        let peer_ref = self.resolve_concrete_peer_ref(chat_id).await?;
        let msg_id_i32 = i32::try_from(message_id).map_err(|_| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message_id out of range: {message_id}"),
            )
        })?;
        let mut msgs = self
            .invoke_with_timeout(
                DEFAULT_RPC_TIMEOUT,
                self.client.get_messages_by_id(peer_ref, &[msg_id_i32]),
            )
            .await?;
        let msg = msgs.pop().flatten().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} not found in {chat_id}"),
            )
        })?;
        if !self
            .message_peer_matches_chat(msg.peer_id(), chat_id)
            .await?
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} not found in {chat_id}"),
            ));
        }
        Ok((peer_ref, msg))
    }

    async fn extract_single_sent_message_id(
        &self,
        updates: &tl::enums::Updates,
        random_id: i64,
        chat_id: &CanonicalChatId,
    ) -> Option<i64> {
        let self_id = if chat_id.is_me() {
            self.self_user_id().await.ok().flatten()
        } else {
            None
        };
        crate::backend::grammers_parity_write::extract_all_sent_message_ids(
            updates,
            &[random_id],
            chat_id,
            self_id.as_ref(),
        )
        .into_iter()
        .find(|&id| id > 0)
    }
}

pub(crate) fn map_invocation_err(err: InvocationError) -> SecurityError {
    if let InvocationError::Rpc(ref rpc) = err
        && matches!(
            rpc.name.as_str(),
            "FLOOD_WAIT" | "FLOOD_PREMIUM_WAIT" | "SLOWMODE_WAIT" | "PEER_FLOOD"
        )
    {
        let secs = rpc.value.unwrap_or(0);
        return SecurityError::new(
            SecurityReason::FloodWait,
            format!("Telegram {}: retry after {secs}s", rpc.name),
        );
    }
    SecurityError::new(SecurityReason::UpstreamError, err.to_string())
}

pub(crate) fn validate_reply_to_message_id(
    reply_to_message_id: Option<i64>,
) -> Result<Option<i32>, SecurityError> {
    reply_to_message_id
        .map(|id| {
            if id <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("reply_to_message_id must be positive: {id}"),
                ));
            }
            i32::try_from(id).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("reply_to_message_id out of range: {id}"),
                )
            })
        })
        .transpose()
}

pub(super) fn should_send_as_photo(file_path: &Path) -> bool {
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("jpg" | "jpeg" | "png"))
}

fn map_session_err(ctx: &str, err: impl std::fmt::Display) -> SecurityError {
    SecurityError::new(SecurityReason::StorageError, format!("{ctx}: {err}"))
}

fn peer_kind_from_grammers(peer: &Peer) -> PeerKind {
    match peer {
        Peer::User(_) => PeerKind::User,
        Peer::Channel(_) => PeerKind::Channel,
        Peer::Group(group) => match &group.raw {
            tl::enums::Chat::Channel(_) | tl::enums::Chat::ChannelForbidden(_) => {
                PeerKind::Supergroup
            }
            _ => PeerKind::BasicGroup,
        },
        Peer::Community(_) => PeerKind::Supergroup,
    }
}

pub(crate) fn peer_to_canonical_id(peer: &Peer) -> Result<CanonicalChatId, SecurityError> {
    grammers_peer_to_canonical_id(peer.id(), Some(peer_kind_from_grammers(peer)))
}

fn normalize_tl_username(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn extract_active_tl_usernames(
    primary: Option<&str>,
    usernames: Option<&[tl::enums::Username]>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(norm) = primary.and_then(normalize_tl_username) {
        out.push(norm);
    }
    if let Some(items) = usernames {
        for item in items {
            let tl::enums::Username::Username(u) = item;
            if u.active
                && !u.expired
                && let Some(norm) = normalize_tl_username(&u.username)
                && !out.contains(&norm)
            {
                out.push(norm);
            }
        }
    }
    out
}

fn primary_active_tl_username(
    primary: Option<&str>,
    usernames: Option<&[tl::enums::Username]>,
) -> Option<String> {
    extract_active_tl_usernames(primary, usernames)
        .into_iter()
        .next()
}

fn active_tl_user_usernames(user: &tl::types::User) -> Vec<String> {
    extract_active_tl_usernames(user.username.as_deref(), user.usernames.as_deref())
}

fn active_tl_channel_usernames(channel: &tl::types::Channel) -> Vec<String> {
    extract_active_tl_usernames(channel.username.as_deref(), channel.usernames.as_deref())
}

fn active_peer_usernames(peer: &Peer) -> Vec<String> {
    match peer {
        Peer::User(u) => match &u.raw {
            tl::enums::User::User(user) => active_tl_user_usernames(user),
            tl::enums::User::Empty(_) => Vec::new(),
        },
        Peer::Channel(c) => active_tl_channel_usernames(&c.raw),
        Peer::Group(g) => match &g.raw {
            tl::enums::Chat::Channel(ch) => active_tl_channel_usernames(ch),
            _ => Vec::new(),
        },
        Peer::Community(_) => Vec::new(),
    }
}

fn primary_peer_username(peer: &Peer) -> Option<String> {
    active_peer_usernames(peer).into_iter().next()
}

fn primary_user_username(user: &grammers_client::peer::User) -> Option<String> {
    match &user.raw {
        tl::enums::User::User(u) => {
            primary_active_tl_username(u.username.as_deref(), u.usernames.as_deref())
        }
        tl::enums::User::Empty(_) => None,
    }
}

fn resolve_active_username_match(active: &[String], requested: &str) -> Option<String> {
    if let Some(req) = normalize_tl_username(requested)
        && let Some(found) = active.iter().find(|u| u.eq_ignore_ascii_case(&req))
    {
        return Some(found.clone());
    }
    active.first().cloned()
}

fn peer_to_resolved(peer: &Peer) -> Result<ResolvedPeer, SecurityError> {
    peer_to_resolved_with_expected(peer, None)
}

fn peer_to_resolved_with_expected(
    peer: &Peer,
    requested_username: Option<&str>,
) -> Result<ResolvedPeer, SecurityError> {
    let chat_id = peer_to_canonical_id(peer)?;
    let kind = peer_kind_from_grammers(peer);
    let active = active_peer_usernames(peer);
    let username = match requested_username {
        Some(req) => resolve_active_username_match(&active, req),
        None => active.first().cloned(),
    };
    let title = peer.name().unwrap_or_default().to_string();
    Ok(ResolvedPeer {
        chat_id,
        kind,
        username,
        active_usernames: active,
        title,
    })
}

fn user_to_resolved_me(me: &grammers_client::peer::User) -> ResolvedPeer {
    let active_usernames = match &me.raw {
        tl::enums::User::User(u) => active_tl_user_usernames(u),
        tl::enums::User::Empty(_) => Vec::new(),
    };
    let username = active_usernames.first().cloned();
    ResolvedPeer {
        chat_id: CanonicalChatId::me(),
        kind: PeerKind::User,
        username,
        active_usernames,
        title: me.full_name(),
    }
}

fn chat_info_from_me_user(
    me: &grammers_client::peer::User,
    description: Option<String>,
) -> ChatInfo {
    ChatInfo {
        chat_id: CanonicalChatId::me(),
        kind: PeerKind::User,
        title: me.full_name(),
        username: primary_user_username(me),
        description: description.filter(|s| !s.is_empty()),
        member_count: None,
        is_verified: me.verified(),
        is_scam: me.scam(),
    }
}

pub(crate) fn tl_peer_to_canonical(peer: &tl::enums::Peer) -> Option<CanonicalChatId> {
    match peer {
        tl::enums::Peer::User(u) => CanonicalChatId::from_parts(PeerKind::User, u.user_id).ok(),
        tl::enums::Peer::Chat(c) => {
            CanonicalChatId::from_parts(PeerKind::BasicGroup, c.chat_id).ok()
        }
        tl::enums::Peer::Channel(c) => {
            CanonicalChatId::from_parts(PeerKind::Channel, c.channel_id).ok()
        }
    }
}

fn raw_document_meta(doc: &tl::types::MessageMediaDocument, is_sticker: bool) -> MediaMeta {
    let mut file_name = None;
    let mut mime_type = None;
    let mut size_bytes = None;
    let mut duration_secs = None;
    let mut width = None;
    let mut height = None;
    let mut has_sticker = is_sticker;
    let mut has_voice = false;
    let mut has_animated = false;
    let mut has_audio = false;
    let mut has_video = false;

    if let Some(tl::enums::Document::Document(d)) = &doc.document {
        mime_type = Some(d.mime_type.clone());
        size_bytes = u64::try_from(d.size).ok();
        for attr in &d.attributes {
            match attr {
                tl::enums::DocumentAttribute::Filename(f) => {
                    file_name = Some(f.file_name.clone());
                }
                tl::enums::DocumentAttribute::Sticker(_) => {
                    has_sticker = true;
                }
                tl::enums::DocumentAttribute::Animated => {
                    has_animated = true;
                }
                tl::enums::DocumentAttribute::Video(v) => {
                    has_video = true;
                    if v.duration.is_finite() && v.duration >= 0.0 {
                        duration_secs = Some(v.duration as u32);
                    }
                    width = u32::try_from(v.w).ok();
                    height = u32::try_from(v.h).ok();
                }
                tl::enums::DocumentAttribute::Audio(a) => {
                    if a.voice {
                        has_voice = true;
                    } else {
                        has_audio = true;
                    }
                    duration_secs = u32::try_from(a.duration).ok();
                }
                tl::enums::DocumentAttribute::ImageSize(img) if width.is_none() => {
                    width = u32::try_from(img.w).ok();
                    height = u32::try_from(img.h).ok();
                }
                _ => {}
            }
        }
    }

    if has_sticker {
        duration_secs = None;
        width = None;
        height = None;
    }

    let mime = mime_type.as_deref().unwrap_or("");
    let kind = if has_sticker {
        MediaKind::Sticker
    } else if has_voice {
        MediaKind::Voice
    } else if has_animated || mime == "image/gif" {
        MediaKind::Animation
    } else if has_audio || mime.starts_with("audio/") {
        MediaKind::Audio
    } else if has_video || mime.starts_with("video/") {
        MediaKind::Video
    } else {
        MediaKind::Document
    };

    MediaMeta {
        kind,
        file_name,
        mime_type,
        size_bytes,
        duration_secs,
        width,
        height,
    }
}

fn convert_media_meta(media: &Media) -> MediaMeta {
    match media {
        Media::Photo(photo) => MediaMeta {
            kind: MediaKind::Photo,
            file_name: None,
            mime_type: Some("image/jpeg".to_string()),
            size_bytes: photo.size().map(|s| s as u64),
            duration_secs: None,
            width: None,
            height: None,
        },
        Media::Document(doc) => raw_document_meta(&doc.raw, false),
        Media::Sticker(sticker) => raw_document_meta(&sticker.document.raw, true),
        _ => MediaMeta {
            kind: MediaKind::Other,
            file_name: None,
            mime_type: None,
            size_bytes: None,
            duration_secs: None,
            width: None,
            height: None,
        },
    }
}

fn extract_inline_buttons(markup: Option<&tl::enums::ReplyMarkup>) -> Vec<Vec<MessageButton>> {
    let Some(tl::enums::ReplyMarkup::ReplyInlineMarkup(inline)) = markup else {
        return Vec::new();
    };
    inline
        .rows
        .iter()
        .map(|row| {
            let tl::enums::KeyboardInlineButtonRow::Row(r) = row;
            r.buttons
                .iter()
                .map(|btn| {
                    let tl::enums::KeyboardInlineButton::Button(b) = btn;
                    let (callback_data, callback_data_b64, url) = match &b.r#type {
                        tl::enums::InlineButtonType::Callback(cb) => {
                            match std::str::from_utf8(&cb.data) {
                                Ok(utf8) => (Some(utf8.to_string()), None, None),
                                Err(_) => (
                                    None,
                                    Some(
                                        base64::engine::general_purpose::STANDARD.encode(&cb.data),
                                    ),
                                    None,
                                ),
                            }
                        }
                        tl::enums::InlineButtonType::Url(u) => (None, None, Some(u.url.clone())),
                        tl::enums::InlineButtonType::WebView(w) => {
                            (None, None, Some(w.url.clone()))
                        }
                        tl::enums::InlineButtonType::UrlAuth(ua) => {
                            (None, None, Some(ua.url.clone()))
                        }
                        _ => (None, None, None),
                    };
                    MessageButton {
                        text: b.text.clone(),
                        callback_data,
                        callback_data_b64,
                        url,
                    }
                })
                .collect()
        })
        .collect()
}

fn find_callback_button_data(
    markup: Option<&tl::enums::ReplyMarkup>,
    button_text: &str,
) -> Option<Vec<u8>> {
    let tl::enums::ReplyMarkup::ReplyInlineMarkup(inline) = markup? else {
        return None;
    };
    let needle = button_text.trim().to_lowercase();
    for row in &inline.rows {
        let tl::enums::KeyboardInlineButtonRow::Row(r) = row;
        for btn in &r.buttons {
            let tl::enums::KeyboardInlineButton::Button(b) = btn;
            if let tl::enums::InlineButtonType::Callback(cb) = &b.r#type
                && b.text.trim().to_lowercase() == needle
            {
                return Some(cb.data.clone());
            }
        }
    }
    None
}

pub(crate) fn convert_tl_reactions(
    reactions: Option<&tl::enums::MessageReactions>,
) -> Vec<ReactionCount> {
    let Some(tl::enums::MessageReactions::Reactions(r)) = reactions else {
        return Vec::new();
    };
    r.results
        .iter()
        .filter_map(|rc| match rc {
            tl::enums::ReactionCount::Count(c) => {
                let emoji = reaction_label(&c.reaction)?;
                Some(ReactionCount {
                    emoji,
                    count: u32::try_from(c.count).unwrap_or(0),
                    chosen: c.chosen_order.is_some(),
                })
            }
        })
        .collect()
}

pub(crate) fn convert_tl_fwd_header(fh: &tl::enums::MessageFwdHeader) -> ForwardInfo {
    match fh {
        tl::enums::MessageFwdHeader::Header(h) => ForwardInfo {
            from_chat_id: h.from_id.as_ref().and_then(tl_peer_to_canonical),
            from_name: h.from_name.clone(),
            from_message_id: h.channel_post.or(h.saved_from_msg_id).map(i64::from),
            date_ts: Some(i64::from(h.date)),
            saved_from_peer_id: h.saved_from_peer.as_ref().and_then(tl_peer_to_canonical),
            saved_from_id: h.saved_from_id.as_ref().and_then(tl_peer_to_canonical),
        },
    }
}

pub(crate) fn convert_tl_reply_header(rh: &tl::enums::MessageReplyHeader) -> Option<ReplyInfo> {
    match rh {
        tl::enums::MessageReplyHeader::Header(h) => {
            let reply_to_peer_id = h.reply_to_peer_id.as_ref().and_then(tl_peer_to_canonical);
            let (reply_from_id, reply_saved_from_peer_id, reply_saved_from_id) = match &h.reply_from
            {
                Some(tl::enums::MessageFwdHeader::Header(fh)) => (
                    fh.from_id.as_ref().and_then(tl_peer_to_canonical),
                    fh.saved_from_peer.as_ref().and_then(tl_peer_to_canonical),
                    fh.saved_from_id.as_ref().and_then(tl_peer_to_canonical),
                ),
                None => (None, None, None),
            };
            if h.reply_to_msg_id.is_none()
                && reply_to_peer_id.is_none()
                && reply_from_id.is_none()
                && reply_saved_from_peer_id.is_none()
                && reply_saved_from_id.is_none()
                && h.quote_text.is_none()
            {
                return None;
            }
            Some(ReplyInfo {
                reply_to_message_id: h.reply_to_msg_id.map(i64::from).unwrap_or(0),
                quote_text: h.quote_text.clone(),
                reply_to_peer_id,
                reply_from_id,
                reply_saved_from_peer_id,
                reply_saved_from_id,
            })
        }
        tl::enums::MessageReplyHeader::MessageReplyStoryHeader(s) => Some(ReplyInfo {
            reply_to_message_id: 0,
            quote_text: None,
            reply_to_peer_id: tl_peer_to_canonical(&s.peer),
            reply_from_id: None,
            reply_saved_from_peer_id: None,
            reply_saved_from_id: None,
        }),
    }
}

pub(crate) fn convert_message(
    msg: &grammers_client::message::Message,
    fallback_chat: &CanonicalChatId,
) -> Message {
    let chat_id = msg
        .peer()
        .and_then(|p| peer_to_canonical_id(p).ok())
        .or_else(|| grammers_peer_to_canonical_id(msg.peer_id(), None).ok())
        .unwrap_or_else(|| fallback_chat.clone());
    let sender_id = msg
        .sender_id()
        .and_then(|sid| grammers_peer_to_canonical_id(sid, None).ok());
    let sender_name = msg.sender().and_then(|s| s.name().map(str::to_string));
    let via_bot_id = msg
        .via_bot_id()
        .or(match &msg.raw {
            tl::enums::Message::Message(m) => m.via_bot_id,
            _ => None,
        })
        .and_then(|id| CanonicalChatId::from_parts(PeerKind::User, id).ok());
    let via_business_bot_id = match &msg.raw {
        tl::enums::Message::Message(m) => m
            .via_business_bot_id
            .and_then(|id| CanonicalChatId::from_parts(PeerKind::User, id).ok()),
        _ => None,
    };
    let saved_peer_id = match &msg.raw {
        tl::enums::Message::Message(m) => m.saved_peer_id.as_ref().and_then(tl_peer_to_canonical),
        tl::enums::Message::Service(s) => s.saved_peer_id.as_ref().and_then(tl_peer_to_canonical),
        tl::enums::Message::Empty(_) => None,
    };

    let entities = match &msg.raw {
        tl::enums::Message::Message(m) => m
            .entities
            .as_deref()
            .map(tl_to_entities)
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    let reply_to = msg
        .reply_header()
        .and_then(|rh| convert_tl_reply_header(&rh));

    let forward_from = msg.forward_header().map(|fh| convert_tl_fwd_header(&fh));

    let reactions = match &msg.raw {
        tl::enums::Message::Message(m) => convert_tl_reactions(m.reactions.as_ref()),
        _ => Vec::new(),
    };

    let buttons = match &msg.raw {
        tl::enums::Message::Message(m) => extract_inline_buttons(m.reply_markup.as_ref()),
        _ => Vec::new(),
    };

    let fact_check = match &msg.raw {
        tl::enums::Message::Message(m) => m
            .factcheck
            .as_ref()
            .and_then(crate::backend::grammers_parity_read::convert_tl_fact_check),
        _ => None,
    };

    let edited_ts = match &msg.raw {
        tl::enums::Message::Message(m) => m.edit_date.map(i64::from),
        _ => None,
    };

    Message {
        id: i64::from(msg.id()),
        chat_id,
        sender_id,
        sender_name,
        via_bot_id,
        via_business_bot_id,
        saved_peer_id,
        date_ts: msg.date().as_second(),
        text: msg.text().to_string(),
        entities,
        reply_to,
        forward_from,
        media: msg.media().as_ref().map(convert_media_meta),
        reactions,
        buttons,
        fact_check,
        outgoing: msg.outgoing(),
        edited_ts,
    }
}

pub(crate) fn convert_poll(
    chat_id: &CanonicalChatId,
    message_id: i64,
    poll: &tl::types::Poll,
    results: &tl::types::PollResults,
) -> PollInfo {
    let question = match &poll.question {
        tl::enums::TextWithEntities::Entities(t) => t.text.clone(),
    };
    let voters_list = results.results.as_deref().unwrap_or(&[]);
    let options: Vec<PollOptionInfo> = poll
        .answers
        .iter()
        .enumerate()
        .map(|(idx, ans)| match ans {
            tl::enums::PollAnswer::Answer(a) => {
                let text = match &a.text {
                    tl::enums::TextWithEntities::Entities(t) => t.text.clone(),
                };
                let (voters, chosen) = voters_list
                    .iter()
                    .find_map(|v| match v {
                        tl::enums::PollAnswerVoters::Voters(pv) if pv.option == a.option => Some((
                            u32::try_from(pv.voters.unwrap_or(0)).unwrap_or(0),
                            pv.chosen,
                        )),
                        _ => None,
                    })
                    .unwrap_or((0, false));
                PollOptionInfo {
                    index: idx,
                    text,
                    voters,
                    chosen,
                }
            }
            tl::enums::PollAnswer::InputPollAnswer(a) => {
                let text = match &a.text {
                    tl::enums::TextWithEntities::Entities(t) => t.text.clone(),
                };
                PollOptionInfo {
                    index: idx,
                    text,
                    voters: 0,
                    chosen: false,
                }
            }
        })
        .collect();

    PollInfo {
        message_id,
        chat_id: chat_id.clone(),
        question,
        closed: poll.closed,
        public_voters: poll.public_voters,
        multiple_choice: poll.multiple_choice,
        total_voters: u32::try_from(results.total_voters.unwrap_or(0)).unwrap_or(0),
        options,
    }
}

pub(super) fn convert_dialog_filter(filter: tl::enums::DialogFilter) -> Option<ChatFolder> {
    match filter {
        tl::enums::DialogFilter::Filter(f) => {
            let title = match f.title {
                tl::enums::TextWithEntities::Entities(t) => t.text,
            };
            Some(ChatFolder {
                id: f.id,
                title,
                include_peers: f
                    .include_peers
                    .iter()
                    .filter_map(input_peer_to_canonical)
                    .collect(),
                exclude_peers: f
                    .exclude_peers
                    .iter()
                    .filter_map(input_peer_to_canonical)
                    .collect(),
                contacts: f.contacts,
                non_contacts: f.non_contacts,
                groups: f.groups,
                broadcasts: f.broadcasts,
                bots: f.bots,
            })
        }
        tl::enums::DialogFilter::Chatlist(f) => {
            let title = match f.title {
                tl::enums::TextWithEntities::Entities(t) => t.text,
            };
            Some(ChatFolder {
                id: f.id,
                title,
                include_peers: f
                    .include_peers
                    .iter()
                    .filter_map(input_peer_to_canonical)
                    .collect(),
                exclude_peers: Vec::new(),
                contacts: false,
                non_contacts: false,
                groups: false,
                broadcasts: false,
                bots: false,
            })
        }
        tl::enums::DialogFilter::Default => None,
    }
}

fn input_peer_to_canonical(peer: &tl::enums::InputPeer) -> Option<CanonicalChatId> {
    match peer {
        tl::enums::InputPeer::PeerSelf => Some(CanonicalChatId::me()),
        tl::enums::InputPeer::User(u) => {
            CanonicalChatId::from_parts(PeerKind::User, u.user_id).ok()
        }
        tl::enums::InputPeer::Chat(c) => {
            CanonicalChatId::from_parts(PeerKind::BasicGroup, c.chat_id).ok()
        }
        tl::enums::InputPeer::Channel(c) => {
            CanonicalChatId::from_parts(PeerKind::Channel, c.channel_id).ok()
        }
        _ => None,
    }
}

fn validate_updates_offset(offset: Option<i64>) -> Result<Option<i32>, SecurityError> {
    offset
        .map(|o| {
            i32::try_from(o).ok().filter(|&v| v > 0).ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("offset must be a positive 32-bit integer: {o}"),
                )
            })
        })
        .transpose()
}

fn should_persist_update_state(offset: Option<i64>, next_pts: i32, current_pts: i32) -> bool {
    offset.is_none() || next_pts >= current_pts
}

fn should_refresh_update_state_on_too_long(offset: Option<i64>) -> bool {
    offset.is_none()
}

fn resolve_chat_reactions(available: Option<&tl::enums::ChatReactions>) -> Option<Vec<String>> {
    match available {
        Some(tl::enums::ChatReactions::None) => Some(Vec::new()),
        Some(tl::enums::ChatReactions::Some(s)) => {
            Some(s.reactions.iter().filter_map(reaction_label).collect())
        }
        Some(tl::enums::ChatReactions::All(_)) | None => None,
    }
}

fn find_existing_standard_folder(
    filters: Vec<tl::enums::DialogFilter>,
    folder_id: i32,
) -> Result<Option<tl::types::DialogFilter>, SecurityError> {
    for item in filters {
        match item {
            tl::enums::DialogFilter::Filter(f) if f.id == folder_id => return Ok(Some(f)),
            tl::enums::DialogFilter::Chatlist(cl) if cl.id == folder_id => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!(
                        "folder {folder_id} is a shareable chatlist and cannot be overwritten as a standard folder"
                    ),
                ));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn resolve_saved_folder_title(
    prev_title: Option<&tl::enums::TextWithEntities>,
    new_text: &str,
) -> tl::enums::TextWithEntities {
    if let Some(prev) = prev_title {
        let tl::enums::TextWithEntities::Entities(inner) = prev;
        if inner.text == new_text {
            return prev.clone();
        }
    }
    tl::enums::TextWithEntities::Entities(tl::types::TextWithEntities {
        text: new_text.to_string(),
        entities: Vec::new(),
    })
}

pub(crate) fn extract_dialog_flags(
    raw: &tl::enums::Dialog,
    now_ts: i64,
) -> (u32, bool, bool, Option<i32>, bool) {
    match raw {
        tl::enums::Dialog::Dialog(d) => {
            let muted = match &d.notify_settings {
                tl::enums::PeerNotifySettings::Settings(ns) => {
                    is_notify_muted(ns.mute_until, ns.silent, now_ts)
                }
            };
            (
                u32::try_from(d.unread_count).unwrap_or(0),
                d.unread_mark,
                d.pinned,
                d.folder_id,
                muted,
            )
        }
        tl::enums::Dialog::Folder(d) => {
            let tl::enums::Folder::Folder(f) = &d.folder;
            (0, false, d.pinned, Some(f.id), false)
        }
        tl::enums::Dialog::Community(_) => (0, false, false, None, false),
    }
}

pub(crate) fn convert_dialog(d: &grammers_client::peer::Dialog) -> Result<Dialog, SecurityError> {
    let peer = d.peer();
    let chat_id = peer_to_canonical_id(peer)?;
    let kind = peer_kind_from_grammers(peer);
    let title = peer.name().unwrap_or_default().to_string();
    let username = primary_peer_username(peer);
    let now_ts = jiff::Timestamp::now().as_second();
    let (unread_count, unread_mark, pinned, folder_id, muted) =
        extract_dialog_flags(&d.raw, now_ts);
    let archived = folder_id == Some(1);
    let last_message_ts = d.last_message.as_ref().map(|m| m.date().as_second());
    Ok(Dialog {
        chat_id,
        kind,
        title,
        username,
        unread_count,
        unread_mark,
        last_message_ts,
        pinned,
        archived,
        folder_id,
        muted,
    })
}

pub(crate) fn is_notify_muted(mute_until: Option<i32>, silent: Option<bool>, now_ts: i64) -> bool {
    mute_until.is_some_and(|u| i64::from(u) > now_ts) || silent.unwrap_or(false)
}

fn convert_tl_user_to_profile(
    u: &tl::types::User,
    bio: Option<String>,
) -> Result<UserProfile, SecurityError> {
    Ok(UserProfile {
        user_id: CanonicalChatId::from_parts(PeerKind::User, u.id)?,
        first_name: u.first_name.clone().unwrap_or_default(),
        last_name: u.last_name.clone(),
        username: primary_active_tl_username(u.username.as_deref(), u.usernames.as_deref()),
        bio,
        phone: u.phone.as_deref().map(mask_phone),
        is_bot: u.bot,
        is_verified: u.verified,
        is_scam: u.scam,
    })
}

#[async_trait]
impl TelegramBackend for GrammersBackend {
    fn is_healthy(&self) -> bool {
        self.pool_task
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|task| !task.is_finished()))
            .unwrap_or(false)
    }

    async fn is_bot(&self, peer: &CanonicalChatId) -> bool {
        let Ok(peer_id) = canonical_id_to_grammers_peer_id(peer) else {
            return false;
        };
        matches!(
            self.session.peer(peer_id).await,
            Ok(Some(PeerInfo::User {
                bot: Some(true),
                ..
            }))
        )
    }

    async fn get_status(&self) -> Result<BackendStatus, SecurityError> {
        let healthy = self.is_healthy();
        let authorized = self
            .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.is_authorized())
            .await?;
        let dc_id = self.session.home_dc_id().ok();
        if !authorized {
            return Ok(BackendStatus {
                connected: false,
                user_id: None,
                username: None,
                phone_masked: None,
                dc_id,
            });
        }
        let me = self
            .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.get_me())
            .await?;
        let user_id = grammers_peer_to_canonical_id(me.id(), Some(PeerKind::User)).ok();
        if let Some(ref id) = user_id {
            self.cache_self_user_id(id);
        }
        Ok(BackendStatus {
            connected: authorized && healthy,
            user_id,
            username: primary_user_username(&me),
            phone_masked: me.phone().map(mask_phone),
            dc_id,
        })
    }

    async fn chat_migration_counterpart(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<crate::backend::MigrationProbe, SecurityError> {
        if chat_id.is_basic_group() {
            let bare = canonical_id_to_grammers_peer_id(chat_id)?
                .bare_id()
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("chat id {chat_id} has no bare numeric id"),
                    )
                })?;
            let chats = match self
                .invoke_rpc(&tl::functions::messages::GetChats { id: vec![bare] })
                .await?
            {
                tl::enums::messages::Chats::Chats(c) => c.chats,
                tl::enums::messages::Chats::Slice(c) => c.chats,
            };
            self.cache_tl_peers(&[], &chats).await;
            return Ok(
                match chats
                    .iter()
                    .find_map(tl_chat_migration_pair)
                    .filter(|(old, _)| old == chat_id)
                    .map(|(_, new)| new)
                {
                    Some(new) => crate::backend::MigrationProbe::Found(new),
                    None => crate::backend::MigrationProbe::None,
                },
            );
        }
        if chat_id.is_supergroup_or_channel() {
            // Only probe peers already cached in the session: a dialog scan per probe is too costly.
            let peer_id = canonical_id_to_grammers_peer_id(chat_id)?;
            let Some(peer_ref) = self
                .session
                .peer_ref(peer_id)
                .await
                .map_err(|e| map_session_err("peer_ref", e))?
            else {
                return Ok(crate::backend::MigrationProbe::Uncached);
            };
            let tl::enums::InputPeer::Channel(ch) = tl::enums::InputPeer::from(peer_ref) else {
                return Ok(crate::backend::MigrationProbe::None);
            };
            let full = self
                .invoke_rpc(&tl::functions::channels::GetFullChannel {
                    channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                        channel_id: ch.channel_id,
                        access_hash: ch.access_hash,
                    }),
                })
                .await?;
            let tl::enums::messages::ChatFull::Full(full) = full;
            self.cache_tl_peers(&full.users, &full.chats).await;
            if let tl::enums::ChatFull::ChannelFull(cf) = full.full_chat
                && let Some(old_id) = cf.migrated_from_chat_id
            {
                let old = CanonicalChatId::from_parts(PeerKind::BasicGroup, old_id)?;
                return Ok(crate::backend::MigrationProbe::Found(old));
            }
            return Ok(crate::backend::MigrationProbe::None);
        }
        Ok(crate::backend::MigrationProbe::None)
    }

    async fn self_user_id(&self) -> Result<Option<CanonicalChatId>, SecurityError> {
        if let Ok(guard) = self.cached_self_user_id.lock()
            && let Some(ref cached) = *guard
        {
            return Ok(Some(cached.clone()));
        }
        if let Ok(Some(PeerInfo::User { id, .. })) = self.session.peer(PeerId::self_user()).await
            && let Ok(canonical) = CanonicalChatId::from_parts(PeerKind::User, id)
        {
            self.cache_self_user_id(&canonical);
            return Ok(Some(canonical));
        }
        let authorized = self
            .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.is_authorized())
            .await?;
        if !authorized {
            return Ok(None);
        }
        let me = self
            .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.get_me())
            .await?;
        let user_id = grammers_peer_to_canonical_id(me.id(), Some(PeerKind::User)).ok();
        if let Some(ref id) = user_id {
            self.cache_self_user_id(id);
        }
        Ok(user_id)
    }

    async fn check_chat_invite(
        &self,
        hash_or_url: &str,
    ) -> Result<Option<CanonicalChatId>, SecurityError> {
        let Some(hash) = extract_invite_hash(hash_or_url) else {
            return Ok(None);
        };
        let invite = self
            .invoke_rpc(&tl::functions::messages::CheckChatInvite { hash })
            .await?;
        Ok(chat_invite_to_canonical(&invite).map(|(id, _)| id))
    }

    async fn get_updates(
        &self,
        limit: usize,
        offset: Option<i64>,
    ) -> Result<Vec<UpdateEvent>, SecurityError> {
        let validated_offset = validate_updates_offset(offset)?;
        let mut state = self
            .session
            .updates_state()
            .await
            .map_err(|e| map_session_err("updates_state", e))?;
        if state.pts == 0 || state.date == 0 {
            state = self.refresh_update_state().await?;
        }
        let pts = validated_offset.unwrap_or(state.pts.max(1));
        let bounded_limit = i32::try_from(limit.min(100)).unwrap_or(100);
        let diff = self
            .invoke_rpc(&tl::functions::updates::GetDifference {
                pts,
                pts_limit: Some(bounded_limit),
                pts_total_limit: Some(bounded_limit),
                date: state.date.max(1),
                qts: state.qts,
                qts_limit: None,
            })
            .await?;

        let mut out = Vec::new();
        let channels = state.channels;
        match diff {
            tl::enums::updates::Difference::Empty(_) => {}
            tl::enums::updates::Difference::Difference(d) => {
                out.extend(d.new_messages.iter().map(convert_update_message));
                out.extend(extract_other_update_events(&d.other_updates));
                let tl::enums::updates::State::State(next_st) = d.state;
                if should_persist_update_state(offset, next_st.pts, state.pts) {
                    self.session
                        .set_update_state(UpdateState::All(UpdatesState {
                            pts: next_st.pts,
                            qts: next_st.qts,
                            date: next_st.date,
                            seq: next_st.seq,
                            channels,
                        }))
                        .await
                        .map_err(|e| map_session_err("set_update_state", e))?;
                }
            }
            tl::enums::updates::Difference::Slice(d) => {
                out.extend(d.new_messages.iter().map(convert_update_message));
                out.extend(extract_other_update_events(&d.other_updates));
                let tl::enums::updates::State::State(next_st) = d.intermediate_state;
                if should_persist_update_state(offset, next_st.pts, state.pts) {
                    self.session
                        .set_update_state(UpdateState::All(UpdatesState {
                            pts: next_st.pts,
                            qts: next_st.qts,
                            date: next_st.date,
                            seq: next_st.seq,
                            channels,
                        }))
                        .await
                        .map_err(|e| map_session_err("set_update_state", e))?;
                }
            }
            tl::enums::updates::Difference::TooLong(t) => {
                if should_refresh_update_state_on_too_long(offset) {
                    let _ = self.refresh_update_state().await?;
                }
                out.push(UpdateEvent {
                    update_id: i64::from(t.pts),
                    kind: "too_long".to_string(),
                    chat_id: None,
                    message_id: None,
                    sender_id: None,
                    forward_from_id: None,
                    reply_to_peer_id: None,
                    reply_from_id: None,
                    embedded_peer_ids: Vec::new(),
                    text: None,
                    timestamp_ts: 0,
                });
            }
        }
        Ok(out)
    }

    async fn get_sessions(&self) -> Result<Vec<AccountSession>, SecurityError> {
        let resp = self
            .invoke_rpc(&tl::functions::account::GetAuthorizations {})
            .await?;
        let tl::enums::account::Authorizations::Authorizations(auths) = resp;
        Ok(auths
            .authorizations
            .into_iter()
            .map(|a| match a {
                tl::enums::Authorization::Authorization(auth) => AccountSession {
                    hash: auth.hash,
                    device_model: auth.device_model,
                    platform: auth.platform,
                    system_version: auth.system_version,
                    app_name: auth.app_name,
                    app_version: auth.app_version,
                    date_created: i64::from(auth.date_created),
                    date_active: i64::from(auth.date_active),
                    ip: auth.ip,
                    country: auth.country,
                    current: auth.current,
                },
            })
            .collect())
    }

    async fn terminate_session(&self, session_hash: i64) -> Result<bool, SecurityError> {
        self.invoke_rpc(&tl::functions::account::ResetAuthorization { hash: session_hash })
            .await
    }

    async fn resolve_username(&self, username: &str) -> Result<ResolvedPeer, SecurityError> {
        let normalized = username.trim().trim_start_matches('@');
        let peer = self
            .invoke_with_timeout(
                DEFAULT_RPC_TIMEOUT,
                self.client.resolve_username(normalized),
            )
            .await?
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::DestinationMissing,
                    format!("username @{normalized} could not be resolved"),
                )
            })?;
        peer_to_resolved_with_expected(&peer, Some(normalized))
    }

    async fn resolve_peer(&self, peer: &PeerRef) -> Result<ResolvedPeer, SecurityError> {
        match peer {
            PeerRef::Username(u) => self.resolve_username(u).await,
            PeerRef::Me => {
                let me = self
                    .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.get_me())
                    .await?;
                Ok(user_to_resolved_me(&me))
            }
            PeerRef::Id(id) => {
                if id.is_me() {
                    let me = self
                        .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.get_me())
                        .await?;
                    return Ok(user_to_resolved_me(&me));
                }
                let peer_ref = self.resolve_peer_ref(id).await?;
                let resolved = self
                    .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.resolve_peer(peer_ref))
                    .await?;
                peer_to_resolved(&resolved)
            }
        }
    }

    async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
        let mut iter = self.client.iter_dialogs();
        let mut out = Vec::new();
        while out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(d) => out.push(convert_dialog(&d)?),
                None => break,
            }
        }
        Ok(out)
    }

    async fn search_dialogs(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Dialog>, SecurityError> {
        let trimmed = query.trim();
        let q = trimmed.to_lowercase();
        let scan_limit = limit
            .saturating_mul(10)
            .clamp(SEARCH_DIALOG_SCAN_MIN, SEARCH_DIALOG_SCAN_MAX);
        let mut iter = self.client.iter_dialogs();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut scanned = 0usize;
        while scanned < scan_limit && out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(d) => {
                    scanned += 1;
                    let mapped = convert_dialog(&d)?;
                    let matched = q.is_empty()
                        || mapped.title.to_lowercase().contains(&q)
                        || mapped
                            .username
                            .as_deref()
                            .is_some_and(|u| u.to_lowercase().contains(&q))
                        || mapped.chat_id.as_str().contains(&q);
                    if matched && seen.insert(mapped.chat_id.clone()) {
                        out.push(mapped);
                    }
                }
                None => break,
            }
        }

        if !q.is_empty() && out.len() < limit {
            let remaining = i32::try_from((limit - out.len()).min(100)).unwrap_or(100);
            let res = self
                .invoke_rpc(&tl::functions::contacts::Search {
                    broadcasts: false,
                    bots: false,
                    q: trimmed.to_string(),
                    limit: remaining,
                })
                .await;
            match res {
                Ok(tl::enums::contacts::Found::Found(found)) => {
                    let peers_to_cache = collect_peer_infos(&found.users, &found.chats);
                    if !peers_to_cache.is_empty() {
                        let _ = self.session.cache_peers(peers_to_cache).await;
                    }
                    let users: HashMap<i64, &tl::types::User> = found
                        .users
                        .iter()
                        .filter_map(|u| match u {
                            tl::enums::User::User(user) => Some((user.id, user)),
                            tl::enums::User::Empty(_) => None,
                        })
                        .collect();
                    let mut basic_chats: HashMap<i64, &tl::types::Chat> = HashMap::new();
                    let mut channels: HashMap<i64, &tl::types::Channel> = HashMap::new();
                    for chat in &found.chats {
                        match chat {
                            tl::enums::Chat::Chat(c) => {
                                basic_chats.insert(c.id, c);
                            }
                            tl::enums::Chat::Channel(ch) => {
                                channels.insert(ch.id, ch);
                            }
                            _ => {}
                        }
                    }
                    for peer in found.my_results.iter().chain(found.results.iter()) {
                        if out.len() >= limit {
                            break;
                        }
                        if let Some(dialog) =
                            found_peer_to_dialog(peer, &users, &basic_chats, &channels)
                            && seen.insert(dialog.chat_id.clone())
                        {
                            out.push(dialog);
                        }
                    }
                }
                Err(err)
                    if err.reason == SecurityReason::UpstreamError
                        && err.message.contains("QUERY_TOO_SHORT") => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    async fn get_chat_info(&self, chat_id: &CanonicalChatId) -> Result<ChatInfo, SecurityError> {
        if chat_id.is_me() {
            let me = self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.get_me())
                .await?;
            if let Ok(uid) = grammers_peer_to_canonical_id(me.id(), Some(PeerKind::User)) {
                self.cache_self_user_id(&uid);
            }
            let description = match self
                .invoke_rpc(&tl::functions::users::GetFullUser {
                    id: tl::enums::InputUser::UserSelf,
                })
                .await
            {
                Ok(tl::enums::users::UserFull::Full(full)) => {
                    self.cache_tl_peers(&full.users, &full.chats).await;
                    match full.full_user {
                        tl::enums::UserFull::Full(uf) => uf.about.filter(|s| !s.is_empty()),
                    }
                }
                Err(_) => None,
            };
            return Ok(chat_info_from_me_user(&me, description));
        }
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let peer = self
            .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.resolve_peer(peer_ref))
            .await?;
        let kind = peer_kind_from_grammers(&peer);
        let title = peer.name().unwrap_or_default().to_string();
        let username = primary_peer_username(&peer);
        let (is_verified, is_scam) = match &peer {
            Peer::User(u) => (u.verified(), u.scam()),
            Peer::Channel(c) => (c.raw.verified, c.raw.scam),
            Peer::Group(g) => match &g.raw {
                tl::enums::Chat::Channel(c) => (c.verified, c.scam),
                _ => (false, false),
            },
            Peer::Community(_) => (false, false),
        };
        let (description, member_count) = match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::Channel(ch) => {
                let full = self
                    .invoke_rpc(&tl::functions::channels::GetFullChannel {
                        channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                            channel_id: ch.channel_id,
                            access_hash: ch.access_hash,
                        }),
                    })
                    .await
                    .ok();
                match full {
                    Some(tl::enums::messages::ChatFull::Full(f)) => {
                        self.cache_tl_peers(&f.users, &f.chats).await;
                        match f.full_chat {
                            tl::enums::ChatFull::ChannelFull(cf) => (
                                (!cf.about.is_empty()).then_some(cf.about),
                                cf.participants_count.and_then(|c| u64::try_from(c).ok()),
                            ),
                            _ => (None, None),
                        }
                    }
                    None => (None, None),
                }
            }
            tl::enums::InputPeer::Chat(c) => {
                let full = self
                    .invoke_rpc(&tl::functions::messages::GetFullChat { chat_id: c.chat_id })
                    .await
                    .ok();
                match full {
                    Some(tl::enums::messages::ChatFull::Full(f)) => {
                        self.cache_tl_peers(&f.users, &f.chats).await;
                        match f.full_chat {
                            tl::enums::ChatFull::Full(cf) => {
                                let count = match cf.participants {
                                    tl::enums::ChatParticipants::Participants(p) => {
                                        Some(p.participants.len() as u64)
                                    }
                                    _ => None,
                                };
                                ((!cf.about.is_empty()).then_some(cf.about), count)
                            }
                            _ => (None, None),
                        }
                    }
                    None => (None, None),
                }
            }
            _ => (None, None),
        };

        Ok(ChatInfo {
            chat_id: chat_id.clone(),
            kind,
            title,
            username,
            description,
            member_count,
            is_verified,
            is_scam,
        })
    }

    async fn get_chat_members(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ChatMember>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let mut iter = self.client.iter_participants(peer_ref);
        let mut out = Vec::new();
        while out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(p) => {
                    let uid = grammers_peer_to_canonical_id(p.user.id(), Some(PeerKind::User))?;
                    let role = match p.role {
                        grammers_client::peer::Role::Creator(_) => "creator",
                        grammers_client::peer::Role::Admin(_) => "admin",
                        grammers_client::peer::Role::Banned(ref b) => {
                            if b.restrictions().raw.view_messages {
                                "banned"
                            } else {
                                "restricted"
                            }
                        }
                        grammers_client::peer::Role::Left(_) => "left",
                        _ => "member",
                    }
                    .to_string();
                    out.push(ChatMember {
                        user_id: uid,
                        username: primary_user_username(&p.user),
                        display_name: p.user.full_name(),
                        role,
                    });
                }
                None => break,
            }
        }
        Ok(out)
    }

    async fn get_contacts(&self) -> Result<Vec<ContactEntry>, SecurityError> {
        let res = self
            .invoke_rpc(&tl::functions::contacts::GetContacts { hash: 0 })
            .await?;
        match res {
            tl::enums::contacts::Contacts::NotModified => Ok(Vec::new()),
            tl::enums::contacts::Contacts::Contacts(c) => {
                self.cache_tl_peers(&c.users, &[]).await;
                let mut out = Vec::new();
                for u in c.users {
                    if let tl::enums::User::User(user) = u {
                        let username = primary_active_tl_username(
                            user.username.as_deref(),
                            user.usernames.as_deref(),
                        );
                        out.push(ContactEntry {
                            user_id: CanonicalChatId::from_parts(PeerKind::User, user.id)?,
                            first_name: user.first_name.unwrap_or_default(),
                            last_name: user.last_name,
                            username,
                            phone: user.phone.as_deref().map(mask_phone),
                            mutual: user.mutual_contact,
                        });
                    }
                }
                Ok(out)
            }
        }
    }

    async fn get_user(&self, peer: &CanonicalChatId) -> Result<UserProfile, SecurityError> {
        let peer_ref = self.resolve_peer_ref(peer).await?;
        let input_user = match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::PeerSelf => tl::enums::InputUser::UserSelf,
            tl::enums::InputPeer::User(u) => tl::enums::InputUser::User(tl::types::InputUser {
                user_id: u.user_id,
                access_hash: u.access_hash,
            }),
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("peer {peer} is not a user"),
                ));
            }
        };
        let tl::enums::users::UserFull::Full(full) = self
            .invoke_rpc(&tl::functions::users::GetFullUser {
                id: input_user.clone(),
            })
            .await?;
        self.cache_tl_peers(&full.users, &full.chats).await;
        let bio = match &full.full_user {
            tl::enums::UserFull::Full(uf) => uf.about.clone(),
        };
        for u in &full.users {
            if let tl::enums::User::User(user) = u {
                let matches_target = match &input_user {
                    tl::enums::InputUser::UserSelf => user.is_self,
                    tl::enums::InputUser::User(target) => user.id == target.user_id,
                    _ => false,
                };
                if matches_target {
                    return convert_tl_user_to_profile(user, bio);
                }
            }
        }
        Err(SecurityError::new(
            SecurityReason::DestinationMissing,
            format!("user {peer} not found"),
        ))
    }

    async fn manage_contact(&self, action: ContactAction) -> Result<ContactEntry, SecurityError> {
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
                let peer_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = match tl::enums::InputPeer::from(peer_ref) {
                    tl::enums::InputPeer::User(u) => {
                        tl::enums::InputUser::User(tl::types::InputUser {
                            user_id: u.user_id,
                            access_hash: u.access_hash,
                        })
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("peer {user_id} is not a user"),
                        ));
                    }
                };
                self.invoke_rpc(&tl::functions::contacts::AddContact {
                    add_phone_privacy_exception: false,
                    id: input_user,
                    first_name: first_name.clone(),
                    last_name: last_name.clone().unwrap_or_default(),
                    phone: phone.clone().unwrap_or_default(),
                    note: None,
                })
                .await?;
                Ok(ContactEntry {
                    user_id,
                    first_name,
                    last_name,
                    username: None,
                    phone: phone.as_deref().map(mask_phone),
                    mutual: false,
                })
            }
            ContactAction::Remove { user_id } => {
                let peer_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = match tl::enums::InputPeer::from(peer_ref) {
                    tl::enums::InputPeer::User(u) => {
                        tl::enums::InputUser::User(tl::types::InputUser {
                            user_id: u.user_id,
                            access_hash: u.access_hash,
                        })
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("peer {user_id} is not a user"),
                        ));
                    }
                };
                self.invoke_rpc(&tl::functions::contacts::DeleteContacts {
                    id: vec![input_user],
                })
                .await?;
                Ok(ContactEntry {
                    user_id,
                    first_name: String::new(),
                    last_name: None,
                    username: None,
                    phone: None,
                    mutual: false,
                })
            }
            ContactAction::Block { user_id } => {
                let peer_ref = self.resolve_peer_ref(&user_id).await?;
                self.invoke_rpc(&tl::functions::contacts::Block {
                    my_stories_from: false,
                    id: peer_ref.into(),
                })
                .await?;
                Ok(ContactEntry {
                    user_id,
                    first_name: String::new(),
                    last_name: None,
                    username: None,
                    phone: None,
                    mutual: false,
                })
            }
            ContactAction::Unblock { user_id } => {
                let peer_ref = self.resolve_peer_ref(&user_id).await?;
                self.invoke_rpc(&tl::functions::contacts::Unblock {
                    my_stories_from: false,
                    id: peer_ref.into(),
                })
                .await?;
                Ok(ContactEntry {
                    user_id,
                    first_name: String::new(),
                    last_name: None,
                    username: None,
                    phone: None,
                    mutual: false,
                })
            }
        }
    }

    async fn read_messages(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
        offset_id: Option<i64>,
    ) -> Result<Vec<Message>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let mut iter = self.client.iter_messages(peer_ref).limit(limit);
        if let Some(off) = offset_id {
            let off_i32 = i32::try_from(off).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("offset_id out of range: {off}"),
                )
            })?;
            iter = iter.offset_id(off_i32);
        }
        let mut out = Vec::new();
        while out.len() < limit {
            match self
                .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                .await?
            {
                Some(m) => out.push(convert_message(&m, chat_id)),
                None => break,
            }
        }
        Ok(out)
    }

    async fn search_messages(
        &self,
        chat_id: Option<&CanonicalChatId>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Message>, SecurityError> {
        let mut out = Vec::new();
        match chat_id {
            Some(cid) => {
                let peer_ref = self.resolve_peer_ref(cid).await?;
                let mut iter = self
                    .client
                    .search_messages(peer_ref)
                    .query(query)
                    .limit(limit);
                while out.len() < limit {
                    match self
                        .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                        .await?
                    {
                        Some(m) => out.push(convert_message(&m, cid)),
                        None => break,
                    }
                }
            }
            None => {
                let mut iter = self.client.search_all_messages().query(query).limit(limit);
                while out.len() < limit {
                    match self
                        .invoke_with_timeout(DEFAULT_RPC_TIMEOUT, iter.next())
                        .await?
                    {
                        Some(m) => {
                            let fallback = grammers_peer_to_canonical_id(m.peer_id(), None)?;
                            out.push(convert_message(&m, &fallback));
                        }
                        None => break,
                    }
                }
            }
        }
        Ok(out)
    }

    async fn get_message_meta(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Message, SecurityError> {
        let (_, msg) = self.fetch_single_message(chat_id, message_id).await?;
        Ok(convert_message(&msg, chat_id))
    }

    async fn get_messages_by_id(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<Message>, SecurityError> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let peer_ref = self.resolve_concrete_peer_ref(chat_id).await?;
        let ids_i32: Vec<i32> = message_ids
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

        let mut out = Vec::with_capacity(ids_i32.len());
        for chunk in ids_i32.chunks(BATCH_GET_MESSAGES_CHUNK) {
            let msgs = self
                .invoke_with_timeout(
                    DEFAULT_RPC_TIMEOUT,
                    self.client.get_messages_by_id(peer_ref, chunk),
                )
                .await?;
            for msg in msgs.into_iter().flatten() {
                if self
                    .message_peer_matches_chat(msg.peer_id(), chat_id)
                    .await?
                {
                    out.push(convert_message(&msg, chat_id));
                }
            }
        }
        Ok(out)
    }

    async fn download_media_bytes(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        let (_, msg) = self.fetch_single_message(chat_id, message_id).await?;
        let media = msg.media().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} in {chat_id} has no media attachment"),
            )
        })?;
        let meta = convert_media_meta(&media);
        let declared = meta
            .size_bytes
            .map(|s| usize::try_from(s).unwrap_or(usize::MAX));
        enforce_media_byte_cap(declared, 0, max_bytes)?;

        let mut download = self.client.iter_download(&media);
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
                    "Telegram media download timed out after {}s",
                    MEDIA_TRANSFER_TIMEOUT.as_secs()
                ),
            )
        })??;

        Ok(DownloadedMedia {
            bytes: buf,
            mime_type: meta
                .mime_type
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            file_name: meta.file_name,
        })
    }

    async fn download_media(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        let (_, msg) = self.fetch_single_message(chat_id, message_id).await?;
        let media = msg.media().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} in {chat_id} has no media attachment"),
            )
        })?;
        let meta = convert_media_meta(&media);
        let declared = meta
            .size_bytes
            .map(|s| usize::try_from(s).unwrap_or(usize::MAX));
        enforce_media_byte_cap(declared, 0, self.media_max_bytes)?;

        self.download_to_path_atomic(&media, dest_path, "Telegram media download")
            .await
    }

    async fn get_web_preview(&self, url: &str) -> Result<WebPreview, SecurityError> {
        let tl::enums::messages::WebPagePreview::Preview(wp) = self
            .invoke_rpc(&tl::functions::messages::GetWebPagePreview {
                message: url.to_string(),
                entities: None,
            })
            .await?;
        match wp.media {
            tl::enums::MessageMedia::WebPage(mp) => match mp.webpage {
                tl::enums::WebPage::Page(p) => Ok(WebPreview {
                    url: p.url,
                    display_url: Some(p.display_url),
                    site_name: p.site_name,
                    title: p.title,
                    description: p.description,
                }),
                _ => Ok(WebPreview {
                    url: url.to_string(),
                    display_url: None,
                    site_name: None,
                    title: None,
                    description: None,
                }),
            },
            _ => Ok(WebPreview {
                url: url.to_string(),
                display_url: None,
                site_name: None,
                title: None,
                description: None,
            }),
        }
    }

    async fn send_message(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = crate::backend::grammers_parity_write::build_reply_to(reply_to_message_id)?;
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
                schedule_date: None,
                schedule_repeat_period: None,
                send_as: None,
                quick_reply_shortcut: None,
                effect: None,
                allow_paid_stars: None,
                suggested_post: None,
                rich_message: None,
            })
            .await?;
        self.extract_single_sent_message_id(&updates, random_id, chat_id)
            .await
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "could not extract message id from SendMessage updates",
                )
            })
    }

    async fn send_media(
        &self,
        chat_id: &CanonicalChatId,
        file_path: &Path,
        caption: Option<&str>,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = crate::backend::grammers_parity_write::build_reply_to(reply_to_message_id)?;
        let uploaded = self.upload_file_with_timeout(file_path).await?;
        let input_media = crate::backend::grammers_parity_write::build_single_input_media(
            uploaded,
            file_path,
            crate::types_parity_write::SendMediaMode::Auto,
            None,
        );
        let tl_ents = entities_to_tl(entities);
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
                message: caption.unwrap_or_default().to_string(),
                random_id,
                reply_markup: None,
                entities: (!tl_ents.is_empty()).then_some(tl_ents),
                schedule_date: None,
                schedule_repeat_period: None,
                send_as: None,
                quick_reply_shortcut: None,
                effect: None,
                allow_paid_stars: None,
                suggested_post: None,
            })
            .await?;
        self.extract_single_sent_message_id(&updates, random_id, chat_id)
            .await
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "could not extract message id from SendMedia updates",
                )
            })
    }

    async fn send_structured(
        &self,
        chat_id: &CanonicalChatId,
        payload: &StructuredMessage,
    ) -> Result<i64, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let input_media = match payload {
            StructuredMessage::Poll {
                question,
                options,
                multiple_choice,
                quiz,
                public_voters,
                correct_option_index,
            } => {
                let answers: Vec<tl::enums::PollAnswer> = options
                    .iter()
                    .enumerate()
                    .map(|(idx, text)| {
                        tl::enums::PollAnswer::Answer(tl::types::PollAnswer {
                            text: tl::enums::TextWithEntities::Entities(
                                tl::types::TextWithEntities {
                                    text: text.clone(),
                                    entities: Vec::new(),
                                },
                            ),
                            option: vec![idx as u8],
                            media: None,
                            added_by: None,
                            date: None,
                        })
                    })
                    .collect();
                let correct_answers = if *quiz {
                    let idx = correct_option_index.unwrap_or(0);
                    let idx_i32 = i32::try_from(idx).map_err(|_| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "correct_option_index out of range",
                        )
                    })?;
                    if idx >= options.len() {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!(
                                "correct_option_index {idx} out of range for {} options",
                                options.len()
                            ),
                        ));
                    }
                    Some(vec![idx_i32])
                } else {
                    if correct_option_index.is_some() {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "correct_option_index is only valid when quiz is true",
                        ));
                    }
                    None
                };
                tl::enums::InputMedia::Poll(Box::new(tl::types::InputMediaPoll {
                    poll: tl::enums::Poll::Poll(tl::types::Poll {
                        id: 0,
                        closed: false,
                        public_voters: *public_voters,
                        multiple_choice: *multiple_choice,
                        quiz: *quiz,
                        open_answers: false,
                        revoting_disabled: false,
                        shuffle_answers: false,
                        hide_results_until_close: false,
                        creator: false,
                        subscribers_only: false,
                        question: tl::enums::TextWithEntities::Entities(
                            tl::types::TextWithEntities {
                                text: question.clone(),
                                entities: Vec::new(),
                            },
                        ),
                        answers,
                        close_period: None,
                        close_date: None,
                        countries_iso2: None,
                        hash: 0,
                    }),
                    correct_answers,
                    attached_media: None,
                    solution: None,
                    solution_entities: None,
                    solution_media: None,
                }))
            }
            StructuredMessage::Dice { emoticon } => {
                tl::enums::InputMedia::Dice(tl::types::InputMediaDice {
                    emoticon: emoticon.clone(),
                })
            }
            StructuredMessage::Location {
                latitude,
                longitude,
            } => tl::enums::InputMedia::GeoPoint(tl::types::InputMediaGeoPoint {
                geo_point: tl::enums::InputGeoPoint::Point(tl::types::InputGeoPoint {
                    lat: *latitude,
                    long: *longitude,
                    accuracy_radius: None,
                }),
            }),
            StructuredMessage::Contact {
                phone_number,
                first_name,
                last_name,
            } => tl::enums::InputMedia::Contact(tl::types::InputMediaContact {
                phone_number: phone_number.clone(),
                first_name: first_name.clone(),
                last_name: last_name.clone().unwrap_or_default(),
                vcard: String::new(),
            }),
            StructuredMessage::Venue {
                latitude,
                longitude,
                title,
                address,
                provider,
                venue_id,
            } => tl::enums::InputMedia::Venue(tl::types::InputMediaVenue {
                geo_point: tl::enums::InputGeoPoint::Point(tl::types::InputGeoPoint {
                    lat: *latitude,
                    long: *longitude,
                    accuracy_radius: None,
                }),
                title: title.clone(),
                address: address.clone(),
                provider: provider.clone().unwrap_or_default(),
                venue_id: venue_id.clone().unwrap_or_default(),
                venue_type: String::new(),
            }),
        };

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
                reply_to: None,
                media: input_media,
                message: String::new(),
                random_id,
                reply_markup: None,
                entities: None,
                schedule_date: None,
                schedule_repeat_period: None,
                send_as: None,
                quick_reply_shortcut: None,
                effect: None,
                allow_paid_stars: None,
                suggested_post: None,
            })
            .await?;
        self.extract_single_sent_message_id(&updates, random_id, chat_id)
            .await
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "could not extract message id from SendMedia updates",
                )
            })
    }

    async fn edit_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        text: &str,
        entities: &[MessageEntity],
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id_i32 = i32::try_from(message_id).map_err(|_| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message_id out of range: {message_id}"),
            )
        })?;
        let input = InputMessage::new()
            .text(text)
            .fmt_entities(entities_to_tl(entities));
        self.invoke_with_timeout(
            DEFAULT_RPC_TIMEOUT,
            self.client.edit_message(peer_ref, msg_id_i32, input),
        )
        .await
    }

    async fn forward_messages(
        &self,
        from_chat_id: &CanonicalChatId,
        to_chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<Vec<i64>, SecurityError> {
        let from_ref = self.resolve_peer_ref(from_chat_id).await?;
        let to_ref = self.resolve_peer_ref(to_chat_id).await?;
        let ids_i32: Vec<i32> = message_ids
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
        let forwarded = self
            .invoke_with_timeout(
                DEFAULT_RPC_TIMEOUT,
                self.client.forward_messages(to_ref, &ids_i32, from_ref),
            )
            .await?;
        Ok(forwarded
            .into_iter()
            .flatten()
            .map(|m| i64::from(m.id()))
            .collect())
    }

    async fn send_typing(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatActionKind,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let sender: ActionSender = self.client.action(peer_ref);
        let tl_action = match action {
            ChatActionKind::Typing => tl::enums::SendMessageAction::SendMessageTypingAction,
            ChatActionKind::UploadPhoto => {
                tl::enums::SendMessageAction::SendMessageUploadPhotoAction(
                    tl::types::SendMessageUploadPhotoAction { progress: 0 },
                )
            }
            ChatActionKind::UploadDocument => {
                tl::enums::SendMessageAction::SendMessageUploadDocumentAction(
                    tl::types::SendMessageUploadDocumentAction { progress: 0 },
                )
            }
            ChatActionKind::RecordVoice => {
                tl::enums::SendMessageAction::SendMessageRecordAudioAction
            }
            ChatActionKind::UploadVideo => {
                tl::enums::SendMessageAction::SendMessageUploadVideoAction(
                    tl::types::SendMessageUploadVideoAction { progress: 0 },
                )
            }
            ChatActionKind::Cancel => tl::enums::SendMessageAction::SendMessageCancelAction,
        };
        self.invoke_with_timeout(DEFAULT_RPC_TIMEOUT, sender.oneshot(tl_action))
            .await
    }

    async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError> {
        let res = self
            .invoke_rpc(&tl::functions::messages::GetAllDrafts {})
            .await?;
        let updates_slice: &[tl::enums::Update] = match &res {
            tl::enums::Updates::Updates(u) => &u.updates,
            tl::enums::Updates::Combined(u) => &u.updates,
            tl::enums::Updates::UpdateShort(u) => std::slice::from_ref(&u.update),
            _ => return Ok(Vec::new()),
        };
        let mut out = Vec::new();
        for up in updates_slice {
            if let tl::enums::Update::DraftMessage(d) = up
                && let Some(cid) = tl_peer_to_canonical(&d.peer)
                && let tl::enums::DraftMessage::Message(dm) = &d.draft
            {
                let reply_to_message_id = dm.reply_to.as_ref().and_then(|rt| match rt {
                    tl::enums::InputReplyTo::Message(m) => Some(i64::from(m.reply_to_msg_id)),
                    _ => None,
                });
                out.push(DraftMessage {
                    chat_id: cid,
                    text: dm.message.clone(),
                    reply_to_message_id,
                    date_ts: i64::from(dm.date),
                });
            }
        }
        Ok(out)
    }

    async fn save_draft(
        &self,
        chat_id: &CanonicalChatId,
        text: &str,
        entities: &[MessageEntity],
        reply_to_message_id: Option<i64>,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = validate_reply_to_message_id(reply_to_message_id)?.map(|reply_to_msg_id| {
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
        });
        let tl_ents = entities_to_tl(entities);
        self.invoke_rpc(&tl::functions::messages::SaveDraft {
            no_webpage: false,
            invert_media: false,
            reply_to,
            peer: peer_ref.into(),
            message: text.to_string(),
            entities: (!tl_ents.is_empty()).then_some(tl_ents),
            media: None,
            effect: None,
            suggested_post: None,
            rich_message: None,
        })
        .await?;
        Ok(())
    }

    async fn clear_drafts(&self, chat_id: Option<&CanonicalChatId>) -> Result<(), SecurityError> {
        match chat_id {
            Some(cid) => self.save_draft(cid, "", &[], None).await,
            None => {
                self.invoke_rpc(&tl::functions::messages::ClearAllDrafts {})
                    .await?;
                Ok(())
            }
        }
    }

    async fn delete_messages(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
        revoke: bool,
    ) -> Result<usize, SecurityError> {
        let peer_ref = self.resolve_concrete_peer_ref(chat_id).await?;
        let ids_i32: Vec<i32> = message_ids
            .iter()
            .map(|id| {
                if *id <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message_id must be positive: {id}"),
                    ));
                }
                i32::try_from(*id).map_err(|_| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message_id out of range: {id}"),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ids_i32.is_empty() {
            return Ok(0);
        }

        if let tl::enums::InputPeer::Channel(ch) = tl::enums::InputPeer::from(peer_ref) {
            let tl::enums::messages::AffectedMessages::Messages(affected) = self
                .invoke_rpc(&tl::functions::channels::DeleteMessages {
                    channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                        channel_id: ch.channel_id,
                        access_hash: ch.access_hash,
                    }),
                    id: ids_i32,
                })
                .await?;
            return Ok(usize::try_from(affected.pts_count.max(0)).unwrap_or(0));
        }

        // Verify ownership in non-channel peers because MTProto messages.deleteMessages lacks a peer argument.
        let mut verified_ids = Vec::with_capacity(ids_i32.len());
        for chunk in ids_i32.chunks(BATCH_GET_MESSAGES_CHUNK) {
            let msgs = self
                .invoke_with_timeout(
                    DEFAULT_RPC_TIMEOUT,
                    self.client.get_messages_by_id(peer_ref, chunk),
                )
                .await?;
            for msg in msgs.into_iter().flatten() {
                if !self
                    .message_peer_matches_chat(msg.peer_id(), chat_id)
                    .await?
                {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("message {} not found in {chat_id}", msg.id()),
                    ));
                }
                verified_ids.push(msg.id());
            }
        }
        if verified_ids.is_empty() {
            return Ok(0);
        }
        let tl::enums::messages::AffectedMessages::Messages(affected) = self
            .invoke_rpc(&tl::functions::messages::DeleteMessages {
                revoke,
                id: verified_ids,
            })
            .await?;
        Ok(usize::try_from(affected.pts_count.max(0)).unwrap_or(0))
    }

    async fn send_reaction(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        emoji: Option<&str>,
        big: bool,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id_i32 = i32::try_from(message_id).map_err(|_| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message_id out of range: {message_id}"),
            )
        })?;
        let reactions = match emoji {
            Some(em) => {
                let mut r = InputReactions::emoticon(em.to_string());
                if big {
                    r = r.big();
                }
                r
            }
            None => InputReactions::remove(),
        };
        self.invoke_with_timeout(
            DEFAULT_RPC_TIMEOUT,
            self.client.send_reactions(peer_ref, msg_id_i32, reactions),
        )
        .await
    }

    async fn get_reaction_catalog(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<String>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let chat_reactions = match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::Channel(ch) => {
                let tl::enums::messages::ChatFull::Full(full) = self
                    .invoke_rpc(&tl::functions::channels::GetFullChannel {
                        channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                            channel_id: ch.channel_id,
                            access_hash: ch.access_hash,
                        }),
                    })
                    .await?;
                self.cache_tl_peers(&full.users, &full.chats).await;
                match full.full_chat {
                    tl::enums::ChatFull::ChannelFull(cf) => cf.available_reactions,
                    _ => None,
                }
            }
            tl::enums::InputPeer::Chat(c) => {
                let tl::enums::messages::ChatFull::Full(full) = self
                    .invoke_rpc(&tl::functions::messages::GetFullChat { chat_id: c.chat_id })
                    .await?;
                self.cache_tl_peers(&full.users, &full.chats).await;
                match full.full_chat {
                    tl::enums::ChatFull::Full(cf) => cf.available_reactions,
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(reactions) = resolve_chat_reactions(chat_reactions.as_ref()) {
            return Ok(reactions);
        }
        let res = self
            .invoke_rpc(&tl::functions::messages::GetAvailableReactions { hash: 0 })
            .await?;
        match res {
            tl::enums::messages::AvailableReactions::NotModified => Ok(Vec::new()),
            tl::enums::messages::AvailableReactions::Reactions(r) => Ok(r
                .reactions
                .into_iter()
                .map(|ar| match ar {
                    tl::enums::AvailableReaction::Reaction(item) => item.reaction,
                })
                .collect()),
        }
    }

    async fn get_poll(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<PollInfo, SecurityError> {
        let (_, msg) = self.fetch_single_message(chat_id, message_id).await?;
        match msg.media() {
            Some(Media::Poll(p)) => Ok(convert_poll(chat_id, message_id, &p.raw, &p.raw_results)),
            _ => Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("message {message_id} in {chat_id} is not a poll"),
            )),
        }
    }

    async fn poll_action(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        action: PollActionKind,
    ) -> Result<PollInfo, SecurityError> {
        let (peer_ref, msg) = self.fetch_single_message(chat_id, message_id).await?;
        let msg_id_i32 = i32::try_from(message_id)
            .map_err(|_| SecurityError::new(SecurityReason::InvalidInput, "message_id overflow"))?;
        let poll_media = match msg.media() {
            Some(Media::Poll(p)) => p,
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} in {chat_id} is not a poll"),
                ));
            }
        };

        match action {
            PollActionKind::Vote { option_indices } => {
                let mut opts = Vec::with_capacity(option_indices.len());
                for idx in option_indices {
                    let Some(tl::enums::PollAnswer::Answer(ans)) = poll_media.raw.answers.get(idx)
                    else {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            format!("poll option index out of range or unsupported: {idx}"),
                        ));
                    };
                    opts.push(ans.option.clone());
                }
                self.invoke_rpc(&tl::functions::messages::SendVote {
                    peer: peer_ref.into(),
                    msg_id: msg_id_i32,
                    options: opts,
                })
                .await?;
            }
            PollActionKind::Retract => {
                self.invoke_rpc(&tl::functions::messages::SendVote {
                    peer: peer_ref.into(),
                    msg_id: msg_id_i32,
                    options: Vec::new(),
                })
                .await?;
            }
            PollActionKind::Close => {
                let mut closed_poll = poll_media.raw.clone();
                closed_poll.closed = true;
                self.invoke_rpc(&tl::functions::messages::EditMessage {
                    no_webpage: false,
                    invert_media: false,
                    peer: peer_ref.into(),
                    id: msg_id_i32,
                    message: None,
                    media: Some(tl::enums::InputMedia::Poll(Box::new(
                        tl::types::InputMediaPoll {
                            poll: tl::enums::Poll::Poll(closed_poll),
                            correct_answers: None,
                            attached_media: None,
                            solution: None,
                            solution_entities: None,
                            solution_media: None,
                        },
                    ))),
                    reply_markup: None,
                    entities: None,
                    schedule_date: None,
                    schedule_repeat_period: None,
                    quick_reply_shortcut_id: None,
                    rich_message: None,
                })
                .await?;
            }
        }
        self.get_poll(chat_id, message_id).await
    }

    async fn inline_query(
        &self,
        bot: &CanonicalChatId,
        chat_id: Option<&CanonicalChatId>,
        query: &str,
        offset: Option<&str>,
    ) -> Result<InlineQueryResultSet, SecurityError> {
        let bot_ref = self.resolve_peer_ref(bot).await?;
        let input_bot = ref_to_input_user(bot_ref)?;
        let peer = match chat_id {
            Some(cid) => self.resolve_peer_ref(cid).await?.into(),
            None => tl::enums::InputPeer::Empty,
        };
        let tl::enums::messages::BotResults::Results(res) = self
            .invoke_rpc(&tl::functions::messages::GetInlineBotResults {
                bot: input_bot,
                peer,
                geo_point: None,
                query: query.to_string(),
                offset: offset.unwrap_or("").to_string(),
            })
            .await?;

        let results = res
            .results
            .into_iter()
            .take(50)
            .map(|item| match item {
                tl::enums::BotInlineResult::Result(r) => InlineResultItem {
                    id: r.id,
                    kind: r.r#type,
                    title: r.title,
                    description: r.description,
                    url: r.url,
                },
                tl::enums::BotInlineResult::BotInlineMediaResult(r) => InlineResultItem {
                    id: r.id,
                    kind: r.r#type,
                    title: r.title,
                    description: r.description,
                    url: None,
                },
            })
            .collect();

        Ok(InlineQueryResultSet {
            query_id: res.query_id,
            next_offset: res.next_offset.filter(|s| !s.is_empty()),
            results,
        })
    }

    async fn inline_query_send(
        &self,
        chat_id: &CanonicalChatId,
        query_id: i64,
        result_id: &str,
        reply_to_message_id: Option<i64>,
    ) -> Result<i64, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let reply_to = validate_reply_to_message_id(reply_to_message_id)?.map(|reply_to_msg_id| {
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
        });
        let random_id = rand_id();
        let updates = self
            .invoke_rpc(&tl::functions::messages::SendInlineBotResult {
                silent: false,
                background: false,
                clear_draft: false,
                hide_via: false,
                peer: peer_ref.into(),
                reply_to,
                random_id,
                query_id,
                id: result_id.to_string(),
                schedule_date: None,
                send_as: None,
                quick_reply_shortcut: None,
                allow_paid_stars: None,
            })
            .await?;
        self.extract_single_sent_message_id(&updates, random_id, chat_id)
            .await
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "could not extract message id from SendInlineBotResult",
                )
            })
    }

    async fn press_button(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        callback_data: Option<&[u8]>,
        button_text: Option<&str>,
    ) -> Result<ButtonPressOutcome, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id_i32 = i32::try_from(message_id)
            .map_err(|_| SecurityError::new(SecurityReason::InvalidInput, "message_id overflow"))?;
        let resolved_data = match (callback_data, button_text) {
            (Some(raw), _) => Some(raw.to_vec()),
            (None, Some(target)) => {
                let (_, msg) = self.fetch_single_message(chat_id, message_id).await?;
                let markup = match &msg.raw {
                    tl::enums::Message::Message(m) => m.reply_markup.as_ref(),
                    _ => None,
                };
                let bytes = find_callback_button_data(markup, target).ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!(
                            "callback button '{}' not found on message {message_id}",
                            target.trim()
                        ),
                    )
                })?;
                Some(bytes)
            }
            (None, None) => None,
        };
        let tl::enums::messages::BotCallbackAnswer::Answer(ans) = self
            .invoke_rpc(&tl::functions::messages::GetBotCallbackAnswer {
                game: false,
                peer: peer_ref.into(),
                msg_id: msg_id_i32,
                data: resolved_data,
                password: None,
            })
            .await?;
        Ok(ButtonPressOutcome {
            message: ans.message,
            alert: ans.alert,
            url: ans.url,
        })
    }

    async fn organize_chat(
        &self,
        chat_id: &CanonicalChatId,
        action: ChatOrganizeAction,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            ChatOrganizeAction::Archive | ChatOrganizeAction::Unarchive => {
                let folder_id = if matches!(action, ChatOrganizeAction::Archive) {
                    1
                } else {
                    0
                };
                self.invoke_rpc(&tl::functions::folders::EditPeerFolders {
                    folder_peers: vec![tl::enums::InputFolderPeer::Peer(
                        tl::types::InputFolderPeer {
                            peer: peer_ref.into(),
                            folder_id,
                        },
                    )],
                })
                .await?;
            }
            ChatOrganizeAction::Mute { until_ts } => {
                self.invoke_rpc(&tl::functions::account::UpdateNotifySettings {
                    peer: tl::enums::InputNotifyPeer::Peer(tl::types::InputNotifyPeer {
                        peer: peer_ref.into(),
                    }),
                    settings: tl::enums::InputPeerNotifySettings::Settings(
                        tl::types::InputPeerNotifySettings {
                            show_previews: None,
                            silent: Some(true),
                            mute_until: Some(until_ts.unwrap_or(i32::MAX)),
                            sound: None,
                            stories_muted: None,
                            stories_hide_sender: None,
                            stories_sound: None,
                        },
                    ),
                })
                .await?;
            }
            ChatOrganizeAction::Unmute => {
                self.invoke_rpc(&tl::functions::account::UpdateNotifySettings {
                    peer: tl::enums::InputNotifyPeer::Peer(tl::types::InputNotifyPeer {
                        peer: peer_ref.into(),
                    }),
                    settings: tl::enums::InputPeerNotifySettings::Settings(
                        tl::types::InputPeerNotifySettings {
                            show_previews: None,
                            silent: Some(false),
                            mute_until: Some(0),
                            sound: None,
                            stories_muted: None,
                            stories_hide_sender: None,
                            stories_sound: None,
                        },
                    ),
                })
                .await?;
            }
            ChatOrganizeAction::Pin | ChatOrganizeAction::Unpin => {
                self.invoke_rpc(&tl::functions::messages::ToggleDialogPin {
                    pinned: matches!(action, ChatOrganizeAction::Pin),
                    peer: tl::enums::InputDialogPeer::Peer(tl::types::InputDialogPeer {
                        peer: peer_ref.into(),
                    }),
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn mark_as_read(
        &self,
        chat_id: &CanonicalChatId,
        max_id: Option<i64>,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        if let Some(id) = max_id {
            let max_id_i32 = i32::try_from(id).map_err(|_| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("max_id out of range: {id}"),
                )
            })?;
            if peer_ref.id.kind() == SessionPeerKind::Channel {
                self.invoke_rpc(&tl::functions::channels::ReadHistory {
                    channel: peer_ref.into(),
                    max_id: max_id_i32,
                })
                .await?;
            } else {
                self.invoke_rpc(&tl::functions::messages::ReadHistory {
                    peer: peer_ref.into(),
                    max_id: max_id_i32,
                })
                .await?;
            }
            Ok(())
        } else {
            self.invoke_with_timeout(DEFAULT_RPC_TIMEOUT, self.client.mark_as_read(peer_ref))
                .await
        }
    }

    async fn pin_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        pin: bool,
        notify: bool,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let msg_id_i32 = i32::try_from(message_id)
            .map_err(|_| SecurityError::new(SecurityReason::InvalidInput, "message_id overflow"))?;
        self.invoke_rpc(&tl::functions::messages::UpdatePinnedMessage {
            silent: !notify,
            unpin: !pin,
            pm_oneside: false,
            peer: peer_ref.into(),
            id: msg_id_i32,
        })
        .await
        .map(drop)
    }

    async fn get_folders(&self) -> Result<Vec<ChatFolder>, SecurityError> {
        let tl::enums::messages::DialogFilters::Filters(res) = self
            .invoke_rpc(&tl::functions::messages::GetDialogFilters {})
            .await?;
        Ok(res
            .filters
            .into_iter()
            .filter_map(convert_dialog_filter)
            .collect())
    }

    async fn save_folder(&self, folder: &ChatFolder) -> Result<ChatFolder, SecurityError> {
        let tl::enums::messages::DialogFilters::Filters(existing_res) = self
            .invoke_rpc(&tl::functions::messages::GetDialogFilters {})
            .await?;
        let existing_filter = find_existing_standard_folder(existing_res.filters, folder.id)?;

        let mut include_peers = Vec::with_capacity(folder.include_peers.len());
        for cid in &folder.include_peers {
            include_peers.push(self.resolve_peer_ref(cid).await?.into());
        }
        let mut exclude_peers = Vec::with_capacity(folder.exclude_peers.len());
        for cid in &folder.exclude_peers {
            exclude_peers.push(self.resolve_peer_ref(cid).await?.into());
        }
        let title = resolve_saved_folder_title(
            existing_filter.as_ref().map(|prev| &prev.title),
            &folder.title,
        );
        let (
            exclude_muted,
            exclude_read,
            exclude_archived,
            title_noanimate,
            emoticon,
            color,
            pinned_peers,
        ) = match existing_filter {
            Some(prev) => (
                prev.exclude_muted,
                prev.exclude_read,
                prev.exclude_archived,
                prev.title_noanimate,
                prev.emoticon,
                prev.color,
                prev.pinned_peers,
            ),
            None => (false, false, false, false, None, None, Vec::new()),
        };
        let filter = tl::enums::DialogFilter::Filter(tl::types::DialogFilter {
            contacts: folder.contacts,
            non_contacts: folder.non_contacts,
            groups: folder.groups,
            broadcasts: folder.broadcasts,
            bots: folder.bots,
            exclude_muted,
            exclude_read,
            exclude_archived,
            title_noanimate,
            id: folder.id,
            title,
            emoticon,
            color,
            pinned_peers,
            include_peers,
            exclude_peers,
        });
        self.invoke_rpc(&tl::functions::messages::UpdateDialogFilter {
            id: folder.id,
            filter: Some(filter),
        })
        .await?;
        Ok(folder.clone())
    }

    async fn delete_folder(&self, folder_id: i32) -> Result<bool, SecurityError> {
        self.invoke_rpc(&tl::functions::messages::UpdateDialogFilter {
            id: folder_id,
            filter: None,
        })
        .await
    }

    async fn list_topics(
        &self,
        chat_id: &CanonicalChatId,
        limit: usize,
    ) -> Result<Vec<ForumTopic>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let tl::enums::messages::ForumTopics::Topics(res) = self
            .invoke_rpc(&tl::functions::messages::GetForumTopics {
                peer: peer_ref.into(),
                q: None,
                offset_date: 0,
                offset_id: 0,
                offset_topic: 0,
                limit: i32::try_from(limit.min(100)).unwrap_or(100),
            })
            .await?;
        self.cache_tl_peers(&res.users, &res.chats).await;
        Ok(res
            .topics
            .into_iter()
            .filter_map(convert_tl_forum_topic)
            .collect())
    }

    async fn manage_topic(
        &self,
        chat_id: &CanonicalChatId,
        action: TopicAction,
    ) -> Result<ForumTopic, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            TopicAction::Create { title } => {
                let random_id = rand_id();
                let updates = self
                    .invoke_rpc(&tl::functions::messages::CreateForumTopic {
                        title_missing: false,
                        peer: peer_ref.into(),
                        title: title.clone(),
                        icon_color: None,
                        icon_emoji_id: None,
                        random_id,
                        send_as: None,
                    })
                    .await?;
                self.cache_updates_peers(&updates).await;
                let id = self
                    .extract_single_sent_message_id(&updates, random_id, chat_id)
                    .await
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0);
                Ok(ForumTopic {
                    id,
                    title,
                    icon_emoji_id: None,
                    closed: false,
                    pinned: false,
                    unread_count: 0,
                    from_id: None,
                })
            }
            TopicAction::Rename { topic_id, title } => {
                let updates = self
                    .invoke_rpc(&tl::functions::messages::EditForumTopic {
                        peer: peer_ref.into(),
                        topic_id,
                        title: Some(title.clone()),
                        icon_emoji_id: None,
                        closed: None,
                        hidden: None,
                    })
                    .await?;
                self.cache_updates_peers(&updates).await;
                Ok(ForumTopic {
                    id: topic_id,
                    title,
                    icon_emoji_id: None,
                    closed: false,
                    pinned: false,
                    unread_count: 0,
                    from_id: None,
                })
            }
            TopicAction::Close { topic_id, closed } => {
                let updates = self
                    .invoke_rpc(&tl::functions::messages::EditForumTopic {
                        peer: peer_ref.into(),
                        topic_id,
                        title: None,
                        icon_emoji_id: None,
                        closed: Some(closed),
                        hidden: None,
                    })
                    .await?;
                self.cache_updates_peers(&updates).await;
                Ok(ForumTopic {
                    id: topic_id,
                    title: String::new(),
                    icon_emoji_id: None,
                    closed,
                    pinned: false,
                    unread_count: 0,
                    from_id: None,
                })
            }
            TopicAction::Pin { topic_id, pinned } => {
                let updates = self
                    .invoke_rpc(&tl::functions::messages::UpdatePinnedForumTopic {
                        peer: peer_ref.into(),
                        topic_id,
                        pinned,
                    })
                    .await?;
                self.cache_updates_peers(&updates).await;
                Ok(ForumTopic {
                    id: topic_id,
                    title: String::new(),
                    icon_emoji_id: None,
                    closed: false,
                    pinned,
                    unread_count: 0,
                    from_id: None,
                })
            }
        }
    }

    async fn delete_topic(
        &self,
        chat_id: &CanonicalChatId,
        topic_id: i32,
    ) -> Result<bool, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        self.invoke_rpc(&tl::functions::messages::DeleteTopicHistory {
            peer: peer_ref.into(),
            top_msg_id: topic_id,
        })
        .await?;
        Ok(true)
    }

    async fn get_chat_admin(
        &self,
        chat_id: &CanonicalChatId,
        query: ChatAdminQuery,
    ) -> Result<ChatAdminResult, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match query {
            ChatAdminQuery::AdminLog { query, limit } => {
                let channel = ref_to_input_channel(peer_ref)?;
                let tl::enums::channels::AdminLogResults::Results(res) = self
                    .invoke_rpc(&tl::functions::channels::GetAdminLog {
                        channel,
                        q: query,
                        events_filter: None,
                        admins: None,
                        max_id: 0,
                        min_id: 0,
                        limit: i32::try_from(limit).unwrap_or(100).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let entries = res
                    .events
                    .into_iter()
                    .map(convert_admin_log_event)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ChatAdminResult::AdminLog { entries })
            }
            ChatAdminQuery::InviteLinks { revoked, limit } => {
                let tl::enums::messages::ExportedChatInvites::Invites(res) = self
                    .invoke_rpc(&tl::functions::messages::GetExportedChatInvites {
                        revoked,
                        peer: peer_ref.into(),
                        admin_id: tl::enums::InputUser::UserSelf,
                        offset_date: None,
                        offset_link: None,
                        limit: i32::try_from(limit).unwrap_or(50).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &[]).await;
                let links = res
                    .invites
                    .into_iter()
                    .filter_map(|inv| convert_exported_invite(inv).transpose())
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ChatAdminResult::InviteLinks { links })
            }
            ChatAdminQuery::Stats { dark } => {
                let channel = ref_to_input_channel(peer_ref)?;
                let info = self.get_chat_info(chat_id).await?;
                if info.kind == PeerKind::Channel {
                    let tl::enums::stats::BroadcastStats::Stats(s) = self
                        .invoke_rpc(&tl::functions::stats::GetBroadcastStats { dark, channel })
                        .await?;
                    let tl::enums::StatsDateRangeDays::Days(period) = s.period;
                    let followers = abs_val_current(&s.followers) as i64;
                    let views_per_post = abs_val_current(&s.views_per_post);
                    let shares_per_post = abs_val_current(&s.shares_per_post);
                    let reactions_per_post = abs_val_current(&s.reactions_per_post);
                    Ok(ChatAdminResult::Stats(ChatStatsSummary {
                        stats_kind: "broadcast".to_string(),
                        period_min_date: i64::from(period.min_date),
                        period_max_date: i64::from(period.max_date),
                        followers: Some(followers),
                        views_per_post: Some(views_per_post),
                        shares_per_post: Some(shares_per_post),
                        reactions_per_post: Some(reactions_per_post),
                        messages: None,
                        posters: None,
                        raw_summary: serde_json::json!({
                            "recent_posts_count": s.recent_posts_interactions.len(),
                        }),
                    }))
                } else {
                    let tl::enums::stats::MegagroupStats::Stats(s) = self
                        .invoke_rpc(&tl::functions::stats::GetMegagroupStats { dark, channel })
                        .await?;
                    let tl::enums::StatsDateRangeDays::Days(period) = s.period;
                    let members = abs_val_current(&s.members) as i64;
                    let messages = abs_val_current(&s.messages) as i64;
                    let posters = abs_val_current(&s.posters) as i64;
                    Ok(ChatAdminResult::Stats(ChatStatsSummary {
                        stats_kind: "megagroup".to_string(),
                        period_min_date: i64::from(period.min_date),
                        period_max_date: i64::from(period.max_date),
                        followers: Some(members),
                        views_per_post: None,
                        shares_per_post: None,
                        reactions_per_post: None,
                        messages: Some(messages),
                        posters: Some(posters),
                        raw_summary: serde_json::json!({
                            "top_posters_count": s.top_posters.len(),
                            "top_admins_count": s.top_admins.len(),
                        }),
                    }))
                }
            }
        }
    }

    async fn join_or_create_chat(
        &self,
        action: JoinOrCreateAction,
    ) -> Result<JoinOrCreateOutcome, SecurityError> {
        match action {
            JoinOrCreateAction::Join {
                target,
                resolved_chat_id,
            } => {
                if let Some(hash) = extract_invite_hash(&target) {
                    let res = self
                        .invoke_rpc(&tl::functions::messages::ImportChatInvite { hash })
                        .await?;
                    return match res {
                        tl::enums::messages::ChatInviteJoinResult::Ok(ok) => {
                            self.cache_updates_peers(&ok.updates).await;
                            let (chat_id, title) = first_chat_from_updates(&ok.updates);
                            Ok(JoinOrCreateOutcome {
                                chat_id,
                                title,
                                invited_count: 0,
                                detail: "joined chat via invite".to_string(),
                            })
                        }
                        tl::enums::messages::ChatInviteJoinResult::WebView(w) => {
                            Ok(JoinOrCreateOutcome {
                                chat_id: CanonicalChatId::from_parts(PeerKind::User, w.bot_id).ok(),
                                title: None,
                                invited_count: 0,
                                detail: "invite requires webview confirmation".to_string(),
                            })
                        }
                    };
                }
                let (chat_id, fallback_title) = match resolved_chat_id {
                    Some(cid) => (cid, None),
                    None => {
                        let peer_ref_parsed = match PeerRef::parse(&target) {
                            Ok(p) => p,
                            Err(orig_err) => {
                                if let Some(uname) =
                                    crate::backend::extract_public_tme_username(&target)
                                {
                                    PeerRef::Username(uname)
                                } else {
                                    return Err(orig_err);
                                }
                            }
                        };
                        let resolved = self.resolve_peer(&peer_ref_parsed).await?;
                        (resolved.chat_id, Some(resolved.title))
                    }
                };
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                let channel = ref_to_input_channel(peer_ref)?;
                let res = self
                    .invoke_rpc(&tl::functions::channels::JoinChannel { channel })
                    .await?;
                let (cid, title) = match res {
                    tl::enums::messages::ChatInviteJoinResult::Ok(ok) => {
                        self.cache_updates_peers(&ok.updates).await;
                        first_chat_from_updates(&ok.updates)
                    }
                    _ => (Some(chat_id.clone()), fallback_title.clone()),
                };
                Ok(JoinOrCreateOutcome {
                    chat_id: cid.or(Some(chat_id)),
                    title: title.or(fallback_title),
                    invited_count: 0,
                    detail: "joined channel or supergroup".to_string(),
                })
            }
            JoinOrCreateAction::CreateGroup {
                title,
                users,
                ttl_period,
            } => {
                let input_users = self.resolve_input_users_from_refs(&users).await?;
                let tl::enums::messages::InvitedUsers::Users(res) = self
                    .invoke_rpc(&tl::functions::messages::CreateChat {
                        users: input_users,
                        title: title.clone(),
                        ttl_period,
                    })
                    .await?;
                self.cache_updates_peers(&res.updates).await;
                let (chat_id, chat_title) = first_chat_from_updates(&res.updates);
                Ok(JoinOrCreateOutcome {
                    chat_id,
                    title: chat_title.or(Some(title)),
                    invited_count: users.len().saturating_sub(res.missing_invitees.len()),
                    detail: format!("created group (missing={})", res.missing_invitees.len()),
                })
            }
            JoinOrCreateAction::CreateChannel {
                title,
                about,
                megagroup,
                forum,
            } => {
                let updates = self
                    .invoke_rpc(&tl::functions::channels::CreateChannel {
                        broadcast: !megagroup,
                        megagroup,
                        for_import: false,
                        forum,
                        title: title.clone(),
                        about,
                        geo_point: None,
                        address: None,
                        ttl_period: None,
                    })
                    .await?;
                self.cache_updates_peers(&updates).await;
                let (chat_id, chat_title) = first_chat_from_updates(&updates);
                Ok(JoinOrCreateOutcome {
                    chat_id,
                    title: chat_title.or(Some(title)),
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
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                let input_users = self.resolve_input_users_from_refs(&users).await?;
                let missing = match tl::enums::InputPeer::from(peer_ref) {
                    tl::enums::InputPeer::Channel(_) => {
                        let channel = ref_to_input_channel(peer_ref)?;
                        let tl::enums::messages::InvitedUsers::Users(res) = self
                            .invoke_rpc(&tl::functions::channels::InviteToChannel {
                                channel,
                                users: input_users,
                            })
                            .await?;
                        self.cache_updates_peers(&res.updates).await;
                        res.missing_invitees.len()
                    }
                    tl::enums::InputPeer::Chat(c) => {
                        let mut missing = 0usize;
                        for user_id in input_users {
                            let tl::enums::messages::InvitedUsers::Users(res) = self
                                .invoke_rpc(&tl::functions::messages::AddChatUser {
                                    chat_id: c.chat_id,
                                    user_id,
                                    fwd_limit: 50,
                                })
                                .await?;
                            self.cache_updates_peers(&res.updates).await;
                            missing += res.missing_invitees.len();
                        }
                        missing
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "invite requires a group or channel target",
                        ));
                    }
                };
                let invited_count = users.len().saturating_sub(missing);
                Ok(JoinOrCreateOutcome {
                    chat_id: Some(chat_id),
                    title: None,
                    invited_count,
                    detail: format!("invited {invited_count} user(s) (missing={missing})"),
                })
            }
        }
    }

    async fn leave_chat(&self, chat_id: &CanonicalChatId) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::Channel(_) => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::LeaveChannel { channel })
                    .await?;
            }
            tl::enums::InputPeer::Chat(c) => {
                self.invoke_rpc(&tl::functions::messages::DeleteChatUser {
                    revoke_history: false,
                    chat_id: c.chat_id,
                    user_id: tl::enums::InputUser::UserSelf,
                })
                .await?;
            }
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "leave_chat requires a group, supergroup, or channel",
                ));
            }
        }
        Ok(())
    }

    async fn edit_chat_settings(
        &self,
        chat_id: &CanonicalChatId,
        action: EditChatSettingsAction,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            EditChatSettingsAction::EditDetails {
                title,
                about,
                photo_path,
                clear_photo,
            } => {
                if let Some(new_title) = title {
                    match tl::enums::InputPeer::from(peer_ref) {
                        tl::enums::InputPeer::Channel(_) => {
                            let channel = ref_to_input_channel(peer_ref)?;
                            self.invoke_rpc(&tl::functions::channels::EditTitle {
                                channel,
                                title: new_title,
                            })
                            .await?;
                        }
                        tl::enums::InputPeer::Chat(c) => {
                            self.invoke_rpc(&tl::functions::messages::EditChatTitle {
                                chat_id: c.chat_id,
                                title: new_title,
                            })
                            .await?;
                        }
                        _ => {
                            return Err(SecurityError::new(
                                SecurityReason::InvalidInput,
                                "title update requires a group or channel",
                            ));
                        }
                    }
                }
                if let Some(new_about) = about {
                    self.invoke_rpc(&tl::functions::messages::EditChatAbout {
                        peer: peer_ref.into(),
                        about: new_about,
                    })
                    .await?;
                }
                if clear_photo || photo_path.is_some() {
                    let photo = if clear_photo {
                        tl::enums::InputChatPhoto::Empty
                    } else if let Some(path) = photo_path {
                        self.upload_input_chat_photo(&path).await?
                    } else {
                        tl::enums::InputChatPhoto::Empty
                    };
                    match tl::enums::InputPeer::from(peer_ref) {
                        tl::enums::InputPeer::Channel(_) => {
                            let channel = ref_to_input_channel(peer_ref)?;
                            self.invoke_rpc(&tl::functions::channels::EditPhoto { channel, photo })
                                .await?;
                        }
                        tl::enums::InputPeer::Chat(c) => {
                            self.invoke_rpc(&tl::functions::messages::EditChatPhoto {
                                chat_id: c.chat_id,
                                photo,
                            })
                            .await?;
                        }
                        _ => {
                            return Err(SecurityError::new(
                                SecurityReason::InvalidInput,
                                "photo update requires a group or channel",
                            ));
                        }
                    }
                }
            }
            EditChatSettingsAction::Permissions(perms) => {
                let banned_rights = chat_permissions_to_banned_rights(&perms);
                self.invoke_rpc(&tl::functions::messages::EditChatDefaultBannedRights {
                    peer: peer_ref.into(),
                    banned_rights,
                })
                .await?;
            }
            EditChatSettingsAction::Reactions {
                mode,
                reactions_limit,
                paid_enabled,
            } => {
                let available_reactions = match mode {
                    ChatReactionsMode::None => tl::enums::ChatReactions::None,
                    ChatReactionsMode::All { allow_custom } => {
                        tl::enums::ChatReactions::All(tl::types::ChatReactionsAll { allow_custom })
                    }
                    ChatReactionsMode::Some { emojis } => {
                        let reactions = emojis
                            .into_iter()
                            .map(|emoticon| {
                                tl::enums::Reaction::Emoji(tl::types::ReactionEmoji { emoticon })
                            })
                            .collect();
                        tl::enums::ChatReactions::Some(tl::types::ChatReactionsSome { reactions })
                    }
                };
                self.invoke_rpc(&tl::functions::messages::SetChatAvailableReactions {
                    peer: peer_ref.into(),
                    available_reactions,
                    reactions_limit,
                    paid_enabled,
                })
                .await?;
            }
            EditChatSettingsAction::AutoDelete { period_seconds } => {
                self.invoke_rpc(&tl::functions::messages::SetHistoryTtl {
                    peer: peer_ref.into(),
                    period: period_seconds,
                })
                .await?;
            }
            EditChatSettingsAction::SlowMode { seconds } => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::ToggleSlowMode { channel, seconds })
                    .await?;
            }
            EditChatSettingsAction::AntiSpam { enabled } => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::ToggleAntiSpam { channel, enabled })
                    .await?;
            }
            EditChatSettingsAction::ChannelSignatures {
                signatures_enabled,
                profiles_enabled,
            } => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::ToggleSignatures {
                    signatures_enabled,
                    profiles_enabled,
                    channel,
                })
                .await?;
            }
            EditChatSettingsAction::ForumMode {
                enabled,
                tabs,
                sidebar,
            } => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::ToggleForum {
                    channel,
                    enabled,
                    tabs,
                    sidebar,
                })
                .await?;
            }
            EditChatSettingsAction::PrehistoryHidden { hidden } => {
                let channel = ref_to_input_channel(peer_ref)?;
                self.invoke_rpc(&tl::functions::channels::TogglePreHistoryHidden {
                    channel,
                    enabled: hidden,
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn moderate_member(
        &self,
        chat_id: &CanonicalChatId,
        action: ModerateMemberAction,
    ) -> Result<(), SecurityError> {
        let chat_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            ModerateMemberAction::Ban {
                user_id,
                until_date,
            } => {
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                match tl::enums::InputPeer::from(chat_ref) {
                    tl::enums::InputPeer::Channel(_) => {
                        let channel = ref_to_input_channel(chat_ref)?;
                        self.invoke_rpc(&tl::functions::channels::EditBanned {
                            channel,
                            participant: user_ref.into(),
                            banned_rights: full_ban_rights(until_date.unwrap_or(0)),
                        })
                        .await?;
                    }
                    tl::enums::InputPeer::Chat(c) => {
                        let input_user = ref_to_input_user(user_ref)?;
                        self.invoke_rpc(&tl::functions::messages::DeleteChatUser {
                            revoke_history: false,
                            chat_id: c.chat_id,
                            user_id: input_user,
                        })
                        .await?;
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "moderation requires a group or channel",
                        ));
                    }
                }
            }
            ModerateMemberAction::Unban { user_id } => {
                let channel = ref_to_input_channel(chat_ref)?;
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                self.invoke_rpc(&tl::functions::channels::EditBanned {
                    channel,
                    participant: user_ref.into(),
                    banned_rights: unbanned_rights(),
                })
                .await?;
            }
            ModerateMemberAction::Kick { user_id } => {
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                match tl::enums::InputPeer::from(chat_ref) {
                    tl::enums::InputPeer::Channel(_) => {
                        let channel = ref_to_input_channel(chat_ref)?;
                        let kick_until =
                            i32::try_from(jiff::Timestamp::now().as_second().saturating_add(60))
                                .unwrap_or(i32::MAX);
                        self.invoke_rpc(&tl::functions::channels::EditBanned {
                            channel: channel.clone(),
                            participant: user_ref.into(),
                            banned_rights: full_ban_rights(kick_until),
                        })
                        .await?;
                        self.invoke_rpc(&tl::functions::channels::EditBanned {
                            channel,
                            participant: user_ref.into(),
                            banned_rights: unbanned_rights(),
                        })
                        .await?;
                    }
                    tl::enums::InputPeer::Chat(c) => {
                        let input_user = ref_to_input_user(user_ref)?;
                        self.invoke_rpc(&tl::functions::messages::DeleteChatUser {
                            revoke_history: false,
                            chat_id: c.chat_id,
                            user_id: input_user,
                        })
                        .await?;
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "kick requires a group or channel",
                        ));
                    }
                }
            }
            ModerateMemberAction::SetAdmin {
                user_id,
                rights,
                rank,
            } => {
                let channel = ref_to_input_channel(chat_ref)?;
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = ref_to_input_user(user_ref)?;
                self.invoke_rpc(&tl::functions::channels::EditAdmin {
                    channel,
                    user_id: input_user,
                    admin_rights: admin_rights_to_tl(&rights),
                    rank,
                })
                .await?;
            }
            ModerateMemberAction::RemoveAdmin { user_id } => {
                let channel = ref_to_input_channel(chat_ref)?;
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = ref_to_input_user(user_ref)?;
                self.invoke_rpc(&tl::functions::channels::EditAdmin {
                    channel,
                    user_id: input_user,
                    admin_rights: admin_rights_to_tl(&ChatAdminRightsConfig::default()),
                    rank: None,
                })
                .await?;
            }
            ModerateMemberAction::ApproveJoin { user_id } => {
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = ref_to_input_user(user_ref)?;
                self.invoke_rpc(&tl::functions::messages::HideChatJoinRequest {
                    approved: true,
                    peer: chat_ref.into(),
                    user_id: input_user,
                })
                .await?;
            }
            ModerateMemberAction::DeclineJoin { user_id } => {
                let user_ref = self.resolve_peer_ref(&user_id).await?;
                let input_user = ref_to_input_user(user_ref)?;
                self.invoke_rpc(&tl::functions::messages::HideChatJoinRequest {
                    approved: false,
                    peer: chat_ref.into(),
                    user_id: input_user,
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn manage_invite_link(
        &self,
        chat_id: &CanonicalChatId,
        action: InviteLinkAction,
    ) -> Result<InviteLinkInfo, SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            InviteLinkAction::Create {
                expire_date,
                usage_limit,
                request_needed,
                title,
            } => {
                let inv = self
                    .invoke_rpc(&tl::functions::messages::ExportChatInvite {
                        legacy_revoke_permanent: false,
                        request_needed,
                        peer: peer_ref.into(),
                        expire_date,
                        usage_limit,
                        title,
                        subscription_pricing: None,
                    })
                    .await?;
                convert_exported_invite(inv)?.ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::UpstreamError,
                        "unexpected invite type returned by Telegram",
                    )
                })
            }
            InviteLinkAction::Revoke { link } => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::EditExportedChatInvite {
                        revoked: true,
                        peer: peer_ref.into(),
                        link,
                        expire_date: None,
                        usage_limit: None,
                        request_needed: None,
                        title: None,
                    })
                    .await?;
                convert_exported_invite(res.invite())?.ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::UpstreamError,
                        "unexpected revoked invite type returned by Telegram",
                    )
                })
            }
        }
    }

    async fn manage_fact_check(
        &self,
        chat_id: &CanonicalChatId,
        action: FactCheckAction,
    ) -> Result<(), SecurityError> {
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        match action {
            FactCheckAction::Edit {
                message_id,
                text,
                entities,
            } => {
                self.invoke_rpc(&tl::functions::messages::EditFactCheck {
                    peer: peer_ref.into(),
                    msg_id: message_id,
                    text: tl::enums::TextWithEntities::Entities(tl::types::TextWithEntities {
                        text,
                        entities: entities_to_tl(&entities),
                    }),
                })
                .await?;
            }
            FactCheckAction::Delete { message_id } => {
                self.invoke_rpc(&tl::functions::messages::DeleteFactCheck {
                    peer: peer_ref.into(),
                    msg_id: message_id,
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn report_content(
        &self,
        action: ReportContentAction,
    ) -> Result<ReportOutcome, SecurityError> {
        match action {
            ReportContentAction::Spam {
                chat_id,
                message_ids,
                option,
                message,
            } => {
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                if message_ids.is_empty() && option.is_none() {
                    self.invoke_rpc(&tl::functions::messages::ReportSpam {
                        peer: peer_ref.into(),
                    })
                    .await?;
                    return Ok(ReportOutcome {
                        status: "reported".to_string(),
                        detail: Some("spam report submitted".to_string()),
                        options: Vec::new(),
                    });
                }
                let option_bytes = match option.as_deref() {
                    Some(raw) => decode_report_option(raw)?,
                    None => Vec::new(),
                };
                let res = self
                    .invoke_rpc(&tl::functions::messages::Report {
                        peer: peer_ref.into(),
                        id: message_ids,
                        option: option_bytes,
                        message,
                    })
                    .await?;
                Ok(convert_report_result(res))
            }
            ReportContentAction::Story {
                peer_id,
                story_ids,
                option,
                message,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let option_bytes = match option.as_deref() {
                    Some(raw) => decode_report_option(raw)?,
                    None => Vec::new(),
                };
                let res = self
                    .invoke_rpc(&tl::functions::stories::Report {
                        peer: peer_ref.into(),
                        id: story_ids,
                        option: option_bytes,
                        message,
                    })
                    .await?;
                Ok(convert_report_result(res))
            }
        }
    }

    async fn get_stories(&self, query: StoriesQuery) -> Result<StoriesResult, SecurityError> {
        match query {
            StoriesQuery::Feed { hidden, limit } => {
                let mut items = Vec::new();
                let mut seen: HashSet<(CanonicalChatId, i32)> = HashSet::new();
                let mut stealth_active_until = None;
                let mut state: Option<String> = None;

                for page in 0..10 {
                    let res = self
                        .invoke_rpc(&tl::functions::stories::GetAllStories {
                            next: page > 0,
                            hidden,
                            state: state.clone(),
                        })
                        .await?;
                    match res {
                        tl::enums::stories::AllStories::NotModified(_) => break,
                        tl::enums::stories::AllStories::Stories(all) => {
                            self.cache_tl_peers(&all.users, &all.chats).await;
                            if page == 0 {
                                let tl::enums::StoriesStealthMode::Mode(sm) = all.stealth_mode;
                                stealth_active_until = sm.active_until_date.map(i64::from);
                            }
                            let mut batch_added = 0usize;
                            for tl::enums::PeerStories::Stories(ps) in all.peer_stories {
                                let pid = extract_story_feed_peer_id(&ps.peer)?;
                                for story in ps.stories {
                                    if let Some(item) = convert_tl_story_item(&pid, story)
                                        && seen.insert((item.peer_id.clone(), item.id))
                                    {
                                        items.push(item);
                                        batch_added += 1;
                                    }
                                }
                            }
                            if !all.has_more
                                || all.state.is_empty()
                                || state.as_deref() == Some(all.state.as_str())
                                || batch_added == 0
                                || items.len() >= limit
                            {
                                break;
                            }
                            state = Some(all.state);
                        }
                    }
                }
                items.truncate(limit);
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until,
                })
            }
            StoriesQuery::Peer { peer_id } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let tl::enums::stories::PeerStories::Stories(res) = self
                    .invoke_rpc(&tl::functions::stories::GetPeerStories {
                        peer: peer_ref.into(),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let tl::enums::PeerStories::Stories(ps) = res.stories;
                let items = ps
                    .stories
                    .into_iter()
                    .filter_map(|s| convert_tl_story_item(&peer_id, s))
                    .collect();
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: None,
                })
            }
            StoriesQuery::ById { peer_id, story_ids } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let tl::enums::stories::Stories::Stories(res) = self
                    .invoke_rpc(&tl::functions::stories::GetStoriesById {
                        peer: peer_ref.into(),
                        id: story_ids,
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let items = res
                    .stories
                    .into_iter()
                    .filter_map(|s| convert_tl_story_item(&peer_id, s))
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
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let tl::enums::stories::Stories::Stories(res) = self
                    .invoke_rpc(&tl::functions::stories::GetStoriesArchive {
                        peer: peer_ref.into(),
                        offset_id,
                        limit: i32::try_from(limit).unwrap_or(50).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let items = res
                    .stories
                    .into_iter()
                    .filter_map(|s| convert_tl_story_item(&peer_id, s))
                    .collect();
                Ok(StoriesResult::Stories {
                    items,
                    stealth_active_until: None,
                })
            }
            StoriesQuery::Views { peer_id, story_ids } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let tl::enums::stories::StoryViews::Views(res) = self
                    .invoke_rpc(&tl::functions::stories::GetStoriesViews {
                        peer: peer_ref.into(),
                        id: story_ids.clone(),
                    })
                    .await?;
                let mut counts = Vec::new();
                for (sid, tl::enums::StoryViews::Views(v)) in
                    story_ids.iter().copied().zip(res.views)
                {
                    counts.push(StoryViewCount {
                        story_id: sid,
                        views_count: v.views_count,
                        reactions_count: v.reactions_count.unwrap_or(0),
                    });
                }
                let mut viewers = Vec::new();
                const MAX_STORY_VIEW_PAGES: usize = 5;
                const MAX_STORY_VIEWERS: usize = 500;
                for &story_id in &story_ids {
                    if viewers.len() >= MAX_STORY_VIEWERS {
                        break;
                    }
                    let mut offset = String::new();
                    for _ in 0..MAX_STORY_VIEW_PAGES {
                        if viewers.len() >= MAX_STORY_VIEWERS {
                            break;
                        }
                        let Ok(tl::enums::stories::StoryViewsList::List(list)) = self
                            .invoke_rpc(&tl::functions::stories::GetStoryViewsList {
                                just_contacts: false,
                                reactions_first: false,
                                forwards_first: false,
                                peer: peer_ref.into(),
                                q: None,
                                id: story_id,
                                offset: offset.clone(),
                                limit: 100,
                            })
                            .await
                        else {
                            break;
                        };
                        self.cache_tl_peers(&list.users, &list.chats).await;
                        let batch_empty = list.views.is_empty();
                        for v in list.views {
                            if viewers.len() >= MAX_STORY_VIEWERS {
                                break;
                            }
                            if let tl::enums::StoryView::View(sv) = v
                                && let Ok(uid) =
                                    CanonicalChatId::from_parts(PeerKind::User, sv.user_id)
                            {
                                viewers.push(StoryViewEntry {
                                    story_id: Some(story_id),
                                    user_id: uid,
                                    date: i64::from(sv.date),
                                    reaction: sv.reaction.as_ref().and_then(reaction_label),
                                });
                            }
                        }
                        match list.next_offset {
                            Some(next) if !next.is_empty() && next != offset && !batch_empty => {
                                offset = next;
                            }
                            _ => break,
                        }
                    }
                }
                Ok(StoriesResult::Views { viewers, counts })
            }
            StoriesQuery::Link { peer_id, story_id } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let tl::enums::ExportedStoryLink::Link(res) = self
                    .invoke_rpc(&tl::functions::stories::ExportStoryLink {
                        peer: peer_ref.into(),
                        id: story_id,
                    })
                    .await?;
                Ok(StoriesResult::Link { link: res.link })
            }
        }
    }

    async fn interact_story(&self, action: StoryInteractAction) -> Result<(), SecurityError> {
        match action {
            StoryInteractAction::Read { peer_id, max_id } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                self.invoke_rpc(&tl::functions::stories::ReadStories {
                    peer: peer_ref.into(),
                    max_id,
                })
                .await?;
            }
            StoryInteractAction::React {
                peer_id,
                story_id,
                emoji,
                add_to_recent,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let reaction = match emoji {
                    Some(emoticon) if !emoticon.trim().is_empty() => {
                        tl::enums::Reaction::Emoji(tl::types::ReactionEmoji { emoticon })
                    }
                    _ => tl::enums::Reaction::Empty,
                };
                self.invoke_rpc(&tl::functions::stories::SendReaction {
                    add_to_recent,
                    peer: peer_ref.into(),
                    story_id,
                    reaction,
                })
                .await?;
            }
            StoryInteractAction::Stealth { past, future } => {
                self.invoke_rpc(&tl::functions::stories::ActivateStealthMode { past, future })
                    .await?;
            }
        }
        Ok(())
    }

    async fn publish_story(
        &self,
        action: PublishStoryAction,
    ) -> Result<PublishStoryOutcome, SecurityError> {
        match action {
            PublishStoryAction::Send {
                peer_id,
                file_path,
                caption,
                entities,
                privacy,
                period_seconds,
                pinned,
                noforwards,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let media = self.upload_story_input_media(&file_path).await?;
                let tl_entities = (!entities.is_empty()).then(|| entities_to_tl(&entities));
                let updates = self
                    .invoke_rpc(&tl::functions::stories::SendStory {
                        pinned,
                        noforwards,
                        fwd_modified: false,
                        peer: peer_ref.into(),
                        media,
                        media_areas: None,
                        caption,
                        entities: tl_entities,
                        privacy_rules: story_privacy_to_rules(privacy)?,
                        random_id: rand_id(),
                        period: period_seconds,
                        fwd_from_id: None,
                        fwd_from_story: None,
                        albums: None,
                        music: None,
                    })
                    .await?;
                let story_ids = extract_story_ids_from_updates(&updates);
                Ok(PublishStoryOutcome {
                    story_ids,
                    detail: "story published".to_string(),
                })
            }
            PublishStoryAction::Edit {
                peer_id,
                story_id,
                file_path,
                caption,
                entities,
                privacy,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let media = match file_path {
                    Some(path) => Some(self.upload_story_input_media(&path).await?),
                    None => None,
                };
                let tl_entities = caption.as_ref().map(|_| entities_to_tl(&entities));
                let updates = self
                    .invoke_rpc(&tl::functions::stories::EditStory {
                        peer: peer_ref.into(),
                        id: story_id,
                        media,
                        media_areas: None,
                        caption,
                        entities: tl_entities,
                        privacy_rules: privacy.map(story_privacy_to_rules).transpose()?,
                        music: None,
                    })
                    .await?;
                let mut ids = extract_story_ids_from_updates(&updates);
                if ids.is_empty() {
                    ids.push(story_id);
                }
                Ok(PublishStoryOutcome {
                    story_ids: ids,
                    detail: format!("story {story_id} edited"),
                })
            }
            PublishStoryAction::Pin {
                peer_id,
                story_ids,
                pinned,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let updated = self
                    .invoke_rpc(&tl::functions::stories::TogglePinned {
                        peer: peer_ref.into(),
                        id: story_ids,
                        pinned,
                    })
                    .await?;
                Ok(PublishStoryOutcome {
                    story_ids: updated,
                    detail: if pinned {
                        "stories pinned"
                    } else {
                        "stories unpinned"
                    }
                    .to_string(),
                })
            }
            PublishStoryAction::PinToTop { peer_id, story_ids } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                self.invoke_rpc(&tl::functions::stories::TogglePinnedToTop {
                    peer: peer_ref.into(),
                    id: story_ids.clone(),
                })
                .await?;
                Ok(PublishStoryOutcome {
                    story_ids,
                    detail: "stories pinned to top".to_string(),
                })
            }
        }
    }

    async fn delete_stories(
        &self,
        peer_id: &CanonicalChatId,
        story_ids: &[i32],
    ) -> Result<Vec<i32>, SecurityError> {
        let peer_ref = self.resolve_peer_ref(peer_id).await?;
        self.invoke_rpc(&tl::functions::stories::DeleteStories {
            peer: peer_ref.into(),
            id: story_ids.to_vec(),
        })
        .await
    }

    async fn get_stickers(&self, query: StickersQuery) -> Result<StickersResult, SecurityError> {
        match query {
            StickersQuery::Installed => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::GetAllStickers { hash: 0 })
                    .await?;
                let sets = match res {
                    tl::enums::messages::AllStickers::Stickers(all) => all
                        .sets
                        .into_iter()
                        .map(convert_sticker_set_summary)
                        .collect(),
                    tl::enums::messages::AllStickers::NotModified => Vec::new(),
                };
                Ok(StickersResult::Sets { sets })
            }
            StickersQuery::Recent { attached } => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::GetRecentStickers { attached, hash: 0 })
                    .await?;
                let stickers = match res {
                    tl::enums::messages::RecentStickers::Stickers(r) => r
                        .stickers
                        .into_iter()
                        .filter_map(convert_sticker_doc)
                        .collect(),
                    tl::enums::messages::RecentStickers::NotModified => Vec::new(),
                };
                Ok(StickersResult::Stickers { stickers })
            }
            StickersQuery::Set { short_name } => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::GetStickerSet {
                        stickerset: tl::enums::InputStickerSet::ShortName(
                            tl::types::InputStickerSetShortName { short_name },
                        ),
                        hash: 0,
                    })
                    .await?;
                match res {
                    tl::enums::messages::StickerSet::Set(ss) => {
                        Ok(StickersResult::SetDetail(StickerSetDetail {
                            set: convert_sticker_set_summary(ss.set),
                            stickers: ss
                                .documents
                                .into_iter()
                                .filter_map(convert_sticker_doc)
                                .collect(),
                        }))
                    }
                    tl::enums::messages::StickerSet::NotModified => Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "sticker set returned not modified",
                    )),
                }
            }
            StickersQuery::Search {
                query,
                exclude_featured,
            } => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::SearchStickerSets {
                        exclude_featured,
                        q: query,
                        hash: 0,
                    })
                    .await?;
                let sets = match res {
                    tl::enums::messages::FoundStickerSets::Sets(found) => found
                        .sets
                        .into_iter()
                        .map(|cov| convert_sticker_set_summary(cov.set()))
                        .collect(),
                    tl::enums::messages::FoundStickerSets::NotModified => Vec::new(),
                };
                Ok(StickersResult::Sets { sets })
            }
        }
    }

    async fn get_boosts(&self, query: BoostsQuery) -> Result<BoostsResult, SecurityError> {
        match query {
            BoostsQuery::My => {
                let tl::enums::premium::MyBoosts::Boosts(res) = self
                    .invoke_rpc(&tl::functions::premium::GetMyBoosts {})
                    .await?;
                let slots = res
                    .my_boosts
                    .into_iter()
                    .map(|tl::enums::MyBoost::Boost(b)| MyBoostSlot {
                        slot: b.slot,
                        peer_id: b.peer.as_ref().and_then(tl_peer_to_canonical),
                        date: i64::from(b.date),
                        expires: i64::from(b.expires),
                        cooldown_until_date: b.cooldown_until_date.map(i64::from),
                    })
                    .collect();
                Ok(BoostsResult::My { slots })
            }
            BoostsQuery::ChatStatus { chat_id } => {
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                let tl::enums::premium::BoostsStatus::Status(s) = self
                    .invoke_rpc(&tl::functions::premium::GetBoostsStatus {
                        peer: peer_ref.into(),
                    })
                    .await?;
                Ok(BoostsResult::ChatStatus(ChatBoostStatus {
                    level: s.level,
                    boosts: s.boosts,
                    current_level_boosts: s.current_level_boosts,
                    next_level_boosts: s.next_level_boosts,
                    my_boost: s.my_boost,
                    my_boost_slots: s.my_boost_slots.unwrap_or_default(),
                    boost_url: s.boost_url,
                }))
            }
            BoostsQuery::ChatList {
                chat_id,
                gifts,
                offset,
                limit,
            } => {
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                let tl::enums::premium::BoostsList::List(res) = self
                    .invoke_rpc(&tl::functions::premium::GetBoostsList {
                        gifts,
                        peer: peer_ref.into(),
                        offset,
                        limit: i32::try_from(limit).unwrap_or(50).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &[]).await;
                let boosts = res
                    .boosts
                    .into_iter()
                    .map(|tl::enums::Boost::Boost(b)| BoostEntry {
                        id: b.id,
                        user_id: b
                            .user_id
                            .and_then(|uid| CanonicalChatId::from_parts(PeerKind::User, uid).ok()),
                        multiplier: b.multiplier.unwrap_or(1),
                        date: i64::from(b.date),
                        expires: i64::from(b.expires),
                        gift: b.gift,
                        giveaway: b.giveaway,
                        stars: b.stars,
                    })
                    .collect();
                Ok(BoostsResult::ChatList {
                    count: res.count,
                    boosts,
                    next_offset: res.next_offset,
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
        let peer_ref = self.resolve_peer_ref(chat_id).await?;
        let input_call = match tl::enums::InputPeer::from(peer_ref) {
            tl::enums::InputPeer::Channel(ch) => {
                let tl::enums::messages::ChatFull::Full(full) = self
                    .invoke_rpc(&tl::functions::channels::GetFullChannel {
                        channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                            channel_id: ch.channel_id,
                            access_hash: ch.access_hash,
                        }),
                    })
                    .await?;
                self.cache_tl_peers(&full.users, &full.chats).await;
                match full.full_chat {
                    tl::enums::ChatFull::ChannelFull(cf) => cf.call,
                    _ => None,
                }
            }
            tl::enums::InputPeer::Chat(c) => {
                let tl::enums::messages::ChatFull::Full(full) = self
                    .invoke_rpc(&tl::functions::messages::GetFullChat { chat_id: c.chat_id })
                    .await?;
                self.cache_tl_peers(&full.users, &full.chats).await;
                match full.full_chat {
                    tl::enums::ChatFull::Full(cf) => cf.call,
                    _ => None,
                }
            }
            _ => None,
        }
        .ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                format!("no active group call found for chat {chat_id}"),
            )
        })?;

        let tl::enums::phone::GroupCall::Call(res) = self
            .invoke_rpc(&tl::functions::phone::GetGroupCall {
                call: input_call.clone(),
                limit: i32::try_from(limit).unwrap_or(100).clamp(1, 200),
            })
            .await?;
        self.cache_tl_peers(&res.users, &res.chats).await;

        let (id, access_hash, title, participants_count, schedule_date, record_video_active) =
            match res.call {
                tl::enums::GroupCall::Call(c) => (
                    c.id,
                    c.access_hash,
                    c.title,
                    c.participants_count,
                    c.schedule_date.map(i64::from),
                    c.record_video_active,
                ),
                tl::enums::GroupCall::Discarded(d) => (d.id, d.access_hash, None, 0, None, false),
            };

        let mut participants = Vec::new();
        if include_participants {
            const MAX_GROUP_CALL_PAGES: usize = 10;
            let mut seen_peers: HashSet<CanonicalChatId> = HashSet::new();
            let push_batch = |raw_list: Vec<tl::enums::GroupCallParticipant>,
                              out: &mut Vec<GroupCallParticipantInfo>,
                              seen: &mut HashSet<CanonicalChatId>| {
                for tl::enums::GroupCallParticipant::Participant(p) in raw_list {
                    if out.len() >= limit {
                        break;
                    }
                    if let Some(peer_id) = tl_peer_to_canonical(&p.peer)
                        && seen.insert(peer_id.clone())
                    {
                        out.push(GroupCallParticipantInfo {
                            peer_id,
                            date: i64::from(p.date),
                            muted: p.muted,
                            can_self_unmute: p.can_self_unmute,
                            video_joined: p.video_joined,
                            raise_hand_rating: p.raise_hand_rating,
                            about: p.about,
                            volume: p.volume,
                        });
                    }
                }
            };

            let mut next_offset = res.participants_next_offset;
            let mut need_initial_fetch = res.participants.is_empty();
            push_batch(res.participants, &mut participants, &mut seen_peers);

            for _ in 0..MAX_GROUP_CALL_PAGES {
                if participants.len() >= limit || (!need_initial_fetch && next_offset.is_empty()) {
                    break;
                }
                need_initial_fetch = false;
                let tl::enums::phone::GroupParticipants::Participants(gp) = self
                    .invoke_rpc(&tl::functions::phone::GetGroupParticipants {
                        call: input_call.clone(),
                        ids: Vec::new(),
                        sources: Vec::new(),
                        offset: next_offset.clone(),
                        limit: i32::try_from(limit).unwrap_or(100).clamp(1, 200),
                    })
                    .await?;
                self.cache_tl_peers(&gp.users, &gp.chats).await;
                let batch_empty = gp.participants.is_empty();
                push_batch(gp.participants, &mut participants, &mut seen_peers);
                if batch_empty || gp.next_offset.is_empty() || gp.next_offset == next_offset {
                    break;
                }
                next_offset = gp.next_offset;
            }
            participants.truncate(limit);
        }

        Ok(GroupCallInfo {
            id,
            access_hash,
            title,
            participants_count,
            schedule_date,
            record_video_active,
            participants,
        })
    }

    async fn get_account_settings(
        &self,
        query: AccountSettingsQuery,
    ) -> Result<AccountSettingsResult, SecurityError> {
        match query {
            AccountSettingsQuery::GlobalPrivacy => {
                let settings = self
                    .invoke_rpc(&tl::functions::account::GetGlobalPrivacySettings {})
                    .await?;
                Ok(AccountSettingsResult::GlobalPrivacy(
                    global_privacy_from_tl(&settings),
                ))
            }
            AccountSettingsQuery::EmojiStatuses => {
                let res = self
                    .invoke_rpc(&tl::functions::account::GetDefaultEmojiStatuses { hash: 0 })
                    .await?;
                let document_ids = match res {
                    tl::enums::account::EmojiStatuses::Statuses(s) => s
                        .statuses
                        .into_iter()
                        .filter_map(|st| match st {
                            tl::enums::EmojiStatus::Status(es) => Some(es.document_id),
                            tl::enums::EmojiStatus::Collectible(ec) => Some(ec.document_id),
                            _ => None,
                        })
                        .collect(),
                    tl::enums::account::EmojiStatuses::NotModified => Vec::new(),
                };
                Ok(AccountSettingsResult::EmojiStatuses { document_ids })
            }
            AccountSettingsQuery::PaidReactionPrivacy => {
                let updates = self
                    .invoke_rpc(&tl::functions::messages::GetPaidReactionPrivacy {})
                    .await?;
                let (mode, peer_id) = extract_paid_reaction_privacy(&updates);
                Ok(AccountSettingsResult::PaidReactionPrivacy { mode, peer_id })
            }
        }
    }

    async fn update_profile(&self, action: ProfileUpdateAction) -> Result<(), SecurityError> {
        match action {
            ProfileUpdateAction::Profile {
                first_name,
                last_name,
                about,
            } => {
                self.invoke_rpc(&tl::functions::account::UpdateProfile {
                    first_name,
                    last_name,
                    about,
                })
                .await?;
            }
            ProfileUpdateAction::SetPhoto { photo_path } => {
                let uploaded = self.upload_file_with_timeout(&photo_path).await?;
                self.invoke_rpc(&tl::functions::photos::UploadProfilePhoto {
                    fallback: false,
                    bot: None,
                    file: Some(uploaded.raw),
                    video: None,
                    video_start_ts: None,
                    video_emoji_markup: None,
                })
                .await?;
            }
            ProfileUpdateAction::DeletePhoto { photo_ids } => {
                let photos = self
                    .invoke_rpc(&tl::functions::photos::GetUserPhotos {
                        user_id: tl::enums::InputUser::UserSelf,
                        offset: 0,
                        max_id: 0,
                        limit: if photo_ids.is_empty() { 1 } else { 100 },
                    })
                    .await?;
                let to_delete = select_profile_photos_to_delete(&photos.photos(), &photo_ids)?;
                if !to_delete.is_empty() {
                    self.invoke_rpc(&tl::functions::photos::DeletePhotos { id: to_delete })
                        .await?;
                }
            }
            ProfileUpdateAction::Birthday { day, month, year } => {
                let birthday = match (day, month, year) {
                    (None, None, None) => None,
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
                        Some(tl::enums::Birthday::Birthday(tl::types::Birthday {
                            day: d,
                            month: m,
                            year: y,
                        }))
                    }
                    _ => {
                        return Err(SecurityError::new(
                            SecurityReason::InvalidInput,
                            "birthday requires both day and month, or all fields omitted to clear",
                        ));
                    }
                };
                self.invoke_rpc(&tl::functions::account::UpdateBirthday { birthday })
                    .await?;
            }
            ProfileUpdateAction::Color {
                color,
                background_emoji_id,
                for_profile,
            } => {
                let peer_color = if color.is_some() || background_emoji_id.is_some() {
                    Some(tl::enums::PeerColor::Color(tl::types::PeerColor {
                        color,
                        background_emoji_id,
                    }))
                } else {
                    None
                };
                self.invoke_rpc(&tl::functions::account::UpdateColor {
                    for_profile,
                    color: peer_color,
                })
                .await?;
            }
            ProfileUpdateAction::PersonalChannel { channel_id } => {
                let channel = match channel_id {
                    Some(cid) => {
                        let peer_ref = self.resolve_peer_ref(&cid).await?;
                        ref_to_input_channel(peer_ref)?
                    }
                    None => tl::enums::InputChannel::Empty,
                };
                self.invoke_rpc(&tl::functions::account::UpdatePersonalChannel { channel })
                    .await?;
            }
            ProfileUpdateAction::EmojiStatus(status) => {
                let emoji_status = match status {
                    EmojiStatusAction::Set { document_id, until } => {
                        tl::enums::EmojiStatus::Status(tl::types::EmojiStatus {
                            document_id,
                            until,
                        })
                    }
                    EmojiStatusAction::Clear => tl::enums::EmojiStatus::Empty,
                };
                self.invoke_rpc(&tl::functions::account::UpdateEmojiStatus { emoji_status })
                    .await?;
            }
            ProfileUpdateAction::ClearEmojiStatuses => {
                self.invoke_rpc(&tl::functions::account::ClearRecentEmojiStatuses {})
                    .await?;
            }
            ProfileUpdateAction::DefaultReaction { emoji } => {
                self.invoke_rpc(&tl::functions::messages::SetDefaultReaction {
                    reaction: tl::enums::Reaction::Emoji(tl::types::ReactionEmoji {
                        emoticon: emoji,
                    }),
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn update_privacy(&self, action: UpdatePrivacyAction) -> Result<(), SecurityError> {
        match action {
            UpdatePrivacyAction::Privacy { key, rules } => {
                let mut tl_rules = Vec::with_capacity(rules.len());
                for rule in &rules {
                    tl_rules.push(self.privacy_rule_to_tl(rule).await?);
                }
                self.invoke_rpc(&tl::functions::account::SetPrivacy {
                    key: privacy_key_to_tl(key),
                    rules: tl_rules,
                })
                .await?;
            }
            UpdatePrivacyAction::GlobalPrivacy(gp) => {
                let existing = self
                    .invoke_rpc(&tl::functions::account::GetGlobalPrivacySettings {})
                    .await?;
                let tl::enums::GlobalPrivacySettings::Settings(cur) = existing;
                self.invoke_rpc(&tl::functions::account::SetGlobalPrivacySettings {
                    settings: global_privacy_to_tl(&gp, cur.disallowed_gifts),
                })
                .await?;
            }
            UpdatePrivacyAction::PaidReactionPrivacy {
                peer_id,
                message_id,
                mode,
            } => {
                let peer_ref = self.resolve_peer_ref(&peer_id).await?;
                let private = self.paid_privacy_to_tl(&mode).await?;
                self.invoke_rpc(&tl::functions::messages::TogglePaidReactionPrivacy {
                    peer: peer_ref.into(),
                    msg_id: message_id,
                    private,
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn get_business(
        &self,
        query: BusinessQuery,
    ) -> Result<BusinessQueryResult, SecurityError> {
        match query {
            BusinessQuery::QuickReplies => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::GetQuickReplies { hash: 0 })
                    .await?;
                let replies = match res {
                    tl::enums::messages::QuickReplies::Replies(r) => r
                        .quick_replies
                        .into_iter()
                        .map(|tl::enums::QuickReply::Reply(q)| QuickReplyInfo {
                            shortcut_id: q.shortcut_id,
                            shortcut: q.shortcut,
                            top_message: q.top_message,
                            count: q.count,
                        })
                        .collect(),
                    tl::enums::messages::QuickReplies::NotModified => Vec::new(),
                };
                Ok(BusinessQueryResult::QuickReplies { replies })
            }
            BusinessQuery::QuickReplyMessages { shortcut_id } => {
                let res = self
                    .invoke_rpc(&tl::functions::messages::GetQuickReplyMessages {
                        shortcut_id,
                        id: None,
                        hash: 0,
                    })
                    .await?;
                let (raw_msgs, users, chats) = match res {
                    tl::enums::messages::Messages::Messages(m) => (m.messages, m.users, m.chats),
                    tl::enums::messages::Messages::Slice(m) => (m.messages, m.users, m.chats),
                    tl::enums::messages::Messages::ChannelMessages(m) => {
                        (m.messages, m.users, m.chats)
                    }
                    tl::enums::messages::Messages::NotModified(_) => {
                        (Vec::new(), Vec::new(), Vec::new())
                    }
                };
                self.cache_tl_peers(&users, &chats).await;
                let me = CanonicalChatId::me();
                let messages = raw_msgs
                    .into_iter()
                    .filter_map(|m| convert_tl_message_raw(m, &me))
                    .collect();
                Ok(BusinessQueryResult::QuickReplyMessages { messages })
            }
            BusinessQuery::ChatLinks => {
                let tl::enums::account::BusinessChatLinks::Links(res) = self
                    .invoke_rpc(&tl::functions::account::GetBusinessChatLinks {})
                    .await?;
                let links = res
                    .links
                    .into_iter()
                    .map(
                        |tl::enums::BusinessChatLink::Link(l)| BusinessChatLinkInfo {
                            link: l.link,
                            message: l.message,
                            title: l.title,
                            views: l.views,
                        },
                    )
                    .collect();
                Ok(BusinessQueryResult::ChatLinks { links })
            }
            BusinessQuery::ResolveLink { slug } => {
                let normalized = crate::backend::normalize_business_link_slug(&slug);
                let tl::enums::account::ResolvedBusinessChatLinks::Links(res) = self
                    .invoke_rpc(&tl::functions::account::ResolveBusinessChatLink {
                        slug: normalized.clone(),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let peer_id = tl_peer_to_canonical(&res.peer);
                let link = Some(BusinessChatLinkInfo {
                    link: format!("https://t.me/m/{normalized}"),
                    message: res.message,
                    title: None,
                    views: 0,
                });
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
        match action {
            ManageBusinessAction::Away {
                enabled,
                shortcut_id,
                offline_only,
                schedule,
                recipients,
            } => {
                let message = if enabled {
                    let sid = shortcut_id.ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "shortcut_id is required when enabling away message",
                        )
                    })?;
                    let rec_users = match &recipients {
                        Some(r) => self.resolve_input_users_from_canonical(&r.user_ids).await?,
                        None => Vec::new(),
                    };
                    let sched = match schedule.unwrap_or(BusinessAwayScheduleSpec::Always) {
                        BusinessAwayScheduleSpec::Always => {
                            tl::enums::BusinessAwayMessageSchedule::Always
                        }
                        BusinessAwayScheduleSpec::OutsideWorkHours => {
                            tl::enums::BusinessAwayMessageSchedule::OutsideWorkHours
                        }
                        BusinessAwayScheduleSpec::Custom {
                            start_date,
                            end_date,
                        } => tl::enums::BusinessAwayMessageSchedule::Custom(
                            tl::types::BusinessAwayMessageScheduleCustom {
                                start_date,
                                end_date,
                            },
                        ),
                    };
                    Some(tl::enums::InputBusinessAwayMessage::Message(
                        tl::types::InputBusinessAwayMessage {
                            offline_only,
                            shortcut_id: sid,
                            schedule: sched,
                            recipients: convert_business_recipients(recipients.as_ref(), rec_users),
                        },
                    ))
                } else {
                    None
                };
                self.invoke_rpc(&tl::functions::account::UpdateBusinessAwayMessage { message })
                    .await?;
                Ok(ManageBusinessOutcome {
                    link: None,
                    updated: true,
                    detail: format!("updated business away message (enabled={enabled})"),
                })
            }
            ManageBusinessAction::Greeting {
                enabled,
                shortcut_id,
                no_activity_days,
                recipients,
            } => {
                let message = if enabled {
                    let sid = shortcut_id.ok_or_else(|| {
                        SecurityError::new(
                            SecurityReason::InvalidInput,
                            "shortcut_id is required when enabling greeting message",
                        )
                    })?;
                    let rec_users = match &recipients {
                        Some(r) => self.resolve_input_users_from_canonical(&r.user_ids).await?,
                        None => Vec::new(),
                    };
                    Some(tl::enums::InputBusinessGreetingMessage::Message(
                        tl::types::InputBusinessGreetingMessage {
                            shortcut_id: sid,
                            recipients: convert_business_recipients(recipients.as_ref(), rec_users),
                            no_activity_days,
                        },
                    ))
                } else {
                    None
                };
                self.invoke_rpc(&tl::functions::account::UpdateBusinessGreetingMessage { message })
                    .await?;
                Ok(ManageBusinessOutcome {
                    link: None,
                    updated: true,
                    detail: format!("updated business greeting message (enabled={enabled})"),
                })
            }
            ManageBusinessAction::Hours {
                enabled,
                timezone_id,
                weekly_open,
            } => {
                let business_work_hours = if enabled {
                    let tz = timezone_id.unwrap_or_else(|| "UTC".to_string());
                    let windows = weekly_open
                        .into_iter()
                        .map(|w| {
                            tl::enums::BusinessWeeklyOpen::Open(tl::types::BusinessWeeklyOpen {
                                start_minute: w.start_minute,
                                end_minute: w.end_minute,
                            })
                        })
                        .collect();
                    Some(tl::enums::BusinessWorkHours::Hours(
                        tl::types::BusinessWorkHours {
                            open_now: false,
                            timezone_id: tz,
                            weekly_open: windows,
                        },
                    ))
                } else {
                    None
                };
                self.invoke_rpc(&tl::functions::account::UpdateBusinessWorkHours {
                    business_work_hours,
                })
                .await?;
                Ok(ManageBusinessOutcome {
                    link: None,
                    updated: true,
                    detail: format!("updated business work hours (enabled={enabled})"),
                })
            }
            ManageBusinessAction::Intro {
                enabled,
                title,
                description,
            } => {
                let intro = if enabled {
                    Some(tl::enums::InputBusinessIntro::Intro(
                        tl::types::InputBusinessIntro {
                            title,
                            description,
                            sticker: None,
                        },
                    ))
                } else {
                    None
                };
                self.invoke_rpc(&tl::functions::account::UpdateBusinessIntro { intro })
                    .await?;
                Ok(ManageBusinessOutcome {
                    link: None,
                    updated: true,
                    detail: format!("updated business intro (enabled={enabled})"),
                })
            }
            ManageBusinessAction::Location { address, lat, lon } => {
                let geo_point = match (lat, lon) {
                    (Some(lat), Some(long)) => {
                        Some(tl::enums::InputGeoPoint::Point(tl::types::InputGeoPoint {
                            lat,
                            long,
                            accuracy_radius: None,
                        }))
                    }
                    _ => None,
                };
                self.invoke_rpc(&tl::functions::account::UpdateBusinessLocation {
                    geo_point,
                    address,
                })
                .await?;
                Ok(ManageBusinessOutcome {
                    link: None,
                    updated: true,
                    detail: "updated business location".to_string(),
                })
            }
            ManageBusinessAction::CreateLink { message, title } => {
                let tl::enums::BusinessChatLink::Link(l) = self
                    .invoke_rpc(&tl::functions::account::CreateBusinessChatLink {
                        link: tl::enums::InputBusinessChatLink::Link(
                            tl::types::InputBusinessChatLink {
                                message,
                                entities: None,
                                title,
                            },
                        ),
                    })
                    .await?;
                Ok(ManageBusinessOutcome {
                    link: Some(BusinessChatLinkInfo {
                        link: l.link,
                        message: l.message,
                        title: l.title,
                        views: l.views,
                    }),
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
                let tl::enums::BusinessChatLink::Link(l) = self
                    .invoke_rpc(&tl::functions::account::EditBusinessChatLink {
                        slug: normalized,
                        link: tl::enums::InputBusinessChatLink::Link(
                            tl::types::InputBusinessChatLink {
                                message,
                                entities: None,
                                title,
                            },
                        ),
                    })
                    .await?;
                Ok(ManageBusinessOutcome {
                    link: Some(BusinessChatLinkInfo {
                        link: l.link,
                        message: l.message,
                        title: l.title,
                        views: l.views,
                    }),
                    updated: true,
                    detail: "updated business link".to_string(),
                })
            }
        }
    }

    async fn delete_business_link(&self, slug: &str) -> Result<bool, SecurityError> {
        let normalized = crate::backend::normalize_business_link_slug(slug);
        self.invoke_rpc(&tl::functions::account::DeleteBusinessChatLink { slug: normalized })
            .await
    }

    async fn get_stars(&self, query: StarsQuery) -> Result<StarsQueryResult, SecurityError> {
        match query {
            StarsQuery::Status { peer_id, ton } => {
                let peer = self.resolve_optional_input_peer(peer_id.as_ref()).await?;
                let tl::enums::payments::StarsStatus::Status(s) = self
                    .invoke_rpc(&tl::functions::payments::GetStarsStatus { ton, peer })
                    .await?;
                self.cache_tl_peers(&s.users, &s.chats).await;
                let (balance_amount, balance_nanos, is_ton) = convert_stars_amount(&s.balance);
                Ok(StarsQueryResult::Status(StarsBalanceInfo {
                    balance_amount,
                    balance_nanos,
                    ton: is_ton || ton,
                }))
            }
            StarsQuery::Transactions {
                peer_id,
                ton,
                inbound,
                outbound,
                offset,
                limit,
            } => {
                let peer = self.resolve_optional_input_peer(peer_id.as_ref()).await?;
                let tl::enums::payments::StarsStatus::Status(s) = self
                    .invoke_rpc(&tl::functions::payments::GetStarsTransactions {
                        inbound,
                        outbound,
                        ascending: false,
                        ton,
                        subscription_id: None,
                        peer,
                        offset,
                        limit: i32::try_from(limit).unwrap_or(50).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&s.users, &s.chats).await;
                let (balance_amount, balance_nanos, is_ton) = convert_stars_amount(&s.balance);
                let transactions = s
                    .history
                    .unwrap_or_default()
                    .into_iter()
                    .map(|tl::enums::StarsTransaction::Transaction(t)| {
                        let (amount, nanos, _) = convert_stars_amount(&t.amount);
                        StarsTransactionInfo {
                            id: t.id,
                            amount,
                            nanos,
                            date: i64::from(t.date),
                            peer_label: stars_tx_peer_label(&t.peer),
                            peer_id: stars_tx_peer_id(&t.peer),
                            title: t.title,
                            description: t.description,
                            refund: t.refund,
                            pending: t.pending,
                            failed: t.failed,
                        }
                    })
                    .collect();
                Ok(StarsQueryResult::Transactions {
                    balance: StarsBalanceInfo {
                        balance_amount,
                        balance_nanos,
                        ton: is_ton || ton,
                    },
                    transactions,
                    next_offset: s.next_offset,
                })
            }
            StarsQuery::Subscriptions { peer_id, offset } => {
                let peer = self.resolve_optional_input_peer(peer_id.as_ref()).await?;
                let tl::enums::payments::StarsStatus::Status(s) = self
                    .invoke_rpc(&tl::functions::payments::GetStarsSubscriptions {
                        missing_balance: false,
                        peer,
                        offset,
                    })
                    .await?;
                self.cache_tl_peers(&s.users, &s.chats).await;
                let (balance_amount, balance_nanos, is_ton) = convert_stars_amount(&s.balance);
                let subscriptions = s
                    .subscriptions
                    .unwrap_or_default()
                    .into_iter()
                    .map(|tl::enums::StarsSubscription::Subscription(sub)| {
                        let tl::enums::StarsSubscriptionPricing::Pricing(pricing) = sub.pricing;
                        StarsSubscriptionInfo {
                            id: sub.id,
                            peer_id: tl_peer_to_canonical(&sub.peer),
                            title: sub.title,
                            until_date: i64::from(sub.until_date),
                            canceled: sub.canceled,
                            can_refulfill: sub.can_refulfill,
                            amount: pricing.amount,
                            period: pricing.period,
                        }
                    })
                    .collect();
                Ok(StarsQueryResult::Subscriptions {
                    balance: StarsBalanceInfo {
                        balance_amount,
                        balance_nanos,
                        ton: is_ton,
                    },
                    subscriptions,
                    next_offset: s.subscriptions_next_offset,
                })
            }
            StarsQuery::TopupOptions => {
                let raw = self
                    .invoke_rpc(&tl::functions::payments::GetStarsTopupOptions {})
                    .await?;
                let options = raw
                    .into_iter()
                    .map(
                        |tl::enums::StarsTopupOption::Option(o)| StarsTopupOptionInfo {
                            amount: o.stars,
                            currency: o.currency,
                            amount_minor_units: o.amount,
                            store_product: o.store_product,
                            extended: o.extended,
                        },
                    )
                    .collect();
                Ok(StarsQueryResult::TopupOptions { options })
            }
            StarsQuery::AvailableGifts => {
                let res = self
                    .invoke_rpc(&tl::functions::payments::GetStarGifts { hash: 0 })
                    .await?;
                let gifts = match res {
                    tl::enums::payments::StarGifts::Gifts(g) => {
                        g.gifts.into_iter().map(convert_star_gift).collect()
                    }
                    tl::enums::payments::StarGifts::NotModified => Vec::new(),
                };
                Ok(StarsQueryResult::AvailableGifts { gifts })
            }
            StarsQuery::SavedGifts {
                peer_id,
                offset,
                limit,
            } => {
                let peer = self.resolve_optional_input_peer(peer_id.as_ref()).await?;
                let tl::enums::payments::SavedStarGifts::Gifts(res) = self
                    .invoke_rpc(&tl::functions::payments::GetSavedStarGifts {
                        exclude_unsaved: false,
                        exclude_saved: false,
                        exclude_unlimited: false,
                        exclude_unique: false,
                        sort_by_value: false,
                        exclude_upgradable: false,
                        exclude_unupgradable: false,
                        peer_color_available: false,
                        exclude_hosted: false,
                        peer,
                        collection_id: None,
                        offset,
                        limit: i32::try_from(limit).unwrap_or(50).clamp(1, 100),
                    })
                    .await?;
                self.cache_tl_peers(&res.users, &res.chats).await;
                let gifts = res.gifts.into_iter().map(convert_saved_star_gift).collect();
                Ok(StarsQueryResult::SavedGifts {
                    count: res.count,
                    gifts,
                    next_offset: res.next_offset,
                })
            }
        }
    }

    async fn inspect_saved_star_gift(
        &self,
        target: &SavedGiftTarget,
    ) -> Result<Option<SavedStarGiftInfo>, SecurityError> {
        let input = self.saved_gift_target_to_tl(target).await?;
        let res = self
            .invoke_rpc(&tl::functions::payments::GetSavedStarGift {
                stargift: vec![input],
            })
            .await;
        match res {
            Ok(tl::enums::payments::SavedStarGifts::Gifts(g)) => {
                self.cache_tl_peers(&g.users, &g.chats).await;
                if let Some(first) = g.gifts.into_iter().next() {
                    return Ok(Some(convert_saved_star_gift(first)));
                }
            }
            Err(err) => {
                if !matches!(target, SavedGiftTarget::Slug { .. })
                    || err.reason == SecurityReason::FloodWait
                {
                    return Err(err);
                }
            }
        }
        if let SavedGiftTarget::Slug { slug } = target {
            let tl::enums::payments::UniqueStarGift::Gift(ug) = self
                .invoke_rpc(&tl::functions::payments::GetUniqueStarGift { slug: slug.clone() })
                .await?;
            self.cache_tl_peers(&ug.users, &[]).await;
            let embedded_peer_ids = extract_star_gift_embedded_peers(&ug.gift);
            return Ok(Some(SavedStarGiftInfo {
                saved_id: None,
                msg_id: None,
                from_id: None,
                embedded_peer_ids,
                date: 0,
                gift: convert_star_gift(ug.gift),
                message: None,
                unsaved: false,
                convert_stars: None,
            }));
        }
        Ok(None)
    }

    async fn stars_action(&self, action: StarsAction) -> Result<StarsActionOutcome, SecurityError> {
        match action {
            StarsAction::PaidReaction {
                chat_id,
                message_id,
                count,
                privacy,
            } => {
                if count <= 0 {
                    return Err(SecurityError::new(
                        SecurityReason::InvalidInput,
                        "paid reaction star count must be positive",
                    ));
                }
                let peer_ref = self.resolve_peer_ref(&chat_id).await?;
                let private = Some(self.paid_privacy_to_tl(&privacy).await?);
                self.invoke_rpc(&tl::functions::messages::SendPaidReaction {
                    peer: peer_ref.into(),
                    msg_id: message_id,
                    count,
                    random_id: rand_id(),
                    private,
                })
                .await?;
                Ok(StarsActionOutcome {
                    ok: true,
                    detail: format!(
                        "sent {count} Stars paid reaction on {chat_id} msg {message_id}"
                    ),
                })
            }
            StarsAction::Subscription {
                peer_id,
                subscription_id,
                canceled,
            } => {
                let peer = self.resolve_optional_input_peer(peer_id.as_ref()).await?;
                let ok = self
                    .invoke_rpc(&tl::functions::payments::ChangeStarsSubscription {
                        peer,
                        subscription_id: subscription_id.clone(),
                        canceled: Some(canceled),
                    })
                    .await?;
                Ok(StarsActionOutcome {
                    ok,
                    detail: format!("subscription {subscription_id} canceled={canceled}"),
                })
            }
            StarsAction::SaveGift { target, unsave } => {
                let stargift = self.saved_gift_target_to_tl(&target).await?;
                let ok = self
                    .invoke_rpc(&tl::functions::payments::SaveStarGift { unsave, stargift })
                    .await?;
                Ok(StarsActionOutcome {
                    ok,
                    detail: format!("star gift unsaved={unsave}"),
                })
            }
            StarsAction::ConvertGift { target } => {
                let stargift = self.saved_gift_target_to_tl(&target).await?;
                let ok = self
                    .invoke_rpc(&tl::functions::payments::ConvertStarGift { stargift })
                    .await?;
                Ok(StarsActionOutcome {
                    ok,
                    detail: "star gift converted to Stars".to_string(),
                })
            }
        }
    }

    async fn get_message_by_global_id(&self, message_id: i64) -> Result<Message, SecurityError> {
        self.get_message_by_global_id_impl(message_id).await
    }

    async fn transcribe_audio(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<AudioTranscription, SecurityError> {
        self.transcribe_audio_impl(chat_id, message_id).await
    }

    async fn rate_transcribed_audio(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        transcription_id: i64,
        good: bool,
    ) -> Result<AudioTranscriptionRating, SecurityError> {
        self.rate_transcribed_audio_impl(chat_id, message_id, transcription_id, good)
            .await
    }

    async fn translate_message(
        &self,
        chat_id: Option<&CanonicalChatId>,
        message_ids: Option<&[i64]>,
        text: Option<&str>,
        to_lang: &str,
    ) -> Result<TranslateMessageResult, SecurityError> {
        self.translate_message_impl(chat_id, message_ids, text, to_lang)
            .await
    }

    async fn export_message_link(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        grouped: bool,
        thread: bool,
    ) -> Result<ExportedMessageLinkInfo, SecurityError> {
        self.export_message_link_impl(chat_id, message_id, grouped, thread)
            .await
    }

    async fn get_message_read_participants(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<Vec<MessageReadParticipant>, SecurityError> {
        self.get_message_read_participants_impl(chat_id, message_id)
            .await
    }

    async fn get_outbox_read_date(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<OutboxReadDateInfo, SecurityError> {
        self.get_outbox_read_date_impl(chat_id, message_id).await
    }

    async fn get_message_reactions_list(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        reaction: Option<&str>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<MessageReactionsPage, SecurityError> {
        self.get_message_reactions_list_impl(chat_id, message_id, reaction, offset, limit)
            .await
    }

    async fn get_discussion_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<DiscussionThreadData, SecurityError> {
        self.get_discussion_message_impl(chat_id, message_id).await
    }

    async fn read_messages_scoped(
        &self,
        chat_id: &CanonicalChatId,
        scope: &ReadMessagesScope,
    ) -> Result<Vec<Message>, SecurityError> {
        self.read_messages_scoped_impl(chat_id, scope).await
    }

    async fn download_profile_photo_bytes(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        max_bytes: u64,
    ) -> Result<DownloadedMedia, SecurityError> {
        self.download_profile_photo_bytes_impl(chat_id, size, max_bytes)
            .await
    }

    async fn download_profile_photo(
        &self,
        chat_id: &CanonicalChatId,
        size: ProfilePhotoSize,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        self.download_profile_photo_impl(chat_id, size, dest_path)
            .await
    }

    async fn get_reaction_catalog_by_mode(
        &self,
        mode: ReactionCatalogMode,
        limit: usize,
    ) -> Result<Vec<String>, SecurityError> {
        self.get_reaction_catalog_by_mode_impl(mode, limit).await
    }

    async fn get_poll_voters(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        option_index: Option<usize>,
        offset: Option<&str>,
        limit: usize,
    ) -> Result<PollVotersPage, SecurityError> {
        self.get_poll_voters_impl(chat_id, message_id, option_index, offset, limit)
            .await
    }

    async fn list_unread_dialogs(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadDialogCandidate>, SecurityError> {
        self.list_unread_dialogs_impl(limit).await
    }

    async fn list_saved_dialogs(
        &self,
        limit: usize,
    ) -> Result<Vec<SavedDialogEntry>, SecurityError> {
        self.list_saved_dialogs_impl(limit).await
    }

    async fn list_discussion_groups(
        &self,
        limit: usize,
    ) -> Result<Vec<DiscussionGroupInfo>, SecurityError> {
        self.list_discussion_groups_impl(limit).await
    }

    async fn list_contact_request_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<ContactRequestCandidate>, SecurityError> {
        self.list_contact_request_candidates_impl(limit).await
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

impl GrammersBackend {
    async fn resolve_optional_input_peer(
        &self,
        peer_id: Option<&CanonicalChatId>,
    ) -> Result<tl::enums::InputPeer, SecurityError> {
        match peer_id {
            Some(cid) => Ok(self.resolve_peer_ref(cid).await?.into()),
            None => Ok(tl::enums::InputPeer::PeerSelf),
        }
    }

    async fn resolve_input_users_from_refs(
        &self,
        refs: &[PeerRef],
    ) -> Result<Vec<tl::enums::InputUser>, SecurityError> {
        let mut out = Vec::with_capacity(refs.len());
        for r in refs {
            let resolved = self.resolve_peer(r).await?;
            let peer_ref = self.resolve_peer_ref(&resolved.chat_id).await?;
            out.push(ref_to_input_user(peer_ref)?);
        }
        Ok(out)
    }

    async fn resolve_input_users_from_canonical(
        &self,
        ids: &[CanonicalChatId],
    ) -> Result<Vec<tl::enums::InputUser>, SecurityError> {
        let mut out = Vec::with_capacity(ids.len());
        for cid in ids {
            let peer_ref = self.resolve_peer_ref(cid).await?;
            out.push(ref_to_input_user(peer_ref)?);
        }
        Ok(out)
    }

    async fn upload_input_chat_photo(
        &self,
        photo_path: &Path,
    ) -> Result<tl::enums::InputChatPhoto, SecurityError> {
        let uploaded = self.upload_file_with_timeout(photo_path).await?;
        Ok(tl::enums::InputChatPhoto::InputChatUploadedPhoto(
            tl::types::InputChatUploadedPhoto {
                file: Some(uploaded.raw),
                video: None,
                video_start_ts: None,
                video_emoji_markup: None,
            },
        ))
    }

    async fn upload_story_input_media(
        &self,
        file_path: &Path,
    ) -> Result<tl::enums::InputMedia, SecurityError> {
        let uploaded = self.upload_file_with_timeout(file_path).await?;
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if matches!(ext.as_str(), "mp4" | "mov" | "webm" | "mkv") {
            let file_name = file_path
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_else(|| "story.mp4".to_string());
            Ok(tl::enums::InputMedia::UploadedDocument(
                tl::types::InputMediaUploadedDocument {
                    nosound_video: false,
                    force_file: false,
                    spoiler: false,
                    file: uploaded.raw,
                    thumb: None,
                    mime_type: "video/mp4".to_string(),
                    attributes: vec![
                        tl::enums::DocumentAttribute::Filename(
                            tl::types::DocumentAttributeFilename { file_name },
                        ),
                        tl::enums::DocumentAttribute::Video(tl::types::DocumentAttributeVideo {
                            round_message: false,
                            supports_streaming: true,
                            nosound: false,
                            duration: 0.0,
                            w: 1080,
                            h: 1920,
                            preload_prefix_size: None,
                            video_start_ts: None,
                            video_codec: None,
                        }),
                    ],
                    stickers: None,
                    video_cover: None,
                    video_timestamp: None,
                    ttl_seconds: None,
                },
            ))
        } else {
            Ok(tl::enums::InputMedia::UploadedPhoto(
                tl::types::InputMediaUploadedPhoto {
                    spoiler: false,
                    live_photo: false,
                    file: uploaded.raw,
                    stickers: None,
                    ttl_seconds: None,
                    video: None,
                },
            ))
        }
    }

    async fn privacy_rule_to_tl(
        &self,
        rule: &PrivacyRuleSpec,
    ) -> Result<tl::enums::InputPrivacyRule, SecurityError> {
        Ok(match rule {
            PrivacyRuleSpec::AllowAll => tl::enums::InputPrivacyRule::InputPrivacyValueAllowAll,
            PrivacyRuleSpec::AllowContacts => {
                tl::enums::InputPrivacyRule::InputPrivacyValueAllowContacts
            }
            PrivacyRuleSpec::DisallowAll => {
                tl::enums::InputPrivacyRule::InputPrivacyValueDisallowAll
            }
            PrivacyRuleSpec::DisallowContacts => {
                tl::enums::InputPrivacyRule::InputPrivacyValueDisallowContacts
            }
            PrivacyRuleSpec::AllowUsers { user_ids } => {
                let users = self.resolve_input_users_from_canonical(user_ids).await?;
                tl::enums::InputPrivacyRule::InputPrivacyValueAllowUsers(
                    tl::types::InputPrivacyValueAllowUsers { users },
                )
            }
            PrivacyRuleSpec::DisallowUsers { user_ids } => {
                let users = self.resolve_input_users_from_canonical(user_ids).await?;
                tl::enums::InputPrivacyRule::InputPrivacyValueDisallowUsers(
                    tl::types::InputPrivacyValueDisallowUsers { users },
                )
            }
            PrivacyRuleSpec::AllowChatParticipants { chat_ids } => {
                let chats = canonical_chat_raw_ids(chat_ids)?;
                tl::enums::InputPrivacyRule::InputPrivacyValueAllowChatParticipants(
                    tl::types::InputPrivacyValueAllowChatParticipants { chats },
                )
            }
            PrivacyRuleSpec::DisallowChatParticipants { chat_ids } => {
                let chats = canonical_chat_raw_ids(chat_ids)?;
                tl::enums::InputPrivacyRule::InputPrivacyValueDisallowChatParticipants(
                    tl::types::InputPrivacyValueDisallowChatParticipants { chats },
                )
            }
            PrivacyRuleSpec::AllowCloseFriends => {
                tl::enums::InputPrivacyRule::InputPrivacyValueAllowCloseFriends
            }
            PrivacyRuleSpec::AllowPremium => {
                tl::enums::InputPrivacyRule::InputPrivacyValueAllowPremium
            }
            PrivacyRuleSpec::AllowBots => tl::enums::InputPrivacyRule::InputPrivacyValueAllowBots,
            PrivacyRuleSpec::DisallowBots => {
                tl::enums::InputPrivacyRule::InputPrivacyValueDisallowBots
            }
        })
    }

    async fn paid_privacy_to_tl(
        &self,
        mode: &PaidReactionPrivacyMode,
    ) -> Result<tl::enums::PaidReactionPrivacy, SecurityError> {
        Ok(match mode {
            PaidReactionPrivacyMode::Default => tl::enums::PaidReactionPrivacy::Default,
            PaidReactionPrivacyMode::Anonymous => tl::enums::PaidReactionPrivacy::Anonymous,
            PaidReactionPrivacyMode::Peer { peer_id } => {
                let peer_ref = self.resolve_peer_ref(peer_id).await?;
                tl::enums::PaidReactionPrivacy::Peer(tl::types::PaidReactionPrivacyPeer {
                    peer: peer_ref.into(),
                })
            }
        })
    }

    async fn saved_gift_target_to_tl(
        &self,
        target: &SavedGiftTarget,
    ) -> Result<tl::enums::InputSavedStarGift, SecurityError> {
        Ok(match target {
            SavedGiftTarget::UserMessage { msg_id } => {
                tl::enums::InputSavedStarGift::User(tl::types::InputSavedStarGiftUser {
                    msg_id: *msg_id,
                })
            }
            SavedGiftTarget::ChatSaved { peer_id, saved_id } => {
                let peer_ref = self.resolve_peer_ref(peer_id).await?;
                tl::enums::InputSavedStarGift::Chat(tl::types::InputSavedStarGiftChat {
                    peer: peer_ref.into(),
                    saved_id: *saved_id,
                })
            }
            SavedGiftTarget::Slug { slug } => {
                tl::enums::InputSavedStarGift::Slug(tl::types::InputSavedStarGiftSlug {
                    slug: slug.clone(),
                })
            }
        })
    }
}

pub(crate) fn ref_to_input_channel(
    peer_ref: GrPeerRef,
) -> Result<tl::enums::InputChannel, SecurityError> {
    match tl::enums::InputPeer::from(peer_ref) {
        tl::enums::InputPeer::Channel(ch) => {
            Ok(tl::enums::InputChannel::Channel(tl::types::InputChannel {
                channel_id: ch.channel_id,
                access_hash: ch.access_hash,
            }))
        }
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "operation requires a supergroup or channel",
        )),
    }
}

pub(crate) fn ref_to_input_user(
    peer_ref: GrPeerRef,
) -> Result<tl::enums::InputUser, SecurityError> {
    match tl::enums::InputPeer::from(peer_ref) {
        tl::enums::InputPeer::PeerSelf => Ok(tl::enums::InputUser::UserSelf),
        tl::enums::InputPeer::User(u) => Ok(tl::enums::InputUser::User(tl::types::InputUser {
            user_id: u.user_id,
            access_hash: u.access_hash,
        })),
        _ => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "operation requires a user peer",
        )),
    }
}

fn canonical_chat_raw_ids(ids: &[CanonicalChatId]) -> Result<Vec<i64>, SecurityError> {
    ids.iter()
        .map(|cid| {
            if !cid.is_basic_group() && !cid.is_supergroup_or_channel() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("chat id {cid} is not a group or channel"),
                ));
            }
            canonical_id_to_grammers_peer_id(cid)?
                .bare_id()
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        format!("chat id {cid} has no bare numeric id"),
                    )
                })
        })
        .collect()
}

/// Extracts `(old basic group id, new supergroup id)` from a deactivated basic group that
/// Telegram reports as migrated to a channel.
pub(crate) fn tl_chat_migration_pair(
    chat: &tl::enums::Chat,
) -> Option<(CanonicalChatId, CanonicalChatId)> {
    let tl::enums::Chat::Chat(basic) = chat else {
        return None;
    };
    let tl::enums::InputChannel::Channel(target) = basic.migrated_to.as_ref()? else {
        return None;
    };
    let old = CanonicalChatId::from_parts(PeerKind::BasicGroup, basic.id).ok()?;
    let new = CanonicalChatId::from_parts(PeerKind::Supergroup, target.channel_id).ok()?;
    Some((old, new))
}

pub(crate) fn tl_chat_to_canonical(
    chat: &tl::enums::Chat,
) -> Option<(CanonicalChatId, Option<String>)> {
    match chat {
        tl::enums::Chat::Empty(_) => None,
        tl::enums::Chat::Chat(c) => CanonicalChatId::from_parts(PeerKind::BasicGroup, c.id)
            .ok()
            .map(|id| (id, Some(c.title.clone()))),
        tl::enums::Chat::Forbidden(c) => CanonicalChatId::from_parts(PeerKind::BasicGroup, c.id)
            .ok()
            .map(|id| (id, Some(c.title.clone()))),
        tl::enums::Chat::Channel(ch) => {
            let kind = if ch.megagroup {
                PeerKind::Supergroup
            } else {
                PeerKind::Channel
            };
            CanonicalChatId::from_parts(kind, ch.id)
                .ok()
                .map(|id| (id, Some(ch.title.clone())))
        }
        tl::enums::Chat::ChannelForbidden(ch) => {
            let kind = if ch.megagroup {
                PeerKind::Supergroup
            } else {
                PeerKind::Channel
            };
            CanonicalChatId::from_parts(kind, ch.id)
                .ok()
                .map(|id| (id, Some(ch.title.clone())))
        }
        tl::enums::Chat::Community(c) => CanonicalChatId::from_parts(PeerKind::Supergroup, c.id)
            .ok()
            .map(|id| (id, Some(c.title.clone()))),
        tl::enums::Chat::CommunityForbidden(c) => {
            CanonicalChatId::from_parts(PeerKind::Supergroup, c.id)
                .ok()
                .map(|id| (id, Some(c.title.clone())))
        }
    }
}

fn chat_invite_to_canonical(
    invite: &tl::enums::ChatInvite,
) -> Option<(CanonicalChatId, Option<String>)> {
    match invite {
        tl::enums::ChatInvite::Already(a) => tl_chat_to_canonical(&a.chat),
        tl::enums::ChatInvite::Peek(p) => tl_chat_to_canonical(&p.chat),
        tl::enums::ChatInvite::Invite(_) => None,
    }
}

fn first_chat_from_updates(
    updates: &tl::enums::Updates,
) -> (Option<CanonicalChatId>, Option<String>) {
    let chats = match updates {
        tl::enums::Updates::Updates(u) => &u.chats,
        tl::enums::Updates::Combined(u) => &u.chats,
        _ => return (None, None),
    };
    chats
        .iter()
        .find_map(tl_chat_to_canonical)
        .map_or((None, None), |(id, title)| (Some(id), title))
}

fn abs_val_current(v: &tl::enums::StatsAbsValueAndPrev) -> f64 {
    let tl::enums::StatsAbsValueAndPrev::Prev(inner) = v;
    inner.current
}

fn chat_permissions_to_banned_rights(p: &ChatPermissionsConfig) -> tl::enums::ChatBannedRights {
    tl::enums::ChatBannedRights::Rights(tl::types::ChatBannedRights {
        view_messages: !p.view_messages,
        send_messages: !p.send_messages,
        send_media: !p.send_media,
        send_stickers: !p.send_stickers,
        send_gifs: !p.send_gifs,
        send_games: !p.send_games,
        send_inline: !p.send_inline,
        embed_links: !p.embed_links,
        send_polls: !p.send_polls,
        change_info: !p.change_info,
        invite_users: !p.invite_users,
        pin_messages: !p.pin_messages,
        manage_topics: !p.manage_topics,
        send_photos: !p.send_media,
        send_videos: !p.send_media,
        send_roundvideos: !p.send_media,
        send_audios: !p.send_media,
        send_voices: !p.send_media,
        send_docs: !p.send_media,
        send_plain: !p.send_messages,
        edit_rank: false,
        send_reactions: false,
        manage_linked_peers: false,
        until_date: p.until_date,
    })
}

fn full_ban_rights(until_date: i32) -> tl::enums::ChatBannedRights {
    chat_permissions_to_banned_rights(&ChatPermissionsConfig {
        view_messages: false,
        send_messages: false,
        send_media: false,
        send_stickers: false,
        send_gifs: false,
        send_games: false,
        send_inline: false,
        embed_links: false,
        send_polls: false,
        change_info: false,
        invite_users: false,
        pin_messages: false,
        manage_topics: false,
        until_date,
    })
}

fn unbanned_rights() -> tl::enums::ChatBannedRights {
    chat_permissions_to_banned_rights(&ChatPermissionsConfig {
        change_info: true,
        pin_messages: true,
        manage_topics: true,
        ..ChatPermissionsConfig::default()
    })
}

fn admin_rights_to_tl(r: &ChatAdminRightsConfig) -> tl::enums::ChatAdminRights {
    tl::enums::ChatAdminRights::Rights(tl::types::ChatAdminRights {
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
        other: r.other,
        manage_topics: r.manage_topics,
        post_stories: r.post_stories,
        edit_stories: r.edit_stories,
        delete_stories: r.delete_stories,
        manage_direct_messages: false,
        manage_ranks: false,
        manage_linked_peers: false,
        manage_welcome_messages: false,
    })
}

fn convert_tl_forum_topic(t: tl::enums::ForumTopic) -> Option<ForumTopic> {
    match t {
        tl::enums::ForumTopic::Topic(ft) => Some(ForumTopic {
            id: ft.id,
            title: ft.title,
            icon_emoji_id: ft.icon_emoji_id,
            closed: ft.closed,
            pinned: ft.pinned,
            unread_count: u32::try_from(ft.unread_count).unwrap_or(0),
            from_id: tl_peer_to_canonical(&ft.from_id),
        }),
        tl::enums::ForumTopic::Deleted(_) => None,
    }
}

fn convert_admin_log_event(
    tl::enums::ChannelAdminLogEvent::Event(ev): tl::enums::ChannelAdminLogEvent,
) -> Result<ChatAdminLogEntry, SecurityError> {
    let user_id = CanonicalChatId::from_parts(PeerKind::User, ev.user_id)?;
    let (action, embedded_peer_ids) = summarize_admin_log_action(&ev.action);
    Ok(ChatAdminLogEntry {
        id: ev.id,
        date: i64::from(ev.date),
        user_id,
        action,
        embedded_peer_ids,
    })
}

fn extract_story_feed_peer_id(peer: &tl::enums::Peer) -> Result<CanonicalChatId, SecurityError> {
    tl_peer_to_canonical(peer).ok_or_else(|| {
        SecurityError::new(
            SecurityReason::UpstreamError,
            "story feed entry contained an invalid peer id",
        )
    })
}

fn convert_exported_invite(
    inv: tl::enums::ExportedChatInvite,
) -> Result<Option<InviteLinkInfo>, SecurityError> {
    match inv {
        tl::enums::ExportedChatInvite::ChatInviteExported(i) => {
            let admin_id = CanonicalChatId::from_parts(PeerKind::User, i.admin_id)?;
            Ok(Some(InviteLinkInfo {
                link: i.link,
                admin_id,
                date: i64::from(i.date),
                expire_date: i.expire_date.map(i64::from),
                usage_limit: i.usage_limit,
                usage: i.usage.unwrap_or(0),
                request_needed: i.request_needed,
                requested: i.requested,
                revoked: i.revoked,
                permanent: i.permanent,
                title: i.title,
            }))
        }
        tl::enums::ExportedChatInvite::ChatInvitePublicJoinRequests => Ok(None),
    }
}

fn encode_report_option(option: &[u8]) -> String {
    format!("hex:{}", hex::encode(option))
}

fn decode_report_option(raw: &str) -> Result<Vec<u8>, SecurityError> {
    if let Some(hex_str) = raw.strip_prefix("hex:") {
        return hex::decode(hex_str).map_err(|err| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("invalid hex report option: {err}"),
            )
        });
    }
    Ok(raw.as_bytes().to_vec())
}

fn convert_report_result(res: tl::enums::ReportResult) -> ReportOutcome {
    match res {
        tl::enums::ReportResult::Reported => ReportOutcome {
            status: "reported".to_string(),
            detail: Some("report submitted".to_string()),
            options: Vec::new(),
        },
        tl::enums::ReportResult::ChooseOption(c) => ReportOutcome {
            status: "choose_option".to_string(),
            detail: Some(c.title),
            options: c
                .options
                .into_iter()
                .map(|tl::enums::MessageReportOption::Option(o)| {
                    format!("{}:{}", o.text, encode_report_option(&o.option))
                })
                .collect(),
        },
        tl::enums::ReportResult::AddComment(c) => ReportOutcome {
            status: "add_comment".to_string(),
            detail: Some(format!("comment required (optional={})", c.optional)),
            options: vec![encode_report_option(&c.option)],
        },
    }
}

fn story_privacy_to_rules(
    privacy: StoryPrivacyKind,
) -> Result<Vec<tl::enums::InputPrivacyRule>, SecurityError> {
    match privacy {
        StoryPrivacyKind::Everyone => {
            Ok(vec![tl::enums::InputPrivacyRule::InputPrivacyValueAllowAll])
        }
        StoryPrivacyKind::Contacts => Ok(vec![
            tl::enums::InputPrivacyRule::InputPrivacyValueAllowContacts,
        ]),
        StoryPrivacyKind::CloseFriends => Ok(vec![
            tl::enums::InputPrivacyRule::InputPrivacyValueAllowCloseFriends,
        ]),
        StoryPrivacyKind::SelectedContacts => Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "selected_contacts story privacy is not supported without explicit allow_user_ids",
        )),
    }
}

fn convert_tl_media_meta(media: &tl::enums::MessageMedia) -> Option<MediaMeta> {
    match media {
        tl::enums::MessageMedia::Empty => None,
        tl::enums::MessageMedia::Photo(_) => Some(MediaMeta {
            kind: MediaKind::Photo,
            file_name: None,
            mime_type: Some("image/jpeg".to_string()),
            size_bytes: None,
            duration_secs: None,
            width: None,
            height: None,
        }),
        tl::enums::MessageMedia::Document(doc) => Some(raw_document_meta(doc, false)),
        _ => Some(MediaMeta {
            kind: MediaKind::Other,
            file_name: None,
            mime_type: None,
            size_bytes: None,
            duration_secs: None,
            width: None,
            height: None,
        }),
    }
}

fn convert_tl_story_item(
    default_peer: &CanonicalChatId,
    item: tl::enums::StoryItem,
) -> Option<StoryItemInfo> {
    match item {
        tl::enums::StoryItem::Item(s) => {
            let from_id = s.from_id.as_ref().and_then(tl_peer_to_canonical);
            let fwd_from_id = s.fwd_from.as_ref().and_then(|fh| {
                let tl::enums::StoryFwdHeader::Header(h) = fh;
                h.from.as_ref().and_then(tl_peer_to_canonical)
            });
            let (views_count, reactions_count) = match s.views {
                Some(tl::enums::StoryViews::Views(v)) => (Some(v.views_count), v.reactions_count),
                None => (None, None),
            };
            Some(StoryItemInfo {
                id: s.id,
                peer_id: default_peer.clone(),
                from_id,
                fwd_from_id,
                date: i64::from(s.date),
                expire_date: i64::from(s.expire_date),
                caption: s.caption,
                entities: s
                    .entities
                    .as_deref()
                    .map(tl_to_entities)
                    .unwrap_or_default(),
                media: convert_tl_media_meta(&s.media),
                pinned: s.pinned,
                public: s.public,
                views_count,
                reactions_count,
            })
        }
        tl::enums::StoryItem::Deleted(_) | tl::enums::StoryItem::Skipped(_) => None,
    }
}

fn extract_story_ids_from_updates(updates: &tl::enums::Updates) -> Vec<i32> {
    let slice: &[tl::enums::Update] = match updates {
        tl::enums::Updates::Updates(u) => &u.updates,
        tl::enums::Updates::Combined(u) => &u.updates,
        tl::enums::Updates::UpdateShort(u) => std::slice::from_ref(&u.update),
        _ => return Vec::new(),
    };
    slice
        .iter()
        .filter_map(|up| match up {
            tl::enums::Update::Story(us) => Some(us.story.id()),
            _ => None,
        })
        .collect()
}

pub(crate) fn reaction_label(r: &tl::enums::Reaction) -> Option<String> {
    match r {
        tl::enums::Reaction::Emoji(e) => Some(e.emoticon.clone()),
        tl::enums::Reaction::CustomEmoji(c) => Some(format!("custom:{}", c.document_id)),
        tl::enums::Reaction::Paid => Some("paid".to_string()),
        tl::enums::Reaction::Empty => None,
    }
}

fn select_profile_photos_to_delete(
    photos: &[tl::enums::Photo],
    photo_ids: &[i64],
) -> Result<Vec<tl::enums::InputPhoto>, SecurityError> {
    let to_delete: Vec<tl::enums::InputPhoto> = photos
        .iter()
        .filter_map(|p| match p {
            tl::enums::Photo::Photo(ph) if photo_ids.is_empty() || photo_ids.contains(&ph.id) => {
                Some(tl::enums::InputPhoto::Photo(tl::types::InputPhoto {
                    id: ph.id,
                    access_hash: ph.access_hash,
                    file_reference: ph.file_reference.clone(),
                }))
            }
            _ => None,
        })
        .collect();
    if !photo_ids.is_empty() && to_delete.is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "none of the specified photo_ids were found in recent profile photos",
        ));
    }
    Ok(to_delete)
}

/// Converts a TL `StickerSet` header into `StickerSetSummary`.
///
/// `animated` and `video` remain `false` because Telegram moved animated/video format flags
/// off `tl::types::StickerSet` onto individual sticker documents' attributes/MIME types.
fn convert_sticker_set_summary(set: tl::enums::StickerSet) -> StickerSetSummary {
    let tl::enums::StickerSet::Set(s) = set;
    StickerSetSummary {
        id: s.id,
        short_name: s.short_name,
        title: s.title,
        count: s.count,
        animated: false,
        video: false,
        emojis: s.emojis,
    }
}

fn convert_sticker_doc(doc: tl::enums::Document) -> Option<StickerItemInfo> {
    match doc {
        tl::enums::Document::Document(d) => {
            let mut alt = String::new();
            for attr in d.attributes {
                if let tl::enums::DocumentAttribute::Sticker(st) = attr {
                    alt = st.alt;
                    break;
                }
            }
            Some(StickerItemInfo {
                id: d.id,
                access_hash: d.access_hash,
                file_reference_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    &d.file_reference,
                ),
                alt,
                mime_type: d.mime_type,
            })
        }
        tl::enums::Document::Empty(_) => None,
    }
}

fn global_privacy_from_tl(gp: &tl::enums::GlobalPrivacySettings) -> GlobalPrivacyInfo {
    let tl::enums::GlobalPrivacySettings::Settings(s) = gp;
    GlobalPrivacyInfo {
        archive_and_mute_new_noncontact_peers: s.archive_and_mute_new_noncontact_peers,
        keep_archived_unmuted: s.keep_archived_unmuted,
        keep_archived_folders: s.keep_archived_folders,
        hide_read_marks: s.hide_read_marks,
        new_noncontact_peers_require_premium: s.new_noncontact_peers_require_premium,
        display_gifts_button: s.display_gifts_button,
        noncontact_peers_paid_stars: s.noncontact_peers_paid_stars,
    }
}

fn global_privacy_to_tl(
    gp: &GlobalPrivacyInfo,
    disallowed_gifts: Option<tl::enums::DisallowedGiftsSettings>,
) -> tl::enums::GlobalPrivacySettings {
    tl::enums::GlobalPrivacySettings::Settings(tl::types::GlobalPrivacySettings {
        archive_and_mute_new_noncontact_peers: gp.archive_and_mute_new_noncontact_peers,
        keep_archived_unmuted: gp.keep_archived_unmuted,
        keep_archived_folders: gp.keep_archived_folders,
        hide_read_marks: gp.hide_read_marks,
        new_noncontact_peers_require_premium: gp.new_noncontact_peers_require_premium,
        display_gifts_button: gp.display_gifts_button,
        noncontact_peers_paid_stars: gp.noncontact_peers_paid_stars,
        disallowed_gifts,
    })
}

fn privacy_key_to_tl(key: PrivacyKeyKind) -> tl::enums::InputPrivacyKey {
    match key {
        PrivacyKeyKind::StatusTimestamp => tl::enums::InputPrivacyKey::StatusTimestamp,
        PrivacyKeyKind::ChatInvite => tl::enums::InputPrivacyKey::ChatInvite,
        PrivacyKeyKind::PhoneCall => tl::enums::InputPrivacyKey::PhoneCall,
        PrivacyKeyKind::PhoneP2P => tl::enums::InputPrivacyKey::PhoneP2P,
        PrivacyKeyKind::Forwards => tl::enums::InputPrivacyKey::Forwards,
        PrivacyKeyKind::ProfilePhoto => tl::enums::InputPrivacyKey::ProfilePhoto,
        PrivacyKeyKind::PhoneNumber => tl::enums::InputPrivacyKey::PhoneNumber,
        PrivacyKeyKind::AddedByPhone => tl::enums::InputPrivacyKey::AddedByPhone,
        PrivacyKeyKind::VoiceMessages => tl::enums::InputPrivacyKey::VoiceMessages,
        PrivacyKeyKind::About => tl::enums::InputPrivacyKey::About,
        PrivacyKeyKind::Birthday => tl::enums::InputPrivacyKey::Birthday,
        PrivacyKeyKind::StarGiftsAutoSave => tl::enums::InputPrivacyKey::StarGiftsAutoSave,
        PrivacyKeyKind::NoPaidMessages => tl::enums::InputPrivacyKey::NoPaidMessages,
        PrivacyKeyKind::SavedMusic => tl::enums::InputPrivacyKey::SavedMusic,
    }
}

fn extract_paid_reaction_privacy(
    updates: &tl::enums::Updates,
) -> (String, Option<CanonicalChatId>) {
    let slice: &[tl::enums::Update] = match updates {
        tl::enums::Updates::Updates(u) => &u.updates,
        tl::enums::Updates::Combined(u) => &u.updates,
        tl::enums::Updates::UpdateShort(u) => std::slice::from_ref(&u.update),
        _ => return ("default".to_string(), None),
    };
    for up in slice {
        if let tl::enums::Update::PaidReactionPrivacy(p) = up {
            return match &p.private {
                tl::enums::PaidReactionPrivacy::Default => ("default".to_string(), None),
                tl::enums::PaidReactionPrivacy::Anonymous => ("anonymous".to_string(), None),
                tl::enums::PaidReactionPrivacy::Peer(pr) => {
                    ("peer".to_string(), input_peer_to_canonical(&pr.peer))
                }
            };
        }
    }
    ("default".to_string(), None)
}

pub(crate) fn convert_tl_message_raw(
    raw: tl::enums::Message,
    fallback_chat: &CanonicalChatId,
) -> Option<Message> {
    match raw {
        tl::enums::Message::Message(m) => {
            let chat_id = tl_peer_to_canonical(&m.peer_id).unwrap_or_else(|| fallback_chat.clone());
            let sender_id = m
                .from_id
                .as_ref()
                .and_then(tl_peer_to_canonical)
                .or_else(|| {
                    if !m.out && matches!(m.peer_id, tl::enums::Peer::User(_)) {
                        tl_peer_to_canonical(&m.peer_id)
                    } else {
                        None
                    }
                });
            let via_bot_id = m
                .via_bot_id
                .and_then(|id| CanonicalChatId::from_parts(PeerKind::User, id).ok());
            let via_business_bot_id = m
                .via_business_bot_id
                .and_then(|id| CanonicalChatId::from_parts(PeerKind::User, id).ok());
            let saved_peer_id = m.saved_peer_id.as_ref().and_then(tl_peer_to_canonical);
            let entities = m
                .entities
                .as_deref()
                .map(tl_to_entities)
                .unwrap_or_default();
            let reactions = convert_tl_reactions(m.reactions.as_ref());
            let buttons = extract_inline_buttons(m.reply_markup.as_ref());
            let fact_check = m
                .factcheck
                .as_ref()
                .and_then(crate::backend::grammers_parity_read::convert_tl_fact_check);
            Some(Message {
                id: i64::from(m.id),
                chat_id,
                sender_id,
                sender_name: None,
                via_bot_id,
                via_business_bot_id,
                saved_peer_id,
                date_ts: i64::from(m.date),
                edited_ts: m.edit_date.map(i64::from),
                text: m.message,
                entities,
                reply_to: m.reply_to.as_ref().and_then(convert_tl_reply_header),
                forward_from: m.fwd_from.as_ref().map(convert_tl_fwd_header),
                media: m.media.as_ref().and_then(convert_tl_media_meta),
                reactions,
                buttons,
                fact_check,
                outgoing: m.out,
            })
        }
        _ => None,
    }
}

fn convert_business_recipients(
    spec: Option<&BusinessRecipientsSpec>,
    users: Vec<tl::enums::InputUser>,
) -> tl::enums::InputBusinessRecipients {
    match spec {
        Some(s) => {
            tl::enums::InputBusinessRecipients::Recipients(tl::types::InputBusinessRecipients {
                existing_chats: s.existing_chats,
                new_chats: s.new_chats,
                contacts: s.contacts,
                non_contacts: s.non_contacts,
                exclude_selected: s.exclude_selected,
                users: (!users.is_empty()).then_some(users),
            })
        }
        None => {
            tl::enums::InputBusinessRecipients::Recipients(tl::types::InputBusinessRecipients {
                existing_chats: false,
                new_chats: false,
                contacts: false,
                non_contacts: false,
                exclude_selected: false,
                users: None,
            })
        }
    }
}

fn convert_stars_amount(amount: &tl::enums::StarsAmount) -> (i64, i32, bool) {
    match amount {
        tl::enums::StarsAmount::Amount(a) => (a.amount, a.nanos, false),
        tl::enums::StarsAmount::StarsTonAmount(t) => (t.amount, 0, true),
    }
}

fn stars_tx_peer_id(peer: &tl::enums::StarsTransactionPeer) -> Option<CanonicalChatId> {
    match peer {
        tl::enums::StarsTransactionPeer::Peer(p) => tl_peer_to_canonical(&p.peer),
        _ => None,
    }
}

fn stars_tx_peer_label(peer: &tl::enums::StarsTransactionPeer) -> String {
    match peer {
        tl::enums::StarsTransactionPeer::Peer(p) => tl_peer_to_canonical(&p.peer)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "peer".to_string()),
        tl::enums::StarsTransactionPeer::AppStore => "app_store".to_string(),
        tl::enums::StarsTransactionPeer::PlayMarket => "play_market".to_string(),
        tl::enums::StarsTransactionPeer::PremiumBot => "premium_bot".to_string(),
        tl::enums::StarsTransactionPeer::Fragment => "fragment".to_string(),
        tl::enums::StarsTransactionPeer::Ads => "ads".to_string(),
        tl::enums::StarsTransactionPeer::Api => "api".to_string(),
        tl::enums::StarsTransactionPeer::Unsupported => "unsupported".to_string(),
    }
}

fn collect_tl_message_embedded_peers(msg: &tl::enums::Message) -> Vec<CanonicalChatId> {
    let mut peers = Vec::new();
    match msg {
        tl::enums::Message::Message(m) => {
            push_tl_peer(&mut peers, &m.peer_id);
            if let Some(ref p) = m.from_id {
                push_tl_peer(&mut peers, p);
            }
            if let Some(ref p) = m.saved_peer_id {
                push_tl_peer(&mut peers, p);
            }
            if let Some(bot_id) = m.via_bot_id {
                push_user_peer(&mut peers, bot_id);
            }
            if let Some(bot_id) = m.via_business_bot_id {
                push_user_peer(&mut peers, bot_id);
            }
            if let Some(tl::enums::MessageFwdHeader::Header(h)) = &m.fwd_from {
                if let Some(ref p) = h.from_id {
                    push_tl_peer(&mut peers, p);
                }
                if let Some(ref p) = h.saved_from_peer {
                    push_tl_peer(&mut peers, p);
                }
                if let Some(ref p) = h.saved_from_id {
                    push_tl_peer(&mut peers, p);
                }
            }
            if let Some(ref rh) = m.reply_to {
                collect_reply_peers(rh, &mut peers);
            }
            if let Some(ref ents) = m.entities {
                for ent in ents {
                    if let tl::enums::MessageEntity::MentionName(mn) = ent {
                        push_user_peer(&mut peers, mn.user_id);
                    }
                }
            }
        }
        tl::enums::Message::Service(s) => {
            push_tl_peer(&mut peers, &s.peer_id);
            if let Some(ref p) = s.from_id {
                push_tl_peer(&mut peers, p);
            }
            if let Some(ref p) = s.saved_peer_id {
                push_tl_peer(&mut peers, p);
            }
            if let Some(ref rh) = s.reply_to {
                collect_reply_peers(rh, &mut peers);
            }
        }
        tl::enums::Message::Empty(_) => {}
    }
    peers
}

fn collect_peer_infos(users: &[tl::enums::User], chats: &[tl::enums::Chat]) -> Vec<PeerInfo> {
    let mut peers = Vec::with_capacity(users.len() + chats.len());
    for user in users {
        if let tl::enums::User::User(u) = user {
            peers.push(PeerInfo::User {
                id: u.id,
                auth: (!u.min)
                    .then_some(u.access_hash)
                    .flatten()
                    .map(PeerAuth::from_hash),
                bot: Some(u.bot),
                is_self: Some(u.is_self),
            });
        }
    }
    for chat in chats {
        match chat {
            tl::enums::Chat::Chat(c) => {
                peers.push(PeerInfo::Chat { id: c.id });
            }
            tl::enums::Chat::Channel(ch) => {
                let kind = if ch.megagroup {
                    Some(ChannelKind::Megagroup)
                } else if ch.broadcast {
                    Some(ChannelKind::Broadcast)
                } else {
                    None
                };
                peers.push(PeerInfo::Channel {
                    id: ch.id,
                    auth: (!ch.min)
                        .then_some(ch.access_hash)
                        .flatten()
                        .map(PeerAuth::from_hash),
                    kind,
                });
            }
            _ => {}
        }
    }
    peers
}

fn found_peer_to_dialog(
    peer: &tl::enums::Peer,
    users: &HashMap<i64, &tl::types::User>,
    basic_chats: &HashMap<i64, &tl::types::Chat>,
    channels: &HashMap<i64, &tl::types::Channel>,
) -> Option<Dialog> {
    match peer {
        tl::enums::Peer::User(pu) => {
            let user = users.get(&pu.user_id)?;
            let chat_id = CanonicalChatId::from_parts(PeerKind::User, user.id).ok()?;
            let name = [user.first_name.as_deref(), user.last_name.as_deref()]
                .into_iter()
                .flatten()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let username =
                primary_active_tl_username(user.username.as_deref(), user.usernames.as_deref());
            let title = if name.is_empty() {
                username
                    .as_deref()
                    .map(|u| format!("@{u}"))
                    .unwrap_or_else(|| chat_id.as_str().to_string())
            } else {
                name
            };
            Some(Dialog {
                chat_id,
                kind: PeerKind::User,
                title,
                username,
                unread_count: 0,
                unread_mark: false,
                last_message_ts: None,
                pinned: false,
                archived: false,
                folder_id: None,
                muted: false,
            })
        }
        tl::enums::Peer::Chat(pc) => {
            let c = basic_chats.get(&pc.chat_id)?;
            Some(Dialog {
                chat_id: CanonicalChatId::from_parts(PeerKind::BasicGroup, c.id).ok()?,
                kind: PeerKind::BasicGroup,
                title: c.title.clone(),
                username: None,
                unread_count: 0,
                unread_mark: false,
                last_message_ts: None,
                pinned: false,
                archived: false,
                folder_id: None,
                muted: false,
            })
        }
        tl::enums::Peer::Channel(pc) => {
            let c = channels.get(&pc.channel_id)?;
            let kind = if c.megagroup {
                PeerKind::Supergroup
            } else {
                PeerKind::Channel
            };
            Some(Dialog {
                chat_id: CanonicalChatId::from_parts(kind, c.id).ok()?,
                kind,
                title: c.title.clone(),
                username: primary_active_tl_username(c.username.as_deref(), c.usernames.as_deref()),
                unread_count: 0,
                unread_mark: false,
                last_message_ts: None,
                pinned: false,
                archived: false,
                folder_id: None,
                muted: false,
            })
        }
    }
}

fn convert_update_message_with_kind(msg: &tl::enums::Message, kind: &str) -> UpdateEvent {
    let mid = i64::from(msg.id());
    let embedded_peer_ids = collect_tl_message_embedded_peers(msg);
    match msg {
        tl::enums::Message::Message(m) => {
            let reply_info = m.reply_to.as_ref().and_then(convert_tl_reply_header);
            let sender_id = m
                .from_id
                .as_ref()
                .and_then(tl_peer_to_canonical)
                .or_else(|| {
                    if !m.out && matches!(m.peer_id, tl::enums::Peer::User(_)) {
                        tl_peer_to_canonical(&m.peer_id)
                    } else {
                        None
                    }
                });
            let forward_from_id = m.fwd_from.as_ref().and_then(|fh| match fh {
                tl::enums::MessageFwdHeader::Header(h) => h
                    .from_id
                    .as_ref()
                    .or(h.saved_from_peer.as_ref())
                    .or(h.saved_from_id.as_ref())
                    .and_then(tl_peer_to_canonical),
            });
            UpdateEvent {
                update_id: mid,
                kind: kind.to_string(),
                chat_id: tl_peer_to_canonical(&m.peer_id),
                message_id: Some(mid),
                sender_id,
                forward_from_id,
                reply_to_peer_id: reply_info.as_ref().and_then(|r| r.reply_to_peer_id.clone()),
                reply_from_id: reply_info.as_ref().and_then(|r| {
                    r.reply_from_id
                        .clone()
                        .or(r.reply_saved_from_peer_id.clone())
                }),
                embedded_peer_ids,
                text: Some(m.message.clone()),
                timestamp_ts: i64::from(m.date),
            }
        }
        tl::enums::Message::Service(m) => {
            let reply_info = m.reply_to.as_ref().and_then(convert_tl_reply_header);
            let sender_id = m
                .from_id
                .as_ref()
                .and_then(tl_peer_to_canonical)
                .or_else(|| {
                    if !m.out && matches!(m.peer_id, tl::enums::Peer::User(_)) {
                        tl_peer_to_canonical(&m.peer_id)
                    } else {
                        None
                    }
                });
            UpdateEvent {
                update_id: mid,
                kind: kind.to_string(),
                chat_id: tl_peer_to_canonical(&m.peer_id),
                message_id: Some(mid),
                sender_id,
                forward_from_id: None,
                reply_to_peer_id: reply_info.as_ref().and_then(|r| r.reply_to_peer_id.clone()),
                reply_from_id: reply_info.as_ref().and_then(|r| {
                    r.reply_from_id
                        .clone()
                        .or(r.reply_saved_from_peer_id.clone())
                }),
                embedded_peer_ids,
                text: None,
                timestamp_ts: i64::from(m.date),
            }
        }
        tl::enums::Message::Empty(_) => UpdateEvent {
            update_id: mid,
            kind: kind.to_string(),
            chat_id: None,
            message_id: Some(mid),
            sender_id: None,
            forward_from_id: None,
            reply_to_peer_id: None,
            reply_from_id: None,
            embedded_peer_ids: Vec::new(),
            text: None,
            timestamp_ts: 0,
        },
    }
}

pub(super) fn convert_update_message(msg: &tl::enums::Message) -> UpdateEvent {
    convert_update_message_with_kind(msg, "new_message")
}

pub(super) fn extract_other_update_events(updates: &[tl::enums::Update]) -> Vec<UpdateEvent> {
    let mut out = Vec::new();
    for up in updates {
        match up {
            tl::enums::Update::NewChannelMessage(u) => {
                out.push(convert_update_message_with_kind(&u.message, "new_message"));
            }
            tl::enums::Update::EditMessage(u) => {
                out.push(convert_update_message_with_kind(&u.message, "edit_message"));
            }
            tl::enums::Update::EditChannelMessage(u) => {
                out.push(convert_update_message_with_kind(&u.message, "edit_message"));
            }
            tl::enums::Update::DeleteMessages(u) => {
                if u.messages.is_empty() {
                    out.push(UpdateEvent {
                        update_id: i64::from(u.pts),
                        kind: "delete_messages".to_string(),
                        chat_id: None,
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
                    for &mid in &u.messages {
                        out.push(UpdateEvent {
                            update_id: i64::from(u.pts),
                            kind: "delete_messages".to_string(),
                            chat_id: None,
                            message_id: Some(i64::from(mid)),
                            sender_id: None,
                            forward_from_id: None,
                            reply_to_peer_id: None,
                            reply_from_id: None,
                            embedded_peer_ids: Vec::new(),
                            text: None,
                            timestamp_ts: 0,
                        });
                    }
                }
            }
            tl::enums::Update::DeleteChannelMessages(u) => {
                let chat_id = CanonicalChatId::from_parts(PeerKind::Channel, u.channel_id).ok();
                if u.messages.is_empty() {
                    out.push(UpdateEvent {
                        update_id: i64::from(u.pts),
                        kind: "delete_messages".to_string(),
                        chat_id,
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
                    for &mid in &u.messages {
                        out.push(UpdateEvent {
                            update_id: i64::from(u.pts),
                            kind: "delete_messages".to_string(),
                            chat_id: chat_id.clone(),
                            message_id: Some(i64::from(mid)),
                            sender_id: None,
                            forward_from_id: None,
                            reply_to_peer_id: None,
                            reply_from_id: None,
                            embedded_peer_ids: Vec::new(),
                            text: None,
                            timestamp_ts: 0,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn push_unique_peer(peers: &mut Vec<CanonicalChatId>, peer: Option<CanonicalChatId>) {
    if let Some(id) = peer
        && id != CanonicalChatId::me()
        && !peers.contains(&id)
    {
        peers.push(id);
    }
}

fn push_user_peer(peers: &mut Vec<CanonicalChatId>, user_id: i64) {
    push_unique_peer(
        peers,
        CanonicalChatId::from_parts(PeerKind::User, user_id).ok(),
    );
}

fn push_tl_peer(peers: &mut Vec<CanonicalChatId>, peer: &tl::enums::Peer) {
    push_unique_peer(peers, tl_peer_to_canonical(peer));
}

fn collect_reply_peers(rh: &tl::enums::MessageReplyHeader, peers: &mut Vec<CanonicalChatId>) {
    match rh {
        tl::enums::MessageReplyHeader::Header(h) => {
            if let Some(ref p) = h.reply_to_peer_id {
                push_tl_peer(peers, p);
            }
            if let Some(tl::enums::MessageFwdHeader::Header(fh)) = &h.reply_from {
                if let Some(ref p) = fh.from_id {
                    push_tl_peer(peers, p);
                }
                if let Some(ref p) = fh.saved_from_peer {
                    push_tl_peer(peers, p);
                }
                if let Some(ref p) = fh.saved_from_id {
                    push_tl_peer(peers, p);
                }
            }
        }
        tl::enums::MessageReplyHeader::MessageReplyStoryHeader(s) => {
            push_tl_peer(peers, &s.peer);
        }
    }
}

fn sanitize_log_snippet(s: &str, max_chars: usize) -> String {
    let normalized: String = s
        .chars()
        .take(max_chars + 1)
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect();
    if normalized.chars().count() > max_chars {
        let head: String = normalized.chars().take(max_chars).collect();
        format!("{head}...")
    } else {
        normalized
    }
}

fn collect_message_peers_and_summary(
    msg: &tl::enums::Message,
    peers: &mut Vec<CanonicalChatId>,
) -> String {
    for peer in collect_tl_message_embedded_peers(msg) {
        push_unique_peer(peers, Some(peer));
    }
    match msg {
        tl::enums::Message::Message(m) => {
            let snippet = sanitize_log_snippet(&m.message, 80);
            if snippet.is_empty() {
                format!("msg#{}", m.id)
            } else {
                format!("msg#{}: \"{}\"", m.id, snippet)
            }
        }
        tl::enums::Message::Service(s) => format!("service_msg#{}", s.id),
        tl::enums::Message::Empty(e) => format!("empty_msg#{}", e.id),
    }
}

fn describe_participant_and_collect(
    participant: &tl::enums::ChannelParticipant,
    peers: &mut Vec<CanonicalChatId>,
) -> String {
    match participant {
        tl::enums::ChannelParticipant::Participant(u) => {
            push_user_peer(peers, u.user_id);
            format!("user:{}", u.user_id)
        }
        tl::enums::ChannelParticipant::ParticipantSelf(u) => {
            push_user_peer(peers, u.user_id);
            push_user_peer(peers, u.inviter_id);
            format!("user:{} (inviter={})", u.user_id, u.inviter_id)
        }
        tl::enums::ChannelParticipant::Creator(u) => {
            push_user_peer(peers, u.user_id);
            format!("creator:{}", u.user_id)
        }
        tl::enums::ChannelParticipant::Admin(u) => {
            push_user_peer(peers, u.user_id);
            push_user_peer(peers, u.promoted_by);
            if let Some(inviter) = u.inviter_id {
                push_user_peer(peers, inviter);
            }
            format!("admin:{} (promoted_by={})", u.user_id, u.promoted_by)
        }
        tl::enums::ChannelParticipant::Banned(u) => {
            push_tl_peer(peers, &u.peer);
            push_user_peer(peers, u.kicked_by);
            let target = tl_peer_to_canonical(&u.peer)
                .map_or_else(|| "unknown".to_string(), |c| c.to_string());
            format!("banned:{target} (kicked_by={})", u.kicked_by)
        }
        tl::enums::ChannelParticipant::Left(u) => {
            push_tl_peer(peers, &u.peer);
            let target = tl_peer_to_canonical(&u.peer)
                .map_or_else(|| "unknown".to_string(), |c| c.to_string());
            format!("left:{target}")
        }
    }
}

fn describe_group_call_participant_and_collect(
    participant: &tl::enums::GroupCallParticipant,
    peers: &mut Vec<CanonicalChatId>,
) -> String {
    let tl::enums::GroupCallParticipant::Participant(p) = participant;
    push_tl_peer(peers, &p.peer);
    let peer_str =
        tl_peer_to_canonical(&p.peer).map_or_else(|| "unknown".to_string(), |c| c.to_string());
    let vol = p
        .volume
        .map_or_else(|| "default".to_string(), |v| v.to_string());
    format!("peer={peer_str}, muted={}, volume={vol}", p.muted)
}

fn describe_exported_invite_and_collect(
    invite: &tl::enums::ExportedChatInvite,
    peers: &mut Vec<CanonicalChatId>,
) -> String {
    match invite {
        tl::enums::ExportedChatInvite::ChatInviteExported(e) => {
            push_user_peer(peers, e.admin_id);
            format!(
                "invite(link={}, admin={}, revoked={}, permanent={})",
                sanitize_log_snippet(&e.link, 64),
                e.admin_id,
                e.revoked,
                e.permanent
            )
        }
        tl::enums::ExportedChatInvite::ChatInvitePublicJoinRequests => {
            "public_join_requests".to_string()
        }
    }
}

fn describe_topic_and_collect(
    topic: &tl::enums::ForumTopic,
    peers: &mut Vec<CanonicalChatId>,
) -> String {
    match topic {
        tl::enums::ForumTopic::Deleted(d) => format!("deleted_topic#{}", d.id),
        tl::enums::ForumTopic::Topic(t) => {
            push_tl_peer(peers, &t.peer);
            push_tl_peer(peers, &t.from_id);
            format!("topic#{} \"{}\"", t.id, sanitize_log_snippet(&t.title, 60))
        }
    }
}

fn summarize_admin_log_action(
    action: &tl::enums::ChannelAdminLogEventAction,
) -> (String, Vec<CanonicalChatId>) {
    let mut peers = Vec::new();
    let summary = match action {
        tl::enums::ChannelAdminLogEventAction::ChangeTitle(x) => format!(
            "change_title(\"{}\" -> \"{}\")",
            sanitize_log_snippet(&x.prev_value, 60),
            sanitize_log_snippet(&x.new_value, 60)
        ),
        tl::enums::ChannelAdminLogEventAction::ChangeAbout(x) => format!(
            "change_about(\"{}\" -> \"{}\")",
            sanitize_log_snippet(&x.prev_value, 60),
            sanitize_log_snippet(&x.new_value, 60)
        ),
        tl::enums::ChannelAdminLogEventAction::ChangeUsername(x) => format!(
            "change_username(@{} -> @{})",
            sanitize_log_snippet(&x.prev_value, 40),
            sanitize_log_snippet(&x.new_value, 40)
        ),
        tl::enums::ChannelAdminLogEventAction::ChangePhoto(_) => "change_photo".to_string(),
        tl::enums::ChannelAdminLogEventAction::ToggleInvites(x) => {
            format!("toggle_invites({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ToggleSignatures(x) => {
            format!("toggle_signatures({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::UpdatePinned(x) => {
            let msg = collect_message_peers_and_summary(&x.message, &mut peers);
            format!("update_pinned({msg})")
        }
        tl::enums::ChannelAdminLogEventAction::EditMessage(x) => {
            let prev = collect_message_peers_and_summary(&x.prev_message, &mut peers);
            let new = collect_message_peers_and_summary(&x.new_message, &mut peers);
            format!("edit_message({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::DeleteMessage(x) => {
            let msg = collect_message_peers_and_summary(&x.message, &mut peers);
            format!("delete_message({msg})")
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantJoin => "participant_join".to_string(),
        tl::enums::ChannelAdminLogEventAction::ParticipantLeave => "participant_leave".to_string(),
        tl::enums::ChannelAdminLogEventAction::ParticipantInvite(x) => {
            let p = describe_participant_and_collect(&x.participant, &mut peers);
            format!("participant_invite({p})")
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantToggleBan(x) => {
            let prev = describe_participant_and_collect(&x.prev_participant, &mut peers);
            let new = describe_participant_and_collect(&x.new_participant, &mut peers);
            format!("participant_toggle_ban({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantToggleAdmin(x) => {
            let prev = describe_participant_and_collect(&x.prev_participant, &mut peers);
            let new = describe_participant_and_collect(&x.new_participant, &mut peers);
            format!("participant_toggle_admin({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::ChangeStickerSet(_) => {
            "change_sticker_set".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::TogglePreHistoryHidden(x) => {
            format!("toggle_pre_history_hidden({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::DefaultBannedRights(_) => {
            "default_banned_rights".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::StopPoll(x) => {
            let msg = collect_message_peers_and_summary(&x.message, &mut peers);
            format!("stop_poll({msg})")
        }
        tl::enums::ChannelAdminLogEventAction::ChangeLinkedChat(x) => {
            if x.prev_value > 0 {
                push_unique_peer(
                    &mut peers,
                    CanonicalChatId::from_parts(PeerKind::Channel, x.prev_value).ok(),
                );
            }
            if x.new_value > 0 {
                push_unique_peer(
                    &mut peers,
                    CanonicalChatId::from_parts(PeerKind::Channel, x.new_value).ok(),
                );
            }
            format!("change_linked_chat({} -> {})", x.prev_value, x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ChangeLocation(_) => "change_location".to_string(),
        tl::enums::ChannelAdminLogEventAction::ToggleSlowMode(x) => {
            format!("toggle_slow_mode({}s -> {}s)", x.prev_value, x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::StartGroupCall(_) => "start_group_call".to_string(),
        tl::enums::ChannelAdminLogEventAction::DiscardGroupCall(_) => {
            "discard_group_call".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantMute(x) => {
            let p = describe_group_call_participant_and_collect(&x.participant, &mut peers);
            format!("participant_mute({p})")
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantUnmute(x) => {
            let p = describe_group_call_participant_and_collect(&x.participant, &mut peers);
            format!("participant_unmute({p})")
        }
        tl::enums::ChannelAdminLogEventAction::ToggleGroupCallSetting(x) => {
            format!("toggle_group_call_setting(join_muted={})", x.join_muted)
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantJoinByInvite(x) => {
            let inv = describe_exported_invite_and_collect(&x.invite, &mut peers);
            format!(
                "participant_join_by_invite(via_chatlist={}, {inv})",
                x.via_chatlist
            )
        }
        tl::enums::ChannelAdminLogEventAction::ExportedInviteDelete(x) => {
            let inv = describe_exported_invite_and_collect(&x.invite, &mut peers);
            format!("exported_invite_delete({inv})")
        }
        tl::enums::ChannelAdminLogEventAction::ExportedInviteRevoke(x) => {
            let inv = describe_exported_invite_and_collect(&x.invite, &mut peers);
            format!("exported_invite_revoke({inv})")
        }
        tl::enums::ChannelAdminLogEventAction::ExportedInviteEdit(x) => {
            let prev = describe_exported_invite_and_collect(&x.prev_invite, &mut peers);
            let new = describe_exported_invite_and_collect(&x.new_invite, &mut peers);
            format!("exported_invite_edit({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantVolume(x) => {
            let p = describe_group_call_participant_and_collect(&x.participant, &mut peers);
            format!("participant_volume({p})")
        }
        tl::enums::ChannelAdminLogEventAction::ChangeHistoryTtl(x) => {
            format!("change_history_ttl({} -> {})", x.prev_value, x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantJoinByRequest(x) => {
            push_user_peer(&mut peers, x.approved_by);
            let inv = describe_exported_invite_and_collect(&x.invite, &mut peers);
            format!(
                "participant_join_by_request(approved_by={}, {inv})",
                x.approved_by
            )
        }
        tl::enums::ChannelAdminLogEventAction::ToggleNoForwards(x) => {
            format!("toggle_no_forwards({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::SendMessage(x) => {
            let msg = collect_message_peers_and_summary(&x.message, &mut peers);
            format!("send_message({msg})")
        }
        tl::enums::ChannelAdminLogEventAction::ChangeAvailableReactions(_) => {
            "change_available_reactions".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ChangeUsernames(x) => format!(
            "change_usernames([{}] -> [{}])",
            x.prev_value.join(", "),
            x.new_value.join(", ")
        ),
        tl::enums::ChannelAdminLogEventAction::ToggleForum(x) => {
            format!("toggle_forum({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::CreateTopic(x) => {
            let topic = describe_topic_and_collect(&x.topic, &mut peers);
            format!("create_topic({topic})")
        }
        tl::enums::ChannelAdminLogEventAction::EditTopic(x) => {
            let prev = describe_topic_and_collect(&x.prev_topic, &mut peers);
            let new = describe_topic_and_collect(&x.new_topic, &mut peers);
            format!("edit_topic({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::DeleteTopic(x) => {
            let topic = describe_topic_and_collect(&x.topic, &mut peers);
            format!("delete_topic({topic})")
        }
        tl::enums::ChannelAdminLogEventAction::PinTopic(x) => {
            let prev = x.prev_topic.as_ref().map_or_else(
                || "none".to_string(),
                |t| describe_topic_and_collect(t, &mut peers),
            );
            let new = x.new_topic.as_ref().map_or_else(
                || "none".to_string(),
                |t| describe_topic_and_collect(t, &mut peers),
            );
            format!("pin_topic({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::ToggleAntiSpam(x) => {
            format!("toggle_anti_spam({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ChangePeerColor(_) => {
            "change_peer_color".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ChangeProfilePeerColor(_) => {
            "change_profile_peer_color".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ChangeWallpaper(_) => "change_wallpaper".to_string(),
        tl::enums::ChannelAdminLogEventAction::ChangeEmojiStatus(_) => {
            "change_emoji_status".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ChangeEmojiStickerSet(_) => {
            "change_emoji_sticker_set".to_string()
        }
        tl::enums::ChannelAdminLogEventAction::ToggleSignatureProfiles(x) => {
            format!("toggle_signature_profiles({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantSubExtend(x) => {
            let prev = describe_participant_and_collect(&x.prev_participant, &mut peers);
            let new = describe_participant_and_collect(&x.new_participant, &mut peers);
            format!("participant_sub_extend({prev} -> {new})")
        }
        tl::enums::ChannelAdminLogEventAction::ToggleAutotranslation(x) => {
            format!("toggle_autotranslation({})", x.new_value)
        }
        tl::enums::ChannelAdminLogEventAction::ParticipantEditRank(x) => {
            push_user_peer(&mut peers, x.user_id);
            format!(
                "participant_edit_rank(user={}, \"{}\" -> \"{}\")",
                x.user_id,
                sanitize_log_snippet(&x.prev_rank, 32),
                sanitize_log_snippet(&x.new_rank, 32)
            )
        }
    };
    (summary, peers)
}

fn convert_star_gift(gift: tl::enums::StarGift) -> StarGiftInfo {
    match gift {
        tl::enums::StarGift::Gift(g) => StarGiftInfo {
            id: g.id,
            title: g.title,
            stars: g.stars,
            convert_stars: g.convert_stars,
            limited: g.limited,
            sold_out: g.sold_out,
            availability_remains: g.availability_remains,
            availability_total: g.availability_total,
        },
        tl::enums::StarGift::Unique(u) => StarGiftInfo {
            id: u.id,
            title: Some(u.title),
            stars: 0,
            convert_stars: 0,
            limited: true,
            sold_out: false,
            availability_remains: Some(
                u.availability_total
                    .saturating_sub(u.availability_issued)
                    .max(0),
            ),
            availability_total: Some(u.availability_total),
        },
    }
}

fn extract_star_gift_embedded_peers(gift: &tl::enums::StarGift) -> Vec<CanonicalChatId> {
    let mut out = Vec::new();
    match gift {
        tl::enums::StarGift::Gift(g) => {
            push_unique_peer(
                &mut out,
                g.released_by.as_ref().and_then(tl_peer_to_canonical),
            );
        }
        tl::enums::StarGift::Unique(u) => {
            push_unique_peer(&mut out, u.owner_id.as_ref().and_then(tl_peer_to_canonical));
            push_unique_peer(&mut out, u.host_id.as_ref().and_then(tl_peer_to_canonical));
            push_unique_peer(
                &mut out,
                u.released_by.as_ref().and_then(tl_peer_to_canonical),
            );
            push_unique_peer(
                &mut out,
                u.theme_peer.as_ref().and_then(tl_peer_to_canonical),
            );
            for attr in &u.attributes {
                if let tl::enums::StarGiftAttribute::OriginalDetails(od) = attr {
                    push_unique_peer(
                        &mut out,
                        od.sender_id.as_ref().and_then(tl_peer_to_canonical),
                    );
                    push_unique_peer(&mut out, tl_peer_to_canonical(&od.recipient_id));
                }
            }
        }
    }
    out
}

fn convert_saved_star_gift(
    tl::enums::SavedStarGift::Gift(sg): tl::enums::SavedStarGift,
) -> SavedStarGiftInfo {
    let embedded_peer_ids = extract_star_gift_embedded_peers(&sg.gift);
    SavedStarGiftInfo {
        saved_id: sg.saved_id,
        msg_id: sg.msg_id,
        from_id: sg.from_id.as_ref().and_then(tl_peer_to_canonical),
        embedded_peer_ids,
        date: i64::from(sg.date),
        gift: convert_star_gift(sg.gift),
        message: sg
            .message
            .map(|tl::enums::TextWithEntities::Entities(t)| t.text),
        unsaved: sg.unsaved,
        convert_stars: sg.convert_stars,
    }
}

pub(super) fn rand_id() -> i64 {
    let bytes = *uuid::Uuid::new_v4().as_bytes();
    i64::from_le_bytes(bytes[..8].try_into().unwrap_or([1; 8]))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use tempfile::tempdir;

    use super::*;

    fn self_row_ids(db_path: &Path) -> Vec<i64> {
        let conn = Connection::open(db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT peer_id FROM peer_info WHERE (subtype & ?1) != 0 ORDER BY peer_id")
            .unwrap();
        stmt.query_map(params![PeerSubtype::UserSelf as i64], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[tokio::test]
    async fn caching_a_new_self_user_clears_the_previous_self_row() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("session.db");
        let sess = RusqliteSession::open(&db_path).unwrap();
        let self_user = |id: i64| PeerInfo::User {
            id,
            auth: Some(PeerAuth::from_hash(id)),
            bot: Some(false),
            is_self: Some(true),
        };

        sess.cache_peer(self_user(500)).await.unwrap();
        sess.cache_peer(self_user(900)).await.unwrap();
        let Some(PeerInfo::User { id, is_self, .. }) =
            sess.peer(PeerId::self_user()).await.unwrap()
        else {
            panic!("self lookup returned no user");
        };
        assert_eq!(id, 900);
        assert_eq!(is_self, Some(true));
        assert_eq!(self_row_ids(&db_path).len(), 1);

        // The same holds for batched caching, and the old account stays cached as a regular user.
        sess.cache_peers(vec![self_user(1300)]).await.unwrap();
        let Some(PeerInfo::User { id, .. }) = sess.peer(PeerId::self_user()).await.unwrap() else {
            panic!("self lookup returned no user");
        };
        assert_eq!(id, 1300);
        assert_eq!(self_row_ids(&db_path).len(), 1);
        let Some(PeerInfo::User { auth, is_self, .. }) =
            sess.peer(PeerId::user_unchecked(500)).await.unwrap()
        else {
            panic!("previous account row was dropped");
        };
        assert!(auth.is_some());
        assert_ne!(is_self, Some(true));
    }

    #[tokio::test]
    async fn rusqlite_session_enforces_0700_0600_and_persists_state() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("tg_session");
        let db_path = nested.join("session.db");

        {
            let sess = RusqliteSession::open(&db_path).unwrap();
            #[cfg(unix)]
            {
                let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
                let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(dir_mode, 0o700);
                assert_eq!(file_mode, 0o600);
            }

            sess.set_home_dc_id(4).await.unwrap();
            sess.set_dc_option(&DcOption {
                id: 4,
                ipv4: SocketAddrV4::new(Ipv4Addr::new(149, 154, 167, 92), 443),
                ipv6: SocketAddrV6::new(
                    Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf004, 0, 0, 0, 0xa),
                    443,
                    0,
                    0,
                ),
                auth_key: Some([0xAB; 256]),
            })
            .await
            .unwrap();
            sess.cache_peer(PeerInfo::User {
                id: 4242,
                auth: Some(PeerAuth::from_hash(998877)),
                bot: Some(false),
                is_self: Some(true),
            })
            .await
            .unwrap();
            sess.cache_peer(PeerInfo::Channel {
                id: 123456,
                auth: Some(PeerAuth::from_hash(556677)),
                kind: Some(ChannelKind::Megagroup),
            })
            .await
            .unwrap();
            sess.set_update_state(UpdateState::Primary {
                pts: 100,
                date: 200,
                seq: 300,
            })
            .await
            .unwrap();
            sess.set_update_state(UpdateState::Channel {
                id: 123456,
                pts: 777,
            })
            .await
            .unwrap();
        }

        let reopened = RusqliteSession::open(&db_path).unwrap();
        assert_eq!(reopened.home_dc_id().unwrap(), 4);
        assert_eq!(
            reopened.dc_option(4).unwrap().unwrap().auth_key,
            Some([0xAB; 256])
        );
        let self_peer = reopened.peer(PeerId::self_user()).await.unwrap().unwrap();
        assert_eq!(self_peer.id(), PeerId::user(4242).unwrap());
        let chan_peer = reopened
            .peer(PeerId::channel(123456).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            chan_peer,
            PeerInfo::Channel {
                id: 123456,
                auth: Some(PeerAuth::from_hash(556677)),
                kind: Some(ChannelKind::Megagroup),
            }
        );
        let up = reopened.updates_state().await.unwrap();
        assert_eq!(up.pts, 100);
        assert_eq!(up.date, 200);
        assert_eq!(up.seq, 300);
        assert_eq!(
            up.channels,
            vec![ChannelState {
                id: 123456,
                pts: 777
            }]
        );
    }

    #[tokio::test]
    async fn resolve_concrete_peer_ref_for_me_returns_concrete_self_user_id() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("session.db");
        {
            let sess = RusqliteSession::open(&db_path).unwrap();
            sess.cache_peer(PeerInfo::User {
                id: 409183653,
                auth: Some(PeerAuth::from_hash(998877)),
                bot: Some(false),
                is_self: Some(true),
            })
            .await
            .unwrap();
        }

        let backend = GrammersBackend::connect_with_session(&db_path, 12345).unwrap();
        let concrete = backend
            .resolve_concrete_peer_ref(&CanonicalChatId::me())
            .await
            .unwrap();
        assert_eq!(concrete.id, PeerId::user(409183653).unwrap());
        assert_ne!(concrete.id, PeerId::self_user());
        backend.disconnect();
    }

    #[test]
    fn canonical_id_and_tl_entity_roundtrips() {
        let user_id = PeerId::user(12345).unwrap();
        let chat_id = PeerId::chat(987).unwrap();
        let chan_id = PeerId::channel(54321).unwrap();

        let can_user = grammers_peer_to_canonical_id(user_id, Some(PeerKind::User)).unwrap();
        let can_chat = grammers_peer_to_canonical_id(chat_id, Some(PeerKind::BasicGroup)).unwrap();
        let can_chan = grammers_peer_to_canonical_id(chan_id, Some(PeerKind::Channel)).unwrap();
        let can_me =
            grammers_peer_to_canonical_id(PeerId::self_user(), Some(PeerKind::User)).unwrap();

        assert_eq!(can_user.as_str(), "12345");
        assert_eq!(can_chat.as_str(), "-987");
        assert_eq!(can_chan.as_str(), "-1000000054321");
        assert_eq!(can_me.as_str(), "me");

        assert_eq!(
            canonical_id_to_grammers_peer_id(&can_user).unwrap(),
            user_id
        );
        assert_eq!(
            canonical_id_to_grammers_peer_id(&can_chat).unwrap(),
            chat_id
        );
        assert_eq!(
            canonical_id_to_grammers_peer_id(&can_chan).unwrap(),
            chan_id
        );
        assert_eq!(
            canonical_id_to_grammers_peer_id(&can_me).unwrap(),
            PeerId::self_user()
        );

        let entities = vec![
            MessageEntity {
                offset: 0,
                length: 4,
                kind: EntityKind::Bold,
            },
            MessageEntity {
                offset: 5,
                length: 6,
                kind: EntityKind::Italic,
            },
            MessageEntity {
                offset: 12,
                length: 3,
                kind: EntityKind::Strike,
            },
            MessageEntity {
                offset: 16,
                length: 4,
                kind: EntityKind::Code,
            },
            MessageEntity {
                offset: 21,
                length: 8,
                kind: EntityKind::Pre {
                    language: Some("rust".to_string()),
                },
            },
            MessageEntity {
                offset: 30,
                length: 6,
                kind: EntityKind::Spoiler,
            },
            MessageEntity {
                offset: 37,
                length: 4,
                kind: EntityKind::TextUrl {
                    url: "https://example.com".to_string(),
                },
            },
        ];

        let tl_ents = entities_to_tl(&entities);
        assert_eq!(tl_to_entities(&tl_ents), entities);

        enforce_media_byte_cap(Some(100), 100, 100).unwrap();
        assert_eq!(
            enforce_media_byte_cap(Some(101), 0, 100)
                .unwrap_err()
                .reason,
            SecurityReason::LengthExceeded
        );
        assert_eq!(
            enforce_media_byte_cap(None, 101, 100).unwrap_err().reason,
            SecurityReason::LengthExceeded
        );
        assert_eq!(mask_phone("+15551234567"), "+15***67");
    }

    #[test]
    fn domains_8_to_13_tl_helpers_convert_cleanly() {
        assert_eq!(
            extract_invite_hash("https://t.me/+AbCdEf123"),
            Some("AbCdEf123".to_string())
        );
        assert_eq!(
            extract_invite_hash("HTTP://TELEGRAM.ME/JOINCHAT/XYZ_99/"),
            Some("XYZ_99".to_string())
        );
        assert_eq!(
            extract_invite_hash("t.me/joinchat/XYZ_99"),
            Some("XYZ_99".to_string())
        );
        assert_eq!(
            extract_invite_hash("+SecretHash"),
            Some("SecretHash".to_string())
        );
        assert_eq!(extract_invite_hash("+123456"), None);
        assert_eq!(extract_invite_hash("@public_group"), None);

        assert_eq!(
            story_privacy_to_rules(StoryPrivacyKind::CloseFriends).unwrap(),
            vec![tl::enums::InputPrivacyRule::InputPrivacyValueAllowCloseFriends]
        );
        assert_eq!(
            story_privacy_to_rules(StoryPrivacyKind::SelectedContacts)
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            canonical_chat_raw_ids(&[CanonicalChatId::me()])
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            canonical_chat_raw_ids(&[CanonicalChatId::from_parts(PeerKind::User, 42).unwrap()])
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            canonical_chat_raw_ids(&[CanonicalChatId::from_parts(PeerKind::Channel, 42).unwrap()])
                .unwrap(),
            vec![42]
        );
        assert_eq!(
            privacy_key_to_tl(PrivacyKeyKind::NoPaidMessages),
            tl::enums::InputPrivacyKey::NoPaidMessages
        );

        let gp = GlobalPrivacyInfo {
            archive_and_mute_new_noncontact_peers: true,
            keep_archived_unmuted: false,
            keep_archived_folders: true,
            hide_read_marks: true,
            new_noncontact_peers_require_premium: false,
            display_gifts_button: true,
            noncontact_peers_paid_stars: Some(50),
        };
        assert_eq!(global_privacy_from_tl(&global_privacy_to_tl(&gp, None)), gp);

        assert_eq!(
            convert_stars_amount(&tl::enums::StarsAmount::Amount(tl::types::StarsAmount {
                amount: 120,
                nanos: 500_000_000,
            })),
            (120, 500_000_000, false)
        );
        assert_eq!(
            convert_stars_amount(&tl::enums::StarsAmount::StarsTonAmount(
                tl::types::StarsTonAmount { amount: 42 },
            )),
            (42, 0, true)
        );
    }

    #[test]
    fn expired_document_media_does_not_panic() {
        let missing_doc =
            grammers_client::media::Document::from_raw_media(tl::types::MessageMediaDocument {
                nopremium: false,
                spoiler: false,
                video: false,
                round: false,
                voice: false,
                document: None,
                alt_documents: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            });
        let meta = convert_media_meta(&Media::Document(missing_doc));
        assert_eq!(meta.kind, MediaKind::Document);
        assert_eq!(meta.file_name, None);
        assert_eq!(meta.mime_type, None);
        assert_eq!(meta.size_bytes, None);

        let empty_doc =
            grammers_client::media::Document::from_raw_media(tl::types::MessageMediaDocument {
                nopremium: false,
                spoiler: false,
                video: false,
                round: false,
                voice: false,
                document: Some(tl::enums::Document::Empty(tl::types::DocumentEmpty {
                    id: 99,
                })),
                alt_documents: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            });
        let empty_meta = convert_media_meta(&Media::Document(empty_doc));
        assert_eq!(empty_meta.kind, MediaKind::Document);
        assert_eq!(empty_meta.file_name, None);

        let tl_missing = convert_tl_media_meta(&tl::enums::MessageMedia::Document(
            tl::types::MessageMediaDocument {
                nopremium: false,
                spoiler: false,
                video: false,
                round: false,
                voice: false,
                document: None,
                alt_documents: None,
                video_cover: None,
                video_timestamp: None,
                ttl_seconds: None,
            },
        ))
        .unwrap();
        assert_eq!(tl_missing.kind, MediaKind::Document);
        assert_eq!(tl_missing.file_name, None);
    }

    fn sample_tl_message(
        id: i32,
        peer_id: tl::enums::Peer,
        from_id: Option<tl::enums::Peer>,
        fwd_from_peer: Option<tl::enums::Peer>,
        reply_to: Option<tl::enums::MessageReplyHeader>,
        text: &str,
    ) -> tl::enums::Message {
        tl::enums::Message::Message(tl::types::Message {
            out: false,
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
            from_id,
            from_boosts_applied: None,
            from_rank: None,
            peer_id,
            saved_peer_id: None,
            fwd_from: fwd_from_peer.map(|p| {
                tl::enums::MessageFwdHeader::Header(tl::types::MessageFwdHeader {
                    imported: false,
                    saved_out: false,
                    from_id: Some(p),
                    from_name: None,
                    date: 1_700_000_000,
                    channel_post: None,
                    post_author: None,
                    saved_from_peer: None,
                    saved_from_msg_id: None,
                    saved_from_id: None,
                    saved_from_name: None,
                    saved_date: None,
                    psa_type: None,
                })
            }),
            via_bot_id: None,
            via_business_bot_id: None,
            guestchat_via_from: None,
            reply_to,
            date: 1_700_000_123,
            message: text.to_string(),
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
    }

    #[test]
    fn convert_update_message_extracts_forward_and_reply_peers_uniformly() {
        let reply_header = tl::enums::MessageReplyHeader::Header(tl::types::MessageReplyHeader {
            reply_to_scheduled: false,
            forum_topic: false,
            quote: true,
            reply_to_ephemeral: false,
            reply_to_msg_id: Some(9),
            reply_to_peer_id: Some(tl::enums::Peer::Channel(tl::types::PeerChannel {
                channel_id: 777,
            })),
            reply_from: None,
            reply_media: None,
            reply_to_top_id: None,
            quote_text: Some("secret".to_string()),
            quote_entities: None,
            quote_offset: None,
            todo_item_id: None,
            poll_option: None,
            quote_rich: None,
        });
        let raw = sample_tl_message(
            42,
            tl::enums::Peer::Chat(tl::types::PeerChat { chat_id: 100500 }),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 111 })),
            Some(tl::enums::Peer::Channel(tl::types::PeerChannel {
                channel_id: 999,
            })),
            Some(reply_header),
            "forwarded update",
        );

        let ev = convert_update_message(&raw);
        assert_eq!(ev.update_id, 42);
        assert_eq!(ev.chat_id.as_ref().map(|c| c.as_str()), Some("-100500"));
        assert_eq!(ev.sender_id.as_ref().map(|c| c.as_str()), Some("111"));
        assert_eq!(
            ev.forward_from_id.as_ref().map(|c| c.as_str()),
            Some("-1000000000999")
        );
        assert_eq!(
            ev.reply_to_peer_id.as_ref().map(|c| c.as_str()),
            Some("-1000000000777")
        );
        assert_eq!(ev.text.as_deref(), Some("forwarded update"));
        assert_eq!(ev.timestamp_ts, 1_700_000_123);

        let story_reply = sample_tl_message(
            43,
            tl::enums::Peer::User(tl::types::PeerUser { user_id: 222 }),
            None,
            None,
            Some(tl::enums::MessageReplyHeader::MessageReplyStoryHeader(
                tl::types::MessageReplyStoryHeader {
                    peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 333 }),
                    story_id: 5,
                },
            )),
            "story reply",
        );
        let story_ev = convert_update_message(&story_reply);
        assert_eq!(
            story_ev.reply_to_peer_id.as_ref().map(|c| c.as_str()),
            Some("333")
        );
    }

    #[test]
    fn summarize_admin_log_action_formats_cleanly_and_collects_embedded_peers() {
        let deleted_msg = sample_tl_message(
            88,
            tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 500 }),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 101 })),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 202 })),
            Some(tl::enums::MessageReplyHeader::Header(
                tl::types::MessageReplyHeader {
                    reply_to_scheduled: false,
                    forum_topic: false,
                    quote: false,
                    reply_to_ephemeral: false,
                    reply_to_msg_id: Some(7),
                    reply_to_peer_id: Some(tl::enums::Peer::Channel(tl::types::PeerChannel {
                        channel_id: 303,
                    })),
                    reply_from: Some(tl::enums::MessageFwdHeader::Header(
                        tl::types::MessageFwdHeader {
                            imported: false,
                            saved_out: false,
                            from_id: Some(tl::enums::Peer::User(tl::types::PeerUser {
                                user_id: 404,
                            })),
                            from_name: None,
                            date: 1_700_000_000,
                            channel_post: None,
                            post_author: None,
                            saved_from_peer: None,
                            saved_from_msg_id: None,
                            saved_from_id: None,
                            saved_from_name: None,
                            saved_date: None,
                            psa_type: None,
                        },
                    )),
                    reply_media: None,
                    reply_to_top_id: None,
                    quote_text: None,
                    quote_entities: None,
                    quote_offset: None,
                    todo_item_id: None,
                    poll_option: None,
                    quote_rich: None,
                },
            )),
            "line1\nline2",
        );
        let (summary, peers) =
            summarize_admin_log_action(&tl::enums::ChannelAdminLogEventAction::DeleteMessage(
                tl::types::ChannelAdminLogEventActionDeleteMessage {
                    message: deleted_msg,
                },
            ));
        assert!(summary.starts_with("delete_message(msg#88: \"line1 line2\")"));
        assert!(!summary.contains("Message {"));
        let peer_strs: Vec<&str> = peers.iter().map(CanonicalChatId::as_str).collect();
        assert_eq!(
            peer_strs,
            vec!["-1000000000500", "101", "202", "-1000000000303", "404"]
        );

        let (ban_summary, ban_peers) = summarize_admin_log_action(
            &tl::enums::ChannelAdminLogEventAction::ParticipantToggleBan(
                tl::types::ChannelAdminLogEventActionParticipantToggleBan {
                    prev_participant: tl::enums::ChannelParticipant::Left(
                        tl::types::ChannelParticipantLeft {
                            peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 505 }),
                        },
                    ),
                    new_participant: tl::enums::ChannelParticipant::Banned(
                        tl::types::ChannelParticipantBanned {
                            left: false,
                            peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 505 }),
                            kicked_by: 606,
                            date: 100,
                            banned_rights: chat_permissions_to_banned_rights(
                                &ChatPermissionsConfig::default(),
                            ),
                            rank: None,
                        },
                    ),
                },
            ),
        );
        assert!(ban_summary.starts_with("participant_toggle_ban("));
        assert!(ban_peers.contains(&CanonicalChatId::from_parts(PeerKind::User, 505).unwrap()));
        assert!(ban_peers.contains(&CanonicalChatId::from_parts(PeerKind::User, 606).unwrap()));

        let (link_summary, link_peers) =
            summarize_admin_log_action(&tl::enums::ChannelAdminLogEventAction::ChangeLinkedChat(
                tl::types::ChannelAdminLogEventActionChangeLinkedChat {
                    prev_value: 0,
                    new_value: 808,
                },
            ));
        assert_eq!(link_summary, "change_linked_chat(0 -> 808)");
        assert_eq!(
            link_peers,
            vec![CanonicalChatId::from_parts(PeerKind::Channel, 808).unwrap()]
        );
    }

    #[test]
    fn stars_tx_and_chat_invite_extract_canonical_peers() {
        let tx_peer = stars_tx_peer_id(&tl::enums::StarsTransactionPeer::Peer(
            tl::types::StarsTransactionPeer {
                peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 444 }),
            },
        ));
        assert_eq!(tx_peer.as_ref().map(|c| c.as_str()), Some("444"));
        assert_eq!(
            stars_tx_peer_id(&tl::enums::StarsTransactionPeer::AppStore),
            None
        );

        let already = chat_invite_to_canonical(&tl::enums::ChatInvite::Already(
            tl::types::ChatInviteAlready {
                chat: tl::enums::Chat::ChannelForbidden(tl::types::ChannelForbidden {
                    broadcast: false,
                    megagroup: true,
                    monoforum: false,
                    id: 555,
                    access_hash: 0,
                    title: "Private Group".to_string(),
                    until_date: None,
                }),
            },
        ));
        assert_eq!(
            already.as_ref().map(|(c, _)| c.as_str()),
            Some("-1000000000555")
        );

        let peek =
            chat_invite_to_canonical(&tl::enums::ChatInvite::Peek(tl::types::ChatInvitePeek {
                chat: tl::enums::Chat::Forbidden(tl::types::ChatForbidden {
                    id: 666,
                    title: "Legacy Group".to_string(),
                }),
                expires: 9999,
            }));
        assert_eq!(peek.as_ref().map(|(c, _)| c.as_str()), Some("-666"));
    }

    #[test]
    fn map_invocation_err_detects_flood_wait_with_retry_seconds() {
        let rpc = grammers_mtsender::RpcError {
            code: 420,
            name: "FLOOD_WAIT".to_string(),
            value: Some(42),
            caused_by: None,
        };
        let mapped = map_invocation_err(InvocationError::Rpc(rpc));
        assert_eq!(mapped.reason, SecurityReason::FloodWait);
        assert!(mapped.message.contains("retry after 42s"));

        let other = grammers_mtsender::RpcError {
            code: 400,
            name: "PEER_ID_INVALID".to_string(),
            value: None,
            caused_by: None,
        };
        assert_eq!(
            map_invocation_err(InvocationError::Rpc(other)).reason,
            SecurityReason::UpstreamError
        );
    }

    #[test]
    fn raw_document_meta_prioritizes_voice_animation_and_sticker() {
        fn make_doc(
            mime: &str,
            attributes: Vec<tl::enums::DocumentAttribute>,
        ) -> tl::types::MessageMediaDocument {
            tl::types::MessageMediaDocument {
                nopremium: false,
                spoiler: false,
                video: false,
                round: false,
                voice: false,
                video_cover: None,
                video_timestamp: None,
                document: Some(tl::enums::Document::Document(tl::types::Document {
                    id: 1,
                    access_hash: 2,
                    file_reference: Vec::new(),
                    date: 0,
                    mime_type: mime.to_string(),
                    size: 1234,
                    thumbs: None,
                    video_thumbs: None,
                    dc_id: 2,
                    attributes,
                })),
                alt_documents: None,
                ttl_seconds: None,
            }
        }

        let voice = raw_document_meta(
            &make_doc(
                "audio/ogg",
                vec![tl::enums::DocumentAttribute::Audio(
                    tl::types::DocumentAttributeAudio {
                        voice: true,
                        duration: 9,
                        title: None,
                        performer: None,
                        waveform: None,
                    },
                )],
            ),
            false,
        );
        assert_eq!(voice.kind, MediaKind::Voice);
        assert_eq!(voice.duration_secs, Some(9));

        let music = raw_document_meta(
            &make_doc(
                "audio/mpeg",
                vec![tl::enums::DocumentAttribute::Audio(
                    tl::types::DocumentAttributeAudio {
                        voice: false,
                        duration: 120,
                        title: Some("Track".to_string()),
                        performer: None,
                        waveform: None,
                    },
                )],
            ),
            false,
        );
        assert_eq!(music.kind, MediaKind::Audio);

        let animation = raw_document_meta(
            &make_doc(
                "video/mp4",
                vec![
                    tl::enums::DocumentAttribute::Video(tl::types::DocumentAttributeVideo {
                        round_message: false,
                        supports_streaming: true,
                        nosound: true,
                        duration: 3.0,
                        w: 320,
                        h: 240,
                        preload_prefix_size: None,
                        video_start_ts: None,
                        video_codec: None,
                    }),
                    tl::enums::DocumentAttribute::Animated,
                ],
            ),
            false,
        );
        assert_eq!(animation.kind, MediaKind::Animation);

        let sticker = raw_document_meta(
            &make_doc(
                "video/webm",
                vec![
                    tl::enums::DocumentAttribute::Animated,
                    tl::enums::DocumentAttribute::Sticker(tl::types::DocumentAttributeSticker {
                        mask: false,
                        alt: "🔥".to_string(),
                        stickerset: tl::enums::InputStickerSet::Empty,
                        mask_coords: None,
                    }),
                ],
            ),
            false,
        );
        assert_eq!(sticker.kind, MediaKind::Sticker);

        let generic_doc = raw_document_meta(
            &make_doc(
                "application/pdf",
                vec![tl::enums::DocumentAttribute::Filename(
                    tl::types::DocumentAttributeFilename {
                        file_name: "spec.pdf".to_string(),
                    },
                )],
            ),
            false,
        );
        assert_eq!(generic_doc.kind, MediaKind::Document);
        assert_eq!(generic_doc.file_name.as_deref(), Some("spec.pdf"));
    }

    #[test]
    fn extract_inline_buttons_and_lookup_handle_callback_and_url_buttons() {
        let markup = tl::enums::ReplyMarkup::ReplyInlineMarkup(tl::types::ReplyInlineMarkup {
            force_reply: false,
            rows: vec![tl::enums::KeyboardInlineButtonRow::Row(
                tl::types::KeyboardInlineButtonRow {
                    buttons: vec![
                        tl::enums::KeyboardInlineButton::Button(tl::types::KeyboardInlineButton {
                            style: None,
                            text: "  Confirm Order  ".to_string(),
                            r#type: tl::enums::InlineButtonType::Callback(
                                tl::types::InlineButtonTypeCallback {
                                    requires_password: false,
                                    data: vec![0xDE, 0xAD, 0xBE, 0xEF],
                                },
                            ),
                        }),
                        tl::enums::KeyboardInlineButton::Button(tl::types::KeyboardInlineButton {
                            style: None,
                            text: "Open Site".to_string(),
                            r#type: tl::enums::InlineButtonType::Url(
                                tl::types::InlineButtonTypeUrl {
                                    url: "https://example.org".to_string(),
                                },
                            ),
                        }),
                    ],
                },
            )],
        });

        let buttons = extract_inline_buttons(Some(&markup));
        assert_eq!(buttons.len(), 1);
        assert_eq!(buttons[0].len(), 2);
        assert_eq!(buttons[0][0].text, "  Confirm Order  ");
        assert_eq!(buttons[0][0].callback_data, None);
        assert_eq!(
            buttons[0][0].callback_data_b64.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode([0xDE, 0xAD, 0xBE, 0xEF])
                    .as_str()
            )
        );
        assert_eq!(buttons[0][1].url.as_deref(), Some("https://example.org"));

        assert_eq!(
            find_callback_button_data(Some(&markup), "confirm order"),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
        assert_eq!(find_callback_button_data(Some(&markup), "Open Site"), None);
    }

    #[test]
    fn extract_other_update_events_covers_channel_edits_and_deletes() {
        let reply_header = tl::enums::MessageReplyHeader::Header(tl::types::MessageReplyHeader {
            reply_to_scheduled: false,
            forum_topic: false,
            quote: true,
            reply_to_ephemeral: false,
            reply_to_msg_id: Some(7),
            reply_to_peer_id: Some(tl::enums::Peer::Channel(tl::types::PeerChannel {
                channel_id: 888,
            })),
            reply_from: None,
            reply_media: None,
            reply_to_top_id: None,
            quote_text: Some("secret".to_string()),
            quote_entities: None,
            quote_offset: None,
            todo_item_id: None,
            poll_option: None,
            quote_rich: None,
        });
        let msg_new = sample_tl_message(
            11,
            tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 300 }),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 101 })),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 202 })),
            Some(reply_header),
            "ch msg",
        );
        let msg_edit = sample_tl_message(
            12,
            tl::enums::Peer::User(tl::types::PeerUser { user_id: 505 }),
            Some(tl::enums::Peer::User(tl::types::PeerUser { user_id: 505 })),
            None,
            None,
            "edited dm",
        );
        let msg_ch_edit = sample_tl_message(
            13,
            tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 300 }),
            None,
            None,
            None,
            "edited ch",
        );

        let updates = vec![
            tl::enums::Update::NewChannelMessage(tl::types::UpdateNewChannelMessage {
                message: msg_new,
                pts: 10,
                pts_count: 1,
            }),
            tl::enums::Update::EditMessage(tl::types::UpdateEditMessage {
                message: msg_edit,
                pts: 11,
                pts_count: 1,
            }),
            tl::enums::Update::EditChannelMessage(tl::types::UpdateEditChannelMessage {
                message: msg_ch_edit,
                pts: 12,
                pts_count: 1,
            }),
            tl::enums::Update::DeleteMessages(tl::types::UpdateDeleteMessages {
                messages: vec![401],
                pts: 13,
                pts_count: 1,
            }),
            tl::enums::Update::DeleteChannelMessages(tl::types::UpdateDeleteChannelMessages {
                channel_id: 300,
                messages: vec![501],
                pts: 14,
                pts_count: 1,
            }),
        ];

        let events = extract_other_update_events(&updates);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].kind, "new_message");
        assert_eq!(
            events[0].chat_id.as_ref().map(|c| c.as_str()),
            Some("-1000000000300")
        );
        assert_eq!(
            events[0].sender_id.as_ref().map(|c| c.as_str()),
            Some("101")
        );
        assert_eq!(
            events[0].forward_from_id.as_ref().map(|c| c.as_str()),
            Some("202")
        );
        assert_eq!(
            events[0].reply_to_peer_id.as_ref().map(|c| c.as_str()),
            Some("-1000000000888")
        );
        assert_eq!(events[1].kind, "edit_message");
        assert_eq!(events[1].message_id, Some(12));
        assert_eq!(events[2].kind, "edit_message");
        assert_eq!(events[2].message_id, Some(13));
        assert_eq!(events[3].kind, "delete_messages");
        assert_eq!(events[3].message_id, Some(401));
        assert_eq!(events[4].kind, "delete_messages");
        assert_eq!(
            events[4].chat_id.as_ref().map(|c| c.as_str()),
            Some("-1000000000300")
        );
        assert_eq!(events[4].message_id, Some(501));
    }

    #[tokio::test]
    async fn grammers_backend_is_healthy_reflects_pool_task_lifecycle() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("session.db");
        let backend = GrammersBackend::connect_with_session_max_bytes(&path, 12345, 1024).unwrap();
        assert!(backend.is_healthy());
        backend.disconnect();
        let pool_handle = backend.pool_task.lock().unwrap().take();
        if let Some(handle) = pool_handle {
            handle.abort();
            let _ = handle.await;
        }
        assert!(!backend.is_healthy());
    }

    #[tokio::test]
    async fn invoke_with_timeout_returns_upstream_error_on_timeout() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("session.db");
        let backend = GrammersBackend::connect_with_session_max_bytes(&path, 12345, 1024).unwrap();
        let err = backend
            .invoke_with_timeout(
                Duration::from_millis(5),
                std::future::pending::<Result<(), InvocationError>>(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::UpstreamError);
        assert!(err.message.contains("timed out"), "unexpected err: {err}");
        backend.disconnect();
        let pool_handle = backend.pool_task.lock().unwrap().take();
        if let Some(handle) = pool_handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    #[test]
    fn should_send_as_photo_treats_webp_and_documents_as_non_photo() {
        for photo in ["photo.jpg", "photo.JPG", "image.jpeg", "pic.PNG"] {
            assert!(
                should_send_as_photo(Path::new(photo)),
                "{photo} should be sent as photo"
            );
        }
        for doc in ["sticker.webp", "STICKER.WEBP", "report.pdf", "no_extension"] {
            assert!(
                !should_send_as_photo(Path::new(doc)),
                "{doc} must be sent as document"
            );
        }
    }

    #[test]
    fn tl_converters_extract_saved_bot_and_story_peers_for_blacklist_and_updates() {
        let allowed = CanonicalChatId::parse("1001").unwrap();
        let allowed_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 1001 });
        let blocked = CanonicalChatId::parse("9009").unwrap();
        let blocked_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 9009 });

        let storage = Arc::new(crate::storage::Storage::open_in_memory().unwrap());
        storage.add_blacklisted_chat(&blocked, None, 100).unwrap();
        let guard = crate::security::ReadBlacklistGuard::new(Arc::clone(&storage));

        // 1. saved_peer_id & via_bot_id & via_business_bot_id & saved_from_peer
        let mut via_bot = match sample_tl_message(
            1,
            allowed_peer.clone(),
            Some(allowed_peer.clone()),
            None,
            None,
            "bot",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        via_bot.via_bot_id = Some(9009);
        let msg_bot =
            convert_tl_message_raw(tl::enums::Message::Message(via_bot), &allowed).unwrap();
        assert_eq!(msg_bot.via_bot_id, Some(blocked.clone()));
        assert!(guard.filter_messages(vec![msg_bot]).unwrap().is_empty());

        let mut saved_msg = match sample_tl_message(
            2,
            allowed_peer.clone(),
            Some(allowed_peer.clone()),
            None,
            None,
            "saved",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        saved_msg.saved_peer_id = Some(blocked_peer.clone());
        let raw_saved = tl::enums::Message::Message(saved_msg);
        let msg_saved = convert_tl_message_raw(raw_saved.clone(), &allowed).unwrap();
        assert!(guard.filter_messages(vec![msg_saved]).unwrap().is_empty());
        let mut audit_peers = Vec::new();
        collect_message_peers_and_summary(&raw_saved, &mut audit_peers);
        assert!(audit_peers.contains(&blocked));

        // 2. Hidden forward author with saved_from_peer
        let mut fwd_saved = match sample_tl_message(
            3,
            allowed_peer.clone(),
            Some(allowed_peer.clone()),
            None,
            None,
            "fwd",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        fwd_saved.fwd_from = Some(tl::enums::MessageFwdHeader::Header(
            tl::types::MessageFwdHeader {
                imported: false,
                saved_out: false,
                from_id: None,
                from_name: Some("Hidden".to_string()),
                date: 1_700_000_000,
                channel_post: None,
                post_author: None,
                saved_from_peer: Some(blocked_peer.clone()),
                saved_from_msg_id: Some(77),
                saved_from_id: None,
                saved_from_name: None,
                saved_date: None,
                psa_type: None,
            },
        ));
        let msg_fwd_saved =
            convert_tl_message_raw(tl::enums::Message::Message(fwd_saved), &allowed).unwrap();
        assert_eq!(
            msg_fwd_saved
                .forward_from
                .as_ref()
                .and_then(|f| f.saved_from_peer_id.as_ref()),
            Some(&blocked)
        );
        assert!(
            guard
                .filter_messages(vec![msg_fwd_saved])
                .unwrap()
                .is_empty()
        );

        // 3. ID-less ReplyHeader with reply_from.saved_from_peer and simultaneous reply_to_peer_id != reply_from_id
        let mut idless_reply = match sample_tl_message(
            4,
            allowed_peer.clone(),
            Some(allowed_peer.clone()),
            None,
            Some(tl::enums::MessageReplyHeader::Header(
                tl::types::MessageReplyHeader {
                    reply_to_scheduled: false,
                    forum_topic: false,
                    quote: false,
                    reply_to_ephemeral: false,
                    reply_to_msg_id: None,
                    reply_to_peer_id: Some(allowed_peer.clone()),
                    reply_from: Some(tl::enums::MessageFwdHeader::Header(
                        tl::types::MessageFwdHeader {
                            imported: false,
                            saved_out: false,
                            from_id: Some(blocked_peer.clone()),
                            from_name: None,
                            date: 1_700_000_000,
                            channel_post: None,
                            post_author: None,
                            saved_from_peer: None,
                            saved_from_msg_id: None,
                            saved_from_id: None,
                            saved_from_name: None,
                            saved_date: None,
                            psa_type: None,
                        },
                    )),
                    reply_media: None,
                    reply_to_top_id: None,
                    quote_text: None,
                    quote_entities: None,
                    quote_offset: None,
                    todo_item_id: None,
                    poll_option: None,
                    quote_rich: None,
                },
            )),
            "ext reply",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        let raw_idless = tl::enums::Message::Message(idless_reply.clone());
        let ev_idless = convert_update_message(&raw_idless);
        assert_eq!(ev_idless.reply_to_peer_id, Some(allowed.clone()));
        assert_eq!(ev_idless.reply_from_id, Some(blocked.clone()));
        assert!(ev_idless.embedded_peer_ids.contains(&blocked));
        let msg_idless = convert_tl_message_raw(raw_idless, &allowed).unwrap();
        assert!(guard.filter_messages(vec![msg_idless]).unwrap().is_empty());

        // 4. Story reply header
        idless_reply.reply_to = Some(tl::enums::MessageReplyHeader::MessageReplyStoryHeader(
            tl::types::MessageReplyStoryHeader {
                peer: blocked_peer.clone(),
                story_id: 9,
            },
        ));
        let msg_story =
            convert_tl_message_raw(tl::enums::Message::Message(idless_reply), &allowed).unwrap();
        assert!(guard.filter_messages(vec![msg_story]).unwrap().is_empty());

        // 5. Incoming DM with from_id = None infers peer_id as sender_id
        let incoming_dm = sample_tl_message(5, blocked_peer, None, None, None, "dm");
        let msg_dm = convert_tl_message_raw(incoming_dm, &allowed).unwrap();
        assert_eq!(msg_dm.sender_id, Some(blocked));
        assert!(guard.filter_messages(vec![msg_dm]).unwrap().is_empty());
    }

    #[test]
    fn tl_converters_preserve_all_distinct_fwd_reply_and_business_bot_peers_for_blacklist() {
        let allowed_a = CanonicalChatId::parse("1001").unwrap();
        let peer_a = tl::enums::Peer::User(tl::types::PeerUser { user_id: 1001 });
        let peer_g = tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 2002 });
        let blocked_b = CanonicalChatId::parse("9009").unwrap();
        let peer_b = tl::enums::Peer::User(tl::types::PeerUser { user_id: 9009 });

        let storage = Arc::new(crate::storage::Storage::open_in_memory().unwrap());
        storage.add_blacklisted_chat(&blocked_b, None, 100).unwrap();
        let guard = crate::security::ReadBlacklistGuard::new(Arc::clone(&storage));

        // 1. MessageFwdHeader with three distinct peers: from_id = A, saved_from_peer = G, saved_from_id = B
        let mut fwd_msg = match sample_tl_message(
            10,
            peer_a.clone(),
            Some(peer_a.clone()),
            None,
            None,
            "fwd three peers",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        fwd_msg.fwd_from = Some(tl::enums::MessageFwdHeader::Header(
            tl::types::MessageFwdHeader {
                imported: false,
                saved_out: false,
                from_id: Some(peer_a.clone()),
                from_name: None,
                date: 1_700_000_000,
                channel_post: None,
                post_author: None,
                saved_from_peer: Some(peer_g.clone()),
                saved_from_msg_id: Some(11),
                saved_from_id: Some(peer_b.clone()),
                saved_from_name: None,
                saved_date: None,
                psa_type: None,
            },
        ));
        let converted_fwd =
            convert_tl_message_raw(tl::enums::Message::Message(fwd_msg), &allowed_a).unwrap();
        let fwd_info = converted_fwd.forward_from.as_ref().unwrap();
        assert_eq!(fwd_info.from_chat_id, Some(allowed_a.clone()));
        assert_eq!(
            fwd_info.saved_from_peer_id,
            Some(CanonicalChatId::from_parts(PeerKind::Channel, 2002).unwrap())
        );
        assert_eq!(fwd_info.saved_from_id, Some(blocked_b.clone()));
        assert!(
            guard
                .filter_messages(vec![converted_fwd])
                .unwrap()
                .is_empty(),
            "MessageFwdHeader with blacklisted saved_from_id must be filtered even when from_id and saved_from_peer are set"
        );

        // 2. MessageReplyHeader with three distinct reply_from peers: from_id = A, saved_from_peer = G, saved_from_id = B
        let reply_msg = sample_tl_message(
            11,
            peer_a.clone(),
            Some(peer_a.clone()),
            None,
            Some(tl::enums::MessageReplyHeader::Header(
                tl::types::MessageReplyHeader {
                    reply_to_scheduled: false,
                    forum_topic: false,
                    quote: false,
                    reply_to_ephemeral: false,
                    reply_to_msg_id: Some(42),
                    reply_to_peer_id: Some(peer_a.clone()),
                    reply_from: Some(tl::enums::MessageFwdHeader::Header(
                        tl::types::MessageFwdHeader {
                            imported: false,
                            saved_out: false,
                            from_id: Some(peer_a.clone()),
                            from_name: None,
                            date: 1_700_000_000,
                            channel_post: None,
                            post_author: None,
                            saved_from_peer: Some(peer_g),
                            saved_from_msg_id: None,
                            saved_from_id: Some(peer_b),
                            saved_from_name: None,
                            saved_date: None,
                            psa_type: None,
                        },
                    )),
                    reply_media: None,
                    reply_to_top_id: None,
                    quote_text: None,
                    quote_entities: None,
                    quote_offset: None,
                    todo_item_id: None,
                    poll_option: None,
                    quote_rich: None,
                },
            )),
            "reply three peers",
        );
        let converted_reply = convert_tl_message_raw(reply_msg, &allowed_a).unwrap();
        let reply_info = converted_reply.reply_to.as_ref().unwrap();
        assert_eq!(reply_info.reply_from_id, Some(allowed_a.clone()));
        assert_eq!(
            reply_info.reply_saved_from_peer_id,
            Some(CanonicalChatId::from_parts(PeerKind::Channel, 2002).unwrap())
        );
        assert_eq!(reply_info.reply_saved_from_id, Some(blocked_b.clone()));
        assert!(
            guard
                .filter_messages(vec![converted_reply])
                .unwrap()
                .is_empty(),
            "MessageReplyHeader with blacklisted reply_from.saved_from_id must be filtered even when from_id and saved_from_peer are set"
        );

        // 3. Message with both via_bot_id (allowed) and via_business_bot_id (blacklisted)
        let mut biz_msg =
            match sample_tl_message(12, peer_a.clone(), Some(peer_a), None, None, "both bots") {
                tl::enums::Message::Message(m) => m,
                _ => unreachable!(),
            };
        biz_msg.via_bot_id = Some(1001);
        biz_msg.via_business_bot_id = Some(9009);
        let converted_biz =
            convert_tl_message_raw(tl::enums::Message::Message(biz_msg), &allowed_a).unwrap();
        assert_eq!(converted_biz.via_bot_id, Some(allowed_a));
        assert_eq!(converted_biz.via_business_bot_id, Some(blocked_b));
        assert!(
            guard
                .filter_messages(vec![converted_biz])
                .unwrap()
                .is_empty(),
            "Message with blacklisted via_business_bot_id must be filtered even when via_bot_id is also set"
        );
    }

    #[tokio::test]
    async fn rusqlite_session_handles_pragmas_commit_before_cache_and_peer_batch_merge() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("session.db");

        let sess = RusqliteSession::open(&db_path).unwrap();
        let reopened = RusqliteSession::open(&db_path).unwrap();
        {
            let guard = sess.conn.lock().unwrap();
            let conn = guard.as_ref().unwrap();
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            let busy: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
            assert_eq!(busy, 5000);
        }

        // Batch with two entries for the same peer must fold rather than overwrite fields.
        sess.cache_peers(vec![
            PeerInfo::User {
                id: 700,
                auth: None,
                bot: Some(true),
                is_self: None,
            },
            PeerInfo::User {
                id: 700,
                auth: Some(PeerAuth::from_hash(12345)),
                bot: None,
                is_self: Some(false),
            },
        ])
        .await
        .unwrap();
        let cached = sess
            .peer(PeerId::user(700).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            cached,
            PeerInfo::User {
                id: 700,
                auth: Some(PeerAuth::from_hash(12345)),
                bot: Some(true),
                is_self: Some(false),
            }
        );

        // Commit-before-cache: dropping dc_home makes SQLite fail and leaves cache unchanged.
        reopened.set_home_dc_id(2).await.unwrap();
        {
            let guard = reopened.conn.lock().unwrap();
            guard
                .as_ref()
                .unwrap()
                .execute_batch("DROP TABLE dc_home;")
                .unwrap();
        }
        assert!(reopened.set_home_dc_id(5).await.is_err());
        assert_eq!(reopened.home_dc_id().unwrap(), 2);
    }

    #[tokio::test]
    async fn atomic_download_preserves_existing_file_on_error_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let existing = dir.path().join("existing.bin");
        std::fs::write(&existing, b"keep-me").unwrap();

        let err = write_temp_and_commit_atomic(&existing, "media", |mut f| async move {
            f.write_all(b"partial").await.unwrap();
            Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                "over cap",
            ))
        })
        .await
        .unwrap_err();
        assert_eq!(err.reason, SecurityReason::LengthExceeded);
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".gramcp-dl-"))
            .collect();
        assert!(leftovers.is_empty(), "temp file should be cleaned up");

        #[cfg(unix)]
        {
            let link_path = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&existing, &link_path).unwrap();
            let sym_err =
                write_temp_and_commit_atomic(&link_path, "media", |f| async move { Ok(f) })
                    .await
                    .unwrap_err();
            assert_eq!(sym_err.reason, SecurityReason::PathForbidden);
            assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me");
        }
    }

    #[test]
    fn mtproto_helpers_handle_short_updates_binary_options_flood_mute_replies_and_search_collision()
    {
        let short_paid = tl::enums::Updates::UpdateShort(tl::types::UpdateShort {
            update: tl::enums::Update::PaidReactionPrivacy(tl::types::UpdatePaidReactionPrivacy {
                private: tl::enums::PaidReactionPrivacy::Anonymous,
            }),
            date: 100,
        });
        assert_eq!(
            extract_paid_reaction_privacy(&short_paid),
            ("anonymous".to_string(), None)
        );

        let short_story = tl::enums::Updates::UpdateShort(tl::types::UpdateShort {
            update: tl::enums::Update::Story(tl::types::UpdateStory {
                peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 10 }),
                story: tl::enums::StoryItem::Deleted(tl::types::StoryItemDeleted { id: 77 }),
            }),
            date: 100,
        });
        assert_eq!(extract_story_ids_from_updates(&short_story), vec![77]);

        let raw_opt = [0x00u8, 0xFF, 0x80, 0x13];
        let encoded = encode_report_option(&raw_opt);
        assert_eq!(encoded, "hex:00ff8013");
        assert_eq!(decode_report_option(&encoded).unwrap(), raw_opt);
        assert_eq!(
            decode_report_option("hex:zz").unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        assert!(!is_notify_muted(Some(100), Some(false), 200));
        assert!(is_notify_muted(Some(300), Some(false), 200));
        assert!(is_notify_muted(None, Some(true), 200));

        for rpc_name in ["FLOOD_PREMIUM_WAIT", "SLOWMODE_WAIT", "PEER_FLOOD"] {
            let err = map_invocation_err(InvocationError::Rpc(grammers_mtsender::RpcError {
                code: 420,
                name: rpc_name.to_string(),
                value: Some(15),
                caused_by: None,
            }));
            assert_eq!(err.reason, SecurityReason::FloodWait);
        }

        assert_eq!(validate_reply_to_message_id(None).unwrap(), None);
        assert_eq!(validate_reply_to_message_id(Some(42)).unwrap(), Some(42));
        for bad in [0, -1, i64::MAX] {
            assert_eq!(
                validate_reply_to_message_id(Some(bad)).unwrap_err().reason,
                SecurityReason::InvalidInput
            );
        }

        let unique_gift =
            convert_star_gift(tl::enums::StarGift::Unique(tl::types::StarGiftUnique {
                require_premium: false,
                resale_ton_only: false,
                theme_available: false,
                burned: false,
                crafted: false,
                id: 1,
                gift_id: 2,
                title: "Unique".to_string(),
                slug: "unique-1".to_string(),
                num: 1,
                owner_id: None,
                owner_name: None,
                owner_address: None,
                attributes: Vec::new(),
                availability_issued: 20,
                availability_total: 10,
                gift_address: None,
                resell_amount: None,
                released_by: None,
                value_amount: None,
                value_currency: None,
                value_usd_amount: None,
                theme_peer: None,
                peer_color: None,
                host_id: None,
                offer_min_stars: None,
                craft_chance_permille: None,
            }));
        assert_eq!(unique_gift.availability_remains, Some(0));

        // Disjoint BasicGroup and Channel IDs must not overwrite each other.
        let users = HashMap::new();
        let basic_chat = tl::types::Chat {
            creator: false,
            left: false,
            deactivated: false,
            call_active: false,
            call_not_empty: false,
            noforwards: false,
            id: 555,
            title: "Basic 555".to_string(),
            photo: tl::enums::ChatPhoto::Empty,
            participants_count: 2,
            date: 100,
            version: 1,
            migrated_to: None,
            admin_rights: None,
            default_banned_rights: None,
        };
        let channel = tl::types::Channel {
            creator: false,
            left: false,
            broadcast: true,
            verified: false,
            megagroup: false,
            restricted: false,
            signatures: false,
            min: false,
            scam: false,
            has_link: false,
            has_geo: false,
            slowmode_enabled: false,
            call_active: false,
            call_not_empty: false,
            fake: false,
            gigagroup: false,
            noforwards: false,
            join_to_send: false,
            join_request: false,
            forum: false,
            stories_hidden: false,
            stories_hidden_min: false,
            stories_unavailable: false,
            signature_profiles: false,
            autotranslation: false,
            broadcast_messages_allowed: false,
            monoforum: false,
            forum_tabs: false,
            in_news: false,
            forum_sidebar: false,
            id: 555,
            access_hash: Some(1),
            title: "Channel 555".to_string(),
            username: Some("chan555".to_string()),
            photo: tl::enums::ChatPhoto::Empty,
            date: 100,
            restriction_reason: None,
            admin_rights: None,
            banned_rights: None,
            default_banned_rights: None,
            participants_count: None,
            usernames: None,
            stories_max_id: None,
            color: None,
            profile_color: None,
            emoji_status: None,
            level: None,
            subscription_until_date: None,
            bot_verification_icon: None,
            send_paid_messages_stars: None,
            linked_monoforum_id: None,
            linked_community_id: None,
            pinned_msg_id: None,
        };
        let mut basic_chats = HashMap::new();
        basic_chats.insert(555, &basic_chat);
        let mut channels = HashMap::new();
        channels.insert(555, &channel);

        let d_basic = found_peer_to_dialog(
            &tl::enums::Peer::Chat(tl::types::PeerChat { chat_id: 555 }),
            &users,
            &basic_chats,
            &channels,
        )
        .unwrap();
        let d_chan = found_peer_to_dialog(
            &tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 555 }),
            &users,
            &basic_chats,
            &channels,
        )
        .unwrap();
        assert_eq!(d_basic.kind, PeerKind::BasicGroup);
        assert_eq!(d_chan.kind, PeerKind::Channel);
    }

    #[test]
    fn collectible_usernames_extract_active_handles_and_resolve_dialogs() {
        let mk_uname = |name: &str, active: bool, expired: bool| {
            tl::enums::Username::Username(tl::types::Username {
                editable: false,
                active,
                deletable: false,
                expired,
                username: name.to_string(),
            })
        };

        let collectible_only = vec![
            mk_uname("Inactive_Handle", false, false),
            mk_uname("Expired_Handle", true, true),
            mk_uname("@First_Active", true, false),
            mk_uname("second_active", true, false),
            mk_uname("FIRST_ACTIVE", true, false),
        ];
        let extracted = extract_active_tl_usernames(None, Some(&collectible_only));
        assert_eq!(
            extracted,
            vec!["first_active".to_string(), "second_active".to_string()]
        );
        assert_eq!(
            primary_active_tl_username(None, Some(&collectible_only)).as_deref(),
            Some("first_active")
        );

        let with_primary = extract_active_tl_usernames(
            Some("@Primary_Handle"),
            Some(&[
                mk_uname("primary_handle", true, false),
                mk_uname("Secondary_Handle", true, false),
            ]),
        );
        assert_eq!(
            with_primary,
            vec!["primary_handle".to_string(), "secondary_handle".to_string()]
        );

        assert_eq!(
            resolve_active_username_match(&extracted, "@Second_Active").as_deref(),
            Some("second_active")
        );
        assert_eq!(
            resolve_active_username_match(&extracted, "other_handle").as_deref(),
            Some("first_active")
        );

        let user_with_collectible = tl::types::User {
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
            id: 9001,
            access_hash: Some(42),
            first_name: Some("Fragment".to_string()),
            last_name: Some("User".to_string()),
            username: None,
            phone: None,
            photo: None,
            status: None,
            bot_info_version: None,
            restriction_reason: None,
            bot_inline_placeholder: None,
            lang_code: None,
            emoji_status: None,
            usernames: Some(vec![
                mk_uname("disabled_user_handle", false, false),
                mk_uname("Collectible_User", true, false),
            ]),
            stories_max_id: None,
            color: None,
            profile_color: None,
            bot_active_users: None,
            bot_verification_icon: None,
            send_paid_messages_stars: None,
            linked_community_id: None,
        };
        let channel_with_collectible = tl::types::Channel {
            creator: false,
            left: false,
            broadcast: true,
            verified: false,
            megagroup: false,
            restricted: false,
            signatures: false,
            min: false,
            scam: false,
            has_link: false,
            has_geo: false,
            slowmode_enabled: false,
            call_active: false,
            call_not_empty: false,
            fake: false,
            gigagroup: false,
            noforwards: false,
            join_to_send: false,
            join_request: false,
            forum: false,
            stories_hidden: false,
            stories_hidden_min: false,
            stories_unavailable: false,
            signature_profiles: false,
            autotranslation: false,
            broadcast_messages_allowed: false,
            monoforum: false,
            forum_tabs: false,
            in_news: false,
            forum_sidebar: false,
            id: 9002,
            access_hash: Some(43),
            title: "Collectible Channel".to_string(),
            username: None,
            photo: tl::enums::ChatPhoto::Empty,
            date: 100,
            restriction_reason: None,
            admin_rights: None,
            banned_rights: None,
            default_banned_rights: None,
            participants_count: None,
            usernames: Some(vec![
                mk_uname("expired_chan_handle", true, true),
                mk_uname("Collectible_Chan", true, false),
            ]),
            stories_max_id: None,
            color: None,
            profile_color: None,
            emoji_status: None,
            level: None,
            subscription_until_date: None,
            bot_verification_icon: None,
            send_paid_messages_stars: None,
            linked_monoforum_id: None,
            linked_community_id: None,
            pinned_msg_id: None,
        };

        let mut users = HashMap::new();
        users.insert(9001, &user_with_collectible);
        let basic_chats = HashMap::new();
        let mut channels = HashMap::new();
        channels.insert(9002, &channel_with_collectible);

        let d_user = found_peer_to_dialog(
            &tl::enums::Peer::User(tl::types::PeerUser { user_id: 9001 }),
            &users,
            &basic_chats,
            &channels,
        )
        .unwrap();
        assert_eq!(d_user.username.as_deref(), Some("collectible_user"));

        let d_chan = found_peer_to_dialog(
            &tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 9002 }),
            &users,
            &basic_chats,
            &channels,
        )
        .unwrap();
        assert_eq!(d_chan.username.as_deref(), Some("collectible_chan"));
    }

    #[test]
    fn tl_chat_migration_pair_maps_deactivated_basic_group_to_its_supergroup() {
        let mut basic = tl::types::Chat {
            creator: false,
            left: false,
            deactivated: true,
            call_active: false,
            call_not_empty: false,
            noforwards: false,
            id: 5678,
            title: "Old".to_string(),
            photo: tl::enums::ChatPhoto::Empty,
            participants_count: 2,
            date: 100,
            version: 1,
            migrated_to: None,
            admin_rights: None,
            default_banned_rights: None,
        };
        assert_eq!(
            tl_chat_migration_pair(&tl::enums::Chat::Chat(basic.clone())),
            None
        );
        basic.migrated_to = Some(tl::enums::InputChannel::Channel(tl::types::InputChannel {
            channel_id: 99,
            access_hash: 1,
        }));
        let (old, new) = tl_chat_migration_pair(&tl::enums::Chat::Chat(basic)).unwrap();
        assert_eq!(old.as_str(), "-5678");
        assert_eq!(new.as_str(), "-1000000000099");
        assert_eq!(
            tl_chat_migration_pair(&tl::enums::Chat::Empty(tl::types::ChatEmpty { id: 1 })),
            None
        );
    }

    #[tokio::test]
    async fn rusqlite_session_close_releases_locks_and_returns_closed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("session_alias.db");
        let sess = RusqliteSession::open(&db_path).unwrap();
        sess.set_home_dc_id(2).await.unwrap();
        sess.cache_peer(PeerInfo::User {
            id: 777,
            auth: Some(PeerAuth::from_hash(1234)),
            bot: Some(false),
            is_self: Some(true),
        })
        .await
        .unwrap();
        sess.set_update_state(UpdateState::Primary {
            pts: 42,
            date: 1000,
            seq: 3,
        })
        .await
        .unwrap();

        sess.close();
        // Idempotent second close.
        sess.close();

        assert!(matches!(
            sess.set_home_dc_id(4).await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.set_dc_option(&DcOption {
                id: 4,
                ipv4: SocketAddrV4::new(Ipv4Addr::new(149, 154, 167, 92), 443),
                ipv6: SocketAddrV6::new(
                    Ipv6Addr::new(0x2001, 0x67c, 0x4e8, 0xf004, 0, 0, 0, 0xa),
                    443,
                    0,
                    0,
                ),
                auth_key: None,
            })
            .await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.peer(PeerId::self_user()).await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.cache_peer(PeerInfo::User {
                id: 888,
                auth: None,
                bot: None,
                is_self: None,
            })
            .await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.cache_peers(Vec::new()).await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.updates_state().await,
            Err(RusqliteSessionError::Closed)
        ));
        assert!(matches!(
            sess.set_update_state(UpdateState::Secondary { qts: 1 })
                .await,
            Err(RusqliteSessionError::Closed)
        ));

        // After close, sidecars can be cleaned up and DB can be removed/reopened cleanly.
        let reopened = RusqliteSession::open(&db_path).unwrap();
        assert_eq!(reopened.home_dc_id().unwrap(), 2);
        assert_eq!(reopened.updates_state().await.unwrap().pts, 42);
        reopened.close();
        std::fs::remove_file(&db_path).unwrap();
    }

    #[test]
    fn extract_all_sent_message_ids_ignores_foreign_preceding_new_message() {
        let target_chat = CanonicalChatId::parse("1001").unwrap();
        let foreign_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 9999 });
        let target_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: 1001 });
        let mut target_msg =
            match sample_tl_message(802, target_peer.clone(), None, None, None, "sent") {
                tl::enums::Message::Message(m) => m,
                _ => unreachable!(),
            };
        target_msg.out = true;

        let updates = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: sample_tl_message(77, foreign_peer, None, None, None, "incoming"),
                    pts: 10,
                    pts_count: 1,
                }),
                tl::enums::Update::MessageId(tl::types::UpdateMessageId {
                    id: 802,
                    random_id: 4242,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: tl::enums::Message::Message(target_msg),
                    pts: 11,
                    pts_count: 1,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });

        let ids = crate::backend::grammers_parity_write::extract_all_sent_message_ids(
            &updates,
            &[4242],
            &target_chat,
            None,
        );
        assert_eq!(ids, vec![802]);

        // Also when NewMessage lacks UpdateMessageId and only target outgoing message is present.
        let updates_without_id_map = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: sample_tl_message(
                        77,
                        tl::enums::Peer::User(tl::types::PeerUser { user_id: 9999 }),
                        None,
                        None,
                        None,
                        "foreign",
                    ),
                    pts: 10,
                    pts_count: 1,
                }),
                tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                    message: tl::enums::Message::Message({
                        let mut m =
                            match sample_tl_message(803, target_peer, None, None, None, "outgoing")
                            {
                                tl::enums::Message::Message(m) => m,
                                _ => unreachable!(),
                            };
                        m.out = true;
                        m
                    }),
                    pts: 11,
                    pts_count: 1,
                }),
            ],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            crate::backend::grammers_parity_write::extract_all_sent_message_ids(
                &updates_without_id_map,
                &[4242],
                &target_chat,
                None,
            ),
            vec![803]
        );
    }

    #[test]
    fn validate_updates_offset_and_cursor_progression() {
        assert_eq!(validate_updates_offset(None).unwrap(), None);
        assert_eq!(validate_updates_offset(Some(1)).unwrap(), Some(1));
        assert_eq!(
            validate_updates_offset(Some(i64::from(i32::MAX))).unwrap(),
            Some(i32::MAX)
        );
        for invalid in [0, -1, -100, i64::from(i32::MAX) + 1, i64::MIN] {
            let err = validate_updates_offset(Some(invalid)).unwrap_err();
            assert_eq!(err.reason, SecurityReason::InvalidInput);
        }

        assert!(should_persist_update_state(None, 50, 100));
        assert!(!should_persist_update_state(Some(10), 50, 100));
        assert!(should_persist_update_state(Some(10), 100, 100));
        assert!(should_persist_update_state(Some(10), 120, 100));
    }

    #[test]
    fn save_folder_helpers_reject_chatlists_and_preserve_unchanged_title_entities() {
        let chatlist = tl::enums::DialogFilter::Chatlist(tl::types::DialogFilterChatlist {
            has_my_invites: false,
            title_noanimate: false,
            id: 7,
            title: tl::enums::TextWithEntities::Entities(tl::types::TextWithEntities {
                text: "Shared".to_string(),
                entities: Vec::new(),
            }),
            emoticon: None,
            color: None,
            pinned_peers: Vec::new(),
            include_peers: Vec::new(),
        });
        let standard = tl::enums::DialogFilter::Filter(tl::types::DialogFilter {
            contacts: true,
            non_contacts: false,
            groups: false,
            broadcasts: false,
            bots: false,
            exclude_muted: false,
            exclude_read: false,
            exclude_archived: false,
            title_noanimate: false,
            id: 8,
            title: tl::enums::TextWithEntities::Entities(tl::types::TextWithEntities {
                text: "Work".to_string(),
                entities: vec![tl::enums::MessageEntity::Bold(
                    tl::types::MessageEntityBold {
                        offset: 0,
                        length: 4,
                    },
                )],
            }),
            emoticon: None,
            color: None,
            pinned_peers: Vec::new(),
            include_peers: Vec::new(),
            exclude_peers: Vec::new(),
        });

        let err =
            find_existing_standard_folder(vec![chatlist.clone(), standard.clone()], 7).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
        assert!(err.message.contains("shareable chatlist"));

        let found = find_existing_standard_folder(vec![chatlist, standard], 8)
            .unwrap()
            .expect("standard folder should match");
        assert_eq!(found.id, 8);
        assert_eq!(
            find_existing_standard_folder(vec![tl::enums::DialogFilter::Default], 9).unwrap(),
            None
        );

        let tl::enums::TextWithEntities::Entities(kept) =
            resolve_saved_folder_title(Some(&found.title), "Work");
        assert_eq!(kept.text, "Work");
        assert_eq!(kept.entities.len(), 1);

        let tl::enums::TextWithEntities::Entities(replaced) =
            resolve_saved_folder_title(Some(&found.title), "Personal");
        assert_eq!(replaced.text, "Personal");
        assert!(replaced.entities.is_empty());
    }

    #[test]
    fn resolve_chat_reactions_handles_none_some_and_all() {
        assert_eq!(resolve_chat_reactions(None), None);
        assert_eq!(
            resolve_chat_reactions(Some(&tl::enums::ChatReactions::All(
                tl::types::ChatReactionsAll { allow_custom: true }
            ))),
            None
        );
        assert_eq!(
            resolve_chat_reactions(Some(&tl::enums::ChatReactions::None)),
            Some(Vec::new())
        );
        let some = tl::enums::ChatReactions::Some(tl::types::ChatReactionsSome {
            reactions: vec![
                tl::enums::Reaction::Emoji(tl::types::ReactionEmoji {
                    emoticon: "👍".to_string(),
                }),
                tl::enums::Reaction::CustomEmoji(tl::types::ReactionCustomEmoji {
                    document_id: 98765,
                }),
                tl::enums::Reaction::Paid,
                tl::enums::Reaction::Empty,
            ],
        });
        assert_eq!(
            resolve_chat_reactions(Some(&some)),
            Some(vec![
                "👍".to_string(),
                "custom:98765".to_string(),
                "paid".to_string(),
            ])
        );
    }

    #[test]
    fn select_profile_photos_to_delete_errors_when_requested_ids_missing() {
        let photo = tl::enums::Photo::Photo(tl::types::Photo {
            has_stickers: false,
            id: 101,
            access_hash: 202,
            file_reference: vec![1, 2, 3],
            date: 1000,
            sizes: Vec::new(),
            video_sizes: None,
            dc_id: 2,
        });
        let err =
            select_profile_photos_to_delete(std::slice::from_ref(&photo), &[999]).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
        assert!(err.message.contains("none of the specified photo_ids"));

        let matched = select_profile_photos_to_delete(&[photo], &[101]).unwrap();
        assert_eq!(matched.len(), 1);
    }

    #[tokio::test]
    async fn get_chat_info_me_helper_and_resolved_peer_active_usernames() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("session.db");
        let backend = GrammersBackend::connect_with_session_max_bytes(&path, 12345, 1024).unwrap();
        let mk_uname = |name: &str, active: bool| {
            tl::enums::Username::Username(tl::types::Username {
                editable: false,
                active,
                deletable: false,
                expired: false,
                username: name.to_string(),
            })
        };
        let tl_user = tl::types::User {
            is_self: true,
            contact: false,
            mutual_contact: false,
            deleted: false,
            bot: false,
            bot_chat_history: false,
            bot_nochats: false,
            verified: true,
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
            id: 4242,
            access_hash: Some(99),
            first_name: Some("Self".to_string()),
            last_name: Some("User".to_string()),
            username: Some("primary_me".to_string()),
            phone: None,
            photo: None,
            status: None,
            bot_info_version: None,
            restriction_reason: None,
            bot_inline_placeholder: None,
            lang_code: None,
            emoji_status: None,
            usernames: Some(vec![
                mk_uname("primary_me", true),
                mk_uname("collectible_me", true),
                mk_uname("inactive_me", false),
            ]),
            stories_max_id: None,
            color: None,
            profile_color: None,
            bot_active_users: None,
            bot_verification_icon: None,
            send_paid_messages_stars: None,
            linked_community_id: None,
        };
        let peer_user =
            grammers_client::peer::User::from_raw(&backend.client, tl::enums::User::User(tl_user));
        let info = chat_info_from_me_user(&peer_user, Some("About me".to_string()));
        assert_eq!(info.chat_id, CanonicalChatId::me());
        assert_eq!(info.kind, PeerKind::User);
        assert_eq!(info.title, "Self User");
        assert_eq!(info.username.as_deref(), Some("primary_me"));
        assert_eq!(info.description.as_deref(), Some("About me"));
        assert!(info.is_verified);
        assert!(!info.is_scam);

        let info_empty_bio = chat_info_from_me_user(&peer_user, Some(String::new()));
        assert_eq!(info_empty_bio.description, None);

        let resolved_me = user_to_resolved_me(&peer_user);
        assert_eq!(resolved_me.chat_id, CanonicalChatId::me());
        assert_eq!(resolved_me.username.as_deref(), Some("primary_me"));
        assert_eq!(
            resolved_me.active_usernames,
            vec!["primary_me".to_string(), "collectible_me".to_string()]
        );
        assert!(resolved_me.matches_username("@primary_me"));
        assert!(resolved_me.matches_username("COLLECTIBLE_ME"));
        assert!(!resolved_me.matches_username("inactive_me"));

        let peer = Peer::User(peer_user);
        let resolved_expected =
            peer_to_resolved_with_expected(&peer, Some("collectible_me")).unwrap();
        assert_eq!(
            resolved_expected.username.as_deref(),
            Some("collectible_me")
        );
        assert_eq!(
            resolved_expected.active_usernames,
            vec!["primary_me".to_string(), "collectible_me".to_string()]
        );

        assert!(should_refresh_update_state_on_too_long(None));
        assert!(!should_refresh_update_state_on_too_long(Some(10)));

        backend.disconnect();
        let pool_handle = backend.pool_task.lock().unwrap().take();
        if let Some(handle) = pool_handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    #[tokio::test]
    async fn extract_single_sent_message_id_rejects_non_positive_and_handles_me() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("session.db");
        let backend = GrammersBackend::connect_with_session_max_bytes(&path, 12345, 1024).unwrap();
        let self_id = CanonicalChatId::parse("777").unwrap();
        backend.cache_self_user_id(&self_id);

        let zero_short =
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
        assert_eq!(
            backend
                .extract_single_sent_message_id(&zero_short, 11, &CanonicalChatId::me())
                .await,
            None
        );

        let neg_short =
            tl::enums::Updates::UpdateShortSentMessage(tl::types::UpdateShortSentMessage {
                out: true,
                id: -42,
                pts: 1,
                pts_count: 1,
                date: 100,
                media: None,
                entities: None,
                ttl_period: None,
            });
        assert_eq!(
            backend
                .extract_single_sent_message_id(&neg_short, 11, &CanonicalChatId::me())
                .await,
            None
        );

        let mut me_msg = match sample_tl_message(
            905,
            tl::enums::Peer::User(tl::types::PeerUser { user_id: 777 }),
            None,
            None,
            None,
            "saved note",
        ) {
            tl::enums::Message::Message(m) => m,
            _ => unreachable!(),
        };
        me_msg.out = true;
        let me_updates = tl::enums::Updates::Updates(tl::types::Updates {
            updates: vec![tl::enums::Update::NewMessage(tl::types::UpdateNewMessage {
                message: tl::enums::Message::Message(me_msg),
                pts: 2,
                pts_count: 1,
            })],
            users: Vec::new(),
            chats: Vec::new(),
            date: 100,
            seq: 1,
        });
        assert_eq!(
            backend
                .extract_single_sent_message_id(&me_updates, 99, &CanonicalChatId::me())
                .await,
            Some(905)
        );

        backend.disconnect();
        let pool_handle = backend.pool_task.lock().unwrap().take();
        if let Some(handle) = pool_handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    #[test]
    fn extract_inline_buttons_preserves_binary_callback_bytes_via_base64() {
        let markup = tl::enums::ReplyMarkup::ReplyInlineMarkup(tl::types::ReplyInlineMarkup {
            force_reply: false,
            rows: vec![tl::enums::KeyboardInlineButtonRow::Row(
                tl::types::KeyboardInlineButtonRow {
                    buttons: vec![
                        tl::enums::KeyboardInlineButton::Button(tl::types::KeyboardInlineButton {
                            style: None,
                            text: "TextBtn".to_string(),
                            r#type: tl::enums::InlineButtonType::Callback(
                                tl::types::InlineButtonTypeCallback {
                                    requires_password: false,
                                    data: b"ok:1".to_vec(),
                                },
                            ),
                        }),
                        tl::enums::KeyboardInlineButton::Button(tl::types::KeyboardInlineButton {
                            style: None,
                            text: "BinBtn".to_string(),
                            r#type: tl::enums::InlineButtonType::Callback(
                                tl::types::InlineButtonTypeCallback {
                                    requires_password: false,
                                    data: vec![0xff, 0x00, 0xfe, 0x80],
                                },
                            ),
                        }),
                    ],
                },
            )],
        });
        let rows = extract_inline_buttons(Some(&markup));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].callback_data.as_deref(), Some("ok:1"));
        assert_eq!(rows[0][0].callback_data_b64, None);
        assert_eq!(rows[0][1].callback_data, None);
        assert_eq!(rows[0][1].callback_data_b64.as_deref(), Some("/wD+gA=="));
    }

    #[test]
    fn dialog_flags_preserve_unread_mark_and_invalid_ids_error_without_me_fallback() {
        let raw_dialog = tl::enums::Dialog::Dialog(tl::types::Dialog {
            pinned: true,
            unread_mark: true,
            view_forum_as_messages: false,
            peer: tl::enums::Peer::User(tl::types::PeerUser { user_id: 42 }),
            top_message: 10,
            read_inbox_max_id: 5,
            read_outbox_max_id: 5,
            unread_count: 0,
            unread_mentions_count: 0,
            unread_reactions_count: 0,
            unread_poll_votes_count: 0,
            notify_settings: tl::enums::PeerNotifySettings::Settings(
                tl::types::PeerNotifySettings {
                    show_previews: None,
                    silent: Some(false),
                    mute_until: None,
                    ios_sound: None,
                    android_sound: None,
                    other_sound: None,
                    stories_muted: None,
                    stories_hide_sender: None,
                    stories_ios_sound: None,
                    stories_android_sound: None,
                    stories_other_sound: None,
                },
            ),
            pts: None,
            draft: None,
            folder_id: None,
            ttl_period: None,
        });
        let (unread_count, unread_mark, pinned, folder_id, muted) =
            extract_dialog_flags(&raw_dialog, 1_700_000_000);
        assert_eq!(unread_count, 0);
        assert!(unread_mark);
        assert!(pinned);
        assert_eq!(folder_id, None);
        assert!(!muted);

        let bad_admin_ev =
            tl::enums::ChannelAdminLogEvent::Event(tl::types::ChannelAdminLogEvent {
                id: 1,
                date: 100,
                user_id: 0,
                action: tl::enums::ChannelAdminLogEventAction::ToggleSlowMode(
                    tl::types::ChannelAdminLogEventActionToggleSlowMode {
                        prev_value: 0,
                        new_value: 10,
                    },
                ),
            });
        assert!(convert_admin_log_event(bad_admin_ev).is_err());

        let bad_story_peer = tl::enums::Peer::User(tl::types::PeerUser { user_id: -5 });
        assert!(extract_story_feed_peer_id(&bad_story_peer).is_err());

        let bad_invite =
            tl::enums::ExportedChatInvite::ChatInviteExported(tl::types::ChatInviteExported {
                revoked: false,
                permanent: false,
                request_needed: false,
                link: "https://t.me/+abc".to_string(),
                admin_id: 0,
                date: 100,
                start_date: None,
                expire_date: None,
                usage_limit: None,
                usage: None,
                requested: None,
                subscription_expired: None,
                title: None,
                subscription_pricing: None,
            });
        assert!(convert_exported_invite(bad_invite).is_err());
    }

    #[test]
    fn convert_tl_forum_topic_populates_from_id() {
        let raw_topic = tl::enums::ForumTopic::Topic(tl::types::ForumTopic {
            my: false,
            closed: false,
            pinned: true,
            short: false,
            hidden: false,
            title_missing: false,
            id: 77,
            date: 100,
            peer: tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: 500 }),
            title: "Topic".to_string(),
            icon_color: 0,
            icon_emoji_id: None,
            top_message: 77,
            read_inbox_max_id: 0,
            read_outbox_max_id: 0,
            unread_count: 3,
            unread_mentions_count: 0,
            unread_reactions_count: 0,
            unread_poll_votes_count: 0,
            from_id: tl::enums::Peer::User(tl::types::PeerUser { user_id: 1234 }),
            notify_settings: tl::enums::PeerNotifySettings::Settings(
                tl::types::PeerNotifySettings {
                    show_previews: None,
                    silent: None,
                    mute_until: None,
                    ios_sound: None,
                    android_sound: None,
                    other_sound: None,
                    stories_muted: None,
                    stories_hide_sender: None,
                    stories_ios_sound: None,
                    stories_android_sound: None,
                    stories_other_sound: None,
                },
            ),
            draft: None,
        });
        let parsed = convert_tl_forum_topic(raw_topic).unwrap();
        assert_eq!(
            parsed.from_id,
            Some(CanonicalChatId::from_parts(PeerKind::User, 1234).unwrap())
        );
    }
}
