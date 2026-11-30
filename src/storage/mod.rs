use std::collections::{BTreeSet, HashSet};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
    params_from_iter, types::Value as SqlValue,
};
use serde::{Deserialize, Serialize};

use crate::config::{SignatureConfig, WhitelistMode};
use crate::types::{
    AccountId, AuditEvent, AuditRecord, CanonicalChatId, GLOBAL_ACCOUNT_ID, PinnedChat,
    SecurityError, SecurityReason,
};

/// Reserved rate-limit row IDs that can be committed or rolled back atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitReservation {
    pub row_ids: Vec<i64>,
}

/// Persisted pending scheduled send (a message queued server-side for a future `schedule_date`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduledSendRecord {
    pub chat_id: CanonicalChatId,
    pub message_id: i64,
    /// Unix milliseconds at which Telegram will deliver the message.
    pub schedule_at_ms: i64,
    pub created_at_ms: i64,
}

/// Stored read-blacklist record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlacklistEntry {
    pub peer_id: CanonicalChatId,
    pub label: Option<String>,
    pub added_at_ms: i64,
}

/// Registered OAuth 2.1 dynamic client record in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// Single-use OAuth 2.1 PKCE authorization code record in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthAuthCodeRecord {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: String,
    pub subject: String,
    pub expires_at_ms: i64,
    pub used_at_ms: Option<i64>,
}

/// Issued OAuth 2.1 access + refresh token pair hashes for atomic storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthTokenPair {
    pub access_hash: String,
    pub refresh_hash: String,
    pub family_id: String,
    pub client_id: String,
    pub subject: String,
    pub scope: String,
    pub access_expires_at_ms: i64,
    pub refresh_expires_at_ms: i64,
    pub created_at_ms: i64,
}

/// Stored OAuth 2.1 token row returned from lookup/verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthTokenRecord {
    pub token_hash: String,
    pub token_kind: String,
    pub family_id: String,
    pub client_id: String,
    pub subject: String,
    pub scope: String,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// Result of rotating an OAuth 2.1 refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    Rotated {
        family_id: String,
        client_id: String,
        subject: String,
        scope: String,
    },
    ReuseDetected {
        family_id: String,
        client_id: String,
        subject: String,
    },
    Rejected {
        error: &'static str,
        description: String,
    },
    InvalidOrExpired,
}

/// Result of consuming a single-use OAuth 2.1 authorization code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCodeConsumeOutcome {
    Consumed(OAuthAuthCodeRecord),
    ReuseDetected {
        client_id: String,
        subject: String,
        minted_family_id: Option<String>,
    },
    InvalidOrExpired,
}

/// Persisted dynamic account metadata stored in SQLite (`v3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicAccountRecord {
    pub account_id: AccountId,
    pub display_name: String,
    pub created_at_ms: i64,
}

/// Outcome of purging per-account state and OAuth grants for a removed account alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountPurgeReport {
    /// Active OAuth access and refresh tokens revoked (whole token families).
    pub revoked_tokens: usize,
    /// Unused OAuth authorization codes invalidated.
    pub invalidated_auth_codes: usize,
}

/// Maximum number of security-relevant rows (everything except denial noise) retained per account
/// in `audit_log` before the oldest rows are pruned.
pub const MAX_AUDIT_ROWS: usize = 50_000;

/// Maximum number of denial-noise rows (`deny_*`, `username_mismatch`, failed logins) retained per
/// account. Denials are capped separately so a flood of rejected calls cannot evict `pre_*`,
/// `gate_check`, or other mutation records.
pub const MAX_DENIAL_AUDIT_ROWS: usize = 5_000;

/// Maximum stored bytes for `event_type`, `tool_name`, and `target_peer` audit fields.
pub const MAX_AUDIT_FIELD_BYTES: usize = 256;

/// Maximum stored bytes of serialized audit `details`; larger payloads are replaced by a preview.
pub const MAX_AUDIT_DETAILS_BYTES: usize = 4096;

/// SQL predicate selecting denial-noise audit rows for separate retention.
const DENIAL_AUDIT_PREDICATE: &str = "(substr(event_type, 1, 5) = 'deny_' \
     OR event_type IN ('username_mismatch', 'login_failed', 'login_locked'))";

/// Truncates `value` to at most `max_bytes` bytes on a UTF-8 char boundary, ending with `…` when cut.
pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    const MARKER: &str = "…";
    let with_marker = max_bytes >= MARKER.len();
    let budget = if with_marker {
        max_bytes - MARKER.len()
    } else {
        max_bytes
    };
    let mut end = budget.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(&value[..end]);
    if with_marker {
        out.push_str(MARKER);
    }
    out
}

fn bounded_audit_details_json(details: &serde_json::Value) -> Result<String, SecurityError> {
    let raw = serde_json::to_string(details).map_err(|err| {
        SecurityError::new(
            SecurityReason::AuditFailed,
            format!("failed to serialize audit details: {err}"),
        )
    })?;
    if raw.len() <= MAX_AUDIT_DETAILS_BYTES {
        return Ok(raw);
    }
    let bounded = serde_json::json!({
        "truncated": true,
        "original_bytes": raw.len(),
        "preview": truncate_utf8(&raw, MAX_AUDIT_DETAILS_BYTES / 2),
    });
    serde_json::to_string(&bounded).map_err(|err| {
        SecurityError::new(
            SecurityReason::AuditFailed,
            format!("failed to serialize truncated audit details: {err}"),
        )
    })
}

/// Thread-safe SQLite state wrapper enforcing strict permissions and fail-closed persistence.
#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
    account_id: AccountId,
    oauth_rate_limit_calls: Arc<AtomicU64>,
    audit_write_calls: Arc<AtomicU64>,
    sent_message_write_calls: Arc<AtomicU64>,
}

impl Storage {
    /// Opens or creates the SQLite state database at `db_path`, ensuring `0700` parent directory
    /// and `0600` database file permissions on Unix.
    pub fn open(db_path: &Path) -> Result<Self, SecurityError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let mut dir_builder = std::fs::DirBuilder::new();
            dir_builder.recursive(true);
            #[cfg(unix)]
            dir_builder.mode(0o700);
            dir_builder.create(parent).map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to create state directory {}: {err}",
                        parent.display()
                    ),
                )
            })?;
            #[cfg(unix)]
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                |err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!(
                            "failed to set 0700 permissions on {}: {err}",
                            parent.display()
                        ),
                    )
                },
            )?;
        }

        #[cfg(unix)]
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(db_path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to create database file {}: {err}",
                        db_path.display()
                    ),
                ));
            }
        }

        let mut conn = Connection::open(db_path).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to open sqlite database {}: {err}",
                    db_path.display()
                ),
            )
        })?;

        enforce_db_file_permissions(db_path)?;
        init_connection(&mut conn)?;
        enforce_db_file_permissions(db_path)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(db_path.to_path_buf()),
            account_id: AccountId::default_account(),
            oauth_rate_limit_calls: Arc::new(AtomicU64::new(0)),
            audit_write_calls: Arc::new(AtomicU64::new(0)),
            sent_message_write_calls: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Opens an existing SQLite state database strictly read-only without creating files or running migrations.
    pub fn open_read_only(db_path: &Path) -> Result<Self, SecurityError> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to open read-only sqlite database {}: {err}",
                    db_path.display()
                ),
            )
        })?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA query_only = ON;",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to configure read-only sqlite pragmas: {err}"),
            )
        })?;
        let user_version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read sqlite user_version: {err}"),
                )
            })?;
        if user_version > SCHEMA_VERSION {
            return Err(SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "unsupported sqlite schema version {user_version} (max supported {SCHEMA_VERSION})"
                ),
            ));
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(db_path.to_path_buf()),
            account_id: AccountId::default_account(),
            oauth_rate_limit_calls: Arc::new(AtomicU64::new(0)),
            audit_write_calls: Arc::new(AtomicU64::new(0)),
            sent_message_write_calls: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Opens an ephemeral in-memory SQLite state database for unit testing.
    pub fn open_in_memory() -> Result<Self, SecurityError> {
        let mut conn = Connection::open_in_memory().map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to open in-memory sqlite database: {err}"),
            )
        })?;
        init_connection(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
            account_id: AccountId::default_account(),
            oauth_rate_limit_calls: Arc::new(AtomicU64::new(0)),
            audit_write_calls: Arc::new(AtomicU64::new(0)),
            sent_message_write_calls: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns a view of this storage handle scoped to `account_id`.
    pub fn for_account(&self, account_id: AccountId) -> Self {
        Self {
            conn: Arc::clone(&self.conn),
            db_path: self.db_path.clone(),
            account_id,
            oauth_rate_limit_calls: Arc::clone(&self.oauth_rate_limit_calls),
            audit_write_calls: Arc::clone(&self.audit_write_calls),
            sent_message_write_calls: Arc::clone(&self.sent_message_write_calls),
        }
    }

    /// Executes a blocking `Storage` closure on Tokio's blocking thread pool.
    pub async fn run_blocking<T, F>(&self, f: F) -> Result<T, SecurityError>
    where
        T: Send + 'static,
        F: FnOnce(&Storage) -> Result<T, SecurityError> + Send + 'static,
    {
        let storage = self.clone();
        tokio::task::spawn_blocking(move || f(&storage))
            .await
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("blocking storage task failed: {err}"),
                )
            })?
    }

    /// Returns the account alias scope bound to this storage handle.
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Returns the filesystem path of the SQLite database when file-backed.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, SecurityError> {
        self.conn.lock().map_err(|_| {
            SecurityError::new(
                SecurityReason::StorageError,
                "storage connection mutex poisoned",
            )
        })
    }

    /// Executes a closure inside an `IMMEDIATE` SQLite transaction.
    pub fn with_transaction<T, F>(&self, f: F) -> Result<T, SecurityError>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, SecurityError>,
    {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to begin transaction: {err}"),
                )
            })?;
        let result = f(&tx)?;
        tx.commit().map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to commit transaction: {err}"),
            )
        })?;
        Ok(result)
    }

    /// Reads an arbitrary setting value from `settings` scoped to `self.account_id`.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT value FROM settings WHERE account_id = ?1 AND key = ?2",
            params![self.account_id.as_str(), key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to read setting {key}: {err}"),
            )
        })
    }

    /// Atomically upserts a setting key/value pair into `settings` scoped to `self.account_id`.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), SecurityError> {
        let now_ms = Timestamp::now().as_millisecond();
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO settings (account_id, key, value, updated_at_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
                params![acct, key, value, now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to write setting {key}: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Deletes a setting key scoped to `self.account_id` and returns true if a row was removed.
    pub fn delete_setting(&self, key: &str) -> Result<bool, SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "DELETE FROM settings WHERE account_id = ?1 AND key = ?2",
                    params![acct, key],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to delete setting {key}: {err}"),
                    )
                })?;
            Ok(affected > 0)
        })
    }

    /// Reads the monotonic settings session epoch under `GLOBAL_ACCOUNT_ID` to invalidate pre-logout cookies.
    pub fn get_session_epoch(&self) -> Result<u64, SecurityError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE account_id = ?1 AND key = 'settings_session_epoch'",
                params![GLOBAL_ACCOUNT_ID],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read settings_session_epoch: {err}"),
                )
            })?;
        let Some(raw) = raw else {
            return Ok(0);
        };
        raw.trim().parse::<u64>().map_err(|_| {
            SecurityError::new(
                SecurityReason::StorageError,
                "invalid settings_session_epoch value in storage",
            )
        })
    }

    /// Atomically increments the global monotonic settings session epoch and returns the new epoch.
    pub fn bump_session_epoch(&self) -> Result<u64, SecurityError> {
        let now_ms = Timestamp::now().as_millisecond();
        self.with_transaction(|tx| {
            let current_raw: Option<String> = tx
                .query_row(
                    "SELECT value FROM settings WHERE account_id = ?1 AND key = 'settings_session_epoch'",
                    params![GLOBAL_ACCOUNT_ID],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to read settings_session_epoch: {err}"),
                    )
                })?;
            let current = match current_raw {
                None => 0,
                Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        "invalid settings_session_epoch value in storage",
                    )
                })?,
            };
            let next = current.saturating_add(1);
            tx.execute(
                "INSERT INTO settings (account_id, key, value, updated_at_ms)
                 VALUES (?1, 'settings_session_epoch', ?2, ?3)
                 ON CONFLICT(account_id, key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
                params![GLOBAL_ACCOUNT_ID, next.to_string(), now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to update settings_session_epoch: {err}"),
                )
            })?;
            Ok(next)
        })
    }

    /// Returns whether sending is paused via the persistent kill-switch (`sending_paused`).
    pub fn is_sending_paused(&self) -> Result<bool, SecurityError> {
        match self.get_setting("sending_paused")? {
            None => Ok(false),
            Some(val) => match val.trim() {
                "true" => Ok(true),
                "false" => Ok(false),
                other => Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!("invalid sending_paused value in settings: {other}"),
                )),
            },
        }
    }

    /// Atomically updates the `sending_paused` kill-switch setting.
    pub fn set_sending_paused(&self, paused: bool) -> Result<(), SecurityError> {
        self.set_setting("sending_paused", if paused { "true" } else { "false" })
    }

    /// Reads the persisted enabled tool set if explicitly configured in `settings`.
    pub fn get_enabled_tools(&self) -> Result<Option<BTreeSet<String>>, SecurityError> {
        match self.get_setting("enabled_tools")? {
            None => Ok(None),
            Some(raw) => {
                let parsed: BTreeSet<String> = serde_json::from_str(&raw).map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to parse enabled_tools setting: {err}"),
                    )
                })?;
                Ok(Some(parsed))
            }
        }
    }

    /// Persists the enabled tool set atomically in `settings`.
    pub fn set_enabled_tools(&self, tools: &BTreeSet<String>) -> Result<(), SecurityError> {
        let encoded = serde_json::to_string(tools).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to serialize enabled_tools: {err}"),
            )
        })?;
        self.set_setting("enabled_tools", &encoded)
    }

    /// Inserts or updates a pinned destination in `send_whitelist`.
    pub fn add_whitelisted_chat(
        &self,
        chat: &PinnedChat,
        added_at_ms: i64,
    ) -> Result<(), SecurityError> {
        let acct = self.account_id.as_str();
        let normalized_username = normalize_pinned_username(chat.pinned_username.as_deref());
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO send_whitelist (account_id, peer_id, pinned_username, label, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id, peer_id) DO UPDATE SET
                    pinned_username = excluded.pinned_username,
                    label = excluded.label,
                    added_at = excluded.added_at",
                params![
                    acct,
                    chat.peer_id.as_str(),
                    normalized_username,
                    chat.label.as_deref(),
                    added_at_ms
                ],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to add whitelisted chat: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Removes a peer from `send_whitelist`.
    pub fn remove_whitelisted_chat(
        &self,
        peer_id: &CanonicalChatId,
    ) -> Result<bool, SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "DELETE FROM send_whitelist WHERE account_id = ?1 AND peer_id = ?2",
                    params![acct, peer_id.as_str()],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to remove whitelisted chat: {err}"),
                    )
                })?;
            Ok(affected > 0)
        })
    }

    /// Fetches a whitelisted peer entry by canonical ID.
    pub fn get_whitelisted_chat(
        &self,
        peer_id: &CanonicalChatId,
    ) -> Result<Option<PinnedChat>, SecurityError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT peer_id, pinned_username, label FROM send_whitelist WHERE account_id = ?1 AND peer_id = ?2",
                params![self.account_id.as_str(), peer_id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query send_whitelist: {err}"),
                )
            })?;
        match row {
            None => Ok(None),
            Some((id, pinned_username, label)) => Ok(Some(PinnedChat {
                peer_id: CanonicalChatId::parse(&id)?,
                pinned_username,
                label,
            })),
        }
    }

    /// Finds all whitelisted chats pinned to the given normalized username.
    pub fn find_whitelisted_by_username(
        &self,
        username: &str,
    ) -> Result<Vec<PinnedChat>, SecurityError> {
        let normalized = username.trim().trim_start_matches('@').to_ascii_lowercase();
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, pinned_username, label
                 FROM send_whitelist
                 WHERE account_id = ?1 AND LOWER(pinned_username) = ?2
                 ORDER BY peer_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare whitelist username lookup: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![self.account_id.as_str(), normalized], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query whitelist by username: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, pinned_username, label) = item.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read whitelist row: {err}"),
                )
            })?;
            out.push(PinnedChat {
                peer_id: CanonicalChatId::parse(&id)?,
                pinned_username,
                label,
            });
        }
        Ok(out)
    }

    /// Lists all whitelisted destinations.
    pub fn list_whitelisted_chats(&self) -> Result<Vec<PinnedChat>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, pinned_username, label FROM send_whitelist WHERE account_id = ?1 ORDER BY peer_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to list send_whitelist: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![self.account_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query send_whitelist: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, pinned_username, label) = item.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read send_whitelist row: {err}"),
                )
            })?;
            out.push(PinnedChat {
                peer_id: CanonicalChatId::parse(&id)?,
                pinned_username,
                label,
            });
        }
        Ok(out)
    }

    /// Adds or updates a peer in `read_blacklist`.
    pub fn add_blacklisted_chat(
        &self,
        peer_id: &CanonicalChatId,
        label: Option<&str>,
        added_at_ms: i64,
    ) -> Result<(), SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO read_blacklist (account_id, peer_id, label, added_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, peer_id) DO UPDATE SET
                    label = excluded.label,
                    added_at = excluded.added_at",
                params![acct, peer_id.as_str(), label, added_at_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to add blacklisted chat: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Removes a peer from `read_blacklist`.
    pub fn remove_blacklisted_chat(
        &self,
        peer_id: &CanonicalChatId,
    ) -> Result<bool, SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "DELETE FROM read_blacklist WHERE account_id = ?1 AND peer_id = ?2",
                    params![acct, peer_id.as_str()],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to remove blacklisted chat: {err}"),
                    )
                })?;
            Ok(affected > 0)
        })
    }

    /// Checks whether a canonical chat ID is blacklisted from read/source access.
    pub fn is_blacklisted(&self, peer_id: &CanonicalChatId) -> Result<bool, SecurityError> {
        let conn = self.lock_conn()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM read_blacklist WHERE account_id = ?1 AND peer_id = ?2",
                params![self.account_id.as_str(), peer_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to check read_blacklist: {err}"),
                )
            })?;
        Ok(found.is_some())
    }

    /// Lists all blacklisted canonical chat IDs.
    pub fn list_blacklisted_chats(&self) -> Result<HashSet<CanonicalChatId>, SecurityError> {
        let entries = self.list_blacklisted_entries()?;
        Ok(entries.into_iter().map(|e| e.peer_id).collect())
    }

    /// Lists all blacklisted chat entries with labels and timestamps.
    pub fn list_blacklisted_entries(&self) -> Result<Vec<BlacklistEntry>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, label, added_at FROM read_blacklist WHERE account_id = ?1 ORDER BY peer_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare read_blacklist query: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![self.account_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query read_blacklist: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, label, added_at_ms) = item.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read read_blacklist row: {err}"),
                )
            })?;
            out.push(BlacklistEntry {
                peer_id: CanonicalChatId::parse(&id)?,
                label,
                added_at_ms,
            });
        }
        Ok(out)
    }

    /// Atomically replaces `send_whitelist` and `read_blacklist` for this account scope.
    pub fn replace_chats(
        &self,
        whitelisted: &[PinnedChat],
        blacklisted: &[(CanonicalChatId, Option<String>)],
        now_ms: i64,
    ) -> Result<(), SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "DELETE FROM send_whitelist WHERE account_id = ?1",
                params![acct],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to clear send_whitelist: {err}"),
                )
            })?;

            for chat in whitelisted {
                let normalized_username =
                    normalize_pinned_username(chat.pinned_username.as_deref());
                tx.execute(
                    "INSERT INTO send_whitelist (account_id, peer_id, pinned_username, label, added_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(account_id, peer_id) DO UPDATE SET
                        pinned_username = excluded.pinned_username,
                        label = excluded.label,
                        added_at = excluded.added_at",
                    params![
                        acct,
                        chat.peer_id.as_str(),
                        normalized_username,
                        chat.label.as_deref(),
                        now_ms
                    ],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to insert whitelisted chat: {err}"),
                    )
                })?;
            }

            tx.execute(
                "DELETE FROM read_blacklist WHERE account_id = ?1",
                params![acct],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to clear read_blacklist: {err}"),
                )
            })?;

            for (peer_id, label) in blacklisted {
                tx.execute(
                    "INSERT INTO read_blacklist (account_id, peer_id, label, added_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(account_id, peer_id) DO UPDATE SET
                        label = excluded.label,
                        added_at = excluded.added_at",
                    params![acct, peer_id.as_str(), label.as_deref(), now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to insert blacklisted chat: {err}"),
                    )
                })?;
            }

            Ok(())
        })
    }

    /// Atomically checks both `"global"` and `"chat:<id>"` rolling windows and reserves `units`
    /// slots in each (`count + units <= cap`). Rolling the reservation back releases all of them.
    pub fn reserve_rate_limit(
        &self,
        chat_id: &CanonicalChatId,
        now_ms: i64,
        window_ms: i64,
        global_cap: u32,
        per_chat_cap: u32,
        units: u32,
    ) -> Result<RateLimitReservation, SecurityError> {
        let units = units.max(1);
        if window_ms <= 0 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "rate-limit window_ms must be positive",
            ));
        }
        let cutoff_ms = now_ms.saturating_sub(window_ms);
        let chat_bucket = format!("chat:{}", chat_id.as_str());
        let acct = self.account_id.as_str();

        self.with_transaction(|tx| {
            tx.execute(
                "DELETE FROM rate_limits WHERE account_id = ?1 AND created_at_ms <= ?2",
                params![acct, cutoff_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prune expired rate limits: {err}"),
                )
            })?;

            let global_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM rate_limits
                     WHERE account_id = ?1 AND bucket_key = 'global' AND created_at_ms > ?2",
                    params![acct, cutoff_ms],
                    |r| r.get(0),
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to count global rate limits: {err}"),
                    )
                })?;

            if global_count + i64::from(units) > i64::from(global_cap) {
                return Err(SecurityError::new(
                    SecurityReason::RateLimitExceeded,
                    format!(
                        "global rate limit exceeded ({global_count}+{units} requested/{global_cap} in window)"
                    ),
                ));
            }

            let chat_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM rate_limits
                     WHERE account_id = ?1 AND bucket_key = ?2 AND created_at_ms > ?3",
                    params![acct, chat_bucket, cutoff_ms],
                    |r| r.get(0),
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to count per-chat rate limits: {err}"),
                    )
                })?;

            if chat_count + i64::from(units) > i64::from(per_chat_cap) {
                return Err(SecurityError::new(
                    SecurityReason::RateLimitExceeded,
                    format!(
                        "per-chat rate limit exceeded for {} ({chat_count}+{units} requested/{per_chat_cap} in window)",
                        chat_id.as_str()
                    ),
                ));
            }

            let mut row_ids = Vec::with_capacity(usize::try_from(units).unwrap_or(0) * 2);
            for _ in 0..units {
                tx.execute(
                    "INSERT INTO rate_limits (account_id, bucket_key, created_at_ms) VALUES (?1, 'global', ?2)",
                    params![acct, now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to reserve global rate limit slot: {err}"),
                    )
                })?;
                row_ids.push(tx.last_insert_rowid());

                tx.execute(
                    "INSERT INTO rate_limits (account_id, bucket_key, created_at_ms) VALUES (?1, ?2, ?3)",
                    params![acct, chat_bucket, now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to reserve per-chat rate limit slot: {err}"),
                    )
                })?;
                row_ids.push(tx.last_insert_rowid());
            }

            Ok(RateLimitReservation { row_ids })
        })
    }

    /// Rolls back a prior rate-limit reservation by deleting its reserved rows.
    pub fn rollback_rate_limit(
        &self,
        reservation: &RateLimitReservation,
    ) -> Result<(), SecurityError> {
        if reservation.row_ids.is_empty() {
            return Ok(());
        }
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            for row_id in &reservation.row_ids {
                tx.execute(
                    "DELETE FROM rate_limits WHERE account_id = ?1 AND id = ?2",
                    params![acct, row_id],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to rollback rate limit row {row_id}: {err}"),
                    )
                })?;
            }
            Ok(())
        })
    }

    /// Counts recorded hits in a given bucket within the window `(now_ms - window_ms, now_ms]`.
    pub fn count_rate_limit_hits(
        &self,
        bucket_key: &str,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<u32, SecurityError> {
        let cutoff_ms = now_ms.saturating_sub(window_ms);
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rate_limits
                 WHERE account_id = ?1 AND bucket_key = ?2 AND created_at_ms > ?3",
                params![self.account_id.as_str(), bucket_key, cutoff_ms],
                |r| r.get(0),
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to count rate limit hits: {err}"),
                )
            })?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Persists an audit event in `audit_log` under `self.account_id`. Fails closed (`AuditFailed`) on any error.
    pub fn record_audit(&self, event: &AuditEvent) -> Result<i64, SecurityError> {
        self.record_audit_with_account(self.account_id.as_str(), event)
    }

    /// Persists a global cross-account audit event under `GLOBAL_ACCOUNT_ID`. Fails closed (`AuditFailed`) on any error.
    pub fn record_global_audit(&self, event: &AuditEvent) -> Result<i64, SecurityError> {
        self.record_audit_with_account(GLOBAL_ACCOUNT_ID, event)
    }

    fn record_audit_with_account(
        &self,
        account_id: &str,
        event: &AuditEvent,
    ) -> Result<i64, SecurityError> {
        let details_json = bounded_audit_details_json(&event.details)?;
        let event_type = truncate_utf8(&event.event_type, MAX_AUDIT_FIELD_BYTES);
        let tool_name = truncate_utf8(&event.tool_name, MAX_AUDIT_FIELD_BYTES);
        let target_peer = event
            .target_peer
            .as_deref()
            .map(|peer| truncate_utf8(peer, MAX_AUDIT_FIELD_BYTES));
        let reason_str = event.reason.map(|r| r.as_str().to_string());
        let high_risk_int: i64 = i64::from(event.high_risk);

        let mut conn = self.conn.lock().map_err(|_| {
            SecurityError::new(
                SecurityReason::AuditFailed,
                "storage mutex poisoned during audit write",
            )
        })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::AuditFailed,
                    format!("failed to start audit transaction: {err}"),
                )
            })?;
        tx.execute(
            "INSERT INTO audit_log
                (account_id, ts_ms, event_type, tool_name, target_peer, reason, high_risk, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                account_id,
                event.ts_ms,
                event_type,
                tool_name,
                target_peer,
                reason_str,
                high_risk_int,
                details_json
            ],
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::AuditFailed,
                format!("failed to insert audit record: {err}"),
            )
        })?;
        let id = tx.last_insert_rowid();
        const AUDIT_PRUNE_INTERVAL: u64 = 256;
        let periodic_prune = self
            .audit_write_calls
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
            .is_multiple_of(AUDIT_PRUNE_INTERVAL);
        if periodic_prune {
            prune_audit_log_classes_tx(&tx, account_id, MAX_AUDIT_ROWS, MAX_DENIAL_AUDIT_ROWS)
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::AuditFailed,
                        format!("failed to prune audit_log: {}", err.message),
                    )
                })?;
        }
        tx.commit().map_err(|err| {
            SecurityError::new(
                SecurityReason::AuditFailed,
                format!("failed to commit audit record: {err}"),
            )
        })?;
        Ok(id)
    }

    /// Prunes this account's `audit_log` per retention class: denial-noise rows are capped at
    /// `max_denial_rows` and every other row at `max_other_rows`, so denial floods never evict
    /// mutation records. Returns the total deleted count.
    pub fn prune_audit_log_classes(
        &self,
        max_other_rows: usize,
        max_denial_rows: usize,
    ) -> Result<usize, SecurityError> {
        let acct = self.account_id.as_str().to_string();
        self.with_transaction(|tx| {
            prune_audit_log_classes_tx(tx, &acct, max_other_rows, max_denial_rows)
        })
    }

    /// Removes the oldest `audit_log` rows beyond `max_rows` for this account and returns deleted count.
    pub fn prune_audit_log(&self, max_rows: usize) -> Result<usize, SecurityError> {
        let acct = self.account_id.as_str().to_string();
        self.with_transaction(|tx| prune_audit_log_for_account_tx(tx, &acct, max_rows))
    }

    /// Returns the latest `audit_log` row ID (`COALESCE(MAX(id), 0)`) for `self.account_id`.
    pub fn latest_audit_id(&self) -> Result<i64, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM audit_log WHERE account_id = ?1",
            params![self.account_id.as_str()],
            |row| row.get(0),
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query latest audit_log id: {err}"),
            )
        })
    }

    /// Returns `true` if a policy-denial event (`deny_*` or `username_mismatch`) exists for
    /// `self.account_id` with `id > after_id`.
    pub fn has_denial_audit_since(&self, after_id: i64) -> Result<bool, SecurityError> {
        let conn = self.lock_conn()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM audit_log
                    WHERE account_id = ?1
                      AND id > ?2
                      AND (event_type = 'username_mismatch' OR substr(event_type, 1, 5) = 'deny_')
                )",
                params![self.account_id.as_str(), after_id],
                |row| row.get(0),
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to check denial audit rows: {err}"),
                )
            })?;
        Ok(exists != 0)
    }

    /// Lists recent audit log entries (unfiltered), newest first, for this account plus global events.
    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditRecord>, SecurityError> {
        self.list_audit_events_filtered(None, limit)
    }

    /// Lists recent audit log entries for this account plus global (`__global__`) events,
    /// applying optional event/reason SQL `WHERE` filtering BEFORE `LIMIT`.
    pub fn list_audit_events_filtered(
        &self,
        event_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, SecurityError> {
        self.query_audit_events(
            AuditScope::AccountOrGlobal(self.account_id.as_str()),
            event_filter,
            limit,
        )
    }

    /// Lists recent audit log entries strictly matching `self.account_id` (excluding global events).
    pub fn list_audit_events_strict(
        &self,
        event_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, SecurityError> {
        self.query_audit_events(
            AuditScope::StrictAccount(self.account_id.as_str()),
            event_filter,
            limit,
        )
    }

    /// Lists recent audit log entries across all accounts and global events.
    pub fn list_all_audit_events_filtered(
        &self,
        event_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, SecurityError> {
        self.query_audit_events(AuditScope::All, event_filter, limit)
    }

    fn query_audit_events(
        &self,
        scope: AuditScope<'_>,
        event_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, SecurityError> {
        let conn = self.lock_conn()?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let clean_filter = event_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*");

        let mut clauses: Vec<&'static str> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();

        match scope {
            AuditScope::AccountOrGlobal(acct) => {
                clauses.push("account_id IN (?, ?)");
                values.push(SqlValue::Text(acct.to_string()));
                values.push(SqlValue::Text(GLOBAL_ACCOUNT_ID.to_string()));
            }
            AuditScope::StrictAccount(acct) => {
                clauses.push("account_id = ?");
                values.push(SqlValue::Text(acct.to_string()));
            }
            AuditScope::All => {}
        }

        match clean_filter {
            None => {}
            Some(filter) if filter.ends_with('*') => {
                let prefix = &filter[..filter.len() - 1];
                if !prefix.is_empty() {
                    clauses.push("substr(event_type, 1, length(?)) = ?");
                    values.push(SqlValue::Text(prefix.to_string()));
                    values.push(SqlValue::Text(prefix.to_string()));
                }
            }
            Some("signature_suppressed") => {
                clauses.push(
                    "(event_type = 'signature_suppressed'
                      OR json_type(details_json, '$.signature_applied') = 'false')",
                );
            }
            Some(exact) => {
                clauses.push("(event_type = ? OR reason = ?)");
                values.push(SqlValue::Text(exact.to_string()));
                values.push(SqlValue::Text(exact.to_string()));
            }
        }

        values.push(SqlValue::Integer(limit_i64));

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT id, account_id, ts_ms, event_type, tool_name, target_peer, reason, high_risk, details_json
             FROM audit_log
             {where_sql}
             ORDER BY id DESC
             LIMIT ?"
        );

        let mut stmt = conn.prepare(&sql).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query audit_log: {err}"),
            )
        })?;

        let rows = stmt
            .query_map(params_from_iter(values.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to map audit_log rows: {err}"),
                )
            })?;

        let mut out = Vec::new();
        for item in rows {
            let (
                id,
                account_id,
                ts_ms,
                event_type,
                tool_name,
                target_peer,
                reason_raw,
                high_risk_int,
                details_raw,
            ) = item.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read audit_log row: {err}"),
                )
            })?;
            let reason = match reason_raw {
                Some(r) => Some(
                    r.parse::<SecurityReason>()
                        .map_err(|e| SecurityError::new(SecurityReason::StorageError, e))?,
                ),
                None => None,
            };
            let details: serde_json::Value = serde_json::from_str(&details_raw).map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to parse audit details_json: {err}"),
                )
            })?;
            out.push(AuditRecord {
                id,
                account_id,
                event: AuditEvent {
                    ts_ms,
                    event_type,
                    tool_name,
                    target_peer,
                    reason,
                    high_risk: high_risk_int != 0,
                    details,
                },
            });
        }
        Ok(out)
    }

    /// Records a non-scheduled sent message ID and timestamp for `safe_delete_only` verification.
    pub fn record_sent_message(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        sent_at_ms: i64,
    ) -> Result<(), SecurityError> {
        self.record_sent_message_kind(chat_id, message_id, sent_at_ms, false)
    }

    /// Records a sent (regular or scheduled) message ID and timestamp for `safe_delete_only`.
    pub fn record_sent_message_kind(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        sent_at_ms: i64,
        scheduled: bool,
    ) -> Result<(), SecurityError> {
        const SENT_MESSAGES_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
        let acct = self.account_id.as_str();
        let sched_flag: i64 = i64::from(scheduled);
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO sent_messages (account_id, chat_id, message_id, sent_at_ms, scheduled)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id, chat_id, message_id, scheduled)
                 DO UPDATE SET sent_at_ms = excluded.sent_at_ms",
                params![acct, chat_id.as_str(), message_id, sent_at_ms, sched_flag],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to record sent message: {err}"),
                )
            })?;
            const SENT_MESSAGES_PRUNE_INTERVAL: u64 = 64;
            let periodic_prune = sent_at_ms > SENT_MESSAGES_RETENTION_MS
                && self
                    .sent_message_write_calls
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1)
                    .is_multiple_of(SENT_MESSAGES_PRUNE_INTERVAL);
            if periodic_prune {
                let cutoff_ms = sent_at_ms.saturating_sub(SENT_MESSAGES_RETENTION_MS);
                tx.execute(
                    "DELETE FROM sent_messages WHERE account_id = ?1 AND sent_at_ms < ?2",
                    params![acct, cutoff_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to prune stale sent_messages: {err}"),
                    )
                })?;
            }
            Ok(())
        })
    }

    /// Persists a pending scheduled send so it can be cancelled when `sending_paused` is enabled.
    pub fn record_scheduled_send(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        schedule_at_ms: i64,
        created_at_ms: i64,
    ) -> Result<(), SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "DELETE FROM scheduled_sends WHERE account_id = ?1 AND schedule_at_ms <= ?2",
                params![acct, created_at_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prune delivered scheduled sends: {err}"),
                )
            })?;
            tx.execute(
                "INSERT INTO scheduled_sends
                    (account_id, chat_id, message_id, schedule_at_ms, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id, chat_id, message_id)
                 DO UPDATE SET schedule_at_ms = excluded.schedule_at_ms,
                               created_at_ms = excluded.created_at_ms",
                params![
                    acct,
                    chat_id.as_str(),
                    message_id,
                    schedule_at_ms,
                    created_at_ms
                ],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to record scheduled send: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Lists scheduled sends still pending at `now_ms` (oldest schedule first). Entries whose
    /// delivery time has passed are no longer cancellable and are dropped.
    pub fn list_pending_scheduled_sends(
        &self,
        now_ms: i64,
    ) -> Result<Vec<ScheduledSendRecord>, SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "DELETE FROM scheduled_sends WHERE account_id = ?1 AND schedule_at_ms <= ?2",
                params![acct, now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prune delivered scheduled sends: {err}"),
                )
            })?;
            let mut stmt = tx
                .prepare(
                    "SELECT chat_id, message_id, schedule_at_ms, created_at_ms
                     FROM scheduled_sends WHERE account_id = ?1
                     ORDER BY schedule_at_ms ASC, chat_id ASC, message_id ASC",
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to prepare scheduled_sends query: {err}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![acct], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to query scheduled_sends: {err}"),
                    )
                })?;
            let mut out = Vec::new();
            for row in rows {
                let (chat, message_id, schedule_at_ms, created_at_ms) = row.map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to decode scheduled_sends row: {err}"),
                    )
                })?;
                out.push(ScheduledSendRecord {
                    chat_id: CanonicalChatId::parse(&chat)?,
                    message_id,
                    schedule_at_ms,
                    created_at_ms,
                });
            }
            Ok(out)
        })
    }

    /// Forgets scheduled sends for `chat_id` that were cancelled (or otherwise deleted).
    pub fn remove_scheduled_sends(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
    ) -> Result<usize, SecurityError> {
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            let mut removed = 0usize;
            for message_id in message_ids {
                removed += tx
                    .execute(
                        "DELETE FROM scheduled_sends
                         WHERE account_id = ?1 AND chat_id = ?2 AND message_id = ?3",
                        params![acct, chat_id.as_str(), message_id],
                    )
                    .map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!("failed to remove scheduled send: {err}"),
                        )
                    })?;
            }
            Ok(removed)
        })
    }

    /// Persists a learned basic-group to supergroup migration (`old_chat_id` -> `new_chat_id`).
    pub fn record_chat_migration(
        &self,
        old_chat_id: &CanonicalChatId,
        new_chat_id: &CanonicalChatId,
        now_ms: i64,
    ) -> Result<(), SecurityError> {
        if old_chat_id == new_chat_id {
            return Ok(());
        }
        let acct = self.account_id.as_str();
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO chat_migrations (account_id, old_chat_id, new_chat_id, learned_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, old_chat_id)
                 DO UPDATE SET new_chat_id = excluded.new_chat_id,
                               learned_at_ms = excluded.learned_at_ms",
                params![acct, old_chat_id.as_str(), new_chat_id.as_str(), now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to record chat migration: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Returns the ids linked to `chat_id` through a learned migration (either direction).
    pub fn chat_migration_counterparts(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<Vec<CanonicalChatId>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT new_chat_id FROM chat_migrations WHERE account_id = ?1 AND old_chat_id = ?2
                 UNION
                 SELECT old_chat_id FROM chat_migrations WHERE account_id = ?1 AND new_chat_id = ?2",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare chat_migrations lookup: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![self.account_id.as_str(), chat_id.as_str()], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to look up chat_migrations: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to decode chat_migrations row: {err}"),
                )
            })?;
            out.push(CanonicalChatId::parse(&raw)?);
        }
        Ok(out)
    }

    /// Lists learned `(old_chat_id, new_chat_id)` migration pairs for this account.
    pub fn list_chat_migrations(
        &self,
    ) -> Result<Vec<(CanonicalChatId, CanonicalChatId)>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT old_chat_id, new_chat_id FROM chat_migrations
                 WHERE account_id = ?1 ORDER BY old_chat_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare chat_migrations query: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![self.account_id.as_str()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query chat_migrations: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let (old, new) = row.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to decode chat_migrations row: {err}"),
                )
            })?;
            out.push((CanonicalChatId::parse(&old)?, CanonicalChatId::parse(&new)?));
        }
        Ok(out)
    }

    /// Returns true if non-scheduled `(chat_id, message_id)` was sent within `window_ms` prior to `now_ms`.
    pub fn is_message_within_delete_window(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool, SecurityError> {
        self.is_message_within_delete_window_kind(chat_id, message_id, false, now_ms, window_ms)
    }

    /// Returns true if `(chat_id, message_id, scheduled)` was sent within `window_ms` prior to `now_ms`.
    pub fn is_message_within_delete_window_kind(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
        scheduled: bool,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool, SecurityError> {
        if window_ms < 0 {
            return Ok(false);
        }
        let sched_flag: i64 = i64::from(scheduled);
        let conn = self.lock_conn()?;
        let sent_at: Option<i64> = conn
            .query_row(
                "SELECT sent_at_ms FROM sent_messages
                 WHERE account_id = ?1 AND chat_id = ?2 AND message_id = ?3 AND scheduled = ?4",
                params![
                    self.account_id.as_str(),
                    chat_id.as_str(),
                    message_id,
                    sched_flag
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query sent_messages: {err}"),
                )
            })?;
        Ok(match sent_at {
            Some(ts) => ts <= now_ms && now_ms.saturating_sub(ts) <= window_ms,
            None => false,
        })
    }

    /// Returns true only if `message_ids` is non-empty and all IDs fall inside the safe delete window.
    pub fn are_all_messages_within_delete_window(
        &self,
        chat_id: &CanonicalChatId,
        message_ids: &[i64],
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool, SecurityError> {
        self.are_all_messages_within_delete_window_aliases(
            &[chat_id],
            message_ids,
            now_ms,
            window_ms,
        )
    }

    /// Returns true only if `chat_ids` and `message_ids` are non-empty and every non-scheduled
    /// `message_id` was recorded under at least one chat ID in `chat_ids` within `window_ms` prior to `now_ms`.
    pub fn are_all_messages_within_delete_window_aliases(
        &self,
        chat_ids: &[&CanonicalChatId],
        message_ids: &[i64],
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool, SecurityError> {
        self.are_all_messages_within_delete_window_aliases_kind(
            chat_ids,
            message_ids,
            false,
            now_ms,
            window_ms,
        )
    }

    /// Returns true only if `chat_ids` and `message_ids` are non-empty and every `message_id` of kind
    /// `scheduled` was recorded under at least one chat ID in `chat_ids` within `window_ms` prior to `now_ms`.
    pub fn are_all_messages_within_delete_window_aliases_kind(
        &self,
        chat_ids: &[&CanonicalChatId],
        message_ids: &[i64],
        scheduled: bool,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool, SecurityError> {
        if chat_ids.is_empty() || message_ids.is_empty() || window_ms < 0 {
            return Ok(false);
        }
        for &msg_id in message_ids {
            let mut matched = false;
            for &cid in chat_ids {
                if self.is_message_within_delete_window_kind(
                    cid, msg_id, scheduled, now_ms, window_ms,
                )? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reads the runtime signature override stored in `settings`, if configured.
    pub fn get_signature_override(&self) -> Result<Option<SignatureConfig>, SecurityError> {
        match self.get_setting("signature_override")? {
            None => Ok(None),
            Some(raw) => serde_json::from_str::<SignatureConfig>(&raw)
                .map(Some)
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to parse signature_override setting: {err}"),
                    )
                }),
        }
    }

    /// Persists a runtime signature override in `settings`.
    pub fn set_signature_override(&self, sig: &SignatureConfig) -> Result<(), SecurityError> {
        let encoded = serde_json::to_string(sig).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to serialize signature_override: {err}"),
            )
        })?;
        self.set_setting("signature_override", &encoded)
    }

    /// Removes the runtime signature override from `settings`.
    pub fn clear_signature_override(&self) -> Result<(), SecurityError> {
        let _ = self.delete_setting("signature_override")?;
        Ok(())
    }

    /// Reads the runtime whitelist mode override stored in `settings`, if configured.
    pub fn get_whitelist_mode_override(&self) -> Result<Option<WhitelistMode>, SecurityError> {
        match self.get_setting("whitelist_mode_override")? {
            None => Ok(None),
            Some(raw) => match raw.as_str() {
                "strict" => Ok(Some(WhitelistMode::Strict)),
                "off" => Ok(Some(WhitelistMode::Off)),
                _ => Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to parse whitelist_mode_override setting: {raw}"),
                )),
            },
        }
    }

    /// Persists a runtime whitelist mode override in `settings`.
    pub fn set_whitelist_mode_override(&self, mode: WhitelistMode) -> Result<(), SecurityError> {
        self.set_setting("whitelist_mode_override", mode.as_str())
    }

    /// Removes the runtime whitelist mode override from `settings`.
    pub fn clear_whitelist_mode_override(&self) -> Result<(), SecurityError> {
        let _ = self.delete_setting("whitelist_mode_override")?;
        Ok(())
    }

    /// Inserts a newly registered OAuth 2.1 client record.
    pub fn create_oauth_client(
        &self,
        client_id: &str,
        client_name: Option<&str>,
        redirect_uris: &[String],
        created_at_ms: i64,
    ) -> Result<OAuthClientRecord, SecurityError> {
        let redirect_uris_json = serde_json::to_string(redirect_uris).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to serialize redirect_uris: {err}"),
            )
        })?;
        self.with_transaction(|tx| {
            insert_oauth_client_tx(
                tx,
                client_id,
                client_name,
                redirect_uris,
                &redirect_uris_json,
                created_at_ms,
            )
        })
    }

    /// Atomically prunes expired OAuth rows and stale unconsented DCR clients, enforces `max_clients`,
    /// and inserts a newly registered client inside one `IMMEDIATE` transaction.
    ///
    /// When the table is full, the oldest unconsented client (no tokens, no live authorization code)
    /// created at or before `evictable_unconsented_before_ms` is evicted to make room, so anonymous
    /// registrations can only displace other unconsented registrations and never block a new client
    /// while any slot is not held by a consented client or a very recent registration.
    /// Returns `Ok(None)` when the active client limit is reached and nothing can be evicted.
    #[allow(clippy::too_many_arguments)]
    pub fn create_oauth_client_with_cap(
        &self,
        client_id: &str,
        client_name: Option<&str>,
        redirect_uris: &[String],
        created_at_ms: i64,
        max_clients: u32,
        stale_unconsented_before_ms: i64,
        evictable_unconsented_before_ms: i64,
    ) -> Result<Option<OAuthClientRecord>, SecurityError> {
        let redirect_uris_json = serde_json::to_string(redirect_uris).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to serialize redirect_uris: {err}"),
            )
        })?;
        self.with_transaction(|tx| {
            prune_expired_oauth_rows_tx(tx, created_at_ms)?;
            prune_stale_revoked_oauth_clients_tx(tx, created_at_ms)?;
            tx.execute(
                "DELETE FROM oauth_clients
                 WHERE revoked_at_ms IS NULL
                   AND created_at_ms <= ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM oauth_tokens t WHERE t.client_id = oauth_clients.client_id
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM oauth_auth_codes c
                       WHERE c.client_id = oauth_clients.client_id AND c.expires_at_ms > ?2
                   )",
                params![stale_unconsented_before_ms, created_at_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prune stale oauth_clients: {err}"),
                )
            })?;

            let active_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM oauth_clients WHERE revoked_at_ms IS NULL",
                    [],
                    |row| row.get(0),
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to count oauth_clients inside transaction: {err}"),
                    )
                })?;

            if active_count >= i64::from(max_clients) {
                let evicted = tx
                    .execute(
                        "DELETE FROM oauth_clients
                         WHERE client_id = (
                             SELECT cl.client_id FROM oauth_clients cl
                             WHERE cl.revoked_at_ms IS NULL
                               AND cl.created_at_ms <= ?1
                               AND NOT EXISTS (
                                   SELECT 1 FROM oauth_tokens t WHERE t.client_id = cl.client_id
                               )
                               AND NOT EXISTS (
                                   SELECT 1 FROM oauth_auth_codes c
                                   WHERE c.client_id = cl.client_id AND c.expires_at_ms > ?2
                               )
                             ORDER BY cl.created_at_ms ASC, cl.client_id ASC
                             LIMIT 1
                         )",
                        params![evictable_unconsented_before_ms, created_at_ms],
                    )
                    .map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!("failed to evict unconsented oauth_client: {err}"),
                        )
                    })?;
                if evicted == 0 {
                    return Ok(None);
                }
            }

            let record = insert_oauth_client_tx(
                tx,
                client_id,
                client_name,
                redirect_uris,
                &redirect_uris_json,
                created_at_ms,
            )?;
            Ok(Some(record))
        })
    }

    /// Atomically prunes, checks, and records a request against OAuth rolling-window rate limits.
    /// Returns `Ok(true)` if allowed (slots committed) or `Ok(false)` if any bucket cap was reached.
    pub fn check_oauth_rate_limit(
        &self,
        checks: &[(&str, i64, u32)],
        now_ms: i64,
    ) -> Result<bool, SecurityError> {
        const OAUTH_RATE_LIMIT_PRUNE_INTERVAL: u64 = 64;

        for (_, window_ms, _) in checks {
            if *window_ms <= 0 {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "oauth rate-limit window_ms must be positive",
                ));
            }
        }
        let periodic_prune = self
            .oauth_rate_limit_calls
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
            .is_multiple_of(OAUTH_RATE_LIMIT_PRUNE_INTERVAL);

        self.with_transaction(|tx| {
            if periodic_prune {
                tx.execute(
                    "DELETE FROM oauth_rate_limits WHERE expires_at_ms <= ?1",
                    params![now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to prune expired oauth_rate_limits: {err}"),
                    )
                })?;
            }

            for (bucket, window_ms, cap) in checks {
                let cutoff_ms = now_ms.saturating_sub(*window_ms);
                tx.execute(
                    "DELETE FROM oauth_rate_limits WHERE bucket_key = ?1 AND created_at_ms <= ?2",
                    params![bucket, cutoff_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to prune bucket oauth_rate_limits: {err}"),
                    )
                })?;

                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM oauth_rate_limits
                         WHERE bucket_key = ?1 AND created_at_ms > ?2",
                        params![bucket, cutoff_ms],
                        |r| r.get(0),
                    )
                    .map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!("failed to count oauth_rate_limits: {err}"),
                        )
                    })?;

                if count >= i64::from(*cap) {
                    return Ok(false);
                }
            }

            for (bucket, window_ms, _) in checks {
                let expires_at_ms = now_ms.saturating_add(*window_ms);
                tx.execute(
                    "INSERT INTO oauth_rate_limits (bucket_key, created_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3)",
                    params![bucket, now_ms, expires_at_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to record oauth_rate_limit slot: {err}"),
                    )
                })?;
            }

            Ok(true)
        })
    }

    /// Looks up an OAuth 2.1 client by `client_id`.
    pub fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Option<OAuthClientRecord>, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT client_id, client_name, redirect_uris_json, created_at_ms, revoked_at_ms
             FROM oauth_clients
             WHERE client_id = ?1",
            params![client_id],
            parse_oauth_client_row,
        )
        .optional()
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to load oauth_client: {err}"),
            )
        })
    }

    /// Lists all active (non-revoked) OAuth 2.1 clients ordered newest first.
    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientRecord>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT client_id, client_name, redirect_uris_json, created_at_ms, revoked_at_ms
                 FROM oauth_clients
                 WHERE revoked_at_ms IS NULL
                 ORDER BY created_at_ms DESC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare oauth_clients query: {err}"),
                )
            })?;
        let rows = stmt.query_map([], parse_oauth_client_row).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query oauth_clients: {err}"),
            )
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to decode oauth_client row: {err}"),
                )
            })?);
        }
        Ok(out)
    }

    /// Counts active (non-revoked) OAuth 2.1 clients.
    pub fn count_active_oauth_clients(&self) -> Result<u32, SecurityError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM oauth_clients WHERE revoked_at_ms IS NULL",
                [],
                |row| row.get(0),
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to count oauth_clients: {err}"),
                )
            })?;
        Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
    }

    /// Revokes an OAuth 2.1 client and any tokens associated with it.
    pub fn revoke_oauth_client(
        &self,
        client_id: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, SecurityError> {
        self.revoke_oauth_client_with_token_count(client_id, revoked_at_ms)
            .map(|count| count.is_some())
    }

    /// Revokes an active OAuth 2.1 client, marks its active tokens revoked and unused auth codes
    /// consumed, and returns `Ok(Some(revoked_token_count))` or `Ok(None)` if not found/already revoked.
    pub fn revoke_oauth_client_with_token_count(
        &self,
        client_id: &str,
        revoked_at_ms: i64,
    ) -> Result<Option<usize>, SecurityError> {
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "UPDATE oauth_clients
                     SET revoked_at_ms = ?1
                     WHERE client_id = ?2 AND revoked_at_ms IS NULL",
                    params![revoked_at_ms, client_id],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to revoke oauth_client: {err}"),
                    )
                })?;
            if affected == 0 {
                return Ok(None);
            }
            let revoked_tokens = tx
                .execute(
                    "UPDATE oauth_tokens
                     SET revoked_at_ms = ?1
                     WHERE client_id = ?2 AND revoked_at_ms IS NULL",
                    params![revoked_at_ms, client_id],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to revoke client tokens: {err}"),
                    )
                })?;
            tx.execute(
                "UPDATE oauth_auth_codes
                 SET used_at_ms = COALESCE(used_at_ms, ?1)
                 WHERE client_id = ?2 AND used_at_ms IS NULL",
                params![revoked_at_ms, client_id],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to expire client auth codes: {err}"),
                )
            })?;
            prune_stale_revoked_oauth_clients_tx(tx, revoked_at_ms)?;
            Ok(Some(revoked_tokens))
        })
    }

    /// Persists a hashed single-use OAuth 2.1 authorization code, pruning expired rows against
    /// the current wall clock.
    pub fn store_oauth_auth_code(&self, code: &OAuthAuthCodeRecord) -> Result<(), SecurityError> {
        self.store_oauth_auth_code_at(code, Timestamp::now().as_millisecond())
    }

    /// Persists a hashed single-use OAuth 2.1 authorization code and prunes expired OAuth rows
    /// using the explicit `now_ms` timestamp.
    pub fn store_oauth_auth_code_at(
        &self,
        code: &OAuthAuthCodeRecord,
        now_ms: i64,
    ) -> Result<(), SecurityError> {
        self.with_transaction(|tx| {
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            tx.execute(
                "INSERT INTO oauth_auth_codes
                 (code_hash, client_id, redirect_uri, code_challenge, code_challenge_method, scope, subject, expires_at_ms, used_at_ms, minted_family_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)",
                params![
                    code.code_hash,
                    code.client_id,
                    code.redirect_uri,
                    code.code_challenge,
                    code.code_challenge_method,
                    code.scope,
                    code.subject,
                    code.expires_at_ms,
                ],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to store oauth_auth_code: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Atomically consumes an unexpired, unused authorization code for an active client.
    pub fn consume_oauth_auth_code(
        &self,
        code_hash: &str,
        now_ms: i64,
    ) -> Result<Option<OAuthAuthCodeRecord>, SecurityError> {
        match self.consume_oauth_auth_code_checked(code_hash, now_ms)? {
            AuthCodeConsumeOutcome::Consumed(rec) => Ok(Some(rec)),
            AuthCodeConsumeOutcome::ReuseDetected { .. }
            | AuthCodeConsumeOutcome::InvalidOrExpired => Ok(None),
        }
    }

    /// Atomically consumes a single-use authorization code, distinguishing replay of an already-used
    /// code (`ReuseDetected`) and revoking any previously minted token family on replay.
    pub fn consume_oauth_auth_code_checked(
        &self,
        code_hash: &str,
        now_ms: i64,
    ) -> Result<AuthCodeConsumeOutcome, SecurityError> {
        self.with_transaction(|tx| {
            type AuthCodeLookupRow = (
                String,
                String,
                String,
                String,
                String,
                String,
                String,
                i64,
                Option<i64>,
                Option<String>,
                Option<i64>,
            );
            let existing: Option<AuthCodeLookupRow> = tx
                .query_row(
                    "SELECT c.code_hash, c.client_id, c.redirect_uri, c.code_challenge,
                            c.code_challenge_method, c.scope, c.subject, c.expires_at_ms,
                            c.used_at_ms, c.minted_family_id, cl.revoked_at_ms
                     FROM oauth_auth_codes c
                     JOIN oauth_clients cl ON cl.client_id = c.client_id
                     WHERE c.code_hash = ?1",
                    params![code_hash],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                            r.get(9)?,
                            r.get(10)?,
                        ))
                    },
                )
                .optional()
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to lookup oauth_auth_code: {err}"),
                    )
                })?;

            let Some((
                code_hash,
                client_id,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                scope,
                subject,
                expires_at_ms,
                used_at_ms,
                minted_family_id,
                client_revoked_at_ms,
            )) = existing
            else {
                prune_expired_oauth_rows_tx(tx, now_ms)?;
                return Ok(AuthCodeConsumeOutcome::InvalidOrExpired);
            };

            if client_revoked_at_ms.is_some() {
                prune_expired_oauth_rows_tx(tx, now_ms)?;
                return Ok(AuthCodeConsumeOutcome::InvalidOrExpired);
            }

            if used_at_ms.is_some() {
                if let Some(ref family_id) = minted_family_id {
                    tx.execute(
                        "UPDATE oauth_tokens
                         SET revoked_at_ms = COALESCE(revoked_at_ms, ?1)
                         WHERE family_id = ?2",
                        params![now_ms, family_id],
                    )
                    .map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!("failed to revoke token family on auth code reuse: {err}"),
                        )
                    })?;
                }
                prune_expired_oauth_rows_tx(tx, now_ms)?;
                return Ok(AuthCodeConsumeOutcome::ReuseDetected {
                    client_id,
                    subject,
                    minted_family_id,
                });
            }

            if expires_at_ms <= now_ms {
                prune_expired_oauth_rows_tx(tx, now_ms)?;
                return Ok(AuthCodeConsumeOutcome::InvalidOrExpired);
            }

            let affected = tx
                .execute(
                    "UPDATE oauth_auth_codes
                     SET used_at_ms = ?1
                     WHERE code_hash = ?2
                       AND used_at_ms IS NULL
                       AND expires_at_ms > ?1",
                    params![now_ms, code_hash],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to consume oauth_auth_code: {err}"),
                    )
                })?;
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            if affected == 0 {
                return Ok(AuthCodeConsumeOutcome::InvalidOrExpired);
            }
            Ok(AuthCodeConsumeOutcome::Consumed(OAuthAuthCodeRecord {
                code_hash,
                client_id,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                scope,
                subject,
                expires_at_ms,
                used_at_ms: Some(now_ms),
            }))
        })
    }

    /// Atomically persists an issued OAuth 2.1 access + refresh token pair in the same family.
    pub fn store_oauth_token_pair(&self, pair: &OAuthTokenPair) -> Result<(), SecurityError> {
        self.store_oauth_token_pair_inner(pair, None)
    }

    /// Atomically persists an issued OAuth 2.1 access + refresh token pair and records its
    /// `family_id` on the consumed authorization code for replay revocation.
    pub fn store_oauth_token_pair_for_auth_code(
        &self,
        pair: &OAuthTokenPair,
        code_hash: &str,
    ) -> Result<(), SecurityError> {
        self.store_oauth_token_pair_inner(pair, Some(code_hash))
    }

    fn store_oauth_token_pair_inner(
        &self,
        pair: &OAuthTokenPair,
        source_code_hash: Option<&str>,
    ) -> Result<(), SecurityError> {
        self.with_transaction(|tx| {
            prune_expired_oauth_rows_tx(tx, pair.created_at_ms)?;
            insert_oauth_token_tx(
                tx,
                &pair.access_hash,
                "access",
                &pair.family_id,
                &pair.client_id,
                &pair.subject,
                &pair.scope,
                pair.access_expires_at_ms,
                pair.created_at_ms,
            )?;
            insert_oauth_token_tx(
                tx,
                &pair.refresh_hash,
                "refresh",
                &pair.family_id,
                &pair.client_id,
                &pair.subject,
                &pair.scope,
                pair.refresh_expires_at_ms,
                pair.created_at_ms,
            )?;
            if let Some(code_hash) = source_code_hash {
                tx.execute(
                    "UPDATE oauth_auth_codes
                     SET minted_family_id = ?1
                     WHERE code_hash = ?2",
                    params![pair.family_id, code_hash],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to link oauth_auth_code minted_family_id: {err}"),
                    )
                })?;
            }
            Ok(())
        })
    }

    /// Verifies a hashed OAuth 2.1 access token (active client, unrevoked, unexpired).
    pub fn verify_oauth_access_token(
        &self,
        token_hash: &str,
        now_ms: i64,
    ) -> Result<Option<OAuthTokenRecord>, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT t.token_hash, t.token_kind, t.family_id, t.client_id, t.subject,
                    t.scope, t.expires_at_ms, t.revoked_at_ms, t.created_at_ms
             FROM oauth_tokens t
             JOIN oauth_clients cl ON cl.client_id = t.client_id
             WHERE t.token_hash = ?1
               AND t.token_kind = 'access'
               AND t.revoked_at_ms IS NULL
               AND t.expires_at_ms > ?2
               AND cl.revoked_at_ms IS NULL",
            params![token_hash, now_ms],
            parse_oauth_token_row,
        )
        .optional()
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify oauth access token: {err}"),
            )
        })
    }

    /// Read-only probe: returns true when `code_hash` names an unused, unexpired authorization code
    /// whose client is still active. Used to decide which rate-limit buckets a token request is charged to.
    pub fn oauth_auth_code_is_live(
        &self,
        code_hash: &str,
        now_ms: i64,
    ) -> Result<bool, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT 1 FROM oauth_auth_codes c
             JOIN oauth_clients cl ON cl.client_id = c.client_id
             WHERE c.code_hash = ?1
               AND c.used_at_ms IS NULL
               AND c.expires_at_ms > ?2
               AND cl.revoked_at_ms IS NULL",
            params![code_hash, now_ms],
            |_| Ok(()),
        )
        .optional()
        .map(|row| row.is_some())
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to probe oauth auth code: {err}"),
            )
        })
    }

    /// Read-only probe: returns the `family_id` of an unrevoked, unexpired refresh token whose client is
    /// still active, or `None` for unknown, expired, revoked (reused) or orphaned tokens.
    pub fn live_oauth_refresh_family(
        &self,
        token_hash: &str,
        now_ms: i64,
    ) -> Result<Option<String>, SecurityError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT t.family_id FROM oauth_tokens t
             JOIN oauth_clients cl ON cl.client_id = t.client_id
             WHERE t.token_hash = ?1
               AND t.token_kind = 'refresh'
               AND t.revoked_at_ms IS NULL
               AND t.expires_at_ms > ?2
               AND cl.revoked_at_ms IS NULL",
            params![token_hash, now_ms],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to probe oauth refresh token: {err}"),
            )
        })
    }

    /// Atomically rotates an OAuth 2.1 refresh token with reuse detection across its `family_id`.
    pub fn rotate_oauth_refresh_token(
        &self,
        presented_refresh_hash: &str,
        new_access_hash: &str,
        new_refresh_hash: &str,
        access_expires_at_ms: i64,
        refresh_expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<RefreshOutcome, SecurityError> {
        self.rotate_oauth_refresh_token_checked(
            presented_refresh_hash,
            new_access_hash,
            new_refresh_hash,
            access_expires_at_ms,
            refresh_expires_at_ms,
            now_ms,
            |_, _, _| Ok(()),
        )
    }

    /// Atomically rotates an OAuth 2.1 refresh token after running `validator` inside the same transaction
    /// BEFORE marking the presented token as consumed.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_oauth_refresh_token_checked<F>(
        &self,
        presented_refresh_hash: &str,
        new_access_hash: &str,
        new_refresh_hash: &str,
        access_expires_at_ms: i64,
        refresh_expires_at_ms: i64,
        now_ms: i64,
        validator: F,
    ) -> Result<RefreshOutcome, SecurityError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>, &str, &str) -> Result<(), (&'static str, String)>,
    {
        self.with_transaction(|tx| {
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            let existing = tx
                .query_row(
                    "SELECT t.token_hash, t.token_kind, t.family_id, t.client_id, t.subject,
                            t.scope, t.expires_at_ms, t.revoked_at_ms, t.created_at_ms
                     FROM oauth_tokens t
                     WHERE t.token_hash = ?1 AND t.token_kind = 'refresh'",
                    params![presented_refresh_hash],
                    parse_oauth_token_row,
                )
                .optional()
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to lookup oauth refresh token: {err}"),
                    )
                })?;

            let Some(record) = existing else {
                return Ok(RefreshOutcome::InvalidOrExpired);
            };

            let client_active: Option<Option<i64>> = tx
                .query_row(
                    "SELECT revoked_at_ms FROM oauth_clients WHERE client_id = ?1",
                    params![record.client_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to verify oauth client state: {err}"),
                    )
                })?;
            if !matches!(client_active, Some(None)) {
                return Ok(RefreshOutcome::InvalidOrExpired);
            }

            if record.revoked_at_ms.is_some() {
                tx.execute(
                    "UPDATE oauth_tokens
                     SET revoked_at_ms = COALESCE(revoked_at_ms, ?1)
                     WHERE family_id = ?2",
                    params![now_ms, record.family_id],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to revoke token family on reuse: {err}"),
                    )
                })?;
                return Ok(RefreshOutcome::ReuseDetected {
                    family_id: record.family_id,
                    client_id: record.client_id,
                    subject: record.subject,
                });
            }

            if record.expires_at_ms <= now_ms {
                return Ok(RefreshOutcome::InvalidOrExpired);
            }

            if let Err((error, description)) = validator(tx, &record.client_id, &record.scope) {
                return Ok(RefreshOutcome::Rejected { error, description });
            }

            let updated = tx
                .execute(
                    "UPDATE oauth_tokens
                     SET revoked_at_ms = ?1
                     WHERE token_hash = ?2 AND revoked_at_ms IS NULL",
                    params![now_ms, presented_refresh_hash],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to consume refresh token: {err}"),
                    )
                })?;
            if updated != 1 {
                return Ok(RefreshOutcome::InvalidOrExpired);
            }

            insert_oauth_token_tx(
                tx,
                new_access_hash,
                "access",
                &record.family_id,
                &record.client_id,
                &record.subject,
                &record.scope,
                access_expires_at_ms,
                now_ms,
            )?;
            insert_oauth_token_tx(
                tx,
                new_refresh_hash,
                "refresh",
                &record.family_id,
                &record.client_id,
                &record.subject,
                &record.scope,
                refresh_expires_at_ms,
                now_ms,
            )?;

            Ok(RefreshOutcome::Rotated {
                family_id: record.family_id,
                client_id: record.client_id,
                subject: record.subject,
                scope: record.scope,
            })
        })
    }

    /// Revokes the token matching `token_hash` and its entire token family.
    pub fn revoke_oauth_token_or_family(
        &self,
        token_hash: &str,
        now_ms: i64,
    ) -> Result<bool, SecurityError> {
        self.with_transaction(|tx| {
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            let family_id: Option<String> = tx
                .query_row(
                    "SELECT family_id FROM oauth_tokens WHERE token_hash = ?1",
                    params![token_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to locate oauth token family: {err}"),
                    )
                })?;
            let Some(family_id) = family_id else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE oauth_tokens
                 SET revoked_at_ms = COALESCE(revoked_at_ms, ?1)
                 WHERE family_id = ?2",
                params![now_ms, family_id],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to revoke oauth token family: {err}"),
                )
            })?;
            Ok(true)
        })
    }

    /// Revokes all active OAuth tokens and pending authorization codes.
    pub fn revoke_all_oauth_tokens(&self, now_ms: i64) -> Result<usize, SecurityError> {
        self.with_transaction(|tx| {
            let tokens = tx
                .execute(
                    "UPDATE oauth_tokens SET revoked_at_ms = COALESCE(revoked_at_ms, ?1) WHERE revoked_at_ms IS NULL",
                    params![now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to revoke all oauth tokens: {err}"),
                    )
                })?;
            tx.execute(
                "UPDATE oauth_auth_codes SET used_at_ms = COALESCE(used_at_ms, ?1) WHERE used_at_ms IS NULL",
                params![now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to expire pending oauth auth codes: {err}"),
                )
            })?;
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            Ok(tokens)
        })
    }

    /// Revokes all active registered OAuth 2.1 clients along with all tokens and codes.
    pub fn revoke_all_oauth_clients(&self, now_ms: i64) -> Result<usize, SecurityError> {
        self.with_transaction(|tx| {
            let clients = tx
                .execute(
                    "UPDATE oauth_clients SET revoked_at_ms = COALESCE(revoked_at_ms, ?1) WHERE revoked_at_ms IS NULL",
                    params![now_ms],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to revoke all oauth clients: {err}"),
                    )
                })?;
            tx.execute(
                "UPDATE oauth_tokens SET revoked_at_ms = COALESCE(revoked_at_ms, ?1) WHERE revoked_at_ms IS NULL",
                params![now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to revoke oauth tokens: {err}"),
                )
            })?;
            tx.execute(
                "UPDATE oauth_auth_codes SET used_at_ms = COALESCE(used_at_ms, ?1) WHERE used_at_ms IS NULL",
                params![now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to revoke oauth auth codes: {err}"),
                )
            })?;
            prune_expired_oauth_rows_tx(tx, now_ms)?;
            prune_stale_revoked_oauth_clients_tx(tx, now_ms)?;
            Ok(clients)
        })
    }

    /// Lists all dynamically added WebUI accounts sorted by `account_id`.
    pub fn list_dynamic_accounts(&self) -> Result<Vec<DynamicAccountRecord>, SecurityError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT account_id, display_name, created_at_ms
                 FROM dynamic_accounts
                 ORDER BY account_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare dynamic_accounts query: {err}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query dynamic_accounts: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let (raw_id, display_name, created_at_ms) = row.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to decode dynamic_accounts row: {err}"),
                )
            })?;
            let account_id = AccountId::parse(&raw_id)?;
            out.push(DynamicAccountRecord {
                account_id,
                display_name,
                created_at_ms,
            });
        }
        Ok(out)
    }

    /// Lists dynamic account IDs inside an active SQLite transaction.
    pub fn list_dynamic_account_ids_tx(
        tx: &rusqlite::Transaction<'_>,
    ) -> Result<Vec<AccountId>, SecurityError> {
        let mut stmt = tx
            .prepare("SELECT account_id FROM dynamic_accounts ORDER BY account_id ASC")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare dynamic_accounts id query: {err}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query dynamic_accounts ids: {err}"),
                )
            })?;
        let mut out = Vec::new();
        for row in rows {
            let raw_id = row.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to decode dynamic_accounts id row: {err}"),
                )
            })?;
            out.push(AccountId::parse(&raw_id)?);
        }
        Ok(out)
    }

    /// Inserts or updates a dynamically added WebUI account record.
    pub fn upsert_dynamic_account(
        &self,
        id: &AccountId,
        display_name: &str,
        now_ms: i64,
    ) -> Result<(), SecurityError> {
        let trimmed = display_name.trim();
        let effective_name = if trimmed.is_empty() {
            id.as_str().to_string()
        } else {
            trimmed.chars().take(120).collect::<String>()
        };
        self.with_transaction(|tx| {
            tx.execute(
                "INSERT INTO dynamic_accounts (account_id, display_name, created_at_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id) DO UPDATE SET display_name = excluded.display_name",
                params![id.as_str(), effective_name, now_ms],
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to upsert dynamic account {id}: {err}"),
                )
            })?;
            Ok(())
        })
    }

    /// Deletes a dynamically added account record from `dynamic_accounts`, returning true if a row existed.
    pub fn delete_dynamic_account(&self, id: &AccountId) -> Result<bool, SecurityError> {
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "DELETE FROM dynamic_accounts WHERE account_id = ?1",
                    params![id.as_str()],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to delete dynamic account {id}: {err}"),
                    )
                })?;
            Ok(affected > 0)
        })
    }

    /// Deletes a dynamically added account row and purges its scoped OAuth grants and policy rows
    /// in a single atomic SQLite transaction. Returns `Ok(None)` when neither the account row nor
    /// any scoped grant/state existed.
    pub fn remove_and_purge_dynamic_account(
        &self,
        id: &AccountId,
        now_ms: i64,
    ) -> Result<Option<AccountPurgeReport>, SecurityError> {
        let alias = id.as_str();
        if alias == GLOBAL_ACCOUNT_ID {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "cannot purge the reserved global scope",
            ));
        }
        self.with_transaction(|tx| {
            let affected = tx
                .execute(
                    "DELETE FROM dynamic_accounts WHERE account_id = ?1",
                    params![alias],
                )
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("failed to delete dynamic account {id}: {err}"),
                    )
                })?;
            let purge = purge_removed_account_tx(tx, id, now_ms)?;
            if affected == 0 && purge == AccountPurgeReport::default() {
                Ok(None)
            } else {
                Ok(Some(purge))
            }
        })
    }

    /// Purges everything bound to a removed account alias in one transaction.
    ///
    /// Revokes every OAuth token family and invalidates every unused authorization code whose
    /// whitespace-separated scope contains the exact token `account:<alias>`, then deletes the
    /// alias's rows from `settings`, `send_whitelist`, `read_blacklist`, `rate_limits` and
    /// `sent_messages`. `audit_log`, unscoped OAuth grants, other accounts and `__global__` rows
    /// are never touched.
    pub fn purge_removed_account(
        &self,
        id: &AccountId,
        now_ms: i64,
    ) -> Result<AccountPurgeReport, SecurityError> {
        if id.as_str() == GLOBAL_ACCOUNT_ID {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "cannot purge the reserved global scope",
            ));
        }
        self.with_transaction(|tx| purge_removed_account_tx(tx, id, now_ms))
    }
}

fn purge_removed_account_tx(
    tx: &Transaction<'_>,
    id: &AccountId,
    now_ms: i64,
) -> Result<AccountPurgeReport, SecurityError> {
    let alias = id.as_str();
    let scope_token = format!("account:{alias}");
    let scope_matches =
        |scope: &str| -> bool { scope.split_whitespace().any(|tok| tok == scope_token) };

    let storage_err = |what: &str, err: rusqlite::Error| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to {what} for removed account {alias}: {err}"),
        )
    };

    // Coarse SQL prefilter by substring; exact whitespace-token matching happens in Rust
    // so `account:work` never hits `account:work2` and `_`/`%` in aliases stay literal.
    let mut families: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT DISTINCT family_id, scope FROM oauth_tokens
                 WHERE instr(scope, ?1) > 0",
            )
            .map_err(|err| storage_err("scan oauth tokens", err))?;
        let rows = stmt
            .query_map(params![scope_token], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| storage_err("scan oauth tokens", err))?;
        for row in rows {
            let (family_id, scope) =
                row.map_err(|err| storage_err("decode oauth token row", err))?;
            if scope_matches(&scope) {
                families.insert(family_id);
            }
        }
    }
    let mut revoked_tokens = 0usize;
    for family_id in &families {
        revoked_tokens += tx
            .execute(
                "UPDATE oauth_tokens SET revoked_at_ms = ?1
                 WHERE family_id = ?2 AND revoked_at_ms IS NULL",
                params![now_ms, family_id],
            )
            .map_err(|err| storage_err("revoke oauth token families", err))?;
    }

    let mut code_hashes: Vec<String> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT code_hash, scope FROM oauth_auth_codes
                 WHERE used_at_ms IS NULL AND instr(scope, ?1) > 0",
            )
            .map_err(|err| storage_err("scan oauth auth codes", err))?;
        let rows = stmt
            .query_map(params![scope_token], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| storage_err("scan oauth auth codes", err))?;
        for row in rows {
            let (code_hash, scope) =
                row.map_err(|err| storage_err("decode oauth auth code row", err))?;
            if scope_matches(&scope) {
                code_hashes.push(code_hash);
            }
        }
    }
    let mut invalidated_auth_codes = 0usize;
    for code_hash in &code_hashes {
        invalidated_auth_codes += tx
            .execute(
                "UPDATE oauth_auth_codes SET used_at_ms = ?1
                 WHERE code_hash = ?2 AND used_at_ms IS NULL",
                params![now_ms, code_hash],
            )
            .map_err(|err| storage_err("invalidate oauth auth codes", err))?;
    }

    for table in [
        "settings",
        "send_whitelist",
        "read_blacklist",
        "rate_limits",
        "sent_messages",
        "scheduled_sends",
        "chat_migrations",
    ] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE account_id = ?1"),
            params![alias],
        )
        .map_err(|err| storage_err(&format!("purge {table} rows"), err))?;
    }

    Ok(AccountPurgeReport {
        revoked_tokens,
        invalidated_auth_codes,
    })
}

fn prune_audit_log_classes_tx(
    tx: &Transaction<'_>,
    account_id: &str,
    max_other_rows: usize,
    max_denial_rows: usize,
) -> Result<usize, SecurityError> {
    let mut deleted = 0usize;
    for (class_predicate, max_rows) in [
        (DENIAL_AUDIT_PREDICATE.to_string(), max_denial_rows),
        (format!("NOT {DENIAL_AUDIT_PREDICATE}"), max_other_rows),
    ] {
        let offset = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let sql = if max_rows == 0 {
            format!("DELETE FROM audit_log WHERE account_id = ?1 AND {class_predicate}")
        } else {
            format!(
                "DELETE FROM audit_log
                 WHERE account_id = ?1 AND {class_predicate}
                   AND id <= (
                       SELECT id FROM audit_log
                       WHERE account_id = ?1 AND {class_predicate}
                       ORDER BY id DESC
                       LIMIT 1 OFFSET ?2
                   )"
            )
        };
        let count = if max_rows == 0 {
            tx.execute(&sql, params![account_id])
        } else {
            tx.execute(&sql, params![account_id, offset])
        }
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to prune audit_log: {err}"),
            )
        })?;
        deleted += count;
    }
    Ok(deleted)
}

fn prune_audit_log_for_account_tx(
    tx: &Transaction<'_>,
    account_id: &str,
    max_rows: usize,
) -> Result<usize, SecurityError> {
    let deleted = if max_rows == 0 {
        tx.execute(
            "DELETE FROM audit_log WHERE account_id = ?1",
            params![account_id],
        )
    } else {
        let offset = i64::try_from(max_rows).unwrap_or(i64::MAX);
        tx.execute(
            "DELETE FROM audit_log
             WHERE account_id = ?1
               AND id <= (
                   SELECT id FROM audit_log
                   WHERE account_id = ?1
                   ORDER BY id DESC
                   LIMIT 1 OFFSET ?2
               )",
            params![account_id, offset],
        )
    }
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune audit_log: {err}"),
        )
    })?;
    Ok(deleted)
}

fn insert_oauth_client_tx(
    tx: &Transaction<'_>,
    client_id: &str,
    client_name: Option<&str>,
    redirect_uris: &[String],
    redirect_uris_json: &str,
    created_at_ms: i64,
) -> Result<OAuthClientRecord, SecurityError> {
    tx.execute(
        "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at_ms, revoked_at_ms)
         VALUES (?1, ?2, ?3, ?4, NULL)",
        params![client_id, client_name, redirect_uris_json, created_at_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to insert oauth_client: {err}"),
        )
    })?;
    Ok(OAuthClientRecord {
        client_id: client_id.to_string(),
        client_name: client_name.map(str::to_string),
        redirect_uris: redirect_uris.to_vec(),
        created_at_ms,
        revoked_at_ms: None,
    })
}

fn prune_expired_oauth_rows_tx(tx: &Transaction<'_>, now_ms: i64) -> Result<(), SecurityError> {
    tx.execute(
        "DELETE FROM oauth_auth_codes WHERE expires_at_ms <= ?1",
        params![now_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune expired oauth_auth_codes: {err}"),
        )
    })?;

    tx.execute(
        "DELETE FROM oauth_tokens WHERE token_kind = 'access' AND expires_at_ms <= ?1",
        params![now_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune expired oauth access tokens: {err}"),
        )
    })?;

    // Prune past-TTL refresh tokens directly so rotated expired rows do not accumulate
    // while a family stays active; active-TTL revoked rows remain intact for reuse detection.
    tx.execute(
        "DELETE FROM oauth_tokens WHERE token_kind = 'refresh' AND expires_at_ms <= ?1",
        params![now_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune expired oauth refresh tokens: {err}"),
        )
    })?;

    Ok(())
}

const REVOKED_OAUTH_CLIENT_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

fn prune_stale_revoked_oauth_clients_tx(
    tx: &Transaction<'_>,
    now_ms: i64,
) -> Result<(), SecurityError> {
    let cutoff_ms = now_ms.saturating_sub(REVOKED_OAUTH_CLIENT_RETENTION_MS);
    tx.execute(
        "DELETE FROM oauth_tokens
         WHERE client_id IN (
             SELECT client_id FROM oauth_clients
             WHERE revoked_at_ms IS NOT NULL AND revoked_at_ms < ?1
         )",
        params![cutoff_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune tokens for stale revoked oauth_clients: {err}"),
        )
    })?;
    tx.execute(
        "DELETE FROM oauth_auth_codes
         WHERE client_id IN (
             SELECT client_id FROM oauth_clients
             WHERE revoked_at_ms IS NOT NULL AND revoked_at_ms < ?1
         )",
        params![cutoff_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune auth codes for stale revoked oauth_clients: {err}"),
        )
    })?;
    tx.execute(
        "DELETE FROM oauth_clients
         WHERE revoked_at_ms IS NOT NULL AND revoked_at_ms < ?1",
        params![cutoff_ms],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to prune stale revoked oauth_clients: {err}"),
        )
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_oauth_token_tx(
    tx: &Transaction<'_>,
    token_hash: &str,
    token_kind: &str,
    family_id: &str,
    client_id: &str,
    subject: &str,
    scope: &str,
    expires_at_ms: i64,
    created_at_ms: i64,
) -> Result<(), SecurityError> {
    tx.execute(
        "INSERT INTO oauth_tokens
         (token_hash, token_kind, family_id, client_id, subject, scope, expires_at_ms, revoked_at_ms, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8)",
        params![
            token_hash,
            token_kind,
            family_id,
            client_id,
            subject,
            scope,
            expires_at_ms,
            created_at_ms,
        ],
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to store oauth token: {err}"),
        )
    })?;
    Ok(())
}

fn parse_oauth_client_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OAuthClientRecord> {
    let uris_json: String = row.get(2)?;
    let redirect_uris: Vec<String> = serde_json::from_str(&uris_json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(err))
    })?;
    Ok(OAuthClientRecord {
        client_id: row.get(0)?,
        client_name: row.get(1)?,
        redirect_uris,
        created_at_ms: row.get(3)?,
        revoked_at_ms: row.get(4)?,
    })
}

fn parse_oauth_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OAuthTokenRecord> {
    Ok(OAuthTokenRecord {
        token_hash: row.get(0)?,
        token_kind: row.get(1)?,
        family_id: row.get(2)?,
        client_id: row.get(3)?,
        subject: row.get(4)?,
        scope: row.get(5)?,
        expires_at_ms: row.get(6)?,
        revoked_at_ms: row.get(7)?,
        created_at_ms: row.get(8)?,
    })
}

enum AuditScope<'a> {
    AccountOrGlobal(&'a str),
    StrictAccount(&'a str),
    All,
}

fn normalize_pinned_username(raw: Option<&str>) -> Option<String> {
    raw.map(|u| u.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|u| !u.is_empty())
}

const V2_TABLES_SQL: &str = "
    CREATE TABLE IF NOT EXISTS settings (
        account_id TEXT NOT NULL DEFAULT 'default',
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, key)
    );

    CREATE TABLE IF NOT EXISTS send_whitelist (
        account_id TEXT NOT NULL DEFAULT 'default',
        peer_id TEXT NOT NULL,
        pinned_username TEXT,
        label TEXT,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, peer_id)
    );

    CREATE TABLE IF NOT EXISTS read_blacklist (
        account_id TEXT NOT NULL DEFAULT 'default',
        peer_id TEXT NOT NULL,
        label TEXT,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, peer_id)
    );

    CREATE TABLE IF NOT EXISTS rate_limits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id TEXT NOT NULL DEFAULT 'default',
        bucket_key TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_rate_limits_account_bucket_ts
        ON rate_limits (account_id, bucket_key, created_at_ms);

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id TEXT NOT NULL DEFAULT 'default',
        ts_ms INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        target_peer TEXT,
        reason TEXT,
        high_risk INTEGER NOT NULL,
        details_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_log_account_event_id
        ON audit_log (account_id, event_type, id DESC);

    CREATE INDEX IF NOT EXISTS idx_audit_log_account_id
        ON audit_log (account_id, id DESC);

    CREATE TABLE IF NOT EXISTS sent_messages (
        account_id TEXT NOT NULL DEFAULT 'default',
        chat_id TEXT NOT NULL,
        message_id INTEGER NOT NULL,
        sent_at_ms INTEGER NOT NULL,
        scheduled INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (account_id, chat_id, message_id, scheduled)
    );

    CREATE INDEX IF NOT EXISTS idx_sent_messages_account_sent_at
        ON sent_messages (account_id, sent_at_ms);
";

/// Tables introduced in schema v5: pending scheduled sends and learned basic-group migrations.
const V5_TABLES_SQL: &str = "
    CREATE TABLE IF NOT EXISTS scheduled_sends (
        account_id TEXT NOT NULL DEFAULT 'default',
        chat_id TEXT NOT NULL,
        message_id INTEGER NOT NULL,
        schedule_at_ms INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, chat_id, message_id)
    );

    CREATE INDEX IF NOT EXISTS idx_scheduled_sends_account_schedule_at
        ON scheduled_sends (account_id, schedule_at_ms);

    CREATE TABLE IF NOT EXISTS chat_migrations (
        account_id TEXT NOT NULL DEFAULT 'default',
        old_chat_id TEXT NOT NULL,
        new_chat_id TEXT NOT NULL,
        learned_at_ms INTEGER NOT NULL,
        PRIMARY KEY (account_id, old_chat_id)
    );
";

/// Current SQLite schema version stored in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 7;

const OAUTH_TABLES_SQL: &str = "
    CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT,
        redirect_uris_json TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        revoked_at_ms INTEGER
    );

    CREATE TABLE IF NOT EXISTS oauth_auth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        scope TEXT NOT NULL,
        subject TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        used_at_ms INTEGER,
        minted_family_id TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_expires
        ON oauth_auth_codes (expires_at_ms);

    CREATE TABLE IF NOT EXISTS oauth_tokens (
        token_hash TEXT PRIMARY KEY,
        token_kind TEXT NOT NULL,
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        revoked_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family
        ON oauth_tokens (family_id);

    CREATE INDEX IF NOT EXISTS idx_oauth_tokens_kind_expires
        ON oauth_tokens (token_kind, expires_at_ms);

    CREATE TABLE IF NOT EXISTS oauth_rate_limits (
        bucket_key TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_oauth_rate_limits_bucket_ts
        ON oauth_rate_limits (bucket_key, created_at_ms);

    CREATE INDEX IF NOT EXISTS idx_oauth_rate_limits_expires
        ON oauth_rate_limits (expires_at_ms);
";

const DYNAMIC_ACCOUNTS_TABLE_SQL: &str = "
    CREATE TABLE IF NOT EXISTS dynamic_accounts (
        account_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
    );
";

fn table_exists(conn: &Connection, table: &str) -> Result<bool, SecurityError> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get::<_, i64>(0),
    )
    .map(|exists| exists != 0)
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to inspect sqlite_master for {table}: {err}"),
        )
    })
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, SecurityError> {
    let pragma = match table {
        "settings" => "PRAGMA table_info(settings)",
        "send_whitelist" => "PRAGMA table_info(send_whitelist)",
        "read_blacklist" => "PRAGMA table_info(read_blacklist)",
        "rate_limits" => "PRAGMA table_info(rate_limits)",
        "sent_messages" => "PRAGMA table_info(sent_messages)",
        "audit_log" => "PRAGMA table_info(audit_log)",
        "oauth_rate_limits" => "PRAGMA table_info(oauth_rate_limits)",
        "oauth_auth_codes" => "PRAGMA table_info(oauth_auth_codes)",
        other => {
            return Err(SecurityError::new(
                SecurityReason::StorageError,
                format!("unsupported table inspection: {other}"),
            ));
        }
    };
    let mut stmt = conn.prepare(pragma).map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to inspect columns of {table}: {err}"),
        )
    })?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to read table_info for {table}: {err}"),
            )
        })?;
    for col in rows {
        let name = col.map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to decode column name for {table}: {err}"),
            )
        })?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_connection(conn: &mut Connection) -> Result<(), SecurityError> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;",
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to configure sqlite pragmas: {err}"),
        )
    })?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to start schema transaction: {err}"),
            )
        })?;

    let user_version: i64 = tx
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to read sqlite user_version: {err}"),
            )
        })?;
    if user_version > SCHEMA_VERSION {
        return Err(SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "unsupported sqlite schema version {user_version} (max supported {SCHEMA_VERSION})"
            ),
        ));
    }
    let settings_exists = table_exists(&tx, "settings")?;
    migrate_oauth_rate_limits_v6(&tx)?;

    if !settings_exists {
        tx.execute_batch(V2_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create v2 sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(OAUTH_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create oauth sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(DYNAMIC_ACCOUNTS_TABLE_SQL)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to create dynamic_accounts sqlite schema: {err}"),
                )
            })?;
        migrate_v3_to_v4(&tx)?;
        tx.execute_batch("PRAGMA user_version = 4;")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to set sqlite user_version: {err}"),
                )
            })?;
    } else if !table_has_column(&tx, "settings", "account_id")? || user_version < 2 {
        migrate_v1_to_v2(&tx)?;
        tx.execute_batch(OAUTH_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to ensure oauth sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(DYNAMIC_ACCOUNTS_TABLE_SQL)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate dynamic_accounts sqlite schema: {err}"),
                )
            })?;
        migrate_v3_to_v4(&tx)?;
        tx.execute_batch("PRAGMA user_version = 4;")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to set sqlite user_version: {err}"),
                )
            })?;
    } else if user_version < 3 {
        tx.execute_batch(V2_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify v2 sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(OAUTH_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify oauth sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(DYNAMIC_ACCOUNTS_TABLE_SQL)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate v2 to v3 sqlite schema: {err}"),
                )
            })?;
        migrate_v3_to_v4(&tx)?;
        tx.execute_batch("PRAGMA user_version = 4;")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to set sqlite user_version: {err}"),
                )
            })?;
    } else if user_version < 4 {
        tx.execute_batch(V2_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify v2 sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(OAUTH_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify oauth sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(DYNAMIC_ACCOUNTS_TABLE_SQL)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to verify dynamic_accounts sqlite schema: {err}"),
                )
            })?;
        migrate_v3_to_v4(&tx)?;
        tx.execute_batch("PRAGMA user_version = 4;")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to set sqlite user_version: {err}"),
                )
            })?;
    } else {
        tx.execute_batch(V2_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify v2 sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(OAUTH_TABLES_SQL).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to verify oauth sqlite schema: {err}"),
            )
        })?;
        tx.execute_batch(DYNAMIC_ACCOUNTS_TABLE_SQL)
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to verify dynamic_accounts sqlite schema: {err}"),
                )
            })?;
    }

    // v4 -> v5: additive tables only, so the step is idempotent and safe on every open.
    tx.execute_batch(V5_TABLES_SQL).map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to create v5 sqlite schema: {err}"),
        )
    })?;
    if user_version < 6 {
        migrate_oauth_rate_limits_v6(&tx)?;
        tx.execute(
            "UPDATE oauth_rate_limits SET expires_at_ms = created_at_ms + 3600000 WHERE expires_at_ms = 0",
            [],
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to backfill oauth_rate_limits expires_at_ms: {err}"),
            )
        })?;
    }
    if user_version < 7 {
        migrate_oauth_auth_codes_v7(&tx)?;
    }
    if user_version < SCHEMA_VERSION {
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to set sqlite user_version: {err}"),
                )
            })?;
    }

    tx.commit().map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to commit schema initialization: {err}"),
        )
    })?;
    Ok(())
}

fn migrate_oauth_auth_codes_v7(tx: &Transaction<'_>) -> Result<(), SecurityError> {
    if !table_exists(tx, "oauth_auth_codes")? {
        return Ok(());
    }
    if !table_has_column(tx, "oauth_auth_codes", "minted_family_id")? {
        tx.execute_batch("ALTER TABLE oauth_auth_codes ADD COLUMN minted_family_id TEXT;")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate oauth_auth_codes table to v7: {err}"),
                )
            })?;
    }
    Ok(())
}

fn migrate_oauth_rate_limits_v6(tx: &Transaction<'_>) -> Result<(), SecurityError> {
    if !table_exists(tx, "oauth_rate_limits")? {
        return Ok(());
    }
    if !table_has_column(tx, "oauth_rate_limits", "expires_at_ms")? {
        tx.execute_batch(
            "ALTER TABLE oauth_rate_limits ADD COLUMN expires_at_ms INTEGER NOT NULL DEFAULT 0;
             UPDATE oauth_rate_limits SET expires_at_ms = created_at_ms + 3600000;",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to migrate oauth_rate_limits table to v6: {err}"),
            )
        })?;
    }
    Ok(())
}

fn migrate_v3_to_v4(tx: &Transaction<'_>) -> Result<(), SecurityError> {
    if !table_exists(tx, "sent_messages")? {
        return Ok(());
    }
    if !table_has_column(tx, "sent_messages", "scheduled")? {
        tx.execute_batch(
            "CREATE TABLE sent_messages_v4 (
                 account_id TEXT NOT NULL DEFAULT 'default',
                 chat_id TEXT NOT NULL,
                 message_id INTEGER NOT NULL,
                 sent_at_ms INTEGER NOT NULL,
                 scheduled INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (account_id, chat_id, message_id, scheduled)
             );
             INSERT INTO sent_messages_v4 (account_id, chat_id, message_id, sent_at_ms, scheduled)
             SELECT account_id, chat_id, message_id, sent_at_ms, 0 FROM sent_messages;
             DROP TABLE sent_messages;
             ALTER TABLE sent_messages_v4 RENAME TO sent_messages;",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to migrate sent_messages table to v4: {err}"),
            )
        })?;
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_sent_messages_account_sent_at
         ON sent_messages (account_id, sent_at_ms);",
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to create sent_messages index: {err}"),
        )
    })?;
    Ok(())
}

fn migrate_v1_to_v2(tx: &Transaction<'_>) -> Result<(), SecurityError> {
    if !table_has_column(tx, "settings", "account_id")? {
        tx.execute_batch(
            "CREATE TABLE settings_v2 (
                 account_id TEXT NOT NULL DEFAULT 'default',
                 key TEXT NOT NULL,
                 value TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (account_id, key)
             );
             INSERT INTO settings_v2 (account_id, key, value, updated_at_ms)
             SELECT
                 CASE WHEN key = 'settings_session_epoch' THEN '__global__' ELSE 'default' END,
                 key,
                 value,
                 updated_at_ms
             FROM settings;
             DROP TABLE settings;
             ALTER TABLE settings_v2 RENAME TO settings;",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to migrate settings table to v2: {err}"),
            )
        })?;
    } else {
        tx.execute(
            "UPDATE OR IGNORE settings
             SET account_id = ?1
             WHERE key = 'settings_session_epoch' AND account_id = 'default'",
            params![GLOBAL_ACCOUNT_ID],
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to normalize settings_session_epoch scope: {err}"),
            )
        })?;
    }

    if table_exists(tx, "send_whitelist")? {
        if !table_has_column(tx, "send_whitelist", "account_id")? {
            tx.execute_batch(
                "CREATE TABLE send_whitelist_v2 (
                     account_id TEXT NOT NULL DEFAULT 'default',
                     peer_id TEXT NOT NULL,
                     pinned_username TEXT,
                     label TEXT,
                     added_at INTEGER NOT NULL,
                     PRIMARY KEY (account_id, peer_id)
                 );
                 INSERT INTO send_whitelist_v2 (account_id, peer_id, pinned_username, label, added_at)
                 SELECT 'default', peer_id, pinned_username, label, added_at FROM send_whitelist;
                 DROP TABLE send_whitelist;
                 ALTER TABLE send_whitelist_v2 RENAME TO send_whitelist;",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate send_whitelist table to v2: {err}"),
                )
            })?;
        }
    } else {
        tx.execute_batch(
            "CREATE TABLE send_whitelist (
                 account_id TEXT NOT NULL DEFAULT 'default',
                 peer_id TEXT NOT NULL,
                 pinned_username TEXT,
                 label TEXT,
                 added_at INTEGER NOT NULL,
                 PRIMARY KEY (account_id, peer_id)
             );",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create send_whitelist table: {err}"),
            )
        })?;
    }

    if table_exists(tx, "read_blacklist")? {
        if !table_has_column(tx, "read_blacklist", "account_id")? {
            tx.execute_batch(
                "CREATE TABLE read_blacklist_v2 (
                     account_id TEXT NOT NULL DEFAULT 'default',
                     peer_id TEXT NOT NULL,
                     label TEXT,
                     added_at INTEGER NOT NULL,
                     PRIMARY KEY (account_id, peer_id)
                 );
                 INSERT INTO read_blacklist_v2 (account_id, peer_id, label, added_at)
                 SELECT 'default', peer_id, label, added_at FROM read_blacklist;
                 DROP TABLE read_blacklist;
                 ALTER TABLE read_blacklist_v2 RENAME TO read_blacklist;",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate read_blacklist table to v2: {err}"),
                )
            })?;
        }
    } else {
        tx.execute_batch(
            "CREATE TABLE read_blacklist (
                 account_id TEXT NOT NULL DEFAULT 'default',
                 peer_id TEXT NOT NULL,
                 label TEXT,
                 added_at INTEGER NOT NULL,
                 PRIMARY KEY (account_id, peer_id)
             );",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create read_blacklist table: {err}"),
            )
        })?;
    }

    if table_exists(tx, "sent_messages")? {
        if !table_has_column(tx, "sent_messages", "account_id")? {
            tx.execute_batch(
                "CREATE TABLE sent_messages_v2 (
                     account_id TEXT NOT NULL DEFAULT 'default',
                     chat_id TEXT NOT NULL,
                     message_id INTEGER NOT NULL,
                     sent_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (account_id, chat_id, message_id)
                 );
                 INSERT INTO sent_messages_v2 (account_id, chat_id, message_id, sent_at_ms)
                 SELECT 'default', chat_id, message_id, sent_at_ms FROM sent_messages;
                 DROP TABLE sent_messages;
                 ALTER TABLE sent_messages_v2 RENAME TO sent_messages;",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate sent_messages table to v2: {err}"),
                )
            })?;
        }
    } else {
        tx.execute_batch(
            "CREATE TABLE sent_messages (
                 account_id TEXT NOT NULL DEFAULT 'default',
                 chat_id TEXT NOT NULL,
                 message_id INTEGER NOT NULL,
                 sent_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (account_id, chat_id, message_id)
             );",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create sent_messages table: {err}"),
            )
        })?;
    }

    if table_exists(tx, "rate_limits")? {
        if !table_has_column(tx, "rate_limits", "account_id")? {
            tx.execute_batch(
                "ALTER TABLE rate_limits ADD COLUMN account_id TEXT NOT NULL DEFAULT 'default';",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate rate_limits table to v2: {err}"),
                )
            })?;
        }
    } else {
        tx.execute_batch(
            "CREATE TABLE rate_limits (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 account_id TEXT NOT NULL DEFAULT 'default',
                 bucket_key TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create rate_limits table: {err}"),
            )
        })?;
    }
    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_rate_limits_bucket_ts;
         CREATE INDEX IF NOT EXISTS idx_rate_limits_account_bucket_ts
             ON rate_limits (account_id, bucket_key, created_at_ms);",
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to update rate_limits index: {err}"),
        )
    })?;

    if table_exists(tx, "audit_log")? {
        if !table_has_column(tx, "audit_log", "account_id")? {
            tx.execute_batch(
                "ALTER TABLE audit_log ADD COLUMN account_id TEXT NOT NULL DEFAULT 'default';",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to migrate audit_log table to v2: {err}"),
                )
            })?;
        }
    } else {
        tx.execute_batch(
            "CREATE TABLE audit_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 account_id TEXT NOT NULL DEFAULT 'default',
                 ts_ms INTEGER NOT NULL,
                 event_type TEXT NOT NULL,
                 tool_name TEXT NOT NULL,
                 target_peer TEXT,
                 reason TEXT,
                 high_risk INTEGER NOT NULL,
                 details_json TEXT NOT NULL
             );",
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to create audit_log table: {err}"),
            )
        })?;
    }
    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_audit_log_event_type;
         CREATE INDEX IF NOT EXISTS idx_audit_log_account_event_id
             ON audit_log (account_id, event_type, id DESC);
         CREATE INDEX IF NOT EXISTS idx_audit_log_account_id
             ON audit_log (account_id, id DESC);",
    )
    .map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to update audit_log indexes: {err}"),
        )
    })?;

    Ok(())
}

fn enforce_db_file_permissions(db_path: &Path) -> Result<(), SecurityError> {
    #[cfg(unix)]
    {
        if db_path.exists() {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!(
                            "failed to set 0600 permissions on {}: {err}",
                            db_path.display()
                        ),
                    )
                },
            )?;
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if sidecar_path.exists() {
                std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|err| {
                        SecurityError::new(
                            SecurityReason::StorageError,
                            format!(
                                "failed to set 0600 permissions on {}: {err}",
                                sidecar_path.display()
                            ),
                        )
                    })?;
            }
        }
    }
    #[cfg(windows)]
    {
        static WINDOWS_ACL_WARNING: std::sync::Once = std::sync::Once::new();
        WINDOWS_ACL_WARNING.call_once(|| {
            tracing::warn!(
                path = %db_path.display(),
                "Windows does not enforce POSIX 0700/0600 database permissions; ensure NTFS ACLs restrict state and session database access to the service account"
            );
        });
    }
    #[cfg(all(not(unix), not(windows)))]
    let _ = db_path;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn open_sets_0700_dir_and_0600_db_permissions() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("state_dir");
        let db_path = nested.join("state.db");

        let _storage = Storage::open(&db_path).unwrap();

        let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(db_mode, 0o600);

        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if sidecar_path.exists() {
                let sidecar_mode = std::fs::metadata(&sidecar_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(sidecar_mode, 0o600);
            }
        }
    }

    #[test]
    fn settings_kill_switch_and_enabled_tools_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        assert!(!storage.is_sending_paused().unwrap());

        storage.set_sending_paused(true).unwrap();
        assert!(storage.is_sending_paused().unwrap());
        storage.set_sending_paused(false).unwrap();
        assert!(!storage.is_sending_paused().unwrap());

        assert!(storage.get_enabled_tools().unwrap().is_none());
        let tools: BTreeSet<String> = ["status", "send_message"]
            .into_iter()
            .map(str::to_string)
            .collect();
        storage.set_enabled_tools(&tools).unwrap();
        assert_eq!(storage.get_enabled_tools().unwrap(), Some(tools));

        storage.set_setting("sending_paused", "corrupted").unwrap();
        assert!(storage.is_sending_paused().is_err());
    }

    #[test]
    fn whitelist_and_blacklist_crud() {
        let storage = Storage::open_in_memory().unwrap();
        let peer_a = CanonicalChatId::parse("12345").unwrap();
        let peer_b = CanonicalChatId::parse("-100998877").unwrap();

        let pinned = PinnedChat::new(peer_a.clone())
            .with_username("@Alice")
            .unwrap()
            .with_label("Alice");
        storage.add_whitelisted_chat(&pinned, 1000).unwrap();

        assert_eq!(
            storage.get_whitelisted_chat(&peer_a).unwrap(),
            Some(pinned.clone())
        );
        assert_eq!(
            storage.find_whitelisted_by_username("@ALICE").unwrap(),
            vec![pinned]
        );
        assert_eq!(storage.list_whitelisted_chats().unwrap().len(), 1);
        assert!(storage.remove_whitelisted_chat(&peer_a).unwrap());
        assert!(storage.get_whitelisted_chat(&peer_a).unwrap().is_none());

        storage
            .add_blacklisted_chat(&peer_b, Some("Blocked"), 2000)
            .unwrap();
        assert!(storage.is_blacklisted(&peer_b).unwrap());
        assert!(storage.list_blacklisted_chats().unwrap().contains(&peer_b));
        assert!(storage.remove_blacklisted_chat(&peer_b).unwrap());
        assert!(!storage.is_blacklisted(&peer_b).unwrap());
    }

    #[test]
    fn rate_limit_reserve_persists_and_rollback_frees_slots() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let chat_a = CanonicalChatId::parse("101").unwrap();
        let chat_b = CanonicalChatId::parse("202").unwrap();
        let window_ms = 3_600_000;

        {
            let storage = Storage::open(&db_path).unwrap();
            let r1 = storage
                .reserve_rate_limit(&chat_a, 10_000, window_ms, 3, 1, 1)
                .unwrap();
            let err = storage
                .reserve_rate_limit(&chat_a, 10_500, window_ms, 3, 1, 1)
                .unwrap_err();
            assert_eq!(err.reason, SecurityReason::RateLimitExceeded);

            storage.rollback_rate_limit(&r1).unwrap();
            let _r2 = storage
                .reserve_rate_limit(&chat_a, 11_000, window_ms, 3, 1, 1)
                .unwrap();
            let _r3 = storage
                .reserve_rate_limit(&chat_b, 11_100, window_ms, 3, 2, 1)
                .unwrap();
        }

        // Reopen database to verify persistent counts across restarts.
        let reopened = Storage::open(&db_path).unwrap();
        assert_eq!(
            reopened
                .count_rate_limit_hits("global", 12_000, window_ms)
                .unwrap(),
            2
        );
        assert_eq!(
            reopened
                .count_rate_limit_hits("chat:101", 12_000, window_ms)
                .unwrap(),
            1
        );

        // Global cap = 2 blocks chat_b even though chat_b per-chat cap = 2 is not exhausted.
        let err = reopened
            .reserve_rate_limit(&chat_b, 12_000, window_ms, 2, 2, 1)
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);

        // Once the rolling window expires, capacity resets.
        let r_after = reopened
            .reserve_rate_limit(&chat_a, 11_100 + window_ms + 1, window_ms, 2, 1, 1)
            .unwrap();
        assert_eq!(r_after.row_ids.len(), 2);
    }

    #[test]
    fn audit_record_propagates_failure_fail_closed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let storage = Storage::open(&db_path).unwrap();

        let ok_event = AuditEvent::new("send", "send_message")
            .with_target_peer("12345")
            .with_high_risk(false);
        let id = storage.record_audit(&ok_event).unwrap();
        assert!(id > 0);
        assert_eq!(storage.list_audit_events(10).unwrap().len(), 1);

        // Simulate audit storage failure via a SQLite trigger rejecting inserts.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END;",
        )
        .unwrap();

        let err = storage.record_audit(&ok_event).unwrap_err();
        assert_eq!(err.reason, SecurityReason::AuditFailed);
    }

    #[test]
    fn sent_messages_window_check_enforces_chat_and_ttl() {
        let storage = Storage::open_in_memory().unwrap();
        let chat = CanonicalChatId::parse("-100555").unwrap();
        let other_chat = CanonicalChatId::parse("-100666").unwrap();

        storage.record_sent_message(&chat, 42, 1_000_000).unwrap();
        assert!(
            storage
                .is_message_within_delete_window(&chat, 42, 1_050_000, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .is_message_within_delete_window(&chat, 42, 1_060_001, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .is_message_within_delete_window(&other_chat, 42, 1_050_000, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .is_message_within_delete_window(&chat, 99, 1_050_000, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .are_all_messages_within_delete_window(&chat, &[], 1_050_000, 60_000)
                .unwrap()
        );
    }

    #[test]
    fn signature_override_crud_roundtrips_and_clears() {
        let storage = Storage::open_in_memory().unwrap();
        assert!(storage.get_signature_override().unwrap().is_none());

        let sig = crate::config::SignatureConfig {
            enabled: false,
            text: "\n\n-- Custom Bot".to_string(),
            opt_out_token: String::new(),
            collapse_label: "[custom]".to_string(),
        };
        storage.set_signature_override(&sig).unwrap();
        assert_eq!(
            storage.get_signature_override().unwrap().as_ref(),
            Some(&sig)
        );

        storage.clear_signature_override().unwrap();
        assert!(storage.get_signature_override().unwrap().is_none());
    }

    #[test]
    fn whitelist_mode_override_crud_roundtrips_clears_and_fails_closed_on_corrupt_value() {
        let root = Storage::open_in_memory().unwrap();
        let personal = root.for_account(AccountId::parse("personal").unwrap());
        let work = root.for_account(AccountId::parse("work").unwrap());

        assert!(personal.get_whitelist_mode_override().unwrap().is_none());
        assert!(work.get_whitelist_mode_override().unwrap().is_none());

        personal
            .set_whitelist_mode_override(crate::config::WhitelistMode::Off)
            .unwrap();
        assert_eq!(
            personal.get_whitelist_mode_override().unwrap(),
            Some(crate::config::WhitelistMode::Off)
        );
        // Other account remains unaffected.
        assert!(work.get_whitelist_mode_override().unwrap().is_none());

        personal
            .set_whitelist_mode_override(crate::config::WhitelistMode::Strict)
            .unwrap();
        assert_eq!(
            personal.get_whitelist_mode_override().unwrap(),
            Some(crate::config::WhitelistMode::Strict)
        );

        personal.clear_whitelist_mode_override().unwrap();
        assert!(personal.get_whitelist_mode_override().unwrap().is_none());

        // Corrupt/unknown value in SQLite must fail closed with StorageError.
        personal
            .set_setting("whitelist_mode_override", "permissive")
            .unwrap();
        let err = personal.get_whitelist_mode_override().unwrap_err();
        assert_eq!(err.reason, SecurityReason::StorageError);
    }

    #[test]
    fn oauth_sqlite_clients_codes_and_refresh_reuse_detection() {
        let storage = Storage::open_in_memory().unwrap();
        let now = 1_000_000;

        let client = storage
            .create_oauth_client(
                "client-1",
                Some("Claude"),
                &["https://claude.ai/api/mcp/auth_callback".to_string()],
                now,
            )
            .unwrap();
        assert_eq!(client.client_id, "client-1");
        assert_eq!(storage.count_active_oauth_clients().unwrap(), 1);
        assert_eq!(storage.list_oauth_clients().unwrap().len(), 1);

        let code = OAuthAuthCodeRecord {
            code_hash: "codehash-1".to_string(),
            client_id: "client-1".to_string(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".to_string(),
            code_challenge: "challenge".to_string(),
            code_challenge_method: "S256".to_string(),
            scope: "mcp".to_string(),
            subject: "owner".to_string(),
            expires_at_ms: now + 300_000,
            used_at_ms: None,
        };
        storage.store_oauth_auth_code_at(&code, now).unwrap();
        let consumed = storage
            .consume_oauth_auth_code("codehash-1", now + 1000)
            .unwrap()
            .unwrap();
        assert_eq!(consumed.client_id, "client-1");
        // Replaying the same code must fail closed (single-use).
        assert!(
            storage
                .consume_oauth_auth_code("codehash-1", now + 1001)
                .unwrap()
                .is_none()
        );

        // Issue pair in family f-1
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-1".to_string(),
                refresh_hash: "ref-1".to_string(),
                family_id: "fam-1".to_string(),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
                scope: "mcp".to_string(),
                access_expires_at_ms: now + 900_000,
                refresh_expires_at_ms: now + 86_400_000,
                created_at_ms: now,
            })
            .unwrap();
        assert!(
            storage
                .verify_oauth_access_token("acc-1", now + 1000)
                .unwrap()
                .is_some()
        );
        assert!(
            storage
                .verify_oauth_access_token("acc-1", now + 900_001)
                .unwrap()
                .is_none()
        );

        // Rotate ref-1 -> (acc-2, ref-2)
        let rot = storage
            .rotate_oauth_refresh_token(
                "ref-1",
                "acc-2",
                "ref-2",
                now + 901_000,
                now + 86_401_000,
                now + 2000,
            )
            .unwrap();
        assert!(matches!(rot, RefreshOutcome::Rotated { .. }));
        assert!(
            storage
                .verify_oauth_access_token("acc-2", now + 3000)
                .unwrap()
                .is_some()
        );

        // Reusing already-rotated ref-1 must revoke the ENTIRE family (including acc-2 and ref-2)!
        let reuse = storage
            .rotate_oauth_refresh_token(
                "ref-1",
                "acc-3",
                "ref-3",
                now + 902_000,
                now + 86_402_000,
                now + 3500,
            )
            .unwrap();
        assert!(matches!(reuse, RefreshOutcome::ReuseDetected { .. }));
        assert!(
            storage
                .verify_oauth_access_token("acc-2", now + 4000)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            storage
                .rotate_oauth_refresh_token(
                    "ref-2",
                    "acc-4",
                    "ref-4",
                    now + 903_000,
                    now + 86_403_000,
                    now + 4500,
                )
                .unwrap(),
            RefreshOutcome::ReuseDetected {
                family_id: "fam-1".to_string(),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
            }
        );

        // Revoking a family or revoking all tokens cleans up cleanly.
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-5".to_string(),
                refresh_hash: "ref-5".to_string(),
                family_id: "fam-2".to_string(),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
                scope: "mcp".to_string(),
                access_expires_at_ms: now + 900_000,
                refresh_expires_at_ms: now + 86_400_000,
                created_at_ms: now + 5000,
            })
            .unwrap();
        assert!(
            storage
                .revoke_oauth_token_or_family("acc-5", now + 5100)
                .unwrap()
        );
        assert!(
            storage
                .verify_oauth_access_token("acc-5", now + 5200)
                .unwrap()
                .is_none()
        );

        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-6".to_string(),
                refresh_hash: "ref-6".to_string(),
                family_id: "fam-3".to_string(),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
                scope: "mcp".to_string(),
                access_expires_at_ms: now + 900_000,
                refresh_expires_at_ms: now + 86_400_000,
                created_at_ms: now + 6000,
            })
            .unwrap();
        storage.revoke_all_oauth_tokens(now + 6100).unwrap();
        assert!(
            storage
                .verify_oauth_access_token("acc-6", now + 6200)
                .unwrap()
                .is_none()
        );

        assert!(storage.revoke_oauth_client("client-1", now + 7000).unwrap());
        assert_eq!(storage.count_active_oauth_clients().unwrap(), 0);
    }

    #[test]
    fn oauth_pruning_preserves_active_reuse_and_audit_filter_runs_in_sql() {
        let storage = Storage::open_in_memory().unwrap();
        let now = 10_000_000i64;

        // Session epoch starts at 0 and bumps monotonically.
        assert_eq!(storage.get_session_epoch().unwrap(), 0);
        assert_eq!(storage.bump_session_epoch().unwrap(), 1);
        assert_eq!(storage.bump_session_epoch().unwrap(), 2);
        assert_eq!(storage.get_session_epoch().unwrap(), 2);

        // Create client and rotate tokens past access TTL while preserving active-TTL refresh reuse hashes.
        storage
            .create_oauth_client("c-prune", Some("P"), &["http://127.0.0.1/cb".into()], now)
            .unwrap();
        storage
            .store_oauth_auth_code_at(
                &OAuthAuthCodeRecord {
                    code_hash: "expired-code".into(),
                    client_id: "c-prune".into(),
                    redirect_uri: "http://127.0.0.1/cb".into(),
                    code_challenge: "ch".into(),
                    code_challenge_method: "S256".into(),
                    scope: "mcp".into(),
                    subject: "owner".into(),
                    expires_at_ms: now + 50,
                    used_at_ms: None,
                },
                now,
            )
            .unwrap();
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-1".into(),
                refresh_hash: "ref-1".into(),
                family_id: "fam-active".into(),
                client_id: "c-prune".into(),
                subject: "owner".into(),
                scope: "mcp".into(),
                access_expires_at_ms: now + 100,
                refresh_expires_at_ms: now + 10_000,
                created_at_ms: now,
            })
            .unwrap();
        // Old expired refresh family that should be pruned once past TTL.
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-old".into(),
                refresh_hash: "ref-old".into(),
                family_id: "fam-expired".into(),
                client_id: "c-prune".into(),
                subject: "owner".into(),
                scope: "mcp".into(),
                access_expires_at_ms: now + 50,
                refresh_expires_at_ms: now + 200,
                created_at_ms: now,
            })
            .unwrap();

        // Rotate ref-1 -> (acc-2, ref-2) at now + 500 (after acc-1, ref-old, and expired-code expired).
        let rot = storage
            .rotate_oauth_refresh_token(
                "ref-1",
                "acc-2",
                "ref-2",
                now + 600,
                now + 10_500,
                now + 500,
            )
            .unwrap();
        assert!(matches!(rot, RefreshOutcome::Rotated { .. }));

        {
            let conn = storage.lock_conn().unwrap();
            let codes: i64 = conn
                .query_row("SELECT COUNT(*) FROM oauth_auth_codes", [], |r| r.get(0))
                .unwrap();
            assert_eq!(codes, 0, "expired auth code must be pruned");

            let access_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE token_kind = 'access'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                access_count, 1,
                "expired access tokens must be pruned leaving only acc-2"
            );

            let expired_fam_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE family_id = 'fam-expired'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                expired_fam_count, 0,
                "past-TTL refresh family must be pruned"
            );
        }

        // Active-TTL rotated ref-1 MUST STILL detect reuse!
        let reuse = storage
            .rotate_oauth_refresh_token(
                "ref-1",
                "acc-3",
                "ref-3",
                now + 1_000,
                now + 11_000,
                now + 550,
            )
            .unwrap();
        assert!(matches!(reuse, RefreshOutcome::ReuseDetected { .. }));

        // Filtered audit query runs SQL WHERE before LIMIT.
        storage
            .record_audit(&AuditEvent::new("pre_send", "send_message"))
            .unwrap();
        for _ in 0..30 {
            storage
                .record_audit(&AuditEvent::new("oauth_token_refreshed", "oauth"))
                .unwrap();
        }
        let found = storage
            .list_audit_events_filtered(Some("pre_send"), 5)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].event.event_type, "pre_send");

        let prefix_found = storage
            .list_audit_events_filtered(Some("oauth_*"), 5)
            .unwrap();
        assert_eq!(prefix_found.len(), 5);
    }

    #[test]
    fn migrates_v1_schema_to_v2_and_moves_session_epoch_to_global() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v1_state.db");

        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE settings (
                     key TEXT PRIMARY KEY,
                     value TEXT NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE send_whitelist (
                     peer_id TEXT PRIMARY KEY,
                     pinned_username TEXT,
                     label TEXT,
                     added_at INTEGER NOT NULL
                 );
                 CREATE TABLE read_blacklist (
                     peer_id TEXT PRIMARY KEY,
                     label TEXT,
                     added_at INTEGER NOT NULL
                 );
                 CREATE TABLE rate_limits (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     bucket_key TEXT NOT NULL,
                     created_at_ms INTEGER NOT NULL
                 );
                 CREATE INDEX idx_rate_limits_bucket_ts ON rate_limits (bucket_key, created_at_ms);
                 CREATE TABLE audit_log (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     ts_ms INTEGER NOT NULL,
                     event_type TEXT NOT NULL,
                     tool_name TEXT NOT NULL,
                     target_peer TEXT,
                     reason TEXT,
                     high_risk INTEGER NOT NULL,
                     details_json TEXT NOT NULL
                 );
                 CREATE INDEX idx_audit_log_event_type ON audit_log (event_type, id DESC);
                 CREATE TABLE sent_messages (
                     chat_id TEXT NOT NULL,
                     message_id INTEGER NOT NULL,
                     sent_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (chat_id, message_id)
                 );

                 INSERT INTO settings (key, value, updated_at_ms) VALUES ('sending_paused', 'true', 100);
                 INSERT INTO settings (key, value, updated_at_ms) VALUES ('settings_session_epoch', '7', 101);
                 INSERT INTO send_whitelist (peer_id, pinned_username, label, added_at) VALUES ('123', 'alice', 'Alice', 200);
                 INSERT INTO read_blacklist (peer_id, label, added_at) VALUES ('456', 'Blocked', 300);
                 INSERT INTO rate_limits (bucket_key, created_at_ms) VALUES ('global', 400);
                 INSERT INTO sent_messages (chat_id, message_id, sent_at_ms) VALUES ('123', 9, 500);
                 INSERT INTO audit_log (ts_ms, event_type, tool_name, target_peer, reason, high_risk, details_json)
                     VALUES (600, 'pre_send', 'send_message', '123', NULL, 0, '{}');",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        assert_eq!(storage.account_id().as_str(), "default");
        assert!(storage.is_sending_paused().unwrap());
        assert_eq!(storage.get_session_epoch().unwrap(), 7);

        let peer_allow = CanonicalChatId::parse("123").unwrap();
        let peer_block = CanonicalChatId::parse("456").unwrap();
        assert!(storage.get_whitelisted_chat(&peer_allow).unwrap().is_some());
        assert!(storage.is_blacklisted(&peer_block).unwrap());
        assert_eq!(
            storage.count_rate_limit_hits("global", 450, 100).unwrap(),
            1
        );
        assert!(
            storage
                .is_message_within_delete_window(&peer_allow, 9, 550, 100)
                .unwrap()
        );
        let audits = storage.list_audit_events(10).unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].account_id, "default");

        // Another account handle shares global session epoch while isolating per-account tables.
        let work = storage.for_account(AccountId::parse("work").unwrap());
        assert_eq!(work.get_session_epoch().unwrap(), 7);
        assert_eq!(work.bump_session_epoch().unwrap(), 8);
        assert_eq!(storage.get_session_epoch().unwrap(), 8);
        assert!(!work.is_sending_paused().unwrap());
        assert!(work.get_whitelisted_chat(&peer_allow).unwrap().is_none());
        assert!(!work.is_blacklisted(&peer_block).unwrap());

        {
            let conn = storage.lock_conn().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            let epoch_scope: String = conn
                .query_row(
                    "SELECT account_id FROM settings WHERE key = 'settings_session_epoch'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(epoch_scope, GLOBAL_ACCOUNT_ID);
        }
    }

    #[test]
    fn accounts_are_isolated_across_settings_chats_rates_sent_and_audit() {
        let root = Storage::open_in_memory().unwrap();
        let acc_a = root.for_account(AccountId::parse("alpha").unwrap());
        let acc_b = root.for_account(AccountId::parse("beta").unwrap());

        // Settings & kill-switch isolation (while session epoch stays global).
        acc_a.set_sending_paused(true).unwrap();
        acc_a.set_setting("custom", "val_a").unwrap();
        assert!(acc_a.is_sending_paused().unwrap());
        assert!(!acc_b.is_sending_paused().unwrap());
        assert_eq!(acc_b.get_setting("custom").unwrap(), None);
        assert!(acc_a.delete_setting("custom").unwrap());
        assert_eq!(acc_a.get_setting("custom").unwrap(), None);

        assert_eq!(acc_a.bump_session_epoch().unwrap(), 1);
        assert_eq!(acc_b.get_session_epoch().unwrap(), 1);

        // Whitelist, blacklist, and replace_chats isolation.
        let p1 = CanonicalChatId::parse("1001").unwrap();
        let p2 = CanonicalChatId::parse("1002").unwrap();
        let p3 = CanonicalChatId::parse("1003").unwrap();

        acc_a
            .add_whitelisted_chat(
                &PinnedChat::new(p1.clone()).with_username("@Alice").unwrap(),
                1000,
            )
            .unwrap();
        acc_a
            .add_blacklisted_chat(&p2, Some("BlockA"), 1000)
            .unwrap();

        acc_b
            .replace_chats(
                &[PinnedChat::new(p3.clone()).with_username("@Bob").unwrap()],
                &[(p1.clone(), Some("BlockB".to_string()))],
                2000,
            )
            .unwrap();

        // acc_a remains untouched by acc_b.replace_chats!
        assert_eq!(acc_a.list_whitelisted_chats().unwrap().len(), 1);
        assert!(acc_a.get_whitelisted_chat(&p1).unwrap().is_some());
        assert_eq!(
            acc_a.find_whitelisted_by_username("@alice").unwrap().len(),
            1
        );
        assert!(
            acc_a
                .find_whitelisted_by_username("@bob")
                .unwrap()
                .is_empty()
        );
        assert!(acc_a.is_blacklisted(&p2).unwrap());
        assert!(!acc_a.is_blacklisted(&p1).unwrap());

        assert_eq!(acc_b.list_whitelisted_chats().unwrap().len(), 1);
        assert!(acc_b.get_whitelisted_chat(&p3).unwrap().is_some());
        assert!(acc_b.is_blacklisted(&p1).unwrap());
        assert!(!acc_b.is_blacklisted(&p2).unwrap());

        // Rate limits isolation.
        let r_a = acc_a
            .reserve_rate_limit(&p1, 10_000, 60_000, 1, 1, 1)
            .unwrap();
        assert_eq!(
            acc_a
                .reserve_rate_limit(&p3, 10_100, 60_000, 1, 1, 1)
                .unwrap_err()
                .reason,
            SecurityReason::RateLimitExceeded
        );
        // acc_b still has full quota.
        let _r_b = acc_b
            .reserve_rate_limit(&p1, 10_100, 60_000, 1, 1, 1)
            .unwrap();
        acc_a.rollback_rate_limit(&r_a).unwrap();
        assert_eq!(
            acc_a
                .count_rate_limit_hits("global", 10_200, 60_000)
                .unwrap(),
            0
        );
        assert_eq!(
            acc_b
                .count_rate_limit_hits("global", 10_200, 60_000)
                .unwrap(),
            1
        );

        // Sent messages delete window isolation.
        acc_a.record_sent_message(&p1, 77, 20_000).unwrap();
        assert!(
            acc_a
                .is_message_within_delete_window(&p1, 77, 25_000, 60_000)
                .unwrap()
        );
        assert!(
            !acc_b
                .is_message_within_delete_window(&p1, 77, 25_000, 60_000)
                .unwrap()
        );

        // Audit log isolation: per-account + global vs strict vs all.
        acc_a
            .record_audit(&AuditEvent::new("send", "send_message"))
            .unwrap();
        acc_b
            .record_audit(&AuditEvent::new("delete", "delete_messages"))
            .unwrap();
        root.record_global_audit(&AuditEvent::new("oauth_token_issued", "oauth"))
            .unwrap();

        let a_or_global = acc_a.list_audit_events_filtered(None, 20).unwrap();
        assert_eq!(a_or_global.len(), 2);
        assert!(
            a_or_global
                .iter()
                .all(|r| r.account_id == "alpha" || r.account_id == GLOBAL_ACCOUNT_ID)
        );

        let a_strict = acc_a.list_audit_events_strict(None, 20).unwrap();
        assert_eq!(a_strict.len(), 1);
        assert_eq!(a_strict[0].account_id, "alpha");

        let all_records = root.list_all_audit_events_filtered(None, 20).unwrap();
        assert_eq!(all_records.len(), 3);
    }

    #[test]
    fn prune_audit_log_latest_id_and_delete_window_aliases() {
        assert_eq!(MAX_AUDIT_ROWS, 50_000);
        let root = Storage::open_in_memory().unwrap();
        let acc_a = root.for_account(AccountId::parse("alpha").unwrap());
        let acc_b = root.for_account(AccountId::parse("beta").unwrap());

        assert_eq!(acc_a.latest_audit_id().unwrap(), 0);
        assert_eq!(acc_b.latest_audit_id().unwrap(), 0);

        for i in 1..=8 {
            let id = acc_a
                .record_audit(&AuditEvent::new(format!("ev_{i}"), "send_message"))
                .unwrap();
            assert_eq!(acc_a.latest_audit_id().unwrap(), id);
        }
        assert_eq!(acc_b.latest_audit_id().unwrap(), 0);

        // Prune to 5 newest rows -> deletes oldest 3 rows, keeping ev_4..=ev_8.
        assert_eq!(acc_a.prune_audit_log(5).unwrap(), 3);
        let remaining = acc_a.list_audit_events(20).unwrap();
        assert_eq!(remaining.len(), 5);
        let types: Vec<&str> = remaining
            .iter()
            .map(|r| r.event.event_type.as_str())
            .collect();
        assert_eq!(types, vec!["ev_8", "ev_7", "ev_6", "ev_5", "ev_4"]);
        assert_eq!(acc_a.prune_audit_log(5).unwrap(), 0);
        assert_eq!(acc_a.prune_audit_log(0).unwrap(), 5);
        assert_eq!(acc_a.latest_audit_id().unwrap(), 0);

        // Delete window aliases match across provided chat_ids.
        let me = CanonicalChatId::me();
        let self_id = CanonicalChatId::parse("777001").unwrap();
        let other = CanonicalChatId::parse("999001").unwrap();
        acc_a.record_sent_message(&me, 11, 1_000).unwrap();
        acc_a.record_sent_message(&self_id, 12, 1_100).unwrap();
        assert!(
            acc_a
                .are_all_messages_within_delete_window_aliases(
                    &[&me, &self_id],
                    &[11, 12],
                    2_000,
                    5_000,
                )
                .unwrap()
        );
        assert!(
            !acc_a
                .are_all_messages_within_delete_window_aliases(&[&other], &[11], 2_000, 5_000)
                .unwrap()
        );
    }

    #[test]
    fn migrates_v2_to_v3_idempotently_and_persists_dynamic_accounts_crud() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v2_state.db");

        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(V2_TABLES_SQL).unwrap();
            conn.execute_batch(OAUTH_TABLES_SQL).unwrap();
            conn.execute_batch(
                "PRAGMA user_version = 2;
                 INSERT INTO settings (account_id, key, value, updated_at_ms)
                 VALUES ('default', 'sending_paused', 'false', 100);",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        {
            let conn = storage.lock_conn().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert!(table_exists(&conn, "dynamic_accounts").unwrap());
        }
        assert!(storage.list_dynamic_accounts().unwrap().is_empty());

        let work2 = AccountId::parse("work2").unwrap();
        let alpha = AccountId::parse("alpha").unwrap();
        storage
            .upsert_dynamic_account(&work2, "  Work Secondary  ", 1_000)
            .unwrap();
        storage.upsert_dynamic_account(&alpha, "", 2_000).unwrap();

        let listed = storage.list_dynamic_accounts().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].account_id, alpha);
        assert_eq!(listed[0].display_name, "alpha");
        assert_eq!(listed[0].created_at_ms, 2_000);
        assert_eq!(listed[1].account_id, work2);
        assert_eq!(listed[1].display_name, "Work Secondary");
        assert_eq!(listed[1].created_at_ms, 1_000);

        // Updating display_name preserves created_at_ms.
        storage
            .upsert_dynamic_account(&work2, "Updated Label", 9_999)
            .unwrap();
        let updated = storage.list_dynamic_accounts().unwrap();
        assert_eq!(updated[1].display_name, "Updated Label");
        assert_eq!(updated[1].created_at_ms, 1_000);

        // Re-opening is idempotent and preserves v3 data.
        drop(storage);
        let reopened = Storage::open(&db_path).unwrap();
        assert_eq!(reopened.list_dynamic_accounts().unwrap().len(), 2);

        assert!(reopened.delete_dynamic_account(&work2).unwrap());
        assert!(!reopened.delete_dynamic_account(&work2).unwrap());
        let remaining = reopened.list_dynamic_accounts().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].account_id, alpha);
    }

    fn seed_scoped_token_pair(storage: &Storage, tag: &str, scope: &str, now_ms: i64) {
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: format!("at-{tag}"),
                refresh_hash: format!("rt-{tag}"),
                family_id: format!("fam-{tag}"),
                client_id: "client-1".to_string(),
                subject: "owner".to_string(),
                scope: scope.to_string(),
                access_expires_at_ms: now_ms + 600_000,
                refresh_expires_at_ms: now_ms + 86_400_000,
                created_at_ms: now_ms,
            })
            .unwrap();
    }

    #[test]
    fn purge_removed_account_revokes_only_exactly_scoped_oauth_grants() {
        let storage = Storage::open_in_memory().unwrap();
        let now = 1_000_000;
        storage
            .create_oauth_client(
                "client-1",
                Some("Claude"),
                &["https://claude.ai/api/mcp/auth_callback".to_string()],
                now,
            )
            .unwrap();
        seed_scoped_token_pair(&storage, "work", "mcp:tools account:work", now);
        seed_scoped_token_pair(&storage, "work2", "mcp:tools account:work2", now);
        seed_scoped_token_pair(&storage, "unscoped", "mcp:tools", now);
        seed_scoped_token_pair(&storage, "prefix", "mcp:tools xaccount:work", now);

        for (tag, scope) in [
            ("work", "mcp:tools account:work"),
            ("work2", "account:work2"),
            ("unscoped", "mcp:tools"),
        ] {
            storage
                .store_oauth_auth_code_at(
                    &OAuthAuthCodeRecord {
                        code_hash: format!("code-{tag}"),
                        client_id: "client-1".to_string(),
                        redirect_uri: "https://claude.ai/api/mcp/auth_callback".to_string(),
                        code_challenge: "challenge".to_string(),
                        code_challenge_method: "S256".to_string(),
                        scope: scope.to_string(),
                        subject: "owner".to_string(),
                        expires_at_ms: now + 300_000,
                        used_at_ms: None,
                    },
                    now,
                )
                .unwrap();
        }

        let work = AccountId::parse("work").unwrap();
        let report = storage.purge_removed_account(&work, now + 1_000).unwrap();
        // One access + one refresh token in the single matching family.
        assert_eq!(report.revoked_tokens, 2);
        assert_eq!(report.invalidated_auth_codes, 1);

        // The matching access token no longer verifies and its refresh token cannot rotate.
        assert!(
            storage
                .verify_oauth_access_token("at-work", now + 2_000)
                .unwrap()
                .is_none()
        );
        let outcome = storage
            .rotate_oauth_refresh_token(
                "rt-work",
                "at-work-new",
                "rt-work-new",
                now + 600_000,
                now + 86_400_000,
                now + 2_000,
            )
            .unwrap();
        assert!(!matches!(outcome, RefreshOutcome::Rotated { .. }));
        assert!(
            storage
                .verify_oauth_access_token("at-work-new", now + 3_000)
                .unwrap()
                .is_none()
        );

        // Auth code scoped to the removed account cannot be exchanged anymore.
        assert!(
            storage
                .consume_oauth_auth_code("code-work", now + 2_000)
                .unwrap()
                .is_none()
        );

        // Exact token matching: other scopes and unscoped grants stay valid.
        for tag in ["work2", "unscoped", "prefix"] {
            assert!(
                storage
                    .verify_oauth_access_token(&format!("at-{tag}"), now + 2_000)
                    .unwrap()
                    .is_some(),
                "token {tag} must remain valid"
            );
        }
        for tag in ["work2", "unscoped"] {
            assert!(
                storage
                    .consume_oauth_auth_code(&format!("code-{tag}"), now + 2_000)
                    .unwrap()
                    .is_some(),
                "auth code {tag} must remain consumable"
            );
        }

        // Purging again is idempotent and revokes nothing further.
        let again = storage.purge_removed_account(&work, now + 5_000).unwrap();
        assert_eq!(again.revoked_tokens, 0);
        assert_eq!(again.invalidated_auth_codes, 0);
    }

    #[test]
    fn purge_removed_account_deletes_scoped_state_but_keeps_other_accounts_global_and_audit() {
        let root = Storage::open_in_memory().unwrap();
        let work_id = AccountId::parse("work").unwrap();
        let other_id = AccountId::parse("other").unwrap();
        let work = root.for_account(work_id.clone());
        let other = root.for_account(other_id.clone());
        let now = 1_000_000;
        let chat = CanonicalChatId::parse("12345").unwrap();

        for acct in [&work, &other] {
            acct.add_whitelisted_chat(&PinnedChat::new(chat.clone()), now)
                .unwrap();
            acct.add_blacklisted_chat(&chat, Some("blocked"), now)
                .unwrap();
            acct.set_sending_paused(true).unwrap();
            acct.set_enabled_tools(&BTreeSet::from(["status".to_string()]))
                .unwrap();
            acct.set_signature_override(&SignatureConfig::default())
                .unwrap();
            acct.set_whitelist_mode_override(crate::config::WhitelistMode::Off)
                .unwrap();
            acct.reserve_rate_limit(&chat, now, 3_600_000, 100, 100, 1)
                .unwrap();
            acct.record_sent_message(&chat, 7, now).unwrap();
            acct.record_audit(&AuditEvent::new("tool_call", "send_message"))
                .unwrap();
        }
        let epoch_before = root.get_session_epoch().unwrap();
        root.bump_session_epoch().unwrap();
        root.record_global_audit(&AuditEvent::new("settings_login", "settings_api"))
            .unwrap();
        let audit_before = root.list_all_audit_events_filtered(None, 100).unwrap();
        let work_audit_before = work.list_audit_events_strict(None, 100).unwrap().len();
        assert_eq!(work_audit_before, 1);

        root.purge_removed_account(&work_id, now + 1_000).unwrap();

        // Everything account-scoped for `work` is gone.
        assert!(work.list_whitelisted_chats().unwrap().is_empty());
        assert!(work.list_blacklisted_chats().unwrap().is_empty());
        assert!(!work.is_sending_paused().unwrap());
        assert!(work.get_enabled_tools().unwrap().is_none());
        assert!(work.get_signature_override().unwrap().is_none());
        assert!(work.get_whitelist_mode_override().unwrap().is_none());
        assert_eq!(
            work.count_rate_limit_hits("global", now + 1_000, 3_600_000)
                .unwrap(),
            0
        );
        assert!(
            !work
                .is_message_within_delete_window(&chat, 7, now + 1_000, 3_600_000)
                .unwrap()
        );

        // Other accounts keep every row.
        assert_eq!(other.list_whitelisted_chats().unwrap().len(), 1);
        assert_eq!(other.list_blacklisted_chats().unwrap().len(), 1);
        assert!(other.is_sending_paused().unwrap());
        assert!(other.get_enabled_tools().unwrap().is_some());
        assert!(other.get_signature_override().unwrap().is_some());
        assert_eq!(
            other.get_whitelist_mode_override().unwrap(),
            Some(crate::config::WhitelistMode::Off)
        );
        assert_eq!(
            other
                .count_rate_limit_hits("global", now + 1_000, 3_600_000)
                .unwrap(),
            1
        );
        assert!(
            other
                .is_message_within_delete_window(&chat, 7, now + 1_000, 3_600_000)
                .unwrap()
        );

        // Global rows survive.
        assert_eq!(root.get_session_epoch().unwrap(), epoch_before + 1);

        // Audit rows are retained for forensics, for `work` and everyone else.
        assert_eq!(
            work.list_audit_events_strict(None, 100).unwrap().len(),
            work_audit_before
        );
        assert_eq!(
            root.list_all_audit_events_filtered(None, 100)
                .unwrap()
                .len(),
            audit_before.len()
        );
    }

    #[test]
    fn migrates_v3_to_v4_separates_scheduled_sent_messages_and_scopes_audit_prune() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v3_state.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE settings (
                     account_id TEXT NOT NULL DEFAULT 'default',
                     key TEXT NOT NULL,
                     value TEXT NOT NULL,
                     updated_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (account_id, key)
                 );
                 CREATE TABLE sent_messages (
                     account_id TEXT NOT NULL DEFAULT 'default',
                     chat_id TEXT NOT NULL,
                     message_id INTEGER NOT NULL,
                     sent_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (account_id, chat_id, message_id)
                 );
                 INSERT INTO sent_messages (account_id, chat_id, message_id, sent_at_ms)
                 VALUES ('default', '1001', 42, 1_000_000);
                 PRAGMA user_version = 3;",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        let chat = CanonicalChatId::parse("1001").unwrap();
        assert!(
            storage
                .is_message_within_delete_window_kind(&chat, 42, false, 1_005_000, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .is_message_within_delete_window_kind(&chat, 42, true, 1_005_000, 60_000)
                .unwrap()
        );

        // Recording a scheduled message with identical ID does not overwrite or unlock regular delete.
        storage
            .record_sent_message_kind(&chat, 77, 2_000_000, true)
            .unwrap();
        assert!(
            storage
                .is_message_within_delete_window_kind(&chat, 77, true, 2_005_000, 60_000)
                .unwrap()
        );
        assert!(
            !storage
                .is_message_within_delete_window(&chat, 77, 2_005_000, 60_000)
                .unwrap()
        );

        // Blank/@-only pinned usernames normalize to None.
        assert_eq!(normalize_pinned_username(Some("  @@@ ")), None);
        let mut pin = PinnedChat::new(chat.clone());
        pin.pinned_username = Some("  @@@ ".to_string());
        storage.add_whitelisted_chat(&pin, 100).unwrap();
        assert_eq!(
            storage
                .get_whitelisted_chat(&chat)
                .unwrap()
                .unwrap()
                .pinned_username,
            None
        );

        // Audit pruning is strictly scoped per account.
        let beta = storage.for_account(AccountId::parse("beta").unwrap());
        for i in 1..=6 {
            storage
                .record_audit(&AuditEvent::new(format!("a_{i}"), "send_message"))
                .unwrap();
        }
        for i in 1..=3 {
            beta.record_audit(&AuditEvent::new(format!("b_{i}"), "send_message"))
                .unwrap();
        }
        assert_eq!(storage.prune_audit_log(2).unwrap(), 4);
        assert_eq!(beta.list_audit_events_strict(None, 20).unwrap().len(), 3);
    }

    #[test]
    fn reserve_rate_limit_units_is_atomic_across_both_caps_and_rolls_back_all_units() {
        let storage = Storage::open_in_memory().unwrap();
        let chat = CanonicalChatId::parse("2001").unwrap();
        let other = CanonicalChatId::parse("2002").unwrap();
        let window_ms = 60_000;

        // per-chat cap 5: 6 units never fit, 5 units fit exactly.
        let err = storage
            .reserve_rate_limit(&chat, 1_000, window_ms, 100, 5, 6)
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
        assert_eq!(
            storage
                .count_rate_limit_hits("global", 1_000, window_ms)
                .unwrap(),
            0
        );

        let five = storage
            .reserve_rate_limit(&chat, 1_000, window_ms, 100, 5, 5)
            .unwrap();
        assert_eq!(five.row_ids.len(), 10);
        assert_eq!(
            storage
                .count_rate_limit_hits("global", 1_000, window_ms)
                .unwrap(),
            5
        );
        assert_eq!(
            storage
                .reserve_rate_limit(&chat, 1_100, window_ms, 100, 5, 1)
                .unwrap_err()
                .reason,
            SecurityReason::RateLimitExceeded
        );

        // Rolling back releases every unit of the reservation.
        storage.rollback_rate_limit(&five).unwrap();
        assert_eq!(
            storage
                .count_rate_limit_hits("global", 1_200, window_ms)
                .unwrap(),
            0
        );

        // Global cap is checked as count + units, and a denial leaves nothing behind.
        storage
            .reserve_rate_limit(&other, 2_000, window_ms, 6, 100, 4)
            .unwrap();
        let err = storage
            .reserve_rate_limit(&chat, 2_100, window_ms, 6, 100, 3)
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
        assert_eq!(
            storage
                .count_rate_limit_hits("global", 2_200, window_ms)
                .unwrap(),
            4
        );
        storage
            .reserve_rate_limit(&chat, 2_300, window_ms, 6, 100, 2)
            .unwrap();
        assert_eq!(
            storage
                .count_rate_limit_hits("global", 2_400, window_ms)
                .unwrap(),
            6
        );
    }

    #[test]
    fn audit_fields_are_truncated_on_utf8_boundaries_and_oversized_details_replaced() {
        let storage = Storage::open_in_memory().unwrap();
        // 'é' is two bytes, so a naive byte cut at 253 would split a code point.
        let long_name = "é".repeat(5_000);
        let long_peer = "p".repeat(100_000);
        let huge_details = serde_json::json!({ "message": "x".repeat(200_000) });
        storage
            .record_audit(
                &AuditEvent::new("deny_unknown_tool", long_name.clone())
                    .with_target_peer(long_peer)
                    .with_details(huge_details),
            )
            .unwrap();
        storage
            .record_audit(
                &AuditEvent::new("tools_updated", "settings_api")
                    .with_details(serde_json::json!({ "n": 3 })),
            )
            .unwrap();

        let rows = storage.list_audit_events(10).unwrap();
        let denial = rows
            .iter()
            .find(|r| r.event.event_type == "deny_unknown_tool")
            .unwrap();
        assert!(denial.event.tool_name.len() <= MAX_AUDIT_FIELD_BYTES);
        assert!(denial.event.tool_name.starts_with('é'));
        assert!(denial.event.tool_name.ends_with('…'));
        assert!(denial.event.target_peer.as_ref().unwrap().len() <= MAX_AUDIT_FIELD_BYTES);
        let details = serde_json::to_string(&denial.event.details).unwrap();
        assert!(details.len() <= MAX_AUDIT_DETAILS_BYTES);
        assert_eq!(denial.event.details["truncated"], true);

        // Small rows are stored untouched.
        let small = rows
            .iter()
            .find(|r| r.event.event_type == "tools_updated")
            .unwrap();
        assert_eq!(small.event.details["n"], 3);

        {
            let conn = storage.lock_conn().unwrap();
            let max_row: i64 = conn
                .query_row(
                    "SELECT MAX(length(tool_name) + length(COALESCE(target_peer, '')) + length(details_json))
                     FROM audit_log",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(max_row < 8_192, "audit row too large: {max_row}");
        }

        assert_eq!(truncate_utf8("short", 256), "short");
        assert_eq!(truncate_utf8("abcdef", 4), "a…");
        assert_eq!(truncate_utf8("abcdef", 2), "ab");
    }

    #[test]
    fn denial_audit_rows_are_capped_separately_and_never_evict_mutation_records() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .record_audit(&AuditEvent::new("pre_send", "send_message").with_high_risk(true))
            .unwrap();
        storage
            .record_audit(&AuditEvent::new("gate_check", "delete_messages"))
            .unwrap();

        // Explicit class pruning with small caps.
        for i in 0..30 {
            storage
                .record_audit(&AuditEvent::new("deny_unknown_tool", format!("junk_{i}")))
                .unwrap();
        }
        storage
            .record_audit(&AuditEvent::new("username_mismatch", "send_message"))
            .unwrap();
        let deleted = storage.prune_audit_log_classes(50_000, 10).unwrap();
        assert_eq!(deleted, 21);
        let rows = storage.list_audit_events(100).unwrap();
        let denials = rows
            .iter()
            .filter(|r| {
                r.event.event_type.starts_with("deny_") || r.event.event_type == "username_mismatch"
            })
            .count();
        assert_eq!(denials, 10);
        assert!(rows.iter().any(|r| r.event.event_type == "pre_send"));
        assert!(rows.iter().any(|r| r.event.event_type == "gate_check"));
        // The newest denials survive.
        assert!(
            rows.iter()
                .any(|r| r.event.event_type == "username_mismatch")
        );
        assert!(rows.iter().any(|r| r.event.tool_name == "junk_29"));
        assert!(!rows.iter().any(|r| r.event.tool_name == "junk_0"));

        // Automatic pruning on insert keeps the table bounded under a denial flood.
        let flood = MAX_DENIAL_AUDIT_ROWS + 700;
        for _ in 0..flood {
            storage
                .record_audit(&AuditEvent::new("deny_unknown_tool", "nope"))
                .unwrap();
        }
        let rows = storage.list_audit_events(100_000).unwrap();
        let denials = rows
            .iter()
            .filter(|r| r.event.event_type == "deny_unknown_tool")
            .count();
        assert!(
            denials <= MAX_DENIAL_AUDIT_ROWS + 256,
            "denial rows unbounded: {denials}"
        );
        assert!(rows.iter().any(|r| r.event.event_type == "pre_send"));
    }

    #[test]
    fn migrates_v4_to_v5_adds_scheduled_sends_and_chat_migrations_and_purges_them_with_account() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v4_state.db");
        {
            let storage = Storage::open(&db_path).unwrap();
            let conn = storage.lock_conn().unwrap();
            conn.execute_batch(
                "DROP TABLE scheduled_sends;
                 DROP TABLE chat_migrations;
                 PRAGMA user_version = 4;",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        {
            let conn = storage.lock_conn().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert!(table_exists(&conn, "scheduled_sends").unwrap());
            assert!(table_exists(&conn, "chat_migrations").unwrap());
        }
        // Reopening is idempotent.
        drop(storage);
        let root = Storage::open(&db_path).unwrap();

        let chat = CanonicalChatId::parse("3001").unwrap();
        let old_group = CanonicalChatId::parse("-5678").unwrap();
        let new_group = CanonicalChatId::parse("-1000000000099").unwrap();
        let work_id = AccountId::parse("work").unwrap();
        let work = root.for_account(work_id.clone());

        work.record_scheduled_send(&chat, 7, 5_000_000, 1_000)
            .unwrap();
        work.record_scheduled_send(&chat, 8, 6_000_000, 1_000)
            .unwrap();
        work.record_chat_migration(&old_group, &new_group, 1_000)
            .unwrap();
        root.record_scheduled_send(&chat, 7, 5_000_000, 1_000)
            .unwrap();

        // Pending list is account scoped and drops entries whose delivery time passed.
        assert_eq!(work.list_pending_scheduled_sends(2_000).unwrap().len(), 2);
        assert_eq!(root.list_pending_scheduled_sends(2_000).unwrap().len(), 1);
        let pending = work.list_pending_scheduled_sends(5_500_000).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].message_id, 8);
        assert_eq!(work.remove_scheduled_sends(&chat, &[8, 99]).unwrap(), 1);
        assert!(work.list_pending_scheduled_sends(2_000).unwrap().is_empty());

        assert_eq!(
            work.chat_migration_counterparts(&old_group).unwrap(),
            vec![new_group.clone()]
        );
        assert_eq!(
            work.chat_migration_counterparts(&new_group).unwrap(),
            vec![old_group.clone()]
        );
        assert!(
            root.chat_migration_counterparts(&old_group)
                .unwrap()
                .is_empty()
        );

        work.record_scheduled_send(&chat, 9, 9_000_000, 1_000)
            .unwrap();
        root.purge_removed_account(&work_id, 3_000).unwrap();
        assert!(work.list_pending_scheduled_sends(2_000).unwrap().is_empty());
        assert!(work.list_chat_migrations().unwrap().is_empty());
        assert_eq!(root.list_pending_scheduled_sends(2_000).unwrap().len(), 1);
    }

    #[test]
    fn prunes_revoked_oauth_clients_older_than_30_days_and_keeps_fresh_clients() {
        let storage = Storage::open_in_memory().unwrap();
        let day_ms: i64 = 24 * 60 * 60 * 1000;
        let now = 100 * day_ms;
        let stale_revoked_at = now - 30 * day_ms - 1;
        let recent_revoked_at = now - 29 * day_ms;

        for id in [
            "old-revoked-1",
            "old-revoked-2",
            "old-revoked-3",
            "recent-revoked",
        ] {
            storage
                .create_oauth_client(
                    id,
                    Some(id),
                    &["http://127.0.0.1:9000/cb".into()],
                    now - 40 * day_ms,
                )
                .unwrap();
        }
        for id in [
            "active-to-revoke-1",
            "active-to-revoke-2",
            "fresh-unconsented",
        ] {
            storage
                .create_oauth_client(
                    id,
                    Some(id),
                    &["http://127.0.0.1:9000/cb".into()],
                    now - 1_000,
                )
                .unwrap();
        }
        // Seed tokens and auth codes on old-revoked-1..3 before revoking them.
        for id in ["old-revoked-1", "old-revoked-2", "old-revoked-3"] {
            storage
                .store_oauth_token_pair(&OAuthTokenPair {
                    access_hash: format!("at-{id}"),
                    refresh_hash: format!("rt-{id}"),
                    family_id: format!("fam-{id}"),
                    client_id: id.to_string(),
                    subject: "owner".to_string(),
                    scope: "mcp:tools".to_string(),
                    access_expires_at_ms: now + 100_000,
                    refresh_expires_at_ms: now + 200_000,
                    created_at_ms: now - 40 * day_ms,
                })
                .unwrap();
            storage
                .store_oauth_auth_code_at(
                    &OAuthAuthCodeRecord {
                        code_hash: format!("code-{id}"),
                        client_id: id.to_string(),
                        redirect_uri: "http://127.0.0.1:9000/cb".to_string(),
                        code_challenge: "ch".to_string(),
                        code_challenge_method: "S256".to_string(),
                        scope: "mcp:tools".to_string(),
                        subject: "owner".to_string(),
                        expires_at_ms: now + 100_000,
                        used_at_ms: None,
                    },
                    now - 40 * day_ms,
                )
                .unwrap();
            assert!(storage.revoke_oauth_client(id, stale_revoked_at).unwrap());
        }
        assert!(
            storage
                .revoke_oauth_client("recent-revoked", recent_revoked_at)
                .unwrap()
        );

        // 1) create_oauth_client_with_cap prunes old-revoked-1..3 and their tokens/codes.
        storage
            .create_oauth_client_with_cap(
                "new-client",
                Some("New"),
                &["http://127.0.0.1:9000/cb".into()],
                now,
                50,
                now - 600_000,
                now - 60_000,
            )
            .unwrap()
            .unwrap();
        assert!(storage.get_oauth_client("old-revoked-1").unwrap().is_none());
        assert!(
            storage
                .get_oauth_client("recent-revoked")
                .unwrap()
                .is_some()
        );
        assert!(storage.get_oauth_client("new-client").unwrap().is_some());
        {
            let conn = storage.lock_conn().unwrap();
            let tok_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE client_id = 'old-revoked-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let code_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_auth_codes WHERE client_id = 'old-revoked-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(tok_cnt, 0);
            assert_eq!(code_cnt, 0);
        }

        // Fresh unconsented client stays visible in list_oauth_clients.
        let listed = storage.list_oauth_clients().unwrap();
        assert!(listed.iter().any(|c| c.client_id == "new-client"));

        // 2) revoke_oauth_client_with_token_count prunes clients revoked > 30 days ago.
        let later = now + 2 * day_ms;
        assert!(
            storage
                .get_oauth_client("recent-revoked")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            storage
                .revoke_oauth_client_with_token_count("active-to-revoke-1", later)
                .unwrap(),
            Some(0)
        );
        // recent-revoked was revoked 31 days before `later`, so it is now pruned.
        assert!(
            storage
                .get_oauth_client("recent-revoked")
                .unwrap()
                .is_none()
        );

        // 3) revoke_all_oauth_clients prunes clients revoked > 30 days before its timestamp.
        let much_later = later + 31 * day_ms;
        assert_eq!(storage.revoke_all_oauth_clients(much_later).unwrap(), 3);
        assert!(
            storage
                .get_oauth_client("active-to-revoke-1")
                .unwrap()
                .is_none()
        );
        assert!(
            storage
                .get_oauth_client("active-to-revoke-2")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn migrates_v5_to_v6_idempotently_with_indexes_and_rate_limit_expiry_backfill() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v5_state.db");
        {
            let storage = Storage::open(&db_path).unwrap();
            let conn = storage.lock_conn().unwrap();
            conn.execute_batch(
                "DROP INDEX IF EXISTS idx_oauth_tokens_kind_expires;
                 DROP INDEX IF EXISTS idx_oauth_auth_codes_expires;
                 DROP INDEX IF EXISTS idx_oauth_rate_limits_expires;
                 DROP TABLE oauth_rate_limits;
                 CREATE TABLE oauth_rate_limits (
                     bucket_key TEXT NOT NULL,
                     created_at_ms INTEGER NOT NULL
                 );
                 CREATE INDEX idx_oauth_rate_limits_bucket_ts
                     ON oauth_rate_limits (bucket_key, created_at_ms);
                 INSERT INTO oauth_rate_limits (bucket_key, created_at_ms)
                     VALUES ('ip:127.0.0.1', 12_345);
                 PRAGMA user_version = 5;",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        {
            let conn = storage.lock_conn().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert!(table_has_column(&conn, "oauth_rate_limits", "expires_at_ms").unwrap());

            let backfilled_expiry: i64 = conn
                .query_row(
                    "SELECT expires_at_ms FROM oauth_rate_limits WHERE bucket_key = 'ip:127.0.0.1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(backfilled_expiry, 12_345 + 3_600_000);

            for idx in [
                "idx_oauth_tokens_kind_expires",
                "idx_oauth_auth_codes_expires",
                "idx_oauth_rate_limits_expires",
            ] {
                let exists: i64 = conn
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                        params![idx],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(exists, 1, "missing expected index {idx}");
            }
        }

        // Re-opening is idempotent and does not alter existing rows.
        drop(storage);
        let reopened = Storage::open(&db_path).unwrap();
        let conn = reopened.lock_conn().unwrap();
        let persisted_expiry: i64 = conn
            .query_row(
                "SELECT expires_at_ms FROM oauth_rate_limits WHERE bucket_key = 'ip:127.0.0.1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(persisted_expiry, 12_345 + 3_600_000);
    }

    #[test]
    fn prunes_expired_rotated_refresh_tokens_while_family_is_active_and_keeps_active_revoked() {
        let storage = Storage::open_in_memory().unwrap();
        let now = 50_000_000i64;
        storage
            .create_oauth_client("c-rot", Some("Rot"), &["http://127.0.0.1/cb".into()], now)
            .unwrap();
        storage
            .store_oauth_token_pair(&OAuthTokenPair {
                access_hash: "acc-1".into(),
                refresh_hash: "rt-1".into(),
                family_id: "fam-long".into(),
                client_id: "c-rot".into(),
                subject: "owner".into(),
                scope: "mcp:tools".into(),
                access_expires_at_ms: now + 100,
                refresh_expires_at_ms: now + 1_000,
                created_at_ms: now,
            })
            .unwrap();

        // First rotation at now + 100: rt-1 is revoked with expires_at_ms = now + 1_000;
        // rt-2 is active with expires_at_ms = now + 10_000.
        let r1 = storage
            .rotate_oauth_refresh_token("rt-1", "acc-2", "rt-2", now + 200, now + 10_000, now + 100)
            .unwrap();
        assert!(matches!(r1, RefreshOutcome::Rotated { .. }));

        // Second rotation at now + 2_000: rt-1's TTL has passed (now + 1_000 <= now + 2_000),
        // while fam-long remains active with rt-2 (expires_at_ms = now + 10_000) and new rt-3
        // (expires_at_ms = now + 20_000).
        let r2 = storage
            .rotate_oauth_refresh_token(
                "rt-2",
                "acc-3",
                "rt-3",
                now + 3_000,
                now + 20_000,
                now + 2_000,
            )
            .unwrap();
        assert!(matches!(r2, RefreshOutcome::Rotated { .. }));

        {
            let conn = storage.lock_conn().unwrap();
            let rt1_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE token_hash = 'rt-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                rt1_count, 0,
                "past-TTL rotated refresh token must be pruned even while family stays active"
            );
            let rt2_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE token_hash = 'rt-2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                rt2_count, 1,
                "active-TTL revoked refresh token must remain for reuse detection"
            );
        }

        // Presenting active-TTL revoked rt-2 still triggers ReuseDetected and revokes rt-3.
        let reuse = storage
            .rotate_oauth_refresh_token(
                "rt-2",
                "acc-4",
                "rt-4",
                now + 3_500,
                now + 25_000,
                now + 2_500,
            )
            .unwrap();
        assert!(matches!(reuse, RefreshOutcome::ReuseDetected { .. }));
        assert!(
            storage
                .verify_oauth_access_token("acc-3", now + 2_600)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn oauth_rate_limits_prune_per_bucket_and_periodically_without_1h_floor() {
        let storage = Storage::open_in_memory().unwrap();
        let short_window_ms = 300_000i64; // 5 minutes (< 1h)

        assert!(
            storage
                .check_oauth_rate_limit(&[("bucket-a", short_window_ms, 1)], 1_000)
                .unwrap()
        );
        {
            let conn = storage.lock_conn().unwrap();
            let exp: i64 = conn
                .query_row(
                    "SELECT expires_at_ms FROM oauth_rate_limits WHERE bucket_key = 'bucket-a'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(exp, 1_000 + short_window_ms);
        }

        // Before window expiry, bucket-a cap rejects, and at t = 400_000 (< 1h) bucket-a is
        // pruned on its own check without waiting for a 1h floor.
        assert!(
            !storage
                .check_oauth_rate_limit(&[("bucket-a", short_window_ms, 1)], 200_000)
                .unwrap()
        );
        assert!(
            storage
                .check_oauth_rate_limit(&[("bucket-a", short_window_ms, 1)], 400_000)
                .unwrap()
        );

        // Leave an expired row in bucket-a at t = 400_000 (expires_at_ms = 700_000).
        // Checking bucket-b once at t = 800_000 (< 1h after 400_000) must NOT run full-table delete.
        assert!(
            storage
                .check_oauth_rate_limit(&[("bucket-b", short_window_ms, 100)], 800_000)
                .unwrap()
        );
        {
            let conn = storage.lock_conn().unwrap();
            let count_a: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_rate_limits WHERE bucket_key = 'bucket-a'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                count_a, 1,
                "single check on bucket-b must not scan/delete unrelated bucket-a rows"
            );
        }

        // Advance calls on bucket-b until the periodic 64-call sweep fires at t = 800_000.
        for _ in 0..64 {
            assert!(
                storage
                    .check_oauth_rate_limit(&[("bucket-b", short_window_ms, 100)], 800_000)
                    .unwrap()
            );
        }
        {
            let conn = storage.lock_conn().unwrap();
            let count_a: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM oauth_rate_limits WHERE bucket_key = 'bucket-a'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                count_a, 0,
                "periodic sweep must prune expired short-window rows without a 1h floor"
            );
        }
    }

    #[test]
    fn open_read_only_reads_existing_without_creating_or_mutating() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("nested/missing.db");
        let missing_err = Storage::open_read_only(&missing).err().unwrap();
        assert_eq!(missing_err.reason, SecurityReason::StorageError);
        assert!(!missing.exists());
        assert!(!dir.path().join("nested").exists());

        let db_path = dir.path().join("state.db");
        let rw = Storage::open(&db_path).unwrap();
        rw.set_setting("ro_key", "ro_val").unwrap();
        drop(rw);

        let ro = Storage::open_read_only(&db_path).unwrap();
        assert_eq!(ro.get_setting("ro_key").unwrap().as_deref(), Some("ro_val"));
        {
            let conn = ro.lock_conn().unwrap();
            let query_only: i64 = conn
                .query_row("PRAGMA query_only", [], |r| r.get(0))
                .unwrap();
            let busy_timeout: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(query_only, 1);
            assert_eq!(busy_timeout, 5000);
        }
        assert_eq!(
            ro.set_setting("ro_key", "mutated").unwrap_err().reason,
            SecurityReason::StorageError
        );
    }

    #[tokio::test]
    async fn run_blocking_executes_storage_work_and_propagates_errors() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .run_blocking(|s| s.set_setting("async_key", "async_val"))
            .await
            .unwrap();
        let val = storage
            .run_blocking(|s| s.get_setting("async_key"))
            .await
            .unwrap();
        assert_eq!(val.as_deref(), Some("async_val"));

        let err = storage
            .run_blocking(|_| -> Result<(), SecurityError> {
                Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    "boom".to_string(),
                ))
            })
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn rejects_database_with_newer_schema_version_fail_closed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("future_state.db");
        {
            let storage = Storage::open(&db_path).unwrap();
            let conn = storage.lock_conn().unwrap();
            conn.execute_batch("PRAGMA user_version = 999;").unwrap();
        }
        let err = Storage::open(&db_path).err().unwrap();
        assert_eq!(err.reason, SecurityReason::StorageError);
    }

    #[test]
    fn sent_messages_prunes_deterministically_via_counter_even_when_ids_not_divisible_by_64() {
        let storage = Storage::open_in_memory().unwrap();
        let chat = CanonicalChatId::parse("1001").unwrap();
        let now = 40 * 24 * 60 * 60 * 1000i64;
        let stale_ts = 1_000i64;

        // Seed one stale sent message with a non-multiple-of-64 ID.
        storage.record_sent_message(&chat, 1, stale_ts).unwrap();

        // Record 64 fresh messages using ONLY odd IDs (never divisible by 64).
        for i in 0..64i64 {
            let odd_id = 10_001 + i * 2;
            storage.record_sent_message(&chat, odd_id, now + i).unwrap();
        }

        let conn = storage.lock_conn().unwrap();
        let stale_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sent_messages WHERE message_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            stale_count, 0,
            "64 sent_message writes must trigger retention prune regardless of message_id divisibility"
        );
    }

    #[test]
    fn open_read_only_rejects_newer_schema_version() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("future_ro.db");
        {
            let storage = Storage::open(&db_path).unwrap();
            let conn = storage.lock_conn().unwrap();
            conn.execute_batch("PRAGMA user_version = 999;").unwrap();
        }
        let err = Storage::open_read_only(&db_path).err().unwrap();
        assert_eq!(err.reason, SecurityReason::StorageError);
    }

    #[test]
    fn store_oauth_auth_code_at_prunes_using_explicit_now_ms() {
        let storage = Storage::open_in_memory().unwrap();
        let now = 1_000_000i64;
        storage
            .create_oauth_client("c-exp", Some("C"), &["http://127.0.0.1/cb".into()], now)
            .unwrap();

        storage
            .store_oauth_auth_code_at(
                &OAuthAuthCodeRecord {
                    code_hash: "short-lived".into(),
                    client_id: "c-exp".into(),
                    redirect_uri: "http://127.0.0.1/cb".into(),
                    code_challenge: "ch".into(),
                    code_challenge_method: "S256".into(),
                    scope: "mcp:tools".into(),
                    subject: "owner".into(),
                    expires_at_ms: now + 100,
                    used_at_ms: None,
                },
                now,
            )
            .unwrap();

        // Store a long-lived code (expires_at_ms - 300_000 is far in the future) at now + 200:
        // explicit now_ms must still prune the already-expired short-lived code.
        storage
            .store_oauth_auth_code_at(
                &OAuthAuthCodeRecord {
                    code_hash: "long-lived".into(),
                    client_id: "c-exp".into(),
                    redirect_uri: "http://127.0.0.1/cb".into(),
                    code_challenge: "ch".into(),
                    code_challenge_method: "S256".into(),
                    scope: "mcp:tools".into(),
                    subject: "owner".into(),
                    expires_at_ms: now + 10_000_000,
                    used_at_ms: None,
                },
                now + 200,
            )
            .unwrap();

        let conn = storage.lock_conn().unwrap();
        let short_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM oauth_auth_codes WHERE code_hash = 'short-lived'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let long_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM oauth_auth_codes WHERE code_hash = 'long-lived'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(short_count, 0);
        assert_eq!(long_count, 1);
    }

    #[test]
    fn audit_log_prunes_deterministically_via_counter_regardless_of_rowid() {
        let storage = Storage::open_in_memory().unwrap();
        {
            let mut conn = storage.lock_conn().unwrap();
            let tx = conn.transaction().unwrap();
            for i in 1..=(MAX_DENIAL_AUDIT_ROWS + 5) {
                tx.execute(
                    "INSERT INTO audit_log
                        (account_id, ts_ms, event_type, tool_name, target_peer, reason, high_risk, details_json)
                     VALUES ('default', ?1, 'deny_tool_disabled', 'send_message', NULL, 'tool_disabled', 0, '{}')",
                    params![i as i64],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        // Write 256 denial events; last rowid is 5005 + 256 = 5261 (not divisible by 256),
        // yet the 256th write triggers deterministic counter-based pruning to MAX_DENIAL_AUDIT_ROWS.
        for i in 0..256 {
            let ev = AuditEvent::new("deny_tool_disabled", "send_message");
            storage
                .record_audit(&AuditEvent {
                    ts_ms: 100_000 + i,
                    ..ev
                })
                .unwrap();
        }

        let conn = storage.lock_conn().unwrap();
        let denial_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE account_id = 'default'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(denial_count as usize, MAX_DENIAL_AUDIT_ROWS);
    }

    #[test]
    fn migrates_v6_to_v7_and_revokes_minted_family_on_code_reuse() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v6_state.db");
        {
            let storage = Storage::open(&db_path).unwrap();
            let conn = storage.lock_conn().unwrap();
            conn.execute_batch(
                "DROP TABLE oauth_auth_codes;
                 CREATE TABLE oauth_auth_codes (
                     code_hash TEXT PRIMARY KEY,
                     client_id TEXT NOT NULL,
                     redirect_uri TEXT NOT NULL,
                     code_challenge TEXT NOT NULL,
                     code_challenge_method TEXT NOT NULL,
                     scope TEXT NOT NULL,
                     subject TEXT NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     used_at_ms INTEGER
                 );
                 CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_expires
                     ON oauth_auth_codes (expires_at_ms);
                 PRAGMA user_version = 6;",
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();
        {
            let conn = storage.lock_conn().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            assert!(table_has_column(&conn, "oauth_auth_codes", "minted_family_id").unwrap());
        }

        // Re-opening is idempotent.
        drop(storage);
        let storage = Storage::open(&db_path).unwrap();

        let now = 20_000_000i64;
        storage
            .create_oauth_client("c-reuse", Some("R"), &["http://127.0.0.1/cb".into()], now)
            .unwrap();
        storage
            .store_oauth_auth_code_at(
                &OAuthAuthCodeRecord {
                    code_hash: "code-reuse-1".into(),
                    client_id: "c-reuse".into(),
                    redirect_uri: "http://127.0.0.1/cb".into(),
                    code_challenge: "ch".into(),
                    code_challenge_method: "S256".into(),
                    scope: "mcp:tools".into(),
                    subject: "owner".into(),
                    expires_at_ms: now + 300_000,
                    used_at_ms: None,
                },
                now,
            )
            .unwrap();

        let first = storage
            .consume_oauth_auth_code_checked("code-reuse-1", now + 1_000)
            .unwrap();
        assert!(matches!(first, AuthCodeConsumeOutcome::Consumed(_)));

        storage
            .store_oauth_token_pair_for_auth_code(
                &OAuthTokenPair {
                    access_hash: "at-code-1".into(),
                    refresh_hash: "rt-code-1".into(),
                    family_id: "fam-code-1".into(),
                    client_id: "c-reuse".into(),
                    subject: "owner".into(),
                    scope: "mcp:tools".into(),
                    access_expires_at_ms: now + 600_000,
                    refresh_expires_at_ms: now + 86_400_000,
                    created_at_ms: now + 1_000,
                },
                "code-reuse-1",
            )
            .unwrap();

        assert!(
            storage
                .verify_oauth_access_token("at-code-1", now + 1_500)
                .unwrap()
                .is_some()
        );

        let replay = storage
            .consume_oauth_auth_code_checked("code-reuse-1", now + 2_000)
            .unwrap();
        assert_eq!(
            replay,
            AuthCodeConsumeOutcome::ReuseDetected {
                client_id: "c-reuse".into(),
                subject: "owner".into(),
                minted_family_id: Some("fam-code-1".into()),
            }
        );

        assert!(
            storage
                .verify_oauth_access_token("at-code-1", now + 2_100)
                .unwrap()
                .is_none(),
            "replaying an authorization code must revoke the minted access token"
        );
        let rot_after_replay = storage
            .rotate_oauth_refresh_token(
                "rt-code-1",
                "at-code-2",
                "rt-code-2",
                now + 600_000,
                now + 86_400_000,
                now + 2_100,
            )
            .unwrap();
        assert!(matches!(
            rot_after_replay,
            RefreshOutcome::ReuseDetected { .. }
        ));
    }
}
