use std::collections::BTreeMap;
#[cfg(any(unix, windows))]
use std::io::IsTerminal;
use std::io::{self, BufRead, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use clap::Subcommand;
use grammers_client::SignInError;
use grammers_mtsender::InvocationError;
use grammers_tl_types as tl;
use jiff::Timestamp;
use qrcode::QrCode;
use qrcode::render::unicode;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::json;

use crate::backend::TelegramBackend;
use crate::backend::grammers::GrammersBackend;
use crate::config::{Config, ResolvedAccount, ResolvedAccounts};
use crate::storage::Storage;
use crate::types::{
    AccountId, AuditEvent, CanonicalChatId, PeerRef, PinnedChat, ResolvedPeer, SecurityError,
    SecurityReason,
};

/// Console chat management actions for `gramcp chats`.
#[derive(Debug, Clone, Subcommand)]
pub enum ChatsAction {
    /// List whitelisted send destinations and blacklisted peers.
    List,
    /// Pin a chat in `send_whitelist` (with optional `--username` and `--label`).
    Allow {
        /// Canonical peer ID (`12345`, `-42`, `-100...`, or `me`).
        #[arg(allow_hyphen_values = true)]
        peer_id: String,
        /// Expected `@username` pin (without or with `@`).
        #[arg(long)]
        username: Option<String>,
        /// Human-readable label.
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a chat from `send_whitelist`.
    Disallow {
        /// Canonical peer ID.
        #[arg(allow_hyphen_values = true)]
        peer_id: String,
    },
    /// Add a chat to `read_blacklist`.
    Block {
        /// Canonical peer ID.
        #[arg(allow_hyphen_values = true)]
        peer_id: String,
        /// Human-readable label.
        #[arg(long)]
        label: Option<String>,
    },
    /// Remove a chat from `read_blacklist`.
    Unblock {
        /// Canonical peer ID.
        #[arg(allow_hyphen_values = true)]
        peer_id: String,
    },
    /// Activate the persistent sending kill-switch (`sending_paused = true`).
    Pause,
    /// Clear the persistent sending kill-switch (`sending_paused = false`).
    Resume,
}

/// Diagnostic report returned by `run_doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub config_ok: bool,
    pub state_db_ok: bool,
    pub session_db_exists: bool,
    pub session_db_perms_ok: bool,
    pub whitelist_count: usize,
    pub blacklist_count: usize,
    pub sending_paused: bool,
    pub username_drifts: Vec<String>,
    /// Non-fatal configuration warnings (for example a shared login lockout bucket behind a proxy).
    pub warnings: Vec<String>,
}

/// Diagnostic report scoped to a specific configured account alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDoctorReport {
    pub account: String,
    pub report: DoctorReport,
}

/// Renders a QR payload into a compact Unicode terminal block string.
pub fn render_qr_terminal(payload: &str) -> Result<String, SecurityError> {
    if payload.trim().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "QR payload cannot be empty",
        ));
    }
    let code = QrCode::new(payload.as_bytes()).map_err(|err| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("failed to encode QR code: {err}"),
        )
    })?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

fn check_unix_file_0600(path: &Path) -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o777) == 0o600)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}

fn check_unix_dir_0700(path: &Path) -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o777) == 0o700)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_dir()
    }
}

fn check_unix_db_0600(path: &Path) -> bool {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !check_unix_dir_0700(parent)
    {
        return false;
    }
    if !check_unix_file_0600(path) {
        return false;
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() && !check_unix_file_0600(&sidecar_path) {
            return false;
        }
    }
    true
}

/// Returns the exclusive advisory lock file path for a running `gramcp serve` instance.
pub fn serve_lock_path(state_db_path: &Path) -> PathBuf {
    let mut os = state_db_path.as_os_str().to_os_string();
    os.push(".serve.lock");
    PathBuf::from(os)
}

/// Acquires a non-blocking exclusive lock on `<state_db_path>.serve.lock`.
pub fn acquire_serve_lock(state_db_path: &Path) -> Result<std::fs::File, SecurityError> {
    let lock_path = serve_lock_path(state_db_path);
    if let Some(parent) = lock_path.parent()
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
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts.open(&lock_path).map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to open serve lock {}: {err}", lock_path.display()),
        )
    })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "another gramcp serve instance is already running (lock held on {})",
                lock_path.display()
            ),
        )),
        Err(std::fs::TryLockError::Error(err)) => Err(SecurityError::new(
            SecurityReason::StorageError,
            format!("failed to lock {}: {err}", lock_path.display()),
        )),
    }
}

/// Returns true if `<state_db_path>.serve.lock` exists and is currently locked by another handle.
pub fn is_serve_lock_held(state_db_path: &Path) -> bool {
    let lock_path = serve_lock_path(state_db_path);
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

#[derive(Debug, Clone, Default)]
struct ReadOnlyAccountState {
    whitelisted: Vec<PinnedChat>,
    blacklist_count: usize,
    sending_paused: bool,
}

fn open_state_db_read_only(db_path: &Path) -> Result<Connection, SecurityError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(|err| {
        SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "failed to open sqlite database read-only {}: {err}",
                db_path.display()
            ),
        )
    })?;
    conn.busy_timeout(Duration::from_millis(5000))
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to configure read-only sqlite busy_timeout: {err}"),
            )
        })?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to enforce PRAGMA query_only on {}: {err}",
                    db_path.display()
                ),
            )
        })?;
    Ok(conn)
}

fn read_only_table_exists(conn: &Connection, table: &str) -> Result<bool, SecurityError> {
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

fn read_only_dynamic_accounts(
    conn: &Connection,
) -> Result<Vec<(AccountId, String)>, SecurityError> {
    if !read_only_table_exists(conn, "dynamic_accounts")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare("SELECT account_id, display_name FROM dynamic_accounts ORDER BY account_id ASC")
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to prepare dynamic_accounts query: {err}"),
            )
        })?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query dynamic_accounts: {err}"),
            )
        })?;
    let mut out = Vec::new();
    for row in rows {
        let (raw_id, display_name) = row.map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to read dynamic_accounts row: {err}"),
            )
        })?;
        out.push((AccountId::parse(&raw_id)?, display_name));
    }
    Ok(out)
}

fn derive_dynamic_account_config_read_only(
    root_config: &Config,
    static_configs: &BTreeMap<AccountId, Config>,
    id: &AccountId,
) -> Result<Config, SecurityError> {
    let session_dir = root_config
        .telegram
        .session_db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"));
    let session_db_path = session_dir.join(format!("session_{}.db", id.as_str()));
    let norm_session = crate::config::normalize_db_path(&session_db_path);
    let norm_state = crate::config::normalize_db_path(&root_config.state_db_path);
    if norm_session == norm_state {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "dynamic account '{id}' session path '{}' collides with state_db_path",
                norm_session.display()
            ),
        ));
    }
    for (static_id, static_cfg) in static_configs {
        if static_id != id
            && crate::config::normalize_db_path(&static_cfg.telegram.session_db_path)
                == norm_session
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!(
                    "dynamic account '{id}' session path '{}' collides with static account '{static_id}'",
                    norm_session.display()
                ),
            ));
        }
    }

    let mut cfg = root_config.clone();
    cfg.accounts.clear();
    cfg.default_account = Some(id.as_str().to_string());
    cfg.bearer_token = None;
    cfg.telegram.session_db_path = session_db_path;
    if cfg.media_max_bytes > 0 && cfg.in_memory_media_max_bytes > cfg.media_max_bytes {
        cfg.in_memory_media_max_bytes = cfg.media_max_bytes;
    }
    Ok(cfg)
}

fn resolve_accounts_read_only(
    root_config: &Config,
    conn: Option<&Connection>,
) -> Result<ResolvedAccounts, SecurityError> {
    let mut resolved = root_config.resolve_accounts()?;
    let Some(conn) = conn else {
        return Ok(resolved);
    };

    let mut static_configs = BTreeMap::new();
    for acc in &resolved.accounts {
        static_configs.insert(acc.id.clone(), acc.config.clone());
    }

    for (account_id, raw_name) in read_only_dynamic_accounts(conn)? {
        if static_configs.contains_key(&account_id) {
            continue;
        }
        let dyn_cfg =
            derive_dynamic_account_config_read_only(root_config, &static_configs, &account_id)?;
        let display_name = if raw_name.trim().is_empty() {
            account_id.as_str().to_string()
        } else {
            raw_name
        };
        resolved.accounts.push(ResolvedAccount {
            id: account_id,
            display_name,
            is_default: false,
            config: dyn_cfg,
        });
    }
    Ok(resolved)
}

fn resolve_single_account_read_only(
    root_config: &Config,
    conn: Option<&Connection>,
    alias: Option<&str>,
) -> Result<ResolvedAccount, SecurityError> {
    let resolved = resolve_accounts_read_only(root_config, conn)?;
    let target_id = match alias {
        Some(raw) if !raw.trim().is_empty() => AccountId::parse(raw)?,
        _ => resolved.default_account.clone(),
    };
    resolved
        .accounts
        .into_iter()
        .find(|acc| acc.id == target_id)
        .ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("unknown account alias: {target_id}"),
            )
        })
}

fn read_only_account_state(
    conn: &Connection,
    account_id: &AccountId,
) -> Result<ReadOnlyAccountState, SecurityError> {
    let acct = account_id.as_str();
    let mut whitelisted = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, pinned_username, label
                 FROM send_whitelist
                 WHERE account_id = ?1
                 ORDER BY peer_id ASC",
            )
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to prepare read-only send_whitelist query: {err}"),
                )
            })?;
        let rows = stmt
            .query_map(params![acct], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to query read-only send_whitelist: {err}"),
                )
            })?;
        for item in rows {
            let (id, pinned_username, label) = item.map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to read read-only send_whitelist row: {err}"),
                )
            })?;
            whitelisted.push(PinnedChat {
                peer_id: CanonicalChatId::parse(&id)?,
                pinned_username,
                label,
            });
        }
    }

    let blacklist_count_raw: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM read_blacklist WHERE account_id = ?1",
            params![acct],
            |row| row.get(0),
        )
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query read-only read_blacklist: {err}"),
            )
        })?;
    let blacklist_count = usize::try_from(blacklist_count_raw).map_err(|_| {
        SecurityError::new(
            SecurityReason::StorageError,
            "invalid read_blacklist count in storage",
        )
    })?;

    let sending_paused_raw: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE account_id = ?1 AND key = 'sending_paused'",
            params![acct],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to query read-only sending_paused: {err}"),
            )
        })?;
    let sending_paused = match sending_paused_raw {
        None => false,
        Some(val) => match val.trim() {
            "true" => true,
            "false" => false,
            other => {
                return Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!("invalid sending_paused value in settings: {other}"),
                ));
            }
        },
    };

    Ok(ReadOnlyAccountState {
        whitelisted,
        blacklist_count,
        sending_paused,
    })
}

fn check_pinned_username_drift(
    peer_id: &CanonicalChatId,
    pinned: &str,
    resolved_peer: &ResolvedPeer,
) -> Option<String> {
    if resolved_peer.matches_username(pinned) {
        return None;
    }
    let live = resolved_peer.username.as_deref().unwrap_or("");
    Some(format!("peer {peer_id} pinned to @{pinned}, live @{live}"))
}

async fn inspect_account_doctor(
    state_db_ok: bool,
    config_ok: bool,
    account_state: ReadOnlyAccountState,
    resolved: &ResolvedAccount,
    serve_lock_held: bool,
    mut warnings: Vec<String>,
) -> Result<AccountDoctorReport, SecurityError> {
    let session_db_exists = resolved.config.telegram.session_db_path.exists();
    let session_db_perms_ok = if session_db_exists {
        check_unix_db_0600(&resolved.config.telegram.session_db_path)
    } else {
        true
    };

    let whitelisted = account_state.whitelisted;
    let blacklist_count = account_state.blacklist_count;
    let sending_paused = account_state.sending_paused;
    let mut username_drifts = Vec::new();

    if serve_lock_held {
        warnings
            .push("gramcp serve lock is active; skipped live Telegram session check".to_string());
    } else if session_db_exists
        && resolved.config.telegram.api_id.is_some()
        && resolved.config.telegram.api_hash.is_some()
    {
        match GrammersBackend::connect(&resolved.config) {
            Ok(backend) => {
                match backend.get_status().await {
                    Ok(status) if status.connected => {
                        for entry in &whitelisted {
                            if let Some(ref pinned) = entry.pinned_username {
                                match backend
                                    .resolve_peer(&PeerRef::Id(entry.peer_id.clone()))
                                    .await
                                {
                                    Ok(resolved_peer) => {
                                        if let Some(drift) = check_pinned_username_drift(
                                            &entry.peer_id,
                                            pinned,
                                            &resolved_peer,
                                        ) {
                                            username_drifts.push(drift);
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            account = %resolved.id,
                                            peer_id = %entry.peer_id,
                                            error = %err,
                                            "doctor failed to verify pinned @username against Telegram"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        tracing::warn!(
                            account = %resolved.id,
                            "doctor skipped pinned username check: Telegram session not authorized"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            account = %resolved.id,
                            error = %err,
                            "doctor failed to query Telegram status for username drift check"
                        );
                    }
                }
                backend.disconnect();
            }
            Err(err) => {
                tracing::warn!(
                    account = %resolved.id,
                    error = %err,
                    "doctor failed to connect Telegram session for username drift check"
                );
            }
        }
    }

    Ok(AccountDoctorReport {
        account: resolved.id.as_str().to_string(),
        report: DoctorReport {
            config_ok,
            state_db_ok,
            session_db_exists,
            session_db_perms_ok,
            whitelist_count: whitelisted.len(),
            blacklist_count,
            sending_paused,
            username_drifts,
            warnings,
        },
    })
}

/// Executes local config, permission, storage, and optional session/drift diagnostics for one account.
pub async fn run_doctor_for_account(
    config: &Config,
    account: Option<&str>,
) -> Result<AccountDoctorReport, SecurityError> {
    config.validate_for_local_cli()?;
    let config_ok = config.validate().is_ok();
    let mut base_warnings = config.proxy_trust_warnings();
    let serve_lock_held = is_serve_lock_held(&config.state_db_path);

    let (state_db_ok, resolved, account_state) = if config.state_db_path.exists() {
        let state_db_ok = check_unix_db_0600(&config.state_db_path);
        let conn = open_state_db_read_only(&config.state_db_path)?;
        let resolved = resolve_single_account_read_only(config, Some(&conn), account)?;
        let account_state = read_only_account_state(&conn, &resolved.id)?;
        (state_db_ok, resolved, account_state)
    } else {
        base_warnings.push(format!(
            "state database {} does not exist",
            config.state_db_path.display()
        ));
        let resolved = resolve_single_account_read_only(config, None, account)?;
        (false, resolved, ReadOnlyAccountState::default())
    };

    inspect_account_doctor(
        state_db_ok,
        config_ok,
        account_state,
        &resolved,
        serve_lock_held,
        base_warnings,
    )
    .await
}

/// Executes diagnostics across all resolved configured and dynamic accounts using read-only state inspection.
pub async fn run_doctor_all(config: &Config) -> Result<Vec<AccountDoctorReport>, SecurityError> {
    config.validate_for_local_cli()?;
    let config_ok = config.validate().is_ok();
    let mut base_warnings = config.proxy_trust_warnings();
    let serve_lock_held = is_serve_lock_held(&config.state_db_path);

    let (state_db_ok, accounts, states) = if config.state_db_path.exists() {
        let state_db_ok = check_unix_db_0600(&config.state_db_path);
        let conn = open_state_db_read_only(&config.state_db_path)?;
        let resolved = resolve_accounts_read_only(config, Some(&conn))?;
        let mut states = Vec::with_capacity(resolved.accounts.len());
        for acc in &resolved.accounts {
            states.push(read_only_account_state(&conn, &acc.id)?);
        }
        (state_db_ok, resolved.accounts, states)
    } else {
        base_warnings.push(format!(
            "state database {} does not exist",
            config.state_db_path.display()
        ));
        let resolved = resolve_accounts_read_only(config, None)?;
        let count = resolved.accounts.len();
        (
            false,
            resolved.accounts,
            vec![ReadOnlyAccountState::default(); count],
        )
    };

    let mut reports = Vec::with_capacity(accounts.len());
    for (acc, account_state) in accounts.iter().zip(states) {
        reports.push(
            inspect_account_doctor(
                state_db_ok,
                config_ok,
                account_state,
                acc,
                serve_lock_held,
                base_warnings.clone(),
            )
            .await?,
        );
    }
    Ok(reports)
}

/// Executes local config, permission, storage, and optional session/drift diagnostics.
pub async fn run_doctor(config: &Config) -> Result<DoctorReport, SecurityError> {
    Ok(run_doctor_for_account(config, None).await?.report)
}

/// Executes a console `chats` management action against `Storage`.
pub fn run_chats_action(storage: &Storage, action: ChatsAction) -> Result<String, SecurityError> {
    let now_ms = Timestamp::now().as_millisecond();
    match action {
        ChatsAction::List => {
            let wl = storage.list_whitelisted_chats()?;
            let bl = storage.list_blacklisted_entries()?;
            let paused = storage.is_sending_paused()?;
            let mut lines = vec![format!(
                "sending_paused={} whitelisted={} blacklisted={}",
                paused,
                wl.len(),
                bl.len()
            )];
            for item in wl {
                lines.push(format!(
                    "ALLOW {} username={} label={}",
                    item.peer_id,
                    item.pinned_username.as_deref().unwrap_or("-"),
                    item.label.as_deref().unwrap_or("-")
                ));
            }
            for item in bl {
                lines.push(format!(
                    "BLOCK {} label={}",
                    item.peer_id,
                    item.label.as_deref().unwrap_or("-")
                ));
            }
            Ok(lines.join("\n"))
        }
        ChatsAction::Allow {
            peer_id,
            username,
            label,
        } => {
            let cid = CanonicalChatId::parse(&peer_id)?;
            let mut chat = PinnedChat::new(cid.clone());
            if let Some(u) = username {
                chat = chat.with_username(u)?;
            }
            if let Some(l) = label {
                chat = chat.with_label(l);
            }
            storage.add_whitelisted_chat(&chat, now_ms)?;
            storage.record_audit(
                &AuditEvent::new("allow_send_added", "cli_chats")
                    .with_target_peer(cid.as_str())
                    .with_details(json!({
                        "username": chat.pinned_username,
                        "label": chat.label,
                    })),
            )?;
            Ok(format!("pinned send destination {cid}"))
        }
        ChatsAction::Disallow { peer_id } => {
            let cid = CanonicalChatId::parse(&peer_id)?;
            let removed = storage.remove_whitelisted_chat(&cid)?;
            storage.record_audit(
                &AuditEvent::new("allow_send_removed", "cli_chats")
                    .with_target_peer(cid.as_str())
                    .with_details(json!({ "existed": removed })),
            )?;
            Ok(format!(
                "removed send destination {cid} (existed={removed})"
            ))
        }
        ChatsAction::Block { peer_id, label } => {
            let cid = CanonicalChatId::parse(&peer_id)?;
            storage.add_blacklisted_chat(&cid, label.as_deref(), now_ms)?;
            storage.record_audit(
                &AuditEvent::new("block_read_added", "cli_chats")
                    .with_target_peer(cid.as_str())
                    .with_details(json!({ "label": label })),
            )?;
            Ok(format!("blacklisted peer {cid}"))
        }
        ChatsAction::Unblock { peer_id } => {
            let cid = CanonicalChatId::parse(&peer_id)?;
            let removed = storage.remove_blacklisted_chat(&cid)?;
            storage.record_audit(
                &AuditEvent::new("block_read_removed", "cli_chats")
                    .with_target_peer(cid.as_str())
                    .with_details(json!({ "existed": removed })),
            )?;
            Ok(format!("unblocked peer {cid} (existed={removed})"))
        }
        ChatsAction::Pause => {
            storage.set_sending_paused(true)?;
            storage.record_audit(
                &AuditEvent::new("kill_switch_paused", "cli_chats")
                    .with_high_risk(true)
                    .with_details(json!({ "sending_paused": true })),
            )?;
            Ok("sending kill-switch activated (sending_paused=true)".to_string())
        }
        ChatsAction::Resume => {
            storage.set_sending_paused(false)?;
            storage.record_audit(
                &AuditEvent::new("kill_switch_resumed", "cli_chats")
                    .with_high_risk(true)
                    .with_details(json!({ "sending_paused": false })),
            )?;
            Ok("sending kill-switch cleared (sending_paused=false)".to_string())
        }
    }
}

const QR_MAX_POLL_ATTEMPTS: usize = 100;
const QR_MAX_POLL_DURATION: Duration = Duration::from_secs(300);

fn should_render_qr_token(last_token: Option<&[u8]>, current_token: &[u8]) -> bool {
    last_token != Some(current_token)
}

fn build_qr_login_url(token: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token);
    format!("tg://login?token={encoded}")
}

fn maybe_render_qr_prompt(
    last_token: &mut Option<Vec<u8>>,
    token: Vec<u8>,
) -> Result<bool, SecurityError> {
    if !should_render_qr_token(last_token.as_deref(), &token) {
        return Ok(false);
    }
    let url = build_qr_login_url(&token);
    let qr = render_qr_terminal(&url)?;
    eprintln!(
        "\nScan this QR code in Telegram (Settings -> Devices -> Link Desktop Device):\n{qr}"
    );
    *last_token = Some(token);
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QrRpcErrorAction {
    NeedsTwoFactor,
    ResetTokenAndRetry,
    FloodWait(Duration),
    Fail(String),
}

fn classify_qr_rpc_error(err: &InvocationError) -> QrRpcErrorAction {
    if err.is("SESSION_PASSWORD_NEEDED") {
        return QrRpcErrorAction::NeedsTwoFactor;
    }
    if err.is("AUTH_TOKEN_EXPIRED") {
        return QrRpcErrorAction::ResetTokenAndRetry;
    }
    if let InvocationError::Rpc(rpc) = err
        && rpc.name == "FLOOD_WAIT"
    {
        let wait_secs = u64::from(rpc.value.unwrap_or(3)).clamp(1, 30);
        return QrRpcErrorAction::FloodWait(Duration::from_secs(wait_secs));
    }
    QrRpcErrorAction::Fail(err.to_string())
}

enum QrRpcControl {
    Continue,
    CompleteTwoFactor,
}

async fn resolve_qr_rpc_error(
    err: InvocationError,
    last_token: &mut Option<Vec<u8>>,
) -> Result<QrRpcControl, SecurityError> {
    match classify_qr_rpc_error(&err) {
        QrRpcErrorAction::NeedsTwoFactor => Ok(QrRpcControl::CompleteTwoFactor),
        QrRpcErrorAction::ResetTokenAndRetry => {
            *last_token = None;
            Ok(QrRpcControl::Continue)
        }
        QrRpcErrorAction::FloodWait(delay) => {
            tokio::time::sleep(delay).await;
            Ok(QrRpcControl::Continue)
        }
        QrRpcErrorAction::Fail(msg) => Err(SecurityError::new(SecurityReason::UpstreamError, msg)),
    }
}

// Uses direct POSIX termios because distroless container images do not ship `stty`.
#[cfg(unix)]
struct EchoGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl EchoGuard {
    fn suppress_echo() -> Result<Self, SecurityError> {
        let fd = libc::STDIN_FILENO;
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `orig` provides aligned writable storage for `tcgetattr` on `STDIN_FILENO`;
        // the return value is checked before assuming initialization.
        let rc = unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                format!("failed to read terminal attributes for password input: {err}"),
            ));
        }
        // SAFETY: `tcgetattr` succeeded above, so `orig` is completely initialized.
        let orig = unsafe { orig.assume_init() };
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        // SAFETY: `no_echo` is a valid `termios` struct derived from `tcgetattr` for `fd`.
        let set_rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) };
        if set_rc != 0 {
            let err = io::Error::last_os_error();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                format!("failed to disable terminal echo for password input: {err}"),
            ));
        }
        Ok(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.orig` is the initialized `termios` state captured on `self.fd`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
        eprintln!();
    }
}

#[cfg(windows)]
struct EchoGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
    orig: u32,
}

#[cfg(windows)]
impl EchoGuard {
    fn suppress_echo() -> Result<Self, SecurityError> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };

        // SAFETY: `GetStdHandle(STD_INPUT_HANDLE)` has no preconditions and returns either a
        // standard input handle, `NULL`, or `INVALID_HANDLE_VALUE` on failure.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                format!("failed to obtain Windows console input handle for password input: {err}"),
            ));
        }

        let mut orig: u32 = 0;
        // SAFETY: `handle` is a valid non-null handle and `orig` is writable stack storage.
        let got = unsafe { GetConsoleMode(handle, &mut orig) };
        if got == 0 {
            let err = io::Error::last_os_error();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                format!("failed to read Windows console mode for password input: {err}"),
            ));
        }

        // SAFETY: `handle` is a console input handle and `orig & !ENABLE_ECHO_INPUT` clears only the echo bit.
        let set_ok = unsafe { SetConsoleMode(handle, orig & !ENABLE_ECHO_INPUT) };
        if set_ok == 0 {
            let err = io::Error::last_os_error();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                format!("failed to disable Windows console echo for password input: {err}"),
            ));
        }

        Ok(Self { handle, orig })
    }
}

#[cfg(windows)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::SetConsoleMode;

        // SAFETY: `self.handle` and `self.orig` were captured from `GetStdHandle`/`GetConsoleMode`.
        unsafe {
            SetConsoleMode(self.handle, self.orig);
        }
        eprintln!();
    }
}

fn read_line_from_reader<R: BufRead>(reader: &mut R) -> Result<String, SecurityError> {
    let mut line = String::new();
    let bytes = reader
        .read_line(&mut line)
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))?;
    if bytes == 0 {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "unexpected EOF while reading interactive input from stdin",
        ));
    }
    Ok(line)
}

fn read_line_raw(prompt: &str) -> Result<String, SecurityError> {
    eprint!("{prompt}");
    io::stderr()
        .flush()
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))?;
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    read_line_from_reader(&mut locked)
}

fn trim_password_line(raw: &str) -> String {
    raw.trim_end_matches(['\r', '\n']).to_string()
}

fn prompt_line(prompt: &str) -> Result<String, SecurityError> {
    Ok(read_line_raw(prompt)?.trim().to_string())
}

fn prompt_password(prompt: &str) -> Result<String, SecurityError> {
    #[cfg(any(unix, windows))]
    let _echo_guard = if io::stdin().is_terminal() {
        Some(EchoGuard::suppress_echo()?)
    } else {
        None
    };
    Ok(trim_password_line(&read_line_raw(prompt)?))
}

/// Runs interactive Telegram MTProto login on the default account (QR primary with phone/code/2FA fallback).
pub async fn run_login(config: &Config) -> Result<(), SecurityError> {
    run_login_for_account(config, None).await
}

/// Runs interactive Telegram MTProto login for a specific configured account alias (or default when omitted).
pub async fn run_login_for_account(
    config: &Config,
    account: Option<&str>,
) -> Result<(), SecurityError> {
    let resolved = match config.resolve_account(account) {
        Ok(acc) => acc,
        Err(err) => {
            if account.is_some() && config.state_db_path.exists() {
                let storage = Storage::open(&config.state_db_path)?;
                crate::accounts::resolve_account_with_storage(config, &storage, account)?
            } else {
                return Err(err);
            }
        }
    };
    let api_id = resolved.config.telegram.api_id.ok_or_else(|| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!(
                "telegram.api_id is required for login on account '{}'",
                resolved.id
            ),
        )
    })?;
    let api_hash = resolved
        .config
        .telegram
        .api_hash
        .as_deref()
        .ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!(
                    "telegram.api_hash is required for login on account '{}'",
                    resolved.id
                ),
            )
        })?;

    let backend = GrammersBackend::connect(&resolved.config)?;
    let client = backend.client();

    match client.is_authorized().await {
        Ok(true) => {
            let me = match client.get_me().await {
                Ok(me) => me,
                Err(err) => {
                    backend.disconnect();
                    return Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        err.to_string(),
                    ));
                }
            };
            eprintln!(
                "Already signed in on account '{}' as {}",
                resolved.id,
                me.full_name()
            );
            backend.disconnect();
            return Ok(());
        }
        Ok(false) => {}
        Err(err) => {
            backend.disconnect();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                err.to_string(),
            ));
        }
    }

    eprintln!(
        "Signing in Telegram account '{}' (session: {})",
        resolved.id,
        resolved.config.telegram.session_db_path.display()
    );
    let choice = prompt_line("Login method: [1] QR code (default) / [2] Phone + SMS/code: ")?;
    let login_res = if choice == "2" {
        login_with_phone(&backend, api_hash).await
    } else {
        login_with_qr(&backend, api_id, api_hash).await
    };
    if let Err(err) = login_res {
        backend.disconnect();
        return Err(err);
    }

    let me = match client.get_me().await {
        Ok(me) => me,
        Err(err) => {
            backend.disconnect();
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                err.to_string(),
            ));
        }
    };
    eprintln!(
        "Signed in on account '{}' as {}",
        resolved.id,
        me.full_name()
    );
    backend.disconnect();
    Ok(())
}

async fn login_with_qr(
    backend: &GrammersBackend,
    api_id: i32,
    api_hash: &str,
) -> Result<(), SecurityError> {
    let client = backend.client();
    let started = tokio::time::Instant::now();
    let mut attempts = 0usize;
    let mut last_token: Option<Vec<u8>> = None;
    loop {
        if attempts >= QR_MAX_POLL_ATTEMPTS || started.elapsed() >= QR_MAX_POLL_DURATION {
            return Err(SecurityError::new(
                SecurityReason::UpstreamError,
                "QR login timed out before authorization completed",
            ));
        }
        attempts += 1;

        let res = client
            .invoke(&tl::functions::auth::ExportLoginToken {
                api_id,
                api_hash: api_hash.to_string(),
                except_ids: Vec::new(),
            })
            .await;

        match res {
            Ok(tl::enums::auth::LoginToken::Token(tok)) => {
                maybe_render_qr_prompt(&mut last_token, tok.token)?;
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            Ok(tl::enums::auth::LoginToken::MigrateTo(mig)) => {
                backend.migrate_home_dc(mig.dc_id).await?;
                let auth_res = client
                    .invoke_in_dc(
                        mig.dc_id,
                        &tl::functions::auth::ImportLoginToken { token: mig.token },
                    )
                    .await;
                match auth_res {
                    Ok(tl::enums::auth::LoginToken::Success(ok)) => {
                        return backend.cache_qr_authorization(ok.authorization).await;
                    }
                    Ok(tl::enums::auth::LoginToken::Token(tok)) => {
                        maybe_render_qr_prompt(&mut last_token, tok.token)?;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Ok(tl::enums::auth::LoginToken::MigrateTo(_)) => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Err(err) => match resolve_qr_rpc_error(err, &mut last_token).await? {
                        QrRpcControl::CompleteTwoFactor => {
                            complete_2fa_password(client).await?;
                            let _ = backend.refresh_update_state().await;
                            return Ok(());
                        }
                        QrRpcControl::Continue => continue,
                    },
                }
            }
            Ok(tl::enums::auth::LoginToken::Success(ok)) => {
                return backend.cache_qr_authorization(ok.authorization).await;
            }
            Err(err) => match resolve_qr_rpc_error(err, &mut last_token).await? {
                QrRpcControl::CompleteTwoFactor => {
                    complete_2fa_password(client).await?;
                    let _ = backend.refresh_update_state().await;
                    return Ok(());
                }
                QrRpcControl::Continue => continue,
            },
        }
    }
}

async fn login_with_phone(backend: &GrammersBackend, api_hash: &str) -> Result<(), SecurityError> {
    let client = backend.client();
    let phone = prompt_line("Phone number (international format, e.g. +15551234567): ")?;
    let token = client
        .request_login_code(&phone, api_hash)
        .await
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))?;
    let code = prompt_line("Verification code: ")?;
    match client.sign_in(&token, &code).await {
        Ok(_) => {
            let _ = backend.refresh_update_state().await;
            Ok(())
        }
        Err(SignInError::PasswordRequired(pw_token)) => {
            if let Some(hint) = pw_token.hint() {
                eprintln!("2FA password hint: {hint}");
            }
            let password = prompt_password("2FA password: ")?;
            client
                .check_password(pw_token, password.as_bytes())
                .await
                .map_err(|err| {
                    SecurityError::new(SecurityReason::UpstreamError, err.to_string())
                })?;
            let _ = backend.refresh_update_state().await;
            Ok(())
        }
        Err(err) => Err(SecurityError::new(
            SecurityReason::UpstreamError,
            err.to_string(),
        )),
    }
}

async fn complete_2fa_password(client: &grammers_client::Client) -> Result<(), SecurityError> {
    let tl::enums::account::Password::Password(pw_raw) = client
        .invoke(&tl::functions::account::GetPassword {})
        .await
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))?;
    let pw_token = grammers_client::client::PasswordToken::new(pw_raw);
    if let Some(hint) = pw_token.hint() {
        eprintln!("2FA password hint: {hint}");
    }
    let password = prompt_password("2FA password: ")?;
    client
        .check_password(pw_token, password.as_bytes())
        .await
        .map_err(|err| SecurityError::new(SecurityReason::UpstreamError, err.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn doctor_verifies_config_and_storage_permissions() {
        let dir = tempdir().unwrap();
        let cfg = Config {
            state_db_path: dir.path().join("state/state.db"),
            telegram: crate::config::TelegramConfig {
                session_db_path: dir.path().join("state/session.db"),
                ..Default::default()
            },
            ..Config::default()
        };
        drop(Storage::open(&cfg.state_db_path).unwrap());

        let report = run_doctor(&cfg).await.unwrap();
        assert!(report.config_ok);
        assert!(report.state_db_ok);
        assert!(!report.session_db_exists);
        assert!(report.username_drifts.is_empty());
    }

    #[test]
    fn chats_action_manages_whitelist_blacklist_and_kill_switch() {
        let storage = Storage::open_in_memory().unwrap();
        let allow_msg = run_chats_action(
            &storage,
            ChatsAction::Allow {
                peer_id: "12345".to_string(),
                username: Some("@alice".to_string()),
                label: Some("Alice".to_string()),
            },
        )
        .unwrap();
        assert!(allow_msg.contains("12345"));
        assert_eq!(storage.list_whitelisted_chats().unwrap().len(), 1);

        run_chats_action(
            &storage,
            ChatsAction::Block {
                peer_id: "-100999".to_string(),
                label: Some("Spam".to_string()),
            },
        )
        .unwrap();
        assert_eq!(storage.list_blacklisted_chats().unwrap().len(), 1);

        run_chats_action(&storage, ChatsAction::Pause).unwrap();
        assert!(storage.is_sending_paused().unwrap());
        run_chats_action(&storage, ChatsAction::Resume).unwrap();
        assert!(!storage.is_sending_paused().unwrap());

        run_chats_action(
            &storage,
            ChatsAction::Disallow {
                peer_id: "12345".to_string(),
            },
        )
        .unwrap();
        run_chats_action(
            &storage,
            ChatsAction::Unblock {
                peer_id: "-100999".to_string(),
            },
        )
        .unwrap();
        assert!(storage.list_whitelisted_chats().unwrap().is_empty());
        assert!(storage.list_blacklisted_chats().unwrap().is_empty());
    }

    #[test]
    fn qr_terminal_renders_non_empty_grid() {
        let rendered = render_qr_terminal("tg://login?token=example").unwrap();
        assert!(!rendered.trim().is_empty());
        assert!(rendered.lines().count() > 5);
    }

    #[tokio::test]
    async fn doctor_all_and_for_account_check_isolated_sessions_and_scoped_storage() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let personal_session = state_dir.join("session_personal.db");
        std::fs::write(&personal_session, b"").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&personal_session, std::fs::Permissions::from_mode(0o600))
            .unwrap();

        let custom_work_session = state_dir.join("custom_work.db");
        #[cfg(unix)]
        {
            std::fs::write(&custom_work_session, b"").unwrap();
            std::fs::set_permissions(&custom_work_session, std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }

        let mut cfg = Config::from_toml_str(&format!(
            r#"
            default_account = "personal"

            [accounts.personal]
            label = "Personal"

            [accounts.work]
            label = "Work"
            session_db_path = "{}"
            "#,
            custom_work_session.to_string_lossy().replace('\\', "\\\\")
        ))
        .unwrap();
        cfg.state_db_path = state_dir.join("state.db");
        cfg.telegram.session_db_path = state_dir.join("session.db");

        let storage = Storage::open(&cfg.state_db_path).unwrap();
        let personal_id = crate::types::AccountId::parse("personal").unwrap();
        let work_id = crate::types::AccountId::parse("work").unwrap();

        let personal_storage = storage.for_account(personal_id);
        run_chats_action(
            &personal_storage,
            ChatsAction::Allow {
                peer_id: "111".to_string(),
                username: Some("@alice".to_string()),
                label: Some("Alice".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &personal_storage,
            ChatsAction::Allow {
                peer_id: "222".to_string(),
                username: None,
                label: Some("Bob".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &personal_storage,
            ChatsAction::Block {
                peer_id: "-100555".to_string(),
                label: Some("Noise".to_string()),
            },
        )
        .unwrap();
        run_chats_action(&personal_storage, ChatsAction::Pause).unwrap();

        let work_storage = storage.for_account(work_id);
        run_chats_action(
            &work_storage,
            ChatsAction::Allow {
                peer_id: "333".to_string(),
                username: Some("@team".to_string()),
                label: Some("Team".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &work_storage,
            ChatsAction::Block {
                peer_id: "-100777".to_string(),
                label: None,
            },
        )
        .unwrap();
        run_chats_action(
            &work_storage,
            ChatsAction::Block {
                peer_id: "-100888".to_string(),
                label: None,
            },
        )
        .unwrap();

        let reports = run_doctor_all(&cfg).await.unwrap();
        assert_eq!(reports.len(), 2);

        assert_eq!(reports[0].account, "personal");
        assert!(reports[0].report.config_ok);
        assert!(reports[0].report.state_db_ok);
        assert!(reports[0].report.session_db_exists);
        assert!(reports[0].report.session_db_perms_ok);
        assert_eq!(reports[0].report.whitelist_count, 2);
        assert_eq!(reports[0].report.blacklist_count, 1);
        assert!(reports[0].report.sending_paused);

        assert_eq!(reports[1].account, "work");
        assert!(reports[1].report.config_ok);
        assert!(reports[1].report.state_db_ok);
        assert_eq!(reports[1].report.whitelist_count, 1);
        assert_eq!(reports[1].report.blacklist_count, 2);
        assert!(!reports[1].report.sending_paused);
        #[cfg(unix)]
        {
            assert!(reports[1].report.session_db_exists);
            assert!(!reports[1].report.session_db_perms_ok);
        }

        let single_work = run_doctor_for_account(&cfg, Some("work")).await.unwrap();
        assert_eq!(single_work, reports[1]);

        let default_report = run_doctor(&cfg).await.unwrap();
        assert_eq!(default_report, reports[0].report);

        let unknown_err = run_doctor_for_account(&cfg, Some("ghost"))
            .await
            .unwrap_err();
        assert_eq!(unknown_err.reason, SecurityReason::InvalidInput);
    }

    #[tokio::test]
    async fn login_for_account_rejects_unknown_alias_and_missing_credentials() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "personal"

            [accounts.personal]
            label = "Personal"

            [accounts.work]
            label = "Work"
            "#,
        )
        .unwrap();

        let unknown_err = run_login_for_account(&cfg, Some("unknown"))
            .await
            .unwrap_err();
        assert_eq!(unknown_err.reason, SecurityReason::InvalidInput);

        let creds_err = run_login_for_account(&cfg, Some("work")).await.unwrap_err();
        assert_eq!(creds_err.reason, SecurityReason::InvalidInput);
        assert!(creds_err.message.contains("work"));
    }

    #[test]
    fn qr_token_renders_only_when_token_changes() {
        assert!(should_render_qr_token(None, b"tok-1"));
        assert!(!should_render_qr_token(Some(b"tok-1"), b"tok-1"));
        assert!(should_render_qr_token(Some(b"tok-1"), b"tok-2"));
        assert_eq!(QR_MAX_POLL_ATTEMPTS, 100);
        assert_eq!(QR_MAX_POLL_DURATION, Duration::from_secs(300));
    }

    #[test]
    fn qr_login_url_and_prompt_state_update_when_token_changes() {
        let mut last_token: Option<Vec<u8>> = None;
        assert_eq!(build_qr_login_url(b"\x01\x02\x03"), "tg://login?token=AQID");
        assert!(maybe_render_qr_prompt(&mut last_token, b"tok-a".to_vec()).unwrap());
        assert_eq!(last_token.as_deref(), Some(b"tok-a".as_slice()));
        assert!(!maybe_render_qr_prompt(&mut last_token, b"tok-a".to_vec()).unwrap());
        assert!(maybe_render_qr_prompt(&mut last_token, b"tok-b".to_vec()).unwrap());
        assert_eq!(last_token.as_deref(), Some(b"tok-b".as_slice()));
    }

    #[test]
    fn classify_qr_rpc_error_handles_2fa_expired_flood_wait_and_fatal() {
        let two_fa = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 401,
            name: "SESSION_PASSWORD_NEEDED".to_string(),
            value: None,
            caused_by: None,
        });
        assert_eq!(
            classify_qr_rpc_error(&two_fa),
            QrRpcErrorAction::NeedsTwoFactor
        );

        let expired = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 400,
            name: "AUTH_TOKEN_EXPIRED".to_string(),
            value: None,
            caused_by: None,
        });
        assert_eq!(
            classify_qr_rpc_error(&expired),
            QrRpcErrorAction::ResetTokenAndRetry
        );

        let flood_default = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 420,
            name: "FLOOD_WAIT".to_string(),
            value: None,
            caused_by: None,
        });
        assert_eq!(
            classify_qr_rpc_error(&flood_default),
            QrRpcErrorAction::FloodWait(Duration::from_secs(3))
        );

        let flood_zero = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 420,
            name: "FLOOD_WAIT".to_string(),
            value: Some(0),
            caused_by: None,
        });
        assert_eq!(
            classify_qr_rpc_error(&flood_zero),
            QrRpcErrorAction::FloodWait(Duration::from_secs(1))
        );

        let flood_capped = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 420,
            name: "FLOOD_WAIT".to_string(),
            value: Some(120),
            caused_by: None,
        });
        assert_eq!(
            classify_qr_rpc_error(&flood_capped),
            QrRpcErrorAction::FloodWait(Duration::from_secs(30))
        );

        let fatal = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 400,
            name: "API_ID_INVALID".to_string(),
            value: None,
            caused_by: None,
        });
        assert!(matches!(
            classify_qr_rpc_error(&fatal),
            QrRpcErrorAction::Fail(_)
        ));
    }

    #[tokio::test]
    async fn resolve_qr_rpc_error_clears_last_token_on_expired() {
        let mut last_token = Some(b"stale-token".to_vec());
        let expired = InvocationError::Rpc(grammers_mtsender::RpcError {
            code: 400,
            name: "AUTH_TOKEN_EXPIRED".to_string(),
            value: None,
            caused_by: None,
        });
        let ctrl = resolve_qr_rpc_error(expired, &mut last_token)
            .await
            .unwrap();
        assert!(matches!(ctrl, QrRpcControl::Continue));
        assert!(last_token.is_none());
    }

    #[test]
    fn trim_password_line_preserves_leading_and_trailing_spaces() {
        assert_eq!(trim_password_line(" pass word \r\n"), " pass word ");
        assert_eq!(trim_password_line("secret\t \n"), "secret\t ");
        assert_eq!(trim_password_line("plain"), "plain");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_detects_loose_state_db_permissions_before_storage_open_repairs_them() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let state_db = state_dir.join("state.db");
        drop(Storage::open(&state_db).unwrap());
        std::fs::set_permissions(&state_db, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cfg = Config {
            state_db_path: state_db.clone(),
            telegram: crate::config::TelegramConfig {
                session_db_path: state_dir.join("session.db"),
                ..Default::default()
            },
            ..Config::default()
        };

        let report = run_doctor(&cfg).await.unwrap();
        assert!(!report.state_db_ok);
        // Read-only doctor must NOT mutate loose permissions; Storage::open repairs them.
        let still_loose = run_doctor(&cfg).await.unwrap();
        assert!(!still_loose.state_db_ok);
        drop(Storage::open(&state_db).unwrap());
        let repaired = run_doctor(&cfg).await.unwrap();
        assert!(repaired.state_db_ok);
    }

    #[tokio::test]
    async fn doctor_and_login_resolve_dynamic_accounts_without_creating_stray_state_db() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let state_db = state_dir.join("state.db");
        let cfg = Config {
            state_db_path: state_db.clone(),
            telegram: crate::config::TelegramConfig {
                session_db_path: state_dir.join("session.db"),
                ..Default::default()
            },
            ..Config::default()
        };

        // Missing state.db: login for unknown alias fails closed and must NOT create state.db.
        let no_db_err = run_login_for_account(&cfg, Some("dyn_alias"))
            .await
            .unwrap_err();
        assert_eq!(no_db_err.reason, SecurityReason::InvalidInput);
        assert!(no_db_err.message.contains("unknown account alias"));
        assert!(
            !state_db.exists(),
            "run_login_for_account must not create state.db when absent"
        );

        // Seed dynamic account and its scoped whitelist/blacklist + session file.
        let storage = Storage::open(&state_db).unwrap();
        let dyn_id = crate::types::AccountId::parse("dyn_alias").unwrap();
        storage
            .upsert_dynamic_account(&dyn_id, "Dynamic Alias", 100)
            .unwrap();
        let dyn_storage = storage.for_account(dyn_id);
        run_chats_action(
            &dyn_storage,
            ChatsAction::Allow {
                peer_id: "555".to_string(),
                username: Some("@dynpeer".to_string()),
                label: Some("DynPeer".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &dyn_storage,
            ChatsAction::Block {
                peer_id: "-100999".to_string(),
                label: Some("Blocked".to_string()),
            },
        )
        .unwrap();
        drop(storage);

        let dyn_session = state_dir.join("session_dyn_alias.db");
        std::fs::write(&dyn_session, b"").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&dyn_session, std::fs::Permissions::from_mode(0o644)).unwrap();

        // run_doctor_all includes default + dyn_alias and checks session_dyn_alias.db permissions + scoped lists.
        let reports = run_doctor_all(&cfg).await.unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].account, "default");
        assert_eq!(reports[1].account, "dyn_alias");
        assert_eq!(reports[1].report.whitelist_count, 1);
        assert_eq!(reports[1].report.blacklist_count, 1);
        assert!(reports[1].report.session_db_exists);
        #[cfg(unix)]
        assert!(!reports[1].report.session_db_perms_ok);

        // Fix permissions and verify run_doctor_for_account succeeds cleanly for dyn_alias.
        #[cfg(unix)]
        std::fs::set_permissions(&dyn_session, std::fs::Permissions::from_mode(0o600)).unwrap();
        let single_dyn = run_doctor_for_account(&cfg, Some("dyn_alias"))
            .await
            .unwrap();
        assert_eq!(single_dyn.account, "dyn_alias");
        assert!(single_dyn.report.config_ok);
        assert!(single_dyn.report.state_db_ok);
        assert!(single_dyn.report.session_db_exists);
        assert!(single_dyn.report.session_db_perms_ok);
        assert_eq!(single_dyn.report.whitelist_count, 1);
        assert_eq!(single_dyn.report.blacklist_count, 1);

        // run_login_for_account resolves dyn_alias from state.db and fails on missing api_id for dyn_alias.
        let creds_err = run_login_for_account(&cfg, Some("dyn_alias"))
            .await
            .unwrap_err();
        assert_eq!(creds_err.reason, SecurityReason::InvalidInput);
        assert!(
            creds_err.message.contains("api_id") && creds_err.message.contains("dyn_alias"),
            "unexpected error message: {}",
            creds_err.message
        );
    }

    #[test]
    fn chats_action_records_audit_events_for_all_mutating_verbs() {
        let storage = Storage::open_in_memory().unwrap();

        run_chats_action(&storage, ChatsAction::List).unwrap();
        assert!(
            storage.list_audit_events(20).unwrap().is_empty(),
            "read-only `chats list` must not record audit events"
        );

        run_chats_action(
            &storage,
            ChatsAction::Allow {
                peer_id: "12345".to_string(),
                username: Some("@Alice".to_string()),
                label: Some("Alice".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &storage,
            ChatsAction::Disallow {
                peer_id: "12345".to_string(),
            },
        )
        .unwrap();
        run_chats_action(
            &storage,
            ChatsAction::Disallow {
                peer_id: "99999".to_string(),
            },
        )
        .unwrap();
        run_chats_action(
            &storage,
            ChatsAction::Block {
                peer_id: "-100555".to_string(),
                label: Some("Spam".to_string()),
            },
        )
        .unwrap();
        run_chats_action(
            &storage,
            ChatsAction::Unblock {
                peer_id: "-100555".to_string(),
            },
        )
        .unwrap();
        run_chats_action(&storage, ChatsAction::Pause).unwrap();
        run_chats_action(&storage, ChatsAction::Resume).unwrap();

        let records = storage.list_audit_events(20).unwrap();
        assert_eq!(records.len(), 7);
        // `list_audit_events` returns newest first.
        let ordered: Vec<_> = records.into_iter().rev().collect();

        assert_eq!(ordered[0].event.tool_name, "cli_chats");
        assert_eq!(ordered[0].event.event_type, "allow_send_added");
        assert_eq!(ordered[0].event.target_peer.as_deref(), Some("12345"));
        assert!(!ordered[0].event.high_risk);
        assert_eq!(
            ordered[0].event.details,
            serde_json::json!({ "username": "alice", "label": "Alice" })
        );

        assert_eq!(ordered[1].event.tool_name, "cli_chats");
        assert_eq!(ordered[1].event.event_type, "allow_send_removed");
        assert_eq!(ordered[1].event.target_peer.as_deref(), Some("12345"));
        assert_eq!(
            ordered[1].event.details,
            serde_json::json!({ "existed": true })
        );

        assert_eq!(ordered[2].event.event_type, "allow_send_removed");
        assert_eq!(ordered[2].event.target_peer.as_deref(), Some("99999"));
        assert_eq!(
            ordered[2].event.details,
            serde_json::json!({ "existed": false })
        );

        assert_eq!(ordered[3].event.tool_name, "cli_chats");
        assert_eq!(ordered[3].event.event_type, "block_read_added");
        assert_eq!(ordered[3].event.target_peer.as_deref(), Some("-100555"));
        assert!(!ordered[3].event.high_risk);
        assert_eq!(
            ordered[3].event.details,
            serde_json::json!({ "label": "Spam" })
        );

        assert_eq!(ordered[4].event.tool_name, "cli_chats");
        assert_eq!(ordered[4].event.event_type, "block_read_removed");
        assert_eq!(ordered[4].event.target_peer.as_deref(), Some("-100555"));
        assert_eq!(
            ordered[4].event.details,
            serde_json::json!({ "existed": true })
        );

        assert_eq!(ordered[5].event.tool_name, "cli_chats");
        assert_eq!(ordered[5].event.event_type, "kill_switch_paused");
        assert_eq!(ordered[5].event.target_peer, None);
        assert!(ordered[5].event.high_risk);
        assert_eq!(
            ordered[5].event.details,
            serde_json::json!({ "sending_paused": true })
        );

        assert_eq!(ordered[6].event.tool_name, "cli_chats");
        assert_eq!(ordered[6].event.event_type, "kill_switch_resumed");
        assert_eq!(ordered[6].event.target_peer, None);
        assert!(ordered[6].event.high_risk);
        assert_eq!(
            ordered[6].event.details,
            serde_json::json!({ "sending_paused": false })
        );
    }

    #[tokio::test]
    async fn doctor_missing_state_db_does_not_create_db_and_resolves_static_accounts() {
        let dir = tempdir().unwrap();
        let state_db = dir.path().join("missing_state/state.db");
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.personal]
            label = "Personal"

            [accounts.work]
            label = "Work"
            "#,
        )
        .unwrap();
        cfg.state_db_path = state_db.clone();
        cfg.telegram.session_db_path = dir.path().join("missing_state/session.db");

        let reports = run_doctor_all(&cfg).await.unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].account, "personal");
        assert_eq!(reports[1].account, "work");
        for item in &reports {
            assert!(!item.report.state_db_ok);
            assert!(
                item.report
                    .warnings
                    .iter()
                    .any(|w| w.contains("does not exist"))
            );
            assert_eq!(item.report.whitelist_count, 0);
            assert_eq!(item.report.blacklist_count, 0);
        }
        assert!(
            !state_db.exists(),
            "doctor must not create state.db when absent"
        );
        assert!(
            !state_db.parent().unwrap().exists(),
            "doctor must not create missing state directory"
        );

        let single = run_doctor_for_account(&cfg, Some("work")).await.unwrap();
        assert_eq!(single.account, "work");
        assert!(!single.report.state_db_ok);
        assert!(!state_db.exists());
    }

    #[tokio::test]
    async fn doctor_skips_live_session_connect_when_serve_lock_is_held() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let state_db = state_dir.join("state.db");
        let session_db = state_dir.join("session.db");
        drop(Storage::open(&state_db).unwrap());
        std::fs::write(&session_db, b"session-marker").unwrap();

        let cfg = Config {
            state_db_path: state_db.clone(),
            telegram: crate::config::TelegramConfig {
                api_id: Some(12345),
                api_hash: Some("test_api_hash".to_string()),
                session_db_path: session_db.clone(),
            },
            ..Config::default()
        };

        let lock_file = acquire_serve_lock(&state_db).unwrap();
        assert!(is_serve_lock_held(&state_db));
        let second_lock_err = acquire_serve_lock(&state_db).unwrap_err();
        assert_eq!(second_lock_err.reason, SecurityReason::StorageError);
        assert!(second_lock_err.message.contains("already running"));

        let report = run_doctor(&cfg).await.unwrap();
        assert!(report.session_db_exists);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("serve lock is active")),
            "expected serve lock warning, got {:?}",
            report.warnings
        );
        // Ensure doctor neither modified session.db nor created WAL/SHM sidecars.
        assert_eq!(std::fs::read(&session_db).unwrap(), b"session-marker");
        assert!(!state_dir.join("session.db-wal").exists());
        assert!(!state_dir.join("session.db-shm").exists());

        drop(lock_file);
        assert!(!is_serve_lock_held(&state_db));
    }

    #[test]
    fn pinned_username_drift_check_matches_secondary_collectible_usernames() {
        let peer_id = CanonicalChatId::parse("1001").unwrap();
        let peer = ResolvedPeer {
            chat_id: peer_id.clone(),
            kind: crate::types::PeerKind::User,
            username: Some("primary_handle".to_string()),
            active_usernames: vec![
                "primary_handle".to_string(),
                "fragment_collectible".to_string(),
            ],
            title: "Alice".to_string(),
        };

        assert!(peer.matches_username("primary_handle"));
        assert!(peer.matches_username("@PRIMARY_HANDLE"));
        assert!(peer.matches_username("fragment_collectible"));
        assert!(peer.matches_username("@Fragment_Collectible"));
        assert!(!peer.matches_username(""));
        assert!(!peer.matches_username("@other_handle"));

        assert_eq!(
            check_pinned_username_drift(&peer_id, "fragment_collectible", &peer),
            None
        );
        assert_eq!(
            check_pinned_username_drift(&peer_id, "stale_handle", &peer).as_deref(),
            Some("peer 1001 pinned to @stale_handle, live @primary_handle")
        );
    }

    #[test]
    fn read_line_from_reader_returns_error_on_eof() {
        let mut eof = std::io::Cursor::new(b"" as &[u8]);
        let err = read_line_from_reader(&mut eof).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
        assert!(err.message.to_lowercase().contains("eof"));

        let mut ok_input = std::io::Cursor::new(b"hello\n" as &[u8]);
        assert_eq!(read_line_from_reader(&mut ok_input).unwrap(), "hello\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_detects_loose_parent_directory_permissions() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let state_db = state_dir.join("state.db");
        drop(Storage::open(&state_db).unwrap());
        let session_db = state_dir.join("session.db");
        std::fs::write(&session_db, b"").unwrap();
        std::fs::set_permissions(&session_db, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cfg = Config {
            state_db_path: state_db.clone(),
            telegram: crate::config::TelegramConfig {
                session_db_path: session_db.clone(),
                ..Default::default()
            },
            ..Config::default()
        };

        let clean = run_doctor(&cfg).await.unwrap();
        assert!(clean.state_db_ok);
        assert!(clean.session_db_perms_ok);

        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let loose_dir = run_doctor(&cfg).await.unwrap();
        assert!(!loose_dir.state_db_ok);
        assert!(!loose_dir.session_db_perms_ok);
    }
}
