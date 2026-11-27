use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use grammers_client::client::PasswordToken;
use grammers_client::{Client, SignInError};
use grammers_mtsender::{InvocationError, SenderPool, SenderPoolFatHandle};
use grammers_session::Session as _;
use grammers_session::types::{PeerAuth, PeerInfo, UpdateState, UpdatesState};
use grammers_tl_types as tl;
use jiff::Timestamp;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::backend::grammers::RusqliteSession;
use crate::config::Config;
use crate::types::{AccountId, CanonicalChatId, PeerKind, SecurityError, SecurityReason};

/// Maximum concurrent active QR login sessions permitted by the WebUI.
pub const MAX_CONCURRENT_QR_SESSIONS: usize = 5;

/// Maximum byte length accepted for Telegram 2FA passwords submitted via WebUI.
pub const MAX_2FA_PASSWORD_BYTES: usize = 1024;

/// Lifetime of an uncompleted QR login session (5 minutes).
pub const QR_SESSION_TTL: Duration = Duration::from_secs(300);

const INITIAL_QR_WAIT: Duration = Duration::from_secs(8);
const QR_POLL_INTERVAL: Duration = Duration::from_secs(2);
const QR_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RETAINED_TERMINAL_SESSIONS: usize = 32;

/// Lifecycle phase of a WebUI Telegram QR (+2FA) login session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrLoginPhase {
    PendingQr,
    #[serde(rename = "needs_2fa")]
    Needs2fa,
    Authorized,
    Expired,
    Cancelled,
    Error,
}

impl QrLoginPhase {
    /// Returns true once the login session has reached a final non-retryable state.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Authorized | Self::Expired | Self::Cancelled | Self::Error
        )
    }
}

/// Non-sensitive Telegram identity metadata captured after QR/2FA login succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrUserInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Sanitized client-facing status snapshot of a QR login session.
///
/// Never carries `api_hash`, raw `tg://login` token bytes, or 2FA passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrLoginSnapshot {
    pub login_id: String,
    pub alias: AccountId,
    pub display_name: String,
    pub phase: QrLoginPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr_svg_data_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<QrUserInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activated: Option<bool>,
}

/// Encodes `payload` into a deterministic SVG QR code data URI compatible with `img-src 'self' data:`.
pub fn render_qr_svg_data_uri(payload: &str) -> Result<String, SecurityError> {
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
    let w = code.width();
    let quiet = 4usize;
    let total = w + quiet * 2;
    let mut path = String::with_capacity(w * w * 6);
    for y in 0..w {
        for x in 0..w {
            if code[(x, y)] == qrcode::Color::Dark {
                let _ = write!(path, "M{},{}h1v1h-1z", x + quiet, y + quiet);
            }
        }
    }
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges"><rect width="{total}" height="{total}" fill="#ffffff"/><path d="{path}" fill="#111111"/></svg>"##
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(svg.as_bytes());
    Ok(format!("data:image/svg+xml;base64,{b64}"))
}

/// Abstraction over Telegram QR (+2FA) login flows for live MTProto and deterministic tests.
#[async_trait]
pub trait QrLoginProvider: Send + Sync {
    async fn start_qr_login(
        &self,
        alias: AccountId,
        display_name: String,
        account_cfg: Config,
    ) -> Result<QrLoginSnapshot, SecurityError>;

    async fn poll_qr_login(&self, login_id: &str)
    -> Result<Option<QrLoginSnapshot>, SecurityError>;

    async fn submit_2fa_password(
        &self,
        login_id: &str,
        password: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError>;

    async fn cancel_qr_login(
        &self,
        login_id: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError>;

    async fn cancel_for_alias(&self, _alias: &AccountId) {}

    async fn commit_authorized_session(&self, _login_id: &str) -> Result<(), SecurityError> {
        Ok(())
    }

    async fn is_activated(&self, login_id: &str) -> bool;

    async fn is_authorized(&self, _login_id: &str) -> bool {
        true
    }

    async fn mark_activated(&self, login_id: &str);
}

struct TwoFaSubmission {
    password: Zeroizing<String>,
    reply_tx: oneshot::Sender<QrLoginSnapshot>,
}

struct LiveSessionEntry {
    snapshot: Mutex<QrLoginSnapshot>,
    staging_db_path: PathBuf,
    target_session_db_path: PathBuf,
    keep_staging: Arc<AtomicBool>,
    committed: AtomicBool,
    expires_at: Instant,
    finished_at: Mutex<Option<Instant>>,
    activated: AtomicBool,
    cancel_tx: Mutex<Option<oneshot::Sender<()>>>,
    two_fa_tx: mpsc::Sender<TwoFaSubmission>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for LiveSessionEntry {
    fn drop(&mut self) {
        if !*self.committed.get_mut() {
            remove_session_files_best_effort(&self.staging_db_path);
        }
    }
}

impl LiveSessionEntry {
    fn snapshot_clone(&self) -> QrLoginSnapshot {
        let mut snap = self
            .snapshot
            .lock()
            .expect("qr snapshot lock poisoned")
            .clone();
        if self.activated.load(Ordering::SeqCst) {
            snap.activated = Some(true);
        }
        snap
    }

    fn set_snapshot(&self, next: QrLoginSnapshot) {
        let is_term = next.phase.is_terminal();
        *self.snapshot.lock().expect("qr snapshot lock poisoned") = next;
        if is_term {
            let mut finished = self.finished_at.lock().expect("qr finished lock poisoned");
            if finished.is_none() {
                *finished = Some(Instant::now());
            }
        }
    }

    fn cancel_local(&self) {
        self.cancel_inner(false);
    }

    fn cancel_for_deletion(&self) {
        self.cancel_inner(true);
    }

    fn cancel_inner(&self, include_unactivated_authorized: bool) {
        let current = self.snapshot_clone();
        let should_cancel = !current.phase.is_terminal()
            || (include_unactivated_authorized
                && current.phase == QrLoginPhase::Authorized
                && !self.activated.load(Ordering::SeqCst));
        if should_cancel {
            let mut next = current;
            next.phase = QrLoginPhase::Cancelled;
            next.qr_svg_data_uri = None;
            next.hint = None;
            next.error = None;
            next.user = None;
            self.set_snapshot(next);
            self.keep_staging.store(false, Ordering::Release);
            if !self.committed.load(Ordering::Acquire) {
                remove_session_files_best_effort(&self.staging_db_path);
            }
        }
        if let Some(tx) = self
            .cancel_tx
            .lock()
            .expect("qr cancel_tx lock poisoned")
            .take()
        {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.lock().expect("qr task lock poisoned").take() {
            handle.abort();
        }
    }

    fn expire_if_needed(&self, now: Instant) -> bool {
        let current = self.snapshot_clone();
        if !current.phase.is_terminal() && now >= self.expires_at {
            let mut next = current;
            next.phase = QrLoginPhase::Expired;
            next.qr_svg_data_uri = None;
            next.hint = None;
            next.error = Some("QR login session expired".to_string());
            self.set_snapshot(next);
            if let Some(tx) = self
                .cancel_tx
                .lock()
                .expect("qr cancel_tx lock poisoned")
                .take()
            {
                let _ = tx.send(());
            }
            if let Some(handle) = self.task.lock().expect("qr task lock poisoned").take() {
                handle.abort();
            }
            return true;
        }
        false
    }
}

/// Live Telegram MTProto QR (+SRP 2FA) login provider backed by `grammers-client`.
pub struct LiveQrLoginProvider {
    sessions: Arc<Mutex<HashMap<String, Arc<LiveSessionEntry>>>>,
    max_sessions: usize,
    ttl: Duration,
}

impl Default for LiveQrLoginProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveQrLoginProvider {
    /// Creates a `LiveQrLoginProvider` bounded to `MAX_CONCURRENT_QR_SESSIONS` and `QR_SESSION_TTL`.
    pub fn new() -> Self {
        Self::with_limits(MAX_CONCURRENT_QR_SESSIONS, QR_SESSION_TTL)
    }

    /// Creates a `LiveQrLoginProvider` with custom concurrency and TTL limits.
    pub fn with_limits(max_sessions: usize, ttl: Duration) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            max_sessions: max_sessions.max(1),
            ttl,
        }
    }

    fn sweep_sessions_locked(
        &self,
        map: &mut HashMap<String, Arc<LiveSessionEntry>>,
        now: Instant,
    ) {
        let mut stale_ids = Vec::new();
        for (id, entry) in map.iter() {
            entry.expire_if_needed(now);
            let snap = entry.snapshot_clone();
            if snap.phase.is_terminal()
                && let Some(finished_at) = *entry.finished_at.lock().expect("qr finished lock")
                && now.duration_since(finished_at) >= self.ttl
            {
                stale_ids.push(id.clone());
            }
        }
        for id in stale_ids {
            map.remove(&id);
        }

        let terminal_count = map
            .values()
            .filter(|e| e.snapshot_clone().phase.is_terminal())
            .count();
        if terminal_count > MAX_RETAINED_TERMINAL_SESSIONS {
            let mut terminal: Vec<(String, Instant)> = map
                .iter()
                .filter_map(|(id, e)| {
                    let is_term = e.snapshot_clone().phase.is_terminal();
                    let finished = *e.finished_at.lock().expect("qr finished lock");
                    (is_term).then_some((id.clone(), finished.unwrap_or(now)))
                })
                .collect();
            terminal.sort_by_key(|(_, ts)| *ts);
            let drop_count = terminal
                .len()
                .saturating_sub(MAX_RETAINED_TERMINAL_SESSIONS);
            for (id, _) in terminal.into_iter().take(drop_count) {
                map.remove(&id);
            }
        }
    }
}

#[async_trait]
impl QrLoginProvider for LiveQrLoginProvider {
    async fn start_qr_login(
        &self,
        alias: AccountId,
        display_name: String,
        account_cfg: Config,
    ) -> Result<QrLoginSnapshot, SecurityError> {
        let api_id = account_cfg.telegram.api_id.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_id is required for QR login",
            )
        })?;
        let api_hash = Zeroizing::new(
            account_cfg
                .telegram
                .api_hash
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| {
                    SecurityError::new(
                        SecurityReason::InvalidInput,
                        "telegram.api_hash is required for QR login",
                    )
                })?
                .to_string(),
        );

        if api_id <= 0 {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "telegram.api_id must be positive",
            ));
        }

        let now = Instant::now();
        let expires_at = now + self.ttl;
        let expires_at_ms = Timestamp::now().as_millisecond()
            + i64::try_from(self.ttl.as_millis()).unwrap_or(300_000);
        let login_id = format!("qr_{}", Uuid::new_v4().simple());
        let target_session_db_path = account_cfg.telegram.session_db_path.clone();
        let staging_parent = target_session_db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("data"));
        let staging_db_path = staging_parent.join(format!(".{login_id}.db"));

        let initial_snapshot = QrLoginSnapshot {
            login_id: login_id.clone(),
            alias: alias.clone(),
            display_name,
            phase: QrLoginPhase::PendingQr,
            qr_svg_data_uri: None,
            expires_at_ms: Some(expires_at_ms),
            hint: None,
            error: None,
            user: None,
            activated: None,
        };

        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (two_fa_tx, two_fa_rx) = mpsc::channel(4);
        let (ready_tx, ready_rx) = oneshot::channel();
        let keep_staging = Arc::new(AtomicBool::new(false));

        let entry = Arc::new(LiveSessionEntry {
            snapshot: Mutex::new(initial_snapshot),
            staging_db_path: staging_db_path.clone(),
            target_session_db_path,
            keep_staging,
            committed: AtomicBool::new(false),
            expires_at,
            finished_at: Mutex::new(None),
            activated: AtomicBool::new(false),
            cancel_tx: Mutex::new(Some(cancel_tx)),
            two_fa_tx,
            task: Mutex::new(None),
        });

        // Enforce concurrency limits BEFORE creating any session database files on disk.
        {
            let mut map = self.sessions.lock().expect("qr sessions lock poisoned");
            self.sweep_sessions_locked(&mut map, now);

            let active_other_aliases = map
                .values()
                .filter(|existing| {
                    let snap = existing.snapshot_clone();
                    !snap.phase.is_terminal() && snap.alias != alias
                })
                .count();
            if active_other_aliases >= self.max_sessions {
                return Err(SecurityError::new(
                    SecurityReason::RateLimitExceeded,
                    format!(
                        "maximum concurrent QR login sessions ({}) reached; cancel or wait for an active session to finish",
                        self.max_sessions
                    ),
                ));
            }

            let superseded: Vec<Arc<LiveSessionEntry>> = map
                .values()
                .filter(|existing| {
                    let snap = existing.snapshot_clone();
                    !snap.phase.is_terminal() && snap.alias == alias
                })
                .cloned()
                .collect();
            for old in superseded {
                old.cancel_local();
            }

            map.insert(login_id.clone(), Arc::clone(&entry));
        }

        let session = match RusqliteSession::open(&staging_db_path) {
            Ok(sess) => Arc::new(sess),
            Err(err) => {
                self.sessions
                    .lock()
                    .expect("qr sessions lock poisoned")
                    .remove(&login_id);
                remove_session_files_best_effort(&staging_db_path);
                return Err(SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to open Telegram staging session database {}: {err}",
                        staging_db_path.display()
                    ),
                ));
            }
        };

        let entry_for_task = Arc::clone(&entry);
        let ttl = self.ttl;
        let handle = tokio::spawn(async move {
            run_live_qr_task(
                entry_for_task,
                session,
                api_id,
                api_hash,
                ttl,
                cancel_rx,
                two_fa_rx,
                ready_tx,
            )
            .await;
        });
        *entry.task.lock().expect("qr task lock poisoned") = Some(handle);

        let _ = tokio::time::timeout(INITIAL_QR_WAIT.min(self.ttl), ready_rx).await;
        Ok(entry.snapshot_clone())
    }

    async fn poll_qr_login(
        &self,
        login_id: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        let now = Instant::now();
        let entry = {
            let mut map = self.sessions.lock().expect("qr sessions lock poisoned");
            self.sweep_sessions_locked(&mut map, now);
            map.get(login_id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        entry.expire_if_needed(now);
        Ok(Some(entry.snapshot_clone()))
    }

    async fn submit_2fa_password(
        &self,
        login_id: &str,
        password: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        if password.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "2FA password cannot be empty",
            ));
        }
        if password.len() > MAX_2FA_PASSWORD_BYTES {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "2FA password exceeds maximum length of 1024 bytes",
            ));
        }
        let now = Instant::now();
        let entry = {
            let mut map = self.sessions.lock().expect("qr sessions lock poisoned");
            self.sweep_sessions_locked(&mut map, now);
            map.get(login_id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        entry.expire_if_needed(now);
        let snap = entry.snapshot_clone();
        if snap.phase != QrLoginPhase::Needs2fa {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!(
                    "QR login session is not awaiting 2FA (phase: {:?})",
                    snap.phase
                ),
            ));
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let submission = TwoFaSubmission {
            password: Zeroizing::new(password.to_string()),
            reply_tx,
        };
        if entry.two_fa_tx.send(submission).await.is_err() {
            return Ok(Some(entry.snapshot_clone()));
        }
        match tokio::time::timeout(QR_RPC_TIMEOUT + Duration::from_secs(5), reply_rx).await {
            Ok(Ok(updated)) => Ok(Some(updated)),
            _ => Ok(Some(entry.snapshot_clone())),
        }
    }

    async fn cancel_qr_login(
        &self,
        login_id: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        let entry = {
            let mut map = self.sessions.lock().expect("qr sessions lock poisoned");
            self.sweep_sessions_locked(&mut map, Instant::now());
            map.get(login_id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        entry.cancel_local();
        Ok(Some(entry.snapshot_clone()))
    }

    async fn cancel_for_alias(&self, alias: &AccountId) {
        let matching: Vec<Arc<LiveSessionEntry>> = {
            let map = self.sessions.lock().expect("qr sessions lock poisoned");
            map.values()
                .filter(|entry| {
                    let snap = entry.snapshot_clone();
                    &snap.alias == alias
                        && (!snap.phase.is_terminal()
                            || (snap.phase == QrLoginPhase::Authorized
                                && !entry.activated.load(Ordering::SeqCst)))
                })
                .cloned()
                .collect()
        };
        for entry in matching {
            entry.cancel_for_deletion();
        }
    }

    async fn commit_authorized_session(&self, login_id: &str) -> Result<(), SecurityError> {
        let entry = {
            let map = self.sessions.lock().expect("qr sessions lock poisoned");
            map.get(login_id).cloned()
        };
        let Some(entry) = entry else {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "qr login session not found",
            ));
        };
        if entry.snapshot_clone().phase != QrLoginPhase::Authorized {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "qr login session is not authorized",
            ));
        }
        if entry.committed.load(Ordering::Acquire) {
            return Ok(());
        }
        let staging = entry.staging_db_path.clone();
        let target = entry.target_session_db_path.clone();
        tokio::task::spawn_blocking(move || promote_staging_session_db(&staging, &target))
            .await
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!("failed to commit authorized QR session: {err}"),
                )
            })??;
        entry.committed.store(true, Ordering::Release);
        Ok(())
    }

    async fn is_activated(&self, login_id: &str) -> bool {
        let map = self.sessions.lock().expect("qr sessions lock poisoned");
        map.get(login_id)
            .is_some_and(|entry| entry.activated.load(Ordering::SeqCst))
    }

    async fn is_authorized(&self, login_id: &str) -> bool {
        let map = self.sessions.lock().expect("qr sessions lock poisoned");
        map.get(login_id)
            .is_some_and(|entry| entry.snapshot_clone().phase == QrLoginPhase::Authorized)
    }

    async fn mark_activated(&self, login_id: &str) {
        let map = self.sessions.lock().expect("qr sessions lock poisoned");
        if let Some(entry) = map.get(login_id) {
            entry.activated.store(true, Ordering::SeqCst);
        }
    }
}

struct PoolCleanupGuard {
    pool_handle: SenderPoolFatHandle,
    pool_task: Option<JoinHandle<()>>,
}

impl PoolCleanupGuard {
    async fn shutdown(mut self) {
        self.pool_handle.quit();
        if let Some(task) = self.pool_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for PoolCleanupGuard {
    fn drop(&mut self) {
        self.pool_handle.quit();
        if let Some(task) = self.pool_task.take() {
            task.abort();
        }
    }
}

struct StagingCleanupGuard {
    path: PathBuf,
    keep: Arc<AtomicBool>,
    runner_cleanup_armed: Arc<AtomicBool>,
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        self.runner_cleanup_armed.store(true, Ordering::Release);
        if !self.keep.load(Ordering::Acquire) {
            remove_session_files_best_effort(&self.path);
        }
    }
}

struct RunnerSessionCleanup {
    path: PathBuf,
    keep: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
}

impl Drop for RunnerSessionCleanup {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) && !self.keep.load(Ordering::Acquire) {
            remove_session_files_best_effort(&self.path);
        }
    }
}

struct ZeroizedExportLoginToken(tl::functions::auth::ExportLoginToken);

impl Drop for ZeroizedExportLoginToken {
    fn drop(&mut self) {
        self.0.api_hash.zeroize();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_live_qr_task(
    entry: Arc<LiveSessionEntry>,
    session: Arc<RusqliteSession>,
    api_id: i32,
    api_hash: Zeroizing<String>,
    ttl: Duration,
    mut cancel_rx: oneshot::Receiver<()>,
    mut two_fa_rx: mpsc::Receiver<TwoFaSubmission>,
    ready_tx: oneshot::Sender<()>,
) {
    let runner_cleanup_armed = Arc::new(AtomicBool::new(false));
    // Declare staging cleanup BEFORE shadowing `session` and `client` so Rust drops
    // the Grammers client and RusqliteSession before deleting the staging SQLite files.
    let _staging_cleanup = StagingCleanupGuard {
        path: entry.staging_db_path.clone(),
        keep: Arc::clone(&entry.keep_staging),
        runner_cleanup_armed: Arc::clone(&runner_cleanup_armed),
    };
    let session = session;
    let SenderPool { runner, handle, .. } = SenderPool::new(Arc::clone(&session), api_id);
    let client = Client::new(handle.clone());
    let runner_cleanup = RunnerSessionCleanup {
        path: entry.staging_db_path.clone(),
        keep: Arc::clone(&entry.keep_staging),
        armed: runner_cleanup_armed,
    };
    let pool_task = tokio::spawn(async move {
        let _runner_cleanup = runner_cleanup;
        let runner = runner;
        runner.run().await;
    });
    let mut guard = PoolCleanupGuard {
        pool_handle: handle.clone(),
        pool_task: Some(pool_task),
    };

    let deadline = tokio::time::Instant::now() + ttl;
    let mut initial_signal = Some(ready_tx);
    let mut last_token: Option<Vec<u8>> = None;
    let mut pending_authorized: Option<(
        QrLoginSnapshot,
        Option<oneshot::Sender<QrLoginSnapshot>>,
    )> = None;

    loop {
        if tokio::time::Instant::now() >= deadline {
            set_expired_snapshot(&entry);
            notify_ready(&mut initial_signal);
            break;
        }

        let export_req = ZeroizedExportLoginToken(tl::functions::auth::ExportLoginToken {
            api_id,
            api_hash: (*api_hash).clone(),
            except_ids: Vec::new(),
        });
        let rpc_fut = tokio::time::timeout(QR_RPC_TIMEOUT, client.invoke(&export_req.0));

        let res = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                entry.cancel_local();
                notify_ready(&mut initial_signal);
                break;
            }
            _ = tokio::time::sleep_until(deadline) => {
                set_expired_snapshot(&entry);
                notify_ready(&mut initial_signal);
                break;
            }
            out = rpc_fut => out,
        };
        drop(export_req);

        match res {
            Ok(Ok(tl::enums::auth::LoginToken::Token(tok))) => {
                if last_token.as_deref() != Some(tok.token.as_slice()) {
                    let encoded =
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tok.token);
                    let url = format!("tg://login?token={encoded}");
                    match render_qr_svg_data_uri(&url) {
                        Ok(svg_uri) => {
                            let mut snap = entry.snapshot_clone();
                            snap.phase = QrLoginPhase::PendingQr;
                            snap.qr_svg_data_uri = Some(svg_uri);
                            snap.error = None;
                            entry.set_snapshot(snap);
                            last_token = Some(tok.token);
                        }
                        Err(err) => {
                            set_error_snapshot(&entry, err.message);
                            notify_ready(&mut initial_signal);
                            break;
                        }
                    }
                }
                notify_ready(&mut initial_signal);
                if !sleep_or_cancel(QR_POLL_INTERVAL, deadline, &mut cancel_rx).await {
                    handle_sleep_abort(&entry, deadline);
                    break;
                }
            }
            Ok(Ok(tl::enums::auth::LoginToken::MigrateTo(mig))) => {
                let old_dc = match session.home_dc_id() {
                    Ok(dc) => dc,
                    Err(err) => {
                        set_error_snapshot(&entry, err.to_string());
                        notify_ready(&mut initial_signal);
                        break;
                    }
                };
                if old_dc != mig.dc_id {
                    handle.disconnect_from_dc(old_dc);
                    if let Err(err) = session.set_home_dc_id(mig.dc_id).await {
                        set_error_snapshot(&entry, err.to_string());
                        notify_ready(&mut initial_signal);
                        break;
                    }
                }

                let import_req = tl::functions::auth::ImportLoginToken { token: mig.token };
                let import_fut = tokio::time::timeout(
                    QR_RPC_TIMEOUT,
                    client.invoke_in_dc(mig.dc_id, &import_req),
                );
                let import_res = tokio::select! {
                    biased;
                    _ = &mut cancel_rx => {
                        entry.cancel_local();
                        notify_ready(&mut initial_signal);
                        break;
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        set_expired_snapshot(&entry);
                        notify_ready(&mut initial_signal);
                        break;
                    }
                    out = import_fut => out,
                };

                match import_res {
                    Ok(Ok(tl::enums::auth::LoginToken::Success(ok))) => {
                        if let Some(snap) =
                            finish_qr_authorization(&entry, &client, &session, ok.authorization)
                                .await
                        {
                            pending_authorized = Some((snap, None));
                        }
                        break;
                    }
                    Ok(Err(err)) if err.is("SESSION_PASSWORD_NEEDED") => {
                        pending_authorized = run_2fa_stage(
                            &entry,
                            &client,
                            &session,
                            deadline,
                            &mut cancel_rx,
                            &mut two_fa_rx,
                            &mut initial_signal,
                        )
                        .await;
                        break;
                    }
                    Ok(Ok(tl::enums::auth::LoginToken::Token(tok))) => {
                        if last_token.as_deref() != Some(tok.token.as_slice()) {
                            let encoded =
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tok.token);
                            let url = format!("tg://login?token={encoded}");
                            if let Ok(svg_uri) = render_qr_svg_data_uri(&url) {
                                let mut snap = entry.snapshot_clone();
                                snap.phase = QrLoginPhase::PendingQr;
                                snap.qr_svg_data_uri = Some(svg_uri);
                                snap.error = None;
                                entry.set_snapshot(snap);
                                last_token = Some(tok.token);
                            }
                        }
                        notify_ready(&mut initial_signal);
                        if !sleep_or_cancel(QR_POLL_INTERVAL, deadline, &mut cancel_rx).await {
                            handle_sleep_abort(&entry, deadline);
                            break;
                        }
                    }
                    Ok(Ok(tl::enums::auth::LoginToken::MigrateTo(_))) => {
                        notify_ready(&mut initial_signal);
                        if !sleep_or_cancel(QR_POLL_INTERVAL, deadline, &mut cancel_rx).await {
                            handle_sleep_abort(&entry, deadline);
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        set_error_snapshot(&entry, sanitize_rpc_err(&err));
                        notify_ready(&mut initial_signal);
                        break;
                    }
                    Err(_) => {
                        set_error_snapshot(
                            &entry,
                            "Telegram ImportLoginToken timed out".to_string(),
                        );
                        notify_ready(&mut initial_signal);
                        break;
                    }
                }
            }
            Ok(Ok(tl::enums::auth::LoginToken::Success(ok))) => {
                if let Some(snap) =
                    finish_qr_authorization(&entry, &client, &session, ok.authorization).await
                {
                    pending_authorized = Some((snap, None));
                }
                break;
            }
            Ok(Err(err)) if err.is("SESSION_PASSWORD_NEEDED") => {
                pending_authorized = run_2fa_stage(
                    &entry,
                    &client,
                    &session,
                    deadline,
                    &mut cancel_rx,
                    &mut two_fa_rx,
                    &mut initial_signal,
                )
                .await;
                break;
            }
            Ok(Err(err)) if err.is("AUTH_TOKEN_EXPIRED") => {
                last_token = None;
                continue;
            }
            Ok(Err(InvocationError::Rpc(rpc))) if rpc.name == "FLOOD_WAIT" => {
                let wait_secs = u64::from(rpc.value.unwrap_or(3)).clamp(1, 30);
                notify_ready(&mut initial_signal);
                if !sleep_or_cancel(Duration::from_secs(wait_secs), deadline, &mut cancel_rx).await
                {
                    handle_sleep_abort(&entry, deadline);
                    break;
                }
            }
            Ok(Err(err)) => {
                set_error_snapshot(&entry, sanitize_rpc_err(&err));
                notify_ready(&mut initial_signal);
                break;
            }
            Err(_) => {
                set_error_snapshot(&entry, "Telegram QR login RPC timed out".to_string());
                notify_ready(&mut initial_signal);
                break;
            }
        }
    }

    // Disconnect the temporary SenderPool and close the staging SQLite session
    // BEFORE publishing Authorized so activation finds an idle, unlocked database file.
    if pending_authorized.is_some() {
        entry.keep_staging.store(true, Ordering::Release);
    }
    drop(api_hash);
    drop(client);
    let _ = guard.pool_handle.quit();
    if let Some(task) = guard.pool_task.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
    guard.shutdown().await;
    drop(session);

    if let Some((auth_snap, reply_tx)) = pending_authorized {
        entry.set_snapshot(auth_snap.clone());
        if let Some(tx) = reply_tx {
            let _ = tx.send(auth_snap);
        }
    }
    notify_ready(&mut initial_signal);
}

#[allow(clippy::too_many_arguments)]
async fn run_2fa_stage(
    entry: &Arc<LiveSessionEntry>,
    client: &Client,
    session: &Arc<RusqliteSession>,
    deadline: tokio::time::Instant,
    cancel_rx: &mut oneshot::Receiver<()>,
    two_fa_rx: &mut mpsc::Receiver<TwoFaSubmission>,
    initial_signal: &mut Option<oneshot::Sender<()>>,
) -> Option<(QrLoginSnapshot, Option<oneshot::Sender<QrLoginSnapshot>>)> {
    let pw_res = tokio::select! {
        biased;
        _ = &mut *cancel_rx => {
            entry.cancel_local();
            notify_ready(initial_signal);
            return None;
        }
        _ = tokio::time::sleep_until(deadline) => {
            set_expired_snapshot(entry);
            notify_ready(initial_signal);
            return None;
        }
        out = tokio::time::timeout(QR_RPC_TIMEOUT, client.invoke(&tl::functions::account::GetPassword {})) => out,
    };

    let pw_raw = match pw_res {
        Ok(Ok(tl::enums::account::Password::Password(pw))) => pw,
        Ok(Err(err)) => {
            set_error_snapshot(entry, sanitize_rpc_err(&err));
            notify_ready(initial_signal);
            return None;
        }
        Err(_) => {
            set_error_snapshot(entry, "Telegram 2FA metadata request timed out".to_string());
            notify_ready(initial_signal);
            return None;
        }
    };

    let mut pw_token = PasswordToken::new(pw_raw);
    let hint = pw_token.hint().map(str::to_string);
    {
        let mut snap = entry.snapshot_clone();
        snap.phase = QrLoginPhase::Needs2fa;
        snap.qr_svg_data_uri = None;
        snap.hint = hint.clone();
        snap.error = None;
        entry.set_snapshot(snap);
    }
    notify_ready(initial_signal);

    loop {
        let next_submission = tokio::select! {
            biased;
            _ = &mut *cancel_rx => {
                entry.cancel_local();
                return None;
            }
            _ = tokio::time::sleep_until(deadline) => {
                set_expired_snapshot(entry);
                return None;
            }
            msg = two_fa_rx.recv() => msg,
        };

        let sub = next_submission?;

        let check_res = tokio::time::timeout(
            QR_RPC_TIMEOUT,
            client.check_password(pw_token, sub.password.as_bytes()),
        )
        .await;
        drop(sub.password);

        match check_res {
            Ok(Ok(user)) => {
                bootstrap_update_state_if_needed(client, session).await;
                let user_info = QrUserInfo {
                    user_id: CanonicalChatId::from_parts(
                        PeerKind::User,
                        user.id().bare_id_unchecked(),
                    )
                    .ok()
                    .map(|c| c.as_str().to_string()),
                    username: user.username().map(|u| u.to_ascii_lowercase()),
                    display_name: Some(user.full_name()).filter(|s| !s.trim().is_empty()),
                };
                let mut snap = entry.snapshot_clone();
                snap.phase = QrLoginPhase::Authorized;
                snap.qr_svg_data_uri = None;
                snap.hint = None;
                snap.error = None;
                snap.user = Some(user_info);
                return Some((snap, Some(sub.reply_tx)));
            }
            Ok(Err(SignInError::InvalidPassword(next_pw_token))) => {
                pw_token = next_pw_token;
                let mut snap = entry.snapshot_clone();
                snap.phase = QrLoginPhase::Needs2fa;
                snap.qr_svg_data_uri = None;
                snap.hint = hint.clone();
                snap.error = Some("Invalid 2FA password; please try again".to_string());
                entry.set_snapshot(snap.clone());
                let _ = sub.reply_tx.send(snap);
            }
            Ok(Err(SignInError::Other(err))) => {
                set_error_snapshot(entry, sanitize_rpc_err(&err));
                let _ = sub.reply_tx.send(entry.snapshot_clone());
                return None;
            }
            Ok(Err(err)) => {
                set_error_snapshot(entry, err.to_string());
                let _ = sub.reply_tx.send(entry.snapshot_clone());
                return None;
            }
            Err(_) => {
                set_error_snapshot(entry, "Telegram 2FA password check timed out".to_string());
                let _ = sub.reply_tx.send(entry.snapshot_clone());
                return None;
            }
        }
    }
}

async fn finish_qr_authorization(
    entry: &Arc<LiveSessionEntry>,
    client: &Client,
    session: &Arc<RusqliteSession>,
    auth: tl::enums::auth::Authorization,
) -> Option<QrLoginSnapshot> {
    let mut user_info = None;
    if let tl::enums::auth::Authorization::Authorization(a) = auth
        && let tl::enums::User::User(u) = a.user
    {
        if let Err(err) = session
            .cache_peer(PeerInfo::User {
                id: u.id,
                auth: u.access_hash.map(PeerAuth::from_hash),
                bot: Some(u.bot),
                is_self: Some(true),
            })
            .await
        {
            set_error_snapshot(
                entry,
                format!("failed to persist Telegram peer session: {err}"),
            );
            return None;
        }
        let full_name = [u.first_name.as_deref(), u.last_name.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        user_info = Some(QrUserInfo {
            user_id: CanonicalChatId::from_parts(PeerKind::User, u.id)
                .ok()
                .map(|c| c.as_str().to_string()),
            username: u.username.map(|name| name.to_ascii_lowercase()),
            display_name: (!full_name.is_empty()).then_some(full_name),
        });
    }

    bootstrap_update_state_if_needed(client, session).await;

    let mut snap = entry.snapshot_clone();
    snap.phase = QrLoginPhase::Authorized;
    snap.qr_svg_data_uri = None;
    snap.hint = None;
    snap.error = None;
    snap.user = user_info;
    Some(snap)
}

fn remove_session_files_best_effort(session_db_path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut raw = session_db_path.as_os_str().to_os_string();
        raw.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(raw));
    }
}

fn remove_wal_shm_files(base: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut raw = base.as_os_str().to_os_string();
        raw.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(raw));
    }
}

fn promote_staging_via_temp_copy(
    staging: &Path,
    target: &Path,
    rename_err: &str,
) -> Result<(), SecurityError> {
    let mut tmp_raw = target.as_os_str().to_os_string();
    tmp_raw.push(format!(".qr-promote-{}", Uuid::new_v4().simple()));
    let tmp_path = PathBuf::from(tmp_raw);

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let copy_res = (|| -> std::io::Result<()> {
        let mut src = std::fs::File::open(staging)?;
        let mut dst = open_opts.open(&tmp_path)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();

    if let Err(copy_err) = copy_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "failed to copy staging session {} (rename: {rename_err}; copy: {copy_err})",
                target.display()
            ),
        ));
    }

    if let Err(tmp_rename_err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SecurityError::new(
            SecurityReason::StorageError,
            format!(
                "failed to activate session database {} (rename: {rename_err}; temp rename: {tmp_rename_err})",
                target.display()
            ),
        ));
    }

    // Remove stale target WAL/SHM only AFTER atomic replacement of `target` succeeds.
    remove_wal_shm_files(target);
    let _ = std::fs::remove_file(staging);
    Ok(())
}

fn promote_staging_session_db(staging: &Path, target: &Path) -> Result<(), SecurityError> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to create session directory {}: {err}",
                    parent.display()
                ),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    // Flush staging WAL into the main SQLite file before renaming (fail closed if missing).
    {
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = rusqlite::Connection::open_with_flags(staging, flags).map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!(
                    "failed to open staging session {}: {err}",
                    staging.display()
                ),
            )
        })?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to checkpoint staging session {}: {err}",
                        staging.display()
                    ),
                )
            })?;
    }

    remove_wal_shm_files(staging);

    if let Err(rename_err) = std::fs::rename(staging, target) {
        promote_staging_via_temp_copy(staging, target, &rename_err.to_string())?;
    }

    // Remove stale target WAL/SHM only AFTER atomic replacement of `target` succeeds.
    remove_wal_shm_files(target);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o600)).map_err(
            |err| {
                SecurityError::new(
                    SecurityReason::StorageError,
                    format!(
                        "failed to enforce 0600 permissions on {}: {err}",
                        target.display()
                    ),
                )
            },
        )?;
    }
    Ok(())
}

async fn bootstrap_update_state_if_needed(client: &Client, session: &Arc<RusqliteSession>) {
    let existing = session.updates_state().await.unwrap_or_default();
    if existing.pts != 0 && existing.date != 0 {
        return;
    }
    if let Ok(Ok(tl::enums::updates::State::State(st))) = tokio::time::timeout(
        QR_RPC_TIMEOUT,
        client.invoke(&tl::functions::updates::GetState {}),
    )
    .await
    {
        let next = UpdatesState {
            pts: st.pts,
            qts: st.qts,
            date: st.date,
            seq: st.seq,
            channels: existing.channels,
        };
        let _ = session.set_update_state(UpdateState::All(next)).await;
    }
}

async fn sleep_or_cancel(
    dur: Duration,
    deadline: tokio::time::Instant,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let target = (tokio::time::Instant::now() + dur).min(deadline);
    tokio::select! {
        biased;
        _ = &mut *cancel_rx => false,
        _ = tokio::time::sleep_until(target) => tokio::time::Instant::now() < deadline,
    }
}

fn handle_sleep_abort(entry: &Arc<LiveSessionEntry>, deadline: tokio::time::Instant) {
    if tokio::time::Instant::now() >= deadline {
        set_expired_snapshot(entry);
    } else {
        entry.cancel_local();
    }
}

fn notify_ready(ready: &mut Option<oneshot::Sender<()>>) {
    if let Some(tx) = ready.take() {
        let _ = tx.send(());
    }
}

fn set_expired_snapshot(entry: &LiveSessionEntry) {
    let current = entry.snapshot_clone();
    if !current.phase.is_terminal() {
        let mut next = current;
        next.phase = QrLoginPhase::Expired;
        next.qr_svg_data_uri = None;
        next.hint = None;
        next.error = Some("QR login session expired".to_string());
        entry.set_snapshot(next);
    }
}

fn set_error_snapshot(entry: &LiveSessionEntry, message: String) {
    let mut next = entry.snapshot_clone();
    next.phase = QrLoginPhase::Error;
    next.qr_svg_data_uri = None;
    next.hint = None;
    next.error = Some(message);
    entry.set_snapshot(next);
}

fn sanitize_rpc_err(err: &InvocationError) -> String {
    match err {
        InvocationError::Rpc(rpc) if rpc.name == "FLOOD_WAIT" => {
            format!(
                "Telegram FLOOD_WAIT: retry after {}s",
                rpc.value.unwrap_or(0)
            )
        }
        InvocationError::Rpc(rpc) => format!("Telegram RPC error: {}", rpc.name),
        _ => err.to_string(),
    }
}

/// Scripted poll transition step for [`MockQrLoginProvider`].
#[derive(Debug, Clone)]
pub enum MockQrStep {
    Pending {
        token_payload: String,
    },
    Needs2fa {
        hint: Option<String>,
        expected_password: String,
        user: QrUserInfo,
    },
    Authorized {
        user: QrUserInfo,
    },
    Expired,
    Error(String),
}

#[derive(Debug, Clone)]
struct MockSession {
    snapshot: QrLoginSnapshot,
    steps: VecDeque<MockQrStep>,
    expected_2fa_password: Option<Zeroizing<String>>,
    pending_2fa_user: Option<QrUserInfo>,
    expires_at: Instant,
    activated: bool,
}

#[derive(Debug, Default)]
struct MockQrState {
    max_sessions: usize,
    ttl: Duration,
    sessions: HashMap<String, MockSession>,
    scripts: HashMap<AccountId, VecDeque<MockQrStep>>,
    captured_configs: Vec<(AccountId, Config)>,
}

/// Thread-safe mock QR login provider for deterministic Settings API & WebUI integration tests.
#[derive(Debug, Clone)]
pub struct MockQrLoginProvider {
    state: Arc<Mutex<MockQrState>>,
}

impl Default for MockQrLoginProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MockQrLoginProvider {
    /// Creates a `MockQrLoginProvider` with default limits (max 5 concurrent, 5-min TTL).
    pub fn new() -> Self {
        Self::with_limits(MAX_CONCURRENT_QR_SESSIONS, QR_SESSION_TTL)
    }

    /// Creates a `MockQrLoginProvider` with custom concurrency and TTL limits.
    pub fn with_limits(max_sessions: usize, ttl: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockQrState {
                max_sessions: max_sessions.max(1),
                ttl,
                ..MockQrState::default()
            })),
        }
    }

    /// Scripts the poll transitions for the next QR login started on `alias`.
    pub fn set_poll_sequence(&self, alias: &AccountId, steps: Vec<MockQrStep>) {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        st.scripts.insert(alias.clone(), VecDeque::from(steps));
    }

    /// Transitions an active session directly to `Authorized`.
    pub fn authorize_now(&self, login_id: &str, user: QrUserInfo) -> bool {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return false;
        };
        if sess.snapshot.phase.is_terminal() {
            return false;
        }
        sess.snapshot.phase = QrLoginPhase::Authorized;
        sess.snapshot.qr_svg_data_uri = None;
        sess.snapshot.hint = None;
        sess.snapshot.error = None;
        sess.snapshot.user = Some(user);
        true
    }

    /// Transitions an active session to `Needs2fa` with an expected password.
    pub fn require_2fa(
        &self,
        login_id: &str,
        hint: Option<&str>,
        expected_password: &str,
        user: QrUserInfo,
    ) -> bool {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return false;
        };
        if sess.snapshot.phase.is_terminal() {
            return false;
        }
        sess.snapshot.phase = QrLoginPhase::Needs2fa;
        sess.snapshot.qr_svg_data_uri = None;
        sess.snapshot.hint = hint.map(str::to_string);
        sess.snapshot.error = None;
        sess.expected_2fa_password = Some(Zeroizing::new(expected_password.to_string()));
        sess.pending_2fa_user = Some(user);
        true
    }

    /// Immediately expires an active session.
    pub fn expire_now(&self, login_id: &str) -> bool {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return false;
        };
        if sess.snapshot.phase.is_terminal() {
            return false;
        }
        sess.snapshot.phase = QrLoginPhase::Expired;
        sess.snapshot.qr_svg_data_uri = None;
        sess.snapshot.hint = None;
        sess.snapshot.error = Some("QR login session expired".to_string());
        true
    }

    /// Returns all `(AccountId, Config)` pairs passed by the server into `start_qr_login`.
    pub fn captured_configs(&self) -> Vec<(AccountId, Config)> {
        self.state
            .lock()
            .expect("mock qr lock poisoned")
            .captured_configs
            .clone()
    }
}

fn apply_mock_step(sess: &mut MockSession, step: MockQrStep) -> Result<(), SecurityError> {
    match step {
        MockQrStep::Pending { token_payload } => {
            sess.snapshot.phase = QrLoginPhase::PendingQr;
            sess.snapshot.qr_svg_data_uri = Some(render_qr_svg_data_uri(&token_payload)?);
            sess.snapshot.error = None;
        }
        MockQrStep::Needs2fa {
            hint,
            expected_password,
            user,
        } => {
            sess.snapshot.phase = QrLoginPhase::Needs2fa;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = hint;
            sess.snapshot.error = None;
            sess.expected_2fa_password = Some(Zeroizing::new(expected_password));
            sess.pending_2fa_user = Some(user);
        }
        MockQrStep::Authorized { user } => {
            sess.snapshot.phase = QrLoginPhase::Authorized;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = None;
            sess.snapshot.error = None;
            sess.snapshot.user = Some(user);
        }
        MockQrStep::Expired => {
            sess.snapshot.phase = QrLoginPhase::Expired;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = None;
            sess.snapshot.error = Some("QR login session expired".to_string());
        }
        MockQrStep::Error(msg) => {
            sess.snapshot.phase = QrLoginPhase::Error;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = None;
            sess.snapshot.error = Some(msg);
        }
    }
    Ok(())
}

fn expire_mock_if_needed(sess: &mut MockSession, now: Instant) {
    if !sess.snapshot.phase.is_terminal() && now >= sess.expires_at {
        sess.snapshot.phase = QrLoginPhase::Expired;
        sess.snapshot.qr_svg_data_uri = None;
        sess.snapshot.hint = None;
        sess.snapshot.error = Some("QR login session expired".to_string());
        sess.expected_2fa_password = None;
    }
}

#[async_trait]
impl QrLoginProvider for MockQrLoginProvider {
    async fn start_qr_login(
        &self,
        alias: AccountId,
        display_name: String,
        account_cfg: Config,
    ) -> Result<QrLoginSnapshot, SecurityError> {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let now = Instant::now();
        for sess in st.sessions.values_mut() {
            expire_mock_if_needed(sess, now);
            if !sess.snapshot.phase.is_terminal() && sess.snapshot.alias == alias {
                sess.snapshot.phase = QrLoginPhase::Cancelled;
                sess.snapshot.qr_svg_data_uri = None;
                sess.snapshot.hint = None;
                sess.expected_2fa_password = None;
            }
        }

        let active = st
            .sessions
            .values()
            .filter(|s| !s.snapshot.phase.is_terminal())
            .count();
        if active >= st.max_sessions {
            return Err(SecurityError::new(
                SecurityReason::RateLimitExceeded,
                format!(
                    "maximum concurrent QR login sessions ({}) reached",
                    st.max_sessions
                ),
            ));
        }

        st.captured_configs.push((alias.clone(), account_cfg));
        let login_id = format!("mock_qr_{}", Uuid::new_v4().simple());
        let expires_at_ms = Timestamp::now().as_millisecond()
            + i64::try_from(st.ttl.as_millis()).unwrap_or(300_000);
        let default_qr = render_qr_svg_data_uri(&format!("tg://login?token={login_id}"))?;
        let mut sess = MockSession {
            snapshot: QrLoginSnapshot {
                login_id: login_id.clone(),
                alias: alias.clone(),
                display_name,
                phase: QrLoginPhase::PendingQr,
                qr_svg_data_uri: Some(default_qr),
                expires_at_ms: Some(expires_at_ms),
                hint: None,
                error: None,
                user: None,
                activated: None,
            },
            steps: st.scripts.remove(&alias).unwrap_or_default(),
            expected_2fa_password: None,
            pending_2fa_user: None,
            expires_at: now + st.ttl,
            activated: false,
        };

        if let Some(first @ MockQrStep::Pending { .. }) = sess.steps.front().cloned() {
            sess.steps.pop_front();
            apply_mock_step(&mut sess, first)?;
        }

        let snap = sess.snapshot.clone();
        st.sessions.insert(login_id, sess);
        Ok(snap)
    }

    async fn poll_qr_login(
        &self,
        login_id: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let now = Instant::now();
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return Ok(None);
        };
        expire_mock_if_needed(sess, now);
        if !sess.snapshot.phase.is_terminal()
            && sess.snapshot.phase != QrLoginPhase::Needs2fa
            && let Some(step) = sess.steps.pop_front()
        {
            apply_mock_step(sess, step)?;
        }
        let mut snap = sess.snapshot.clone();
        if sess.activated {
            snap.activated = Some(true);
        }
        Ok(Some(snap))
    }

    async fn submit_2fa_password(
        &self,
        login_id: &str,
        password: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        if password.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "2FA password cannot be empty",
            ));
        }
        if password.len() > MAX_2FA_PASSWORD_BYTES {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "2FA password exceeds maximum length of 1024 bytes",
            ));
        }
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let now = Instant::now();
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return Ok(None);
        };
        expire_mock_if_needed(sess, now);
        if sess.snapshot.phase != QrLoginPhase::Needs2fa {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!(
                    "QR login session is not awaiting 2FA (phase: {:?})",
                    sess.snapshot.phase
                ),
            ));
        }

        if sess.expected_2fa_password.as_deref().map(String::as_str) == Some(password) {
            sess.snapshot.phase = QrLoginPhase::Authorized;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = None;
            sess.snapshot.error = None;
            sess.snapshot.user = sess.pending_2fa_user.take();
            sess.expected_2fa_password = None;
        } else {
            sess.snapshot.error = Some("Invalid 2FA password; please try again".to_string());
        }
        let mut snap = sess.snapshot.clone();
        if sess.activated {
            snap.activated = Some(true);
        }
        Ok(Some(snap))
    }

    async fn cancel_qr_login(
        &self,
        login_id: &str,
    ) -> Result<Option<QrLoginSnapshot>, SecurityError> {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        let Some(sess) = st.sessions.get_mut(login_id) else {
            return Ok(None);
        };
        if !sess.snapshot.phase.is_terminal() {
            sess.snapshot.phase = QrLoginPhase::Cancelled;
            sess.snapshot.qr_svg_data_uri = None;
            sess.snapshot.hint = None;
            sess.snapshot.error = None;
            sess.expected_2fa_password = None;
        }
        Ok(Some(sess.snapshot.clone()))
    }

    async fn cancel_for_alias(&self, alias: &AccountId) {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        for sess in st.sessions.values_mut() {
            if &sess.snapshot.alias == alias
                && (!sess.snapshot.phase.is_terminal()
                    || (sess.snapshot.phase == QrLoginPhase::Authorized && !sess.activated))
            {
                sess.snapshot.phase = QrLoginPhase::Cancelled;
                sess.snapshot.qr_svg_data_uri = None;
                sess.snapshot.hint = None;
                sess.snapshot.error = None;
                sess.snapshot.user = None;
                sess.expected_2fa_password = None;
                sess.pending_2fa_user = None;
            }
        }
    }

    async fn commit_authorized_session(&self, login_id: &str) -> Result<(), SecurityError> {
        let st = self.state.lock().expect("mock qr lock poisoned");
        let Some(sess) = st.sessions.get(login_id) else {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "qr login session not found",
            ));
        };
        if sess.snapshot.phase != QrLoginPhase::Authorized {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "qr login session is not authorized",
            ));
        }
        Ok(())
    }

    async fn is_activated(&self, login_id: &str) -> bool {
        let st = self.state.lock().expect("mock qr lock poisoned");
        st.sessions.get(login_id).is_some_and(|s| s.activated)
    }

    async fn is_authorized(&self, login_id: &str) -> bool {
        let st = self.state.lock().expect("mock qr lock poisoned");
        st.sessions
            .get(login_id)
            .is_some_and(|s| s.snapshot.phase == QrLoginPhase::Authorized)
    }

    async fn mark_activated(&self, login_id: &str) {
        let mut st = self.state.lock().expect("mock qr lock poisoned");
        if let Some(sess) = st.sessions.get_mut(login_id) {
            sess.activated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn qr_svg_data_uri_encodes_valid_base64_svg_and_rejects_empty() {
        assert!(render_qr_svg_data_uri("   ").is_err());

        let uri = render_qr_svg_data_uri("tg://login?token=mock_abc").unwrap();
        let b64 = uri.strip_prefix("data:image/svg+xml;base64,").unwrap();
        let svg_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let svg = String::from_utf8(svg_bytes).unwrap();
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("viewBox=\"0 0 "));
        assert!(svg.contains("<path d=\""));
        assert!(svg.ends_with("</svg>"));
    }

    #[tokio::test]
    async fn live_qr_login_provider_validates_creds_bounds_and_ttl() {
        let dir = tempdir().unwrap();
        let provider = LiveQrLoginProvider::with_limits(2, Duration::from_millis(80));
        let alias_missing = AccountId::parse("missing").unwrap();

        let no_creds = Config::default();
        assert_eq!(
            provider
                .start_qr_login(alias_missing, "Missing".to_string(), no_creds)
                .await
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );

        let mut cfg1 = Config::default();
        cfg1.telegram.api_id = Some(123456);
        cfg1.telegram.api_hash = Some("secret-hash".to_string());
        cfg1.telegram.session_db_path = dir.path().join("session_a.db");

        let mut cfg2 = cfg1.clone();
        cfg2.telegram.session_db_path = dir.path().join("session_b.db");

        let mut cfg3 = cfg1.clone();
        cfg3.telegram.session_db_path = dir.path().join("session_c.db");

        // Keep initial start non-blocking by using a tiny TTL/concurrent check on mock or live.
        let mock = MockQrLoginProvider::with_limits(2, Duration::from_millis(60));
        let a = AccountId::parse("acct_a").unwrap();
        let b = AccountId::parse("acct_b").unwrap();
        let c = AccountId::parse("acct_c").unwrap();

        let s1 = mock
            .start_qr_login(a.clone(), "A".to_string(), cfg1)
            .await
            .unwrap();
        let s2 = mock
            .start_qr_login(b.clone(), "B".to_string(), cfg2)
            .await
            .unwrap();
        assert_eq!(
            mock.start_qr_login(c.clone(), "C".to_string(), cfg3.clone())
                .await
                .unwrap_err()
                .reason,
            SecurityReason::RateLimitExceeded
        );

        // Cancelling s1 frees a slot for c.
        let cancelled = mock.cancel_qr_login(&s1.login_id).await.unwrap().unwrap();
        assert_eq!(cancelled.phase, QrLoginPhase::Cancelled);
        let s3 = mock.start_qr_login(c, "C".to_string(), cfg3).await.unwrap();

        // Letting TTL elapse expires s2 and s3 cleanly.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let expired = mock.poll_qr_login(&s2.login_id).await.unwrap().unwrap();
        assert_eq!(expired.phase, QrLoginPhase::Expired);
        let expired3 = mock.poll_qr_login(&s3.login_id).await.unwrap().unwrap();
        assert_eq!(expired3.phase, QrLoginPhase::Expired);
    }

    #[tokio::test]
    async fn live_qr_enforces_cap_before_creating_staging_files_and_promotes_atomically() {
        let dir = tempdir().unwrap();
        let provider = LiveQrLoginProvider::with_limits(1, Duration::from_secs(60));
        let placeholder_id = "qr_placeholder_1".to_string();
        let (_cancel_tx, _cancel_rx) = oneshot::channel::<()>();
        let (two_fa_tx, _two_fa_rx) = mpsc::channel(1);
        let placeholder = Arc::new(LiveSessionEntry {
            snapshot: Mutex::new(QrLoginSnapshot {
                login_id: placeholder_id.clone(),
                alias: AccountId::parse("acct_busy").unwrap(),
                display_name: "Busy".to_string(),
                phase: QrLoginPhase::PendingQr,
                qr_svg_data_uri: None,
                expires_at_ms: Some(Timestamp::now().as_millisecond() + 60_000),
                hint: None,
                error: None,
                user: None,
                activated: None,
            }),
            staging_db_path: dir.path().join(".qr_placeholder_1.db"),
            target_session_db_path: dir.path().join("session_acct_busy.db"),
            keep_staging: Arc::new(AtomicBool::new(false)),
            committed: AtomicBool::new(true),
            expires_at: Instant::now() + Duration::from_secs(60),
            finished_at: Mutex::new(None),
            activated: AtomicBool::new(false),
            cancel_tx: Mutex::new(None),
            two_fa_tx,
            task: Mutex::new(None),
        });
        provider
            .sessions
            .lock()
            .unwrap()
            .insert(placeholder_id, placeholder);

        let mut cfg = Config::default();
        cfg.telegram.api_id = Some(123456);
        cfg.telegram.api_hash = Some("secret-hash".to_string());
        cfg.telegram.session_db_path = dir.path().join("session_new_alias.db");

        let err = provider
            .start_qr_login(
                AccountId::parse("new_alias").unwrap(),
                "New Alias".to_string(),
                cfg,
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::RateLimitExceeded);
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "cap rejection must not create any staging or target DB files"
        );

        // Verify staging DB promotion checkpoints WAL, writes target cleanly, and drops staging artifacts.
        let staging = dir.path().join(".qr_sample.db");
        let target = dir.path().join("session_new_alias.db");
        {
            let sess = RusqliteSession::open(&staging).unwrap();
            sess.set_home_dc_id(2).await.unwrap();
        }
        promote_staging_session_db(&staging, &target).unwrap();
        assert!(!staging.exists());
        assert!(target.exists());
        assert!(!dir.path().join(".qr_sample.db-wal").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn handle_sleep_abort_transitions_to_expired_or_cancelled() {
        let dir = tempdir().unwrap();
        let make_entry = |login_id: &str| {
            let (_cancel_tx, _cancel_rx) = oneshot::channel::<()>();
            let (two_fa_tx, _two_fa_rx) = mpsc::channel(1);
            Arc::new(LiveSessionEntry {
                snapshot: Mutex::new(QrLoginSnapshot {
                    login_id: login_id.to_string(),
                    alias: AccountId::parse("acct_sleep").unwrap(),
                    display_name: "Sleep Test".to_string(),
                    phase: QrLoginPhase::PendingQr,
                    qr_svg_data_uri: Some("data:image/svg+xml;base64,AA==".to_string()),
                    expires_at_ms: Some(Timestamp::now().as_millisecond() + 60_000),
                    hint: None,
                    error: None,
                    user: None,
                    activated: None,
                }),
                staging_db_path: dir.path().join(format!(".{login_id}.db")),
                target_session_db_path: dir.path().join("session_acct_sleep.db"),
                keep_staging: Arc::new(AtomicBool::new(false)),
                committed: AtomicBool::new(false),
                expires_at: Instant::now() + Duration::from_secs(60),
                finished_at: Mutex::new(None),
                activated: AtomicBool::new(false),
                cancel_tx: Mutex::new(None),
                two_fa_tx,
                task: Mutex::new(None),
            })
        };

        // 1) Cancellation before deadline sets Cancelled.
        let entry_cancel = make_entry("qr_cancel");
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let future_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let _ = cancel_tx.send(());
        assert!(!sleep_or_cancel(Duration::from_secs(5), future_deadline, &mut cancel_rx).await);
        handle_sleep_abort(&entry_cancel, future_deadline);
        assert_eq!(entry_cancel.snapshot_clone().phase, QrLoginPhase::Cancelled);

        // 2) Deadline elapsed sets Expired.
        let entry_expire = make_entry("qr_expire");
        let (_cancel_tx2, mut cancel_rx2) = oneshot::channel::<()>();
        let past_deadline = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!sleep_or_cancel(Duration::from_secs(5), past_deadline, &mut cancel_rx2).await);
        handle_sleep_abort(&entry_expire, past_deadline);
        assert_eq!(entry_expire.snapshot_clone().phase, QrLoginPhase::Expired);
    }

    #[tokio::test]
    async fn cancel_for_alias_cancels_unactivated_authorized_sessions_and_cleans_staging() {
        let dir = tempdir().unwrap();
        let alias = AccountId::parse("acct_auth_del").unwrap();

        // LiveQrLoginProvider: Authorized (unactivated) session must transition to Cancelled and drop staging DB.
        let live = LiveQrLoginProvider::with_limits(5, Duration::from_secs(60));
        let staging_path = dir.path().join(".qr_auth_live.db");
        {
            let sess = RusqliteSession::open(&staging_path).unwrap();
            sess.set_home_dc_id(2).await.unwrap();
        }
        assert!(staging_path.exists());

        let (_cancel_tx, _cancel_rx) = oneshot::channel::<()>();
        let (two_fa_tx, _two_fa_rx) = mpsc::channel(1);
        let live_entry = Arc::new(LiveSessionEntry {
            snapshot: Mutex::new(QrLoginSnapshot {
                login_id: "qr_auth_live".to_string(),
                alias: alias.clone(),
                display_name: "Auth Live".to_string(),
                phase: QrLoginPhase::Authorized,
                qr_svg_data_uri: None,
                expires_at_ms: Some(Timestamp::now().as_millisecond() + 60_000),
                hint: None,
                error: None,
                user: Some(QrUserInfo {
                    user_id: Some("12345".to_string()),
                    username: Some("alice".to_string()),
                    display_name: Some("Alice".to_string()),
                }),
                activated: None,
            }),
            staging_db_path: staging_path.clone(),
            target_session_db_path: dir.path().join("session_acct_auth_del.db"),
            keep_staging: Arc::new(AtomicBool::new(true)),
            committed: AtomicBool::new(false),
            expires_at: Instant::now() + Duration::from_secs(60),
            finished_at: Mutex::new(None),
            activated: AtomicBool::new(false),
            cancel_tx: Mutex::new(None),
            two_fa_tx,
            task: Mutex::new(None),
        });
        live.sessions
            .lock()
            .unwrap()
            .insert("qr_auth_live".to_string(), live_entry);

        live.cancel_for_alias(&alias).await;

        let live_after = live.poll_qr_login("qr_auth_live").await.unwrap().unwrap();
        assert_eq!(live_after.phase, QrLoginPhase::Cancelled);
        assert!(live_after.user.is_none());
        assert!(!staging_path.exists());
        assert!(
            live.commit_authorized_session("qr_auth_live")
                .await
                .is_err()
        );

        // MockQrLoginProvider: Authorized (unactivated) session must also transition to Cancelled.
        let mock = MockQrLoginProvider::new();
        let mut cfg = Config::default();
        cfg.telegram.api_id = Some(123456);
        cfg.telegram.api_hash = Some("secret-hash".to_string());
        cfg.telegram.session_db_path = dir.path().join("session_mock.db");
        let mock_snap = mock
            .start_qr_login(alias.clone(), "Mock Auth".to_string(), cfg)
            .await
            .unwrap();
        assert!(mock.authorize_now(
            &mock_snap.login_id,
            QrUserInfo {
                user_id: Some("999".to_string()),
                username: Some("bob".to_string()),
                display_name: Some("Bob".to_string()),
            },
        ));
        mock.cancel_for_alias(&alias).await;
        let mock_after = mock
            .poll_qr_login(&mock_snap.login_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mock_after.phase, QrLoginPhase::Cancelled);
        assert!(mock_after.user.is_none());
    }

    #[tokio::test]
    async fn promote_staging_copy_fallback_preserves_target_on_error_and_cleans_wal_after_rename() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("session_target.db");
        let target_wal = dir.path().join("session_target.db-wal");
        let target_shm = dir.path().join("session_target.db-shm");

        std::fs::write(&target, b"old-db").unwrap();
        std::fs::write(&target_wal, b"old-wal").unwrap();
        std::fs::write(&target_shm, b"old-shm").unwrap();

        // Missing staging must fail in both primary and copy fallback paths without touching target or its WAL/SHM.
        let missing_staging = dir.path().join(".missing_staging.db");
        assert!(promote_staging_session_db(&missing_staging, &target).is_err());
        assert!(promote_staging_via_temp_copy(&missing_staging, &target, "test").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old-db");
        assert_eq!(std::fs::read(&target_wal).unwrap(), b"old-wal");
        assert_eq!(std::fs::read(&target_shm).unwrap(), b"old-shm");

        // Temp-file copy fallback writes atomically with 0600 and removes WAL/SHM only after replacement.
        let staging = dir.path().join(".qr_copy_src.db");
        {
            let sess = RusqliteSession::open(&staging).unwrap();
            sess.set_home_dc_id(4).await.unwrap();
        }
        let conn = rusqlite::Connection::open(&staging).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(conn);

        promote_staging_via_temp_copy(&staging, &target, "simulated cross-device").unwrap();
        assert!(!staging.exists());
        assert!(target.exists());
        assert!(!target_wal.exists());
        assert!(!target_shm.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn submit_2fa_password_rejects_oversized_passwords() {
        let dir = tempdir().unwrap();
        let mock = MockQrLoginProvider::new();
        let alias = AccountId::parse("acct_2fa_cap").unwrap();
        let mut cfg = Config::default();
        cfg.telegram.api_id = Some(123456);
        cfg.telegram.api_hash = Some("secret-hash".to_string());
        cfg.telegram.session_db_path = dir.path().join("session_2fa.db");
        let snap = mock
            .start_qr_login(alias, "2FA Cap".to_string(), cfg)
            .await
            .unwrap();
        assert!(mock.require_2fa(
            &snap.login_id,
            None,
            "ok-pass",
            QrUserInfo {
                user_id: Some("1".to_string()),
                username: None,
                display_name: None,
            },
        ));

        let huge = "p".repeat(1025);
        let err = mock
            .submit_2fa_password(&snap.login_id, &huge)
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let live = LiveQrLoginProvider::new();
        let live_err = live
            .submit_2fa_password("qr_nonexistent", &huge)
            .await
            .unwrap_err();
        assert_eq!(live_err.reason, SecurityReason::InvalidInput);
    }

    #[tokio::test]
    async fn aborted_live_qr_task_drops_session_before_staging_cleanup_removes_files() {
        let dir = tempdir().unwrap();
        let staging_db = dir.path().join(".qr_abort_test.db");
        let session = Arc::new(RusqliteSession::open(&staging_db).unwrap());
        session.set_home_dc_id(2).await.unwrap();
        assert!(staging_db.exists());

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (_two_fa_tx, two_fa_rx) = mpsc::channel(1);
        let (ready_tx, _ready_rx) = oneshot::channel();
        let entry = Arc::new(LiveSessionEntry {
            snapshot: Mutex::new(QrLoginSnapshot {
                login_id: "qr_abort_test".to_string(),
                alias: AccountId::parse("acct_abort").unwrap(),
                display_name: "Abort Test".to_string(),
                phase: QrLoginPhase::PendingQr,
                qr_svg_data_uri: None,
                expires_at_ms: Some(Timestamp::now().as_millisecond() + 60_000),
                hint: None,
                error: None,
                user: None,
                activated: None,
            }),
            staging_db_path: staging_db.clone(),
            target_session_db_path: dir.path().join("session_acct_abort.db"),
            keep_staging: Arc::new(AtomicBool::new(false)),
            committed: AtomicBool::new(false),
            expires_at: Instant::now() + Duration::from_secs(60),
            finished_at: Mutex::new(None),
            activated: AtomicBool::new(false),
            cancel_tx: Mutex::new(Some(cancel_tx)),
            two_fa_tx: _two_fa_tx,
            task: Mutex::new(None),
        });

        let task = tokio::spawn(run_live_qr_task(
            Arc::clone(&entry),
            session,
            123456,
            Zeroizing::new("secret-hash".to_string()),
            Duration::from_secs(60),
            cancel_rx,
            two_fa_rx,
            ready_tx,
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        let _ = task.await;
        // Allow aborted pool task a tick to drop runner if scheduled asynchronously.
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(
            !staging_db.exists(),
            "staging DB file must be deleted after task abort even on Windows"
        );
    }
}
