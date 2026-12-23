use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::Serialize;

use crate::backend::entities::{MessageTargetKind, prepare_outgoing_text};
use crate::backend::{MigrationProbe, TelegramBackend};
use crate::config::{Config, SignatureConfig, WhitelistMode};
use crate::security::filter::{ReadBlacklistGuard, wrap_external_data_json};
use crate::security::paths::PathSandbox;
use crate::security::ratelimit::RateLimiter;
use crate::storage::Storage;
use crate::tools;
use crate::types::{
    AccountId, AuditEvent, CanonicalChatId, ChatInfo, ChatMember, Dialog, DraftMessage, Message,
    ParseMode, PeerRef, PinnedChat, SecurityError, SecurityReason, SendOutcome, ToolMeta, ToolTier,
};
use crate::uploads::{CREATE_UPLOAD_LINK_TOOL, OUTBOX_TOOLS, UploadLinks};

tokio::task_local! {
    static DENIAL_AUDIT_RECORDED: Cell<bool>;
}

/// Runs `fut` inside a task-local scope tracking whether a denial audit entry was persisted.
pub async fn scope_denial_audit<F, T>(fut: F) -> (T, bool)
where
    F: Future<Output = T>,
{
    DENIAL_AUDIT_RECORDED
        .scope(Cell::new(false), async move {
            let out = fut.await;
            let recorded = DENIAL_AUDIT_RECORDED.try_with(Cell::get).unwrap_or(false);
            (out, recorded)
        })
        .await
}

/// Fail-closed policy enforcement pipeline gating all tool calls and Telegram backend access.
pub struct PolicyEngine<B: TelegramBackend> {
    account_id: AccountId,
    config: Config,
    storage: Arc<Storage>,
    backend: Arc<B>,
    paths: PathSandbox,
    uploads: UploadLinks,
    rate_limiter: RateLimiter,
    migration_probe_due: Mutex<HashMap<CanonicalChatId, Instant>>,
    filter: ReadBlacklistGuard,
    self_user_id: Arc<RwLock<Option<CanonicalChatId>>>,
}

impl<B: TelegramBackend> PolicyEngine<B> {
    /// Creates a `PolicyEngine` wrapping `config`, persistent `storage`, and `backend`.
    pub fn new(config: Config, storage: Arc<Storage>, backend: Arc<B>) -> Self {
        let account_id = storage.account_id().clone();
        Self::new_for_account(account_id, config, storage, backend)
    }

    /// Creates a `PolicyEngine` explicitly bound to `account_id`.
    pub fn new_for_account(
        account_id: AccountId,
        config: Config,
        storage: Arc<Storage>,
        backend: Arc<B>,
    ) -> Self {
        let paths = PathSandbox::from_config(&config);
        let self_user_id = Arc::new(RwLock::new(None));
        let backend_for_ratelimit = Arc::clone(&backend);
        let rate_limiter = RateLimiter::new_with_shared_self_id(
            Arc::clone(&storage),
            config.rate_limit.clone(),
            Arc::clone(&self_user_id),
        )
        .with_self_user_id_resolver(Arc::new(move || {
            let backend = Arc::clone(&backend_for_ratelimit);
            Box::pin(async move { backend.self_user_id().await })
        }));
        let filter = ReadBlacklistGuard::new_with_shared_self_id(
            Arc::clone(&storage),
            Arc::clone(&self_user_id),
        );
        Self {
            account_id,
            config,
            storage,
            backend,
            paths,
            uploads: UploadLinks::default(),
            rate_limiter,
            migration_probe_due: Mutex::new(HashMap::new()),
            filter,
            self_user_id,
        }
    }

    /// Returns the account alias bound to this policy engine.
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Lazily resolves and caches the authenticated account's numeric self user ID for `"me"` aliasing.
    ///
    /// Fails closed when the backend query errors or returns `None` while `read_blacklist` is
    /// non-empty so `"me"` <-> `self_user_id` aliasing cannot silently be skipped.
    pub async fn refresh_self_user_id(&self) -> Result<(), SecurityError> {
        self.refresh_chat_migrations().await?;
        let already_cached = {
            let guard = self.self_user_id.read().map_err(|_| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "self_user_id cache lock poisoned",
                )
            })?;
            guard.is_some()
        };
        if already_cached {
            return Ok(());
        }
        match self.backend.self_user_id().await {
            Ok(Some(id)) if id != CanonicalChatId::me() => {
                let mut guard = self.self_user_id.write().map_err(|_| {
                    SecurityError::new(
                        SecurityReason::UpstreamError,
                        "self_user_id cache lock poisoned",
                    )
                })?;
                *guard = Some(id);
                Ok(())
            }
            Ok(_) => {
                if !self
                    .storage
                    .run_blocking(|s| s.list_blacklisted_chats())
                    .await?
                    .is_empty()
                {
                    Err(SecurityError::new(
                        SecurityReason::UpstreamError,
                        "self_user_id unavailable while read_blacklist is non-empty",
                    ))
                } else {
                    Ok(())
                }
            }
            Err(err) => {
                if !self
                    .storage
                    .run_blocking(|s| s.list_blacklisted_chats())
                    .await?
                    .is_empty()
                {
                    Err(err)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn migration_probe_due_guard(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<CanonicalChatId, Instant>>, SecurityError> {
        self.migration_probe_due.lock().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "migration probe cache lock poisoned",
            )
        })
    }

    async fn record_migration_pair_async(
        &self,
        id: &CanonicalChatId,
        other: &CanonicalChatId,
    ) -> Result<(), SecurityError> {
        let pair = if id.is_basic_group() && other.is_supergroup_or_channel() {
            Some((id.clone(), other.clone()))
        } else if id.is_supergroup_or_channel() && other.is_basic_group() {
            Some((other.clone(), id.clone()))
        } else {
            None
        };
        if let Some((old_id, new_id)) = pair {
            let now_ms = Timestamp::now().as_millisecond();
            self.storage
                .run_blocking(move |s| s.record_chat_migration(&old_id, &new_id, now_ms))
                .await?;
        }
        Ok(())
    }

    /// Learns basic-group to supergroup upgrades for every group or channel on the blacklist or
    /// whitelist and persists them, so both ids are then treated as one peer. Fails closed on
    /// storage errors, probe task failures, or upstream probe errors for blacklisted groups.
    async fn refresh_chat_migrations(&self) -> Result<(), SecurityError> {
        const MIGRATION_PROBE_CONCURRENCY: usize = 4;

        let (blacklisted, whitelisted) = self
            .storage
            .run_blocking(|s| Ok((s.list_blacklisted_chats()?, s.list_whitelisted_chats()?)))
            .await?;
        let blacklisted_groups: HashSet<CanonicalChatId> = blacklisted
            .into_iter()
            .filter(|id| id.is_basic_group() || id.is_supergroup_or_channel())
            .collect();

        let mut candidates: BTreeSet<CanonicalChatId> =
            blacklisted_groups.iter().cloned().collect();
        candidates.extend(
            whitelisted
                .into_iter()
                .map(|c| c.peer_id)
                .filter(|id| id.is_basic_group() || id.is_supergroup_or_channel()),
        );

        let now = Instant::now();
        let due_ids: Vec<CanonicalChatId> = {
            let map = self.migration_probe_due_guard()?;
            candidates
                .into_iter()
                .filter(|id| map.get(id).is_none_or(|at| now >= *at))
                .collect()
        };
        if due_ids.is_empty() {
            return Ok(());
        }

        let mut first_blacklist_err: Option<SecurityError> = None;
        for chunk in due_ids.chunks(MIGRATION_PROBE_CONCURRENCY) {
            let mut join_set = tokio::task::JoinSet::new();
            for id in chunk {
                let backend = Arc::clone(&self.backend);
                let id = id.clone();
                join_set.spawn(async move {
                    let res = backend.chat_migration_counterpart(&id).await;
                    (id, res)
                });
            }
            while let Some(joined) = join_set.join_next().await {
                let (id, res) = joined.map_err(|err| {
                    SecurityError::new(
                        SecurityReason::UpstreamError,
                        format!("migration probe task failed: {err}"),
                    )
                })?;
                let is_blacklisted = blacklisted_groups.contains(&id);
                match res {
                    Ok(MigrationProbe::Found(other)) => {
                        self.record_migration_pair_async(&id, &other).await?;
                        let mut map = self.migration_probe_due_guard()?;
                        let expires_at = Instant::now() + MIGRATION_PROBE_TTL;
                        map.insert(id, expires_at);
                        map.insert(other, expires_at);
                    }
                    Ok(MigrationProbe::None) => {
                        let mut map = self.migration_probe_due_guard()?;
                        map.insert(id, Instant::now() + MIGRATION_PROBE_TTL);
                    }
                    Ok(MigrationProbe::Uncached) => {
                        // Supergroup is not cached in the local session yet: never suppress re-probing.
                        let mut map = self.migration_probe_due_guard()?;
                        map.remove(&id);
                    }
                    Err(err) => {
                        if is_blacklisted {
                            // Fail closed and do not cache a retry delay so subsequent calls keep
                            // probing until the blacklist check succeeds.
                            let mut map = self.migration_probe_due_guard()?;
                            map.remove(&id);
                            if first_blacklist_err.is_none() {
                                first_blacklist_err = Some(err);
                            }
                        } else {
                            let mut map = self.migration_probe_due_guard()?;
                            map.insert(id, Instant::now() + MIGRATION_PROBE_RETRY);
                        }
                    }
                }
            }
            if let Some(err) = first_blacklist_err {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Probes `target` on-demand for a basic-group <-> supergroup migration when `read_blacklist`
    /// contains at least one group/supergroup/channel and `target` is not yet known-blacklisted or
    /// freshly cached as having no migration.
    pub async fn ensure_target_migration_checked(
        &self,
        target: &CanonicalChatId,
    ) -> Result<(), SecurityError> {
        self.ensure_targets_migration_checked(std::iter::once(target))
            .await
    }

    async fn ensure_targets_migration_checked<'a>(
        &self,
        targets: impl IntoIterator<Item = &'a CanonicalChatId>,
    ) -> Result<(), SecurityError> {
        let mut unique_groups: BTreeSet<&'a CanonicalChatId> = BTreeSet::new();
        for target in targets {
            if target.is_basic_group() || target.is_supergroup_or_channel() {
                unique_groups.insert(target);
            }
        }
        if unique_groups.is_empty() {
            return Ok(());
        }

        let blacklisted = self
            .storage
            .run_blocking(|s| s.list_blacklisted_chats())
            .await?;
        let has_blacklisted_group = blacklisted
            .iter()
            .any(|id| id.is_basic_group() || id.is_supergroup_or_channel());
        if !has_blacklisted_group {
            return Ok(());
        }

        for target in unique_groups {
            match self.ensure_filter_allowed_async(target).await {
                Ok(()) => {}
                Err(err) if err.reason == SecurityReason::ReadBlacklisted => continue,
                Err(err) => return Err(err),
            }
            let now = Instant::now();
            {
                let map = self.migration_probe_due_guard()?;
                if map.get(target).is_some_and(|at| now < *at) {
                    continue;
                }
            }
            match self.backend.chat_migration_counterpart(target).await? {
                MigrationProbe::Found(other) => {
                    self.record_migration_pair_async(target, &other).await?;
                    let mut map = self.migration_probe_due_guard()?;
                    let expires_at = Instant::now() + MIGRATION_PROBE_TTL;
                    map.insert(target.clone(), expires_at);
                    map.insert(other, expires_at);
                }
                MigrationProbe::None => {
                    // Supergroups have immutable `migrated_from_chat_id`, so `None` can be cached for TTL.
                    // Basic groups can upgrade at any time, so do not suppress future probes for them.
                    if target.is_supergroup_or_channel() {
                        let mut map = self.migration_probe_due_guard()?;
                        map.insert(target.clone(), Instant::now() + MIGRATION_PROBE_TTL);
                    }
                }
                MigrationProbe::Uncached => {
                    let mut map = self.migration_probe_due_guard()?;
                    map.remove(target);
                }
            }
        }
        Ok(())
    }

    async fn ensure_messages_migration_checked(
        &self,
        messages: &[Message],
    ) -> Result<(), SecurityError> {
        let mut peers: Vec<&CanonicalChatId> = Vec::new();
        for msg in messages {
            peers.push(&msg.chat_id);
            if let Some(ref sender) = msg.sender_id {
                peers.push(sender);
            }
            if let Some(ref saved) = msg.saved_peer_id {
                peers.push(saved);
            }
            if let Some(ref fwd) = msg.forward_from {
                if let Some(ref from_chat) = fwd.from_chat_id {
                    peers.push(from_chat);
                }
                if let Some(ref saved_from) = fwd.saved_from_peer_id {
                    peers.push(saved_from);
                }
            }
            if let Some(ref reply) = msg.reply_to {
                if let Some(ref reply_peer) = reply.reply_to_peer_id {
                    peers.push(reply_peer);
                }
                if let Some(ref reply_saved) = reply.reply_saved_from_peer_id {
                    peers.push(reply_saved);
                }
            }
        }
        self.ensure_targets_migration_checked(peers).await
    }

    async fn is_same_peer_or_self_alias_async(
        &self,
        a: &CanonicalChatId,
        b: &CanonicalChatId,
    ) -> bool {
        if a == b || self.self_user_alias(a).as_ref() == Some(b) {
            return true;
        }
        let a = a.clone();
        let b = b.clone();
        self.storage
            .run_blocking(move |s| s.chat_migration_counterparts(&a))
            .await
            .is_ok_and(|twins| twins.contains(&b))
    }

    async fn ensure_filter_allowed_async(
        &self,
        peer_id: &CanonicalChatId,
    ) -> Result<(), SecurityError> {
        let filter = self.filter.clone();
        let peer_id = peer_id.clone();
        self.storage
            .run_blocking(move |_| filter.ensure_allowed(&peer_id))
            .await
    }

    async fn filter_messages_async(
        &self,
        messages: Vec<Message>,
    ) -> Result<Vec<Message>, SecurityError> {
        let filter = self.filter.clone();
        self.storage
            .run_blocking(move |_| filter.filter_messages(messages))
            .await
    }

    /// Returns the `"me"` <-> `self_user_id` alias for `id` when `self_user_id` has been cached.
    pub fn self_user_alias(&self, id: &CanonicalChatId) -> Option<CanonicalChatId> {
        let guard = self.self_user_id.read().ok()?;
        let self_id = guard.as_ref()?;
        if *id == CanonicalChatId::me() {
            Some(self_id.clone())
        } else if id == self_id {
            Some(CanonicalChatId::me())
        } else {
            None
        }
    }

    /// Returns the active immutable configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Returns the underlying SQLite storage handle.
    pub fn storage(&self) -> &Arc<Storage> {
        &self.storage
    }

    /// Returns the underlying Telegram backend handle.
    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }

    /// Returns the file path sandbox validator.
    pub fn paths(&self) -> &PathSandbox {
        &self.paths
    }

    /// Returns the rolling-window rate limiter.
    pub fn rate_limiter(&self) -> &RateLimiter {
        &self.rate_limiter
    }

    /// Returns the structural read-blacklist filter guard.
    pub fn filter(&self) -> &ReadBlacklistGuard {
        &self.filter
    }

    /// Returns the effective outgoing signature, preferring a persisted runtime override over static config.
    pub fn effective_signature(&self) -> Result<SignatureConfig, SecurityError> {
        Ok(self
            .storage
            .get_signature_override()?
            .unwrap_or_else(|| self.config.signature.clone()))
    }

    /// Asynchronously returns the effective outgoing signature on Tokio's blocking pool.
    pub async fn effective_signature_async(&self) -> Result<SignatureConfig, SecurityError> {
        let fallback = self.config.signature.clone();
        Ok(self
            .storage
            .run_blocking(|s| s.get_signature_override())
            .await?
            .unwrap_or(fallback))
    }

    /// Returns the effective destination whitelist mode, preferring a persisted runtime override over static config.
    pub fn effective_whitelist_mode(&self) -> Result<WhitelistMode, SecurityError> {
        Ok(self
            .storage
            .get_whitelist_mode_override()?
            .unwrap_or(self.config.whitelist_mode))
    }

    /// Asynchronously returns the effective destination whitelist mode on Tokio's blocking pool.
    pub async fn effective_whitelist_mode_async(&self) -> Result<WhitelistMode, SecurityError> {
        let fallback = self.config.whitelist_mode;
        Ok(self
            .storage
            .run_blocking(|s| s.get_whitelist_mode_override())
            .await?
            .unwrap_or(fallback))
    }

    /// Computes the active tool set as `enabled_tools ∩ hard_ceiling`.
    pub fn effective_enabled_tools(&self) -> Result<BTreeSet<String>, SecurityError> {
        let base = match self.storage.get_enabled_tools()? {
            Some(configured) => configured,
            None => tools::default_enabled_tools(),
        };
        Ok(self.filter_tools_by_hard_ceiling(base))
    }

    /// Asynchronously computes the active tool set as `enabled_tools ∩ hard_ceiling`.
    pub async fn effective_enabled_tools_async(&self) -> Result<BTreeSet<String>, SecurityError> {
        let base = match self.storage.run_blocking(|s| s.get_enabled_tools()).await? {
            Some(configured) => configured,
            None => tools::default_enabled_tools(),
        };
        Ok(self.filter_tools_by_hard_ceiling(base))
    }

    fn filter_tools_by_hard_ceiling(&self, base: BTreeSet<String>) -> BTreeSet<String> {
        base.into_iter()
            .filter(|name| {
                tools::find_tool(name)
                    .is_some_and(|meta| self.config.hard_ceiling.contains(&meta.tier))
            })
            .collect()
    }

    fn check_tool_metadata(&self, tool_name: &str) -> Result<&'static ToolMeta, SecurityError> {
        let meta = tools::find_tool(tool_name).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::UnknownTool,
                format!("unknown tool: {tool_name}"),
            )
        })?;

        if !self.config.hard_ceiling.contains(&meta.tier) {
            return Err(SecurityError::new(
                SecurityReason::HardCeilingExceeded,
                format!(
                    "tool '{}' requires tier '{}' which is blocked by hard_ceiling",
                    meta.name, meta.tier
                ),
            ));
        }

        Ok(meta)
    }

    /// Returns this account's live upload links.
    pub fn uploads(&self) -> &UploadLinks {
        &self.uploads
    }

    /// Authorizes minting or using an upload link: `create_upload_link` must be enabled and not
    /// paused, and at least one tool that reads the outbox must be enabled too.
    pub async fn authorize_upload_async(&self) -> Result<(), SecurityError> {
        self.authorize_tool_and_check_paused_async(CREATE_UPLOAD_LINK_TOOL)
            .await?;
        let enabled = self.effective_enabled_tools_async().await?;
        if !OUTBOX_TOOLS.iter().any(|name| enabled.contains(*name)) {
            return Err(SecurityError::new(
                SecurityReason::ToolDisabled,
                format!(
                    "uploads need an enabled tool that sends files: {}",
                    OUTBOX_TOOLS.join(", ")
                ),
            ));
        }
        Ok(())
    }

    /// Validates that `tool_name` exists, falls within `hard_ceiling`, and is enabled.
    pub fn authorize_tool(&self, tool_name: &str) -> Result<&'static ToolMeta, SecurityError> {
        let meta = self.check_tool_metadata(tool_name)?;
        let enabled = self.effective_enabled_tools()?;
        if !enabled.contains(meta.name) {
            return Err(SecurityError::new(
                SecurityReason::ToolDisabled,
                format!("tool '{}' is disabled", meta.name),
            ));
        }
        Ok(meta)
    }

    /// Asynchronously validates that `tool_name` exists, falls within `hard_ceiling`, and is enabled.
    pub async fn authorize_tool_async(
        &self,
        tool_name: &str,
    ) -> Result<&'static ToolMeta, SecurityError> {
        let meta = self.check_tool_metadata(tool_name)?;
        let enabled = self.effective_enabled_tools_async().await?;
        if !enabled.contains(meta.name) {
            return Err(SecurityError::new(
                SecurityReason::ToolDisabled,
                format!("tool '{}' is disabled", meta.name),
            ));
        }
        Ok(meta)
    }

    fn build_denial_audit_event(
        tool_name: &str,
        target_peer: Option<&str>,
        err: &SecurityError,
    ) -> Option<AuditEvent> {
        if !is_auditable_denial_reason(err.reason) {
            return None;
        }
        let event_type = if err.reason == SecurityReason::UsernameMismatch {
            "username_mismatch".to_string()
        } else {
            format!("deny_{}", err.reason.as_str())
        };
        let high_risk = matches!(
            err.reason,
            SecurityReason::UsernameMismatch
                | SecurityReason::PathForbidden
                | SecurityReason::HardCeilingExceeded
                | SecurityReason::SafeDeleteViolation
                | SecurityReason::ReadBlacklisted
        );
        let mut event = AuditEvent::new(
            event_type,
            crate::storage::truncate_utf8(tool_name, crate::storage::MAX_AUDIT_FIELD_BYTES),
        )
        .with_reason(err.reason)
        .with_high_risk(high_risk)
        .with_details(serde_json::json!({
            "message": crate::storage::truncate_utf8(&err.message, DENIAL_MESSAGE_AUDIT_BYTES)
        }));
        if let Some(peer) = target_peer.map(str::trim).filter(|s| !s.is_empty()) {
            event = event.with_target_peer(crate::storage::truncate_utf8(
                peer,
                crate::storage::MAX_AUDIT_FIELD_BYTES,
            ));
        }
        Some(event)
    }

    /// Best-effort persistence of policy denial audit events (`deny_*` and `username_mismatch`).
    pub fn record_denial_audit(
        &self,
        tool_name: &str,
        target_peer: Option<&str>,
        err: &SecurityError,
    ) {
        if let Some(event) = Self::build_denial_audit_event(tool_name, target_peer, err)
            && self.storage.record_audit(&event).is_ok()
        {
            let _ = DENIAL_AUDIT_RECORDED.try_with(|flag| flag.set(true));
        }
    }

    /// Asynchronously persists policy denial audit events on Tokio's blocking pool.
    pub async fn record_denial_audit_async(
        &self,
        tool_name: &str,
        target_peer: Option<&str>,
        err: &SecurityError,
    ) {
        if let Some(event) = Self::build_denial_audit_event(tool_name, target_peer, err)
            && self
                .storage
                .run_blocking(move |s| s.record_audit(&event))
                .await
                .is_ok()
        {
            let _ = DENIAL_AUDIT_RECORDED.try_with(|flag| flag.set(true));
        }
    }

    /// Cancels every pending scheduled send for this account via the backend's scheduled-delete
    /// path. Sends that cannot be cancelled stay recorded (and listed) and are reported in the
    /// result. Always records a `scheduled_sends_cancelled` audit event.
    pub async fn cancel_pending_scheduled_sends(
        &self,
    ) -> Result<ScheduledCancelReport, SecurityError> {
        let now_ms = Timestamp::now().as_millisecond();
        let pending = self
            .storage
            .run_blocking(move |s| s.list_pending_scheduled_sends(now_ms))
            .await?;
        let mut report = ScheduledCancelReport {
            pending: pending.len(),
            ..ScheduledCancelReport::default()
        };
        let mut by_chat: std::collections::BTreeMap<CanonicalChatId, Vec<i64>> =
            std::collections::BTreeMap::new();
        for record in pending {
            by_chat
                .entry(record.chat_id)
                .or_default()
                .push(record.message_id);
        }
        for (chat_id, message_ids) in by_chat {
            match self
                .backend
                .delete_scheduled_messages(&chat_id, &message_ids)
                .await
            {
                Ok(_) => {
                    let chat_id_owned = chat_id.clone();
                    let ids_owned = message_ids.clone();
                    self.storage
                        .run_blocking(move |s| s.remove_scheduled_sends(&chat_id_owned, &ids_owned))
                        .await?;
                    report.cancelled += message_ids.len();
                }
                Err(err) => report.failed.push(ScheduledCancelFailure {
                    chat_id,
                    message_ids,
                    error: crate::storage::truncate_utf8(&err.message, DENIAL_MESSAGE_AUDIT_BYTES),
                }),
            }
        }
        if report.pending > 0 {
            let audit_event = AuditEvent::new("scheduled_sends_cancelled", "settings_api")
                .with_high_risk(true)
                .with_details(serde_json::json!({
                    "pending": report.pending,
                    "cancelled": report.cancelled,
                    "failed_chats": report.failed.len(),
                    "failed_message_count": report
                        .failed
                        .iter()
                        .map(|f| f.message_ids.len())
                        .sum::<usize>(),
                }));
            let _ = self
                .storage
                .run_blocking(move |s| s.record_audit(&audit_event))
                .await;
        }
        Ok(report)
    }

    fn audit_denial_result<T>(
        &self,
        tool_name: &str,
        target_peer: Option<&str>,
        result: Result<T, SecurityError>,
    ) -> Result<T, SecurityError> {
        if let Err(ref err) = result {
            self.record_denial_audit(tool_name, target_peer, err);
        }
        result
    }

    async fn audit_denial_result_async<T>(
        &self,
        tool_name: &str,
        target_peer: Option<&str>,
        result: Result<T, SecurityError>,
    ) -> Result<T, SecurityError> {
        if let Err(ref err) = result {
            self.record_denial_audit_async(tool_name, target_peer, err)
                .await;
        }
        result
    }

    /// Checks tool authorization, `Send`-tier kill-switch, optional peer access, and auditability,
    /// returning both the tool metadata and the resolved canonical target ID (if any).
    pub async fn check_tool_gate_resolved(
        &self,
        tool_name: &str,
        target: Option<&PeerRef>,
    ) -> Result<(&'static ToolMeta, Option<CanonicalChatId>), SecurityError> {
        let res = self.check_tool_gate_resolved_inner(tool_name, target).await;
        let target_str = target.map(ToString::to_string);
        self.audit_denial_result_async(tool_name, target_str.as_deref(), res)
            .await
    }

    async fn authorize_tool_and_check_paused_async(
        &self,
        tool_name: &str,
    ) -> Result<&'static ToolMeta, SecurityError> {
        let meta = self.check_tool_metadata(tool_name)?;
        let (configured_tools, sending_paused) = self
            .storage
            .run_blocking(move |s| {
                let configured = s.get_enabled_tools()?;
                let paused = if meta.tier == ToolTier::Send {
                    s.is_sending_paused()?
                } else {
                    false
                };
                Ok((configured, paused))
            })
            .await?;

        let base = configured_tools.unwrap_or_else(tools::default_enabled_tools);
        let enabled = self.filter_tools_by_hard_ceiling(base);
        if !enabled.contains(meta.name) {
            return Err(SecurityError::new(
                SecurityReason::ToolDisabled,
                format!("tool '{}' is disabled", meta.name),
            ));
        }
        if sending_paused {
            return Err(SecurityError::new(
                SecurityReason::SendingPaused,
                "sending is paused via persistent kill-switch",
            ));
        }
        Ok(meta)
    }

    async fn check_tool_gate_resolved_inner(
        &self,
        tool_name: &str,
        target: Option<&PeerRef>,
    ) -> Result<(&'static ToolMeta, Option<CanonicalChatId>), SecurityError> {
        self.refresh_self_user_id().await?;
        let meta = self
            .authorize_tool_and_check_paused_async(tool_name)
            .await?;

        let resolved_id = match target {
            Some(peer) => {
                if meta.tier == ToolTier::Send {
                    Some(self.resolve_and_check_send_destination(peer).await?)
                } else {
                    Some(self.resolve_and_check_read_peer(peer).await?)
                }
            }
            None => None,
        };

        if meta.tier != ToolTier::Read {
            let mut event = AuditEvent::new("gate_check", meta.name).with_high_risk(meta.high_risk);
            if let Some(ref peer_id) = resolved_id {
                event = event.with_target_peer(peer_id.as_str());
            }
            self.storage
                .run_blocking(move |s| s.record_audit(&event))
                .await?;
        }

        Ok((meta, resolved_id))
    }

    /// Checks tool authorization, `Send`-tier kill-switch, optional peer access, and auditability.
    pub async fn check_tool_gate(
        &self,
        tool_name: &str,
        target: Option<&PeerRef>,
    ) -> Result<&'static ToolMeta, SecurityError> {
        let (meta, _) = self.check_tool_gate_resolved(tool_name, target).await?;
        Ok(meta)
    }

    /// Resolves a peer reference and checks both `read_blacklist` and `send_whitelist` pinning.
    pub async fn resolve_and_check_send_destination(
        &self,
        peer: &PeerRef,
    ) -> Result<CanonicalChatId, SecurityError> {
        self.refresh_self_user_id().await?;
        let whitelist_mode = self.effective_whitelist_mode_async().await?;
        match peer {
            PeerRef::Username(uname) => {
                let resolved = self.backend.resolve_username(uname).await?;
                self.ensure_target_migration_checked(&resolved.chat_id)
                    .await?;
                self.ensure_filter_allowed_async(&resolved.chat_id).await?;

                if let Some(ref live_uname) = resolved.username {
                    let live_norm = normalize_handle(live_uname);
                    let expected_norm = normalize_handle(uname);
                    if !live_norm.eq_ignore_ascii_case(expected_norm) {
                        return Err(SecurityError::new(
                            SecurityReason::UsernameMismatch,
                            format!(
                                "resolved peer {} reported username @{live_norm} instead of @{expected_norm}",
                                resolved.chat_id
                            ),
                        ));
                    }
                }

                if whitelist_mode == WhitelistMode::Strict {
                    self.verify_whitelisted_username_async(uname, &resolved.chat_id)
                        .await?;
                }

                Ok(resolved.chat_id)
            }
            PeerRef::Id(id) => {
                self.ensure_target_migration_checked(id).await?;
                self.ensure_filter_allowed_async(id).await?;
                if whitelist_mode == WhitelistMode::Strict {
                    self.verify_whitelisted_id_async(id).await?;
                }
                Ok(id.clone())
            }
            PeerRef::Me => {
                let me = CanonicalChatId::me();
                self.ensure_filter_allowed_async(&me).await?;
                if whitelist_mode == WhitelistMode::Strict {
                    self.verify_whitelisted_id_async(&me).await?;
                }
                Ok(me)
            }
        }
    }

    /// Fails closed with `DestinationMissing` when `peer` is `None`, then runs send destination checks.
    pub async fn resolve_optional_send_destination(
        &self,
        peer: Option<&PeerRef>,
    ) -> Result<CanonicalChatId, SecurityError> {
        let peer = peer.ok_or_else(|| {
            SecurityError::new(
                SecurityReason::DestinationMissing,
                "destination peer is required",
            )
        })?;
        self.resolve_and_check_send_destination(peer).await
    }

    /// Sends a formatted message through the full fail-closed security pipeline.
    pub async fn send_message(
        &self,
        to: &PeerRef,
        text: &str,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
    ) -> Result<SendOutcome, SecurityError> {
        self.send_message_at(
            to,
            text,
            parse_mode,
            reply_to_message_id,
            Timestamp::now().as_millisecond(),
        )
        .await
    }

    /// Sends a formatted message using an explicit millisecond timestamp for deterministic tests.
    pub async fn send_message_at(
        &self,
        to: &PeerRef,
        text: &str,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let res = self
            .send_message_at_inner(to, text, parse_mode, reply_to_message_id, now_ms)
            .await;
        let target_str = to.to_string();
        self.audit_denial_result_async("send_message", Some(&target_str), res)
            .await
    }

    async fn send_message_at_inner(
        &self,
        to: &PeerRef,
        text: &str,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let (meta, chat_id) = self.authorize_send_tool("send_message", to).await?;
        let signature = self.effective_signature_async().await?;
        let formatted =
            prepare_outgoing_text(text, parse_mode, &signature, MessageTargetKind::Message)?;

        let details = serde_json::json!({
            "char_count": formatted.text.chars().count(),
            "entity_count": formatted.entities.len(),
            "signature_applied": formatted.signature_applied,
            "reply_to": reply_to_message_id,
        });

        let msg_ids = self
            .execute_rate_limited_send(
                meta,
                &chat_id,
                SendSlots::single(now_ms),
                details,
                true,
                || async {
                    let id = self
                        .backend
                        .send_message(
                            &chat_id,
                            &formatted.text,
                            &formatted.entities,
                            reply_to_message_id,
                        )
                        .await?;
                    Ok(vec![id])
                },
            )
            .await?;

        Ok(SendOutcome::single(
            chat_id,
            msg_ids[0],
            now_ms / 1000,
            formatted.signature_applied,
        ))
    }

    /// Sends a sandboxed media file with optional caption through the security pipeline.
    pub async fn send_media(
        &self,
        to: &PeerRef,
        file_path: &Path,
        caption: Option<&str>,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
    ) -> Result<SendOutcome, SecurityError> {
        self.send_media_at(
            to,
            file_path,
            caption,
            parse_mode,
            reply_to_message_id,
            Timestamp::now().as_millisecond(),
        )
        .await
    }

    /// Sends a sandboxed media file using an explicit millisecond timestamp.
    pub async fn send_media_at(
        &self,
        to: &PeerRef,
        file_path: &Path,
        caption: Option<&str>,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let res = self
            .send_media_at_inner(
                to,
                file_path,
                caption,
                parse_mode,
                reply_to_message_id,
                now_ms,
            )
            .await;
        let target_str = to.to_string();
        self.audit_denial_result_async("send_media", Some(&target_str), res)
            .await
    }

    async fn send_media_at_inner(
        &self,
        to: &PeerRef,
        file_path: &Path,
        caption: Option<&str>,
        parse_mode: ParseMode,
        reply_to_message_id: Option<i64>,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let (meta, chat_id) = self.authorize_send_tool("send_media", to).await?;
        let paths = self.paths.clone();
        let file_path_owned = file_path.to_path_buf();
        let max_bytes = self.config.media_max_bytes;
        let safe_path = tokio::task::spawn_blocking(move || {
            paths.validate_outbox_read_with_max_bytes(&file_path_owned, max_bytes)
        })
        .await
        .map_err(|err| {
            SecurityError::new(
                SecurityReason::StorageError,
                format!("blocking path validation failed: {err}"),
            )
        })??;
        let signature = self.effective_signature_async().await?;
        let formatted = prepare_outgoing_text(
            caption.unwrap_or(""),
            parse_mode,
            &signature,
            MessageTargetKind::Caption,
        )?;
        let caption_opt = if formatted.text.is_empty() {
            None
        } else {
            Some(formatted.text.as_str())
        };

        let details = serde_json::json!({
            "file_name": safe_path.file_name().and_then(|n| n.to_str()),
            "caption_chars": formatted.text.chars().count(),
            "signature_applied": formatted.signature_applied,
            "reply_to": reply_to_message_id,
        });

        let msg_ids = self
            .execute_rate_limited_send(
                meta,
                &chat_id,
                SendSlots::single(now_ms),
                details,
                true,
                || async {
                    let id = self
                        .backend
                        .send_media(
                            &chat_id,
                            &safe_path,
                            caption_opt,
                            &formatted.entities,
                            reply_to_message_id,
                        )
                        .await?;
                    Ok(vec![id])
                },
            )
            .await?;

        Ok(SendOutcome::single(
            chat_id,
            msg_ids[0],
            now_ms / 1000,
            formatted.signature_applied,
        ))
    }

    /// Edits an existing outgoing message through the security pipeline.
    pub async fn edit_message(
        &self,
        chat: &PeerRef,
        message_id: i64,
        text: &str,
        parse_mode: ParseMode,
    ) -> Result<SendOutcome, SecurityError> {
        self.edit_message_at(
            chat,
            message_id,
            text,
            parse_mode,
            Timestamp::now().as_millisecond(),
        )
        .await
    }

    /// Edits an existing outgoing message using an explicit millisecond timestamp.
    pub async fn edit_message_at(
        &self,
        chat: &PeerRef,
        message_id: i64,
        text: &str,
        parse_mode: ParseMode,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let res = self
            .edit_message_at_inner(chat, message_id, text, parse_mode, now_ms)
            .await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("edit_message", Some(&target_str), res)
            .await
    }

    async fn edit_message_at_inner(
        &self,
        chat: &PeerRef,
        message_id: i64,
        text: &str,
        parse_mode: ParseMode,
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        let (meta, chat_id) = self.authorize_send_tool("edit_message", chat).await?;
        let signature = self.effective_signature_async().await?;
        let formatted =
            prepare_outgoing_text(text, parse_mode, &signature, MessageTargetKind::Message)?;

        let details = serde_json::json!({
            "message_id": message_id,
            "char_count": formatted.text.chars().count(),
            "signature_applied": formatted.signature_applied,
        });

        self.ensure_message_not_blacklisted(&chat_id, message_id)
            .await?;

        self.execute_rate_limited_send(
            meta,
            &chat_id,
            SendSlots::single(now_ms),
            details,
            false,
            || async {
                self.backend
                    .edit_message(&chat_id, message_id, &formatted.text, &formatted.entities)
                    .await?;
                Ok(vec![message_id])
            },
        )
        .await?;

        Ok(SendOutcome::single(
            chat_id,
            message_id,
            now_ms / 1000,
            formatted.signature_applied,
        ))
    }

    /// Forwards messages from a non-blacklisted source chat to a whitelisted destination chat.
    pub async fn forward_messages(
        &self,
        from_chat: &PeerRef,
        to_chat: &PeerRef,
        message_ids: &[i64],
    ) -> Result<SendOutcome, SecurityError> {
        self.forward_messages_at(
            from_chat,
            to_chat,
            message_ids,
            Timestamp::now().as_millisecond(),
        )
        .await
    }

    /// Forwards messages using an explicit millisecond timestamp.
    pub async fn forward_messages_at(
        &self,
        from_chat: &PeerRef,
        to_chat: &PeerRef,
        message_ids: &[i64],
        now_ms: i64,
    ) -> Result<SendOutcome, SecurityError> {
        match self
            .forward_messages_at_inner(from_chat, to_chat, message_ids, now_ms)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err((target_peer, err)) => {
                self.record_denial_audit_async("forward_messages", Some(&target_peer), &err)
                    .await;
                Err(err)
            }
        }
    }

    async fn forward_messages_at_inner(
        &self,
        from_chat: &PeerRef,
        to_chat: &PeerRef,
        message_ids: &[i64],
        now_ms: i64,
    ) -> Result<SendOutcome, (String, SecurityError)> {
        let to_label = to_chat.to_string();
        let from_label = from_chat.to_string();
        let (meta, to_chat_id) = self
            .authorize_send_tool("forward_messages", to_chat)
            .await
            .map_err(|err| (to_label.clone(), err))?;
        let from_chat_id = self
            .resolve_and_check_read_peer(from_chat)
            .await
            .map_err(|err| (from_label.clone(), err))?;

        if message_ids.is_empty() {
            return Err((
                to_label,
                SecurityError::new(SecurityReason::InvalidInput, "message_ids cannot be empty"),
            ));
        }
        if message_ids.len() > 100 {
            return Err((
                to_label,
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    "cannot forward more than 100 message IDs at once",
                ),
            ));
        }

        // Fail closed if any referenced message is missing or originates from/forwards a blacklisted peer.
        let requested_ids: HashSet<i64> = message_ids.iter().copied().collect();
        let fetched = self
            .backend
            .get_messages_by_id(&from_chat_id, message_ids)
            .await
            .map_err(|err| (from_label.clone(), err))?;
        let fetched_ids: HashSet<i64> = fetched.iter().map(|m| m.id).collect();
        if let Some(missing_id) = requested_ids.iter().find(|id| !fetched_ids.contains(id)) {
            return Err((
                from_label,
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {missing_id} not found in {from_chat_id}"),
                ),
            ));
        }
        let fetched_len = fetched.len();
        self.ensure_messages_migration_checked(&fetched)
            .await
            .map_err(|err| (from_label.clone(), err))?;
        if self
            .filter_messages_async(fetched)
            .await
            .map_err(|err| (from_label.clone(), err))?
            .len()
            != fetched_len
        {
            return Err((
                from_label,
                SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "cannot forward message touching a blacklisted peer",
                ),
            ));
        }

        let details = serde_json::json!({
            "from_chat_id": from_chat_id.as_str(),
            "count": message_ids.len(),
        });

        // Every forwarded message counts against the rate limit, not just the call.
        let forward_units = u32::try_from(message_ids.len()).unwrap_or(u32::MAX);
        let new_ids = self
            .execute_rate_limited_send(
                meta,
                &to_chat_id,
                SendSlots {
                    now_ms,
                    units: forward_units,
                },
                details,
                true,
                || async {
                    self.backend
                        .forward_messages(&from_chat_id, &to_chat_id, message_ids)
                        .await
                },
            )
            .await
            .map_err(|err| (to_label, err))?;

        Ok(SendOutcome {
            chat_id: to_chat_id,
            message_ids: new_ids,
            timestamp_ts: now_ms / 1000,
            signature_applied: false,
        })
    }

    /// Deletes messages from a chat after enforcing `safe_delete_only` and fail-closed auditing.
    pub async fn delete_messages(
        &self,
        chat: &PeerRef,
        message_ids: &[i64],
        revoke: bool,
    ) -> Result<usize, SecurityError> {
        self.delete_messages_at(chat, message_ids, revoke, Timestamp::now().as_millisecond())
            .await
    }

    /// Deletes messages using an explicit millisecond timestamp for window boundary enforcement.
    pub async fn delete_messages_at(
        &self,
        chat: &PeerRef,
        message_ids: &[i64],
        revoke: bool,
        now_ms: i64,
    ) -> Result<usize, SecurityError> {
        let res = self
            .delete_messages_at_inner(chat, message_ids, revoke, now_ms)
            .await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("delete_messages", Some(&target_str), res)
            .await
    }

    async fn delete_messages_at_inner(
        &self,
        chat: &PeerRef,
        message_ids: &[i64],
        revoke: bool,
        now_ms: i64,
    ) -> Result<usize, SecurityError> {
        self.refresh_self_user_id().await?;
        let meta = self.authorize_tool("delete_messages")?;
        let chat_id = self.resolve_and_check_read_peer(chat).await?;

        if message_ids.is_empty()
            || message_ids.len() > 100
            || message_ids.iter().any(|&id| id <= 0)
        {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "message_ids must contain 1..=100 positive message IDs",
            ));
        }

        if self.config.safe_delete_only {
            let window_ms = i64::try_from(self.config.safe_delete_window_mins)
                .unwrap_or(i64::MAX)
                .saturating_mul(60_000);
            let alias = self.self_user_alias(&chat_id);
            let mut chat_ids: Vec<&CanonicalChatId> = vec![&chat_id];
            if let Some(ref alias_id) = alias {
                chat_ids.push(alias_id);
            }
            let allowed = self.storage.are_all_messages_within_delete_window_aliases(
                &chat_ids,
                message_ids,
                now_ms,
                window_ms,
            )?;
            if !allowed {
                return Err(SecurityError::new(
                    SecurityReason::SafeDeleteViolation,
                    "one or more message IDs were not sent by gramcp within the safe_delete_only window",
                ));
            }
        } else if !self.filter.blacklisted_set()?.is_empty() {
            let fetched = self
                .backend
                .get_messages_by_id(&chat_id, message_ids)
                .await?;
            let fetched_ids: HashSet<i64> = fetched.iter().map(|m| m.id).collect();
            if let Some(missing_id) = message_ids.iter().find(|id| !fetched_ids.contains(id)) {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {missing_id} not found in {chat_id}"),
                ));
            }
            let fetched_len = fetched.len();
            self.ensure_messages_migration_checked(&fetched).await?;
            if self.filter.filter_messages(fetched)?.len() != fetched_len {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    "cannot delete message touching a blacklisted peer",
                ));
            }
        }

        let audit_event = AuditEvent::new("pre_delete", meta.name)
            .with_target_peer(chat_id.as_str())
            .with_high_risk(meta.high_risk)
            .with_details(serde_json::json!({
                "message_ids": message_ids,
                "revoke": revoke,
            }));
        self.storage.record_audit(&audit_event)?;

        self.backend
            .delete_messages(&chat_id, message_ids, revoke)
            .await
    }

    /// Verifies that `message_id` exists in `chat_id` and does not touch `read_blacklist`.
    ///
    /// Fails closed: Telegram does not verify the peer of a message id for private chats and basic
    /// groups, so a message the backend cannot return from `chat_id` (missing or belonging to another
    /// peer) is refused instead of being waved through to a raw peer + id RPC.
    pub async fn ensure_message_not_blacklisted(
        &self,
        chat_id: &CanonicalChatId,
        message_id: i64,
    ) -> Result<(), SecurityError> {
        self.refresh_self_user_id().await?;
        self.ensure_target_migration_checked(chat_id).await?;
        self.ensure_filter_allowed_async(chat_id).await?;
        let msg = match self.backend.get_message_meta(chat_id, message_id).await {
            Ok(msg) => msg,
            Err(err) if err.reason == SecurityReason::InvalidInput => {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("message {message_id} not found in {chat_id}"),
                ));
            }
            Err(err) => return Err(err),
        };
        self.ensure_messages_migration_checked(std::slice::from_ref(&msg))
            .await?;
        if msg.id != message_id || self.filter_messages_async(vec![msg]).await?.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                "message touches a blacklisted peer",
            ));
        }
        Ok(())
    }

    /// Downloads media from a non-blacklisted chat into a sandboxed `inbox_dir` path.
    pub async fn download_media(
        &self,
        chat: &PeerRef,
        message_id: i64,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        let res = self.download_media_inner(chat, message_id, dest_path).await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("get_media", Some(&target_str), res)
            .await
    }

    async fn download_media_inner(
        &self,
        chat: &PeerRef,
        message_id: i64,
        dest_path: &Path,
    ) -> Result<PathBuf, SecurityError> {
        self.refresh_self_user_id().await?;
        let meta = self.authorize_tool_async("get_media").await?;
        let chat_id = self.resolve_and_check_read_peer(chat).await?;
        self.ensure_message_not_blacklisted(&chat_id, message_id)
            .await?;
        let paths = self.paths.clone();
        let dest_owned = dest_path.to_path_buf();
        let safe_dest =
            tokio::task::spawn_blocking(move || paths.validate_inbox_write(&dest_owned))
                .await
                .map_err(|err| {
                    SecurityError::new(
                        SecurityReason::StorageError,
                        format!("blocking path validation failed: {err}"),
                    )
                })??;

        let audit_event = AuditEvent::new("media_download", meta.name)
            .with_target_peer(chat_id.as_str())
            .with_high_risk(meta.high_risk)
            .with_details(serde_json::json!({
                "message_id": message_id,
                "dest": safe_dest.file_name().and_then(|n| n.to_str()),
            }));
        self.storage
            .run_blocking(move |s| s.record_audit(&audit_event))
            .await?;

        self.backend
            .download_media(&chat_id, message_id, &safe_dest)
            .await
    }

    /// Lists dialogs with blacklisted peers stripped before returning.
    pub async fn list_dialogs(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
        let res = self.list_dialogs_inner(limit).await;
        self.audit_denial_result_async("list_chats", None, res)
            .await
    }

    async fn list_dialogs_inner(&self, limit: usize) -> Result<Vec<Dialog>, SecurityError> {
        self.refresh_self_user_id().await?;
        self.authorize_tool_async("list_chats").await?;
        let dialogs = self.backend.list_dialogs(limit).await?;
        self.ensure_targets_migration_checked(dialogs.iter().map(|d| &d.chat_id))
            .await?;
        let filter = self.filter.clone();
        self.storage
            .run_blocking(move |_| filter.filter_dialogs(dialogs))
            .await
    }

    /// Searches dialogs with blacklisted peers stripped before returning.
    pub async fn search_dialogs(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Dialog>, SecurityError> {
        let res = self.search_dialogs_inner(query, limit).await;
        self.audit_denial_result_async("search_chats", None, res)
            .await
    }

    async fn search_dialogs_inner(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Dialog>, SecurityError> {
        self.refresh_self_user_id().await?;
        self.authorize_tool_async("search_chats").await?;
        let dialogs = self.backend.search_dialogs(query, limit).await?;
        self.ensure_targets_migration_checked(dialogs.iter().map(|d| &d.chat_id))
            .await?;
        let filter = self.filter.clone();
        self.storage
            .run_blocking(move |_| filter.filter_dialogs(dialogs))
            .await
    }

    /// Retrieves detailed chat metadata unless the chat is blacklisted.
    pub async fn get_chat_info(&self, chat: &PeerRef) -> Result<ChatInfo, SecurityError> {
        let res = self.get_chat_info_inner(chat).await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("get_chat_info", Some(&target_str), res)
            .await
    }

    async fn get_chat_info_inner(&self, chat: &PeerRef) -> Result<ChatInfo, SecurityError> {
        self.authorize_tool_async("get_chat_info").await?;
        let chat_id = self.resolve_and_check_read_peer(chat).await?;
        self.backend.get_chat_info(&chat_id).await
    }

    /// Retrieves chat members unless the chat is blacklisted, stripping blacklisted members.
    pub async fn get_chat_members(
        &self,
        chat: &PeerRef,
        limit: usize,
    ) -> Result<Vec<ChatMember>, SecurityError> {
        let res = self.get_chat_members_inner(chat, limit).await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("get_chat_members", Some(&target_str), res)
            .await
    }

    async fn get_chat_members_inner(
        &self,
        chat: &PeerRef,
        limit: usize,
    ) -> Result<Vec<ChatMember>, SecurityError> {
        self.authorize_tool_async("get_chat_members").await?;
        let chat_id = self.resolve_and_check_read_peer(chat).await?;
        let members = self.backend.get_chat_members(&chat_id, limit).await?;
        let filter = self.filter.clone();
        self.storage
            .run_blocking(move |_| filter.filter_members(members))
            .await
    }

    /// Reads messages from a chat unless blacklisted, stripping blacklisted senders/forward sources.
    pub async fn read_messages(
        &self,
        chat: &PeerRef,
        limit: usize,
        offset_id: Option<i64>,
    ) -> Result<Vec<Message>, SecurityError> {
        let res = self.read_messages_inner(chat, limit, offset_id).await;
        let target_str = chat.to_string();
        self.audit_denial_result_async("read_messages", Some(&target_str), res)
            .await
    }

    async fn read_messages_inner(
        &self,
        chat: &PeerRef,
        limit: usize,
        offset_id: Option<i64>,
    ) -> Result<Vec<Message>, SecurityError> {
        self.authorize_tool_async("read_messages").await?;
        let chat_id = self.resolve_and_check_read_peer(chat).await?;
        let messages = self
            .backend
            .read_messages(&chat_id, limit, offset_id)
            .await?;
        self.ensure_messages_migration_checked(&messages).await?;
        self.filter_messages_async(messages).await
    }

    /// Searches messages while blocking blacklisted targets and stripping blacklisted hits.
    pub async fn search_messages(
        &self,
        chat: Option<&PeerRef>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Message>, SecurityError> {
        let res = self.search_messages_inner(chat, query, limit).await;
        let target_str = chat.map(ToString::to_string);
        self.audit_denial_result_async("search_messages", target_str.as_deref(), res)
            .await
    }

    async fn search_messages_inner(
        &self,
        chat: Option<&PeerRef>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Message>, SecurityError> {
        self.refresh_self_user_id().await?;
        self.authorize_tool_async("search_messages").await?;
        let chat_id = match chat {
            Some(peer) => Some(self.resolve_and_check_read_peer(peer).await?),
            None => None,
        };
        let messages = self
            .backend
            .search_messages(chat_id.as_ref(), query, limit)
            .await?;
        self.ensure_messages_migration_checked(&messages).await?;
        self.filter_messages_async(messages).await
    }

    /// Lists saved drafts with blacklisted chats stripped before returning.
    pub async fn get_drafts(&self) -> Result<Vec<DraftMessage>, SecurityError> {
        let res = self.get_drafts_inner().await;
        self.audit_denial_result_async("get_drafts", None, res)
            .await
    }

    async fn get_drafts_inner(&self) -> Result<Vec<DraftMessage>, SecurityError> {
        self.refresh_self_user_id().await?;
        self.authorize_tool_async("get_drafts").await?;
        let drafts = self.backend.get_drafts().await?;
        self.ensure_targets_migration_checked(drafts.iter().map(|d| &d.chat_id))
            .await?;
        let filter = self.filter.clone();
        self.storage
            .run_blocking(move |_| filter.filter_drafts(drafts))
            .await
    }

    /// Returns a local server status summary without wrapping in `[external data]`.
    pub fn status_snapshot(&self) -> Result<serde_json::Value, SecurityError> {
        let res = self.status_snapshot_inner();
        self.audit_denial_result("status", None, res)
    }

    /// Asynchronously returns a local server status summary without blocking Tokio workers.
    pub async fn status_snapshot_async(&self) -> Result<serde_json::Value, SecurityError> {
        let res = self.status_snapshot_inner_async().await;
        self.audit_denial_result_async("status", None, res).await
    }

    fn status_snapshot_inner(&self) -> Result<serde_json::Value, SecurityError> {
        self.authorize_tool("status")?;
        let sending_paused = self.storage.is_sending_paused()?;
        let enabled_tools = self.effective_enabled_tools()?;
        let whitelist_mode = self.effective_whitelist_mode()?;
        self.format_status_snapshot(sending_paused, enabled_tools.len(), whitelist_mode)
    }

    async fn status_snapshot_inner_async(&self) -> Result<serde_json::Value, SecurityError> {
        self.authorize_tool_async("status").await?;
        let sending_paused = self.storage.run_blocking(|s| s.is_sending_paused()).await?;
        let enabled_tools = self.effective_enabled_tools_async().await?;
        let whitelist_mode = self.effective_whitelist_mode_async().await?;
        self.format_status_snapshot(sending_paused, enabled_tools.len(), whitelist_mode)
    }

    fn format_status_snapshot(
        &self,
        sending_paused: bool,
        enabled_tool_count: usize,
        whitelist_mode: WhitelistMode,
    ) -> Result<serde_json::Value, SecurityError> {
        let snapshot = serde_json::json!({
            "account": self.account_id.as_str(),
            "sending_paused": sending_paused,
            "enabled_tool_count": enabled_tool_count,
            "whitelist_mode": whitelist_mode,
            "safe_delete_only": self.config.safe_delete_only,
            "safe_delete_window_mins": self.config.safe_delete_window_mins,
        });
        self.render_tool_output("status", &snapshot)
    }

    /// Serializes a tool output payload, wrapping external Telegram data in `[external data]`.
    pub fn render_tool_output<T: Serialize>(
        &self,
        tool_name: &str,
        payload: &T,
    ) -> Result<serde_json::Value, SecurityError> {
        wrap_external_data_json(tool_name, payload)
    }

    /// Fails closed with `SendingPaused` when the persistent sending kill-switch is active.
    pub fn ensure_sending_not_paused(&self) -> Result<(), SecurityError> {
        if self.storage.is_sending_paused()? {
            return Err(SecurityError::new(
                SecurityReason::SendingPaused,
                "sending is paused via persistent kill-switch",
            ));
        }
        Ok(())
    }

    /// Asynchronously fails closed with `SendingPaused` when the persistent sending kill-switch is active.
    pub async fn ensure_sending_not_paused_async(&self) -> Result<(), SecurityError> {
        if self.storage.run_blocking(|s| s.is_sending_paused()).await? {
            return Err(SecurityError::new(
                SecurityReason::SendingPaused,
                "sending is paused via persistent kill-switch",
            ));
        }
        Ok(())
    }

    async fn authorize_send_tool(
        &self,
        tool_name: &str,
        to: &PeerRef,
    ) -> Result<(&'static ToolMeta, CanonicalChatId), SecurityError> {
        let meta = self
            .authorize_tool_and_check_paused_async(tool_name)
            .await?;
        let chat_id = self.resolve_and_check_send_destination(to).await?;
        Ok((meta, chat_id))
    }

    async fn resolve_and_check_read_peer(
        &self,
        peer: &PeerRef,
    ) -> Result<CanonicalChatId, SecurityError> {
        self.refresh_self_user_id().await?;
        let chat_id = match peer {
            PeerRef::Id(id) => id.clone(),
            PeerRef::Me => CanonicalChatId::me(),
            PeerRef::Username(uname) => self.backend.resolve_username(uname).await?.chat_id,
        };
        self.ensure_target_migration_checked(&chat_id).await?;
        self.ensure_filter_allowed_async(&chat_id).await?;
        Ok(chat_id)
    }

    /// Finds the whitelist entry for `id`, its `"me"`/self alias, or its basic-group migration twin.
    async fn whitelisted_entry_for_async(
        &self,
        id: &CanonicalChatId,
    ) -> Result<Option<PinnedChat>, SecurityError> {
        let id_owned = id.clone();
        let alias = self.self_user_alias(id);
        self.storage
            .run_blocking(move |s| {
                if let Some(entry) = s.get_whitelisted_chat(&id_owned)? {
                    return Ok(Some(entry));
                }
                if let Some(ref alias_id) = alias
                    && let Some(entry) = s.get_whitelisted_chat(alias_id)?
                {
                    return Ok(Some(entry));
                }
                for counterpart in s.chat_migration_counterparts(&id_owned)? {
                    if let Some(entry) = s.get_whitelisted_chat(&counterpart)? {
                        return Ok(Some(entry));
                    }
                }
                Ok(None)
            })
            .await
    }

    async fn verify_whitelisted_id_async(&self, id: &CanonicalChatId) -> Result<(), SecurityError> {
        if self.whitelisted_entry_for_async(id).await?.is_some() {
            return Ok(());
        }
        Err(SecurityError::new(
            SecurityReason::NotWhitelisted,
            format!("destination {id} is not in send_whitelist"),
        ))
    }

    async fn verify_whitelisted_username_async(
        &self,
        uname: &str,
        resolved_id: &CanonicalChatId,
    ) -> Result<(), SecurityError> {
        let uname_owned = uname.to_string();
        let by_username = self
            .storage
            .run_blocking(move |s| s.find_whitelisted_by_username(&uname_owned))
            .await?;
        if by_username.len() > 1 {
            return Err(SecurityError::new(
                SecurityReason::DestinationAmbiguous,
                format!("multiple whitelisted entries match pinned username @{uname}"),
            ));
        }
        if let Some(pinned) = by_username.first() {
            if !self
                .is_same_peer_or_self_alias_async(&pinned.peer_id, resolved_id)
                .await
            {
                return Err(SecurityError::new(
                    SecurityReason::UsernameMismatch,
                    format!(
                        "username @{uname} resolved to {} instead of pinned peer {}",
                        resolved_id, pinned.peer_id
                    ),
                ));
            }
            return Ok(());
        }

        let by_id = self
            .whitelisted_entry_for_async(resolved_id)
            .await?
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::NotWhitelisted,
                    format!("destination @{uname} ({resolved_id}) is not in send_whitelist"),
                )
            })?;

        if let Some(ref pinned_uname) = by_id.pinned_username {
            let pinned_norm = normalize_handle(pinned_uname);
            let expected_norm = normalize_handle(uname);
            if !pinned_norm.eq_ignore_ascii_case(expected_norm) {
                return Err(SecurityError::new(
                    SecurityReason::UsernameMismatch,
                    format!(
                        "destination {} is pinned to @{pinned_norm}, not @{expected_norm}",
                        resolved_id
                    ),
                ));
            }
        }

        Ok(())
    }

    async fn execute_rate_limited_send<F, Fut>(
        &self,
        meta: &'static ToolMeta,
        chat_id: &CanonicalChatId,
        slots: SendSlots,
        details: serde_json::Value,
        record_sent: bool,
        op: F,
    ) -> Result<Vec<i64>, SecurityError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<i64>, SecurityError>>,
    {
        self.refresh_self_user_id().await?;
        let SendSlots { now_ms, units } = slots;
        let mut permit = self
            .rate_limiter
            .reserve_at_async(chat_id, now_ms, units)
            .await?;

        let audit_event = AuditEvent::new("pre_send", meta.name)
            .with_target_peer(chat_id.as_str())
            .with_high_risk(meta.high_risk)
            .with_details(details);
        if let Err(err) = self
            .storage
            .run_blocking(move |s| s.record_audit(&audit_event))
            .await
        {
            let _ = permit.rollback_async().await;
            return Err(err);
        }

        permit.disarm_drop_rollback();
        match op().await {
            Ok(msg_ids) => {
                permit.commit()?;
                if record_sent && !msg_ids.is_empty() {
                    let chat_id_owned = chat_id.clone();
                    let ids_owned = msg_ids.clone();
                    self.storage
                        .run_blocking(move |s| {
                            for msg_id in &ids_owned {
                                s.record_sent_message(&chat_id_owned, *msg_id, now_ms)?;
                            }
                            Ok(())
                        })
                        .await?;
                }
                Ok(msg_ids)
            }
            Err(err) => {
                let _ = permit.rollback_async().await;
                Err(err)
            }
        }
    }
}

/// Rate-limit cost of one outgoing action: its timestamp and the number of messages it sends.
#[derive(Debug, Clone, Copy)]
struct SendSlots {
    now_ms: i64,
    units: u32,
}

impl SendSlots {
    fn single(now_ms: i64) -> Self {
        Self { now_ms, units: 1 }
    }
}

/// How long a completed basic-group migration probe stays valid before it is repeated.
const MIGRATION_PROBE_TTL: Duration = Duration::from_secs(300);

/// Delay before retrying a migration probe that failed upstream.
const MIGRATION_PROBE_RETRY: Duration = Duration::from_secs(60);

/// Scheduled sends that could not be cancelled for one chat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduledCancelFailure {
    pub chat_id: CanonicalChatId,
    pub message_ids: Vec<i64>,
    pub error: String,
}

/// Outcome of cancelling pending scheduled sends when the kill-switch is enabled.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScheduledCancelReport {
    /// Number of pending scheduled sends found before cancelling.
    pub pending: usize,
    /// Number of scheduled sends deleted upstream and forgotten locally.
    pub cancelled: usize,
    /// Chats whose scheduled sends are still pending because upstream deletion failed.
    pub failed: Vec<ScheduledCancelFailure>,
}

/// Maximum bytes of a denial message copied into an audit row.
const DENIAL_MESSAGE_AUDIT_BYTES: usize = 512;

fn is_auditable_denial_reason(reason: SecurityReason) -> bool {
    matches!(
        reason,
        SecurityReason::UnknownTool
            | SecurityReason::ToolDisabled
            | SecurityReason::HardCeilingExceeded
            | SecurityReason::ReadBlacklisted
            | SecurityReason::NotWhitelisted
            | SecurityReason::UsernameMismatch
            | SecurityReason::DestinationAmbiguous
            | SecurityReason::PathForbidden
            | SecurityReason::RateLimitExceeded
            | SecurityReason::SendingPaused
            | SecurityReason::SafeDeleteViolation
    )
}

fn normalize_handle(raw: &str) -> &str {
    raw.trim().trim_start_matches('@')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;

    #[test]
    fn effective_signature_prefers_storage_override_over_static_config() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let cfg = Config::default();
        let policy = PolicyEngine::new(cfg.clone(), Arc::clone(&storage), backend);

        assert_eq!(policy.effective_signature().unwrap(), cfg.signature);

        let override_sig = SignatureConfig {
            enabled: true,
            text: "\n\n-- Override".to_string(),
            opt_out_token: "[quiet]".to_string(),
            collapse_label: "[bot]".to_string(),
        };
        storage.set_signature_override(&override_sig).unwrap();
        assert_eq!(policy.effective_signature().unwrap(), override_sig);

        storage.clear_signature_override().unwrap();
        assert_eq!(policy.effective_signature().unwrap(), cfg.signature);
    }

    #[tokio::test]
    async fn effective_whitelist_mode_prefers_storage_override_and_fails_closed() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let cfg = Config {
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        let policy = PolicyEngine::new(cfg, Arc::clone(&storage), backend);

        assert_eq!(
            policy.effective_whitelist_mode().unwrap(),
            WhitelistMode::Strict
        );
        assert_eq!(
            policy.effective_whitelist_mode_async().await.unwrap(),
            WhitelistMode::Strict
        );

        storage
            .set_whitelist_mode_override(WhitelistMode::Off)
            .unwrap();
        assert_eq!(
            policy.effective_whitelist_mode().unwrap(),
            WhitelistMode::Off
        );
        assert_eq!(
            policy.effective_whitelist_mode_async().await.unwrap(),
            WhitelistMode::Off
        );

        storage.clear_whitelist_mode_override().unwrap();
        assert_eq!(
            policy.effective_whitelist_mode().unwrap(),
            WhitelistMode::Strict
        );

        // Corrupt storage value must never silently fall back to Off; must propagate StorageError.
        storage
            .set_setting("whitelist_mode_override", "broken")
            .unwrap();
        let sync_err = policy.effective_whitelist_mode().unwrap_err();
        assert_eq!(sync_err.reason, SecurityReason::StorageError);
        let async_err = policy.effective_whitelist_mode_async().await.unwrap_err();
        assert_eq!(async_err.reason, SecurityReason::StorageError);
    }

    #[tokio::test]
    async fn runtime_whitelist_mode_override_toggles_send_authorization_per_account() {
        let root = Arc::new(Storage::open_in_memory().unwrap());
        let personal_storage = Arc::new(root.for_account(AccountId::parse("personal").unwrap()));
        let work_storage = Arc::new(root.for_account(AccountId::parse("work").unwrap()));
        let backend = Arc::new(MockBackend::new());

        let mut cfg = Config {
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        cfg.hard_ceiling.insert(crate::types::ToolTier::Send);

        let personal = PolicyEngine::new(
            cfg.clone(),
            Arc::clone(&personal_storage),
            Arc::clone(&backend),
        );
        let work = PolicyEngine::new(cfg, Arc::clone(&work_storage), Arc::clone(&backend));

        let target = PeerRef::Id(CanonicalChatId::parse("777777").unwrap());

        // Initially strict on both accounts: unwhitelisted send fails.
        let err = personal
            .send_message(&target, "hi", crate::types::ParseMode::Plain, None)
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::NotWhitelisted);

        // Flipping personal -> off allows non-whitelisted send immediately, while work stays strict.
        personal_storage
            .set_whitelist_mode_override(WhitelistMode::Off)
            .unwrap();
        personal
            .send_message(&target, "hi", crate::types::ParseMode::Plain, None)
            .await
            .expect("personal should allow non-whitelisted send when override is off");
        let work_err = work
            .send_message(&target, "hi", crate::types::ParseMode::Plain, None)
            .await
            .unwrap_err();
        assert_eq!(work_err.reason, SecurityReason::NotWhitelisted);

        // Status snapshot reflects effective whitelist_mode immediately.
        assert_eq!(personal.status_snapshot().unwrap()["whitelist_mode"], "off");
        assert_eq!(work.status_snapshot().unwrap()["whitelist_mode"], "strict");

        // Flipping personal back to strict blocks immediately again.
        personal_storage
            .set_whitelist_mode_override(WhitelistMode::Strict)
            .unwrap();
        let blocked_again = personal
            .send_message(&target, "hi2", crate::types::ParseMode::Plain, None)
            .await
            .unwrap_err();
        assert_eq!(blocked_again.reason, SecurityReason::NotWhitelisted);
    }

    #[test]
    fn status_snapshot_includes_bound_account_id() {
        let root_storage = Arc::new(Storage::open_in_memory().unwrap());
        let work_id = AccountId::parse("work").unwrap();
        let scoped_storage = Arc::new(root_storage.for_account(work_id.clone()));
        let backend = Arc::new(MockBackend::new());
        let policy = PolicyEngine::new(Config::default(), scoped_storage, backend);

        assert_eq!(policy.account_id(), &work_id);
        let snap = policy.status_snapshot().unwrap();
        assert_eq!(snap["account"], "work");
    }

    #[tokio::test]
    async fn check_tool_gate_resolved_returns_canonical_id_and_skips_non_policy_audit() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let alice = CanonicalChatId::parse("1001").unwrap();
        backend.set_username_mapping(
            "alice",
            crate::types::ResolvedPeer {
                chat_id: alice.clone(),
                kind: crate::types::PeerKind::User,
                username: Some("alice".to_string()),
                active_usernames: Vec::new(),
                title: "Alice".to_string(),
            },
        );
        storage
            .add_whitelisted_chat(
                &crate::types::PinnedChat::new(alice.clone())
                    .with_username("alice")
                    .unwrap(),
                1_000,
            )
            .unwrap();
        let policy = PolicyEngine::new(Config::default(), Arc::clone(&storage), backend);

        let (meta, resolved) = policy
            .check_tool_gate_resolved("send_message", Some(&PeerRef::parse("@alice").unwrap()))
            .await
            .unwrap();
        assert_eq!(meta.name, "send_message");
        assert_eq!(resolved, Some(alice));

        // Non-denial errors such as InvalidInput or UpstreamError must NOT create deny_* rows.
        policy.record_denial_audit(
            "send_message",
            Some("1001"),
            &SecurityError::new(SecurityReason::InvalidInput, "bad input"),
        );
        policy.record_denial_audit(
            "send_message",
            Some("1001"),
            &SecurityError::new(SecurityReason::UpstreamError, "upstream down"),
        );
        assert!(
            storage
                .list_audit_events_filtered(Some("deny_*"), 10)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn refresh_self_user_id_fails_closed_when_blacklist_non_empty() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let engine = PolicyEngine::new(
            Config::default(),
            Arc::clone(&storage),
            Arc::clone(&backend),
        );

        // Empty blacklist allows fallback without self_user_id (both Err and Ok(None)).
        backend.set_self_user_id(None);
        assert!(engine.list_dialogs(10).await.is_ok());

        backend.set_fail_next_self_user_id(Some(SecurityError::new(
            SecurityReason::UpstreamError,
            "backend unavailable",
        )));
        assert!(engine.list_dialogs(10).await.is_ok());

        // Non-empty blacklist fails closed when self_user_id RPC returns Ok(None) or errors.
        storage
            .add_blacklisted_chat(&CanonicalChatId::me(), None, 1_000)
            .unwrap();
        backend.set_self_user_id(None);
        let none_err = engine.list_dialogs(10).await.unwrap_err();
        assert_eq!(none_err.reason, SecurityReason::UpstreamError);

        backend.set_fail_next_self_user_id(Some(SecurityError::new(
            SecurityReason::UpstreamError,
            "backend unavailable",
        )));
        let err = engine.list_dialogs(10).await.unwrap_err();
        assert_eq!(err.reason, SecurityReason::UpstreamError);
    }

    #[tokio::test]
    async fn rate_limit_permit_disarms_drop_rollback_when_send_future_cancelled() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        backend.set_send_delay_ms(500);
        let cfg = Config {
            whitelist_mode: WhitelistMode::Off,
            ..Config::default()
        };
        let engine = PolicyEngine::new(cfg, Arc::clone(&storage), backend);

        let cancel_err = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            engine.send_message_at(
                &PeerRef::Id(CanonicalChatId::parse("1001").unwrap()),
                "hello [nosig]",
                ParseMode::Plain,
                None,
                100_000,
            ),
        )
        .await;
        assert!(cancel_err.is_err(), "future should time out mid-send");
        assert_eq!(
            engine.rate_limiter().global_hits(100_000).unwrap(),
            1,
            "cancelled send future must keep its rate-limit slot consumed"
        );
    }

    #[tokio::test]
    async fn verify_whitelisted_username_aliases_me_and_self_user_id() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let self_uid = CanonicalChatId::parse("777001").unwrap();
        let backend = Arc::new(MockBackend::new());
        backend.set_self_user_id(Some(self_uid.clone()));
        backend.set_username_mapping(
            "myself",
            crate::types::ResolvedPeer {
                chat_id: self_uid,
                kind: crate::types::PeerKind::User,
                username: Some("myself".to_string()),
                active_usernames: Vec::new(),
                title: "Myself".to_string(),
            },
        );
        storage
            .add_whitelisted_chat(
                &crate::types::PinnedChat::new(CanonicalChatId::me())
                    .with_username("myself")
                    .unwrap(),
                1_000,
            )
            .unwrap();
        let cfg = Config {
            whitelist_mode: WhitelistMode::Strict,
            ..Config::default()
        };
        let engine = PolicyEngine::new(cfg, Arc::clone(&storage), backend);
        let outcome = engine
            .send_message_at(
                &PeerRef::Username("myself".to_string()),
                "hi [nosig]",
                ParseMode::Plain,
                None,
                50_000,
            )
            .await
            .unwrap();
        assert_eq!(outcome.first_message_id(), Some(1));
    }

    #[tokio::test]
    async fn forward_messages_rejects_over_100_ids_and_download_media_blocks_blacklisted_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            whitelist_mode: WhitelistMode::Off,
            inbox_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        std::fs::create_dir_all(dir.path()).unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        backend.set_self_user_id(Some(CanonicalChatId::parse("999000001").unwrap()));
        let engine = PolicyEngine::new(cfg.clone(), Arc::clone(&storage), Arc::clone(&backend));

        let too_many: Vec<i64> = (1..=101).collect();
        let err = engine
            .forward_messages_at(
                &PeerRef::Id(CanonicalChatId::parse("1001").unwrap()),
                &PeerRef::Id(CanonicalChatId::parse("1002").unwrap()),
                &too_many,
                50_000,
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);

        let allowed_chat = CanonicalChatId::parse("1001").unwrap();
        let blocked_sender = CanonicalChatId::parse("9009").unwrap();
        storage
            .add_blacklisted_chat(&blocked_sender, None, 1_000)
            .unwrap();
        backend.push_message(Message {
            id: 55,
            chat_id: allowed_chat.clone(),
            sender_id: Some(blocked_sender),
            sender_name: None,
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 100,
            text: "secret".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        });
        let dl_err = engine
            .download_media(&PeerRef::Id(allowed_chat), 55, Path::new("secret.bin"))
            .await
            .unwrap_err();
        assert_eq!(dl_err.reason, SecurityReason::ReadBlacklisted);
        let _ = &mut cfg;
    }

    #[tokio::test]
    async fn refresh_chat_migrations_probes_due_groups_and_caches_due_timestamps() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());

        let user_id = CanonicalChatId::parse("1001").unwrap();
        storage.add_blacklisted_chat(&user_id, None, 1_000).unwrap();
        storage
            .add_blacklisted_chat(&CanonicalChatId::me(), None, 1_000)
            .unwrap();

        let mut group_ids = Vec::new();
        for i in 1..=6_i64 {
            let gid = CanonicalChatId::from_parts(crate::types::PeerKind::BasicGroup, i).unwrap();
            storage.add_blacklisted_chat(&gid, None, 1_000).unwrap();
            group_ids.push(gid);
        }
        let upgraded = CanonicalChatId::from_parts(crate::types::PeerKind::Channel, 9001).unwrap();
        backend.set_chat_migration(&group_ids[0], &upgraded);

        let engine = PolicyEngine::new(
            Config::default(),
            Arc::clone(&storage),
            Arc::clone(&backend),
        );
        engine.refresh_chat_migrations().await.unwrap();

        assert_eq!(backend.chat_migration_probe_count(), 6);
        assert!(
            storage
                .chat_migration_counterparts(&group_ids[0])
                .unwrap()
                .contains(&upgraded)
        );

        // Second call within TTL must not probe again.
        engine.refresh_chat_migrations().await.unwrap();
        assert_eq!(backend.chat_migration_probe_count(), 6);
    }

    #[tokio::test]
    async fn whitelist_only_migration_probe_error_does_not_fail_closed() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let wl_group = CanonicalChatId::from_parts(crate::types::PeerKind::BasicGroup, 42).unwrap();
        storage
            .add_whitelisted_chat(&PinnedChat::new(wl_group), 1_000)
            .unwrap();
        backend.set_fail_next_migration_probe(Some(SecurityError::new(
            SecurityReason::UpstreamError,
            "transient rpc error",
        )));

        let engine = PolicyEngine::new(
            Config::default(),
            Arc::clone(&storage),
            Arc::clone(&backend),
        );
        engine.refresh_chat_migrations().await.unwrap();
        assert_eq!(backend.chat_migration_probe_count(), 1);
    }

    #[tokio::test]
    async fn uncached_target_supergroup_is_not_cached_and_blocks_once_cached() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::new());
        let old_group =
            CanonicalChatId::from_parts(crate::types::PeerKind::BasicGroup, 77).unwrap();
        let new_group = CanonicalChatId::from_parts(crate::types::PeerKind::Channel, 9077).unwrap();
        storage
            .add_blacklisted_chat(&old_group, None, 1_000)
            .unwrap();

        let engine = PolicyEngine::new(
            Config::default(),
            Arc::clone(&storage),
            Arc::clone(&backend),
        );
        engine.refresh_chat_migrations().await.unwrap();

        backend.set_chat_migration(&old_group, &new_group);
        backend.set_migration_peer_uncached(&new_group, true);

        // Target is uncached, so probing yields Uncached and does not populate the TTL cache.
        engine
            .ensure_target_migration_checked(&new_group)
            .await
            .unwrap();
        assert!(storage.list_chat_migrations().unwrap().is_empty());

        // Once cached, the very next check on the same engine learns the pair and blocks.
        backend.set_migration_peer_uncached(&new_group, false);
        engine
            .ensure_target_migration_checked(&new_group)
            .await
            .unwrap();
        assert!(
            storage
                .chat_migration_counterparts(&new_group)
                .unwrap()
                .contains(&old_group)
        );
    }
}
