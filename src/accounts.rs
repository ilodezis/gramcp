use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use jiff::Timestamp;

use crate::backend::TelegramBackend;
use crate::config::{Config, ResolvedAccount, ResolvedAccounts};
use crate::security::PolicyEngine;
use crate::storage::Storage;
use crate::types::{AccountId, AuditEvent, SecurityError, SecurityReason};

/// Factory callback constructing an isolated backend instance for an account alias and resolved config.
pub type BackendFactory<B> =
    Arc<dyn Fn(&AccountId, &Config) -> Result<Arc<B>, SecurityError> + Send + Sync>;

/// Optional lifecycle callback invoked when a backend is replaced or removed from `AccountRegistry`.
pub type BackendDisconnectHook<B> = Arc<dyn Fn(&B) + Send + Sync>;

/// Runtime registry entry pairing a configured account alias with its isolated `PolicyEngine`.
pub struct AccountEntry<B: TelegramBackend> {
    pub id: AccountId,
    pub display_name: String,
    pub policy: Arc<PolicyEngine<B>>,
}

impl<B: TelegramBackend> Clone for AccountEntry<B> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            display_name: self.display_name.clone(),
            policy: Arc::clone(&self.policy),
        }
    }
}

impl<B: TelegramBackend> fmt::Debug for AccountEntry<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountEntry")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .finish_non_exhaustive()
    }
}

/// Multi-account runtime registry resolving account aliases fail-closed to isolated policy engines.
pub struct AccountRegistry<B: TelegramBackend> {
    default_account: AccountId,
    accounts: Arc<RwLock<BTreeMap<AccountId, AccountEntry<B>>>>,
    static_accounts: BTreeSet<AccountId>,
    static_configs: BTreeMap<AccountId, Config>,
    static_display_names: BTreeMap<AccountId, String>,
    root_config: Config,
    root_storage: Arc<Storage>,
    backend_factory: Option<BackendFactory<B>>,
    disconnect_hook: Option<BackendDisconnectHook<B>>,
    lifecycle_lock: Arc<Mutex<()>>,
}

impl<B: TelegramBackend> Clone for AccountRegistry<B> {
    fn clone(&self) -> Self {
        Self {
            default_account: self.default_account.clone(),
            accounts: Arc::clone(&self.accounts),
            static_accounts: self.static_accounts.clone(),
            static_configs: self.static_configs.clone(),
            static_display_names: self.static_display_names.clone(),
            root_config: self.root_config.clone(),
            root_storage: Arc::clone(&self.root_storage),
            backend_factory: self.backend_factory.clone(),
            disconnect_hook: self.disconnect_hook.clone(),
            lifecycle_lock: Arc::clone(&self.lifecycle_lock),
        }
    }
}

impl<B: TelegramBackend> fmt::Debug for AccountRegistry<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snapshot = self
            .accounts
            .read()
            .map(|guard| guard.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        f.debug_struct("AccountRegistry")
            .field("default_account", &self.default_account)
            .field("accounts", &snapshot)
            .field("static_accounts", &self.static_accounts)
            .finish_non_exhaustive()
    }
}

impl<B: TelegramBackend> AccountRegistry<B> {
    /// Wraps a single `PolicyEngine` as a single-account registry.
    pub fn single(policy: Arc<PolicyEngine<B>>) -> Self {
        let id = policy.account_id().clone();
        let display_name = id.as_str().to_string();
        let root_config = policy.config().clone();
        let root_storage = Arc::clone(policy.storage());
        let mut static_accounts = BTreeSet::new();
        static_accounts.insert(id.clone());
        let mut static_configs = BTreeMap::new();
        static_configs.insert(id.clone(), root_config.clone());
        let mut static_display_names = BTreeMap::new();
        static_display_names.insert(id.clone(), display_name.clone());
        let mut accounts = BTreeMap::new();
        accounts.insert(
            id.clone(),
            AccountEntry {
                id: id.clone(),
                display_name,
                policy,
            },
        );
        Self {
            default_account: id,
            accounts: Arc::new(RwLock::new(accounts)),
            static_accounts,
            static_configs,
            static_display_names,
            root_config,
            root_storage,
            backend_factory: None,
            disconnect_hook: None,
            lifecycle_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Constructs a validated `AccountRegistry` from explicit static entries and a default alias.
    pub fn new(
        root_config: Config,
        root_storage: Arc<Storage>,
        default_account: AccountId,
        entries: Vec<AccountEntry<B>>,
    ) -> Result<Self, SecurityError> {
        if entries.is_empty() {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                "account registry requires at least one account",
            ));
        }

        let mut accounts = BTreeMap::new();
        let mut static_accounts = BTreeSet::new();
        let mut static_configs = BTreeMap::new();
        let mut static_display_names = BTreeMap::new();
        for entry in entries {
            let id = entry.id.clone();
            let acct_cfg = entry.policy.config().clone();
            let entry_name = entry.display_name.clone();
            if accounts.insert(id.clone(), entry).is_some() {
                return Err(SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("duplicate account entry: {id}"),
                ));
            }
            static_accounts.insert(id.clone());
            static_configs.insert(id.clone(), acct_cfg);
            static_display_names.insert(id, entry_name);
        }

        if !accounts.contains_key(&default_account) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("default account '{default_account}' is not registered"),
            ));
        }

        Ok(Self {
            default_account,
            accounts: Arc::new(RwLock::new(accounts)),
            static_accounts,
            static_configs,
            static_display_names,
            root_config,
            root_storage,
            backend_factory: None,
            disconnect_hook: None,
            lifecycle_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Resolves static TOML accounts and persisted SQLite dynamic accounts, building backends via `make_backend`.
    pub fn from_config_with_factory<F>(
        root_config: Config,
        root_storage: Arc<Storage>,
        make_backend: F,
    ) -> Result<Self, SecurityError>
    where
        F: Fn(&AccountId, &Config) -> Result<Arc<B>, SecurityError> + Send + Sync + 'static,
    {
        root_config.validate()?;
        let factory: BackendFactory<B> = Arc::new(make_backend);
        let resolved = root_config.resolve_accounts()?;

        let mut accounts = BTreeMap::new();
        let mut static_accounts = BTreeSet::new();
        let mut static_configs = BTreeMap::new();
        let mut static_display_names = BTreeMap::new();

        for acc in resolved.accounts {
            let scoped_storage = Arc::new(root_storage.for_account(acc.id.clone()));
            let backend = factory(&acc.id, &acc.config)?;
            let policy = Arc::new(PolicyEngine::new_for_account(
                acc.id.clone(),
                acc.config.clone(),
                scoped_storage,
                backend,
            ));
            static_accounts.insert(acc.id.clone());
            static_configs.insert(acc.id.clone(), acc.config);
            static_display_names.insert(acc.id.clone(), acc.display_name.clone());
            accounts.insert(
                acc.id.clone(),
                AccountEntry {
                    id: acc.id,
                    display_name: acc.display_name,
                    policy,
                },
            );
        }

        let dynamic_records = root_storage.list_dynamic_accounts()?;
        for dyn_acc in dynamic_records {
            // Static TOML declarations always win so TOML hard_ceiling and overrides cannot be bypassed.
            if static_accounts.contains(&dyn_acc.account_id) {
                continue;
            }
            let dyn_cfg =
                derive_dynamic_account_config(&root_config, &static_configs, &dyn_acc.account_id)?;
            let scoped_storage = Arc::new(root_storage.for_account(dyn_acc.account_id.clone()));
            let backend = factory(&dyn_acc.account_id, &dyn_cfg)?;
            let policy = Arc::new(PolicyEngine::new_for_account(
                dyn_acc.account_id.clone(),
                dyn_cfg,
                scoped_storage,
                backend,
            ));
            let display_name = if dyn_acc.display_name.trim().is_empty() {
                dyn_acc.account_id.as_str().to_string()
            } else {
                dyn_acc.display_name
            };
            accounts.insert(
                dyn_acc.account_id.clone(),
                AccountEntry {
                    id: dyn_acc.account_id,
                    display_name,
                    policy,
                },
            );
        }

        Ok(Self {
            default_account: resolved.default_account,
            accounts: Arc::new(RwLock::new(accounts)),
            static_accounts,
            static_configs,
            static_display_names,
            root_config,
            root_storage,
            backend_factory: Some(factory),
            disconnect_hook: None,
            lifecycle_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Attaches a lifecycle hook called when an account backend is replaced or removed.
    pub fn with_disconnect_hook<D>(mut self, hook: D) -> Self
    where
        D: Fn(&B) + Send + Sync + 'static,
    {
        self.disconnect_hook = Some(Arc::new(hook));
        self
    }

    /// Attaches a backend factory for registries constructed via `single` or `new`.
    pub fn with_backend_factory<F>(mut self, make_backend: F) -> Self
    where
        F: Fn(&AccountId, &Config) -> Result<Arc<B>, SecurityError> + Send + Sync + 'static,
    {
        self.backend_factory = Some(Arc::new(make_backend));
        self
    }

    /// Returns the default account alias.
    pub fn default_account(&self) -> &AccountId {
        &self.default_account
    }

    /// Returns a cloned registry entry for the default account, failing closed if absent during reload.
    pub fn try_default_entry(&self) -> Result<AccountEntry<B>, SecurityError> {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .get(&self.default_account)
            .cloned()
            .ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    format!(
                        "default account '{}' is temporarily unavailable during reload",
                        self.default_account
                    ),
                )
            })
    }

    /// Returns a cloned registry entry for the default account.
    pub fn default_entry(&self) -> AccountEntry<B> {
        self.try_default_entry()
            .expect("default_account must always exist in AccountRegistry")
    }

    /// Looks up a cloned account entry by validated `AccountId`.
    pub fn get(&self, id: &AccountId) -> Option<AccountEntry<B>> {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .get(id)
            .cloned()
    }

    /// Resolves an optional account alias fail-closed, falling back to `default_account` when `None` or blank.
    pub fn resolve(&self, alias: Option<&str>) -> Result<AccountEntry<B>, SecurityError> {
        let target_id = match alias {
            Some(raw) if !raw.trim().is_empty() => AccountId::parse(raw)?,
            _ => return self.try_default_entry(),
        };
        self.get(&target_id).ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("unknown account alias: {target_id}"),
            )
        })
    }

    /// Returns cloned snapshots of all registered account entries in alias order.
    pub fn entries(&self) -> Vec<AccountEntry<B>> {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// Returns all registered account aliases in sorted order.
    pub fn account_ids(&self) -> Vec<AccountId> {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .keys()
            .cloned()
            .collect()
    }

    /// Returns the number of registered accounts.
    pub fn len(&self) -> usize {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .len()
    }

    /// Returns true if no accounts are registered.
    pub fn is_empty(&self) -> bool {
        self.accounts
            .read()
            .expect("accounts RwLock poisoned")
            .is_empty()
    }

    /// Returns true when more than one account is registered.
    pub fn is_multi_account(&self) -> bool {
        self.len() > 1
    }

    /// Returns true when `id` was declared in static TOML configuration and cannot be dynamically removed.
    pub fn is_static_account(&self, id: &AccountId) -> bool {
        self.static_accounts.contains(id)
    }

    /// Returns the effective `Config` for `id`: exact static TOML config if static, else server-derived dynamic config.
    pub fn account_config_for(&self, id: &AccountId) -> Result<Config, SecurityError> {
        if let Some(cfg) = self.static_configs.get(id) {
            return Ok(cfg.clone());
        }
        self.build_dynamic_account_config(id)
    }

    /// Derives a fail-closed dynamic account configuration strictly inheriting root policy ceilings and server-side session path.
    pub fn build_dynamic_account_config(&self, id: &AccountId) -> Result<Config, SecurityError> {
        derive_dynamic_account_config(&self.root_config, &self.static_configs, id)
    }

    /// Disconnects and removes any existing runtime entry for `id` before replacing its session database.
    ///
    /// Returns `true` if an entry existed and was disconnected/removed, or `false` if absent.
    pub fn disconnect_existing_for_reload(&self, id: &AccountId) -> bool {
        let _lifecycle_guard = self
            .lifecycle_lock
            .lock()
            .expect("accounts lifecycle lock poisoned");
        let previous = {
            let mut guard = self.accounts.write().expect("accounts RwLock poisoned");
            guard.remove(id)
        };
        let Some(old) = previous else {
            return false;
        };
        if let Some(ref hook) = self.disconnect_hook {
            hook(old.policy.backend());
        }
        drop(old);
        true
    }

    /// Hot-adds or hot-reloads an account backend and policy engine without server restart.
    pub fn add_or_reload_account(
        &self,
        id: &AccountId,
        display_name: Option<&str>,
    ) -> Result<AccountEntry<B>, SecurityError> {
        let _lifecycle_guard = self
            .lifecycle_lock
            .lock()
            .expect("accounts lifecycle lock poisoned");
        let factory = self.backend_factory.as_ref().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                "backend factory is not configured for hot-reload",
            )
        })?;

        let is_static = self.static_accounts.contains(id);
        let (acct_cfg, resolved_display_name) = if is_static {
            let static_cfg = self.static_configs.get(id).cloned().ok_or_else(|| {
                SecurityError::new(
                    SecurityReason::InvalidInput,
                    format!("missing static config for account '{id}'"),
                )
            })?;
            let existing_name = self
                .get(id)
                .map(|entry| entry.display_name)
                .or_else(|| self.static_display_names.get(id).cloned())
                .unwrap_or_else(|| id.as_str().to_string());
            (static_cfg, existing_name)
        } else {
            let dyn_cfg = self.build_dynamic_account_config(id)?;
            let name = display_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(120).collect::<String>())
                .or_else(|| self.get(id).map(|entry| entry.display_name))
                .or_else(|| {
                    self.root_storage
                        .list_dynamic_accounts()
                        .ok()
                        .and_then(|list| {
                            list.into_iter()
                                .find(|rec| &rec.account_id == id)
                                .map(|rec| rec.display_name)
                        })
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or_else(|| id.as_str().to_string());
            (dyn_cfg, name)
        };

        let backend = factory(id, &acct_cfg)?;
        if !is_static {
            let now_ms = Timestamp::now().as_millisecond();
            if let Err(err) =
                self.root_storage
                    .upsert_dynamic_account(id, &resolved_display_name, now_ms)
            {
                if let Some(ref hook) = self.disconnect_hook {
                    hook(&backend);
                }
                return Err(err);
            }
        }

        let scoped_storage = Arc::new(self.root_storage.for_account(id.clone()));
        let policy = Arc::new(PolicyEngine::new_for_account(
            id.clone(),
            acct_cfg,
            scoped_storage,
            backend,
        ));
        let new_entry = AccountEntry {
            id: id.clone(),
            display_name: resolved_display_name,
            policy,
        };

        let previous = {
            let mut guard = self.accounts.write().expect("accounts RwLock poisoned");
            guard.insert(id.clone(), new_entry.clone())
        };
        if let Some(old) = previous
            && let Some(ref hook) = self.disconnect_hook
        {
            hook(old.policy.backend());
        }

        Ok(new_entry)
    }

    /// Removes a dynamic account from runtime, SQLite persistence, and removes its session database files.
    ///
    /// Also revokes OAuth grants scoped to `account:<alias>` and purges alias-keyed policy rows
    /// (audit history is retained) so a re-added alias starts from a clean slate.
    pub fn remove_dynamic_account(&self, id: &AccountId) -> Result<bool, SecurityError> {
        let _lifecycle_guard = self
            .lifecycle_lock
            .lock()
            .expect("accounts lifecycle lock poisoned");
        if self.static_accounts.contains(id) {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("cannot remove static TOML account '{id}'"),
            ));
        }
        if &self.default_account == id {
            return Err(SecurityError::new(
                SecurityReason::InvalidInput,
                format!("cannot remove default account '{id}'"),
            ));
        }

        let removed_entry = {
            let mut guard = self.accounts.write().expect("accounts RwLock poisoned");
            guard.remove(id)
        };
        if let Some(ref entry) = removed_entry
            && let Some(ref hook) = self.disconnect_hook
        {
            hook(entry.policy.backend());
        }
        let session_path = match removed_entry {
            Some(ref entry) => entry.policy.config().telegram.session_db_path.clone(),
            None => {
                self.build_dynamic_account_config(id)?
                    .telegram
                    .session_db_path
            }
        };
        let had_entry = removed_entry.is_some();
        drop(removed_entry);

        // Revoke account-scoped OAuth grants, purge alias-keyed state, and delete the
        // `dynamic_accounts` row in a single atomic transaction BEFORE removing session files.
        let purge_opt = self
            .root_storage
            .remove_and_purge_dynamic_account(id, Timestamp::now().as_millisecond())?;
        let removed_anything = had_entry || purge_opt.is_some();
        if let Some(purge) = purge_opt {
            let event = AuditEvent::new("account_state_purged", "accounts")
                .with_high_risk(true)
                .with_target_peer(id.as_str())
                .with_details(serde_json::json!({
                    "alias": id.as_str(),
                    "revoked_tokens": purge.revoked_tokens,
                    "invalidated_auth_codes": purge.invalidated_auth_codes,
                }));
            if let Err(err) = self.root_storage.record_global_audit(&event) {
                tracing::warn!(alias = %id, error = %err.message, "failed to audit account state purge");
            }
        }
        if !removed_anything {
            return Ok(false);
        }

        remove_session_files(&session_path)?;

        Ok(true)
    }

    /// Returns the root application configuration.
    pub fn root_config(&self) -> &Config {
        &self.root_config
    }

    /// Returns the root shared SQLite storage handle.
    pub fn root_storage(&self) -> &Arc<Storage> {
        &self.root_storage
    }
}

/// Resolves all static TOML accounts and persisted SQLite dynamic accounts without building backends.
///
/// Static TOML declarations always take precedence over `dynamic_accounts` rows sharing the same alias.
pub fn resolve_all_accounts_with_storage(
    root_config: &Config,
    storage: &Storage,
) -> Result<ResolvedAccounts, SecurityError> {
    let mut resolved = root_config.resolve_accounts()?;
    let mut static_configs = BTreeMap::new();
    for acc in &resolved.accounts {
        static_configs.insert(acc.id.clone(), acc.config.clone());
    }

    for dyn_acc in storage.list_dynamic_accounts()? {
        if static_configs.contains_key(&dyn_acc.account_id) {
            continue;
        }
        let dyn_cfg =
            derive_dynamic_account_config(root_config, &static_configs, &dyn_acc.account_id)?;
        let display_name = if dyn_acc.display_name.trim().is_empty() {
            dyn_acc.account_id.as_str().to_string()
        } else {
            dyn_acc.display_name
        };
        resolved.accounts.push(ResolvedAccount {
            id: dyn_acc.account_id,
            display_name,
            is_default: false,
            config: dyn_cfg,
        });
    }

    Ok(resolved)
}

/// Resolves a single static or dynamic account by optional alias, falling back to the default when `None` or blank.
pub fn resolve_account_with_storage(
    root_config: &Config,
    storage: &Storage,
    alias: Option<&str>,
) -> Result<ResolvedAccount, SecurityError> {
    let resolved = resolve_all_accounts_with_storage(root_config, storage)?;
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

fn derive_dynamic_account_config(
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

pub(crate) fn remove_session_files(session_db_path: &Path) -> Result<(), SecurityError> {
    for suffix in ["", "-wal", "-shm"] {
        let mut raw = session_db_path.as_os_str().to_os_string();
        raw.push(suffix);
        let path = PathBuf::from(raw);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(SecurityError::new(
                SecurityReason::StorageError,
                format!("failed to remove session file {}: {err}", path.display()),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::tempdir;

    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::types::ToolTier;

    #[test]
    fn from_config_builds_isolated_entries_and_resolves_fail_closed() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"
            whitelist_mode = "off"

            [accounts.personal]
            label = "Personal"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());

        let registry =
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap();

        assert!(registry.is_multi_account());
        assert_eq!(registry.len(), 2);
        assert!(!registry.is_empty());
        assert_eq!(registry.default_account().as_str(), "work");
        assert_eq!(registry.default_entry().display_name, "Work");
        assert_eq!(
            registry
                .account_ids()
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>(),
            vec!["personal", "work"]
        );

        assert_eq!(registry.resolve(None).unwrap().id.as_str(), "work");
        assert_eq!(registry.resolve(Some("")).unwrap().id.as_str(), "work");
        assert_eq!(
            registry.resolve(Some("personal")).unwrap().id.as_str(),
            "personal"
        );
        assert_eq!(
            registry.resolve(Some("ghost")).unwrap_err().reason,
            SecurityReason::InvalidInput
        );
        assert_eq!(
            registry.resolve(Some("__global__")).unwrap_err().reason,
            SecurityReason::InvalidInput
        );

        let work = registry.get(&AccountId::parse("work").unwrap()).unwrap();
        let personal = registry
            .get(&AccountId::parse("personal").unwrap())
            .unwrap();
        work.policy.storage().set_sending_paused(true).unwrap();
        assert!(work.policy.storage().is_sending_paused().unwrap());
        assert!(!personal.policy.storage().is_sending_paused().unwrap());
    }

    #[test]
    fn new_rejects_empty_duplicate_and_missing_default() {
        let cfg = Config::default();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let policy = Arc::new(PolicyEngine::new(
            cfg.clone(),
            Arc::clone(&storage),
            Arc::new(MockBackend::new()),
        ));

        let single = AccountRegistry::single(Arc::clone(&policy));
        assert!(!single.is_multi_account());
        assert_eq!(single.len(), 1);
        assert_eq!(single.default_account().as_str(), "default");
        assert!(single.is_static_account(&AccountId::default_account()));

        let empty_err = AccountRegistry::<MockBackend>::new(
            cfg.clone(),
            Arc::clone(&storage),
            AccountId::default_account(),
            Vec::new(),
        )
        .err()
        .unwrap();
        assert_eq!(empty_err.reason, SecurityReason::InvalidInput);

        let dup_entries = vec![
            AccountEntry {
                id: AccountId::default_account(),
                display_name: "A".to_string(),
                policy: Arc::clone(&policy),
            },
            AccountEntry {
                id: AccountId::default_account(),
                display_name: "B".to_string(),
                policy: Arc::clone(&policy),
            },
        ];
        let dup_err = AccountRegistry::new(
            cfg.clone(),
            Arc::clone(&storage),
            AccountId::default_account(),
            dup_entries,
        )
        .err()
        .unwrap();
        assert_eq!(dup_err.reason, SecurityReason::InvalidInput);

        let missing_default_err = AccountRegistry::new(
            cfg,
            storage,
            AccountId::parse("other").unwrap(),
            vec![AccountEntry {
                id: AccountId::default_account(),
                display_name: "Default".to_string(),
                policy,
            }],
        )
        .err()
        .unwrap();
        assert_eq!(missing_default_err.reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn removing_dynamic_account_revokes_scoped_grants_and_readd_starts_clean() {
        use crate::storage::{OAuthAuthCodeRecord, OAuthTokenPair, RefreshOutcome};
        use crate::types::{CanonicalChatId, GLOBAL_ACCOUNT_ID, PinnedChat};

        let dir = tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.telegram.session_db_path = dir.path().join("state/session.db");
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry =
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap();

        let now = Timestamp::now().as_millisecond();
        storage
            .create_oauth_client(
                "client-1",
                Some("Claude"),
                &["https://claude.ai/api/mcp/auth_callback".to_string()],
                now,
            )
            .unwrap();
        let seed_pair = |tag: &str, scope: &str| {
            storage
                .store_oauth_token_pair(&OAuthTokenPair {
                    access_hash: format!("at-{tag}"),
                    refresh_hash: format!("rt-{tag}"),
                    family_id: format!("fam-{tag}"),
                    client_id: "client-1".to_string(),
                    subject: "owner".to_string(),
                    scope: scope.to_string(),
                    access_expires_at_ms: now + 600_000,
                    refresh_expires_at_ms: now + 86_400_000,
                    created_at_ms: now,
                })
                .unwrap();
        };
        seed_pair("work", "mcp:tools account:work");
        seed_pair("work2", "mcp:tools account:work2");
        seed_pair("unscoped", "mcp:tools");
        let seed_code = |tag: &str, scope: &str| {
            storage
                .store_oauth_auth_code(&OAuthAuthCodeRecord {
                    code_hash: format!("code-{tag}"),
                    client_id: "client-1".to_string(),
                    redirect_uri: "https://claude.ai/api/mcp/auth_callback".to_string(),
                    code_challenge: "challenge".to_string(),
                    code_challenge_method: "S256".to_string(),
                    scope: scope.to_string(),
                    subject: "owner".to_string(),
                    expires_at_ms: now + 300_000,
                    used_at_ms: None,
                })
                .unwrap();
        };
        seed_code("work", "mcp:tools account:work");
        seed_code("work2", "account:work2");

        let work_id = AccountId::parse("work").unwrap();
        let entry = registry
            .add_or_reload_account(&work_id, Some("Work"))
            .unwrap();
        let chat = CanonicalChatId::parse("4242").unwrap();
        let work_storage = Arc::clone(entry.policy.storage());
        work_storage
            .add_whitelisted_chat(&PinnedChat::new(chat.clone()), now)
            .unwrap();
        work_storage.add_blacklisted_chat(&chat, None, now).unwrap();
        work_storage.set_sending_paused(true).unwrap();
        work_storage
            .record_audit(&AuditEvent::new("tool_call", "send_message"))
            .unwrap();
        let default_storage = Arc::clone(registry.default_entry().policy.storage());
        default_storage.set_sending_paused(true).unwrap();

        assert!(registry.remove_dynamic_account(&work_id).unwrap());

        // Scoped grants are dead; others are untouched.
        assert!(
            storage
                .verify_oauth_access_token("at-work", now + 1)
                .unwrap()
                .is_none()
        );
        assert!(
            !matches!(
                storage
                    .rotate_oauth_refresh_token(
                        "rt-work",
                        "at-new",
                        "rt-new",
                        now + 600_000,
                        now + 86_400_000,
                        now + 1,
                    )
                    .unwrap(),
                RefreshOutcome::Rotated { .. }
            ),
            "refresh must not resurrect a removed account's grant"
        );
        assert!(
            storage
                .consume_oauth_auth_code("code-work", now + 1)
                .unwrap()
                .is_none()
        );
        for tag in ["work2", "unscoped"] {
            assert!(
                storage
                    .verify_oauth_access_token(&format!("at-{tag}"), now + 1)
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            storage
                .consume_oauth_auth_code("code-work2", now + 1)
                .unwrap()
                .is_some()
        );
        assert!(default_storage.is_sending_paused().unwrap());

        // Purge is audited globally with the revoked token count; per-account audit is retained.
        let purge_events = storage
            .list_all_audit_events_filtered(Some("account_state_purged"), 10)
            .unwrap();
        assert_eq!(purge_events.len(), 1);
        assert_eq!(purge_events[0].account_id, GLOBAL_ACCOUNT_ID);
        assert_eq!(purge_events[0].event.details["alias"], "work");
        assert_eq!(purge_events[0].event.details["revoked_tokens"], 2);
        assert_eq!(purge_events[0].event.details["invalidated_auth_codes"], 1);
        assert_eq!(
            storage
                .for_account(work_id.clone())
                .list_audit_events_strict(Some("tool_call"), 10)
                .unwrap()
                .len(),
            1
        );

        // Re-adding the alias yields default policy state and the old token stays rejected.
        let readded = registry
            .add_or_reload_account(&work_id, Some("Work Again"))
            .unwrap();
        assert!(!readded.policy.storage().is_sending_paused().unwrap());
        assert!(
            readded
                .policy
                .storage()
                .list_whitelisted_chats()
                .unwrap()
                .is_empty()
        );
        assert!(
            readded
                .policy
                .storage()
                .list_blacklisted_chats()
                .unwrap()
                .is_empty()
        );
        assert!(
            storage
                .verify_oauth_access_token("at-work", now + 2)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn dynamic_accounts_inherit_root_policy_preserve_static_toml_and_cleanup_on_remove() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"
            hard_ceiling = ["read", "send"]
            whitelist_mode = "strict"
            safe_delete_only = true
            media_max_bytes = 2000000
            in_memory_media_max_bytes = 500000

            [rate_limit]
            global_per_hour = 42
            per_chat_per_hour = 7

            [signature]
            enabled = true
            text = "\n\n-- Root Sig"
            opt_out_token = "[nosig]"
            collapse_label = "[ai]"

            [accounts.work]
            label = "Work Static"
            hard_ceiling = ["read"]
            whitelist_mode = "off"
            "#,
        )
        .unwrap();
        cfg.state_db_path = dir.path().join("state/state.db");
        cfg.telegram.session_db_path = dir.path().join("state/session.db");
        cfg.telegram.api_id = Some(987654);
        cfg.telegram.api_hash = Some("root-hash-secret".to_string());
        cfg.outbox_dir = dir.path().join("outbox");
        cfg.inbox_dir = Some(dir.path().join("inbox"));
        cfg.bearer_token = Some("r".repeat(32));

        let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
        let work_id = AccountId::parse("work").unwrap();
        let dyn_id = AccountId::parse("dyn_two").unwrap();

        // Seed a shadowed dynamic row matching static `work` plus a valid dynamic `dyn_two`.
        storage
            .upsert_dynamic_account(&work_id, "Spoofed Dynamic Label", 100)
            .unwrap();
        storage
            .upsert_dynamic_account(&dyn_id, "Dynamic Two", 200)
            .unwrap();

        let disconnected = Arc::new(AtomicUsize::new(0));
        let disc_clone = Arc::clone(&disconnected);
        let registry =
            AccountRegistry::from_config_with_factory(cfg.clone(), Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap()
            .with_disconnect_hook(move |b: &MockBackend| {
                b.set_healthy(false);
                disc_clone.fetch_add(1, Ordering::SeqCst);
            });

        // Static TOML override wins over dynamic_accounts table!
        assert!(registry.is_static_account(&work_id));
        let work_entry = registry.get(&work_id).unwrap();
        let old_work_backend = Arc::clone(work_entry.policy.backend());
        assert_eq!(work_entry.display_name, "Work Static");
        assert_eq!(
            work_entry.policy.config().hard_ceiling,
            [ToolTier::Read].into_iter().collect()
        );

        // Dynamic account strictly inherits root policy and derives session_<alias>.db.
        assert!(!registry.is_static_account(&dyn_id));
        let dyn_entry = registry.get(&dyn_id).unwrap();
        assert_eq!(dyn_entry.display_name, "Dynamic Two");
        let dyn_cfg = dyn_entry.policy.config();
        assert_eq!(dyn_cfg.hard_ceiling, cfg.hard_ceiling);
        assert_eq!(dyn_cfg.outbox_dir, cfg.outbox_dir);
        assert_eq!(dyn_cfg.inbox_dir, cfg.inbox_dir);
        assert_eq!(dyn_cfg.media_max_bytes, cfg.media_max_bytes);
        assert_eq!(
            dyn_cfg.in_memory_media_max_bytes,
            cfg.in_memory_media_max_bytes
        );
        assert_eq!(dyn_cfg.whitelist_mode, cfg.whitelist_mode);
        assert_eq!(dyn_cfg.safe_delete_only, cfg.safe_delete_only);
        assert_eq!(dyn_cfg.rate_limit, cfg.rate_limit);
        assert_eq!(dyn_cfg.signature, cfg.signature);
        assert_eq!(dyn_cfg.telegram.api_id, Some(987654));
        assert_eq!(
            dyn_cfg.telegram.api_hash.as_deref(),
            Some("root-hash-secret")
        );
        assert_eq!(
            dyn_cfg.telegram.session_db_path,
            dir.path().join("state/session_dyn_two.db")
        );
        assert!(dyn_cfg.bearer_token.is_none());

        // Reloading static account preserves static hard_ceiling and disconnects previous backend.
        let reloaded_work = registry
            .add_or_reload_account(&work_id, Some("Attempted Rename"))
            .unwrap();
        assert_eq!(reloaded_work.display_name, "Work Static");
        assert_eq!(
            reloaded_work.policy.config().hard_ceiling,
            [ToolTier::Read].into_iter().collect()
        );
        assert!(!old_work_backend.is_healthy());
        assert!(reloaded_work.policy.backend().is_healthy());
        assert_eq!(disconnected.load(Ordering::SeqCst), 1);

        // Adding a new dynamic account hot-inserts into RwLock and SQLite.
        let dyn3_id = AccountId::parse("dyn3").unwrap();
        let dyn3_entry = registry
            .add_or_reload_account(&dyn3_id, Some("Third"))
            .unwrap();
        let dyn3_backend = Arc::clone(dyn3_entry.policy.backend());
        assert_eq!(dyn3_entry.display_name, "Third");
        assert!(registry.get(&dyn3_id).is_some());

        // Removing static or default account fails closed.
        assert_eq!(
            registry
                .remove_dynamic_account(&work_id)
                .unwrap_err()
                .reason,
            SecurityReason::InvalidInput
        );

        // Create session files for dyn3 and remove dyn3 -> deletes DB + WAL/SHM + disconnects.
        let dyn3_session = dir.path().join("state/session_dyn3.db");
        let dyn3_wal = dir.path().join("state/session_dyn3.db-wal");
        let dyn3_shm = dir.path().join("state/session_dyn3.db-shm");
        std::fs::write(&dyn3_session, b"db").unwrap();
        std::fs::write(&dyn3_wal, b"wal").unwrap();
        std::fs::write(&dyn3_shm, b"shm").unwrap();

        assert!(registry.remove_dynamic_account(&dyn3_id).unwrap());
        assert!(!registry.remove_dynamic_account(&dyn3_id).unwrap());
        assert!(registry.get(&dyn3_id).is_none());
        assert!(!dyn3_session.exists());
        assert!(!dyn3_wal.exists());
        assert!(!dyn3_shm.exists());
        assert!(!dyn3_backend.is_healthy());
        assert_eq!(disconnected.load(Ordering::SeqCst), 2);
        assert!(
            storage
                .list_dynamic_accounts()
                .unwrap()
                .iter()
                .all(|rec| rec.account_id != dyn3_id)
        );
    }

    #[test]
    fn resolve_with_storage_merges_dynamic_accounts_prefers_static_and_fails_closed() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"
            hard_ceiling = ["read", "send"]

            [accounts.work]
            label = "Work Static"
            hard_ceiling = ["read"]
            "#,
        )
        .unwrap();
        cfg.state_db_path = dir.path().join("state/state.db");
        cfg.telegram.session_db_path = dir.path().join("state/session.db");

        let storage = Storage::open(&cfg.state_db_path).unwrap();
        let work_id = AccountId::parse("work").unwrap();
        let dyn_id = AccountId::parse("dyn_alias").unwrap();
        let blank_name_id = AccountId::parse("blank_name").unwrap();

        storage
            .upsert_dynamic_account(&work_id, "Dynamic Shadow Attempt", 100)
            .unwrap();
        storage
            .upsert_dynamic_account(&dyn_id, "Dynamic Alias", 200)
            .unwrap();
        storage
            .upsert_dynamic_account(&blank_name_id, "   ", 300)
            .unwrap();

        let all = resolve_all_accounts_with_storage(&cfg, &storage).unwrap();
        assert_eq!(all.default_account.as_str(), "work");
        assert_eq!(all.accounts.len(), 3);

        // Static TOML wins over colliding dynamic_accounts row.
        let resolved_work = resolve_account_with_storage(&cfg, &storage, Some("work")).unwrap();
        assert_eq!(resolved_work.display_name, "Work Static");
        assert_eq!(
            resolved_work.config.hard_ceiling,
            [ToolTier::Read].into_iter().collect()
        );
        assert!(resolved_work.is_default);

        // Blank/None falls back to default_account.
        assert_eq!(
            resolve_account_with_storage(&cfg, &storage, None)
                .unwrap()
                .id
                .as_str(),
            "work"
        );
        assert_eq!(
            resolve_account_with_storage(&cfg, &storage, Some("  "))
                .unwrap()
                .id
                .as_str(),
            "work"
        );

        // Dynamic account inherits root hard_ceiling and derives session_<alias>.db.
        let resolved_dyn = resolve_account_with_storage(&cfg, &storage, Some("dyn_alias")).unwrap();
        assert_eq!(resolved_dyn.display_name, "Dynamic Alias");
        assert!(!resolved_dyn.is_default);
        assert_eq!(resolved_dyn.config.hard_ceiling, cfg.hard_ceiling);
        assert_eq!(
            resolved_dyn.config.telegram.session_db_path,
            dir.path().join("state/session_dyn_alias.db")
        );

        // Blank dynamic display_name falls back to alias.
        let resolved_blank =
            resolve_account_with_storage(&cfg, &storage, Some("blank_name")).unwrap();
        assert_eq!(resolved_blank.display_name, "blank_name");

        // Unknown alias fails closed.
        let unknown_err = resolve_account_with_storage(&cfg, &storage, Some("ghost")).unwrap_err();
        assert_eq!(unknown_err.reason, SecurityReason::InvalidInput);
        assert!(unknown_err.message.contains("unknown account alias"));
    }

    #[test]
    fn disconnect_existing_for_reload_removes_entry_and_invokes_hook() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let disconnected = Arc::new(AtomicUsize::new(0));
        let disc_clone = Arc::clone(&disconnected);
        let registry =
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap()
            .with_disconnect_hook(move |b: &MockBackend| {
                b.set_healthy(false);
                disc_clone.fetch_add(1, Ordering::SeqCst);
            });

        let work_id = AccountId::parse("work").unwrap();
        let missing_id = AccountId::parse("missing").unwrap();
        let old_backend = Arc::clone(registry.get(&work_id).unwrap().policy.backend());

        assert!(!registry.disconnect_existing_for_reload(&missing_id));
        assert_eq!(disconnected.load(Ordering::SeqCst), 0);

        assert!(registry.disconnect_existing_for_reload(&work_id));
        assert_eq!(disconnected.load(Ordering::SeqCst), 1);
        assert!(!old_backend.is_healthy());
        assert!(registry.get(&work_id).is_none());

        assert!(!registry.disconnect_existing_for_reload(&work_id));
        assert_eq!(disconnected.load(Ordering::SeqCst), 1);

        let reloaded = registry.add_or_reload_account(&work_id, None).unwrap();
        assert!(reloaded.policy.backend().is_healthy());
        assert_eq!(disconnected.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn try_default_entry_and_resolve_fail_closed_during_reload_without_panic() {
        let cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"

            [accounts.personal]
            label = "Personal"
            "#,
        )
        .unwrap();
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let registry =
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap();

        let work_id = AccountId::parse("work").unwrap();
        assert!(registry.disconnect_existing_for_reload(&work_id));

        let try_err = registry.try_default_entry().unwrap_err();
        assert_eq!(try_err.reason, SecurityReason::UpstreamError);
        assert_eq!(
            registry.resolve(None).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            registry.resolve(Some("   ")).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            registry.resolve(Some("personal")).unwrap().id.as_str(),
            "personal"
        );

        registry.add_or_reload_account(&work_id, None).unwrap();
        assert_eq!(registry.try_default_entry().unwrap().id, work_id);
        assert_eq!(registry.resolve(None).unwrap().id, work_id);
    }

    #[cfg(windows)]
    #[test]
    fn dynamic_account_rejects_case_and_trailing_dot_space_db_collisions() {
        let dir = tempdir().unwrap();
        let cfg = Config {
            state_db_path: dir.path().join("state/SESSION_work.DB. "),
            telegram: crate::config::TelegramConfig {
                session_db_path: dir.path().join("state/session.db"),
                ..Default::default()
            },
            ..Default::default()
        };

        let work_id = AccountId::parse("work").unwrap();
        let err = derive_dynamic_account_config(&cfg, &BTreeMap::new(), &work_id).unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
        assert!(err.message.contains("collides with state_db_path"));
    }

    #[test]
    fn cloned_registry_shares_live_account_mutations() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::from_toml_str(
            r#"
            default_account = "work"

            [accounts.work]
            label = "Work"
            "#,
        )
        .unwrap();
        cfg.state_db_path = dir.path().join("state/state.db");
        cfg.telegram.session_db_path = dir.path().join("state/session.db");

        let storage = Arc::new(Storage::open(&cfg.state_db_path).unwrap());
        let registry =
            AccountRegistry::from_config_with_factory(cfg, Arc::clone(&storage), |_, _| {
                Ok(Arc::new(MockBackend::new()))
            })
            .unwrap();
        let cloned = registry.clone();

        let dyn_id = AccountId::parse("sales").unwrap();
        registry
            .add_or_reload_account(&dyn_id, Some("Sales"))
            .unwrap();

        let seen = cloned
            .get(&dyn_id)
            .expect("clone must observe account added via original registry");
        assert_eq!(seen.display_name, "Sales");
        assert_eq!(cloned.len(), 2);

        assert!(cloned.remove_dynamic_account(&dyn_id).unwrap());
        assert!(
            registry.get(&dyn_id).is_none(),
            "original registry must observe account removed via clone"
        );
        assert_eq!(registry.len(), 1);
    }
}
