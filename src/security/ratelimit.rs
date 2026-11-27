use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use jiff::Timestamp;

use crate::config::RateLimitConfig;
use crate::storage::{RateLimitReservation, Storage};
use crate::types::{CanonicalChatId, SecurityError, SecurityReason};

/// Async callback resolving the authenticated numeric self user ID when uncached.
pub type SelfUserIdResolver = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<Option<CanonicalChatId>, SecurityError>> + Send>>
        + Send
        + Sync,
>;

/// Persistent SQLite-backed rolling-window rate limiter enforcing both global and per-chat caps.
#[derive(Clone)]
pub struct RateLimiter {
    storage: Arc<Storage>,
    config: RateLimitConfig,
    window_ms: i64,
    self_user_id: Arc<RwLock<Option<CanonicalChatId>>>,
    self_user_id_resolver: Option<SelfUserIdResolver>,
}

/// Active rate-limit reservation supporting explicit commit or automatic rollback on drop.
pub struct RateLimitPermit {
    storage: Arc<Storage>,
    reservation: RateLimitReservation,
    committed: bool,
}

impl std::fmt::Debug for RateLimitPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitPermit")
            .field("reservation", &self.reservation)
            .field("committed", &self.committed)
            .finish()
    }
}

impl RateLimitPermit {
    /// Finalizes the reservation so the consumed global and per-chat slots remain persisted.
    pub fn commit(mut self) -> Result<(), SecurityError> {
        self.committed = true;
        Ok(())
    }

    /// Disarms automatic rollback on `Drop` before an irreversible upstream send begins.
    ///
    /// Explicit `rollback()` still reverts the reservation if the send returns `Err`.
    pub fn disarm_drop_rollback(&mut self) {
        self.committed = true;
    }

    /// Cancels the reservation and removes its reserved rows from SQLite.
    pub fn rollback(mut self) -> Result<(), SecurityError> {
        self.committed = true;
        self.storage.rollback_rate_limit(&self.reservation)
    }

    /// Asynchronously cancels the reservation and removes its reserved rows via `run_blocking`.
    pub async fn rollback_async(mut self) -> Result<(), SecurityError> {
        self.committed = true;
        let reservation = self.reservation.clone();
        self.storage
            .run_blocking(move |storage| storage.rollback_rate_limit(&reservation))
            .await
    }
}

impl Drop for RateLimitPermit {
    fn drop(&mut self) {
        if !self.committed {
            self.committed = true;
            let storage = Arc::clone(&self.storage);
            let reservation = self.reservation.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = storage.rollback_rate_limit(&reservation);
                });
            } else {
                let _ = storage.rollback_rate_limit(&reservation);
            }
        }
    }
}

impl RateLimiter {
    /// Default rolling window duration in milliseconds (1 hour).
    pub const DEFAULT_WINDOW_MS: i64 = 3_600_000;

    /// Creates a rolling-window rate limiter backed by `storage`.
    pub fn new(storage: Arc<Storage>, config: RateLimitConfig) -> Self {
        Self::new_with_shared_self_id(storage, config, Arc::new(RwLock::new(None)))
    }

    /// Creates a rate limiter sharing a cached authenticated `self_user_id` slot.
    pub fn new_with_shared_self_id(
        storage: Arc<Storage>,
        config: RateLimitConfig,
        self_user_id: Arc<RwLock<Option<CanonicalChatId>>>,
    ) -> Self {
        Self {
            storage,
            config,
            window_ms: Self::DEFAULT_WINDOW_MS,
            self_user_id,
            self_user_id_resolver: None,
        }
    }

    /// Attaches an async resolver to populate `self_user_id` before computing per-chat buckets.
    pub fn with_self_user_id_resolver(mut self, resolver: SelfUserIdResolver) -> Self {
        self.self_user_id_resolver = Some(resolver);
        self
    }

    /// Updates the cached authenticated self user ID so `"me"` and numeric self IDs share one bucket.
    pub fn set_self_user_id(&self, user_id: Option<CanonicalChatId>) {
        if let Ok(mut guard) = self.self_user_id.write() {
            *guard = user_id.filter(|id| *id != CanonicalChatId::me());
        }
    }

    async fn ensure_self_user_id_async(&self) -> Result<(), SecurityError> {
        {
            let guard = self.self_user_id.read().map_err(|_| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "self_user_id cache lock poisoned",
                )
            })?;
            if guard.is_some() {
                return Ok(());
            }
        }
        if let Some(ref resolver) = self.self_user_id_resolver
            && let Some(id) = resolver().await?
            && id != CanonicalChatId::me()
        {
            let mut guard = self.self_user_id.write().map_err(|_| {
                SecurityError::new(
                    SecurityReason::UpstreamError,
                    "self_user_id cache lock poisoned",
                )
            })?;
            *guard = Some(id);
        }
        Ok(())
    }

    fn canonical_bucket_id(
        &self,
        chat_id: &CanonicalChatId,
    ) -> Result<CanonicalChatId, SecurityError> {
        let guard = self.self_user_id.read().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "self_user_id cache lock poisoned",
            )
        })?;
        if let Some(ref self_id) = *guard
            && chat_id == self_id
        {
            return Ok(CanonicalChatId::me());
        }
        Ok(chat_id.clone())
    }

    /// Overrides the rolling window duration in milliseconds.
    pub fn with_window_ms(mut self, window_ms: i64) -> Self {
        self.window_ms = window_ms;
        self
    }

    /// Reserves one global slot and one per-chat slot at the current UTC timestamp.
    pub fn reserve(&self, chat_id: &CanonicalChatId) -> Result<RateLimitPermit, SecurityError> {
        self.reserve_at(chat_id, Timestamp::now().as_millisecond(), 1)
    }

    /// Reserves `units` global slots and `units` per-chat slots at the provided timestamp in
    /// milliseconds. Every unit stands for one outgoing message, so a forward of N messages or an
    /// album of N files consumes N units. The reservation is all-or-nothing.
    pub fn reserve_at(
        &self,
        chat_id: &CanonicalChatId,
        now_ms: i64,
        units: u32,
    ) -> Result<RateLimitPermit, SecurityError> {
        let bucket_id = self.canonical_bucket_id(chat_id)?;
        let reservation = self.storage.reserve_rate_limit(
            &bucket_id,
            now_ms,
            self.window_ms,
            self.config.global_per_hour,
            self.config.per_chat_per_hour,
            units,
        )?;
        Ok(RateLimitPermit {
            storage: Arc::clone(&self.storage),
            reservation,
            committed: false,
        })
    }

    /// Asynchronously reserves `units` global and per-chat slots on Tokio's blocking pool.
    pub async fn reserve_at_async(
        &self,
        chat_id: &CanonicalChatId,
        now_ms: i64,
        units: u32,
    ) -> Result<RateLimitPermit, SecurityError> {
        self.ensure_self_user_id_async().await?;
        let bucket_id = self.canonical_bucket_id(chat_id)?;
        let window_ms = self.window_ms;
        let global_per_hour = self.config.global_per_hour;
        let per_chat_per_hour = self.config.per_chat_per_hour;
        let reservation = self
            .storage
            .run_blocking(move |storage| {
                storage.reserve_rate_limit(
                    &bucket_id,
                    now_ms,
                    window_ms,
                    global_per_hour,
                    per_chat_per_hour,
                    units,
                )
            })
            .await?;
        Ok(RateLimitPermit {
            storage: Arc::clone(&self.storage),
            reservation,
            committed: false,
        })
    }

    /// Returns the number of active global hits within the rolling window ending at `now_ms`.
    pub fn global_hits(&self, now_ms: i64) -> Result<u32, SecurityError> {
        self.storage
            .count_rate_limit_hits("global", now_ms, self.window_ms)
    }

    /// Returns the number of active hits for `chat_id` within the rolling window ending at `now_ms`.
    pub fn chat_hits(&self, chat_id: &CanonicalChatId, now_ms: i64) -> Result<u32, SecurityError> {
        let bucket_id = self.canonical_bucket_id(chat_id)?;
        let bucket = format!("chat:{}", bucket_id.as_str());
        self.storage
            .count_rate_limit_hits(&bucket, now_ms, self.window_ms)
    }

    /// Asynchronously returns the number of active hits for `chat_id` after resolving `self_user_id`.
    pub async fn chat_hits_async(
        &self,
        chat_id: &CanonicalChatId,
        now_ms: i64,
    ) -> Result<u32, SecurityError> {
        self.ensure_self_user_id_async().await?;
        let bucket_id = self.canonical_bucket_id(chat_id)?;
        let bucket = format!("chat:{}", bucket_id.as_str());
        let window_ms = self.window_ms;
        self.storage
            .run_blocking(move |storage| storage.count_rate_limit_hits(&bucket, now_ms, window_ms))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn drop_rolls_back_synchronously_outside_tokio_runtime() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let limiter = RateLimiter::new(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 10,
                per_chat_per_hour: 5,
            },
        );
        let chat = CanonicalChatId::parse("1001").unwrap();
        let permit = limiter.reserve_at(&chat, 1_000, 2).unwrap();
        assert_eq!(limiter.global_hits(1_000).unwrap(), 2);
        drop(permit);
        assert_eq!(limiter.global_hits(1_000).unwrap(), 0);
    }

    #[tokio::test]
    async fn reserve_at_async_rollback_async_and_async_drop_rollback_cleanly() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let limiter = RateLimiter::new(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 10,
                per_chat_per_hour: 5,
            },
        );
        let chat = CanonicalChatId::parse("1002").unwrap();

        let permit = limiter.reserve_at_async(&chat, 2_000, 3).await.unwrap();
        assert_eq!(limiter.global_hits(2_000).unwrap(), 3);
        assert_eq!(limiter.chat_hits(&chat, 2_000).unwrap(), 3);
        permit.rollback_async().await.unwrap();
        assert_eq!(limiter.global_hits(2_000).unwrap(), 0);

        let dropped_permit = limiter.reserve_at_async(&chat, 2_500, 2).await.unwrap();
        assert_eq!(limiter.global_hits(2_500).unwrap(), 2);
        drop(dropped_permit);

        // Async drop dispatches rollback onto Tokio's blocking pool without blocking the worker.
        let mut rolled_back = false;
        for _ in 0..50 {
            if storage
                .run_blocking(|s| {
                    s.count_rate_limit_hits("global", 2_500, RateLimiter::DEFAULT_WINDOW_MS)
                })
                .await
                .unwrap()
                == 0
            {
                rolled_back = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            rolled_back,
            "async drop must roll back rate-limit reservation"
        );
    }

    #[tokio::test]
    async fn poisoned_self_user_id_lock_fails_closed() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let self_slot = Arc::new(RwLock::new(Some(CanonicalChatId::parse("777001").unwrap())));
        let limiter = RateLimiter::new_with_shared_self_id(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 10,
                per_chat_per_hour: 5,
            },
            Arc::clone(&self_slot),
        );

        let slot_for_panic = Arc::clone(&self_slot);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _write = slot_for_panic.write().unwrap();
            panic!("poison self_user_id lock");
        }));

        let chat = CanonicalChatId::parse("1001").unwrap();
        assert_eq!(
            limiter.reserve_at(&chat, 1_000, 1).unwrap_err().reason,
            crate::types::SecurityReason::UpstreamError
        );
        assert_eq!(
            limiter
                .reserve_at_async(&chat, 1_000, 1)
                .await
                .unwrap_err()
                .reason,
            crate::types::SecurityReason::UpstreamError
        );
        assert_eq!(
            limiter.chat_hits(&chat, 1_000).unwrap_err().reason,
            crate::types::SecurityReason::UpstreamError
        );
    }

    #[tokio::test]
    async fn reserve_at_async_resolves_uncached_self_user_id_before_bucketing() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let self_uid = CanonicalChatId::parse("777001").unwrap();
        let resolved_uid = self_uid.clone();
        let limiter = RateLimiter::new(
            Arc::clone(&storage),
            RateLimitConfig {
                global_per_hour: 10,
                per_chat_per_hour: 1,
            },
        )
        .with_self_user_id_resolver(Arc::new(move || {
            let uid = resolved_uid.clone();
            Box::pin(async move { Ok(Some(uid)) })
        }));

        let p1 = limiter.reserve_at_async(&self_uid, 5_000, 1).await.unwrap();
        p1.commit().unwrap();

        let err = limiter
            .reserve_at_async(&CanonicalChatId::me(), 5_100, 1)
            .await
            .unwrap_err();
        assert_eq!(err.reason, crate::types::SecurityReason::RateLimitExceeded);
        assert_eq!(limiter.chat_hits(&self_uid, 5_100).unwrap(), 1);
        assert_eq!(limiter.chat_hits(&CanonicalChatId::me(), 5_100).unwrap(), 1);
    }
}
