use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use serde::Serialize;

use crate::storage::Storage;
use crate::types::{
    ChatMember, Dialog, DraftMessage, Message, PeerId, SecurityError, SecurityReason,
};

/// Marker prefix for untrusted external content returned by Telegram tools.
pub const EXTERNAL_DATA_TAG: &str = "[external data]";

/// Structured envelope marking untrusted external Telegram payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalDataEnvelope<T> {
    pub classification: &'static str,
    pub tool: String,
    pub payload: T,
}

/// Structural read-blacklist guard operating on typed `CanonicalChatId` / `PeerId`.
#[derive(Clone)]
pub struct ReadBlacklistGuard {
    storage: Arc<Storage>,
    self_user_id: Arc<RwLock<Option<PeerId>>>,
}

impl ReadBlacklistGuard {
    /// Creates a new `ReadBlacklistGuard` backed by `storage`.
    pub fn new(storage: Arc<Storage>) -> Self {
        Self::new_with_shared_self_id(storage, Arc::new(RwLock::new(None)))
    }

    /// Creates a `ReadBlacklistGuard` sharing a cached authenticated `self_user_id` slot.
    pub fn new_with_shared_self_id(
        storage: Arc<Storage>,
        self_user_id: Arc<RwLock<Option<PeerId>>>,
    ) -> Self {
        Self {
            storage,
            self_user_id,
        }
    }

    /// Updates the authenticated self user ID so `"me"` and numeric self IDs alias cleanly.
    pub fn set_self_user_id(&self, user_id: Option<PeerId>) {
        if let Ok(mut guard) = self.self_user_id.write() {
            *guard = user_id.filter(|id| *id != PeerId::me());
        }
    }

    fn read_self_user_id(&self) -> Result<Option<PeerId>, SecurityError> {
        let guard = self.self_user_id.read().map_err(|_| {
            SecurityError::new(
                SecurityReason::UpstreamError,
                "self_user_id cache lock poisoned",
            )
        })?;
        Ok(guard.clone())
    }

    /// Returns the expanded blacklist set with `"me" <-> self_user_id` equivalence applied.
    pub fn blacklisted_set(&self) -> Result<HashSet<PeerId>, SecurityError> {
        let mut set = self.storage.list_blacklisted_chats()?;
        if let Some(ref self_id) = self.read_self_user_id()?
            && *self_id != PeerId::me()
        {
            if set.contains(&PeerId::me()) {
                set.insert(self_id.clone());
            } else if set.contains(self_id) {
                set.insert(PeerId::me());
            }
        }
        // A basic group upgraded to a supergroup is one peer: blacklisting either id covers both.
        for (old_id, new_id) in self.storage.list_chat_migrations()? {
            if set.contains(&old_id) {
                set.insert(new_id);
            } else if set.contains(&new_id) {
                set.insert(old_id);
            }
        }
        Ok(set)
    }

    fn is_blacklisted_or_alias(&self, peer_id: &PeerId) -> Result<bool, SecurityError> {
        // Check lock health fail-closed even when peer_id is not directly blacklisted.
        let self_id_opt = self.read_self_user_id()?;
        if self.storage.is_blacklisted(peer_id)? {
            return Ok(true);
        }
        for counterpart in self.storage.chat_migration_counterparts(peer_id)? {
            if self.storage.is_blacklisted(&counterpart)? {
                return Ok(true);
            }
        }
        if let Some(ref self_id) = self_id_opt
            && *self_id != PeerId::me()
        {
            if *peer_id == PeerId::me() {
                return self.storage.is_blacklisted(self_id);
            }
            if peer_id == self_id {
                return self.storage.is_blacklisted(&PeerId::me());
            }
        }
        Ok(false)
    }

    /// Refuses access with `ReadBlacklisted` if `peer_id` (or its `"me"`/self alias) is in `read_blacklist`.
    pub fn ensure_allowed(&self, peer_id: &PeerId) -> Result<(), SecurityError> {
        if self.is_blacklisted_or_alias(peer_id)? {
            return Err(SecurityError::new(
                SecurityReason::ReadBlacklisted,
                format!("access to blacklisted peer {peer_id} is forbidden"),
            ));
        }
        Ok(())
    }

    /// Refuses access if any peer ID in `peer_ids` is present in `read_blacklist`.
    pub fn ensure_all_allowed(&self, peer_ids: &[&PeerId]) -> Result<(), SecurityError> {
        let blacklisted = self.blacklisted_set()?;
        for peer_id in peer_ids {
            if blacklisted.contains(*peer_id) {
                return Err(SecurityError::new(
                    SecurityReason::ReadBlacklisted,
                    format!("access to blacklisted peer {peer_id} is forbidden"),
                ));
            }
        }
        Ok(())
    }

    /// Strips dialogs belonging to blacklisted chats before serialization.
    pub fn filter_dialogs(&self, dialogs: Vec<Dialog>) -> Result<Vec<Dialog>, SecurityError> {
        let blacklisted = self.blacklisted_set()?;
        Ok(filter_dialogs_with_set(dialogs, &blacklisted))
    }

    /// Strips messages belonging to, sent by, forwarded from, or replying to blacklisted peers.
    pub fn filter_messages(&self, messages: Vec<Message>) -> Result<Vec<Message>, SecurityError> {
        let blacklisted = self.blacklisted_set()?;
        Ok(filter_messages_with_set(messages, &blacklisted))
    }

    /// Strips draft messages belonging to blacklisted chats before serialization.
    pub fn filter_drafts(
        &self,
        drafts: Vec<DraftMessage>,
    ) -> Result<Vec<DraftMessage>, SecurityError> {
        let blacklisted = self.blacklisted_set()?;
        Ok(drafts
            .into_iter()
            .filter(|d| !blacklisted.contains(&d.chat_id))
            .collect())
    }

    /// Strips blacklisted member entries before serialization.
    pub fn filter_members(
        &self,
        members: Vec<ChatMember>,
    ) -> Result<Vec<ChatMember>, SecurityError> {
        let blacklisted = self.blacklisted_set()?;
        Ok(members
            .into_iter()
            .filter(|m| !blacklisted.contains(&m.user_id))
            .collect())
    }
}

fn filter_dialogs_with_set(dialogs: Vec<Dialog>, blacklisted: &HashSet<PeerId>) -> Vec<Dialog> {
    dialogs
        .into_iter()
        .filter(|d| !blacklisted.contains(&d.chat_id))
        .collect()
}

fn filter_messages_with_set(messages: Vec<Message>, blacklisted: &HashSet<PeerId>) -> Vec<Message> {
    messages
        .into_iter()
        .filter(|m| !message_touches_blacklist(m, blacklisted))
        .collect()
}

fn message_touches_blacklist(msg: &Message, blacklisted: &HashSet<PeerId>) -> bool {
    if blacklisted.contains(&msg.chat_id) {
        return true;
    }
    if msg
        .sender_id
        .as_ref()
        .is_some_and(|sender| blacklisted.contains(sender))
    {
        return true;
    }
    if msg
        .via_bot_id
        .as_ref()
        .is_some_and(|bot_id| blacklisted.contains(bot_id))
    {
        return true;
    }
    if msg
        .via_business_bot_id
        .as_ref()
        .is_some_and(|bot_id| blacklisted.contains(bot_id))
    {
        return true;
    }
    if msg
        .saved_peer_id
        .as_ref()
        .is_some_and(|saved_peer| blacklisted.contains(saved_peer))
    {
        return true;
    }
    if let Some(ref fwd) = msg.forward_from {
        if fwd
            .from_chat_id
            .as_ref()
            .is_some_and(|from_chat| blacklisted.contains(from_chat))
        {
            return true;
        }
        if fwd
            .saved_from_peer_id
            .as_ref()
            .is_some_and(|saved_from| blacklisted.contains(saved_from))
        {
            return true;
        }
        if fwd
            .saved_from_id
            .as_ref()
            .is_some_and(|saved_from| blacklisted.contains(saved_from))
        {
            return true;
        }
    }
    if let Some(ref reply) = msg.reply_to {
        if reply
            .reply_to_peer_id
            .as_ref()
            .is_some_and(|peer| blacklisted.contains(peer))
        {
            return true;
        }
        if reply
            .reply_from_id
            .as_ref()
            .is_some_and(|from| blacklisted.contains(from))
        {
            return true;
        }
        if reply
            .reply_saved_from_peer_id
            .as_ref()
            .is_some_and(|saved_from| blacklisted.contains(saved_from))
        {
            return true;
        }
        if reply
            .reply_saved_from_id
            .as_ref()
            .is_some_and(|saved_from| blacklisted.contains(saved_from))
        {
            return true;
        }
    }
    false
}

/// Returns true when `tool_name` returns untrusted external content that must be tagged.
/// Output gramcp produces itself (`status`, `list_accounts`, `create_upload_link`) and error
/// responses are skipped.
pub fn should_wrap_external_data(tool_name: &str) -> bool {
    !matches!(tool_name, "status" | "list_accounts" | "create_upload_link")
}

/// Wraps a serializable tool payload in `[external data]` metadata unless the tool is exempt.
pub fn wrap_external_data_json<T: Serialize>(
    tool_name: &str,
    payload: &T,
) -> Result<serde_json::Value, SecurityError> {
    if !should_wrap_external_data(tool_name) {
        return serde_json::to_value(payload).map_err(|err| {
            SecurityError::new(
                SecurityReason::InvalidInput,
                format!("failed to serialize tool payload: {err}"),
            )
        });
    }
    let envelope = ExternalDataEnvelope {
        classification: EXTERNAL_DATA_TAG,
        tool: tool_name.to_string(),
        payload,
    };
    serde_json::to_value(envelope).map_err(|err| {
        SecurityError::new(
            SecurityReason::InvalidInput,
            format!("failed to serialize external data envelope: {err}"),
        )
    })
}

/// Wraps plain-text tool output with `[external data]` unless the tool is exempt.
pub fn format_external_data_text(tool_name: &str, body: &str) -> String {
    if !should_wrap_external_data(tool_name) {
        return body.to_string();
    }
    format!("{EXTERNAL_DATA_TAG}\n{body}")
}

/// Formats a `SecurityError` response without wrapping it in `[external data]`.
pub fn format_error_envelope(err: &SecurityError) -> serde_json::Value {
    serde_json::json!({
        "error": err.reason.as_str(),
        "message": err.message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CanonicalChatId, ForwardInfo, ReplyInfo};

    fn sample_message(id: i64, chat_id: &CanonicalChatId) -> Message {
        Message {
            id,
            chat_id: chat_id.clone(),
            sender_id: Some(chat_id.clone()),
            sender_name: Some("Allowed".to_string()),
            via_bot_id: None,
            via_business_bot_id: None,
            saved_peer_id: None,
            date_ts: 1_700_000_000 + id,
            text: "msg".to_string(),
            entities: Vec::new(),
            reply_to: None,
            forward_from: None,
            media: None,
            reactions: Vec::new(),
            buttons: Vec::new(),
            fact_check: None,
            outgoing: false,
            edited_ts: None,
        }
    }

    #[test]
    fn filter_messages_strips_distinct_saved_from_and_business_bot_blacklist_peers() {
        let allowed_a = CanonicalChatId::parse("1001").unwrap();
        let allowed_g = CanonicalChatId::parse("-1002002").unwrap();
        let blocked_b = CanonicalChatId::parse("9009").unwrap();

        let storage = Arc::new(Storage::open_in_memory().unwrap());
        storage.add_blacklisted_chat(&blocked_b, None, 100).unwrap();
        let guard = ReadBlacklistGuard::new(storage);

        let mut fwd_msg = sample_message(1, &allowed_a);
        fwd_msg.forward_from = Some(ForwardInfo {
            from_chat_id: Some(allowed_a.clone()),
            from_name: None,
            from_message_id: Some(10),
            date_ts: Some(1_700_000_000),
            saved_from_peer_id: Some(allowed_g.clone()),
            saved_from_id: Some(blocked_b.clone()),
        });

        let mut reply_msg = sample_message(2, &allowed_a);
        reply_msg.reply_to = Some(ReplyInfo {
            reply_to_message_id: 20,
            quote_text: None,
            reply_to_peer_id: Some(allowed_a.clone()),
            reply_from_id: Some(allowed_a.clone()),
            reply_saved_from_peer_id: Some(allowed_g),
            reply_saved_from_id: Some(blocked_b.clone()),
        });

        let mut biz_msg = sample_message(3, &allowed_a);
        biz_msg.via_bot_id = Some(allowed_a.clone());
        biz_msg.via_business_bot_id = Some(blocked_b);

        let safe_msg = sample_message(4, &allowed_a);

        let filtered = guard
            .filter_messages(vec![fwd_msg, reply_msg, biz_msg, safe_msg])
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, 4);
    }

    #[test]
    fn poisoned_self_user_id_lock_fails_closed() {
        let storage = Arc::new(Storage::open_in_memory().unwrap());
        let self_slot = Arc::new(RwLock::new(Some(PeerId::parse("777001").unwrap())));
        let guard = ReadBlacklistGuard::new_with_shared_self_id(
            Arc::clone(&storage),
            Arc::clone(&self_slot),
        );

        let slot_for_panic = Arc::clone(&self_slot);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _write = slot_for_panic.write().unwrap();
            panic!("poison self_user_id lock");
        }));

        let allowed = PeerId::parse("1001").unwrap();
        assert_eq!(
            guard.blacklisted_set().unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.ensure_allowed(&allowed).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.ensure_all_allowed(&[&allowed]).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.filter_dialogs(Vec::new()).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.filter_messages(Vec::new()).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.filter_drafts(Vec::new()).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
        assert_eq!(
            guard.filter_members(Vec::new()).unwrap_err().reason,
            SecurityReason::UpstreamError
        );
    }
}
