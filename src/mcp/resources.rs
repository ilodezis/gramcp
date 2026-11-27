use rmcp::ErrorData as McpError;
use rmcp::model::{
    ListResourceTemplatesResult, ListResourcesResult, MetaObject, ReadResourceRequestParams,
    ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, ResourceTemplate,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::backend::TelegramBackend;
use crate::backend::entities::collapse_signature;
use crate::config::SignatureConfig;
use crate::mcp::server::GramcpServer;
use crate::security::filter::EXTERNAL_DATA_TAG;
use crate::tools::handlers::common::{EXTERNAL_DATA_DISCLAIMER, sanitize_reply_quotes};
use crate::types::{
    AccountId, CanonicalChatId, ForwardInfo, MediaMeta, Message, MessageButton, MessageEntity,
    PeerRef, ReactionCount, ReplyInfo, SecurityError, SecurityReason,
};

const RECENT_MESSAGES_LIMIT: usize = 20;
const DIALOGS_RESOURCE_LIMIT: usize = 50;

#[derive(Debug, Clone, Serialize)]
struct ResourceMessageView {
    id: i64,
    chat_id: CanonicalChatId,
    sender_id: Option<CanonicalChatId>,
    sender_name: Option<String>,
    date_ts: i64,
    text: String,
    entities: Vec<MessageEntity>,
    reply_to: Option<ReplyInfo>,
    fwd_from: Option<ForwardInfo>,
    media: Option<MediaMeta>,
    reactions: Vec<ReactionCount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    buttons: Vec<Vec<MessageButton>>,
    outgoing: bool,
    edited_ts: Option<i64>,
}

impl ResourceMessageView {
    fn from_message(msg: Message, sig: &SignatureConfig) -> Self {
        let text = collapse_signature(&msg.text, &sig.text, &sig.collapse_label);
        Self {
            id: msg.id,
            chat_id: msg.chat_id,
            sender_id: msg.sender_id,
            sender_name: msg.sender_name,
            date_ts: msg.date_ts,
            text,
            entities: msg.entities,
            reply_to: msg.reply_to,
            fwd_from: msg.forward_from,
            media: msg.media,
            reactions: msg.reactions,
            buttons: msg.buttons,
            outgoing: msg.outgoing,
            edited_ts: msg.edited_ts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResourceRoute {
    Status,
    Accounts,
    Dialogs {
        account: Option<String>,
    },
    ChatRecent {
        account: Option<String>,
        peer: PeerRef,
    },
}

/// Lists static `telegram://` resources currently authorized for the active endpoint.
pub fn list_resources<B: TelegramBackend>(
    server: &GramcpServer<B>,
) -> Result<ListResourcesResult, McpError> {
    let active_entry = server.ensure_valid_pin()?;
    let mut resources = Vec::new();

    if active_entry.policy.authorize_tool("status").is_ok() {
        resources.push(
            Resource::new("telegram://status", "status")
                .with_title("Server & Account Status")
                .with_description(
                    "Local gramcp server status, security policies, and Telegram connection state.",
                )
                .with_mime_type("application/json"),
        );
    }

    let accounts_authorized = if server.pinned_account().is_some() {
        active_entry.policy.authorize_tool("list_accounts").is_ok()
    } else {
        server
            .registry()
            .entries()
            .into_iter()
            .any(|entry| entry.policy.authorize_tool("list_accounts").is_ok())
    };
    if accounts_authorized {
        resources.push(
            Resource::new("telegram://accounts", "accounts")
                .with_title("Configured Accounts")
                .with_description(
                    "Configured Telegram account aliases, default account, active policies, and connection state.",
                )
                .with_mime_type("application/json"),
        );
    }

    if active_entry.policy.authorize_tool("list_chats").is_ok() {
        resources.push(
            Resource::new("telegram://dialogs", "dialogs")
                .with_title("Recent Dialogs")
                .with_description(
                    "Recent Telegram dialogs for the active account, filtered by read_blacklist and tagged [external data].",
                )
                .with_mime_type("application/json"),
        );
    }

    Ok(ListResourcesResult::with_all_items(resources))
}

/// Asynchronously lists static `telegram://` resources without blocking Tokio workers.
pub async fn list_resources_async<B: TelegramBackend>(
    server: &GramcpServer<B>,
) -> Result<ListResourcesResult, McpError> {
    let active_entry = server.ensure_valid_pin()?;
    let mut resources = Vec::new();

    if active_entry
        .policy
        .authorize_tool_async("status")
        .await
        .is_ok()
    {
        resources.push(
            Resource::new("telegram://status", "status")
                .with_title("Server & Account Status")
                .with_description(
                    "Local gramcp server status, security policies, and Telegram connection state.",
                )
                .with_mime_type("application/json"),
        );
    }

    let accounts_authorized = if server.pinned_account().is_some() {
        active_entry
            .policy
            .authorize_tool_async("list_accounts")
            .await
            .is_ok()
    } else {
        let mut any = false;
        for entry in server.registry().entries() {
            if entry
                .policy
                .authorize_tool_async("list_accounts")
                .await
                .is_ok()
            {
                any = true;
                break;
            }
        }
        any
    };
    if accounts_authorized {
        resources.push(
            Resource::new("telegram://accounts", "accounts")
                .with_title("Configured Accounts")
                .with_description(
                    "Configured Telegram account aliases, default account, active policies, and connection state.",
                )
                .with_mime_type("application/json"),
        );
    }

    if active_entry
        .policy
        .authorize_tool_async("list_chats")
        .await
        .is_ok()
    {
        resources.push(
            Resource::new("telegram://dialogs", "dialogs")
                .with_title("Recent Dialogs")
                .with_description(
                    "Recent Telegram dialogs for the active account, filtered by read_blacklist and tagged [external data].",
                )
                .with_mime_type("application/json"),
        );
    }

    Ok(ListResourcesResult::with_all_items(resources))
}

/// Lists `telegram://` resource templates, exposing `account/{alias}/...` templates only on unpinned multi-account endpoints.
pub fn list_resource_templates<B: TelegramBackend>(
    server: &GramcpServer<B>,
) -> Result<ListResourceTemplatesResult, McpError> {
    let active_entry = server.ensure_valid_pin()?;
    let mut templates = Vec::new();

    if active_entry.policy.authorize_tool("read_messages").is_ok() {
        templates.push(
            ResourceTemplate::new("telegram://chat/{chat_id}/recent", "chat_recent_messages")
                .with_title("Recent Chat Messages")
                .with_description(
                    "Latest 20 messages from a non-blacklisted Telegram chat (canonical ID, @username, or \"me\"), tagged [external data].",
                )
                .with_mime_type("application/json"),
        );
    }

    if server.pinned_account().is_none() && server.registry().is_multi_account() {
        if server
            .registry()
            .entries()
            .into_iter()
            .any(|entry| entry.policy.authorize_tool("list_chats").is_ok())
        {
            templates.push(
                ResourceTemplate::new("telegram://account/{alias}/dialogs", "account_dialogs")
                    .with_title("Account Dialogs")
                    .with_description(
                        "Recent Telegram dialogs for a specific configured account alias, filtered by read_blacklist and tagged [external data].",
                    )
                    .with_mime_type("application/json"),
            );
        }

        if server
            .registry()
            .entries()
            .into_iter()
            .any(|entry| entry.policy.authorize_tool("read_messages").is_ok())
        {
            templates.push(
                ResourceTemplate::new(
                    "telegram://account/{alias}/chat/{chat_id}/recent",
                    "account_chat_recent_messages",
                )
                .with_title("Account Chat Recent Messages")
                .with_description(
                    "Latest 20 messages from a non-blacklisted Telegram chat on a specific configured account alias, tagged [external data].",
                )
                .with_mime_type("application/json"),
            );
        }
    }

    Ok(ListResourceTemplatesResult::with_all_items(templates))
}

/// Asynchronously lists `telegram://` resource templates without blocking Tokio workers.
pub async fn list_resource_templates_async<B: TelegramBackend>(
    server: &GramcpServer<B>,
) -> Result<ListResourceTemplatesResult, McpError> {
    let active_entry = server.ensure_valid_pin()?;
    let mut templates = Vec::new();

    if active_entry
        .policy
        .authorize_tool_async("read_messages")
        .await
        .is_ok()
    {
        templates.push(
            ResourceTemplate::new("telegram://chat/{chat_id}/recent", "chat_recent_messages")
                .with_title("Recent Chat Messages")
                .with_description(
                    "Latest 20 messages from a non-blacklisted Telegram chat (canonical ID, @username, or \"me\"), tagged [external data].",
                )
                .with_mime_type("application/json"),
        );
    }

    if server.pinned_account().is_none() && server.registry().is_multi_account() {
        let mut any_list_chats = false;
        let mut any_read_messages = false;
        for entry in server.registry().entries() {
            if !any_list_chats
                && entry
                    .policy
                    .authorize_tool_async("list_chats")
                    .await
                    .is_ok()
            {
                any_list_chats = true;
            }
            if !any_read_messages
                && entry
                    .policy
                    .authorize_tool_async("read_messages")
                    .await
                    .is_ok()
            {
                any_read_messages = true;
            }
            if any_list_chats && any_read_messages {
                break;
            }
        }

        if any_list_chats {
            templates.push(
                ResourceTemplate::new("telegram://account/{alias}/dialogs", "account_dialogs")
                    .with_title("Account Dialogs")
                    .with_description(
                        "Recent Telegram dialogs for a specific configured account alias, filtered by read_blacklist and tagged [external data].",
                    )
                    .with_mime_type("application/json"),
            );
        }

        if any_read_messages {
            templates.push(
                ResourceTemplate::new(
                    "telegram://account/{alias}/chat/{chat_id}/recent",
                    "account_chat_recent_messages",
                )
                .with_title("Account Chat Recent Messages")
                .with_description(
                    "Latest 20 messages from a non-blacklisted Telegram chat on a specific configured account alias, tagged [external data].",
                )
                .with_mime_type("application/json"),
            );
        }
    }

    Ok(ListResourceTemplatesResult::with_all_items(templates))
}

/// Reads a `telegram://` static or templated resource with fail-closed auth, blacklist, and isolation checks.
pub async fn read_resource<B: TelegramBackend>(
    server: &GramcpServer<B>,
    request: ReadResourceRequestParams,
) -> Result<ReadResourceResponse, McpError> {
    let uri = request.uri;
    let route = parse_resource_uri(&uri)?;

    match route {
        ResourceRoute::Status => {
            let entry = server
                .resolve_account_value(None)
                .map_err(map_security_error)?;
            let mut snapshot = entry
                .policy
                .status_snapshot_async()
                .await
                .map_err(map_security_error)?;
            let telegram_json = match entry.policy.backend().get_status().await {
                Ok(tg) => serde_json::to_value(tg).unwrap_or(Value::Null),
                Err(err) => json!({
                    "connected": false,
                    "error": err.message,
                }),
            };
            if let Value::Object(ref mut map) = snapshot {
                map.insert(
                    "pinned_account".to_string(),
                    server
                        .pinned_account()
                        .map(|p| Value::String(p.as_str().to_string()))
                        .unwrap_or(Value::Null),
                );
                map.insert("telegram".to_string(), telegram_json);
            }
            let text = serialize_pretty(&snapshot)?;
            Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/json"),
            ])
            .into())
        }
        ResourceRoute::Accounts => {
            let payload = server
                .list_accounts_payload()
                .await
                .map_err(map_security_error)?;
            let text = serialize_pretty(&payload)?;
            Ok(ReadResourceResult::new(vec![
                ResourceContents::text(text, uri).with_mime_type("application/json"),
            ])
            .into())
        }
        ResourceRoute::Dialogs { account } => {
            let account_val = account.map(Value::String);
            let entry = server
                .resolve_account_value(account_val.as_ref())
                .map_err(map_security_error)?;
            let dialogs = entry
                .policy
                .list_dialogs(DIALOGS_RESOURCE_LIMIT)
                .await
                .map_err(map_security_error)?;
            render_external_resource(&uri, entry.id.as_str(), &dialogs)
        }
        ResourceRoute::ChatRecent { account, peer } => {
            let account_val = account.map(Value::String);
            let entry = server
                .resolve_account_value(account_val.as_ref())
                .map_err(map_security_error)?;
            let mut messages = entry
                .policy
                .read_messages(&peer, RECENT_MESSAGES_LIMIT, None)
                .await
                .map_err(map_security_error)?;
            sanitize_reply_quotes(&entry.policy, &mut messages)
                .await
                .map_err(map_security_error)?;
            let sig = entry
                .policy
                .effective_signature_async()
                .await
                .map_err(map_security_error)?;
            let views: Vec<ResourceMessageView> = messages
                .into_iter()
                .map(|msg| ResourceMessageView::from_message(msg, &sig))
                .collect();
            render_external_resource(&uri, entry.id.as_str(), &views)
        }
    }
}

fn render_external_resource<T: Serialize>(
    uri: &str,
    account: &str,
    payload: &T,
) -> Result<ReadResourceResponse, McpError> {
    let envelope = json!({
        "classification": EXTERNAL_DATA_TAG,
        "resource": uri,
        "account": account,
        "payload": payload,
    });
    let text = serialize_pretty(&envelope)?;
    let mut meta = MetaObject::new();
    meta.0.insert(
        "classification".to_string(),
        Value::String(EXTERNAL_DATA_TAG.to_string()),
    );
    let data_contents = ResourceContents::text(text, uri)
        .with_mime_type("application/json")
        .with_meta(meta);
    let disclaimer_contents = ResourceContents::text(EXTERNAL_DATA_DISCLAIMER, uri);
    Ok(ReadResourceResult::new(vec![data_contents, disclaimer_contents]).into())
}

fn serialize_pretty<T: Serialize>(value: &T) -> Result<String, McpError> {
    serde_json::to_string_pretty(value).map_err(|err| {
        McpError::internal_error(format!("failed to serialize resource payload: {err}"), None)
    })
}

fn parse_resource_uri(uri: &str) -> Result<ResourceRoute, McpError> {
    match uri {
        "telegram://status" => return Ok(ResourceRoute::Status),
        "telegram://accounts" => return Ok(ResourceRoute::Accounts),
        "telegram://dialogs" => return Ok(ResourceRoute::Dialogs { account: None }),
        _ => {}
    }

    if let Some(rest) = uri.strip_prefix("telegram://chat/")
        && let Some(raw_chat) = rest.strip_suffix("/recent")
    {
        let peer = parse_uri_peer(raw_chat)?;
        return Ok(ResourceRoute::ChatRecent {
            account: None,
            peer,
        });
    }

    if let Some(rest) = uri.strip_prefix("telegram://account/") {
        if let Some(raw_alias) = rest.strip_suffix("/dialogs") {
            let alias = parse_uri_account(raw_alias)?;
            return Ok(ResourceRoute::Dialogs {
                account: Some(alias),
            });
        }
        if let Some(body) = rest.strip_suffix("/recent")
            && let Some((raw_alias, raw_chat)) = body.split_once("/chat/")
        {
            let alias = parse_uri_account(raw_alias)?;
            let peer = parse_uri_peer(raw_chat)?;
            return Ok(ResourceRoute::ChatRecent {
                account: Some(alias),
                peer,
            });
        }
    }

    Err(McpError::resource_not_found(
        format!("unknown resource URI: {uri}"),
        None,
    ))
}

fn parse_uri_account(raw: &str) -> Result<String, McpError> {
    if raw.contains('/') {
        return Err(McpError::invalid_params(
            format!("invalid account segment in resource URI: {raw}"),
            Some(json!({ "reason": SecurityReason::InvalidInput.as_str() })),
        ));
    }
    let id = AccountId::parse(raw).map_err(map_security_error)?;
    Ok(id.to_string())
}

fn parse_uri_peer(raw: &str) -> Result<PeerRef, McpError> {
    if raw.is_empty() || raw.contains('/') {
        return Err(McpError::invalid_params(
            format!("invalid chat segment in resource URI: {raw}"),
            Some(json!({ "reason": SecurityReason::InvalidInput.as_str() })),
        ));
    }
    let decoded = percent_decode_path_segment(raw).map_err(|msg| {
        McpError::invalid_params(
            msg,
            Some(json!({ "reason": SecurityReason::InvalidInput.as_str() })),
        )
    })?;
    if decoded.is_empty() || decoded.contains('/') || decoded.contains('\0') {
        return Err(McpError::invalid_params(
            "invalid chat identifier in resource URI",
            Some(json!({ "reason": SecurityReason::InvalidInput.as_str() })),
        ));
    }
    PeerRef::parse(&decoded).map_err(map_security_error)
}

fn percent_decode_path_segment(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape in resource URI".to_string());
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid percent escape in resource URI".to_string())?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| "invalid percent escape in resource URI".to_string())?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "resource URI segment is not valid UTF-8".to_string())
}

fn map_security_error(err: SecurityError) -> McpError {
    let data = Some(json!({ "reason": err.reason.as_str() }));
    match err.reason {
        SecurityReason::StorageError
        | SecurityReason::AuditFailed
        | SecurityReason::UpstreamError
        | SecurityReason::FloodWait => McpError::internal_error(err.message, data),
        _ => McpError::invalid_params(err.message, data),
    }
}
