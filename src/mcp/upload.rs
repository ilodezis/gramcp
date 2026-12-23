//! `PUT /upload/{token}/{file_name}`: receives files for links minted by `create_upload_link`.
//!
//! The token in the URL is the only credential, so the endpoint does nothing but write one new file
//! into the outbox of the account that minted the link. Policy is checked again on every upload:
//! disabling the tool or pausing sending stops links that are already out.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use http_body_util::BodyExt;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::accounts::{AccountEntry, AccountRegistry};
use crate::backend::TelegramBackend;
use crate::types::{AuditEvent, SecurityError, SecurityReason};
use crate::uploads::{
    CREATE_UPLOAD_LINK_TOOL, PendingUpload, StoredUpload, UPLOAD_PATH_PREFIX, UploadError,
    UploadSlot, sweep_expired,
};

const MAX_CONCURRENT_UPLOADS: usize = 8;
/// Longest pause between two chunks.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time one upload may take.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

struct UploadState<B: TelegramBackend> {
    registry: Arc<AccountRegistry<B>>,
    permits: Arc<Semaphore>,
}

impl<B: TelegramBackend> Clone for UploadState<B> {
    fn clone(&self) -> Self {
        Self {
            registry: Arc::clone(&self.registry),
            permits: Arc::clone(&self.permits),
        }
    }
}

/// Builds the upload router. It is mounted next to `/mcp`, outside its bearer guard.
pub(super) fn router<B: TelegramBackend + 'static>(registry: Arc<AccountRegistry<B>>) -> Router {
    let state = UploadState {
        registry,
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOADS)),
    };
    Router::new()
        .route("/upload/{token}", put(missing_file_name))
        .route("/upload/{token}/", put(missing_file_name))
        .route("/upload/{token}/{file_name}", put(receive::<B>))
        .with_state(state)
}

/// Request path that is safe to log: the part after `/upload/` is a credential.
pub(super) fn loggable_path(path: &str) -> &str {
    if path.starts_with(UPLOAD_PATH_PREFIX) {
        UPLOAD_PATH_PREFIX
    } else {
        path
    }
}

/// Deletes expired uploads of every account until the future is dropped.
pub(super) async fn sweep_forever<B: TelegramBackend + 'static>(registry: Arc<AccountRegistry<B>>) {
    let mut ticks = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticks.tick().await;
        for entry in registry.entries() {
            let outbox = entry.policy.config().outbox_dir.clone();
            match tokio::task::spawn_blocking(move || sweep_expired(&outbox)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(account = %entry.id, error = %err, "failed to clean up uploads");
                }
                Err(err) => {
                    tracing::warn!(account = %entry.id, error = %err, "upload cleanup task failed");
                }
            }
        }
    }
}

enum Refusal {
    LinkInvalid,
    Busy,
    Timeout,
    Interrupted,
    Policy(SecurityError),
    Upload(UploadError),
}

impl From<UploadError> for Refusal {
    fn from(err: UploadError) -> Self {
        Self::Upload(err)
    }
}

impl From<SecurityError> for Refusal {
    fn from(err: SecurityError) -> Self {
        Self::Policy(err)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::LinkInvalid => (
                StatusCode::NOT_FOUND,
                "upload_link_invalid",
                "this upload link is unknown, used up, or expired; call create_upload_link again"
                    .to_string(),
            ),
            Self::Busy => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_uploads",
                "too many uploads are running; retry shortly".to_string(),
            ),
            Self::Timeout => (
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "the upload was too slow".to_string(),
            ),
            Self::Interrupted => (
                StatusCode::BAD_REQUEST,
                "upload_interrupted",
                "the request body ended early or was malformed".to_string(),
            ),
            Self::Policy(err) => {
                let status = match err.reason {
                    SecurityReason::StorageError | SecurityReason::AuditFailed => {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                    _ => StatusCode::FORBIDDEN,
                };
                (status, err.reason.as_str(), err.message)
            }
            Self::Upload(err) => {
                let (status, code) = match err {
                    UploadError::BadFileName(_) => (StatusCode::BAD_REQUEST, "invalid_file_name"),
                    UploadError::Empty => (StatusCode::BAD_REQUEST, "empty_file"),
                    UploadError::TooLarge { .. } => {
                        (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
                    }
                    UploadError::StorageFull => {
                        (StatusCode::INSUFFICIENT_STORAGE, "upload_storage_full")
                    }
                    UploadError::Io(ref io_err) => {
                        // The OS error may name server paths, so it goes to the log only.
                        tracing::error!(error = %io_err, "failed to store an upload");
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "upload_failed",
                            "the server could not store the file; check that outbox_dir exists and is writable",
                        );
                    }
                };
                (status, code, err.to_string())
            }
        };
        error_response(status, code, &message)
    }
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        axum::Json(json!({ "error": code, "message": message })),
    )
        .into_response()
}

async fn missing_file_name() -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "invalid_file_name",
        "end the upload URL with the file name; `curl -T FILE URL` adds it when the URL ends with a slash",
    )
}

async fn receive<B: TelegramBackend + 'static>(
    State(state): State<UploadState<B>>,
    Path((token, file_name)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match receive_inner(&state, &token, &file_name, &headers, body).await {
        Ok(stored) => (
            StatusCode::CREATED,
            axum::Json(json!({
                "file_path": stored.file_path,
                "size_bytes": stored.size_bytes,
                "files_left": stored.files_left,
            })),
        )
            .into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

async fn receive_inner<B: TelegramBackend + 'static>(
    state: &UploadState<B>,
    token: &str,
    file_name: &str,
    headers: &HeaderMap,
    body: Body,
) -> Result<StoredUpload, Refusal> {
    let (entry, slot) = claim(&state.registry, token).ok_or(Refusal::LinkInvalid)?;
    let _permit = state.permits.try_acquire().map_err(|_| Refusal::Busy)?;

    if let Err(err) = entry.policy.authorize_upload_async().await {
        entry
            .policy
            .record_denial_audit_async(CREATE_UPLOAD_LINK_TOOL, None, &err)
            .await;
        return Err(err.into());
    }

    let declared_len = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let config = entry.policy.config();
    let mut pending = PendingUpload::begin(
        &config.outbox_dir,
        slot,
        file_name,
        declared_len,
        config.media_max_bytes,
    )
    .await?;

    tokio::time::timeout(UPLOAD_TIMEOUT, read_body(&mut pending, body))
        .await
        .map_err(|_| Refusal::Timeout)??;
    pending.flush().await?;

    // Audited before the file becomes usable: no audit record, no file.
    let event = AuditEvent::new("file_uploaded", CREATE_UPLOAD_LINK_TOOL).with_details(json!({
        "file_name": pending.file_name(),
        "size_bytes": pending.size_bytes(),
    }));
    entry
        .policy
        .storage()
        .run_blocking(move |s| s.record_audit(&event))
        .await?;
    Ok(pending.finish().await?)
}

fn claim<B: TelegramBackend>(
    registry: &AccountRegistry<B>,
    token: &str,
) -> Option<(AccountEntry<B>, UploadSlot)> {
    registry.entries().into_iter().find_map(|entry| {
        let slot = entry.policy.uploads().claim(token)?;
        Some((entry, slot))
    })
}

async fn read_body(pending: &mut PendingUpload, mut body: Body) -> Result<(), Refusal> {
    while let Some(frame) = tokio::time::timeout(CHUNK_TIMEOUT, body.frame())
        .await
        .map_err(|_| Refusal::Timeout)?
    {
        let frame = frame.map_err(|_| Refusal::Interrupted)?;
        if let Ok(data) = frame.into_data() {
            pending.write(&data).await?;
        }
    }
    Ok(())
}
