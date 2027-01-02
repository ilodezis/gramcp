//! Short-lived upload links that let a remote MCP client place files into `outbox_dir`.
//!
//! A link carries one capability: write up to [`MAX_FILES_PER_LINK`] new files into the account's
//! outbox before it expires. It cannot send, list, read back, or overwrite anything. Links live in
//! memory only and are stored as SHA-256 digests, so a restart or an account reload revokes them.
//!
//! Every stored file gets its own random directory (`_uploads/<32 hex>/<file name>`), so names never
//! collide and one account cannot guess a path uploaded by another account sharing the outbox.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::types::{SecurityError, SecurityReason};

/// Catalog name of the tool that mints upload links.
pub const CREATE_UPLOAD_LINK_TOOL: &str = "create_upload_link";
/// URL path prefix of the upload endpoint; whatever follows it is a secret.
pub const UPLOAD_PATH_PREFIX: &str = "/upload/";
/// Directory inside `outbox_dir` that holds uploaded files. Nothing else in the outbox is touched.
pub const UPLOADS_DIR_NAME: &str = "_uploads";
/// How long a link accepts files.
pub const LINK_TTL: Duration = Duration::from_secs(15 * 60);
/// Files one link accepts, enough for a full Telegram album.
pub const MAX_FILES_PER_LINK: u32 = 10;
/// How long an uploaded file stays on disk.
pub const FILE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Live links allowed per account.
const MAX_LIVE_LINKS: usize = 50;
/// Stored uploads may take up to this many times `media_max_bytes`.
const QUOTA_FILES: u64 = 20;
/// Files older than this may be evicted early when the quota is full.
const EVICT_MIN_AGE: Duration = Duration::from_secs(60 * 60);
/// Longest file name in bytes accepted by common filesystems.
const MAX_FILE_NAME_BYTES: usize = 255;
const PART_SUFFIX: &str = ".part";

type TokenHash = [u8; 32];

fn hash_token(token: &str) -> TokenHash {
    Sha256::digest(token.as_bytes()).into()
}

/// Tools that read files from `outbox_dir`; an upload is useless when all of them are off.
pub const OUTBOX_TOOLS: [&str; 4] = [
    "send_media",
    "publish_story",
    "update_profile",
    "edit_chat_settings",
];

#[derive(Debug)]
struct Link {
    expires: Instant,
    remaining: u32,
    in_flight: u32,
}

#[derive(Debug, Default)]
struct Inner {
    links: HashMap<TokenHash, Link>,
}

/// Bytes promised to uploads that are still being received, per uploads directory. Process-wide
/// because several accounts may share one outbox and must share its quota too.
static RESERVED_BYTES: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

/// Space held for one upload; given back on drop.
#[derive(Debug)]
struct Reservation {
    dir: PathBuf,
    bytes: u64,
}

impl Reservation {
    /// Reserves `bytes` in `dir` unless stored and promised bytes would exceed `quota`.
    fn acquire(dir: &Path, bytes: u64, quota: u64) -> io::Result<Option<Self>> {
        let mut reserved = RESERVED_BYTES
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Counted under the lock: a finished upload releases its reservation only after its file is
        // in place, so it is always seen as at least one of the two.
        let promised = reserved.get(dir).copied().unwrap_or(0);
        let total = stored_bytes(dir)?
            .saturating_add(promised)
            .saturating_add(bytes);
        if total > quota {
            return Ok(None);
        }
        *reserved.entry(dir.to_path_buf()).or_default() += bytes;
        Ok(Some(Self {
            dir: dir.to_path_buf(),
            bytes,
        }))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut reserved = RESERVED_BYTES
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(promised) = reserved.get_mut(&self.dir) {
            *promised = promised.saturating_sub(self.bytes);
            if *promised == 0 {
                reserved.remove(&self.dir);
            }
        }
    }
}

/// In-memory registry of one account's live upload links.
#[derive(Debug, Clone, Default)]
pub struct UploadLinks {
    inner: Arc<Mutex<Inner>>,
}

impl UploadLinks {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Counters stay consistent because no code panics while holding the lock.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mints a link and returns its raw token, which is never stored or logged.
    pub fn create(&self) -> Result<String, SecurityError> {
        self.create_with_ttl(LINK_TTL)
    }

    fn create_with_ttl(&self, ttl: Duration) -> Result<String, SecurityError> {
        // Two v4 UUIDs from the OS RNG: 244 random bits.
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let now = Instant::now();
        let mut inner = self.lock();
        inner
            .links
            .retain(|_, link| link.expires > now || link.in_flight > 0);
        if inner.links.len() >= MAX_LIVE_LINKS {
            return Err(SecurityError::new(
                SecurityReason::RateLimitExceeded,
                format!(
                    "{MAX_LIVE_LINKS} upload links are already live; reuse one (each accepts {MAX_FILES_PER_LINK} files) or wait for them to expire"
                ),
            ));
        }
        inner.links.insert(
            hash_token(&token),
            Link {
                expires: now + ttl,
                remaining: MAX_FILES_PER_LINK,
                in_flight: 0,
            },
        );
        Ok(token)
    }

    /// Takes one use of the link. Returns `None` for unknown, expired, and used-up tokens alike.
    pub fn claim(&self, token: &str) -> Option<UploadSlot> {
        let key = hash_token(token);
        let mut inner = self.lock();
        let link = inner.links.get_mut(&key)?;
        if link.expires <= Instant::now() || link.remaining == 0 {
            return None;
        }
        link.remaining -= 1;
        link.in_flight += 1;
        Some(UploadSlot {
            links: self.clone(),
            key,
            stored: false,
        })
    }
}

/// One claimed use of a link. Dropping it before [`UploadSlot::complete`] gives the use back, so a
/// rejected or interrupted upload does not burn the link.
#[derive(Debug)]
pub struct UploadSlot {
    links: UploadLinks,
    key: TokenHash,
    stored: bool,
}

impl UploadSlot {
    /// Marks the file as stored and returns how many more files the link accepts.
    fn complete(mut self) -> u32 {
        self.stored = true;
        self.links
            .lock()
            .links
            .get(&self.key)
            .map_or(0, |link| link.remaining)
    }
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        let mut inner = self.links.lock();
        let Some(link) = inner.links.get_mut(&self.key) else {
            return;
        };
        link.in_flight = link.in_flight.saturating_sub(1);
        if !self.stored {
            link.remaining += 1;
        }
        if link.remaining == 0 && link.in_flight == 0 {
            inner.links.remove(&self.key);
        }
    }
}

/// Why an upload was refused.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("{0}")]
    BadFileName(&'static str),
    #[error("the file is empty")]
    Empty,
    #[error("the file exceeds the {max_bytes} byte limit")]
    TooLarge { max_bytes: u64 },
    #[error("upload storage is full; uploaded files are removed after 24 hours")]
    StorageFull,
    #[error("upload storage error: {0}")]
    Io(#[from] io::Error),
}

/// A file accepted into the outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUpload {
    /// Path relative to `outbox_dir`, ready for `file_path` arguments.
    pub file_path: String,
    pub size_bytes: u64,
    pub files_left: u32,
}

/// Checks a client-supplied file name. Names are refused rather than rewritten, so the recipient
/// always sees exactly the name the caller asked for.
pub fn validate_file_name(raw: &str) -> Result<&str, UploadError> {
    if raw.trim().is_empty() {
        return Err(UploadError::BadFileName(
            "end the upload URL with the file name",
        ));
    }
    if raw == "." || raw == ".." || raw.contains(['/', '\\']) {
        return Err(UploadError::BadFileName(
            "the file name must not contain path components",
        ));
    }
    if raw.len() > MAX_FILE_NAME_BYTES {
        return Err(UploadError::BadFileName(
            "the file name is longer than 255 bytes",
        ));
    }
    // Bidirectional controls can make `exe` look like a harmless extension to the recipient.
    let is_bidi = |c: char| matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if raw.chars().any(|c| c.is_control() || is_bidi(c)) {
        return Err(UploadError::BadFileName(
            "the file name contains control characters",
        ));
    }
    if cfg!(windows)
        && (raw.contains(['<', '>', ':', '"', '|', '?', '*']) || raw.ends_with(['.', ' ']))
    {
        return Err(UploadError::BadFileName(
            "the file name is not valid on this server",
        ));
    }
    Ok(raw)
}

/// Removes the partial file unless the upload finished, including when the client disconnects.
#[derive(Debug)]
struct PartFile(Option<PathBuf>);

impl PartFile {
    /// Moves the finished file to `target`; from then on it is no longer partial.
    fn publish(mut self, target: &Path) -> io::Result<()> {
        if let Some(path) = &self.0 {
            std::fs::rename(path, target)?;
        }
        self.0.take();
        Ok(())
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// An upload being received. Bytes go to a `.part` file that only becomes visible under its final
/// name once [`PendingUpload::finish`] succeeds.
#[derive(Debug)]
pub struct PendingUpload {
    file: tokio::fs::File,
    part: PartFile,
    slot: UploadSlot,
    reservation: Reservation,
    uploads_dir: PathBuf,
    id: String,
    name: String,
    written: u64,
    max_bytes: u64,
}

impl PendingUpload {
    /// Validates the name and size, reserves space, and opens the partial file.
    pub async fn begin(
        outbox_dir: &Path,
        slot: UploadSlot,
        file_name: &str,
        declared_len: Option<u64>,
        max_bytes: u64,
    ) -> Result<Self, UploadError> {
        let name = validate_file_name(file_name)?.to_string();
        match declared_len {
            Some(0) => return Err(UploadError::Empty),
            Some(len) if len > max_bytes => return Err(UploadError::TooLarge { max_bytes }),
            _ => {}
        }

        let want = declared_len.unwrap_or(max_bytes);
        let quota = max_bytes.saturating_mul(QUOTA_FILES);
        let outbox = outbox_dir.to_path_buf();
        let id = Uuid::new_v4().simple().to_string();
        let part_name = format!("{id}{PART_SUFFIX}");
        let (uploads_dir, part, file, reservation) = tokio::task::spawn_blocking(move || {
            let dir = ensure_uploads_dir(&outbox)?;
            sweep_dir(&dir, FILE_TTL)?;
            let reservation = match Reservation::acquire(&dir, want, quota)? {
                Some(reservation) => reservation,
                None => {
                    sweep_dir(&dir, EVICT_MIN_AGE)?;
                    Reservation::acquire(&dir, want, quota)?.ok_or(UploadError::StorageFull)?
                }
            };
            let path = dir.join(part_name);
            let file = create_private_file(&path)?;
            Ok::<_, UploadError>((dir, PartFile(Some(path)), file, reservation))
        })
        .await
        .map_err(io::Error::other)??;

        Ok(Self {
            file: tokio::fs::File::from_std(file),
            part,
            slot,
            reservation,
            uploads_dir,
            id,
            name,
            written: 0,
            max_bytes,
        })
    }

    /// Appends a chunk, refusing it before the file could grow past the limit.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), UploadError> {
        let next = self.written.saturating_add(chunk.len() as u64);
        if next > self.max_bytes {
            return Err(UploadError::TooLarge {
                max_bytes: self.max_bytes,
            });
        }
        self.file.write_all(chunk).await?;
        self.written = next;
        Ok(())
    }

    /// Name the file will be stored under.
    pub fn file_name(&self) -> &str {
        &self.name
    }

    /// Bytes received so far.
    pub fn size_bytes(&self) -> u64 {
        self.written
    }

    /// Flushes the data without publishing the file, so the caller can still refuse it.
    pub async fn flush(&mut self) -> Result<(), UploadError> {
        if self.written == 0 {
            return Err(UploadError::Empty);
        }
        self.file.flush().await?;
        Ok(())
    }

    /// Publishes the file under its final name.
    ///
    /// Publishing and using up the link happen in one blocking step that runs to completion even if
    /// the client disconnects, so a stored file always costs a use.
    pub async fn finish(mut self) -> Result<StoredUpload, UploadError> {
        self.flush().await?;
        // Windows cannot rename a file that is still open.
        drop(self.file.into_std().await);

        let file_path = format!("{UPLOADS_DIR_NAME}/{}/{}", self.id, self.name);
        let target_dir = self.uploads_dir.join(&self.id);
        let target = target_dir.join(&self.name);
        let (part, slot, reservation) = (self.part, self.slot, self.reservation);
        let files_left = tokio::task::spawn_blocking(move || {
            create_private_dir(&target_dir)?;
            part.publish(&target).inspect_err(|_| {
                let _ = std::fs::remove_dir(&target_dir);
            })?;
            drop(reservation);
            Ok::<_, io::Error>(slot.complete())
        })
        .await
        .map_err(io::Error::other)??;

        Ok(StoredUpload {
            file_path,
            size_bytes: self.written,
            files_left,
        })
    }
}

/// Deletes uploads older than [`FILE_TTL`]. Does nothing when nothing was ever uploaded.
pub fn sweep_expired(outbox_dir: &Path) -> io::Result<()> {
    let dir = outbox_dir.join(UPLOADS_DIR_NAME);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => sweep_dir(&dir, FILE_TTL),
        Ok(_) => Err(not_a_directory()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn not_a_directory() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotADirectory,
        "the uploads path is not a plain directory",
    )
}

/// Returns `<outbox>/_uploads`, creating it when missing. The outbox itself must already exist, and
/// a symlink in place of the uploads directory is refused.
fn ensure_uploads_dir(outbox_dir: &Path) -> io::Result<PathBuf> {
    let dir = std::fs::canonicalize(outbox_dir)?.join(UPLOADS_DIR_NAME);
    match create_private_dir(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    if !std::fs::symlink_metadata(&dir)?.is_dir() {
        return Err(not_a_directory());
    }
    Ok(dir)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn create_private_file(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn is_upload_id(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Deletes entries this module created that are older than `max_age`. Anything whose name does not
/// look like an upload is left alone.
fn sweep_dir(dir: &Path, max_age: Duration) -> io::Result<()> {
    let now = SystemTime::now();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let is_part = name.strip_suffix(PART_SUFFIX).is_some_and(is_upload_id);
        if !is_part && !is_upload_id(name) {
            continue;
        }
        // `DirEntry::metadata` does not follow symlinks.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_old = meta
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= max_age);
        if !is_old {
            continue;
        }
        let removed = if is_part && meta.is_file() {
            std::fs::remove_file(entry.path())
        } else if !is_part && meta.is_dir() {
            std::fs::remove_dir_all(entry.path())
        } else {
            continue;
        };
        if let Err(err) = removed
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to delete an expired upload");
        }
    }
    Ok(())
}

/// Sums finished uploads. Partial files are covered by reservations instead.
fn stored_bytes(dir: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_name().to_str().is_some_and(is_upload_id) {
            continue;
        }
        // Another request may sweep the directory while it is being counted.
        let Ok(files) = std::fs::read_dir(entry.path()) else {
            continue;
        };
        for file in files.flatten() {
            if let Ok(meta) = file.metadata()
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = 1024;

    async fn store(
        outbox: &Path,
        links: &UploadLinks,
        token: &str,
        name: &str,
        data: &[u8],
    ) -> Result<StoredUpload, UploadError> {
        let slot = links.claim(token).expect("live link");
        let mut pending = PendingUpload::begin(outbox, slot, name, None, MAX).await?;
        pending.write(data).await?;
        pending.finish().await
    }

    fn uploads_entries(outbox: &Path) -> Vec<String> {
        std::fs::read_dir(outbox.join(UPLOADS_DIR_NAME))
            .map(|dir| {
                dir.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn reserved_in(outbox: &Path) -> u64 {
        let dir = std::fs::canonicalize(outbox)
            .unwrap()
            .join(UPLOADS_DIR_NAME);
        RESERVED_BYTES
            .lock()
            .unwrap()
            .get(&dir)
            .copied()
            .unwrap_or(0)
    }

    fn age(path: &Path, by: Duration) {
        let mut options = std::fs::File::options();
        #[cfg(not(windows))]
        options.read(true);
        // Windows needs a writable handle, and FILE_FLAG_BACKUP_SEMANTICS to open a directory.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.write(true).custom_flags(0x0200_0000);
        }
        let file = options.open(path).unwrap();
        file.set_modified(SystemTime::now() - by).unwrap();
    }

    #[test]
    fn unknown_expired_and_used_up_links_are_refused_alike() {
        let links = UploadLinks::default();
        assert!(links.claim("nope").is_none());

        let expired = links.create_with_ttl(Duration::ZERO).unwrap();
        assert!(links.claim(&expired).is_none());

        let token = links.create().unwrap();
        for _ in 0..MAX_FILES_PER_LINK {
            links.claim(&token).unwrap().complete();
        }
        assert!(links.claim(&token).is_none());
        assert!(!links.lock().links.contains_key(&hash_token(&token)));
    }

    #[test]
    fn concurrent_claims_never_exceed_the_file_limit_and_dropped_ones_return() {
        let links = UploadLinks::default();
        let token = links.create().unwrap();
        let slots: Vec<_> = (0..MAX_FILES_PER_LINK)
            .map(|_| links.claim(&token).unwrap())
            .collect();
        assert!(links.claim(&token).is_none());
        drop(slots);
        assert_eq!(
            links.claim(&token).unwrap().complete(),
            MAX_FILES_PER_LINK - 1
        );
    }

    #[test]
    fn live_links_are_capped_and_expired_ones_free_room() {
        let links = UploadLinks::default();
        for _ in 0..MAX_LIVE_LINKS {
            links.create_with_ttl(Duration::ZERO).unwrap();
        }
        for _ in 0..MAX_LIVE_LINKS {
            links.create().unwrap();
        }
        assert_eq!(
            links.create().unwrap_err().reason,
            SecurityReason::RateLimitExceeded
        );
    }

    #[test]
    fn raw_tokens_never_reach_debug_output() {
        let links = UploadLinks::default();
        let token = links.create().unwrap();
        assert_eq!(token.len(), 64);
        assert!(!format!("{links:?}").contains(&token));
    }

    #[test]
    fn hostile_file_names_are_refused() {
        let long = "a".repeat(256);
        for name in [
            "",
            "  ",
            ".",
            "..",
            "../x",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "gpj.\u{202E}exe",
            &long,
        ] {
            assert!(validate_file_name(name).is_err(), "accepted {name:?}");
        }
        for name in ["report.pdf", "Отчёт за год (1).pdf", ".env", "a..b"] {
            assert_eq!(validate_file_name(name).unwrap(), name);
        }
    }

    #[tokio::test]
    async fn stores_same_named_files_side_by_side() {
        let tmp = tempfile::tempdir().unwrap();
        let links = UploadLinks::default();
        let token = links.create().unwrap();
        let a = store(tmp.path(), &links, &token, "отчёт.pdf", b"one")
            .await
            .unwrap();
        let b = store(tmp.path(), &links, &token, "отчёт.pdf", b"two!")
            .await
            .unwrap();
        assert_ne!(a.file_path, b.file_path);
        assert_eq!((a.size_bytes, b.size_bytes), (3, 4));
        assert_eq!(b.files_left, MAX_FILES_PER_LINK - 2);
        assert_eq!(
            std::fs::read(tmp.path().join(&a.file_path)).unwrap(),
            b"one"
        );
        assert_eq!(
            std::fs::read(tmp.path().join(&b.file_path)).unwrap(),
            b"two!"
        );
        assert_eq!(reserved_in(tmp.path()), 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(tmp.path().join(&a.file_path))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn oversized_empty_and_abandoned_uploads_leave_nothing_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let links = UploadLinks::default();
        let token = links.create().unwrap();

        // Chunked body with no declared length that grows past the limit.
        let slot = links.claim(&token).unwrap();
        let mut pending = PendingUpload::begin(tmp.path(), slot, "a", None, MAX)
            .await
            .unwrap();
        pending.write(&[0; MAX as usize]).await.unwrap();
        assert!(matches!(
            pending.write(b"x").await,
            Err(UploadError::TooLarge { .. })
        ));
        drop(pending);

        assert!(matches!(
            store(tmp.path(), &links, &token, "a", b"").await,
            Err(UploadError::Empty)
        ));

        // Declared length alone is enough to refuse.
        let slot = links.claim(&token).unwrap();
        assert!(matches!(
            PendingUpload::begin(tmp.path(), slot, "a", Some(MAX + 1), MAX).await,
            Err(UploadError::TooLarge { .. })
        ));

        assert!(uploads_entries(tmp.path()).is_empty());
        assert_eq!(reserved_in(tmp.path()), 0);
        assert_eq!(
            links.claim(&token).unwrap().complete(),
            MAX_FILES_PER_LINK - 1
        );
    }

    #[tokio::test]
    async fn quota_counts_stored_and_in_flight_bytes_and_evicts_old_files() {
        let tmp = tempfile::tempdir().unwrap();
        let links = UploadLinks::default();
        let first = links.create().unwrap();
        let second = links.create().unwrap();
        let full = vec![1u8; MAX as usize];
        let mut oldest = None;
        for i in 0..QUOTA_FILES - 1 {
            let token = if i < 10 { &first } else { &second };
            let stored = store(tmp.path(), &links, token, "f", &full).await.unwrap();
            oldest.get_or_insert(stored.file_path);
        }

        let third = links.create().unwrap();
        let in_flight =
            PendingUpload::begin(tmp.path(), links.claim(&third).unwrap(), "f", None, MAX)
                .await
                .unwrap();
        let refused =
            PendingUpload::begin(tmp.path(), links.claim(&third).unwrap(), "f", None, MAX).await;
        assert!(matches!(refused, Err(UploadError::StorageFull)));

        let oldest = tmp.path().join(oldest.unwrap());
        age(oldest.parent().unwrap(), EVICT_MIN_AGE * 2);
        PendingUpload::begin(tmp.path(), links.claim(&third).unwrap(), "f", None, MAX)
            .await
            .unwrap();
        assert!(!oldest.exists());
        drop(in_flight);
    }

    #[tokio::test]
    async fn quota_is_shared_by_accounts_with_the_same_outbox() {
        let tmp = tempfile::tempdir().unwrap();
        let (work, personal) = (UploadLinks::default(), UploadLinks::default());
        let begin = |links: &UploadLinks| {
            let slot = links.claim(&links.create().unwrap()).unwrap();
            PendingUpload::begin(tmp.path(), slot, "f", None, MAX)
        };
        let mut in_flight = Vec::new();
        for _ in 0..QUOTA_FILES / 2 {
            in_flight.push(begin(&work).await.unwrap());
            in_flight.push(begin(&personal).await.unwrap());
        }
        for links in [&work, &personal] {
            assert!(matches!(begin(links).await, Err(UploadError::StorageFull)));
        }
        in_flight.pop();
        begin(&work).await.unwrap();
    }

    #[tokio::test]
    async fn disconnect_while_finishing_never_returns_the_use_of_a_stored_file() {
        for polls in 1..=8 {
            let tmp = tempfile::tempdir().unwrap();
            let links = UploadLinks::default();
            let token = links.create().unwrap();
            let slot = links.claim(&token).unwrap();
            let mut pending = PendingUpload::begin(tmp.path(), slot, "f", None, MAX)
                .await
                .unwrap();
            pending.write(b"x").await.unwrap();

            // Drop the request after a varying number of steps, as a disconnect would.
            let mut finish = Box::pin(pending.finish());
            for _ in 0..polls {
                let done = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(finish.as_mut().poll(cx).is_ready())
                })
                .await;
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            drop(finish);
            tokio::time::sleep(Duration::from_millis(50)).await;

            let stored = uploads_entries(tmp.path())
                .iter()
                .filter(|name| is_upload_id(name))
                .count();
            let left = links.claim(&token).unwrap().complete();
            let used = MAX_FILES_PER_LINK - 1 - left;
            assert_eq!(used as usize, stored, "after {polls} polls");
        }
    }

    #[tokio::test]
    async fn sweep_removes_only_expired_uploads() {
        let tmp = tempfile::tempdir().unwrap();
        sweep_expired(tmp.path()).unwrap();

        let links = UploadLinks::default();
        let token = links.create().unwrap();
        let old = store(tmp.path(), &links, &token, "old", b"x")
            .await
            .unwrap();
        let new = store(tmp.path(), &links, &token, "new", b"x")
            .await
            .unwrap();
        let uploads = tmp.path().join(UPLOADS_DIR_NAME);
        let manual_dir = uploads.join("mine");
        std::fs::create_dir(&manual_dir).unwrap();
        let outside = tmp.path().join("manual.pdf");
        std::fs::write(&outside, b"x").unwrap();
        let part = uploads.join(format!("{}{PART_SUFFIX}", "a".repeat(32)));
        std::fs::write(&part, b"x").unwrap();
        let old_path = tmp.path().join(&old.file_path);
        for path in [old_path.parent().unwrap(), &manual_dir, &outside, &part] {
            age(path, FILE_TTL * 2);
        }

        sweep_expired(tmp.path()).unwrap();
        assert!(!old_path.exists());
        assert!(!part.exists());
        assert!(tmp.path().join(&new.file_path).exists());
        assert!(manual_dir.exists());
        assert!(outside.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_uploads_dir_and_missing_outbox_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), tmp.path().join(UPLOADS_DIR_NAME)).unwrap();
        let links = UploadLinks::default();
        let token = links.create().unwrap();
        assert!(matches!(
            store(tmp.path(), &links, &token, "a", b"x").await,
            Err(UploadError::Io(_))
        ));
        assert!(sweep_expired(tmp.path()).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);

        assert!(matches!(
            store(&tmp.path().join("missing"), &links, &token, "a", b"x").await,
            Err(UploadError::Io(_))
        ));
        assert!(!tmp.path().join("missing").exists());
    }
}
