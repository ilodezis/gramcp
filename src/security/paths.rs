use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::config::Config;
use crate::types::{SecurityError, SecurityReason};

/// Filesystem sandbox validating outbox reads and optional inbox writes via `canonicalize`.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    outbox_dir: PathBuf,
    inbox_dir: Option<PathBuf>,
}

impl PathSandbox {
    /// Constructs a new `PathSandbox` for the given `outbox_dir` and optional `inbox_dir`.
    pub fn new(outbox_dir: PathBuf, inbox_dir: Option<PathBuf>) -> Self {
        Self {
            outbox_dir,
            inbox_dir,
        }
    }

    /// Builds a `PathSandbox` from application configuration.
    pub fn from_config(config: &Config) -> Self {
        Self::new(config.outbox_dir.clone(), config.inbox_dir.clone())
    }

    /// Returns the configured outbox directory.
    pub fn outbox_dir(&self) -> &Path {
        &self.outbox_dir
    }

    /// Returns the configured inbox directory, if any.
    pub fn inbox_dir(&self) -> Option<&Path> {
        self.inbox_dir.as_deref()
    }

    /// Validates an outgoing media path against `outbox_dir` using `std::fs::canonicalize`.
    pub fn validate_outbox_read(&self, candidate: &Path) -> Result<PathBuf, SecurityError> {
        validate_candidate_basics(candidate)?;
        let canon_root = canonicalize_dir_root(&self.outbox_dir, "outbox")?;
        if candidate.is_absolute()
            && !is_absolute_candidate_within_root(candidate, &self.outbox_dir, &canon_root, true)
        {
            return Err(outbox_outside_error());
        }
        let joined = resolve_against_root(&self.outbox_dir, candidate);

        if let Ok(sym_meta) = std::fs::symlink_metadata(&joined)
            && sym_meta.file_type().is_symlink()
        {
            let canon_link = std::fs::canonicalize(&joined).map_err(|_| outbox_outside_error())?;
            if !canon_link.starts_with(&canon_root) {
                return Err(outbox_outside_error());
            }
        }

        match std::fs::canonicalize(&joined) {
            Ok(canon_target) => {
                if !canon_target.starts_with(&canon_root) {
                    return Err(outbox_outside_error());
                }
                let canon_parent = canon_target.parent().ok_or_else(outbox_outside_error)?;
                verify_intermediate_dir_walk(&canon_root, canon_parent)
                    .map_err(|_| outbox_outside_error())?;
                if !canon_target.is_file() {
                    return Err(SecurityError::new(
                        SecurityReason::PathForbidden,
                        format!(
                            "outbox target is not a regular file: {}",
                            candidate.display()
                        ),
                    ));
                }
                Ok(canon_target)
            }
            Err(err) => {
                // Only report FileNotFound if the parent directory legitimately resolves inside outbox;
                // otherwise return PathForbidden so external filesystem probing receives no existence oracle.
                if err.kind() == std::io::ErrorKind::NotFound
                    && let Some(parent) = joined.parent()
                    && let Ok(canon_parent) = std::fs::canonicalize(parent)
                    && canon_parent.starts_with(&canon_root)
                    && verify_intermediate_dir_walk(&canon_root, &canon_parent).is_ok()
                {
                    return Err(SecurityError::new(
                        SecurityReason::FileNotFound,
                        format!("file not found in outbox: {}", candidate.display()),
                    ));
                }
                Err(outbox_outside_error())
            }
        }
    }

    /// Validates an outbox read path and enforces the configured maximum media byte size.
    pub fn validate_outbox_read_with_max_bytes(
        &self,
        candidate: &Path,
        max_bytes: u64,
    ) -> Result<PathBuf, SecurityError> {
        let canon = self.validate_outbox_read(candidate)?;
        let meta = std::fs::metadata(&canon).map_err(|err| {
            SecurityError::new(
                SecurityReason::PathForbidden,
                format!("failed to stat outbox file {}: {err}", canon.display()),
            )
        })?;
        if meta.len() > max_bytes {
            return Err(SecurityError::new(
                SecurityReason::LengthExceeded,
                format!(
                    "media file size {} bytes exceeds media_max_bytes limit of {} bytes",
                    meta.len(),
                    max_bytes
                ),
            ));
        }
        Ok(canon)
    }

    /// Validates a download write destination against the configured `inbox_dir`.
    pub fn validate_inbox_write(&self, candidate: &Path) -> Result<PathBuf, SecurityError> {
        let inbox_root = self.inbox_dir.as_deref().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::PathForbidden,
                "inbox_dir is not configured; media downloads are disabled",
            )
        })?;
        validate_candidate_basics(candidate)?;
        let raw_bytes = candidate.as_os_str().as_encoded_bytes();
        if raw_bytes == b"."
            || raw_bytes.ends_with(b"/.")
            || raw_bytes.ends_with(b"/")
            || raw_bytes.ends_with(b"\\.")
            || raw_bytes.ends_with(b"\\")
            || !matches!(
                candidate.components().next_back(),
                Some(Component::Normal(_))
            )
        {
            return Err(SecurityError::new(
                SecurityReason::PathForbidden,
                format!(
                    "destination path must end with a file name: {}",
                    candidate.display()
                ),
            ));
        }
        let canon_inbox = canonicalize_dir_root(inbox_root, "inbox")?;
        if candidate.is_absolute()
            && !is_absolute_candidate_within_root(candidate, inbox_root, &canon_inbox, true)
        {
            return Err(inbox_outside_error());
        }
        let joined = resolve_against_root(inbox_root, candidate);

        let file_name = joined.file_name().ok_or_else(|| {
            SecurityError::new(
                SecurityReason::PathForbidden,
                "destination path must specify a target filename",
            )
        })?;
        if file_name == "." || file_name == ".." {
            return Err(SecurityError::new(
                SecurityReason::PathForbidden,
                "invalid destination filename",
            ));
        }

        let parent = joined
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(inbox_root);
        let canon_parent = std::fs::canonicalize(parent).map_err(|_| inbox_outside_error())?;
        if !canon_parent.starts_with(&canon_inbox) || !canon_parent.is_dir() {
            return Err(inbox_outside_error());
        }
        verify_intermediate_dir_walk(&canon_inbox, &canon_parent)
            .map_err(|_| inbox_outside_error())?;

        // Reject overwriting existing symlinks (including broken symlinks) or directories.
        if let Ok(sym_meta) = std::fs::symlink_metadata(&joined) {
            if sym_meta.file_type().is_symlink() {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    format!(
                        "writing through a symlink is forbidden: {}",
                        candidate.display()
                    ),
                ));
            }
            if sym_meta.is_dir() {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    format!("destination path is a directory: {}", candidate.display()),
                ));
            }
        }

        Ok(canon_parent.join(file_name))
    }
}

/// Single message for every outbox failure that is not provably inside the root, so callers cannot
/// distinguish existing from missing paths (or symlink escapes) outside the sandbox.
fn outbox_outside_error() -> SecurityError {
    SecurityError::new(
        SecurityReason::PathForbidden,
        "path is not a readable file inside the outbox directory",
    )
}

/// Single message for every inbox destination failure that is not provably inside the root.
fn inbox_outside_error() -> SecurityError {
    SecurityError::new(
        SecurityReason::PathForbidden,
        "destination must be inside the inbox directory and its parent directory must already exist",
    )
}

fn canonicalize_dir_root(dir: &Path, label: &str) -> Result<PathBuf, SecurityError> {
    let canon = std::fs::canonicalize(dir).map_err(|err| {
        SecurityError::new(
            SecurityReason::PathForbidden,
            format!("{label} directory {} is inaccessible: {err}", dir.display()),
        )
    })?;
    if !canon.is_dir() {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!("{label} path {} is not a directory", dir.display()),
        ));
    }
    Ok(canon)
}

fn validate_candidate_basics(candidate: &Path) -> Result<(), SecurityError> {
    if candidate.as_os_str().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            "file path cannot be empty",
        ));
    }
    let raw_bytes = candidate.as_os_str().as_encoded_bytes();
    if raw_bytes.contains(&0) {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            "file path contains null byte",
        ));
    }
    // Reject UNC, verbatim (`\\?\`), device namespace (`\\.\`), and forward-slash UNC forms before any OS path lookup.
    if raw_bytes.starts_with(b"\\\\")
        || raw_bytes.starts_with(b"//")
        || raw_bytes.starts_with(b"/\\")
        || raw_bytes.starts_with(b"\\/")
    {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "UNC and device namespace paths are forbidden: {}",
                candidate.display()
            ),
        ));
    }
    let mut has_prefix = false;
    let mut has_root = false;
    for component in candidate.components() {
        match component {
            Component::Prefix(prefix) => {
                has_prefix = true;
                if !matches!(prefix.kind(), Prefix::Disk(_)) {
                    return Err(SecurityError::new(
                        SecurityReason::PathForbidden,
                        format!("unsupported path prefix in path: {}", candidate.display()),
                    ));
                }
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::ParentDir => {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    format!(
                        "parent traversal (..) is forbidden in path: {}",
                        candidate.display()
                    ),
                ));
            }
            Component::CurDir => {}
            Component::Normal(seg) => {
                validate_normal_component(seg, candidate)?;
            }
        }
    }
    if (has_prefix || has_root) && !candidate.is_absolute() {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "drive-relative and root-relative paths are forbidden: {}",
                candidate.display()
            ),
        ));
    }
    Ok(())
}

fn validate_normal_component(seg: &OsStr, candidate: &Path) -> Result<(), SecurityError> {
    let bytes = seg.as_encoded_bytes();
    if bytes.contains(&b':') {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "alternate data stream syntax (:) is forbidden in path: {}",
                candidate.display()
            ),
        ));
    }
    if bytes.ends_with(b".") || bytes.ends_with(b" ") {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "trailing dot or space is forbidden in path component: {}",
                candidate.display()
            ),
        ));
    }
    if is_windows_reserved_device_name(bytes) {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            format!(
                "reserved Windows device name is forbidden in path: {}",
                candidate.display()
            ),
        ));
    }
    Ok(())
}

fn is_windows_reserved_device_name(bytes: &[u8]) -> bool {
    let mut trimmed = bytes;
    while let Some(&last) = trimmed.last() {
        if last == b'.' || last == b' ' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    let stem = match trimmed.iter().position(|&b| b == b'.') {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };
    let mut stem_trimmed = stem;
    while stem_trimmed.last() == Some(&b' ') {
        stem_trimmed = &stem_trimmed[..stem_trimmed.len() - 1];
    }
    matches!(stem_trimmed.len(), 3 | 4)
        && (stem_trimmed.eq_ignore_ascii_case(b"CON")
            || stem_trimmed.eq_ignore_ascii_case(b"PRN")
            || stem_trimmed.eq_ignore_ascii_case(b"AUX")
            || stem_trimmed.eq_ignore_ascii_case(b"NUL")
            || (stem_trimmed.len() == 4
                && (stem_trimmed[..3].eq_ignore_ascii_case(b"COM")
                    || stem_trimmed[..3].eq_ignore_ascii_case(b"LPT"))
                && matches!(stem_trimmed[3], b'1'..=b'9')))
}

fn verify_intermediate_dir_walk(canon_root: &Path, canon_dir: &Path) -> Result<(), SecurityError> {
    let rel = canon_dir.strip_prefix(canon_root).map_err(|_| {
        SecurityError::new(
            SecurityReason::PathForbidden,
            "directory lies outside sandbox root",
        )
    })?;

    #[cfg(unix)]
    {
        verify_intermediate_dir_walk_unix(canon_root, rel)
    }

    #[cfg(not(unix))]
    {
        verify_intermediate_dir_walk_non_unix(canon_root, rel)
    }
}

#[cfg(unix)]
fn verify_intermediate_dir_walk_unix(canon_root: &Path, rel: &Path) -> Result<(), SecurityError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    struct DirFd(libc::c_int);
    impl Drop for DirFd {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid open directory fd owned exclusively by `DirFd`.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    let c_root = CString::new(canon_root.as_os_str().as_bytes()).map_err(|_| {
        SecurityError::new(
            SecurityReason::PathForbidden,
            "sandbox root contains null byte",
        )
    })?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_root` is a valid NUL-terminated C string; any fd >= 0 is owned by `DirFd`.
    let root_fd = unsafe { libc::open(c_root.as_ptr(), flags) };
    if root_fd < 0 {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            "sandbox root is not an accessible non-symlink directory",
        ));
    }
    let mut cur = DirFd(root_fd);

    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                    SecurityError::new(
                        SecurityReason::PathForbidden,
                        "path component contains null byte",
                    )
                })?;
                // SAFETY: `cur.0` is an open directory fd and `c_seg` is a valid NUL-terminated C string.
                let next_fd = unsafe { libc::openat(cur.0, c_seg.as_ptr(), flags) };
                if next_fd < 0 {
                    return Err(SecurityError::new(
                        SecurityReason::PathForbidden,
                        "intermediate directory is not a non-symlink directory inside sandbox",
                    ));
                }
                cur = DirFd(next_fd);
            }
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    "unexpected path component during sandbox walk",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_intermediate_dir_walk_non_unix(
    canon_root: &Path,
    rel: &Path,
) -> Result<(), SecurityError> {
    let root_meta = std::fs::symlink_metadata(canon_root).map_err(|_| {
        SecurityError::new(
            SecurityReason::PathForbidden,
            "sandbox root is not accessible",
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(SecurityError::new(
            SecurityReason::PathForbidden,
            "sandbox root is not a non-symlink directory",
        ));
    }
    let mut cur = canon_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur).map_err(|_| {
                    SecurityError::new(
                        SecurityReason::PathForbidden,
                        "intermediate directory is not accessible",
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(SecurityError::new(
                        SecurityReason::PathForbidden,
                        "intermediate directory is not a non-symlink directory inside sandbox",
                    ));
                }
            }
            _ => {
                return Err(SecurityError::new(
                    SecurityReason::PathForbidden,
                    "unexpected path component during sandbox walk",
                ));
            }
        }
    }
    Ok(())
}

struct NormalizedPath<'a> {
    drive: Option<u8>,
    has_root: bool,
    segments: Vec<&'a OsStr>,
}

fn normalize_syntactic_path(path: &Path) -> Option<NormalizedPath<'_>> {
    let mut drive = None;
    let mut has_root = false;
    let mut segments = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                // Canonicalized Windows paths use `VerbatimDisk` (`\\?\C:\...`); normalize to uppercase drive letter.
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    drive = Some(letter.to_ascii_uppercase());
                }
                _ => return None,
            },
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                segments.pop()?;
            }
            Component::Normal(seg) => segments.push(seg),
        }
    }

    Some(NormalizedPath {
        drive,
        has_root,
        segments,
    })
}

fn segments_match(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(windows) {
        match (a.to_str(), b.to_str()) {
            (Some(a_str), Some(b_str)) => {
                if a_str.is_ascii() && b_str.is_ascii() {
                    a_str.eq_ignore_ascii_case(b_str)
                } else {
                    a_str.to_lowercase() == b_str.to_lowercase()
                }
            }
            _ => a == b,
        }
    } else {
        a == b
    }
}

fn is_syntactically_under(candidate: &Path, root: &Path, require_strict_child: bool) -> bool {
    let Some(cand) = normalize_syntactic_path(candidate) else {
        return false;
    };
    let Some(root_norm) = normalize_syntactic_path(root) else {
        return false;
    };
    if !cand.has_root || !root_norm.has_root || cand.drive != root_norm.drive {
        return false;
    }
    let valid_len = if require_strict_child {
        cand.segments.len() > root_norm.segments.len()
    } else {
        cand.segments.len() >= root_norm.segments.len()
    };
    if !valid_len {
        return false;
    }
    cand.segments
        .iter()
        .zip(root_norm.segments.iter())
        .all(|(c_seg, r_seg)| segments_match(c_seg, r_seg))
}

fn is_absolute_candidate_within_root(
    candidate: &Path,
    configured_root: &Path,
    canon_root: &Path,
    require_strict_child: bool,
) -> bool {
    is_syntactically_under(candidate, canon_root, require_strict_child)
        || (configured_root.is_absolute()
            && is_syntactically_under(candidate, configured_root, require_strict_child))
}

fn resolve_against_root(root: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sandbox() -> (TempDir, TempDir, PathSandbox) {
        let outbox = TempDir::new().expect("outbox tempdir");
        let inbox = TempDir::new().expect("inbox tempdir");
        let sandbox = PathSandbox::new(
            outbox.path().to_path_buf(),
            Some(inbox.path().to_path_buf()),
        );
        (outbox, inbox, sandbox)
    }

    #[cfg(unix)]
    #[test]
    fn outbox_failures_outside_root_share_one_message() {
        use std::os::unix::fs::symlink;

        let (_outbox, _other_dir_guard, sandbox) = sandbox();
        let outside = TempDir::new().expect("outside tempdir");
        let existing = outside.path().join("secret.txt");
        std::fs::write(&existing, b"secret").expect("write outside file");
        let missing = outside.path().join("missing.txt");
        let missing_parent = outside.path().join("no_such_dir").join("file.txt");
        let escape_link = sandbox.outbox_dir().join("escape");
        symlink(&existing, &escape_link).expect("symlink escape");
        let broken_link = sandbox.outbox_dir().join("broken");
        symlink(&missing, &broken_link).expect("broken symlink");

        let messages: Vec<String> = [
            existing.as_path(),
            missing.as_path(),
            missing_parent.as_path(),
            escape_link.as_path(),
            broken_link.as_path(),
        ]
        .into_iter()
        .map(|path| {
            let err = sandbox
                .validate_outbox_read(path)
                .expect_err("outside path must be rejected");
            assert_eq!(err.reason, SecurityReason::PathForbidden);
            err.message
        })
        .collect();
        assert!(
            messages.windows(2).all(|pair| pair[0] == pair[1]),
            "outside-root failures must not differ: {messages:?}"
        );
    }

    #[test]
    fn outbox_non_symlink_failures_outside_root_share_one_message() {
        let (_outbox, _inbox, sandbox) = sandbox();
        let outside = TempDir::new().expect("outside tempdir");
        let existing = outside.path().join("secret.txt");
        std::fs::write(&existing, b"secret").expect("write outside file");
        let missing = outside.path().join("missing.txt");
        let missing_parent = outside.path().join("no_such_dir").join("file.txt");

        let messages: Vec<String> = [
            existing.as_path(),
            missing.as_path(),
            missing_parent.as_path(),
        ]
        .into_iter()
        .map(|path| {
            let err = sandbox
                .validate_outbox_read(path)
                .expect_err("outside path must be rejected");
            assert_eq!(err.reason, SecurityReason::PathForbidden);
            err.message
        })
        .collect();
        assert!(
            messages.windows(2).all(|pair| pair[0] == pair[1]),
            "outside-root failures must not differ: {messages:?}"
        );
    }

    #[test]
    fn outbox_missing_file_inside_root_still_reports_not_found() {
        let (outbox, _inbox, sandbox) = sandbox();
        let err = sandbox
            .validate_outbox_read(&outbox.path().join("missing.txt"))
            .expect_err("missing file");
        assert_eq!(err.reason, SecurityReason::FileNotFound);
    }

    #[test]
    fn inbox_failures_outside_root_share_one_message() {
        let (_outbox, _inbox, sandbox) = sandbox();
        let outside = TempDir::new().expect("outside tempdir");
        let existing_parent = outside.path().join("file.bin");
        let missing_parent = outside.path().join("no_such_dir").join("file.bin");

        let a = sandbox
            .validate_inbox_write(&existing_parent)
            .expect_err("existing outside parent");
        let b = sandbox
            .validate_inbox_write(&missing_parent)
            .expect_err("missing outside parent");
        assert_eq!(a.reason, SecurityReason::PathForbidden);
        assert_eq!(a.message, b.message);
        assert!(
            !a.message.contains("os error") && !a.message.contains("No such file"),
            "message must not carry OS error text: {}",
            a.message
        );
    }

    #[test]
    fn rejects_unc_verbatim_and_device_namespace_paths_before_fs_access() {
        let (_outbox, _inbox, sandbox) = sandbox();
        let malicious_paths = [
            r"\\evil.example\share\file",
            "//evil.example/share/file",
            r"\\?\UNC\evil.example\share\file",
            r"\\.\pipe\test",
            r"\\.\C:\Windows\win.ini",
        ];

        for raw in malicious_paths {
            let candidate = Path::new(raw);
            let outbox_err = sandbox
                .validate_outbox_read(candidate)
                .expect_err("outbox must reject UNC/device path");
            assert_eq!(
                outbox_err.reason,
                SecurityReason::PathForbidden,
                "unexpected outbox reason for {raw}: {outbox_err:?}"
            );

            let inbox_err = sandbox
                .validate_inbox_write(candidate)
                .expect_err("inbox must reject UNC/device path");
            assert_eq!(
                inbox_err.reason,
                SecurityReason::PathForbidden,
                "unexpected inbox reason for {raw}: {inbox_err:?}"
            );
        }
    }

    #[test]
    fn allows_valid_relative_and_absolute_paths_inside_roots() {
        let (outbox, inbox, sandbox) = sandbox();
        let nested_dir = outbox.path().join("nested");
        std::fs::create_dir_all(&nested_dir).expect("create nested outbox dir");
        let out_file = nested_dir.join("report.txt");
        std::fs::write(&out_file, b"ok").expect("write outbox file");

        let rel_out = sandbox
            .validate_outbox_read(Path::new("nested/report.txt"))
            .expect("relative outbox file");
        let abs_out = sandbox
            .validate_outbox_read(&out_file)
            .expect("absolute outbox file");
        assert_eq!(rel_out, abs_out);

        let inbox_sub = inbox.path().join("sub");
        std::fs::create_dir_all(&inbox_sub).expect("create nested inbox dir");
        let rel_in = sandbox
            .validate_inbox_write(Path::new("sub/download.bin"))
            .expect("relative inbox destination");
        let abs_in = sandbox
            .validate_inbox_write(&inbox_sub.join("download.bin"))
            .expect("absolute inbox destination");
        assert_eq!(rel_in, abs_in);
    }

    #[test]
    fn rejects_sibling_prefixes_and_root_itself() {
        let dir = TempDir::new().expect("parent tempdir");
        let outbox = dir.path().join("outbox");
        let outbox2 = dir.path().join("outbox2");
        let inbox = dir.path().join("inbox");
        let inbox2 = dir.path().join("inbox2");
        std::fs::create_dir_all(&outbox).expect("outbox dir");
        std::fs::create_dir_all(&outbox2).expect("outbox2 dir");
        std::fs::create_dir_all(&inbox).expect("inbox dir");
        std::fs::create_dir_all(&inbox2).expect("inbox2 dir");
        std::fs::write(outbox2.join("secret.txt"), b"secret").expect("sibling file");

        let sandbox = PathSandbox::new(outbox.clone(), Some(inbox.clone()));

        assert_eq!(
            sandbox
                .validate_outbox_read(&outbox2.join("secret.txt"))
                .expect_err("sibling outbox prefix")
                .reason,
            SecurityReason::PathForbidden
        );
        assert_eq!(
            sandbox
                .validate_outbox_read(&outbox)
                .expect_err("outbox directory itself")
                .reason,
            SecurityReason::PathForbidden
        );
        assert_eq!(
            sandbox
                .validate_inbox_write(&inbox2.join("evil.bin"))
                .expect_err("sibling inbox prefix")
                .reason,
            SecurityReason::PathForbidden
        );
        assert_eq!(
            sandbox
                .validate_inbox_write(&inbox)
                .expect_err("inbox directory itself")
                .reason,
            SecurityReason::PathForbidden
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_verbatim_drive_relative_and_root_relative_paths_and_handles_drive_case() {
        let (outbox, inbox, sandbox) = sandbox();
        let file = outbox.path().join("case.txt");
        std::fs::write(&file, b"ok").expect("write case file");

        // Verbatim disk prefix must be rejected.
        let verbatim = std::fs::canonicalize(&file).expect("canonicalize file");
        assert_eq!(
            sandbox
                .validate_outbox_read(&verbatim)
                .expect_err("verbatim disk path must be rejected")
                .reason,
            SecurityReason::PathForbidden
        );
        assert_eq!(
            sandbox
                .validate_inbox_write(&std::fs::canonicalize(inbox.path()).unwrap().join("dl.bin"))
                .expect_err("verbatim disk inbox path must be rejected")
                .reason,
            SecurityReason::PathForbidden
        );

        // Drive-relative ("C:foo.txt") and root-without-drive ("\foo.txt", "/foo.txt") must be rejected.
        for bad in ["C:foo.txt", r"\Windows\win.ini", "/etc/passwd"] {
            assert_eq!(
                sandbox
                    .validate_outbox_read(Path::new(bad))
                    .expect_err("drive/root-relative outbox path must be rejected")
                    .reason,
                SecurityReason::PathForbidden
            );
            assert_eq!(
                sandbox
                    .validate_inbox_write(Path::new(bad))
                    .expect_err("drive/root-relative inbox path must be rejected")
                    .reason,
                SecurityReason::PathForbidden
            );
        }

        // Valid absolute path with flipped drive-letter case must still succeed.
        let raw = file.to_string_lossy();
        let flipped = if raw.starts_with(|c: char| c.is_ascii_uppercase()) {
            format!("{}{}", raw[..1].to_ascii_lowercase(), &raw[1..])
        } else {
            format!("{}{}", raw[..1].to_ascii_uppercase(), &raw[1..])
        };
        assert!(
            sandbox.validate_outbox_read(Path::new(&flipped)).is_ok(),
            "flipped drive letter case {flipped} should match outbox root"
        );
    }

    #[test]
    fn rejects_ads_trailing_dots_spaces_and_windows_reserved_device_names() {
        let (_outbox, _inbox, sandbox) = sandbox();

        let bad_paths = [
            "file.txt:Zone.Identifier",
            "sub:stream/file.txt",
            "file.txt.",
            "file.txt ",
            "sub./file.txt",
            "sub /file.txt",
            "CON",
            "con.txt",
            "PrN.tar.gz",
            "aux",
            "NUL.log",
            "COM1",
            "com9.bin",
            "LPT1",
            "lpt9.dat",
            "sub/NUL/file.txt",
            "sub/CON .txt",
        ];

        for raw in bad_paths {
            let p = Path::new(raw);
            assert_eq!(
                sandbox
                    .validate_outbox_read(p)
                    .expect_err(&format!("outbox must reject {raw}"))
                    .reason,
                SecurityReason::PathForbidden
            );
            assert_eq!(
                sandbox
                    .validate_inbox_write(p)
                    .expect_err(&format!("inbox must reject {raw}"))
                    .reason,
                SecurityReason::PathForbidden
            );
        }

        // Lookalikes that are NOT reserved Windows device names must pass basic validation.
        for ok_name in ["COM0", "COM10", "LPT0", "LPT10", "console.txt", "my.con"] {
            assert!(
                validate_candidate_basics(Path::new(ok_name)).is_ok(),
                "{ok_name} should pass validate_candidate_basics"
            );
        }
    }

    #[test]
    fn intermediate_dir_walk_verifies_containment_and_rejects_outside_and_missing_dirs() {
        let (outbox, _inbox, _sandbox) = sandbox();
        let outside = TempDir::new().expect("outside tempdir");
        let canon_outbox = std::fs::canonicalize(outbox.path()).unwrap();
        let canon_outside = std::fs::canonicalize(outside.path()).unwrap();
        let nested = outbox.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        let canon_nested = std::fs::canonicalize(&nested).unwrap();

        assert!(verify_intermediate_dir_walk(&canon_outbox, &canon_outbox).is_ok());
        assert!(verify_intermediate_dir_walk(&canon_outbox, &canon_nested).is_ok());
        assert_eq!(
            verify_intermediate_dir_walk(&canon_outbox, &canon_outside)
                .unwrap_err()
                .reason,
            SecurityReason::PathForbidden
        );
        assert_eq!(
            verify_intermediate_dir_walk(&canon_outbox, &canon_outbox.join("missing"))
                .unwrap_err()
                .reason,
            SecurityReason::PathForbidden
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_intermediate_dir_walk_rejects_symlink_components_via_openat_nofollow() {
        use std::os::unix::fs::symlink;

        let (outbox, _inbox, _sandbox) = sandbox();
        let canon_outbox = std::fs::canonicalize(outbox.path()).unwrap();
        let real_sub = canon_outbox.join("real_sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        let sym_sub = canon_outbox.join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();

        assert!(verify_intermediate_dir_walk(&canon_outbox, &real_sub).is_ok());
        assert_eq!(
            verify_intermediate_dir_walk(&canon_outbox, &sym_sub)
                .unwrap_err()
                .reason,
            SecurityReason::PathForbidden
        );
    }
}
