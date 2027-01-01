//! Reading files with a limit (I-33, I-34): at most so many bytes, only a regular file, no magic
//! path. Child module of `cli_util`.

use std::path::Path;

use crate::sanitize::{sanitize_path_display, SafeDetail};

// The program reads the content of files through this helper and never with `std::fs::read*`.
// LIMIT: no tool checks this rule.
//
// ⚠ THREE places read without the helper on purpose and open the file themselves:
// - `audit_rotation::scan_audit_file_streaming` streams the audit chain without a cap and does the
//   other checks itself.
// - `release::binary_sha256` hashes the binary in pieces (I-40).
// - `door.rs` reads the tables of the kernel under /proc, which the helper refuses.

/// Why a bounded read is refused. Every variant is EXACTLY one reason, so tests and callers can
/// tell them apart.
///
/// ⚠ Do NOT merge `NotFound` into `Io`: callers branch on it, such as
/// `secret_store::recover_pending_secret_op` (without an intent there is nothing to do,
/// SECRET_STORE_SPEC §6.2). For them "missing" would become "unreadable".
#[derive(Debug)]
pub(crate) enum ReadError {
    /// The file does not exist.
    NotFound,
    /// No regular file: a FIFO, a device, a directory or a socket.
    NotRegularFile,
    /// The resolved path is under /proc, /sys or /dev.
    MagicPath,
    /// The file is larger than `max_bytes`.
    TooLarge { limit: u64 },
    /// The content is no valid UTF-8 (only from `read_file_bounded_string`).
    ///
    /// ⛔ Do NOT merge it into `Io` (see above), and do NOT add the position of the byte: nobody
    /// reads it.
    InvalidUtf8,
    /// Any other I/O error (permissions, ELOOP from O_NOFOLLOW, an error of the kernel).
    ///
    /// ⛔ The text is ALWAYS printable ASCII: it is a `SafeDetail`, and only `SafeDetail::new`
    /// builds it, which sends ALL of the text (the path AND `{e}`) through `sanitize_cli_echo`; a
    /// raw text does not compile. So every sink leaves it unchanged, and every type that wraps
    /// it, as text (`SecretStoreError::Io`, `ConfigError::Io`) or as a value
    /// (`ListingLoadError::ConfigRead`), inherits this without knowing it.
    Io(SafeDetail),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::NotFound => write!(f, "file not found"),
            ReadError::NotRegularFile => {
                write!(f, "not a regular file (FIFO/device/directory rejected)")
            }
            ReadError::MagicPath => write!(f, "magic path rejected (/proc, /sys, /dev)"),
            ReadError::TooLarge { limit } => write!(f, "file exceeds limit of {limit} bytes"),
            ReadError::InvalidUtf8 => write!(f, "invalid UTF-8"),
            ReadError::Io(msg) => write!(f, "{}", msg.as_str()),
        }
    }
}

/// I-34: whether a path that is already RESOLVED is under /proc, /sys or /dev.
///
/// `Path::starts_with` compares whole components, so "/procedure" does NOT match; a comparison of
/// the text would refuse legitimate paths.
///
/// ⛔ Do not write this rule a second time: two versions of one security rule drift apart.
///
/// It expects a CANONICAL path. Otherwise the answer is worthless, since a symlink hides the
/// target.
// §I-34:magic-path-reject
pub(crate) fn is_magic_path(canonical: &Path) -> bool {
    canonical.starts_with("/proc") || canonical.starts_with("/sys") || canonical.starts_with("/dev")
}

/// Reads a file with a hard cap on its bytes; only a regular file, no magic path (I-33/I-34).
///
/// The ORDER is resolve, check, open, not that of the stages in MATRIX_RULES §V.16.14: so the
/// checks judge the TARGET of a symlink, and a `config.toml` that is a symlink on purpose keeps
/// working.
///
/// ⚠ The promise is exactly: **the path, as resolved at the check, was not under /proc, /sys or
/// /dev**. It is NOT that a magic file is never read: `open` takes a PATH and resolves it again. If
/// a directory in between becomes a symlink meanwhile, another place is opened than the one that
/// was checked, since `O_NOFOLLOW` covers only the last part. In the home that gains nothing: its
/// file names are constants (`config.toml`, `audit.json` …), and /proc, /sys and /dev have none of
/// them.
///
/// What stops what:
/// - A symlink to a device or another magic file: `canonicalize` resolves it, then `MagicPath`.
/// - A symlink to a FIFO or a directory: the check of the type at the descriptor, `NotRegularFile`.
/// - A huge file: the size at the descriptor, and the cap once more after reading.
///
/// LIMITS:
/// - There is NO time limit: on FUSE or on a network file system `canonicalize`, `open` and `read`
///   can hang forever (`THREAT_MODEL` F11/F12). `O_NONBLOCK` helps only against a FIFO.
/// - `O_NOFOLLOW` works only against a swap for a symlink BETWEEN `canonicalize` and `open`. Such a
///   race cannot be produced reliably, so no cell covers it.
/// - A symlink in a directory in between is not caught. `openat2` could do that, but it needs
///   Linux 5.6, and the gateway supports older kernels.
// §I-33:file-read-bounded · §I-34:magic-path-reject
pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ReadError> {
    let file = open_bounded(path, max_bytes)?;

    // Stage 5: the bounded read. `saturating_add`, since `u64::MAX` means "no cap" and must not
    // overflow.
    use std::io::Read;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ReadError::Io(SafeDetail::new(format!("read: {e}"))))?;

    // Stage 6: the cap once more, so that never more than `max_bytes` come out, even if stage 4 was
    // wrong. That happens if
    //   (a) the file GROWS between stage 4 and the read,
    //   (b) procfs or sysfs is mounted outside of the three prefixes, or
    //   (c) a FUSE server reports a wrong `st_size`.
    // No cell covers this branch: none of the three can be produced reliably in one.
    if buf.len() as u64 > max_bytes {
        return Err(ReadError::TooLarge { limit: max_bytes });
    }
    Ok(buf)
}

/// Stages 1 to 4 of [`read_file_bounded`]: resolved, no magic path, opened with `O_NOFOLLOW` and
/// `O_NONBLOCK`, a regular file of at most `max_bytes`. It returns the descriptor, for a reader
/// with its own buffer (`cli_door_token.rs::read_setting` reads a secret into a fixed one that is
/// zeroed) and for a lock on the file. Promise and limits are the same.
pub(crate) fn open_bounded(path: &Path, max_bytes: u64) -> Result<std::fs::File, ReadError> {
    // Stage 1: resolve, so that the next stages judge the TARGET and not the way there.
    let canonical = std::fs::canonicalize(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ReadError::NotFound,
        _ => ReadError::Io(SafeDetail::new(format!(
            "canonicalize: {e} (path: {})",
            sanitize_path_display(path)
        ))),
    })?;

    // Stage 2: no magic path (I-34).
    if is_magic_path(&canonical) {
        return Err(ReadError::MagicPath);
    }

    // Stage 3: open. Without O_NONBLOCK an `open` would hang BEFORE the check of the type if a FIFO
    // is in the place of the file; for a regular file the flag changes nothing. O_NOFOLLOW: see the
    // limits of `read_file_bounded`.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&canonical).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ReadError::NotFound,
        _ => ReadError::Io(SafeDetail::new(format!(
            "open: {e} (path: {})",
            sanitize_path_display(&canonical)
        ))),
    })?;

    // Stage 4: type AND size from ONE `metadata` call on the descriptor, so nothing can be swapped
    // in between.
    let meta = file
        .metadata()
        .map_err(|e| ReadError::Io(SafeDetail::new(format!("metadata: {e}"))))?;
    if !meta.file_type().is_file() {
        return Err(ReadError::NotRegularFile);
    }
    // Refusing BEFORE the read saves reading up to a large cap (audit: 100 MiB). It is NEVER the
    // only check, since the length and what is really read can differ (stage 6): whoever reads the
    // content limits it again (stage 6 of `read_file_bounded`, the loop in
    // `cli_door_token.rs::read_setting`).
    if meta.len() > max_bytes {
        return Err(ReadError::TooLarge { limit: max_bytes });
    }
    Ok(file)
}

/// [`read_file_bounded`] as text; no valid UTF-8 is [`ReadError::InvalidUtf8`].
// §I-33:file-read-bounded
pub(crate) fn read_file_bounded_string(path: &Path, max_bytes: u64) -> Result<String, ReadError> {
    let bytes = read_file_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| ReadError::InvalidUtf8)
}
