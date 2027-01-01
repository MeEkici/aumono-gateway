//! Helpers for hashes and hex: `binary_sha256` for the comparison at the start
//! (`cli_boot.rs::check_self_integrity`), and `hex_encode`, `hex_decode`, `HEX_DIGITS`, `hex_digit`
//! and `hex_pair` for every module that writes or reads bytes as hex.
//!
//! The program checks no signature of its own: whoever replaces the program replaces the check with
//! it. That it is genuine is checked before it is installed, by the package manager against the
//! signature of the repository (`CORE_CHARTA §6`). The comparison at the start is no proof of that.

use std::path::Path;

use sha2::{Digest, Sha256};

/// The error of `binary_sha256`. Its text reaches stderr through
/// `cli_boot.rs::check_self_integrity`.
// `Debug` is there for `Result::unwrap` in the tests.
#[derive(Debug)]
pub enum ReleaseError {
    IoError(String),
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::IoError(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

/// How much `binary_sha256` reads at once (I-40). It is constant, so the memory it needs does NOT
/// grow with the file.
const BINARY_CHUNK_SIZE: usize = 64 * 1024;

/// Where `binary_sha256` gives up on a stream that never ends, as a FUSE or network file system can
/// deliver one. It is no policy for the size of the program (THREAT_MODEL §6.13 B2): it is far
/// above that on purpose, so it never stands in the way of a real one.
const MAX_BINARY_BYTES: u64 = 1024 * 1024 * 1024;

/// The SHA-256 of a file as hex: 64 characters in lower case.
///
/// ⚠ Use it ONLY for a path the caller controls. Unlike
/// `cli_util_bounded_read.rs::read_file_bounded` it refuses no magic path, checks no file type and
/// sets neither `O_NOFOLLOW` nor `O_NONBLOCK`; it knows only the bound against an endless stream
/// ([`MAX_BINARY_BYTES`]).
///
/// It follows symlinks, and `/proc/self/exe` does NOT protect against that: `current_exe()` reads
/// the link and returns a path as text, which `File::open` resolves once more. So it hashes what
/// the name points to at the moment of opening, not necessarily the running program.
///
/// Two things protect the path of the running program in practice: the kernel refuses to write to a
/// program that runs (ETXTBSY), and the directory a package installs into belongs to root. Neither
/// holds for a path chosen freely.
///
/// LIMIT: no cell covers a symlink.
pub(crate) fn binary_sha256(path: &Path) -> Result<String, ReleaseError> {
    binary_sha256_bounded(path, MAX_BINARY_BYTES)
}

/// The core of [`binary_sha256`] with the bound handed in, so a cell reaches it with a few bytes
/// instead of a file of 1 GiB.
fn binary_sha256_bounded(path: &Path, max_bytes: u64) -> Result<String, ReleaseError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| ReleaseError::IoError(format!("read failed: {e}")))?;

    // I-40: a buffer of constant size, whatever the size of the file; `std::fs::read` would take
    // the whole file into memory (THREAT_MODEL §6.13 B1). A `BufReader` would only buffer a second
    // time.
    let mut buf = vec![0u8; BINARY_CHUNK_SIZE];
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            // EINTR: a signal interrupted the read before it read anything. `read` does not try
            // again by itself, unlike `read_exact`.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ReleaseError::IoError(format!("read failed: {e}"))),
        };
        if n == 0 {
            break;
        }
        // Without the bound only the end of the stream or an error ends the loop. A FUSE server,
        // which a normal user can mount (THREAT_MODEL F12), can deliver bytes without end; the
        // start of the daemon would then hang in silence, before it opens its listener.
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(ReleaseError::IoError(format!(
                "binary exceeds {max_bytes} bytes - refusing to hash further"
            )));
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "n <= buf.len(): the contract of Read::read"
        )]
        let read = &buf[..n];
        hasher.update(read);
    }
    Ok(hex_encode(&hasher.finalize()))
}

// -- Hex, without a library --

/// The hex digits in lower case, each at the place of its value.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The value of a hex digit, in upper or lower case; `None` for every other byte.
pub(crate) fn hex_digit(digit: u8) -> Option<u8> {
    // `to_digit` panics only for a radix below 2 or above 36, and its value is below the radix, 16.
    char::from(digit).to_digit(16).map(|value| value as u8)
}

/// The byte of two hex digits, the high one first; `None` if one of them is no hex digit.
pub(crate) fn hex_pair(&[high, low]: &[u8; 2]) -> Option<u8> {
    Some(hex_digit(high)? << 4 | hex_digit(low)?)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of a hex text. It refuses, in this order: a character outside ASCII, an odd length, a
/// character that is no hex digit.
pub(crate) fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.is_ascii() {
        return Err("non-ASCII character in hex string".to_string());
    }
    let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
        return Err("odd-length hex string".to_string());
    };
    pairs
        .iter()
        .map(hex_pair)
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| "invalid hex character".to_string())
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
