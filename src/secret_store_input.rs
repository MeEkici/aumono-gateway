//! Passphrases and other lines from stdin: the echo of the terminal, reading without reading
//! ahead, and the limits of a line. Child module of `secret_store`.

use std::io::IsTerminal;

use super::{stabilize_passphrase, SecretStoreError, StablePassphrase};
use crate::report::{diag, prompt};
use zeroize::Zeroizing;

// -- EchoGuard (§9.2) --
//
// RAII guard for terminal echo control via termios; only `read_hidden_line` takes it, BEFORE the
// prompt. LIMIT: `Drop::drop` reports no error, and a signal that ends the process at the prompt
// skips it: the terminal then stays without echo unless the shell restores it.

#[derive(Debug)]
pub(super) struct EchoGuard {
    fd: std::os::unix::io::RawFd,
    original: libc::termios,
}

impl EchoGuard {
    /// Disable terminal echo on the given fd. Returns guard that restores on drop.
    /// Fails if fd is not a TTY or termios calls fail → [`LineError::Terminal`].
    pub(super) fn new(fd: std::os::unix::io::RawFd) -> Result<Self, LineError> {
        let failed = |call| Err(LineError::Terminal(call, std::io::Error::last_os_error()));
        #[expect(
            unsafe_code,
            reason = "std has no way to read termios (tcgetattr); the initial value is zeroed(), because the fields of termios differ by libc variant and architecture"
        )]
        // SAFETY: `libc::termios` consists of integers and a byte array, so all zeros are a valid
        // value; tcgetattr(3) writes exactly this one local struct through a valid `&mut`; the fd
        // comes from the caller, an invalid one gives -1 (EBADF, ENOTTY), and the result is
        // checked.
        let (rc, original) = unsafe {
            let mut original: libc::termios = std::mem::zeroed();
            let rc = libc::tcgetattr(fd, &mut original);
            (rc, original)
        };
        if rc != 0 {
            return failed("tcgetattr");
        }
        let mut noecho = original;
        noecho.c_lflag &= !libc::ECHO;
        // SAFETY: tcsetattr(3) reads the local struct, which is fully initialized, through a valid
        // `&`; the result is checked.
        #[expect(unsafe_code, reason = "std has no way to set termios (tcsetattr)")]
        let rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
        if rc != 0 {
            return failed("tcsetattr");
        }
        Ok(Self { fd, original })
    }
}

impl Drop for EchoGuard {
    #[expect(unsafe_code, reason = "std has no way to set termios (tcsetattr)")]
    fn drop(&mut self) {
        // SAFETY: `original` is the struct that the kernel filled in `new`, and the fd is the same
        // as there. The result is ignored on purpose: a drop cannot report an error, and an fd that
        // was closed meanwhile only gives -1.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

// -- read_passphrase (§9.3) --

/// Read passphrase from TTY (no-echo) or stdin (pipe/CI), by [`read_hidden_line`].
/// Returns the stable form of the passphrase ([`StablePassphrase`]).
///
/// - No retry logic — that belongs in the CLI layer.
/// - No audit: this function writes no event.
/// - Gives [`SecretStoreError::PassphraseRejected`] if the input breaks a rule of
///   [`stabilize_passphrase`].
/// - For an EMPTY input (0 bytes) a fixed line on stderr comes first
///   (`hint:  no passphrase provided (empty input)`); the error is the same as for a passphrase
///   that is too short.
pub(crate) fn read_passphrase() -> Result<StablePassphrase, SecretStoreError> {
    read_passphrase_prompted("Passphrase: ")
}

/// [`read_passphrase`] with a prompt that the caller chooses; nothing else differs.
pub(crate) fn read_passphrase_prompted(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
    let line = read_secret_line(prompt)?;

    // The cause for an EMPTY input: 0 characters are refused like a passphrase that is too short
    // (`PassphraseRule::TooShort`), and without this hint the operator of a script would look for
    // the fault in a passphrase that never arrived. The text is fixed and never shows any input.
    if line.is_empty() {
        diag!("hint:  no passphrase provided (empty input)");
    }

    // The line is zeroed as it falls; only the stable form goes on.
    stabilize_passphrase(&line).map_err(SecretStoreError::PassphraseRejected)
}

/// A secret line from stdin, the only way for any input that the terminal must not show. At a
/// terminal: echo off, THEN `prompt` on stderr, reading with the limit of the kernel
/// ([`read_terminal_line`]), echo on again, a line end on stderr. In a pipe: silent and without the
/// prompt ([`read_stdin_line`]).
pub(crate) fn read_hidden_line(prompt: &str) -> Result<Zeroizing<Vec<u8>>, LineError> {
    if !stdin_is_terminal() {
        return read_stdin_line();
    }
    let echo_off = EchoGuard::new(libc::STDIN_FILENO)?;
    prompt!("{}", crate::sanitize::sanitize_cli_echo(prompt));
    let line = read_terminal_line();
    drop(echo_off);
    diag!(); // newline after silent input
    line
}

/// [`read_hidden_line`] with the error type of the secret store ([`SecretStoreError`]).
pub(crate) fn read_secret_line(prompt: &str) -> Result<Zeroizing<Vec<u8>>, SecretStoreError> {
    read_hidden_line(prompt).map_err(SecretStoreError::from)
}

// -- Lines from stdin (§9.3) --

/// The longest line from stdin in bytes, without its line end: more than 64 characters of four
/// bytes each (NIST SP 800-63B-4 §3.1.1.2: a maximum of at least 64).
pub(super) const MAX_STDIN_LINE: usize = 4096;

/// Why a line from stdin was not read.
#[derive(Debug)]
pub(crate) enum LineError {
    /// Longer than [`MAX_STDIN_LINE`]: refused, never cut.
    TooLong,
    /// At a terminal longer than [`MAX_TERMINAL_LINE`]: the kernel can have cut the line
    /// ([`terminal_line`]).
    AtTerminalLimit,
    /// Not valid UTF-8 ([`line_text`]).
    NotUtf8,
    /// The echo cannot be switched off ([`EchoGuard`]): the call and its reason.
    Terminal(&'static str, std::io::Error),
    Io(std::io::Error),
}

impl From<LineError> for SecretStoreError {
    fn from(e: LineError) -> Self {
        match e {
            LineError::Terminal(call, e) => Self::TerminalError(format!("{call} failed: {e}")),
            e => Self::Io(format!("read stdin: {e}")),
        }
    }
}

impl std::fmt::Display for LineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => write!(f, "line longer than {MAX_STDIN_LINE} bytes"),
            Self::AtTerminalLimit => write!(
                f,
                "line reaches the terminal limit of {} bytes and may be cut",
                MAX_TERMINAL_LINE + 1
            ),
            Self::NotUtf8 => write!(f, "input is not valid UTF-8"),
            Self::Terminal(call, e) => write!(f, "terminal: {call} failed: {e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Whether stdin is a terminal.
pub(crate) fn stdin_is_terminal() -> bool {
    #[expect(
        clippy::disallowed_methods,
        reason = "stdin is reached only here and in stdin_unbuffered; isatty reads nothing"
    )]
    let stdin = std::io::stdin();
    stdin.is_terminal()
}

/// stdin without the buffer of the standard library: a copy of descriptor 0 (`dup`). Whoever reads
/// from it gets exactly what is asked for, and every later reader begins where the one before
/// stopped.
pub(crate) fn stdin_unbuffered() -> std::io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    #[expect(
        clippy::disallowed_methods,
        reason = "stdin is reached only here and in stdin_is_terminal; reading goes through a copy of fd 0, never through the buffer of the standard library"
    )]
    let stdin = std::io::stdin();
    Ok(std::fs::File::from(stdin.as_fd().try_clone_to_owned()?))
}

/// One line from stdin without reading ahead: each call takes exactly one byte from
/// [`stdin_unbuffered`]. The buffer of the standard library stays empty, and every later reader
/// begins at the next line.
pub(crate) fn read_stdin_line() -> Result<Zeroizing<Vec<u8>>, LineError> {
    let mut source = stdin_unbuffered().map_err(LineError::Io)?;
    read_line_unbuffered(&mut source)
}

/// The longest line at a terminal in bytes, without its line end: in line mode the kernel hands at
/// most 4 095 bytes of a line to the reader and silently drops the rest, so a line of 4 095 bytes
/// can have been cut.
const MAX_TERMINAL_LINE: usize = 4094;

/// One line from the terminal: [`read_stdin_line`] with the limit of the kernel
/// ([`terminal_line`]).
fn read_terminal_line() -> Result<Zeroizing<Vec<u8>>, LineError> {
    read_stdin_line().and_then(terminal_line)
}

/// Refuses a line from the terminal that is longer than [`MAX_TERMINAL_LINE`]
/// ([`LineError::AtTerminalLimit`]); it is zeroed as it falls.
pub(super) fn terminal_line(line: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, LineError> {
    if line.len() > MAX_TERMINAL_LINE {
        return Err(LineError::AtTerminalLimit);
    }
    Ok(line)
}

/// One line from `source`, the core of [`read_stdin_line`] and of the question in
/// `cli.rs::operator_agrees_at`: reads to `\n` or to the end, one byte per call, into a buffer that
/// holds the longest line and one `\r` from the beginning and never grows. The line end falls away,
/// and so does every `\r` before it.
///
/// A line above [`MAX_STDIN_LINE`] is [`LineError::TooLong`]: its rest is read and dropped without
/// being kept, so the next reader begins at the next line.
pub(crate) fn read_line_unbuffered(
    source: &mut impl std::io::Read,
) -> Result<Zeroizing<Vec<u8>>, LineError> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_STDIN_LINE + 1));
    while let Some(byte) = read_byte(source)? {
        if byte == b'\n' {
            break;
        }
        if line.len() > MAX_STDIN_LINE {
            discard_rest_of_line(source);
            return Err(LineError::TooLong);
        }
        line.push(byte);
    }
    while line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > MAX_STDIN_LINE {
        return Err(LineError::TooLong);
    }
    Ok(line)
}

/// One byte from `source`, `None` at the end; an interrupted call (`EINTR`) is tried again.
fn read_byte(source: &mut impl std::io::Read) -> Result<Option<u8>, LineError> {
    let mut byte = [0u8; 1];
    loop {
        match source.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(LineError::Io(e)),
        }
    }
}

/// Reads to the next `\n` and drops every byte; the end of the input or an error ends this too. Why
/// the line was refused is reported by the caller.
fn discard_rest_of_line(source: &mut impl std::io::Read) {
    while let Ok(Some(byte)) = read_byte(source) {
        if byte == b'\n' {
            return;
        }
    }
}

/// The line as text, without a copy: `String::from_utf8` takes the buffer over; if it is not UTF-8,
/// it is zeroed as it falls.
pub(crate) fn line_text(mut line: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, LineError> {
    match String::from_utf8(std::mem::take(&mut *line)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            Err(LineError::NotUtf8)
        }
    }
}
