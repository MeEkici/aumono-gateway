//! The token of the door, its proxy setting and the setting stored in the home, with
//! `gateway door token` and `gateway door keep`. A child module of `door`.

use super::*;

/// The credential for the door starts with the user name and a colon.
const LOGIN_PREFIX: &[u8] = b"gateway:";

/// The start of the line with the token in a proxy setting.
const SCHEME: &str = "HTTPS_PROXY=http://";

/// The length of a token: 43 characters with 6 random bits each, 258 bits.
pub(super) const TOKEN_LEN: usize = 43;

/// The length of the credential `gateway:<token>`: 51 bytes, which are whole groups of 3 bytes.
pub(super) const LOGIN_LEN: usize = LOGIN_PREFIX.len() + TOKEN_LEN;

/// The characters of a token: base64url (RFC 4648 §5). In a proxy URL they need no encoding
/// ("unreserved" in RFC 3986), and with its length a token never has the form of a check value
/// (64 hex characters).
const TOKEN_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The token of the door. It leaves the process only in the proxy setting; the policy has only its
/// check value.
pub(super) struct DoorToken {
    pub(super) symbols: Zeroizing<[u8; TOKEN_LEN]>,
}

impl DoorToken {
    /// A token from `random`; if there are no random bytes, the reason "random source: …".
    pub(super) fn generate(random: RandomSource) -> Result<Self, String> {
        let mut bytes = Zeroizing::new([0u8; TOKEN_LEN]);
        random
            .fill(&mut bytes[..])
            .map_err(|e| format!("random source: {}", sanitize_cli_echo(&e.to_string())))?;
        Ok(Self::from_random(&bytes))
    }

    /// One character for each random byte, from its lower 6 bits; all are equally likely, since 64
    /// divides 256.
    pub(super) fn from_random(random: &[u8; TOKEN_LEN]) -> Self {
        let mut symbols = Zeroizing::new([0u8; TOKEN_LEN]);
        for (symbol, byte) in symbols.iter_mut().zip(random) {
            #[expect(
                clippy::indexing_slicing,
                reason = "byte & 0x3f is at most 63, the table has 64 characters"
            )]
            let drawn = TOKEN_ALPHABET[usize::from(byte & 0x3f)];
            *symbol = drawn;
        }
        Self { symbols }
    }

    /// The credential `gateway:<token>`.
    fn login(&self) -> Zeroizing<[u8; LOGIN_LEN]> {
        let mut login = Zeroizing::new([0u8; LOGIN_LEN]);
        // `LOGIN_LEN` is 8 + 43, both constants: `split_at_mut` gives the lengths of the two
        // sources, so `copy_from_slice` does not panic.
        let (prefix, symbols) = login.split_at_mut(LOGIN_PREFIX.len());
        prefix.copy_from_slice(LOGIN_PREFIX);
        symbols.copy_from_slice(&self.symbols[..]);
        login
    }

    /// The check value of the policy for the door on `port` (`policy_schema.rs::door_check_value`),
    /// made from the Basic value of the credential, which is exactly what a tool presents to the
    /// door after `Basic`.
    pub(super) fn check_value(&self, port: NonZeroU16) -> String {
        let basic = Zeroizing::new(base64_whole_groups(&self.login()));
        crate::policy_schema::door_check_value(port, basic.as_bytes())
    }

    /// The proxy setting of a tool for the door on `port`. Its size is reserved first, so the
    /// buffer with the token never grows and leaves no copy behind.
    pub(super) fn proxy_setting(&self, port: NonZeroU16) -> Zeroizing<String> {
        let host = DOOR_IP.to_string();
        let port = port.to_string();
        let mut setting = Zeroizing::new(String::with_capacity(
            [SCHEME.len(), LOGIN_LEN, 1, host.len(), 1, port.len()]
                .into_iter()
                .fold(0, usize::saturating_add),
        ));
        setting.push_str(SCHEME);
        for &b in self.login().iter() {
            setting.push(char::from(b));
        }
        setting.push('@');
        setting.push_str(&host);
        setting.push(':');
        setting.push_str(&port);
        setting
    }
}

/// Base64 (RFC 4648 §4) for a length of whole groups of 3 bytes: another length does not compile,
/// and there is no padding.
pub(super) fn base64_whole_groups<const N: usize>(bytes: &[u8; N]) -> String {
    const { assert!(N.is_multiple_of(3), "whole 3-byte groups only") };
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(const { N / 3 * 4 });
    for &[b0, b1, b2] in bytes.as_chunks::<3>().0 {
        let bits = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        for shift in [18, 12, 6, 0] {
            #[expect(
                clippy::indexing_slicing,
                reason = "& 0x3f gives at most 63, the table has 64 characters"
            )]
            let symbol = ALPHABET[((bits >> shift) & 0x3f) as usize];
            encoded.push(char::from(symbol));
        }
    }
    encoded
}

/// Shows the proxy setting of a token exactly once: its two lines on stdout, the hint before them
/// on stderr. The line with the token takes the way for secrets, which leaves no copy in a buffer
/// that is not zeroed.
pub(super) fn show_proxy_setting(setting: &str) {
    diag!("proxy setting - shown only now, the gateway keeps no copy:");
    crate::report::secret_line(crate::report::Stream::Stdout, setting.as_bytes());
    out!("NO_PROXY={}", no_proxy_value());
}

// -- The stored setting --

/// The stored setting in the home: the two lines of the proxy setting, from which `gateway run`
/// takes it (mode 0600 from `persist.rs::atomic_write`).
pub(crate) const STORED_SETTING_FILE: &str = "proxy-setting";

/// The prepared setting (`door token --keep`), until `door keep` takes it over.
pub(crate) const PREPARED_SETTING_FILE: &str = "proxy-setting.next";

/// The message when the setting is stored.
const SETTING_STORED: &str = "proxy setting stored - 'gateway run <program>' uses it";

/// The cap for a stored setting in bytes: the longest one, two lines with a port of five digits,
/// has 116.
const SETTING_FILE_MAX: usize = 128;

/// The value of `NO_PROXY` in a proxy setting.
pub(super) fn no_proxy_value() -> String {
    format!("{DOOR_IP},localhost")
}

/// The bytes of the stored setting for `setting` (the line `HTTPS_PROXY=…`): its two lines. Their
/// size is reserved first, so the buffer with the token never grows.
pub(super) fn setting_file_bytes(setting: &str) -> Zeroizing<Vec<u8>> {
    let no_proxy = format!("NO_PROXY={}\n", no_proxy_value());
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        [setting.len(), 1, no_proxy.len()]
            .into_iter()
            .fold(0, usize::saturating_add),
    ));
    bytes.extend_from_slice(setting.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(no_proxy.as_bytes());
    bytes
}

/// Writes `setting` into the home under `name` (`persist.rs::atomic_write`); `Err` is the reason,
/// sanitized.
fn write_setting(dir: &Path, name: &str, setting: &str) -> Result<(), String> {
    crate::persist::atomic_write(&dir.join(name), &setting_file_bytes(setting))
        .map_err(|e| sanitize_cli_echo(&e.to_string()))
}

/// Stores `setting` and reports it; `false` with a message if the write did not finish. The token
/// is not shown then either.
pub(super) fn store_setting(dir: &Path, setting: &str) -> bool {
    match write_setting(dir, STORED_SETTING_FILE, setting) {
        Ok(()) => {
            diag!("{SETTING_STORED}");
            true
        }
        Err(e) => {
            diag!(
                "error: cannot store the proxy setting: {e} - 'gateway door new-token --keep' \
                 stores a new one"
            );
            false
        }
    }
}

/// Removes the stored and the prepared setting if they exist; `false` if one could not be removed,
/// each with a message.
pub(super) fn drop_stored_settings(dir: &Path) -> bool {
    let stored = drop_setting(dir, STORED_SETTING_FILE);
    let prepared = drop_setting(dir, PREPARED_SETTING_FILE);
    stored && prepared
}

/// Removes the setting in the file `name` if it exists; `false` with a message if it could not be
/// removed.
pub(super) fn drop_setting(dir: &Path, name: &str) -> bool {
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            diag!(
                "error: cannot remove {name}: {}",
                sanitize_cli_echo(&e.to_string())
            );
            false
        }
    }
}

/// A stored setting: its token and its port.
pub(super) struct StoredSetting {
    pub(super) token: DoorToken,
    pub(super) port: NonZeroU16,
}

impl StoredSetting {
    /// Token and port from the bytes of a stored setting, but only if the bytes are exactly the
    /// ones for this token and port ([`setting_file_bytes`]): another host, another name or
    /// anything else does not pass.
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        const TOKEN_START: usize = SCHEME.len() + LOGIN_PREFIX.len();
        const TOKEN_END: usize = TOKEN_START + TOKEN_LEN;
        let mut symbols = Zeroizing::new([0u8; TOKEN_LEN]);
        // `get` returns exactly `TOKEN_LEN` bytes, so `copy_from_slice` does not panic.
        symbols.copy_from_slice(bytes.get(TOKEN_START..TOKEN_END)?);
        if !symbols.iter().all(|b| TOKEN_ALPHABET.contains(b)) {
            return None;
        }
        let rest = bytes.get(TOKEN_END..)?;
        let port_start = rest.iter().position(|&b| b == b':')?.saturating_add(1);
        let port_end = rest.iter().position(|&b| b == b'\n')?;
        let port = std::str::from_utf8(rest.get(port_start..port_end)?)
            .ok()
            .and_then(crate::policy_schema::decimal_port)?;
        let stored = Self {
            token: DoorToken { symbols },
            port,
        };
        (setting_file_bytes(&stored.token.proxy_setting(port)).as_slice() == bytes)
            .then_some(stored)
    }

    /// Whether this setting belongs to the open door on `port` with the check value `check_value`:
    /// its port is `port`, and its check value for that port equals `check_value`, in capital or
    /// small letters, as at the door (`door.rs::door_admits`).
    pub(super) fn belongs_to(&self, port: NonZeroU16, check_value: &str) -> bool {
        self.port == port
            && self
                .token
                .check_value(self.port)
                .eq_ignore_ascii_case(check_value)
    }
}

/// Why a stored setting is not usable.
pub(super) enum SettingFault {
    /// It does not have its form.
    Form,
    /// It cannot be read; the reason is sanitized.
    Read(String),
}

/// The setting in the file `name` of the home; `None` if there is no such file. It is opened with
/// the checks of `cli_util_bounded_read.rs::open_bounded` and read into a buffer of fixed size that
/// is zeroed when dropped, so no copy of the token is left behind.
pub(super) fn read_setting(dir: &Path, name: &str) -> Result<Option<StoredSetting>, SettingFault> {
    use std::io::Read;
    let mut file = match crate::cli_util::open_bounded(&dir.join(name), SETTING_FILE_MAX as u64) {
        Ok(file) => file,
        Err(crate::cli_util::ReadError::NotFound) => return Ok(None),
        Err(crate::cli_util::ReadError::TooLarge { .. }) => return Err(SettingFault::Form),
        Err(e) => return Err(SettingFault::Read(sanitize_cli_echo(&e.to_string()))),
    };
    let mut buf = Zeroizing::new([0u8; SETTING_FILE_MAX + 1]);
    let mut filled = 0;
    loop {
        #[expect(
            clippy::indexing_slicing,
            reason = "filled is at most SETTING_FILE_MAX here (checked after each read), \
                      and the buffer has one byte more"
        )]
        let free = &mut buf[filled..];
        let n = file
            .read(free)
            .map_err(|e| SettingFault::Read(sanitize_cli_echo(&format!("read: {e}"))))?;
        if n == 0 {
            break;
        }
        filled = filled.saturating_add(n);
        if filled > SETTING_FILE_MAX {
            return Err(SettingFault::Form);
        }
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "filled is at most SETTING_FILE_MAX (checked after each read)"
    )]
    let read = &buf[..filled];
    StoredSetting::parse(read)
        .map(Some)
        .ok_or(SettingFault::Form)
}

/// `gateway door token [--port <N>] [--keep]`: a new token for the open door, without writing the
/// config or the policy.
///
/// stdout has the proxy setting and the check value, which the GUI passes on. With `keep` it has
/// only the check value, and the setting is prepared until `gateway door keep` takes it over.
///
/// Without `moved_to` the setting is for the port of the door and works after
/// `POST /admin/door/token` and the `reload`. With `moved_to` it is for another port and works
/// after `POST /admin/door/port` or `gateway door move`.
///
/// Without random bytes: exit 1 before any file.
pub(crate) fn cmd_door_token(
    dir: &Path,
    random: RandomSource,
    moved_to: Option<MovablePort>,
    keep: bool,
) -> i32 {
    let token = match DoorToken::generate(random) {
        Ok(token) => token,
        Err(msg) => {
            diag!("error: {msg}");
            return 1;
        }
    };
    let (config, _, policy) = match load_files(dir) {
        Ok(files) => files,
        Err(code) => return code,
    };
    let open = match open_door_port(&config, &policy) {
        Ok(port) => port,
        Err(e) => return report_error(e),
    };
    let (port, activation) = match moved_to.map(|port| other_port(open, port.get())) {
        None => (
            open,
            "the token is inactive until its check value is set (POST /admin/door/token) and the \
             gateway reloads"
                .to_string(),
        ),
        Some(Ok(port)) => (
            port,
            format!(
                "the token is inactive until the door moves to port {port} (POST /admin/door/port or gateway door move)"
            ),
        ),
        Some(Err(e)) => return report_error(&e),
    };
    let setting = token.proxy_setting(port);
    match Delivery::of(keep) {
        Delivery::Show => show_proxy_setting(&setting),
        Delivery::Store => {
            if let Err(e) = write_setting(dir, PREPARED_SETTING_FILE, &setting) {
                diag!("error: cannot prepare the proxy setting: {e}");
                return 1;
            }
        }
    }
    out!("token_sha256={}", token.check_value(port));
    diag!("{activation}");
    if keep {
        diag!("then 'gateway door keep' stores its proxy setting");
    }
    0
}

/// `gateway door keep`: aligns the stored setting with the door in the files. The prepared setting
/// becomes the stored one if it fits the port and the check value; a prepared or stored one that
/// does not fit is removed. Exit 1 only if the config or the policy does not load or a step does
/// not finish.
pub(crate) fn cmd_door_keep(dir: &Path) -> i32 {
    let (config, _, policy) = match load_files(dir) {
        Ok(files) => files,
        Err(code) => return code,
    };
    let door = door_port_and_check_value(&config, &policy);
    let belongs = |found: &Result<Option<StoredSetting>, SettingFault>| match (found, door) {
        (Ok(Some(setting)), Some((port, check))) => setting.belongs_to(port, check),
        _ => false,
    };
    let prepared = read_setting(dir, PREPARED_SETTING_FILE);
    if belongs(&prepared) {
        return take_over_prepared(dir);
    }
    let had_prepared = !matches!(prepared, Ok(None));
    if had_prepared && !drop_setting(dir, PREPARED_SETTING_FILE) {
        return 1;
    }
    let stored = read_setting(dir, STORED_SETTING_FILE);
    if belongs(&stored) {
        if had_prepared {
            diag!("proxy setting unchanged - the prepared one does not belong to the door");
        } else {
            diag!("proxy setting unchanged");
        }
        return 0;
    }
    if matches!(stored, Ok(None)) {
        diag!("no proxy setting stored");
        return 0;
    }
    if !drop_setting(dir, STORED_SETTING_FILE) {
        return 1;
    }
    diag!("proxy setting removed - it does not belong to the door");
    0
}

/// Makes the prepared setting the stored one (a rename in the home) and reports it.
fn take_over_prepared(dir: &Path) -> i32 {
    match crate::persist::rename(
        &dir.join(PREPARED_SETTING_FILE),
        &dir.join(STORED_SETTING_FILE),
    ) {
        Ok(()) => {
            diag!("{SETTING_STORED}");
            0
        }
        Err(e) => {
            diag!(
                "error: cannot store the proxy setting: {}",
                sanitize_cli_echo(&e.to_string())
            );
            1
        }
    }
}

/// What the callers of [`stored_for_the_door`] report if there is no stored setting.
const NO_STORED_SETTING: &str = "no stored proxy setting";

/// What the callers of [`stored_for_the_door`] report if the stored setting is for another door.
const STORED_SETTING_FOREIGN: &str = "the stored proxy setting does not belong to the door";

/// Reports why the stored setting is not usable, and what helps; returns the exit code.
pub(super) fn report_setting_fault(fault: &SettingFault) -> i32 {
    match fault {
        SettingFault::Form => diag!(
            "error: the stored proxy setting is not in its form - 'gateway door new-token --keep' \
             replaces it"
        ),
        SettingFault::Read(e) => diag!("error: cannot read the stored proxy setting: {e}"),
    }
    1
}

/// The stored setting, if the door is open in the files and the setting belongs to it (as for
/// `gateway door keep`); otherwise a message with what helps. If the door is closed or only a part
/// of it is set up, that is the message for the door, with or without a stored setting; if it is
/// open, the one of [`report_unusable_setting`] or [`report_setting_fault`]. `Err` is the exit
/// code.
fn belonging_to_the_door(
    dir: &Path,
    config: &GatewayConfig,
    policy: &Policy,
) -> Result<StoredSetting, i32> {
    let (port, check) = match door_state(config, policy) {
        DoorState::On(port, check) => (port, check),
        DoorState::Off => return Err(report_error(DOOR_OFF)),
        DoorState::Partial => return Err(report_error(DOOR_PARTIAL)),
    };
    match read_setting(dir, STORED_SETTING_FILE) {
        Ok(Some(stored)) if stored.belongs_to(port, check) => Ok(stored),
        Ok(stored) => Err(report_unusable_setting(dir, stored.is_some(), port, check)),
        Err(fault) => Err(report_setting_fault(&fault)),
    }
}

/// Reports, for the open door (`port`, `check`), that the stored setting is missing (`stored` is
/// false) or belongs to another door, and what helps: if a prepared setting fits the door,
/// `door keep` takes it over, otherwise `door new-token --keep` makes one. Returns the exit code.
fn report_unusable_setting(dir: &Path, stored: bool, port: NonZeroU16, check: &str) -> i32 {
    let prepared_fits = matches!(
        read_setting(dir, PREPARED_SETTING_FILE),
        Ok(Some(prepared)) if prepared.belongs_to(port, check)
    );
    let state = if stored {
        STORED_SETTING_FOREIGN
    } else {
        NO_STORED_SETTING
    };
    let remedy = match (prepared_fits, stored) {
        (true, _) => "'gateway door keep' stores the prepared one",
        (false, true) => "'gateway door new-token --keep' replaces it",
        (false, false) => "'gateway door new-token --keep' stores one",
    };
    diag!("error: {state} - {remedy}");
    1
}

/// The stored setting for `gateway run`, `gateway bashrc on`, `gateway wrapper on` and
/// `gateway vscode on`: the files load, and it belongs to the open door
/// ([`belonging_to_the_door`]).
pub(super) fn stored_for_the_door(dir: &Path) -> Result<StoredSetting, i32> {
    let (config, _, policy) = load_files(dir)?;
    belonging_to_the_door(dir, &config, &policy)
}
