// Helpers that the cells of several modules share; the whole file is test code (included via
// `#[cfg(test)]` in lib.rs).

use std::io::{self, Write};
use std::net::TcpStream;
use std::time::Duration;

// -- Children and threads whose end a cell awaits --

#[path = "test_support_child_tests.rs"]
mod child;
pub use child::*;

// -- HTTP servers and an HTTP client --

#[path = "test_support_http_tests.rs"]
mod http;
pub use http::*;

// -- Pseudo-terminal --

#[path = "test_support_terminal_tests.rs"]
mod terminal;
pub use terminal::*;

// -- Probes for what stays in the heap and on the stack --

#[path = "test_support_probes_tests.rs"]
mod probes;
pub(crate) use probes::*;

// -- The environment, folders, ports, limits of the process and fixtures of the gateway --

/// The lock for cells that touch environment variables: `std::env::set_var` and `remove_var` apply
/// to the whole process, and cells that run in one process would collide.
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Takes the lock for the environment. Every cell that touches a variable starts with
/// `let _lock = crate::test_support::env_lock();`. If another cell panicked under the lock, it is
/// taken all the same: that cell shows its failure, and the others do not fail with it.
pub fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
}

/// A temp directory with 0700, whatever the umask of the test process; the mode is read back.
/// The same return type as `tempfile::tempdir()`.
/// Fixture trap: `tempfile::tempdir()` creates with 0o777 & ~umask — under umask 002 that is
/// 0775, and `cli_util.rs::check_parents` refuses every path below it (home gate, `init`,
/// archive of the rotation). The umask itself stays as it is; a cell that checks with which
/// mode the program creates something opens it itself (`persist_tests.rs::open_umask`).
pub fn tempdir() -> io::Result<tempfile::TempDir> {
    named_tempdir(".tmp")
}

/// Core of [`tempdir`]: the name of the directory starts with `prefix`.
fn named_tempdir(prefix: &str) -> io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let mode = std::fs::metadata(dir.path())?.permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700, "fixture: the tempdir must carry 0700");
    Ok(dir)
}

/// `path` and its missing parents with 0700, whatever the umask, for folders of a fixture that are
/// parents of a home or of an archive (the trap at [`tempdir`]).
pub fn create_dir_all_private(path: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// The path of a new, empty work directory `<prefix>-<random>` with 0700, for fixtures that hand
/// out no holder: it stands until the process ends, whichever thread created it
/// ([`kept_until_exit`]).
pub fn fresh_private_dir(prefix: &str) -> std::path::PathBuf {
    let dir = named_tempdir(&format!("{prefix}-")).expect("fixture: a fresh private dir");
    kept_until_exit(dir)
}

/// Keeps `dir` until the process ends, removes it then with its content, and returns its path.
/// Fixture trap: a `static` is never dropped, so a `TempDir` in one outlives the process. A
/// process that ends by a signal or by `abort` removes nothing.
fn kept_until_exit(dir: tempfile::TempDir) -> std::path::PathBuf {
    static KEPT: std::sync::Mutex<Vec<tempfile::TempDir>> = std::sync::Mutex::new(Vec::new());
    static AT_EXIT: std::sync::Once = std::sync::Once::new();
    extern "C" fn remove_kept() {
        KEPT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    AT_EXIT.call_once(|| {
        // std has no hook for the end of the process.
        // SAFETY: `atexit` stores a function of the program that takes nothing; it runs after
        // `main` or in `exit` and reaches only a `static`, which is still there.
        let rc = unsafe { libc::atexit(remove_kept) };
        assert_eq!(rc, 0, "fixture: the removal at exit is registered");
    });
    let path = dir.path().to_path_buf();
    KEPT.lock().unwrap_or_else(|e| e.into_inner()).push(dir);
    path
}

/// Runs `run` while `dir` allows writing and searching but no reading: entries in it can be
/// created, written and renamed, and only opening the directory, as for the sync after a rename,
/// fails with `EACCES`. Afterwards `dir` has 0700. Fixture trap: for root the mode does not count,
/// and the open succeeds; the cell then fails here and is not silently green.
pub fn with_unsyncable_dir<T>(dir: &std::path::Path, run: impl FnOnce() -> T) -> T {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o300))
        .expect("fixture: write and search only");
    let refusal = std::fs::File::open(dir)
        .err()
        .and_then(|e| e.raw_os_error());
    let result = run();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    assert_eq!(
        refusal,
        Some(libc::EACCES),
        "fixture: the directory refuses to open"
    );
    result
}

/// A local port that listens but never accepts: a connection to it stays in its queue
/// ([`assert_no_connection`]). Fixture trap: a TLS handshake to it waits for an answer that never
/// comes; only its read timeout ends it.
pub fn silent_port() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: a local port");
    listener
        .set_nonblocking(true)
        .expect("fixture: the accept polls");
    let port = listener.local_addr().expect("fixture: its address").port();
    (listener, port)
}

/// No connection has reached the port of [`silent_port`].
pub fn assert_no_connection(listener: &std::net::TcpListener, what: &str) {
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("{what}: a connection from {peer} reached the target"),
        Err(e) => panic!("fixture: accept: {e}"),
    }
}

/// Waits until `addr` on 127.0.0.1 refuses a connection (`ConnectionRefused`), at most `within`:
/// then nobody listens on the port any more. Fixture trap: a listener that does not accept fills
/// its queue, and a connect without a deadline would then wait until the listener is gone; so every
/// try has a short deadline of its own.
pub fn wait_until_refused(addr: std::net::SocketAddr, within: std::time::Duration) {
    let deadline = std::time::Instant::now() + within;
    loop {
        match tcp_connect_within(addr, Duration::from_millis(200)) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return,
            Ok(_) | Err(_) => {}
        }
        assert!(
            std::time::Instant::now() < deadline,
            "HANG: {addr} still takes connections after {within:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Whether a program listens at the Unix socket `path`, by the table of the kernel, so the question
/// leaves no connection at it. ⛔ The socket file alone does not say so: bind(2) creates it, and
/// until the listen(2) after it every connect is refused.
pub fn listens_at(path: &std::path::Path) -> bool {
    /// The flags of a socket that listens (`__SO_ACCEPTCON`).
    const LISTENS: &str = "00010000";
    let table = std::fs::read("/proc/net/unix").expect("fixture: the table of the Unix sockets");
    let at = format!(" {}", path.display());
    String::from_utf8_lossy(&table)
        .lines()
        .any(|line| line.ends_with(&at) && line.split_whitespace().nth(3) == Some(LISTENS))
}

/// The lowest port of [`reserved_loopback_port`].
const RESERVED_PORT_FLOOR: std::num::NonZeroU16 =
    std::num::NonZeroU16::new(10_000).expect("the floor is a port");

/// A port on 127.0.0.1 that no other cell gets until the process ends: it is below
/// `ip_local_port_range`, so no `bind(…:0)` receives it; the lock on its file under
/// `target/test-ports` keeps it for the process; and nobody listens on it when it is chosen. The
/// cell binds it or leaves it closed.
/// ⛔ Fixture trap: a program that binds the port without this lock, such as the cells of a second
/// checkout, takes it all the same; the cell then fails loudly and never silently.
pub fn reserved_loopback_port() -> std::num::NonZeroU16 {
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/target/test-ports"));
    create_dir_all_private(dir).expect("fixture: the port lock directory");
    let below = ephemeral_range_start();
    reserve_port(dir, RESERVED_PORT_FLOOR, below)
        .unwrap_or_else(|| panic!("fixture: no free port below {below}"))
}

/// The start of `ip_local_port_range`: from it on the kernel hands out the ports for `bind(…:0)`
/// and for outgoing connections.
fn ephemeral_range_start() -> u16 {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("fixture: the ephemeral port range reads");
    range
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok())
        .expect("fixture: the ephemeral port range starts with a port")
}

/// The first port from `first` on and below `below` whose lock file in `dir` is free and on which
/// nobody listens; its lock stays until the process ends. `None` if there is none.
pub fn reserve_port(
    dir: &std::path::Path,
    first: std::num::NonZeroU16,
    below: u16,
) -> Option<std::num::NonZeroU16> {
    std::iter::successors(Some(first), |port| port.checked_add(1))
        .take_while(|port| port.get() < below)
        .find(|&port| try_reserve(dir, port))
}

/// Keeps `port` for the process until it ends, if its lock file in `dir` is free and nobody listens
/// on it; otherwise no lock stays. `flock` holds for each opened file, so a second draw of the same
/// process finds the lock held too.
fn try_reserve(dir: &std::path::Path, port: std::num::NonZeroU16) -> bool {
    let lock = std::fs::File::create(dir.join(format!("{port}.lock")))
        .expect("fixture: the port lock file");
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return false,
        Err(std::fs::TryLockError::Error(e)) => panic!("fixture: lock port {port}: {e}"),
    }
    match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port.get())) {
        Ok(_probe) => {
            std::mem::forget(lock);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => false,
        Err(e) => panic!("fixture: probe port {port}: {e}"),
    }
}

/// The target `host` of a fixture is under `.invalid` (RFC 6761 §6.4): resolving it always fails,
/// and no cell connects to it. Fixture trap: a real name would stay quiet only as long as an
/// earlier step stops the request; if that step broke, the cell would go to the network.
pub fn assert_reserved_host(host: &str) {
    assert!(
        host.ends_with(".invalid"),
        "fixture: the target {host:?} must lie under .invalid"
    );
}

/// The names of the entries of `dir`, sorted.
pub fn entry_names(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .expect("the directory reads")
        .map(|entry| entry.expect("an entry reads").file_name())
        .collect();
    names.sort();
    names
}

/// A random source that refuses every draw with [`random_failure`].
pub fn failing_random() -> crate::secret_store::RandomSource {
    crate::secret_store::RandomSource::from_fn(|_| Err(random_failure()))
}

/// The error of the source of [`failing_random`]: a code the crate never reports.
pub fn random_failure() -> getrandom::Error {
    getrandom::Error::new_custom(1)
}

/// A signing key from the random source of the operating system.
pub fn random_signing_key() -> ed25519_dalek::SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("fixture: the random source delivers");
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// Checks that the cell is alone in its process (`process-per-test` of nextest), as every fixture
/// needs that changes state of the whole process or relies on a fresh one.
pub fn assert_alone_in_process() {
    let mode = {
        let _lock = env_lock();
        std::env::var("NEXTEST_EXECUTION_MODE")
    };
    assert_eq!(
        mode.as_deref(),
        Ok("process-per-test"),
        "fixture: the cell runs alone in its process"
    );
}

/// Runs `run` with a limit of `limit` bytes for the size of files: writing beyond it fails with
/// `EFBIG` (the signal for it is ignored). Afterwards limit and signal are as before. Fixture trap:
/// limit and signal hold for the whole process, so the helper first checks that the cell is alone
/// in it.
pub fn with_file_size_limit<T>(limit: u64, run: impl FnOnce() -> T) -> T {
    assert_alone_in_process();
    // std knows neither limits for files nor settings of signals. The unsafe calls stay in this
    // helper, every result is checked at once, and limit and signal are set back afterwards.
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the struct handed in, which is initialized.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut saved) };
    assert_eq!(rc, 0, "fixture: the file size limit reads");
    // SAFETY: SIG_IGN sets no function as a handler.
    let previous = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    assert_ne!(
        previous,
        libc::SIG_ERR,
        "fixture: the file size signal is ignored"
    );
    let lowered = libc::rlimit {
        rlim_cur: limit,
        rlim_max: saved.rlim_max,
    };
    // SAFETY: setrlimit reads the struct only during the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &lowered) };
    assert_eq!(rc, 0, "fixture: the file size limit is lowered");
    let result = run();
    // SAFETY: as above, with the limit read before.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &saved) };
    assert_eq!(rc, 0, "fixture: the file size limit is restored");
    // SAFETY: sets the setting back that was there before.
    let restored = unsafe { libc::signal(libc::SIGXFSZ, previous) };
    assert_ne!(
        restored,
        libc::SIG_ERR,
        "fixture: the file size signal is restored"
    );
    result
}

/// Runs `run` while the process may open no further descriptor (`RLIMIT_NOFILE` is 0): every `open`
/// or `socket` fails with `EMFILE`, `try_clone` with `EINVAL`. Afterwards the limit is as before.
/// Fixture trap: the limit holds for the whole process, so the helper first checks that the cell is
/// alone in it.
pub fn with_no_free_descriptor<T>(run: impl FnOnce() -> T) -> T {
    assert_alone_in_process();
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the struct handed in, which is initialized.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) };
    assert_eq!(rc, 0, "fixture: the descriptor limit reads");
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: saved.rlim_max,
    };
    // SAFETY: setrlimit reads the struct only during the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &none) };
    assert_eq!(rc, 0, "fixture: the descriptor limit is lowered");
    let result = run();
    // SAFETY: as above, with the limit read before.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) };
    assert_eq!(rc, 0, "fixture: the descriptor limit is restored");
    result
}

/// Room that is enough for the work of a cell but not for the 64 MiB of an Argon2 derivation.
pub const LESS_THAN_A_KDF: u64 = 32 * 1024 * 1024;

/// Runs `run` while the process may take at most `headroom` bytes of address space more than now: a
/// larger allocation fails. Afterwards the limit is as before. Fixture trap: the limit holds for
/// the whole process, so the helper first checks that the cell is alone in it.
pub fn with_address_space_headroom<T>(headroom: u64, run: impl FnOnce() -> T) -> T {
    assert_alone_in_process();
    let statm = std::fs::read_to_string("/proc/self/statm").expect("fixture: statm reads");
    let pages: u64 = statm
        .split(' ')
        .next()
        .and_then(|field| field.parse().ok())
        .expect("fixture: statm names the address space in pages");
    // SAFETY: sysconf only reads a value of the system.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = u64::try_from(page_size).expect("fixture: the page size reads");
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the struct handed in, which is initialized.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut saved) };
    assert_eq!(rc, 0, "fixture: the address space limit reads");
    let lowered = libc::rlimit {
        rlim_cur: pages * page_size + headroom,
        rlim_max: saved.rlim_max,
    };
    // SAFETY: setrlimit reads the struct only during the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &lowered) };
    assert_eq!(rc, 0, "fixture: the address space limit is lowered");
    let result = run();
    // SAFETY: as above, with the limit read before.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &saved) };
    assert_eq!(rc, 0, "fixture: the address space limit is restored");
    result
}

/// Runs `run` while the stdin of the process gives `input` and then ends (a pipe at descriptor 0),
/// for cells whose command reads the passphrase from stdin. Afterwards the stdin from before is
/// back. Fixture trap: stdin holds for the whole process, so the helper checks that the cell is
/// alone in it. `input` has to fit into the buffer of a pipe, or writing it blocks. What `run` does
/// not read stays in the pipe and goes with it.
pub fn with_stdin<T>(input: &[u8], run: impl FnOnce() -> T) -> T {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    assert_alone_in_process();
    let mut ends: [libc::c_int; 2] = [0; 2];
    // SAFETY: pipe only writes the two descriptors into the array handed in.
    let rc = unsafe { libc::pipe(ends.as_mut_ptr()) };
    assert_eq!(rc, 0, "fixture: a pipe");
    // SAFETY: both descriptors are new and belong only to this helper.
    let (reader, writer) =
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    std::fs::File::from(writer)
        .write_all(input)
        .expect("fixture: the input fits the pipe");
    // SAFETY: dup only reads descriptor 0 and returns a new one.
    let saved = unsafe { libc::dup(libc::STDIN_FILENO) };
    assert!(saved >= 0, "fixture: stdin is saved");
    // SAFETY: the descriptor is new and belongs only to this helper.
    let saved = unsafe { OwnedFd::from_raw_fd(saved) };
    // SAFETY: dup2 makes the reading end of the pipe descriptor 0.
    let rc = unsafe { libc::dup2(reader.as_raw_fd(), libc::STDIN_FILENO) };
    assert_eq!(rc, libc::STDIN_FILENO, "fixture: stdin reads the pipe");
    drop(reader);
    let result = run();
    // SAFETY: dup2 makes the saved stdin descriptor 0 again.
    let rc = unsafe { libc::dup2(saved.as_raw_fd(), libc::STDIN_FILENO) };
    assert_eq!(rc, libc::STDIN_FILENO, "fixture: stdin is restored");
    result
}

/// The name of the primary group of the account the cells run under (`id -gn`): the group this
/// account may set for the hardened mode without root.
pub fn primary_group_name() -> String {
    let out = output_of(
        std::process::Command::new("id")
            .arg("-gn")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: id -gn"),
        "id -gn",
    );
    assert!(out.status.success(), "fixture: id -gn must succeed");
    let group = String::from_utf8(out.stdout).expect("fixture: utf8 group");
    let group = group.trim();
    assert!(!group.is_empty(), "fixture: group name must not be empty");
    group.to_string()
}

/// Removes a folder of a fixture whose content the cell does not need any more.
pub fn remove_fixture_dir(path: &std::path::Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what is left in the temp folder changes no result: every cell works in a folder of its own"
    )]
    let _ = std::fs::remove_dir_all(path);
}

/// `path` as the checked path of a home (`cli_util.rs::AbsolutePath`), for cells that probe or bind
/// in a home of a fixture. Fixture trap: a path that `AbsolutePath::new` refuses (empty, relative,
/// with a `..`) aborts here.
pub fn checked_home(path: &std::path::Path) -> crate::cli_util::AbsolutePath<'_> {
    crate::cli_util::AbsolutePath::new(path, "fixture home").expect("fixture: the home is absolute")
}

/// The checked form of the policy of a fixture: its JSON through the real load
/// (`policy_schema.rs::Policy::parse_checked`). Fixture trap: a policy that was changed after it
/// was loaded has to pass the load again, or the cell fails here.
pub fn checked_policy(
    policy: &crate::policy_schema::Policy,
) -> crate::policy_schema::CheckedPolicy {
    let json = serde_json::to_string(policy).expect("fixture: the policy serializes");
    crate::policy_schema::Policy::parse_checked(&json).expect("fixture: the policy loads")
}

/// Up to where the GUI reads the answers that the gateway makes from its files (`FILES_BODY_MAX` in
/// `gui/src/client.rs`). It is a copy, since the GUI is a package of its own.
pub const SURFACE_FILES_BODY_MAX: usize = 8_388_608;

/// `policy`, filled with entries by `add` (numbered from 0) until the next one would go beyond the
/// cap for reading the policy file (`cli_util.rs::MAX_POLICY_JSON_BYTES`), and its compact form, in
/// which the most entries fit. The helper finds the number by doubling and halving, since every
/// entry makes the form longer. Fixture trap: `add` has to keep the policy valid; if the form does
/// not load, the cell aborts here.
pub fn policy_at_the_read_limit(
    policy: crate::policy_schema::Policy,
    add: impl Fn(&mut crate::policy_schema::Policy, usize),
) -> (crate::policy_schema::Policy, String) {
    let limit = usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES)
        .expect("fixture: the read limit fits usize");
    let filled = |count: usize| {
        let mut filled = policy.clone();
        for n in 0..count {
            add(&mut filled, n);
        }
        let json = serde_json::to_string(&filled).expect("fixture: the policy serializes");
        (filled, json)
    };
    let fits = |count: usize| filled(count).1.len() <= limit;
    assert!(
        fits(0),
        "fixture: the policy without fill fits the read limit"
    );
    let mut too_many: usize = 1;
    while fits(too_many) {
        too_many = too_many.saturating_mul(2);
    }
    let mut fitting = too_many / 2;
    while too_many.saturating_sub(fitting) > 1 {
        let middle = fitting.saturating_add(too_many.saturating_sub(fitting) / 2);
        if fits(middle) {
            fitting = middle;
        } else {
            too_many = middle;
        }
    }
    let (policy, json) = filled(fitting);
    crate::policy_schema::Policy::parse(&json).expect("fixture: the filled policy loads");
    (policy, json)
}

/// A `config.toml` full of providers in the shortest form the load accepts (name, host, port,
/// `meta.api_path`; the other fields of `meta` have their defaults), until the next one would go
/// beyond the cap for reading (`cli_util.rs::MAX_CONFIG_TOML_BYTES`). The names are `prefix` and a
/// running number. Fixture trap: if the text does not load as a config, the cell aborts here.
pub fn providers_toml_at_the_read_limit(prefix: &str) -> String {
    let limit = usize::try_from(crate::cli_util::MAX_CONFIG_TOML_BYTES)
        .expect("fixture: the read limit fits usize");
    let mut toml = String::new();
    for n in 0.. {
        let entry = format!(
            "[[providers]]\nname=\"{prefix}{n}\"\nhost=\"{prefix}{n}.invalid\"\nport=1\n\
             [providers.meta]\napi_path=\"/\"\n"
        );
        if toml.len() + entry.len() > limit {
            break;
        }
        toml.push_str(&entry);
    }
    let config = crate::config::parse_toml(&toml).expect("fixture: the providers parse");
    crate::config::validate(&config).expect("fixture: the providers pass the check");
    toml
}

/// The time of the decision in cells (`decision.rs::GatewayCtx`), always 2026-01-01T00:00:00Z, so a
/// cell does not depend on the wall clock. Fixture trap: a cell with a TTL above 0 sets its
/// `created_at` relative to this time.
pub fn decision_time() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + Duration::from_secs(1_767_225_600)
}

/// The time of the decision on the monotonic clock in cells (`decision.rs::GatewayCtx`): read once
/// per process and then fixed, so a cell does not depend on how the clock goes on.
pub fn decision_instant() -> std::time::Instant {
    static INSTANT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *INSTANT.get_or_init(std::time::Instant::now)
}

/// The records of the buffer of a request as the chain holds them: appended to a fresh chain, since
/// only there they are sanitized, numbered, hashed and get their HMAC.
pub fn chained(buffer: crate::audit::RequestBuffer) -> crate::audit::KeyedChain {
    let mut chain = crate::audit::KeyedChain::new(&[0x3au8; 32]);
    chain
        .append_buffer(buffer)
        .expect("fixture: a fresh chain takes the buffer");
    chain
}

/// Checks the fixture of cells about another UID: every ancestor of `path` belongs to root, so with
/// a shifted UID the parents pass and only the leaf belongs to someone else. With a `TMPDIR` in an
/// own folder the cell would tell nothing.
pub fn assert_parents_belong_to_root(path: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;
    for parent in path.ancestors().skip(1) {
        assert_eq!(
            std::fs::metadata(parent)
                .expect("fixture: stat parent")
                .uid(),
            0,
            "fixture: {} must belong to root",
            parent.display()
        );
    }
}

/// A client at the Unix socket `path`: reading and writing fail after `deadline`, so another side
/// that does not answer makes the cell fail and does not stop the run. The caller chooses a
/// deadline above the longest real answer. It is an `Err` only if the connect fails.
pub fn try_unix_client(
    path: &std::path::Path,
    deadline: Duration,
) -> io::Result<std::os::unix::net::UnixStream> {
    let client = std::os::unix::net::UnixStream::connect(path)?;
    client
        .set_read_timeout(Some(deadline))
        .expect("fixture: read deadline of the client");
    client
        .set_write_timeout(Some(deadline))
        .expect("fixture: write deadline of the client");
    Ok(client)
}

/// [`try_unix_client`], and the connect has to succeed.
pub fn unix_client(path: &std::path::Path, deadline: Duration) -> std::os::unix::net::UnixStream {
    try_unix_client(path, deadline).expect("fixture: connect to the socket")
}

/// A TCP connection to `addr`, without a deadline.
#[expect(
    clippy::disallowed_methods,
    reason = "cells connect to local fixtures, never to the real network"
)]
pub fn tcp_connect(addr: impl std::net::ToSocketAddrs) -> io::Result<TcpStream> {
    TcpStream::connect(addr)
}

/// A TCP connection to `addr` that has to stand within `within`.
#[expect(
    clippy::disallowed_methods,
    reason = "cells connect to local fixtures, never to the real network"
)]
fn tcp_connect_within(addr: std::net::SocketAddr, within: Duration) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, within)
}

/// A client at the TCP address `addr`, with a deadline as in [`try_unix_client`]; the connect has
/// to succeed.
pub fn tcp_client(addr: impl std::net::ToSocketAddrs, deadline: Duration) -> TcpStream {
    let client = tcp_connect(addr).expect("fixture: connect to the address");
    client
        .set_read_timeout(Some(deadline))
        .expect("fixture: read deadline of the client");
    client
        .set_write_timeout(Some(deadline))
        .expect("fixture: write deadline of the client");
    client
}

/// A connected pair of sockets. The first end belongs to the cell: reading and writing fail there
/// after `deadline`, so another side that does not answer makes the cell fail and does not stop the
/// run. The second end goes to the tested code as it is. The caller chooses a deadline above the
/// longest real answer.
pub fn unix_pair(
    deadline: Duration,
) -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    let (test_end, other_end) =
        std::os::unix::net::UnixStream::pair().expect("fixture: a connected pair");
    test_end
        .set_read_timeout(Some(deadline))
        .expect("fixture: read deadline of the test end");
    test_end
        .set_write_timeout(Some(deadline))
        .expect("fixture: write deadline of the test end");
    (test_end, other_end)
}

/// A descriptor that is NO socket, held as a `UnixStream`: every syscall for sockets on it
/// (SO_PEERCRED, SO_RCVTIMEO, `recv`) fails with ENOTSOCK, which leads to errors of the system that
/// a real socket does not give.
pub fn not_a_socket() -> std::os::unix::net::UnixStream {
    use std::os::unix::io::FromRawFd;
    let mut fds = [0i32; 2];
    // SAFETY: `pipe` fills both descriptors; the writing end is closed at once, and the reading end
    // belongs only to the stream, which closes it when it is dropped.
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe(2) must succeed");
    // SAFETY: fds[1] is new and is closed only here.
    unsafe { libc::close(fds[1]) };
    // SAFETY: fds[0] is new and open, and from here on belongs only to the stream.
    unsafe { std::os::unix::net::UnixStream::from_raw_fd(fds[0]) }
}

/// Interrupts the blocking calls of the thread `thread`: `times` signals `SIGWINCH`, `gap` apart,
/// with a handler that does nothing (set once per process, `SA_RESTART`); without a handler the
/// signal would be ignored and interrupt nothing. A socket with a timeout reports a call
/// interrupted that way as `Interrupted` (EINTR), with `SA_RESTART` too.
/// ⛔ Fixture trap: a signal that hits the thread outside of a call interrupts nothing, so there are
/// several. If the thread ends before, the signal goes nowhere (`ESRCH`); `thread` must not be
/// joined until then.
pub fn interrupt_thread(thread: libc::pthread_t, times: usize, gap: Duration) {
    static HANDLER: std::sync::Once = std::sync::Once::new();
    extern "C" fn nothing(_: libc::c_int) {}
    HANDLER.call_once(|| {
        // SAFETY: `sigaction` is a plain C struct, and all fields zero is a valid value; the code
        // below sets the ones it needs.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = nothing as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `sa_mask` is a valid value in the own struct.
        let emptied = unsafe { libc::sigemptyset(&mut action.sa_mask) };
        assert_eq!(emptied, 0, "fixture: the signal mask is empty");
        // SAFETY: valid pointers; the handler does nothing, so it is async-signal-safe.
        let set = unsafe { libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut()) };
        assert_eq!(set, 0, "fixture: the signal handler is set");
    });
    for _ in 0..times {
        // SAFETY: `thread` is a thread of the process that is not joined (the caller guarantees
        // it); one that has ended gives `ESRCH`.
        let sent = unsafe { libc::pthread_kill(thread, libc::SIGWINCH) };
        assert!(
            sent == 0 || sent == libc::ESRCH,
            "fixture: pthread_kill failed with {sent}"
        );
        std::thread::sleep(gap);
    }
}

/// Waits until `ready` is true, at most 5 s.
pub fn wait_until(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "fixture: {what}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

// -- Memory that is locked against swapping --

/// The page size of the system, read without the code of the program.
pub fn page_size() -> usize {
    // SAFETY: sysconf reads a value of the system; no pointer, no state.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).expect("fixture: the page size is known")
}

/// `count` whole pages out of `buf`, from the first page boundary in it on; for that `buf` needs
/// one page more.
pub fn whole_pages(buf: &[u8], page: usize, count: usize) -> &[u8] {
    let base = buf.as_ptr().addr();
    let skip = base.next_multiple_of(page) - base;
    &buf[skip..skip + count * page]
}

/// Whether the page with `addr` is locked: the mapping that contains it has the flag `lo` in
/// `/proc/self/smaps`. A lock splits the mapping at its page boundaries, so the flag is exactly
/// about the locked pages.
pub fn page_is_locked(addr: usize) -> bool {
    let smaps =
        std::fs::read_to_string("/proc/self/smaps").expect("fixture: smaps of the own process");
    let mut inside = false;
    for line in smaps.lines() {
        if let Some((start, end)) = mapping_range(line) {
            inside = start <= addr && addr < end;
        } else if inside {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                return flags.split_whitespace().any(|flag| flag == "lo");
            }
        }
    }
    panic!("fixture: no mapping holds {addr:#x}");
}

/// The range in a header line of `smaps` (`start-end perms ...`).
fn mapping_range(line: &str) -> Option<(usize, usize)> {
    let (range, _) = line.split_once(' ')?;
    let (start, end) = range.split_once('-')?;
    Some((
        usize::from_str_radix(start, 16).ok()?,
        usize::from_str_radix(end, 16).ok()?,
    ))
}

mod stdin_tests {
    /// What descriptor 0 is according to `/proc`, where a pipe is called `pipe:[…]`.
    fn stdin_target() -> std::path::PathBuf {
        std::fs::read_link("/proc/self/fd/0").expect("fixture: stdin has a target")
    }

    /// During `with_stdin` descriptor 0 is a pipe with exactly this input, and afterwards the stdin
    /// from before is back. It is read as the program reads it: one line takes nothing beyond
    /// itself, and the next read finds the rest.
    #[test]
    fn with_stdin_feeds_the_input_and_restores_stdin() {
        let before = stdin_target();
        let (target, first, second) = super::with_stdin(b"first line\nrest", || {
            let first = crate::secret_store::read_stdin_line().expect("the pipe reads");
            let second = crate::secret_store::read_stdin_line().expect("the pipe reads on");
            (stdin_target(), first, second)
        });
        assert!(
            target.to_string_lossy().starts_with("pipe:["),
            "during the run stdin is the pipe: {target:?}"
        );
        assert_eq!(&first[..], b"first line");
        assert_eq!(
            &second[..],
            b"rest",
            "the first line took nothing beyond itself"
        );
        assert_eq!(
            stdin_target(),
            before,
            "afterwards stdin is the one from before"
        );
    }
}

mod env_lock_tests {
    /// `env_lock` hands out the lock even after a cell has panicked under it, so one failure does
    /// not make the others fail.
    #[test]
    fn env_lock_is_taken_after_a_panic_under_it() {
        let broken = std::panic::catch_unwind(|| {
            let _lock = super::env_lock();
            panic!("fixture: a cell fails under the lock");
        });
        assert!(broken.is_err(), "fixture: the panic unwinds");
        assert!(
            super::ENV_MUTEX.is_poisoned(),
            "fixture: the panic poisoned the lock"
        );

        let taken = std::panic::catch_unwind(|| drop(super::env_lock()));
        assert!(taken.is_ok(), "the poisoned lock is still taken");
    }
}

// -- Paths inside of error texts --

/// The name of a directory with a character that is no ASCII, for the cells about paths in error
/// texts. How the display for paths writes it out comes from the scalar value of the character
/// (U+00FC) and NOT from calling that display.
pub const UMLAUT_DIR: &str = "zürich";
/// [`UMLAUT_DIR`] written out.
const UMLAUT_SPELLED: &str = "z\\u{fc}rich";

/// Checks an error text with a path in it: it is printable ASCII throughout, the path is written
/// out in it, and a second `sanitize_cli_echo` at the sink leaves it unchanged.
///
/// ⛔ The assert on the written-out form is needed: without it a cell would be green even if the
/// path were missing in the text ALTOGETHER, or if only the filter for bytes had turned it into hex
/// (`0xc30xbc`).
/// ⛔ Only with a text above the cap does the comparison at the sink show that the text was filtered
/// where it is built: a shorter one is ASCII and unchanged with and without that filter.
pub fn assert_ascii_and_sink_stable(s: &str) {
    assert!(
        s.bytes().all(|b| (0x20..=0x7E).contains(&b)),
        "error text must be printable ASCII only, got: {s:?}"
    );
    assert!(
        s.contains(UMLAUT_SPELLED),
        "the path must still be there, spelled out ({UMLAUT_SPELLED}): {s}"
    );
    assert_eq!(
        s,
        crate::sanitize::sanitize_cli_echo(s),
        "a second sanitize at the sink must be a no-op"
    );
}

// -- The expected message for a TOML error in `config.toml` --

/// The message in one line that loading the config gives for an input with a TOML error:
/// `TOML parse error at line L, column C: <message>`. Line and column come from the first line of
/// what the crate `toml` shows, which the gateway does not compute; `<message>` comes from
/// `toml::de::Error::message`, with every line break (LF, CR) as a space.
///
/// ⛔ Fixture trap: at a character of several bytes the crate counts the column in bytes, and for an
/// error at the end of a file with a final line break it names the line before. There its first
/// line is no reference, so this helper takes only ASCII input and no such error.
pub fn toml_parse_error_line(input: &str) -> String {
    assert!(input.is_ascii(), "fixture: ASCII input only: {input:?}");
    let e = toml::from_str::<crate::config::GatewayConfig>(input)
        .expect_err("fixture: the input must not parse");
    let span = e.span().expect("fixture: the error names a position");
    assert!(
        span.start < input.len() || !input.ends_with('\n'),
        "fixture: no error at the end of a file with a final line break: {input:?}"
    );
    let shown = e.to_string();
    let head = shown
        .lines()
        .next()
        .expect("fixture: the display has a first line");
    assert!(
        head.starts_with("TOML parse error at line "),
        "fixture: the library names a position: {shown}"
    );
    format!("{head}: {}", e.message().replace(['\n', '\r'], " "))
}

// -- A struct in positional form, from its JSON text --

/// A JSON value that keeps the order of the fields of an object: a `serde_json::Value` sorts the
/// keys (without `preserve_order`), but the positional form of a struct needs the order in which
/// the fields are declared, and the text of the derived `Serialize` has that order.
#[derive(Clone)]
enum OrderedJson {
    /// Every value except a list and an object.
    Leaf(serde_json::Value),
    Seq(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
}

impl<'de> serde::Deserialize<'de> for OrderedJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(OrderedJsonVisitor)
    }
}

struct OrderedJsonVisitor;

impl<'de> serde::de::Visitor<'de> for OrderedJsonVisitor {
    type Value = OrderedJson;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(v.into()))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(v.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(v.into()))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(v.into()))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Leaf(serde_json::Value::Null))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<OrderedJson, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(OrderedJson::Seq(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<OrderedJson, A::Error> {
        let mut fields = Vec::new();
        while let Some(field) = map.next_entry()? {
            fields.push(field);
        }
        Ok(OrderedJson::Object(fields))
    }
}

impl serde::Serialize for OrderedJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            OrderedJson::Leaf(value) => value.serialize(serializer),
            OrderedJson::Seq(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            OrderedJson::Object(fields) => {
                let mut map = serializer.serialize_map(Some(fields.len()))?;
                for (key, value) in fields {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

/// For every object in the JSON text `json` its path in the schema and the whole text with EXACTLY
/// this object in positional form: its values as a list, in their order, as the derived `visit_seq`
/// reads them. The path starts with `$`; a field adds `.name`, an element of a list `[]`. Under a
/// key in `skip` (a field of type `Value`, no struct) nothing counts.
pub fn positional_variants(json: &str, skip: &[&str]) -> Vec<(String, String)> {
    let root: OrderedJson = serde_json::from_str(json).expect("fixture: the text is JSON");
    let mut positions = Vec::new();
    collect_object_positions(
        &root,
        &mut Vec::new(),
        "$".to_string(),
        skip,
        &mut positions,
    );
    positions
        .into_iter()
        .map(|(steps, schema)| {
            let mut variant = root.clone();
            let node = node_at(&mut variant, &steps);
            let OrderedJson::Object(fields) = std::mem::replace(node, OrderedJson::Seq(Vec::new()))
            else {
                panic!("fixture: {schema} is an object");
            };
            *node = OrderedJson::Seq(fields.into_iter().map(|(_, value)| value).collect());
            let text = serde_json::to_string(&variant).expect("fixture: the variant serializes");
            (schema, text)
        })
        .collect()
}

/// Collects the objects under `node`: the steps to each (in every step the index in the list or
/// object) and its path in the schema.
fn collect_object_positions(
    node: &OrderedJson,
    steps: &mut Vec<usize>,
    schema: String,
    skip: &[&str],
    out: &mut Vec<(Vec<usize>, String)>,
) {
    match node {
        OrderedJson::Leaf(_) => {}
        OrderedJson::Seq(items) => {
            for (i, item) in items.iter().enumerate() {
                steps.push(i);
                collect_object_positions(item, steps, format!("{schema}[]"), skip, out);
                steps.pop();
            }
        }
        OrderedJson::Object(fields) => {
            out.push((steps.clone(), schema.clone()));
            for (i, (key, value)) in fields.iter().enumerate() {
                if skip.contains(&key.as_str()) {
                    continue;
                }
                steps.push(i);
                collect_object_positions(value, steps, format!("{schema}.{key}"), skip, out);
                steps.pop();
            }
        }
    }
}

/// The node at the end of `steps`.
fn node_at<'a>(node: &'a mut OrderedJson, steps: &[usize]) -> &'a mut OrderedJson {
    let Some((&first, rest)) = steps.split_first() else {
        return node;
    };
    let child = match node {
        OrderedJson::Seq(items) => &mut items[first],
        OrderedJson::Object(fields) => &mut fields[first].1,
        OrderedJson::Leaf(_) => panic!("fixture: a step into a leaf"),
    };
    node_at(child, rest)
}

/// Whether the JSON text has a `null` anywhere: an empty `Option` is no object that
/// [`positional_variants`] could turn.
pub fn json_has_null(json: &str) -> bool {
    fn has_null(node: &OrderedJson) -> bool {
        match node {
            OrderedJson::Leaf(value) => value.is_null(),
            OrderedJson::Seq(items) => items.iter().any(has_null),
            OrderedJson::Object(fields) => fields.iter().any(|(_, value)| has_null(value)),
        }
    }
    has_null(&serde_json::from_str(json).expect("fixture: the text is JSON"))
}

/// Base64 by RFC 4648 §4 (standard alphabet, padded with `=`), the version of the cells next to the
/// encoder that the program uses for the door: it collects single bits and no groups of 3 bytes,
/// and it takes any length. It is checked against the values of RFC 4648 §10
/// (`cli_door_credential_tests.rs`).
pub fn reference_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(char::from(ALPHABET[((acc >> bits) & 0x3f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (6 - bits)) & 0x3f) as usize]));
    }
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Fills `policy` with allowlist entries no capability refers to, until its form by
/// `serde_json::to_string_pretty`, in which every plan writes the policy, has exactly `target`
/// bytes. The host name of the last entry makes up the rest: every character is one byte. Fixture
/// trap: the plans check the bytes they write and not the ones they read, so the size counts only
/// in this form.
pub fn fill_policy_to(policy: &mut crate::policy_schema::Policy, target: usize) {
    let size = |p: &crate::policy_schema::Policy| {
        serde_json::to_string_pretty(p)
            .expect("fixture: the policy serializes")
            .len()
    };
    let entry = |i: usize, host: String| crate::policy_schema::AllowlistEntry {
        id: format!("filler_{i}"),
        host,
        port: 443,
        ip_pins: Vec::new(),
        cert_fingerprints: Vec::new(),
    };
    let mut i = 0;
    while size(policy) + 350 <= target {
        policy
            .network
            .allowlist
            .push(entry(i, format!("f{i}.example.org")));
        i += 1;
    }
    policy
        .network
        .allowlist
        .push(entry(i, "g.example.org".to_string()));
    let mut rest = target
        .checked_sub(size(policy))
        .expect("fixture: the target lies above the policy");
    let mut prefix = String::new();
    while rest > 62 {
        prefix.push_str(&"a".repeat(61));
        prefix.push('.');
        rest -= 62;
    }
    let last = policy
        .network
        .allowlist
        .last_mut()
        .expect("fixture: an entry was pushed");
    last.host = format!("{prefix}g{}.example.org", "a".repeat(rest));
    let json = serde_json::to_string_pretty(&*policy).expect("fixture: the policy serializes");
    assert_eq!(
        json.len(),
        target,
        "fixture: the policy measures the target"
    );
    crate::policy_schema::Policy::parse(&json).expect("fixture: the filled policy loads");
}

mod overflow_tests {
    /// An overflow in the code of the gateway panics in every build, in the one that ships too
    /// (`Cargo.toml`, `[profile.release.package.gateway]`): there `panic = "abort"` ends the
    /// program, which never goes on with a wrong number. Fixture trap: `black_box` hides the value
    /// from the compiler, or it would compute the sum while building.
    #[test]
    fn an_overflow_panics_in_every_build() {
        let max = std::hint::black_box(u64::MAX);
        let outcome = std::panic::catch_unwind(|| max + 1);
        assert!(
            outcome.is_err(),
            "the sum must panic, not wrap: {outcome:?}"
        );
    }
}

mod port_tests {
    use super::{reserve_port, reserved_loopback_port, tempdir};

    /// A free port with a free lock file: `reserve_port` holds it, but never from `below` on; a
    /// second draw finds the lock held.
    #[test]
    fn reserve_port_takes_a_free_port_below_the_bound_and_skips_it_while_its_lock_is_held() {
        let port = reserved_loopback_port();
        let dir = tempdir().expect("fixture: tempdir");
        assert_eq!(reserve_port(dir.path(), port, port.get()), None);
        assert_eq!(reserve_port(dir.path(), port, port.get() + 1), Some(port));
        assert_eq!(reserve_port(dir.path(), port, port.get() + 1), None);
    }

    /// If someone listens on the port, `reserve_port` does not get it, although its lock file is
    /// free; without the listener it holds it.
    #[test]
    fn reserve_port_skips_a_port_someone_listens_on() {
        let port = reserved_loopback_port();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port.get()))
            .expect("fixture: the reserved port binds");
        let busy = tempdir().expect("fixture: tempdir");
        assert_eq!(reserve_port(busy.path(), port, port.get() + 1), None);
        drop(listener);
        let idle = tempdir().expect("fixture: tempdir");
        assert_eq!(reserve_port(idle.path(), port, port.get() + 1), Some(port));
    }
}

mod listening_tests {
    use super::{listens_at, tempdir};
    use std::os::unix::net::{UnixDatagram, UnixListener};

    /// Only a socket that listens counts: not a missing file, not a socket that is bound and does
    /// not listen (a datagram socket never does), not another one whose path ends the same way, and
    /// not the file that a listener has left behind.
    #[test]
    fn a_socket_counts_only_while_a_program_listens_at_it() {
        let dir = tempdir().expect("fixture: tempdir");
        let path = dir.path().join("s.sock");
        assert!(!listens_at(&path), "a missing file");

        let bound = UnixDatagram::bind(&path).expect("fixture: a bound socket");
        assert!(path.exists(), "fixture: its file is there");
        assert!(!listens_at(&path), "bound, and nobody listens");
        drop(bound);
        std::fs::remove_file(&path).expect("fixture: the file goes");

        let listener = UnixListener::bind(&path).expect("fixture: a listening socket");
        assert!(listens_at(&path), "it listens");
        assert!(
            !listens_at(std::path::Path::new("s.sock")),
            "another path with the same end"
        );
        drop(listener);
        assert!(path.exists(), "fixture: the file stays behind");
        assert!(!listens_at(&path), "nobody listens any more");
    }
}

/// Strategies for JSON texts in property tests (`secret_json`, the parsers of the routes, the
/// secret store).
pub(crate) mod json_strategy {
    use proptest::prelude::*;

    /// A piece of a JSON text: mostly a character; otherwise a short escape, a `\u` escape with any
    /// value in both spellings, a leading surrogate before a `\u` escape (half of the time a
    /// trailing surrogate), a raw control character (forbidden below 0x20, allowed for DEL and C1)
    /// or a wrong escape.
    pub(crate) fn piece() -> impl Strategy<Value = String> {
        prop_oneof![
            8 => "[^\"\\\\\\p{Cc}]",
            3 => prop::sample::select(vec![
                "\\\"", "\\\\", "\\/", "\\b", "\\f", "\\n", "\\r", "\\t"
            ])
            .prop_map(String::from),
            2 => (any::<u16>(), any::<bool>()).prop_map(|(code, upper)| if upper {
                format!("\\u{code:04X}")
            } else {
                format!("\\u{code:04x}")
            }),
            1 => (0xD800u16..=0xDBFF, prop_oneof![0xDC00u16..=0xDFFF, any::<u16>()])
                .prop_map(|(lead, next)| format!("\\u{lead:04x}\\u{next:04x}")),
            1 => prop::sample::select(vec!["\u{1}", "\u{1f}", "\u{7f}", "\u{9f}", "\\x", "\\u12"])
                .prop_map(String::from),
        ]
    }

    /// A JSON text of up to eleven pieces, with its quotation marks.
    pub(crate) fn text() -> impl Strategy<Value = String> {
        prop::collection::vec(piece(), 0..12).prop_map(|pieces| format!("\"{}\"", pieces.concat()))
    }
}
