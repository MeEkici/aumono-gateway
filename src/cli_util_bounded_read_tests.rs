//! Reading files with a limit: `read_file_bounded` and `read_file_bounded_string` (`INVARIANTS`
//! I-33 and I-34).
//! Included via `#[path]` in `cli_util_tests.rs` (`mod bounded_read`). ⛔ PATH TRAP: `super::` is
//! `cli_util::tests` here, NOT `cli_util`.

use super::*;

// Where one stage decides, the cell checks its EXACT variant and not only `is_err()`; otherwise
// another stage could take over, and the cell would stay green.

/// A regular file is read byte for byte. Without this cell the refusals below would tell nothing: a
/// function that ALWAYS gives `Err` would pass them all.
#[test]
fn i33_regular_file_is_read_verbatim() {
    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("ok.txt");
    std::fs::write(&p, b"hello\xff\x00binary").unwrap();
    let got = read_file_bounded(&p, 1024).expect("regular file must be readable");
    assert_eq!(
        got, b"hello\xff\x00binary",
        "content must be returned byte-verbatim (incl. non-UTF-8 and NUL)"
    );
}

/// An empty file is valid and not "missing".
#[test]
fn i33_empty_file_is_ok_not_notfound() {
    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("empty.txt");
    std::fs::write(&p, b"").unwrap();
    let got = read_file_bounded(&p, 1024).expect("empty file must be Ok, not an error");
    assert!(got.is_empty(), "empty file must yield empty buffer");
}

/// I-33 (b): a FIFO is refused WITHOUT hanging. The deadline is the point: without O_NONBLOCK the
/// `open` on a FIFO without a writer blocks forever, BEFORE the check of the type, and a cell that
/// hangs reports nothing.
#[test]
fn i33_fifo_rejected_without_hanging() {
    use std::os::unix::ffi::OsStrExt;
    let dir = crate::test_support::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: a valid string that ends with NUL, for a path in the own tempdir; the result is
    // checked at once.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo must succeed in tempdir");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(read_file_bounded(&fifo, 1024))
            .expect("the cell waits");
    });
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(res) => {
            // The VARIANT and not `is_err()`: it is the check of the type that has to refuse it,
            // and no other stage.
            let err = res.unwrap_err();
            assert!(
                matches!(err, ReadError::NotRegularFile),
                "FIFO must be rejected by the type check, got: {err:?}"
            );
        }
        Err(_) => panic!("read_file_bounded HUNG on FIFO — O_NONBLOCK missing"),
    }
}

/// I-33 (b): a directory is no regular file. It is the second example of `NotRegularFile` next to
/// the FIFO; a device is under /dev and is refused by I-34 before that
/// (`i34_symlink_to_char_device_rejected`).
#[test]
fn i33_directory_rejected_as_not_regular() {
    let dir = crate::test_support::tempdir().unwrap();
    let sub = dir.path().join("subdir");
    std::fs::create_dir(&sub).unwrap();
    let err = read_file_bounded(&sub, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::NotRegularFile),
        "directory must yield NotRegularFile, got: {err:?}"
    );
}

/// I-34: a magic path is refused ALTHOUGH `is_file()` is true for it. So the check of the type is
/// not enough: procfs reports a length of 0 and still gives data when it is read (`INVARIANTS`
/// I-34).
#[test]
fn i34_procfs_path_rejected_despite_is_file() {
    let p = std::path::Path::new("/proc/self/maps");
    // The precondition is measured and not assumed; without procfs the cell would check nothing.
    let meta = std::fs::metadata(p).expect("procfs must exist on Linux");
    assert!(
        meta.file_type().is_file(),
        "precondition: procfs reports is_file()=true"
    );
    let err = read_file_bounded(p, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::MagicPath),
        "magic path must yield MagicPath, got: {err:?}"
    );
}

/// I-34: a SYMLINK to a magic path is refused too, since `canonicalize` resolves it before the
/// verdict.
#[test]
fn i34_symlink_to_procfs_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let link = dir.path().join("config.toml");
    std::os::unix::fs::symlink("/proc/self/maps", &link).unwrap();
    let err = read_file_bounded(&link, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::MagicPath),
        "symlink to procfs must yield MagicPath, got: {err:?}"
    );
}

/// A symlink to a device: /dev/zero gives zeros without end and would fill the memory. I-34 refuses
/// it, since it is under /dev; the check of the type is not reached.
#[test]
fn i34_symlink_to_char_device_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let link = dir.path().join("config.toml");
    std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
    let err = read_file_bounded(&link, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::MagicPath),
        "symlink to /dev/zero must yield MagicPath, got: {err:?}"
    );
}

/// Each of /proc, /sys and /dev decides alone, against a path under none of them. The cells above
/// cover /proc and /dev through `read_file_bounded`. ⛔ Only this cell covers /sys: without it
/// nothing would notice if /sys fell out of the rule.
// §I-34:magic-path-reject
#[test]
fn i34_each_magic_prefix_independently_decides() {
    use std::path::Path;
    // None of the three.
    assert!(
        !is_magic_path(Path::new("/home/user/config.toml")),
        "ordinary path must not be magic"
    );
    // Each one alone.
    assert!(is_magic_path(Path::new("/proc/self/maps")), "/proc decides");
    assert!(
        is_magic_path(Path::new("/sys/kernel/notes")),
        "/sys decides"
    );
    assert!(is_magic_path(Path::new("/dev/zero")), "/dev decides");
}

/// Whole components are compared: "/procedure" is NOT under /proc. A comparison of the text would
/// pass every other cell and refuse legitimate paths.
///
/// The cell needs no file system: it is about the form of the paths, and they need not exist.
// §I-34:magic-path-reject
#[test]
fn i34_component_prefix_is_not_string_prefix() {
    use std::path::Path;
    for benign in ["/procedure/x", "/sysconfig/y", "/devices/z"] {
        assert!(
            !is_magic_path(Path::new(benign)),
            "component-wise match required — {benign} must NOT be magic"
        );
    }
    // The counterpart: the component itself is magic.
    assert!(is_magic_path(Path::new("/proc")), "bare /proc is magic");
}

/// A symlink to a regular file is read: the TARGET is judged and not the symlink, so a
/// `config.toml` that is a symlink on purpose keeps working.
///
/// ⛔ The other cells about symlinks are all refusals. If `read_file_bounded` refused EVERY symlink,
/// for example with `O_NOFOLLOW` and without `canonicalize` before it, they would stay green, and
/// only this cell would notice.
// §I-33:bounded-read
#[test]
fn i33_legitimate_symlink_to_regular_file_is_read() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("real_config.toml");
    let payload = b"mode = \"strict\"\n";
    std::fs::write(&target, payload).unwrap();
    let link = dir.path().join("config.toml");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let got = read_file_bounded(&link, 1024)
        .expect("legitimate symlink to a regular file MUST be readable");
    assert_eq!(
        got, payload,
        "content must come through the symlink verbatim"
    );
}

/// A Unix SOCKET is refused, without hanging or a panic. `open` on a socket fails on Linux with
/// ENXIO, before the check of the type; both variants count.
// §I-33:bounded-read
#[test]
fn i33_unix_socket_rejected() {
    use std::os::unix::fs::FileTypeExt;
    let dir = crate::test_support::tempdir().unwrap();
    let sock_path = dir.path().join("config.toml");
    // Fixture: the bind makes the socket file; the assert below checks that it is one, or the cell
    // would check `NotFound`.
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path)
        .expect("precondition: socket must be creatable");
    assert!(
        std::fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket(),
        "precondition: path must really be a socket"
    );

    let err = read_file_bounded(&sock_path, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::NotRegularFile | ReadError::Io(_)),
        "socket must be refused, got: {err:?}"
    );
}

/// A cap of 0 is a cap and does not mean "no cap": an empty file is read, a single byte is
/// `TooLarge`.
// §I-33:bounded-read
#[test]
fn i33_zero_cap_accepts_empty_rejects_one_byte() {
    let dir = crate::test_support::tempdir().unwrap();

    let empty = dir.path().join("empty.toml");
    std::fs::write(&empty, b"").unwrap();
    let got = read_file_bounded(&empty, 0).expect("0 bytes fit into a 0-byte cap");
    assert!(got.is_empty(), "empty file must yield empty vec");

    let one = dir.path().join("one.toml");
    std::fs::write(&one, b"x").unwrap();
    let err = read_file_bounded(&one, 0).unwrap_err();
    assert!(
        matches!(err, ReadError::TooLarge { limit: 0 }),
        "1 byte must exceed a 0-byte cap and report limit 0, got: {err:?}"
    );
}

/// A symlink to a FIFO IN the tempdir: that is no magic path (I-34), so the check of the type at
/// the descriptor refuses it. The cell tells the two stages apart.
#[test]
fn i33_symlink_to_fifo_rejected_as_not_regular() {
    use std::os::unix::ffi::OsStrExt;
    let dir = crate::test_support::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: a valid string that ends with NUL, for a path in the own tempdir; the result is
    // checked at once.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo must succeed");
    let link = dir.path().join("via-symlink");
    std::os::unix::fs::symlink(&fifo, &link).unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(read_file_bounded(&link, 1024))
            .expect("the cell waits");
    });
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(res) => {
            let err = res.unwrap_err();
            assert!(
                matches!(err, ReadError::NotRegularFile),
                "symlinked FIFO must yield NotRegularFile, got: {err:?}"
            );
        }
        Err(_) => panic!("read_file_bounded HUNG on symlinked FIFO"),
    }
}

/// I-33 (c) and (d): the cap is INCLUSIVE. One byte less and exactly `max` bytes are allowed, one
/// byte more is refused.
#[test]
fn i33_cap_boundary_is_inclusive() {
    let dir = crate::test_support::tempdir().unwrap();
    const MAX: u64 = 100;

    let below = dir.path().join("below");
    std::fs::write(&below, vec![b'a'; 99]).unwrap();
    assert_eq!(
        read_file_bounded(&below, MAX)
            .expect("max-1 must pass")
            .len(),
        99,
        "max-1 bytes must be accepted"
    );

    let at = dir.path().join("at");
    std::fs::write(&at, vec![b'a'; 100]).unwrap();
    assert_eq!(
        read_file_bounded(&at, MAX)
            .expect("exactly max must pass")
            .len(),
        100,
        "exactly max bytes must be accepted (limit is inclusive)"
    );

    let over = dir.path().join("over");
    std::fs::write(&over, vec![b'a'; 101]).unwrap();
    let err = read_file_bounded(&over, MAX).unwrap_err();
    assert!(
        matches!(err, ReadError::TooLarge { limit: 100 }),
        "max+1 must be rejected with the limit reported, got: {err:?}"
    );
}

/// `u64::MAX` means "no cap" and must NOT overflow: without `saturating_add`, `take(max + 1)` would
/// panic in every build (the release build checks for overflow too), and in the program that ships
/// (`panic = "abort"`) that ends the daemon.
#[test]
fn i33_max_bytes_at_type_limit_does_not_overflow() {
    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("f");
    std::fs::write(&p, b"payload").unwrap();
    let got = read_file_bounded(&p, u64::MAX).expect("u64::MAX must not overflow");
    assert_eq!(got, b"payload", "content must survive the no-cap path");
}

/// `NotFound` is told apart from other errors; callers rely on it (without an intent there is
/// nothing to do, SECRET_STORE_SPEC §6.2). A missing directory IN BETWEEN is `NotFound` too and no
/// `Io`, since `canonicalize` fails there.
#[test]
fn i33_missing_file_and_missing_parent_both_yield_notfound() {
    let dir = crate::test_support::tempdir().unwrap();

    let missing = dir.path().join("does-not-exist");
    let err = read_file_bounded(&missing, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::NotFound),
        "missing file must yield NotFound, got: {err:?}"
    );

    let missing_parent = dir.path().join("no-such-dir").join("f");
    let err = read_file_bounded(&missing_parent, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::NotFound),
        "missing parent dir must yield NotFound too, got: {err:?}"
    );
}

/// `read_file_bounded_string` refuses a file that is no UTF-8. The same bytes have to pass
/// `read_file_bounded`, or it would stay open whether the error comes from the decoding or from the
/// read.
#[test]
fn i33_string_wrapper_rejects_invalid_utf8_but_bytes_path_succeeds() {
    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("binary");
    // 0xFF is valid nowhere in UTF-8.
    std::fs::write(&p, b"ok\xffbad").unwrap();

    let bytes = read_file_bounded(&p, 1024).expect("byte path must accept any content");
    assert_eq!(bytes, b"ok\xffbad", "control: bytes are read verbatim");

    let err = read_file_bounded_string(&p, 1024).unwrap_err();
    // The VARIANT and not a part of the message: the type tells the cases apart, not the text.
    assert!(
        matches!(err, ReadError::InvalidUtf8),
        "string wrapper must yield the dedicated UTF-8 variant, got: {err:?}"
    );
}

/// Repeated reads leak no descriptors. The kill switch is read again for every request, so a leak
/// here would end in a denial of service.
///
/// A leaked descriptor stays open, so 2000 reads would add about 2000. The bound of 100 leaves room
/// for descriptors of cells that run at the same time in one process.
#[test]
fn i33_repeated_reads_do_not_leak_descriptors() {
    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("procfs fd dir")
            .count()
    }

    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("f");
    std::fs::write(&p, b"payload").unwrap();

    const ROUNDS: usize = 2000;
    let before = open_fds();
    for i in 0..ROUNDS {
        read_file_bounded(&p, 64).unwrap_or_else(|e| panic!("round {i} failed: {e}"));
    }
    let after = open_fds();

    assert!(
        after < before + 100,
        "descriptor count grew from {before} to {after} over {ROUNDS} reads — \
             a leak would add ~{ROUNDS}"
    );
}
