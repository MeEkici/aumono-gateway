//! I-26 layer 8 (`MATRIX_RULES.md` §V.16.12, step 6 and the list of the layers): these cells look
//! at the BYTES that the real program `gateway` writes to stdout and stderr. They are read RAW and
//! NEVER converted to UTF-8: `from_utf8_lossy` replaces bytes, so the cells would check a changed
//! copy and not what a terminal gets.
//!
//! Each cell names the classes of I-26 that it covers.

use std::path::Path;
use std::process::{Command, Stdio};

/// The only sequence of several bytes that is allowed: exactly U+2500 `─`, with which `status` and
/// `list` draw their lines. ⛔ NOT all valid UTF-8: a raw override of the direction of writing
/// (U+202E, e2 80 ae) MUST be found, which `h_byte_checker_detects_esc_and_passes_clean` checks.
const BOX_H: [u8; 3] = [0xE2, 0x94, 0x80];

/// The raw bytes that are forbidden, each with its place: the control bytes of C0 except 0x0A, DEL
/// 0x7F, and everything from 0x80 on except [`BOX_H`]. 0x0A ends the lines of the program; no other
/// exception, such as 0x09, is made in advance.
fn forbidden_raw_bytes(stream: &[u8]) -> Vec<(usize, u8)> {
    let mut bad = Vec::new();
    let mut i = 0;
    while i < stream.len() {
        if stream[i..].starts_with(&BOX_H) {
            i += BOX_H.len();
            continue;
        }
        let b = stream[i];
        if (b < 0x20 && b != 0x0A) || b == 0x7F || b >= 0x80 {
            bad.push((i, b));
        }
        i += 1;
    }
    bad
}

/// Whether `needle` is in `hay`, byte by byte and not by way of UTF-8.
fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Checks that the stream `chan` has no forbidden raw byte. The raw ESC 0x1b is checked by itself
/// too, as `MATRIX_RULES.md` §V.16.12, step 6, names it; the check before covers it already, and
/// both are there on purpose.
fn assert_stream_clean(test: &str, chan: &str, bytes: &[u8]) {
    let bad = forbidden_raw_bytes(bytes);
    assert!(
        bad.is_empty(),
        "{test}/{chan}: raw control or non-ASCII bytes at the terminal (offset, byte): \
         {bad:02x?}\nbytes of the channel: {bytes:02x?}"
    );
    assert!(
        !bytes.contains(&0x1b),
        "{test}/{chan}: a raw ESC 0x1b at the terminal"
    );
}

struct RawOutput {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Runs the real program (`CARGO_BIN_EXE_gateway`, which Cargo builds for this target) with a
/// `GATEWAY_HOME` of its own, and returns both streams RAW.
fn run_gateway_raw(home: &Path, args: &[&str], stdin_bytes: &[u8]) -> RawOutput {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_gateway"))
        .args(args)
        .env("GATEWAY_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateway binary");
    if let Some(mut stdin) = child.stdin.take() {
        // The program can end before it reads (BrokenPipe); that does not matter here.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a child that ends before it reads closes stdin; the cell judges by exit code and output"
        )]
        let _ = stdin.write_all(stdin_bytes);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "this target cannot reach `test_support` of the crate; its commands end by themselves, and a hang ends at the deadline of the run"
    )]
    let out = child.wait_with_output().expect("wait_with_output");
    RawOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

const PASS: &str = "cross-module-sanitize-suite-pass-2026!";

/// A valid recovery key: eight groups, each 11 times v, with v from 1 to 8.
const RECOVERY_KEY: &str = "000011-000022-000033-000044-000055-000066-000077-000088";

/// Runs `gateway init` in the home of the cell. From a pipe `init` reads the passphrase, the
/// passphrase again, and the recovery key, each in a line.
///
/// The fixture checks itself: exit 0 and the files are there, so that no cell fails for the wrong
/// reason.
fn init_home(home: &Path) {
    let init = run_gateway_raw(
        home,
        &["init"],
        format!("{PASS}\n{PASS}\n{RECOVERY_KEY}\n").as_bytes(),
    );
    assert_eq!(
        init.code, 0,
        "fixture: init must give exit 0; stderr: {:02x?}",
        init.stderr
    );
    assert!(
        home.join("policy.json").exists() && home.join("config.toml").exists(),
        "fixture: init must create policy.json + config.toml"
    );
}

/// The check of the bytes itself: it MUST find the forbidden ones and let the allowed ones pass.
/// Otherwise all the other cells would show nothing.
#[test]
fn h_byte_checker_detects_esc_and_passes_clean() {
    assert_eq!(forbidden_raw_bytes(b"a\x1bb"), vec![(1usize, 0x1bu8)]);
    assert_eq!(
        forbidden_raw_bytes(b"\x00\x08\x09\x7f\x80\xff"),
        vec![
            (0usize, 0x00u8),
            (1, 0x08),
            (2, 0x09),
            (3, 0x7f),
            (4, 0x80),
            (5, 0xff)
        ]
    );
    assert!(forbidden_raw_bytes(b"ok line\nnext 0x1b text").is_empty());
    // 0x1F is the last forbidden byte of C0, and 0x20 the first allowed one.
    assert_eq!(forbidden_raw_bytes(b"a\x1fb"), vec![(1usize, 0x1fu8)]);
    assert!(forbidden_raw_bytes(b"a\x20b~").is_empty());
    // Only U+2500 passes, and EVERY other sequence of several bytes is found.
    assert!(forbidden_raw_bytes(b"\xe2\x94\x80\xe2\x94\x80 System ").is_empty());
    assert_eq!(
        forbidden_raw_bytes(b"\xe2\x80\xae"), // the raw U+202E (RLO)
        vec![(0usize, 0xe2u8), (1, 0x80), (2, 0xae)]
    );
    assert_eq!(
        forbidden_raw_bytes(b"\xe2\x94"), // U+2500 cut off is found
        vec![(0usize, 0xe2u8), (1, 0x94)]
    );
    assert!(contains_subslice(b"xx0x1byy", b"0x1b"));
    assert!(!contains_subslice(b"xxyy", b"0x1b"));
}

/// Class 3 (direct output): the CLI repeats an unknown command with an ESC only in HEX
/// (`sanitize_cli_echo`). The text `0x1b` MUST be there; it shows that the argument has really
/// reached the output.
#[test]
fn t1_unknown_command_esc_arg_only_hexed_on_stderr() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = run_gateway_raw(dir.path(), &["\u{1b}[31munknown-cmd\u{1b}[0m"], b"");
    assert_ne!(out.code, 0, "an unknown command must fail");
    assert!(
        contains_subslice(&out.stderr, b"0x1b"),
        "stderr must echo the argument with ESC as the hex text 0x1b; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t1", "stderr", &out.stderr);
    assert_stream_clean("t1", "stdout", &out.stdout);
}

/// Class 6 (path.display): in a home with an ESC in its path `audit fingerprint` ends with
/// `no audit file at {}`, where the path goes through `sanitize_path_display`
/// (`cli_audit.rs::cmd_audit_fingerprint`). The other cells check `sanitize_cli_echo`.
///
/// Fixture trap: the cell MAKES a home that is set up (0700, `config.toml`, a root file with 0600),
/// without `init` and without a chain. If the home were missing or open to others, the gate of the
/// home would answer first, and without the setup the dispatcher; then the command would never
/// reach its own message, which the cell checks too.
///
/// The root file has the form that the gateway reads: 117 bytes, from the magic `AGKR`, the version
/// 1, and two hulls, each with a salt of 16 bytes and 40 bytes of AES-KW. What is in the hulls does
/// not matter: the command ends before it asks for a passphrase and opens none.
#[test]
fn t2_gateway_home_esc_path_error_only_hexed() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // The gate of the home checks the parent folder too, so the TempDir is made with 0700, whatever
    // the umask of the cell is.
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("tempdir");
    let home = dir.path().join("e\u{1b}[31msc-home");
    std::fs::create_dir(&home).expect("fixture: create the home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    std::fs::write(home.join("config.toml"), b"# config\n").expect("fixture: config.toml");
    let mut root_file = b"AGKR".to_vec();
    root_file.push(1);
    root_file.extend_from_slice(&[0x42; 2 * (16 + 40)]);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.join("key_root.bin"))
        .expect("fixture: key_root.bin 0600")
        .write_all(&root_file)
        .expect("fixture: write the key root file");
    let out = run_gateway_raw(&home, &["audit", "fingerprint"], b"");
    assert_eq!(
        out.code, 1,
        "fingerprint without an audit file must give exit 1"
    );
    assert!(
        contains_subslice(&out.stderr, b"no audit file"),
        "the path is right: the sink for a missing audit file must have run; stderr: {:02x?}",
        out.stderr
    );
    // The expected text holds for a temporary directory in printable ASCII without `\` and `"`.
    let named = format!(
        "no audit file at \"{}/e\\u{{1b}}[31msc-home/audit.json\"",
        dir.path().display()
    );
    assert!(
        contains_subslice(&out.stderr, named.as_bytes()),
        "stderr must name the path with ESC spelled out in quotes; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t2", "stderr", &out.stderr);
    assert_stream_clean("t2", "stdout", &out.stdout);
}

/// Classes 3 and 7 (an io::Error handed on): `policy hash <path>` with an ESC in a path that does
/// not exist names the path AND the error through `sanitize_cli_echo`
/// (`cli_policy.rs::cmd_policy_hash`). The path is a string of the CLI here and no
/// `path.display()`.
#[test]
fn t3_policy_hash_esc_path_arg_only_hexed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = format!("{}/no\u{1b}[2Jsuch.json", dir.path().display());
    let out = run_gateway_raw(dir.path(), &["policy", "hash", &missing], b"");
    assert_eq!(out.code, 1, "a missing file must give exit 1");
    assert!(
        contains_subslice(&out.stderr, b"cannot read"),
        "the path is right: the error path of the reading must have run; stderr: {:02x?}",
        out.stderr
    );
    assert!(
        contains_subslice(&out.stderr, b"0x1b"),
        "stderr must echo the path with ESC in hex; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t3", "stderr", &out.stderr);
    assert_stream_clean("t3", "stdout", &out.stdout);
}

/// Classes 3 and 1: the text of a `PolicyError` has the reference that `validate_semantic` names
/// RAW, which `THREAT_MODEL.md` §6.9 declares as an open source. So the OUTPUT to the terminal must
/// write it in hex.
#[test]
fn t4_policy_semantic_esc_reference_only_hexed_via_list() {
    let dir = tempfile::tempdir().expect("tempdir");
    init_home(dir.path());
    let policy_path = dir.path().join("policy.json");
    let raw = std::fs::read_to_string(&policy_path).expect("read policy.json");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("parse policy.json");
    v["bindings"][0]["subject_id"] = serde_json::Value::String("u\u{1b}[2Jx".to_string());
    std::fs::write(&policy_path, serde_json::to_string_pretty(&v).expect("ser")).expect("write");
    // The fixture checks itself: the file still is valid JSON, so it MUST be the reference that
    // fails and not the syntax.
    let back = std::fs::read_to_string(&policy_path).expect("read back");
    serde_json::from_str::<serde_json::Value>(&back).expect("fixture: the JSON must stay valid");

    let out = run_gateway_raw(dir.path(), &["list"], b"");
    assert_ne!(out.code, 0, "a manipulated policy must make list fail");
    assert!(
        contains_subslice(&out.stderr, b"subject"),
        "the path is right: the diagnosis of the subject that does not exist must have run; \
         stderr: {:02x?}",
        out.stderr
    );
    assert!(
        contains_subslice(&out.stderr, b"0x1b"),
        "stderr must have the reference with ESC in hex; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t4", "stderr", &out.stderr);
    assert_stream_clean("t4", "stdout", &out.stdout);
}

/// The same for a message of serde: `Policy::parse` refuses an unknown field BEFORE `validate()`
/// (`deny_unknown_fields` in `policy_schema.rs`), and the message quotes its name raw; so the
/// OUTPUT must write it in hex.
#[test]
fn t5_policy_serde_unknown_field_esc_only_hexed_via_list() {
    let dir = tempfile::tempdir().expect("tempdir");
    init_home(dir.path());
    let policy_path = dir.path().join("policy.json");
    let raw = std::fs::read_to_string(&policy_path).expect("read policy.json");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("parse policy.json");
    v.as_object_mut()
        .expect("policy is an object")
        .insert("\u{1b}[2Jevil".to_string(), serde_json::Value::Bool(true));
    std::fs::write(&policy_path, serde_json::to_string_pretty(&v).expect("ser")).expect("write");
    // The fixture checks itself: the file still is valid JSON, so it is the field that is refused.
    let back = std::fs::read_to_string(&policy_path).expect("read back");
    serde_json::from_str::<serde_json::Value>(&back).expect("fixture: the JSON must stay valid");

    let out = run_gateway_raw(dir.path(), &["list"], b"");
    assert_ne!(out.code, 0, "an unknown field must make list fail");
    assert!(
        contains_subslice(&out.stderr, b"0x1b"),
        "stderr must have the field name with ESC in hex; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t5", "stderr", &out.stderr);
    assert_stream_clean("t5", "stdout", &out.stdout);
}

/// Class 3 for a message of toml: the name of a field in `config.toml` has an ESC, written as an
/// escape of TOML, and the message quotes an unknown name; so the OUTPUT must write it in hex.
///
/// The message quotes no line of the file, so a raw ESC anywhere else would never reach the output
/// and would show nothing here.
#[test]
fn t6_config_toml_esc_key_only_hexed_via_list() {
    let dir = tempfile::tempdir().expect("tempdir");
    init_home(dir.path());
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        b"\"\\u001b[31mevil\" = true\nproviders = []\n",
    )
    .expect("write config");
    // The fixture checks itself: the file has the ESC only as the text of its escape, so the
    // control byte comes from parsing the name of the field.
    let back = std::fs::read(&config_path).expect("read back");
    assert!(
        contains_subslice(&back, b"\\u001b") && !back.contains(&0x1b),
        "fixture: config.toml must have the text of the escape and no raw ESC"
    );

    let out = run_gateway_raw(dir.path(), &["list"], b"");
    assert_ne!(out.code, 0, "an unknown field name must make list fail");
    assert!(
        contains_subslice(
            &out.stderr,
            b"config parse: TOML parse error at line 1, column "
        ),
        "the path is right: the message of the TOML parser must have run; stderr: {:02x?}",
        out.stderr
    );
    assert!(
        contains_subslice(&out.stderr, b"unknown field `0x1b[31mevil`"),
        "stderr must have the field name with ESC in hex at its place; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t6", "stderr", &out.stderr);
    assert_stream_clean("t6", "stdout", &out.stdout);
}

/// The counterpart without an ESC: after a fresh `init`, `list` succeeds and only writes allowed
/// bytes (0x20 to 0x7E, 0x0A and [`BOX_H`]). So the check of the bytes does not find what the
/// program rightly writes.
#[test]
fn t7_clean_init_list_baseline_bytes_legitimate() {
    let dir = tempfile::tempdir().expect("tempdir");
    init_home(dir.path());
    let out = run_gateway_raw(dir.path(), &["list"], b"");
    assert_eq!(
        out.code, 0,
        "list in the good case must give exit 0; stderr: {:02x?}",
        out.stderr
    );
    assert_stream_clean("t7", "stdout", &out.stdout);
    assert_stream_clean("t7", "stderr", &out.stderr);
}
