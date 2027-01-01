// The root of the library of the gateway: all modules live here, and all are private to the crate.
// To the outside there is exactly ONE symbol, `run_process` (boot.rs), which hardens the process in
// a fixed order and then calls the command. Any other `pub` in a module cannot be reached without a
// re-export, and the compiler reports it as dead code if nothing here uses it. So no other crate
// can build an `Allow` (I-1), not even the program itself, which is a crate of its own.
//
// The print macros of the standard library panic on every write error on stdout and stderr but
// EBADF, so also when the reader is gone or the disk is full. The program therefore writes only
// through `report.rs`; test code may use them. `clippy.toml` also forbids `std::io::stdout` and
// `std::io::stderr` outside `report.rs`.
#![cfg_attr(
    not(test),
    deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)
)]
// `clippy.toml` forbids the macros of the direct way (`report::diag`, `out`, `prompt`). They are
// allowed here for the whole crate and forbidden again in the modules of the running daemon
// (`proxy` with its children, `door`), where only the output of the daemon writes.
#![expect(
    clippy::disallowed_macros,
    reason = "the macros of the direct way are allowed in the whole crate; the modules of the daemon forbid them"
)]
// The program has no shortcut into a panic: outside test code every `unwrap`, `unwrap_err`,
// `panic!`, `todo!`, `unimplemented!` and `unreachable!` makes clippy fail. Without the feature
// `mock-connector`, so in the build that ships, that holds even under an `#[allow]`. With it only
// the trigger of the mock mode `panic` carries a marker (`connector_mock.rs::simulated_outcome`).
#![cfg_attr(
    all(not(test), not(feature = "mock-connector")),
    forbid(
        clippy::unwrap_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable
    )
)]
#![cfg_attr(
    all(not(test), feature = "mock-connector"),
    deny(
        clippy::unwrap_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable
    )
)]
// `expect` and `expect_err` make clippy fail too, except at a place with the marker
// `#[expect(clippy::expect_used, reason = …)]`, whose reason says why the error does not occur.
// Clippy does not report `unwrap` and `expect` in `const` expressions (the build evaluates them),
// `unwrap` passed as a value (`.map(Option::unwrap)`), and the `unwrap` with which
// `serde_json::json!` embeds each value.
// Other sources of a panic are not covered here (`assert!`, an index, an overflow); the index and
// the arithmetic have a lint of their own below.
#![cfg_attr(not(test), deny(clippy::expect_used))]
// `unsafe` in our own source makes the build fail (the rustc lint `unsafe_code`), except at a place
// with the marker `#[expect(unsafe_code, reason = …)]`, whose reason says why std has no way. Test
// code is exempt, and the lint does not report `unsafe` that comes out of a macro of another crate.
// The modules that need no `unsafe` carry `forbid` at their `mod` line: there a marker or an
// `#[allow]` fails too.
#![cfg_attr(not(test), deny(unsafe_code))]
// Every `unsafe` block in our own source has a `// SAFETY:` comment that clippy finds, above the
// block or the statement. A marker over several lines in between hides it; then it stands below the
// marker. Test code is exempt, and no other place is.
#![cfg_attr(not(test), forbid(clippy::undocumented_unsafe_blocks))]
// Every index, every slice and every calculation that can panic makes clippy fail
// (`indexing_slicing`, `arithmetic_side_effects`, `string_slice`), except at a place with the
// marker `#[expect(<lint>, reason = …)]`, whose reason names the check or the contract that rules
// the panic out. Test code is exempt. The lints do not report methods of std that can panic
// themselves (such as `Vec::drain` and `Iterator::sum`); there a comment gives the reason.
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]
// The program has no `#[allow]`: an outer `#[allow]`, and any `allow` or marker without a reason,
// makes clippy fail, even under an `allow` or `expect` for that. The only exception to a lint is
// the marker `#[expect(<lint>, reason = …)]`, which clippy checks: one that is not fulfilled fails
// under `-D warnings`. Test code is exempt. No tool reports an inner `#![allow(…, reason = …)]`.
#![cfg_attr(
    not(test),
    forbid(clippy::allow_attributes, clippy::allow_attributes_without_reason)
)]

// The gateway runs on Linux only.
//
// ⛔ WHOEVER LIFTS THIS MUST FIRST CHECK EVERY `#[cfg(unix)]` OF THE PROGRAM, one by one. Linux is
// always `unix`, so with this `compile_error!` none of them drops out. Without it several would, IN
// SILENCE and without an error of the compiler, and they carry protection, among them:
//   - `cli_util_bounded_read.rs::open_bounded` and `audit_rotation.rs::open_audit_file`:
//     O_NOFOLLOW | O_NONBLOCK (I-33, I-34)
//   - `persist.rs::create_tmp`: mode 0600; `persist.rs::fsync_dir`: the sync of a directory
//
// That would fail OPEN: the code still compiles, and the protection is gone. A protection must
// never depend on a `cfg`; here it may, ONLY as long as this line stands.
//
// The line stands in the library, since these places are in it; the program depends on the library
// and fails with it.
#[cfg(not(target_os = "linux"))]
compile_error!("the gateway builds for Linux only");

// Only 64-bit targets are supported (`PORTABILITY_AUDIT` §2.3). Lengths from the network and from
// the policy come as `u64` and are used as `usize` (`http_client.rs::content_length_value`,
// `http_client.rs::read_chunk_size`, `connector_ai.rs`). With a smaller pointer the conversion
// would cut them off in silence; on every target that builds it loses nothing.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("the gateway builds for 64-bit targets only");

// The crypto crates compute the same way on every CPU, the one the cells check. Without these
// switches they would choose it by the CPU when the program runs, and on another CPU code would run
// that no cell has executed. `.cargo/config.toml` sets them. `RUSTFLAGS`, a `rustflags` of the user
// for the target or a build from outside the project replaces them there in silence, so the build
// fails here. Whether they still have an effect in the crates is checked by
// `release_tests.rs::the_program_carries_no_cpu_specific_crypto`.
#[cfg(not(all(
    aes_backend = "soft",
    polyval_backend = "soft",
    sha2_backend = "soft",
    curve25519_dalek_backend = "serial"
)))]
compile_error!(
    "the crypto crates must compute alike on every CPU: build inside the project without \
     RUSTFLAGS, or add the flags of .cargo/config.toml to it"
);

// THE MODULES, by task. A module in several files names its child modules at its head:
// `audit_*.rs`, `proxy_*.rs`, `secret_store_*.rs`, and `cli_*.rs`, where most files belong to `cli`
// or `cli_provider`. A file `*_tests.rs` has the cells of the module whose name it begins with.
// `tests/module_map.rs` checks that every module has exactly one entry here.
//
// The entry and the commands:
// - `boot`: the only door into the library; hardens the process, then calls the command.
// - `cli`: the command line, its grammar and dispatch, the start of the daemon, and the commands
//   `status`, `policy` and `audit`.
// - `cli_home`: restricts a home, its root file and its archives' folder to the own account.
// - `cli_init`: sets up a home, changes its passphrase and its recovery key, deletes it.
// - `cli_kill_switch`: the commands of the kill switch and the recovery of an interrupted one.
// - `cli_provider`: the commands about providers, `stop` and `reload`; the commands of the door;
//   the settings of the policy file; the writing core that they share with the daemon.
// - `cli_secret`: the commands of the secret store.
// - `cli_util`: what commands and daemon share: the files in the home and their checks, PID file
//   and socket.
// - `abort`: the reason of an abort and its note in the home.
//
// The running daemon:
// - `listener`: binds the Unix socket and the port of the door; reads the account of the peer.
// - `proxy`: the connections at the socket: accepting, routes, sessions, tunnel, booking, reload,
//   signals.
// - `door`: the entry for finished tools that speak to an HTTP proxy.
// - `caller`: who is at the other end of a connection, for the audit log alone.
// - `wire`: reads and writes HTTP/1.1 for both, with fixed limits.
// - `proxy_schema`: the requests of `POST /action/execute` and the answers, as JSON.
// - `report`: the only place that writes to stdout and stderr.
//
// What is allowed:
// - `config`: `config.toml`, which providers there are and how to reach them.
// - `policy_schema`: `policy.json` as a checked type.
// - `policy`: the hash of the policy file.
// - `decision`: decides about every request and books it.
// - `rate_limiter`: the limits of calls, payload and runtime.
// - `kill_switch`: its signed state and the switch in the daemon.
//
// The way out:
// - `egress`: resolves and checks the address, checks the certificate, sends the request.
// - `http_client`: the HTTP client over TLS.
// - `connector_ai`: a request to an AI provider with its key from the secret store.
// - `connector_mock`: a provider for tests, only with the feature `mock-connector`.
//
// The proof and the secrets:
// - `audit`: the audit chain, its store, its rotation and its anchors.
// - `key_root`: the root file and the keys that come from its master key.
// - `passphrase`: the check of a new passphrase.
// - `secret`: a secret value in memory.
// - `secret_json`: secrets in JSON without a copy that is not zeroed.
// - `secret_store`: the encrypted file with the secrets.
//
// For all of them:
// - `object_form`: reads a struct of an input only from its object form.
// - `persist`: writes, renames and removes files so that a crash leaves the old or the new content.
// - `sanitize`: filters text for a terminal, a log or the audit chain.
// - `release`: hashes and hex.
// - `test_support`: helpers of the cells, only in a test build.
//
// THE IDENTIFIERS in the comments, and the document that explains them. The documents are internal
// and not published with the source.
// - I with a hyphen (I-5, I-45 (c)): an invariant, `INVARIANTS`; its code and its cells are in
//   `TRACE_MATRIX`.
// - I without a hyphen (I1 to I11), RT1 and RT2: the phases of the start and the run of the daemon
//   (`cli_boot.rs`, `cli_boot_run.rs`; I-53).
// - E7 at the audit chain: its tail anchor, `AUDIT_HMAC_SPEC` §7. E and EA with a number in
//   `egress`: the paths of `EGRESS_PATH_MATRIX`. D and A with a number in the cells of `decision`:
//   the paths of `DECIDE_PATH_MATRIX`.
// - KB with a number: a known deviation, `SPEC_DEVIATIONS`.
// - T, F, A and B with a number next to `THREAT_MODEL`: the threats there.
// - §V: `MATRIX_RULES`. §0.M, §0.P and §0.Q: `PLAN_SPEC`.
// - Any other § has its document in the same comment. Without one it is `POLICY_SPEC` in
//   `policy_schema` and `SECRET_STORE_SPEC` in `secret_store`.
// - § with an invariant, a colon and a name, on a line of its own: a mark for the documents.
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod abort;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod audit;
pub(crate) mod boot;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod caller;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod cli;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod cli_home;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod cli_init;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod cli_kill_switch;
pub(crate) mod cli_provider;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod cli_secret;
pub(crate) mod cli_util;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod config;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod connector_ai;
#[cfg(feature = "mock-connector")]
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod connector_mock;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod decision;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod door;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod egress;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod http_client;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod key_root;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod kill_switch;
pub(crate) mod listener;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod object_form;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod passphrase;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod persist;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod policy;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod policy_schema;
pub(crate) mod proxy;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod proxy_schema;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod rate_limiter;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod release;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod report;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod sanitize;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod secret;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod secret_json;
pub(crate) mod secret_store;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg_attr(not(test), forbid(unsafe_code))]
pub(crate) mod wire;

// In test builds the leak probe watches the memory for the cells that ask for it, such as whether a
// block still contains a secret when it is freed (`test_support::LeakProbe`). Every block comes
// from `System`.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: test_support::LeakProbe = test_support::LeakProbe;

pub use boot::run_process;
