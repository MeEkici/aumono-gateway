//! The start of the daemon in the test process after a real `boot_init`: RT1 without the door or
//! the output, report and stop by RT2, the locked keys, `gateway.lock` during RT1, and the accounts
//! that the start hands to the door.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod boot`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// If the thread of the door does not start, RT1 ends with exit 1, and nothing of the start is
/// left: neither the PID file nor the socket file, and the output of the daemon gets no line. RT1
/// runs in the test process after a real `boot_init`, and the start of the door comes in as a
/// function, since no thread fails to start in a real daemon.
///
/// ⛔ FIXTURE TRAP: the first assertion is that RT1 got to the start of the door, or the cell would
/// also be green if RT1 ended with exit 1 before.
#[test]
fn rt1_ends_with_exit_1_without_pid_or_socket_file_when_the_door_does_not_start() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);

    #[cfg(feature = "mock-connector")]
    let init = boot_init(abs(home), false, test_pass_reader, no_signal_handler);
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, no_signal_handler);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init of the door home passes");
    let reached = std::cell::Cell::new(false);
    let (output, stdout, stderr) = captured_output();
    let handle = std::sync::Arc::clone(&output);

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        |_, _, _| {
            reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
        move || Ok(output),
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        |_, _, _| {
            reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
        move || Ok(output),
    );
    let exit = rt1.err();
    assert!(reached.get(), "fixture: RT1 reaches the start of the door");
    assert_eq!(exit, Some(1), "the start ends with exit 1");
    assert!(
        !home.join(crate::cli_util::PID_FILE).exists(),
        "no pid file"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "no socket file"
    );
    handle.close(std::time::Duration::from_secs(5));
    assert_eq!(
        (captured_text(&stdout), captured_text(&stderr)),
        (String::new(), String::new()),
        "a start that ends in RT1 sends nothing to the output of the daemon: no ready line, no count"
    );
}

/// If the output of the daemon does not start, RT1 ends with exit 1 before the door starts, and
/// nothing of the start is left: neither the PID file nor the socket file.
///
/// ⛔ FIXTURE TRAP: the first assertion is that RT1 got to the start of the output, or the cell
/// would also be green if RT1 ended with exit 1 before.
#[test]
fn rt1_ends_with_exit_1_without_pid_or_socket_file_when_the_output_does_not_start() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);

    #[cfg(feature = "mock-connector")]
    let init = boot_init(abs(home), false, test_pass_reader, no_signal_handler);
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, no_signal_handler);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init of the door home passes");
    let output_reached = std::cell::Cell::new(false);
    let door_reached = std::cell::Cell::new(false);

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        |_, _, _| {
            door_reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
        || {
            output_reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        |_, _, _| {
            door_reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
        || {
            output_reached.set(true);
            Err(std::io::Error::other("fixture"))
        },
    );
    let exit = rt1.err();
    assert!(
        output_reached.get(),
        "fixture: RT1 reaches the start of the output"
    );
    assert!(
        !door_reached.get(),
        "the door does not start without the output"
    );
    assert_eq!(exit, Some(1), "the start ends with exit 1");
    assert!(
        !home.join(crate::cli_util::PID_FILE).exists(),
        "no pid file"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "no socket file"
    );
}

/// RT1 succeeds, and then RT2 runs, in the test process after a real `boot_init`. The report of the
/// start goes to the output of the daemon and names the first 16 characters of the hash of the
/// policy in force, then the chain writes its notes there, and RT2 closes it with "gateway
/// stopped". Every line is written when RT2 returns.
///
/// ⛔ Fixture: the flag for the shutdown is set BEFORE RT2, so the loop that accepts connections
/// ends without one; without that it would go on until the time limit. The note of the chain comes
/// from a size between the warnings at 80 % and at 90 %, so exactly one record causes exactly the
/// one for 80 %.
#[test]
fn rt1_and_rt2_write_report_notes_and_stop_through_the_daemon_output() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    #[cfg(feature = "mock-connector")]
    let init = boot_init(abs(home), false, test_pass_reader, no_signal_handler);
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, no_signal_handler);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init passes");
    let (output, stdout, stderr) = captured_output();
    let rt2_audit_path = audit_path.clone();

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        crate::door::DoorRun::start,
        move || Ok(output),
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        crate::door::DoorRun::start,
        move || Ok(output),
    );
    let Established {
        pid_file: _pid_file,
        bound,
        state,
        door,
        output,
    } = rt1.expect("fixture: RT1 succeeds");
    let seeded = crate::audit::AUDIT_NORMAL_CAP_BYTES / 100 * 85;
    {
        let mut chain = state.audit.lock().expect("fixture: chain lock");
        // After that the chain grows by this one record, which is smaller than 4096 bytes.
        chain.set_total_bytes_for_test(seeded);
        chain
            .append(&AuditEvent {
                event_kind: crate::audit::EventKind::ProxyRequestDeny,
                policy_hash: "fixture",
                subject_id: "test",
                action: "",
                decision: crate::audit::AuditDecision::Deny,
                reason_code: crate::audit::AuditReason::InvalidJson,
                detail: "",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: a record over the 80 % threshold");
    }
    shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let rt2_home = home.to_path_buf();
    let rt2 = std::thread::spawn(move || {
        boot_rt2_serve(
            &rt2_home,
            &rt2_audit_path,
            move |state, shutdown| crate::proxy::accept_loop(bound, state, shutdown),
            state,
            shutdown,
            door,
            output,
        )
    });
    let code = crate::test_support::finished_within(rt2, std::time::Duration::from_secs(60), "RT2");
    assert_eq!(code, 0, "RT2 ends cleanly");

    let out = captured_text(&stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some(format!("gateway v{VERSION} ready").as_str()),
        "{out}"
    );
    let policy_json = std::fs::read_to_string(home.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: the policy of the home");
    let hash = crate::policy::policy_hash(&policy_json).expect("fixture: the policy hashes");
    let hash_line = format!("  policy_hash:    {}", &hash[..16]);
    assert!(
        lines.contains(&hash_line.as_str()),
        "the startup report names the hash of the active policy: {out}"
    );
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    assert_line(
        &out,
        &format!("  listening:      unix:{}", socket.display()),
    );
    assert_eq!(
        lines.last().copied(),
        Some("gateway stopped"),
        "the stop is the last line: {out}"
    );
    let err = captured_text(&stderr);
    let cap = crate::audit::AUDIT_NORMAL_CAP_BYTES;
    let bytes: Option<u64> = err
        .strip_prefix("warning: audit file at 80% of normal cap (")
        .and_then(|rest| {
            rest.strip_suffix(&format!(" of {cap} bytes) — plan 'gateway audit rotate'\n"))
        })
        .and_then(|number| number.parse().ok());
    assert!(
        bytes.is_some_and(|bytes| bytes > seeded && bytes < seeded + 4096),
        "after RT1 the chain writes its notes to the output of the daemon: {err}"
    );
}

/// I-45 (b): the start locks exactly the bytes of its three keys in memory for as long as it runs:
/// the key of the secret store from I2 on, and from RT1 on the signing key of the kill switch and
/// the key of the chain, each at its final address. The list of the locks has the ranges, and
/// `/proc/self/smaps` shows the locked pages.
/// Fixture: nothing else in the test process is locked for good, so the list has only the locks of
/// the start.
#[test]
fn rt1_locks_the_bytes_of_its_three_keys() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    #[cfg(feature = "mock-connector")]
    let init = boot_init(abs(home), false, test_pass_reader, no_signal_handler);
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, no_signal_handler);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init passes");
    assert!(mlock_ok, "fixture: mlock is available");
    let store = (store_key.bytes().as_ptr().addr(), store_key.bytes().len());
    assert_eq!(
        crate::secret_store::lifetime_locks_for_test(),
        vec![store],
        "I2 locks the bytes of the store key"
    );
    assert!(
        crate::test_support::page_is_locked(store.0),
        "the page of the store key is locked"
    );
    let (output, _stdout, _stderr) = captured_output();

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        crate::door::DoorRun::start,
        move || Ok(output),
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        crate::door::DoorRun::start,
        move || Ok(output),
    );
    let Established { state, .. } = rt1.expect("fixture: RT1 succeeds");
    assert_eq!(
        state.store_key.bytes().as_ptr().addr(),
        store.0,
        "the store key keeps its address in the state"
    );
    let signing = state.admin.ks_signing.as_bytes();
    let signing = (signing.as_ptr().addr(), signing.len());
    let locks = crate::secret_store::lifetime_locks_for_test();
    assert_eq!(
        locks.get(..2),
        Some(&[store, signing][..]),
        "RT1 locks the bytes of the signing key at its address in the state"
    );
    assert!(
        crate::test_support::page_is_locked(signing.0),
        "the page of the signing key is locked"
    );
    assert_eq!(
        locks.len(),
        3,
        "RT1 also locks the bytes of the key of the chain: {locks:?}"
    );
    let chain = locks[2];
    let holders = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .key_holders_for_test();
    assert_eq!(
        holders,
        vec![chain; 3],
        "chain, store and rotation context share the locked bytes of the key"
    );
    assert!(
        crate::test_support::page_is_locked(chain.0),
        "the page of the key of the chain is locked"
    );
}

thread_local! {
    /// The home of the cell that looks at `gateway.lock` when the signal handlers are installed.
    static LOCK_PROBE_HOME: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// Whether `gateway.lock` was held in I11.
    static LOCK_HELD_AT_I11: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Installs no signal handler but looks whether `gateway.lock` of the home in [`LOCK_PROBE_HOME`]
/// is held.
fn probe_the_gateway_lock_at_i11(
    _: std::sync::Arc<crate::proxy::ShutdownFlag>,
) -> Result<(), std::io::Error> {
    let held = LOCK_PROBE_HOME.with(|home| {
        let home = home.borrow();
        let home = home.as_deref().expect("fixture: the cell names its home");
        matches!(
            crate::cli_provider::try_acquire_gateway_lock(home),
            Ok(None)
        )
    });
    LOCK_HELD_AT_I11.with(|cell| cell.set(Some(held)));
    Ok(())
}

/// The start holds `gateway.lock` while it loads, binds, writes the PID file and starts the door,
/// and it frees it when RT1 returns: it is held in I11, at the start of the output and at the start
/// of the door, and free after that.
/// Fixture: the cell looks from the process that holds the lock, which works since a flock counts
/// for each open file, so opening the file again finds it held.
#[test]
fn the_start_holds_the_gateway_lock_through_rt1_and_frees_it_before_serving() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);
    LOCK_PROBE_HOME.with(|probe| *probe.borrow_mut() = Some(home.to_path_buf()));

    #[cfg(feature = "mock-connector")]
    let init = boot_init(
        abs(home),
        false,
        test_pass_reader,
        probe_the_gateway_lock_at_i11,
    );
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, probe_the_gateway_lock_at_i11);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init of the door home passes");
    let held_at_output = std::cell::Cell::new(None);
    let held_at_door = std::cell::Cell::new(None);
    let probe = || {
        matches!(
            crate::cli_provider::try_acquire_gateway_lock(home),
            Ok(None)
        )
    };
    let (output, _, _) = captured_output();
    let rt2_audit_path = audit_path.clone();

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        |listener, state, accounts| {
            held_at_door.set(Some(probe()));
            crate::door::DoorRun::start(listener, state, accounts)
        },
        || {
            held_at_output.set(Some(probe()));
            Ok(output)
        },
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        |listener, state, accounts| {
            held_at_door.set(Some(probe()));
            crate::door::DoorRun::start(listener, state, accounts)
        },
        || {
            held_at_output.set(Some(probe()));
            Ok(output)
        },
    );
    let Established {
        pid_file: _pid_file,
        bound,
        state,
        door,
        output,
    } = rt1.expect("fixture: RT1 succeeds");
    let free_after = matches!(
        crate::cli_provider::try_acquire_gateway_lock(home),
        Ok(Some(_))
    );
    shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let rt2_home = home.to_path_buf();
    let rt2 = std::thread::spawn(move || {
        boot_rt2_serve(
            &rt2_home,
            &rt2_audit_path,
            move |state, shutdown| crate::proxy::accept_loop(bound, state, shutdown),
            state,
            shutdown,
            door,
            output,
        )
    });
    let code = crate::test_support::finished_within(rt2, std::time::Duration::from_secs(60), "RT2");
    assert_eq!(code, 0, "RT2 ends cleanly");

    assert_eq!(
        (
            LOCK_HELD_AT_I11.with(std::cell::Cell::get),
            held_at_output.get(),
            held_at_door.get(),
            free_after,
        ),
        (Some(true), Some(true), Some(true), true),
        "gateway.lock is held in I11, at the start of the output and of the door, and free once RT1 returns"
    );
}

/// Sets up the home `<dir>/home` with a door and anchors its policy with the real
/// command.
/// ⛔ FIXTURE TRAP: the home is one level down, so the directory of the hardened mode next to it
/// (`home.sock.d`) is in the temp directory too.
fn door_home(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let home = dir.path().join("home");
    std::fs::create_dir(&home).expect("fixture: the home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let door_port = free_door_port();
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(&home, &door_policy_json(9, true, Some(&check)), door_port);
    home
}

/// The rule about the account of the other side that RT1 hands to the start of the door in `home`;
/// after that the daemon ends as after a signal.
fn door_accounts_at_the_start(home: &std::path::Path) -> crate::door::DoorAccounts {
    #[cfg(feature = "mock-connector")]
    let init = boot_init(abs(home), false, test_pass_reader, no_signal_handler);
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(abs(home), test_pass_reader, no_signal_handler);
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = init.expect("fixture: the init of the door home passes");
    let handed = std::cell::Cell::new(None);
    let start_door = |listener, state, accounts| {
        handed.set(Some(accounts));
        crate::door::DoorRun::start(listener, state, accounts)
    };
    let (output, _, _) = captured_output();
    let rt2_audit_path = audit_path.clone();

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        false,
        start_door,
        move || Ok(output),
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        abs(home),
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        start_door,
        move || Ok(output),
    );
    let Established {
        pid_file: _pid_file,
        bound,
        state,
        door,
        output,
    } = rt1.expect("fixture: RT1 succeeds");
    shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let rt2_home = home.to_path_buf();
    let rt2 = std::thread::spawn(move || {
        boot_rt2_serve(
            &rt2_home,
            &rt2_audit_path,
            move |state, shutdown| crate::proxy::accept_loop(bound, state, shutdown),
            state,
            shutdown,
            door,
            output,
        )
    });
    let code = crate::test_support::finished_within(rt2, std::time::Duration::from_secs(60), "RT2");
    assert_eq!(code, 0, "fixture: RT2 ends cleanly");
    handed.get().expect("RT1 starts the door")
}

/// In the simple mode the start hands the door the rule "only the account of the gateway", with the
/// UID of this process.
#[test]
fn the_start_hands_the_door_of_the_simple_mode_only_the_account_of_the_gateway() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = door_home(&dir);
    assert_eq!(
        door_accounts_at_the_start(&home),
        crate::door::DoorAccounts::Only(crate::cli_util::process_uid())
    );
}

/// In the hardened mode, here with the primary group of the own account as `socket_group`, the
/// start hands the door the rule "any account".
#[test]
fn the_start_hands_the_door_of_the_hardened_mode_any_account() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = door_home(&dir);
    let path = home.join(CONFIG_FILE);
    let mut cfg = crate::config::load(&path).expect("fixture: config must load");
    cfg.socket_group = Some(crate::test_support::primary_group_name());
    let toml = crate::config::to_toml(&cfg);
    crate::persist::atomic_write(&path, toml.as_bytes()).expect("fixture: config must be written");
    let reloaded = crate::config::load(&path).expect("fixture: config must reload");
    assert_eq!(
        reloaded.socket_group, cfg.socket_group,
        "fixture: the config must carry the hardened mode"
    );
    assert_eq!(
        door_accounts_at_the_start(&home),
        crate::door::DoorAccounts::Any
    );
}
