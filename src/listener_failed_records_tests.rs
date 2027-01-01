//! A bind whose record cannot be booked, at each of its records, and a chgrp or chmod of the socket
//! that fails.
//! Included via `#[path]` in `listener_tests.rs` (`mod failed_records`). ⛔ PATH TRAP: `super::` is
//! `listener::tests` here, NOT `listener`.

use super::*;
use std::net::TcpListener;

// -- A record of a bind that cannot be booked --
//
// A probe and the real run use the same store. The probe, 64 KiB below the normal limit, sets off
// both warnings and gives the sizes of the records. Then exactly the room is left for the records
// the real run may still book, and the next one fails with `RuntimeCapReached`.
//
// ⛔ Fixture trap: the real run MUST write the same records as the probe (the same path or port, a
// `seq` of one digit). Otherwise the room is wrong: the cell fails at its records, or it no longer
// notices a bind that goes on in spite of the error.

/// The kinds of an allowed bind where the warnings are due: the decision, both warnings, INTENT and
/// RESULT.
const ALLOWED_WITH_WARNINGS: [&str; 5] = [
    "POLICY_ALLOW",
    "AUDIT_CAP_WARN",
    "AUDIT_CAP_WARN",
    "BIND_INTENT",
    "BIND_RESULT",
];

/// The bytes of a record in the file: its line of JSON with the line end, which is what the store
/// counts (`audit_save.rs::record_jsonl_bytes`).
fn record_bytes(record: &crate::audit::AuditRecord) -> u64 {
    let line = serde_json::to_string(record).expect("test: a record serializes");
    line.len() as u64 + 1
}

/// Sets the byte counter so that exactly `room` bytes are left up to the normal limit.
fn leave_room(audit: &mut AuditStore, room: u64) {
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES - room);
}

/// If the decision cannot be booked, the bind ends with the error of the store and binds nothing.
///
/// ⛔ Fixture trap: there is room for a BIND_RESULT but not for the decision, which the cell checks.
/// If the bind went on in spite of the error, it would succeed with its RESULT, and the cell would
/// fail.
#[test]
fn door_bind_fails_with_the_audit_error_when_its_decision_cannot_be_booked() {
    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    let probe = door_bind("u_admin", port, &ctx, &mut audit).expect("fixture: the probe binds");
    drop(probe);
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let result = record_bytes(&audit.records()[4]);
    assert!(
        result < decision,
        "fixture: a BIND_RESULT fits where the decision does not"
    );

    leave_room(&mut audit, result);
    let err =
        door_bind("u_admin", port, &ctx, &mut audit).expect_err("the decision cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "nothing is booked"
    );
}

/// If the denial cannot be booked, the bind ends with the error of the store and not with `Denied`:
/// the decision is in the chain, its BIND_DENY is not.
#[test]
fn door_bind_fails_with_the_audit_error_when_its_denial_cannot_be_booked() {
    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    door_bind("u_admin", port, &ctx, &mut audit).expect_err("fixture: the probe is denied");
    assert_eq!(
        trail_kinds(&audit),
        [
            "POLICY_DENY",
            "AUDIT_CAP_WARN",
            "AUDIT_CAP_WARN",
            "BIND_DENY"
        ],
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);

    leave_room(&mut audit, decision);
    let err =
        door_bind("u_admin", port, &ctx, &mut audit).expect_err("the BIND_DENY cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[4..],
        ["POLICY_DENY"],
        "the decision is booked, its BIND_DENY is not"
    );
}

/// If the BIND_INTENT cannot be booked, the bind of the socket ends with the error of the store
/// before there is a socket: the decision is in the chain, the INTENT is not.
///
/// ⛔ Fixture trap: behind the decision there is room for a BIND_RESULT but not for the INTENT,
/// which the cell checks. If the bind went on in spite of the error, it would succeed with its
/// RESULT, and the cell would fail.
#[test]
fn gateway_bind_fails_with_the_audit_error_when_its_intent_cannot_be_booked() {
    let dir = tmpdir_0700();
    let addr = socket(&dir.path().join("s.sock"));
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    let probe = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect("fixture: the probe binds");
    drop(probe);
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let intent = record_bytes(&audit.records()[3]);
    let result = record_bytes(&audit.records()[4]);
    assert!(
        result < intent,
        "fixture: a BIND_RESULT fits where the BIND_INTENT does not"
    );

    leave_room(&mut audit, decision + result);
    let err = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect_err("the BIND_INTENT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[5..],
        ["POLICY_ALLOW"],
        "the decision is booked, its BIND_INTENT is not"
    );
}

/// If the BIND_RESULT of a port that is taken cannot be booked, the bind ends with the error of the
/// store and not with `PortInUse`: the decision and the INTENT are in the chain, the RESULT is not.
#[test]
fn door_bind_fails_with_the_audit_error_when_its_bind_error_cannot_be_booked() {
    let holder = TcpListener::bind("127.0.0.1:0").expect("fixture: a listener holds the port");
    let held = holder
        .local_addr()
        .expect("fixture: the holder's address")
        .port();
    let port = NonZeroU16::new(held).expect("fixture: the kernel never assigns port 0");
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    match door_bind("u_admin", port, &ctx, &mut audit) {
        Err(ListenerError::PortInUse(_)) => {}
        other => panic!("fixture: the probe meets the busy port, got {other:?}"),
    }
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let intent = record_bytes(&audit.records()[3]);

    leave_room(&mut audit, decision + intent);
    let err =
        door_bind("u_admin", port, &ctx, &mut audit).expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[5..],
        ["POLICY_ALLOW", "BIND_INTENT"],
        "decision and BIND_INTENT are booked, the BIND_RESULT is not"
    );
}

/// If the BIND_RESULT of a bound door cannot be booked, the bind ends with the error of the store,
/// and the port is free again.
#[test]
fn door_bind_fails_and_frees_its_port_when_its_success_cannot_be_booked() {
    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    let probe = door_bind("u_admin", port, &ctx, &mut audit).expect("fixture: the probe binds");
    drop(probe);
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let intent = record_bytes(&audit.records()[3]);

    leave_room(&mut audit, decision + intent);
    let err =
        door_bind("u_admin", port, &ctx, &mut audit).expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[5..],
        ["POLICY_ALLOW", "BIND_INTENT"],
        "decision and BIND_INTENT are booked, the BIND_RESULT is not"
    );
    TcpListener::bind(("127.0.0.1", port.get()))
        .expect("a door without its BIND_RESULT leaves its port free");
}

/// If the BIND_RESULT of a bound socket cannot be booked, the bind ends with the error of the
/// store, and the socket file is gone.
#[test]
fn gateway_bind_fails_and_removes_its_socket_when_its_success_cannot_be_booked() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("s.sock");
    let addr = socket(&sock);
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    let probe = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect("fixture: the probe binds");
    drop(probe);
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let intent = record_bytes(&audit.records()[3]);

    leave_room(&mut audit, decision + intent);
    let err = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[5..],
        ["POLICY_ALLOW", "BIND_INTENT"],
        "decision and BIND_INTENT are booked, the BIND_RESULT is not"
    );
    assert_no_entry(&sock, "a socket without its BIND_RESULT leaves no file");
}

/// The kinds of a refusal before the decision where the warnings are due: the BIND_DENY and both
/// warnings.
const DENIED_WITH_WARNINGS: [&str; 3] = ["BIND_DENY", "AUDIT_CAP_WARN", "AUDIT_CAP_WARN"];

/// If the refusal of an open socket directory cannot be booked, the bind ends with the error of the
/// store and not with `PermissionDenied`, and nothing is booked.
#[test]
fn gateway_bind_fails_with_the_audit_error_when_its_permissions_denial_cannot_be_booked() {
    let dir = crate::test_support::tempdir().expect("tmpdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))
        .expect("fixture: open the socket directory");
    let addr = socket(&dir.path().join("s.sock"));
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    let probe = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect_err("fixture: the probe is refused");
    assert!(
        matches!(probe, ListenerError::PermissionDenied(_)),
        "fixture: the probe fails the permissions, got {probe:?}"
    );
    assert_eq!(
        trail_kinds(&audit),
        DENIED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let denial = record_bytes(&audit.records()[0]);

    leave_room(&mut audit, denial - 1);
    let err = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect_err("the BIND_DENY cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit),
        DENIED_WITH_WARNINGS,
        "nothing is booked"
    );
}

/// If the BIND_RESULT of a failed bind cannot be booked, the bind ends with the error of the store
/// and not with `IoError`: the decision and the INTENT are in the chain, the RESULT is not.
#[test]
fn gateway_bind_fails_with_the_audit_error_when_its_bind_error_cannot_be_booked() {
    let dir = tmpdir_0700();
    let addr = socket(&dir.path().join(format!("{}.sock", "s".repeat(120))));
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    leave_room(&mut audit, 64 * 1024);
    match gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit) {
        Err(ListenerError::IoError(_)) => {}
        other => panic!("fixture: the probe meets the path beyond sun_path, got {other:?}"),
    }
    assert_eq!(
        trail_kinds(&audit),
        ALLOWED_WITH_WARNINGS,
        "fixture: the probe trail"
    );
    let decision = record_bytes(&audit.records()[0]);
    let intent = record_bytes(&audit.records()[3]);

    leave_room(&mut audit, decision + intent);
    let err = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit)
        .expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert_eq!(
        trail_kinds(&audit)[5..],
        ["POLICY_ALLOW", "BIND_INTENT"],
        "decision and BIND_INTENT are booked, the BIND_RESULT is not"
    );
}

// -- The steps of `bind_unix` that set the access --

/// A chgrp that fails with EPERM.
fn chgrp_eperm(_: &Path, _: u32) -> std::io::Result<()> {
    Err(std::io::Error::from_raw_os_error(libc::EPERM))
}

/// A chmod that fails with EROFS.
fn chmod_erofs(_: &Path, _: u32) -> std::io::Result<()> {
    Err(std::io::Error::from_raw_os_error(libc::EROFS))
}

/// If the chgrp of the bound socket fails, the bind books BIND_RESULT `io_error` with the reason
/// and ends with `IoError`, and the socket file is gone.
#[test]
fn bind_unix_books_a_failed_chgrp_and_removes_the_socket() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("s.sock");
    let mut audit = AuditStore::new();
    let reason = std::io::Error::from_raw_os_error(libc::EPERM);

    let err = bind_unix(
        &sock,
        SocketHardening::Hardened { gid: 0 },
        chgrp_eperm,
        set_socket_permissions,
        &mut audit,
        "ph",
    )
    .expect_err("the chgrp fails");
    assert_eq!(
        err,
        ListenerError::IoError(format!("chgrp failed: {reason}"))
    );
    let result = format!("status:io_error;type:unix;chgrp_failed:{reason}");
    assert_eq!(
        bind_trail(&audit),
        vec![[
            "BIND_RESULT",
            "ph",
            "",
            "gateway.bind",
            "",
            "",
            result.as_str(),
            "",
        ]]
    );
    assert_no_entry(&sock, "a socket whose chgrp failed leaves no file");
}

/// If the chmod of the bound socket fails, the bind books BIND_RESULT `io_error` with the reason
/// and ends with `IoError`, and the socket file is gone.
#[test]
fn bind_unix_books_a_failed_chmod_and_removes_the_socket() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("s.sock");
    let mut audit = AuditStore::new();
    let reason = std::io::Error::from_raw_os_error(libc::EROFS);

    let err = bind_unix(
        &sock,
        SocketHardening::Simple,
        chown_gid,
        chmod_erofs,
        &mut audit,
        "ph",
    )
    .expect_err("the chmod fails");
    assert_eq!(
        err,
        ListenerError::IoError(format!("chmod 0o600 failed: {reason}"))
    );
    let result = format!("status:io_error;type:unix;chmod_failed:{reason}");
    assert_eq!(
        bind_trail(&audit),
        vec![[
            "BIND_RESULT",
            "ph",
            "",
            "gateway.bind",
            "",
            "",
            result.as_str(),
            "",
        ]]
    );
    assert_no_entry(&sock, "a socket whose chmod failed leaves no file");
}

/// If the BIND_RESULT of a failed chgrp cannot be booked, the bind ends with the error of the store
/// and not with `IoError`, and the socket file is gone.
#[test]
fn bind_unix_fails_with_the_audit_error_when_its_chgrp_error_cannot_be_booked() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("s.sock");
    let mut audit = AuditStore::new();
    leave_room(&mut audit, 0);

    let err = bind_unix(
        &sock,
        SocketHardening::Hardened { gid: 0 },
        chgrp_eperm,
        set_socket_permissions,
        &mut audit,
        "ph",
    )
    .expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert!(audit.records().is_empty(), "nothing is booked");
    assert_no_entry(&sock, "a socket without its BIND_RESULT leaves no file");
}

/// If the BIND_RESULT of a failed chmod cannot be booked, the bind ends with the error of the store
/// and not with `IoError`, and the socket file is gone.
#[test]
fn bind_unix_fails_with_the_audit_error_when_its_chmod_error_cannot_be_booked() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("s.sock");
    let mut audit = AuditStore::new();
    leave_room(&mut audit, 0);

    let err = bind_unix(
        &sock,
        SocketHardening::Simple,
        chown_gid,
        chmod_erofs,
        &mut audit,
        "ph",
    )
    .expect_err("the BIND_RESULT cannot be booked");
    assert_eq!(err, CAP_REACHED);
    assert!(audit.records().is_empty(), "nothing is booked");
    assert_no_entry(&sock, "a socket without its BIND_RESULT leaves no file");
}
