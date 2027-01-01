//! `GET /admin/audit/archives` as module tests: the list of the archives with their numbers, size
//! and state, without a session and without creating a folder. Included via `#[path]` in
//! `proxy_admin_ops_tests.rs` (`mod archives`). ⛔ PATH TRAP: `super::` is `proxy::tests::admin`
//! here, NOT `proxy`.

use super::*;

// -- The list of the archives --
//
// The expected values come from the files themselves: the content through
// `AuditStore::load_from_file` with the key, the size from the metadata, the time and the first
// number from the name.

/// The time and the first number from the name `audit-<time>-<number>.json`.
fn archive_name_parts(name: &str) -> (&str, u64) {
    let stem = name
        .strip_prefix("audit-")
        .and_then(|s| s.strip_suffix(".json"))
        .expect("fixture: form of the archive name");
    let (timestamp, first) = stem
        .rsplit_once('-')
        .expect("fixture: time and number in the name");
    (
        timestamp,
        first.parse().expect("fixture: number in the name"),
    )
}

/// The entry of an archive that verifies, made without the route.
fn listed_archive(path: &std::path::Path, key: &[u8; 32]) -> serde_json::Value {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("fixture: archive name");
    let (timestamp, first) = archive_name_parts(name);
    let store =
        AuditStore::load_from_file(path, Some(key)).expect("fixture: archive loads with key");
    let records = store.records();
    if let Some(head) = records.first() {
        assert_eq!(
            head.seq, first,
            "fixture: the name carries the first number"
        );
    }
    serde_json::json!({
        "name": name,
        "timestamp": timestamp,
        "first_seq": first,
        "last_seq": records.last().map(|r| r.seq),
        "records": records.len(),
        "size_bytes": std::fs::metadata(path).expect("fixture: metadata").len(),
        "state": "valid",
    })
}

/// Two rotations through the route; returns the key of the chain.
fn two_rotations(state: &Arc<ProxyState>) -> [u8; 32] {
    let key = s2_seed_signed_chain(state);
    let bearer = set_lease(state, [0x42u8; 32]);
    for round in 0..2 {
        let resp = admin_post(state, "/admin/audit/rotate", &[("Authorization", &bearer)]);
        assert_eq!(
            resp.status,
            200,
            "fixture: rotation {round}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
    key
}

/// `GET /admin/audit/archives` names, without a session, every archive in the fixed folder: the
/// time and the first number from its name, the last number and the number of records from its
/// content, and the size of the file, sorted by the first number. The route books nothing.
#[test]
fn admin_audit_archives_lists_each_archive_with_its_numbers_and_size() {
    let state = Arc::new(admin_proxy_state());
    let key = two_rotations(&state);
    let archives = s2_archives(&s2_archive_dir(&state));
    assert_eq!(archives.len(), 2, "fixture: two archives: {archives:?}");
    let mut expected: Vec<serde_json::Value> = archives
        .iter()
        .map(|path| listed_archive(path, &key))
        .collect();
    expected.sort_by_key(|entry| entry["first_seq"].as_u64());
    let before = state.audit.lock().unwrap().len();

    let resp = admin_get(&state, "/admin/audit/archives");

    assert_eq!(
        admin_ok_body(&resp, "archives"),
        serde_json::json!({ "archives": expected })
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}

/// An archive that does not verify with the key is in the list with the `state` `invalid` and the
/// reason, without values from its content. The other one is next to it, unchanged, and the answer
/// is 200.
///
/// Fixture trap: an archive has the mode 0400. The cell makes it writable to change a digit and
/// then sets 0400 again.
#[test]
fn admin_audit_archives_names_an_archive_that_does_not_verify() {
    let state = Arc::new(admin_proxy_state());
    let key = two_rotations(&state);
    let mut archives = s2_archives(&s2_archive_dir(&state));
    archives.sort_by_key(|path| {
        archive_name_parts(
            path.file_name()
                .and_then(|n| n.to_str())
                .expect("fixture: archive name"),
        )
        .1
    });
    assert_eq!(archives.len(), 2, "fixture: two archives: {archives:?}");
    let intact = listed_archive(&archives[1], &key);
    let name = archives[0]
        .file_name()
        .and_then(|n| n.to_str())
        .expect("fixture: archive name")
        .to_string();
    let (timestamp, first) = archive_name_parts(&name);
    let timestamp = timestamp.to_string();
    let mode =
        |bits: u32| <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(bits);
    std::fs::set_permissions(&archives[0], mode(0o600)).expect("fixture: archive writable");
    crate::cli::test_helpers::flip_record_hmac_hex_digit(&archives[0], 1);
    std::fs::set_permissions(&archives[0], mode(0o400)).expect("fixture: archive read-only again");
    let size = std::fs::metadata(&archives[0])
        .expect("fixture: metadata")
        .len();

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");

    let listed = body["archives"].as_array().expect("archives");
    assert_eq!(listed.len(), 2, "{body}");
    let detail = format!(
        "audit file corrupted (chain verification failed): HMAC mismatch at seq {} - all earlier \
         records verified with this key: TAMPERING",
        first + 1
    );
    assert_eq!(
        listed[0],
        serde_json::json!({
            "name": name,
            "timestamp": timestamp,
            "first_seq": first,
            "size_bytes": size,
            "state": "invalid",
            "detail": detail,
        })
    );
    assert_eq!(listed[1], intact);
}

/// An empty archive, from a rotation of an empty chain, has 0 records and no last number.
#[test]
fn admin_audit_archives_lists_an_empty_archive_without_a_last_number() {
    let state = Arc::new(admin_proxy_state());
    let _key = s2_seed_signed_chain(&state);
    let dir = s2_archive_dir(&state);
    std::fs::create_dir(&dir).expect("fixture: archive dir");
    let name = "audit-20261108T000000Z-7.json";
    std::fs::write(dir.join(name), b"").expect("fixture: empty archive");

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");

    assert_eq!(
        body,
        serde_json::json!({ "archives": [{
            "name": name,
            "timestamp": "20261108T000000Z",
            "first_seq": 7,
            "last_seq": null,
            "records": 0,
            "size_bytes": 0,
            "state": "valid",
        }] })
    );
}

/// The list is sorted by the first number as a number, and for the same number by the name: `-9`
/// before `-10`, and two with `-10` by the time in their names.
#[test]
fn admin_audit_archives_orders_by_the_first_number_before_the_name() {
    let state = Arc::new(admin_proxy_state());
    let _key = s2_seed_signed_chain(&state);
    let dir = s2_archive_dir(&state);
    std::fs::create_dir(&dir).expect("fixture: archive dir");
    let names = [
        "audit-20261108T000000Z-10.json",
        "audit-20261107T000000Z-10.json",
        "audit-20261108T000000Z-9.json",
    ];
    for name in names {
        std::fs::write(dir.join(name), b"").expect("fixture: empty archive");
    }

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");

    let listed: Vec<&str> = body["archives"]
        .as_array()
        .expect("archives")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(listed, [names[2], names[1], names[0]], "{body}");
}

/// Without the folder of the archives the list is empty, and the route does not create one. A file
/// whose name has another form does not count.
#[test]
fn admin_audit_archives_is_empty_without_archives_and_creates_nothing() {
    let state = Arc::new(admin_proxy_state());
    let _key = s2_seed_signed_chain(&state);
    let dir = s2_archive_dir(&state);
    assert!(!dir.exists(), "fixture: no archive dir");

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");
    assert_eq!(body, serde_json::json!({ "archives": [] }));
    assert!(!dir.exists(), "the route creates no directory");

    std::fs::create_dir(&dir).expect("fixture: archive dir");
    std::fs::write(dir.join("notes.txt"), b"x").expect("fixture: foreign file");
    std::fs::write(dir.join("audit-20261108T000000Z-07.json"), b"")
        .expect("fixture: a number with a leading zero");
    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");
    assert_eq!(body, serde_json::json!({ "archives": [] }));
}

/// If the folder of the archives cannot be read, that is a state (200, `state` `unreadable`, with
/// the reason) and no failure.
#[test]
fn admin_audit_archives_reports_an_unreadable_archive_dir_as_its_state() {
    let state = Arc::new(admin_proxy_state());
    let _key = s2_seed_signed_chain(&state);
    std::fs::write(s2_archive_dir(&state), b"not a directory")
        .expect("fixture: archive path as a file");

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/archives"), "archives");

    let detail = format!(
        "I/O error: read archive dir: {} (path: {})",
        std::io::Error::from_raw_os_error(libc::ENOTDIR),
        s2_archive_dir(&state).display()
    );
    assert_eq!(
        body,
        serde_json::json!({ "state": "unreadable", "detail": detail })
    );
}

/// The list answers while another command holds the lock of the audit.
///
/// Fixture trap: after the answer the handler saves the chain and waits for the lock; so the cell
/// reads first and then releases it.
#[test]
fn admin_audit_archives_answers_while_another_command_holds_the_audit_lock() {
    let state = Arc::new(admin_proxy_state());
    let _key = two_rotations(&state);
    let Ok(held) = crate::audit::AuditLock::try_acquire(&state.audit_path) else {
        panic!("fixture: the cell holds the audit lock");
    };
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client)
        .write_all(&crate::test_support::http_request(
            "GET",
            "/admin/audit/archives",
            &[],
            b"",
        ))
        .expect("fixture: the request is written");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("fixture: the request ends");

    let handler = {
        let state = Arc::clone(&state);
        std::thread::spawn(move || handle_connection(server, state, &room()))
    };
    let resp = crate::test_support::http_read_response(&mut &client)
        .expect("the list answers while the lock is held");
    drop(held);
    crate::test_support::finished_within(handler, Duration::from_secs(20), "the handler");

    let body = admin_ok_body(&resp, "archives");
    let listed = body["archives"].as_array().expect("archives");
    assert_eq!(listed.len(), 2, "{body}");
}

// -- While a check runs --

/// Appends a line that is cut off to the oldest archive: it still verifies, and the check reports
/// the line while it reads the archive.
///
/// Fixture trap: an archive has the mode 0400; it is made writable for this.
fn tear_the_oldest_archive(state: &ProxyState) {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut archives = s2_archives(&s2_archive_dir(state));
    archives.sort_by_key(|path| {
        archive_name_parts(
            path.file_name()
                .and_then(|name| name.to_str())
                .expect("fixture: archive name"),
        )
        .1
    });
    let oldest = archives.first().expect("fixture: an archive");
    let mode = std::fs::Permissions::from_mode;
    std::fs::set_permissions(oldest, mode(0o600)).expect("fixture: archive writable");
    std::fs::OpenOptions::new()
        .append(true)
        .open(oldest)
        .and_then(|mut file| file.write_all(b"{\"torn"))
        .expect("fixture: the torn line");
    std::fs::set_permissions(oldest, mode(0o400)).expect("fixture: archive read-only again");
}

/// The answer to `request`, which checks the archives, and the result of `meanwhile`, which runs
/// once while the gateway reads the oldest one.
///
/// Fixture trap: this archive has a line that is cut off ([`tear_the_oldest_archive`]). The message
/// about it reaches the collector of the chain in the thread of the check, so in the middle of the
/// reading.
fn in_the_middle_of_a_check<T: Send + 'static>(
    state: &Arc<ProxyState>,
    request: impl FnOnce() -> crate::test_support::HttpTestResponse,
    meanwhile: impl FnOnce(&Arc<ProxyState>) -> T + Send + 'static,
) -> (crate::test_support::HttpTestResponse, T) {
    let act = Mutex::new(Some(meanwhile));
    let outcome: Arc<Mutex<Option<T>>> = Arc::default();
    let sink = {
        let outcome = Arc::clone(&outcome);
        let state = Arc::downgrade(state);
        crate::report::Sink::Collect(Arc::new(move |_, text: &str| {
            if !text.contains("is not valid JSON - not counted") {
                return;
            }
            let Some(act) = act.lock().expect("fixture: the act").take() else {
                return;
            };
            let state = state.upgrade().expect("fixture: the state lives");
            let seen = act(&state);
            *outcome.lock().expect("fixture: the outcome") = Some(seen);
        }))
    };
    state.audit.lock().unwrap().set_output(sink);
    let response = request();
    let seen = outcome
        .lock()
        .expect("fixture: the outcome")
        .take()
        .expect("fixture: the check reads the torn archive");
    (response, seen)
}

/// While `request` checks the archives, the chain and the lock of the audit are free: the kill
/// switch can be switched on, and its record is on disk before the check ends.
fn assert_the_kill_switch_acts_during(
    request: impl FnOnce(&Arc<ProxyState>) -> crate::test_support::HttpTestResponse,
) {
    let state = Arc::new(admin_proxy_state());
    let _key = two_rotations(&state);
    tear_the_oldest_archive(&state);

    let (resp, (free, triggered)) = in_the_middle_of_a_check(
        &state,
        || request(&state),
        |state| {
            let free = (
                state.audit.try_lock().is_ok(),
                crate::audit::AuditLock::try_acquire(&state.audit_path).is_ok(),
            );
            let triggered = (free == (true, true)).then(|| {
                let status = admin_post(state, "/admin/kill-switch/trigger", &[]).status;
                let booked = s3_chain_on_disk(state)
                    .records()
                    .iter()
                    .any(|r| r.event_kind == "KILL_SWITCH_TRIGGERED");
                (status, state.kill_switch.is_active(), booked)
            });
            (free, triggered)
        },
    );

    assert_eq!(free, (true, true), "chain and lock in the middle");
    assert_eq!(triggered, Some((200, true, true)));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
}

/// The answer to `POST /admin/audit/verify` with the archives.
fn verify_with_archives(state: &Arc<ProxyState>) -> crate::test_support::HttpTestResponse {
    let bearer = set_lease(state, [0x42u8; 32]);
    s2_post(
        state,
        "/admin/audit/verify",
        &[("Authorization", &bearer)],
        br#"{"with_archives":true}"#,
    )
}

/// The kill switch can be switched on while the gateway checks the archives for the list.
#[test]
fn the_kill_switch_acts_while_the_archives_are_listed() {
    assert_the_kill_switch_acts_during(|state| admin_get(state, "/admin/audit/archives"));
}

/// The kill switch can be switched on while the gateway checks the whole chain.
#[test]
fn the_kill_switch_acts_while_the_chain_is_verified() {
    assert_the_kill_switch_acts_during(verify_with_archives);
}

/// The verdict is about the state in which the check began: a rotation in the middle changes
/// neither the verdict nor the numbers. The next check counts the new archive.
#[test]
fn a_rotation_in_the_middle_of_a_check_leaves_its_verdict() {
    let state = Arc::new(admin_proxy_state());
    let _key = two_rotations(&state);
    tear_the_oldest_archive(&state);
    let before = admin_ok_body(&verify_with_archives(&state), "before");
    assert_eq!(before["verdict"], "valid", "fixture: {before}");
    assert_eq!(before["archives_verified"], 2, "fixture: {before}");

    let (resp, rotated) = in_the_middle_of_a_check(
        &state,
        || verify_with_archives(&state),
        |state| {
            let bearer = set_lease(state, [0x42u8; 32]);
            admin_post(state, "/admin/audit/rotate", &[("Authorization", &bearer)]).status
        },
    );

    assert_eq!(rotated, 200, "the rotation in the middle");
    assert_eq!(admin_ok_body(&resp, "the check"), before);
    let after = admin_ok_body(&verify_with_archives(&state), "after");
    assert_eq!(after["verdict"], "valid", "{after}");
    assert_eq!(after["archives_verified"], 3, "{after}");
}

/// At most one check reads at a time, whatever the route: while the first one reads, the second
/// does not begin.
///
/// Fixture trap: each one stops at the archive with the line that is cut off until a second one
/// arrives there, for half a second at most.
#[test]
fn a_second_check_waits_for_the_first() {
    let state = Arc::new(admin_proxy_state());
    let _key = two_rotations(&state);
    tear_the_oldest_archive(&state);
    let reading = Arc::new((Mutex::new((0u32, 0u32)), std::sync::Condvar::new()));
    let sink = {
        let reading = Arc::clone(&reading);
        crate::report::Sink::Collect(Arc::new(move |_, text: &str| {
            if !text.contains("is not valid JSON - not counted") {
                return;
            }
            let (count, arrived) = &*reading;
            let mut now = count.lock().expect("fixture: the count");
            now.0 += 1;
            now.1 = now.1.max(now.0);
            arrived.notify_all();
            let (mut now, _) = arrived
                .wait_timeout_while(now, Duration::from_millis(500), |now| now.1 < 2)
                .expect("fixture: the wait");
            now.0 -= 1;
        }))
    };
    state.audit.lock().unwrap().set_output(sink);

    let checks = [
        |state: &Arc<ProxyState>| admin_get(state, "/admin/audit/archives"),
        verify_with_archives,
    ]
    .map(|check| {
        let state = Arc::clone(&state);
        std::thread::spawn(move || check(&state).status)
    });
    for check in checks {
        let status =
            crate::test_support::finished_within(check, Duration::from_secs(60), "a check");
        assert_eq!(status, 200);
    }

    let most = reading.0.lock().expect("fixture: the count").1;
    assert_eq!(most, 1, "the most checks that read at once");
}

/// Called again and again, the route leaves no descriptor open in the folder of the state, neither
/// for an archive nor for the chain or the lock.
#[test]
fn admin_audit_archives_leaves_no_open_descriptors_over_repetition() {
    let state = Arc::new(admin_proxy_state());
    let _key = two_rotations(&state);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let round = |i: usize| {
        let resp = admin_get(&state, "/admin/audit/archives");
        assert_eq!(
            resp.status,
            200,
            "round {i}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    };

    round(0);
    assert_eq!(
        descriptors_into(&dir),
        0,
        "FIXTURE CHECKS ITSELF: after a complete run the state holds no descriptor into its \
         directory"
    );
    for i in 1..=20 {
        round(i);
    }
    assert_eq!(
        descriptors_into(&dir),
        0,
        "twenty rounds leave no descriptor into the directory behind"
    );
}
