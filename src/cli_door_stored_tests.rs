//! The stored proxy setting with the built program: what stores, prepares, takes over and removes
//! it, what `door show` says about it, and the steps that do not finish.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod stored`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// `door new-token` without `--keep` shows the new setting and removes the stored one; with
/// `--keep` it stores the new one instead of showing it; both remove a prepared one, and `door off`
/// removes the stored and the prepared one.
#[test]
fn e2e_a_new_token_without_keep_shows_and_drops_the_stored_setting_and_door_off_drops_it() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let first = stored_url(home);
    let prepared = home.join("proxy-setting.next");
    let (code, _, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --keep: {stderr}");
    assert!(prepared.exists(), "fixture: a prepared setting");

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "new-token", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "new-token: {stderr}");
    let shown = shown_token(&stdout);
    assert!(!first.contains(&shown), "a new token");
    assert!(
        !home.join(STORED_SETTING).exists(),
        "the stored setting fell"
    );
    assert!(!prepared.exists(), "the prepared setting fell");

    let (code, _, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --keep: {stderr}");
    assert!(prepared.exists(), "fixture: a prepared setting again");
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "new-token", "--keep", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(
        (code, stdout.as_str()),
        (0, ""),
        "new-token --keep: {stderr}"
    );
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "door new-token 127.0.0.1:18080",
            "  policy.json:  network.door (new check value) - the old token stops working at \
             the next start",
            "replacing the door token (--confirm)",
            "door token replaced.",
            SETTING_STORED,
            "start daemon with: gateway start",
        ],
        "stderr carries exactly these lines"
    );
    let kept = stored_url(home);
    assert!(!kept.contains(&shown) && kept != first, "a third token");
    assert!(
        !prepared.exists(),
        "a new kept token drops the prepared setting"
    );

    let (code, _, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --keep: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["door", "off", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "door off: {stderr}");
    assert!(
        !home.join(STORED_SETTING).exists(),
        "door off drops the stored setting"
    );
    assert!(!prepared.exists(), "door off drops the prepared setting");
}

/// `door token --keep` prepares the new setting, readable only by this account, and prints only the
/// check value; stderr says when the token becomes valid and what takes the setting over.
/// `door keep` takes it over only if the policy has its check value; otherwise the old one stays
/// and the prepared one is removed. A stored setting that does not fit the policy is removed too.
#[test]
fn e2e_door_keep_takes_over_a_prepared_setting_only_when_the_policy_carries_it() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let prepared = home.join("proxy-setting.next");
    let first = stored_url(home);

    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "door token --keep: {stderr}");
    prepared_check_value(&stdout);
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "the token is inactive until its check value is set (POST /admin/door/token) and the \
             gateway reloads",
            "then 'gateway door keep' stores its proxy setting",
        ],
        "stderr carries exactly these lines"
    );
    let (_, rights, ..) = file_state(&prepared);
    assert_eq!(rights, 0o600, "readable by this account only");
    let (code, stdout, stderr) = run_cli(home, &["door", "keep"], "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            0,
            "",
            "proxy setting unchanged - the prepared one does not belong to the door\n"
        )
    );
    assert_eq!(stored_url(home), first, "the old setting stays");
    assert!(!prepared.exists(), "the prepared setting fell");

    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "door token --keep: {stderr}");
    set_check_value(home, &prepared_check_value(&stdout));
    let (code, stdout, stderr) = run_cli(home, &["door", "keep"], "");
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (0, "", format!("{SETTING_STORED}\n"))
    );
    let second = stored_url(home);
    assert_ne!(second, first, "the prepared setting is taken over");
    assert!(!prepared.exists(), "nothing stays prepared");

    set_check_value(home, &"0".repeat(64));
    let (code, stdout, stderr) = run_cli(home, &["door", "keep"], "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            0,
            "",
            "proxy setting removed - it does not belong to the door\n"
        )
    );
    assert!(
        !home.join(STORED_SETTING).exists(),
        "the stale setting fell"
    );
}

/// With an open door, `door show` says whether the setting is stored, and never shows the
/// token.
#[test]
fn e2e_door_show_names_whether_the_proxy_setting_is_stored() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let url = stored_url(home);
    let expected = |stored: &str| {
        format!(
            "door: on\n  door_port:          18080\n  network.door:       set\n  \
             cap_bind_loopback:  set\n  proxy setting:      \
             HTTPS_PROXY=http://gateway:<token>@127.0.0.1:18080\n  stored setting:     {stored}\n"
        )
    };
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown.clone(), stderr),
        (0, expected("yes"), String::new())
    );
    assert!(!shown.contains(&url), "never the token");

    std::fs::remove_file(home.join(STORED_SETTING)).expect("fixture: remove the stored setting");
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!((code, shown, stderr), (0, expected("no"), String::new()));
}

/// `door show` judges the stored setting like those that read it (`read_setting`): a link without a
/// target is "no"; for a file that is out of form or cannot be read it says so and ends with exit
/// 1, and never says "yes".
#[test]
fn e2e_door_show_measures_the_stored_setting_like_its_readers() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let head = "door: on\n  door_port:          18080\n  network.door:       set\n  \
                cap_bind_loopback:  set\n  proxy setting:      \
                HTTPS_PROXY=http://gateway:<token>@127.0.0.1:18080\n";
    let stored = home.join(STORED_SETTING);
    std::fs::remove_file(&stored).expect("fixture: remove the stored setting");
    std::os::unix::fs::symlink(home.join("nowhere"), &stored)
        .expect("fixture: a link without a target");
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown, stderr),
        (
            0,
            format!("{head}  stored setting:     no\n"),
            String::new()
        ),
        "a link without a target"
    );

    std::fs::remove_file(&stored).expect("fixture: remove the link");
    std::fs::write(&stored, "not a proxy setting\n").expect("fixture: a file out of form");
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown, stderr),
        (
            1,
            head.to_owned(),
            "error: the stored proxy setting is not in its form - 'gateway door new-token --keep' \
             replaces it\n"
                .to_owned()
        ),
        "out of form"
    );

    std::fs::remove_file(&stored).expect("fixture: remove the file");
    block_with_a_directory(home, STORED_SETTING);
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!((code, shown.as_str()), (1, head), "not readable");
    assert_eq!(
        stderr,
        "error: cannot read the stored proxy setting: not a regular file \
         (FIFO/device/directory rejected)\n",
        "not readable"
    );
}

/// `door show` says "yes" only for a stored setting that belongs to the port and the check value of
/// the door, as `run` and `bashrc on` judge it too; one of another door is "for another door".
#[test]
fn e2e_door_show_names_only_a_stored_setting_of_this_door() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let head = "door: on\n  door_port:          18080\n  network.door:       set\n  \
                cap_bind_loopback:  set\n  proxy setting:      \
                HTTPS_PROXY=http://gateway:<token>@127.0.0.1:18080\n";
    let stored = home.join(STORED_SETTING);
    let own = std::fs::read_to_string(&stored).expect("fixture: the stored setting reads");
    let other_port = own.replacen("@127.0.0.1:18080\n", "@127.0.0.1:18081\n", 1);
    assert_ne!(
        other_port, own,
        "fixture: only the port of the stored setting changes"
    );
    std::fs::write(&stored, &other_port).expect("fixture: a stored setting of another port");
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown, stderr),
        (
            0,
            format!("{head}  stored setting:     for another door\n"),
            String::new()
        ),
        "another port"
    );

    std::fs::write(&stored, &own).expect("fixture: the own stored setting again");
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown, stderr),
        (
            0,
            format!("{head}  stored setting:     yes\n"),
            String::new()
        ),
        "the own stored setting"
    );

    set_check_value(home, &"0".repeat(64));
    let (code, shown, stderr) = run_cli(home, &["door", "show"], "");
    assert_eq!(
        (code, shown, stderr),
        (
            0,
            format!("{head}  stored setting:     for another door\n"),
            String::new()
        ),
        "another check value"
    );
}

/// The message of `door keep` when it removes a stored setting that does not fit.
const SETTING_REMOVED: &str = "proxy setting removed - it does not belong to the door\n";

/// If storing or removing the setting fails after the files are written, the command ends with exit
/// 1 and names the reason; the token is not shown.
#[test]
fn e2e_a_store_or_drop_that_does_not_finish_ends_with_exit_1() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    block_with_a_directory(home, STORED_SETTING);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "new-token", "--keep", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "new-token --keep");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "door new-token 127.0.0.1:18080",
            "  policy.json:  network.door (new check value) - the old token stops working at \
             the next start",
            "replacing the door token (--confirm)",
            "door token replaced.",
            "error: cannot store the proxy setting: Is a directory (os error 21) - 'gateway door \
             new-token --keep' stores a new one",
            "start daemon with: gateway start",
        ]
    );

    let (code, _, stderr) = run_cli(
        home,
        &["door", "off", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 1, "door off: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line == "error: cannot remove proxy-setting: Is a directory (os error 21)"),
        "the reason: {stderr}"
    );
    let (_, shown, _) = run_cli(home, &["door", "show"], "");
    assert!(shown.starts_with("door: off\n"), "the door is off: {shown}");
}

/// If the prepared setting cannot be removed after storing with `--keep`, `door new-token` ends
/// with exit 1 and the reason; the stored setting has the new token.
#[test]
fn e2e_a_kept_token_whose_prepared_setting_does_not_fall_ends_with_exit_1() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let first = stored_url(home);
    block_with_a_directory(home, "proxy-setting.next");
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "new-token", "--keep", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "new-token --keep");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "door new-token 127.0.0.1:18080",
            "  policy.json:  network.door (new check value) - the old token stops working at \
             the next start",
            "replacing the door token (--confirm)",
            "door token replaced.",
            SETTING_STORED,
            "error: cannot remove proxy-setting.next: Is a directory (os error 21)",
            "start daemon with: gateway start",
        ]
    );
    assert_ne!(stored_url(home), first, "the new token is stored");
}

/// If the setting cannot be prepared, `door token --keep` ends with exit 1 and without any output
/// on stdout.
#[test]
fn e2e_door_token_keep_that_cannot_prepare_ends_with_exit_1_before_any_output() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    block_with_a_directory(home, "proxy-setting.next");
    assert_eq!(
        run_cli(home, &["door", "token", "--keep"], ""),
        (
            1,
            String::new(),
            "error: cannot prepare the proxy setting: Is a directory (os error 21)\n".to_string()
        )
    );
}

/// `door keep` names each state: a stored setting that fits stays if nothing is prepared; if there
/// is none, it says so; with a closed door it removes any.
#[test]
fn e2e_door_keep_names_each_state_of_the_stored_setting() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let stored = std::fs::read(home.join(STORED_SETTING)).expect("fixture: the stored setting");
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), "proxy setting unchanged\n".to_string())
    );
    assert_eq!(
        std::fs::read(home.join(STORED_SETTING)).expect("the stored setting stays"),
        stored
    );

    std::fs::remove_file(home.join(STORED_SETTING)).expect("fixture: remove it");
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), "no proxy setting stored\n".to_string())
    );

    let (code, _, stderr) = run_cli(
        home,
        &["door", "off", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "door off: {stderr}");
    std::fs::write(home.join(STORED_SETTING), &stored).expect("fixture: a stale setting");
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), SETTING_REMOVED.to_string())
    );
    assert!(
        !home.join(STORED_SETTING).exists(),
        "the stale setting fell"
    );
}

/// `door keep` ends with exit 1 and the reason if a setting cannot be removed or the prepared one
/// cannot take the place of the stored one.
#[test]
fn e2e_door_keep_ends_with_exit_1_when_a_setting_does_not_fall_or_move() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    block_with_a_directory(home, "proxy-setting.next");
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (
            1,
            String::new(),
            "error: cannot remove proxy-setting.next: Is a directory (os error 21)\n".to_string()
        )
    );
    std::fs::remove_dir_all(home.join("proxy-setting.next")).expect("fixture: clear it");

    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "door token --keep: {stderr}");
    set_check_value(home, &prepared_check_value(&stdout));
    block_with_a_directory(home, STORED_SETTING);
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (
            1,
            String::new(),
            "error: cannot store the proxy setting: Is a directory (os error 21)\n".to_string()
        )
    );

    std::fs::remove_file(home.join("proxy-setting.next")).expect("fixture: drop the prepared");
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (
            1,
            String::new(),
            "error: cannot remove proxy-setting: Is a directory (os error 21)\n".to_string()
        )
    );
}

/// `door keep` does not take over a prepared setting for another port, even if the policy has its
/// check value.
#[test]
fn e2e_door_keep_takes_over_only_a_setting_for_the_port_of_the_door() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "19090", "--keep"], "");
    assert_eq!(code, 0, "door token --port --keep: {stderr}");
    set_check_value(home, &prepared_check_value(&stdout));
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), SETTING_REMOVED.to_string())
    );
    assert!(!home.join(STORED_SETTING).exists(), "nothing is stored");
    assert!(
        !home.join("proxy-setting.next").exists(),
        "nothing stays prepared"
    );
}

/// `door keep` and `run` accept the check value of the policy in upper and lower case, as the door
/// does.
#[test]
fn e2e_door_keep_and_run_take_the_check_value_in_either_case() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let first = stored_url(home);
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--keep"], "");
    assert_eq!(code, 0, "door token --keep: {stderr}");
    set_check_value(home, &prepared_check_value(&stdout).to_ascii_uppercase());

    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), format!("{SETTING_STORED}\n"))
    );
    assert_ne!(
        stored_url(home),
        first,
        "the prepared setting is taken over"
    );
    assert_eq!(
        run_cli(home, &["door", "keep"], ""),
        (0, String::new(), "proxy setting unchanged\n".to_string())
    );
    assert_eq!(
        run_with_the_gateway(home, &["run", "true"], &[]),
        (0, String::new(), String::new())
    );
}
