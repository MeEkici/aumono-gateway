// The tests of `boot`, included via `#[path]` in `boot.rs` (`mod tests`; `super::` = `boot`): the
// grammar of the flag, the decision about root and the reading of the uids. The effect of prctl,
// umask and exit is proven at the built program (cli_process_hardening_tests.rs, `e2e_i45c_*` and
// `e2e_i49_*`), since in process they would harden or end the test runner itself.

use super::*;

fn v(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

// The grammar `gateway [--allow-root] [--home <path>] <cmd>`: the flag counts at position 1 alone.
#[test]
fn strip_takes_flag_only_at_position_one() {
    assert_eq!(
        strip_allow_root_flag(&v(&["gateway", "--allow-root"])),
        (v(&["gateway"]), true)
    );
    assert_eq!(
        strip_allow_root_flag(&v(&["gateway", "--allow-root", "start"])),
        (v(&["gateway", "start"]), true)
    );
    assert_eq!(
        strip_allow_root_flag(&v(&["gateway", "--allow-root", "--home", "/x", "start"])),
        (v(&["gateway", "--home", "/x", "start"]), true)
    );
}

// After the command, after `--home` or as a value it stays where it is: a secret can carry the name
// `--allow-root`.
#[test]
fn strip_ignores_flag_outside_position_one() {
    for case in [
        v(&["gateway", "start", "--allow-root"]),
        v(&["gateway", "--home", "/x", "--allow-root", "start"]),
        v(&["gateway", "secret", "set", "--allow-root"]),
    ] {
        assert_eq!(strip_allow_root_flag(&case), (case.clone(), false));
    }
}

// The edges: no arguments at all (execve allows that), only argv[0], and the flag twice, of which
// only the first goes; the dispatcher refuses the second.
#[test]
fn strip_edge_cases_total_no_panic() {
    assert_eq!(strip_allow_root_flag(&[]), (vec![], false));
    assert_eq!(
        strip_allow_root_flag(&v(&["gateway"])),
        (v(&["gateway"]), false)
    );
    assert_eq!(
        strip_allow_root_flag(&v(&["gateway", "--allow-root", "--allow-root", "start"])),
        (v(&["gateway", "--allow-root", "start"]), true)
    );
}

// -- The decision about root (I-49 (1)) --
//
// The expected values come from outside the code: uid 0 is root (credentials(7)), and I-49 (1) says
// when to refuse.

/// The three uids in the order of getresuid(2): real, effective, saved.
fn resuids(real: u32, effective: u32, saved: u32) -> Resuids {
    Resuids {
        real,
        effective,
        saved,
    }
}

fn root_action(real: u32, effective: u32, saved: u32, allow_root: bool) -> RootAction {
    decide_root_action(resuids(real, effective, saved), allow_root)
}

// Each of the three uids alone turns the result, with the other two not 0.
#[test]
fn root_action_each_single_zero_uid_refuses_without_flag() {
    use super::RootAction::*;
    assert_eq!(root_action(0, 1000, 1000, false), Refuse, "real=0");
    assert_eq!(root_action(1000, 0, 1000, false), Refuse, "effective=0");
    assert_eq!(root_action(1000, 1000, 0, false), Refuse, "saved=0");
    assert_eq!(root_action(0, 0, 0, false), Refuse, "all zero");
}

#[test]
fn root_action_each_single_zero_uid_warns_with_flag() {
    use super::RootAction::*;
    assert_eq!(root_action(0, 1000, 1000, true), WarnOverride);
    assert_eq!(root_action(1000, 0, 1000, true), WarnOverride);
    assert_eq!(root_action(1000, 1000, 0, true), WarnOverride);
    assert_eq!(root_action(0, 0, 0, true), WarnOverride);
}

// Without root the flag has no effect: no warning. Uid 1 is the neighbour of 0.
#[test]
fn root_action_nonroot_proceeds_flag_is_inert() {
    use super::RootAction::*;
    assert_eq!(root_action(1000, 1000, 1000, false), Proceed);
    assert_eq!(root_action(1000, 1000, 1000, true), Proceed);
    assert_eq!(root_action(1, 1, 1, false), Proceed, "BVA uid=1");
    assert_eq!(root_action(1, 1, 1, true), Proceed, "BVA uid=1 + flag");
}

// The overflow uid 65534 (the kernel default, user_namespaces(7)) stands for every account without
// a mapping in the user namespace. At any one of the three places it leads to the refusal, and the
// flag does not lift it.
#[test]
fn root_action_overflow_uid_refuses_at_each_position_with_and_without_flag() {
    use super::RootAction::*;
    for allow_root in [false, true] {
        for (ruid, euid, suid, position) in [
            (65534, 1000, 1000, "real"),
            (1000, 65534, 1000, "effective"),
            (1000, 1000, 65534, "saved"),
            (65534, 65534, 65534, "all"),
        ] {
            let action = root_action(ruid, euid, suid, allow_root);
            assert_eq!(action, RefuseOverflowUid, "{position}, flag {allow_root}");
        }
    }
}

// The overflow uid goes before root, also next to a uid 0 and with the flag.
#[test]
fn root_action_overflow_uid_goes_before_root() {
    use super::RootAction::*;
    for allow_root in [false, true] {
        for (ruid, euid, suid) in [(0, 65534, 0), (65534, 0, 0)] {
            let action = root_action(ruid, euid, suid, allow_root);
            assert_eq!(
                action, RefuseOverflowUid,
                "({ruid}, {euid}, {suid}), flag {allow_root}"
            );
        }
    }
}

// The neighbours of the overflow uid run like any other uid that is not root.
#[test]
fn root_action_neighbours_of_the_overflow_uid_proceed() {
    use super::RootAction::*;
    for allow_root in [false, true] {
        for uid in [65533, 65535] {
            assert_eq!(
                root_action(uid, uid, uid, allow_root),
                Proceed,
                "uid {uid}, flag {allow_root}"
            );
        }
    }
}

#[test]
fn any_zero_sees_each_of_the_three_uids_and_none() {
    assert!(resuids(0, 1, 1).any_zero());
    assert!(resuids(1, 0, 1).any_zero());
    assert!(resuids(1, 1, 0).any_zero());
    assert!(!resuids(1, 1, 1).any_zero());
    let max = resuids(u32::MAX, u32::MAX, u32::MAX);
    assert!(!max.any_zero(), "BVA max");
}

/// The message of a refusal names each of the three uids by its name.
#[test]
fn the_three_uids_show_each_under_its_name() {
    assert_eq!(
        resuids(1, 2, 3).to_string(),
        "uid real:1 effective:2 saved:3"
    );
}

// getresuid(2) gives the real uids of the test runner, which is not root.
// LIMIT: no cell reaches the error arm, since with valid pointers the call does not fail
// (getresuid(2): only EFAULT).
#[test]
fn read_resuids_happy_matches_libc_direct() {
    let uids = read_resuids().expect("getresuid must succeed");
    // SAFETY: getuid and geteuid always succeed (getuid(2)).
    let (direct_r, direct_e) = unsafe { (libc::getuid(), libc::geteuid()) };
    assert_eq!(uids.real, direct_r, "real uid must match getuid(2)");
    assert_eq!(
        uids.effective, direct_e,
        "effective uid must match geteuid(2)"
    );
    assert!(!uids.any_zero(), "test runner must be non-root");
}
