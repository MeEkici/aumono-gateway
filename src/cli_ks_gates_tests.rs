//! The gates before the kill switch is turned off, mostly with the built program: the note about a
//! reset of the chain (`kill_switch.rs::unresolved_ks_reset`), also behind a rotation, and a state
//! file that is missing, falsified, or genuine but not the one of the chain
//! (`kill_switch.rs::ks_state_gap`). `on` is never blocked.
//! Included via `#[path]` in `cli_tests.rs` (`mod ks_gates`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The previous state of the kill switch survives a reset of the audit --

fn ks_chain(events: &[(&str, &str)]) -> KeyedChain {
    let mut a = KeyedChain::new(&TEST_CHAIN_KEY);
    for (kind, detail) in events {
        a.append_text_for_test(kind, detail)
            .expect("fixture: append");
    }
    a
}

/// All outcomes of `unresolved_ks_reset`: every note is open until an event of the kill switch
/// follows it. Only `true` names a proven previous state; `false`, any other value and a missing
/// marker count as `unknown`.
#[test]
fn unresolved_ks_reset_covers_all_outcomes() {
    use crate::audit::OpenReset;
    const R: &str = "KILL_SWITCH_RESET_ON_AUDIT_RESET";
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&KeyedChain::new(&TEST_CHAIN_KEY)),
        None
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(R, "ks_active_before=true;rest")])),
        Some(OpenReset::WasActive)
    );
    // An old genuine file says the same `false` as a current one.
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(R, "ks_active_before=false;rest")])),
        Some(OpenReset::Unknown)
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(R, "audit archived: /x")])),
        Some(OpenReset::Unknown)
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (R, "ks_active_before=true;rest"),
            ("KILL_SWITCH_TRIGGERED", "ks_seq=1"),
        ])),
        None
    );
    // RELEASED resolves it too …
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (R, "ks_active_before=true;rest"),
            ("KILL_SWITCH_RELEASED", "ks_seq=2"),
        ])),
        None
    );
    // … ARMED does not, since it changes no state …
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (R, "ks_active_before=true;rest"),
            ("KILL_SWITCH_ARMED", ""),
        ])),
        Some(OpenReset::WasActive)
    );
    // … and a reset AFTER the last event of the kill switch blocks.
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            ("KILL_SWITCH_TRIGGERED", "ks_seq=1"),
            (R, "ks_active_before=true;rest"),
        ])),
        Some(OpenReset::WasActive)
    );
    // Any other previous state blocks as `unknown`, so a foreign label never gets into the
    // message.
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(R, "ks_active_before=garbage;rest")])),
        Some(OpenReset::Unknown)
    );
}

/// A note under the second name, which is only read, always blocks as `unknown`: its detail does
/// not matter, and a previous state `false` blocks too. An event of the kill switch after it
/// resolves it.
#[test]
fn unresolved_ks_reset_treats_the_read_only_name_as_open() {
    use crate::audit::OpenReset;
    const OLD: &str = "KILL_SWITCH_RESET_ON_MIGRATION";
    for detail in [
        "ks_active_before=true;rest",
        "ks_active_before=false;rest",
        "audit archived: /x",
    ] {
        assert_eq!(
            crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(OLD, detail)])),
            Some(OpenReset::Unknown),
            "detail {detail:?}"
        );
    }
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (OLD, "ks_active_before=true;rest"),
            ("KILL_SWITCH_TRIGGERED", "ks_seq=1"),
        ])),
        None
    );
}

/// The gate for the reset reads the pivot of a rotation (its part `ks_reset`): an open note
/// survives the rotation, an event of the kill switch after it resolves it, and a RESET after it
/// blocks again. A pivot without that part breaks the format and has no note;
/// `last_kill_switch_seq`, which the same switch asks, fails closed then.
#[test]
fn unresolved_ks_reset_reads_the_pivot() {
    const R: &str = "KILL_SWITCH_RESET_ON_AUDIT_RESET";
    const P: &str = "AUDIT_ROTATION_PIVOT";
    const HEAD: &str = "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none";
    let open = format!("{HEAD};ks_reset=true");
    let unknown = format!("{HEAD};ks_reset=unknown");
    let clear = format!("{HEAD};ks_reset=none");
    let old = "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none";
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(P, open.as_str())])),
        Some(crate::audit::OpenReset::WasActive),
        "an open reset in the pivot blocks"
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(P, unknown.as_str())])),
        Some(crate::audit::OpenReset::Unknown),
        "an unknown state before in the pivot blocks"
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(P, clear.as_str())])),
        None,
        "no open reset in the pivot"
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[(P, old)])),
        None,
        "a pivot without the segment: a violation of the format, no evidence"
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (P, clear.as_str()),
            (R, "ks_active_before=true;rest"),
        ])),
        Some(crate::audit::OpenReset::WasActive),
        "a RESET after the pivot blocks (reverse-first)"
    );
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&ks_chain(&[
            (P, open.as_str()),
            ("KILL_SWITCH_TRIGGERED", "ks_seq=1"),
        ])),
        None,
        "a KS event after the pivot resolves it"
    );
}

/// The two lines with which the gate for the reset refuses `off`; `previous` names the previous
/// state.
fn reset_gate_lines(previous: &str) -> String {
    format!(
        "error: kill-switch state was reset with the audit chain (previous state: {previous}) — \
         deactivation is blocked\n\
         hint:  run 'gateway kill-switch on' to re-establish it first\n"
    )
}

/// Causes a reset of the chain and returns the stderr of the start.
///
/// ⚠ Fixture trap: it falsifies a `record_hash`; a record without a required field would be a read
/// error and no reset.
/// The start ends at the check of the tail anchor (E7), at which every load with the key in a
/// command fails after that too; so cells about a gate of the kill switch use
/// [`ks_reset_and_reanchor_fixture`].
fn ks_reset_fixture(home: &Path, passphrase: &str) -> String {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");

    // The kill switch is active before.
    let ks_json = home.join(KILL_SWITCH_FILE);
    let state = std::fs::read_to_string(&ks_json).expect("fixture: ks state");
    assert_eq!(
        state, r#"{"active":true,"seq":1}"#,
        "fixture: the kill switch MUST be active"
    );

    // The attack: one byte, without a key and a passphrase.
    flip_last_record_hash(&home.join(AUDIT_FILE));

    let (code, stderr_buf) = spawn_start_until_exit(home, passphrase);
    assert_eq!(code, Some(1), "fixture: the start MUST abort: {stderr_buf}");
    // The reset did take place.
    assert!(
        !ks_json.exists(),
        "fixture: the reset MUST have deleted the KS files"
    );
    stderr_buf
}

/// [`ks_reset_fixture`], and then `audit reanchor`, which certifies the new chain
/// (`AUDIT_HMAC_SPEC` §7 »Verhaeltnis zum Audit-Reset«). Only then does a command that loads the
/// chain with the key get to the gates of the kill switch.
fn ks_reset_and_reanchor_fixture(home: &Path, passphrase: &str) {
    ks_reset_fixture(home, passphrase);
    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "fixture: audit reanchor: {stderr}");
    assert_eq!(
        stdout, "audit tail anchor set to seq 0\n",
        "fixture: the reanchor must set the tail anchor"
    );
}

/// The reset notes the previous state and does not advise to turn the kill switch off; above all it
/// does NOT name `--confirm`, which replaces the question.
#[test]
fn ks_reset_must_record_prior_state_and_not_advise_deactivation() {
    let passphrase = "item-a-record-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let stderr = ks_reset_fixture(home, passphrase);

    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the new chain MUST load");
    let ev = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RESET_ON_AUDIT_RESET")
        .expect("KILL_SWITCH_RESET_ON_AUDIT_RESET MUST be emitted");
    assert_eq!(ev.detail, reset_note("true", "1", &home.join(AUDIT_FILE)));
    assert!(
        !stderr.contains("kill-switch off --confirm"),
        "no advice to deactivate without asking; stderr: {stderr}"
    );
    assert_line(
        &stderr,
        "info: kill-switch state deleted (audit reset; previous state: true) — re-establish it \
         deliberately before use",
    );
    assert!(
        !stderr.contains("audit migration"),
        "a reset because of corruption is not called a migration; stderr: {stderr}"
    );
}

/// If the reset finds no state of the kill switch, it says so and names the reset of the
/// chain.
/// Fixture trap: as in `ks_reset_fixture`, but the files of the kill switch are gone BEFORE the
/// start; the `kill-switch on` before keeps the tail anchor above the beginning of the new chain,
/// so the start ends at that check.
#[test]
fn start_reset_without_kill_switch_state_names_the_reset() {
    let passphrase = "item-t1-no-state-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    for file in [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE] {
        std::fs::remove_file(home.join(file)).expect("fixture: remove a file of the kill switch");
    }
    flip_last_record_hash(&home.join(AUDIT_FILE));

    let (code, stderr) = spawn_start_until_exit(home, passphrase);

    assert_eq!(code, Some(1), "the start must stop: {stderr}");
    assert_line(
        &stderr,
        "info: no kill-switch state present at audit reset (previous state: unknown) — \
         re-establish it deliberately before use",
    );
}

/// After a reset with the kill switch active before, the gate for the reset refuses `off`. ⚠ The
/// exit code and the missing state file alone say little, since the command also ends with 1 and
/// writes nothing because of the tail anchor, an HMAC, the root file or a lock; the message of the
/// gate decides.
#[test]
fn ks_reset_must_block_silent_deactivation() {
    let passphrase = "item-a-block-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_reset_and_reanchor_fixture(home, passphrase);

    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_ne!(
        code, 0,
        "`off` MUST be refused after a reset with the kill switch active; stderr: {stderr}"
    );
    assert!(
        stderr.contains(&reset_gate_lines("true")),
        "the gate of the reset blocks and names the way; stderr: {stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
}

/// After a reset a deliberate `on` resolves the note, and `off` works again. Without this the
/// operator would stay locked out.
#[test]
fn ks_reset_is_resolved_by_deliberate_activation() {
    let passphrase = "item-a-resolve-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_reset_and_reanchor_fixture(home, passphrase);

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run after the reset; stderr: {stderr}");

    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        code, 0,
        "after a deliberate `on`, `off` MUST run again; stderr: {stderr}"
    );
}

/// The gate for the reset survives a rotation of the audit: after a reset with an active kill
/// switch, `audit reanchor` and `audit rotate`, `off` is still blocked, writes no state and names
/// the previous state; a deliberate `on` resolves that, and `off` works.
#[test]
fn ks_reset_gate_survives_audit_rotation() {
    let passphrase = "item-iv3-rotate-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_reset_and_reanchor_fixture(home, passphrase);

    let (code, _, stderr) = run_cli(home, &["audit", "rotate"], &format!("{passphrase}\n"));
    assert_eq!(
        code, 0,
        "setup: rotate after the reset must run; stderr: {stderr}"
    );
    // The live file begins with the pivot, whose seq is greater than 0, so the note about the reset
    // is in the archive now.
    let live = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("live audit");
    let first: serde_json::Value =
        serde_json::from_str(live.lines().next().expect("the live audit has a pivot"))
            .expect("the pivot is JSON");
    assert_eq!(
        first["event_kind"], "AUDIT_ROTATION_PIVOT",
        "fixture: record 0 of the live file is the pivot"
    );
    assert!(first["seq"].as_u64().expect("the pivot has seq") > 0);

    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_ne!(
        code, 0,
        "`off` MUST stay blocked after the rotation; stderr: {stderr}"
    );
    assert!(
        stderr.contains(&reset_gate_lines("true")),
        "the gate of the reset blocks and names the state before: {stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run after the reset; stderr: {stderr}");
    let (code, stdout, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        code, 0,
        "after a deliberate `on`, `off` MUST run again; stderr: {stderr}"
    );
    assert_eq!(stdout, "kill_switch: OFF (audit seq 4, ks_seq 2)\n");
}

/// After a reset the start HAS to report that the chain does not match its tail anchor, with what
/// helps.
/// ⚠ The line is what matters: the start could also end for another reason, and this is where the
/// operator finds the way out after a reset.
#[test]
fn e7_must_detect_chain_reset() {
    let passphrase = "a2-e7-reset-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let stderr = ks_reset_fixture(home, passphrase);
    assert_line(
        &stderr,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 2)),
    );
}

/// The counterpart: without a reset the switch works in both directions.
#[test]
fn ks_toggle_without_reset_must_stay_usable() {
    let passphrase = "item-a-toggle-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "kill-switch on: {stderr}");

    let (code, stdout, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        code, 0,
        "without a reset the toggle MUST go through; stderr was: {stderr}"
    );
    assert_eq!(stdout, "kill_switch: OFF (audit seq 3, ks_seq 2)\n");
}

// -- No genuine state while the chain says ON --

/// The two lines with which the gate for the state (`kill_switch.rs::ks_state_gap`) refuses `off`;
/// `cause` names what is wrong with the state.
fn state_gap_lines(cause: &str) -> String {
    format!(
        "error: kill-switch state is not usable (verification failed: {cause}) while the audit \
         chain records the switch as ACTIVE - deactivation is blocked\n\
         hint:  run 'gateway kill-switch on' to re-establish it first\n"
    )
}

/// Puts a chain into `dir` that names the kill switch under the number 3, and switches there with
/// the function that commands and daemon use (`kill_switch.rs::apply_toggle`).
struct SwitchInDir<'a> {
    dir: &'a Path,
    chain: KeyedChain,
    ks: crate::kill_switch::KillSwitch,
    key: ed25519_dalek::SigningKey,
}

impl<'a> SwitchInDir<'a> {
    /// The chain says ON or OFF according to `active`, and the switch is the same.
    fn attested(dir: &'a Path, active: bool) -> Self {
        let kind = if active {
            "KILL_SWITCH_TRIGGERED"
        } else {
            "KILL_SWITCH_RELEASED"
        };
        let mut chain = ks_chain(&[(kind, "ks_seq=3")]);
        chain
            .save_to_file(&dir.join(AUDIT_FILE))
            .expect("fixture: the chain on disk");
        let ks = crate::kill_switch::KillSwitch::new();
        ks.force_active(active);
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x1d; 32]);
        Self {
            dir,
            chain,
            ks,
            key,
        }
    }

    /// The state and its signature.
    fn state_files(&self) -> [std::path::PathBuf; 2] {
        [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE].map(|name| self.dir.join(name))
    }

    /// Writes the state `active` with the number `seq`, signed with `key`.
    fn sign_state(&self, active: bool, seq: u64, key: &ed25519_dalek::SigningKey) {
        let [json, sig] = self.state_files();
        crate::kill_switch::save_signed_state(&json, &sig, active, seq, key)
            .expect("fixture: a signed state");
    }

    fn toggle(&mut self, activate: bool) -> Result<u64, crate::kill_switch::KsToggleError> {
        let audit_path = self.dir.join(AUDIT_FILE);
        crate::kill_switch::apply_toggle(
            self.dir,
            &mut self.chain,
            &self.ks,
            &self.key,
            activate,
            "uid:7",
            "ph",
            |store| store.save_to_file(&audit_path),
        )
    }

    /// Asserts that `off` ends at the gate for the state with the reason `expected` and changes
    /// nothing; a deliberate `on` writes the state anew, and after that `off` works.
    fn assert_off_needs_on_first(&mut self, case: &str, expected: &str) {
        let dir = self.dir;
        let files = || {
            [AUDIT_FILE, KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE]
                .map(|name| std::fs::read(dir.join(name)).expect("the file reads"))
        };
        let (before, active) = (files(), self.ks.is_active());

        let err = self.toggle(false).expect_err(case);
        assert!(
            matches!(
                err,
                crate::kill_switch::KsToggleError::Blocked {
                    gate: crate::kill_switch::KsGate::StateGap,
                    ref detail,
                } if detail == expected
            ),
            "{case}: {err:?}"
        );
        assert_eq!(self.ks.is_active(), active, "{case}: the switch stays");
        assert_eq!(self.chain.len(), 1, "{case}: nothing booked");
        assert!(
            !dir.join(crate::kill_switch::INTENT_FILE).exists(),
            "{case}: no intent"
        );
        assert_eq!(files(), before, "{case}: the files stay");

        for (activate, expected_seq) in [(true, 4), (false, 5)] {
            let seq = self
                .toggle(activate)
                .unwrap_or_else(|e| panic!("{case}: way out, activate={activate}: {e:?}"));
            assert_eq!(seq, expected_seq, "{case}: activate={activate}");
            assert_eq!(self.ks.is_active(), activate, "{case}");
        }
    }
}

/// While the chain says ON, `off` is refused for every state that is not the one of the chain: one
/// without a genuine signature, and a genuine one that contradicts the chain under the same number.
/// The gate names the cause and changes nothing; a deliberate `on` writes the state anew, and after
/// that `off` works.
/// Fixture trap: both files are there, since a missing one has a cause of its
/// own.
#[test]
fn ks_off_refuses_a_state_that_is_not_the_chains() {
    type Plant = fn(&SwitchInDir<'_>);
    let not_usable = |cause: &str| {
        format!(
            "kill-switch state is not usable (verification failed: {cause}) while the audit \
             chain records the switch as ACTIVE - deactivation is blocked"
        )
    };
    let signature_failed = not_usable("signature verification failed");
    let cases: [(&str, Plant, String); 5] = [
        (
            "content says off, signature is the one of on",
            |at| {
                at.sign_state(true, 3, &at.key);
                tamper_with_the_state(at.dir, false, 3);
            },
            signature_failed.clone(),
        ),
        (
            "signed by a foreign key",
            |at| at.sign_state(true, 3, &ed25519_dalek::SigningKey::from_bytes(&[0x77; 32])),
            signature_failed,
        ),
        (
            "empty signature",
            |at| {
                at.sign_state(true, 3, &at.key);
                std::fs::write(&at.state_files()[1], "").expect("fixture: empty signature");
            },
            not_usable("kill-switch sig must be exactly 64 bytes"),
        ),
        (
            "content is no JSON",
            |at| {
                at.sign_state(true, 3, &at.key);
                std::fs::write(&at.state_files()[0], "x").expect("fixture: no JSON");
            },
            not_usable("kill-switch json malformed: expected value at line 1 column 1"),
        ),
        (
            "genuine, but off under the number of the chain",
            |at| at.sign_state(false, 3, &at.key),
            "kill-switch state says inactive under ks_seq=3 while the audit chain records the \
             switch as ACTIVE under ks_seq=3 - deactivation is blocked"
                .to_string(),
        ),
    ];
    for (case, plant, expected) in cases {
        let dir = crate::test_support::tempdir().unwrap();
        let mut at = SwitchInDir::attested(dir.path(), true);
        plant(&at);
        at.assert_off_needs_on_first(case, &expected);
    }
}

/// Genuine states below, at and above the number 3 of the chain, ON and OFF, against a chain that
/// says ON and one that says OFF. If the chain says ON, `off` works only with its own state; if it
/// says OFF, only an ON with a higher number is refused. Where `off` works, the state follows the
/// chain.
/// Fixture trap: there is no intent, or its gate would block first.
#[test]
fn ks_off_measures_a_genuine_state_against_the_chain() {
    let refused = |state: &str, chain: &str| {
        Some(format!(
            "kill-switch state says {state} while the audit chain records the switch as {chain} \
             under ks_seq=3 - deactivation is blocked"
        ))
    };
    let cases = [
        (true, false, 2, refused("inactive under ks_seq=2", "ACTIVE")),
        (true, false, 3, refused("inactive under ks_seq=3", "ACTIVE")),
        (true, false, 4, refused("inactive under ks_seq=4", "ACTIVE")),
        (true, true, 2, refused("active under ks_seq=2", "ACTIVE")),
        (true, true, 3, None),
        (true, true, 4, refused("active under ks_seq=4", "ACTIVE")),
        (false, false, 2, None),
        (false, false, 3, None),
        (false, false, 4, None),
        (false, true, 2, None),
        (false, true, 3, None),
        (false, true, 4, refused("active under ks_seq=4", "INACTIVE")),
    ];
    for (attested, active, seq, refusal) in cases {
        let case = format!("chain={attested} active={active} seq={seq}");
        let dir = crate::test_support::tempdir().unwrap();
        let mut at = SwitchInDir::attested(dir.path(), attested);
        at.sign_state(active, seq, &at.key);
        if let Some(expected) = refusal {
            at.assert_off_needs_on_first(&case, &expected);
            continue;
        }

        let released = at.toggle(false).unwrap_or_else(|e| panic!("{case}: {e:?}"));

        assert_eq!(released, 4, "{case}");
        assert!(!at.ks.is_active(), "{case}");
        let [json, sig] = at.state_files();
        assert_eq!(
            crate::kill_switch::load_verified_state(
                &json,
                &sig,
                &at.key.verifying_key(),
                4,
                crate::kill_switch::KsSeqBinding::ExactAudit,
            ),
            Ok((false, 4)),
            "{case}: the state follows the chain"
        );
    }
}

/// The chain says ON, and the state file is the genuine one from before that says OFF: `off` HAS to
/// refuse and name both numbers. Chain and file keep every byte, and a deliberate `on` leads back.
/// Fixture trap: there is no intent, or the recovery would restore the state from the chain before
/// a gate judges.
#[test]
fn ks_off_must_block_beside_an_older_genuine_state() {
    let passphrase = "a5-older-state-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    put_the_state_of_init_beside_an_active_chain(home, passphrase);
    let files = || {
        [AUDIT_FILE, KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE]
            .map(|name| std::fs::read(home.join(name)).expect("the file reads"))
    };
    let before = files();

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(
            "error: kill-switch state says inactive under ks_seq=0 while the audit chain records \
             the switch as ACTIVE under ks_seq=1 - deactivation is blocked\n\
             hint:  run 'gateway kill-switch on' to re-establish it first\n"
        ),
        "the gate blocks and names the way; stderr: {stderr}"
    );
    assert_eq!(files(), before, "the rejection changes nothing");

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run; stderr: {stderr}");
    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "after `on`, `off` MUST run again; {stderr}");
}

/// The kill switch is ON, the state file is the genuine one from before (OFF), and then one byte of
/// the chain is changed: the reset reads OFF from the file. `off` HAS to be blocked all the same
/// until a deliberate `on`; the start and the gate call the previous state unknown, and the note
/// keeps what the file said. In [`ks_reset_must_block_silent_deactivation`] the file is the current
/// one.
#[test]
fn ks_reset_beside_an_older_genuine_state_must_block_silent_deactivation() {
    let passphrase = "a5-reset-older-state-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = home.join(AUDIT_FILE);
    put_the_state_of_init_beside_an_active_chain(home, passphrase);
    flip_last_record_hash(&audit_path);

    let (code, start) = spawn_start_until_exit(home, passphrase);
    assert_eq!(code, Some(1), "the start MUST abort: {start}");
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let chain = AuditStore::load_from_file(&audit_path, Some(&key)).expect("the new chain loads");
    assert_eq!(
        chain.records()[0].detail,
        reset_note("false", "0", &audit_path),
        "the note keeps what the file said"
    );
    let (code, _, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "fixture: audit reanchor: {stderr}");

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(&reset_gate_lines("unknown")),
        "the gate of the reset blocks and names the way; stderr: {stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
    assert_line(
        &start,
        "info: kill-switch state deleted (audit reset; previous state: unknown) — re-establish it \
         deliberately before use",
    );

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run; stderr: {stderr}");
    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "after `on`, `off` MUST run again; {stderr}");
}

/// A chain that says ON, with the state files deleted as `rm_json` and `rm_sig` say.
///
/// ⚠ Fixture trap: `kill-switch on` HAS to run BEFORE they are deleted, or the chain says nothing
/// and the gate has nothing to protect. There is NO reset of the audit, so there is no note for
/// `kill_switch::unresolved_ks_reset` to find either.
fn ks_active_then_remove(home: &Path, passphrase: &str, rm_json: bool, rm_sig: bool) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");

    let ks_json = home.join(KILL_SWITCH_FILE);
    let ks_sig = home.join(KILL_SWITCH_SIG_FILE);
    assert!(
        ks_json.exists() && ks_sig.exists(),
        "fixture: both KS files MUST exist after `on`"
    );
    if rm_json {
        std::fs::remove_file(&ks_json).expect("fixture: remove ks json");
    }
    if rm_sig {
        std::fs::remove_file(&ks_sig).expect("fixture: remove ks sig");
    }
}

/// `off --confirm` in the home `home`; returns the exit code and stderr.
fn ks_off(home: &Path, passphrase: &str) -> (i32, String) {
    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    (code, stderr)
}

/// The chain says ON, and BOTH state files are missing: `off` HAS to refuse.
///
/// ⚠ The exit code alone says little, since the command also ends with 1 because of an HMAC, the
/// root file or a lock. The message AND the missing file decide.
#[test]
fn ks_off_must_block_when_chain_active_and_both_files_gone() {
    let passphrase = "a3-both-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, true, true);

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(&state_gap_lines(
            "cannot read kill-switch json: file not found"
        )),
        "the gate blocks and names the way; stderr: {stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
}

/// Only the `.sig` is missing; a check that looks only at the `.json` would let this pass. With a
/// running daemon: `e2e_kill_switch_sig_only_deletion_fails_closed`.
#[test]
fn ks_off_must_block_when_only_sig_gone() {
    let passphrase = "a3-sig-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, false, true);

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(&state_gap_lines(
            "cannot read kill-switch sig: file not found"
        )),
        "the gate blocks and names the file; stderr: {stderr}"
    );
}

/// Only the `.json` is missing: each of the two files alone is enough to block.
#[test]
fn ks_off_must_block_when_only_json_gone() {
    let passphrase = "a3-json-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, true, false);

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(&state_gap_lines(
            "cannot read kill-switch json: file not found"
        )),
        "the gate blocks and names the file; stderr: {stderr}"
    );
}

/// The counterpart: if the chain says OFF, there is nothing to protect, and `off` HAS to work, also
/// without the files. So the gate does not simply always block.
#[test]
fn ks_off_must_stay_free_when_chain_inactive_and_files_gone() {
    let passphrase = "a3-inactive-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "fixture: the first `off`: {stderr}");

    std::fs::remove_file(home.join(KILL_SWITCH_FILE)).expect("fixture: remove ks json");
    std::fs::remove_file(home.join(KILL_SWITCH_SIG_FILE)).expect("fixture: remove ks sig");

    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(
        code, 0,
        "with an inactive chain the gate must NOT take hold; {stderr}"
    );
}

/// Writes the state `active` with the number `seq` into the state file of `home` without a key; the
/// signature next to it stays as it is.
fn tamper_with_the_state(home: &Path, active: bool, seq: u64) -> String {
    let forged = format!(r#"{{"active":{active},"seq":{seq}}}"#);
    std::fs::write(home.join(KILL_SWITCH_FILE), &forged).expect("fixture: forge the state");
    forged
}

/// The chain says ON, and somebody else has written OFF into the state file: `off` HAS to refuse
/// and name the signature as the reason, instead of overwriting the trace with a new state. File
/// and chain keep every byte, and a deliberate `on` leads back.
#[test]
fn ks_off_must_block_when_the_state_is_tampered() {
    let passphrase = "a4-tampered-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, false, false);
    let forged = tamper_with_the_state(home, false, 1);
    let chain = std::fs::read(home.join(AUDIT_FILE)).expect("fixture: chain");

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert!(
        stderr.contains(&state_gap_lines("signature verification failed")),
        "the gate blocks and names the signature; stderr: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(KILL_SWITCH_FILE)).expect("the state reads"),
        forged,
        "the rejection leaves the trace in place"
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("the chain reads"),
        chain,
        "the rejection books nothing"
    );

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run; stderr: {stderr}");
    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "after `on`, `off` MUST run again; {stderr}");
}

/// The counterpart for a falsified file: if the chain says OFF, `off` works, or whoever falsifies
/// the file would lock the operator out. The file says ON here, as far from the chain as it can be.
#[test]
fn ks_off_must_stay_free_when_chain_inactive_and_state_tampered() {
    let passphrase = "a4-inactive-tampered-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, false, false);
    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "fixture: the first `off`: {stderr}");
    tamper_with_the_state(home, true, 2);

    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(
        code, 0,
        "with an inactive chain the gate must NOT take hold; {stderr}"
    );
}

/// `on` is the way back also with missing files. Without it the gate for the state would lock the
/// operator out for good.
#[test]
fn ks_on_must_stay_free_when_files_gone() {
    let passphrase = "a3-on-free-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, true, true);

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "`on` MUST run; stderr: {stderr}");

    let (code, stderr) = ks_off(home, passphrase);
    assert_eq!(code, 0, "after `on`, `off` MUST run again; {stderr}");
}

/// `on` does not read the state file, so a broken one does not block the way to the safe side: `on`
/// replaces it with an active state and a valid signature.
///
/// ⚠ Fixture trap: the home HAS to be set up. Without the root file `on` fails because there is no
/// key, and the state file never matters.
#[test]
fn ks_on_must_stay_free_when_state_file_is_malformed() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");

    let ks_json = home.join(KILL_SWITCH_FILE);
    let ks_sig = home.join(KILL_SWITCH_SIG_FILE);
    std::fs::write(&ks_json, "corrupted!!!").expect("fixture: overwrite ks json");
    let vk = derive_test_ks_signing_key(home).verifying_key();
    let verified_state = || {
        crate::kill_switch::load_verified_state(
            &ks_json,
            &ks_sig,
            &vk,
            0,
            crate::kill_switch::KsSeqBinding::MonotonicAnchor,
        )
    };
    assert!(
        verified_state().is_err(),
        "fixture: the falsified state file must NOT verify"
    );

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "`on` MUST run; stderr: {stderr}");

    let (active, _seq) = verified_state().expect("after `on` the state MUST verify again");
    assert!(active, "after `on` the state MUST be active");
}

/// Falsifies the `record_hash` of the last line, so the load fails with `RecordHashMismatch` and
/// the start archives the chain as `corrupted.json`.
fn flip_last_record_hash(audit_path: &Path) {
    rewrite_last_audit_line(audit_path, |last| {
        let marker = "\"record_hash\":\"";
        let pos = last.find(marker).expect("fixture: record_hash must exist");
        let at = pos + marker.len();
        format!("{}X{}", &last[..at], &last[at..])
    });
}

/// TWO resets. The second one moves the note of the first into the archive. If it wrote no new one
/// because there are no files of the kill switch to delete, the live chain would say nothing,
/// `kill_switch::unresolved_ks_reset` would find nothing, and the gate for the reset would be
/// bypassed. After `audit reanchor`, `off` HAS to fail at that gate, with the previous state of the
/// second note (`unknown`).
///
/// ⚠ Fixture trap: the first archive is removed between the resets, or the second one would end
/// because the archive exists, and the attack would wrongly look impossible.
#[test]
fn ks_off_must_stay_blocked_after_double_reset() {
    let passphrase = "a3-double-reset-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = home.join(AUDIT_FILE);

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");

    flip_last_record_hash(&audit_path);
    let (code, out1) = spawn_start_until_exit(home, passphrase);
    assert_eq!(code, Some(1), "fixture: start 1 MUST abort: {out1}");
    assert_line(
        &out1,
        "info: kill-switch state deleted (audit reset; previous state: true) — re-establish it \
         deliberately before use",
    );
    std::fs::remove_file(audit_path.with_extension("corrupted.json"))
        .expect("fixture: remove the first archive");

    flip_last_record_hash(&audit_path);
    let (code, out2) = spawn_start_until_exit(home, passphrase);
    assert_eq!(code, Some(1), "fixture: start 2 MUST abort: {out2}");
    assert_line(
        &out2,
        "info: no kill-switch state present at audit reset (previous state: unknown) — \
         re-establish it deliberately before use",
    );

    let (code, _, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "fixture: audit reanchor: {stderr}");

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(
        code, 0,
        "after two resets `off` MUST stay refused; {stderr}"
    );
    assert!(
        stderr.contains(&reset_gate_lines("unknown")),
        "the gate of the reset MUST block (not another gate); stderr: {stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
}

/// In a home that is SET UP a missing audit file is a sign of manipulation: without the chain
/// nothing says that the kill switch is on, and `off` would work. The load refuses the deleted
/// chain because of the tail anchor, before a gate of the kill switch judges. The message never
/// advises `init`, which accepts only an empty directory; it names only the backup, since
/// `audit reanchor` refuses an empty chain.
///
/// ⚠ Fixture trap: the chain HAS to disappear AFTER `kill-switch on`, or `on` itself would fail
/// because of the tail anchor.
#[test]
fn ks_off_must_block_when_chain_file_gone() {
    let passphrase = "a3b-chain-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, true, true);
    std::fs::remove_file(home.join(AUDIT_FILE)).expect("fixture: remove audit chain");

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: audit chain corrupted: {}",
            empty_chain_behind_its_tail_anchor(2)
        ),
    );
    for advice in ["gateway init", "re-initialize"] {
        assert!(
            !stderr.contains(advice),
            "the message must never advise `init` ({advice:?}); stderr: {stderr}"
        );
    }
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
}

/// The attacker deletes the config TOO: the home counts as incomplete then, and `off` refuses
/// before a key is derived, so a missing `config.toml` does not free the kill switch
/// (`cli_util.rs::examine_initialization`).
#[test]
fn ks_off_must_block_when_chain_and_config_gone() {
    let passphrase = "a3b-config-gone-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    ks_active_then_remove(home, passphrase, true, true);
    std::fs::remove_file(home.join(AUDIT_FILE)).expect("fixture: remove audit chain");
    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config");

    let (code, stderr) = ks_off(home, passphrase);
    assert_ne!(code, 0, "`off` MUST be refused; {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: gateway home is incomplete (missing: {CONFIG_FILE}): {}",
            home.display()
        ),
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the rejection must write NO state"
    );
}
