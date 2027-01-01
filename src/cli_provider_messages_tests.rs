//! The exact words for the operator: steps, reasons of a rollback, refusals and codes, and the
//! lines about what is left behind.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod messages`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

/// The line of `add`, `remove` and `pin` after a save of the anchor that did not finish: the hint
/// about `policy confirm` only follows if the chain on the disk does not have the anchor. A control
/// character in the cause appears as hex text.
#[test]
fn an_anchor_save_error_names_the_confirm_only_for_an_unwritten_chain() {
    let cause = || crate::audit::AuditError::IoError("disk \u{1b}full (fixture)".to_string());
    let ((), unwritten) = crate::report::capture_direct(|| {
        super::report_anchor_save(&crate::audit::SaveError::Unwritten(cause()))
    });
    assert_eq!(
        unwritten,
        [
            (
                crate::report::Stream::Stderr,
                "error: policy anchor: audit chain not written: I/O error: disk 0x1bfull (fixture)"
                    .to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  policy is newer than the audit chain — run 'gateway policy confirm'"
                    .to_string()
            ),
        ]
    );
    let ((), unfinished) = crate::report::capture_direct(|| {
        super::report_anchor_save(&crate::audit::SaveError::Unfinished(cause()))
    });
    assert_eq!(
        unfinished,
        [(
            crate::report::Stream::Stderr,
            "error: policy anchor: audit chain written, not completed: I/O error: disk 0x1bfull \
             (fixture)"
                .to_string()
        )]
    );
}

/// The lines of an `add` that failed: a warning before the error if the save of the records of the
/// secret store did not finish, and after it the way to the key if that is stored. Without both
/// there is only the error.
#[test]
fn an_add_failure_names_the_records_the_error_and_the_stored_key() {
    let failed = super::ChangeFailed {
        stage: super::ChangeWriteStage::Written(super::WrittenStage::StoreSecret),
        detail: "the cause".into(),
        left: super::SecretLeft {
            stored: true,
            audit_save_failed: Some(
                "audit chain not written: I/O error: disk full (fixture)".into(),
            ),
        },
    };
    let ((), lines) = crate::report::capture_direct(|| super::report_change_failure(&failed));
    assert_eq!(
        lines,
        [
            (
                crate::report::Stream::Stderr,
                "warning: secret store records: audit chain not written: I/O error: disk full \
                 (fixture)"
                    .to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "error: store API key: the cause".to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  the api key IS stored - 'gateway secret list' shows it; remove it with \
                 'gateway secret delete <name>'"
                    .to_string()
            ),
        ]
    );

    let bare = super::ChangeFailed {
        stage: super::ChangeWriteStage::Written(super::WrittenStage::WritePolicy),
        detail: "the cause".into(),
        left: super::SecretLeft::default(),
    };
    let ((), lines) = crate::report::capture_direct(|| super::report_change_failure(&bare));
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: write policy: the cause".to_string()
        )]
    );
}

/// The lines about everything that `remove` can leave behind, with the way out. A deletion whose
/// record did not finish names only its cause, and a save after it that did not finish names the
/// records of the secret store. A control character in a cause appears as hex text.
#[test]
fn each_remove_rest_names_its_error_and_the_way_out() {
    use super::ChangeWarning as W;
    let cases: [(W, &[&str]); 5] = [
        (
            W::AuditSave(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::IoError("disk full (fixture)".to_string()),
            )),
            &[
                "error: policy anchor: audit chain not written: I/O error: disk full (fixture)",
                "hint:  policy is newer than the audit chain — run 'gateway policy confirm'",
            ],
        ),
        (
            W::SecretDelete("the \u{1b}cause".to_string()),
            &[
                "error: secret delete failed: the 0x1bcause",
                "hint:  'gateway secret list' shows the leftover entry; remove it with 'gateway \
                 secret delete <name>'",
            ],
        ),
        (
            W::SecretDeleteStoreLost("the \u{1b}cause".to_string()),
            &[
                "error: secret delete failed: the 0x1bcause",
                "hint:  then remove the leftover entry with 'gateway secret delete <name>'",
            ],
        ),
        (
            W::SecretDeleteAuditIncomplete("the \u{1b}cause".to_string()),
            &["error: secret delete: the 0x1bcause"],
        ),
        (
            W::AuditSaveAfterDelete("the \u{1b}cause".to_string()),
            &["error: secret store records: the 0x1bcause"],
        ),
    ];
    for (warning, expected) in &cases {
        let ((), lines) = crate::report::capture_direct(|| super::report_change_rest(warning));
        let expected: Vec<(crate::report::Stream, String)> = expected
            .iter()
            .map(|text| (crate::report::Stream::Stderr, text.to_string()))
            .collect();
        assert_eq!(lines, expected, "{}", warning.code());
    }
}

/// A yes-or-no question names no as its default, since Enter alone is a no: no source of the program
/// has the mark that leaves the default open, and the mark that names it always ends a text with
/// one space behind it.
/// Fixture trap: the cell sees a mark and not a question; one without any mark is not found here.
#[test]
fn no_question_of_the_program_leaves_its_default_open() {
    let open = ["[y/", "n]"].concat();
    let named = ["[y/", "N]"].concat();
    let sources = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
        .expect("the sources are readable");
    let mut asked = 0;
    for source in sources {
        let path = source.expect("an entry of the directory").path();
        assert!(!path.is_dir(), "fixture: a folder the cell does not read");
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let of_a_cell = name.ends_with("_tests.rs") || name == "cli_test_helpers.rs";
        if of_a_cell || path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("the source is readable");
        assert!(
            !text.contains(&open),
            "{name}: a question without a default"
        );
        for (at, _) in text.match_indices(&named) {
            let after = text.get(at + named.len()..).unwrap_or_default();
            assert!(after.starts_with(" \""), "{name}: {after:.20}");
            asked += 1;
        }
    }
    assert_eq!(asked, 19, "control: the questions are found");
}

/// The words that the command AND the daemon print, and the reason of a rollback for each step.
///
/// ⛔ Not every error on whose way they appear has a cell with the built program, so all of them are
/// here.
///
/// ⛔ The three fns `*_slot` make a new variant without a place in the table an error of the
/// compiler, as `wire_routes_tests.rs::action_table_slot` does.
#[test]
fn remove_stage_words_and_rollback_reasons_are_pinned() {
    use super::{ChangeWarning as W, ChangeWriteStage as WS, RemoveStage as S, WrittenStage as WR};

    fn plan_slot(s: S) -> usize {
        match s {
            S::PolicySerialization => 0,
            S::PolicyRoundtrip => 1,
            S::Consistency => 2,
            S::PolicyHash => 3,
            S::FileSize => 4,
        }
    }
    let plan_words: [(S, &str); 5] = [
        (S::PolicySerialization, "policy serialization"),
        (S::PolicyRoundtrip, "policy roundtrip failed"),
        (S::Consistency, "consistency"),
        (S::PolicyHash, "policy hash failed"),
        (S::FileSize, "file too large"),
    ];
    for (i, (stage, word)) in plan_words.iter().enumerate() {
        assert_eq!(
            plan_slot(*stage),
            i,
            "{stage:?} is at the wrong place in the table"
        );
        assert_eq!(
            super::remove_invalid_message(*stage, "the cause"),
            format!("{word}: the cause"),
            "{stage:?}"
        );
    }

    fn write_slot(s: WS) -> usize {
        match s {
            WS::AnchorCheck => 0,
            WS::BackupConfig => 1,
            WS::BackupPolicy => 2,
            WS::Written(WR::StoreSecret) => 3,
            WS::Written(WR::AnchorRecheck) => 4,
            WS::Written(WR::WritePolicy) => 5,
            WS::Written(WR::WriteConfig) => 6,
            WS::Written(WR::AuditAppend) => 7,
            WS::Written(WR::AnchorConflict) => 8,
        }
    }
    // The word AND the reason of the rollback. The check of the anchor and the two backups end
    // BEFORE any change, so there is no rollback, and `None` is right.
    let write_words: [(WS, &str, Option<&str>); 9] = [
        (WS::AnchorCheck, "policy anchor", None),
        (WS::BackupConfig, "backup config", None),
        (WS::BackupPolicy, "backup policy", None),
        (
            WS::Written(WR::StoreSecret),
            "store API key",
            Some("STORE_FAILED"),
        ),
        (
            WS::Written(WR::AnchorRecheck),
            "policy anchor",
            Some("ANCHOR_FAILED"),
        ),
        (
            WS::Written(WR::WritePolicy),
            "write policy",
            Some("POLICY_WRITE_FAILED"),
        ),
        (
            WS::Written(WR::WriteConfig),
            "write config",
            Some("CONFIG_WRITE_FAILED"),
        ),
        (
            WS::Written(WR::AuditAppend),
            "audit append failed",
            Some("ANCHOR_FAILED"),
        ),
        (
            WS::Written(WR::AnchorConflict),
            "audit save failed",
            Some("ANCHOR_FAILED"),
        ),
    ];
    for (i, (stage, word, reason)) in write_words.iter().enumerate() {
        assert_eq!(
            write_slot(*stage),
            i,
            "{stage:?} is at the wrong place in the table"
        );
        assert_eq!(stage.label(), *word, "{stage:?}");
        assert_eq!(
            stage
                .rollback_reason()
                .map(crate::audit::AuditReason::as_str),
            *reason,
            "{stage:?}"
        );
    }

    fn warn_slot(w: &W) -> usize {
        match w {
            W::AuditSave(_) => 0,
            W::SecretDelete(_) => 1,
            W::AuditSaveAfterDelete(_) => 2,
            W::SecretDeleteAuditIncomplete(_) => 3,
            W::SecretDeleteStoreLost(_) => 4,
        }
    }
    // The variant for a rollback has THE SAME code as any failed deletion, since the secret is left
    // in both cases; only the command names another way out.
    let warnings: [(W, &str); 5] = [
        (
            W::AuditSave(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::IoError(String::new()),
            )),
            "audit_save_failed",
        ),
        (W::SecretDelete(String::new()), "secret_delete_failed"),
        (
            W::AuditSaveAfterDelete(String::new()),
            "audit_save_after_delete_failed",
        ),
        (
            W::SecretDeleteAuditIncomplete(String::new()),
            "secret_delete_audit_incomplete",
        ),
        (
            W::SecretDeleteStoreLost(String::new()),
            "secret_delete_failed",
        ),
    ];
    for (i, (warning, code)) in warnings.iter().enumerate() {
        assert_eq!(
            warn_slot(warning),
            i,
            "{code} is at the wrong place in the table"
        );
        assert_eq!(warning.code(), *code);
    }
}

/// The words of `add`: a failure with the reason of the rollback and what is left, for the command
/// and the daemon, and the refusals of plan and request, for the route and the record. As in
/// [`remove_stage_words_and_rollback_reasons_are_pinned`], which has the steps, a new variant
/// without a place in the table is an error of the compiler.
///
/// The lines of `gateway add` are also checked with the built program, and the words of
/// `AddRejected::message` in the `detail` of the answer over the socket.
#[test]
fn add_stage_words_rollback_reasons_and_codes_are_pinned() {
    use super::{
        AddPlanRejected as P, AddRejected as R, ChangeWarning as W, ChangeWriteStage as WS,
        RemoveStage as S, WrittenStage as WR,
    };

    // The failure: step and cause are ONE message, and what is left is a FIELD.
    let failed = super::ChangeFailed {
        stage: WS::Written(WR::StoreSecret),
        detail: "the cause".into(),
        left: super::SecretLeft {
            stored: true,
            audit_save_failed: None,
        },
    };
    assert_eq!(failed.message(), "store API key: the cause");
    assert_eq!(failed.rollback_reason(), Some("STORE_FAILED"));
    assert_eq!(
        failed.leftovers(),
        vec!["provider_secret_stored".to_string()]
    );
    assert!(failed.secret_stored());
    assert_eq!(failed.audit_save_failed(), None);
    let failed = super::ChangeFailed {
        stage: WS::Written(WR::WritePolicy),
        detail: "the cause".into(),
        left: super::SecretLeft {
            stored: false,
            audit_save_failed: Some("the save".into()),
        },
    };
    assert!(
        failed.leftovers().is_empty(),
        "without a write to the store nothing is left behind"
    );
    assert!(!failed.secret_stored());
    assert_eq!(failed.audit_save_failed(), Some("the save"));

    fn reject_slot(r: &R) -> usize {
        match r {
            R::Plan(P::NotAbsent { .. }) => 0,
            R::DescriptorConflict => 1,
            R::DescriptorMissing => 2,
            R::Plan(P::DescriptorInvalid(_)) => 3,
            R::KeyMissing => 4,
            R::KeyUnexpected => 5,
            R::Plan(P::NoRoleBinding) => 6,
            R::Plan(P::NotPublic { .. }) => 7,
            R::Plan(P::Invalid { .. }) => 8,
        }
    }
    let present = super::PolicyParts::for_test(true, false, true);
    // The variant, its place, the words of the daemon, and whether the request was bad.
    let rejects: [(R, usize, &str, bool); 10] = [
        (
            R::Plan(P::NotAbsent {
                present,
                partial: false,
            }),
            0,
            "provider is already fully configured",
            false,
        ),
        (
            R::Plan(P::NotAbsent {
                present,
                partial: true,
            }),
            0,
            "provider is partially configured in policy",
            false,
        ),
        (
            R::DescriptorConflict,
            1,
            "provider is known here - a descriptor must not be supplied",
            true,
        ),
        (
            R::DescriptorMissing,
            2,
            "unknown provider - a descriptor is required",
            true,
        ),
        (
            R::Plan(P::DescriptorInvalid("the cause".into())),
            3,
            "descriptor: the cause",
            true,
        ),
        (R::KeyMissing, 4, "this provider needs an api key", true),
        (
            R::KeyUnexpected,
            5,
            "this provider takes no api key - none must be supplied",
            true,
        ),
        (
            R::Plan(P::NoRoleBinding),
            6,
            "no active role binding for this subject",
            false,
        ),
        (
            R::Plan(P::NotPublic {
                host: "localhost".into(),
                port: 443,
            }),
            7,
            "target localhost:443 is not public - the policy allows only public targets \
             (allow_non_public_ips)",
            false,
        ),
        (
            R::Plan(P::Invalid {
                stage: S::Consistency,
                detail: "the cause".into(),
            }),
            8,
            "consistency: the cause",
            false,
        ),
    ];
    for (rejected, slot, word, bad_request) in &rejects {
        assert_eq!(
            reject_slot(rejected),
            *slot,
            "{word}: the wrong place in the table"
        );
        assert_eq!(rejected.message(), *word);
        assert_eq!(rejected.is_bad_request(), *bad_request, "{word}");
    }

    assert_eq!(
        W::AuditSave(crate::audit::SaveError::Unwritten(
            crate::audit::AuditError::IoError(String::new())
        ))
        .code(),
        "audit_save_failed"
    );
}
