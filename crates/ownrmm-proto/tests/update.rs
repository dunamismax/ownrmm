//! The fixtures of the agent's own update (`docs/spec/self-update.md`, `UP-n`).
#![expect(clippy::expect_used, reason = "helpers read fixed, valid files")]

use std::collections::BTreeSet;

use ownrmm_proto::channel::UpdateState;
use ownrmm_proto::encoding::{FixedBytes, Sha256Hex, Version};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest, verify_manifest};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use ownrmm_proto::update::{
    Boot, Found, HEALTH_DEADLINE_MS, HEALTHY_RUN_MS, Installer, NO_PREDECESSOR, Outcome, Program, RollbackReason,
    SelfCheckAnswer, Step, TransactionState, UpdateFailure, UpdateRecord, UpdateRefusal, recover,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Manifests {
    target: String,
    trusted: Vec<FixedBytes<32>>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    installed: Version,
    retired: Vec<String>,
    barred: Option<Version>,
    manifest: Envelope,
    by_itself: Option<String>,
    answer: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    states: Vec<String>,
    boots: Vec<String>,
    programs: Vec<String>,
    does: String,
    state: Option<Written>,
    reason: Option<String>,
    bars: Bars,
}

#[derive(Debug, Deserialize, PartialEq, Clone, Copy)]
#[serde(untagged)]
enum Bars {
    Decided(bool),
    AsRecorded(AsRecorded),
    Open(()),
}

#[derive(Debug, Deserialize, PartialEq, Clone, Copy)]
#[serde(untagged)]
enum Written {
    Is(UpdateState),
    AsRecorded(AsRecorded),
}

#[derive(Debug, Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum AsRecorded {
    AsRecorded,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithoutACopy {
    programs: Vec<String>,
    does: String,
    state: Option<UpdateState>,
    reason: Option<String>,
    bars: Option<bool>,
}

#[derive(Deserialize)]
struct Recovery {
    rows: Vec<Row>,
    without_a_copy: Vec<WithoutACopy>,
}

fn manifests() -> Manifests {
    serde_json::from_str(include_str!("../fixtures/update/manifests.json")).expect("manifests.json")
}

fn recovery() -> Recovery {
    serde_json::from_str(include_str!("../fixtures/update/recovery.json")).expect("recovery.json")
}

fn is_a<T: DeserializeOwned>(name: &str) -> bool {
    serde_json::from_value::<T>(name.into()).is_ok()
}

#[test]
fn up_6_every_manifest_gets_the_answer_that_node_expects() {
    let fixture = manifests();
    let trusted: Vec<PublicKey> = fixture
        .trusted
        .iter()
        .map(|bytes| PublicKey::from_bytes(KeyFamily::Release, &bytes.0).expect("a key"))
        .collect();
    for case in &fixture.cases {
        let answer = verify_manifest(&case.manifest, &trusted, case.installed, &fixture.target);
        assert_eq!(answer.err().map(|error| error.reason().to_owned()), case.by_itself, "{}", case.name);
        let answer = remembering(case).check(&case.manifest, &trusted, case.installed, &fixture.target);
        assert_eq!(answer.as_ref().err().map(|refused| refused.reason.to_owned()), case.answer, "{}", case.name);
        // UP-6: a version is named only once a key that is good here has signed it.
        let named = answer.err().is_none_or(|refused| refused.version != Version::new(0, 0, 0));
        let unsigned = ["signature", "untrusted_key", "retired_key", "malformed", "format"];
        assert_eq!(named, !case.answer.as_deref().is_some_and(|reason| unsigned.contains(&reason)), "{}", case.name);
        // What the PC remembers only ever refuses more, and with a name of its own (UP-3, UP-4).
        if case.answer != case.by_itself {
            assert!(case.answer.as_deref().is_some_and(is_a::<UpdateRefusal>), "{}", case.name);
            assert!(!case.retired.is_empty() || case.barred.is_some(), "{}", case.name);
        }
    }
}

/// The record of a PC that has retired and barred what the case says.
fn remembering(case: &Case) -> UpdateRecord {
    let mut record = UpdateRecord::default();
    record.retire(&case.retired).expect("room");
    if let Some(barred) = case.barred {
        record.bar(barred);
    }
    record
}

#[test]
fn up_6_a_release_that_retires_more_keys_than_there_is_room_for_is_refused_last() {
    let key = SigningKey::from_seed(KeyFamily::Release, &[1; 32]);
    let mut manifest = ReleaseManifest {
        format: 1,
        version: Version::new(1, 6, 0),
        target_triple: "x86_64-pc-windows-msvc".to_owned(),
        sha256: Sha256Hex::of(b"the release file"),
        size_bytes: 1,
        min_version: Version::new(1, 0, 0),
        created_ms: 1,
        retired_keys: vec!["00000000000000aa".to_owned(), "00000000000000ab".to_owned()],
    };
    let mut record = UpdateRecord::default();
    let many: Vec<String> = (0..31).map(|number| format!("{number:016x}")).collect();
    record.retire(&many).expect("room");
    let check = |record: &UpdateRecord, manifest: &ReleaseManifest| {
        let envelope = sign_manifest(&key, manifest).expect("signs");
        record
            .check(&envelope, &[key.public_key()], Version::new(1, 5, 0), &manifest.target_triple)
            .map(|_| ())
            .map_err(|refused| refused.reason)
    };
    assert_eq!(check(&record, &manifest), Err("record_full"));
    record.bar(Version::new(1, 6, 0));
    assert_eq!(check(&record, &manifest), Err("previously_failed"));
    manifest.version = Version::new(1, 7, 0);
    manifest.retired_keys.pop();
    assert_eq!(check(&record, &manifest), Ok(()));
}

#[test]
fn pr_102_every_reason_has_the_name_it_is_written_with() {
    for refusal in UpdateRefusal::ALL {
        assert_eq!(serde_json::to_value(refusal).expect("a name"), refusal.reason());
    }
    for failure in UpdateFailure::ALL {
        assert_eq!(serde_json::to_value(failure).expect("a name"), failure.reason());
    }
    for reason in RollbackReason::ALL {
        assert_eq!(serde_json::to_value(reason).expect("a name"), reason.reason());
    }
}

/// The function's answer in the words of `recovery.json`.
fn in_words(step: Step) -> (&'static str, Option<UpdateState>, Option<&'static str>, Option<bool>) {
    let with = |does, outcome: Outcome| (does, Some(outcome.state()), outcome.reason(), Some(outcome.bars()));
    match step {
        Step::Swap => ("swap", None, None, None),
        Step::Watch => ("watch", None, None, None),
        Step::Quarantine => ("quarantine", None, None, None),
        Step::End(Outcome::InstalledWithoutPredecessor) => with("keep", Outcome::InstalledWithoutPredecessor),
        Step::End(outcome) => with("end", outcome),
        Step::PutBack(outcome) => with("put_back", outcome),
        Step::Leave | Step::WaitForInstaller => panic!("{step:?} is asked before the table"),
    }
}

#[test]
fn up_25_the_function_gives_the_answer_of_every_line() {
    let table = recovery();
    let recorded = Outcome::RolledBack(RollbackReason::TimeoutAck);
    let mut compared = 0;
    let states = TransactionState::ALL.map(Some).into_iter().chain([None]);
    for state in states {
        let name = state.map_or("unreadable".to_owned(), |state| {
            serde_json::to_value(state).expect("a name").as_str().expect("a text").to_owned()
        });
        for (boot, boot_name) in [(Boot::Same, "same"), (Boot::Another, "another")] {
            for (program, program_name) in [
                (Program::Predecessor, "predecessor"),
                (Program::Candidate, "candidate"),
                (Program::Other, "other"),
                (Program::Nothing, "none"),
            ] {
                let has = |list: &[String], name: &str| list.iter().any(|entry| entry == name);
                let row = table
                    .rows
                    .iter()
                    .find(|row| {
                        has(&row.states, &name) && has(&row.boots, boot_name) && has(&row.programs, program_name)
                    })
                    .expect("a row");
                let found = Found {
                    is_over: false,
                    agent_is_installed: true,
                    state,
                    recorded: Some(recorded),
                    boot,
                    program,
                    installer: Installer::Idle,
                    package_took_over: false,
                    has_a_copy: true,
                };
                let expected = (
                    row.does.as_str(),
                    row.state.map(|outcome| match outcome {
                        Written::Is(state) => state,
                        Written::AsRecorded(_) => recorded.state(),
                    }),
                    row.reason.as_deref().map(|reason| if reason == "as_recorded" { "timeout_ack" } else { reason }),
                    match row.bars {
                        Bars::Decided(bars) => Some(bars),
                        Bars::AsRecorded(_) => Some(true),
                        Bars::Open(()) => None,
                    },
                );
                assert_eq!(in_words(recover(&found)), expected, "{name}, {boot_name} boot, {program_name}");
                let without = Found { has_a_copy: false, ..found };
                if row.does == "put_back" {
                    let row = table.without_a_copy.iter().find(|row| has(&row.programs, program_name)).expect("a row");
                    let expected = (row.does.as_str(), row.state, row.reason.as_deref(), row.bars);
                    assert_eq!(in_words(recover(&without)), expected, "{name}, {program_name}, no copy");
                } else {
                    assert_eq!(recover(&without), recover(&found), "a copy is not needed: {name}, {program_name}");
                }
                compared += 1;
            }
        }
    }
    assert_eq!(compared, 8 * 2 * 4);
}

#[test]
fn up_4_the_signing_side_refuses_what_an_agent_would() {
    let key = SigningKey::from_seed(KeyFamily::Release, &[1; 32]);
    let other = SigningKey::from_seed(KeyFamily::Release, &[2; 32]).public_key().key_id();
    let signs = |retired_keys: Vec<String>| {
        let manifest = ReleaseManifest {
            format: 1,
            version: Version::new(1, 6, 0),
            target_triple: "x86_64-pc-windows-msvc".to_owned(),
            sha256: Sha256Hex::of(b"the release file"),
            size_bytes: 1,
            min_version: Version::new(1, 0, 0),
            created_ms: 1,
            retired_keys,
        };
        sign_manifest(&key, &manifest).is_ok()
    };
    assert!(signs(vec![]));
    assert!(signs(vec![other.clone()]));
    assert!(!signs(vec![key.public_key().key_id()]));
    assert!(!signs(vec![other.clone(), other.clone()]));
    assert!(!signs(vec![other.to_uppercase()]) || other == other.to_uppercase());
    assert!(!signs(vec!["short".to_owned()]));
    let many = |count: usize| (0..count).map(|n| format!("{n:016x}")).collect::<Vec<_>>();
    assert!(signs(many(8)));
    assert!(!signs(many(9)));
}

#[test]
fn up_25_the_table_has_one_answer_for_every_case_and_every_row_is_reached() {
    let table = recovery();
    let mut states: Vec<String> = TransactionState::ALL
        .iter()
        .map(|state| serde_json::to_value(state).expect("a name").as_str().expect("a text").to_owned())
        .collect();
    states.push("unreadable".to_owned());
    let mut reached = BTreeSet::new();
    for state in &states {
        for boot in ["same", "another"] {
            for program in ["predecessor", "candidate", "other", "none"] {
                let has = |list: &[String], name: &str| list.iter().any(|entry| entry == name);
                let fits: Vec<usize> = (0..table.rows.len())
                    .filter(|&index| {
                        let row = &table.rows[index];
                        has(&row.states, state) && has(&row.boots, boot) && has(&row.programs, program)
                    })
                    .collect();
                assert_eq!(fits.len(), 1, "{state}, {boot} boot, {program}: rows {fits:?}");
                reached.extend(fits);
            }
        }
    }
    assert_eq!(reached.len(), table.rows.len(), "a row that nothing reaches");
}

#[test]
fn up_25_no_row_breaks_a_rule() {
    for row in recovery().rows {
        let only = |name: &str| row.programs.iter().all(|program| program == name);
        let has_state = |name: &str| row.states.iter().any(|state| state == name);
        match row.does.as_str() {
            // Only from a boot in which it was laid ready, and only over the predecessor.
            "swap" => assert!(only("predecessor") && has_state("prepared") && row.boots == ["same"], "{row:?}"),
            // UP-17, UP-22: one deadline, and none left after a restart.
            "watch" => assert!(only("candidate") && has_state("probation") && row.boots == ["same"], "{row:?}"),
            // UP-23: an update ends only over a program that was checked.
            "end" => assert!(only("predecessor") || only("candidate"), "{row:?}"),
            "put_back" => assert!(!row.programs.iter().any(|program| program == "predecessor"), "{row:?}"),
            other => panic!("{other} is not in UP-25"),
        }
        let goes_on = matches!(row.does.as_str(), "swap" | "watch");
        assert_eq!(goes_on, row.state.is_none() && row.bars == Bars::Open(()), "{row:?}");
        match row.state {
            // UP-15: the candidate stays only when that was written down.
            Some(Written::Is(UpdateState::Installed)) => {
                assert!(has_state("committed") && only("candidate") && row.reason.is_none(), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(false), "{row:?}");
            }
            // UP-21: every rollback bars, and a failure without a start never does.
            Some(Written::Is(UpdateState::RolledBack)) => {
                let reason = row.reason.as_deref().expect("a reason");
                assert!(is_a::<RollbackReason>(reason), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(true), "{row:?}");
            }
            Some(Written::Is(UpdateState::Failed)) => {
                assert!(row.reason.as_deref().is_some_and(is_a::<UpdateFailure>), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(false), "{row:?}");
                assert!(!has_state("probation"), "{row:?}");
            }
            None => {}
            // What a rollback was for was written down before it began, whichever of the two it is.
            Some(Written::AsRecorded(_)) => {
                assert!(has_state("restoring") && row.states.len() == 3, "{row:?}");
                assert_eq!(row.reason.as_deref(), Some("as_recorded"), "{row:?}");
                assert_eq!(row.bars, Bars::AsRecorded(AsRecorded::AsRecorded), "{row:?}");
            }
            Some(Written::Is(other)) => panic!("{other:?} is not an outcome: {row:?}"),
        }
    }
}

#[test]
fn up_23_without_a_copy_a_checked_candidate_stays_and_nothing_else_is_started() {
    let without = recovery().without_a_copy;
    let programs: Vec<&str> = without.iter().flat_map(|row| row.programs.iter().map(String::as_str)).collect();
    assert_eq!(programs, ["candidate", "other", "none"]);
    for row in &without {
        if row.does == "keep" {
            assert_eq!(row.programs, ["candidate"]);
            assert_eq!((row.state, row.bars), (Some(UpdateState::Installed), Some(false)));
            assert_eq!(row.reason.as_deref(), Some(NO_PREDECESSOR));
        } else {
            assert_eq!((row.does.as_str(), row.state, row.bars), ("quarantine", None, None));
            assert_eq!(row.reason, None);
        }
    }
}

#[test]
fn up_3_up_9_the_fuzzers_seeds_are_what_the_decoders_accept() {
    let record = UpdateRecord::from_bytes(include_bytes!("../fuzz/seeds/update-record.json")).expect("a record");
    assert_eq!((record.barred(), record.failed_swaps()), (Some(Version::new(1, 6, 0)), 1));
    let answer =
        SelfCheckAnswer::from_bytes(include_bytes!("../fuzz/seeds/update-self-check.json")).expect("an answer");
    assert_eq!(answer.unreadable, ["journal"]);
}

#[test]
fn up_17_the_deadline_is_ninety_seconds_and_the_shortest_run_fits_into_it() {
    assert_eq!(HEALTH_DEADLINE_MS, 90_000);
    assert_eq!(HEALTHY_RUN_MS, 30_000);
}
