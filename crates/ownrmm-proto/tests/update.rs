//! The fixtures of the agent's own update (`docs/spec/self-update.md`, `UP-n`).
#![expect(clippy::expect_used, reason = "helpers read fixed, valid files")]

use std::collections::BTreeSet;

use ownrmm_proto::channel::UpdateState;
use ownrmm_proto::encoding::{FixedBytes, Sha256Hex, Version};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest, verify_manifest};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use ownrmm_proto::update::{
    HEALTH_DEADLINE_MS, HEALTHY_RUN_MS, NO_PREDECESSOR, RollbackReason, TransactionState, UpdateFailure, UpdateRefusal,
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
    state: Option<Outcome>,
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
enum Outcome {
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
        // What the PC remembers only ever refuses more, and with a name of its own (UP-3, UP-4).
        if case.answer != case.by_itself {
            assert!(case.answer.as_deref().is_some_and(is_a::<UpdateRefusal>), "{}", case.name);
            assert!(!case.retired.is_empty() || case.barred.is_some(), "{}", case.name);
        }
    }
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
            Some(Outcome::Is(UpdateState::Installed)) => {
                assert!(has_state("committed") && only("candidate") && row.reason.is_none(), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(false), "{row:?}");
            }
            // UP-21: every rollback bars, and a failure without a start never does.
            Some(Outcome::Is(UpdateState::RolledBack)) => {
                let reason = row.reason.as_deref().expect("a reason");
                assert!(is_a::<RollbackReason>(reason), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(true), "{row:?}");
            }
            Some(Outcome::Is(UpdateState::Failed)) => {
                assert!(row.reason.as_deref().is_some_and(is_a::<UpdateFailure>), "{row:?}");
                assert_eq!(row.bars, Bars::Decided(false), "{row:?}");
                assert!(!has_state("probation"), "{row:?}");
            }
            None => {}
            // What a rollback was for was written down before it began, whichever of the two it is.
            Some(Outcome::AsRecorded(_)) => {
                assert!(has_state("restoring") && row.states.len() == 3, "{row:?}");
                assert_eq!(row.reason.as_deref(), Some("as_recorded"), "{row:?}");
                assert_eq!(row.bars, Bars::AsRecorded(AsRecorded::AsRecorded), "{row:?}");
            }
            Some(Outcome::Is(other)) => panic!("{other:?} is not an outcome: {row:?}"),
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
fn up_17_the_deadline_is_ninety_seconds_and_the_shortest_run_fits_into_it() {
    assert_eq!(HEALTH_DEADLINE_MS, 90_000);
    assert_eq!(HEALTHY_RUN_MS, 30_000);
}
