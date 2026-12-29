//! Pure unit tests for patch compliance, latency targets, and device states (`WU-103`–`WU-107`, `WU-112`, `Q-125`).

use ownrmm_policy::{
    DevicePatchState, DevicePatchStateInput, LatencyBucket, LatencySummary, MissingUpdateFact, OutOfServicingReason,
    OutsideReason, PATCH_DAY_MS, PatchEvidenceState, PatchLatencyTargets, ServicingStatus, StoredReleaseEvidence,
    StoredReleaseEvidenceKind, UnknownServicingReason, UpdateLatencyInput, classify_patch_device_state,
    classify_update_latency, effective_release_ms, latency_days_rounded_up, select_best_release_evidence,
};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::{
    Classification, IncompleteReason, Moment, OutcomeState, PatchRestart, PatchSeverity, RestartCause, RestartReport,
    RestartState, SourceKind, UpdateManager, is_in_scope,
};

const T0: u64 = 1_800_000_000_000;

fn published(at_ms: u64) -> Option<StoredReleaseEvidence> {
    Some(StoredReleaseEvidence { kind: StoredReleaseEvidenceKind::Published, at_ms })
}

fn server_deployed(at_ms: u64) -> Option<StoredReleaseEvidence> {
    Some(StoredReleaseEvidence { kind: StoredReleaseEvidenceKind::ServerDeployed, at_ms })
}

fn ms_dated(at_ms: u64) -> Option<StoredReleaseEvidence> {
    Some(StoredReleaseEvidence { kind: StoredReleaseEvidenceKind::MicrosoftDated, at_ms })
}

#[test]
fn wu_103_in_scope_excludes_feature_updates_definitions_optional_and_beta() {
    assert!(is_in_scope(Classification::SecurityUpdates, None, false, false));
    assert!(is_in_scope(Classification::CriticalUpdates, None, false, false));
    assert!(is_in_scope(Classification::Unknown, None, false, false));
    assert!(is_in_scope(Classification::Tools, Some(PatchSeverity::Critical), false, false));
    // Feature updates (`upgrades`) never count even with a severity.
    assert!(!is_in_scope(Classification::Upgrades, Some(PatchSeverity::Critical), false, false));
    assert!(!is_in_scope(Classification::DefinitionUpdates, None, false, false));
    assert!(!is_in_scope(Classification::SecurityUpdates, Some(PatchSeverity::Critical), true, false));
    assert!(!is_in_scope(Classification::SecurityUpdates, Some(PatchSeverity::Critical), false, true));
}

#[test]
fn wu_105_release_evidence_precedence_and_rounding() {
    assert_eq!(select_best_release_evidence(published(T0 + 10), ms_dated(T0 + 50)), ms_dated(T0 + 50));
    assert_eq!(select_best_release_evidence(server_deployed(T0), published(T0 + 100)), published(T0 + 100));
    assert_eq!(select_best_release_evidence(published(T0 + 100), published(T0 + 20)), published(T0 + 20));
    assert_eq!(select_best_release_evidence(published(T0 + 20), published(T0 + 100)), published(T0 + 20));
    assert_eq!(effective_release_ms(server_deployed(T0)), None);
    assert_eq!(effective_release_ms(published(T0)), Some(T0));
    assert_eq!(effective_release_ms(ms_dated(T0)), Some(T0));

    assert_eq!(latency_days_rounded_up(0), 0);
    assert_eq!(latency_days_rounded_up(1), 1);
    assert_eq!(latency_days_rounded_up(PATCH_DAY_MS), 1);
    assert_eq!(latency_days_rounded_up(PATCH_DAY_MS + 1), 2);
}

#[test]
fn wu_106_q_125_targets_latency_buckets_and_share() {
    let targets = PatchLatencyTargets::default();
    assert!(targets.is_valid());
    assert_eq!(targets.target_days_for(Classification::SecurityUpdates, None), Some(14));
    assert_eq!(targets.target_days_for(Classification::CriticalUpdates, None), Some(14));
    assert_eq!(targets.target_days_for(Classification::Updates, None), None);
    assert_eq!(targets.target_days_for(Classification::Updates, Some(PatchSeverity::Important)), Some(30));

    // Invalid bounds rejected
    assert!(!PatchLatencyTargets { critical_days: Some(0), ..targets }.is_valid());
    assert!(!PatchLatencyTargets { critical_days: Some(366), ..targets }.is_valid());

    let now = T0 + 100 * PATCH_DAY_MS;
    let enrolled = T0;
    let rel = now - 20 * PATCH_DAY_MS;

    // Unrated security_updates uses critical target (14 days, Q-125): verified at exact day 14 = Met.
    let met = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: None,
            optional: false,
            beta: false,
            state: PatchEvidenceState::Verified,
            release_evidence: published(rel),
            verified_at_ms: Some(rel + 14 * PATCH_DAY_MS),
            closed_at_ms: Some(rel + 14 * PATCH_DAY_MS),
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert_eq!(
        met,
        LatencyBucket::Met { latency_ms: 14 * PATCH_DAY_MS, latency_days: 14, due_ms: rel + 14 * PATCH_DAY_MS }
    );

    // Verified 1 ms late = Missed.
    let missed_late = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: None,
            optional: false,
            beta: false,
            state: PatchEvidenceState::Verified,
            release_evidence: published(rel),
            verified_at_ms: Some(rel + 14 * PATCH_DAY_MS + 1),
            closed_at_ms: Some(rel + 14 * PATCH_DAY_MS + 1),
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert_eq!(
        missed_late,
        LatencyBucket::Missed {
            latency_ms: Some(14 * PATCH_DAY_MS + 1),
            latency_days: Some(15),
            due_ms: rel + 14 * PATCH_DAY_MS,
        }
    );

    // Closed no_longer_offered BEFORE target -> Outside; AFTER target -> Missed (WU-106, WU-112).
    let closed_early = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: Some(PatchSeverity::Critical),
            optional: false,
            beta: false,
            state: PatchEvidenceState::NoLongerOffered,
            release_evidence: published(rel),
            verified_at_ms: None,
            closed_at_ms: Some(rel + 10 * PATCH_DAY_MS),
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert_eq!(closed_early, LatencyBucket::Outside(OutsideReason::ClosedBeforeTarget));

    let closed_late = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: Some(PatchSeverity::Critical),
            optional: false,
            beta: false,
            state: PatchEvidenceState::NoLongerOffered,
            release_evidence: published(rel),
            verified_at_ms: None,
            closed_at_ms: Some(rel + 15 * PATCH_DAY_MS),
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert!(matches!(closed_late, LatencyBucket::Missed { latency_ms: None, .. }));

    // Unknown date & server_deployed stay Outside (never drop from visibility).
    let no_date = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: Some(PatchSeverity::Critical),
            optional: false,
            beta: false,
            state: PatchEvidenceState::Missing,
            release_evidence: None,
            verified_at_ms: None,
            closed_at_ms: None,
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert_eq!(no_date, LatencyBucket::Outside(OutsideReason::NoReleaseDate));

    let wsus_only = classify_update_latency(
        &UpdateLatencyInput {
            classification: Classification::SecurityUpdates,
            severity: Some(PatchSeverity::Critical),
            optional: false,
            beta: false,
            state: PatchEvidenceState::Verified,
            release_evidence: server_deployed(rel),
            verified_at_ms: Some(rel + PATCH_DAY_MS),
            closed_at_ms: Some(rel + PATCH_DAY_MS),
            device_enrolled_at_ms: enrolled,
        },
        targets,
        now,
    );
    assert_eq!(wsus_only, LatencyBucket::Outside(OutsideReason::NoReleaseDate));

    // Share with met + missed == 0 is None ("no data"), never 100%; exceptions never change Missed -> Met.
    let mut summary = LatencySummary::default();
    summary.push(no_date, false);
    assert_eq!(summary.share_basis_points(), None);
    summary.push(met, false);
    summary.push(missed_late, true);
    assert_eq!(summary.met, 1);
    assert_eq!(summary.missed, 1);
    assert_eq!(summary.missed_with_exception, 1);
    assert_eq!(summary.share_basis_points(), Some(5_000));
}

#[test]
fn wu_104_all_eight_device_states_and_precedence() {
    let targets = PatchLatencyTargets::default();
    let now = T0 + 40 * PATCH_DAY_MS;
    let base = DevicePatchStateInput {
        servicing: ServicingStatus::Serviced,
        has_snapshot: true,
        snapshot_current: true,
        snapshot_incomplete: &[],
        snapshot_source: SourceKind::WindowsUpdate,
        manager: UpdateManager::None,
        restart: RestartReport::None,
        open_in_scope_outcomes: &[],
        missing_in_scope: &[],
        targets,
        now_ms: now,
    };

    // Line 8: Current (including ESU-covered!)
    assert_eq!(classify_patch_device_state(&base), DevicePatchState::Current);
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            servicing: ServicingStatus::EsuCovered { year: 2 },
            ..base
        }),
        DevicePatchState::Current
    );

    // Line 1: OutOfServicing beats everything (even NeverScanned and Current).
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            servicing: ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded),
            has_snapshot: false,
            ..base
        }),
        DevicePatchState::OutOfServicing
    );

    // Line 2: NeverScanned
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { has_snapshot: false, ..base }),
        DevicePatchState::NeverScanned
    );

    // Line 3: Stale
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { snapshot_current: false, ..base }),
        DevicePatchState::Stale
    );

    // Line 4: Unverified (WSUS with nothing missing is never Current; unknown servicing; unknown restart; unknown date).
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { snapshot_source: SourceKind::Wsus, ..base }),
        DevicePatchState::Unverified
    );
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { manager: UpdateManager::Elsewhere, ..base }),
        DevicePatchState::Unverified
    );
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            servicing: ServicingStatus::UnknownServicing(UnknownServicingReason::UnknownEdition),
            ..base
        }),
        DevicePatchState::Unverified
    );
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { restart: RestartReport::Unknown, ..base }),
        DevicePatchState::Unverified
    );
    let no_date_missing = [MissingUpdateFact {
        classification: Classification::SecurityUpdates,
        severity: Some(PatchSeverity::Critical),
        release_evidence: None,
    }];
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { missing_in_scope: &no_date_missing, ..base }),
        DevicePatchState::Unverified
    );

    // Line 5: Behind (including WSUS server_deployed and 30-day fallback for untargeted updates).
    let wsus_behind = [MissingUpdateFact {
        classification: Classification::Updates,
        severity: None,
        release_evidence: server_deployed(now - 31 * PATCH_DAY_MS),
    }];
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            snapshot_source: SourceKind::Wsus,
            missing_in_scope: &wsus_behind,
            ..base
        }),
        DevicePatchState::Behind
    );

    // Line 6: RestartPending (restart-only incomplete snapshot + RestartReport::Needed is RestartPending, not Unverified!).
    let restart_needed = RestartReport::Needed(PatchRestart {
        state: RestartState::Pending,
        cause: RestartCause::Ownrmm,
        since: Moment { at_ms: now, time_source: InventoryTimeSource::ServerEstimate },
        until_ms: None,
        snoozes_used: 0,
        problem: None,
        people: None,
    });
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            snapshot_incomplete: &[IncompleteReason::Restart],
            restart: restart_needed,
            ..base
        }),
        DevicePatchState::RestartPending
    );

    // Line 4: uncertain open outcome -> Unverified; Line 6: restart_pending open outcome -> RestartPending.
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            open_in_scope_outcomes: &[OutcomeState::Unknown],
            ..base
        }),
        DevicePatchState::Unverified
    );
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput {
            open_in_scope_outcomes: &[OutcomeState::RestartPending],
            ..base
        }),
        DevicePatchState::RestartPending
    );

    // Line 7: Waiting (missing inside target).
    let waiting = [MissingUpdateFact {
        classification: Classification::SecurityUpdates,
        severity: Some(PatchSeverity::Critical),
        release_evidence: published(now - 5 * PATCH_DAY_MS),
    }];
    assert_eq!(
        classify_patch_device_state(&DevicePatchStateInput { missing_in_scope: &waiting, ..base }),
        DevicePatchState::Waiting
    );
}
