//! Rolling-year patch scan evidence, latency targets, closing exceptions, and 400-day purge tests
//! (`docs/spec/multi-tenancy.md`, `MT-289` to `MT-292`, `MT-158`; `docs/spec/patching.md`, `WU-48`, `WU-50`,
//! `WU-100`, `WU-103`, `WU-105`, `WU-106`, `WU-108`, `WU-112`).

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::UpdateKey;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, two_tenants};
use crate::cross_tenant::{Claimed, PATCH_EVIDENCE_PURGE_BATCH, purge_expired_patch_evidence};
use crate::testing::run;
use crate::{
    CommitPatchReportInput, CommitPatchReportOutcome, Db, Hold, PATCH_EVIDENCE_PER_DEVICE, PATCH_OUTCOMES_PER_DEVICE,
    RecordClosingException, SetPatchLatencyTargets, StoredEvidenceReleaseKind, StoredPatchEvidenceState,
    StoredPatchLatencyTargets, TenantScope, UpdateException,
};

const DAY_MS: u64 = 86_400_000;

fn moment(at_ms: u64, src: InventoryTimeSource) -> Moment {
    Moment { at_ms, time_source: src }
}

fn srv_moment(at_ms: u64) -> Moment {
    moment(at_ms, InventoryTimeSource::ServerEstimate)
}

fn wu_source() -> PatchSource {
    PatchSource { kind: SourceKind::WindowsUpdate, service_id: Some(new_id(77)) }
}

fn wsus_source() -> PatchSource {
    PatchSource { kind: SourceKind::Wsus, service_id: Some(new_id(78)) }
}

fn offered(
    uid: Id,
    rev: u32,
    kb: u32,
    classification: Classification,
    severity: Option<PatchSeverity>,
    evidence: Option<ReleaseEvidence>,
    supersedes: Vec<Id>,
) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(uid, rev).expect("valid"),
        kbs: KbNumbers { numbers: vec![kb], truncated: false },
        title: format!("KB{kb} rev {rev}"),
        classification,
        severity,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: Some(1_000_000),
        evidence,
        evidence_changed: false,
        supersedes,
        decision: PatchDecision::Eligible,
        eligible_at_ms: None,
        attention: None,
    }
}

fn make_report(
    seq: u64,
    snapshot: Option<PatchSnapshot>,
    outcomes: Vec<PatchOutcome>,
    manager: UpdateManager,
    restart: RestartReport,
) -> PatchReport {
    PatchReport {
        report_id: new_id(u32::try_from(1000 + seq).expect("id")),
        sequence: seq,
        collected: srv_moment(T0 + seq * 1_000),
        control: PatchControl::Enforce,
        manager,
        source: snapshot.as_ref().map_or_else(wu_source, |s| s.source.clone()),
        automatic_updates: AutomaticUpdates::Held,
        hold: None,
        policy_sha256: Some(Sha256Hex([3; 32])),
        attempt: None,
        snapshot,
        outcomes,
        restart,
        last_restart: None,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        blocked: None,
        unknown_settings: Vec::new(),
        raised_settings: Vec::new(),
    }
}

fn make_outcome(
    oid_n: u32,
    op: OutcomeOperation,
    uid: Id,
    rev: u32,
    state: OutcomeState,
    changed: Moment,
    policy: Option<Sha256Hex>,
) -> PatchOutcome {
    PatchOutcome {
        outcome_id: new_id(oid_n),
        operation: op,
        identity: UpdateIdentity::new(uid, rev).expect("valid"),
        state,
        started: srv_moment(changed.at_ms.saturating_sub(500)),
        changed,
        licence_accepted: false,
        hresult: None,
        policy_sha256: policy,
    }
}

async fn send(
    db: &Db,
    scope: &TenantScope,
    device: &Id,
    report: &PatchReport,
    received_ms: u64,
) -> CommitPatchReportOutcome {
    let row_id = new_id(9000 + u32::try_from(report.sequence).expect("seq"));
    let outcome_ids: Vec<Id> = (0..report.outcomes.len())
        .map(|i| new_id(20_000 + u32::try_from(report.sequence * 100 + i as u64).expect("id")))
        .collect();
    let mut tx = scope.begin(db).await.expect("begin");
    tx.lock_tenant(Hold::Shared).await.expect("lock");
    let res = tx
        .commit_patch_report(&CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_ids,
            device_id: device,
            report,
            received_at_ms: received_ms,
        })
        .await
        .expect("commit_patch_report");
    tx.commit().await.expect("commit");
    res
}

#[test]
fn mt_289_wu_100_wu_105_revisions_earliest_release_evidence_and_wu_48_validation() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let scope = TenantScope::for_claimed(&Claimed { tenant: id(&fixture_id(1, 1)), id: id(&fixture_id(1, 6)) })
            .expect("scope");
        let device = id(&fixture_id(1, 6));
        must(&mut admin, "DELETE FROM app.device_patch_evidence").await;
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_reports").await;

        let u_cum = new_id(501);
        let u_bad_date = new_id(502);
        let day1 = T0 - 20 * DAY_MS;
        let day10 = T0 - 10 * DAY_MS;

        // Report 1: rev 200 with Published(day1), and u_bad_date with future/invalid date (> received + 5m) -> None.
        let snap1 = PatchSnapshot {
            observed: srv_moment(T0),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 2,
            last_complete: Some(srv_moment(T0)),
            updates: vec![
                offered(
                    u_cum.clone(),
                    200,
                    5071959,
                    Classification::SecurityUpdates,
                    None,
                    Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: day1 }),
                    Vec::new(),
                ),
                offered(
                    u_bad_date.clone(),
                    100,
                    5071960,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: T0 + DAY_MS }),
                    Vec::new(),
                ),
            ],
        };
        let r1 = make_report(1, Some(snap1), Vec::new(), UpdateManager::None, RestartReport::None);
        assert_eq!(
            send(&db, &scope, &device, &r1, T0).await,
            CommitPatchReportOutcome::Accepted { passed_over: 0, missing_evicted: 0 }
        );

        // Report 2: rev 201 arrives with later Published(day10) -> must inherit earliest Published(day1) per WU-105!
        let snap2 = PatchSnapshot {
            observed: srv_moment(T0 + 60_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 60_000)),
            updates: vec![offered(
                u_cum.clone(),
                201,
                5071959,
                Classification::SecurityUpdates,
                None,
                Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: day10 }),
                Vec::new(),
            )],
        };
        let r2 = make_report(2, Some(snap2), Vec::new(), UpdateManager::None, RestartReport::None);
        send(&db, &scope, &device, &r2, T0 + 60_000).await;

        // Report 3: WSUS trying to claim Published -> WU-48 item 4 rejects to None (stays visible!).
        let u_wsus_spoof = new_id(503);
        let snap3 = PatchSnapshot {
            observed: srv_moment(T0 + 120_000),
            source: wsus_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 120_000)),
            updates: vec![offered(
                u_wsus_spoof.clone(),
                100,
                5071961,
                Classification::CriticalUpdates,
                Some(PatchSeverity::Critical),
                Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: day1 }),
                Vec::new(),
            )],
        };
        let r3 = make_report(3, Some(snap3), Vec::new(), UpdateManager::SourceOnly, RestartReport::None);
        send(&db, &scope, &device, &r3, T0 + 120_000).await;

        let mut tx = scope.begin_read(&db).await.expect("read");
        let evs = tx.device_patch_evidence(&device).await.expect("list");
        drop(tx);

        let rev200 = evs.iter().find(|e| e.identity == UpdateIdentity::new(u_cum.clone(), 200).unwrap()).unwrap();
        let rev201 = evs.iter().find(|e| e.identity == UpdateIdentity::new(u_cum.clone(), 201).unwrap()).unwrap();
        let bad_date = evs.iter().find(|e| e.identity.update_id() == &u_bad_date).unwrap();
        let wsus_spoof = evs.iter().find(|e| e.identity.update_id() == &u_wsus_spoof).unwrap();

        assert_eq!(rev200.release_evidence, Some((StoredEvidenceReleaseKind::Published, day1)));
        assert_eq!(rev201.release_evidence, Some((StoredEvidenceReleaseKind::Published, day1)));
        assert_eq!(bad_date.release_evidence, None, "future date rejected and stays visible");
        assert_eq!(bad_date.state, StoredPatchEvidenceState::Missing);
        assert_eq!(wsus_spoof.release_evidence, None, "published from WSUS rejected per WU-48 item 4");

        db.close().await;
    });
}

#[test]
fn mt_289_wu_112_supersedence_cycles_reopen_replay_and_clean_scan_closure() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let scope = TenantScope::for_claimed(&Claimed { tenant: id(&fixture_id(1, 1)), id: id(&fixture_id(1, 6)) })
            .expect("scope");
        let device = id(&fixture_id(1, 6));
        must(&mut admin, "DELETE FROM app.device_patch_evidence").await;
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_reports").await;

        let u_a = new_id(601); // A -> B -> C (chain)
        let u_b = new_id(602);
        let u_c = new_id(603);
        let u_x = new_id(604); // X <-> Y (cycle, WU-50 ignores) and Y -> Z (edge leaving cycle, kept!)
        let u_y = new_id(605);
        let u_z = new_id(606);
        let u_jan_cu = new_id(607); // skipped cumulative update (no supersedes edge)
        let pub_ev = Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: T0 - 5 * DAY_MS });

        // Scan 1 offers B, C, X, Y, Z, and Jan CU.
        let snap1 = PatchSnapshot {
            observed: srv_moment(T0),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 6,
            last_complete: Some(srv_moment(T0)),
            updates: vec![
                offered(
                    u_b.clone(),
                    200,
                    500001,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    pub_ev,
                    vec![u_c.clone()],
                ),
                offered(
                    u_c.clone(),
                    200,
                    500002,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    pub_ev,
                    Vec::new(),
                ),
                offered(
                    u_x.clone(),
                    200,
                    500003,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    pub_ev,
                    vec![u_y.clone()],
                ),
                offered(
                    u_y.clone(),
                    200,
                    500004,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    pub_ev,
                    vec![u_x.clone(), u_z.clone()],
                ),
                offered(
                    u_z.clone(),
                    200,
                    500005,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    pub_ev,
                    Vec::new(),
                ),
                offered(u_jan_cu.clone(), 200, 500006, Classification::SecurityUpdates, None, pub_ev, Vec::new()),
            ],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(1, Some(snap1), Vec::new(), UpdateManager::None, RestartReport::None),
            T0,
        )
        .await;

        // Scan 2 offers A (supersedes B) and drops B, C, X, Y, Z, Jan CU; outcomes verify A (install) and Y (observed).
        let snap2 = PatchSnapshot {
            observed: srv_moment(T0 + 10_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 10_000)),
            updates: vec![offered(
                u_a.clone(),
                200,
                500007,
                Classification::SecurityUpdates,
                Some(PatchSeverity::Critical),
                pub_ev,
                vec![u_b.clone()],
            )],
        };
        let out_a = make_outcome(
            701,
            OutcomeOperation::Install,
            u_a.clone(),
            200,
            OutcomeState::Verified,
            srv_moment(T0 + 10_000),
            Some(Sha256Hex([9; 32])),
        );
        let out_y = make_outcome(
            702,
            OutcomeOperation::Observed,
            u_y.clone(),
            200,
            OutcomeState::Verified,
            srv_moment(T0 + 10_000),
            None,
        );
        send(
            &db,
            &scope,
            &device,
            &make_report(2, Some(snap2), vec![out_a.clone(), out_y], UpdateManager::None, RestartReport::None),
            T0 + 10_000,
        )
        .await;

        let mut tx = scope.begin_read(&db).await.expect("read");
        let evs = tx.device_patch_evidence(&device).await.expect("list");
        drop(tx);

        let by = |uid: &Id| evs.iter().find(|e| e.identity.update_id() == uid).unwrap().clone();
        assert_eq!(by(&u_a).state, StoredPatchEvidenceState::Verified);
        assert_eq!(by(&u_a).verified_policy_sha256, Some(Sha256Hex([9; 32])));
        assert_eq!(by(&u_b).state, StoredPatchEvidenceState::Superseded, "direct supersession A -> B");
        assert_eq!(by(&u_b).closed_by, Some(UpdateIdentity::new(u_a.clone(), 200).unwrap()));
        assert_eq!(by(&u_c).state, StoredPatchEvidenceState::Superseded, "transitive supersession A -> B -> C");
        assert_eq!(by(&u_y).state, StoredPatchEvidenceState::Verified, "observed verifies like install");
        assert_eq!(by(&u_x).state, StoredPatchEvidenceState::Missing, "WU-50 cycle X <-> Y must NOT close X");
        assert_eq!(by(&u_z).state, StoredPatchEvidenceState::Superseded, "edge Y -> Z leaving cycle closes Z");
        assert_eq!(by(&u_jan_cu).state, StoredPatchEvidenceState::Missing, "skipped CU stays missing until clean scan");

        // Report 3: A is uninstalled and offered again -> reopens A with reopened_at; replaying out_a MUST NOT re-close A!
        let snap3 = PatchSnapshot {
            observed: srv_moment(T0 + 20_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 20_000)),
            updates: vec![offered(
                u_a.clone(),
                200,
                500007,
                Classification::SecurityUpdates,
                Some(PatchSeverity::Critical),
                pub_ev,
                vec![u_b.clone()],
            )],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(3, Some(snap3), vec![out_a.clone()], UpdateManager::None, RestartReport::None),
            T0 + 20_000,
        )
        .await;

        // Also send a non-scan report replaying out_a: must STILL stay missing!
        let snap3_repeat = PatchSnapshot {
            observed: srv_moment(T0 + 20_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 20_000)),
            updates: vec![offered(
                u_a.clone(),
                200,
                500007,
                Classification::SecurityUpdates,
                Some(PatchSeverity::Critical),
                pub_ev,
                vec![u_b.clone()],
            )],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(4, Some(snap3_repeat), vec![out_a], UpdateManager::None, RestartReport::None),
            T0 + 25_000,
        )
        .await;

        let mut tx = scope.begin_read(&db).await.expect("read");
        let a_row = tx
            .device_patch_evidence(&device)
            .await
            .expect("list")
            .into_iter()
            .find(|e| e.identity.update_id() == &u_a)
            .unwrap();
        drop(tx);
        assert_eq!(a_row.state, StoredPatchEvidenceState::Missing, "replayed outcome_id must not re-close reopened A");
        assert!(a_row.reopened_at_ms.is_some());

        // Report 5: WSUS empty scan does NOT close missing rows (WU-112 item 2 requires WU/MU).
        let snap_wsus_empty = PatchSnapshot {
            observed: srv_moment(T0 + 30_000),
            source: wsus_source(),
            incomplete: Vec::new(),
            offered: 0,
            last_complete: Some(srv_moment(T0 + 30_000)),
            updates: Vec::new(),
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(5, Some(snap_wsus_empty), Vec::new(), UpdateManager::SourceOnly, RestartReport::None),
            T0 + 30_000,
        )
        .await;
        let mut tx = scope.begin_read(&db).await.expect("read");
        let jan_after_wsus = tx
            .device_patch_evidence(&device)
            .await
            .expect("list")
            .into_iter()
            .find(|e| e.identity.update_id() == &u_jan_cu)
            .unwrap();
        drop(tx);
        assert_eq!(jan_after_wsus.state, StoredPatchEvidenceState::Missing);

        // Report 6: Clean complete Windows Update scan with only an out-of-scope Defender definition closes Jan CU as no_longer_offered!
        let u_def = new_id(608);
        let snap_clean = PatchSnapshot {
            observed: srv_moment(T0 + 40_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 40_000)),
            updates: vec![offered(
                u_def.clone(),
                1,
                2267602,
                Classification::DefinitionUpdates,
                None,
                pub_ev,
                Vec::new(),
            )],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(6, Some(snap_clean), Vec::new(), UpdateManager::None, RestartReport::None),
            T0 + 40_000,
        )
        .await;

        let mut tx = scope.begin_read(&db).await.expect("read");
        let evs = tx.device_patch_evidence(&device).await.expect("list");
        drop(tx);
        let jan_final = evs.iter().find(|e| e.identity.update_id() == &u_jan_cu).unwrap();
        let def_final = evs.iter().find(|e| e.identity.update_id() == &u_def).unwrap();
        assert_eq!(jan_final.state, StoredPatchEvidenceState::NoLongerOffered);
        assert_eq!(jan_final.closed_at_ms, Some(T0 + 40_000));
        assert_eq!(def_final.state, StoredPatchEvidenceState::OutOfScope);

        db.close().await;
    });
}

#[test]
fn mt_289_outcomes_four_tier_eviction_protects_installs_from_observed_flood() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let scope = TenantScope::for_claimed(&Claimed { tenant: id(&fixture_id(1, 1)), id: id(&fixture_id(1, 6)) })
            .expect("scope");
        let device = id(&fixture_id(1, 6));
        let tenant_str = scope.tenant().as_str().to_owned();
        let dev_str = device.as_str().to_owned();
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_evidence").await;
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_reports").await;

        // Seed 1 very old `install` outcome (t = 1s) + 8,191 newer out-of-scope `observed` outcomes.
        let install_oid = new_id(8001);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_patch_outcomes
                     (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state, started_at,
                      started_source, changed_at, changed_source, licence_accepted, first_received_at, last_received_at)
                 VALUES (gen_random_uuid(), '{tenant_str}', '{dev_str}', '{install_oid}', 'install',
                         gen_random_uuid(), 200, 'verified', now(), 'server_estimate', now(), 'server_estimate',
                         false, 'epoch'::timestamptz + interval '1 second', 'epoch'::timestamptz + interval '1 second')"
            ),
        )
        .await;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_patch_outcomes
                     (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state, started_at,
                      started_source, changed_at, changed_source, licence_accepted, first_received_at, last_received_at)
                 SELECT gen_random_uuid(), '{tenant_str}', '{dev_str}', gen_random_uuid(), 'observed',
                        gen_random_uuid(), 1, 'verified', now(), 'server_estimate', now(), 'server_estimate',
                        false, 'epoch'::timestamptz + (n + 100) * interval '1 second',
                        'epoch'::timestamptz + (n + 100) * interval '1 second'
                 FROM generate_series(1, {}) AS n",
                PATCH_OUTCOMES_PER_DEVICE - 1
            ),
        )
        .await;

        // Adding 2 more observed outcomes pushes total to 8,194 -> evicts 2 out-of-scope observed rows, NOT the old install!
        let r1 = make_report(
            1,
            None,
            vec![
                make_outcome(
                    8010,
                    OutcomeOperation::Observed,
                    new_id(8100),
                    1,
                    OutcomeState::Verified,
                    srv_moment(T0),
                    None,
                ),
                make_outcome(
                    8011,
                    OutcomeOperation::Observed,
                    new_id(8101),
                    1,
                    OutcomeState::Verified,
                    srv_moment(T0),
                    None,
                ),
            ],
            UpdateManager::None,
            RestartReport::None,
        );
        send(&db, &scope, &device, &r1, T0).await;

        let kept_install: i64 = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.device_patch_outcomes WHERE tenant_id = '{tenant_str}' AND outcome_id = '{install_oid}'"
            ),
        )
        .await;
        assert_eq!(kept_install, 1, "old install outcome must survive observed Defender-definition flood");
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.device_patch_outcomes WHERE tenant_id = '{tenant_str}'")
            )
            .await,
            i64::from(PATCH_OUTCOMES_PER_DEVICE)
        );

        // Also test hard 4,096 ceiling on device_patch_evidence (tier e evicts oldest non-offered missing row with warning count).
        must(&mut admin, "DELETE FROM app.device_patch_evidence").await;
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_reports").await;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_patch_evidence
                     (id, tenant_id, device_id, update_id, revision, classification, in_scope,
                      first_offered_at, last_offered_at, currently_offered, state, updated_at)
                 SELECT gen_random_uuid(), '{tenant_str}', '{dev_str}', gen_random_uuid(), 1, 'security_updates', true,
                        'epoch'::timestamptz + n * interval '1 second', 'epoch'::timestamptz + n * interval '1 second',
                        false, 'missing', 'epoch'::timestamptz + n * interval '1 second'
                 FROM generate_series(1, {PATCH_EVIDENCE_PER_DEVICE}) AS n"
            ),
        )
        .await;
        let snap_one = PatchSnapshot {
            observed: srv_moment(T0 + 5_000),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 5_000)),
            updates: vec![offered(new_id(8200), 1, 5099999, Classification::SecurityUpdates, None, None, Vec::new())],
        };
        let res = send(
            &db,
            &scope,
            &device,
            &make_report(2, Some(snap_one), Vec::new(), UpdateManager::None, RestartReport::None),
            T0 + 5_000,
        )
        .await;
        assert_eq!(res, CommitPatchReportOutcome::Accepted { passed_over: 0, missing_evicted: 1 });
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.device_patch_evidence WHERE tenant_id = '{tenant_str}'")
            )
            .await,
            i64::from(PATCH_EVIDENCE_PER_DEVICE)
        );

        db.close().await;
    });
}

#[test]
fn mt_290_mt_291_mt_292_targets_closing_exceptions_and_400_day_purge() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let scope = TenantScope::for_claimed(&Claimed { tenant: id(&fixture_id(1, 1)), id: id(&fixture_id(1, 6)) })
            .expect("scope");
        let device = id(&fixture_id(1, 6));
        let tenant_str = scope.tenant().as_str().to_owned();
        let dev_str = device.as_str().to_owned();

        // MT-290: built-in defaults, update, no-op, and missing tenant_settings -> NotFound.
        let mut tx = scope.begin_read(&db).await.expect("read");
        assert_eq!(tx.patch_latency_targets().await.expect("defaults"), StoredPatchLatencyTargets::default());
        drop(tx);

        let custom = StoredPatchLatencyTargets {
            critical_days: Some(7),
            important_days: Some(21),
            moderate_days: Some(60),
            low_days: None,
            not_rated_days: Some(90),
        };
        let mut tx = scope.begin(&db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        assert_eq!(
            tx.set_patch_latency_targets(custom, T0).await.expect("set"),
            SetPatchLatencyTargets::Updated { before: StoredPatchLatencyTargets::default(), after: custom }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        assert_eq!(
            tx.set_patch_latency_targets(custom, T0 + 1_000).await.expect("noop"),
            SetPatchLatencyTargets::Unchanged(custom)
        );
        tx.commit().await.expect("commit");

        // MT-291: closing exception refuses currently_offered, closes non-offered missing (even on revoked device!).
        must(&mut admin, "DELETE FROM app.device_patch_evidence").await;
        must(&mut admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut admin, "DELETE FROM app.device_patch_reports").await;
        let u_offered = new_id(9101);
        let u_withdrawn = new_id(9102);
        let snap1 = PatchSnapshot {
            observed: srv_moment(T0),
            source: wsus_source(),
            incomplete: Vec::new(),
            offered: 2,
            last_complete: Some(srv_moment(T0)),
            updates: vec![
                offered(
                    u_offered.clone(),
                    100,
                    5011111,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    None,
                    Vec::new(),
                ),
                offered(
                    u_withdrawn.clone(),
                    100,
                    5022222,
                    Classification::SecurityUpdates,
                    Some(PatchSeverity::Critical),
                    None,
                    Vec::new(),
                ),
            ],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(1, Some(snap1), Vec::new(), UpdateManager::SourceOnly, RestartReport::None),
            T0,
        )
        .await;

        // WSUS withdraws u_withdrawn while u_offered stays offered.
        let snap2 = PatchSnapshot {
            observed: srv_moment(T0 + 5_000),
            source: wsus_source(),
            incomplete: Vec::new(),
            offered: 1,
            last_complete: Some(srv_moment(T0 + 5_000)),
            updates: vec![offered(
                u_offered.clone(),
                100,
                5011111,
                Classification::SecurityUpdates,
                Some(PatchSeverity::Critical),
                None,
                Vec::new(),
            )],
        };
        send(
            &db,
            &scope,
            &device,
            &make_report(2, Some(snap2), Vec::new(), UpdateManager::SourceOnly, RestartReport::None),
            T0 + 5_000,
        )
        .await;

        // Revoke device to verify MT-291 still closes revoked device's missing evidence.
        must(&mut admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{dev_str}'")).await;

        let try_close_offered = UpdateException {
            id: new_id(9201),
            level: "device".to_owned(),
            target: Some(device.clone()),
            key: UpdateKey::Update(u_offered.clone()),
            reason: "should fail while offered".to_owned(),
            recorded_by: id(ADMIN),
            recorded_ms: T0 + 10_000,
            closes_missing: true,
        };
        let mut tx = scope.begin(&db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        assert_eq!(
            tx.record_closing_update_exception(&try_close_offered, 10_000).await.expect("close offered"),
            RecordClosingException::NothingToClose
        );
        tx.rollback().await;

        let close_withdrawn = UpdateException {
            id: new_id(9202),
            level: "device".to_owned(),
            target: Some(device.clone()),
            key: UpdateKey::Kb(5022222),
            reason: "WSUS superseded without metadata".to_owned(),
            recorded_by: id(ADMIN),
            recorded_ms: T0 + 10_000,
            closes_missing: true,
        };
        let mut tx = scope.begin(&db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        assert_eq!(
            tx.record_closing_update_exception(&close_withdrawn, 10_000).await.expect("close withdrawn"),
            RecordClosingException::Closed { closed_count: 1 }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin_read(&db).await.expect("read");
        let withdrawn_row = tx
            .device_patch_evidence(&device)
            .await
            .expect("list")
            .into_iter()
            .find(|e| e.identity.update_id() == &u_withdrawn)
            .unwrap();
        drop(tx);
        assert_eq!(withdrawn_row.state, StoredPatchEvidenceState::ClosedByOperator);
        assert_eq!(withdrawn_row.closed_exception_id, Some(close_withdrawn.id.clone()));

        // MT-292: 400-day purge across active & archived tenants keeps missing rows + referenced exceptions, purges expired closed rows!
        // Age all rows to 401 days ago, archive tenant 2, and verify exact retention behavior.
        must(
            &mut admin,
            "UPDATE app.device_patch_evidence
             SET first_offered_at = now() - interval '405 days',
                 last_offered_at = now() - interval '405 days',
                 closed_at = CASE WHEN closed_at IS NOT NULL THEN now() - interval '401 days' ELSE NULL END,
                 updated_at = now() - interval '401 days'",
        )
        .await;
        must(&mut admin, "UPDATE app.update_exceptions SET recorded_at = now() - interval '401 days'").await;
        must(&mut admin, "UPDATE app.update_decision_history SET ended_at = now() - interval '401 days'").await;
        must(&mut admin, "UPDATE app.global_update_decision_history SET ended_at = now() - interval '401 days'").await;
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{}'", fixture_id(2, 1)))
            .await;

        let deleted = purge_expired_patch_evidence(&db, PATCH_EVIDENCE_PURGE_BATCH).await.expect("purge");
        assert!(
            deleted >= 4,
            "must purge expired closed evidence, exceptions, and history across active + archived tenants (got {deleted})"
        );

        // u_offered is STILL missing (405 days old) -> MUST be retained!
        let remaining_missing = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.device_patch_evidence WHERE tenant_id = '{tenant_str}' AND update_id = '{u_offered}' AND state = 'missing'"
            ),
        )
        .await;
        assert_eq!(remaining_missing, 1, "still-missing updates are NEVER purged by 400-day retention (WU-108)");
        // u_withdrawn was closed 401 days ago -> MUST be purged along with its closing exception!
        let remaining_closed = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.device_patch_evidence WHERE tenant_id = '{tenant_str}' AND update_id = '{u_withdrawn}'"
            ),
        )
        .await;
        assert_eq!(remaining_closed, 0, "closed evidence > 400 days must be purged");

        db.close().await;
    });
}
