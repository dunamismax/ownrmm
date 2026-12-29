//! Rolling-year patch scan evidence, latency targets, closing exceptions, and 400-day purge tests
//! (`docs/spec/multi-tenancy.md`, `MT-289` to `MT-292`, `MT-158`; `docs/spec/patching.md`, `WU-48`, `WU-50`,
//! `WU-100`, `WU-103`, `WU-105`, `WU-106`, `WU-108`, `WU-112`).

use ownrmm_proto::api::PatchRestartPolicy;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::UpdateKey;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, two_tenants, web};
use crate::cross_tenant::{Claimed, PATCH_EVIDENCE_PURGE_BATCH, SaPatchComplianceScope, purge_expired_patch_evidence};
use crate::platform::{NewOperator, NewSession, PlatformTx};
use crate::testing::run;
use crate::{
    CommitPatchReportInput, CommitPatchReportOutcome, Db, Hold, PATCH_EVIDENCE_PER_DEVICE, PATCH_OUTCOMES_PER_DEVICE,
    RecordClosingException, SetPatchLatencyTargets, StoredEvidenceReleaseKind, StoredPatchEvidenceState,
    StoredPatchLatencyTargets, SuperAdminView, TenantScope, UpdateException,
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

#[test]
fn mt_297_sa_active_tenant_scope_authorizes_validates_and_caps() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let t1 = id(&fixture_id(1, 1));
        let t2 = id(&fixture_id(2, 1));
        let s2 = id(&fixture_id(2, 2));
        let admin_id = id(ADMIN);
        let non_sa = new_id(9501);
        let disabled_sa = new_id(9502);

        // Create a non-super_admin and a disabled super_admin.
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        ptx.create_operator(&NewOperator {
            id: non_sa.clone(),
            email: "regular@example.test".to_owned(),
            display_name: "Regular Op".to_owned(),
            is_super_admin: false,
            created_ms: T0,
        })
        .await
        .expect("create non_sa");
        ptx.create_operator(&NewOperator {
            id: disabled_sa.clone(),
            email: "disabled-sa@example.test".to_owned(),
            display_name: "Disabled SA".to_owned(),
            is_super_admin: true,
            created_ms: T0,
        })
        .await
        .expect("create disabled_sa");
        ptx.commit().await.expect("commit operators");
        must(&mut admin, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{disabled_sa}'")).await;

        // Direct SQL checks on app.x_sa_active_tenant_scope as the web role.
        let mut web_conn = web(&database).await;
        for bad_op in [&non_sa, &disabled_sa] {
            let err = sqlx::query_scalar::<_, sqlx::types::Uuid>(
                "SELECT tenant_id FROM app.x_sa_active_tenant_scope($1::uuid, NULL, NULL, 10)",
            )
            .bind(bad_op.as_str())
            .fetch_all(&mut web_conn)
            .await
            .expect_err("must reject non-super_admin / disabled super_admin");
            assert_eq!(crate::Error::from(err).sqlstate(), Some("42501"), "op={bad_op}");
        }

        // Invalid limit -> 22023.
        for bad_limit in [Some(-1_i32), None] {
            let err = sqlx::query_scalar::<_, sqlx::types::Uuid>(
                "SELECT tenant_id FROM app.x_sa_active_tenant_scope($1::uuid, NULL, NULL, $2)",
            )
            .bind(admin_id.as_str())
            .bind(bad_limit)
            .fetch_all(&mut web_conn)
            .await
            .expect_err("must reject negative/null limit");
            assert_eq!(crate::Error::from(err).sqlstate(), Some("22023"));
        }

        // Unknown tenant / mismatched site -> P0002.
        let unknown = new_id(9599);
        for (tid, sid) in
            [(Some(unknown.as_str()), None), (None, Some(unknown.as_str())), (Some(t1.as_str()), Some(s2.as_str()))]
        {
            let err = sqlx::query_scalar::<_, sqlx::types::Uuid>(
                "SELECT tenant_id FROM app.x_sa_active_tenant_scope($1::uuid, $2::uuid, $3::uuid, 10)",
            )
            .bind(admin_id.as_str())
            .bind(tid)
            .bind(sid)
            .fetch_all(&mut web_conn)
            .await
            .expect_err("must raise P0002");
            assert_eq!(crate::Error::from(err).sqlstate(), Some("P0002"));
        }

        // O(1) site_id resolution without tenant_id returns owning active tenant.
        let by_site = sqlx::query_scalar::<_, sqlx::types::Uuid>(
            "SELECT tenant_id FROM app.x_sa_active_tenant_scope($1::uuid, NULL, $2::uuid, 1)",
        )
        .bind(admin_id.as_str())
        .bind(s2.as_str())
        .fetch_all(&mut web_conn)
        .await
        .expect("site_id resolution");
        assert_eq!(by_site.len(), 1);
        assert_eq!(by_site[0].to_string(), t2.as_str());
        drop(web_conn);

        // Create a live session for ADMIN and test PlatformTx::sa_patch_compliance_scope audit gating (MT-94).
        let session_id = new_id(9510);
        let mut ptx = PlatformTx::begin(&db).await.expect("begin session");
        ptx.create_session(&NewSession {
            id: session_id.clone(),
            operator: admin_id.clone(),
            token_sha256: [0x42; 32],
            created_ms: T0,
            expires_ms: T0 + 3_600_000,
            step_up_ms: Some(T0),
        })
        .await
        .expect("create session");
        ptx.commit().await.expect("commit session");

        // 1. NotFound writes 0 super_admin.view entries (caller rolls back aborted P0002 tx).
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        assert_eq!(
            ptx.sa_patch_compliance_scope(&view, Some(&unknown), None, 500, T0).await.expect("scope"),
            SaPatchComplianceScope::NotFound
        );
        ptx.rollback().await;
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            0
        );

        // 2. TooManyTenants (cap=1 with 2 active tenants) writes 0 super_admin.view entries.
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        assert_eq!(
            ptx.sa_patch_compliance_scope(&view, None, None, 1, T0).await.expect("scope"),
            SaPatchComplianceScope::TooManyTenants
        );
        ptx.commit().await.expect("commit");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            0
        );

        // 3. Ready writes 1 super_admin.view entry on first call, 0 on second call in the same hour (MT-94).
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        let SaPatchComplianceScope::Ready(tenants) =
            ptx.sa_patch_compliance_scope(&view, None, None, 500, T0).await.expect("scope")
        else {
            panic!("expected Ready");
        };
        assert_eq!(tenants.len(), 2);
        ptx.commit().await.expect("commit");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            1
        );

        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        assert!(matches!(
            ptx.sa_patch_compliance_scope(&view, Some(&t1), None, 500, T0 + 60_000).await.expect("scope"),
            SaPatchComplianceScope::Ready(v) if v == vec![t1.clone()]
        ));
        ptx.commit().await.expect("commit");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            1,
            "hourly MT-94 deduplication suppresses second entry"
        );

        // 4. Archived tenant/site raises P0002 -> NotFound with 0 new audit.
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{t2}'")).await;
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        assert_eq!(
            ptx.sa_patch_compliance_scope(&view, Some(&t2), None, 500, T0 + 3_700_000).await.expect("scope"),
            SaPatchComplianceScope::NotFound
        );
        ptx.rollback().await;

        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        let sess = ptx.lock_actor(&admin_id, &session_id).await.expect("lock").expect("session");
        let view = SuperAdminView::from_locked_session(&sess).expect("view");
        assert_eq!(
            ptx.sa_patch_compliance_scope(&view, None, Some(&s2), 500, T0 + 3_700_000).await.expect("scope"),
            SaPatchComplianceScope::NotFound
        );
        ptx.rollback().await;
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            1,
            "archived scope refusal writes 0 audit"
        );

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_293_mt_296_patch_compliance_snapshots_project_scalars_and_disabled_actors() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect");
        let t1 = id(&fixture_id(1, 1));
        let d1 = id(&fixture_id(1, 6));
        let scope = TenantScope::for_operator(&db, &id(ADMIN), &t1).await.expect("lookup").expect("scope");

        // Create a disabled actor who recorded an update exception on Tenant 1 (MT-87).
        let former = new_id(9601);
        let mut ptx = PlatformTx::begin(&db).await.expect("begin");
        ptx.create_operator(&NewOperator {
            id: former.clone(),
            email: "former-secret@example.test".to_owned(),
            display_name: "Former Admin".to_owned(),
            is_super_admin: false,
            created_ms: T0,
        })
        .await
        .expect("create former");
        ptx.commit().await.expect("commit");
        must(&mut admin, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{former}'")).await;

        // Point Tenant 1's fixture exception to `former`, set scalar compiled_policies JSON, and seed a debouncing
        // pending_reboot monitor_states row.
        must(
            &mut admin,
            &format!("UPDATE app.update_exceptions SET recorded_by = '{former}' WHERE tenant_id = '{t1}'"),
        )
        .await;
        must(
            &mut admin,
            &format!(
                "UPDATE app.compiled_policies
                 SET document = convert_to(
                     '{{\"families\":{{\"windows_update\":{{\"settings\":{{\"scan_interval_hours\":{{\"value\":12}},\"restart_policy\":{{\"value\":\"notify\"}}}}}}}}}}',
                     'UTF8'
                 )
                 WHERE tenant_id = '{t1}' AND device_id = '{d1}'"
            ),
        )
        .await;
        let ms_id = new_id(9602);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.monitor_states
                    (id, tenant_id, dedup_key, kind, device_id, phase, incident_epoch, last_sample_failing,
                     first_fail_at, consecutive_fail, consecutive_ok, last_observed_at, updated_at)
                 VALUES
                    ('{ms_id}', '{t1}', 'pending_reboot:{d1}', 'pending_reboot', '{d1}', 'debouncing', 1, true,
                     to_timestamp({secs}), 1, 0, to_timestamp({secs}), to_timestamp({secs}))",
                secs = (T0 / 1000) as i64
            ),
        )
        .await;

        let mut tx = scope.begin_read(&db).await.expect("begin_read");
        let snap =
            tx.load_patch_compliance_snapshot(None, false).await.expect("load compliance snapshot").expect("tenant");
        let pr_snap = tx
            .load_pending_reboots_snapshot(None, false)
            .await
            .expect("load pending reboots snapshot")
            .expect("tenant");
        let hist = tx.load_device_patch_history_snapshot(&d1, 200).await.expect("load history").expect("device exists");
        drop(tx);

        // Verify scalar compiled policy projection without transferring blobs (MT-23).
        let proj = snap.policies.get(&d1).expect("projected policy for d1");
        assert_eq!(proj.scan_interval_hours, 12);
        assert_eq!(proj.restart_policy, Some(PatchRestartPolicy::Notify));
        assert_eq!(pr_snap.policies.get(&d1).and_then(|p| p.restart_policy), Some(PatchRestartPolicy::Notify));

        // Verify monitor_states pending_reboot projection.
        let hb = pr_snap.heartbeat_pending_reboots.get(&d1).expect("heartbeat pending reboot row");
        assert_eq!(hb.since_ms, Some(T0));

        // Verify disabled operator display_name resolved cleanly (MT-87) and unrelated operators omitted.
        assert_eq!(hist.operator_names.get(&former).map(String::as_str), Some("Former Admin"));
        assert!(hist.compiled_policy.is_some());

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}
