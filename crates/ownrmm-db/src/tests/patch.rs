//! What the server keeps of a `patch.report` (`docs/spec/multi-tenancy.md`, `MT-158`; `docs/spec/protocol.md`,
//! `PR-193`; `docs/spec/patching.md`, `WU-25`, `WU-35`).

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::*;
use sqlx::Connection;
use sqlx::postgres::PgConnection;

use super::{T0, fixture_id, id, new_id, sqlstate, two_tenants, web};
use crate::cross_tenant::Claimed;
use crate::testing::{TestDatabase, run};
use crate::{
    CommitPatchReportInput, CommitPatchReportOutcome, Db, ErrorKind, Hold, PATCH_OUTCOMES_PER_DEVICE,
    StoredPatchOutcome, StoredPatchReport, TenantScope,
};

const ACCEPTED: CommitPatchReportOutcome = CommitPatchReportOutcome::Accepted { passed_over: 0, missing_evicted: 0 };

fn at(at_ms: u64) -> Moment {
    Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate }
}

fn source() -> PatchSource {
    PatchSource { kind: SourceKind::WindowsUpdate, service_id: Some(new_id(77)) }
}

fn list(observed: u64) -> PatchSnapshot {
    PatchSnapshot {
        observed: at(observed),
        source: source(),
        incomplete: Vec::new(),
        offered: 1,
        last_complete: Some(at(observed)),
        updates: vec![OfferedUpdate {
            identity: UpdateIdentity::new(new_id(500), 200).expect("valid"),
            kbs: KbNumbers { numbers: vec![5_071_959], truncated: false },
            title: "2025-11 Cumulative Update \"é\" for Windows".to_owned(),
            classification: Classification::SecurityUpdates,
            severity: None,
            optional: false,
            beta: false,
            hidden: false,
            downloaded: true,
            max_download_bytes: Some((1 << 53) - 1),
            evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: T0 }),
            evidence_changed: false,
            supersedes: Vec::new(),
            decision: PatchDecision::AwaitingApproval,
            eligible_at_ms: None,
            attention: None,
        }],
    }
}

fn report(n: u32, sequence: u64) -> PatchReport {
    PatchReport {
        report_id: new_id(n),
        sequence,
        collected: at(T0),
        policy_sha256: None,
        control: PatchControl::Observe,
        manager: UpdateManager::None,
        source: source(),
        automatic_updates: AutomaticUpdates::Left,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: None,
        snapshot: Some(list(T0 - 5_000)),
        outcomes: Vec::new(),
        restart: RestartReport::Unknown,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings: Vec::new(),
    }
}

fn outcome(n: u32, state: OutcomeState) -> PatchOutcome {
    PatchOutcome {
        outcome_id: new_id(n),
        operation: OutcomeOperation::Install,
        identity: UpdateIdentity::new(new_id(500), 200).expect("valid"),
        state,
        started: at(T0),
        changed: at(T0 + 1),
        licence_accepted: false,
        hresult: Some(u32::MAX),
        policy_sha256: Some(Sha256Hex([0x5a; 32])),
    }
}

/// Tenant 1, whose device has no patch rows yet.
struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    device: Id,
    rows: u32,
}

impl World {
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        let tenant = id(&fixture_id(1, 1));
        for table in ["device_patch_reports", "device_patch_outcomes"] {
            super::must(&mut admin, &format!("DELETE FROM app.{table} WHERE tenant_id = '{}'", tenant.as_str())).await;
        }
        let db = database.connect(3).await;
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
        Some(Self { database, admin, db, scope, device: id(&fixture_id(1, 6)), rows: 10_000 })
    }

    async fn try_send(
        &mut self,
        report: &PatchReport,
        received_at_ms: u64,
    ) -> Result<CommitPatchReportOutcome, crate::Error> {
        let mut row = || {
            self.rows += 1;
            new_id(self.rows)
        };
        let row_id = row();
        let outcome_row_ids: Vec<Id> = report.outcomes.iter().map(|_| row()).collect();
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let input = CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_row_ids,
            device_id: &self.device,
            report,
            received_at_ms,
        };
        let outcome = tx.commit_patch_report(&input).await?;
        if matches!(outcome, CommitPatchReportOutcome::Accepted { .. }) {
            tx.commit().await.expect("commit");
        } else {
            let _ = tx.rollback().await;
        }
        Ok(outcome)
    }

    async fn send(&mut self, report: &PatchReport, received_at_ms: u64) -> CommitPatchReportOutcome {
        self.try_send(report, received_at_ms).await.expect("no error")
    }

    async fn stored(&self) -> Option<StoredPatchReport> {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.device_patch_report(&self.device).await.expect("read")
    }

    async fn outcomes(&self) -> Vec<StoredPatchOutcome> {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.device_patch_outcomes(&self.device, 0, PATCH_OUTCOMES_PER_DEVICE).await.expect("read")
    }

    async fn stop(self) {
        self.db.close().await;
        let _ = self.admin.close().await;
        self.database.destroy().await;
    }
}

#[test]
fn mt_158_a_report_is_kept_as_it_came_and_the_order_is_its_sequence() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        assert_eq!(world.stored().await, None, "a device that never reported has no row");
        let first = report(1, 7);
        assert_eq!(world.send(&first, T0 + 100).await, ACCEPTED);
        let stored = world.stored().await.expect("stored");
        assert_eq!(stored.report, first);
        assert_eq!((stored.received_at_ms, stored.snapshot_received_at_ms), (T0 + 100, Some(T0 + 100)));

        // PR-174: a duplicate, an older one, and the same sequence under another identifier.
        assert_eq!(world.send(&first, T0 + 200).await, CommitPatchReportOutcome::Duplicate);
        let stale = CommitPatchReportOutcome::Stale { accepted_sequence: 7, accepted_report_id: new_id(1) };
        assert_eq!(world.send(&report(2, 6), T0 + 200).await, stale);
        assert_eq!(world.send(&report(3, 7), T0 + 200).await, stale);
        assert_eq!(world.stored().await, Some(stored), "and none of them wrote anything");

        // PR-176: times order nothing. A clock that went back does not hide the news.
        let earlier = PatchReport { collected: at(5), restart: RestartReport::None, ..report(4, 8) };
        assert_eq!(world.send(&earlier, T0 + 300).await, ACCEPTED);
        assert_eq!(world.stored().await.expect("stored").report, earlier);
        world.stop().await;
    });
}

#[test]
fn wu_25_a_repeated_snapshot_never_becomes_younger() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        world.send(&report(1, 1), T0 + 100).await;
        let receipt = async |world: &World| world.stored().await.expect("stored").snapshot_received_at_ms;

        // The same scan with a newer decision, after a failed attempt.
        let mut again = report(2, 2);
        let update = again.snapshot.as_mut().and_then(|list| list.updates.first_mut()).expect("an update");
        update.decision = PatchDecision::Held;
        world.send(&again, T0 + 999_000).await;
        assert_eq!(receipt(&world).await, Some(T0 + 100), "its receipt is the first one");
        assert_eq!(world.stored().await.expect("stored").report, again, "and what it says is the newest");

        // Another source, or another time, is another scan.
        let mut moved = report(3, 3);
        moved.snapshot.as_mut().expect("a list").source.kind = SourceKind::Wsus;
        world.send(&moved, T0 + 1_000_000).await;
        assert_eq!(receipt(&world).await, Some(T0 + 1_000_000));
        let newer = PatchReport { snapshot: Some(list(T0)), ..report(4, 4) };
        world.send(&newer, T0 + 2_000_000).await;
        assert_eq!(receipt(&world).await, Some(T0 + 2_000_000));

        // An agent that lost its memory no longer stands behind a list.
        world.send(&PatchReport { snapshot: None, ..report(5, 5) }, T0 + 3_000_000).await;
        assert_eq!(receipt(&world).await, None);
        world.send(&PatchReport { snapshot: Some(list(T0)), ..report(6, 6) }, T0 + 4_000_000).await;
        assert_eq!(receipt(&world).await, Some(T0 + 4_000_000));
        world.stop().await;
    });
}

#[test]
fn mt_158_pr_193_an_outcome_is_kept_once_and_a_verified_one_stays_verified() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let with = |n: u32, sequence: u64, outcomes: Vec<PatchOutcome>| PatchReport { outcomes, ..report(n, sequence) };
        let first = with(1, 1, vec![outcome(1, OutcomeState::RestartPending), outcome(2, OutcomeState::Failed)]);
        assert_eq!(world.send(&first, T0 + 1).await, ACCEPTED);
        assert!(world.stored().await.expect("stored").report.outcomes.is_empty(), "they have rows of their own");
        let kept: Vec<_> = world.outcomes().await.into_iter().map(|kept| kept.outcome).collect();
        assert_eq!(kept, first.outcomes);

        let verified = PatchOutcome { hresult: None, licence_accepted: true, ..outcome(1, OutcomeState::Verified) };
        world.send(&with(2, 2, vec![verified.clone()]), T0 + 2).await;
        world.send(&with(3, 3, vec![outcome(1, OutcomeState::Failed)]), T0 + 3).await;
        let rows = world.outcomes().await;
        assert_eq!(rows.len(), 2);
        let row = rows.first().expect("a row");
        assert_eq!((&row.outcome, row.first_received_at_ms, row.last_received_at_ms), (&verified, T0 + 1, T0 + 3));

        // One that names another update is passed over. The rest of its report is kept, or it would block every later one.
        let other = PatchOutcome {
            identity: UpdateIdentity::new(new_id(500), 201).expect("valid"),
            ..outcome(2, OutcomeState::Verified)
        };
        let mixed = with(4, 4, vec![other, outcome(3, OutcomeState::Unknown)]);
        assert_eq!(
            world.send(&mixed, T0 + 4).await,
            CommitPatchReportOutcome::Accepted { passed_over: 1, missing_evicted: 0 }
        );
        let states: Vec<_> = world.outcomes().await.iter().map(|row| row.outcome.state).collect();
        assert_eq!(states, [OutcomeState::Verified, OutcomeState::Failed, OutcomeState::Unknown]);
        assert_eq!(world.stored().await.expect("stored").report.sequence, 4);

        // Nothing of a report that is not accepted is kept.
        world.send(&with(5, 2, vec![outcome(9, OutcomeState::Failed)]), T0 + 5).await;
        assert_eq!(world.outcomes().await.len(), 3);
        world.stop().await;
    });
}

#[test]
fn pr_213_the_first_policy_that_an_outcome_names_is_the_one_that_is_kept() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let named = |state, policy: Option<u8>| {
            let policy_sha256 = policy.map(|byte| Sha256Hex([byte; 32]));
            vec![PatchOutcome { policy_sha256, ..outcome(1, state) }]
        };
        // An older agent names none, and says it once it has been updated. Nothing said later moves it.
        let steps = [
            (OutcomeState::RestartPending, None, None),
            (OutcomeState::RestartPending, Some(7), Some(7)),
            (OutcomeState::Failed, Some(8), Some(7)),
            (OutcomeState::Verified, None, Some(7)),
            (OutcomeState::Verified, Some(9), Some(7)),
        ];
        for (n, (state, sent, kept)) in (1..).zip(steps) {
            let report = PatchReport { outcomes: named(state, sent), ..report(n, u64::from(n)) };
            assert_eq!(world.send(&report, T0 + u64::from(n)).await, ACCEPTED);
            let rows = world.outcomes().await;
            assert_eq!(rows.iter().map(|row| row.outcome.clone()).collect::<Vec<_>>(), named(state, kept), "step {n}");
        }
        // One that was verified before anybody named its policy gets it too, and nothing else of it moves.
        let late = |state, policy| vec![PatchOutcome { policy_sha256: policy, ..outcome(2, state) }];
        for (n, state, policy) in
            [(6, OutcomeState::Verified, None), (7, OutcomeState::Failed, Some(Sha256Hex([7; 32])))]
        {
            let report = PatchReport { outcomes: late(state, policy), ..report(n, u64::from(n)) };
            assert_eq!(world.send(&report, T0 + u64::from(n)).await, ACCEPTED);
        }
        let rows = world.outcomes().await;
        assert_eq!(rows[1].outcome, late(OutcomeState::Verified, Some(Sha256Hex([7; 32])))[0]);
        world.stop().await;
    });
}

#[test]
fn mt_158_a_device_pushes_out_only_its_own_oldest_outcomes() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let device = world.device.as_str().to_owned();
        let tenant = world.scope.tenant().as_str().to_owned();
        let fill = format!(
            "INSERT INTO app.device_patch_outcomes
                 (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state, started_at,
                  started_source, changed_at, changed_source, licence_accepted, first_received_at, last_received_at)
             SELECT gen_random_uuid(), '{tenant}', '{device}', gen_random_uuid(), 'download', gen_random_uuid(), 1,
                    'downloaded', now(), 'server_estimate', now(), 'server_estimate', false,
                    'epoch'::timestamptz + n * interval '1 second', 'epoch'::timestamptz + n * interval '1 second'
             FROM generate_series(1, {PATCH_OUTCOMES_PER_DEVICE}) AS n"
        );
        super::must(&mut world.admin, &fill).await;
        let outcomes = vec![outcome(1, OutcomeState::Failed), outcome(2, OutcomeState::Unknown)];
        assert_eq!(world.send(&PatchReport { outcomes, ..report(1, 1) }, T0).await, ACCEPTED);
        let rows = world.outcomes().await;
        assert_eq!(rows.len(), PATCH_OUTCOMES_PER_DEVICE as usize);
        assert_eq!(rows.first().expect("a row").first_received_at_ms, 3_000, "the two oldest made room");
        assert_eq!(rows.last().expect("a row").first_received_at_ms, T0);
        let other: i64 =
            sqlx::query_scalar("SELECT count(*) FROM app.device_patch_outcomes WHERE tenant_id <> $1::uuid")
                .bind(&tenant)
                .fetch_one(&mut world.admin)
                .await
                .expect("count");
        assert_eq!(other, 1, "another tenant's stays");
        world.stop().await;
    });
}

#[test]
fn mt_158_the_guards_the_locks_and_the_constraints() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        // MT-95: nothing without the tenant's row, and nothing of place 11 after a row of place 13.
        let first = report(1, 1);
        let row_id = new_id(1);
        let input = CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &[],
            device_id: &world.device,
            report: &first,
            received_at_ms: T0,
        };
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        assert_eq!(tx.commit_patch_report(&input).await.expect_err("no tenant").kind(), ErrorKind::LockOrder);
        drop(tx);
        // A count that does not match, and a report that its own writer refuses.
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        let short = PatchReport { outcomes: vec![outcome(1, OutcomeState::Failed)], ..report(1, 1) };
        let bad = CommitPatchReportInput { report: &short, ..input };
        assert_eq!(tx.commit_patch_report(&bad).await.expect_err("no row for it").kind(), ErrorKind::Invalid);
        drop(tx);
        assert_eq!(world.try_send(&report(1, 0), T0).await.expect_err("sequence 0").kind(), ErrorKind::Invalid);
        assert_eq!(world.stored().await, None);

        // The database holds the shape by itself.
        let (t1, d1) = (world.scope.tenant().as_str().to_owned(), world.device.as_str().to_owned());
        assert_eq!(world.send(&first, T0).await, ACCEPTED);
        let mut conn = web(&world.database).await;
        for sql in [
            "UPDATE app.device_patch_reports SET snapshot_received_at = NULL",
            "UPDATE app.device_patch_reports SET report = report - 'snapshot'",
            "UPDATE app.device_patch_reports SET report = '[]'",
            "UPDATE app.device_patch_reports SET report = report || '{\"outcomes\": []}'",
            "UPDATE app.device_patch_reports SET sequence = 0",
        ] {
            let sql = format!("{sql} WHERE tenant_id = '{t1}' AND device_id = '{d1}'");
            let err = super::in_tenant(&mut conn, Some(&t1), &sql).await.expect_err(&sql);
            assert_eq!(sqlstate(&err), "23514", "{sql}");
        }
        let _ = conn.close().await;

        // Revoked, removed and unknown devices store nothing.
        super::must(&mut world.admin, &format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{d1}'"))
            .await;
        assert_eq!(world.send(&report(2, 2), T0).await, CommitPatchReportOutcome::DeviceAgentRemoved);
        super::must(&mut world.admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{d1}'")).await;
        assert_eq!(world.send(&report(2, 2), T0).await, CommitPatchReportOutcome::DeviceRevoked);
        assert_eq!(world.stored().await.expect("kept").report.sequence, 1, "what it said before stays readable");
        world.device = id(&fixture_id(2, 6));
        assert_eq!(
            world.send(&report(2, 2), T0).await,
            CommitPatchReportOutcome::DeviceRevoked,
            "another tenant's device does not exist here"
        );
        assert_eq!(world.stored().await, None);
        world.stop().await;
    });
}

/// `MT-188`, `WU-121`, `WU-122`, `MT-3`: what devices were offered is read in one tenant, for its active devices, and by exactly
/// the key and the limit that are asked for. A report that cannot be read is told apart from one that has nothing.
#[test]
fn wu_121_offers_are_read_by_key_and_limit_and_only_of_active_devices_of_the_tenant() {
    use crate::{Offers, TenantScope};
    use ownrmm_proto::policy::{ApprovalLimit, UpdateKey};
    run(async {
        let Some(mut world) = World::start().await else { return };
        let (device, foreign) = (world.device.clone(), id(&fixture_id(2, 6)));
        let mut told = report(1, 1);
        told.snapshot = Some(list(T0));
        assert_eq!(
            world.send(&told, T0 + 5).await,
            CommitPatchReportOutcome::Accepted { passed_over: 0, missing_evicted: 0 }
        );
        let ids = [device.clone(), foreign.clone(), new_id(999)];
        let (kb, update) = (UpdateKey::Kb(5_071_959), UpdateKey::Update(new_id(500)));
        let read = async |scope: &TenantScope, key: &UpdateKey, limit: Option<ApprovalLimit>| {
            let mut tx = scope.begin_read(&world.db).await.expect("begin");
            tx.device_offers(&ids, key, limit).await.expect("read")
        };
        let offers = &list(T0).updates;
        for key in [&kb, &update] {
            let found = read(&world.scope, key, None).await;
            assert_eq!(found.len(), 1, "neither the device of another tenant nor one that is nobody's");
            assert_eq!((&found[0].device_id, found[0].snapshot), (&device, Some((at(T0), T0 + 5))));
            assert_eq!(found[0].offers, Offers::Some(SourceKind::WindowsUpdate, offers.clone()));
        }
        let matches =
            async |key: &UpdateKey, limit| read(&world.scope, key, Some(limit)).await[0].offers != Offers::None;
        assert!(matches(&update, ApprovalLimit::ThroughRevision(200)).await);
        assert!(!matches(&update, ApprovalLimit::ThroughRevision(20)).await);
        assert!(matches(&kb, ApprovalLimit::ReleasedThroughMs(T0)).await);
        assert!(!matches(&kb, ApprovalLimit::ReleasedThroughMs(T0 + 1)).await);
        assert_eq!(read(&world.scope, &UpdateKey::Kb(507_195), None).await[0].offers, Offers::None);
        let other = TenantScope::for_claimed(&Claimed { tenant: id(&fixture_id(2, 1)), id: id(&fixture_id(2, 1)) });
        let there = read(&other.expect("scope"), &kb, None).await;
        assert_eq!(there.iter().map(|found| &found.device_id).collect::<Vec<_>>(), [&foreign]);

        let whole = async || {
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            tx.tenant_offers(None, 100).await.expect("read").offers
        };
        let listed = whole().await;
        assert_eq!((listed.len(), &listed[0].update), (1, &offers[0]));
        assert_eq!(listed[0].rings.iter().map(|(_, devices)| devices).sum::<u64>(), 1);

        // A report that this server cannot read is always `Offers::Unreadable`, regardless of key (`WU-125`).
        let change = |set: &str| format!("UPDATE app.{set} = '{device}'");
        let mut admin = world.database.connect_as_superuser(true).await;
        super::must(&mut admin, &change("device_patch_reports SET report = report - 'manager' WHERE device_id")).await;
        assert_eq!(read(&world.scope, &kb, None).await[0].offers, Offers::Unreadable);
        assert_eq!(read(&world.scope, &UpdateKey::Kb(1), None).await[0].offers, Offers::Unreadable);
        // A device whose agent was removed, and one that is revoked.
        for column in ["agent_removed_at", "revoked_at"] {
            super::must(&mut admin, &change(&format!("devices SET {column} = now() WHERE id"))).await;
            assert!(read(&world.scope, &kb, None).await.is_empty(), "{column}");
            assert!(whole().await.is_empty(), "{column}");
            super::must(&mut admin, &change(&format!("devices SET {column} = NULL WHERE id"))).await;
        }
        assert_eq!(read(&world.scope, &kb, None).await.len(), 1);
        let _ = admin.close().await;
        world.stop().await;
    });
}

/// `MT-188`: an update whose description this server cannot read, as after a step back to an older one, hides no other and does
/// not end the list. What has no release date comes last, also across pages.
#[test]
fn mt_188_an_update_that_cannot_be_read_hides_no_other() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let mut told = report(1, 1);
        let mut listed = list(T0);
        let first = listed.updates[0].clone();
        listed.updates = (0..5)
            .map(|n: u32| {
                let mut update = first.clone();
                update.identity = UpdateIdentity::new(new_id(500 + n), 1).expect("valid");
                let released = ReleaseEvidence { kind: EvidenceKind::Published, at_ms: T0 - u64::from(n) };
                update.evidence = (n < 3).then_some(released);
                update
            })
            .collect();
        listed.updates.sort_by(|a, b| a.identity.cmp(&b.identity));
        listed.offered = 5;
        told.snapshot = Some(listed.clone());
        assert_eq!(world.send(&told, T0 + 5).await, ACCEPTED);
        let pages = async || {
            let (mut found, mut pages, mut after) = (Vec::new(), 0, None);
            loop {
                let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
                let page = tx.tenant_offers(after.as_ref(), 1).await.expect("read");
                found.extend(page.offers);
                pages += 1;
                assert!(pages < 10, "the pages end");
                let Some(next) = page.next else { return found };
                after = Some(next);
            }
        };
        let order: Vec<Id> = pages().await.iter().map(|offer| offer.update.identity.update_id().clone()).collect();
        let mut undated = [new_id(503), new_id(504)];
        undated.sort();
        assert_eq!(order, [[new_id(500), new_id(501), new_id(502)].as_slice(), &undated].concat());

        let place = listed.updates.iter().position(|update| *update.identity.update_id() == new_id(501)).expect("it");
        let other = listed.updates.iter().position(|update| *update.identity.update_id() == new_id(500)).expect("it");
        let later = format!(
            "UPDATE app.device_patch_reports
             SET report = jsonb_set(jsonb_set(report, '{{snapshot,updates,{place},classification}}', '\"later\"'),
                                    '{{snapshot,updates,{other},decision}}', '\"later\"')
             WHERE device_id = '{}'",
            world.device
        );
        let mut admin = world.database.connect_as_superuser(true).await;
        super::must(&mut admin, &later).await;
        let _ = admin.close().await;
        // The first cannot be read either, because its decision is one of its members.
        assert_eq!(pages().await.len(), 3);
        world.stop().await;
    });
}

/// `MT-250`: who goes back to Windows' own updating: those whose hold ends or has gone, and those that held it and were not
/// heard from. Nobody else, no other tenant's, and none that this server cannot read.
#[test]
fn mt_250_the_devices_whose_hold_ends_has_gone_or_was_not_heard_of() {
    const DAY: u64 = 86_400_000;
    run(async {
        let Some(mut world) = World::start().await else { return };
        let held =
            |at_ms| HoldReport { state: HoldState::Held, ends: Some((at_ms, HoldWait::UpdateMissing)), gone: None };
        let gone = Some((HoldGone::Limit, at(T0)));
        let mut admin = world.database.connect_as_superuser(true).await;
        let device = format!("devices SET last_seen_at = 'epoch'::timestamptz + {T0} * interval '1 millisecond'");
        let device = format!("UPDATE app.{device} WHERE id = '{}'", world.device);
        super::must(&mut admin, &device).await;
        let cases = [
            (None, T0 + DAY, false),
            (Some(HoldReport { state: HoldState::None, ends: None, gone: None }), T0 + DAY, false),
            (Some(held(T0 + DAY + 1)), T0 + DAY, false),
            (Some(held(T0 + DAY)), T0 + DAY, true),
            (Some(held(T0)), T0 + DAY, true),
            (Some(HoldReport { state: HoldState::Gone, gone, ends: None }), 0, true),
        ];
        for (n, (hold, until, is_named)) in (1_u32..).zip(cases) {
            let mut told = report(n, u64::from(n));
            told.hold = hold;
            if hold.is_some_and(|hold| hold.state == HoldState::Held) {
                told.automatic_updates = AutomaticUpdates::Held;
            }
            assert_eq!(world.send(&told, T0 + u64::from(n)).await, ACCEPTED);
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            let found = tx.devices_with_ending_hold(until).await.expect("read");
            assert_eq!(found.len(), usize::from(is_named), "{hold:?}");
            if let Some(row) = found.first() {
                assert_eq!((&row.device_id, row.contact.last_seen_ms), (&world.device, Some(T0)));
                assert_eq!(row.hold, hold.map(|hold| (hold, InventoryTimeSource::ServerEstimate)));
                assert_eq!((row.collected_ms, row.received_ms), (T0, T0 + u64::from(n)));
            }
        }
        let read = async || {
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            tx.devices_with_ending_hold(0).await.expect("read")
        };
        let of = format!("device_id = '{}'", world.device);
        let later = "report = jsonb_set(report, '{hold,reason}', '\"later\"')";
        super::must(&mut admin, &format!("UPDATE app.device_patch_reports SET {later} WHERE {of}")).await;
        assert_eq!(read().await.first().map(|row| row.hold), Some(None), "a word of a newer server");
        let removed = format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{}'", world.device);
        super::must(&mut admin, &removed).await;
        assert!(read().await.is_empty());
        let _ = admin.close().await;
        world.stop().await;
    });
}

/// `WU-125`, `MT-187`: the tenants that a look at all of them reads are those that are not archived, by name, up to the bound,
/// beyond the first page of the function that names them. Nobody but a `super_admin` gets any.
#[test]
fn wu_125_the_tenants_to_read_are_counted_beyond_one_page_and_without_the_archived() {
    use crate::platform::PlatformTx;
    run(async {
        let Some(world) = World::start().await else { return };
        let mut admin = world.database.connect_as_superuser(true).await;
        super::must(
            &mut admin,
            "INSERT INTO app.tenants (id, name, created_at, archived_at)
             SELECT gen_random_uuid(), 'Zz ' || lpad(n::text, 4, '0'), now(), CASE WHEN n % 10 = 0 THEN now() END
             FROM generate_series(1, 250) AS n",
        )
        .await;
        let here = super::count(&mut admin, "SELECT count(*) FROM app.tenants WHERE archived_at IS NULL").await;
        let here = usize::try_from(here).expect("few");
        let operator = id(super::ADMIN);
        let mut tx = PlatformTx::begin_read(&world.db).await.expect("begin");
        let (all, has_more) = tx.tenants_to_read(&operator, 500).await.expect("read");
        assert_eq!((all.len(), has_more), (here, false));
        assert_eq!(all.iter().collect::<std::collections::BTreeSet<_>>().len(), here, "each once");
        let (some, has_more) = tx.tenants_to_read(&operator, here).await.expect("read");
        assert_eq!((some.len(), has_more), (here, false));
        let (some, has_more) = tx.tenants_to_read(&operator, 210).await.expect("read");
        assert_eq!((&some[..], has_more), (&all[..210], true));
        let refused = tx.tenants_to_read(&new_id(4), 5).await.expect_err("nobody");
        assert_eq!(refused.kind(), ErrorKind::Denied);
        drop(tx);
        let _ = admin.close().await;
        world.stop().await;
    });
}
