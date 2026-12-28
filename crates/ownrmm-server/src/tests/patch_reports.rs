//! `patch.report` over real sockets against PostgreSQL 18 (`docs/spec/protocol.md`, `PR-191` to `PR-193`;
//! `docs/spec/multi-tenancy.md`, `MT-158`): old agents, order, outcomes, and that nothing is confirmed that is not
//! kept.

use std::time::Duration;

use ownrmm_db::{ArchiveOutcome, Hold, StoredPatchOutcome, StoredPatchReport, TenantScope};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource};
use ownrmm_proto::patch::*;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, UNINSTALL_FEATURE, UninstallActorKind, UninstallActorReport, UninstallMechanism,
    UninstallSource,
};

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::world::{Account, World};
use super::*;

fn at(at_ms: u64) -> Moment {
    Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate }
}

pub(super) fn report(byte: u8, sequence: u64, now: u64) -> PatchReport {
    let source = PatchSource { kind: SourceKind::WindowsUpdate, service_id: Some(Id::from_bytes([7; 16])) };
    PatchReport {
        report_id: Id::from_bytes([byte; 16]),
        sequence,
        collected: at(now),
        policy_sha256: None,
        control: PatchControl::Observe,
        manager: UpdateManager::None,
        source: source.clone(),
        automatic_updates: AutomaticUpdates::Left,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: Some(ScanAttempt {
            trigger: ScanTrigger::Startup,
            started: at(now),
            finished: at(now),
            result: ScanResult::Succeeded,
            source: source.clone(),
            hresult: None,
        }),
        snapshot: Some(PatchSnapshot {
            observed: at(now),
            source,
            incomplete: Vec::new(),
            offered: 0,
            last_complete: Some(at(now)),
            updates: Vec::new(),
        }),
        outcomes: Vec::new(),
        restart: RestartReport::None,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings: Vec::new(),
    }
}

pub(super) fn outcome(byte: u8, now: u64) -> PatchOutcome {
    PatchOutcome {
        outcome_id: Id::from_bytes([byte; 16]),
        operation: OutcomeOperation::Install,
        identity: UpdateIdentity::new(Id::from_bytes([3; 16]), 200).expect("valid"),
        state: OutcomeState::Failed,
        started: at(now),
        changed: at(now),
        licence_accepted: false,
        hresult: Some(0x8024_0022),
        policy_sha256: Some(Sha256Hex([0x5a; 32])),
    }
}

/// One agent's connection.
struct Agent {
    ws: TestWsClient,
    seq: u64,
}

impl Agent {
    async fn connect(world: &World, device: &Id, key: &SigningKey, features: &[&str]) -> Self {
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let welcome = ws.authenticate(device, key, world.now_ms()).await;
        assert!(welcome.features.iter().any(|name| name == PATCH_FEATURE), "PR-191: the server announces it");
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
        Self { ws, seq: 1 }
    }

    async fn send(&mut self, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, None, frame).await;
    }

    /// Sends a report and gives the answer to it.
    async fn report(&mut self, report: &PatchReport) -> ServerFrame {
        self.send(AgentFrame::PatchReport(Box::new(report.clone()))).await;
        self.answer().await
    }

    async fn answer(&mut self) -> ServerFrame {
        loop {
            let Framed { re, frame, .. } = self.ws.recv_server_frame().await;
            if !matches!(frame, ServerFrame::PolicySet(_)) {
                assert_eq!(re, Some(self.seq));
                return frame;
            }
        }
    }
}

fn ack(report: &PatchReport, status: PatchAckStatus, accepted: Option<&PatchReport>) -> ServerFrame {
    ServerFrame::PatchReportAck(PatchReportAck {
        report_id: report.report_id.clone(),
        sequence: report.sequence,
        status,
        accepted: accepted.map(|stored| (stored.sequence, stored.report_id.clone())),
        reason: None,
    })
}

fn rejected(report: &PatchReport, reason: PatchRejectReason) -> ServerFrame {
    let ServerFrame::PatchReportAck(ack) = ack(report, PatchAckStatus::Rejected, None) else { unreachable!() };
    ServerFrame::PatchReportAck(PatchReportAck { reason: Some(reason), ..ack })
}

fn is_not_allowed(frame: &ServerFrame) -> bool {
    matches!(frame, ServerFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED)
}

async fn stored(
    world: &World,
    admin: &Account,
    tenant: &Id,
    device: &Id,
) -> (Option<StoredPatchReport>, Vec<StoredPatchOutcome>) {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    let report = tx.device_patch_report(device).await.expect("read");
    (report, tx.device_patch_outcomes(device, 0, 100).await.expect("read"))
}

#[test]
fn pr_191_pr_192_pr_193_a_report_is_stored_then_confirmed_and_never_twice() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("patch-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Patch").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 201).await;
        let now = world.now_ms();

        let mut agent = Agent::connect(&world, &device, &key, &[PATCH_FEATURE]).await;
        let first = PatchReport { outcomes: vec![outcome(9, now)], ..report(1, 5, now) };
        assert_eq!(agent.report(&first).await, ack(&first, PatchAckStatus::Accepted, Some(&first)));
        // What the server confirms is there when the answer arrives.
        let (kept, outcomes) = stored(&world, &admin, &tenant, &device).await;
        let kept = kept.expect("stored");
        assert_eq!(kept.report, PatchReport { outcomes: Vec::new(), ..first.clone() });
        assert_eq!(
            outcomes.iter().map(|row| &row.outcome).collect::<Vec<_>>(),
            first.outcomes.iter().collect::<Vec<_>>()
        );
        assert!(kept.received_at_ms >= now);

        // PR-174: the same again, an older one, and the same again on another connection.
        assert_eq!(agent.report(&first).await, ack(&first, PatchAckStatus::Duplicate, Some(&first)));
        let older = report(2, 4, now);
        assert_eq!(agent.report(&older).await, ack(&older, PatchAckStatus::Stale, Some(&first)));
        let mut again = Agent::connect(&world, &device, &key, &[PATCH_FEATURE]).await;
        assert_eq!(again.report(&first).await, ack(&first, PatchAckStatus::Duplicate, Some(&first)));
        assert_eq!(stored(&world, &admin, &tenant, &device).await.0, Some(kept));

        // An outcome that names another update is passed over, and the report still goes through.
        let mut other = outcome(9, now);
        other.identity = UpdateIdentity::new(Id::from_bytes([3; 16]), 201).expect("valid");
        let next = PatchReport { outcomes: vec![other, outcome(10, now)], ..report(3, 6, now) };
        assert_eq!(again.report(&next).await, ack(&next, PatchAckStatus::Accepted, Some(&next)));
        let revisions: Vec<_> = stored(&world, &admin, &tenant, &device).await.1;
        assert_eq!(revisions.len(), 2);
        assert!(revisions.iter().all(|row| row.outcome.identity.revision() == 200));
        world.stop().await;
    });
}

#[test]
fn mt_158_pr_193_what_the_database_does_not_keep_is_never_confirmed() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("patch-fail", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Fail").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 202).await;
        let now = world.now_ms();
        let first = PatchReport { outcomes: vec![outcome(9, now)], ..report(1, 1, now) };

        // A failure that can pass: no answer, the channel closes, and nothing is left of the half-written report.
        world.database.refuse_patch_reports(Some("57014")).await;
        let mut agent = Agent::connect(&world, &device, &key, &[PATCH_FEATURE]).await;
        agent.send(AgentFrame::PatchReport(Box::new(first.clone()))).await;
        agent.ws.expect_close(close::GOING_AWAY).await;
        assert_eq!(stored(&world, &admin, &tenant, &device).await, (None, Vec::new()));

        // A report that the database will never take: refused once, and the device stays online.
        world.database.refuse_patch_reports(Some("23514")).await;
        let mut agent = Agent::connect(&world, &device, &key, &[PATCH_FEATURE]).await;
        assert_eq!(agent.report(&first).await, rejected(&first, PatchRejectReason::InvalidReport));
        assert_eq!(stored(&world, &admin, &tenant, &device).await, (None, Vec::new()));

        world.database.refuse_patch_reports(None).await;
        assert_eq!(agent.report(&first).await, ack(&first, PatchAckStatus::Accepted, Some(&first)));
        assert_eq!(stored(&world, &admin, &tenant, &device).await.1.len(), 1);
        world.stop().await;
    });
}

#[test]
fn pr_149_pr_191_old_agents_removed_devices_and_archived_tenants() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("patch-guard", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Guard").await;
        let other_tenant = world.tenant(&cookie, "Clinic Other").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 203).await;
        let (removed, removed_key) = enroll_device(&world, &cookie, &tenant, "Site B", 204).await;
        let now = world.now_ms();
        let first = report(1, 1, now);

        // PR-58: before `hello`.
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(&device, &key, now).await;
        let mut early = Agent { ws, seq: 0 };
        assert!(is_not_allowed(&early.report(&first).await));

        // PR-149: an agent that does not know the feature goes on as before, and one that sends it anyway is told so.
        let mut old = Agent::connect(&world, &device, &key, &[INVENTORY_FEATURE]).await;
        assert!(is_not_allowed(&old.report(&first).await));
        assert_eq!(stored(&world, &admin, &tenant, &device).await, (None, Vec::new()));

        // PR-186: a device whose agent was removed.
        let mut gone = Agent::connect(&world, &removed, &removed_key, &[PATCH_FEATURE, UNINSTALL_FEATURE]).await;
        gone.send(AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
            report_id: Id::from_bytes([0x77; 16]),
            source: UninstallSource::Local,
            request_id: None,
            mechanism: UninstallMechanism::Cli,
            actor: UninstallActorReport {
                kind: UninstallActorKind::WindowsAccount,
                name: Some("CORP\\alice".to_owned()),
                sid: None,
            },
            collected_at_ms: now,
            time_source: InventoryTimeSource::ServerEstimate,
        })))
        .await;
        assert!(matches!(gone.answer().await, ServerFrame::AgentUninstallAck(_)));
        // The server ends that connection. A removed device may come back, to ask for a lost receipt again.
        gone.ws.expect_close(1000).await;
        let mut gone = Agent::connect(&world, &removed, &removed_key, &[PATCH_FEATURE, UNINSTALL_FEATURE]).await;
        assert!(is_not_allowed(&gone.report(&first).await));
        assert_eq!(stored(&world, &admin, &tenant, &removed).await, (None, Vec::new()));

        // TM-24: another tenant sees nothing of it.
        let mut agent = Agent::connect(&world, &device, &key, &[PATCH_FEATURE]).await;
        assert_eq!(agent.report(&first).await, ack(&first, PatchAckStatus::Accepted, Some(&first)));
        assert_eq!(stored(&world, &admin, &other_tenant, &device).await, (None, Vec::new()));

        // MT-7: the tenant is archived while the connection is open.
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        let archived = tx.archive_tenant(&admin.id, world.now_ms()).await.expect("archive");
        assert!(matches!(archived, ArchiveOutcome::Archived { .. }));
        tx.commit().await.expect("commit");
        let late = report(2, 2, now);
        let answer = tokio::time::timeout(Duration::from_secs(20), agent.report(&late)).await.expect("an answer");
        assert_eq!(answer, rejected(&late, PatchRejectReason::ArchivedTenant));
        assert_eq!(stored(&world, &admin, &tenant, &device).await.0.expect("kept").report, first);
        world.stop().await;
    });
}
