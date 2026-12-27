//! `backup.report` (`backup.v2`) over real sockets against PostgreSQL 18 (`docs/spec/protocol.md`, `PR-260` to
//! `PR-262`; `docs/spec/multi-tenancy.md`, `MT-220`; `docs/spec/backup-monitoring.md`, `Q-247`).

use std::time::Duration;

use ownrmm_db::{ArchiveOutcome, Hold, StoredBackupReport, TenantScope};
use ownrmm_proto::backup::*;
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, UNINSTALL_FEATURE, UninstallActorKind, UninstallActorReport, UninstallMechanism,
    UninstallSource,
};

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::world::{Account, World};
use super::*;

fn report(byte: u8, sequence: u64, now: u64) -> BackupReport {
    let ran = BackupRun {
        outcome: BackupOutcome::Failed,
        reason: None,
        started_ms: Some(now - 9_000),
        ended_ms: Some(now - 5_000),
        duration_ms: Some(4_000),
    };
    let job = BackupJob {
        job_id: 3,
        last_run: ran,
        last_completed_ms: Some(now - 90_000),
        last_error: Some(BackupError { at_ms: now - 5_000, category: BackupErrorCategory::Network }),
    };
    BackupReport {
        report_id: Id::from_bytes([byte; 16]),
        sequence,
        collected_at_ms: now,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: now,
        state: BackupState::Found,
        program_present: true,
        incomplete: false,
        installations: vec![BackupInstallation {
            source_id: "0123456789abcdef".to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![job],
            jobs_omitted: 0,
        }],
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
        assert!(welcome.features.iter().any(|name| name == BACKUP_FEATURE), "PR-260: the server announces backup.v2");
        assert!(!welcome.features.iter().any(|name| name == "backup.v1"), "PR-260: backup.v1 is retired");
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
        Self { ws, seq: 1 }
    }

    async fn send(&mut self, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, None, frame).await;
    }

    async fn report(&mut self, report: &BackupReport) -> ServerFrame {
        self.send(AgentFrame::BackupReport(Box::new(report.clone()))).await;
        self.answer().await
    }

    async fn send_raw(&mut self, json: &str) -> ServerFrame {
        self.ws.send_text(json.as_bytes()).await;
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

fn ack(report: &BackupReport, status: BackupAckStatus, reason: Option<BackupRejectReason>) -> ServerFrame {
    ServerFrame::BackupReportAck(BackupReportAck { report_id: report.report_id.clone(), status, reason })
}

fn is_error(frame: &ServerFrame, code: &str) -> bool {
    matches!(frame, ServerFrame::Error(error) if error.code == code)
}

async fn stored(world: &World, admin: &Account, tenant: &Id, device: &Id) -> Option<StoredBackupReport> {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.device_backup_report(device).await.expect("read")
}

#[test]
fn pr_262_mt_220_a_report_is_stored_then_confirmed_and_the_newest_stays() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("backup-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Backup").await;
        let other_tenant = world.tenant(&cookie, "Clinic Other").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 211).await;
        let now = world.now_ms();

        let mut agent = Agent::connect(&world, &device, &key, &[BACKUP_FEATURE]).await;
        let first = report(1, 7, now);
        assert_eq!(agent.report(&first).await, ack(&first, BackupAckStatus::Accepted, None));
        let kept = stored(&world, &admin, &tenant, &device).await.expect("there when the answer arrives");
        assert_eq!(kept.report, first, "an honest report is stored as it came");
        assert!(kept.received_at_ms >= now);
        assert_eq!(agent.report(&first).await, ack(&first, BackupAckStatus::Duplicate, None));
        assert_eq!(stored(&world, &admin, &tenant, &device).await, Some(kept));
        // An agent that was started again counts from one.
        let mut agent = Agent::connect(&world, &device, &key, &[BACKUP_FEATURE]).await;
        let second = BackupReport { state: BackupState::Unavailable, installations: Vec::new(), ..report(2, 1, now) };
        assert_eq!(agent.report(&second).await, ack(&second, BackupAckStatus::Accepted, None));
        assert_eq!(stored(&world, &admin, &tenant, &device).await.expect("stored").report, second);
        // TM-24, MT-65: another tenant sees nothing of it.
        assert_eq!(stored(&world, &admin, &other_tenant, &device).await, None);

        // What the database does not keep is not confirmed.
        world.database.refuse_writes("device_backup_reports", Some("23514")).await;
        let third = report(3, 2, now);
        assert_eq!(
            agent.report(&third).await,
            ack(&third, BackupAckStatus::Rejected, Some(BackupRejectReason::InvalidReport))
        );
        world.database.refuse_writes("device_backup_reports", Some("57014")).await;
        agent.send(AgentFrame::BackupReport(Box::new(third))).await;
        agent.ws.expect_close(close::GOING_AWAY).await;
        assert_eq!(stored(&world, &admin, &tenant, &device).await.expect("kept").report, second);
        world.stop().await;
    });
}

#[test]
fn bk_13_pr_261_removed_v1_fields_and_unknown_categories_are_refused_without_storing_or_logging() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("backup-hostile", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Hostile").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 212).await;
        let now = world.now_ms();
        let mut agent = Agent::connect(&world, &device, &key, &[BACKUP_FEATURE]).await;

        let make_frame = |seq: u64, byte: u8| {
            let framed = Framed { seq, re: None, frame: AgentFrame::BackupReport(Box::new(report(byte, seq, now))) };
            String::from_utf8(framed.encode(&EffectiveLimits::BUILT_IN).expect("valid")).expect("UTF-8")
        };

        let cases: &[(&str, &str)] = &[
            ("\"job_id\":3,", "\"job_id\":3,\"name\":\"correct horse battery staple\","),
            ("\"job_id\":3,", "\"job_id\":3,\"name\":null,"),
            ("\"job_id\":3,", "\"job_id\":3,\"name_withheld\":true,"),
            ("\"job_id\":3,", "\"job_id\":3,\"name_withheld\":false,"),
            ("\"category\":\"network\"", "\"category\":\"network\",\"text\":\"storage server backup network\""),
            ("\"category\":\"network\"", "\"category\":\"network\",\"text\":null"),
            ("\"category\":\"network\"", "\"text\":\"password zebra-hunter2 failed\""),
            ("\"category\":\"network\"", "\"category\":\"made_up_category\""),
            ("0123456789abcdef", "zebra-hunter2-xx"),
        ];
        for (idx, (needle, replacement)) in cases.iter().enumerate() {
            let seq = agent.seq + 1;
            let good = make_frame(seq, u8::try_from(idx + 1).expect("byte"));
            let bad = good.replacen(needle, replacement, 1);
            assert_ne!(good, bad, "case {idx}");
            agent.seq = seq;
            let refused = agent.send_raw(&bad).await;
            assert!(is_error(&refused, ErrorFrame::INVALID), "case {idx}: {refused:?}");
            let shown = format!("{refused:?}");
            for secret in ["correct horse", "storage server", "zebra", "hunter2"] {
                assert!(!shown.contains(secret), "error leaked {secret}: {shown}");
            }
        }
        // Nothing was stored from any refused frame, and a valid backup.v2 report still succeeds on the open channel.
        assert_eq!(stored(&world, &admin, &tenant, &device).await, None);
        let valid = report(99, 99, now);
        assert_eq!(agent.report(&valid).await, ack(&valid, BackupAckStatus::Accepted, None));
        let kept = stored(&world, &admin, &tenant, &device).await.expect("stored").report;
        assert_eq!(kept, valid);

        let log = world.server.log.lines().join("\n");
        for secret in ["correct horse", "storage server", "zebra", "hunter2"] {
            assert!(!log.contains(secret), "server log leaked {secret}: {log}");
        }
        world.stop().await;
    });
}

#[test]
fn pr_149_pr_260_old_and_v1_agents_removed_devices_and_archived_tenants() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("backup-guard", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Guard").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 213).await;
        let (removed, removed_key) = enroll_device(&world, &cookie, &tenant, "Site B", 214).await;
        let now = world.now_ms();
        let first = report(1, 1, now);

        // PR-58: before `hello`.
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(&device, &key, now).await;
        let mut early = Agent { ws, seq: 0 };
        assert!(is_error(&early.report(&first).await, ErrorFrame::NOT_ALLOWED));

        // PR-149, PR-260: an agent without backup.v2 (including one offering only retired backup.v1) negotiates no
        // backup feature. A valid backup.v2 frame answers `not_allowed`, while a legacy backup.v1 payload fails
        // decode first with `invalid` (PR-57); the connection stays open and no DB row is stored (`unknown`).
        for features in [&[INVENTORY_FEATURE][..], &["backup.v1", INVENTORY_FEATURE][..]] {
            let mut old = Agent::connect(&world, &device, &key, features).await;
            assert!(is_error(&old.report(&first).await, ErrorFrame::NOT_ALLOWED));
            let next_seq = old.seq + 1;
            let good = Framed { seq: next_seq, re: None, frame: AgentFrame::BackupReport(Box::new(first.clone())) };
            let v1_payload = String::from_utf8(good.encode(&EffectiveLimits::BUILT_IN).expect("valid"))
                .expect("UTF-8")
                .replacen("\"job_id\":3,", "\"job_id\":3,\"name\":\"Office to B2\",", 1);
            old.seq = next_seq;
            assert!(is_error(&old.send_raw(&v1_payload).await, ErrorFrame::INVALID));
            assert_eq!(stored(&world, &admin, &tenant, &device).await, None);
        }

        // PR-186: a device whose agent was removed.
        let mut gone = Agent::connect(&world, &removed, &removed_key, &[BACKUP_FEATURE, UNINSTALL_FEATURE]).await;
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
        gone.ws.expect_close(1000).await;
        let mut gone = Agent::connect(&world, &removed, &removed_key, &[BACKUP_FEATURE, UNINSTALL_FEATURE]).await;
        assert!(is_error(&gone.report(&first).await, ErrorFrame::NOT_ALLOWED));
        assert_eq!(stored(&world, &admin, &tenant, &removed).await, None);

        // MT-7: the tenant is archived while the connection is open.
        let mut agent = Agent::connect(&world, &device, &key, &[BACKUP_FEATURE]).await;
        assert_eq!(agent.report(&first).await, ack(&first, BackupAckStatus::Accepted, None));
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        let archived = tx.archive_tenant(&admin.id, world.now_ms()).await.expect("archive");
        assert!(matches!(archived, ArchiveOutcome::Archived { .. }));
        tx.commit().await.expect("commit");
        let late = report(2, 2, now);
        let answer = tokio::time::timeout(Duration::from_secs(20), agent.report(&late)).await.expect("an answer");
        assert_eq!(answer, ack(&late, BackupAckStatus::Rejected, Some(BackupRejectReason::ArchivedTenant)));
        assert_eq!(stored(&world, &admin, &tenant, &device).await.expect("kept").report, first);
        world.stop().await;
    });
}
