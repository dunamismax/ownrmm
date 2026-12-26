//! The last backup report of a device (`MT-220`; `PR-262`).

use ownrmm_proto::backup::{
    BackupInstallation, BackupJob, BackupPlace, BackupReport, BackupRun, BackupState, BackupUnknown,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use sqlx::Connection as _;

use super::{fixture_id, id, must, new_id, two_tenants};
use crate::cross_tenant::Claimed;
use crate::{CommitBackupReportInput, CommitBackupReportOutcome, ErrorKind, Hold, StoredBackupReport, TenantScope};

const T0: u64 = 1_798_200_000_000;

fn report(n: u32, sequence: u64) -> BackupReport {
    let job = BackupJob {
        job_id: 1,
        name: Some("Office to B2".to_owned()),
        name_withheld: false,
        last_run: BackupRun::unknown(BackupUnknown::NotFinished),
        last_completed_ms: Some(T0 - 5),
        last_error: None,
    };
    BackupReport {
        report_id: new_id(n),
        sequence,
        collected_at_ms: T0,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: T0 + 3,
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

#[test]
fn mt_220_the_last_report_takes_the_place_of_the_one_before() {
    crate::testing::run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let (tenant, device) = (id(&fixture_id(1, 1)), id(&fixture_id(1, 6)));
        let other_device = id(&fixture_id(2, 6));
        must(&mut admin, "DELETE FROM app.device_backup_reports").await;
        let db = database.connect(3).await;
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope");
        let mut rows = 9_000;
        let mut send = async |report: &BackupReport, device: &Id, received_at_ms: u64| {
            rows += 1;
            let row_id = new_id(rows);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let input = CommitBackupReportInput { row_id: &row_id, device_id: device, report, received_at_ms };
            let outcome = tx.commit_backup_report(&input).await;
            if outcome.is_ok() {
                tx.commit().await.expect("commit");
            } else {
                let _ = tx.rollback().await;
            }
            outcome
        };
        let stored = async |device: &Id| {
            let mut tx = scope.begin(&db).await.expect("begin");
            tx.device_backup_report(device).await.expect("read")
        };
        assert_eq!(stored(&device).await, None, "a PC that never said anything");
        let first = report(1, 40);
        assert_eq!(send(&first, &device, T0 + 100).await.expect("stored"), CommitBackupReportOutcome::Accepted);
        let kept = StoredBackupReport { report: first.clone(), received_at_ms: T0 + 100 };
        assert_eq!(stored(&device).await, Some(kept.clone()));
        // The same once more changes nothing, not even the time.
        assert_eq!(send(&first, &device, T0 + 200).await.expect("known"), CommitBackupReportOutcome::Duplicate);
        assert_eq!(stored(&device).await, Some(kept));
        // The agent was started again, and counts from the beginning.
        let second = BackupReport { state: BackupState::NotFound, installations: Vec::new(), ..report(2, 1) };
        assert_eq!(send(&second, &device, T0 + 300).await.expect("stored"), CommitBackupReportOutcome::Accepted);
        assert_eq!(stored(&device).await, Some(StoredBackupReport { report: second, received_at_ms: T0 + 300 }));
        // MT-65: another tenant's device is none.
        assert_eq!(send(&first, &other_device, T0).await.expect("gone"), CommitBackupReportOutcome::DeviceRevoked);
        assert_eq!(stored(&other_device).await, None);
        // What the reader would refuse is not written.
        let odd = BackupReport { state: BackupState::NotFound, ..report(3, 2) };
        assert_eq!(send(&odd, &device, T0).await.expect_err("invalid").kind(), ErrorKind::Invalid);
        // The tenant's row comes first (MT-95).
        let mut tx = scope.begin(&db).await.expect("begin");
        let row_id = new_id(8_000);
        let input = CommitBackupReportInput { row_id: &row_id, device_id: &device, report: &first, received_at_ms: T0 };
        assert_eq!(tx.commit_backup_report(&input).await.expect_err("no tenant").kind(), ErrorKind::LockOrder);
        drop(tx);

        for (column, outcome) in [
            ("agent_removed_at", CommitBackupReportOutcome::DeviceAgentRemoved),
            ("revoked_at", CommitBackupReportOutcome::DeviceRevoked),
        ] {
            must(&mut admin, &format!("UPDATE app.devices SET {column} = now() WHERE id = '{}'", device.as_str()))
                .await;
            assert_eq!(send(&report(5, 9), &device, T0).await.expect("answered"), outcome);
        }
        // A `CHECK` that is asked something it does not know lets nothing in.
        for wrong in ["{}", "[]", "null", "{\"installations\": null}", "{\"installations\": {}}"] {
            let sql = format!("UPDATE app.device_backup_reports SET report = '{wrong}'");
            let refused = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await;
            assert!(refused.is_err(), "{wrong}");
        }
        db.close().await;
        let _ = admin.close().await;
        database.destroy().await;
    });
}
