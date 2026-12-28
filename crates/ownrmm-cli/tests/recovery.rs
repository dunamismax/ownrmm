//! End-to-end CLI tests for `P1.9b` isolated recovery: `audit verify` (snapshot/anchor/prefix),
//! `backup snapshot` (real `pg_dump --snapshot`), `sealing verify`, and `restore` (`arm-quarantine`,
//! `quarantine-db`, `revoke-device`, `disable-operator`, `release`).

use std::collections::BTreeMap;
use std::process::Command;

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::maintenance::SnapshotSession;
use ownrmm_db::platform::{NewSession, operator_for_sign_in};
use ownrmm_db::recovery::{AuditAnchor, StateDir};
use ownrmm_db::testing::{TestDatabase, run};
use ownrmm_db::{
    AuditRecord, Hold, NewDevice, NewJob, PlatformTx, SITES_PER_TENANT, SuperAdminView, TenantScope,
    seal_job_secret_env,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::Interpreter;

const GOOD_KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const WRONG_KEYS: &str = "1:6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const OTHER_VERSION_KEYS: &str = "2:7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ownrmm-cli"));
    cmd.env_remove("OWNRMM_MIGRATION_DATABASE_URL").env_remove("OWNRMM_DATABASE_URL").env_remove("OWNRMM_SEALING_KEYS");
    cmd
}

fn pg_dump_major_version() -> Option<u32> {
    let out = Command::new("pg_dump").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // e.g. "pg_dump (PostgreSQL) 18.7 (Homebrew)"
    text.split_whitespace().find_map(|tok| tok.split('.').next()?.parse::<u32>().ok().filter(|&v| v >= 10))
}

#[test]
fn tm_33_tm_53_q_48_cli_sealing_anchor_quarantine_withdrawals_and_release() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let work = std::env::temp_dir().join(format!("ownrmm-cli-recovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).expect("work dir");
        let state_dir_path = work.join("state");
        let anchor_path = work.join("anchor.json");

        // 1. Bootstrap first operator (creates sealed TOTP seed under GOOD_KEYS + platform audit entry #1).
        let boot = cli()
            .args(["bootstrap", "admin@example.test", "Admin"])
            .env("OWNRMM_DATABASE_URL", database.web_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("bootstrap");
        assert!(boot.status.success(), "{}", String::from_utf8_lossy(&boot.stderr));

        // 2. `sealing verify` passes with GOOD_KEYS, fails with WRONG_KEYS and OTHER_VERSION_KEYS, never leaks secrets.
        let ok_seal = cli()
            .args(["sealing", "verify"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("sealing verify");
        assert!(ok_seal.status.success(), "{}", String::from_utf8_lossy(&ok_seal.stderr));
        let ok_out = String::from_utf8_lossy(&ok_seal.stdout);
        assert!(ok_out.contains("operator_totp.seed_sealed: 1 rows"), "{ok_out}");
        assert!(ok_out.contains("0 failures"), "{ok_out}");

        for (label, bad_keys, expected_reason) in [
            ("wrong key", WRONG_KEYS, "decrypt_failed"),
            ("missing version", OTHER_VERSION_KEYS, "missing_key_version"),
        ] {
            let bad = cli()
                .args(["sealing", "verify"])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .env("OWNRMM_SEALING_KEYS", bad_keys)
                .output()
                .expect("sealing verify bad");
            assert_eq!(bad.status.code(), Some(1), "{label}");
            let stderr = String::from_utf8_lossy(&bad.stderr);
            assert!(stderr.contains(expected_reason), "{label}: {stderr}");
            assert!(!stderr.contains("5a5a") && !stderr.contains("6b6b") && !stderr.contains("7c7c"), "{stderr}");
        }

        // 3. Seed an active session, a tenant, a site, a device, and a queued job with sealed secret through ownrmm-db.
        let db = database.connect(2).await;
        let (admin_op, _) =
            operator_for_sign_in(&db, "admin@example.test").await.expect("lookup").expect("admin exists");
        let admin_id = admin_op.id;

        let session_id = Id::from_bytes([0x11; 16]);
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.create_session(&NewSession {
            id: session_id.clone(),
            operator: admin_id.clone(),
            token_sha256: [0x22; 32],
            created_ms: 1_800_000_000_000,
            expires_ms: 1_800_043_200_000,
            step_up_ms: Some(1_800_000_000_000),
        })
        .await
        .expect("session");
        ptx.commit().await.expect("commit session");

        let view = SuperAdminView::for_session(&db, &admin_id, &session_id).await.expect("view").expect("some");
        let tenant_id = Id::from_bytes([0x33; 16]);
        let scope = TenantScope::for_new_tenant(&view, &tenant_id).expect("scope");
        let mut ttx = scope.begin(&db).await.expect("ttx");
        ttx.create_tenant("Clinic", false, &admin_id, 1_800_000_000_100).await.expect("tenant");
        ttx.commit().await.expect("commit tenant");

        let site_id = Id::from_bytes([0x44; 16]);
        let device_id = Id::from_bytes([0x55; 16]);
        let job_id = Id::from_bytes([0x66; 16]);

        let mut stx = scope.begin(&db).await.expect("stx");
        stx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
        stx.create_site(&site_id, "Main", 1_800_000_000_110, SITES_PER_TENANT).await.expect("site");
        stx.commit().await.expect("commit site");

        let mut dtx = scope.begin(&db).await.expect("dtx");
        dtx.insert_device(&NewDevice {
            id: device_id.clone(),
            site: site_id.clone(),
            public_key: [0x88; 32],
            enrollment_token: None,
            enrolled_ms: 1_800_000_000_120,
            hostname: Some("lab-pc".to_owned()),
            os_family: None,
            os_version: None,
            arch: None,
            agent_version: None,
        })
        .await
        .expect("device");
        dtx.commit().await.expect("commit device");

        let parsed_keys = SealingKeys::parse(GOOD_KEYS).expect("keys");
        let secret_values = BTreeMap::from([("API_KEY".to_owned(), "super-secret-value".to_owned())]);
        let sealed_job = seal_job_secret_env(&parsed_keys, &job_id, [0x77; 24], &secret_values).expect("seal job");
        let mut jtx = scope.begin(&db).await.expect("jtx");
        jtx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        jtx.lock_devices_for_run(std::slice::from_ref(&device_id)).await.expect("lock device");
        jtx.enqueue_job(&NewJob {
            id: job_id.clone(),
            device: device_id.clone(),
            author: admin_id.clone(),
            tenant_script_version: None,
            global_script_version: None,
            interpreter: Interpreter::Powershell,
            body: "Write-Output ok".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secret_env: vec!["API_KEY".to_owned()],
            secret_env_sealed: Some(sealed_job),
            timeout_s: 60,
            output_cap_bytes: 4096,
            created_ms: 1_800_000_000_130,
            expires_ms: 1_800_086_400_130,
            request_id: None,
            request_fingerprint: None,
        })
        .await
        .expect("enqueue job");
        jtx.commit().await.expect("commit job");

        // 4. Open a synchronized snapshot, write a concurrent platform audit entry, and verify
        //    `audit verify --snapshot <id> --write-anchor` captures the pre-write snapshot!
        let snapshot = SnapshotSession::open(&database.migration_url()).await.expect("snapshot");
        let snap_id = snapshot.snapshot_id().to_owned();
        let mut ptx2 = PlatformTx::begin(&db).await.expect("ptx2");
        ptx2.audit(AuditRecord {
            time_ms: 1_800_000_000_200,
            actor: AuditActor::System,
            action: "test.concurrent_write".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        ptx2.commit().await.expect("commit concurrent");

        let snap_cli = cli()
            .args(["audit", "verify", "--snapshot", &snap_id, "--write-anchor", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("audit verify snapshot");
        assert!(snap_cli.status.success(), "{}", String::from_utf8_lossy(&snap_cli.stderr));
        snapshot.close().await.expect("close snapshot");

        // The anchor captured 2 platform entries (bootstrap + create_tenant), NOT the concurrent 3rd entry.
        let anchor = AuditAnchor::read_file(&anchor_path).expect("read anchor");
        assert_eq!(anchor.chains[0].entries, 2);

        // Exact anchor check fails now (DB has 3 platform entries), prefix check passes!
        let exact = cli()
            .args(["audit", "verify", "--anchor", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("exact");
        assert_eq!(exact.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&exact.stderr).contains("ANCHOR MISMATCH"));

        let prefix = cli()
            .args(["audit", "verify", "--anchor-prefix", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("prefix");
        assert!(prefix.status.success(), "{}", String::from_utf8_lossy(&prefix.stderr));

        // 5. Arm quarantine and confirm `restore release` is blocked before `quarantine-db` and without confirm flag.
        let arm = cli()
            .args(["restore", "arm-quarantine", "--state-dir", state_dir_path.to_str().expect("u")])
            .output()
            .expect("arm");
        assert!(arm.status.success(), "{}", String::from_utf8_lossy(&arm.stderr));
        let state_dir = StateDir::new(state_dir_path.clone()).expect("abs");
        assert!(state_dir.has_quarantine_file());

        let no_confirm = cli()
            .args(["restore", "release", "--state-dir", state_dir_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("no confirm");
        assert_eq!(no_confirm.status.code(), Some(2));
        assert!(state_dir.has_quarantine_file());

        let blocked = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                state_dir_path.to_str().expect("u"),
                "--anchor",
                anchor_path.to_str().expect("u"),
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("blocked");
        assert_eq!(blocked.status.code(), Some(1));
        let blocked_err = String::from_utf8_lossy(&blocked.stderr);
        assert!(blocked_err.contains("active_sessions=1"), "{blocked_err}");
        assert!(blocked_err.contains("unfinished_jobs=1"), "{blocked_err}");
        assert!(blocked_err.contains("sealed_job_secrets=1"), "{blocked_err}");
        assert!(state_dir.has_quarantine_file());

        // 6. Sanitize DB (`restore quarantine-db`) and apply offline device revocation.
        let qdb = cli()
            .args(["restore", "quarantine-db"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("qdb");
        assert!(qdb.status.success(), "{}", String::from_utf8_lossy(&qdb.stderr));
        let qdb_out = String::from_utf8_lossy(&qdb.stdout);
        assert!(qdb_out.contains("sessions_voided=1") && qdb_out.contains("jobs_lost=1"), "{qdb_out}");

        let rev = cli()
            .args(["restore", "revoke-device", tenant_id.as_str(), device_id.as_str()])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("revoke");
        assert!(rev.status.success(), "{}", String::from_utf8_lossy(&rev.stderr));

        // 7. `restore release` with wrong sealing key stays blocked.
        let bad_rel = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                state_dir_path.to_str().expect("u"),
                "--anchor",
                anchor_path.to_str().expect("u"),
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", WRONG_KEYS)
            .output()
            .expect("bad rel");
        assert_eq!(bad_rel.status.code(), Some(1));
        assert!(state_dir.has_quarantine_file());

        // 8. `restore release` on a missing/unarmed state dir fails with exit 2 before touching the DB;
        //    with valid state dir, sealing key and anchor it succeeds, writes watermark, and clears quarantine.
        let missing_dir = work.join("does-not-exist");
        let bad_dir = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                missing_dir.to_str().expect("u"),
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("bad dir");
        assert_eq!(bad_dir.status.code(), Some(2));
        assert!(state_dir.has_quarantine_file());

        let rel = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                state_dir_path.to_str().expect("u"),
                "--anchor",
                anchor_path.to_str().expect("u"),
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("rel");
        assert!(rel.status.success(), "{}", String::from_utf8_lossy(&rel.stderr));
        assert!(!state_dir.has_quarantine_file());
        let wm = state_dir.read_watermark().expect("read wm").expect("wm written");
        assert!(wm.platform_seq >= 5, "expected platform watermark >= 5, got {}", wm.platform_seq);

        // 9. When PostgreSQL 18+ `pg_dump` is present (owner's Mac & ubuntu-vm), prove `backup snapshot`
        //    produces a valid custom-format dump and matching exact anchor!
        if pg_dump_major_version().is_some_and(|major| major >= 18) {
            let dump_file = work.join("ownrmm.dump");
            let snap_anchor = work.join("snap-anchor.json");
            let snap = cli()
                .args(["backup", "snapshot", dump_file.to_str().expect("u"), snap_anchor.to_str().expect("u")])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("backup snapshot");
            assert!(snap.status.success(), "{}", String::from_utf8_lossy(&snap.stderr));
            assert!(dump_file.is_file() && snap_anchor.is_file());
            // Confirm `pg_restore --list` reads the custom archive cleanly.
            let list =
                Command::new("pg_restore").args(["--list", dump_file.to_str().expect("u")]).output().expect("list");
            assert!(list.status.success(), "{}", String::from_utf8_lossy(&list.stderr));
            assert!(String::from_utf8_lossy(&list.stdout).contains("TABLE DATA app platform_audit_events"));
            // Confirm exact anchor matches the database.
            let check = cli()
                .args(["audit", "verify", "--anchor", snap_anchor.to_str().expect("u")])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("check");
            assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
        }

        let _ = std::fs::remove_dir_all(&work);
        db.close().await;
        database.destroy().await;
    });
}
