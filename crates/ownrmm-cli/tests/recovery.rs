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

fn pg_restore_into(target_db: &TestDatabase, dump_file: &std::path::Path) {
    let url = target_db.migration_url();
    let Some(rest) = url.strip_prefix("postgres://") else {
        panic!("expected postgres:// URL");
    };
    let (before_query, query) = rest.split_once('?').unwrap_or((rest, ""));
    let Some((authority, db_name)) = before_query.split_once('/') else {
        panic!("expected database path in URL");
    };
    let Some((userinfo, hostport)) = authority.rsplit_once('@') else {
        panic!("expected userinfo in URL");
    };
    let Some((user, password)) = userinfo.split_once(':') else {
        panic!("expected user:password in URL");
    };
    let Some((mut host, port)) = hostport.rsplit_once(':') else {
        panic!("expected host:port in URL");
    };
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        if let Some(("host", h)) = pair.split_once('=') {
            host = h;
        }
    }
    let owner_role = format!("{}_owner", target_db.name());
    let out = match Command::new("pg_restore")
        .arg("--no-owner")
        .arg("--no-privileges")
        .arg(format!("--role={owner_role}"))
        .arg("--dbname")
        .arg(db_name)
        .arg("--exit-on-error")
        .arg(dump_file)
        .env("PGHOST", host)
        .env("PGPORT", port)
        .env("PGUSER", user)
        .env("PGPASSWORD", password)
        .env("PGDATABASE", db_name)
        .output()
    {
        Ok(out) => out,
        Err(error) => panic!("pg_restore failed to launch: {error}"),
    };
    assert!(
        out.status.success(),
        "pg_restore failed (status {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p6_3a_mt_310_to_312_cli_sealing_status_reseal_retire_and_distinct_backup_keys() {
    const K1: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    const K1_K2: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a,\
                         2:7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";
    const K2: &str = "2:7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";

    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let work = std::env::temp_dir().join(format!("ownrmm-cli-p63a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).expect("work dir");

        // 1. Seed operator TOTP + tenant + job secret under K1.
        let boot = cli()
            .args(["bootstrap", "rotate@example.test", "Rotate Admin"])
            .env("OWNRMM_DATABASE_URL", database.web_url())
            .env("OWNRMM_SEALING_KEYS", K1)
            .output()
            .expect("bootstrap");
        assert!(boot.status.success(), "{}", String::from_utf8_lossy(&boot.stderr));

        let db = database.connect(2).await;
        let (admin_op, _) = operator_for_sign_in(&db, "rotate@example.test").await.expect("lookup").expect("admin");
        let admin_id = admin_op.id;
        let session_id = Id::from_bytes([0x91; 16]);
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.create_session(&NewSession {
            id: session_id.clone(),
            operator: admin_id.clone(),
            token_sha256: [0x92; 32],
            created_ms: 1_800_000_000_000,
            expires_ms: 1_800_043_200_000,
            step_up_ms: Some(1_800_000_000_000),
        })
        .await
        .expect("session");
        ptx.commit().await.expect("commit session");

        let view = SuperAdminView::for_session(&db, &admin_id, &session_id).await.expect("view").expect("some");
        let tenant_id = Id::from_bytes([0x93; 16]);
        let scope = TenantScope::for_new_tenant(&view, &tenant_id).expect("scope");
        let mut ttx = scope.begin(&db).await.expect("ttx");
        ttx.create_tenant("RotateCo", false, &admin_id, 1_800_000_000_100).await.expect("tenant");
        ttx.commit().await.expect("commit tenant");

        let site_id = Id::from_bytes([0x94; 16]);
        let device_id = Id::from_bytes([0x95; 16]);
        let job_id = Id::from_bytes([0x96; 16]);
        let mut stx = scope.begin(&db).await.expect("stx");
        stx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
        stx.create_site(&site_id, "HQ", 1_800_000_000_110, SITES_PER_TENANT).await.expect("site");
        stx.commit().await.expect("commit site");

        let mut dtx = scope.begin(&db).await.expect("dtx");
        dtx.insert_device(&NewDevice {
            id: device_id.clone(),
            site: site_id.clone(),
            public_key: [0x98; 32],
            enrollment_token: None,
            enrolled_ms: 1_800_000_000_120,
            hostname: Some("rot-pc".to_owned()),
            os_family: None,
            os_version: None,
            arch: None,
            agent_version: None,
        })
        .await
        .expect("device");
        dtx.commit().await.expect("commit device");

        let parsed_k1 = SealingKeys::parse(K1).expect("k1");
        let secret_values = BTreeMap::from([("ROTATE_TOKEN".to_owned(), "never-print-this-secret".to_owned())]);
        let sealed_job = seal_job_secret_env(&parsed_k1, &job_id, [0x97; 24], &secret_values).expect("seal job");
        let mut jtx = scope.begin(&db).await.expect("jtx");
        jtx.lock_tenant(Hold::Shared).await.expect("lock");
        jtx.lock_devices_for_run(std::slice::from_ref(&device_id)).await.expect("lock dev");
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
            secret_env: vec!["ROTATE_TOKEN".to_owned()],
            secret_env_sealed: Some(sealed_job),
            timeout_s: 60,
            output_cap_bytes: 4096,
            created_ms: 1_800_000_000_130,
            expires_ms: 1_800_086_400_130,
            request_id: None,
            request_fingerprint: None,
        })
        .await
        .expect("job");
        jtx.commit().await.expect("commit job");

        // 2. Capture pre-rotation backup (`old.dump`) when PostgreSQL 18 `pg_dump` is available.
        let has_pg18 = pg_dump_major_version().is_some_and(|major| major >= 18);
        let old_dump = work.join("old.dump");
        let old_anchor = work.join("old-anchor.json");
        if has_pg18 {
            let snap = cli()
                .args(["backup", "snapshot", old_dump.to_str().expect("u"), old_anchor.to_str().expect("u")])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("old snapshot");
            assert!(snap.status.success(), "{}", String::from_utf8_lossy(&snap.stderr));
        }

        // 3. `sealing status` lists all 5 columns (including zero-count columns) and refuses malformed env.
        let status = cli()
            .args(["sealing", "status"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("status");
        assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));
        let status_out = String::from_utf8_lossy(&status.stdout);
        for col in [
            "operator_totp.seed_sealed",
            "ceremonies.pending_seed_sealed",
            "jobs.secret_env_sealed",
            "jobs.statement_salt_sealed",
            "alert_routes.secret_sealed",
        ] {
            assert!(status_out.contains(col), "missing {col} in:\n{status_out}");
        }
        assert!(status_out.contains("active=v2") && status_out.contains("v1=1"), "{status_out}");
        assert!(!status_out.contains("5a5a") && !status_out.contains("7c7c") && !status_out.contains("never-print"));

        let bad_status = cli()
            .args(["sealing", "status"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", "malformed")
            .output()
            .expect("bad status");
        assert_eq!(bad_status.status.code(), Some(2));

        // 4. `sealing check-retire 1` MUST REFUSE before resealing (exit 1) and `check-retire 2` (active) MUST REFUSE.
        let early = cli()
            .args(["sealing", "check-retire", "1"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("early retire");
        assert_eq!(early.status.code(), Some(1));
        let early_err = String::from_utf8_lossy(&early.stderr);
        assert!(
            early_err.contains("operator_totp.seed_sealed") && early_err.contains("jobs.secret_env_sealed"),
            "{early_err}"
        );
        assert!(!early_err.contains("never-print") && !early_err.contains("5a5a") && !early_err.contains("7c7c"));

        let active_retire = cli()
            .args(["sealing", "check-retire", "2"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("active retire");
        assert_eq!(active_retire.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&active_retire.stderr).contains("active_key_cannot_be_retired"));

        // Invalid version argument exits 2.
        let bad_ver = cli()
            .args(["sealing", "check-retire", "01"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("bad ver");
        assert_eq!(bad_ver.status.code(), Some(2));

        // 5. Interruptible reseal: `--batch-size 1 --max-rows 1` updates 1 row, leaves 1 row on v1!
        let part1 = cli()
            .args(["sealing", "reseal", "--batch-size", "1", "--max-rows", "1"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("part1");
        assert!(part1.status.success(), "{}", String::from_utf8_lossy(&part1.stderr));
        let p1_out = String::from_utf8_lossy(&part1.stdout);
        assert!(p1_out.contains("rows_resealed=1") && p1_out.contains("remaining_values=1"), "{p1_out}");

        // Still refuses retiring v1 mid-rotation!
        let mid_retire = cli()
            .args(["sealing", "check-retire", "1"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("mid retire");
        assert_eq!(mid_retire.status.code(), Some(1));

        // 6. Resume reseal without `--max-rows`: completes remaining row, exits 0!
        let part2 = cli()
            .args(["sealing", "reseal", "--batch-size", "1"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", K1_K2)
            .output()
            .expect("part2");
        assert!(part2.status.success(), "{}", String::from_utf8_lossy(&part2.stderr));
        let p2_out = String::from_utf8_lossy(&part2.stdout);
        assert!(p2_out.contains("rows_resealed=1") && p2_out.contains("remaining_values=0"), "{p2_out}");
        assert!(!p2_out.contains("never-print") && !p2_out.contains("5a5a") && !p2_out.contains("7c7c"));

        // 7. `check-retire 1` NOW PASSES under BOTH K1_K2 and idempotently under K2 alone!
        for keys_env in [K1_K2, K2] {
            let ok_retire = cli()
                .args(["sealing", "check-retire", "1"])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .env("OWNRMM_SEALING_KEYS", keys_env)
                .output()
                .expect("ok retire");
            assert!(ok_retire.status.success(), "{}", String::from_utf8_lossy(&ok_retire.stderr));
        }

        // 8. Capture post-rotation backup (`new.dump`), restore BOTH dumps into separate scratch DBs, and verify:
        //    - old.dump verifies under K1 and FAILS with `missing_key_version` under K2 alone!
        //    - new.dump verifies under K2 alone!
        if has_pg18 {
            let new_dump = work.join("new.dump");
            let new_anchor = work.join("new-anchor.json");
            let snap_new = cli()
                .args(["backup", "snapshot", new_dump.to_str().expect("u"), new_anchor.to_str().expect("u")])
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("new snapshot");
            assert!(snap_new.status.success(), "{}", String::from_utf8_lossy(&snap_new.stderr));

            let Some(old_scratch) = TestDatabase::create_unmigrated().await else { return };
            old_scratch.drop_app_schema_for_restore().await;
            pg_restore_into(&old_scratch, &old_dump);

            let old_with_k1 = cli()
                .args(["sealing", "verify"])
                .env("OWNRMM_MIGRATION_DATABASE_URL", old_scratch.migration_url())
                .env("OWNRMM_SEALING_KEYS", K1)
                .output()
                .expect("old k1");
            assert!(old_with_k1.status.success(), "{}", String::from_utf8_lossy(&old_with_k1.stderr));
            assert!(String::from_utf8_lossy(&old_with_k1.stdout).contains("2 rows checked, 0 failures"));

            let old_with_k2 = cli()
                .args(["sealing", "verify"])
                .env("OWNRMM_MIGRATION_DATABASE_URL", old_scratch.migration_url())
                .env("OWNRMM_SEALING_KEYS", K2)
                .output()
                .expect("old k2");
            assert_eq!(old_with_k2.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&old_with_k2.stderr).contains("missing_key_version"));
            old_scratch.destroy().await;

            let Some(new_scratch) = TestDatabase::create_unmigrated().await else { return };
            new_scratch.drop_app_schema_for_restore().await;
            pg_restore_into(&new_scratch, &new_dump);

            let new_with_k2 = cli()
                .args(["sealing", "verify"])
                .env("OWNRMM_MIGRATION_DATABASE_URL", new_scratch.migration_url())
                .env("OWNRMM_SEALING_KEYS", K2)
                .output()
                .expect("new k2");
            assert!(new_with_k2.status.success(), "{}", String::from_utf8_lossy(&new_with_k2.stderr));
            assert!(String::from_utf8_lossy(&new_with_k2.stdout).contains("2 rows checked, 0 failures"));

            let new_audit = cli()
                .args(["audit", "verify", "--anchor", new_anchor.to_str().expect("u")])
                .env("OWNRMM_MIGRATION_DATABASE_URL", new_scratch.migration_url())
                .output()
                .expect("new audit");
            assert!(new_audit.status.success(), "{}", String::from_utf8_lossy(&new_audit.stderr));
            new_scratch.destroy().await;
        }

        let _ = std::fs::remove_dir_all(&work);
        db.close().await;
        database.destroy().await;
    });
}
