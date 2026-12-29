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

#[test]
fn p6_3c_mt_320_to_322_anchor_freshness_synthetic_sealed_checklist_and_all_four_negative_cases() {
    use ownrmm_db::credentials::SealedPlace;
    use ownrmm_proto::encoding::{hex_encode, sha256};

    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let work = std::env::temp_dir().join(format!("ownrmm-cli-p63c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).expect("work dir");
        let state_dir_path = work.join("state");

        // 0. `restore checklist` prints all §6 item 12 reconciliation items to stdout and rejects extra args.
        let checklist = cli().args(["restore", "checklist"]).output().expect("checklist");
        assert!(checklist.status.success(), "{}", String::from_utf8_lossy(&checklist.stderr));
        let checklist_out = String::from_utf8_lossy(&checklist.stdout);
        for phrase in [
            "Operator sign-outs",
            "Cancelled / unfinished jobs",
            "Device revocations",
            "Disabled operators",
            "Changed or removed passwords / second factors",
            "archived tenants",
            "withdrawn Windows Update approvals",
            "Devices enrolled after the backup snapshot",
        ] {
            assert!(checklist_out.contains(phrase), "missing checklist phrase {phrase:?} in:\n{checklist_out}");
        }
        let bad_checklist = cli().args(["restore", "checklist", "extra"]).output().expect("bad checklist");
        assert_eq!(bad_checklist.status.code(), Some(2));

        // 1. Seed operator + 2 tenants + synthetic sealed alert_routes row with known plaintext SHA-256.
        let boot = cli()
            .args(["bootstrap", "p63c@example.test", "Drill Admin"])
            .env("OWNRMM_DATABASE_URL", database.web_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("bootstrap");
        assert!(boot.status.success(), "{}", String::from_utf8_lossy(&boot.stderr));

        let db = database.connect(2).await;
        let (admin_op, _) = operator_for_sign_in(&db, "p63c@example.test").await.expect("lookup").expect("admin");
        let admin_id = admin_op.id;

        let session_id = Id::from_bytes([0xa1; 16]);
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.create_session(&NewSession {
            id: session_id.clone(),
            operator: admin_id.clone(),
            token_sha256: [0xa2; 32],
            created_ms: 1_800_000_000_000,
            expires_ms: 1_800_043_200_000,
            step_up_ms: Some(1_800_000_000_000),
        })
        .await
        .expect("session");
        ptx.commit().await.expect("commit session");

        let view = SuperAdminView::for_session(&db, &admin_id, &session_id).await.expect("view").expect("some");
        let tenant_a = Id::from_bytes([0xa3; 16]);
        let tenant_b = Id::from_bytes([0xa4; 16]);
        for (tid, name) in [(&tenant_a, "Clinic A"), (&tenant_b, "Clinic B")] {
            let scope = TenantScope::for_new_tenant(&view, tid).expect("scope");
            let mut ttx = scope.begin(&db).await.expect("ttx");
            ttx.create_tenant(name, false, &admin_id, 1_800_000_000_100).await.expect("tenant");
            ttx.commit().await.expect("commit tenant");
        }

        // Insert a disabled synthetic alert_routes row with sealed secret whose SHA-256 we store in a file.
        let route_id = Id::from_bytes([0xb7; 16]);
        let synthetic_plaintext = br#"{"signing_secret":"synthetic-drill-never-leak-token-99"}"#;
        let expected_sha_hex = hex_encode(&sha256(synthetic_plaintext));
        let expected_sha_file = work.join("expected.sha256");
        std::fs::write(&expected_sha_file, format!("{expected_sha_hex}\n")).expect("write sha");
        let wrong_sha_file = work.join("wrong.sha256");
        std::fs::write(&wrong_sha_file, format!("{}\n", "00".repeat(32))).expect("write wrong sha");

        let parsed_keys = SealingKeys::parse(GOOD_KEYS).expect("keys");
        let sealed_route = parsed_keys
            .seal(SealedPlace::AlertRouteSecret, &route_id, [0xa6; 24], synthetic_plaintext)
            .expect("seal synthetic route");

        let scope_a = TenantScope::for_new_tenant(&view, &tenant_a).expect("scope a");
        let mut rtx = scope_a.begin(&db).await.expect("rtx");
        rtx.lock_tenant(Hold::Exclusive).await.expect("lock tenant a");
        rtx.create_alert_route(&ownrmm_db::NewAlertRoute {
            id: route_id.clone(),
            name: "synthetic-drill-route".to_owned(),
            channel: ownrmm_proto::alert::AlertChannel::Webhook,
            min_severity: ownrmm_proto::alert::AlertSeverity::Critical,
            enabled: false,
            config_json: r#"{"url":"https://drill.invalid/hook"}"#.to_owned(),
            secret_sealed: Some(sealed_route),
            updated_ms: 1_800_000_000_110,
        })
        .await
        .expect("insert synthetic alert route");
        rtx.commit().await.expect("commit synthetic alert route");

        // 2. Capture fresh anchor covering platform + both tenants.
        let anchor_path = work.join("fresh-anchor.json");
        let cap = cli()
            .args(["audit", "verify", "--write-anchor", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("capture anchor");
        assert!(cap.status.success(), "{}", String::from_utf8_lossy(&cap.stderr));

        // Fresh exact check with --max-anchor-age-secs passes!
        let fresh_ok = cli()
            .args(["audit", "verify", "--anchor", anchor_path.to_str().expect("u"), "--max-anchor-age-secs", "3600"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("fresh ok");
        assert!(fresh_ok.status.success(), "{}", String::from_utf8_lossy(&fresh_ok.stderr));
        assert!(String::from_utf8_lossy(&fresh_ok.stdout).contains("anchor freshness: ok"));

        // Invalid --max-anchor-age-secs usage fails with exit 2.
        for bad_args in [
            vec!["audit", "verify", "--max-anchor-age-secs", "60"],
            vec!["audit", "verify", "--anchor", anchor_path.to_str().expect("u"), "--max-anchor-age-secs", "0"],
            vec!["audit", "verify", "--anchor", anchor_path.to_str().expect("u"), "--max-anchor-age-secs", "01"],
            vec!["audit", "verify", "--anchor", anchor_path.to_str().expect("u"), "--max-anchor-age-secs", "+60"],
        ] {
            let bad = cli()
                .args(&bad_args)
                .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
                .output()
                .expect("bad age");
            assert_eq!(bad.status.code(), Some(2), "{bad_args:?}");
        }

        // 3. MT-321: `sealing verify --min-rows 2 --check-row alert_routes.secret_sealed:<id> --expected-sha256-file`
        //    succeeds and leaks ZERO plaintext, key bytes, or digest hex!
        let check_spec = format!("alert_routes.secret_sealed:{route_id}");
        let synth_ok = cli()
            .args([
                "sealing",
                "verify",
                "--min-rows",
                "2",
                "--check-row",
                &check_spec,
                "--expected-sha256-file",
                expected_sha_file.to_str().expect("u"),
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("synth ok");
        assert!(synth_ok.status.success(), "{}", String::from_utf8_lossy(&synth_ok.stderr));
        let synth_out = String::from_utf8_lossy(&synth_ok.stdout);
        let synth_err = String::from_utf8_lossy(&synth_ok.stderr);
        assert!(synth_out.contains("synthetic sealed check: ok"), "{synth_out}");
        assert!(
            !synth_out.contains("synthetic-drill-never-leak")
                && !synth_err.contains("synthetic-drill-never-leak")
                && !synth_out.contains(&expected_sha_hex)
                && !synth_err.contains(&expected_sha_hex)
                && !synth_out.contains("5a5a")
                && !synth_err.contains("5a5a"),
            "secret or digest leaked: stdout={synth_out} stderr={synth_err}"
        );

        // Negative sealing checks: --min-rows underflow, digest_mismatch, missing_row, missing_key_version, decrypt_failed.
        let low_min = cli()
            .args(["sealing", "verify", "--min-rows", "99"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("min rows fail");
        assert_eq!(low_min.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&low_min.stderr).contains("min_rows_not_met"));

        let wrong_digest = cli()
            .args([
                "sealing",
                "verify",
                "--check-row",
                &check_spec,
                "--expected-sha256-file",
                wrong_sha_file.to_str().expect("u"),
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("wrong digest");
        assert_eq!(wrong_digest.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&wrong_digest.stderr).contains("reason=digest_mismatch"));

        let missing_row_spec = format!("alert_routes.secret_sealed:{}", Id::from_bytes([0xff; 16]));
        let missing_row = cli()
            .args([
                "sealing",
                "verify",
                "--check-row",
                &missing_row_spec,
                "--expected-sha256-file",
                expected_sha_file.to_str().expect("u"),
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("missing row");
        assert_eq!(missing_row.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&missing_row.stderr).contains("reason=missing_row"));

        // Failed open on target row reports missing_key_version / decrypt_failed and NEVER false missing_row!
        let missing_key_target = cli()
            .args([
                "sealing",
                "verify",
                "--check-row",
                &check_spec,
                "--expected-sha256-file",
                expected_sha_file.to_str().expect("u"),
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", OTHER_VERSION_KEYS)
            .output()
            .expect("missing key target");
        assert_eq!(missing_key_target.status.code(), Some(1));
        let mkt_err = String::from_utf8_lossy(&missing_key_target.stderr);
        assert!(
            mkt_err.contains("SYNTHETIC SEALED FAILURE") && mkt_err.contains("reason=missing_key_version"),
            "{mkt_err}"
        );
        assert!(!mkt_err.contains("missing_row"), "must not double-report missing_row: {mkt_err}");

        // 4. Negative check (a) MISSING CHAIN: omit tenant_b from anchor (UnexpectedChain) AND add phantom tenant to anchor (MissingChain).
        let anchor = AuditAnchor::read_file(&anchor_path).expect("read anchor");
        assert_eq!(anchor.chains.len(), 3, "platform + 2 tenants");

        let mut omitted_anchor = anchor.clone();
        omitted_anchor.chains.retain(|c| c.chain != ownrmm_proto::audit::AuditChain::Tenant(tenant_b.clone()));
        let omitted_path = work.join("omitted-chain.json");
        omitted_anchor.write_file(&omitted_path).expect("write omitted");
        let omitted_res = cli()
            .args(["audit", "verify", "--anchor", omitted_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("omitted");
        assert_eq!(omitted_res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&omitted_res.stderr).contains("unexpected chain"));

        let mut extra_anchor = anchor.clone();
        extra_anchor.chains.push(ownrmm_db::recovery::AnchorChain {
            chain: ownrmm_proto::audit::AuditChain::Tenant(Id::from_bytes([0xee; 16])),
            entries: 1,
            head: [0x11; 32],
        });
        let extra_path = work.join("missing-db-chain.json");
        extra_anchor.write_file(&extra_path).expect("write extra");
        let missing_res = cli()
            .args(["audit", "verify", "--anchor", extra_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("missing");
        assert_eq!(missing_res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&missing_res.stderr).contains("missing chain"));

        // 5. Negative check (c) STALE & FUTURE-SKEWED ANCHOR on BOTH `audit verify` and `restore release`!
        let mut stale_anchor = anchor.clone();
        stale_anchor.captured_at_ms = anchor.captured_at_ms.saturating_sub(200_000_000); // > 2 days old
        let stale_path = work.join("stale-anchor.json");
        stale_anchor.write_file(&stale_path).expect("write stale");

        let stale_verify = cli()
            .args(["audit", "verify", "--anchor", stale_path.to_str().expect("u"), "--max-anchor-age-secs", "129600"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("stale verify");
        assert_eq!(stale_verify.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&stale_verify.stderr).contains("ANCHOR FRESHNESS"));

        let mut future_anchor = anchor.clone();
        future_anchor.captured_at_ms = anchor.captured_at_ms.saturating_add(600_000); // +10 min > 300s skew limit
        let future_path = work.join("future-anchor.json");
        future_anchor.write_file(&future_path).expect("write future");

        let future_verify = cli()
            .args(["audit", "verify", "--anchor", future_path.to_str().expect("u"), "--max-anchor-age-secs", "129600"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("future verify");
        assert_eq!(future_verify.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&future_verify.stderr).contains("ahead of current UTC clock"));

        // Arm quarantine + sanitize DB, then prove stale anchor blocks `restore release` and keeps quarantine armed!
        let arm = cli()
            .args(["restore", "arm-quarantine", "--state-dir", state_dir_path.to_str().expect("u")])
            .output()
            .expect("arm");
        assert!(arm.status.success());
        let qdb = cli()
            .args(["restore", "quarantine-db"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("qdb");
        assert!(qdb.status.success());

        // Missing --confirm-withdrawals-reconciled prints §6 item 12 checklist on stderr and exits 2.
        let no_confirm = cli()
            .args(["restore", "release", "--state-dir", state_dir_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("no confirm");
        assert_eq!(no_confirm.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&no_confirm.stderr).contains("threat-model.md §6 item 12"));

        let state_dir = StateDir::new(state_dir_path.clone()).expect("state dir");
        let stale_release = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                state_dir_path.to_str().expect("u"),
                "--anchor",
                stale_path.to_str().expect("u"),
                "--max-anchor-age-secs",
                "129600",
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("stale release");
        assert_eq!(stale_release.status.code(), Some(1));
        let stale_rel_err = String::from_utf8_lossy(&stale_release.stderr);
        assert!(stale_rel_err.contains("BLOCKED  anchor_freshness:"), "{stale_rel_err}");
        assert!(stale_rel_err.contains("threat-model.md §6 item 12"), "{stale_rel_err}");
        assert!(state_dir.has_quarantine_file(), "quarantine must remain armed");

        // Fresh anchor release succeeds and emits §6 item 12 checklist on stdout!
        let ok_release = cli()
            .args([
                "restore",
                "release",
                "--state-dir",
                state_dir_path.to_str().expect("u"),
                "--anchor",
                anchor_path.to_str().expect("u"),
                "--max-anchor-age-secs",
                "129600",
                "--confirm-withdrawals-reconciled",
            ])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .env("OWNRMM_SEALING_KEYS", GOOD_KEYS)
            .output()
            .expect("ok release");
        assert!(ok_release.status.success(), "{}", String::from_utf8_lossy(&ok_release.stderr));
        let ok_rel_out = String::from_utf8_lossy(&ok_release.stdout);
        assert!(ok_rel_out.contains("threat-model.md §6 item 12"), "{ok_rel_out}");
        assert!(ok_rel_out.contains("anchor_age_secs="), "{ok_rel_out}");
        assert!(!state_dir.has_quarantine_file());

        // 6. Negative check (d) GAP SINCE CAPTURE:
        //    - Unanchored post-capture entries exist now -> Exact mode fails with EntryCount mismatch!
        let gap_after = cli()
            .args(["audit", "verify", "--anchor", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("gap after");
        assert_eq!(gap_after.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&gap_after.stderr).contains("entry count mismatch"));

        //    - Consistent whole-chain + head-row rewrite on tenant_b (TM-33): plain `audit verify` exits 0,
        //      while `audit verify --anchor` catches `HashMismatch` (exit 1)!
        let rewritten_entry = ownrmm_proto::audit::AuditEntry {
            chain: ownrmm_proto::audit::AuditChain::Tenant(tenant_b.clone()),
            seq: 1,
            time_ms: 1_800_000_000_999,
            actor: AuditActor::System,
            action: "tenant.rewritten_history".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        };
        let rewritten_hash = rewritten_entry.hash(&ownrmm_proto::audit::GENESIS_HASH).expect("hash");
        database
            .rewrite_tenant_audit_chain_seq1(
                &tenant_b,
                "tenant.rewritten_history",
                1_800_000_000_999,
                &ownrmm_proto::audit::GENESIS_HASH,
                &rewritten_hash,
            )
            .await;

        // Plain audit verify (without anchor) passes because the rewrite is internally consistent!
        let plain_ok = cli()
            .args(["audit", "verify"])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("plain ok");
        assert!(plain_ok.status.success(), "{}", String::from_utf8_lossy(&plain_ok.stderr));

        // Anchored check catches the consistent rewrite!
        let rewrite_caught = cli()
            .args(["audit", "verify", "--anchor-prefix", anchor_path.to_str().expect("u")])
            .env("OWNRMM_MIGRATION_DATABASE_URL", database.migration_url())
            .output()
            .expect("rewrite caught");
        assert_eq!(rewrite_caught.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&rewrite_caught.stderr).contains("hash mismatch at seq 1"),
            "{}",
            String::from_utf8_lossy(&rewrite_caught.stderr)
        );

        let _ = std::fs::remove_dir_all(&work);
        db.close().await;
        database.destroy().await;
    });
}
