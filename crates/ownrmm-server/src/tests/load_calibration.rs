//! End-to-end PostgreSQL 18 calibration and failure-detection tests for `P6.1a` (`TM-10`, `TM-11`,
//! `TM-13`, `TM-15`, `TM-41`, `TM-47`, `TM-56`, `PR-104`, `PR-118`, `PR-145`, `PR-149`, `PR-195`,
//! `MT-23`, `MT-40`, `MT-84`, `MT-315`–`MT-317`, `Q-136`).
//!
//! Proves the standalone `examples/load_generator` binary and `deploy/load-test.sh` wrapper against a
//! real `ownrmm-server` (with loopback `/metrics`) and disposable PostgreSQL 18 database:
//! 1. Offline `--self-test` and pre-flight staging safety guards (refusing non-loopback endpoints and
//!    non-staging tenant names).
//! 2. Real protocol calibration run (Ed25519 enrollment, WebSocket handshake, mixed modern + oldest
//!    `start-grant` + feature-free `PR-149` peers, heartbeats, canonical `inventory.v1` chunks, job
//!    dispatch/grant/execution/output/result with SHA-256 verification, simultaneous reconnect storm
//!    within predicted bound, and `/metrics` `stage_full == 0`).
//! 3. Live synthetic failure detection: deliberately omitted receipt, deliberately duplicated receipt,
//!    and deliberately corrupted output hash each fail with exit code `1` and report the exact job ID.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ownrmm_db::credentials::{PasswordHash, SealedPlace, TotpSeed};
use ownrmm_db::platform::{NewOperator, PlatformTx};
use ownrmm_db::testing::TestDatabase;
use serde_json::Value;

use super::client::request;
use super::*;
use crate::serve::start;

static LOAD_GENERATOR_BIN: OnceLock<PathBuf> = OnceLock::new();

fn find_example_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let deps_dir = exe.parent()?;
    let profile_dir = deps_dir.parent()?;
    let examples_dir = profile_dir.join("examples");
    [examples_dir.join(name), examples_dir.join(format!("{name}.exe"))].into_iter().find(|p| p.is_file())
}

fn load_generator_binary() -> &'static Path {
    LOAD_GENERATOR_BIN.get_or_init(|| {
        if let Some(found) = find_example_binary("load_generator") {
            return found;
        }
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.join("../..");
        let status = Command::new(env!("CARGO"))
            .current_dir(&workspace_root)
            .args(["build", "--locked", "-p", "ownrmm-server", "--example", "load_generator"])
            .status()
            .expect("invoke cargo build for load_generator example");
        assert!(status.success(), "cargo build --example load_generator failed: {status}");
        find_example_binary("load_generator").expect("load_generator binary after build")
    })
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("unix").as_nanos();
    let dir = std::env::temp_dir().join(format!("ownrmm-p61a-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn p6_1a_load_generator_offline_self_test_and_safety_guards() {
    let bin = load_generator_binary();

    // 1. Offline verifier self-test proves clean, omitted, duplicated, and corrupt-hash checks.
    let self_test = Command::new(bin).arg("--self-test").output().expect("run --self-test");
    let stdout = String::from_utf8_lossy(&self_test.stdout);
    let stderr = String::from_utf8_lossy(&self_test.stderr);
    assert_eq!(self_test.status.code(), Some(0), "self-test failed: out={stdout} err={stderr}");
    assert!(stdout.contains("self-test PASS"), "{stdout}");
    assert!(stdout.contains("omitted(") && stdout.contains("duplicated(") && stdout.contains("corrupt_hash("));

    // 2. Non-loopback target URL is refused fail-closed without `--allow-non-loopback-staging`.
    let non_loopback = Command::new(bin)
        .args(["--agent-url", "ws://203.0.113.10:443", "--operator-url", "http://127.0.0.1:4342"])
        .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
        .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
        .env("OWNRMM_LOAD_OPERATOR_COOKIE", "dummy")
        .output()
        .expect("run non-loopback check");
    assert_ne!(non_loopback.status.code(), Some(0), "non-loopback URL must be refused");
    assert!(
        String::from_utf8_lossy(&non_loopback.stderr).contains("refusing non-loopback target"),
        "{}",
        String::from_utf8_lossy(&non_loopback.stderr)
    );

    // 3. Wrapper script self-test & safety guard on Unix (`deploy/load-test.sh`).
    #[cfg(unix)]
    {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/load-test.sh");
        let wrap_ok = Command::new("bash")
            .arg(&script)
            .args(["--binary", bin.to_str().expect("utf8"), "--self-test"])
            .output()
            .expect("run deploy/load-test.sh --self-test");
        assert_eq!(
            wrap_ok.status.code(),
            Some(0),
            "wrapper --self-test failed: out={} err={}",
            String::from_utf8_lossy(&wrap_ok.stdout),
            String::from_utf8_lossy(&wrap_ok.stderr)
        );

        let wrap_refuse = Command::new("bash")
            .arg(&script)
            .args([
                "--binary",
                bin.to_str().expect("utf8"),
                "--agent-url",
                "ws://203.0.113.10:443",
                "--operator-url",
                "http://127.0.0.1:4342",
            ])
            .output()
            .expect("run wrapper non-loopback refusal");
        assert_eq!(wrap_refuse.status.code(), Some(2), "wrapper must refuse non-loopback with exit 2");

        let wrap_prod_tenant = Command::new("bash")
            .arg(&script)
            .args([
                "--binary",
                bin.to_str().expect("utf8"),
                "--agent-url",
                "ws://127.0.0.1:4441",
                "--operator-url",
                "http://127.0.0.1:4442",
                "--tenant-name",
                "acme-production",
            ])
            .output()
            .expect("run wrapper tenant-name refusal");
        assert_eq!(wrap_prod_tenant.status.code(), Some(2), "wrapper must refuse non-staging tenant name with exit 2");
    }
}

#[test]
fn p6_1a_pr_104_pr_149_mt_40_mt_315_real_protocol_calibration_storm_and_synthetic_failure_detection() {
    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut cfg = config(&database.web_url(), 8);
        cfg.metrics_listen = Some(any_port());

        let bounds = Bounds {
            channel_heartbeat_interval_s: 30,
            job_reconcile_interval: Duration::from_secs(5),
            ..roomy_bounds()
        };
        let (log, _captured) = Log::captured();
        let running = start(&cfg, bounds, log).await.expect("start active server");
        let agent_addr = running.agent;
        let operator_addr = running.operator;
        let metrics_addr = running.metrics.expect("metrics listener bound");

        // Provision a real super_admin operator directly in the disposable DB and sign in once over HTTP
        // so the load generator uses a real authenticated session cookie with fresh step-up.
        let op_id = crate::entropy::new_id().expect("op id");
        let password = "load-staging-passphrase-0123456789";
        let pw_hash = PasswordHash::create(
            password.as_bytes(),
            [0x42; 16],
            ownrmm_db::credentials::PasswordParams { memory_kib: 64, passes: 1, lanes: 1 },
        )
        .expect("pw hash");
        let totp = TotpSeed::new([0x7b; 20]);
        let sealed_totp =
            cfg.sealing_keys.seal(SealedPlace::OperatorTotpSeed, &op_id, [0x19; 24], totp.bytes()).expect("seal totp");
        let now_ms = running.state.0.wall.now_ms();
        let mut ptx = PlatformTx::begin(&running.state.0.db).await.expect("begin platform");
        ptx.create_operator(&NewOperator {
            id: op_id.clone(),
            email: "load-admin@staging.test".to_owned(),
            display_name: "Load Staging Admin".to_owned(),
            is_super_admin: true,
            created_ms: now_ms,
        })
        .await
        .expect("create operator");
        ptx.set_password(&op_id, &pw_hash, now_ms).await.expect("set password");
        ptx.set_totp(&op_id, &sealed_totp, true, now_ms).await.expect("set totp");
        ptx.commit().await.expect("commit operator");

        let code = totp.code_text_at(TotpSeed::step_at(now_ms));
        let sign_in_body = serde_json::json!({
            "email": "load-admin@staging.test",
            "password": password,
            "totp": code,
        })
        .to_string();
        let sign_in_reply = client::send(
            operator_addr,
            &request("POST", "/api/v1/session")
                .mark(OPERATOR_MARK)
                .from("127.0.0.1")
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .payload(client::Payload::Sized(sign_in_body.into_bytes())),
        )
        .await;
        assert_eq!(sign_in_reply.status, 200, "operator sign-in failed: {}", sign_in_reply.text());
        let cookie = sign_in_reply
            .all("set-cookie")
            .into_iter()
            .filter_map(|v| v.split(';').next())
            .find(|pair| pair.contains("ownrmm_session="))
            .expect("session cookie")
            .to_owned();

        let tmp_dir = unique_tmp_dir("e2e");
        let agent_mark_file = tmp_dir.join("agent.mark");
        let op_mark_file = tmp_dir.join("operator.mark");
        let cookie_file = tmp_dir.join("operator.cookie");
        std::fs::write(&agent_mark_file, format!("{AGENT_MARK}\n")).expect("write agent mark");
        std::fs::write(&op_mark_file, format!("{OPERATOR_MARK}\n")).expect("write op mark");
        std::fs::write(&cookie_file, format!("{cookie}\n")).expect("write cookie");

        let bin = load_generator_binary().to_path_buf();
        let agent_url = format!("ws://{agent_addr}/v1/agent/channel");
        let operator_url = format!("http://{operator_addr}");
        let metrics_url = format!("http://{metrics_addr}/metrics");

        let invoke_load_gen = |extra_args: Vec<String>| {
            let bin = bin.clone();
            let agent_url = agent_url.clone();
            let operator_url = operator_url.clone();
            let metrics_url = metrics_url.clone();
            let agent_mark_file = agent_mark_file.clone();
            let op_mark_file = op_mark_file.clone();
            let cookie_file = cookie_file.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut cmd = Command::new(&bin);
                    cmd.args([
                        "--agent-url",
                        &agent_url,
                        "--operator-url",
                        &operator_url,
                        "--metrics-url",
                        &metrics_url,
                        "--agent-origin",
                        AGENT_ORIGIN,
                        "--operator-origin",
                        ORIGIN,
                        "--agent-proxy-secret-file",
                        agent_mark_file.to_str().expect("utf8"),
                        "--operator-proxy-secret-file",
                        op_mark_file.to_str().expect("utf8"),
                        "--operator-cookie-file",
                        cookie_file.to_str().expect("utf8"),
                    ]);
                    cmd.args(&extra_args);
                    let output = cmd.output().expect("execute load_generator");
                    (
                        output.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&output.stdout).into_owned(),
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    )
                })
                .await
                .expect("join load_generator")
            }
        };

        // 1. Clean calibration run: 8 real agents (5 modern + 2 oldest job peers + 1 no-feature PR-149 peer),
        //    real Ed25519 handshakes, heartbeats, canonical inventory.v1 chunks, job dispatch/grant/output/
        //    result SHA-256 verification, simultaneous reconnect storm, and /metrics stage_full == 0.
        let clean_json = tmp_dir.join("clean-report.json");
        let clean_md = tmp_dir.join("clean-report.md");
        let (rc, out, err) = invoke_load_gen(vec![
            "--tenant-name".to_owned(),
            "load-staging-calib-clean".to_owned(),
            "--agents".to_owned(),
            "8".to_owned(),
            "--oldest-peer-count".to_owned(),
            "2".to_owned(),
            "--no-feature-peer-count".to_owned(),
            "1".to_owned(),
            "--client-ips".to_owned(),
            "4".to_owned(),
            "--duration-secs".to_owned(),
            "4".to_owned(),
            "--heartbeat-interval-secs".to_owned(),
            "30".to_owned(),
            "--inventory-interval-secs".to_owned(),
            "300".to_owned(),
            "--job-interval-secs".to_owned(),
            "2".to_owned(),
            "--jobs-per-batch".to_owned(),
            "4".to_owned(),
            "--job-output-bytes".to_owned(),
            "2048".to_owned(),
            "--storm-at-secs".to_owned(),
            "2".to_owned(),
            "--storm-jitter-max-secs".to_owned(),
            "1".to_owned(),
            "--predicted-reconnect-bound-secs".to_owned(),
            "15".to_owned(),
            "--reconcile-timeout-secs".to_owned(),
            "15".to_owned(),
            "--verify-job-detail".to_owned(),
            "--report-json".to_owned(),
            clean_json.to_str().expect("utf8").to_owned(),
            "--report-md".to_owned(),
            clean_md.to_str().expect("utf8").to_owned(),
        ])
        .await;
        assert_eq!(rc, 0, "clean calibration run failed: out={out} err={err}");

        let clean_report: Value =
            serde_json::from_str(&std::fs::read_to_string(&clean_json).expect("read clean JSON")).expect("parse JSON");
        assert_eq!(clean_report["passed"], Value::Bool(true), "{clean_report}");
        assert_eq!(clean_report["agents_enrolled"], 8);
        assert_eq!(clean_report["agents_connected_ever"], 8);
        assert!(clean_report["heartbeat_acks"].as_u64().expect("hb") >= 8, "{clean_report}");
        assert!(clean_report["inventory_acks"].as_u64().expect("inv") >= 5, "{clean_report}");
        assert_eq!(clean_report["protocol_error_frames"], 0);

        let issued = clean_report["reconciliation"]["issued_jobs"].as_u64().expect("issued");
        assert!(issued >= 4, "expected >= 4 issued jobs, got {issued}");
        assert_eq!(clean_report["reconciliation"]["granted_jobs"], issued);
        assert_eq!(clean_report["reconciliation"]["executed_once_jobs"], issued);
        assert_eq!(clean_report["reconciliation"]["completed_server_jobs"], issued);
        assert_eq!(clean_report["reconciliation"]["hash_matched_jobs"], issued);
        assert_eq!(clean_report["reconciliation"]["omitted_receipt_job_ids"].as_array().expect("arr").len(), 0);
        assert_eq!(clean_report["reconciliation"]["duplicated_receipt_job_ids"].as_array().expect("arr").len(), 0);
        assert_eq!(clean_report["reconciliation"]["hash_mismatch_job_ids"].as_array().expect("arr").len(), 0);
        assert_eq!(clean_report["storm"]["reconnected_agents"], 8);
        assert_eq!(clean_report["storm"]["within_bound"], Value::Bool(true));
        assert_eq!(clean_report["metrics"]["stage_full_agent_delta"], 0);
        assert!(clean_report["metrics"]["scrapes_ok"].as_u64().expect("scrapes") >= 2);
        let md_text = std::fs::read_to_string(&clean_md).expect("read clean md");
        assert!(md_text.contains("**Verdict:** PASS"), "{md_text}");

        // 2. Synthetic omitted receipt -> MUST exit nonzero and report exact missing job ID.
        let omit_json = tmp_dir.join("omit-report.json");
        let (rc, out, err) = invoke_load_gen(vec![
            "--tenant-name".to_owned(),
            "load-staging-calib-omit".to_owned(),
            "--agents".to_owned(),
            "2".to_owned(),
            "--client-ips".to_owned(),
            "2".to_owned(),
            "--duration-secs".to_owned(),
            "2".to_owned(),
            "--inventory-interval-secs".to_owned(),
            "0".to_owned(),
            "--job-interval-secs".to_owned(),
            "1".to_owned(),
            "--jobs-per-batch".to_owned(),
            "2".to_owned(),
            "--job-output-bytes".to_owned(),
            "512".to_owned(),
            "--reconcile-timeout-secs".to_owned(),
            "10".to_owned(),
            "--inject-omit-receipt".to_owned(),
            "--report-json".to_owned(),
            omit_json.to_str().expect("utf8").to_owned(),
        ])
        .await;
        assert_eq!(rc, 1, "omitted receipt must exit 1: out={out} err={err}");
        let omit_report: Value =
            serde_json::from_str(&std::fs::read_to_string(&omit_json).expect("read omit JSON")).expect("parse JSON");
        assert_eq!(omit_report["passed"], Value::Bool(false));
        let omitted_ids = omit_report["reconciliation"]["omitted_receipt_job_ids"].as_array().expect("omitted");
        assert_eq!(omitted_ids.len(), 1, "{omit_report}");
        let omitted_id = omitted_ids[0].as_str().expect("uuid");
        assert!(err.contains("omitted job receipts") && err.contains(omitted_id), "stderr={err}");

        // 3. Synthetic duplicated receipt -> MUST exit nonzero and report exact duplicated job ID.
        let dup_json = tmp_dir.join("dup-report.json");
        let (rc, out, err) = invoke_load_gen(vec![
            "--tenant-name".to_owned(),
            "load-staging-calib-dup".to_owned(),
            "--agents".to_owned(),
            "2".to_owned(),
            "--client-ips".to_owned(),
            "2".to_owned(),
            "--duration-secs".to_owned(),
            "2".to_owned(),
            "--inventory-interval-secs".to_owned(),
            "0".to_owned(),
            "--job-interval-secs".to_owned(),
            "1".to_owned(),
            "--jobs-per-batch".to_owned(),
            "2".to_owned(),
            "--job-output-bytes".to_owned(),
            "512".to_owned(),
            "--reconcile-timeout-secs".to_owned(),
            "10".to_owned(),
            "--inject-duplicate-receipt".to_owned(),
            "--report-json".to_owned(),
            dup_json.to_str().expect("utf8").to_owned(),
        ])
        .await;
        assert_eq!(rc, 1, "duplicated receipt must exit 1: out={out} err={err}");
        let dup_report: Value =
            serde_json::from_str(&std::fs::read_to_string(&dup_json).expect("read dup JSON")).expect("parse JSON");
        assert_eq!(dup_report["passed"], Value::Bool(false));
        let dup_ids = dup_report["reconciliation"]["duplicated_receipt_job_ids"].as_array().expect("dup");
        assert_eq!(dup_ids.len(), 1, "{dup_report}");
        let dup_id = dup_ids[0].as_str().expect("uuid");
        assert!(err.contains("duplicated job receipts") && err.contains(dup_id), "stderr={err}");

        // 4. Synthetic corrupted output hash -> MUST exit nonzero and report exact mismatched job ID.
        let hash_json = tmp_dir.join("hash-report.json");
        let (rc, out, err) = invoke_load_gen(vec![
            "--tenant-name".to_owned(),
            "load-staging-calib-hash".to_owned(),
            "--agents".to_owned(),
            "2".to_owned(),
            "--client-ips".to_owned(),
            "2".to_owned(),
            "--duration-secs".to_owned(),
            "2".to_owned(),
            "--inventory-interval-secs".to_owned(),
            "0".to_owned(),
            "--job-interval-secs".to_owned(),
            "1".to_owned(),
            "--jobs-per-batch".to_owned(),
            "2".to_owned(),
            "--job-output-bytes".to_owned(),
            "512".to_owned(),
            "--reconcile-timeout-secs".to_owned(),
            "10".to_owned(),
            "--inject-corrupt-hash".to_owned(),
            "--report-json".to_owned(),
            hash_json.to_str().expect("utf8").to_owned(),
        ])
        .await;
        assert_eq!(rc, 1, "corrupted output hash must exit 1: out={out} err={err}");
        let hash_report: Value =
            serde_json::from_str(&std::fs::read_to_string(&hash_json).expect("read hash JSON")).expect("parse JSON");
        assert_eq!(hash_report["passed"], Value::Bool(false));
        let hash_ids = hash_report["reconciliation"]["hash_mismatch_job_ids"].as_array().expect("hash");
        assert_eq!(hash_ids.len(), 1, "{hash_report}");
        let hash_id = hash_ids[0].as_str().expect("uuid");
        assert!(err.contains("job output hash mismatches") && err.contains(hash_id), "stderr={err}");

        assert!(running.stop().await);
        let _ = std::fs::remove_dir_all(&tmp_dir);
        database.destroy().await;
    });
}
