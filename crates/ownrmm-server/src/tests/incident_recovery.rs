//! End-to-end real-socket + PostgreSQL 18 rehearsal of `P6.3` compromised-server incident recovery
//! (`TM-6`, `TM-32`–`TM-35`, `TM-53`, `TM-56`, `PR-110`, `PR-144`, `PR-147`, `PR-148`, `MT-45`,
//! `MT-95`, `MT-97`, `MT-173`, `MT-176`, `MT-181`, `MT-310`–`MT-322`, `R-6`, `R-10`, `R-13`, `R-14`).
//!
//! Exercises:
//! 1. Pre-compromise state across two tenants (one in signed-script mode, one outside it), active
//!    operator session + step-up, active setup token, active enrollment token, sealed integration
//!    secret (`v1`), approved script version, and queued/dispatched job carrying `secret_env_sealed`.
//! 2. Audit anchor capture (`Q-17`), server freeze, `TM-53` quarantine latch & release-gate refusal
//!    before sanitization.
//! 3. `restore_quarantine_db` sanitization, offline revocation of both a post-backup-revoked device
//!    and an untrusted non-signed-script-mode device (`R-6`), offline operator disable, and sealing
//!    key rotation (`v1 -> v2`, `reseal`, `check_sealing_key_retire(1)`, `verify_sealed_columns`
//!    under `v2` alone).
//! 4. Rebuilt server startup with rotated proxy marks and `v2`-only sealing key:
//!    - Old proxy marks refused (`403`) on both listeners.
//!    - Old session cookie (`401`), old setup token (`SetupRefused`), and revoked pre-compromise
//!      enrollment token (`403 enrollment_refused`) all rejected.
//!    - Integration secret rotated onto new external credential and sealed under `v2` (`0` rows `v1`).
//!    - Revoked devices closed with `4403` on WebSocket connect and refused re-enrollment with their
//!      old Ed25519 keys.
//!    - Quarantined job refused on `job.start` (`PR-147`, `PR-148`, never replayed).
//!    - Cleanly re-enrolled device with a fresh single-use enrollment token and brand-new Ed25519 key
//!      connects, completes `hello`, executes a new job end-to-end, and leaves `0` broken audit chains.

use std::fs;
use std::time::{Duration, Instant};

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::maintenance::{
    HostDeviceRevoke, HostOperatorDisable, ResealOptions, RestoreReleaseResult, check_sealing_key_retire,
    release_restore_quarantine_with_age, reseal_sealed_columns, restore_disable_operator, restore_quarantine_db,
    restore_revoke_device, sealing_key_status, verify_audit_chains, verify_sealed_columns,
};
use ownrmm_db::recovery::{AuditAnchor, AuditWatermark, QuarantineReason, QuarantineState, StateDir};
use ownrmm_proto::api::{
    AlertRouteInfo, CreatedEnrollmentToken, CreatedJobs, CreatedOperator, CreatedScript, JobInfo, JobState,
    ScriptVersionInfo, SiteInfo,
};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{Bytes, FixedBytes, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::job::{
    AgentJobState, JobAck, JobOffer, JobOutput, JobResult, START_GRANT_FEATURE, StartNonce, StartRefusalReason,
    StartRequest, Stream,
};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;

use super::channel::{TestWsClient, sample_heartbeat, sample_hello};
use super::client::{Payload, Reply, request};
use super::world::{Account, World, cookie_of};
use super::*;
use crate::config::{Config, Secret};
use crate::entropy::new_id;

const SEALING_V2_HEX: &str = "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4";
const ROTATED_AGENT_MARK: &str = "rotated-agent-mark-9876543210fedcba9876543210";
const ROTATED_OPERATOR_MARK: &str = "rotated-operator-mark-9876543210fedcba9876543";

async fn call_with_mark(
    server: &TestServer,
    mark: &str,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> Reply {
    let mut built = World::build(method, path, cookie, body);
    built = built.mark(mark).from(CLIENT);
    server.send(Listener::Operator, &built).await
}

async fn enroll_with_token(
    server: &TestServer,
    agent_mark: &str,
    token_str: &str,
    key: &SigningKey,
    hostname: &str,
    now_ms: u64,
) -> Reply {
    let token = EnrollmentToken::parse(token_str).expect("valid enrollment token");
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: ownrmm_proto::encoding::Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("v"),
        time_ms: now_ms,
    };
    let body = build_enroll_request(key, &token, facts).expect("enroll body");
    let req = request("POST", "/v1/agent/enroll")
        .mark(agent_mark)
        .from(CLIENT)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    server.send(Listener::Agent, &req).await
}

async fn step_up_with_mark(
    server: &TestServer,
    mark: &str,
    wall: &crate::entropy::Wall,
    account: &Account,
    cookie: &str,
) {
    wall.advance_ms(30_000);
    let code = account.seed.code_text_at(ownrmm_db::credentials::TotpSeed::step_at(wall.now_ms()));
    let reply = call_with_mark(
        server,
        mark,
        "POST",
        "/api/v1/session/step-up",
        Some(cookie),
        Some(&sjson!({ "totp": code }).to_string()),
    )
    .await;
    assert_eq!(reply.status, 200, "step-up: {}", reply.text());
}

fn temp_state_dir(tag: &str) -> std::path::PathBuf {
    let id = new_id().expect("id");
    let dir = std::env::temp_dir().join(format!("ownrmm-p63-incident-{tag}-{id}"));
    fs::create_dir_all(&dir).expect("create state dir");
    dir
}

#[test]
fn p6_3_tm_6_tm_53_r_14_compromised_server_full_recovery_rehearsal() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            delivery_sweep_interval: Duration::from_secs(3600),
            job_reconcile_interval: Duration::from_secs(30),
            job_expiry_sweep_interval: Duration::from_secs(60),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let migration_url = owned.database.migration_url();
        let web_url = owned.database.web_url();

        // Pause alert delivery so no outbound I/O ever occurs during the rehearsal.
        owned.state().0.delivery.set_paused(true);

        // 1. Populate pre-compromise state across two tenants:
        //    - signed_tenant: signed_script_mode = true (D-29)
        //    - unsigned_tenant: signed_script_mode = false (R-6 untrusted fleet)
        let admin = owned.operator("inc-admin", true).await;
        let compromised_op = owned.operator("inc-compromised-op", false).await;
        let old_admin_cookie = owned.session(&admin).await;
        let old_op_cookie = owned.session(&compromised_op).await;

        let signed_tenant = owned.tenant_default(&old_admin_cookie, "Signed Clinic").await;
        assert!(signed_tenant.signed_script_mode, "D-13 default signed-script mode");
        let unsigned_tenant_id = owned.tenant(&old_admin_cookie, "Unsigned Clinic").await;

        // Create a pending operator setup token (must be invalidated by quarantine-db).
        step_up_with_mark(&owned.server, OPERATOR_MARK, owned.wall(), &admin, &old_admin_cookie).await;
        let create_op_reply = owned
            .call(
                "POST",
                "/api/v1/operators",
                Some(&old_admin_cookie),
                Some(
                    &sjson!({
                        "email": "pending-setup@example.test",
                        "display_name": "Pending Setup",
                        "is_super_admin": false,
                        "setup_lifetime_s": 3600
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(create_op_reply.status, 201, "{}", create_op_reply.text());
        let created_op: CreatedOperator = serde_json::from_slice(&create_op_reply.body).expect("CreatedOperator");
        let old_setup_token = created_op.setup_token;

        // Create sites and enrollment tokens in both tenants.
        let s_site: SiteInfo = serde_json::from_slice(
            &owned
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{}/sites", signed_tenant.id),
                    Some(&old_admin_cookie),
                    Some(r#"{"name":"Main"}"#),
                )
                .await
                .body,
        )
        .expect("signed site");
        let u_site: SiteInfo = serde_json::from_slice(
            &owned
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{unsigned_tenant_id}/sites"),
                    Some(&old_admin_cookie),
                    Some(r#"{"name":"Branch"}"#),
                )
                .await
                .body,
        )
        .expect("unsigned site");

        step_up_with_mark(&owned.server, OPERATOR_MARK, owned.wall(), &admin, &old_admin_cookie).await;
        let s_tok: CreatedEnrollmentToken = serde_json::from_slice(
            &owned
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{}/enrollment-tokens", signed_tenant.id),
                    Some(&old_admin_cookie),
                    Some(&sjson!({ "site_id": s_site.id.as_str(), "lifetime_s": 3600, "max_uses": 5 }).to_string()),
                )
                .await
                .body,
        )
        .expect("signed token");
        let u_tok: CreatedEnrollmentToken = serde_json::from_slice(
            &owned
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{unsigned_tenant_id}/enrollment-tokens"),
                    Some(&old_admin_cookie),
                    Some(&sjson!({ "site_id": u_site.id.as_str(), "lifetime_s": 3600, "max_uses": 5 }).to_string()),
                )
                .await
                .body,
        )
        .expect("unsigned token");

        // Enroll three devices with real Ed25519 keys:
        // - dev_signed_keep: signed-script mode, stays trusted
        // - dev_signed_revoked: signed-script mode, revoked after backup (reconciled offline)
        // - dev_unsigned_untrusted: non-signed-script mode (revoked as untrusted per R-6)
        let key_signed_keep = SigningKey::from_seed(KeyFamily::Device, &[0x11; 32]);
        let key_signed_revoked = SigningKey::from_seed(KeyFamily::Device, &[0x22; 32]);
        let key_unsigned_untrusted = SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]);

        let r1 =
            enroll_with_token(&owned.server, AGENT_MARK, &s_tok.token, &key_signed_keep, "ws-keep", owned.now_ms())
                .await;
        assert_eq!(r1.status, 200, "{}", r1.text());
        let dev_signed_keep = EnrollResponse::decode(&r1.body).expect("r1").device_id;

        let r2 = enroll_with_token(
            &owned.server,
            AGENT_MARK,
            &s_tok.token,
            &key_signed_revoked,
            "ws-revoked",
            owned.now_ms(),
        )
        .await;
        assert_eq!(r2.status, 200, "{}", r2.text());
        let dev_signed_revoked = EnrollResponse::decode(&r2.body).expect("r2").device_id;

        let r3 = enroll_with_token(
            &owned.server,
            AGENT_MARK,
            &u_tok.token,
            &key_unsigned_untrusted,
            "ws-untrusted",
            owned.now_ms(),
        )
        .await;
        assert_eq!(r3.status, 200, "{}", r3.text());
        let dev_unsigned_untrusted = EnrollResponse::decode(&r3.body).expect("r3").device_id;

        // Create a sealed integration alert route (webhook with HMAC secret sealed under v1).
        let route_reply = owned
            .call(
                "POST",
                &format!("/api/v1/tenants/{unsigned_tenant_id}/alert-routes"),
                Some(&old_admin_cookie),
                Some(
                    &sjson!({
                        "name": "Incident Ops Webhook",
                        "min_severity": "warning",
                        "enabled": true,
                        "config": { "channel": "webhook", "url": "https://hooks.example.com/old-endpoint" },
                        "secret": { "channel": "webhook", "signing_secret": "old-compromised-webhook-secret-v1" }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(route_reply.status, 201, "{}", route_reply.text());
        let alert_route: AlertRouteInfo = serde_json::from_slice(&route_reply.body).expect("AlertRouteInfo");
        assert!(alert_route.has_secret);

        // Create and approve a library script version (will be withdrawn on reopen to verify reconciliation).
        step_up_with_mark(&owned.server, OPERATOR_MARK, owned.wall(), &admin, &old_admin_cookie).await;
        let script_reply = owned
            .call(
                "POST",
                &format!("/api/v1/tenants/{unsigned_tenant_id}/scripts"),
                Some(&old_admin_cookie),
                Some(
                    &sjson!({
                        "name": "Health Check",
                        "description": "Pre-incident script",
                        "os_families": ["windows"],
                        "interpreter": "powershell",
                        "body": "Write-Output ok",
                        "parameters": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 4096
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(script_reply.status, 201, "{}", script_reply.text());
        let created_script: CreatedScript = serde_json::from_slice(&script_reply.body).expect("CreatedScript");
        let approve_reply = owned
            .call(
                "PUT",
                &format!(
                    "/api/v1/tenants/{unsigned_tenant_id}/scripts/{}/versions/{}/approval",
                    created_script.script.id, created_script.version.id
                ),
                Some(&old_admin_cookie),
                Some(r#"{"approved_for_technicians":true}"#),
            )
            .await;
        assert_eq!(approve_reply.status, 200, "{}", approve_reply.text());
        let approved_ver: ScriptVersionInfo = serde_json::from_slice(&approve_reply.body).expect("ScriptVersionInfo");
        assert!(approved_ver.approved_for_technicians);

        // Queue an ad-hoc job with a secret parameter (sealed under v1) against dev_unsigned_untrusted
        // AND a job against a second unsigned device that we keep (to test job.start refusal after quarantine).
        let key_keep_job_test = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
        let r4 = enroll_with_token(
            &owned.server,
            AGENT_MARK,
            &u_tok.token,
            &key_keep_job_test,
            "ws-job-test",
            owned.now_ms(),
        )
        .await;
        assert_eq!(r4.status, 200, "{}", r4.text());
        let dev_keep_job_test = EnrollResponse::decode(&r4.body).expect("r4").device_id;

        step_up_with_mark(&owned.server, OPERATOR_MARK, owned.wall(), &admin, &old_admin_cookie).await;
        let job_req_id = new_id().expect("req id");
        let job_reply = owned
            .call(
                "POST",
                &format!("/api/v1/tenants/{unsigned_tenant_id}/jobs/ad-hoc"),
                Some(&old_admin_cookie),
                Some(
                    &sjson!({
                        "request_id": job_req_id.as_str(),
                        "device_ids": [dev_unsigned_untrusted.as_str(), dev_keep_job_test.as_str()],
                        "interpreter": "powershell",
                        "body": "Write-Output pre-compromise",
                        "args": [],
                        "env": { "API_KEY": "pre-compromise-job-secret" },
                        "secret_env": ["API_KEY"],
                        "stdin": null,
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                        "expires_in_s": 3600
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(job_reply.status, 201, "{}", job_reply.text());
        let created_jobs: CreatedJobs = serde_json::from_slice(&job_reply.body).expect("CreatedJobs");
        let quarantined_job_id = created_jobs
            .jobs
            .iter()
            .find(|j| j.device_id == dev_keep_job_test)
            .expect("job for dev_keep_job_test")
            .id
            .clone();

        // Capture the synchronized Q-17 audit anchor at backup time.
        let reports_before = verify_audit_chains(&migration_url).await.expect("verify before");
        assert!(reports_before.iter().all(|r| r.problem.is_none()), "clean pre-backup chains");
        let anchor_ms = owned.now_ms();
        let anchor = AuditAnchor::from_reports(&reports_before, anchor_ms).expect("anchor");

        // 2. Containment: freeze server (stop compromised instance) and arm TM-53 quarantine.
        let state_dir_path = temp_state_dir("full");
        let state_dir = StateDir::new(state_dir_path.clone()).expect("StateDir");
        state_dir
            .write_quarantine(&QuarantineState {
                reason: QuarantineReason::Restore,
                entered_at_ms: owned.now_ms(),
                watermark_seq: None,
                observed_seq: None,
            })
            .expect("arm quarantine");

        let World { database, server, db } = owned;
        let saved_now_ms = server.running.state.0.wall.now_ms();
        db.close().await;
        assert!(server.stop().await, "compromised server stopped cleanly");

        // 3. Prove TM-53 release gate REFUSES release before quarantine-db.
        let keys_v1 = SealingKeys::parse(SEALING_KEYS).expect("v1 keys");
        let pre_release = release_restore_quarantine_with_age(
            &migration_url,
            &keys_v1,
            Some(&anchor),
            Some(129_600),
            saved_now_ms + 1_000,
        )
        .await
        .expect("pre release");
        match pre_release {
            RestoreReleaseResult::Blocked(readiness) => {
                assert!(readiness.active_sessions >= 2, "sessions still active");
                assert!(readiness.live_setup_tokens >= 1, "setup token still live");
                assert!(readiness.unfinished_jobs >= 2, "unfinished jobs remain");
                assert!(readiness.sealed_job_secrets >= 2, "sealed job secrets remain");
            }
            RestoreReleaseResult::Released { .. } => panic!("TM-53 release must block before quarantine-db"),
        }

        // Run restore_quarantine_db: voids sessions, ceremonies, setup tokens, marks jobs lost & erases secrets.
        let q_report =
            restore_quarantine_db(&migration_url, saved_now_ms + 2_000, 1000).await.expect("restore_quarantine_db");
        assert!(q_report.sessions_voided >= 2);
        assert!(q_report.setup_tokens_voided >= 1);
        assert!(q_report.jobs_lost >= 2);

        // 4. Offline revocation reconciliation & untrusted-fleet revocation BEFORE release (TM-6, R-6, MT-322):
        //    - Revoke post-backup-revoked device in signed_tenant
        //    - Revoke untrusted non-signed-script-mode device in unsigned_tenant
        //    - Disable compromised operator
        assert!(matches!(
            restore_revoke_device(&migration_url, &signed_tenant.id, &dev_signed_revoked, saved_now_ms + 3_000)
                .await
                .expect("revoke signed post-backup"),
            HostDeviceRevoke::Revoked { .. }
        ));
        assert!(matches!(
            restore_revoke_device(&migration_url, &unsigned_tenant_id, &dev_unsigned_untrusted, saved_now_ms + 3_000)
                .await
                .expect("revoke unsigned untrusted"),
            HostDeviceRevoke::Revoked { .. }
        ));
        assert!(matches!(
            restore_disable_operator(&migration_url, &compromised_op.email, saved_now_ms + 3_000)
                .await
                .expect("disable compromised op"),
            HostOperatorDisable::Disabled { .. }
        ));

        // 5. Rotate sealing keys v1 -> v2 (R-14, MT-310..MT-312):
        //    First prove check-retire 1 refuses while v1 rows remain, then reseal to v2,
        //    prove check-retire 1 passes, then verify every sealed column with v2 ALONE!
        let keys_v1_v2 = SealingKeys::parse(&format!("{SEALING_KEYS},2:{SEALING_V2_HEX}")).expect("v1+v2");
        let keys_v2_only = SealingKeys::parse(&format!("2:{SEALING_V2_HEX}")).expect("v2 only");

        let pre_retire = check_sealing_key_retire(&migration_url, &keys_v1_v2, 1).await.expect("pre retire");
        assert!(!pre_retire.can_retire(), "cannot retire v1 before resealing");
        assert!(!pre_retire.blocking_rows.is_empty());

        let reseal = reseal_sealed_columns(
            &migration_url,
            &keys_v1_v2,
            ResealOptions { batch_size: 100, max_rows: None },
            saved_now_ms + 4_000,
            || crate::entropy::random_bytes().ok(),
        )
        .await
        .expect("reseal");
        assert!(reseal.is_complete(), "reseal completed cleanly");
        assert!(reseal.rows_resealed >= 3, "operator TOTP seeds + alert route resealed to v2");

        let post_retire = check_sealing_key_retire(&migration_url, &keys_v1_v2, 1).await.expect("post retire");
        assert!(post_retire.can_retire(), "v1 safe to retire after reseal: {post_retire:?}");

        let v2_verify = verify_sealed_columns(&migration_url, &keys_v2_only).await.expect("verify v2 only");
        assert!(v2_verify.is_ok(), "all sealed rows open under v2 alone");
        assert!(v2_verify.total_checked() >= 3);

        // 6. Release quarantine using v2 ONLY + Q-17 anchor prefix & freshness verification.
        let released = release_restore_quarantine_with_age(
            &migration_url,
            &keys_v2_only,
            Some(&anchor),
            Some(129_600),
            saved_now_ms + 5_000,
        )
        .await
        .expect("release");
        let platform_head = match released {
            RestoreReleaseResult::Released { platform_head, readiness } => {
                assert!(readiness.is_ready());
                platform_head
            }
            RestoreReleaseResult::Blocked(b) => panic!("unexpected TM-53 release block: {b:?}"),
        };
        state_dir.write_watermark(AuditWatermark::from_head(platform_head)).expect("watermark");
        state_dir.remove_quarantine().expect("clear quarantine");

        // 7. Start rebuilt server with ROTATED proxy marks + v2-only sealing keys + verified state_dir.
        let rebuilt_cfg = Config {
            database_url: Secret::new(web_url.clone()),
            pool_size: POOL,
            agent_listen: any_port(),
            operator_listen: any_port(),
            metrics_listen: None,
            agent_proxy_secret: Secret::new(ROTATED_AGENT_MARK.to_owned()),
            operator_proxy_secret: Secret::new(ROTATED_OPERATOR_MARK.to_owned()),
            operator_origin: ORIGIN.to_owned(),
            agent_origin: AGENT_ORIGIN.to_owned(),
            sealing_keys: keys_v2_only.clone(),
            state_dir: Some(state_dir_path.clone()),
            release_dir: None,
            release_keys: Vec::new(),
        };
        let rebuilt = TestServer::start_configured(&rebuilt_cfg, bounds, Vec::new(), Vec::new()).await;
        let wall = &rebuilt.running.state.0.wall;
        let target_ms = saved_now_ms + 60_000;
        if target_ms > wall.now_ms() {
            wall.advance_ms(target_ms - wall.now_ms());
        }
        rebuilt.running.state.0.delivery.set_paused(true);

        // 7a. Old proxy marks MUST be rejected with 403 forbidden on BOTH listeners (TM-48, R-14).
        let old_op_mark_reply = call_with_mark(&rebuilt, OPERATOR_MARK, "GET", "/healthz", None, None).await;
        assert_eq!(old_op_mark_reply.status, 403, "old operator proxy mark must fail");
        let old_ag_mark_reply =
            rebuilt.send(Listener::Agent, &request("GET", "/v1/agent/channel").mark(AGENT_MARK).from(CLIENT)).await;
        assert_eq!(old_ag_mark_reply.status, 403, "old agent proxy mark must fail");

        // New operator proxy mark succeeds on /healthz.
        let healthz = call_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, "GET", "/healthz", None, None).await;
        assert_eq!(healthz.status, 200, "{}", healthz.text());

        // 7b. Old operator session cookies and old setup token MUST be rejected (TM-53).
        let stale_session =
            call_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, "GET", "/api/v1/session", Some(&old_admin_cookie), None)
                .await;
        assert_eq!(stale_session.status, 401, "pre-quarantine admin session must be void");
        let stale_op_session =
            call_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, "GET", "/api/v1/session", Some(&old_op_cookie), None).await;
        assert_eq!(stale_op_session.status, 401, "pre-quarantine operator session must be void");

        let stale_setup = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "POST",
            "/api/v1/setup/password",
            None,
            Some(
                &sjson!({ "setup_token": old_setup_token, "new_password": "new-password-long-enough-1234" })
                    .to_string(),
            ),
        )
        .await;
        assert_eq!(stale_setup.status, 401, "pre-quarantine setup token must be void: {}", stale_setup.text());

        // 7c. Disabled compromised operator cannot sign in; surviving admin signs in using v2-resealed TOTP seed!
        wall.advance_ms(30_000);
        let disabled_code = compromised_op.seed.code_text_at(ownrmm_db::credentials::TotpSeed::step_at(wall.now_ms()));
        let disabled_signin = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "POST",
            "/api/v1/session",
            None,
            Some(&World::sign_in_body(&compromised_op, &compromised_op.password, &disabled_code)),
        )
        .await;
        assert_eq!(disabled_signin.status, 401, "offline-disabled operator must be refused");

        let fresh_code = admin.seed.code_text_at(ownrmm_db::credentials::TotpSeed::step_at(wall.now_ms()));
        let fresh_signin = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "POST",
            "/api/v1/session",
            None,
            Some(&World::sign_in_body(&admin, &admin.password, &fresh_code)),
        )
        .await;
        assert_eq!(fresh_signin.status, 200, "fresh sign-in with v2-resealed TOTP: {}", fresh_signin.text());
        let new_cookie = cookie_of(&fresh_signin);

        // 7d. Revoke pre-compromise enrollment tokens and prove old enrollment token is rejected!
        for (tid, tok_id) in
            [(&signed_tenant.id, &s_tok.enrollment_token.id), (&unsigned_tenant_id, &u_tok.enrollment_token.id)]
        {
            let rev_tok = call_with_mark(
                &rebuilt,
                ROTATED_OPERATOR_MARK,
                "POST",
                &format!("/api/v1/tenants/{tid}/enrollment-tokens/{tok_id}/revoke"),
                Some(&new_cookie),
                Some("{}"),
            )
            .await;
            assert_eq!(rev_tok.status, 200, "revoke enrollment token: {}", rev_tok.text());
        }
        let rogue_key = SigningKey::from_seed(KeyFamily::Device, &[0x99; 32]);
        let old_tok_enroll =
            enroll_with_token(&rebuilt, ROTATED_AGENT_MARK, &u_tok.token, &rogue_key, "rogue-pc", wall.now_ms()).await;
        assert_eq!(old_tok_enroll.status, 403, "revoked pre-compromise enrollment token must be refused");

        // 7e. Rotate integration secret onto new external credential under v2 (R-14) and withdraw script approval.
        let rotate_route = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "PATCH",
            &format!("/api/v1/tenants/{unsigned_tenant_id}/alert-routes/{}", alert_route.id),
            Some(&new_cookie),
            Some(
                &sjson!({
                    "config": { "channel": "webhook", "url": "https://hooks.example.com/rotated-v2-endpoint" },
                    "secret_update": {
                        "action": "replace",
                        "secret": { "channel": "webhook", "signing_secret": "rotated-webhook-secret-v2" }
                    }
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(rotate_route.status, 200, "rotate alert route secret: {}", rotate_route.text());

        let status_v2 = sealing_key_status(&migration_url).await.expect("sealing status");
        assert!(status_v2.rows_for_version(1).is_empty(), "zero rows remain on compromised v1");
        assert!(status_v2.total_rows() >= 3);

        step_up_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, wall, &admin, &new_cookie).await;
        let unapprove = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "PUT",
            &format!(
                "/api/v1/tenants/{unsigned_tenant_id}/scripts/{}/versions/{}/approval",
                created_script.script.id, created_script.version.id
            ),
            Some(&new_cookie),
            Some(r#"{"approved_for_technicians":false}"#),
        )
        .await;
        assert_eq!(unapprove.status, 200, "withdraw script approval: {}", unapprove.text());

        // 7f. Prove revoked devices (both post-backup-revoked AND non-signed-script-mode untrusted)
        //     are permanently rejected with WebSocket close 4403 on reconnect (TM-6, PR-110)!
        for (revoked_id, revoked_key) in
            [(&dev_signed_revoked, &key_signed_revoked), (&dev_unsigned_untrusted, &key_unsigned_untrusted)]
        {
            let mut ws = TestWsClient::connect_with_mark(
                rebuilt.address(Listener::Agent),
                ROTATED_AGENT_MARK,
                CLIENT,
                SUBPROTOCOL_V1,
            )
            .await;
            let challenge = ownrmm_proto::channel::Challenge::decode(&ws.expect_text().await).expect("Challenge");
            let auth = ownrmm_proto::channel::Auth::build(
                revoked_key,
                revoked_id,
                &challenge,
                AGENT_ORIGIN,
                Version::parse("0.1.0").expect("v"),
                wall.now_ms(),
            )
            .expect("Auth");
            ws.send_text(&auth).await;
            ws.expect_close(close::REVOKED).await;
        }

        // 7g. Prove quarantined job is NEVER replayed (PR-147, PR-148):
        //     dev_keep_job_test connects, sends job.start for quarantined_job_id, and gets refused.
        let mut ws_job = TestWsClient::connect_with_mark(
            rebuilt.address(Listener::Agent),
            ROTATED_AGENT_MARK,
            CLIENT,
            SUBPROTOCOL_V1,
        )
        .await;
        ws_job.authenticate(&dev_keep_job_test, &key_keep_job_test, wall.now_ms()).await;
        ws_job.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws_job
            .send_agent_frame(
                2,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: quarantined_job_id.clone(),
                    nonce: StartNonce(FixedBytes([0x77; 32])),
                }),
            )
            .await;
        let start_reply = loop {
            let framed = ws_job.recv_server_frame().await;
            if let ServerFrame::JobStartRefusal(refusal) = framed.frame {
                break refusal;
            }
        };
        assert_eq!(start_reply.job_id, quarantined_job_id);
        assert!(
            matches!(start_reply.reason, StartRefusalReason::Ended | StartRefusalReason::Cancelled),
            "quarantined job must be refused on job.start_request: {:?}",
            start_reply.reason
        );
        let q_job_reply = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "GET",
            &format!("/api/v1/tenants/{unsigned_tenant_id}/jobs/{quarantined_job_id}"),
            Some(&new_cookie),
            None,
        )
        .await;
        let q_job: JobInfo = serde_json::from_slice(&q_job_reply.body).expect("JobInfo");
        assert_eq!(q_job.summary.state, JobState::Lost);

        // 7h. Signed-script-mode surviving device reconnects cleanly.
        let mut ws_signed = TestWsClient::connect_with_mark(
            rebuilt.address(Listener::Agent),
            ROTATED_AGENT_MARK,
            CLIENT,
            SUBPROTOCOL_V1,
        )
        .await;
        ws_signed.authenticate(&dev_signed_keep, &key_signed_keep, wall.now_ms()).await;
        ws_signed.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
        ws_signed.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(wall.now_ms()))).await;
        assert!(matches!(ws_signed.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // 7i. Clean OS recovery + fleet re-enrollment (D-11):
        //     Create a fresh single-use enrollment token; prove old revoked device key CANNOT re-enroll,
        //     while a cleanly recovered device with a brand-new Ed25519 key enrolls, connects, and runs a job!
        step_up_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, wall, &admin, &new_cookie).await;
        let fresh_tok: CreatedEnrollmentToken = serde_json::from_slice(
            &call_with_mark(
                &rebuilt,
                ROTATED_OPERATOR_MARK,
                "POST",
                &format!("/api/v1/tenants/{unsigned_tenant_id}/enrollment-tokens"),
                Some(&new_cookie),
                Some(&sjson!({ "site_id": u_site.id.as_str(), "lifetime_s": 600, "max_uses": 1 }).to_string()),
            )
            .await
            .body,
        )
        .expect("fresh token");

        // Old revoked key is permanently rejected even with a brand-new valid token (TM-6, PR-37).
        let old_key_reenroll = enroll_with_token(
            &rebuilt,
            ROTATED_AGENT_MARK,
            &fresh_tok.token,
            &key_unsigned_untrusted,
            "reused-revoked-key",
            wall.now_ms(),
        )
        .await;
        assert_eq!(old_key_reenroll.status, 403, "revoked Ed25519 key must never re-enroll");

        // Brand-new Ed25519 key on rebuilt OS enrolls cleanly.
        let clean_key = SigningKey::from_seed(KeyFamily::Device, &[0x55; 32]);
        let clean_enroll = enroll_with_token(
            &rebuilt,
            ROTATED_AGENT_MARK,
            &fresh_tok.token,
            &clean_key,
            "ws-clean-rebuilt",
            wall.now_ms(),
        )
        .await;
        assert_eq!(clean_enroll.status, 200, "clean re-enrollment: {}", clean_enroll.text());
        let dev_clean = EnrollResponse::decode(&clean_enroll.body).expect("EnrollResponse").device_id;

        let mut ws_clean = TestWsClient::connect_with_mark(
            rebuilt.address(Listener::Agent),
            ROTATED_AGENT_MARK,
            CLIENT,
            SUBPROTOCOL_V1,
        )
        .await;
        ws_clean.authenticate(&dev_clean, &clean_key, wall.now_ms()).await;
        ws_clean.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws_clean.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(wall.now_ms()))).await;
        assert!(matches!(ws_clean.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // Dispatch a fresh post-recovery job to dev_clean and run it to completion!
        step_up_with_mark(&rebuilt, ROTATED_OPERATOR_MARK, wall, &admin, &new_cookie).await;
        let post_req = new_id().expect("req id");
        let post_job_reply = call_with_mark(
            &rebuilt,
            ROTATED_OPERATOR_MARK,
            "POST",
            &format!("/api/v1/tenants/{unsigned_tenant_id}/jobs/ad-hoc"),
            Some(&new_cookie),
            Some(
                &sjson!({
                    "request_id": post_req.as_str(),
                    "device_ids": [dev_clean.as_str()],
                    "interpreter": "powershell",
                    "body": "Write-Output recovered",
                    "args": [],
                    "env": {},
                    "secret_env": [],
                    "stdin": null,
                    "timeout_s": 60,
                    "output_cap_bytes": 4096,
                    "expires_in_s": 3600
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(post_job_reply.status, 201, "post-recovery job: {}", post_job_reply.text());
        let post_jobs: CreatedJobs = serde_json::from_slice(&post_job_reply.body).expect("CreatedJobs");
        let post_job_id = post_jobs.jobs[0].id.clone();

        let offer_id = loop {
            let framed = ws_clean.recv_server_frame().await;
            if let ServerFrame::JobOffer(JobOffer::Full(full)) = framed.frame {
                break full.job_id;
            }
        };
        assert_eq!(offer_id, post_job_id);
        ws_clean.send_agent_frame(3, None, AgentFrame::JobAck(JobAck::Accepted { job_id: post_job_id.clone() })).await;
        let nonce = StartNonce(FixedBytes([0x88; 32]));
        ws_clean
            .send_agent_frame(4, None, AgentFrame::JobStartRequest(StartRequest { job_id: post_job_id.clone(), nonce }))
            .await;
        loop {
            let framed = ws_clean.recv_server_frame().await;
            if let ServerFrame::JobStartGrant(grant) = framed.frame {
                assert_eq!(grant.job_id, post_job_id);
                assert_eq!(grant.nonce, nonce);
                break;
            }
        }
        let out_bytes = b"recovered-ok\n";
        ws_clean
            .send_agent_frame(
                5,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: post_job_id.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(out_bytes.to_vec()),
                }),
            )
            .await;
        ws_clean
            .send_agent_frame(
                6,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: post_job_id.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(wall.now_ms()),
                    finished_ms: wall.now_ms() + 50,
                    output_bytes: out_bytes.len() as u64,
                    output_kept_bytes: out_bytes.len() as u64,
                    output_sha256: Sha256Hex::of(out_bytes),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;

        let started = Instant::now();
        loop {
            let r = call_with_mark(
                &rebuilt,
                ROTATED_OPERATOR_MARK,
                "GET",
                &format!("/api/v1/tenants/{unsigned_tenant_id}/jobs/{post_job_id}"),
                Some(&new_cookie),
                None,
            )
            .await;
            let info: JobInfo = serde_json::from_slice(&r.body).expect("JobInfo");
            if info.summary.state == JobState::Finished {
                assert_eq!(info.summary.exit_code, Some(0));
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "job did not finish: {:?}", info.summary.state);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 8. Verify every audit chain (platform + both tenants) is 100% intact end-to-end!
        let final_reports = verify_audit_chains(&migration_url).await.expect("final verify");
        assert_eq!(final_reports.len(), 3, "platform + 2 tenants");
        assert!(final_reports.iter().all(|r| r.problem.is_none()), "zero broken chains: {final_reports:?}");

        drop((ws_job, ws_signed, ws_clean));
        assert!(rebuilt.stop().await);
        database.destroy().await;
        let _ = fs::remove_dir_all(&state_dir_path);
    });
}
