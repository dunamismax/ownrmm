//! Default signed-script mode, queued unsigned cancellation, 3-trigger rule enforcement, and durable script
//! signer provenance over real sockets against PostgreSQL 18 (`docs/spec/multi-tenancy.md`, `MT-156`, `MT-166`,
//! `MT-277`, `MT-278`, `MT-279`; `docs/spec/terminal.md`, `RT-4`, `Q-133`).

use ownrmm_proto::api::{
    ArchivedTenant, CancelJobResponse, CreatedJobs, CreatedScript, DeviceInfo, JobState, JobSummary, Page, PolicyInfo,
    RestartDeviceResponse, RuleInfo, RuleStopCause, SiteInfo, TenantInfo, TenantSigningInfo, TenantSummary,
};
use ownrmm_proto::channel::{AgentFrame, Disk, PolicyAck, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::job::{AgentJobState, JobAck, JobOffer, JobResult, SIGNED_JOB_FEATURE, START_GRANT_FEATURE};
use ownrmm_proto::json::Value as ProtoValue;
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::KeyFamily;
use serde_json::json;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::pending_reboot_alerts::send_heartbeat_and_wait;
use super::signed_jobs::{becomes, job, signed_run};
use super::signed_mode::{Pc, bounds};
use super::signed_rules::{Bench, read};
use super::signing::{Shop, key, list_file};
use super::world::{World, actions};
use super::*;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// `MT-277`, `RT-4`, `Q-133`: a newly created tenant starts in `signed_script_mode = true` without step-up,
/// opting out (`signed_script_mode = false`) demands fresh step-up and is audited in both chains, `null` is
/// `400`, `TenantInfo` / `TenantSummary` / `ArchivedTenant` expose `signed_script_mode`, and every no-key-list
/// behavior holds on the new default tenant.
#[test]
fn mt_277_rt_4_default_tenant_starts_in_signed_script_mode_and_enforces_opt_out_step_up_and_no_key_list() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let admin_acct = world.operator("admin", true).await;
        let fresh_cookie = world.session(&admin_acct).await;

        // 1. Validation: `signed_script_mode: null` and unknown fields are 400.
        for bad in [
            r#"{"name":"NullMode","signed_script_mode":null}"#,
            r#"{"name":"Extra","signed_script_mode":true,"extra":1}"#,
        ] {
            let reply = world.call("POST", "/api/v1/tenants", Some(&fresh_cookie), Some(bad)).await;
            assert_eq!(reply.status, 400, "{bad}: {}", reply.text());
        }

        // 2. Opt-out (`signed_script_mode: false`) requires fresh step-up; default (omitted) does NOT.
        let stale_cookie = world.session(&admin_acct).await;
        world.wall().advance_ms(6 * 60 * 1000); // > 5-minute step-up window
        let refused_opt_out = world
            .call(
                "POST",
                "/api/v1/tenants",
                Some(&stale_cookie),
                Some(r#"{"name":"OptOutStale","signed_script_mode":false}"#),
            )
            .await;
        assert_eq!((refused_opt_out.status, error_code(&refused_opt_out).as_str()), (403, "step_up_required"));

        // Omitted `signed_script_mode` succeeds WITHOUT step-up and defaults to `true`.
        let default_tenant = world.tenant_default(&stale_cookie, "Default Clinic").await;
        assert!(default_tenant.signed_script_mode, "MT-277: omitted signed_script_mode defaults to true");

        // Fresh step-up allows `signed_script_mode: false`.
        let step_cookie = world.session(&admin_acct).await;
        let opt_out_reply = world
            .call(
                "POST",
                "/api/v1/tenants",
                Some(&step_cookie),
                Some(r#"{"name":"OptOut Clinic","signed_script_mode":false}"#),
            )
            .await;
        assert_eq!(opt_out_reply.status, 201, "{}", opt_out_reply.text());
        let opt_out_tenant: TenantInfo = serde_json::from_slice(&opt_out_reply.body).expect("TenantInfo");
        assert!(!opt_out_tenant.signed_script_mode);

        // 3. Both audit chains record `"signed_script_mode"` on `tenant.create`.
        for (tid, want) in [(&default_tenant.id, true), (&opt_out_tenant.id, false)] {
            let t_audit = world.tenant_audit(tid, &admin_acct).await;
            assert_eq!(actions(&t_audit), ["tenant.create"]);
            assert_eq!(t_audit[0].entry.detail.get("signed_script_mode"), Some(&ProtoValue::Bool(want)));
        }
        let p_audit = world.platform_audit().await;
        let p_creates: Vec<_> = p_audit.iter().filter(|e| e.entry.action == "tenant.create").collect();
        assert_eq!(p_creates.len(), 2);
        assert_eq!(p_creates[0].entry.detail.get("signed_script_mode"), Some(&ProtoValue::Bool(true)));
        assert_eq!(p_creates[1].entry.detail.get("signed_script_mode"), Some(&ProtoValue::Bool(false)));

        // 4. `GET /api/v1/tenants`, `GET /api/v1/tenants/{id}`, and `POST .../archive` expose `signed_script_mode`.
        let list_reply = world.call("GET", "/api/v1/tenants", Some(&step_cookie), None).await;
        assert_eq!(list_reply.status, 200);
        let summaries: Page<TenantSummary> = serde_json::from_slice(&list_reply.body).expect("Page<TenantSummary>");
        let by_id = |id: &Id| summaries.items.iter().find(|t| t.id == *id).expect("summary");
        assert!(by_id(&default_tenant.id).signed_script_mode);
        assert!(!by_id(&opt_out_tenant.id).signed_script_mode);

        let show_reply =
            world.call("GET", &format!("/api/v1/tenants/{}", default_tenant.id), Some(&step_cookie), None).await;
        assert_eq!(show_reply.status, 200);
        let shown: TenantInfo = serde_json::from_slice(&show_reply.body).expect("TenantInfo");
        assert!(shown.signed_script_mode);

        let arch_reply = world
            .call("POST", &format!("/api/v1/tenants/{}/archive", opt_out_tenant.id), Some(&step_cookie), Some("{}"))
            .await;
        assert_eq!(arch_reply.status, 200, "{}", arch_reply.text());
        let archived: ArchivedTenant = serde_json::from_slice(&arch_reply.body).expect("ArchivedTenant");
        assert!(!archived.tenant.signed_script_mode);
        assert!(archived.tenant.archived);

        // 5. No-key-list behavior on the newly created default tenant (`MT-277` item 5, `RT-4`, `Q-133`).
        let tid = &default_tenant.id;
        let tpath = |rest: &str| format!("/api/v1/tenants/{tid}/{rest}");

        // Non-script operations (site, enrollment token, device enrollment, script creation) work normally.
        let site_reply = world.call("POST", &tpath("sites"), Some(&step_cookie), Some(r#"{"name":"Branch"}"#)).await;
        assert_eq!(site_reply.status, 201, "{}", site_reply.text());
        let _site: SiteInfo = serde_json::from_slice(&site_reply.body).expect("SiteInfo");
        let (device_id, _) = enroll_device(world, &step_cookie, tid, "Main", 0x91).await;
        let script_body = json!({
            "name": "ping", "description": "d", "interpreter": "powershell", "body": "Write-Output ok",
            "parameters": [], "os_families": ["windows"], "timeout_s": 60, "output_cap_bytes": 4096,
        })
        .to_string();
        let script_reply = world.call("POST", &tpath("scripts"), Some(&step_cookie), Some(&script_body)).await;
        assert_eq!(script_reply.status, 201, "{}", script_reply.text());
        let script: CreatedScript = serde_json::from_slice(&script_reply.body).expect("CreatedScript");
        let approve_reply = world
            .call(
                "PUT",
                &tpath(&format!("scripts/{}/versions/{}/approval", script.script.id, script.version.id)),
                Some(&step_cookie),
                Some(r#"{"approved_for_technicians":true}"#),
            )
            .await;
        assert_eq!(approve_reply.status, 200, "{}", approve_reply.text());

        // POST .../jobs and POST .../jobs/ad-hoc -> 409 signature_required
        let lib_job = json!({
            "request_id": Id::from_bytes([0x11; 16]), "library": "tenant", "script_version_id": script.version.id,
            "device_ids": [device_id], "parameters": {}, "timeout_s": null, "output_cap_bytes": null, "expires_in_s": null,
        })
        .to_string();
        let ad_hoc_job = json!({
            "request_id": Id::from_bytes([0x12; 16]), "device_ids": [device_id], "interpreter": "powershell",
            "body": "Get-Date", "args": [], "env": {}, "secret_env": [], "stdin": null, "timeout_s": 60,
            "output_cap_bytes": 1024, "expires_in_s": null,
        })
        .to_string();
        for (p, b) in [(tpath("jobs"), lib_job.as_str()), (tpath("jobs/ad-hoc"), ad_hoc_job.as_str())] {
            let r = world.call("POST", &p, Some(&step_cookie), Some(b)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (409, "signature_required"), "{p}");
        }

        // POST .../signing-requests and POST .../signing-requests/ad-hoc -> 409 signing_no_key_list
        let ad_hoc_sign = json!({
            "device_ids": [device_id], "interpreter": "powershell", "body": "Get-Date", "args": [], "env": {},
            "secret_env": [], "stdin": null, "timeout_s": 60, "output_cap_bytes": 1024, "expires_in_s": null,
        })
        .to_string();
        for (p, b) in
            [(tpath("signing-requests"), lib_job.as_str()), (tpath("signing-requests/ad-hoc"), ad_hoc_sign.as_str())]
        {
            let r = world.call("POST", &p, Some(&step_cookie), Some(b)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (409, "signing_no_key_list"), "{p}");
        }

        // Rules: enabled: true -> 409 rule_needs_signature; disabled -> 201; enable -> 409 rule_needs_signature;
        // signing-requests -> 409 signing_no_key_list.
        let make_rule = |name: &str, enabled: bool| {
            json!({
                "name": name, "library": "tenant", "script_version_id": script.version.id, "parameters": {},
                "trigger": { "kind": "enrollment" }, "target": { "level": "tenant" },
                "cooldown_s": 3600, "cutoff_runs": 5, "late_limit_s": 3600, "job_life_s": 86400, "enabled": enabled,
            })
            .to_string()
        };
        let r_en = world.call("POST", &tpath("rules"), Some(&step_cookie), Some(&make_rule("en", true))).await;
        assert_eq!((r_en.status, error_code(&r_en).as_str()), (409, "rule_needs_signature"));
        let r_dis = world.call("POST", &tpath("rules"), Some(&step_cookie), Some(&make_rule("dis", false))).await;
        assert_eq!(r_dis.status, 201, "{}", r_dis.text());
        let dis_rule: RuleInfo = serde_json::from_slice(&r_dis.body).expect("RuleInfo");
        let r_enable = world
            .call(
                "POST",
                &tpath(&format!("rules/{}/enable", dis_rule.summary.id)),
                Some(&step_cookie),
                Some(r#"{"revision":1}"#),
            )
            .await;
        assert_eq!((r_enable.status, error_code(&r_enable).as_str()), (409, "rule_needs_signature"));
        let r_sign_rule = world
            .call(
                "POST",
                &tpath(&format!("rules/{}/signing-requests", dis_rule.summary.id)),
                Some(&step_cookie),
                Some(r#"{"revision":1,"days":30}"#),
            )
            .await;
        assert_eq!((r_sign_rule.status, error_code(&r_sign_rule).as_str()), (409, "signing_no_key_list"));

        // RT-4 / Q-133: terminal preflight refused (409 conflict) on newly created default tenant.
        let term_preflight =
            world.call("GET", &tpath(&format!("devices/{device_id}/terminal")), Some(&step_cookie), None).await;
        assert_eq!(term_preflight.status, 409, "RT-4: terminal refused on default tenant: {}", term_preflight.text());

        // PUT .../signed-mode {"required": true} when already true is a 200 no-op (writes 0 audit entries).
        let audit_before = world.tenant_audit(tid, &admin_acct).await.len();
        let noop_reply =
            world.call("PUT", &tpath("signed-mode"), Some(&step_cookie), Some(r#"{"required":true}"#)).await;
        assert_eq!(noop_reply.status, 200);
        let noop_info: TenantSigningInfo = serde_json::from_slice(&noop_reply.body).expect("TenantSigningInfo");
        assert!(noop_info.signed_script_mode && noop_info.key_list.is_none());
        assert_eq!(world.tenant_audit(tid, &admin_acct).await.len(), audit_before, "MT-72: no-op writes no audit");

        // PUT .../signed-mode {"required": false} succeeds with fresh step-up, then turning back on without a
        // key list fails with 409 signing_no_key_list.
        let off_reply =
            world.call("PUT", &tpath("signed-mode"), Some(&step_cookie), Some(r#"{"required":false}"#)).await;
        assert_eq!(off_reply.status, 200, "{}", off_reply.text());
        let on_reply = world.call("PUT", &tpath("signed-mode"), Some(&step_cookie), Some(r#"{"required":true}"#)).await;
        assert_eq!((on_reply.status, error_code(&on_reply).as_str()), (409, "signing_no_key_list"));

        owned.stop().await;
    });
}

/// `MT-156`, `MT-278`: enabling `signed_script_mode` cancels queued unsigned script jobs in the same transaction
/// (preserving queued signed script jobs, queued non-script `restart` jobs, and `sent` unsigned script jobs),
/// and enforces signatures across all **3 rule triggers** (schedule, enrollment, alert).
#[test]
fn mt_156_mt_278_signed_mode_cancels_queued_unsigned_and_governs_all_three_rule_triggers() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);

        // 1. Prepare pre-existing jobs while signed_script_mode = false:
        //    - queued unsigned script job (on device 1) -> MUST be cancelled
        //    - sent unsigned script job (on device 0, offered to PC without ack) -> MUST stay sent
        //    - queued signed script job (on devices 0 & 1) -> MUST stay queued
        //    - queued non-script restart job (on device 1) -> MUST stay queued
        let sent_unsigned_body = json!({
            "request_id": Id::from_bytes([0x21; 16]), "library": "tenant",
            "script_version_id": shop.plain_version, "device_ids": [shop.devices[0]],
            "parameters": {}, "timeout_s": null, "output_cap_bytes": null, "expires_in_s": null,
        })
        .to_string();
        let r = world.call("POST", &shop.path("jobs"), Some(&bench.admin), Some(&sent_unsigned_body)).await;
        assert_eq!(r.status, 201, "{}", r.text());
        let sent_unsigned_id = serde_json::from_slice::<CreatedJobs>(&r.body).expect("jobs").jobs[0].id.clone();

        // Connect PC 0 briefly so `sent_unsigned_id` transitions to `sent` (unacked).
        {
            let mut pc0 = Pc::connect(world, shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
            let ServerFrame::JobOffer(JobOffer::Full(offered)) = pc0.next().await.frame else {
                panic!("expected sent unsigned job")
            };
            assert_eq!(offered.job_id, sent_unsigned_id);
        }

        // Connect PC 1 briefly before queuing so it advertises `RESTART_FEATURE`, and assign an enforcing
        // `windows_update` policy so `POST /devices/{id}/restart` accepts a non-script restart job.
        let wu_policy_reply = world
            .call(
                "POST",
                &shop.path("policies"),
                Some(&bench.admin),
                Some(
                    &json!({
                        "family": "windows_update",
                        "name": "Enforce WU",
                        "document": { "enforcement_mode": { "value": "enforce", "locked": false } },
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(wu_policy_reply.status, 201, "{}", wu_policy_reply.text());
        let wu_policy: PolicyInfo = serde_json::from_slice(&wu_policy_reply.body).expect("PolicyInfo");
        let wu_assign_reply = world
            .call(
                "PUT",
                &shop.path("policy-assignments"),
                Some(&bench.admin),
                Some(
                    &json!({
                        "policy_id": wu_policy.id.as_str(),
                        "target": { "level": "tenant" },
                        "base_policy_version": wu_policy.version,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(wu_assign_reply.status, 200, "{}", wu_assign_reply.text());
        {
            let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
            let own = key(KeyFamily::Device, 2);
            let _ = ws.authenticate(&shop.devices[1], &own, world.now_ms()).await;
            let mut hello = sample_hello(&[START_GRANT_FEATURE, SIGNED_JOB_FEATURE, RESTART_FEATURE]);
            hello.hostname = "RECEPTION-2".to_owned();
            hello.policy_schemas = [("defender".to_owned(), 1), ("windows_update".to_owned(), 1)].into_iter().collect();
            ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
            let ServerFrame::PolicySet(set) = ws.recv_server_frame().await.frame else { panic!("expected policy.set") };
            ws.send_agent_frame(
                2,
                None,
                AgentFrame::PolicyAck(PolicyAck { sha256: set.sha256, accepted: true, reason: None }),
            )
            .await;
            // Wait until the server has persisted `reported_policy_sha256` before disconnecting.
            for _ in 0..50 {
                let d_reply = world
                    .call("GET", &shop.path(&format!("devices/{}", shop.devices[1])), Some(&bench.admin), None)
                    .await;
                if let Ok(info) = serde_json::from_slice::<DeviceInfo>(&d_reply.body)
                    && info.reported_policy_sha256.is_some()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }

        // Queue unsigned script job on device 1 (stays `queued`).
        let queued_unsigned_body = json!({
            "request_id": Id::from_bytes([0x22; 16]), "library": "tenant",
            "script_version_id": shop.plain_version, "device_ids": [shop.devices[1]],
            "parameters": {}, "timeout_s": null, "output_cap_bytes": null, "expires_in_s": null,
        })
        .to_string();
        let r = world.call("POST", &shop.path("jobs"), Some(&bench.admin), Some(&queued_unsigned_body)).await;
        assert_eq!(r.status, 201, "{}", r.text());
        let queued_unsigned_id = serde_json::from_slice::<CreatedJobs>(&r.body).expect("jobs").jobs[0].id.clone();

        // Queue signed script jobs on devices 0 & 1 (stay `queued`).
        let signed_ids = signed_run(world, shop, &bench.admin).await;

        // Queue a non-script `restart` job on device 1 (stays `queued`).
        let restart_reply = world
            .call(
                "POST",
                &shop.path(&format!("devices/{}/restart", shop.devices[1])),
                Some(&bench.admin),
                Some(&json!({ "request_id": Id::from_bytes([0x23; 16]) }).to_string()),
            )
            .await;
        assert_eq!(restart_reply.status, 201, "{}", restart_reply.text());
        let restart_job_id =
            serde_json::from_slice::<RestartDeviceResponse>(&restart_reply.body).expect("restart").job.id;

        // Also create an enabled UNSIGNED schedule rule before enabling signed_script_mode -> must stop under MT-156!
        let unsigned_rule_body = json!({
            "name": "unsigned-sched", "library": "tenant", "script_version_id": shop.plain_version,
            "parameters": {}, "trigger": bench.daily(5), "target": { "level": "tenant" },
            "cooldown_s": 3600, "cutoff_runs": 5, "late_limit_s": 3600, "job_life_s": 86400, "enabled": true,
        });
        let r = bench.ask("POST", "rules", Some(&unsigned_rule_body)).await;
        assert_eq!(r.status, 201, "{}", r.text());
        let unsigned_rule = read::<RuleInfo>(&r).summary;

        // Enable signed_script_mode: transitions false -> true!
        let audit_before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();
        bench.require().await;
        let audit_after = world.tenant_audit(&shop.tenant, &shop.admin).await;
        let update_entry = audit_after[audit_before..]
            .iter()
            .find(|e| e.entry.action == "tenant.signed_mode_update")
            .expect("tenant.signed_mode_update audit");
        assert_eq!(update_entry.entry.detail.get("required"), Some(&ProtoValue::Bool(true)));
        assert_eq!(update_entry.entry.detail.get("unsigned_jobs_cancelled"), Some(&ProtoValue::Int(1)));

        // Verify exact MT-278 states:
        let cancelled = job(world, shop, &bench.admin, &queued_unsigned_id).await;
        assert_eq!(cancelled.summary.state, JobState::Cancelled);
        assert_eq!(cancelled.cancelled_by.as_ref(), Some(&shop.admin.id));
        assert!(cancelled.summary.finished_ms.is_some() && cancelled.cancel_resolved_ms.is_some());
        assert_eq!(job(world, shop, &bench.admin, &sent_unsigned_id).await.summary.state, JobState::Sent);
        assert_eq!(job(world, shop, &bench.admin, &signed_ids[1]).await.summary.state, JobState::Queued);
        assert_eq!(job(world, shop, &bench.admin, &restart_job_id).await.summary.state, JobState::Queued);

        // 2. Under signed_script_mode = true, unsigned enabled rule stops and makes 0 jobs; signed rules
        //    for ALL 3 triggers (schedule, enrollment, alert) each fire and produce signed jobs!
        world.database.make_schedule_due(&unsigned_rule.id).await;
        let report_unsigned = bench.pass().await;
        assert_eq!(report_unsigned.jobs, 0, "MT-156: unsigned rule produces 0 jobs in signed-script mode");
        assert_eq!(bench.show(&unsigned_rule.id).await.stop.map(|s| s.reason), Some(RuleStopCause::NotSigned));

        let tech_key_id = key(KeyFamily::Operator, 2).public_key().key_id();

        // Trigger A: Signed Schedule rule
        let sched =
            bench.signed(&bench.rule("signed-sched", bench.daily(5), json!({ "level": "tenant" })).await, 30).await;
        world.database.make_schedule_due(&sched.id).await;
        let rep_sched = bench.pass().await;
        assert_eq!(rep_sched.jobs, 2, "signed schedule rule fires for both devices: {rep_sched:?}");

        // Trigger B: Signed Enrollment rule
        let enroll_rule = bench
            .signed(
                &bench.rule("signed-enroll", json!({ "kind": "enrollment" }), json!({ "level": "tenant" })).await,
                30,
            )
            .await;
        let (new_device, new_device_key) = enroll_device(world, &bench.admin, &shop.tenant, "Main", 0x92).await;
        let rep_enroll = bench.pass().await;
        assert_eq!(rep_enroll.jobs, 1, "signed enrollment rule fires for newly enrolled device: {rep_enroll:?}");

        // Trigger C: Signed Alert rule (`disk_space`) triggered through real agent heartbeats!
        let alert_rule = bench
            .signed(
                &bench
                    .rule(
                        "signed-alert",
                        json!({ "kind": "alert", "alert_kind": "disk_space" }),
                        json!({ "level": "tenant" }),
                    )
                    .await,
                30,
            )
            .await;
        let start = world.now_ms();
        let full = || vec![Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 3_000 }];
        for minutes in 1..=3 {
            send_heartbeat_and_wait(world, &new_device, &new_device_key, &[], start + minutes * 60_000, false, full())
                .await;
        }
        let rep_alert = bench.pass().await;
        assert_eq!(rep_alert.jobs, 1, "signed alert rule fires for alert occurrence: {rep_alert:?}");

        // Verify all 3 signed rules produced jobs with durable `signed_key_id` & `signed_signer`!
        let jobs_reply = world.call("GET", &shop.path("jobs"), Some(&bench.admin), None).await;
        assert_eq!(jobs_reply.status, 200);
        let page: Page<JobSummary> = serde_json::from_slice(&jobs_reply.body).expect("Page<JobSummary>");
        for rule_id in [&sched.id, &enroll_rule.id, &alert_rule.id] {
            let matching: Vec<_> = page.items.iter().filter(|j| j.rule_id.as_ref() == Some(rule_id)).collect();
            assert!(!matching.is_empty(), "expected signed jobs for rule {rule_id}");
            for j in matching {
                assert_eq!(j.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
                assert_eq!(j.signed_signer.as_deref(), Some("Tech"));
            }
        }

        bench.world.stop().await;
    });
}

/// `MT-279`, `MT-88`: `signed_key_id` and `signed_signer` are returned on `CreatedJobs`, `GET .../jobs`,
/// `GET .../jobs/{id}`, and `POST .../jobs/{id}/cancel`, survive job completion after `jobs_erase_statement`
/// clears `statement`, still resolve signer name on an expired stored key list, resolve `signed_signer: null`
/// when the key is removed in a newer list (keeping `signed_key_id`), and are visible to `auditor`.
#[test]
fn mt_279_durable_script_signer_provenance_survives_completion_expiry_and_key_removal() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        world.wall().stop();
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;

        let auditor_acct = world.operator("auditor", false).await;
        world.give(&shop.tenant, &shop.admin, &auditor_acct, ownrmm_db::Role::Auditor).await;
        let auditor = world.session(&auditor_acct).await;

        let tech_key_id = key(KeyFamily::Operator, 2).public_key().key_id();

        // Run a signed script on both devices (signed by Tech, key seed 2).
        let job_ids = signed_run(world, &shop, &admin).await;
        let (job0, job1) = (&job_ids[0], &job_ids[1]);

        // Cancel job1 via API -> CancelJobResponse carries signed_key_id & signed_signer.
        let cancel_reply =
            world.call("POST", &shop.path(&format!("jobs/{job1}/cancel")), Some(&admin), Some("{}")).await;
        assert_eq!(cancel_reply.status, 200, "{}", cancel_reply.text());
        let cancelled: CancelJobResponse = serde_json::from_slice(&cancel_reply.body).expect("CancelJobResponse");
        assert_eq!(cancelled.job.summary.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(cancelled.job.summary.signed_signer.as_deref(), Some("Tech"));

        // Complete job0 via real PC channel -> triggers `jobs_erase_statement` so `statement` becomes NULL.
        let mut pc0 = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Signed(offered)) = pc0.next().await.frame else { panic!("signed offer") };
        assert_eq!(offered.offer.job_id, *job0);
        pc0.send(None, AgentFrame::JobAck(JobAck::Accepted { job_id: job0.clone() })).await;
        pc0.send(
            None,
            AgentFrame::JobResult(JobResult {
                job_id: job0.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(world.now_ms()),
                finished_ms: world.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        let done = becomes(world, &shop, &admin, job0, JobState::Finished).await;
        assert_eq!(done.summary.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(done.summary.signed_signer.as_deref(), Some("Tech"));
        drop(pc0);

        // Prove `statement` really is NULL in PostgreSQL while `signed_key_id` persisted.
        assert!(world.database.job_statement_is_null(job0).await, "SI-51: statement must be erased after completion");

        // Visible to auditor (`MT-88`, `MT-279`) on both list and detail endpoints.
        let aud_detail = job(world, &shop, &auditor, job0).await;
        assert_eq!(aud_detail.summary.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(aud_detail.summary.signed_signer.as_deref(), Some("Tech"));
        let aud_list: Page<JobSummary> =
            serde_json::from_slice(&world.call("GET", &shop.path("jobs"), Some(&auditor), None).await.body)
                .expect("Page<JobSummary>");
        let listed0 = aud_list.items.iter().find(|j| j.id == *job0).expect("job0 in list");
        assert_eq!(listed0.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(listed0.signed_signer.as_deref(), Some("Tech"));

        // Upload a short-lived key list (serial 6), then advance wall clock past expiry: `stored_list` STILL
        // resolves `signed_signer == Some("Tech")` without error!
        let now_ms = world.now_ms();
        let short_list = list_file(&shop.tenant, 1, 6, now_ms - 90 * DAY_MS + 60_000, &[(2, "Tech")]);
        assert_eq!(shop.store(world, &admin, &short_list, false).await.status, 200);
        world.wall().advance_ms(120_000); // past list expiry, still within session idle/absolute limits
        let expired_detail = job(world, &shop, &auditor, job0).await;
        assert_eq!(expired_detail.summary.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(expired_detail.summary.signed_signer.as_deref(), Some("Tech"));

        // Upload a newer key list (serial 7) that removes Tech (only Bob remains): `signed_key_id` stays,
        // `signed_signer` becomes `null`.
        let fresh_admin = world.session(&shop.admin).await;
        let bob_only = list_file(&shop.tenant, 1, 7, world.now_ms(), &[(3, "Bob")]);
        assert_eq!(shop.store(world, &fresh_admin, &bob_only, false).await.status, 200);
        let removed_detail = job(world, &shop, &fresh_admin, job0).await;
        assert_eq!(removed_detail.summary.signed_key_id.as_deref(), Some(tech_key_id.as_str()));
        assert_eq!(removed_detail.summary.signed_signer, None);

        owned.stop().await;
    });
}
