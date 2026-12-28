//! Restarting one PC because an operator asks for it, over real sockets (`P3.2d3`; `docs/spec/multi-tenancy.md`, `MT-260` to
//! `MT-264`; `docs/spec/protocol.md`, `PR-300` to `PR-303`; `docs/spec/patching.md`, `WU-93`).

use ownrmm_db::Role;
use ownrmm_proto::api::{CancelJobResponse, JobKind, JobState, JobSummary, RestartDeviceResponse};
use ownrmm_proto::channel::{AgentFrame, ServerFrame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::INSTALL_FEATURE;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::job::{AckReason, AgentJobState, JobAck, JobOffer, JobResult, JobStatus, START_GRANT_FEATURE};
use ownrmm_proto::patch::{
    HeldReason, LastRestart, LastRestartKind, LastRestartResult, Moment, PatchControl, PatchReport, PatchRestart,
    PeopleCount, RestartCause, RestartReport, RestartState, UpdateManager,
};
use ownrmm_proto::policy::{AwaySessions, WINDOWS_UPDATE_FAMILY};
use ownrmm_proto::restart::{MAX_RESTARTS_A_DAY, RESTART_FEATURE, RestartEnd, RestartOffer, RestartReason};
use ownrmm_proto::sign::SigningKey;
use serde_json::{Value as Json, json};

use super::client::Reply;
use super::installs::{self, Pc, is_not_ready, kb_offer, until_stored};
use super::update_decisions::{Office, at_device, code, detail, hold, update_id};
use super::update_policies::mode;
use super::*;
use crate::entropy::new_id;

const FEATURES: [&str; 3] = [START_GRANT_FEATURE, INSTALL_FEATURE, RESTART_FEATURE];

fn asks(byte: u8) -> Json {
    json!({ "request_id": Id::from_bytes([byte; 16]) })
}

impl Office {
    /// A connected PC in order, with an agent that restarts by request.
    async fn restartable(&mut self) -> (Id, SigningKey, Pc) {
        let (device, key) = self.device().await;
        let mut pc = Pc::connect(self, &device, &key, &FEATURES).await;
        let policy = pc.next_policy().await;
        pc.confirm(&policy).await;
        self.says(&device, PatchControl::Enforce, Some(MAX_RESTARTS_A_DAY)).await;
        (device, key, pc)
    }

    /// The device's report says this of itself.
    async fn says(&self, device: &Id, control: PatchControl, left: Option<u8>) {
        self.tells(device, |report| (report.control, report.restarts_left) = (control, left)).await;
    }

    async fn tells(&self, device: &Id, change: impl FnOnce(&mut PatchReport)) {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let now = self.desk.world.now_ms();
        let mut told = super::patch_reports::report(1, now, now);
        told.report_id = new_id().expect("an identifier");
        change(&mut told);
        let snapshot = told.snapshot.as_mut().expect("a snapshot");
        (snapshot.updates, snapshot.offered) = (vec![kb_offer(1, self)], 1);
        self.store(&self.desk.scope().await, device, &told).await;
    }

    async fn restart(&self, cookie: &str, device: &Id, body: &Json) -> Reply {
        self.post(&format!("devices/{device}/restart"), cookie, body).await
    }

    async fn restarts(&self, device: &Id, body: &Json) -> JobSummary {
        let reply = self.restart(&self.desk.cookie, device, body).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        serde_json::from_slice::<RestartDeviceResponse>(&reply.body).expect("a job").job
    }

    /// Why the PC's page says that it would be refused.
    async fn restart_refusal(&self, device: &Id) -> Option<String> {
        self.updates_of(device).await.restart_refusal
    }
}

async fn offered(pc: &mut Pc) -> RestartOffer {
    match pc.next().await.frame {
        ServerFrame::JobOffer(JobOffer::Restart(offer)) => *offer,
        other => panic!("no request to restart but {other:?}"),
    }
}

async fn ends(pc: &mut Pc, job: &Id, state: AgentJobState, restart: Option<RestartEnd>) {
    let result = JobResult {
        job_id: job.clone(),
        state,
        exit_code: None,
        started_ms: Some(1_800_000_000_000),
        finished_ms: 1_800_000_000_100,
        output_bytes: 0,
        output_kept_bytes: 0,
        output_sha256: Sha256Hex::of(b""),
        check: None,
        updates: None,
        restart,
    };
    pc.send(AgentFrame::JobResult(result)).await;
    let answer = pc.next().await.frame;
    assert!(matches!(answer, ServerFrame::JobResultAck(_)), "{answer:?}");
}

#[test]
fn mt_261_a_request_goes_from_the_operator_to_the_pc_and_back() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, key, mut pc) = office.restartable().await;
        let seen = office.updates_of(&device).await;
        assert!(seen.can_restart);
        assert_eq!((seen.restart_refusal, seen.restarts_left), (None, Some(MAX_RESTARTS_A_DAY)));

        let before = office.audit().await.len();
        let job = office.restarts(&device, &asks(1)).await;
        assert_eq!((job.kind, job.state, &job.device_id), (JobKind::Restart, JobState::Queued, &device));
        assert_eq!((job.updates.is_none(), job.body_sha256, job.timeout_s), (true, None, None));
        assert_eq!(job.expires_ms - job.created_ms, 14_400_000);
        let said = job.restart.expect("a restart");
        assert_eq!((said.away_sessions.as_str(), said.result), ("wait", None), "the cautious word is the default");
        let entries = office.audit().await;
        assert_eq!(super::world::actions(&entries[before..]), ["job.create"]);
        let written = detail(&entries[before]);
        assert_eq!((&written["kind"], &written["away_sessions"]), (&json!("restart"), &json!("wait")));

        let offer = offered(&mut pc).await;
        assert_eq!((&offer.job_id, offer.away_sessions), (&job.id, AwaySessions::Wait));
        assert_eq!((offer.created_ms, offer.expires_ms), (job.created_ms, job.expires_ms));
        pc.accept(&job.id).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        let status = JobStatus { job_id: job.id.clone(), state: AgentJobState::Running, started_ms: 1_800_000_000_000 };
        pc.send(AgentFrame::JobStatus(status)).await;
        pc.settle().await;
        assert_eq!(office.job(&job.id).await.summary.state, JobState::Running);
        // What it says of the notice is on its page while it lasts.
        let since = Moment { at_ms: job.created_ms, time_source: InventoryTimeSource::ServerEstimate };
        let needed = |state, until_ms| PatchRestart {
            state,
            cause: RestartCause::Operator,
            since,
            until_ms,
            snoozes_used: 1,
            problem: None,
            people: Some(PeopleCount { signed_in: 2, away: 1 }),
        };
        office
            .tells(&device, |report| {
                report.restart = RestartReport::Needed(needed(RestartState::Noticing, Some(9_000)))
            })
            .await;
        let seen = office.updates_of(&device).await.requested_restart.expect("it runs");
        assert_eq!((seen.state.as_str(), seen.until_ms, seen.snoozes_used), ("noticing", Some(9_000), 1));
        assert_eq!((seen.signed_in, seen.away, seen.problem), (Some(2), Some(1), None));
        // The last one that was OwnRMM's stays in the view, whatever the present one is.
        assert_eq!(office.updates_of(&device).await.last_restart, None);
        let last = LastRestart {
            kind: LastRestartKind::Policy,
            asked: since,
            result: LastRestartResult::Restarted,
            started_again: Some(true),
        };
        office.tells(&device, |report| report.last_restart = Some(last)).await;
        let seen = office.updates_of(&device).await.last_restart.expect("one");
        assert_eq!((seen.kind.as_str(), seen.result.as_str()), ("policy", "restarted"));
        assert_eq!((seen.asked_ms, seen.started_again), (job.created_ms, Some(true)));
        let other = PatchRestart { cause: RestartCause::Other, people: None, ..needed(RestartState::Pending, None) };
        office.tells(&device, |report| report.restart = RestartReport::Needed(other)).await;
        assert_eq!(office.updates_of(&device).await.requested_restart, None, "that is nobody's request");
        // The PC restarts, and its agent comes back.
        drop(pc);
        let mut pc = Pc::connect(&office, &device, &key, &FEATURES).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
        ends(&mut pc, &job.id, AgentJobState::Finished, Some(RestartEnd::Restarted)).await;
        let done = office.job(&job.id).await.summary;
        assert_eq!(done.state, JobState::Finished);
        assert_eq!(done.restart.expect("an end").result.as_deref(), Some("restarted"));
        let written = detail(office.audit().await.last().expect("an entry"));
        assert_eq!((&written["kind"], &written["restart"]), (&json!("restart"), &json!({ "result": "restarted" })));
        assert!(written.get("body_sha256").is_none() && written.get("env").is_none());
        office.close().await;
    });
}

#[test]
fn mt_261_nothing_in_a_request_can_shorten_or_skip_the_notice() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, _pc) = office.restartable().await;
        let cookie = office.desk.cookie.clone();
        let with = |member: &str, value: Json| {
            let mut body = asks(1);
            body[member] = value;
            body
        };
        for bad in [
            with("force", json!(true)),
            with("now", json!(true)),
            with("notice_minutes", json!(1)),
            with("message", json!("Click here")),
            with("device_ids", json!([device])),
            with("away_sessions", json!("ignore")),
            with("away_sessions", json!(1)),
            with("expires_in_s", json!(899)),
            with("expires_in_s", json!(86_401)),
            json!({}),
        ] {
            assert_eq!(office.restart(&cookie, &device, &bad).await.status, 400, "{bad}");
        }
        let mut longest = with("expires_in_s", json!(86_400));
        longest["away_sessions"] = json!("after_notice");
        let job = office.restarts(&device, &longest).await;
        assert_eq!(job.expires_ms - job.created_ms, 86_400_000);
        assert_eq!(job.restart.expect("a restart").away_sessions, "after_notice");
        // The same request again is the same job, and another one waits until this has an end.
        assert_eq!(office.restarts(&device, &longest).await.id, job.id);
        let other = office.restart(&cookie, &device, &with("expires_in_s", json!(900))).await;
        assert_eq!(code(&other), (409, "conflict".to_owned()));
        let second = office.restart(&cookie, &device, &asks(2)).await;
        assert_eq!(code(&second), (409, "restart_open".to_owned()));
        office.close().await;
    });
}

#[test]
fn mt_261_an_operator_hears_at_once_why_the_pc_would_refuse() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, _pc) = office.restartable().await;
        let refused = (409, "restart_refused".to_owned());
        // Windows Update is off there, which is what `control` says first.
        let off = PatchControl::Held(HeldReason::WuaUnavailable);
        for (manager, left, why) in [
            (UpdateManager::Elsewhere, Some(4), RestartReason::ManagedElsewhere),
            (UpdateManager::Unknown, None, RestartReason::ManagedElsewhere),
            (UpdateManager::None, Some(0), RestartReason::TooMany),
        ] {
            let change = |report: &mut PatchReport| {
                (report.control, report.manager, report.restarts_left) = (off, manager, left);
            };
            office.tells(&device, change).await;
            assert_eq!(office.restart_refusal(&device).await.as_deref(), Some(why.as_str()));
            assert_eq!(code(&office.restart(&office.desk.cookie, &device, &asks(1)).await), refused);
        }
        // An operation that hangs is no reason: a restart is what helps then (`WU-93`).
        office.says(&device, PatchControl::Held(HeldReason::WuaStuck), Some(4)).await;
        assert_eq!(office.restart_refusal(&device).await, None);

        // Four hours are too short for a long notice, and no life is long enough for one of a whole day.
        for (minutes, life_ms) in [(300, Some(21_600_000)), (1_440, None)] {
            let document = json!({
                "enforcement_mode": { "value": "enforce", "locked": false },
                "notice_minutes": { "value": minutes, "locked": false },
            });
            let policy = office.desk.policy(WINDOWS_UPDATE_FAMILY, &format!("Notice {minutes}"), document).await;
            office.desk.assign(&policy, at_device(&device)).await;
            let why = life_ms.is_none().then_some("notice_too_long");
            assert_eq!(office.restart_refusal(&device).await.as_deref(), why);
            if let Some(life_ms) = life_ms {
                let job = office.restarts(&device, &asks(7)).await;
                assert_eq!(job.expires_ms - job.created_ms, life_ms);
                let reply = office.post(&format!("jobs/{}/cancel", job.id), &office.desk.cookie, &json!({})).await;
                assert_eq!(reply.status, 200, "{}", reply.text());
            } else {
                assert_eq!(code(&office.restart(&office.desk.cookie, &device, &asks(8)).await), refused);
            }
        }

        // A policy that observes, and then none for this family.
        let observing = office.desk.policy(WINDOWS_UPDATE_FAMILY, "Look only", mode("observe")).await;
        office.desk.assign(&observing, at_device(&device)).await;
        assert_eq!(office.restart_refusal(&device).await.as_deref(), Some("observe"));
        assert_eq!(code(&office.restart(&office.desk.cookie, &device, &asks(1)).await), refused);

        // An agent without the feature, as every one that ships.
        let (old, old_key) = office.device().await;
        let _pc = Pc::connect(&office, &old, &old_key, &[START_GRANT_FEATURE, INSTALL_FEATURE]).await;
        until_stored(&office, &old).await;
        let reply = office.restart(&office.desk.cookie, &old, &asks(1)).await;
        assert_eq!(code(&reply), (409, "restart_unsupported".to_owned()));
        assert!(!office.updates_of(&old).await.can_restart);
        office.close().await;
    });
}

#[test]
fn wu_93_q_240_a_pc_that_no_policy_reaches_is_allowed_and_one_that_observes_is_refused() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let refused = (409, "restart_refused".to_owned());
        let ask = async |byte: u8| code(&office.restart(&office.desk.cookie, &device, &asks(byte)).await);

        // Q-240: with no Windows Update policy assigned, the PC is allowed to restart with the built-in 30-min notice
        // (14,400 s default expiry), NOT refused with `no_policy`.
        assert_eq!(office.restart_refusal(&device).await, None);
        // Managed elsewhere is still refused even with no Windows Update policy.
        office.tells(&device, |report| report.manager = UpdateManager::Elsewhere).await;
        assert_eq!(office.restart_refusal(&device).await.as_deref(), Some("managed_elsewhere"));
        assert_eq!(ask(1).await, refused);
        office.says(&device, PatchControl::Observe, Some(MAX_RESTARTS_A_DAY)).await;
        assert_eq!(office.restart_refusal(&device).await, None);

        // Actually create, grant, and cancel a restart job with no Windows Update policy (PC confirmed its built-in policy).
        let job = office.restarts(&device, &asks(2)).await;
        assert_eq!(job.expires_ms - job.created_ms, 14_400_000, "built-in 30-min notice uses 14,400 s default");
        assert_eq!(offered(&mut pc).await.job_id, job.id);
        pc.accept(&job.id).await;
        assert!(matches!(pc.asks_to_start(&job.id, 1).await, ServerFrame::JobStartGrant(_)));
        let reply = office.post(&format!("jobs/{}/cancel", job.id), &office.desk.cookie, &json!({})).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert!(matches!(pc.next().await.frame, ServerFrame::JobCancel(_)));
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
        ends(&mut pc, &job.id, AgentJobState::Cancelled, Some(RestartEnd::not_restarted(RestartReason::Cancelled)))
            .await;

        // A decision about an update is no policy, so restart remains allowed.
        office.decide(&hold(&format!("update:{}", update_id(1)), at_device(&device))).await;
        assert_eq!(office.restart_refusal(&device).await, None);
        // A policy of another family (Defender only) is no Windows Update policy, so restart remains allowed.
        let defender = office.desk.policy("defender", "Defender", json!({})).await;
        office.desk.assign(&defender, json!({ "level": "tenant" })).await;
        assert_eq!(office.restart_refusal(&device).await, None);

        // Whoever made a Windows Update policy and did not say `enforce` has one that observes -> refused `observe`.
        let notice = json!({ "notice_minutes": { "value": 60, "locked": false } });
        let policy = office.desk.policy(WINDOWS_UPDATE_FAMILY, "Notice only", notice).await;
        office.desk.assign(&policy, json!({ "level": "tenant" })).await;
        assert_eq!(office.restart_refusal(&device).await.as_deref(), Some("observe"));
        assert_eq!(ask(3).await, refused);
        office.close().await;
    });
}

#[test]
fn mt_261_mt_262_q_239_step_up_only_for_after_notice_across_roles_and_idempotent_repeat() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let world = &office.desk.world;
        let super_op = office.desk.admin.clone();
        let tenant_admin = world.operator("q239-ta", false).await;
        let tech = world.operator("q239-tech", false).await;
        let auditor = world.operator("q239-aud", false).await;
        for (op, role) in [(&tenant_admin, Role::TenantAdmin), (&tech, Role::Technician), (&auditor, Role::Auditor)] {
            world.give(&office.desk.tenant, &office.desk.admin, op, role).await;
        }
        let sa_cookie = world.session(&super_op).await;
        let ta_cookie = world.session(&tenant_admin).await;
        let tech_cookie = world.session(&tech).await;
        let aud_cookie = world.session(&auditor).await;

        // Age every session's step-up proof past 5 minutes so all four are stale.
        world.wall().advance_ms(301_000);

        let step_up = async |op: &super::world::Account, cookie: &str| {
            let body = json!({ "totp": world.next_code(op) }).to_string();
            let reply = world.call("POST", "/api/v1/session/step-up", Some(cookie), Some(&body)).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
        };
        let cancel_and_finish = async |pc: &mut Pc, cookie: &str, job_id: &Id| {
            let reply = office.post(&format!("jobs/{job_id}/cancel"), cookie, &json!({})).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            assert!(matches!(pc.next().await.frame, ServerFrame::JobCancel(c) if c.job_id == *job_id));
            assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
            ends(pc, job_id, AgentJobState::Cancelled, Some(RestartEnd::not_restarted(RestartReason::Cancelled))).await;
        };

        // Auditor is always 403 permission_denied for both wait and after_notice.
        for body in [asks(1), json!({ "request_id": Id::from_bytes([2; 16]), "away_sessions": "after_notice" })] {
            assert_eq!(code(&office.restart(&aud_cookie, &device, &body).await), (403, "permission_denied".to_owned()));
        }

        // For super_admin, tenant_admin, and technician:
        // 1) `wait` succeeds with a stale proof (no step-up),
        // 2) `after_notice` fails with 403 step_up_required when stale (even with invalid expires_in_s),
        // 3) `after_notice` succeeds with 201 after fresh step-up,
        // 4) cancel works without step-up (MT-262).
        for (idx, (op, cookie)) in
            [(&super_op, &sa_cookie), (&tenant_admin, &ta_cookie), (&tech, &tech_cookie)].into_iter().enumerate()
        {
            let base = u8::try_from(10 + idx * 10).expect("small");
            // 1. Stale `wait` succeeds.
            let wait_reply = office.restart(cookie, &device, &asks(base)).await;
            assert_eq!(wait_reply.status, 201, "stale wait for idx={idx}: {}", wait_reply.text());
            let wait_job = serde_json::from_slice::<RestartDeviceResponse>(&wait_reply.body).expect("job").job;
            assert_eq!(offered(&mut pc).await.job_id, wait_job.id);
            pc.accept(&wait_job.id).await;
            // Cancel with stale session succeeds (MT-262).
            cancel_and_finish(&mut pc, cookie, &wait_job.id).await;

            // 2. Stale `after_notice` fails with 403 step_up_required BEFORE expires_in_s validation.
            let bad_expiry_after = json!({
                "request_id": Id::from_bytes([base + 1; 16]),
                "away_sessions": "after_notice",
                "expires_in_s": 1,
            });
            assert_eq!(
                code(&office.restart(cookie, &device, &bad_expiry_after).await),
                (403, "step_up_required".to_owned()),
                "stale after_notice must fail step-up before expires_in_s check"
            );

            // 3. Fresh step-up lets `after_notice` succeed.
            step_up(op, cookie).await;
            let after_req = json!({
                "request_id": Id::from_bytes([base + 2; 16]),
                "away_sessions": "after_notice",
            });
            let after_reply = office.restart(cookie, &device, &after_req).await;
            assert_eq!(after_reply.status, 201, "fresh after_notice for idx={idx}: {}", after_reply.text());
            let after_job = serde_json::from_slice::<RestartDeviceResponse>(&after_reply.body).expect("job").job;
            assert_eq!(offered(&mut pc).await.job_id, after_job.id);
            pc.accept(&after_job.id).await;

            // 4. Idempotent repeat of `after_notice` with stale proof returns 403 step_up_required,
            //    and once verified again returns 201 with the existing job (MT-261).
            world.wall().advance_ms(301_000);
            assert_eq!(
                code(&office.restart(cookie, &device, &after_req).await),
                (403, "step_up_required".to_owned()),
                "idempotent repeat of after_notice with stale proof must return 403 step_up_required"
            );
            step_up(op, cookie).await;
            let repeat_reply = office.restart(cookie, &device, &after_req).await;
            assert_eq!(repeat_reply.status, 201, "{}", repeat_reply.text());
            let repeat_job = serde_json::from_slice::<RestartDeviceResponse>(&repeat_reply.body).expect("job").job;
            assert_eq!(repeat_job.id, after_job.id);

            // Age again so next role starts stale and cancel runs stale.
            world.wall().advance_ms(301_000);
            cancel_and_finish(&mut pc, cookie, &after_job.id).await;
        }
        office.close().await;
    });
}

#[test]
fn mt_262_each_role_goes_through_the_row_of_the_table() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let world = &office.desk.world;
        let mut sessions = Vec::new();
        for (name, role) in [("r-admin", Role::TenantAdmin), ("r-tech", Role::Technician), ("r-auditor", Role::Auditor)]
        {
            let operator = world.operator(name, false).await;
            world.give(&office.desk.tenant, &office.desk.admin, &operator, role).await;
            sessions.push(world.session(&operator).await);
        }
        let outsider = world.session(&world.operator("r-outsider", false).await).await;
        let [admin, tech, auditor] = sessions.as_slice() else { panic!("three") };

        assert_eq!(office.restart(auditor, &device, &asks(1)).await.status, 403);
        assert_eq!(office.restart(&outsider, &device, &asks(1)).await.status, 404, "they hear nothing of the tenant");
        assert_eq!(office.restart("", &device, &asks(1)).await.status, 401);
        // `MT-69`, `Q-239`: a technician may, and nobody is asked for a fresh proof.
        for (n, cookie) in (2_u8..).zip([admin, tech]) {
            let reply = office.restart(cookie, &device, &asks(n)).await;
            assert_eq!(reply.status, 201, "{}", reply.text());
            let job = serde_json::from_slice::<RestartDeviceResponse>(&reply.body).expect("a job").job;
            assert_eq!(offered(&mut pc).await.job_id, job.id);
            pc.accept(&job.id).await;
            assert!(matches!(pc.asks_to_start(&job.id, n).await, ServerFrame::JobStartGrant(_)));
            let path = format!("jobs/{}/cancel", job.id);
            assert_eq!(office.post(&path, auditor, &json!({})).await.status, 403);
            assert_eq!(office.post(&path, &outsider, &json!({})).await.status, 404);
            let reply = office.post(&path, tech, &json!({})).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let cancelled: CancelJobResponse = serde_json::from_slice(&reply.body).expect("the job");
            assert!(cancelled.cancel_owed);
            assert!(matches!(pc.next().await.frame, ServerFrame::JobCancel(cancel) if cancel.job_id == job.id));
            // `PR-136`: it asks about every cancel that has no end yet.
            assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
            let end = RestartEnd::not_restarted(RestartReason::Cancelled);
            ends(&mut pc, &job.id, AgentJobState::Cancelled, Some(end)).await;
            let done = office.job(&job.id).await.summary;
            assert_eq!(done.restart.expect("an end").reason.as_deref(), Some("cancelled"));
        }
        // Another tenant's device, one that is not there, and one that was revoked.
        let elsewhere = office.desk.world.tenant(&office.desk.admin_cookie, "Elsewhere").await;
        let path = format!("/api/v1/tenants/{elsewhere}/devices/{device}/restart");
        let body = asks(9).to_string();
        let foreign = office.desk.world.call("POST", &path, Some(&office.desk.admin_cookie), Some(&body)).await;
        assert_eq!(foreign.status, 404);
        let cookie = office.desk.cookie.clone();
        assert_eq!(office.restart(&cookie, &Id::from_bytes([0xee; 16]), &asks(9)).await.status, 404);
        assert_eq!(office.post(&format!("devices/{device}/revoke"), &cookie, &json!({})).await.status, 200);
        assert_eq!(code(&office.restart(&cookie, &device, &asks(9)).await), (409, "conflict".to_owned()));
        office.close().await;
    });
}

#[test]
fn mt_262_whoever_loses_the_role_or_the_session_has_no_more_say_in_a_request_that_waits() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let world = &office.desk.world;
        let tech = world.operator("r-leaves", false).await;
        world.give(&office.desk.tenant, &office.desk.admin, &tech, Role::Technician).await;
        let session = world.session(&tech).await;
        let reply = office.restart(&session, &device, &asks(1)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let job = serde_json::from_slice::<RestartDeviceResponse>(&reply.body).expect("a job").job;
        let cancel = format!("jobs/{}/cancel", job.id);

        let mut tx = office.desk.scope().await.begin(&world.db).await.expect("begin");
        assert_eq!(tx.remove_operator_role(&tech.id).await.expect("removed"), Some(Role::Technician));
        tx.commit().await.expect("commit");
        assert_eq!(office.restart(&session, &device, &asks(1)).await.status, 404, "a repeat is judged as well");
        assert_eq!(office.post(&cancel, &session, &json!({})).await.status, 404);
        assert_eq!(world.call("DELETE", "/api/v1/session", Some(&session), None).await.status, 204);
        assert_eq!(office.restart(&session, &device, &asks(1)).await.status, 401);
        assert_eq!(office.post(&cancel, &session, &json!({})).await.status, 401);
        // The request goes on like any job, with its author, until somebody who may takes it back.
        assert_eq!(offered(&mut pc).await.job_id, job.id);
        assert_eq!(office.post(&cancel, &office.desk.cookie, &json!({})).await.status, 200);
        assert!(matches!(pc.next().await.frame, ServerFrame::JobCancel(cancel) if cancel.job_id == job.id));
        office.close().await;
    });
}

#[test]
fn mt_260_nothing_starts_before_the_pc_has_confirmed_the_policy_in_force() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let job = office.restarts(&device, &asks(1)).await;
        assert_eq!(offered(&mut pc).await.job_id, job.id);
        pc.accept(&job.id).await;
        // The policy changes while the PC is about to ask. It can say another time for the notice.
        office.decide(&hold(&format!("update:{}", update_id(1)), at_device(&device))).await;
        assert!(is_not_ready(&pc.asks_to_start(&job.id, 7).await));
        let newest = pc.next_policy().await;
        pc.confirm(&newest).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        office.close().await;
    });
}

#[test]
fn mt_260_a_pc_gets_one_request_of_either_kind_at_a_time_also_in_signed_script_mode() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, key, mut pc) = office.restartable().await;
        office.desk.world.database.sign_scripts_only(&office.desk.tenant).await;
        let install = office.installs(&device, &installs::asks(1, &[installs::name(1, 1)])).await;
        let restart = office.restarts(&device, &asks(2)).await;
        let first = pc.next().await.frame;
        assert!(matches!(&first, ServerFrame::JobOffer(JobOffer::Install(offer)) if offer.job_id == install.id));
        pc.settle().await;
        assert_eq!(office.job(&restart.id).await.summary.state, JobState::Queued, "the PC does one thing at a time");
        pc.send(AgentFrame::JobAck(JobAck::Refused { job_id: install.id, reason: AckReason::Invalid })).await;
        assert_eq!(offered(&mut pc).await.job_id, restart.id);
        // An agent that has lost the feature gets a reminder, and its answer ends the job.
        drop(pc);
        let mut old = Pc::connect(&office, &device, &key, &[START_GRANT_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Reminder(asked)) = old.next().await.frame else { panic!("a reminder") };
        assert_eq!(asked.job_id, restart.id);
        office.close().await;
    });
}

#[test]
fn pr_302_an_end_of_a_restart_belongs_to_no_other_kind() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.restartable().await;
        let install = office.installs(&device, &installs::asks(1, &[installs::name(1, 1)])).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Install(_))));
        pc.accept(&install.id).await;
        assert!(matches!(pc.asks_to_start(&install.id, 1).await, ServerFrame::JobStartGrant(_)));
        ends(&mut pc, &install.id, AgentJobState::Finished, Some(RestartEnd::Restarted)).await;
        assert_eq!(office.job(&install.id).await.summary.restart, None);
        let written = detail(office.audit().await.last().expect("an entry"));
        assert_eq!(written["restart_mismatch"], json!(true));
        office.close().await;
    });
}

#[test]
fn pr_136_pr_149_pr_156_4_pr_230_4_pr_300_2_downgraded_install_and_restart_reminders_independent_of_start_grant_and_before_offers()
 {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };

        // 1. Sent `install_updates` and `restart` jobs: reconnecting WITHOUT `job.start-grant` (and without
        //    `install-updates.v1`/`restart.v1`) must still emit a kind-free `JobOffer::Reminder` right after `hello`
        //    with zero full offers, and answering `unknown` transitions each to `lost`, freeing the slot!
        for is_restart in [false, true] {
            let (device, key, mut pc) = office.restartable().await;
            let job_id = if is_restart {
                let job = office.restarts(&device, &asks(11)).await;
                assert_eq!(offered(&mut pc).await.job_id, job.id);
                job.id
            } else {
                let updates = vec![kb_offer(1, &office)];
                office.report(&device, updates, ownrmm_proto::patch::SourceKind::WindowsUpdate).await;
                let job = office.installs(&device, &installs::asks(12, &[installs::name(1, 1)])).await;
                let first = pc.next().await.frame;
                assert!(
                    matches!(&first, ServerFrame::JobOffer(JobOffer::Install(offer)) if offer.job_id == job.id),
                    "expected Install offer, got {first:?}"
                );
                job.id
            };
            // Disconnect without acknowledging so job stays in `sent`.
            drop(pc);

            // Reconnect with NO features (neither `job.start-grant` nor `install-updates.v1`/`restart.v1`).
            let mut downgraded = Pc::connect(&office, &device, &key, &[]).await;
            let frame = tokio::time::timeout(Duration::from_secs(5), downgraded.next())
                .await
                .expect("PR-230.4/PR-300.2: downgraded reconnect must send reminder even without job.start-grant")
                .frame;
            let ServerFrame::JobOffer(JobOffer::Reminder(rem)) = frame else {
                panic!("expected kind-free Reminder for is_restart={is_restart}, got {frame:?}");
            };
            assert_eq!(rem.job_id, job_id);

            // Answering `unknown` resolves it to `lost`, freeing the slot.
            downgraded
                .send(AgentFrame::JobAck(JobAck::Refused { job_id: job_id.clone(), reason: AckReason::Unknown }))
                .await;
            downgraded.settle().await;
            assert_eq!(office.job(&job_id).await.summary.state, JobState::Lost);
        }

        // 2. Co-existing `sent` script + `sent` install (and separately `sent` restart):
        //    Reconnecting WITH `job.start-grant` but WITHOUT `install-updates.v1`/`restart.v1` must deliver
        //    the kind-free `Reminder` for the install/restart STRICTLY BEFORE the `Full` offer for the script (`PR-156.4`).
        for is_restart in [false, true] {
            let (device, key, mut pc) = office.restartable().await;
            // Enqueue & offer a script FIRST (so its `created_at` is earlier than the install/restart!).
            let script_req = new_id().expect("req id");
            let script_reply = office
                .post(
                    "jobs/ad-hoc",
                    &office.desk.cookie,
                    &json!({
                        "request_id": script_req,
                        "device_ids": [device],
                        "interpreter": "powershell",
                        "body": "Write-Output ok",
                        "args": [],
                        "env": {},
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                        "expires_in_s": null,
                    }),
                )
                .await;
            assert_eq!(script_reply.status, 201, "{}", script_reply.text());
            let script_body: Json = serde_json::from_slice(&script_reply.body).expect("json");
            let script_job_id = Id::parse(script_body["jobs"][0]["id"].as_str().expect("id")).expect("id");
            let first_script = pc.next().await.frame;
            assert!(
                matches!(&first_script, ServerFrame::JobOffer(JobOffer::Full(offer)) if offer.job_id == script_job_id),
                "expected initial Full script offer, got {first_script:?}"
            );

            let req_job_id = if is_restart {
                let job = office.restarts(&device, &asks(21)).await;
                assert_eq!(offered(&mut pc).await.job_id, job.id);
                job.id
            } else {
                let updates = vec![kb_offer(1, &office)];
                office.report(&device, updates, ownrmm_proto::patch::SourceKind::WindowsUpdate).await;
                let job = office.installs(&device, &installs::asks(22, &[installs::name(1, 1)])).await;
                let f = pc.next().await.frame;
                assert!(matches!(&f, ServerFrame::JobOffer(JobOffer::Install(offer)) if offer.job_id == job.id));
                job.id
            };
            drop(pc);

            // Reconnect WITH `job.start-grant` only (no install/restart feature).
            let mut partial = Pc::connect(&office, &device, &key, &[START_GRANT_FEATURE]).await;
            let frame1 = partial.next().await.frame;
            let frame2 = partial.next().await.frame;
            assert!(
                matches!(&frame1, ServerFrame::JobOffer(JobOffer::Reminder(r)) if r.job_id == req_job_id),
                "PR-156.4: Reminder for downgraded is_restart={is_restart} must arrive BEFORE script FullOffer; got frame1={frame1:?}, frame2={frame2:?}"
            );
            assert!(
                matches!(&frame2, ServerFrame::JobOffer(JobOffer::Full(o)) if o.job_id == script_job_id),
                "PR-156.4: script FullOffer must arrive in phase 3 after Reminder; got frame2={frame2:?}"
            );
            drop(partial);

            // 3. Healthy control: reconnecting WITH all features delivers Full script + Full Install/Restart in phase 3.
            let mut full_pc = Pc::connect(&office, &device, &key, &FEATURES).await;
            let f1 = full_pc.next().await.frame;
            let f2 = full_pc.next().await.frame;
            assert!(
                matches!(&f1, ServerFrame::JobOffer(JobOffer::Full(o)) if o.job_id == script_job_id),
                "expected Full script offer first in phase 3, got {f1:?}"
            );
            if is_restart {
                assert!(matches!(&f2, ServerFrame::JobOffer(JobOffer::Restart(o)) if o.job_id == req_job_id));
            } else {
                assert!(matches!(&f2, ServerFrame::JobOffer(JobOffer::Install(o)) if o.job_id == req_job_id));
            }
            drop(full_pc);

            // Cancel the install/restart job (while `sent`) and reconnect: must deliver JobCancel -> Reminder -> Full script.
            let cancel = office.post(&format!("jobs/{req_job_id}/cancel"), &office.desk.cookie, &json!({})).await;
            assert_eq!(cancel.status, 200, "{}", cancel.text());
            let mut after_cancel = Pc::connect(&office, &device, &key, &FEATURES).await;
            let c1 = after_cancel.next().await.frame;
            let c2 = after_cancel.next().await.frame;
            let c3 = after_cancel.next().await.frame;
            assert!(matches!(&c1, ServerFrame::JobCancel(r) if r.job_id == req_job_id), "phase 1 cancel: {c1:?}");
            assert!(
                matches!(&c2, ServerFrame::JobOffer(JobOffer::Reminder(r)) if r.job_id == req_job_id),
                "phase 2 cancel reminder: {c2:?}"
            );
            assert!(
                matches!(&c3, ServerFrame::JobOffer(JobOffer::Full(o)) if o.job_id == script_job_id),
                "phase 3 full script: {c3:?}"
            );
        }

        office.close().await;
    });
}
