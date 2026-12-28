//! Signed jobs on their way to the PCs, and a tenant that requires them, over real sockets against PostgreSQL 18
//! (`docs/spec/protocol.md`, `PR-203` to `PR-205`; `docs/spec/multi-tenancy.md`, `MT-166`, `MT-167`).

use std::time::Duration;

use ownrmm_proto::api::{CreatedJobs, JobInfo, JobState, TenantSigningInfo};
use ownrmm_proto::channel::{AgentFrame, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{SIGNED_MODE_FEATURE, SecretSalt};
use ownrmm_proto::job::{AckReason, CheckRefusal, JobAck, JobOffer, SIGNED_JOB_FEATURE, START_GRANT_FEATURE};
use serde_json::json;

use super::client::Reply;
use super::signed_mode::{Pc, bounds, holds};
use super::signing::{Shop, opened, secrets, sign, submit};
use super::world::{World, actions};
use super::*;

/// Runs the script with secrets through its signatures, and gives the jobs of the two PCs in the shop's order.
pub(super) async fn signed_run(world: &World, shop: &Shop, cookie: &str) -> Vec<Id> {
    let made = shop.prepare(world, cookie).await;
    let view = opened(world, &made.code).await;
    let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
    assert_eq!(submit(world, &signed).await, (204, String::new()));
    let reply = shop.run(world, cookie, &made.id).await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    let jobs = serde_json::from_slice::<CreatedJobs>(&reply.body).expect("jobs").jobs;
    let of = |device: &Id| jobs.iter().find(|job| job.device_id == *device).expect("a job").id.clone();
    shop.devices.iter().map(of).collect()
}

pub(super) async fn job(world: &World, shop: &Shop, cookie: &str, id: &Id) -> JobInfo {
    let reply = world.call("GET", &shop.path(&format!("jobs/{id}")), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("a job")
}

/// What becomes of a job once the server has read the last frame.
pub(super) async fn becomes(world: &World, shop: &Shop, cookie: &str, id: &Id, state: JobState) -> JobInfo {
    for _ in 0..400 {
        let found = job(world, shop, cookie, id).await;
        if found.summary.state == state {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never became {state:?}")
}

async fn require(world: &World, shop: &Shop, cookie: &str, required: bool) -> Reply {
    let body = json!({ "required": required }).to_string();
    world.call("PUT", &shop.path("signed-mode"), Some(cookie), Some(&body)).await
}

#[test]
fn pr_203_only_an_agent_that_reads_a_statement_is_sent_one() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let jobs = signed_run(world, &shop, &cookie).await;

        let mut new = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Signed(sent)) = new.next().await.frame else { panic!("a signed job") };
        assert_eq!(sent.offer.job_id, jobs[0]);
        assert_eq!(sent.offer.script.env["PASSWORD"], "hunter22-secret");
        assert!(matches!(&sent.signature.salt, Some(SecretSalt(salt)) if salt.0 != [0; 32]));
        // What a PC does with it: the statement covers this offer and no other.
        let payload: serde_json::Value = serde_json::from_slice(&sent.signature.statement.payload.0).expect("JSON");
        assert_eq!(payload["statement_id"], json!(jobs[0]));

        // An older agent gets the frame that it has always read, and is not told that there is anything to check.
        let mut old = Pc::connect(world, &shop, 1, &[START_GRANT_FEATURE, SIGNED_MODE_FEATURE]).await;
        old.expect_list(&shop).await;
        let ServerFrame::JobOffer(JobOffer::Full(sent)) = old.next().await.frame else { panic!("a plain job") };
        assert_eq!((sent.job_id, &sent.script.env["PASSWORD"][..]), (jobs[1].clone(), "hunter22-secret"));
        owned.stop().await;
    });
}

#[test]
fn pr_204_mt_167_a_refusal_that_can_pass_is_offered_again_and_a_final_one_is_kept() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let jobs = signed_run(world, &shop, &cookie).await;
        let features = [START_GRANT_FEATURE, SIGNED_MODE_FEATURE, SIGNED_JOB_FEATURE];
        let mut pc = Pc::connect(world, &shop, 0, &features).await;
        pc.expect_list(&shop).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Signed(_))));
        let told = |passes, reason: &str, detail: Option<&str>| {
            let check = CheckRefusal { reason: reason.to_owned(), detail: detail.map(str::to_owned) };
            AgentFrame::JobAck(JobAck::Unauthorized { job_id: jobs[0].clone(), passes, check })
        };
        pc.send(None, told(true, "no_key_list", None)).await;
        let back = becomes(world, &shop, &cookie, &jobs[0], JobState::Queued).await;
        assert_eq!(back.check_reason.as_deref(), Some("no_key_list"), "MT-172: why it waits");
        pc.silent().await;
        // It comes again as soon as the PC says that something about its trust has changed.
        let held = |mark_ms| holds(&shop.tenant, 1, Some(5), mark_ms);
        let mark_ms = world.now_ms() + 1_000_000;
        pc.report(held(mark_ms)).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Signed(_))));
        // The same words again bring nothing, or a PC could draw one offer after another.
        pc.send(None, told(true, "no_time", None)).await;
        becomes(world, &shop, &cookie, &jobs[0], JobState::Queued).await;
        pc.report(held(mark_ms)).await;
        pc.silent().await;
        pc.report(held(mark_ms + 1)).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Signed(_))));
        pc.send(None, told(false, "mismatch", Some("body"))).await;
        let refused = becomes(world, &shop, &cookie, &jobs[0], JobState::Refused).await;
        assert_eq!(refused.refusal_reason.as_deref(), Some("unauthorized"));
        assert_eq!(
            (refused.check_reason.as_deref(), refused.check_detail.as_deref()),
            (Some("mismatch"), Some("body"))
        );
        pc.silent().await;
        owned.stop().await;
    });
}

#[test]
fn mt_166_a_tenant_that_requires_signatures() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let plain = shop.body(&shop.plain_version, json!({}));
        let runs = shop.path("jobs");
        let reply = world.call("POST", &runs, Some(&admin), Some(&plain)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let queued_unsigned: CreatedJobs = serde_json::from_slice(&reply.body).expect("created jobs");

        // Another tenant has no list, so nobody could sign there.
        let beta = world.tenant(&admin, "Beta").await;
        let path = format!("/api/v1/tenants/{beta}/signed-mode");
        let reply = world.call("PUT", &path, Some(&admin), Some(r#"{"required":true}"#)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (409, "signing_no_key_list"));
        for bad in [r#"{}"#, r#"{"required":null}"#, r#"{"required":true,"more":1}"#] {
            assert_eq!(
                world.call("PUT", &shop.path("signed-mode"), Some(&admin), Some(bad)).await.status,
                400,
                "{bad}"
            );
        }

        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();
        for _ in 0..2 {
            let reply = require(world, &shop, &admin, true).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let info: TenantSigningInfo = serde_json::from_slice(&reply.body).expect("who may sign");
            assert!(info.signed_script_mode && info.key_list.is_some());
        }
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(actions(&entries[before..]), ["tenant.signed_mode_update"], "MT-72: once");
        assert_eq!(
            entries[before].entry.detail.get("unsigned_jobs_cancelled"),
            Some(&ownrmm_proto::json::Value::Int(2)),
            "MT-278: waiting unsigned script jobs cancelled in same transaction"
        );
        for cancelled in &queued_unsigned.jobs {
            assert_eq!(job(world, &shop, &admin, &cancelled.id).await.summary.state, JobState::Cancelled);
        }

        // No unsigned job is made, by either route. What was asked before is still answered.
        let ad_hoc = json!({
            "request_id": Id::from_bytes([0x5a; 16]), "device_ids": [shop.devices[0]], "interpreter": "powershell",
            "body": "Get-Date", "args": [], "env": {}, "secret_env": [], "stdin": null, "timeout_s": 60,
            "output_cap_bytes": 1000, "expires_in_s": null,
        })
        .to_string();
        let again = shop.body(&shop.plain_version, json!({}));
        for (path, body) in [(runs.clone(), &again), (shop.path("jobs/ad-hoc"), &ad_hoc)] {
            let reply = world.call("POST", &path, Some(&admin), Some(body)).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (409, "signature_required"), "{path}");
        }
        assert_eq!(world.call("POST", &runs, Some(&admin), Some(&plain)).await.status, 201, "PR-158");
        // None is sent: the cancelled ones do not go out, and the signed one goes out.
        let jobs = signed_run(world, &shop, &admin).await;
        let mut pc = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Signed(sent)) = pc.next().await.frame else { panic!("a signed job") };
        assert_eq!(sent.offer.job_id, jobs[0]);
        pc.silent().await;
        // Turn signed-script mode off, queue a fresh unsigned job, let it be offered (`sent`) without ack,
        // then turn signed-script mode back on: the `sent` unsigned job is asked about via Reminder (MT-166 item 5).
        assert_eq!(require(world, &shop, &admin, false).await.status, 200);
        let fresh_unsigned = shop.body(&shop.plain_version, json!({}));
        let reply = world.call("POST", &runs, Some(&admin), Some(&fresh_unsigned)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        drop(pc);
        let mut pc = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Signed(_))), "sent and not answered");
        let ServerFrame::JobOffer(JobOffer::Full(waited)) = pc.next().await.frame else { panic!("the unsigned one") };
        // Its answer is lost, and then the setting is turned on: it is asked about and not offered (MT-166, item 5).
        assert_eq!(require(world, &shop, &admin, true).await.status, 200);
        drop(pc);
        let mut pc = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Reminder(asked)) = pc.next().await.frame else { panic!("a reminder") };
        assert_eq!(asked.job_id, waited.job_id);
        pc.send(None, AgentFrame::JobAck(JobAck::Refused { job_id: asked.job_id, reason: AckReason::Unknown })).await;
        becomes(world, &shop, &admin, &waited.job_id, JobState::Lost).await;
        owned.stop().await;
    });
}

/// Nothing of a one-off script gets lost on its way to the PC, with a signature and without one (`PR-71`, `MT-168`).
#[test]
fn mt_168_a_one_off_script_arrives_whole() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        for device in &shop.devices {
            // Only the interpreters of other systems take arguments (PR-135).
            world.database.set_device_os(device, "linux").await;
        }
        let run = json!({
            "device_ids": [shop.devices[0].as_str()], "interpreter": "bash", "body": "cat; echo \"$2\"",
            "args": ["one", "two words"], "env": { "WHO": "Ada" }, "secret_env": ["PASSWORD"], "stdin": "bGluZQ",
            "timeout_s": 77, "output_cap_bytes": 1000, "expires_in_s": 3600,
        });
        let mut unsigned = run.clone();
        unsigned["request_id"] = json!(crate::entropy::new_id().expect("an id").as_str());
        unsigned["env"]["PASSWORD"] = json!("hunter22-secret");
        let reply = world.call("POST", &shop.path("jobs/ad-hoc"), Some(&cookie), Some(&unsigned.to_string())).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let path = shop.path("signing-requests/ad-hoc");
        let reply = world.call("POST", &path, Some(&cookie), Some(&run.to_string())).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let made: ownrmm_proto::api::CreatedSigningRequest = serde_json::from_slice(&reply.body).expect("a request");
        let view = opened(world, &made.code).await;
        assert_eq!(view.args, ["one", "two words"]);
        let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
        assert_eq!(submit(world, &signed).await, (204, String::new()));
        let reply = shop.run(world, &cookie, &made.id).await;
        assert_eq!(reply.status, 201, "{}", reply.text());

        let mut pc = Pc::connect(world, &shop, 0, &[START_GRANT_FEATURE, SIGNED_JOB_FEATURE]).await;
        let mut kinds = Vec::new();
        for _ in 0..2 {
            let ServerFrame::JobOffer(offer) = pc.next().await.frame else { panic!("a job") };
            let offer = match offer {
                JobOffer::Full(offer) => {
                    kinds.push("unsigned");
                    *offer
                }
                JobOffer::Signed(signed) => {
                    kinds.push("signed");
                    signed.offer
                }
                other => panic!("neither: {other:?}"),
            };
            let script = offer.script;
            assert_eq!((script.body.as_str(), script.args.as_slice()), ("cat; echo \"$2\"", view.args.as_slice()));
            assert_eq!(script.stdin.map(|stdin| stdin.0), Some(b"line".to_vec()));
            let env = [("PASSWORD", "hunter22-secret"), ("WHO", "Ada")];
            assert!(script.env.iter().map(|(name, value)| (name.as_str(), value.as_str())).eq(env));
            assert_eq!(
                (script.secret_env, offer.timeout_s, offer.output_cap_bytes),
                (vec!["PASSWORD".to_owned()], 77, 1000)
            );
        }
        kinds.sort_unstable();
        assert_eq!(kinds, ["signed", "unsigned"]);
        owned.stop().await;
    });
}
