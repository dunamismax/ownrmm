//! Installing updates by name over real sockets (`P3.2b5`; `docs/spec/multi-tenancy.md`, `MT-195` to `MT-198`;
//! `docs/spec/protocol.md`, `PR-230` to `PR-232`; `docs/spec/patching.md`, `WU-92`, `WU-145`).

use ownrmm_db::Role;
use ownrmm_proto::api::{
    CancelJobResponse, DeviceUpdatesResponse, InstallUpdatesResponse, JobInfo, JobKind, JobState, JobSummary, Page,
};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, PolicyAck, PolicySet, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::{INSTALL_FEATURE, InstallAnswer, InstallEnd, InstallOffer};
use ownrmm_proto::job::{
    AckReason, AgentJobState, JobAck, JobOffer, JobResult, JobStatus, START_GRANT_FEATURE, StartNonce, StartRequest,
};
use ownrmm_proto::patch::{
    Classification, OfferedUpdate, OutcomeState, PatchOutcome, PatchReport, SourceKind, UpdateIdentity,
};
use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;
use ownrmm_proto::sign::SigningKey;
use serde_json::{Value as Json, json};

use super::authority::until;
use super::channel::{TestWsClient, sample_hello};
use super::client::Reply;
use super::update_decisions::{Office, at_device, code, decision, detail, hold, offered, update_id};
use super::update_policies::{BOTH, mode};
use super::*;

const DAY: u64 = 86_400_000;
const FEATURES: [&str; 2] = [START_GRANT_FEATURE, INSTALL_FEATURE];

/// The agent of one PC, as a test plays it.
pub(super) struct Pc {
    ws: TestWsClient,
    seq: u64,
    /// The policies that came and were not looked at.
    policies: Vec<PolicySet>,
}

impl Pc {
    pub(super) async fn connect(office: &Office, device: &Id, key: &SigningKey, features: &[&str]) -> Self {
        let world = &office.desk.world;
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(device, key, world.now_ms()).await;
        let mut hello = sample_hello(features);
        hello.policy_schemas = BOTH.iter().map(|family| ((*family).to_owned(), 1)).collect();
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        until("the hello", || world.state().0.channels.connection_info(device).is_some_and(|c| c.hello_received)).await;
        Self { ws, seq: 1, policies: Vec::new() }
    }

    pub(super) async fn send(&mut self, frame: AgentFrame) -> u64 {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, None, frame).await;
        self.seq
    }

    /// The next frame that is no policy.
    pub(super) async fn next(&mut self) -> Framed<ServerFrame> {
        loop {
            let framed = self.ws.recv_server_frame().await;
            match framed.frame {
                ServerFrame::PolicySet(set) => self.policies.push(set),
                _ => return framed,
            }
        }
    }

    pub(super) async fn next_policy(&mut self) -> PolicySet {
        if !self.policies.is_empty() {
            return self.policies.remove(0);
        }
        match self.ws.recv_server_frame().await.frame {
            ServerFrame::PolicySet(set) => set,
            other => panic!("no policy but {other:?}"),
        }
    }

    /// Says that it holds a policy. The server has read it when this returns.
    pub(super) async fn confirm(&mut self, set: &PolicySet) {
        let ack = PolicyAck { sha256: set.sha256, accepted: true, reason: None };
        self.send(AgentFrame::PolicyAck(ack)).await;
        self.settle().await;
    }

    /// Waits until the server has read everything: the next thing that comes is its answer to a frame that this PC may not
    /// send.
    pub(super) async fn settle(&mut self) {
        let sent = self.send(AgentFrame::PatchReport(Box::new(super::patch_reports::report(1, 1, 1_000)))).await;
        let answer = self.next().await;
        let refused = matches!(&answer.frame, ServerFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED);
        assert!(refused && answer.re == Some(sent), "{:?}", answer.frame);
    }

    async fn offer(&mut self) -> InstallOffer {
        match self.next().await.frame {
            ServerFrame::JobOffer(JobOffer::Install(offer)) => *offer,
            other => panic!("no request to install but {other:?}"),
        }
    }

    pub(super) async fn accept(&mut self, job: &Id) {
        self.send(AgentFrame::JobAck(JobAck::Accepted { job_id: job.clone() })).await;
    }

    pub(super) async fn asks_to_start(&mut self, job: &Id, nonce: u8) -> ServerFrame {
        let nonce = StartNonce(ownrmm_proto::encoding::FixedBytes([nonce; 32]));
        let sent = self.send(AgentFrame::JobStartRequest(StartRequest { job_id: job.clone(), nonce })).await;
        let answer = self.next().await;
        assert_eq!(answer.re, Some(sent));
        answer.frame
    }

    async fn ends(&mut self, job: &Id, state: AgentJobState, updates: Option<Vec<InstallAnswer>>) {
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
            updates,
            restart: None,
        };
        self.send(AgentFrame::JobResult(result)).await;
        assert!(matches!(self.next().await.frame, ServerFrame::JobResultAck(_)));
    }
}

pub(super) fn is_not_ready(frame: &ServerFrame) -> bool {
    matches!(frame, ServerFrame::Error(error) if error.code == "not_ready" && error.code != ErrorFrame::NOT_ALLOWED)
}

pub(super) fn name(byte: u8, revision: u32) -> Json {
    json!({ "update_id": update_id(byte), "revision": revision })
}

pub(super) fn asks(byte: u8, updates: &[Json]) -> Json {
    json!({ "request_id": Id::from_bytes([byte; 16]), "updates": updates })
}

pub(super) fn kb_offer(byte: u8, office: &Office) -> OfferedUpdate {
    offered(byte, 1, 5_000_000 + u32::from(byte), office.desk.world.now_ms() - DAY)
}

impl Office {
    pub(super) async fn patched() -> Option<Self> {
        let office = Self::open(roomy_bounds()).await?;
        let policy = office.desk.policy(WINDOWS_UPDATE_FAMILY, "Patching", mode("enforce")).await;
        office.desk.assign(&policy, json!({ "level": "tenant" })).await;
        Some(office)
    }

    /// A connected PC in order: it has its policy and was offered the updates 1 to 3.
    async fn pc(&mut self) -> (Id, SigningKey, Pc) {
        let (device, key) = self.device().await;
        let mut pc = Pc::connect(self, &device, &key, &FEATURES).await;
        let policy = pc.next_policy().await;
        pc.confirm(&policy).await;
        let updates = (1..=3).map(|n| kb_offer(n, self)).collect();
        self.report(&device, updates, SourceKind::WindowsUpdate).await;
        (device, key, pc)
    }

    async fn install(&self, cookie: &str, device: &Id, body: &Json) -> Reply {
        self.post(&format!("devices/{device}/updates/install"), cookie, body).await
    }

    pub(super) async fn installs(&self, device: &Id, body: &Json) -> JobSummary {
        let reply = self.install(&self.desk.cookie, device, body).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        serde_json::from_slice::<InstallUpdatesResponse>(&reply.body).expect("a job").job
    }

    pub(super) async fn job(&self, id: &Id) -> JobInfo {
        self.get(&format!("jobs/{id}")).await
    }

    pub(super) async fn updates_of(&self, device: &Id) -> DeviceUpdatesResponse {
        self.get(&format!("devices/{device}/updates")).await
    }
}

#[test]
fn mt_197_a_request_goes_from_the_operator_to_the_pc_and_back() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.pc().await;
        let seen = office.updates_of(&device).await;
        assert!(seen.can_install);
        let snapshot = seen.snapshot.expect("a snapshot");
        assert!(snapshot.updates.iter().all(|update| update.install_refusal.is_none()));

        let before = office.audit().await.len();
        let job = office.installs(&device, &asks(1, &[name(3, 1), name(1, 1)])).await;
        assert_eq!(
            (job.kind, job.state, job.device_id.clone()),
            (JobKind::InstallUpdates, JobState::Queued, device.clone())
        );
        assert_eq!((job.interpreter, job.body_sha256, job.timeout_s, job.output_cap_bytes), (None, None, None, 0));
        assert_eq!(job.expires_ms - job.created_ms, 14_400_000);
        let named = job.updates.expect("names");
        assert_eq!(named.iter().map(|one| one.update_id.clone()).collect::<Vec<_>>(), [update_id(1), update_id(3)]);
        assert!(named.iter().all(|one| one.outcome_id.is_none() && one.reason.is_none()));
        let entries = office.audit().await;
        assert_eq!(super::world::actions(&entries[before..]), ["job.create"]);
        let written = detail(&entries[before]);
        assert_eq!(written["kind"], json!("install_updates"));
        assert_eq!(written["updates"], json!([name(1, 1), name(3, 1)]));

        let offer = pc.offer().await;
        let names =
            vec![1, 3].into_iter().map(|n| UpdateIdentity::new(update_id(n), 1).expect("a name")).collect::<Vec<_>>();
        assert_eq!((offer.job_id.clone(), offer.updates.clone()), (job.id.clone(), names.clone()));
        assert_eq!((offer.created_ms, offer.expires_ms), (job.created_ms, job.expires_ms));
        pc.accept(&job.id).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        let status = JobStatus { job_id: job.id.clone(), state: AgentJobState::Running, started_ms: 1_800_000_000_000 };
        pc.send(AgentFrame::JobStatus(status)).await;
        pc.settle().await;
        assert_eq!(office.job(&job.id).await.summary.state, JobState::Running);

        let answers = vec![
            InstallAnswer { update: names[0].clone(), end: InstallEnd::Began(Id::from_bytes([9; 16])) },
            InstallAnswer {
                update: names[1].clone(),
                end: InstallEnd::NotTried { reason: "out_of_time".to_owned(), blocked: Some("busy".to_owned()) },
            },
        ];
        pc.ends(&job.id, AgentJobState::Finished, Some(answers)).await;
        let done = office.job(&job.id).await.summary;
        assert_eq!((done.state, done.exit_code, done.output_mismatch), (JobState::Finished, None, false));
        let told = done.updates.expect("answers");
        assert_eq!((told[0].outcome_id.clone(), told[0].reason.clone()), (Some(Id::from_bytes([9; 16])), None));
        assert_eq!((told[1].reason.as_deref(), told[1].blocked.as_deref()), (Some("out_of_time"), Some("busy")));
        assert_eq!(told[0].outcome, None, "no report has named it");
        let entries = office.audit().await;
        let written = detail(entries.last().expect("an entry"));
        assert_eq!((&written["kind"], &written["state"]), (&json!("install_updates"), &json!("finished")));
        assert_eq!(written["updates"][1]["reason"], json!("out_of_time"));
        assert!(written.get("body_sha256").is_none() && written.get("env").is_none());
        // It is in the lists beside the scripts.
        let page: Page<JobSummary> = office.get(&format!("jobs?device_id={device}")).await;
        assert_eq!((page.items.len(), page.items[0].kind), (1, JobKind::InstallUpdates));
        office.close().await;
    });
}

#[test]
fn wu_145_nothing_starts_before_the_pc_has_confirmed_the_policy_in_force() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, key, mut pc) = office.pc().await;
        let job = office.installs(&device, &asks(1, &[name(1, 1)])).await;
        assert_eq!(pc.offer().await.job_id, job.id);
        pc.accept(&job.id).await;
        // Somebody holds it while the PC is about to ask.
        office.decide(&hold(&format!("update:{}", update_id(1)), at_device(&device))).await;
        assert!(is_not_ready(&pc.asks_to_start(&job.id, 7).await));
        assert_eq!(office.job(&job.id).await.summary.state, JobState::Acknowledged, "nothing was granted");
        let held = pc.next_policy().await;
        assert!(String::from_utf8_lossy(&held.document.0).contains(update_id(1).as_str()));
        pc.confirm(&held).await;
        // The PC has the hold now, and judges by it. The grant only says that it may take the request up.
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));

        // Nobody has seen it start, the connection is lost, and there is another policy: the same grant is not repeated.
        office.decide(&hold(&format!("update:{}", update_id(2)), at_device(&device))).await;
        assert!(is_not_ready(&pc.asks_to_start(&job.id, 7).await));
        drop(pc);
        let mut pc = Pc::connect(&office, &device, &key, &FEATURES).await;
        // The reminder can come before the policy, and the agent asks at once.
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
        assert!(is_not_ready(&pc.asks_to_start(&job.id, 7).await));
        let newest = pc.next_policy().await;
        pc.confirm(&newest).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        // Another process of the agent has another nonce, and never starts it (`PR-154`).
        assert!(matches!(pc.asks_to_start(&job.id, 8).await, ServerFrame::JobStartRefusal(_)));
        office.close().await;
    });
}

#[test]
fn wu_141_an_operator_hears_at_once_what_the_pc_would_refuse() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, _pc) = office.pc().await;
        let kind = |byte: u8, classification| OfferedUpdate { classification, ..kb_offer(byte, &office) };
        let updates = vec![
            kb_offer(1, &office),
            kb_offer(2, &office),
            kb_offer(3, &office),
            kind(4, Classification::Upgrades),
            kind(5, Classification::Unknown),
            OfferedUpdate { beta: true, ..kb_offer(6, &office) },
        ];
        office.report(&device, updates, SourceKind::WindowsUpdate).await;
        let key = |byte: u8| format!("update:{}", update_id(byte));
        office.decide(&hold(&key(2), at_device(&device))).await;
        office.decide(&decision("decline", &key(3), at_device(&device))).await;
        let refused = (409, "install_refused".to_owned());
        for byte in 2..=7 {
            let reply = office.install(&office.desk.cookie, &device, &asks(byte, &[name(1, 1), name(byte, 1)])).await;
            assert_eq!(code(&reply), refused, "{byte}");
        }
        assert_eq!(code(&office.install(&office.desk.cookie, &device, &asks(8, &[name(1, 2)])).await), refused);
        // The view says which and why, by the policy in force and not by the one that the PC judged by.
        let seen = office.updates_of(&device).await.snapshot.expect("a snapshot").updates;
        let reasons: Vec<_> = seen.iter().map(|update| update.install_refusal.as_deref()).collect();
        let excluded = Some("excluded");
        assert_eq!(reasons, [None, Some("held"), Some("declined"), excluded, excluded, excluded]);
        let page: Page<JobSummary> = office.get("jobs").await;
        assert!(page.items.is_empty(), "nothing was made");

        // A policy that observes, and none at all.
        let observes = office.desk.policy(WINDOWS_UPDATE_FAMILY, "Watching", mode("observe")).await;
        office.desk.assign(&observes, at_device(&device)).await;
        assert_eq!(code(&office.install(&office.desk.cookie, &device, &asks(9, &[name(1, 1)])).await), refused);
        let seen = office.updates_of(&device).await.snapshot.expect("a snapshot").updates;
        assert!(seen.iter().all(|update| update.install_refusal.as_deref() == Some("observe")));
        office.close().await;
    });
}

#[test]
fn mt_197_a_request_that_is_none_and_a_pc_that_cannot() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, _pc) = office.pc().await;
        let cookie = office.desk.cookie.clone();
        let many: Vec<_> = (0..65).map(|revision| name(1, revision)).collect();
        let good = asks(1, &[name(1, 1)]);
        let with = |member: &str, value: Json| {
            let mut body = good.clone();
            body[member] = value;
            body
        };
        for bad in [
            asks(1, &[]),
            asks(1, &many),
            asks(1, &[name(1, 1), name(1, 1)]),
            asks(1, &[name(1, 2_147_483_648)]),
            asks(1, &[json!({ "update_id": "KB5001", "revision": 1 })]),
            with("expires_in_s", json!(299)),
            with("expires_in_s", json!(86_401)),
            with("policy", json!("enforce")),
            json!({ "updates": [name(1, 1)] }),
        ] {
            assert_eq!(office.install(&cookie, &device, &bad).await.status, 400, "{bad}");
        }
        let longest = office.installs(&device, &with("expires_in_s", json!(86_400))).await;
        assert_eq!(longest.expires_ms - longest.created_ms, DAY);

        // An agent that does not announce it, as every one that ships. One that never connected has announced nothing.
        let unsupported = (409, "install_unsupported".to_owned());
        let (old, old_key) = office.device().await;
        office.report(&old, vec![kb_offer(1, &office)], SourceKind::WindowsUpdate).await;
        assert_eq!(code(&office.install(&cookie, &old, &asks(4, &[name(1, 1)])).await), unsupported);
        let _pc = Pc::connect(&office, &old, &old_key, &[START_GRANT_FEATURE]).await;
        until_stored(&office, &old).await;
        assert_eq!(code(&office.install(&cookie, &old, &asks(2, &[name(1, 1)])).await), unsupported);
        assert!(!office.updates_of(&old).await.can_install);

        // Another tenant's device, one that is not there, and one that was revoked (`TM-24`).
        let elsewhere = office.desk.world.tenant(&office.desk.admin_cookie, "Elsewhere").await;
        let path = format!("/api/v1/tenants/{elsewhere}/devices/{device}/updates/install");
        let body = good.to_string();
        let foreign = office.desk.world.call("POST", &path, Some(&office.desk.admin_cookie), Some(&body));
        assert_eq!(foreign.await.status, 404);
        assert_eq!(office.install(&cookie, &Id::from_bytes([0xee; 16]), &good).await.status, 404);
        let reply = office.post(&format!("devices/{old}/revoke"), &cookie, &json!({})).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_eq!(code(&office.install(&cookie, &old, &asks(3, &[name(1, 1)])).await), (409, "conflict".to_owned()));
        // One whose agent was removed.
        office.desk.world.database.mark_agent_removed(&device).await;
        let reply = office.install(&cookie, &device, &asks(5, &[name(1, 1)])).await;
        assert_eq!(code(&reply), (409, "device_agent_removed".to_owned()));
        office.close().await;
    });
}

/// Until the server has stored what the last `hello` of a device said.
pub(super) async fn until_stored(office: &Office, device: &Id) {
    for _ in 0..200 {
        let mut tx = office.desk.scope().await.begin_read(&office.desk.world.db).await.expect("a read");
        if tx.agent_of(device).await.expect("read").is_some_and(|(_, speaks)| speaks.is_some()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the hello was never stored");
}

#[test]
fn pr_158_the_same_request_makes_one_job_in_whatever_order_it_names_the_updates() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, _pc) = office.pc().await;
        let first = office.installs(&device, &asks(1, &[name(1, 1), name(2, 1)])).await;
        let before = office.audit().await.len();
        // Also when the PC would refuse it by now.
        office.decide(&hold(&format!("update:{}", update_id(1)), at_device(&device))).await;
        let again = office.installs(&device, &asks(1, &[name(2, 1), name(1, 1)])).await;
        assert_eq!(again.id, first.id);
        let entries = office.audit().await;
        assert_eq!(super::world::actions(&entries[before..]), ["update_decision.set"], "a repeat writes nothing");
        let mut later = asks(1, &[name(1, 1), name(2, 1)]);
        later["expires_in_s"] = json!(600);
        for other in [asks(1, &[name(1, 1)]), later] {
            let reply = office.install(&office.desk.cookie, &device, &other).await;
            assert_eq!(code(&reply), (409, "conflict".to_owned()), "{other}");
        }
        office.close().await;
    });
}

#[test]
fn mt_196_signed_script_mode_does_not_stop_it_and_a_connection_without_the_feature_does() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, key, mut pc) = office.pc().await;
        office.desk.world.database.sign_scripts_only(&office.desk.tenant).await;
        let job = office.installs(&device, &asks(1, &[name(1, 1)])).await;
        assert_eq!(pc.offer().await.job_id, job.id);
        // Its acknowledgement is lost, and the PC comes back with an agent that has no such feature.
        drop(pc);
        let mut old = Pc::connect(&office, &device, &key, &[START_GRANT_FEATURE]).await;
        let ServerFrame::JobOffer(JobOffer::Reminder(asked)) = old.next().await.frame else { panic!("a reminder") };
        assert_eq!(asked.job_id, job.id);
        let unknown = JobAck::Refused { job_id: job.id.clone(), reason: AckReason::Unknown };
        old.send(AgentFrame::JobAck(unknown)).await;
        old.settle().await;
        assert_eq!(office.job(&job.id).await.summary.state, JobState::Lost);
        drop(old);

        // One that is queued stays so for such an agent, and goes out in full to one that has it.
        let mut pc = Pc::connect(&office, &device, &key, &FEATURES).await;
        pc.settle().await;
        drop(pc);
        until("the PC to be gone", || office.desk.world.state().0.channels.connection_info(&device).is_none()).await;
        let job = office.installs(&device, &asks(2, &[name(1, 1)])).await;
        let mut old = Pc::connect(&office, &device, &key, &[START_GRANT_FEATURE]).await;
        old.settle().await;
        old.settle().await;
        assert_eq!(office.job(&job.id).await.summary.state, JobState::Queued);
        drop(old);
        let mut pc = Pc::connect(&office, &device, &key, &FEATURES).await;
        assert_eq!(pc.offer().await.job_id, job.id);
        office.close().await;
    });
}

#[test]
fn pr_232_answers_for_other_names_are_not_stored_and_the_log_says_so() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.pc().await;
        let answer = |byte: u8| InstallAnswer {
            update: UpdateIdentity::new(update_id(byte), 1).expect("a name"),
            end: InstallEnd::Began(Id::from_bytes([byte; 16])),
        };
        let wrong = [vec![answer(1)], vec![answer(1), answer(3)], vec![answer(1), answer(2), answer(3)]];
        for (n, answers) in (1_u8..).zip(wrong) {
            let job = office.installs(&device, &asks(n, &[name(1, 1), name(2, 1)])).await;
            assert_eq!(pc.offer().await.job_id, job.id);
            pc.accept(&job.id).await;
            assert!(matches!(pc.asks_to_start(&job.id, n).await, ServerFrame::JobStartGrant(_)));
            pc.ends(&job.id, AgentJobState::Finished, Some(answers)).await;
            let done = office.job(&job.id).await.summary;
            assert_eq!(done.state, JobState::Finished);
            assert!(done.updates.expect("names").iter().all(|one| one.outcome_id.is_none() && one.reason.is_none()));
            let written = detail(office.audit().await.last().expect("an entry"));
            assert_eq!(written["updates_mismatch"], json!(true));
        }
        office.close().await;
    });
}

#[test]
fn mt_198_a_technician_may_ask_for_one_and_take_it_back_and_an_auditor_may_not() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.pc().await;
        let world = &office.desk.world;
        let (tech, auditor) =
            (world.operator("installs-tech", false).await, world.operator("installs-auditor", false).await);
        world.give(&office.desk.tenant, &office.desk.admin, &tech, Role::Technician).await;
        world.give(&office.desk.tenant, &office.desk.admin, &auditor, Role::Auditor).await;
        let (tech, auditor) = (world.session(&tech).await, world.session(&auditor).await);
        let body = asks(1, &[name(1, 1), name(2, 1)]);
        assert_eq!(office.install(&auditor, &device, &body).await.status, 403);
        let reply = office.install(&tech, &device, &body).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let job = serde_json::from_slice::<InstallUpdatesResponse>(&reply.body).expect("a job").job;
        assert_eq!(pc.offer().await.job_id, job.id);
        pc.accept(&job.id).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        let reply = office.post(&format!("jobs/{}/cancel", job.id), &tech, &json!({})).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let cancelled: CancelJobResponse = serde_json::from_slice(&reply.body).expect("the job");
        assert!(cancelled.cancel_owed && cancelled.job.summary.cancelled_ms.is_some());
        assert!(matches!(pc.next().await.frame, ServerFrame::JobCancel(cancel) if cancel.job_id == job.id));
        office.close().await;
    });
}

/// `MT-198`: `finished` says nothing of the updates. The page of the job says how each stands by the device's reports.
#[test]
fn mt_198_the_view_of_a_job_says_how_each_install_stands() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::patched().await else { return };
        let (device, _, mut pc) = office.pc().await;
        let job = office.installs(&device, &asks(1, &[name(1, 1), name(2, 1), name(3, 1)])).await;
        assert_eq!(pc.offer().await.job_id, job.id);
        pc.accept(&job.id).await;
        assert!(matches!(pc.asks_to_start(&job.id, 7).await, ServerFrame::JobStartGrant(_)));
        let began = |byte: u8, outcome: u8| InstallAnswer {
            update: UpdateIdentity::new(update_id(byte), 1).expect("a name"),
            end: InstallEnd::Began(Id::from_bytes([outcome; 16])),
        };
        // The third names the outcome of another update, which says nothing of this one.
        let answers = vec![began(1, 0x41), began(2, 0x42), began(3, 0x44)];
        pc.ends(&job.id, AgentJobState::Finished, Some(answers)).await;
        assert!(office.job(&job.id).await.summary.updates.expect("names").iter().all(|one| one.outcome.is_none()));

        let now = office.desk.world.now_ms();
        let outcome = |byte: u8, update: u8, state, hresult| PatchOutcome {
            identity: UpdateIdentity::new(update_id(update), 1).expect("a name"),
            state,
            hresult,
            ..super::patch_reports::outcome(byte, now)
        };
        let told = PatchReport {
            outcomes: vec![
                outcome(0x41, 1, OutcomeState::RestartPending, None),
                outcome(0x42, 2, OutcomeState::Failed, Some(0x8024_0022)),
                outcome(0x44, 4, OutcomeState::Verified, None),
            ],
            ..super::patch_reports::report(9, now + 1, now)
        };
        office.store(&office.desk.scope().await, &device, &told).await;
        let shown = office.job(&job.id).await.summary.updates.expect("names");
        let stand = |n: usize| shown[n].outcome.as_ref().map(|outcome| (outcome.state, outcome.hresult));
        assert_eq!(stand(0), Some((OutcomeState::RestartPending, None)));
        assert_eq!(stand(1), Some((OutcomeState::Failed, Some(0x8024_0022))));
        assert_eq!((stand(2), shown[2].outcome_id.clone()), (None, Some(Id::from_bytes([0x44; 16]))));
        let page: Page<JobSummary> = office.get("jobs").await;
        assert!(page.items[0].updates.as_ref().expect("names").iter().all(|one| one.outcome.is_none()));
        office.close().await;
    });
}
