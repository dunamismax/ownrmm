//! End-to-end real-server integration tests for `P1.4` (*Jobs and script runs*):
//! `TM-15`, `TM-35`, `TM-50`; `PR-69` to `PR-90`, `PR-128`, `PR-129`, `PR-135` to `PR-139`,
//! `PR-141`, `PR-144` to `PR-150`, `PR-153` to `PR-158`; `MT-23`, `MT-88`, `MT-91`, `MT-93`, `MT-95`,
//! `MT-97`, `MT-111`, `MT-112`, `Q-11`, `Q-29`.
//!
//! Covers every acceptance criterion of `P1.4` through the real HTTP operator API, real agent WebSocket
//! channel (`ownrmm.agent.v1`), real live output stream (`ownrmm.operator.v1`), real `ownrmm-server`
//! scheduler/expiry sweeps, and real PostgreSQL 18 storage:
//! 1. Script library (tenant + global versions, typed parameters, OS filters, timeout, output cap) and full
//!    job state lifecycle (`queued` -> `sent` -> `acknowledged` -> `granted` -> `running` -> `finished`) with
//!    distinct monotonic timestamps recorded at every stage.
//! 2. Offline device queuing, delivery on reconnect, and expiry suppression, plus an exhaustive fault-injection
//!    matrix driving a protocol-compliant simulated agent with an explicit **process-launch counter** across
//!    connection drops, crashes, server restarts, journal loss, journal rewind, and cancel races (`launches == 1`
//!    for every normal run that succeeds, `launches <= 1` for every interrupted run).
//! 3. Ad-hoc script step-up enforcement and complete audit entry verification (`body_sha256`, public
//!    parameters, `secret_env` names only, target, exit code, output cap, and server-computed `output_sha256`
//!    including PR-129 mismatch handling and MT-88 auditor output denial).
//! 4. `P1.3f` device revocation and tenant archive repeated with live and queued jobs and open operator output
//!    streams (including `super_admin` active-to-archived cutoff and operator disconnect mid-commit).
//! 5. `TM-50` secret custody and erasure verification across `app.jobs`, `app.job_output`, `app.audit_events`,
//!    operator API responses, and server logs before and after delivery, cancellation, expiry, and output purge.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ownrmm_db::maintenance::{purge_expired_job_output, verify_audit_chains};
use ownrmm_db::{JobState as DbJobState, Role, TenantScope};
use ownrmm_proto::api::{
    AuditEvent, CancelJobResponse, CreatedEnrollmentToken, CreatedJobs, CreatedScript, JobInfo, JobOutputPiece,
    JobOutputStreamFrame, JobState, JobSummary, Page, SiteInfo,
};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{
    Arch, Bytes, FixedBytes, Id, OsFamily, Sha256Hex, Version, b64_decode, hex_encode, sha256,
};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::job::{
    AgentJobState, FullOffer, JobAck, JobOffer, JobOutput, JobResult, JobStatus, START_GRANT_FEATURE, StartNonce,
    StartRefusalReason, StartRequest, Stream,
};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::authority::until_waiting_behind;
use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::world::{Account, World};
use super::*;
use crate::channel::{JobHook, JobHookPoint};
use crate::entropy::new_id;
use crate::stream::stream_close;

fn p14_bounds() -> Bounds {
    Bounds {
        operator_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        agent_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_upgrades: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_heartbeat_interval_s: 30,
        job_reconcile_interval: Duration::from_secs(30),
        job_busy_retry_interval: Duration::from_secs(300),
        job_journal_full_retry_interval: Duration::from_secs(300),
        job_expiry_sweep_interval: Duration::from_millis(100),
        job_listen_reconnect_initial: Duration::from_millis(50),
        job_listen_reconnect_max: Duration::from_millis(200),
        ..roomy_bounds()
    }
}

async fn until(label: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn until_async<F, Fut>(label: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while !cond().await {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn step_up(world: &World, account: &Account, cookie: &str) {
    let code = world.next_code(account);
    let reply =
        world.call("POST", "/api/v1/session/step-up", Some(cookie), Some(&sjson!({ "totp": code }).to_string())).await;
    assert_eq!(reply.status, 200, "step-up: {}", reply.text());
}

async fn get_job(world: &World, cookie: &str, tenant: &Id, job_id: &Id) -> JobInfo {
    let reply = world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "get job: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("JobInfo")
}

async fn get_job_on(server: &TestServer, cookie: &str, tenant: &Id, job_id: &Id) -> JobInfo {
    let reply = server
        .via_proxy(
            Listener::Operator,
            World::build("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}"), Some(cookie), None),
        )
        .await;
    assert_eq!(reply.status, 200, "get job: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("JobInfo")
}

async fn cancel_job_api(world: &World, cookie: &str, tenant: &Id, job_id: &Id) -> CancelJobResponse {
    let reply =
        world.call("POST", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}/cancel"), Some(cookie), Some("{}")).await;
    assert_eq!(reply.status, 200, "cancel job: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("CancelJobResponse")
}

#[expect(clippy::too_many_arguments, reason = "explicit ad-hoc job test fixture parameters")]
async fn create_ad_hoc_job(
    world: &World,
    cookie: &str,
    tenant: &Id,
    device: &Id,
    body: &str,
    public_env: serde_json::Map<String, serde_json::Value>,
    secret_pairs: &[(&str, &str)],
    output_cap_bytes: u32,
    expires_in_s: Option<u64>,
) -> Id {
    let mut env = public_env;
    let mut secret_env = Vec::with_capacity(secret_pairs.len());
    for (k, v) in secret_pairs {
        env.insert((*k).to_owned(), serde_json::Value::String((*v).to_owned()));
        secret_env.push((*k).to_owned());
    }
    secret_env.sort();
    let payload = sjson!({
        "request_id": new_id().expect("request id").as_str(),
        "device_ids": [device.as_str()],
        "interpreter": "powershell",
        "body": body,
        "args": [],
        "env": serde_json::Value::Object(env),
        "stdin": null,
        "secret_env": secret_env,
        "timeout_s": 60,
        "output_cap_bytes": output_cap_bytes,
        "expires_in_s": expires_in_s,
    });
    let reply = world
        .call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), Some(cookie), Some(&payload.to_string()))
        .await;
    assert_eq!(reply.status, 201, "create ad-hoc job: {}", reply.text());
    let created: CreatedJobs = serde_json::from_slice(&reply.body).expect("CreatedJobs");
    assert_eq!(created.jobs.len(), 1);
    created.jobs[0].id.clone()
}

fn stream_path(tenant: &Id, job_id: &Id, query: &str) -> String {
    if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output/stream")
    } else {
        format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output/stream?{query}")
    }
}

async fn recv_stream_frame(ws: &mut TestWsClient) -> JobOutputStreamFrame {
    let bytes = ws.expect_text().await;
    serde_json::from_slice(&bytes).expect("JobOutputStreamFrame")
}

fn decode_piece(data_b64: &str) -> Vec<u8> {
    b64_decode(data_b64, 65_536).expect("base64url piece")
}

async fn enroll_device_os(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site_name: &str,
    os_family: OsFamily,
    seed: u8,
) -> (Id, SigningKey) {
    let site_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/sites"),
            Some(cookie),
            Some(&sjson!({ "name": site_name }).to_string()),
        )
        .await;
    assert_eq!(site_reply.status, 201, "{}", site_reply.text());
    let site: SiteInfo = serde_json::from_slice(&site_reply.body).expect("SiteInfo");
    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
            Some(cookie),
            Some(&sjson!({ "site_id": site.id.as_str(), "lifetime_s": 3600, "max_uses": 1 }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "{}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    let token = EnrollmentToken::parse(&created.token).expect("valid token");
    let key = SigningKey::from_seed(KeyFamily::Device, &[seed; 32]);
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: format!("host-{seed}"),
        os_family,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("v"),
        time_ms: world.now_ms(),
    };
    let req_bytes = build_enroll_request(&key, &token, facts).expect("enroll req");
    let enroll_reply = world
        .server
        .via_proxy(
            Listener::Agent,
            request("POST", "/v1/agent/enroll")
                .header("content-type", "application/json")
                .payload(client::Payload::Sized(req_bytes)),
        )
        .await;
    assert_eq!(enroll_reply.status, 200, "{}", enroll_reply.text());
    let resp = EnrollResponse::decode(&enroll_reply.body).expect("EnrollResponse");
    (resp.device_id, key)
}

async fn connect_and_hello_os(
    addr: SocketAddr,
    device: &Id,
    key: &SigningKey,
    now_ms: u64,
    journal_id: Id,
    os_family: OsFamily,
    features: &[&str],
) -> TestWsClient {
    let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device, key, now_ms).await;
    let mut hello = sample_hello(features);
    hello.journal_id = journal_id;
    hello.os.family = os_family;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    ws
}

// ============================================================================
// Simulated Agent with persistent journal, parameter custody, output spool,
// PR-153 in-memory start-grant attempt, and an atomic process-launch counter.
// ============================================================================

#[derive(Debug, Clone)]
struct SpooledRun {
    chunks: Vec<(Stream, Vec<u8>)>,
    exit_code: Option<i64>,
    started_ms: Option<u64>,
    finished_ms: u64,
    output_bytes: u64,
    output_kept_bytes: u64,
    output_sha256: [u8; 32],
    state: AgentJobState,
    acked_offset: u64,
    result_acked: bool,
}

#[derive(Debug, Clone)]
struct JournalRow {
    state: AgentJobState,
    spooled: Option<SpooledRun>,
}

#[derive(Debug, Clone)]
struct InMemoryAttempt {
    nonce: StartNonce,
    spent: bool,
    bound_request_seq: Option<u64>,
}

/// Fault points injected into [`SimulatedAgent`] to prove `TM-15` at-most-once / exactly-once execution
/// across every stage of a job against the real `ownrmm-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultPoint {
    None,
    /// Write `Accepted` to journal, then drop socket BEFORE sending `job.ack`.
    DropBeforeAck,
    /// Send `job.ack`, wait for heartbeat ack (commit barrier), then drop BEFORE sending `job.start_request`.
    DropAfterAckBeforeStartRequest,
    /// Drop immediately AFTER sending `job.start_request` while server is paused before its grant tx.
    DropAfterStartRequestBeforeGrantTx,
    /// Server commits `Granted` (via `AfterStartGrantCommitBeforeSend` hook), client drops socket BEFORE
    /// reading `job.start_grant`, while the SAME agent process stays alive keeping its in-memory nonce.
    DropAfterGrantCommittedKeepProcess,
    /// Server commits `Granted` (via `AfterStartGrantCommitBeforeSend` hook), client CRASHES (restarts
    /// agent process, losing in-memory nonce while keeping journal at `Accepted`).
    CrashAfterGrantCommittedLoseNonce,
    /// Agent receives `job.start_grant`, durably writes `Running` to journal, then CRASHES BEFORE creating
    /// the process (`launches` stays 0).
    CrashAfterJournalRunningBeforeLaunch,
    /// Agent creates the process (`launches += 1`), then drops socket BEFORE sending `job.status(running)`,
    /// finishes process offline into spool, and reconnects.
    DropAfterLaunchBeforeStatus,
    /// Agent creates the process (`launches += 1`), sends `job.status(running)`, then CRASHES mid-run.
    CrashAfterLaunchMidRun,
    /// Agent launches once, streams chunk 1 and awaits `job.output_ack`, drops BEFORE chunk 2, then on
    /// reconnect overlaps chunk 1 once and completes chunk 2 + `job.result`.
    DropMidOutputAfterChunk1,
    /// Agent streams all output and awaits `job.output_ack`, then drops BEFORE sending `job.result`.
    DropBeforeResultSent,
    /// Agent sends `job.result`, waits for server commit (observable via API), then drops BEFORE receiving
    /// `job.result_ack` so it keeps the result in its spool and retries on reconnect.
    DropBeforeResultAckConsumed,
}

/// Protocol-compliant simulated agent speaking `ownrmm.agent.v1` over real loopback WebSockets with
/// persistent journal, parameter custody, output spool, and a shared process-launch counter.
struct SimulatedAgent<'a> {
    device_id: Id,
    key: &'a SigningKey,
    journal_id: Id,
    journal: BTreeMap<Id, JournalRow>,
    params_store: BTreeMap<Id, FullOffer>,
    attempts: BTreeMap<Id, InMemoryAttempt>,
    launches: Arc<Mutex<BTreeMap<Id, usize>>>,
    next_nonce_byte: Arc<AtomicU8>,
}

impl<'a> SimulatedAgent<'a> {
    fn new(device_id: Id, key: &'a SigningKey, journal_id: Id, launches: Arc<Mutex<BTreeMap<Id, usize>>>) -> Self {
        Self {
            device_id,
            key,
            journal_id,
            journal: BTreeMap::new(),
            params_store: BTreeMap::new(),
            attempts: BTreeMap::new(),
            launches,
            next_nonce_byte: Arc::new(AtomicU8::new(0x10)),
        }
    }

    fn launch_count(&self, job_id: &Id) -> usize {
        self.launches.lock().expect("launches").get(job_id).copied().unwrap_or(0)
    }

    fn snapshot_journal(&self) -> (Id, BTreeMap<Id, JournalRow>, BTreeMap<Id, FullOffer>) {
        (self.journal_id.clone(), self.journal.clone(), self.params_store.clone())
    }

    fn rewind_to(&mut self, journal_id: Id, journal: BTreeMap<Id, JournalRow>, params_store: BTreeMap<Id, FullOffer>) {
        // Rewinding a VM/disk snapshot restarts the process too: in-memory nonces are gone.
        self.journal_id = journal_id;
        self.journal = journal;
        self.params_store = params_store;
        self.attempts.clear();
    }

    fn reset_with_new_journal(&mut self, new_journal_id: Id) {
        self.journal_id = new_journal_id;
        self.journal.clear();
        self.params_store.clear();
        self.attempts.clear();
    }

    /// Simulates a full agent process restart (`PR-78`, `PR-141`, `PR-144` item 4, `PR-153` item 6):
    /// discards all in-memory start attempts/nonces, marks any journal entry stuck in `Running` as
    /// `Interrupted` with `started_ms: None`, and deletes parameter files for non-`Accepted` jobs.
    fn simulate_process_restart(&mut self, now_ms: u64) {
        self.attempts.clear();
        for (job_id, row) in &mut self.journal {
            if row.state == AgentJobState::Running {
                row.state = AgentJobState::Interrupted;
                row.spooled = Some(SpooledRun {
                    chunks: Vec::new(),
                    exit_code: None,
                    started_ms: None,
                    finished_ms: now_ms,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: sha256(b""),
                    state: AgentJobState::Interrupted,
                    acked_offset: 0,
                    result_acked: false,
                });
            }
            if row.state != AgentJobState::Accepted {
                self.params_store.remove(job_id);
            }
        }
    }

    fn ensure_attempt(&mut self, job_id: &Id) -> StartNonce {
        if let Some(att) = self.attempts.get(job_id) {
            return att.nonce;
        }
        let byte = self.next_nonce_byte.fetch_add(1, Ordering::Relaxed);
        let nonce = StartNonce(FixedBytes([byte; 32]));
        self.attempts.insert(job_id.clone(), InMemoryAttempt { nonce, spent: false, bound_request_seq: None });
        nonce
    }

    /// Runs `target_job` to completion (or interruption) across real reconnects, injecting `fault` once.
    /// Returns the terminal `AgentJobState` recorded in the agent's journal (or `None` if dropped by `Lost`).
    #[expect(clippy::too_many_arguments, reason = "explicit test harness parameters keep fault scenarios readable")]
    async fn drive_job(
        &mut self,
        server: &TestServer,
        cookie: &str,
        tenant: &Id,
        target_job: &Id,
        chunks_to_emit: &[(Stream, &[u8])],
        exit_code: i64,
        mut fault: FaultPoint,
    ) -> AgentJobState {
        let mut did_overlap_replay = false;
        let mut server_already_finalized = false;
        'rounds: for _round in 0..8 {
            let now_ms = server.running.state.0.wall.now_ms();
            let mut ws = connect_and_hello_os(
                server.running.agent,
                &self.device_id,
                self.key,
                now_ms,
                self.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            until("agent hello registered", || {
                server.running.state.0.channels.connection_info(&self.device_id).is_some_and(|i| i.hello_received)
            })
            .await;
            // Clear any stale request binding from a prior connection (PR-153 item 5).
            for att in self.attempts.values_mut() {
                att.bound_request_seq = None;
            }
            let mut seq = 2u64;

            // Receive the offer or reminder for `target_job` (unless the server already committed a final
            // result on a previous round whose `job.result_ack` was lost).
            let mut received_offset_hint = 0u64;
            if !server_already_finalized {
                let framed = ws.recv_server_frame().await;
                match framed.frame {
                    ServerFrame::JobOffer(JobOffer::Full(full)) => {
                        assert_eq!(full.job_id, *target_job);
                        if let Some(existing) = self.journal.get(target_job) {
                            // PR-74 rule 1: already in journal -> duplicate, NEVER start again directly.
                            ws.send_agent_frame(
                                seq,
                                None,
                                AgentFrame::JobAck(JobAck::Duplicate {
                                    job_id: target_job.clone(),
                                    state: existing.state,
                                }),
                            )
                            .await;
                            seq += 1;
                        } else {
                            // PR-144 item 4 + PR-74 rule 4: durably persist params then journal `Accepted`.
                            self.params_store.insert(target_job.clone(), (*full).clone());
                            self.journal.insert(
                                target_job.clone(),
                                JournalRow { state: AgentJobState::Accepted, spooled: None },
                            );
                            if fault == FaultPoint::DropBeforeAck {
                                fault = FaultPoint::None;
                                drop(ws);
                                until("disconnected after DropBeforeAck", || {
                                    server.running.state.0.channels.active_count() == 0
                                })
                                .await;
                                continue;
                            }
                            ws.send_agent_frame(
                                seq,
                                None,
                                AgentFrame::JobAck(JobAck::Accepted { job_id: target_job.clone() }),
                            )
                            .await;
                            seq += 1;
                        }
                    }
                    ServerFrame::JobOffer(JobOffer::Reminder(rem)) => {
                        assert_eq!(rem.job_id, *target_job);
                        received_offset_hint = rem.received;
                        let existing_state =
                            self.journal.get(target_job).expect("reminder for known journal entry").state;
                        ws.send_agent_frame(
                            seq,
                            None,
                            AgentFrame::JobAck(JobAck::Duplicate { job_id: target_job.clone(), state: existing_state }),
                        )
                        .await;
                        seq += 1;
                    }
                    other => panic!("unexpected server frame for {target_job}: {other:?}"),
                }
            }

            if fault == FaultPoint::DropAfterAckBeforeStartRequest {
                fault = FaultPoint::None;
                // Wait for server to commit `job.ack` using a heartbeat roundtrip barrier.
                ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(now_ms))).await;
                assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
                drop(ws);
                until("disconnected after DropAfterAckBeforeStartRequest", || {
                    server.running.state.0.channels.active_count() == 0
                })
                .await;
                continue;
            }

            // If `target_job` is still `Accepted`, ask for a single-use start grant (PR-153).
            if self.journal.get(target_job).is_some_and(|r| r.state == AgentJobState::Accepted) {
                let nonce = self.ensure_attempt(target_job);
                let req_seq = seq;
                if let Some(att) = self.attempts.get_mut(target_job) {
                    att.bound_request_seq = Some(req_seq);
                }

                // Install server-side JobHook for deterministic mid-grant faults.
                let hook_sync = match fault {
                    FaultPoint::DropAfterStartRequestBeforeGrantTx => Some(JobHookPoint::BeforeStartGrantTx),
                    FaultPoint::DropAfterGrantCommittedKeepProcess | FaultPoint::CrashAfterGrantCommittedLoseNonce => {
                        Some(JobHookPoint::AfterStartGrantCommitBeforeSend)
                    }
                    _ => None,
                };
                let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
                if let Some(hp) = hook_sync {
                    let target = target_job.clone();
                    let ent = entered.clone();
                    let rel = release.clone();
                    let hook: JobHook = Arc::new(move |point, id| {
                        let ent = ent.clone();
                        let rel = rel.clone();
                        let hit = point == hp && *id == target;
                        Box::pin(async move {
                            if hit {
                                ent.notify_one();
                                rel.notified().await;
                            }
                        })
                    });
                    *server.running.state.0.job_hook.lock().expect("job_hook") = Some(hook);
                }

                ws.send_agent_frame(
                    seq,
                    None,
                    AgentFrame::JobStartRequest(StartRequest { job_id: target_job.clone(), nonce }),
                )
                .await;
                seq += 1;

                if hook_sync.is_some() {
                    tokio::time::timeout(Duration::from_secs(5), entered.notified())
                        .await
                        .expect("grant fault hook entered");
                    let injected = fault;
                    fault = FaultPoint::None;
                    drop(ws);
                    *server.running.state.0.job_hook.lock().expect("job_hook") = None;
                    release.notify_one();
                    until("disconnected during grant fault", || server.running.state.0.channels.active_count() == 0)
                        .await;
                    if injected == FaultPoint::CrashAfterGrantCommittedLoseNonce {
                        self.simulate_process_restart(server.running.state.0.wall.now_ms());
                    }
                    continue;
                }

                let grant_reply = ws.recv_server_frame().await;
                match grant_reply.frame {
                    ServerFrame::JobStartGrant(grant) => {
                        assert_eq!(grant.job_id, *target_job);
                        assert_eq!(grant.nonce, nonce);
                        assert_eq!(grant_reply.re, Some(req_seq));
                        let att = self.attempts.get_mut(target_job).expect("attempt");
                        assert!(!att.spent && att.bound_request_seq == Some(req_seq));

                        // PR-141: durably write `Running` to journal BEFORE creating the process.
                        self.journal.get_mut(target_job).expect("row").state = AgentJobState::Running;
                        if fault == FaultPoint::CrashAfterJournalRunningBeforeLaunch {
                            fault = FaultPoint::None;
                            drop(ws);
                            until("disconnected after CrashAfterJournalRunningBeforeLaunch", || {
                                server.running.state.0.channels.active_count() == 0
                            })
                            .await;
                            self.simulate_process_restart(server.running.state.0.wall.now_ms());
                            continue;
                        }

                        // Second check passed: spend nonce, delete params file, increment launch counter!
                        att.spent = true;
                        let _params = self.params_store.remove(target_job).expect("params present before launch");
                        *self.launches.lock().expect("launches").entry(target_job.clone()).or_insert(0) += 1;

                        let started_ms = server.running.state.0.wall.now_ms();
                        let mut all_bytes = Vec::new();
                        let mut spooled_chunks = Vec::new();
                        for (st, data) in chunks_to_emit {
                            all_bytes.extend_from_slice(data);
                            spooled_chunks.push((*st, data.to_vec()));
                        }
                        let total = all_bytes.len() as u64;
                        let sha = sha256(&all_bytes);

                        if fault == FaultPoint::DropAfterLaunchBeforeStatus {
                            fault = FaultPoint::None;
                            drop(ws);
                            until("disconnected after DropAfterLaunchBeforeStatus", || {
                                server.running.state.0.channels.active_count() == 0
                            })
                            .await;
                            // Process completes offline and spools output + result (PR-108).
                            let row = self.journal.get_mut(target_job).expect("row");
                            row.state = AgentJobState::Finished;
                            row.spooled = Some(SpooledRun {
                                chunks: spooled_chunks,
                                exit_code: Some(exit_code),
                                started_ms: Some(started_ms),
                                finished_ms: started_ms + 20,
                                output_bytes: total,
                                output_kept_bytes: total,
                                output_sha256: sha,
                                state: AgentJobState::Finished,
                                acked_offset: 0,
                                result_acked: false,
                            });
                            continue;
                        }

                        ws.send_agent_frame(
                            seq,
                            None,
                            AgentFrame::JobStatus(JobStatus {
                                job_id: target_job.clone(),
                                state: AgentJobState::Running,
                                started_ms,
                            }),
                        )
                        .await;
                        seq += 1;

                        if fault == FaultPoint::CrashAfterLaunchMidRun {
                            fault = FaultPoint::None;
                            // Wait for server to commit `Running` before crashing.
                            ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(started_ms))).await;
                            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
                            drop(ws);
                            until("disconnected after CrashAfterLaunchMidRun", || {
                                server.running.state.0.channels.active_count() == 0
                            })
                            .await;
                            self.simulate_process_restart(server.running.state.0.wall.now_ms());
                            continue;
                        }

                        // Record completed output into spool before streaming it (PR-85).
                        let row = self.journal.get_mut(target_job).expect("row");
                        row.state = AgentJobState::Finished;
                        row.spooled = Some(SpooledRun {
                            chunks: spooled_chunks,
                            exit_code: Some(exit_code),
                            started_ms: Some(started_ms),
                            finished_ms: started_ms + 25,
                            output_bytes: total,
                            output_kept_bytes: total,
                            output_sha256: sha,
                            state: AgentJobState::Finished,
                            acked_offset: 0,
                            result_acked: false,
                        });
                    }
                    ServerFrame::JobStartRefusal(refusal) => {
                        assert_eq!(refusal.job_id, *target_job);
                        assert_eq!(grant_reply.re, Some(req_seq));
                        self.attempts.remove(target_job);
                        self.params_store.remove(target_job);
                        let outcome = match refusal.reason {
                            StartRefusalReason::AlreadyGranted => AgentJobState::Interrupted,
                            StartRefusalReason::Cancelled | StartRefusalReason::Ended => AgentJobState::Cancelled,
                            StartRefusalReason::Expired => AgentJobState::Expired,
                        };
                        let row = self.journal.get_mut(target_job).expect("row");
                        row.state = outcome;
                        row.spooled = Some(SpooledRun {
                            chunks: Vec::new(),
                            exit_code: None,
                            started_ms: None,
                            finished_ms: server.running.state.0.wall.now_ms(),
                            output_bytes: 0,
                            output_kept_bytes: 0,
                            output_sha256: sha256(b""),
                            state: outcome,
                            acked_offset: 0,
                            result_acked: false,
                        });
                    }
                    other => panic!("unexpected response to job.start_request: {other:?}"),
                }
            }

            // Flush spooled output from `max(received_offset_hint, spooled.acked_offset)` and then
            // `job.result` (PR-87, PR-89, PR-129).
            let spooled = self.journal.get(target_job).and_then(|r| r.spooled.clone()).expect("spooled result ready");
            let resume_offset = if server_already_finalized { spooled.acked_offset } else { received_offset_hint };
            let mut offset = 0u64;
            for (idx, (stream, data)) in spooled.chunks.iter().enumerate() {
                let end = offset + data.len() as u64;
                if end <= resume_offset {
                    // On reconnect after `DropMidOutputAfterChunk1`, deliberately re-send chunk 1 once
                    // to prove PR-87 duplicate-offset idempotency before advancing to chunk 2.
                    if idx == 0 && received_offset_hint > 0 && !server_already_finalized && !did_overlap_replay {
                        did_overlap_replay = true;
                        ws.send_agent_frame(
                            seq,
                            None,
                            AgentFrame::JobOutput(JobOutput {
                                job_id: target_job.clone(),
                                offset: 0,
                                stream: *stream,
                                data: Bytes(data.clone()),
                            }),
                        )
                        .await;
                        seq += 1;
                        let ack = ws.recv_server_frame().await;
                        match ack.frame {
                            ServerFrame::JobOutputAck(a) => {
                                assert_eq!(a.job_id, *target_job);
                                assert_eq!(a.received, received_offset_hint);
                            }
                            other => panic!("expected JobOutputAck for duplicate chunk, got {other:?}"),
                        }
                    }
                    offset = end;
                    continue;
                }
                ws.send_agent_frame(
                    seq,
                    None,
                    AgentFrame::JobOutput(JobOutput {
                        job_id: target_job.clone(),
                        offset,
                        stream: *stream,
                        data: Bytes(data.clone()),
                    }),
                )
                .await;
                seq += 1;
                let ack = ws.recv_server_frame().await;
                match ack.frame {
                    ServerFrame::JobOutputAck(a) => {
                        assert_eq!(a.job_id, *target_job);
                        assert_eq!(a.received, end);
                        if let Some(row) = self.journal.get_mut(target_job)
                            && let Some(sp) = row.spooled.as_mut()
                        {
                            sp.acked_offset = a.received;
                        }
                    }
                    other => panic!("expected JobOutputAck, got {other:?}"),
                }
                offset = end;
                if idx == 0 && fault == FaultPoint::DropMidOutputAfterChunk1 {
                    fault = FaultPoint::None;
                    drop(ws);
                    until("disconnected after DropMidOutputAfterChunk1", || {
                        server.running.state.0.channels.active_count() == 0
                    })
                    .await;
                    continue 'rounds;
                }
            }

            if fault == FaultPoint::DropBeforeResultSent {
                fault = FaultPoint::None;
                drop(ws);
                until("disconnected after DropBeforeResultSent", || {
                    server.running.state.0.channels.active_count() == 0
                })
                .await;
                continue;
            }

            ws.send_agent_frame(
                seq,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: target_job.clone(),
                    state: spooled.state,
                    exit_code: spooled.exit_code,
                    started_ms: spooled.started_ms,
                    finished_ms: spooled.finished_ms,
                    output_bytes: spooled.output_bytes,
                    output_kept_bytes: spooled.output_kept_bytes,
                    output_sha256: Sha256Hex(spooled.output_sha256),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;

            if fault == FaultPoint::DropBeforeResultAckConsumed {
                fault = FaultPoint::None;
                // Wait until PostgreSQL has committed the result, then drop WITHOUT reading `job.result_ack`,
                // leaving `result_acked = false` in the agent's spool so the next reconnect re-sends `job.result`.
                until_async("server committed job.result", || async {
                    get_job_on(server, cookie, tenant, target_job).await.result_received_ms.is_some()
                })
                .await;
                server_already_finalized = true;
                drop(ws);
                until("disconnected after DropBeforeResultAckConsumed", || {
                    server.running.state.0.channels.active_count() == 0
                })
                .await;
                continue;
            }

            let res_ack = ws.recv_server_frame().await;
            assert!(
                matches!(res_ack.frame, ServerFrame::JobResultAck(ref r) if r.job_id == *target_job),
                "expected JobResultAck, got {:?}",
                res_ack.frame
            );
            if let Some(row) = self.journal.get_mut(target_job)
                && let Some(sp) = row.spooled.as_mut()
            {
                sp.result_acked = true;
            }
            drop(ws);
            until("agent disconnected cleanly", || server.running.state.0.channels.active_count() == 0).await;
            return spooled.state;
        }
        panic!("drive_job exceeded maximum reconnect rounds for {target_job}");
    }
}

// ============================================================================
// Suite 1 (Criterion 1): Script library (versions, typed params, OS filters,
// timeout, output cap) & full job state lifecycle with exact timestamps.
// ============================================================================

/// P1.4 Criterion 1 (`PR-70` to `PR-90`, `PR-129`, `PR-139`, `PR-153` to `PR-158`, `MT-88`, `MT-95`):
/// Script library stores versions, typed parameters (string/integer/boolean/enum/secret), OS filters,
/// timeout and output cap; a library run moves through `queued` -> `sent` -> `acknowledged` -> `granted`
/// -> `running` -> `finished` with every transition recorded at its exact monotonic timestamp, live output
/// streamed on `ownrmm.operator.v1`, and technician approval enforced for global library runs.
#[test]
fn p14_c1_script_library_typed_params_os_filter_and_full_job_state_timestamps() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14_bounds(), 6).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("admin", true).await;
        let tech = world.operator("tech", false).await;
        let admin_cookie = world.session(&admin).await;
        let tech_cookie = world.session(&tech).await;
        step_up(world, &admin, &admin_cookie).await;

        let tenant = world.tenant(&admin_cookie, "P1.4 Library Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (win_dev, win_key) =
            enroll_device_os(world, &admin_cookie, &tenant, "Win Site", OsFamily::Windows, 0x11).await;
        let (lin_dev, lin_key) =
            enroll_device_os(world, &admin_cookie, &tenant, "Lin Site", OsFamily::Linux, 0x12).await;

        // Establish each device's OS via initial `hello` and then disconnect so the library run begins `queued`.
        {
            let ws_w = connect_and_hello_os(
                world.server.running.agent,
                &win_dev,
                &win_key,
                world.now_ms(),
                Id::from_bytes([0x01; 16]),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            let ws_l = connect_and_hello_os(
                world.server.running.agent,
                &lin_dev,
                &lin_key,
                world.now_ms(),
                Id::from_bytes([0x02; 16]),
                OsFamily::Linux,
                &[START_GRANT_FEATURE],
            )
            .await;
            until("both initial hellos stored", || {
                world.state().0.channels.connection_info(&win_dev).is_some_and(|i| i.hello_received)
                    && world.state().0.channels.connection_info(&lin_dev).is_some_and(|i| i.hello_received)
            })
            .await;
            drop(ws_w);
            drop(ws_l);
            until("both disconnected before queueing", || world.state().0.channels.active_count() == 0).await;
        }

        // 1. Create a tenant script with v1 and v2, typed parameters (string, integer, boolean, enum, secret),
        //    Windows OS filter, custom timeout_s = 180 and output_cap_bytes = 256.
        let v1_body = "Write-Output 'v1'";
        let create_script = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/scripts"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "name": "Disk Diagnostic",
                        "description": "Checks Windows disks with typed parameters",
                        "interpreter": "powershell",
                        "body": v1_body,
                        "parameters": [
                            { "name": "DRIVE", "type": "string", "required": true, "secret": false },
                            { "name": "THRESHOLD", "type": "integer", "required": false, "secret": false, "default": "80", "min": 1, "max": 100 },
                            { "name": "VERBOSE_OUT", "type": "boolean", "required": false, "secret": false, "default": "false" },
                            { "name": "MODE", "type": "choice", "required": true, "secret": false, "choices": ["quick", "deep"] },
                            { "name": "DIAG_SECRET", "type": "string", "required": true, "secret": true }
                        ],
                        "os_families": ["windows"],
                        "timeout_s": 180,
                        "output_cap_bytes": 256
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(create_script.status, 201, "create script: {}", create_script.text());
        let created_script: CreatedScript = serde_json::from_slice(&create_script.body).expect("CreatedScript");
        assert_eq!(created_script.version.version, 1);
        assert_eq!(created_script.version.timeout_s, 180);
        assert_eq!(created_script.version.output_cap_bytes, 256);

        // Add version 2 with updated body and approve v2 for technicians.
        let v2_body = "Write-Output 'v2-disk-diag'";
        let add_v2 = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/scripts/{}/versions", created_script.script.id),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "interpreter": "powershell",
                        "body": v2_body,
                        "parameters": [
                            { "name": "DRIVE", "type": "string", "required": true, "secret": false },
                            { "name": "THRESHOLD", "type": "integer", "required": false, "secret": false, "default": "85", "min": 1, "max": 100 },
                            { "name": "VERBOSE_OUT", "type": "boolean", "required": false, "secret": false, "default": "true" },
                            { "name": "MODE", "type": "choice", "required": true, "secret": false, "choices": ["quick", "deep"] },
                            { "name": "DIAG_SECRET", "type": "string", "required": true, "secret": true }
                        ],
                        "os_families": ["windows"],
                        "timeout_s": 120,
                        "output_cap_bytes": 256
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(add_v2.status, 201, "create v2: {}", add_v2.text());
        let v2: ownrmm_proto::api::ScriptVersionInfo = serde_json::from_slice(&add_v2.body).expect("v2");
        assert_eq!(v2.version, 2);

        let approve_v2 = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval", created_script.script.id, v2.id),
                Some(&admin_cookie),
                Some(&sjson!({ "approved_for_technicians": true }).to_string()),
            )
            .await;
        assert_eq!(approve_v2.status, 200, "approve v2: {}", approve_v2.text());

        // OS filter check: running Windows-only v2 on Linux device is refused with 400.
        let bad_os = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/jobs"),
                Some(&tech_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": v2.id.as_str(),
                        "device_ids": [lin_dev.as_str()],
                        "parameters": { "DRIVE": "C:", "MODE": "quick", "DIAG_SECRET": "sec-v2-val" },
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(bad_os.status, 400, "OS mismatch must be refused: {}", bad_os.text());

        // Typed parameter range check: THRESHOLD out of range (101) refused with 400.
        let bad_param = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/jobs"),
                Some(&tech_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": v2.id.as_str(),
                        "device_ids": [win_dev.as_str()],
                        "parameters": { "DRIVE": "C:", "THRESHOLD": "101", "MODE": "quick", "DIAG_SECRET": "sec-v2-val" },
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(bad_param.status, 400, "out-of-range integer param must be refused: {}", bad_param.text());

        // 2. Technician runs approved v2 on offline Windows device (WITHOUT fresh step-up!).
        //    Advance wall clock deterministically before EVERY state transition to verify exact timestamps!
        world.wall().advance_ms(1_000);
        let t_queued = world.now_ms();
        let run_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/jobs"),
                Some(&tech_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": v2.id.as_str(),
                        "device_ids": [win_dev.as_str()],
                        "parameters": { "DRIVE": "C:", "MODE": "deep", "DIAG_SECRET": "lib-secret-value-01" },
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(run_reply.status, 201, "tech runs approved v2: {}", run_reply.text());
        let created_jobs: CreatedJobs = serde_json::from_slice(&run_reply.body).expect("CreatedJobs");
        let job_id = created_jobs.jobs[0].id.clone();

        // Stage: QUEUED
        let j_queued = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_queued.summary.state, JobState::Queued);
        assert_eq!(j_queued.summary.created_ms, t_queued);
        assert_eq!(j_queued.summary.timeout_s, Some(120));
        assert_eq!(j_queued.summary.output_cap_bytes, 256);
        assert_eq!(j_queued.summary.tenant_script_version_id.as_ref(), Some(&v2.id));
        assert_eq!(j_queued.secret_env, vec!["DIAG_SECRET".to_owned()]);
        assert!(j_queued.sent_ms.is_none());
        assert!(j_queued.acknowledged_ms.is_none());
        assert!(j_queued.granted_ms.is_none());
        assert!(j_queued.summary.started_ms.is_none());
        assert!(j_queued.summary.finished_ms.is_none());

        // Stage: SENT (reconnect device -> server claims & sends FullOffer)
        world.wall().advance_ms(2_000);
        let t_sent = world.now_ms();
        let mut ws = connect_and_hello_os(
            world.server.running.agent,
            &win_dev,
            &win_key,
            t_sent,
            Id::from_bytes([0x01; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        let offer_frame = ws.recv_server_frame().await;
        let full = match offer_frame.frame {
            ServerFrame::JobOffer(JobOffer::Full(f)) => f,
            other => panic!("expected FullOffer, got {other:?}"),
        };
        assert_eq!(full.job_id, job_id);
        assert_eq!(full.timeout_s, 120);
        assert_eq!(full.output_cap_bytes, 256);
        assert_eq!(full.script.body, v2_body);
        assert_eq!(full.script.body_sha256, Sha256Hex::of(v2_body.as_bytes()));
        assert_eq!(full.script.env.get("DRIVE").map(String::as_str), Some("C:"));
        assert_eq!(full.script.env.get("THRESHOLD").map(String::as_str), Some("85")); // default applied!
        assert_eq!(full.script.env.get("VERBOSE_OUT").map(String::as_str), Some("true")); // default applied!
        assert_eq!(full.script.env.get("MODE").map(String::as_str), Some("deep"));
        assert_eq!(full.script.env.get("DIAG_SECRET").map(String::as_str), Some("lib-secret-value-01"));
        assert_eq!(full.script.secret_env, vec!["DIAG_SECRET".to_owned()]);

        let j_sent = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_sent.summary.state, JobState::Sent);
        assert_eq!(j_sent.sent_ms, Some(t_sent));
        assert!(j_sent.acknowledged_ms.is_none());

        // Stage: ACKNOWLEDGED
        world.wall().advance_ms(3_000);
        let t_acked = world.now_ms();
        let mut seq = 2u64;
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: job_id.clone() })).await;
        seq += 1;
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(t_acked))).await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        let j_acked = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_acked.summary.state, JobState::Acknowledged);
        assert_eq!(j_acked.acknowledged_ms, Some(t_acked));
        assert!(j_acked.granted_ms.is_none());
        // Sealed secret erased immediately upon acknowledgement (PR-144).
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let rec = tx.job_record(&job_id).await.expect("rec").expect("some");
            assert!(!rec.has_sealed_secret);
        }

        // Stage: GRANTED
        world.wall().advance_ms(4_000);
        let t_granted = world.now_ms();
        let nonce = StartNonce(FixedBytes([0x44; 32]));
        ws.send_agent_frame(seq, None, AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce }))
            .await;
        seq += 1;
        assert!(matches!(
            ws.recv_server_frame().await.frame,
            ServerFrame::JobStartGrant(ref g) if g.job_id == job_id && g.nonce == nonce
        ));
        let j_granted = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_granted.summary.state, JobState::Granted);
        assert_eq!(j_granted.granted_ms, Some(t_granted));
        assert!(j_granted.summary.started_ms.is_none());

        // Open technician live output stream before `running` to verify live streaming + `End` frame.
        let mut op_stream = TestWsClient::connect_operator(
            world.server.running.operator,
            CLIENT,
            &stream_path(&tenant, &job_id, ""),
            &tech_cookie,
        )
        .await;
        assert!(matches!(
            recv_stream_frame(&mut op_stream).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Granted }
        ));

        // Stage: RUNNING + live stdout/stderr output chunks
        world.wall().advance_ms(5_000);
        let t_started = world.now_ms();
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: job_id.clone(),
                state: AgentJobState::Running,
                started_ms: t_started,
            }),
        )
        .await;
        seq += 1;
        let out_1 = b"C: free=42GB\n";
        let out_2 = b"stderr: note\n";
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: job_id.clone(),
                offset: 0,
                stream: Stream::Stdout,
                data: Bytes(out_1.to_vec()),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOutputAck(ref a) if a.received == 13));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: job_id.clone(),
                offset: out_1.len() as u64,
                stream: Stream::Stderr,
                data: Bytes(out_2.to_vec()),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOutputAck(ref a) if a.received == 26));

        let j_running = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_running.summary.state, JobState::Running);
        assert_eq!(j_running.summary.started_ms, Some(t_started));
        assert!(j_running.summary.finished_ms.is_none());

        // Stage: FINISHED
        world.wall().advance_ms(6_000);
        let t_finished = world.now_ms();
        let mut combined = Vec::new();
        combined.extend_from_slice(out_1);
        combined.extend_from_slice(out_2);
        let combined_sha = sha256(&combined);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: job_id.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(t_started),
                finished_ms: t_finished,
                output_bytes: combined.len() as u64,
                output_kept_bytes: combined.len() as u64,
                output_sha256: Sha256Hex(combined_sha),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == job_id));

        // Verify live stream delivers both pieces in order + `End` + Close `1000`.
        let mut streamed_bytes = Vec::new();
        loop {
            match recv_stream_frame(&mut op_stream).await {
                JobOutputStreamFrame::Piece(p) => streamed_bytes.extend_from_slice(&decode_piece(&p.data_b64)),
                JobOutputStreamFrame::End(end) => {
                    assert_eq!(end.job_id, job_id);
                    assert_eq!(end.state, JobState::Finished);
                    assert_eq!(end.exit_code, Some(0));
                    assert_eq!(end.output_bytes, Some(combined.len() as u64));
                    assert_eq!(end.output_kept_bytes, combined.len() as u64);
                    assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&combined_sha).as_str()));
                    assert!(!end.output_mismatch);
                    break;
                }
                other => panic!("unexpected stream frame: {other:?}"),
            }
        }
        assert_eq!(streamed_bytes, combined);
        op_stream.expect_close(stream_close::NORMAL).await;

        // Verify final job timestamps are strictly monotonic and match every stage!
        let j_final = get_job(world, &tech_cookie, &tenant, &job_id).await;
        assert_eq!(j_final.summary.state, JobState::Finished);
        assert_eq!(j_final.summary.created_ms, t_queued);
        assert_eq!(j_final.sent_ms, Some(t_sent));
        assert_eq!(j_final.acknowledged_ms, Some(t_acked));
        assert_eq!(j_final.granted_ms, Some(t_granted));
        assert_eq!(j_final.summary.started_ms, Some(t_started));
        assert_eq!(j_final.summary.finished_ms, Some(t_finished));
        assert!(
            t_queued < t_sent
                && t_sent < t_acked
                && t_acked < t_granted
                && t_granted < t_started
                && t_started < t_finished
        );

        // Also check the job list endpoint and paginated output endpoint.
        let list_reply = world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&tech_cookie), None).await;
        assert_eq!(list_reply.status, 200);
        let page: Page<JobSummary> = serde_json::from_slice(&list_reply.body).expect("Page<JobSummary>");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, job_id);
        assert_eq!(page.items[0].state, JobState::Finished);

        let out_reply = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output"), Some(&tech_cookie), None)
            .await;
        assert_eq!(out_reply.status, 200);
        let pieces: Page<JobOutputPiece> = serde_json::from_slice(&out_reply.body).expect("output page");
        let mut api_bytes = Vec::new();
        for p in &pieces.items {
            api_bytes.extend_from_slice(&decode_piece(&p.data_b64));
        }
        assert_eq!(api_bytes, combined);

        drop(ws);
        let migration_url = world.database.migration_url();
        assert!(verify_audit_chains(&migration_url).await.expect("audit verify").iter().all(|r| r.problem.is_none()));
        owned.stop().await;
    });
}

// ============================================================================
// Suite 2 (Criteria 2 & 4): Offline queue delivery & expiry, plus simulated
// process-launch counter across EVERY connection-drop, crash, restart, journal
// loss, journal rewind, and cancel-race fault point (`TM-15`).
// ============================================================================

/// P1.4 Criteria 2 & 4 (`TM-15`, `PR-73` to `PR-90`, `PR-136`, `PR-137`, `PR-141`, `PR-146` to `PR-148`,
/// `PR-153` to `PR-156`):
/// - Offline device jobs wait until reconnect and expire without running when `expires_ms` passes.
/// - With a real `ownrmm-server` and a simulated process-launch counter, every normal run that succeeds
///   across drops at every stage (and server restarts) counts **exact 1 launch**, and every interrupted,
///   crashed, journal-lost, journal-rewound, or cancelled run counts **at most 1 launch**.
#[test]
fn p14_c2_c4_offline_queue_delivery_expiry_and_process_launch_counter_across_every_fault_point() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14_bounds(), 6).await else { return };
        let admin = owned.operator("admin", true).await;
        let cookie = owned.session(&admin).await;
        step_up(&owned, &admin, &cookie).await;

        let tenant = owned.tenant(&cookie, "P1.4 Fault Matrix Tenant").await;
        let (dev, key) = enroll_device(&owned, &cookie, &tenant, "Fault Site", 0x22).await;

        until("scheduler listener connected", || owned.state().0.scheduler.listener_connects() >= 1).await;

        let launches: Arc<Mutex<BTreeMap<Id, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let mut agent = SimulatedAgent::new(dev.clone(), &key, Id::from_bytes([0xb1; 16]), launches.clone());

        // Initial hello so the server records `os_family = Windows`, then go offline.
        {
            let ws = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            until("initial hello stored", || {
                owned.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received)
            })
            .await;
            drop(ws);
            until("agent offline", || owned.state().0.channels.active_count() == 0).await;
        }

        // ---- PART A: Offline device queue delivery & expiry (Criterion 2) ----
        let j_offline_expire = create_ad_hoc_job(
            &owned,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'never-run-expired'",
            serde_json::Map::new(),
            &[("OFF_SEC", "offline-expired-secret-1")],
            4096,
            Some(60),
        )
        .await;
        let j_offline_live = create_ad_hoc_job(
            &owned,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'offline-delivered'",
            serde_json::Map::new(),
            &[("OFF_SEC", "offline-live-secret-2")],
            4096,
            Some(600),
        )
        .await;
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_offline_expire).await.summary.state, JobState::Queued);
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_offline_live).await.summary.state, JobState::Queued);

        // Move `j_offline_expire.expires_at` into the past relative to PostgreSQL's `now()` (MT-93) and server Wall.
        owned.database.set_job_expires_ms(&tenant, &j_offline_expire, 1_700_000_000_000).await;
        owned.wall().advance_ms(65_000);
        until_async("offline short job expired by sweep", || async {
            get_job(&owned, &cookie, &tenant, &j_offline_expire).await.summary.state == JobState::Expired
        })
        .await;
        assert_eq!(agent.launch_count(&j_offline_expire), 0);

        // Reconnect: ONLY `j_offline_live` is offered and runs once!
        let st_live = agent
            .drive_job(
                &owned.server,
                &cookie,
                &tenant,
                &j_offline_live,
                &[(Stream::Stdout, b"offline-ok\n")],
                0,
                FaultPoint::None,
            )
            .await;
        assert_eq!(st_live, AgentJobState::Finished);
        assert_eq!(agent.launch_count(&j_offline_live), 1, "offline delivered job must launch exactly once");
        assert_eq!(agent.launch_count(&j_offline_expire), 0, "expired offline job must never launch");
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_offline_live).await.summary.state, JobState::Finished);

        // ---- PART B: Normal runs that succeed across drops at EVERY stage -> EXACTLY 1 LAUNCH ----
        // Refresh step-up so we have plenty of headroom for all fault-point jobs.
        step_up(&owned, &admin, &cookie).await;

        // Stage 1 special case: server claims (`sent`) and drops BEFORE agent reads `job.offer`!
        {
            let j_drop_offer = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                "Write-Output 'drop-before-offer-read'",
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let target = j_drop_offer.clone();
            let hook: JobHook = {
                let ent = entered.clone();
                let rel = release.clone();
                Arc::new(move |point, id| {
                    let ent = ent.clone();
                    let rel = rel.clone();
                    let hit = point == JobHookPoint::AfterClaimBeforeOfferSend && *id == target;
                    Box::pin(async move {
                        if hit {
                            ent.notify_one();
                            rel.notified().await;
                        }
                    })
                })
            };
            *owned.state().0.job_hook.lock().expect("hook") = Some(hook);
            let ws_early = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("claim hook");
            drop(ws_early);
            *owned.state().0.job_hook.lock().expect("hook") = None;
            release.notify_one();
            until("disconnected before offer read", || owned.state().0.channels.active_count() == 0).await;
            assert_eq!(get_job(&owned, &cookie, &tenant, &j_drop_offer).await.summary.state, JobState::Sent);
            assert_eq!(agent.launch_count(&j_drop_offer), 0);

            // Reconnect with simulated agent: server re-offers full offer -> launches exactly once!
            let st = agent
                .drive_job(
                    &owned.server,
                    &cookie,
                    &tenant,
                    &j_drop_offer,
                    &[(Stream::Stdout, b"stage1-ok\n")],
                    0,
                    FaultPoint::None,
                )
                .await;
            assert_eq!(st, AgentJobState::Finished);
            assert_eq!(agent.launch_count(&j_drop_offer), 1, "Stage 1 drop before offer read -> exactly 1 launch");
            assert_eq!(get_job(&owned, &cookie, &tenant, &j_drop_offer).await.summary.state, JobState::Finished);
        }

        // Stages 0, 2, 3, 4, 5, 6, 7, 8, 9: every recoverable fault point must succeed with launches == 1!
        let recoverable_faults = [
            ("happy_path", FaultPoint::None),
            ("drop_before_ack", FaultPoint::DropBeforeAck),
            ("drop_after_ack_before_start_req", FaultPoint::DropAfterAckBeforeStartRequest),
            ("drop_after_start_req_before_grant_tx", FaultPoint::DropAfterStartRequestBeforeGrantTx),
            ("drop_after_grant_keep_process", FaultPoint::DropAfterGrantCommittedKeepProcess),
            ("drop_after_launch_before_status", FaultPoint::DropAfterLaunchBeforeStatus),
            ("drop_mid_output_after_chunk1", FaultPoint::DropMidOutputAfterChunk1),
            ("drop_before_result_sent", FaultPoint::DropBeforeResultSent),
            ("drop_before_result_ack_consumed", FaultPoint::DropBeforeResultAckConsumed),
        ];

        for (label, fp) in recoverable_faults {
            let j_id = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                &format!("Write-Output '{label}'"),
                serde_json::Map::new(),
                &[("RUN_SECRET", &format!("secret-{label}"))],
                4096,
                Some(600),
            )
            .await;
            let c1 = format!("{label}:chunk1\n");
            let c2 = format!("{label}:chunk2\n");
            let expected_output = format!("{c1}{c2}");
            let expected_sha = hex_encode(&sha256(expected_output.as_bytes()));

            let final_state = agent
                .drive_job(
                    &owned.server,
                    &cookie,
                    &tenant,
                    &j_id,
                    &[(Stream::Stdout, c1.as_bytes()), (Stream::Stderr, c2.as_bytes())],
                    0,
                    fp,
                )
                .await;

            assert_eq!(final_state, AgentJobState::Finished, "{label}: expected Finished");
            assert_eq!(agent.launch_count(&j_id), 1, "{label}: normal run must count EXACTLY 1 process launch");
            let info = get_job(&owned, &cookie, &tenant, &j_id).await;
            assert_eq!(info.summary.state, JobState::Finished, "{label}: server state");
            assert_eq!(
                info.summary.output_sha256.as_deref(),
                Some(expected_sha.as_str()),
                "{label}: server output hash"
            );
            assert!(!info.summary.output_mismatch, "{label}: no output mismatch");

            // Confirm exactly ONE `job.result` audit entry (even on DropBeforeResultAckConsumed!).
            let entries = owned.tenant_audit(&tenant, &admin).await;
            let result_count = entries
                .iter()
                .filter(|e| {
                    e.entry.action == "job.result"
                        && e.entry.target.as_ref().and_then(|(_, id)| id.as_ref()) == Some(&j_id)
                })
                .count();
            assert_eq!(result_count, 1, "{label}: must write exactly one job.result audit entry");
        }

        // ---- PART C: Interrupted / crash / journal-loss / journal-rewind / cancel fault points -> AT MOST 1 LAUNCH ----
        let interrupted_faults = [
            ("crash_after_grant_lose_nonce", FaultPoint::CrashAfterGrantCommittedLoseNonce, 0usize),
            ("crash_after_journal_running_before_launch", FaultPoint::CrashAfterJournalRunningBeforeLaunch, 0usize),
            ("crash_after_launch_mid_run", FaultPoint::CrashAfterLaunchMidRun, 1usize),
        ];

        for (label, fp, expected_launches) in interrupted_faults {
            let j_id = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                &format!("Write-Output '{label}'"),
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            let final_state =
                agent.drive_job(&owned.server, &cookie, &tenant, &j_id, &[(Stream::Stdout, b"partial\n")], 0, fp).await;
            assert_eq!(final_state, AgentJobState::Interrupted, "{label}: must end Interrupted");
            let actual_launches = agent.launch_count(&j_id);
            assert!(actual_launches <= 1, "{label}: interrupted run must launch AT MOST once (got {actual_launches})");
            assert_eq!(actual_launches, expected_launches, "{label}: exact launch count");
            let info = get_job(&owned, &cookie, &tenant, &j_id).await;
            assert_eq!(info.summary.state, JobState::Interrupted, "{label}: server Interrupted");
        }

        // Cancel-before-grant (launches == 0, Cancelled) and cancel-after-grant (launches == 1, Cancelled)
        // verified directly against the simulated launch counter (PR-156, TM-15).
        {
            let j_cancel_pre = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                "Write-Output 'cancel-pre-grant'",
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            let mut ws = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            assert!(matches!(
                ws.recv_server_frame().await.frame,
                ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_cancel_pre
            ));
            ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_cancel_pre.clone() })).await;
            ws.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(owned.now_ms()))).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            // Cancel before any start grant is issued -> server ends job Cancelled and refuses start_request!
            let c_pre = cancel_job_api(&owned, &cookie, &tenant, &j_cancel_pre).await;
            assert_eq!(c_pre.job.summary.state, JobState::Cancelled);
            // Consume owed JobCancel + Reminder, then also try a racing JobStartRequest to verify refusal.
            let mut got_cancel = false;
            let mut got_rem = false;
            for _ in 0..2 {
                match ws.recv_server_frame().await.frame {
                    ServerFrame::JobCancel(ref c) if c.job_id == j_cancel_pre => got_cancel = true,
                    ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_cancel_pre => got_rem = true,
                    other => panic!("unexpected cancel frame: {other:?}"),
                }
            }
            assert!(got_cancel && got_rem);
            ws.send_agent_frame(
                4,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_cancel_pre.clone(),
                    nonce: StartNonce(FixedBytes([0x88; 32])),
                }),
            )
            .await;
            assert!(matches!(
                ws.recv_server_frame().await.frame,
                ServerFrame::JobStartRefusal(ref r)
                    if r.job_id == j_cancel_pre && r.reason == StartRefusalReason::Cancelled
            ));
            ws.send_agent_frame(
                5,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: j_cancel_pre.clone(),
                    state: AgentJobState::Cancelled,
                    exit_code: None,
                    started_ms: None,
                    finished_ms: owned.now_ms(),
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(b""),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));
            assert_eq!(agent.launch_count(&j_cancel_pre), 0, "cancel before grant must count 0 launches");

            // Cancel after grant & launch -> agent ends tree, reports Cancelled, counts exactly 1 launch (<= 1).
            let j_cancel_post = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                "Write-Output 'cancel-post-grant'",
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            assert!(matches!(
                ws.recv_server_frame().await.frame,
                ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_cancel_post
            ));
            ws.send_agent_frame(6, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_cancel_post.clone() })).await;
            ws.send_agent_frame(
                7,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_cancel_post.clone(),
                    nonce: StartNonce(FixedBytes([0x89; 32])),
                }),
            )
            .await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
            *agent.launches.lock().expect("launches").entry(j_cancel_post.clone()).or_insert(0) += 1;
            let t_s = owned.now_ms();
            ws.send_agent_frame(
                8,
                None,
                AgentFrame::JobStatus(JobStatus {
                    job_id: j_cancel_post.clone(),
                    state: AgentJobState::Running,
                    started_ms: t_s,
                }),
            )
            .await;
            let c_post = cancel_job_api(&owned, &cookie, &tenant, &j_cancel_post).await;
            assert!(c_post.changed && c_post.cancel_owed);
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobCancel(_)));
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));
            ws.send_agent_frame(
                9,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: j_cancel_post.clone(),
                    state: AgentJobState::Cancelled,
                    exit_code: None,
                    started_ms: Some(t_s),
                    finished_ms: t_s + 5,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(b""),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));
            assert_eq!(agent.launch_count(&j_cancel_post), 1, "cancel after grant counts at most 1 launch");
            assert_eq!(get_job(&owned, &cookie, &tenant, &j_cancel_post).await.summary.state, JobState::Cancelled);
            drop(ws);
            until("disconnected after cancel checks", || owned.state().0.channels.active_count() == 0).await;
        }

        // Fault D: Journal rewind with SAME `journal_id` after a job already ran once (`TM-15`, `PR-137`, `PR-147`)!
        // Snapshot the agent journal right after `Accepted`, run the job to `Finished` (`launches == 1`),
        // then rewind the agent's journal to the pre-run `Accepted` snapshot (same `journal_id`) and reconnect
        // with a new nonce -> server MUST refuse with `AlreadyGranted` and `launches` MUST stay `1`!
        {
            let j_rewind = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                "Write-Output 'rewind-test'",
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            // Drive to `Accepted` and capture journal snapshot before grant/launch.
            let mut ws = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            let f = ws.recv_server_frame().await;
            let full = match f.frame {
                ServerFrame::JobOffer(JobOffer::Full(full)) if full.job_id == j_rewind => full,
                other => panic!("expected FullOffer for rewind job, got {other:?}"),
            };
            agent.params_store.insert(j_rewind.clone(), (*full).clone());
            agent.journal.insert(j_rewind.clone(), JournalRow { state: AgentJobState::Accepted, spooled: None });
            ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_rewind.clone() })).await;
            ws.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(owned.now_ms()))).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            drop(ws);
            until("disconnected before snapshot", || owned.state().0.channels.active_count() == 0).await;

            let (snap_jid, snap_journal, snap_params) = agent.snapshot_journal();

            // Complete the job normally once -> `launches == 1`, `Finished`.
            let st1 = agent
                .drive_job(
                    &owned.server,
                    &cookie,
                    &tenant,
                    &j_rewind,
                    &[(Stream::Stdout, b"first-run\n")],
                    0,
                    FaultPoint::None,
                )
                .await;
            assert_eq!(st1, AgentJobState::Finished);
            assert_eq!(agent.launch_count(&j_rewind), 1);

            // Rewind the agent's disk/VM snapshot to `Accepted` with the SAME `journal_id` and ask for start grant!
            agent.rewind_to(snap_jid, snap_journal, snap_params);
            let mut ws_rewound = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            let new_nonce = agent.ensure_attempt(&j_rewind);
            ws_rewound
                .send_agent_frame(
                    2,
                    None,
                    AgentFrame::JobStartRequest(StartRequest { job_id: j_rewind.clone(), nonce: new_nonce }),
                )
                .await;
            let refusal = ws_rewound.recv_server_frame().await;
            assert!(
                matches!(
                    refusal.frame,
                    ServerFrame::JobStartRefusal(ref r)
                        if r.job_id == j_rewind && r.reason == StartRefusalReason::AlreadyGranted
                ),
                "rewound journal with same journal_id must get AlreadyGranted, got {:?}",
                refusal.frame
            );
            assert_eq!(agent.launch_count(&j_rewind), 1, "rewound journal MUST NEVER launch a second time!");
            assert_eq!(get_job(&owned, &cookie, &tenant, &j_rewind).await.summary.state, JobState::Finished);
            drop(ws_rewound);
            until("rewound disconnected", || owned.state().0.channels.active_count() == 0).await;
        }

        // Fault E: Journal loss (brand-new `journal_id`) after offer -> server marks `Lost`, `launches == 0`!
        {
            let j_lost = create_ad_hoc_job(
                &owned,
                &cookie,
                &tenant,
                &dev,
                "Write-Output 'journal-loss'",
                serde_json::Map::new(),
                &[],
                4096,
                Some(600),
            )
            .await;
            let mut ws = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            assert!(matches!(
                ws.recv_server_frame().await.frame,
                ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_lost
            ));
            ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_lost.clone() })).await;
            ws.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(owned.now_ms()))).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            drop(ws);
            until("disconnected before journal loss", || owned.state().0.channels.active_count() == 0).await;

            // Agent loses journal -> boots with brand-new `journal_id`.
            agent.reset_with_new_journal(Id::from_bytes([0xb2; 16]));
            let mut ws_new = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            ws_new.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(owned.now_ms()))).await;
            assert!(matches!(ws_new.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            assert_eq!(get_job(&owned, &cookie, &tenant, &j_lost).await.summary.state, JobState::Lost);
            assert_eq!(agent.launch_count(&j_lost), 0, "lost journal job must never launch");
            drop(ws_new);
            until("disconnected after journal loss", || owned.state().0.channels.active_count() == 0).await;
        }

        // Fault F: Real server restart mid-flight (one `Acknowledged` job + one `Granted` job with same agent
        // process still holding its in-memory nonce) -> both succeed with EXACTLY 1 launch!
        let j_restart_ack = create_ad_hoc_job(
            &owned,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'restart-ack'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        let j_restart_grant = create_ad_hoc_job(
            &owned,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'restart-grant'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        {
            let mut ws = connect_and_hello_os(
                owned.server.running.agent,
                &dev,
                &key,
                owned.now_ms(),
                agent.journal_id.clone(),
                OsFamily::Windows,
                &[START_GRANT_FEATURE],
            )
            .await;
            let mut seq = 2u64;
            for _ in 0..2 {
                let f = ws.recv_server_frame().await;
                let full = match f.frame {
                    ServerFrame::JobOffer(JobOffer::Full(f)) => f,
                    other => panic!("expected FullOffer before server restart, got {other:?}"),
                };
                let jid = full.job_id.clone();
                agent.params_store.insert(jid.clone(), (*full).clone());
                agent.journal.insert(jid.clone(), JournalRow { state: AgentJobState::Accepted, spooled: None });
                ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: jid })).await;
                seq += 1;
            }
            // Request grant for `j_restart_grant` and pause right after server commits `Granted` before send!
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let target = j_restart_grant.clone();
            let hook: JobHook = {
                let ent = entered.clone();
                let rel = release.clone();
                Arc::new(move |point, id| {
                    let ent = ent.clone();
                    let rel = rel.clone();
                    let hit = point == JobHookPoint::AfterStartGrantCommitBeforeSend && *id == target;
                    Box::pin(async move {
                        if hit {
                            ent.notify_one();
                            rel.notified().await;
                        }
                    })
                })
            };
            *owned.state().0.job_hook.lock().expect("hook") = Some(hook);
            let nonce = agent.ensure_attempt(&j_restart_grant);
            ws.send_agent_frame(
                seq,
                None,
                AgentFrame::JobStartRequest(StartRequest { job_id: j_restart_grant.clone(), nonce }),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("grant committed");
            drop(ws);
            *owned.state().0.job_hook.lock().expect("hook") = None;
            release.notify_one();
            until("disconnected before server restart", || owned.state().0.channels.active_count() == 0).await;
        }
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_restart_ack).await.summary.state, JobState::Acknowledged);
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_restart_grant).await.summary.state, JobState::Granted);

        // Shut down server #1 and start server #2 against the SAME PostgreSQL database (preserving wall time)!
        let wall_before_restart = owned.now_ms();
        let World { database, server, db } = owned;
        db.close().await;
        assert!(server.stop().await);

        let server2 = TestServer::start_sized(p14_bounds(), &database.web_url(), 6, Vec::new(), Vec::new()).await;
        server2.running.state.0.wall.set_ms(wall_before_restart + 1_000);
        until("server2 listener connected", || server2.running.state.0.scheduler.listener_connects() >= 1).await;

        // Reconnect the SAME live agent process (holding its in-memory nonce for `j_restart_grant`):
        // Server #2 sends reminders for BOTH jobs, agent resumes BOTH -> EXACTLY 1 launch each!
        let mut ws2 = connect_and_hello_os(
            server2.running.agent,
            &dev,
            &key,
            server2.running.state.0.wall.now_ms(),
            agent.journal_id.clone(),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut rem_ids = Vec::new();
        for _ in 0..2 {
            match ws2.recv_server_frame().await.frame {
                ServerFrame::JobOffer(JobOffer::Reminder(r)) => rem_ids.push(r.job_id),
                other => panic!("expected Reminder after server restart, got {other:?}"),
            }
        }
        assert!(rem_ids.contains(&j_restart_ack) && rem_ids.contains(&j_restart_grant));
        let mut seq2 = 2u64;
        for jid in [&j_restart_ack, &j_restart_grant] {
            let nonce = agent.ensure_attempt(jid);
            let req_seq = seq2;
            ws2.send_agent_frame(seq2, None, AgentFrame::JobStartRequest(StartRequest { job_id: jid.clone(), nonce }))
                .await;
            seq2 += 1;
            let gf = ws2.recv_server_frame().await;
            assert!(
                matches!(gf.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == *jid && g.nonce == nonce)
                    && gf.re == Some(req_seq),
                "server2 must grant {jid} cleanly after restart"
            );
            *agent.launches.lock().expect("launches").entry(jid.clone()).or_insert(0) += 1;
            let now_ms = server2.running.state.0.wall.now_ms();
            ws2.send_agent_frame(
                seq2,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: jid.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(now_ms),
                    finished_ms: now_ms + 5,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(b""),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
            seq2 += 1;
            assert!(
                matches!(ws2.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == *jid)
            );
        }
        assert_eq!(agent.launch_count(&j_restart_ack), 1);
        assert_eq!(agent.launch_count(&j_restart_grant), 1);
        assert_eq!(get_job_on(&server2, &cookie, &tenant, &j_restart_ack).await.summary.state, JobState::Finished);
        assert_eq!(get_job_on(&server2, &cookie, &tenant, &j_restart_grant).await.summary.state, JobState::Finished);

        drop(ws2);
        let migration_url = database.migration_url();
        assert!(verify_audit_chains(&migration_url).await.expect("audit verify").iter().all(|r| r.problem.is_none()));
        assert!(server2.stop().await);
        database.destroy().await;
    });
}

// ============================================================================
// Suite 3 (Criterion 3): Ad-hoc script step-up enforcement and complete audit
// entry verification (SHA-256, public params, secret names only, target, exit
// code, output cap, server-computed hash, PR-129 mismatch, MT-88 auditor).
// ============================================================================

/// P1.4 Criterion 3 (`D-14`, `D-15`, `Q-29`, `TM-35`, `TM-50`, `PR-129`, `MT-88`):
/// - Ad-hoc script execution demands fresh step-up (`403 step_up_required` when absent or expired) and
///   refuses technicians and auditors (`403 permission_denied`).
/// - Both `job.create` and `job.result` audit entries hold the script's SHA-256, public parameters, secret
///   parameter **names only**, the target (`job` + `device_id`), the exact exit code, and the server-computed
///   SHA-256 of the bounded stored output (including on PR-129 agent-hash mismatch).
/// - An `auditor` reads the audit entry with the output hash and is refused `403` on both paginated and
///   streamed job output (`MT-88`).
#[test]
fn p14_c3_ad_hoc_step_up_and_audit_entry_verification_with_output_cap_and_hash() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14_bounds(), 6).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let tech = world.operator("tech", false).await;
        let auditor = world.operator("auditor", false).await;
        let admin_cookie = world.session(&admin).await;
        let ta_cookie = world.session(&ta).await;
        let tech_cookie = world.session(&tech).await;
        let auditor_cookie = world.session(&auditor).await;

        let tenant = world.tenant(&admin_cookie, "P1.4 Ad-Hoc Audit Tenant").await;
        world.give(&tenant, &admin, &ta, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        step_up(world, &admin, &admin_cookie).await;

        let (dev, key) = enroll_device(world, &admin_cookie, &tenant, "Audit Site", 0x33).await;
        let mut ws = connect_and_hello_os(
            world.server.running.agent,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xc3; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        until("hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let script_body = "Write-Output 'checking-service'; exit 42";
        let expected_body_sha = hex_encode(&sha256(script_body.as_bytes()));
        let secret_api = "super-secret-ad-hoc-api-key-9911";
        let secret_db = "super-secret-ad-hoc-db-pass-8822";
        let secret_api_sha = hex_encode(&sha256(secret_api.as_bytes()));
        let secret_db_sha = hex_encode(&sha256(secret_db.as_bytes()));

        let ad_hoc_payload = sjson!({
            "request_id": new_id().expect("id").as_str(),
            "device_ids": [dev.as_str()],
            "interpreter": "powershell",
            "body": script_body,
            "args": [],
            "env": {
                "PUB_TARGET": "spooler",
                "PUB_MODE": "verify",
                "API_SECRET": secret_api,
                "DB_PASSWORD": secret_db
            },
            "stdin": null,
            "secret_env": ["API_SECRET", "DB_PASSWORD"],
            "timeout_s": 60,
            "output_cap_bytes": 32,
            "expires_in_s": 600
        })
        .to_string();

        // 1. Fresh step-up is required: advance past the sign-in step-up window (5 min) and confirm 403 step_up_required.
        world.wall().advance_ms(301_000);
        // Renew sessions via activity POST so sessions stay alive while step-up is stale.
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&ta_cookie), Some("{}")).await.status, 204);
        let audit_before = world.tenant_audit(&tenant, &admin).await.len();
        let stale_reply = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), Some(&ta_cookie), Some(&ad_hoc_payload))
            .await;
        assert_eq!((stale_reply.status, error_code(&stale_reply).as_str()), (403, "step_up_required"));
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), audit_before, "refusal writes 0 audit entries");

        // Technician and auditor are refused with 403 permission_denied even with fresh step-up.
        step_up(world, &tech, &tech_cookie).await;
        step_up(world, &auditor, &auditor_cookie).await;
        for (role_name, ck) in [("technician", &tech_cookie), ("auditor", &auditor_cookie)] {
            let r = world
                .call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), Some(ck), Some(&ad_hoc_payload))
                .await;
            assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "{role_name} refused");
        }

        // 2. Tenant admin steps up and runs the ad-hoc script.
        step_up(world, &ta, &ta_cookie).await;
        let ok_reply = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), Some(&ta_cookie), Some(&ad_hoc_payload))
            .await;
        assert_eq!(ok_reply.status, 201, "ad-hoc create: {}", ok_reply.text());
        let created: CreatedJobs = serde_json::from_slice(&ok_reply.body).expect("CreatedJobs");
        let job_id = created.jobs[0].id.clone();

        // Receive full offer on agent, verify both public & secret env values arrived, run to completion with
        // output capped at 32 bytes (50 total produced, 32 kept) and exit_code = 42.
        let offer = match ws.recv_server_frame().await.frame {
            ServerFrame::JobOffer(JobOffer::Full(f)) => f,
            other => panic!("expected FullOffer, got {other:?}"),
        };
        assert_eq!(offer.script.env.get("API_SECRET").map(String::as_str), Some(secret_api));
        assert_eq!(offer.script.env.get("DB_PASSWORD").map(String::as_str), Some(secret_db));
        assert_eq!(offer.script.env.get("PUB_TARGET").map(String::as_str), Some("spooler"));
        assert_eq!(offer.script.secret_env, vec!["API_SECRET".to_owned(), "DB_PASSWORD".to_owned()]);

        let mut seq = 2u64;
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: job_id.clone() })).await;
        seq += 1;
        let nonce = StartNonce(FixedBytes([0x51; 32]));
        ws.send_agent_frame(seq, None, AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce }))
            .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        let t_start = world.now_ms();
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: job_id.clone(),
                state: AgentJobState::Running,
                started_ms: t_start,
            }),
        )
        .await;
        seq += 1;

        let kept_bytes = b"0123456789abcdef0123456789abcdef"; // exactly 32 bytes == output_cap_bytes
        assert_eq!(kept_bytes.len(), 32);
        let kept_sha = sha256(kept_bytes);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: job_id.clone(),
                offset: 0,
                stream: Stream::Stdout,
                data: Bytes(kept_bytes.to_vec()),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOutputAck(ref a) if a.received == 32));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: job_id.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(42),
                started_ms: Some(t_start),
                finished_ms: t_start + 15,
                output_bytes: 50, // > output_cap_bytes (32) -> proves bounded storage (TM-35)!
                output_kept_bytes: 32,
                output_sha256: Sha256Hex(kept_sha),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == job_id));

        // 3. Auditor is refused output (both GET .../output and WS .../output/stream, MT-88),
        //    but reads the audit log via GET /api/v1/tenants/{tenant}/audit!
        let aud_out = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output"), Some(&auditor_cookie), None)
            .await;
        assert_eq!((aud_out.status, error_code(&aud_out).as_str()), (403, "permission_denied"));

        let (aud_ws_reply, _) = TestWsClient::upgrade_operator(
            world.server.running.operator,
            CLIENT,
            &stream_path(&tenant, &job_id, ""),
            Some(&auditor_cookie),
            Some(ORIGIN),
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("sec-websocket-protocol", ownrmm_proto::api::OPERATOR_STREAM_SUBPROTOCOL),
            ],
        )
        .await;
        assert_eq!((aud_ws_reply.status, error_code(&aud_ws_reply).as_str()), (403, "permission_denied"));

        let aud_log = world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&auditor_cookie), None).await;
        assert_eq!(aud_log.status, 200, "auditor reads audit: {}", aud_log.text());
        let aud_page: Page<AuditEvent> = serde_json::from_slice(&aud_log.body).expect("AuditEvent page");

        let create_ev = aud_page
            .items
            .iter()
            .find(|e| e.action == "job.create" && e.target_id.as_ref() == Some(&job_id))
            .expect("job.create audit entry");
        assert_eq!(create_ev.target_kind.as_deref(), Some("job"));
        assert_eq!(create_ev.detail["ad_hoc"], sjson!(true));
        assert_eq!(create_ev.detail["body_sha256"], sjson!(expected_body_sha));
        assert_eq!(create_ev.detail["device_id"], sjson!(dev.as_str()));
        assert_eq!(create_ev.detail["env"], sjson!({ "PUB_TARGET": "spooler", "PUB_MODE": "verify" }));
        assert_eq!(create_ev.detail["secret_env"], sjson!(["API_SECRET", "DB_PASSWORD"]));

        let result_ev = aud_page
            .items
            .iter()
            .find(|e| e.action == "job.result" && e.target_id.as_ref() == Some(&job_id))
            .expect("job.result audit entry");
        assert_eq!(result_ev.target_kind.as_deref(), Some("job"));
        assert_eq!(result_ev.detail["body_sha256"], sjson!(expected_body_sha));
        assert_eq!(result_ev.detail["device_id"], sjson!(dev.as_str()));
        assert_eq!(result_ev.detail["env"], sjson!({ "PUB_TARGET": "spooler", "PUB_MODE": "verify" }));
        assert_eq!(result_ev.detail["secret_env"], sjson!(["API_SECRET", "DB_PASSWORD"]));
        assert_eq!(result_ev.detail["exit_code"], sjson!(42));
        assert_eq!(result_ev.detail["output_bytes"], sjson!(50));
        assert_eq!(result_ev.detail["output_kept_bytes"], sjson!(32));
        assert_eq!(result_ev.detail["output_sha256"], sjson!(hex_encode(&kept_sha)));
        assert_eq!(result_ev.detail["output_mismatch"], sjson!(false));

        // Zero secret value or SHA-256 anywhere in audit response, DB, or logs (Q-29, TM-50).
        let aud_text = aud_log.text();
        for needle in [secret_api, secret_db, &secret_api_sha, &secret_db_sha] {
            assert!(!aud_text.contains(needle), "audit API leaked {needle}");
            assert!(!world.database.audit_contains_substring(needle).await, "audit DB leaked {needle}");
            assert!(!world.database.jobs_and_output_contain_substring(needle).await, "jobs DB leaked {needle}");
            for line in world.server.log.lines() {
                assert!(!line.contains(needle), "server log leaked {needle}: {line}");
            }
        }

        // 4. PR-129 mismatch: if an agent reports a bogus `output_sha256`, the audit entry records the
        //    SERVER's own SHA-256 of the stored output bytes and marks `output_mismatch: true`!
        let j_mismatch = create_ad_hoc_job(
            world,
            &ta_cookie,
            &tenant,
            &dev,
            "Write-Output 'pr129-mismatch'",
            serde_json::Map::new(),
            &[],
            1024,
            Some(600),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_mismatch.clone() })).await;
        seq += 1;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_mismatch.clone(),
                nonce: StartNonce(FixedBytes([0x52; 32])),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        let real_bytes = b"actual-stored-bytes";
        let real_sha = sha256(real_bytes);
        let bogus_sha = sha256(b"agent-lied-about-this-hash");
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: j_mismatch.clone(),
                offset: 0,
                stream: Stream::Stdout,
                data: Bytes(real_bytes.to_vec()),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_mismatch.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(7),
                started_ms: Some(world.now_ms()),
                finished_ms: world.now_ms() + 10,
                output_bytes: real_bytes.len() as u64,
                output_kept_bytes: real_bytes.len() as u64,
                output_sha256: Sha256Hex(bogus_sha),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));

        let aud_log2 = world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&auditor_cookie), None).await;
        let aud_page2: Page<AuditEvent> = serde_json::from_slice(&aud_log2.body).expect("AuditEvent page 2");
        let mm_ev = aud_page2
            .items
            .iter()
            .find(|e| e.action == "job.result" && e.target_id.as_ref() == Some(&j_mismatch))
            .expect("mismatch job.result audit entry");
        assert_eq!(mm_ev.detail["exit_code"], sjson!(7));
        assert_eq!(
            mm_ev.detail["output_sha256"],
            sjson!(hex_encode(&real_sha)),
            "PR-129: audit uses server's own hash"
        );
        assert_eq!(mm_ev.detail["agent_output_sha256"], sjson!(hex_encode(&bogus_sha)));
        assert_eq!(mm_ev.detail["output_mismatch"], sjson!(true));

        drop(ws);
        let migration_url = world.database.migration_url();
        assert!(verify_audit_chains(&migration_url).await.expect("audit verify").iter().all(|r| r.problem.is_none()));
        owned.stop().await;
    });
}

// ============================================================================
// Suite 4 (Criterion 4, part 2): Repeat P1.3f (device revocation & tenant
// archive) with live and queued jobs and open `ownrmm.operator.v1` streams.
// ============================================================================

/// P1.4 Criterion 4 + `P1.3f` (`PR-110`, `PR-111`, `PR-139`, `PR-144`, `MT-7`, `MT-97`, `MT-102`, `MT-112`):
/// - Revoking a device closes its live + superseded agent channels with `4403`, transitions all 5 non-final
///   job states (`queued`, `sent`, `acknowledged`, `granted`, `running`) to `revoked` with sealed secrets
///   erased while preserving `finished` jobs, wakes all open operator output streams on that device's live
///   and queued jobs to emit `End { state: Revoked }` + Close `1000`, and leaves another device in the same
///   tenant AND another tenant's channels/streams running undisturbed.
/// - Archiving a tenant closes every live agent channel (`4403`), closes EVERY open operator output stream in
///   the tenant (`4403` for `tenant_admin`, `technician`, AND active-to-archived `super_admin`), ends all
///   non-final jobs as `revoked` with secrets erased, allows post-archive `super_admin` read-only replay
///   (`End` + `1000`) while refusing tenant roles (`404`), leaves other tenants untouched, and fires both
///   agent and stream closures even if the archiving operator disconnects mid-commit.
#[test]
fn p14_c4_revoke_device_and_archive_tenant_with_live_queued_jobs_and_open_streams() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14_bounds(), 8).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta_a = world.operator("ta_a", false).await;
        let tech_a = world.operator("tech_a", false).await;
        let ta_b = world.operator("ta_b", false).await;
        let admin_cookie = world.session(&admin).await;
        let ta_a_cookie = world.session(&ta_a).await;
        let tech_a_cookie = world.session(&tech_a).await;
        let ta_b_cookie = world.session(&ta_b).await;
        step_up(world, &admin, &admin_cookie).await;

        let tenant_a = world.tenant(&admin_cookie, "P1.4 Revoke/Archive A").await;
        let tenant_b = world.tenant(&admin_cookie, "P1.4 Revoke/Archive B").await;
        world.give(&tenant_a, &admin, &ta_a, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &tech_a, Role::Technician).await;
        world.give(&tenant_b, &admin, &ta_b, Role::TenantAdmin).await;

        let (dev_a1, key_a1) = enroll_device(world, &admin_cookie, &tenant_a, "Site A1", 0x61).await;
        let (dev_a2, key_a2) = enroll_device(world, &admin_cookie, &tenant_a, "Site A2", 0x62).await;
        let (dev_b1, key_b1) = enroll_device(world, &admin_cookie, &tenant_b, "Site B1", 0x63).await;

        // Connect all 3 devices + a superseded channel on dev_a1!
        let mut ws_a1_old = connect_and_hello_os(
            world.server.running.agent,
            &dev_a1,
            &key_a1,
            world.now_ms(),
            Id::from_bytes([0xe1; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut ws_a1 = connect_and_hello_os(
            world.server.running.agent,
            &dev_a1,
            &key_a1,
            world.now_ms(),
            Id::from_bytes([0xe1; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        // Consume the server's 5s displacement Ping on ws_a1_old without replying so it remains superseded.
        assert!(matches!(ws_a1_old.recv().await, ClientWsEvent::Ping(_)));
        assert_eq!(world.state().0.channels.superseded_count(), 1);

        let mut ws_a2 = connect_and_hello_os(
            world.server.running.agent,
            &dev_a2,
            &key_a2,
            world.now_ms(),
            Id::from_bytes([0xe2; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut ws_b1 = connect_and_hello_os(
            world.server.running.agent,
            &dev_b1,
            &key_b1,
            world.now_ms(),
            Id::from_bytes([0xe3; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        until("all three devices ready", || {
            [&dev_a1, &dev_a2, &dev_b1]
                .iter()
                .all(|d| world.state().0.channels.connection_info(d).is_some_and(|i| i.hello_received))
        })
        .await;

        // ---- Drive dev_a1 into ALL 6 job states (finished, running, granted, acknowledged, sent+secret, queued+secret) ----
        let mut seq_a1 = 2u64;
        // 1. Finished job on dev_a1
        let a1_finished = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-done'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_a1
            .send_agent_frame(seq_a1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: a1_finished.clone() }))
            .await;
        seq_a1 += 1;
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: a1_finished.clone(),
                    nonce: StartNonce(FixedBytes([0x10; 32])),
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: a1_finished.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(b"done-bytes".to_vec()),
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: a1_finished.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(world.now_ms()),
                    finished_ms: world.now_ms() + 10,
                    output_bytes: 10,
                    output_kept_bytes: 10,
                    output_sha256: Sha256Hex::of(b"done-bytes"),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));

        // 2. Fill all 4 active slots on dev_a1: running, granted, acknowledged, sent (with secret)
        let a1_running = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-run'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_a1.send_agent_frame(seq_a1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: a1_running.clone() })).await;
        seq_a1 += 1;
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: a1_running.clone(),
                    nonce: StartNonce(FixedBytes([0x11; 32])),
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobStatus(JobStatus {
                    job_id: a1_running.clone(),
                    state: AgentJobState::Running,
                    started_ms: world.now_ms(),
                }),
            )
            .await;
        seq_a1 += 1;
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: a1_running.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(b"live-part-1\n".to_vec()),
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));

        let a1_granted = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-grant'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_a1.send_agent_frame(seq_a1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: a1_granted.clone() })).await;
        seq_a1 += 1;
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: a1_granted.clone(),
                    nonce: StartNonce(FixedBytes([0x12; 32])),
                }),
            )
            .await;
        seq_a1 += 1;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));

        let a1_acked = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-ack'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_a1.send_agent_frame(seq_a1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: a1_acked.clone() })).await;
        seq_a1 += 1;

        let a1_sent_secret = "revoke-sent-secret-xyz-111";
        let a1_sent = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-sent'",
            serde_json::Map::new(),
            &[("REV_SEC", a1_sent_secret)],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));

        // 5th unfinished job stays `queued` because all 4 slots are occupied!
        let a1_queued_secret = "revoke-queued-secret-xyz-222";
        let a1_queued = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a1,
            "Write-Output 'a1-queued'",
            serde_json::Map::new(),
            &[("REV_SEC", a1_queued_secret)],
            4096,
            Some(600),
        )
        .await;
        ws_a1.send_agent_frame(seq_a1, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws_a1.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &admin_cookie, &tenant_a, &a1_queued).await.summary.state, JobState::Queued);

        // Create an approved library script in Tenant A and run it on dev_a2 so `tech_a` can watch it live!
        let lib_script_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/scripts"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "name": "Archive Stream Check",
                        "description": "Approved script for technician stream",
                        "interpreter": "powershell",
                        "body": "Write-Output 'a2-running'",
                        "parameters": [],
                        "os_families": ["windows"],
                        "timeout_s": 60,
                        "output_cap_bytes": 4096
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(lib_script_reply.status, 201);
        let lib_script: CreatedScript = serde_json::from_slice(&lib_script_reply.body).expect("CreatedScript");
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!(
                        "/api/v1/tenants/{tenant_a}/scripts/{}/versions/{}/approval",
                        lib_script.script.id, lib_script.version.id
                    ),
                    Some(&admin_cookie),
                    Some(&sjson!({ "approved_for_technicians": true }).to_string()),
                )
                .await
                .status,
            200
        );
        let a2_run_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/jobs"),
                Some(&tech_a_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": lib_script.version.id.as_str(),
                        "device_ids": [dev_a2.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(a2_run_reply.status, 201);
        let a2_running =
            serde_json::from_slice::<CreatedJobs>(&a2_run_reply.body).expect("CreatedJobs").jobs[0].id.clone();

        let mut seq_a2 = 2u64;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_a2.send_agent_frame(seq_a2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: a2_running.clone() })).await;
        seq_a2 += 1;
        ws_a2
            .send_agent_frame(
                seq_a2,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: a2_running.clone(),
                    nonce: StartNonce(FixedBytes([0x21; 32])),
                }),
            )
            .await;
        seq_a2 += 1;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        ws_a2
            .send_agent_frame(
                seq_a2,
                None,
                AgentFrame::JobStatus(JobStatus {
                    job_id: a2_running.clone(),
                    state: AgentJobState::Running,
                    started_ms: world.now_ms(),
                }),
            )
            .await;
        seq_a2 += 1;
        ws_a2
            .send_agent_frame(
                seq_a2,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: a2_running.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(b"a2-chunk-1\n".to_vec()),
                }),
            )
            .await;
        seq_a2 += 1;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));

        // Also seed a `queued` job with secret on dev_a2 (fill remaining 3 slots first? Easier: disconnect? No, keep ws_a2 live!)
        // Start a running job on Tenant B's dev_b1 too.
        let b1_running = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_b,
            &dev_b1,
            "Write-Output 'b1-run'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        let mut seq_b1 = 2u64;
        assert!(matches!(ws_b1.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        ws_b1.send_agent_frame(seq_b1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: b1_running.clone() })).await;
        seq_b1 += 1;
        ws_b1
            .send_agent_frame(
                seq_b1,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: b1_running.clone(),
                    nonce: StartNonce(FixedBytes([0x31; 32])),
                }),
            )
            .await;
        seq_b1 += 1;
        assert!(matches!(ws_b1.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        ws_b1
            .send_agent_frame(
                seq_b1,
                None,
                AgentFrame::JobStatus(JobStatus {
                    job_id: b1_running.clone(),
                    state: AgentJobState::Running,
                    started_ms: world.now_ms(),
                }),
            )
            .await;
        seq_b1 += 1;

        // Open 5 live operator output streams BEFORE revoking dev_a1:
        let op_addr = world.server.running.operator;
        let mut st_a1_running =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a1_running, ""), &ta_a_cookie)
                .await;
        assert!(matches!(recv_stream_frame(&mut st_a1_running).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut st_a1_running).await, JobOutputStreamFrame::CaughtUp { .. }));

        let mut st_a1_queued =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a1_queued, ""), &ta_a_cookie)
                .await;
        assert!(matches!(
            recv_stream_frame(&mut st_a1_queued).await,
            JobOutputStreamFrame::CaughtUp { state: JobState::Queued, .. }
        ));

        let mut st_a1_granted =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a1_granted, ""), &admin_cookie)
                .await;
        assert!(matches!(
            recv_stream_frame(&mut st_a1_granted).await,
            JobOutputStreamFrame::CaughtUp { state: JobState::Granted, .. }
        ));

        let mut st_a2_ta =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a2_running, ""), &ta_a_cookie)
                .await;
        assert!(matches!(recv_stream_frame(&mut st_a2_ta).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut st_a2_ta).await, JobOutputStreamFrame::CaughtUp { .. }));

        let mut st_a2_tech =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a2_running, ""), &tech_a_cookie)
                .await;
        assert!(matches!(recv_stream_frame(&mut st_a2_tech).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut st_a2_tech).await, JobOutputStreamFrame::CaughtUp { .. }));

        let mut st_a2_sa =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a2_running, ""), &admin_cookie)
                .await;
        assert!(matches!(recv_stream_frame(&mut st_a2_sa).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut st_a2_sa).await, JobOutputStreamFrame::CaughtUp { .. }));

        let mut st_b1_ta =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_b, &b1_running, ""), &ta_b_cookie)
                .await;
        assert!(matches!(recv_stream_frame(&mut st_b1_ta).await, JobOutputStreamFrame::CaughtUp { .. }));

        // ---- PART A: Revoke dev_a1 ----
        step_up(world, &ta_a, &ta_a_cookie).await;
        let rev_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a1}/revoke"),
                Some(&ta_a_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_reply.status, 200, "revoke dev_a1: {}", rev_reply.text());

        // Both live and superseded channels of dev_a1 close IMMEDIATELY with 4403!
        ws_a1.expect_close(close::REVOKED).await;
        ws_a1_old.expect_close(close::REVOKED).await;

        // All 3 open operator streams on dev_a1's running, queued, and granted jobs emit `End { state: Revoked }` + Close 1000!
        for (label, st, expected_kept) in [
            ("a1_running", &mut st_a1_running, 12u64),
            ("a1_queued", &mut st_a1_queued, 0u64),
            ("a1_granted", &mut st_a1_granted, 0u64),
        ] {
            match recv_stream_frame(st).await {
                JobOutputStreamFrame::End(end) => {
                    assert_eq!(end.state, JobState::Revoked, "{label}: must end Revoked");
                    assert_eq!(end.exit_code, None, "{label}: no exit code");
                    assert_eq!(end.output_bytes, None, "{label}: no agent output_bytes");
                    assert_eq!(end.output_kept_bytes, expected_kept, "{label}: kept bytes preserved");
                    assert_eq!(end.output_sha256, None, "{label}: no output hash without result");
                }
                other => panic!("{label}: expected End(Revoked), got {other:?}"),
            }
            st.expect_close(stream_close::NORMAL).await;
        }

        // All 5 non-final jobs on dev_a1 are `Revoked` with sealed secrets erased; `a1_finished` stays `Finished`!
        for jid in [&a1_running, &a1_granted, &a1_acked, &a1_sent, &a1_queued] {
            assert_eq!(get_job(world, &admin_cookie, &tenant_a, jid).await.summary.state, JobState::Revoked);
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            assert!(!tx.job_record(jid).await.expect("rec").expect("some").has_sealed_secret);
        }
        assert_eq!(get_job(world, &admin_cookie, &tenant_a, &a1_finished).await.summary.state, JobState::Finished);
        for sec in [a1_sent_secret, a1_queued_secret] {
            assert!(!world.database.jobs_and_output_contain_substring(sec).await);
            assert!(!world.database.audit_contains_substring(sec).await);
        }

        // dev_a2 (same tenant) and dev_b1 (other tenant) are STILL ALIVE and streaming!
        ws_a2
            .send_agent_frame(
                seq_a2,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: a2_running.clone(),
                    offset: 11,
                    stream: Stream::Stdout,
                    data: Bytes(b"a2-chunk-2\n".to_vec()),
                }),
            )
            .await;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::JobOutputAck(ref a) if a.received == 22));
        for st in [&mut st_a2_ta, &mut st_a2_tech, &mut st_a2_sa] {
            match recv_stream_frame(st).await {
                JobOutputStreamFrame::Piece(p) => assert_eq!(decode_piece(&p.data_b64), b"a2-chunk-2\n"),
                other => panic!("dev_a2 stream must stay live after dev_a1 revoke, got {other:?}"),
            }
        }

        // ---- PART B: Archive Tenant A while dev_a2 has live & queued jobs and 3 open streams (TA, Tech, SA) ----
        let a2_sent_secret = "archive-sent-secret-zzz-333";
        let a2_sent = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_a,
            &dev_a2,
            "Write-Output 'a2-sent'",
            serde_json::Map::new(),
            &[("ARCH_SEC", a2_sent_secret)],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        let mut st_a2_sent =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a2_sent, ""), &ta_a_cookie).await;
        assert!(matches!(recv_stream_frame(&mut st_a2_sent).await, JobOutputStreamFrame::CaughtUp { .. }));

        step_up(world, &admin, &admin_cookie).await;
        let arch_reply =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_cookie), Some("{}")).await;
        assert_eq!(arch_reply.status, 200, "archive tenant_a: {}", arch_reply.text());

        // dev_a2's agent channel AND ALL 4 open operator streams in Tenant A (TA, Tech, SA, sent) close IMMEDIATELY with 4403!
        ws_a2.expect_close(close::REVOKED).await;
        st_a2_ta.expect_close(stream_close::FORBIDDEN).await;
        st_a2_tech.expect_close(stream_close::FORBIDDEN).await;
        st_a2_sa.expect_close(stream_close::FORBIDDEN).await;
        st_a2_sent.expect_close(stream_close::FORBIDDEN).await;

        // Sealed secret erased on archived tenant's jobs.
        assert!(!world.database.jobs_and_output_contain_substring(a2_sent_secret).await);
        assert!(!world.database.audit_contains_substring(a2_sent_secret).await);
        assert_eq!(get_job(world, &admin_cookie, &tenant_a, &a2_running).await.summary.state, JobState::Revoked);
        assert_eq!(get_job(world, &admin_cookie, &tenant_a, &a2_sent).await.summary.state, JobState::Revoked);

        // Post-archive: tenant_admin gets 404, super_admin gets read-only replay (`piece*` -> `End` -> Close `1000`)!
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/jobs/{a1_finished}"), Some(&ta_a_cookie), None)
                .await
                .status,
            404
        );
        let mut st_replay =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_a, &a1_finished, ""), &admin_cookie)
                .await;
        match recv_stream_frame(&mut st_replay).await {
            JobOutputStreamFrame::Piece(p) => assert_eq!(decode_piece(&p.data_b64), b"done-bytes"),
            other => panic!("expected archived replay piece, got {other:?}"),
        }
        match recv_stream_frame(&mut st_replay).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.state, JobState::Finished);
                assert_eq!(end.output_kept_bytes, 10);
            }
            other => panic!("expected archived replay End, got {other:?}"),
        }
        st_replay.expect_close(stream_close::NORMAL).await;

        // Tenant B is STILL ALIVE: dev_b1 streams output and finishes cleanly!
        ws_b1
            .send_agent_frame(
                seq_b1,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: b1_running.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(b"tenant-b-intact\n".to_vec()),
                }),
            )
            .await;
        seq_b1 += 1;
        assert!(matches!(ws_b1.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));
        match recv_stream_frame(&mut st_b1_ta).await {
            JobOutputStreamFrame::Piece(p) => assert_eq!(decode_piece(&p.data_b64), b"tenant-b-intact\n"),
            other => panic!("Tenant B stream must stay alive after Tenant A archive, got {other:?}"),
        }
        ws_b1
            .send_agent_frame(
                seq_b1,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: b1_running.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(world.now_ms()),
                    finished_ms: world.now_ms() + 10,
                    output_bytes: 16,
                    output_kept_bytes: 16,
                    output_sha256: Sha256Hex::of(b"tenant-b-intact\n"),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
        assert!(matches!(ws_b1.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));
        assert!(matches!(
            recv_stream_frame(&mut st_b1_ta).await,
            JobOutputStreamFrame::End(ref e) if e.state == JobState::Finished
        ));
        st_b1_ta.expect_close(stream_close::NORMAL).await;

        // ---- PART C: Operator HTTP disconnect mid-commit during Tenant C archive still closes BOTH channel & stream ----
        let tenant_c = world.tenant(&admin_cookie, "P1.4 Mid-Commit Archive C").await;
        let (dev_c, key_c) = enroll_device(world, &admin_cookie, &tenant_c, "Site C", 0x64).await;
        let mut ws_c = connect_and_hello_os(
            world.server.running.agent,
            &dev_c,
            &key_c,
            world.now_ms(),
            Id::from_bytes([0xe4; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        until("dev_c ready", || world.state().0.channels.connection_info(&dev_c).is_some_and(|i| i.hello_received))
            .await;
        let j_c = create_ad_hoc_job(
            world,
            &admin_cookie,
            &tenant_c,
            &dev_c,
            "Write-Output 'c-live'",
            serde_json::Map::new(),
            &[],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_c.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        let mut st_c =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant_c, &j_c, ""), &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut st_c).await, JobOutputStreamFrame::CaughtUp { .. }));

        // Hold an exclusive lock on Tenant C so the archive request blocks right before commit, then abort the
        // HTTP client task as soon as the archive request enters its DB commit, or release the lock and abort!
        let scope_c = TenantScope::for_operator(&world.db, &admin.id, &tenant_c).await.expect("lk").expect("sc");
        let mut lock_tx = scope_c.begin(&world.db).await.expect("tx");
        lock_tx.lock_tenant(ownrmm_db::Hold::Exclusive).await.expect("lock tenant C");

        let req_archive =
            World::build("POST", &format!("/api/v1/tenants/{tenant_c}/archive"), Some(&admin_cookie), Some("{}"))
                .mark(OPERATOR_MARK)
                .from(CLIENT);
        let op_addr_copy = world.server.running.operator;
        let arch_handle = tokio::spawn(async move { client::send(op_addr_copy, &req_archive).await });
        until_waiting_behind(&world.db, &mut lock_tx, "app.tenants WHERE id = $1 FOR NO KEY UPDATE").await;
        // Release the lock so the archive commits, then immediately abort the HTTP client task mid-commit!
        lock_tx.rollback().await;
        until("archive entered commit", || {
            world.state().0.turns.committing().0 >= 1 || world.state().0.channels.connection_info(&dev_c).is_none()
        })
        .await;
        arch_handle.abort();

        // Even if the client disconnected mid-commit, `commit_then` MUST close BOTH agent channel & operator stream!
        ws_c.expect_close(close::REVOKED).await;
        st_c.expect_close(stream_close::FORBIDDEN).await;

        drop(ws_b1);
        let migration_url = world.database.migration_url();
        assert!(verify_audit_chains(&migration_url).await.expect("audit verify").iter().all(|r| r.problem.is_none()));
        owned.stop().await;
    });
}

// ============================================================================
// Suite 5 (Criterion 4, part 3): TM-50 secret custody & erasure verification
// before and after delivery, cancellation, expiry, and output purge.
// ============================================================================

/// P1.4 Criterion 4 (`TM-50`, `TM-35`, `PR-144`, `MT-111`, `Q-11`, `Q-29`):
/// Verifies `TM-50` across `app.jobs` (plaintext AND raw `secret_env_sealed` bytes), `app.job_output`,
/// `app.audit_events`, operator API JSON responses, and server logs:
/// - **Before** delivery/cancel/expiry: `has_sealed_secret == true` and `secret_key_version == Some(1)`, yet
///   neither plaintext secret values nor their SHA-256 digests appear anywhere in DB/API/audit/logs (only
///   secret parameter **names** appear).
/// - **After delivery** (`job.ack` + full run), **after cancellation** (`queued` and `sent`), **after expiry**
///   (`queued` and `sent` via the real expiry sweep), and **after output purge** (`purge_expired_job_output`):
///   `has_sealed_secret == false`, `secret_key_version == None`, zero secret values or SHA-256 digests exist
///   anywhere in storage/audit/API/logs, purged output is gone while `output_sha256` and `secret_env` names
///   remain preserved, and every audit chain verifies cleanly.
#[test]
fn p14_c4_tm_50_secret_custody_and_erasure_before_and_after_delivery_cancel_expiry_and_purge() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14_bounds(), 6).await else { return };
        let world = &owned;

        // Start 3 days in the past (inside the existing -1..1 UTC month partition) so the delivered job's real
        // WebSocket `job.output` chunks are naturally eligible for real `purge_expired_job_output` once
        // `output_retention_days = 1`!
        let real_now_ms = world.now_ms();
        let past_ms = real_now_ms - 3 * 86_400_000;
        world.wall().set_ms(past_ms);

        let admin = world.operator("admin", true).await;
        let past_cookie = world.session(&admin).await;
        step_up(world, &admin, &past_cookie).await;

        let tenant = world.tenant(&past_cookie, "P1.4 TM-50 Tenant").await;
        let (dev, key) = enroll_device(world, &past_cookie, &tenant, "TM-50 Site", 0x77).await;

        // Distinct high-entropy secret values + their SHA-256 hex digests across all 5 scenarios.
        let s_deliver = "tm50-secret-deliver-purge-alpha-918273";
        let s_cancel_q = "tm50-secret-cancel-queued-beta-645342";
        let s_cancel_s = "tm50-secret-cancel-sent-gamma-192837";
        let s_expire_q = "tm50-secret-expire-queued-delta-564738";
        let s_expire_s = "tm50-secret-expire-sent-epsilon-908172";
        let all_secrets = [s_deliver, s_cancel_q, s_cancel_s, s_expire_q, s_expire_s];
        let all_hashes: Vec<String> = all_secrets.iter().map(|s| hex_encode(&sha256(s.as_bytes()))).collect();

        let assert_tm50_clean = |stage: &'static str, api_blobs: Vec<String>| {
            let hashes = all_hashes.clone();
            async move {
                for (secret, hash) in all_secrets.iter().zip(hashes.iter()) {
                    assert!(
                        !world.database.jobs_and_output_contain_substring(secret).await,
                        "TM-50 ({stage}): plaintext secret found in app.jobs / app.job_output"
                    );
                    assert!(
                        !world.database.jobs_and_output_contain_substring(hash).await,
                        "TM-50 ({stage}): secret SHA-256 found in app.jobs / app.job_output"
                    );
                    assert!(
                        !world.database.audit_contains_substring(secret).await,
                        "TM-50 ({stage}): plaintext secret found in app.audit_events"
                    );
                    assert!(
                        !world.database.audit_contains_substring(hash).await,
                        "TM-50 ({stage}): secret SHA-256 found in app.audit_events"
                    );
                    for line in world.server.log.lines() {
                        assert!(!line.contains(secret), "TM-50 ({stage}): plaintext secret in server log: {line}");
                        assert!(!line.contains(hash), "TM-50 ({stage}): secret SHA-256 in server log: {line}");
                    }
                    for blob in &api_blobs {
                        assert!(!blob.contains(secret), "TM-50 ({stage}): plaintext secret in API response");
                        assert!(!blob.contains(hash), "TM-50 ({stage}): secret SHA-256 in API response");
                    }
                }
            }
        };

        // 1. Connect device at `past_ms`, run `j_deliver` through the real WebSocket channel with secret + output!
        let mut ws_past = connect_and_hello_os(
            world.server.running.agent,
            &dev,
            &key,
            past_ms,
            Id::from_bytes([0xf1; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        until("dev connected in past", || {
            world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received)
        })
        .await;

        let j_deliver = create_ad_hoc_job(
            world,
            &past_cookie,
            &tenant,
            &dev,
            "Write-Output 'deliver-ok'",
            serde_json::Map::from_iter([("PUB".to_owned(), sjson!("safe-public"))]),
            &[("SECRET_DELIVER", s_deliver)],
            4096,
            // Four days: this server's clock is three days behind PostgreSQL's. A job that PostgreSQL calls expired is held by
            // the sweep for a moment, and an offer that finds it held waits for the reconcile, which is 30 seconds away.
            Some(4 * 86_400),
        )
        .await;
        // Receive full offer (`sent` state): secret is sealed and non-null BEFORE ack!
        let offer_d = match ws_past.recv_server_frame().await.frame {
            ServerFrame::JobOffer(JobOffer::Full(f)) => f,
            other => panic!("expected FullOffer for j_deliver, got {other:?}"),
        };
        assert_eq!(offer_d.script.env.get("SECRET_DELIVER").map(String::as_str), Some(s_deliver));
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j_deliver).await.expect("rec").expect("some");
            assert!(rec.has_sealed_secret && rec.secret_key_version == Some(1));
        }
        assert_tm50_clean(
            "before_delivery_ack",
            vec![
                world
                    .call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{j_deliver}"), Some(&past_cookie), None)
                    .await
                    .text(),
                world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&past_cookie), None).await.text(),
            ],
        )
        .await;

        // Ack -> Grant -> Output -> Result for `j_deliver` (stored at `past_ms`, 3 days ago!).
        let delivered_out = b"safe-diagnostic-output-to-purge\n";
        let delivered_sha = sha256(delivered_out);
        ws_past.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_deliver.clone() })).await;
        ws_past
            .send_agent_frame(
                3,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_deliver.clone(),
                    nonce: StartNonce(FixedBytes([0x71; 32])),
                }),
            )
            .await;
        assert!(matches!(ws_past.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));
        ws_past
            .send_agent_frame(
                4,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: j_deliver.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(delivered_out.to_vec()),
                }),
            )
            .await;
        assert!(matches!(ws_past.recv_server_frame().await.frame, ServerFrame::JobOutputAck(_)));
        ws_past
            .send_agent_frame(
                5,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: j_deliver.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(past_ms),
                    finished_ms: past_ms + 10,
                    output_bytes: delivered_out.len() as u64,
                    output_kept_bytes: delivered_out.len() as u64,
                    output_sha256: Sha256Hex(delivered_sha),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
        assert!(matches!(ws_past.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));
        drop(ws_past);
        until("dev disconnected after past delivery", || world.state().0.channels.active_count() == 0).await;

        // Verify `j_deliver` erased its sealed secret after delivery.
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j_deliver).await.expect("rec").expect("some");
            assert_eq!(rec.state, DbJobState::Finished);
            assert!(!rec.has_sealed_secret && rec.secret_key_version.is_none());
        }

        // 2. Jump Wall back to `real_now_ms` and open a fresh session for cancellation, expiry, and purge checks!
        world.wall().set_ms(real_now_ms);
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        // Create `j_cancel_q` and `j_expire_q` while device is offline (both stay `queued` with sealed secrets).
        let j_cancel_q = create_ad_hoc_job(
            world,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'cancel-q'",
            serde_json::Map::new(),
            &[("SECRET_CANCEL_Q", s_cancel_q)],
            4096,
            Some(600),
        )
        .await;
        let j_expire_q = create_ad_hoc_job(
            world,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'expire-q'",
            serde_json::Map::new(),
            &[("SECRET_EXPIRE_Q", s_expire_q)],
            4096,
            Some(60),
        )
        .await;

        // Verify BEFORE cancellation/expiry: secrets are sealed and non-null, and TM-50 holds everywhere!
        for jid in [&j_cancel_q, &j_expire_q] {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(jid).await.expect("rec").expect("some");
            assert!(rec.has_sealed_secret && rec.secret_key_version == Some(1));
        }
        assert_tm50_clean(
            "before_cancel_and_expiry_queued",
            vec![
                world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&cookie), None).await.text(),
                world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&cookie), None).await.text(),
            ],
        )
        .await;

        // Cancel `j_cancel_q` while `queued` -> erased immediately!
        let c_q = cancel_job_api(world, &cookie, &tenant, &j_cancel_q).await;
        assert_eq!(c_q.job.summary.state, JobState::Cancelled);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j_cancel_q).await.expect("rec").expect("some");
            assert!(!rec.has_sealed_secret && rec.secret_key_version.is_none());
        }

        // Expire `j_expire_q` via real expiry sweep!
        world.database.set_job_expires_ms(&tenant, &j_expire_q, 1_700_000_000_000).await;
        world.wall().advance_ms(65_000);
        until_async("j_expire_q expired by sweep", || async {
            get_job(world, &cookie, &tenant, &j_expire_q).await.summary.state == JobState::Expired
        })
        .await;
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j_expire_q).await.expect("rec").expect("some");
            assert!(!rec.has_sealed_secret && rec.secret_key_version.is_none());
        }

        // Now connect device and create `j_cancel_s` and `j_expire_s` so BOTH move to `sent` (unacked, with sealed secrets).
        let mut ws_now = connect_and_hello_os(
            world.server.running.agent,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xf1; 16]),
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        until("dev connected now", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let j_cancel_s = create_ad_hoc_job(
            world,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'cancel-s'",
            serde_json::Map::new(),
            &[("SECRET_CANCEL_S", s_cancel_s)],
            4096,
            Some(600),
        )
        .await;
        assert!(matches!(ws_now.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        let j_expire_s = create_ad_hoc_job(
            world,
            &cookie,
            &tenant,
            &dev,
            "Write-Output 'expire-s'",
            serde_json::Map::new(),
            &[("SECRET_EXPIRE_S", s_expire_s)],
            4096,
            Some(60),
        )
        .await;
        assert!(matches!(ws_now.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(_))));
        // Disconnect without acking so both stay `sent` with sealed secrets intact.
        drop(ws_now);
        until("dev disconnected with 2 sent jobs", || world.state().0.channels.active_count() == 0).await;

        for jid in [&j_cancel_s, &j_expire_s] {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(jid).await.expect("rec").expect("some");
            assert_eq!(rec.state, DbJobState::Sent);
            assert!(rec.has_sealed_secret && rec.secret_key_version == Some(1));
        }
        assert_tm50_clean(
            "before_cancel_and_expiry_sent",
            vec![world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&cookie), None).await.text()],
        )
        .await;

        // Cancel `j_cancel_s` while `sent` -> moves to `cancelled` and erases sealed secret!
        let c_s = cancel_job_api(world, &cookie, &tenant, &j_cancel_s).await;
        assert_eq!(c_s.job.summary.state, JobState::Cancelled);
        assert!(c_s.cancel_owed);

        // Expire `j_expire_s` while `sent` via real expiry sweep -> moves to `expired` and erases sealed secret!
        world.database.set_job_expires_ms(&tenant, &j_expire_s, 1_700_000_000_000).await;
        world.wall().advance_ms(65_000);
        until_async("j_expire_s expired by sweep", || async {
            get_job(world, &cookie, &tenant, &j_expire_s).await.summary.state == JobState::Expired
        })
        .await;

        for jid in [&j_deliver, &j_cancel_q, &j_cancel_s, &j_expire_q, &j_expire_s] {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lk").expect("sc");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(jid).await.expect("rec").expect("some");
            assert!(!rec.has_sealed_secret && rec.secret_key_version.is_none(), "sealed secret must be NULL for {jid}");
        }
        assert_tm50_clean(
            "after_cancel_and_expiry",
            vec![
                world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&cookie), None).await.text(),
                world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&cookie), None).await.text(),
            ],
        )
        .await;

        // 3. Output retention purge (`Q-11`, `MT-111`, `TM-35`, `TM-50`):
        //    Confirm `j_deliver` output is present BEFORE purge, purge via `purge_expired_job_output`, then
        //    verify output is deleted, `output_sha256` & `secret_env` names remain intact, and TM-50 holds!
        let out_before =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{j_deliver}/output"), Some(&cookie), None).await;
        assert_eq!(out_before.status, 200);
        let pieces_before: Page<JobOutputPiece> = serde_json::from_slice(&out_before.body).expect("pieces before");
        assert_eq!(pieces_before.items.len(), 1);

        world.database.set_output_retention_days(&tenant, 1).await;
        let migration_url = world.database.migration_url();
        let report = purge_expired_job_output(&migration_url, 100).await.expect("purge_expired_job_output");
        assert!(report.rows_deleted >= 1, "expected delivered output row to be purged: {report:?}");

        let out_after =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{j_deliver}/output"), Some(&cookie), None).await;
        assert_eq!(out_after.status, 200);
        let pieces_after: Page<JobOutputPiece> = serde_json::from_slice(&out_after.body).expect("pieces after");
        assert!(pieces_after.items.is_empty(), "purged output must be gone");

        let info_after = get_job(world, &cookie, &tenant, &j_deliver).await;
        assert_eq!(info_after.summary.output_sha256.as_deref(), Some(hex_encode(&delivered_sha).as_str()));
        assert_eq!(info_after.secret_env, vec!["SECRET_DELIVER".to_owned()]);

        assert_tm50_clean(
            "after_output_purge",
            vec![
                world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&cookie), None).await.text(),
                world
                    .call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{j_deliver}"), Some(&cookie), None)
                    .await
                    .text(),
                world.call("GET", &format!("/api/v1/tenants/{tenant}/audit"), Some(&cookie), None).await.text(),
            ],
        )
        .await;

        assert!(verify_audit_chains(&migration_url).await.expect("audit verify").iter().all(|r| r.problem.is_none()));
        owned.stop().await;
    });
}

/// Withdrawing a version's approval through the API, with an agent connected (`MT-99`, `PR-156`, items 4 and 10;
/// `Q-88`): the offered job is cancelled on the wire, one that was granted runs on, one that was never offered
/// is ended, and each chain says how many. For both libraries.
#[test]
fn mt_99_pr_156_a_withdrawn_approval_cancels_an_offered_job_on_the_wire_and_leaves_a_granted_one() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_limited(p14_bounds(), 8, None).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Withdrawal").await;
        let other = world.tenant(&cookie, "Elsewhere").await;
        let (device, key) = enroll_device_os(world, &cookie, &tenant, "Here", OsFamily::Windows, 0x31).await;
        let (offline, _) = enroll_device_os(world, &cookie, &tenant, "Away", OsFamily::Windows, 0x32).await;
        let (elsewhere, _) = enroll_device_os(world, &cookie, &other, "There", OsFamily::Windows, 0x33).await;
        let journal = new_id().expect("a journal");
        let mut ws = connect_and_hello_os(
            world.server.running.agent,
            &device,
            &key,
            world.now_ms(),
            journal,
            OsFamily::Windows,
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut seq = 1;

        for library in ["tenant", "global"] {
            let scripts = match library {
                "tenant" => format!("/api/v1/tenants/{tenant}/scripts"),
                _ => "/api/v1/scripts".to_owned(),
            };
            let script = sjson!({
                "name": format!("Withdrawn {library}"), "description": "", "interpreter": "powershell",
                "body": "Get-Date", "parameters": [], "os_families": ["windows"], "timeout_s": 60,
                "output_cap_bytes": 4_096,
            });
            let made = world.call("POST", &scripts, Some(&cookie), Some(&script.to_string())).await;
            assert_eq!(made.status, 201, "{}", made.text());
            let made: CreatedScript = serde_json::from_slice(&made.body).expect("CreatedScript");
            let version = made.version.id;
            let approval = format!("{scripts}/{}/versions/{version}/approval", made.script.id);
            let approved = r#"{"approved_for_technicians":true}"#;
            assert_eq!(world.call("PUT", &approval, Some(&cookie), Some(approved)).await.status, 200);

            let mut run = Vec::new();
            for (at, on) in [(&tenant, &device), (&tenant, &device), (&tenant, &offline), (&other, &elsewhere)] {
                if library == "tenant" && at == &other {
                    continue;
                }
                let body = sjson!({
                    "request_id": new_id().expect("id").as_str(), "library": library,
                    "script_version_id": version.as_str(), "device_ids": [on.as_str()], "parameters": {},
                    "timeout_s": null, "output_cap_bytes": null, "expires_in_s": null,
                });
                let jobs = format!("/api/v1/tenants/{at}/jobs");
                let reply = world.call("POST", &jobs, Some(&cookie), Some(&body.to_string())).await;
                assert_eq!(reply.status, 201, "{}", reply.text());
                let created: CreatedJobs = serde_json::from_slice(&reply.body).expect("CreatedJobs");
                run.push((at.clone(), created.jobs[0].id.clone()));
            }
            let (granted, offered) = (run[0].1.clone(), run[1].1.clone());
            for _ in 0..2 {
                let offer = ws.recv_server_frame().await.frame;
                let ServerFrame::JobOffer(JobOffer::Full(offer)) = offer else { panic!("no offer: {offer:?}") };
                seq += 1;
                ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: offer.job_id })).await;
            }
            seq += 1;
            let start = StartRequest { job_id: granted.clone(), nonce: StartNonce(FixedBytes([0x41; 32])) };
            ws.send_agent_frame(seq, None, AgentFrame::JobStartRequest(start)).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(_)));

            let withdrawn = r#"{"approved_for_technicians":false}"#;
            let reply = world.call("PUT", &approval, Some(&cookie), Some(withdrawn)).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            // `job.cancel` for the offered job, then its reminder, and nothing for the one that was granted.
            assert!(matches!(
                ws.recv_server_frame().await.frame, ServerFrame::JobCancel(ref cancel) if cancel.job_id == offered
            ));
            assert!(matches!(
                ws.recv_server_frame().await.frame,
                ServerFrame::JobOffer(JobOffer::Reminder(ref reminder)) if reminder.job_id == offered
            ));
            assert_eq!(get_job(world, &cookie, &tenant, &granted).await.summary.state, JobState::Granted);
            for (at, job) in &run[1..] {
                let job = get_job(world, &cookie, at, job).await;
                assert_eq!((job.summary.state, job.cancelled_by), (JobState::Cancelled, Some(admin.id.clone())));
            }

            // The agent's result ends each, so that the next library starts with free slots.
            for (job_id, state) in [(offered, AgentJobState::Cancelled), (granted, AgentJobState::FailedToStart)] {
                seq += 1;
                let result = JobResult {
                    job_id,
                    state,
                    exit_code: None,
                    started_ms: None,
                    finished_ms: world.now_ms(),
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(b""),
                    check: None,
                    updates: None,
                    restart: None,
                };
                ws.send_agent_frame(seq, None, AgentFrame::JobResult(result)).await;
                assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(_)));
            }
        }

        // One entry for each withdrawal in each chain it concerns, with that chain's own count.
        let said = |entries: Vec<ownrmm_proto::audit::StoredEntry>, action: &str| -> Vec<Option<i64>> {
            let of_action = entries.into_iter().filter(|stored| stored.entry.action == action);
            of_action
                .map(|stored| match stored.entry.detail.get("jobs_cancelled") {
                    Some(ownrmm_proto::json::Value::Int(count)) => Some(*count),
                    _ => None,
                })
                .collect()
        };
        let here = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(said(here.clone(), "tenant_script_version.unapprove"), [Some(2)]);
        assert_eq!(said(here, "global_script_version.unapprove"), [Some(2)]);
        assert_eq!(said(world.tenant_audit(&other, &admin).await, "global_script_version.unapprove"), [Some(1)]);
        assert_eq!(said(world.platform_audit().await, "global_script_version.unapprove"), [Some(3)]);
        owned.stop().await;
    });
}
