//! Real-socket integration tests for `P1.3f`: `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/revoke`
//! and `POST /api/v1/tenants/{tenant_id}/archive` (`docs/spec/threat-model.md`, TM-6, TM-23, TM-24, TM-32;
//! `docs/spec/protocol.md`, PR-35, PR-49, PR-110 to PR-112, PR-134, PR-139, PR-144, PR-160;
//! `docs/spec/multi-tenancy.md`, MT-7, MT-39, MT-71, MT-95, MT-97, MT-98, MT-100 to MT-106; Q-78, Q-79).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::PlatformTx;
use ownrmm_db::{
    DuplicateIdentityEvent, DuplicateTrigger, Hold, JobState, NewJob, Role, TenantScope, seal_job_secret_env,
};
use ownrmm_proto::api::{
    ArchivedTenant, CreatedEnrollmentToken, DeviceInfo, EnrollmentTokenInfo, Page, SessionInfo, SiteInfo, TenantSummary,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::{AgentFrame, Auth, Challenge, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{Arch, FixedBytes, Id, OsFamily, Sha256Hex, Version, sha256};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::job::{AgentJobState, Interpreter, JobAck, JobResult, JobStatus, StartNonce, StartRequest};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::authority::{flight, landed, operator_request, until, until_waiting_at};
use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::{PATIENCE, Payload, Reply, hold, request};
use super::world::{World, actions, detail_of};
use super::*;
use crate::channel::HandshakeHookPoint;
use crate::enroll::EnrollHookPoint;
use crate::ratelimit::Rule;
use crate::room::Stage;

const PROOF_MS: u64 = 300_000;

fn generous_bounds() -> Bounds {
    let roomy = Rule { limit: 100_000, window_ms: 60_000 };
    Bounds {
        health_timeout: Bounds::default().health_timeout,
        operator_requests: roomy,
        enroll_requests: roomy,
        agent_requests: roomy,
        channel_upgrades: roomy,
        ..roomy_bounds()
    }
}

fn sealing_keys() -> SealingKeys {
    SealingKeys::parse(SEALING_KEYS).expect("sealing keys")
}

async fn create_site_and_token(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site_name: &str,
    max_uses: u32,
) -> (SiteInfo, CreatedEnrollmentToken) {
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
            Some(&sjson!({ "site_id": site.id.as_str(), "lifetime_s": 3600, "max_uses": max_uses }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "{}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    (site, created)
}

async fn post_enroll(world: &World, key: &SigningKey, token_text: &str, hostname: &str, from: &str) -> Reply {
    let token = EnrollmentToken::parse(token_text).expect("valid token");
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("version"),
        time_ms: world.now_ms(),
    };
    let body = build_enroll_request(key, &token, facts).expect("enroll request");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(from)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    world.server.send(Listener::Agent, &req).await
}

async fn connect_and_hello(world: &World, device_id: &Id, key: &SigningKey, from: &str) -> TestWsClient {
    let addr = world.server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, from, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    // Omit `job.start-grant` so P1.4e live dispatch does not mutate the deterministic seeded job states or
    // interleave unsolicited `JobOffer::Full` frames ahead of `HeartbeatAck` / `Close(4403)` (`PR-149`).
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
    until("hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    ws
}

async fn assert_heartbeat_ok(ws: &mut TestWsClient, seq: u64, now_ms: u64) {
    ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(now_ms))).await;
    let reply = ws.recv_server_frame().await;
    assert_eq!(reply.re, Some(seq));
    assert!(matches!(reply.frame, ServerFrame::HeartbeatAck(_)), "expected HeartbeatAck, got {:?}", reply.frame);
}

async fn expect_handshake_close(world: &World, device_id: &Id, key: &SigningKey, from: &str, expected_code: u16) {
    let addr = world.server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, from, SUBPROTOCOL_V1).await;
    let challenge_bytes = ws.expect_text().await;
    let challenge = Challenge::decode(&challenge_bytes).expect("Challenge");
    let auth_bytes =
        Auth::build(key, device_id, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
            .expect("Auth");
    ws.send_text(&auth_bytes).await;
    let _ = ws.expect_close(expected_code).await;
}

/// Inserts 6 jobs on `device` in the 5 non-final states (`queued`, `sent`, `acknowledged`, `granted`,
/// `running`) plus 1 `finished` job, attaching a sealed secret parameter to the `queued` and `sent` jobs so
/// tests verify `secret_env_sealed` / `secret_key_version` erasure (PR-144) and `finished` preservation.
async fn seed_jobs_in_all_states(world: &World, tenant: &Id, device: &Id, author: &Id) -> BTreeMap<&'static str, Id> {
    let keys = sealing_keys();
    let scope = TenantScope::for_operator(&world.db, author, tenant).await.expect("lookup").expect("scope");
    let now_ms = world.now_ms();
    let make_new_job = |id: &Id, nonce_byte: u8, with_secret: bool| -> NewJob {
        let (secret_env, secret_env_sealed) = if with_secret {
            let map = BTreeMap::from([("API_SECRET".to_owned(), format!("super-secret-{nonce_byte}"))]);
            let sealed = seal_job_secret_env(&keys, id, [nonce_byte; 24], &map).expect("seal secret");
            (vec!["API_SECRET".to_owned()], Some(sealed))
        } else {
            (Vec::new(), None)
        };
        NewJob {
            id: id.clone(),
            device: device.clone(),
            author: author.clone(),
            tenant_script_version: None,
            global_script_version: None,
            interpreter: Interpreter::Powershell,
            body: "Write-Output 'ok'".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secret_env,
            secret_env_sealed,
            timeout_s: 60,
            output_cap_bytes: 4096,
            created_ms: now_ms,
            expires_ms: now_ms + 3_600_000,
            request_id: None,
            request_fingerprint: None,
        }
    };

    let id_finished = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let id_running = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let id_granted = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
    let id_acked = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
    let id_sent = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
    let id_queued = Id::from_bytes([0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6]);

    // 1. Enqueue & drive `finished` first so it frees one of the 4 active slots.
    {
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.enqueue_job(&make_new_job(&id_finished, 1, false)).await.expect("enqueue finished");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let _ = tx.claim_queued_jobs(device, 1, now_ms + 1, &keys).await.expect("claim");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.record_job_ack(device, &JobAck::Accepted { job_id: id_finished.clone() }, now_ms + 2).await.expect("ack");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let _ = tx
            .request_job_start(
                device,
                &StartRequest { job_id: id_finished.clone(), nonce: StartNonce(FixedBytes([0x01; 32])) },
                now_ms + 3,
            )
            .await
            .expect("grant");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.record_job_result(
            device,
            &JobResult {
                job_id: id_finished.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now_ms + 4),
                finished_ms: now_ms + 5,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex(sha256(b"")),
                check: None,
                updates: None,
                restart: None,
            },
            now_ms + 5,
        )
        .await
        .expect("result");
        tx.commit().await.expect("commit");
    }

    // 2. Enqueue the 4 active-slot jobs (`running`, `granted`, `acknowledged`, `sent`), then claim all 4.
    {
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.enqueue_job(&make_new_job(&id_running, 2, false)).await.expect("enqueue running");
        tx.enqueue_job(&make_new_job(&id_granted, 3, false)).await.expect("enqueue granted");
        tx.enqueue_job(&make_new_job(&id_acked, 4, false)).await.expect("enqueue acked");
        tx.enqueue_job(&make_new_job(&id_sent, 5, true)).await.expect("enqueue sent");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let claimed = tx.claim_queued_jobs(device, 4, now_ms + 10, &keys).await.expect("claim 4");
        assert_eq!(claimed.claimed.len(), 4);
        tx.commit().await.expect("commit");

        for (jid, nonce_b) in [(&id_running, 0x02_u8), (&id_granted, 0x03), (&id_acked, 0x04)] {
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.record_job_ack(device, &JobAck::Accepted { job_id: jid.clone() }, now_ms + 11).await.expect("ack");
            tx.commit().await.expect("commit");
            if jid == &id_running || jid == &id_granted {
                let mut tx = scope.begin(&world.db).await.expect("tx");
                tx.lock_tenant(Hold::Shared).await.expect("lock");
                let _ = tx
                    .request_job_start(
                        device,
                        &StartRequest { job_id: jid.clone(), nonce: StartNonce(FixedBytes([nonce_b; 32])) },
                        now_ms + 12,
                    )
                    .await
                    .expect("grant");
                tx.commit().await.expect("commit");
            }
        }
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.record_job_status(
            device,
            &JobStatus { job_id: id_running.clone(), state: AgentJobState::Running, started_ms: now_ms + 13 },
            now_ms + 13,
        )
        .await
        .expect("running");
        tx.commit().await.expect("commit");
    }

    // 3. Enqueue a 5th unfinished job that remains `queued` with a sealed secret parameter.
    {
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.enqueue_job(&make_new_job(&id_queued, 6, true)).await.expect("enqueue queued");
        tx.commit().await.expect("commit");
    }

    BTreeMap::from([
        ("finished", id_finished),
        ("running", id_running),
        ("granted", id_granted),
        ("acknowledged", id_acked),
        ("sent", id_sent),
        ("queued", id_queued),
    ])
}

/// PR-110, PR-111, PR-139, PR-144, PR-160, TM-6, TM-23, TM-24, TM-32, MT-71, MT-102:
/// Revoking a device via `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/revoke` demands fresh step-up,
/// closes both active and superseded connections immediately with `4403`, ends all 5 non-final job states as
/// `revoked` with sealed secrets erased while preserving finished jobs, blocks reconnect (`4403`) and
/// re-enrollment (`403`), writes exact `+1` `device.revoke` audit entry (`+0` on repeat), and leaves another
/// tenant untouched.
#[test]
fn pr_110_pr_111_tm_6_mt_102_revoke_device_end_to_end_live_channel_jobs_secrets_and_other_tenant() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(generous_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let tech = world.operator("tech", false).await;
        let outsider = world.operator("outsider", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Revoke Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Revoke Tenant B").await;
        world.give(&tenant_a, &admin, &ta, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &tech, Role::Technician).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        let (site_a, tok_a) = create_site_and_token(world, &admin_cookie, &tenant_a, "Site A", 10).await;
        let (_, tok_b) = create_site_and_token(world, &admin_cookie, &tenant_b, "Site B", 10).await;

        // Enroll two devices in tenant A (one normal live channel, one with a displaced connection in its
        // 5-second ping probe window) and one device in tenant B.
        let key_a1 = SigningKey::from_seed(KeyFamily::Device, &[0xa1; 32]);
        let r_a1 = post_enroll(world, &key_a1, &tok_a.token, "win11-a1", "198.51.100.11").await;
        assert_eq!(r_a1.status, 200, "{}", r_a1.text());
        let dev_a1 = EnrollResponse::decode(&r_a1.body).expect("EnrollResponse").device_id;

        let key_a2 = SigningKey::from_seed(KeyFamily::Device, &[0xa2; 32]);
        let r_a2 = post_enroll(world, &key_a2, &tok_a.token, "win11-a2", "198.51.100.12").await;
        assert_eq!(r_a2.status, 200, "{}", r_a2.text());
        let dev_a2 = EnrollResponse::decode(&r_a2.body).expect("EnrollResponse").device_id;

        let key_b1 = SigningKey::from_seed(KeyFamily::Device, &[0xb1; 32]);
        let r_b1 = post_enroll(world, &key_b1, &tok_b.token, "win11-b1", "198.51.100.21").await;
        assert_eq!(r_b1.status, 200, "{}", r_b1.text());
        let dev_b1 = EnrollResponse::decode(&r_b1.body).expect("EnrollResponse").device_id;

        // Open real WebSocket channels for dev_a1, dev_a2 (plus a displaced connection in its 5s probe window),
        // and dev_b1.
        let mut ws_a1 = connect_and_hello(world, &dev_a1, &key_a1, "198.51.100.11").await;
        let mut ws_a2_old = connect_and_hello(world, &dev_a2, &key_a2, "198.51.100.12").await;
        let mut ws_a2_new = connect_and_hello(world, &dev_a2, &key_a2, "198.51.100.13").await;
        // Consume the server's 5-second Ping probe on ws_a2_old without answering so it remains superseded!
        assert!(matches!(ws_a2_old.recv().await, ClientWsEvent::Ping(_)), "displaced connection receives ping probe");
        assert_eq!(world.state().0.channels.superseded_count(), 1);
        let mut ws_b1 = connect_and_hello(world, &dev_b1, &key_b1, "198.51.100.21").await;

        // Mark devices connected in DB via presence_flush so we prove revoke clears `connected = false`.
        let epoch = cross_tenant::take_presence_epoch(&world.db).await.expect("epoch");
        let now_ms = world.now_ms();
        let flushed = cross_tenant::presence_flush(
            &world.db,
            epoch,
            &[
                Presence { tenant: tenant_a.clone(), device: dev_a1.clone(), seen_ms: now_ms, connected: true },
                Presence { tenant: tenant_b.clone(), device: dev_b1.clone(), seen_ms: now_ms, connected: true },
            ],
        )
        .await
        .expect("flush");
        assert_eq!(flushed, 2);

        // Seed all 6 job states on dev_a1 (5 unfinished + 1 finished) and 1 queued job on dev_b1.
        let jobs_a1 = seed_jobs_in_all_states(world, &tenant_a, &dev_a1, &admin.id).await;
        let job_b1 = Id::from_bytes([0x22; 16]);
        {
            let scope_b =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_b).await.expect("lookup").expect("scope");
            let mut tx = scope_b.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.enqueue_job(&NewJob {
                id: job_b1.clone(),
                device: dev_b1.clone(),
                author: admin.id.clone(),
                tenant_script_version: None,
                global_script_version: None,
                interpreter: Interpreter::Powershell,
                body: "Write-Output 'b'".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 4096,
                created_ms: now_ms,
                expires_ms: now_ms + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("enqueue b1");
            tx.commit().await.expect("commit");
        }

        // Refusals before valid revoke: stale proof (403 step_up_required), technician (403), outsider (404),
        // foreign device_id (404), invalid JSON body (400). None may close ws_a1 or write an audit entry.
        let path_a1 = format!("/api/v1/tenants/{tenant_a}/devices/{dev_a1}/revoke");
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();

        let ta_stale = world.session(&ta).await;
        world.wall().advance_ms(PROOF_MS);
        let r = world.call("POST", &path_a1, Some(&ta_stale), Some("{}")).await;
        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));

        let tech_fresh = world.session(&tech).await;
        let r = world.call("POST", &path_a1, Some(&tech_fresh), Some("{}")).await;
        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));

        let outsider_fresh = world.session(&outsider).await;
        let r = world.call("POST", &path_a1, Some(&outsider_fresh), Some("{}")).await;
        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));

        let ta_fresh = world.session(&ta).await;
        let foreign = world
            .call("POST", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_b1}/revoke"), Some(&ta_fresh), Some("{}"))
            .await;
        assert_eq!((foreign.status, error_code(&foreign).as_str()), (404, "not_found"));

        let bad_body = world.call("POST", &path_a1, Some(&ta_fresh), Some(r#"{"extra":1}"#)).await;
        assert_eq!((bad_body.status, error_code(&bad_body).as_str()), (400, "bad_request"));

        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);
        assert_heartbeat_ok(&mut ws_a1, 2, world.now_ms()).await;

        // Valid revoke of dev_a1 by tenant_admin with fresh step-up.
        let started = Instant::now();
        let revoked_reply = world.call("POST", &path_a1, Some(&ta_fresh), Some("{}")).await;
        assert_eq!(revoked_reply.status, 200, "{}", revoked_reply.text());
        let info: DeviceInfo = serde_json::from_slice(&revoked_reply.body).expect("DeviceInfo");
        assert_eq!(info.id, dev_a1);
        assert_eq!(info.site_id, site_a.id);
        // PR-66: the name that it gave in its `hello`, and no longer the one it enrolled with.
        assert_eq!(info.hostname.as_deref(), Some("lab-win11-01"));
        assert!(!info.connected, "MT-102/MT-105: revoke clears connected");
        assert!(info.revoked_ms.is_some());
        assert_eq!(info.enrollment_token_id, Some(tok_a.enrollment_token.id.clone()));
        assert_eq!(info.last_protocol_version, Some(1));

        // Channel closes IMMEDIATELY with 4403 (PR-110), not on a timer.
        let _ = ws_a1.expect_close(close::REVOKED).await;
        assert!(started.elapsed() < Duration::from_secs(2), "revocation close must be immediate");
        until("dev_a1 unregistered", || world.state().0.channels.connection_info(&dev_a1).is_none()).await;

        // Every unfinished job ended as `revoked` with secrets erased; finished job stayed `finished`.
        {
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope_a.begin_read(&world.db).await.expect("read tx");
            for state_name in ["queued", "sent", "acknowledged", "granted", "running"] {
                let rec = tx.job_record(&jobs_a1[state_name]).await.expect("job").expect("exists");
                assert_eq!(rec.state, JobState::Revoked, "{state_name} must become revoked");
                assert!(rec.finished_ms.is_some(), "{state_name} finished_ms");
                assert!(!rec.has_sealed_secret, "PR-144: {state_name} secret_env_sealed erased");
                assert_eq!(rec.secret_key_version, None, "PR-144: {state_name} secret_key_version erased");
                assert!(!rec.restore_reconcile_needed);
            }
            let fin = tx.job_record(&jobs_a1["finished"]).await.expect("finished").expect("exists");
            assert_eq!(fin.state, JobState::Finished, "finished job must remain finished");
        }

        // Exact +1 `device.revoke` entry in tenant A's chain, +0 in platform chain.
        let chain_a = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(chain_a.len(), audit_before + 1);
        let last = chain_a.last().expect("entry");
        assert_eq!(last.entry.action, "device.revoke");
        assert_eq!(last.entry.actor, AuditActor::Operator(ta.id.clone()));
        assert_eq!(last.entry.target, Some(("device".to_owned(), Some(dev_a1.clone()))));
        assert_eq!(detail_of(last, "site_id"), Some(site_a.id.as_str()));
        assert_eq!(last.entry.detail.get("jobs_revoked"), Some(&ownrmm_proto::json::Value::Int(5)));

        // Repeat revoke on already-revoked device -> 200 OK, 0 new audit entries (MT-72, MT-102).
        let repeat = world.call("POST", &path_a1, Some(&ta_fresh), Some("{}")).await;
        assert_eq!(repeat.status, 200, "{}", repeat.text());
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before + 1);

        // Reconnect denied with 4403 (PR-49, PR-111) and key cannot enroll again (PR-36, PR-111); the
        // refused re-enrollment on an active token writes one `device.enroll_refused` (PR-125).
        expect_handshake_close(world, &dev_a1, &key_a1, "198.51.100.11", close::REVOKED).await;
        let re_enroll = post_enroll(world, &key_a1, &tok_a.token, "win11-a1", "198.51.100.11").await;
        assert_eq!(re_enroll.status, 403, "revoked key must never re-enroll: {}", re_enroll.text());
        let after_re_enroll = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(after_re_enroll.last().expect("refusal entry").entry.action, "device.enroll_refused");

        // Revoking dev_a2 closes BOTH the active connection AND the superseded connection in its 5s probe
        // window immediately with 4403 (PR-160, MT-105).
        let admin_fresh = world.session(&admin).await;
        let path_a2 = format!("/api/v1/tenants/{tenant_a}/devices/{dev_a2}/revoke");
        let r_a2_rev = world.call("POST", &path_a2, Some(&admin_fresh), Some("{}")).await;
        assert_eq!(r_a2_rev.status, 200, "{}", r_a2_rev.text());
        let _ = ws_a2_new.expect_close(close::REVOKED).await;
        let _ = ws_a2_old.expect_close(close::REVOKED).await;
        until("dev_a2 active and superseded cleared", || {
            world.state().0.channels.connection_info(&dev_a2).is_none()
                && world.state().0.channels.superseded_count() == 0
        })
        .await;

        // MT-102: a revoke request on an already-revoked device that still has a stale live channel returns
        // 200, writes 0 new audit entries, AND closes that stale live channel with 4403.
        let key_a3 = SigningKey::from_seed(KeyFamily::Device, &[0xa3; 32]);
        let r_a3 = post_enroll(world, &key_a3, &tok_a.token, "win11-a3", "198.51.100.14").await;
        assert_eq!(r_a3.status, 200, "{}", r_a3.text());
        let dev_a3 = EnrollResponse::decode(&r_a3.body).expect("EnrollResponse").device_id;
        let mut ws_a3 = connect_and_hello(world, &dev_a3, &key_a3, "198.51.100.14").await;
        {
            // Revoke directly in DB without signalling ChannelRegistry, simulating a stale channel.
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope_a.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let _ = tx.revoke_device(&dev_a3, world.now_ms()).await.expect("db revoke");
            tx.commit().await.expect("commit");
        }
        let audit_before_stale = world.tenant_audit(&tenant_a, &admin).await.len();
        let stale_rev = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a3}/revoke"),
                Some(&admin_fresh),
                Some("{}"),
            )
            .await;
        assert_eq!(stale_rev.status, 200, "{}", stale_rev.text());
        assert_eq!(
            world.tenant_audit(&tenant_a, &admin).await.len(),
            audit_before_stale,
            "already-revoked device writes 0 audit entries"
        );
        let _ = ws_a3.expect_close(close::REVOKED).await;

        // Tenant B is completely unaffected: dev_b1 stays connected and its job stays queued.
        assert_heartbeat_ok(&mut ws_b1, 2, world.now_ms()).await;
        {
            let scope_b =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_b).await.expect("lookup").expect("scope");
            let mut tx = scope_b.begin_read(&world.db).await.expect("read");
            let rec_b = tx.job_record(&job_b1).await.expect("job b").expect("exists");
            assert_eq!(rec_b.state, JobState::Queued);
        }

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        drop(ws_b1);
        owned.stop().await;
    });
}

/// MT-7, MT-39, MT-71, MT-97, MT-100, MT-102, MT-105, MT-106, TM-6, TM-23, TM-24, TM-32, PR-49, PR-112, PR-160:
/// Archiving one of two tenants via `POST /api/v1/tenants/{tenant_id}/archive` requires `super_admin` + fresh
/// step-up, closes every active and superseded channel in the tenant at once with `4403`, revokes all tokens
/// and devices, ends all unfinished jobs (erasing secrets), clears pending alert deliveries, writes one
/// counting entry in both chains, denies reconnects with `4403` (including previously offline devices), keeps
/// history read-only for `super_admin` while hiding it (`404`) from tenant roles, excludes the tenant from
/// sweeps, and leaves the other tenant completely unaffected.
#[test]
fn mt_97_mt_7_mt_39_tm_6_archive_tenant_end_to_end_channels_tokens_jobs_alerts_readonly_and_other_tenant() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(generous_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let auditor = world.operator("auditor", false).await;
        let outsider = world.operator("outsider", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Archive Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Archive Tenant B").await;
        world.give(&tenant_a, &admin, &ta, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        let (site_a, tok_a1) = create_site_and_token(world, &admin_cookie, &tenant_a, "HQ A", 10).await;
        let (_, tok_a2) = create_site_and_token(world, &admin_cookie, &tenant_a, "Branch A", 10).await;
        let (_, tok_b) = create_site_and_token(world, &admin_cookie, &tenant_b, "HQ B", 10).await;

        // Enroll 3 devices in tenant A:
        // - dev_a_online: live channel with 5 unfinished + 1 finished job
        // - dev_a_displaced: active channel + superseded channel in 5s probe window
        // - dev_a_offline: never connects before archive; tests MT-7/MT-39/PR-112 offline reconnect -> 4403
        let key_a1 = SigningKey::from_seed(KeyFamily::Device, &[0x31; 32]);
        let dev_a_online =
            EnrollResponse::decode(&post_enroll(world, &key_a1, &tok_a1.token, "a-online", "198.51.100.31").await.body)
                .expect("enroll")
                .device_id;
        let key_a2 = SigningKey::from_seed(KeyFamily::Device, &[0x32; 32]);
        let dev_a_displaced = EnrollResponse::decode(
            &post_enroll(world, &key_a2, &tok_a1.token, "a-displaced", "198.51.100.32").await.body,
        )
        .expect("enroll")
        .device_id;
        let key_a3 = SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]);
        let dev_a_offline = EnrollResponse::decode(
            &post_enroll(world, &key_a3, &tok_a2.token, "a-offline", "198.51.100.33").await.body,
        )
        .expect("enroll")
        .device_id;

        // Enroll 1 device in tenant B.
        let key_b = SigningKey::from_seed(KeyFamily::Device, &[0x41; 32]);
        let dev_b =
            EnrollResponse::decode(&post_enroll(world, &key_b, &tok_b.token, "b-online", "198.51.100.41").await.body)
                .expect("enroll")
                .device_id;

        let mut ws_a1 = connect_and_hello(world, &dev_a_online, &key_a1, "198.51.100.31").await;
        let mut ws_a2_old = connect_and_hello(world, &dev_a_displaced, &key_a2, "198.51.100.32").await;
        let mut ws_a2_new = connect_and_hello(world, &dev_a_displaced, &key_a2, "198.51.100.34").await;
        assert!(matches!(ws_a2_old.recv().await, ClientWsEvent::Ping(_)));
        let mut ws_b = connect_and_hello(world, &dev_b, &key_b, "198.51.100.41").await;

        // Seed 5 unfinished + 1 finished jobs on dev_a_online, plus a pending alert delivery in tenant A.
        // Hold the active delivery worker paused while this test manually tests `x_due_alert_delivery` leases.
        world.server.running.state.0.delivery.set_paused(true);
        let jobs_a1 = seed_jobs_in_all_states(world, &tenant_a, &dev_a_online, &admin.id).await;
        {
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope_a.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let _ = tx
                .record_duplicate_identity(&DuplicateIdentityEvent {
                    alert_id: Id::from_bytes([0x55; 16]),
                    device_id: dev_a_online.clone(),
                    trigger: DuplicateTrigger::LivePong,
                    replacements_in_window: 1,
                    new_session_id: Id::from_bytes([0x56; 16]),
                    previous_session_id: Id::from_bytes([0x57; 16]),
                    // Earlier than PostgreSQL `now()` so MT-93's `due_alert_delivery` sweep sees it due at once.
                    now_ms: 1_700_000_000_000,
                })
                .await
                .expect("record alert");
            tx.commit().await.expect("commit alert");
        }
        // Take a pre-archive sweep lease on that alert to verify MT-97 lease recheck after archive.
        let pre_archive_claimed = cross_tenant::due_alert_delivery(&world.db, 10).await.expect("sweep alert");
        assert_eq!(pre_archive_claimed.len(), 1);
        assert_eq!(pre_archive_claimed[0].tenant, tenant_a);

        // Non-super_admin gets 403 permission_denied for EVERY tenant_id (existing, foreign, unknown, malformed).
        let ta_fresh = world.session(&ta).await;
        let outsider_fresh = world.session(&outsider).await;
        for cookie in [&ta_fresh, &outsider_fresh] {
            for target in [tenant_a.as_str(), tenant_b.as_str(), "00000000-0000-4000-8000-000000000000", "not-a-uuid"] {
                let r =
                    world.call("POST", &format!("/api/v1/tenants/{target}/archive"), Some(cookie), Some("{}")).await;
                assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "{target}");
            }
        }

        // Super_admin with stale proof gets 403 step_up_required.
        let admin_stale = world.session(&admin).await;
        world.wall().advance_ms(PROOF_MS);
        let r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_stale), Some("{}")).await;
        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));

        // Archive tenant A with fresh super_admin session.
        let admin_fresh = world.session(&admin).await;
        let tenant_a_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let platform_before = world.platform_audit().await.len();
        let started = Instant::now();
        let archive_reply =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_fresh), Some("{}")).await;
        assert_eq!(archive_reply.status, 200, "{}", archive_reply.text());
        let archived: ArchivedTenant = serde_json::from_slice(&archive_reply.body).expect("ArchivedTenant");
        assert_eq!(archived.tenant.id, tenant_a);
        assert!(archived.tenant.archived);
        assert_eq!(archived.tenant.role, ownrmm_proto::api::Role::SuperAdmin);
        assert_eq!(archived.tokens_revoked, 2);
        assert_eq!(archived.devices_revoked, 3);
        assert_eq!(archived.jobs_revoked, 5);

        // Every active and superseded channel of tenant A closes immediately with 4403.
        let _ = ws_a1.expect_close(close::REVOKED).await;
        let _ = ws_a2_new.expect_close(close::REVOKED).await;
        let _ = ws_a2_old.expect_close(close::REVOKED).await;
        assert!(started.elapsed() < Duration::from_secs(2));

        // Exact +1 counting `tenant.archive` entry in BOTH chains (MT-97, MT-106).
        let chain_a = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(chain_a.len(), tenant_a_before + 1);
        let ta_entry = chain_a.last().expect("tenant archive entry");
        assert_eq!(ta_entry.entry.action, "tenant.archive");
        assert_eq!(ta_entry.entry.detail.get("tokens_revoked"), Some(&ownrmm_proto::json::Value::Int(2)));
        assert_eq!(ta_entry.entry.detail.get("devices_revoked"), Some(&ownrmm_proto::json::Value::Int(3)));
        assert_eq!(ta_entry.entry.detail.get("jobs_revoked"), Some(&ownrmm_proto::json::Value::Int(5)));

        let platform_after = world.platform_audit().await;
        assert_eq!(platform_after.len(), platform_before + 1);
        let plat_entry = platform_after.last().expect("platform archive entry");
        assert_eq!(plat_entry.entry.action, "tenant.archive");
        assert_eq!(plat_entry.entry.target, Some(("tenant".to_owned(), Some(tenant_a.clone()))));
        assert_eq!(plat_entry.entry.detail, ta_entry.entry.detail);

        // Every device of tenant A — including dev_a_offline that was offline during archive — gets 4403 (NOT
        // 4401!) on handshake (MT-7, MT-39, PR-49, PR-112).
        expect_handshake_close(world, &dev_a_online, &key_a1, "198.51.100.31", close::REVOKED).await;
        expect_handshake_close(world, &dev_a_offline, &key_a3, "198.51.100.33", close::REVOKED).await;

        // Enrollment with archived tenant's token is refused (403) and writes NO audit entry.
        let new_key = SigningKey::from_seed(KeyFamily::Device, &[0x39; 32]);
        let denied_enroll = post_enroll(world, &new_key, &tok_a1.token, "late-host", "198.51.100.39").await;
        assert_eq!(denied_enroll.status, 403);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), tenant_a_before + 1);

        // Jobs in tenant A are revoked with secrets erased, finished job kept; pre-archive lease sees archived.
        {
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            assert!(scope_a.is_read_only(), "MT-7: archived tenant scope is read-only");
            let mut tx = scope_a.begin_read(&world.db).await.expect("read");
            for state_name in ["queued", "sent", "acknowledged", "granted", "running"] {
                let rec = tx.job_record(&jobs_a1[state_name]).await.expect("job").expect("exists");
                assert_eq!(rec.state, JobState::Revoked);
                assert!(!rec.has_sealed_secret);
                assert_eq!(rec.secret_key_version, None);
            }
            assert_eq!(
                tx.job_record(&jobs_a1["finished"]).await.expect("job").expect("exists").state,
                JobState::Finished
            );
        }
        {
            // MT-97 lease recheck: opening the pre-archive claimed key sees `archived == true`.
            let claimed_scope = TenantScope::for_claimed(&pre_archive_claimed[0]).expect("scope");
            let mut tx = claimed_scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(true));
            let _ = tx.rollback().await;
        }
        // Sweeps skip tenant A completely (MT-7, MT-41, MT-97).
        assert!(
            cross_tenant::due_alert_delivery(&world.db, 50)
                .await
                .expect("sweep alerts")
                .iter()
                .all(|c| c.tenant != tenant_a)
        );
        assert!(
            cross_tenant::due_job_expiry(&world.db, 50).await.expect("sweep jobs").iter().all(|c| c.tenant != tenant_a)
        );
        assert!(
            cross_tenant::due_recompile(&world.db, 50)
                .await
                .expect("sweep recompile")
                .iter()
                .all(|c| c.tenant != tenant_a)
        );

        // History is kept and read-only for super_admin; tenant roles get 404 everywhere and lose tenant_a in
        // GET /api/v1/session (MT-7, MT-37, MT-65, MT-100).
        let tenants_list: Page<TenantSummary> =
            serde_json::from_slice(&world.call("GET", "/api/v1/tenants", Some(&admin_fresh), None).await.body)
                .expect("Page<TenantSummary>");
        let listed_a = tenants_list.items.iter().find(|t| t.id == tenant_a).expect("tenant_a listed");
        assert!(listed_a.archived);
        assert_eq!(listed_a.devices, 0);

        for read_path in [
            format!("/api/v1/tenants/{tenant_a}"),
            format!("/api/v1/tenants/{tenant_a}/sites"),
            format!("/api/v1/tenants/{tenant_a}/enrollment-tokens"),
            format!("/api/v1/tenants/{tenant_a}/audit"),
        ] {
            let sa_read = world.call("GET", &read_path, Some(&admin_fresh), None).await;
            assert_eq!(sa_read.status, 200, "super_admin reads archived {read_path}: {}", sa_read.text());
            let ta_read = world.call("GET", &read_path, Some(&ta_fresh), None).await;
            assert_eq!((ta_read.status, error_code(&ta_read).as_str()), (404, "not_found"), "ta {read_path}");
        }
        let tokens_after: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/enrollment-tokens"), Some(&admin_fresh), None)
                .await
                .body,
        )
        .expect("tokens");
        assert_eq!(tokens_after.items.len(), 2);
        assert!(tokens_after.items.iter().all(|t| t.revoked_ms.is_some()));

        // Tenant_a is no longer in tenant_admin's or auditor's session tenant list.
        let auditor_cookie = world.session(&auditor).await;
        let aud_session: SessionInfo =
            serde_json::from_slice(&world.call("GET", "/api/v1/session", Some(&auditor_cookie), None).await.body)
                .expect("SessionInfo");
        assert!(aud_session.tenants.is_empty(), "archived tenant excluded from session list");

        // Writes on archived tenant A: 409 for super_admin, 404 for tenant_admin (and 409 on repeat archive).
        let write_cases = [
            ("POST", format!("/api/v1/tenants/{tenant_a}/sites"), sjson!({ "name": "Nope" }).to_string()),
            ("PUT", format!("/api/v1/tenants/{tenant_a}/sites/{}", site_a.id), sjson!({ "name": "Nope" }).to_string()),
            (
                "POST",
                format!("/api/v1/tenants/{tenant_a}/enrollment-tokens"),
                sjson!({ "site_id": site_a.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string(),
            ),
            ("POST", format!("/api/v1/tenants/{tenant_a}/devices/{dev_a_online}/revoke"), "{}".to_owned()),
            (
                "PUT",
                format!("/api/v1/tenants/{tenant_a}/roles"),
                sjson!({ "email": auditor.email, "role": null }).to_string(),
            ),
        ];
        for (method, path, body) in &write_cases {
            let sa_r = world.call(method, path, Some(&admin_fresh), Some(body)).await;
            assert_eq!((sa_r.status, error_code(&sa_r).as_str()), (409, "conflict"), "sa {method} {path}");
            let ta_r = world.call(method, path, Some(&ta_fresh), Some(body)).await;
            assert_eq!((ta_r.status, error_code(&ta_r).as_str()), (404, "not_found"), "ta {method} {path}");
        }
        let repeat_archive =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_fresh), Some("{}")).await;
        assert_eq!((repeat_archive.status, error_code(&repeat_archive).as_str()), (409, "conflict"));

        // Tenant B is completely unaffected: ws_b still responds to heartbeats and tok_b still enrolls.
        assert_heartbeat_ok(&mut ws_b, 2, world.now_ms()).await;
        let key_b2 = SigningKey::from_seed(KeyFamily::Device, &[0x42; 32]);
        let r_b2 = post_enroll(world, &key_b2, &tok_b.token, "b-after-a-archive", "198.51.100.42").await;
        assert_eq!(r_b2.status, 200, "tenant B enrollment unaffected: {}", r_b2.text());

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        drop(ws_b);
        owned.stop().await;
    });
}

/// MT-95, MT-97, PR-35, PR-134, TM-6:
/// Deterministic races over real sockets:
/// 1. Device revoke vs PR-35 repeat enrollment in flight (both orders).
/// 2. Tenant archive vs new enrollment whose pre-tenant token lookup predates archive (MT-97).
/// 3. Tenant archive waiting on `Tenant(Exclusive)` while an enrollment holds `Tenant(Shared)`: enrollment
///    commits first, then archive revokes the newly admitted device in the same archive transaction.
/// 4. Device revoke and tenant archive racing a `GET /v1/agent/channel` handshake at `AfterRegisterBeforeRecheck`
///    (PR-134, TM-6): no connection is left open.
#[test]
fn mt_95_mt_97_pr_35_pr_134_race_revoke_and_archive_against_enrollment_and_handshake_in_flight() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(generous_bounds(), 6).await else { return };
        let world = &owned;
        let locks = world.database.connect(2).await;

        let admin = world.operator("admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_rev = world.tenant(&admin_cookie, "Race Revoke Tenant").await;
        let tenant_arc1 = world.tenant(&admin_cookie, "Race Archive Lookup Tenant").await;
        let tenant_arc2 = world.tenant(&admin_cookie, "Race Archive Shared Tenant").await;

        // --- Race 1A: PR-35 repeat enrollment paused AfterTokenLookup while POST .../revoke commits first ---
        let (_, tok_rev) = create_site_and_token(world, &admin_cookie, &tenant_rev, "Site R", 10).await;
        let key_r1 = SigningKey::from_seed(KeyFamily::Device, &[0x61; 32]);
        let dev_r1 =
            EnrollResponse::decode(&post_enroll(world, &key_r1, &tok_rev.token, "race-r1", "198.51.100.61").await.body)
                .expect("enroll r1")
                .device_id;
        {
            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.enroll_hook.lock().expect("hook") = Some(Arc::new(move |pt| {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    if pt == EnrollHookPoint::TokenLookup {
                        reached_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));

            let addr = world.server.address(Listener::Agent);
            let token_parsed = EnrollmentToken::parse(&tok_rev.token).expect("token");
            let enroll_body = build_enroll_request(
                &key_r1,
                &token_parsed,
                EnrollFacts {
                    audience: AGENT_ORIGIN.to_owned(),
                    hostname: "race-r1".to_owned(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: Version::parse("0.1.0").expect("v"),
                    time_ms: world.now_ms(),
                },
            )
            .expect("body");
            let enroll_task = tokio::spawn(async move {
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from("198.51.100.61")
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(enroll_body));
                super::client::send(addr, &req).await
            });

            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("enroll paused after lookup");

            // Revoke commits while the PR-35 repeat is paused after token lookup.
            let rev = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_rev}/devices/{dev_r1}/revoke"),
                    Some(&admin_cookie),
                    Some("{}"),
                )
                .await;
            assert_eq!(rev.status, 200, "{}", rev.text());

            release.notify_one();
            let repeat_reply =
                tokio::time::timeout(PATIENCE, enroll_task).await.expect("enroll finished").expect("task");
            assert_eq!(repeat_reply.status, 403, "PR-35 repeat after revoke must be refused: {}", repeat_reply.text());
            *world.state().0.enroll_hook.lock().expect("hook") = None;
        }

        // --- Race 1B: PR-35 repeat enrollment paused AfterTokenLock while POST .../revoke commits first ---
        let key_r2 = SigningKey::from_seed(KeyFamily::Device, &[0x62; 32]);
        let dev_r2 =
            EnrollResponse::decode(&post_enroll(world, &key_r2, &tok_rev.token, "race-r2", "198.51.100.62").await.body)
                .expect("enroll r2")
                .device_id;
        {
            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.enroll_hook.lock().expect("hook") = Some(Arc::new(move |pt| {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    if pt == EnrollHookPoint::TokenLock {
                        reached_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));

            let addr = world.server.address(Listener::Agent);
            let token_parsed = EnrollmentToken::parse(&tok_rev.token).expect("token");
            let enroll_body = build_enroll_request(
                &key_r2,
                &token_parsed,
                EnrollFacts {
                    audience: AGENT_ORIGIN.to_owned(),
                    hostname: "race-r2".to_owned(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: Version::parse("0.1.0").expect("v"),
                    time_ms: world.now_ms(),
                },
            )
            .expect("body");
            let enroll_task = tokio::spawn(async move {
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from("198.51.100.62")
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(enroll_body));
                super::client::send(addr, &req).await
            });
            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("enroll paused after token lock");

            // Revoke runs concurrently against the same device (Tenant Shared + Device Exclusive), commits first
            // because enroll hasn't locked the device yet — wait for revoke to commit, then release enroll!
            let rev = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_rev}/devices/{dev_r2}/revoke"),
                    Some(&admin_cookie),
                    Some("{}"),
                )
                .await;
            assert_eq!(rev.status, 200, "{}", rev.text());

            release.notify_one();
            let repeat_reply = tokio::time::timeout(PATIENCE, enroll_task).await.expect("enroll").expect("task");
            assert_eq!(
                repeat_reply.status,
                403,
                "PR-35 repeat locking device after revoke must see revoked device: {}",
                repeat_reply.text()
            );
            *world.state().0.enroll_hook.lock().expect("hook") = None;
        }

        // --- Race 2: Enrollment whose pre-tenant lookup predates archive (MT-97) ---
        let (_, tok_arc1) = create_site_and_token(world, &admin_cookie, &tenant_arc1, "Site A1", 10).await;
        let key_arc1 = SigningKey::from_seed(KeyFamily::Device, &[0x63; 32]);
        {
            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.enroll_hook.lock().expect("hook") = Some(Arc::new(move |pt| {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    if pt == EnrollHookPoint::TokenLookup {
                        reached_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));

            let addr = world.server.address(Listener::Agent);
            let token_parsed = EnrollmentToken::parse(&tok_arc1.token).expect("token");
            let enroll_body = build_enroll_request(
                &key_arc1,
                &token_parsed,
                EnrollFacts {
                    audience: AGENT_ORIGIN.to_owned(),
                    hostname: "pre-archive-lookup".to_owned(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: Version::parse("0.1.0").expect("v"),
                    time_ms: world.now_ms(),
                },
            )
            .expect("body");
            let enroll_task = tokio::spawn(async move {
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from("198.51.100.63")
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(enroll_body));
                super::client::send(addr, &req).await
            });
            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("paused after pre-tenant lookup");

            // Archive commits while enrollment holds a pre-archive TenantScope.
            let arc = world
                .call("POST", &format!("/api/v1/tenants/{tenant_arc1}/archive"), Some(&admin_cookie), Some("{}"))
                .await;
            assert_eq!(arc.status, 200, "{}", arc.text());
            let arc_body: ArchivedTenant = serde_json::from_slice(&arc.body).expect("ArchivedTenant");
            assert_eq!((arc_body.tokens_revoked, arc_body.devices_revoked), (1, 0));

            release.notify_one();
            let enroll_reply = tokio::time::timeout(PATIENCE, enroll_task).await.expect("enroll").expect("task");
            assert_eq!(enroll_reply.status, 403, "MT-97: enrollment after archive must be refused");
            *world.state().0.enroll_hook.lock().expect("hook") = None;

            // Zero devices admitted and zero token uses spent.
            let tok_info: EnrollmentTokenInfo = serde_json::from_slice(
                &world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{tenant_arc1}/enrollment-tokens/{}", tok_arc1.enrollment_token.id),
                        Some(&admin_cookie),
                        None,
                    )
                    .await
                    .body,
            )
            .expect("token info");
            assert_eq!(tok_info.uses, 0);
            assert!(tok_info.revoked_ms.is_some());
        }

        // --- Race 3: Enrollment holds Tenant(Shared) while archive waits on Tenant(Exclusive) ---
        let (_, tok_arc2) = create_site_and_token(world, &admin_cookie, &tenant_arc2, "Site A2", 10).await;
        let key_arc2 = SigningKey::from_seed(KeyFamily::Device, &[0x64; 32]);
        {
            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.enroll_hook.lock().expect("hook") = Some(Arc::new(move |pt| {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    if pt == EnrollHookPoint::TenantLock {
                        reached_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));

            let addr = world.server.address(Listener::Agent);
            let token_parsed = EnrollmentToken::parse(&tok_arc2.token).expect("token");
            let enroll_body = build_enroll_request(
                &key_arc2,
                &token_parsed,
                EnrollFacts {
                    audience: AGENT_ORIGIN.to_owned(),
                    hostname: "in-flight-shared".to_owned(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: Version::parse("0.1.0").expect("v"),
                    time_ms: world.now_ms(),
                },
            )
            .expect("body");
            let enroll_task = tokio::spawn(async move {
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from("198.51.100.64")
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(enroll_body));
                super::client::send(addr, &req).await
            });
            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("paused holding Tenant(Shared)");

            // Start archive: it MUST wait at Tenant(Exclusive) behind the in-flight enrollment!
            let arc_flight =
                flight(world, "POST", &format!("/api/v1/tenants/{tenant_arc2}/archive"), &admin_cookie, Some("{}"));
            until_waiting_at(&locks, "app.tenants WHERE id = $1 FOR NO KEY UPDATE").await;

            // Release enrollment -> admits new device (200) -> archive wakes up and revokes it too!
            release.notify_one();
            let enroll_reply = tokio::time::timeout(PATIENCE, enroll_task).await.expect("enroll").expect("task");
            assert_eq!(enroll_reply.status, 200, "{}", enroll_reply.text());
            let admitted_id = EnrollResponse::decode(&enroll_reply.body).expect("EnrollResponse").device_id;

            let arc_reply = landed(arc_flight).await;
            assert_eq!(arc_reply.status, 200, "{}", arc_reply.text());
            let arc_body: ArchivedTenant = serde_json::from_slice(&arc_reply.body).expect("ArchivedTenant");
            assert_eq!(arc_body.tokens_revoked, 1);
            assert_eq!(arc_body.devices_revoked, 1, "archive must revoke device admitted just ahead of it");
            *world.state().0.enroll_hook.lock().expect("hook") = None;

            // Newly admitted device's first handshake immediately gets 4403!
            expect_handshake_close(world, &admitted_id, &key_arc2, "198.51.100.64", close::REVOKED).await;
        }

        // --- Race 4: PR-134 / TM-6: HTTP revoke and HTTP archive racing a live handshake in progress ---
        let key_hs1 = SigningKey::from_seed(KeyFamily::Device, &[0x65; 32]);
        let dev_hs1 = EnrollResponse::decode(
            &post_enroll(world, &key_hs1, &tok_rev.token, "race-hs1", "198.51.100.65").await.body,
        )
        .expect("enroll hs1")
        .device_id;
        for (idx, is_archive) in [(0, false), (1, true)] {
            let (target_tenant, target_dev, target_key) = if !is_archive {
                (tenant_rev.clone(), dev_hs1.clone(), SigningKey::from_seed(KeyFamily::Device, &[0x65; 32]))
            } else {
                let t = world.tenant(&admin_cookie, "Race HS Archive Tenant").await;
                let (d, k) = enroll_device(world, &admin_cookie, &t, "Site HS", 0x66 + idx).await;
                (t, d, k)
            };

            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.handshake_hook.lock().expect("hook") = Some(Arc::new(move |pt, _| {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    if pt == HandshakeHookPoint::AfterRegisterBeforeRecheck {
                        reached_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));

            let addr = world.server.address(Listener::Agent);
            let mut ws = TestWsClient::connect(addr, "198.51.100.67", SUBPROTOCOL_V1).await;
            let ch = Challenge::decode(&ws.expect_text().await).expect("Challenge");
            let auth = Auth::build(
                &target_key,
                &target_dev,
                &ch,
                AGENT_ORIGIN,
                Version::parse("0.1.0").expect("v"),
                world.now_ms(),
            )
            .expect("Auth");
            ws.send_text(&auth).await;
            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("handshake paused after register");

            let op_path = if !is_archive {
                format!("/api/v1/tenants/{target_tenant}/devices/{target_dev}/revoke")
            } else {
                format!("/api/v1/tenants/{target_tenant}/archive")
            };
            let op_reply = world.call("POST", &op_path, Some(&admin_cookie), Some("{}")).await;
            assert_eq!(op_reply.status, 200, "{}", op_reply.text());
            release.notify_one();

            let _ = ws.expect_close(close::REVOKED).await;
            until("channel unregistered after PR-134 race", || {
                world.state().0.channels.connection_info(&target_dev).is_none()
            })
            .await;
            *world.state().0.handshake_hook.lock().expect("hook") = None;
        }

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// MT-95, MT-97, Q-78, Q-79:
/// Archives one tenant under a concurrent stream of BOTH operator mutations (`POST .../sites`) AND device
/// traffic (`POST /v1/agent/enroll`, `GET /v1/agent/channel` handshakes/heartbeats) AND unsorted cross-tenant
/// `x_presence_flush` batches touching both tenants. Proves zero deadlocks, clean commit of archive, clean
/// post-archive refusal of every remaining request, no revoked/archived device marked connected by any flush,
/// and intact audit chains.
#[test]
fn mt_95_q_78_q_79_archive_under_concurrent_stream_of_operator_and_device_traffic_and_presence_flush() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(generous_bounds(), 8).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Stream Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Stream Tenant B").await;
        world.give(&tenant_a, &admin, &ta, Role::TenantAdmin).await;
        let ta_cookie = world.session(&ta).await;

        let (_, tok_a) = create_site_and_token(world, &admin_cookie, &tenant_a, "Stream Site A", 100).await;
        let (_, tok_b) = create_site_and_token(world, &admin_cookie, &tenant_b, "Stream Site B", 100).await;

        // Enroll initial devices in both tenants so presence_flush touches both tenants in mixed order.
        let mut devs_a = Vec::new();
        for seed in 0x80..0x84_u8 {
            let key = SigningKey::from_seed(KeyFamily::Device, &[seed; 32]);
            let r = post_enroll(world, &key, &tok_a.token, &format!("sa-{seed}"), "198.51.100.80").await;
            assert_eq!(r.status, 200);
            devs_a.push((EnrollResponse::decode(&r.body).expect("resp").device_id, key));
        }
        let key_b = SigningKey::from_seed(KeyFamily::Device, &[0x90; 32]);
        let dev_b =
            EnrollResponse::decode(&post_enroll(world, &key_b, &tok_b.token, "sb-1", "198.51.100.90").await.body)
                .expect("resp")
                .device_id;

        let mut ws_a_live = connect_and_hello(world, &devs_a[0].0, &devs_a[0].1, "198.51.100.80").await;
        let mut ws_b_live = connect_and_hello(world, &dev_b, &key_b, "198.51.100.90").await;
        let epoch = cross_tenant::take_presence_epoch(&world.db).await.expect("epoch");

        let stop = Arc::new(AtomicBool::new(false));
        let op_addr = world.server.address(Listener::Operator);
        let ag_addr = world.server.address(Listener::Agent);

        // Stream 1: operator site creations in tenant A.
        let stop_op = stop.clone();
        let tenant_a_op = tenant_a.clone();
        let ta_cookie_op = ta_cookie.clone();
        let op_task = tokio::spawn(async move {
            let mut idx = 0_u32;
            let mut created = 0_u32;
            let mut not_found = 0_u32;
            while !stop_op.load(Ordering::Relaxed) && idx < 40 {
                let body = sjson!({ "name": format!("Stream Site {idx}") }).to_string();
                let req = World::build(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a_op}/sites"),
                    Some(&ta_cookie_op),
                    Some(&body),
                )
                .mark(OPERATOR_MARK)
                .from("198.51.100.81");
                let r = super::client::send(op_addr, &req).await;
                match r.status {
                    201 => created += 1,
                    404 => not_found += 1,
                    other => panic!("unexpected operator status during archive stream: {other} {}", r.text()),
                }
                idx += 1;
            }
            (created, not_found)
        });

        // Stream 2: device enrollments in tenant A.
        let stop_enr = stop.clone();
        let tok_a_str = tok_a.token.clone();
        let wall_time = world.now_ms();
        let enr_task = tokio::spawn(async move {
            let token = EnrollmentToken::parse(&tok_a_str).expect("token");
            let mut admitted = 0_u32;
            let mut refused = 0_u32;
            for i in 0..24_u8 {
                if stop_enr.load(Ordering::Relaxed) {
                    break;
                }
                let key = SigningKey::from_seed(KeyFamily::Device, &[0xa0 + i; 32]);
                let body = build_enroll_request(
                    &key,
                    &token,
                    EnrollFacts {
                        audience: AGENT_ORIGIN.to_owned(),
                        hostname: format!("stream-dev-{i}"),
                        os_family: OsFamily::Windows,
                        arch: Arch::X86_64,
                        agent_version: Version::parse("0.1.0").expect("v"),
                        time_ms: wall_time + u64::from(i),
                    },
                )
                .expect("enroll body");
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from("198.51.100.82")
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(body));
                let r = super::client::send(ag_addr, &req).await;
                match r.status {
                    200 => admitted += 1,
                    // 403 once archived; 429 if PR-159's 10-refusal lockout engages after archive.
                    403 | 429 => refused += 1,
                    other => panic!("unexpected enroll status during archive stream: {other} {}", r.text()),
                }
            }
            (admitted, refused)
        });

        // Stream 3: unsorted cross-tenant presence_flush batches touching devices of tenant A and tenant B.
        let stop_fl = stop.clone();
        let db_fl = world.db.clone();
        let batch_items: Vec<(Id, Id)> = vec![
            (tenant_b.clone(), dev_b.clone()),
            (tenant_a.clone(), devs_a[3].0.clone()),
            (tenant_a.clone(), devs_a[1].0.clone()),
            (tenant_a.clone(), devs_a[0].0.clone()),
            (tenant_a.clone(), devs_a[2].0.clone()),
        ];
        let flush_task = tokio::spawn(async move {
            let mut flushes = 0_u32;
            while !stop_fl.load(Ordering::Relaxed) && flushes < 30 {
                let batch: Vec<Presence> = batch_items
                    .iter()
                    .map(|(t, d)| Presence {
                        tenant: t.clone(),
                        device: d.clone(),
                        seen_ms: wall_time + u64::from(flushes) * 10,
                        connected: true,
                    })
                    .collect();
                // Must NEVER deadlock with archive_tenant (MT-95 ascending (tenant_id, id) lock order).
                cross_tenant::presence_flush(&db_fl, epoch, &batch).await.expect("presence_flush must not deadlock");
                flushes += 1;
            }
            flushes
        });

        // Give the concurrent streams a moment to overlap, then fire archive!
        tokio::time::sleep(Duration::from_millis(15)).await;
        let arc_reply =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_cookie), Some("{}")).await;
        assert_eq!(arc_reply.status, 200, "archive under concurrent load must commit cleanly: {}", arc_reply.text());
        let archived: ArchivedTenant = serde_json::from_slice(&arc_reply.body).expect("ArchivedTenant");
        assert!(archived.tenant.archived);

        // Live channel in tenant A closes immediately with 4403.
        let _ = ws_a_live.expect_close(close::REVOKED).await;

        // Let a few more post-archive iterations run, then stop streams cleanly.
        tokio::time::sleep(Duration::from_millis(15)).await;
        stop.store(true, Ordering::Relaxed);
        let (_op_created, _op_404) = tokio::time::timeout(PATIENCE, op_task).await.expect("op").expect("task");
        let (enr_admitted, _enr_refused) = tokio::time::timeout(PATIENCE, enr_task).await.expect("enr").expect("task");
        let _flushes = tokio::time::timeout(PATIENCE, flush_task).await.expect("flush").expect("task");

        // Every device admitted before archive was revoked by archive, and NO presence_flush left any tenant A
        // device connected!
        assert!(archived.devices_revoked >= 4, "at least the 4 initial devices were revoked");
        assert_eq!(
            archived.devices_revoked,
            4 + u64::from(enr_admitted),
            "every concurrently admitted device must have been revoked by archive"
        );
        {
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope_a.begin_read(&world.db).await.expect("read");
            let devices = tx.devices_page(None, true, None, 200).await.expect("devices");
            assert_eq!(devices.len(), usize::try_from(archived.devices_revoked).expect("usize"));
            for d in &devices {
                assert!(d.revoked_ms.is_some(), "every device in archived tenant A must be revoked");
                assert!(!d.connected, "no presence_flush may mark a revoked/archived device connected");
            }
        }

        // Tenant B device is still connected and alive!
        assert_heartbeat_ok(&mut ws_b_live, 2, world.now_ms()).await;
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        drop(ws_b_live);
        owned.stop().await;
    });
}

/// MT-95:
/// Revoking a device and archiving a tenant re-judge live session, role/super_admin, and 5-minute step-up
/// proof when held at the body or at the audit chain head; and two concurrent archives of the same tenant
/// commit exactly once (`200` + `409`, exact `+1` in each chain).
#[test]
fn mt_95_revoke_and_archive_rejudge_authority_when_body_or_lock_held_across_withdrawal_and_step_up() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(generous_bounds(), 6).await else { return };
        let world = &owned;
        let locks = world.database.connect(2).await;

        let admin1 = world.operator("admin1", true).await;
        let admin2 = world.operator("admin2", true).await;
        let ta = world.operator("ta", false).await;
        let admin1_cookie = world.session(&admin1).await;
        let tenant_a = world.tenant(&admin1_cookie, "MT95 Revoke Archive A").await;
        let tenant_b = world.tenant(&admin1_cookie, "MT95 Revoke Archive B").await;
        world.give(&tenant_a, &admin1, &ta, Role::TenantAdmin).await;

        let (dev_a, key_a) = enroll_device(world, &admin1_cookie, &tenant_a, "Site A", 0x71).await;
        let mut ws_a = connect_and_hello(world, &dev_a, &key_a, "198.51.100.71").await;

        let bodies_arriving = || world.state().room(Stage::Body, Listener::Operator).occupied();
        let hold_body = |path: String, cookie: String| async move {
            let before = bodies_arriving();
            let req = operator_request("POST", &path, Some(&cookie), Some("{}"));
            let h = hold(world.server.address(Listener::Operator), &[req]).await;
            until("body held", || bodies_arriving() == before + 1).await;
            h
        };

        // 1. Revoke device held at body past 5-minute step-up boundary -> 403 step_up_required, channel stays open!
        let ta_cookie = world.session(&ta).await;
        let rev_path = format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}/revoke");
        world.wall().advance_ms(PROOF_MS - 5_000);
        let held = hold_body(rev_path.clone(), ta_cookie.clone()).await;
        world.wall().advance_ms(5_000);
        let r = held.release().await.remove(0);
        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
        assert_heartbeat_ok(&mut ws_a, 2, world.now_ms()).await;

        // 2. Archive held at body while super_admin is demoted (even on unknown tenant_id!) -> 403 permission_denied.
        let demote_me = world.operator("demote-sa", true).await;
        let demote_cookie = world.session(&demote_me).await;
        let held_demote =
            hold_body("/api/v1/tenants/00000000-0000-4000-8000-000000000000/archive".to_owned(), demote_cookie.clone())
                .await;
        world.database.demote_super_admin(&demote_me.id).await;
        let r = held_demote.release().await.remove(0);
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (403, "permission_denied"),
            "demoted super_admin must get 403 even for unknown tenant_id"
        );

        // 2b. Demoted super_admin who STILL holds a TenantAdmin role row on the active target tenant gets
        //     403 permission_denied (never 200 and never archives the tenant; MT-95, MT-100).
        let demote_with_role = world.operator("demote-sa-with-role", true).await;
        world.give(&tenant_a, &admin1, &demote_with_role, Role::TenantAdmin).await;
        let dwr_cookie = world.session(&demote_with_role).await;
        let held_dwr = hold_body(format!("/api/v1/tenants/{tenant_a}/archive"), dwr_cookie).await;
        world.database.demote_super_admin(&demote_with_role.id).await;
        let r = held_dwr.release().await.remove(0);
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (403, "permission_denied"),
            "demoted super_admin holding TenantAdmin row must still get 403 on archive"
        );

        // 2c. Revoke device by super_admin held at body while tenant_b is archived AND proof goes stale ->
        //     403 step_up_required (NOT 409 conflict!), and with expired session -> 401 unauthenticated (MT-95).
        let enroll_cookie = world.session(&admin1).await;
        let (dev_b, _) = enroll_device(world, &enroll_cookie, &tenant_b, "Site B", 0x72).await;
        let sa_rev_stale_cookie = world.session(&admin1).await;
        world.wall().advance_ms(PROOF_MS - 5_000);
        let held_rev_stale =
            hold_body(format!("/api/v1/tenants/{tenant_b}/devices/{dev_b}/revoke"), sa_rev_stale_cookie.clone()).await;
        let sa_rev_expired_cookie = world.session(&admin2).await;
        let held_rev_expired =
            hold_body(format!("/api/v1/tenants/{tenant_b}/devices/{dev_b}/revoke"), sa_rev_expired_cookie.clone())
                .await;

        // 3. Archive held at platform audit chain head past 5-minute step-up boundary -> 403 step_up_required,
        //    tenant_a stays active and ws_a stays open!
        let a1_cookie = world.session(&admin1).await;
        world.wall().advance_ms(PROOF_MS - 1_000);
        let mut head = PlatformTx::begin(&locks).await.expect("head tx");
        head.lock_audit_chain().await.expect("lock platform head");
        let arc_flight = flight(world, "POST", &format!("/api/v1/tenants/{tenant_a}/archive"), &a1_cookie, Some("{}"));
        until_waiting_at(&locks, "app.platform_audit_chain_head").await;
        world.wall().advance_ms(2_000);
        drop(head);
        let r = landed(arc_flight).await;
        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
        ws_a.send_ping(b"still-alive").await;
        assert_eq!(ws_a.recv().await, ClientWsEvent::Pong(b"still-alive".to_vec()));

        // 4. Two super_admins race to archive tenant_b at the exact same time -> one 200, one 409, exact +1 in
        //    both chains (MT-95, MT-97).
        let c1 = world.session(&admin1).await;
        let c2 = world.session(&admin2).await;
        let plat_before = world.platform_audit().await.len();
        let arc_b_path = format!("/api/v1/tenants/{tenant_b}/archive");
        let f1 = flight(world, "POST", &arc_b_path, &c1, Some("{}"));
        let f2 = flight(world, "POST", &arc_b_path, &c2, Some("{}"));
        let (r1, r2) = (landed(f1).await, landed(f2).await);
        let mut statuses = [r1.status, r2.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 409], "r1={} r2={}", r1.text(), r2.text());
        assert_eq!(world.platform_audit().await.len(), plat_before + 1);
        assert_eq!(
            actions(&world.tenant_audit(&tenant_b, &admin1).await),
            ["tenant.create", "site.create", "enrollment_token.create", "device.enroll", "tenant.archive"]
        );

        // Now release held_rev_stale (proof went stale while tenant_b was archived -> 403 step_up_required,
        // NOT 409) and advance past idle limit before releasing held_rev_expired (-> 401 unauthenticated).
        let r_stale = held_rev_stale.release().await.remove(0);
        assert_eq!(
            (r_stale.status, error_code(&r_stale).as_str()),
            (403, "step_up_required"),
            "MT-95: stale proof beats 409 conflict on archived tenant"
        );
        world.wall().advance_ms(3_600_000);
        let r_expired = held_rev_expired.release().await.remove(0);
        assert_eq!(
            (r_expired.status, error_code(&r_expired).as_str()),
            (401, "unauthenticated"),
            "MT-95: expired session beats 409 conflict on archived tenant"
        );

        // Stale proof on already-archived tenant_b for POST .../archive -> 403 step_up_required (NOT 409).
        let fresh_then_stale = world.session(&admin1).await;
        world.wall().advance_ms(PROOF_MS);
        let r_arc_stale = world.call("POST", &arc_b_path, Some(&fresh_then_stale), Some("{}")).await;
        assert_eq!((r_arc_stale.status, error_code(&r_arc_stale).as_str()), (403, "step_up_required"));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        drop(ws_a);
        owned.stop().await;
    });
}

/// PR-110, MT-97, TM-6:
/// Dropping the operator HTTP connection mid-COMMIT for either `POST .../devices/{id}/revoke` or
/// `POST /api/v1/tenants/{id}/archive` still finishes PostgreSQL `COMMIT` inside the commit task AND still
/// invokes `ChannelRegistry::revoke_device` / `revoke_tenant` so every live agent WebSocket closes at once
/// with `4403`.
#[test]
fn pr_110_mt_97_tm_6_operator_disconnect_mid_commit_still_closes_live_channels_with_4403() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(generous_bounds()).await else { return };
        let world = &owned;
        let turns = &world.state().0.turns;

        let admin = world.operator("admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_rev = world.tenant(&admin_cookie, "Mid-Commit Revoke Tenant").await;
        let tenant_arc = world.tenant(&admin_cookie, "Mid-Commit Archive Tenant").await;

        let (dev_rev, key_rev) = enroll_device(world, &admin_cookie, &tenant_rev, "Site R", 0x91).await;
        let (dev_arc, key_arc) = enroll_device(world, &admin_cookie, &tenant_arc, "Site A", 0x92).await;
        let mut ws_rev = connect_and_hello(world, &dev_rev, &key_rev, "198.51.100.91").await;
        let mut ws_arc = connect_and_hello(world, &dev_arc, &key_arc, "198.51.100.92").await;

        for (path, ws, target_dev) in [
            (format!("/api/v1/tenants/{tenant_rev}/devices/{dev_rev}/revoke"), &mut ws_rev, &dev_rev),
            (format!("/api/v1/tenants/{tenant_arc}/archive"), &mut ws_arc, &dev_arc),
        ] {
            let op_cookie = world.session(&admin).await;
            let reached = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let reached_c = reached.clone();
            let release_c = release.clone();
            *world.state().0.commit_hook.lock().expect("hook") = Some(Arc::new(move || {
                let (reached_c, release_c) = (reached_c.clone(), release_c.clone());
                Box::pin(async move {
                    reached_c.notify_one();
                    release_c.notified().await;
                })
            }));

            let op_task = flight(world, "POST", &path, &op_cookie, Some("{}"));
            tokio::time::timeout(PATIENCE, reached.notified()).await.expect("entered commit task");
            until("commit task running and request waiting", || turns.committing() == (1, 1)).await;

            // Operator HTTP client disconnects mid-COMMIT.
            op_task.abort();
            until("operator request dropped while commit task continues", || turns.committing() == (1, 0)).await;

            // Release the commit task: PostgreSQL commits and on_commit closes the live WebSocket with 4403!
            release.notify_one();
            let _ = ws.expect_close(close::REVOKED).await;
            until("channel unregistered after mid-commit close", || {
                world.state().0.channels.connection_info(target_dev).is_none()
            })
            .await;
            until("commit task finished and turn released", || turns.committing() == (0, 0)).await;
            *world.state().0.commit_hook.lock().expect("hook") = None;
        }

        // Verify both changes actually committed in the audit chains.
        assert!(actions(&world.tenant_audit(&tenant_rev, &admin).await).contains(&"device.revoke"));
        assert!(actions(&world.tenant_audit(&tenant_arc, &admin).await).contains(&"tenant.archive"));
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// PR-110, PR-112 (`P1.11`): an agent that is still sending when it is revoked gets its `4403`. The server keeps
/// reading after the close frame, so the agent's bytes do not make the operating system reset the connection and
/// destroy the frame, and it ends the connection when the agent answers or, at the latest, at its deadline.
#[test]
fn pr_110_pr_112_a_revoked_channel_is_read_until_the_agent_answers_or_the_deadline() {
    ownrmm_db::testing::run(async {
        // The first server's deadline never comes in this test; the second's comes at once.
        for (close_timeout, answers) in [(Duration::from_secs(600), true), (Duration::from_millis(50), false)] {
            let bounds = Bounds { channel_close_timeout: close_timeout, ..generous_bounds() };
            let Some(world) = World::start(bounds).await else { return };
            let admin = world.operator("admin", true).await;
            let cookie = world.session(&admin).await;
            let tenant = world.tenant(&cookie, "Close Tenant").await;
            let (device, key) = enroll_device(&world, &cookie, &tenant, "Site", 0x93).await;
            let mut ws = connect_and_hello(&world, &device, &key, "198.51.100.93").await;

            let path = format!("/api/v1/tenants/{tenant}/devices/{device}/revoke");
            let revoked = world.call("POST", &path, Some(&cookie), Some("{}")).await;
            assert_eq!(revoked.status, 200, "{}", revoked.text());
            assert_eq!(ws.expect_close(close::REVOKED).await, "revoked");
            // The wait for the answer keeps the socket alone, not the device's registration.
            until("device unregistered", || world.state().0.channels.connection_info(&device).is_none()).await;

            if answers {
                for _ in 0..20 {
                    ws.send_text(b"output of the script that is still running").await;
                }
                let still_open = tokio::time::timeout(Duration::from_millis(300), ws.recv()).await;
                assert!(still_open.is_err(), "the server ended the connection unanswered: {still_open:?}");
                ws.send_close(close::REVOKED, "").await;
            }
            assert_eq!(ws.recv().await, ClientWsEvent::Eof);
            world.stop().await;
        }
    });
}
