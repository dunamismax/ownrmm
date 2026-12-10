//! The protocol through the crate's public interface: enrollment, the handshake, every frame, and what a
//! decoder does with bytes nobody meant it to read. Each test names the rule of `docs/spec/protocol.md` it
//! proves.

#![expect(
    clippy::expect_used,
    reason = "every function in this file is test code; clippy's own exemption reaches only #[test] functions, not their helpers"
)]

use std::collections::BTreeMap;

use ownrmm_proto::DecodeError;
use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, Auth, Bye, ByeReason, Capability, Challenge, Disk, ErrorFrame, FrameError, Framed,
    HandshakeError, HandshakeExpectation, Heartbeat, HeartbeatAck, Hello, OsInfo, PROTOCOL_V1, PolicyAck,
    PolicyRefusal, PolicySet, SeqCheck, ServerFrame, Timezone, UpdateOffer, UpdateState, UpdateStatus, Welcome,
    decode_agent_frame, decode_server_frame,
};
use ownrmm_proto::encoding::{Arch, Bytes, FixedBytes, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{
    EnrollError, EnrollFacts, EnrollResponse, EnrollmentToken, ErrorBody, build_enroll_request, verify_enroll_request,
};
use ownrmm_proto::job::{
    AckReason, AgentJobState, FullOffer, Interpreter, JobAck, JobOffer, JobOutput, JobOutputAck, JobRef, JobResult,
    JobStatus, Reminder, Script, Stream,
};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SignatureError, SigningKey};
use proptest::prelude::*;

const AUDIENCE: &str = "rmm-agent.example";
const LIMITS: EffectiveLimits = EffectiveLimits::BUILT_IN;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn device_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Device, &[seed; 32])
}

fn facts() -> EnrollFacts {
    EnrollFacts {
        audience: AUDIENCE.to_owned(),
        hostname: "FRONT-DESK-01".to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::new(0, 1, 0),
        time_ms: 1_800_000_000_000,
    }
}

/// Replaces one member of a JSON object's text and returns the new text.
fn with_member(bytes: &[u8], path: &[&str], value: serde_json::Value) -> Vec<u8> {
    let mut root: serde_json::Value = serde_json::from_slice(bytes).expect("json");
    let mut at = &mut root;
    for name in &path[..path.len() - 1] {
        at = at.get_mut(*name).expect("a member on the path");
    }
    let last = path[path.len() - 1];
    if value.is_null() && last.starts_with('-') {
        at.as_object_mut().expect("an object").remove(&last[1..]);
    } else {
        at.as_object_mut().expect("an object").insert(last.to_owned(), value);
    }
    serde_json::to_vec(&root).expect("json")
}

// ---------------------------------------------------------------------------------------------------------
// Enrollment
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pr_27_a_token_is_the_prefix_and_32_random_bytes_and_never_shows_itself() {
    let token = EnrollmentToken::from_random(&[0xa5; 32]);
    assert!(token.expose().starts_with("ownrmm-enroll-v1."));
    assert_eq!(token.expose().len(), "ownrmm-enroll-v1.".len() + 43);
    assert_eq!(EnrollmentToken::parse(token.expose()), Ok(token.clone()));
    assert_eq!(token.sha256(), Sha256Hex::of(token.expose().as_bytes()));
    assert_eq!(format!("{token:?}"), "EnrollmentToken(..)");
    for text in [
        "",
        "ownrmm-enroll-v1.",
        "ownrmm-enroll-v2.paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU",
        "ownrmm-enroll-v1.short",
        &format!("{}A", token.expose()),
    ] {
        assert!(EnrollmentToken::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn pr_33_an_enrollment_proof_is_verified_with_the_key_it_names() {
    let key = device_key(1);
    let token = EnrollmentToken::from_random(&[2; 32]);
    let body = build_enroll_request(&key, &token, facts()).expect("builds");
    assert!(body.len() <= 8 * 1024);
    let verified = verify_enroll_request(&body, AUDIENCE).expect("verifies");
    assert_eq!(verified.public_key.to_bytes(), key.public_key().to_bytes());
    assert_eq!(verified.token, token);
    assert_eq!(verified.payload.hostname, "FRONT-DESK-01");
    assert_eq!(verified.payload.token_sha256, token.sha256());
    // PR-35 rests on this: the same key, token and facts give the same request every time.
    assert_eq!(build_enroll_request(&key, &token, facts()).expect("builds"), body);
    assert!(!format!("{:?}", verified).contains(token.expose()));
}

#[test]
fn pr_39_everything_that_depends_on_the_token_or_the_key_is_the_same_refusal() {
    let key = device_key(1);
    let token = EnrollmentToken::from_random(&[2; 32]);
    let body = build_enroll_request(&key, &token, facts()).expect("builds");

    // Made for another server.
    assert_eq!(verify_enroll_request(&body, "other.example"), Err(EnrollError::Refused));
    // Another token sent with this proof: the proof names the first one's hash.
    let other_token = EnrollmentToken::from_random(&[3; 32]);
    let swapped = with_member(&body, &["token"], other_token.expose().into());
    assert_eq!(verify_enroll_request(&swapped, AUDIENCE), Err(EnrollError::Refused));
    // A token that is not a token.
    let malformed = with_member(&body, &["token"], "ownrmm-enroll-v1.nope".into());
    assert_eq!(verify_enroll_request(&malformed, AUDIENCE), Err(EnrollError::Refused));
    // A proof for another purpose, a key hint that is not empty, a changed signature.
    let relabelled = with_member(&body, &["proof", "purpose"], "ownrmm.v1.handshake".into());
    assert_eq!(verify_enroll_request(&relabelled, AUDIENCE), Err(EnrollError::Refused));
    let hinted = with_member(&body, &["proof", "key_id"], "x".into());
    assert_eq!(verify_enroll_request(&hinted, AUDIENCE), Err(EnrollError::Refused));
    let unsigned = with_member(&body, &["proof", "signature"], ownrmm_proto::encoding::b64_encode(&[0; 64]).into());
    assert_eq!(verify_enroll_request(&unsigned, AUDIENCE), Err(EnrollError::Refused));

    // Someone else's public key in the payload, signed by a key that is not its private half.
    let request: ownrmm_proto::enroll::EnrollRequest = ownrmm_proto::json::decode(&body, 8192).expect("decodes");
    let mut payload: serde_json::Value = serde_json::from_slice(&request.proof.payload.0).expect("json");
    payload["public_key"] = ownrmm_proto::encoding::b64_encode(&device_key(9).public_key().to_bytes()).into();
    let forged = Envelope::seal(&key, Purpose::Enroll, "", serde_json::to_vec(&payload).expect("json")).expect("seals");
    let forged_body = with_member(&body, &["proof"], serde_json::to_value(&forged).expect("json"));
    assert_eq!(verify_enroll_request(&forged_body, AUDIENCE), Err(EnrollError::Refused));

    // A handshake proof is not an enrollment proof, though the same key made both (PR-21).
    let challenge = Challenge { nonce: FixedBytes([4; 32]), server_time_ms: 1 };
    let auth_bytes = Auth::build(&key, &id(1), &challenge, AUDIENCE, Version::new(0, 1, 0), 1).expect("builds");
    let auth = Auth::decode(&auth_bytes).expect("decodes");
    let replayed = with_member(&body, &["proof"], serde_json::to_value(&auth.proof).expect("json"));
    assert_eq!(verify_enroll_request(&replayed, AUDIENCE), Err(EnrollError::Refused));

    // The other two responses of PR-39.
    assert_eq!(verify_enroll_request(b"not json", AUDIENCE), Err(EnrollError::BadRequest));
    assert_eq!(verify_enroll_request(b"{\"token\":1}", AUDIENCE), Err(EnrollError::BadRequest));
    assert_eq!(verify_enroll_request(&vec![b' '; 8 * 1024 + 1], AUDIENCE), Err(EnrollError::TooLarge));
}

#[test]
fn pr_38_the_enrollment_responses_survive_the_wire() {
    let response = EnrollResponse { device_id: id(7), server_time_ms: 1_800_000_000_000 };
    assert_eq!(EnrollResponse::decode(&response.encode().expect("encodes")), Ok(response));
    let refused = ErrorBody { error: ErrorBody::ENROLLMENT_REFUSED.to_owned(), supported: None };
    assert_eq!(
        String::from_utf8(refused.encode().expect("encodes")).expect("utf-8"),
        r#"{"error":"enrollment_refused"}"#
    );
    let unsupported = ErrorBody {
        error: ErrorBody::UNSUPPORTED_PROTOCOL.to_owned(),
        supported: Some(vec!["ownrmm.agent.v1".to_owned()]),
    };
    assert_eq!(ErrorBody::decode(&unsupported.encode().expect("encodes")), Ok(unsupported));
    assert_eq!(EnrollResponse::decode(&vec![b' '; 4097]), Err(DecodeError::TooLarge));
}

// ---------------------------------------------------------------------------------------------------------
// The handshake
// ---------------------------------------------------------------------------------------------------------

fn handshake(key: &SigningKey, device: &Id, nonce: [u8; 32]) -> Auth {
    let challenge = Challenge { nonce: FixedBytes(nonce), server_time_ms: 1_800_000_000_000 };
    let challenge = Challenge::decode(&challenge.encode().expect("encodes")).expect("decodes");
    let bytes =
        Auth::build(key, device, &challenge, AUDIENCE, Version::new(0, 1, 0), 1_800_000_000_123).expect("builds");
    assert!(bytes.len() <= 4096);
    Auth::decode(&bytes).expect("decodes")
}

#[test]
fn pr_47_a_handshake_proves_the_device_the_nonce_the_server_and_the_protocol() {
    let key = device_key(1);
    let public = key.public_key();
    let nonce = FixedBytes([8; 32]);
    let expected = HandshakeExpectation { nonce: &nonce, audience: AUDIENCE, protocol: PROTOCOL_V1 };
    let auth = handshake(&key, &id(1), nonce.0);
    assert_eq!(auth.claimed_device(), Ok(id(1)));
    let payload = auth.verify(&public, &expected).expect("verifies");
    assert_eq!((payload.device_id, payload.nonce, payload.protocol), (id(1), nonce, 1));

    // A proof captured from another connection carries another nonce.
    let other_nonce = FixedBytes([9; 32]);
    assert_eq!(
        auth.verify(&public, &HandshakeExpectation { nonce: &other_nonce, ..expected }),
        Err(HandshakeError::Nonce)
    );
    // A proof made for another server, or another protocol version.
    assert_eq!(
        auth.verify(&public, &HandshakeExpectation { audience: "evil.example", ..expected }),
        Err(HandshakeError::Audience)
    );
    assert_eq!(auth.verify(&public, &HandshakeExpectation { protocol: 2, ..expected }), Err(HandshakeError::Protocol));
    // Another device's key.
    assert_eq!(
        auth.verify(&device_key(2).public_key(), &expected),
        Err(HandshakeError::Signature(SignatureError::BadSignature))
    );
    // The hint changed to name another device: the signed payload still names the first.
    let mut renamed = auth.clone();
    renamed.proof.key_id = id(2).as_str().to_owned();
    assert_eq!(renamed.verify(&public, &expected), Err(HandshakeError::Device));
    // An enrollment proof by the same key is not a handshake.
    let token = EnrollmentToken::from_random(&[2; 32]);
    let enroll = build_enroll_request(&key, &token, facts()).expect("builds");
    let request: ownrmm_proto::enroll::EnrollRequest = ownrmm_proto::json::decode(&enroll, 8192).expect("decodes");
    let replayed = Auth { proof: request.proof };
    assert_eq!(replayed.verify(&public, &expected), Err(HandshakeError::Signature(SignatureError::WrongPurpose)));
    // A correctly signed payload that is not a handshake payload.
    let odd = Auth {
        proof: Envelope::seal(&key, Purpose::Handshake, id(1).as_str(), b"{\"device_id\":7}".to_vec()).expect("seals"),
    };
    assert_eq!(odd.verify(&public, &expected), Err(HandshakeError::Payload));
}

#[test]
fn pr_46_the_agent_signs_its_own_payload_around_a_nonce_of_exactly_32_bytes() {
    let good = Challenge { nonce: FixedBytes([1; 32]), server_time_ms: 5 }.encode().expect("encodes");
    assert!(Challenge::decode(&good).is_ok());
    for nonce in [vec![1u8; 31], vec![1u8; 33], Vec::new()] {
        let bad = with_member(&good, &["nonce"], ownrmm_proto::encoding::b64_encode(&nonce).into());
        assert_eq!(Challenge::decode(&bad), Err(DecodeError::Invalid), "{} bytes", nonce.len());
    }
    // Not a challenge at all, a challenge with padding, and one over the 4 KiB of PR-43.
    assert_eq!(Challenge::decode(&with_member(&good, &["t"], "welcome".into())), Err(DecodeError::Invalid));
    assert_eq!(Challenge::decode(&with_member(&good, &["-t"], serde_json::Value::Null)), Err(DecodeError::Invalid));
    assert_eq!(Challenge::decode(&with_member(&good, &["pad"], "x".repeat(4096).into())), Err(DecodeError::TooLarge));
    // What is signed is the agent's own object, with the nonce in one member of it.
    let auth = handshake(&device_key(1), &id(1), [1; 32]);
    let signed: serde_json::Value = serde_json::from_slice(&auth.proof.payload.0).expect("the payload is JSON");
    let members: Vec<&str> = signed.as_object().expect("an object").keys().map(String::as_str).collect();
    assert_eq!(members, ["agent_version", "audience", "device_id", "nonce", "protocol", "time_ms"]);
}

#[test]
fn pr_50_welcome_states_the_interval_the_limits_and_the_features() {
    let welcome = Welcome {
        session_id: id(3),
        server_time_ms: 9,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: Vec::new(),
    };
    let bytes = welcome.encode().expect("encodes");
    assert_eq!(Welcome::decode(&bytes), Ok(welcome.clone()));
    for interval in [0u32, 29, 301] {
        assert!(Welcome { heartbeat_interval_s: interval, ..welcome.clone() }.encode().is_err());
        assert_eq!(
            Welcome::decode(&with_member(&bytes, &["heartbeat_interval_s"], interval.into())),
            Err(DecodeError::Invalid)
        );
    }
    // PR-140: a limit name this agent does not know is ignored, and a missing one falls back to the built-in.
    let newer = with_member(&bytes, &["limits"], serde_json::json!({"jobs_running": 1, "a_limit_from_the_future": 5}));
    let decoded = Welcome::decode(&newer).expect("decodes");
    assert_eq!(decoded.limits.effective().jobs_running, 1);
    assert_eq!(decoded.limits.effective().jobs_held, LIMITS.jobs_held);
    assert!(Welcome { features: vec!["Not A Feature".to_owned()], ..welcome }.encode().is_err());
}

// ---------------------------------------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------------------------------------

fn hello() -> Hello {
    Hello {
        hostname: "FRONT-DESK-01".to_owned(),
        os: OsInfo {
            family: OsFamily::Windows,
            name: "Windows 11 Pro".to_owned(),
            version: "24H2".to_owned(),
            build: "26100.2314".to_owned(),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        agent: AgentInfo { version: Version::new(0, 1, 0), target: "x86_64-pc-windows-msvc".to_owned() },
        timezone: Timezone { iana: Some("America/New_York".to_owned()), utc_offset_s: -18_000 },
        boot_time_ms: 1_799_999_000_000,
        policy_sha256: None,
        policy_schemas: BTreeMap::from([("defender".to_owned(), 1)]),
        journal_id: id(4),
        capabilities: BTreeMap::from([
            ("conpty".to_owned(), Capability { available: true, value: None, detail: None }),
            (
                "ps_version".to_owned(),
                Capability { available: true, value: Some("5.1.26100.2161".to_owned()), detail: None },
            ),
            (
                "tpm".to_owned(),
                Capability { available: false, value: None, detail: Some("no TPM was found".to_owned()) },
            ),
        ]),
        features: Vec::new(),
    }
}

fn heartbeat() -> Heartbeat {
    Heartbeat {
        time_ms: 1_800_000_060_000,
        uptime_s: 86_400,
        cpu_permille: 37,
        mem_total_kib: 16_777_216,
        mem_used_kib: 9_000_000,
        disks: vec![Disk { mount: "C:\\".to_owned(), total_kib: 500_000_000, free_kib: 120_000_000 }],
        policy_sha256: Some(Sha256Hex::of(b"policy")),
        pending_reboot: false,
        jobs_running: 1,
    }
}

fn script() -> Script {
    let mut script = Script::new(Interpreter::Powershell, "Write-Output $env:GREETING\r\n".to_owned());
    script.env.insert("GREETING".to_owned(), "hello".to_owned());
    script.env.insert("API_TOKEN".to_owned(), "s3cr3t-value".to_owned());
    script.secret_env.push("API_TOKEN".to_owned());
    script
}

fn full_offer() -> FullOffer {
    FullOffer {
        job_id: id(5),
        created_ms: 1_800_000_000_000,
        expires_ms: 1_800_000_600_000,
        timeout_s: 300,
        output_cap_bytes: 262_144,
        script: script(),
    }
}

fn job_result() -> JobResult {
    JobResult {
        job_id: id(5),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_800_000_001_000),
        finished_ms: 1_800_000_002_000,
        output_bytes: 7,
        output_kept_bytes: 7,
        output_sha256: Sha256Hex::of(b"hello\r\n"),
    }
}

fn every_agent_frame() -> Vec<Framed<AgentFrame>> {
    let frames = vec![
        (None, AgentFrame::Hello(Box::new(hello()))),
        (None, AgentFrame::Heartbeat(heartbeat())),
        (Some(3), AgentFrame::JobAck(JobAck::Accepted { job_id: id(5) })),
        (Some(3), AgentFrame::JobAck(JobAck::Duplicate { job_id: id(5), state: AgentJobState::Running })),
        (Some(3), AgentFrame::JobAck(JobAck::Refused { job_id: id(5), reason: AckReason::JournalFull })),
        (
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: id(5),
                state: AgentJobState::Running,
                started_ms: 1_800_000_001_000,
            }),
        ),
        (
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: id(5),
                stream: Stream::Stdout,
                offset: 0,
                data: Bytes(b"hello\r\n".to_vec()),
            }),
        ),
        (None, AgentFrame::JobResult(job_result())),
        (Some(9), AgentFrame::PolicyAck(PolicyAck { sha256: Sha256Hex::of(b"policy"), accepted: true, reason: None })),
        (
            Some(9),
            AgentFrame::PolicyAck(PolicyAck {
                sha256: Sha256Hex::of(b"policy"),
                accepted: false,
                reason: Some(PolicyRefusal::UnsupportedSchema),
            }),
        ),
        (
            None,
            AgentFrame::UpdateStatus(UpdateStatus {
                version: Version::new(1, 4, 0),
                state: UpdateState::Refused,
                reason: Some("not_newer".to_owned()),
            }),
        ),
        (
            Some(2),
            AgentFrame::Error(ErrorFrame {
                code: ErrorFrame::UNKNOWN_TYPE.to_owned(),
                message: "no such frame type".to_owned(),
            }),
        ),
    ];
    frames.into_iter().zip(1..).map(|((re, frame), seq)| Framed { seq, re, frame }).collect()
}

fn every_server_frame() -> Vec<Framed<ServerFrame>> {
    let manifest = Envelope::seal(
        &SigningKey::from_seed(KeyFamily::Release, &[1; 32]),
        Purpose::ReleaseManifest,
        "0123456789abcdef",
        b"{}".to_vec(),
    )
    .expect("seals");
    let frames = vec![
        (Some(2), ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 1_800_000_060_001 })),
        (None, ServerFrame::JobOffer(JobOffer::Full(Box::new(full_offer())))),
        (
            None,
            ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                job_id: id(5),
                expires_ms: 1_800_000_600_000,
                received: 7,
            })),
        ),
        (Some(7), ServerFrame::JobOutputAck(JobOutputAck { job_id: id(5), received: 7 })),
        (Some(8), ServerFrame::JobResultAck(JobRef { job_id: id(5) })),
        (None, ServerFrame::JobCancel(JobRef { job_id: id(5) })),
        (
            None,
            ServerFrame::PolicySet(PolicySet {
                version: 3,
                sha256: Sha256Hex::of(b"{\"v\":1}"),
                document: Bytes(b"{\"v\":1}".to_vec()),
            }),
        ),
        (None, ServerFrame::UpdateOffer(UpdateOffer { manifest })),
        (None, ServerFrame::Bye(Bye { reason: ByeReason::Restart, retry_after_s: 5 })),
        (Some(4), ServerFrame::Error(ErrorFrame { code: ErrorFrame::INVALID.to_owned(), message: String::new() })),
    ];
    frames.into_iter().zip(1..).map(|((re, frame), seq)| Framed { seq, re, frame }).collect()
}

#[test]
fn pr_56_every_frame_type_of_v1_survives_the_wire_and_is_refused_in_the_wrong_direction() {
    let mut names = Vec::new();
    for framed in every_agent_frame() {
        let bytes = framed.encode(&LIMITS).expect("encodes");
        assert_eq!(decode_agent_frame(&bytes, &LIMITS), Ok(framed.clone()), "{}", framed.frame.type_name());
        // Only `error` travels both ways; everything else an agent sends is unknown to an agent.
        if framed.frame.type_name() != "error" {
            assert_eq!(decode_server_frame(&bytes, &LIMITS), Err(FrameError::UnknownType { seq: framed.seq }));
        }
        names.push(framed.frame.type_name());
    }
    for framed in every_server_frame() {
        let bytes = framed.encode(&LIMITS).expect("encodes");
        assert_eq!(decode_server_frame(&bytes, &LIMITS), Ok(framed.clone()), "{}", framed.frame.type_name());
        if framed.frame.type_name() != "error" {
            assert_eq!(decode_agent_frame(&bytes, &LIMITS), Err(FrameError::UnknownType { seq: framed.seq }));
        }
        names.push(framed.frame.type_name());
    }
    names.sort_unstable();
    names.dedup();
    // The table of PR-56, with `error` once.
    assert_eq!(
        names,
        [
            "bye",
            "error",
            "heartbeat",
            "heartbeat.ack",
            "hello",
            "job.ack",
            "job.cancel",
            "job.offer",
            "job.output",
            "job.output_ack",
            "job.result",
            "job.result_ack",
            "job.status",
            "policy.ack",
            "policy.set",
            "update.offer",
            "update.status",
        ]
    );
}

#[test]
fn pr_55_a_frame_without_a_usable_seq_closes_the_connection_and_any_other_uses_its_number_up() {
    let good = every_agent_frame().remove(1).encode(&LIMITS).expect("encodes");
    for bad in [
        serde_json::json!("2"),
        serde_json::json!(0),
        serde_json::json!(-1),
        serde_json::json!(null),
        serde_json::json!([2]),
    ] {
        assert_eq!(
            decode_agent_frame(&with_member(&good, &["seq"], bad.clone()), &LIMITS),
            Err(FrameError::Protocol),
            "seq {bad}"
        );
    }
    assert_eq!(
        decode_agent_frame(&with_member(&good, &["-seq"], serde_json::Value::Null), &LIMITS),
        Err(FrameError::Protocol)
    );
    // Bytes that section 3 refuses as a whole are not a frame.
    for not_a_frame in [&b"[1]"[..], b"{\"seq\":2,\"t\":\"heartbeat\",\"seq\":3}", b"{\"seq\":2.0}", b"\xff", b""] {
        assert_eq!(decode_agent_frame(not_a_frame, &LIMITS), Err(FrameError::Protocol));
    }
    // A valid seq is used up even when the rest is not a frame this side can read.
    assert_eq!(decode_agent_frame(b"{\"seq\":2}", &LIMITS), Err(FrameError::Invalid { seq: 2 }));
    assert_eq!(decode_agent_frame(b"{\"seq\":2,\"t\":7}", &LIMITS), Err(FrameError::Invalid { seq: 2 }));
    assert_eq!(
        decode_agent_frame(b"{\"seq\":2,\"t\":\"heartbeat\",\"re\":\"1\"}", &LIMITS),
        Err(FrameError::Invalid { seq: 2 })
    );

    let mut check = SeqCheck::new();
    assert_eq!(check.accept(1), Ok(()));
    assert_eq!(check.accept(2), Ok(()));
    for wrong in [2, 4, 0, u64::MAX] {
        assert_eq!(check.accept(wrong), Err(FrameError::Protocol), "{wrong} after 2");
    }
    assert_eq!(check.accept(3), Ok(()));
    assert_eq!(SeqCheck::new().accept(2), Err(FrameError::Protocol));
}

#[test]
fn pr_57_an_unknown_type_or_a_bad_member_is_answered_and_the_connection_stays_open() {
    assert_eq!(
        decode_agent_frame(b"{\"t\":\"inventory.disks\",\"seq\":4}", &LIMITS),
        Err(FrameError::UnknownType { seq: 4 })
    );
    assert_eq!(
        decode_server_frame(b"{\"t\":\"terminal.open\",\"seq\":4}", &LIMITS),
        Err(FrameError::UnknownType { seq: 4 })
    );
    let heartbeat = every_agent_frame().remove(1).encode(&LIMITS).expect("encodes");
    // PR-12: a member this version does not know is ignored.
    let extended = with_member(&heartbeat, &["a_member_from_the_future"], serde_json::json!({"x": [1, 2]}));
    assert!(decode_agent_frame(&extended, &LIMITS).is_ok());
    // PR-12: a known member with the wrong type, out of range, or over its limit makes the frame invalid.
    for (member, value) in [
        ("cpu_permille", serde_json::json!(1001)),
        ("cpu_permille", serde_json::json!("37")),
        ("uptime_s", serde_json::json!(-1)),
        ("pending_reboot", serde_json::json!(0)),
        ("policy_sha256", serde_json::json!("ABCD")),
        ("disks", serde_json::json!(vec![serde_json::json!({"mount": "/", "total_kib": 1, "free_kib": 1}); 17])),
        ("disks", serde_json::json!([{"mount": "m".repeat(129), "total_kib": 1, "free_kib": 1}])),
    ] {
        assert_eq!(
            decode_agent_frame(&with_member(&heartbeat, &[member], value), &LIMITS),
            Err(FrameError::Invalid { seq: 2 }),
            "{member}"
        );
    }
    assert_eq!(
        decode_agent_frame(&with_member(&heartbeat, &["-time_ms"], serde_json::Value::Null), &LIMITS),
        Err(FrameError::Invalid { seq: 2 })
    );
    // A reply that does not say what it answers.
    let ack = every_server_frame().remove(0).encode(&LIMITS).expect("encodes");
    assert_eq!(
        decode_server_frame(&with_member(&ack, &["-re"], serde_json::Value::Null), &LIMITS),
        Err(FrameError::Invalid { seq: 1 })
    );
}

#[test]
fn pr_18_each_frame_is_held_to_its_own_size_limit() {
    let pad = |bytes: &[u8], size: usize| with_member(bytes, &["pad"], "x".repeat(size).into());
    let frames = every_agent_frame();
    let hello = frames[0].encode(&LIMITS).expect("encodes");
    let heartbeat = frames[1].encode(&LIMITS).expect("encodes");
    // Over the limit for its type: invalid, and the connection stays open (section 16).
    assert_eq!(decode_agent_frame(&pad(&heartbeat, 4096), &LIMITS), Err(FrameError::Invalid { seq: 2 }));
    assert_eq!(decode_agent_frame(&pad(&hello, 16 * 1024), &LIMITS), Err(FrameError::Invalid { seq: 1 }));
    assert!(decode_agent_frame(&pad(&hello, 8 * 1024), &LIMITS).is_ok());
    // Over the limit for any frame: the connection closes with 4413, and nothing was parsed.
    assert_eq!(decode_agent_frame(&pad(&hello, 256 * 1024), &LIMITS), Err(FrameError::TooLarge));
    assert_eq!(decode_agent_frame(&vec![b'['; 256 * 1024 + 1], &LIMITS), Err(FrameError::TooLarge));
    assert_eq!(decode_server_frame(&vec![b'['; 1024 * 1024 + 1], &LIMITS), Err(FrameError::TooLarge));
    // A server that states lower limits is held to them, and so is what an agent sends it.
    let lower = Limits { frame_bytes_to_server: Some(256), ..Limits::default() }.effective();
    assert_eq!(decode_agent_frame(&hello, &lower), Err(FrameError::TooLarge));
    assert!(frames[0].encode(&lower).is_err());
    // A hello over its member limits.
    let mut big = hello_frame(|hello| hello.hostname = "h".repeat(256));
    assert!(big.encode(&LIMITS).is_err());
    big = hello_frame(|hello| {
        hello.capabilities =
            (0..65).map(|n| (format!("cap_{n}"), Capability { available: false, value: None, detail: None })).collect();
    });
    assert!(big.encode(&LIMITS).is_err());
    big = hello_frame(|hello| {
        hello.capabilities.insert("Not-A-Name".to_owned(), Capability { available: true, value: None, detail: None });
    });
    assert!(big.encode(&LIMITS).is_err());
}

fn hello_frame(change: impl FnOnce(&mut Hello)) -> Framed<AgentFrame> {
    let mut hello = hello();
    change(&mut hello);
    Framed { seq: 1, re: None, frame: AgentFrame::Hello(Box::new(hello)) }
}

// ---------------------------------------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------------------------------------

fn offer_bytes(change: impl FnOnce(&mut FullOffer)) -> Result<Vec<u8>, ownrmm_proto::EncodeError> {
    let mut offer = full_offer();
    change(&mut offer);
    Framed { seq: 6, re: None, frame: ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))) }.encode(&LIMITS)
}

fn refused(reason: AckReason) -> Result<Framed<ServerFrame>, FrameError> {
    Err(FrameError::OfferRefused { seq: 6, job_id: id(5), reason })
}

#[test]
fn pr_12_an_offer_that_cannot_be_used_is_refused_by_its_job_so_the_server_learns_which() {
    let good = offer_bytes(|_| {}).expect("encodes");
    assert!(decode_server_frame(&good, &LIMITS).is_ok());
    // A kind or an interpreter from a later version: unsupported.
    assert_eq!(
        decode_server_frame(&with_member(&good, &["kind"], "reboot".into()), &LIMITS),
        refused(AckReason::Unsupported)
    );
    assert_eq!(
        decode_server_frame(&with_member(&good, &["script", "interpreter"], "fish".into()), &LIMITS),
        refused(AckReason::Unsupported)
    );
    // Everything else that is wrong with it: invalid.
    for (path, value) in [
        (vec!["timeout_s"], serde_json::json!(0)),
        (vec!["timeout_s"], serde_json::json!(86_401)),
        (vec!["output_cap_bytes"], serde_json::json!(262_145)),
        (vec!["expires_ms"], serde_json::json!(1_800_000_000_000_u64)),
        (vec!["script", "body_sha256"], serde_json::json!(Sha256Hex::of(b"another script").to_string())),
        (vec!["script", "body"], serde_json::json!("changed after it was hashed")),
        (vec!["script", "args"], serde_json::json!(vec!["a"; 65])),
        (vec!["script", "args"], serde_json::json!(["a\u{0}b"])),
        (vec!["script", "args"], serde_json::json!(vec!["x".repeat(4096); 5])),
        (vec!["script", "env"], serde_json::json!({"1BAD": "x"})),
        (vec!["script", "env"], serde_json::json!({"BAD-NAME": "x"})),
        (vec!["script", "env"], serde_json::json!({"OK": "nul\u{0}"})),
        (vec!["script", "env"], serde_json::json!({"OK": "x".repeat(4097)})),
        (vec!["script", "stdin"], serde_json::json!(ownrmm_proto::encoding::b64_encode(&vec![0; 65_537]))),
        (vec!["script", "stdin"], serde_json::json!("not base64!")),
        (vec!["kind"], serde_json::json!(7)),
        (vec!["reminder"], serde_json::json!("true")),
        (vec!["-script"], serde_json::Value::Null),
        (vec!["-kind"], serde_json::Value::Null),
        // A reminder carries no script (PR-136).
        (vec!["reminder"], serde_json::json!(true)),
    ] {
        assert_eq!(
            decode_server_frame(&with_member(&good, &path, value), &LIMITS),
            refused(AckReason::Invalid),
            "{path:?}"
        );
    }
    // Without a job that can be read there is nothing to acknowledge: an `error` frame.
    for job_id in [serde_json::json!("not-an-id"), serde_json::json!(5), serde_json::Value::Null] {
        assert_eq!(
            decode_server_frame(&with_member(&good, &["job_id"], job_id), &LIMITS),
            Err(FrameError::Invalid { seq: 6 })
        );
    }
    // An offer with no cap takes the default of PR-70.
    let defaulted = decode_server_frame(&with_member(&good, &["-output_cap_bytes"], serde_json::Value::Null), &LIMITS)
        .expect("decodes");
    assert!(
        matches!(defaulted.frame, ServerFrame::JobOffer(JobOffer::Full(offer)) if offer.output_cap_bytes == 262_144)
    );
    // The encoder refuses what the decoder would.
    assert!(offer_bytes(|offer| offer.timeout_s = 0).is_err());
    assert!(offer_bytes(|offer| offer.script.body.push('\0')).is_err());
    assert!(offer_bytes(|offer| offer.script.body.push('x')).is_err(), "the hash no longer matches");
}

#[test]
fn pr_144_secret_names_are_sorted_members_of_env_and_a_script_never_shows_a_value() {
    let good = offer_bytes(|_| {}).expect("encodes");
    for names in [
        serde_json::json!(["NOT_IN_ENV"]),
        serde_json::json!(["API_TOKEN", "API_TOKEN"]),
        serde_json::json!(["GREETING", "API_TOKEN"]),
        serde_json::json!(["api_token"]),
        serde_json::json!("API_TOKEN"),
    ] {
        assert_eq!(
            decode_server_frame(&with_member(&good, &["script", "secret_env"], names.clone()), &LIMITS),
            refused(AckReason::Invalid),
            "{names}"
        );
    }
    for names in [serde_json::json!([]), serde_json::json!(["API_TOKEN", "GREETING"])] {
        assert!(decode_server_frame(&with_member(&good, &["script", "secret_env"], names), &LIMITS).is_ok());
    }
    // An empty list is the same as an absent one, and is not written (item 2).
    let without =
        decode_server_frame(&with_member(&good, &["script", "-secret_env"], serde_json::Value::Null), &LIMITS)
            .expect("decodes");
    let empty = decode_server_frame(&with_member(&good, &["script", "secret_env"], serde_json::json!([])), &LIMITS)
        .expect("decodes");
    assert_eq!(without, empty);
    assert!(!String::from_utf8(empty.encode(&LIMITS).expect("encodes")).expect("utf-8").contains("secret_env"));
    // Item 4: no value of args, env or stdin reaches a log through `Debug`, declared secret or not.
    let mut script = script();
    script.args.push("an-argument-value".to_owned());
    script.stdin = Some(Bytes(b"standard-input-value".to_vec()));
    let offer = JobOffer::Full(Box::new(FullOffer { script, ..full_offer() }));
    let shown = format!("{offer:?} {:?}", ServerFrame::JobOffer(offer.clone()));
    for value in ["s3cr3t-value", "hello", "an-argument-value", "standard-input-value", "Write-Output"] {
        assert!(!shown.contains(value), "{value} is in {shown}");
    }
    assert!(shown.contains("API_TOKEN") && shown.contains("GREETING"), "names are shown: {shown}");
    // A reminder carries no script and so no secret.
    let reminder = Framed {
        seq: 1,
        re: None,
        frame: ServerFrame::JobOffer(JobOffer::Reminder(Reminder { job_id: id(5), expires_ms: 9, received: 0 })),
    };
    assert_eq!(
        String::from_utf8(reminder.encode(&LIMITS).expect("encodes")).expect("utf-8").matches("script").count(),
        0
    );
}

#[test]
fn pr_135_on_windows_powershell_and_cmd_take_no_arguments_and_no_two_names_differ_only_in_case() {
    let mut with_args = Script::new(Interpreter::Cmd, "echo %GREETING%".to_owned());
    with_args.args.push("anything & calc.exe".to_owned());
    assert_eq!(with_args.validate(), Ok(()));
    assert_eq!(with_args.check_for(OsFamily::Windows), Err(AckReason::Invalid));
    assert_eq!(with_args.check_for(OsFamily::Linux), Ok(()));
    let mut bash = Script::new(Interpreter::Bash, "echo \"$1\"".to_owned());
    bash.args.push("an argument".to_owned());
    assert_eq!(bash.check_for(OsFamily::Windows), Ok(()), "the rule is about powershell and cmd");
    let mut cased = Script::new(Interpreter::Powershell, "$env:Path".to_owned());
    cased.env.insert("Path".to_owned(), "a".to_owned());
    cased.env.insert("PATH".to_owned(), "b".to_owned());
    assert_eq!(cased.validate(), Ok(()));
    assert_eq!(cased.check_for(OsFamily::Windows), Err(AckReason::Invalid));
    assert_eq!(cased.check_for(OsFamily::Macos), Ok(()));
}

#[test]
fn pr_74_an_offer_is_judged_against_the_servers_time_which_is_passed_in() {
    let offer = full_offer();
    assert_eq!(offer.check_times(offer.created_ms), Ok(()));
    assert_eq!(offer.check_times(offer.expires_ms), Ok(()));
    assert_eq!(offer.check_times(offer.expires_ms + 1), Err(AckReason::Expired));
    let thirty_days = 30 * 24 * 60 * 60 * 1000;
    let long = FullOffer { expires_ms: offer.created_ms + thirty_days + 1, ..offer.clone() };
    assert_eq!(long.check_times(offer.created_ms), Err(AckReason::Invalid));
    assert_eq!(
        FullOffer { expires_ms: offer.created_ms + thirty_days, ..offer.clone() }.check_times(offer.created_ms),
        Ok(())
    );
}

#[test]
fn pr_74_a_job_ack_is_one_of_three_shapes() {
    let ack = |json: &str| {
        decode_agent_frame(
            format!("{{\"t\":\"job.ack\",\"seq\":1,\"job_id\":\"{}\",{json}}}", id(5)).as_bytes(),
            &LIMITS,
        )
        .map(|framed| framed.frame)
    };
    assert_eq!(ack("\"accepted\":true"), Ok(AgentFrame::JobAck(JobAck::Accepted { job_id: id(5) })));
    assert_eq!(
        ack("\"accepted\":true,\"duplicate\":true,\"state\":\"interrupted\""),
        Ok(AgentFrame::JobAck(JobAck::Duplicate { job_id: id(5), state: AgentJobState::Interrupted }))
    );
    assert_eq!(
        ack("\"accepted\":false,\"reason\":\"busy\""),
        Ok(AgentFrame::JobAck(JobAck::Refused { job_id: id(5), reason: AckReason::Busy }))
    );
    for contradictory in [
        "\"accepted\":true,\"reason\":\"busy\"",
        "\"accepted\":true,\"duplicate\":true",
        "\"accepted\":true,\"state\":\"running\"",
        "\"accepted\":false",
        "\"accepted\":false,\"duplicate\":true,\"state\":\"running\"",
        "\"accepted\":false,\"reason\":\"because\"",
        "\"accepted\":\"yes\"",
    ] {
        assert_eq!(ack(contradictory), Err(FrameError::Invalid { seq: 1 }), "{contradictory}");
    }
}

#[test]
fn pr_79_and_pr_86_results_and_output_are_held_to_their_ranges() {
    let frame = |frame: AgentFrame| Framed { seq: 1, re: None, frame }.encode(&LIMITS);
    let result = |change: fn(&mut JobResult)| {
        let mut result = job_result();
        change(&mut result);
        frame(AgentFrame::JobResult(result))
    };
    assert!(result(|_| {}).is_ok());
    assert!(result(|result| result.exit_code = Some(4_294_967_295)).is_ok());
    assert!(result(|result| result.exit_code = Some(-2_147_483_648)).is_ok());
    assert!(result(|result| result.exit_code = None).is_ok());
    assert!(result(|result| result.exit_code = Some(4_294_967_296)).is_err());
    assert!(result(|result| result.exit_code = Some(-2_147_483_649)).is_err());
    assert!(result(|result| result.state = AgentJobState::Running).is_err(), "a result is a final state");
    assert!(result(|result| result.output_kept_bytes = 8).is_err(), "kept more than produced");
    assert!(result(|result| (result.output_bytes, result.output_kept_bytes) = (262_145, 262_145)).is_err());

    let output = |offset: u64, size: usize| {
        frame(AgentFrame::JobOutput(JobOutput {
            job_id: id(5),
            stream: Stream::Stderr,
            offset,
            data: Bytes(vec![0; size]),
        }))
    };
    assert!(output(0, 16_384).is_ok());
    assert!(output(0, 0).is_err(), "a piece holds at least one byte");
    assert!(output(0, 16_385).is_err());
    assert!(output(262_144 - 10, 10).is_ok());
    assert!(output(262_144 - 10, 11).is_err(), "it would pass the cap");
    assert!(
        frame(AgentFrame::JobStatus(JobStatus { job_id: id(5), state: AgentJobState::Finished, started_ms: 1 }))
            .is_err()
    );
}

#[test]
fn pr_93_a_policy_whose_hash_does_not_match_is_still_a_frame_the_agent_can_answer() {
    let set = PolicySet { version: 1, sha256: Sha256Hex::of(b"another document"), document: Bytes(b"{}".to_vec()) };
    assert!(!set.hash_matches());
    let bytes = Framed { seq: 1, re: None, frame: ServerFrame::PolicySet(set) }.encode(&LIMITS).expect("encodes");
    assert!(
        matches!(decode_server_frame(&bytes, &LIMITS).expect("decodes").frame, ServerFrame::PolicySet(set) if !set.hash_matches())
    );
    let too_big = PolicySet { version: 1, sha256: Sha256Hex::of(b""), document: Bytes(vec![b' '; 262_145]) };
    assert!(Framed { seq: 1, re: None, frame: ServerFrame::PolicySet(too_big) }.encode(&LIMITS).is_err());
    let contradictory = PolicyAck { sha256: Sha256Hex::of(b""), accepted: true, reason: Some(PolicyRefusal::Invalid) };
    assert!(Framed { seq: 1, re: Some(1), frame: AgentFrame::PolicyAck(contradictory) }.encode(&LIMITS).is_err());
    assert!(
        Framed {
            seq: 1,
            re: None,
            frame: ServerFrame::Bye(Bye { reason: ByeReason::RateLimited, retry_after_s: 3601 })
        }
        .encode(&LIMITS)
        .is_err()
    );
}

/// Prints one valid message a line: the seed corpus of the fuzz target, under `fuzz/seeds/`. CONTRIBUTING.md
/// has the command that writes the files.
#[test]
#[ignore = "prints the fuzz seed corpus; run it with --ignored --nocapture when a message type is added"]
fn print_the_fuzz_seed_corpus() {
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    seeds.extend(every_agent_frame().iter().map(|framed| framed.encode(&LIMITS).expect("encodes")));
    seeds.extend(every_server_frame().iter().map(|framed| framed.encode(&LIMITS).expect("encodes")));
    let key = device_key(1);
    let token = EnrollmentToken::from_random(&[2; 32]);
    seeds.push(build_enroll_request(&key, &token, facts()).expect("builds"));
    let challenge = Challenge { nonce: FixedBytes([4; 32]), server_time_ms: 1_800_000_000_000 };
    seeds.push(challenge.encode().expect("encodes"));
    seeds.push(Auth::build(&key, &id(1), &challenge, AUDIENCE, Version::new(0, 1, 0), 1).expect("builds"));
    let welcome = Welcome {
        session_id: id(3),
        server_time_ms: 9,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: Vec::new(),
    };
    seeds.push(welcome.encode().expect("encodes"));
    seeds.push(EnrollResponse { device_id: id(7), server_time_ms: 5 }.encode().expect("encodes"));
    seeds.push(token.expose().as_bytes().to_vec());
    for seed in seeds {
        println!("SEED {}", String::from_utf8(seed).expect("every message is UTF-8"));
    }
}

// ---------------------------------------------------------------------------------------------------------
// Property tests and the fuzz entry
// ---------------------------------------------------------------------------------------------------------

fn any_id() -> impl Strategy<Value = Id> {
    any::<[u8; 16]>().prop_map(Id::from_bytes)
}

fn any_sha() -> impl Strategy<Value = Sha256Hex> {
    any::<[u8; 32]>().prop_map(Sha256Hex)
}

fn any_version() -> impl Strategy<Value = Version> {
    any::<(u16, u16, u16)>().prop_map(|(major, minor, patch)| Version::new(major, minor, patch))
}

/// An integer as the wire allows it: up to 2^53 − 1.
fn any_int() -> impl Strategy<Value = u64> {
    prop_oneof![0..=1_000u64, 0..=((1u64 << 53) - 1)]
}

/// Text that exercises escaping: quotes, backslashes, control characters, and characters of every width.
fn any_text(max_chars: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![any::<char>(), prop::char::range(' ', '~'), Just('"'), Just('\\'), Just('\n'), Just('\u{1f600}')],
        0..=max_chars,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn any_name(extra: &'static str, max: usize) -> impl Strategy<Value = String> {
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().chain(extra.chars()).collect();
    prop::collection::vec(prop::sample::select(alphabet), 1..=max).prop_map(|chars| chars.into_iter().collect())
}

fn any_state() -> impl Strategy<Value = AgentJobState> {
    prop::sample::select(vec![
        AgentJobState::Accepted,
        AgentJobState::Running,
        AgentJobState::Finished,
        AgentJobState::TimedOut,
        AgentJobState::Cancelled,
        AgentJobState::FailedToStart,
        AgentJobState::Interrupted,
        AgentJobState::Expired,
    ])
}

fn any_hello() -> impl Strategy<Value = Hello> {
    let os = (
        prop::sample::select(vec![OsFamily::Windows, OsFamily::Macos, OsFamily::Linux]),
        any_text(20),
        any_text(20),
        any_text(20),
        any_text(20),
        prop::sample::select(vec![Arch::X86_64, Arch::Aarch64]),
    )
        .prop_map(|(family, name, version, build, edition, arch)| OsInfo {
            family,
            name,
            version,
            build,
            edition,
            arch,
        });
    let capability = (any::<bool>(), prop::option::of(any_text(12)), prop::option::of(any_text(40)))
        .prop_map(|(available, value, detail)| Capability { available, value, detail });
    (
        any_text(40),
        os,
        (any_version(), any_text(12)),
        (prop::option::of(any_text(12)), -86_400..=86_400i32),
        any_int(),
        prop::option::of(any_sha()),
        prop::collection::btree_map(any_name("_-", 12), 1..=u16::MAX, 0..4),
        any_id(),
        prop::collection::btree_map(any_name("_", 12), capability, 0..6),
        prop::collection::vec(any_name(".-", 12), 0..4),
    )
        .prop_map(
            |(
                hostname,
                os,
                (version, target),
                (iana, utc_offset_s),
                boot_time_ms,
                policy_sha256,
                policy_schemas,
                journal_id,
                capabilities,
                features,
            )| Hello {
                hostname,
                os,
                agent: AgentInfo { version, target },
                timezone: Timezone { iana, utc_offset_s },
                boot_time_ms,
                policy_sha256,
                policy_schemas,
                journal_id,
                capabilities,
                features,
            },
        )
}

fn any_heartbeat() -> impl Strategy<Value = Heartbeat> {
    let disk = (any_text(20), any_int(), any_int()).prop_map(|(mount, total_kib, free_kib)| Disk {
        mount,
        total_kib,
        free_kib,
    });
    (
        any_int(),
        any_int(),
        0..=1000u16,
        any_int(),
        any_int(),
        prop::collection::vec(disk, 0..4),
        prop::option::of(any_sha()),
        any::<bool>(),
        any::<u32>(),
    )
        .prop_map(
            |(
                time_ms,
                uptime_s,
                cpu_permille,
                mem_total_kib,
                mem_used_kib,
                disks,
                policy_sha256,
                pending_reboot,
                jobs_running,
            )| Heartbeat {
                time_ms,
                uptime_s,
                cpu_permille,
                mem_total_kib,
                mem_used_kib,
                disks,
                policy_sha256,
                pending_reboot,
                jobs_running,
            },
        )
}

fn any_agent_frame() -> impl Strategy<Value = AgentFrame> {
    let reasons = vec![
        AckReason::Unknown,
        AckReason::Expired,
        AckReason::Unsupported,
        AckReason::Invalid,
        AckReason::Busy,
        AckReason::JournalFull,
    ];
    let ack = prop_oneof![
        any_id().prop_map(|job_id| JobAck::Accepted { job_id }),
        (any_id(), any_state()).prop_map(|(job_id, state)| JobAck::Duplicate { job_id, state }),
        (any_id(), prop::sample::select(reasons)).prop_map(|(job_id, reason)| JobAck::Refused { job_id, reason }),
    ];
    let output = (any_id(), any::<bool>(), 0..=200_000u64, prop::collection::vec(any::<u8>(), 1..200)).prop_map(
        |(job_id, stdout, offset, data)| JobOutput {
            job_id,
            stream: if stdout { Stream::Stdout } else { Stream::Stderr },
            offset,
            data: Bytes(data),
        },
    );
    let result = (
        any_id(),
        any_state().prop_filter("final", |state| state.is_final()),
        prop::option::of(-2_147_483_648..=4_294_967_295i64),
        prop::option::of(any_int()),
        any_int(),
        0..=262_144u64,
        any_int(),
        any_sha(),
    )
        .prop_map(
            |(job_id, state, exit_code, started_ms, finished_ms, output_kept_bytes, extra, output_sha256)| JobResult {
                job_id,
                state,
                exit_code,
                started_ms,
                finished_ms,
                output_bytes: output_kept_bytes + (extra >> 20),
                output_kept_bytes,
                output_sha256,
            },
        );
    let refusals = vec![PolicyRefusal::HashMismatch, PolicyRefusal::Invalid, PolicyRefusal::UnsupportedSchema];
    let policy_ack = (any_sha(), prop::option::of(prop::sample::select(refusals)))
        .prop_map(|(sha256, reason)| PolicyAck { sha256, accepted: reason.is_none(), reason });
    let states = vec![
        UpdateState::Refused,
        UpdateState::Downloading,
        UpdateState::Verified,
        UpdateState::Installed,
        UpdateState::Failed,
        UpdateState::RolledBack,
    ];
    let update = (any_version(), prop::sample::select(states), prop::option::of(any_text(16)))
        .prop_map(|(version, state, reason)| UpdateStatus { version, state, reason });
    prop_oneof![
        any_hello().prop_map(|hello| AgentFrame::Hello(Box::new(hello))),
        any_heartbeat().prop_map(AgentFrame::Heartbeat),
        ack.prop_map(AgentFrame::JobAck),
        (any_id(), any_int()).prop_map(|(job_id, started_ms)| AgentFrame::JobStatus(JobStatus {
            job_id,
            state: AgentJobState::Running,
            started_ms
        })),
        output.prop_map(AgentFrame::JobOutput),
        result.prop_map(AgentFrame::JobResult),
        policy_ack.prop_map(AgentFrame::PolicyAck),
        update.prop_map(AgentFrame::UpdateStatus),
    ]
}

fn any_script() -> impl Strategy<Value = Script> {
    let interpreters = vec![
        Interpreter::Powershell,
        Interpreter::Cmd,
        Interpreter::Bash,
        Interpreter::Sh,
        Interpreter::Zsh,
        Interpreter::Python3,
        Interpreter::Osascript,
    ];
    let no_nul = |max| any_text(max).prop_map(|text| text.replace('\0', " "));
    let env_name = any_name("_ABCXYZ", 10)
        .prop_filter("no leading digit", |name| !name.starts_with(|first: char| first.is_ascii_digit()));
    (
        prop::sample::select(interpreters),
        no_nul(200),
        prop::collection::vec(no_nul(20), 0..4),
        prop::collection::btree_map(env_name, (no_nul(20), any::<bool>()), 0..5),
        prop::option::of(prop::collection::vec(any::<u8>(), 0..100)),
    )
        .prop_map(|(interpreter, body, args, env, stdin)| {
            let mut script = Script::new(interpreter, body);
            script.args = args;
            script.secret_env = env.iter().filter(|(_, (_, secret))| *secret).map(|(name, _)| name.clone()).collect();
            script.env = env.into_iter().map(|(name, (value, _))| (name, value)).collect();
            script.stdin = stdin.map(Bytes);
            script
        })
}

fn any_server_frame() -> impl Strategy<Value = ServerFrame> {
    let offer = (any_id(), 0..=(1u64 << 52), 1..=(1u64 << 40), 1..=86_400u32, 0..=262_144u64, any_script()).prop_map(
        |(job_id, created_ms, life, timeout_s, output_cap_bytes, script)| {
            JobOffer::Full(Box::new(FullOffer {
                job_id,
                created_ms,
                expires_ms: created_ms + life,
                timeout_s,
                output_cap_bytes,
                script,
            }))
        },
    );
    let reminder = (any_id(), any_int(), any_int())
        .prop_map(|(job_id, expires_ms, received)| JobOffer::Reminder(Reminder { job_id, expires_ms, received }));
    let policy = (any_int(), any_sha(), prop::collection::vec(any::<u8>(), 0..300))
        .prop_map(|(version, sha256, document)| PolicySet { version, sha256, document: Bytes(document) });
    let envelope = (
        any_name(".-", 30),
        any_text(20),
        prop::collection::vec(any::<u8>(), 0..200),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
    )
        .prop_map(|(purpose, key_id, payload, first, second)| {
            let mut signature = [0u8; 64];
            signature[..32].copy_from_slice(&first);
            signature[32..].copy_from_slice(&second);
            Envelope { purpose, key_id, payload: Bytes(payload), signature: FixedBytes(signature) }
        });
    let reasons = vec![ByeReason::Restart, ByeReason::Shutdown, ByeReason::Replaced, ByeReason::RateLimited];
    prop_oneof![
        offer.prop_map(ServerFrame::JobOffer),
        reminder.prop_map(ServerFrame::JobOffer),
        (any_id(), any_int())
            .prop_map(|(job_id, received)| ServerFrame::JobOutputAck(JobOutputAck { job_id, received })),
        any_id().prop_map(|job_id| ServerFrame::JobResultAck(JobRef { job_id })),
        any_id().prop_map(|job_id| ServerFrame::JobCancel(JobRef { job_id })),
        policy.prop_map(ServerFrame::PolicySet),
        envelope.prop_map(|manifest| ServerFrame::UpdateOffer(UpdateOffer { manifest })),
        (prop::sample::select(reasons), 0..=3600u32)
            .prop_map(|(reason, retry_after_s)| ServerFrame::Bye(Bye { reason, retry_after_s })),
    ]
}

fn any_seq() -> impl Strategy<Value = (u64, Option<u64>)> {
    (1..=((1u64 << 53) - 1), prop::option::of(1..=((1u64 << 53) - 1)))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    #[test]
    fn every_agent_frame_round_trips((seq, re) in any_seq(), frame in any_agent_frame()) {
        let framed = Framed { seq, re, frame };
        let bytes = framed.encode(&LIMITS).expect("a generated frame is within its limits");
        prop_assert_eq!(decode_agent_frame(&bytes, &LIMITS), Ok(framed));
        ownrmm_proto::fuzz::decode_everything(&bytes);
    }

    #[test]
    fn every_server_frame_round_trips((seq, re) in any_seq(), frame in any_server_frame()) {
        let framed = Framed { seq, re, frame };
        let bytes = framed.encode(&LIMITS).expect("a generated frame is within its limits");
        prop_assert_eq!(decode_server_frame(&bytes, &LIMITS), Ok(framed));
        ownrmm_proto::fuzz::decode_everything(&bytes);
    }

    #[test]
    fn the_reply_frames_round_trip(seq in 1..=1_000_000u64, re in 1..=1_000_000u64, time in any_int(), code in any_name("_", 32), message in any_text(60)) {
        let ack = Framed { seq, re: Some(re), frame: ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: time }) };
        prop_assert_eq!(decode_server_frame(&ack.encode(&LIMITS).expect("encodes"), &LIMITS), Ok(ack));
        let error = ErrorFrame { code, message };
        let to_agent = Framed { seq, re: Some(re), frame: ServerFrame::Error(error.clone()) };
        prop_assert_eq!(decode_server_frame(&to_agent.encode(&LIMITS).expect("encodes"), &LIMITS), Ok(to_agent));
        let to_server = Framed { seq, re: Some(re), frame: AgentFrame::Error(error) };
        prop_assert_eq!(decode_agent_frame(&to_server.encode(&LIMITS).expect("encodes"), &LIMITS), Ok(to_server));
    }

    #[test]
    fn the_handshake_and_enrollment_messages_round_trip(
        seed in any::<[u8; 32]>(), random in any::<[u8; 32]>(), nonce in any::<[u8; 32]>(), device in any_id(), session in any_id(),
        hostname in any_text(40), version in any_version(), time in any_int(), interval in 30..=300u32, jobs in prop::option::of(1..=10u64),
    ) {
        let key = SigningKey::from_seed(KeyFamily::Device, &seed);
        let token = EnrollmentToken::from_random(&random);
        let facts = EnrollFacts { hostname, agent_version: version, time_ms: time, ..facts() };
        let request = build_enroll_request(&key, &token, facts.clone()).expect("builds");
        let verified = verify_enroll_request(&request, AUDIENCE).expect("verifies");
        prop_assert_eq!(verified.public_key.to_bytes(), key.public_key().to_bytes());
        prop_assert_eq!(&verified.payload.hostname, &facts.hostname);
        prop_assert_eq!(verified.payload.agent_version, version);

        let challenge = Challenge { nonce: FixedBytes(nonce), server_time_ms: time };
        prop_assert_eq!(Challenge::decode(&challenge.encode().expect("encodes")), Ok(challenge.clone()));
        let auth = Auth::decode(&Auth::build(&key, &device, &challenge, AUDIENCE, version, time).expect("builds")).expect("decodes");
        let expected = HandshakeExpectation { nonce: &challenge.nonce, audience: AUDIENCE, protocol: PROTOCOL_V1 };
        let payload = auth.verify(&key.public_key(), &expected).expect("verifies");
        prop_assert_eq!((payload.device_id, payload.agent_version, payload.time_ms), (device.clone(), version, time));

        let welcome = Welcome { session_id: session, server_time_ms: time, heartbeat_interval_s: interval, limits: Limits { jobs_held: jobs, ..Limits::defaults() }, features: Vec::new() };
        prop_assert_eq!(Welcome::decode(&welcome.encode().expect("encodes")), Ok(welcome));
        let response = EnrollResponse { device_id: device, server_time_ms: time };
        prop_assert_eq!(EnrollResponse::decode(&response.encode().expect("encodes")), Ok(response));
    }

    #[test]
    fn pr_18_no_decoder_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..2048)) {
        ownrmm_proto::fuzz::decode_everything(&data);
    }

    #[test]
    fn pr_18_no_decoder_panics_on_arbitrary_json(text in "[\\[\\]{}\":,\\\\ a-z0-9.eE+\\-_utfnsqjob]{0,300}") {
        ownrmm_proto::fuzz::decode_everything(text.as_bytes());
        ownrmm_proto::fuzz::decode_everything(format!("{{\"seq\":1,\"t\":\"job.offer\",{text}}}").as_bytes());
    }

    #[test]
    fn pr_18_no_decoder_panics_on_a_valid_frame_with_bytes_changed(
        frame in any_server_frame(), agent_frame in any_agent_frame(), edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0..3u8), 1..6),
    ) {
        let server = Framed { seq: 1, re: Some(1), frame }.encode(&LIMITS).expect("encodes");
        let agent = Framed { seq: 1, re: Some(1), frame: agent_frame }.encode(&LIMITS).expect("encodes");
        for mut bytes in [server, agent] {
            for (index, byte, kind) in &edits {
                let at = index.index(bytes.len());
                match kind {
                    0 => bytes[at] = *byte,
                    1 => bytes.insert(at, *byte),
                    _ => { bytes.remove(at); }
                }
                if bytes.is_empty() {
                    break;
                }
            }
            ownrmm_proto::fuzz::decode_everything(&bytes);
        }
    }
}
