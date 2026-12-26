//! A signed job on the channel: the members of `job.offer`, `job.ack` and `job.result` that signed-script mode adds
//! (`docs/spec/protocol.md`, `PR-203` to `PR-205`).

#![expect(clippy::expect_used, reason = "fixtures")]

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::{Clock, Field, Refusal, SIGNED_OFFER_BYTES, STATEMENT_BYTES, SecretSalt, TrustRefusal};
use ownrmm_proto::job::{
    AckReason, AgentJobState, CheckRefusal, FullOffer, Interpreter, JobAck, JobOffer, JobResult, JobSignature, Script,
    SignedOffer, signed_job_negotiated,
};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::{Envelope, Purpose};
use serde_json::{Value as Json, json};

const LIMITS: &EffectiveLimits = &EffectiveLimits::BUILT_IN;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn offer() -> FullOffer {
    let mut script = Script::new(Interpreter::Powershell, "Write-Output $env:WHO".to_owned());
    script.env.insert("WHO".to_owned(), "marker-value".to_owned());
    script.secret_env.push("WHO".to_owned());
    FullOffer { job_id: id(5), created_ms: 1, expires_ms: 9_000, timeout_s: 60, output_cap_bytes: 1_024, script }
}

fn statement(payload: Vec<u8>) -> Envelope {
    Envelope {
        purpose: Purpose::Script.as_str().to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        payload: Bytes(payload),
        signature: FixedBytes([7; 64]),
    }
}

fn signed(salt: Option<SecretSalt>) -> JobOffer {
    let signature = JobSignature { statement: statement(b"marker-payload".to_vec()), salt };
    JobOffer::Signed(Box::new(SignedOffer { offer: offer(), signature }))
}

fn written(offer: JobOffer) -> Json {
    let bytes = Framed { seq: 1, re: None, frame: ServerFrame::JobOffer(offer) }.encode(LIMITS).expect("a frame");
    serde_json::from_slice(&bytes).expect("JSON")
}

fn read_offer(frame: &Json) -> Result<JobOffer, FrameError> {
    match decode_server_frame(&serde_json::to_vec(frame).expect("JSON"), LIMITS)?.frame {
        ServerFrame::JobOffer(offer) => Ok(offer),
        other => panic!("{other:?}"),
    }
}

fn read_ack(ack: Json) -> Result<JobAck, FrameError> {
    match decode_agent_frame(&serde_json::to_vec(&ack).expect("JSON"), LIMITS)?.frame {
        AgentFrame::JobAck(ack) => Ok(ack),
        other => panic!("{other:?}"),
    }
}

#[test]
fn pr_203_a_signed_offer_is_the_same_offer_with_two_members_more() {
    let salt = SecretSalt(FixedBytes([9; 32]));
    for offer_as_sent in [signed(None), signed(Some(salt))] {
        let mut frame = written(offer_as_sent.clone());
        assert_eq!(read_offer(&frame), Ok(offer_as_sent.clone()));
        let members = frame.as_object_mut().expect("an object");
        assert!(members.remove("statement").is_some());
        members.remove("salt");
        assert_eq!(frame, written(JobOffer::Full(Box::new(offer()))), "without them it is the frame of version 1");
        let shown = format!("{offer_as_sent:?}");
        assert!(!shown.contains("marker") && !shown.contains("9, 9"), "PR-144: {shown}");
    }
}

#[test]
fn pr_203_what_is_not_in_the_form_is_invalid_and_names_the_job() {
    let whole = written(signed(Some(SecretSalt(FixedBytes([9; 32])))));
    let changed = |name: &str, value: Option<Json>| {
        let mut frame = whole.clone();
        let members = frame.as_object_mut().expect("an object");
        match value {
            Some(value) => members.insert(name.to_owned(), value),
            None => members.remove(name),
        };
        frame
    };
    let mut reminder =
        json!({"t": "job.offer", "seq": 1, "job_id": id(5), "expires_ms": 9_000, "reminder": true, "received": 0});
    assert!(matches!(read_offer(&reminder), Ok(JobOffer::Reminder(_))));
    reminder["statement"] = whole["statement"].clone();
    for frame in [
        changed("statement", None),
        changed("statement", Some(Json::Null)),
        changed("statement", Some(json!("text"))),
        changed("statement", Some(json!({"purpose": "ownrmm.v1.script"}))),
        changed("salt", Some(Json::Null)),
        changed("salt", Some(json!("AAAA"))),
        reminder,
    ] {
        let refused = FrameError::OfferRefused { seq: 1, job_id: id(5), reason: AckReason::Invalid };
        assert_eq!(read_offer(&frame), Err(refused), "{frame}");
    }
}

#[test]
fn pr_203_the_largest_statement_and_its_salt_fit_in_what_the_server_counts() {
    let plain = written(JobOffer::Full(Box::new(offer()))).to_string().len();
    let signature =
        JobSignature { statement: statement(vec![0; STATEMENT_BYTES]), salt: Some(SecretSalt(FixedBytes([9; 32]))) };
    let frame = written(JobOffer::Signed(Box::new(SignedOffer { offer: offer(), signature })));
    let more = frame.to_string().len() - plain;
    assert!((40_000..=SIGNED_OFFER_BYTES).contains(&more), "{more}");
}

#[test]
fn pr_204_an_ack_says_why_the_check_refused_and_whether_that_can_pass() {
    for (check, passes, reason, detail) in [
        (CheckRefusal::from(Refusal::Unsigned), false, "unsigned", None),
        (Refusal::Mismatch(Field::OutputCapBytes).into(), false, "mismatch", Some("output_cap_bytes")),
        (Refusal::KeyListExpired(Clock::SignedFloor).into(), true, "key_list_expired", Some("signed_floor")),
        (TrustRefusal::NoRecord.into(), true, "no_record", None),
    ] {
        let ack = JobAck::Unauthorized { job_id: id(5), passes, check };
        let bytes =
            Framed { seq: 1, re: None, frame: AgentFrame::JobAck(ack.clone()) }.encode(LIMITS).expect("a frame");
        let mut expected = json!({"t": "job.ack", "seq": 1, "job_id": id(5), "accepted": false, "check": reason});
        expected["reason"] = json!(if passes { "not_ready" } else { "unauthorized" });
        if let Some(detail) = detail {
            expected["detail"] = json!(detail);
        }
        assert_eq!(serde_json::from_slice::<Json>(&bytes).expect("JSON"), expected);
        assert_eq!(read_ack(expected), Ok(ack));
    }
    let ack = |more: Json| {
        let mut ack = json!({"t": "job.ack", "seq": 1, "job_id": id(5), "accepted": false});
        ack.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
        read_ack(ack)
    };
    assert!(ack(json!({"reason": "unauthorized", "check": "a_later_reason"})).is_ok(), "a later name needs no feature");
    assert!(ack(json!({"reason": "busy"})).is_ok());
    for bad in [
        json!({"reason": "unauthorized"}),
        json!({"reason": "unauthorized", "detail": "wall"}),
        json!({"reason": "unauthorized", "check": "<b>"}),
        json!({"reason": "unauthorized", "check": "x".repeat(33)}),
        json!({"reason": "not_ready", "check": "no_time", "detail": "A B"}),
        json!({"reason": "busy", "check": "unsigned"}),
        json!({"reason": "busy", "check": "<b>"}),
        json!({"accepted": true, "check": "unsigned"}),
        json!({"reason": "something_else", "check": "unsigned"}),
    ] {
        assert_eq!(ack(bad.clone()), Err(FrameError::Invalid { seq: 1 }), "{bad}");
    }
}

#[test]
fn pr_205_a_result_says_why_the_check_ended_a_job_that_never_started() {
    let mut result = JobResult {
        job_id: id(5),
        state: AgentJobState::FailedToStart,
        exit_code: None,
        started_ms: None,
        finished_ms: 7,
        output_bytes: 0,
        output_kept_bytes: 0,
        output_sha256: Sha256Hex::of(b""),
        check: Some(Refusal::Expired(Clock::Wall).into()),
        updates: None,
        restart: None,
    };
    let encode =
        |result: &JobResult| Framed { seq: 1, re: None, frame: AgentFrame::JobResult(result.clone()) }.encode(LIMITS);
    let bytes = encode(&result).expect("a frame");
    let frame: Json = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(frame["check"], json!({"reason": "expired", "detail": "wall"}));
    assert_eq!(decode_agent_frame(&bytes, LIMITS).expect("read").frame, AgentFrame::JobResult(result.clone()));
    result.started_ms = Some(3);
    assert!(encode(&result).is_err(), "what has started was not refused");
    result.check = None;
    let plain: Json = serde_json::from_slice(&encode(&result).expect("a frame")).expect("JSON");
    assert!(plain.get("check").is_none(), "without it the frame is that of version 1");
}

#[test]
fn pr_203_the_feature_is_in_force_only_when_both_say_so() {
    let with = ["signed-job.v1".to_owned()];
    assert!(signed_job_negotiated(&with, &with));
    assert!(!signed_job_negotiated(&with, &[]) && !signed_job_negotiated(&[], &with));
}

/// The seeds that the fuzz target starts from are frames that are read, and are written again as they are.
#[test]
fn pr_203_pr_204_the_fuzz_seeds_are_real_frames() {
    let offer = include_bytes!("../fuzz/seeds/signed-job-offer-frame.json");
    let read = decode_server_frame(offer, LIMITS).expect("an offer");
    assert!(matches!(read.frame, ServerFrame::JobOffer(JobOffer::Signed(_))));
    assert_eq!(json_of(&read.encode(LIMITS).expect("a frame")), json_of(offer));
    let ack = include_bytes!("../fuzz/seeds/signed-job-ack-frame.json");
    let read = decode_agent_frame(ack, LIMITS).expect("an answer");
    assert!(matches!(read.frame, AgentFrame::JobAck(JobAck::Unauthorized { passes: false, .. })));
    assert_eq!(json_of(&read.encode(LIMITS).expect("a frame")), json_of(ack));
}

fn json_of(bytes: &[u8]) -> Json {
    serde_json::from_slice(bytes).expect("JSON")
}
