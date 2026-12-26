//! `PR-230` to `PR-232`: a request to install named updates, and what it came to.

#![expect(clippy::expect_used, clippy::panic, reason = "test helpers unwrap deterministic fixtures")]

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::{
    INSTALL_FEATURE, INSTALL_LIFE_MS, InstallAnswer, InstallEnd, InstallOffer, InstallReason, MAX_INSTALL_UPDATES,
    are_install_names, install_negotiated,
};
use ownrmm_proto::job::{AckReason, AgentJobState, JobOffer, JobResult, Reminder};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::UpdateIdentity;
use serde_json::{Value as Json, json};

const LIMITS: &EffectiveLimits = &EffectiveLimits::BUILT_IN;
const CREATED: u64 = 1_800_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn update(n: u8, revision: u32) -> UpdateIdentity {
    UpdateIdentity::new(id(n), revision).expect("an identity")
}

fn offer() -> InstallOffer {
    InstallOffer {
        job_id: id(1),
        created_ms: CREATED,
        expires_ms: CREATED + INSTALL_LIFE_MS,
        updates: vec![update(2, 1), update(2, 200), update(3, 0)],
    }
}

fn frame(offer: &InstallOffer) -> Framed<ServerFrame> {
    Framed { seq: 1, re: None, frame: ServerFrame::JobOffer(JobOffer::Install(Box::new(offer.clone()))) }
}

fn sent(offer: &InstallOffer) -> Json {
    serde_json::from_slice(&frame(offer).encode(LIMITS).expect("a frame")).expect("JSON")
}

fn read(frame: &Json) -> Result<JobOffer, AckReason> {
    match decode_server_frame(&serde_json::to_vec(frame).expect("JSON"), LIMITS) {
        Ok(Framed { frame: ServerFrame::JobOffer(offer), .. }) => Ok(offer),
        Err(FrameError::OfferRefused { job_id, reason, .. }) => {
            assert_eq!(job_id, id(1), "the answer names the job");
            Err(reason)
        }
        other => panic!("neither an offer nor a refused one: {other:?}"),
    }
}

#[test]
fn pr_230_an_offer_names_updates_and_nothing_else() {
    let sent = sent(&offer());
    let expected = json!({
        "t": "job.offer", "seq": 1, "job_id": id(1), "kind": "install_updates",
        "created_ms": CREATED, "expires_ms": CREATED + INSTALL_LIFE_MS,
        "updates": [
            {"update_id": id(2), "revision": 1}, {"update_id": id(2), "revision": 200},
            {"update_id": id(3), "revision": 0},
        ],
    });
    assert_eq!(sent, expected);
    assert_eq!(read(&sent), Ok(JobOffer::Install(Box::new(offer()))));
}

#[test]
fn pr_230_nothing_of_a_script_and_nothing_signed_is_beside_it() {
    let whole = sent(&offer());
    let with = |name: &str, value: Json| {
        let mut frame = whole.clone();
        frame[name] = value;
        read(&frame)
    };
    let script =
        json!({"interpreter": "cmd", "body": "", "body_sha256": Sha256Hex::of(b"").to_string(), "args": [], "env": {}});
    let foreign = [
        ("script", script),
        ("statement", json!({})),
        ("statement", Json::Null),
        ("salt", json!("x")),
        ("timeout_s", json!(60)),
        ("output_cap_bytes", json!(0)),
    ];
    for (name, value) in foreign {
        assert_eq!(with(name, value), Err(AckReason::Invalid), "{name}");
    }
    // PR-12: what nobody knows yet is passed over.
    assert!(with("later", json!(1)).is_ok());
    // A kind that this version does not know stays apart from one that is broken.
    assert_eq!(with("kind", json!("something_later")), Err(AckReason::Unsupported));
    assert_eq!(
        with("reminder", json!(true)).map(|offer| matches!(offer, JobOffer::Reminder(_))),
        Err(AckReason::Invalid)
    );
}

#[test]
fn pr_230_the_names_are_1_to_64_ascending_and_none_twice() {
    let names = |updates: Vec<UpdateIdentity>| InstallOffer { updates, ..offer() };
    let many = |count: u32| (0..count).map(|revision| update(2, revision)).collect::<Vec<_>>();
    let most = u32::try_from(MAX_INSTALL_UPDATES).expect("small");
    assert!(names(many(1)).validate().is_ok() && names(many(most)).validate().is_ok());
    for bad in [Vec::new(), many(most + 1), vec![update(3, 1), update(2, 1)], vec![update(2, 1), update(2, 1)]] {
        assert!(!are_install_names(&bad));
        assert!(frame(&names(bad.clone())).encode(LIMITS).is_err(), "it is never sent");
        let mut wire = sent(&offer());
        wire["updates"] =
            bad.iter().map(|one| json!({"update_id": one.update_id(), "revision": one.revision()})).collect();
        assert_eq!(read(&wire), Err(AckReason::Invalid));
    }
    for bad in [
        json!({"update_id": id(2).as_str().to_uppercase().replace('0', "A"), "revision": 1}),
        json!({"update_id": id(2), "revision": -1}),
        json!({"update_id": id(2), "revision": 2_147_483_648_u32}),
        json!({"update_id": id(2)}),
        json!({"update_id": "KB5001", "revision": 1}),
        json!("x"),
    ] {
        let mut wire = sent(&offer());
        wire["updates"] = json!([bad]);
        assert_eq!(read(&wire), Err(AckReason::Invalid), "{bad}");
    }
}

#[test]
fn pr_230_a_request_lives_for_a_day_at_most() {
    let ends = |expires_ms: u64| InstallOffer { expires_ms, ..offer() };
    assert!(ends(CREATED + 1).validate().is_ok());
    for bad in [CREATED, CREATED - 1, CREATED + INSTALL_LIFE_MS + 1, CREATED + 30 * INSTALL_LIFE_MS] {
        assert!(ends(bad).validate().is_err(), "{bad}");
        let mut wire = sent(&offer());
        wire["expires_ms"] = json!(bad);
        assert_eq!(read(&wire), Err(AckReason::Invalid));
    }
    let whole = offer();
    assert_eq!(whole.check_times(CREATED), Ok(()));
    assert_eq!(whole.check_times(whole.expires_ms - 1), Ok(()));
    assert_eq!(whole.check_times(whole.expires_ms), Err(AckReason::Expired));
    // A clock that lags by a minute is allowed for, as with a script (PR-146).
    assert_eq!(whole.check_times(CREATED - 60_000), Ok(()));
    assert_eq!(whole.check_times(CREATED - 60_001), Err(AckReason::Invalid));
}

#[test]
fn pr_230_a_reminder_is_the_one_of_every_job() {
    let reminder = JobOffer::Reminder(Reminder { job_id: id(1), expires_ms: CREATED, received: 0 });
    let framed = Framed { seq: 1, re: None, frame: ServerFrame::JobOffer(reminder.clone()) };
    let wire: Json = serde_json::from_slice(&framed.encode(LIMITS).expect("a frame")).expect("JSON");
    assert!(wire.get("kind").is_none() && wire.get("updates").is_none());
    assert_eq!(read(&wire), Ok(reminder));
}

fn result(updates: Option<Vec<InstallAnswer>>) -> JobResult {
    JobResult {
        job_id: id(1),
        state: AgentJobState::Finished,
        exit_code: None,
        started_ms: Some(CREATED),
        finished_ms: CREATED + 5,
        output_bytes: 0,
        output_kept_bytes: 0,
        output_sha256: Sha256Hex::of(b""),
        check: None,
        updates,
        restart: None,
    }
}

fn began(n: u8, outcome: u8) -> InstallAnswer {
    InstallAnswer { update: update(n, 1), end: InstallEnd::Began(id(outcome)) }
}

fn not_tried(n: u8, reason: &str, blocked: Option<&str>) -> InstallAnswer {
    let end = InstallEnd::NotTried { reason: reason.to_owned(), blocked: blocked.map(str::to_owned) };
    InstallAnswer { update: update(n, 1), end }
}

fn encoded(result: &JobResult) -> Option<Vec<u8>> {
    Framed { seq: 1, re: None, frame: AgentFrame::JobResult(result.clone()) }.encode(LIMITS).ok()
}

#[test]
fn pr_232_a_result_has_an_answer_for_each_name() {
    let whole = result(Some(vec![
        began(2, 9),
        not_tried(3, "held", None),
        not_tried(4, "out_of_time", Some("script_running")),
        not_tried(5, "a_reason_of_2027", None),
    ]));
    let bytes = encoded(&whole).expect("a frame");
    let frame: Json = serde_json::from_slice(&bytes).expect("JSON");
    let expected = json!([
        {"update_id": id(2), "revision": 1, "outcome_id": id(9)},
        {"update_id": id(3), "revision": 1, "reason": "held"},
        {"update_id": id(4), "revision": 1, "reason": "out_of_time", "blocked": "script_running"},
        {"update_id": id(5), "revision": 1, "reason": "a_reason_of_2027"},
    ]);
    assert_eq!(frame["updates"], expected);
    assert_eq!(decode_agent_frame(&bytes, LIMITS).expect("read").frame, AgentFrame::JobResult(whole));

    let plain: Json = serde_json::from_slice(&encoded(&result(None)).expect("a frame")).expect("JSON");
    assert!(plain.get("updates").is_none(), "without them the frame is that of version 1");
}

#[test]
fn pr_232_answers_that_contradict_themselves_are_no_result() {
    let whole =
        serde_json::from_slice::<Json>(&encoded(&result(Some(vec![began(2, 9)]))).expect("a frame")).expect("JSON");
    let read = |updates: Json| {
        let mut frame = whole.clone();
        frame["updates"] = updates;
        decode_agent_frame(&serde_json::to_vec(&frame).expect("JSON"), LIMITS).is_ok()
    };
    let name = |more: Json| {
        let mut one = json!({"update_id": id(2), "revision": 1});
        one.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
        one
    };
    assert!(read(json!([name(json!({"reason": "held"}))])));
    for bad in [
        json!([]),
        json!([name(json!({}))]),
        json!([name(json!({"outcome_id": id(9), "reason": "held"}))]),
        json!([name(json!({"outcome_id": id(9), "blocked": "busy"}))]),
        json!([name(json!({"blocked": "busy"}))]),
        json!([name(json!({"reason": "held", "blocked": "busy"}))]),
        json!([name(json!({"reason": ""}))]),
        json!([name(json!({"reason": "<b>held</b>"}))]),
        json!([name(json!({"reason": "x".repeat(49)}))]),
        json!([name(json!({"reason": "out_of_time", "blocked": "a b"}))]),
        json!([name(json!({"reason": "held"})), name(json!({"reason": "held"}))]),
    ] {
        assert!(!read(bad.clone()), "{bad}");
    }
}

#[test]
fn pr_232_the_largest_result_fits_its_frame() {
    let answers = (0..64).map(|revision| InstallAnswer {
        update: update(255, 2_147_483_000 + revision),
        end: InstallEnd::NotTried { reason: "out_of_time".to_owned(), blocked: Some("x".repeat(48)) },
    });
    let bytes = encoded(&result(Some(answers.collect()))).expect("a frame");
    assert!(bytes.len() < 16 * 1024, "{} bytes", bytes.len());
}

#[test]
fn wu_141_every_reason_has_a_name_of_its_own() {
    let names: std::collections::BTreeSet<_> = InstallReason::ALL.iter().map(|reason| reason.as_str()).collect();
    assert_eq!(names.len(), InstallReason::ALL.len());
    for name in names {
        assert!(encoded(&result(Some(vec![not_tried(2, name, None)]))).is_some(), "{name}");
    }
}

#[test]
fn pr_230_the_feature_is_in_force_only_when_both_say_so() {
    let with = [INSTALL_FEATURE.to_owned()];
    assert!(install_negotiated(&with, &with));
    assert!(!install_negotiated(&with, &[]) && !install_negotiated(&[], &with));
}

#[test]
fn pr_230_the_fuzz_seeds_are_real_frames() {
    let seed = include_bytes!("../fuzz/seeds/install-offer-frame.json");
    assert!(matches!(
        decode_server_frame(seed, LIMITS).expect("an offer").frame,
        ServerFrame::JobOffer(JobOffer::Install(_))
    ));
    let seed = include_bytes!("../fuzz/seeds/install-result-frame.json");
    let Framed { frame: AgentFrame::JobResult(result), .. } = decode_agent_frame(seed, LIMITS).expect("a result")
    else {
        panic!("no result");
    };
    assert_eq!(result.updates.map(|updates| updates.len()), Some(2));
}
