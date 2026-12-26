//! `PR-300` to `PR-303`: a request to restart a machine, what it came to, and what the report says of it.

#![expect(clippy::expect_used, clippy::panic, reason = "test helpers unwrap deterministic fixtures")]

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::job::{AckReason, AgentJobState, JobOffer, JobResult};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::{
    RESTART_FEATURE, RESTART_LIFE_MS, RestartBlocked, RestartEnd, RestartOffer, RestartReason, restart_negotiated,
    stored,
};
use serde_json::{Value as Json, json};

const LIMITS: &EffectiveLimits = &EffectiveLimits::BUILT_IN;
const CREATED: u64 = 1_800_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn offer(away_sessions: AwaySessions) -> RestartOffer {
    RestartOffer { job_id: id(1), created_ms: CREATED, expires_ms: CREATED + RESTART_LIFE_MS, away_sessions }
}

fn sent(offer: &RestartOffer) -> Json {
    let frame = ServerFrame::JobOffer(JobOffer::Restart(Box::new(offer.clone())));
    let bytes = Framed { seq: 1, re: None, frame }.encode(LIMITS).expect("a frame");
    serde_json::from_slice(&bytes).expect("JSON")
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
fn pr_300_an_offer_says_when_and_about_whom_and_nothing_else() {
    for (away_sessions, name) in [(AwaySessions::Wait, "wait"), (AwaySessions::AfterNotice, "after_notice")] {
        let offer = offer(away_sessions);
        let sent = sent(&offer);
        let expected = json!({
            "t": "job.offer", "seq": 1, "job_id": id(1), "kind": "restart",
            "created_ms": CREATED, "expires_ms": CREATED + RESTART_LIFE_MS, "away_sessions": name,
        });
        assert_eq!(sent, expected);
        assert_eq!(read(&sent), Ok(JobOffer::Restart(Box::new(offer))));
    }
}

#[test]
fn pr_300_what_belongs_to_another_kind_makes_it_invalid_and_what_nobody_knows_changes_nothing() {
    let good = sent(&offer(AwaySessions::Wait));
    for (name, value) in [
        ("script", json!({})),
        ("statement", json!({})),
        ("salt", json!("AAAA")),
        ("timeout_s", json!(60)),
        ("output_cap_bytes", json!(0)),
        ("updates", json!([])),
        ("away_sessions", json!("never")),
        ("away_sessions", json!(null)),
        ("expires_ms", json!(CREATED)),
        ("expires_ms", json!(CREATED + RESTART_LIFE_MS + 1)),
    ] {
        let mut bad = good.clone();
        bad[name] = value;
        assert_eq!(read(&bad), Err(AckReason::Invalid), "{name}");
    }
    let mut without = good.clone();
    without.as_object_mut().expect("an object").remove("away_sessions");
    assert_eq!(read(&without), Err(AckReason::Invalid), "nobody guesses what becomes of people who are away");
    // No word of these is one that this version knows, and none of them shortens anything.
    for name in ["force", "now", "notice_minutes", "message", "signature_later"] {
        let mut more = good.clone();
        more[name] = json!(1);
        assert_eq!(read(&more), read(&good), "{name}");
    }
}

#[test]
fn pr_300_its_life_is_a_day_at_most_by_both_clocks() {
    let offer = offer(AwaySessions::Wait);
    assert_eq!(offer.check_times(CREATED), Ok(()));
    assert_eq!(offer.check_times(offer.expires_ms - 1), Ok(()));
    assert_eq!(offer.check_times(offer.expires_ms), Err(AckReason::Expired));
    assert_eq!(offer.check_times(CREATED - 60_000), Ok(()), "an estimate that lags");
    assert_eq!(offer.check_times(CREATED - 60_001), Err(AckReason::Invalid));
    let both = [RESTART_FEATURE.to_owned()];
    assert!(restart_negotiated(&both, &both) && !restart_negotiated(&both, &[]) && !restart_negotiated(&[], &both));
}

fn result(restart: Option<RestartEnd>) -> JobResult {
    JobResult {
        job_id: id(1),
        state: AgentJobState::Finished,
        exit_code: None,
        started_ms: Some(CREATED),
        finished_ms: CREATED + 1,
        output_bytes: 0,
        output_kept_bytes: 0,
        output_sha256: Sha256Hex::of(b""),
        check: None,
        updates: None,
        restart,
    }
}

#[test]
fn pr_302_each_end_has_one_form() {
    let not = RestartEnd::not_restarted;
    let blocked = |what: RestartBlocked| RestartEnd::NotRestarted {
        reason: RestartReason::OutOfTime.as_str().to_owned(),
        blocked: Some(what.as_str().to_owned()),
        error: (what == RestartBlocked::RestartRefused).then_some(1190),
    };
    let mut ends = vec![
        (RestartEnd::Restarted, json!({ "result": "restarted" })),
        (RestartEnd::NotObserved, json!({ "result": "not_observed" })),
        (
            blocked(RestartBlocked::RestartRefused),
            json!({ "result": "not_restarted", "reason": "out_of_time", "blocked": "restart_refused", "error": 1190 }),
        ),
    ];
    ends.extend(RestartReason::ALL.map(|why| (not(why), json!({ "result": "not_restarted", "reason": why.as_str() }))));
    for (end, expected) in ends {
        let frame = Framed { seq: 1, re: None, frame: AgentFrame::JobResult(result(Some(end.clone()))) };
        let bytes = frame.encode(LIMITS).expect("a frame");
        let sent: Json = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(sent["restart"], expected);
        let back = decode_agent_frame(&bytes, LIMITS).expect("read back");
        assert_eq!(back.frame, AgentFrame::JobResult(result(Some(end.clone()))));
        assert_eq!(stored::read_end(&stored::write_end(&end).expect("a row")), Ok(end));
    }
    for what in RestartBlocked::ALL {
        stored::write_end(&blocked(what)).expect("each has the form of one");
    }
}

#[test]
fn pr_302_what_does_not_go_together_is_no_result() {
    let good = Framed { seq: 1, re: None, frame: AgentFrame::JobResult(result(Some(RestartEnd::Restarted))) };
    let good: Json = serde_json::from_slice(&good.encode(LIMITS).expect("a frame")).expect("JSON");
    let refused = |restart: Json| {
        let mut bad = good.clone();
        bad["restart"] = restart;
        decode_agent_frame(&serde_json::to_vec(&bad).expect("JSON"), LIMITS).is_err()
    };
    assert!(!refused(json!({ "result": "restarted", "later": 1 })), "a later member is passed over");
    for bad in [
        json!({}),
        json!({ "result": "maybe" }),
        json!({ "result": "restarted", "reason": "observe" }),
        json!({ "result": "not_observed", "error": 5 }),
        json!({ "result": "not_restarted" }),
        json!({ "result": "not_restarted", "reason": "No Such Word" }),
        json!({ "result": "not_restarted", "reason": "observe", "blocked": "snoozed" }),
        json!({ "result": "not_restarted", "reason": "out_of_time", "error": 4_294_967_296_u64 }),
    ] {
        assert!(refused(bad.clone()), "{bad}");
    }
    let mut both = good.clone();
    both["updates"] = json!([{ "update_id": id(2), "revision": 1, "reason": "observe" }]);
    assert!(decode_agent_frame(&serde_json::to_vec(&both).expect("JSON"), LIMITS).is_err(), "a job has one kind");
}

#[test]
fn pr_300_pr_302_the_fuzz_seeds_are_real_frames() {
    let limits = &EffectiveLimits::BUILT_IN;
    let seed = include_bytes!("../fuzz/seeds/restart-offer-frame.json");
    let offered = decode_server_frame(seed, limits).expect("an offer").frame;
    assert!(matches!(offered, ServerFrame::JobOffer(JobOffer::Restart(_))));
    let seed = include_bytes!("../fuzz/seeds/restart-result-frame.json");
    let Framed { frame: AgentFrame::JobResult(result), .. } = decode_agent_frame(seed, limits).expect("a result")
    else {
        panic!("no result");
    };
    assert!(matches!(result.restart, Some(RestartEnd::NotRestarted { error: Some(1190), .. })));
}
