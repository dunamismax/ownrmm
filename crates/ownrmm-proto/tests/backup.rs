//! The report of `backup.v2`: fixed error categories, stable local job IDs, and zero free text
//! (`docs/spec/backup-monitoring.md`, `BK-8` to `BK-15`; `PR-260` to `PR-262`).

use ownrmm_proto::backup::{
    BACKUP_FEATURE, BackupAckStatus, BackupError, BackupErrorCategory, BackupInstallation, BackupJob, BackupOutcome,
    BackupPlace, BackupRejectReason, BackupReport, BackupReportAck, BackupRun, BackupState, BackupUnknown,
    MAX_BACKUP_INSTALLATIONS, MAX_BACKUP_JOBS, backup_negotiated, fit,
};
use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::error::DecodeError;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, MAX_INT};
use ownrmm_proto::limits::EffectiveLimits;

const LIMITS: EffectiveLimits = EffectiveLimits::BUILT_IN;

fn run(outcome: BackupOutcome) -> BackupRun {
    BackupRun { outcome, reason: None, started_ms: None, ended_ms: None, duration_ms: None }
}

fn job(job_id: u64, last_run: BackupRun) -> BackupJob {
    BackupJob { job_id, last_run, last_completed_ms: None, last_error: None }
}

fn installation(n: u64, jobs: Vec<BackupJob>) -> BackupInstallation {
    BackupInstallation {
        source_id: format!("{n:016x}"),
        place: BackupPlace::UserLocal,
        unreadable: None,
        database_version: Some(12),
        jobs,
        jobs_omitted: 0,
    }
}

fn report(installations: Vec<BackupInstallation>) -> BackupReport {
    BackupReport {
        report_id: Id::from_bytes([7; 16]),
        sequence: 1,
        collected_at_ms: 1_798_200_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: 1_798_200_000_500,
        state: if installations.is_empty() { BackupState::NotFound } else { BackupState::Found },
        program_present: false,
        incomplete: false,
        installations,
    }
}

fn full() -> BackupReport {
    let ran = BackupRun { started_ms: Some(1), ended_ms: Some(9), duration_ms: Some(8), ..run(BackupOutcome::Warning) };
    let failed = BackupJob {
        last_error: Some(BackupError { at_ms: 12, category: BackupErrorCategory::Network }),
        last_completed_ms: Some(9),
        ..job(2, run(BackupOutcome::Failed))
    };
    let hidden = job(3, BackupRun::unknown(BackupUnknown::Busy));
    let unread = BackupInstallation {
        place: BackupPlace::ProgramData,
        unreadable: Some(BackupUnknown::UntrustedPlace),
        database_version: None,
        ..installation(9, Vec::new())
    };
    report(vec![unread, installation(4, vec![job(1, ran), failed, hidden])])
}

fn encode(report: &BackupReport) -> Option<Vec<u8>> {
    Framed { seq: 3, re: None, frame: AgentFrame::BackupReport(Box::new(report.clone())) }.encode(&LIMITS).ok()
}

#[test]
fn pr_260_the_feature_is_in_force_only_if_both_announce_backup_v2() {
    assert_eq!(BACKUP_FEATURE, "backup.v2");
    let v2 = vec![BACKUP_FEATURE.to_owned()];
    let v1 = vec!["backup.v1".to_owned()];
    let without = Vec::new();
    assert!(backup_negotiated(&v2, &v2));
    assert!(!backup_negotiated(&v2, &without) && !backup_negotiated(&without, &v2));
    assert!(!backup_negotiated(&v1, &v2) && !backup_negotiated(&v2, &v1) && !backup_negotiated(&v1, &v1));
    let frame = AgentFrame::BackupReport(Box::new(full()));
    assert_eq!((frame.type_name(), frame.feature()), ("backup.report", Some(BACKUP_FEATURE)));
}

#[test]
fn pr_261_a_report_survives_the_wire_and_unknown_members_are_passed_over() {
    let bytes = encode(&full()).expect("valid");
    let back = decode_agent_frame(&bytes, &LIMITS).expect("reads back");
    assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(full())));
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert!(!text.contains("\"name\"") && !text.contains("\"name_withheld\"") && !text.contains("\"text\""));
    // PR-12: unknown non-removed members are ignored at report, installation, job, and last_error levels.
    let newer = text
        .replacen("\"device_now_ms\"", "\"later\":{\"a\":1},\"device_now_ms\"", 1)
        .replacen("\"job_id\":1", "\"future_job\":true,\"job_id\":1", 1)
        .replacen("\"category\":\"network\"", "\"future_err\":42,\"category\":\"network\"", 1);
    let back = decode_agent_frame(newer.as_bytes(), &LIMITS).expect("a newer agent is understood");
    assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(full())));
    // Explicit `"last_error":null` is accepted as absent.
    let null_err = text.replacen("\"job_id\":1,", "\"job_id\":1,\"last_error\":null,", 1);
    let back = decode_agent_frame(null_err.as_bytes(), &LIMITS).expect("null last_error is none");
    assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(full())));
}

#[test]
fn pr_261_mt_220_removed_v1_members_are_refused_regardless_of_value() {
    let frame_text = String::from_utf8(encode(&full()).expect("valid")).expect("UTF-8");
    let body_text = String::from_utf8(json::encode(&full(), 1 << 20).expect("valid")).expect("UTF-8");

    for value in ["\"Office to B2\"", "\"\"", "null", "false", "true", "0", "{}"] {
        for forbidden_job_key in ["name", "name_withheld"] {
            let injected = format!("\"job_id\":1,\"{forbidden_job_key}\":{value},");
            let bad_frame = frame_text.replacen("\"job_id\":1,", &injected, 1);
            assert_eq!(
                decode_agent_frame(bad_frame.as_bytes(), &LIMITS),
                Err(FrameError::Invalid { seq: 3 }),
                "frame with job.{forbidden_job_key}={value} must be invalid"
            );
            let bad_body = body_text.replacen("\"job_id\":1,", &injected, 1);
            assert_eq!(
                json::decode::<BackupReport>(bad_body.as_bytes(), 1 << 20),
                Err(DecodeError::Invalid),
                "stored body with job.{forbidden_job_key}={value} must fail closed"
            );
        }

        let injected_err = format!("\"at_ms\":12,\"text\":{value},");
        let bad_frame = frame_text.replacen("\"at_ms\":12,", &injected_err, 1);
        assert_eq!(
            decode_agent_frame(bad_frame.as_bytes(), &LIMITS),
            Err(FrameError::Invalid { seq: 3 }),
            "frame with last_error.text={value} must be invalid"
        );
        let bad_body = body_text.replacen("\"at_ms\":12,", &injected_err, 1);
        assert_eq!(
            json::decode::<BackupReport>(bad_body.as_bytes(), 1 << 20),
            Err(DecodeError::Invalid),
            "stored body with last_error.text={value} must fail closed"
        );
    }

    // Legacy last_error without category, or with unknown category, is invalid on both paths.
    for bad_last_error in [
        r#"{"at_ms":12,"text":"timed out"}"#,
        r#"{"at_ms":12}"#,
        r#"{"at_ms":12,"category":"unknown_category"}"#,
        r#"{"at_ms":12,"category":null}"#,
    ] {
        let bad_frame = frame_text.replacen(r#"{"at_ms":12,"category":"network"}"#, bad_last_error, 1);
        assert_eq!(decode_agent_frame(bad_frame.as_bytes(), &LIMITS), Err(FrameError::Invalid { seq: 3 }));
        let bad_body = body_text.replacen(r#"{"at_ms":12,"category":"network"}"#, bad_last_error, 1);
        assert_eq!(json::decode::<BackupReport>(bad_body.as_bytes(), 1 << 20), Err(DecodeError::Invalid));
    }
}

#[test]
fn bk_13_every_fixed_error_category_round_trips() {
    assert_eq!(BackupErrorCategory::ALL.len(), 11);
    for category in BackupErrorCategory::ALL {
        let mut r = full();
        r.installations[1].jobs[1].last_error = Some(BackupError { at_ms: 42, category });
        let bytes = encode(&r).expect("valid");
        let wire = String::from_utf8(bytes.clone()).expect("UTF-8");
        assert!(wire.contains(&format!("\"category\":\"{}\"", category.as_str())), "{wire}");
        let back = decode_agent_frame(&bytes, &LIMITS).expect("reads back");
        assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(r)));
    }
}

#[test]
fn pr_261_members_that_do_not_go_together_are_refused() {
    let one = |change: &dyn Fn(&mut BackupReport)| {
        let mut changed = full();
        change(&mut changed);
        changed.validate().is_ok()
    };
    assert!(one(&|_| {}));
    let wrong: &[&dyn Fn(&mut BackupReport)] = &[
        &|r| r.sequence = 0,
        &|r| r.device_now_ms = 1 << 53,
        &|r| r.state = BackupState::NotFound,
        &|r| r.installations.clear(),
        &|r| r.installations.reverse(),
        &|r| r.installations[0].jobs.push(job(1, run(BackupOutcome::Success))),
        &|r| r.installations[0].unreadable = Some(BackupUnknown::NotFinished),
        &|r| r.installations[1].source_id = "C:\\Users\\some".to_owned(),
        &|r| r.installations[1].jobs.swap(0, 1),
        &|r| r.installations[1].jobs[2].job_id = 1 << 53,
        &|r| r.installations[1].jobs[0].last_run.reason = Some(BackupUnknown::Busy),
        &|r| r.installations[1].jobs[2].last_run.reason = None,
        &|r| r.installations[1].jobs[0].last_run.outcome = BackupOutcome::Never,
        &|r| r.installations[1].jobs[1].last_run = run(BackupOutcome::Never),
        &|r| {
            r.installations[1].jobs[0].last_error =
                Some(BackupError { at_ms: 1 << 53, category: BackupErrorCategory::Other })
        },
    ];
    for (index, change) in wrong.iter().enumerate() {
        assert!(!one(change), "change {index} has to be refused");
    }
}

#[test]
fn pr_262_an_answer_has_a_reason_only_when_it_refuses() {
    for (status, reason, good) in [
        (BackupAckStatus::Accepted, None, true),
        (BackupAckStatus::Duplicate, None, true),
        (BackupAckStatus::Rejected, Some(BackupRejectReason::ArchivedTenant), true),
        (BackupAckStatus::Rejected, None, false),
        (BackupAckStatus::Accepted, Some(BackupRejectReason::InvalidReport), false),
    ] {
        let ack = BackupReportAck { report_id: Id::from_bytes([7; 16]), status, reason };
        let framed = Framed { seq: 5, re: Some(3), frame: ServerFrame::BackupReportAck(ack.clone()) };
        match framed.encode(&LIMITS) {
            Ok(bytes) if good => {
                let back = decode_server_frame(&bytes, &LIMITS).expect("reads back");
                assert_eq!(back.frame, ServerFrame::BackupReportAck(ack));
            }
            other => assert!(other.is_err() && !good, "{status:?} {reason:?}"),
        }
    }
    let answer =
        BackupReportAck { report_id: Id::from_bytes([7; 16]), status: BackupAckStatus::Accepted, reason: None };
    let lost = Framed { seq: 5, re: None, frame: ServerFrame::BackupReportAck(answer) };
    assert!(lost.encode(&LIMITS).is_err(), "it answers a frame");
}

#[test]
fn bk_18_what_needs_somebody_is_cut_last_and_the_rest_is_counted() {
    let good = |first: u64| (first..first + 50).map(|n| job(n, run(BackupOutcome::Success))).collect::<Vec<_>>();
    let mut second = good(1);
    second.push(job(99, run(BackupOutcome::Failed)));
    let mut cut = report(vec![installation(1, good(1)), installation(2, second)]);
    assert!(!fit(&mut cut.installations));
    assert_eq!(cut.validate(), Ok(()));
    assert_eq!(cut.installations.iter().map(|one| one.jobs.len()).sum::<usize>(), MAX_BACKUP_JOBS);
    assert_eq!(cut.installations.iter().map(|one| one.jobs_omitted).sum::<u32>(), 101 - 64);
    assert!(cut.installations[1].jobs.iter().any(|job| job.job_id == 99), "the failed one is there");

    let mut many: Vec<_> = (1..=20).map(|n| installation(n, vec![job(1, run(BackupOutcome::Success))])).collect();
    many[19].jobs[0].last_run = run(BackupOutcome::Error);
    let mut cut = report(many);
    assert!(fit(&mut cut.installations), "some are left out");
    assert_eq!((cut.validate(), cut.installations.len()), (Ok(()), MAX_BACKUP_INSTALLATIONS));
    assert!(cut.installations.iter().any(|one| one.jobs[0].last_run.outcome == BackupOutcome::Error));
}

#[test]
fn bk_18_no_user_can_push_out_the_jobs_of_the_machine() {
    let failed = |count: u64| (1..=count).map(|n| job(n, run(BackupOutcome::Failed))).collect::<Vec<_>>();
    let mut machine = installation(1, (1..=40).map(|n| job(n, run(BackupOutcome::Success))).collect());
    machine.place = BackupPlace::ProgramData;
    machine.jobs[39].last_run = run(BackupOutcome::Error);
    let mut all: Vec<_> = (2..=30).map(|n| installation(n, failed(200))).collect();
    all.push(machine);
    let mut cut = report(all);
    assert!(fit(&mut cut.installations));
    assert_eq!(cut.validate(), Ok(()));
    let machine = &cut.installations[0];
    assert_eq!((machine.place, machine.jobs.len(), machine.jobs_omitted), (BackupPlace::ProgramData, 32, 8));
    assert!(machine.jobs.iter().any(|job| job.job_id == 40), "what needs somebody comes first here too");
}

#[test]
fn pr_261_the_longest_report_fits_a_frame() {
    let max_u64 = MAX_INT.unsigned_abs();
    let longest = BackupJob {
        last_completed_ms: Some(max_u64),
        last_error: Some(BackupError { at_ms: max_u64, category: BackupErrorCategory::RemoteMissingOrCorrupt }),
        ..job(1, BackupRun::unknown(BackupUnknown::NotUnderstood))
    };
    let jobs = (1..=64).map(|job_id| BackupJob { job_id, ..longest.clone() }).collect();
    let bytes = encode(&report(vec![installation(1, jobs)])).expect("fits");
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());
}

#[test]
fn bk_14_debug_shows_no_source_id() {
    let shown = format!("{:?}", full());
    assert!(!shown.contains("0000000000000004"), "{shown}");
    assert!(!shown.contains("0000000000000009"), "{shown}");
}

/// The fuzzer begins with one of each. A change of the form fails here, and the seeds are then made again from what
/// `encode` gives.
#[test]
fn pr_261_the_fuzz_seeds_are_valid_frames() {
    let ack = BackupReportAck {
        report_id: Id::from_bytes([7; 16]),
        status: BackupAckStatus::Rejected,
        reason: Some(BackupRejectReason::ArchivedTenant),
    };
    let answer = Framed { seq: 5, re: Some(3), frame: ServerFrame::BackupReportAck(ack) }.encode(&LIMITS);
    assert_eq!(answer.expect("valid"), include_bytes!("../fuzz/seeds/backup-report-ack-frame.json"));
    assert_eq!(encode(&full()).expect("valid"), include_bytes!("../fuzz/seeds/backup-report-frame.json"));
    // The fuzz function reads a body too.
    let body = json::decode::<BackupReport>(include_bytes!("../fuzz/seeds/backup-report-body.json"), 1 << 20);
    assert_eq!(body, Ok(full()));
}
