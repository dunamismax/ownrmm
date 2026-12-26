//! The report of `backup.v1` and what its texts may say (`docs/spec/backup-monitoring.md`, `BK-8` to `BK-15`;
//! `PR-260` to `PR-262`).

use ownrmm_proto::backup::{
    BACKUP_FEATURE, BackupAckStatus, BackupError, BackupInstallation, BackupJob, BackupOutcome, BackupPlace,
    BackupRejectReason, BackupReport, BackupReportAck, BackupRun, BackupState, BackupUnknown, JobName, LEFT_OUT,
    MAX_BACKUP_INSTALLATIONS, MAX_BACKUP_JOBS, MAX_ERROR_TEXT_BYTES, MAX_JOB_NAME_BYTES, WORDS, backup_negotiated,
    error_text, fit, job_name,
};
use ownrmm_proto::channel::{AgentFrame, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json;
use ownrmm_proto::limits::EffectiveLimits;

const LIMITS: EffectiveLimits = EffectiveLimits::BUILT_IN;

fn run(outcome: BackupOutcome) -> BackupRun {
    BackupRun { outcome, reason: None, started_ms: None, ended_ms: None, duration_ms: None }
}

fn job(job_id: u64, last_run: BackupRun) -> BackupJob {
    BackupJob {
        job_id,
        name: Some(format!("Job {job_id}")),
        name_withheld: false,
        last_run,
        last_completed_ms: None,
        last_error: None,
    }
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
        last_error: Some(BackupError { at_ms: 12, text: "failed to connect to ….".to_owned() }),
        last_completed_ms: Some(9),
        ..job(2, run(BackupOutcome::Failed))
    };
    let hidden = BackupJob { name: None, name_withheld: true, ..job(3, BackupRun::unknown(BackupUnknown::Busy)) };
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
fn pr_260_the_feature_is_in_force_only_if_both_announce_it() {
    let (with, without) = (vec![BACKUP_FEATURE.to_owned()], Vec::new());
    assert!(backup_negotiated(&with, &with));
    assert!(!backup_negotiated(&with, &without) && !backup_negotiated(&without, &with));
    let frame = AgentFrame::BackupReport(Box::new(full()));
    assert_eq!((frame.type_name(), frame.feature()), ("backup.report", Some(BACKUP_FEATURE)));
}

#[test]
fn pr_261_a_report_survives_the_wire_and_an_unknown_member_is_passed_over() {
    let bytes = encode(&full()).expect("valid");
    let back = decode_agent_frame(&bytes, &LIMITS).expect("reads back");
    assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(full())));
    let text = String::from_utf8(bytes).expect("UTF-8");
    let newer = text.replacen("\"device_now_ms\"", "\"later\":{\"a\":1},\"device_now_ms\"", 1);
    let back = decode_agent_frame(newer.as_bytes(), &LIMITS).expect("a newer agent is understood");
    assert_eq!(back.frame, AgentFrame::BackupReport(Box::new(full())));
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
        &|r| r.installations[1].jobs[0].name = Some("two\nlines".to_owned()),
        &|r| r.installations[1].jobs[0].name_withheld = true,
        &|r| r.installations[1].jobs[0].last_run.reason = Some(BackupUnknown::Busy),
        &|r| r.installations[1].jobs[2].last_run.reason = None,
        &|r| r.installations[1].jobs[0].last_run.outcome = BackupOutcome::Never,
        &|r| r.installations[1].jobs[1].last_run = run(BackupOutcome::Never),
        &|r| r.installations[1].jobs[0].last_error = Some(BackupError { at_ms: 1, text: "a".repeat(201) }),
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
    let longest = BackupJob {
        name: Some("\"".repeat(MAX_JOB_NAME_BYTES)),
        last_error: Some(BackupError { at_ms: 1, text: "a".repeat(MAX_ERROR_TEXT_BYTES) }),
        ..job(1, BackupRun::unknown(BackupUnknown::NotUnderstood))
    };
    let jobs = (1..=64).map(|job_id| BackupJob { job_id, ..longest.clone() }).collect();
    let bytes = encode(&report(vec![installation(1, jobs)])).expect("fits");
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());
}

#[test]
fn bk_12_a_name_that_could_be_an_address_is_not_sent() {
    let plain = |text: &str| JobName::Plain(text.to_owned());
    assert_eq!(job_name("  Office PC\tto B2 "), plain("Office PC to B2"));
    assert_eq!(job_name("Büro → NAS"), plain("Büro → NAS"));
    for raw in [
        "b2://bucket?auth-password=x",
        "D:\\Users\\a",
        "me@example.com",
        "--passphrase=x",
        "--passphrase hunter2",
        "Office --passphrase hunter2",
        "C:/Users/jane",
        "//server/share/jane",
        " /home/jane",
        "b2:\u{200b}//bucket",
        "backup of /home/jane/docs",
        "Users/jane/Documents",
        "robocopy /pass hunter2",
        "Office -p hunter2",
    ] {
        assert_eq!(job_name(raw), JobName::Withheld, "{raw}");
    }
    assert_eq!(job_name(" \n "), JobName::None);
    assert_eq!(job_name("Office\u{202e} CP"), plain("Office CP"), "nothing changes the order of the letters");
    assert_eq!(job_name("PC / Server - daily"), plain("PC / Server - daily"));
    assert_eq!(job_name("Mon/Tue 2026-12"), plain("Mon/Tue 2026-12"));
    let JobName::Plain(cut) = job_name(&"ü".repeat(200)) else { panic!("a name") };
    assert_eq!(cut.len(), MAX_JOB_NAME_BYTES);
    assert_eq!(format!("{:?}", job_name("Office")), "Plain(..)");
}

#[test]
fn bk_13_an_error_text_keeps_known_words_alone() {
    for (raw, kept) in [
        ("Failed to connect: timed out", "failed to connect timed out."),
        ("The remote server returned an error: (403) Forbidden.", "the remote server returned an error 403 forbidden."),
        ("Could not find a part of the path 'D:\\Users\\jane\\secret plans'.", "could not … a part of the path …."),
        ("Login failed for ftp://bob:hunter2@files.example.com/x?y=z now", "login failed for …."),
        ("Access denied! Check the disk; retry", "access denied. check the disk. retry."),
        ("Password backup is wrong", "password … is wrong."),
        ("Password is required", "password is required."),
        ("invalid passphrase \"correct backup server\" given", "invalid passphrase …."),
        ("invalid key “the backup key", "invalid key …."),
        ("user=backup key:backup backup/backup", "…."),
        ("Der Zielordner fehlt", "…."),
        ("Found 97 remote files, 12345 blocks", "found 97 remote files … blocks."),
        ("line one\r\nline\u{0}two", "… one. …."),
        ("", ""),
        // What the independent reading got through.
        ("Password : backup", "password …."),
        ("password - storage server", "password …."),
        ("user password backup", "user …."),
        ("secret key: backup", "secret …."),
        ("invalid passphrase: correct backup server storage", "invalid passphrase …."),
        ("key is 123", "key is …."),
        ("auth-password backup server", "…."),
        ("C:\\Users\\jane\\the account list for new server 123\\x.docx is missing. Retry", "…."),
        ("the file /home/the new account list is missing", "the file …."),
        ("call 555 123 456", "… 555 …."),
        ("address 10 0 0 5 is unreachable", "address 10 … is unreachable."),
        ("\"password\" backup server storage", "…."),
        ("[passphrase] correct backup server", "…."),
        ("'user' backup is invalid", "… is invalid."),
        ("C:\\Users\\Dr. backup server for storage\\x\nretry", "…. retry."),
        ("Password:\r\nbackup server\r\nretry", "password …. retry."),
        ("the file \"C:\\a\" of the server is locked", "the file …."),
        ("the folder ‚backup server‘ and [new list] exist", "the folder … and … exist."),
    ] {
        let text = error_text(raw);
        assert_eq!(text, kept, "{raw}");
        assert_eq!(error_text(&text), text, "cleaning twice changes nothing");
    }
    let long = error_text(&"backup failed ".repeat(100));
    assert!(long.len() <= MAX_ERROR_TEXT_BYTES && long.ends_with("…."));
    assert_eq!(error_text(&long), long);
}

/// The fuzzer found that a text which was cut right after a full stop came out otherwise the second time.
#[test]
fn bk_13_a_long_text_is_cut_the_same_way_twice() {
    let pieces = ["connect to ", "x1 ", "x1. ", "failed. ", "2 ", "a ", "key: ", "“x” ", "\n", "C:\\x "];
    for a in pieces {
        for b in pieces {
            for c in pieces {
                for start in 0..12 {
                    let text = error_text(&format!("{}{}", "a ".repeat(start), format!("{a}{b}{c}").repeat(90)));
                    assert!(text.len() <= MAX_ERROR_TEXT_BYTES, "{} bytes", text.len());
                    assert_eq!(error_text(&text), text);
                }
            }
        }
    }
}

#[test]
fn bk_13_nothing_but_the_list_ever_comes_out() {
    assert!(WORDS.windows(2).all(|pair| pair[0] < pair[1]), "the list is searched by halves");
    assert!(WORDS.iter().all(|word| word.bytes().all(|b| b.is_ascii_lowercase())));
    // Every mixture of pieces, in every order of three.
    let pieces = [
        "backup", "S3cr3t", "'", "\"", "it's", "hunter", "=", "password", ":", " ", "/", "\\", "key ", "server\n", "…",
        "b2://", "1234", "77", "‘", "«", "`", "(", ").", "\u{202e}", "[", "!", "is",
    ];
    for a in pieces {
        for b in pieces {
            for c in pieces {
                let raw = format!("{a}{b}{c} {c}{a} {b}");
                let text = error_text(&raw);
                let fine = |token: &str| {
                    let token = token.strip_suffix('.').unwrap_or(token);
                    token == LEFT_OUT
                        || WORDS.contains(&token)
                        || (token.len() <= 3 && token.bytes().all(|b| b.is_ascii_digit()))
                };
                assert!(text.is_empty() || text.split(' ').all(fine), "{raw:?} gave {text:?}");
                assert_eq!(error_text(&text), text);
            }
        }
    }
}

#[test]
fn bk_13_the_server_cleans_once_more_and_an_honest_report_stays_the_same() {
    let mut honest = full();
    honest.clean_again();
    assert_eq!(honest, full());
    let mut changed = full();
    changed.installations[1].jobs[1].last_error = Some(BackupError { at_ms: 1, text: "hunter2 was here".to_owned() });
    changed.installations[1].jobs[0].name = Some("b2://key@bucket".to_owned());
    changed.clean_again();
    assert_eq!(changed.validate(), Ok(()));
    let text = String::from_utf8(encode(&changed).expect("valid")).expect("UTF-8");
    assert!(!text.contains("hunter2") && !text.contains("bucket"));
}

#[test]
fn bk_14_debug_shows_no_text() {
    let shown = format!("{:?}", full());
    for text in ["Job 1", "failed to connect", "0000000000000004"] {
        assert!(!shown.contains(text), "{shown}");
    }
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
