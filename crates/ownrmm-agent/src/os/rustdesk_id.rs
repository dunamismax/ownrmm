//! When the agent asks the installed RustDesk for its ID, and what it takes for an answer (`docs/spec/protocol.md`, `PR-312`;
//! `P4.1a`, `Q-243`).
//!
//! All of that is decided here and tested on every system. `os/windows/rustdesk_ask.rs` checks the program and starts it.
//! Nothing that a server says comes here.

#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;

use ownrmm_proto::remote_access::{RustDeskIdProblem, RustDeskServiceState, is_valid_rustdesk_client_id};

use super::rustdesk_service::{Program, RustDeskService};

/// Whether the agent starts RustDesk's program at all. The one switch for it.
pub const ASKS_FOR_THE_ID: bool = true;
/// The program's only argument.
pub const ARGUMENT: &str = "--get-id";
/// The same program is asked again after this long, whether it answered or not.
pub const ASK_AGAIN_MS: u64 = 6 * 60 * 60 * 1_000;
/// The program is ended after this long.
pub const ANSWER_MS: u64 = 10_000;
/// More than this is no answer.
pub const MAX_ANSWER_BYTES: usize = 1_024;

/// The ID, or why there is none.
pub type Said = Result<String, RustDeskIdProblem>;

/// Reads what the program wrote before it ended with `code`: one line, which is the ID.
pub fn read_answer(code: u32, written: &[u8]) -> Said {
    if code != 0 || written.len() > MAX_ANSWER_BYTES {
        return Err(RustDeskIdProblem::NoAnswer);
    }
    let text = std::str::from_utf8(written).map_err(|_| RustDeskIdProblem::NoAnswer)?;
    let line = text.strip_suffix('\n').map_or(text, |line| line.strip_suffix('\r').unwrap_or(line));
    if line.is_empty() || line.contains(['\n', '\r']) {
        return Err(RustDeskIdProblem::NoAnswer);
    }
    if is_valid_rustdesk_client_id(line) { Ok(line.to_owned()) } else { Err(RustDeskIdProblem::NotCanonical) }
}

/// What was asked, and what came of it.
#[derive(Default)]
pub struct Ids {
    asked: Option<Asked>,
    /// The program whose service ran at the last look.
    ran: Option<Program>,
}

struct Asked {
    program: Program,
    at_ms: u64,
    /// `None` until the program has answered or failed for the first time.
    said: Option<Said>,
    is_waiting: bool,
    /// The program was started, so it is left alone for [`ASK_AGAIN_MS`].
    was_started: bool,
}

/// The ID is not written (`MT-271`).
impl fmt::Debug for Ids {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ids").field("was_asked", &self.asked.is_some()).finish_non_exhaustive()
    }
}

impl Ids {
    /// The program that is to be asked now, if one is. Whoever gets it says with [`Self::heard`] what came of it.
    pub fn due(&mut self, service: &RustDeskService, now_ms: u64) -> Option<Program> {
        // A service that has just started may not have an ID yet, and then the program would make one up. So it has to have run
        // at the look before as well.
        let runs = service.program.as_ref().filter(|_| service.state == RustDeskServiceState::Running);
        let ran = std::mem::replace(&mut self.ran, runs.cloned());
        let program = runs.filter(|program| ran.as_ref() == Some(program))?;
        let before = self.asked.take_if(|asked| asked.program != *program);
        if let Some(asked) = &self.asked
            && (asked.is_waiting || (asked.was_started && now_ms.saturating_sub(asked.at_ms) < ASK_AGAIN_MS))
        {
            return None;
        }
        drop(before);
        let said = self.asked.take().and_then(|asked| asked.said);
        self.asked = Some(Asked { program: program.clone(), at_ms: now_ms, said, is_waiting: true, was_started: true });
        Some(program.clone())
    }

    /// What came of asking `program`. If another one is there by now, it does not count.
    pub fn heard(&mut self, program: &Program, said: Said) {
        if let Some(asked) = self.asked.as_mut().filter(|asked| asked.program == *program) {
            (asked.said, asked.is_waiting) = (Some(said), false);
        }
    }

    /// `program` was not started, because the running RustDesk was not ready for it. It is tried again at the next look.
    pub fn not_ready(&mut self, program: &Program) {
        self.heard(program, Err(RustDeskIdProblem::NoAnswer));
        if let Some(asked) = self.asked.as_mut().filter(|asked| asked.program == *program) {
            asked.was_started = false;
        }
    }

    /// What can be said of the ID now. `None` while the first answer is still to come.
    pub fn say(&self, service: &RustDeskService) -> Option<Said> {
        match (service.state, &service.program) {
            (RustDeskServiceState::NotRegistered, _) => Some(Err(RustDeskIdProblem::NoService)),
            (RustDeskServiceState::Unknown, _) => Some(Err(RustDeskIdProblem::NoAnswer)),
            (_, None) => Some(Err(RustDeskIdProblem::NotTrusted)),
            (state, Some(program)) => match self.asked.as_ref().filter(|asked| asked.program == *program) {
                Some(asked) => asked.said.clone(),
                None if state == RustDeskServiceState::Running => None,
                None => Some(Err(RustDeskIdProblem::NoAnswer)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(stamp: u64) -> RustDeskService {
        let program = Program { path: r"C:\Program Files\RustDesk\RustDesk.exe".to_owned(), stamp: [stamp; 4] };
        RustDeskService { state: RustDeskServiceState::Running, version: Some([1, 5, 5, 0]), program: Some(program) }
    }

    #[test]
    fn pr_312_an_answer_is_one_line_with_an_id() {
        for written in ["123456789", "123456789\n", "123456789\r\n", "123456", "1234567890123456"] {
            assert_eq!(read_answer(0, written.as_bytes()), Ok(written.trim_end().to_owned()), "{written:?}");
        }
        // RustDesk can have a name as its ID.
        for written in
            ["frontdesk1\n", "12345\n", "12345678901234567", " 123456789", "123 456 789", "123456789\0", "١٢٣٤٥٦"]
        {
            assert_eq!(read_answer(0, written.as_bytes()), Err(RustDeskIdProblem::NotCanonical), "{written:?}");
        }
        for written in ["", "\n", "\r\n", "123456789\n\n", "123456789\n987654321\n", "a warning\n123456789\n"] {
            assert_eq!(read_answer(0, written.as_bytes()), Err(RustDeskIdProblem::NoAnswer), "{written:?}");
        }
        assert_eq!(read_answer(1, b"123456789\n"), Err(RustDeskIdProblem::NoAnswer));
        assert_eq!(read_answer(0, &[0xFF, 0xFE]), Err(RustDeskIdProblem::NoAnswer));
        assert_eq!(read_answer(0, &[b'1'; MAX_ANSWER_BYTES]), Err(RustDeskIdProblem::NotCanonical));
        assert_eq!(read_answer(0, &[b'1'; MAX_ANSWER_BYTES + 1]), Err(RustDeskIdProblem::NoAnswer));
    }

    #[test]
    fn pr_312_it_is_asked_once_and_again_after_six_hours_or_when_the_program_changed() {
        let (mut ids, service) = (Ids::default(), installed(1));
        assert_eq!((ids.due(&service, 0), ids.say(&service)), (None, None));
        let program = ids.due(&service, 1_000).expect("asked at the second look");
        assert_eq!((ids.due(&service, 1_001), ids.say(&service)), (None, None));
        // Also after six hours nobody asks a second time while the first answer is still to come.
        assert_eq!(ids.due(&service, 1_000 + ASK_AGAIN_MS), None);
        ids.heard(&program, Ok("123456789".to_owned()));
        assert_eq!(ids.say(&service), Some(Ok("123456789".to_owned())));
        assert_eq!(ids.due(&service, 999 + ASK_AGAIN_MS), None);
        assert_eq!(ids.due(&service, 1_000 + ASK_AGAIN_MS), Some(program.clone()));
        // The answer from before stands until there is a new one. A failure replaces it, and waits as long.
        assert_eq!(ids.say(&service), Some(Ok("123456789".to_owned())));
        ids.heard(&program, Err(RustDeskIdProblem::NoAnswer));
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(ids.due(&service, 999 + 2 * ASK_AGAIN_MS), None);

        // Another program is asked at once, and what the one before it said does not count for it.
        let newer = installed(2);
        assert_eq!(ids.say(&newer), None);
        assert_eq!(ids.due(&newer, 999 + 2 * ASK_AGAIN_MS), None);
        let second = ids.due(&newer, 999 + 2 * ASK_AGAIN_MS).expect("asked at the second look");
        ids.heard(&program, Ok("999999999".to_owned()));
        assert_eq!(ids.say(&newer), None);
        ids.heard(&second, Ok("987654321".to_owned()));
        assert_eq!(ids.say(&newer), Some(Ok("987654321".to_owned())));
        // A clock that stands still or goes back asks nobody.
        assert_eq!(ids.due(&newer, 0), None);
    }

    #[test]
    fn pr_312_a_rustdesk_that_was_not_ready_is_tried_at_the_next_look() {
        let (mut ids, service) = (Ids::default(), installed(1));
        assert_eq!(ids.due(&service, 0), None);
        let program = ids.due(&service, 60_000).expect("tried");
        ids.not_ready(&program);
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(ids.due(&service, 120_000), Some(program.clone()));
        ids.heard(&program, Ok("123456789".to_owned()));
        assert_eq!((ids.due(&service, 180_000), ids.say(&service)), (None, Some(Ok("123456789".to_owned()))));
        // An ID from before does not outlive the time at which it should have been asked for again.
        let again = ids.due(&service, 120_000 + ASK_AGAIN_MS).expect("tried");
        ids.not_ready(&again);
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
    }

    #[test]
    fn pr_312_only_the_running_program_that_is_trusted_is_asked() {
        let mut ids = Ids::default();
        for state in RustDeskServiceState::ALL.into_iter().filter(|state| *state != RustDeskServiceState::Running) {
            assert_eq!(ids.due(&RustDeskService { state, ..installed(1) }, 0), None, "{state:?}");
        }
        let untrusted = RustDeskService { program: None, ..installed(1) };
        assert_eq!(ids.due(&untrusted, 0), None);
        assert_eq!(ids.say(&untrusted), Some(Err(RustDeskIdProblem::NotTrusted)));
        let stopped = RustDeskService { state: RustDeskServiceState::Stopped, ..installed(1) };
        assert_eq!(ids.say(&stopped), Some(Err(RustDeskIdProblem::NoAnswer)));

        // A service that was stopped has the ID it had. One that is gone has none.
        // A stop between two looks begins the wait anew.
        for service in [&installed(1), &stopped, &installed(1)] {
            assert_eq!(ids.due(service, 0), None);
        }
        let program = ids.due(&installed(1), 0).expect("asked");
        ids.heard(&program, Ok("123456789".to_owned()));
        assert_eq!(ids.say(&stopped), Some(Ok("123456789".to_owned())));
        let gone = RustDeskService::only(RustDeskServiceState::NotRegistered);
        assert_eq!(ids.say(&gone), Some(Err(RustDeskIdProblem::NoService)));
        assert!(!format!("{ids:?}").contains("123456789"));
    }
}
