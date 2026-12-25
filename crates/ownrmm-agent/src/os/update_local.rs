//! `ownrmm-agent updates show` and `updates new-record`, without the Windows part (`docs/spec/self-update.md`, `UP-3`). As with
//! `trust` (`SI-57`), an administrator's command leaves a request in the state folder and the service answers it there.

use std::fmt::Write as _;

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::Storage;
use ownrmm_agent_core::store::write_atomic;
use ownrmm_agent_core::update::transaction::Transaction;
use ownrmm_agent_core::update::{NewRecordOutcome, NewRecordRequest, read_record};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::json::Value;
use ownrmm_proto::manifest::is_key_id;
use ownrmm_proto::update::TransactionState;

use super::trust_local::{MAX_FILE_BYTES, REQUEST_AGE_MS, number, object, read, text, time};

const PREFIX: &str = "updates-";
const REQUEST: &str = ".request";
const ANSWER: &str = ".answer";

fn request_name(id: &Id) -> String {
    format!("{PREFIX}{id}{REQUEST}")
}

fn answer_name(id: &Id) -> String {
    format!("{PREFIX}{id}{ANSWER}")
}

/// Leaves a request for the service.
///
/// # Errors
///
/// A text for the administrator.
pub fn leave_request(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    request: &NewRecordRequest,
    wall_ms: u64,
) -> Result<(), String> {
    let keys = request.retired_keys.iter().map(|key| Value::Str(key.clone())).collect();
    let members = vec![("requested_ms", number(wall_ms)), ("retired_keys", Value::Array(keys))];
    write_atomic(storage, &request_name(&request.request_id), &object(members), rng)
        .map_err(|error| format!("the request could not be written: {error}"))
}

/// Takes a request back after nobody answered. `true` when it was still there, so that nothing was done.
pub fn take_back(storage: &dyn Storage, id: &Id) -> bool {
    storage.remove_file(&request_name(id)).is_ok()
}

fn parse_request(id: Id, raw: &[u8], wall_ms: u64) -> Option<NewRecordRequest> {
    let members = read(raw)?;
    if time(&members, "requested_ms")?.abs_diff(wall_ms) > REQUEST_AGE_MS {
        return None;
    }
    let Some(Value::Array(keys)) = members.get("retired_keys") else { return None };
    let retired_keys = keys
        .iter()
        .map(|key| if let Value::Str(key) = key { Some(key.clone()) } else { None })
        .collect::<Option<Vec<_>>>()?;
    Some(NewRecordRequest { request_id: id, retired_keys })
}

/// Takes the next request that is there, and removes it before it is carried out. One that is too old, or that nobody can
/// read, is removed as well.
pub fn take_request(storage: &dyn Storage, wall_ms: u64) -> Option<NewRecordRequest> {
    for name in storage.list_dir("").ok()? {
        let id =
            name.strip_prefix(PREFIX).and_then(|rest| rest.strip_suffix(REQUEST)).and_then(|id| Id::parse(id).ok());
        let Some(id) = id else { continue };
        let raw = storage.read_file(&name, MAX_FILE_BYTES);
        // One that cannot be taken away could be carried out twice, or after its sender has given up.
        if storage.remove_file(&name).is_err() {
            continue;
        }
        if let Some(request) = raw.ok().and_then(|raw| parse_request(id, &raw, wall_ms)) {
            return Some(request);
        }
    }
    None
}

/// Removes answers that nobody came for. The service does it once, when it starts.
pub fn forget_answers(storage: &dyn Storage) {
    for name in storage.list_dir("").unwrap_or_default() {
        if name.starts_with(PREFIX) && name.ends_with(ANSWER) {
            let _ = storage.remove_file(&name);
        }
    }
}

/// Leaves the answer for whoever asked.
pub fn leave_answer(storage: &dyn Storage, rng: &dyn RandomSource, id: &Id, outcome: NewRecordOutcome) {
    let word = match outcome {
        NewRecordOutcome::Done => "done",
        NewRecordOutcome::Readable => "readable",
        NewRecordOutcome::UpdateOpen => "update_open",
        NewRecordOutcome::TooManyKeys => "too_many_keys",
        NewRecordOutcome::NotStored => "not_stored",
    };
    let _ = write_atomic(storage, &answer_name(id), &object(vec![("outcome", Value::Str(word.to_owned()))]), rng);
}

/// Reads and removes the answer to a request, once it is there.
pub fn take_answer(storage: &dyn Storage, id: &Id) -> Option<NewRecordOutcome> {
    let name = answer_name(id);
    let members = read(&storage.read_file(&name, MAX_FILE_BYTES).ok()?)?;
    let outcome = match text(&members, "outcome")? {
        "done" => NewRecordOutcome::Done,
        "readable" => NewRecordOutcome::Readable,
        "update_open" => NewRecordOutcome::UpdateOpen,
        "too_many_keys" => NewRecordOutcome::TooManyKeys,
        "not_stored" => NewRecordOutcome::NotStored,
        _ => return None,
    };
    let _ = storage.remove_file(&name);
    Some(outcome)
}

/// Reads the options of `updates new-record`. It does not run without the retired keys, or the words that there are none,
/// because an older agent may still have a retired key compiled in (`UP-3`).
///
/// # Errors
///
/// A text for the administrator.
pub fn retired_keys(named: &[String], none_retired: bool) -> Result<Vec<String>, String> {
    if let Some(wrong) = named.iter().find(|key| !is_key_id(key)) {
        return Err(format!("{wrong} is no key's identifier: it has 16 characters from 0-9 and a-f"));
    }
    match (named.is_empty(), none_retired) {
        (false, false) => Ok(named.to_vec()),
        (true, true) => Ok(Vec::new()),
        (false, true) => Err("name --retired <identifier> or --none-retired, and not both".to_owned()),
        (true, false) => {
            Err("say which release keys are retired: --retired <identifier> for each, or --none-retired. \
                              Ask whoever releases the agent, or look into the release notes. Never ask the server"
                .to_owned())
        }
    }
}

/// What an answer means to the administrator.
///
/// # Errors
///
/// The same as a text, when there is no new record.
pub fn in_words(outcome: NewRecordOutcome) -> Result<&'static str, String> {
    Err(match outcome {
        NewRecordOutcome::Done => return Ok("Done. This PC has a new update record."),
        NewRecordOutcome::Readable => {
            "the update record can be read, so it stays. Nothing but a higher release lifts what it bars"
        }
        NewRecordOutcome::UpdateOpen => "an update of the agent is not over. Do this again in ten minutes",
        NewRecordOutcome::TooManyKeys => "a record holds at most 32 retired keys",
        NewRecordOutcome::NotStored => "it could not be written to the disk. Look whether the disk is full",
    }
    .to_owned())
}

/// What `updates show` prints: what this PC remembers, whatever a server says about it.
#[must_use]
pub fn describe(
    storage: &dyn Storage,
    running: Version,
    trusted_keys: &[String],
    open: Option<&Transaction>,
) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let mut line = |text: std::fmt::Arguments<'_>| {
        let _ = writeln!(out, "{text}");
    };
    line(format_args!("This program  {running}"));
    if let Some(open) = open {
        let state = match open.state {
            TransactionState::Prepared => "is about to begin",
            TransactionState::Swapping | TransactionState::Probation => "is being tried",
            TransactionState::Committed => "works, and the update is about to end",
            TransactionState::Restoring | TransactionState::Restored => "did not work, and the old program goes back",
            TransactionState::Quarantined => "QUARANTINE: no good program is left. Install the package again",
        };
        line(format_args!("Open update   {} to {}: {state}", open.predecessor.version, open.candidate.version));
    }
    match read_record(storage) {
        Err(_) => {
            line(format_args!("The update record CANNOT BE READ. The agent refuses every update."));
            line(format_args!(
                "Start a new one: ownrmm-agent updates new-record --retired <identifier>|--none-retired"
            ));
        }
        Ok(record) => {
            let record = record.unwrap_or_default();
            let version = |version: Option<Version>| version.map_or_else(|| "none".to_owned(), |it| it.to_string());
            line(format_args!("Proven        {}", version(record.proven())));
            line(format_args!("Barred up to  {}", version(record.barred())));
            line(format_args!("Failed swaps  {} in a row", record.failed_swaps()));
            for key in record.retired_keys() {
                line(format_args!("Retired key   {key}"));
            }
            if let Some(last) = record.last_outcome() {
                let state = match last.state {
                    ownrmm_proto::channel::UpdateState::Installed => "installed",
                    ownrmm_proto::channel::UpdateState::RolledBack => "rolled back",
                    _ => "failed",
                };
                let reason = last.reason.as_deref().unwrap_or("no reason to give");
                line(format_args!("Last update   {}: {state} ({reason})", last.version));
            }
        }
    }
    if trusted_keys.is_empty() {
        line(format_args!("This program trusts no release key, so it accepts no update."));
    }
    for key in trusted_keys {
        line(format_args!("Trusts key    {key}"));
    }
    out
}

/// Checks this module on a simulated folder (`ownrmm-agent self-check`).
///
/// # Errors
///
/// What went wrong.
pub fn self_check_portable() -> Result<(), String> {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};

    let (storage, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
    let request = NewRecordRequest { request_id: Id::from_bytes([7; 16]), retired_keys: retired_keys(&[], true)? };
    let id = &request.request_id;
    leave_request(&storage, &rng, &request, 1_000)?;
    let taken = take_request(&storage, 1_000);
    leave_answer(&storage, &rng, id, NewRecordOutcome::Done);
    let answered = take_answer(&storage, id).map(in_words);
    forget_answers(&storage);
    let again = take_back(&storage, id);
    let shown = describe(&storage, Version::new(1, 0, 0), &[], None);
    if taken.as_ref() != Some(&request) || !matches!(answered, Some(Ok(_))) || again || !shown.contains("1.0.0") {
        return Err("local update request self-check failed".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};
    use ownrmm_agent_core::update::{UPDATE_RECORD_PATH, write_record};
    use ownrmm_proto::update::{Outcome, RollbackReason, UpdateRecord};

    use super::*;

    const KEY: &str = "0123456789abcdef";

    fn request() -> NewRecordRequest {
        NewRecordRequest { request_id: Id::from_bytes([7; 16]), retired_keys: vec![KEY.to_owned()] }
    }

    #[test]
    fn up_3_a_request_is_taken_once_and_one_that_is_old_or_strange_never() {
        let (storage, rng, request) = (SimulatedStorage::new(), SimulatedRandom::new(1), request());
        leave_request(&storage, &rng, &request, 1_000_000).expect("written");
        // Requests about trust are somebody else's.
        storage.overwrite_raw("trust-07070707-0707-0707-0707-070707070707.request", b"{}".to_vec());
        assert_eq!(take_request(&storage, 1_000_000), Some(request.clone()));
        assert_eq!(take_request(&storage, 1_000_000), None);
        assert!(!take_back(&storage, &request.request_id));
        leave_request(&storage, &rng, &request, 1_000_000).expect("written");
        assert_eq!(take_request(&storage, 1_000_000 + REQUEST_AGE_MS + 1), None);
        for strange in
            [&b"no json"[..], br#"{"requested_ms":1000000}"#, br#"{"requested_ms":1000000,"retired_keys":[1]}"#]
        {
            storage.overwrite_raw(request_name(&request.request_id), strange.to_vec());
            assert_eq!(take_request(&storage, 1_000_000), None);
        }
        assert_eq!(storage.all_paths(), ["trust-07070707-0707-0707-0707-070707070707.request"]);
    }

    #[test]
    fn up_3_every_answer_arrives_and_is_gone_then() {
        let (storage, rng, id) = (SimulatedStorage::new(), SimulatedRandom::new(1), Id::from_bytes([7; 16]));
        for outcome in [
            NewRecordOutcome::Done,
            NewRecordOutcome::Readable,
            NewRecordOutcome::UpdateOpen,
            NewRecordOutcome::TooManyKeys,
            NewRecordOutcome::NotStored,
        ] {
            leave_answer(&storage, &rng, &id, outcome);
            assert_eq!(take_answer(&storage, &id), Some(outcome));
            assert_eq!(take_answer(&storage, &id), None);
            assert_eq!(in_words(outcome).is_ok(), outcome == NewRecordOutcome::Done);
        }
        leave_answer(&storage, &rng, &id, NewRecordOutcome::Done);
        forget_answers(&storage);
        assert!(storage.all_paths().is_empty());
    }

    #[test]
    fn up_3_nobody_starts_a_new_record_without_a_word_about_the_retired_keys() {
        let named = [KEY.to_owned()];
        assert_eq!(retired_keys(&named, false), Ok(named.to_vec()));
        assert_eq!(retired_keys(&[], true), Ok(Vec::new()));
        assert!(retired_keys(&[], false).is_err_and(|text| text.contains("--none-retired")));
        assert!(retired_keys(&named, true).is_err());
        assert!(retired_keys(&["0123456789ABCDEF".to_owned()], false).is_err());
    }

    #[test]
    fn up_3_show_tells_what_the_pc_remembers() {
        let (storage, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        let running = Version::new(1, 5, 0);
        assert!(describe(&storage, running, &[], None).contains("trusts no release key"));
        let mut record = UpdateRecord::default();
        record.retire(&[KEY.to_owned()]).expect("room");
        let outcome = Outcome::RolledBack(RollbackReason::TimeoutAck);
        record.end(&Id::from_bytes([1; 16]), Version::new(1, 6, 0), outcome);
        write_record(&storage, &rng, &record).expect("written");
        let shown = describe(&storage, running, &["fedcba9876543210".to_owned()], None);
        for text in ["1.5.0", "Barred up to  1.6.0", KEY, "1.6.0: rolled back (timeout_ack)", "fedcba9876543210"] {
            assert!(shown.contains(text), "{text}\n{shown}");
        }
        storage.overwrite_raw(UPDATE_RECORD_PATH, b"x".to_vec());
        assert!(describe(&storage, running, &[], None).contains("CANNOT BE READ"));
    }
}
