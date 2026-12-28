//! The local commands about signed-script mode, without the Windows part (`docs/spec/signed-intent.md`, `SI-57`, `SI-58`).
//!
//! An administrator's command leaves a request in the state folder, and the service answers it there. Only `SYSTEM` and
//! Administrators can write in that folder. `os/windows/trust.rs` puts the files there and wakes the service.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{Storage, StorageError};
use ownrmm_agent_core::store::write_atomic;
use ownrmm_agent_core::trust::{ENFORCES, LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, Trust, TrustText};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::protection::EXCEPTIONS_BYTES;
use ownrmm_proto::intent::{DevicePinCode, MAX_FLOOR_SETTING_NAMES, TrustAnchor};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::sign::{Envelope, Purpose};

/// How far a request's time may be from the service's own clock (`SI-57`, item 1).
pub(super) const REQUEST_AGE_MS: u64 = 5 * 60 * 1000;
/// Largest request file (`trust-*.request`).
pub(super) const MAX_FILE_BYTES: usize = 2 * 1024;
/// Largest answer file (`trust-*.answer`), sized for up to 32 setting names of 128 bytes each (`PR-273`).
const MAX_ANSWER_BYTES: usize = 8 * 1024;
const PREFIX: &str = "trust-";
const REQUEST: &str = ".request";
const ANSWER: &str = ".answer";

fn is_setting_wire_name(name: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.');
    (1..=128).contains(&name.len()) && name.bytes().all(allowed)
}

fn request_name(id: &Id) -> String {
    format!("{PREFIX}{id}{REQUEST}")
}

fn answer_name(id: &Id) -> String {
    format!("{PREFIX}{id}{ANSWER}")
}

pub(super) fn object(members: Vec<(&str, Value)>) -> Vec<u8> {
    json::to_canonical(&Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()))
}

pub(super) fn number(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(MAX_INT))
}

pub(super) fn read(raw: &[u8]) -> Option<BTreeMap<String, Value>> {
    read_with_limit(raw, MAX_FILE_BYTES)
}

fn read_with_limit(raw: &[u8], limit: usize) -> Option<BTreeMap<String, Value>> {
    match json::parse(raw, limit) {
        Ok(Value::Object(members)) => Some(members),
        _ => None,
    }
}

pub(super) fn text<'a>(members: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    match members.get(name) {
        Some(Value::Str(text)) => Some(text),
        _ => None,
    }
}

pub(super) fn time(members: &BTreeMap<String, Value>, name: &str) -> Option<u64> {
    match members.get(name) {
        Some(Value::Int(value)) => u64::try_from(*value).ok(),
        _ => None,
    }
}

/// Leaves a request for the service.
///
/// # Errors
///
/// A text for the administrator.
pub fn leave_request(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    request: &LocalTrustRequest,
    wall_ms: u64,
) -> Result<(), String> {
    let (action, line) = match &request.action {
        LocalTrustAction::Join(anchor) => ("join", Some(anchor.to_string())),
        LocalTrustAction::NewRecord(anchor) => ("new_record", Some(anchor.to_string())),
        LocalTrustAction::Leave => ("leave", None),
    };
    let mut members = vec![
        ("action", Value::Str(action.to_owned())),
        ("clock_confirmed", Value::Bool(request.clock_confirmed)),
        ("requested_ms", number(wall_ms)),
    ];
    members.extend(line.map(|line| ("trust", Value::Str(line))));
    write_atomic(storage, &request_name(&request.request_id), &object(members), rng)
        .map_err(|error| format!("the request could not be written: {error}"))
}

/// Takes a request back after nobody answered. `true` when it was still there, so that nothing was done and nothing will
/// be (`SI-57`, item 2).
pub fn take_back(storage: &dyn Storage, id: &Id) -> bool {
    storage.remove_file(&request_name(id)).is_ok()
}

fn parse_request(id: Id, raw: &[u8], wall_ms: u64) -> Option<LocalTrustRequest> {
    let members = read(raw)?;
    if time(&members, "requested_ms")?.abs_diff(wall_ms) > REQUEST_AGE_MS {
        return None;
    }
    let anchor = || text(&members, "trust").and_then(|line| TrustAnchor::parse(line).ok());
    let action = match text(&members, "action")? {
        "join" => LocalTrustAction::Join(anchor()?),
        "new_record" => LocalTrustAction::NewRecord(anchor()?),
        "leave" => LocalTrustAction::Leave,
        _ => return None,
    };
    let clock_confirmed = members.get("clock_confirmed") == Some(&Value::Bool(true));
    Some(LocalTrustRequest { request_id: id, action, clock_confirmed })
}

/// Takes the next request that is there, if there is one, and removes it before it is carried out. Requests that are too
/// old, or that nobody can read, are removed as well.
pub fn take_request(storage: &dyn Storage, wall_ms: u64) -> Option<LocalTrustRequest> {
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
pub fn leave_answer(storage: &dyn Storage, rng: &dyn RandomSource, id: &Id, outcome: LocalTrustOutcome) {
    leave_answer_with_weaker(storage, rng, id, outcome, &[]);
}

/// Leaves the answer together with any setting names that were weaker than a new PC's floor start when joining
/// (`docs/spec/protection-floor.md`, section 4). Only sanitized `[a-z0-9_.-]{1,128}` names are stored (at most 32).
pub fn leave_answer_with_weaker(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    id: &Id,
    outcome: LocalTrustOutcome,
    weaker: &[String],
) {
    let word = |word: &str| ("outcome", Value::Str(word.to_owned()));
    let mut members = match outcome {
        LocalTrustOutcome::Done => vec![word("done")],
        LocalTrustOutcome::Unchanged => vec![word("unchanged")],
        LocalTrustOutcome::OtherAnchor => vec![word("other_anchor")],
        LocalTrustOutcome::Unreadable => vec![word("unreadable")],
        LocalTrustOutcome::OnProbation => vec![word("on_probation")],
        LocalTrustOutcome::NotStored => vec![word("not_stored")],
        LocalTrustOutcome::Clock { wall_ms, server_ms } => {
            let mut members = vec![word("clock"), ("wall_ms", number(wall_ms))];
            members.extend(server_ms.map(|server_ms| ("server_ms", number(server_ms))));
            members
        }
    };
    let clean: Vec<Value> = weaker
        .iter()
        .filter(|name| is_setting_wire_name(name))
        .take(MAX_FLOOR_SETTING_NAMES)
        .map(|name| Value::Str(name.clone()))
        .collect();
    if !clean.is_empty() && outcome == LocalTrustOutcome::Done {
        members.push(("weaker", Value::Array(clean)));
    }
    let _ = write_atomic(storage, &answer_name(id), &object(members), rng);
}

/// Reads and removes the answer to a request, once it is there.
pub fn take_answer(storage: &dyn Storage, id: &Id) -> Option<LocalTrustOutcome> {
    take_answer_with_weaker(storage, id).map(|(outcome, _)| outcome)
}

/// Reads and removes the answer together with any sanitized weaker-than-start setting names (`PF-1`, section 4).
pub fn take_answer_with_weaker(storage: &dyn Storage, id: &Id) -> Option<(LocalTrustOutcome, Vec<String>)> {
    let name = answer_name(id);
    let raw = match storage.read_file(&name, MAX_ANSWER_BYTES) {
        Ok(raw) => raw,
        Err(StorageError::NotFound | StorageError::InterruptedReplace) => return None,
        Err(_) => return None,
    };
    let members = read_with_limit(&raw, MAX_ANSWER_BYTES)?;
    let outcome = match text(&members, "outcome")? {
        "done" => LocalTrustOutcome::Done,
        "unchanged" => LocalTrustOutcome::Unchanged,
        "other_anchor" => LocalTrustOutcome::OtherAnchor,
        "unreadable" => LocalTrustOutcome::Unreadable,
        "on_probation" => LocalTrustOutcome::OnProbation,
        "not_stored" => LocalTrustOutcome::NotStored,
        "clock" => {
            LocalTrustOutcome::Clock { wall_ms: time(&members, "wall_ms")?, server_ms: time(&members, "server_ms") }
        }
        _ => return None,
    };
    let weaker = match members.get("weaker") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::Str(name) if is_setting_wire_name(name) => Some(name.clone()),
                _ => None,
            })
            .take(MAX_FLOOR_SETTING_NAMES)
            .collect(),
        _ => Vec::new(),
    };
    let _ = storage.remove_file(&name);
    Some((outcome, weaker))
}

/// A `trust` command that changes something, as it was typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTrustCommand {
    /// What to do.
    pub action: LocalTrustAction,
    /// Do not ask first.
    pub yes: bool,
    /// Go on although the clock differs from the server's, or cannot be compared with it.
    pub accept_clock: bool,
}

/// What a command needs from the PC it runs on. The tests give their own.
pub trait Surroundings {
    /// Has the service carry it out.
    ///
    /// # Errors
    ///
    /// A text for the administrator when there was no answer.
    fn send(&mut self, action: &LocalTrustAction, clock_confirmed: bool) -> Result<LocalTrustOutcome, String>;
    /// Same as [`Self::send`], also returning any setting names weaker than a new PC's floor start (`PF-1`, section 4).
    ///
    /// # Errors
    ///
    /// A text for the administrator when there was no answer.
    fn send_with_weaker(
        &mut self,
        action: &LocalTrustAction,
        clock_confirmed: bool,
    ) -> Result<(LocalTrustOutcome, Vec<String>), String> {
        self.send(action, clock_confirmed).map(|outcome| (outcome, Vec::new()))
    }
    /// Shows a line and reads what is typed after it. `None` when nobody can type.
    fn ask(&mut self, question: &str) -> Option<String>;
    /// Shows a line.
    fn say(&mut self, line: &str);
    /// The PC's clock.
    fn wall_ms(&self) -> u64;
    /// Waits for a few seconds. `false` when it has waited for long enough.
    fn wait_for_time(&mut self) -> bool;
}

/// Carries out a `trust` command (`SI-58`): says what it does, asks, and tells what became of it.
///
/// # Errors
///
/// A text for the administrator. Nothing was changed then, unless it says that this is not known.
pub fn carry_out(command: &LocalTrustCommand, pc: &mut dyn Surroundings) -> Result<(), String> {
    match &command.action {
        LocalTrustAction::Join(_) | LocalTrustAction::NewRecord(_) => {
            pc.say("This PC will run only scripts that an operator of this tenant has signed:");
        }
        LocalTrustAction::Leave => {
            pc.say("This PC will leave signed-script mode. Whoever controls the server can then run anything on it.");
        }
    }
    if let LocalTrustAction::Join(anchor) | LocalTrustAction::NewRecord(anchor) = &command.action {
        pc.say(&format!("  {anchor}"));
        pc.say("The trust line comes from whoever holds the root key, and never from the server.");
        pc.say("A script that waits here without a signature ends. Until the tenant's key list arrives, none runs.");
    }
    if let LocalTrustAction::NewRecord(_) = &command.action {
        pc.say("What this PC has trusted until now is replaced.");
    }
    pc.say(&format!("This PC's clock says {}.", shown_time(pc.wall_ms())));
    let agreed = |pc: &mut dyn Surroundings, question: &str| {
        pc.ask(question).is_some_and(|answer| answer.trim().eq_ignore_ascii_case("yes"))
    };
    let stopped = || Err("stopped. Nothing was changed.".to_owned());
    if !command.yes && !agreed(pc, "Type yes to go on: ") {
        return stopped();
    }
    let mut clock_confirmed = command.accept_clock;
    loop {
        let (outcome, weaker) = pc.send_with_weaker(&command.action, clock_confirmed)?;
        let problem = match outcome {
            LocalTrustOutcome::Done => {
                match &command.action {
                    LocalTrustAction::Leave => pc.say("Done. This PC is not in signed-script mode any more."),
                    LocalTrustAction::Join(_) | LocalTrustAction::NewRecord(_) => {
                        let until = shown_time(ownrmm_agent_core::trust::mark_of(pc.wall_ms()));
                        pc.say("Done. This PC is in signed-script mode.");
                        pc.say(&format!("It refuses everything that is signed until {until}."));
                        if !weaker.is_empty() {
                            let names = weaker.join(", ");
                            pc.say(&format!(
                                "Note: the held policy accepted settings weaker than a new PC's floor start: {names}"
                            ));
                        }
                    }
                }
                return Ok(());
            }
            LocalTrustOutcome::Unchanged => {
                pc.say("That is so already. Nothing was changed.");
                return Ok(());
            }
            LocalTrustOutcome::Clock { wall_ms, server_ms } => {
                let problem = server_ms.map_or_else(
                    || "the agent has not heard from its server, so this PC's clock cannot be compared".to_owned(),
                    |server_ms| {
                        format!(
                            "this PC's clock says {} and the server's {}",
                            shown_time(wall_ms),
                            shown_time(server_ms)
                        )
                    },
                );
                // Right after a start there is no server time yet. A script waits for it.
                if server_ms.is_none() && command.yes && pc.wait_for_time() {
                    continue;
                }
                pc.say(&format!("Stopped: {problem}."));
                pc.say(
                    "With a clock that is ahead, this PC refuses every signature until then. With one that is behind,",
                );
                pc.say("what ran here before it joined could run once more. Set the clock right first if it is wrong.");
                if !command.yes && agreed(pc, "Type yes to go on with this clock: ") {
                    clock_confirmed = true;
                    continue;
                }
                return Err(format!("{problem}. Add --accept-clock to go on all the same. Nothing was changed."));
            }
            LocalTrustOutcome::OtherAnchor => {
                "this PC trusts another root key already. See it with: ownrmm-agent trust show. To replace it: \
                 ownrmm-agent trust new-record <trust line>"
            }
            LocalTrustOutcome::Unreadable => {
                "this PC cannot read what it trusts. Start a new record: ownrmm-agent trust new-record <trust line>"
            }
            LocalTrustOutcome::OnProbation => {
                "an update of the agent is being tried out on this PC. Do this again in ten minutes"
            }
            LocalTrustOutcome::NotStored => {
                "it could not be written to the disk. Look whether the disk is full, run ownrmm-agent trust show, and do \
                 this again"
            }
        };
        return Err(problem.to_owned());
    }
}

/// A time as a person reads it, in UTC, to the minute.
#[must_use]
pub fn shown_time(ms: u64) -> String {
    let minutes = ms / 60_000;
    let (days, minute) = (minutes / 1_440, minutes % 1_440);
    // Days since 1 March of the year 0, in years that begin with March, so that a leap day comes last.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted % 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 { march_month + 3 } else { march_month - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", minute / 60, minute % 60)
}

/// Formats a Windows Application Event Log message for a protection-floor policy refusal (`PF-3`).
///
/// Includes `count` and at most `MAX_FLOOR_SETTING_NAMES` (32) validated `[a-z0-9_.-]{1,128}` setting names
/// (`PR-273`). Rejects any entry outside that grammar so zero policy values or control characters can leak into the log.
#[cfg(any(windows, test))]
#[must_use]
pub fn format_policy_refusal_event(settings: &[String], count: u32) -> String {
    let names: Vec<&str> = settings
        .iter()
        .map(String::as_str)
        .filter(|name| is_setting_wire_name(name))
        .take(MAX_FLOOR_SETTING_NAMES)
        .collect();
    if names.is_empty() {
        format!("Policy refused by protection floor (count={count}).")
    } else {
        format!("Policy refused by protection floor (count={count}): {}.", names.join(", "))
    }
}

fn sanitize_key_id(raw: &str) -> String {
    raw.bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .take(64)
        .map(char::from)
        .collect()
}

fn summarize_exceptions_list(envelope: &Envelope) -> String {
    let key_id = sanitize_key_id(&envelope.key_id);
    let key_label = if key_id.is_empty() { "unknown" } else { key_id.as_str() };
    let parsed = envelope
        .unverified_payload(Purpose::Protection)
        .ok()
        .and_then(|bytes| json::parse(bytes, EXCEPTIONS_BYTES).ok())
        .and_then(|value| match value {
            Value::Object(members) => {
                let expires_ms = time(&members, "expires_ms")?;
                let count = match members.get("exceptions") {
                    Some(Value::Array(items)) => items.len(),
                    _ => return None,
                };
                Some((expires_ms, count))
            }
            _ => None,
        });
    match parsed {
        Some((expires_ms, count)) => {
            format!("signer {key_label}, expires {} ({expires_ms}), count {count}", shown_time(expires_ms))
        }
        None => format!("signer {key_label}, unreadable"),
    }
}

/// Non-secret enrolled device identity from `identity.cache` used by `trust show` (`SI-58`, `SI-111`).
///
/// Read without touching DPAPI or private keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledIdentity {
    /// Server-assigned device identifier.
    pub device_id: Id,
    /// Public half of the device's Ed25519 key (`D-11`).
    pub public_key: [u8; 32],
}

/// What `trust show` prints: the truth on this PC, whatever a server says about it (`SI-38`, `SI-58`, `SI-111`).
///
/// # Errors
///
/// Returns an error if `tenant_override` (`--tenant`) disagrees with the PC's anchor or parseable `config.json` trust line.
pub fn describe(
    trust: &Trust,
    config: &TrustText,
    identity: Option<&EnrolledIdentity>,
    tenant_override: Option<&Id>,
    wall_ms: u64,
) -> Result<String, String> {
    let anchor_tenant = match trust {
        Trust::In(record) => record.anchor().map(TrustAnchor::tenant_id),
        Trust::Unreadable(Some(anchor)) => Some(anchor.tenant_id()),
        Trust::Out(_) | Trust::Unreadable(None) => None,
    };
    let config_tenant = match config {
        TrustText::Line(line) => TrustAnchor::parse(line).ok().map(|anchor| anchor.tenant_id().clone()),
        TrustText::Absent | TrustText::Unsigned => None,
    };
    if let Some(passed) = tenant_override {
        if let Some(known) = anchor_tenant
            && known != passed
        {
            return Err(format!("--tenant {passed} does not match this PC's trust anchor tenant {known}"));
        }
        if let Some(known) = config_tenant.as_ref()
            && known != passed
        {
            return Err(format!("--tenant {passed} does not match this PC's configured trust line tenant {known}"));
        }
    }
    let (pin_tenant, tenant_from_flag) = if let Some(known) = anchor_tenant {
        (Some(known.clone()), false)
    } else if let Some(known) = config_tenant {
        (Some(known), false)
    } else if let Some(passed) = tenant_override {
        (Some(passed.clone()), true)
    } else {
        (None, false)
    };

    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let mut line = |text: std::fmt::Arguments<'_>| {
        let _ = writeln!(out, "{text}");
    };
    if let Some(identity) = identity {
        // What a root holder or operator compares when two PCs have one name (`SI-92`, `SI-111`).
        line(format_args!("Identifier   {}", identity.device_id));
        if let Some(tenant) = &pin_tenant {
            let pin = DevicePinCode::derive(tenant, &identity.public_key);
            line(format_args!("Pin code     {pin}"));
            if tenant_from_flag {
                line(format_args!("Tenant       {tenant} (from --tenant)"));
            }
        }
    }
    match trust {
        Trust::Out(record) => {
            line(format_args!("This PC is NOT in signed-script mode. It runs whatever its server sends."));
            if *config == TrustText::Unsigned {
                line(format_args!("Whoever installed the agent chose that."));
            }
            if record.is_some() {
                line(format_args!("It was in the mode once, and left it."));
            }
        }
        Trust::Unreadable(_) => {
            line(format_args!("This PC is in signed-script mode and CANNOT READ what it trusts. It runs no script."));
            line(format_args!("Start a new record: ownrmm-agent trust new-record <trust line>"));
            line(format_args!("Take the trust line from whoever holds the root key, never from the server."));
        }
        Trust::In(record) => {
            line(format_args!("This PC is in signed-script mode."));
            if let Some(anchor) = record.anchor() {
                line(format_args!("Tenant       {}", anchor.tenant_id()));
                line(format_args!("Trust line   {anchor}"));
            }
            match record.keys() {
                None => line(format_args!("Key list     none yet. It runs no script until the server sends one.")),
                Some(keys) => {
                    let over = if keys.expires_ms() <= wall_ms { ", which is over" } else { "" };
                    line(format_args!(
                        "Key list     number {}, signed {}, ends {}{over}",
                        keys.serial(),
                        shown_time(keys.signed_ms()),
                        shown_time(keys.expires_ms()),
                    ));
                    for (key, name) in keys.signers() {
                        line(format_args!("  may sign   {name} (key {})", key.key_id()));
                    }
                }
            }
            if record.mark_ms() > 0 {
                line(format_args!("Refuses      everything signed until {}", shown_time(record.mark_ms())));
            }
            if record.rules() > 0 {
                line(format_args!("Rules        it remembers the runs of {} rules", record.rules()));
            }
            // `SI-106`: the truth about what an operator took back, whatever the server says.
            let (runs, rules) = record.taken_back();
            if runs > 0 {
                line(format_args!("Taken back   scripts that run once: {runs}, with those that were cancelled here"));
            }
            for (rule_id, signed_ms) in rules {
                line(format_args!("Taken back   the rule {rule_id}, as signed until {}", shown_time(signed_ms)));
            }
            if record.protection_floor().is_some() {
                line(format_args!("Protection floor: active"));
            } else {
                line(format_args!("Protection floor: none"));
            }
            if let Some(envelope) = record.exceptions_list() {
                line(format_args!("Exceptions list: {}", summarize_exceptions_list(envelope)));
            }
            if let Some(request_id) = record.removal_in_progress() {
                line(format_args!("Removal in progress: {request_id}"));
            }
            // `SI-73`. What it does not check is said here as well, or somebody takes the mode for more than it is.
            line(format_args!("Checks       each {} before it starts", ENFORCES.join(", ")));
            if record.protection_floor().is_none() {
                line(format_args!(
                    "Does not     refuse a policy that weakens this PC's protection. That comes in a later version."
                ));
            }
        }
    }
    line(format_args!("Clock        this PC says it is {}", shown_time(wall_ms)));
    Ok(out)
}

/// Checks this module on a simulated folder (`ownrmm-agent self-check`).
///
/// # Errors
///
/// What went wrong.
pub fn self_check_portable() -> Result<(), String> {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};

    let (storage, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
    let request = LocalTrustRequest {
        request_id: Id::from_bytes([7; 16]),
        action: LocalTrustAction::Leave,
        clock_confirmed: true,
    };
    let id = &request.request_id;
    leave_request(&storage, &rng, &request, 1_000)?;
    let taken = take_request(&storage, 1_000);
    leave_answer(&storage, &rng, id, LocalTrustOutcome::Done);
    let answered = take_answer(&storage, id) == Some(LocalTrustOutcome::Done);
    forget_answers(&storage);
    let again = take_back(&storage, id);
    if taken.as_ref() != Some(&request) || !answered || again || shown_time(951_782_400_000) != "2000-02-29 00:00 UTC" {
        return Err("local trust request self-check failed".to_owned());
    }
    /// Nobody sits there, so nothing may be sent.
    struct Nobody;
    impl Surroundings for Nobody {
        fn send(&mut self, _: &LocalTrustAction, _: bool) -> Result<LocalTrustOutcome, String> {
            Ok(LocalTrustOutcome::Done)
        }
        fn ask(&mut self, _: &str) -> Option<String> {
            None
        }
        fn say(&mut self, _: &str) {}
        fn wall_ms(&self) -> u64 {
            0
        }
        fn wait_for_time(&mut self) -> bool {
            false
        }
    }
    let leave = |yes| LocalTrustCommand { action: LocalTrustAction::Leave, yes, accept_clock: false };
    if carry_out(&leave(false), &mut Nobody).is_ok() || carry_out(&leave(true), &mut Nobody).is_err() {
        return Err("local trust command self-check failed".to_owned());
    }
    if !describe(&Trust::Out(None), &TrustText::Absent, None, None, 0)?.contains("NOT in signed-script mode") {
        return Err("trust description self-check failed".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};
    use ownrmm_agent_core::trust::TrustRecord;
    use ownrmm_proto::sign::{KeyFamily, SigningKey};

    use super::*;

    fn anchor() -> TrustAnchor {
        let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]).public_key();
        TrustAnchor::new(Id::from_bytes([2; 16]), root, 3).unwrap()
    }

    fn request(byte: u8, action: LocalTrustAction) -> LocalTrustRequest {
        LocalTrustRequest { request_id: Id::from_bytes([byte; 16]), action, clock_confirmed: byte == 1 }
    }

    #[test]
    fn si_57_each_request_is_taken_once_and_keeps_its_own_answer() {
        let (storage, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        let one = request(1, LocalTrustAction::Join(anchor()));
        let two = request(2, LocalTrustAction::NewRecord(anchor()));
        for asked in [&one, &two] {
            leave_request(&storage, &rng, asked, 9_000).unwrap();
        }
        assert_eq!(take_request(&storage, 9_000), Some(one.clone()));
        assert!(!take_back(&storage, &one.request_id), "SI-57: it was taken, so nobody can say that nothing was done");
        assert_eq!(take_request(&storage, 9_000), Some(two.clone()));
        assert_eq!(take_request(&storage, 9_000), None);
        let clock = LocalTrustOutcome::Clock { wall_ms: 5, server_ms: Some(6) };
        leave_answer(&storage, &rng, &two.request_id, clock);
        assert_eq!(take_answer(&storage, &one.request_id), None);
        assert_eq!(take_answer(&storage, &two.request_id), Some(clock));
        assert_eq!(storage.list_dir("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn si_57_a_request_that_is_old_dated_ahead_or_damaged_is_removed_and_not_carried_out() {
        let (storage, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        let now = 100 * REQUEST_AGE_MS;
        for wall_ms in [now - REQUEST_AGE_MS - 1, now + REQUEST_AGE_MS + 1] {
            leave_request(&storage, &rng, &request(1, LocalTrustAction::Leave), wall_ms).unwrap();
            assert_eq!(take_request(&storage, now), None);
        }
        for raw in [b"".as_slice(), b"{}", br#"{"action":"join","clock_confirmed":true,"requested_ms":0}"#] {
            storage.overwrite_raw(request_name(&Id::from_bytes([1; 16])), raw.to_vec());
            assert_eq!(take_request(&storage, 0), None);
        }
        assert_eq!(storage.list_dir("").unwrap(), Vec::<String>::new());
        // Other files are not its business.
        storage.overwrite_raw("trust-x.request", b"x".to_vec());
        storage.overwrite_raw("trust.cache", b"x".to_vec());
        assert_eq!(take_request(&storage, 0), None);
        assert_eq!(storage.list_dir("").unwrap().len(), 2);
    }

    #[test]
    fn si_38_the_pc_itself_says_what_it_is() {
        let record = |mark| Box::new(TrustRecord::joining(anchor(), None, mark, 0));
        let show = |trust: &Trust, text| describe(trust, &text, None, None, 1_766_534_400_000).unwrap();
        let identity = EnrolledIdentity {
            device_id: Id::from_bytes([7; 16]),
            public_key: SigningKey::from_seed(KeyFamily::Device, &[5; 32]).public_key().to_bytes(),
        };
        let named = describe(&Trust::Out(None), &TrustText::Absent, Some(&identity), None, 0).unwrap();
        assert!(named.contains(identity.device_id.as_str()));
        assert!(!named.contains("Pin code"), "without a tenant no pin code is shown: {named}");
        assert!(!show(&Trust::Out(None), TrustText::Absent).contains("Identifier"));

        // SI-111 item 4: joined PC shows Pin code derived from (anchor.tenant_id, public_key).
        let joined = describe(&Trust::In(record(None)), &TrustText::Absent, Some(&identity), None, 0).unwrap();
        let expected_pin = DevicePinCode::derive(anchor().tenant_id(), &identity.public_key).canonical();
        assert!(joined.contains(&format!("Pin code     {expected_pin}")), "{joined}");
        assert!(!joined.contains("(from --tenant)"), "{joined}");

        // SI-111 item 4 (m-1): unjoined PC with --tenant prints Pin code and Tenant (from --tenant).
        let tenant = anchor().tenant_id().clone();
        let unjoined = describe(&Trust::Out(None), &TrustText::Absent, Some(&identity), Some(&tenant), 0).unwrap();
        assert!(unjoined.contains(&format!("Pin code     {expected_pin}")), "{unjoined}");
        assert!(unjoined.contains(&format!("Tenant       {tenant} (from --tenant)")), "{unjoined}");

        // SI-111 item 4 (m-1): --tenant matching anchor succeeds without "(from --tenant)"; mismatch refuses.
        let matching =
            describe(&Trust::In(record(None)), &TrustText::Absent, Some(&identity), Some(&tenant), 0).unwrap();
        assert!(matching.contains(&format!("Pin code     {expected_pin}")));
        assert!(!matching.contains("(from --tenant)"), "{matching}");

        let other_tenant = Id::from_bytes([9; 16]);
        assert!(
            describe(&Trust::In(record(None)), &TrustText::Absent, Some(&identity), Some(&other_tenant), 0).is_err()
        );
        let cfg_line = TrustText::Line(anchor().to_string());
        assert!(describe(&Trust::Out(None), &cfg_line, Some(&identity), Some(&other_tenant), 0).is_err());
        let from_cfg = describe(&Trust::Out(None), &cfg_line, Some(&identity), None, 0).unwrap();
        assert!(from_cfg.contains(&format!("Pin code     {expected_pin}")), "{from_cfg}");
        assert!(!from_cfg.contains("(from --tenant)"), "{from_cfg}");

        let inside = show(&Trust::In(record(Some(1_766_534_400_000))), TrustText::Absent);
        for part in [
            "is in signed-script mode.",
            &anchor().to_string(),
            "none yet",
            "Protection floor: active",
            "each script before it starts",
            "until 2025-12-24 00:20 UTC",
            "2025-12-24 00:00 UTC",
        ] {
            assert!(inside.contains(part), "{part}: {inside}");
        }
        assert!(!inside.contains("refuse a policy that weakens"), "{inside}");
        assert!(show(&Trust::Unreadable(None), TrustText::Absent).contains("CANNOT READ"));
        assert!(show(&Trust::Out(None), TrustText::Unsigned).contains("chose that"));
        let left = Trust::Out(Some(Box::new(record(None).left())));
        assert!(show(&left, TrustText::Absent).contains("left it"));
    }

    struct Desk {
        answers: Vec<LocalTrustOutcome>,
        typed: Vec<&'static str>,
        sent: Vec<bool>,
        waits: u8,
        said: String,
    }

    impl Surroundings for Desk {
        fn send(&mut self, _: &LocalTrustAction, clock_confirmed: bool) -> Result<LocalTrustOutcome, String> {
            self.sent.push(clock_confirmed);
            Ok(self.answers.remove(0))
        }
        fn ask(&mut self, _: &str) -> Option<String> {
            (!self.typed.is_empty()).then(|| self.typed.remove(0).to_owned())
        }
        fn say(&mut self, line: &str) {
            self.said.push_str(line);
        }
        fn wall_ms(&self) -> u64 {
            0
        }
        fn wait_for_time(&mut self) -> bool {
            self.waits = self.waits.saturating_sub(1);
            self.waits > 0
        }
    }

    fn run(yes: bool, answers: &[LocalTrustOutcome], typed: &[&'static str]) -> (Result<(), String>, Desk) {
        let mut desk =
            Desk { answers: answers.to_vec(), typed: typed.to_vec(), sent: Vec::new(), waits: 3, said: String::new() };
        let command = LocalTrustCommand { action: LocalTrustAction::Join(anchor()), yes, accept_clock: false };
        (carry_out(&command, &mut desk), desk)
    }

    #[test]
    fn si_58_a_command_asks_first_and_a_wrong_clock_needs_a_second_yes() {
        let unknown = LocalTrustOutcome::Clock { wall_ms: 0, server_ms: None };
        let differs = LocalTrustOutcome::Clock { wall_ms: 0, server_ms: Some(3_600_000) };
        // Nobody there, or somebody who changed their mind: nothing is sent.
        for typed in [&[][..], &["no"], &[""]] {
            let (result, desk) = run(false, &[], typed);
            assert!(result.is_err() && desk.sent.is_empty());
        }
        let (result, desk) = run(false, &[LocalTrustOutcome::Done], &["Yes"]);
        assert!(result.is_ok() && desk.sent == [false]);
        assert!(
            desk.said.contains("without a signature ends") && desk.said.contains("1970-01-01 00:20 UTC"),
            "{}",
            desk.said
        );
        let (result, desk) = run(false, &[differs, LocalTrustOutcome::Done], &["yes", "yes"]);
        assert!(result.is_ok() && desk.sent == [false, true]);
        assert!(run(false, &[differs], &["yes", "no"]).0.is_err());
        // A script never confirms a clock by itself. It waits for a server time, and not for ever.
        assert!(run(true, &[differs], &[]).0.is_err_and(|text| text.contains("--accept-clock")));
        assert!(run(true, &[unknown, LocalTrustOutcome::Done], &[]).0.is_ok());
        let (result, desk) = run(true, &[unknown; 3], &[]);
        assert!(result.is_err() && desk.sent == [false; 3]);
        for refused in [
            LocalTrustOutcome::OtherAnchor,
            LocalTrustOutcome::Unreadable,
            LocalTrustOutcome::OnProbation,
            LocalTrustOutcome::NotStored,
        ] {
            assert!(run(true, &[refused], &[]).0.is_err());
        }
        assert!(run(true, &[LocalTrustOutcome::Unchanged], &[]).0.is_ok());
    }

    #[test]
    fn times_are_shown_as_a_calendar_has_them() {
        for (ms, shown) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_399_999, "2000-02-28 23:59 UTC"),
            (1_709_251_199_000, "2024-02-29 23:59 UTC"),
            (1_798_761_599_000, "2026-12-31 23:59 UTC"),
            (4_107_542_400_000, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(shown_time(ms), shown);
        }
    }

    #[test]
    fn pf_3_pf_13_pf_23_trust_show_reports_floor_exceptions_and_removal_without_values() {
        use ownrmm_agent_core::store::seal_record;
        use ownrmm_agent_core::trust::TRUST_RECORD_PATH;
        use ownrmm_proto::intent::protection::in_order;
        use ownrmm_proto::intent::{Exception, Ledger, StoredTrust, TenantExceptions};
        use ownrmm_proto::json::Value;

        let active = TrustRecord::joining(anchor(), None, None, 0);
        let active_out = describe(&Trust::In(Box::new(active)), &TrustText::Absent, None, None, 0).unwrap();
        assert!(active_out.contains("Protection floor: active\n"), "{active_out}");
        assert!(!active_out.contains("Exceptions list:"), "{active_out}");
        assert!(!active_out.contains("Removal in progress:"), "{active_out}");

        // Format-1/2 record without a protection floor reports `none`.
        let no_floor = StoredTrust {
            anchor: Some(anchor()),
            key_list: None,
            change_serial: 0,
            floor_ms: 0,
            ledger: Ledger::default(),
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
        };
        let storage = SimulatedStorage::new();
        let sealed = seal_record("trust", &no_floor.to_bytes().unwrap(), 3 * 1024 * 1024).unwrap();
        storage.overwrite_raw(TRUST_RECORD_PATH, sealed);
        let read_none = TrustRecord::read(&storage, 0).unwrap().unwrap();
        let none_out = describe(&Trust::In(Box::new(read_none)), &TrustText::Absent, None, None, 0).unwrap();
        assert!(none_out.contains("Protection floor: none\n"), "{none_out}");

        // Exceptions list shows signer key_id, expires_ms, and count — ZERO policy values — plus removal_in_progress.
        let op_key = SigningKey::from_seed(KeyFamily::Operator, &[9; 32]);
        let expires_ms = 1_798_761_599_000;
        let canary = "canary-secret-exclusion-value";
        let list = TenantExceptions {
            tenant_id: anchor().tenant_id().clone(),
            signed_ms: 1_766_534_400_000,
            expires_ms,
            exceptions: in_order(vec![
                Exception {
                    family: "defender".to_owned(),
                    setting: "pua_protection".to_owned(),
                    value: Value::Str("off".to_owned()),
                    until_ms: None,
                },
                Exception {
                    family: "defender".to_owned(),
                    setting: "exclusion_paths".to_owned(),
                    value: Value::Str(canary.to_owned()),
                    until_ms: None,
                },
            ]),
        };
        let env = list.sign(&op_key).unwrap();
        let key_id = env.key_id.clone();
        let req_id = Id::from_bytes([0x42; 16]);
        let with_all =
            StoredTrust { exceptions_list: Some(env), removal_in_progress: Some(req_id.clone()), ..no_floor };
        let sealed_all = seal_record("trust", &with_all.to_bytes().unwrap(), 3 * 1024 * 1024).unwrap();
        storage.overwrite_raw(TRUST_RECORD_PATH, sealed_all);
        let read_all = TrustRecord::read(&storage, 0).unwrap().unwrap();
        let all_out = describe(&Trust::In(Box::new(read_all)), &TrustText::Absent, None, None, 0).unwrap();
        assert!(
            all_out.contains(&format!(
                "Exceptions list: signer {key_id}, expires 2026-12-31 23:59 UTC ({expires_ms}), count 2\n"
            )),
            "{all_out}"
        );
        assert!(all_out.contains(&format!("Removal in progress: {req_id}\n")), "{all_out}");
        assert!(!all_out.contains(canary), "exception value leaked: {all_out}");
        assert!(!all_out.contains("pua_protection"), "setting leaked: {all_out}");
        assert!(!all_out.contains("exclusion_paths"), "setting leaked: {all_out}");

        // Corrupt exceptions payload falls back safely without leaking payload bytes.
        let corrupt_env = Envelope {
            purpose: Purpose::Protection.as_str().to_owned(),
            key_id: "deadbeef\nINJECTED".to_owned(),
            payload: ownrmm_proto::encoding::Bytes(b"{bad json secret".to_vec()),
            signature: ownrmm_proto::encoding::FixedBytes([0u8; 64]),
        };
        let summary = summarize_exceptions_list(&corrupt_env);
        assert_eq!(summary, "signer deadbeefINJECTED, unreadable");
        assert!(!summary.contains("secret"));
        assert!(!summary.contains('\n'));
    }

    #[test]
    fn pf_1_trust_join_weaker_answer_round_trips_max_32_names_and_prints_them() {
        use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};

        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(7);
        let id = Id::from_bytes([0x19; 16]);

        // 32 maximal 128-byte setting names exceed MAX_FILE_BYTES (2 KiB) and must round-trip via MAX_ANSWER_BYTES.
        let mut names: Vec<String> = (0..32).map(|i| format!("defender.{i:02}_{}", "a".repeat(116))).collect();
        names.push("defender.dropped_33".to_owned());
        names.push("bad value=secret!".to_owned());
        leave_answer_with_weaker(&storage, &rng, &id, LocalTrustOutcome::Done, &names);
        let (outcome, got) = take_answer_with_weaker(&storage, &id).expect("answer must fit and decode");
        assert_eq!(outcome, LocalTrustOutcome::Done);
        assert_eq!(got.len(), MAX_FLOOR_SETTING_NAMES);
        assert_eq!(got[0], names[0]);
        assert!(got.iter().all(|name| !name.contains("secret") && !name.contains("dropped_33")));

        // `carry_out` displays weaker setting names to the administrator on `Join`.
        struct WeakerDesk {
            weaker: Vec<String>,
            said: Vec<String>,
        }
        impl Surroundings for WeakerDesk {
            fn send(&mut self, _: &LocalTrustAction, _: bool) -> Result<LocalTrustOutcome, String> {
                Ok(LocalTrustOutcome::Done)
            }
            fn send_with_weaker(
                &mut self,
                _: &LocalTrustAction,
                _: bool,
            ) -> Result<(LocalTrustOutcome, Vec<String>), String> {
                Ok((LocalTrustOutcome::Done, self.weaker.clone()))
            }
            fn ask(&mut self, _: &str) -> Option<String> {
                Some("yes".to_owned())
            }
            fn say(&mut self, line: &str) {
                self.said.push(line.to_owned());
            }
            fn wall_ms(&self) -> u64 {
                0
            }
            fn wait_for_time(&mut self) -> bool {
                false
            }
        }
        let mut desk = WeakerDesk {
            weaker: vec!["defender.exclusion_paths".to_owned(), "defender.pua_protection".to_owned()],
            said: Vec::new(),
        };
        let command = LocalTrustCommand { action: LocalTrustAction::Join(anchor()), yes: true, accept_clock: false };
        carry_out(&command, &mut desk).expect("carry_out");
        assert!(
            desk.said.iter().any(|line| line.contains("defender.exclusion_paths, defender.pua_protection")),
            "{:?}",
            desk.said
        );
    }
}
