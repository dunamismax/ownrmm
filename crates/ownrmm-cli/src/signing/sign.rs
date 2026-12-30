//! The daily act: fetch a request, show all of it, and sign it (`SI-45` to `SI-50`).

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use ownrmm_db::credentials::KeyFile;
use ownrmm_proto::encoding::{FixedBytes, Sha256Hex};
use ownrmm_proto::intent::{
    CodeText, KeyList, OpenSigningRequest, OpenedRequest, Refusal, RequestProblem, SIGNED_REQUEST_BYTES,
    SIGNER_CLOCK_MS, SIGNING_REQUEST_BYTES, SecretSalt, SignedRequest, SignedRuleRequest, SigningCode, SigningRequest,
    Target,
};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::json;
use ownrmm_proto::sign::SigningKey;
use zeroize::{Zeroize, Zeroizing};

use super::here::KeyUse;
use super::home::{Home, KnownTenant, Record, repeated_names};
use super::https::{self, Address, Failure, post_within};
use super::rule::{self, Before};
use super::screen::{Screen, Stop, ask, ask_hidden, go_on, show, show_and_wait};
use super::text::{Oddities, Row, numbered, one_line};
use super::time::{date, moment, span};
use super::trust_pc::{VerifiedPcs, pc_rows_with_status, verify_targets};
use super::{End, Surroundings, after_commit};

/// From this difference between the two clocks on, the tool says so (`SI-49`, item 3).
pub(super) const CLOCK_WARNING_MS: u64 = 5 * 60 * 1000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// How long before its end the key list is mentioned (`Q-141`).
pub(super) const LIST_WARNING_MS: u64 = 30 * DAY_MS;
/// How often the tool looks at the keyboard while it waits for the server.
const LOOK: Duration = Duration::from_millis(100);
/// Wrong passphrases before the tool stops.
const TRIES: usize = 3;

/// A request that was shown to its last line. Only [`Reviewed::by`] makes one, and only one can be signed (`SI-46`,
/// item 3).
struct Reviewed {
    request: OpenedRequest,
    /// The warnings, to be said once more above the passphrase.
    warnings: Vec<String>,
}

/// Everything about a request that the tool found out by itself.
struct Checked {
    tenant: KnownTenant,
    warnings: Vec<String>,
    /// Of a rule: whether the tool signed it before.
    before: Before,
    /// Verified PCs loaded fail-closed during validation (`SI-112`, `SI-113`).
    verified_pcs: VerifiedPcs,
}

/// What was signed, to hand in.
enum Signed {
    Run(SignedRequest),
    Rule(SignedRuleRequest),
}

/// Until when what is signed is good.
const fn good_until(request: &OpenedRequest) -> u64 {
    match request {
        OpenedRequest::Run(run) => run.expires_ms,
        OpenedRequest::Rule(rule) => rule.signature_ends_ms,
        OpenedRequest::Protection(_) => 0,
    }
}

/// Runs `ownrmm-cli sign`.
pub fn sign(screen: &mut dyn Screen, around: &Surroundings, home: &Home) -> Result<(), End> {
    let key_file = home.operator_key()?;
    let tenants = home.tenants()?;
    let server = choose_server(screen, &tenants)?;
    let ca = tenants.iter().find(|tenant| tenant.server == server).and_then(|tenant| tenant.ca.clone());
    let address = Address::parse(&server).ok_or("The server's address cannot be read. Enter the tenant again.")?;
    screen.print(&format!("Server: {address}"))?;

    let code = loop {
        match SigningCode::parse(&ask(screen, "Type the code that the console shows: ")?) {
            Ok(code) => break code,
            Err(_) => screen.print("That is no code. It has 8 letters and digits, like K7QF-2MXD.")?,
        }
    };
    let request = fetch(screen, &address, ca.as_deref(), &code)?;
    if let OpenedRequest::Protection(ref prot) = request {
        let cmd = match prot.protection_act {
            ownrmm_proto::intent::ProtectionSigningAct::TenantExceptions { .. } => "ownrmm-cli signing exceptions",
            ownrmm_proto::intent::ProtectionSigningAct::PcException { .. } => "ownrmm-cli signing pc-exception",
            ownrmm_proto::intent::ProtectionSigningAct::RemoveAgent { .. } => "ownrmm-cli signing remove-agent",
        };
        return Err(format!("That code is not for a script or a rule. Sign it with: {cmd}").into());
    }
    let mut checked = check(screen, around, home, &key_file, &tenants, &server, &request)?;
    let reviewed = Reviewed::by(screen, around, &checked, request)?;
    // `SI-74`, item 4: somebody may have read for ten minutes, and the PC can have changed meanwhile.
    let still = || around.allow(home, KeyUse::Operator);
    still()?;
    // `SI-113`, `SI-114`: verify every named target against `verified-pcs.json` before asking for any secret or passphrase.
    let (tenant_id, targets): (&ownrmm_proto::encoding::Id, Vec<(&Target, &str)>) = match &reviewed.request {
        OpenedRequest::Run(run) => {
            (&run.tenant_id, run.targets.iter().map(|one| (&one.target, one.site.as_str())).collect())
        }
        OpenedRequest::Rule(rule) => {
            (&rule.tenant_id, rule.pcs.iter().flatten().map(|pc| (&pc.target, pc.site.as_str())).collect())
        }
        OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
    };
    verify_targets(
        screen,
        around,
        &mut checked.verified_pcs,
        home.folder(),
        &home.verified_pcs_path(),
        None,
        tenant_id,
        &targets,
    )?;
    let secrets = match &reviewed.request {
        OpenedRequest::Run(run) => ask_secrets(screen, run)?,
        // A rule has no secret (`Q-39`): nobody is there to type it.
        OpenedRequest::Rule(_) | OpenedRequest::Protection(_) => ZeroizingSecrets::new(),
    };
    let Some(key) = summary_and_passphrase(screen, around, &still, &checked.tenant, &key_file, &reviewed, &secrets)?
    else {
        return Err(End::Nothing);
    };
    let signed = sign_reviewed(around, &reviewed, &key, &code, secrets)?;
    drop(key);
    // The last moment at which stopping still means that nothing was signed (`SI-50`, item 5).
    go_on(screen)?;

    // The record is written before anything is sent: once it is sent, it is signed (`SI-49`, item 5; `SI-50`, item 4).
    let signed_ms = match &signed {
        Signed::Run(run) => run.signed_ms,
        Signed::Rule(rule) => rule.signed_ms,
    };
    if let Err(problem) = home.remember(&reviewed.request, signed_ms) {
        screen.print(&format!("Note: this tool could not remember what it signs. {problem}"))?;
    }
    hand_in(screen, &address, ca.as_deref(), &checked.tenant, &reviewed.request, signed)
}

/// The server to ask. With one there is nothing to choose.
pub(super) fn choose_server(screen: &mut dyn Screen, tenants: &[KnownTenant]) -> Result<String, End> {
    let mut servers: Vec<&String> = tenants.iter().map(|tenant| &tenant.server).collect();
    servers.sort();
    servers.dedup();
    match servers.as_slice() {
        [] => Err("This tool knows no tenant yet. Enter one with: ownrmm-cli signing add-tenant".into()),
        [only] => Ok((*only).clone()),
        several => {
            for (index, server) in several.iter().enumerate() {
                screen.print(&format!("{:>3}  {server}", index + 1))?;
            }
            loop {
                let answer = ask(screen, "Type the number of the server: ")?;
                let chosen = answer.parse::<usize>().ok().and_then(|number| several.get(number.checked_sub(1)?));
                if let Some(server) = chosen {
                    return Ok((*server).clone());
                }
            }
        }
    }
}

/// Asks the server, and listens to the keyboard meanwhile. Whoever leaves does not wait for the answer.
/// Enforces an overall 60-second deadline including DNS lookup and TCP connect (`SI-50`, item 4; `SI-110`, item 4).
pub(super) fn ask_server(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    path: &'static str,
    body: Zeroizing<Vec<u8>>,
    most: usize,
) -> Result<Result<Vec<u8>, Failure>, Stop> {
    ask_server_within(https::WHOLE, screen, address, ca, path, body, most)
}

fn ask_server_within(
    whole: Duration,
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    path: &'static str,
    body: Zeroizing<Vec<u8>>,
    most: usize,
) -> Result<Result<Vec<u8>, Failure>, Stop> {
    let deadline = Instant::now() + whole;
    let (address, ca) = (address.clone(), ca.map(str::to_owned));
    let (answered, answer) = channel();
    let asking = std::thread::Builder::new().spawn(move || {
        // Nobody waits any more when this fails.
        let _ = answered.send(post_within(whole, &address, ca.as_deref(), path, &body, most));
    });
    if asking.is_err() {
        return Ok(Err(Failure::Unreachable));
    }
    wait_for_answer(deadline, screen, &answer)
}

fn wait_for_answer(
    deadline: Instant,
    screen: &mut dyn Screen,
    answer: &Receiver<Result<Vec<u8>, Failure>>,
) -> Result<Result<Vec<u8>, Failure>, Stop> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(Err(Failure::NoAnswer));
        }
        match answer.recv_timeout(LOOK.min(left)) {
            Ok(answer) => return Ok(answer),
            Err(RecvTimeoutError::Timeout) => {
                go_on(screen)?;
                if Instant::now() >= deadline {
                    return Ok(Err(Failure::NoAnswer));
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(Err(Failure::NoAnswer)),
        }
    }
}

pub(super) fn fetch(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    code: &SigningCode,
) -> Result<OpenedRequest, End> {
    let body = serde_json::to_vec(&OpenSigningRequest { code: CodeText(code.shown()) })
        .map_err(|_| "The request cannot be written.")?;
    let answer = ask_server(screen, address, ca, "/api/v1/signing/open", body.into(), SIGNING_REQUEST_BYTES)?
        .map_err(|failure| words(&failure))?;
    OpenedRequest::read(&answer, SIGNING_REQUEST_BYTES)
        .map_err(|_| "The server gave no usable answer. It may be newer than this tool.".into())
}

/// The tool's own words for a failure. What the server wrote is never shown (`SI-45`, item 5).
pub(super) fn words(failure: &Failure) -> String {
    match failure {
        Failure::Unreachable => "The server cannot be reached.".to_owned(),
        Failure::Tls => {
            "The server's certificate is not trusted, or it does not speak TLS 1.3. Nothing was sent.".to_owned()
        }
        Failure::BadCa => "The certificate that was entered for this server cannot be read.".to_owned(),
        Failure::NoAnswer => "The server gave no usable answer.".to_owned(),
        Failure::Refused(code) => match code.as_str() {
            "not_found" => "The server does not know this code. It is used, it has ended, or it was mistyped.",
            "rate_limited" => "Too many tries from here. Wait five minutes.",
            "signing_no_key_list" => "The server has no list of signing keys for this tenant, or the list has ended.",
            "signing_key_unknown" => "The server says that your key is not on this tenant's list.",
            "signing_mismatch" => "The server says that the signatures do not fit.",
            "signing_clock" => "The server says that this PC's clock is ahead.",
            "signing_secret" => "The server says that a secret is not one that this script takes.",
            "signing_stale" => "The server says that the request has ended.",
            "signing_list_old" => "The server already has a newer exceptions list for this tenant.",
            "conflict" => "The server already has a different signature for this request.",
            "withdrawals_file" => "The server says that the file is not one of the code's tenant.",
            "withdrawals_time" => "The server says that this PC's clock is ahead.",
            "withdrawals_full" => "The server says that it has no room for more that was taken back in this tenant.",
            "permission_denied" => {
                "The server says that whoever asked for the code may not take this back. An administrator can."
            }
            _ => "The server gave no usable answer.",
        }
        .to_owned(),
    }
}

/// `SI-49`: what makes the tool stop, and what it warns of.
fn check(
    screen: &mut dyn Screen,
    around: &Surroundings,
    home: &Home,
    key_file: &KeyFile,
    tenants: &[KnownTenant],
    server: &str,
    request: &OpenedRequest,
) -> Result<Checked, End> {
    let now_ms = (around.now_ms)();
    let (tenant_id, server_ms, key_list) = match request {
        OpenedRequest::Run(run) => (&run.tenant_id, run.server_ms, &run.key_list),
        OpenedRequest::Rule(rule) => (&rule.tenant_id, rule.server_ms, &rule.key_list),
        OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
    };
    let tenant = tenants
        .iter()
        .find(|known| known.server == server && known.anchor().is_some_and(|anchor| anchor.tenant_id() == tenant_id))
        .ok_or("The request is for a tenant that this tool does not know. Nothing is signed.")?;
    let anchor = tenant.anchor().ok_or("The tenant's trust line cannot be read.")?;

    let mut warnings = Vec::new();
    if now_ms > server_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(format!(
            "This PC's clock says {} and the server's says {}. One of them is wrong. No PC would run what is signed \
             now, so nothing is signed.",
            moment(now_ms),
            moment(server_ms)
        )
        .into());
    }
    let apart = now_ms.abs_diff(server_ms);
    if apart > CLOCK_WARNING_MS {
        warnings.push(format!(
            "The clocks differ. This PC says {}, the server says {}.",
            moment(now_ms),
            moment(server_ms)
        ));
    }
    if apart > DAY_MS {
        let today = date(now_ms);
        screen.print(&format!("This PC's clock says {}. The server's says {}.", moment(now_ms), moment(server_ms)))?;
        if ask(screen, "If this PC is right, type today's date, like 2026-01-31: ")? != today {
            return Err("The dates do not agree. Set the clock right and start again. Nothing is signed.".into());
        }
    }

    match request {
        OpenedRequest::Run(run) => run.check(now_ms).map_err(|problem| match problem {
            RequestProblem::RepeatedTarget => "The request names a PC, a key or a job twice. Nothing is signed.",
            RequestProblem::TargetCount => "The request names no PC, or more than 100. Nothing is signed.",
            RequestProblem::Ended => "The request has ended. Prepare it again in the console.",
            RequestProblem::TooLong => "The request would be good for more than 30 days. Nothing is signed.",
            _ => "The request is not one that a PC would run. Nothing is signed.",
        })?,
        OpenedRequest::Rule(rule) => rule.check(now_ms).map_err(|problem| rule::problem(&problem))?,
        OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
    }

    let list = KeyList::read(key_list, &anchor).map_err(|refusal| match refusal {
        Refusal::StaleSerial => {
            "The server has an older list of keys than your trust line asks for. Nothing is signed."
        }
        _ => "The server's list of keys was not signed by the root key you trust. Nothing is signed.",
    })?;
    if list.expires_ms() <= now_ms {
        return Err("The tenant's list of keys has ended. Whoever holds the root key has to sign a new one.".into());
    }
    let own = key_file.public_key();
    if list.script_key(&own.key_id()) != Some(own) {
        return Err("Your key is not on this tenant's list. Whoever holds the root key has to add it.".into());
    }
    if list.expires_ms() - now_ms <= LIST_WARNING_MS {
        warnings.push(format!("The tenant's list of keys ends on {}. A new one is due.", date(list.expires_ms())));
    }

    // `SI-112`, `SI-113`: load `verified-pcs.json` fail-closed before anything is shown.
    let verified_pcs = home.verified_pcs()?;

    let targets: Vec<&Target> = match request {
        OpenedRequest::Run(run) => run.targets.iter().map(|one| &one.target).collect(),
        OpenedRequest::Rule(rule) => rule.pcs.iter().flatten().map(|pc| &pc.target).collect(),
        OpenedRequest::Protection(_) => Vec::new(),
    };
    let repeated = repeated_names(targets.iter().copied());
    for name in &repeated {
        warnings.push(format!(
            "Two or more PCs here have the name {}. Do not compare sites: the site is the server's word. Confirm \
             each PC by your local notes and verification code.",
            one_line(name)
        ));
    }
    let mut warned_shared: std::collections::BTreeSet<String> =
        repeated.iter().map(|name| name.to_lowercase()).collect();
    for target in &targets {
        let lower = target.hostname.to_lowercase();
        if !warned_shared.contains(&lower) && verified_pcs.has_shared_hostname(tenant_id, &target.hostname) {
            warned_shared.insert(lower);
            warnings.push(format!(
                "The name {} is shared by more than one verified PC in this tenant. Do not compare sites: the site \
                 is the server's word. Confirm the intended PC by your local notes and verification code.",
                one_line(&target.hostname)
            ));
        }
    }
    warnings.extend(match request {
        OpenedRequest::Run(run) => about_values(run),
        OpenedRequest::Rule(rule) => rule::warnings(rule, list.expires_ms()),
        OpenedRequest::Protection(_) => Vec::new(),
    });
    let record = home.record();
    let mut before = Before::Unknown;
    match &record {
        Ok(Some(record)) => match request {
            OpenedRequest::Run(run) => {
                warnings.extend(remembered(record, run, now_ms));
            }
            OpenedRequest::Rule(rule) => {
                let (known, rule_warnings) = rule::remembered(record, rule, now_ms);
                before = known;
                warnings.extend(rule_warnings);
            }
            OpenedRequest::Protection(_) => {}
        },
        Ok(None) => {
            warnings.push("There is no record of what this tool signed before; it may be missing.".to_owned());
        }
        Err(problem) => {
            warnings.push(format!("What was signed before is not known: {problem}"));
        }
    }
    Ok(Checked { tenant: tenant.clone(), warnings, before, verified_pcs })
}

/// What is odd in every one-line text that the server sent: names, sites, arguments and parameters (`SI-47`, item 2).
fn about_values(request: &SigningRequest) -> Vec<String> {
    odd_values(&[
        ("of the PCs' names", request.targets.iter().map(|one| &one.target.hostname).collect()),
        ("of the sites' names", request.targets.iter().map(|one| &one.site).collect()),
        ("of the arguments", request.args.iter().collect()),
        ("of the parameters", request.env.values().collect()),
    ])
}

/// One warning for each group with a text that is not what it seems.
pub fn odd_values(groups: &[(&str, Vec<&String>)]) -> Vec<String> {
    let mut warnings = Vec::new();
    for (what, texts) in groups {
        let count = texts.iter().filter(|text| !Oddities::of(text).is_none()).count();
        if count > 0 {
            warnings.push(format!(
                "{count} {what} have characters that cannot be seen or are not plain ASCII. A letter can imitate another."
            ));
        }
    }
    warnings
}

fn remembered(record: &Record, request: &SigningRequest, now_ms: u64) -> Vec<String> {
    let found = record.about(request, now_ms);
    let mut warnings = Vec::new();
    if let Some((count, end_ms)) = found.still_good {
        warnings.push(format!(
            "You signed this same script for {count} of these PCs before, and that signature is good until {}. The tool \
             cannot tell whether it has run. Signing again lets it run a second time.",
            moment(end_ms)
        ));
        if found.taken_back > 0 {
            warnings.push(format!(
                "You took that signature back for {} of them. This counts only on a PC that has got the withdrawal.",
                found.taken_back
            ));
        }
    }
    warnings.extend(warn_of_other_pcs(found.other_pc));
    warnings
}

/// The names that were another PC when something was last signed for them.
pub fn warn_of_other_pcs(other_pc: Vec<(String, u64)>) -> impl Iterator<Item = String> {
    other_pc.into_iter().map(|(name, signed_ms)| {
        format!(
            "{} was another PC when you last signed for it on {}. It was reinstalled, or another PC uses its name.",
            one_line(&name),
            date(signed_ms)
        )
    })
}

/// A dividing line.
pub fn line() -> Row {
    Row::own("-".repeat(LEAST_RULE))
}

/// A name and its value.
pub fn field(name: &str, value: String) -> Row {
    Row::after(format!("{name:<16}"), value)
}

pub const fn interpreter_words(interpreter: Interpreter) -> &'static str {
    match interpreter {
        Interpreter::Powershell => "PowerShell, as SYSTEM",
        Interpreter::Cmd => "cmd, as SYSTEM",
        Interpreter::Bash => "bash, as root",
        Interpreter::Sh => "sh, as root",
        Interpreter::Zsh => "zsh, as root",
        Interpreter::Python3 => "python3, as root",
        Interpreter::Osascript => "osascript, as root",
    }
}

fn characters(count: usize) -> String {
    if count == 1 { "1 character".to_owned() } else { format!("{count} characters") }
}

/// How long a text is, and how its lines end when it has more than one.
fn size(text: &str, lines: usize, found: &Oddities) -> String {
    let bytes = if text.len() == 1 { "1 byte".to_owned() } else { format!("{} bytes", text.len()) };
    if lines == 1 {
        format!("{bytes}, {}", found.endings())
    } else {
        format!("{bytes}, {lines} lines, {}", found.endings())
    }
}

pub fn pcs(count: usize) -> String {
    if count == 1 { "1 PC".to_owned() } else { format!("{count} PCs") }
}

/// Everything of a request, in the order of `SI-46`. The warnings about the script's own text are added to `warnings`.
fn document(
    request: &SigningRequest,
    tenant: &KnownTenant,
    verified_pcs: &VerifiedPcs,
    now_ms: u64,
    warnings: &mut Vec<String>,
) -> Result<Vec<Row>, End> {
    // Taking the value apart makes a member that is added later, and not shown here, an error.
    let SigningRequest {
        request_id: _,
        tenant_id,
        server_ms: _,
        expires_ms,
        interpreter,
        body,
        args,
        env,
        stdin,
        secrets,
        timeout_s,
        output_cap_bytes,
        targets,
        key_list: _,
    } = request;
    let mut rows = vec![
        line(),
        Row::own(format!("A SCRIPT FOR {}", pcs(targets.len()).to_uppercase())),
        line(),
        field("Tenant", tenant.name.clone()),
        field("Runs with", interpreter_words(*interpreter).to_owned()),
        field("Good until", format!("{} ({})", moment(*expires_ms), span(expires_ms.saturating_sub(now_ms)))),
        field("Time limit", format!("{timeout_s} seconds")),
        field("Output kept", format!("{output_cap_bytes} bytes")),
    ];

    rows.push(Row::own(""));
    rows.push(Row::own(format!("Arguments: {}", args.len())));
    for (index, arg) in args.iter().enumerate() {
        rows.push(Row::after(format!("{:>6} = ", index + 1), arg.clone()));
    }
    rows.push(Row::own(format!("Parameters: {}", env.len() + secrets.len())));
    for (name, value) in env {
        rows.push(Row::after("       ", format!("{name} = {value}")));
    }
    for secret in secrets {
        let need = if secret.required { "you type it below" } else { "you may type it below" };
        rows.push(Row::after("       ", format!("{} is a secret: {need}", secret.name)));
    }
    if let Some(stdin) = stdin {
        let text = std::str::from_utf8(&stdin.0)
            .map_err(|_| "The script's standard input is not text, so it cannot be shown. Nothing is signed.")?;
        let (lines, found) = numbered(text);
        rows.push(Row::own(format!("Standard input: {}", size(text, lines.len(), &found))));
        rows.extend(lines);
        rows.push(Row::own("End of the standard input."));
        warnings.extend(about_text("The standard input", &found));
    }

    rows.push(Row::own(""));
    rows.push(Row::own(format!("Runs on {}:", pcs(targets.len()))));
    for one in targets {
        rows.extend(pc_rows_with_status(&one.target, &one.site, verified_pcs, tenant_id));
    }
    rows.extend(script_rows(body, warnings));
    Ok(rows)
}

/// The script's text to its end. What is odd in it is added to `warnings`.
pub fn script_rows(body: &str, warnings: &mut Vec<String>) -> Vec<Row> {
    let (lines, found) = numbered(body);
    let mut rows = vec![
        Row::own(""),
        Row::own(format!("The script: {}", size(body, lines.len(), &found))),
        Row::own(format!("SHA-256 {}", Sha256Hex::of(body.as_bytes()))),
    ];
    rows.extend(lines);
    rows.push(Row::own("End of the script."));
    warnings.extend(about_text("The script", &found));
    rows
}

/// The length of a dividing line: it fits the smallest window.
const LEAST_RULE: usize = 58;

fn about_text(what: &str, found: &Oddities) -> Vec<String> {
    let mut warnings = Vec::new();
    if found.crlf > 0 && found.lf > 0 {
        warnings.push(format!("{what} has {}. An interpreter can read the two differently.", found.endings()));
    }
    if found.hidden > 0 {
        let shown: Vec<String> = found.hidden_lines.iter().take(10).map(ToString::to_string).collect();
        let more = if found.hidden_lines.len() > 10 { " and more" } else { "" };
        warnings.push(format!(
            "{what} has {} that cannot be seen, written here as <U+....>, in line {}{more}.",
            characters(found.hidden),
            shown.join(", ")
        ));
    }
    if found.foreign > 0 {
        warnings.push(format!(
            "{what} has {} outside plain ASCII. Some letters look like others and are not.",
            characters(found.foreign)
        ));
    }
    warnings
}

impl Reviewed {
    /// Shows a request to its last line. If whoever sits there leaves before that, there is none.
    fn by(
        screen: &mut dyn Screen,
        around: &Surroundings,
        checked: &Checked,
        request: OpenedRequest,
    ) -> Result<Self, End> {
        let mut warnings = checked.warnings.clone();
        let (tenant, now_ms) = (&checked.tenant, (around.now_ms)());
        let rows = match &request {
            OpenedRequest::Run(run) => document(run, tenant, &checked.verified_pcs, now_ms, &mut warnings)?,
            OpenedRequest::Rule(rule) => {
                rule::document(rule, tenant, &checked.before, &checked.verified_pcs, now_ms, &mut warnings)
            }
            OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
        };
        show_and_wait(screen, &rows)?;
        Ok(Self { request, warnings })
    }
}

/// Plaintext secret parameters held in memory between prompt and submission (`TM-50`, `SI-48`).
///
/// Every abort or error path wipes every collected secret value on drop.
struct ZeroizingSecrets(BTreeMap<String, String>);

impl ZeroizingSecrets {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn insert(&mut self, name: String, value: String) {
        if let Some(mut old) = self.0.insert(name, value) {
            old.zeroize();
            #[cfg(test)]
            WIPED_SECRET_VALUES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn values(&self) -> std::collections::btree_map::Values<'_, String, String> {
        self.0.values()
    }

    fn into_inner(mut self) -> BTreeMap<String, String> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingSecrets {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
            #[cfg(test)]
            WIPED_SECRET_VALUES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Per-target commitment salts wiped on drop across both success and error paths (`TM-50`, `SI-18`).
struct ZeroizingSalts(Vec<SecretSalt>);

impl Drop for ZeroizingSalts {
    fn drop(&mut self) {
        for salt in &mut self.0 {
            salt.0.0.zeroize();
        }
    }
}

/// Asks for the secrets, twice each and unseen (`SI-48`).
fn ask_secrets(screen: &mut dyn Screen, request: &SigningRequest) -> Result<ZeroizingSecrets, End> {
    let mut secrets = ZeroizingSecrets::new();
    for secret in &request.secrets {
        // A name is letters, digits and underscores: the check of the request saw to it.
        let name = one_line(&secret.name);
        screen.print("")?;
        screen.print(&format!("Secret parameter {name}: it goes to the server and to the PCs."))?;
        screen.print("Never type your signing passphrase here.")?;
        loop {
            let hint = if secret.required { "" } else { " (Enter alone: leave it out)" };
            let value = ask_hidden(screen, &format!("{name}{hint}: "))?;
            if value.is_empty() {
                if secret.required {
                    screen.print("The script needs it.")?;
                    continue;
                }
                break;
            }
            if value.len() > 4096 {
                screen.print("It is longer than the 4,096 bytes that a parameter may have.")?;
                continue;
            }
            if ask_hidden(screen, &format!("{name} once more: "))? == value {
                secrets.insert(secret.name.clone(), value.to_string());
                break;
            }
            screen.print("The two are not the same. Type it again.")?;
        }
    }
    Ok(secrets)
}

/// The summary, every warning again, and then the passphrase: the one thing that the server cannot know (`SI-50`).
/// `None` when nothing was typed.
fn summary_and_passphrase(
    screen: &mut dyn Screen,
    around: &Surroundings,
    still: &dyn Fn() -> Result<(), End>,
    tenant: &KnownTenant,
    key_file: &KeyFile,
    reviewed: &Reviewed,
    secrets: &ZeroizingSecrets,
) -> Result<Option<SigningKey>, End> {
    let now_ms = (around.now_ms)();
    let mut rows = vec![Row::own(""), line()];
    rows.extend(match &reviewed.request {
        OpenedRequest::Run(run) => {
            let left = span(run.expires_ms.saturating_sub(now_ms));
            [
                Row::after("You sign for ", format!("{} of {}.", pcs(run.targets.len()), tenant.name)),
                Row::after("Good until ", format!("{} ({left}). It runs once on each.", moment(run.expires_ms))),
            ]
        }
        OpenedRequest::Rule(rule) => rule::summary(rule, tenant, now_ms),
        OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
    });
    rows.extend(reviewed.warnings.iter().map(|warning| Row::after("!! ", warning.clone())));
    rows.push(line());
    show(screen, &rows)?;
    for left in (0..TRIES).rev() {
        still()?;
        let passphrase = ask_hidden(screen, "Type your signing passphrase to sign (Enter alone: sign nothing): ")?;
        if passphrase.is_empty() {
            return Ok(None);
        }
        still()?;
        if let Ok(key) = key_file.open(passphrase.as_bytes()) {
            if secrets.values().any(|value| *value == *passphrase) {
                return Err(
                    "A secret parameter is your signing passphrase. Nothing was sent. Choose another secret.".into()
                );
            }
            return Ok(Some(key));
        }
        if left > 0 {
            screen.print("That is not the passphrase of your key.")?;
        }
    }
    Err("That is not the passphrase of your key. Nothing was signed.".into())
}

/// Signs what was shown. The time is read once, for every PC.
fn sign_reviewed(
    around: &Surroundings,
    reviewed: &Reviewed,
    key: &SigningKey,
    code: &SigningCode,
    secrets: ZeroizingSecrets,
) -> Result<Signed, End> {
    let now_ms = (around.now_ms)();
    let signed = match &reviewed.request {
        OpenedRequest::Run(run) => {
            let mut salts = ZeroizingSalts(Vec::with_capacity(run.targets.len()));
            for _ in &run.targets {
                salts
                    .0
                    .push(SecretSalt((around.random32)().map(FixedBytes).ok_or("The system gave no random bytes.")?));
            }
            let secrets_map = secrets.into_inner();
            run.sign(key, code, now_ms, secrets_map, &salts.0).map(Signed::Run)
        }
        OpenedRequest::Rule(rule) => rule.sign(key, code, now_ms).map(Signed::Rule),
        OpenedRequest::Protection(_) => return Err("That code is not for a script or a rule.".into()),
    };
    signed.map_err(|problem| match problem {
        RequestProblem::Ended => "The request ended while it was read. Prepare it again in the console.".into(),
        _ => "The request cannot be signed. Nothing was sent.".into(),
    })
}

fn hand_in(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    tenant: &KnownTenant,
    request: &OpenedRequest,
    signed: Signed,
) -> Result<(), End> {
    // Said before they leave, and so also to somebody who then closes the window (`SI-50`, item 4).
    let end = moment(good_until(request));
    screen.print(&format!("Sending the signatures. Whatever happens now, they are good until {end}."))?;
    let (path, body) = match &signed {
        Signed::Run(run) => ("/api/v1/signing/submit", json::encode(run, SIGNED_REQUEST_BYTES).map(Zeroizing::new)),
        Signed::Rule(rule) => {
            ("/api/v1/signing/submit-rule", json::encode(rule, SIGNED_REQUEST_BYTES).map(Zeroizing::new))
        }
    };
    drop(signed);
    let body = body.map_err(|_| "The signatures are too large to send.")?;
    // Whoever leaves now is told the same as after an answer that never came: they may have arrived.
    let answer = ask_server(screen, address, ca, path, body, 1024);
    match (answer.unwrap_or(Err(Failure::NoAnswer)), request) {
        (Ok(_), OpenedRequest::Run(run)) => {
            let count = pcs(run.targets.len());
            let done = format!("Signed for {count}. Go back to the console: it starts the script.");
            after_commit(screen.print(&done), || done)
        }
        (Ok(_), OpenedRequest::Rule(rule)) => after_commit(rule::done(screen, rule, tenant), || {
            "Signed; the terminal could not show the rest. Go back to the console: it switches the rule on.".to_owned()
        }),
        (Ok(_), OpenedRequest::Protection(_)) => Err("That code is not for a script or a rule.".into()),
        (Err(failure), _) => {
            let reason = words(&failure);
            let mut display_ok = screen.print(&reason).is_ok();
            // `SI-50`, item 4. A server that could not be reached at all, or was not trusted, was sent nothing.
            let may_have_arrived = !matches!(failure, Failure::Unreachable | Failure::Tls | Failure::BadCa);
            if may_have_arrived {
                display_ok &= screen
                    .print(&format!("The server may have your signatures all the same. They are good until {end}."))
                    .is_ok();
                display_ok &= screen
                    .print(match request {
                        OpenedRequest::Run(_) => {
                            "Look in the console first. If you prepare this again and sign it, it can run twice."
                        }
                        OpenedRequest::Rule(_) => {
                            "Look in the console. If the rule is not on, sign it again: the newer signature replaces this one."
                        }
                        OpenedRequest::Protection(_) => "Look in the console.",
                    })
                    .is_ok();
            }
            if display_ok {
                Err(End::Failed)
            } else if may_have_arrived {
                Err(End::AfterCommit(format!(
                    "{reason} The server may have your signatures all the same. They are good until {end}."
                )))
            } else {
                Err(End::AfterCommit(reason))
            }
        }
    }
}

#[cfg(test)]
static WIPED_SECRET_VALUES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_50_si_48_secrets_are_zeroized_when_passphrase_prompt_aborts() {
        use super::super::screen::scripted::{Does, Scripted};
        use ownrmm_proto::api::Interpreter;
        use ownrmm_proto::encoding::{Bytes, FixedBytes, Id};
        use ownrmm_proto::intent::SecretAsked;
        use ownrmm_proto::sign::Envelope;

        let request = SigningRequest {
            request_id: Id::from_bytes([1; 16]),
            tenant_id: Id::from_bytes([2; 16]),
            server_ms: 1_000,
            expires_ms: 600_000,
            interpreter: Interpreter::Powershell,
            body: "Write-Output ok".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secrets: vec![SecretAsked { name: "API_TOKEN".to_owned(), required: true }],
            timeout_s: 30,
            output_cap_bytes: 1024,
            targets: Vec::new(),
            key_list: Envelope {
                purpose: String::new(),
                key_id: String::new(),
                payload: Bytes(Vec::new()),
                signature: FixedBytes([0; 64]),
            },
        };
        let mut screen = Scripted::new([Does::Hides("top-secret-value"), Does::Hides("top-secret-value")]);
        let before = WIPED_SECRET_VALUES.load(std::sync::atomic::Ordering::Relaxed);
        let secrets = ask_secrets(&mut screen, &request).expect("collected secrets");
        drop(secrets);
        let after = WIPED_SECRET_VALUES.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            after > before,
            "TM-50 / SI-48: collected secret parameters must be zeroized on drop when signing aborts before hand_in"
        );
    }

    #[test]
    fn si_47_the_size_of_a_text_names_its_lines_once() {
        let said = |text: &str| {
            let (rows, found) = numbered(text);
            size(text, rows.len(), &found)
        };
        assert_eq!(said("Get-Date"), "8 bytes, one line");
        assert_eq!(said("a"), "1 byte, one line");
        assert_eq!(said("a\nb"), "3 bytes, 2 lines, lines end in LF");
        assert_eq!(said("a\r\n"), "3 bytes, 2 lines, lines end in CR LF");
    }

    #[test]
    fn si_50_si_110_ask_server_enforces_overall_deadline_on_stalled_lookup() {
        use super::super::screen::scripted::Scripted;

        // Simulates a background thread stalled in blocking name resolution: wait_for_answer must stop at deadline
        // with fail-safe `Failure::NoAnswer`.
        let (_tx, rx) = channel::<Result<Vec<u8>, Failure>>();
        let mut screen = Scripted::new([]);
        let began = Instant::now();
        let result = wait_for_answer(Instant::now() + Duration::from_millis(250), &mut screen, &rx);
        assert_eq!(result, Ok(Err(Failure::NoAnswer)));
        assert!(began.elapsed() >= Duration::from_millis(200), "{:?}", began.elapsed());
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());

        // User pressing Esc/Ctrl-C before the deadline still stops promptly with `Stop::Left`.
        let mut leaving = Scripted::new([]);
        leaving.lines.push("trigger".to_owned());
        leaving.leaves_after = Some("trigger");
        let began = Instant::now();
        let left = wait_for_answer(Instant::now() + Duration::from_secs(10), &mut leaving, &rx);
        assert_eq!(left, Err(Stop::Left));
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
    }
}
