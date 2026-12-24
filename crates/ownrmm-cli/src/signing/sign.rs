//! The daily act: fetch a request, show all of it, and sign it (`SI-45` to `SI-50`).

use std::collections::BTreeMap;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use ownrmm_db::credentials::KeyFile;
use ownrmm_proto::encoding::{FixedBytes, Sha256Hex};
use ownrmm_proto::intent::{
    CodeText, KeyList, OpenSigningRequest, Refusal, RequestProblem, SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS,
    SIGNING_REQUEST_BYTES, SecretSalt, SignedRequest, SigningCode, SigningRequest,
};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::json;
use ownrmm_proto::sign::SigningKey;
use zeroize::{Zeroize, Zeroizing};

use super::here::KeyUse;
use super::home::{Home, KnownTenant, Record, repeated_names};
use super::https::{Address, Failure, post};
use super::screen::{Screen, Stop, ask, ask_hidden, go_on, show, show_and_wait};
use super::text::{Oddities, Row, numbered, one_line};
use super::time::{date, moment, span};
use super::{End, Surroundings};

/// From this difference between the two clocks on, the tool says so (`SI-49`, item 3).
const CLOCK_WARNING_MS: u64 = 5 * 60 * 1000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// How long before its end the key list is mentioned (`Q-141`).
const LIST_WARNING_MS: u64 = 30 * DAY_MS;
/// How often the tool looks at the keyboard while it waits for the server.
const LOOK: Duration = Duration::from_millis(100);
/// Wrong passphrases before the tool stops.
const TRIES: usize = 3;

/// A request that was shown to its last line. Only [`Reviewed::by`] makes one, and only one can be signed (`SI-46`,
/// item 3).
struct Reviewed {
    request: SigningRequest,
    /// The warnings, to be said once more above the passphrase.
    warnings: Vec<String>,
}

/// Everything about a request that the tool found out by itself.
struct Checked {
    tenant: KnownTenant,
    warnings: Vec<String>,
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
    let checked = check(screen, around, home, &key_file, &tenants, &server, &request)?;
    let reviewed = Reviewed::by(screen, around, &checked, request)?;
    // `SI-74`, item 4: somebody may have read for ten minutes, and the PC can have changed meanwhile.
    let still = || around.allow(home, KeyUse::Operator);
    still()?;
    let secrets = ask_secrets(screen, &reviewed.request)?;
    let Some(key) = summary_and_passphrase(screen, around, &still, &checked.tenant, &key_file, &reviewed, &secrets)?
    else {
        return Err(End::Nothing);
    };
    let signed = sign_reviewed(around, &reviewed, &key, &code, secrets)?;
    drop(key);
    // The last moment at which stopping still means that nothing was signed (`SI-50`, item 5).
    go_on(screen)?;

    // The record is written before anything is sent: once it is sent, it is signed (`SI-49`, item 5; `SI-50`, item 4).
    if let Err(problem) = home.remember(&reviewed.request, signed.signed_ms) {
        screen.print(&format!("Note: this tool could not remember what it signs. {problem}"))?;
    }
    hand_in(screen, &address, ca.as_deref(), &reviewed.request, signed)
}

/// The server to ask. With one there is nothing to choose.
fn choose_server(screen: &mut dyn Screen, tenants: &[KnownTenant]) -> Result<String, End> {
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
fn ask_server(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    path: &'static str,
    body: Zeroizing<Vec<u8>>,
    most: usize,
) -> Result<Result<Vec<u8>, Failure>, Stop> {
    let (address, ca) = (address.clone(), ca.map(str::to_owned));
    let (answered, answer) = channel();
    let asking = std::thread::Builder::new().spawn(move || {
        // Nobody waits any more when this fails.
        let _ = answered.send(post(&address, ca.as_deref(), path, &body, most));
    });
    if asking.is_err() {
        return Ok(Err(Failure::Unreachable));
    }
    loop {
        match answer.recv_timeout(LOOK) {
            Ok(answer) => return Ok(answer),
            Err(RecvTimeoutError::Timeout) => go_on(screen)?,
            Err(RecvTimeoutError::Disconnected) => return Ok(Err(Failure::NoAnswer)),
        }
    }
}

fn fetch(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    code: &SigningCode,
) -> Result<SigningRequest, End> {
    let body = serde_json::to_vec(&OpenSigningRequest { code: CodeText(code.shown()) })
        .map_err(|_| "The request cannot be written.")?;
    let answer = ask_server(screen, address, ca, "/api/v1/signing/open", body.into(), SIGNING_REQUEST_BYTES)?
        .map_err(|failure| words(&failure))?;
    json::decode(&answer, SIGNING_REQUEST_BYTES)
        .map_err(|_| "The server gave no usable answer. It may be newer than this tool.".into())
}

/// The tool's own words for a failure. What the server wrote is never shown (`SI-45`, item 5).
fn words(failure: &Failure) -> String {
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
    request: &SigningRequest,
) -> Result<Checked, End> {
    let now_ms = (around.now_ms)();
    let tenant = tenants
        .iter()
        .find(|known| {
            known.server == server && known.anchor().is_some_and(|anchor| *anchor.tenant_id() == request.tenant_id)
        })
        .ok_or("The request is for a tenant that this tool does not know. Nothing is signed.")?;
    let anchor = tenant.anchor().ok_or("The tenant's trust line cannot be read.")?;

    let mut warnings = Vec::new();
    if now_ms > request.server_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(format!(
            "This PC's clock says {} and the server's says {}. One of them is wrong. No PC would run what is signed \
             now, so nothing is signed.",
            moment(now_ms),
            moment(request.server_ms)
        )
        .into());
    }
    let apart = now_ms.abs_diff(request.server_ms);
    if apart > CLOCK_WARNING_MS {
        warnings.push(format!(
            "The clocks differ. This PC says {}, the server says {}.",
            moment(now_ms),
            moment(request.server_ms)
        ));
    }
    if apart > DAY_MS {
        let today = date(now_ms);
        screen.print(&format!(
            "This PC's clock says {}. The server's says {}.",
            moment(now_ms),
            moment(request.server_ms)
        ))?;
        if ask(screen, "If this PC is right, type today's date, like 2026-01-31: ")? != today {
            return Err("The dates do not agree. Set the clock right and start again. Nothing is signed.".into());
        }
    }

    request.check(now_ms).map_err(|problem| match problem {
        RequestProblem::RepeatedTarget => "The request names a PC, a key or a job twice. Nothing is signed.",
        RequestProblem::TargetCount => "The request names no PC, or more than 100. Nothing is signed.",
        RequestProblem::Ended => "The request has ended. Prepare it again in the console.",
        RequestProblem::TooLong => "The request would be good for more than 30 days. Nothing is signed.",
        _ => "The request is not one that a PC would run. Nothing is signed.",
    })?;

    let list = KeyList::read(&request.key_list, &anchor).map_err(|refusal| match refusal {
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

    for name in repeated_names(request) {
        warnings.push(format!("Two or more PCs here have the name {}. Compare their sites.", one_line(&name)));
    }
    warnings.extend(about_values(request));
    match home.record() {
        Ok(Some(record)) => warnings.extend(remembered(&record, request, now_ms)),
        Ok(None) => {}
        Err(problem) => warnings.push(format!("What was signed before is not known: {problem}")),
    }
    Ok(Checked { tenant: tenant.clone(), warnings })
}

/// What is odd in every one-line text that the server sent: names, sites, arguments and parameters (`SI-47`, item 2).
fn about_values(request: &SigningRequest) -> Vec<String> {
    let odd = |texts: &mut dyn Iterator<Item = &String>| texts.filter(|text| !Oddities::of(text).is_none()).count();
    let mut warnings = Vec::new();
    for (what, count) in [
        ("of the PCs' names", odd(&mut request.targets.iter().map(|one| &one.target.hostname))),
        ("of the sites' names", odd(&mut request.targets.iter().map(|one| &one.site))),
        ("of the arguments", odd(&mut request.args.iter())),
        ("of the parameters", odd(&mut request.env.values())),
    ] {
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
    }
    for (name, signed_ms) in found.other_pc {
        warnings.push(format!(
            "{} was another PC when you last signed for it on {}. It was reinstalled, or another PC uses its name.",
            one_line(&name),
            date(signed_ms)
        ));
    }
    warnings
}

const fn interpreter_words(interpreter: Interpreter) -> &'static str {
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

fn pcs(count: usize) -> String {
    if count == 1 { "1 PC".to_owned() } else { format!("{count} PCs") }
}

/// Everything of a request, in the order of `SI-46`. The warnings about the script's own text are added to `warnings`.
fn document(
    request: &SigningRequest,
    tenant: &KnownTenant,
    now_ms: u64,
    warnings: &mut Vec<String>,
) -> Result<Vec<Row>, End> {
    // Taking the value apart makes a member that is added later, and not shown here, an error.
    let SigningRequest {
        request_id: _,
        tenant_id: _,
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
    let field = |name: &str, value: String| Row::after(format!("{name:<16}"), value);
    let rule = || Row::own("-".repeat(LEAST_RULE));
    let mut rows = vec![
        rule(),
        Row::own(format!("A SCRIPT FOR {}", pcs(targets.len()).to_uppercase())),
        rule(),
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
        rows.push(Row::after("    PC   ", one.target.hostname.clone()));
        rows.push(Row::after("         site ", one.site.clone()));
        rows.push(Row::after("         id   ", one.target.device_id.as_str().to_owned()));
    }

    let (lines, found) = numbered(body);
    rows.push(Row::own(""));
    rows.push(Row::own(format!("The script: {}", size(body, lines.len(), &found))));
    rows.push(Row::own(format!("SHA-256 {}", Sha256Hex::of(body.as_bytes()))));
    rows.extend(lines);
    rows.push(Row::own("End of the script."));
    warnings.extend(about_text("The script", &found));
    Ok(rows)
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
        request: SigningRequest,
    ) -> Result<Self, End> {
        let mut warnings = checked.warnings.clone();
        let rows = document(&request, &checked.tenant, (around.now_ms)(), &mut warnings)?;
        show_and_wait(screen, &rows)?;
        Ok(Self { request, warnings })
    }
}

/// Asks for the secrets, twice each and unseen (`SI-48`).
fn ask_secrets(screen: &mut dyn Screen, request: &SigningRequest) -> Result<BTreeMap<String, String>, End> {
    let mut secrets = BTreeMap::new();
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
    secrets: &BTreeMap<String, String>,
) -> Result<Option<SigningKey>, End> {
    let request = &reviewed.request;
    let left_ms = request.expires_ms.saturating_sub((around.now_ms)());
    let mut rows = vec![
        Row::own(""),
        Row::own("-".repeat(LEAST_RULE)),
        Row::after("You sign for ", format!("{} of {}.", pcs(request.targets.len()), tenant.name)),
        Row::after("Good until ", format!("{} ({}). It runs once on each.", moment(request.expires_ms), span(left_ms))),
    ];
    rows.extend(reviewed.warnings.iter().map(|warning| Row::after("!! ", warning.clone())));
    rows.push(Row::own("-".repeat(LEAST_RULE)));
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
    secrets: BTreeMap<String, String>,
) -> Result<SignedRequest, End> {
    let request = &reviewed.request;
    let mut salts = Vec::with_capacity(request.targets.len());
    for _ in &request.targets {
        salts.push(SecretSalt((around.random32)().map(FixedBytes).ok_or("The system gave no random bytes.")?));
    }
    request.sign(key, code, (around.now_ms)(), secrets, &salts).map_err(|problem| match problem {
        RequestProblem::Ended => "The request ended while it was read. Prepare it again in the console.".into(),
        _ => "The request cannot be signed. Nothing was sent.".into(),
    })
}

fn hand_in(
    screen: &mut dyn Screen,
    address: &Address,
    ca: Option<&str>,
    request: &SigningRequest,
    mut signed: SignedRequest,
) -> Result<(), End> {
    // Said before they leave, and so also to somebody who then closes the window (`SI-50`, item 4).
    let end = moment(request.expires_ms);
    screen.print(&format!("Sending the signatures. Whatever happens now, they are good until {end}."))?;
    let body = json::encode(&signed, SIGNED_REQUEST_BYTES).map(Zeroizing::new);
    signed.secrets.values_mut().for_each(Zeroize::zeroize);
    let body = body.map_err(|_| "The signatures are too large to send.")?;
    // Whoever leaves now is told the same as after an answer that never came: they may have arrived.
    let answer = ask_server(screen, address, ca, "/api/v1/signing/submit", body, 1024);
    match answer.unwrap_or(Err(Failure::NoAnswer)) {
        Ok(_) => {
            screen.print(&format!(
                "Signed for {}. Go back to the console: it starts the script.",
                pcs(request.targets.len())
            ))?;
            Ok(())
        }
        Err(failure) => {
            screen.print(&words(&failure))?;
            // `SI-50`, item 4. A server that could not be reached at all, or was not trusted, was sent nothing.
            if !matches!(failure, Failure::Unreachable | Failure::Tls | Failure::BadCa) {
                screen.print(&format!(
                    "The server may have your signatures all the same. They are good until {}.",
                    moment(request.expires_ms)
                ))?;
                screen.print("Look in the console first. If you prepare this again and sign it, it can run twice.")?;
            }
            Err(End::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
