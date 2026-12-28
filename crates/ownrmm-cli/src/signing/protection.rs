//! Signing protection-floor exceptions lists, per-PC exceptions, and signed agent removals
//! (`docs/spec/signed-intent.md`, `SI-118` to `SI-120`; `docs/spec/protection-floor.md`, `PF-13`, `PF-14`, `PF-17`,
//! `PF-23`, `Q-155`).
//!
//! The server is treated as hostile. Every previous exceptions list is verified cryptographically against the tenant's
//! root-signed key list before any diff is computed, every single item of the new list is shown before the passphrase,
//! and every per-PC target is verified via `verified-pcs.json` (`SI-111` to `SI-114`).

use std::path::Path;

use ownrmm_db::credentials::KeyFile;
use ownrmm_proto::api::{PolicyStatementRequest, ProtectionExceptionsRequest, UninstallDeviceRequest};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::protection::{EXCEPTIONS_LIFE_MS, Exception, PcAct, PcStatement, TenantExceptions, in_order};
use ownrmm_proto::intent::{
    CodeText, KeyList, OpenedRequest, ProtectionSigningAct, ProtectionSigningRequest, Refusal, RequestProblem,
    SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS, SIGNING_REQUEST_BYTES, STATEMENT_LIFE_MS, SignedProtectionRequest,
    SigningCode, Target,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::sign::Envelope;
use zeroize::Zeroizing;

use super::change::{right_time, still_that_time};
use super::here::KeyUse;
use super::home::{Home, KnownTenant, ProtectionKind, create, read};
use super::https::{Address, Failure};
use super::screen::{Screen, ask, go_on, show, show_and_wait};
use super::sign::{
    CLOCK_WARNING_MS, LIST_WARNING_MS, ask_server, choose_server, fetch, field, line, odd_values, warn_of_other_pcs,
    words,
};
use super::text::{Row, one_line};
use super::time::{date, moment, span};
use super::trust_pc::{VerifiedPcs, pc_rows_with_status, verify_targets};
use super::{End, Surroundings, after_commit, open_key};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Default expiry in days proposed for a tenant exceptions list (`Q-155`).
const DEFAULT_EXCEPTIONS_DAYS: u32 = 365;
/// Allowed expiry range in days for a tenant exceptions list (`PF-13`, `Q-155`).
const MAX_EXCEPTIONS_DAYS: u32 = 400;

/// How the signing request arrived: by console code (submits back to the server) or from a local file (offline).
enum Source {
    Code { address: Address, ca: Option<String>, code: SigningCode, server: String },
    File { confirmed_ms: u64 },
}

/// Verified tenant + key list + clock + warnings common to `SI-118`, `SI-119`, and `SI-120`.
struct BaseCheck {
    tenant: KnownTenant,
    list: KeyList,
    now_ms: u64,
    warnings: Vec<String>,
    record: Option<super::home::Record>,
}

/// Collects every string value inside a JSON [`Value`] recursively so `SI-47` oddities cover nested `update_plan`
/// fields such as `notice_message`.
fn collect_value_strings<'a>(value: &'a Value, out: &mut Vec<&'a String>) {
    match value {
        Value::Str(text) => out.push(text),
        Value::Array(items) => {
            for item in items {
                collect_value_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k);
                collect_value_strings(v, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Int(_) => {}
    }
}

fn exception_oddity_warnings(exceptions: &[Exception]) -> Vec<String> {
    let mut keys: Vec<&String> = Vec::new();
    let mut vals: Vec<&String> = Vec::new();
    for item in exceptions {
        keys.push(&item.family);
        keys.push(&item.setting);
        collect_value_strings(&item.value, &mut vals);
    }
    odd_values(&[("of the setting names", keys), ("of the exception values", vals)])
}

/// Formats an [`Exception`] into human-readable rows, displaying all 9 fields for `update_plan` (`SI-118`, `SI-119`).
fn format_exception_rows(prefix: &str, item: &Exception) -> Vec<Row> {
    let until = match item.until_ms {
        Some(ms) => format!("until {}", moment(ms)),
        None => "permanent".to_owned(),
    };
    let head = format!("{}.{}  ({until})", item.family, item.setting);
    match &item.value {
        Value::Object(map) => {
            let mut rows = vec![Row::after(prefix, head)];
            let indent = format!("{}    ", " ".repeat(prefix.len()));
            for (k, v) in map {
                let rendered = format_scalar_value(v);
                rows.push(Row::after(indent.clone(), format!("{k} = {rendered}")));
            }
            rows
        }
        other => {
            let rendered = format_scalar_value(other);
            vec![Row::after(prefix, format!("{head} = {rendered}"))]
        }
    }
}

fn format_scalar_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Str(s) => s.clone(),
        Value::Array(items) => {
            let joined: Vec<String> = items.iter().map(format_scalar_value).collect();
            format!("[{}]", joined.join(", "))
        }
        Value::Object(map) => {
            let pairs: Vec<String> = map.iter().map(|(k, v)| format!("{k}={}", format_scalar_value(v))).collect();
            format!("{{{}}}", pairs.join(", "))
        }
    }
}

fn open_request(
    screen: &mut dyn Screen,
    around: &Surroundings,
    tenants: &[KnownTenant],
    file: Option<&Path>,
    expected: &'static str,
) -> Result<(ProtectionSigningRequest, Source), End> {
    match file {
        None => {
            let server = choose_server(screen, tenants)?;
            let ca = tenants.iter().find(|t| t.server == server).and_then(|t| t.ca.clone());
            let address =
                Address::parse(&server).ok_or("The server's address cannot be read. Enter the tenant again.")?;
            screen.print(&format!("Server: {address}"))?;
            let code = loop {
                match SigningCode::parse(&ask(screen, "Type the code that the console shows: ")?) {
                    Ok(code) => break code,
                    Err(_) => screen.print("That is no code. It has 8 letters and digits, like K7QF-2MXD.")?,
                }
            };
            let opened = fetch(screen, &address, ca.as_deref(), &code)?;
            let OpenedRequest::Protection(request) = opened else {
                return Err(format!("That code is not for {expected}. Use: ownrmm-cli sign").into());
            };
            Ok((*request, Source::Code { address, ca, code, server }))
        }
        Some(path) => {
            let wrong = "Set this PC's clock right first. No PC takes what is signed with a wrong clock.";
            let confirmed_ms = right_time(screen, around, wrong)?;
            let text = read(path)?.ok_or_else(|| format!("{} is not there.", path.display()))?;
            if text.len() > SIGNING_REQUEST_BYTES {
                return Err("That file is too large to be a signing request. Nothing is signed.".into());
            }
            let request: ProtectionSigningRequest = json::decode(text.trim_ascii().as_bytes(), SIGNING_REQUEST_BYTES)
                .map_err(|_| {
                format!("{} is not a protection signing request. Nothing is signed.", path.display())
            })?;
            Ok((request, Source::File { confirmed_ms }))
        }
    }
}

fn check_base(
    screen: &mut dyn Screen,
    around: &Surroundings,
    home: &Home,
    key_file: &KeyFile,
    tenants: &[KnownTenant],
    request: &ProtectionSigningRequest,
    source: &Source,
) -> Result<BaseCheck, End> {
    let now_ms = match source {
        Source::Code { .. } => (around.now_ms)(),
        Source::File { confirmed_ms } => *confirmed_ms,
    };
    let tenant = match source {
        Source::Code { server, .. } => tenants
            .iter()
            .find(|known| {
                known.server == *server && known.anchor().is_some_and(|a| *a.tenant_id() == request.tenant_id)
            })
            .ok_or("The request is for a tenant that this tool does not know. Nothing is signed.")?,
        Source::File { .. } => tenants
            .iter()
            .find(|known| known.anchor().is_some_and(|a| *a.tenant_id() == request.tenant_id))
            .ok_or("The request is for a tenant that this tool does not know. Nothing is signed.")?,
    };
    let anchor = tenant.anchor().ok_or("The tenant's trust line cannot be read.")?;

    let mut warnings = Vec::new();
    match source {
        Source::Code { .. } => {
            if now_ms > request.server_ms.saturating_add(SIGNER_CLOCK_MS) {
                return Err(format!(
                    "This PC's clock says {} and the server's says {}. One of them is wrong. No PC would take what \
                     is signed now, so nothing is signed.",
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
                    return Err(
                        "The dates do not agree. Set the clock right and start again. Nothing is signed.".into()
                    );
                }
            }
        }
        Source::File { .. } => {
            if now_ms.saturating_add(CLOCK_WARNING_MS) < request.server_ms {
                warnings.push(format!(
                    "The file says the server clock was {}, which is ahead of this PC ({}).",
                    moment(request.server_ms),
                    moment(now_ms)
                ));
            }
        }
    }

    request.check(now_ms).map_err(|problem| match problem {
        RequestProblem::Ended => "The request has ended. Prepare it again in the console.",
        RequestProblem::TooLong => "The request would be good for longer than 30 days. Nothing is signed.",
        _ => "The request is not valid. Nothing is signed.",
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

    let record = match home.record() {
        Ok(Some(rec)) => Some(rec),
        Ok(None) => {
            warnings.push("There is no record of what this tool signed before; it may be missing.".to_owned());
            None
        }
        Err(problem) => {
            warnings.push(format!("What was signed before is not known: {problem}"));
            None
        }
    };

    Ok(BaseCheck { tenant: tenant.clone(), list, now_ms, warnings, record })
}

struct Submission<'a> {
    request_id: &'a Id,
    envelope: Envelope,
    saved_path: &'a Path,
    expires_ms: u64,
    success_line: String,
    upload_place: &'a str,
}

fn submit_protection(screen: &mut dyn Screen, source: &Source, sub: Submission<'_>) -> Result<(), End> {
    let Submission { request_id, envelope, saved_path, expires_ms, success_line, upload_place } = sub;
    let Source::Code { address, ca, code, .. } = source else {
        let done = format!("{success_line} Saved to: {}", saved_path.display());
        return after_commit(
            screen.print(&done).and_then(|()| screen.print(&format!("Upload it in the console ({upload_place})."))),
            || done,
        );
    };

    let end = moment(expires_ms);
    let _ = screen.print(&format!("Sending the signature. Whatever happens now, it is good until {end}."));
    let payload = SignedProtectionRequest { code: CodeText(code.shown()), request_id: request_id.clone(), envelope };
    let body = match json::encode(&payload, SIGNED_REQUEST_BYTES) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            return Err(End::AfterCommit(format!(
                "Signed and saved to {}, but the payload was too large to send. Upload it in the console ({upload_place}).",
                saved_path.display()
            )));
        }
    };
    let answer = ask_server(screen, address, ca.as_deref(), "/api/v1/signing/submit-protection", body, 1024);
    match answer.unwrap_or(Err(Failure::NoAnswer)) {
        Ok(_) => {
            let done = format!("{success_line} Saved a copy to: {}", saved_path.display());
            after_commit(screen.print(&done), || done)
        }
        Err(failure) => {
            let reason = words(&failure);
            let mut display_ok = screen.print(&reason).is_ok();
            let may_have_arrived = !matches!(failure, Failure::Unreachable | Failure::Tls | Failure::BadCa);
            if may_have_arrived {
                display_ok &= screen
                    .print(&format!("The server may have your signature all the same. It is good until {end}."))
                    .is_ok();
            }
            display_ok &= screen
                .print(&format!(
                    "Saved to: {}. You can upload it in the console ({upload_place}).",
                    saved_path.display()
                ))
                .is_ok();
            if display_ok {
                Err(End::Failed)
            } else {
                Err(End::AfterCommit(format!(
                    "{reason} Saved to: {}. Upload it in the console ({upload_place}).",
                    saved_path.display()
                )))
            }
        }
    }
}

// ------------------------------------------------------------------- SI-118: signing exceptions

enum PriorList {
    None,
    Verified(TenantExceptions),
    RemovedSigner { key_id: String, signed_ms: u64, expires_ms: u64 },
}

/// `ownrmm-cli signing exceptions [<file>]` (`SI-118`, `PF-13`, `PF-17`, `Q-155`).
pub fn exceptions(screen: &mut dyn Screen, around: &Surroundings, home: &Home, file: Option<&Path>) -> Result<(), End> {
    let key_file = home.operator_key()?;
    let tenants = home.tenants()?;
    let (request, source) = open_request(screen, around, &tenants, file, "a tenant exceptions list")?;
    let ProtectionSigningAct::TenantExceptions { ref current_exceptions, ref desired_exceptions } =
        request.protection_act
    else {
        return Err("That request is not for a tenant exceptions list. Nothing is signed.".into());
    };
    let mut base = check_base(screen, around, home, &key_file, &tenants, &request, &source)?;
    let desired = in_order(desired_exceptions.clone());

    let mut min_signed_ms: Option<u64> = None;
    let prior = match current_exceptions {
        None => PriorList::None,
        Some(env) => match base.list.protection_exceptions(env) {
            Ok(parsed) => {
                if parsed.signed_ms >= base.now_ms.saturating_add(SIGNER_CLOCK_MS) {
                    return Err(
                        "The current exceptions list is dated in the future. Set the clock right. Nothing is signed."
                            .into(),
                    );
                }
                if parsed.expires_ms <= base.now_ms {
                    base.warnings
                        .push(format!("The current exceptions list expired on {}.", moment(parsed.expires_ms)));
                }
                min_signed_ms = Some(parsed.signed_ms);
                PriorList::Verified(parsed)
            }
            Err(Refusal::UnknownSigner) => {
                let decoded = TenantExceptions::decode_unverified_envelope(env)
                    .map_err(|_| "The current exceptions list cannot be read. Nothing is signed.")?;
                if decoded.tenant_id != request.tenant_id {
                    return Err("The current exceptions list is for another tenant. Nothing is signed.".into());
                }
                if decoded.signed_ms >= base.now_ms.saturating_add(SIGNER_CLOCK_MS) {
                    return Err(
                        "The current exceptions list is dated in the future. Set the clock right. Nothing is signed."
                            .into(),
                    );
                }
                base.warnings.push(format!(
                    "The previous exceptions list was signed by key {}, which is no longer on this tenant's key list, \
                     so its items cannot be verified. Review every item below carefully.",
                    one_line(&env.key_id)
                ));
                min_signed_ms = Some(decoded.signed_ms);
                PriorList::RemovedSigner {
                    key_id: env.key_id.clone(),
                    signed_ms: decoded.signed_ms,
                    expires_ms: decoded.expires_ms,
                }
            }
            Err(_) => {
                return Err(
                    "The server's current exceptions list does not verify for this tenant. Nothing is signed.".into()
                );
            }
        },
    };

    if let Some(local) = base.record.as_ref().and_then(|r| r.last_tenant_exceptions(&request.tenant_id)) {
        match min_signed_ms {
            None => {
                base.warnings.push(format!(
                    "The server sent no previous exceptions list, but this tool signed one on {} ({} items). \
                     The server may be hiding active exceptions.",
                    moment(local.signed_ms),
                    local.count
                ));
            }
            Some(server_ms) if server_ms < local.signed_ms => {
                base.warnings.push(format!(
                    "The server's current exceptions list ({}) is OLDER than the one this tool signed on {}. \
                     A compromised server may be rolling back the diff.",
                    moment(server_ms),
                    moment(local.signed_ms)
                ));
            }
            Some(_) => {}
        }
        min_signed_ms = Some(min_signed_ms.map_or(local.signed_ms, |s| s.max(local.signed_ms)));
    }

    if let Some(min_ms) = min_signed_ms {
        if min_ms >= base.now_ms.saturating_add(SIGNER_CLOCK_MS) {
            return Err("A previous exceptions list is dated ahead of this PC's clock. Nothing is signed.".into());
        }
        if min_ms >= base.now_ms {
            base.warnings.push(format!(
                "The previous exceptions list is dated {}, at or slightly ahead of this PC's clock ({}).",
                moment(min_ms),
                moment(base.now_ms)
            ));
        }
    }

    base.warnings.extend(exception_oddity_warnings(&desired));
    if let PriorList::Verified(ref cur) = prior {
        base.warnings.extend(exception_oddity_warnings(&cur.exceptions));
    }

    // Build full document showing ADDED / UNCHANGED / REMOVED (`PF-13`, `PF-17`, `SI-46`).
    let mut rows = vec![
        line(),
        Row::own("TENANT PROTECTION EXCEPTIONS LIST"),
        line(),
        field("Tenant", base.tenant.name.clone()),
        Row::own("! Every exception on this list applies to EVERY PC OF THIS TENANT."),
    ];
    match &prior {
        PriorList::None => rows.push(field("Previous list", "none".to_owned())),
        PriorList::Verified(cur) => {
            rows.push(field(
                "Previous list",
                format!(
                    "signed {}, ends {}, {} item(s)",
                    moment(cur.signed_ms),
                    moment(cur.expires_ms),
                    cur.exceptions.len()
                ),
            ));
        }
        PriorList::RemovedSigner { key_id, signed_ms, expires_ms } => {
            rows.push(field(
                "Previous list",
                format!(
                    "UNVERIFIED (removed key {}), signed {}, ends {}",
                    one_line(key_id),
                    moment(*signed_ms),
                    moment(*expires_ms)
                ),
            ));
        }
    }
    rows.push(field("New list items", desired.len().to_string()));
    rows.push(Row::own(""));

    match &prior {
        PriorList::Verified(cur) => {
            let added: Vec<&Exception> = desired.iter().filter(|e| !cur.exceptions.contains(e)).collect();
            let unchanged: Vec<&Exception> = desired.iter().filter(|e| cur.exceptions.contains(e)).collect();
            let removed: Vec<&Exception> = cur.exceptions.iter().filter(|e| !desired.contains(e)).collect();

            rows.push(Row::own(format!("ADDED ({}):", added.len())));
            if added.is_empty() {
                rows.push(Row::own("  (none)"));
            } else {
                for item in added {
                    rows.extend(format_exception_rows("  + ", item));
                }
            }
            rows.push(Row::own(""));
            rows.push(Row::own(format!("UNCHANGED ({}):", unchanged.len())));
            if unchanged.is_empty() {
                rows.push(Row::own("  (none)"));
            } else {
                for item in unchanged {
                    rows.extend(format_exception_rows("  = ", item));
                }
            }
            rows.push(Row::own(""));
            rows.push(Row::own(format!("REMOVED ({}):", removed.len())));
            if removed.is_empty() {
                rows.push(Row::own("  (none)"));
            } else {
                for item in removed {
                    rows.extend(format_exception_rows("  - ", item));
                }
            }
        }
        PriorList::None | PriorList::RemovedSigner { .. } => {
            if desired.is_empty() {
                rows.push(Row::own("NEW LIST IS EMPTY (0 items): removes all tenant-wide exceptions."));
            } else {
                rows.push(Row::own(format!("FULL NEW LIST ({} items):", desired.len())));
                for item in &desired {
                    rows.extend(format_exception_rows("  + ", item));
                }
            }
        }
    }

    show_and_wait(screen, &rows)?;

    // Prompt for expiry in days proposing 365 (`Q-155`, capped at 400).
    let days = loop {
        let answer = ask(
            screen,
            &format!("Good for how many days (1 to {MAX_EXCEPTIONS_DAYS}, Enter for {DEFAULT_EXCEPTIONS_DAYS}): "),
        )?;
        if answer.is_empty() {
            break DEFAULT_EXCEPTIONS_DAYS;
        }
        match answer.parse::<u32>() {
            Ok(d) if (1..=MAX_EXCEPTIONS_DAYS).contains(&d) => break d,
            _ => screen.print(&format!("Enter a whole number from 1 to {MAX_EXCEPTIONS_DAYS}."))?,
        }
    };

    let still = || around.allow(home, KeyUse::Operator);
    still()?;

    let preview_now = (around.now_ms)();
    let preview_signed_ms = preview_now.max(min_signed_ms.map_or(0, |m| m.saturating_add(1)));
    let preview_expires_ms = preview_signed_ms.saturating_add((u64::from(days) * DAY_MS).min(EXCEPTIONS_LIFE_MS));

    let mut summary_rows = vec![
        Row::own(""),
        line(),
        Row::after("You sign ", format!("{} exception(s) for EVERY PC of {}.", desired.len(), base.tenant.name)),
        Row::after("Good until ", format!("{} ({days} days).", moment(preview_expires_ms))),
    ];
    summary_rows.extend(base.warnings.iter().map(|w| Row::after("!! ", w.clone())));
    summary_rows.push(line());
    show(screen, &summary_rows)?;

    let question = "Type your signing passphrase to sign (Enter alone: sign nothing): ";
    let Some(key) = open_key(screen, &key_file, question, &still)? else {
        return Err(End::Nothing);
    };

    let sign_now_ms = (around.now_ms)();
    if let Source::File { confirmed_ms } = source {
        still_that_time(confirmed_ms, sign_now_ms)?;
    }
    let signed_ms = sign_now_ms.max(min_signed_ms.map_or(0, |m| m.saturating_add(1)));
    if signed_ms > sign_now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err("The previous list is ahead of this PC's clock. Nothing was signed.".into());
    }
    if let Source::Code { .. } = source
        && signed_ms > request.server_ms.saturating_add(SIGNER_CLOCK_MS)
    {
        return Err("This PC's clock is too far ahead of the server's clock. Nothing was signed.".into());
    }
    let life_ms = (u64::from(days) * DAY_MS).min(EXCEPTIONS_LIFE_MS);
    let expires_ms = signed_ms.saturating_add(life_ms);
    let list_doc =
        TenantExceptions { tenant_id: request.tenant_id.clone(), signed_ms, expires_ms, exceptions: desired.clone() };
    let envelope = list_doc.sign(&key).map_err(|_| "The exceptions list cannot be signed. Nothing was sent.")?;
    drop(key);

    go_on(screen)?;

    let count = u32::try_from(desired.len()).unwrap_or(u32::MAX);
    if let Err(problem) = home.remember_tenant_exceptions(&request.tenant_id, signed_ms, expires_ms, count) {
        let _ = screen.print(&format!("Note: this tool could not remember what it signed. {problem}"));
    }
    home.make()?;
    let path = home.protection_exceptions_path(signed_ms);
    let file_json = serde_json::to_string_pretty(&ProtectionExceptionsRequest { exceptions_list: envelope.clone() })
        .map_err(|_| "The signed exceptions list cannot be formatted.")?;
    create(&path, &file_json)?;

    submit_protection(
        screen,
        &source,
        Submission {
            request_id: &request.request_id,
            envelope,
            saved_path: &path,
            expires_ms,
            success_line: format!("Signed tenant exceptions list ({count} item(s)) for {}.", base.tenant.name),
            upload_place: "Settings, Protection floor",
        },
    )
}

// ------------------------------------------------------------------- SI-119: signing pc-exception

/// `ownrmm-cli signing pc-exception [<file>]` (`SI-119`, `PF-14`, `SI-111` to `SI-116`).
pub fn pc_exception(
    screen: &mut dyn Screen,
    around: &Surroundings,
    home: &Home,
    file: Option<&Path>,
) -> Result<(), End> {
    let key_file = home.operator_key()?;
    let tenants = home.tenants()?;
    let (request, source) = open_request(screen, around, &tenants, file, "a per-PC protection exception")?;
    let ProtectionSigningAct::PcException {
        ref target,
        ref site,
        ref statement_id,
        policy_sha256,
        ref exceptions,
        expires_ms,
    } = request.protection_act
    else {
        return Err("That request is not for a per-PC protection exception. Nothing is signed.".into());
    };
    let mut base = check_base(screen, around, home, &key_file, &tenants, &request, &source)?;
    let mut verified_pcs = home.verified_pcs()?;
    let ordered = in_order(exceptions.clone());

    add_target_warnings(&mut base, &verified_pcs, &request.tenant_id, target, site);
    base.warnings.extend(exception_oddity_warnings(&ordered));

    let mut rows = vec![
        line(),
        Row::own("PER-PC PROTECTION EXCEPTIONS (SINGLE-USE)"),
        line(),
        field("Tenant", base.tenant.name.clone()),
        field("Statement ID", statement_id.as_str().to_owned()),
        field("Policy SHA-256", policy_sha256.to_string()),
        field("Good until", format!("{} ({})", moment(expires_ms), span(expires_ms.saturating_sub(base.now_ms)))),
        Row::own(""),
        Row::own("Target PC:"),
    ];
    rows.extend(pc_rows_with_status(target, site, &verified_pcs, &request.tenant_id));
    rows.push(Row::own(""));
    rows.push(Row::own(format!("Exceptions ({}):", ordered.len())));
    for item in &ordered {
        rows.extend(format_exception_rows("  + ", item));
    }

    show_and_wait(screen, &rows)?;

    let still = || around.allow(home, KeyUse::Operator);
    still()?;
    verify_targets(
        screen,
        around,
        &mut verified_pcs,
        home.folder(),
        &home.verified_pcs_path(),
        None,
        &request.tenant_id,
        &[(target, site.as_str())],
    )?;

    let mut summary_rows = vec![
        Row::own(""),
        line(),
        Row::after(
            "You sign ",
            format!("{} exception(s) for {} of {}.", ordered.len(), one_line(&target.hostname), base.tenant.name),
        ),
        Row::after("Good until ", format!("{} (single-use for one policy change).", moment(expires_ms))),
    ];
    summary_rows.extend(base.warnings.iter().map(|w| Row::after("!! ", w.clone())));
    summary_rows.push(line());
    show(screen, &summary_rows)?;

    let question = "Type your signing passphrase to sign (Enter alone: sign nothing): ";
    let Some(key) = open_key(screen, &key_file, question, &still)? else {
        return Err(End::Nothing);
    };

    let sign_now_ms = (around.now_ms)();
    if let Source::File { confirmed_ms } = source {
        still_that_time(confirmed_ms, sign_now_ms)?;
    }
    if expires_ms <= sign_now_ms {
        return Err("The request ended while it was read. Prepare it again in the console.".into());
    }
    if expires_ms.saturating_sub(sign_now_ms) > STATEMENT_LIFE_MS {
        return Err("The request would be good for longer than 30 days. Nothing was signed.".into());
    }
    let stmt = PcStatement {
        tenant_id: request.tenant_id.clone(),
        target: target.clone(),
        statement_id: statement_id.clone(),
        signed_ms: sign_now_ms,
        expires_ms,
        act: PcAct::Exceptions(ordered),
    };
    let envelope = stmt.sign(&key).map_err(|_| "The statement cannot be signed. Nothing was sent.")?;
    drop(key);

    go_on(screen)?;

    if let Err(problem) = home.remember_protection(
        &request.tenant_id,
        ProtectionKind::Policy,
        statement_id,
        target,
        sign_now_ms,
        expires_ms,
    ) {
        let _ = screen.print(&format!("Note: this tool could not remember what it signed. {problem}"));
    }
    home.make()?;
    let path = home.pc_exception_path(statement_id, sign_now_ms);
    let file_json =
        serde_json::to_string_pretty(&PolicyStatementRequest { policy_sha256, statement: envelope.clone() })
            .map_err(|_| "The signed statement cannot be formatted.")?;
    create(&path, &file_json)?;

    submit_protection(
        screen,
        &source,
        Submission {
            request_id: &request.request_id,
            envelope,
            saved_path: &path,
            expires_ms,
            success_line: format!("Signed per-PC exceptions for {}.", one_line(&target.hostname)),
            upload_place: "Devices, Policy",
        },
    )
}

// ------------------------------------------------------------------- SI-120: signing remove-agent

/// `ownrmm-cli signing remove-agent [<file>]` (`SI-120`, `PF-23`, `SI-111` to `SI-116`).
pub fn remove_agent(
    screen: &mut dyn Screen,
    around: &Surroundings,
    home: &Home,
    file: Option<&Path>,
) -> Result<(), End> {
    let key_file = home.operator_key()?;
    let tenants = home.tenants()?;
    let (request, source) = open_request(screen, around, &tenants, file, "a signed agent removal")?;
    let ProtectionSigningAct::RemoveAgent { ref target, ref site, ref uninstall_request_id, expires_ms } =
        request.protection_act
    else {
        return Err("That request is not for a signed agent removal. Nothing is signed.".into());
    };
    let mut base = check_base(screen, around, home, &key_file, &tenants, &request, &source)?;
    let mut verified_pcs = home.verified_pcs()?;

    add_target_warnings(&mut base, &verified_pcs, &request.tenant_id, target, site);

    let mut rows = vec![
        line(),
        Row::own("SIGNED AGENT REMOVAL"),
        line(),
        Row::own(
            "! This removes the OwnRMM agent from this PC. The PC stays in signed-script mode until removal finishes.",
        ),
        Row::own(""),
        field("Tenant", base.tenant.name.clone()),
        field("Request ID", uninstall_request_id.as_str().to_owned()),
        field("Good until", format!("{} ({})", moment(expires_ms), span(expires_ms.saturating_sub(base.now_ms)))),
        Row::own(""),
        Row::own("Target PC:"),
    ];
    rows.extend(pc_rows_with_status(target, site, &verified_pcs, &request.tenant_id));

    show_and_wait(screen, &rows)?;

    let still = || around.allow(home, KeyUse::Operator);
    still()?;
    verify_targets(
        screen,
        around,
        &mut verified_pcs,
        home.folder(),
        &home.verified_pcs_path(),
        None,
        &request.tenant_id,
        &[(target, site.as_str())],
    )?;

    let mut summary_rows = vec![
        Row::own(""),
        line(),
        Row::after("You sign ", format!("agent removal for {} of {}.", one_line(&target.hostname), base.tenant.name)),
        Row::after("Good until ", format!("{} (single-use for request {}).", moment(expires_ms), uninstall_request_id)),
    ];
    summary_rows.extend(base.warnings.iter().map(|w| Row::after("!! ", w.clone())));
    summary_rows.push(line());
    show(screen, &summary_rows)?;

    let question = "Type your signing passphrase to sign (Enter alone: sign nothing): ";
    let Some(key) = open_key(screen, &key_file, question, &still)? else {
        return Err(End::Nothing);
    };

    let sign_now_ms = (around.now_ms)();
    if let Source::File { confirmed_ms } = source {
        still_that_time(confirmed_ms, sign_now_ms)?;
    }
    if expires_ms <= sign_now_ms {
        return Err("The request ended while it was read. Prepare it again in the console.".into());
    }
    if expires_ms.saturating_sub(sign_now_ms) > STATEMENT_LIFE_MS {
        return Err("The request would be good for longer than 30 days. Nothing was signed.".into());
    }
    let stmt = PcStatement {
        tenant_id: request.tenant_id.clone(),
        target: target.clone(),
        statement_id: uninstall_request_id.clone(),
        signed_ms: sign_now_ms,
        expires_ms,
        act: PcAct::RemoveAgent,
    };
    let envelope = stmt.sign(&key).map_err(|_| "The statement cannot be signed. Nothing was sent.")?;
    drop(key);

    go_on(screen)?;

    if let Err(problem) = home.remember_protection(
        &request.tenant_id,
        ProtectionKind::RemoveAgent,
        uninstall_request_id,
        target,
        sign_now_ms,
        expires_ms,
    ) {
        let _ = screen.print(&format!("Note: this tool could not remember what it signed. {problem}"));
    }
    home.make()?;
    let path = home.remove_agent_path(uninstall_request_id, sign_now_ms);
    let file_json = serde_json::to_string_pretty(&UninstallDeviceRequest { statement: Some(envelope.clone()) })
        .map_err(|_| "The signed removal statement cannot be formatted.")?;
    create(&path, &file_json)?;

    submit_protection(
        screen,
        &source,
        Submission {
            request_id: &request.request_id,
            envelope,
            saved_path: &path,
            expires_ms,
            success_line: format!("Signed agent removal for {}.", one_line(&target.hostname)),
            upload_place: "Devices, Uninstall",
        },
    )
}

fn add_target_warnings(base: &mut BaseCheck, verified_pcs: &VerifiedPcs, tenant_id: &Id, target: &Target, site: &str) {
    let site_owned = site.to_owned();
    base.warnings
        .extend(odd_values(&[("of the PC's name", vec![&target.hostname]), ("of the site's name", vec![&site_owned])]));
    if verified_pcs.has_shared_hostname(tenant_id, &target.hostname) {
        base.warnings.push(format!(
            "The name {} is shared by more than one verified PC in this tenant. Do not compare sites: the site is \
             the server's word. Confirm the intended PC by your local notes and verification code.",
            one_line(&target.hostname)
        ));
    }
    if let Some(rec) = &base.record {
        base.warnings.extend(warn_of_other_pcs(rec.other_pc_of(tenant_id, target)));
    }
}
