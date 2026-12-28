//! Taking back what was signed (`SI-100` to `SI-106`, `SI-110`): the withdrawal is written to a file, and then sent to the
//! server with a code from the console, or uploaded there by hand.
//!
//! What is taken back comes from the tool's own record, or from the statements themselves, each of which has to carry the
//! signature of somebody on the tenant's list. What the server says beside them is shown as its word and decides nothing.

use std::collections::BTreeMap;
use std::path::Path;

use ownrmm_proto::api::{RuleWithdrawalOutcome, WithdrawnSignatures};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    CodeText, KeyList, PcAct, PcStatement, RULE_LIFE_MS, Refusal, SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS,
    SendWithdrawals, SignedStatement, SignedWithdrawal, SigningCode, StatementsFile, TakenBack, Withdrawal,
    WithdrawalsFile, Withdrawn, WithdrawnRule,
};
use ownrmm_proto::json;
use ownrmm_proto::sign::SigningKey;

use super::change::{right_time, still_that_time};
use super::here::KeyUse;
use super::home::{
    Good, GoodPc, Home, KnownTenant, ProtectionKind, What, create, read, same_name, trigger_kind, widen,
};
use super::https::{Address, Failure};
use super::screen::{Screen, Stop, ask, show, show_and_wait};
use super::sign::{ask_server, field, line, pcs, words};
use super::text::Row;
use super::time::moment;
use super::{End, Surroundings, open_key};

/// How many names stand in one line of the list.
const NAMES_SHOWN: usize = 5;
/// Where the console has what this command needs and makes.
const PLACE: &str = "Scripts, Signing keys, Take back a signature";

/// How many codes the tool takes before it leaves the rest to the upload (`SI-110`, item 4).
const CODES: usize = 3;
/// The largest answer to a file of withdrawals.
const ANSWER_BYTES: usize = 16 * 1024;

/// `ownrmm-cli signing take-back [<file>]`.
pub fn take_back(screen: &mut dyn Screen, around: &Surroundings, home: &Home, file: Option<&Path>) -> Result<(), End> {
    let key_file = home.operator_key()?;
    let tenants = home.tenants()?;
    let wrong = "Set this PC's clock right first. A clock that is ahead hides what is still good, and no PC takes what it signs.";
    let confirmed_ms = right_time(screen, around, wrong)?;
    let goods = match file {
        Some(path) => from_file(screen, &tenants, path, confirmed_ms)?,
        None => from_record(home, confirmed_ms)?,
    };
    let good = choose(screen, &tenants, goods)?;
    let tenant = tenant_name(&tenants, &good.tenant_id);

    show_and_wait(screen, &document(&good, &tenant, &key_file.public_key().key_id()))?;
    show(screen, &summary(&good, &tenant))?;
    let still = || around.allow(home, KeyUse::Operator);
    let question = "Type your signing passphrase to take this back (Enter alone: stop): ";
    let Some(key) = open_key(screen, &key_file, question, &still)? else { return Err(End::Nothing) };

    let now_ms = (around.now_ms)();
    still_that_time(confirmed_ms, now_ms)?;
    // The record may know of a later signature of this rule than the file does (`SI-100`, item 2).
    let known_ms = match &good.what {
        What::Rule { rule_id, .. } => {
            home.record().ok().flatten().and_then(|record| record.rule_signed_ms(&good.tenant_id, rule_id))
        }
        What::Run(_) | What::Protection { .. } => None,
    };
    let text = signed(&good, &key, known_ms, now_ms)?;
    drop(key);
    home.make()?;
    let path = home.taken_back_path(now_ms);
    create(&path, &text)?;
    if let Err(problem) = home.note_taken_back(&good.tenant_id, &good.what, now_ms) {
        // It is signed by now. A terminal that fails here fails below as well, where that is said (`SI-110`, item 4).
        let _ = screen.print(&format!("Note: this tool could not remember that you took it back. {problem}"));
    }
    // From here on it is signed, whatever happens. So nobody may read that nothing was (`SI-110`, item 4).
    let known = tenants.iter().find(|known| known.anchor().is_some_and(|anchor| *anchor.tenant_id() == good.tenant_id));
    let (count, keep_until_ms) = WithdrawalsFile::parse(&text).map_or((0, good.ends_ms), |file| {
        let keep_until_ms = file
            .withdrawals()
            .iter()
            .map(|signed| match &signed.withdrawal.withdrawn {
                TakenBack::Once(once) => once.expires_ms,
                TakenBack::Rule(rule) => rule.signed_ms.saturating_add(RULE_LIFE_MS),
            })
            .max()
            .unwrap_or(good.ends_ms)
            .max(good.ends_ms);
        (file.withdrawals().len(), keep_until_ms)
    });
    let sent = Sent { known, path: &path, text: &text, count, good: &good, keep_until_ms };
    match sent.offer(screen) {
        Ok(true) => Ok(()),
        Ok(false) => Err(End::Failed),
        Err(_) => {
            // The terminal may be gone, or the window too small. What can still be said is said.
            if sent.by_hand(screen).is_err() {
                Err(End::AfterCommit(format!(
                    "Signed; nothing is known to be stopped. Upload {} in the console ({PLACE}) and keep it until {}.",
                    path.display(),
                    moment(keep_until_ms),
                )))
            } else {
                Err(End::Failed)
            }
        }
    }
}

/// A withdrawal that is signed and written, on its way to the server (`SI-110`).
struct Sent<'a> {
    /// Its tenant, unless the operator has taken that out of the tool since.
    known: Option<&'a KnownTenant>,
    path: &'a Path,
    text: &'a str,
    /// How many withdrawals are in it.
    count: usize,
    good: &'a Good,
    /// Conservative end of what was emitted (`SI-100`, item 2; `SI-103`, item 3; `SI-110`, item 6).
    keep_until_ms: u64,
}

impl Sent<'_> {
    /// Asks for a code and sends the file. `false` when the server is not known to have it although it should.
    fn offer(&self, screen: &mut dyn Screen) -> Result<bool, Stop> {
        screen.print("Signed. Nothing is stopped yet. This file has it:")?;
        screen.print(&self.path.display().to_string())?;
        let Some((known, address)) = self.known.and_then(|known| Some((known, Address::parse(&known.server)?))) else {
            screen.print("This tool has no address for this tenant any more, so it cannot send it.")?;
            self.by_hand(screen)?;
            return Ok(false);
        };
        show(screen, &[Row::after("To send it to  ", address.to_string())])?;
        screen.print(&format!("open {PLACE} in the console, and ask for a code there."))?;
        for left in (0..CODES).rev() {
            let code = loop {
                let answer = ask(screen, "Type that code (Enter alone: send nothing, upload the file yourself): ")?;
                if answer.is_empty() {
                    self.by_hand(screen)?;
                    // A choice, unless the server has refused a code before.
                    return Ok(left == CODES - 1);
                }
                match SigningCode::parse(&answer) {
                    Ok(code) => break code,
                    Err(_) => screen.print("That is no code. It has 8 letters and digits, like K7QF-2MXD.")?,
                }
            };
            let refused = match self.send(screen, known, &address, &code) {
                Ok(answer) => return self.answered(screen, &answer),
                Err(failure) => failure,
            };
            screen.print(&words(&refused))?;
            if refused != Failure::Refused("not_found".to_owned()) {
                break;
            }
            if left > 0 {
                screen.print("The console makes another one.")?;
            }
        }
        self.by_hand(screen)?;
        Ok(false)
    }

    /// Sends it. Whoever leaves meanwhile is told what somebody is told who got no answer.
    fn send(
        &self,
        screen: &mut dyn Screen,
        known: &KnownTenant,
        address: &Address,
        code: &SigningCode,
    ) -> Result<WithdrawnSignatures, Failure> {
        let request = SendWithdrawals { code: CodeText(code.shown()), file: self.text.to_owned() };
        // No key and no passphrase is in it, but the code is good until it is used.
        let body = json::encode(&request, SIGNED_REQUEST_BYTES).map_err(|_| Failure::NoAnswer)?;
        let path = "/api/v1/signing/withdraw";
        let answer = ask_server(screen, address, known.ca.as_deref(), path, body.into(), ANSWER_BYTES)
            .unwrap_or(Err(Failure::NoAnswer))?;
        json::decode::<WithdrawnSignatures>(&answer, ANSWER_BYTES)
            .ok()
            .filter(|answer| self.is_about_this(answer))
            .ok_or(Failure::NoAnswer)
    }

    /// Whether the numbers can be those of what was sent.
    fn is_about_this(&self, answer: &WithdrawnSignatures) -> bool {
        let of = [answer.stored, answer.over, answer.no_such_pc].map(u64::from).iter().sum::<u64>();
        let of_a_rule = match &self.good.what {
            What::Run(_) | What::Protection { .. } => answer.rules.is_empty(),
            What::Rule { rule_id, .. } => matches!(answer.rules.as_slice(), [rule] if rule.rule_id == *rule_id),
        };
        of == self.count as u64 && of_a_rule
    }

    /// What the server says, as its word (`SI-110`, item 5). A name in its answer is not repeated.
    fn answered(&self, screen: &mut dyn Screen, answer: &WithdrawnSignatures) -> Result<bool, Stop> {
        if answer.stored == 0 {
            screen.print("The server says that it stored nothing:")?;
        } else {
            screen.print("The server says that it has it, and sends it to the PCs.")?;
        }
        if answer.cancelled_jobs > 0 {
            screen.print(&format!("It says that it cancelled this many jobs: {}.", answer.cancelled_jobs))?;
        }
        if answer.over > 0 {
            screen.print(&format!("Of what you took back, this many had ended there: {}.", answer.over))?;
        }
        if answer.no_such_pc > 0 {
            screen.print(&format!(
                "For this many PCs it stored nothing, because it does not have them: {}.",
                answer.no_such_pc
            ))?;
        }
        for rule in &answer.rules {
            screen.print(match rule.outcome {
                RuleWithdrawalOutcome::Stopped => "It says that the rule is stopped.",
                RuleWithdrawalOutcome::Dropped => "It says that the rule was not on. Its signature is gone there.",
                RuleWithdrawalOutcome::Unsigned => {
                    "It says that the rule RUNS ON: it had no signature there. Disable it in the console."
                }
                RuleWithdrawalOutcome::Later => {
                    "It says that the rule RUNS ON: somebody signed it again later. Take it back again if that should stop."
                }
                RuleWithdrawalOutcome::Unknown => "It says that it does not have this rule.",
            })?;
        }
        if answer.stored == 0 {
            self.by_hand(screen)?;
            return Ok(false);
        }
        screen.print("That is the server's word, and so is what the console says about the PCs. On the PC itself,")?;
        screen.print("ownrmm-agent trust show says what was taken back there.")?;
        self.keep(screen)?;
        Ok(true)
    }

    /// What is left to do when the server does not have it, or is not known to have it.
    fn by_hand(&self, screen: &mut dyn Screen) -> Result<(), Stop> {
        screen.print("NOTHING IS KNOWN TO BE STOPPED. It is signed, and this file has it:")?;
        screen.print(&self.path.display().to_string())?;
        screen.print(&format!("Upload it in the console: {PLACE}."))?;
        screen.print("The list there says which PCs have it. That is the server's word. On the PC itself,")?;
        screen.print("ownrmm-agent trust show says it.")?;
        self.keep(screen)
    }

    fn keep(&self, screen: &mut dyn Screen) -> Result<(), Stop> {
        let until = moment(self.keep_until_ms);
        screen.print(&format!("Keep the file until {until}. A server that is restored from a backup needs it again."))
    }
}

/// What this tool signed and what is still good (`SI-101`, item 1).
fn from_record(home: &Home, now_ms: u64) -> Result<Vec<Good>, End> {
    let elsewhere = format!(
        "For a signature that this tool does not know, download the file of what is signed in the console ({PLACE}), and \
         start again with: ownrmm-cli signing take-back <that file>"
    );
    let record =
        home.record().map_err(|problem| format!("What was signed before is not known: {problem} {elsewhere}"))?;
    let goods = record.map(|record| record.still_good(now_ms)).unwrap_or_default();
    if goods.is_empty() {
        return Err(format!("Nothing that was signed with this tool is still good. {elsewhere}").into());
    }
    Ok(goods)
}

/// What the statements in a file from the console say (`SI-101`, item 2). The file is the server's; each statement is its
/// signer's.
fn from_file(screen: &mut dyn Screen, tenants: &[KnownTenant], path: &Path, now_ms: u64) -> Result<Vec<Good>, End> {
    let text = read(path)?.ok_or("There is no such file.")?;
    let file = StatementsFile::parse(&text).map_err(|_| "That is no file of what is signed.")?;
    let anchor =
        tenants.iter().filter_map(KnownTenant::anchor).find(|anchor| *anchor.tenant_id() == file.tenant_id).ok_or(
            "That file is for a tenant that this tool does not know. Enter it with: ownrmm-cli signing add-tenant",
        )?;
    let list = KeyList::read(&file.key_list, &anchor).map_err(|refusal| match refusal {
        Refusal::StaleSerial => {
            "The list of keys in that file is older than your trust line asks for. Nothing is signed."
        }
        _ => "The list of keys in that file was not signed by the root key you trust. Nothing is signed.",
    })?;

    let (mut goods, mut unsigned, mut over) = (Vec::<Good>::new(), 0_usize, 0_usize);
    for offered in file.statements {
        let good = if let Ok((statement, signer)) = list.statement(&offered.statement) {
            read_statement(statement, signer.to_owned(), offered.called)
        } else if let Ok(statement) = list.protection_statement(&offered.statement) {
            let signer = list
                .signers()
                .find(|(key, _)| key.key_id() == offered.statement.key_id)
                .map(|(_, name)| name.to_owned())
                .unwrap_or_default();
            read_protection_statement(statement, signer, offered.called)
        } else {
            unsigned += 1;
            continue;
        };
        if good.ends_ms <= now_ms {
            over += 1;
            continue;
        }
        // One act of signing is one entry, as it is in the record.
        let same = goods.iter_mut().find(|other| is_one_act(other, &good));
        match (same.map(|same| &mut same.what), good.what) {
            (Some(What::Run(into)), What::Run(more)) => {
                for pc in more {
                    if !into.iter().any(|known| known.device_id == pc.device_id && is_same_statement(known, &pc)) {
                        into.push(pc);
                    }
                }
            }
            (_, what) => goods.push(Good { what, ..good }),
        }
    }
    screen
        .print("The console made that file. It may leave something out, and what it calls a script or a rule is its")?;
    screen.print("own word. The rest is what was signed.")?;
    if unsigned > 0 {
        screen.print(&format!("Left out, because nobody on the tenant's list signed them: {unsigned}."))?;
    }
    if over > 0 {
        screen.print(&format!("Left out, because they have ended: {over}."))?;
    }
    if goods.is_empty() {
        return Err("Nothing in that file is still good. Nothing was signed.".into());
    }
    goods.sort_by_key(|good| std::cmp::Reverse(good.signed_ms));
    widen(&mut goods);
    Ok(goods)
}

fn is_same_statement(one: &GoodPc, other: &GoodPc) -> bool {
    one.statement.statement_id == other.statement.statement_id
}

/// Whether two statements for one run come from one act: signed by one key for one script, at one time, with one end.
fn is_one_act(one: &Good, other: &Good) -> bool {
    matches!((&one.what, &other.what), (What::Run(_), What::Run(_)))
        && one.signed_ms == other.signed_ms
        && one.ends_ms == other.ends_ms
        && one.script == other.script
        && one.signer == other.signer
        && one.called == other.called
}

fn read_statement(statement: SignedStatement, signer: String, called: String) -> Good {
    let (tenant_id, signed_ms, ends_ms, script, what) = match statement {
        SignedStatement::Once(once) => {
            let statement = Withdrawn::from(&once);
            let pc = GoodPc {
                device_id: once.target.device_id,
                hostname: once.target.hostname,
                statement,
                taken_back_ms: None,
            };
            (once.tenant_id, once.signed_ms, once.expires_ms, once.action.body_sha256, What::Run(vec![pc]))
        }
        SignedStatement::Rule(rule) => {
            let trigger = trigger_kind(&rule.trigger).to_owned();
            let what = What::Rule { rule_id: rule.rule_id, trigger, names: rule.target.map(|target| target.hostname) };
            (rule.tenant_id, rule.signed_ms, rule.expires_ms, rule.action.body_sha256, what)
        }
    };
    let (script, signer, called) = (Some(script), Some(signer), Some(called));
    Good { tenant_id, signed_ms, ends_ms, script, what, signer, called, taken_back_ms: None }
}

fn read_protection_statement(statement: PcStatement, signer: String, called: String) -> Good {
    let kind = match statement.act {
        PcAct::Exceptions(_) => ProtectionKind::Policy,
        PcAct::RemoveAgent => ProtectionKind::RemoveAgent,
    };
    let pc = GoodPc {
        device_id: statement.target.device_id,
        hostname: statement.target.hostname,
        statement: Withdrawn {
            statement_id: statement.statement_id,
            signed_ms: statement.signed_ms,
            expires_ms: statement.expires_ms,
        },
        taken_back_ms: None,
    };
    Good {
        tenant_id: statement.tenant_id,
        signed_ms: statement.signed_ms,
        ends_ms: statement.expires_ms,
        script: None,
        what: What::Protection { kind, pc },
        signer: Some(signer),
        called: Some(called),
        taken_back_ms: None,
    }
}

fn tenant_name(tenants: &[KnownTenant], tenant_id: &Id) -> String {
    let known = tenants.iter().find(|known| known.anchor().is_some_and(|anchor| anchor.tenant_id() == tenant_id));
    known.map_or_else(|| tenant_id.to_string(), |known| known.name.clone())
}

/// `RECEPTION-1, RECEPTION-2 and 3 more`.
fn names(pcs: &[GoodPc]) -> String {
    let shown: Vec<&str> = pcs.iter().take(NAMES_SHOWN).map(|pc| pc.hostname.as_str()).collect();
    match pcs.len().saturating_sub(NAMES_SHOWN) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

fn trigger_words(trigger: &str) -> &'static str {
    match trigger {
        "schedule" => "at set times",
        "enrollment" => "once on each PC, when it joins",
        "alert" => "when there is an alert",
        _ => "not known",
    }
}

/// One line for what it is.
fn title(good: &Good) -> String {
    match &good.what {
        What::Run(list) => format!("a script for {}: {}", pcs(list.len()), names(list)),
        What::Rule { trigger, .. } => format!("a rule, which runs {}", trigger_words(trigger)),
        What::Protection { kind: ProtectionKind::Policy, pc } => {
            format!("protection exceptions for {}", pc.hostname)
        }
        What::Protection { kind: ProtectionKind::RemoveAgent, pc } => {
            format!("signed agent removal for {}", pc.hostname)
        }
    }
}

/// When it was taken back the last time, and on how many of its PCs if not on all.
fn taken_back(good: &Good) -> Option<(u64, String)> {
    let What::Run(list) = &good.what else { return Some((good.taken_back_ms?, String::new())) };
    let back: Vec<u64> = list.iter().filter_map(|pc| pc.taken_back_ms).collect();
    let of =
        if back.len() < list.len() { format!(", for {} of {}", back.len(), pcs(list.len())) } else { String::new() };
    Some((back.into_iter().max()?, of))
}

/// What is known of it beside the times and the PCs.
fn about(good: &Good, mark: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    if let Some(called) = &good.called {
        let word = if good.signer.is_some() { "server calls it " } else { "called          " };
        rows.push(Row::after(format!("{mark}{word}"), called.clone()));
    }
    if let Some(signer) = &good.signer {
        rows.push(Row::after(format!("{mark}signed by       "), signer.clone()));
    }
    if let Some(script) = &good.script {
        rows.push(Row::after(format!("{mark}script SHA-256  "), script.to_string()));
    }
    if let Some((back_ms, of)) = taken_back(good) {
        rows.push(Row::own(format!("{mark}You took it back on {}{of}. You can do it again.", moment(back_ms))));
    }
    rows
}

/// Shows what can be taken back, and asks for one, and for which PCs.
fn choose(screen: &mut dyn Screen, tenants: &[KnownTenant], goods: Vec<Good>) -> Result<Good, End> {
    let mut rows = vec![Row::own(""), Row::own("What is signed and still good, the newest first:")];
    for (index, good) in goods.iter().enumerate() {
        rows.push(Row::own(""));
        let times = format!("signed {}, good until {}", moment(good.signed_ms), moment(good.ends_ms));
        rows.push(Row::own(format!("{:>5}  {times}", index + 1)));
        rows.push(Row::after("       ", title(good)));
        rows.push(Row::after("       tenant          ", tenant_name(tenants, &good.tenant_id)));
        rows.extend(about(good, "       "));
    }
    show(screen, &rows)?;
    let mut goods = goods;
    let mut good = loop {
        let answer = ask(screen, "The number of what you take back (Enter alone: stop): ")?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        let index = answer.parse::<usize>().ok().and_then(|number| number.checked_sub(1));
        match index.filter(|index| *index < goods.len()) {
            Some(index) => break goods.swap_remove(index),
            None => screen.print("There is no such number.")?,
        }
    };
    if let What::Run(all) = &mut good.what
        && all.len() > 1
    {
        *all = choose_pcs(screen, std::mem::take(all))?;
    }
    Ok(good)
}

/// All of them, or those that are named.
fn choose_pcs(screen: &mut dyn Screen, all: Vec<GoodPc>) -> Result<Vec<GoodPc>, End> {
    screen.print(&format!("Say all for the {}, or name them, one at a time.", pcs(all.len())))?;
    let mut chosen: Vec<GoodPc> = Vec::new();
    loop {
        let answer = ask(screen, "all, or a PC's name (Enter alone: no more): ")?;
        if answer.is_empty() {
            return if chosen.is_empty() { Err(End::Nothing) } else { Ok(chosen) };
        }
        if answer.eq_ignore_ascii_case("all") {
            return Ok(all);
        }
        // Two PCs can have one name. Taking back stops both, and that is the safe way to be wrong.
        let named: Vec<&GoodPc> =
            all.iter().filter(|pc| same_name(&pc.hostname, &answer) || pc.device_id.as_str() == answer).collect();
        if named.is_empty() {
            screen.print("It was not signed for a PC with that name.")?;
        }
        for pc in named {
            if !chosen.contains(pc) {
                chosen.push(pc.clone());
                show(screen, &[Row::after("Chosen: ", pc.hostname.clone())])?;
            }
        }
    }
}

/// Everything that is signed (`SI-102`).
fn document(good: &Good, tenant: &str, key_id: &str) -> Vec<Row> {
    let heading = match &good.what {
        What::Run(list) => format!("TAKE BACK A SCRIPT FOR {}", pcs(list.len()).to_uppercase()),
        What::Rule { .. } => "TAKE BACK A RULE, ON EVERY PC OF THE TENANT".to_owned(),
        What::Protection { kind: ProtectionKind::Policy, .. } => "TAKE BACK PROTECTION EXCEPTIONS FOR 1 PC".to_owned(),
        What::Protection { kind: ProtectionKind::RemoveAgent, .. } => {
            "TAKE BACK A SIGNED AGENT REMOVAL FOR 1 PC".to_owned()
        }
    };
    let mut rows = vec![Row::own(""), line(), Row::own(heading), line()];
    rows.push(field("Tenant", tenant.to_owned()));
    rows.push(field("Was signed on", moment(good.signed_ms)));
    rows.push(field("Is good until", moment(good.ends_ms)));
    rows.extend(about(good, ""));
    rows.push(field("Taken back by", format!("your key {key_id}")));
    match &good.what {
        What::Run(list) => {
            rows.push(Row::own(""));
            rows.push(Row::own("On these PCs:"));
            for pc in list {
                rows.push(Row::after("    PC   ", pc.hostname.clone()));
                rows.push(Row::after("         id   ", pc.device_id.as_str()));
            }
        }
        What::Protection { pc, .. } => {
            rows.push(Row::own(""));
            rows.push(Row::own("On this PC:"));
            rows.push(Row::after("    PC   ", pc.hostname.clone()));
            rows.push(Row::after("         id   ", pc.device_id.as_str()));
            rows.push(field("Identifier", pc.statement.statement_id.as_str().to_owned()));
        }
        What::Rule { rule_id, trigger, names } => {
            rows.push(field("Runs", trigger_words(trigger).to_owned()));
            rows.push(field("Identifier", rule_id.as_str().to_owned()));
            if let Some(name) = names {
                rows.push(Row::after(
                    "",
                    format!("The statement in the file is for {name}. There can be more for other PCs."),
                ));
            }
            rows.push(Row::own(""));
            rows.push(Row::own("You take back EVERYTHING that was signed for this rule until now, also by"));
            rows.push(Row::own("somebody else, for every PC. To run it again, sign it again."));
        }
    }
    rows
}

/// The last thing before the passphrase: what a withdrawal cannot do (`SI-105`).
fn summary(good: &Good, tenant: &str) -> Vec<Row> {
    let what = match &good.what {
        What::Run(list) => format!("You take back a script for {} of {tenant}.", pcs(list.len())),
        What::Rule { .. } => format!("You take back a rule on every PC of {tenant}."),
        What::Protection { kind: ProtectionKind::Policy, .. } => {
            format!("You take back protection exceptions for 1 PC of {tenant}.")
        }
        What::Protection { kind: ProtectionKind::RemoveAgent, .. } => {
            format!("You take back a signed agent removal for 1 PC of {tenant}.")
        }
    };
    let until = match &good.what {
        What::Run(_) | What::Protection { .. } => moment(good.ends_ms),
        What::Rule { .. } => format!("the last signature ends, {} by what is known here", moment(good.ends_ms)),
    };
    let (limit_warning, undo_warning) = match &good.what {
        What::Protection { kind: ProtectionKind::Policy, .. } => (
            format!(
                "It counts on the PC only once that PC has it. If whoever controls the server keeps it back, those \
                 exceptions stay usable until {until}. The console cannot prove that it arrived."
            ),
            "It undoes nothing that the PC has already accepted.",
        ),
        What::Protection { kind: ProtectionKind::RemoveAgent, .. } => (
            format!(
                "It counts on the PC only once that PC has it. If whoever controls the server keeps it back, the agent \
                 can still be removed until {until}. The console cannot prove that it arrived."
            ),
            "It undoes nothing if the agent has already been removed.",
        ),
        What::Run(_) | What::Rule { .. } => (
            format!(
                "It counts on a PC only once that PC has it. If whoever controls the server keeps it back, the script can \
                 run there until {until}. The console cannot prove that it arrived."
            ),
            "It undoes nothing that the script has done already.",
        ),
    };
    vec![
        Row::own(""),
        line(),
        Row::after("", what),
        Row::after("! ", limit_warning),
        Row::after("! ", undo_warning),
        line(),
    ]
}

/// Signs what was shown, and gives the text of the file (`SI-103`).
fn signed(good: &Good, key: &SigningKey, known_ms: Option<u64>, now_ms: u64) -> Result<String, End> {
    let base = |device_id: Option<Id>, withdrawn: TakenBack| Withdrawal {
        tenant_id: good.tenant_id.clone(),
        every_pc: device_id.is_none().then_some(true),
        device_id,
        signed_ms: now_ms,
        withdrawn,
    };
    let withdrawals: Vec<Withdrawal> = match &good.what {
        What::Run(list) => {
            let mut once: BTreeMap<(Id, Id), Withdrawal> = BTreeMap::new();
            for pc in list {
                let withdrawal = base(Some(pc.device_id.clone()), TakenBack::Once(pc.statement.clone()));
                once.insert((pc.device_id.clone(), pc.statement.statement_id.clone()), withdrawal);
            }
            once.into_values().collect()
        }
        What::Protection { pc, .. } => {
            vec![base(Some(pc.device_id.clone()), TakenBack::Once(pc.statement.clone()))]
        }
        What::Rule { rule_id, .. } => {
            // `SI-100`, item 2: until now, or until the latest signature that is known if a clock was ahead.
            let signed_ms = now_ms.max(good.signed_ms).max(known_ms.unwrap_or(0));
            vec![base(None, TakenBack::Rule(WithdrawnRule { rule_id: rule_id.clone(), signed_ms }))]
        }
    };
    let latest_ms = withdrawals.iter().map(|one| match &one.withdrawn {
        TakenBack::Once(once) => once.signed_ms,
        TakenBack::Rule(rule) => rule.signed_ms,
    });
    if let Some(latest_ms) = latest_ms.max().filter(|latest_ms| *latest_ms > now_ms.saturating_add(SIGNER_CLOCK_MS)) {
        return Err(format!(
            "This was signed on {}, and this PC's clock says that this has not come yet. One of the two times is wrong. \
             Nothing was signed.",
            moment(latest_ms)
        )
        .into());
    }
    let signed: Option<Vec<SignedWithdrawal>> = withdrawals
        .iter()
        .map(|one| one.sign(key).ok().and_then(|envelope| SignedWithdrawal::read(envelope).ok()))
        .collect();
    signed
        .and_then(|signed| WithdrawalsFile::new(signed).ok())
        .and_then(|file| file.to_text().ok())
        .ok_or_else(|| "This cannot be taken back in one file. Name fewer PCs.".into())
}
