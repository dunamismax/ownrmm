//! What the tool keeps on the operator's PC: the key, the tenants it knows, and what it signed (`SI-43`, `SI-44`,
//! `SI-49`, item 5).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ownrmm_db::credentials::{KeyFile, KeyFileKind};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::{
    OpenedRequest, RuleSigningRequest, SignedTrigger, SigningRequest, SigningTarget, Target, TrustAnchor, Withdrawn,
};
use ownrmm_proto::json;
use serde::{Deserialize, Serialize};

use super::trust_pc::{VERIFIED_PCS_FILE, VerifiedPcs};

/// The most a file of the tool's own may hold: more than the bounds below ever come to.
const FILE_BYTES: usize = 64 * 1024 * 1024;
/// The names that are remembered. The oldest go first.
const NAMES: usize = 10_000;
/// The PCs of the acts that are remembered, all together. The oldest acts go first.
const SIGNED_PCS: usize = 10_000;
/// The rules that are remembered. The oldest go first. A tenant has at most 200.
const RULES: usize = 5_000;
/// Per-PC protection and removal statements remembered (`SI-119`, `SI-120`).
const PROTECTIONS: usize = 5_000;
/// Tenant exceptions lists remembered (`SI-118`).
const TENANT_EXCEPTIONS: usize = 500;

/// Something about the tool's own files that stops it, in words for whoever sits there.
pub type Problem = String;

/// A tenant that the operator entered (`SI-44`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownTenant {
    /// The operator's own name for it.
    pub name: String,
    /// The server's address: `https://rmm.example.org`.
    pub server: String,
    /// The trust line, from whoever holds the root key.
    pub trust: String,
    /// Certificates to trust beside the public ones, as PEM text, for a server with a certificate of its own maker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

impl KnownTenant {
    /// What the trust line says. It was checked when it was entered.
    pub fn anchor(&self) -> Option<TrustAnchor> {
        TrustAnchor::parse(&self.trust).ok()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantsFile {
    format: u32,
    tenants: Vec<KnownTenant>,
}

/// One PC of something that was signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPc {
    job_id: Id,
    device_id: Id,
    device_key: FixedBytes<32>,
    hostname: String,
    /// When it was taken back (`SI-103`, item 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    taken_back_ms: Option<u64>,
}

/// One act of signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAct {
    tenant_id: Id,
    signed_ms: u64,
    expires_ms: u64,
    /// A hash of what runs, without the secrets.
    runs: Sha256Hex,
    /// The hash of the script's text, as the tool showed it. Not in what was signed before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    script: Option<Sha256Hex>,
    pcs: Vec<SignedPc>,
}

/// Which PC a name was, the last time something was signed for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenName {
    tenant_id: Id,
    hostname: String,
    device_key: FixedBytes<32>,
    signed_ms: u64,
}

/// A rule, as it was signed the last time (`SI-87`, item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRule {
    tenant_id: Id,
    rule_id: Id,
    /// The name that the server gave it.
    pub name: String,
    /// The hash of the script's text.
    script: Sha256Hex,
    /// `schedule`, `enrollment` or `alert`.
    trigger: String,
    /// When it was signed: the latest time, if a clock was put back in between.
    pub signed_ms: u64,
    /// The end of the signature.
    pub ends_ms: u64,
    /// The end of an earlier signature that ends later. A PC that never used this one still takes that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    earlier_ends_ms: Option<u64>,
    /// When it was taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_back_ms: Option<u64>,
}

impl SignedRule {
    /// The latest end among what was signed for this rule, including any longer earlier signature.
    pub fn effective_ends_ms(&self) -> u64 {
        self.ends_ms.max(self.earlier_ends_ms.unwrap_or(0))
    }
}

/// Something that was signed and can be taken back (`SI-101`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Good {
    /// The tenant.
    pub tenant_id: Id,
    /// When it was signed.
    pub signed_ms: u64,
    /// Its end.
    pub ends_ms: u64,
    /// The hash of the script's text.
    pub script: Option<Sha256Hex>,
    /// What it is.
    pub what: What,
    /// Who signed it, when it is not from the tool's own record.
    pub signer: Option<String>,
    /// What the server calls it, when it is not from the tool's own record.
    pub called: Option<String>,
    /// When a rule was last taken back.
    pub taken_back_ms: Option<u64>,
}

/// Which kind of per-PC protection statement is being withdrawn (`MT-284` item 5, `PF-14`, `PF-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionKind {
    /// A `kind = "pc"` policy-exception statement (`PF-14`).
    Policy,
    /// A `kind = "remove_agent"` signed removal statement (`PF-23`).
    RemoveAgent,
}

/// One per-PC protection or signed-removal statement remembered locally (`SI-119`, `SI-120`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedProtection {
    pub tenant_id: Id,
    pub kind: ProtectionKind,
    pub statement_id: Id,
    pub device_id: Id,
    pub device_key: FixedBytes<32>,
    pub hostname: String,
    pub signed_ms: u64,
    pub expires_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_back_ms: Option<u64>,
}

/// Metadata of a signed tenant exceptions list remembered locally (`SI-118`, zero setting values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTenantExceptions {
    pub tenant_id: Id,
    pub signed_ms: u64,
    pub expires_ms: u64,
    pub count: u32,
}

/// What was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A script that runs once, on each of these PCs.
    Run(Vec<GoodPc>),
    /// A rule.
    Rule {
        /// The rule.
        rule_id: Id,
        /// What sets it off, in a word.
        trigger: String,
        /// The one PC that this statement names, if it names one.
        names: Option<String>,
    },
    /// A per-PC protection or signed-removal statement (`MT-284` item 5).
    Protection {
        /// Whether it covers a policy exception or an agent removal.
        kind: ProtectionKind,
        /// The PC and statement being withdrawn.
        pc: GoodPc,
    },
}

/// One PC of a run, with what takes its statement back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoodPc {
    /// The PC.
    pub device_id: Id,
    /// Its name.
    pub hostname: String,
    /// The statement, with the later of each time where it was signed twice.
    pub statement: Withdrawn,
    /// When it was last taken back here.
    pub taken_back_ms: Option<u64>,
}

/// Gives each statement for one run or per-PC protection act the latest times that any of these has for the same
/// identifier and PC (`SI-101`, item 1; `SI-119`, `SI-120`), so that a PC does not forget it before the last of them
/// has ended.
pub fn widen(goods: &mut [Good]) {
    let mut widest: BTreeMap<(Id, Id), (u64, u64)> = BTreeMap::new();
    let of = |pc: &GoodPc| (pc.device_id.clone(), pc.statement.statement_id.clone());
    for good in goods.iter() {
        match &good.what {
            What::Run(pcs) => {
                for pc in pcs {
                    let times = widest.entry(of(pc)).or_default();
                    *times = (times.0.max(pc.statement.signed_ms), times.1.max(pc.statement.expires_ms));
                }
            }
            What::Protection { pc, .. } => {
                let times = widest.entry(of(pc)).or_default();
                *times = (times.0.max(pc.statement.signed_ms), times.1.max(pc.statement.expires_ms));
            }
            What::Rule { .. } => {}
        }
    }
    for good in goods.iter_mut() {
        match &mut good.what {
            What::Run(pcs) => {
                for pc in pcs.iter_mut() {
                    if let Some((signed_ms, expires_ms)) = widest.get(&of(pc)) {
                        (pc.statement.signed_ms, pc.statement.expires_ms) = (*signed_ms, *expires_ms);
                    }
                }
                if let Some(max_ends_ms) = pcs.iter().map(|pc| pc.statement.expires_ms).max() {
                    good.ends_ms = good.ends_ms.max(max_ends_ms);
                }
            }
            What::Protection { pc, .. } => {
                if let Some((signed_ms, expires_ms)) = widest.get(&of(pc)) {
                    (pc.statement.signed_ms, pc.statement.expires_ms) = (*signed_ms, *expires_ms);
                    good.ends_ms = good.ends_ms.max(*expires_ms);
                }
            }
            What::Rule { .. } => {}
        }
    }
}

/// What the tool remembers of what it signed. It holds no script and no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    format: u32,
    acts: Vec<SignedAct>,
    names: Vec<SeenName>,
    /// Not in a record that was written before rules could be signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<SignedRule>,
    /// Per-PC protection and signed-removal statements (`SI-119`, `SI-120`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    protections: Vec<SignedProtection>,
    /// Tenant exceptions lists signed here (`SI-118`, metadata only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tenant_exceptions: Vec<SignedTenantExceptions>,
}

/// What the record says about a request that is about to be shown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Remembered {
    /// How many of its PCs can still run the same thing from an earlier signature, and when the last of those ends.
    pub still_good: Option<(usize, u64)>,
    /// For how many of those it was taken back.
    pub taken_back: usize,
    /// The names that were another PC the last time, and when that was.
    pub other_pc: Vec<(String, u64)>,
}

/// What the record says about a rule that is about to be shown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RememberedRule {
    /// The rule under the same identifier, as it was signed the last time.
    pub before: Option<SignedRule>,
    /// Whether something else set it off then.
    pub other_trigger: bool,
    /// The signatures that are still good for the same script, or under the same name, with another identifier. This one
    /// does not replace them.
    pub beside: Vec<SignedRule>,
    /// As in [`Remembered`].
    pub other_pc: Vec<(String, u64)>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            format: 1,
            acts: Vec::new(),
            names: Vec::new(),
            rules: Vec::new(),
            protections: Vec::new(),
            tenant_exceptions: Vec::new(),
        }
    }
}

/// What a request runs, as one hash: the script and what it is given, but not the secrets, the PCs, the end or the two
/// limits. A server that asks for the same script again with a limit changed by one does not make it another one.
fn runs(request: &SigningRequest) -> Sha256Hex {
    let SigningRequest { interpreter, body, args, env, stdin, .. } = request;
    let all = (interpreter, body, args, env, stdin);
    Sha256Hex::of(&serde_json::to_vec(&all).unwrap_or_default())
}

/// The kind of a trigger, as the record holds it.
pub const fn trigger_kind(trigger: &SignedTrigger) -> &'static str {
    match trigger {
        SignedTrigger::Schedule(_) => "schedule",
        SignedTrigger::Enrollment {} => "enrollment",
        SignedTrigger::Alert { .. } => "alert",
    }
}

impl Record {
    /// What there is to say of a rule (`SI-87`, item 2).
    pub fn about_rule(&self, request: &RuleSigningRequest, now_ms: u64) -> RememberedRule {
        let here = || self.rules.iter().filter(|rule| rule.tenant_id == request.tenant_id);
        let script = Sha256Hex::of(request.body.as_bytes());
        let before = here().find(|rule| rule.rule_id == request.rule_id).cloned();
        let beside = here().filter(|rule| {
            rule.rule_id != request.rule_id
                && rule.effective_ends_ms() > now_ms
                && (rule.script == script || same_name(&rule.name, &request.rule_name))
        });
        let pcs = request.pcs.iter().flatten().map(|pc| &pc.target);
        RememberedRule {
            other_trigger: before.as_ref().is_some_and(|rule| rule.trigger != trigger_kind(&request.trigger)),
            beside: beside.cloned().collect(),
            other_pc: self.other_pcs(&request.tenant_id, pcs),
            before,
        }
    }

    /// Adds a rule in the place of what was signed for it before.
    pub fn add_rule(&mut self, request: &RuleSigningRequest, signed_ms: u64) {
        let targets: Vec<&Target> = request.pcs.iter().flatten().map(|pc| &pc.target).collect();
        self.see(&request.tenant_id, &targets, signed_ms);
        let is_it = |rule: &SignedRule| rule.tenant_id == request.tenant_id && rule.rule_id == request.rule_id;
        let before = self.rules.iter().position(is_it).map(|index| self.rules.remove(index));
        // The latest time counts for whoever takes the rule back, also after a clock was put back.
        let signed_ms = before.as_ref().map_or(signed_ms, |before| before.signed_ms.max(signed_ms));
        let earlier_ms = before.as_ref().map(|before| before.earlier_ends_ms.unwrap_or(0).max(before.ends_ms));
        self.rules.push(SignedRule {
            tenant_id: request.tenant_id.clone(),
            rule_id: request.rule_id.clone(),
            name: request.rule_name.clone(),
            script: Sha256Hex::of(request.body.as_bytes()),
            trigger: trigger_kind(&request.trigger).to_owned(),
            signed_ms,
            ends_ms: request.signature_ends_ms,
            earlier_ends_ms: earlier_ms.filter(|ends_ms| *ends_ms > request.signature_ends_ms),
            taken_back_ms: before.and_then(|before| before.taken_back_ms).filter(|back_ms| *back_ms >= signed_ms),
        });
        let over = self.rules.len().saturating_sub(RULES);
        self.rules.drain(..over);
    }

    /// The names among these PCs that were another PC the last time.
    fn other_pcs<'a>(&self, tenant_id: &Id, targets: impl Iterator<Item = &'a Target>) -> Vec<(String, u64)> {
        let mut seen: BTreeMap<String, Vec<&SeenName>> = BTreeMap::new();
        for name in self.names.iter().filter(|name| name.tenant_id == *tenant_id) {
            seen.entry(name.hostname.to_lowercase()).or_default().push(name);
        }
        let mut other = Vec::new();
        for target in targets {
            // One request can hold two PCs with one name: each of them is known by it afterwards.
            if let Some(known) = seen.get(&target.hostname.to_lowercase())
                && let Some(first) = known.first()
                && !known.iter().any(|name| name.device_key == target.device_key)
            {
                other.push((target.hostname.clone(), first.signed_ms));
            }
        }
        other
    }

    /// Remembers which PC each of these names is now.
    fn see(&mut self, tenant_id: &Id, targets: &[&Target], signed_ms: u64) {
        let again: BTreeSet<String> = targets.iter().map(|target| target.hostname.to_lowercase()).collect();
        self.names.retain(|seen| seen.tenant_id != *tenant_id || !again.contains(&seen.hostname.to_lowercase()));
        self.names.extend(targets.iter().map(|target| SeenName {
            tenant_id: tenant_id.clone(),
            hostname: target.hostname.clone(),
            device_key: target.device_key,
            signed_ms,
        }));
        let over = self.names.len().saturating_sub(NAMES);
        self.names.drain(..over);
    }

    /// What there is to warn of (`SI-49`, item 5).
    pub fn about(&self, request: &SigningRequest, now_ms: u64) -> Remembered {
        let runs = runs(request);
        let mut good = BTreeSet::new();
        let (mut last_end, mut taken_back) = (0, BTreeSet::new());
        for act in &self.acts {
            if act.tenant_id == request.tenant_id && act.runs == runs && act.expires_ms > now_ms {
                for pc in &act.pcs {
                    // The same job once more, after a lost answer, is no second run: a PC uses up its identifier
                    // (`SI-26`). It remembers that until the end it saw, so with another end it is another run.
                    let same_job =
                        |target: &SigningTarget| target.job_id == pc.job_id && act.expires_ms == request.expires_ms;
                    if request
                        .targets
                        .iter()
                        .any(|target| target.target.device_key == pc.device_key && !same_job(target))
                    {
                        good.insert(pc.device_key.0);
                        last_end = last_end.max(act.expires_ms);
                        if pc.taken_back_ms.is_some() {
                            taken_back.insert(pc.device_key.0);
                        }
                    }
                }
            }
        }
        let other_pc = self.other_pcs(&request.tenant_id, request.targets.iter().map(|one| &one.target));
        Remembered {
            still_good: (!good.is_empty()).then_some((good.len(), last_end)),
            taken_back: taken_back.len(),
            other_pc,
        }
    }

    /// What can still run by what was signed here, the newest first (`SI-101`, item 1).
    pub fn still_good(&self, now_ms: u64) -> Vec<Good> {
        let mut goods: Vec<Good> = Vec::new();
        for act in self.acts.iter().filter(|act| act.expires_ms > now_ms) {
            let pc = |pc: &SignedPc| GoodPc {
                device_id: pc.device_id.clone(),
                hostname: pc.hostname.clone(),
                statement: Withdrawn {
                    statement_id: pc.job_id.clone(),
                    signed_ms: act.signed_ms,
                    expires_ms: act.expires_ms,
                },
                taken_back_ms: pc.taken_back_ms,
            };
            goods.push(Good {
                tenant_id: act.tenant_id.clone(),
                signed_ms: act.signed_ms,
                ends_ms: act.expires_ms,
                script: act.script,
                what: What::Run(act.pcs.iter().map(pc).collect()),
                signer: None,
                called: None,
                taken_back_ms: None,
            });
        }
        for rule in &self.rules {
            let ends_ms = rule.ends_ms.max(rule.earlier_ends_ms.unwrap_or(0));
            if ends_ms > now_ms {
                let (rule_id, trigger) = (rule.rule_id.clone(), rule.trigger.clone());
                goods.push(Good {
                    tenant_id: rule.tenant_id.clone(),
                    signed_ms: rule.signed_ms,
                    ends_ms,
                    script: Some(rule.script),
                    what: What::Rule { rule_id, trigger, names: None },
                    signer: None,
                    called: Some(rule.name.clone()),
                    taken_back_ms: rule.taken_back_ms,
                });
            }
        }
        for prot in self.protections.iter().filter(|prot| prot.expires_ms > now_ms) {
            let pc = GoodPc {
                device_id: prot.device_id.clone(),
                hostname: prot.hostname.clone(),
                statement: Withdrawn {
                    statement_id: prot.statement_id.clone(),
                    signed_ms: prot.signed_ms,
                    expires_ms: prot.expires_ms,
                },
                taken_back_ms: prot.taken_back_ms,
            };
            goods.push(Good {
                tenant_id: prot.tenant_id.clone(),
                signed_ms: prot.signed_ms,
                ends_ms: prot.expires_ms,
                script: None,
                what: What::Protection { kind: prot.kind, pc },
                signer: None,
                called: None,
                taken_back_ms: prot.taken_back_ms,
            });
        }
        goods.sort_by_key(|good| std::cmp::Reverse(good.signed_ms));
        widen(&mut goods);
        goods
    }

    /// The latest tenant exceptions list that this tool signed for `tenant_id` (`SI-118`).
    pub fn last_tenant_exceptions(&self, tenant_id: &Id) -> Option<&SignedTenantExceptions> {
        self.tenant_exceptions.iter().filter(|entry| entry.tenant_id == *tenant_id).max_by_key(|entry| entry.signed_ms)
    }

    /// Whether `target`'s hostname belonged to another device key the last time this tool signed for it.
    pub fn other_pc_of(&self, tenant_id: &Id, target: &Target) -> Vec<(String, u64)> {
        self.other_pcs(tenant_id, std::iter::once(target))
    }

    /// Records a signed per-PC protection or agent-removal statement (`SI-119`, `SI-120`).
    pub fn add_protection(
        &mut self,
        tenant_id: &Id,
        kind: ProtectionKind,
        statement_id: &Id,
        target: &Target,
        signed_ms: u64,
        expires_ms: u64,
    ) {
        self.protections.retain(|entry| entry.expires_ms > signed_ms);
        self.see(tenant_id, &[target], signed_ms);
        self.protections.push(SignedProtection {
            tenant_id: tenant_id.clone(),
            kind,
            statement_id: statement_id.clone(),
            device_id: target.device_id.clone(),
            device_key: target.device_key,
            hostname: target.hostname.clone(),
            signed_ms,
            expires_ms,
            taken_back_ms: None,
        });
        let over = self.protections.len().saturating_sub(PROTECTIONS);
        self.protections.drain(..over);
    }

    /// Records metadata of a signed tenant exceptions list (`SI-118`, zero setting values).
    pub fn add_tenant_exceptions(&mut self, tenant_id: &Id, signed_ms: u64, expires_ms: u64, count: u32) {
        self.tenant_exceptions.push(SignedTenantExceptions {
            tenant_id: tenant_id.clone(),
            signed_ms,
            expires_ms,
            count,
        });
        let over = self.tenant_exceptions.len().saturating_sub(TENANT_EXCEPTIONS);
        self.tenant_exceptions.drain(..over);
    }

    /// The latest time at which this rule was signed here.
    pub fn rule_signed_ms(&self, tenant_id: &Id, rule_id: &Id) -> Option<u64> {
        let is_it = |rule: &&SignedRule| rule.tenant_id == *tenant_id && rule.rule_id == *rule_id;
        self.rules.iter().find(is_it).map(|rule| rule.signed_ms)
    }

    /// Notes what was taken back, and when.
    pub fn take_back(&mut self, tenant_id: &Id, what: &What, back_ms: u64) {
        match what {
            What::Run(pcs) => {
                let of_tenant = self.acts.iter_mut().filter(|act| act.tenant_id == *tenant_id);
                for signed in of_tenant.flat_map(|act| &mut act.pcs) {
                    let is_it =
                        |pc: &GoodPc| pc.device_id == signed.device_id && pc.statement.statement_id == signed.job_id;
                    if pcs.iter().any(is_it) {
                        signed.taken_back_ms = Some(back_ms);
                    }
                }
            }
            What::Rule { rule_id, .. } => {
                for rule in &mut self.rules {
                    if rule.tenant_id == *tenant_id && rule.rule_id == *rule_id {
                        rule.taken_back_ms = Some(back_ms);
                    }
                }
            }
            What::Protection { pc, .. } => {
                for prot in &mut self.protections {
                    if prot.tenant_id == *tenant_id
                        && prot.device_id == pc.device_id
                        && prot.statement_id == pc.statement.statement_id
                    {
                        prot.taken_back_ms = Some(back_ms);
                    }
                }
            }
        }
    }

    /// How many names and how many signed PCs it holds.
    #[cfg(test)]
    pub fn counts(&self) -> (usize, usize) {
        (self.names.len(), self.acts.iter().map(|act| act.pcs.len()).sum())
    }

    /// Adds an act, and forgets what is over.
    pub fn add(&mut self, request: &SigningRequest, signed_ms: u64) {
        self.acts.retain(|act| act.expires_ms > signed_ms);
        let targets: Vec<&Target> = request.targets.iter().map(|one| &one.target).collect();
        self.see(&request.tenant_id, &targets, signed_ms);
        let pcs = request.targets.iter().map(|one| SignedPc {
            job_id: one.job_id.clone(),
            device_id: one.target.device_id.clone(),
            device_key: one.target.device_key,
            hostname: one.target.hostname.clone(),
            taken_back_ms: None,
        });
        let pcs = pcs.collect();
        self.acts.push(SignedAct {
            tenant_id: request.tenant_id.clone(),
            signed_ms,
            expires_ms: request.expires_ms,
            runs: runs(request),
            script: Some(Sha256Hex::of(request.body.as_bytes())),
            pcs,
        });
        while self.acts.len() > 1 && self.acts.iter().map(|act| act.pcs.len()).sum::<usize>() > SIGNED_PCS {
            self.acts.remove(0);
        }
    }
}

/// Whether two names are one to Windows, and to a person: without regard to case.
pub fn same_name(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}

/// The tool's folder.
#[derive(Debug, Clone)]
pub struct Home(PathBuf);

/// Where the account's own files of this tool belong, or `None` when the system does not say.
fn default_folder() -> Option<PathBuf> {
    let from = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        // `LOCALAPPDATA` and not `APPDATA`: the latter can be copied to a file server.
        from("LOCALAPPDATA").map(|folder| folder.join("OwnRMM").join("signing"))
    } else {
        from("XDG_CONFIG_HOME")
            .or_else(|| from("HOME").map(|home| home.join(".config")))
            .map(|folder| folder.join("ownrmm").join("signing"))
    }
}

impl Home {
    /// The folder of the account that runs the tool.
    pub fn of_account() -> Option<Self> {
        default_folder().map(Self)
    }

    #[cfg(test)]
    pub fn at(folder: PathBuf) -> Self {
        Self(folder)
    }

    /// The folder path.
    pub fn folder(&self) -> &Path {
        &self.0
    }

    /// The local pin store (`SI-112`).
    pub fn verified_pcs_path(&self) -> PathBuf {
        self.0.join(VERIFIED_PCS_FILE)
    }

    /// Loads `verified-pcs.json` fail-closed (`SI-112`, item 2).
    pub fn verified_pcs(&self) -> Result<VerifiedPcs, Problem> {
        VerifiedPcs::load(&self.verified_pcs_path(), None)
    }

    /// The file of what is taken back at this time (`SI-103`).
    pub fn taken_back_path(&self, back_ms: u64) -> PathBuf {
        self.0.join(format!("taken-back-{back_ms}.json"))
    }

    /// The file of a signed tenant exceptions list (`SI-118`).
    pub fn protection_exceptions_path(&self, signed_ms: u64) -> PathBuf {
        self.0.join(format!("protection-exceptions-{signed_ms}.json"))
    }

    /// The file of a signed per-PC policy-exception statement (`SI-119`).
    pub fn pc_exception_path(&self, statement_id: &Id, signed_ms: u64) -> PathBuf {
        self.0.join(format!("pc-exception-{statement_id}-{signed_ms}.json"))
    }

    /// The file of a signed agent-removal statement (`SI-120`).
    pub fn remove_agent_path(&self, uninstall_request_id: &Id, signed_ms: u64) -> PathBuf {
        self.0.join(format!("remove-agent-{uninstall_request_id}-{signed_ms}.json"))
    }

    /// The operator's key file.
    pub fn key_path(&self) -> PathBuf {
        self.0.join("operator-key.json")
    }

    fn tenants_path(&self) -> PathBuf {
        self.0.join("tenants.json")
    }

    fn record_path(&self) -> PathBuf {
        self.0.join("signed.json")
    }

    /// Writes a whole record.
    fn store_record(&self, record: &Record) -> Result<(), Problem> {
        let text = serde_json::to_string(record).map_err(|_| "The record cannot be written.")?;
        replace(&self.record_path(), &text)
    }

    /// Writes an empty signing record when none exists yet, so a fresh profile is distinct from a missing record
    /// (`SI-49`, item 5). Never writes over an existing file.
    pub fn init_record(&self) -> Result<(), Problem> {
        let path = self.record_path();
        if fs::symlink_metadata(&path).is_ok() {
            return Ok(());
        }
        self.make()?;
        self.store_record(&Record::default())
    }

    #[cfg(test)]
    pub fn put_record(&self, record: &Record) -> Result<(), Problem> {
        self.make().and_then(|()| self.store_record(record))
    }

    /// Makes the folder, for this account alone.
    pub fn make(&self) -> Result<(), Problem> {
        make_folder(&self.0)
    }

    /// The operator's key, or words for why there is none.
    pub fn operator_key(&self) -> Result<KeyFile, Problem> {
        let path = self.key_path();
        let text =
            read(&path)?.ok_or("There is no signing key on this PC yet. Make one with: ownrmm-cli signing new-key")?;
        let file = KeyFile::parse(&text).map_err(|_| format!("{} is not a key file.", path.display()))?;
        if *file.kind() == KeyFileKind::Operator {
            Ok(file)
        } else {
            Err(format!("{} holds another kind of key and not an operator's key.", path.display()))
        }
    }

    /// The tenants the operator entered.
    pub fn tenants(&self) -> Result<Vec<KnownTenant>, Problem> {
        let path = self.tenants_path();
        let Some(text) = read(&path)? else { return Ok(Vec::new()) };
        let file: TenantsFile = json::decode(text.trim_ascii().as_bytes(), FILE_BYTES)
            .map_err(|_| format!("{} cannot be read. Move it away, and enter the tenants again.", path.display()))?;
        if file.format != 1 || file.tenants.iter().any(|tenant| tenant.anchor().is_none()) {
            return Err(format!("{} cannot be read by this version of the tool.", path.display()));
        }
        Ok(file.tenants)
    }

    /// Stores the tenants.
    pub fn store_tenants(&self, tenants: Vec<KnownTenant>) -> Result<(), Problem> {
        self.make()?;
        let text = serde_json::to_string_pretty(&TenantsFile { format: 1, tenants })
            .map_err(|_| "The tenants cannot be written.")?;
        replace(&self.tenants_path(), &text)
    }

    /// What was signed. `Ok(None)` when there is no record yet, and an error when there is one that cannot be read.
    pub fn record(&self) -> Result<Option<Record>, Problem> {
        let path = self.record_path();
        let Some(text) = read(&path)? else { return Ok(None) };
        json::decode::<Record>(text.trim_ascii().as_bytes(), FILE_BYTES)
            .ok()
            .filter(|record| record.format == 1)
            .map(Some)
            .ok_or_else(|| format!("{} cannot be read.", path.display()))
    }

    fn update_record(&self, signed_ms: u64, mutate: impl FnOnce(&mut Record)) -> Result<(), Problem> {
        self.make()?;
        let path = self.record_path();
        let mut record = match self.record() {
            Ok(record) => record.unwrap_or_default(),
            Err(_) => {
                let aside = self.0.join(format!("signed-unreadable-{signed_ms}.json"));
                fs::rename(&path, &aside)
                    .map_err(|error| format!("{} cannot be put aside: {}.", path.display(), error.kind()))?;
                Record::default()
            }
        };
        mutate(&mut record);
        self.store_record(&record)
    }

    /// Adds what is signed to the record. A record that cannot be read is put aside and never written over: it may
    /// hold what somebody needs to take a statement back (`SI-53`).
    pub fn remember(&self, request: &OpenedRequest, signed_ms: u64) -> Result<(), Problem> {
        self.update_record(signed_ms, |record| match request {
            OpenedRequest::Run(run) => record.add(run, signed_ms),
            OpenedRequest::Rule(rule) => record.add_rule(rule, signed_ms),
            OpenedRequest::Protection(_) => {}
        })
    }

    /// Adds a signed per-PC protection or agent-removal statement to the record (`SI-119`, `SI-120`).
    pub fn remember_protection(
        &self,
        tenant_id: &Id,
        kind: ProtectionKind,
        statement_id: &Id,
        target: &Target,
        signed_ms: u64,
        expires_ms: u64,
    ) -> Result<(), Problem> {
        self.update_record(signed_ms, |record| {
            record.add_protection(tenant_id, kind, statement_id, target, signed_ms, expires_ms);
        })
    }

    /// Adds metadata of a signed tenant exceptions list to the record (`SI-118`).
    pub fn remember_tenant_exceptions(
        &self,
        tenant_id: &Id,
        signed_ms: u64,
        expires_ms: u64,
        count: u32,
    ) -> Result<(), Problem> {
        self.update_record(signed_ms, |record| {
            record.add_tenant_exceptions(tenant_id, signed_ms, expires_ms, count);
        })
    }
}

impl Home {
    /// Notes what was taken back, if there is a record of it here.
    pub fn note_taken_back(&self, tenant_id: &Id, what: &What, back_ms: u64) -> Result<(), Problem> {
        let Some(mut record) = self.record()? else { return Ok(()) };
        record.take_back(tenant_id, what, back_ms);
        self.store_record(&record)
    }
}

/// Makes a folder that this account alone can open. On Windows the account's own folders are that already.
pub fn make_folder(folder: &Path) -> Result<(), Problem> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(folder).map_err(|error| format!("{} cannot be made: {}.", folder.display(), error.kind()))
}

/// Reads one of the tool's files, or `None` when it is not there.
pub fn read(path: &Path) -> Result<Option<String>, Problem> {
    let too_large = fs::metadata(path).is_ok_and(|meta| meta.len() > FILE_BYTES as u64);
    if too_large {
        return Err(format!("{} is too large to be one of this tool's files.", path.display()));
    }
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{} cannot be read: {}.", path.display(), error.kind())),
    }
}

/// Writes a file that must not be there yet (`SI-43`, item 5).
pub fn create(path: &Path, text: &str) -> Result<(), Problem> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => {
            format!("{} is there already, and this tool never writes over it.", path.display())
        }
        kind => format!("{} cannot be written: {kind}.", path.display()),
    })?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("{} cannot be written: {}.", path.display(), error.kind()))
}

/// Puts a text in the place of a file, whole or not at all.
pub fn replace(path: &Path, text: &str) -> Result<(), Problem> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".new");
    let beside = PathBuf::from(beside);
    match fs::remove_file(&beside) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{} is in the way: {}.", beside.display(), error.kind()));
        }
        _ => {}
    }
    create(&beside, text)?;
    fs::rename(&beside, path).map_err(|error| format!("{} cannot be written: {}.", path.display(), error.kind()))
}

/// Groups PCs by name, to find the names that occur more than once.
pub fn repeated_names<'a>(targets: impl Iterator<Item = &'a Target>) -> Vec<String> {
    let mut count = BTreeMap::new();
    for target in targets {
        // Windows compares names without regard to case, and so does a person.
        *count.entry(target.hostname.to_lowercase()).or_insert(0_usize) += 1;
    }
    count.into_iter().filter(|(_, count)| *count > 1).map(|(name, _)| name).collect()
}
