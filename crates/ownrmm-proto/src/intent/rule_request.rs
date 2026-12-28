//! A rule that waits for its signature, as the server hands it to the signing tool and takes it back (`SI-87`, `MT-169`).
//!
//! As in [`super::request`], the tool believes nothing in it, shows every member, and signs the same value that it showed.
//! The server makes the same statements from its own copy and compares.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::protection::ProtectionSigningRequest;
use super::request::{CodeText, RequestProblem, SigningCode, SigningRequest};
use super::rule::{RULE_LIFE_MS, RuleStatement, SignedTrigger};
use super::script::{Action, Target};
use super::trust::KeyList;
use super::{Refusal, SIGNER_CLOCK_MS};
use crate::encoding::{FixedBytes, Id, OsFamily};
use crate::error::DecodeError;
use crate::job::{FullOffer, Interpreter, Script, interpreter_supports_os, is_reserved_env_name, is_valid_env_name};
use crate::json::{self, Value};
use crate::limits::JOB_LIFE_MS;
use crate::sign::{Envelope, KeyFamily, PublicKey, SigningKey};

/// The PCs of one rule that is signed for some and not for all (`SI-87`, item 1).
pub const RULE_SIGNING_TARGETS: usize = 1_000;

/// One PC of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePc {
    /// The PC.
    pub target: Target,
    /// The name of its site, by the server's word.
    pub site: String,
}

/// A rule that waits for its signature. Every member is the server's word, and the tool shows every one that decides what
/// is signed. The names are shown as the server's, and are not signed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSigningRequest {
    /// The request.
    pub request_id: Id,
    /// The tenant (`SI-44`).
    pub tenant_id: Id,
    /// The server's clock when it answered.
    pub server_ms: u64,
    /// The rule.
    pub rule_id: Id,
    /// Its name.
    pub rule_name: String,
    /// The end date of the signature.
    pub signature_ends_ms: u64,
    /// What sets it off, with its limits.
    pub trigger: SignedTrigger,
    /// The name of the time zone from which the server took the offsets of a schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// For whom the rule is, in the server's words: a site, a ring or a tag.
    pub aimed_at: String,
    /// Which interpreter runs the script.
    pub interpreter: Interpreter,
    /// The script's text.
    pub body: String,
    /// Its parameters. A rule has no secret one (`Q-39`), no argument and no input.
    pub env: BTreeMap<String, String>,
    /// 1 to 86,400 seconds.
    pub timeout_s: u32,
    /// 0 to 262,144 bytes of output are kept.
    pub output_cap_bytes: u64,
    /// The PCs: 1 to [`RULE_SIGNING_TARGETS`], or `None` for every PC of the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcs: Option<Vec<RulePc>>,
    /// The tenant's key list, as the server has it.
    pub key_list: Envelope,
}

impl fmt::Debug for RuleSigningRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSigningRequest")
            .field("request_id", &self.request_id)
            .field("tenant_id", &self.tenant_id)
            .field("rule_id", &self.rule_id)
            .field("body_bytes", &self.body.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("pcs", &self.pcs.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// What a code opens: a run, a rule, or a protection signing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedRequest {
    /// A run of a script on some PCs, once on each.
    Run(Box<SigningRequest>),
    /// A rule.
    Rule(Box<RuleSigningRequest>),
    /// A protection exceptions list, per-PC exception, or signed agent removal (`MT-288`).
    Protection(Box<ProtectionSigningRequest>),
}

impl OpenedRequest {
    /// Reads what the server answered. A protection request carries `protection_act`, a rule carries `rule_id`, and
    /// carrying both is refused (`MT-288` item 3).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] when it is none of the three or carries conflicting discriminators.
    pub fn read(bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        let value = json::parse(bytes, max_bytes)?;
        let (is_rule, is_protection) = match &value {
            Value::Object(members) => (members.contains_key("rule_id"), members.contains_key("protection_act")),
            _ => (false, false),
        };
        if is_rule && is_protection {
            return Err(DecodeError::Invalid);
        }
        Ok(if is_protection {
            Self::Protection(Box::new(json::from_value(value)?))
        } else if is_rule {
            Self::Rule(Box::new(json::from_value(value)?))
        } else {
            Self::Run(Box::new(json::from_value(value)?))
        })
    }
}

/// The signatures of one rule, as the tool hands them in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRuleRequest {
    /// The code.
    pub code: CodeText,
    /// The request.
    pub request_id: Id,
    /// The signing key's short name (`PR-97`). It selects a key and proves nothing.
    pub key_id: String,
    /// When the statements were signed, by the signer's clock: one time for all.
    pub signed_ms: u64,
    /// One for each PC, in the request's order, or the one for every PC.
    pub signatures: Vec<FixedBytes<64>>,
}

/// One statement that the server has checked and keeps with the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedRuleStatement {
    /// What was signed.
    pub statement: RuleStatement,
    /// The statement as it will travel.
    pub envelope: Envelope,
}

impl RuleSigningRequest {
    /// The checks of `SI-49`, item 1, and `SI-87`, item 3, by the clock of whoever asks.
    ///
    /// # Errors
    ///
    /// The first [`RequestProblem`] found.
    pub fn check(&self, now_ms: u64) -> Result<(), RequestProblem> {
        if let Some(pcs) = &self.pcs {
            if !(1..=RULE_SIGNING_TARGETS).contains(&pcs.len()) {
                return Err(RequestProblem::TargetCount);
            }
            let (mut devices, mut keys) = (BTreeSet::new(), BTreeSet::new());
            for RulePc { target, site: _ } in pcs {
                if !devices.insert(&target.device_id) || !keys.insert(target.device_key.0) {
                    return Err(RequestProblem::RepeatedTarget);
                }
                if PublicKey::from_bytes(KeyFamily::Device, &target.device_key.0).is_err() {
                    return Err(RequestProblem::Form);
                }
            }
        }
        if self.signature_ends_ms <= now_ms {
            return Err(RequestProblem::Ended);
        }
        if self.signature_ends_ms - now_ms > RULE_LIFE_MS - SIGNER_CLOCK_MS {
            return Err(RequestProblem::TooLong);
        }
        if let SignedTrigger::Schedule(times) = &self.trigger
            && times.next(now_ms).is_none_or(|slot_ms| slot_ms >= self.signature_ends_ms)
        {
            return Err(RequestProblem::NoSlot);
        }
        if !self.env.keys().all(|name| is_valid_env_name(name) && !is_reserved_env_name(name)) {
            return Err(RequestProblem::Form);
        }
        let script = self.script();
        let offer = FullOffer {
            job_id: self.request_id.clone(),
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(JOB_LIFE_MS),
            timeout_s: self.timeout_s,
            output_cap_bytes: self.output_cap_bytes,
            script: script.clone(),
        };
        let on_windows = interpreter_supports_os(self.interpreter, OsFamily::Windows);
        if offer.validate().is_err() || (on_windows && script.check_for(OsFamily::Windows).is_err()) {
            return Err(RequestProblem::Form);
        }
        // Whatever is left of the form is the statement's.
        self.statements(now_ms).map(|_| ())
    }

    fn script(&self) -> Script {
        let mut script = Script::new(self.interpreter, self.body.clone());
        script.env.clone_from(&self.env);
        script
    }

    /// The statements of this request (`SI-76`): one for each PC, or one for all of them.
    fn statements(&self, signed_ms: u64) -> Result<Vec<RuleStatement>, RequestProblem> {
        let action = Action::of(&self.script(), self.timeout_s, self.output_cap_bytes, None);
        let whole = RuleStatement {
            tenant_id: self.tenant_id.clone(),
            rule_id: self.rule_id.clone(),
            target: None,
            every_pc: Some(true),
            signed_ms,
            expires_ms: self.signature_ends_ms,
            trigger: self.trigger.clone(),
            action: action.map_err(|_| RequestProblem::Form)?,
        };
        let statements = match &self.pcs {
            None => vec![whole],
            Some(pcs) => pcs
                .iter()
                .map(|pc| RuleStatement { target: Some(pc.target.clone()), every_pc: None, ..whole.clone() })
                .collect(),
        };
        if statements.iter().all(RuleStatement::is_valid) { Ok(statements) } else { Err(RequestProblem::Form) }
    }

    /// Signs the rule (`SI-50`). The tool calls it with what it has shown to its end.
    ///
    /// # Errors
    ///
    /// A [`RequestProblem`] when the request breaks a check, or the key is not an operator's.
    pub fn sign(
        &self,
        key: &SigningKey,
        code: &SigningCode,
        signed_ms: u64,
    ) -> Result<SignedRuleRequest, RequestProblem> {
        self.check(signed_ms)?;
        let mut signatures = Vec::new();
        for statement in self.statements(signed_ms)? {
            signatures.push(statement.sign(key).map_err(|_| RequestProblem::Form)?.signature);
        }
        Ok(SignedRuleRequest {
            code: CodeText(code.shown()),
            request_id: self.request_id.clone(),
            key_id: key.public_key().key_id(),
            signed_ms,
            signatures,
        })
    }

    /// Makes the statements again from the server's own copy, and takes the signatures only if every one fits.
    ///
    /// # Errors
    ///
    /// A [`RequestProblem`]; nothing is taken.
    pub fn accept(
        &self,
        signed: &SignedRuleRequest,
        keys: &KeyList,
    ) -> Result<Vec<AcceptedRuleStatement>, RequestProblem> {
        if signed.request_id != self.request_id {
            return Err(RequestProblem::Mismatch);
        }
        let key = keys.script_key(&signed.key_id).ok_or(RequestProblem::Signer(Refusal::UnknownSigner))?;
        self.check(signed.signed_ms)?;
        let statements = self.statements(signed.signed_ms)?;
        if statements.len() != signed.signatures.len() {
            return Err(RequestProblem::Signatures);
        }
        let mut accepted = Vec::with_capacity(statements.len());
        for (statement, signature) in statements.into_iter().zip(&signed.signatures) {
            let envelope = statement.with_signature(key, signature).map_err(|_| RequestProblem::Mismatch)?;
            accepted.push(AcceptedRuleStatement { statement, envelope });
        }
        Ok(accepted)
    }
}
