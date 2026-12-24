//! What an operator takes back, on its way to the PCs (`SI-100` to `SI-106`; `MT-176` to `MT-178`): the file that the
//! signing tool writes, and the file of statements that the console offers to it.
//!
//! The first is what an operator's key signed. A PC judges each withdrawal by itself ([`super::check_withdrawal`]). The
//! second is the server's word about which statements there are and what they are called. What each of them says is its
//! signer's, and a reader takes one only by [`KeyList::statement`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::script::{SignedStatement, TakenBack, Withdrawal};
use super::trust::KeyList;
use super::{Refusal, SIGNED_OFFER_BYTES, SMALL_STATEMENT_BYTES, STATEMENT_BYTES, check_envelope, open_with};
use crate::encoding::{Id, require};
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::limits::KIB;
use crate::sign::{Envelope, PublicKey, Purpose};

/// The withdrawals of one act (`SI-103`).
pub const WITHDRAWALS: usize = 500;
/// The file of them. It fits a request to the server's operator listener.
pub const WITHDRAWALS_FILE_BYTES: usize = 480 * KIB;
/// One withdrawal's envelope as text, as the server keeps it (`MT-176`).
pub const WITHDRAWAL_TEXT_BYTES: usize = 8 * KIB;
/// The statements of the file that the console offers (`MT-177`, item 4).
pub const STATEMENTS: usize = 2_000;
/// That file.
pub const STATEMENTS_FILE_BYTES: usize = 4 * 1024 * KIB;
/// What the server calls one of its statements, in bytes.
pub const CALLED_BYTES: usize = 256;

/// One withdrawal of a [`WithdrawalsFile`], as it was signed and as it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWithdrawal {
    /// What was signed.
    pub envelope: Envelope,
    /// What it says. **Nothing has verified it** before [`Self::is_signed_by`] said yes.
    pub withdrawal: Withdrawal,
}

impl SignedWithdrawal {
    /// Reads an envelope without asking who signed it.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when it holds no withdrawal in its one form.
    pub fn read(envelope: Envelope) -> Result<Self, Refusal> {
        check_envelope(&envelope, Purpose::Withdrawal, SMALL_STATEMENT_BYTES)?;
        let payload = envelope.unverified_payload(Purpose::Withdrawal).map_err(|_| Refusal::Malformed)?;
        let withdrawal = Withdrawal::from_payload(payload)?;
        Ok(Self { envelope, withdrawal })
    }

    /// Whether this operator's key signed it.
    #[must_use]
    pub fn is_signed_by(&self, key: &PublicKey) -> bool {
        open_with(&self.envelope, Purpose::Withdrawal, std::iter::once(key)).is_ok()
    }
}

/// The withdrawals of one act of an operator (`SI-103`): one tenant, key and time, and each thing once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalsFile {
    tenant_id: Id,
    signed_ms: u64,
    withdrawals: Vec<SignedWithdrawal>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalsWire {
    format: u32,
    tenant_id: Id,
    withdrawals: Vec<Envelope>,
}

fn text(bytes: Vec<u8>) -> Result<String, EncodeError> {
    String::from_utf8(bytes).map_err(|_| EncodeError(DecodeError::Invalid))
}

impl WithdrawalsFile {
    /// A file with these withdrawals.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when they are not one act, or none or too many.
    pub fn new(withdrawals: Vec<SignedWithdrawal>) -> Result<Self, Refusal> {
        let first = withdrawals.first().ok_or(Refusal::Malformed)?;
        let (tenant_id, signed_ms) = (first.withdrawal.tenant_id.clone(), first.withdrawal.signed_ms);
        let key_id = first.envelope.key_id.clone();
        let mut seen = BTreeSet::new();
        let one_act = withdrawals.iter().all(|signed| {
            let what = match &signed.withdrawal.withdrawn {
                TakenBack::Once(once) => &once.statement_id,
                TakenBack::Rule(rule) => &rule.rule_id,
            };
            // A rule is taken back on every PC (`SI-100`). A file has no other form of it.
            matches!(signed.withdrawal.withdrawn, TakenBack::Rule(_)) == signed.withdrawal.every_pc.is_some()
                && signed.withdrawal.tenant_id == tenant_id
                && signed.withdrawal.signed_ms == signed_ms
                && signed.envelope.key_id == key_id
                && seen.insert((signed.withdrawal.device_id.clone(), what.clone()))
        });
        if one_act && withdrawals.len() <= WITHDRAWALS {
            Ok(Self { tenant_id, signed_ms, withdrawals })
        } else {
            Err(Refusal::Malformed)
        }
    }

    /// Reads the file. Who signed it is for the caller to ask, for each withdrawal.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: [`Refusal::Malformed`] for a text that is no such file.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let wire: WithdrawalsWire =
            json::decode(text.trim_ascii().as_bytes(), WITHDRAWALS_FILE_BYTES).map_err(|_| Refusal::Malformed)?;
        if wire.format != 1 {
            return Err(Refusal::Unsupported);
        }
        if wire.withdrawals.len() > WITHDRAWALS {
            return Err(Refusal::Malformed);
        }
        let file = Self::new(wire.withdrawals.into_iter().map(SignedWithdrawal::read).collect::<Result<_, _>>()?)?;
        if file.tenant_id == wire.tenant_id { Ok(file) } else { Err(Refusal::WrongTenant) }
    }

    /// The file's text.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it would be too large, which 500 withdrawals never are.
    pub fn to_text(&self) -> Result<String, EncodeError> {
        let wire = WithdrawalsWire {
            format: 1,
            tenant_id: self.tenant_id.clone(),
            withdrawals: self.withdrawals.iter().map(|signed| signed.envelope.clone()).collect(),
        };
        text(json::encode(&wire, WITHDRAWALS_FILE_BYTES)?)
    }

    /// The withdrawals, at least one.
    #[must_use]
    pub fn withdrawals(&self) -> &[SignedWithdrawal] {
        &self.withdrawals
    }

    /// The tenant of all of them.
    #[must_use]
    pub const fn tenant_id(&self) -> &Id {
        &self.tenant_id
    }

    /// When they were signed.
    #[must_use]
    pub const fn signed_ms(&self) -> u64 {
        self.signed_ms
    }

    /// The `key_id` that all of them name.
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.withdrawals.first().map_or("", |signed| &signed.envelope.key_id)
    }
}

/// Reads a stored withdrawal, as `MT-176` keeps it.
///
/// # Errors
///
/// [`DecodeError`] for a text that is none.
pub fn stored_withdrawal(text: &str) -> Result<Envelope, DecodeError> {
    require(text.len() <= WITHDRAWAL_TEXT_BYTES)?;
    json::decode(text.as_bytes(), WITHDRAWAL_TEXT_BYTES)
}

/// When the statement of a rule was signed, in a text that the server stored. `None` for anything else. It verifies nothing.
#[must_use]
pub fn rule_signed_ms(text: &str) -> Option<u64> {
    let envelope: Envelope = json::decode(text.as_bytes(), SIGNED_OFFER_BYTES).ok()?;
    match SignedStatement::from_payload(envelope.unverified_payload(Purpose::Script).ok()?) {
        Ok(SignedStatement::Rule(rule)) => Some(rule.signed_ms),
        _ => None,
    }
}

/// One statement of a [`StatementsFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedStatement {
    /// The statement as it was signed.
    pub statement: Envelope,
    /// What the server calls its script or rule. Shown as its word, never judged.
    pub called: String,
}

/// The statements that are still good, by the server's word (`SI-101`, item 2; `MT-177`, item 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementsFile {
    /// `1`.
    pub format: u32,
    /// The tenant.
    pub tenant_id: Id,
    /// When the server made it, by its clock.
    pub made_ms: u64,
    /// The tenant's list of keys, which the root key signed.
    pub key_list: Envelope,
    /// The statements.
    pub statements: Vec<OfferedStatement>,
}

impl StatementsFile {
    /// The file's text.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it would be too large.
    pub fn to_text(&self) -> Result<String, EncodeError> {
        text(json::encode(self, STATEMENTS_FILE_BYTES)?)
    }

    /// Reads the file. That it is well formed says nothing about whether it is whole, or what a statement is called.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when it is not in its form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let file: Self =
            json::decode(text.trim_ascii().as_bytes(), STATEMENTS_FILE_BYTES).map_err(|_| Refusal::Malformed)?;
        if file.format != 1 {
            return Err(Refusal::Unsupported);
        }
        let short = file.statements.iter().all(|one| one.called.len() <= CALLED_BYTES);
        if short && file.statements.len() <= STATEMENTS { Ok(file) } else { Err(Refusal::Malformed) }
    }
}

impl KeyList {
    /// Reads a statement about a script that a key on this list signed for this list's tenant, whatever the time, with
    /// the signer's name. It says what was signed, and lets nothing run.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first check that failed.
    pub fn statement(&self, envelope: &Envelope) -> Result<(SignedStatement, &str), Refusal> {
        check_envelope(envelope, Purpose::Script, STATEMENT_BYTES)?;
        let opened = open_with(envelope, Purpose::Script, self.script_keys())?;
        let statement = SignedStatement::from_payload(opened.bytes)?;
        let tenant_id = match &statement {
            SignedStatement::Once(once) => &once.tenant_id,
            SignedStatement::Rule(rule) => &rule.tenant_id,
        };
        if *tenant_id == *self.tenant_id() {
            Ok((statement, self.name_of(&envelope.key_id)))
        } else {
            Err(Refusal::WrongTenant)
        }
    }
}
