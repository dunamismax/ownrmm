//! The audit entry's canonical bytes and hash (`docs/spec/multi-tenancy.md`, MT-47 and MT-91).
//!
//! The server that writes an entry, the verifier in `ownrmm-cli` and the tests must agree on these bytes, so
//! they are computed here, by a pure function, and nowhere else.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::encoding::{Id, is_name};
use crate::json::{self, MAX_INT, Value};

/// The previous hash of a chain's first entry: 32 zero bytes.
pub const GENESIS_HASH: [u8; 32] = [0; 32];

/// The most canonical bytes one entry may have.
pub const ENTRY_BYTES: usize = 65_536;

const HASH_TAG: &[u8] = b"ownrmm.v1.audit\0";

/// Which chain an entry belongs to (MT-45).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChain {
    /// One tenant's chain.
    Tenant(Id),
    /// The one chain of events that belong to no tenant.
    Platform,
}

/// Who did the thing an entry records. Every command has an author (AGENTS.md section 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditActor {
    /// An operator.
    Operator(Id),
    /// A device, speaking for itself.
    Device(Id),
    /// A rule or a schedule, which records the operator who made it in `detail`.
    Rule(Id),
    /// The server itself.
    System,
}

/// One audit entry, as it is hashed (MT-91).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// The chain.
    pub chain: AuditChain,
    /// The entry's position in its chain, from 1.
    pub seq: u64,
    /// The server's clock.
    pub time_ms: u64,
    /// Who.
    pub actor: AuditActor,
    /// What: 1 to 64 characters from `a-z`, `0-9`, `.`, `_` and `-`.
    pub action: String,
    /// The kind of thing it was done to (at most 32 of the same characters) and that thing's identifier.
    pub target: Option<(String, Option<Id>)>,
    /// Everything else, as a JSON object.
    pub detail: BTreeMap<String, Value>,
}

/// Why an entry has no canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// `seq` is zero or a number is over 2^53 − 1.
    Number,
    /// `action` or a target's kind is not a name of MT-91.
    Name,
    /// `detail` nests too deep, or holds an integer out of range.
    Detail,
    /// The canonical bytes are over 65,536.
    TooLarge,
}

fn is_audit_name(text: &str, max: usize) -> bool {
    is_name(text, max, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
}

fn id_or_null(id: Option<&Id>) -> Value {
    id.map_or(Value::Null, |id| Value::Str(id.as_str().to_owned()))
}

impl AuditEntry {
    /// The entry's canonical bytes (MT-91): one JSON object with its members in ascending order of their
    /// names' bytes at every depth, no whitespace, integers only, and each string written one way.
    ///
    /// # Errors
    ///
    /// An [`AuditError`] when the entry breaks a rule of MT-91; nothing is written to the log then.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AuditError> {
        let int =
            |number: u64| i64::try_from(number).ok().filter(|number| *number <= MAX_INT).ok_or(AuditError::Number);
        if self.seq == 0 {
            return Err(AuditError::Number);
        }
        if !is_audit_name(&self.action, 64) {
            return Err(AuditError::Name);
        }
        let (actor_kind, actor_id) = match &self.actor {
            AuditActor::Operator(id) => ("operator", Some(id)),
            AuditActor::Device(id) => ("device", Some(id)),
            AuditActor::Rule(id) => ("rule", Some(id)),
            AuditActor::System => ("system", None),
        };
        let (target_kind, target_id) = match &self.target {
            Some((kind, id)) => {
                if !is_audit_name(kind, 32) {
                    return Err(AuditError::Name);
                }
                (Value::Str(kind.clone()), id_or_null(id.as_ref()))
            }
            None => (Value::Null, Value::Null),
        };
        let chain = match &self.chain {
            AuditChain::Tenant(id) => id.as_str().to_owned(),
            AuditChain::Platform => "platform".to_owned(),
        };
        let entry = Value::Object(BTreeMap::from([
            ("action".to_owned(), Value::Str(self.action.clone())),
            ("actor_id".to_owned(), id_or_null(actor_id)),
            ("actor_kind".to_owned(), Value::Str(actor_kind.to_owned())),
            ("chain".to_owned(), Value::Str(chain)),
            ("detail".to_owned(), Value::Object(self.detail.clone())),
            ("seq".to_owned(), Value::Int(int(self.seq)?)),
            ("target_id".to_owned(), target_id),
            ("target_kind".to_owned(), target_kind),
            ("time_ms".to_owned(), Value::Int(int(self.time_ms)?)),
            ("v".to_owned(), Value::Int(1)),
        ]));
        let bytes = json::to_canonical(&entry);
        if bytes.len() > ENTRY_BYTES {
            return Err(AuditError::TooLarge);
        }
        // The canonical bytes are themselves a message under section 3, and reading them back gives the same
        // entry. That is what lets a verifier recompute a hash from stored members.
        match json::parse(&bytes, ENTRY_BYTES) {
            Ok(parsed) if parsed == entry => Ok(bytes),
            _ => Err(AuditError::Detail),
        }
    }

    /// The entry's hash, given the hash of the entry before it ([`GENESIS_HASH`] for the first).
    ///
    /// # Errors
    ///
    /// What [`Self::canonical_bytes`] returns.
    pub fn hash(&self, prev_hash: &[u8; 32]) -> Result<[u8; 32], AuditError> {
        Ok(entry_hash(prev_hash, &self.canonical_bytes()?))
    }
}

/// SHA-256 of `ownrmm.v1.audit`, a zero byte, the previous entry's hash and an entry's canonical bytes.
#[must_use]
pub fn entry_hash(prev_hash: &[u8; 32], canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HASH_TAG);
    hasher.update(prev_hash);
    hasher.update(canonical);
    hasher.finalize().into()
}

/// One stored row, as a verifier reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEntry {
    /// The entry's members.
    pub entry: AuditEntry,
    /// The `prev_hash` column.
    pub prev_hash: [u8; 32],
    /// The `entry_hash` column.
    pub entry_hash: [u8; 32],
}

/// What a verifier found wrong, and at which position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// An entry's `seq` is not the one before it plus 1: an entry was removed, added or reordered.
    Sequence {
        /// The `seq` the verifier expected here.
        expected: u64,
        /// The `seq` it found.
        found: u64,
    },
    /// An entry's `prev_hash` is not the hash of the entry before it.
    Link {
        /// The entry's `seq`.
        seq: u64,
    },
    /// An entry's stored hash is not the hash of its members: the entry was edited.
    Hash {
        /// The entry's `seq`.
        seq: u64,
    },
    /// An entry belongs to another chain, or has no canonical form.
    Entry {
        /// The entry's `seq`.
        seq: u64,
    },
}

/// Verifies a chain one entry at a time, from its first entry, in order (MT-91), so that a verifier can read a
/// long chain in pages and hold only its head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerifier {
    chain: AuditChain,
    count: u64,
    head: [u8; 32],
}

impl ChainVerifier {
    /// A verifier that has seen nothing of `chain` yet.
    #[must_use]
    pub fn new(chain: AuditChain) -> Self {
        Self { chain, count: 0, head: GENESIS_HASH }
    }

    /// Checks the next entry against everything before it.
    ///
    /// # Errors
    ///
    /// A [`ChainError`]: any edited, removed, added or reordered entry gives one. The verifier is unchanged,
    /// so [`Self::finish`] still says how far the chain held.
    pub fn push(&mut self, stored: &StoredEntry) -> Result<(), ChainError> {
        let expected = self.count + 1;
        let seq = stored.entry.seq;
        if seq != expected {
            return Err(ChainError::Sequence { expected, found: seq });
        }
        if stored.entry.chain != self.chain {
            return Err(ChainError::Entry { seq });
        }
        if stored.prev_hash != self.head {
            return Err(ChainError::Link { seq });
        }
        match stored.entry.hash(&self.head) {
            Ok(hash) if hash == stored.entry_hash => self.head = hash,
            Ok(_) => return Err(ChainError::Hash { seq }),
            Err(_) => return Err(ChainError::Entry { seq }),
        }
        self.count = expected;
        Ok(())
    }

    /// The number of entries verified and the hash of the last, which is what an anchor is compared with
    /// (Q-17). A chain with no entry gives 0 and [`GENESIS_HASH`].
    #[must_use]
    pub fn finish(&self) -> (u64, [u8; 32]) {
        (self.count, self.head)
    }
}

/// Verifies a whole chain, from its first entry, in order (MT-91). It returns the number of entries and the
/// hash of the last.
///
/// # Errors
///
/// The first [`ChainError`]: any edited, removed, added or reordered entry gives one.
pub fn verify_chain<'a>(
    chain: &AuditChain,
    entries: impl IntoIterator<Item = &'a StoredEntry>,
) -> Result<(u64, [u8; 32]), ChainError> {
    let mut verifier = ChainVerifier::new(chain.clone());
    for stored in entries {
        verifier.push(stored)?;
    }
    Ok(verifier.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::hex_encode;

    fn id(last: u8) -> Id {
        Id::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
    }

    fn entry(seq: u64) -> AuditEntry {
        AuditEntry {
            chain: AuditChain::Tenant(id(1)),
            seq,
            time_ms: 1_800_000_000_000 + seq,
            actor: AuditActor::Operator(id(2)),
            action: "job.create".to_owned(),
            target: Some(("device".to_owned(), Some(id(3)))),
            detail: BTreeMap::from([
                ("script_sha256".to_owned(), Value::Str("ab".repeat(32))),
                ("secret_env".to_owned(), Value::Array(vec![Value::Str("API_TOKEN".to_owned())])),
                ("exit_code".to_owned(), Value::Int(-1)),
            ]),
        }
    }

    fn chain(length: u64) -> Vec<StoredEntry> {
        let mut head = GENESIS_HASH;
        (1..=length)
            .map(|seq| {
                let entry = entry(seq);
                let entry_hash = entry.hash(&head).expect("hashes");
                let stored = StoredEntry { entry, prev_hash: head, entry_hash };
                head = entry_hash;
                stored
            })
            .collect()
    }

    #[test]
    fn mt_91_the_canonical_bytes_are_fixed() {
        // Written out in full: if these bytes ever change, every stored chain stops verifying.
        let expected = concat!(
            r#"{"action":"job.create","actor_id":"00000000-0000-0000-0000-000000000002","actor_kind":"operator","#,
            r#""chain":"00000000-0000-0000-0000-000000000001","detail":{"exit_code":-1,"#,
            r#""script_sha256":"abababababababababababababababababababababababababababababababab","secret_env":["API_TOKEN"]},"#,
            r#""seq":1,"target_id":"00000000-0000-0000-0000-000000000003","target_kind":"device","#,
            r#""time_ms":1800000000001,"v":1}"#
        );
        let bytes = entry(1).canonical_bytes().expect("canonical");
        assert_eq!(String::from_utf8(bytes.clone()).expect("utf-8"), expected);
        // The hash is SHA-256 over the tag, 32 zero bytes and those bytes, and nothing else.
        let mut preimage = b"ownrmm.v1.audit\0".to_vec();
        preimage.extend_from_slice(&[0; 32]);
        preimage.extend_from_slice(&bytes);
        assert_eq!(entry(1).hash(&GENESIS_HASH), Ok(crate::encoding::sha256(&preimage)));
        assert_eq!(
            hex_encode(&entry(1).hash(&GENESIS_HASH).expect("hashes")),
            hex_encode(&crate::encoding::sha256(&preimage))
        );
    }

    #[test]
    fn mt_91_a_platform_entry_by_the_system_has_null_where_there_is_no_identifier() {
        let entry = AuditEntry {
            chain: AuditChain::Platform,
            seq: 1,
            time_ms: 5,
            actor: AuditActor::System,
            action: "server.start".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        };
        assert_eq!(
            String::from_utf8(entry.canonical_bytes().expect("canonical")).expect("utf-8"),
            r#"{"action":"server.start","actor_id":null,"actor_kind":"system","chain":"platform","detail":{},"seq":1,"target_id":null,"target_kind":null,"time_ms":5,"v":1}"#
        );
    }

    #[test]
    fn mt_91_an_entry_that_breaks_a_rule_has_no_canonical_form() {
        let broken = |change: fn(&mut AuditEntry)| {
            let mut entry = entry(1);
            change(&mut entry);
            entry.canonical_bytes()
        };
        assert_eq!(broken(|entry| entry.seq = 0), Err(AuditError::Number));
        assert_eq!(broken(|entry| entry.time_ms = 1 << 53), Err(AuditError::Number));
        assert_eq!(broken(|entry| entry.action = String::new()), Err(AuditError::Name));
        assert_eq!(broken(|entry| entry.action = "Job Create".to_owned()), Err(AuditError::Name));
        assert_eq!(broken(|entry| entry.action = "a".repeat(65)), Err(AuditError::Name));
        assert_eq!(broken(|entry| entry.target = Some(("Device".to_owned(), None))), Err(AuditError::Name));
        assert_eq!(
            broken(|entry| {
                entry.detail.insert("n".to_owned(), Value::Int(i64::MAX));
            }),
            Err(AuditError::Detail)
        );
        assert_eq!(
            broken(|entry| {
                entry.detail.insert("big".to_owned(), Value::Str("x".repeat(ENTRY_BYTES)));
            }),
            Err(AuditError::TooLarge)
        );
    }

    #[test]
    fn mt_91_an_intact_chain_verifies_and_gives_its_head() {
        let stored = chain(5);
        let last = stored.last().expect("five entries").entry_hash;
        assert_eq!(verify_chain(&AuditChain::Tenant(id(1)), &stored), Ok((5, last)));
        assert_eq!(verify_chain(&AuditChain::Tenant(id(1)), &[]), Ok((0, GENESIS_HASH)));
    }

    #[test]
    fn mt_91_a_chain_read_in_pages_verifies_as_it_does_whole() {
        let tenant = AuditChain::Tenant(id(1));
        let stored = chain(7);
        let mut verifier = ChainVerifier::new(tenant.clone());
        for page in stored.chunks(3) {
            for entry in page {
                assert_eq!(verifier.push(entry), Ok(()));
            }
        }
        assert_eq!(Ok(verifier.finish()), verify_chain(&tenant, &stored));

        // A refused entry changes nothing: the verifier still says how far the chain held.
        let mut verifier = ChainVerifier::new(tenant);
        for entry in stored.iter().take(2) {
            assert_eq!(verifier.push(entry), Ok(()));
        }
        let held = verifier.finish();
        let skipped = stored.get(3).expect("a fourth entry");
        assert_eq!(verifier.push(skipped), Err(ChainError::Sequence { expected: 3, found: 4 }));
        assert_eq!(verifier.finish(), held);
        assert_eq!(held.0, 2);
    }

    #[test]
    fn mt_91_an_edited_removed_added_or_reordered_entry_is_found() {
        let tenant = AuditChain::Tenant(id(1));
        let intact = chain(5);

        // Edited: any member, with the stored hashes left alone.
        let edits: [fn(&mut AuditEntry); 5] = [
            |entry| entry.time_ms += 1,
            |entry| entry.action = "job.cancel".to_owned(),
            |entry| entry.actor = AuditActor::Operator(Id::from_bytes([9; 16])),
            |entry| entry.target = None,
            |entry| {
                entry.detail.insert("exit_code".to_owned(), Value::Int(0));
            },
        ];
        for edit in edits {
            let mut stored = intact.clone();
            edit(&mut stored[2].entry);
            assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Hash { seq: 3 }));
        }

        // Edited, with that entry's own hash recomputed: the next entry no longer links to it.
        let mut stored = intact.clone();
        stored[2].entry.time_ms += 1;
        stored[2].entry_hash = stored[2].entry.hash(&stored[2].prev_hash).expect("hashes");
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Link { seq: 4 }));

        // Removed.
        let mut stored = intact.clone();
        stored.remove(2);
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Sequence { expected: 3, found: 4 }));

        // Removed, with the later entries renumbered to hide it.
        let mut stored = intact.clone();
        stored.remove(2);
        stored[2].entry.seq = 3;
        stored[3].entry.seq = 4;
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Link { seq: 3 }));

        // Added.
        let mut stored = intact.clone();
        stored.insert(2, intact[2].clone());
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Sequence { expected: 4, found: 3 }));

        // Reordered.
        let mut stored = intact.clone();
        stored.swap(1, 2);
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Sequence { expected: 2, found: 3 }));

        // The last entry removed: the chain still verifies, and only the anchor shows it (Q-17, R-10).
        let mut stored = intact.clone();
        stored.pop();
        let (count, head) = verify_chain(&tenant, &stored).expect("a shorter chain is still a chain");
        assert_eq!(count, 4);
        assert_ne!(head, intact[4].entry_hash);

        // An entry from another tenant's chain.
        let mut stored = intact;
        stored[0].entry.chain = AuditChain::Tenant(id(7));
        assert_eq!(verify_chain(&tenant, &stored), Err(ChainError::Entry { seq: 1 }));
    }
}
