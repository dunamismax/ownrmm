//! The file that holds an operator's key or a tenant root key, on the PC of whoever it belongs to
//! (`docs/spec/signed-intent.md`, SI-43). The server never has one.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ownrmm_proto::encoding::{FixedBytes, Id, b64_decode, b64_encode};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::sign::{KeyFamily, PublicKey, SigningKey};
use zeroize::Zeroizing;

use super::{CredentialError, MAX_STORED_PARAMS, NONCE_BYTES, PASSWORD_BYTES, PasswordParams, SALT_BYTES, argon2id};

/// What a new key file asks of Argon2id: 256 MiB, 3 passes and 4 lanes. It is four times the memory of a sign-in's
/// hash, because whoever has the file can try passphrases with nobody counting.
pub const KEY_FILE_PARAMS: PasswordParams = PasswordParams { memory_kib: 262_144, passes: 3, lanes: 4 };

const FORMAT: i64 = 1;
const FILE_BYTES: usize = 4 * 1024;
const SEED_BYTES: usize = 32;

/// Whose key a file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileKind {
    /// An operator's key, which signs statements about scripts.
    Operator,
    /// A tenant's root key, which signs that tenant's key lists and nothing for another tenant (SI-4).
    TenantRoot {
        /// The tenant.
        tenant_id: Id,
    },
    /// A release key, which signs what every agent installs and belongs to no tenant (`PR-98`, Q-9).
    Release,
}

impl KeyFileKind {
    const fn name(&self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::TenantRoot { .. } => "tenant_root",
            Self::Release => "release",
        }
    }

    const fn family(&self) -> KeyFamily {
        match self {
            Self::Operator => KeyFamily::Operator,
            Self::TenantRoot { .. } => KeyFamily::TenantRoot,
            Self::Release => KeyFamily::Release,
        }
    }

    const fn tenant_id(&self) -> Option<&Id> {
        match self {
            Self::Operator | Self::Release => None,
            Self::TenantRoot { tenant_id } => Some(tenant_id),
        }
    }
}

/// A private key, sealed under a passphrase. What it says in the clear is bound to the seal.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFile {
    kind: KeyFileKind,
    public_key: PublicKey,
    params: PasswordParams,
    salt: [u8; SALT_BYTES],
    nonce: [u8; NONCE_BYTES],
    sealed: Vec<u8>,
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile")
            .field("kind", &self.kind)
            .field("key_id", &self.public_key.key_id())
            .finish_non_exhaustive()
    }
}

impl KeyFile {
    /// Seals the key whose seed is `seed`. The seed, the salt and the nonce are random bytes that the caller drew.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Password`] for a passphrase outside [`PASSWORD_BYTES`] or a cost Argon2 refuses.
    pub fn seal(
        kind: KeyFileKind,
        seed: &[u8; SEED_BYTES],
        passphrase: &[u8],
        salt: [u8; SALT_BYTES],
        nonce: [u8; NONCE_BYTES],
        params: PasswordParams,
    ) -> Result<Self, CredentialError> {
        if !PASSWORD_BYTES.contains(&passphrase.len()) {
            return Err(CredentialError::Password);
        }
        let public_key = SigningKey::from_seed(kind.family(), seed).public_key();
        let mut file = Self { kind, public_key, params, salt, nonce, sealed: Vec::new() };
        let cipher = file.cipher(passphrase)?;
        file.sealed = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: seed, aad: &file.bound_to() })
            .map_err(|_| CredentialError::Sealed)?;
        Ok(file)
    }

    /// Opens the key. It takes Argon2id's time and memory, by design.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Sealed`] for a wrong passphrase, and for a file of which anything was changed: the two
    /// cannot be told apart.
    pub fn open(&self, passphrase: &[u8]) -> Result<SigningKey, CredentialError> {
        if !PASSWORD_BYTES.contains(&passphrase.len()) {
            return Err(CredentialError::Sealed);
        }
        // `Zeroizing` wipes in a way that the compiler does not take out.
        let seed = self
            .cipher(passphrase)?
            .decrypt(&XNonce::from(self.nonce), Payload { msg: &self.sealed, aad: &self.bound_to() })
            .map(Zeroizing::new)
            .map_err(|_| CredentialError::Sealed)?;
        let key = <&[u8; SEED_BYTES]>::try_from(seed.as_slice())
            .map(|seed| SigningKey::from_seed(self.kind.family(), seed))
            .map_err(|_| CredentialError::Sealed);
        key.and_then(|key| if key.public_key() == self.public_key { Ok(key) } else { Err(CredentialError::Sealed) })
    }

    fn cipher(&self, passphrase: &[u8]) -> Result<XChaCha20Poly1305, CredentialError> {
        let key = Zeroizing::new(argon2id(self.params, passphrase, &self.salt).ok_or(CredentialError::Password)?);
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CredentialError::Sealed)
    }

    /// Whose key it is.
    #[must_use]
    pub const fn kind(&self) -> &KeyFileKind {
        &self.kind
    }

    /// Its public half.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Everything of the file but the sealed bytes, with a name in front that no other seal of OwnRMM has.
    fn bound_to(&self) -> Vec<u8> {
        let mut bound = b"ownrmm.v1.key-file\0".to_vec();
        bound.extend_from_slice(&json::to_canonical(&Value::Object(self.members())));
        bound
    }

    fn members(&self) -> std::collections::BTreeMap<String, Value> {
        let text = |value: String| Value::Str(value);
        let mut members = std::collections::BTreeMap::from([
            ("format".to_owned(), Value::Int(FORMAT)),
            ("kind".to_owned(), text(self.kind.name().to_owned())),
            ("public_key".to_owned(), text(b64_encode(&self.public_key.to_bytes()))),
            ("memory_kib".to_owned(), Value::Int(i64::from(self.params.memory_kib))),
            ("passes".to_owned(), Value::Int(i64::from(self.params.passes))),
            ("lanes".to_owned(), Value::Int(i64::from(self.params.lanes))),
            ("salt".to_owned(), text(b64_encode(&self.salt))),
            ("nonce".to_owned(), text(b64_encode(&self.nonce))),
        ]);
        if let Some(tenant_id) = self.kind.tenant_id() {
            members.insert("tenant_id".to_owned(), text(tenant_id.as_str().to_owned()));
        }
        members
    }

    /// The file's text: one line of JSON.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut members = self.members();
        members.insert("sealed".to_owned(), Value::Str(b64_encode(&self.sealed)));
        String::from_utf8(json::to_canonical(&Value::Object(members))).unwrap_or_default()
    }

    /// Reads a file's text, and refuses one that asks for more work than [`MAX_STORED_PARAMS`] before doing any.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Keys`] for anything that [`KeyFile::to_text`] would not have written.
    pub fn parse(text: &str) -> Result<Self, CredentialError> {
        Self::read(text).ok_or(CredentialError::Keys)
    }

    fn read(text: &str) -> Option<Self> {
        let text = text.trim_ascii();
        let Value::Object(members) = json::parse(text.as_bytes(), FILE_BYTES).ok()? else { return None };
        let string = |name: &str| match members.get(name) {
            Some(Value::Str(value)) => Some(value.as_str()),
            _ => None,
        };
        let number = |name: &str| match members.get(name) {
            Some(Value::Int(value)) => u32::try_from(*value).ok(),
            _ => None,
        };
        let kind = match string("kind")? {
            "operator" => KeyFileKind::Operator,
            "release" => KeyFileKind::Release,
            "tenant_root" => KeyFileKind::TenantRoot { tenant_id: Id::parse(string("tenant_id")?).ok()? },
            _ => return None,
        };
        let params =
            PasswordParams { memory_kib: number("memory_kib")?, passes: number("passes")?, lanes: number("lanes")? };
        if params.memory_kib > MAX_STORED_PARAMS.memory_kib
            || params.passes > MAX_STORED_PARAMS.passes
            || params.lanes > MAX_STORED_PARAMS.lanes
        {
            return None;
        }
        let public_key = fixed::<32>(string("public_key")?)?;
        let file = Self {
            public_key: PublicKey::from_bytes(kind.family(), &public_key).ok()?,
            kind,
            params,
            salt: fixed(string("salt")?)?,
            nonce: fixed(string("nonce")?)?,
            sealed: b64_decode(string("sealed")?, SEED_BYTES + 16).ok()?,
        };
        // Writing it again settles the rest: the format, and a member nobody knows.
        (file.to_text() == text).then_some(file)
    }
}

fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = <[u8; N]>::try_from(b64_decode(text, N).ok()?).ok()?;
    Some(FixedBytes(bytes).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small, so that the tests are quick. [`KEY_FILE_PARAMS`] is the tool's.
    const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };
    const PASSPHRASE: &[u8] = b"correct horse battery";

    fn file(kind: KeyFileKind) -> KeyFile {
        KeyFile::seal(kind, &[7; 32], PASSPHRASE, [1; 16], [2; 24], QUICK).expect("sealed")
    }

    fn root() -> KeyFileKind {
        KeyFileKind::TenantRoot { tenant_id: Id::from_bytes([9; 16]) }
    }

    #[test]
    fn si_43_a_key_file_opens_with_its_passphrase_and_no_other() {
        for kind in [KeyFileKind::Operator, root(), KeyFileKind::Release] {
            let file = file(kind.clone());
            let text = file.to_text();
            let read = KeyFile::parse(&text).expect("read");
            assert_eq!(read, file);
            assert_eq!(read.kind(), &kind);
            let key = read.open(PASSPHRASE).expect("opens");
            assert_eq!(key.public_key(), SigningKey::from_seed(kind.family(), &[7; 32]).public_key());
            for wrong in [b"correct horse batterz".as_slice(), b"", b"short", &[b'x'; 200]] {
                assert_eq!(read.open(wrong).err(), Some(CredentialError::Sealed));
            }
            // Neither the text nor `Debug` shows the seed.
            assert!(!text.contains(&b64_encode(&[7; 32])));
            assert!(!format!("{read:?}").contains("sealed"));
        }
        assert_eq!(
            KeyFile::seal(root(), &[7; 32], b"eleven bytes", [1; 16], [2; 24], QUICK).err(),
            None,
            "twelve bytes are enough"
        );
        assert_eq!(
            KeyFile::seal(root(), &[7; 32], b"11 bytes...", [1; 16], [2; 24], QUICK).err(),
            Some(CredentialError::Password)
        );
    }

    #[test]
    fn si_43_nothing_that_the_file_says_in_the_clear_can_be_changed() {
        let file = file(root());
        let text = file.to_text();
        let other = b64_encode(&SigningKey::from_seed(KeyFamily::TenantRoot, &[8; 32]).public_key().to_bytes());
        let changes = [
            (r#""lanes":1"#.to_owned(), r#""lanes":2"#.to_owned()),
            (r#""memory_kib":64"#.to_owned(), r#""memory_kib":72"#.to_owned()),
            (r#""passes":1"#.to_owned(), r#""passes":2"#.to_owned()),
            (Id::from_bytes([9; 16]).to_string(), Id::from_bytes([8; 16]).to_string()),
            (b64_encode(&file.public_key.to_bytes()), other),
            (b64_encode(&[1; 16]), b64_encode(&[3; 16])),
            (b64_encode(&[2; 24]), b64_encode(&[3; 24])),
        ];
        for (from, to) in changes {
            let changed = text.replace(&from, &to);
            assert_ne!(changed, text, "{from}");
            let read = KeyFile::parse(&changed).unwrap_or_else(|_| panic!("{from}: still a key file"));
            assert_eq!(read.open(PASSPHRASE).err(), Some(CredentialError::Sealed), "{from}");
        }
    }

    #[test]
    fn si_43_a_file_that_is_not_one_or_asks_for_too_much_is_refused_before_any_work() {
        let text = file(KeyFileKind::Operator).to_text();
        let refused = [
            String::new(),
            "{}".to_owned(),
            text.replace(r#""format":1"#, r#""format":2"#),
            text.replace("operator", "releases"),
            text.replace("operator", "tenant_root"),
            text.replace(r#""memory_kib":64"#, r#""memory_kib":1048577"#),
            text.replace(r#""passes":1"#, r#""passes":17"#),
            text.replace(r#""lanes":1"#, r#""lanes":17"#),
            text.replace(r#""format":1"#, r#""extra":1,"format":1"#),
            format!("{text} {text}"),
        ];
        for text in refused {
            assert_eq!(KeyFile::parse(&text).err(), Some(CredentialError::Keys), "{text}");
        }
        assert!(KeyFile::parse(&format!("{text}\r\n")).is_ok(), "an editor's line end does no harm");
    }

    #[test]
    fn pr_98_a_file_of_one_kind_never_opens_as_another() {
        let tenant = format!(r#","tenant_id":"{}""#, Id::from_bytes([9; 16]));
        let release = file(KeyFileKind::Release).to_text();
        assert!(!release.contains("tenant_id"));
        // The kind is bound to the seal, so whoever renames it has a file that opens with no passphrase.
        let as_operator = release.replace(r#""release""#, r#""operator""#);
        let as_root = release.replace(r#""release""#, r#""tenant_root""#).replacen('}', &format!("{tenant}}}"), 1);
        let from_operator = file(KeyFileKind::Operator).to_text().replace(r#""operator""#, r#""release""#);
        let from_root = file(root()).to_text().replace(r#""tenant_root""#, r#""release""#).replace(&tenant, "");
        for (renamed, kind) in [
            (as_operator, KeyFileKind::Operator),
            (as_root, root()),
            (from_operator, KeyFileKind::Release),
            (from_root, KeyFileKind::Release),
        ] {
            let read = KeyFile::parse(&renamed).unwrap_or_else(|_| panic!("still a key file: {renamed}"));
            assert_eq!(read.kind(), &kind);
            assert_eq!(read.open(PASSPHRASE).err(), Some(CredentialError::Sealed), "{kind:?}");
        }
    }

    #[test]
    fn si_43_the_tools_own_cost_works() {
        let file = KeyFile::seal(KeyFileKind::Operator, &[7; 32], PASSPHRASE, [1; 16], [2; 24], KEY_FILE_PARAMS)
            .expect("sealed");
        assert_eq!((KEY_FILE_PARAMS.memory_kib, KEY_FILE_PARAMS.passes, KEY_FILE_PARAMS.lanes), (262_144, 3, 4));
        assert!(KeyFile::parse(&file.to_text()).expect("read").open(PASSPHRASE).is_ok());
    }
}
