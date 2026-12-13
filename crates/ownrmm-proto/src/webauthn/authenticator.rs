//! Authenticator data: 32 bytes of hash, one byte of flags, four of counter, and exactly what the flags call
//! for after them (OA-50 to OA-54, OA-63).

use std::fmt;

use serde_json::{Map, Value};

use super::cbor::{self, Entry, Item, Key};
use super::{AUTHENTICATOR_DATA_MIN_BYTES, CREDENTIAL_ID_BYTES, Reason};

/// User present (bit 0).
const UP: u8 = 0x01;
/// User verified (bit 2).
const UV: u8 = 0x04;
/// Backup eligible (bit 3).
const BE: u8 = 0x08;
/// Backed up (bit 4).
const BS: u8 = 0x10;
/// Attested credential data follows (bit 6).
const AT: u8 = 0x40;
/// Extension data follows (bit 7).
const ED: u8 = 0x80;
/// The two reserved bits (bits 1 and 5).
const RESERVED: u8 = 0x22;
/// The AAGUID, which is not used, and the two bytes of the credential id's length.
const AAGUID_BYTES: usize = 16;

/// Which ceremony the authenticator data is read for.
#[derive(Clone, Copy)]
pub enum Expect<'a> {
    /// An assertion: no attested data (OA-51).
    Assertion,
    /// A registration: attested data, whose credential id must be the request's `rawId` (OA-63).
    Registration {
        /// The request's `rawId`, decoded.
        raw_id: &'a [u8],
    },
}

impl fmt::Debug for Expect<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Assertion => f.write_str("Assertion"),
            Self::Registration { raw_id } => f.debug_struct("Registration").field("raw_id_len", &raw_id.len()).finish(),
        }
    }
}

/// The attested credential data of a registration (OA-63).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attested<'a> {
    credential_id: &'a [u8],
    public_key: &'a [u8],
}

impl<'a> Attested<'a> {
    /// The credential id: 1 to 1,023 bytes, and the request's `rawId`.
    #[must_use]
    pub fn credential_id(&self) -> &'a [u8] {
        self.credential_id
    }

    /// The credential public key, as the bytes that arrived: exactly one well-formed CBOR item, and not yet
    /// judged as a key. [`super::CoseKey::read`] does that (OA-65).
    #[must_use]
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
}

impl fmt::Debug for Attested<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attested")
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

/// Authenticator data that passed OA-50 to OA-53's first check.
///
/// A value of this type says that the user was present and verified: one that says otherwise cannot be read,
/// so nothing downstream can forget to ask (OA-2, OA-52).
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatorData<'a> {
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
    attested: Option<Attested<'a>>,
    extensions: Vec<Entry<'a>>,
}

impl fmt::Debug for AuthenticatorData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatorData")
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("attested", &self.attested)
            .field("extensions", &self.extensions.len())
            .finish()
    }
}

impl<'a> AuthenticatorData<'a> {
    /// Reads authenticator data, in the order of OA-50 to OA-53 and OA-63.
    ///
    /// # Errors
    ///
    /// The first of these that fails:
    ///
    /// 1. fewer than 37 bytes: [`Reason::Encoding`];
    /// 2. the first 32 bytes are not `rp_id_hash`: [`Reason::RpId`];
    /// 3. a reserved flag is set, or AT is set in an assertion or clear in a registration:
    ///    [`Reason::Flags`];
    /// 4. the bytes after the 37th are not exactly what AT and ED call for: [`Reason::Encoding`], except
    ///    that a credential public key that is not one well-formed CBOR item, cut short or missing
    ///    included, is [`Reason::Key`];
    /// 5. UP is clear: [`Reason::UserPresence`];
    /// 6. UV is clear: [`Reason::UserVerification`];
    /// 7. BS is set with BE clear: [`Reason::BackupFlags`];
    /// 8. in a registration, the credential id is not `raw_id`: [`Reason::Encoding`].
    pub fn read(bytes: &'a [u8], rp_id_hash: &[u8; 32], expect: Expect<'_>) -> Result<Self, Reason> {
        if bytes.len() < AUTHENTICATOR_DATA_MIN_BYTES {
            return Err(Reason::Encoding);
        }
        let (hash, rest) = bytes.split_first_chunk::<32>().ok_or(Reason::Encoding)?;
        let (&flags, rest) = rest.split_first().ok_or(Reason::Encoding)?;
        let (counter, mut rest) = rest.split_first_chunk::<4>().ok_or(Reason::Encoding)?;
        if hash != rp_id_hash {
            return Err(Reason::RpId);
        }
        let registering = matches!(expect, Expect::Registration { .. });
        if flags & RESERVED != 0 || (flags & AT != 0) != registering {
            return Err(Reason::Flags);
        }

        let mut attested = None;
        if registering {
            // 16 bytes of AAGUID, the credential id's length in two bytes, the credential id, and the key.
            let (_aaguid, after) = rest.split_at_checked(AAGUID_BYTES).ok_or(Reason::Encoding)?;
            let (length, after) = after.split_first_chunk::<2>().ok_or(Reason::Encoding)?;
            let length = usize::from(u16::from_be_bytes(*length));
            if !(1..=CREDENTIAL_ID_BYTES).contains(&length) {
                return Err(Reason::Encoding);
            }
            let (credential_id, after) = after.split_at_checked(length).ok_or(Reason::Encoding)?;
            // The key is one CBOR item, and where it ends is where that item ends, whatever the item is.
            let (_, after_key) = cbor::read_one(after).map_err(|_| Reason::Key)?;
            let key_bytes = after.len().checked_sub(after_key.len()).ok_or(Reason::Key)?;
            let public_key = after.get(..key_bytes).ok_or(Reason::Key)?;
            attested = Some(Attested { credential_id, public_key });
            rest = after_key;
        }

        let mut extensions = Vec::new();
        if flags & ED != 0 {
            // Exactly one map with at least one entry.
            match cbor::read_one(rest) {
                Ok((Item::Map(entries), after)) if !entries.is_empty() => {
                    extensions = entries;
                    rest = after;
                }
                _ => return Err(Reason::Encoding),
            }
        }
        // The data describes its own length, and a byte it does not describe is not ignored.
        if !rest.is_empty() {
            return Err(Reason::Encoding);
        }

        if flags & UP == 0 {
            return Err(Reason::UserPresence);
        }
        if flags & UV == 0 {
            return Err(Reason::UserVerification);
        }
        if flags & BS != 0 && flags & BE == 0 {
            return Err(Reason::BackupFlags);
        }
        if let (Expect::Registration { raw_id }, Some(attested)) = (expect, &attested)
            && attested.credential_id != raw_id
        {
            return Err(Reason::Encoding);
        }

        Ok(Self {
            sign_count: u32::from_be_bytes(*counter),
            backup_eligible: flags & BE != 0,
            backup_state: flags & BS != 0,
            attested,
            extensions,
        })
    }

    /// The signature counter.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Whether the credential is backup eligible (BE). Set once, at registration (OA-53).
    #[must_use]
    pub fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }

    /// Whether the credential is backed up now (BS). Never set without [`Self::backup_eligible`].
    #[must_use]
    pub fn backup_state(&self) -> bool {
        self.backup_state
    }

    /// The attested credential data: there for a registration, and never for an assertion.
    #[must_use]
    pub fn attested(&self) -> Option<&Attested<'a>> {
        self.attested.as_ref()
    }

    /// Judges the extension outputs: the authenticator's, which this data holds, and the client's, which
    /// the request's `clientExtensionResults` holds (OA-54). The server asks for no extension.
    ///
    /// # Errors
    ///
    /// [`Reason::Extension`] for any output in an assertion, and in a registration for any but the
    /// authenticator output `credProtect` with the value 1, 2 or 3 and the client output `credProps`, an
    /// object whose only member, if any, is the boolean `rk`.
    pub fn check_extensions(&self, client_extension_results: &Map<String, Value>) -> Result<(), Reason> {
        let registering = self.attested.is_some();
        let from_authenticator = self.extensions.iter().all(|entry| {
            registering && entry.key == Key::Text("credProtect") && matches!(entry.value, Item::Int(1..=3))
        });
        let from_client = client_extension_results.iter().all(|(name, value)| {
            let Value::Object(members) = value else { return false };
            registering
                && name == "credProps"
                && members.iter().all(|(member, value)| member == "rk" && value.is_boolean())
        });
        if from_authenticator && from_client { Ok(()) } else { Err(Reason::Extension) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: [u8; 32] = [0x11; 32];

    fn data(flags: u8, counter: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = HASH.to_vec();
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    /// Attested data: an AAGUID of zeros, the credential id, and `key` as it is.
    fn attested(id: &[u8], key: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 16];
        out.extend_from_slice(&u16::try_from(id.len()).expect("a short id").to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(key);
        out
    }

    fn assertion(bytes: &[u8]) -> Result<AuthenticatorData<'_>, Reason> {
        AuthenticatorData::read(bytes, &HASH, Expect::Assertion)
    }

    fn registration<'a>(bytes: &'a [u8], raw_id: &[u8]) -> Result<AuthenticatorData<'a>, Reason> {
        AuthenticatorData::read(bytes, &HASH, Expect::Registration { raw_id })
    }

    fn no_client_outputs() -> Map<String, Value> {
        Map::new()
    }

    fn client_outputs(json: &str) -> Map<String, Value> {
        serde_json::from_str(json).expect("an object")
    }

    #[test]
    fn oa_50_to_oa_53_an_assertions_data_is_read() {
        let bytes = data(UP | UV, 7, &[]);
        let read = assertion(&bytes).expect("read");
        assert_eq!(read.sign_count(), 7);
        assert!(!read.backup_eligible() && !read.backup_state());
        assert!(read.attested().is_none());
        assert_eq!(read.check_extensions(&no_client_outputs()), Ok(()));

        let bytes = data(UP | UV | BE | BS, u32::MAX, &[]);
        let read = assertion(&bytes).expect("read");
        assert_eq!(read.sign_count(), u32::MAX);
        assert!(read.backup_eligible() && read.backup_state());
        let bytes = data(UP | UV | BE, 0, &[]);
        let read = assertion(&bytes).expect("read");
        assert!(read.backup_eligible() && !read.backup_state());
    }

    #[test]
    fn oa_50_to_oa_53_the_checks_run_in_the_rules_order() {
        // Each line has every later fault as well, and is refused for the first.
        let short = &data(0, 0, &[])[..36];
        assert_eq!(AuthenticatorData::read(short, &[0x22; 32], Expect::Assertion).err(), Some(Reason::Encoding));
        let everything_wrong = data(RESERVED | AT | ED, 0, &[0xff]);
        assert_eq!(
            AuthenticatorData::read(&everything_wrong, &[0x22; 32], Expect::Assertion).err(),
            Some(Reason::RpId)
        );
        assert_eq!(assertion(&everything_wrong).err(), Some(Reason::Flags));
        assert_eq!(assertion(&data(0x02, 0, &[0xff])).err(), Some(Reason::Flags));
        assert_eq!(assertion(&data(0x20, 0, &[0xff])).err(), Some(Reason::Flags));
        assert_eq!(assertion(&data(AT, 0, &[0xff])).err(), Some(Reason::Flags));
        assert_eq!(registration(&data(0, 0, &[0xff]), b"id").err(), Some(Reason::Flags));
        // The structure before presence, presence before verification, verification before the backup
        // flags.
        assert_eq!(assertion(&data(BS, 0, &[0xff])).err(), Some(Reason::Encoding));
        assert_eq!(assertion(&data(BS, 0, &[])).err(), Some(Reason::UserPresence));
        assert_eq!(assertion(&data(UP | BS, 0, &[])).err(), Some(Reason::UserVerification));
        assert_eq!(assertion(&data(UV | BS, 0, &[])).err(), Some(Reason::UserPresence));
        assert_eq!(assertion(&data(UP | UV | BS, 0, &[])).err(), Some(Reason::BackupFlags));
    }

    #[test]
    fn oa_51_what_follows_the_counter_is_exactly_what_the_flags_call_for() {
        // ED without data, with something that is not a map, with an empty map, and with a byte after.
        assert_eq!(assertion(&data(UP | UV | ED, 0, &[])).err(), Some(Reason::Encoding));
        assert_eq!(assertion(&data(UP | UV | ED, 0, &[0x01])).err(), Some(Reason::Encoding));
        assert_eq!(assertion(&data(UP | UV | ED, 0, &[0xa0])).err(), Some(Reason::Encoding));
        assert_eq!(assertion(&data(UP | UV | ED, 0, &[0xa1, 0x01, 0x02, 0x00])).err(), Some(Reason::Encoding));
        // Extension data without ED.
        assert_eq!(assertion(&data(UP | UV, 0, &[0xa1, 0x01, 0x02])).err(), Some(Reason::Encoding));
        // With ED and one map the data is read, and OA-54 then refuses it in an assertion.
        let bytes = data(UP | UV | ED, 0, &[0xa1, 0x01, 0x02]);
        let read = assertion(&bytes).expect("the structure is whole");
        assert_eq!(read.check_extensions(&no_client_outputs()), Err(Reason::Extension));
    }

    #[test]
    fn oa_63_attested_data_is_read_and_the_key_is_one_cbor_item() {
        let key = [0xa1, 0x03, 0x26];
        let bytes = data(UP | UV | AT, 1, &attested(b"credential", &key));
        let read = registration(&bytes, b"credential").expect("read");
        let attested_data = read.attested().expect("attested data");
        assert_eq!(attested_data.credential_id(), b"credential");
        assert_eq!(attested_data.public_key(), key);
        assert_eq!(read.sign_count(), 1);

        // The id is not the request's: `encoding`, after the flags' checks.
        assert_eq!(registration(&bytes, b"another").err(), Some(Reason::Encoding));
        let unverified = data(UP | AT, 1, &attested(b"credential", &key));
        assert_eq!(registration(&unverified, b"another").err(), Some(Reason::UserVerification));

        // An id of no bytes and one of 1,024; data cut short in the AAGUID, in the length and in the id.
        assert_eq!(registration(&data(UP | UV | AT, 0, &attested(b"", &key)), b"").err(), Some(Reason::Encoding));
        let long = vec![7; 1024];
        assert_eq!(registration(&data(UP | UV | AT, 0, &attested(&long, &key)), &long).err(), Some(Reason::Encoding));
        let longest = vec![7; 1023];
        assert!(registration(&data(UP | UV | AT, 0, &attested(&longest, &key)), &longest).is_ok());
        let whole = attested(b"credential", &key);
        for cut in [0, 15, 16, 17, 18, 27] {
            let bytes = data(UP | UV | AT, 0, &whole[..cut]);
            assert_eq!(registration(&bytes, b"credential").err(), Some(Reason::Encoding), "cut at {cut}");
        }

        // A key that is missing, cut short or not CBOR is `key`, before presence is judged.
        for key in [&[][..], &[0xa1, 0x03], &[0xff], &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0]] {
            let bytes = data(AT, 0, &attested(b"credential", key));
            assert_eq!(registration(&bytes, b"credential").err(), Some(Reason::Key), "{key:02x?}");
        }
        // A byte after the key, with and without ED.
        let mut trailing = attested(b"credential", &key);
        trailing.push(0x00);
        assert_eq!(registration(&data(UP | UV | AT, 0, &trailing), b"credential").err(), Some(Reason::Encoding));
        assert_eq!(registration(&data(UP | UV | AT | ED, 0, &trailing), b"credential").err(), Some(Reason::Encoding));
    }

    #[test]
    fn oa_54_an_assertion_has_no_extension_output_and_a_registration_two() {
        let plain = data(UP | UV, 0, &[]);
        let plain = assertion(&plain).expect("read");
        assert_eq!(plain.check_extensions(&client_outputs(r#"{"credProps":{"rk":true}}"#)), Err(Reason::Extension));
        assert_eq!(plain.check_extensions(&client_outputs(r#"{"appid":false}"#)), Err(Reason::Extension));

        let key = [0xa1, 0x03, 0x26];
        let with = |extensions: &[u8]| {
            let mut tail = attested(b"id", &key);
            tail.extend_from_slice(extensions);
            data(UP | UV | AT | ED, 0, &tail)
        };
        // {"credProtect": 2}
        let cred_protect = |value: u8| {
            let mut map = vec![0xa1, 0x6b];
            map.extend_from_slice(b"credProtect");
            map.push(value);
            map
        };
        for value in [1, 2, 3] {
            let bytes = with(&cred_protect(value));
            let read = registration(&bytes, b"id").expect("read");
            assert_eq!(read.check_extensions(&no_client_outputs()), Ok(()));
            for accepted in [r#"{"credProps":{}}"#, r#"{"credProps":{"rk":true}}"#, r#"{"credProps":{"rk":false}}"#] {
                assert_eq!(read.check_extensions(&client_outputs(accepted)), Ok(()), "{accepted}");
            }
            for refused in [
                r#"{"credProps":{"rk":1}}"#,
                r#"{"credProps":{"rk":null}}"#,
                r#"{"credProps":{"rk":true,"other":true}}"#,
                r#"{"credProps":true}"#,
                r#"{"credProps":null}"#,
                r#"{"credProps":[]}"#,
                r#"{"credProps":{},"appid":true}"#,
                r#"{"largeBlob":{}}"#,
            ] {
                assert_eq!(read.check_extensions(&client_outputs(refused)), Err(Reason::Extension), "{refused}");
            }
        }
        // credProtect 0 and 4, as text, as a boolean; another extension; credProtect beside another; and
        // credProtect after a byte order mark, which is another name.
        let mut hmac_secret = vec![0xa1, 0x6b];
        hmac_secret.extend_from_slice(b"hmac-secret");
        hmac_secret.push(0xf5);
        let mut two = vec![0xa2, 0x61, b'x', 0x01, 0x6b];
        two.extend_from_slice(b"credProtect");
        two.push(0x02);
        let mut marked = vec![0xa1, 0x6e, 0xef, 0xbb, 0xbf];
        marked.extend_from_slice(b"credProtect");
        marked.push(0x02);
        let refused =
            [cred_protect(0x00), cred_protect(0x04), cred_protect(0x20), cred_protect(0xf5), hmac_secret, two, marked];
        for extensions in refused {
            let bytes = with(&extensions);
            let read = registration(&bytes, b"id").expect("the structure is whole");
            assert_eq!(read.check_extensions(&no_client_outputs()), Err(Reason::Extension));
        }
    }

    #[test]
    fn pr_144_debug_output_shows_sizes_and_flags_only() {
        let key = [0xa1, 0x03, 0x26];
        let bytes = data(UP | UV | AT, 9, &attested(b"credential", &key));
        let read = registration(&bytes, b"credential").expect("read");
        assert_eq!(
            format!("{read:?}"),
            "AuthenticatorData { sign_count: 9, backup_eligible: false, backup_state: false, \
             attested: Some(Attested { credential_id_len: 10, public_key_len: 3 }), extensions: 0 }"
        );
        assert_eq!(format!("{:?}", Expect::Registration { raw_id: b"credential" }), "Registration { raw_id_len: 10 }");
    }
}
