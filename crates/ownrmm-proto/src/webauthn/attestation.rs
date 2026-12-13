//! The attestation object of a registration, and the shape of its statement (OA-63, OA-66).

use std::fmt;

use super::Reason;
use super::cbor::{self, Entry, Item, Key};
use crate::api::PasskeyAlgorithm;

/// An attestation object: one CBOR map with exactly `fmt`, `attStmt` and `authData` (OA-63).
#[derive(Clone, PartialEq, Eq)]
pub struct AttestationObject<'a> {
    format: &'a str,
    statement: Vec<Entry<'a>>,
    authenticator_data: &'a [u8],
}

impl fmt::Debug for AttestationObject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestationObject")
            .field("format_len", &self.format.len())
            .field("statement", &self.statement.len())
            .field("authenticator_data_len", &self.authenticator_data.len())
            .finish()
    }
}

/// What an attestation statement the server accepts says (OA-66).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Statement<'a> {
    /// `fmt` is `none` and the statement is empty: nothing to verify.
    None,
    /// `fmt` is `packed` and the statement is exactly `alg` and `sig`, with the key's own algorithm: self
    /// attestation. The signature is the verifier's to check, with the new key itself, over the
    /// authenticator data and the hash of the client data.
    SelfSigned(&'a [u8]),
}

impl fmt::Debug for Statement<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::SelfSigned(signature) => write!(f, "SelfSigned({} bytes)", signature.len()),
        }
    }
}

impl<'a> AttestationObject<'a> {
    /// Reads an attestation object. Its three keys may come in any order, because WebAuthn fixes none.
    ///
    /// # Errors
    ///
    /// [`Reason::Encoding`] unless the bytes are one CBOR map by OA-64, with nothing after it, whose keys
    /// are exactly the text `fmt` (text), `attStmt` (a map) and `authData` (bytes).
    pub fn read(bytes: &'a [u8]) -> Result<Self, Reason> {
        let Ok(Item::Map(entries)) = cbor::read_whole(bytes) else { return Err(Reason::Encoding) };
        if entries.len() != 3 {
            return Err(Reason::Encoding);
        }
        let (Some(Item::Text(format)), Some(Item::Map(statement)), Some(Item::Bytes(authenticator_data))) = (
            cbor::value_of(&entries, Key::Text("fmt")),
            cbor::value_of(&entries, Key::Text("attStmt")),
            cbor::value_of(&entries, Key::Text("authData")),
        ) else {
            return Err(Reason::Encoding);
        };
        Ok(Self { format, statement: statement.clone(), authenticator_data })
    }

    /// The authenticator data inside, as the bytes that arrived: what
    /// [`super::AuthenticatorData::read`] reads and what a self attestation signs.
    #[must_use]
    pub fn authenticator_data(&self) -> &'a [u8] {
        self.authenticator_data
    }

    /// Judges the statement's shape for a key of `algorithm` (OA-66). The server asks for no attestation and
    /// holds no trust anchors.
    ///
    /// # Errors
    ///
    /// [`Reason::Attestation`] for every format but `none` and `packed`, a `none` with a statement, and a
    /// `packed` statement that is not exactly `alg`, with the key's own algorithm, and `sig`, as bytes: one
    /// with certificates included. A statement the server cannot verify is refused, not ignored.
    pub fn statement(&self, algorithm: PasskeyAlgorithm) -> Result<Statement<'a>, Reason> {
        match self.format {
            "none" if self.statement.is_empty() => Ok(Statement::None),
            "packed" if self.statement.len() == 2 => {
                let alg = cbor::value_of(&self.statement, Key::Text("alg"));
                let sig = cbor::value_of(&self.statement, Key::Text("sig"));
                match (alg, sig) {
                    (Some(Item::Int(alg)), Some(Item::Bytes(signature))) if *alg == algorithm.cose() => {
                        Ok(Statement::SelfSigned(signature))
                    }
                    _ => Err(Reason::Attestation),
                }
            }
            _ => Err(Reason::Attestation),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(out: &mut Vec<u8>, text: &str) {
        out.push(0x60 | u8::try_from(text.len()).expect("short text"));
        out.extend_from_slice(text.as_bytes());
    }

    /// `{"fmt": format, "attStmt": statement, "authData": h'0102'}`, with `statement` as CBOR.
    fn object(format: &str, statement: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa3];
        text(&mut out, "fmt");
        text(&mut out, format);
        text(&mut out, "attStmt");
        out.extend_from_slice(statement);
        text(&mut out, "authData");
        out.extend_from_slice(&[0x42, 0x01, 0x02]);
        out
    }

    /// `{"alg": alg, "sig": h'aabb'}`, with `alg` as CBOR.
    fn packed(alg: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa2];
        text(&mut out, "alg");
        out.extend_from_slice(alg);
        text(&mut out, "sig");
        out.extend_from_slice(&[0x42, 0xaa, 0xbb]);
        out
    }

    #[test]
    fn oa_63_the_object_is_one_map_of_exactly_three_members_in_any_order() {
        let bytes = object("none", &[0xa0]);
        let read = AttestationObject::read(&bytes).expect("read");
        assert_eq!(read.authenticator_data(), [1, 2]);
        assert_eq!(read.statement(PasskeyAlgorithm::Es256), Ok(Statement::None));

        // authData first.
        let mut reordered = vec![0xa3];
        text(&mut reordered, "authData");
        reordered.extend_from_slice(&[0x42, 0x01, 0x02]);
        text(&mut reordered, "attStmt");
        reordered.push(0xa0);
        text(&mut reordered, "fmt");
        text(&mut reordered, "none");
        assert_eq!(AttestationObject::read(&reordered).map(|read| read.authenticator_data()), Ok(&[1, 2][..]));

        // A fourth member, a member missing, a byte after, a tag, not a map, and members of other types.
        let mut four = bytes.clone();
        four[0] = 0xa4;
        text(&mut four, "x");
        four.push(0x00);
        let mut trailing = bytes.clone();
        trailing.push(0x00);
        let mut tagged = vec![0xd8, 0x18];
        tagged.extend_from_slice(&bytes);
        let mut wrong_format = vec![0xa3];
        text(&mut wrong_format, "fmt");
        wrong_format.push(0x01);
        wrong_format.extend_from_slice(&bytes[9..]);
        let mut two = vec![0xa2];
        two.extend_from_slice(&bytes[1..bytes.len() - 12]);
        for refused in [&four[..], &trailing, &tagged, &wrong_format, &two, &[0x80], &[], &object("none", &[0x80])] {
            assert_eq!(AttestationObject::read(refused).err(), Some(Reason::Encoding), "{refused:02x?}");
        }
        let mut text_data = object("none", &[0xa0]);
        let length = text_data.len();
        text_data[length - 3..].copy_from_slice(&[0x62, b'a', b'b']);
        assert_eq!(AttestationObject::read(&text_data).err(), Some(Reason::Encoding));
    }

    #[test]
    fn oa_66_none_and_self_attestation_are_the_only_statements() {
        let statement = |format: &str, statement: &[u8], algorithm| {
            let bytes = object(format, statement);
            AttestationObject::read(&bytes).expect("the object is whole").statement(algorithm).map(|read| match read {
                Statement::None => None,
                Statement::SelfSigned(signature) => Some(signature.to_vec()),
            })
        };
        let (es256, rs256) = (PasskeyAlgorithm::Es256, PasskeyAlgorithm::Rs256);
        assert_eq!(statement("none", &[0xa0], es256), Ok(None));
        assert_eq!(statement("packed", &packed(&[0x26]), es256), Ok(Some(vec![0xaa, 0xbb])));
        assert_eq!(statement("packed", &packed(&[0x39, 0x01, 0x00]), rs256), Ok(Some(vec![0xaa, 0xbb])));

        // `none` with a statement; `packed` with the other algorithm, with `alg` as text, with no
        // statement, with `x5c` beside the two and in place of `sig`; and every other format.
        assert_eq!(statement("none", &packed(&[0x26]), es256), Err(Reason::Attestation));
        assert_eq!(statement("packed", &packed(&[0x26]), rs256), Err(Reason::Attestation));
        assert_eq!(statement("packed", &packed(&[0x39, 0x01, 0x00]), es256), Err(Reason::Attestation));
        assert_eq!(statement("packed", &packed(&[0x62, b'-', b'7']), es256), Err(Reason::Attestation));
        assert_eq!(statement("packed", &[0xa0], es256), Err(Reason::Attestation));
        let mut with_certificates = packed(&[0x26]);
        with_certificates[0] = 0xa3;
        text(&mut with_certificates, "x5c");
        with_certificates.push(0x80);
        assert_eq!(statement("packed", &with_certificates, es256), Err(Reason::Attestation));
        let mut no_signature = vec![0xa2];
        text(&mut no_signature, "alg");
        no_signature.push(0x26);
        text(&mut no_signature, "x5c");
        no_signature.push(0x80);
        assert_eq!(statement("packed", &no_signature, es256), Err(Reason::Attestation));
        let mut signature_as_text = packed(&[0x26]);
        let length = signature_as_text.len();
        signature_as_text[length - 3..].copy_from_slice(&[0x62, b'a', b'b']);
        assert_eq!(statement("packed", &signature_as_text, es256), Err(Reason::Attestation));
        // Text that begins with a byte order mark is other text: nothing strips it (OA-64).
        assert_eq!(statement("\u{feff}none", &[0xa0], es256), Err(Reason::Attestation));
        assert_eq!(statement("\u{feff}packed", &packed(&[0x26]), es256), Err(Reason::Attestation));
        let mut marked_key = vec![0xa3, 0x66, 0xef, 0xbb, 0xbf, b'f', b'm', b't'];
        marked_key.extend_from_slice(&object("none", &[0xa0])[5..]);
        assert_eq!(AttestationObject::read(&marked_key).err(), Some(Reason::Encoding));
        for format in ["fido-u2f", "tpm", "android-key", "android-safetynet", "apple", "", "None", "packed "] {
            assert_eq!(statement(format, &[0xa0], es256), Err(Reason::Attestation), "{format}");
            assert_eq!(statement(format, &packed(&[0x26]), es256), Err(Reason::Attestation), "{format}");
        }
    }

    #[test]
    fn pr_144_debug_output_shows_sizes_only() {
        let bytes = object("packed", &packed(&[0x26]));
        let read = AttestationObject::read(&bytes).expect("read");
        assert_eq!(format!("{read:?}"), "AttestationObject { format_len: 6, statement: 2, authenticator_data_len: 2 }");
        assert_eq!(format!("{:?}", read.statement(PasskeyAlgorithm::Es256)), "Ok(SelfSigned(2 bytes))");
    }
}
