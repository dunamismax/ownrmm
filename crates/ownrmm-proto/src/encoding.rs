//! Byte encodings and the small value types every message is made of (PR-13 to PR-17).

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::DecodeError;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// SHA-256 of `bytes` (FIPS 180-4).
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Encodes bytes as base64url without padding (PR-13).
#[must_use]
pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let sextets = [b0 >> 2, ((b0 & 0x03) << 4) | (b1 >> 4), ((b1 & 0x0f) << 2) | (b2 >> 6), b2 & 0x3f];
        for &sextet in sextets.iter().take(chunk.len() + 1) {
            out.push(char::from(B64[usize::from(sextet)]));
        }
    }
    out
}

/// Decodes base64url without padding into at most `max_bytes` bytes (PR-13).
///
/// # Errors
///
/// [`DecodeError::BadBase64`] for padding, a character outside the alphabet, an impossible length, or a
/// final character whose unused bits are not zero, so every byte string has exactly one encoding.
/// [`DecodeError::Invalid`] when the text would decode to more than `max_bytes`; nothing is allocated then.
pub fn b64_decode(text: &str, max_bytes: usize) -> Result<Vec<u8>, DecodeError> {
    let src = text.as_bytes();
    if src.len() % 4 == 1 {
        return Err(DecodeError::BadBase64);
    }
    let decoded_len = src.len() / 4 * 3 + (src.len() % 4).saturating_sub(1);
    if decoded_len > max_bytes {
        return Err(DecodeError::Invalid);
    }
    let mut out = Vec::with_capacity(decoded_len);
    for chunk in src.chunks(4) {
        let mut sextets = [0u8; 4];
        for (slot, &byte) in sextets.iter_mut().zip(chunk) {
            *slot = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(DecodeError::BadBase64),
            };
        }
        let [s0, s1, s2, s3] = sextets;
        out.push((s0 << 2) | (s1 >> 4));
        match chunk.len() {
            2 if s1 & 0x0f != 0 => return Err(DecodeError::BadBase64),
            3 if s2 & 0x03 != 0 => return Err(DecodeError::BadBase64),
            _ => {}
        }
        if chunk.len() > 2 {
            out.push((s1 << 4) | (s2 >> 2));
        }
        if chunk.len() > 3 {
            out.push((s2 << 6) | s3);
        }
    }
    Ok(out)
}

/// Encodes bytes as lowercase hexadecimal (PR-14).
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Fails with [`DecodeError::Invalid`] unless `text` is at most `max_bytes` bytes long.
pub(crate) fn text_within(text: &str, max_bytes: usize) -> Result<(), DecodeError> {
    if text.len() <= max_bytes { Ok(()) } else { Err(DecodeError::Invalid) }
}

/// Fails with [`DecodeError::Invalid`] unless `condition` holds.
pub(crate) fn require(condition: bool) -> Result<(), DecodeError> {
    if condition { Ok(()) } else { Err(DecodeError::Invalid) }
}

/// Whether `text` is 1 to `max` characters, each accepted by `allowed`.
pub(crate) fn is_name(text: &str, max: usize, allowed: impl Fn(u8) -> bool) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(allowed)
}

/// A SHA-256 digest, written as 64 lowercase hexadecimal characters (PR-14).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Hex(pub [u8; 32]);

impl Sha256Hex {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(sha256(bytes))
    }

    /// Reads 64 lowercase hexadecimal characters.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text, an uppercase digit included.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let src = text.as_bytes();
        if src.len() != 64 {
            return Err(DecodeError::Invalid);
        }
        let mut out = [0u8; 32];
        for (slot, pair) in out.iter_mut().zip(src.chunks(2)) {
            let high = pair.first().copied().and_then(hex_digit).ok_or(DecodeError::Invalid)?;
            let low = pair.get(1).copied().and_then(hex_digit).ok_or(DecodeError::Invalid)?;
            *slot = (high << 4) | low;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.0))
    }
}

impl fmt::Debug for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Hex({self})")
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(|_| D::Error::custom("not a SHA-256 digest"))
    }
}

/// Bytes of any length, written as base64url without padding (PR-13). The limit for a member is checked by
/// the message that holds it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Bytes(pub Vec<u8>);

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the content: it can be script input or output.
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        // The text is already bounded by the message's own size limit.
        b64_decode(&text, usize::MAX).map(Self).map_err(|_| D::Error::custom("not base64url"))
    }
}

/// Exactly `N` bytes, written as base64url without padding: a key, a signature or a nonce.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FixedBytes({})", b64_encode(&self.0))
    }
}

impl<const N: usize> Serialize for FixedBytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64_encode(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for FixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = b64_decode(&text, N).map_err(|_| D::Error::custom("not base64url of the right length"))?;
        <[u8; N]>::try_from(bytes).map(Self).map_err(|_| D::Error::custom("not base64url of the right length"))
    }
}

/// An identifier: a UUID as 36 lowercase characters with hyphens (PR-16). The server creates every one; this
/// type checks the form and gives the value no other meaning.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(String);

impl Id {
    /// Reads an identifier.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] unless the text is 36 characters of lowercase hexadecimal with hyphens at
    /// positions 8, 13, 18 and 23.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let well_formed = text.len() == 36
            && text.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => hex_digit(byte).is_some(),
            });
        if well_formed { Ok(Self(text.to_owned())) } else { Err(DecodeError::Invalid) }
    }

    /// Writes 16 bytes as an identifier. The caller supplies the bytes; a pure crate has no random source.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let hex = hex_encode(&bytes);
        let part = |range: std::ops::Range<usize>| hex.get(range).unwrap_or_default();
        Self(format!("{}-{}-{}-{}-{}", part(0..8), part(8..12), part(12..16), part(16..20), part(20..32)))
    }

    /// The identifier's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The identifier's 16 raw big-endian UUID bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut idx = 0usize;
        let mut hi: Option<u8> = None;
        for byte in self.0.bytes() {
            if byte == b'-' {
                continue;
            }
            let nibble = hex_digit(byte).unwrap_or(0);
            if let Some(high) = hi.take() {
                if let Some(slot) = out.get_mut(idx) {
                    *slot = (high << 4) | nibble;
                }
                idx += 1;
            } else {
                hi = Some(nibble);
            }
        }
        out
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.0)
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(|_| D::Error::custom("not an identifier"))
    }
}

/// A version of the agent: `MAJOR.MINOR.PATCH`, each from 0 to 65535 with no leading zero (PR-17). Versions
/// compare numerically, field by field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// The first number.
    pub major: u16,
    /// The second number.
    pub minor: u16,
    /// The third number.
    pub patch: u16,
}

impl Version {
    /// A version from its three numbers.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self { major, minor, patch }
    }

    /// Reads `MAJOR.MINOR.PATCH`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything else: a leading zero, a sign, a fourth field, a suffix.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        fn field(text: &str) -> Option<u16> {
            let plain = !text.is_empty()
                && text.len() <= 5
                && text.bytes().all(|byte| byte.is_ascii_digit())
                && (text == "0" || !text.starts_with('0'));
            if plain { text.parse().ok() } else { None }
        }
        let mut fields = text.split('.');
        let (Some(major), Some(minor), Some(patch), None) = (
            fields.next().and_then(field),
            fields.next().and_then(field),
            fields.next().and_then(field),
            fields.next(),
        ) else {
            return Err(DecodeError::Invalid);
        };
        Ok(Self { major, minor, patch })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(|_| D::Error::custom("not a version"))
    }
}

/// The operating-system families the wire can name. An agent is built for Windows alone (D-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    /// Windows 10, 11 and Server (D-26).
    Windows,
    /// macOS: a value of the wire format. No macOS agent is planned (Q-138).
    Macos,
    /// Linux: a value of the wire format. No Linux agent is planned (Q-138).
    Linux,
}

/// The processor architectures an agent is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub enum Arch {
    /// 64-bit x86.
    #[serde(rename = "x86_64")]
    X86_64,
    /// 64-bit ARM.
    #[serde(rename = "aarch64")]
    Aarch64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_fips_180_4_examples() {
        assert_eq!(
            Sha256Hex::of(b"abc").to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha256Hex::of(b"").to_string(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn pr_13_base64url_matches_the_rfc_4648_examples_without_padding() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(plain.as_bytes()), encoded);
            assert_eq!(b64_decode(encoded, 16), Ok(plain.as_bytes().to_vec()));
        }
        assert_eq!(b64_encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn pr_13_every_byte_string_has_exactly_one_encoding() {
        // Padding, the other alphabet, white space, an impossible length.
        for text in ["Zg==", "Zm8=", "+/8", "Zm 9v", "Zm9v\n", "Z"] {
            assert_eq!(b64_decode(text, 16), Err(DecodeError::BadBase64), "{text:?}");
        }
        // "Zh" would decode to "f" too, if the unused bits were ignored.
        assert_eq!(b64_decode("Zh", 16), Err(DecodeError::BadBase64));
        assert_eq!(b64_decode("Zm9", 16), Err(DecodeError::BadBase64));
        // Over the limit: refused from the length alone.
        assert_eq!(b64_decode("Zm9vYmFy", 5), Err(DecodeError::Invalid));
    }

    #[test]
    fn pr_14_a_digest_is_64_lowercase_hex_characters() {
        let text = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(Sha256Hex::parse(text).map(|digest| digest.to_string()), Ok(text.to_owned()));
        assert!(Sha256Hex::parse(&text.to_uppercase()).is_err());
        assert!(Sha256Hex::parse(&text[..63]).is_err());
        assert!(Sha256Hex::parse(&format!("{text}0")).is_err());
        assert!(Sha256Hex::parse(&text.replace('b', "g")).is_err());
    }

    #[test]
    fn pr_16_an_identifier_is_a_lowercase_uuid_with_hyphens() {
        assert!(Id::parse("0193b2c4-7e1a-7c3d-9f00-0123456789ab").is_ok());
        for text in [
            "0193B2C4-7E1A-7C3D-9F00-0123456789AB",
            "0193b2c47e1a7c3d9f000123456789ab",
            "0193b2c4-7e1a-7c3d-9f00-0123456789a",
            "0193b2c4-7e1a-7c3d-9f00-0123456789abc",
            "0193b2c4_7e1a_7c3d_9f00_0123456789ab",
            "{0193b2c4-7e1a-7c3d-9f00-0123456789ab}",
            "",
        ] {
            assert!(Id::parse(text).is_err(), "{text:?}");
        }
        let id =
            Id::from_bytes([0x01, 0x93, 0xb2, 0xc4, 0x7e, 0x1a, 0x7c, 0x3d, 0x9f, 0, 1, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(id.as_str(), "0193b2c4-7e1a-7c3d-9f00-0123456789ab");
        assert_eq!(Id::parse(id.as_str()), Ok(id));
    }

    #[test]
    fn pr_17_a_version_is_three_plain_numbers_and_compares_numerically() {
        assert_eq!(Version::parse("1.2.3"), Ok(Version::new(1, 2, 3)));
        assert_eq!(Version::parse("0.0.0"), Ok(Version::new(0, 0, 0)));
        assert_eq!(Version::parse("65535.65535.65535"), Ok(Version::new(65535, 65535, 65535)));
        for text in [
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "v1.2.3",
            "01.2.3",
            "1.02.3",
            "1.2.65536",
            "1..3",
            "1.2.+3",
            " 1.2.3",
            "1.2.3 ",
            "",
        ] {
            assert!(Version::parse(text).is_err(), "{text:?}");
        }
        assert!(Version::new(1, 10, 0) > Version::new(1, 9, 9));
        assert!(Version::new(2, 0, 0) > Version::new(1, 65535, 65535));
        assert_eq!(Version::new(1, 2, 3).to_string(), "1.2.3");
    }
}
