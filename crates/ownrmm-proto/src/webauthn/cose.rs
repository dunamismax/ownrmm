//! A credential public key: a COSE key of exactly one of two shapes (OA-65).

use std::fmt;

use super::Reason;
use super::cbor::{self, Entry, Item, Key};
use crate::api::PasskeyAlgorithm;

/// COSE's number for ES256 (RFC 9053, section 2.1).
const ES256: i64 = -7;
/// COSE's number for RS256 (RFC 8812, section 2).
const RS256: i64 = -257;
/// The prime of P-256's field, big-endian. A coordinate is less than it.
const P256_PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
/// The one public exponent an RS256 key may have: 65537.
const RSA_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];
/// The fewest and the most bits of an RS256 key's modulus.
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=4096;

impl PasskeyAlgorithm {
    /// COSE's number for the algorithm: `-7` or `-257`.
    #[must_use]
    pub const fn cose(self) -> i64 {
        match self {
            Self::Es256 => ES256,
            Self::Rs256 => RS256,
        }
    }
}

/// A credential public key that has the shape OA-65 asks for.
///
/// Reading one proves nothing about the key but its shape. Whether an ES256 key's point is on the curve is
/// the verifier's to judge, with the library that will use the key: this crate has no arithmetic for it.
#[derive(Clone, PartialEq, Eq)]
pub enum CoseKey {
    /// ES256: a point on P-256, uncompressed.
    Es256 {
        /// The x coordinate, big-endian, leading zeros kept. Less than the field's prime.
        x: [u8; 32],
        /// The y coordinate, as `x`.
        y: [u8; 32],
    },
    /// RS256: a modulus of 2,048 to 4,096 bits, with the exponent 65537.
    Rs256 {
        /// The modulus, big-endian, with no leading zero byte. Odd.
        n: Vec<u8>,
    },
}

impl fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public, but a key: the kind and the size are enough for a log.
        match self {
            Self::Es256 { .. } => f.write_str("CoseKey::Es256"),
            Self::Rs256 { n } => f.debug_struct("CoseKey::Rs256").field("modulus_len", &n.len()).finish(),
        }
    }
}

impl CoseKey {
    /// Reads a credential public key, at registration and again at every use (OA-56), as OA-65 orders its
    /// checks.
    ///
    /// # Errors
    ///
    /// [`Reason::Key`] unless the bytes are one CBOR map by OA-64 with its keys in canonical order and the
    /// label `3`. [`Reason::Algorithm`] when the value of that label is anything but `-7` or `-257`. Then
    /// [`Reason::Key`] unless the map is exactly an ES256 or an RS256 key as OA-65 lists them.
    pub fn read(bytes: &[u8]) -> Result<Self, Reason> {
        let Ok(Item::Map(entries)) = cbor::read_whole(bytes) else { return Err(Reason::Key) };
        if !cbor::in_canonical_order(&entries) {
            return Err(Reason::Key);
        }
        let alg = cbor::value_of(&entries, Key::Int(3)).ok_or(Reason::Key)?;
        match alg {
            Item::Int(ES256) => Self::es256(&entries).ok_or(Reason::Key),
            Item::Int(RS256) => Self::rs256(&entries).ok_or(Reason::Key),
            // Another number, text, or anything else: one comparison refuses every algorithm the server
            // did not offer, and nothing is inferred from the key's other members.
            _ => Err(Reason::Algorithm),
        }
    }

    /// The five labels `1`, `3`, `-1`, `-2`, `-3` and no other: `kty` 2, `crv` 1, and two coordinates of 32
    /// bytes, each less than the field's prime. The compressed form, where `y` is a boolean, is not this.
    fn es256(entries: &[Entry<'_>]) -> Option<Self> {
        let [kty, _alg, crv, x, y] = entries else { return None };
        let labels = [kty.key, crv.key, x.key, y.key];
        if labels != [Key::Int(1), Key::Int(-1), Key::Int(-2), Key::Int(-3)] {
            return None;
        }
        let (Item::Int(2), Item::Int(1), Item::Bytes(x), Item::Bytes(y)) = (&kty.value, &crv.value, &x.value, &y.value)
        else {
            return None;
        };
        let x: [u8; 32] = (*x).try_into().ok()?;
        let y: [u8; 32] = (*y).try_into().ok()?;
        (x < P256_PRIME && y < P256_PRIME).then_some(Self::Es256 { x, y })
    }

    /// The four labels `1`, `3`, `-1`, `-2` and no other: `kty` 3, a modulus with no leading zero byte, odd,
    /// of 2,048 to 4,096 bits, and the exponent `01 00 01`.
    fn rs256(entries: &[Entry<'_>]) -> Option<Self> {
        let [kty, _alg, n, e] = entries else { return None };
        if [kty.key, n.key, e.key] != [Key::Int(1), Key::Int(-1), Key::Int(-2)] {
            return None;
        }
        let (Item::Int(3), Item::Bytes(n), Item::Bytes(e)) = (&kty.value, &n.value, &e.value) else { return None };
        let (first, last) = (*n.first()?, *n.last()?);
        if first == 0 || last & 1 == 0 || **e != RSA_EXPONENT {
            return None;
        }
        let leading = usize::try_from(first.leading_zeros()).ok()?;
        let bits = n.len().checked_mul(8)?.checked_sub(leading)?;
        RSA_BITS.contains(&bits).then(|| Self::Rs256 { n: n.to_vec() })
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> PasskeyAlgorithm {
        match self {
            Self::Es256 { .. } => PasskeyAlgorithm::Es256,
            Self::Rs256 { .. } => PasskeyAlgorithm::Rs256,
        }
    }

    /// The key as COSE bytes. A key OA-65 accepts has exactly one encoding, so for a key that
    /// [`CoseKey::read`] returned these are the bytes it read.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Es256 { x, y } => {
                // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
                let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
                out.extend_from_slice(x);
                out.extend_from_slice(&[0x22, 0x58, 0x20]);
                out.extend_from_slice(y);
                out
            }
            Self::Rs256 { n } => {
                // {1: 3, 3: -257, -1: n, -2: h'010001'}. A modulus of 2,048 to 4,096 bits is 256 to 512
                // bytes, so its length always takes two bytes.
                let length = u16::try_from(n.len()).unwrap_or(u16::MAX).to_be_bytes();
                let mut out = vec![0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59];
                out.extend_from_slice(&length);
                out.extend_from_slice(n);
                out.extend_from_slice(&[0x21, 0x43]);
                out.extend_from_slice(&RSA_EXPONENT);
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn es256(x: [u8; 32], y: [u8; 32]) -> Vec<u8> {
        CoseKey::Es256 { x, y }.to_bytes()
    }

    fn rs256(n: &[u8]) -> Vec<u8> {
        CoseKey::Rs256 { n: n.to_vec() }.to_bytes()
    }

    fn modulus(bytes: usize, first: u8) -> Vec<u8> {
        let mut n = vec![0x5a; bytes];
        n[0] = first;
        n[bytes - 1] = 0x01;
        n
    }

    #[test]
    fn oa_65_both_keys_are_read_and_have_one_encoding() {
        let key = es256([1; 32], [2; 32]);
        assert_eq!(key.len(), 77);
        assert_eq!(CoseKey::read(&key), Ok(CoseKey::Es256 { x: [1; 32], y: [2; 32] }));
        assert_eq!(CoseKey::read(&key).map(|key| key.algorithm()), Ok(PasskeyAlgorithm::Es256));

        for (bytes, first) in [(256, 0x80), (256, 0xff), (436, 0x03), (512, 0xff)] {
            let n = modulus(bytes, first);
            let key = rs256(&n);
            let read = CoseKey::read(&key).expect("an RS256 key");
            assert_eq!(read, CoseKey::Rs256 { n });
            assert_eq!(read.algorithm(), PasskeyAlgorithm::Rs256);
            assert_eq!(read.to_bytes(), key);
        }
        assert_eq!(PasskeyAlgorithm::Es256.cose(), -7);
        assert_eq!(PasskeyAlgorithm::Rs256.cose(), -257);
    }

    #[test]
    fn oa_65_a_coordinate_is_less_than_the_fields_prime() {
        let mut below = P256_PRIME;
        below[31] -= 1;
        assert!(CoseKey::read(&es256(below, [0; 32])).is_ok());
        assert!(CoseKey::read(&es256([0; 32], below)).is_ok());
        assert_eq!(CoseKey::read(&es256(P256_PRIME, [0; 32])), Err(Reason::Key));
        assert_eq!(CoseKey::read(&es256([0; 32], P256_PRIME)), Err(Reason::Key));
        assert_eq!(CoseKey::read(&es256([0xff; 32], [0; 32])), Err(Reason::Key));
    }

    #[test]
    fn oa_65_a_modulus_is_2048_to_4096_bits_odd_and_has_no_leading_zero() {
        // 2,047 bits, and 4,097 bits.
        assert_eq!(CoseKey::read(&rs256(&modulus(256, 0x7f))), Err(Reason::Key));
        assert_eq!(CoseKey::read(&rs256(&modulus(513, 0x01))), Err(Reason::Key));
        // A leading zero byte, though the number is 2,048 bits.
        let mut padded = modulus(257, 0x00);
        padded[1] = 0x80;
        assert_eq!(CoseKey::read(&rs256(&padded)), Err(Reason::Key));
        // Even.
        let mut even = modulus(256, 0x80);
        even[255] = 0x02;
        assert_eq!(CoseKey::read(&rs256(&even)), Err(Reason::Key));
    }

    #[test]
    fn oa_65_the_order_of_the_checks_is_the_map_then_alg_then_the_rest() {
        // Not CBOR, not a map, something after the map: `key`, before any algorithm is looked for.
        assert_eq!(CoseKey::read(&[]), Err(Reason::Key));
        assert_eq!(CoseKey::read(&[0xff]), Err(Reason::Key));
        assert_eq!(CoseKey::read(&[0x80]), Err(Reason::Key));
        let mut trailing = es256([1; 32], [2; 32]);
        trailing.push(0x00);
        assert_eq!(CoseKey::read(&trailing), Err(Reason::Key));
        // No `alg`: `key`.
        assert_eq!(CoseKey::read(&[0xa1, 0x01, 0x02]), Err(Reason::Key));
        assert_eq!(CoseKey::read(&[0xa0]), Err(Reason::Key));
        // An `alg` the server did not offer, whatever else is there: EdDSA, ES384, RS1, text, a boolean.
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x27]), Err(Reason::Algorithm));
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x38, 0x22]), Err(Reason::Algorithm));
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x3a, 0x00, 0x01, 0x00, 0x00]), Err(Reason::Algorithm));
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x65, b'E', b'S', b'2', b'5', b'6']), Err(Reason::Algorithm));
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0xf5]), Err(Reason::Algorithm));
        // Keys out of canonical order are `key` even when `alg` is one the server did not offer: the map
        // is judged before what it holds.
        assert_eq!(CoseKey::read(&[0xa2, 0x03, 0x27, 0x01, 0x01]), Err(Reason::Key));
        // The right `alg` and nothing else, or the other algorithm's members.
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x26]), Err(Reason::Key));
        assert_eq!(CoseKey::read(&[0xa1, 0x03, 0x39, 0x01, 0x00]), Err(Reason::Key));
    }

    #[test]
    fn oa_65_a_member_too_many_or_of_another_type_is_refused() {
        // An ES256 key with `kid` (label 2).
        let mut with_kid = vec![0xa6, 0x01, 0x02, 0x02, 0x41, 0x00, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        with_kid.extend_from_slice(&[1; 32]);
        with_kid.extend_from_slice(&[0x22, 0x58, 0x20]);
        with_kid.extend_from_slice(&[2; 32]);
        assert_eq!(CoseKey::read(&with_kid), Err(Reason::Key));

        // The compressed form: `y` is a boolean.
        let mut compressed = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        compressed.extend_from_slice(&[1; 32]);
        compressed.extend_from_slice(&[0x22, 0xf5]);
        assert_eq!(CoseKey::read(&compressed), Err(Reason::Key));

        // `kty` 3 with ES256, `crv` 2 (P-384), and a coordinate of 31 bytes.
        let key = es256([1; 32], [2; 32]);
        let mut rsa_type = key.clone();
        rsa_type[2] = 0x03;
        assert_eq!(CoseKey::read(&rsa_type), Err(Reason::Key));
        let mut p384 = key.clone();
        p384[6] = 0x02;
        assert_eq!(CoseKey::read(&p384), Err(Reason::Key));
        let mut short = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x1f];
        short.extend_from_slice(&[1; 31]);
        short.extend_from_slice(&[0x22, 0x58, 0x20]);
        short.extend_from_slice(&[2; 32]);
        assert_eq!(CoseKey::read(&short), Err(Reason::Key));

        // RS256 with the exponent 3, and with 65537 written in four bytes.
        let n = modulus(256, 0x80);
        let good = rs256(&n);
        let mut three = good[..good.len() - 4].to_vec();
        three.extend_from_slice(&[0x41, 0x03]);
        assert_eq!(CoseKey::read(&three), Err(Reason::Key));
        let mut padded = good[..good.len() - 4].to_vec();
        padded.extend_from_slice(&[0x44, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(CoseKey::read(&padded), Err(Reason::Key));
    }

    #[test]
    fn pr_144_a_keys_debug_output_shows_its_kind_and_size_only() {
        assert_eq!(format!("{:?}", CoseKey::Es256 { x: [0xab; 32], y: [0xcd; 32] }), "CoseKey::Es256");
        assert_eq!(format!("{:?}", CoseKey::Rs256 { n: modulus(256, 0x80) }), "CoseKey::Rs256 { modulus_len: 256 }");
    }
}
